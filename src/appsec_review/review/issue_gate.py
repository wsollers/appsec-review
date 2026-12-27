"""The gate between finding an issue and vetting it: its severity first, then whether untrusted input leads to it.

``issue_stream.decide`` holds the rule. This module gets it the second fact and writes the record. The lead, hunt and
club lanes share one gate per attempt and process: each hands over its scored issues and waits for their records.

The reachability step reads whole programs, so its cost hardly depends on how many places it is asked about. While one
pass runs, the issues of all other packages wait together and share the next one.
"""

from __future__ import annotations

import json
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from appsec_review.config.vetting import VettingSettings
from appsec_review.reachability.published import PublishedStores
from appsec_review.storage.shared import publication_scope_for_owner

from .issue_stream import REACHABILITY_STATES, IssueGateWriter, IssueRecord, Rating, Reachability, decide
from .lead_first_check import OUTAGE_LEADS, REACHED, UNAVAILABLE, LeadCheckOutageError
from .lead_triage import OVERLOADED

#: ``judge(stores, items, output)`` decides one line per item in ``output`` and returns the step's summary.
Judge = Callable[[Sequence[Path], Sequence[Mapping[str, Any]], Path], Mapping[str, Any]]
Place = tuple[str, int]

NO_STORE = "no_program_store"
#: The run has a C++ database without a store, so callers may be missing and nothing can be ruled out.
STORE_MISSING = "program_store_missing"
SWITCHED_OFF = "reachability_not_required"
#: An issue with several places is as reachable as the best of them.
BEST = ("reachable", "model_judged", "unknown", "set_aside_by_model", "not_reachable")
#: Seconds to wait before a pass that got no answer at all is tried again.
PAUSES = (10, 60)
#: So many questions in a row without an answer are no outage yet: one that no model can answer must not stop the job.
SILENT_QUESTIONS = 3


@dataclass(frozen=True, slots=True)
class ScoredIssue:
    """A potential issue with its rating. ``locations`` hold ``path`` and ``start_line`` at least."""

    issue_id: str
    weaknesses: tuple[str, ...]
    statement: str
    locations: tuple[Mapping[str, Any], ...]
    rating: Rating
    tools: tuple[str, ...] = ()
    leads: tuple[str, ...] = ()


class _Ticket:
    """The places that one caller asks about."""

    __slots__ = ("done", "error", "found", "places")

    def __init__(self, places: Iterable[Place]) -> None:
        self.places = frozenset(places)
        self.found: Mapping[Place, Reachability] = {}
        self.error: BaseException | None = None
        self.done = False


class IssueGate:
    """Decides which scored issues are vetted. Safe to use from many threads.

    ``judge`` answers for places in the code; without it, or without a program store, reachability stays unknown and
    every issue that is severe enough goes on.
    """

    def __init__(self, attempt_root: Path, *, vetting: VettingSettings, stores: PublishedStores,
                 judge: Judge | None, record: Callable[..., Any] | None = None,
                 close: Callable[[], None] | None = None, pause: Callable[[float], Any] = time.sleep) -> None:
        self.vetting, self.stores = vetting, stores
        self._root = Path(attempt_root)
        self._judge, self._record, self._close, self._pause = judge, record, close, pause
        self._turn = threading.Condition()
        self._waiting: list[_Ticket] = []
        self._running = False
        self._known: dict[Place, Reachability] = {}
        self._silent = 0
        self._number = 0
        self._writers: dict[str, IssueGateWriter] = {}
        self._writers_lock = threading.Lock()

    def close(self) -> None:
        if self._close is not None:
            self._close()

    def writer(self, lane: str) -> IssueGateWriter:
        with self._writers_lock:
            if lane not in self._writers:
                self._writers[lane] = IssueGateWriter(self._root, lane)
            return self._writers[lane]

    def settle(self, lane: str, package_id: str, issues: Sequence[ScoredIssue], *, scope: str = "",
               ) -> dict[str, IssueRecord]:
        """Decide the issues of one scope, write their records in place of an earlier try's, and return them by id."""
        severe = {issue.issue_id: issue.locations for issue in issues if issue.rating.reaches(self.vetting)}
        reached = self.reachability(severe)
        writer = self.writer(lane)
        scope = scope or package_id
        writer.start(scope)
        return {issue.issue_id: writer.add(decide(
            issue_id=issue.issue_id, lane=lane, package_id=package_id, weaknesses=issue.weaknesses,
            statement=issue.statement, locations=issue.locations, rating=issue.rating,
            reachability=reached.get(issue.issue_id), tools=issue.tools, leads=issue.leads, vetting=self.vetting,
        ), scope) for issue in issues}

    # -- reachability -----------------------------------------------------------------------------------
    def reachability(self, issues: Mapping[str, Sequence[Mapping[str, Any]]]) -> dict[str, Reachability]:
        """Whether untrusted input leads to each issue, given the issue's places."""
        if not self.vetting.reachable_only:
            return dict.fromkeys(issues, Reachability("unknown", reasons=(SWITCHED_OFF,)))
        if self._judge is None or not self.stores.paths:
            return dict.fromkeys(issues, Reachability("unknown", reasons=(NO_STORE,)))
        places = {issue: _places(locations) for issue, locations in issues.items()}
        found = self._ask({place for group in places.values() for place in group})
        return {issue: min((found[place] for place in group), key=lambda item: BEST.index(item.state),
                           default=Reachability.from_decision(None)) for issue, group in places.items()}

    def _ask(self, places: set[Place]) -> Mapping[Place, Reachability]:
        ticket, leader = _Ticket(places), False
        with self._turn:
            if places <= self._known.keys():
                return {place: self._known[place] for place in places}
            self._waiting.append(ticket)
            while self._running and not ticket.done:
                self._turn.wait()
            if not ticket.done:
                leader = self._running = True
                tickets, self._waiting = self._waiting, []
        if leader:
            found: Mapping[Place, Reachability] = {}
            error: BaseException | None = None
            try:
                found = self._pass({place for each in tickets for place in each.places})
            except BaseException as exc:
                error = exc
            with self._turn:
                for each in tickets:
                    each.found, each.error, each.done = found, error, True
                self._running = False
                self._turn.notify_all()
        if ticket.error is not None:
            raise ticket.error
        return ticket.found

    def _pass(self, places: set[Place]) -> dict[Place, Reachability]:
        """One pass at a time, so nothing here needs the lock."""
        found = {place: self._known[place] for place in places if place in self._known}
        asked = sorted(places - found.keys())
        if not asked:
            return found
        items = [{"item": f"{path}:{line}", "path": path, "line": line} for path, line in asked]
        folder = self._folder()
        for number, pause in enumerate((*PAUSES, None), start=1):
            output = folder / f"try-{number}.jsonl"
            assert self._judge is not None
            summary = self._judge(self.stores.paths, items, output)
            silent = _silent(summary)
            if self._record is not None:
                self._record("INFERENCE_REVIEW_REACHABILITY_CHECKED", places=len(items), folder=folder.name, attempt=number,
                             **{key: summary[key] for key in ("states", "items_in_no_build", "calls", "reused_answers",
                                                              "unanswered", "stopped", "seconds")})
            if not silent or summary["stopped"] in _GONE or pause is None:
                break
            self._pause(pause)
        self._check_outage(summary, silent)
        with output.open(encoding="utf-8") as stream:
            for place, row in zip(asked, map(json.loads, stream), strict=True):
                found[place] = self._sure(Reachability.from_decision(row))
                if not any(item.get("status") == "unanswered" for item in found[place].open):
                    self._known[place] = found[place]
        return found

    def _sure(self, found: Reachability) -> Reachability:
        if self.stores.gaps and REACHABILITY_STATES[found.state] == "set_aside":
            return replace(found, state="unknown", reasons=(STORE_MISSING,))
        return found

    def _folder(self) -> Path:
        """A folder of its own for each pass; the lanes of one attempt may run in several processes."""
        root = _passes(self._root)
        root.mkdir(parents=True, exist_ok=True)
        while True:
            self._number += 1
            try:
                (root / f"{self._number:06d}").mkdir()
            except FileExistsError:
                continue
            return root / f"{self._number:06d}"

    def _check_outage(self, summary: Mapping[str, Any], silent: int) -> None:
        """Stop the job when no model answers. Otherwise everything still unknown would go to the full review.

        Rate limits, refusals and single failures are not an outage. The answers so far are stored, so a restart asks
        only for the rest.
        """
        answered, unreached = sum(summary["answers"].values()), _unreached(summary)
        self._silent = self._silent + silent if silent else 0 if answered else self._silent
        if (unreached and summary["stopped"] in _GONE or self._silent > SILENT_QUESTIONS
                or unreached >= OUTAGE_LEADS and unreached > answered):
            causes = ", ".join(f"{cause}: {count}" for cause, count in summary["unanswered"].items())
            raise LeadCheckOutageError(
                f"reachability step stopped: no model could be reached for {unreached} questions ({causes}). Everything "
                "they are about would go to the full review. The answers so far are stored; restart the job when a "
                "model answers again.")


_GONE = frozenset({UNAVAILABLE, OVERLOADED, "model_profile_disabled"})


def _unreached(summary: Mapping[str, Any]) -> int:
    return sum(count for cause, count in summary["unanswered"].items() if cause not in REACHED)


def _silent(summary: Mapping[str, Any]) -> int:
    """How many questions a pass asked in vain, if none got an answer."""
    return 0 if sum(summary["answers"].values()) else _unreached(summary)


def _places(locations: Iterable[Mapping[str, Any]]) -> list[Place]:
    return sorted({(item["path"], item["start_line"]) for item in locations if item.get("path") and item.get("start_line")})


def _passes(attempt_root: Path) -> Path:
    return Path(attempt_root) / "issue-gate" / "reach"


def reach_totals(attempt_root: Path) -> dict[str, Any]:
    """What the reachability step did in this attempt, added up over its passes in all processes.

    A place that several issues share counts once per process that asked about it.
    """
    single = ("items", "items_in_no_build", "calls", "reused_answers", "second_looks", "second_look_disagreements",
              "citations_not_found")
    groups = ("states", "in_no_build_by_reason", "kept_in_by_reason", "answers", "unanswered", "tokens")
    totals: Counter[str] = Counter()
    split: dict[str, Counter[str]] = {name: Counter() for name in groups}
    passes = 0
    for folder in sorted(_passes(attempt_root).glob("*")):
        summaries = [json.loads(path.read_text(encoding="utf-8")) for path in sorted(folder.glob("try-*.summary.json"))]
        passes += bool(summaries)
        for number, summary in enumerate(summaries, start=1):
            # A repeated pass decides the same places again; only the calls add up.
            last = number == len(summaries)
            totals.update({name: summary[name] for name in single if last or name == "calls"})
            for name in groups:
                if last or name == "tokens":
                    split[name].update(summary[name])
    return {"passes": passes, **{name: totals[name] for name in single},
            **{name: dict(sorted(counts.items())) for name, counts in split.items()}}


class ReachStep:
    """``judge_reachability`` with the review's settings. ``open_sources`` runs when the first pass may need source."""

    def __init__(self, *, settings: Any, infer: Callable[..., Any], guidance: Any, schemas: Any, shared: Any,
                 slots: Any, cache: Path, open_sources: Callable[[], tuple[Any, Callable[[], None]]]) -> None:
        self._settings, self._shared, self._open, self._cache = settings, shared, open_sources, cache
        retry = settings.retry
        self._turn = {
            "infer": infer, "guidance": guidance, "schemas": schemas, "slots": slots,
            "profile": settings.models[settings.reach_judgments.model_profile], "max_attempts": retry.max_attempts,
            "backoff_seconds": retry.backoff_seconds, "retry_on_timeout": retry.retry_on_timeout,
            "retry_on_provider_error": retry.retry_on_provider_error}
        self._sources: tuple[Any, Callable[[], None]] | None = None

    def __call__(self, stores: Sequence[Path], items: Sequence[Mapping[str, Any]], output: Path) -> Mapping[str, Any]:
        from .reach_judgments import judge_reachability

        if self._sources is None and self._settings.reach_judgments.enabled:
            self._sources = self._open()
        with publication_scope_for_owner(self._shared):
            return judge_reachability(
                stores, items, output, settings=self._settings.reach_judgments, shared=self._shared, cache=self._cache,
                sources=self._sources[0] if self._sources else None, **self._turn)  # type: ignore[arg-type]

    def close(self) -> None:
        sources, self._sources = self._sources, None
        if sources is not None:
            sources[1]()
