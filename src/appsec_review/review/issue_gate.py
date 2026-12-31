"""The gate between finding an issue and vetting it: its severity first, then whether untrusted input leads to it.

``issue_stream.decide`` holds the rule. This module gets it the second fact and writes the record. The lead, hunt and
club lanes share one gate per attempt and process: each hands over its scored issues and waits for their records.

The reachability step reads whole programs, so its cost hardly depends on how many places it is asked about. While one
pass runs, the issues of all other packages wait together and share the next one. An issue is asked about once for each
of its places, with what it says: a place in no C++ function is decided by the issue, not by the calls that lead there.

A finder can name the wrong place, or only the file. So an issue is also judged in the functions around the lines that its
rating cites and in those that its evidence cites, unless input leads to a place of the finder: the best place decides, and
only an issue that is ruled out at every one of them is held. The finder's places are asked about first, on their own, so
the further ones change no question about them.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
from typing import Any

from appsec_review.config.vetting import SEVERITY_LEVELS, VettingSettings
from appsec_review.reachability.callers import Called, Known, ProgramCallers
from appsec_review.reachability.published import (
    NO_CODEQL_RESULT, NO_CPP_DATABASE, PublishedStores, cpp_databases, published_stores,
)
from appsec_review.reachability.sweep import VerifiedGraphs
from appsec_review.storage import atomic_json
from appsec_review.storage.shared import publication_scope_for_owner

from .cited_code import Cited, CitedCode
from .issue_stream import (
    REACHABILITY_STATES, IssueGateWriter, IssueRecord, Rating, Reachability, decide, lacks_score, record_reachability_limits,
    start_records,
)
from .lead_first_check import (
    OUTAGE_LEADS, UNAVAILABLE, LeadCheckOutageError, ReachabilityMissingError, VettingNotConfiguredError, unreached,
)
from .lead_triage import BUSY
from .line_owners import C_FAMILY
from .reach_outside_evidence import NOT_INPUT
from .without_input import MISSING_FACT_KEPT, is_secret, types_without_input

#: ``judge(stores, items, output)`` decides one line per item in ``output`` and returns the step's summary. If a pass can
#: have to stop, it also gets ``stop``.
Judge = Callable[..., Mapping[str, Any]]
#: Says once no new question may be asked.
Stop = Callable[[], bool]
#: An issue at one of its places: where it is and what it says. Its key is the hash of these fields.
Asked = Mapping[str, Any]
Key = str

#: The job that makes the program store of every C++ database of a run.
STORE_JOB = "job_program_reachability"
NO_STORE = "no_program_store"
#: The run has a C++ database without a store, so callers may be missing and nothing can be ruled out.
STORE_MISSING = "program_store_missing"
#: The run has no tree-sitter output at all, so no line's function can be confirmed.
NOTHING_PARSED = "no_tree_sitter_output"
SWITCHED_OFF = "reachability_not_required"
#: No analysed build has the issue's file, but it is known to be exploited and goes on.
KNOWN_EXPLOITED = "known_exploited"
#: Who named a place of an issue.
FINDER, RATING, EVIDENCE = "finder", "rating", "evidence"
#: The rating or the evidence cites a line in no function, so the issue may be about code that nothing was asked about.
NO_FUNCTION_CITED = "no_function_at_cited_line"
#: The evidence cites a range with too many functions to judge each. It also says so in ``places_note``.
RANGE_TOO_LONG = "cited_range_too_long"
#: Why no line of the rating was judged.
NO_LINE_CITED, FINDER_REACHED = "rating_cites_no_line", "finder_place_reachable"
#: An issue with several places is as reachable as the best of them. A place that is unknown and goes on only for its weakness
#: type comes after the other unknown ones.
BEST = ("reachable", "model_judged", "unknown", "file_not_parsed", "file_not_built", "missing_fact", "no_route_found",
        "set_aside_by_model", "not_reachable")
#: Seconds to wait before a pass that got no answer at all is tried again.
PAUSES = (10, 60)
#: So many questions in a row without an answer are no outage yet: one that no model can answer must not stop the job.
SILENT_QUESTIONS = 3

#: The counts of a pass, and those that are split by a reason, a state or an answer.
SINGLE = ("items", "items_in_no_build", "items_without_a_function", "calls", "reused_answers", "second_looks",
          "second_look_disagreements", "citations_not_found", "noes_not_about_the_path")
GROUPS = ("states", "outside", "in_no_build_by_reason", "places_without_a_function", "kept_in_by_reason", "answers",
          "unanswered", "tokens", "missing_facts")


NOT_CONFIGURED = (
    "the run's configuration has no [vetting] table, so nothing says which issues may be paid for. Restart the run with "
    "the current configuration, which has one. To vet everything, turn filtering off in it: severities = "
    f"{json.dumps(list(SEVERITY_LEVELS))} and reachable_only = false")


def require_configured(vetting: VettingSettings) -> None:
    """Call it before anything is paid for. A run that was frozen before the table existed filters nothing, and nobody
    decided that. Reading what such a run has published needs no table (``issue_stream.frozen_vetting``)."""
    if not vetting.configured:
        raise VettingNotConfiguredError(f"the review stopped before its first model call: {NOT_CONFIGURED}")


def store_job(configuration: Mapping[str, Any] | None) -> bool | None:
    """Whether the job for the program stores is switched on in a resolved configuration. ``None``: it has no such job."""
    from appsec_review.runtime.selection import resolved_job_is_enabled

    job = ((configuration or {}).get("jobs") or {}).get(STORE_JOB)
    return None if job is None else resolved_job_is_enabled(STORE_JOB, job)


def stores_of_target(stores: PublishedStores, files: Iterable[str]) -> PublishedStores:
    """The stores, with a gap when the target has C or C++ files and the run has no C++ database at all, for example
    because its native build failed. A target without such files needs no database."""
    if stores.paths or stores.gaps not in ((), (NO_CODEQL_RESULT,)):
        return stores
    if not any(PurePosixPath(path).suffix.casefold() in C_FAMILY for path in files):
        return PublishedStores()
    return stores if stores.gaps else PublishedStores(gaps=(NO_CPP_DATABASE,))


def missing_reachability(vetting: VettingSettings, stores: PublishedStores, *, parsed: bool,
                         built: bool = False) -> tuple[str, ...]:
    """In plain words, what is missing to decide reachability: a C++ database, its program store, or the tree-sitter
    output, without which no line's function can be confirmed (``parsed``). Empty for a target without C and C++ files.
    ``built``: the run is going to make the stores itself."""
    if not vetting.reachable_only:
        return ()
    reasons = [gap.removeprefix("reachability: ") for gap in stores.gaps]
    if (stores.paths or reasons or built) and not parsed:
        reasons.append("the run has no tree-sitter output to check the lines with")
    return tuple(reasons)


def reachability_limits(vetting: VettingSettings, stores: PublishedStores, *, parsed: bool,
                        built: bool = False) -> tuple[str, ...]:
    """What the plan and the summary of a run say first about reachability. Empty: nothing stands in its way.

    When something is missing, the review stops before its first model call. With ``allow_missing_reachability``, it vets
    everything in C++ that is severe enough and costs accordingly. A store that can be used but can't decide everything stops
    nothing and is only named.
    """
    missing = missing_reachability(vetting, stores, parsed=parsed, built=built)
    if missing and not vetting.allow_missing_reachability:
        return tuple(f"the review stops before its first model call: {reason}" for reason in missing)
    if vetting.reachable_only and not stores.paths and not built:
        return tuple(f"reachability filters nothing, every issue that is severe enough goes on: {reason}"
                     for reason in missing or ("the run has no C++ database",))
    if missing or not vetting.reachable_only:
        return tuple(f"reachability can't set any C++ finding aside: {reason}" for reason in missing)
    return tuple(f"reachability can't decide every C++ finding: {text.removeprefix('reachability: ')}" for text in stores.warnings)


def planned_vetting(vetting: VettingSettings, run_root: Path, metadata_root: Path, *, again: Collection[str],
                    store_job: bool | None = None) -> dict[str, Any]:
    """What the plan of a run says about vetting: the setting that will apply, the program stores that will be used or
    that the run makes itself (``program_stores_note``), and ``reachability_limits``. A configuration without the table is
    named there first, because it stops the review, too.

    ``again``: the jobs that run again. Their present output is about to be replaced, so it doesn't count.
    ``store_job``: what the function of that name says about the configuration.
    """
    from appsec_review.jobs.artifacts import CODEQL_PLAN_AND_SUMMARY, TREE_SITTER_AST
    from appsec_review.runtime.artifacts import resolve_artifact_inputs

    codeql = CODEQL_PLAN_AND_SUMMARY.job
    builds, built = bool(store_job) and (STORE_JOB in again or codeql in again), False
    if codeql in again:
        built, stores = builds, PublishedStores()
        if not built:
            stores = PublishedStores(gaps=(
                f"reachability: {codeql} runs again, and a new C++ database has no program store until "
                + (f"{STORE_JOB} is switched on" if store_job is False else "one is published for it"),))
    elif builds:
        databases, gaps = cpp_databases(run_root)
        built, stores = bool(databases), PublishedStores(gaps=gaps)
    else:
        stores = published_stores(run_root, metadata_root)
    if not (stores.paths or stores.gaps or built or vetting.allow_missing_reachability):
        stores = PublishedStores(gaps=(NO_CPP_DATABASE,))
    parsed = TREE_SITTER_AST.job in again
    if not parsed:
        try:
            parsed = any(item.path.suffix == ".sqlite" for item in resolve_artifact_inputs(run_root, TREE_SITTER_AST))
        except FileNotFoundError:
            pass
    limits = list(reachability_limits(vetting, stores, parsed=parsed, built=built))
    # The plan doesn't read the target's file list, so it can't say whether there is any C++ code to need a store for.
    if not vetting.allow_missing_reachability and (
            codeql in again or not {NO_CODEQL_RESULT, NO_CPP_DATABASE}.isdisjoint(stores.gaps)):
        limits = [f"if the target has C or C++ code, {text}" for text in limits]
    if not vetting.configured:
        limits.insert(0, f"the review stops before its first model call: {NOT_CONFIGURED}")
    note = (f"The program store of each C++ database will be built by this run ({STORE_JOB})."
            if built and vetting.reachable_only else "")
    return {**vetting.view(), "program_stores": [dict(row) for row in stores.rows], "program_stores_note": note,
            "reachability_limits": limits}


@dataclass(frozen=True, slots=True)
class ScoredIssue:
    """A potential issue with its rating. ``locations`` hold ``path`` and ``start_line`` at least.

    ``facts`` are the further fields of a scanner's finding that ``reach_outside_code`` reads: its rule, family, package
    and advisory.

    ``evidence`` are the exact source lines that the finder cites for it, with the same fields as ``locations``.

    An issue that is known to be exploited and an open password or key never wait for a rating. Without one, they go on
    unrated.
    """

    issue_id: str
    weaknesses: tuple[str, ...]
    statement: str
    locations: tuple[Mapping[str, Any], ...]
    rating: Rating
    tools: tuple[str, ...] = ()
    leads: tuple[str, ...] = ()
    facts: Mapping[str, Any] = field(default_factory=dict)
    known_exploited: bool = False
    evidence: tuple[Mapping[str, Any], ...] = ()

    def __post_init__(self) -> None:
        if not self.rating.rated and (self.known_exploited or self.secret):
            object.__setattr__(self, "rating", replace(self.rating, goes_on=True))

    @property
    def secret(self) -> bool:
        return is_secret(self.weaknesses, self.facts.get("family"))


def place_rows(places: Iterable[Any]) -> tuple[dict[str, Any], ...]:
    """``IssueLocation``s as the ``locations`` or the ``evidence`` of a ``ScoredIssue``."""
    return tuple({"path": place.path, "start_line": place.start_line, "end_line": place.end_line} for place in sorted(places))


class _Place:
    """A place that an issue is judged at. ``asked`` is None when there is nothing to ask about."""

    __slots__ = ("asked", "found", "function", "key", "line", "origin", "path")

    def __init__(self, origin: str, path: str | None, line: int | None, asked: Asked | None, function: str = "",
                 reason: str = NO_FUNCTION_CITED) -> None:
        self.origin, self.path, self.line, self.asked, self.function = [origin], path, line, asked, function
        self.key = hashlib.sha256(json.dumps(asked, sort_keys=True).encode()).hexdigest() if asked is not None else ""
        self.found = Reachability("unknown", reasons=(reason,))

    def named_by(self, origin: str) -> None:
        if origin not in self.origin:
            self.origin.append(origin)

    def view(self) -> dict[str, Any]:
        return {"path": self.path, "line": self.line, "function": self.function, "from": list(self.origin),
                "state": self.found.state, "reasons": list(self.found.reasons), "judgments": list(self.found.judgments)}


class _Ticket:
    """What one caller asks about. ``free``: only what the programs know, no model is asked."""

    __slots__ = ("asked", "done", "error", "found", "free", "stop")

    def __init__(self, asked: Mapping[Key, Asked], stop: Stop | None, free: bool) -> None:
        self.asked, self.stop, self.free = asked, stop, free
        self.found: Mapping[Key, Reachability] = {}
        self.error: BaseException | None = None
        self.done = False


class IssueGate:
    """Decides which scored issues are vetted. Safe to use from many threads.

    Without what reachability needs, nothing is decided and ``require_reachability`` stops the job. With
    ``allow_missing_reachability``, or in a run without a C++ database, it stays unknown instead, and every issue that is
    severe enough goes on. ``limits`` says so, also in the summary of the attempt.

    ``cited_code`` says to which functions a line, or a range from a first to a last line, of a file belongs. Without it,
    issues are only judged at the finder's places.
    """

    def __init__(self, attempt_root: Path, *, vetting: VettingSettings, stores: PublishedStores,
                 judge: Judge | None, parsed: bool = True, record: Callable[..., Any] | None = None,
                 close: Callable[[], None] | None = None, pause: Callable[[float], Any] = time.sleep,
                 store_job: bool | None = None,
                 cited_code: Callable[..., Cited] | None = None) -> None:
        self.vetting, self.stores, self._parsed, self._store_job = vetting, stores, parsed, store_job
        self.limits = reachability_limits(vetting, stores, parsed=parsed)
        self._missing = () if vetting.allow_missing_reachability else missing_reachability(vetting, stores, parsed=parsed)
        self._root = Path(attempt_root)
        start_records(self._root)
        if self.limits:
            record_reachability_limits(self._root, self.limits)
        self._judge, self._record, self._close, self._pause = judge, record, close, pause
        self._cited_code = cited_code
        self._turn = threading.Condition()
        self._waiting: list[_Ticket] = []
        self._running = False
        self._known: dict[Key, Reachability] = {}
        self._known_free: dict[Key, Reachability] = {}      # what the programs alone say
        self._silent = 0
        self._number = 0
        self._writers: dict[str, IssueGateWriter] = {}
        self._writers_lock = threading.Lock()
        self._callers: ProgramCallers | None = None
        self._callers_lock = threading.Lock()

    def close(self) -> None:
        with self._callers_lock:
            if self._callers is not None:
                self._callers.close()
        if self._close is not None:
            self._close()

    def known_callers(self, path: str, first: int, last: int, name: str) -> Known | None:
        """The calls of a function in the analysed builds, or None if no program store has it. The first question reads
        the stores, which takes a while for a large program; all lanes share the result."""
        return self._recorded("look_up", path, first, last, name)

    def known_callees(self, path: str, first: int, last: int, name: str) -> Called | None:
        """What a function calls in the analysed builds, or None if no program store has it."""
        return self._recorded("callees", path, first, last, name)

    def _recorded(self, question: str, *function: Any) -> Any:
        if not self.stores.paths:
            return None
        with self._callers_lock:
            if self._callers is None:
                self._callers = ProgramCallers(self.stores.paths, self.stores.gaps)
            return getattr(self._callers, question)(*function)

    def writer(self, lane: str) -> IssueGateWriter:
        with self._writers_lock:
            if lane not in self._writers:
                self._writers[lane] = IssueGateWriter(self._root, lane)
            return self._writers[lane]

    def require_reachability(self) -> None:
        """Call it before anything is paid for. Without a program store, every severe C++ issue would be vetted."""
        if self._missing:
            advice = []
            if self.stores.gaps:
                advice.append({True: f"If it says what to do, do that first. Then run {STORE_JOB} again",
                               False: f"Switch {STORE_JOB} on and run it"}.get(
                    self._store_job, f"Add {STORE_JOB} to the configuration and run it (docs/operations/{STORE_JOB}.md)")
                    + "; if there's no C++ database, the summary of job_codeql_analysis says why.")
            if not self._parsed:
                advice.append("Run job_tree_sitter_ast again.")
            raise ReachabilityMissingError(
                f"the review stopped before its first model call, because reachability can't be decided: "
                f"{'; '.join(self._missing)}. {' '.join(advice)} Then restart this job. With [vetting] "
                "allow_missing_reachability = true, every issue that is severe enough is vetted without it.")

    def settle(self, lane: str, package_id: str, issues: Sequence[ScoredIssue], *, scope: str = "",
               stop: Stop | None = None) -> dict[str, IssueRecord]:
        """Decide the issues of one scope, write their records in place of an earlier try's, and return them by id.

        Once ``stop`` says so, no new question is asked for them. The ones that need an answer go on as ``unknown``.
        """
        self.require_reachability()
        reached, judged = self._reachability([issue for issue in issues if issue.rating.reaches(self.vetting)
                                              and not lacks_score(issue.rating, self.vetting)], stop)
        writer = self.writer(lane)
        scope = scope or package_id
        writer.start(scope)
        return {issue.issue_id: writer.add(decide(
            issue_id=issue.issue_id, lane=lane, package_id=package_id, weaknesses=issue.weaknesses,
            statement=issue.statement, locations=issue.locations, rating=issue.rating,
            reachability=reached.get(issue.issue_id), tools=issue.tools, leads=issue.leads, vetting=self.vetting,
            **judged.get(issue.issue_id, {}),
        ), scope) for issue in issues}

    # -- reachability -----------------------------------------------------------------------------------
    def _reachability(self, issues: Sequence[ScoredIssue], stop: Stop | None = None
                      ) -> tuple[dict[str, Reachability], dict[str, dict[str, Any]]]:
        """Whether untrusted input leads to each issue, or someone outside the project can influence it, and at which places
        that was judged."""
        reason = SWITCHED_OFF if not self.vetting.reachable_only else (
            NO_STORE if self._judge is None or not self.stores.paths else None)
        if reason is not None:
            return {issue.issue_id: Reachability("unknown", reasons=(reason,)) for issue in issues}, {}
        reached = {issue.issue_id: Reachability("unknown", reasons=(NOT_INPUT,)) for issue in issues}
        asked = [issue for issue in issues if not issue.secret]
        places = {issue.issue_id: _finder_places(issue) for issue in asked}
        self._judge_places([place for group in places.values() for place in group], stop)
        notes: dict[str, str] = {}
        full: list[_Place] = []
        free: list[_Place] = []
        for issue in asked:
            state = _best(issue, places[issue.issue_id]).state
            notes[issue.issue_id] = "" if issue.rating.lines else NO_LINE_CITED
            if state in _REACHED:
                notes[issue.issue_id] = FINDER_REACHED
                continue
            further = self._further_places(issue, places[issue.issue_id])
            if any(RANGE_TOO_LONG in place.found.reasons for place in further):
                notes[issue.issue_id] = ", ".join(filter(None, (notes[issue.issue_id], RANGE_TOO_LONG)))
            # A model is only paid when its answer decides: not if the issue goes on anyway.
            held = REACHABILITY_STATES[state] != "goes_on" and all(place.asked is not None for place in further)
            (full if held else free).extend(further)
        self._judge_places(full, stop)
        self._judge_places(free, stop, free=True)
        for issue in asked:
            reached[issue.issue_id] = _best(issue, places[issue.issue_id])
        return reached, {found: {"places": tuple(place.view() for place in group), "places_note": notes[found]}
                         for found, group in places.items()}

    def _further_places(self, issue: ScoredIssue, places: list[_Place]) -> list[_Place]:
        """Add the functions that the lines of the rating and the evidence are in to ``places``, each once and unless it is there
        already, and return them."""
        cited = [(RATING, *_split(line), None) for line in issue.rating.lines] + [
            (EVIDENCE, item["path"], item["start_line"], item.get("end_line")) for item in issue.evidence
            if item.get("path") and item.get("start_line")]
        if self._cited_code is None or not cited:
            return []
        known: dict[tuple[Any, ...], _Place] = {}
        for place in places:
            code = self._cited_code(place.path, place.line).parts[0] if place.path and place.line else None
            place.function = code.name if code is not None else ""
            known.setdefault(_spot(place.path, code), place)
        added: list[_Place] = []
        for origin, path, line, last in sorted(cited, key=lambda item: (item[0] != RATING, *item[1:3], item[3] or 0)):
            found = self._cited_code(path, line, last)
            here = {_spot(path, code): _Place(
                origin, path, code.line, _item(issue, {"path": path, "line": code.line}) if code.function else None, code.name)
                for code in found.parts}
            if not found.whole:
                here[path, line, last, RANGE_TOO_LONG] = _Place(origin, path, line, None, reason=RANGE_TOO_LONG)
            for spot, place in here.items():
                if spot in known:
                    known[spot].named_by(origin)
                else:
                    known[spot] = place
                    added.append(place)
        places.extend(added)
        return added

    def _judge_places(self, places: Sequence[_Place], stop: Stop | None, *, free: bool = False) -> None:
        asked = {place.key: place.asked for place in places if place.asked is not None}
        found = self._ask(asked, stop, free=free)
        for place in places:
            if place.asked is not None:
                place.found = found[place.key]

    def _answered(self, key: Key, free: bool) -> Reachability | None:
        return self._known.get(key) or (self._known_free.get(key) if free else None)

    def _ask(self, asked: Mapping[Key, Asked], stop: Stop | None = None, *, free: bool = False) -> Mapping[Key, Reachability]:
        ticket, leader = _Ticket(asked, stop, free), False
        with self._turn:
            known = {key: found for key in asked if (found := self._answered(key, free)) is not None}
            if len(known) == len(asked):
                return known
            self._waiting.append(ticket)
            while self._running and not ticket.done:
                self._turn.wait()
            if not ticket.done:
                leader = self._running = True
                # A pass that asks no model doesn't share one with questions, and the others get their turn after it.
                tickets = [each for each in self._waiting if each.free == free]
                self._waiting = [each for each in self._waiting if each.free != free]
        if leader:
            found: Mapping[Key, Reachability] = {}
            error: BaseException | None = None
            stops = [each.stop for each in tickets if each.stop is not None]
            try:
                # One caller that has to stop takes no answer from the others, who may have all the time they need.
                found = self._pass({key: item for each in tickets for key, item in each.asked.items()},
                                   (lambda: all(over() for over in stops)) if len(stops) == len(tickets) else None, free=free)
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

    def _pass(self, asked: Mapping[Key, Asked], stop: Stop | None = None, *, free: bool = False) -> dict[Key, Reachability]:
        """One pass at a time, so nothing here needs the lock."""
        found = {key: answer for key in asked if (answer := self._answered(key, free)) is not None}
        # In the order of the files, so that questions about one file share a request and a restart asks the same ones.
        new = sorted(asked.keys() - found.keys(), key=lambda key: (asked[key].get("path", ""), asked[key].get("line", 0), key))
        if not new:
            return found
        items = [{"item": key, **asked[key]} for key in new]
        folder = self._folder()
        for number, pause in enumerate((*PAUSES, None), start=1):
            output = folder / f"try-{number}.jsonl"
            assert self._judge is not None
            summary = self._judge(self.stores.paths, items, output, **({"stop": stop} if stop is not None else {}),
                                  **({"free": True} if free else {}))
            atomic_json(folder / f"try-{number}.totals.json", summary)
            silent = _silent(summary)
            if self._record is not None:
                self._record("INFERENCE_REVIEW_REACHABILITY_CHECKED", places=len(items), folder=folder.name, attempt=number,
                             **{key: summary[key] for key in ("states", "missing_facts", "kept_in_by_reason",
                                                              "items_in_no_build", "places_without_a_function", "calls",
                                                              "reused_answers", "unanswered", "stopped", "seconds")})
            if not silent or summary["stopped"] in _GONE or pause is None or stop is not None and stop():
                break
            self._pause(pause)
        self._check_outage(summary, silent)
        with output.open(encoding="utf-8") as stream:
            for key, row in zip(new, map(json.loads, stream), strict=True):
                found[key] = self._sure(Reachability.from_decision(row), asked[key], row)
                if free:
                    self._known_free[key] = found[key]
                elif not any(item.get("status") == "unanswered" for item in found[key].open):
                    self._known[key] = found[key]
        return found

    def _sure(self, found: Reachability, asked: Asked, row: Mapping[str, Any]) -> Reachability:
        reason = STORE_MISSING if self.stores.gaps else NOTHING_PARSED if not self._parsed else None
        if reason is None or REACHABILITY_STATES[found.state] == "goes_on" and MISSING_FACT_KEPT not in found.reasons:
            return found
        if reason == NOTHING_PARSED and found.state == "file_not_built":
            return found                    # the builds say so, whatever tree-sitter knows
        if row.get("outside") and PurePosixPath(asked.get("path", "")).suffix.casefold() not in C_FAMILY:
            return found                    # a missing C++ program says nothing about a workflow or a script
        return replace(found, state="unknown", reasons=(reason,), place="")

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

        Rate limits that pass, refusals and single failures are not an outage. The answers so far are stored, so a
        restart asks only for the rest.
        """
        answered, missing = sum(summary["answers"].values()), _unreached(summary)
        self._silent = self._silent + silent if silent else 0 if answered else self._silent
        if (missing and summary["stopped"] in _GONE or self._silent > SILENT_QUESTIONS
                or missing >= OUTAGE_LEADS and missing > answered):
            causes = ", ".join(f"{cause}: {count}" for cause, count in summary["unanswered"].items())
            raise LeadCheckOutageError(
                f"reachability step stopped: no model could be reached for {missing} questions ({causes}). Everything "
                "they are about would go to the full review. The answers so far are stored; restart the job when a "
                "model answers again.")


_REACHED = frozenset({"reachable", "model_judged"})
_GONE = frozenset({UNAVAILABLE, *BUSY, "model_profile_disabled"})


def _unreached(summary: Mapping[str, Any]) -> int:
    return sum(count for cause, count in summary["unanswered"].items() if unreached(cause, summary["stopped"]))


def _silent(summary: Mapping[str, Any]) -> int:
    """How many questions a pass asked in vain, if none got an answer."""
    return 0 if sum(summary["answers"].values()) else _unreached(summary)


def _without_build(issue: ScoredIssue, found: Reachability) -> Reachability:
    """One that is known to be exploited doesn't wait for a build that has its file."""
    if found.state != "file_not_built" or not issue.known_exploited:
        return found
    return replace(found, state="unknown", reasons=(KNOWN_EXPLOITED, *found.reasons))


def _best_first(found: Reachability) -> tuple[int, bool]:
    return BEST.index(found.state), MISSING_FACT_KEPT in found.reasons


def _best(issue: ScoredIssue, places: Iterable[_Place]) -> Reachability:
    return min((_without_build(issue, place.found) for place in places), key=_best_first)


def _spot(path: str | None, code: CitedCode | None) -> tuple[Any, ...]:
    """What makes lines the same place: the function, or outside of one the line. In a file that isn't C or C++, all lines
    outside its functions are one place, as a question about one shows the file."""
    if code is not None and code.function:
        return path, code.function
    return path, code.line if code is not None and PurePosixPath(path or "").suffix.casefold() in C_FAMILY else None


def _split(line: str) -> tuple[str, int]:
    """A line that a rating cites, as ``path:line``."""
    path, _, number = line.rpartition(":")
    return path, int(number)


def _finder_places(issue: ScoredIssue) -> list[_Place]:
    """The issue at each of the finder's places. One without a place is asked about as well, so that it is listed."""
    exact = {(item["path"], item["start_line"]) for item in issue.locations if item.get("path") and item.get("start_line")}
    places: list[dict[str, Any]] = [{"path": path, "line": line} for path, line in sorted(exact)] or [
        {"path": path} for path in sorted({item["path"] for item in issue.locations if item.get("path")})] or [{}]
    return [_Place(FINDER, place.get("path"), place.get("line"), _item(issue, place)) for place in places]


def _item(issue: ScoredIssue, place: Mapping[str, Any]) -> Asked:
    types = types_without_input(issue.weaknesses)
    return {**place, "statement": issue.statement, **issue.facts, **({"weaknesses": types} if types else {})}


def _passes(attempt_root: Path) -> Path:
    return Path(attempt_root) / "issue-gate" / "reach"


def reach_totals(attempt_root: Path) -> dict[str, Any]:
    """What the reachability step did in this attempt, added up over its passes in all processes.

    An issue that several packages found with the same words counts once per process that asked about it.
    """
    totals: Counter[str] = Counter()
    split: dict[str, Counter[str]] = {name: Counter() for name in GROUPS}
    passes = 0
    for folder in sorted(_passes(attempt_root).glob("*")):
        summaries = [json.loads(path.read_text(encoding="utf-8")) for path in sorted(folder.glob("try-*.totals.json"))]
        passes += bool(summaries)
        for number, summary in enumerate(summaries, start=1):
            # A repeated pass decides the same issues again; only the calls add up.
            last = number == len(summaries)
            totals.update({name: summary.get(name, 0) for name in SINGLE if last or name == "calls"})
            for name in GROUPS:
                if last or name == "tokens":
                    split[name].update(summary.get(name, {}))       # an older attempt lacks the newer counts
    return {"passes": passes, **{name: totals[name] for name in SINGLE},
            **{name: dict(sorted(counts.items())) for name, counts in split.items()}}


class ReachStep:
    """Both reachability steps with the review's settings: the calls of the program, then what is in no C++ function.

    ``open_sources`` runs before the first pass. With ``calls_settle=False`` no model is asked about calls, because a C++
    program is missing and no answer could set anything aside. A pass with ``free`` asks no model anything.
    ``not_reachable_is_proof`` and ``allow_files_not_built`` are those of ``[vetting]``.
    """

    def __init__(self, *, settings: Any, infer: Callable[..., Any], repository_root: Path, schemas: Any, shared: Any,
                 slots: Any, cache: Path, open_sources: Callable[[], tuple[Any, Callable[[], None]]],
                 pin: Callable[[Any], Any], calls_settle: bool = True, not_reachable_is_proof: bool = False,
                 allow_files_not_built: bool = False) -> None:
        from .reach_judgments import load_reach_judgment_guidance
        from .reach_missing_facts import MissingFacts
        from .reach_outside_code import load_outside_code_guidance

        self._shared, self._open, self._cache = shared, open_sources, cache
        judging, retry = settings.reach_judgments, settings.retry
        self._calls = {"settings": replace(judging, enabled=judging.enabled and calls_settle),
                       "guidance": load_reach_judgment_guidance(repository_root), "allow_files_not_built": allow_files_not_built}
        self._outside = {"settings": judging, "guidance": load_outside_code_guidance(repository_root)}
        for step in (self._calls, self._outside):
            pin(step["guidance"])
        self._turn = {
            "infer": infer, "schemas": schemas, "slots": slots, "shared": shared,
            "profile": settings.models[judging.model_profile], "max_attempts": retry.max_attempts,
            "backoff_seconds": retry.backoff_seconds, "retry_on_timeout": retry.retry_on_timeout,
            "retry_on_provider_error": retry.retry_on_provider_error}
        self._graphs, self._facts = VerifiedGraphs(), MissingFacts()        # for all passes of this process
        self._proof = not_reachable_is_proof
        self._sources: tuple[Any, Callable[[], None]] | None = None
        self._opening = threading.Lock()

    def _opened(self) -> Any:
        with self._opening:
            if self._sources is None:
                self._sources = self._open()
            return self._sources[0]

    def cited_code(self, path: str, first: int, last: int | None = None) -> Cited:
        """The functions that a cited line, or a range of them, belongs to. A fault of the machine is raised."""
        return self._opened().cited_code(path, first, last)

    def __call__(self, stores: Sequence[Path], items: Sequence[Mapping[str, Any]], output: Path,
                 stop: Stop | None = None, *, free: bool = False) -> Mapping[str, Any]:
        from .reach_judgments import judge_reachability
        from .reach_outside_code import judge_outside_code

        turn = {**self._turn, "sources": self._opened(), "not_reachable_is_proof": self._proof, "stop": stop}
        by_program, by_issue = ({**step, "settings": replace(step["settings"], enabled=False)} if free else step
                                for step in (self._calls, self._outside))
        by_calls = output.with_name(f"{output.stem}-calls.jsonl")
        with publication_scope_for_owner(self._shared):
            calls = judge_reachability(stores, items, by_calls, cache=self._cache, graphs=self._graphs, facts=self._facts,
                                       **by_program, **turn)
            if calls["stopped"] in _GONE and _unreached(calls):
                return {**calls, "items_without_a_function": 0, "outside": {}}
            outside = judge_outside_code(by_calls, items, output, **by_issue, **turn)
        return _together(calls, outside)

    def close(self) -> None:
        with self._opening:
            sources, self._sources = self._sources, None
        if sources is not None:
            sources[1]()


def open_issue_gate(job: Any, *, vetting: VettingSettings, stores: PublishedStores, parsed: bool, settings: Any,
                    infer: Callable[..., Any], repository_root: Path, schemas: Any, slots: Any,
                    open_sources: Callable[[], tuple[Any, Callable[[], None]]]) -> IssueGate:
    """The gate of a job's attempt with both reachability steps. ``settings`` are the review's, in every job."""
    from appsec_review.graph.settings import run_configuration
    from appsec_review.guidance.compose import pin_bundle
    from appsec_review.storage.shared import SharedArtifacts

    step = ReachStep(
        settings=settings, infer=infer, repository_root=repository_root, schemas=schemas,
        shared=SharedArtifacts.for_job(job), slots=slots, cache=Path(job.attempt_root) / "issue-gate" / "sweeps",
        open_sources=open_sources,
        pin=lambda guidance: pin_bundle(job.run_root, guidance.bundle, files={"prompt.md": guidance.text}),
        calls_settle=not stores.gaps, not_reachable_is_proof=vetting.not_reachable_is_proof,
        allow_files_not_built=vetting.allow_files_not_built)
    configured = run_configuration(job.run_root, job.resolved_config_sha256) if stores.gaps else None
    return IssueGate(job.attempt_root, vetting=vetting, stores=stores, judge=step, parsed=parsed, record=job.events.write,
                     close=step.close, store_job=store_job(configured), cited_code=step.cited_code)


def _together(calls: Mapping[str, Any], outside: Mapping[str, Any]) -> dict[str, Any]:
    """One summary for both steps. The second one decides, so the states are its own."""
    added = {name: calls[name] + outside[name] for name in (
        "calls", "reused_answers", "second_looks", "second_look_disagreements", "citations_not_found", "noes_not_about_the_path",
        "seconds")}
    split = {name: dict(Counter(calls[name]) + Counter(outside[name])) for name in (
        "kept_in_by_reason", "answers", "unanswered", "tokens")}
    return {
        **{name: calls[name] for name in ("items", "items_in_no_build", "in_no_build_by_reason", "places_without_a_function",
                                          "missing_facts")},
        **added, **split, "states": outside["states"],
        "items_without_a_function": outside["items_without_a_function"],
        "outside": {f"{kind}:{state}": count for kind, row in outside["kinds"].items() for state, count in row["states"].items()},
        "stopped": calls["stopped"] or outside["stopped"], "model_switch": calls["model_switch"] or outside["model_switch"]}
