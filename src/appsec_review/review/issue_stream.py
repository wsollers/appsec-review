"""The filtered issue stream: which potential issues are vetted and used by later stages.

Every potential issue from the SAST lanes and the review club is scored. An issue goes on when its severity reaches
``[vetting] severities`` and code that handles untrusted input can reach it. :func:`decide` holds that rule and
:func:`filtered_issues` is the only source of work for the stages after it. An issue that doesn't go on is set aside: it
keeps its score and place in the reports, and nothing says that it is false or safe. An issue that has no valid score
after all tries is held, because nobody knows whether it is worth its price; only one that is known to be exploited or
is about an open password or key goes on without a score. The reachability step only holds an issue whose file
tree-sitter has no usable output for, one in a C or C++ file that every analysed build records as not compiled (unless
it is known to be exploited) and, while ``[vetting] not_reachable_is_proof`` is off, one to which it found no route or
for which it lacks a named fact: that issue doesn't go on either, and nothing says that input can't get there. A missing
fact doesn't hold an issue whose weakness type does harm without any input; ``KEPT_WITHOUT_FACT`` marks it.
``docs/architecture/filtered-issue-stream.md`` describes the whole path.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
from enum import StrEnum
from itertools import groupby
from pathlib import Path
from typing import Any, NamedTuple

from appsec_review.config.vetting import SEVERITY_LEVELS, VettingSettings, parse_vetting, severity_level
from appsec_review.runtime.artifacts import Artifact, resolve_artifact_inputs
from appsec_review.storage import atomic_json, canonical_json
from appsec_review.storage.atomic import atomic_chunks
from appsec_review.storage.rows import read_document

from .independent_club import ids_beside_lanes, statement_text
from .issue_scores import BASES, INVALID, SCORED, PreVettingScore
from .models import IntegrityError
from .ship_block import SEVERITY_PROVIDER
from .without_input import MISSING_FACT_KEPT

RECORD_SCHEMA = "appsec-review/issue-gate-record/1"
SUMMARY_SCHEMA = "appsec-review/issue-gate/1"
RECORDS_FILE = "records.jsonl"
SUMMARY_FILE = "summary.json"
#: Takes a damaged row of the gate: where it is, and the issue that it names, empty if it names none.
Damaged = Callable[[str, str], None]
SCORES_FILE = "scores.json"
LANES = ("lead", "hunt", "club")
SAST_LANES = ("lead", "hunt")
SEVERITY_NOT_RATED = "severity not rated"
KEPT_FOR_TYPE = "rated below the setting, kept for its weakness type"
REACHABILITY_UNKNOWN = "reachability unknown"
REACHABLE_BY_MODEL = "reachable by model judgement"
KEPT_WITHOUT_FACT = "a named fact is missing, kept for its weakness type"
#: Where the records of leads without a package are written.
LEAD_SCOPE = "lead-triage"
#: The states of a reachability decision, and what each one decides.
REACHABILITY_STATES: Mapping[str, str] = {
    "reachable": "goes_on", "model_judged": "goes_on", "unknown": "goes_on",
    "not_reachable": "set_aside", "set_aside_by_model": "set_aside",
    "no_route_found": "held", "missing_fact": "held", "file_not_built": "held", "file_not_parsed": "held"}
REACHABILITY_DECISION_SCHEMA = "appsec-review/reachability-decision/1"
REACHABILITY_ANSWER_SCHEMA = "appsec-review/reachability-answer/1"
#: What :attr:`FilteredIssue.gate` says.
GATE_PASSED = "passed"
GATE_SET_ASIDE = "set_aside"
GATE_NO_RECORD = "no_record"
GATE_NOT_IN_THIS_RUN = "not_in_this_run"
#: What a decision's ``place`` says about a C or C++ place for which no analysed build has a function, if not ``file_not_built``:
#: a build has the file, or no store has a function or a gap for the path. Neither holds an issue.
NO_FUNCTION_THERE = "no_function_at_the_place"
NO_TRACE = "path_without_function_or_gap"


class Outcome(StrEnum):
    PASSED = "passed"
    BELOW_SEVERITY = "below_severity"
    NOT_SCORED = "not_scored"
    NOT_REACHABLE = "not_reachable"
    NO_INPUT_PATH = "set_aside_by_model"
    NO_ROUTE_FOUND = "no_route_found"
    MISSING_FACT = "missing_fact"
    FILE_NOT_BUILT = "file_not_built"
    FILE_NOT_PARSED = "file_not_parsed"


#: What the reports call an issue that was set aside.
LABELS: Mapping[Outcome, str] = {
    Outcome.BELOW_SEVERITY: "not vetted",
    Outcome.NOT_SCORED: "not scored (no valid rating after all tries)",
    Outcome.NOT_REACHABLE: "not reachable",
    Outcome.NO_INPUT_PATH: "no input path found (model-judged)",
    Outcome.NO_ROUTE_FOUND: "no route found, not ruled out",
    Outcome.MISSING_FACT: "no route found, not ruled out (missing fact)",
    Outcome.FILE_NOT_BUILT: "route not checked, the file is in no analysed build",
    Outcome.FILE_NOT_PARSED: "route not checked, tree-sitter has no usable output for the file",
}
#: What the reachability step only holds. It says nothing against the issue. ``NOT_SCORED`` is held before that step.
HELD = (Outcome.NO_ROUTE_FOUND, Outcome.MISSING_FACT, Outcome.FILE_NOT_BUILT, Outcome.FILE_NOT_PARSED)
#: How far an issue got before it was set aside.
PROGRESS = {Outcome.BELOW_SEVERITY: 0, Outcome.NOT_SCORED: 1, Outcome.NOT_REACHABLE: 2, Outcome.NO_INPUT_PATH: 3,
            Outcome.NO_ROUTE_FOUND: 4, Outcome.MISSING_FACT: 5, Outcome.FILE_NOT_BUILT: 6, Outcome.FILE_NOT_PARSED: 7,
            Outcome.PASSED: 8}
#: Which of several copies of a claim stands for all of them before the review is done: one that goes on, then one that
#: nobody has scored, then a held one. A low rating never stands for a copy that is still open.
COPY_ORDER: Mapping[Outcome, int] = {
    Outcome.PASSED: 0, Outcome.NOT_SCORED: 1, **dict.fromkeys(HELD, 2), Outcome.NO_INPUT_PATH: 3,
    Outcome.NOT_REACHABLE: 4, Outcome.BELOW_SEVERITY: 5}


def without_use(vetting: VettingSettings) -> frozenset[str]:
    """The outcomes that can't come up with this setting."""
    return frozenset((*((Outcome.NO_ROUTE_FOUND, Outcome.MISSING_FACT) if vetting.not_reachable_is_proof else
                        (Outcome.NOT_REACHABLE,)), *(() if vetting.rates else (Outcome.NOT_SCORED,)),
                      *((Outcome.FILE_NOT_BUILT,) if vetting.allow_files_not_built else ())))


# ------------------------------------------------------------------------------------------------
# What is known about an issue


@dataclass(frozen=True, slots=True)
class Rating:
    """The severity range of an issue. An end that names no severity is None; without both it isn't rated.

    ``basis`` is ``model``, or ``cvss`` for a published CVSS score that no model judged. ``lines`` are the source
    lines (``path:line``) that the model named for its rating. ``cause`` is a short code for why there is no rating, and
    ``reported`` the severity that the tool gave its lead. That is only shown, it isn't a rating.

    ``critical_type`` is the usually critical weakness type of an issue that a model rated below the setting.
    ``goes_on``: vetted all the same, for that type, because a rule admits the lead whatever its severity, or without a
    rating because the issue is known to be exploited or about an open password or key (``issue_gate.ScoredIssue``).
    """

    floor: str | None = None
    ceiling: str | None = None
    model: str = ""
    reason: str = ""
    lines: tuple[str, ...] = ()
    basis: str = "model"
    critical_type: str | None = None
    goes_on: bool = False
    cause: str | None = None
    reported: str | None = None

    @classmethod
    def from_score(cls, score: PreVettingScore) -> Rating:
        """The rating that a score gives. ``reaches`` then says what ``issue_scores.in_scope`` says of the score."""
        scored = score.status == SCORED
        return cls(
            floor=score.floor if scored else None, ceiling=score.ceiling if scored else None, model=score.model or "",
            reason=score.reason, lines=score.lines, basis=score.basis, cause=score.cause,
            critical_type=score.critical_type if scored else None, goes_on=score.goes_on)

    def __post_init__(self) -> None:
        object.__setattr__(self, "floor", severity_level(self.floor))
        object.__setattr__(self, "ceiling", severity_level(self.ceiling))
        object.__setattr__(self, "reported", severity_level(self.reported))
        object.__setattr__(self, "lines", tuple(self.lines))
        if self.basis not in BASES:
            raise ValueError(f"unknown basis of a rating: {self.basis!r}")

    @property
    def rated(self) -> bool:
        return bool(self.floor or self.ceiling)

    @property
    def missing_because(self) -> str | None:
        """The cause code of an issue without a rating, None for a rated one."""
        return None if self.rated else self.cause or INVALID

    @property
    def upper(self) -> str | None:
        """The most severe level the issue may have."""
        levels = [level for level in (self.floor, self.ceiling) if level]
        return min(levels, key=SEVERITY_LEVELS.index) if levels else None

    @property
    def text(self) -> str:
        ends = list(dict.fromkeys(level for level in (self.floor, self.ceiling) if level))
        return " to ".join(ends) or "not rated"

    def reaches(self, vetting: VettingSettings) -> bool:
        """Whether severity lets the issue go on: its range reaches the setting, its weakness type keeps it, or it has no
        range. An issue without one waits all the same (``lacks_score``)."""
        return self.goes_on or vetting.admits(self.floor, self.ceiling)

    def kept_for_type(self, vetting: VettingSettings) -> bool:
        """Whether only the weakness type keeps the issue in vetting."""
        return self.goes_on and self.critical_type is not None and not vetting.admits(self.floor, self.ceiling)

    def view(self) -> dict[str, Any]:
        return {"floor": self.floor, "ceiling": self.ceiling, "model": self.model, "reason": self.reason,
                "lines": list(self.lines), "basis": self.basis, "critical_type": self.critical_type,
                "goes_on": self.goes_on, "cause": self.cause, "reported": self.reported}


NOT_RATED = Rating()


@dataclass(frozen=True, slots=True)
class Reachability:
    """Whether code that handles untrusted input leads to the issue: one decision of the reachability step.

    ``state`` keeps what the code shows apart from what a model judged. ``judgments`` are the model's questions
    that the state rests on and ``open`` those without an answer. ``path`` runs from the input to the issue, in
    ``build``; for ``unknown`` it is the best chain that was found. The ``reasons`` of ``missing_fact`` are the names
    of the facts (``reachability.unknowns.FACTS``). ``place`` says what the builds know about a C or C++ place for which
    none has a function.
    """

    state: str
    basis: str = ""
    reasons: tuple[str, ...] = ()
    judgments: tuple[str, ...] = ()
    open: tuple[Mapping[str, Any], ...] = ()
    path: tuple[Mapping[str, Any], ...] = ()
    root: Mapping[str, Any] | None = None
    program_sha256: tuple[str, ...] = ()
    build: str = ""
    reachable_in: tuple[str, ...] = ()
    possible_edges: int = 0
    assumed_returns: int = 0
    place: str = ""

    def __post_init__(self) -> None:
        if self.state not in REACHABILITY_STATES:
            raise ValueError(f"unknown reachability state: {self.state!r}")

    @classmethod
    def from_decision(cls, row: Mapping[str, Any] | None) -> Reachability:
        """The record of one decision row. A missing row, or one that can't be read, is unknown and says so."""
        if row is None:
            return cls("unknown", reasons=("no_decision",))
        try:
            answer = row["answer"]
            if (row["schema"], answer["schema"]) != (REACHABILITY_DECISION_SCHEMA, REACHABILITY_ANSWER_SCHEMA):
                raise ValueError("another format")
            if REACHABILITY_STATES[row["state"]] != row["decision"]:
                raise ValueError("the decision contradicts the state")
            return cls(
                state=row["state"], basis=row["basis"] or "", reasons=tuple(row["reasons"]),
                judgments=tuple(row["judgments"]), open=tuple(dict(item) for item in row["open"]),
                program_sha256=tuple(sorted({item["program_sha256"] for item in answer["builds"]})),
                reachable_in=tuple(answer["reachable_in"]), place=row.get("place") or "", **_best_path(answer))
        except (AttributeError, KeyError, TypeError, ValueError):
            return cls("unknown", reasons=("decision_unreadable",))

    def view(self) -> dict[str, Any]:
        return {"state": self.state, "basis": self.basis, "reasons": list(self.reasons),
                "judgments": list(self.judgments), "open": [dict(item) for item in self.open],
                "path": [dict(step) for step in self.path], "root": self.root,
                "program_sha256": list(self.program_sha256), "build": self.build,
                "reachable_in": list(self.reachable_in), "possible_edges": self.possible_edges,
                "assumed_returns": self.assumed_returns, **({"place": self.place} if self.place else {})}

    @classmethod
    def from_view(cls, view: Mapping[str, Any]) -> Reachability:
        return cls(**{key: tuple(value) if isinstance(value, list) else value for key, value in view.items()})


_STEP = ("path", "line", "name", "edge", "certain", "judged", "via", "call_path", "call_line")


def _best_path(answer: Mapping[str, Any]) -> dict[str, Any]:
    """The path of the build that decided the answer, in the order in which the core prefers one to another."""
    builds = [item for item in answer["builds"] if item["result"] == answer["result"]] or answer["builds"]
    if not builds:
        return {}
    build = min(builds, key=lambda item: (
        item["basis"] != "data_flow", not item["path"], item["assumed_returns"], item["possible_edges"],
        len(item["path"] or ())))
    return {"path": tuple({key: step.get(key) for key in _STEP} for step in build["path"] or ()),
            "root": build["root"], "build": build["build"], "possible_edges": build["possible_edges"],
            "assumed_returns": build["assumed_returns"]}


@dataclass(frozen=True, slots=True)
class IssueRecord:
    """What was decided about one potential issue. ``proposals`` is filled when the records are merged.

    ``issue_id`` is the claim id. A tool's lead that was set aside before it got a package never becomes a claim:
    it has its own id and no ``package_id``. ``leads`` names the tool leads that a claim is about.

    ``locations`` are the finder's. ``places`` are those at which reachability was judged: who named each one (``from``), its
    function, state, reasons and judgments. ``places_note`` says why the lines of the rating aren't among them. Both are
    empty in older records and when no place was judged.
    """

    issue_id: str
    lane: str
    package_id: str
    weaknesses: tuple[str, ...]
    statement: str
    locations: tuple[Mapping[str, Any], ...]
    rating: Rating
    reachability: Reachability | None
    outcome: Outcome
    marks: tuple[str, ...] = ()
    tools: tuple[str, ...] = ()
    leads: tuple[str, ...] = ()
    proposals: tuple[Mapping[str, Any], ...] = ()
    places: tuple[Mapping[str, Any], ...] = ()
    places_note: str = ""

    @property
    def label(self) -> str:
        label = LABELS.get(self.outcome, "")
        if self.outcome is Outcome.MISSING_FACT and self.reachability:
            facts = ", ".join(name.replace("_", " ") for name in self.reachability.reasons)
            label = f"{LABELS[Outcome.NO_ROUTE_FOUND]} (missing fact: {facts})"
        return label

    @property
    def goes_on(self) -> bool:
        """Whether it is vetted."""
        return self.outcome is Outcome.PASSED

    @property
    def is_lead(self) -> bool:
        """A tool's lead without a package, not a claim."""
        return not self.package_id

    @property
    def lanes(self) -> tuple[str, ...]:
        """Every lane that proposed the issue."""
        found = {item["lane"] for item in self.proposals} | {self.lane}
        return tuple(lane for lane in LANES if lane in found)

    def view(self) -> dict[str, Any]:
        return {
            "schema": RECORD_SCHEMA, "issue_id": self.issue_id, "lane": self.lane, "package_id": self.package_id,
            "weaknesses": list(self.weaknesses), "statement": self.statement,
            "locations": [dict(item) for item in self.locations], "rating": self.rating.view(),
            "reachability": self.reachability.view() if self.reachability else None,
            "outcome": self.outcome.value, "marks": list(self.marks),
            "tools": list(self.tools), "leads": list(self.leads),
            "proposals": [dict(item) for item in self.proposals],
            **({"places": [dict(item) for item in self.places]} if self.places else {}),
            **({"places_note": self.places_note} if self.places_note else {})}

    @classmethod
    def from_view(cls, row: Mapping[str, Any]) -> IssueRecord:
        if row.get("schema") != RECORD_SCHEMA:
            raise ValueError(f"not an issue gate record: {row.get('schema')!r}")
        return cls(
            issue_id=row["issue_id"], lane=row["lane"], package_id=row["package_id"],
            weaknesses=tuple(row["weaknesses"]), statement=row["statement"], locations=tuple(row["locations"]),
            rating=Rating(**row["rating"]),
            reachability=None if row["reachability"] is None else Reachability.from_view(row["reachability"]),
            outcome=Outcome(row["outcome"]), marks=tuple(row["marks"]), tools=tuple(row["tools"]),
            leads=tuple(row["leads"]), proposals=tuple(row["proposals"]), places=tuple(row.get("places", ())),
            places_note=row.get("places_note", ""))


# ------------------------------------------------------------------------------------------------
# The rule


def lacks_score(rating: Rating, vetting: VettingSettings) -> bool:
    """Whether the issue waits because it got no valid score although a score decides what is vetted."""
    return vetting.rates and not rating.rated and not rating.goes_on


def decide(*, issue_id: str, lane: str, package_id: str, weaknesses: Iterable[str], statement: str,
           locations: Iterable[Mapping[str, Any]], rating: Rating, reachability: Reachability | None = None,
           tools: Iterable[str] = (), leads: Iterable[str] = (), vetting: VettingSettings,
           places: Iterable[Mapping[str, Any]] = (), places_note: str = "") -> IssueRecord:
    """Whether an issue goes on. This is the only place with the rule.

    Severity decides first, then the reachability step. An issue without a severity score waits, unless its rating says
    that it goes on; then it has a mark. An issue whose reachability isn't known goes on with a mark, unless the
    reachability step holds it.
    """
    if lane not in LANES:
        raise ValueError(f"unknown lane: {lane!r}")
    if not package_id and lane != "lead":
        raise ValueError(f"a {lane} issue needs a package")
    marks = [] if rating.rated else [SEVERITY_NOT_RATED]
    if not rating.reaches(vetting):
        outcome = Outcome.BELOW_SEVERITY
    elif lacks_score(rating, vetting):
        outcome = Outcome.NOT_SCORED
    else:
        state = reachability.state if reachability else "unknown"
        outcome = Outcome.PASSED if REACHABILITY_STATES[state] == "goes_on" else Outcome(state)
        marks += [KEPT_FOR_TYPE] if rating.kept_for_type(vetting) else []
        marks += [mark for of, mark in (("model_judged", REACHABLE_BY_MODEL), ("unknown", REACHABILITY_UNKNOWN))
                  if of == state]
        marks += [KEPT_WITHOUT_FACT] if state == "unknown" and reachability and MISSING_FACT_KEPT in reachability.reasons else []
    return IssueRecord(
        issue_id=issue_id, lane=lane, package_id=package_id, weaknesses=tuple(weaknesses), statement=statement,
        locations=tuple({"path": item.get("path"), "start_line": item.get("start_line"),
                         "end_line": item.get("end_line"), "function": item.get("function")} for item in locations),
        rating=rating, reachability=reachability, outcome=outcome, marks=tuple(marks),
        tools=tuple(sorted(set(tools))), leads=tuple(sorted(set(leads))), places=tuple(places), places_note=places_note)


# ------------------------------------------------------------------------------------------------
# Writing: rows per package while the lanes run, merged once when the review is published


def _rows_root(attempt_root: Path) -> Path:
    return Path(attempt_root) / "issue-gate" / "rows"


def start_records(attempt_root: Path) -> None:
    """Show that the gate runs in this attempt, also if no issue ever comes."""
    _rows_root(attempt_root).mkdir(parents=True, exist_ok=True)


def _scope_file(scope: str) -> str:
    return f"{hashlib.sha256(scope.encode()).hexdigest()[:32]}.jsonl"


def lead_rows_file(attempt_root: Path) -> Path:
    """Where the rows of the leads without a package are written."""
    return _rows_root(attempt_root) / "lead" / _scope_file(LEAD_SCOPE)


class IssueGateWriter:
    """Appends the records of one lane, one file per scope, from any number of threads and processes.

    The scope is the package, or ``LEAD_SCOPE`` for leads without one. Work that is split further, and can be
    repeated in parts, names its own scopes.
    """

    def __init__(self, attempt_root: Path, lane: str) -> None:
        if lane not in LANES:
            raise ValueError(f"unknown lane: {lane!r}")
        self.lane = lane
        self._root = _rows_root(attempt_root) / lane
        self._root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _path(self, scope: str) -> Path:
        return self._root / _scope_file(scope)

    def start(self, scope: str) -> None:
        """Drop what an earlier try at this scope wrote."""
        self._path(scope).unlink(missing_ok=True)

    def add(self, record: IssueRecord, scope: str = "") -> IssueRecord:
        if record.lane != self.lane:
            raise ValueError(f"a {record.lane} record doesn't belong to the {self.lane} lane")
        with self._lock, self._path(scope or record.package_id or LEAD_SCOPE).open("ab", buffering=0) as stream:
            stream.write(canonical_json(record.view()))
        return record


class LaneClaim(NamedTuple):
    statement: str
    lanes: tuple[str, ...]


def lane_claims(attempt_root: Path, claims: Mapping[str, Any]) -> dict[str, LaneClaim]:
    """The claims of the review lanes by their id. ``claims`` are the ledger's, which has none that the gate set aside.

    Those come from the gate's rows. If several packages propose one, the first of the lead lane has its words.
    """
    first: dict[str, tuple[int, str, str]] = {}
    lanes: dict[str, set[str]] = {}
    for record, _line in _written_rows(_rows_root(attempt_root), SAST_LANES):
        if not record.is_lead and record.issue_id not in claims:
            order = SAST_LANES.index(record.lane), record.package_id, record.statement
            first[record.issue_id] = min(order, first.get(record.issue_id, order))
            lanes.setdefault(record.issue_id, set()).add(record.lane)
    found = {claim_id: LaneClaim(order[-1], tuple(sorted(lanes[claim_id]))) for claim_id, order in first.items()}
    for claim_id, view in claims.items():
        found[claim_id] = LaneClaim(view.claim.statement, tuple(sorted(
            {lane.value for lane in view.origin_lanes or (view.claim.lane,)})))
    return found


def _rows_beside_lanes(attempt_root: Path, claims: Mapping[str, Any] | None) -> Iterator[tuple[IssueRecord, bytes]]:
    """Every row, the club's with the id that its statement has next to the lanes' claims."""
    own_id = ids_beside_lanes({claim_id: item.statement for claim_id, item in lane_claims(attempt_root, claims or {}).items()})
    for record, line in _written_rows(_rows_root(attempt_root)):
        if record.lane not in SAST_LANES and (issue_id := own_id(record.issue_id, record.statement)) != record.issue_id:
            record = replace(record, issue_id=issue_id)
            line = canonical_json(record.view())
        yield record, line


def _merged(issue_id: str, group: list[IssueRecord]) -> IssueRecord:
    """The one record of an issue. It goes on if any proposal of it does; a claim goes before a lead it names."""
    def order(record: IssueRecord) -> tuple[Any, ...]:
        upper = record.rating.upper
        return (record.is_lead, -PROGRESS[record.outcome], upper is None,
                SEVERITY_LEVELS.index(upper) if upper else 0, REACHABILITY_UNKNOWN in record.marks,
                KEPT_WITHOUT_FACT in record.marks, REACHABLE_BY_MODEL in record.marks, LANES.index(record.lane),
                record.package_id)
    named = {lead for item in group for lead in item.leads} | {item.issue_id for item in group if item.is_lead}
    best = min(group, key=order)
    words = statement_text(best.statement)
    if best.outcome is Outcome.BELOW_SEVERITY:
        # The worst rating is shown, but a usually critical type may be on another one.
        usual = next((item.rating.critical_type for item in (best, *group) if item.rating.critical_type), None)
        best = replace(best, rating=replace(best.rating, critical_type=usual))
    return replace(
        best, issue_id=issue_id, tools=tuple(sorted({tool for item in group for tool in item.tools})),
        leads=tuple(sorted(named - {issue_id})), proposals=tuple(
            {"lane": item.lane, "package_id": item.package_id, "outcome": item.outcome.value,
             # Lanes give one id to different statements about a place. The issue has the words and rating of only one.
             **({} if item.is_lead or statement_text(item.statement) == words else
                {"statement": item.statement, "rating": item.rating.view()})} for item in group))


class _Counts:
    """One set of totals. An issue counts once, with the outcome it has after the merge."""

    def __init__(self) -> None:
        self.held: dict[str, Counter[str]] = {outcome.value: Counter() for outcome in HELD}
        self.facts: Counter[str] = Counter()
        self.outcomes: Counter[str] = Counter()
        self.marks: Counter[str] = Counter()
        self.severity: Counter[str] = Counter()
        self.from_cvss = 0
        self.usually_critical: Counter[str] = Counter()
        self.not_scored: Counter[str] = Counter()
        self.reached: Counter[str] = Counter()
        self.basis: Counter[str] = Counter()
        self.reasons: Counter[str] = Counter()
        self.open: Counter[str] = Counter()
        self.places: Counter[str] = Counter()

    def add(self, record: IssueRecord) -> None:
        self.outcomes[record.outcome.value] += 1
        if record.outcome is Outcome.PASSED:
            self.marks.update(record.marks)
        self.severity[record.rating.upper or "not_rated"] += 1
        self.from_cvss += record.rating.rated and record.rating.basis == "cvss"
        if record.outcome is Outcome.BELOW_SEVERITY:
            if record.rating.critical_type:
                self.usually_critical[record.rating.critical_type] += 1
            return
        if record.outcome is Outcome.NOT_SCORED:
            self.not_scored[record.rating.reported or "not_rated"] += 1
            return
        reached = record.reachability or Reachability.from_decision(None)
        self.reached[reached.state] += 1
        self.places.update([reached.place] if reached.place else ())
        if reached.basis:
            self.basis[reached.basis] += 1
        if reached.state == "unknown":
            self.reasons.update(reached.reasons)
            self.open.update(str(item.get("status")) for item in reached.open)
        if record.outcome in HELD:
            self.held[record.outcome.value][record.rating.upper or "not_rated"] += 1
            self.facts.update(reached.reasons if record.outcome is Outcome.MISSING_FACT else ())

    def view(self, unused: Collection[str]) -> dict[str, Any]:
        """``unused`` outcomes can't come up in this review and aren't named."""
        total, below = sum(self.outcomes.values()), self.outcomes[Outcome.BELOW_SEVERITY]
        rated = total - below - self.outcomes[Outcome.NOT_SCORED]
        # Held for a missing score, by the severity that the tool reported.
        not_scored = {} if Outcome.NOT_SCORED.value in unused else {
            Outcome.NOT_SCORED.value: self.outcomes[Outcome.NOT_SCORED],
            "not_scored_by_reported": {level: self.not_scored[level] for level in (*SEVERITY_LEVELS, "not_rated")}}
        held = {name: {level: counts[level] for level in (*SEVERITY_LEVELS, "not_rated")}
                for name, counts in self.held.items() if name not in unused}
        return {
            "in": total, **{outcome.value: self.outcomes[outcome] for outcome in Outcome if outcome.value not in unused},
            "marks": {mark: self.marks[mark] for mark in (
                SEVERITY_NOT_RATED, KEPT_FOR_TYPE, REACHABLE_BY_MODEL, REACHABILITY_UNKNOWN, KEPT_WITHOUT_FACT)},
            "steps": {
                "severity": {"in": total, "passed": rated, Outcome.BELOW_SEVERITY.value: below, **not_scored,
                             "by_severity": {level: self.severity[level]
                                             for level in (*SEVERITY_LEVELS, "not_rated")},
                             "from_cvss": self.from_cvss,
                             # Set aside by a model's rating although their weakness type is usually critical.
                             "usually_critical": dict(sorted(self.usually_critical.items()))},
                "reachability": {"in": rated,
                                 **{state: self.reached[state] for state in REACHABILITY_STATES if state not in unused},
                                 "basis": dict(sorted(self.basis.items())),
                                 "unknown_because": dict(sorted(self.reasons.items())),
                                 "open_questions": dict(sorted(self.open.items())),
                                 # In a C or C++ file, where no analysed build has a function. Only ``file_not_built`` can hold.
                                 "without_a_function": dict(sorted(self.places.items())),
                                 # Not vetted and not ruled out, by the worst severity each issue may have. An issue counts
                                 # for each of its missing facts.
                                 "held": held, **({} if Outcome.MISSING_FACT.value in unused else
                                                   {"missing_facts": dict(sorted(self.facts.items()))})}}}


def _limits_file(attempt_root: Path) -> Path:
    return Path(attempt_root) / "issue-gate" / "reachability-limits.json"


def record_reachability_limits(attempt_root: Path, limits: Iterable[str]) -> None:
    """Keep for the summary why reachability can't set issues aside in this attempt."""
    _limits_file(attempt_root).parent.mkdir(parents=True, exist_ok=True)
    atomic_json(_limits_file(attempt_root), list(limits))


def merge_records(attempt_root: Path, out_dir: Path, *, vetting: VettingSettings, vetted: Iterable[str] = (),
                  weakness_titles: Mapping[str, str] | None = None,
                  claims: Mapping[str, Any] | None = None) -> dict[str, Any] | None:
    """Write ``records.jsonl`` (one row per issue, sorted by its id) and ``summary.json``; returns the summary.

    A lead without a package has a row only if it was set aside: the claims of the others have their own. If a
    claim names such a lead, both are one issue with the claim's id. ``lead_scoring`` counts all of these leads.
    ``vetted`` are the findings that vetting supported or confirmed; those without a row are in
    ``vetted_without_record``. None, and no files, if the gate didn't run in this attempt. ``weakness_titles`` are
    the names of the CWE catalog; the summary keeps those that the issues use. ``claims`` are the ledger's: a club
    statement that has the id of one and says something else is an issue of its own (:func:`ids_beside_lanes`).
    """
    rows = _rows_root(attempt_root)
    without_record = set(vetted)
    if not rows.is_dir():
        return None
    # The database only sorts and joins; it never holds more than one issue in memory.
    database = rows.parent / "merge.sqlite"
    database.unlink(missing_ok=True)
    connection = sqlite3.connect(database, isolation_level=None)
    try:
        connection.execute("PRAGMA journal_mode=OFF")
        connection.execute("PRAGMA synchronous=OFF")
        # ``row`` keeps every record of an issue, also two of one package: the best of them decides.
        connection.execute("CREATE TABLE issue (issue_id TEXT, lane TEXT, package_id TEXT, lead_id TEXT, row INTEGER, "
                           "record BLOB, PRIMARY KEY (issue_id, lane, package_id, lead_id, row)) WITHOUT ROWID")
        connection.execute("CREATE TABLE named (lead_id TEXT, claim_id TEXT, PRIMARY KEY (lead_id, claim_id)) "
                           "WITHOUT ROWID")
        connection.execute("BEGIN")
        for row, (record, line) in enumerate(_rows_beside_lanes(attempt_root, claims)):
            connection.execute("INSERT INTO issue VALUES (?, ?, ?, ?, ?, ?)", (
                record.issue_id, record.lane, record.package_id, record.issue_id if record.is_lead else "", row, line))
            connection.executemany("INSERT OR IGNORE INTO named VALUES (?, ?)", (
                (lead, record.issue_id) for lead in record.leads))
        connection.execute("UPDATE issue SET issue_id = (SELECT MIN(claim_id) FROM named WHERE lead_id = issue.lead_id)"
                           " WHERE lead_id != '' AND lead_id IN (SELECT lead_id FROM named)")
        connection.execute("COMMIT")
        counts = {name: _Counts() for name in (*LANES, "sast", "total", "lead_scoring")}
        proposals: Counter[str] = Counter()
        weaknesses: set[str] = set()

        def merged_rows() -> Iterator[bytes]:
            stored = connection.execute(
                "SELECT issue_id, record FROM issue ORDER BY issue_id, lane, package_id, lead_id, row")
            for issue_id, group in groupby(stored, key=lambda row: row[0]):
                found = [IssueRecord.from_view(json.loads(row[1])) for row in group]
                for item in found:
                    if item.is_lead:
                        counts["lead_scoring"].add(item)
                found = [item for item in found if not item.is_lead or item.outcome is not Outcome.PASSED]
                if not found:
                    continue
                record = _merged(issue_id, found)
                without_record.discard(issue_id)
                names = {*record.lanes, "total", *(("sast",) if set(record.lanes) & set(SAST_LANES) else ())}
                for name in names:
                    counts[name].add(record)
                proposals["in"] += len(record.proposals)
                weaknesses.update(record.weaknesses)
                if record.outcome is Outcome.PASSED:
                    proposals["set_aside_but_passed_elsewhere"] += sum(
                        item["outcome"] != Outcome.PASSED for item in record.proposals)
                yield canonical_json(record.view())

        atomic_chunks(Path(out_dir) / RECORDS_FILE, merged_rows())
    finally:
        connection.close()
        database.unlink(missing_ok=True)
    # Another run's answers may still name what this setting rules out: then it is counted everywhere.
    unused = {name for name in without_use(vetting)
              if not any(found.outcomes[name] or found.reached[name] for found in counts.values())}
    views = {name: found.view(unused) for name, found in counts.items()}
    summary = {
        "schema": SUMMARY_SCHEMA, **vetting.view(),
        "labels": {key.value: text for key, text in LABELS.items() if key.value not in unused},
        "reachability_limits": _limits(attempt_root, counts["total"]),
        "lanes": {lane: views[lane] for lane in LANES}, "sast": views["sast"], "total": views["total"],
        "lead_scoring": views["lead_scoring"]["steps"]["severity"],
        "proposals": {key: proposals[key] for key in ("in", "set_aside_but_passed_elsewhere")},
        "vetted_without_record": sorted(without_record),
        "weakness_titles": {cwe: title for cwe, title in sorted((weakness_titles or {}).items()) if cwe in weaknesses}}
    atomic_json(Path(out_dir) / SUMMARY_FILE, summary)
    return summary


def _limits(attempt_root: Path, total: _Counts) -> list[str]:
    limits = _limits_file(attempt_root)
    found = json.loads(limits.read_bytes()) if limits.is_file() else []
    for outcome, one, more in (
            (Outcome.FILE_NOT_BUILT, "its file is in no analysed build", "their files are in no analysed build"),
            (Outcome.FILE_NOT_PARSED, "tree-sitter has no usable output for its file",
             "tree-sitter has no usable output for their files")):
        if count := total.outcomes[outcome]:
            found.append(f"{count} issue is held because {one}" if count == 1 else f"{count} issues are held because {more}")
    if count := total.places[NO_TRACE]:
        found.append(f"no program store has a function or a gap for the C or C++ file of {count} issue{'s' * (count > 1)}, which "
                     "isn't held for that: the file was compiled but has no function, or no store has seen its path")
    return found


def _sound_record(line: bytes, where: str, damaged: Damaged) -> IssueRecord | None:
    """The record of a line for a view that has to go on without a damaged one, which it reports to ``damaged``."""
    row: Any = None
    try:
        row = json.loads(line)
        record = IssueRecord.from_view(row)
        if record.lane not in LANES or not all(
                isinstance(text, str) for text in (record.issue_id, record.package_id, record.statement)):
            raise ValueError("a field of the record is damaged")
        return record
    except (AttributeError, KeyError, TypeError, ValueError):
        named = row.get("issue_id") if isinstance(row, Mapping) else None
        damaged(where, named if isinstance(named, str) else "")
        return None


def _written_rows(rows: Path, lanes: Iterable[str] = LANES, *, live: bool = False,
                  damaged: Damaged | None = None) -> Iterator[tuple[IssueRecord, bytes]]:
    """``live``: the lanes still write. A last line without its end isn't there yet, and a lane that starts again removes its files.

    A damaged row is an integrity error, unless the caller takes it with ``damaged``.
    """
    for lane in lanes:
        for path in sorted((rows / lane).glob("*.jsonl")):
            try:
                opened = path.open("rb")
            except FileNotFoundError:
                if live:
                    continue
                raise
            with opened as stream:
                for number, line in enumerate(stream, start=1):
                    if live and not line.endswith(b"\n"):
                        continue
                    if damaged is not None:
                        if (sound := _sound_record(line, f"row {number} of {lane}/{path.name}", damaged)) is not None:
                            yield sound, line
                        continue
                    try:
                        record = IssueRecord.from_view(json.loads(line))
                    except (KeyError, TypeError, ValueError) as exc:
                        raise IntegrityError(f"issue gate row {path.name}:{number} is damaged: {exc}") from exc
                    yield record, line


def rows_so_far(attempts: Iterable[Path], *, damaged: Damaged | None = None) -> list[IssueRecord]:
    """The issues in the rows of the review's and the club's running attempt, for views of a review that isn't done.

    A club claim gets the id that its statement has next to the lanes' claims so far.
    """
    rows = [record for root in attempts for record, _line in _written_rows(_rows_root(root), live=True, damaged=damaged)]
    own_id = ids_beside_lanes({item.issue_id: item.statement for item in rows if item.lane in SAST_LANES and not item.is_lead})
    groups: dict[str, list[IssueRecord]] = {}
    for record in rows:
        issue_id = record.issue_id if record.lane in SAST_LANES else own_id(record.issue_id, record.statement)
        groups.setdefault(issue_id, []).append(record)
    return [_merged(issue_id, group) for issue_id, group in sorted(groups.items())]


def gate_decisions(attempt_root: Path, claims: Mapping[str, Any] | None = None) -> dict[str, bool]:
    """Whether each issue goes on, read while the records aren't merged yet.

    An issue goes on when one of its proposals passed. One that isn't in the result has no record in this attempt.
    ``claims`` are the ledger's, as in :func:`merge_records`.
    """
    if not _rows_root(attempt_root).is_dir():
        raise IntegrityError(f"the issue gate has no records in {Path(attempt_root).name}: nothing says which issues go on")
    decisions: dict[str, bool] = {}
    for record, _line in _rows_beside_lanes(attempt_root, claims):
        if not record.is_lead:
            decisions[record.issue_id] = decisions.get(record.issue_id, False) or record.goes_on
    return decisions


def claim_ratings(attempt_root: Path) -> dict[tuple[str, str, str], Rating]:
    """The rating of each claim of both lanes, or why it has none, by lane, package and id, once the lanes are done.

    A claim counts once for each package that proposed it, as when it was rated. The club may still be writing its rows,
    so they aren't read.
    """
    return {(record.lane, record.package_id, record.issue_id): record.rating
            for record, _line in _written_rows(_rows_root(attempt_root), SAST_LANES) if not record.is_lead}


# ------------------------------------------------------------------------------------------------
# Reading


@dataclass(frozen=True, slots=True)
class FindingRef:
    finding_package_id: str
    path: str
    sha256: str


@dataclass(frozen=True, slots=True)
class FilteredIssue:
    """One vetted issue. An issue of both cohorts has a row in each, with that cohort's state and severity."""

    issue_id: str
    source: str                         # "sast" or "club"
    state: str
    claim: Mapping[str, Any]
    final: Rating | None                # the score after vetting, None if it wasn't scored again
    finding: FindingRef | None
    club: Mapping[str, Any] | None      # the promoted club finding, or else the checked proposition
    gate: str
    record: IssueRecord | None          # the gate's record
    goes_on: bool

    @property
    def severity(self) -> Rating:
        """The score that counts: after vetting, or else before it."""
        return self.final or (self.record.rating if self.record else NOT_RATED)

    @property
    def marks(self) -> tuple[str, ...]:
        rated = () if self.severity.rated else (SEVERITY_NOT_RATED,)
        return (*rated, *(mark for mark in (self.record.marks if self.record else ()) if mark != SEVERITY_NOT_RATED))


def final_ratings(scores: Iterable[Mapping[str, Any]]) -> dict[str, Rating]:
    """The severity of each claim from the rows of ``scores.json``."""
    chosen: dict[str, tuple[tuple[bool, str], Rating]] = {}
    for row in scores:
        order = row.get("provider") != SEVERITY_PROVIDER, str(row.get("score_id"))
        claim_id = str(row["claim_id"])
        if claim_id not in chosen or order < chosen[claim_id][0]:
            chosen[claim_id] = order, _range(row.get("technical_severity"), row.get("severity_assessment"),
                                             str(row.get("provider") or ""))
    return {claim_id: rating for claim_id, (_order, rating) in chosen.items()}


def _range(rating: Any, assessment: Any, model: str) -> Rating:
    if severity_level(rating):
        return Rating(rating, rating, model)
    ends = assessment if isinstance(assessment, Mapping) else {}
    return Rating(ends.get("severity_floor"), ends.get("severity_ceiling"), model)


def frozen_vetting(run_root: Path) -> VettingSettings:
    """The setting that the accepted review of a run used. A run from before a setting filtered nothing by it."""
    from appsec_review.graph.settings import run_configuration
    from appsec_review.jobs.artifacts import SCORES_AND_FINDINGS

    accepted = artifact_files(run_root, SCORES_AND_FINDINGS)
    claim = accepted[SCORES_FILE].parents[2] / "claim.json" if SCORES_FILE in accepted else None
    revision = json.loads(claim.read_bytes()).get("resolved_config_sha256") if claim and claim.is_file() else None
    document = run_configuration(Path(run_root), revision) or {}
    return parse_vetting({"severities": SEVERITY_LEVELS, "reachable_only": False, "not_reachable_is_proof": True,
                          "allow_missing_reachability": True, "allow_files_not_built": True, **document.get("vetting", {})})


def artifact_files(source: Any, artifact: Artifact) -> dict[str, Path]:
    """The accepted files of an artifact by their name in it. ``source`` is a job context or a run root."""
    found = (resolve_artifact_inputs(Path(source), artifact) if isinstance(source, (str, Path))
             else source.inputs(artifact))
    return {item.relative_path: item.path for item in found}


class _Stream:
    """The accepted review of ``source``, a job context or a run root."""

    def __init__(self, source: Any, vetting: VettingSettings | None) -> None:
        from appsec_review.jobs.artifacts import (
            CLAIM_LEDGER, INDEPENDENT_CLUB_VERIFICATION, ISSUE_GATE, SCORES_AND_FINDINGS)

        self.run_root = Path(source if isinstance(source, (str, Path)) else source.run_root)
        # Not the reading job's own setting: a run can get a new configuration between two jobs, and all of
        # them have to agree on the issues that go on.
        self.vetting = vetting or frozen_vetting(self.run_root)
        self.gate = artifact_files(source, ISSUE_GATE)
        self.ledger = artifact_files(source, CLAIM_LEDGER)
        self.scores = artifact_files(source, SCORES_AND_FINDINGS)
        self.club = artifact_files(source, INDEPENDENT_CLUB_VERIFICATION)

    @property
    def has_gate(self) -> bool:
        return RECORDS_FILE in self.gate

    def records(self) -> Iterator[tuple[int, IssueRecord]]:
        with self.gate[RECORDS_FILE].open("rb") as stream:
            offset = 0
            for line in stream:
                yield offset, IssueRecord.from_view(json.loads(line))
                offset += len(line)

    def _claims(self) -> Iterable[Mapping[str, Any]]:
        path = self.ledger.get("projection.json")
        return read_document(path, ("claims",)).get("claims") or () if path else ()

    def _propositions(self) -> Iterable[Mapping[str, Any]]:
        path = self.club.get("report.json")
        return read_document(path, ("propositions",)).get("propositions") or () if path else ()

    def _club_document(self, name: str) -> Iterable[Mapping[str, Any]]:
        path = self.club["report.json"].parent / name
        return read_document(path, ("items",)).get("items") or () if path.is_file() else ()

    def _sast_findings(self) -> dict[str, FindingRef]:
        handoff = self.scores.get("inference-review-handoff.json")
        if handoff is None:
            return {}
        # The attempt itself, not the ``current`` link, so that the reference stays valid.
        directory = handoff.parent.resolve().relative_to(self.run_root.resolve()).as_posix()
        document = json.loads(handoff.read_bytes())
        return {row["claim_id"]: FindingRef(
            row["finding_package_id"], f"{directory}/findings/{row['finding_package_id']}.json", row["sha256"])
            for name in ("remediation_intake", "verification_backlog") for row in document.get(name) or ()}

    def _club_rating(self, finding: FindingRef) -> Rating | None:
        """The score of a promoted club finding. Its CWE default, a lower end alone, isn't one."""
        package = json.loads((self.run_root / finding.path).read_bytes())
        severity = ((package.get("ship_block") or {}).get("inputs") or {}).get("technical_severity") or {}
        if not severity_level(severity.get("rating")) and not severity_level(severity.get("severity_ceiling")):
            return None
        return _range(severity.get("rating"), severity, str(severity.get("provider") or ""))

    def issues(self) -> Iterator[FilteredIssue]:
        offsets: dict[str, int | None] = {}
        for rows in (self._claims(), self._propositions()):
            offsets.update((str(row["claim_id"]), None) for row in rows)
        if not self.has_gate:
            yield from self._issues(None, offsets)
            return
        for offset, record in self.records():
            if record.issue_id in offsets:
                offsets[record.issue_id] = offset
        with self.gate[RECORDS_FILE].open("rb") as gate:
            yield from self._issues(gate, offsets)

    def _issues(self, gate: Any, offsets: Mapping[str, int | None]) -> Iterator[FilteredIssue]:
        def issue(claim_id: str, source: str, state: Any, claim: Mapping[str, Any], final: Rating | None,
                  finding: FindingRef | None, club: Mapping[str, Any] | None) -> FilteredIssue:
            record, status, offset = None, GATE_NOT_IN_THIS_RUN if gate is None else GATE_NO_RECORD, offsets[claim_id]
            if offset is not None:
                gate.seek(offset)
                record = IssueRecord.from_view(json.loads(gate.readline()))
                status = GATE_PASSED if record.outcome is Outcome.PASSED else GATE_SET_ASIDE
            return FilteredIssue(claim_id, source, str(state), claim, final, finding, club, status, record,
                                 status != GATE_SET_ASIDE and (final is None or final.reaches(self.vetting)))

        scores = self.scores.get(SCORES_FILE)
        ratings = final_ratings(read_document(scores, ("scores",)).get("scores") or ()) if scores else {}
        findings = self._sast_findings()
        for claim in self._claims():
            claim_id = str(claim["claim_id"])
            yield issue(claim_id, "sast", claim["state"], claim, ratings.get(claim_id), findings.get(claim_id), None)
        if "report.json" not in self.club:
            return
        # The club's own document. The report may have given a statement another claim id, never another proposition id.
        claims = {str((item.get("proposition") or {}).get("proposition_id") or item["claim"]["claim_id"]): item["claim"]
                  for item in self._club_document("preverified-propositions.json") if item.get("claim")}
        promoted = {str(item["claim_id"]): item for item in self._club_document("promoted/promoted-downstream.json")}
        for proposition in self._propositions():
            claim_id = str(proposition["claim_id"])
            item = promoted.get(claim_id)
            finding = FindingRef(item["finding_package_id"], item["finding_package"]["path"],
                                 item["finding_package"]["sha256"]) if item else None
            claim = claims.get(str(proposition.get("proposition_id"))) or claims.get(claim_id)
            yield issue(claim_id, "club", proposition["state"], {**claim, "claim_id": claim_id} if claim else proposition,
                        (self._club_rating(finding) if finding else None) or ratings.get(claim_id), finding,
                        item or proposition)


def filtered_issues(source: Any, *, states: Collection[str] | None = None,
                    vetting: VettingSettings | None = None) -> Iterator[FilteredIssue]:
    """The issues that later stages may work on, and the only place they may take them from.

    ``source`` is the context of a job that consumes ``ISSUE_GATE``, ``CLAIM_LEDGER``, ``SCORES_AND_FINDINGS`` and
    ``INDEPENDENT_CLUB_VERIFICATION``, or a run root. An issue is left out if it was set aside or if its severity
    after vetting doesn't reach the setting that the review ran with. ``states`` limits the stream to those claim
    states. An issue that both cohorts found has a row for each; :func:`filtered_by_id` has one.
    """
    return (issue for issue in vetted_issues(source, vetting=vetting)
            if issue.goes_on and (states is None or issue.state in states))


def filtered_by_id(source: Any, *, states: Collection[str] | None = None,
                   vetting: VettingSettings | None = None) -> dict[str, FilteredIssue]:
    """:func:`filtered_issues` with one entry per issue id. The SAST review's finding goes before the club's."""
    chosen: dict[str, FilteredIssue] = {}
    for issue in filtered_issues(source, states=states, vetting=vetting):
        if issue.issue_id not in chosen or (chosen[issue.issue_id].finding is None and issue.finding is not None):
            chosen[issue.issue_id] = issue
    return chosen


def vetted_issues(source: Any, *, vetting: VettingSettings | None = None) -> Iterator[FilteredIssue]:
    """Every vetted issue, for reports; ``goes_on`` tells whether later stages work on it."""
    return _Stream(source, vetting).issues()


def gate_records(source: Any, *, damaged: Damaged | None = None) -> Iterator[IssueRecord]:
    """Every record of the gate, sorted by id, for reports; none in a run without the gate."""
    from appsec_review.jobs.artifacts import ISSUE_GATE

    path = artifact_files(source, ISSUE_GATE).get(RECORDS_FILE)
    return read_records(path, damaged=damaged) if path else iter(())


def read_records(path: Path, *, damaged: Damaged | None = None) -> Iterator[IssueRecord]:
    """The records in a file of the gate. A damaged one is an error, unless the caller takes it with ``damaged``."""
    with path.open("rb") as stream:
        for number, line in enumerate(stream, start=1):
            if damaged is None:
                yield IssueRecord.from_view(json.loads(line))
            elif (record := _sound_record(line, f"row {number} of {path.name}", damaged)) is not None:
                yield record


def set_aside_issues(source: Any) -> Iterator[IssueRecord]:
    """The issues that the gate set aside."""
    return (record for record in gate_records(source) if record.outcome is not Outcome.PASSED)


def stream_totals(source: Any, *, vetting: VettingSettings | None = None) -> dict[str, Any]:
    """The gate's summary (``not_in_this_run`` without it) and what became of the vetted issues of each cohort.

    An issue of both cohorts counts in each. ``distinct`` has every potential issue once: ``in`` is the sum of
    the other numbers there.
    """
    stream = _Stream(source, vetting)
    summary = json.loads(stream.gate[SUMMARY_FILE].read_bytes()) if stream.has_gate else None
    vetted = {cohort: Counter() for cohort in ("sast", "club")}
    goes_on, final_below, passed = set[str](), set[str](), set[str]()
    for issue in stream.issues():
        counts = vetted[issue.source]
        counts["in"] += 1
        counts["goes_on" if issue.goes_on else
               "set_aside_by_gate" if issue.gate == GATE_SET_ASIDE else "final_severity_below"] += 1
        counts["without_gate_record"] += issue.gate == GATE_NO_RECORD
        if issue.gate == GATE_PASSED:
            passed.add(issue.issue_id)
        if issue.gate != GATE_SET_ASIDE:
            (goes_on if issue.goes_on else final_below).add(issue.issue_id)
    distinct = {
        "goes_on": len(goes_on), "final_severity_below": len(final_below - goes_on),
        "set_aside_by_gate": summary["total"]["in"] - summary["total"]["passed"] if summary else 0,
        "passed_but_not_vetted": summary["total"]["passed"] - len(passed) if summary else 0}
    names = ("in", "goes_on", "final_severity_below", "set_aside_by_gate", "without_gate_record")
    return {
        "gate": GATE_NOT_IN_THIS_RUN if summary is None else summary,
        "severities": list(stream.vetting.severities),
        "vetted": {cohort: {name: counts[name] for name in names} for cohort, counts in vetted.items()},
        "distinct": {"in": sum(distinct.values()), **distinct}}
