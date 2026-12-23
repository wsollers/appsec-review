"""Bring the correspondence records of one component up to date.

A record is kept, unmodified, while nothing it depends on has changed. The other modeled functions
are compared with the native code in small groups of one compiled unit. A group that fails is split
and tried again, so a function that breaks the comparison does not take the others with it. When the
time is used up, the functions not reached get a record that says so.

A comparison also shows whether the descriptions of functions outside the model fit what those functions
did. When that is not known for a kept record, its function is compared again. The record stays, unless
the model and the code now disagree, or the function could not be compared before.
"""
from __future__ import annotations

from collections import Counter, deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
import time
from typing import Any, Protocol

from appsec_review.interchange import GapCode, producer_gap
from appsec_review.lean.compare.record import Harness, correspondence
from appsec_review.lean.compare.run import Comparison
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.bundle import CorrespondencePart
from appsec_review.lean.determination.dependencies import DecisionState
from appsec_review.lean.determination.description_tests import needed, tests_id
from appsec_review.lean.determination.identity import Cost
from appsec_review.lean.determination.model import DescriptionTests, FunctionCorrespondence, ModelFunction
from appsec_review.lean.determination.rounds import RoundItem
from appsec_review.lean.determination.upkeep import UpkeepAction, UpkeepItem, plan_correspondences
from appsec_review.lean.determination.vocabulary import CorrespondenceLevel, Disposition, ItemKind
from appsec_review.lean.extract.inventory import printable
from appsec_review.lean.extract.library import Key

from .described import LATER, Described, descriptions, from_comparison, not_run, still_stands

_GONE = {UpkeepAction.REMOVED: Disposition.RETIRED, UpkeepAction.UNTRACEABLE: Disposition.UNTRACEABLE}


class ModelMismatch(ValueError):
    """The comparison would test another model than the one the manifest names."""


class ImageNotUsable(RuntimeError):
    """A container image is missing or is not the one that has to be used. Every other cause has another type."""


class Comparisons(Protocol):
    """Compares functions of one component."""

    def key(self, row: ModelFunction) -> Key:
        """The compiled unit and linker name of a function, or ``ModelMismatch``."""

    def compare(self, unit: str, symbols: Sequence[str]) -> list[Comparison]: ...


@dataclass(frozen=True)
class Budget:
    """When to stop starting comparisons. One that has started runs to its end."""

    deadline: float
    total_seconds: int
    group_size: int
    clock: Callable[[], float] = time.monotonic

    @property
    def used_up(self) -> bool:
        return self.clock() >= self.deadline

    @property
    def not_reached(self) -> str:
        return f"not reached within the {self.total_seconds} s this job may take"


@dataclass
class ComponentRound:
    """The records of one component by function ID, and what happened to each of them."""

    records: dict[str, FunctionCorrespondence] = field(default_factory=dict)
    kept: tuple[str, ...] = ()
    items: tuple[RoundItem, ...] = ()
    #: What each new record rests on, by digest.
    transcripts: dict[str, str] = field(default_factory=dict)
    #: Functions whose comparison did not run to its end, by function ID, with the reason.
    failed: dict[str, str] = field(default_factory=dict)
    #: Functions the manifest and the comparison have different models of.
    mismatched: dict[str, str] = field(default_factory=dict)
    not_reached: tuple[str, ...] = ()
    #: Functions not compared because an image could not be used, whether at the start or later, with the reason.
    without_image: dict[str, str] = field(default_factory=dict)
    #: Why no comparison could start, although some function needed one.
    blocked: str = ""
    #: Every function with a record that says nothing because its comparison did not end.
    unfinished: tuple[str, ...] = ()
    #: What the calls say about the descriptions of functions outside the model, by the ID of the tests.
    described: dict[str, DescriptionTests] = field(default_factory=dict)
    #: Functions with a kept record whose calls could not be checked against the descriptions.
    unchecked: tuple[str, ...] = ()
    #: Functions whose kept record gave way to a new one, because comparing them again showed a disagreement or was
    #: possible for the first time.
    overturned: tuple[str, ...] = ()


@dataclass
class _Results:
    """Where the outcome of a comparison goes. A kept record with a result gives way only to a disagreement."""

    state: DecisionState
    harness: Harness
    out: ComponentRound
    rows: Mapping[str, Described]

    def done(self, name: str, result: Comparison, extra_ms: int = 0) -> None:
        """``extra_ms`` is the time of failed attempts, which the comparison library does not know about."""
        out = self.out
        if name in out.kept and self._gives_way(name, result):
            out.kept = tuple(row for row in out.kept if row != name)
            out.overturned = (*out.overturned, name)
            # The new record has the ID of the old one. What its calls showed takes the place of reasons for not knowing.
            old = {tests_id(item, out.records[name]) for item in needed(self.state.manifest, name, self.rows)}
            out.described = {k: row for k, row in out.described.items() if k not in old or row.not_run is None}
        if name in out.kept:
            record, spent = out.records[name], round(result.seconds * 1000) + extra_ms
        else:
            record, spent = _timed(correspondence(self.state, name, result, self.harness), extra_ms), 0
        found = [from_comparison(self.state, self.harness, self.rows[item], record, result, cost)
                 for item, cost in self._missing(name, record, spent)]
        out.records[name] = record
        out.described |= {row.tests_id: row for row in found}
        if result.transcript:
            out.transcripts[result.transcript_sha256] = result.transcript

    def _gives_way(self, name: str, result: Comparison) -> bool:
        tested = self.out.records[name].tested
        return not result.reason if tested is None else bool(result.mismatch_count and not tested.disagreed)

    def open(self, name: str, why: str, spent_ms: int = 0) -> bool:
        """The comparison did not end. Returns whether the function has no usable record because of that."""
        out, kept = self.out, name in self.out.kept
        if kept:
            out.unchecked = tuple(sorted({*out.unchecked, name}))
        else:
            out.records[name] = unfinished(self.state, name, self.harness, why, spent_ms)
        record = out.records[name]
        for item, cost in self._missing(name, record, spent_ms if kept else 0):
            row = not_run(self.state, self.rows[item], record, self.rows[item].why or LATER + why, cost)
            out.described[row.tests_id] = row
        return not kept

    def _missing(self, name: str, record: FunctionCorrespondence, spent_ms: int) -> list[tuple[str, Cost]]:
        """The descriptions still without a document, each with its share of time that no record counts."""
        found = [item for item in needed(self.state.manifest, name, self.rows) if tests_id(item, record) not in self.out.described]
        share = round(spent_ms / max(1, len(found)))
        return [(item, Cost(wall_ms=share, container_ms=share)) for item in found]


@dataclass
class _Group:
    unit: str
    functions: dict[str, str]
    """Function IDs by linker name."""


def _groups(rows: Iterable[tuple[Key, str]], size: int) -> list[_Group]:
    """Groups of one unit each, in the order the first function of each group was named."""
    out: list[_Group] = []
    open_groups: dict[str, _Group] = {}
    for (unit, symbol), name in rows:
        group = open_groups.get(unit)
        if group is None or len(group.functions) >= size:
            group = open_groups[unit] = _Group(unit, {})
            out.append(group)
        group.functions[symbol] = name
    return out


def _halves(group: _Group) -> list[_Group]:
    rows = list(group.functions.items())
    middle = (len(rows) + 1) // 2
    return [_Group(group.unit, dict(part)) for part in (rows[:middle], rows[middle:]) if part]


class _Comparing:
    def __init__(self, comparisons: Comparisons, budget: Budget, results: _Results) -> None:
        self.comparisons, self.budget, self.results = comparisons, budget, results
        self.spent: Counter[str] = Counter()
        self.why: dict[str, str] = {}
        self.without_image: dict[str, str] = {}
        self.not_reached: list[str] = []

    def run(self, group: _Group) -> list[_Group]:
        """Compare one group. Returns what has to be tried again."""
        clock = self.budget.clock
        start, failure, image = clock(), "", ""
        results: dict[str, Comparison] = {}
        try:
            results = {r.key[1]: r for r in self.comparisons.compare(group.unit, sorted(group.functions))}
        except Exception as e:  # noqa: BLE001 - whatever went wrong, the other groups must still run
            failure = f"{type(e).__name__}: {e}"
            image = str(e) if isinstance(e, ImageNotUsable) else ""
        share = round((clock() - start) * 1000 / len(group.functions))
        again: dict[str, str] = {}
        for symbol, name in group.functions.items():
            self.without_image.pop(name, None)
            if image:
                self.without_image[name] = image
            why = failure or "the comparison returned nothing for this function"
            if symbol in results:
                try:
                    self.results.done(name, results[symbol], self.spent[name])
                    continue
                except Exception as e:  # noqa: BLE001
                    why = f"{type(e).__name__}: {e}"
            self.spent[name] += share
            self.why[name], again[symbol] = why, name
        if len(group.functions) == 1:
            for name in again.values():
                if self.results.open(name, f"the comparison did not finish: {self.why[name]}", self.spent[name]):
                    self.results.out.failed[name] = self.why[name]
            return []
        if failure:
            return _halves(group)
        return [_Group(group.unit, {symbol: name}) for symbol, name in again.items()]

    def all(self, groups: Iterable[_Group]) -> None:
        queue = deque(groups)
        while queue:
            group = queue.popleft()
            if not self.budget.used_up:
                queue.extend(self.run(group))
                continue
            for name in group.functions.values():
                why = self.budget.not_reached
                if name in self.why:
                    why += f"; an earlier attempt together with other functions failed: {self.why[name]}"
                if self.results.open(name, why, self.spent[name]):
                    self.not_reached.append(name)


def _timed(record: FunctionCorrespondence, extra_ms: int) -> FunctionCorrespondence:
    """Add the time of failed attempts, which the comparison library does not know about."""
    if not extra_ms:
        return record
    cost = record.cost
    return replace(record, cost=replace(cost, wall_ms=cost.wall_ms + extra_ms, container_ms=cost.container_ms + extra_ms))


def unfinished(state: DecisionState, name: str, harness: Harness, why: str, spent_ms: int = 0) -> FunctionCorrespondence:
    """A record of a comparison that did not run to its end. It says nothing about the function, and the next round tries again."""
    return _timed(correspondence(state, name, None, harness, why, unfinished=True), spent_ms)


def _order(state: DecisionState, rows: Iterable[ModelFunction]) -> list[ModelFunction]:
    """Each function the contract names, together with everything it calls that is still in ``rows``.

    A claim about a named function needs all of these. The one with the fewest left is always next, so that a
    round that runs out of time leaves as many of them complete as it can. What no named function calls is last.
    """
    left = {row.function_id: row for row in rows}
    named = [row for name in {f.function_id for f in state.contract.functions}
             if (row := state.manifest.function(name)) is not None and row.modeled]
    waiting = {row.key: {called.function_id for called in state.manifest.closure(row.function_id)} & left.keys()
               for row in named}
    out: list[ModelFunction] = []
    while waiting:
        found = waiting.pop(min(waiting, key=lambda key: (len(waiting[key]), key)))
        out += sorted((left.pop(name) for name in found), key=lambda row: row.key)
        for others in waiting.values():
            others -= found
    return [*out, *sorted(left.values(), key=lambda row: row.key)]


def _items(out: ComponentRound, planned: dict[str, UpkeepItem]) -> tuple[RoundItem, ...]:
    """One entry for each function that has a record now or had one in the previous round."""
    rows = []
    for name in sorted(out.records.keys() | planned.keys()):
        record, item = out.records.get(name), planned.get(name)
        if record is not None and item is not None and name in out.kept:
            how, reason, changes = Disposition.REUSED, item.reason, ()
            previous, cost = record.ref, Cost(cost_microusd=0)
        elif record is not None:
            how = Disposition.REGENERATED if item else Disposition.GENERATED
            reason = item.reason if item else "the function had no record"
            if name in out.overturned:
                reason = ("comparing it again showed a disagreement between the model and the code"
                          if record.tested and record.tested.disagreed else "the function could not be compared before")
            changes, previous, cost = (item.changes, item.previous, record.cost) if item else ((), None, record.cost)
        else:
            assert item is not None
            how, reason = _GONE.get(item.action, Disposition.INVALIDATED), item.reason
            changes, previous, cost = item.changes, item.previous, Cost(cost_microusd=0)
        rows.append(RoundItem(ItemKind.CORRESPONDENCE, name, how, reason, changes, None, None, previous,
                              record.ref if record else None, cost))
    return tuple(rows)


def update_component(state: DecisionState, harness: Harness, start: Callable[[], Comparisons], budget: Budget,
                     previous: CorrespondencePart | None = None) -> ComponentRound:
    """A record for every modeled function of the manifest.

    ``start`` prepares the comparison. It is called only when some function needs one and time is left.
    """
    if state.native_environment_sha256 != harness.sha256:
        raise ValueError("the decision state names a different native environment")
    planned: dict[str, UpkeepItem] = {}
    kept: dict[str, FunctionCorrespondence] = {}
    saved: dict[str, DescriptionTests] = {}
    if previous is not None:
        if previous.contract.contract_id != state.contract.contract_id:
            raise ValueError(f"the previous round is about {previous.contract.contract_id}")
        records = (*previous.correspondences, *previous.kept_correspondences)
        items, kept = plan_correspondences(records, previous.inventory, state)
        planned = {item.subject: item for item in items}
        saved = {row.tests_id: row for row in previous.description_tests}
    out = ComponentRound(records=dict(kept), kept=tuple(sorted(kept)))
    results = _Results(state, harness, out, descriptions(state))
    unknown = _carry_over(results, saved)
    modeled = [row for row in state.manifest.functions if row.modeled]
    # The records of the first ones already count, although a description they rest on may be wrong.
    todo = [*_order(state, (row for row in modeled if row.function_id in unknown)),
            *_order(state, (row for row in modeled if row.function_id not in kept))]
    if todo and budget.used_up:
        # Preparing the comparison takes minutes, and nothing could be compared afterwards.
        out.not_reached = out.unfinished = tuple(sorted(
            row.function_id for row in todo if results.open(row.function_id, budget.not_reached)))
    elif todo:
        try:
            comparisons = start()
        except Exception as e:  # noqa: BLE001 - kept records are still good
            out.blocked = f"no comparison could start: {type(e).__name__}: {e}"
            out.unfinished = tuple(sorted(row.function_id for row in todo if results.open(row.function_id, out.blocked)))
            if isinstance(e, ImageNotUsable):
                out.without_image = {row.function_id: str(e) for row in todo}
        else:
            found = []
            for row in todo:
                try:
                    found.append((comparisons.key(row), row.function_id))
                except Exception as e:  # noqa: BLE001 - one function must not stop the others
                    why = str(e) if isinstance(e, ModelMismatch) else f"{type(e).__name__}: {e}"
                    if results.open(row.function_id, why):
                        (out.mismatched if isinstance(e, ModelMismatch) else out.failed)[row.function_id] = why
            work = _Comparing(comparisons, budget, results)
            work.all(_groups(found, budget.group_size))
            out.not_reached, out.without_image = tuple(sorted(work.not_reached)), work.without_image
            out.unfinished = tuple(sorted({*out.failed, *out.mismatched, *out.not_reached}))
    out.items = _items(out, planned)
    # Read every record back, so that one that breaks the format stops here and not in a later job.
    for name, record in out.records.items():
        if FunctionCorrespondence.from_mapping(record.to_dict()) != record:
            raise ValueError(f"the record of {name} does not survive being written")
    for name, tests in out.described.items():
        if DescriptionTests.from_mapping(tests.to_dict()) != tests:
            raise ValueError(f"the record of {name} does not survive being written")
    for item in out.items:
        RoundItem.from_mapping(plain(item), "item")
    return out


def _carry_over(results: _Results, saved: Mapping[str, DescriptionTests]) -> set[str]:
    """Keep the documents that still stand. Returns the functions with a kept record that lack one."""
    unknown = set()
    for name in results.out.kept:
        record = results.out.records[name]
        for item in needed(results.state.manifest, name, results.rows):
            if (tests := still_stands(results.state, results.rows[item], record, saved)) is None:
                unknown.add(name)
            else:
                results.out.described[tests.tests_id] = tests
    return unknown


def round_gaps(contract_id: str, out: ComponentRound, unit_id: str) -> list[dict[str, Any]]:
    """What the comparison left open. A disagreement or a contradicted description is a result and not a gap.

    Only an image that could not be used makes a gap retryable: a resume then repeats the whole job and all jobs
    after it."""
    def gap(code: GapCode, reason: str, scope: str, retryable: bool = False) -> dict[str, Any]:
        return producer_gap(code, printable(reason, 2000), unit_id=unit_id, scope_id=scope, retryable=retryable)

    image = out.without_image
    gaps = [gap(GapCode.PRODUCER_FAILED, why, name) for name, why in sorted(out.failed.items()) if name not in image]
    gaps += [gap(GapCode.PROVENANCE_UNAVAILABLE, why, name) for name, why in sorted(out.mismatched.items())]
    unchecked = [name for name in out.unchecked if name not in image]
    not_reached = [name for name in out.not_reached if name not in image]
    if out.blocked:
        gaps.append(gap(GapCode.PRODUCER_BLOCKED, f"{len(out.unfinished) + len(out.unchecked)} functions were not "
                        f"compared: {out.blocked}", contract_id, bool(image)))
    elif image:
        gaps.append(gap(GapCode.PRODUCER_BLOCKED, f"{len(image)} functions were not compared, because an image could "
                        f"not be used: {'; '.join(sorted(set(image.values())))}", contract_id, True))
    if unchecked and not out.blocked:
        gaps.append(gap(GapCode.PRODUCER_REPORTED_GAP, "functions with a kept record whose calls were not checked against "
                        f"the descriptions: {len(unchecked)}; each record of these tests says why", contract_id))
    if not_reached:
        gaps.append(gap(GapCode.TRUNCATED, f"{len(not_reached)} functions were not reached within the time limit",
                        contract_id))
    refused = sum(r.level is CorrespondenceLevel.NONE and r.tested is None and name not in out.unfinished
                  for name, r in out.records.items())
    if refused:
        gaps.append(gap(GapCode.PRODUCER_REPORTED_GAP, f"modeled functions that could not be compared: {refused}; "
                        "each record says why", contract_id))
    about = {row.assumption.id for row in out.described.values()}
    if untested := about - {row.assumption.id for row in out.described.values() if row.not_run is None}:
        gaps.append(gap(GapCode.PRODUCER_REPORTED_GAP, "descriptions of functions outside the model that no comparison "
                        f"could test: {len(untested)} of {len(about)}; each record of these tests says why", contract_id))
    return gaps
