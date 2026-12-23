"""Bring the correspondence records of one component up to date.

A record is kept, unmodified, while nothing it depends on has changed. The other modeled functions
are compared with the native code in small groups of one compiled unit. A group that fails is split
and tried again, so a function that breaks the comparison does not take the others with it. When the
time is used up, the functions not reached get a record that says so.
"""
from __future__ import annotations

from collections import Counter, deque
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
import time
from typing import Any, Protocol

from appsec_review.interchange import GapCode, producer_gap
from appsec_review.lean.compare.record import Harness, correspondence
from appsec_review.lean.compare.run import Comparison
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.bundle import CorrespondencePart
from appsec_review.lean.determination.dependencies import DecisionState
from appsec_review.lean.determination.identity import Cost
from appsec_review.lean.determination.model import FunctionCorrespondence, ModelFunction
from appsec_review.lean.determination.rounds import RoundItem
from appsec_review.lean.determination.upkeep import UpkeepAction, UpkeepItem, plan_correspondences
from appsec_review.lean.determination.vocabulary import CorrespondenceLevel, Disposition, ItemKind
from appsec_review.lean.extract.inventory import printable
from appsec_review.lean.extract.library import Key

_GONE = {UpkeepAction.REMOVED: Disposition.RETIRED, UpkeepAction.UNTRACEABLE: Disposition.UNTRACEABLE}


class ModelMismatch(ValueError):
    """The comparison would test another model than the one the manifest names."""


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
    #: Why no comparison could start, although some function needed one.
    blocked: str = ""
    #: Every function with a record that says nothing because its comparison did not end.
    unfinished: tuple[str, ...] = ()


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
    def __init__(self, state: DecisionState, harness: Harness, comparisons: Comparisons, budget: Budget,
                 out: ComponentRound) -> None:
        self.state, self.harness, self.comparisons = state, harness, comparisons
        self.budget, self.out = budget, out
        self.spent: Counter[str] = Counter()
        self.why: dict[str, str] = {}
        self.not_reached: list[str] = []

    def record(self, name: str, result: Comparison) -> None:
        self.out.records[name] = _timed(correspondence(self.state, name, result, self.harness), self.spent[name])
        if result.transcript:
            self.out.transcripts[result.transcript_sha256] = result.transcript

    def run(self, group: _Group) -> list[_Group]:
        """Compare one group. Returns what has to be tried again."""
        clock = self.budget.clock
        start, failure = clock(), ""
        results: dict[str, Comparison] = {}
        try:
            results = {r.key[1]: r for r in self.comparisons.compare(group.unit, sorted(group.functions))}
        except Exception as e:  # noqa: BLE001 - whatever went wrong, the other groups must still run
            failure = f"{type(e).__name__}: {e}"
        share = round((clock() - start) * 1000 / len(group.functions))
        again: dict[str, str] = {}
        for symbol, name in group.functions.items():
            why = failure or "the comparison returned nothing for this function"
            if symbol in results:
                try:
                    self.record(name, results[symbol])
                    continue
                except Exception as e:  # noqa: BLE001
                    why = f"{type(e).__name__}: {e}"
            self.spent[name] += share
            self.why[name], again[symbol] = why, name
        if len(group.functions) == 1:
            for name in again.values():
                self.out.failed[name] = self.why[name]
                self.out.records[name] = unfinished(
                    self.state, name, self.harness, f"the comparison did not finish: {self.why[name]}", self.spent[name])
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
                self.not_reached.append(name)
                self.out.records[name] = unfinished(self.state, name, self.harness, why, self.spent[name])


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
    """The functions the contract names come first, because claims are made about those."""
    named = {f.function_id for f in state.contract.functions}
    return sorted(rows, key=lambda row: (row.function_id not in named, row.key))


def _items(out: ComponentRound, planned: dict[str, UpkeepItem]) -> tuple[RoundItem, ...]:
    """One entry for each function that has a record now or had one in the previous round."""
    rows = []
    for name in sorted(out.records.keys() | planned.keys()):
        record, item = out.records.get(name), planned.get(name)
        if record is not None and item is not None and item.kept:
            how, reason, changes = Disposition.REUSED, item.reason, ()
            previous, cost = record.ref, Cost(cost_microusd=0)
        elif record is not None:
            how = Disposition.REGENERATED if item else Disposition.GENERATED
            reason = item.reason if item else "the function had no record"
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
    if previous is not None:
        if previous.contract.contract_id != state.contract.contract_id:
            raise ValueError(f"the previous round is about {previous.contract.contract_id}")
        records = (*previous.correspondences, *previous.kept_correspondences)
        items, kept = plan_correspondences(records, previous.inventory, state)
        planned = {item.subject: item for item in items}
    out = ComponentRound(records=dict(kept), kept=tuple(sorted(kept)))
    todo = _order(state, (row for row in state.manifest.functions if row.modeled and row.function_id not in kept))
    if todo and budget.used_up:
        # Preparing the comparison takes minutes, and nothing could be compared afterwards.
        out.not_reached = out.unfinished = tuple(sorted(row.function_id for row in todo))
        for name in out.unfinished:
            out.records[name] = unfinished(state, name, harness, budget.not_reached)
    elif todo:
        try:
            comparisons = start()
        except Exception as e:  # noqa: BLE001 - kept records are still good
            out.blocked = f"no comparison could start: {type(e).__name__}: {e}"
            out.unfinished = tuple(sorted(row.function_id for row in todo))
            for name in out.unfinished:
                out.records[name] = unfinished(state, name, harness, out.blocked)
        else:
            found = []
            for row in todo:
                try:
                    found.append((comparisons.key(row), row.function_id))
                except Exception as e:  # noqa: BLE001 - one function must not stop the others
                    why = str(e) if isinstance(e, ModelMismatch) else f"{type(e).__name__}: {e}"
                    (out.mismatched if isinstance(e, ModelMismatch) else out.failed)[row.function_id] = why
                    out.records[row.function_id] = unfinished(state, row.function_id, harness, why)
            work = _Comparing(state, harness, comparisons, budget, out)
            work.all(_groups(found, budget.group_size))
            out.not_reached = tuple(sorted(work.not_reached))
            out.unfinished = tuple(sorted({*out.failed, *out.mismatched, *out.not_reached}))
    out.items = _items(out, planned)
    # Read every record back, so that one that breaks the format stops here and not in a later job.
    for name, record in out.records.items():
        if FunctionCorrespondence.from_mapping(record.to_dict()) != record:
            raise ValueError(f"the record of {name} does not survive being written")
    for item in out.items:
        RoundItem.from_mapping(plain(item), "item")
    return out


def round_gaps(contract_id: str, out: ComponentRound, unit_id: str) -> list[dict[str, Any]]:
    """What the comparison left open. A disagreement is a result and not a gap.

    None is retryable: a retryable gap makes every resume repeat the whole job and all jobs after it."""
    def gap(code: GapCode, reason: str, scope: str) -> dict[str, Any]:
        return producer_gap(code, printable(reason, 2000), unit_id=unit_id, scope_id=scope)

    gaps = [gap(GapCode.PRODUCER_FAILED, why, name) for name, why in sorted(out.failed.items())]
    gaps += [gap(GapCode.PROVENANCE_UNAVAILABLE, why, name) for name, why in sorted(out.mismatched.items())]
    if out.blocked:
        gaps.append(gap(GapCode.PRODUCER_BLOCKED, f"{len(out.unfinished)} functions were not compared: {out.blocked}",
                        contract_id))
    if out.not_reached:
        gaps.append(gap(GapCode.TRUNCATED, f"{len(out.not_reached)} functions were not reached within the time limit",
                        contract_id))
    refused = sum(r.level is CorrespondenceLevel.NONE and r.tested is None and name not in out.unfinished
                  for name, r in out.records.items())
    if refused:
        gaps.append(gap(GapCode.PRODUCER_REPORTED_GAP, f"modeled functions that could not be compared: {refused}; "
                        "each record says why", contract_id))
    return gaps
