"""The record of one maintenance round, and the check that no earlier decision was lost in it."""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, ClassVar

from ._fields import Document, Fields, unique_by
from .changes import FunctionChange
from .dependencies import DependencyChange
from .identity import Cost, DocumentRef, SnapshotRef, read_cost, read_ref, read_snapshot
from .result import DeterminationResult
from .vocabulary import DecisionBasis, Disposition, FunctionChangeKind, ItemKind, Outcome

MAINTENANCE_ROUND_SCHEMA = "appsec-review/lean-maintenance-round/1"

_DISPOSITIONS = {
    DecisionBasis.FRESH: (Disposition.GENERATED, Disposition.RETIRED),
    DecisionBasis.CARRIED_OVER: (Disposition.REUSED,),
    DecisionBasis.RECHECKED: (Disposition.REGENERATED,),
    DecisionBasis.REDONE: (Disposition.REGENERATED, Disposition.RETIRED),
    DecisionBasis.WITHDRAWN: (Disposition.INVALIDATED, Disposition.RETIRED),
}


@dataclass(frozen=True, slots=True)
class RoundItem:
    """What happened to one record in a round, why, and what it cost."""

    kind: ItemKind
    subject: str
    disposition: Disposition
    reason: str
    changes: tuple[DependencyChange, ...]
    basis: DecisionBasis | None
    previous: DocumentRef | None
    current: DocumentRef | None
    cost: Cost

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> RoundItem:
        read = Fields(raw, where)
        result = cls(read.enum("kind", ItemKind), read.text("subject", 5000),
                     read.enum("disposition", Disposition), read.text("reason", 20_000),
                     read.items("changes", DependencyChange.from_mapping, limit=4096),
                     read.optional("basis", lambda name: read.enum(name, DecisionBasis)),
                     read.optional("previous", lambda name: read_ref(read, name)),
                     read.optional("current", lambda name: read_ref(read, name)), read_cost(read))
        read.done()
        if result.disposition is Disposition.REUSED and (result.changes or result.cost.model_calls):
            raise ValueError(f"{where} is reused and must have no changes and no model calls")
        decided = result.kind is ItemKind.DECISION and result.current is not None
        if decided != (result.basis is not None):
            raise ValueError(f"{where} requires basis exactly for a current decision")
        if result.basis is not None and result.disposition not in _DISPOSITIONS[result.basis]:
            raise ValueError(f"{where} has a disposition that does not follow from its basis")
        return result

    @classmethod
    def for_decision(cls, result: DeterminationResult,
                     changes: tuple[DependencyChange, ...] = ()) -> RoundItem:
        kept = _DISPOSITIONS[result.basis]
        disposition = (Disposition.RETIRED if result.outcome is Outcome.CODE_REMOVED
                       and Disposition.RETIRED in kept else kept[0])
        return cls(ItemKind.DECISION, result.claim.id, disposition, result.basis_reason, changes, result.basis,
                   result.previous.result if result.previous else None, result.ref, result.cost)


@dataclass(frozen=True, slots=True)
class RoundCount:
    kind: ItemKind
    disposition: Disposition
    items: int

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> RoundCount:
        read = Fields(raw, where)
        result = cls(read.enum("kind", ItemKind), read.enum("disposition", Disposition),
                     read.integer("items", 1))
        read.done()
        return result


def _add(left: Cost, right: Cost) -> Cost:
    """An unknown price stays unknown when model calls were made, rather than counting as free."""
    unknown = any(row.cost_microusd is None and row.model_calls for row in (left, right))
    price = None if unknown else (left.cost_microusd or 0) + (right.cost_microusd or 0)
    return Cost(left.wall_ms + right.wall_ms, left.container_ms + right.container_ms,
                left.model_calls + right.model_calls, left.input_tokens + right.input_tokens,
                left.output_tokens + right.output_tokens, price)


def total_cost(items: Iterable[RoundItem]) -> Cost:
    total = Cost(cost_microusd=0)
    for row in items:
        total = _add(total, row.cost)
    return total


def count_items(items: Iterable[RoundItem]) -> tuple[RoundCount, ...]:
    counts = Counter((row.kind, row.disposition) for row in items)
    return tuple(RoundCount(kind, disposition, count)
                 for (kind, disposition), count in sorted(counts.items()))


@dataclass(frozen=True, slots=True)
class MaintenanceRound(Document):
    """What one round reused, regenerated, invalidated or left for a person.

    ``unchanged_functions`` counts target functions only.
    """

    SCHEMA: ClassVar[str] = MAINTENANCE_ROUND_SCHEMA

    round_id: str
    target: str
    previous_snapshot: SnapshotRef | None
    snapshot: SnapshotRef
    previous_inventory: DocumentRef | None
    inventory: DocumentRef
    previous_claims: DocumentRef | None
    claims: DocumentRef
    unchanged_functions: int
    function_changes: tuple[FunctionChange, ...]
    items: tuple[RoundItem, ...]
    counts: tuple[RoundCount, ...]
    cost: Cost

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> MaintenanceRound:
        read = Fields(raw, "round")
        read.schema(cls.SCHEMA)
        result = cls(
            read.identifier("round_id"), read.identifier("target"),
            read.optional("previous_snapshot", lambda name: read_snapshot(read, name)), read_snapshot(read),
            read.optional("previous_inventory", lambda name: read_ref(read, name)), read_ref(read, "inventory"),
            read.optional("previous_claims", lambda name: read_ref(read, name)), read_ref(read, "claims"),
            read.integer("unchanged_functions"),
            read.items("function_changes", FunctionChange.from_mapping, limit=1_000_000),
            read.items("items", RoundItem.from_mapping, limit=1_000_000),
            read.items("counts", RoundCount.from_mapping), read_cost(read),
        )
        read.done()
        unique_by(result.function_changes, lambda row: row.key, "round.function_changes")
        unique_by(result.items, lambda row: f"{row.kind.value}:{row.subject}", "round.items")
        if any(row.change is FunctionChangeKind.UNCHANGED for row in result.function_changes):
            raise ValueError("round.function_changes must count unchanged functions, not list them")
        if result.counts != count_items(result.items) or result.cost != total_cost(result.items):
            raise ValueError("round counts and cost must equal the totals of its items")
        if (result.previous_snapshot is None) != (result.previous_inventory is None):
            raise ValueError("round requires previous_snapshot and previous_inventory together")
        return result

    @property
    def ref(self) -> DocumentRef:
        return DocumentRef.of(self.round_id, self)


def check_round(record: MaintenanceRound, previous: Iterable[DeterminationResult],
                results: Iterable[DeterminationResult]) -> tuple[str, ...]:
    """Every earlier decision is accounted for, so none goes stale without being mentioned."""
    before, after = tuple(previous), tuple(results)
    known = {row.ref for row in before}
    decided_before = {row.claim.id for row in before}
    decisions = [row for row in record.items if row.kind is ItemKind.DECISION]
    by_result = {row.current: row for row in decisions if row.current is not None}
    problems = [f"round item {row.subject} names a result that was not supplied" for row in decisions
                if row.current is not None and row.current not in {item.ref for item in after}]
    successors = Counter(row.previous for row in decisions if row.previous is not None and row.current is None)
    for row in after:
        if row.previous is None:
            if row.claim.id in decided_before:
                problems.append(f"claim {row.claim.id} was decided before but its result is called fresh")
        elif row.previous.result not in known:
            problems.append(f"claim {row.claim.id} follows a result that is not in the previous round")
        else:
            successors[row.previous.result] += 1
        item = by_result.get(row.ref)
        if item is None or (item.basis, item.cost, item.subject) != (row.basis, row.cost, row.claim.id):
            problems.append(f"the round does not record the decision for claim {row.claim.id}")
    problems.extend(f"the earlier decision for claim {row.claim.id} is followed {successors[row.ref]} times"
                    for row in before if successors[row.ref] != 1)
    return tuple(problems)
