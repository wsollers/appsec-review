"""What changed between two snapshots, and moving a component contract to the new one."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace

from ._fields import Fields
from .component import ComponentContract, Review
from .dependencies import DependencyChange, compare_dependencies
from .identity import Dependency
from .inventory import CODE_DEPENDENCIES, CallGraph
from .vocabulary import ChangeCause, DependencyKind, FunctionChangeKind, ReviewStatus


@dataclass(frozen=True, slots=True)
class FunctionChange:
    """How one compiled function differs between two snapshots, and why."""

    key: str
    change: FunctionChangeKind
    causes: tuple[ChangeCause, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> FunctionChange:
        read = Fields(raw, where)
        result = cls(read.text("key", 5000), read.enum("change", FunctionChangeKind),
                     read.enums("causes", ChangeCause))
        read.done()
        return result


def diff_inventories(old: CallGraph, new: CallGraph) -> tuple[FunctionChange, ...]:
    """One row for every function of either snapshot, sorted by key.

    A rename appears as a removal and an addition. ``affected`` means the function's own code is
    the same, but something it calls or something that calls it is not.
    """
    shared = old.rows.keys() & new.rows.keys()
    rules_changed = (old.inventory.normalization != new.inventory.normalization
                     or old.inventory.representation is not new.inventory.representation)
    incomplete = bool(old.inventory.incomplete_units or new.inventory.incomplete_units)
    changed = {key for key in shared if rules_changed or old.own_digest(key) != new.own_digest(key)}
    reaching = (old.affected_by(changed | (old.rows.keys() - shared))
                | new.affected_by(changed | (new.rows.keys() - shared)))
    rows = []
    for key in sorted(old.rows.keys() | new.rows.keys()):
        if key not in shared:
            kind = FunctionChangeKind.ADDED if key in new.rows else FunctionChangeKind.REMOVED
            rows.append(FunctionChange(key, kind, ()))
            continue
        before, after = old.rows[key], new.rows[key]
        tests = {
            ChangeCause.NORMALIZATION: rules_changed,
            ChangeCause.REPRESENTATION: before.representation_sha256 != after.representation_sha256,
            ChangeCause.TYPES: before.types_sha256 != after.types_sha256,
            ChangeCause.BUILD: before.build_sha256 != after.build_sha256,
            ChangeCause.CALLEE: old.digest(DependencyKind.FUNCTION_CLOSURE, key)
            != new.digest(DependencyKind.FUNCTION_CLOSURE, key) and (
                key not in changed or old.callees(key) != new.callees(key)),
            ChangeCause.INVENTORY_INCOMPLETE: incomplete,
            ChangeCause.DIRECT_CALLERS: not incomplete and old.digest(DependencyKind.DIRECT_CALLERS, key)
            != new.digest(DependencyKind.DIRECT_CALLERS, key),
        }
        causes = [cause for cause, present in tests.items() if present]
        if key in changed:
            kind = FunctionChangeKind.CHANGED
        elif causes or key in reaching:
            kind = FunctionChangeKind.AFFECTED
        else:
            kind = FunctionChangeKind.UNCHANGED
            if before.source_text_sha256 != after.source_text_sha256:
                causes = [ChangeCause.SOURCE_TEXT_ONLY]
        rows.append(FunctionChange(key, kind, tuple(causes)))
    return tuple(rows)


@dataclass(frozen=True, slots=True)
class ReopenedAssumption:
    assumption_id: str
    changes: tuple[DependencyChange, ...]


@dataclass(frozen=True, slots=True)
class ReboundContract:
    """A contract moved to a new snapshot, and what a person has to look at again."""

    contract: ComponentContract
    reopened: tuple[ReopenedAssumption, ...]
    missing_functions: tuple[str, ...]


def rebind_contract(contract: ComponentContract, graph: CallGraph,
                    measured: Mapping[tuple[str, str], str]) -> ReboundContract:
    """Move a contract to the inventory's snapshot, reopening every review whose code changed.

    ``measured`` gives current digests of dependencies outside the code, such as a library,
    keyed by ``Dependency.key``. Anything not measured is unknown, which reopens the review.
    """
    reopened, assumptions = [], []
    for row in contract.assumptions:
        current = tuple(
            Dependency(item.kind, item.subject, graph.digest(item.kind, item.subject)
                       if item.kind in CODE_DEPENDENCIES else measured.get(item.key))
            for item in row.describes)
        changes = compare_dependencies(row.describes, current)
        if changes:
            if row.review.status is ReviewStatus.REVIEWED:
                reopened.append(ReopenedAssumption(row.assumption_id, changes))
            row = replace(row, describes=current, review=Review())
        assumptions.append(row)
    by_name = {}
    for found in graph.inventory.functions:
        by_name.setdefault(found.linkage_name, []).append(found)
    functions, missing = [], []
    for item in contract.functions:
        matches = [found for found in by_name.get(item.linkage_name or "", ())
                   if found.unit is None or found.source_path == item.source_path]
        if len(matches) == 1:
            found = matches[0]
            item = replace(item, source_path=found.source_path, start_line=found.start_line,
                           end_line=found.end_line)
        else:
            missing.append(item.function_id)
        functions.append(item)
    moved = replace(contract, snapshot=graph.inventory.snapshot, functions=tuple(functions),
                    assumptions=tuple(assumptions))
    return ReboundContract(moved, tuple(reopened), tuple(missing))
