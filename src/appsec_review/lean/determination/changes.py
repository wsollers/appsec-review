"""What changed between two snapshots, and moving a component contract to the new one."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace

from ._fields import Fields
from .component import ComponentContract
from .dependencies import DependencyChange, compare_dependencies
from .identity import Dependency
from .inventory import CODE_DEPENDENCIES, CallGraph
from .vocabulary import ChangeCause, DependencyKind, FunctionChangeKind


@dataclass(frozen=True, slots=True)
class FunctionChange:
    """How one compiled function differs between two snapshots, and why.

    ``in_target`` is false for outside code, such as a system header, which is reported because
    target code depends on it but is not a change to the target.
    """

    key: str
    in_target: bool
    change: FunctionChangeKind
    causes: tuple[ChangeCause, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> FunctionChange:
        read = Fields(raw, where)
        result = cls(read.text("key", 5000), read.boolean("in_target"), read.enum("change", FunctionChangeKind),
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
        in_target = (new.rows.get(key) or old.rows[key]).in_target
        if key not in shared:
            kind = FunctionChangeKind.ADDED if key in new.rows else FunctionChangeKind.REMOVED
            rows.append(FunctionChange(key, in_target, kind, ()))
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
        rows.append(FunctionChange(key, in_target, kind, tuple(causes)))
    return tuple(rows)


@dataclass(frozen=True, slots=True)
class ChangedAssumption:
    """An assumption whose described code changed, so its earlier check no longer applies."""

    assumption_id: str
    changes: tuple[DependencyChange, ...]


@dataclass(frozen=True, slots=True)
class ReboundContract:
    """A contract moved to a new snapshot, and what in it is no longer the same."""

    contract: ComponentContract
    changed_assumptions: tuple[ChangedAssumption, ...]
    missing_functions: tuple[str, ...]
    several_versions: tuple[str, ...]


def rebind_contract(contract: ComponentContract, graph: CallGraph,
                    measured: Mapping[tuple[str, str], str]) -> ReboundContract:
    """Move a contract to the inventory's snapshot, re-pinning every assumption to the current code.

    ``measured`` gives current digests of dependencies outside the code, such as a library,
    keyed by ``Dependency.key``. Anything not measured is unknown, which counts as changed. A
    function that is gone, no longer target code, or without lines is reported as missing.
    One that the program has in several compiled versions is reported apart when the contract does
    not say which unit it means. It keeps its old lines only if the versions are at different ones.
    """
    changed, assumptions = [], []
    for row in contract.assumptions:
        current = tuple(
            Dependency(item.kind, item.subject, graph.digest(item.kind, item.subject)
                       if item.kind in CODE_DEPENDENCIES else measured.get(item.key))
            for item in row.describes)
        changes = compare_dependencies(row.describes, current)
        if changes:
            changed.append(ChangedAssumption(row.assumption_id, changes))
            row = replace(row, describes=current)
        assumptions.append(row)
    by_name = {}
    for found in graph.inventory.functions:
        by_name.setdefault(found.linkage_name, []).append(found)
    functions, missing, several = [], [], []
    for item in contract.functions:
        matches = [found for found in by_name.get(item.linkage_name or "", ())
                   if (found.unit == item.unit if item.unit
                       else found.unit is None or found.source_path == item.source_path)]
        matches = [found for found in matches if found.in_target and None not in (
            found.source_path, found.start_line, found.end_line)]
        places = {(found.source_path, found.start_line, found.end_line) for found in matches}
        if len(places) == 1:
            path, start, end = places.pop()
            item = replace(item, source_path=path, start_line=start, end_line=end)
        if not matches:
            missing.append(item.function_id)
        elif len(matches) > 1:
            several.append(item.function_id)
        functions.append(item)
    moved = replace(contract, snapshot=graph.inventory.snapshot, functions=tuple(functions),
                    assumptions=tuple(assumptions))
    return ReboundContract(moved, tuple(changed), tuple(missing), tuple(several))
