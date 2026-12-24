"""What changed between two snapshots, and moving a component contract to the new one."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace

from ._fields import Fields
from .component import ComponentContract, ExternalAssumption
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


class _Digests:
    """Which closure and caller digests differ between two snapshots, without computing each of them.

    A digest covers the own digests of a set of functions, so it differs exactly when that set, one
    of its members or the rules do. Only a function that reaches a difference can have another set.
    A caller digest also covers the initial values that other files give to the variables used there.
    """

    def __init__(self, old: CallGraph, new: CallGraph, changed: set[str], rules_changed: bool) -> None:
        self.old, self.new, self.changed, self.rules_changed = old, new, changed, rules_changed
        lost, found = old.rows.keys() - new.rows.keys(), new.rows.keys() - old.rows.keys()
        given = {key for key in old.rows.keys() & new.rows.keys()
                 if old.rows[key].values_elsewhere_sha256 != new.rows[key].values_elsewhere_sha256}
        self.any = bool(rules_changed or changed or lost or found or given
                        or old.inventory.before_main != new.inventory.before_main)
        self.reaching = old.affected_by(changed | lost) | new.affected_by(changed | found)
        # The same code can still reach other functions through a pointer.
        linked = {key for key in old.rows.keys() & new.rows.keys() if old.callees(key) != new.callees(key)}
        self._relinked = old.affected_by(linked | lost)
        self._disturbed = self.reaching | self._relinked | old.affected_by(given) | new.affected_by(given)
        # Those of them that reach a function with such values, so what they reach can have other values now.
        self._valued = self._disturbed & set[str]().union(*(
            graph.affected_by(key for key, _ in graph.values_elsewhere(graph.rows)) for graph in (old, new)))

    def closure(self, key: str) -> bool:
        return self.rules_changed or key in self.reaching or (
            key in self._relinked and self.old.closure(key) != self.new.closure(key))

    def direct_callers(self, key: str) -> bool:
        if self.rules_changed:
            return True
        taken = self.old.rows[key].address_taken, self.new.rows[key].address_taken
        if all(taken):
            return self.any
        if any(taken):
            kind = DependencyKind.DIRECT_CALLERS
            return self.old.digest(kind, key) != self.new.digest(kind, key)
        before, after = self.old.callers(key), self.new.callers(key)
        if before == after and before.isdisjoint(self._disturbed) and key not in self._valued:
            return False
        around = self.old.around(key, before, self.changed)
        if not around.isdisjoint(self.changed):
            return True
        now = around
        if before != after or not before.isdisjoint(self._relinked):
            now = self.new.around(key, after)
        return around != now or (self.old.values_elsewhere(around | self.old.closure(key))
                                 != self.new.values_elsewhere(now | self.new.closure(key)))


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
    differs = _Digests(old, new, changed, rules_changed)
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
            ChangeCause.CALLEE: differs.closure(key) and (
                key not in changed or old.callees(key) != new.callees(key)),
            ChangeCause.INVENTORY_INCOMPLETE: incomplete,
            ChangeCause.DIRECT_CALLERS: not incomplete and differs.direct_callers(key),
        }
        causes = [cause for cause, present in tests.items() if present]
        if key in changed:
            kind = FunctionChangeKind.CHANGED
        elif causes or key in differs.reaching:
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


def called_libraries(row: ExternalAssumption, graph: CallGraph) -> dict[str, bool]:
    """The functions outside the program that a description of compiled code names, and whether that code calls each.

    A call through a pointer can reach every function of the program whose address is taken, as in a digest.
    """
    pins = [item for item in row.describes if item.kind in (DependencyKind.FUNCTION_CLOSURE, DependencyKind.LIBRARY)]
    code = [item.subject for item in pins if item.subject in graph.rows]
    names = [item.subject for item in pins if item.kind is DependencyKind.LIBRARY and item.subject not in graph.rows]
    if not names or not code:
        return {}
    reached = {key for start in code for key in graph.closure(start)}
    called = {name for key in reached for name in graph.rows[key].external_callees}
    return {name: name in called for name in names}


def rebind_contract(contract: ComponentContract, graph: CallGraph,
                    measured: Mapping[tuple[str, str], str]) -> ReboundContract:
    """Move a contract to the inventory's snapshot, re-pinning every assumption to the current code.

    A library function that is compiled into the program is in the inventory, which gives its digest.
    ``measured`` gives current digests of other dependencies outside the code, such as a shared
    library, keyed by ``Dependency.key``. Anything not measured is unknown, which counts as changed. So is
    a library function that a description of compiled code names although that code never calls it. A
    function that is gone, no longer target code, or without lines is reported as missing.
    One that the program has in several compiled versions is reported apart when the contract does
    not say which unit it means. It keeps its old lines only if the versions are at different ones.
    """
    def digest(item: Dependency, called: Mapping[str, bool]) -> str | None:
        if item.kind in CODE_DEPENDENCIES:
            return graph.digest(item.kind, item.subject)
        if item.kind is DependencyKind.LIBRARY and item.subject in graph.rows:
            return graph.digest(DependencyKind.FUNCTION_CLOSURE, item.subject)
        if item.kind is DependencyKind.LIBRARY and not called.get(item.subject, True):
            return None
        return measured.get(item.key)

    changed, assumptions = [], []
    for row in contract.assumptions:
        called = called_libraries(row, graph)
        current = tuple(Dependency(item.kind, item.subject, digest(item, called)) for item in row.describes)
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
