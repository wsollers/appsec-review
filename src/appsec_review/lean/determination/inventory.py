"""Per-function fingerprints of one compiled snapshot, used to detect what a change affects."""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Set
from dataclasses import dataclass, field
from itertools import pairwise
from typing import Any, ClassVar

from appsec_review.storage.atomic import canonical_json_sha256

from ._fields import Fields, LargeDocument, optional_field, unique_by
from .identity import (
    Dependency,
    DocumentRef,
    FileRef,
    OutsideSource,
    SnapshotRef,
    Tool,
    read_code_place,
    read_snapshot,
    read_tool,
    source_of_unit,
    symbol_key,
)
from .vocabulary import DependencyKind, RepresentationKind

SNAPSHOT_INVENTORY_SCHEMA = "appsec-review/lean-snapshot-inventory/1"


@dataclass(frozen=True, slots=True)
class CodeLines:
    """Whole lines of one source file."""

    source_path: str
    start_line: int
    end_line: int

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> CodeLines:
        read = Fields(raw, where)
        result = cls(read.path("source_path"), read.integer("start_line", 1), read.integer("end_line", 1))
        read.done()
        if result.end_line < result.start_line:
            raise ValueError(f"{where}.end_line precedes start_line")
        return result


@dataclass(frozen=True, slots=True)
class FunctionFingerprint:
    """Digests of one compiled definition.

    ``representation_sha256`` covers the normalized body and every constant it uses, so macro
    changes appear here. ``types_sha256`` covers the layouts it uses and ``build_sha256`` the
    compiler, target and arguments. Paths, line numbers and debug data are left out of all three,
    and the function's own name is left out of ``representation_sha256``, so a renamed copy of a
    function has the same one.

    ``outside`` is set for a body compiled from something that is not the target, such as a system
    header. It stays listed because target code depends on it, but it is never target code. A
    function without any compiled body is named in ``external_callees`` instead.
    ``compiler_generated`` marks a function nobody wrote, such as an implicit destructor.

    ``unit`` is set when the linkage name alone is ambiguous. It is a compiled file, or the header of a
    function that every unit has its own equal copy of.

    ``interface_sha256`` covers the data that conditions about the function can name: the types of its
    parameters, its result and the variables that it uses, with the names and places of the members.
    Pointers count as far as what they point to. A different one does not change the function itself,
    so ``own_digest`` leaves it out. It is None if nothing describes the function, or in an older
    inventory. Two functions without one are not known to have the same interface.

    ``code_elsewhere`` lists the target's lines that are compiled into the function and stand outside
    its own, such as the initial values of members in a constructor. Outside code can have some too.
    Like the function's own lines they say where its code is and are no part of a digest. An older
    inventory does not have them.

    ``receives_object`` says whether a member function gets its object as ``this``. It is False only
    if the debug information calls the function static. None means that it is no member or that this
    is unknown, as in an older inventory. A static function can still be passed a pointer to one.

    ``values_elsewhere_sha256`` covers the initial values of changeable variables that the function names and
    another file defines. ``representation_sha256`` has only their names. A model treats such a variable as
    unknown, so ``own_digest`` leaves the values out, but they can decide what a caller passes. The same goes
    for a constant that several files define differently. It is None if there is no such variable, or in an
    older inventory.
    """

    linkage_name: str
    unit: str | None
    qualified_name: str
    source_path: str | None
    start_line: int | None
    end_line: int | None
    compiler_generated: bool
    outside: OutsideSource | None
    representation_sha256: str
    types_sha256: str
    build_sha256: str
    source_text_sha256: str | None
    callees: tuple[str, ...]
    external_callees: tuple[str, ...]
    address_taken: bool
    has_indirect_calls: bool
    interface_sha256: str | None = optional_field(None)
    code_elsewhere: tuple[CodeLines, ...] = optional_field(())
    receives_object: bool | None = optional_field(None)
    values_elsewhere_sha256: str | None = optional_field(None)

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> FunctionFingerprint:
        read = Fields(raw, where)
        result = cls(
            read.symbol("linkage_name"), read.optional("unit", read.path), read.text("qualified_name", 5000),
            *read_code_place(read), read.sha256("representation_sha256"), read.sha256("types_sha256"), read.sha256("build_sha256"),
            read.optional("source_text_sha256", read.sha256), read.keys("callees"),
            read.keys("external_callees"), read.boolean("address_taken"), read.boolean("has_indirect_calls"),
            read.optional("interface_sha256", read.sha256),
            read.optional("code_elsewhere", lambda name: read.items(name, CodeLines.from_mapping, limit=100_000)) or (),
            read.optional("receives_object", read.boolean),
            read.optional("values_elsewhere_sha256", read.sha256),
        )
        read.done()
        rows = sorted(result.written_at, key=lambda row: (row.source_path, row.start_line))
        if any(row.source_path == after.source_path and after.start_line <= row.end_line for row, after in pairwise(rows)):
            raise ValueError(f"{where}.code_elsewhere names a line twice")
        return result

    @property
    def key(self) -> str:
        return symbol_key(self.linkage_name, self.unit)

    @property
    def in_target(self) -> bool:
        return self.outside is None

    @property
    def written_at(self) -> tuple[CodeLines, ...]:
        """All known lines of the target that are in it, its own first."""
        if self.in_target and self.source_path and self.start_line and self.end_line:
            return CodeLines(self.source_path, self.start_line, self.end_line), *self.code_elsewhere
        return self.code_elsewhere

    @property
    def own_digest(self) -> str:
        return canonical_json_sha256([
            self.key, self.representation_sha256, self.types_sha256, self.build_sha256,
            sorted(self.callees), sorted(self.external_callees), self.has_indirect_calls,
        ])


def _function_key(raw: object, where: str) -> str:
    return Fields({"value": raw}, where).text("value", 5000)


@dataclass(frozen=True, slots=True)
class IncompleteUnit:
    path: str
    reason: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> IncompleteUnit:
        read = Fields(raw, where)
        result = cls(read.path("path"), read.text("reason"))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class FileVersion:
    """One of several versions of a source file, which the build compiled with other options for another program.

    ``objects`` are the object files with this version, and ``programs`` the programs that they can be part of. Both
    are paths in the build's folder. No program is named if the build did not record what it linked.
    """

    unit: str
    source_path: str
    objects: tuple[str, ...]
    programs: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> FileVersion:
        read = Fields(raw, where)
        result = cls(read.path("unit"), read.path("source_path"), read.scalars("objects", "path"),
                     read.scalars("programs", "path"))
        read.done()
        if source_of_unit(result.unit) != result.source_path:
            raise ValueError(f"{where}.unit is not a version of {result.source_path}")
        return result


@dataclass(frozen=True, slots=True)
class SnapshotInventory(LargeDocument):
    """Every compiled function of a build, including those outside any component contract.

    Count target code with ``in_target``: the list also holds the outside code it depends on.

    ``normalization`` names the rules that turned a body into a digest. Digests made under
    different rules are never equal, so changing the rules invalidates everything built on them.

    ``unit_count`` is how many files the build compiles, with those in ``incomplete_units``. It is
    null in inventories from before it was recorded.

    ``file_versions`` lists the versions of each file from which the build makes different code for different
    programs. Each is a unit of its own and counts in ``unit_count``. ``unit`` of a function says which one it is
    from, unless its code is the same in all of them.

    ``generated_sources`` are the files that the build wrote and compiled or included. The target's
    checkout does not have them, so their text is published next to the inventory.

    ``before_main`` are the functions that the program loader starts before ``main``, in the order of their
    priority. Most of them give global variables their first value. It is None in older inventories, which
    is not the same as none.
    """

    SCHEMA: ClassVar[str] = SNAPSHOT_INVENTORY_SCHEMA

    inventory_id: str
    snapshot: SnapshotRef
    build_profile: str
    representation: RepresentationKind
    normalization: str
    extractor: Tool
    functions: tuple[FunctionFingerprint, ...]
    incomplete_units: tuple[IncompleteUnit, ...]
    unit_count: int | None = optional_field(None)
    generated_sources: tuple[FileRef, ...] = optional_field(())
    before_main: tuple[str, ...] | None = optional_field(None)
    file_versions: tuple[FileVersion, ...] = optional_field(())

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> SnapshotInventory:
        read = Fields(raw, "inventory")
        read.schema(cls.SCHEMA)
        result = cls(
            read.identifier("inventory_id"), read_snapshot(read), read.identifier("build_profile"),
            read.enum("representation", RepresentationKind), read.identifier("normalization"),
            read_tool(read, "extractor"),
            read.items("functions", FunctionFingerprint.from_mapping, limit=1_000_000),
            read.items("incomplete_units", IncompleteUnit.from_mapping, limit=100_000),
            read.optional("unit_count", read.integer),
            read.optional("generated_sources", lambda name: read.items(name, FileRef.from_mapping, limit=100_000)) or (),
            read.optional("before_main", lambda name: read.items(name, _function_key, limit=1_000_000)),
            read.optional("file_versions", lambda name: read.items(name, FileVersion.from_mapping, limit=100_000)) or (),
        )
        read.done()
        unique_by(result.generated_sources, lambda row: row.path, "inventory.generated_sources")
        unique_by(result.file_versions, lambda row: row.unit, "inventory.file_versions")
        if result.unit_count is not None and result.unit_count < len(result.incomplete_units):
            raise ValueError("inventory.unit_count is smaller than the number of incomplete units")
        known = unique_by(result.functions, lambda row: row.key, "inventory.functions")
        for row in result.functions:
            missing = sorted(key for key in row.callees if key not in known)
            if missing:
                raise ValueError(f"inventory function {row.key} calls {missing[0]}, which is not listed; "
                                 "list functions without a body under external_callees")
        started = result.before_main or ()
        if len(set(started)) != len(started) or not known.keys() >= set(started):
            raise ValueError("inventory.before_main names a function twice or one that is not listed")
        return result

    @property
    def ref(self) -> DocumentRef:
        return DocumentRef.of(self.inventory_id, self)


@dataclass(slots=True)
class CallGraph:
    """Closure and caller digests over one inventory.

    An indirect call may reach any function whose address is taken, and such a function may be
    called from anywhere, so both cases widen the digest instead of being ignored. A caller digest
    includes the functions its callers use, because one of those may check the input. When a unit
    failed to compile, callers cannot be enumerated and caller digests are unknown.

    Caller digests and the digest of the program also cover the initial values that other files give to
    the variables used there. For a caller digest this includes the function itself and what it calls, because
    a condition at its entry can be about such a variable. The closure digest leaves these values out.

    Code that runs before ``main`` calls nobody's callers but sets the variables that they read. So the digest of
    all callers also covers what the loader starts and everything that this code can run, and so does the digest
    of the program. An older inventory does not say what that is, and its digests are never equal to newer ones.
    """

    inventory: SnapshotInventory
    rows: dict[str, FunctionFingerprint] = field(init=False)
    _own: dict[str, str] = field(init=False)
    _callers: dict[str, set[str]] = field(init=False)
    _address_taken: tuple[str, ...] = field(init=False)
    _indirect: tuple[str, ...] = field(init=False)
    _program: str = field(init=False)
    _digests: dict[tuple[DependencyKind, str], str | None] = field(init=False, repr=False, compare=False, default_factory=dict)

    def __post_init__(self) -> None:
        self.rows = {row.key: row for row in self.inventory.functions}
        self._own = {key: row.own_digest for key, row in self.rows.items()}
        self._address_taken = tuple(sorted(row.key for row in self.inventory.functions if row.address_taken))
        self._indirect = tuple(sorted(row.key for row in self.inventory.functions if row.has_indirect_calls))
        # Direct calls only. The indirect ones can be millions of pairs, so ``_reach`` and ``callers`` add them.
        self._callers = {key: set() for key in self.rows}
        for row in self.inventory.functions:
            for callee in row.callees:
                self._callers[callee].add(row.key)
        self._program = self._digest(self.rows, self.rows, started=self.inventory.before_main)

    def callees(self, key: str) -> tuple[str, ...]:
        row = self.rows[key]
        return (*row.callees, *self._address_taken) if row.has_indirect_calls else row.callees

    def _reach(self, starts: Iterable[str], *, backwards: bool = False, without: str | None = None,
               stop: Set[str] = frozenset()) -> set[str]:
        """These functions and all they can call, or with ``backwards`` all that can call them, but never ``without``.

        Every indirect call can reach every address-taken function. So the first member of one group adds the whole
        other group, and the next ones add nothing. The set is incomplete once it contains a member of ``stop``.
        """
        seen = set(starts) - {without}
        pending, joined = list(seen) if seen.isdisjoint(stop) else [], False
        while pending:
            row = self.rows[pending.pop()]
            found: Iterable[str] = self._callers[row.key] if backwards else row.callees
            if not joined and (row.address_taken if backwards else row.has_indirect_calls):
                joined, found = True, (*found, *(self._indirect if backwards else self._address_taken))
            for item in found:
                if item != without and item not in seen:
                    seen.add(item)
                    if item in stop:
                        return seen
                    pending.append(item)
        return seen

    def _digest(self, keys: Iterable[str], used: Iterable[str] = (), started: tuple[str, ...] | None = None) -> str:
        """Digest of these functions, of the initial values that other files give to variables of those in ``used``,
        and of what starts before ``main``."""
        given = self.values_elsewhere(used)
        return canonical_json_sha256([
            self.inventory.representation.value, self.inventory.normalization,
            sorted((key, self._own[key]) for key in keys), *([given] if given else ()),
            *([{"before_main": started}] if started is not None else ())])

    def values_elsewhere(self, keys: Iterable[str]) -> list[tuple[str, str]]:
        """The functions among these that have ``values_elsewhere_sha256``, with it."""
        return sorted((key, value) for key in keys if (value := self.rows[key].values_elsewhere_sha256) is not None)

    def closure(self, key: str) -> set[str]:
        """The function and everything it can call."""
        return self._reach((key,))

    def affected_by(self, keys: Iterable[str]) -> set[str]:
        """The given functions and everything that can reach them."""
        return self._reach(keys, backwards=True)

    def around(self, key: str, callers: Iterable[str], stop: Set[str] = frozenset()) -> set[str]:
        """The callers and what else they run, which decides what they pass. ``key`` itself is left out.

        The set is incomplete once it contains a member of ``stop``.
        """
        return self._reach(callers, without=key, stop=stop)

    def callers(self, key: str) -> frozenset[str]:
        return frozenset(self._callers[key]).union(self._indirect if self.rows[key].address_taken else ())

    def own_digest(self, key: str) -> str:
        return self._own[key]

    def digest(self, kind: DependencyKind, key: str) -> str | None:
        """Current digest of a code dependency, or None when it is absent or cannot be measured.

        It is kept, because every contract and record that uses a function asks for it again.
        """
        if (kind, key) not in self._digests:
            self._digests[kind, key] = self._measure(kind, key)
        return self._digests[kind, key]

    def _measure(self, kind: DependencyKind, key: str) -> str | None:
        if kind is DependencyKind.PROGRAM:
            return None if self.inventory.incomplete_units else self._program
        if key not in self.rows:
            return None
        if kind is DependencyKind.FUNCTION_CLOSURE:
            return self._digest(self.closure(key))
        if self.inventory.incomplete_units:
            return None
        if kind is DependencyKind.DIRECT_CALLERS:
            return (self._program if self.rows[key].address_taken
                    else self._with_callers(key, self._callers[key]))
        if kind is DependencyKind.TRANSITIVE_CALLERS:
            reached = self._reach((key,), backwards=True)
            return (self._program if any(self.rows[item].address_taken for item in reached)
                    else self._with_callers(key, reached, self.inventory.before_main))
        raise ValueError(f"{kind.value} is not a code dependency")

    def _with_callers(self, key: str, callers: Iterable[str], started: tuple[str, ...] | None = None) -> str:
        around = self.around(key, (*callers, *(started or ())))
        return self._digest(around, around | self.closure(key), started)

    def dependency(self, kind: DependencyKind, key: str) -> Dependency:
        return Dependency(kind, key, self.digest(kind, key))


CODE_DEPENDENCIES = frozenset({
    DependencyKind.FUNCTION_CLOSURE, DependencyKind.DIRECT_CALLERS,
    DependencyKind.TRANSITIVE_CALLERS, DependencyKind.PROGRAM,
})
