"""What happened to each function of a component since its previous round.

A function has changed if its own code did, or that of a function it calls, or the types of the data that
it works on. Where this cannot be told, it counts as changed. Moving code changes nothing, and neither does
another choice among the compiled copies of a library function: functions are compared by what is in them,
not by the key that an inventory gives them.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from appsec_review.lean.determination.inventory import CallGraph, FunctionFingerprint
from appsec_review.lean.determination.model import ModelFunction, ModelManifest
from appsec_review.lean.determination.tracing import trace_function
from appsec_review.lean.determination.vocabulary import TraceStatus

NAMED = 10


class Change(StrEnum):
    UNCHANGED = "unchanged"
    CHANGED = "changed"
    ADDED = "added"
    REMOVED = "removed"
    #: It had a model and has none now, whether or not its code changed.
    NEWLY_REFUSED = "newly_refused"
    NEWLY_MODELED = "newly_modeled"


class Cause(StrEnum):
    """What differs. The names are those of ``ChangeCause`` where the meaning is the same."""

    NORMALIZATION = "normalization"
    REPRESENTATION = "representation"
    TYPES = "types"
    BUILD = "build"
    INTERFACE = "interface"
    CALLEE = "callee"
    POINTER_CALL = "pointer_call"


@dataclass(frozen=True)
class Version:
    """The function in one of the two rounds. ``modeled`` is None if the component did not have it then."""

    key: str
    source_path: str | None
    start_line: int | None
    end_line: int | None
    modeled: bool | None
    model_sha256: str | None


@dataclass(frozen=True)
class FunctionRow:
    function_id: str
    change: Change
    causes: tuple[Cause, ...]
    reason: str
    #: Up to ``NAMED`` functions that it calls, directly or not, and that are not the same as before.
    changed_callees: tuple[str, ...]
    before: Version | None
    now: Version | None


def _own(row: FunctionFingerprint) -> tuple[object, ...]:
    return (row.linkage_name, row.representation_sha256, row.types_sha256, row.build_sha256,
            row.external_callees, row.has_indirect_calls)


def _by_symbol(graph: CallGraph, other: CallGraph) -> dict[str, list[str]]:
    """The keys that only ``graph`` has, by linkage name."""
    found: dict[str, list[str]] = defaultdict(list)
    for key, row in graph.rows.items():
        if key not in other.rows:
            found[row.linkage_name].append(key)
    return found


def _named(names: Iterable[str]) -> str:
    listed = list(names)
    more = f" and {len(listed) - NAMED} more" if len(listed) > NAMED else ""
    return ", ".join(listed[:NAMED]) + more


class Comparison:
    """Two inventories of one build profile, compared by the content of their functions."""

    def __init__(self, old: CallGraph, new: CallGraph) -> None:
        self.old, self.new = old, new
        self.same_rules = (old.inventory.normalization == new.inventory.normalization
                           and old.inventory.representation is new.inventory.representation)
        self._content = self._classes()
        self._unmatched = [_by_symbol(old, new), _by_symbol(new, old)]
        self._pointed = [frozenset(self._content[n, key] for key, row in graph.rows.items() if row.address_taken)
                         for n, graph in enumerate((old, new))]

    def _classes(self) -> dict[tuple[int, str], int]:
        """A number for every function of both. Two have the same if they and all they call by name are the same.

        Starts with the own code, and splits functions apart while they call functions with different numbers.
        """
        rows = {(n, key): row for n, graph in enumerate((self.old, self.new)) for key, row in graph.rows.items()}
        numbers: dict[object, int] = {}
        found = {at: numbers.setdefault(_own(row), len(numbers)) for at, row in rows.items()}
        while True:
            count, numbers = len(numbers), {}
            found = {(n, key): numbers.setdefault((found[n, key], frozenset(found[n, x] for x in row.callees)), len(numbers))
                     for (n, key), row in rows.items()}
            if len(numbers) == count:
                return found

    @staticmethod
    def _called(graph: CallGraph, key: str) -> set[str]:
        """The function and all it calls by name, directly or not."""
        seen, todo = {key}, [key]
        while todo:
            new = set(graph.rows[todo.pop()].callees) - seen
            seen |= new
            todo += new
        return seen

    def now(self, key: str) -> str | None:
        """The key that a function of the old inventory has in the new one."""
        return self._counterpart(key, self.old, self.new, *self._unmatched)

    def before(self, key: str) -> str | None:
        """The key that a function of the new inventory has in the old one."""
        return self._counterpart(key, self.new, self.old, *reversed(self._unmatched))

    @staticmethod
    def _counterpart(key: str, start: CallGraph, end: CallGraph, here: Mapping[str, list[str]],
                     there: Mapping[str, list[str]]) -> str | None:
        """The same function in the other inventory. A key names a file only while there are several versions."""
        if key in end.rows or key not in start.rows:
            return key if key in end.rows else None
        symbol = start.rows[key].linkage_name
        found = there.get(symbol, [])
        return found[0] if len(here[symbol]) == len(found) == 1 else None

    def causes(self, old: str, new: str) -> tuple[Cause, ...]:
        if not self.same_rules:
            return (Cause.NORMALIZATION,)
        before, after = self.old.rows[old], self.new.rows[new]
        calls = [{self._content[n, x] for x in row.callees} for n, row in enumerate((before, after))]
        tests = {
            Cause.REPRESENTATION: before.linkage_name != after.linkage_name
            or before.representation_sha256 != after.representation_sha256,
            Cause.TYPES: before.types_sha256 != after.types_sha256,
            Cause.BUILD: before.build_sha256 != after.build_sha256,
            Cause.INTERFACE: before.interface_sha256 != after.interface_sha256 or not (
                before.interface_sha256 or before.compiler_generated),  # The compiler's own code can have no types.
            Cause.CALLEE: calls[0] != calls[1] or before.external_callees != after.external_callees,
            Cause.POINTER_CALL: self._pointer_call(old, new),
        }
        return tuple(cause for cause, differs in tests.items() if differs)

    def _pointer_call(self, old: str, new: str) -> bool:
        """Whether it can now run other code through a function pointer."""
        incomplete = self.old.inventory.incomplete_units or self.new.inventory.incomplete_units
        return (self._pointed[0] != self._pointed[1] or bool(incomplete)) and any(
            graph.rows[x].has_indirect_calls
            for graph, key in ((self.old, old), (self.new, new)) for x in self._called(graph, key))

    def changed_callees(self, old: str, new: str) -> tuple[str, ...]:
        """The functions that it calls by name, directly or not, whose own code is not the same. Those of the target first."""
        versions: dict[str, tuple[set[object], set[object]]] = defaultdict(lambda: (set(), set()))
        shown: dict[str, tuple[bool, str]] = {}
        for n, (graph, key) in enumerate(((self.old, old), (self.new, new))):
            for x in self._called(graph, key) - {key}:
                row = graph.rows[x]
                versions[row.linkage_name][n].add(_own(row))
                shown[row.linkage_name] = not row.in_target, row.qualified_name
        return tuple(name for _, name in sorted({shown[symbol] for symbol, (a, b) in versions.items() if a != b}))


SAME = "Its code, the types it works on and everything it calls are the same."


def _files(graph: CallGraph) -> str:
    return _named(row.path for row in graph.inventory.incomplete_units)


def _version(key: str | None, graph: CallGraph, row: ModelFunction | None) -> Version | None:
    if key is None:
        return None
    found = graph.rows[key]
    return Version(key, found.source_path, found.start_line, found.end_line,
                   None if row is None else row.modeled, None if row is None else row.model_sha256)


def _difference(causes: tuple[Cause, ...], callees: tuple[str, ...]) -> str:
    """Each cause in words."""
    if Cause.NORMALIZATION in causes:
        return "Compiled code is described in another way than in the previous round, so it cannot be compared."
    said = []
    if Cause.REPRESENTATION in causes:
        said.append("Its compiled code is different.")
    if Cause.TYPES in causes:
        said.append("The layout of a type in its code is different.")
    if Cause.BUILD in causes:
        said.append("The compiler or its options are different.")
    if Cause.INTERFACE in causes:
        said.append("The type of a parameter, its result or a variable it uses is different, or was not recorded.")
    if Cause.CALLEE in causes and callees:
        said.append(f"What it calls is different: {_named(callees)}.")
    elif Cause.CALLEE in causes:
        said.append("It calls other functions.")
    if causes == (Cause.POINTER_CALL,):
        said.append("Its code and everything it calls by name are the same, but it also calls through a pointer, "
                    "and the functions that such a call can reach are not all the same.")
    return " ".join(said)


def _row(name: str, c: Comparison, old: str | None, new: str | None,
         before: ModelFunction | None, now: ModelFunction | None) -> FunctionRow:
    causes: tuple[Cause, ...] = ()
    callees: tuple[str, ...] = ()
    had = before is not None and before.modeled
    has = now is not None and now.modeled
    refused = f"It has no model any more: {now.not_modeled_detail}" if had and now is not None and not has else None
    if new is None and c.new.inventory.incomplete_units:
        change = Change.NEWLY_REFUSED if had else Change.CHANGED
        reason = f"It is not in this build, and this did not compile: {_files(c.new)}."
    elif new is None and old is None:
        change = Change.CHANGED if c.old.inventory.incomplete_units else Change.UNCHANGED
        reason = "Neither build has it."
        if change is Change.CHANGED:
            reason += f" In the previous round this did not compile: {_files(c.old)}."
    elif new is None:
        assert old is not None
        trace = trace_function(old, c.old, c.new)
        change, reason = Change.REMOVED, "The build does not have it any more."
        if trace.status is TraceStatus.MOVED and trace.key is not None:
            reason += f" It may be {c.new.rows[trace.key].qualified_name} now: {trace.reason}."
        elif trace.status is TraceStatus.UNKNOWN:
            reason += f" It may exist under another name: {trace.reason}."
    elif old is None:
        change, reason = Change.ADDED, "The previous build does not have it."
        if c.old.inventory.incomplete_units:
            reason += f" It may have been in what did not compile then: {_files(c.old)}."
    else:
        causes = c.causes(old, new)
        callees = c.changed_callees(old, new) if Cause.CALLEE in causes else ()
        same_model = had and has and before.model_sha256 == now.model_sha256
        reason = _difference(causes, callees) or SAME
        if causes == (Cause.POINTER_CALL,) and same_model:
            change, reason = Change.UNCHANGED, f"{reason} Its model covers these calls and is the same."
        else:
            change = Change.CHANGED if causes else Change.UNCHANGED
        if refused:
            change, reason = Change.NEWLY_REFUSED, f"{refused} {reason}"
        elif has and before is not None and not had:
            change, reason = Change.NEWLY_MODELED, f"It had no model before: {before.not_modeled_detail} {reason}"
        elif change is Change.UNCHANGED and had and has and not same_model:
            reason += " Its model is another one, because the tools that write it changed."
        if now is None or before is None:
            reason += f" The component {'does not have it any more' if now is None else 'did not have it before'}."
    return FunctionRow(name, change, causes, reason, callees[:NAMED],
                       _version(old, c.old, before), _version(new, c.new, now))


def _pairs(c: Comparison, previous: ModelManifest, manifest: ModelManifest) -> Iterator[
        tuple[str, str | None, str | None, ModelFunction | None, ModelFunction | None]]:
    """The functions of the target in either manifest: name, both keys and both rows."""
    old_rows = {row.key: row for row in previous.functions if row.in_target}
    by_id = {row.function_id: row for row in old_rows.values()}
    left = dict(old_rows)
    for row in manifest.functions:
        if not row.in_target:
            continue
        new = row.key if row.key in c.new.rows else None
        old = c.before(row.key) if new else row.key if row.key in c.old.rows else None
        same = by_id.get(row.function_id)
        if old is None and same is not None and same.key not in c.new.rows:
            old = same.key if same.key in c.old.rows else None  # The contract says that it is the same function.
        before = old_rows.get(old or (same.key if same else row.key))
        if before is not None:
            left.pop(before.key, None)
        yield row.function_id, old, new, before, row
    for key, row in left.items():
        old = key if key in c.old.rows else None
        new = c.now(key) if old else key if key in c.new.rows else None
        yield row.function_id, old, new, row, None


def function_rows(c: Comparison, previous: ModelManifest, manifest: ModelManifest) -> tuple[FunctionRow, ...]:
    """One row for every function of the target that the component has now or had in its previous round."""
    return tuple(sorted((_row(name, c, *rest) for name, *rest in _pairs(c, previous, manifest)),
                        key=lambda row: row.function_id))


def counted(rows: Iterable[FunctionRow]) -> dict[str, int]:
    """How many functions had each fate. Those that only a call through a pointer puts in doubt are apart."""
    counts: dict[str, int] = defaultdict(int)
    for row in rows:
        only_pointers = row.change is Change.CHANGED and row.causes == (Cause.POINTER_CALL,)
        counts[f"{row.change}:{Cause.POINTER_CALL}" if only_pointers else str(row.change)] += 1
    return dict(sorted(counts.items()))


def new_elsewhere(graph: CallGraph, earlier: Iterable[Comparison], covered: Collection[str]) -> list[dict[str, Any]]:
    """Functions of the target that no earlier inventory has and that no component covers, in source order."""
    earlier = list(earlier)
    known = {(row.linkage_name, row.source_path) for c in earlier for row in c.old.rows.values()}
    unknown = {row.path for c in earlier for row in c.old.inventory.incomplete_units}
    rows = [row for row in graph.inventory.functions
            if row.in_target and not row.compiler_generated and row.key not in covered
            and row.source_path not in unknown and (row.linkage_name, row.source_path) not in known
            and all(c.before(row.key) is None for c in earlier)]
    return [{"key": row.key, "name": row.qualified_name, "source_path": row.source_path, "start_line": row.start_line}
            for row in sorted(rows, key=lambda row: (row.source_path or "", row.start_line or 0, row.key))]
