"""Join per-file source facts into a second, independent account of a program's memory operations.

This route has no type information or macro expansion and matches calls by name, so it can be wrong about overloads.
It covers files that no compiler evidence exists for, and it checks what the compiled route says.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
import re
from typing import Any

from . import vocabulary as v
from .source_scan import base

_ROUNDS = 12

# Spellings that a header macro turns into a standard function, so compiled code never shows them.
_MACROS = {
    "lstrcpy": "lstrcpyA", "lstrcat": "lstrcatA", "lstrcmp": "lstrcmpA", "wsprintf": "wsprintfA",
    "_tcscpy": "strcpy", "_tcscat": "strcat", "_tcsncpy": "strncpy", "_tcscpy_s": "strcpy_s", "_tcsncpy_s": "strncpy_s",
    "_tcscmp": "strcmp", "_stprintf": "sprintf", "_stprintf_s": "sprintf_s", "_sntprintf": "_snprintf",
}

KINDS = {
    "arena": v.ARENA, "ring": v.RING, "rotating_buffer": v.ROTATING_BUFFER, "slot_counter": v.SLOT_COUNTER, "pool": v.POOL,
    "free_list": v.FREE_LIST, "free_stack": v.FREE_STACK, "block_heap": v.BLOCK_HEAP, "growable_arena": v.GROWABLE_ARENA,
    "growable_slot": v.GROWABLE_SLOT, "recycler": v.RECYCLER,
}
_HEAP = "heap"
_LOOSE = frozenset({v.ALLOCATE, v.RESIZE, v.RELEASE})  # a size or pointer worked out from a parameter still counts


def standard(name: str) -> v.Standard | None:
    return v.STANDARD.get(_MACROS.get(name, name))


def _last(place: str) -> str:
    return re.split(r"->|\.|::", re.sub(r"\[.*?\]", "", place))[-1]


@dataclass(frozen=True, slots=True)
class Meaning:
    """What calling a function does, with roles by argument number."""

    operation: str
    roles: tuple[tuple[int, str], ...]

    def shape(self) -> tuple[object, ...]:
        return self.operation, self.roles


@dataclass(frozen=True, slots=True)
class Wrapper:
    meaning: Meaning
    callee: str
    chain: tuple[str, ...]  # from the callee down to the standard function, or to ``delete``


@dataclass(slots=True)
class SourceFunction:
    name: str
    base: str
    owner: str
    path: str
    line: int
    name_line: int
    end_line: int
    macro: str
    parameters: list[str | None]
    facts: Mapping[str, Any]

    def at(self) -> str:
        return f"{self.path}:{self.line}"


@dataclass(slots=True)
class SourceAllocator:
    kind: str
    hands_out: str
    state: str
    function: int
    release: list[tuple[int, str]] = field(default_factory=list)  # (function, release or release_all)
    doubts: list[str] = field(default_factory=list)
    read_only: bool = False  # the result is const, so it more likely returns existing data


@dataclass(frozen=True, slots=True)
class SourceCall:
    function: int
    line: int
    column: int
    name: str
    meaning: Meaning
    chain: tuple[str, ...]


class SourceRoute:
    def __init__(self, files: Iterable[Mapping[str, Any]]) -> None:
        self.unread: list[tuple[str, str, str]] = []  # (path, status, reason)
        self.partly_read: dict[str, int] = {}  # path -> bytes the parser could not place
        self.functions: list[SourceFunction] = []
        self.expressions: dict[str, list[tuple[int, int, str, str, tuple[str, ...]]]] = {}
        self.macro_uses: dict[str, list[tuple[str, int]]] = defaultdict(list)
        for row in sorted(files, key=lambda item: item["path"]):
            if row["status"] not in {"ok", "parse_error"}:
                self.unread.append((row["path"], row["status"], row.get("reason", "")))
                continue
            if row["status"] == "parse_error":
                self.partly_read[row["path"]] = row.get("error_bytes", 0)
            self.expressions[row["path"]] = [(line, column, kind, name, tuple(values))
                                             for line, column, kind, name, values in row["expressions"]]
            for macro, lines in row.get("macro_uses", {}).items():
                self.macro_uses[macro] += ((row["path"], line) for line in lines)
            for item in sorted(row["functions"], key=lambda item: item["line"]):
                self.functions.append(SourceFunction(
                    item["name"], item["base"], item.get("owner", ""), item["path"], item["line"], item["name_line"],
                    item["end_line"], item.get("macro", ""), item.get("parameters", []), item))
        self.macro_lines = {place: macro for macro, places in self.macro_uses.items() for place in places}
        self._names_at = {(path, row[0], row[1]): row[3] for path, rows in self.expressions.items() for row in rows}
        self._by_name: dict[str, list[int]] = defaultdict(list)
        self._by_class: dict[str, list[int]] = defaultdict(list)
        for number, function in enumerate(self.functions):
            self._by_name[function.base].append(number)
            if function.owner:
                self._by_class[f"{base(function.owner)}::{function.base}"].append(number)
        self.wrappers: dict[int, Wrapper] = {}
        self.ambiguous: list[str] = []
        self.allocators: list[SourceAllocator] = []
        self.hands_out: dict[int, str] = {}  # function -> what kind of allocator the memory it returns comes from
        self._names: dict[str, tuple[Meaning, tuple[str, ...]]] = {}
        self._members: dict[str, tuple[Meaning, tuple[str, ...]]] = {}
        self._follow_wrappers()
        self._find_allocators()
        self._follow_memory()

    def generated(self, place: tuple[str, int, int], operation: str) -> bool:
        """Whether this route read the place and nobody wrote such an operation there, so the compiler added it."""
        path, line, _ = place
        if path not in self.expressions or (path, line) in self.macro_lines:
            return False
        known = standard(self._names_at.get(place, "").split("::")[-1])
        return known is None or known.operation != operation

    def spelled(self, place: tuple[str, int, int]) -> str:
        """The name of the function called at a place, except a destructor, whose name differs per class."""
        name = base(self._names_at.get(place, ""))
        return "" if name.startswith("~") or name in {"delete", "delete[]", "new", "new[]"} else name

    # Calls -------------------------------------------------------------------------------------------

    def meaning(self, caller: SourceFunction, name: str, qualifier: str) -> tuple[Meaning, tuple[str, ...]] | None:
        """What a call does: by class-qualified name, then by the caller's own class, then by plain name."""
        if qualifier == ".":
            return None if standard(name) else self._names.get(name)
        if qualifier and standard(name) and qualifier not in self._members and not qualifier.startswith(("std::", "::")):
            return None
        for key in (qualifier, f"{base(caller.owner)}::{name}" if caller.owner else ""):
            if key and key in self._members:
                return self._members[key]
            if key and key in self._by_class:
                return None
        return self._names.get(name)

    def calls(self) -> Iterable[SourceCall]:
        """Every call that performs a known memory operation."""
        for number, function in enumerate(self.functions):
            for name, _, line, column, qualifier in function.facts["calls"]:
                known = self.meaning(function, name, qualifier)
                if known is not None:
                    yield SourceCall(number, line, column, name, known[0], (name, *known[1]))

    def _follow_wrappers(self) -> None:
        for name in {*v.STANDARD, *_MACROS}:
            if " " in name:
                continue
            # a project may define its own function with a short standard name
            own = any(not self.functions[number].owner for number in self._by_name.get(name, ()))
            if len(name) > 5 or not own:
                known = standard(name)
                self._names[name] = (Meaning(known.operation, known.roles), ())
        callers: dict[str, set[int]] = defaultdict(set)
        for number, function in enumerate(self.functions):
            for call in function.facts["calls"]:
                callers[call[0]].add(number)
        pending, rounds = set(range(len(self.functions))), 0
        while pending and rounds < _ROUNDS:
            rounds += 1
            found = {}
            for number in sorted(pending - set(self.wrappers)):
                wrapper = self._wrapper(self.functions[number])
                if wrapper is not None:
                    found[number] = wrapper
            self.wrappers.update(found)
            pending = self._publish({self.functions[number].base for number in found}, callers)
        self.ambiguous = sorted({
            function.base for function in map(self.functions.__getitem__, self.wrappers) if function.base not in self._names
            and f"{base(function.owner)}::{function.base}" not in self._members})

    def _wrapper(self, function: SourceFunction) -> Wrapper | None:
        if (standard(function.base) and not function.owner) or function.base.startswith("operator"):
            return None
        for name, arguments, _, _, qualifier in function.facts["calls"]:
            known = self.meaning(function, name, qualifier)
            if known is None or (name == function.base and not (standard(name) and function.owner)):
                continue
            meaning, chain = known
            loose = meaning.operation in _LOOSE
            roles: dict[int, str] = {}
            for position, role in meaning.roles:
                if position < len(arguments) and (arguments[position] >= 0 or (loose and arguments[position] < -1)):
                    passed = arguments[position]
                    roles[passed if passed >= 0 else -2 - passed] = role
            if meaning.operation == v.ALLOCATE and not {v.SIZE, v.COUNT, v.SOURCE} & set(roles.values()):
                continue
            if not set(v.REQUIRED[meaning.operation]) <= set(roles.values()):
                continue
            if meaning.operation in {v.ALLOCATE, v.RESIZE} and name not in function.facts.get("result_of", ()):
                continue
            return Wrapper(Meaning(meaning.operation, tuple(sorted(roles.items()))), name, (name, *chain))
        if function.facts.get("deletes"):
            return Wrapper(Meaning(v.RELEASE, ((function.facts["deletes"][0], v.RELEASED),)), "delete", ("delete",))
        return None

    def _publish(self, names: Iterable[str], callers: Mapping[str, set[int]]) -> set[int]:
        """Make a name mean something once every body with that name agrees."""
        pending: set[int] = set()
        for name in sorted(names):
            keys = {f"{base(self.functions[number].owner)}::{name}" for number in self._by_name[name]
                    if self.functions[number].owner}
            for key in sorted(keys - set(self._members)):
                agreed = self._agreed(self._by_class[key])
                if agreed is not None:
                    self._members[key] = agreed
                    pending |= callers[name]
            if name in self._names or standard(name):
                continue
            agreed = self._agreed(self._by_name[name])
            if agreed is not None:
                self._names[name] = agreed
                pending |= callers[name]
        return pending

    def _agreed(self, numbers: list[int]) -> tuple[Meaning, tuple[str, ...]] | None:
        found = [self.wrappers.get(number) for number in numbers]
        if not found or None in found or len({item.meaning.shape() for item in found}) != 1:
            return None
        return found[0].meaning, found[0].chain

    # Allocators --------------------------------------------------------------------------------------

    def _find_allocators(self) -> None:
        nearby: dict[str, list[int]] = defaultdict(list)
        for number, function in enumerate(self.functions):
            nearby[function.owner or function.path].append(number)
        heap = {"new", *(name for name, (meaning, _) in self._names.items() if meaning.operation == v.ALLOCATE)}
        seen: set[tuple[int, str, str]] = set()
        for number, function in enumerate(self.functions):
            kinds = [tuple(item) for item in function.facts["kinds"]]
            if any(position in self.functions[other].facts.get("writes_through", ())
                   for name, position in function.facts.get("maybe_pool", ()) for other in self._by_name.get(name, ())):
                kinds.append(("pool", "set by callee"))
            for kind, state in kinds:
                if (number, kind, state) in seen:
                    continue
                seen.add((number, kind, state))
                handle = kind.startswith("handle_")
                item = SourceAllocator(KINDS[kind.removeprefix("handle_")], "handle" if handle else "pointer", state, number,
                                       read_only=bool(function.facts.get("constant_result")))
                item.release = self._releases(item, nearby[function.owner or function.path])
                from_heap = bool(heap & set(function.facts.get("result_of", ())))
                if item.kind == v.FREE_STACK and not item.release:
                    continue
                if item.kind == v.RECYCLER and not from_heap:
                    if not item.release:
                        continue
                    item.doubts.append("no new memory when the container is empty, so it may be a queue of messages")
                if item.read_only:
                    item.doubts.append("returns a pointer to const, so it may only read existing data")
                self.allocators.append(item)
            if function.facts.get("operator_new") and function.owner and not kinds and any(
                    known is not None and known[0].operation == v.ALLOCATE for name, _, _, _, qualifier in function.facts["calls"]
                    for known in [self.meaning(function, name, qualifier)]):
                item = SourceAllocator(v.CLASS_HEAP, "pointer", "", number)
                item.release = [(other, v.RELEASE) for other in nearby[function.owner]
                                if self.functions[other].facts.get("operator_delete")]
                self.allocators.append(item)

    def _releases(self, item: SourceAllocator, nearby: list[int]) -> list[tuple[int, str]]:
        key = ("[" if item.kind == v.FREE_STACK else "") + _last(item.state)
        found = []
        for number in nearby:
            if number == item.function:
                continue
            facts = self.functions[number].facts

            def has(*names: str) -> bool:
                return any(key == _last(place) for name in names for place in facts.get(name, ()))

            if item.kind in {v.FREE_LIST, v.FREE_STACK}:
                how = v.RELEASE if has("pushes") else ""
            elif item.kind in {v.ARENA, v.RING, v.SLOT_COUNTER}:
                how = v.RESET if has("zeroed", "moved") else ""
            elif item.kind == v.RECYCLER:
                how = v.RELEASE if has("puts") else ""
            elif item.kind in {v.GROWABLE_ARENA, v.GROWABLE_SLOT}:
                how = v.RESET if has("cleared") else ""
            elif item.kind == v.BLOCK_HEAP:
                how = v.RELEASE if facts.get("steps_back") or key in facts.get("marks", ()) else ""
            elif item.kind == v.POOL:
                how = v.RELEASE if has("flags_cleared") or key in facts.get("marks", ()) or (
                    item.state == "set by callee" and facts.get("flags_cleared")) else ""
            else:
                how = ""
            if how:
                found.append((number, how))
        return found

    def _follow_memory(self) -> None:
        """Which other functions return memory that came from an allocator or the heap."""
        source = {"new": _HEAP}
        for item in self.allocators:
            name = self.functions[item.function].base
            if not item.read_only and len(self._by_name[name]) == 1:
                source.setdefault(name, item.kind)
        for name, (meaning, _) in self._names.items():
            if meaning.operation == v.ALLOCATE:
                source.setdefault(name, _HEAP)
        grew = True
        while grew:
            grew = False
            for number, function in enumerate(self.functions):
                if number in self.hands_out:
                    continue
                kind = next((source[name] for name in function.facts.get("result_of", ())
                             if name in source and name != function.base), None)
                if kind is None:
                    continue
                self.hands_out[number] = kind
                if len(self._by_name[function.base]) == 1 and function.base not in source:
                    source[function.base] = kind
                    grew = True

    def named(self, name: str) -> list[int]:
        """Functions with this plain name."""
        return self._by_name.get(base(name), [])

    def summary(self) -> dict[str, Any]:
        return {
            "files_read": len(self.expressions), "files_partly_read": len(self.partly_read), "files_not_read": len(self.unread),
            "functions": len(self.functions), "wrappers": len(self.wrappers), "ambiguous_names": len(self.ambiguous),
            "allocators_by_kind": dict(sorted(Counter(item.kind for item in self.allocators if not item.read_only).items())),
            "functions_handing_out_memory": len(self.hands_out),
        }
