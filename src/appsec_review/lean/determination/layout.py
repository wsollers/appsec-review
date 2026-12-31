"""What each byte of a generated input belongs to, worked out from the debug types.

The types say which bytes are a number, which are a pointer and to what, and which belong to a library object,
such as a ``std::string`` or a ``std::map``, and only change together.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import cached_property
from typing import Any

from ..compare.inputs import NODE_LINKS, Buffer, Case
from ..compare.variables import places
from ..extract.debuginfo import NoTypeInfo, Parameter, sizeof, strip
from ..extract.llir import Module

#: A buffer and a place in it. A function or a constant has a number below that of a null pointer.
Pointer = tuple[int, int]
NULL: Pointer = (-1, 0)
#: What a byte of an object belongs to: nothing, a number, or something that only changes as a whole.
PADDING, NUMBER, FIXED = 0, 1, 2
LINKED = ("DW_TAG_pointer_type", "DW_TAG_reference_type", "DW_TAG_rvalue_reference_type")
_CLASS = re.compile(r'identifier: "(_ZTS[^"]+)"')


@dataclass(frozen=True)
class Cell:
    """A part of an object. ``type`` is what it points to or, for a library object, what it holds. ``of`` is the
    type of a tree itself, which also says how its keys compare."""

    at: int
    size: int
    kind: str  # number, float, bool, enum, pointer, away, string, count, vector, end, tree, entries, node or fixed
    type: int | None = None
    values: tuple[int, ...] = ()
    nullable: bool = False
    of: int | None = None


class Types:
    """The parts of each debug type of a module, worked out once."""

    def __init__(self, module: Module) -> None:
        self.module = module
        self.known: dict[int | None, tuple[Cell, ...]] = {}

    @cached_property
    def trees(self) -> bool:
        """Whether an object of the module can have a ``std::map`` or a ``std::set``."""
        return any('name: "_Rb_tree<' in text for text in self.module.meta.values())

    @cached_property
    def classes(self) -> dict[str, int]:
        """The classes that the module defines, by the identifier that they have in every file."""
        return {found[1]: ref for ref, text in self.module.meta.items()
                if (found := _CLASS.search(text)) and "DIFlagFwdDecl" not in text}

    def numbers(self, ref: int | None) -> bool:
        """Whether a pointer to this type leads to plain numbers, or to an array of them. ``void`` counts as bytes."""
        _, d = strip(self.module, ref)
        if d is not None and d.get("tag") == "DW_TAG_array_type":
            return self.numbers(d.get("baseType"))
        return d is None or d["tag_"] == "DIBasicType" and d.get("encoding") not in ("DW_ATE_boolean", "DW_ATE_float")

    def size(self, ref: int | None) -> int:
        """The size of a type, or 0 if it is not known."""
        try:
            return sizeof(self.module, ref)
        except NoTypeInfo:
            return 0

    def cells(self, ref: int | None) -> tuple[Cell, ...]:
        ref, d = strip(self.module, ref)
        if ref not in self.known:
            self.known[ref] = tuple(self._cells(ref, d)) if d is not None else ()
        return self.known[ref]

    def _cells(self, ref: int | None, d: dict[str, Any]) -> Iterator[Cell]:
        m, tag, name, size = self.module, d.get("tag"), str(d.get("name", "")), self.size(ref)
        members = [m.di(e) or {} for e in m.di_list(d.get("elements"))]
        if d["tag_"] == "DIBasicType":
            # All bytes of a ``float`` or ``double`` are a value of it. Of a ``long double`` they are not.
            kinds = {"DW_ATE_boolean": "bool", "DW_ATE_float": "float" if size in (4, 8) else "fixed"}
            yield Cell(0, size, kinds.get(str(d.get("encoding")), "number"), values=(0, 1))
        elif tag == "DW_TAG_enumeration_type":
            yield Cell(0, size, "enum", values=tuple(int(e.get("value", 0)) % (1 << 8 * size) for e in members))
        elif tag in LINKED:
            yield Cell(0, size, "pointer", strip(m, d.get("baseType"))[0], nullable=tag == LINKED[0])
        elif tag == "DW_TAG_array_type":
            base = d.get("baseType")
            each = self.size(base)
            if self.numbers(base):
                yield Cell(0, size, "number")
            else:
                for k in range(size // each if each else 0):
                    yield from moved(self.cells(base), k * each)
        elif tag == "DW_TAG_union_type":
            first = next((e for e in members if e.get("tag") == "DW_TAG_member" and e.get("name") != "_M_empty"), {})
            yield Cell(0, size, "fixed")
            yield from self.cells(first.get("baseType"))
        elif name.startswith("basic_string<char"):
            yield Cell(0, size, "string")
        elif name.startswith("vector<") and not name.startswith("vector<bool"):
            yield Cell(0, size, "vector", self.held(d, 0))
        elif name.startswith("_Rb_tree<"):
            yield Cell(0, size, "tree", self.held(d, 1), of=ref)
        elif name.startswith("_Rb_tree_node<"):
            yield Cell(0, size, "node", self.held(d, 0))
        elif d["tag_"] != "DICompositeType" or name.startswith("function<"):
            yield Cell(0, size, "fixed")
        else:
            for e in members:
                flags, at = str(e.get("flags", "")), int(e.get("offset", 0))
                if e.get("tag") not in ("DW_TAG_member", "DW_TAG_inheritance") or "DIFlagStaticMember" in flags:
                    continue
                if str(e.get("name", "")).startswith("_vptr"):
                    yield Cell(at // 8, 8, "fixed")
                elif "DIFlagBitField" in flags:
                    yield Cell(at // 8, (at % 8 + int(e["size"]) + 7) // 8, "fixed")
                elif self.size(e.get("baseType")):
                    yield from moved(self.cells(e.get("baseType")), at // 8)

    def held(self, d: dict[str, Any], at: int) -> int | None:
        """The element type of a library type, from its template arguments."""
        every = [self.module.di(x) or {} for x in self.module.di_list(d.get("templateParams"))]
        types = [x.get("type") for x in every if x.get("tag_") == "DITemplateTypeParameter"]
        if at >= len(types):
            return None
        return strip(self.module, types[at])[0]


#: The debug type of a variable, and the types of its file if that is not the file of the function.
Held = int | tuple[Types, int]


def moved(cells: Sequence[Cell], by: int) -> Iterator[Cell]:
    return (replace(c, at=c.at + by) for c in cells)


def pointer(to: int | str, at: int) -> Pointer:
    return (to if isinstance(to, int) else -2 - int.from_bytes(to.encode(), "little"), at)


def number_at(b: Buffer, at: int, size: int) -> int | None:
    """The number stored there, if all its bytes are there and plain."""
    raw = b.data[at:at + size] if at >= 0 else []
    if len(raw) != size or None in raw or any(at - 8 < k < at + size for k in b.links):
        return None
    return int.from_bytes(bytes(raw), "little")  # type: ignore[arg-type]


@dataclass
class Layout:
    """What each byte of a case belongs to, and where a pointer to each type may lead.

    A buffer that is missing from ``bytes`` never changes: nothing says what is in it, or two pointers
    disagree about it.
    """

    bytes: dict[int, bytearray] = field(default_factory=dict)
    cells: dict[Pointer, Cell] = field(default_factory=dict)
    homes: dict[int | None, list[Pointer]] = field(default_factory=dict)
    arrays: list[int] = field(default_factory=list)
    library: set[int] = field(default_factory=set)

    def recounted(self, b: int, at: int, count: int, room: int) -> Layout:
        """The layout after the text of a ``std::string``, stored there, got this many characters.
        Nothing else changes, so the case needs no new walk."""
        if b not in self.bytes:
            return self
        codes = self.bytes[b][:at] + bytes([NUMBER]) * count + bytes([FIXED]) * (room - count) + self.bytes[b][at + room:]
        return replace(self, bytes={**self.bytes, b: codes})


class Walk:
    """Follows the types from the parameters and the variables through a case."""

    def __init__(self, types: Types, case: Case, rows: Sequence[Parameter | None], variables: Mapping[str, Held]) -> None:
        self.types, self.case, self.out = types, case, Layout()
        self.trees: dict[Pointer, int | None] = {}
        stored = places(case)
        self.unknown = {b for kind, b in stored.items() if kind not in variables}
        self.claimed: dict[int, Any] = {}
        self.torn: set[int] = set()
        copies: set[int] = set()  # the callee's own objects, which no other pointer leads to
        for row, (kind, to, _) in zip(rows, case.args, strict=False):
            if kind != "p" or isinstance(to, str):
                continue
            if row is None:
                self.follow(None, to)
            elif row.role == "object":
                self.follow(row.type, to)
                self.out.library.add(to)
                copies.add(to)
            elif (cell := passed(types, row)) is not None and cell.kind == "pointer":
                self.follow(cell.type, to)
        for kind, b in stored.items():
            if isinstance(held := variables.get(kind), tuple):
                self.apart(*held, b)
            elif held is not None:
                self.follow(held, b)
        for b in self.torn:
            self.out.bytes.pop(b, None)
        unusable = self.torn | copies | set(stored.values())
        self.out.arrays = [b for b in self.out.arrays if b not in unusable]
        self.out.homes = {t: [p for p in found if p[0] not in unusable] for t, found in self.out.homes.items()}

    def claim(self, b: int, what: Any) -> bool:
        """Whether this is the first time that something says what is in a buffer."""
        if b in self.unknown:
            return False
        if b in self.claimed:
            if self.claimed[b] != what:
                self.torn.add(b)
            return False
        self.claimed[b] = what
        self.out.bytes[b] = bytearray(len(self.case.buffers[b].data))
        return True

    def link(self, b: int, at: int) -> Pointer:
        """Where the pointer that is stored there leads, or null if there is none."""
        return pointer(*self.case.buffers[b].links.get(at, NULL))

    def follow(self, ref: int | None, b: int | str, library: bool = False) -> None:
        if isinstance(b, str) or b < 0:
            return
        ref, _ = strip(self.types.module, ref)
        numbers = self.types.numbers(ref)
        if not self.claim(b, "numbers" if numbers else ref):
            return
        if library:
            self.out.library.add(b)
        length = len(self.case.buffers[b].data)
        if numbers:
            self.mark(b, 0, length, NUMBER)
            if not library:
                self.out.arrays.append(b)
            return
        self.mark(b, 0, length, FIXED)
        each = self.types.size(ref)
        for at in range(0, length - each + 1, each) if each else ():
            self.mark(b, at, each, PADDING)
            self.place(ref, b, at, library)
            if not library:
                self.out.homes.setdefault(ref, []).append((b, at))

    def apart(self, types: Types, ref: int, b: int) -> None:
        """A variable of another file. No type of this file says where its pointers may lead, so they can
        only become null. If a pointer of this file leads there as to an object of the same type, its type counts."""
        numbers = types.numbers(ref)
        own = self.claimed.get(b)
        if isinstance(own, int) and alike(self.types, own, types, ref):
            return
        if not self.claim(b, "numbers" if numbers else (id(types), ref)):
            return
        if numbers:
            self.mark(b, 0, len(self.case.buffers[b].data), NUMBER)
            return
        for c in types.cells(ref):
            self.mark(b, c.at, c.size, NUMBER if c.kind in ("number", "float") else FIXED)
            if c.kind in ("bool", "enum", "pointer"):
                self.out.cells[b, c.at] = replace(c, kind="away", type=None) if c.kind == "pointer" else c

    def mark(self, b: int, at: int, size: int, code: int) -> None:
        self.out.bytes[b][at:at + size] = bytes([code]) * size

    def place(self, ref: int | None, b: int, base: int, library: bool) -> None:
        for c in moved(self.types.cells(ref), base):
            if c.at + c.size > len(self.case.buffers[b].data):
                continue
            self.mark(b, c.at, c.size, NUMBER if c.kind in ("number", "float") else FIXED)
            if c.kind in ("bool", "enum", "pointer"):
                self.out.cells[b, c.at] = c
            if c.kind == "pointer":
                self.follow(c.type, self.link(b, c.at)[0], library)
            elif c.kind == "string":
                self.string(b, c)
            elif c.kind == "vector":
                self.vector(b, c)
            elif c.kind == "tree":
                self.trees[b, c.at] = c.of
                self.out.cells[b, c.at + 40] = replace(c, kind="entries", size=8)
                self.node(self.link(b, c.at + 16)[0], c.type)
            elif c.kind == "node":
                self.inside(b, c.at, c.type)

    def string(self, b: int, c: Cell) -> None:
        count, link = number_at(self.case.buffers[b], c.at + 8, 8), self.link(b, c.at)
        if count is None or link[0] < 0:
            return
        if link == (b, c.at + 16) and count < 16:
            self.mark(b, c.at + 16, count, NUMBER)
        elif link[1] == 0 and count < len(self.case.buffers[link[0]].data) and self.claim(link[0], (b, c.at)):
            self.out.library.add(link[0])
            self.mark(link[0], 0, len(self.case.buffers[link[0]].data), FIXED)
            self.mark(link[0], 0, count, NUMBER)
        else:
            return
        self.out.cells[b, c.at + 8] = replace(c, kind="count")

    def vector(self, b: int, c: Cell) -> None:
        each = self.types.size(c.type)
        (to, start), (last, end), (spare, room) = (self.link(b, c.at + k) for k in (0, 8, 16))
        if to < 0 or start or not to == last == spare or not each or not self.claim(to, (b, c.at)):
            return
        self.out.library.add(to)
        self.mark(to, 0, room, FIXED)
        if self.types.numbers(c.type):
            self.mark(to, 0, end, NUMBER)
            self.out.cells[b, c.at + 8] = replace(c, kind="end")
            return
        self.mark(to, 0, end, PADDING)
        for at in range(0, end - each + 1, each):
            self.place(c.type, to, at, True)

    def node(self, b: int, item: int | None) -> None:
        if b < 0:
            return
        if len(self.case.buffers[b].data) == NODE_LINKS + (self.types.size(item) + 7) // 8 * 8:
            if self.claim(b, ("node", item)):
                self.out.library.add(b)
                self.inside(b, 0, item)
        elif b not in self.unknown:
            self.torn.add(b)

    def inside(self, b: int, at: int, item: int | None) -> None:
        self.mark(b, at, NODE_LINKS, FIXED)
        self.mark(b, at + NODE_LINKS, (self.types.size(item) + 7) // 8 * 8, PADDING)
        self.place(item, b, at + NODE_LINKS, True)
        for k in (16, 24):
            self.node(self.link(b, at + k)[0], item)


def alike(types: Types, one: int | None, others: Types, other: int | None) -> bool:
    """Whether a type of one file is the same structure as one of another file, as far as its name can tell."""
    (_, a), (_, b) = strip(types.module, one), strip(others.module, other)
    return a is not None and b is not None and a.get("name") is not None and all(
        a.get(k) == b.get(k) for k in ("tag", "name", "identifier")) and types.size(one) == others.size(other)


#: The place of a ``std::map`` or a ``std::set``, the types of the file that says so, and its type there.
Tree = tuple[Pointer, Types, int | None]


def trees(types: Types, case: Case, rows: Sequence[Parameter | None], variables: Mapping[str, Held]) -> list[Tree]:
    """Every ``std::map`` and ``std::set`` that the types of a parameter or a variable lead to.

    Each parameter and variable is followed on its own. So a pointer of another type that leads to the same object
    hides nothing, and the types of another file lead as far as those of the function's own file."""
    walks = [Walk(types, replace(case, args=[arg]), (row,), {}) for row, arg in zip(rows, case.args, strict=False)
             if types.trees and row is not None]
    for kind, held in variables.items():
        there, ref = held if isinstance(held, tuple) else (types, held)
        if there.trees:
            walks.append(Walk(there, case, (), {kind: ref}))
    return list(dict.fromkeys((p, walk.types, tree) for walk in walks for p, tree in walk.trees.items()))


def passed(types: Types, row: Parameter | None) -> Cell | None:
    """What a parameter holds, if it is a single value that may change."""
    if row is None:
        return Cell(0, 8, "pointer")
    if row.role not in ("value", "part"):
        return None
    cells = [c for c in types.cells(row.type) if c.at == row.offset]
    if row.role == "part":
        if row.llvm.ty[0] not in ("ptr", "int"):
            return None
        size = 8 if row.llvm.ty[0] == "ptr" else (row.llvm.ty[1] + 7) // 8
        return next((c for c in cells if c.size == size), None)
    _, d = strip(types.module, row.type)
    structure = d is not None and d["tag_"] == "DICompositeType" and d.get("tag") != "DW_TAG_enumeration_type"
    return cells[0] if len(cells) == 1 and not structure else None
