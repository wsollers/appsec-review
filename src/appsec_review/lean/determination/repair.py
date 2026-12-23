"""Change a generated input until it meets what a statement asks of it.

Few random inputs meet several exact conditions at once. This works on one input at a time: it picks
conditions that are not met, changes an argument, some bytes, a size or a pointer, and keeps the change
if no more is wrong than before. Lean still decides which inputs are allowed, so a mistake in here
only makes the search weaker.

A contract does not always say how the parts of a library object belong together, and an input that no
program could have would make a failure look real. So the types decide what may change:

* A number can take any value, a ``bool`` only 0 and 1, and an enumeration only its enumerators.
* A pointer can only lead to an object of its own type that the input already has. One to a function
  can only become null. Pointers to virtual tables stay as generated, and so do ``std::function``
  objects.
* A structure that arrives in a register changes member by member. Only its numbers do.
* Only plain arrays of numbers grow. The characters of a ``std::string`` and the numbers in a
  ``std::vector`` can change, and their count changes together with everything that records it. The other
  links and counts of library objects stay as generated.
* A variable of the program can change like an object of its type, but not its size, and no pointer is led to
  it. One without a debug type stays as generated.
"""

from __future__ import annotations

import random
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import cached_property
from math import log2
from typing import Any

from ..compare.inputs import NODE_LINKS, Buffer, Case
from ..compare.variables import PREFIX, places
from ..extract.debuginfo import NoTypeInfo, Parameter, sizeof, strip
from ..extract.llir import Module
from .stated import CHAINS, Node, Stated

#: The size up to which an array of an input can grow.
LARGEST = 1 << 16
#: How often a case is changed at most, and how many terms are evaluated for that.
STEPS, WORK = 60, 20_000
#: The most entries of a chain that are looked at.
ENTRIES = 64

#: A buffer and a place in it. A function or a constant has a number below that of a null pointer.
Pointer = tuple[int, int]
NULL: Pointer = (-1, 0)
#: What a byte of an object belongs to: nothing, a number, or something that only changes as a whole.
PADDING, NUMBER, FIXED = 0, 1, 2
MIRRORED = {"=": "=", "≠": "≠", "<": ">", ">": "<", "≤": "≥", "≥": "≤"}
OPPOSITE = {"=": "≠", "≠": "=", "<": "≥", "≥": "<", "≤": ">", ">": "≤"}
LINKED = ("DW_TAG_pointer_type", "DW_TAG_reference_type", "DW_TAG_rvalue_reference_type")


@dataclass(frozen=True)
class Cell:
    """A part of an object. ``type`` is what it points to or, for a library object, what it holds. ``of`` is the
    type of a tree itself, which also says how its keys compare."""

    at: int
    size: int
    kind: str  # number, bool, enum, pointer, string, count, vector, end, tree, node or fixed
    type: int | None = None
    values: tuple[int, ...] = ()
    nullable: bool = False
    of: int | None = None


class Types:
    """The parts of each debug type of a module, worked out once."""

    def __init__(self, module: Module) -> None:
        self.module = module
        self.known: dict[int | None, tuple[Cell, ...]] = {}

    def numbers(self, ref: int | None) -> bool:
        """Whether a pointer to this type leads to plain numbers. ``void`` counts as bytes."""
        _, d = strip(self.module, ref)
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
            kinds = {"DW_ATE_boolean": "bool", "DW_ATE_float": "fixed"}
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
    disagree about it. ``trees`` has the type of each ``std::map`` and ``std::set``.
    """

    bytes: dict[int, bytearray] = field(default_factory=dict)
    cells: dict[Pointer, Cell] = field(default_factory=dict)
    homes: dict[int | None, list[Pointer]] = field(default_factory=dict)
    arrays: list[int] = field(default_factory=list)
    library: set[int] = field(default_factory=set)
    trees: dict[Pointer, int | None] = field(default_factory=dict)


class _Walk:
    """Follows the types from the parameters and the variables through a case."""

    def __init__(self, types: Types, case: Case, rows: Sequence[Parameter | None], variables: Mapping[str, int]) -> None:
        self.types, self.case, self.out = types, case, Layout()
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
            if kind in variables:
                self.follow(variables[kind], b)
        for b in self.torn:
            self.out.bytes.pop(b, None)
        unusable = self.torn | copies | set(stored.values())
        self.out.arrays = [b for b in self.out.arrays if b not in unusable]
        self.out.homes = {t: [p for p in found if p[0] not in unusable] for t, found in self.out.homes.items()}
        self.out.trees = {p: tree for p, tree in self.out.trees.items() if p[0] not in self.torn}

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

    def mark(self, b: int, at: int, size: int, code: int) -> None:
        self.out.bytes[b][at:at + size] = bytes([code]) * size

    def place(self, ref: int | None, b: int, base: int, library: bool) -> None:
        for c in moved(self.types.cells(ref), base):
            if c.at + c.size > len(self.case.buffers[b].data):
                continue
            self.mark(b, c.at, c.size, NUMBER if c.kind == "number" else FIXED)
            if c.kind in ("bool", "enum", "pointer"):
                self.out.cells[b, c.at] = c
            if c.kind == "pointer":
                self.follow(c.type, self.link(b, c.at)[0], library)
            elif c.kind == "string":
                self.string(b, c)
            elif c.kind == "vector":
                self.vector(b, c)
            elif c.kind == "tree":
                self.out.trees[b, c.at] = c.of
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


class Attempt:
    """One case while it changes. Buffers are copied when they are first written to."""

    def __init__(self, types: Types, rows: Sequence[Parameter | None], said: Stated, case: Case,
                 known: Sequence[int], rng: random.Random, variables: Mapping[str, int] | None = None) -> None:
        self.types, self.rows, self.said, self.known, self.rng = types, rows, said, known, rng
        self.variables, self.stored = variables or {}, places(case)
        self.case, self.own = Case(list(case.buffers), list(case.args)), set[int]()
        self.index = {name: n for n, name in enumerate(said.parameters)}

    def again(self) -> Attempt:
        other = Attempt(self.types, self.rows, self.said, self.case, self.known, self.rng, self.variables)
        if "layout" in self.__dict__:
            other.layout = self.layout
        return other

    @cached_property
    def layout(self) -> Layout:
        return _Walk(self.types, self.case, self.rows, self.variables).out

    def reshaped(self) -> None:
        self.__dict__.pop("layout", None)

    def buffer(self, b: int) -> Buffer:
        """The buffer, to be changed."""
        if b not in self.own:
            old = self.case.buffers[b]
            self.case.buffers[b] = replace(old, data=list(old.data), links=dict(old.links))
            self.own.add(b)
        return self.case.buffers[b]

    # -- what a term means

    def size_of(self, p: Pointer) -> int:
        return len(self.case.buffers[p[0]].data) if p[0] >= 0 else -1

    def raw(self, p: Pointer, n: int) -> list[Any]:
        """The bytes at ``p``. A byte of a pointer is where the pointer leads and which byte of it this is."""
        if min(*p, n) < 0:
            return []
        b = self.case.buffers[p[0]]
        found: list[Any] = b.data[p[1]:p[1] + n]
        for at, to in b.links.items():
            for k in range(max(at, p[1]), min(at + 8, p[1] + len(found))):
                found[k - p[1]] = (to, k - at)
        return found

    def readable(self, p: Pointer, n: int) -> bool:
        return p[0] >= 0 and n >= 0 and 0 <= p[1] and p[1] + n <= self.size_of(p)

    def length(self, p: Pointer) -> int | None:
        if p[0] < 0 or p[1] < 0:
            return None
        for n, x in enumerate(self.raw(p, self.size_of(p) - p[1])):
            if not isinstance(x, int):
                return None
            if x == 0:
                return n
        return None

    def value(self, t: Node) -> Any:
        """The number, pointer or truth value of a term. ``None`` stands for a value that is not there."""
        op = t.op
        if op == "number":
            return t.value
        if op == "name":
            kind, x, y = self.case.args[self.index[t.value]]
            return pointer(x, y) if kind == "p" else NULL if kind == "n" else x
        if op == "null":
            return NULL
        if op in ("member", "isSet"):
            raw = self.member(t)
            return raw is not None if op == "isSet" else None if raw is None else int.from_bytes(raw, "little")
        if op == "variable":
            return pointer(self.stored.get(kind := PREFIX + t.value, kind), 0)
        if op in ("∧", "∨"):
            return (all if op == "∧" else any)(self.value(a) for a in t.args)
        if op == "→":
            return not self.value(t.args[0]) or self.value(t.args[1])
        if op == "choice":
            return self.value(t.args[1]) if self.value(t.args[0]) else 0
        if op == "owned":
            p = self.value(t.args[1])
            return p[0] >= 0 and p[1] == 0 and self.case.buffers[p[0]].kind == t.args[0].value
        if op in CHAINS:
            return self.walk(t)[1]
        args = [self.value(a) for a in t.args]
        if op == "¬":
            return not args[0]
        if op == "true":
            return args[0] % 2 == 1
        if op == "some":
            return args[0] is not None
        if op == "get":
            return args[0] if args[0] is not None else NULL if t.args[0].op == "pointer" else 0
        if op == "signed":
            low = args[0] % (1 << t.value)
            return low - (1 << t.value) if low >> (t.value - 1) else low
        if op == "total":
            return sum(args)
        if op in OPPOSITE:
            a, b = args
            return {"=": a == b, "≠": a != b}[op] if op in "=≠" else {
                "<": a < b, "≤": a <= b, ">": a > b, "≥": a >= b}[op]
        if op in ("+", "-", "*"):
            a, b = args
            return a + b if op == "+" else a - b if op == "-" else a * b
        return self.fact(op, args)

    def member(self, t: Node) -> bytes | None:
        """The bytes of a member of a structure in a register, or none if one of them has no value."""
        name, at, size = t.value
        kind, text, _ = self.case.args[self.index[name]]
        part = str(text)[2 * at:2 * (at + size)] if kind == "h" else ""
        return bytes.fromhex(part) if len(part) == 2 * size and "?" not in part else None

    def fact(self, op: str, args: list[Any]) -> Any:
        p, *rest = args
        if op == "moved":
            return (p[0], p[1] + rest[0]) if p != NULL else NULL
        if op in ("readable", "writable"):
            return self.readable(p, rest[0])
        if op == "initialized":
            return self.readable(p, rest[0]) and None not in self.raw(p, rest[0])
        if op == "plain":
            return self.readable(p, rest[0]) and all(isinstance(x, int) for x in self.raw(p, rest[0]))
        if op == "aligned":
            return p[0] >= 0 and rest[0] != 0 and self.case.buffers[p[0]].align % rest[0] == 0 == p[1] % rest[0]
        if op == "stored":
            return number_at(self.case.buffers[p[0]], p[1], rest[0]) if p[0] >= 0 else None
        if op == "pointer":
            if p[0] < 0:
                return None
            b = self.case.buffers[p[0]]
            return pointer(*b.links[p[1]]) if p[1] in b.links else NULL if number_at(b, p[1], 8) == 0 else None
        if op == "length":
            return self.length(p)
        if op == "lacks":
            n = self.length(p)
            return n is not None and rest[0] not in self.raw(p, n)
        if op == "same":
            return self.raw(p, rest[1]) == self.raw(rest[0], rest[1])
        if op == "separate":
            n, q, k = rest
            return p[0] < 0 or q[0] < 0 or p[0] != q[0] or n <= 0 or k <= 0 or p[1] + n <= q[1] or q[1] + k <= p[1]
        if op == "distance":
            q, top = rest[0], self.size_of(p)
            return q[1] - p[1] if p[0] == q[0] >= 0 and 0 <= p[1] <= top and 0 <= q[1] <= top else None
        if op == "heap":
            return p[0] >= 0 and p[1] == 0 and self.case.buffers[p[0]].kind in ("m", "n", "a")
        if op == "differentObjects":
            return NULL in (p, rest[0]) or p[0] != rest[0][0]
        if op == "dangling":
            return False  # a case has no object that is gone before the call
        raise ValueError(f"no meaning for {op}")

    def walk(self, t: Node) -> tuple[int, bool]:
        """Where the entries of a chain stop fitting, and whether the condition holds, as ``walk'`` decides it."""
        end, low = self.value(t.args[0]), self.value(t.args[1])
        start, other = 0, t.op == "chainThere"
        if end < 0:
            return start, other
        for _ in range(ENTRIES):
            if start == end:
                return start, True
            if start + low > end:
                break
            size, each = t.value.at(start)
            if not self.value(each):
                return start, False
            step = self.value(size)
            if not low <= step <= end - start:
                break
            start += step
        return start, other

    def cost(self, t: Node, want: bool = True) -> float:
        """How much is wrong: 0 if the term is as wanted, and more for each part that is not."""
        op = t.op
        if op == "¬":
            return self.cost(t.args[0], not want)
        if op == "→":
            each = (self.cost(t.args[0], not want), self.cost(t.args[1], want))
            return min(each) if want else sum(each)
        if op in ("∧", "∨"):
            parts = (self.cost(a, want) for a in t.args)
            return sum(parts) if (op == "∧") is want else min(parts, default=1)
        if bool(self.value(t)) is want:
            return 0
        gap = 0
        if op in OPPOSITE:
            a, b = map(self.value, t.args)
            gap = abs(a - b) if isinstance(a, int) and isinstance(b, int) else 0
        elif op in ("readable", "writable"):
            p, n = map(self.value, t.args)
            gap = max(p[1] + n - self.size_of(p), 0)
        elif op in CHAINS:
            gap = abs(self.value(t.args[0]) - self.walk(t)[0])
        return 2 - 1 / (1 + log2(1 + gap))

    # -- single changes. Each says whether it was possible.

    def write(self, p: Pointer, raw: Sequence[int]) -> bool:
        """Bytes that belong to numbers, or to nothing."""
        codes = self.layout.bytes.get(p[0])
        if codes is None or p[1] < 0 or p[1] + len(raw) > len(codes) or FIXED in codes[p[1]:p[1] + len(raw)]:
            return False
        if any(p[1] - 8 < at < p[1] + len(raw) for at in self.case.buffers[p[0]].links):
            return False
        self.buffer(p[0]).data[p[1]:p[1] + len(raw)] = raw
        return True

    def write_number(self, p: Pointer, size: int, n: int) -> bool:
        if not 0 <= n < 1 << 8 * size:
            return False
        cell = self.layout.cells.get(p)
        if cell is not None and cell.kind == "count" and size == 8:
            return self.recount(p, n)
        if cell is not None and n in cell.values and size == cell.size:
            self.buffer(p[0]).data[p[1]:p[1] + size] = n.to_bytes(size, "little")
            return True
        return self.write(p, n.to_bytes(size, "little"))

    def recount(self, p: Pointer, n: int) -> bool:
        """Gives a ``std::string`` this many characters. ``p`` is where its count is."""
        b = self.buffer(p[0])
        to, start = b.links[p[1] - 8]
        inside = to == p[0]
        if n > (15 if inside else LARGEST):
            return False
        old = self.case.buffers[to].data[start:start + (number_at(b, p[1], 8) or 0)]
        text = [*old[:n], *(self.rng.randrange(33, 127) for _ in range(n - len(old)))]
        b.data[p[1]:p[1] + 8] = n.to_bytes(8, "little")
        if inside:
            b.data[start:start + n + 1] = [*text, 0]
        else:
            room = max(n, len(self.case.buffers[to].data) - 1)
            b.data[p[1] + 8:p[1] + 16] = room.to_bytes(8, "little")
            self.buffer(to).data[:] = [*text, 0, *[None] * (room - n)]
        self.reshaped()
        return True

    def write_pointer(self, p: Pointer, to: Pointer) -> bool:
        if to[0] < NULL[0]:
            return False
        cell = self.layout.cells.get(p)
        if cell is not None and cell.kind == "end":
            return self.resize(p, to, self.types.size(cell.type))
        if cell is None and (p[0] not in self.layout.arrays or not -1 <= to[1] <= max(self.size_of(to), 0)
                             or not self.write(p, bytes(8))):
            return False
        if cell is not None and (cell.kind != "pointer" or not self.fits(cell, to)):
            return False
        b = self.buffer(p[0])
        b.data[p[1]:p[1] + 8] = bytes(8)
        b.links.pop(p[1], None)
        if to[0] >= 0:
            b.links[p[1]] = to
        self.reshaped()
        return True

    def resize(self, p: Pointer, to: Pointer, each: int) -> bool:
        """Moves the end of a ``std::vector`` of numbers. ``p`` is where its end is stored."""
        b = self.buffer(p[0])
        start, end, room = b.links[p[1] - 8], b.links[p[1]], b.links[p[1] + 8]
        if to[0] != start[0] or to[1] % each or not 0 <= to[1] <= LARGEST:
            return False
        old = self.case.buffers[to[0]].data[:end[1]]
        items = [*old[:to[1]], *self.rng.randbytes(max(to[1] - len(old), 0))]
        self.buffer(to[0]).data[:] = [*items, *[None] * (room[1] - to[1])]
        b.links[p[1]], b.links[p[1] + 8] = to, (to[0], max(to[1], room[1]))
        self.reshaped()
        return True

    def fits(self, cell: Cell, to: Pointer) -> bool:
        """Whether a pointer of this type may lead there."""
        if to[0] < 0:
            return cell.nullable and to == NULL
        if self.types.numbers(cell.type):
            unit = self.types.size(cell.type) or 1
            return to[0] in self.layout.arrays and 0 <= to[1] <= self.size_of(to) and to[1] % unit == 0
        return to in self.layout.homes.get(cell.type, ())

    def grow(self, b: int, size: int) -> bool:
        more = size - len(self.case.buffers[b].data)
        if b not in self.layout.arrays or size > LARGEST or more <= 0:
            return False
        self.buffer(b).data += self.rng.randbytes(more) if self.rng.random() < 0.5 else bytes(more)
        self.reshaped()
        return True

    def fill(self, p: Pointer, n: int) -> None:
        """Gives a value to each byte that has none."""
        for k in range(p[1], p[1] + n):
            if self.case.buffers[p[0]].data[k] is None:
                cell = next((c for (b, at), c in self.layout.cells.items()
                             if b == p[0] and at <= k < at + c.size), None)
                if cell is None:
                    self.write((p[0], k), [self.rng.choice((0, self.rng.randrange(256)))])
                elif cell.kind == "pointer" and p[0] not in self.layout.library:
                    self.write_pointer((p[0], cell.at), NULL)
                elif cell.values:
                    self.write_number((p[0], cell.at), cell.size, self.rng.choice(cell.values))

    def end_at(self, p: Pointer, n: int) -> bool:
        """Makes the bytes at ``p`` a text of this length."""
        if p[0] < 0 or not 0 <= n < LARGEST or not self.readable(p, n + 1) and not self.grow(p[0], p[1] + n + 1):
            return False
        for k, x in enumerate(self.raw(p, n)):
            if (x is None or x == 0) and not self.write((p[0], p[1] + k), [self.rng.randrange(33, 127)]):
                return False
        return self.raw((p[0], p[1] + n), 1) == [0] or self.write((p[0], p[1] + n), [0])

    # -- giving a term a value

    def put(self, t: Node, to: Any) -> bool:
        """Changes the input so that the term has this value."""
        op, args, rng = t.op, t.args, self.rng
        if self.value(t) == to:
            return True
        if op == "name":
            return self.pass_(self.index[t.value], to)
        if op == "signed":
            half = 1 << (t.value - 1)
            return -half <= to < half and self.put(args[0], to % (2 * half))
        if op == "get":
            return self.store(args[0], to)
        if op == "moved":
            p, n = map(self.value, args)
            if to[0] >= 0 and to[0] == p[0] and rng.random() < 0.3 and self.put(args[1], to[1] - p[1]):
                return True
            return self.put(args[0], (to[0], to[1] - n) if to[0] >= 0 else NULL)
        if op == "total":
            for part in rng.sample(args, len(args)):
                step = to - self.value(t)
                while step and not self.put(part, self.value(part) + step):
                    step = int(step / 2)
            return self.value(t) == to
        if op == "choice":
            return (self.value(args[0]) or self.make(args[0], True)) and self.put(args[1], to)
        if op not in ("+", "-", "*"):
            return False
        for n in rng.sample((0, 1), 2):
            other = self.value(args[1 - n])
            if op == "*":
                if other == 0 and not self.put(args[1 - n], 1):
                    continue
                want = to // (other or 1)
            else:
                want = to - other if op == "+" else to + other if n == 0 else other - to
            if self.put(args[n], want):
                return True
        return False

    def pass_(self, n: int, to: Any) -> bool:
        """Changes an argument."""
        cell = passed(self.types, self.rows[n]) if n < len(self.rows) else None
        if cell is None or self.case.args[n][0] != "i" and isinstance(to, int):
            return False
        row = self.rows[n]
        if isinstance(to, int):
            known = to in cell.values if cell.kind in ("bool", "enum") else cell.kind == "number"
            if known and 0 <= to < 1 << 8 * cell.size:
                self.case.args[n] = ("i", to, 0)
                return True
            return False
        if cell.kind != "pointer" or row is not None and (row.name == "this" or not self.fits(cell, to)):
            return False
        self.case.args[n] = ("p", *to) if to[0] >= 0 else ("n", 0, 0)
        self.reshaped()
        return True

    def replaced(self, t: Node, to: int | None) -> bool:
        """Gives a member of a structure in a register this number, or any that its type allows."""
        name, at, size = t.value
        n = self.index[name]
        row, (kind, text, _) = self.rows[n], self.case.args[n]
        if row is None or kind != "h":
            return False
        start, allowed = row.offset + at, None
        for c in self.types.cells(row.type):
            if c.kind == "number" and c.at <= start and start + size <= c.at + c.size:
                allowed = range(1 << 8 * size)
            elif c.kind in ("bool", "enum") and (c.at, c.size) == (start, size):
                allowed = c.values
        if not allowed or to is not None and to not in allowed:
            return False
        raw = (self.rng.choice(allowed) if to is None else to).to_bytes(size, "little").hex()
        self.case.args[n] = "h", f"{str(text)[:2 * at]}{raw}{str(text)[2 * (at + size):]}", 0
        return True

    def store(self, t: Node, to: Any) -> bool:
        """Changes what is read: a member, or from memory a number, a pointer, a text length or a distance."""
        if t.op == "member":
            return self.replaced(t, to)
        first = self.value(t.args[0])
        if t.op == "stored":
            size = self.value(t.args[1])
            return self.reach(t.args[0], size) and self.write_number(self.value(t.args[0]), size, to)
        if t.op == "pointer":
            return self.reach(t.args[0], 8) and self.write_pointer(self.value(t.args[0]), to)
        if t.op == "length":
            return (first[0] >= 0 or self.aim(t.args[0])) and self.end_at(self.value(t.args[0]), to)
        second = self.value(t.args[1])
        if first[0] >= 0 and self.rng.random() < 0.7 or second[0] < 0:
            return self.put(t.args[1], (first[0], first[1] + to))
        return self.put(t.args[0], (second[0], second[1] - to))

    def aim(self, t: Node) -> bool:
        """Lets a pointer lead to some object of its type."""
        if t.op == "moved":
            return self.aim(t.args[0])
        if t.op == "name":
            n = self.index[t.value]
            cell = passed(self.types, self.rows[n]) if n < len(self.rows) else None
        elif t.op == "get" and t.args[0].op == "pointer":
            cell = self.layout.cells.get(self.value(t.args[0].args[0]))
        else:
            return False
        if cell is None or cell.kind != "pointer":
            return False
        homes = self.layout.homes.get(cell.type, [])
        if self.types.numbers(cell.type):
            unit = self.types.size(cell.type) or 1
            room = [len(self.case.buffers[b].data) // unit for b in self.layout.arrays]
            homes = [(b, unit * self.rng.randint(0, n) if self.rng.random() < 0.3 else 0)
                     for b, n in zip(self.layout.arrays, room, strict=True)]
        return bool(homes) and self.put(t, self.rng.choice(homes))

    def reach(self, t: Node, n: int, count: Node | None = None) -> bool:
        """Makes ``n`` bytes readable at a pointer. ``count`` is the term that says how many are needed."""
        p = self.value(t)
        if p[0] < 0:
            if not self.aim(t):
                return False
            p = self.value(t)
        if n < 0 and (count is None or not self.put(count, 0)):
            return False
        n = max(n, 0)
        if self.readable(p, n):
            return True
        size = self.size_of(p)
        less = count is not None and size >= p[1] >= 0 and self.rng.random() < 0.3 and self.put(count, size - p[1])
        if less or p[1] >= 0 and self.grow(p[0], p[1] + n):
            return True
        if n <= size:
            return self.put(t, (p[0], (size - n) // 16 * 16))
        return self.aim(t) and self.readable(self.value(t), n)

    # -- meeting a condition

    def make(self, t: Node, want: bool) -> bool:
        """Changes the input so that a condition has this truth value, or part of it does."""
        op, args, rng = t.op, t.args, self.rng
        if bool(self.value(t)) is want:
            return True
        if op == "¬":
            return self.make(args[0], not want)
        if op in ("∧", "∨"):
            if (op == "∧") is want:
                return all([self.make(a, want) for a in args])
            return bool(args) and self.make(rng.choice(args), want)
        if op == "→":
            if not want:
                return self.make(args[0], True) and self.make(args[1], False)
            return self.make(args[1], True) if rng.random() < 0.8 else self.make(args[0], False)
        if op == "true":
            return self.put(args[0], int(want))
        if op in OPPOSITE:
            return self.compare(op if want else OPPOSITE[op], args)
        if op == "some":
            return want and self.present(args[0])
        if op == "isSet":
            return want and self.replaced(t, None)
        if op in CHAINS:
            return self.chain(t) if want else self.put(args[0], self.value(args[0]) + rng.choice((-1, 1)))
        if not want:
            at = 1 if op == "owned" else 0
            return self.put(args[at], NULL)
        return self.meet(op, args)

    def chain(self, t: Node) -> bool:
        """Goes from entry to entry and gives each what the condition asks of it and a size that fits, until they
        fill the range exactly."""
        end, low, start, rng = t.args[0], self.value(t.args[1]), 0, self.rng
        for _ in range(ENTRIES):
            left = self.value(end) - start
            if left < low and left != 0 and t.op == "chained":
                if not any(self.put(end, start + k) for k in rng.sample((0, low), 2)):
                    return False
                left = self.value(end) - start
            if left < low:
                return True
            size, each = t.value.at(start)
            if not self.make(each, True):
                return False
            if not low <= self.value(size) <= left:
                if t.op == "chainThere":
                    return True
                some = [left, low, rng.randint(low, left)]
                if not (any(self.put(size, k) for k in rng.sample(some, 3))
                        or self.value(size) >= low and self.put(end, start + self.value(size))):
                    return False
            start += self.value(size)
        return False

    def compare(self, op: str, args: Sequence[Node]) -> bool:
        for n in self.rng.sample((0, 1), 2):
            other = self.value(args[1 - n])
            if isinstance(other, int):
                if self.put(args[n], self.beside(op if n == 0 else MIRRORED[op], other)):
                    return True
            elif self.put(args[n], other) if op == "=" else self.aim(args[n]):
                return True
        return False

    def beside(self, op: str, n: int) -> int:
        """A number that is ``op`` compared with ``n``: the nearest, one of the statement, or any."""
        rng = self.rng
        if op == "=":
            return n
        if op == "≠":
            return n + rng.choice((-1, 1)) if n else 1
        n += {"<": -1, ">": 1}.get(op, 0)
        less, r = op in ("<", "≤"), rng.random()
        near = [k for k in self.known if (k <= n if less else k >= n)]
        if r < 0.4 or r < 0.7 and not near:
            return n
        if r < 0.7:
            return rng.choice(near)
        return rng.randint(min(0, n), n) if less else n + rng.choice((1, 2, rng.randrange(256)))

    def present(self, t: Node) -> bool:
        """Makes sure that a value can be read."""
        if t.op == "member":
            return self.replaced(t, None)
        if t.op == "stored":
            return self.meet("plain", t.args)
        if t.op == "pointer":
            read = Node("get", (t,))
            return self.reach(t.args[0], 8) and (self.aim(read) or self.write_pointer(self.value(t.args[0]), NULL))
        p = self.value(t.args[0])
        if t.op == "length":
            if p[0] < 0 and not self.aim(t.args[0]):
                return False
            p = self.value(t.args[0])
            return self.end_at(p, self.rng.randrange(max(self.size_of(p) - p[1], 1)))
        q = self.value(t.args[1])
        return self.put(t.args[1], p) if p[0] >= 0 else self.put(t.args[0], q)

    def meet(self, op: str, args: Sequence[Node]) -> bool:
        """Makes a fact about memory true."""
        rng = self.rng
        if op == "owned":
            p = self.value(args[1])
            if (p[0] not in self.layout.bytes or p[0] in self.layout.library or p[0] in self.stored.values()
                    or not self.put(args[1], (p[0], 0))):
                return False
            self.buffer(p[0]).kind = args[0].value
            return True
        p = self.value(args[0])
        if op in ("readable", "writable"):
            return self.reach(args[0], self.value(args[1]), args[1])
        if op in ("initialized", "plain"):
            if not self.reach(args[0], self.value(args[1]), args[1]):
                return False
            self.fill(self.value(args[0]), self.value(args[1]))
            return True
        if op == "aligned":
            step = abs(self.value(args[1]))
            return p[0] >= 0 and step > 0 and self.put(args[0], (p[0], p[1] - p[1] % step)) or self.aim(args[0])
        if op == "heap":
            return self.put(args[0], (p[0], 0)) if p[0] >= 0 else self.aim(args[0])
        if op == "differentObjects":
            return any(self.aim(args[n]) for n in rng.sample((0, 1), 2))
        if op == "lacks":
            if self.length(p) is None and not self.present(Node("length", (args[0],))):
                return False
            p, without = self.value(args[0]), self.value(args[1])
            other = next(c for c in rng.sample(range(97, 123), 2) if c != without)
            return all([self.write((p[0], p[1] + k), [other])
                        for k, x in enumerate(self.raw(p, self.length(p) or 0)) if x == without])
        if op == "same":
            q, n = map(self.value, args[1:])
            if rng.random() < 0.5:
                p, q = q, p
            raw = self.raw(p, n)
            return len(raw) == n and all([self.write((q[0], q[1] + k), [x]) for k, x in enumerate(raw)
                                          if isinstance(x, int) and self.raw((q[0], q[1] + k), 1) != [x]])
        if op == "separate":
            n, q, k = map(self.value, args[1:])
            if rng.random() < 0.7 and self.aim(args[rng.choice((0, 2))]):
                return True
            return self.put(args[2], (p[0], p[1] + n)) or self.put(args[0], (q[0], q[1] + k))
        return False


def parts(conditions: Sequence[Node]) -> list[Node]:
    """The conditions, with every one that joins several taken apart."""
    return [p for t in conditions for p in (parts(t.args) if t.op == "∧" else [t])]


def mentioned(t: Node) -> set[int]:
    return {t.value} if t.op == "number" else {n for a in t.args for n in mentioned(a)}


def repaired(case: Case, said: Stated, types: Types, rows: Sequence[Parameter | None], rng: random.Random,
             variables: Mapping[str, int] | None = None) -> Case:
    """The case after changes that make it meet the conditions of a statement, as far as that worked.

    Half of the cases also aim for the limits that a confirmation has to keep. ``variables`` has the debug
    type of each variable that may change, by the kind of its buffer.
    """
    goals = [parts(said.allowed), parts(said.limits) if rng.random() < 0.5 else []]
    size = sum(t.size for part in goals for t in part)
    if not size:
        return case
    known = sorted({n for part in goals for t in part for n in mentioned(t)})
    best = Attempt(types, rows, said, case, known, rng, variables)

    def wrong(state: Attempt) -> tuple[float, float]:
        first, second = (sum(state.cost(t) for t in part) for part in goals)
        return first, second

    try:
        cost = wrong(best)
        for _ in range(min(STEPS, max(WORK // size, 5))):
            if not any(cost):
                break
            left = [t for t in goals[0 if cost[0] else 1] if best.cost(t)]
            trial = best.again()
            for t in left if rng.random() < 0.5 else [left[0] if rng.random() < 0.5 else rng.choice(left)]:
                trial.make(t, True)
            now = wrong(trial)
            if now <= cost:
                best, cost = trial, now
    except NoTypeInfo:
        return case
    return best.case

