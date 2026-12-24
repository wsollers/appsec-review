"""Accesses through a pointer into a part of an object whose end the model does not check.

A model checks every access against the allocation. The end of a member inside it is only checked
where the code names the member right at the access. Once a pointer to a member is stored, passed on
or returned, an access past the member that stays inside the object is no error in the model, so a
proof about the model says nothing about it. This module lists those accesses.

For each pointer it computes how many bytes around it certainly belong to the innermost part it was
formed from. Everything the analysis cannot follow counts as having none.

A library access through a parameter as it came in is decided where the function is called. There the
length may be known, and the model gets the end of the member if the argument names it.

The claim is about one function, and nothing is known about the pointers its callers pass. If a parameter
points to a class, the proof also covers memory that ends with that one object. There the end of its last
member is the end of the memory, which the model checks. ``Limits.checked`` uses this and names the
parameters. It holds only if the contract says nothing about bytes outside the object, which
``determination/member_bounds.py`` has to check.

A call out of the model can use everything around a pointer that it gets, unless the contract describes
the function. A result then covers only calls that the description fits, and the function is taken to use
just the memory that the description names, see ``outside_uses.py``. Each of these ranges has to stay in
the part that its pointer was formed from.

The elements of an array of numbers, characters or pointers are no parts here. Neither are those of an array
of objects or arrays, which ``elements.py`` looks at.

A call through a pointer is a call out of the model only if a function that an assumption describes, or a
library rule, can be behind it. A modeled function there has places of its own. At every other address the
model may do anything at all, so no proof covers a call that can reach one.

A second, strict pass answers another question: does the code use memory only through its arguments,
its variables and what it creates itself? There a pointer that the code reads from memory, or gets
from outside the model, counts as unknown, so each access through one is listed.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from functools import cached_property, reduce
from math import inf, isinf
from types import MappingProxyType
from typing import Any, NamedTuple

from . import contracts
from .library import Key, Library
from .llir import Instr, IRSyntaxError, Layout, Type, Value
from .loops import Fixed, distance, runs
from .outside_uses import ENDING, Range, Uses
from .pointees import HINT, Declared, Pointees, Types, empty
from .ssa import Phi, callee_name, promote
from .statics import GlobalData
from .translate import Project, Refused, Translated, _Translator, call_type, check_results


class Reach(NamedTuple):
    """What is certain about the surroundings of a pointer.

    ``before`` and ``after`` count the bytes up to the nearest limit that the model does not check,
    infinite if there is none. ``start`` and ``end`` are the largest possible distances to the ends of
    the allocation, which it does check. ``unit`` is the size of the array element that certainly starts here,
    infinite if that is not known. Only ``elements.py`` sets it."""

    before: float
    after: float
    start: float
    end: float
    unit: float = inf

    def moved(self, low: float, high: float) -> Reach:
        unit = self.unit if low == high == 0 else inf
        return Reach(_add(self.before, low), _add(self.after, -high), _add(self.start, high), _add(self.end, -low), unit)

    def part(self, size: float) -> Reach:
        """The same address as the start of a part of ``size`` bytes."""
        return Reach(
            self.before if self.start <= 0 else min(self.before, 0),
            self.after if self.end <= size else min(self.after, size),
            self.start,
            self.end,
        )

    def join(self, other: Reach) -> Reach:
        unit = self.unit if other.unit == self.unit or not other.limited else other.unit if not self.limited else inf
        return Reach(
            min(self.before, other.before), min(self.after, other.after), max(self.start, other.start), max(self.end, other.end),
            unit,
        )  # fmt: skip

    def element(self, size: float) -> Reach:
        """The same address as the start of ``size`` bytes that can lie between others of the same kind."""
        alone = self.start <= 0 and self.end <= size
        return self if self.limited or alone else Reach(0, size, self.start, self.end, size)

    def another(self, size: float) -> Reach:
        """The same address before a step of ``size`` bytes. A step from one element to the next is no overrun."""
        return self.free() if self.unit == size and self.covers(size) else self

    def inner(self, size: float) -> Reach:
        """The same address as the start of a part of ``size`` bytes, whose end is looked at elsewhere."""
        return self.free() if self.covers(size) else self

    def free(self) -> Reach:
        return Reach(inf, inf, self.start, self.end)

    @property
    def limited(self) -> bool:
        return not (self.before == self.after == inf)

    def covers(self, size: float) -> bool:
        return size == 0 or (self.before >= 0 and self.after >= size)


def _add(x: float, y: float) -> float:
    return x if isinf(x) else x + y


#: No address at all, such as null.
NOTHING = Reach(inf, inf, -inf, -inf)
#: An address from outside the model.
OUTSIDE = Reach(inf, inf, inf, inf)
UNKNOWN = Reach(-inf, -inf, inf, inf)
INLINE_TEXT = 16
STRING = 32
STRING_TYPES = ("class.std::__cxx11::basic_string", "struct.std::__cxx11::basic_string")


def whole(size: float) -> Reach:
    return Reach(inf, inf, 0, size)


#: Which argument bounds an access: position of the pointer to position of the length.
LENGTHS = {
    "Libc.memcmp": {0: 2, 1: 2},
    "Libc.bcmp": {0: 2, 1: 2},
    "Libc.snprintf": {0: 1},
    "Libc.strncat": {1: 2},
    "Libc.strncmp": {0: 2, 1: 2},
    "Zlib.crc32": {1: 2},
    "StdString.appendN": {1: 2},
    "StdString.assignN": {1: 2},
    "StdString.ctorCstrN": {1: 2},
    "StdString.insertN": {2: 3},
}
#: Bytes that a rule for std::string uses at the pointer to its object.
OBJECTS = {"setData": 8, "createAt": 8}
#: The bytes of a tree node that the rules for std::map use, in front of its value.
NODE = 32
#: Bytes that a rule for an exception class uses at the pointer to its object, and at the string it copies.
EXCEPTIONS = {
    "Exn.runtimeError": (16,),
    "Exn.dropRuntimeError": (16,),
    "Exn.outOfRange": (16,),
    "Exn.outOfRangeStr": (16, STRING),
    "Exn.dropOutOfRange": (16,),
}
#: Intrinsics that access nothing through their arguments.
HARMLESS = {"lifetime", "dbg", "objectsize", "assume", "is", "ubsantrap", "trap", "expect", "eh"}
UNREAD = {"Exn.beginCatch", "Libc.free", "Libc.opDelete", "Libc.opDeleteSized", "Libc.realloc", "Libc.cxaFree"}
FRESH = {"Libc.malloc": 0, "Libc.opNew": 0, "Libc.cxaAllocate": 0, "Libc.calloc": None, "Libc.realloc": None, "StdString.createAt": None}
#: Rules for std::string that access nothing through the pointer to the text that the object holds.
#: Every other one counts as following it.
LEAVES_TEXT = {
    "back", "begin_", "capacityOf", "copyChars", "createAt", "ctorCstr", "ctorCstrN", "ctorFill", "data", "dtor", "empty",
    "end_", "getAllocator", "index", "init", "localData", "setCapacity", "setData", "size", "toText", "view",
}  # fmt: skip
#: Other rules that follow a pointer kept in memory. Exceptions of the library count the owners of their text,
#: and the end of a handler may destroy one of them.
FOLLOWS = {"Exn.dropOutOfRange", "Exn.dropRuntimeError", "Exn.endCatch", "Exn.outOfRangeStr"}
#: Rules that return a pointer into the text of a string, and how far from its start.
TEXT = {"data": 0, "view": 0, "begin_": 0, "localData": 0, "index": 15, "end_": 15, "back": 15}

@dataclass(frozen=True)
class Deferred:
    """A library access of ``function`` through the parameter ``pointer``, as its callers see it.

    It covers at most ``size`` bytes, and as many as the parameter ``length`` says if there is one."""

    function: Key
    dbg: int | None
    access: str
    pointer: int
    size: float
    length: int | None
    #: Whether the model stops at the end of a member that it knows of.
    checked: bool


Path = tuple[tuple[str, float, float], ...]
#: What the contract says about functions outside the model, by name and the type they are called with.
Described = Mapping[tuple[str, str], Uses]
UNDESCRIBED: Described = MappingProxyType({})
#: A register, or an address that is known without running the code.
Operand = str | Reach


@dataclass(frozen=True)
class Argument:
    """What a call says about one parameter: of a pointer the address ``at``, of a number its maximum ``high``."""

    #: The parameter of the calling function that is passed on unchanged.
    own: int | None = None
    at: Operand = UNKNOWN
    #: What ``at`` stands for as an argument, see ``_Reader.standing``.
    standing: tuple[float, float] | None = None
    #: What is left of the array member that the model tells the called function.
    left: float = inf
    high: float = inf


@dataclass(frozen=True)
class Step:
    """One effect on pointers. ``op`` is one of join, move, take, put, touch, call, through, outside, give.

    ``take`` gets a pointer from memory: from the text field of a string, from anywhere, or (``held``) one that
    leads to memory in which nothing is a part of something larger."""

    op: str
    dst: str | None = None
    src: tuple[Operand, ...] = ()
    path: Path = ()
    size: float = 0
    kind: str = ""
    dbg: int | None = None
    target: Key | None = None
    #: The type of the function that a call out of the model or through a pointer expects.
    type: str = ""
    #: The function that a call out of the model leads to.
    symbol: str = ""
    arguments: tuple[Argument, ...] = ()
    #: Set if callers can decide about the access.
    deferred: Deferred | None = None


@dataclass(frozen=True)
class Place:
    """An access that may leave a part of an object unnoticed."""

    function: Key
    dbg: int | None
    access: str
    #: Where the function under study calls what leads there. Empty if the access is its own.
    called_from: tuple[int | None, ...] = ()


def carries(lay: Layout, ty: Type | None) -> bool:
    """Whether a value of this type contains a pointer."""
    if ty is None or ty[0] in ("int", "float", "void", "opaque", "label", "metadata"):
        return False
    ty = lay.m.expand(ty)
    if ty[0] == "struct":
        return any(carries(lay, t) for t in ty[2])
    if ty[0] in ("array", "vector"):
        return carries(lay, ty[2])
    return ty[0] not in ("int", "float", "void", "opaque")


#: Types that programs only use through the C library, which never gives out a pointer to a part of one.
NO_NAMED_PARTS = {"_IO_FILE"}


class _Reader:
    """Turns one function into its effects on pointers."""

    def __init__(self, library: Library, key: Key, types: Types) -> None:
        self.library, self.key, self.types = library, key, types
        self.p: Project = library.project
        self.unit = self.p.units[key[0]]
        self.lay = self.unit.layout
        fn = self.unit.module.function(key[1])
        assert fn is not None
        self.fn = fn
        self.t = _Translator(self.p, self.unit, fn)
        self.t.g = promote(check_results(fn))
        self.t.index(self.t.g)
        self.declared = Pointees(types, self.lay, fn)
        self.g = promote(self.declared.convert(check_results(fn)))
        self.declared.use(self.g)
        self.steps: list[Step] = []
        self.runs = runs(self.g, self.declared.defs, self.fixed)
        #: The block that is being read.
        self.block = self.g.order[0]
        #: The parameters that are pointers passed as integers.
        self.numbers = {fn.params[k].name for k in self.p.registers(*key).pointers}

    def add(self, op: str, *src: Operand, **more: object) -> None:
        self.steps.append(Step(op, src=src, **more))  # type: ignore[arg-type]

    def held(self) -> str:
        """A pointer that a rule reads from memory. Nothing around it is a part of something larger."""
        name = f"held{len(self.steps)}"
        self.add("take", dst=name, kind="held")
        return name

    def plain(self, v: Value) -> Value:
        """The value behind the marks for conversions, as the model sees it."""
        while v.kind == "local" and (i := self.declared.defs.get(v.data)) is not None and i.op == HINT:
            assert i.args
            v = i.args[0]
        return v

    def own_pointer(self, v: Value) -> int | None:
        """The parameter of this function that the pointer ``v`` is, if no conversion made it stand for a part."""
        limit = self.t.limit(self.plain(v))
        while v.kind == "local" and (i := self.declared.defs.get(v.data)) is not None and i.op == HINT:
            assert i.args
            if self.standing(i.args[0], i.info["type"]) is not None:
                return None
            v = i.args[0]
        return limit.data if limit.op == "limit" else None

    def fixed(self, v: Value) -> Fixed:
        """``v`` without the constant distances that were added to it, and their sum.

        A conversion ends that if it makes the address stand for a part."""
        total = 0
        while True:
            i = self.declared.defs.get(v.data) if v.kind == "local" else None
            if v.kind == "gep":
                source, _, args = v.data
            elif i is not None and i.op == "getelementptr" and i.args:
                source, args = i.info["source"], i.args
            elif i is not None and i.op == HINT and i.args and self.standing(i.args[0], i.info["type"]) is None:
                v = i.args[0]
                continue
            else:
                return v, total
            more = distance(self.lay, source, args[1:])
            if more is None:
                return v, total
            v, total = args[0], total + more

    # -- conversions

    def seen_as(self, v: Value, x: Operand, target: Declared | None, n: float = inf) -> Operand:
        """``x``, the address ``v``, used as a pointer to ``target`` or for ``n`` bytes of anything.

        If ``target`` is a part of the object that ``v`` points to, the address is one of that part."""
        part = self.standing(v, target)
        return x if part is None or n <= part[0] else self.part(x, part[1])

    def part(self, x: Operand, size: float) -> Operand:
        """``x`` as the address of a part of ``size`` bytes."""
        return self.along(x, ("part", size, 0))

    def along(self, x: Operand, *path: tuple[str, float, float]) -> Operand:
        if isinstance(x, Reach):
            return along(x, path)
        name = f"{x} part{len(self.steps)}"
        self.add("move", x, dst=name, path=path)
        return name

    def used(self, v: Value, n: float) -> Operand:
        """The address ``v`` where the code uses ``n`` bytes of it as they are."""
        return self.operand(v)

    def node(self, v: Value) -> Operand:
        """The address ``v`` of a tree node as other nodes keep it."""
        return self.part(self.operand(v), NODE)

    def inline_text(self) -> tuple[str, float, float]:
        """The text inside a string as a step of a path."""
        return "part", INLINE_TEXT, 0

    def standing(self, v: Value, target: Declared | None) -> tuple[float, float] | None:
        """The part that ``v`` stands for when it is used that way: how many bytes may be used without
        meaning the part, and its size. None if it isn't one.

        A conversion to a first member or base class leaves no instruction. Without a ``target``, an access
        that fits into the whole object is fine. A longer one may mean any part that starts there. The parts
        of a type without a definition are unknown, so there any access may mean one. If nothing shows what
        ``v`` points to, only the first byte certainly belongs to the part, or the first ``target``."""
        if v.kind not in ("local", "global", "gep"):
            return None
        source = self.types.full(self.declared.of(v))
        if target is not None and source is not None and target.identity == source.identity:
            return None
        if source is None:
            if target is None or not target.is_object:
                first = max(self.types.size(target), 1) if target is not None else 1
                return first, first
            return (-inf, self.types.size(target)) if self.types.can_be_part(target) else None
        if source.is_object and not source.complete:
            if target is not None and target.is_object:
                return -inf, self.types.size(target)
            return None if source.name in NO_NAMED_PARTS else (0, 0)
        parts = list(self.types.hidden(source, v.kind != "local"))
        if target is not None:
            for size, t in parts:
                if t.identity == target.identity:
                    return -inf, size
        smallest = min((size for size, t in parts if not empty(t)), default=None)
        return None if smallest is None else (source.size, smallest)

    # -- integers

    def span(self, v: Value, depth: int = 4) -> tuple[float, float]:
        """The smallest and largest signed value that ``v`` can have."""
        if v.kind == "int":
            return v.data, v.data
        if v.kind in ("zero", "null"):
            return 0, 0
        ins = self.t.defs[v.data][2] if v.kind == "local" and v.data in self.t.defs else None
        if ins is not None and v.ty[0] == "int" and ins.op in ("call", "invoke"):
            number = self.always(ins)
            return (-inf, inf) if number is None else (number, number)
        if ins is None or not ins.args or v.ty[0] != "int" or depth == 0:
            return -inf, inf
        a = ins.args
        width = a[0].ty[1] if a[0].ty[0] == "int" else 64
        low, high = self.span(a[0], depth - 1)
        if ins.op == "zext":
            return (low, high) if low >= 0 else (0, (1 << width) - 1)
        if ins.op == "sext":
            return max(low, -(1 << (width - 1))), min(high, (1 << (width - 1)) - 1)
        if ins.op == "trunc":
            half = 1 << (v.ty[1] - 1)
            return (low, high) if -half <= low and high < half else (-inf, inf)
        constant = a[1].data if len(a) > 1 and a[1].kind == "int" else None
        if constant is None or constant < 0:
            return -inf, inf
        if ins.op == "and":
            return 0, constant
        if ins.op == "urem" and constant:
            return 0, constant - 1
        if ins.op == "lshr" and 0 < constant < width:
            return 0, (1 << (width - constant)) - 1
        return -inf, inf

    def always(self, ins: Instr) -> int | None:
        """The number that a call returns each time, such as the size of an array that its type fixes."""
        name = callee_name(ins)
        if not name or name.startswith("llvm.") or contracts.lookup(name) is not None:
            return None
        target = self.p.find(self.key[0], name)
        fn = self.p.units[target[0]].module.function(target[1]) if target else None
        if fn is None:
            return None
        last = [block.instrs[-1] for block in fn.blocks]
        given = [row.args[0] if row.args else None for row in last if row.op == "ret"]
        numbers = {v.data if v is not None and v.kind == "int" else None for v in given}
        return next(iter(numbers)) if len(numbers) == 1 else None

    def length(self, v: Value) -> float:
        """The largest number of bytes that ``v`` can stand for. A library reads it without a sign."""
        low, high = self.span(v)
        return high if low >= 0 else inf

    # -- addresses

    def path(self, source: Type, index: list[Value], past: bool, checked: bool = True) -> Path:
        """The parts that an address computation goes through.

        The model checks the index of an array if ``checked``. ``past`` allows the end of the last one."""
        out: list[tuple[str, float, float]] = []
        ty: Type | None = None
        for k, v in enumerate(index):
            low, high = self.span(v)
            if ty is None:
                size, ty = self.lay.size(source), source
            else:
                ty = self.lay.m.expand(ty)
                if ty[0] == "struct":
                    offset, ty = self.lay.fields(ty)[int(low)], ty[2][int(low)]
                    assert ty is not None
                    out += [("move", offset, offset), ("part", self.lay.size(ty), 0)]
                    continue
                size, count, ty = self.lay.size(ty[2]), ty[1], ty[2]
                # An array without a length is the end of its object, which only the allocation bounds.
                out.append(("part", count * size if count else inf, 0))
                if count > 1 and checked:
                    top = count - 1 + int(past and k == len(index) - 1)
                    low, high = min(max(low, 0), top), max(min(high, top), 0)
            if size and (low or high):
                out.append(("move", low * size, high * size))
            if k and k == len(index) - 1 and self.lay.m.expand(ty)[0] == "array":
                out.append(("part", self.lay.size(ty), 0))
        return tuple(out)

    def operand(self, v: Value) -> Operand:
        if v.kind == "local":
            run = self.runs.get(v.data)
            return f"{v.data} inside" if run is not None and self.g.dominates(run.body, self.block) else v.data
        if v.kind in ("null", "zero", "undef", "poison", "int"):
            return NOTHING
        if v.kind == "global":
            return self.storage(v.data)
        if v.kind == "gep":
            source, _, args = v.data
            base = args[0]
            while base.kind == "gep":
                base = base.data[2][0]
            if base.kind == "global" and base.data.startswith("_ZTV"):
                return whole(inf)
            at, end = self.moved(args[0], source, args[1])
            assert isinstance(at, Reach)
            return along(at, (*self.path(source, args[1:], True, checked=False), *end))
        if v.kind == "agg":
            found = NOTHING
            for x in v.data:
                y = self.operand(x)
                if isinstance(y, str):
                    name = f"agg.{len(self.steps)}"
                    self.add("join", *[self.operand(z) for z in v.data], dst=name)
                    return name
                found = found.join(y)
            return found
        return UNKNOWN

    def storage(self, symbol: str) -> Reach:
        m = self.lay.m
        name = m.resolve(symbol)
        if name in m.defines or name in m.declares:
            return NOTHING
        gv = m.global_var(name)
        if gv is None:
            return UNKNOWN
        try:
            return whole(self.lay.size(gv.ty) or inf)
        except IRSyntaxError:
            return whole(inf)

    def is_text_field(self, v: Value) -> bool:
        """Whether ``v`` is the address of the text pointer inside a std::string."""
        v = self.plain(v)
        d = self.t.defs.get(v.data) if v.kind == "local" else None
        return d is not None and d[2].op == "getelementptr" and str(d[2].info["source"][1:2]).startswith(
            tuple(f"('{t}" for t in STRING_TYPES)
        )

    # -- instructions

    def read(self) -> list[Step]:
        g = self.g
        for n in g.order:
            for phi in g.phis[n]:
                if (run := self.runs.get(phi.name)) is not None:
                    self.block = run.entry
                    start = self.operand(run.start)
                    self.add("move", start, dst=phi.name, path=(("move", run.low, run.high),))
                    self.add("move", start, dst=f"{phi.name} inside", path=(("move", *run.inside),))
                elif carries(self.lay, phi.ty):
                    self.add("join", *self.incoming(phi), dst=phi.name)
            self.block = n
            for ins in g.blocks[n].instrs:
                self.instruction(ins)
        return self.steps

    def incoming(self, phi: Phi) -> list[Operand]:
        found = []
        for before, v in phi.incoming.items():
            if v is not None:
                self.block = before
                found.append(self.operand(v))
        return found

    def instruction(self, ins: Instr) -> None:
        a = ins.args
        op = ins.op
        pointer = ins.name is not None and carries(self.lay, ins.ty)
        if op == "load":
            assert a and ins.ty
            size = self.lay.size(ins.ty)
            self.add("touch", self.used(a[0], size), size=size, kind="read", dbg=ins.dbg)
            if pointer:
                self.add("take", dst=ins.name, kind="text" if self.is_text_field(a[0]) else "memory")
        elif op == "store":
            assert a
            size = self.lay.size(a[0].ty)
            self.add("touch", self.used(a[1], size), size=size, kind="write", dbg=ins.dbg)
            if carries(self.lay, a[0].ty):
                x = self.operand(a[0])
                if a[0].ty == ("ptr",):
                    slot = self.declared.of(a[1])
                    x = self.seen_as(a[0], x, slot.pointee if slot is not None else None)
                self.add("put", x, kind="text" if self.is_text_field(a[1]) else "memory")
        elif op in ("atomicrmw", "cmpxchg") and a and not carries(self.lay, a[1].ty):
            size = self.lay.size(a[1].ty)
            self.add("touch", self.used(a[0], size), size=size, kind="write", dbg=ins.dbg)
        elif op == HINT:
            assert a
            self.add("join", self.seen_as(a[0], self.operand(a[0]), ins.info["type"]), dst=ins.name)
        elif op == "getelementptr":
            assert a
            past = not self.t.accessed(ins.name or "")
            x, end = self.moved(a[0], ins.info["source"], a[1])
            self.add("move", x, dst=ins.name, path=(*self.path(ins.info["source"], a[1:], past), *end))
        elif op == "alloca":
            self.add("give", whole(self.lay.size(ins.info["alloc"])), dst=ins.name)
        elif op == "select":
            if pointer:
                assert a
                self.add("join", self.operand(a[1]), self.operand(a[2]), dst=ins.name)
        elif op in ("extractvalue", "insertvalue"):
            # These have no type of their own, so what they may hold is read from their operands.
            assert a
            if found := [self.operand(v) for v in a if carries(self.lay, v.ty)]:
                self.add("join", *found, dst=ins.name)
        elif op == "inttoptr" and a and a[0].kind == "local" and a[0].data in self.numbers:
            self.add("join", a[0].data, dst=ins.name)
        elif op == "landingpad":
            self.add("take", dst=ins.name, kind="held")
        elif op in ("call", "invoke"):
            self.call(ins)
        elif op == "ret":
            if a and carries(self.lay, a[0].ty):
                x = self.operand(a[0])
                result = self.declared.result
                if a[0].ty == ("ptr",) and result is not None:
                    x = self.seen_as(a[0], x, self.types.pointed(result))
                self.add("join", x, dst="ret ")
        elif op not in ("checkref", "resume", "icmp", "fcmp", "fence", "ptrtoint", "br", "switch", "unreachable"):
            # Anything new counts as an access of unknown length until it is described here.
            used: list[Operand] = [UNKNOWN] if a is None else [self.operand(v) for v in a if carries(self.lay, v.ty)]
            for x in used:
                self.add("touch", x, size=inf, kind="write", dbg=ins.dbg)
                self.add("put", x, kind="lost")
            if ins.name is not None and (pointer or ins.ty is None):
                self.add("give", UNKNOWN, dst=ins.name)

    def moved(self, v: Value, source: Type, first: Value) -> tuple[Operand, Path]:
        """The address ``v`` where the code moves it by ``first`` times a ``source``, and where that ends."""
        x = self.stepped(v, source)
        if v.kind not in ("local", "global", "gep") or (first.kind == "int" and first.data == 0):
            return x, ()
        if self.declared.is_virtual_offset(first):
            return x, ()
        owner = self.types.full(self.declared.of(v))
        if owner is None:
            return self.part(x, self.lay.size(source)), ()
        if source != ("int", 8) or not owner.is_object:
            return x, ()
        # Either the compiler goes to a base class, or the code goes through the bytes of the object.
        base = self.types.base_at(owner, first.data) if first.kind == "int" else None
        return (x, (("part", base[0], 0),)) if base else (self.seen_as(v, x, None), ())

    def stepped(self, v: Value, source: Type) -> Operand:
        """The address ``v`` where the code steps through it as an object of type ``source``."""
        x = self.operand(v)
        owner = self.types.full(self.declared.of(v)) if source[0] == "named" else None
        if owner is None or not owner.is_object:
            return x
        size = self.lay.size(source)
        for n, t in self.types.hidden(owner, v.kind != "local"):
            if size != owner.size and t.size == size:
                return self.seen_as(v, x, t)
        return x

    def call(self, ins: Instr) -> None:
        a = ins.args
        assert a is not None
        name = callee_name(ins)
        result = ins.name if ins.name is not None and carries(self.lay, ins.ty) else None
        if name.startswith("llvm."):
            self.intrinsic(name, ins, a, result)
            return
        if name == "__cxa_throw":
            return
        rule = contracts.lookup(name) if name else None
        if rule is not None and not (name not in contracts.OWN_COPY and self.p.written(self.key[0], name)):
            self.rule(rule, ins, a, result)
            return
        target = self.p.find(self.key[0], name) if name else None
        given = []
        types = self.parameters(target) if target else []
        numbers = self.p.registers(*target).pointers if target else frozenset()
        for k, (v, at) in enumerate(zip(a, ins.info["attrs"], strict=True)):
            x = self.operand(v) if carries(self.lay, v.ty) else NOTHING
            if v.ty == ("ptr",) and "byval" not in at and "sret" not in at:
                x = self.seen_as(v, x, types[k] if k < len(types) else None)
            if "byval" in at:
                size = self.lay.size(at["byval"])
                self.add("touch", self.used(v, size), size=size, kind="read", dbg=ins.dbg)
                x = whole(size)
            elif k in numbers:
                x = self.behind_number(v)
            given.append(x)
        if not name:
            self.add("through", *given, dst=result, dbg=ins.dbg, type=call_type(ins))
            return
        if target is None:
            told = tuple(
                self.told(v, x, at) for v, x, at in zip(a, given, ins.info["attrs"], strict=True)
            )
            symbol, ends = self.p.outside_name(self.key[0], name), self.t.ends_program(name, ins)
            self.add("outside", *given, dst=result, kind="ends" if ends else "", dbg=ins.dbg,
                     type=call_type(ins), symbol=symbol, arguments=told)  # fmt: skip
            return
        passed = tuple(
            self.argument(v, at, types[k] if k < len(types) else None)
            for k, (v, at) in enumerate(zip(a, ins.info["attrs"], strict=True))
        )
        self.add("call", *given, dst=result, dbg=ins.dbg, target=self.library.canonical(target), arguments=passed)

    def argument(self, v: Value, attrs: dict[str, Any], target: Declared | None) -> Argument:
        if v.ty[0] == "int":
            return Argument(self.own_number(v), high=self.length(v))
        if v.ty != ("ptr",) or "byval" in attrs or "sret" in attrs:
            return Argument()
        left = self.t.member_limit(self.plain(v))
        return Argument(self.own_pointer(v), self.operand(v), self.standing(v, target), inf if left is None else left)

    def told(self, v: Value, x: Operand, attrs: dict[str, Any]) -> Argument:
        """What a call out of the model says about one parameter, whose pointer counts as ``x`` if nothing
        tells how much of it is used."""
        if v.ty[0] == "int":
            return Argument(high=self.length(v))
        if v.ty != ("ptr",) or "byval" in attrs or "sret" in attrs:
            return Argument(at=x)
        return Argument(at=self.operand(v), standing=self.standing(v, None))

    def own_number(self, v: Value) -> int | None:
        """The parameter of this function that the number ``v`` is."""
        d = self.t.defs.get(v.data) if v.kind == "local" else None
        if d is not None and d[2].op in ("zext", "sext") and d[2].args:
            v = d[2].args[0]
        names = [q.name if q.ty[0] == "int" else None for q in self.fn.params]
        return names.index(v.data) if v.kind == "local" and v.data in names else None

    def behind_number(self, v: Value) -> Operand:
        """The pointer that was converted to the integer ``v``."""
        if v.kind == "ptrtoint":
            return self.operand(v.data)
        d = self.t.defs.get(v.data) if v.kind == "local" else None
        return self.operand(d[2].args[0]) if d is not None and d[2].op == "ptrtoint" and d[2].args else UNKNOWN

    def parameters(self, target: Key) -> list[Declared | None]:
        unit = self.p.units[target[0]]
        fn = unit.module.function(target[1])
        assert fn is not None
        found = Pointees(self.types, unit.layout, fn)
        return [found.parameter(k) for k in range(len(fn.params))]

    def intrinsic(self, name: str, ins: Instr, a: list[Value], result: str | None) -> None:
        kind = name.split(".")[1]
        if kind in ("memcpy", "memmove", "memset"):
            for v in a[:1] if kind == "memset" else a[:2]:
                self.library_access(v, a[2], ins.dbg)
            return
        if kind == "threadlocal":
            self.add("join", self.operand(a[0]), dst=result)
            return
        for v in a if kind not in HARMLESS else ():
            if v.ty == ("ptr",):
                self.add("touch", self.operand(v), size=inf, kind="library_call", dbg=ins.dbg)
        if result is not None:
            self.add("give", UNKNOWN, dst=result)

    def library_access(self, v: Value, length: Value | float, dbg: int | None, checked: bool = True) -> None:
        """A library function uses ``length`` bytes at ``v``.

        ``checked`` says that its rule in the model takes the end of a member."""
        n = self.length(length) if isinstance(length, Value) else length
        left = self.t.member_limit(self.plain(v)) if checked else None
        n = n if left is None else min(n, left)
        own, part, later = self.own_pointer(v), self.standing(v, None), None
        if own is not None and (part is None or n <= part[0]):
            number = self.own_number(length) if isinstance(length, Value) else None
            later = Deferred(self.key, dbg, "library_call", own, n, number, checked)
        at = self.seen_as(v, self.operand(v), None, n)
        self.add("touch", at, size=n, kind="library_call", dbg=dbg, deferred=later)

    def tree(self, ins: Instr, a: list[Value], result: str | None) -> None:
        """A rule for the tree under std::map. It reads and writes the nodes that it is given and those that
        they lead to, may store the address of each, and returns one of them."""
        nodes: list[Operand] = []
        for v in (v for v in a if v.ty == ("ptr",)):
            self.library_access(v, NODE, ins.dbg, checked=False)
            nodes.append(self.node(v))
        near = f"node{len(self.steps)}"
        self.add("take", dst=near, kind="memory")
        self.add("touch", near, size=NODE, kind="library_call", dbg=ins.dbg)
        for x in nodes:
            self.add("put", x, kind="memory")
        if result is not None:
            self.add("join", *nodes, near, dst=result)

    def rule(self, rule: contracts.Contract, ins: Instr, a: list[Value], result: str | None) -> None:
        op = rule.op
        kind, _, short = op.partition(".")
        if kind == "StdTree":
            self.tree(ins, a, result)
            return
        lengths = LENGTHS.get(op, {})
        for i, v in enumerate(a):
            code = rule.args[i] if i < len(rule.args) else "f" if rule.args.endswith("f") else "-"
            if v.ty[0] != "ptr" or code == "-" or op in UNREAD:
                continue
            if i < len(EXCEPTIONS.get(op, ())):
                size = EXCEPTIONS[op][i]
                self.add("touch", self.used(v, size), size=size, kind="library_call", dbg=ins.dbg)
            elif code == "p" and kind == "StdString" and short != "copyChars" and not (short == "setData" and i == 1):
                size = OBJECTS.get(short, STRING)
                self.add("touch", self.used(v, size), size=size, kind="library_call", dbg=ins.dbg)
            elif short == "setData":
                self.add("put", self.operand(v), kind="text")
            else:
                self.library_access(v, a[lengths[i]] if i in lengths else inf, ins.dbg, code in "df")
        if op in FOLLOWS or kind == "StdString" and short not in LEAVES_TEXT:
            self.add("touch", self.held(), size=1, kind="library_call", dbg=ins.dbg)
        if op == "Exn.endCatch":
            this = self.library.translated(self.key)
            assert isinstance(this, Translated)
            for body in this.releases.values():
                thrown = self.held()
                given = (Argument(at=thrown),)
                self.add("call", thrown, dbg=ins.dbg, target=self.library.canonical(body), arguments=given)
        if result is None:
            return
        first = self.operand(a[0]) if a and a[0].ty[0] == "ptr" else UNKNOWN
        if op in FRESH:
            n = FRESH[op]
            self.add("give", whole(self.length(a[n]) if n is not None else inf), dst=result)
        elif kind == "StdString" and short in TEXT:
            low, high = self.span(a[1]) if short == "index" else (0, TEXT[short])
            low, high = max(low, 0), min(high, TEXT[short])
            path = (("move", INLINE_TEXT, INLINE_TEXT), self.inline_text(), ("move", low, high))
            own = f"{result} inline"
            self.add("move", first, dst=own, path=path)
            self.add("join", own, *(() if short == "localData" else (self.held(),)), dst=result)
        elif op == "Libc.strchr":
            left = self.t.member_limit(self.plain(a[0]))
            self.add("move", first, dst=result, path=(("move", 0, inf if left is None else left - 1),))
        elif kind == "StdString" or op in ("Libc.strcpy", "Libc.strncat", "Exn.beginCatch"):
            self.add("join", first, dst=result)
        else:
            self.add("give", UNKNOWN, dst=result)


def along(at: Reach, path: Path) -> Reach:
    for op, x, y in path:
        at = at.moved(x, y) if op == "move" else getattr(at, op)(x)
    return at


def widened(old: Reach, new: Reach) -> Reach:
    """``new`` with every part that got worse replaced by the worst possible."""
    return Reach(*(b if a == b else w for a, b, w in zip(old, new, UNKNOWN, strict=True)))


@dataclass
class _Cell:
    """A value that several places add to."""

    value: Reach = NOTHING
    changes: int = 0

    def add(self, x: Reach) -> bool:
        new = self.value.join(x)
        if new == self.value:
            return False
        self.changes += 1
        self.value = widened(self.value, new) if self.changes > 6 else new
        return True


@dataclass(frozen=True)
class _Outcome:
    """What one function does with the pointers it gets."""

    result: Reach
    calls: tuple[tuple[Key, tuple[Reach, ...]], ...]
    memory: Reach
    text: Reach
    touched: tuple[tuple[int | None, str], ...]
    #: Accesses that called functions left to this one, each with the call.
    left: tuple[tuple[Deferred, int | None], ...]


def _sites(places: Iterable[Place]) -> set[tuple[Key, int | None, str, int | None]]:
    """Each access with each call that leads there."""
    return {(p.function, p.dbg, p.access, call) for p in places for call in p.called_from or (None,)}


@dataclass
class Limits:
    """The unchecked places of each function of a library, with everything the function calls."""

    READER = _Reader
    #: The address of the text of a string before anything is known.
    ANY_TEXT = whole(inf).join(OUTSIDE.part(INLINE_TEXT))

    library: Library
    steps: dict[Key, list[Step]] = field(default_factory=dict)
    _known: dict[tuple[object, ...], _Outcome] = field(default_factory=dict)
    _reached: dict[tuple[Key, Key | None], dict[Key, None]] = field(default_factory=dict)
    _globals: dict[Key, Reach] = field(default_factory=dict)
    _deferred: dict[Key, tuple[Deferred, ...]] = field(default_factory=dict)
    _leaving: dict[Key, frozenset[str]] = field(default_factory=dict)

    @cached_property
    def types(self) -> Types:
        return Types(u.module for u in self.library.project.units.values())

    def params(self, key: Key) -> list[str]:
        fn = self.library.project.units[key[0]].module.function(key[1])
        assert fn is not None
        return [q.name or "" for q in fn.params]

    def body(self, key: Key) -> list[Step]:
        if key not in self.steps:
            self.steps[key] = self.READER(self.library, key, self.types).read()
        return self.steps[key]

    def targets(self, step: Step, root: Key) -> list[Key]:
        """The modeled functions that a call can lead to while ``root`` runs."""
        if step.target is not None:
            return [step.target]
        return self.library.behind(root, step.type) if step.op == "through" else []

    def leaving(self, root: Key) -> frozenset[str]:
        """The types of the calls through pointers that count as calls out of the model while ``root`` runs.

        They are those of all functions that the manifest has an assumption for, however they are called,
        because a condition may say that a pointer leads to one. An assumption is about calls of its type
        only. A library rule in the table is told no limits."""
        if root not in self._leaving:
            found: set[str] = set()
            if (table := self.library.table(root)) is not None:
                found.update(self.library.targets[e.name].signature for e in table.entries if e.contract is not None)
                for k in self.library.closure(root):
                    t, own = self.library.translated(k), self.library.table(k)
                    assert isinstance(t, Translated)
                    found.update(ty for types in t.externals.values() for ty in types)
                    found.update(ty for _, ty in (own.outside.values() if own else ()))
            self._leaving[root] = frozenset(found)
        return self._leaving[root]

    def reached(self, key: Key, root: Key) -> dict[Key, None]:
        """The function and everything that it calls directly or through others while ``root`` runs."""
        place = key, root if self.library.table(root) else None
        if place not in self._reached:
            found, todo = {key: None}, [key]
            while todo:
                for s in self.body(todo.pop()):
                    for k in self.targets(s, root):
                        if k not in found:
                            found[k] = None
                            todo.append(k)
            self._reached[place] = found
        return self._reached[place]

    def constants(self, key: Key) -> Reach:
        """The addresses inside the constants that a function can read."""
        if key in self._globals:
            return self._globals[key]
        t = self.library.translated(key)
        assert isinstance(t, Translated)
        found = NOTHING
        for data in t.globals.values():
            assert isinstance(data, GlobalData)
            for x in data.data:
                if isinstance(x, tuple) and not x[0].code and x[0].offset and not x[0].name.startswith("_ZTV"):
                    found = UNKNOWN
        self._globals[key] = found
        return found

    def deferred(self, key: Key) -> tuple[Deferred, ...]:
        """The accesses of a function, and of what it calls, that its callers decide about.

        The model of a function that can call itself gets no limits from its callers."""
        if key not in self._deferred:
            found: dict[Deferred, None] = {}
            for s in self.body(key) if not self.library.cycle(key) else ():
                if s.deferred is not None:
                    found[s.deferred] = None
                for d in self.deferred(s.target) if s.target is not None else ():
                    if (up := self.passed_on(d, s)) is not None:
                        found[up] = None
            self._deferred[key] = tuple(found)
        return self._deferred[key]

    @staticmethod
    def passed_on(d: Deferred, call: Step) -> Deferred | None:
        """The access as the callers of the calling function see it, or None if that function decides."""
        if d.pointer >= len(call.arguments):
            return None
        a, size, length = call.arguments[d.pointer], d.size, None
        if d.length is not None and d.length < len(call.arguments):
            n = call.arguments[d.length]
            size, length = min(size, n.high), n.own
        if a.own is None or (a.standing is not None and size > a.standing[0]):
            return None
        return replace(d, pointer=a.own, size=size, length=length)

    def certain(self, d: Deferred, call: Step, value: Callable[[Operand], Reach]) -> bool:
        """Whether the access stays in the part that the argument points into or stops the model."""
        assert call.target is not None
        if d.pointer >= len(call.arguments):
            return False
        a, size = call.arguments[d.pointer], d.size
        if d.length is not None and d.length < len(call.arguments):
            size = min(size, call.arguments[d.length].high)
        if d.checked and d.pointer in self.library.module(call.target).limits:
            size = min(size, a.left)
        at = value(a.at)
        return (at if a.standing is None or size <= a.standing[0] else at.part(a.standing[1])).covers(size)

    @staticmethod
    def fits(row: Range, call: Step, value: Callable[[Operand], Reach], given: list[Reach]) -> bool:
        """Whether memory that a function outside the model uses stays in the part that the argument points into."""
        a = call.arguments[row.argument]
        size = row.constant + sum(times * call.arguments[n].high for n, times in row.lengths)
        if isinf(size):
            return not given[row.argument].limited
        at = value(a.at)
        if a.standing is not None and (row.offset < 0 or row.offset + size > a.standing[0]):
            at = at.part(a.standing[1])
        return at.moved(row.offset, row.offset).covers(size)

    @staticmethod
    def exposed(use: Uses | None, given: list[Reach], memory: Reach) -> bool:
        """Whether a function outside the model may use a pointer into a part.

        It can get one as an argument or find one in memory through any pointer it gets."""
        return any(x.limited for x in given) or (memory.limited and any(x != NOTHING for x in given))

    @staticmethod
    def kept(use: Uses | None, leaves: bool) -> Reach:
        """The pointers that memory holds after such a call, which may leave a part if ``leaves``."""
        return UNKNOWN if leaves or (use is not None and use.stores) else NOTHING

    def run(
        self,
        key: Key,
        root: Key,
        params: tuple[Reach, ...],
        memory: Reach,
        text: Reach,
        results: dict[Key, _Cell],
        loose: bool,
        strict: bool,
        described: Described,
    ) -> _Outcome:
        steps = self.body(key)
        returned = [reduce(Reach.join, (results[k].value for k in self.targets(s, root)), NOTHING) for s in steps]
        away = [s.op == "outside" or (s.op == "through" and s.type in self.leaving(root)) for s in steps]
        inside = tuple((x, out) for s, x, out in zip(steps, returned, away, strict=True) if s.op in ("call", "through"))
        uses = [None if strict or s.op != "outside" else ENDING if s.kind == "ends" else described.get((s.symbol, s.type))
                for s in steps]  # fmt: skip
        known = (key, loose, strict, params, memory, text, inside, tuple(uses) if any(uses) else None)
        if known not in self._known:
            self._known[known] = self._run(key, steps, params, memory, text, returned, away, uses, loose, strict)
        return self._known[known]

    def _run(
        self,
        key: Key,
        steps: list[Step],
        params: tuple[Reach, ...],
        memory: Reach,
        text: Reach,
        returned: list[Reach],
        away: list[bool],
        uses: list[Uses | None],
        loose: bool,
        strict: bool,
    ) -> _Outcome:
        takes = {"text": text, "memory": memory, "held": UNKNOWN if strict else whole(inf)}
        cells: dict[str, _Cell] = {name: _Cell(x) for name, x in zip(self.params(key), params, strict=True)}
        stored, in_text = _Cell(), _Cell()

        made = {*cells, *(s.dst for s in steps)}

        def value(x: Operand) -> Reach:
            """What a pointer can be so far. One that no step makes is not described here, so it can be any."""
            if isinstance(x, Reach):
                return x
            return cells[x].value if x in cells else NOTHING if x in made else UNKNOWN

        def leaves(s: Step, use: Uses | None, given: list[Reach]) -> bool:
            """Whether a call that is ``exposed`` may leave a part, as far as the description tells."""
            if use is None or (use.memory and memory.limited):
                return True
            named = {row.argument for row in use.ranges}
            return any(x.limited and n not in named for n, x in enumerate(given)) or not all(
                self.fits(row, s, value, given) for row in use.ranges
            )

        changed = True
        while changed:
            changed = False
            for s, back, out, use in zip(steps, returned, away, uses, strict=True):
                new: Reach | None = None
                values = [value(x) for x in s.src]
                if s.op in ("join", "give"):
                    new = NOTHING
                    for x in values:
                        new = new.join(x)
                elif s.op == "move":
                    new = along(values[0], s.path)
                elif s.op == "take":
                    new = takes[s.kind]
                elif s.op == "put":
                    lost = s.kind == "lost" and values[0].limited
                    (in_text if s.kind == "text" else stored).add(UNKNOWN if lost else values[0])
                elif s.op == "call":
                    new = back
                elif s.op in ("outside", "through"):
                    new = (UNKNOWN if strict else OUTSIDE).join(back)
                    if out and self.exposed(use, values, memory):
                        new = UNKNOWN
                        stored.add(self.kept(use, leaves(s, use, values)))
                if s.dst is not None and new is not None:
                    changed |= cells.setdefault(s.dst, _Cell()).add(new)
        calls: list[tuple[Key, tuple[Reach, ...]]] = []
        touched: list[tuple[int | None, str]] = []
        left: list[tuple[Deferred, int | None]] = []
        later = () if loose else self.deferred(key)
        for s, out, use in zip(steps, away, uses, strict=True):
            values = [value(x) for x in s.src]
            if s.op == "touch" and s.deferred not in later and not values[0].covers(s.size):
                touched.append((s.dbg, s.kind))
            elif out and self.exposed(use, values, memory) and leaves(s, use, values):
                touched.append((s.dbg, "outside_call"))
            elif s.op == "call":
                assert s.target is not None
                calls.append((s.target, tuple(values)))
                for d in self.deferred(s.target):
                    if (loose or self.passed_on(d, s) not in later) and not self.certain(d, s, value):
                        left.append((d, s.dbg))
        lists = tuple(dict.fromkeys(touched)), tuple(dict.fromkeys(left))
        returns = value("ret ") if "ret " in made else NOTHING
        return _Outcome(returns, tuple(calls), stored.value, in_text.value, *lists)

    def objects(self, key: Key) -> dict[int, int]:
        """The parameters declared as pointers to a class, by position, with the size of the class."""
        unit = self.library.project.units[key[0]]
        fn = unit.module.function(key[1])
        assert fn is not None
        declared, found = Pointees(self.types, unit.layout, fn), {}
        for n, q in enumerate(fn.params):
            t = self.types.full(declared.parameter(n))
            if q.ty == ("ptr",) and t is not None and t.is_object and t.complete and t.size:
                found[n] = t.size
        return found

    def checked(self, key: Key, described: Described = UNDESCRIBED) -> tuple[list[Place], dict[int, int]]:
        """The unchecked accesses if some parameters point to one whole object each, and these parameters.

        Each parameter that is named takes a place off the list. ``described`` has the functions outside the
        model whose description every proof about ``key`` has to fulfil."""
        key = self.library.canonical(key)
        found = self.places(key, None, described)
        own = self.objects(key) if found else {}
        fewer = self.places(key, own, described) if own else found
        if not _sites(fewer) < _sites(found):
            return found, {}
        for n in tuple(own):
            others = {k: size for k, size in own.items() if k != n}
            if _sites(self.places(key, others, described)) == _sites(fewer):
                own = others
        return fewer, own

    def places(
        self, key: Key, own: Mapping[int, int] | None = None, described: Described = UNDESCRIBED
    ) -> list[Place]:
        """The unchecked accesses in ``key`` and in everything it calls.

        ``own`` has the parameters of ``key`` that point to one whole object, with its size."""
        return self._places(self.library.canonical(key), strict=False, own=own, described=described)

    def uses_stored_pointers(self, key: Key) -> bool:
        """Whether ``key``, or anything it calls, may access memory through a pointer that it reads from memory,
        makes from a number, or gets from outside the model.

        All other accesses go through an argument of ``key``, the name of a variable, or what the code creates itself.
        What a contract says about functions outside the model makes no difference here.
        Releasing memory is no access. An unchecked access counts, because nothing is certain about its pointer."""
        key = self.library.canonical(key)
        return bool(self._places(key, strict=False) or self._places(key, strict=True))

    def _places(
        self, key: Key, strict: bool, own: Mapping[int, int] | None = None, described: Described = UNDESCRIBED
    ) -> list[Place]:
        closure = self.library.closure(key)
        nodes = dict(self.reached(key, key))
        table = self.library.table(key)
        # Nothing is known about what these get: a pointer leads to them, or nothing calls them by name.
        loose = {k: None for k in closure if k not in nodes or (table is not None and k in table.functions)}
        rank = {k: n for n, k in enumerate(closure)}
        order = sorted({**nodes, **loose}, key=lambda k: -rank[k])
        results = {k: _Cell() for k in order}
        given = {k: [_Cell(UNKNOWN if k in loose else NOTHING) for _ in self.params(k)] for k in order}
        for n, c in enumerate(given[key]):
            c.add(whole(own[n]) if own and n in own else OUTSIDE)
        memory, text = _Cell(OUTSIDE), _Cell(self.ANY_TEXT)
        if strict:
            memory.add(UNKNOWN)
            text.add(UNKNOWN)
        for k in closure:
            memory.add(self.constants(k))
        outcomes: dict[Key, _Outcome] = {}
        changed = True
        while changed:
            changed = False
            for node in order:
                params = tuple(c.value for c in given[node])
                out = self.run(node, key, params, memory.value, text.value, results, node in loose, strict, described)
                outcomes[node] = out
                changed |= results[node].add(out.result) | memory.add(out.memory) | text.add(out.text)
                for target, values in out.calls:
                    for c, x in zip(given[target], values, strict=False):
                        changed |= c.add(x)
        return self._collect(key, outcomes, loose)

    def _collect(self, key: Key, outcomes: dict[Key, _Outcome], loose: Iterable[Key]) -> list[Place]:
        own = [Place(key, dbg, access) for dbg, access in outcomes[key].touched]
        sites: dict[tuple[Key, int | None, str], dict[int | None, None]] = {}
        for d, call in outcomes[key].left:
            sites.setdefault((d.function, d.dbg, d.access), {})[call] = None
        for s in self.body(key):
            for target in self.targets(s, key):
                within = set(self.library.closure(target))
                for k in dict.fromkeys((*self.reached(target, key), *(n for n in loose if n in within))):
                    if k != key:
                        left = ((d.function, d.dbg, d.access) for d, _ in outcomes[k].left)
                        for place in (*((k, *x) for x in outcomes[k].touched), *left):
                            sites.setdefault(place, {})[s.dbg] = None
        return own + [Place(*place, tuple(calls)) for place, calls in sites.items()]
