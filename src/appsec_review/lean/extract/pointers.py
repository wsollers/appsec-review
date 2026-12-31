"""What each compiled function does with addresses.

``Reader`` turns one function into a list of effects on addresses, in the order of its blocks and
without evaluating anything: where an address comes from, how it is moved, where it is stored, and
what is read, written, released or called through it. ``outside`` gives the same list for functions
of the C and C++ libraries. Both can be used for a single function without looking at the program.

An effect that cannot be described is ``lost``: whoever evaluates the list has to assume that
everything reachable from its operands was written and that its result can be any address.

One assumption is built in: arithmetic on an address stays inside the object it started from. The
distance between two addresses is a number, not an address.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from functools import cache
from math import gcd
from typing import NamedTuple

from .llir import PTR, TOKEN, Function, Instr, IRSyntaxError, Layout, Module, Type, Value, unquote
from .ssa import callee_name, promote


class Shift(NamedTuple):
    """A set of distances: ``at``, or every ``at + k * every`` if ``every`` is not 0."""

    at: int
    every: int = 0

    def plus(self, other: Shift) -> Shift:
        return shift(self.at + other.at, gcd(self.every, other.every))

    def meets(self, size: int | None, other: Shift, other_size: int | None) -> bool:
        """Whether ``size`` bytes here can overlap ``other_size`` bytes there. None is unknown."""
        g = gcd(self.every, other.every)
        d = other.at - self.at
        if g:
            d %= g
            return size is None or other_size is None or d < size or g - d < other_size
        return (size is None or d < size) and (other_size is None or -d < other_size)


def shift(at: int, every: int = 0) -> Shift:
    return Shift(at % every if every else at, every)


ZERO = Shift(0)
ANYWHERE = Shift(0, 1)


class Address(NamedTuple):
    """The address of a function or variable, moved by ``shift``."""

    name: str
    shift: Shift = ZERO


#: A register, a known address, or None for a value that is no address.
Operand = str | Address | None

#: The register that holds what a function returns, and the one with its variable arguments.
RESULT = " result"
REST = " rest"


@dataclass(frozen=True, slots=True)
class Effect:
    """One effect.

    ======== =====================================================================
    new      ``dst`` is the address of a new object of ``size`` bytes
    join     ``dst`` is one of ``src``
    move     ``dst`` is ``src[0]`` moved by ``shift``; with ``what`` "bucket", ``src[0]`` has the buckets of a
             hash table: an array that begins its object, or else a single one that is not moved
    load     ``dst`` is what is stored at ``src[0]``, ``size`` bytes
    text     like load for the text of a ``std::string``, without its inline buffer
    store    ``src[1]`` is stored at ``src[0]``, ``size`` bytes
    inline   the string at ``src[0]`` uses its inline buffer: the address of that is stored in it
    copy     ``size`` bytes are copied from ``src[1]`` to ``src[0]``
    read     ``size`` bytes are read at ``src[0]``
    write    ``size`` bytes without addresses are written at ``src[0]``; with ``what`` "bucket", all buckets
    free     the object at ``src[0]`` is released
    call     ``dst`` is the result of ``callee`` with the arguments ``src``
    keep     a library remembers ``src[0]``; ``what`` names the memory
    recall   ``dst`` is an address that a library remembers or owns
    lost     cannot be followed, for the reason ``what``
    ======== =====================================================================

    ``size`` is None if it is not a constant. ``length`` is then the operand that holds it, if one
    does. ``ins`` is the instruction as compiled; the effects of a library function have none.
    ``called_at`` is the target's own call if ``ins`` is inside a library function that was repeated in its place.
    """

    op: str
    dst: str | None = None
    src: tuple[Operand, ...] = ()
    size: int | None = None
    shift: Shift = ZERO
    callee: Operand = None
    what: str = ""
    length: Value | str | None = None
    ins: Instr | None = None
    called_at: Instr | None = None

    @property
    def line(self) -> int | None:
        """The debug information of the line in the function that has this effect."""
        ins = self.called_at or self.ins
        return ins.dbg if ins is not None else None


@dataclass
class Effects:
    parameters: tuple[str, ...]
    steps: list[Effect] = field(default_factory=list)
    vararg: bool = False


def is_function_name(op: Operand) -> bool:
    return isinstance(op, Address) and op.shift == ZERO


#: Intrinsics that neither access memory nor return an address.
QUIET = re.compile(
    r"llvm\.(?:abs|assume|bitreverse|bswap|ceil|copysign|ct(?:lz|pop|tz)|dbg|donothing|eh\.typeid|exp|expect|fabs|floor"
    r"|fma|fmuladd|fsh[lr]|invariant|is|lifetime|log|max(?:imum|num)|min(?:imum|num)|nearbyint|objectsize|pow"
    r"|experimental\.noalias|prefetch|rint|round|roundeven|[su](?:add|sub|mul|min|max)|sqrt|stack(?:save|restore)"
    r"|trap|trunc|ubsantrap|va_end)(?:\.|$)"
)
ARITHMETIC = {"add", "sub", "mul", "udiv", "sdiv", "urem", "srem", "shl", "lshr", "ashr", "and", "or", "xor"}
WITHOUT_ADDRESS = {
    "icmp", "fcmp", "fence", "br", "switch", "unreachable", "resume", "fneg", "fadd", "fsub", "fmul", "fdiv", "frem",
    "sitofp", "uitofp", "fptosi", "fptoui", "fpext", "fptrunc",
}  # fmt: skip
#: Members of the library's hash table. Its buckets are an array of its own or, if there is only one, a field.
HASH_TABLE = re.compile(r"_ZNK?St10_HashtableI")
#: Bytes of a ``va_list``, and where it points at the arguments.
VA_LIST, VA_AREAS = 24, (8, 16)


class Sizes(Layout):
    """The data layout with vectors, which the model does not have."""

    def size_align(self, ty: Type) -> tuple[int, int]:
        if ty[0] != "vector":
            return super().size_align(ty)
        element = self.m.expand(ty[2])
        bits = ty[1] * (element[1] if element[0] == "int" else 8 * self.size(element))
        size = 1
        while size * 8 < bits:
            size *= 2
        return size, size


class Reader:
    """The effects of one function of a compiled unit."""

    def __init__(self, module: Module, layout: Sizes, fn: Function) -> None:
        self.m, self.lay, self.fn = module, layout, fn
        self.out = Effects(
            tuple(p.name if p.name is not None else f" {k}" for k, p in enumerate(fn.params)), vararg=fn.vararg
        )
        self.temps = 0
        self.table = bool(HASH_TABLE.match(fn.name))
        #: Registers with an address as a number.
        self.numbers: set[str] = set()

    def read(self) -> Effects:
        g = promote(self.fn)
        kept = {i.name for n in g.order for i in g.blocks[n].instrs if i.op == "alloca"}
        self.gone = set(g.slots) - kept
        if self.fn.vararg:
            self.add("new", " extra", what="variable arguments")
            self.add("store", src=(self.moved(" extra", ANYWHERE), REST), size=8)
        for n in g.order:
            for phi in g.phis[n]:
                if self.carries(phi.ty):
                    self.join(phi.name, [v for v in phi.incoming.values() if v is not None])
            for ins in g.blocks[n].instrs:
                self.instruction(ins)
        return self.out

    def add(self, op: str, dst: str | None = None, **more: object) -> None:
        self.out.steps.append(Effect(op, dst, **more))  # type: ignore[arg-type]

    def temp(self) -> str:
        self.temps += 1
        return f" t{self.temps}"

    # -- operands ----------------------------------------------------------------

    def carries(self, ty: Type | None) -> bool:
        """Whether a value of this type can hold an address. A narrower integer cannot."""
        if ty is None:
            return True
        if ty[0] == "int":
            return bool(ty[1] >= 64)
        if ty[0] in ("struct", "named"):
            ty = self.m.expand(ty)
            return ty[0] == "struct" and any(self.carries(t) for t in ty[2])
        if ty[0] in ("array", "vector"):
            return self.carries(ty[2])
        return bool(ty[0] == "ptr")

    def moved(self, base: Operand, by: Shift, ins: Instr | None = None) -> Operand:
        if base is None or by == ZERO:
            return base
        if isinstance(base, Address):
            return Address(base.name, base.shift.plus(by))
        out = self.temp()
        self.add("move", out, src=(base,), shift=by, ins=ins)
        return out

    def operand(self, v: Value) -> Operand:
        if v.kind == "local":
            return str(v.data)
        if v.kind == "global":
            return Address(str(v.data))
        if v.kind == "gep":
            source, _, args = v.data
            return self.moved(self.operand(args[0]), self.distance(source, args[1:]))
        if v.kind == "ptrtoint":
            return self.operand(v.data)
        if v.kind == "agg":
            return self.one_of([self.operand(x) for x in v.data])
        if v.kind == "expr":
            names = [unquote(t[0]) for t in TOKEN.finditer(v.data) if t[0].strip()[:1] == "@"]
            return self.one_of([Address(n, ANYWHERE) for n in names])
        return None

    def one_of(self, values: list[Operand]) -> Operand:
        known = list(dict.fromkeys(x for x in values if x is not None))
        if len(known) < 2:
            return known[0] if known else None
        out = self.temp()
        self.add("join", out, src=tuple(known))
        return out

    def distance(self, source: Type, index: list[Value]) -> Shift:
        """How far a ``getelementptr`` moves."""
        at = every = 0
        ty = source
        for n, v in enumerate(index):
            k = v.data if v.kind == "int" else 0 if v.kind in ("zero", "null") else None
            if n:
                ty = self.m.expand(ty)
                if ty[0] == "struct":
                    if k is None:
                        return ANYWHERE
                    at += self.lay.fields(ty)[k]
                    ty = ty[2][k]
                    continue
                if ty[0] not in ("array", "vector"):
                    return ANYWHERE
                ty = ty[2]
            size = self.lay.size(ty)
            if k is None:
                every = gcd(every, size)
            else:
                at += k * size
        return shift(at, every)

    def size(self, ty: Type) -> int | None:
        try:
            return self.lay.size(ty)
        except IRSyntaxError:
            return None

    def leaves(self, ty: Type) -> list[tuple[int, Type]]:
        """The parts of a value that can hold an address, with where they are in memory."""
        full = self.m.expand(ty)
        if full[0] == "struct":
            return [
                (at + o, t)
                for at, part in zip(self.lay.fields(full), full[2], strict=True)
                if self.carries(part)
                for o, t in self.leaves(part)
            ]
        if full[0] in ("array", "vector"):
            size = self.lay.size(full[2])
            inner = self.leaves(full[2]) if self.carries(full[2]) else []
            return [(k * size + o, t) for k in range(full[1]) for o, t in inner]
        return [(0, ty)] if self.carries(ty) else []

    # -- instructions --------------------------------------------------------------

    def join(self, dst: str | None, values: Iterable[Value]) -> None:
        self.add("join", dst, src=tuple(self.operand(v) for v in values))

    def lost(self, ins: Instr, reason: str) -> None:
        if ins.args is not None:
            values = [self.operand(v) for v in ins.args if v.kind not in ("metadata", "asm")]
            callee = ins.info.get("callee")
            if callee is not None and callee.kind != "asm":
                values.append(self.operand(callee))
        else:
            values = []
            for t in TOKEN.finditer(ins.text):
                word = t[0].strip()
                if word[:1] == "@":
                    values.append(Address(unquote(word)))
                elif word[:1] == "%" and unquote(word) != ins.name:
                    values.append(unquote(word))
                    if unquote(word) in self.gone:
                        reason = f"{reason} that uses a local variable"
        self.add("lost", ins.name, src=tuple(dict.fromkeys(x for x in values if x is not None)), what=reason, ins=ins)

    def instruction(self, ins: Instr) -> None:
        op, a = ins.op, ins.args
        if op in ("call", "invoke"):
            if a is None:
                self.lost(ins, "inline assembly" if re.search(r"\basm\b", ins.text) else "a call that could not be read")
            else:
                self.call(ins, a)
            return
        if op in WITHOUT_ADDRESS:
            return
        if a is None:
            self.lost(ins, f"the instruction {op}")
            return
        if op == "alloca":
            size = self.size(ins.info["alloc"])
            count = a[0] if a else None
            if count is not None:
                size = size * count.data if size is not None and count.kind == "int" else None
            self.add("new", ins.name, size=size, what="local", ins=ins)
        elif op == "load":
            self.load(ins, a[0])
        elif op == "store":
            self.store(ins, a[1], a[0])
        elif op == "getelementptr":
            what = "bucket" if self.table and ins.info["source"] == PTR and a[1].kind == "local" else ""
            by = self.distance(ins.info["source"], a[1:])
            self.add("move", ins.name, src=(self.operand(a[0]),), shift=by, what=what, ins=ins)
        elif op in ARITHMETIC:
            if self.carries(ins.ty):
                self.arithmetic(ins, a)
        elif op == "select":
            if self.carries(ins.ty):
                self.join(ins.name, a[1:])
        elif op == "inttoptr":
            self.add("join", ins.name, src=(self.operand(a[0]),), what="integer", ins=ins)
        elif op in ("ptrtoint", "bitcast", "trunc", "zext", "sext", "addrspacecast", "freeze"):
            if op == "ptrtoint" and ins.name is not None:
                self.numbers.add(ins.name)
            if self.carries(ins.ty) and self.carries(a[0].ty):
                self.join(ins.name, a[:1])
        elif op == "phi":
            if self.carries(ins.ty):
                self.join(ins.name, a)
        elif op in ("extractvalue", "insertvalue"):
            values = [v for v in a if self.carries(v.ty)]
            if values and self.carries(ins.ty):
                self.join(ins.name, values)
        elif op == "atomicrmw":
            self.add("load", ins.name, src=(self.operand(a[0]),), size=self.size(a[1].ty), ins=ins)
            value = self.operand(a[1]) if self.carries(a[1].ty) else None
            if ins.info.get("operation") != "xchg" and value is not None:
                value = self.moved(value, ANYWHERE)
            self.add("store", src=(self.operand(a[0]), value), size=self.size(a[1].ty), ins=ins)
        elif op == "cmpxchg":
            self.add("load", ins.name, src=(self.operand(a[0]),), size=self.size(a[1].ty), ins=ins)
            value = self.operand(a[2]) if self.carries(a[2].ty) else None
            self.add("store", src=(self.operand(a[0]), value), size=self.size(a[1].ty), ins=ins)
        elif op == "landingpad":
            self.add("recall", ins.name, what="exception", ins=ins)
        elif op == "ret":
            if a and self.carries(a[0].ty):
                self.join(RESULT, a[:1])
        else:
            self.lost(ins, f"the instruction {op}")

    def arithmetic(self, ins: Instr, a: list[Value]) -> None:
        x, y = self.operand(a[0]), self.operand(a[1])
        if ins.op == "sub" and (a[1].kind == "ptrtoint" or a[1].kind == "local" and a[1].data in self.numbers):
            return  # The distance between two addresses is a number.
        if ins.op == "sub" and x is not None and y is not None:
            self.add("move", ins.name, src=(x,), shift=ANYWHERE, ins=ins)
        elif ins.op in ("add", "sub") and y is None and a[1].kind == "int":
            n = a[1].data if ins.op == "add" else -a[1].data
            self.add("move", ins.name, src=(x,), shift=Shift(n), ins=ins)
        elif ins.op != "sub" or x is not None:
            self.add("move", ins.name, src=(self.one_of([x, y]),), shift=ANYWHERE, ins=ins)

    def load(self, ins: Instr, at: Value) -> None:
        p = self.operand(at)
        assert ins.ty is not None
        if not self.carries(ins.ty):
            self.add("read", src=(p,), size=self.size(ins.ty), ins=ins)
            return
        parts = self.leaves(ins.ty)
        if [o for o, _ in parts] == [0]:
            self.add("load", ins.name, src=(p,), size=self.size(ins.ty), ins=ins)
            return
        self.add("read", src=(p,), size=self.size(ins.ty), ins=ins)
        for o, ty in parts:
            self.add("load", ins.name, src=(self.moved(p, Shift(o)),), size=self.size(ty), ins=ins)

    def store(self, ins: Instr, at: Value, v: Value) -> None:
        p = self.operand(at)
        value = self.operand(v) if self.carries(v.ty) else None
        parts = self.leaves(v.ty) if value is not None else []
        if value is None or [o for o, _ in parts] == [0]:
            self.add("store", src=(p, value), size=self.size(v.ty), ins=ins)
            return
        self.add("write", src=(p,), size=self.size(v.ty), ins=ins)
        for o, ty in parts:
            self.add("store", src=(self.moved(p, Shift(o)), value), size=self.size(ty), ins=ins)

    def call(self, ins: Instr, a: list[Value]) -> None:
        name = callee_name(ins)
        if name.startswith("llvm."):
            self.intrinsic(name, ins, a)
            return
        callee = ins.info["callee"]
        if callee.kind == "asm":
            self.lost(ins, "inline assembly")
            return
        given: list[Operand] = []
        for v, at in zip(a, ins.info["attrs"], strict=True):
            x = self.operand(v) if self.carries(v.ty) else None
            if "byval" in at:
                own, size = self.temp(), self.size(at["byval"])
                self.add("new", own, size=size, what="local", ins=ins)
                self.add("copy", src=(own, x), size=size, ins=ins)
                x = own
            given.append(x)
        dst = ins.name if ins.name is not None and self.carries(ins.ty) else None
        self.add("call", dst, src=tuple(given), callee=self.operand(callee), ins=ins)

    def intrinsic(self, name: str, ins: Instr, a: list[Value]) -> None:
        kind = name.split(".")[1]
        if kind in ("memcpy", "memmove", "memset"):
            n = a[2].data if a[2].kind == "int" else None
            if kind == "memset":
                what = "bucket" if self.table and n is None else "library"
                self.add("write", src=(self.operand(a[0]),), size=n, length=a[2], what=what, ins=ins)
            else:
                self.add(
                    "copy", src=(self.operand(a[0]), self.operand(a[1])), size=n, length=a[2], what="library", ins=ins
                )
        elif kind in ("threadlocal", "launder", "strip", "ptrmask"):
            self.join(ins.name, a[:1])
        elif kind == "va_start":
            for o in VA_AREAS:
                self.add("store", src=(self.moved(self.operand(a[0]), Shift(o)), " extra"), size=8, ins=ins)
            self.add("write", src=(self.operand(a[0]),), size=VA_LIST, ins=ins)
        elif kind == "va_copy":
            self.add("copy", src=(self.operand(a[0]), self.operand(a[1])), size=VA_LIST, ins=ins)
        elif not QUIET.match(name):
            self.lost(ins, f"the compiler function {name}")


# -- libraries -----------------------------------------------------------------------


#: What ``what`` says about a call that does not run where it is written: on a new thread, at the end of that
#: thread, in a signal handler, or when the program ends.
ELSEWHERE = ("thread", "threadend", "signal", "exit")
#: What some functions of a library keep for others, which are not given the address again: exceptions, buffers of
#: files and of streams, the values and functions to release them that a SQL statement has, the data and functions
#: that are options of curl, what code in Rust has from the program, and signal handlers.
FOR_LATER = ("exception", "stdio", "stream", "sqlite", "sqlitefree", "curldata", "curlcall", "rust", "handler")
#: Memory of libraries that holds no address of the program unless the program stores it there: files, directory
#: entries, times and the environment, requests of curl, and connections and statements of SQLite. What a library
#: keeps in it for itself is in ``FOR_LATER``.
CLOSED = ("libc", "curl", "handle")
#: How the names start that the cxx crate gives to functions between C++ and Rust.
BRIDGE = "cxxbridge1$"
#: Those that nothing else outside the build has, by how the names of the functions start that use them. A function
#: of such a name without a rule can do everything with them.
KEPT_APART = {"curl_": ("curldata", "curlcall"), BRIDGE: ("rust",)}
#: Functions whose effect depends on a number, and which argument that is.
BY_NUMBER = {"curl_easy_setopt": 1}


def _rule(text: str) -> Effects:
    """Effects written as words; numbers are arguments.

    ``r0`` reads what argument 0 points at, ``w0`` writes it, ``f0`` releases it, ``k0`` keeps the
    address. ``r0:2`` says that argument 2 holds the number of bytes, ``r0=8`` that it is 8, and
    ``r0"`` that it is a text up to its end. ``r3+`` stands for argument 3 and all later ones.
    ``c0<1:2`` copies from 1 to 0 and ``s0<1`` stores the address 1 at 0. ``x0(1)`` calls 0 with 1,
    and ``x0(1)exit`` does so when the program ends: see ``ELSEWHERE``.
    ``l0`` stores the address of such a handle at 0: see ``CLOSED``. ``=0`` returns argument 0, ``>0`` an address
    inside the same object, ``>new:0`` a new object of as many bytes as argument 0 says, ``>libc``
    memory of a library, ``>own`` such memory that each thread has for itself, and ``>kept`` any address
    that code outside the build has.
    ``k1stdio`` also keeps the address for the functions that write to such memory later: see ``FOR_LATER``.
    ``w@stdio`` writes to it, and ``x@sqlitefree(sqlite)`` calls what is kept under the first name with
    what is kept under the second.
    """
    out = Effects(tuple(str(k) for k in range(12)))
    ops = {"r": "read", "w": "write", "f": "free", "k": "keep", "c": "copy", "s": "store"}
    for word in text.split():
        m = re.fullmatch(r'([rwfkcs])(\d+)(\+?)(?:<(\d+))?(?::(\d+)|=(\d+)|("))?', word)
        if m:
            for k in range(int(m[2]), 12) if m[3] else [int(m[2])]:
                src = (str(k),) if m[4] is None else (str(k), m[4])
                size = 8 if m[1] == "s" else int(m[6]) if m[6] else None
                what = "text" if m[7] else "library" if m[1] == "k" else ""
                if m[1] == "s":  # an address somewhere in the object
                    out.steps.append(Effect("move", " s", (m[4],), shift=ANYWHERE))
                    src = (str(k), " s")
                out.steps.append(Effect(ops[m[1]], None, src, size, length=m[5], what=what))
        elif m := re.fullmatch(r"x(\d+)\((\d*)\)([a-z]*)", word):
            out.steps.append(Effect("call", None, (m[2],) if m[2] else (), callee=m[1], what=m[3]))
        elif m := re.fullmatch(r"k(\d+)([a-z]+)", word):
            out.steps += [Effect("keep", None, (m[1],), what=what) for what in ("library", m[2])]
        elif m := re.fullmatch(r"w@([a-z]+)", word):
            out.steps += [Effect("recall", f" {m[1]}", what=m[1]), Effect("write", None, (f" {m[1]}",))]
        elif m := re.fullmatch(r"x@([a-z]+)\(([a-z]+)\)", word):
            out.steps += [Effect("recall", f" {what}", what=what) for what in m.groups()]
            out.steps.append(Effect("call", None, (f" {m[2]}",), callee=f" {m[1]}"))
        elif m := re.fullmatch(r"l(\d+)", word):
            out.steps.append(Effect("recall", " l", what="handle"))
            out.steps.append(Effect("store", None, (m[1], " l"), 8))
        elif m := re.fullmatch(r"=(\d+)", word):
            out.steps.append(Effect("join", RESULT, (m[1],)))
        elif m := re.fullmatch(r">(\d+)", word):
            out.steps.append(Effect("move", RESULT, (m[1],), shift=ANYWHERE))
        elif m := re.fullmatch(r">new(?::(\d+))?", word):
            out.steps.append(Effect("new", RESULT, length=m[1], what="heap"))
        elif m := re.fullmatch(r">([a-z]\w*)", word):
            out.steps.append(Effect("recall", RESULT, what=m[1]))
        else:
            raise ValueError(f"unknown word {word!r}")
    return out


#: What functions outside the build do, by name. A function that has no line here can do anything
#: with what it is given. Formats are assumed not to use ``%n``.
RULES = {
    # memory
    "malloc _Znwm _Znam _ZnwmRKSt9nothrow_t _ZnamRKSt9nothrow_t _ZnwmSt11align_val_t _ZnamSt11align_val_t"
    " __cxa_allocate_exception valloc": ">new:0",
    "calloc": ">new",
    "aligned_alloc memalign": ">new:1",
    "free _ZdlPv _ZdaPv _ZdlPvm _ZdaPvm _ZdlPvSt11align_val_t _ZdaPvSt11align_val_t _ZdlPvmSt11align_val_t"
    " _ZdaPvmSt11align_val_t _ZdlPvRKSt9nothrow_t __cxa_free_exception": "f0",
    "strdup __strdup": 'r0" >new',
    "strndup": "r0:1 >new",
    "memcpy memmove mempcpy": "c0<1:2 =0",
    "memset explicit_bzero": "w0:2 =0",
    "bzero": "w0:1",
    "memcmp bcmp timingsafe_bcmp CRYPTO_memcmp": "r0:2 r1:2",
    "memchr memrchr": "r0:2 >0",
    # text
    "strlen strspn strcspn strcmp strcoll strcasecmp atoi atof atol atoll access unlink remove rename mkdir rmdir"
    " mkfifo chdir _ZSt20__throw_length_errorPKc system chmod inet_addr __assert_fail": 'r0" r1"',
    "strnlen": "r0:1",
    "strncmp strncasecmp": "r0:2 r1:2",
    "strchr strrchr strstr strpbrk strcasestr index rindex strchrnul": 'r0" r1" >0',
    "strcpy strcat stpcpy": 'w0 r1" >0',
    "strncpy strncat strlcpy strlcat": "w0:2 r1 =0",
    "strtod strtof strtold": 'r0" s1<0',
    "strtol strtoul strtoll strtoull __isoc23_strtol __isoc23_strtoul __isoc23_strtoll __isoc23_strtoull": 'r0" s1<0',
    "sprintf": 'w0 r1" r2+',
    "snprintf": 'w0:1 r2" r3+',
    "vsprintf": 'w0 r1" r2',
    "vsnprintf": 'w0:1 r2" r3',
    "sscanf __isoc99_sscanf __isoc23_sscanf": 'r0" r1" w2+',
    "tolower toupper isalpha isdigit isspace isalnum isxdigit isupper islower ispunct isprint": "",
    "htons ntohs htonl ntohl": "",
    "strerror gai_strerror getenv setlocale": 'r0" >libc',
    "__errno_location __ctype_b_loc __ctype_tolower_loc __ctype_toupper_loc": ">own",
    "strftime": 'w0:1 r2" r3',
    # files, processes and sockets
    "fopen fopen64 freopen popen": 'r0" r1" >libc',
    "fdopen": 'r1" >libc',
    "ferror feof fileno clearerr ftell ftello ftello64": "w0",
    "fclose pclose fflush fgetc getc rewind fseek fseeko fseeko64": "w0 w@stdio",
    # A buffer for the standard output is also used by std::cout.
    "setbuf setvbuf setbuffer": "w0 k1stdio k1stream",
    "fmemopen": 'k0stdio r2" >libc',
    "open_memstream": "l0 k0stdio k1stdio >libc",
    "ungetc fputc putc": "w1 w@stdio",
    "fgets": "w0:1 w2 w@stdio =0",
    "fputs": 'r0" w1 w@stdio',
    "puts perror": 'r0" w@stdio',
    "fread": "w0 w3 w@stdio",
    "fwrite": "r0 w3 w@stdio",
    "fprintf": 'w0 r1" r2+ w@stdio',
    "vfprintf": 'w0 r1" r2 w@stdio',
    "printf": 'r0" r1+ w@stdio',
    "putchar getchar": "w@stdio",
    "open open64 openat openat64 creat": 'r0" r1"',
    "close dup dup2 pipe2 lseek lseek64 fsync ftruncate ftruncate64 isatty": "",
    "pipe": "w0=8",
    "read recv": "w1:2",
    "write send": "r1:2",
    "readlink": 'r0" w1:2',
    "getcwd": "w0:1 =0",
    "realpath": 'r0" w1 =1 >new',
    "stat stat64 lstat lstat64": 'r0" w1',
    "fstat fstat64": "w1",
    "fstatat fstatat64": 'r1" w2',
    "opendir": 'r0" >libc',
    "readdir readdir64": "w0 >libc",
    "closedir": "w0",
    "fcntl fcntl64 ioctl": "w2",
    "fork getpid getppid getuid geteuid getgid getegid kill umask": "",
    "execv execvp": 'r0" r1',
    "wait": "w0=4",
    "waitpid": "w1=4",
    "socket listen shutdown": "",
    "bind connect": "r1:2",
    "accept accept4 getsockname getpeername": "w1 w2=4",
    "sendto": "r1:2 r4",
    "recvfrom": "w1:2 w4 w5=4",
    "sendmsg": "r1",
    "setsockopt": "r3:4",
    "getsockopt": "w3 w4=4",
    "poll": "w0",
    "select": "w1 w2 w3 w4",
    "freeaddrinfo": "w0 f0",
    "inet_ntop": 'r1 w2:3 =2',
    "inet_pton": 'r1" w2',
    "fchmod": "",
    "execlp": 'r0" r1+',
    "prctl": "w1+",
    # time, numbers and the process
    "time": "w0=8",
    "clock difftime": "",
    "localtime gmtime": "r0=8 >libc",
    "localtime_r gmtime_r": "r0=8 w1=56 =1",
    "mktime timegm": "w0=56",
    "clock_gettime clock_getres": "w1=16",
    "gettimeofday": "w0=16 w1",
    "nanosleep": "r0=16 w1=16",
    "usleep sleep sched_yield sysconf getpagesize rand random srand srandom": "",
    "uname": "w0",
    "abort exit _exit _Exit quick_exit": "",
    # The order of statements plays no role here, so a jump changes nothing.
    "setjmp _setjmp __sigsetjmp": "w0=200",
    "longjmp siglongjmp": "r0",
    "atexit": "x0()exit",
    "asin asinf acos acosf atan atanf atan2 atan2f sin sinf cos cosf tan tanf sinh cosh tanh exp expf exp2 log logf log2"
    " log2f log10 log10f pow powf sqrt sqrtf cbrt fmod fmodf floor floorf ceil ceilf round roundf trunc fabs hypot lround"
    " llround nextafter nextafterf": "",
    "qsort": "w0 x3(0)",
    # threads
    "pthread_once": "w0=4 x1()",
    "pthread_self pthread_detach": "",
    "pthread_exit": "k0",
    "pthread_setname_np": 'r1"',
    "pthread_mutex_init pthread_mutex_lock pthread_mutex_trylock pthread_mutex_unlock pthread_mutex_destroy"
    " pthread_mutexattr_init pthread_mutexattr_settype pthread_mutexattr_destroy pthread_cond_init pthread_cond_signal"
    " pthread_cond_broadcast pthread_cond_destroy pthread_attr_init pthread_attr_setstacksize pthread_attr_destroy"
    " sem_init sem_wait sem_post sem_destroy sem_trywait sem_timedwait": "w0",
    "pthread_cond_wait pthread_cond_timedwait": "w0 w1",
    "_ZNSt18condition_variable10notify_allEv _ZNSt18condition_variable10notify_oneEv _ZNSt18condition_variableC1Ev"
    " _ZNSt18condition_variableD1Ev": "w0=48",
    "pthread_cond_clockwait": "w0 w1",
    "_ZNSt6thread4joinEv _ZNSt6thread6detachEv": "w0=8",
    "_ZNSt6thread20hardware_concurrencyEv": "",
    "_ZNSt6thread6_StateD1Ev _ZNSt6thread6_StateD2Ev": "",
    "_ZNSt6thread6_StateD0Ev": "f0",
    "_ZNSt11regex_errorD0Ev": "w0=16 f0",
    "_ZNSt10_Sp_lockerC1EPKv _ZNSt10_Sp_lockerC1EPKvS1_": "w0=2",
    "_ZNSt10_Sp_lockerD1Ev": "",
    # the C++ runtime
    "__cxa_atexit": "x0(1)exit",
    "__cxa_thread_atexit": "x0(1)",
    "__clang_call_terminate": "",
    "__cxa_guard_acquire __cxa_guard_release __cxa_guard_abort": "w0=8",
    "__cxa_begin_catch __cxa_get_exception_ptr": "=0",
    "__cxa_rethrow __cxa_pure_virtual __gxx_personality_v0 _Unwind_Resume __cxa_bad_cast __cxa_bad_typeid"
    " __cxa_throw_bad_array_new_length _ZSt9terminatev _ZSt16__throw_bad_castv _ZSt17__throw_bad_allocv"
    " _ZSt20__throw_system_errori _ZSt25__throw_bad_function_callv _ZSt28__throw_bad_array_new_lengthv"
    " _ZSt19__throw_regex_errorNSt15regex_constants10error_typeE": "",
    "_ZSt19__throw_logic_errorPKc _ZSt20__throw_out_of_rangePKc _ZSt24__throw_out_of_range_fmtPKcz"
    " _ZSt24__throw_invalid_argumentPKc _ZSt21__throw_runtime_errorPKc": 'r0" r1+',
    "_ZSt21__glibcxx_assert_failPKciS0_S0_": 'r0" r2" r3"',
    "__dynamic_cast": ">0",
    "_ZSt11_Hash_bytesPKvmm": "r0:1",
    "_ZNKSt8__detail20_Prime_rehash_policy11_M_next_bktEm _ZNKSt8__detail20_Prime_rehash_policy14_M_need_rehashEmmm": (
        "w0=16"
    ),
    "_ZNSt6chrono3_V212system_clock3nowEv _ZNSt6chrono3_V212steady_clock3nowEv": "",
    "_ZNSt15__exception_ptr13exception_ptr9_M_addrefEv": "w0=8",
    # streams and locales: the objects belong to the program, what they point at to the library
    "_ZNSt6localeC1Ev _ZNSt6localeC1ERKS_ _ZNSt6localeD1Ev": "w0=8",
    "_ZNSt6localeaSERKS_": "w0=8 =0",
    "_ZNKSt5ctypeIcE13_M_widen_initEv _ZNKSt6locale2id5_M_idEv": "w0",
    "_ZSt9use_facetISt5ctypeIcEERKT_RKSt6locale _ZSt9use_facetINSt7__cxx117collateIcEEERKT_RKSt6locale": ">libstdcxx",
    "_ZNKSt13runtime_error4whatEv _ZNKSt9exception4whatEv _ZNKSt11logic_error4whatEv": "r0 >libstdcxx",
    "_ZNSt13runtime_errorC1EPKc _ZNSt13runtime_errorC2EPKc _ZNSt12out_of_rangeC1EPKc _ZNSt12out_of_rangeC2EPKc"
    " _ZNSt11logic_errorC1EPKc _ZNSt11logic_errorC2EPKc _ZNSt16invalid_argumentC1EPKc": 'w0=16 r1"',
    "_ZNSt13runtime_errorD1Ev _ZNSt13runtime_errorD2Ev _ZNSt12out_of_rangeD1Ev _ZNSt12out_of_rangeD2Ev _ZNSt11regex_errorD1Ev"
    " _ZNSt11logic_errorD1Ev _ZNSt11logic_errorD2Ev _ZNSt16invalid_argumentD1Ev": "w0=16",
    "_ZNKSt9basic_iosIcSt11char_traitsIcEE4failEv _ZNKSt9basic_iosIcSt11char_traitsIcEEcvbEv"
    " _ZNKSt9basic_iosIcSt11char_traitsIcEEntEv _ZNKSt9basic_iosIcSt11char_traitsIcEE3eofEv _ZNKSi6sentrycvbEv": "r0",
    "_ZNSt9basic_iosIcSt11char_traitsIcEE8setstateESt12_Ios_Iostate": "w0",
    # The buffer of a stream is part of it, or one that the program gave to the library.
    "_ZNKSt9basic_iosIcSt11char_traitsIcEE5rdbufEv": "r0 >0 >kept",
    "_ZNSi6sentryC1ERSib": "w0=1 w1 w@stream",
    "_ZSt9use_facetINSt7__cxx118time_getIcSt19istreambuf_iteratorIcSt11char_traitsIcEEEEERKT_RKSt6locale": ">libstdcxx",
    "_ZNKSt7__cxx118time_getIcSt19istreambuf_iteratorIcSt11char_traitsIcEEE3getES4_S4_RSt8ios_baseRSt12_Ios_IostateP2tmPKcSD_": (
        "w1 w3 w5 w6=4 w7=56 r8 r9 =1"
    ),
    "_ZNSirsERi _ZNSirsERl _ZNSirsERm _ZNSirsERj": "w0 w1 w@stream =0",
    "_ZNSolsEi _ZNSolsEj _ZNSolsEl _ZNSolsEm _ZNSolsEt _ZNSolsEs _ZNSolsEd _ZNSolsEf _ZNSolsEb _ZNSolsEPKv"
    " _ZSt4endlIcSt11char_traitsIcEERSt13basic_ostreamIT_T0_ES6_"
    " _ZStlsISt11char_traitsIcEERSt13basic_ostreamIcT_ES5_c"
    " _ZStlsIcSt11char_traitsIcEERSt13basic_ostreamIT_T0_ES6_St5_Setw"
    " _ZStlsIcSt11char_traitsIcEERSt13basic_ostreamIT_T0_ES6_St8_SetfillIS3_E _ZNSo5flushEv": "w0 w@stream =0",
    "_ZNSolsEPFRSoS_E _ZNSolsEPFRSt8ios_baseS0_E _ZNSirsEPFRSt8ios_baseS0_E": "w0 x1(0) w@stream =0",
    "_ZStlsISt11char_traitsIcEERSt13basic_ostreamIcT_ES5_PKc": 'w0 r1" w@stream =0',
    "_ZNSo5writeEPKcl": "w0 r1:2 w@stream =0",
    "_ZNSt7__cxx1119basic_istringstreamIcSt11char_traitsIcESaIcEEC1ERKNS_12basic_stringIcS2_S3_EESt13_Ios_Openmode": "w0 r1",
    "_ZStlsIcSt11char_traitsIcESaIcEERSt13basic_ostreamIT_T0_ES7_RKNSt7__cxx1112basic_stringIS4_S5_T1_EE": "w0 r1 w@stream =0",
    "_ZNSt7__cxx1119basic_ostringstreamIcSt11char_traitsIcESaIcEEC1Ev"
    " _ZNSt7__cxx1119basic_ostringstreamIcSt11char_traitsIcESaIcEED1Ev"
    " _ZNSt7__cxx1119basic_istringstreamIcSt11char_traitsIcESaIcEED1Ev": "w0",
    # tables of checksums
    "crc32 adler32": "r1:2",
    "MD5_Init": "w0=92",
    "MD5_Update": "w0=92 r1:2",
    "MD5_Final": "w0=16 w1=92",
    "SHA256_Init": "w0=112",
    "SHA256_Update": "w0=112 r1:2",
    "SHA256_Final": "w0=32 w1=112",
    # zlib
    "compress uncompress": "w0 w1=8 r2:3",
    "compress2": "w0 w1=8 r2:3",
    "compressBound": "",
    # SQLite: its objects belong to the library. It reads a value until the function given with it releases it, which
    # can be in any later call for the statement.
    "sqlite3_open": 'r0" l1',
    "sqlite3_close": "w0 f0",
    "sqlite3_finalize": "w0 f0 x@sqlitefree(sqlite)",
    "sqlite3_free": "f0",
    "sqlite3_exec": 'w0 r1" x2(3) l4',
    "sqlite3_prepare_v2": 'w0 r1" l3 s4<1',
    "sqlite3_bind_blob sqlite3_bind_text": "w0 r2 x4(2) k2sqlite k4sqlitefree x@sqlitefree(sqlite)",
    "sqlite3_bind_double sqlite3_bind_int sqlite3_bind_int64 sqlite3_bind_null": "w0 x@sqlitefree(sqlite)",
    "sqlite3_busy_timeout sqlite3_changes"
    " sqlite3_column_bytes sqlite3_column_double sqlite3_column_int sqlite3_column_int64 sqlite3_column_type"
    " sqlite3_reset sqlite3_step": "w0",
    "sqlite3_column_blob sqlite3_column_text sqlite3_errmsg sqlite3_expanded_sql": "w0 >sqlite",
    "sqlite3_libversion": ">sqlite",
    "sqlite3_libversion_number": "",
    # curl: see _curl for the options and what happens with them later
    "curl_easy_init curl_multi_init curl_easy_strerror curl_multi_strerror curl_version_info": ">curl",
    "curl_easy_escape": "r1 >curl",
    "curl_free": "f0",
    "curl_getdate": 'r0" r1=8',
    "curl_global_init curl_global_cleanup": "",
    "curl_multi_info_read": "w0 w1=4 >curl",
    "curl_multi_poll": "w0 w1 w4=4",
    "curl_multi_wakeup": "w0",
    "curl_slist_append": 'w0 r1" >curl',
    "curl_slist_free_all": "w0 f0",
}
#: The class that puts together what a stream reads or writes.
BUFFER = "basic_streambufIcSt11char_traitsIcEE"
BASIC_STRING = "St7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE"
TYPE_INFO = r"(10__cxxabiv1\d+__\w+?_type_info|St9type_info)"
#: How the names of their virtual tables start.
TYPE_INFO_TABLES = "_ZTVN10__cxxabiv1"
#: Members of ``std::string`` that only read it and return no address.
ONLY_READ = frozenset(
    "size length capacity max_size empty compare find rfind find_first_of find_last_of find_first_not_of "
    "find_last_not_of starts_with ends_with contains _S_compare _M_check _M_check_length _M_limit _M_is_local "
    "_M_disjunct".split()
)
#: Where a ``std::string`` keeps short texts, and its size.
INLINE, STRING = 16, 32


class _Builder:
    """Effects of a library function that need more than a line."""

    def __init__(self) -> None:
        self.out = Effects(tuple(str(k) for k in range(12)))
        self.n = 0

    def add(self, op: str, dst: str | None = None, *src: Operand, **more: object) -> str | None:
        self.out.steps.append(Effect(op, dst, src, **more))  # type: ignore[arg-type]
        return dst

    def temp(self) -> str:
        self.n += 1
        return f" u{self.n}"

    def at(self, base: str, n: int, each: Shift = ZERO) -> str:
        out = self.temp()
        self.add("move", out, base, shift=Shift(n).plus(each))
        return out

    def anywhere(self, base: str) -> str:
        out = self.temp()
        self.add("move", out, base, shift=ANYWHERE)
        return out

    def load(self, base: str, n: int = 0) -> str:
        out = self.temp()
        self.add("load", out, self.at(base, n), size=8)
        return out

    def text(self, s: str) -> str:
        """The text of a string that is not in its inline buffer."""
        out = self.temp()
        self.add("text", out, s, size=8)
        return out

    def made(self, s: str) -> None:
        """A string is set up with a new text."""
        self.add("write", None, s, size=STRING)
        new = self.temp()
        self.add("new", new, what="text")
        self.add("write", None, new, what="text")
        self.add("store", None, s, new, size=8)
        self.add("inline", None, s, size=8)

    def changed(self, s: str) -> None:
        old = self.text(s)
        self.add("write", None, old, what="text")
        self.add("free", None, old, what="text")
        self.made(s)

    def moved(self, to: str, source: str) -> None:
        self.add("write", None, to, size=STRING)
        self.add("store", None, to, self.text(source), size=8)
        self.add("inline", None, to, size=8)
        self.add("write", None, source, size=STRING)
        self.add("inline", None, source, size=8)

    def link(self, first: str, second: str) -> None:
        """Two nodes of a list follow one another."""
        self.add("store", None, first, second, size=8)
        self.add("store", None, self.at(second, 8), first, size=8)

    def linked(self, *nodes: str) -> str:
        """Nodes of a red-black tree, whose three links can lead to one another."""
        n = self.temp()
        self.add("join", n, *nodes)
        self.add("write", None, n, size=4)
        for k in (8, 16, 24):
            self.add("join", n, self.load(n, k))
        for k in (8, 16, 24):
            self.add("store", None, self.at(n, k), n, size=8)
        return n


def _string_member(name: str) -> Effects | None:
    m = re.match(rf"_ZNK?{BASIC_STRING}(.*)$", name)
    if not m:
        return None
    b = _Builder()
    member = m[1]
    word = re.match(r"\d+([A-Za-z_]+?)(?=E|I)", member)
    short = word[1] if word else member[:2]
    if member.startswith("12_Alloc_hiderC") or short == "_M_data" and member.endswith("EPc"):
        b.add("store", None, "0", "1", size=8)
    elif short in ("_S_copy_chars", "_S_copy", "_S_move", "_S_assign"):
        b.add("write", None, "0", what="text")
        b.add("read", None, "1")
    elif short == "_M_local_data":
        b.add("move", RESULT, "0", shift=Shift(INLINE))
    elif short in ("data", "c_str", "_M_data"):
        b.add("load", RESULT, "0", size=8)
    elif short in ("begin", "end", "cbegin", "cend", "back", "front", "at", "ix"):
        b.add("move", RESULT, b.load("0"), shift=ANYWHERE)
    elif short == "substr":
        b.made("0")
        b.add("read", None, "1")
    elif short == "get_allocator":
        b.add("write", None, "0", size=1)
    elif member.startswith("cvSt17basic_string_view"):
        b.add("move", RESULT, b.load("0"), shift=ANYWHERE)
    elif short == "copy":
        b.add("write", None, "1")
        b.add("read", None, "0")
    elif short in ONLY_READ:
        b.add("read", None, "0", size=STRING)
        b.add("read", None, "1")
        b.add("read", None, "3")
    elif short in ("_M_capacity", "_M_length", "_M_set_length", "clear", "pop_back"):
        b.add("write", None, "0", size=STRING)
        b.add("write", None, b.load("0"), what="text")
    elif short == "_M_create":
        b.add("write", None, "1", size=8)
        b.add("new", RESULT, what="text")
    elif short in ("_M_dispose", "_M_destroy") or re.match(r"D[012]Ev", member):
        b.add("free", None, b.text("0"), what="text")
        b.add("write", None, "0", size=STRING)
    elif re.match(r"C[12]EOS4_", member):
        b.moved("0", "1")
    elif member.startswith("aSEOS4_"):
        old = b.text("0")
        b.add("free", None, old, what="text")
        b.moved("0", "1")
        b.add("store", None, "1", old, size=8)
        b.add("join", RESULT, "0")
    elif short == "swap":
        old = b.text("0")
        b.moved("0", "1")
        b.add("store", None, "1", old, size=8)
    elif re.match(r"C[12][EI]", member) or short.startswith("_M_construct"):
        b.made("0")
        b.add("read", None, "1")
    elif short in (
        "append", "assign", "insert", "erase", "replace", "resize", "reserve", "shrink_to_fit", "push_back", "aS", "pL",
        "_M_append", "_M_assign", "_M_mutate", "_M_replace", "_M_replace_aux", "_M_erase",
    ):  # fmt: skip
        b.add("read", None, "1")
        b.add("read", None, "2")
        b.add("read", None, "3")
        b.changed("0")
        if short in ("insert", "erase") and "normal_iterator" in member:
            b.add("move", RESULT, b.load("0"), shift=ANYWHERE)
        else:
            b.add("join", RESULT, "0")
    else:
        return None
    return b.out


#: The functions of curl that work on a request, or give it up.
CURL_WORKS = frozenset({
    "curl_easy_perform", "curl_multi_perform", "curl_easy_cleanup", "curl_multi_add_handle", "curl_multi_remove_handle",
    "curl_multi_cleanup",
})


def _curl(name: str, option: int | None) -> Effects | None:
    """curl keeps what an option is set to. While it works on a request, it can write there and call it.

    Options from 20000 to 29999 are functions, and no others are (``CURLOPTTYPE_FUNCTIONPOINT`` in ``curl.h``)."""
    b = _Builder()
    if name == "curl_easy_setopt":
        b.add("write", None, "0")
        is_function = option is not None and 20_000 <= option < 30_000
        for what, given in (("curlcall", is_function or option is None), ("curldata", not is_function)):
            if given:
                b.add("keep", None, "2", what=what)
    elif name == "curl_easy_getinfo":
        b.add("write", None, "2", size=8)
        for what in ("curldata", "curl"):  # what the program set as CURLOPT_PRIVATE, or memory of the library
            b.add("store", None, "2", b.add("recall", b.temp(), what=what), size=8)
    elif name in CURL_WORKS:
        b.add("write", None, "0")
        if name != "curl_easy_perform":
            b.add("write", None, "1", size=4 if name == "curl_multi_perform" else None)
        data = b.add("recall", b.temp(), what="curldata")
        b.add("write", None, data)
        # The functions have up to five parameters. Each can be an address that was set, or memory of the library.
        given = b.add("join", b.temp(), data, b.add("recall", b.temp(), what="curl"))
        b.add("call", None, *[given] * 5, callee=b.add("recall", b.temp(), what="curlcall"))
    else:
        return None
    return b.out


def bridged(functions: Iterable[Address]) -> Effects:
    """What code in Rust does that uses the objects it is given only through these functions, or by calling them."""
    b = _Builder()
    for k in b.out.parameters:
        b.add("keep", None, k, what="rust")
    given = b.add("recall", b.temp(), what="rust")
    for callee in (*functions, given):
        b.add("keep", None, b.add("call", b.temp(), *[given] * len(b.out.parameters), callee=callee), what="rust")
    b.add("join", RESULT, given)
    return b.out


def references(parameters: str) -> tuple[str, ...] | None:
    """The classes that a function has references to, if its parameters are only those and numbers, which give "".

    ``parameters`` is the end of its mangled name."""
    out: list[str] = []
    rest = "" if parameters == "v" else parameters
    while rest:
        m = re.match(r"RK?(\d+)(?=[A-Za-z_])", rest)
        if m:
            end = m.end() + int(m[1])
            out.append(rest[m.end():end])
        elif rest[0] in "bcahstijlmxyfd":
            end = 1
            out.append("")
        else:
            return None
        rest = rest[end:]
    return tuple(out)


def _written_out(name: str) -> Effects | None:
    b = _Builder()
    if name == "realloc":
        b.add("new", RESULT, length="1", what="heap")
        b.add("copy", None, RESULT, "0")
        b.add("free", None, "0")
    elif name == "__cxa_throw":
        b.add("keep", None, "0", what="exception")
        b.add("call", None, "0", callee="2")
    elif name == "__cxa_end_catch":
        b.add("recall", " e", what="exception")
        b.add("free", None, " e", what="exception")
    elif name == "_ZNSt15__exception_ptr13exception_ptr10_M_releaseEv":
        b.add("free", None, b.load("0"))
        b.add("write", None, "0", size=8)
    elif name == "getaddrinfo":
        for k in "012":
            b.add("read", None, k)
        b.add("new", " a", what="heap")
        b.add("store", None, b.at(" a", 0), b.anywhere(" a"), size=None)
        b.add("store", None, "3", " a", size=8)
    elif name == "__once_proxy":
        # std::call_once is compiled with the program, and leaves in this variable what is to be run.
        b.add("call", None, callee=b.add("load", b.temp(), Address("_ZSt11__once_call"), size=8))
    elif name in ("recvmsg", "recvmmsg"):
        # The kernel writes the messages to the places that the headers name.
        b.add("write", None, "1")
        header = Shift(0, 64 if name == "recvmmsg" else 0)
        sender, parts, control = (b.load(b.at("1", n, header)) for n in (0, 16, 32))
        for to in (sender, control, b.load(b.at(parts, 0, Shift(0, 16)))):
            b.add("write", None, to)
        if name == "recvmmsg":
            b.add("write", None, "4", size=16)
    elif name == "_ZNSt18condition_variable4waitERSt11unique_lockISt5mutexE":
        b.add("write", None, "0", size=48)
        b.add("write", None, b.load("1"), size=40)
    elif name == "_ZNSt8__detail15_List_node_base7_M_hookEPS0_":
        before = b.load("1", 8)
        b.link("0", "1")
        b.link(before, "0")
    elif name == "_ZNSt8__detail15_List_node_base9_M_unhookEv":
        b.link(b.load("0", 8), b.load("0"))
    elif name == "_ZNSt8__detail15_List_node_base11_M_transferEPS0_S1_":
        here, first, last = (b.load(n, 8) for n in "012")
        b.link(last, "0")
        b.link(first, "2")
        b.link(here, "1")
    elif name == "_ZNSt7__cxx1119basic_istringstreamIcSt11char_traitsIcESaIcEEC1EONS_12basic_stringIcS2_S3_EESt13_Ios_Openmode":
        b.add("write", None, "0")
        b.changed("1")
    elif name == "_ZSt17current_exceptionv":
        b.add("recall", " e", what="exception")
        b.add("store", None, "0", " e", size=8)
    elif name == "_ZSt17rethrow_exceptionNSt15__exception_ptr13exception_ptrE":
        b.add("keep", None, b.load("0"), what="exception")
    elif name == "_ZNSt6thread15_M_start_threadESt10unique_ptrINS_6_StateESt14default_deleteIS1_EEPFvvE":
        # The new thread runs the state through its virtual table and deletes it.
        b.add("write", None, "0", size=8)
        state = b.load("1")
        b.add("store", None, "1", None, size=8)
        table = b.load(state)
        for k, what in (16, "thread"), (8, "threadend"):
            b.add("call", None, state, callee=b.load(table, k), what=what)
    elif name in ("pthread_create", "thrd_create"):
        # Whoever joins the thread gets the address that its function returns.
        run, given = ("2", "3") if name == "pthread_create" else ("1", "2")
        b.add("write", None, "0", size=8)
        b.add("keep", None, b.add("call", b.temp(), given, callee=run, what="thread"), what="library")
    elif name == "pthread_join":
        b.add("store", None, "1", b.add("recall", b.temp(), what="kept"), size=8)
    elif name in ("signal", "bsd_signal"):
        b.add("keep", None, "1", what="handler")
        b.add("call", None, callee="1", what="signal")
        b.add("join", RESULT, *(b.add("recall", b.temp(), what=what) for what in ("handler", "kept")))
    elif name == "sigaction":
        # The handler is the first member of the structure, and gets structures of the system.
        b.add("read", None, "1", size=152)
        b.add("write", None, "2", size=152)
        for what in ("handler", "kept"):
            b.add("store", None, "2", b.add("recall", b.temp(), what=what), size=8)
        handler, system = b.load("1"), b.add("recall", b.temp(), what="library")
        b.add("keep", None, handler, what="handler")
        b.add("call", None, None, system, system, callee=handler, what="signal")
    elif re.match(rf"_ZNK{TYPE_INFO}\w+PPvj?$", name):
        # They move the address of an object to that of its base.
        b.add("write", None, "2", size=8)
        b.add("store", None, "2", b.add("move", b.temp(), b.load("2"), shift=ANYWHERE), size=8)
    elif re.match(rf"_ZNK{TYPE_INFO}\d+__do_(upcast|dyncast)", name):
        # The last argument is the result, which starts with the address of the base or of the whole object.
        given, result = ("2", "3") if "__do_upcast" in name else ("4", "7")
        b.add("write", None, result)
        b.add("store", None, result, b.add("move", b.temp(), given, shift=ANYWHERE), size=8)
    elif re.match(rf"_ZNK?{TYPE_INFO}(D[01]E|\d+__(is_|do_find_))", name):
        pass  # what describes a class is a constant, which nothing changes or releases
    elif re.match(r"_ZSt18_Rb_tree_(in|de)crementPK?St18_Rb_tree_node_base$", name):
        n = b.temp()
        b.add("join", n, "0")
        for k in (8, 16, 24):
            b.add("join", n, b.load(n, k))
        b.add("join", RESULT, n)
    elif name == "_ZSt29_Rb_tree_insert_and_rebalancebPSt18_Rb_tree_node_baseS0_RS_":
        b.linked("1", "2", "3")
    elif name == "_ZSt28_Rb_tree_rebalance_for_erasePSt18_Rb_tree_node_baseRS_":
        b.add("join", RESULT, b.linked("0", "1"))
    elif name in (
        "_ZNKSt7__cxx1119basic_ostringstreamIcSt11char_traitsIcESaIcEE3strEv",
        "_ZNKSt7__cxx1118basic_stringstreamIcSt11char_traitsIcESaIcEE3strEv",
        "_ZNKSt7__cxx117collateIcE9transformEPKcS3_",
    ):
        b.made("0")
        b.add("read", None, "1")
    elif re.match(r"_ZNSt12out_of_rangeC[12]ERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE$", name):
        b.add("write", None, "0", size=16)
        b.add("read", None, "1")
    elif re.match(r"_ZSt7getlineIcSt11char_traitsIcESaIcEE|_ZStrsIcSt11char_traitsIcESaIcEE", name):
        b.add("write", None, "0")
        b.add("write", None, b.add("recall", b.temp(), what="stream"))
        b.changed("1")
        b.add("join", RESULT, "0")
    elif re.match(rf"_ZNSt15{BUFFER}(C[12]Ev|4set[pg]E|9pubsetbufE)|_ZNS[io]C[12]EPSt15{BUFFER}"
                  rf"|_ZNSt9basic_iosIcSt11char_traitsIcEE(4init|5rdbuf)EPSt15{BUFFER}", name):
        # The program gives a stream a buffer of its own. What else the stream does with it is not described.
        for k in "01":
            b.add("keep", None, k, what="stream")
        b.add("lost", RESULT, *"0123", what=f"{name} is not part of the build")
    else:
        return None
    return b.out


@cache
def _lines() -> dict[str, str]:
    out: dict[str, str] = {}
    for names, text in RULES.items():
        for name in names.split():
            if name in out:
                raise ValueError(f"{name} is described twice")
            out[name] = text
    return out


#: Variables of the C++ library that only code in its headers sets, which is compiled with the program.
SET_BY_HEADERS = frozenset({"_ZSt15__once_callable", "_ZSt11__once_call"})
#: Variables of the C library with addresses of its files and of the environment.
OF_LIBC = frozenset({"stdin", "stdout", "stderr", "environ", "__environ"})


def _type_info_tables() -> dict[str, str]:
    """The virtual tables of the objects that describe classes, which start with the address of such a table.

    A program calls none of these functions. But a virtual call whose object is not known exactly can lead there,
    since the table of each class has the address of what describes the class."""
    own, any_type, of_class = "_ZNK10__cxxabiv1", "_ZNKSt9type_info", "_ZNK10__cxxabiv117__class_type_info"
    catch = "10__do_catchEPKSt9type_infoPPvj"
    plain = [f"{any_type}10__do_catchEPKS_PPvj",
             f"{any_type}11__do_upcastEPKN10__cxxabiv117__class_type_infoEPPv"]
    rows = {
        "17__array_type_info": plain, "16__enum_type_info": plain, "20__function_type_info": plain,
        "23__fundamental_type_info": plain,
        "17__class_type_info": [
            of_class + catch, f"{of_class}11__do_upcastEPKS0_PPv",
            f"{of_class}11__do_upcastEPKS0_PKvRNS0_15__upcast_resultE",
            f"{of_class}12__do_dyncastElNS0_10__sub_kindEPKS0_PKvS3_S5_RNS0_16__dyncast_resultE",
            f"{of_class}20__do_find_public_srcElPKvPKS0_S2_"]}
    for name in ("20__si_class_type_info", "21__vmi_class_type_info"):
        rows[name] = [
            of_class + catch, f"{of_class}11__do_upcastEPKS0_PPv",
            f"{own}{name}11__do_upcastEPKNS_17__class_type_infoEPKvRNS1_15__upcast_resultE",
            f"{own}{name}12__do_dyncastElNS_17__class_type_info10__sub_kindEPKS1_PKvS4_S6_RNS1_16__dyncast_resultE",
            f"{own}{name}20__do_find_public_srcElPKvPKNS_17__class_type_infoES2_"]
    for name, base in (("17__pbase_type_info", "S0_"), ("19__pointer_type_info", "NS_17__pbase_type_infoE"),
                       ("29__pointer_to_member_type_info", "NS_17__pbase_type_infoE")):
        rows[name] = [f"{own}17__pbase_type_info{catch}", plain[1], f"{own}{name}15__pointer_catchEPK{base}PPvj"]
    out = {}
    for name, members in rows.items():
        pointer = own + name if name == "19__pointer_type_info" else any_type
        function = own + name if name == "20__function_type_info" else any_type
        first = [f"_ZN10__cxxabiv1{name}D1Ev", f"_ZN10__cxxabiv1{name}D0Ev",
                 f"{pointer}14__is_pointer_pEv", f"{function}15__is_function_pEv"]
        out[f"{TYPE_INFO_TABLES}{name}E"] = " ".join(first + members)
    return out


#: The virtual functions of library classes that a program derives from or makes objects of, in order.
TABLES = {
    "_ZTVNSt6thread6_StateE": "_ZNSt6thread6_StateD1Ev _ZNSt6thread6_StateD0Ev __cxa_pure_virtual",
    "_ZTVSt11regex_error": "_ZNSt11regex_errorD1Ev _ZNSt11regex_errorD0Ev _ZNKSt13runtime_error4whatEv",
    **_type_info_tables(),
}


def by_rule(name: str) -> bool:
    """Whether the rule for a function is used although the build has its code.

    Members of ``std::string`` come from a header, so some of them are compiled with the program. Their
    rule keeps a string's text apart from the object that the string is part of."""
    return re.match(rf"_ZNK?{BASIC_STRING}", name) is not None and _string_member(name) is not None


@cache
def outside(name: str, number: int | None = None) -> Effects | None:
    """What a library function does. Its parameters are called "0", "1" and so on.

    ``number`` is the argument that ``BY_NUMBER`` names, if it is a constant. Variables have the name that they have
    in every file."""
    text = _lines().get(name)
    if text is not None:
        return _rule(text)
    return _string_member(name) or _written_out(name) or _curl(name, number)


def renamed(e: Effect, name: Callable[[Operand], Operand]) -> Effect:
    """The same effect on other registers."""
    return replace(
        e, dst=name(e.dst), src=tuple(name(x) for x in e.src), callee=name(e.callee)
    )  # type: ignore[arg-type]
