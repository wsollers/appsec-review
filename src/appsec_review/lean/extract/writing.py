"""Which variables the compiled code of a function can write, directly or through what it calls.

A contract can describe a function that the build compiles instead of having it modeled. A statement then
has to take it that the call may change every variable that the code behind it can write. This file reads that
from the code. A name in the answer does not say that the function writes the variable, but a missing
name says that it cannot. Where the code does not show that, the answer is a reason instead of names.

A function can write a variable in two ways:

* It names the variable, or passes its address to a library function that writes there.
* It writes through a pointer from somewhere else. That can point into any variable whose address
  gets out of the functions that name it: stored outside their own local variables, returned, or passed to a function
  of the build. Such a variable has *escaped*. This is looked for in the whole program.

An indirect call can run any code, so nothing is known about a function that reaches one. The same goes for a
library function that ``library_writes`` does not list. Threads and signal handlers are left out here because every model
already assumes that none runs meanwhile (``model:one-thread:<function>``). Functions that run when the
program or thread ends are left out because the call does not come back after them. A write past the end of an object
counts as a write to that object, and an address that a program writes to a file or pipe and reads back is not followed.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from functools import cached_property
import re

from .inventory import TOKEN, Key, Program
from .library_writes import REPLACEABLE, TAKES_MORE, Rule, rule
from .llir import PTR, Function, Instr, IRSyntaxError, Module, Value, unquote
from .ssa import callee_name
from .statics import file_local

#: What a pointer can point into, besides ("slot", name) for a local variable and ("var", name) for one of the
#: variables in question. Memory that is certainly none of these is OWN, and FOREIGN is a pointer from somewhere else.
Origin = tuple[str, str]
OWN: Origin = ("own", "")
FOREIGN: Origin = ("foreign", "")
Origins = frozenset[Origin]
NOTHING: Origins = frozenset()

_NAME = re.compile(r'@(?:"(?:[^"\\]|\\.)*"|[-\w$.]+)')
_STORES = re.compile(rb"%[^a-zA-HJ-Z%]*(?:hh?|ll?|[qjztLZ]|wf?\d+)?n")
#: Assembly outside functions that only makes a symbol visible, or not. ``<iostream>`` has one such line.
_VISIBLE = re.compile(r"\s*\.(?:globl|global|hidden)\s+[\w$.]+\s*")
_DROPS = {"br", "switch", "fence", "unreachable", "icmp", "fcmp"}
#: Intrinsics that write nothing although they are given a pointer.
_READS = (
    "llvm.lifetime.", "llvm.dbg.", "llvm.assume", "llvm.prefetch", "llvm.objectsize.", "llvm.stackrestore",
    "llvm.invariant.", "llvm.va_end", "llvm.threadlocal.address", "llvm.launder.invariant.group",
    "llvm.strip.invariant.group", "llvm.is.constant.", "llvm.eh.typeid.for", "llvm.expect.", "llvm.ptrmask.",
)  # fmt: skip


class Unclear(Exception):
    """The code does not show what it writes. The text says why, as the end of a sentence."""


@dataclass(frozen=True)
class Writes:
    """What one function does itself.

    ``direct`` are the variables it writes by name. ``elsewhere`` says that it also writes through a pointer from
    somewhere else, and ``escaped`` are the variables whose address gets out of it. ``unclear`` is set if a
    part could not be read, and then all variables it names have escaped.
    """

    direct: frozenset[str] = frozenset()
    escaped: frozenset[str] = frozenset()
    elsewhere: bool = False
    library: bool = False
    unclear: str | None = None


@dataclass(frozen=True)
class Changed:
    """``names`` are None if the code does not show what can change, and ``reason`` then says why."""

    names: tuple[str, ...] | None
    reason: str | None = None


class Writing:
    """Answers for one build about ``variables``, by the names that the models give them.

    ``shared`` are those that installed libraries can write as well. ``called`` gives a function's name for a reader.
    """

    def __init__(self, program: Program, variables: Iterable[str], shared: Iterable[str],
                 called: Callable[[Key], str]) -> None:
        self.program, self.called = program, called
        self.variables, self.shared = frozenset(variables), frozenset(shared)
        self._read: dict[Key, Writes] = {}
        self._names: dict[str, dict[str, str]] = {}

    def changed(self, bodies: Iterable[Key]) -> Changed:
        """The variables that may be different after one of ``bodies`` ran."""
        if not self.variables:
            return Changed(())
        try:
            reached = self._reached(bodies)
            read = [self.direct(key) for key in reached]
        except Unclear as reason:
            return Changed(None, str(reason))
        names = frozenset().union(*(row.direct for row in read))
        if any(row.elsewhere for row in read):
            names |= self.escaped
        if any(row.elsewhere or row.library for row in read):
            names |= self.shared
        return Changed(tuple(sorted(names)))

    def direct(self, key: Key) -> Writes:
        """What this function does itself. Raises ``Unclear`` if some part of it could not be read."""
        found = self._writes(key)
        if found.unclear:
            raise Unclear(f"{self.called(key)} {found.unclear}")
        return found

    # -- what a function can reach

    def _reached(self, bodies: Iterable[Key]) -> list[Key]:
        """All compiled functions that can run during a call, the nearest first."""
        if self.doubt:
            raise Unclear(self.doubt)
        reached = dict.fromkeys(self.program.canonical(key) for key in bodies)
        pending = list(reached)
        for key in pending:
            body = self.program.bodies[key]
            if body.definition.indirect:
                raise Unclear(f"{self.called(key)} calls through a pointer")
            for name in body.external:
                if not name.startswith("llvm.") and rule(name) is None:
                    raise Unclear(f"{self.called(key)} calls {name}, and nothing here says what that writes")
            for target in self._runs(key):
                if target not in reached:
                    reached[target] = None
                    pending.append(target)
        return pending

    def _runs(self, key: Key) -> Iterator[Key]:
        """The compiled functions that a function calls, and destructors of exceptions it throws."""
        code = self.program.bodies[key].definition
        for name in sorted(code.calls | code.addresses if "__cxa_throw" in code.calls else code.calls):
            for target in self.program.resolve(key[0], name):
                yield self.program.canonical(target)

    @cached_property
    def doubt(self) -> str:
        """Why nothing can be said about any function of this build, or an empty text."""
        program = self.program
        if program.incomplete:
            return f"{next(iter(program.incomplete))} is missing from the compiled code"
        for unit, digests in program.digests.items():
            if digests.m.module_asm and self._assembled(unit):
                return f"{unit} has assembly code outside of any function"
            for name in digests.m.aliases:
                if digests.m.resolve(name) in digests.m.globals_text and name not in digests.m.internal_aliases:
                    return f"{unit} gives a variable the second name {name}"
        if replaced := sorted(REPLACEABLE.intersection(program.project.linking.exported)):
            return f"the program has its own {replaced[0]}, which library functions call too"
        used = {name for body in program.bodies.values() for name in body.definition.calls | body.definition.addresses}
        if taken := sorted(TAKES_MORE.intersection(used)):
            return f"the program calls {taken[0]}, so library functions can use its code or memory later"
        return ""

    def _assembled(self, unit: str) -> bool:
        lines = re.findall(r'^module asm "(.*)"', self.program.capture.units[unit].text(), re.MULTILINE)
        return not lines or any(not _VISIBLE.fullmatch(line) for line in lines)

    # -- what a function writes

    def _writes(self, key: Key) -> Writes:
        key = self.program.canonical(key)
        if key not in self._read:
            unit, name = key
            module, names = self.program.digests[unit].m, self._named(unit)
            try:
                fn = module.function(name)
                if fn is None:
                    raise Unclear("has no compiled code")
                self._read[key] = _Reader(fn, module, names, lambda symbol: bool(self.program.resolve(unit, symbol))).read()
            except (Unclear, IRSyntaxError, IndexError, KeyError) as problem:
                why = str(problem) if isinstance(problem, Unclear) else "has a part that cannot be read here"
                self._read[key] = Writes(escaped=frozenset(self.mentioned(unit, module.defines[name])), unclear=why)
        return self._read[key]

    @cached_property
    def stored(self) -> frozenset[str]:
        """The variables whose address is in another variable or in a constant from the start."""
        out: set[str] = set()
        for unit, digests in self.program.digests.items():
            module = digests.m
            for name, text in module.globals_text.items():
                if not name.startswith("llvm."):
                    out.update(self.mentioned(unit, [text]))
            for name in module.aliases:
                out.update(self._named(unit).get(name, "").split())
        return frozenset(out)

    @cached_property
    def escaped(self) -> frozenset[str]:
        """The variables that a pointer from somewhere else can point into."""
        out = set(self.stored)
        for key in self.program.by_key.values():
            unit, name = key
            # Reading a body can be slow, so ask first whether its unit has one of the variables.
            if self._named(unit) and any(True for _ in self.mentioned(unit, self.program.digests[unit].m.defines[name])):
                out |= self._writes(key).escaped
        return frozenset(out)

    def _named(self, unit: str) -> dict[str, str]:
        """The variables in question by the symbol they have in one unit."""
        if unit not in self._names:
            found = {}
            module = self.program.digests[unit].m
            for symbol, text in module.globals_text.items():
                words = re.split(r"\b(?:global|constant)\b", text, maxsplit=1)[0].split()
                name = file_local(symbol, unit) if {"internal", "private"}.intersection(words) else symbol
                if name in self.variables:
                    found[symbol] = name
            for alias in module.aliases:
                if module.resolve(alias) in found:
                    found[alias] = found[module.resolve(alias)]
            self._names[unit] = found
        return self._names[unit]

    def mentioned(self, unit: str, lines: Iterable[str]) -> Iterator[str]:
        """The variables in question that these lines of a unit name."""
        names = self._named(unit)
        if not names:
            return
        for line in lines:
            if "@" in line:
                for found in _NAME.finditer(line):
                    if (symbol := unquote(found[0])) in names:
                        yield names[symbol]


@dataclass
class _Reader:
    """Follows every pointer through one function, without regard to the order of its instructions."""

    fn: Function
    module: Module
    names: Mapping[str, str]
    compiled: Callable[[str], bool]
    values: dict[str, Origins] = field(default_factory=dict)
    #: The pointers that a local variable can hold, and the local variables that other code can get at.
    holds: dict[str, Origins] = field(default_factory=dict)
    exposed: set[str] = field(default_factory=set)
    direct: set[str] = field(default_factory=set)
    escaped: set[str] = field(default_factory=set)
    elsewhere: bool = False
    library: bool = False

    def read(self) -> Writes:
        for p in self.fn.params:
            own = p.attrs.get("byval") is not None
            self.values[p.name] = frozenset({("slot", f"byval {p.name}") if own else FOREIGN})
            if own:
                self.holds[f"byval {p.name}"] = frozenset({FOREIGN})
        code = [ins for block in self.fn.blocks for ins in block.instrs]
        before = None
        while before != (before := self._size()):
            for ins in code:
                self._step(ins)
        return Writes(frozenset(self.direct), frozenset(self.escaped), self.elsewhere, self.library)

    def _size(self) -> tuple[int, ...]:
        """Everything only grows, so equal sizes mean that nothing changed."""
        return (sum(map(len, self.values.values())), sum(map(len, self.holds.values())), len(self.exposed),
                len(self.direct), len(self.escaped), self.elsewhere)

    # -- values

    def _of(self, v: Value) -> Origins:
        if v.kind == "local":
            return self.values.get(str(v.data), NOTHING)
        if v.kind == "global":
            name = self.names.get(str(v.data))
            return frozenset({("var", name) if name else OWN})
        if v.kind == "gep":
            return self._moved(v.data[2])
        if v.kind == "ptrtoint":
            return self._of(v.data)
        if v.kind == "agg":
            return self._all(v.data)
        if v.kind in ("expr", "metadata"):
            found = (self.names.get(unquote(t[0])) for t in TOKEN.finditer(str(v.data)) if t[0][0] == "@")
            known = frozenset(("var", name) for name in found if name)
            return known | {FOREIGN} if v.kind == "expr" else known
        return NOTHING

    def _all(self, values: Iterable[Value]) -> Origins:
        return NOTHING.union(*map(self._of, values))

    def _moved(self, values: list[Value]) -> Origins:
        """A pointer with offsets stays in its object. Only from null can an offset lead anywhere."""
        return self._of(values[0]) or self._all(values)

    def _held(self, pointers: Origins) -> Origins:
        """What a load from ``pointers`` can give."""
        out: set[Origin] = set()
        for kind, name in pointers:
            if kind == "slot":
                out |= self.holds.get(name, NOTHING)
            if kind != "slot" or name in self.exposed:
                out.add(FOREIGN)
        return frozenset(out)

    def _reach(self, values: Origins) -> Origins:
        """``values`` and everything that the local variables among them lead to."""
        out, pending = set(values), list(values)
        while pending:
            kind, name = pending.pop()
            if kind == "slot":
                new = self._held(frozenset({(kind, name)})) - out
                out |= new
                pending += new
        return frozenset(out)

    # -- effects

    def _escape(self, values: Origins) -> None:
        for kind, name in self._reach(values):
            if kind == "var":
                self.escaped.add(name)
            elif kind == "slot":
                self.exposed.add(name)

    def _store(self, pointers: Origins, values: Origins) -> None:
        for kind, name in pointers:
            if kind == "slot":
                self.holds[name] = self.holds.get(name, NOTHING) | values
                if name in self.exposed:
                    self._escape(values)
                continue
            self._escape(values)
            if kind == "var":
                self.direct.add(name)
            elif kind == "foreign":
                self.elsewhere = True

    def _set(self, ins: Instr, values: Origins) -> None:
        if ins.name is not None:
            self.values[ins.name] = self.values.get(ins.name, NOTHING) | values

    def _step(self, ins: Instr) -> None:
        if ins.args is None:
            if ins.info.get("syntax") == "inline assembly":
                raise Unclear("has inline assembly")
            raise Unclear("has a part that cannot be read here")
        if ins.op == "alloca":
            self._set(ins, frozenset({("slot", str(ins.name))}))
        elif ins.op == "load":
            self._set(ins, self._held(self._of(ins.args[0])))
        elif ins.op == "store":
            self._store(self._of(ins.args[1]), self._of(ins.args[0]))
        elif ins.op in ("atomicrmw", "cmpxchg"):
            pointers = self._of(ins.args[0])
            self._store(pointers, self._all(ins.args[1:]))
            self._set(ins, self._held(pointers))
        elif ins.op in ("call", "invoke"):
            self._call(ins, ins.args)
        elif ins.op in ("ret", "resume"):
            self._escape(self._all(ins.args))
        elif ins.op == "landingpad":
            self._set(ins, frozenset({FOREIGN}))
        elif ins.op == "getelementptr":
            self._set(ins, self._moved(ins.args))
        elif ins.op not in _DROPS:
            self._set(ins, self._all(ins.args) | ({FOREIGN} if ins.op == "inttoptr" else NOTHING))

    # -- calls

    def _call(self, ins: Instr, args: list[Value]) -> None:
        name = callee_name(ins)
        given = [self._of(arg) for arg in args]
        if name.startswith("llvm."):
            self._intrinsic(ins, name, args, given)
            return
        outside = bool(name) and not self.compiled(name)
        self.library |= outside
        known = rule(name) if outside else None
        if known is None:
            for arg, attrs in zip(given, ins.info["attrs"], strict=True):
                self._escape(self._held(arg) if attrs.get("byval") else arg)
            self._set(ins, frozenset({FOREIGN}))
            return
        self._library(ins, known, args)

    def _library(self, ins: Instr, known: Rule, args: list[Value]) -> None:
        given = [self._of(arg) for arg in args]
        reach = self._reach(NOTHING.union(*given))
        values = self._held(reach) | {OWN} | (reach if known.pointers else NOTHING)
        for n in known.writes:
            if n < len(given):
                self._store(given[n], values)
        if known.rest is not None and not (known.format is not None and self._only_prints(args, known.format)):
            rest = NOTHING.union(*given[known.rest :])
            self._store(self._reach(rest) if known.deep else rest, values)
        self._set(ins, {"own": frozenset({OWN}), "given": reach, "foreign": reach | {FOREIGN}}[known.result])

    def _only_prints(self, args: list[Value], n: int) -> bool:
        """Whether this is a fixed format without ``%n``, which would store a number."""
        if n >= len(args) or args[n].kind != "global":
            return False
        text = self.module.global_var(self.module.resolve(str(args[n].data)))
        if text is None or not text.constant or text.init is None or text.init.kind not in ("bytes", "zero"):
            return False
        return text.init.kind == "zero" or _STORES.search(text.init.data.replace(b"%%", b"")) is None

    def _intrinsic(self, ins: Instr, name: str, args: list[Value], given: list[Origins]) -> None:
        if name.startswith(("llvm.memcpy.", "llvm.memmove.")):
            self._store(given[0], self._held(given[1]))
        elif name.startswith("llvm.memset."):
            self._store(given[0], NOTHING)
        elif name.startswith("llvm.va_start"):
            self._store(given[0], frozenset({FOREIGN}))
        elif name.startswith("llvm.va_copy"):
            self._store(given[0], self._held(given[1]))
        elif not name.startswith(_READS) and any(arg.ty == PTR for arg in args):
            raise Unclear(f"uses {name}, and nothing here says what that writes")
        self._set(ins, NOTHING.union(*given))
