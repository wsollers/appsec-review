"""Print translated functions as Lean modules.

``OPS`` and ``PURE`` are the whole correspondence between the model language and the Lean support
library. The comparison tests replace entries to check that a wrong mapping is caught.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from itertools import groupby

from .mir import E, Joint, S, T, Ty, free_variables, map_statements, substitute, walk
from .statics import GlobalData, Storage
from .translate import Translated, ident

PURE: dict[str, str] = {
    "add": "({0} + {1})",
    "sub": "({0} - {1})",
    "mul": "({0} * {1})",
    "udiv": "({0} / {1})",
    "urem": "({0} % {1})",
    "sdiv": "(BitVec.sdiv {0} {1})",
    "srem": "(BitVec.srem {0} {1})",
    "and": "({0} &&& {1})",
    "or": "({0} ||| {1})",
    "xor": "({0} ^^^ {1})",
    "shl": "({0} <<< {1})",
    "lshr": "({0} >>> {1})",
    "ashr": "(BitVec.sshiftRight' {0} {1})",
    "band": "({0} && {1})",
    "bor": "({0} || {1})",
    "bxor": "({0} ^^ {1})",
    "eq": "({0} == {1})",
    "ne": "({0} != {1})",
    "ult": "(BitVec.ult {0} {1})",
    "ule": "(BitVec.ule {0} {1})",
    "slt": "(BitVec.slt {0} {1})",
    "sle": "(BitVec.sle {0} {1})",
    "not": "(!{0})",
    "isnull": "(Ptr.isNull {0})",
    "ite": "(if {0} then {1} else {2})",
    "toInt": "(BitVec.toInt {0})",
    "zmul": "({0} * {1})",
    "zadd": "({0} + {1})",
    "mulOver": "(BitVec.umulOverflow {0} {1})",
    "addOver": "(BitVec.uaddOverflow {0} {1})",
    "subOver": "(BitVec.usubOverflow {0} {1})",
    "smulOver": "(BitVec.smulOverflow {0} {1})",
    "saddOver": "(BitVec.saddOverflow {0} {1})",
    "ssubOver": "(BitVec.ssubOverflow {0} {1})",
    "zext": "(BitVec.setWidth {w} {0})",
    "sext": "(BitVec.signExtend {w} {0})",
    "trunc": "(BitVec.setWidth {w} {0})",
    "truncb": "(BitVec.getLsbD {0} 0)",
    "b2i": "(b2i {w} {0})",
    "fadd": "(Fp.add {0} {1})",
    "fsub": "(Fp.sub {0} {1})",
    "fmul": "(Fp.mul {0} {1})",
    "fdiv": "(Fp.div {0} {1})",
    "fma": "(Fp.fma {0} {1} {2})",
    "fneg": "(Fp.neg {0})",
    "fabs": "(Fp.abs {0})",
    "feq": "(Fp.eq {0} {1})",
    "flt": "(Fp.lt {0} {1})",
    "fle": "(Fp.le {0} {1})",
    "ford": "(Fp.ord {0} {1})",
    "fclass": "(Fp.isClass {0} {1})",
    "fcast": "(Fp.cast {w} {0})",
    "fofS": "(Fp.ofSigned {w} {0})",
    "fofU": "(Fp.ofUnsigned {w} {0})",
    "fbits": "(Fp.bits {0})",
    "address": "(Ptr.loc (.glob {0}) {1})",
    "function": "(Ptr.loc (.code {0}) 0)",
}

OPS: dict[str, str] = {
    "ub": "M.ub",
    "ptrRel": "ptrRel",
    "ext.through": "Ext.through",
}

REL = {"ult": "(fun i j => decide (i < j))", "ule": "(fun i j => decide (i ≤ j))"}
REL |= {"ugt": "(fun i j => decide (j < i))", "uge": "(fun i j => decide (j ≤ i))"}
#: Definitions for the exceptions that can arrive. No C++ name has a prime.
CLASSES, RELEASE = "classes'", "release'"
NO_SITE = {"alloca", "openAnswer"}


@dataclass(frozen=True)
class Printer:
    ops: Mapping[str, str] = field(default_factory=lambda: OPS)
    pure: Mapping[str, str] = field(default_factory=lambda: PURE)


@dataclass
class LeanModule:
    """``sites`` maps each site number to the debug location the statement came from, and ``prints``
    holds the sites of calls of the ``printf`` family. ``limits`` are the pointer parameters for which
    ``runWithin`` takes what is left of the array member that the argument decayed from."""

    name: str
    text: str
    sites: list[int | None]
    needs_fuel: bool
    needs_ext: bool
    prints: frozenset[int] = frozenset()
    limits: tuple[int, ...] = ()


#: Name and Lean type of a parameter.
Binder = tuple[str, str]


@dataclass(frozen=True)
class Definitions:
    """Lean text of one function, and what its last definition takes before the function's own parameters."""

    lines: list[str]
    fuel: bool
    ext: bool
    #: Functions of the same call cycle.
    peers: list[Binder]
    limits: tuple[int, ...] = ()


def lean_type(ty: Ty) -> str:
    if isinstance(ty, tuple):
        return "(" + " × ".join(lean_type(t) for t in ty) + ")" if ty else "Unit"
    if ty in ("b", "p", "u", "Z", "F", "N?"):
        return {"b": "Bool", "p": "Ptr", "u": "Unit", "Z": "Int", "F": "List Libc.Fmt", "N?": "Option Nat"}[ty]
    kind = {"f": "Fp", "h": "Held"}.get(ty[0], "BitVec")
    return f"{kind} {ty[1:]}"


def argument_type(ty: Ty) -> str:
    text = lean_type(ty)
    return f"({text})" if " " in text and not text.startswith("(") else text


def part_of(ty: str) -> str:
    """The reading of one part of a structure that a function outside the model returned."""
    if ty in ("p", "b"):
        return {"p": "Val.ptr?", "b": "Val.bool?"}[ty]
    return f"({'Val.fp?' if ty[0] == 'f' else 'Val.int?'} {ty[1:]})"


def left_of(name: str) -> str:
    """The parameter with what is left of the array member behind the pointer ``name``."""
    return f"{name}'left"


def lean_string(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def block_text(g: GlobalData) -> str:
    """The contents of a constant: a list of byte values, or parts if some of the bytes hold addresses."""
    text = _contents(g)
    return f"{{ {text} with named := true }}" if g.named else text


def _contents(g: GlobalData) -> str:
    if all(isinstance(x, int) for x in g.data):
        return f"Block.ofNats {g.align} [{', '.join(str(x) for x in g.data)}]"
    parts: list[str] = []
    for stored, run in groupby(g.data, key=lambda x: isinstance(x, tuple)):
        if not stored:
            parts.append(f".bytes [{', '.join(str(x) for x in run)}]")
            continue
        for x in run:
            assert isinstance(x, tuple)
            at, byte = x
            if byte == 0:
                parts.append(f".ptr (.loc (.{'code' if at.code else 'glob'} {lean_string(at.name)}) {lean_int(at.offset)})")
    return f"Block.ofParts {g.align} [{', '.join(parts)}]"


def storage_text(s: Storage) -> str:
    const = ", const := true" if s.constant else ""
    return f"{{ name := {lean_string(s.name)}, align := {s.align}, size := {s.size}{const} }}"


def lean_int(n: int) -> str:
    return f"({n})" if n < 0 else str(n)


#: Module names become file names, and template and lambda names can be longer than a file name may be.
NAME_LIMIT = 96
#: How much data one definition may hold: its numbers, and 4 for each constant. With more, Lean can reach its
#: recursion limit. One constant always fits, because ``statics.GLOBAL_LIMIT`` bounds it.
DEFINITION_DATA = 6000


def _bounded(name: str, full: str) -> str:
    return name if len(name) <= NAME_LIMIT else f"{name[:NAME_LIMIT]}_{hashlib.sha256(full.encode()).hexdigest()[:8]}"


def unit_name(path: str) -> str:
    return _bounded(ident(path), path)


def function_name(short: str, symbol: str) -> str:
    """Stable under adding overloads: every mangled symbol gets a hash of its full name."""
    if short == symbol:
        return _bounded(ident(short), symbol)
    return f"{ident(short)[:NAME_LIMIT]}_{hashlib.sha256(symbol.encode()).hexdigest()[:8]}"


class FunctionPrinter:
    def __init__(
        self,
        f: Translated,
        module: str,
        name_of: Callable[[tuple[str, str]], LeanModule],
        printer: Printer,
        tag: str = "",
        peer: Callable[[tuple[str, str]], Binder | None] = lambda key: None,
    ) -> None:
        self.f, self.module, self.name_of, self.pr = f, module, name_of, printer
        self.tag = tag or module.removeprefix("Model.")
        self.peer = peer
        self.sites: list[int | None] = []
        self.site_of: dict[int, int] = {}
        self.prints: set[int] = set()
        self.entry, self.joints = f.program.entry, f.program.joints
        self.names: dict[str, str] = {}
        self.live: dict[str, list[tuple[str, Ty]]] = {}
        self.fuel: dict[str, bool] = {}
        self.ext: dict[str, bool] = {}
        self.peers: dict[str, list[Binder]] = {}
        self.loops: dict[str, list[str]] = {}
        #: Destructors that a handler can run, by address.
        self.releases = {symbol: name_of(key) for symbol, key in sorted(f.releases.items())}

    # -- limits of array members that the caller knows

    def callee(self, s: S) -> LeanModule | None:
        """The model that a call runs, unless it is of the same call cycle."""
        key = s.args[0].data if s.op == "call" else None
        return None if key is None or self.peer(key) else self.name_of(key)

    def bound(self, ask: bool) -> tuple[int, ...]:
        """Give every access and every call the limits it needs. The result is the parameters whose
        limit the caller has to pass; without ``ask``, those limits count as unknown."""
        needed: set[int] = set()

        def known(e: E) -> E | None:
            if e.op != "limit" or not ask:
                return E("onat", "N?", (), None) if e.op == "limit" else None
            needed.add(e.data)
            return E("var", "N?", (), left_of(self.f.program.params[e.data][0]))

        def one(s: S) -> S:
            if s.op != "call":
                return replace(s, args=tuple(substitute(a, known) for a in s.args))
            m = self.callee(s)
            limits = tuple(substitute(s.limits[k], known) for k in m.limits) if m and s.limits else ()
            return replace(s, limits=limits if any(e.data is not None for e in limits) else ())

        self.entry = map_statements(self.entry, one)
        self.joints = {k: replace(j, body=map_statements(j.body, one)) for k, j in self.joints.items()}
        return tuple(sorted(needed))

    # -- dependencies between blocks

    def analyse(self) -> list[str]:
        """Callee-first order of the joints, with their extra parameters."""
        order: list[str] = []
        state: dict[str, int] = {}

        def visit(label: str) -> None:
            if state.get(label):
                return
            state[label] = 1
            j = self.joints[label]
            for t in walk(j.body):
                if t.term[0] == "jump":
                    visit(t.term[1])
            self.facts(label, j)
            order.append(label)

        for t in walk(self.entry):
            if t.term[0] == "jump":
                visit(t.term[1])
        return order

    def tree_facts(self, t: T) -> tuple[bool, bool, list[Binder], list[str]]:
        fuel = ext = False
        peers: set[Binder] = set()
        loops: list[str] = []
        for x in walk(t):
            stmts = list(x.stmts)
            if x.term[0] in ("tail", "invoke"):
                stmts.append(x.term[1])
            for s in stmts:
                if s.op == "call" and (peer := self.peer(s.args[0].data)):
                    peers.add(peer)
                elif s.op == "call":
                    m = self.name_of(s.args[0].data)
                    fuel |= m.needs_fuel
                    ext |= m.needs_ext
                ext |= s.op.startswith("ext.")
                if s.op == "Exn.endCatch":
                    fuel |= any(m.needs_fuel for m in self.releases.values())
                    ext |= any(m.needs_ext for m in self.releases.values())
            if x.term[0] == "back" and x.term[1] not in loops:
                loops.append(x.term[1])
            if x.term[0] == "jump":
                k = x.term[1]
                fuel |= self.fuel[k] or self.joints[k].loop
                ext |= self.ext[k]
                peers.update(self.peers[k])
                loops += [b for b in self.loops[k] if b not in loops]
        return fuel, ext, sorted(peers), loops

    def facts(self, label: str, j: Joint) -> None:
        own = {n for n, _ in j.params}
        live = free_variables(j.body, own)
        for t in walk(j.body):
            if t.term[0] == "jump":
                bound = own | self.bound_in(j.body)
                for n, ty in self.live[t.term[1]]:
                    if n not in bound:
                        live.setdefault(n, ty)
        self.live[label] = list(live.items())
        self.fuel[label], self.ext[label], self.peers[label], loops = self.tree_facts(j.body)
        self.loops[label] = [b for b in loops if b != label]

    def bound_in(self, t: T) -> set[str]:
        out = set()
        for x in walk(t):
            out |= {s.dst for s in x.stmts if s.dst}
            if x.term[0] == "invoke":
                out |= {x.term[3]} | ({x.term[1].dst} if x.term[1].dst else set())
        return out

    # -- expressions

    def expr(self, e: E) -> str:
        op = e.op
        if op == "var":
            return str(e.data)
        if op == "const":
            if e.ty == "b":
                return "true" if e.data else "false"
            if e.ty == "Z":
                return lean_int(e.data)
            if e.ty[0] == "f":
                return f"(.bits {e.data:#0{int(e.ty[1:]) // 4 + 2}x}#{e.ty[1:]} : Fp {e.ty[1:]})"
            return f"{e.data if e.data < 65536 else hex(e.data)}#{e.ty[1:]}"
        if op == "null":
            return "Ptr.null"
        if op == "glob":
            return self.pr.pure["address"].format(lean_string(e.data[0]), lean_int(e.data[1]))
        if op == "code":
            return self.pr.pure["function"].format(lean_string(e.data))
        if op == "nat":
            return str(e.data)
        if op == "onat":
            return "none" if e.data is None else f"(some {e.data})"
        if op == "raw":
            return str(e.data)
        if op == "str":
            return lean_string(e.data)
        if op == "tuple":
            return "(" + ", ".join(self.expr(a) for a in e.args) + ")"
        if op == "proj":
            n = len(e.args[0].ty)
            return self.expr(e.args[0]) + ".2" * e.data + (".1" if e.data < n - 1 else "")
        if op == "fmts":
            return "[" + ", ".join(self.fmt(a) for a in e.args) + "]"
        if op == "passed":
            return "[" + ", ".join(self.format_argument(a) for a in e.args) + "]"
        if op in ("and", "or", "xor") and e.ty == "b":
            op = "b" + op
        if op == "trunc" and e.ty == "b":
            op = "truncb"
        w = e.ty[1:] if isinstance(e.ty, str) and e.ty[:1] in ("i", "f") else ""
        return self.pr.pure[op].format(*(self.expr(a) for a in e.args), w=w)

    def format_argument(self, a: E) -> str:
        """An argument behind a format that is only known when the program runs."""
        if a.op == "pass.ptr":
            return ".ptr " + " ".join(self.expr(x) for x in a.args)
        return f".num {self.expr(a)}" if a.ty[0] == "f" else f".int {a.ty[1:]} {self.expr(a)}"

    def fmt(self, e: E) -> str:
        k = e.op.removeprefix("fmt.")
        if k == "lit":
            return ".lit [" + ", ".join(f"{b}#8" for b in e.data) + "]"
        args = " ".join(self.expr(a) for a in e.args)
        if k in ("str", "strPrec", "chr"):
            return f".{k} {args}"
        if k == "num":
            conv, prec, wide, zero = e.data
            return f".num {args} .{conv} {prec} {wide} {'true' if zero else 'false'}"
        wide, zero = e.data
        z = "true" if zero else "false"
        if k in ("d", "u"):
            conv = f"(BitVec.toInt {args})" if k == "d" else f"(Int.ofNat (BitVec.toNat {args}))"
            return f".dec {conv} {wide} {z}"
        return f".hex (BitVec.toNat {args}) {wide} {z} {'true' if k == 'X' else 'false'}"

    def site(self, s: S) -> str:
        k = self.site_of.get(id(s))
        if k is None:
            k = self.site_of[id(s)] = len(self.sites)
            self.sites.append(s.dbg)
            if s.op in ("Libc.sprintf", "Libc.snprintf", "Libc.formatAt"):
                self.prints.add(k)
        return f"(site {k})"

    def action(self, s: S) -> str:
        """The monadic term of a statement."""
        if s.op == "call":
            rule = "call" if s.ty == "u" else "call.result"
            if self.pr.ops.get(rule, rule) != rule:  # Only in a deliberately wrong model.
                return "pure ()" if s.ty == "u" else "pure default"
            args = [self.expr(a) for a in s.args[1:]]
            if peer := self.peer(s.args[0].data):
                return " ".join([peer[0], *args])
            m = self.name_of(s.args[0].data)
            extra = ["ext"] * m.needs_ext + ["fuel"] * m.needs_fuel
            args += [self.expr(e) for e in s.limits]
            return " ".join([f"{m.name}.{'runWithin' if s.limits else 'run'}", *extra, *args])
        if s.op.startswith("ext."):
            vals = ", ".join(self.passed(a) for a in s.args[1:])
            if s.op == "ext.through":
                call = f"{self.pr.ops[s.op]} ext {argument_type(s.ty)} {self.expr(s.args[0])}"
                return f"{call} [{vals}] {self.site(s)}"
            w = f" {s.ty[1:]}" if s.op in ("ext.int", "ext.fp") else ""
            if s.op == "ext.pair":
                w = "".join(f" {part_of(t)}" for t in s.ty)
            op = self.pr.ops.get("ext", "ext") + s.op.removeprefix("ext")
            return f"{op}{w} {lean_string(s.args[0].data)} [{vals}] {self.site(s)}"
        if s.op == "ptrRel":
            rel, x, y = s.args
            return f"{self.pr.ops['ptrRel']} {REL[rel.data]} {self.expr(x)} {self.expr(y)} {self.site(s)}"
        op = self.pr.ops.get(s.op, s.op)
        if s.op == "Exn.endCatch" and self.releases:
            extra = ["ext"] * any(m.needs_ext for m in self.releases.values())
            extra += ["fuel"] * any(m.needs_fuel for m in self.releases.values())
            return f"{op} {self.site(s)} {'(' + ' '.join([RELEASE, *extra]) + ')' if extra else RELEASE}"
        tail = [] if s.op in NO_SITE else [self.site(s)]
        return " ".join([op, *(self.expr(a) for a in s.args), *tail])

    def passed(self, e: E) -> str:
        """An argument of a function outside the model."""
        if e.ty == "p":
            return f".ptr {self.expr(e)}"
        return f".{'fp' if e.ty[0] == 'f' else 'int'} {1 if e.ty == 'b' else e.ty[1:]} {self.as_bits(e)}"

    def as_bits(self, e: E) -> str:
        return f"(b2i 1 {self.expr(e)})" if e.ty == "b" else self.expr(e)

    # -- blocks

    def goto(self, label: str, args: list[E]) -> str:
        head = self.names[label]
        extra = ["ext"] * self.ext[label] + ["fuel"] * self.fuel[label] + [n for n, _ in self.peers[label]]
        extra += [self.names[b] + "_next" for b in self.loops[label]] + [n for n, _ in self.live[label]]
        if self.joints[label].loop:
            step = " ".join([head, *extra])
            return f"M.loop ({step}) fuel {self.pack(args)}" if extra else f"M.loop {step} fuel {self.pack(args)}"
        return " ".join([head, *extra, *(self.expr(a) for a in args)])

    def pack(self, args: list[E]) -> str:
        if not args:
            return "()"
        return self.expr(args[0]) if len(args) == 1 else "(" + ", ".join(self.expr(a) for a in args) + ")"

    def tree(self, t: T, pad: str, out: list[str]) -> None:
        for s in t.stmts:
            if s.op == "let":
                out.append(f"{pad}let {s.dst} : {lean_type(s.ty)} := {self.expr(s.args[0])}")
            elif s.dst:
                out.append(f"{pad}let {s.dst} : {lean_type(s.ty)} ← {self.action(s)}")
            else:
                out.append(f"{pad}{self.action(s)}")
        k = t.term[0]
        if k == "ret":
            out.append(f"{pad}pure {'()' if t.term[1] is None else self.expr(t.term[1])}")
        elif k == "throw":
            out.append(f"{pad}M.throwPtr {self.expr(t.term[1])}")
        elif k == "tail":
            out.append(f"{pad}{self.action(t.term[1])}")
        elif k == "jump":
            out.append(f"{pad}{self.goto(t.term[1], t.term[2])}")
        elif k == "back":
            out.append(f"{pad}{self.names[t.term[1]]}_next {self.pack(t.term[2])}")
        elif k in ("if", "switch"):
            word = "if"
            while t.term[0] in ("if", "switch") and (word == "if" or not t.stmts):
                arms = [(t.term[1], t.term[2])]
                if t.term[0] == "switch":
                    on = t.term[1]
                    arms = [(E("eq", "b", (on, E("const", on.ty, (), v))), x) for v, x in t.term[2]]
                for c, x in arms:
                    out.append(f"{pad}{word} {self.expr(c)} then do")
                    self.tree(x, pad + "  ", out)
                    word = "else if"
                t = t.term[3]
            out.append(f"{pad}else do")
            self.tree(t, pad + "  ", out)
        elif k == "invoke":
            s = t.term[1]
            out.append(f"{pad}M.invoke ({self.action(s)} : M {argument_type(s.ty)})")
            out.append(f"{pad}  (fun {s.dst or '_'} => do")
            self.tree(t.term[2], pad + "    ", out)
            out[-1] += ")"
            out.append(f"{pad}  (fun {t.term[3]} => do")
            self.tree(t.term[4], pad + "    ", out)
            out[-1] += ")"

    # -- module

    def binders(self, params: list[tuple[str, Ty]]) -> str:
        return "".join(f" ({n} : {lean_type(t)})" for n, t in params)

    def definitions(self, entry: str, within: str | None = None) -> Definitions:
        """The function as the definition ``entry``, after the definitions for its blocks. If an access
        depends on limits that the caller knows, ``within`` takes them and ``entry`` runs it without any."""
        p = self.f.program
        limits = self.bound(within is not None)
        order = self.analyse()
        used: set[str] = set()
        for label in order:
            base = ("loop_" if self.joints[label].loop else "at_") + ident(label)
            name, k = base, 1
            while name in used:
                k += 1
                name = f"{base}_{k}"
            used.add(name)
            self.names[label] = name
        fuel, ext, peers, _ = self.tree_facts(self.entry)
        ret = argument_type(p.ret)
        body: list[str] = []
        for label in order:
            j = self.joints[label]
            head = f"def {self.names[label]}"
            head += " (ext : Ext)" * self.ext[label] + " (fuel : Nat)" * self.fuel[label]
            head += binders(self.peers[label])
            for b in self.loops[label]:
                head += f" ({self.names[b]}_next : {self.packed(self.joints[b])} → M {ret})"
            head += self.binders(self.live[label])
            if j.loop:
                head += f" ({self.names[label]}_next : {self.packed(j)} → M {ret}) : {self.packed(j)} → M {ret} :="
                names = [n for n, _ in j.params]
                arg = "_" if not names else names[0] if len(names) == 1 else "(" + ", ".join(names) + ")"
                body += [head, f"  fun {arg} => do"]
                self.tree(j.body, "    ", body)
            else:
                body.append(f"{head}{self.binders(j.params)} : M {ret} := do")
                self.tree(j.body, "  ", body)
            body.append("")
        takes = " (ext : Ext)" * ext + " (fuel : Nat)" * fuel + binders(peers) + self.binders(p.params)
        head = f"def {within if limits else entry}{takes}"
        head += self.binders([(left_of(p.params[k][0]), "N?") for k in limits])
        if p.frame:
            body += [f"{head} : M {ret} :=", "  withFrame do"]
            self.tree(self.entry, "    ", body)
        else:
            body.append(f"{head} : M {ret} := do")
            self.tree(self.entry, "  ", body)
        body.append("")
        if limits:
            given = ["ext"] * ext + ["fuel"] * fuel + [n for n, _ in (*peers, *p.params)] + ["none"] * len(limits)
            body += [f"def {entry}{takes} : M {ret} :=", f"  {within} {' '.join(given)}", ""]
        lines = [f"namespace {self.module}", "open CxxModel", ""]
        lines += [f"@[reducible] def site (i : Nat) : Site := ⟨{lean_string(self.tag)}, i⟩", ""]
        return Definitions([*lines, *self.exceptions(), *body], fuel, ext, peers, limits)

    def exceptions(self) -> list[str]:
        """What the function's handlers have to know about the program's own classes that can arrive."""
        lines: list[str] = []
        if self.f.handling:
            known = [f"({lean_string(x.name)}, [{', '.join(map(lean_string, x.bases))}])"
                     for _, x in sorted(self.f.thrown.items()) if x.bases is not None]
            lines += [f"def {CLASSES} : Exn.Classes := [{', '.join(known)}]", ""]
        if self.releases:
            ext = any(m.needs_ext for m in self.releases.values())
            fuel = any(m.needs_fuel for m in self.releases.values())
            lines.append(f"def {RELEASE}{' (ext : Ext)' * ext}{' (fuel : Nat)' * fuel} : Exn.Release")
            for symbol, m in self.releases.items():
                call = " ".join([f"{m.name}.run", *["ext"] * m.needs_ext, *["fuel"] * m.needs_fuel])
                lines.append(f"  | {lean_string(symbol)} => some fun p => {call} p")
            lines += ["  | _ => none", ""]
        return lines

    def module_text(self) -> LeanModule:
        own = self.definitions("run", "runWithin")
        lines = [*header([self.f.symbol], {self.name_of(c).name for c in self.f.callees}), *own.lines]
        lines += [*constants(self.f.globals.values()), "", *variables(self.f.state.values()), f"end {self.module}", ""]
        return self.result("\n".join(lines), own.fuel, own.ext, own.limits)

    def result(self, text: str, fuel: bool, ext: bool, limits: tuple[int, ...] = ()) -> LeanModule:
        return LeanModule(self.module, text, self.sites, fuel, ext, frozenset(self.prints), limits)

    def packed(self, j: Joint) -> str:
        tys = [lean_type(t) for _, t in j.params]
        return "Unit" if not tys else tys[0] if len(tys) == 1 else "(" + " × ".join(tys) + ")"


def binders(params: Iterable[Binder]) -> str:
    return "".join(f" ({n} : {t})" for n, t in params)


def header(symbols: Iterable[str], imports: Iterable[str]) -> list[str]:
    lines = [f"import {i}" for i in ("CxxModel", *sorted(imports))]
    lines += [f"/-! Generated from {', '.join(f'`{s}`' for s in symbols)}. Do not edit. -/", ""]
    return [*lines, "set_option linter.unusedVariables false", "set_option maxRecDepth 4096", ""]


def constants(data: Iterable[GlobalData], before: str = "") -> list[str]:
    """The definition of the list ``globals``, with ``before`` in front of it. Data that is too much for
    one definition gets several."""
    parts: list[list[str]] = [[]]
    held = 0
    for g in sorted(data, key=lambda g: g.name):
        row = f"  ({lean_string(g.name)}, {block_text(g)})"
        size = row.count(",") + 4
        if parts[-1] and held + size > DEFINITION_DATA:
            parts.append([])
            held = 0
        parts[-1].append(row)
        held += size
    type_ = "List (String × Block)"
    if len(parts) == 1:
        return [f"def globals : {type_} := {before}[", ",\n".join(parts[0]) + "]"]
    lines = []
    for n, part in enumerate(parts):
        lines += [f"def globals{n} : {type_} := [", ",\n".join(part) + "]", ""]
    return [*lines, f"def globals : {type_} := {before}{' ++ '.join(f'globals{n}' for n in range(len(parts)))}"]


def variables(data: Iterable[Storage]) -> list[str]:
    """The storage that a caller has to supply, or nothing if the code uses none."""
    rows = [f"  {storage_text(s)}" for s in sorted(data, key=lambda s: s.name)]
    return ["def state : List Storage := [", ",\n".join(rows) + "]", ""] if rows else []


def print_function(
    f: Translated,
    module: str,
    name_of: Callable[[tuple[str, str]], LeanModule],
    printer: Printer | None = None,
) -> LeanModule:
    return FunctionPrinter(f, module, name_of, printer or Printer()).module_text()
