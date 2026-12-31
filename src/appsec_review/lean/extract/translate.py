"""Translate one LLVM IR function into the model language, or say exactly why not.

Every instruction either has a defined translation here or is refused with its source location.
Nothing is approximated. A function that calls a refused function is refused too.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from . import atomics, contracts, exceptions, floats, formats
from .held import Held, Registers, registers
from .linking import Linking, Programs
from .llir import BasicBlock, Function, Instr, IRSyntaxError, Layout, Module, Type, Value, type_text, unquote
from .mir import E, Joint, Program, S, T, const, mk, simplify, var, width
from .recursion import Cycles
from .ssa import Graph, Refuse, callee_name, promote
from .statics import GlobalData, Statics, Storage, Unit, is_internal

SEVERAL_DEFINITIONS = "call to a function with several different definitions"
PADDED = "aggregate passed in registers with padding"
MEMBER_POINTER = "pointer to a member function"
#: A pointer to a member function: which function, and what to add to the address of the object.
MEMBER_WORDS: Type = ("struct", False, (("int", 64), ("int", 64)))
IDENT = re.compile(r"[^A-Za-z0-9_]+")
RESERVED = {
    *"abbrev and at attribute axiom by calc case class def deriving do else end example exists extends".split(),
    *"for forall from fun have if import in inductive infix instance let lemma macro match mut mutual".split(),
    *"namespace nomatch notation obtain of open opaque or partial postfix prefix private protected".split(),
    *"return section set_option show sorry structure suffices syntax termination_by then theorem this".split(),
    *"try unless unsafe universe using variable where while with catch finally true false not pure".split(),
    *"run site fuel ext globals M Model CxxModel Ptr Site UB Mem Libc Exn StdString StdTree Zlib BitVec Int Nat".split(),
    *"addS subS mulS addU subU mulU udivC uremC sdivC sremC sdivExact shlC lshrC ashrC b2i Val".split(),
    *"loadInt storeInt loadPtr storePtr ptrAdd ptrIndex ptrField ptrAddRaw checkIndex checkRef".split(),
    *"Type Sort Prop Unit Bool List String Option Except break continue repeat assert matches nofun local".split(),
    *"scoped nonrec noncomputable meta public omit include export prelude initialize elab infixl infixr".split(),
    *"macro_rules elab_rules decreasing_by nat_lit dbg_trace coinductive hiding renaming constant".split(),
    *"ptrDiff ptrRel ptrEq alloca lifetimeStart lifetimeEnd withFrame copyParam some none Ext".split(),
    *"Fp loadFp storeFp fpBits fpToSigned fpToUnsigned fpMulAdd".split(),
    *"checkBool throwPtr openAnswer decide loadHeld storeHeld Held memberBit memberSlot".split(),
}


@dataclass(frozen=True)
class Reason:
    construct: str
    detail: str
    file: str
    line: int
    column: int
    #: The function that could not be modeled, when that is the reason.
    callee: tuple[str, str] | None = None

    @property
    def text(self) -> str:
        return f"{self.construct}{': ' + self.detail if self.detail else ''} at {self.file}:{self.line}"


@dataclass
class Refused:
    unit: str
    symbol: str
    reasons: list[Reason]


@dataclass
class Translated:
    unit: str
    symbol: str
    function: Function
    program: Program
    callees: list[tuple[str, str]] = field(default_factory=list)
    contracts: list[str] = field(default_factory=list)
    #: Functions that only an assumption describes, with every type they are called with.
    externals: dict[str, tuple[str, ...]] = field(default_factory=dict)
    # How many arguments come before the variable ones, by symbol and types of the call.
    variadic: dict[tuple[str, str], int] = field(default_factory=dict)
    #: Functions without a model that end the program, and those of them that receive a pointer
    #: which is not the address of constant data.
    endings: dict[str, tuple[str, ...]] = field(default_factory=dict)
    unread: set[str] = field(default_factory=set)
    #: Constants that the function can reach, also through addresses in other constants.
    globals: dict[str, GlobalData] = field(default_factory=dict)
    #: Classes of the program that it, or anything it calls, throws.
    thrown: dict[str, exceptions.Thrown] = field(default_factory=dict)
    #: The destructors that its handlers can run, by address.
    releases: dict[str, tuple[str, str]] = field(default_factory=dict)
    #: Rules that need the classes of arriving exceptions.
    handling: list[str] = field(default_factory=list)
    #: The types of the functions it calls through pointers, and the functions whose address it takes.
    through: set[str] = field(default_factory=set)
    code: set[str] = field(default_factory=set)
    #: Whether the function itself does floating-point arithmetic that depends on the rounding mode.
    rounds: bool = False
    #: The loads of structures with bytes that need no value: debug location, size, and the parts that do.
    copies: list[tuple[int | None, int, tuple[tuple[int, int], ...]]] = field(default_factory=list)
    #: Variables that the function can reach in the same way. The model does not know what they hold.
    state: dict[str, Storage] = field(default_factory=dict)


class _Tainted(Exception):
    """An operand comes from an instruction that was already refused."""


def exported(module: Module, name: str) -> bool:
    """Whether other units can call ``name``, a function or an alias that ``module`` defines."""
    if name in module.aliases:
        return name not in module.internal_aliases
    return not is_internal(module.defines[name][0])


class Project:
    """Compiled translation units and the functions translated from them so far.

    ``boundary`` names functions that callers must treat as outside the model even though the build
    compiles a body for them. A named assumption then describes each of them. A linker name means the
    function that every unit can call. One that only its own unit can call goes by its key in the
    inventory, ``name@file``, because other units can have functions of the same name.
    """

    def __init__(self, boundary: Iterable[str] = (), units: dict[str, Unit] | None = None) -> None:
        self.boundary = frozenset(boundary)
        self.units: dict[str, Unit] = {} if units is None else units
        self.statics = Statics(self.units)
        self.done: dict[tuple[str, str], Translated | Refused] = {}
        self.cycles = Cycles(self.done)
        self._registers: dict[tuple[str, str], Registers] = {}
        self._linking: Linking | None = None
        self.know(lambda unit, symbol: False, {}, {}, {})

    def know(self, ambiguous: Callable[[str, str], bool], local: Mapping[tuple[str, str], str],
             written_in: Mapping[tuple[str, str], str], programs: Programs) -> None:
        """Add what is only known about the whole build.

        ``ambiguous`` tells whether a call from a unit could reach bodies that differ. ``local`` has the
        inventory key of each body that only its own unit can call. Copies of one function share a key.
        ``written_in`` has the file that a model is named after where that is not the unit. ``programs`` has
        the programs that each unit can be part of.
        """
        self.ambiguous, self.local, self.written_in, self.programs = ambiguous, local, written_in, programs
        self._linking = None
        self.homes = {name: body for body, name in sorted(local.items(), reverse=True)}

    def know_as(self, other: Project) -> None:
        """Take over what another project knows about the same build."""
        self.know(other.ambiguous, other.local, other.written_in, other.programs)

    @property
    def linking(self) -> Linking:
        if self._linking is None:
            self._linking = Linking({name: unit.module for name, unit in self.units.items()}, self.programs)
        return self._linking

    def add_unit(self, name: str, text: str) -> Unit:
        return self.add_module(name, Module(text))

    def add_module(self, name: str, module: Module) -> Unit:
        self.units[name] = Unit(name, module, Layout(module))
        self.statics = Statics(self.units)
        self._linking = None
        return self.units[name]

    def find(self, unit: str, symbol: str) -> tuple[str, str] | None:
        """The body that a call to ``symbol`` in ``unit`` is modeled with, or None if it is outside the model."""
        found = self.body(unit, symbol)
        if found is None or self.local.get(found) in self.boundary:
            return None
        module = self.units[found[0]].module
        return None if any(exported(module, name) for name in self.boundary.intersection((symbol, found[1]))) else found

    def outside_name(self, unit: str, symbol: str) -> str:
        """What the model calls a function outside it that ``unit`` calls ``symbol``."""
        found = self.body(unit, symbol)
        name = self.local.get(found) if found else None
        return name if name in self.boundary else symbol

    def body(self, unit: str, symbol: str) -> tuple[str, str] | None:
        """The definition ``symbol`` refers to inside ``unit``. If there are several, its own if that is one of
        them, and ``ambiguous`` tells whether the others can differ from it."""
        if symbol in self.homes:
            return self.homes[symbol]
        found = self.linking.definitions(unit, symbol)
        return next((body for body in found if body[0] == unit), found[0] if found else None)

    def written(self, unit: str, symbol: str) -> bool:
        """Whether the program defines ``symbol`` itself, not only as a copy from a library header."""
        found = self.body(unit, symbol)
        if found is None:
            return False
        words = self.units[found[0]].module.defines[found[1]][0].split("@", 1)[0].split()
        instance = symbol.startswith("_ZN") or symbol == "__clang_call_terminate"
        return "available_externally" not in words and not (instance and {"linkonce_odr", "weak_odr"} & {*words})

    def rule(self, unit: str, symbol: str) -> contracts.Contract | None:
        """The library rule that stands for ``symbol``, unless the program defines the function itself."""
        own = symbol not in contracts.OWN_COPY and self.written(unit, symbol)
        return None if own else contracts.lookup(symbol)

    def registers(self, unit: str, symbol: str) -> Registers:
        """How the body ``symbol`` of ``unit`` receives its parameters and returns its result."""
        key = unit, self.units[unit].module.resolve(symbol)
        if key not in self._registers:
            fn = self.units[unit].module.function(symbol)
            assert fn is not None
            self._registers[key] = registers(self.units[unit].module, self.units[unit].layout, fn)
        return self._registers[key]

    def reached(self, symbols: Iterable[tuple[str, str]]) -> set[str]:
        """The units needed to run the compiled bodies of ``symbols``, given as (calling unit, name) pairs."""
        return {unit for unit, _ in self._walk(symbols)[0]}

    def outside(self, symbols: Iterable[tuple[str, str]]) -> set[str]:
        """The names without a body in the program that the compiled bodies of ``symbols`` refer to."""
        return self._walk(symbols)[1]

    def _walk(self, symbols: Iterable[tuple[str, str]]) -> tuple[set[tuple[str, str]], set[str]]:
        todo, seen, outside = list(symbols), set(), set()
        while todo:
            unit, name = todo.pop()
            m = self.units[unit].module
            name = m.resolve(name)
            if m.defines_global(name):
                text = m.globals_text[name]
            elif (found := self.body(unit, name)) is not None:
                unit, name = found
                text = "\n".join(self.units[unit].module.defines[name])
            else:
                unit = next((u for u, x in self.units.items() if x.module.defines_global(name)), "")
                text = self.units[unit].module.globals_text[name] if unit else ""
            if not unit:
                outside.add(name)
            if not unit or (unit, name) in seen:
                continue
            seen.add((unit, name))
            todo += [(unit, unquote(x)) for x in set(re.findall(r'@(?:"[^"]+"|[\w.$]+)', text))]
        return seen, outside

    def translate(self, unit: str, symbol: str) -> Translated | Refused:
        out = self.callee(unit, symbol)
        assert out is not None, "only a function that is being translated finds its call cycle open"
        return out

    def callee(self, unit: str, symbol: str, call: Reason | None = None) -> Translated | Refused | None:
        """What a call leads to, or None if caller and callee are in one call cycle.

        ``call`` is the caller's reason if that cycle turns out to have no model.
        """
        u = self.units[unit]

        def run() -> Translated | Refused:
            fn = u.module.function(symbol)
            if fn is None:
                raise KeyError(f"{symbol} has no body in {unit}")
            return _Translator(self, u, fn).run()

        return self.cycles.translate((unit, u.module.resolve(symbol)), run, call)


def ident(text: str) -> str:
    s = IDENT.sub("_", text).strip("_") or "x"
    if s[0].isdigit():
        s = "x" + s
    return s


def scalar(ty: Type) -> str:
    if ty == ("ptr",):
        return "p"
    if ty == ("void",):
        return "u"
    if ty[0] == "int":
        if ty[1] == 1:
            return "b"
        if ty[1] in (8, 16, 32, 64):
            return f"i{ty[1]}"
    if ty in floats.TYPES:
        return floats.TYPES[ty]
    if ty[0] == "float":
        raise Refuse("floating point", detail=type_text(ty))
    raise Refuse(f"value of type {type_text(ty)}")


def call_type(ins: Instr) -> str:
    """The type of the function that an instruction calls, as text."""
    assert ins.args is not None and ins.ty is not None
    shown = (
        type_text(v.ty) + (f" to a copy of {type_text(at['byval'])}" if "byval" in at else "")
        for v, at in zip(ins.args, ins.info["attrs"], strict=True)
    )
    return f"{type_text(ins.ty)} ({', '.join(shown)})"


def nat(n: int) -> E:
    return E("nat", "N", (), n)


def onat(n: int | None) -> E:
    return E("onat", "N?", (), n)


def raw(text: str) -> E:
    return E("raw", "raw", (), text)


CMP = {"eq", "ne", "ult", "ule", "ugt", "uge", "slt", "sle", "sgt", "sge"}
CHECKED = {("add", "nsw"): "addS", ("sub", "nsw"): "subS", ("mul", "nsw"): "mulS"}
CHECKED |= {("add", "nuw"): "addU", ("sub", "nuw"): "subU", ("mul", "nuw"): "mulU"}
#: Functions that never return to their caller although the program goes on: elsewhere in the same
#: thread, or in the other threads.
JUMPS = {
    *"longjmp _longjmp siglongjmp __longjmp_chk ____longjmp_chk pthread_exit thrd_exit thr_exit".split(),
    *"_Unwind_Resume _Unwind_ForcedUnwind _Unwind_RaiseException __pthread_unwind_next".split(),
}
#: Guards that the compiler gives variables with a first use, by linker symbol.
GUARDS = ("_ZGV", "__tls_guard")
#: POSIX and C functions that end the program at once. They cannot throw, but glibc does not say so.
EXITS = {"_exit", "_Exit", "quick_exit"}


def is_reference(attrs: dict[str, Any]) -> bool:
    return "nonnull" in attrs or "dereferenceable" in attrs


def is_held(e: E) -> bool:
    """Whether a value is a structure in a register that may only be passed on."""
    return isinstance(e.ty, str) and e.ty.startswith("h")


def is_member_pointer(e: E, ty: Type) -> bool:
    """Whether a value of the compiled type ``ty`` is a pointer to a member function, or its first word."""
    return ty == ("int", 64) and e.ty == "p" or ty == MEMBER_WORDS and e.ty == ("p", "i64")


def called(table: dict[str, tuple[str, ...]], name: str, ins: Instr) -> str:
    """Record a call of ``name`` with the types of this instruction."""
    text = call_type(ins)
    table[name] = tuple(dict.fromkeys((*table.get(name, ()), text)))
    return text


def check_results(fn: Function) -> Function:
    """Mark where a function that returns a reference picks its result.

    With several ``return`` statements the compiler stores each result in a variable and returns that
    at the closing brace. A null reference is wrong at the statement, so the check belongs there."""
    if not is_reference(fn.ret_attrs):
        return fn
    loads = {i.name: i.args[0].data for b in fn.blocks for i in b.instrs if i.op == "load" and i.args}
    slots = {i.name for b in fn.blocks for i in b.instrs if i.op == "alloca" and i.name == "retval"}
    blocks = []
    for b in fn.blocks:
        out = []
        for i in b.instrs:
            if i.op == "store" and i.args and i.args[1].kind == "local" and i.args[1].data in slots:
                out.append(Instr("checkref", i.text, args=[i.args[0]], dbg=i.dbg))
            elif i.op == "ret" and i.args and i.args[0].kind == "local" and loads.get(i.args[0].data) in slots:
                i = replace(i, info={**i.info, "checked": True})
            out.append(i)
        blocks.append(BasicBlock(b.name, out))
    return replace(fn, blocks=blocks)


class _Translator:
    scalar = staticmethod(scalar)

    def __init__(self, project: Project, unit: Unit, fn: Function) -> None:
        self.p, self.u, self.fn = project, unit, fn
        self.m, self.lay = unit.module, unit.layout
        self.out = Translated(unit.name, fn.name, fn, Program(fn.name, [], "u", T([], ("ret", None))))
        self.reasons: list[Reason] = []
        self.env: dict[str, E] = {}
        self.names: set[str] = set()
        self.nonnull: set[str] = set()
        self.stmts: list[S] = []
        self.defs: dict[str, tuple[str, int, Instr]] = {}
        self.uses: dict[str, list[tuple[str, int, Instr, int]]] = {}
        self.deferred: dict[str, bool] = {}
        #: Copies that an outside function got by value. They end with its call.
        self.ended: list[E] = []
        self.registers = project.registers(unit.name, fn.name)

    # -- bookkeeping

    def reason(self, r: Refuse, dbg: int | None) -> Reason:
        loc = self.m.location(r.dbg if r.dbg is not None else dbg) or self.m.location(self.fn.dbg) or ("", 0, 0)
        return Reason(r.construct, r.detail, *loc, r.callee)

    def record(self, r: Refuse, dbg: int | None) -> None:
        reason = self.reason(r, dbg)
        if reason not in self.reasons:
            self.reasons.append(reason)

    def fresh(self, base: str) -> str:
        base = ident(base)
        if base in RESERVED:
            base += "_"
        name, k = base, 1
        while name in self.names:
            k += 1
            name = f"{base}_{k}"
        self.names.add(name)
        return name

    def emit(self, op: str, ty: Any, *args: E, dst: str | None = None, dbg: int | None = None) -> E:
        self.stmts.append(S(op, dst, ty, args, dbg))
        return var(dst, ty) if dst else E("unit", "u")

    def bind(self, name: str, op: str, ty: Any, *args: E, dbg: int | None) -> E:
        return self.emit(op, ty, *args, dst=self.fresh(name), dbg=dbg)

    # -- whole function

    def run(self) -> Translated | Refused:
        fn = self.fn
        try:
            if fn.vararg:
                raise Refuse("variadic function definition")
            for i, (q, spec) in enumerate(zip(fn.params, self.registers.params, strict=True)):
                ty = spec.ty if spec else "p" if i in self.registers.pointers else scalar(q.ty)
                name = self.fresh((q.name or "arg").removesuffix(".coerce"))
                self.out.program.params.append((name, ty))
                self.env[q.name or ""] = var(name, ty)
                if ty == "p" and ("nonnull" in q.attrs or "sret" in q.attrs or "byval" in q.attrs):
                    self.nonnull.add(name)
            self.out.program.ret = self.registers.result.ty if self.registers.result else self.result_type(fn.ret)
            graph = promote(check_results(fn))
        except Refuse as r:
            self.record(r, fn.dbg)
            return Refused(self.u.name, fn.name, self.reasons)
        self.g = graph
        self.index(graph)
        bodies: dict[str, list[S]] = {}
        terms: dict[str, tuple[Any, ...]] = {}
        exn: dict[str, str] = {}
        phi_params: dict[str, list[tuple[str, Any]]] = {}
        for n in graph.order:
            phi_params[n] = []
            for phi in graph.phis[n]:
                try:
                    ty = scalar(phi.ty)
                except Refuse as r:
                    self.record(r, None)
                    ty = "?"
                base = phi.name.split("#")[0].removesuffix(".addr")
                name = self.fresh(base)
                self.env[phi.name] = E("tainted") if ty == "?" else var(name, ty)
                phi_params[n].append((name, ty))
            if graph.blocks[n].instrs and graph.blocks[n].instrs[0].op == "landingpad":
                exn[n] = self.fresh("exn")
        for n in graph.order:
            self.stmts = bodies[n] = []
            if n == graph.order[0] and (check := contracts.element_check(fn.name)):
                self.emit(check, "u", self.env[fn.params[0].name or ""], dbg=graph.blocks[n].instrs[-1].dbg)
            terms[n] = ("tail", S("ub", None, "never", (raw(".unreachable"),)))
            for ins in graph.blocks[n].instrs:
                try:
                    t = self.instr(ins, exn.get(n))
                except _Tainted:
                    t = None
                    if ins.name:
                        self.env[ins.name] = E("tainted")
                except (Refuse, IRSyntaxError) as r:
                    self.record(r if isinstance(r, Refuse) else Refuse("compiled form that could not be read", detail=str(r)), ins.dbg)
                    t = None
                    if ins.name:
                        self.env[ins.name] = E("tainted")
                if t is not None:
                    terms[n] = t
                    break
        if self.reasons:
            return Refused(self.u.name, fn.name, self.reasons)
        try:
            self.assemble(graph, bodies, terms, exn, phi_params)
        except Refuse as r:
            self.record(r, None)
            return Refused(self.u.name, fn.name, self.reasons)
        simplify(self.out.program)
        return self.out

    def result_type(self, ty: Type) -> Any:
        e = self.m.expand(ty)
        if e[0] == "struct":
            return tuple(scalar(f) for f in e[2])
        if e[0] == "array":
            return tuple(scalar(e[2]) for _ in range(e[1]))
        return scalar(ty)

    def index(self, g: Graph) -> None:
        for n in g.order:
            for i, ins in enumerate(g.blocks[n].instrs):
                if ins.name:
                    self.defs[ins.name] = (n, i, ins)
                for k, v in enumerate(ins.args or []):
                    if v.kind == "local":
                        self.uses.setdefault(v.data, []).append((n, i, ins, k))
                    elif v.kind in ("agg", "gep"):
                        for x in v.data if v.kind == "agg" else v.data[2]:
                            if x.kind == "local":
                                self.uses.setdefault(x.data, []).append((n, i, ins, -1))
            for phi in g.phis[n]:
                for w in phi.incoming.values():
                    if w is not None and w.kind == "local":
                        self.uses.setdefault(w.data, []).append((n, -1, Instr("phi", ""), -1))

    def assemble(
        self,
        g: Graph,
        bodies: dict[str, list[S]],
        terms: dict[str, tuple[Any, ...]],
        exn: dict[str, str],
        phi_params: dict[str, list[tuple[str, Any]]],
    ) -> None:
        rank = {n: i for i, n in enumerate(g.order)}
        back: set[tuple[str, str]] = set()
        for n in g.order:
            for s in g.succ[n]:
                if rank[s] <= rank[n]:
                    if not g.dominates(s, n):
                        raise Refuse("irreducible control flow")
                    back.add((n, s))
        headers = {s for _, s in back}
        joint = {n for n in g.order if n in headers or sum((q, n) not in back for q in g.pred[n]) > 1}
        trees: dict[str, T] = {}

        def edge(a: str, b: str, extra: list[E]) -> T:
            args = []
            for phi in g.phis[b]:
                v = phi.incoming.get(a)
                if v is None:
                    raise Refuse("value that is not assigned on every path")
                args.append(self.val(v))
            if (a, b) in back:
                return T([], ("back", b, args + extra))
            if b in joint:
                return T([], ("jump", b, args + extra))
            return trees[b]

        for n in reversed(g.order):
            t = terms[n]
            if t[0] == "if":
                t = ("if", t[1], edge(n, t[2], []), edge(n, t[3], []))
            elif t[0] == "goto":
                x = edge(n, t[1], [])
                trees[n] = T(bodies[n] + x.stmts, x.term)
                t = ()
            elif t[0] == "switch":
                t = ("switch", t[1], [(v, edge(n, b, [])) for v, b in t[2]], edge(n, t[3], []))
            elif t[0] == "invoke":
                pad = t[3]
                name = self.fresh("e") if pad in joint else exn[pad]
                extra = [var(name, "p")] if pad in joint else []
                t = ("invoke", t[1], edge(n, t[2], []), name, edge(n, pad, extra))
            if t:
                trees[n] = T(bodies[n], t)
            if n in joint:
                params = phi_params[n] + ([(exn[n], "p")] if n in exn else [])
                self.out.program.joints[n] = Joint(n, params, trees[n], n in headers)
        self.out.program.entry = trees[g.order[0]]

    # -- operands

    def val(self, v: Value, allow: str = "") -> E:
        if v.kind == "local":
            e = self.env[v.data]
            if e.op == "tainted":
                raise _Tainted
            if e.op == "unknown":
                raise Refuse("result that the model leaves out", detail=e.data)
            if e.op == "ptrtoint" and allow != "ptrtoint":
                raise Refuse("pointer converted to an integer")
            if e.op == "tuple" and any(a.op == "hole" for a in e.args) and allow != "hole":
                raise Refuse("indeterminate aggregate member")
            if is_held(e) and allow != "held":
                raise Refuse(PADDED, detail=type_text(v.ty))
            if is_member_pointer(e, v.ty) and allow not in ("held", "hole", "member"):
                raise Refuse(MEMBER_POINTER)
            return e
        if v.kind == "int":
            return const(v.data, scalar(v.ty))
        if v.kind == "null":
            return E("null", "p")
        if v.kind == "global":
            return self.global_ref(v.data)
        if v.kind in ("undef", "poison"):
            raise Refuse("undefined operand")
        if v.kind == "float":
            return floats.constant(v)
        if v.kind == "ptrtoint":
            if allow != "ptrtoint" or v.ty != ("int", 64):
                raise Refuse("pointer converted to an integer")
            return E("ptrtoint", "i64", (self.val(v.data),))
        if v.kind == "gep":
            src, _, args = v.data
            base = self.val(args[0])
            off, dyn, bad = self.offsets(src, args[1:], True)
            if base.op != "glob" or dyn or bad:
                raise Refuse("constant address expression")
            size = self.extent(base.data[0])
            if size is not None and not 0 <= base.data[1] + off <= size:
                raise Refuse("constant address outside its object")
            return E("glob", "p", (), (base.data[0], base.data[1] + off))
        if v.kind == "agg" and v.ty == MEMBER_WORDS and allow in ("held", "member"):
            function, adjustment = v.data
            if function.kind == "ptrtoint" and adjustment.kind == "int":
                e = self.val(function.data)
                if e.op == "code":
                    return E("tuple", ("p", "i64"), (e, const(adjustment.data, "i64")))
        raise Refuse(f"{v.kind} operand of type {type_text(v.ty)}")

    def calls_member(self, ins: Instr) -> bool:
        """Whether a load reads a pointer to a member function that the code then calls."""
        if ins.ty != MEMBER_WORDS:
            return False
        parts = [use for _, _, use, _ in self.uses.get(ins.name or "", []) if use.op == "extractvalue"]
        words = [use.name or "" for use in parts if use.info["index"] == [0]]
        return any(use.op == "inttoptr" for word in words for _, _, use, _ in self.uses.get(word, []))

    def global_ref(self, symbol: str) -> E:
        at = self.p.statics.place(self.u.name, symbol)
        for x in self.p.statics.reach(at.name):
            if isinstance(x, GlobalData):
                self.out.globals[x.name] = x
            else:
                self.out.state[x.name] = x
        if at.code:
            self.out.code.add(at.name)
            return E("code", "p", (), at.name)
        return E("glob", "p", (), (at.name, at.offset))

    def extent(self, name: str) -> int | None:
        """The size of whole-run storage, if the model describes it."""
        if name in self.out.state:
            return self.out.state[name].size
        return len(self.out.globals[name].data) if name in self.out.globals else None

    def constant_data(self, e: E) -> tuple[Any, ...]:
        """The bytes from ``e`` to the end of its object if they are known, else none."""
        known = self.out.globals.get(e.data[0]) if e.op == "glob" else None
        return known.data[e.data[1] :] if known else ()

    def moved(self, v: Value, spec: Held | None) -> E:
        """An operand that is only passed on, in the form that ``spec`` asks for."""
        if spec is None:
            return self.val(v)
        e = self.val(v, "held")
        if e.ty != spec.ty:
            raise Refuse(PADDED, detail=type_text(v.ty))
        return e

    def held(self, ins: Instr) -> Held | None:
        """The structure that a load puts into a register, if every use only passes it on."""
        wanted: set[Held | None] = set()
        for _, _, use, k in self.uses.get(ins.name or "", []):
            if use.op == "ret":
                wanted.add(self.registers.result)
            elif use.op in ("call", "invoke") and 0 <= k < len(use.args or []):
                name = callee_name(use)
                target = self.p.find(self.u.name, name) if name and not self.p.rule(self.u.name, name) else None
                params = self.p.registers(*target).params if target else ()
                wanted.add(params[k] if k < len(params) else None)
            elif use.op != "store" or k:
                wanted.add(None)
        return wanted.pop() if len(wanted) == 1 else None

    # -- addresses

    def offsets(
        self, src: Type, idx: list[Value], past: bool
    ) -> tuple[int, list[tuple[E, int]], list[tuple[E, int, bool]]]:
        """Constant offset, scaled dynamic indices, and array indices that need a check."""
        total = 0
        dyn: list[tuple[E, int]] = []
        checks: list[tuple[E, int, bool]] = []
        ty: Type | None = None
        for k, v in enumerate(idx):
            if ty is None:
                scale, bound, nxt = self.lay.size(src), None, src
            else:
                ty = self.m.expand(ty)
                if ty[0] == "struct":
                    if v.kind != "int":
                        raise Refuse("variable structure index")
                    total += self.lay.fields(ty)[v.data]
                    ty = ty[2][v.data]
                    continue
                if ty[0] != "array":
                    raise Refuse(f"index into {type_text(ty)}")
                scale, bound, nxt = self.lay.size(ty[2]), ty[1], ty[2]
            e = mk("toInt", "Z", self.val(v))
            last = k == len(idx) - 1
            if bound is not None and bound > 1:
                ok = e.op == "const" and 0 <= e.data < bound + int(last and past)
                if not ok:
                    checks.append((e, bound, last and past))
            if e.op == "const":
                total += e.data * scale
            elif scale:
                dyn.append((e, scale))
            ty = nxt
        return total, dyn, checks

    @staticmethod
    def is_address_use(ins: Instr, k: int) -> bool:
        return (ins.op == "load" and k == 0) or (ins.op == "store" and k == 1)

    def defer(self, name: str) -> bool:
        """Whether every use of this address is an access that checks its own bounds, right away."""
        if name in self.deferred:
            return self.deferred[name]
        self.deferred[name] = False
        uses = self.uses.get(name, [])
        ok = bool(uses)
        block, start, _ = self.defs[name]
        code = self.g.blocks[block].instrs
        for b, i, ins, k in uses:
            if b != block or any(x.op in ("call", "invoke") for x in code[start:i]):
                ok = False
            elif self.is_address_use(ins, k):
                ty = ins.ty if ins.op == "load" else (ins.args or [])[0].ty
                ok = ok and ty is not None and ty[0] in ("int", "ptr", "float")
            elif ins.op == "getelementptr" and k == 0 and ins.name:
                rest = (ins.args or [])[1:]
                ok = ok and "inbounds" in ins.flags and all(a.kind == "int" and a.data >= 0 for a in rest)
                ok = ok and rest[0].data == 0 and self.defer(ins.name)
            else:
                ok = False
        self.deferred[name] = ok
        return ok

    def accessed(self, name: str) -> bool:
        """Whether an access to an element follows in the same block, so that this address can't be one past the end."""
        home = self.defs[name][0]
        return any(
            b == home
            and (self.is_address_use(u, k) or (u.op == "getelementptr" and k == 0 and len(u.args or []) > 2))
            for b, _, u, k in self.uses.get(name, [])
        )

    def gep(self, ins: Instr) -> E:
        args = ins.args or []
        name = ins.name or ""
        if any(a.ty[0] == "vector" for a in args):
            raise Refuse("vector instruction")
        base = self.val(args[0])
        off, dyn, checks = self.offsets(ins.info["source"], args[1:], not self.accessed(name))
        for e, bound, past in checks:
            self.emit("checkIndex", "u", e, nat(bound), raw("true" if past else "false"), dbg=ins.dbg)
        if not dyn and off == 0:
            member = len(args) > 2 and self.m.expand(ins.info["source"])[0] == "struct"
            known = base.op in ("glob", "null") or (base.op == "var" and base.data in self.nonnull)
            if not member or known or self.defer(name):
                return base
            # Naming a member of a null object is undefined even where the address does not change.
            r = self.bind(name, "ptrField", "p", base, nat(0), dbg=ins.dbg)
            self.nonnull.add(r.data)
            return r
        if base.op == "glob" and not dyn and 0 <= base.data[1] + off <= (self.extent(base.data[0]) or 0):
            return E("glob", "p", (), (base.data[0], base.data[1] + off))
        z = const(off, "Z") if off or not dyn else None
        for e, scale in reversed(dyn):
            t = e if scale == 1 else E("zmul", "Z", (e, const(scale, "Z")))
            z = t if z is None else E("zadd", "Z", (t, z))
        assert z is not None
        op = "ptrAddRaw"
        if "inbounds" in ins.flags:
            op = "ptrAdd"
            if self.defer(name):
                op = "ptrIndex"
                b = args[0]
                if b.kind == "local" and self.deferred.get(b.data) and self.defs[b.data][2].op == "getelementptr":
                    op, z = "ptrField", nat(off)
        r = self.bind(name, op, "p", base, z, dbg=ins.dbg)
        if base.op == "var" and base.data in self.nonnull:
            self.nonnull.add(r.data)
        return r

    def member_limit(self, v: Value) -> int | None:
        """Bytes left in the array member an argument decayed from."""
        d = self.defs.get(v.data) if v.kind == "local" else None
        if d is None or d[2].op != "getelementptr" or not d[2].args:
            return None
        ty: Type | None = None
        left = None
        for k, a in enumerate(d[2].args[1:]):
            left = None
            if k == 0:
                ty = d[2].info["source"]
                continue
            assert ty is not None
            ty = self.m.expand(ty)
            if a.kind != "int":
                return None
            if ty[0] == "array":
                if ty[1] > 1:
                    left = (ty[1] - a.data) * self.lay.size(ty[2])
                ty = ty[2]
            else:
                ty = ty[2][a.data]
        return left

    def own_pointer(self, v: Value) -> int | None:
        """The parameter of this function that ``v`` is, if the caller knows what it points into."""
        for k, q in enumerate(self.fn.params):
            if v.kind == "local" and v.data == q.name:
                given = q.ty == ("ptr",) and k not in self.registers.pointers
                return k if given and not {"byval", "sret"} & q.attrs.keys() else None
        return None

    def limit(self, v: Value) -> E:
        """Bytes left in the array member that ``v`` decayed from, here or in the caller."""
        left = self.member_limit(v)
        k = self.own_pointer(v) if left is None else None
        return onat(left) if k is None else E("limit", "N?", (), k)

    # -- memory

    def check_coerced(self, p: Value, ty: Type) -> None:
        """Clang loads small aggregates as integers. That must not read padding."""
        ins = self.g.slots.get(p.data) if p.kind == "local" else None
        whole = self.m.expand(ty)[0] in ("struct", "array")
        if ins is None:
            if not whole:
                return
            have = self.member_type(p)
            if have is None or self.vectors(ty):
                raise Refuse("aggregate load", detail=type_text(ty))
        else:
            have = ins.info["alloc"]
        if have == ty:
            return
        solid = {off + i for off, t in self.lay.leaves(have) for i in range(self.lay.size(t))}
        need = {off + i for off, t in self.lay.leaves(ty) for i in range(self.lay.size(t))}
        if not need <= solid:
            raise Refuse(PADDED, detail=type_text(have))

    def member_type(self, p: Value) -> Type | None:
        """The type of the structure member that an address was computed for."""
        d = self.defs.get(p.data) if p.kind == "local" else None
        if d is None or d[2].op != "getelementptr" or len(d[2].args or []) < 3:
            return None
        ty: Type = self.m.expand(d[2].info["source"])
        for a in (d[2].args or [])[2:]:
            if ty[0] == "struct" and a.kind == "int":
                ty = self.m.expand(ty[2][a.data])
            elif ty[0] == "array":
                ty = self.m.expand(ty[2])
            else:
                return None
        return ty

    def vectors(self, ty: Type) -> bool:
        ty = self.m.expand(ty)
        inner = ty[2] if ty[0] == "struct" else (ty[2],) if ty[0] == "array" else ()
        return ty[0] == "vector" or any(self.vectors(t) for t in inner)

    def guard(self, ins: Instr) -> E | None:
        """The guard of a static or thread-local variable, if this load looks at its first byte."""
        p = ins.args[0] if ins.args else None
        if ins.ty != ("int", 8) or p is None or p.kind not in ("global", "local"):
            return None
        e = self.env.get(p.data) if p.kind == "local" else self.global_ref(p.data)
        return e if e and e.op == "glob" and e.data[1] == 0 and e.data[0].startswith(GUARDS) else None

    def load(self, ins: Instr) -> E:
        guard = self.guard(ins)
        if guard is not None:
            return self.bind(ins.name or "x", "Libc.guardTest", "i8", guard, dbg=ins.dbg)
        if (ins.name or "").startswith("bf."):
            raise Refuse("bit-field")
        assert ins.args and ins.ty
        p = ins.args[0]
        al = ins.info.get("align", 1)
        if spec := self.held(ins):
            used = raw(f"[{', '.join(f'({off}, {size})' for off, size in spec.ranges)}]")
            self.out.copies.append((ins.dbg, spec.size, ()))
            return self.bind(ins.name or "x", "loadHeld", spec.ty, nat(spec.size), used, self.val(p), nat(al), dbg=ins.dbg)
        member = self.calls_member(ins)
        if not member:
            self.check_coerced(p, ins.ty)
        base = self.val(p)
        ty = self.m.expand(ins.ty)
        if ty[0] not in ("struct", "array"):
            return self.load_scalar(ins.name or "x", base, ty, al, ins.dbg)
        out = []
        parts, size = tuple((off, self.lay.size(t)) for off, t in self.lay.leaves(ty)), self.lay.size(ty)
        if sum(n for _, n in parts) < size:
            self.out.copies.append((ins.dbg, size, parts))
        for off, t in self.lay.leaves(ty):
            q = self.bind("field", "ptrIndex", "p", base, const(off, "Z"), dbg=ins.dbg) if off else base
            a = min(al, off & -off) if off else al
            t = ("ptr",) if member and not off else t
            out.append(self.load_scalar(ins.name or "x", q, t, a, ins.dbg))
        return E("tuple", tuple(e.ty for e in out), tuple(out))

    def load_scalar(self, name: str, p: E, ty: Type, al: int, dbg: int | None) -> E:
        t = scalar(ty)
        if t == "p":
            return self.bind(name, "loadPtr", "p", p, nat(al), dbg=dbg)
        if t == "b":
            byte = self.bind(name, "loadInt", "i8", nat(1), p, nat(al), dbg=dbg)
            self.emit("checkBool", "u", byte, dbg=dbg)
            return mk("trunc", "b", byte)
        if t[0] == "f":
            return self.bind(name, "loadFp", t, nat(width(t) // 8), p, nat(al), dbg=dbg)
        return self.bind(name, "loadInt", t, nat(width(t) // 8), p, nat(al), dbg=dbg)

    def store(self, ins: Instr) -> None:
        assert ins.args
        v, p = ins.args
        e, base = self.val(v, "held"), self.val(p)
        if v.ty == ("int", 64) and is_member_pointer(e, v.ty):
            raise Refuse(MEMBER_POINTER)
        al = ins.info.get("align", 1)
        if is_held(e):
            self.emit("storeHeld", "u", nat(int(e.ty[1:])), base, e, nat(al), dbg=ins.dbg)
            return
        parts: list[tuple[int, E]] = [(0, e)]
        if isinstance(e.ty, tuple):
            offs = [off for off, _ in self.lay.leaves(v.ty)]
            parts = [(off, mk("proj", t, e, data=i)) for i, (off, t) in enumerate(zip(offs, e.ty, strict=True))]
        for off, x in parts:
            q = self.bind("field", "ptrIndex", "p", base, const(off, "Z"), dbg=ins.dbg) if off else base
            self.store_scalar(q, x, min(al, off & -off) if off else al, ins.dbg)

    def store_scalar(self, p: E, x: E, al: int, dbg: int | None) -> None:
        if x.ty == "p":
            self.emit("storePtr", "u", p, x, nat(al), dbg=dbg)
        elif x.ty[0] == "f":
            self.emit("storeFp", "u", nat(width(x.ty) // 8), p, x, nat(al), dbg=dbg)
        else:
            x = mk("b2i", "i8", x) if x.ty == "b" else x
            self.emit("storeInt", "u", nat(width(x.ty) // 8), p, x, nat(al), dbg=dbg)

    # -- instructions

    def define(self, ins: Instr, e: E) -> None:
        """Name a pure result; the simplifier inlines it again when it is used once."""
        assert ins.name
        if e.atom or e.op in ("tuple", "ptrtoint", "glob"):
            self.env[ins.name] = e
            return
        name = self.fresh(ins.name)
        self.stmts.append(S("let", name, e.ty, (e,), ins.dbg))
        self.env[ins.name] = var(name, e.ty)

    def instr(self, ins: Instr, exn: str | None) -> tuple[Any, ...] | None:
        if ins.args is None:
            raise Refuse("unsupported instruction", detail=ins.info.get("syntax", ins.op))
        op = ins.op
        a = ins.args
        if floats.instruction(self, ins) or atomics.instruction(self, ins):
            return None
        if op in ("add", "sub", "mul", "udiv", "sdiv", "urem", "srem", "shl", "lshr", "ashr", "and", "or", "xor"):
            self.arith(ins)
        elif op in ("zext", "sext", "trunc"):
            assert ins.ty
            x, t = self.val(a[0]), scalar(ins.ty)
            if x.ty == "b":
                if op == "zext":
                    self.define(ins, mk("b2i", t, x))
                else:
                    self.define(ins, mk("ite", t, x, const(-1, t), const(0, t)))
            else:
                self.define(ins, mk(op, t, x))
        elif op == "ptrtoint":
            if ins.ty != ("int", 64):
                raise Refuse("pointer converted to an integer")
            self.define(ins, E("ptrtoint", "i64", (self.val(a[0]),)))
        elif op == "inttoptr":
            x = self.env.get(a[0].data) if a[0].kind == "local" else None
            # A parameter that ``Registers.pointers`` lists, or the first word of a pointer to a member function.
            if x is None or x.ty != "p":
                raise Refuse("integer converted to a pointer")
            self.define(ins, x)
        elif op == "bitcast":
            raise Refuse("bitcast")
        elif op == "icmp":
            self.compare(ins)
        elif op == "select":
            assert ins.ty
            member = ins.ty == MEMBER_WORDS
            c, x, y = self.val(a[0]), *(self.val(v, "member" if member else "") for v in a[1:])
            self.define(ins, mk("ite", x.ty if member and x.ty == y.ty else scalar(ins.ty), c, x, y))
        elif op == "alloca":
            if a and not (a[0].kind == "int" and a[0].data == 1):
                raise Refuse("variable-length array")
            size = self.lay.size(ins.info["alloc"])
            if size > 1 << 20:
                raise Refuse("large stack object", detail=f"{size} bytes")
            name = (ins.name or "tmp").removesuffix(".addr")
            e = self.bind(name, "alloca", "p", nat(size), nat(ins.info.get("align", 1)), dbg=ins.dbg)
            self.nonnull.add(e.data)
            self.env[ins.name or ""] = e
            self.out.program.frame = True
        elif op == "load":
            self.env[ins.name or ""] = self.load(ins)
        elif op == "store":
            self.store(ins)
        elif op == "getelementptr":
            self.env[ins.name or ""] = self.gep(ins)
        elif op == "extractvalue":
            if len(ins.info["index"]) != 1:
                raise Refuse("nested aggregate value")
            x = self.val(a[0], "hole")
            i = ins.info["index"][0]
            r = x.args[i] if x.op == "tuple" else mk("proj", x.ty[i], x, data=i)
            if r.op == "hole":
                raise Refuse("indeterminate aggregate member")
            self.define(ins, r)
        elif op == "insertvalue":
            if len(ins.info["index"]) != 1 or not ins.ty:
                raise Refuse("nested aggregate value")
            tys = self.result_type(ins.ty)
            if a[0].kind in ("undef", "poison"):
                parts = [E("hole", t) for t in tys]
            else:
                x = self.val(a[0], "hole")
                if is_member_pointer(x, ins.ty):
                    raise Refuse(MEMBER_POINTER)
                parts = list(x.args) if x.op == "tuple" else [mk("proj", t, x, data=i) for i, t in enumerate(tys)]
            parts[ins.info["index"][0]] = self.val(a[1])
            self.env[ins.name or ""] = E("tuple", tys, tuple(parts))
        elif op == "call":
            return self.do_call(ins)
        elif op == "invoke":
            s = self.call(ins)
            if s is None:
                return ("goto", ins.info["normal"])
            if s.ty == "never":
                s.ty = "u"
            return ("invoke", s, ins.info["normal"], ins.info["unwind"])
        elif op == "landingpad":
            which = exceptions.selector(self, ins, exn or "exn")
            self.env[ins.name or ""] = E("tuple", ("p", "i32"), (var(exn or "exn", "p"), which))
        elif op == "resume":
            return ("throw", mk("proj", "p", self.val(a[0]), data=0))
        elif op == "br":
            targets = ins.info["targets"]
            if len(targets) == 1 or targets[0] == targets[1]:
                return ("goto", targets[0])
            return ("if", self.val(a[0]), targets[0], targets[1])
        elif op == "switch":
            e = self.val(a[0])
            return ("switch", e, [(x % (1 << width(e.ty)), b) for x, b in ins.info["cases"]], ins.info["default"])
        elif op == "ret":
            if "checked" not in ins.info and a and is_reference(self.fn.ret_attrs):
                self.reference(self.val(a[0]), ins.dbg)
            return ("ret", self.moved(a[0], self.registers.result) if a else None)
        elif op == "checkref":
            self.reference(self.val(a[0]), ins.dbg)
        elif op == "unreachable":
            return ("tail", S("ub", None, "never", (raw(".unreachable"),), ins.dbg))
        else:
            raise Refuse(f"instruction {op}")
        return None

    def arith(self, ins: Instr) -> None:
        assert ins.args and ins.ty
        op, t = ins.op, scalar(ins.ty)
        dst = ins.name or "x"
        word = self.env.get(ins.args[0].data) if ins.args[0].kind == "local" else None
        if word is not None and is_member_pointer(word, ins.args[0].ty):
            rule = {"and": "memberBit", "sub": "memberSlot"}.get(op)
            if rule is None or ins.flags or ins.args[1] != Value("int", ("int", 64), 1):
                raise Refuse(MEMBER_POINTER)
            self.env[dst] = self.bind(dst, rule, "i64", word, dbg=ins.dbg)
            return
        x, y = self.val(ins.args[0], "ptrtoint"), self.val(ins.args[1], "ptrtoint")
        if x.op == "ptrtoint" or y.op == "ptrtoint":
            if op != "sub" or x.op != y.op or ins.flags:
                raise Refuse("pointer converted to an integer")
            self.env[dst] = self.bind(dst, "ptrDiff", "i64", x.args[0], y.args[0], dbg=ins.dbg)
            return
        if t == "b" and op not in ("and", "or", "xor"):
            raise Refuse("one-bit arithmetic")
        flags = ins.flags & {"nsw", "nuw", "exact"}
        if op in ("add", "sub", "mul") and flags:
            for flag in sorted(flags):  # each promises something else about the same result
                self.env[dst] = self.bind(dst, CHECKED[op, flag], t, x, y, dbg=ins.dbg)
        elif op in ("udiv", "urem", "sdiv", "srem"):
            if flags and op != "sdiv":
                raise Refuse(f"exact {op}")
            if y.op == "const" and y.data not in (0, (1 << width(t)) - 1) and not flags:
                self.define(ins, mk(op, t, x, y))
            else:
                self.env[dst] = self.bind(dst, "sdivExact" if flags else op + "C", t, x, y, dbg=ins.dbg)
        elif op in ("shl", "lshr", "ashr"):
            if flags:
                raise Refuse(f"flagged {op}")
            if y.op == "const" and y.data < width(t):
                self.define(ins, mk(op, t, x, y))
            else:
                self.env[dst] = self.bind(dst, op + "C", t, x, y, dbg=ins.dbg)
        else:
            self.define(ins, mk(op, t, x, y))

    def compare(self, ins: Instr) -> None:
        assert ins.args
        pred = ins.info["pred"]
        if pred not in CMP:
            raise Refuse(f"comparison {pred}")
        x, y = self.val(ins.args[0]), self.val(ins.args[1])
        if x.ty != "p":
            self.define(ins, mk(pred, "b", x, y))
            return
        if pred in ("eq", "ne"):
            if x.op == "null":
                x, y = y, x
            if y.op == "null":
                r = mk("isnull", "b", x)
            else:
                r = self.bind(ins.name or "c", "ptrEq", "b", x, y, dbg=ins.dbg)
            self.define(ins, r if pred == "eq" else mk("not", "b", r))
        elif pred in ("ult", "ule", "ugt", "uge"):
            self.env[ins.name or ""] = self.bind(ins.name or "c", "ptrRel", "b", raw(pred), x, y, dbg=ins.dbg)
        else:
            raise Refuse("signed pointer comparison")

    # -- calls

    def do_call(self, ins: Instr) -> tuple[Any, ...] | None:
        self.ended = []
        s = self.call(ins)
        if s is None:
            return None
        if s.ty == "never":
            return ("tail", s)
        self.stmts.append(s)
        for copy in self.ended:
            self.emit("lifetimeEnd", "u", copy, dbg=ins.dbg)
        return None

    def call(self, ins: Instr) -> S | None:
        assert ins.args is not None and ins.ty is not None
        name = callee_name(ins)
        if ins.flags:
            raise Refuse("floating point", detail=f"call with {', '.join(sorted(ins.flags))}")
        if not name:
            if ins.info["callee"].kind == "asm":
                raise Refuse("inline assembly")
            return self.through(ins)
        if name.startswith("llvm."):
            return self.intrinsic(name, ins)
        if name == "__cxa_throw":
            ty = raw(f'"{exceptions.thrown_type(str(ins.args[1].data))}"')
            self.uses_contract(name)
            thrown = exceptions.describe(self.p, self.u.name, str(ins.args[1].data), ins.args[2])
            exceptions.merge(self.out.thrown, [thrown] if thrown else [])
            return S("Exn.raise", None, "never", (self.val(ins.args[0]), ty, self.val(ins.args[2])), ins.dbg)
        if name == exceptions.RETHROW:
            exceptions.check_rethrow(self.fn)
        if name in JUMPS:
            raise Refuse("jump out of the function", detail=name)
        if "returns_twice" in self.words(name, ins):
            raise Refuse("call that can return twice", detail=name)
        c = self.p.rule(self.u.name, name)
        if c is not None:
            return self.contract(name, c, ins)
        args: list[E] = []
        limits: list[E] = []
        target = self.p.find(self.u.name, name)
        outside = self.p.outside_name(self.u.name, name)
        if target is None and self.ends_program(name, ins):
            return self.ending(outside, ins)
        ret = self.result_type(ins.ty)
        if target is not None:
            if self.p.ambiguous(self.u.name, name):
                raise Refuse(SEVERAL_DEFINITIONS, detail=name)
            blocked = Refuse("call to a function that is not modeled", callee=target)
            sub = self.p.callee(*target, self.reason(blocked, ins.dbg))
            if isinstance(sub, Refused):
                blocked.detail = f"{target[1]} ({sub.reasons[0].text})"
                raise blocked
            registers = self.p.registers(*target)
            if registers.result:
                ret = registers.result.ty
            for i, (v, at) in enumerate(zip(ins.args, ins.info["attrs"], strict=True)):
                if i in registers.pointers:
                    e = self.val(v, "ptrtoint")
                    if e.op != "ptrtoint":
                        raise Refuse("integer converted to a pointer", detail=f"argument {i + 1} of {target[1]}")
                    args.append(e.args[0])
                    limits.append(onat(None))
                    continue
                e = self.argument(v, at, ins.dbg, registers.params[i] if i < len(registers.params) else None)
                args.append(self.passed(e, at, ins.dbg))
                limits.append(onat(None) if e.ty != "p" or "byval" in at else self.limit(v))
            if target not in self.out.callees:
                self.out.callees.append(target)
            if sub is not None:
                self.out.globals.update(sub.globals)
                exceptions.merge(self.out.thrown, sub.thrown.values())
                self.out.state.update(sub.state)
            return self.result(ins, S("call", None, ret, (E("fn", "", (), target), *args), ins.dbg, tuple(limits)))
        if isinstance(ret, tuple) and len(ret) != 2:
            raise Refuse("external function returning an aggregate", detail=name)
        for v, at in zip(ins.args, ins.info["attrs"], strict=True):
            if "byval" in at and ins.op == "invoke":
                raise Refuse("aggregate passed to an external function", detail=f"{name}, which can throw")
            args.append(self.passed(self.argument(v, at, ins.dbg), at, ins.dbg))
            if "byval" in at:
                self.ended.append(args[-1])
        types = called(self.out.externals, outside, ins)
        if ins.info.get("vararg"):
            fixed = ins.info["fixed"]
            self.out.variadic[outside, types] = min(fixed, self.out.variadic.get((outside, types), fixed))
        one = {"p": "ext.ptr", "u": "ext.unit", "b": "ext.bool", "f32": "ext.fp", "f64": "ext.fp"}
        op = "ext.pair" if isinstance(ret, tuple) else one.get(ret, "ext.int")
        return self.result(ins, S(op, None, ret, (raw(outside), *args), ins.dbg))

    def through(self, ins: Instr) -> S:
        """A call through a pointer. Which function it reaches is decided by the table of the closed model."""
        assert ins.args is not None and ins.ty is not None
        if "returns_twice" in self.m.attribute_words(ins.info["words"]):
            raise Refuse("call that can return twice", detail="a function through a pointer")
        if ins.info.get("vararg"):
            raise Refuse("indirect call", detail="with a variable number of arguments")
        ret = self.result_type(ins.ty)
        if isinstance(ret, tuple):
            raise Refuse("indirect call", detail="that returns a struct in registers")
        args = [self.val(ins.info["callee"])]
        for v, at in zip(ins.args, ins.info["attrs"], strict=True):
            if "byval" in at:
                raise Refuse("indirect call", detail="that passes a struct on the stack")
            args.append(self.argument(v, at, ins.dbg))
            if isinstance(args[-1].ty, tuple):
                raise Refuse("indirect call", detail="that passes a struct in registers")
        self.out.through.add(call_type(ins))
        return self.result(ins, S("ext.through", None, ret, tuple(args), ins.dbg))

    def words(self, name: str, ins: Instr) -> set[str]:
        """The attributes of a called function, from its declaration, this call and its body."""
        words = self.m.function_attributes(name) | self.m.attribute_words(ins.info["words"])
        body = self.p.body(self.u.name, name)
        if body is not None:
            words |= self.p.units[body[0]].module.function_attributes(body[1])
        return words

    def ends_program(self, name: str, ins: Instr) -> bool:
        """Whether the compiler assumes that this call neither returns nor throws."""
        words = self.words(name, ins)
        if "noreturn" not in words:
            return False
        jumps = JUMPS & self.p.outside([(self.u.name, name)])
        if jumps:
            raise Refuse("jump out of the function", detail=f"{name} calls {min(jumps)}")
        # A plain call in a function that cannot unwind is only emitted when exceptions are disabled
        # or the callee cannot throw. Otherwise the compiler ends the program with a handler here.
        if name in EXITS or "nounwind" in words:
            return True
        return ins.op == "call" and "nounwind" in self.m.function_attributes(self.fn.name)

    def ending(self, name: str, ins: Instr) -> S:
        assert ins.args is not None and ins.ty is not None
        for v, at in zip(ins.args, ins.info["attrs"], strict=True):
            e = self.argument(v, at, ins.dbg)
            if e.ty == "p" and 0 not in self.constant_data(e):
                self.out.unread.add(name)
        called(self.out.endings, name, ins)
        return S("Libc.noreturn", None, "never", (E("str", "str", (), name),), ins.dbg)

    def uses_contract(self, name: str) -> None:
        if name not in self.out.contracts:
            self.out.contracts.append(name)

    def result(self, ins: Instr, s: S) -> S:
        if s.ty == "u" and ins.name:
            self.env[ins.name] = E("unknown", "u", (), callee_name(ins))
        if s.ty not in ("u", "never"):
            s.dst = self.fresh(ins.name or "ignored")
            if ins.name:
                self.env[ins.name] = var(s.dst, s.ty)
        return s

    def argument(self, v: Value, attrs: dict[str, Any], dbg: int | None, spec: Held | None = None) -> E:
        e = self.moved(v, spec)
        if is_reference(attrs):
            self.reference(e, dbg)
        return e

    def passed(self, e: E, attrs: dict[str, Any], dbg: int | None) -> E:
        """What the callee receives: its own copy of a structure passed by value, else ``e`` itself."""
        if "byval" not in attrs:
            return e
        self.out.program.frame = True
        return self.bind("copy", "copyParam", "p", e, nat(self.lay.size(attrs["byval"])), nat(attrs.get("align", 1)), dbg=dbg)

    def reference(self, e: E, dbg: int | None) -> None:
        """A reference may not be null."""
        if e.ty == "p" and not (e.op in ("glob", "code") or (e.op == "var" and e.data in self.nonnull)):
            self.emit("checkRef", "u", e, dbg=dbg)

    def contract(self, name: str, c: contracts.Contract, ins: Instr) -> S:
        assert ins.args is not None and ins.ty is not None
        self.uses_contract(name)
        out: list[E] = [raw(x) for x in c.pre]
        limits: list[E] = []
        if c.op == "Libc.throwMsg" and self.is_text(ins.args[0]):
            return S("Libc.throwStd", None, c.ret, tuple(out), ins.dbg)
        if len(ins.args) < len(c.args.replace("f", "-")):
            raise Refuse("declaration that disagrees with its contract", detail=name)
        for i, (code, v) in enumerate(zip(c.args, ins.args, strict=False)):
            if code == "-":
                continue
            if code == "v":
                if self.m.resolve(str(v.data)) != "vsnprintf":
                    raise Refuse("format function other than vsnprintf", detail=name)
                continue
            if code == "f":
                out.append(formats.pieces(self, v, ins.args[i + 1 :], ins.info["attrs"][i + 1 :], ins.dbg))
                break
            out.append(self.argument(v, ins.info["attrs"][i], ins.dbg))
            if code == "d":
                limits.append(self.limit(v))
        if c.ret not in ("u", "never") and self.result_type(ins.ty) != c.ret:
            raise Refuse("declaration that disagrees with its contract", detail=name)
        if c.op in contracts.CHECKS:
            self.emit(contracts.CHECKS[c.op], "u", out[0], dbg=ins.dbg)
        return self.result(ins, S(c.op, None, c.ret, (*out, *limits), ins.dbg))

    def is_text(self, v: Value) -> bool:
        """Whether ``v`` points at a constant that holds terminated text."""
        kept = dict(self.out.globals), dict(self.out.state)
        data = self.constant_data(self.val(v)) if v.kind != "local" else ()
        self.out.globals, self.out.state = kept  # Reading the text here needs no storage in the model.
        return 0 in data and all(isinstance(b, int) and b < 256 for b in data[: data.index(0)])

    def intrinsic(self, name: str, ins: Instr) -> S | None:
        assert ins.args is not None
        a = ins.args
        if name.startswith("llvm.lifetime."):
            p = self.val(a[-1])
            return S("lifetimeStart" if ".start" in name else "lifetimeEnd", None, "u", (p,), ins.dbg)
        copy = re.match(r"llvm\.(memcpy|memmove|memset)\.p0(?:\.p0)?\.i64$", name)
        if copy:
            op = copy.group(1)
            lims = [self.limit(v) for v in (a[:1] if op == "memset" else a[:2])]
            self.uses_contract(op)
            return S(f"Libc.{op}", None, "u", (*(self.val(v) for v in a[:3]), *lims), ins.dbg)
        if name == "llvm.ubsantrap":
            kind = contracts.UBSAN_TRAPS.get(a[0].data, "trap")
            return S("ub", None, "never", (raw(f".{kind}"),), ins.dbg)
        if name == "llvm.trap":
            return S("ub", None, "never", (raw(".trap"),), ins.dbg)
        flow = re.match(r"llvm\.([us])(mul|add|sub)\.with\.overflow\.i(8|16|32|64)$", name)
        if flow:
            x, y = self.val(a[0]), self.val(a[1])
            op, over = flow.group(2), ("s" if flow.group(1) == "s" else "") + flow.group(2) + "Over"
            t = f"i{flow.group(3)}"
            self.env[ins.name or ""] = E("tuple", (t, "b"), (mk(op, t, x, y), E(over, "b", (x, y))))
            return None
        if name.startswith(("llvm.expect.", "llvm.threadlocal.address.")):
            self.define(ins, self.val(a[0]))
            return None
        if name.startswith("llvm.eh.typeid.for"):
            number = exceptions.type_ids(self.fn).get(str(a[0].data))
            if number is None:
                raise Refuse("exception type without a handler", detail=str(a[0].data))
            self.define(ins, const(number, "i32"))
            return None
        if name.startswith("llvm.is.constant."):
            # An optimizer may know a value that this code does not show, so only a literal has a fixed answer.
            if a[0].kind == "int":
                self.define(ins, const(1, "b"))
                return None
            self.define(ins, self.bind(ins.name or "known", "openAnswer", "b", dbg=ins.dbg))
            return None
        bits = re.match(r"llvm\.(ctlz|cttz|abs)\.(i8|i16|i32|i64)$", name)
        if bits and a[1].data == 1:  # The result for zero, or for the smallest number, is undefined.
            r = self.bind(ins.name or "x", bits[1] + "C", bits[2], self.val(a[0]), dbg=ins.dbg)
            self.env[ins.name or ""] = r
            return None
        if floats.intrinsic(self, name, ins):
            return None
        raise Refuse("compiler intrinsic", detail=name)
