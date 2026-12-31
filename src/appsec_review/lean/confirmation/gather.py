"""Finding -> the functions that decide it, by following values backward through the compiled program.

Starts at the risky values in the reported lines (index, size, divisor, ...). Each value is followed to
where it comes from: the arguments of every caller, every store to a member, every result of a call. It
stops at a constant, at a check with a lower and an upper limit, and at the edge of the program.

This only decides what to formalize. A gap here makes a slice incomplete, not a proof wrong: whatever
is missing shows up in Lean as an assumption about a named function or about memory.
"""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field

from appsec_review.lean.extract.llir import Instr, Module, Param, Value
from appsec_review.lean.extract.ssa import Graph, Phi, callee_name, promote

from .index import Fn, Key, Program, field_type

COPIES = {"memcpy": 2, "memmove": 2, "memset": 2, "mem_copy": 2, "mem_move": 2, "mem_zero": 1, "strncpy": 2}
UNBOUNDED = {"strcpy", "stpcpy", "strcat", "__strcpy_chk", "__strcat_chk", "sprintf", "vsprintf", "gets"}
POINTER_WEAKNESS = {415, 416, 476, 690, 824, 825}
ARITHMETIC_WEAKNESS = {128, 190, 191, 192, 194, 195, 197, 680, 681}
CASTS = {"sext", "zext", "trunc", "bitcast", "freeze", "ptrtoint", "inttoptr", "fptosi", "fptoui", "sitofp", "uitofp"}
MATH = {"add", "sub", "mul", "sdiv", "udiv", "srem", "urem", "shl", "lshr", "ashr", "and", "or", "xor"}
HELPER_DEPTH = 3


# --- the finding ------------------------------------------------------------------------------------------


@dataclass
class Finding:
    id: str
    cwe: int
    statement: str
    places: list[tuple[str, int, int]]
    # Optional, as file:line. The operation the claim is about, where the program reads the same element before, and where
    # it does the same calculation before, for example in the constructor of the base class.
    operation: list[str] = field(default_factory=list)
    read_before: list[str] = field(default_factory=list)
    also_before: list[str] = field(default_factory=list)


# --- one function -----------------------------------------------------------------------------------------


@dataclass
class View:
    """A function with its values, and which branches lead to each block."""

    fn: Fn
    module: Module
    params: list[Param]
    graph: Graph
    made: dict[str, tuple[str, Instr | Phi]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.number = {p.name: i for i, p in enumerate(self.params)}
        for b in self.graph.order:
            for p in self.graph.phis.get(b, []):
                self.made[p.name] = (b, p)
            for i in self.graph.blocks[b].instrs:
                if i.name:
                    self.made[i.name] = (b, i)
        self.made |= {n: (self.graph.order[0], i) for n, i in self.graph.slots.items() if n not in self.made}

    def instructions(self):
        for b in self.graph.order:
            for i in self.graph.blocks[b].instrs:
                yield b, i

    def line(self, i: Instr | Phi | None) -> int:
        at = self.module.location(i.dbg) if isinstance(i, Instr) else None
        return at[1] if at else self.fn.line

    def definition(self, v: Value) -> Instr | Phi | None:
        return self.made[v.data][1] if v.kind == "local" and v.data in self.made else None

    def strip(self, v: Value) -> Value:
        """The value before conversions."""
        while isinstance(d := self.definition(v), Instr) and d.op in CASTS and d.args:
            v = d.args[0]
        return v

    def address(self, v: Value) -> tuple:
        """What an address points at: a member, a global, a local, a parameter, or the result of something."""
        while True:
            d = self.definition(v)
            if v.kind == "gep" or (isinstance(d, Instr) and d.op == "getelementptr"):
                source = v.data[0] if v.kind == "gep" else d.info["source"]
                args = v.data[2] if v.kind == "gep" else d.args
                if source[0] == "named" and len(args) > 2 and args[2].kind == "int":
                    return "member", field_type(self.module.types_text, source[1]), args[2].data, args[0]
                v = args[0]
            elif isinstance(d, Instr) and d.op in CASTS and d.args:
                v = d.args[0]
            elif isinstance(d, Instr) and d.op == "alloca":
                return "local", d.name
            elif v.kind == "global":
                return "global", v.data
            elif v.kind == "local" and v.data in self.number:
                return "parameter", self.number[v.data]
            elif v.kind == "null":
                return ("null",)
            else:
                return "value", v

    def same(self, a: Value, b: Value, depth: int = 6) -> bool:
        """Whether two values are computed in the same way. Stores in between are not looked at."""
        a, b = self.strip(a), self.strip(b)
        if (a.kind, a.data) == (b.kind, b.data) if a.kind != "gep" else a == b:
            return True
        x, y = self.definition(a), self.definition(b)
        if depth == 0 or not (isinstance(x, Instr) and isinstance(y, Instr)) or x.op != y.op or x.op not in {
                "load", "getelementptr", "call", *MATH}:
            return False
        if x.op == "call" and (callee_name(x) != callee_name(y) or not callee_name(x)):
            return False
        return x.info.get("source") == y.info.get("source") and len(x.args) == len(y.args) and all(
            self.same(p, q, depth - 1) for p, q in zip(x.args, y.args, strict=True))

    def facts(self, block: str):
        """The comparisons that hold whenever ``block`` runs, as (predicate, left, right, line, block)."""
        g, seen = self.graph, set()
        todo = [(block, None)]
        while todo:
            b, _ = todo.pop()
            while b not in seen:
                seen.add(b)
                up = g.idom[b]
                if up == b:
                    break
                end = g.blocks[up].instrs[-1]
                if end.op == "br" and len(end.info["targets"]) == 2 and end.args:
                    for k, target in enumerate(end.info["targets"]):
                        other = end.info["targets"][1 - k]
                        if target != other and g.dominates(target, b) and g.pred[target] == [up]:
                            yield from self._holds(end.args[0], k == 0, up, todo)
                b = up

    def _holds(self, cond: Value, truth: bool, block: str, todo: list):
        d = self.definition(cond)
        if isinstance(d, Phi):  # && and ||: all but one way in are decided already.
            open_ = [(b, v) for b, v in d.incoming.items() if v is not None and
                     not (v.kind == "int" and bool(v.data) != truth)]
            if len(open_) == 1:
                b, v = open_[0]
                todo.append((b, None))
                yield from self._holds(v, truth, b, todo)
        elif isinstance(d, Instr) and d.op == "icmp":
            yield (d.info["pred"] if truth else NEGATED[d.info["pred"]]), d.args[0], d.args[1], self.line(d), block
        elif isinstance(d, Instr) and d.op == "xor" and d.args[1].kind == "int":
            yield from self._holds(d.args[0], not truth, block, todo)
        elif isinstance(d, Instr) and d.op in CASTS:
            yield from self._holds(d.args[0], truth, block, todo)

    def limits(self, v: Value, block: str) -> tuple[int, int, list[tuple[Value, str]]]:
        """The lines of the checks that limit ``v`` from below and above (0: none), and limits that are values."""
        low = high = 0
        ends: list[tuple[Value, str]] = []
        raw, v = v, self.strip(v)
        d = self.definition(v)
        first = self.definition(raw)
        if isinstance(first, Instr) and first.op == "zext":
            low = self.line(first)
        if isinstance(d, Instr) and d.op in ("and", "urem", "srem") and d.args[1].kind == "int" and d.args[1].data > 0:
            high = self.line(d)
            low = low or (high if d.op != "srem" else self.limits(d.args[0], block)[0])
        if isinstance(d, Phi):  # A counter: starts somewhere and only goes up.
            steps = [x for x in d.incoming.values() if x is not None]
            up = [x for x in steps if isinstance(s := self.definition(self.strip(x)), Instr) and s.op == "add" and
                  s.args[1].kind == "int" and s.args[1].data > 0 and self.same(s.args[0], v)]
            start = [x for x in steps if x not in up]
            if up and start:
                low = self.line(None)
                ends += [(x, block) for x in start if x.kind != "int"]
        for pred, a, b, line, at in self.facts(block):
            if self.same(b, v) and not self.same(a, v):
                pred, a, b = SWAPPED[pred], b, a
            if not self.same(a, v):
                continue
            if pred in ("eq", "ult", "ule"):
                low, high = line, line
            elif pred in ("slt", "sle"):
                high = line
            elif pred in ("sgt", "sge"):
                low = line
            else:
                continue
            if b.kind != "int":
                ends.append((b, at))
        return low, high, ends


NEGATED = {"eq": "ne", "ne": "eq", "slt": "sge", "sge": "slt", "sgt": "sle", "sle": "sgt",
           "ult": "uge", "uge": "ult", "ugt": "ule", "ule": "ugt"}
SWAPPED = {"eq": "eq", "ne": "ne", "slt": "sgt", "sgt": "slt", "sle": "sge", "sge": "sle",
           "ult": "ugt", "ugt": "ult", "ule": "uge", "uge": "ule"}


# --- the walk ---------------------------------------------------------------------------------------------


@dataclass
class Slice:
    risky: list[dict] = field(default_factory=list)
    pieces: dict[Key, list[str]] = field(default_factory=dict)
    ends: list[dict] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    complete: bool = True


class Gatherer:
    def __init__(self, program: Program, budget: int = 60, modules: dict[str, Module] | None = None) -> None:
        self.p, self.budget = program, budget
        self.modules: dict[str, Module] = {} if modules is None else modules
        self.views: dict[Key, View] = {}
        self.out = Slice()
        self.todo: deque = deque()
        self.seen: set = set()
        self.calls: dict[Key, list[tuple[View, str, Instr]]] = {}
        self.objects: dict[tuple[Key, int], list[tuple[View, tuple]]] = {}

    # -- access

    def view(self, f: Fn) -> View:
        if f.key not in self.views:
            if f.unit not in self.modules:
                self.modules[f.unit] = Module(self.p.paths[f.unit].read_text(encoding="utf-8"))
            m = self.modules[f.unit]
            fn = m.function(f.symbol)
            self.views[f.key] = View(f, m, fn.params, promote(fn))
        return self.views[f.key]

    def callees(self, v: View, i: Instr) -> list[Fn]:
        """The bodies a call can reach. Empty if it leaves the program or goes through an unknown pointer."""
        name = callee_name(i)
        if name:
            f = self.p.fn(v.fn.unit, name)
            return [f] if f else []
        slot = self.slot(v, i)
        if slot is None:
            return []
        text = self.p.source_line(v.fn.file, v.line(i))
        return [f for s, at in self.p.index.slots.items() if slot in at for f in self.p.index.bodies.get(s, [])
                if f.name in text and f.instructions and len(self.view(f).params) == len(i.args)]

    def slot(self, v: View, i: Instr) -> int | None:
        """The number of the virtual function that a call uses."""
        c = i.info.get("callee")
        d = v.definition(c) if c is not None else None
        if not (isinstance(d, Instr) and d.op == "load"):
            return None
        at = v.definition(d.args[0])
        if isinstance(at, Instr) and at.op == "getelementptr" and at.info["source"] == ("ptr",) and \
                at.args[1].kind == "int":
            return at.args[1].data
        return None

    def calls_of(self, f: Fn) -> list[tuple[View, str, Instr]]:
        """Every call that can reach ``f``: view, block, call."""
        if f.key not in self.calls:
            self.calls[f.key] = list(self._calls_of(f))
        return self.calls[f.key]

    def _calls_of(self, f: Fn):
        direct = self.p.index.callers.get(f.symbol, set())
        slots = self.p.index.slots.get(f.symbol, set())
        by_slot = {k for s in slots for k in self.p.index.slot_calls.get(s, ())}
        for key in sorted(direct | by_slot):
            g = self.p.fn(*key)
            if g is None or (f.internal and g.unit != f.unit):
                continue
            if key not in direct and f.name not in "\n".join(
                    self.p.source_line(g.file, n) for n in range(g.line, g.end + 1)):
                continue
            v = self.view(g)
            for b, i in v.instructions():
                if i.op in ("call", "invoke") and any(x.key == f.key for x in self.callees(v, i)):
                    yield v, b, i

    # -- bookkeeping

    def piece(self, f: Fn, why: str) -> bool:
        have = self.out.pieces.get(f.key)
        if have is None:
            if len(self.out.pieces) >= self.budget:
                self.out.complete = False
                return False
            have = self.out.pieces.setdefault(f.key, [])
        if why not in have:
            have.append(why)
        return True

    def end(self, v: View, line: int, what: str, why: str) -> None:
        row = {"at": f"{v.fn.file}:{line}", "function": v.fn.name, "value": what, "end": why}
        if row not in self.out.ends:
            self.out.ends.append(row)

    def push(self, kind: str, v: View, x: object, block: str, what: str) -> None:
        mark = (kind, v.fn.key, str(x), block)
        if mark not in self.seen:
            self.seen.add(mark)
            self.todo.append((kind, v, x, block, what))

    # -- where to start

    def risky(self, v: View, cwe: int, lines: range | None, depth: int = 0) -> list[tuple[Value, str, int, str]]:
        """The values that decide whether the operations in a function are safe: value, block, line, what."""
        out = []
        for b, i in v.instructions():
            line = v.line(i)
            if lines is not None and line not in lines:
                continue
            args = [a for a in i.args or [] if isinstance(a, Value)]
            if i.op == "getelementptr":
                k = 1 if i.info["source"][0] not in ("array", "named", "struct") else 2
                out += [(a, b, line, "index") for a in args[1:] if a.kind == "local"][: k + 1]
            elif i.op in ("sdiv", "udiv", "srem", "urem") and args[1].kind != "int":
                out.append((args[1], b, line, "divisor"))
            elif i.op in ("shl", "lshr", "ashr") and args[1].kind != "int":
                out.append((args[1], b, line, "shift amount"))
            elif i.op in ("add", "sub", "mul", "trunc") and cwe in ARITHMETIC_WEAKNESS:
                out += [(a, b, line, "operand") for a in args if a.kind == "local"]
            elif i.op in ("load", "store") and cwe in POINTER_WEAKNESS:
                p = args[-1]
                kind, *_ = at = v.address(p)
                if kind == "member":
                    at = v.address(at[3])
                if at[0] in ("parameter", "value"):
                    out.append((p if kind != "member" else self.base(v, p), b, line, "pointer"))
            elif i.op in ("call", "invoke"):
                name = callee_name(i)
                plain = name.removeprefix("llvm.").split(".")[0]
                size = next((n for s, n in COPIES.items() if plain == s or name.startswith(f"_Z{len(s)}{s}")), None)
                if size is not None and size < len(args) and args[size].kind == "local":
                    out.append((args[size], b, line, "size"))
                elif name in UNBOUNDED:
                    out += [(a, b, line, "text of any length") for a in args[1:] if a.kind == "local"]
                elif depth < HELPER_DEPTH and name and not name.startswith("llvm."):
                    for f in self.callees(v, i):
                        for n, what in self.risky_parameters(f, cwe, depth + 1).items():
                            if n < len(args) and args[n].kind == "local":
                                if self.piece(f, f"uses its argument as {what}"):
                                    out.append((args[n], b, line, f"{what} in {f.name}"))
        return out

    def base(self, v: View, p: Value) -> Value:
        """The object pointer below a chain of member and element addresses."""
        while isinstance(d := v.definition(p), Instr) and d.op == "getelementptr":
            p = d.args[0]
        return p

    def risky_parameters(self, f: Fn, cwe: int, depth: int) -> dict[int, str]:
        """The parameters that ``f`` uses in a risky way without checking both limits first."""
        mark = ("parameters", f.key, cwe)
        if mark not in self.__dict__.setdefault("_known", {}):
            self._known[mark] = {}  # Also ends recursion.
            if f.instructions < 2000:
                v, out = self.view(f), {}
                for x, b, _, what in self.risky(v, cwe, None, depth):
                    low, high, _ = v.limits(x, b)
                    x = v.strip(x)
                    if x.kind == "local" and x.data in v.number and not (low and high):
                        out.setdefault(v.number[x.data], what.split(" in ")[0])
                self._known[mark] = out
        return self._known[mark]

    def strip_parameter(self, v: View, x: Value) -> bool:
        x = v.strip(x)
        return x.kind == "local" and x.data in v.number

    # -- following a value

    def named(self, finding: Finding) -> list[Fn]:
        """The functions that the claim calls by name, in the files it reports. Its places can miss them."""
        words = {w for w in re.findall(r"\w+", finding.statement) if "_" in w or re.search(r"[a-z][A-Z]", w)}
        files = {path for path, *_ in finding.places}
        return [f for fs in self.p.index.bodies.values() for f in fs if f.name in words and f.file in files and f.line]

    def run(self, finding: Finding) -> Slice:
        roots: list[tuple[Fn, range]] = []
        for path, first, last in finding.places:
            near = [f for fs in self.p.index.bodies.values() for f in fs if f.file == path and f.line]
            hit = [f for f in near if first <= f.line <= last] or [f for f in near if f.line <= last and f.end >= first]
            if not hit:
                self.out.gaps.append(f"{path}:{first}-{last} is in no function of this program")
            for f in hit:
                # A place that names a declaration means the whole function; otherwise only those lines count.
                lines = range(f.line, f.end + 1) if first <= f.line <= last else range(first, last + 1)
                if all(f.key != g.key for g, _ in roots):
                    roots.append((f, lines))
        roots += [(f, range(f.line, f.end + 1)) for f in self.named(finding) if all(f.key != g.key for g, _ in roots)]
        found = 0
        for f, lines in roots:
            self.piece(f, "named by the finding")
        starts = [(f, self.risky(self.view(f), finding.cwe, lines)) for f, lines in roots]
        helpers = {n for _, risks in starts for *_, what in risks for n in what.split(" in ")[1:]}
        for f, risks in starts:
            v = self.view(f)
            for x, b, line, what in risks:
                found += 1
                # A place that another one calls is judged with what that one passes, not with every caller.
                self.out.risky.append({"at": f"{f.file}:{line}", "function": f.name, "what": what})
                if f.name in helpers and len(roots) > 1 and self.strip_parameter(v, x):
                    continue
                self.push("value", v, x, b, what)
        if roots and not found:
            self.out.complete = False
            self.out.gaps.append(
                "no index, size, divisor or similar value in the reported lines, so nothing could be followed; "
                "the slice has the reported functions and their direct callers")
            for f, _ in roots:
                for v, _, i in self.calls_of(f):
                    self.piece(v.fn, f"calls {f.name}")
        while self.todo:
            kind, v, x, block, what = self.todo.popleft()
            getattr(self, f"_{kind}")(v, x, block, what)
        self.out.risky = [dict(t) for t in dict.fromkeys(tuple(r.items()) for r in self.out.risky)]
        return self.out

    def _value(self, v: View, x: Value, block: str, what: str) -> None:
        """Follow a value to where it is made."""
        if x.kind in ("int", "null", "float", "undef", "poison", "agg", "zero"):
            if x.kind in ("int", "null"):
                self.end(v, v.line(None), what, f"constant {x.data if x.kind == 'int' else 'null'}")
            return
        low, high, ends = v.limits(x, block)
        for e, at in ends:
            self.push("value", v, e, at, f"limit of {what}")
        if low and high:
            self.end(v, high, what, "checked: lower and upper limit")
            return
        d = v.definition(x)
        if x.kind == "local" and x.data in v.number:
            self._argument("value", v, v.number[x.data], what)
        elif isinstance(d, Phi):
            for b, y in d.incoming.items():
                if y is not None and not v.same(y, x):
                    self.push("value", v, y, b, what)
        elif not isinstance(d, Instr):
            self.end(v, v.line(None), what, f"address of {x.data}" if x.kind == "global" else "constant expression")
        elif d.op in CASTS:
            self.push("value", v, d.args[0], block, what)
        elif d.op in MATH:
            for y in d.args:
                if y.kind == "local":
                    self.push("value", v, y, block, what)
        elif d.op == "select":
            for y in d.args[1:]:
                self.push("value", v, y, block, what)
        elif d.op == "load":
            self.push("pointee", v, d.args[0], block, what)
        elif d.op in ("call", "invoke"):
            self._result("value", v, d, block, what)
        elif d.op == "getelementptr":
            self.push("value", v, d.args[0], block, what)
        elif d.op == "extractvalue":
            self.push("value", v, d.args[0], block, what)
        elif d.op == "alloca":
            self.end(v, v.line(d), what, "address of a local variable")
        else:
            self.end(v, v.line(d), what, f"not followed: {d.op}")

    def _pointee(self, v: View, p: Value, block: str, what: str) -> None:
        """Follow what is stored at an address."""
        kind, *at = v.address(p)
        if kind == "member":
            self.push("member", v, tuple(at), block, what)
        elif kind == "local":
            self._local(v, at[0], what)
        elif kind == "global":
            name = self.p.resolve(at[0])
            var = v.module.global_var(name)
            if var is not None and var.constant:
                self.end(v, v.line(None), what, f"constant data {name}")
            writers = sorted(self.p.index.global_stores.get(name, ()))
            for key in writers:
                if (g := self.p.fn(*key)) and self.piece(g, f"writes {name}"):
                    self._stores(self.view(g), ("global", name), what)
            if not writers and not (var is not None and var.constant):
                self.end(v, v.line(None), what, f"global {name}, never written by name")
        elif kind == "parameter":
            self._argument("pointee", v, at[0], what)
        elif kind == "null":
            self.end(v, v.line(None), what, "null")
        else:
            d = v.definition(at[0])
            if isinstance(d, Phi):
                for b, y in d.incoming.items():
                    if y is not None:
                        self.push("pointee", v, y, b, what)
            elif isinstance(d, Instr) and d.op == "select":
                for y in d.args[1:]:
                    self.push("pointee", v, y, block, what)
            elif isinstance(d, Instr) and d.op in ("call", "invoke"):
                self._result("pointee", v, d, block, what)
            elif isinstance(d, Instr) and d.op == "load":
                self.end(v, v.line(d), what, "memory reached through a pointer that was itself loaded")
            else:
                self.end(v, v.line(None), what, "memory at an address that was not followed")

    def _member(self, v: View, x: tuple[str, int, Value], block: str, what: str) -> None:
        """Every store to a member: of this object if it is a local variable somewhere, else of its class."""
        x, base = x[:2], x[2]
        name = x[0].split("#")[0]
        if name.split(".", 1)[-1].startswith(("std::", "__gnu_cxx::")):
            self.end(v, v.line(None), what, f"held in a standard library object, {name}")
            return
        objects = self._objects(v, base)
        if objects:
            for w, target in objects:
                if not self._object_stores(w, target, x, what):
                    self.end(w, w.line(None), what, f"member {x[1]} of a local {name}, never written by name")
            return
        if ("member", x) in self.seen:
            return
        self.seen.add(("member", x))
        written = False
        for key in sorted(self.p.index.fields.get(x, ())):
            g = self.p.fn(*key)
            if g is None:
                continue
            w = self.view(g)
            if self._writes(w, ("member", *x)):
                written = True
                if self.piece(g, f"writes member {x[1]} of {name}"):
                    self._stores(w, ("member", *x), what)
        if not written:
            self.end(v, v.line(None), what, f"member {x[1]} of {name}, never written by name")

    def _objects(self, v: View, base: Value) -> list[tuple[View, tuple]]:
        """The local variables that a pointer can point at. Empty if it can point at anything else."""
        at = v.address(base)
        if at[0] == "local":
            return [(v, at)]
        if at[0] != "parameter" or v.fn.symbol in self.p.index.taken:
            return []
        mark = (v.fn.key, at[1])
        if mark in self.objects:
            return self.objects[mark]
        self.objects[mark] = []  # A function that passes its own parameter on to itself: give up.
        out = []
        for w, _, i in self.calls_of(v.fn):
            found = self._objects(w, i.args[at[1]]) if at[1] < len(i.args) else []
            if not found:
                return []
            out += [x for x in found if all((x[0].fn.key, x[1]) != (y[0].fn.key, y[1]) for y in out)]
        self.objects[mark] = out
        return out

    def _object_stores(self, v: View, target: tuple, member: tuple[str, int], what: str) -> bool:
        """Follow the stores to a member of one object, in ``v`` and in everything that gets its address."""
        mark = ("object", v.fn.key, target, member)
        if mark in self.seen:
            return True
        self.seen.add(mark)
        found = False
        for b, i in v.instructions():
            if i.op == "store":
                at = v.address(i.args[1])
                if at[:3] == ("member", *member) and v.address(at[3]) == target:
                    found = True
                    if self.piece(v.fn, f"writes member {member[1]} of {member[0].split('#')[0]}"):
                        self.push("value", v, i.args[0], b, what)
            elif i.op in ("call", "invoke") and not callee_name(i).startswith("llvm."):
                for k, a in enumerate(i.args or []):
                    if isinstance(a, Value) and a.ty == ("ptr",) and v.address(a) == target:
                        for f in self.callees(v, i):
                            if self._object_stores(self.view(f), ("parameter", k), member, what):
                                found = True
                                self.piece(v.fn, f"passes the object to {f.name}")
            elif callee_name(i).startswith(("llvm.memcpy.", "llvm.memmove.")) and v.address(i.args[0]) == target:
                found = True
                self.push("member", v, (*member, i.args[1]), b, what)
        return found

    def _writes(self, v: View, target: tuple) -> bool:
        return any(True for _ in self._stored(v, target))

    def _stored(self, v: View, target: tuple):
        """Stores to a place, and calls that are given its address."""
        n = len(target)
        for b, i in v.instructions():
            if i.op == "store" and v.address(i.args[1])[:n] == target:
                yield b, i, None
            elif i.op in ("call", "invoke") and not callee_name(i).startswith(("llvm.dbg.", "llvm.lifetime.")):
                for k, a in enumerate(i.args or []):
                    if isinstance(a, Value) and a.ty == ("ptr",) and v.address(a)[:n] == target:
                        yield b, i, k

    def _stores(self, v: View, target: tuple, what: str) -> None:
        for b, i, k in list(self._stored(v, target)):
            if k is None:
                if i.args[0].kind == "int":
                    self.end(v, v.line(i), what, f"constant {i.args[0].data}")
                else:
                    self.push("value", v, i.args[0], b, what)
            else:
                self._filled(v, i, k, what)

    def _local(self, v: View, name: str, what: str) -> None:
        """A local variable that is in memory because its address is passed on."""
        if ("local", v.fn.key, name) not in self.seen:
            self.seen.add(("local", v.fn.key, name))
            self._stores(v, ("local", name), what)

    def _filled(self, v: View, i: Instr, k: int, what: str) -> None:
        """A call that receives the address of the place and may write to it."""
        name = callee_name(i)
        if name.startswith(("llvm.memcpy.", "llvm.memmove.")):
            if k == 0:
                self.push("pointee", v, i.args[1], "", what)
            return
        targets = self.callees(v, i)
        for f in targets:
            w = self.view(f)
            if k < len(w.params) and self._writes(w, ("parameter", k)):
                if self.piece(f, f"writes through its argument {k + 1}") and ("filled", f.key, k) not in self.seen:
                    self.seen.add(("filled", f.key, k))
                    self._stores(w, ("parameter", k), what)
        if not targets and not name.startswith("llvm.memset"):
            self.end(v, v.line(i), what, f"may be written by {name or 'a call through a pointer'}, outside the program")

    def _argument(self, kind: str, v: View, n: int, what: str) -> None:
        """A parameter: what every caller passes."""
        mark = (kind, "argument", v.fn.key, n)
        if mark in self.seen:
            return
        self.seen.add(mark)
        calls = 0
        for w, b, i in self.calls_of(v.fn):
            calls += 1
            if n < len(i.args) and self.piece(w.fn, f"calls {v.fn.name}"):
                if kind == "value" and i.args[n].kind == "int":
                    self.end(w, w.line(i), what, f"constant {i.args[n].data}")
                else:
                    self.push(kind, w, i.args[n], b, what)
        users = self.p.index.taken.get(v.fn.symbol, set())
        if users:
            names = ", ".join(sorted({f.name for u in users if (f := self.p.fn(*u))}))
            self.end(v, v.fn.line, what, f"argument {n + 1}; also called through a pointer taken in {names}")
        elif not calls:
            self.end(v, v.fn.line, what, f"argument {n + 1}; nothing in the program calls it by name")

    def _result(self, kind: str, v: View, i: Instr, block: str, what: str) -> None:
        """The result of a call: what the function returns."""
        name = callee_name(i)
        if name.startswith("llvm."):
            for a in i.args:
                if isinstance(a, Value) and a.kind == "local":
                    self.push(kind, v, a, block, what)
            return
        targets = self.callees(v, i)
        if targets and all(f.file.startswith("/") for f in targets):
            if targets[0].name.split("<")[0] in ("clamp", "min", "max", "move", "forward", "abs"):
                for a in i.args:
                    self.push("pointee" if a.ty == ("ptr",) else "value", v, a, block, what)
            elif targets[0].name in ("c_str", "data"):
                self.push("pointee", v, i.args[0], block, what)
            else:
                self.end(v, v.line(i), what, f"returned by {targets[0].name} of the standard library")
            return
        for f in targets:
            if self.piece(f, f"returns a value used in {v.fn.name}") and (kind, "result", f.key) not in self.seen:
                self.seen.add((kind, "result", f.key))
                w = self.view(f)
                for b, r in w.instructions():
                    if r.op == "ret" and r.args:
                        self.push(kind, w, r.args[0], b, what)
        if not targets:
            self.end(v, v.line(i), what, f"returned by {name or 'a call through a pointer'}, outside the program")
