"""Control-flow facts and promotion of clang's stack slots to SSA values.

Clang's front end stores every local in an ``alloca``. A slot becomes a plain value only when it is a
scalar whose address never escapes and every read is definitely preceded by a write. Every other
slot stays in modelled memory, where reading it too early is reported as undefined behaviour.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any

from .llir import BasicBlock, Function, Instr, Type, Value


class Refuse(Exception):
    """A construct this translator does not model."""

    def __init__(
        self, construct: str, dbg: int | None = None, detail: str = "", callee: tuple[str, str] | None = None
    ) -> None:
        super().__init__(construct)
        self.construct, self.dbg, self.detail, self.callee = construct, dbg, detail, callee


@dataclass
class Phi:
    name: str
    ty: Type
    incoming: dict[str, Value | None]


@dataclass
class Graph:
    """Reachable blocks in reverse postorder with promoted slots removed."""

    order: list[str]
    blocks: dict[str, BasicBlock]
    succ: dict[str, list[str]]
    pred: dict[str, list[str]]
    idom: dict[str, str]
    phis: dict[str, list[Phi]] = field(default_factory=dict)
    slots: dict[str, Instr] = field(default_factory=dict)

    def dominates(self, a: str, b: str) -> bool:
        while True:
            if a == b:
                return True
            up = self.idom[b]
            if up == b:
                return False
            b = up


def successors(ins: Instr) -> list[str]:
    i = ins.info
    if ins.op == "br":
        return list(i["targets"])
    if ins.op == "switch":
        return [*(b for _, b in i["cases"]), i["default"]]
    if ins.op == "invoke":
        return [i["normal"], i["unwind"]]
    return []


def _graph(fn: Function) -> Graph:
    blocks = {b.name: b for b in fn.blocks}
    succ: dict[str, list[str]] = {}
    seen: set[str] = set()
    post: list[str] = []
    stack: list[tuple[str, int]] = [(fn.blocks[0].name, 0)]
    seen.add(fn.blocks[0].name)
    while stack:
        n, i = stack.pop()
        if n not in succ:
            succ[n] = list(dict.fromkeys(successors(blocks[n].instrs[-1])))
        if i < len(succ[n]):
            stack.append((n, i + 1))
            s = succ[n][i]
            if s not in seen:
                seen.add(s)
                stack.append((s, 0))
        else:
            post.append(n)
    order = post[::-1]
    pred: dict[str, list[str]] = {n: [] for n in order}
    for n in order:
        for s in succ[n]:
            pred[s].append(n)
    rank = {n: i for i, n in enumerate(order)}
    idom = {order[0]: order[0]}
    changed = True
    while changed:
        changed = False
        for n in order[1:]:
            new = None
            for p in pred[n]:
                if p not in idom:
                    continue
                if new is None:
                    new = p
                    continue
                a, b = p, new
                while a != b:
                    while rank[a] > rank[b]:
                        a = idom[a]
                    while rank[b] > rank[a]:
                        b = idom[b]
                new = a
            assert new is not None
            if idom.get(n) != new:
                idom[n] = new
                changed = True
    return Graph(order, {n: blocks[n] for n in order}, succ, pred, idom)


SCALAR = {("int", n) for n in (1, 8, 16, 32, 64)} | {("ptr",), ("float", "float"), ("float", "double")}


def callee_name(ins: Instr) -> str:
    c = ins.info.get("callee")
    return c.data if c is not None and c.kind == "global" else ""


def _lifetime(ins: Instr) -> str | None:
    """The slot whose lifetime ``ins`` starts or ends."""
    if ins.op == "call" and callee_name(ins).startswith("llvm.lifetime.") and ins.args:
        v = ins.args[-1]
        return v.data if v.kind == "local" else None
    return None


def operands(ins: Instr) -> list[Value]:
    out = list(ins.args or [])
    c = ins.info.get("callee")
    if c is not None:
        out.append(c)
    return out


def _nested(v: Value) -> list[Value]:
    if v.kind == "gep":
        return [x for a in v.data[2] for x in _nested(a)]
    if v.kind == "agg":
        return [x for a in v.data for x in _nested(a)]
    return [v]


def promote(fn: Function) -> Graph:
    g = _graph(fn)
    slots: dict[str, Instr] = {}
    for n in g.order:
        for ins in g.blocks[n].instrs:
            if ins.op == "alloca" and ins.name:
                g.slots[ins.name] = ins
                if ins.info["alloc"] in SCALAR and not ins.args:
                    slots[ins.name] = ins
    for n in g.order:
        for ins in g.blocks[n].instrs:
            if ins.op == "load" and ins.args and ins.args[0].kind == "local":
                s = slots.get(ins.args[0].data)
                if s is not None and (ins.ty != s.info["alloc"] or ins.flags):
                    del slots[s.name]  # type: ignore[arg-type]
                continue
            if ins.op == "store" and ins.args:
                v, p = ins.args
                if p.kind == "local" and p.data in slots:
                    if v.ty != slots[p.data].info["alloc"] or ins.flags:
                        del slots[p.data]
                if v.kind == "local":
                    slots.pop(v.data, None)
                continue
            if callee_name(ins).startswith("llvm.dbg.") or _lifetime(ins):
                continue
            for v in operands(ins):
                for x in _nested(v):
                    if x.kind == "local":
                        slots.pop(x.data, None)
    _definitely_assigned(g, slots)
    _rename(g, slots, {b.name for b in fn.blocks} - set(g.order))
    return g


def _events(block: BasicBlock, slots: dict[str, Instr]) -> list[tuple[str, str]]:
    out = []
    for ins in block.instrs:
        if ins.op == "load" and ins.args and ins.args[0].kind == "local" and ins.args[0].data in slots:
            out.append(("load", ins.args[0].data))
        elif ins.op == "store" and ins.args and ins.args[1].kind == "local" and ins.args[1].data in slots:
            out.append(("store", ins.args[1].data))
        else:
            v = _lifetime(ins)
            if v in slots:
                out.append(("kill", v))
    return out


def _definitely_assigned(g: Graph, slots: dict[str, Instr]) -> None:
    """Drop every slot that some path may read before writing."""
    ev = {n: _events(g.blocks[n], slots) for n in g.order}
    every = set(slots)
    out = {n: set(every) for n in g.order}
    entry = g.order[0]

    def flow(n: str, state: set[str], bad: set[str] | None) -> set[str]:
        for k, v in ev[n]:
            if k == "store":
                state.add(v)
            elif k == "kill":
                state.discard(v)
            elif bad is not None and v not in state:
                bad.add(v)
        return state

    def start(n: str) -> set[str]:
        if n == entry:
            return set()
        return set.intersection(*(out[p] for p in g.pred[n]))

    changed = True
    while changed:
        changed = False
        for n in g.order:
            s = flow(n, start(n), None)
            if s != out[n]:
                out[n], changed = s, True
    bad: set[str] = set()
    for n in g.order:
        flow(n, start(n), bad)
    for v in bad:
        del slots[v]


def _live_in(g: Graph, slots: dict[str, Instr]) -> dict[str, set[str]]:
    gen: dict[str, set[str]] = {}
    kill: dict[str, set[str]] = {}
    for n in g.order:
        gen[n], kill[n] = set(), set()
        for k, v in _events(g.blocks[n], slots):
            if k == "load":
                if v not in kill[n]:
                    gen[n].add(v)
            else:
                kill[n].add(v)
    live: dict[str, set[str]] = {n: set() for n in g.order}
    changed = True
    while changed:
        changed = False
        for n in reversed(g.order):
            o = set().union(*(live[s] for s in g.succ[n])) if g.succ[n] else set()
            i = gen[n] | (o - kill[n])
            if i != live[n]:
                live[n], changed = i, True
    return live


def _inputs(g: Graph, block: str, ins: Instr, unreachable: set[str]) -> dict[str, Value | None]:
    """The inputs of a phi node by predecessor. One that fits no predecessor would leave out a path."""
    found: dict[str, Value | None] = {}
    for value, before in ins.info["incoming"]:
        if before in g.pred[block]:
            found[before] = value
        elif before not in unreachable:
            raise Refuse("compiled form that could not be read", ins.dbg,
                         f"a value in block %{block} comes from block %{before}, which does not lead to it")
    if missing := [before for before in g.pred[block] if before not in found]:
        raise Refuse("compiled form that could not be read", ins.dbg,
                     f"a value in block %{block} is not given for block %{missing[0]}, which leads to it")
    return found


def _rename(g: Graph, slots: dict[str, Instr], unreachable: set[str]) -> None:
    live = _live_in(g, slots)
    order = list(slots)
    new: dict[str, dict[str, Phi]] = {}
    for n in g.order:
        new[n] = {}
        if len(g.pred[n]) > 1:
            for v in order:
                if v in live[n]:
                    new[n][v] = Phi(f"{v}#{n}", slots[v].info["alloc"], {})
    repl: dict[str, Value] = {}
    kids: dict[str, list[str]] = {n: [] for n in g.order}
    for n in g.order[1:]:
        kids[g.idom[n]].append(n)
    blocks: dict[str, BasicBlock] = {}
    stack: list[tuple[str, dict[str, Value]]] = [(g.order[0], {})]
    while stack:
        n, inherited = stack.pop()
        cur = dict(inherited)
        for v, phi in new[n].items():
            cur[v] = Value("local", phi.ty, phi.name)
        kept = []
        for ins in g.blocks[n].instrs:
            if ins.op == "alloca" and ins.name in slots:
                continue
            if ins.op == "load" and ins.args and ins.args[0].kind == "local" and ins.args[0].data in slots:
                repl[ins.name] = cur[ins.args[0].data]  # type: ignore[index]
                continue
            if ins.op == "store" and ins.args and ins.args[1].kind == "local" and ins.args[1].data in slots:
                cur[ins.args[1].data] = ins.args[0]
                continue
            if callee_name(ins).startswith("llvm.dbg.") or _lifetime(ins) in slots:
                continue
            kept.append(ins)
        blocks[n] = BasicBlock(n, kept)
        for s in g.succ[n]:
            for v, phi in new[s].items():
                phi.incoming[n] = cur.get(v)
        for k in reversed(kids[n]):
            stack.append((k, cur))
    for n in g.order:
        own = []
        rest = []
        for ins in blocks[n].instrs:
            if ins.op == "phi" and ins.name and ins.ty:
                own.append(Phi(ins.name, ins.ty, _inputs(g, n, ins, unreachable)))
            else:
                rest.append(ins)
        blocks[n] = BasicBlock(n, rest)
        g.phis[n] = [*own, *new[n].values()]

    def resolve(v: Value) -> Value:
        while v.kind == "local" and v.data in repl:
            v = repl[v.data]
        if v.kind == "gep":
            src, inb, args = v.data
            return Value("gep", v.ty, (src, inb, [resolve(a) for a in args]))
        if v.kind == "agg":
            return Value("agg", v.ty, tuple(resolve(a) for a in v.data))
        return v

    changed = True
    while changed:
        changed = False
        for n in g.order:
            for phi in list(g.phis[n]):
                vals = []
                for x in phi.incoming.values():
                    r = None if x is None else resolve(x)
                    if (r is None or r.kind != "local" or r.data != phi.name) and r not in vals:
                        vals.append(r)
                if len(vals) == 1 and vals[0] is not None:
                    repl[phi.name] = vals[0]
                    g.phis[n].remove(phi)
                    changed = True
    for n in g.order:
        for phi in g.phis[n]:
            phi.incoming = {p: None if v is None else resolve(v) for p, v in phi.incoming.items()}
        out = []
        for ins in blocks[n].instrs:
            info: dict[str, Any] = ins.info
            if info.get("callee") is not None:
                info = {**info, "callee": resolve(info["callee"])}
            args = None if ins.args is None else [resolve(a) for a in ins.args]
            out.append(replace(ins, args=args, info=info))
        blocks[n] = BasicBlock(n, out)
    g.blocks = blocks
