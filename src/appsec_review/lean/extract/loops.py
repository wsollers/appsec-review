"""Loops that move a pointer over a fixed number of elements.

A loop over a whole array starts at its first element, moves by one element and stops when the pointer
equals the end. Then the pointer is ``start + j * step`` in round ``j``, and the test decides which ``j``
are possible. This only uses what the model does itself: it computes addresses exactly, and it compares
two addresses in the same storage exactly. A loop of any other form is left out.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from .llir import Instr, Layout, Type, Value
from .ssa import Graph, Phi

#: A value without the constant distances that were added to it, and their sum in bytes.
Fixed = tuple[Value, int]


@dataclass(frozen=True)
class Run:
    """The pointer of a loop is ``start`` moved by ``low`` to ``high`` bytes.

    Where the test has passed, which is in the blocks that ``body`` dominates, it is ``inside``."""

    start: Value
    #: The block that the loop is entered from.
    entry: str
    low: int
    high: int
    body: str
    inside: tuple[int, int]


def distance(lay: Layout, source: Type, index: list[Value]) -> int | None:
    """How many bytes an address computation adds, None if that is not constant."""
    total = 0
    ty: Type | None = None
    for v in index:
        if v.kind != "int":
            return None
        if ty is None:
            total, ty = v.data * lay.size(source), source
            continue
        ty = lay.m.expand(ty)
        if ty[0] == "struct":
            total, ty = total + lay.fields(ty)[v.data], ty[2][v.data]
        else:
            total, ty = total + v.data * lay.size(ty[2]), ty[2]
    return total


def runs(g: Graph, defs: dict[str, Instr], fixed: Callable[[Value], Fixed]) -> dict[str, Run]:
    """The pointers in ``g`` that run over a fixed number of elements, by name."""
    found = {}
    for n in g.order:
        for phi in g.phis[n]:
            if phi.ty == ("ptr",) and (run := _run(g, defs, fixed, n, phi)) is not None:
                found[phi.name] = run
    return found


def _run(g: Graph, defs: dict[str, Instr], fixed: Callable[[Value], Fixed], head: str, phi: Phi) -> Run | None:
    # One way in and one way back. All that dominates the way back, starting with ``head``, runs again in
    # every round, and what ``start`` is made of does not run again before the loop is entered again.
    back = [p for p in phi.incoming if g.dominates(head, p)]
    if len(phi.incoming) != 2 or len(back) != 1:
        return None
    (last,) = back
    (entry,) = phi.incoming.keys() - {last}
    start, following = phi.incoming[entry], phi.incoming[last]
    if start is None or following is None:
        return None
    pointer = Value("local", ("ptr",), phi.name)
    base, first = fixed(start)
    moved, step = fixed(following)
    if base.kind not in ("local", "global") or moved != pointer or step == 0:
        return None
    block = last
    while True:
        test = _test(g, defs, block, head, last)
        if test is not None:
            body, sides = test
            for x, end in (sides, sides[::-1]):
                value, ahead = fixed(x)
                stop, far = fixed(end)
                if value != pointer or ahead not in (0, step) or stop != base or (far - first) % step:
                    continue
                rounds = (far - first) // step
                if ahead == step and rounds >= 1:
                    # Round j goes on only if j + 1 is not ``rounds``.
                    span = _span(step, rounds - 1)
                    return Run(start, entry, *span, head, span)
                if ahead == 0 and rounds >= 0:
                    # Round j passes the test only if j is not ``rounds``. A test at the end of the round
                    # comes after everything in it.
                    whole = _span(step, rounds)
                    return Run(start, entry, *whole, body, whole if body == head else _span(step, max(rounds - 1, 0)))
        if block == head:
            return None
        block = g.idom[block]


def _span(step: int, rounds: int) -> tuple[int, int]:
    return min(0, step * rounds), max(0, step * rounds)


def _test(g: Graph, defs: dict[str, Instr], block: str, head: str, last: str) -> tuple[str, tuple[Value, Value]] | None:
    """The two addresses that differ in every round that gets past ``block``, and where it goes on then."""
    end = g.blocks[block].instrs[-1]
    if end.op != "br" or not end.args or end.args[0].kind != "local":
        return None
    test = defs.get(end.args[0].data)
    if test is None or test.op != "icmp" or test.info["pred"] not in ("eq", "ne") or not test.args:
        return None
    yes, no = end.info["targets"]
    body, other = (yes, no) if test.info["pred"] == "ne" else (no, yes)
    if body == other or test.args[0].ty != ("ptr",):
        return None
    returns = block == last and body == head
    if not returns and (body == head or g.pred[body] != [block] or not g.dominates(body, last)):
        return None
    return body, (test.args[0], test.args[1])
