"""The small typed language between LLVM IR and the printers.

Expressions are pure. Everything that can be undefined, touch memory or leave the model is a
statement with a source site. Types are strings: ``i8``..``i64``, ``f32``, ``f64``, ``b`` (Bool),
``p`` (pointer), ``u`` (unit), ``Z`` (mathematical integer), ``h1``..``h8`` (a structure in a register
of that many bytes, see ``held``), or a tuple of those for small returned aggregates. A constant of
type ``f32`` or ``f64`` holds its bit pattern.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
from typing import Any

Ty = Any


@dataclass(frozen=True)
class E:
    op: str
    ty: Ty = ""
    args: tuple[E, ...] = ()
    data: Any = None

    @property
    def atom(self) -> bool:
        return self.op in ("var", "const", "null", "code") or (self.op == "glob" and not self.data[1])


def var(name: str, ty: Ty) -> E:
    return E("var", ty, (), name)


def const(value: int, ty: Ty) -> E:
    return E("const", ty, (), value % (2 if ty == "b" else 1 << int(ty[1:])) if ty != "Z" else value)


TRUE, FALSE = const(1, "b"), const(0, "b")


def width(ty: Ty) -> int:
    return 1 if ty == "b" else int(ty[1:])


def signed(value: int, bits: int) -> int:
    return value - (1 << bits) if value >> (bits - 1) else value


COMPARE: dict[str, Callable[[int, int, int], bool]] = {
    "eq": lambda a, b, w: a == b,
    "ne": lambda a, b, w: a != b,
    "ult": lambda a, b, w: a < b,
    "ule": lambda a, b, w: a <= b,
    "slt": lambda a, b, w: signed(a, w) < signed(b, w),
    "sle": lambda a, b, w: signed(a, w) <= signed(b, w),
}


def mk(op: str, ty: Ty, *args: E, data: Any = None) -> E:
    """Build an expression, applying the few rewrites that undo clang's bool encoding."""
    a = args[0] if args else None
    b = args[1] if len(args) > 1 else None
    if op in ("ugt", "uge", "sgt", "sge"):
        return mk({"ugt": "ult", "uge": "ule", "sgt": "slt", "sge": "sle"}[op], ty, b, a)  # type: ignore[arg-type]
    if op in COMPARE and a is not None and b is not None:
        w = width(a.ty)
        if a.op == b.op == "const":
            return const(int(COMPARE[op](a.data, b.data, w)), "b")
        if a.op == "b2i" and b.op == "const":
            t, f = (int(COMPARE[op](v, b.data, w)) for v in (1, 0))
            if t == f:
                return const(t, "b")
            return a.args[0] if t else mk("not", "b", a.args[0])
        if a.ty == "b" and b.op == "const" and op in ("eq", "ne"):
            return a if bool(b.data) == (op == "eq") else mk("not", "b", a)
    if op == "not" and a is not None:
        if a.op == "const":
            return const(1 - a.data, "b")
        if a.op == "not":
            return a.args[0]
    if op == "xor" and ty == "b" and b is not None and b.op == "const":
        return mk("not", "b", a) if b.data else a  # type: ignore[arg-type,return-value]
    if op == "trunc" and a is not None:
        if a.op == "const":
            return const(a.data, ty)
        if ty == "b" and a.op == "b2i":
            return a.args[0]
    if op == "b2i" and a is not None and a.op == "const":
        return const(a.data, ty)
    if op == "zext" and a is not None and a.op == "const":
        return const(a.data, ty)
    if op == "zext" and a is not None and a.op == "b2i":
        return E("b2i", ty, a.args)
    if op == "sext" and a is not None and a.op == "const":
        return const(signed(a.data, width(a.ty)), ty)
    if op == "toInt" and a is not None and a.op == "const":
        return const(signed(a.data, width(a.ty)), "Z")
    if op == "ite" and a is not None and a.op == "const":
        return args[1] if a.data else args[2]
    if op == "isnull" and a is not None and a.op in ("null", "glob", "code"):
        return const(int(a.op == "null"), "b")
    if op == "proj" and a is not None and a.op == "tuple":
        return a.args[data]
    return E(op, ty, tuple(args), data)


def rebuild(e: E, f: Callable[[E], E | None]) -> E:
    """Bottom-up rewrite; ``f`` may replace a variable."""
    if e.op == "var":
        r = f(e)
        return e if r is None else r
    if not e.args:
        return e
    args = tuple(rebuild(a, f) for a in e.args)
    if all(x is y for x, y in zip(args, e.args, strict=True)):
        return e
    return mk(e.op, e.ty, *args, data=e.data)


def substitute(e: E, f: Callable[[E], E | None]) -> E:
    """``e`` with the parts replaced for which ``f`` has something else."""
    r = f(e)
    if r is not None:
        return r
    args = tuple(substitute(a, f) for a in e.args)
    return e if all(x is y for x, y in zip(args, e.args, strict=True)) else replace(e, args=args)


def variables(e: E) -> Iterator[E]:
    if e.op == "var":
        yield e
    for a in e.args:
        yield from variables(a)


def size(e: E) -> int:
    return 1 + sum(size(a) for a in e.args)


@dataclass
class S:
    """``dst <- op(args)`` at debug location ``dbg``. ``op == "let"`` binds a pure expression.

    ``limits`` is what is left of the array member behind each argument of a call within the model."""

    op: str
    dst: str | None
    ty: Ty
    args: tuple[E, ...]
    dbg: int | None = None
    limits: tuple[E, ...] = ()


@dataclass
class T:
    """Statements followed by one terminator:
    ``ret e``, ``if c t f``, ``switch e cases default``, ``jump block args``, ``back loop args``,
    ``tail S``, ``invoke S ok exn unwind``, ``throw e``."""

    stmts: list[S]
    term: tuple[Any, ...]


@dataclass
class Joint:
    """A block that several predecessors reach, or a loop header."""

    label: str
    params: list[tuple[str, Ty]]
    body: T
    loop: bool = False


@dataclass
class Program:
    """One translated function."""

    symbol: str
    params: list[tuple[str, Ty]]
    ret: Ty
    entry: T
    joints: dict[str, Joint] = field(default_factory=dict)
    frame: bool = False


def subtrees(t: T) -> list[T]:
    k = t.term[0]
    if k == "if":
        return [t.term[2], t.term[3]]
    if k == "switch":
        return [x for _, x in t.term[2]] + [t.term[3]]
    if k == "invoke":
        return [t.term[2], t.term[4]]
    return []


def walk(t: T) -> Iterator[T]:
    stack = [t]
    while stack:
        x = stack.pop()
        yield x
        stack.extend(reversed(subtrees(x)))


def term_exprs(t: T) -> list[E]:
    k = t.term[0]
    if k in ("if", "switch", "throw"):
        return [t.term[1]]
    if k == "ret":
        return [] if t.term[1] is None else [t.term[1]]
    if k in ("jump", "back"):
        return list(t.term[2])
    if k in ("tail", "invoke"):
        return [*t.term[1].args, *t.term[1].limits]
    return []


def map_exprs(t: T, f: Callable[[E], E]) -> T:
    """A copy of ``t`` with ``f`` applied to every expression, resolving constant branches."""
    stmts = [replace(s, args=tuple(f(a) for a in s.args)) for s in t.stmts]
    k = t.term[0]
    if k == "if":
        c = f(t.term[1])
        if c.op == "const":
            r = map_exprs(t.term[2] if c.data else t.term[3], f)
            return T(stmts + r.stmts, r.term)
        return T(stmts, ("if", c, map_exprs(t.term[2], f), map_exprs(t.term[3], f)))
    if k == "switch":
        c = f(t.term[1])
        if c.op == "const":
            for v, x in t.term[2]:
                if v == c.data:
                    r = map_exprs(x, f)
                    return T(stmts + r.stmts, r.term)
            r = map_exprs(t.term[3], f)
            return T(stmts + r.stmts, r.term)
        return T(stmts, ("switch", c, [(v, map_exprs(x, f)) for v, x in t.term[2]], map_exprs(t.term[3], f)))
    if k in ("ret", "throw"):
        return T(stmts, (k, None if t.term[1] is None else f(t.term[1])))
    if k in ("jump", "back"):
        return T(stmts, (k, t.term[1], [f(a) for a in t.term[2]]))
    s = t.term[1]
    s2 = replace(s, args=tuple(f(a) for a in s.args))
    if k == "tail":
        return T(stmts, ("tail", s2))
    return T(stmts, ("invoke", s2, map_exprs(t.term[2], f), t.term[3], map_exprs(t.term[4], f)))


def map_statements(t: T, f: Callable[[S], S]) -> T:
    """A copy of ``t`` of the same shape with ``f`` applied to every statement."""
    stmts = [f(s) for s in t.stmts]
    k = t.term[0]
    if k == "if":
        return T(stmts, ("if", t.term[1], map_statements(t.term[2], f), map_statements(t.term[3], f)))
    if k == "switch":
        cases = [(v, map_statements(x, f)) for v, x in t.term[2]]
        return T(stmts, ("switch", t.term[1], cases, map_statements(t.term[3], f)))
    if k == "tail":
        return T(stmts, ("tail", f(t.term[1])))
    if k == "invoke":
        s = f(t.term[1])
        return T(stmts, ("invoke", s, map_statements(t.term[2], f), t.term[3], map_statements(t.term[4], f)))
    return T(stmts, t.term)


def rewrite_leaves(t: T, f: Callable[[T], T | None]) -> T:
    """Replace jump leaves; ``f`` returns None to keep one."""
    k = t.term[0]
    if k == "jump":
        r = f(t)
        return t if r is None else T(t.stmts + r.stmts, r.term)
    if k == "if":
        return T(t.stmts, ("if", t.term[1], rewrite_leaves(t.term[2], f), rewrite_leaves(t.term[3], f)))
    if k == "switch":
        cases = [(v, rewrite_leaves(x, f)) for v, x in t.term[2]]
        return T(t.stmts, ("switch", t.term[1], cases, rewrite_leaves(t.term[3], f)))
    if k == "invoke":
        ok, bad = rewrite_leaves(t.term[2], f), rewrite_leaves(t.term[4], f)
        return T(t.stmts, ("invoke", t.term[1], ok, t.term[3], bad))
    return t


SMALL_JOINT = 12
SMALL_EXPR = 12


def _bodies(p: Program) -> list[T]:
    return [p.entry] + [j.body for j in p.joints.values()]


def _map_program(p: Program, f: Callable[[T], T]) -> None:
    p.entry = f(p.entry)
    for j in p.joints.values():
        j.body = f(j.body)


def _inline_lets(p: Program) -> bool:
    count: dict[str, int] = {}
    lets: dict[str, E] = {}
    for body in _bodies(p):
        for t in walk(body):
            for s in t.stmts:
                if s.op == "let" and s.dst:
                    lets[s.dst] = s.args[0]
                for a in s.args:
                    for v in variables(a):
                        count[v.data] = count.get(v.data, 0) + 1
            for e in term_exprs(t):
                for v in variables(e):
                    count[v.data] = count.get(v.data, 0) + 1
    drop: dict[str, E] = {}
    for n, e in lets.items():
        if e.atom or not count.get(n) or (count[n] == 1 and size(e) <= SMALL_EXPR):
            drop[n] = e
    if not drop:
        return False

    def repl(v: E) -> E | None:
        e = drop.get(v.data)
        return None if e is None else rebuild(e, repl)

    def one(t: T) -> T:
        return map_exprs(strip(t), lambda e: rebuild(e, repl))

    def strip(t: T) -> T:
        t.stmts = [s for s in t.stmts if not (s.op == "let" and s.dst in drop)]
        for x in subtrees(t):
            strip(x)
        return t

    _map_program(p, one)
    return True


def _inline_joints(p: Program) -> bool:
    """Put a block at its jumps. Blocks it dominates may use its parameters as well."""
    uses: dict[str, int] = {}
    reads: dict[str, int] = {}
    for body in _bodies(p):
        for t in walk(body):
            if t.term[0] == "jump":
                uses[t.term[1]] = uses.get(t.term[1], 0) + 1
            for e in [a for s in t.stmts for a in s.args] + term_exprs(t):
                for v in variables(e):
                    reads[v.data] = reads.get(v.data, 0) + 1
    pick = None
    for label, j in p.joints.items():
        if j.loop:
            continue
        nodes = list(walk(j.body))
        small = all(not n.stmts for n in nodes) and len(nodes) <= SMALL_JOINT
        small = small and all(n.term[0] not in ("tail", "invoke") for n in nodes[:1])
        if uses.get(label, 0) > 1 and small:
            inside: dict[str, int] = {}
            for e in [e for n in nodes for e in term_exprs(n)]:
                for v in variables(e):
                    inside[v.data] = inside.get(v.data, 0) + 1
            small = all(inside.get(name, 0) == reads.get(name, 0) for name, _ in j.params)
        if uses.get(label, 0) <= 1 or small:
            pick = j
            break
    if pick is None:
        return False
    target = pick

    def expand(t: T) -> T | None:
        if t.term[1] != target.label:
            return None
        lets = []
        env: dict[str, E] = {}
        once = uses[target.label] == 1
        for (name, ty), a in zip(target.params, t.term[2], strict=True):
            if a.atom or reads.get(name, 0) <= 1 or not once:
                env[name] = a
                if once:
                    everywhere[name] = a
            else:
                lets.append(S("let", name, ty, (a,)))
        body = map_exprs(target.body, lambda e: rebuild(e, lambda v: env.get(v.data)))
        return T(lets + body.stmts, body.term)

    everywhere: dict[str, E] = {}
    del p.joints[target.label]
    _map_program(p, lambda t: rewrite_leaves(t, expand))
    if everywhere:
        _map_program(p, lambda t: map_exprs(t, lambda e: rebuild(e, lambda v: everywhere.get(v.data))))
    return True


def simplify(p: Program) -> Program:
    """Fold clang's cleanup plumbing and give single-use values their use site."""
    while True:
        changed = _inline_lets(p)
        while _inline_joints(p):
            changed = True
        if not changed:
            return p


def free_variables(t: T, bound: set[str]) -> dict[str, Ty]:
    """Variables used in ``t`` but not bound in it, in order of first use."""
    out: dict[str, Ty] = {}

    def use(e: E, b: set[str]) -> None:
        for v in variables(e):
            if v.data not in b:
                out.setdefault(v.data, v.ty)

    def go(x: T, b: set[str]) -> None:
        b = set(b)
        for s in x.stmts:
            for a in (*s.args, *s.limits):
                use(a, b)
            if s.dst:
                b.add(s.dst)
        for e in term_exprs(x):
            use(e, b)
        if x.term[0] == "invoke":
            go(x.term[2], b | ({x.term[1].dst} if x.term[1].dst else set()))
            go(x.term[4], b | {x.term[3]})
        else:
            for y in subtrees(x):
                go(y, b)

    go(t, bound)
    return out
