"""The program's variables in generated cases.

A model knows nothing about what a variable holds, so each case chooses it. In a case a variable is a
buffer of kind ``g:<name>``, and it follows all other buffers. The Lean harness puts such a buffer
into the model's memory under that name. The native runner copies the contents into the variable
itself before the call. Both print the variable afterwards like any other buffer.

``errno`` is a variable like that for a function that asks where it is.
"""

from __future__ import annotations

import json
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from appsec_review.lean.determination.expressions import ERRNO
from appsec_review.lean.determination.outside import ERRNO_PLACE
from appsec_review.lean.extract.debuginfo import NoTypeInfo, sizeof, strip
from appsec_review.lean.extract.llir import PTR, IRSyntaxError, Module, Type
from appsec_review.lean.extract.ssa import Refuse
from appsec_review.lean.extract.statics import Statics, Storage
from appsec_review.lean.extract.translate import GUARDS

if TYPE_CHECKING:
    from .inputs import Buffer, Case, Generator, Target, _Scope

PREFIX = "g:"
#: Every case spells out the contents, so a function with more bytes than this in its variables is left out.
SIZE_LIMIT = 8192
#: Contents of ``errno`` that code asks for: none, ENOENT, EINTR, EAGAIN, EEXIST, ECONNRESET and EINPROGRESS.
ERRORS = (0, 2, 4, 11, 17, 104, 115)


@dataclass(frozen=True)
class Variable:
    """A variable that a model uses, and what is known about sensible contents.

    ``type`` is its debug type in ``module``, and ``llvm`` its LLVM type. ``start`` is what the program
    file puts there, or None if the build does not show it or it holds an address."""

    storage: Storage
    module: Module
    type: int | None
    llvm: Type
    start: tuple[int, ...] | None

    @property
    def kind(self) -> str:
        return PREFIX + self.storage.name


def with_errno(state: Mapping[str, Storage], unit: str, externals: Collection[str]) -> Mapping[str, Storage]:
    """``state``, and ``errno`` if one of the functions that it stands for is called."""
    if ERRNO_PLACE.isdisjoint(externals):
        return state
    return {**state, ERRNO: Storage(ERRNO, 4, 4, False, unit, ERRNO, thread_local=True)}


def variables(statics: Statics, state: Mapping[str, Storage]) -> list[Variable]:
    """The variables of a model, in the order of their names. Raises ``NoTypeInfo`` if a case cannot set them."""
    out = []
    for _, s in sorted(state.items()):
        if s.constant:
            raise NoTypeInfo(f"the build does not show what the constant {s.symbol} holds")
        module = statics.units[s.unit].module
        if s.name == ERRNO:
            out.append(Variable(s, module, None, ("int", 32), None))
            continue
        gv = module.global_var(s.symbol)
        assert gv is not None
        described = module.di((module.di(gv.dbg) or {}).get("var")) or {}
        out.append(Variable(s, module, described.get("type"), module.expand(gv.ty), _start(statics, s)))
    total = sum(v.storage.size for v in out)
    if total > SIZE_LIMIT:
        raise NoTypeInfo(f"its variables have {total} bytes")
    return out


def _start(statics: Statics, s: Storage) -> tuple[int, ...] | None:
    gv = statics.units[s.unit].module.global_var(s.symbol)
    if gv is None or gv.init is None:
        return None
    try:
        found = statics.contents(s.unit, gv)
    except (Refuse, IRSyntaxError):
        return None
    numbers = tuple(x for x in found if isinstance(x, int))
    return numbers if len(numbers) == len(found) else None


def with_pointers(statics: Statics, state: Mapping[str, Storage]) -> list[str]:
    """The names of the variables whose type has a pointer in it."""
    def has(module: Module, ty: Type) -> bool:
        ty = module.expand(ty)
        return ty == PTR or (ty[0] == "struct" and any(has(module, t) for t in ty[2])) or (
            ty[0] in ("array", "vector") and has(module, ty[2]))

    found = ((s, statics.units[s.unit].module) for s in state.values() if s.name != ERRNO)
    return sorted(s.name for s, module in found if (gv := module.global_var(s.symbol)) is not None and has(module, gv.ty))


# -- contents


def add(gen: Generator, found: Sequence[Variable], scope: _Scope) -> None:
    """Give each variable contents. In some cases a pointer argument may then point into a variable."""
    for v in found:
        shared = v.module is gen.m and gen.rng.random() < 0.25
        b = _contents(gen, v, scope if shared else type(scope)())
        gen.case.buffers[b].kind = v.kind


def _contents(gen: Generator, v: Variable, scope: _Scope) -> int:
    rng, size, align = gen.rng, v.storage.size, v.storage.align
    if v.storage.symbol.startswith(GUARDS):
        # The first byte says that the set-up is done. The others are only used while it runs, and a
        # native call that finds them set waits for a thread that does not exist.
        return gen.buffer(v.kind, [rng.randint(0, 1), *[0] * (size - 1)], align)
    if v.storage.name == ERRNO:
        return gen.buffer(v.kind, list(rng.choice((*ERRORS, *gen.small)).to_bytes(4, "little")), align)
    start = None if v.start is None else [None if x > 255 else x for x in v.start]
    if start is not None and rng.random() < (0.5 if any(start) else 0.15):
        return gen.buffer(v.kind, start, align)
    mark, here = len(gen.case.buffers), (gen.m, gen.home)
    gen.m, gen.home = v.module, v.storage.unit
    try:
        if v.type is not None and sizeof(gen.m, v.type) == size:
            b = gen.buffer(v.kind, [None] * size, align)
            own = type(scope)(pointers=dict(scope.pointers))
            gen.fill(v.type, v.storage.symbol, b, 0, own, 1)
            gen.settle(own)
            _offer(gen.m, v.type, (b, 0, size), scope)
            return b
    except NoTypeInfo:
        del gen.case.buffers[mark:]
    finally:
        gen.m, gen.home = here
    if start is not None:
        return gen.buffer(v.kind, start, align)
    b = gen.buffer(v.kind, [gen.byte() for _ in range(size)] if v.llvm[0] == "int" else [0] * size, align)
    if v.llvm[0] == "ptr" and rng.random() < 0.7:
        gen.point(b, 0, gen.buffer(gen.heap, gen.blob()))
    return b


def _offer(module: Module, ref: int | None, place: tuple[int, int, int], scope: _Scope) -> None:
    """Let pointers to the variable's type, or to its elements' type, point into it."""
    base, d = strip(module, ref)
    scope.pointers.setdefault(base, place)
    if d and d.get("tag") == "DW_TAG_array_type":
        scope.pointers.setdefault(strip(module, d.get("baseType"))[0], place)


def always_set(buffer: Buffer) -> bool:
    """No program can find a guard or ``errno`` without a value."""
    return buffer.kind.startswith(tuple(PREFIX + name for name in (*GUARDS, ERRNO)))


def put_last(case: Case) -> None:
    """Move the variables behind all other buffers."""
    order = sorted(range(len(case.buffers)), key=lambda i: case.buffers[i].kind.startswith(PREFIX))
    #: An address that is a name keeps it.
    to: dict[Target, Target] = {old: new for new, old in enumerate(order)}
    case.buffers = [case.buffers[i] for i in order]
    for b in case.buffers:
        b.links = {at: (to.get(x, x), off) for at, (x, off) in b.links.items()}
    case.args = [(k, to.get(x, x), y) if k == "p" else (k, x, y) for k, x, y in case.args]


def places(case: Case) -> dict[str, int]:
    """The variables of a case by the name of their block in the model, with their buffer numbers."""
    return {b.kind: i for i, b in enumerate(case.buffers) if b.kind.startswith(PREFIX)}


# -- the native side


def file_local(s: Storage) -> bool:
    return s.name != s.symbol


def shared_names(statics: Statics, state: Mapping[str, Storage], linked: Collection[str]) -> set[str]:
    """File-local variables that share their symbol with something in another linked unit.

    A file-local variable has to be made global before the harness can find it, and two global
    symbols of one name do not link."""
    return {
        s.name for s in state.values() if file_local(s)
        and any(statics.units[u].module.defines_global(s.symbol) or s.symbol in statics.units[u].module.defines
                for u in linked if u != s.unit)
    }


def native_variables(state: Mapping[str, Storage], hidden: Collection[str] = ()) -> str:
    """C++ text of the table that finds each variable by the name a model prints for it.

    The table holds functions, because a thread-local variable has an address only while the program
    runs. A variable that no unit defines is looked up in the installed libraries. One without an
    address ends its cases without an answer, and so does a ``hidden`` one."""
    lines, rows = [], []
    for n, (name, s) in enumerate(sorted(state.items())):
        at = f"lx_v{n}"
        if name in hidden:
            at = "nullptr"
        elif name == ERRNO:
            at = "&errno"
        elif not s.defined:
            at = f"dlsym(RTLD_DEFAULT, {json.dumps(s.symbol)})"
        else:
            how = "__thread" if s.thread_local else "__attribute__((weak))"
            lines.append(f'extern "C" {how} char {at}[] __asm__({json.dumps(s.symbol)});')
        lines.append(f"static void *lx_w{n}() {{ return {at}; }}")
        rows.append(f"{{{json.dumps(name)}, lx_w{n}}}")
    table = ",\n".join([*rows, "{nullptr, nullptr}"])
    return "\n".join(["#include <dlfcn.h>", "#include <errno.h>", *lines, "const LxVariable lx_variables[] = {", table, "};", ""])
