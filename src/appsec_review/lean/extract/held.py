"""Small structures that travel in a register.

Most of them need no care. Two kinds do.

Some have bytes that belong to no member.

Clang moves such a structure as one integer. The unused bytes are part of that integer, but C++ says
nothing about their value. The compiled type does not always show them: a class with tail padding is
compiled with an explicit member there. So the bytes are taken from the debug type.

Others are nothing but a pointer. Clang passes one as an integer once the registers for arguments are
used up. The function turns it back into a pointer first, so the model passes the pointer.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field, replace

from .debuginfo import NoTypeInfo, parameters, sizeof, strip
from .llir import Function, IRSyntaxError, Layout, Module, Type

RECORDS = {"DW_TAG_structure_type", "DW_TAG_class_type", "DW_TAG_union_type"}
PARTS = {"DW_TAG_member", "DW_TAG_inheritance"}


@dataclass(frozen=True)
class Member:
    """A member without members of its own, at a byte ``offset`` in its register.

    ``variant`` marks a part of a union, which need not be the part that is in use. ``type`` is its debug
    type in the unit it was read from, so it says nothing about whether two units agree.
    """

    name: str
    offset: int
    size: int
    variant: bool = False
    type: int | None = field(default=None, compare=False)


@dataclass(frozen=True)
class Held:
    """The contents of a register of ``size`` bytes that holds a structure, or a part of one."""

    size: int
    members: tuple[Member, ...]

    @property
    def ty(self) -> str:
        return f"h{self.size}"

    @property
    def ranges(self) -> tuple[tuple[int, int], ...]:
        """Offset and size of each run of bytes that members use."""
        out: list[tuple[int, int]] = []
        for i in sorted({i for m in self.members for i in range(m.offset, m.offset + m.size)}):
            if out and sum(out[-1]) == i:
                out[-1] = (out[-1][0], out[-1][1] + 1)
            else:
                out.append((i, 1))
        return tuple(out)

    def __str__(self) -> str:
        return f"{self.size}: " + ", ".join(f"{m.name} {m.offset} {m.size}{' variant' * m.variant}" for m in self.members)


@dataclass(frozen=True)
class Registers:
    """How a function receives its parameters and returns its result. None stands for a plain value.

    ``pointers`` are the positions of the pointers that arrive as integers.
    """

    params: tuple[Held | None, ...] = ()
    result: Held | None = None
    pointers: frozenset[int] = frozenset()

    def __str__(self) -> str:
        """The members of every such structure. Empty when there is none."""
        return "\n".join(f"{i} {spec}" for i, spec in enumerate((self.result, *self.params)) if spec)


def members(module: Module, ref: int | None, at: int = 0, name: str = "", variant: bool = False) -> Iterator[Member]:
    """The members of a debug type down to those without members of their own."""
    written = ref
    ref, d = strip(module, ref)
    if d is None:
        raise NoTypeInfo("a member has no debug type")
    tag = d.get("tag")
    if d["tag_"] != "DICompositeType" or tag not in {*RECORDS, "DW_TAG_array_type"}:
        yield Member(name, at, sizeof(module, ref), variant, written)
        return
    if tag == "DW_TAG_array_type":
        size = sizeof(module, d.get("baseType"))
        for i in range(sizeof(module, ref) // size if size else 0):
            yield from members(module, d.get("baseType"), at + i * size, f"{name}[{i}]", variant)
        return
    if "size" not in d:
        raise NoTypeInfo(f"type {d.get('name', '?')} is incomplete")
    for x in module.di_list(d.get("elements")):
        part = module.di(x) or {}
        flags = str(part.get("flags", ""))
        if part.get("tag") not in PARTS or "DIFlagStaticMember" in flags:
            continue
        if "DIFlagVirtual" in flags:
            raise NoTypeInfo("the offset of a virtual base is not known")
        if "DIFlagBitField" in flags:
            raise NoTypeInfo("a bit-field has no bytes of its own")
        inner = ".".join(x for x in (name, str(part.get("name", ""))) if x)
        varies = variant or tag == "DW_TAG_union_type"
        yield from members(module, part.get("baseType"), at + int(part.get("offset", 0)) // 8, inner, varies)


def held(module: Module, ref: int | None, offset: int, size: int, alone: bool) -> Held | None:
    """The part of a structure of type ``ref`` that a register receives, from byte ``offset`` on.

    ``alone`` says that no other register has a part of it. None if members use every byte, or if the
    debug type does not say which bytes they use.
    """
    try:
        _, d = strip(module, ref)
        if (d or {}).get("tag") not in RECORDS or alone and sizeof(module, ref) > size:
            return None
        found = [m for m in members(module, ref) if m.offset < offset + size and offset < m.offset + m.size]
    except NoTypeInfo:
        return None
    if not found or any(m.offset < offset or m.offset + m.size > offset + size for m in found):
        return None
    out = Held(size, tuple(replace(m, offset=m.offset - offset) for m in found))
    return None if out.ranges == ((0, size),) else out


def only_a_pointer(fn: Function, name: str) -> bool:
    """Whether ``fn`` does nothing with the integer ``name`` but turn it into a pointer."""
    mention = re.compile(r"%" + re.escape(name) + r"(?![\w.$-])")
    uses = [ins for b in fn.blocks for ins in b.instrs if mention.search(ins.text)]
    return bool(uses) and all(ins.op == "inttoptr" for ins in uses)


def registers(module: Module, layout: Layout, fn: Function) -> Registers:
    """The registers of ``fn`` that hold structures with unused bytes or pointers that arrive as integers."""

    def one(ref: int | None, offset: int, ty: Type, alone: bool) -> Held | None:
        whole = ty[0] == "int" and ty[1] in (8, 16, 32, 64)
        return held(module, ref, offset, ty[1] // 8, alone) if whole else None

    params: tuple[Held | None, ...] = (None,) * len(fn.params)
    if any(".coerce" in (p.name or "") for p in fn.params):
        try:
            found = parameters(module, layout, fn)
            parts = [p.name if p.role == "part" else "" for p in found]
            rows = zip(found, parts, strict=True)
            params = tuple(one(p.type, p.offset, p.llvm.ty, parts.count(name) == 1) if name else None for p, name in rows)
        except (NoTypeInfo, IRSyntaxError):
            pass
    types = module.di_list((module.di((module.di(fn.dbg) or {}).get("type")) or {}).get("types"))
    pointers = frozenset(
        i
        for i, (p, spec) in enumerate(zip(fn.params, params, strict=True))
        if not spec and p.ty == ("int", 64) and (p.name or "").endswith(".coerce") and only_a_pointer(fn, p.name or "")
    )
    return Registers(params, one(types[0], 0, fn.ret, True) if types else None, pointers)
