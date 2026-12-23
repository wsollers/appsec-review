"""What the source code says each pointer points to.

The compiler leaves no trace in its intermediate code when a pointer to an object becomes a pointer to
the part at the start of it: to a base class, to a member of a union, or to the first member of a
global. The debug information has the declared types on both sides of an assignment, a call or a
``return``, so such a conversion shows there.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from functools import cached_property
from typing import Any

from .llir import BasicBlock, Function, Instr, IRSyntaxError, Layout, Module, Type, Value
from .ssa import Graph, callee_name

QUALIFIERS = ("DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_restrict_type", "DW_TAG_atomic_type", "DW_TAG_typedef")
POINTERS = ("DW_TAG_pointer_type", "DW_TAG_reference_type", "DW_TAG_rvalue_reference_type")
OBJECTS = ("DW_TAG_class_type", "DW_TAG_structure_type", "DW_TAG_union_type")
#: The conversion that ``Pointees.convert`` marks.
HINT = "hint"


@dataclass(frozen=True)
class Declared:
    """A type from the debug information of one module. ``ref`` is None for ``void``."""

    module: Module
    ref: int | None

    @cached_property
    def node(self) -> dict[str, Any]:
        return self.module.di(self.ref) or {}

    @property
    def tag(self) -> str:
        return str(self.node.get("tag", ""))

    @cached_property
    def plain(self) -> Declared:
        """The type without names and qualifiers."""
        t = self
        while t.tag in QUALIFIERS:
            t = t.base
        return t

    @property
    def name(self) -> str:
        return str(self.node.get("name", ""))

    @property
    def base(self) -> Declared:
        ref = self.node.get("baseType")
        return Declared(self.module, ref if isinstance(ref, int) else None)

    @property
    def size(self) -> int:
        """In bytes, 0 if unknown."""
        t = self.plain
        return int(t.node.get("size", 0)) // 8

    @property
    def row(self) -> int:
        """Bytes of the innermost array of an array type, in which a pointer to an element can move."""
        sizes = [(self.module.di(ref) or {}).get("count") for ref in self.module.di_list(self.plain.node.get("elements"))]
        return self.base.size * sizes[-1] if sizes and isinstance(sizes[-1], int) and sizes[-1] > 0 else 0

    @property
    def is_object(self) -> bool:
        return self.plain.tag in OBJECTS

    @property
    def complete(self) -> bool:
        return "DIFlagFwdDecl" not in str(self.plain.node.get("flags", ""))

    @cached_property
    def identity(self) -> tuple[object, ...]:
        """Equal for the same type in different modules."""
        n = self.plain.node
        if "identifier" in n:
            return (n["identifier"],)
        return self.plain.tag, n.get("name"), self.module.location(self.plain.ref) if self.is_object else n.get("size")

    @property
    def pointee(self) -> Declared | None:
        t = self.plain
        return t.base.plain if t.tag in POINTERS else None

    @cached_property
    def parts(self) -> tuple[tuple[int, bool, Declared], ...]:
        """Offset, whether it is a base class, and type of every member of an object."""
        out = []
        for ref in self.module.di_list(self.plain.node.get("elements")):
            e = self.module.di(ref) or {}
            if e.get("tag") not in ("DW_TAG_member", "DW_TAG_inheritance") or "DIFlagStaticMember" in str(e.get("flags", "")):
                continue
            if "DIFlagVirtual" in str(e.get("flags", "")):
                continue
            base = e.get("baseType")
            part = Declared(self.module, base if isinstance(base, int) else None).plain
            out.append((int(e.get("offset", 0)) // 8, e["tag"] == "DW_TAG_inheritance", part))
        return tuple(out)


class Types:
    """The object types of a whole program."""

    def __init__(self, modules: Iterable[Module]) -> None:
        self.modules = list(modules)

    @cached_property
    def _objects(self) -> dict[tuple[object, ...], Declared]:
        """The complete description of every object type."""
        found: dict[tuple[object, ...], Declared] = {}
        for m in self.modules:
            for ref, text in m.meta.items():
                if "!DICompositeType(" in text and "DW_TAG_array_type" not in text and "DW_TAG_enum" not in text:
                    t = Declared(m, ref)
                    if t.is_object and t.complete:
                        found.setdefault(t.identity, t)
        return found

    def full(self, t: Declared | None) -> Declared | None:
        if t is None or not t.is_object or t.complete:
            return t
        return self._objects.get(t.identity, t)

    def size(self, t: Declared) -> int:
        full = self.full(t)
        return full.size if full is not None else 0

    def at(self, t: Declared, offset: int, size: int, kind: str) -> Declared | None:
        """The part of an object at an offset, of ``size`` bytes and the ``kind`` of a compiled type."""
        full = self.full(t)
        assert full is not None
        t = full.plain
        if offset == 0 and size == t.size and matches(t, kind):
            return t
        if t.tag == "DW_TAG_array_type":
            step = self.size(t.base)
            return self.at(t.base, offset % step, size, kind) if step else None
        if t.is_object:
            for start, _, part in t.parts:
                if start <= offset < start + max(self.size(part), 1):
                    found = self.at(part, offset - start, size, kind)
                    if found is not None:
                        return found
        return None

    def base_at(self, t: Declared, offset: int) -> tuple[int, Declared | None] | None:
        """The base class at an offset other than 0, with its usable size, which is 0 if unknown."""
        full = self.full(t)
        assert full is not None
        if full.is_object and not full.complete:
            return 0, None
        starts = [start for start, _, _ in full.parts]
        for start, base, part in full.parts if full.is_object else ():
            if base and start == offset > 0:
                return min([self.size(part), *(x - start for x in starts if x > start)]), self.full(part) or part
            if base and start < offset < start + self.size(part):
                return self.base_at(part, offset - start)
        return None

    def hidden(self, t: Declared, first: bool = False) -> Iterator[tuple[int, Declared]]:
        """Parts at the start of an object that need no address computation, with their usable size.

        These are base classes and members of a union, and with ``first`` every first member."""
        full = self.full(t)
        assert full is not None
        if first and full.plain.tag == "DW_TAG_array_type":
            yield from ((full.row, full.base.plain), *self.hidden(full.base, True))
            return
        if not full.is_object:
            return
        union = full.plain.tag == "DW_TAG_union_type"
        later = [start for start, _, _ in full.parts if start > 0]
        for start, base, part in full.parts:
            if start == 0 and (base or union or first):
                whole = self.full(part) or part
                size = min([whole.size, *later]) if base else whole.size
                yield size, whole
                for n, inner in self.hidden(whole, first):
                    yield min(n, size), inner

    @cached_property
    def _inside(self) -> set[tuple[object, ...]]:
        """Every object type that is a base class or a member of a union somewhere."""
        found = set()
        for t in self._objects.values():
            union = t.plain.tag == "DW_TAG_union_type"
            found |= {part.identity for _, base, part in t.parts if (base or union) and part.is_object}
        return found

    def can_be_part(self, t: Declared) -> bool:
        return t.identity in self._inside


def matches(t: Declared, kind: str) -> bool:
    """Whether a declared type compiles to a type of this kind."""
    if kind == "ptr":
        return t.tag in POINTERS
    if kind == "array":
        return t.tag == "DW_TAG_array_type"
    return t.is_object if kind in ("named", "struct") else not t.is_object


def empty(t: Declared) -> bool:
    return t.is_object and all(empty(part) for _, _, part in t.parts)


class Pointees:
    """The declared types behind the pointers of one function."""

    def __init__(self, types: Types, lay: Layout, fn: Function) -> None:
        self.types, self.lay, self.m, self.fn = types, lay, lay.m, fn
        self.variables: dict[str, Declared] = {}
        self.stored: dict[str, Declared] = {}
        for b in fn.blocks:
            for i in b.instrs:
                if callee_name(i) == "llvm.dbg.declare":
                    self.declare(i)
        names = {p.name for p in fn.params}
        for b in fn.blocks[:1]:
            for i in b.instrs:
                if i.op == "store" and i.args and i.args[0].kind == "local" and i.args[0].data in names:
                    slot = self.variables.get(i.args[1].data) if i.args[1].kind == "local" else None
                    if slot is not None and slot.pointee is not None:
                        self.stored.setdefault(i.args[0].data, slot.pointee)
        if self.result is not None:
            self.variables.setdefault("retval", self.result)
        self.defs: dict[str, Instr] = {}
        self.phis: dict[str, list[Value]] = {}

    def declare(self, i: Instr) -> None:
        texts = [str(v.data) for v in i.args or []]
        if len(texts) < 3 or texts[2].replace(" ", "") != "!DIExpression()":
            return
        name = re.search(r"%(?:\"([^\"]+)\"|([\w.$-]+))\s*$", texts[0])
        ref = re.search(r"!(\d+)\s*$", texts[1])
        node = self.m.di(int(ref[1])) if ref else None
        if name and node and isinstance(node.get("type"), int):
            self.variables.setdefault(name[1] or name[2], Declared(self.m, node["type"]))

    @cached_property
    def result(self) -> Declared | None:
        """The declared type of what the function returns."""
        d = self.m.di(self.fn.dbg) or {}
        kind = self.m.di(d.get("type")) if isinstance(d.get("type"), int) else None
        types = self.m.di_list(kind.get("types")) if kind and isinstance(kind.get("types"), int) else []
        return Declared(self.m, types[0]) if types and types[0] is not None else None

    def parameter(self, k: int) -> Declared | None:
        name = self.fn.params[k].name if k < len(self.fn.params) else None
        return self.stored.get(name or "") or self.variables.get(name or "")

    # -- marking conversions

    def convert(self, fn: Function) -> Function:
        """``fn`` with a mark at each store to a pointer variable, which would vanish with the variable."""
        blocks = []
        count = 0
        for b in fn.blocks:
            out = []
            for i in b.instrs:
                if i.op == "store" and i.args and i.args[0].ty == ("ptr",) and i.args[1].kind == "local":
                    slot = self.variables.get(i.args[1].data)
                    if slot is not None and slot.pointee is not None and i.args[0].kind in ("local", "global", "gep"):
                        count += 1
                        name = f"{i.args[1].data} as{count}"
                        info = {"type": slot.pointee}
                        out.append(Instr(HINT, i.text, name=name, ty=("ptr",), args=[i.args[0]], info=info, dbg=i.dbg))
                        i = replace(i, args=[Value("local", ("ptr",), name), i.args[1]])
                out.append(i)
            blocks.append(BasicBlock(b.name, out))
        return replace(fn, blocks=blocks)

    def use(self, g: Graph) -> None:
        for n in g.order:
            for phi in g.phis[n]:
                self.phis[phi.name] = [v for v in phi.incoming.values() if v is not None]
            for i in g.blocks[n].instrs:
                if i.name:
                    self.defs[i.name] = i

    # -- types of values

    def of(self, v: Value, seen: frozenset[str] = frozenset()) -> Declared | None:
        """What the pointer ``v`` points to, None if the debug information does not say."""
        if v.kind == "global":
            return self.variable(v.data)
        if v.kind == "gep":
            source, _, args = v.data
            return self.member(self.of(args[0], seen), source, args[1:])
        if v.kind != "local" or v.data in seen:
            return None
        name, seen = v.data, seen | {v.data}
        if name in self.phis:
            return self.common(self.phis[name], seen)
        i = self.defs.get(name)
        if i is None:
            return self.stored.get(name) or self.variables.get(name)
        a = i.args or []
        if i.op == HINT:
            return i.info["type"]
        if i.op == "alloca":
            return self.variables.get(name)
        if i.op == "getelementptr":
            return self.member(self.of(a[0], seen), i.info["source"], a[1:])
        if i.op == "load":
            at = self.of(a[0], seen)
            return at.pointee if at is not None else None
        if i.op == "select":
            return self.common(a[1:3], seen)
        return None

    def common(self, values: list[Value], seen: frozenset[str]) -> Declared | None:
        found: Declared | None = None
        for v in values:
            if v.kind in ("null", "undef", "poison") or (v.kind == "local" and v.data in seen):
                continue
            t = self.of(v, seen)
            if t is None or (found is not None and found.identity != t.identity):
                return None
            found = t
        return found

    def variable(self, symbol: str) -> Declared | None:
        text = self.m.globals_text.get(self.m.resolve(symbol), "")
        ref = re.search(r", !dbg !(\d+)", text)
        node = self.m.di(int(ref[1])) if ref else None
        node = self.m.di(node.get("var")) if node and isinstance(node.get("var"), int) else None
        return Declared(self.m, node["type"]).plain if node and isinstance(node.get("type"), int) else None

    def member(self, t: Declared | None, source: Type, index: list[Value]) -> Declared | None:
        if t is None:
            return None
        if source == ("int", 8) and len(index) == 1 and t.is_object:
            base = self.types.base_at(t, index[0].data) if index[0].kind == "int" else None
            return base[1] if base else None
        offset = 0
        ty: Type = source
        try:
            for k, v in enumerate(index):
                n = v.data if v.kind == "int" else 0
                if k == 0:
                    offset += n * self.lay.size(ty)
                    continue
                ty = self.m.expand(ty)
                if ty[0] == "struct":
                    offset += self.lay.fields(ty)[n]
                    ty = ty[2][n]
                else:
                    ty = ty[2]
                    offset += n * self.lay.size(ty)
            size = self.lay.size(ty)
        except IRSyntaxError:
            return None
        whole = self.types.size(t)
        return self.types.at(t, offset % whole, size, ty[0]) if whole else None
