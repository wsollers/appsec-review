"""What the source code says each pointer points to.

The compiler leaves no trace in its intermediate code when a pointer to an object becomes a pointer to
the part at the start of it: to a base class, to a member of a union, or to the first member of a
global. The debug information has the declared types on both sides of an assignment, a call or a
``return``, so such a conversion shows there. For a value without a variable, such as a temporary, the
type comes from the function that returned it or from other uses of the same compiled type.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field, replace
from functools import cache, cached_property
from typing import Any

from . import contracts
from .llir import BasicBlock, Function, Instr, IRSyntaxError, Layout, Module, Type, Value, unquote
from .pointers import RESULT, outside
from .ssa import Graph, callee_name

QUALIFIERS = ("DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_restrict_type", "DW_TAG_atomic_type", "DW_TAG_typedef")
POINTERS = ("DW_TAG_pointer_type", "DW_TAG_reference_type", "DW_TAG_rvalue_reference_type")
OBJECTS = ("DW_TAG_class_type", "DW_TAG_structure_type", "DW_TAG_union_type")
#: The conversion that ``Pointees.convert`` marks.
HINT = "hint"
NAME = r'%(?:"[^"]+"|[-\w$.]+)'
SLOT = re.compile(rf"  ({NAME}) = alloca ({NAME}),")
VARIABLE = re.compile(rf"metadata ptr ({NAME}), metadata !(\d+), metadata !DIExpression\(\)")
BY_VALUE = re.compile(rf"\b(?:sret|byval)\(({NAME})\)[^,()]*? ({NAME})(?=[,)])")
OWN_FIELD = re.compile(rf"getelementptr inbounds ({NAME}), ptr %this1,")
#: The compiler's names for what it loads to find a virtual function or base class. It names no other load.
VTABLE = re.compile(r"(?:vtable|vtt)\d*")
VIRTUAL = re.compile(r"vbase\.offset\d*")


@cache
def returns_memory(name: str) -> bool:
    """Whether a function of the C library returns the address of memory of its own.

    The debug information does not describe these functions. What they return has no base classes."""
    rule = None if name.startswith("_Z") else outside(name)
    return contracts.lookup(name) is not None or (
        rule is not None and any(s.dst == RESULT and s.op in ("new", "recall") for s in rule.steps)
    )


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

    @property
    def result(self) -> Declared | None:
        """What a function returns, None for ``void``."""
        kind = self.node.get("type")
        types = Declared(self.module, kind).node.get("types") if isinstance(kind, int) else None
        found = self.module.di_list(types) if isinstance(types, int) else []
        return Declared(self.module, found[0]) if found and found[0] is not None else None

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

    @cached_property
    def shared(self) -> tuple[Declared, ...]:
        """The virtual base classes, whose place only the running program knows."""
        found = [self.module.di(ref) or {} for ref in self.module.di_list(self.plain.node.get("elements"))]
        return tuple(
            Declared(self.module, e["baseType"]).plain
            for e in found
            if e.get("tag") == "DW_TAG_inheritance" and "DIFlagVirtual" in str(e.get("flags", ""))
        )


class Types:
    """The object types of a whole program."""

    def __init__(self, modules: Iterable[Module]) -> None:
        self.modules = list(modules)
        self._uses: dict[int, _Uses] = {}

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

    @cached_property
    def _functions(self) -> dict[str, Declared]:
        """The description of every function that has one and that other files can call."""
        found: dict[str, Declared] = {}
        for m in self.modules:
            for ref, text in m.meta.items():
                if text.startswith("!DISubprogram("):
                    name = re.search(r'linkageName: "([^"]+)"', text)
                    if name is None and "DISPFlagDefinition" in text and "DISPFlagLocalToUnit" not in text:
                        name = re.search(r'name: "([^"]+)"', text)
                    if name is not None:
                        found.setdefault(name[1], Declared(m, ref))
        return found

    def returned(self, m: Module, symbol: str) -> Declared | None:
        """What a function returns that ``m`` calls, None if nothing describes it."""
        symbol = m.resolve(symbol)
        if symbol in m.defines:
            ref = re.search(r"!dbg !(\d+)", m.defines[symbol][0])
            return Declared(m, int(ref[1])).result if ref else None
        found = self._functions.get(symbol)
        return found.result if found is not None else None

    def compiled(self, lay: Layout, ty: Type) -> Declared | None:
        """The declared type behind a compiled one, None if no code of the module shows it.

        Numbers, pointers and arrays have no parts that the compiled code hides, so ``void`` stands for them."""
        m = lay.m
        if ty[0] != "named":
            return Declared(m, None) if ty[0] in ("int", "float", "ptr", "array") else None
        if id(m) not in self._uses:
            self._uses[id(m)] = _Uses.of(m)
        uses = self._uses[id(m)]
        # A variable can also stand for a part of what is stored there, and a method reaches the fields of a
        # base class like its own, so the name and size must fit.
        for refs in (uses.variables, uses.methods):
            found = {t.identity: t for t in (Declared(m, ref).plain for ref in refs.get(ty[1], ()))}
            fit = [t for t in found.values() if named_like(t, ty[1]) and self.size(t) == lay.size(ty)]
            if len(fit) == 1:
                return fit[0]
        return None

    def pointed(self, t: Declared | None, offset: int = 0) -> Declared | None:
        """What a pointer points to that is ``t``, or is at an offset in an object ``t``."""
        if t is None:
            return None
        if t.plain.tag in POINTERS:
            return t.pointee
        field = self.at(t.plain, offset, 8, "ptr") if t.is_object else None
        return field.pointee if field is not None else None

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
            found |= {part.identity for part in t.shared}
        return found

    def can_be_part(self, t: Declared) -> bool:
        return t.identity in self._inside


@dataclass(frozen=True)
class _Uses:
    """The declared types that the code of one module shows for its compiled types."""

    variables: dict[str, dict[int, None]] = field(default_factory=dict)
    methods: dict[str, dict[int, None]] = field(default_factory=dict)

    @staticmethod
    def of(m: Module) -> _Uses:
        uses = _Uses()
        for lines in m.defines.values():
            slots = {name: ty for ty, name in BY_VALUE.findall(lines[0])}
            own: int | None = None
            for line in lines:
                if " = alloca %" in line and (slot := SLOT.match(line)):
                    slots[slot[1]] = slot[2]
                elif "@llvm.dbg.declare(" in line and (at := VARIABLE.search(line)):
                    ref = (m.di(int(at[2])) or {}).get("type") if at[1] in slots or at[1] == "%this.addr" else None
                    if isinstance(ref, int) and at[1] in slots:
                        uses.variables.setdefault(unquote(slots[at[1]]), {})[ref] = None
                    elif isinstance(ref, int):
                        this = Declared(m, ref).pointee
                        own = this.ref if this is not None else None
                elif own is not None and (at := OWN_FIELD.search(line)):
                    uses.methods.setdefault(unquote(at[1]), {})[own] = None
            head = re.search(r"!dbg !(\d+)", lines[0])
            result = Declared(m, int(head[1])).result if head else None
            for name in ("%retval", "%agg.result"):
                if name in slots and result is not None and result.ref is not None:
                    uses.variables.setdefault(unquote(slots[name]), {})[result.ref] = None
        return uses


def named_like(t: Declared, compiled: str) -> bool:
    """Whether a compiled type can be ``t`` by its name, which leaves out template arguments."""
    name = re.sub(r"\.\d+$", "", compiled.partition(".")[2]).rpartition("::")[2]
    return name == (t.name.partition("<")[0] or "anon")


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
        if self.result is not None:
            for name in ("retval", *(q.name for q in fn.params if q.name and "sret" in q.attrs)):
                self.variables.setdefault(name, self.result)
        self.defs: dict[str, Instr] = {}
        self.phis: dict[str, list[Value]] = {}
        names = {p.name for p in fn.params}
        for b in fn.blocks[:1]:
            self.defs = {i.name: i for i in b.instrs if i.name}
            for i in b.instrs:
                if i.op == "store" and i.args and i.args[0].kind == "local" and i.args[0].data in names:
                    slot = self.of(i.args[1])
                    if slot is not None and slot.pointee is not None:
                        self.stored.setdefault(i.args[0].data, slot.pointee)
        self.defs = {}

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
        return Declared(self.m, self.fn.dbg).result if self.fn.dbg is not None else None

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
            return self.member(self.owner(args[0], source, seen), source, args[1:])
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
            return self.variables.get(name) or self.types.compiled(self.lay, i.info["alloc"])
        if i.op == "getelementptr":
            return self.member(self.owner(a[0], i.info["source"], seen), i.info["source"], a[1:])
        if i.op == "load":
            if i.name and VTABLE.fullmatch(i.name):
                return Declared(self.m, None)
            at = self.of(a[0], seen)
            return at.pointee if at is not None else None
        if i.op == "select":
            return self.common(a[1:3], seen)
        if callee_name(i).startswith("llvm.threadlocal.address"):
            return self.of(a[0], seen)
        if i.op in ("call", "invoke"):
            result = self.types.returned(self.m, callee_name(i))
            return self.types.pointed(result) if result or not returns_memory(callee_name(i)) else Declared(self.m, None)
        if i.op == "extractvalue":
            return self.extracted(i)
        return None

    def owner(self, v: Value, source: Type, seen: frozenset[str]) -> Declared | None:
        """The type of the object that an address computation starts from."""
        return self.of(v, seen) or self.types.compiled(self.lay, source)

    def is_virtual_offset(self, v: Value) -> bool:
        """Whether ``v`` is where a virtual base class starts, which the compiler reads from the object."""
        i = self.defs.get(v.data) if v.kind == "local" else None
        if i is not None and i.op == "add":
            return any(self.is_virtual_offset(x) for x in i.args or [])
        return i is not None and i.op == "load" and i.name is not None and VIRTUAL.fullmatch(i.name) is not None

    def extracted(self, i: Instr) -> Declared | None:
        """What a pointer points to that came with others from a call."""
        v = (i.args or [Value("poison", ("void",))])[0]
        call = self.defs.get(v.data) if v.kind == "local" else None
        ty = self.m.expand(v.ty)
        index = i.info.get("index") or []
        if call is None or call.op not in ("call", "invoke") or ty[0] != "struct" or len(index) != 1:
            return None
        return self.types.pointed(self.types.returned(self.m, callee_name(call)), self.lay.fields(ty)[index[0]])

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
        g = self.m.global_var(self.m.resolve(symbol))
        if g is None:
            return None
        node = self.m.di(g.dbg) if g.dbg is not None else None
        node = self.m.di(node.get("var")) if node and isinstance(node.get("var"), int) else None
        if node and isinstance(node.get("type"), int):
            return Declared(self.m, node["type"]).plain
        return self.types.compiled(self.lay, g.ty)

    def member(self, t: Declared | None, source: Type, index: list[Value]) -> Declared | None:
        """What the address points to that an address computation from ``t`` gives."""
        if index[0].kind == "int" and index[0].data == 0 and len(index) == 1:
            return t
        if self.is_virtual_offset(index[0]):
            return None
        if source == ("int", 8) and t is not None and t.is_object:
            base = self.types.base_at(t, index[0].data) if index[0].kind == "int" else None
            return base[1] if base else Declared(self.m, None)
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
        whole = self.types.size(t) if t is not None else 0
        found = self.types.at(t, offset % whole, size, ty[0]) if t is not None and whole else None
        return found or self.types.compiled(self.lay, ty)
