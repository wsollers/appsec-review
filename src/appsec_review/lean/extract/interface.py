"""The data that a function is written for: its parameters, its result and the variables that it uses.

A condition about a function reads this data, so it says something else as soon as a type or the place of
a member differs, even if the compiled body of the function is the same.

Pointers are followed once. What an object holds by value counts in full, and a pointer inside it only
with the name of its type. File names and line numbers never count, nor do the names of parameters:
the compiled code and the conditions know them by position.

One unit often only declares a type or variable that another one defines. ``UnitInterface`` therefore
refers to them by name, and ``Layouts`` looks the names up in the whole program.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from functools import cached_property

from .llir import Module, unquote
from .pointees import OBJECTS, POINTERS, QUALIFIERS, Declared

ENUMERATION = "DW_TAG_enumeration_type"
#: A text constant, which can contain anything, or the name of a global.
SYMBOL = re.compile(r'c"[^"]*"|(@(?:"[^"]*"|[-\w$.]+))')
#: What starts a global that another unit defines.
ELSEWHERE = re.compile(r"(?:\w+ )*(?:external|extern_weak) ")
DESCRIBED = re.compile(r"!dbg !(\d+)")
MARKS = dict(zip(POINTERS, ("*", "&", "&&"), strict=True))
#: How deep the name of a type can nest. Only a broken description goes further.
DEPTH = 40

#: A digest, and the names of the types and variables that have to be looked up to complete it.
Part = tuple[str, frozenset[str]]


@dataclass(frozen=True)
class Member:
    """A member or base class of an object, or a name of an enumeration, which has a ``value``."""

    name: str
    #: None for a virtual base class, whose place only the running program knows.
    bit_offset: int | None
    #: 0 if this unit does not know it.
    bits: int
    type: str
    #: The object or enumeration that it holds by value, also in an array.
    inner: Declared | None
    base: bool = False
    value: int | None = None


@dataclass(frozen=True)
class Shape:
    """How an object or an enumeration is laid out. One that is only declared has no members."""

    kind: str
    bits: int
    complete: bool
    members: tuple[Member, ...]


@dataclass(frozen=True)
class Datum:
    """A parameter, the result or a variable. ``type`` is None if this unit does not describe it."""

    role: str
    name: str
    type: str | None
    #: The object or enumeration that it is or points to, also in an array.
    inner: Declared | None = None


def element(t: Declared) -> Declared:
    """What an array holds in the end, or the type itself."""
    t = t.plain
    while t.tag == "DW_TAG_array_type":
        t = t.base.plain
    return t


def has_shape(t: Declared) -> bool:
    return t.tag in OBJECTS or t.tag == ENUMERATION


def packed(value: object) -> str:
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()


class UnitInterface:
    """The interfaces of the functions of one unit. ``scope`` gives a qualified name such as ``ns::Class::``."""

    def __init__(self, module: Module, scope: Callable[[object], str]) -> None:
        self.m = module
        self.scope = scope
        #: What this unit says about the types and variables that others can use, as far as something asked for it.
        self.known: dict[str, Part] = {}
        self._spelled: dict[int | None, str] = {}
        self._reached: dict[str, tuple[str, ...]] = {}

    # types

    @cached_property
    def _is_c(self) -> bool:
        unit = next((text for text in self.m.meta.values() if "!DICompileUnit(" in text), "")
        return re.search(r"\blanguage: DW_LANG_C\d*\b", unit) is not None

    def known_as(self, t: Declared) -> str | None:
        """The name of a type in the whole program, None if only this unit can use it.

        C has no such names, so a C type gets the one that C++ code gives it."""
        n = t.node
        if "identifier" in n:
            return str(n["identifier"])
        name = str(n.get("name", ""))
        return f"_ZTS{len(name.encode())}{name}" if name and "scope" not in n and self._is_c else None

    def spelled(self, t: Declared, depth: int = 0) -> str:
        """The name of a type without qualifiers, with what it stands for in place of every other name for a type."""
        if t.ref not in self._spelled:
            self._spelled[t.ref] = self._spell(t, depth) if depth <= DEPTH else "..."
        return self._spelled[t.ref]

    def _spell(self, t: Declared, depth: int) -> str:
        m, alias = self.m, None
        while t.tag in QUALIFIERS:
            alias = t if t.tag == "DW_TAG_typedef" else alias
            t = t.base
        n = t.node
        if not n:
            return "void"
        if n["tag_"] == "DIBasicType":
            return t.name
        if n["tag_"] == "DISubroutineType":
            result, *given = m.di_list(n.get("types")) or [None]
            shown = [self.spelled(Declared(m, x), depth + 1) if x is not None else "..." for x in given]
            return f"{self.spelled(Declared(m, result), depth + 1)} ({', '.join(shown)})"
        if n["tag_"] == "DICompositeType" and t.tag != "DW_TAG_array_type":
            if not n.get("name") and alias is not None:
                return self.scope(alias.node.get("scope")) + alias.name
            return self.scope(t.ref).removesuffix("::")
        inner = self.spelled(t.base, depth + 1)
        if t.tag == "DW_TAG_array_type":
            counts = [(m.di(x) or {}).get("count") for x in m.di_list(n.get("elements"))]
            own = "".join(f"[{x if isinstance(x, int) and x >= 0 else ''}]" for x in counts)
            start = len(re.sub(r"(?:\[\d*\])+$", "", inner))
            return inner[:start] + own + inner[start:]
        if t.tag == "DW_TAG_ptr_to_member_type":
            owner = n.get("extraData")
            return f"{inner} {self.spelled(Declared(m, owner), depth + 1) if isinstance(owner, int) else ''}::*"
        mark = MARKS.get(t.tag)
        if mark is None:
            return f"{inner} {t.name or t.tag}"
        if t.base.plain.node.get("tag_") == "DISubroutineType":
            result, _, rest = inner.partition(" (")
            return f"{result} ({mark})({rest}"
        return f"{inner}{'' if inner.endswith(('*', '&')) else ' '}{mark}"

    def shape(self, t: Declared) -> Shape:
        """The layout of an object or enumeration as far as this unit knows it."""
        m, n = self.m, t.node
        rows = [m.di(ref) or {} for ref in m.di_list(n.get("elements"))]
        if t.tag == ENUMERATION:
            names = [Member(str(e.get("name", "")), None, 0, "", None, value=int(e.get("value", 0))) for e in rows]
            return Shape("enumeration", int(n.get("size", 0)), t.complete, tuple(names) if t.complete else ())
        kind = "union" if t.tag == "DW_TAG_union_type" else "object"
        if not t.complete:
            return Shape(kind, 0, False, ())
        members = []
        for e in rows:
            flags, base = str(e.get("flags", "")), e.get("tag") == "DW_TAG_inheritance"
            if "DIFlagStaticMember" in flags or not (base or e.get("tag") == "DW_TAG_member"):
                continue
            ref = e.get("baseType")
            part = Declared(m, ref if isinstance(ref, int) else None)
            inner = element(part)
            members.append(Member(
                str(e.get("name", "")), None if base and "DIFlagVirtual" in flags else int(e.get("offset", 0)),
                int(e.get("size", 0)) or 8 * part.size, self.spelled(part), inner if has_shape(inner) else None, base,
            ))  # fmt: skip
        return Shape(kind, int(n.get("size", 0)), True, tuple(members))

    def content(self, t: Declared) -> tuple[str, frozenset[str]]:
        """A text that stands for an object or enumeration with all that it holds by value."""
        name = self.known_as(t)
        if name is None:
            return self._content(t)
        if name not in self.known and t.complete:
            self.known[name] = "", frozenset()
            self.known[name] = self._content(t)
        return name, frozenset({name})

    def _content(self, t: Declared) -> tuple[str, frozenset[str]]:
        shape, uses, rows = self.shape(t), frozenset[str](), []
        for x in shape.members:
            inner, more = self.content(x.inner) if x.inner is not None else ("", frozenset[str]())
            uses |= more
            # The size of a base class is in its own description, if only another unit has that.
            rows.append([x.name, x.bit_offset, None if x.base else x.bits, x.type, x.base, x.value, inner])
        return packed([shape.kind, shape.bits, shape.complete, rows]), uses

    # variables

    def _names(self, name: str) -> tuple[str, ...]:
        """The globals in the initial value of a global."""
        if name not in self._reached:
            found = {unquote(s) for s in SYMBOL.findall(self.m.globals_text[name]) if s} - {name}
            self._reached[name] = tuple(sorted(found & self.m.globals_text.keys()))
        return self._reached[name]

    def _changes(self, name: str) -> bool:
        return re.match(r"[^{\"@]*?\bglobal\b", self.m.globals_text[name]) is not None

    def _is_own(self, name: str) -> bool:
        return self.m.globals_text[name].startswith(("internal ", "private "))

    def used(self, names: Iterable[str]) -> list[str]:
        """The variables among some globals and in their initial values, and what only other units define."""
        todo = [name for name in names if name in self.m.globals_text]
        seen = set(todo)
        while todo:
            new = set(self._names(todo.pop())) - seen
            seen |= new
            todo += new
        return sorted(name for name in seen if self._changes(name) or ELSEWHERE.match(self.m.globals_text[name]))

    def variable(self, name: str) -> Datum:
        ref = DESCRIBED.search(self.m.globals_text[name])
        node = self.m.di((self.m.di(int(ref[1])) or {}).get("var")) if ref else None
        kind = (node or {}).get("type")
        return self.datum("variable", name, Declared(self.m, kind)) if isinstance(kind, int) else Datum("variable", name, None)

    def _all(self, used: Iterable[str]) -> tuple[list[object], frozenset[str]]:
        """What this unit knows about its own variables, and the names of the others."""
        used = list(used)
        own = [self.text(self.variable(name)) for name in used if self._is_own(name)]
        others = frozenset(f"variable {name}" for name in used if not self._is_own(name))
        return [row for row, _ in own], others.union(*(uses for _, uses in own))

    def describe_variables(self) -> None:
        """Add what this unit says about every variable that others can use, and about constants that lead to one."""
        for name, text in self.m.globals_text.items():
            if self._is_own(name) or ELSEWHERE.match(text) or name.startswith("llvm."):
                continue
            if self._changes(name):
                row, uses = self.text(self.variable(name))
                self.known[f"variable {name}"] = packed(row), uses
            elif used := self.used([name]):
                rows, uses = self._all(used)
                self.known[f"variable {name}"] = packed(rows), uses

    # functions

    def datum(self, role: str, name: str, t: Declared) -> Datum:
        """A parameter, result or variable of a type, with one pointer followed."""
        inner = element(t)
        if inner.tag in POINTERS:
            inner = element(inner.base)
        return Datum(role, name, self.spelled(t), inner if has_shape(inner) else None)

    def signature(self, symbol: str) -> tuple[Datum, ...] | None:
        """The parameters in the order of the source and the result, None if nothing describes the function."""
        ref = DESCRIBED.search(self.m.defines[symbol][0])
        kind = (self.m.di(int(ref[1])) or {}).get("type") if ref else None
        if not isinstance(kind, int):
            return None
        result, *given = self.m.di_list((self.m.di(kind) or {}).get("types")) or [None]
        rows = [
            self.datum("parameter", "", Declared(self.m, x)) if x is not None else Datum("parameter", "", "...")
            for x in given
        ]
        return (*rows, self.datum("result", "", Declared(self.m, result)))

    def text(self, x: Datum) -> tuple[list[object], frozenset[str]]:
        inner, uses = self.content(x.inner) if x.inner is not None else ("", frozenset[str]())
        return [x.role, x.name, x.type, inner], uses

    def function(self, symbol: str, names: Iterable[str]) -> Part | None:
        """What a condition can depend on, for a function whose code has these ``names`` of globals."""
        signature = self.signature(symbol)
        if signature is None:
            return None
        rows = [self.text(x) for x in signature]
        variables, uses = self._all(self.used(names))
        return packed([[row for row, _ in rows], variables]), uses.union(*(more for _, more in rows))


class Layouts:
    """What all units together say about the types and variables that more than one unit can use.

    If units disagree about one, every version counts."""

    def __init__(self, units: Iterable[Mapping[str, Part]]) -> None:
        self._parts: dict[str, set[Part]] = {}
        for known in units:
            for name, part in known.items():
                self._parts.setdefault(name, set()).add(part)
        self._whole: dict[str, str] = {}

    def whole(self, name: str) -> str:
        """The digest of a type or variable with everything it needs, or a text that says that no unit has it."""
        if name not in self._whole:
            self._whole[name] = "itself"
            versions = sorted(self.complete(part) for part in self._parts.get(name, ()))
            self._whole[name] = packed(versions) if versions else "only declared"
        return self._whole[name]

    def complete(self, part: Part) -> str:
        own, uses = part
        return packed([own, [[name, self.whole(name)] for name in sorted(uses)]])
