"""What the pointers of generated inputs can refer to besides data: functions, stored callables and
virtual tables.

All of it is taken from the code and the debug types of the build. A function pointer only gets a
function of its own C++ type, because a call through another type is undefined. A ``std::function``
only gets a callable that the program itself stores in one. An object with virtual functions gets the
virtual table of its class. Nothing here says what a pointer of the real program can refer to: the
functions are test inputs, and the model decides what a call to each of them does.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from copy import copy
from dataclasses import dataclass, replace
from functools import cached_property
from itertools import islice
from typing import Any

from appsec_review.lean.extract.debuginfo import source_type, strip
from appsec_review.lean.extract.indirect import NO_BODY, leads_to
from appsec_review.lean.extract.inventory import Places
from appsec_review.lean.extract.library import Library
from appsec_review.lean.extract.llir import Module, unquote
from appsec_review.lean.extract.ssa import Refuse
from appsec_review.lean.extract.statics import GlobalData
from appsec_review.lean.extract.translate import Translated

#: How many functions of one type, callables of one signature or classes behind one pointer are used.
LIMIT = 4
SYMBOL = re.compile(r'@(?:"[^"]+"|[\w.$-]+)')
CALLEE = re.compile(r'\b(?:call|invoke)\b[^@]*@(?:"[^"]+"|[\w.$-]+)\(')
MANAGER = re.compile(r"(_ZNSt17_Function_handlerI.*)10_M_managerERSt9_Any_dataRKS[0-9A-Z]*_St18_Manager_operation")


@dataclass(frozen=True)
class Handler:
    """The two functions behind a ``std::function`` that holds one kind of callable."""

    manager: str
    invoker: str
    #: The unit whose debug information describes the callable, and its type there.
    unit: str
    functor: int | None
    #: Whether the callable has its own allocation, which the manager then releases.
    on_heap: bool


class Pointees:
    """Looks up functions and classes of one build for the unit whose functions run.

    The answers don't depend on what the contract of ``library`` names, except through ``naming``.
    """

    def __init__(self, library: Library) -> None:
        self.library = replace(library, given=lambda _: (), tables={}, closed={})
        self.project = library.project
        self._places: dict[str, Places] = {}
        self._types: dict[str, dict[str, list[str]]] = {}
        self._functions: dict[tuple[str, str], tuple[str, ...]] = {}
        self._stored: dict[tuple[str, str], tuple[Handler, ...]] = {}
        self._named: frozenset[str] = frozenset()
        self._derived: dict[int, dict[int, list[int]]] = {}
        self._usable: dict[str, bool] = {}
        #: Whether anyone asked for a function, a callable or a class.
        self.asked = False

    def naming(self, names: Iterable[str]) -> Pointees:
        """The same, for a function whose contract names what its callbacks can be. Where a named
        function fits, every one that fits is used and no other."""
        out = copy(self)
        out._named, out.asked = frozenset(names), False
        return out

    # -- functions

    def type_text(self, unit: str, ref: int | None) -> str:
        module = self.project.units[unit].module
        return source_type(module, ref, self._places.setdefault(unit, Places(module)).scope)

    def functions(self, unit: str, home: str, ref: int | None) -> tuple[str, ...]:
        """Functions that a pointer to the function type ``ref`` of unit ``home`` can hold in ``unit``."""
        self.asked = True
        key = (unit, self.type_text(home, ref))
        if named := tuple(n for n in sorted(self._named) if self._has_type(n, key[1]) and self.usable(unit, n)):
            return named
        if key not in self._functions:
            ranked = []
            for other in (unit, *(u for u in sorted(self.project.units) if u != unit)):
                for symbol in self._of_type(other).get(key[1], ()):
                    name = self.project.statics.place(other, symbol).name
                    # Without a use of its address, only the unit itself is searched.
                    if name in self.taken or other == unit:
                        ranked.append((name not in self.taken, other != unit, name))
            names = dict.fromkeys(name for *_, name in sorted(ranked))
            self._functions[key] = tuple(islice((n for n in names if self.usable(unit, n)), LIMIT))
        return self._functions[key]

    def usable(self, unit: str, name: str) -> bool:
        """Whether the native build can name the function and the model can run it to the end.

        One that uses variables cannot: a case only sets those of the function it is for."""
        home, symbol = self.project.statics.home(name)
        if name != symbol and home != unit:
            return False
        if name not in self._usable:
            target = self.library.targets[name]
            entry = leads_to(self.library, name, target) if target.signature else None
            good = entry is not None and bool(entry.contract)
            if entry is not None and entry.key:
                called = [self.library.translated(k) for k in self.library.direct(entry.key)]
                good = all(isinstance(t, Translated) and not t.externals and not t.state for t in called)
            self._usable[name] = good
        return self._usable[name]

    def _has_type(self, name: str, text: str) -> bool:
        home, symbol = self.project.statics.home(name)
        return home in self.project.units and symbol in self._of_type(home).get(text, ())

    def _of_type(self, unit: str) -> dict[str, list[str]]:
        """The functions a unit defines, by C++ type. Functions called on an object are left out."""
        if unit not in self._types:
            module, out = self.project.units[unit].module, {}
            texts: dict[int | None, str] = {}
            for symbol in sorted(module.defines):
                sub = subprogram(module, symbol)
                spec = module.di((sub or {}).get("specification")) or sub
                if sub is None or spec is None:
                    continue
                owner = module.di(spec.get("scope")) or {}
                if owner.get("tag_") == "DICompositeType" and "DIFlagStaticMember" not in str(spec.get("flags", "")):
                    continue
                ref = sub.get("type")
                if ref not in texts:
                    texts[ref] = self.type_text(unit, ref)
                out.setdefault(texts[ref], []).append(symbol)
            self._types[unit] = out
        return self._types[unit]

    @cached_property
    def taken(self) -> set[str]:
        """Every function whose address the program uses, other than in a virtual table."""
        out: set[str] = set()
        for unit in sorted(self.project.units):
            m = self.project.units[unit].module
            used: set[str] = set()
            for lines in m.defines.values():
                for line in lines[1:]:
                    if "@" in line:
                        used.update(SYMBOL.findall(CALLEE.sub("", line)))
            for name, text in m.globals_text.items():
                if not name.startswith(("_ZTV", "_ZTT", "llvm.")):
                    used.update(SYMBOL.findall(text))
            for symbol in {unquote(x) for x in used}:
                if symbol in m.defines or (symbol in m.declares and not symbol.startswith("llvm.")):
                    out.add(self.project.statics.place(unit, symbol).name)
        return out

    # -- std::function

    def stored(self, unit: str, home: str, signature: int | None) -> tuple[Handler, ...]:
        """Callables for a ``std::function`` with a call type of unit ``home``. Without one, any fits."""
        self.asked = True
        key = (unit, "" if signature is None else self.type_text(home, signature))
        if key not in self._stored:
            found = []
            for manager, invoker, where, text, functor in self._handlers(unit):
                if key[1] not in ("", text) or not (self.usable(unit, manager) and self.usable(unit, invoker)):
                    continue
                keys = [k for n in (manager, invoker) if (k := self._key(n))]
                heap = any(c in ("_ZdlPv", "_ZdlPvm") for c in self.library.contracts(keys[0])) if keys else False
                size = sum(len(self.library.direct(k)) for k in keys)
                found.append((size, manager, Handler(manager, invoker, where, functor, heap)))
            self._stored[key] = tuple(h for *_, h in sorted(found, key=lambda x: x[:2]))
        fitting = self._stored[key]
        if named := tuple(h for h in fitting if {h.manager, h.invoker} & self._named):
            return named
        # Both ways of storing a callable matter, so neither may crowd out the other.
        local, heap = ([h for h in fitting if h.on_heap is x][: LIMIT // 2] for x in (False, True))
        return (*local, *heap)

    def _key(self, name: str) -> tuple[str, str] | None:
        target = self.library.targets[name]
        return self.project.find(target.unit, target.symbol)

    def _handlers(self, unit: str) -> Iterator[tuple[str, str, str, str, int | None]]:
        seen = set()
        for other in (unit, *(u for u in sorted(self.project.units) if u != unit)):
            module = self.project.units[other].module
            for symbol in sorted(module.defines):
                m = MANAGER.fullmatch(symbol)
                if m is None:
                    continue
                invoker = next((s for s in sorted(module.defines) if s.startswith(m.group(1) + "9_M_invoke")), None)
                name = self.project.statics.place(other, symbol).name
                sub = subprogram(module, symbol) or {}
                spec = module.di(sub.get("specification")) or sub
                owner = module.di(spec.get("scope")) or {}
                types = {str(x.get("name")): x.get("type") for x in template_types(module, owner)}
                if invoker is None or name in seen or not {"_Signature", "_Functor"} <= types.keys():
                    continue
                seen.add(name)
                call = self.project.statics.place(other, invoker).name
                yield name, call, other, self.type_text(other, types["_Signature"]), types["_Functor"]

    # -- virtual tables

    def vtable(self, d: dict[str, Any]) -> str | None:
        """The virtual table of a class, if the build defines it and every function in it has a body."""
        self.asked = True
        tag = str(d.get("identifier", ""))
        if not tag.startswith("_ZTS"):
            return None  # A class without a name outside its unit.
        name = "_ZTV" + tag.removeprefix("_ZTS")
        statics = self.project.statics
        home, symbol = statics.home(name)
        if not home or symbol != name or not self.project.units[home].module.defines_global(name):
            return None
        try:
            statics.place(home, name)
            found = next((x for x in statics.reach(name) if x.name == name), None)
        except Refuse:
            return None
        if not isinstance(found, GlobalData):
            return None
        return None if any(isinstance(x, tuple) and x[0].name in NO_BODY for x in found.data) else name

    def concrete(self, module: Module, ref: int | None) -> tuple[int, ...]:
        """The classes that an object can have where the code expects the class ``ref``: that class if it
        can be created, or else classes that start with it."""
        self.asked = True
        ref, d = strip(module, ref)
        if ref is None or d is None:
            return ()
        if self.vtable(d):
            return (ref,)
        out, todo, seen = [], [ref], {ref}
        while todo:
            for sub in self._subclasses(module).get(todo.pop(0), ()):
                if sub not in seen:
                    seen.add(sub)
                    todo.append(sub)
                    if self.vtable(module.di(sub) or {}):
                        out.append(sub)
        return tuple(sorted(out, key=lambda x: (str((module.di(x) or {}).get("name")), x))[:LIMIT])

    def _subclasses(self, module: Module) -> dict[int, list[int]]:
        if id(module) not in self._derived:
            out: dict[int, list[int]] = {}
            for ref, text in module.meta.items():
                if "DW_TAG_inheritance" in text:
                    d = module.di(ref) or {}
                    base, _ = strip(module, d.get("baseType"))
                    if base is not None and not d.get("offset") and "DIFlagVirtual" not in str(d.get("flags", "")):
                        out.setdefault(base, []).append(d["scope"])
            self._derived[id(module)] = out
        return self._derived[id(module)]


def subprogram(module: Module, symbol: str) -> dict[str, Any] | None:
    """The debug record of a function that the module defines."""
    m = re.search(r"!dbg !(\d+)", module.defines[symbol][0])
    return module.di(int(m.group(1))) if m else None


def template_types(module: Module, d: dict[str, Any]) -> list[dict[str, Any]]:
    found = [module.di(x) or {} for x in module.di_list(d.get("templateParams"))]
    return [x for x in found if x.get("tag_") == "DITemplateTypeParameter"]


def is_polymorphic(module: Module, d: dict[str, Any] | None) -> bool:
    """Whether objects of a class start with a pointer to a virtual table."""
    if not d or d.get("tag") not in ("DW_TAG_structure_type", "DW_TAG_class_type"):
        return False
    for ref in module.di_list(d.get("elements")):
        e = module.di(ref) or {}
        if e.get("tag") == "DW_TAG_member" and str(e.get("name", "")).startswith("_vptr"):
            return True
        if e.get("tag") == "DW_TAG_inheritance" and is_polymorphic(module, strip(module, e.get("baseType"))[1]):
            return True
    return False
