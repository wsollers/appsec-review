"""Throwing, catching and rethrowing C++ exceptions.

The compiled form of a handler is a landing pad, which receives the exception and a number that says
which handler was chosen, followed by calls into the C++ runtime. The runtime's side is in the
support library (``CxxModel.Exn``).

Two things depend on the exception that arrives: which handler takes it, and which destructor runs
when the last handler ends. A model therefore lists the program's own classes that it, or anything
it calls, throws. Library classes are known to the support library, and any other class is ``stuck``.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any

from .llir import Function, Instr, Value
from .mir import E, const, var
from .ssa import Refuse
from .statics import GlobalData, Statics

if TYPE_CHECKING:
    from .translate import Project, Refused, Translated, _Translator

STD_TYPEINFO = re.compile(r"_ZTISt(\d+)(\w+)$")
BEGIN, END, RETHROW, THROW = "__cxa_begin_catch", "__cxa_end_catch", "__cxa_rethrow", "__cxa_throw"
SELECT = "Exn.select"

#: The library's exception classes and the class each one is derived from. ``CxxModel.Exn.libraryBases`` has the same.
LIBRARY_CLASSES: dict[str, str | None] = {
    "std::exception": None,
    **dict.fromkeys(
        ("std::bad_alloc", "std::bad_cast", "std::bad_exception", "std::bad_function_call", "std::bad_optional_access",
         "std::bad_typeid", "std::bad_variant_access", "std::bad_weak_ptr", "std::logic_error", "std::runtime_error"),
        "std::exception",
    ),
    "std::bad_array_new_length": "std::bad_alloc",
    **dict.fromkeys(
        ("std::domain_error", "std::invalid_argument", "std::length_error", "std::out_of_range"), "std::logic_error"
    ),
    **dict.fromkeys(("std::overflow_error", "std::range_error", "std::underflow_error"), "std::runtime_error"),
}

#: Constants of the C++ library that a rule names, so that no generated text does.
RULE_CONSTANTS = {
    "Exn.runtimeError": ("_ZTVSt13runtime_error", "_ZNSs4_Rep20_S_empty_rep_storageE"),
    "Exn.dropRuntimeError": ("_ZTVSt13runtime_error",),
    # Also stands for ``Exn.outOfRangeStr``.
    "Exn.outOfRange": ("_ZTVSt11logic_error", "_ZTVSt12out_of_range", "_ZNSs4_Rep20_S_empty_rep_storageE"),
    "Exn.dropOutOfRange": ("_ZTVSt11logic_error",),
}

_KIND = "_ZTVN10__cxxabiv1{}E"
#: The class of a typeinfo object says what it describes.
NO_BASE = {_KIND.format("17__class_type_info"), _KIND.format("16__enum_type_info")}
ONE_BASE = _KIND.format("20__si_class_type_info")


@dataclass(frozen=True)
class Thrown:
    """A class of the program, or another type that is no library class, whose objects are thrown."""

    name: str
    #: Everything it is derived from, nearest first, or None if a handler for a base can't be decided.
    bases: tuple[str, ...] | None
    #: The destructor's address and its body. Empty and None if there is none.
    destructor: str = ""
    body: tuple[str, str] | None = None


def thrown_type(symbol: str) -> str:
    """The name of a thrown class: as in C++ for a library class, else the symbol of its type information."""
    m = STD_TYPEINFO.match(symbol)
    return f"std::{m.group(2)}" if m and len(m.group(2)) == int(m.group(1)) else symbol


def bases(statics: Statics, unit: str, typeinfo: str) -> tuple[str, ...] | None:
    """The bases of a type, from its type information. None if some of them are not known.

    Only a single, public and ordinary base can be followed. The object of such a base has the
    address of the whole object."""
    if re.match(r"_ZTI(?:[a-zPM]|D[a-z])", typeinfo):
        return ()  # A number or a pointer.
    out: list[str] = []
    at = statics.place(unit, typeinfo).name
    while True:
        name = thrown_type(at.split("@")[0])
        if name in LIBRARY_CLASSES:
            while (up := LIBRARY_CLASSES[name]) is not None:
                out.append(up)
                name = up
            return tuple(out)
        known = statics.known.get(at)
        kind = known.data[0] if isinstance(known, GlobalData) and known.data else None
        if not isinstance(kind, tuple):
            return None
        if kind[0].name in NO_BASE:
            return tuple(out)
        base = known.data[16] if isinstance(known, GlobalData) and len(known.data) == 24 else None
        if kind[0].name != ONE_BASE or not isinstance(base, tuple):
            return None
        at = base[0].name
        out.append(thrown_type(at.split("@")[0]))


def describe(project: Project, unit: str, typeinfo: str, destructor: Value) -> Thrown | None:
    """What a handler has to know about the type that is thrown, or None for a library class."""
    name = thrown_type(typeinfo)
    if name in LIBRARY_CLASSES:
        return None
    found = Thrown(name, bases(project.statics, unit, typeinfo))
    if destructor.kind != "global":
        return found
    body = project.find(unit, destructor.data)
    if body is not None and body not in project.cycles.open:
        project.callee(*body)  # A handler elsewhere may need its model.
    return replace(found, destructor=project.statics.place(unit, destructor.data).name, body=body)


def merge(into: dict[str, Thrown], more: Iterable[Thrown]) -> None:
    for x in more:
        old = into.get(x.name, x)
        if old.bases != x.bases:
            old = replace(old, bases=None)
        if x.destructor and (not old.destructor or (x.body or ()) < (old.body or ())):
            old = replace(old, destructor=x.destructor, body=x.body)
        into[x.name] = old


def settle(functions: Iterable[Translated], done: Mapping[tuple[str, str], Translated | Refused]) -> None:
    """Finish the functions of one call cycle: each can throw what any of them throws.

    A function that ends handlers also calls the destructors of the classes that can arrive. A
    destructor without a model is left out, and a handler that has to run it is ``stuck``."""
    functions = list(functions)
    together: dict[str, Thrown] = {}
    for t in functions:
        merge(together, t.thrown.values())
    for t in functions:
        t.thrown = dict(together)
        if END not in t.contracts:
            continue
        for _, x in sorted(together.items()):
            model: Any = done.get(x.body) if x.body else None
            program = getattr(model, "program", None)
            if x.body is None or program is None or program.ret != "u" or [ty for _, ty in program.params] != ["p"]:
                continue
            t.releases[x.destructor] = x.body
            if x.body not in t.callees:
                t.callees.append(x.body)


def type_ids(fn: Function) -> dict[str | None, int]:
    """The number of each handled type in a function. None stands for ``catch (...)``."""
    out: dict[str | None, int] = {}
    for b in fn.blocks:
        for i in b.instrs:
            for kind, what in i.info["clauses"] if i.op == "landingpad" else ():
                if kind == "catch":
                    out.setdefault(None if what.kind == "null" else str(what.data), len(out) + 1)
    return out


def selector(t: _Translator, pad: Instr, exn: str) -> E:
    """The number that a landing pad reports: that of the handler which takes the exception, or 0 to clean up."""
    clauses = pad.info["clauses"]
    if any(kind == "filter" for kind, _ in clauses):
        raise Refuse("exception specification")
    types = [None if what.kind == "null" else str(what.data) for kind, what in clauses if kind == "catch"]
    ids = type_ids(t.fn)
    if types[:1] in ([], [None]):
        return const(ids[None] if types else 0, "i32")
    handlers = []
    for x in types:
        if x is not None and re.match(r"_ZTI(?:[PMAF]|Dn)", x):
            raise Refuse("exception handler for a pointer", detail=x)
        handlers.append(f"({'none' if x is None else f'some {chr(34)}{thrown_type(x)}{chr(34)}'}, {ids[x]})")
    cleanup = "true" if ("cleanup", None) in clauses else "false"
    if SELECT not in t.out.handling:
        t.out.handling.append(SELECT)
    raw = [E("raw", "raw", (), text) for text in (f"[{', '.join(handlers)}]", cleanup, "classes'")]
    return t.bind("selected", SELECT, "i32", var(exn, "p"), *raw, dbg=pad.dbg)


def check_rethrow(fn: Function) -> None:
    """``throw;`` in a function without a handler depends on what its callers are handling.

    A claim about such a function would speak only of callers that handle nothing."""
    names = {i.info["callee"].data for b in fn.blocks for i in b.instrs if i.op in ("call", "invoke")}
    if BEGIN not in names:
        raise Refuse("rethrow outside a handler")
