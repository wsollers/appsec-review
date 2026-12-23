"""Throwing, catching and rethrowing C++ exceptions.

The compiled form of a handler is a landing pad, which receives the exception and a number that says
which handler was chosen, followed by calls into the C++ runtime. The runtime's side is in the
support library (``CxxModel.Exn``). A handler for one type of exception needs the choice itself,
which is not modeled yet, so only handlers for every exception (``catch (...)``) are translated.
"""

from __future__ import annotations

import re

from .llir import Function, Instr
from .ssa import Refuse

STD_TYPEINFO = re.compile(r"_ZTISt(\d+)(\w+)$")
BEGIN, RETHROW = "__cxa_begin_catch", "__cxa_rethrow"


def chosen(pad: Instr) -> int:
    """The number that a landing pad reports: 0 if it only cleans up, and else its handler's."""
    handlers = 0
    for kind, what in pad.info["clauses"]:
        if kind == "filter":
            raise Refuse("exception specification")
        if kind == "catch":
            handlers += 1
            if what.kind != "null":
                raise Refuse("typed exception handler", detail=str(what.data))
    return min(handlers, 1)


def thrown_type(symbol: str) -> str:
    """The name of a thrown class: as in C++ for a library class, else the symbol of its type information."""
    m = STD_TYPEINFO.match(symbol)
    return f"std::{m.group(2)}" if m and len(m.group(2)) == int(m.group(1)) else symbol


def check_rethrow(fn: Function) -> None:
    """``throw;`` in a function without a handler depends on what its callers are handling.

    A claim about such a function would speak only of callers that handle nothing."""
    names = {i.info["callee"].data for b in fn.blocks for i in b.instrs if i.op in ("call", "invoke")}
    if BEGIN not in names:
        raise Refuse("rethrow outside a handler")
