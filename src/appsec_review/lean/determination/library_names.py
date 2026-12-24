"""Whether a C++ symbol names only things of the standard library.

A description can say that a call runs no code of the program. For a template that is true only as long as its
arguments are the library's own, because the template calls their functions. The names are in the symbol, encoded as the
Itanium C++ ABI says. This reads the part of that encoding which such symbols need. Everything else, among it a type of
a function and a lambda, counts as code of the program.
"""
from __future__ import annotations

import re

_TOKEN = re.compile(
    r"(?P<name>[1-9][0-9]*)|(?P<std>S[tabsiod])|(?P<back>S[0-9A-Z]*_)|(?P<open>[NIJ])|(?P<close>E)"
    r"|(?P<plain>L[a-z]n?[0-9]+E|T[0-9A-Z]*_|A[0-9]*_|[CD][0-5]|D[pnisuha]|[PROKV]|[a-tv-z])|(?P<tag>B)(?=[1-9])")
_LIBRARY = frozenset({"__gnu_cxx", "__cxxabiv1"})


def only_library_names(symbol: str) -> bool:
    """False also for a symbol that this does not understand. A symbol of a C function has no types in it."""
    if not symbol.startswith("_Z"):
        return True
    # For each open part, whether it is a name in a namespace of the library. None while that is not known yet.
    parts: list[bool | None] = []
    at, before = 2, ""
    while at < len(symbol):
        if (found := _TOKEN.match(symbol, at)) is None:
            return False
        kind, text = str(found.lastgroup), found.group()
        at = found.end()
        if kind == "name":
            name = symbol[at:at + int(text)]
            at += len(name)
            if len(name) < int(text):
                return False
            if before == "tag":
                before = kind
                continue
            inside = bool(parts) and parts[-1] is not False
            if inside and parts[-1] is None:
                parts[-1] = inside = name in _LIBRARY
            if not inside and before != "std":
                return False
        elif kind in ("std", "back"):
            if parts and parts[-1] is None:
                parts[-1] = True
        elif kind == "open":
            parts.append(None if text == "N" else False)
        elif kind == "close":
            if not parts or parts.pop() is None:
                return False
        before = kind if kind != "std" or text == "St" else "back"
    return not parts
