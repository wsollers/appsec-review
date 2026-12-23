"""``printf`` formats: a list of pieces when the text is a constant, a parser in Lean when it is not."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from . import floats
from .llir import Value
from .mir import E, const
from .ssa import Refuse

if TYPE_CHECKING:
    from .translate import _Translator

DIRECTIVE = re.compile(rb"%([-+ #0]*)(\d+|\*)?(?:\.(\d+|\*)?)?(hh|h|ll|l|z|j|t)?([a-zA-Z%])")
#: The largest width or precision the C library accepts.
INT_MAX = 2**31 - 1


def _constant_text(tr: _Translator, e: E) -> bytes | None:
    data = tr.constant_data(e)
    if 0 not in data:
        return None
    text = [b for b in data[: data.index(0)] if isinstance(b, int) and b < 256]
    return bytes(text) if len(text) == data.index(0) else None


def _limit(tr: _Translator, v: Value) -> E:
    """What is left of the array member that ``v`` comes from."""
    return E("onat", "N?", (), tr.member_limit(v))


def pieces(tr: _Translator, v: Value, rest: list[Value], attrs: list[dict[str, Any]], dbg: int | None) -> E:
    """The format ``v`` with the arguments behind it."""
    if any("byval" in at for at in attrs):
        raise Refuse("format argument of the wrong type", detail="a structure")
    e = tr.val(v)
    text = _constant_text(tr, e)
    if text is None:
        passed = tuple(tr.val(x) for x in rest)
        if any(x.ty == "f64" for x in passed):
            floats.default_environment(tr)
        given = tuple(E("pass.ptr", "", (y, _limit(tr, x))) if y.ty == "p" else y for x, y in zip(rest, passed, strict=True))
        return tr.bind("format", "Libc.formatAt", "F", e, E("passed", "", given), _limit(tr, v), dbg=dbg)
    shown = text.decode("latin-1")
    parts: list[E] = []
    args = iter(rest)
    taken: list[Value] = []

    def lit(b: bytes) -> None:
        if b"%" in b and b != b"%":
            raise Refuse("format directive", detail=shown)
        if b:
            parts.append(E("fmt.lit", "", (), b))

    def take(kind: str) -> E:
        x = next(args, None)
        if x is None:
            raise Refuse("format string with too few arguments", detail=shown)
        y = tr.val(x)
        if y.ty != kind:
            raise Refuse("format argument of the wrong type", detail=shown)
        taken.append(x)
        return y

    def string() -> tuple[E, E]:
        e = take("p")
        return e, _limit(tr, taken[-1])

    pos = 0
    for m in DIRECTIVE.finditer(text):
        lit(text[pos : m.start()])
        pos = m.end()
        flags, wide, prec, size, conv = (g.decode() if g else "" for g in m.groups())
        dotted = b"." in m.group(0)
        ty = "i64" if size in ("l", "ll", "z", "j", "t") else "i32"
        if any(n.isdigit() and int(n) > INT_MAX for n in (wide, prec)):
            raise Refuse("format directive", detail=m.group(0).decode("latin-1"))
        if m.group(0) == b"%%":
            lit(b"%")
        elif conv == "s" and not flags and not wide and not size:
            if prec == "*":
                n = take("i32")
                parts.append(E("fmt.strPrec", "", (n, *string())))
            elif dotted:
                parts.append(E("fmt.strPrec", "", (const(int(prec or 0), "i32"), *string())))
            else:
                parts.append(E("fmt.str", "", string()))
        elif conv in "diuxX" and flags in ("", "0") and wide != "*" and not dotted and size not in ("h", "hh"):
            x = take(ty)
            parts.append(E(f"fmt.{'d' if conv in 'di' else conv}", "", (x,), (int(wide or 0), flags == "0")))
        elif conv == "c" and not flags and not wide and not dotted and not size:
            parts.append(E("fmt.chr", "", (take("i32"),)))
        elif conv in "efg" and flags in ("", "0") and "*" not in (wide, prec) and size in ("", "l"):
            floats.default_environment(tr)
            parts.append(E("fmt.num", "", (take("f64"),), (conv, int(prec or 0) if dotted else 6, int(wide or 0), flags == "0")))
        else:
            raise Refuse("format directive", detail=m.group(0).decode("latin-1"))
    if b"%" in text[pos:]:
        raise Refuse("format directive", detail=shown)
    lit(text[pos:])
    return E("fmts", "", tuple(parts))
