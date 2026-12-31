"""``float`` and ``double``: constants, arithmetic, comparisons and conversions.

The Lean side is ``CxxModel/Float.lean`` and ``CxxModel/FloatOps.lean``. A value is a bit pattern,
or a NaN whose bits LLVM leaves open. Whatever is not listed here is refused: other formats,
vectors, options that let the compiler ignore NaNs or reorder operations, and library mathematics.
"""

from __future__ import annotations

import math
import re
import struct
from typing import TYPE_CHECKING

from .llir import Instr, IRSyntaxError, Type, Value, type_text
from .mir import E, const, mk, width
from .ssa import Refuse

if TYPE_CHECKING:
    from .translate import _Translator

#: LLVM type to the type of the model language.
TYPES: dict[Type, str] = {("float", "float"): "f32", ("float", "double"): "f64"}
FRACTION = {"f32": 23, "f64": 52}

ARITHMETIC = {"fadd": "fadd", "fsub": "fsub", "fmul": "fmul", "fdiv": "fdiv"}
#: Predicate to (operation, operands swapped, result negated). The negated ones hold for a NaN.
COMPARE = {
    "oeq": ("feq", False, False),
    "ogt": ("flt", True, False),
    "oge": ("fle", True, False),
    "olt": ("flt", False, False),
    "ole": ("fle", False, False),
    "ord": ("ford", False, False),
    "une": ("feq", False, True),
    "ule": ("flt", True, True),
    "ult": ("fle", True, True),
    "uge": ("flt", False, True),
    "ugt": ("fle", False, True),
    "uno": ("ford", False, True),
}
INTRINSIC = re.compile(r"llvm\.(fabs|is\.fpclass|fmuladd|fma)\.f(32|64)$")
#: Function attributes under which the compiled code may differ from IEEE 754 in the default environment.
LOOSE = re.compile(
    r'strictfp$|"(?:no-(?:nans|infs|signed-zeros)|unsafe|approx-func)-fp-math"="true"$'
    r'|"denormal-fp-math(?:-f32)?"="(?!ieee,ieee"|ieee")'
)
NAN_CLASSES = 0b11


def is_float(ty: Type | None) -> bool:
    return ty is not None and ty[0] == "float"


def bits(v: Value) -> int:
    """The bit pattern of a constant. The text form always spells a ``double``, also for ``float``."""
    if v.ty not in TYPES:
        raise Refuse("floating point", detail=type_text(v.ty))
    text = str(v.data)
    if re.fullmatch(r"0x[0-9A-Fa-f]{1,16}", text):
        b = int(text, 16)
    elif re.fullmatch(r"-?\d+\.\d+(?:e[+-]\d+)?", text):
        b = int.from_bytes(struct.pack("<d", float(text)), "little")
    else:
        raise IRSyntaxError(f"floating-point constant {text!r}")
    if TYPES[v.ty] == "f64":
        return b
    sign, exponent, fraction = b >> 63, b >> 52 & 0x7FF, b & (1 << 52) - 1
    if exponent == 0x7FF:
        short = 0xFF << 23 | fraction >> 29
        exact = not fraction & (1 << 29) - 1
    else:
        value = struct.unpack("<d", (b & (1 << 63) - 1).to_bytes(8, "little"))[0]
        try:
            raw = struct.pack("<f", value)
        except OverflowError:
            raw = struct.pack("<f", math.inf)
        short = int.from_bytes(raw, "little")
        exact = struct.unpack("<f", raw)[0] == value
    if not exact:
        raise IRSyntaxError(f"{text} is not a float")
    return sign << 31 | short


def constant(v: Value) -> E:
    b = bits(v)
    return E("const", TYPES[v.ty], (), b)


def default_environment(tr: _Translator) -> None:
    """The model rounds to nearest and keeps subnormals. Note that a function relies on it."""
    for word in sorted(tr.m.function_attributes(tr.fn.name)):
        if LOOSE.match(word):
            raise Refuse("floating point", detail=f"compiled with {word}")
    tr.out.rounds = True


def instruction(tr: _Translator, ins: Instr) -> bool:
    """Translate an instruction on floating-point values. False if it is not one."""
    op, a = ins.op, ins.args or []
    if op == "bitcast" and (is_float(ins.ty) or is_float(a[0].ty)):
        x = tr.val(a[0])
        assert ins.ty
        t = tr.scalar(ins.ty)
        if t == x.ty:
            tr.define(ins, x)
        elif t[0] == "f" and x.ty == "i" + t[1:]:
            tr.define(ins, mk("fbits", t, x))
        elif x.ty[0] == "f" and t == "i" + x.ty[1:]:
            tr.env[ins.name or ""] = tr.bind(ins.name or "x", "fpBits", t, x, dbg=ins.dbg)
        else:
            raise Refuse("bitcast")
        return True
    if op not in ("fadd", "fsub", "fmul", "fdiv", "frem", "fneg", "fcmp") and op not in CASTS:
        return False
    assert ins.ty
    if ins.flags:
        raise Refuse("floating point", detail=f"{op} with {', '.join(sorted(ins.flags))}")
    if any(v.ty[0] == "vector" for v in a):
        raise Refuse("vector instruction")
    xs = [tr.val(v) for v in a]
    t = tr.scalar(ins.ty)
    if op == "fneg":
        tr.define(ins, mk("fneg", t, *xs))
        return True
    default_environment(tr)
    if op == "fcmp":
        tr.define(ins, compare(ins.info["pred"], *xs))
    elif op in ARITHMETIC:
        tr.define(ins, mk(ARITHMETIC[op], t, *xs))
    elif op in ("fpext", "fptrunc"):
        tr.define(ins, mk("fcast", t, *xs))
    elif op in ("sitofp", "uitofp"):
        x = mk("b2i", "i1", xs[0]) if xs[0].ty == "b" else xs[0]
        tr.define(ins, mk("fofS" if op == "sitofp" else "fofU", t, x))
    elif op in ("fptosi", "fptoui") and t != "b":
        name = "fpToSigned" if op == "fptosi" else "fpToUnsigned"
        tr.env[ins.name or ""] = tr.bind(ins.name or "x", name, t, E("nat", "N", (), width(t)), *xs, dbg=ins.dbg)
    else:
        raise Refuse("floating point", detail=op)
    return True


CASTS = {"fpext", "fptrunc", "fptosi", "fptoui", "sitofp", "uitofp"}


def compare(pred: str, x: E, y: E) -> E:
    if pred in ("true", "false"):
        return const(int(pred == "true"), "b")
    if pred in ("one", "ueq"):
        r = E("or", "b", (E("flt", "b", (x, y)), E("flt", "b", (y, x))))
        return r if pred == "one" else mk("not", "b", r)
    if pred not in COMPARE:
        raise Refuse(f"comparison {pred}")
    op, swap, negate = COMPARE[pred]
    r = E(op, "b", (y, x) if swap else (x, y))
    return mk("not", "b", r) if negate else r


def intrinsic(tr: _Translator, name: str, ins: Instr) -> bool:
    """Translate a compiler operation on floating-point values. False if it is not one of ours."""
    m = INTRINSIC.match(name)
    if not m:
        return False
    assert ins.args is not None
    if m[1] == "is.fpclass":
        mask = ins.args[1].data
        if mask & NAN_CLASSES not in (0, NAN_CLASSES):
            raise Refuse("floating point", detail="a test that tells quiet and signaling NaNs apart")
        tr.define(ins, E("fclass", "b", (E("nat", "N", (), mask), tr.val(ins.args[0]))))
        return True
    t = f"f{m[2]}"
    xs = [tr.val(v) for v in ins.args]
    if m[1] == "fabs":
        tr.define(ins, mk("fabs", t, *xs))
        return True
    default_environment(tr)
    if m[1] == "fma":
        tr.define(ins, mk("fma", t, *xs))
    else:
        tr.env[ins.name or ""] = tr.bind(ins.name or "x", "fpMulAdd", t, *xs, dbg=ins.dbg)
    return True
