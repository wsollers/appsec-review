"""``float`` and ``double`` in the comparison: input values, and when two results are the same.

A value travels as its bit pattern. A NaN of the model has no bits, because the ones a processor
gives it are not promised, so it equals every NaN of the native run.
"""

from __future__ import annotations

import math
import random
import re
import struct
from collections.abc import Sequence

from appsec_review.lean.extract.llir import Function, Type

#: C++ name, width and letter of a returned register.
TYPES: dict[Type, tuple[str, int, str]] = {("float", "double"): ("double", 64, "d"), ("float", "float"): ("float", 32, "f")}
FORMAT = {32: ("<f", 23), 64: ("<d", 52)}
_LITERAL = re.compile(r"\b(?:double|float) (0x[0-9A-F]{16}|-?\d+\.\d+e[+-]\d+)|, (0x[0-9A-F]{16}|-?\d+\.\d+e[+-]\d+)")
#: Where whole numbers stop fitting an integer type, or stop being exact.
_LIMITS = (2.0**7, 2.0**8, 2.0**15, 2.0**16, 2.0**24, 2.0**31, 2.0**32, 2.0**53, 2.0**63, 2.0**64)


def bits(value: float, width: int) -> int:
    """The pattern of ``value``, rounded to ``width`` bits. A value too large becomes an infinity."""
    try:
        return int.from_bytes(struct.pack(FORMAT[width][0], value), "little")
    except OverflowError:
        return bits(math.copysign(math.inf, value), width)


def is_nan(pattern: int, width: int) -> bool:
    fraction = FORMAT[width][1]
    exponent = (1 << (width - 1 - fraction)) - 1
    return (pattern >> fraction) & exponent == exponent and pattern & ((1 << fraction) - 1) != 0


def constants(functions: Sequence[Function]) -> list[float]:
    """Numbers the code compares or computes with, each with its two neighbours."""
    found: set[float] = set()
    for fn in functions:
        for line in fn.lines:
            for m in _LITERAL.finditer(line.split(", !dbg")[0]):
                text = m[1] or m[2]
                value = struct.unpack(">d", bytes.fromhex(text[2:]))[0] if text.startswith("0x") else float(text)
                if math.isfinite(value):
                    found |= {value, math.nextafter(value, math.inf), math.nextafter(value, -math.inf)}
    return sorted(found)


def value(rng: random.Random, width: int, friendly: bool, known: Sequence[float]) -> int:
    """The pattern of one input. ``friendly`` inputs are mostly numbers a caller would pass."""
    fraction = FORMAT[width][1]
    top = 1 << (width - 1)
    exponents = ((top >> fraction) - 1) << fraction
    r = rng.random()
    if known and r < 0.3:
        return bits(rng.choice(known), width)
    if r < 0.45:
        return bits(rng.choice((0.0, -0.0, 1.0, -1.0, 0.5, -0.5, 1.5, 2.5, 0.1, 100.0, 1e6, 1e15)), width)
    if r < (0.9 if friendly else 0.6):
        return bits(rng.uniform(-1, 1) * 10.0 ** rng.randint(-3, 7), width)
    if r < 0.95:
        limit = rng.choice(_LIMITS)
        near = bits(limit, width) + rng.choice((-1, 0, 1))
        return near | rng.choice((0, top))
    sign = rng.choice((0, top))
    special = (exponents, exponents | 1 << (fraction - 1), exponents | 1, exponents - 1, 1, (1 << fraction) - 1, 1 << fraction)
    return sign | rng.choice((*special, rng.randrange(top)))


def nan_bytes(data: str, at: int) -> int:
    """How many bytes the model's NaN at byte ``at`` takes, or 0 if a whole one does not start there."""
    first = data[2 * at : 2 * at + 2]
    if first not in ("n4", "n8"):
        return 0
    size = int(first[1])
    return size if data[2 * at + 2 : 2 * (at + size)] == "nn" * (size - 1) else 0
