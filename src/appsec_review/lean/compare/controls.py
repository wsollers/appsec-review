"""Deliberately wrong translation rules, used to check that the comparison notices a wrong model."""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Iterator, Mapping
from dataclasses import dataclass

from appsec_review.lean.extract.leanprint import OPS, PURE, Printer

W = "CxxModel.Wrong."


@dataclass(frozen=True)
class Control:
    """Replace the rule ``rule`` of table ``table`` with ``wrong``."""

    name: str
    table: str
    rule: str
    wrong: str


BOUNDARY = {"ult", "ule", "slt", "sle"}
#: In order of preference; a function gets the first few that change its text.
CONTROLS = (
    Control("a comparison allows equality", "pure", "ult", PURE["ule"]),
    Control("a signed comparison allows equality", "pure", "slt", PURE["sle"]),
    Control("a comparison excludes equality", "pure", "ule", PURE["ult"]),
    Control("a signed comparison excludes equality", "pure", "sle", PURE["slt"]),
    Control("a call nested 2 deep returns at once", "ops", "nested", "2"),
    Control("a handler is passed over", "ops", "Exn.beginCatch", W + "passedOver"),
    Control("a handler never ends", "ops", "Exn.endCatch", W + "neverEnds"),
    Control("a handler for a type takes no exception", "ops", "Exn.select", W + "takesNone"),
    Control("a handler for a type takes every exception", "ops", "Exn.select", W + "takesAny"),
    Control("a handler for a type ignores derived classes", "ops", "Exn.select", W + "takesExact"),
    Control("a handler throws something else", "ops", "Exn.rethrow", W + "rethrowOther"),
    Control("an exception has another type", "ops", "Exn.raise", W + "raiseOther"),
    Control("an exception keeps its text", "ops", "Exn.dropRuntimeError", W + "kept"),
    Control("equality is negated", "pure", "eq", PURE["ne"]),
    Control("inequality is negated", "pure", "ne", PURE["eq"]),
    Control("a loaded value is off by one", "ops", "loadInt", W + "loadIntPlusOne"),
    Control("a stored value is off by one", "ops", "storeInt", W + "storeIntPlusOne"),
    Control("a store is dropped", "ops", "storeInt", W + "storeIntDropped"),
    Control("addition subtracts", "pure", "add", PURE["sub"]),
    Control("subtraction adds", "pure", "sub", PURE["add"]),
    Control("an element address is one byte off", "ops", "ptrIndex", W + "ptrIndexPlusOne"),
    Control("a byte address is one off", "ops", "ptrAdd", W + "ptrAddPlusOne"),
    Control("signed addition is off by one", "ops", "addS", W + "addOffByOne"),
    Control("signed subtraction is off by one", "ops", "subS", W + "subOffByOne"),
    Control("signed addition wraps silently", "ops", "addS", W + "addWraps"),
    Control("signed subtraction wraps silently", "ops", "subS", W + "subWraps"),
    Control("signed multiplication wraps silently", "ops", "mulS", W + "mulWraps"),
    Control("multiplication adds", "pure", "mul", PURE["add"]),
    Control("a copy is one byte short", "ops", "Libc.memcpy", W + "copyLess"),
    Control("a fill is one byte short", "ops", "Libc.memset", W + "fillLess"),
    Control("a pointer comparison is negated", "ops", "ptrEq", W + "ptrEqNegated"),
    Control("a string is one byte longer", "ops", "Libc.strlen", W + "strlenPlusOne"),
    Control("a null check is negated", "pure", "isnull", "(!(Ptr.isNull {0}))"),
    Control("sign extension fills with zeros", "pure", "sext", PURE["zext"]),
    Control("zero extension copies the sign", "pure", "zext", PURE["sext"]),
    Control("exclusive or becomes or", "pure", "xor", PURE["or"]),
    Control("a right shift goes left", "pure", "lshr", PURE["shl"]),
    Control("a boolean is negated", "pure", "not", "{0}"),
    Control("a true flag becomes zero", "pure", "b2i", "(b2i {w} (!{0}))"),
    Control("a stored pointer is dropped", "ops", "storePtr", W + "storePtrDropped"),
    Control("a loaded pointer is one byte off", "ops", "loadPtr", W + "loadPtrPlusOne"),
    Control("a string keeps its storage", "ops", "StdString.dtor", W + "kept"),
    Control("storage is not freed", "ops", "Libc.free", W + "kept"),
    Control("storage is not deleted", "ops", "Libc.opDelete", W + "deleteKept"),
    Control("sized storage is not deleted", "ops", "Libc.opDeleteSized", W + "deleteSizedKept"),
    Control("a call is left out", "ops", "call", "nothing"),
    Control("a constant address is eight bytes off", "pure", "address", "(Ptr.loc (.glob {0}) ({1} + 8))"),
    Control("a function address is one byte off", "pure", "function", "(Ptr.loc (.code {0}) 1)"),
)


class _Table(Mapping[str, str]):
    """A rule table that counts lookups and can answer one of them with a wrong rule."""

    def __init__(self, table: Mapping[str, str], rule: str = "", wrong: str = "", at: int | None = None) -> None:
        self.table, self.rule, self.wrong, self.at = table, rule, wrong, at
        self.count: Counter[str] = Counter()

    def __getitem__(self, key: str) -> str:
        n = self.count[key]
        self.count[key] += 1
        if key == self.rule and self.at in (None, n):
            return self.wrong
        return self.table[key]

    def get(self, key: str, default: str | None = None) -> str:  # type: ignore[override]
        n = self.count[key]
        self.count[key] += 1
        if key == self.rule and self.at in (None, n):
            return self.wrong
        return self.table.get(key, default or key)

    def __iter__(self) -> Iterator[str]:
        return iter(self.table)

    def __len__(self) -> int:
        return len(self.table)


def counting_printer() -> Printer:
    return Printer(_Table(OPS), _Table(PURE))


def printer_for(control: Control, at: int | None) -> Printer:
    """``at`` picks one use of the rule; None replaces every use."""
    ops = control.table == "ops"
    wrong = (control.rule, control.wrong, at)
    return Printer(_Table(OPS, *wrong) if ops else _Table(OPS), _Table(PURE) if ops else _Table(PURE, *wrong))


def choose(counted: Printer, count: int) -> list[tuple[str, Printer]]:
    """Wrong models for a function: each comparison on its own, then other rules everywhere.

    Boundary comparisons are what findings are about, so they get at least half of ``count``.
    """
    ops, pure = counted.ops, counted.pure
    assert isinstance(ops, _Table) and isinstance(pure, _Table)
    if count < 1:
        return []
    single: list[tuple[str, Printer]] = []
    every: list[tuple[str, Printer]] = []
    for c in CONTROLS:
        uses = (ops if c.table == "ops" else pure).count[c.rule]
        if c.rule in BOUNDARY:
            single += [(f"{c.name}, use {k + 1} of {uses}", printer_for(c, k)) for k in range(uses)]
        elif uses:
            every.append((c.name, printer_for(c, None)))
    room = max(count - len(every), math.ceil(count / 2))
    step = max(1, math.ceil(len(single) / room))
    chosen = single[::step][:room]
    return [*chosen, *every[: count - len(chosen)]]
