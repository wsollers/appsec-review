"""Deliberately wrong translation rules, used to check that the comparison notices a wrong model."""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Iterator, Mapping
from dataclasses import dataclass

from appsec_review.lean.extract.leanprint import OPS, PURE, LeanModule, Printer, argument_type, lean_type
from appsec_review.lean.extract.translate import Translated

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
    Control("a call through a null pointer does nothing", "ops", "ext.through", W + "throughNull"),
    Control("a call through a pointer is left out", "ops", "ext.through", W + "throughNothing"),
    Control("a call through a pointer passes other arguments", "ops", "ext.through", W + "throughShifted"),
    Control("a call nested 2 deep returns at once", "ops", "nested", "2"),
    Control("a handler is passed over", "ops", "Exn.beginCatch", W + "passedOver"),
    Control("a handler never ends", "ops", "Exn.endCatch", W + "neverEnds"),
    Control("a handler for a type takes no exception", "ops", "Exn.select", W + "takesNone"),
    Control("a handler for a type takes every exception", "ops", "Exn.select", W + "takesAny"),
    Control("a handler for a type ignores derived classes", "ops", "Exn.select", W + "takesExact"),
    Control("a handler throws something else", "ops", "Exn.rethrow", W + "rethrowOther"),
    Control("an exception has another type", "ops", "Exn.raise", W + "raiseOther"),
    Control("an exception keeps its text", "ops", "Exn.dropRuntimeError", W + "kept"),
    Control("a range error keeps its text", "ops", "Exn.dropOutOfRange", W + "kept"),
    Control("a range error has another text", "ops", "Exn.outOfRange", W + "outOfRangeEmpty"),
    Control("a range error has a shorter text", "ops", "Exn.outOfRangeStr", W + "outOfRangeShort"),
    Control("equality is negated", "pure", "eq", PURE["ne"]),
    Control("inequality is negated", "pure", "ne", PURE["eq"]),
    Control("a loaded value is off by one", "ops", "loadInt", W + "loadIntPlusOne"),
    Control("a stored value is off by one", "ops", "storeInt", W + "storeIntPlusOne"),
    Control("a structure changes in a register", "ops", "loadHeld", W + "loadHeldPlusOne"),
    Control("a member without a value gets one in a register", "ops", "loadHeld", W + "loadHeldSet"),
    Control("an unused byte gets a value in a register", "ops", "loadHeld", W + "loadHeldFilled"),
    Control("a store is dropped", "ops", "storeInt", W + "storeIntDropped"),
    Control("a first-use variable is never set up", "ops", "Libc.guardAcquire", W + "guardAcquireNever"),
    Control("a first-use variable counts as set up", "ops", "Libc.guardTest", W + "guardTestDone"),
    Control("a first-use variable is not marked as set up", "ops", "Libc.guardRelease", W + "guardReleaseDropped"),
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
    Control("a count of leading zeros is one too high", "ops", "ctlzC", W + "ctlzPlusOne"),
    Control("a count of trailing zeros is one too high", "ops", "cttzC", W + "cttzPlusOne"),
    Control("an absolute value keeps its sign", "ops", "absC", W + "absNothing"),
    Control("a structure passed by value is not copied", "ops", "copyParam", W + "copyParamNot"),
    Control("a copy is one byte short", "ops", "Libc.memcpy", W + "copyLess"),
    Control("a fill is one byte short", "ops", "Libc.memset", W + "fillLess"),
    Control("a pointer comparison is negated", "ops", "ptrEq", W + "ptrEqNegated"),
    Control("a string is one byte longer", "ops", "Libc.strlen", W + "strlenPlusOne"),
    Control("one character too many is added to a text", "ops", "Libc.strncat", W + "strncatPlusOne"),
    Control("a comparison of texts ignores its limit", "ops", "Libc.strncmp", W + "strncmpWhole"),
    Control("a digit is not alphanumeric", "ops", "Libc.isalnum", W + "isalnumLetters"),
    Control("a capital letter stays one", "ops", "Libc.tolower", W + "tolowerNot"),
    Control("a number in a text loses its sign", "ops", "Libc.atoi", W + "atoiPositive"),
    Control("a null check is negated", "pure", "isnull", "(!(Ptr.isNull {0}))"),
    Control("sign extension fills with zeros", "pure", "sext", PURE["zext"]),
    Control("zero extension copies the sign", "pure", "zext", PURE["sext"]),
    Control("exclusive or becomes or", "pure", "xor", PURE["or"]),
    Control("a right shift goes left", "pure", "lshr", PURE["shl"]),
    Control("a boolean is negated", "pure", "not", "{0}"),
    Control("a number compares by its bits", "pure", "feq", "({0} == {1})"),
    Control("a comparison of numbers allows equality", "pure", "flt", PURE["fle"]),
    Control("a comparison of numbers excludes equality", "pure", "fle", PURE["flt"]),
    Control("a check for NaN is left out", "pure", "ford", "true"),
    Control("a check of a number's kind is negated", "pure", "fclass", "(!(Fp.isClass {0} {1}))"),
    Control("a sum is cut off instead of rounded", "pure", "fadd", f"({W}towardZero {PURE['fadd']})"),
    Control("a difference adds", "pure", "fsub", PURE["fadd"]),
    Control("a product divides", "pure", "fmul", PURE["fdiv"]),
    Control("a multiply-add subtracts", "ops", "fpMulAdd", W + "fpMulSub"),
    Control("a converted number is cut off instead of rounded", "pure", "fcast", f"({W}towardZero {PURE['fcast']})"),
    Control("a quotient multiplies", "pure", "fdiv", PURE["fmul"]),
    Control("a sign change is left out", "pure", "fneg", "{0}"),
    Control("a sign is kept", "pure", "fabs", "{0}"),
    Control("a signed number converts as an unsigned one", "pure", "fofS", PURE["fofU"]),
    Control("an unsigned number converts as a signed one", "pure", "fofU", PURE["fofS"]),
    Control("a conversion to an integer is off by one", "ops", "fpToSigned", W + "fpToSignedPlusOne"),
    Control("a conversion to an unsigned integer is off by one", "ops", "fpToUnsigned", W + "fpToUnsignedPlusOne"),
    Control("a conversion to an integer wraps", "ops", "fpToSigned", W + "fpToSignedWraps"),
    Control("a conversion to an unsigned integer wraps", "ops", "fpToUnsigned", W + "fpToUnsignedWraps"),
    Control("a stored number is negated", "ops", "storeFp", W + "storeFpNegated"),
    Control("a loaded number is negated", "ops", "loadFp", W + "loadFpNegated"),
    Control("printed text is cut off one character early", "ops", "Libc.snprintf", W + "printLess"),
    Control("printed text gets another character", "ops", "Libc.sprintf", W + "printMore"),
    Control("converted text starts with a space", "ops", "StdString.toText", W + "toTextSpaced"),
    Control("a true flag becomes zero", "pure", "b2i", "(b2i {w} (!{0}))"),
    Control("a stored pointer is dropped", "ops", "storePtr", W + "storePtrDropped"),
    Control("a loaded pointer is one byte off", "ops", "loadPtr", W + "loadPtrPlusOne"),
    Control("the next node of a tree is at most one step up", "ops", "StdTree.increment", W + "incrementOnce"),
    Control("the previous node of a tree is at most one step up", "ops", "StdTree.decrement", W + "decrementOnce"),
    Control("a new node leaves the root of its tree red", "ops", "StdTree.insertAndRebalance", W + "insertRed"),
    Control("a removed node leaves its tree with a wrong last node", "ops", "StdTree.rebalanceForErase", W + "eraseLast"),
    Control("a view of a text is one character longer", "ops", "StdString.view", W + "viewMore"),
    Control("a string keeps its storage", "ops", "StdString.dtor", W + "kept"),
    Control("storage is not freed", "ops", "Libc.free", W + "kept"),
    Control("storage is not deleted", "ops", "Libc.opDelete", W + "deleteKept"),
    Control("sized storage is not deleted", "ops", "Libc.opDeleteSized", W + "deleteSizedKept"),
    Control("a call is left out", "ops", "call", "nothing"),
    Control("a call that returns something is left out", "ops", "call.result", "nothing"),
    Control("the answer of outside code is off by one", "ops", "ext", f"({W}answerPlusOne ext)"),
    Control("what outside code writes is lost", "ops", "ext", f"({W}answerWithoutWrites ext)"),
    Control("outside code gets a changed argument", "ops", "ext", f"({W}argumentPlusOne ext)"),
    Control("a constant address is eight bytes off", "pure", "address", "(Ptr.loc (.glob {0}) ({1} + 8))"),
    Control("a function address is one byte off", "pure", "function", "(Ptr.loc (.code {0}) 1)"),
)

#: The ones about functions outside the model.
OUTSIDE = frozenset(c.name for c in CONTROLS if c.rule == "ext")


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

    Boundary comparisons are what findings are about, so they get at least half of ``count``. The wrong
    ways to treat code outside the model come next, because no other wrong model shows that it is compared.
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
    every.sort(key=lambda row: row[0] not in OUTSIDE)
    room = max(count - len(every), math.ceil(count / 2))
    step = max(1, math.ceil(len(single) / room))
    chosen = single[::step][:room]
    return [*chosen, *every[: count - len(chosen)]]


def wrong_outcomes(t: Translated, right: LeanModule) -> list[tuple[str, LeanModule]]:
    """Wrong models for a function whose text has no rule to replace, such as one that returns its argument.

    They run the right model and then change what it returns, or an object that it was given.
    """
    params = t.program.params
    pointers = [name for name, ty in params if ty == "p"]
    wrong = []
    if t.program.ret != "u":
        wrong.append(("the result is another one", "OtherResult", f"{W}otherResult"))
    if pointers:
        wrong.append(("an object changes as well", "OtherObject", f"{W}otherObject [{', '.join(pointers)}]"))
    binders = " (ext : Ext)" * right.needs_ext + " (fuel : Nat)" * right.needs_fuel
    binders += "".join(f" ({name} : {lean_type(ty)})" for name, ty in params)
    run = " ".join([f"{right.name}.run", *["ext"] * right.needs_ext, *["fuel"] * right.needs_fuel, *(n for n, _ in params)])
    out = []
    for title, suffix, change in wrong:
        name = f"{right.name}.{suffix}"
        text = "\n".join([
            "import CxxModel", "import CxxModel.Wrong", f"import {right.name}", "", f"namespace {name}", "open CxxModel", "",
            f"def run{binders} : M {argument_type(t.program.ret)} := {change} ({run})", "",
            f"def globals : List (String × Block) := {right.name}.globals", "", f"end {name}", ""])
        out.append((title, LeanModule(name, text, [], right.needs_fuel, right.needs_ext)))
    return out
