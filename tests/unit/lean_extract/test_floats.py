"""``float`` and ``double``: exact bit patterns, and a refusal where the model would not be exact."""

from __future__ import annotations

import re
import struct
from typing import Any

import pytest

from appsec_review.lean.extract import floats, manifest
from appsec_review.lean.extract.llir import IRSyntaxError, Value
from appsec_review.lean.extract.translate import Translated

from .programs import assumptions, model, project, refusals

FLOAT, DOUBLE = ("float", "float"), ("float", "double")


def function(body: str, result: str = "double", parameters: str = "double %a, double %b", more: str = "") -> str:
    return f"define {result} @f({parameters}) {{\n{body}\n}}\n{more}"


@pytest.mark.parametrize(
    ("ty", "text", "bits"),
    [
        (DOUBLE, "1.000000e-01", 0x3FB999999999999A),
        (DOUBLE, "-0.000000e+00", 1 << 63),
        (DOUBLE, "0x7FF0000000000000", 0x7FF0000000000000),
        (DOUBLE, "0x1", 1),
        # LLVM writes a float as the double with the same value.
        (FLOAT, "0x3FB99999A0000000", 0x3DCCCCCD),
        (FLOAT, "1.500000e+00", 0x3FC00000),
        (FLOAT, "0x36A0000000000000", 1),
        (FLOAT, "0xFFF0000000000000", 0xFF800000),
        (FLOAT, "0x7FF8000020000000", 0x7FC00001),
    ],
)
def test_a_constant_becomes_its_exact_bits(ty: Any, text: str, bits: int) -> None:
    assert floats.bits(Value("fp", ty, text)) == bits


@pytest.mark.parametrize("text", ["0x3FB999999999999A", "0x47F0000000000000", "0x3690000000000000", "0x7FF8000000000001"])
def test_a_float_constant_that_would_be_rounded_is_an_error(text: str) -> None:
    with pytest.raises(IRSyntaxError):
        floats.bits(Value("fp", FLOAT, text))


NAN, ONE, TWO = float("nan"), 1.0, 2.0
#: Predicate to its value for less, equal, greater and a NaN operand, from the LLVM language reference.
TRUTH = {
    "false": "0000", "oeq": "0100", "ogt": "0010", "oge": "0110", "olt": "1000", "ole": "1100", "one": "1010", "ord": "1110",
    "ueq": "0101", "ugt": "0011", "uge": "0111", "ult": "1001", "ule": "1101", "une": "1011", "uno": "0001", "true": "1111",
}  # fmt: skip


def evaluate(text: str, a: float, b: float) -> bool:
    """The returned condition of a generated model, with Python's own comparisons in place of Lean's."""
    line = re.search(r"pure \((.*)\)$|pure (true|false)$", text, re.M)
    assert line, text
    source = (line[1] or line[2]).replace("!(", " not (").replace("&&", " and ").replace("||", " or ")
    source = re.sub(r"Fp\.(\w+) (\w) (\w)", r"\1(\2, \3)", source)
    known = {"eq": lambda x, y: x == y, "lt": lambda x, y: x < y, "le": lambda x, y: x <= y,
             "ord": lambda x, y: x == x and y == y, "true": True, "false": False}  # fmt: skip
    return bool(eval(source, {"__builtins__": {}}, {**known, "a": a, "b": b}))  # noqa: S307


@pytest.mark.parametrize("pred", sorted(TRUTH))
def test_every_predicate_agrees_with_the_language_reference(pred: str) -> None:
    text = model(function(f"  %c = fcmp {pred} double %a, %b\n  ret i1 %c", "i1"))
    pairs = [(ONE, TWO), (ONE, ONE), (TWO, ONE), (NAN, ONE), (ONE, NAN)]
    assert "".join(str(int(evaluate(text, *pair))) for pair in pairs) == TRUTH[pred] + TRUTH[pred][-1]


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("%r = fadd double %a, %b", "Fp.add a b"),
        ("%r = fdiv double %a, %b", "Fp.div a b"),
        ("%r = fneg double %a", "Fp.neg a"),
        ("%r = call double @llvm.fma.f64(double %a, double %b, double 1.0)", "Fp.fma a b"),
        # Whether the product is rounded is the compiler's choice, so this one can stop.
        ("%r = call double @llvm.fmuladd.f64(double %a, double %b, double %a)", "← fpMulAdd a b a (site 0)"),
    ],
)
def test_arithmetic_uses_the_exact_operation(body: str, expected: str) -> None:
    more = "declare double @llvm.fma.f64(double, double, double)\ndeclare double @llvm.fmuladd.f64(double, double, double)\n"
    assert expected in model(function(f"  {body}\n  ret double %r", more=more))


@pytest.mark.parametrize(
    ("body", "result", "expected"),
    [
        ("%r = fptosi double %a to i32", "i32", "← fpToSigned 32 a (site 0)"),
        ("%r = fptoui double %a to i8", "i8", "← fpToUnsigned 8 a (site 0)"),
        ("%r = bitcast double %a to i64", "i64", "← fpBits a (site 0)"),
        ("%r = fptrunc double %a to float", "float", "Fp.cast 32 a"),
    ],
)
def test_a_conversion_that_can_fail_is_checked(body: str, result: str, expected: str) -> None:
    assert expected in model(function(f"  {body}\n  ret {result} %r", result))


def test_memory_holds_the_value_and_not_its_bits() -> None:
    text = model(function("  %v = load double, ptr %p, align 8\n  store double %v, ptr %q, align 4\n  ret void", "void", "ptr %p, ptr %q"))
    assert "loadFp 8 p 8 (site 0)" in text and "storeFp 8 q v 4 (site 1)" in text


def test_constant_tables_hold_the_bytes_of_each_number() -> None:
    table = "@t = internal constant [2 x double] [double 1.000000e-01, double -0.000000e+00], align 8\n"
    result = project(function("  %v = load double, ptr @t, align 8\n  ret double %v", more=table)).translate("0.cpp", "f")
    assert isinstance(result, Translated)
    [stored] = result.globals.values()
    assert bytes(stored.data) == struct.pack("<2d", 0.1, -0.0)


@pytest.mark.parametrize(
    ("body", "refusal"),
    [
        ("%r = fadd nnan double %a, %b", ("floating point", "fadd with nnan")),
        ("%r = frem double %a, %b", ("floating point", "frem")),
        ("%c = call i1 @llvm.is.fpclass.f64(double %a, i32 1)\n  %r = uitofp i1 %c to double",
         ("floating point", "a test that tells quiet and signaling NaNs apart")),
        ("%x = fpext double %a to x86_fp80\n  %r = fptrunc x86_fp80 %x to double", ("floating point", "x86_fp80")),
    ],
)  # fmt: skip
def test_what_the_model_does_not_cover_is_refused(body: str, refusal: tuple[str, str]) -> None:
    more = "declare i1 @llvm.is.fpclass.f64(double, i32)\n"
    assert refusal in refusals(project(function(f"  {body}\n  ret double %r", more=more)), "f")


@pytest.mark.parametrize("word", ["strictfp", '"unsafe-fp-math"="true"', '"denormal-fp-math"="preserve-sign,preserve-sign"'])
def test_a_function_compiled_for_other_arithmetic_is_refused(word: str) -> None:
    text = function("  %r = fadd double %a, %b\n  ret double %r").replace(") {", ") #0 {") + f"attributes #0 = {{ {word} }}\n"
    assert refusals(project(text), "f") == [("floating point", f"compiled with {word}")]


@pytest.mark.parametrize(
    ("body", "asked"),
    [("%r = fmul double %a, %b", True), ("%r = fneg double %a", False), ("%r = select i1 true, double %a, double %b", False)],
)
def test_the_processor_settings_are_an_assumption_where_a_result_depends_on_them(body: str, asked: bool) -> None:
    ids = assumptions(project(function(f"  {body}\n  ret double %r")))
    assert (manifest.FLOAT_ENVIRONMENT in ids) is asked
    assert "model:one-thread:f" in ids
