"""Floating-point values, and undefined values that the native checks do not see, in the comparison."""

from __future__ import annotations

import json
import math
import random
from pathlib import Path
from typing import Any, cast

import pytest

from appsec_review.lean.compare import floats
from appsec_review.lean.compare.calls import native_shims
from appsec_review.lean.compare.inputs import Generator
from appsec_review.lean.compare.judge import ATOMIC, PRINTED, PRINTING, Case, Run, judge, parse, same_outcome, same_path
from appsec_review.lean.compare.run import Comparer, Comparison, _Plan
from appsec_review.lean.extract.library import Library
from tests.unit.lean_extract.programs import project

CASE = Case(1, frozenset(), frozenset(), lambda site: ("/target/a.c", site[1]))
NAN = 0x7FF8000000000000

DEBUG = """
!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!2}
!0 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_14, file: !1, isOptimized: false, runtimeVersion: 0, emissionKind: FullDebug)
!1 = !DIFile(filename: "a.cpp", directory: "/target")
!2 = !{i32 2, !"Debug Info Version", i32 3}
!3 = distinct !DISubprogram(name: "f", scope: !1, file: !1, line: 1, type: !4, spFlags: DISPFlagDefinition, unit: !0, retainedNodes: !7)
!4 = !DISubroutineType(types: !5)
!5 = !{!6, !6}
!6 = !DIBasicType(name: "double", size: 64, encoding: DW_ATE_float)
!7 = !{!8}
!8 = !DILocalVariable(name: "x", arg: 1, scope: !3, file: !1, line: 1, type: !6)
!9 = !DILocation(line: 2, column: 1, scope: !3)
!10 = !DILocation(line: 3, column: 1, scope: !3)
"""


def run(text: str) -> Run:
    return parse(text)[1]


def verdict(native: str, model: str, case: Case = CASE) -> tuple[str, str]:
    result = judge(run(native), run(model), None, case)
    return result.result, result.why


@pytest.mark.parametrize(
    ("value", "width", "pattern"),
    [
        (1.0, 64, 0x3FF0000000000000),
        (-0.0, 32, 0x80000000),
        (0.1, 32, 0x3DCCCCCD),
        (1e300, 32, 0x7F800000),
        (-1e300, 32, 0xFF800000),
    ],
    ids=["one", "negative-zero", "rounded", "too-large", "too-small"],
)
def test_a_number_is_passed_as_its_pattern(value: float, width: int, pattern: int) -> None:
    assert floats.bits(value, width) == pattern


@pytest.mark.parametrize(
    ("pattern", "width", "nan"),
    [(NAN, 64, True), (0x7FF0000000000001, 64, True), (0x7FF0000000000000, 64, False), (0xFFC00000, 32, True),
     (0xFF800000, 32, False), (0x7F7FFFFF, 32, False)],
    ids=["quiet", "signaling", "infinity", "negative", "negative-infinity", "largest"],
)
def test_a_nan_is_told_from_an_infinity(pattern: int, width: int, nan: bool) -> None:
    assert floats.is_nan(pattern, width) is nan


def test_inputs_reach_every_kind_of_number() -> None:
    rng = random.Random(1)
    seen = [floats.value(rng, 64, False, [255.0]) for _ in range(2000)]
    assert {0, 1 << 63, 0x7FF0000000000000, 1, floats.bits(255.0, 64)} <= set(seen)
    assert any(floats.is_nan(x, 64) for x in seen)
    assert all(0 <= x < 1 << 64 for x in seen)


def test_the_neighbours_of_a_number_in_the_code_are_tried() -> None:
    p = project("define i1 @f(double %x) {\n  %a = fcmp olt double %x, 2.550000e+02\n  ret i1 %a\n}\n")
    fn = p.units["0.cpp"].module.function("f")
    assert floats.constants([fn]) == [math.nextafter(255.0, 0.0), 255.0, math.nextafter(255.0, 256.0)]


@pytest.mark.parametrize(
    ("native", "model", "result"),
    [
        ("f 64 fff8000000000001", "f 64 nan", "value"),
        ("f 64 7ff0000000000000", "f 64 nan", "mismatch"),
        ("f 64 7ff8000000000000", "f 64 7ff0000000000000", "mismatch"),
        ("f 64 0", "f 64 8000000000000000", "mismatch"),
        ("f 32 3f800000", "f 32 3f800000", "value"),
        ("i 3ff0000000000000", "f 64 3ff0000000000000", "mismatch"),
    ],
    ids=["any-nan", "infinity-for-nan", "nan-for-infinity", "sign-of-zero", "same", "integer"],
)
def test_a_result_must_be_the_same_number(native: str, model: str, result: str) -> None:
    assert verdict(f"1.0 ok {native}", f"1.0.0 ok {model}")[0] == result


@pytest.mark.parametrize(
    ("native", "result"),
    [("000000000000f87f", "value"), ("010000000000f0ff", "value"), ("000000000000f07f", "mismatch")],
    ids=["quiet", "signaling", "infinity"],
)
def test_a_stored_nan_equals_every_nan(native: str, result: str) -> None:
    model = "1.0.0 ok - R 0 b 8 1 n8nnnnnnnnnnnnnn ]"
    assert verdict(f"1.0 ok - R 0 b 8 1 {native} ]", model)[0] == result


def test_bytes_beside_a_stored_nan_are_still_compared() -> None:
    model = "1.0.0 ok - R 0 b 5 1 n4nnnnnn07 ]"
    assert verdict("1.0 ok - R 0 b 5 1 0000c07f07 ]", model)[0] == "value"
    assert verdict("1.0 ok - R 0 b 5 1 0000c07f08 ]", model)[0] == "mismatch"


def test_a_native_call_passes_and_returns_numbers_in_their_own_registers() -> None:
    p = project("define { double, i64 } @f(double %x, i32 %n, float %y) {\n  unreachable\n}\n")
    unit = p.units["0.cpp"]
    text = native_shims([(unit.module.function("f"), unit.layout)])
    assert "struct LxR0 { double v0; uint64_t v1; };" in text
    assert "(double, uint32_t, float)" in text
    assert "lx_t0(a[0].d, uint32_t(a[1].i), a[2].f)" in text
    assert "r[0].d = v.v0;" in text and '"f", lx_c0, "di"' in text


def test_a_number_that_the_debug_information_calls_double_gets_a_value() -> None:
    p = project(
        "define double @f(double %x) !dbg !3 {\n"
        "  call void @llvm.dbg.value(metadata double %x, metadata !8, metadata !DIExpression()), !dbg !9\n"
        "  ret double %x, !dbg !9\n}\n"
        "declare void @llvm.dbg.value(metadata, metadata, metadata)\n" + DEBUG
    )
    unit = p.units["0.cpp"]
    cases = Generator(unit.module, unit.layout, unit.module.function("f"), [], "m", 1).generate(20)
    assert {c.args[0][0] for c in cases} == {"f"} and {c.args[0][2] for c in cases} == {64}
    assert len({c.args[0][1] for c in cases}) > 5
    assert cases[0].line("1.0", 0).split()[-3:-1] == ["f", "64"]


def blind_spots(ir: str, declarations: str = "") -> Any:
    """What the comparison knows about each site of the function ``f``."""
    library = Library(project(f"define i32 @f(ptr %p) !dbg !3 {{\n{ir}}}\n{declarations}{DEBUG}"))
    key = ("0.cpp", "f")
    comparer = Comparer(library, cast(Any, None), cast(Any, None), cast(Any, None), Path())
    module = library.module(key)
    plan = _Plan(Comparison(key), cast(Any, library.translated(key)), module, [], [], library)
    name = module.name.removeprefix("Model.")
    unwatched, prints = comparer.unwatched([plan]), comparer.prints([plan])
    return {(dbg, unwatched((name, n)), prints((name, n))) for n, dbg in enumerate(module.sites)}


def test_only_the_atomic_update_is_unwatched() -> None:
    spots = blind_spots(
        "  %a = atomicrmw add ptr %p, i32 1 seq_cst, align 4, !dbg !9\n"
        "  %b = load i32, ptr %p, align 4, !dbg !10\n  ret i32 %b, !dbg !10\n"
    )
    assert (9, ATOMIC, False) in spots and (10, "", False) in spots
    assert all(why == (ATOMIC if dbg == 9 else "") for dbg, why, _ in spots)


@pytest.mark.parametrize("form", ["@t", "%p"], ids=["constant", "run-time"])
def test_a_call_that_prints_is_unwatched(form: str) -> None:
    spots = blind_spots(
        f"  %a = call i32 (ptr, i64, ptr, ...) @snprintf(ptr %p, i64 8, ptr {form}, ptr %p), !dbg !9\n  ret i32 %a, !dbg !9\n",
        '@t = private constant [3 x i8] c"%s\\00"\ndeclare i32 @snprintf(ptr, i64, ptr, ...)\n',
    )
    assert {(why, prints) for dbg, why, prints in spots if dbg == 9} == {(PRINTING, True)}


@pytest.mark.parametrize(("why", "result"), [("", "mismatch"), (ATOMIC, "inconclusive")], ids=["watched", "unwatched"])
def test_an_undefined_value_is_undecided_only_where_the_check_is_blind(why: str, result: str) -> None:
    native = run("1.0 ok i 0")
    native.memory = run("1.0 ok i 0")
    case = Case(1, frozenset(), frozenset(), CASE.locate, unwatched=lambda site: why)
    found = judge(native, run("1.0.0 ub uninitRead 0.f 4"), None, case)
    assert found.result == result and (not why or found.why == why)


def test_printing_over_its_own_text_is_undecided() -> None:
    stopped = "1.0.0 ub overlap 0.f 4"
    case = Case(1, frozenset(), frozenset(), CASE.locate, prints=lambda site: True)
    assert verdict("1.0 ok i 0", stopped, case) == ("inconclusive", PRINTED)
    assert verdict("1.0 ok i 0", stopped)[0] == "mismatch"


def test_the_line_of_a_report_inside_a_runtime_without_lines_is_the_callers() -> None:
    frames = [["printf_common", "asan_interceptors.cpp.o", 0], ["snprintf", "", 0], ["f", "/target/a.c", 4]]
    report = {"tool": "asan", "access": "read", "message": "heap-buffer-overflow on address 0x1", "frames": frames}
    assert verdict("1.0 report " + json.dumps(report), "1.0.0 ub oobRead 0.f 4")[0] == "error"


def test_a_wrong_model_that_stops_on_the_same_line_is_not_a_difference() -> None:
    a, b = run("1.0.0 ub floatCast 0.f 4"), run("1.0.0 ub floatCast 0.f 5")
    assert same_outcome(a, b, lambda site: ("/target/a.c", 7))
    assert not same_outcome(a, b, lambda site: ("/target/a.c", site[1]))


@pytest.mark.parametrize(("result", "seen", "same"), [("0", "i 0", True), ("8000000000000000", "i 1", True),
                                                      ("0", "i 1", False)])
def test_the_memory_build_only_says_whether_a_number_is_zero(result: str, seen: str, same: bool) -> None:
    run = parse(f"1.0 ok f 64 {result} R 0 b 2 1 0102 ]")[1]
    assert same_path(run, parse(f"1.0 ok {seen}")[1]) is same
