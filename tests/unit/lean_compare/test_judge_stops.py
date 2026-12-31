"""Programs that end themselves, for example in a failed assertion."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from appsec_review.lean.compare.judge import ELSEWHERE, NOT_BUILT, NULL_BASE, Case, Run, Verdict, judge, parse

CASE = Case(1, frozenset(), frozenset(), lambda site: None)
MODEL = "1.0.0 aborted fail R 0 b 2 1 0102 ]"


def native(message: str = "ILL on unknown address", state: str | None = "R 0 b 2 1 0102 ]") -> Run:
    report = {"tool": "asan", "message": message, "frames": [["fail", "/target/a.c", 3]]}
    if state is not None:
        report["state"] = state
    return parse("1.0 report " + json.dumps(report))[1]


def test_the_same_memory_at_the_end_is_an_agreed_error() -> None:
    assert judge(native(), parse(MODEL)[1], None, CASE).result == "error"


@pytest.mark.parametrize(
    ("model", "report", "result"),
    [
        ("abort", {"tool": "asan", "message": "ABRT on unknown address"}, "error"),
        ("std::terminate", {"tool": "signal", "code": 1006}, "error"),
        ("exit", {"tool": "exit"}, "error"),
        ("abort", {"tool": "exit"}, "mismatch"),
        ("_exit", {"tool": "asan", "message": "ABRT on unknown address"}, "mismatch"),
        ("abort", {"tool": "asan", "message": "ILL on unknown address"}, "mismatch"),
        ("quick_exit", {"tool": "signal", "code": 1004}, "mismatch"),
        # How these end is not known.
        ("fail", {"tool": "exit"}, "error"),
        ("std::terminate of its own", {"tool": "exit"}, "error"),
    ],
)
def test_both_sides_must_end_in_the_same_way(model: str, report: dict, result: str) -> None:
    run = parse("1.0 report " + json.dumps({"message": "", "frames": [], "state": "R 0 b 2 1 0102 ]", **report}))[1]
    ended = replace(parse(MODEL)[1], detail=model)
    assert judge(run, ended, None, CASE).result == result
    # A name of the target that is outside the model says nothing about how it ends.
    assert judge(run, ended, None, replace(CASE, outside=frozenset({model}))).result == "error"


def test_different_memory_at_the_end_is_a_mismatch() -> None:
    verdict = judge(native(state="R 0 b 2 1 0103 ]"), parse(MODEL)[1], None, CASE)
    assert verdict.result == "mismatch"
    assert "when the program stops" in verdict.why


def test_an_end_that_leaves_no_memory_to_read_is_inconclusive() -> None:
    verdict = judge(native(state=None), parse(MODEL)[1], None, CASE)
    assert (verdict.result, verdict.why) == (
        "inconclusive",
        "the program ended in a way that left no memory to read",
    )


@pytest.mark.parametrize("message", ["SEGV on unknown address", "heap-buffer-overflow on address"])
def test_a_crash_is_not_a_deliberate_end(message: str) -> None:
    assert judge(native(message, None), parse(MODEL)[1], None, CASE).result == "mismatch"


def test_a_model_that_returns_where_the_program_ends_is_a_mismatch() -> None:
    returned = parse("1.0.0 ok - R 0 b 2 1 0102 ]")[1]
    assert judge(native(), returned, None, CASE).result == "mismatch"


@pytest.mark.parametrize(
    ("function", "result"), [("compiled", "mismatch"), ("fail", "error")], ids=["modeled", "ending"]
)
def test_an_undefined_read_before_the_end_must_be_in_the_model(function: str, result: str) -> None:
    run = native()
    run.memory = Run("report", report={"tool": "memory", "message": "use-of-uninitialized-value",
                                       "frames": [[function, "/target/a.c", 2]]})
    assert judge(run, parse(MODEL)[1], None, CASE).result == result


def test_both_sides_must_stop_at_the_same_trap() -> None:
    model = parse("1.0.0 ub trap f 1")[1]
    for line, result in ((3, "error"), (4, "mismatch")):
        case = Case(1, frozenset(), frozenset(), lambda site, line=line: ("/target/a.c", line))
        assert judge(native(), model, None, case).result == result
    assert judge(parse("1.0 ok i 5")[1], model, None, CASE).result == "mismatch"


def test_a_null_argument_and_a_short_range_are_the_same_call() -> None:
    model, short = parse("1.0.0 ub nonnullArg f 1")[1], native("heap-buffer-overflow on address 0x5020", None)
    for line, result in ((3, "error"), (4, "mismatch")):
        case = Case(1, frozenset(), frozenset(), lambda site, line=line: ("/target/a.c", line))
        assert judge(short, model, None, case).result == result
        assert judge(native("signed integer overflow", None), model, None, case).result == "mismatch"


def test_a_full_stack_and_a_model_at_its_limit_prove_nothing() -> None:
    full = native("stack-overflow on address 0x7ffc", None)
    out, returned = parse("1.0.0 fuel -")[1], parse("1.0.0 ok - R 0 b 2 1 0102 ]")[1]
    assert judge(full, out, None, CASE).result == "inconclusive"
    assert judge(full, returned, None, CASE).result == "mismatch"
    assert judge(native("stack-buffer-overflow on address 0x7ffc", None), out, None, CASE).result == "failed"


@pytest.mark.parametrize("code", [1009, 1014, 1024], ids=["kill", "alarm", "processor"])
def test_a_native_run_stopped_by_a_limit_says_nothing_about_the_model(code: int) -> None:
    run = Run("report", report={"tool": "signal", "message": "", "code": code, "frames": []})
    assert judge(run, parse("1.0.0 ub oobRead m 3")[1], None, CASE).result == "failed"


@pytest.mark.parametrize("line", ["out of memory", None], ids=["ended", "missing"])
def test_a_value_counts_only_if_the_search_for_indeterminate_reads_finished(line: str | None) -> None:
    run = parse("1.0 ok i 5")[1]
    model = parse("1.0.0 ok i 5")[1]
    run.memory = parse("1.0 ok i 1")[1]
    assert judge(run, model, None, CASE).result == "value"
    report = {"tool": "asan", "message": line, "frames": []}
    run.memory = Run("report", report=report) if line else Run("harness", "memory build failed")
    assert judge(run, model, None, CASE).result == "inconclusive"


@pytest.mark.parametrize(
    ("other", "result"),
    [("ok i 1", "value"), ("ok i 0", "inconclusive"), ("threw std::bad_alloc", "inconclusive")],
    ids=["same", "zero", "throws"],
)
def test_a_search_that_took_another_path_proves_nothing(other: str, result: str) -> None:
    # The memory build reuses freed storage, so an address can be equal there and nowhere else.
    run = parse("1.0 ok i 5")[1]
    run.memory = parse(f"1.0 {other}")[1]
    assert judge(run, parse("1.0.0 ok i 5")[1], None, CASE).result == result


def test_a_program_that_ends_itself_ends_the_search_too() -> None:
    run = native()
    run.memory = parse("1.0 ok i 1")[1]
    assert judge(run, parse(MODEL)[1], None, CASE).result == "inconclusive"
    run.memory = Run("report", report={"tool": "signal", "message": "", "code": 1006, "frames": []})
    assert judge(run, parse(MODEL)[1], None, CASE).result == "error"
    run.memory = Run("report", report={"tool": "asan", "message": "out of memory", "frames": []})
    assert judge(run, parse(MODEL)[1], None, CASE).result == "inconclusive"


@pytest.mark.parametrize("model", ["1.0.0 ok - R 0 b 2 1 0102 ]", "1.0.0 ub nullDeref f 1"], ids=["returns", "faults"])
def test_a_call_of_code_the_build_lacks_counts_as_failed(model: str) -> None:
    report = {"tool": "asan", "access": "read", "frames": [],
              "message": "SEGV on unknown address 0x000000000000 (pc 0x000000000000 bp 0x7ffe T0)"}
    run = parse("1.0 report " + json.dumps(report))[1]
    case = Case(1, frozenset(), frozenset(), lambda site: ("/target/a.c", 3))
    assert judge(run, parse(model)[1], None, case) == Verdict("failed", NOT_BUILT)


@pytest.mark.parametrize("call", ["constructor", "member"])
def test_a_call_on_a_null_object_is_the_null_argument_of_the_model(call: str) -> None:
    line = Case(1, frozenset(), frozenset(), lambda site: ("/target/a.c", 3))
    model = parse("1.0.0 ub nonnullArg fail 0")[1]
    assert judge(native(f"{call} call on null pointer of type 'T'", None), model, None, line).result == "error"


@pytest.mark.parametrize(("last", "result"), [("00", "error"), ("01", "mismatch")])
def test_a_copy_that_ends_within_a_pointer_has_no_target_to_compare(last: str, result: str) -> None:
    model = parse(f"1.0.0 aborted fail R 0 b 4 1 01pp{last}02 1 2 544 ] R 2 b 1 1 00 ]")[1]
    assert judge(native(state="R 0 b 4 1 01200002 ]"), model, None, CASE).result == result


@pytest.mark.parametrize(
    ("kind", "line", "result"),
    [("ptrArith", 3, "error"), ("ptrArith", 4, "inconclusive"), ("ptrCompare", 3, "inconclusive"),
     ("signedOverflow", 3, "mismatch")],
    ids=["same", "later", "unseen", "seen"],
)
def test_an_address_that_wraps_confirms_only_the_same_error(kind: str, line: int, result: str) -> None:
    """The check sees no address before one that wraps around, so it can stop after the model did."""
    wraps = native("addition of unsigned offset to 0x5020 overflowed to 0x501f", None)
    case = Case(1, frozenset(), frozenset(), lambda site: ("/target/a.c", line))
    assert judge(wraps, parse(f"1.0.0 ub {kind} f 1")[1], None, case).result == result
    assert judge(wraps, parse("1.0.0 ok i 5")[1], None, case).result == "mismatch"


@pytest.mark.parametrize("model", ["ok i 5", "ub uninitRead f 1"])
@pytest.mark.parametrize(("place", "judged"), [(["memchr", "", 0], False), (["f", "/target/a.c", 3], True)],
                         ids=["library", "program"])
def test_an_indeterminate_read_outside_the_program_decides_nothing(place: list, judged: bool, model: str) -> None:
    run = parse("1.0 ok i 5")[1]
    run.memory = Run("report", report={"tool": "memory", "message": "use-of-uninitialized-value", "frames": [place]})
    verdict = judge(run, parse(f"1.0.0 {model}")[1], None, Case(1, frozenset(), frozenset(), lambda s: ("/target/a.c", 3)))
    if judged:
        assert verdict.result == ("mismatch" if model.startswith("ok") else "error")
    else:
        assert verdict == Verdict("inconclusive", ELSEWHERE)


@pytest.mark.parametrize(
    ("message", "line", "verdict"),
    [
        ("SEGV on unknown address 0x00000000000c (pc 0x5d10 T0)", 3, Verdict("error", "nullArith, reported at its use")),
        ("SEGV on unknown address 0x00000000000c (pc 0x5d10 T0)", 4, Verdict("inconclusive", NULL_BASE)),
        ("SEGV on unknown address 0x000000000000 (pc 0x000000000000 T0)", 4, Verdict("failed", NOT_BUILT)),
        ("SEGV on unknown address 0x7b95982d01c9 (pc 0x5d10 T0)", 3, "mismatch"),
        ("SEGV on unknown address (pc 0x5d10 T0)", 3, "mismatch"),
        ("heap-buffer-overflow on address 0x00000000000c", 3, "mismatch"),
        ("applying non-zero offset 8 to null pointer", 4, "mismatch"),
    ],
    ids=["same", "later", "missing", "far", "unknown", "overflow", "checked"],
)
def test_a_null_object_turned_into_its_base_crashes_only_at_its_use(message: str, line: int, verdict: Verdict | str) -> None:
    case = Case(1, frozenset(), frozenset(), lambda site: ("/target/a.c", line))
    found = judge(native(message, None), parse("1.0.0 ub nullArith f 1")[1], None, case)
    assert (found.result if isinstance(verdict, str) else found) == verdict


def test_a_null_object_that_native_does_not_see_is_a_mismatch() -> None:
    assert judge(parse("1.0 ok i 5")[1], parse("1.0.0 ub nullArith f 1")[1], None, CASE).result == "mismatch"
