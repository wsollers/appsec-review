"""Programs that end themselves, for example in a failed assertion."""

from __future__ import annotations

import json

import pytest

from appsec_review.lean.compare.judge import Case, Run, judge, parse

CASE = Case(1, frozenset(), frozenset(), lambda site: None)
MODEL = "1.0.0 aborted fail R 0 b 2 1 0102 ]"


def native(message: str = "ILL on unknown address", state: str | None = "R 0 b 2 1 0102 ]") -> Run:
    report = {"tool": "asan", "message": message, "frames": [["fail", "/target/a.c", 3]]}
    if state is not None:
        report["state"] = state
    return parse("1.0 report " + json.dumps(report))[1]


def test_the_same_memory_at_the_end_is_an_agreed_error() -> None:
    assert judge(native(), parse(MODEL)[1], None, CASE).result == "error"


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


def test_a_full_stack_and_a_model_at_its_limit_prove_nothing() -> None:
    full = native("stack-overflow on address 0x7ffc", None)
    out, returned = parse("1.0.0 fuel -")[1], parse("1.0.0 ok - R 0 b 2 1 0102 ]")[1]
    assert judge(full, out, None, CASE).result == "inconclusive"
    assert judge(full, returned, None, CASE).result == "mismatch"
    assert judge(native("stack-buffer-overflow on address 0x7ffc", None), out, None, CASE).result == "failed"
