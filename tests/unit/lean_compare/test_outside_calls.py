"""Calls that leave a model: which real functions may answer them, and how the calls are judged."""

from __future__ import annotations

from pathlib import Path

import pytest

from appsec_review.lean.compare.judge import Case, Run, judge, parse, same_outcome, visible
from appsec_review.lean.compare.outside_calls import (
    NotRecorded,
    Outside,
    letters,
    native_outside,
    outside_calls,
)
from appsec_review.lean.compare.run import read_runs, recorded
from appsec_review.lean.extract.library import Library
from appsec_review.lean.extract.translate import Project

HEAD = """target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"
"""
CASE = Case(1, frozenset(), frozenset(), lambda site: site)


def library(body: str, declared: str = "", boundary: tuple[str, ...] = ()) -> Library:
    project = Project(boundary)
    project.add_unit("a.c", f"{HEAD}{declared}\ndefine i32 @start(ptr %p) {{\n{body}\n}}\n")
    return Library(project)


def calling(symbol: str) -> Library:
    return library(f"  %r = call i32 @{symbol}(ptr %p)\n  ret i32 %r", f"declare i32 @{symbol}(ptr)")


def test_a_harmless_library_function_answers_itself() -> None:
    assert outside_calls(calling("atoi"), ("a.c", "start")) == (Outside("atoi", "atoi", "p", "i"),)


@pytest.mark.parametrize("symbol", ["system", "unlink", "close", "atoi_and_delete"])
def test_a_function_that_could_reach_beyond_memory_does_not_run(symbol: str) -> None:
    with pytest.raises(NotRecorded, match=f"calls {symbol}, which no run may call"):
        outside_calls(calling(symbol), ("a.c", "start"))


@pytest.mark.parametrize(("inner", "allowed"), [("atoi", True), ("system", False)])
def test_a_function_of_the_target_runs_only_if_all_it_reaches_is_harmless(inner: str, allowed: bool) -> None:
    own = (
        f"declare i32 @{inner}(ptr)\n"
        f"define i32 @own(ptr %p) {{\n  %r = call i32 @{inner}(ptr %p)\n  ret i32 %r\n}}"
    )
    found = library("  %r = call i32 @own(ptr %p)\n  ret i32 %r", own, ("own",))
    if allowed:
        assert [c.name for c in outside_calls(found, ("a.c", "start"))] == ["own"]
    else:
        with pytest.raises(NotRecorded, match="calls own, which reaches system"):
            outside_calls(found, ("a.c", "start"))


def test_types_no_answer_can_hold_are_a_reason() -> None:
    assert letters("i64 (ptr, i8, i1)") == ("pcb", "l")
    assert letters("void ()") == ("", "")
    assert letters("{ptr, i8} (ptr)") == ("p", "pc")
    with pytest.raises(NotRecorded, match="no answer can hold"):
        letters("double (ptr)")


def test_each_function_has_its_own_list_of_calls() -> None:
    first, second = Outside("atoi", "atoi", "p", "i"), Outside("getenv", "getenv", "p", "p", -1)
    text = native_outside([(second,), (), (first, second)], [["start"], [], ["other", "next"]])
    assert '{1, "getenv", "p", "p", -1},\n{0, "atoi", "p", "i", 0},' in text
    assert (
        "lx_calls0[] = {0, -1}" in text
        and "lx_calls1[] = {-1}" in text
        and "lx_calls2[] = {1, 0, -1}" in text
    )
    assert "lx_scope1[] = {nullptr}" in text and 'lx_scope2[] = {"other", "next", nullptr}' in text


def write(tmp_path: Path, *lines: str) -> dict[str, Run]:
    (tmp_path / "out").write_text("".join(f"{x}\n" for x in lines))
    return read_runs(tmp_path / "out")


CALL = "call fill pi> p 0 0 i 4 R 0 b 1 1 {} ]"
ANSWER = "answer fill pi> r 0 0 1 p 0 0 07 0 0 0"
END = "ok i 7 R 0 b 1 1 07 ]"


def test_answers_are_passed_on_up_to_the_first_missing_one(tmp_path: Path) -> None:
    call = CALL.format("00")
    lines = [
        f"0@0 {call}",
        f"0@0= {ANSWER}",
        f"0@1 {call}",
        "0@1= lost it returned a pointer to nowhere",
        f"0@2 {call}",
        f"0@2= {ANSWER}",
        f"0 {END}",
        "1 ok i 1",
    ]
    runs = write(tmp_path, *lines)
    assert [c.answer and c.answer.status for c in runs["0"].calls] == ["answer", "lost", "answer"]
    assert recorded(runs["0"]) == "1 " + ANSWER.removeprefix("answer ")
    assert recorded(runs["1"]) == ""


@pytest.mark.parametrize(
    ("native", "model", "result", "why"),
    [
        ([CALL.format("00"), ANSWER, END], [CALL.format("00"), END], "value", ""),
        ([CALL.format("00"), ANSWER, END], [CALL.format("01"), END], "mismatch", "at the call of fill (call 0)"),
        ([CALL.format("00"), ANSWER, END], [CALL.format("00").replace("i 4", "i 5"), END], "mismatch", "at the call of fill"),
        ([CALL.format("00"), ANSWER, END], [CALL.format("00").replace("fill", "wipe"), END], "mismatch", "call 0 is wipe"),
        ([CALL.format("00"), ANSWER, END], [END], "mismatch", "native calls fill (call 0), the model does not"),
        ([END], [CALL.format("00"), END], "mismatch", "the model calls fill (call 0), native does not"),
        ([CALL.format("00"), "lost it freed half", END], [CALL.format("00"), END], "inconclusive", "it freed half"),
        ([CALL.format("00"), None, END], [CALL.format("00"), END], "inconclusive", "did not come back"),
        ([CALL.format("00"), ANSWER, END], ["stuck f 3 no rule"], "inconclusive", "does not describe this step"),
    ],
)  # fmt: skip
def test_calls_are_compared_before_the_results(
    tmp_path: Path, native: list[str | None], model: list[str], result: str, why: str
) -> None:
    names = ["0@0", "0@0=", "0"] if len(native) == 3 else ["0"]
    there = write(tmp_path, *(f"{n} {x}" for n, x in zip(names, native, strict=True) if x))["0"]
    there.memory = parse("0 ok i 7")[1]
    here = write(tmp_path, *(f"{n} {x}" for n, x in zip(["0@0", "0"][-len(model) :], model, strict=True)))[
        "0"
    ]
    verdict = judge(there, here, here, CASE)
    assert (verdict.result, why in verdict.why) == (result, True), verdict


def test_a_wrong_model_can_differ_only_in_what_it_passes_on(tmp_path: Path) -> None:
    here = write(tmp_path, f"0@0 {CALL.format('00')}", f"0 {END}")["0"]
    other = write(tmp_path, f"0@0 {CALL.format('01')}", f"0 {END}")["0"]
    assert same_outcome(here, here, CASE.locate)
    assert not same_outcome(here, other, CASE.locate)


def test_what_a_wrong_model_shows_includes_its_calls(tmp_path: Path) -> None:
    """One model stops at a pointer that no native run reports, and the other doesn't form it."""
    call = f"0@0 {CALL.format('00')}"
    here = write(tmp_path, call, f"0 {END}")["0"]
    other = write(tmp_path, call, "0 ub ptrArith m 4")["0"]
    assert same_outcome(visible(here, None), visible(other, parse(f"0~ {END}")[1]), CASE.locate)


@pytest.mark.parametrize(("argument", "result"), [("2", "inconclusive"), ("1", "mismatch"), ("3", "mismatch")])
def test_native_may_stop_a_call_only_for_the_null_that_the_model_passes(argument: str, result: str) -> None:
    """The check of a declared argument is not part of the model, but any other native error is one it missed."""
    message = f"null pointer passed as argument {argument}, which is declared to never be null"
    there = Run("report", report={"tool": "ubsan", "message": message, "file": "a.c", "line": 3})
    here = parse("0 aborted call:find")[1]
    here.calls = [parse("0@0 call find ipp> i 1 n p 0 0 R 0 b 1 1 00 ]")[1]]
    assert judge(there, here, None, CASE).result == result
