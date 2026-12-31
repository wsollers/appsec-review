"""Calls that leave a model: which real functions may answer them, and how the calls are judged."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from appsec_review.lean.compare.calls import Entry, lean_driver
from appsec_review.lean.compare.judge import Case, Run, judge, parse, same_outcome, visible
from appsec_review.lean.compare.outside_calls import (
    NotRecorded,
    Outside,
    chosen_calls,
    letters,
    native_outside,
    outside_calls,
    refused,
    unanswered,
    wrappers,
)
from appsec_review.lean.compare.run import both_reasons, read_answers, read_runs, recorded
from appsec_review.lean.extract.library import Library
from appsec_review.lean.extract.translate import Project, Translated

HEAD = """target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"
"""
CASE = Case(1, frozenset(), frozenset(), lambda site: site, outside=frozenset({"fill", "wipe", "find"}))


def library(body: str, declared: str = "", boundary: tuple[str, ...] = ()) -> Library:
    project = Project(boundary)
    project.add_unit("a.c", f"{HEAD}{declared}\ndefine i32 @start(ptr %p) {{\n{body}\n}}\n")
    return Library(project)


def calling(symbol: str) -> Library:
    return library(f"  %r = call i32 @{symbol}(ptr %p)\n  ret i32 %r", f"declare i32 @{symbol}(ptr)")


def test_a_harmless_library_function_answers_itself() -> None:
    assert outside_calls(calling("atol"), ("a.c", "start")) == (Outside("atol", "atol", "p", "i"),)


@pytest.mark.parametrize("symbol", ["system", "unlink", "close", "exit", "atol_and_delete"])
def test_a_function_that_could_reach_beyond_memory_does_not_run(symbol: str) -> None:
    with pytest.raises(NotRecorded, match=f"calls {symbol}, which no run may call"):
        outside_calls(calling(symbol), ("a.c", "start"))


def test_a_description_answers_for_a_function_that_must_not_run() -> None:
    assert chosen_calls(calling("system"), ("a.c", "start"), {("system", "p", "i")}) == (
        Outside("system", "system", "p", "i", chosen=True),
    )


@pytest.mark.parametrize(
    "described",
    [set(), {("system", "", "i")}, {("system", "p", "l")}, {("unlink", "p", "i")}],
    ids=["none", "arguments", "result", "name"],
)
def test_an_answer_needs_a_description_of_this_very_call(described: set[tuple[str, str, str]]) -> None:
    with pytest.raises(NotRecorded, match="calls system, and no assumption says in Lean what it may answer"):
        chosen_calls(calling("system"), ("a.c", "start"), described)


def test_a_missing_answer_has_the_reasons_of_both_ways() -> None:
    real, none = "calls send, which no run may call", "calls send, and no assumption says so"
    assert both_reasons(real, none) == "calls send, which no run may call, and no assumption says so"
    assert both_reasons(real, "calls close, and no assumption says so") == (
        "calls send, which no run may call. It also calls close, and no assumption says so"
    )
    assert both_reasons(real, real) == real


@pytest.mark.parametrize(("inner", "allowed"), [("atol", True), ("_exit", True), ("system", False)])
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


BEHIND = """declare i32 @atol(ptr)
declare i32 @system(ptr)
declare double @atof(ptr)
"""


@pytest.mark.parametrize(
    ("other", "called", "found"),
    [
        ("system", "", ["atol"]),
        ("null", "atol", ["atol"]),
        ("null", "getenv", ["atol", "getenv"]),
    ],
)
def test_a_function_behind_a_pointer_that_must_not_run_does_not_stop_the_others(
    other: str, called: str, found: list[str]
) -> None:
    body = f"""  %b = icmp eq ptr %p, null
  %f = select i1 %b, ptr @atol, ptr {other if other == "null" else "@" + other}
  %r = call i32 %f(ptr %p)
"""
    if called:
        body += f"  %x = call {'i32' if called == 'atol' else 'ptr'} @{called}(ptr %p)\n"
    lib = library(body + "  ret i32 %r", BEHIND + ("declare ptr @getenv(ptr)" if called == "getenv" else ""))
    assert [c.name for c in outside_calls(lib, ("a.c", "start"))] == found


OTHERS = """declare i32 @atol(ptr)
declare i32 @system(ptr)
declare i32 @unlink(ptr)
@_ZSt4cout = external global i64
@table = internal constant [1 x ptr] [ptr @system]
define i32 @cleanup(ptr %p) {
  %t = va_arg ptr %p, i32
  %n = load i64, ptr @_ZSt4cout
  %r = call i32 @unlink(ptr %p)
  ret i32 %r
}
define i32 @apply(ptr %f, ptr %p) {
  %r = call i32 %f(ptr %p)
  ret i32 %r
}
"""
THROUGH = "  %b = icmp eq ptr %p, null\n  %f = select i1 %b, ptr @atol, ptr {}\n  %r = call i32 %f(ptr %p)\n  ret i32 %r"


@pytest.mark.parametrize(
    ("body", "found"),
    [
        (THROUGH.format("null"), []),
        (THROUGH.format("@system"), ["system"]),
        (THROUGH.format("@cleanup"), ["unlink"]),
        ("  %r = call i32 @apply(ptr @atol, ptr %p)\n  ret i32 %r", []),
        ("  %r = call i32 @apply(ptr @system, ptr %p)\n  ret i32 %r", ["system"]),
        ("  %f = load ptr, ptr @table\n  %r = call i32 @apply(ptr %f, ptr %p)\n  ret i32 %r", ["system"]),
    ],
    ids=["harmless", "library", "not-modeled", "handed-on-harmless", "handed-on", "constant"],
)
def test_no_run_calls_a_function_that_only_a_pointer_leads_to(body: str, found: list[str]) -> None:
    lib = library(body, OTHERS, ("apply",))
    assert sorted(refused(lib, ("a.c", "start"))) == found


def test_a_call_that_no_run_may_make_ends_the_case_first() -> None:
    calls = [(Outside("atol", "atol", "p", "i"),)]
    assert wrappers(calls, {"system", "close"}) == {"atol": 0, "close": 1, "system": 2}
    text = native_outside(calls, [["start"]], {"system", "close"})
    recorded, _, last = (x.split("extern", 1)[0] for x in text.split("LX_PLAIN LxRegisters lx_out_")[1:])
    assert "lx_refuse" not in recorded and "lx_before" in recorded
    assert last.index('lx_refuse("system")') < last.index("lx_bad") < last.index("return lx_real_2(")
    assert '{2, "system"' not in text


HALF = "  %f = select i1 true, ptr @atof, ptr null\n  %r = call double %f(ptr %p)\n  ret i32 0"


@pytest.mark.parametrize(
    ("body", "recorded", "found"),
    [
        (THROUGH.format("@system"), ["atol"], {"system"}),
        (THROUGH.format("@own"), ["atol"], set()),
        # An answer holds no floating point number.
        (HALF, [], {"atof"}),
    ],
    ids=["never-run", "modeled", "no-answer-holds-it"],
)
def test_a_function_that_only_a_pointer_leads_to_and_that_gets_no_answer_is_named(
    body: str, recorded: list[str], found: set[str]
) -> None:
    lib = library(body, BEHIND + "define i32 @own(ptr %p) {\n  ret i32 3\n}")
    calls = outside_calls(lib, ("a.c", "start"))
    assert [c.name for c in calls] == recorded
    assert unanswered(lib, ("a.c", "start"), calls) == found


def test_a_call_without_an_answer_ends_the_case_only_in_code_that_the_model_covers() -> None:
    calls = [(Outside("atol", "atol", "p", "i"),), ()]
    ends = [{"atof"}, {"atol", "atof"}]
    assert wrappers(calls, {"system"}, ends) == {"atol": 0, "system": 1, "atof": 2}
    text = native_outside(calls, [["start"], ["other"]], {"system"}, ends)
    assert 'static const LxEnd lx_ends0[] = {{2, "atof"}, {-1, nullptr}};' in text
    assert 'static const LxEnd lx_ends1[] = {{2, "atof"}, {0, "atol"}, {-1, nullptr}};' in text
    assert 'lx_scope1[] = {"other", nullptr};' in text
    handed_on = text.split("lx_out_2", 1)[1].split("extern const", 1)[0]
    assert handed_on.index("call lx_ends") < handed_on.index("jmp *atof@GOTPCREL(%rip)")
    assert "lx_refuse" not in handed_on


def test_a_wrapper_takes_the_answer_from_the_case_before_it_needs_the_real_function() -> None:
    calls = [(Outside("atol", "atol", "p", "i", chosen=True), Outside("system", "system", "p", "i", chosen=True))]
    text = native_outside(calls, [["start"]])
    harmless, other = (x.split("\n}", 1)[0] for x in text.split("LX_PLAIN LxRegisters lx_out_")[1:])
    for body in (harmless, other):
        assert body.index("lx_give(row") < body.index("lx_bad") < body.index("return lx_real_")
    # Another function under test may record what the real one does.
    assert "lx_refuse" not in harmless
    assert other.index("lx_give(row") < other.index('lx_refuse("system")') < other.index("return lx_real_")
    assert '{1, "system", "p", "i", 0, true},' in text


def test_the_answers_of_a_case_are_read_with_the_reason_for_a_missing_one(tmp_path: Path) -> None:
    lines = ["0.0.1 0", "0.1.1 1 system p>i r 1 i 0 0 0 0 0", "0.1.1! no description of close is about this call"]
    (tmp_path / "out").write_text("".join(f"{x}\n" for x in lines))
    assert read_answers(tmp_path / "out") == {
        "0.0.1": ("", ""),
        "0.1.1": ("1 system p>i r 1 i 0 0 0 0 0", "no description of close is about this call"),
    }


def test_a_driver_can_choose_answers_from_the_same_descriptions() -> None:
    lib = calling("system")
    t = lib.translated(("a.c", "start"))
    assert isinstance(t, Translated)
    entries = [Entry(t, lib.module(("a.c", "start")), 9)]
    checks, chooses = (lean_driver(entries, [], 1, ["Described0"], numbers) for numbers in (None, [(-1, 6)]))
    assert "[Described0.description]" in checks and "Answers.main table" in checks and "Choose" not in checks
    assert "import CxxModel.Choose" in chooses and "[Described0.rule]" in chooses and "Choose.main table" in chooses
    assert "| 0 => [-1, 6]" in chooses and "described constants 1 compared args" in chooses


def test_only_a_driver_with_outside_calls_names_what_answers_them() -> None:
    lib, plain = calling("atol"), library("  ret i32 0")
    texts = []
    for x in (lib, plain):
        t = x.translated(("a.c", "start"))
        assert isinstance(t, Translated)
        texts.append(lean_driver([Entry(t, x.module(("a.c", "start")), 9)], [], 1))
    assert "def table (ext : Ext)" in texts[0] and ".run ext" in texts[0]
    assert "def table (_ : Ext)" in texts[1] and ".run ext" not in texts[1]


def test_a_function_called_by_name_and_behind_a_pointer_with_other_types_is_not_recorded() -> None:
    body = """  %b = icmp eq ptr %p, null
  %f = select i1 %b, ptr @atol, ptr null
  %r = call i32 %f(ptr %p)
  %x = call i64 @atol(ptr %p, i32 3)
  ret i32 %r"""
    with pytest.raises(NotRecorded, match="calls atol with different numbers or types"):
        outside_calls(library(body, BEHIND), ("a.c", "start"))


def test_types_no_answer_can_hold_are_a_reason() -> None:
    assert letters("i64 (ptr, i8, i1)") == ("pcb", "l")
    assert letters("void ()") == ("", "")
    assert letters("{ptr, i8} (ptr)") == ("p", "pc")
    with pytest.raises(NotRecorded, match="no answer can hold"):
        letters("double (ptr)")


def test_each_function_has_its_own_list_of_calls() -> None:
    first, second = Outside("atol", "atol", "p", "i"), Outside("getenv", "getenv", "p", "p", -1)
    text = native_outside([(second,), (), (first, second)], [["start"], [], ["other", "next"]])
    assert '{1, "getenv", "p", "p", -1, false},\n{0, "atol", "p", "i", 0, false},' in text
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


def test_a_case_without_an_answer_says_why_the_model_chose_none(tmp_path: Path) -> None:
    there = write(tmp_path, f"0@0 {CALL.format('00')}", f"0 {END}")["0"]
    here = write(tmp_path, f"0@0 {CALL.format('00')}", "0 aborted call:fill")["0"]
    verdict = judge(there, here, here, replace(CASE, unanswered="the description of fill does not cover this call"))
    assert (verdict.result, verdict.why) == ("inconclusive", "the description of fill does not cover this call")


@pytest.mark.parametrize("before", [0, 1])
def test_nothing_after_a_call_that_is_not_recorded_can_be_compared(tmp_path: Path, before: int) -> None:
    """A pointer led to a function that the native build ran without recording it."""
    known, there = CALL.format("00"), []
    for n in range(before):
        there += [f"0@{n} {known}", f"0@{n}= {ANSWER}"]
    left = known.replace("fill", "beep")
    native = write(tmp_path, *there, f"0@{before} {known}", f"0@{before}= {ANSWER}", f"0 {END}")["0"]
    quiet = write(tmp_path, *there, f"0 {END}")["0"]
    here = write(tmp_path, *(f"0@{n} {known}" for n in range(before)), f"0@{before} {left}", "0 aborted call:beep")["0"]
    for run in (native, quiet):
        verdict = judge(run, here, here, CASE)
        assert (verdict.result, verdict.why) == ("inconclusive", "the answer of beep is not recorded")


@pytest.mark.parametrize(
    ("model", "result", "why"),
    [
        ([CALL.format("00").replace("fill", "system"), "aborted call:system"], "inconclusive", "of system is not recorded"),
        (["stuck f 3 no rule"], "inconclusive", "does not describe this step"),
        ([END], "mismatch", "native calls system, the model does not"),
    ],
)
def test_a_case_that_native_stopped_is_never_an_agreement(tmp_path: Path, model: list[str], result: str, why: str) -> None:
    there = write(tmp_path, "0 refused system")["0"]
    here = write(tmp_path, *(f"{n} {x}" for n, x in zip(["0@0", "0"][-len(model) :], model, strict=True)))["0"]
    verdict = judge(there, here, None, CASE)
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
    other = write(tmp_path, call, "0 ub ptrArith m 4 1", f"0~ {END}")
    assert same_outcome(visible(here, None, 1), visible(other["0"], other["0~"], 1), CASE.locate)


@pytest.mark.parametrize(("argument", "result"), [("2", "inconclusive"), ("1", "mismatch"), ("3", "mismatch")])
def test_native_may_stop_a_call_only_for_the_null_that_the_model_passes(argument: str, result: str) -> None:
    """The check of a declared argument is not part of the model, but any other native error is one it missed."""
    message = f"null pointer passed as argument {argument}, which is declared to never be null"
    there = Run("report", report={"tool": "ubsan", "message": message, "file": "a.c", "line": 3})
    here = parse("0 aborted call:find")[1]
    here.calls = [parse("0@0 call find ipp> i 1 n p 0 0 R 0 b 1 1 00 ]")[1]]
    assert judge(there, here, None, CASE).result == result
