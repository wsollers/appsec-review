"""How recorded calls are counted for and against what an assumption says about the called function."""

from __future__ import annotations

from pathlib import Path

import pytest

from appsec_review.lean.compare.descriptions import KEPT, CallChecks, applying, check_calls, lean_module, lean_modules, without_place
from appsec_review.lean.compare.judge import Case, Run, parse
from appsec_review.lean.compare.run import read_runs
from appsec_review.lean.determination.model import ModelVariable
from appsec_review.lean.determination.outside import Outside, Signature

CASE = Case(1, frozenset(), frozenset(), lambda site: site)
CALL = "call fill pi> p 0 0 i 4 R 0 b 1 1 00 ]"
ANSWER = "answer fill pi> r 0 0 1 p 0 0 07 0 0 0"
NULL = {"tool": "ubsan", "message": "null pointer passed as argument 1, which is declared to never be null"}
OVERFLOW = {"tool": "asan", "message": "heap-buffer-overflow on address 0x1", "access": "write"}
ENDED = {"tool": "signal", "code": 1006, "message": "SIGABRT"}
SLOW = {"tool": "signal", "code": 1014, "message": "SIGALRM"}


def read(tmp_path: Path, *lines: str) -> Run:
    (tmp_path / "out").write_text("".join(f"{x}\n" for x in lines))
    return read_runs(tmp_path / "out")["0"]


def described(compiled: str, text: str) -> Outside:
    return Outside.read(
        "external:fill", Signature.read(f"fill, compiled as {compiled}, is not modeled."), (), text
    )


@pytest.mark.parametrize(
    ("text", "missing"),
    [
        ("returns; ensures plain(variable(count), 4)", "count"),
        ("returns; changes variable(count), 4", "count"),
        ("returns; ensures plain(errno, 4)", "(errno)"),
        ("returns; changes variables", ""),
    ],
)
def test_a_description_names_a_variable_that_the_model_does_not_use(text: str, missing: str) -> None:
    count = ModelVariable("count", "count", "int", 4, False)
    d = Outside.read("external:log", Signature.read("log, compiled as void (), is not modeled."), (), text, [count])
    assert without_place(d, {"count", "(errno)"}) == ""
    assert without_place(d, {"other"}) == (missing and f"it names {missing}, which the model of the function does not use")


@pytest.mark.parametrize(
    ("line", "found"),
    [
        ("0 kept", ("kept", "", "")),
        ("0 uncovered", ("uncovered", "", "")),
        ("0 undecided memory of the library", ("undecided", "", "memory of the library")),
        ("0 contradicted changes 0 at 2", ("contradicted", "changes", "0 at 2")),
        ("0 contradicted ensures", ("contradicted", "ensures", "")),
    ],
)
def test_what_lean_says_about_a_call_is_read_with_its_clause(tmp_path: Path, line: str, found: tuple) -> None:
    there = read(tmp_path, f"0@0 {CALL}", f"0@0= {ANSWER}", "0 ok")
    here = read(tmp_path, f"0@0 {CALL}", f"0@0! {line}", "0 ok")
    assert list(check_calls(there, here, CASE)) == [(0, 0, *found)]


@pytest.mark.parametrize(
    ("answer", "report", "line", "found"),
    [
        ("lost it freed half", None, "0 open", ("undecided", "")),
        (None, SLOW, "0 open", ("undecided", "")),
        (None, ENDED, "0 open ends", ("undecided", "")),
        (None, ENDED, "0 open", ("contradicted", "returns")),
        (None, ENDED, "0 open throws", ("contradicted", "throws")),
        (None, OVERFLOW, "0 open", ("contradicted", "returns")),
        (None, OVERFLOW, "0 open ends", ("contradicted", "returns")),
    ],
)
def test_a_covered_call_without_an_answer(
    tmp_path: Path, answer: str | None, report: dict | None, line: str, found: tuple
) -> None:
    there = read(tmp_path, f"0@0 {CALL}", *([f"0@0= {answer}"] if answer else []), "0 ok")
    if report:
        there.status, there.report = "report", report
    here = read(tmp_path, f"0@0 {CALL}", f"0@0! {line}", "0 aborted call:fill")
    ((_, _, result, clause, why),) = check_calls(there, here, CASE)
    assert (result, clause) == found
    assert why


def test_a_declared_argument_that_must_not_be_null_belongs_to_the_description(tmp_path: Path) -> None:
    """The sanitizer stops before the call, so only the model has it."""
    there = Run("report", report={**NULL, "file": "a.c", "line": 3})
    here = read(tmp_path, "0@0 call fill p> n", "0@0! 0 open", "0 aborted call:fill")
    ((_, _, result, clause, why),) = check_calls(there, here, CASE)
    assert (result, clause) == ("contradicted", "returns")
    assert "null" in why
    there.report = OVERFLOW
    assert list(check_calls(there, here, CASE)) == []


def test_a_function_that_calls_what_no_run_may_call_leaves_the_call_open(tmp_path: Path) -> None:
    there = read(tmp_path, f"0@0 {CALL}", "0 refused system")
    here = read(tmp_path, f"0@0 {CALL}", "0@0! 0 open ends", "0 aborted call:fill")
    ((*_, verdict, clause, why),) = check_calls(there, here, CASE)
    assert (verdict, clause, "it calls system" in why) == ("undecided", "", True)


def test_calls_after_the_two_sides_part_are_not_evidence(tmp_path: Path) -> None:
    other = CALL.replace("i 4", "i 5")
    there = read(tmp_path, *(x for n in range(3) for x in (f"0@{n} {CALL}", f"0@{n}= {ANSWER}")), "0 ok")
    here = read(
        tmp_path,
        *(f"0@{n}{x}" for n, c in enumerate((CALL, other, CALL)) for x in (f" {c}", "! 0 kept")),
        "0 ok",
    )
    assert [row[1] for row in check_calls(there, here, CASE)] == [0]


def test_an_unset_value_read_in_the_called_function_leaves_the_call_open(tmp_path: Path) -> None:
    there = read(tmp_path, f"0@0 {CALL}", f"0@0= {ANSWER}", "0 ok")
    here = read(tmp_path, f"0@0 {CALL}", "0@0! 0 kept", "0 ok")
    there.memory = Run("report", report={"tool": "msan", "message": "use", "frames": [["fill", "a.c", 3]]})
    assert [row[2] for row in check_calls(there, here, CASE)] == ["undecided"]


def test_every_contradiction_counts_but_only_the_first_keep_their_input() -> None:
    checks = CallChecks()
    for n in range(KEPT + 5):
        checks.add(f"case {n}", 0, "contradicted", "ensures", "")
    checks.add("case", 0, "uncovered", "", "")
    checks.add("case", 0, "undecided", "", "why")
    assert (checks.checked, checks.contradicted, len(checks.contradictions)) == (KEPT + 5, KEPT + 5, KEPT)
    assert (checks.not_covered, checks.undecided.total()) == (1, 1)


def test_a_description_applies_to_calls_with_its_own_types() -> None:
    """One symbol can have several, as with ``printf``."""
    texts = [
        described("i32 (ptr)", "returns"),
        described("i32 (ptr, i32)", "returns"),
        described("void (i1)", "returns"),
    ]
    assert applying(texts, {"fill": {"i32 (ptr, i32)", "double (ptr)"}, "other": {"i32 (ptr)"}}) == [1]


def test_two_returned_values_are_passed_on_as_a_pair() -> None:
    text = lean_module(0, described("{ptr, i1} (ptr)", "returns; ensures result.1 = arg1 ∧ result.2"))
    assert "mem', .pair (.ptr result'1) (.int 1 result'2), after' =>" in text
    assert "Returned0 mem' arg1 (result'1, (result'2 == 1#1)) after'" in text


@pytest.mark.parametrize("silent", [True, False])
def test_a_description_says_whether_it_leaves_out_exceptions(silent: bool) -> None:
    text = lean_module(0, described("void ()", "returns or ends"), silent)
    assert f"leavesOutThrows := {str(silent).lower()}\n" in text


def test_descriptions_import_the_definitions_they_share() -> None:
    texts = [described("void (ptr)", f"returns; changes arg1, {size}") for size in (1, 2)]
    modules = lean_modules([0, 1], texts, ())
    own, shared = [modules.pop(f"Described{n}") for n in (0, 1)], modules
    assert shared and all(f"import {name}\n" in text for name in shared for text in own)
    assert not any("def taken'" in text for text in own) and "".join(shared.values()).count("def taken'") == 1


def test_a_truth_value_is_passed_on_as_one() -> None:
    text = lean_module(3, described("i1 (i1, i8)", "returns; ensures result → arg1"))
    assert "| [.int 1 arg1, .int 8 arg2], mem', .int 1 result', after' => let arg1 := arg1 == 1#1; " in text
    assert "Returned0 mem' arg1 arg2 (result' == 1#1) after'" in text
    assert 'arguments := "bc"' in text
