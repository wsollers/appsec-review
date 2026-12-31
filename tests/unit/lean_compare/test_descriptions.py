"""How recorded calls are counted for and against what an assumption says about the called function."""

from __future__ import annotations

from pathlib import Path
from typing import Any, cast

import pytest

from appsec_review.lean.compare.answers import read_answers
from appsec_review.lean.compare.descriptions import (
    KEPT,
    CallChecks,
    Used,
    applying,
    check_calls,
    lean_module,
    lean_modules,
    untried,
    unwatched,
    without_place,
)
from appsec_review.lean.compare.judge import Case, Run, parse
from appsec_review.lean.compare.run import Comparer, Comparison, read_runs
from appsec_review.lean.determination.frame import Code
from appsec_review.lean.determination.model import ModelVariable
from appsec_review.lean.determination.outside import Outside, Signature
from appsec_review.lean.extract.library import Library
from appsec_review.lean.extract.translate import Project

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


def test_a_kept_variable_that_the_model_does_not_have_is_unchecked() -> None:
    count, log = (ModelVariable(name, name, "int", 4, False) for name in ("count", "log"))
    d = Outside.read("external:note", Signature.read("note, compiled as void (), is not modeled."), (),
                     "returns; keeps variable(count); keeps variable(log)", [count, log])
    assert without_place(d, {"count"}) == ""
    assert unwatched(d, {"count"}) == ("keeps variable(log)",)
    assert unwatched(d, {"count", "log"}) == ()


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


def test_a_description_applies_to_calls_with_its_own_result() -> None:
    """Two files can declare the same arguments and another result."""
    kinds = ("i32 (ptr)", "void (ptr)", "i1 (ptr)", "{ptr, i8} (ptr)")
    texts = [described(kind, "returns") for kind in kinds]
    assert [applying(texts, {"fill": {kind}}) for kind in kinds] == [[0], [1], [2], [3]]


CODE = """target triple = "x86_64-unknown-linux-gnu"
declare i32 @fill(ptr)
declare double @half(double)
define i32 @calls(ptr %p) {
  %r = call i32 @fill(ptr %p)
  ret i32 %r
}
define i32 @alone(ptr %p) {
  %r = load i32, ptr %p
  ret i32 %r
}
"""


@pytest.mark.parametrize(("symbol", "applies"), [("calls", ["external:fill"]), ("alone", [])])
def test_a_description_that_cannot_be_checked_leaves_the_other_functions_alone(symbol: str, applies: list[str]) -> None:
    """No answer holds a ``double``. That is a reason for the functions that call ``half`` and for no other."""
    project = Project(("fill", "half"))
    project.add_unit("a.c", CODE)
    library = Library(project)
    kind = Signature.read("half, compiled as double (double), is not modeled.")
    rows = (described("i32 (ptr)", "returns"), Outside.read("external:half", kind, (), "returns"))
    nothing = cast(Any, None)
    result = Comparison(("a.c", symbol))
    calls = Comparer(library, nothing, nothing, nothing, Path(), rows).outside(library, result)
    assert (len(calls), list(result.described)) == (len(applies), applies)


@pytest.mark.parametrize(
    ("text", "left"),
    [
        ("returns; changes ptr(arg1), 4", ()),
        ("returns; changes ptr(ptr(arg1)), 4; changes arg1, 8", ("changes ptr(ptr(arg1)), 4",)),
        ("returns or throws", ("throws",)),
        ("returns or ends", ()),
        ("returns; changes arg1, 8; creates; ensures result.toInt = 0 \u2192 created(ptr(arg1))", ("creates",)),
        ("returns; requires arg1 \u2260 null; releases linked(x, arg1, ptr(x + 8))",
         ("releases linked(x, arg1, ptr(x + 8), from_heap(x))",)),
    ],
)
def test_what_no_chosen_answer_did_is_listed(text: str, left: tuple[str, ...]) -> None:
    """The choice looks one pointer deep and never throws. The rest depends on what the answers did: here nothing."""
    assert untried(described("i32 (ptr)", text)) == left


SIZED = "returns; creates; ensures result = null \u2228 (created(result) \u2227 writable(result, arg1.toNat * 8))"
#: ``make(n)`` or ``make(p)``, which returns something and has made a new object of 8 bytes.
RETURNS = "1 make {}>p r 1 {} 0 0 1 m 16 8 0000000000000000 0 0"


@pytest.mark.parametrize(
    ("kind", "text", "result", "left"),
    [
        ("ptr (i64)", SIZED, "n", ("creates",)),
        ("ptr (i64)", SIZED, "o 0 0", ()),
        ("ptr (i64)", SIZED, "o 0 4", ("creates",)),
        ("ptr (ptr)", "returns; creates", "n", ("creates",)),
        ("ptr (ptr)", "returns; creates", "o 0 0", ()),
        ("ptr (ptr)", "returns; creates; ensures created(result + -4)", "o 0 4", ()),
        ("ptr (ptr)", "returns; changes arg1, 8; creates; ensures created(result) \u2227 created(ptr(arg1))", "o 0 0", ("creates",)),
    ],
)
def test_a_new_object_that_is_the_result_counts_once_an_answer_returned_one(kind: str, text: str, result: str, left: tuple) -> None:
    d = described(kind, text)
    assert untried(d, (), Used()) == ("creates",)
    assert untried(d, (), used(RETURNS.format("l" if "i64" in kind else "p", result))) == left


def test_a_pointer_in_a_variable_that_the_call_may_change_is_listed() -> None:
    kind = Signature.read("fill, compiled as void (), is not modeled.")
    rows = [ModelVariable(name, name, "int *", 8, False) for name in ("head", "tail")]

    def left(text: str, code: Code, *pointers: str) -> tuple[str, ...]:
        return untried(Outside.read("external:fill", kind, (), text, rows, code), pointers)

    both = ("changes variables (the pointers in head, tail)",)
    assert left("returns; changes variables", Code(), "tail", "head") == both
    assert left("returns; changes variables", Code()) == ()
    assert left("returns", Code(written=("head",)), "head", "tail") == ("changes variables (the pointers in head)",)
    assert left("returns", Code(library=True), "head", "tail") == ()
    assert left("returns", Code(library=True, outer=("tail",)), "head", "tail") == ("changes variables (the pointers in tail)",)


def used(text: str, before: int = 0, variables: dict[int, str] | None = None) -> Used:
    found = Used()
    for answer in read_answers(text):
        found.add(answer, before, variables or {})
        before += len(answer.new)
    return found


#: ``make(&p)``, which returns 0 and leaves a new object of 4 bytes behind its argument.
MADE = "make p> r 0 0 1 a 0 {} ???????????????? 1 0 o {} 0 1 m 16 4 05000000 0 0"
MAKES = "returns; changes arg1, 24; creates; ensures result.toInt = 0 \u2192 created(ptr(arg1 + 8))"


@pytest.mark.parametrize(("place", "number", "before", "left"), [
    (8, 0, 0, ()), (0, 0, 0, ("creates",)), (8, 1, 2, ("creates",)),
], ids=["there", "elsewhere", "an older object"])
def test_an_answer_with_a_new_object_where_the_description_wants_it(place: int, number: int, before: int, left: tuple) -> None:
    d = described("i32 (ptr)", MAKES)
    assert untried(d, (), used("1 " + MADE.format(place, number), before)) == left


def test_a_description_that_does_not_say_where_a_new_object_goes_takes_any_place() -> None:
    d = described("i32 (ptr)", "returns; changes arg1, 24; creates")
    assert untried(d) == ("creates",)
    assert untried(d, (), used("1 " + MADE.format(16, 0))) == ()


LIST = ("returns; changes arg1, 8; creates; ensures result.toInt = 0 \u2192 "
        "linked(x, ptr(arg1), ptr(x + 8), created(x) \u2227 from_heap(x) \u2227 writable(x, 16))")


@pytest.mark.parametrize(("entries", "left"), [(1, ("creates",)), (2, ())])
def test_a_list_needs_an_answer_with_a_second_entry(entries: int, left: tuple[str, ...]) -> None:
    follows = "m 16 16 ???????????????????????????????? 1 8 o 1 0 " if entries == 2 else ""
    text = f"1 make p> r 0 0 1 a 0 0 ???????????????? 1 0 o 0 0 {entries} {follows}m 16 16 {'00' * 16} 1 8 n 0"
    assert untried(described("i32 (ptr)", LIST), (), used(text)) == left


@pytest.mark.parametrize(("released", "left"), [("1 p 0 0", 1), ("2 p 0 0 p 1 0", 0)])
def test_a_list_is_released_when_one_answer_releases_two_entries(released: str, left: int) -> None:
    d = described("void (ptr)", "returns; requires arg1 \u2260 null; releases linked(x, arg1, ptr(x + 8))")
    assert len(untried(d, (), used(f"1 fill p> r 0 0 0 0 {released}"))) == left


def test_a_variable_that_got_a_pointer_is_not_listed() -> None:
    rows = [ModelVariable(name, name, "int *", 8, False) for name in ("head", "tail")]
    d = Outside.read("external:fill", Signature.read("fill, compiled as void (), is not modeled."), (),
                     "returns; changes variables", rows, Code())
    found = used("1 fill > r 0 0 1 p 3 0 ???????????????? 1 0 n 0 0", variables={3: "head", 4: "tail"})
    assert untried(d, ("head", "tail"), found) == ("changes variables (the pointers in tail)",)


def rule(text: str, kind: str = "i32 (ptr)") -> str:
    return lean_module(0, described(kind, text)).partition("def rule")[2]


def test_the_choice_learns_where_a_new_object_goes_and_what_is_in_it() -> None:
    text = rule("returns; changes arg1, 24; creates; ensures result.toInt = 0 \u2192 created(ptr(arg1 + 8)) "
                "\u2227 writable(ptr(arg1 + 8), 48) \u2227 u32(ptr(arg1 + 8) + 4) = 7 \u2227 u16(arg1) = 2 \u2227 ptr(arg1 + 16) = null")
    changes, _, news = text.partition("released := ")
    assert all(x in changes for x in ("(8, .object)", "(0, .number 2 (2))", "(16, .null)"))
    assert "creates := true" in news and "sizes := [48]" in news and "inside := [(4, .number 4 (7))]" in news


def test_the_choice_learns_how_large_an_object_the_call_asks_for() -> None:
    asked = rule(SIZED, "ptr (i64)").partition("asked := fun")[2]
    assert "| [.int 64 arg1], mem' => [(0 + (((BitVec.toNat arg1 : Int) * (8 : Int)) : Int))]" in asked
    # What the call returns is not known yet when its answer is made up.
    late = rule("returns; creates; ensures created(result) \u2227 writable(result, u32(result))", "ptr (i64)")
    assert "mem' => []" in late.partition("asked := fun")[2]


def test_the_choice_learns_how_a_list_goes_on() -> None:
    text = rule(LIST)
    assert "(0, .object)" in text and "(0, .null)" in text.partition("released := ")[0]
    assert "inside := [(8, .object), (8, .null)]" in text and "sizes := [16]" in text
    gone = rule("returns; requires arg1 \u2260 null; releases linked(x, arg1, ptr(x + 8))", "void (ptr)")
    assert "CxxModel.Choose.entries (" in gone and ".dyn.size (arg1)" in gone


def test_a_new_object_that_the_description_puts_nowhere_may_go_into_any_range() -> None:
    assert "(0, .object)" in rule("returns; changes arg1, 8; creates")
    assert "(0, .object)" not in rule("returns; changes arg1, 8; creates; ensures created(result)", "ptr (ptr)")


def test_a_description_whose_memory_depends_on_the_result_has_its_own_reason() -> None:
    """Lean would only say that it does not know a name."""
    kind = Signature.read("sscanf, compiled as i32 (ptr, ptr, ptr), is not modeled.")
    d = Outside.read("external:sscanf", kind, (), "returns; scan arg2, arg1")
    assert without_place(d, set()) == "what the call stores depends on its result, which this check cannot use"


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
