"""Statements about models that call code outside themselves, and what may be assumed about that code."""
from __future__ import annotations

from dataclasses import replace
import re

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.render import NotRendered, fact_question
from appsec_review.lean.determination.result import DeterminationResult
from appsec_review.lean.determination.statement_check import assumption_task
from tests.unit.lean_determination.examples import FACT, FUNCTIONS, Target, claim
from tests.unit.lean_determination.scenes import COPY, NO_UB, Scene, ensures, left_open

R = V.UndecidedReason
RECV_TYPE = "i64 (i32, ptr, i64, i32)"
RECV = ("returns; changes arg2, arg3.toNat; ensures -1 ≤ result.toInt ∧ result.toInt ≤ arg3.toNat ∧ "
        "(result.toInt > 0 → plain(arg2, result.toInt))")


def calling(text: str | None, compiled: str = RECV_TYPE, symbol: str = "recv") -> Scene:
    return Scene.of("writable(out, cap.toNat)", outside={symbol: (compiled, text)})


def why(scene: Scene) -> NotRendered:
    with pytest.raises(NotRendered) as refused:
        scene.statement(NO_UB)
    return refused.value


def definition(source: str, name: str) -> str:
    found = re.search(rf"^def {name}[ :].*?(?=\n\n)", source, re.MULTILINE | re.DOTALL)
    assert found is not None
    return found.group()


def test_statement_is_about_every_behaviour_that_meets_the_assumptions() -> None:
    scene = Scene.of("n.toNat > 0", outside={"recv": (RECV_TYPE, RECV), "clock": ("i64 ()", "returns")})
    source = scene.statement(ensures("result.toInt = 0")).source
    assert "∀ (ext' : CxxModel.Ext), Outside ext' → ∀ (mem' : CxxModel.Mem)" in definition(source, "statement")
    assert "Outside ext' ∧ Allowed" in definition(source, "exercised")
    assert definition(source, "Outside").endswith("Outside0 ext' ∧ Outside1 ext'")
    assert "Model.t.parse.run ext' p n out cap mem'" in definition(source, "outcome")
    assert "ext'" not in definition(source, "Allowed")
    assert "Ext.none" not in source


def test_only_what_is_named_may_change() -> None:
    def kept(text: str) -> str:
        found = re.search(r"\.ok value' after' => after' = (\{.*?\}) ∧", calling(text).statement(NO_UB).source)
        assert found is not None
        return found[1]

    size = "(BitVec.toNat arg3 : Int)"
    assert kept("returns") == "{ mem' with calls := after'.calls }"
    assert kept("returns; changes arg2, arg3.toNat") == (
        f"{{ (taken' mem' after' arg2 {size}) with calls := after'.calls }}")
    assert kept("returns; creates") == "{ (grown' mem' after') with calls := after'.calls }"
    assert kept("returns; changes arg2, arg3.toNat; creates; changes arg2, 1") == (
        f"{{ (grown' (taken' (taken' mem' after' arg2 {size}) after' arg2 (1 : Int)) after')"
        " with calls := after'.calls }")
    assert kept("returns; creates; releases arg2; changes arg2, 1") == (
        "{ (grown' (released' (taken' mem' after' arg2 (1 : Int)) arg2) after') with calls := after'.calls }")
    assert kept("returns; changes arg2, 8 if arg2 ≠ null; changes arg2, 1") == (
        "{ (taken' (takenIf' mem' after' (decide ((arg2 ≠ CxxModel.Ptr.null))) arg2 (8 : Int)) after' arg2 (1 : Int))"
        " with calls := after'.calls }")


@pytest.mark.parametrize(("text", "other"), [
    ("returns", None), ("returns or throws", ".threw _ after' => after' = "),
    ("returns or ends", ".aborted place' after' => place' = \"recv\" ∧ after' = ")])
def test_call_may_only_end_in_the_ways_that_are_named(text: str, other: str | None) -> None:
    answer = definition(calling(text).statement(NO_UB).source, "Answer0")
    ways = [line for line in answer.splitlines() if line.startswith("  | ")]
    assert ways[0].startswith("  | .ok ") and ways[-1] == "  | _ => False"
    assert len(ways) == (2 if other is None else 3) and (other is None or ways[1].startswith(f"  | {other}"))


def test_range_that_may_change_has_to_be_writable() -> None:
    covered = definition(calling("returns; requires arg3.toNat < 9; changes arg2, arg3.toNat").statement(NO_UB).source,
                         "Covered0")
    assert "writable' mem' arg2 (BitVec.toNat arg3 : Int)" in covered and "< (9 : Int)" in covered


def test_range_that_may_change_under_a_condition_has_to_be_writable_only_then() -> None:
    row, scene = claim(Target()), calling("returns; changes arg2, 8 if arg2 ≠ null")
    covered = definition(scene.statement(NO_UB).source, "Covered0")
    assert covered.endswith("((arg2 ≠ CxxModel.Ptr.null) → (writable' mem' arg2 (8 : Int) = true))")
    text = "\n".join(scene.reading(row, scene.frozen(row)).lines)
    assert "It may change the 8 bytes at arg2 (only if arg2 is different from null when it is called), to anything" in text


def test_long_conditions_about_a_call_are_decided_part_by_part() -> None:
    needs = " ∧ ".join(f"i32(arg2 + {4 * number}) ≤ 0" for number in range(25))
    clauses = "returns; requires {0}; ensures {0}".format
    short, long = (calling(clauses(row)).statement(NO_UB).source for row in ("readable(arg2, 1)", needs))
    assert "instDecidableAnd" not in short
    for name in ("Covered0", "Returned0"):
        assert f"delta {name}; infer_instance" in short
        assert f"delta {name}; repeat' first\n    | with_reducible refine @instDecidableAnd" in long


def test_only_the_start_of_a_live_heap_object_can_be_released() -> None:
    source = calling("returns or throws; releases arg2").statement(NO_UB).source
    assert "(heap' mem' arg2 = true)" in definition(source, "Covered0")
    assert definition(source, "Answer0").count("(released' mem' arg2)") == 2


def test_a_new_object_is_compared_with_the_memory_before_the_call() -> None:
    row = claim(Target())
    scene = Scene.of(outside={"open": ("ptr ()", "returns; creates; ensures result = null ∨ created(result)")})
    assert "(created' mem' after' result' = true)" in definition(scene.statement(NO_UB).source, "Returned0")
    assert any("is the start of a live object that did not exist before the call" in line
               for line in scene.reading(row, scene.frozen(row)).lines)


def test_nothing_is_assumed_where_no_return_could_be_as_described() -> None:
    possible = "(∃ value' after', Answer0 mem' arg1 arg2 arg3 arg4 (.ok value' after')) →"
    assert possible in definition(calling(RECV).statement(NO_UB).source, "Outside0")
    assert possible not in definition(calling("returns; changes arg2, arg3.toNat").statement(NO_UB).source, "Outside0")


@pytest.mark.parametrize(("text", "part"), [
    ("the call is harmless", "has to start with 'returns'"),
    ("requires arg3.toNat < 9", "has to start with 'returns'"),
    ("returns; writes arg2", "'writes arg2' is not a clause"),
    ("returns; creates 3", "'creates 3' is not a clause"),
    ("returns; ensures", "'ensures' is not a clause"),
    ("returns; ensures result.toInt > 0; ensures result.toInt < 9", "ensures is given twice"),
    ("returns; requires arg1.toInt < arg1.toInt", "no call can meet"),
    ("returns; ensures result.toInt < result.toInt", "nothing can meet"),
    ("returns; ensures arg3.toNat > 2", "mentions neither the result nor memory after the call"),
    ("returns; changes arg2, 0 - 1", "changes: 0 - 1 is never more than 0 bytes"),
    ("returns; changes arg2", "changes: "),
    ("returns; changes arg2, 8 if", "changes: "),
    ("returns; changes arg2, 8 if arg3.toNat", "changes: 'arg3.toNat' is a number, not a condition"),
    ("returns; changes arg2, 8 if arg3.toNat ≥ 0", "always true, so it is no condition"),
    ("returns; changes arg2, 8 if result.toInt > 0", "changes: "),
    ("returns; changes arg2, 8 if arg2 ≠ null ∧ writable(arg2, 8)", "it belongs in 'requires'"),
    ("returns; releases", "'releases' is not a clause"),
    ("returns; releases arg3.toNat", "releases: 'arg3.toNat' is a number, not a pointer"),
    ("returns; ensures result.toInt = 0 → created(arg2)", "created(...) needs the clause 'creates'"),
    ("returns; requires created(arg2)", "requires: created(...) describes the call"),
    ("returns; releases arg2; releases arg2", "releases is given twice; two pointers could name the same object"),
    ("returns or throws or ends", "has to start with 'returns' or 'returns or throws' or 'returns or ends'"),
    ("ends", "has to start with 'returns'"),
    ("returns or ends; releases arg2", "releases: the program may end before the call releases anything"),
    ("returns; requires n.toNat > 0", "requires: "),
    ("returns; requires result.toInt > 0", "requires: "),
], ids=lambda row: re.sub(r"\W+", "-", row)[:40])
def test_assumption_without_an_exact_meaning_is_refused(text: str, part: str) -> None:
    refusal = why(calling(text))
    assert refusal.reason is R.PROPERTY_NOT_EXPRESSIBLE and refusal.subject == "external:recv"
    assert refusal.explanation.startswith("assumption external:recv: ") and part in refusal.explanation


def test_function_that_no_assumption_describes_is_named() -> None:
    scene = Scene.of(outside={"recv": (RECV_TYPE, None), "clock": ("i64 ()", "returns"), "send": (RECV_TYPE, None)})
    refusal = why(scene)
    assert refusal.reason is R.PROPERTY_NOT_EXPRESSIBLE and refusal.subject == "external:recv"
    assert "parse can call recv, send outside the model" in refusal.explanation
    assert "external:clock" not in refusal.explanation


@pytest.mark.parametrize("compiled", ["i32 (ptr, ...)", "void (ptr, i128)", "double (double)", "{ ptr, i64, i8 } (i32)", "{ double, i64 } (i32)"])
def test_value_without_a_meaning_in_the_language_is_refused(compiled: str) -> None:
    refusal = why(calling("returns", compiled))
    assert refusal.reason is R.PROPERTY_NOT_EXPRESSIBLE and f"recv is compiled as {compiled}" in refusal.explanation


def test_each_compiled_type_of_a_function_has_its_own_assumption() -> None:
    """A function such as ``printf`` is called with many lists of arguments."""
    kinds = {"log": ("void (ptr)", "returns"), "log/2": ("void (ptr, i32)", "returns; requires arg2.toInt > 0")}
    scene, row = Scene.of(outside=kinds), claim(Target())
    frozen = scene.frozen(row)
    source, text = frozen.statement.source, "\n".join(frozen.reading)
    assert "Outside0 ext' ∧ Outside1 ext'" in definition(source, "Outside")
    assert '(ext\' "log" [.ptr arg1] mem\')' in definition(source, "Outside0")
    assert '(ext\' "log" [.ptr arg1, .int 32 arg2] mem\')' in definition(source, "Outside1")
    assert "whatever log may do" in text and "log and log" not in text
    assert "compiled as void (ptr), " in text and "compiled as void (ptr, i32), " in text
    refusal = why(Scene.of(outside=kinds | {"log/2": ("void (ptr, i32)", None)}))
    assert refusal.subject == "external:log/2" and "no assumption says what that function does" in refusal.explanation


def test_one_call_cannot_have_answers_of_two_types() -> None:
    refusal = why(Scene.of(outside={"ask": ("i32 (ptr)", "returns"), "ask/2": ("i64 (ptr)", "returns")}))
    assert refusal.reason is R.PROPERTY_NOT_EXPRESSIBLE and refusal.subject == "external:ask/2"
    assert "ask is called with the same arguments as i32 (ptr) and as i64 (ptr)" in refusal.explanation


def test_model_whose_outside_functions_are_unknown_is_refused() -> None:
    assert why(Scene.of(outside={})).reason is R.TOOL_FAILURE


def test_function_that_ends_the_program_needs_no_assumption() -> None:
    assert calling(RECV).ending("assert_failed").statement(NO_UB) == calling(RECV).statement(NO_UB)
    assert "can call recv outside the model" in why(calling(None).ending("assert_failed")).explanation
    assert why(Scene.of(outside={}).ending("assert_failed")).reason is R.TOOL_FAILURE


def test_accepted_stop_is_no_answer_of_a_function_outside_the_model() -> None:
    scene = calling(RECV).ending("assert_failed")
    source = scene.statement(replace(NO_UB, may_abort=True)).source
    assert "| .aborted w a => s w a" in source and "by' = \"assert_failed\"" in source
    answers = source.split("Answer")[1].split("instance")[0]
    assert ".aborted" not in answers and "| _ => False" in answers


EXEC = "returns or ends; requires terminated(arg1); ensures result.toInt = -1"
MAY_STOP = replace(NO_UB, may_abort=True)


def starting(**others: tuple[str, str | None]) -> Scene:
    return Scene.of("writable(out, cap.toNat)", outside={"execv": ("i32 (ptr, ptr)", EXEC), **others})


def test_program_may_only_end_in_a_call_that_is_said_to_end_it() -> None:
    source = starting(clock=("i64 ()", "returns")).statement(MAY_STOP).source
    assert "by' = \"execv\"" in source and "by' = \"clock\"" not in source
    assert "| .aborted w a => s w a" not in starting().statement(NO_UB).source
    both = starting().ending("assert_failed").statement(MAY_STOP).source
    assert "by' = \"assert_failed\"" in both and "by' = \"execv\"" in both
    with pytest.raises(NotRendered, match="may_abort: nothing that .* can reach ends the program"):
        calling("returns or throws").statement(MAY_STOP)


def test_fact_about_an_object_need_not_hold_after_a_call_that_ended_the_program() -> None:
    scene = starting()
    function, fact = scene.manifest.function("parse"), replace(FACT, lean_expr="u32(p) ≤ 4")
    assert function is not None
    assert fact_question(fact, function, scene.contract, scene.manifest).stops == (("execv", ("parse",)),)


@pytest.mark.parametrize("forks", [False, True], ids=["alone", "forks"])
def test_reading_says_what_it_means_that_a_call_ends_the_program(forks: bool) -> None:
    row = claim(Target())
    scene = starting(**({"fork": ("i32 ()", "returns")} if forks else {}))
    plain = "\n".join(scene.reading(row, scene.frozen(row)).lines)
    reading = scene.reading(row, scene.frozen(row, MAY_STOP))
    text, warnings = "\n".join(reading.lines), "\n".join(reading.warnings)
    for lines in (plain, text):
        assert "A covered call to execv returns or ends the program there, without undefined behaviour." in lines
        assert "If execv ends the program, or another program takes its place, no code after the call runs." in lines
        assert "Otherwise such an end makes it false." in lines
    assert "THE PROGRAM MAY STOP" in text and "THE PROGRAM MAY STOP" not in plain
    assert "is assumed about calls to execv and as a place where the program may stop" in text
    assert "What takes the place of the program in execv, if anything, and what that does." in text
    assert "What takes the place" not in plain
    assert ("After fork, two copies of the program run" in text) is forks and "two copies" not in plain
    assert "That a call to execv which does not return ends the program is what the contract says." in warnings
    assert "The code only says that a call there never returns" not in warnings
    mixed = scene.ending("assert_failed")
    assert "That the whole program ends in assert_failed is assumed. The code only says that a call there never" in (
        "\n".join(mixed.reading(row, mixed.frozen(row, MAY_STOP)).warnings))


def test_reading_says_what_is_assumed_about_each_function() -> None:
    row = claim(Target())
    scene = Scene.of("writable(out, cap.toNat)", outside={
        "recv": (RECV_TYPE, RECV), "log_line": ("void (ptr)", "returns or throws; creates")})
    reading = scene.reading(row, scene.frozen(row))
    text = "\n".join(reading.lines)
    for part in (
        "whatever log_line and recv may do within the assumptions below",
        "recv is outside the model. It is called by parse, compiled as i64 (i32, ptr, i64, i32)",
        "covers a call to recv only if this is true when it is made: arg2 points to at least arg3 (unsigned) bytes of "
        "live memory that may be written.",
        "returns, without undefined behaviour. It may change the arg3 (unsigned) bytes at arg2, to anything, and "
        "nothing else. It creates no new objects",
        "Once recv has returned, this is true: ",
        "result.toInt > 0 → plain(arg2, result.toInt)",
        "The assumption covers every call to log_line.",
        "log_line returns or throws an exception, without undefined behaviour. It changes no memory. It may create new",
        "Nothing is assumed about what log_line returns.",
        "equal calls may get different answers",
        "What log_line and recv may do outside the program's memory",
        "enters the statement only as what is assumed about calls to recv",
    ):
        assert part in text
    assert "external:" not in text
    assert any("Nothing is required of arg1 of log_line" in line for line in reading.warnings)
    assert not any("of recv" in line for line in reading.warnings)


@pytest.mark.parametrize(("needs", "warned"), [
    ("", True), ("; requires from_malloc(arg1)", False), ("; requires readable(arg1, 9) ∧ from_new(arg1)", False),
    ("; requires from_malloc(arg1) ∨ readable(arg1, 9)", True),
], ids=["open", "malloc", "new", "one-of-two"])
def test_reading_says_what_a_function_releases(needs: str, warned: bool) -> None:
    row = claim(Target())
    scene = Scene.of(outside={"close": ("i32 (ptr)", f"returns{needs}; releases arg1"), "log": ("void (ptr)", "returns")})
    reading = scene.reading(row, scene.frozen(row))
    text = "\n".join(reading.lines)
    assert "always releases the heap object that starts at arg1, and no other. Any later use or release of that " in text
    assert "false, and so does this call if the pointer is null, was already released or is not the start of" in text
    assert "It creates no new objects and releases none." in text
    assert any("where the object that close releases comes from" in line for line in reading.warnings) is warned
    # Said even when the source is required, because what is left out has to be seen without knowing the finding.
    assert "an object that close releases came from the function that belongs to this one is not checked" in text


def test_reading_says_nothing_about_releases_when_nothing_is_released() -> None:
    assert "belongs to this one" not in "\n".join(calling(RECV).frozen(claim(Target())).reading)


def test_reading_does_not_list_functions_that_cannot_be_called() -> None:
    scene = Scene.of(target=Target(scope=("parse", "read_u16", "serve")), assumption_ids=("external:recv",),
                     outside={"recv": (RECV_TYPE, RECV), "getpid": ("i32 ()", None)})
    other = tuple(replace(row, assumption_ids=("external:getpid",)) if row.function_id == "serve" else row
                  for row in scene.manifest.functions)
    scene, row = replace(scene, manifest=replace(scene.manifest, functions=other)), claim(Target())
    frozen = scene.frozen(row)
    assert "external:recv" in frozen.assumption_ids and "getpid" not in "\n".join(frozen.reading)


def test_checker_of_the_assumption_sees_what_the_statement_takes_from_it() -> None:
    scene = calling(RECV)
    recv, stated = scene.contract.assumptions[-1], "\n".join(scene.frozen(claim(Target())).reading)
    reading = assumption_task(recv, (), manifest=scene.manifest).request.reading
    assert "-1 is at most the returned value" in "\n".join(reading)
    assert all(row in stated for row in reading)


@pytest.mark.parametrize(("text", "warned"), [
    ("returns; ensures result.toInt = 5", True),
    ("returns; ensures arg3.toNat > 2 → result.toInt = arg1.toInt", True),
    ("returns; changes arg2, 4; ensures u32(arg2) = arg3.toNat", True),
    ("returns; ensures result.toInt ≥ 0", False),
    (RECV, False),
], ids=["constant", "only-sometimes", "in-memory", "range", "recv"])
def test_reading_warns_about_an_answer_that_never_varies(text: str, warned: bool) -> None:
    row, scene = claim(Target()), calling(text)
    found = [line for line in scene.reading(row, scene.frozen(row)).warnings if "always gets the same answer" in line]
    assert bool(found) is warned


@pytest.mark.parametrize(("rule", "text", "possible"), [
    ("CWE-787", RECV, True),
    ("CWE-787", "returns; requires readable(arg2, arg3.toNat)", False),
    ("CWE-787", "returns", False),
    ("CWE-908", "returns; requires plain(arg2, arg3.toNat)", True),
    ("CWE-908", "returns; requires lacks(arg2, 0x25)", True),
    ("CWE-415", "returns; releases arg2", True),
    ("CWE-416", "returns; releases arg2", True),
    ("CWE-416", "returns; requires from_malloc(arg2)", True),
    ("CWE-415", "returns; requires writable(arg2, 1)", False),
])
def test_fault_can_be_a_call_that_the_assumption_does_not_cover(rule: str, text: str, possible: bool) -> None:
    scene = Scene.of(parameters=COPY[:2], outside={"recv": (RECV_TYPE, text)})
    result = scene.freeze(claim(Target(), cwe=rule, hint=None))
    assert isinstance(result, FrozenProposition) is possible
    if isinstance(result, DeterminationResult):
        assert result.undecided_reason is R.PROPERTY_NOT_EXPRESSIBLE


def test_callee_that_leaves_the_model_counts_too() -> None:
    """The assumption is recorded for the function with the call, which can be deeper than the one asked about."""
    scene = calling(RECV)
    direct, helper = scene.manifest.function("parse"), scene.manifest.function("read_u16")
    assert direct is not None and helper is not None and FUNCTIONS[0].linkage_name == "read_u16"
    moved = {"parse": replace(direct, assumption_ids=()), "read_u16": replace(helper, assumption_ids=("external:recv",))}
    manifest = replace(scene.manifest, functions=tuple(moved.get(row.function_id, row)
                                                       for row in scene.manifest.functions))
    question = replace(scene, manifest=manifest).question(NO_UB)
    assert [(row.symbol, row.callers) for row in question.outside] == [("recv", ("read_u16",))]
