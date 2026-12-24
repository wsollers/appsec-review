"""Statements about models that call code outside themselves, and what may be assumed about that code."""
from __future__ import annotations

from dataclasses import replace
import re

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.expressions import ExpressionError, glossary, say
from appsec_review.lean.determination.helper_module import with_definitions
from appsec_review.lean.determination.libraries import UnusedName
from appsec_review.lean.determination.model import BoundaryBody, BoundaryFunction, ReturnReason
from appsec_review.lean.determination.outside import Outside, Signature
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.render import NotRendered, fact_question
from appsec_review.lean.determination.result import DeterminationResult
from appsec_review.lean.determination.statement_check import assumption_task
from tests.unit.lean_determination.examples import FACT, FUNCTIONS, Target, claim
from tests.unit.lean_determination.scenes import COPY, NO_UB, Scene, ensures, left_open

R, K = V.UndecidedReason, V.ModelErrorKind
RECV_TYPE = "i64 (i32, ptr, i64, i32)"
RECV = ("returns; changes arg2, arg3.toNat; ensures -1 ≤ result.toInt ∧ result.toInt ≤ arg3.toNat ∧ "
        "(result.toInt > 0 → plain(arg2, result.toInt))")


def calling(text: str | None, compiled: str = RECV_TYPE, symbol: str = "recv") -> Scene:
    return Scene.of("writable(out, cap.toNat)", outside={symbol: (compiled, text)})


def described(symbol: str, text: str, compiled: str = "i32 (ptr, ptr, ptr, i32, ptr)", more: str = "") -> Outside:
    signature = Signature.read(f"{symbol}, compiled as {compiled}, is not modeled.{more}")
    return Outside.read(f"external:{symbol}", signature, ("parse",), text)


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
    called = "(calledBack' mem' after' [arg2] [])"  # a call with the address of a function can run it
    assert kept("returns") == f"{{ {called} with calls := after'.calls }}"
    assert kept("returns; requires arg2 = null ∨ initialized(arg2, 1)") == "{ mem' with calls := after'.calls }"
    assert kept("returns; changes arg2, arg3.toNat") == (
        f"{{ (taken' mem' after' arg2 {size}) with calls := after'.calls }}")
    assert kept("returns; creates") == f"{{ (grown' {called} after') with calls := after'.calls }}"
    assert kept("returns; changes arg2, arg3.toNat; creates; changes arg2, 1") == (
        f"{{ (grown' (taken' (taken' mem' after' arg2 {size}) after' arg2 (1 : Int)) after')"
        " with calls := after'.calls }")
    assert kept("returns; creates; releases arg2; changes arg2, 1") == (
        "{ (grown' (released' (taken' mem' after' arg2 (1 : Int)) arg2) after') with calls := after'.calls }")
    assert kept("returns; changes arg2, 8 if arg2 ≠ null; changes arg2, 1") == (
        "{ (taken' (takenIf' mem' after' (decide ((arg2 ≠ CxxModel.Ptr.null))) arg2 (8 : Int)) after' arg2 (1 : Int))"
        " with calls := after'.calls }")
    # The list is the one before the call, also if the call changes the pointers in it.
    links = "(fun x'' => ((pointer' mem' (moved' x'' (8 : Int))).getD .null)) mem'.dyn.size arg2"
    assert kept("returns; releases linked(x, arg2, ptr(x + 8)); changes arg2, 16") == (
        f"{{ (releasedList' {links} (taken' mem' after' arg2 (16 : Int))) with calls := after'.calls }}")


def test_every_entry_of_a_list_has_to_be_an_object_that_can_be_released() -> None:
    def covered(needs: str) -> str:
        return definition(calling(f"returns{needs}; releases linked(x, arg2, ptr(x + 8))").statement(NO_UB).source, "Covered0")

    start = "(linked' mem' arg2 (fun x'' => ((pointer' mem' (moved' x'' (8 : Int))).getD .null)) (fun x'' => decide ("
    assert covered("").count(start) == 1 and f"{start}heap' mem' x'' = true))" in covered("")
    said = covered("; requires linked(x, arg2, ptr(x + 8), from_heap(x) ∧ u8(x) = 1)")
    assert said.count(start) == 1 and "number' mem' x'' 1" in said
    assert covered("; requires linked(x, arg2, ptr(x + 8), from_new(x))").count(start) == 1
    # Another list, or another start of it, says nothing about the entries that are released.
    for other in ("linked(x, arg2, ptr(x + 16), from_heap(x))", "linked(x, ptr(arg2), ptr(x + 8), from_heap(x))"):
        assert covered(f"; requires {other}").count(start) == 1


@pytest.mark.parametrize(("text", "other"), [
    ("returns", None), ("returns or throws", ".threw _ after' => after' = "),
    ("returns or ends", ".aborted place' after' => place' = \"recv\" ∧ after' = ")])
def test_call_may_only_end_in_the_ways_that_are_named(text: str, other: str | None) -> None:
    answer = definition(calling(text).statement(NO_UB).source, "Answer0")
    ways = [line for line in answer.splitlines() if line.startswith("  | ")]
    assert ways[0].startswith("  | .ok ") and ways[-1] == "  | _ => False"
    assert len(ways) == (2 if other is None else 3) and (other is None or ways[1].startswith(f"  | {other}"))


@pytest.mark.parametrize("compiled", [RECV_TYPE, "void (i32, ptr, i64, i32)"], ids=["result", "no-result"])
def test_call_that_always_throws_has_no_way_back(compiled: str) -> None:
    source = calling("throws; requires arg3.toNat > 0; releases arg2; creates", compiled).statement(NO_UB).source
    assert [line for line in definition(source, "Answer0").splitlines() if line.startswith("  | ")] == [
        "  | .threw _ after' => after' = { (grown' (released' mem' arg2) after') with calls := after'.calls }",
        "  | _ => False"]
    assert "Returned0" not in source and "∃" not in definition(source, "Outside0")
    assert "heap' mem' arg2 = true" in definition(source, "Covered0")


def test_reading_says_that_a_call_never_returns() -> None:
    row, scene = claim(Target()), calling("throws; changes arg2, 8; releases arg2")
    reading = scene.reading(row, scene.frozen(row))
    text = "\n".join(reading.lines)
    assert "A covered call to recv never returns: it always throws an exception, without undefined behaviour. It may" in text
    assert "It creates no new objects and always releases the heap object that starts at arg2, and no other." in text
    assert "No code after a covered call to recv runs, except what handles the exception." in text
    assert "Nothing is assumed about which exception it is, or about what recv writes." in text
    assert "Once recv has returned" not in text and "what recv returns" not in text
    [warning] = [line for line in reading.warnings if "never returns" in line]
    assert "every call the assumption covers throws." in warning and "compiled code" not in warning


def test_compiled_code_that_can_return_contradicts_a_call_that_always_throws() -> None:
    def built(text: str, kind: V.ReturnKind = V.ReturnKind.RETURNS) -> Scene:
        body = BoundaryBody("recv", "src/net.cpp", None, False, (
            ReturnReason(V.ReturnKind.THROWS, "It throws an exception.", None, None), ReturnReason(kind, "It returns.", None, 7)), ())
        row = BoundaryFunction.of("recv", V.BoundarySource.CONTRACT, ("external:recv",), (body,), changed=())
        scene = calling(text)
        return replace(scene, manifest=replace(scene.manifest, boundary_functions=(row,)))

    refusal = why(built("throws"))
    assert refusal.explanation == ("assumption external:recv: throws: the compiled code of recv can return. "
                                   "It returns. (src/net.cpp:7)")
    assert why(built("throws; requires arg3.toNat ≥ 0")).explanation == refusal.explanation, "this is always true"
    row, limited = claim(Target()), built("throws; requires arg3.toNat > 0")
    assert any("Its compiled code can return: It returns. (src/net.cpp:7)" in line
               for line in limited.reading(row, limited.frozen(row)).warnings)
    assert built("throws", V.ReturnKind.ENDLESS_LOOP).statement(NO_UB) and built("returns or throws").statement(NO_UB)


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


def test_printf_is_covered_only_if_the_arguments_fit_the_format() -> None:
    scene = calling("returns; format arg3; changes arg1, arg2.toNat; changes arg5, 4 if arg4.toInt > 0",
                    "i32 (ptr, i64, ptr, i32, ptr, i1)", "snprintf")
    covered = definition(scene.statement(NO_UB).source, "Covered0")
    assert ("(format' mem' arg3 [.int 32 arg4, .ptr arg5, .int 1 (CxxModel.b2i 1 arg6)] "
            "[(arg1, (BitVec.toNat arg2 : Int)), (arg5, if ((BitVec.toInt arg4) > (0 : Int)) then (4 : Int) else 0)] "
            "= true)") in covered


def test_format_that_does_not_fit_can_also_be_seen_as_a_write() -> None:
    """A %n stores through the argument, so the native run may report a write out of bounds there."""
    assert K.OUT_OF_BOUNDS_WRITE in described("printf", "returns; format arg1").detects
    assert K.OUT_OF_BOUNDS_WRITE not in described("printf", "returns; requires lacks(arg1, 0x25)").detects


FIXED = " It takes {} fixed arguments and then a variable number of others."


@pytest.mark.parametrize(("symbol", "at", "more", "printed"), [
    ("snprintf", 3, "", "[.int 32 arg4, .ptr arg5]"),
    ("printf", 1, "", "[.ptr arg2, .ptr arg3, .int 32 arg4, .ptr arg5]"),
    ("snprintf", 2, "", "arg2 is not arg3, which is where snprintf takes its format"),
    ("_Z4notePKcS0_z", 2, "", "[.ptr arg3, .int 32 arg4, .ptr arg5]"),
    ("_Z4notePKcS0_iz", 1, FIXED.format(4), "[.ptr arg5]"),
    ("trace", 2, FIXED.format(5), "[]"),
    ("trace", 3, FIXED.format(2), "arg3 is not one of the arguments that every call has"),
], ids=["known", "first", "wrong-place", "mangled", "fixed-between", "none-left", "not-fixed"])
def test_arguments_that_a_format_prints_come_after_the_fixed_ones(symbol: str, at: int, more: str, printed: str) -> None:
    try:
        covered = described(symbol, f"returns; format arg{at}", more=more).definitions(0)[0]
    except ExpressionError as refused:
        covered = str(refused)
    assert (f"format' mem' arg{at} {printed} [] = true" if printed.startswith("[") else printed) in covered


@pytest.mark.parametrize(("symbol", "text", "refusal"), [
    ("_Z4notePKcS0_z", "returns; requires terminated(arg2)", "Add the clause 'format P'"),
    ("printf", "returns", "Add the clause 'format P'"),
    ("printf", "returns; requires lacks(arg1, 0x25)", None),
    ("printf", "returns; requires terminated(arg2) ∨ lacks(arg1, 0x25)", "Add the clause 'format P'"),
    ("fprintf", "returns; requires lacks(arg1, 0x25)", "Add the clause 'format P'"),
    ("open", "returns; requires terminated(arg1)", None),
    ("vsnprintf", "returns; requires terminated(arg3)", "no clause can describe vsnprintf"),
    ("__isoc23_sscanf", "returns; requires terminated(arg1) ∧ terminated(arg2)", "no clause can describe __isoc23_sscanf"),
    ("_Z5notevPKcP13__va_list_tag", "returns; requires terminated(arg1)", "no clause can describe"),
], ids=["mangled", "nothing-said", "no-conversions", "only-maybe", "lacks-elsewhere", "open", "va-list", "scanf", "own-va-list"])
def test_format_that_may_not_fit_is_never_passed_over(symbol: str, text: str, refusal: str | None) -> None:
    if refusal is None:
        assert described(symbol, text).covered is not None
    else:
        with pytest.raises(ExpressionError, match=re.escape(refusal)):
            described(symbol, text)
        assert why(calling(text, "i32 (ptr, ptr, ptr, i32, ptr)", symbol)).reason is R.PROPERTY_NOT_EXPRESSIBLE


def test_reading_says_what_a_format_requires() -> None:
    row, scene = claim(Target()), calling("returns; format arg3; changes arg1, arg2.toNat", "i32 (ptr, i64, ptr, i32, ptr)",
                                          "snprintf")
    text = "\n".join(scene.reading(row, scene.frozen(row)).lines)
    for part in ("the text at arg3 is a printf format that fits arg4 and arg5, and nothing it reads is in the arg2 (unsigned) "
                 "bytes at arg1", "In the exact notation: format(arg3) ∧ writable(arg1, arg2.toNat)",
                 "format(p): the bytes from p up to the first zero byte are a format",
                 "if the format can be any text, there are calls that do not fit"):
        assert part in text


SCAN, SCAN_TYPE = "returns; scan arg2, arg1", "i32 (ptr, ptr, ptr, ptr)"


def test_scan_changes_only_the_places_that_its_result_counts() -> None:
    source = calling(f"{SCAN}; ensures result.toInt ≥ 0 ∨ arg3 = null", SCAN_TYPE, "__isoc99_sscanf").statement(NO_UB).source
    places = "((places' mem' arg2 [.ptr arg3, .ptr arg4]).getD [])"
    assert "(scan' mem' arg2 arg1 [.ptr arg3, .ptr arg4] = true)" in definition(source, "Covered0")
    assert (f"∃ result' : BitVec 32, value' = .int 32 result' ∧ after' = {{ (takenFirst' mem' after' (BitVec.toInt result') "
            f"{places}) with calls := after'.calls }} ∧ Returned0") in definition(source, "Answer0")
    returned = definition(source, "Returned0")
    assert f"(assigned' after' (BitVec.toInt result') {places} = true) ∧ (" in returned and "≥ (0 : Int)" in returned


@pytest.mark.parametrize(("symbol", "text", "refusal"), [
    ("sscanf", SCAN, None),
    ("sscanf", f"{SCAN}; requires arg3 ≠ null; ensures result.toInt ≤ 1", None),
    ("sscanf", "returns; requires terminated(arg1)", "Add the clause 'scan arg2, arg1'"),
    ("sscanf", "returns; format arg2", "Add the clause 'scan arg2, arg1'"),
    ("sscanf", "returns; scan arg1, arg2", "so the clause has to be 'scan arg2, arg1'"),
    ("sscanf", "returns; scan arg2 + 1, arg1", "so the clause has to be 'scan arg2, arg1'"),
    ("sscanf", "returns; scan arg2", "scan: "),
    ("sscanf", f"{SCAN}; scan arg2, arg1", "scan is given twice"),
    ("sscanf", f"{SCAN}; changes arg3, 8", "besides it the text can only have"),
    ("sscanf", f"{SCAN}; format arg2", "besides it the text can only have"),
    ("sscanf", "returns or ends; scan arg2, arg1", "besides it the text can only have"),
    ("fscanf", SCAN, "only sscanf and __isoc99_sscanf can be described with it, not fscanf"),
    ("__isoc23_sscanf", SCAN, "only sscanf and __isoc99_sscanf can be described with it"),
    ("read_all", SCAN, "only sscanf and __isoc99_sscanf can be described with it"),
], ids=["plain", "with-conditions", "missing", "printf", "swapped", "elsewhere", "one-place", "twice", "changes", "both-formats",
        "ends", "file", "c23", "other"])
def test_scan_is_only_for_sscanf_and_says_all_that_changes(symbol: str, text: str, refusal: str | None) -> None:
    if refusal is None:
        assert described(symbol, text, SCAN_TYPE).scan is not None
    else:
        with pytest.raises(ExpressionError, match=re.escape(refusal)):
            described(symbol, text, SCAN_TYPE)


def test_reading_says_which_places_a_scan_changes() -> None:
    row, scene = claim(Target()), calling(SCAN, SCAN_TYPE, "sscanf")
    text = "\n".join(scene.reading(row, scene.frozen(row)).lines)
    for part in ("the text at arg2 is a constant and a scanf format that fits arg3 and arg4, and the text at arg1 ends in a zero",
                 "In the exact notation: scan(arg2, arg1)",
                 "It may change the first n places that the conversions of the text at arg2 store to (n is the returned value; "
                 "with -1 it can be any number of them from the first on), to anything",
                 "Every later place keeps what it held before the call",
                 "scan(p, q): the bytes from p up to the first zero byte are a format for scanf",
                 "The manual of glibc does not say what happens then"):
        assert part in text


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
    ("returns; releases linked(x, arg2, ptr(x + 8), from_heap(x))", "releases: expected ')' but found ','"),
    ("returns; releases linked(x, arg2, arg2)", "releases: "),
    ("returns; releases linked(x, null, ptr(x + 8))", "releases: "),
    ("returns; releases linked(x, arg2, ptr(x + 8)); releases arg2", "releases is given twice"),
    ("returns; changes arg2, 8 if linked(x, arg2, ptr(x + 8), from_heap(x))", "it belongs in 'requires'"),
    ("returns; ensures result.toInt = 0 → linked(x, ptr(arg2), ptr(x + 8), created(x) ∧ from_heap(x))",
     "created(...) needs the clause 'creates'"),
    ("returns; ensures result.toInt = 0 → created(arg2)", "created(...) needs the clause 'creates'"),
    ("returns; requires created(arg2)", "requires: created(...) describes the call"),
    ("returns; releases arg2; releases arg2", "releases is given twice; two pointers could name the same object"),
    ("returns or throws or ends", "has to start with 'returns' or 'returns or throws' or 'returns or ends' or 'throws'"),
    ("throws; ensures result.toInt = 0", "ensures: it says what is true once the call has returned, and with 'throws'"),
    ("ends", "has to start with 'returns'"),
    ("returns; format", "'format' is not a clause"),
    ("returns; format arg3.toNat", "format: 'arg3.toNat' is a number, not a pointer"),
    ("returns; format arg2 + 1", "format: arg2 + 1 is not one of the arguments that every call has"),
    ("returns; format arg2; format arg2", "format is given twice; a call has one format"),
    ("returns; requires format(arg2)", "requires: "),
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


@pytest.mark.parametrize("compiled", ["i32 (ptr, ...)", "void (ptr, i128)", "float (float)", "{ ptr, i64, i8 } (i32)", "{ float, i64 } (i32)"])
def test_value_without_a_meaning_in_the_language_is_refused(compiled: str) -> None:
    refusal = why(calling("returns", compiled))
    assert refusal.reason is R.PROPERTY_NOT_EXPRESSIBLE and f"recv is compiled as {compiled}" in refusal.explanation


def test_doubles_are_compared_by_their_bits_and_read_as_whole_numbers() -> None:
    row = described("scale", "returns; requires trunc(arg1) < 100; ensures finite(arg1) → result = arg1 ∨ trunc(result) = 0",
                    "double (double)")
    text = "\n".join(row.definitions(0))
    assert "[.fp 64 arg1]" in text and "value' = .fp 64 result'" in text and "∃ result' : (CxxModel.Fp 64)" in text
    # The fraction of NaN has no value, so a call with it is not covered.
    assert "((arg1).trunc.isSome = true)" in definition(f"{text}\n\n", "Covered0")
    assert "the same bits as" in say(row.ensures) and "arg1 (a double)" in " ".join(row.reading())


def test_a_double_that_is_no_nan_can_still_be_infinite() -> None:
    row = described("strtod", "returns; requires ¬ nan(arg1); ensures ¬ nan(result)", "double (double)")
    text = "\n".join(row.definitions(0))
    assert "¬((arg1).isNaN = true)" in text and "¬((result').isNaN = true)" in text and "trunc" not in text
    assert say(row.ensures) == "it is not true that [the returned value is a NaN]"
    assert any("Infinity is not one of them." in line for line in glossary((row.ensures,)))


@pytest.mark.parametrize("text", ["arg1 < result", "arg1 + 1 = result", "arg1 = 0", "finite(arg2)", "nan(arg2)", "arg1.toInt = 0"])
def test_no_other_arithmetic_with_doubles_can_be_written(text: str) -> None:
    with pytest.raises(ExpressionError):
        described("scale", f"returns; ensures {text}", "double (double, i32)")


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
    source = with_definitions(scene.statement(replace(NO_UB, may_abort=True)))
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
    assert "| .aborted w a => s w a" not in with_definitions(starting().statement(NO_UB))
    both = starting().ending("assert_failed").statement(MAY_STOP).source
    assert "by' = \"assert_failed\"" in both and "by' = \"execv\"" in both
    with pytest.raises(NotRendered, match="may_abort: nothing that .* can reach ends the program"):
        calling("returns or throws").statement(MAY_STOP)


def test_call_that_ends_the_program_has_not_released_the_object() -> None:
    scene = calling("returns or ends; releases arg2; creates; changes arg2, 4")
    source = scene.statement(MAY_STOP).source
    ends = {line.split("=>")[0].split()[1]: line for line in source.splitlines() if line.startswith(("  | .ok ", "  | .aborted "))
            and "with calls" in line}
    assert "{ (grown' (released' (taken' mem' after' arg2 (4 : Int)) arg2) after') with" in ends[".ok"]
    assert "{ (grown' (taken' mem' after' arg2 (4 : Int)) after') with" in ends[".aborted"]
    row = claim(Target())
    text = "\n".join(scene.reading(row, scene.frozen(row, MAY_STOP)).lines)
    assert "releases, if it returns, the heap object that starts at arg2, and no other." in text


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


@pytest.mark.parametrize(("needs", "warned"), [
    ("", True), ("; requires linked(x, arg1, ptr(x), from_heap(x))", True),
    ("; requires linked(x, arg1, ptr(x), from_malloc(x))", False), ("; requires from_malloc(arg1)", True),
], ids=["open", "heap", "malloc", "only-the-first"])
def test_reading_says_that_a_whole_list_is_released(needs: str, warned: bool) -> None:
    row = claim(Target())
    scene = Scene.of(outside={"close": ("i32 (ptr)", f"returns{needs}; releases linked(x, arg1, ptr(x))")})
    reading = scene.reading(row, scene.frozen(row))
    text = "\n".join(reading.lines)
    assert ("releases the heap object that starts at each entry of a list, and no other. The entries are at x, which is first "
            "[arg1] and then each time [the pointer stored at x] until that is null. If [arg1] is null, there are none.") in text
    assert any("where the objects that close releases come from" in line for line in reading.warnings) is warned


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
    """The checker reads it as for a statement that uses ``errno``, because some other statement may."""
    place = ("ptr ()", "returns; ensures result = errno ∧ unchanged(errno, 4)")
    scene = Scene.of("writable(out, cap.toNat)", outside={"recv": (RECV_TYPE, RECV), "__errno_location": place})
    recv, stated = scene.contract.assumptions[-2], "\n".join(scene.frozen(claim(Target())).reading)
    reading = assumption_task(recv, (), manifest=scene.manifest).request.reading
    assert "-1 is at most the returned value" in "\n".join(reading)
    assert all(row in stated for row in reading)


GRANTED = "The description takes this for granted, and a search of every program decides whether it holds: "


def limited(statement: str, recv: str = RECV, words: str = "It waits for bytes.") -> tuple[str, ...]:
    """What the checker reads about ``recv``, whose description takes ``statement`` for granted."""
    scene = Scene.of("writable(out, cap.toNat)", outside={"recv": (RECV_TYPE, recv)})
    row = scene.contract.assumptions[-1]
    limit = replace(row, assumption_id="limit:net/no-hook", kind=V.AssumptionKind.PROGRAM_CODE, statement=statement,
                    guarantor=V.Guarantor.COMPONENT_OWNER, formal_role=V.FormalRole.AMBIENT, lean_expr=None,
                    not_used=(UnusedName("set_hook"),))
    row = replace(row, statement=words, limits=(limit.assumption_id,))
    contract = replace(scene.contract, assumptions=(*scene.contract.assumptions[:-1], row, limit))
    return assumption_task(row, (), manifest=scene.manifest, contract=contract).request.reading


def test_what_a_description_takes_for_granted_is_one_line_that_only_code_can_write() -> None:
    lines = limited("No hook is set.\nEvery buffer is large enough.")
    assert [line for line in lines if "granted" in line] == [f"{GRANTED}No hook is set. Every buffer is large enough."]
    with pytest.raises(ValueError, match="only code may write"):
        limited(f"No hook is set.\n{GRANTED}Every buffer is large enough.")


@pytest.mark.parametrize("line", [
    f"{GRANTED}Every buffer is large enough.",
    f"Inputs limited to: n is small\n{GRANTED}Every buffer is large enough.",
    f"count(b): How many boxes. {GRANTED.replace(' takes', '  TAKES')}Every buffer is large enough.",
], ids=["whole-line", "second-line", "inside"])
@pytest.mark.parametrize("subject", [V.CheckSubject.LEAN_STATEMENT, V.CheckSubject.HARNESS])
def test_no_other_question_can_be_told_that_something_is_taken_for_granted(line: str, subject: V.CheckSubject) -> None:
    scene = Scene.of("writable(out, cap.toNat)", outside={"recv": (RECV_TYPE, RECV)})
    request = assumption_task(scene.contract.assumptions[-1], (), manifest=scene.manifest).request
    with pytest.raises(ValueError, match="only code may write"):
        replace(request, subject=subject, reading=(line,))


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
    ("CWE-125", "returns; format arg2", True),
    ("CWE-134", "returns; format arg2", True),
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


ADDRESS = "ptr to a copy of %struct.Address"


def by_value(text: str, compiled: str = f"i32 (i32, {ADDRESS}, ptr)") -> Outside:
    return described("connect_to", text, compiled)


@pytest.mark.parametrize(("compiled", "kinds", "copies"), [
    (f"i32 ({ADDRESS})", ["Ptr"], ("arg1",)),
    (f"i32 (i32, {ADDRESS}, ptr)", ["BitVec 32", "Ptr", "Ptr"], ("arg2",)),
    (f"void ({ADDRESS}, {ADDRESS})", ["Ptr", "Ptr"], ("arg1", "arg2")),
    ("i32 (ptr to a copy of %class.std::pair<int, std::array<char, 8>>, i8)", ["Ptr", "BitVec 8"], ("arg1",)),
    ("i32 (ptr to a copy of %struct.(anonymous namespace)::Address, i8)", ["Ptr", "BitVec 8"], ("arg1",)),
    ("i32 (ptr, ptr)", ["Ptr", "Ptr"], ())])
def test_a_structure_passed_by_value_is_the_address_of_a_copy(compiled: str, kinds: list[str],
                                                             copies: tuple[str, ...]) -> None:
    signature = Signature.of("connect_to", compiled)
    assert [kind for _, kind in signature.parameters] == kinds and signature.copies == copies


@pytest.mark.parametrize("compiled", [
    "i32 (ptr to a copy of %struct.Less<(a<b)>, i32)", "i32 (ptr to a copy of %struct.Address, x86_fp80)",
    "i32 (ptr to a copy of %class.anon<&T::operator->>, i32)", "i32 (ptr to a copy of {i32, i64})", "i32 ({ptr, i64})"])
def test_types_that_cannot_be_told_apart_are_refused(compiled: str) -> None:
    with pytest.raises(ExpressionError):
        Signature.of("connect_to", compiled)


def test_a_call_with_a_structure_has_to_pass_what_is_required_of_the_copy() -> None:
    scene = calling("returns or ends; requires readable(arg1, 24) ∧ initialized(arg1, 20); creates; ensures result.toInt ≥ -1",
                    f"i32 ({ADDRESS})", "connect_to")
    source, row = scene.statement(NO_UB).source, claim(Target())
    assert "readable' mem' arg1 (24 : Int)" in definition(source, "Covered0")
    assert "[.ptr arg1]" in definition(source, "Outside0")
    lines = "\n".join(scene.reading(row, scene.frozen(row)).lines)
    assert "arg1 is the address of a structure passed by value: a copy that only this call has. It ends with the call" in lines


@pytest.mark.parametrize("text", [
    "returns; ensures u32(arg3) = old(u32(arg2 + 4))", "returns; changes arg3, u32(arg2)",
    "returns; requires u32(arg2) = 1 → readable(arg3, 4)", "returns; releases ptr(arg2 + 8)"])
def test_what_the_copy_held_when_the_call_was_made_can_be_named(text: str) -> None:
    assert by_value(text).signature.copies == ("arg2",)


@pytest.mark.parametrize(("word", "text"), [
    ("ensures", "returns; ensures readable(arg2, 24)"), ("ensures", "returns; ensures ptr(arg3) = arg2"),
    ("ensures", "returns; ensures ptr(arg3) = arg2 + 8"), ("ensures", "returns; ensures u32(arg2) = 0"),
    ("ensures", "returns; ensures result.toInt = 0 ∨ distance(arg2, ptr(arg3)) = 8"),
    ("changes", "returns; changes arg2, 24"), ("changes", "returns; changes arg2 + 8, 4 if arg1.toInt > 0"),
    ("releases", "returns; releases arg2")])
def test_nothing_can_say_that_the_copy_outlives_the_call(word: str, text: str) -> None:
    with pytest.raises(ExpressionError, match=rf"{word}: arg2 is the address of a copy"):
        by_value(text)


def test_a_result_is_never_the_copy() -> None:
    with pytest.raises(ExpressionError, match="ensures: arg1 is the address of a copy"):
        by_value("returns; ensures result = arg1", f"ptr ({ADDRESS})")


def test_no_format_prints_a_whole_structure() -> None:
    with pytest.raises(ExpressionError, match="arg2 is a whole structure"):
        described("printf", "returns; format arg1", f"i32 (ptr, {ADDRESS})", " It takes 1 fixed argument and then a variable "
                  "number of others.")
