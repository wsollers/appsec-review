"""Findings about data that was never set, which the model reports where it is used and not where it is copied."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import check_determination, refutation_obstacles
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.mapping import templates_for
from appsec_review.lean.determination.model import ModelManifest, ModelParameter
from appsec_review.lean.determination.proposition import FrozenProposition, Property
from appsec_review.lean.determination.result import DeterminationResult
from tests.unit.lean_determination.examples import Target, claim, confirmed, freeze, lead, refuted
from tests.unit.lean_determination.scenes import COPY, NO_UB, SCALE, Scene, T, ensures
from tests.unit.lean_determination.test_acceptance import reopened
from tests.unit.lean_determination.test_library_statements import decided

R, K = V.UndecidedReason, V.ModelErrorKind
OUT = ("writable(out, cap.toNat)",)
SET = ensures("result.toInt = 0 → initialized(out, 8)")
RECV = "i64 (i32, ptr, i64, i32)"
ERRORS = tuple(sorted(K))
LEAVES = "DATA THAT WAS NEVER SET AND LEAVES THE CALL."


def about(rule: str | None = "CWE-457", statement: str = "A member of the reply is used.") -> Claim:
    return claim(Target(), cwe=rule, hint=None, statement=statement)


def refused(result: FrozenProposition | DeterminationResult, *parts: str,
            reason: V.UndecidedReason = R.UNSET_DATA_NOT_COVERED) -> None:
    assert isinstance(result, DeterminationResult)
    assert result.undecided_reason is reason, result.explanation
    for part in parts:
        assert part in f"{result.undecided_subject} {result.explanation}"


def kept(scene: Scene, row: Claim, *chosen: Property, **changes: Any) -> tuple[tuple[str | None, str], ...]:
    """What stops a proof from dismissing the claim, because data that was never set can leave the call."""
    proposition = scene.frozen(row, *chosen, **changes)
    found = tuple((item.subject, item.text) for item in refutation_obstacles(row, proposition, decided(scene))
                  if item.reason is R.UNSET_DATA_NOT_COVERED)
    if not chosen:
        assert any(line.startswith(f"- {LEAVES}") for line in proposition.reading) is bool(found)
    return found


class Writes(Target):
    """The parser also gets a buffer to write to."""

    @property
    def manifest(self) -> ModelManifest:  # type: ignore[override]
        made = super().manifest
        return replace(made, functions=tuple(replace(row, parameters=(
            *row.parameters, ModelParameter("out", "uint8_t *", "Ptr"))) for row in made.functions))


def takes(*kinds: str, result: str = "BitVec 32") -> Scene:
    """A function with pointers of these source types."""
    return Scene.of(parameters=tuple((f"p{number}", kind, "Ptr") for number, kind in enumerate(kinds)), result=result,
                    possible_errors=(K.UNINITIALIZED_READ, K.OUT_OF_BOUNDS_READ))


@pytest.mark.parametrize("rule", ["CWE-456", "CWE-457", "CWE-824", "CWE-908", "CWE-909"])
def test_absence_of_errors_dismisses_nothing_if_the_data_can_be_copied_out(rule: str) -> None:
    """A member that was never set and is copied to ``out`` gives no error, and the finding is real."""
    scene, unset = Scene.of(*OUT, possible_errors=ERRORS), (K.UNINITIALIZED_READ,)
    (subject, text), = kept(scene, about(rule), claimed_error_kinds=unset)
    assert subject is None and text.startswith(rule) and "through out (uint8_t *)." in text
    assert kept(scene, about(rule), SET, claimed_error_kinds=unset) == ()
    refused(scene.freeze(about(rule), ensures("result.toInt = 0"), claimed_error_kinds=unset), "This does not fit")
    refused(Scene.of(*OUT, possible_errors=(K.OUT_OF_BOUNDS_READ,)).freeze(about(rule), claimed_error_kinds=unset),
            "needs postcondition with initialized(...)", reason=R.PROPERTY_NOT_EXPRESSIBLE)


def test_a_use_confirms_a_finding_that_a_proof_cannot_dismiss() -> None:
    target = Writes()
    for row in (about(), about("CWE-125", "parse sends its reply too early.")):
        proposition = freeze(target, row, claimed_error_kinds=(K.UNINITIALIZED_READ,))
        state = target.checked(row, proposition)
        (found,) = refutation_obstacles(row, proposition, state)
        assert (found.reason, found.subject) == (R.UNSET_DATA_NOT_COVERED, None)
        result = refuted(target, row, proposition)
        assert any(found.text in item for item in check_determination(result, row, proposition, state))
        assert check_determination(reopened(result, found.reason, None), row, proposition, state) == ()
        shown = confirmed(target, row, proposition)
        assert shown.counterexample is not None
        used = replace(shown, counterexample=replace(shown.counterexample, model_error=K.UNINITIALIZED_READ))
        assert check_determination(used, row, proposition, state) == ()


def test_only_what_the_data_can_leave_through_keeps_a_finding_open() -> None:
    target, row = Target(), about()
    proposition = freeze(target, row, claimed_error_kinds=(K.UNINITIALIZED_READ,))
    state = target.checked(row, proposition)
    assert refutation_obstacles(row, proposition, state) == ()
    result = refuted(target, row, proposition)
    assert result.sensitivity is not None
    result = replace(result, sensitivity=replace(result.sensitivity, model_error=K.UNINITIALIZED_READ))
    assert check_determination(result, row, proposition, state) == ()
    assert "nothing shows that the finding is unset_data_not_covered" in check_determination(
        reopened(result, R.UNSET_DATA_NOT_COVERED, None), row, proposition, state)
    (_, thrown), = kept(takes(), row, Property(T.NO_UNDEFINED_BEHAVIOR, may_throw=True))
    assert "through an exception." in thrown


@pytest.mark.parametrize("text", [
    "initialized(out, 8)",
    "out = null ∨ initialized(out, 8)",
    "out ≠ null → initialized(out, 8)",
    "result.toInt < 0 ∨ u8(out) = 0 ∨ initialized(out + 8, n.toNat)",
    "initialized(out, 8) ∧ (result.toInt = 0 → initialized(ptr(out), 4))",
    "every(i, 4, i < result.toInt → initialized(out + 8 * i, 8))",
])
def test_property_that_says_the_data_is_set_is_accepted(text: str) -> None:
    Scene.of(*OUT).frozen(about(), ensures(text))


@pytest.mark.parametrize("text", [
    "plain(out, 8)",
    "initialized(p, 8)",
    "result.toInt = 0",
    "n.toNat ≥ 8 → initialized(out, 8)",
    "n.toNat < 8 ∨ initialized(out, 8)",
    "p = null ∨ initialized(out, 8)",
    "initialized(out, 8) ∧ result.toInt = 0",
    "initialized(out, 8) ∨ initialized(p, 8)",
    "result.toInt ≥ 0 → initialized(out, 0)",
    "¬(result.toInt = 0 ∧ initialized(out, 8))",
    "terminated(out) → initialized(out, 1)",
    "initialized(out, 4) → initialized(out, 8)",
    "u8(p) = 0 → initialized(out, 8)",
    "allocated() = 0 → initialized(out, 8)",
], ids=["pointer-inside", "input-only", "other", "input-condition", "input-way-out", "other-null-test", "says-more",
        "or-input", "no-bytes", "says-unset", "says-itself", "all-or-nothing", "stored-in-input", "no-place"])
def test_property_that_leaves_room_for_data_that_was_never_set_is_refused(text: str) -> None:
    refused(Scene.of(*OUT).freeze(about(), ensures(text)), "This does not fit")


@pytest.mark.parametrize("kinds", [
    (), ("const uint8_t *",), ("const uint8_t (unsigned char) *", "const char *"), ("const unsigned long long *",),
    ("const std::string &",), ("const std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char>> &",),
    ("std::string_view (bytes 8 to 15)",), ("const char[16] *",),
])
def test_only_a_use_matters_if_nothing_can_be_handed_on(kinds: tuple[str, ...]) -> None:
    scene = takes(*kinds)
    assert scene.question(NO_UB).ways_out == ()
    assert not any("was never set" in line for line in scene.frozen(about()).reading)
    refused(scene.freeze(about(), ensures("result.toInt = 0")), "Use no_undefined_behavior")


@pytest.mark.parametrize("kind", [
    "uint8_t *", "const Reader *", "const char **", "const char *&", "std::string &", "const std::string_view *",
    "address of the returned Reply", "address of a std::string (the callee has its own copy)",
    "no debug type; compiled as ptr", "const uint8_t (unsigned char) **", "std::span<const char> (bytes 0 to 7)",
])
def test_any_other_pointer_can_hand_data_on(kind: str) -> None:
    scene = takes(kind)
    (_, text), = kept(scene, about())
    assert f"through p0 ({kind})." in text
    line, = (row for row in scene.frozen(about("CWE-125")).reading if "never set" in row)
    assert f"through p0 ({kind})." in line and "does not answer a finding about that" in line


@pytest.mark.parametrize(("result", "number"), [
    ("Unit", True), ("Bool", True), ("(BitVec 64 × Bool)", True), ("Ptr", False), ("(BitVec 64 × Ptr)", False)])
def test_result_can_hand_data_on_unless_it_is_a_number(result: str, number: bool) -> None:
    ways = takes(result=result).question(NO_UB).ways_out
    assert ways == (() if number else (("result", "the result"),))


def test_reader_is_told_which_bytes_are_covered() -> None:
    scene = Scene.of(*OUT)
    lines = scene.frozen(about(), replace(SET, may_throw=False)).reading
    line, = (row for row in lines if "never set" in row)
    assert "except for the bytes that the property calls initialized" in line and "about other bytes" in line
    assert any("Whether the call changes what p points to" in row for row in lines)
    line, = (row for row in scene.frozen(about("CWE-125"), Property(
        T.NO_UNDEFINED_BEHAVIOR, may_throw=True)).reading if "never set" in row)
    assert "through out (uint8_t *) or an exception." in line


@pytest.mark.parametrize(("clause", "clear"), [
    ("returns; requires initialized(arg2, arg3.toNat)", True),
    ("returns; requires arg2 = null ∨ lacks(arg2, 0x25)", True),
    ("returns; changes arg2, arg3.toNat", True),
    ("returns; releases arg2", True),
    ("returns; requires arg2 = null", True),
    ("returns; requires readable(arg2, arg3.toNat)", False),
    ("returns; requires arg3.toNat < 9", False),
    ("returns", False),
])
def test_function_outside_the_model_has_to_say_whether_it_needs_the_data(clause: str, clear: bool) -> None:
    result = Scene.of(*OUT, outside={"send": (RECV, clause)}).freeze(about(), SET)
    if clear:
        assert isinstance(result, FrozenProposition), result.explanation
    else:
        refused(result, "external:send", "arg2 of send", "'requires'")
    found = kept(Scene.of(parameters=COPY[:2], outside={"send": (RECV, clause)}, possible_errors=ERRORS), about())
    assert [subject for subject, _ in found] == ([] if clear else ["external:send"])
    assert clear or "arg2 of send" in found[0][1] and "'requires'" in found[0][1]


@pytest.mark.parametrize(("rule", "statement", "counts"), [
    ("CWE-125", "The reply holds uninitialized bytes.", True),
    ("CWE-125", "The last member is never set.", True),
    ("CWE-787", "The caller doesn't zero the buffer.", True),
    ("CWE-119", "The struct is sent without first clearing it.", True),
    ("CWE-119", "It returns garbage.", True),
    (None, "It skips the initialization of the header.", True),
    ("CWE-416", "The object then holds garbage.", False),
    ("CWE-787", "The length is not checked before the data is written.", False),
    ("CWE-125", "It reads past the end of the buffer.", False),
])
def test_words_can_make_any_claim_one_about_data_that_was_never_set(
        rule: str | None, statement: str, counts: bool) -> None:
    row, scene = about(rule, statement), Scene.of(*OUT, possible_errors=ERRORS)
    found = kept(scene, row, claimed_error_kinds=() if rule else (K.OUT_OF_BOUNDS_READ,))
    assert ["so it could be about data that was never set" in text for _, text in found] == [True] * counts
    if counts:
        assert T.POSTCONDITION in templates_for(row)
        assert kept(scene, row, SET) == ()


def test_derived_failure_and_chosen_faults_count_too() -> None:
    scene, unset = Scene.of(*OUT), (K.OUT_OF_BOUNDS_READ, K.UNINITIALIZED_READ)
    (_, text), = kept(scene, lead(Target()), claimed_error_kinds=unset, derived_failure="it reads past the end")
    assert "is taken to report" in text
    (_, text), = kept(scene, lead(Target()), claimed_error_kinds=(K.OUT_OF_BOUNDS_READ,),
                      derived_failure="it sends a member that was not set")
    assert "'not set'" in text


def test_a_rule_about_wrong_initialization_can_mean_a_wrong_value_or_data_that_was_never_set() -> None:
    scene, unset = Scene.of(*OUT, possible_errors=ERRORS), (V.FailureClass.UNSET_DATA,)
    wrong = about("CWE-665", "The limit starts at the wrong value.")
    assert scene.frozen(wrong, ensures("result.toInt ≥ 0")).claimed_error_kinds == ()
    row = about("CWE-665", "The limit is left uninitialized.")
    (_, text), = kept(scene, row, claimed_error_kinds=(K.UNINITIALIZED_READ,), failure_classes=unset)
    assert "through out (uint8_t *)" in text
    assert scene.frozen(row, SET, claimed_error_kinds=(K.UNINITIALIZED_READ,), failure_classes=unset).property == SET
    refused(scene.freeze(row, SET, claimed_error_kinds=(K.NULL_DEREFERENCE,), failure_classes=unset),
            "null_dereference is not", reason=R.PROPERTY_NOT_EXPRESSIBLE)


def test_wrapped_number_and_data_that_was_never_set_can_be_answered_together() -> None:
    scene = Scene.of(parameters=(*SCALE, ("out", "uint8_t *", "Ptr")))
    row = about("CWE-190", "The product wraps around and the rest of the buffer stays uninitialized.")
    exact = "result.toNat = count.toNat * each.toNat"
    refused(scene.freeze(row, ensures(exact)))
    scene.frozen(row, ensures(f"{exact} ∧ initialized(out, 8)"))


@pytest.mark.parametrize("statement", [
    "The reply holds stale bytes.", "Leftover stack contents are sent.", "It shows the data of the previous user.",
    "It returns the previous packet's payload."])
@pytest.mark.parametrize("parameters", [COPY, COPY[:2]], ids=["copied-out", "used"])
def test_data_from_an_earlier_use_is_not_told_apart_by_being_set(
        statement: str, parameters: tuple[tuple[str, str, str], ...]) -> None:
    scene, row = Scene.of(parameters=parameters), about("CWE-125", statement)
    refused(scene.freeze(row), "an earlier use left there")
    if parameters == COPY:
        refused(scene.freeze(row, SET), "counts as set")
        scene.frozen(row, ensures("u8(out) = old(u8(p))"))
    else:
        scene.frozen(row, ensures("result.toNat = old(u8(p))"))
    assert not isinstance(scene.freeze(about("CWE-125", "The previous length is read.")), DeterminationResult)


RECV_READS = "recv reads them before it changes them"


@pytest.mark.parametrize(("clause", "named"), [
    ("returns; changes arg2, arg3.toNat", "the arg3 (unsigned) bytes at arg2"),
    ("returns; requires writable(arg2, 64); changes arg2, 64", "the 64 bytes at arg2"),
    ("returns; requires initialized(arg2, 32); changes arg2, 64", "the 64 bytes at arg2"),
    ("returns; requires terminated(arg2); changes arg2, 64", "the 64 bytes at arg2"),
    ("returns; requires arg1.toInt > 0 → initialized(arg2, 64); changes arg2, 64", "the 64 bytes at arg2"),
    ("returns; requires initialized(arg2, 8); changes arg2, 8; changes arg2 + 8, 8", "may change the 8 bytes at (arg2 + 8 bytes)."),
    ("returns; changes arg2, 64 if arg1.toInt > 0", "(only if "),
    ("returns; requires initialized(arg2, arg3.toNat); changes arg2, arg3.toNat", None),
    ("returns; requires initialized(arg2, 64); changes arg2, 32", None),
    ("returns; requires arg1.toInt > 0 → initialized(arg2, 64); changes arg2, 64 if arg1.toInt > 0", None),
])
def test_reader_is_told_where_a_call_may_read_data_before_it_changes_it(clause: str, named: str | None) -> None:
    """A finding that ``recv`` is given bytes that were never set does not show if ``changes`` is all that is said."""
    scene = Scene.of(*OUT, outside={"recv": (RECV, clause)})
    found = [row for row in scene.frozen(about(), SET).reading if RECV_READS in row]
    if named is None:
        assert not found
    else:
        line, = found
        assert named in line and "Check that in the documentation" in line
        assert "at arg2 and" not in line
    other = scene.frozen(about("CWE-125", "A read goes past the end of the packet."), Property(T.NO_UNDEFINED_BEHAVIOR))
    assert not any(RECV_READS in row for row in other.reading)
