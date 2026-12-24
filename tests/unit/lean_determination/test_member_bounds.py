"""Overflows that stay inside an object: when a statement may still dismiss a finding, and what its reading says."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import check_determination, refutation_obstacles
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.member_bounds import (
    MEMBER_ASSUMPTION,
    only_past_the_end,
    promises_bytes,
    unseen,
    why_out_of_bounds,
)
from appsec_review.lean.determination.model import CallPlace, ModelVariable, OwnObject, UncheckedLimit
from appsec_review.lean.determination.render import describe
from tests.unit.lean_determination.examples import Target, claim, confirmed, freeze, refuted
from tests.unit.lean_determination.scenes import COPY, NO_UB, Scene
from tests.unit.lean_determination.test_acceptance import case, reopened

R = V.UndecidedReason
LIMIT = UncheckedLimit("src/packet.cpp", 12, 9, V.LimitAccess.WRITE, None)
CALLED = UncheckedLimit("src/packet.cpp", 40, 3, V.LimitAccess.ADDRESS, CallPlace("src/packet.cpp", 15))
ROWS = ModelVariable("rows", "net::rows", "Row[8]", 96, False)
WHOLE = ("readable(p, n.toNat)", "writable(out, cap.toNat)")
READER = (("r", "Reader *", "Ptr"), ("n", "size_t", "BitVec 64"))
TEXT = (("s", "std::string *", "Ptr"), ("n", "size_t", "BitVec 64"))
INLINE = "readable(s, 32) ∧ ptr(s) = s + 16 ∧ u64(s + 8) ≤ 15"
ON_HEAP = "readable(s, 32) ∧ from_new(ptr(s)) ∧ readable(ptr(s), u64(s + 8) + 1)"


def about(rule: str | None = "CWE-787", statement: str = "A long name is written past the end of the array.") -> Claim:
    return claim(Target(), title="The parser is wrong", cwe=rule, hint=None, statement=statement)


def scene(*needs: str, **changes: Any) -> Scene:
    return Scene.of(*needs, **{"unchecked_limits": (), "possible_errors": tuple(sorted(V.ModelErrorKind)), **changes})


def reasons(*needs: str, only_past_end: bool = False, **changes: Any) -> tuple[str, ...]:
    return unseen(scene(*needs, **changes).question(NO_UB), only_past_end=only_past_end)


def test_a_pointer_into_a_variable_leads_to_all_of_it() -> None:
    def of(*needs: str, follows: bool | None = None) -> tuple[str, ...]:
        return reasons(*needs, variables=(ROWS,), uses_stored_pointers=follows)

    # The variable has 96 bytes, however few of them the contract names. Without it the same is one object of 48 bytes.
    both = "writable(p, 48)", "writable({}, 48)", "p = {}"
    assert not reasons(*(row.format("out") for row in both))
    for needs in ([row.format("variable(rows)") for row in both], ["p = variable(rows)"], ["p = variable(rows) + 48"],
                  ["readable(p, distance(p, variable(rows)))"]):
        assert of(*needs), needs
    # Only what the contract says about the variable itself, or a stored pointer into it that no code follows.
    assert not of("i32(variable(rows)) = 0", "writable(p, 48)", "not_in_variable(p)", "separate(p, 48, variable(rows), 96)")
    stored = "ptr(variable(rows) + 8) = variable(rows) + 16"
    assert of(stored) and not of(stored, follows=False)


def test_bytes_promised_at_a_variable_need_no_warning_about_their_number() -> None:
    assert promises_bytes(scene("readable(p, 4)").question(NO_UB))
    assert not promises_bytes(scene("i32(variable(rows)) = 0", variables=(ROWS,)).question(NO_UB))


@pytest.mark.parametrize("only_past_end", [True, False])
@pytest.mark.parametrize("follows", [True, False, None])
def test_a_parameter_that_leads_to_one_object(only_past_end: bool, follows: bool | None) -> None:
    def about_r(*needs: str, own: tuple[OwnObject, ...] = (OwnObject("r", 12),)) -> tuple[str, ...]:
        return reasons(*needs, only_past_end=only_past_end, parameters=READER, own_objects=own, uses_stored_pointers=follows)

    # `r[n].name` with a large `i`: the bytes behind the first object are there, so the model reports nothing.
    (reason,) = about_r("writable(r, 24)")
    assert reason.startswith("The parameter r leads to one object of 12 bytes, but the contract describes other bytes there too")
    assert not about_r("writable(r, 12)") and not about_r("writable(r, 24)", own=())
    (first, second) = about_r("terminated(r)", own=(OwnObject("r", 12), OwnObject("r", 8)))
    assert "of 12 bytes" in first and "of 8 bytes" in second


def test_entries_tie_the_pointers_that_their_condition_and_their_size_compare() -> None:
    assert not reasons("chained(i, n.toNat, 8, u32(p + i))")
    for need in ("chained(i, n.toNat, 8, u32(p + i), distance(p + i, ptr(out)) = 8)",
                 "chained(i, n.toNat, 8, distance(p + i, ptr(out + i)))",
                 "linked(x, p, ptr(x + 8), from_heap(x))"):
        assert reasons(need)


@pytest.mark.parametrize("count", ["1 if ptr(p + 8 * i) = ptr(out)) = 1", "1 if ptr(p + 8 * i) ≠ ptr(out)) = 0"])
def test_a_count_of_equal_pointers_ties_them(count: str) -> None:
    both = "readable(p, 32)", "writable(ptr(out), {})", "every(i, 4, writable(ptr(p + 8 * i), 24))", f"total(i, 4, {count}"
    assert not reasons(*(row.format(24) for row in both))
    assert reasons(*(row.format(8) for row in both))


@pytest.mark.parametrize(("rule", "statement"), [
    ("CWE-787", "The name is copied."),
    ("CWE-119", "The name is copied."),
    ("CWE-131", "The length is computed."),
    (None, "The loop writes past the end of the name array."),
    (None, "An off-by-one in the loop."),
    (None, "A long name overwrites the next member."),
    (None, "The index is out of range."),
    (None, "The message can corrupt the state of the session."),
    (None, "The packet length is not checked."),
    (None, "strcpy copies a name of any length."),
    ("CWE-20", "The packet length is not checked."),
    ("CWE-190", "The size wraps and the buffer is too small."),
    ("CWE-190", "The sum of two lengths overflows the buffer."),
    ("CWE-416", "The freed entry is used, which corrupts the heap."),
    ("CWE-457", "The buffer is not zero-terminated."),
])
def test_claims_that_can_be_about_leaving_an_array(rule: str | None, statement: str) -> None:
    assert why_out_of_bounds(about(rule, statement)) is not None


@pytest.mark.parametrize(("rule", "statement"), [
    ("CWE-476", "The session is null and is used."),
    ("CWE-476", "The result of the search is not checked, and its size is read."),
    ("CWE-190", "The sum of two lengths overflows."),
    ("CWE-369", "The divisor is zero."),
    ("CWE-457", "The flag is used and was never set."),
    ("CWE-416", "The session is used after the end of its lifetime."),
    (None, "The divisor is zero."),
])
def test_claims_about_something_else(rule: str | None, statement: str) -> None:
    assert why_out_of_bounds(about(rule, statement)) is None


def test_the_failure_and_the_kinds_that_were_chosen_count_too() -> None:
    row = about(None, "The parser is wrong.")
    assert why_out_of_bounds(row) is None
    assert why_out_of_bounds(row, derived_failure="It writes past the end of the array.")
    assert why_out_of_bounds(row, (V.ModelErrorKind.OUT_OF_BOUNDS_WRITE,))


@pytest.mark.parametrize(("rule", "statement", "expected"), [
    ("CWE-787", "The name is written past the end of the array.", True),
    ("CWE-122", "The name is copied.", True),
    ("CWE-787", "The name is copied.", False),
    ("CWE-122", "The last byte of an empty name is overwritten.", False),
    ("CWE-125", "It reads past the end, or before the start with a negative index.", False),
])
def test_which_claims_are_only_about_the_far_end(rule: str, statement: str, expected: bool) -> None:
    assert only_past_the_end(about(rule, statement)) is expected


def test_a_model_that_knows_every_limit_and_whole_objects_hide_nothing() -> None:
    assert reasons(*WHOLE) == ()


def test_places_without_a_known_limit_are_named() -> None:
    (text,) = reasons(*WHOLE, unchecked_limits=(LIMIT, CALLED))
    assert "src/packet.cpp:12, src/packet.cpp:40 (called from src/packet.cpp:15)" in text


def test_a_model_that_nobody_looked_through_is_not_a_clean_one() -> None:
    (text,) = reasons(*WHOLE, unchecked_limits=None)
    assert text.startswith("Nobody checked where the model of")


@pytest.mark.parametrize(("needs", "parameters"), [
    (("readable(p, 64)", "out = p + 16"), COPY),
    (("readable(p, 64)", "distance(p, out) = 16"), COPY),
    (("readable(p, 64)", "readable(out, 16)", "out = p"), COPY),
    (("readable(p, 64)", "¬ separate(p, 64, out, 16)"), COPY),
    (("readable(p, 64)", "¬ different_objects(p, out)"), COPY),
    (("writable(r, 64)", "ptr(r) = r + 24", "u64(r + 8) ≤ 40"), READER),
    (("writable(r, 64)", "ptr(r) = null ∨ ptr(r) = r + 24"), READER),
    (("writable(r, 64)", "n.toNat = 0 → ptr(r) = r + 24"), READER),
], ids=["moved", "distance", "smaller-part", "not-separate", "one-object", "stored", "one-case", "under-a-condition"])
def test_a_condition_that_puts_a_pointer_inside_a_larger_object(needs: tuple[str, ...],
                                                                parameters: tuple[tuple[str, str, str], ...]) -> None:
    (text,) = reasons(*needs, parameters=parameters)
    assert text.startswith("The contract says ")
    assert "inside a larger object" in text


@pytest.mark.parametrize("needs", [
    ("readable(ptr(r), distance(ptr(r), ptr(r + 8)))",),
    ("readable(ptr(r), distance(ptr(r), ptr(r + 16)))", "distance(ptr(r), ptr(r + 8)) ≥ 0",
     "distance(ptr(r + 8), ptr(r + 16)) ≥ 0"),
    ("readable(ptr(r), u64(r + 8))", "separate(ptr(r), u64(r + 8), r, 24)"),
], ids=["begin-and-end", "begin-current-end", "separate"])
def test_pointers_into_one_array_of_their_own_are_fine(needs: tuple[str, ...]) -> None:
    assert reasons("readable(r, 24)", *needs, parameters=READER) == ()


def test_a_text_inside_the_string_hides_only_accesses_before_it() -> None:
    (text,) = reasons(INLINE, parameters=TEXT)
    assert "before the first byte of the text" in text
    assert reasons(INLINE, parameters=TEXT, only_past_end=True) == ()
    assert reasons(f"({INLINE}) ∨ ({ON_HEAP})", parameters=TEXT) == ()


def test_the_same_layout_in_another_type_is_a_tie() -> None:
    assert reasons(INLINE, parameters=(("s", "Reader *", "Ptr"), TEXT[1]), only_past_end=True)


def test_what_a_function_outside_the_model_returns_can_be_tied_too() -> None:
    def said_about(name: str) -> tuple[str, ...]:
        return reasons(*WHOLE, outside={name: ("ptr (ptr)", "returns; ensures result = null ∨ result = arg1 + 8")})

    # The description names all bytes up to there, but the contract can promise more of them.
    end = "returns; requires readable(arg1, 8); ensures plain(ptr(arg1), arg2.toNat) ∧ result = ptr(arg1) + arg2.toNat"
    assert reasons(*WHOLE, outside={"end_of": ("ptr (ptr, i64)", end)})
    (text,) = said_about("payload_of")
    assert text.startswith("The contract says about payload_of that ")
    assert said_about("strchr") == ()


@pytest.mark.parametrize(("symbol", "text", "is_tied"), [
    ("__errno_location", "returns; ensures result = errno", False),
    ("second_errno", "returns; ensures result = errno + 4", True),
    ("either", "returns; ensures result = errno ∨ result = variable(rows)", True),
    ("_ZNSolsEi", "returns; ensures result = arg1", False),
    ("_ZStlsISt11char_traitsIcEERSt13basic_ostreamIcT_ES5_PKc", "returns; ensures result = arg1", False),
    ("_ZNSolsEi", "returns; ensures result = arg1 + 8", True),
    ("_ZNSolsEi", "returns; ensures result = arg1 ∧ ptr(arg1) = arg1 + 16", True),
    # ``char *name(Packet *)`` returns the first member, and what leaves it stays in the packet.
    ("_Z4nameP6Packet", "returns; ensures result = arg1", True),
    ("_ZN6Packet4nameEv", "returns; ensures result = arg1", True),
    ("_ZNSt5arrayIcLm8EE5beginEv", "returns; ensures result = arg1", True),
])
def test_a_result_that_is_errno_or_the_object_itself_is_no_part(symbol: str, text: str, is_tied: bool) -> None:
    described = {symbol: ("ptr (ptr)" if "arg1" in text else "ptr ()", text)}
    found = reasons(*WHOLE, outside=described, variables=(ROWS,))
    assert bool(found) is is_tied
    assert all(row.startswith(f"The contract says about {symbol} that ") for row in found)


def test_a_view_of_a_text_leads_to_the_text_itself() -> None:
    string = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE"
    to_view, view = f"{string}17_S_to_string_viewESt17basic_string_viewIcS2_E", "ptr (i64, ptr)"
    assert reasons(*WHOLE, outside={to_view: (view, "returns; ensures result = arg2")}) == ()
    assert reasons(*WHOLE, outside={f"{string}4dataEv": (view, "returns; ensures result = arg2")})


def test_a_second_argument_that_is_returned_is_still_a_tie() -> None:
    name = "_ZStrsIcSt11char_traitsIcEERSt13basic_istreamIT_T0_ES6_PS3_"
    assert reasons(*WHOLE, outside={name: ("ptr (ptr, ptr)", "returns; ensures result = arg2")})


def test_an_overflow_into_the_next_member_is_not_refuted() -> None:
    target, row, proposition, state = case(Target(limits=(LIMIT,)))
    (found,) = refutation_obstacles(row, proposition, state)
    assert (found.reason, found.subject) == (R.MEMBER_BOUNDS_NOT_CHECKED, MEMBER_ASSUMPTION)
    assert "src/packet.cpp:12" in found.text
    result = refuted(target, row, proposition)
    assert any("src/packet.cpp:12" in item for item in check_determination(result, row, proposition, state))
    undecided = reopened(result, R.MEMBER_BOUNDS_NOT_CHECKED, MEMBER_ASSUMPTION)
    assert check_determination(undecided, row, proposition, state) == ()


def test_an_overflow_of_a_whole_array_still_is() -> None:
    target, row, proposition, state = case()
    assert refutation_obstacles(row, proposition, state) == ()
    result = refuted(target, row, proposition)
    assert check_determination(result, row, proposition, state) == ()
    wrong = reopened(result, R.MEMBER_BOUNDS_NOT_CHECKED, MEMBER_ASSUMPTION)
    assert f"nothing shows that {MEMBER_ASSUMPTION} is member_bounds_not_checked" in check_determination(
        wrong, row, proposition, state)


def test_a_manifest_without_the_list_refutes_no_overflow() -> None:
    _, row, proposition, state = case(Target(limits=None))
    assert [(found.reason, found.subject) for found in refutation_obstacles(row, proposition, state)] == [
        (R.MEMBER_BOUNDS_NOT_CHECKED, MEMBER_ASSUMPTION), (R.ELEMENT_BOUNDS_NOT_CHECKED, MEMBER_ASSUMPTION)]


def test_other_findings_can_still_be_refuted() -> None:
    target, row = Target(limits=(LIMIT,)), about("CWE-476", "The packet pointer is null and is used.")
    proposition = replace(freeze(target, row), claimed_error_kinds=(V.ModelErrorKind.NULL_DEREFERENCE,))
    proposition = replace(proposition, reading=describe(proposition, row, target.contract, target.manifest).lines)
    assert refutation_obstacles(row, proposition, target.checked(row, proposition)) == ()


def test_an_access_that_leaves_the_whole_object_is_still_confirmed() -> None:
    target, row, proposition, state = case(Target(limits=(LIMIT,)))
    assert check_determination(confirmed(target, row, proposition), row, proposition, state) == ()


def test_every_compiled_version_has_to_be_looked_through() -> None:
    row = about()
    for changes, hidden in (({}, False), ({"unchecked_limits": (LIMIT,)}, True)):
        both = scene(*WHOLE).compiled_twice(**changes)
        lines = "\n".join(both.reading(row, both.frozen(row)).left_out)
        assert ("ACCESSES THAT LEAVE AN ARRAY OR A MEMBER" in lines) is hidden


def test_the_reading_says_what_is_not_seen() -> None:
    known = scene(*WHOLE, unchecked_limits=(LIMIT,))
    row, other = about(), about("CWE-476", "The packet pointer is null and is used.")
    lines = [item for item in known.reading(row, known.frozen(row)).left_out if "INSIDE THE OBJECT" in item]
    assert len(lines) == 1 and "src/packet.cpp:12" in lines[0] and "cannot dismiss it" in lines[0]
    lines = [item for item in known.reading(other, known.frozen(other)).left_out if "inside the object around" in item]
    assert len(lines) == 1 and "src/packet.cpp:12" in lines[0] and "dismiss" not in lines[0]


def test_the_check_is_asked_whether_the_promised_bytes_end_with_the_array() -> None:
    whole, bare, note = scene(*WHOLE), scene("p ≠ null"), "they have to end where the array"
    row, other = about(), about("CWE-476", "The packet pointer is null and is used.")
    assert any(note in item for item in whole.reading(row, whole.frozen(row)).warnings)
    assert not any(note in item for item in whole.reading(other, whole.frozen(other)).warnings)
    assert not any(note in item for item in bare.reading(row, bare.frozen(row)).warnings)
