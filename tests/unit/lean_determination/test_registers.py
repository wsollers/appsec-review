"""Statements about a small structure that a function takes or returns in a register (``Held n``)."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import stated, vocabulary as V
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.expressions import (
    ExpressionError,
    Scope,
    condition,
    lean_condition,
    show,
)
from appsec_review.lean.determination.model import RegisterLayout, RegisterMember
from appsec_review.lean.determination.render import NotRendered, read_versions
from appsec_review.lean.determination.result import DeterminationResult
from tests.unit.lean_determination.examples import Target, claim
from tests.unit.lean_determination.scenes import NO_UB, Scene, ensures

R, K = V.UndecidedReason, V.ModelErrorKind
# The names of a ``std::optional<int>`` and a point with a list of two small numbers.
VALUE = RegisterMember("_M_payload._M_value", "int", 0, 4, True)
FLAG = RegisterMember("_M_payload._M_engaged", "bool", 4, 1, False)
MAYBE = RegisterLayout(None, 8, (VALUE, FLAG))
X = RegisterMember("x", "short", 0, 2, False)
STEPS = tuple(RegisterMember(f"steps[{k}]", "unsigned char", 4 + k, 1, False) for k in range(2))
AT = RegisterLayout("at", 8, (X, *STEPS))
SCOPE = Scope((("at", "Held 8"), ("n", "BitVec 32")), "Held 8", registers=(MAYBE, AT))
IS_SET = "is_set(result)"
GUARDED = "result._M_payload._M_engaged.toNat = 1 → is_set(result._M_payload._M_value)"


def scene(*needs: str, result: RegisterLayout = MAYBE, **changes: Any) -> Scene:
    return Scene.of(*needs, parameters=(("at", "Point", "Held 8"), ("n", "int", "BitVec 32")), result=f"Held {result.size}",
                    **{"registers": (result, AT), "possible_errors": (K.UNINITIALIZED_READ,), **changes})


def unset() -> Claim:
    return claim(Target(), cwe="CWE-457", hint=None, statement="A member of the reply is used.")


@pytest.mark.parametrize("text, lean", [
    ("at.x.toInt < 0", "(((at.int 0 2).isSome = true) ∧ ((BitVec.toInt ((at.int 0 2).getD 0)) < (0 : Int)))"),
    ("result._M_payload._M_engaged.toNat = 1",
     "(((result'.int 4 1).isSome = true) ∧ ((BitVec.toNat ((result'.int 4 1).getD 0) : Int) = (1 : Int)))"),
    ("is_set(at.steps[1])", "(at.isSet 5 1 = true)"),
    ("is_set(at)", "((at.isSet 0 2 = true) ∧ (at.isSet 4 1 = true) ∧ (at.isSet 5 1 = true))"),
    (IS_SET, "(result'.isSet 4 1 = true)"),
])
def test_a_member_is_read_at_its_place_and_has_to_have_a_value(text: str, lean: str) -> None:
    term = condition(text, SCOPE)
    assert " ".join(lean_condition(term).split()) == lean
    assert condition(show(term, False), SCOPE) == term


@pytest.mark.parametrize("text, message", [
    ("at = result", "at is a structure in a register and has no value of its own. The members of at are x (short, 2 bytes)"),
    ("at.toNat = 1", "has no value of its own"),
    ("at.x = 1", "write at.x.toNat for its unsigned value"),
    ("at.y.toNat = 1", "at.y is not one member"),
    ("at.steps.toNat = 1", "at.steps is not one member"),
    ("at.steps[2].toNat = 1", "at.steps[2] is not one member"),
    ("at.steps[n].toNat = 1", "expected the number of an element"),
    ("is_set(n)", "takes a structure in a register or a member of one, not n; such structures are at, result"),
    ("is_set(at.pad)", "at.pad is not one member"),
    ("n.x.toNat = 1", "n.x has no meaning"),
])
def test_only_a_member_with_this_name_can_be_read(text: str, message: str) -> None:
    """The bytes in between have no name, so nothing can be said about them."""
    with pytest.raises(ExpressionError) as error:
        condition(text, SCOPE)
    assert message in str(error.value)


@pytest.mark.parametrize("members, text, message", [
    ((X, replace(X, offset=2)), "at.x.toNat = 1", "several members are called at.x. The members of at are x at byte 0"),
    ((X, replace(X, source_type="char[2]")), "is_set(at.x)", "several members are called at.x"),
    ((replace(X, variant=True),), "is_set(at)", "every member of at is a part of a union"),
    ((replace(X, source_type="float", size=4),), "at.x.toNat = 1", "cannot be read as a number; only is_set(at.x)"),
    ((replace(X, source_type="char *", size=8),), "at.x.toNat = 1", "cannot be read as a number; only is_set(at.x)"),
    ((replace(X, source_type="bits", size=3),), "at.x.toNat = 1", "cannot be read as a number; only is_set(at.x)"),
])
def test_an_unclear_member_is_refused(members: tuple[RegisterMember, ...], text: str, message: str) -> None:
    with pytest.raises(ExpressionError) as error:
        condition(text, replace(SCOPE, registers=(RegisterLayout("at", 8, members),)))
    assert message in str(error.value)


@pytest.mark.parametrize("registers", [(), (MAYBE,), (AT,), (AT, MAYBE, MAYBE), (AT, replace(MAYBE, size=4))])
def test_a_structure_without_exactly_one_list_of_members_is_refused(registers: tuple[RegisterLayout, ...]) -> None:
    given = scene(registers=registers)
    with pytest.raises(NotRendered, match="does not say which members (at|the result) has in its register"):
        given.question(NO_UB)


def test_two_versions_with_other_members_are_not_one_statement() -> None:
    moved = replace(MAYBE, members=(VALUE, replace(FLAG, offset=5)))
    for changes, versions in (({}, 2), ({"registers": (moved, AT)}, 1)):
        given = scene().compiled_twice(**changes)
        function = given.manifest.function("parse")
        assert function is not None
        found = read_versions(ensures(IS_SET), function, given.contract, given.manifest)
        assert len(found.questions) == versions
        assert ["its parameters or its result differ" in error.explanation for _, error in found.left] == [True] * (2 - versions)


@pytest.mark.parametrize("text", [
    IS_SET, f"{IS_SET} ∧ ({GUARDED})", "is_set(result._M_payload._M_engaged)", f"n.toInt < 0 → {IS_SET}"])
def test_returned_data_is_set_if_the_property_says_so_of_every_member(text: str) -> None:
    if text.startswith("n."):
        refused(text, "This does not fit")
    else:
        assert scene().frozen(unset(), ensures(text)).claimed_error_kinds == (K.UNINITIALIZED_READ,)


def refused(text: str, *parts: str, result: RegisterLayout = MAYBE) -> None:
    found = scene(result=result).freeze(unset(), ensures(text))
    assert isinstance(found, DeterminationResult) and found.undecided_reason is R.UNSET_DATA_NOT_COVERED
    for part in parts:
        assert part in found.explanation


def test_a_property_that_leaves_out_a_member_does_not_answer_the_finding() -> None:
    used = scene().frozen(unset(), NO_UB)
    line, = (row for row in used.reading if "DATA THAT WAS NEVER SET AND LEAVES THE CALL" in row)
    assert "through the result." in line
    refused(GUARDED, "not that _M_payload._M_engaged is", "is_set(result) says so for each member")
    pair = RegisterLayout(None, 8, (replace(VALUE, variant=False), FLAG))
    refused("is_set(result._M_payload._M_engaged)", "not that _M_payload._M_value is", result=pair)
    refused("is_set(result._M_payload._M_value) ∨ is_set(result._M_payload._M_engaged)",
            "not that _M_payload._M_value, _M_payload._M_engaged is", result=pair)
    refused("is_set(result) ∧ result._M_payload._M_engaged.toNat = 1", "It may claim nothing else")
    refused("¬is_set(result)", "This does not fit")
    refused("is_set(at) ∧ n.toInt = result._M_payload._M_engaged.toInt", "This does not fit")
    scene(result=pair).frozen(unset(), ensures(
        "is_set(result._M_payload._M_value) ∧ is_set(result._M_payload._M_engaged)"))


def test_the_reading_names_the_members_and_what_stays_open() -> None:
    given, row = scene("at.x.toInt ≥ 0"), unset()
    reading = given.reading(row, given.frozen(row, ensures(f"{IS_SET} ∧ ({GUARDED})")))
    assert ("The result is a structure in a register of 8 bytes with the members _M_payload._M_value (int, 4 bytes, a part of "
            "a union) and _M_payload._M_engaged (bool, 1 byte)." in "\n".join(reading.claimed))
    assert "If a member this reads was never set, or holds a part of a pointer, the claim is false." in reading.claimed
    assert any("Inputs for which a member it reads has no value are left out too." in line for line in reading.assumed)
    assert not any("_M_value" in line and "Nothing is claimed" in line for line in reading.left_out)
    assert any("except for the members of the result that it says have a value" in line for line in reading.left_out)

    reading = given.reading(row, given.frozen(row, ensures(IS_SET)))
    assert ("Whether _M_payload._M_value of the result has a value. Nothing is claimed about that, because a part of a union "
            "that is not in use has none.") in reading.left_out
    assert not any("If a member this reads" in line or "from memory is missing" in line for line in reading.claimed)

    row = claim(Target(), cwe="CWE-682", hint=None, statement="The flag is wrong.")
    signed = given.reading(row, given.frozen(row, ensures("result._M_payload._M_value.toNat = at.x.toInt"))).warnings
    assert "result._M_payload._M_value is signed in the source (int) but is read as unsigned." in signed


def test_the_text_of_a_statement_has_the_type_and_can_be_read_back() -> None:
    """A search that aims at the conditions reads one about a member too, and knows what the claim is about."""
    statement = scene("at.x.toInt ≥ 0", "n.toInt = 7").statement(ensures(IS_SET))
    assert "(at : CxxModel.Held 8)" in statement.source
    said = stated.read(statement, statement.constant.rpartition(".")[0])
    assert said.parameters == {"at": "CxxModel.Held 8", "n": "BitVec 32"} and said.about_unset_bytes
    assert len(said.allowed) == 2 and not said.unread
    assert stated.Node("member", value=("at", 0, 2)) in said.allowed[0].args[0].args
    statement = scene().statement(ensures(f"{IS_SET} ∧ ({GUARDED})"))
    assert not stated.read(statement, statement.constant.rpartition(".")[0]).about_unset_bytes
