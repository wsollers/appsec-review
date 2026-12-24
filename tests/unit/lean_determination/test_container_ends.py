"""Elements that a container does not have: which findings are about them, and when a proof may still dismiss one."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import check_determination, refutation_obstacles
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.container_ends import called_directly, reads_nodes, without_arguments, why_absent
from appsec_review.lean.determination.model import ModelParameter, UncheckedLimit
from tests.unit.lean_determination.examples import FUNCTIONS, Target, claim, confirmed, freeze, refuted
from tests.unit.lean_determination.scenes import NO_UB, Scene, ensures
from tests.unit.lean_determination.test_acceptance import reopened
from tests.unit.lean_determination.test_member_bounds import about
from tests.unit.lean_determination.test_stated_limits import HEADERS, calling

E = V.ModelErrorKind
R = V.UndecidedReason
MAP_STEP = "std::_Rb_tree_const_iterator<std::pair<int const, int> >::operator->"
VECTOR_FRONT = "std::vector<int, std::allocator<int> >::front"
INTS = "std::vector<int, std::allocator<int> >"
PLAIN = "helper"


def text_of(made: Scene, row: Claim, *kinds: V.ModelErrorKind) -> str | None:
    return why_absent(row, kinds, made.question(NO_UB).function, made.manifest)


@pytest.mark.parametrize(("name", "expected"), [
    (MAP_STEP, "std::_Rb_tree_const_iterator::operator->"),
    ("std::vector<std::map<int, int>, std::allocator<std::map<int, int> > >::operator[]", "std::vector::operator[]"),
    ("operator<< <char>", "operator<<"),
])
def test_the_name_of_a_template_without_its_arguments(name: str, expected: str) -> None:
    assert without_arguments(name) == expected


@pytest.mark.parametrize("kinds", [
    (), (E.NULL_DEREFERENCE,), (E.OUT_OF_BOUNDS_READ,), (E.INVALID_FREE,), (E.CALLEE_PRECONDITION,),
    (E.SIGNED_OVERFLOW, E.DANGLING_POINTER)])
def test_every_claim_counts_where_an_element_is_read_without_a_check(kinds: tuple[V.ModelErrorKind, ...]) -> None:
    for rule, statement in (("CWE-476", "The session was removed."), (None, "The code assumes that the player exists.")):
        for name in (MAP_STEP, VECTOR_FRONT):
            assert text_of(calling(name), about(rule, statement), *kinds) is not None
        assert text_of(calling(PLAIN), about(rule, statement), *kinds) is None


@pytest.mark.parametrize(("name", "expected"), [
    (f"{INTS}::operator[]", True),
    (f"{INTS}::data", True),
    (f"std::data<{INTS} >", True),
    (f"std::begin<{INTS} >", True),
    ("std::deque<int, std::allocator<int> >::operator[]", True),
    ("std::span<int>::operator[]", True),
    ("std::ranges::__cust_access::_Data::operator()<std::span<int>&>", True),
    (f"{INTS}::size", False),
    # These have an element, or a character that ends the text, at every index they accept.
    ("std::bitset<8>::operator[]", False),
    ("std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> >::operator[]", False),
])
def test_the_first_element_can_be_missing_however_it_is_read(name: str, expected: bool) -> None:
    for statement in ("The code assumes that at least one player is there.", "A removed session is used again."):
        assert (text_of(calling(name), about(None, statement)) is not None) is expected


@pytest.mark.parametrize("container", ["std::vector<int, std::allocator<int> >", "std::deque<int, std::allocator<int> >"])
def test_removing_one_element_needs_one_but_a_range_can_be_empty(container: str) -> None:
    row = about(None, "The code removes a player that is not in the list.")
    for names, expected in (("this_", "position"), True), (("this_", "first", "last"), False):
        made = calling(f"{container}::erase")
        given = tuple(ModelParameter(name, "int *", "Ptr") for name in names)
        made = replace(made, manifest=replace(made.manifest, functions=tuple(
            replace(function, parameters=given) if function.function_id == "read_u16" else function
            for function in made.manifest.functions)))
        assert (text_of(made, row) is not None) is expected


@pytest.mark.parametrize(("rule", "statement", "kind", "expected"), [
    ("CWE-190", "The score wraps around.", E.SIGNED_OVERFLOW, False),
    ("CWE-369", "The divisor can be zero.", E.DIVISION_BY_ZERO, False),
    # The wrong number leads to an access.
    ("CWE-190", "The sum wraps around, so the copy goes past the end of the buffer.", E.SIGNED_OVERFLOW, True),
])
def test_a_claim_that_is_only_about_a_calculation_does_not(
    rule: str, statement: str, kind: V.ModelErrorKind, expected: bool) -> None:
    assert (text_of(calling(MAP_STEP), about(rule, statement), kind) is not None) is expected


@pytest.mark.parametrize(("name", "expected"), [
    (MAP_STEP, True),
    ("std::_Rb_tree_iterator<int>::operator++", True),
    ("std::__cxx11::list<int, std::allocator<int> >::pop_front", True),
    ("std::_Fwd_list_iterator<int>::operator*", True),
    ("std::map<int, int>::erase", True),
    ("std::reverse_iterator<std::_Rb_tree_iterator<int> >::operator*", True),
    # These compare with the end themselves, or hand out no element.
    ("std::map<int, int>::operator[]", False),
    ("std::map<int, int>::at", False),
    ("std::map<int, int>::find", False),
    ("std::_Rb_tree_iterator<int>::operator==", False),
    ("std::__cxx11::list<int, std::allocator<int> >::push_back", False),
    ("game::list::front", False),
])
def test_which_calls_read_a_node(name: str, expected: bool) -> None:
    made = calling(name)
    assert (reads_nodes(made.question(NO_UB).function, made.manifest) is not None) is expected


def test_the_library_may_step_through_its_own_nodes() -> None:
    made = calling(MAP_STEP)
    inside = replace(made.manifest, functions=tuple(
        replace(row, qualified_name="std::map<int, int>::count", outside=HEADERS) if row.function_id == "parse" else row
        for row in made.manifest.functions))
    function = inside.function("parse")
    assert function is not None and called_directly(function, inside) == ()
    assert called_directly(function, made.manifest) == ("std::_Rb_tree_const_iterator::operator->",)


@pytest.mark.parametrize(("path", "expected"), [("/usr/include/c++/12/bits/stl_tree.h", True), ("src/net.cpp", False)])
def test_nodes_that_only_the_list_of_lost_limits_shows(path: str, expected: bool) -> None:
    place = UncheckedLimit(path, 7, 3, V.LimitAccess.READ, None)
    made = calling(PLAIN, unchecked_limits=(place,))
    assert (reads_nodes(made.question(NO_UB).function, made.manifest) is not None) is expected


def test_without_that_list_every_tree_or_list_counts() -> None:
    def found(name: str, **changes: Any) -> bool:
        made = calling(name, unchecked_elements=None, **changes)
        return reads_nodes(made.question(NO_UB).function, made.manifest) is not None

    tree = "std::_Rb_tree<int, int, std::_Identity<int>, std::less<int> >::_M_begin"
    assert found(tree, unchecked_limits=None)
    assert not found(tree, unchecked_limits=())
    assert not found(PLAIN, unchecked_limits=None)


def uses_a_map(name: str = "std::map<int, int>::erase") -> Target:
    return Target(functions=tuple(replace(row, qualified_name=name) if row.linkage_name == "read_u16" else row
                                  for row in FUNCTIONS))


@pytest.mark.parametrize("statement", ["The entry is read although the lookup found nothing.", "The packet is read wrongly."])
def test_such_a_finding_stays_open(statement: str) -> None:
    target = uses_a_map()
    row = claim(target, title="The parser is wrong", statement=statement)
    proposition = freeze(target, row)
    state = target.checked(row, proposition)
    assert [(found.reason, found.subject) for found in refutation_obstacles(row, proposition, state)] == [
        (R.ABSENT_ELEMENT_NOT_CHECKED, None)]
    assert any(line.startswith("- READS OF AN ELEMENT THAT A CONTAINER DOES NOT HAVE.") for line in proposition.reading)
    result = refuted(target, row, proposition)
    assert check_determination(result, row, proposition, state)
    assert check_determination(reopened(result, R.ABSENT_ELEMENT_NOT_CHECKED, None), row, proposition, state) == ()
    # A failure that a run shows is still one.
    assert check_determination(confirmed(target, row, proposition), row, proposition, state) == ()


def test_the_reason_needs_such_a_container() -> None:
    target = uses_a_map("read_u16")
    row = claim(target, title="The parser is wrong", statement="The entry is read although the lookup found nothing.")
    proposition = freeze(target, row)
    state = target.checked(row, proposition)
    assert refutation_obstacles(row, proposition, state) == ()
    result = refuted(target, row, proposition)
    assert check_determination(result, row, proposition, state) == ()
    assert check_determination(reopened(result, R.ABSENT_ELEMENT_NOT_CHECKED, None), row, proposition, state)


def test_a_property_that_says_what_is_returned_can_answer_such_a_claim() -> None:
    target = uses_a_map()
    row = claim(target, title="The parser is wrong", statement="The entry is read although the lookup found nothing.")
    proposition = freeze(target, row, property=ensures("result.toNat ≤ n.toNat"))
    reasons = {found.reason for found in refutation_obstacles(row, proposition, target.checked(row, proposition))}
    assert R.ABSENT_ELEMENT_NOT_CHECKED not in reasons
