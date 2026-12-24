"""Elements that a container does not have: which findings are about them, and when a proof may still dismiss one."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import check_determination, refutation_obstacles
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.container_ends import called_directly, reads_nodes, without_arguments, why_absent
from appsec_review.lean.determination.model import UncheckedLimit
from tests.unit.lean_determination.examples import FUNCTIONS, Target, claim, confirmed, freeze, refuted
from tests.unit.lean_determination.scenes import NO_UB, Scene, ensures
from tests.unit.lean_determination.test_acceptance import reopened
from tests.unit.lean_determination.test_member_bounds import about
from tests.unit.lean_determination.test_stated_limits import calling

E = V.ModelErrorKind
R = V.UndecidedReason
MAP_STEP = "std::_Rb_tree_const_iterator<std::pair<int const, int> >::operator->"
VECTOR_FRONT = "std::vector<int, std::allocator<int> >::front"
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


@pytest.mark.parametrize(("rule", "statement"), [
    ("CWE-476", "The result of the search is used without comparing it to end()."),
    ("CWE-754", "The return value of the map lookup is not checked."),
    ("CWE-672", "The iterator is used although the key is absent."),
    ("CWE-825", "The past-the-end position is dereferenced."),
    (None, "front() is called on an empty list."),
    (None, "An unknown client id leads to a crash."),
    (None, "The code assumes that the entry was found, but it may not exist."),
    ("CWE-476", "The optional is read when it holds no value."),
])
@pytest.mark.parametrize("name", [MAP_STEP, VECTOR_FRONT])
def test_claims_that_say_that_an_element_is_not_there(rule: str | None, statement: str, name: str) -> None:
    assert text_of(calling(name), about(rule, statement)) is not None
    assert text_of(calling(PLAIN), about(rule, statement), E.NULL_DEREFERENCE) is None


@pytest.mark.parametrize("kind", [E.NULL_DEREFERENCE, E.DANGLING_POINTER, E.UNINITIALIZED_READ, E.OUT_OF_BOUNDS_READ])
def test_a_claim_about_a_bad_pointer_counts_without_such_words_where_nodes_are_read(kind: V.ModelErrorKind) -> None:
    row = about("CWE-476", "A bad pointer is used when the packet is handled.")
    assert text_of(calling(MAP_STEP), row, kind) is not None
    assert text_of(calling(VECTOR_FRONT), row, kind) is None
    assert text_of(calling(PLAIN), row, kind) is None


@pytest.mark.parametrize("statement", [
    "The sum of both lengths wraps around.",
    "The divisor can be zero.",
    "A missing length check lets the sum wrap around.",
    "The invalid size of an entry makes the sum wrap around.",
])
def test_a_claim_about_something_else_is_not_affected(statement: str) -> None:
    assert text_of(calling(MAP_STEP), about("CWE-190", statement), E.SIGNED_OVERFLOW) is None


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
        replace(row, qualified_name="std::map<int, int>::count") if row.function_id == "parse" else row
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
