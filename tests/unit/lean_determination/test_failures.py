"""What kind of failure a finding reports, and that a statement covers every kind that anyone reads in it."""
from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.claims import Alert, Claim
from appsec_review.lean.determination.failures import (
    HOW_TO_NAME,
    MEANINGS,
    NOT_COVERED,
    NOT_HONEST,
    beyond,
    check_classes,
    confirmed_by_result,
    endings_of,
    faults_of,
    needs_classes,
    templates_covering,
    why_not_covered,
)
from appsec_review.lean.determination.mapping import templates_for
from appsec_review.lean.determination.proposition import Property
from appsec_review.lean.determination.render import NotRendered
from appsec_review.lean.determination.rules import CWE_HINTS
from appsec_review.lean.determination.unmodeled import RULES_NOT_MODELED
from tests.unit.lean_determination.examples import Target, claim, lead
from tests.unit.lean_determination.scenes import COPY, NO_UB, Scene, T, ensures
from tests.unit.lean_determination.test_mapping import NEEDS, STOPPING, refused

F, K, R, X = V.FailureClass, V.ModelErrorKind, V.UndecidedReason, V.RunEnding
UNCOVERED = (F.ACCESS_POLICY, F.CONCURRENCY, F.DISCLOSURE, F.EXHAUSTION, F.INJECTION, F.OTHER, F.RESOURCE_NOT_RELEASED,
             F.SEVERAL_CALLS, F.WEAK_PROTECTION)
RIGHT = ensures("result.toInt = 0 → n.toNat ≥ 2")
GRANTS = Property(T.GUARDED_EFFECT, effect="result.toInt = 0", guard="n.toNat ≥ 2")
AT_MOST = Property(T.BOUNDED_OUTPUT, measure="result.toInt", bound="n.toNat")
OPEN = "The function parse has a problem with a long packet."


def about(rule: str | None = None, text: str = OPEN, **changes: object) -> Claim:
    return claim(Target(), title="A problem in parse", cwe=rule, hint=None, statement=text, **changes)


def alert(rule: str) -> Alert:
    return Alert("CodeQL", "2", None, (), None, rule, None, "warning", (), None, False, ())


def test_every_kind_has_a_meaning_and_every_fault_belongs_to_one_kind() -> None:
    assert {*MEANINGS} == {*F} and list(MEANINGS) == sorted(MEANINGS) and HOW_TO_NAME
    assert sorted(fault for kind in F for fault in faults_of((kind,))) == sorted(K)
    assert tuple(sorted(kind for kind in F if beyond(about(), (kind,)))) == UNCOVERED


def test_no_rule_is_in_two_tables() -> None:
    tables = [{*CWE_HINTS}, {*NOT_COVERED}, {*RULES_NOT_MODELED}]
    assert all(not one & other for number, one in enumerate(tables) for other in tables[number + 1:])
    assert not {*NOT_HONEST} & ({*NOT_COVERED} | {*RULES_NOT_MODELED})
    assert {*NOT_COVERED.values()} <= {*UNCOVERED}


@pytest.mark.parametrize(("rule", "needed"), [
    (None, True), ("CWE-20", True), ("CWE-686", True), ("CWE-131", True), ("CWE-843", True),
    ("CWE-125", False), ("CWE-190", False), ("CWE-862", False), ("CWE-89", False), ("CWE-401", False),
    ("cpp/no-such-rule", False), ("cpp/double-free", False)])
def test_the_kind_is_asked_for_only_where_no_rule_says_it(rule: str | None, needed: bool) -> None:
    row = about("CWE-131", alert=alert(rule)) if rule and "/" in rule else about(rule)
    assert needs_classes(row) is needed


@pytest.mark.parametrize(("rule", "kinds", "templates"), [
    (None, {F.OUT_OF_BOUNDS}, {T.NO_UNDEFINED_BEHAVIOR}),
    (None, {F.OUT_OF_BOUNDS, F.PROGRAM_STOPS, F.ENDLESS_LOOP}, {T.NO_UNDEFINED_BEHAVIOR}),
    (None, {F.UNSET_DATA}, {T.NO_UNDEFINED_BEHAVIOR, T.POSTCONDITION}),
    (None, {F.WRONG_VALUE, F.OUT_OF_BOUNDS}, {T.POSTCONDITION}),
    (None, {F.CHECK_BYPASSED}, {T.GUARDED_EFFECT, T.POSTCONDITION}),
    (None, {F.CHECK_BYPASSED, F.WRONG_VALUE}, {T.POSTCONDITION}),
    (None, {F.OVER_LIMIT, F.RELEASED_MEMORY}, {T.BOUNDED_OUTPUT}),
    (None, {F.OVER_LIMIT, F.WRONG_VALUE}, set()),
    (None, {F.OUT_OF_BOUNDS, F.DISCLOSURE}, set()),
    (None, set(), set()),
    ("CWE-20", {F.OUT_OF_BOUNDS}, {T.POSTCONDITION}),
    ("CWE-20", {F.OVER_LIMIT}, set()),
    ("CWE-686", {F.INVALID_CALL, F.OUT_OF_BOUNDS}, {T.NO_UNDEFINED_BEHAVIOR}),
    ("CWE-686", {F.INVALID_CALL, F.WRONG_VALUE}, set())])
def test_a_statement_has_to_cover_every_kind(rule: str | None, kinds: set[F], templates: set[T]) -> None:
    row = about(rule)
    assert {*templates_covering(row, kinds)} == templates
    if kinds:
        assert (beyond(row, kinds) is None) is bool(templates)


@pytest.mark.parametrize(("kinds", "reason"), [
    ((F.OUT_OF_BOUNDS, F.RESOURCE_NOT_RELEASED), R.RELEASE_NOT_MODELED), ((F.CONCURRENCY,), R.CONCURRENCY_NOT_MODELED),
    ((F.EXHAUSTION,), R.COST_NOT_MODELED), ((F.WRONG_VALUE, F.INJECTION), R.FAILURE_NOT_COVERED),
    ((F.OTHER,), R.FAILURE_NOT_COVERED), ((F.OVER_LIMIT, F.WRONG_VALUE), R.FAILURE_NOT_COVERED)])
def test_a_kind_without_a_statement_ends_the_finding_before_a_statement_is_chosen(
        kinds: tuple[F, ...], reason: R) -> None:
    with pytest.raises(NotRendered) as error:
        check_classes(about(), kinds)
    assert error.value.reason == reason
    check_classes(about(), (F.OUT_OF_BOUNDS,))
    check_classes(about(), ())


@pytest.mark.parametrize(("author", "reader", "reason", "part"), [
    ({F.OUT_OF_BOUNDS}, {F.OUT_OF_BOUNDS}, None, ""),
    ({F.OUT_OF_BOUNDS}, {F.OUT_OF_BOUNDS, F.NULL_POINTER}, None, ""),
    ({F.OUT_OF_BOUNDS}, {F.NULL_POINTER}, R.FAILURE_CLASS_NOT_CONFIRMED, "the checking agent null_pointer"),
    ({F.OUT_OF_BOUNDS}, {F.OUT_OF_BOUNDS, F.WRONG_VALUE}, R.FAILURE_NOT_COVERED, "use postcondition"),
    ({F.OUT_OF_BOUNDS}, {F.OUT_OF_BOUNDS, F.DISCLOSURE}, R.FAILURE_NOT_COVERED, "disclosure"),
    ({F.OUT_OF_BOUNDS, F.DISCLOSURE}, {F.OUT_OF_BOUNDS}, R.FAILURE_NOT_COVERED, "disclosure"),
    ({F.OUT_OF_BOUNDS}, set(), R.NO_CLAIMED_FAILURE, "the checking agent"),
    (set(), {F.OUT_OF_BOUNDS}, R.NO_CLAIMED_FAILURE, "the author")])
def test_both_answers_have_to_agree_and_to_be_covered(author: set[F], reader: set[F], reason: R | None, part: str) -> None:
    found = why_not_covered(about(), NO_UB, (K.OUT_OF_BOUNDS_READ,), author, reader)
    assert (None if found is None else found.reason) == reason
    assert found is None or part in found.text


def test_a_claim_with_a_rule_is_not_judged_by_kinds() -> None:
    assert why_not_covered(about("CWE-125"), NO_UB, (K.OUT_OF_BOUNDS_READ,), (), ()) is None
    refused(Scene.of(*NEEDS).freeze(about("CWE-125"), failure_classes=(F.OUT_OF_BOUNDS,)), R.PROPERTY_NOT_EXPRESSIBLE,
            "failure_classes has to be left out")


@pytest.mark.parametrize(("rule", "text", "asked", "changes", "reason"), [
    ("CWE-20", "parse puts text of the packet into an SQL query.", RIGHT, {"failure_classes": (F.INJECTION,)},
     R.FAILURE_NOT_COVERED),
    ("CWE-20", "parse accepts a packet that is too short and returns 0 for it.", RIGHT,
     {"failure_classes": (F.WRONG_VALUE,)}, None),
    ("CWE-686", "The format text does not fit the value, so the log shows a private address.", NO_UB,
     {"failure_classes": (F.DISCLOSURE, F.INVALID_CALL)}, R.FAILURE_NOT_COVERED),
    ("CWE-686", "The format text does not fit the value.", NO_UB, {"failure_classes": (F.INVALID_CALL,)}, None),
    (None, "parse reads past the end of the packet.", NO_UB,
     {"failure_classes": (F.OUT_OF_BOUNDS,), "claimed_error_kinds": (K.OUT_OF_BOUNDS_READ,)}, None)])
def test_a_finding_is_answered_only_if_all_it_reports_is_covered(
        rule: str | None, text: str, asked: Property, changes: dict, reason: R | None) -> None:
    scene = Scene.of(*NEEDS, possible_errors=tuple(sorted(K)))
    if reason is None:
        assert scene.frozen(about(rule, text), asked, **changes).property == asked
    else:
        refused(scene.freeze(about(rule, text), asked, **changes), reason, "no statement covers")


@pytest.mark.parametrize(("kinds", "asked", "faults", "part"), [
    ((F.WRONG_VALUE,), NO_UB, (K.OUT_OF_BOUNDS_READ,), "use postcondition"),
    ((F.OUT_OF_BOUNDS,), RIGHT, (), "use no_undefined_behavior"),
    ((F.OUT_OF_BOUNDS,), GRANTS, (), "use no_undefined_behavior"),
    ((F.WRONG_VALUE,), AT_MOST, (), "use postcondition"),
    ((F.OUT_OF_BOUNDS,), NO_UB, (K.NULL_DEREFERENCE, K.OUT_OF_BOUNDS_READ), "null_dereference is not"),
    ((F.OUT_OF_BOUNDS,), NO_UB, (), "claimed_error_kinds has to name the fault"),
    ((F.OUT_OF_BOUNDS, F.CHECK_BYPASSED), GRANTS, (), "claimed_error_kinds has to name the fault that out_of_bounds means"),
    ((F.UNSET_DATA, F.NULL_POINTER), RIGHT, (), "claimed_error_kinds has to name the fault that null_pointer means"),
    ((F.PROGRAM_STOPS,), replace(NO_UB, may_abort=True), (), "accepts that the program stops"),
    ((F.PROGRAM_STOPS,), replace(NO_UB, may_throw=True), (), "accepts an exception")])
def test_a_statement_that_does_not_fit_can_be_chosen_again(
        kinds: tuple[F, ...], asked: Property, faults: tuple[K, ...], part: str) -> None:
    found = why_not_covered(about(), asked, faults, kinds)
    assert found is not None and found.reason is R.PROPERTY_NOT_EXPRESSIBLE and part in found.text


@pytest.mark.parametrize(("kind", "endings", "words"), [
    (F.PROGRAM_STOPS, (X.ABORTS, X.THROWS), "stopped by an abort or a failed assertion or an exception that leaves"),
    (F.ENDLESS_LOOP, (X.NEVER_ENDS,), "a call that never ends")])
def test_a_failure_that_is_no_fault_of_the_model_is_an_ending(kind: F, endings: tuple[X, ...], words: str) -> None:
    frozen = STOPPING.frozen(about(), failure_classes=(kind,))
    assert (frozen.claimed_error_kinds, frozen.claimed_endings, frozen.property.may_abort) == ((), endings, False)
    said, = (line for line in frozen.reading if line.startswith("- The finding is taken to report"))
    assert words in said


def test_a_rule_decides_which_ending_is_reported() -> None:
    stops = (F.PROGRAM_STOPS,)
    assert [endings_of(about(rule), stops) for rule in ("CWE-617", "CWE-248", "CWE-835", "CWE-20")] == [
        (X.ABORTS,), (X.THROWS,), (X.NEVER_ENDS,), (X.ABORTS, X.THROWS)]
    assert endings_of(about("CWE-617", alert=alert("cpp/some-rule")), ()) == endings_of(about(), (F.OUT_OF_BOUNDS,)) == ()
    assert STOPPING.frozen(about("CWE-835"), NO_UB).claimed_endings == (X.NEVER_ENDS,)


def test_a_kind_counts_like_words_that_name_it() -> None:
    row, handing = about(text="parse sends the reply too early."), Scene.of(
        *NEEDS, "writable(out, cap.toNat)", parameters=COPY, possible_errors=tuple(sorted(K)))
    used = handing.frozen(row, failure_classes=(F.UNSET_DATA,), claimed_error_kinds=(K.UNINITIALIZED_READ,))
    assert any("DATA THAT WAS NEVER SET AND LEAVES THE CALL" in line for line in used.reading)
    said = ensures("result.toInt = 0 → initialized(out, 1)")
    assert handing.frozen(row, said, failure_classes=(F.UNSET_DATA,)).property == said
    refused(handing.freeze(row, RIGHT, failure_classes=(F.UNSET_DATA,)), R.UNSET_DATA_NOT_COVERED)


@pytest.mark.parametrize("rule", ["CWE-79", "CWE-798", "CWE-532", "CWE-384", "CWE-269", "CWE-730"])
def test_a_rule_about_a_kind_without_a_statement_ends_the_finding(rule: str) -> None:
    with pytest.raises(NotRendered) as error:
        templates_for(about(rule))
    assert (error.value.reason, error.value.subject) == (R.FAILURE_NOT_COVERED, rule)
    assert NOT_COVERED[rule].value in error.value.explanation


def test_a_cwe_that_is_in_no_table_leaves_the_answer_to_the_kinds() -> None:
    scene, row, faults = Scene.of(*NEEDS), about("CWE-131"), (K.OUT_OF_BOUNDS_READ,)
    assert scene.frozen(row, failure_classes=(F.OUT_OF_BOUNDS,), claimed_error_kinds=faults).claimed_error_kinds == faults
    refused(scene.freeze(row, failure_classes=(), claimed_error_kinds=faults), R.NO_CLAIMED_FAILURE)
    refused(scene.freeze(about(alert=alert("cpp/some-rule")), claimed_error_kinds=faults), R.RULE_NOT_MAPPED)


@pytest.mark.parametrize(("kinds", "shown"), [
    ({F.OUT_OF_BOUNDS}, False), ({F.PROGRAM_STOPS}, False), ({F.UNSET_DATA}, True), ({F.WRONG_VALUE, F.OUT_OF_BOUNDS}, True)])
def test_a_wrong_result_confirms_only_a_finding_that_reports_one(kinds: set[F], shown: bool) -> None:
    assert confirmed_by_result(about(), kinds) is shown
    assert confirmed_by_result(about("CWE-125"), kinds)
    assert not any(confirmed_by_result(about(rule), kinds) for rule in ("CWE-617", "CWE-248", "CWE-835"))


def test_a_lead_is_judged_by_the_failure_chosen_for_it() -> None:
    row, scene = replace(lead(Target()), title="A problem in parse"), Scene.of(*NEEDS)
    chosen = {"derived_failure": "reads past p", "claimed_error_kinds": (K.OUT_OF_BOUNDS_READ,)}
    assert scene.frozen(row, failure_classes=(F.OUT_OF_BOUNDS,), **chosen).claimed_error_kinds == (K.OUT_OF_BOUNDS_READ,)
    refused(scene.freeze(row, failure_classes=(F.EXHAUSTION, F.OUT_OF_BOUNDS), **chosen), R.COST_NOT_MODELED, "exhaustion")
