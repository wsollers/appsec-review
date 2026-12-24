"""A model that the compiled code contradicted supports no refutation, in any contract that uses it."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import check_determination, refutation_obstacles
from appsec_review.lean.determination.bundle import RoundBundle, disagreeing, load_bundle, save_bundle
from appsec_review.lean.determination.disagreements import (
    KnownDisagreements,
    ModeledPart,
    to_run_again,
)
from appsec_review.lean.determination.inventory import CallGraph
from appsec_review.lean.determination.model import ModelDisagreement, Rechecked
from appsec_review.lean.determination.upkeep import UpkeepAction as A
from appsec_review.lean.determination.upkeep import plan_upkeep
from tests.unit.lean_determination.examples import (
    FUNCTIONS,
    Target,
    claim,
    closed,
    confirmed,
    finished,
    follows,
    freeze,
    function,
    refuted,
    seen,
    sha,
    shared,
    tool,
)

DIFFERS, NO_RUN = V.DisagreementKind.DIFFERS, V.DisagreementKind.NO_MATCHING_RUN
CONTRADICTED, NOT_MODELED = V.UndecidedReason.MODEL_CONTRADICTED, V.UndecidedReason.NATIVE_RESULT_NOT_MODELED
BOTH = ["parse", "read_u16"]
NEW_MODEL = {"rewritten": ("parse",)}
NEW_TRANSLATOR = {"translator": tool("translator", "2")}


def parts(*targets: Target) -> list[ModeledPart]:
    return [ModeledPart(row.manifest, row.graph, row.compared.correspondences.values()) for row in targets]


def obstacles(target: Target, *found: ModelDisagreement) -> list[Any]:
    """What stands against a refutation of a finding in ``parse``. The check of a finished one has to agree."""
    row = claim(target)
    proposition = freeze(target, row)
    known = KnownDisagreements.of(found, parts(target, *target.beside))
    state = target.checked(row, proposition)
    state = replace(state, disagreements=known, others={
        name: replace(other, disagreements=known) for name, other in state.others.items()})
    against = refutation_obstacles(row, proposition, state)
    problems = check_determination(refuted(target, row, proposition, state=state), row, proposition, state)
    assert bool(against) == bool(problems)
    return list(against)


def reasons(target: Target, *found: ModelDisagreement) -> list[tuple[V.UndecidedReason, str]]:
    return sorted((item.reason, item.subject) for item in obstacles(target, *found))


def held(target: Target, *found: ModelDisagreement) -> list[str]:
    """The functions whose models are held back."""
    return [subject for _, subject in reasons(target, *found)]


def answering(target: Target, item: ModelDisagreement, name: str = "parse", **answer: Any) -> Target:
    """The same target, but its comparison of the function has run the input again."""
    record = target.compared.correspondences[name]
    return replace(target, kept=(closed(replace(record, tested=replace(
        record.tested, rechecked=(Rechecked(item.ref.sha256, **answer),)))),))


def other_body(name: str) -> dict[str, Any]:
    return {"functions": tuple(replace(row, representation_sha256=sha("another body")) if row.linkage_name == name
                               else row for row in FUNCTIONS)}


RENAMED_CALLEE = {"scope": ("parse",), "functions": (
    function("read_u16_a", 1, "read"), function("parse", 11, "parse", ("read_u16_a",)), FUNCTIONS[2])}


# -- what a disagreement counts against

@pytest.mark.parametrize("kind, reason", [(DIFFERS, CONTRADICTED), (NO_RUN, NOT_MODELED)])
@pytest.mark.parametrize("name, wrong", [("parse", BOTH), ("read_u16", ["read_u16"])], ids=["claimed", "called"])
def test_nothing_is_refuted_with_a_model_that_the_compiled_code_contradicts(
        name: str, wrong: list[str], kind: V.DisagreementKind, reason: V.UndecidedReason) -> None:
    target = Target()
    assert reasons(target) == []
    assert reasons(target, seen(target, name, kind)) == [(reason, row) for row in wrong]


@pytest.mark.parametrize("ran, wrong", [(None, BOTH), (("serve",), []), (("serve", "read_u16"), ["read_u16"])],
                         ids=["unknown", "alone", "with-one"])
def test_every_function_that_ran_may_be_the_wrong_one(ran: tuple[str, ...] | None, wrong: list[str]) -> None:
    target = Target(scope=("parse", "read_u16", "serve"))
    item = seen(target, "serve", ran=ran)
    assert held(target, item) == wrong
    assert all(("can have run" in row.text) is (ran is None) for row in obstacles(target, item))


def test_a_wrong_model_in_another_contract_counts_for_what_is_taken_from_it() -> None:
    target = shared()
    other, = target.beside
    assert reasons(target) == []
    assert reasons(target, seen(other, "buffer_add")) == [(CONTRADICTED, "buffer_add")]


def test_disagreements_that_nobody_looked_for_stand_against_every_function() -> None:
    target = Target()
    row = claim(target)
    proposition = freeze(target, row)
    found = refutation_obstacles(row, proposition, replace(target.checked(row, proposition), disagreements=None))
    assert {(item.reason, item.subject) for item in found} == {(CONTRADICTED, "parse"), (CONTRADICTED, "read_u16")}


# -- how long it counts

@pytest.mark.parametrize("changes, differs, no_run", [
    ({}, BOTH, BOTH),
    (NEW_MODEL, BOTH, ["read_u16"]),
    (other_body("parse"), BOTH, ["read_u16"]),
    (other_body("read_u16"), BOTH, []),
    (RENAMED_CALLEE, ["parse", "read_u16_a"], []),
], ids=["unchanged", "other-model", "other-code", "called-code", "called-name"])
def test_a_change_ends_only_a_result_that_the_language_leaves_open(
        changes: dict[str, Any], differs: list[str], no_run: list[str]) -> None:
    """Nobody ran the input with what the function is now, and random inputs may not hit the same place again."""
    before, now = Target(), Target(name="next", **changes)
    assert reasons(now, seen(before)) == [(CONTRADICTED, name) for name in differs]
    assert reasons(now, seen(before, kind=NO_RUN)) == [(NOT_MODELED, name) for name in no_run]


@pytest.mark.parametrize("changes, answer, left", [
    ({}, {}, BOTH),
    (NEW_MODEL, {}, []),
    ({"harness": "another test program"}, {}, []),
    (other_body("parse"), {}, ["read_u16"]),
    (other_body("parse"), {"functions": ("parse",)}, ["read_u16"]),
    (other_body("parse"), {"functions": ("parse", "read_u16")}, ["read_u16"]),
], ids=["nothing-new", "other-model", "other-test", "other-code", "no-longer-called", "other-code-all-ran"])
@pytest.mark.parametrize("kind", [DIFFERS, NO_RUN])
def test_an_agreement_counts_for_the_functions_that_ran_again(
        changes: dict[str, Any], answer: dict[str, Any], left: list[str], kind: V.DisagreementKind) -> None:
    """The same code runs the same functions for the same input. After a change somebody has to have looked, and a
    model that is still the same can be wrong for a value that the input no longer leads to."""
    item = seen(Target(), kind=kind)
    assert held(answering(Target(name="next", **changes), item, **answer), item) == left


def test_an_agreement_counts_only_for_the_model_that_was_compared() -> None:
    before = Target()
    item = seen(before)
    known = KnownDisagreements.of((item,), parts(answering(Target(name="next", **NEW_MODEL), item), before))
    assert known.against(Target(**NEW_MODEL).manifest.function("parse"), before.graph) == ()
    assert known.against(before.manifest.function("parse"), before.graph) == (item,)


def test_an_agreement_with_an_earlier_model_says_nothing_about_the_present_one() -> None:
    item = seen(Target())
    old = answering(Target(harness="another test program"), item)
    now = Target(name="next", **NEW_MODEL)
    record = old.compared.correspondences["parse"]
    known = KnownDisagreements.of((item,), [ModeledPart(now.manifest, now.graph, (record,))])
    assert known.against(now.manifest.function("parse"), now.graph) == (item,)
    assert KnownDisagreements.of((item,), parts(old)).against(old.manifest.function("parse"), old.graph) == ()


@pytest.mark.parametrize("item, answer, said", [
    ({"case": None}, {}, "The input was not kept"),
    ({}, {"problem": "The input has 2 numbers and parse takes 3."}, "The input has 2 numbers and parse takes 3."),
], ids=["not-kept", "does-not-fit"])
def test_an_input_that_can_not_run_again_holds_the_models_back(
        item: dict[str, Any], answer: dict[str, Any], said: str) -> None:
    found = seen(Target(), **item)
    now = Target(name="next", **other_body("parse"))
    now = answering(now, found, **answer) if answer else now
    rows = obstacles(now, found)
    assert [(row.subject, said in row.text) for row in rows] == [("parse", True), ("read_u16", True)]
    assert all("nly a run that continues no earlier round" in row.text and "corrected" not in row.text for row in rows)


@pytest.mark.parametrize("answer", [None, {"functions": ("parse", "read_u16")}], ids=["not-run", "agrees"])
def test_the_reason_names_what_can_end_it(answer: dict[str, Any] | None) -> None:
    found, now = seen(Target()), Target(name="next", **other_body("parse"))
    text = obstacles(now if answer is None else answering(now, found, **answer), found)[-1].text
    assert ("What can end it is new code of read_u16 itself or, while no code changes, a corrected translator, support "
            "library or test program, each with a comparison in which") in text
    assert text.endswith("Otherwise only a run that continues no earlier round leaves it out")


# -- the same function under another name

@pytest.mark.parametrize("recorded, counts", [
    ({"unit": "server/a.cpp", "body_sha256": sha("older")}, True),
    ({"linkage_name": "parser"}, True),
    ({"linkage_name": "parser", "body_sha256": sha("older")}, False),
], ids=["other-file", "other-name", "neither"])
@pytest.mark.parametrize("position", [0, 1], ids=["run", "called"])
def test_a_function_is_found_again_by_its_symbol_or_its_code(
        recorded: dict[str, Any], counts: bool, position: int) -> None:
    """A static function of a header has the first file that includes it in its key, so a new file changes that."""
    target = Target()
    item = seen(target, ran=("parse",))
    row = replace(item.functions[0], **recorded)
    first = replace(row, function_id="other", linkage_name="other", body_sha256=sha("other"))
    item = replace(item, functions=(first, row) if position else (row,))
    assert held(target, item) == ["parse"] * counts


@pytest.mark.parametrize("body, counts", [("parse in a.cpp", False), ("changed", True)])
def test_another_function_with_the_same_symbol_is_left_alone_while_the_recorded_one_is_unchanged(
        body: str, counts: bool) -> None:
    target = Target()
    static = replace(target.graph.rows["parse"], unit="server/a.cpp", representation_sha256=sha(body))
    graph = CallGraph(closed(replace(target.graph.inventory, functions=(*target.graph.inventory.functions, static))))
    item = seen(target, ran=("parse",))
    item = replace(item, functions=(replace(
        item.functions[0], unit="server/a.cpp", body_sha256=sha("parse in a.cpp")),))
    found = KnownDisagreements((item,)).against(target.manifest.function("parse"), graph)
    assert found == (item,) * counts


def test_a_copy_of_the_wrong_function_is_wrong_too_until_its_code_is_new() -> None:
    def with_copy(**changes: Any) -> Target:
        return Target(scope=("parse", "copy"), functions=(*FUNCTIONS, function("copy", 40, "parse", ("read_u16",))),
                      **changes)

    before, now = with_copy(), with_copy(name="next", rewritten=("parse", "copy"), **NEW_TRANSLATOR)
    item = seen(before)
    known = KnownDisagreements.of((item,), parts(answering(now, item, "copy", functions=("copy", "read_u16"))))
    assert {name: bool(known.against(now.manifest.function(name), now.graph)) for name in ("copy", *BOTH)} == {
        "copy": True, "parse": True, "read_u16": True}
    text = known.explain(item, now.manifest.function("copy"), now.graph)
    assert "copy still has the same code as parse" in text and "translator" not in text
    changed = Target(name="last", scope=("parse", "copy"), functions=(
        *FUNCTIONS, function("copy", 40, "parse 2", ("read_u16",))))
    assert KnownDisagreements((item,)).against(changed.manifest.function("copy"), changed.graph) == ()


@pytest.mark.parametrize("changes, instead", [
    ({"scope": ("serve",), "functions": (FUNCTIONS[0], function("serve", 30, "serve", ("read_u16",)))}, ()),
    ({"functions": (FUNCTIONS[0], function("parse_all", 11, "parse", ("read_u16",)),
                    function("serve", 30, "serve", ("parse_all",))), "scope": ("parse_all",),
      "rewritten": ("parse_all",), **NEW_TRANSLATOR}, ("parse_all",)),
], ids=["gone", "renamed"])
def test_a_function_that_no_build_has_any_more_is_named(changes: dict[str, Any], instead: tuple[str, ...]) -> None:
    before, now = Target(), Target(name="next", **changes)
    item = seen(before)
    row, = KnownDisagreements.of((item,), parts(now)).unfound((now.graph,), parts(now))
    assert ([gone.key for gone in row.gone], row.instead) == (["parse"], instead)
    assert KnownDisagreements((item,)).unfound((now.graph, before.graph), parts(now)) == ()
    if instead:
        again = answering(now, item, "parse_all")
        assert KnownDisagreements.of((item,), parts(again)).unfound((now.graph,), parts(again)) == (row,)


# -- what a comparison has to run again

def test_a_comparison_is_told_which_inputs_to_run_again() -> None:
    before, now = Target(), Target(name="next", **NEW_MODEL)
    item, lost = seen(before), seen(before, case=None)
    program = before.compared.native_environment_sha256

    def asked(target: Target, name: str = "parse", test: str = program, record: Any = None) -> tuple[Any, ...]:
        return to_run_again(target.manifest.function(name), target.graph, (item, lost), test, record)

    assert asked(before) == asked(now, "read_u16") == ()
    assert asked(now) == asked(before, test=sha("another test program")) == (item,)
    answered = answering(now, item)
    record = answered.compared.correspondences["parse"]
    assert asked(answered, record=record) == ()
    assert asked(answered, record=now.compared.correspondences["parse"]) == (item,)
    assert asked(answered, test=sha("another test program"), record=record) == (item,)


# -- over the rounds

def decided(target: Target, make: Any = refuted) -> RoundBundle:
    row = claim(target)
    proposition = freeze(target, row)
    return finished(target, (row,), (proposition,), (make(target, row, proposition),))


@pytest.mark.parametrize("make, reopened", [(refuted, True), (confirmed, False)])
def test_a_disagreement_found_later_reopens_refutations_but_no_confirmation(make: Any, reopened: bool) -> None:
    one = Target()
    two = one.changed("two", function("unrelated", 90, "unrelated"))
    for found in ((), (seen(two, "read_u16"),)):
        state = replace(two.state, correspondences={}, facts={}, disagreements=KnownDisagreements(found))
        decision = plan_upkeep(decided(one, make), state).claims[0].decision
        expected = bool(found) and reopened
        assert (decision.action is not A.KEEP) is expected
        assert [(row.kind, row.subject) for row in decision.changes] == (
            [(V.DependencyKind.MODEL_DISAGREEMENT, "read_u16")] * expected)


def test_a_disagreement_stays_in_the_rounds_after_the_input_agreed_with_one_model(tmp_path: Any) -> None:
    def round_of(target: Target, previous: RoundBundle | None = None) -> RoundBundle:
        row = claim(target)
        proposition = freeze(target, row)
        result = confirmed(target, row, proposition)
        return finished(target, (row,), (proposition,), (follows(result, previous) if previous else result,), previous)

    one = Target()
    item = seen(one)
    rounds = [replace(round_of(one), disagreements=(item,))]
    three = one.changed("three", rewritten=("parse",))
    for number, target in enumerate((one.changed("two"), three, answering(replace(three, name="four"), item))):
        rounds.append(round_of(target, rounds[-1]))
        assert (rounds[-1].disagreements, rounds[-1].kept_disagreements) == ((), (item,))
        saved = save_bundle(tmp_path / str(number), rounds[-1])
        assert load_bundle(tmp_path / str(number), saved.sha256) == rounds[-1]
    assert held(target, *disagreeing(rounds[-1])) == []
    five = target.changed("five", function("parse", 7, "another body", ("read_u16",)))
    assert held(five, *disagreeing(rounds[-1])) == BOTH, "the input agreed with another model"
