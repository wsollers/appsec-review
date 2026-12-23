"""A model that the compiled code contradicted supports no refutation, in any contract that uses it."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import check_determination, refutation_obstacles
from appsec_review.lean.determination.bundle import RoundBundle, disagreeing, load_bundle, save_bundle
from appsec_review.lean.determination.model import ModelDisagreement
from appsec_review.lean.determination.upkeep import UpkeepAction as A
from appsec_review.lean.determination.upkeep import plan_upkeep
from tests.unit.lean_determination.examples import (
    FUNCTIONS,
    Target,
    claim,
    confirmed,
    finished,
    follows,
    freeze,
    function,
    refuted,
    seen,
    sha,
    shared,
)

DIFFERS, NO_RUN = V.DisagreementKind.DIFFERS, V.DisagreementKind.NO_MATCHING_RUN
CONTRADICTED, NOT_MODELED = V.UndecidedReason.MODEL_CONTRADICTED, V.UndecidedReason.NATIVE_RESULT_NOT_MODELED


def reasons(target: Target, *found: ModelDisagreement) -> list[tuple[V.UndecidedReason, str]]:
    """What stands against a refutation of a finding in ``parse``. The check of a finished one has to agree."""
    row = claim(target)
    proposition = freeze(target, row)
    state = target.checked(row, proposition)
    state = replace(state, disagreements=found, others={
        name: replace(other, disagreements=found) for name, other in state.others.items()})
    against = refutation_obstacles(row, proposition, state)
    problems = check_determination(refuted(target, row, proposition, state=state), row, proposition, state)
    assert bool(against) == bool(problems)
    return [(item.reason, item.subject) for item in against]


@pytest.mark.parametrize("kind, reason", [(DIFFERS, CONTRADICTED), (NO_RUN, NOT_MODELED)])
@pytest.mark.parametrize("name", ["parse", "read_u16"], ids=["claimed", "called"])
def test_nothing_is_refuted_with_a_model_that_the_compiled_code_contradicts(
        name: str, kind: V.DisagreementKind, reason: V.UndecidedReason) -> None:
    target = Target()
    assert reasons(target) == []
    assert reasons(target, seen(target, name, kind)) == [(reason, name)]


def test_a_wrong_model_of_a_caller_says_nothing_about_what_it_calls() -> None:
    target = Target(scope=("parse", "read_u16", "serve"))
    assert reasons(target, seen(target, "serve")) == []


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


@pytest.mark.parametrize("changes, differs, no_run", [
    ({}, True, True),
    ({"rewritten": ("parse",)}, True, False),
    ({"functions": tuple(replace(row, representation_sha256=sha("another body")) if row.linkage_name == "parse"
                         else row for row in FUNCTIONS)}, False, False),
], ids=["unchanged", "other model", "other code"])
def test_a_new_model_ends_only_a_result_that_the_language_leaves_open(
        changes: dict[str, Any], differs: bool, no_run: bool) -> None:
    before, now = Target(), Target(name="next", **changes)
    assert reasons(now, seen(before)) == [(CONTRADICTED, "parse")] * differs
    assert reasons(now, seen(before, kind=NO_RUN)) == [(NOT_MODELED, "parse")] * no_run


def decided(target: Target, make: Any = refuted) -> RoundBundle:
    row = claim(target)
    proposition = freeze(target, row)
    return finished(target, (row,), (proposition,), (make(target, row, proposition),))


@pytest.mark.parametrize("make, reopened", [(refuted, True), (confirmed, False)])
def test_a_disagreement_found_later_reopens_refutations_but_no_confirmation(make: Any, reopened: bool) -> None:
    one = Target()
    two = one.changed("two", function("unrelated", 90, "unrelated"))
    for found in ((), (seen(two, "read_u16"),)):
        state = replace(two.state, correspondences={}, facts={}, disagreements=found)
        decision = plan_upkeep(decided(one, make), state).claims[0].decision
        expected = bool(found) and reopened
        assert (decision.action is not A.KEEP) is expected
        assert [(row.kind, row.subject) for row in decision.changes] == (
            [(V.DependencyKind.MODEL_DISAGREEMENT, "read_u16")] * expected)


def test_a_disagreement_stays_in_the_rounds_until_the_input_agrees(tmp_path: Any) -> None:
    def round_of(target: Target, previous: RoundBundle | None = None) -> RoundBundle:
        row = claim(target)
        proposition = freeze(target, row)
        result = confirmed(target, row, proposition)
        return finished(target, (row,), (proposition,), (follows(result, previous) if previous else result,), previous)

    one = Target()
    item = seen(one)
    rounds = [replace(round_of(one), disagreements=(item,))]
    for number, target in enumerate((one.changed("two"), one.changed("three", rewritten=("parse",)))):
        rounds.append(round_of(target, rounds[-1]))
        assert (rounds[-1].disagreements, rounds[-1].kept_disagreements) == ((), (item,))
        saved = save_bundle(tmp_path / str(number), rounds[-1])
        assert load_bundle(tmp_path / str(number), saved.sha256) == rounds[-1]
    tried = tuple(replace(row, tested=replace(row.tested, rechecked=(item.ref.sha256,)))
                  if row.function_id == "parse" else row for row in one.changed("four").state.correspondences.values())
    agreed = round_of(one.changed("four", kept=tried), rounds[-1])
    assert disagreeing(agreed) == ()

    other = one.changed("five", function("parse", 7, "another body", ("read_u16",)))
    changed = round_of(other, rounds[-1])
    assert reasons(other, *disagreeing(changed)) == []
    assert reasons(one.changed("six"), *disagreeing(changed)) == [(CONTRADICTED, "parse")], "the old code is back"
