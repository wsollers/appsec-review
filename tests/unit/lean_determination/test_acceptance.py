"""What a decision needs before it is accepted, one missing or wrong piece at a time."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import (
    check_complete,
    check_determination,
    check_removal,
    code_removed,
    undecided,
)
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.dependencies import DecisionState
from appsec_review.lean.determination.identity import SourceLocation
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.result import DeterminationResult, NativeReproduction
from appsec_review.lean.determination.tracing import follow_claim, removal_evidence
from tests.unit.lean_determination.examples import (
    PATH,
    Target,
    claim,
    closed,
    confirmed,
    finished,
    freeze,
    function,
    native,
    refuted,
    removed,
    sha,
    tool,
)

R = V.UndecidedReason
Change = Callable[[DeterminationResult], DeterminationResult]


def case(target: Target | None = None, **changes: Any) -> tuple[Target, Claim, FrozenProposition, DecisionState]:
    target = target or Target()
    row = claim(target, **changes)
    proposition = freeze(target, row)
    return target, row, proposition, target.checked(row, proposition)


def with_part(part: str, **changes: Any) -> Change:
    return lambda result: replace(result, **{part: replace(getattr(result, part), **changes)})


@pytest.mark.parametrize("change, problem", [
    (lambda row: replace(row, proof=None), "refutation lacks proof, satisfiability or sensitivity evidence"),
    (lambda row: replace(row, satisfiability=None), "refutation lacks proof, satisfiability or sensitivity evidence"),
    (lambda row: replace(row, sensitivity=None), "refutation lacks proof, satisfiability or sensitivity evidence"),
    (with_part("proof", proposition_sha256=sha("other")), "the proof is not of the frozen statement"),
    (with_part("proof", type_is_frozen_statement=False), "the proof is not of the frozen statement"),
    (with_part("proof", kernel_replayed=False), "the proof was not replayed by the kernel"),
    (with_part("proof", checker=tool("checker", "2")), "the proof was checked by a different checker"),
    (with_part("proof", axioms=("propext", "sorryAx")), "the proof uses axioms that are not allowed: ['sorryAx']"),
    (with_part("satisfiability", satisfiable=False, exercised=False), "no input was shown to meet the assumptions"),
    (with_part("satisfiability", exercised=False),
     "no allowed input was shown to reach the situation the statement is about"),
    (with_part("satisfiability", proposition_sha256=sha("other")), "no input was shown to meet the assumptions"),
    (with_part("sensitivity", statement_sha256=sha("other")), "sensitivity was checked with a different statement"),
    (with_part("sensitivity", statement_fails=False),
     "the statement was not shown to fail where the claimed issue is real"),
    (with_part("sensitivity", model_error=V.ModelErrorKind.DIVISION_BY_ZERO),
     "the statement was not shown to fail where the claimed issue is real"),
    (with_part("sensitivity", native=native(reproduced=False)),
     "the statement was not shown to fail where the claimed issue is real"),
], ids=["no-proof", "no-satisfiability", "no-sensitivity", "proof-of-another", "another-type", "not-replayed",
        "another-checker", "sorry", "assumptions-contradict", "never-reached", "satisfiability-of-another",
        "sensitivity-of-another", "variant-passes", "variant-fails-otherwise", "variant-is-fine-natively"])
def test_refutation_needs_every_piece_of_evidence(change: Change, problem: str) -> None:
    target, row, proposition, state = case()
    result = refuted(target, row, proposition)
    assert check_determination(result, row, proposition, state) == ()
    assert problem in check_determination(change(result), row, proposition, state)


def test_a_variant_with_the_same_model_shows_nothing() -> None:
    target, row, proposition, state = case()
    model = target.manifest.function("parse")
    assert model
    result = with_part("sensitivity", variant_model_sha256=model.model_sha256)(refuted(target, row, proposition))
    assert check_determination(result, row, proposition, state) == ("the sensitivity variant is the same model",)


def test_a_model_written_by_hand_refutes_nothing() -> None:
    class Written(Target):
        @property
        def manifest(self):  # type: ignore[no-untyped-def]
            return replace(super().manifest, generation=V.ModelGeneration.AUTHORED)

    target, row, proposition, state = case(Written())
    assert check_determination(refuted(target, row, proposition), row, proposition, state) == (
        "refutation needs a mechanically generated model",)


def test_a_claim_without_a_place_or_with_a_disputed_assumption_is_not_refuted() -> None:
    target, row, proposition, state = case(locations=())
    assert "the claim names no location, so nothing shows the proof covers it" in check_determination(
        refuted(target, row, proposition), row, proposition, state)
    target = Target()
    row = claim(target)
    proposition = freeze(target, row, disputed=("caller-length",))
    assert check_determination(refuted(target, row, proposition), row, proposition,
                               target.checked(row, proposition)) == (
        "the claim disputes an assumption the proof uses",)


def test_the_failure_must_start_where_outsiders_can_start_it() -> None:
    target, row, proposition, state = case()

    def problems(run: NativeReproduction) -> tuple[str, ...]:
        return check_determination(confirmed(target, row, proposition, run=run), row, proposition, state)

    level = V.ReproductionLevel
    assert problems(native()) == ()
    assert problems(native("network", level.PROGRAM)) == ()
    assert problems(native(level=level.FUNCTION_HARNESS)) == (
        "the failure was seen only by calling a function of the target directly",)
    assert "the run started at read_u16, which is not an entry function of the contract" in problems(
        native("read_u16"))
    assert problems(native("parse", level.PROGRAM)) == (
        "the run of the program names parse, which is not an outside interface of the contract",)
    assert "the run set up empty-cache, which the contract does not list" in problems(
        native(setup=("empty-cache",)))


def test_an_entry_function_that_nothing_calls_confirms_nothing_until_something_does() -> None:
    dead, row, proposition, state = case(Target(called=()))
    result = confirmed(dead, row, proposition)
    assert [(item.subject, item.answer) for item in result.checks if item.subject is V.CheckSubject.INPUT_LIMITS] == [
        (V.CheckSubject.INPUT_LIMITS, V.CheckAnswer.CANNOT_TELL)]
    assert check_determination(result, row, proposition, state) == (
        "the independent check of input_limits parse answered cannot_tell",)
    assert check_determination(refuted(dead, row, proposition), row, proposition, state) == ()
    main = function("main", 31, "main", ("serve",))
    called, row, proposition, state = case(dead.changed("two", main))
    assert check_determination(confirmed(called, row, proposition), row, proposition, state) == ()


@pytest.mark.parametrize("answer, problems", [
    (V.CheckAnswer.YES, ()),
    (V.CheckAnswer.NO, ("the run set up caller-length, which the independent check did not support",)),
])
def test_a_state_the_run_sets_up_must_be_one_the_check_supports(answer: V.CheckAnswer,
                                                               problems: tuple[str, ...]) -> None:
    target = Target()
    row = claim(target)
    proposition = freeze(target, row)
    state = target.checked(row, proposition, assumption=answer)
    without, listed = (confirmed(target, row, proposition, state=state, run=native(setup=setup))
                       for setup in ((), ("caller-length",)))
    assert check_determination(without, row, proposition, state) == ()
    assert check_determination(listed, row, proposition, state) == problems


@pytest.mark.parametrize("change, problem", [
    (lambda row: replace(row, counterexample=None), "confirmation lacks a counterexample"),
    (with_part("counterexample", proposition_sha256=sha("other")), "the counterexample is for a different statement"),
    (with_part("counterexample", satisfies_preconditions=False), "the counterexample breaks a precondition"),
    (with_part("counterexample", native=native(reproduced=False)),
     "the counterexample was not reproduced in the native code"),
    (with_part("counterexample", native=None), "the counterexample was not reproduced in the native code"),
    (with_part("counterexample", model_error=V.ModelErrorKind.DIVISION_BY_ZERO),
     "the counterexample shows a different fault from the one claimed"),
], ids=["none", "other-statement", "breaks-precondition", "native-is-fine", "never-run", "other-fault"])
def test_confirmation_needs_a_failure_of_the_native_code_that_was_claimed(change: Change, problem: str) -> None:
    target, row, proposition, state = case()
    assert problem in check_determination(change(confirmed(target, row, proposition)), row, proposition, state)


def reopened(result: DeterminationResult, reason: R, subject: str | None = None,
             **changes: Any) -> DeterminationResult:
    return replace(result, outcome=V.Outcome.UNDECIDED, undecided_reason=reason, undecided_subject=subject, **changes)


def test_a_failure_seen_only_below_an_entry_function_is_kept_with_its_reason() -> None:
    target, row, proposition, state = case()
    below = confirmed(target, row, proposition, run=native("read_u16", V.ReproductionLevel.FUNCTION_HARNESS))
    result = reopened(below, R.COUNTEREXAMPLE_NOT_FROM_ENTRY, "read_u16")
    assert closed(result).counterexample == below.counterexample
    assert check_determination(result, row, proposition, state) == ()
    message = "the result keeps no failure that was seen only below an entry function"
    entry = reopened(confirmed(target, row, proposition), R.COUNTEREXAMPLE_NOT_FROM_ENTRY, "read_u16")
    assert message in check_determination(entry, row, proposition, state)
    assert message in check_determination(replace(result, counterexample=None), row, proposition, state)


def test_a_reason_that_blames_a_check_must_agree_with_it() -> None:
    target, row, proposition, state = case()
    result = confirmed(target, row, proposition)
    for reason, subject in ((R.STATEMENT_NOT_ACCEPTED, None), (R.ASSUMPTION_NOT_SUPPORTED, "caller-length"),
                            (R.INPUT_LIMITS_NOT_ACCEPTED, "parse")):
        problems = check_determination(reopened(result, reason, subject), row, proposition, state)
        assert any(item.startswith("the independent check accepted every") for item in problems), reason
    refusing = target.checked(row, proposition, limits=V.CheckAnswer.NO)
    blamed = reopened(confirmed(target, row, proposition, state=refusing), R.INPUT_LIMITS_NOT_ACCEPTED, "parse")
    assert check_determination(blamed, row, proposition, refusing) == ()
    assert check_determination(replace(blamed, undecided_subject="read_u16"), row, proposition, refusing) == (
        "the result does not name the entry function whose input limits were not accepted",)


def test_a_result_must_answer_the_claim_with_the_current_records() -> None:
    target, row, proposition, state = case()
    result = refuted(target, row, proposition)
    assert "result is for a different claim" in check_determination(
        result, claim(target, statement="parse writes past the end."), proposition, state)
    assert "result names a proposition that was not supplied" in check_determination(result, row, None, state)
    later = target.changed("two", function("read_u16", 1, "read again")).checked(row, proposition)
    assert "result does not record its current dependencies" in check_determination(result, row, proposition, later)


def test_every_claim_has_exactly_one_result() -> None:
    target = Target()
    rows = tuple(claim(target, claim_id=name) for name in ("V-1", "V-2"))
    one, two = (undecided(row, R.TOOL_FAILURE, "The prover stopped.") for row in rows)
    other = undecided(claim(target, claim_id="V-3"), R.TOOL_FAILURE, "The prover stopped.")
    claims = finished(target, rows, (), (one, two)).claims
    assert check_complete(claims, (one, two)) == ()
    assert check_complete(claims, (one,)) == ("claim V-2 has 0 results",)
    assert check_complete(claims, (one, one, two)) == ("claim V-1 has 2 results",)
    assert check_complete(claims, (one, two, other)) == ("result names unknown claim V-3",)


def test_removed_code_is_checked_against_both_snapshots_and_decides_nothing() -> None:
    old = Target(scope=("read_u16",), called=())
    row = claim(old)
    new = old.changed("two", function("serve", 21, "serve alone"), removed=("parse",))
    result = removed(new, row, old)
    now = follow_claim(row, old.graph, new.graph).claim
    assert result.outcome is V.Outcome.CODE_REMOVED
    assert check_removal(result, now, old.graph, new.graph) == ()
    assert check_determination(result, now, None, new.state) == (
        "a removal has to be checked against both inventories",)
    back = new.changed("three", function("parse", 11, "parse", ("read_u16",)))
    assert "the removal was judged on different inventories" in check_removal(result, now, old.graph, back.graph)


def test_a_removal_is_refused_while_the_code_is_still_there() -> None:
    old = Target()
    new = old.changed("two", function("parse", 11, "parse again", ("read_u16",)))
    followed = follow_claim(claim(old), old.graph, new.graph)
    gone = old.changed("two", function("serve", 21, "serve alone"), removed=("parse",))
    evidence = replace(removal_evidence(follow_claim(claim(old), old.graph, gone.graph), old.graph, gone.graph,
                                        definitions_in_source=0, search_log_sha256=sha("search")),
                       inventory=new.graph.inventory.ref)
    problems = check_removal(code_removed(followed.claim, evidence), followed.claim, old.graph, new.graph)
    assert any(item.startswith("the claimed code was not shown to be gone") for item in problems)


def test_a_proof_covers_only_the_code_it_runs() -> None:
    target, row, proposition, state = case(locations=(SourceLocation(PATH, 24),))
    assert check_determination(refuted(target, row, proposition), row, proposition, state) == (
        f"the proof does not cover all code at {PATH}:24",)


def test_a_function_without_agreement_with_the_native_code_refutes_nothing() -> None:
    target, row, proposition, state = case()
    record = state.correspondences["read_u16"]
    state = replace(state, correspondences={**state.correspondences, "read_u16": replace(
        record, level=V.CorrespondenceLevel.NONE, reason="No native build.", native_build=None, tested=None)})
    assert check_determination(refuted(target, row, proposition, state=state), row, proposition, state) == (
        "function read_u16 has no correspondence evidence",)
