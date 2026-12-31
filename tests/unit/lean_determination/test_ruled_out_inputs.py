"""When a condition of the contract may leave out the very input that a finding reports."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import check_determination
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.component import (
    OutsideInterface,
    Precondition,
    Program,
)
from appsec_review.lean.determination.dependencies import DecisionState
from appsec_review.lean.determination.identity import Dependency
from appsec_review.lean.determination.inventory import IncompleteUnit
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.result import DeterminationResult
from appsec_review.lean.determination.statement_check import reported_input_sha256
from tests.unit.lean_determination.examples import (
    FACT,
    PATH,
    Target,
    buffered,
    claim,
    closed,
    confirmed,
    freeze,
    function,
    refuted,
)

K, A, R = V.AssumptionKind, V.CheckAnswer, V.UndecidedReason
DUTY = "caller-length"
DISPUTED = "the claim disputes an assumption the proof uses"


def case(target: Target | None = None, disputed: str = DUTY, **answers: Any) -> tuple[
        Target, Claim, FrozenProposition, DecisionState]:
    target = target or Target()
    row = claim(target)
    proposition = freeze(target, row, disputed=(disputed,))
    return target, row, proposition, target.checked(row, proposition, **answers)


def problems(target: Target, row: Claim, proposition: FrozenProposition, state: DecisionState) -> tuple[str, ...]:
    return check_determination(refuted(target, row, proposition, state=state), row, proposition, state)


def conditioned(kind: V.AssumptionKind, guarantor: V.Guarantor, lean_expr: str = "u32(p) ≤ 4") -> Target:
    """``parse`` is entered only under a condition of this kind, called ``limit``."""
    library = Dependency(V.DependencyKind.LIBRARY, "libc", "a" * 64)
    limit = replace(FACT, assumption_id="limit", kind=kind, guarantor=guarantor, lean_expr=lean_expr, keepers=None,
                    describes=(*FACT.describes, library))
    return Target(facts=(limit,), on_entry=(Precondition("small", "At most four packets.", lean_expr, ("limit",)),))


def test_a_finding_is_not_real_when_the_source_shows_that_its_input_never_arrives() -> None:
    target, row, proposition, state = case()
    result = closed(refuted(target, row, proposition, state=state))
    assert check_determination(result, row, proposition, state) == ()
    assert result.ruled_out_inputs is not None
    [found] = result.ruled_out_inputs
    answers = {use.subject: use.record for use in result.checks if use.subject_id == DUTY}
    assert (found.assumption_id, found.kind) == (DUTY, K.CALLER_OBLIGATION)
    assert (found.assumption_check, found.input_check) == (
        answers[V.CheckSubject.ASSUMPTION], answers[V.CheckSubject.REPORTED_INPUT])
    silent = replace(result, ruled_out_inputs=())
    assert ("result does not say which conditions leave out the reported input and what allowed that"
            in check_determination(silent, row, proposition, state))


@pytest.mark.parametrize("answer, text", [
    (None, "was not made"), (A.NO, "answered no"), (A.CANNOT_TELL, "answered cannot_tell")])
def test_only_a_yes_about_the_reported_input_allows_it(answer: A | None, text: str) -> None:
    target, row, proposition, state = case(arrives=answer)
    result = refuted(target, row, proposition, state=state)
    assert check_determination(result, row, proposition, state) == (
        f"the independent check of reported_input {DUTY} {text}",)
    open_ = replace(result, outcome=V.Outcome.UNDECIDED, undecided_reason=R.INPUT_NOT_RULED_OUT,
                    undecided_subject=DUTY, ruled_out_inputs=None)
    assert check_determination(closed(open_), row, proposition, state) == ()
    assert check_determination(replace(open_, undecided_reason=R.DISPUTED_ASSUMPTION), row, proposition, state) == (
        f"nothing shows that {DUTY} is disputed_assumption",)


def test_that_yes_replaces_no_other_check() -> None:
    assert problems(*case(assumption=A.NO)) == (f"the independent check of assumption {DUTY} answered no",)
    # The statement check says no when the author of the statement added the limit.
    assert problems(*case(statement=A.NO)) == (
        "the independent check of lean_statement statement answered no",)
    unchecked = Target(programs=(Program("server", PATH, True, None), Program("client", PATH, False, None)))
    assert problems(*case(unchecked)) == ("program client contains this code, but its callers were not checked",)


@pytest.mark.parametrize("target", [
    conditioned(K.CONCURRENCY, V.Guarantor.CALLER), conditioned(K.ENVIRONMENT, V.Guarantor.DEPLOYMENT),
    conditioned(K.TOOLCHAIN_BEHAVIOR, V.Guarantor.TOOLCHAIN), conditioned(K.MODEL_ABSTRACTION, V.Guarantor.TRANSLATOR),
    conditioned(K.LIBRARY_BEHAVIOR, V.Guarantor.LIBRARY, "allocations_succeed"),
], ids=["concurrency", "environment", "toolchain", "model", "memory-never-runs-out"])
def test_a_condition_that_the_source_cannot_show_keeps_the_finding_undecided(target: Target) -> None:
    target, row, proposition, state = case(target, "limit")
    assert not any(use.subject_id == "limit" and use.subject is V.CheckSubject.REPORTED_INPUT
                   for use in refuted(target, row, proposition, state=state).checks)
    assert problems(target, row, proposition, state) == (DISPUTED,)


def test_library_behavior_and_a_proved_fact_may_leave_the_input_out() -> None:
    assert problems(*case(conditioned(K.LIBRARY_BEHAVIOR, V.Guarantor.LIBRARY), "limit")) == ()
    assert problems(*case(buffered(), "buffer-count")) == ()
    found = problems(*case(buffered(proved=False), "buffer-count"))
    assert "buffer-count leaves out the reported input, but it is not proved" in found


def test_a_function_that_nothing_is_known_to_call_does_not_count_as_never_getting_the_input() -> None:
    assert f"the independent check of reported_input {DUTY} was not made" in problems(*case(Target(called=())))


def test_a_failure_that_was_seen_needs_no_answer_about_the_input() -> None:
    target, row, proposition, state = case(arrives=A.NO)
    result = closed(confirmed(target, row, proposition, state=state))
    assert (result.ruled_out_inputs, check_determination(result, row, proposition, state)) == (None, ())


def test_an_empty_list_is_said_and_never_just_missing() -> None:
    target = Target()
    row = claim(target)
    document = closed(refuted(target, row, freeze(target, row))).to_dict()
    assert document.pop("ruled_out_inputs") == []
    with pytest.raises(ValueError, match="a refutation, and nothing else, says which conditions"):
        DeterminationResult.from_mapping(document)
    with pytest.raises(ValueError, match="a refutation, and nothing else, says which conditions"):
        DeterminationResult.from_mapping(replace(
            confirmed(target, row, freeze(target, row)), ruled_out_inputs=()).to_dict())


def test_a_document_cannot_leave_out_or_make_up_an_answer_it_rests_on() -> None:
    target, row, proposition, state = case()
    result = refuted(target, row, proposition, state=state)
    assert result.ruled_out_inputs
    wrong = replace(result.ruled_out_inputs[0], input_check=result.ruled_out_inputs[0].assumption_check)
    for rows in ((), (wrong,)):
        with pytest.raises(ValueError, match="a refutation names every condition that leaves out the reported input"):
            DeterminationResult.from_mapping(replace(result, ruled_out_inputs=rows).to_dict())


def _digest(target: Target, **finding: Any) -> str | None:
    row = claim(target, **finding)
    return reported_input_sha256(freeze(target, row, disputed=(DUTY,)), target.assumption, target.contract,
                                 target.manifest, target.graph)


class Reworded(Target):
    """The same target with another text for where the value comes from."""

    @property
    def contract(self) -> Any:
        return replace(super().contract, interfaces=(OutsideInterface("network", "A packet of any length.", ("parse",)),))


class Narrowed(Target):
    """The same target whose condition on ``parse`` says more than the assumption behind it."""

    @property
    def contract(self) -> Any:
        found = super().contract
        first, *rest = found.functions
        length, *others = first.preconditions
        return replace(found, functions=(replace(first, preconditions=(replace(
            length, lean_expr="plain(p, n.toNat) ∧ n.toNat ≤ 9"), *others)), *rest))


def test_an_answer_holds_only_for_what_it_was_about() -> None:
    target = Target()
    old = _digest(target)
    assert old is not None
    assert _digest(target.changed("one", function("unrelated", 91, "more"))) == old
    changed = {
        "finding": _digest(target, statement="serve passes the length that the packet states."),
        "caller": _digest(target.changed("one", function("serve", 21, "serve all", ("parse",)))),
        "code": _digest(target.changed("one", function("read_u16", 1, "read less"))),
        "way in": _digest(Reworded()), "condition": _digest(Narrowed())}
    assert None not in changed.values() and len({old, *changed.values()}) == 1 + len(changed)


def test_nobody_can_answer_while_a_caller_may_be_missing() -> None:
    assert _digest(Target(incomplete=(IncompleteUnit("src/other.cpp", "does not compile"),))) is None


def test_the_kind_in_a_result_is_one_that_source_can_show() -> None:
    target, row, proposition, state = case()
    result = refuted(target, row, proposition, state=state)
    assert result.ruled_out_inputs
    changed = replace(result, ruled_out_inputs=(replace(result.ruled_out_inputs[0], kind=K.ENVIRONMENT),))
    with pytest.raises(ValueError, match="rests on a environment, which source cannot show"):
        DeterminationResult.from_mapping(changed.to_dict())

