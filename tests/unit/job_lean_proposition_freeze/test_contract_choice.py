"""What the freeze job does when several contracts list the claimed code."""
from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.jobs.job_lean_proposition_freeze.freeze import candidate_functions
from appsec_review.jobs.job_lean_proposition_freeze.inputs import Component
from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.answering import ContractChoice, choose_contracts
from appsec_review.lean.determination.claims import SourceLocation
from appsec_review.lean.determination.mapping import NotRendered
from tests.unit.job_lean_claim_intake.review import COMMIT, PARSE, READ, SERVE, code
from tests.unit.lean_determination.examples import PATH, claim, sha

from .run import Bench, Listed, Model, Modeled, answer
from .test_rounds import Earlier, only

OLD = "1" * 40


def beside(target: Modeled, **changes: object) -> Modeled:
    """Another contract of the same source. Its ID comes after the one of ``target``."""
    return replace(target, component="second", **changes)


def published(target: Modeled) -> Listed:
    return Listed(target.contract, target.manifest, target.modules)


def answered_by(name: str | None, *targets: Modeled) -> ContractChoice:
    """The choice when only the contract ``name`` was written for the commit of the run."""
    return choose_contracts([replace(row.contract, snapshot=replace(
        row.contract.snapshot, git_sha=COMMIT if row.component == name else OLD)) for row in targets], COMMIT)


def test_the_statement_is_written_for_the_answering_contract(repository: Bench) -> None:
    target = repository.target()
    second = beside(target)
    outcome = repository.freeze(target, [claim(target)], Model([answer()]), others=[published(second)],
                                choice=answered_by("second", target, second))
    assert outcome.frozen["V-1"].contract == second.contract.ref and outcome.row().contract_id == "second"
    assert outcome.status["terminal_status"] == "SUCCEEDED"


def test_an_answering_contract_without_a_model_leaves_the_claim_undecided(repository: Bench) -> None:
    target, model = repository.target(), Model([answer()])
    second = beside(target)
    outcome = repository.freeze(target, [claim(target)], model, others=[Listed(second.contract)],
                                choice=answered_by("second", target, second))
    result = outcome.unfrozen["V-1"]
    assert (result.undecided_reason, result.contract, model.asked) == ("tool_failure", second.contract.ref, [])
    assert outcome.status["terminal_status"] == "COMPLETED_WITH_GAPS"


@pytest.mark.parametrize("choice", [None, "{", "{}"], ids=["missing", "cut", "empty"])
def test_a_missing_choice_is_a_gap_and_nothing_is_guessed(repository: Bench, choice: str | None) -> None:
    target, model = repository.target(), Model([answer()])
    outcome = repository.freeze(target, [claim(target)], model, others=[published(beside(target))], choice=choice)
    assert outcome.unfrozen["V-1"].undecided_reason == "no_answering_contract" and model.asked == []
    assert outcome.status["terminal_status"] == "COMPLETED_WITH_GAPS"
    # A contract that lists the code alone still answers for it.
    outcome = repository.freeze(target, [claim(target)], model, choice=choice)
    assert "V-1" in outcome.frozen and outcome.status["terminal_status"] == "COMPLETED_WITH_GAPS"


def test_a_choice_made_from_other_contracts_is_refused(repository: Bench) -> None:
    target = repository.target()
    with pytest.raises(Exception, match="does not know the published contract second"):
        repository.freeze(target, [claim(target)], others=[published(beside(target))],
                          choice=answered_by("packet", target))


@pytest.mark.parametrize("line, function, answering, contract", [
    (14, "parse", "packet", "packet"), (14, "parse", "second", "second"), (14, "parse", None, None),
    (4, "read_u16", "packet", "packet"), (4, "read_u16", "second", "packet"),
], ids=["still-answers", "another-answers", "none-answers", "caller-still-answered", "caller-answered-elsewhere"])
def test_an_earlier_statement_is_kept_only_while_its_contract_answers(
        repository: Bench, line: int, function: str, answering: str | None, contract: str | None) -> None:
    settings = {"describes": V.DependencyKind.PROGRAM}
    earlier = Earlier(repository, SourceLocation(PATH, line, None, None, function, sha("line")), **settings)
    before = earlier.outcome.frozen["V-1"]
    assert before.function_id == "parse"
    target = repository.target("// one line more\n" + READ + PARSE + SERVE, **settings)
    second = beside(target, scope=("parse",))
    model = Model([answer() if contract == "second" else answer("read_u16", assumptions=[])])
    outcome = earlier.next(target, model=model, others=[published(second)],
                           choice=answered_by(answering, target, second))
    if contract is None:
        result = outcome.unfrozen["V-1"]
        assert (result.undecided_reason, result.contract, model.asked) == ("no_answering_contract", None, [])
        assert result.previous is not None and result.previous.outcome == "refuted" and result.basis == "withdrawn"
        assert only(outcome).disposition == "invalidated"
        return
    found = outcome.frozen["V-1"]
    assert found.contract.id == contract and (found == before) is (answering == "packet") is (model.asked == [])


def test_a_caller_that_another_contract_answers_for_is_not_offered(repository: Bench) -> None:
    text = READ + code("check", "return n;") + code("parse", "return read_u16(p, n) + check(p, n);") + SERVE
    target = repository.target(text, scope=("parse", "read_u16", "check"))
    second = beside(target, scope=("parse",))
    component = Component(target.contract, target.manifest, target.graph, target.modules)
    one = claim(target, locations=(SourceLocation(PATH, 3),))
    two = claim(target, locations=(SourceLocation(PATH, 3), SourceLocation(PATH, 13)))
    own, other = (answered_by(name, target, second) for name in ("packet", "second"))
    assert set(candidate_functions(one, component, own)) == {"read_u16", "parse"}
    assert set(candidate_functions(one, component, other)) == {"read_u16"}
    assert set(candidate_functions(two, component, own)) == {"parse"}
    with pytest.raises(NotRendered, match="packet does not answer for it") as raised:
        candidate_functions(two, component, other)
    assert raised.value.reason == "no_answering_contract"
