"""Which contract a claim goes to when several contracts list its code."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace

import pytest

from appsec_review.lean.determination.answering import ContractChoice, choose_contracts
from appsec_review.lean.determination.claims import Claim, SourceLocation
from appsec_review.lean.determination.result import DeterminationResult
from appsec_review.lean.determination.triage import ModeledComponent, ReadyClaim, triage

from .examples import PATH, Target, claim, closed

OLD, NEW = "1" * 40, "2" * 40
FIRST, SECOND = Target(component="first"), Target(component="second")
READ_U16, PARSE = SourceLocation(PATH, None, function="read_u16"), SourceLocation(PATH, None, function="parse")


def component(target: Target) -> ModeledComponent:
    return ModeledComponent(target.contract, target.manifest, target.graph)


def chosen(run: str | None, commits: Mapping[str, str | None], *targets: Target) -> ContractChoice:
    """The choice of a run at commit ``run``. ``commits`` says what each contract was written for."""
    return closed(choose_contracts([replace(row.contract, snapshot=replace(
        row.contract.snapshot, git_sha=commits[row.component])) for row in targets], run))


def route(row: Claim, *targets: Target, unmodeled: tuple[Target, ...] = (),
          choice: ContractChoice | None = None) -> ReadyClaim | DeterminationResult:
    found = triage([row], map(component, targets), [target.contract for target in unmodeled], choice)
    (one,) = (*found.ready, *found.results)
    return one


def undecided(row: ReadyClaim | DeterminationResult) -> tuple[str | None, str | None]:
    """The reason and the contract that a claim without a statement is recorded for."""
    assert isinstance(row, DeterminationResult)
    return row.undecided_reason, row.contract.id if row.contract else None


@pytest.mark.parametrize("first, second, expected", [(OLD, NEW, "second"), (NEW, OLD, "first")])
def test_a_claim_goes_to_the_contract_that_answers_and_not_to_the_first_by_id(
        first: str, second: str, expected: str) -> None:
    choice = chosen(NEW, {"first": first, "second": second}, FIRST, SECOND)
    found = route(claim(FIRST), FIRST, SECOND, choice=choice)
    assert isinstance(found, ReadyClaim) and (found.contract_id, found.function_ids) == (expected, ("parse",))


def test_no_other_contract_takes_the_place_of_the_answering_one() -> None:
    choice = chosen(NEW, {"first": OLD, "second": NEW}, FIRST, SECOND)
    without = replace(SECOND, not_modeled=frozenset({"parse"}))
    found = route(claim(FIRST), FIRST, without, choice=choice)
    assert undecided(found) == ("function_not_modeled", "second") and "asm at line 3" in found.explanation
    empty = ModeledComponent(SECOND.contract, replace(SECOND.manifest, functions=()), SECOND.graph)
    (found,) = triage([claim(FIRST)], [component(FIRST), empty], choice=choice).results
    assert undecided(found) == ("function_not_modeled", "second") and "has no such code" in found.explanation
    # Its model was not made, or the contract could not even be published.
    for unmodeled, contract in (((SECOND,), "second"), ((), None)):
        found = route(claim(FIRST), FIRST, unmodeled=unmodeled, choice=choice)
        assert undecided(found) == ("tool_failure", contract)
        assert "second answers for" in found.explanation and "no model of that contract" in found.explanation


@pytest.mark.parametrize("run, first, second, text", [
    (NEW, OLD, None, "none of them is for the commit of this run, 222222222222. "
                     "Contracts: first (111111111111), second (no commit)"),
    (NEW, NEW, NEW, "more than one of them is for the commit of this run"),
    (None, OLD, NEW, "nothing says which of them was written for the commit of this run. Contracts: first, second"),
], ids=["none", "several", "run-unknown"])
def test_a_claim_is_undecided_when_no_contract_answers(run: str | None, first: str | None, second: str | None,
                                                       text: str) -> None:
    choice = chosen(run, {"first": first, "second": second}, FIRST, SECOND)
    for unmodeled in ((), (SECOND,)):
        found = route(claim(FIRST), FIRST, *(() if unmodeled else (SECOND,)), unmodeled=unmodeled, choice=choice)
        assert undecided(found) == ("no_answering_contract", None) and text in found.explanation


def test_without_a_choice_only_a_contract_that_lists_the_code_alone_answers() -> None:
    found = route(claim(FIRST), FIRST)
    assert isinstance(found, ReadyClaim) and found.contract_id == "first"
    for targets, unmodeled in (((FIRST, SECOND), ()), ((FIRST,), (SECOND,))):
        assert undecided(route(claim(FIRST), *targets, unmodeled=unmodeled)) == ("no_answering_contract", None)
    elsewhere = replace(SECOND, name="two")
    assert isinstance(route(claim(FIRST), FIRST, unmodeled=(elsewhere,)), ReadyClaim)


def test_no_contract_speaks_alone_for_code_that_another_one_answers_for() -> None:
    first, second = replace(FIRST, scope=("parse",)), replace(SECOND, scope=("read_u16",))
    both = claim(first, locations=(PARSE, READ_U16))
    choice = chosen(NEW, {"first": NEW, "second": NEW}, first, second)
    assert choice.shared_functions == ()
    for place, contract in ((PARSE, "first"), (READ_U16, "second")):
        found = route(claim(first, locations=(place,)), first, second, choice=choice)
        assert isinstance(found, ReadyClaim) and found.contract_id == contract
    for targets, unmodeled in (((first, second), ()), ((first,), (second,))):
        found = route(both, *targets, unmodeled=unmodeled, choice=choice)
        assert undecided(found) == ("no_answering_contract", None)
        assert "first for " in found.explanation and "second for " in found.explanation
    # A contract that answers for all of the code decides the claim, whatever the others list of it.
    choice = chosen(NEW, {"first": NEW, "second": OLD}, FIRST, second)
    found = route(both, FIRST, second, choice=choice)
    assert isinstance(found, ReadyClaim) and (found.contract_id, found.function_ids) == ("first", ("parse", "read_u16"))
