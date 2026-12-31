"""Which contract answers for a function that several contracts list."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination.answering import ContractChoice, choose_contracts
from appsec_review.lean.determination.component import ComponentContract, ContractFunction
from appsec_review.lean.determination.identity import SnapshotRef

from .examples import Target, closed

OLD, NEW = "1" * 40, "2" * 40


def written(contract_id: str, commit: str | None,
            change: Callable[[ContractFunction], ContractFunction] = lambda row: row) -> ComponentContract:
    contract = Target().contract
    snapshot = SnapshotRef("demo", contract_id, "sha256-tree", "0" * 64, commit)
    return replace(contract, contract_id=contract_id, snapshot=snapshot, functions=tuple(map(change, contract.functions)))


def answering(choice: ContractChoice) -> set[str | None]:
    """Who answers for the shared functions, all of which have the same answer in these examples."""
    return {row.answered_by for row in closed(choice).shared_functions}


@pytest.mark.parametrize("before, later, run, expected", [
    (OLD, NEW, OLD, "before"), (OLD, NEW, NEW, "later"), (NEW, NEW, NEW, None), (OLD, OLD, NEW, None),
    (OLD, NEW, None, None), (None, None, None, None), (None, NEW, NEW, "later"),
], ids=["first", "second", "both", "neither", "run-unknown", "all-unknown", "one-unknown"])
def test_only_the_single_contract_for_the_commit_of_the_run_answers(
        before: str | None, later: str | None, run: str | None, expected: str | None) -> None:
    contracts = written("before", before), written("later", later)
    choice = choose_contracts(contracts, run)
    assert answering(choice) == {expected} and choice == choose_contracts(contracts[::-1], run)
    assert [(row.contract_id, row.git_sha) for row in choice.contracts] == [("before", before), ("later", later)]
    for contract in contracts:
        for row in contract.functions:
            assert choice.answers(contract.contract_id, row.function_id) == (contract.contract_id == expected)


def test_a_function_that_only_one_contract_lists_is_answered_by_it_at_any_commit() -> None:
    other_file = written("later", NEW, lambda row: replace(row, source_path="src/other.cpp"))
    choice = choose_contracts((written("before", OLD), other_file), NEW)
    assert answering(choice) == set() and choice.answers("before", "parse") and choice.answers("later", "parse")
    with pytest.raises(ValueError, match="contract elsewhere is not one of those"):
        choice.answers("elsewhere", "parse")


def test_compiled_versions_in_one_contract_are_one_function_and_keep_their_ids() -> None:
    contract = written("before", OLD)
    before = replace(contract, functions=tuple(
        replace(row, function_id=f"{row.function_id}@{unit}", unit=f"src/{unit}.cpp")
        for row in contract.functions for unit in ("a", "b")))
    assert choose_contracts((before,), OLD).shared_functions == ()

    choice = choose_contracts((before, written("later", NEW)), NEW)
    [parse] = [row for row in choice.shared_functions if row.linkage_name == "parse"]
    assert answering(choice) == {"later"}
    assert [row.function_ids for row in parse.listed_by] == [("parse@a", "parse@b"), ("parse",)]
    assert choice.answers("later", "parse") and not choice.answers("before", "parse@b")


def test_a_choice_that_contradicts_its_own_commits_is_refused() -> None:
    choice = choose_contracts((written("before", OLD), written("later", NEW)), NEW)

    def changed(**changes: Any) -> dict[str, Any]:
        return replace(choice, shared_functions=(replace(choice.shared_functions[0], **changes),)).to_dict()

    for wrong in ("before", None):
        with pytest.raises(ValueError, match="names the wrong contract"):
            ContractChoice.from_mapping(changed(answered_by=wrong))
    with pytest.raises(ValueError, match=r"unknown contracts \['later'\]"):
        ContractChoice.from_mapping({**choice.to_dict(), "contracts": choice.to_dict()["contracts"][:1]})
