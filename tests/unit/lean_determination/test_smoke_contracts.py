"""The Smoke C++ contracts: every assumption is formal, tied to code and used, and every condition reads."""
from __future__ import annotations

import json
from pathlib import Path
import re

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.component import ComponentContract, ContractFunction
from appsec_review.lean.determination.describing import LIBRARIES_DIR, expand, load_libraries
from appsec_review.lean.determination.expressions import (
    Scope, condition, function_names, parameters_of, truth, variables_of,
)
from appsec_review.lean.determination.library_calls import read_outside
from appsec_review.lean.determination.library_words import LibraryWords
from appsec_review.lean.determination.outside import PREFIX, Signature

ROOT = Path(__file__).resolve().parents[3]
CONTRACTS = {path.stem: ComponentContract.from_mapping(json.loads(path.read_text(encoding="utf-8")))
             for path in sorted((ROOT / "data/lean/components").glob("smoke-*.json"))}
# One file for each contract, with the same name: the source files it covers, the C++ parameters of each function that has a
# condition (a pointer, or an integer of that many bits), and the compiled type of each outside function that the contract or
# a library file it names describes. Functions that share a name are listed under their function ids. "in_words" lists the
# conditions that no expression can state, each as a function id and a precondition id. Findings about those functions stay
# undecided. "variables" lists the program's variables that the conditions name.
FACTS = {path.stem: json.loads(path.read_text(encoding="utf-8"))
         for path in sorted((Path(__file__).parent / "contract_parameters").glob("*.json"))}
LIBRARIES, _ = load_libraries(ROOT / LIBRARIES_DIR)
contracts = pytest.mark.parametrize("contract", [pytest.param(row, id=name) for name, row in CONTRACTS.items()])


def signature(contract: ComponentContract, function: ContractFunction) -> str | None:
    listed = FACTS[contract.contract_id]["parameters"]
    return listed.get(function.function_id) or listed.get(function.qualified_name)


def scope(contract: ComponentContract, function: ContractFunction) -> Scope:
    listed = signature(contract, function)
    assert listed is not None, function.function_id
    rows = (row.split(":") for row in listed.split())
    # The job that makes the models refuses a function name that the program doesn't have.
    texts = [row.lean_expr or "" for row in (*contract.assumptions, *function.preconditions)]
    return LibraryWords.shared().scope(
        tuple((parameter, f"BitVec {kind}" if kind.isdigit() else kind) for parameter, kind in rows),
        variables=tuple(FACTS[contract.contract_id].get("variables", ())), functions=function_names(" ".join(texts)))


def in_words(contract: ComponentContract) -> set[tuple[str, str]]:
    return {tuple(row.split()) for row in FACTS[contract.contract_id].get("in_words", ())}


def test_each_contract_covers_its_sources() -> None:
    assert ({name: sorted({row.source_path for row in contract.functions}) for name, contract in CONTRACTS.items()}
            == {name: row["sources"] for name, row in FACTS.items()})


def test_contracts_for_one_commit_share_no_function() -> None:
    """Of several contracts for a function, the one for the commit of the run answers. It must be the only one."""
    owners: dict[tuple[str, str | None, str], set[str]] = {}
    for path in sorted((ROOT / "data/lean/components").glob("*.json")):
        contract = ComponentContract.from_mapping(json.loads(path.read_text(encoding="utf-8")))
        for row in contract.functions:
            for name in (row.function_id, f"{row.source_path}: {row.linkage_name or row.qualified_name}"):
                key = contract.snapshot.target, contract.snapshot.git_sha, name
                owners.setdefault(key, set()).add(contract.contract_id)
    assert {key: ids for key, ids in owners.items() if len(ids) > 1} == {}


@contracts
def test_every_outside_function_is_described_exactly(contract: ComponentContract) -> None:
    listed = {f"{PREFIX}{symbol}": Signature.read(f"{symbol}, compiled as {compiled}, is not modeled.")
              for symbol, compiled in FACTS[contract.contract_id]["outside"].items()}
    own = {row.assumption_id for row in contract.assumptions if row.assumption_id.startswith(PREFIX)}
    described = {row.assumption_id: row for row in expand(contract, LIBRARIES).assumptions if row.assumption_id in own | listed.keys()}
    assert described.keys() == listed.keys()
    assert {row.library.library_id for row in described.values() if row.library} == {use.library_id for use in contract.libraries}
    for name, row in described.items():
        if row.library is not None:
            compiled = FACTS[contract.contract_id]["outside"][name.removeprefix(PREFIX)]
            assert compiled.startswith(row.library.compiled.removesuffix(", ...)")), name
        read = read_outside(name, listed[name], (), str(row.lean_expr))
        pointers = {parameter for parameter, kind in listed[name].parameters if kind == "Ptr"}
        assert pointers <= (parameters_of(read.covered) if read.covered is not None else set()), name


@contracts
def test_every_assumption_is_formal_pinned_and_used(contract: ComponentContract) -> None:
    """An ambient or unpinned assumption would weigh on every finding, and an unused one supports none.

    A duty that only makes a fact true from the start is used by that fact, and may be stated in words alone. So may a condition
    that its facts file lists.
    """
    needed = {name for row in contract.functions for need in row.preconditions for name in need.assumption_ids}
    starts = {row.keepers.starts_by for row in contract.assumptions if row.keepers is not None} - {None}
    assert needed | starts == {row.assumption_id for row in contract.assumptions if not row.assumption_id.startswith(PREFIX)}
    listed = in_words(contract)
    spoken = {name for row in contract.functions for need in row.preconditions
              if (row.function_id, need.precondition_id) in listed for name in need.assumption_ids}
    for row in contract.assumptions:
        assert row.formal_role is V.FormalRole.HYPOTHESIS or row.assumption_id in (starts - needed) | spoken, row.assumption_id
        assert row.pinned and row.source_refs, row.assumption_id
        assert row.origin is V.AuthorKind.MODEL, row.assumption_id


@contracts
def test_every_condition_reads_and_can_hold(contract: ComponentContract) -> None:
    assert in_words(contract) == {(function.function_id, need.precondition_id) for function in contract.functions
                                  for need in function.preconditions if need.lean_expr is None}
    for function in contract.functions:
        terms = []
        for need in function.preconditions:
            if need.lean_expr not in (None, "allocations_succeed"):
                term = condition(need.lean_expr, scope(contract, function))
                assert parameters_of(term) or variables_of(term), need.precondition_id
                terms.append(term)
        for number, term in enumerate(terms):
            assert True in truth(term, terms[:number]), (function.function_id, number)


@contracts
def test_pointers_are_never_used_without_a_condition(contract: ComponentContract) -> None:
    """A pointer nobody describes makes every statement about its function false for want of an assumption."""
    for function in contract.functions:
        if signature(contract, function) is not None:
            here = scope(contract, function)
            named = set().union(*(parameters_of(condition(need.lean_expr, here)) for need in function.preconditions
                                  if need.lean_expr not in (None, "allocations_succeed")))
            assert {name for name, kind in here.parameters if kind == "Ptr"} <= named, function.function_id


@contracts
def test_what_the_component_guarantees_can_be_restated_after_a_call(contract: ComponentContract) -> None:
    """Such a fact is to be proved, not assumed, so it is about one object, named by one pointer or as one variable."""
    own = {row.assumption_id for row in contract.assumptions if row.guarantor is V.Guarantor.COMPONENT_OWNER}
    for function in contract.functions:
        for need in function.preconditions:
            if own & set(need.assumption_ids):
                assert set(need.assumption_ids) <= own, need.precondition_id
                here = scope(contract, function)
                term = condition(need.lean_expr, here)
                pointers = {name for name, kind in here.parameters if kind == "Ptr"} & parameters_of(term)
                assert len(pointers) + len(variables_of(term)) == 1, need.precondition_id


@contracts
def test_nothing_private_is_published(contract: ComponentContract) -> None:
    assert not re.search(r"/home/|/mnt/|/runs/|[A-Z]:\\", json.dumps(plain(contract)))