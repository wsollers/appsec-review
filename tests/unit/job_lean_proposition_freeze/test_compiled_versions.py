"""Claims about code that several source files compile."""
from __future__ import annotations

from dataclasses import replace
import json
from typing import Any

import pytest

from appsec_review.jobs.job_lean_proposition_freeze.author import describe_question
from appsec_review.jobs.job_lean_proposition_freeze.freeze import left_out
from appsec_review.jobs.job_lean_proposition_freeze.inputs import Component
from appsec_review.jobs.job_lean_proposition_freeze.source import Shown
from tests.unit.lean_determination.examples import claim
from tests.unit.lean_determination.scenes import UNITS
from tests.unit.lean_determination.test_versions import NO_MODEL

from .run import Bench, CompiledTwice, Lean, Model, answer


def test_the_author_is_asked_once_and_the_statement_covers_every_version(repository: Bench) -> None:
    target = CompiledTwice(repository.target(), {"needs": ("n.toNat ≤ 8",)})
    model, lean = Model([answer()]), Lean()
    outcome = repository.freeze(target, [claim(target)], model, lean)
    frozen, row = outcome.frozen["V-1"], outcome.row()
    assert frozen.stated_functions == ("parse", "parse_b") and len(row.tries) == 1
    assert {"Model.t.parse", "Model.t.parse_b", frozen.statement.module} <= set(lean.compiled)
    assert row.explanation == "the statement was frozen"
    (request,) = model.asked
    (offered,) = request.summary["functions"]
    assert (offered["function_id"], offered["unit"]) == ("parse", UNITS[0])
    assert [item["expression"] for item in offered["preconditions"]] == ["readable(p, n.toNat)"]
    assert offered["other_compiled_versions"] == [
        {"units": [UNITS[1]], "preconditions": [{"statement": "second need 0", "expression": "n.toNat ≤ 8"}]}]


def test_the_author_sees_what_only_another_version_relies_on(repository: Bench) -> None:
    target, model = CompiledTwice(repository.target(needs=()), {"needs": ("0 < n.toNat",)}), Model([answer()])
    repository.freeze(target, [claim(target)], model)
    (request,) = model.asked
    assert request.summary["functions"][0]["preconditions"] == []
    assert request.summary["functions"][0]["answer_for"] == ["caller-length"]
    assert "caller-length" in [row["assumption_id"] for row in request.summary["assumptions"]]


def test_the_author_is_told_which_precondition_the_statement_does_not_assume(repository: Bench) -> None:
    target = repository.target()
    contract = replace(target.contract, functions=tuple(
        replace(row, preconditions=tuple(replace(item, confirms_only=True) for item in row.preconditions))
        for row in target.contract.functions))
    question = describe_question(claim(target), Component(contract, target.manifest, target.graph, target.modules),
                                 {"parse": ("parse",)}, (), Shown((), ()))
    assert question["functions"][0]["preconditions"] == [
        {"statement": "need 0", "expression": "readable(p, n.toNat)", "not_assumed": True}]


@pytest.mark.parametrize(("changes", "why"), [
    (NO_MODEL, "because parse has no model: asm at line 3"),
    ({"listed": False}, "because parse is not in the component contract"),
], ids=["no-model", "not-in-contract"])
def test_a_version_that_is_left_out_is_named_with_its_reason(
        repository: Bench, changes: dict[str, Any], why: str) -> None:
    target, model, lean = CompiledTwice(repository.target(), changes), Model([answer()]), Lean()
    outcome = repository.freeze(target, [claim(target)], model, lean)
    assert outcome.frozen["V-1"].stated_functions == ("parse",) and "Model.t.parse_b" not in lean.compiled
    assert outcome.row().explanation.startswith("the statement was frozen. It does not cover parse as compiled in "
                                                f"{UNITS[1]}, {why}")
    assert "other_compiled_versions" not in json.dumps(model.asked[0].summary["functions"])


def test_a_version_that_only_the_build_has_or_that_came_later_is_named_too(repository: Bench) -> None:
    one = repository.target()
    statement = repository.freeze(one, [claim(one)], Model([answer()])).frozen["V-1"]
    target = CompiledTwice(one)
    current = Component(target.contract, target.manifest, target.graph, target.modules)
    assert left_out(statement, Component(one.contract, one.manifest, one.graph, one.modules)) == ""
    assert left_out(statement, current) == (f". It does not cover parse as compiled in {UNITS[1]}, because the earlier "
                                            "statement was written without it")
    absent = replace(target.manifest, functions=tuple(
        row for row in target.manifest.functions if row.function_id != "parse_b"))
    assert left_out(statement, replace(current, manifest=absent)).endswith(
        f"{UNITS[1]}, because the model of the component does not have it")


def test_a_version_that_lean_rejects_leaves_the_claim_undecided(repository: Bench) -> None:
    target, model = CompiledTwice(repository.target()), Model([answer()])
    outcome = repository.freeze(target, [claim(target)], model,
                                Lean(refuse=lambda name, _: "error: bad" if name == "Model.t.parse_b" else None))
    result = outcome.unfrozen["V-1"]
    assert (result.undecided_reason, result.undecided_subject, model.asked) == ("tool_failure", "parse_b", [])
    assert result.explanation == "the generated model of parse_b was rejected by Lean: error: bad"
