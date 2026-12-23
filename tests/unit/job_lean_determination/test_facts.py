"""What an object keeps true is proved once, before the claims that rely on it are decided."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from appsec_review.jobs.job_lean_determination.records import StepKind, StepResult
from appsec_review.lean.determination.counterexample import FactInputs
from appsec_review.lean.determination.vocabulary import CheckAnswer, DecisionBasis, Disposition
from tests.unit.job_lean_determination.run import (
    TOOLS,
    Given,
    Ran,
    Writer,
    broken,
    edited,
    finding,
    gives_up,
    is_about,
    proves,
    run,
    satisfiable,
    usable,
)
from tests.unit.job_lean_statement_check.scene import BUFFER_SOURCE, buffer_target
from tests.unit.lean_determination.examples import Target

REFUTED, UNPROVED = ("refuted", None), ("undecided", "internal_fact_not_proved")


def place() -> Target:
    """Every member of the class is accounted for, and nothing about them is proved yet."""
    return usable(buffer_target(called=("parse",), scope=("buffer_drop",), proved=False,
                                keepers={"kept_by": ("buffer_add", "buffer_drop", "parse")}))


def given(where: Target | None = None, numbers: tuple[int, ...] = (1,), **answers: CheckAnswer) -> Given:
    where = where or place()
    return Given.of(where, *(finding(where, number) for number in numbers), **answers)


def decide(root: Path, inputs: Given | None = None, writer: Writer | None = None, **settings: Any) -> Ran:
    return run(root, inputs or given(), writer, source=BUFFER_SOURCE, **settings)


def functions(done: Ran) -> list[str]:
    return sorted(row.function_id for row in done.fact_proofs)


def test_each_fact_is_proved_once_and_before_any_claim(tmp_path: Path) -> None:
    done = decide(tmp_path, given(numbers=(1, 2)))
    assert done.decided == {"V-1": REFUTED, "V-2": REFUTED}
    facts = len(done.fact_proofs)
    assert facts > 1 and all(row.proof is not None and not row.unfinished for row in done.fact_proofs)
    assert len(done.used("allowed_input")) == facts == len(set(done.used("allowed_input")))
    tools = [tool for tool, _ in done.bench.used]
    assert max(at for at, tool in enumerate(tools) if tool == "allowed_input") < tools.index("search")
    assert len(done.writer.requests) == facts + 1


def test_a_fact_without_a_proof_leaves_its_claims_open(tmp_path: Path) -> None:
    done = decide(tmp_path, writer=Writer(lambda task: gives_up() if is_about(task, "Buffer::drop") else proves()))
    assert done.decided == {"V-1": UNPROVED}
    missing = [row for row in done.fact_proofs if row.proof is None]
    assert missing and all("Nothing bounds n." in row.detail and not row.unfinished for row in missing)
    assert not [kind for kind, _ in done.steps() if kind == "proof"]


def test_a_fact_that_the_code_breaks_gets_no_proof_search(tmp_path: Path) -> None:
    def tried(statement: Any) -> FactInputs:
        return FactInputs(satisfiable(statement, False), "count = 0 becomes -1")

    done = decide(tmp_path, tried=tried)
    assert done.decided == {"V-1": UNPROVED} and not done.writer.requests
    assert all("count = 0 becomes -1" in row.detail and not row.unfinished for row in done.fact_proofs)


def test_a_fact_that_no_input_satisfies_is_not_proved(tmp_path: Path) -> None:
    def tried(statement: Any) -> FactInputs:
        return FactInputs(replace(satisfiable(statement, exercised=False), satisfiable=False))

    done = decide(tmp_path, tried=tried)
    assert done.decided == {"V-1": UNPROVED} and not done.writer.requests


@pytest.mark.parametrize("tool", TOOLS)
def test_a_tool_failure_affects_one_fact(tmp_path: Path, tool: str) -> None:
    done = decide(tmp_path, **broken(tool, "buffer_drop", "Buffer::drop"))
    failed = {row.function_id: row for row in done.fact_proofs if row.proof is None}
    assert set(failed) == {"buffer_drop"} and len(done.fact_proofs) > 1
    assert failed["buffer_drop"].unfinished and f"the {tool} is gone" in failed["buffer_drop"].detail
    assert done.decided == {"V-1": UNPROVED} and done.unit["terminal_status"] == "COMPLETED_WITH_GAPS"


def test_facts_for_claims_that_cannot_be_refuted_are_not_attempted(tmp_path: Path) -> None:
    done = decide(tmp_path, given(assumption=CheckAnswer.NO))
    assert not done.writer.requests and not done.used("allowed_input")
    assert done.fact_proofs and all(row.unfinished for row in done.fact_proofs)
    steps = [step for row in done.items.facts for step in row.steps]
    assert {(row.kind, row.result) for row in steps} == {(StepKind.PROOF, StepResult.NOT_RUN)}


def test_only_the_fact_of_a_changed_function_is_proved_again(tmp_path: Path) -> None:
    before = decide(tmp_path)
    done = decide(tmp_path, given(edited(before.given.target, "buffer_drop")), name="run-2",
                  previous=[before.as_round()])
    assert done.decided == {"V-1": REFUTED}
    fresh = {row.item.subject for row in done.items.facts if row.item.disposition is not Disposition.REUSED}
    assert len(fresh) == 1 and "buffer_drop" in next(iter(fresh))
    assert functions(done) == functions(before)


def test_facts_are_kept_when_only_other_code_changed(tmp_path: Path) -> None:
    before = decide(tmp_path)
    done = decide(tmp_path, given(edited(before.given.target, "unrelated")), name="run-2",
                  previous=[before.as_round()])
    assert done.decided == {"V-1": REFUTED} and done.results["V-1"].basis is DecisionBasis.RECHECKED
    assert not done.writer.requests and not done.used("allowed_input")
    assert {row.ref for row in done.fact_proofs} == {row.ref for row in before.fact_proofs}
