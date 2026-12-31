"""Facts that functions of two contracts keep are proved in both before a claim about either is decided."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from appsec_review.lean.determination.component import FactKeepers
from appsec_review.lean.determination.shared import shared_problems
from appsec_review.lean.determination.vocabulary import CheckAnswer, DecisionBasis, Disposition, Outcome
from tests.unit.job_lean_determination.run import (
    Given,
    Ran,
    Writer,
    edited,
    finding,
    gives_up,
    is_about,
    proves,
    run,
    usable,
)
from tests.unit.job_lean_statement_check.scene import BUFFER_SOURCE, buffer_target
from tests.unit.lean_determination.examples import Target, shared

REFUTED, UNPROVED = ("refuted", None), ("undecided", "internal_fact_not_proved")
BUFFERS = FactKeepers(("net::Buffer",), ("buffer_new",), ("buffer_add", "buffer_drop"), ("buffer_free",),
                      contracts=("packet",))


def place(**packet: Any) -> Target:
    """``parse`` reads a buffer whose own functions belong to the contract ``buffers``. Nothing is proved yet."""
    return usable(shared(*buffer_target().functions, packet={"proved": False, **packet}, fact={"keepers": BUFFERS}, buffers={
        "proved": False, "scope": ("buffer_add", "buffer_new", "buffer_free", "buffer_drop")}))


def given(where: Target, **answers: CheckAnswer) -> Given:
    return Given.of(where, finding(where), **answers)


def decide(root: Path, inputs: Given, writer: Writer | None = None, **settings: Any) -> Ran:
    return run(root, inputs, writer, source=BUFFER_SOURCE, **settings)


def proved(done: Ran) -> set[tuple[str, str]]:
    names = {row.ref: row.function_id for row in done.fact_proofs}
    return {(row.contract_id, names[row.proof]) for row in done.facts}


def test_a_refutation_rests_on_the_proofs_of_both_contracts(tmp_path: Path) -> None:
    done = decide(tmp_path, given(place()))
    assert done.decided == {"V-1": REFUTED}
    assert proved(done) == {("packet", "parse"), ("buffers", "buffer_add"), ("buffers", "buffer_drop"),
                            ("buffers", "buffer_new")}
    part, = done.results["V-1"].shared
    assert part.contract.id == "buffers"
    assert {row.proof for row in part.facts} <= {row.ref for row in done.fact_proofs}
    assert shared_problems(done.as_run()["previous"]) == ()


def test_a_missing_proof_in_the_other_contract_leaves_the_claim_open(tmp_path: Path) -> None:
    done = decide(tmp_path, given(place()), Writer(lambda task: gives_up() if is_about(task, "Buffer::drop") else proves()))
    assert done.decided == {"V-1": UNPROVED}
    assert "contract buffers" in done.results["V-1"].explanation
    assert "proof" not in [kind for kind, _ in done.steps()]


def test_a_contract_without_a_model_is_named(tmp_path: Path) -> None:
    done = decide(tmp_path, given(place(beside=())))
    assert done.results["V-1"].outcome is Outcome.UNDECIDED and not done.writer.requests
    assert any(row.reason.value == UNPROVED[1] and "contract buffers" in row.text for row in done.row().obstacles)


def test_a_claim_that_cannot_be_refuted_needs_no_proof_in_either_contract(tmp_path: Path) -> None:
    done = decide(tmp_path, given(place(), assumption=CheckAnswer.NO))
    assert not done.writer.requests and not done.used("allowed_input")
    assert len(done.fact_proofs) == 4 and all(row.unfinished for row in done.fact_proofs)


@pytest.mark.parametrize("changed, again", [("unrelated", set()), ("buffer_drop", {"buffer_drop"})])
def test_a_later_run_proves_again_only_what_changed_in_either_contract(
        tmp_path: Path, changed: str, again: set[str]) -> None:
    before = decide(tmp_path, given(place()))
    done = decide(tmp_path, given(edited(before.given.target, changed)), name="run-2", **before.as_run())
    assert done.decided == {"V-1": REFUTED} and proved(done) == proved(before)
    names = {row.ref: row.function_id for row in done.fact_proofs}
    assert {names[row.proof] for row in done.facts if row.item.disposition is not Disposition.REUSED} == again
    assert done.results["V-1"].basis is DecisionBasis.RECHECKED


@pytest.mark.parametrize("changed", ["unrelated", "buffer_drop"])
def test_an_earlier_refutation_is_not_kept_without_the_proofs_of_its_facts(tmp_path: Path, changed: str) -> None:
    before = decide(tmp_path, given(place()))
    assert before.decided == {"V-1": REFUTED}
    done = decide(tmp_path, given(edited(before.given.target, changed)), name="run-2", facts=False, **before.as_run())
    assert done.decided == {"V-1": UNPROVED}
    assert [row["code"] for row in done.unit["gaps"]] == ["input_unavailable"]
