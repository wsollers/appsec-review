"""What the index says about decisions, over what the jobs that prove facts and decide claims publish."""
from __future__ import annotations

from collections.abc import Iterable
import json
from pathlib import Path

from appsec_review.jobs import artifacts as A
from appsec_review.jobs import job_lean_determination, job_lean_fact_proof
from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import undecided
from appsec_review.runtime import Artifact
from tests.unit.job_lean_determination.run import Given, Ran, Writer, fails, finding, gives_up, run as decide, usable
from tests.unit.job_lean_determination.test_shared_facts import BUFFER_SOURCE, place
from tests.unit.lean_determination.examples import Target

from .run import File, Outcome, run

PRODUCES = (*job_lean_fact_proof.PRODUCES, *job_lean_determination.PRODUCES)


def published(done: Ran, without: Iterable[Artifact] = ()) -> list[File]:
    """The files of every job up to the determination job."""
    files = [(artifact, name, (row if isinstance(row, str) else json.dumps(row)).encode())
             for artifact, documents in done.given.files.items() for name, row in documents.items()]
    for artifact in PRODUCES:
        folder = done.folder(artifact)
        files += [(artifact, path.relative_to(folder).as_posix(), path.read_bytes())
                  for path in sorted(folder.rglob("*")) if path.is_file()]
    return [row for row in files if row[0] not in set(without)]


def index(root: Path, done: Ran, without: Iterable[Artifact] = ()) -> Outcome:
    return run(root / "index", published(done, without))


def test_a_decision_names_what_it_rests_on(tmp_path: Path) -> None:
    where = usable(Target())
    unstated = finding(where, claim_id="V-2", source_finding_id="V-2")
    settled = undecided(unstated, V.UndecidedReason.PROPERTY_NOT_EXPRESSIBLE, "No template fits.")
    done = decide(tmp_path, Given.of(where, finding(where), unstated, settled=(settled,)))
    outcome = index(tmp_path, done)
    rows = {row["claim_id"]: row for row in outcome.rows("findings")}

    assert {name: row["outcome"] for name, row in rows.items()} == {
        name: row.outcome.value for name, row in done.results.items()} == {"V-1": "refuted", "V-2": "undecided"}
    [result] = rows["V-1"]["results"]
    record = done.results["V-1"]
    assert result["evidence"]["proof"]["modules"][0]["sha256"] == record.proof.modules[0].sha256
    assert set(result["evidence"]) == {"proof", "satisfiability", "sensitivity"}
    assert (rows["V-1"]["this_round"]["route"], rows["V-1"]["this_round"]["disposition"]) == (
        done.row().route.value, done.row().item.disposition.value)
    assert [(row["kind"], row["result"]) for row in rows["V-1"]["this_round"]["steps"]] == done.steps()
    assert len(rows["V-2"]["results"]) == 1 and rows["V-2"]["this_round"]["route"] == "settled"
    assert [row["assumption_id"] for row in result["assumptions"]] == [row.assumption_id for row in record.assumptions]


def test_the_proofs_behind_a_fact_are_listed_for_every_contract(tmp_path: Path) -> None:
    where = place()
    done = decide(tmp_path, Given.of(where, finding(where)), source=BUFFER_SOURCE)
    outcome = index(tmp_path, done)
    facts = [row for assumption in outcome.rows("assumptions") for row in assumption["proved_for"]]

    assert {(row["component"], row["function_id"], row["state"]) for row in facts} == {
        ("release/packet", "parse", "proved"), ("release/buffers", "buffer_add", "proved"),
        ("release/buffers", "buffer_drop", "proved"), ("release/buffers", "buffer_new", "proved")}
    assert all(row["lean_statement"] and row["proof_evidence"]["theorem"] for row in facts)
    assert [row["function_id"] for row in outcome.one("function", function="buffer_add")["facts"]] == ["buffer_add"]
    [result] = outcome.one("findings")["results"]
    assert [part["contract"]["id"] for part in result["evidence"]["shared"]] == ["buffers"]


def test_a_fact_without_a_proof_says_why(tmp_path: Path) -> None:
    where = place()
    done = decide(tmp_path, Given.of(where, finding(where)), Writer(lambda _: gives_up()), source=BUFFER_SOURCE)
    outcome = index(tmp_path, done)
    facts = [row for assumption in outcome.rows("assumptions") for row in assumption["proved_for"]]
    assert facts and {row["state"] for row in facts} == {"not_proved"}
    assert all(row["not_proved_because"] and row["proof_evidence"] is None for row in facts)
    assert outcome.one("findings")["results"][0]["undecided_reason"] == "internal_fact_not_proved"


def test_a_failing_input_is_shown_with_its_values(tmp_path: Path) -> None:
    where = usable(Target())
    done = decide(tmp_path, Given.of(where, finding(where)), searched=lambda _, statement: fails(statement))
    row = index(tmp_path, done).one("findings")
    assert row["outcome"] == "confirmed"
    assert row["results"][0]["evidence"]["counterexample"]["inputs"] == [{"name": "n", "value": "1"}]


def test_a_statement_without_a_decision_is_a_gap(tmp_path: Path) -> None:
    where = usable(Target())
    done = decide(tmp_path, Given.of(where, finding(where)))
    outcome = index(tmp_path, done, without=PRODUCES)
    row = outcome.one("findings")
    assert (row["status"], row["outcome"], row["this_round"]) == ("statement", None, None)
    assert {"job_lean_determination/lean_determination_result", "job_lean_determination/lean_determination_round_items"} <= {
        row["subject"] for row in outcome.rows("gaps", code="missing_input")}
