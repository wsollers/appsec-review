"""What the index takes from the saved run, over what the round record job itself publishes."""
from __future__ import annotations

from pathlib import Path

from appsec_review.jobs.artifacts import LEAN_RUN_RECORD
from appsec_review.jobs.job_lean_coverage_indexing.job import CONSUMES
from appsec_review.lean.coverage.records import Row
from appsec_review.runtime.artifacts import current_link_path
from tests.unit.job_lean_round_record import bench
from tests.unit.job_lean_round_record.test_job import ALL, TWO, first_run, later, saved, serving

from .run import File, Outcome, run


def published(done: bench.Outcome) -> list[File]:
    run_root = done.folder.parents[4]
    folders = [(artifact, current_link_path(run_root, artifact.job) / "out" / artifact.name) for artifact in CONSUMES]
    return [(artifact, path.relative_to(folder).as_posix(), path.read_bytes())
            for artifact, folder in folders for path in sorted(folder.rglob("*")) if path.is_file()]


def first(outcome: Outcome) -> Row:
    [row] = [row for row in outcome.rows("findings") if row["claim_id"] == "V-1"]
    return row


def lost_its_model(root: Path) -> bench.Outcome:
    """``V-1`` was confirmed in the run before. Its contract got no model in this one, and no job answered it."""
    return saved(root, bench.Upstream(TWO, later(*ALL), (serving(TWO),), failed=(TWO,)), saved(root, first_run()))


def test_a_finding_that_no_job_answered_has_the_answer_of_the_saved_run(tmp_path: Path) -> None:
    done = lost_its_model(tmp_path)
    outcome = run(tmp_path / "index", published(done))
    row = first(outcome)

    assert (row["status"], row["outcome"], row["this_round"]) == ("no_statement", "undecided", None)
    [result] = row["results"]
    assert result["explanation"] == done.result("V-1").explanation
    assert result["previous_decision"]["outcome"] == "confirmed"
    moved = row["saved_round"]["moved"]
    assert (row["saved_round"]["contract_id"], moved["from_contract"], moved["reason"]) == (None, "packet", "no_model")
    assert row["saved_round"]["source"]["path"].endswith("lean_run_record/run.json")
    assert row["saved_round"]["source"] in row["sources"]


def test_a_changed_run_record_is_not_used(tmp_path: Path) -> None:
    files = [(artifact, name, content.replace(b"packet", b"parcel") if artifact is LEAN_RUN_RECORD and name != "run.json"
              else content) for artifact, name, content in published(lost_its_model(tmp_path))]
    outcome = run(tmp_path / "index", files)
    assert first(outcome)["saved_round"] is None
    [gap] = outcome.rows("gaps", code="unreadable_input")
    assert gap["subject"].endswith("lean_run_record/run.json")
    assert outcome.status["terminal_status"] == "COMPLETED_WITH_GAPS"


def test_a_finding_of_a_saved_round_names_its_contract(tmp_path: Path) -> None:
    row = first(run(tmp_path / "index", published(saved(tmp_path, first_run()))))
    assert (row["outcome"], len(row["results"])) == ("confirmed", 1)
    assert (row["saved_round"]["contract_id"], row["saved_round"]["moved"]) == ("packet", None)
    assert "/lean_maintenance_round/" in row["saved_round"]["source"]["path"]
