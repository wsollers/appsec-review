"""An optional job that failed twice leaves a placeholder: later jobs treat it as absent and the report names it."""
from __future__ import annotations

from dataclasses import replace
import os
import re
from types import SimpleNamespace

import pytest

from appsec_review.jobs.job_change_context_analysis import job as change_context
from appsec_review.jobs.job_dossier_publication.inputs import accepted_producer
from appsec_review.jobs.job_final_publication_gate import classify
from appsec_review.jobs.job_final_publication_gate.attachments import PRODUCERS, reverify_snapshot, verify_attachments
from appsec_review.jobs.job_openvex_export.inputs import BoundedInputReader, _accepted
from appsec_review.jobs.job_remediation_validation.job import _load_accepted_poc_harnesses
from appsec_review.jobs.job_source_history_analysis import load_accepted_history
from appsec_review.jobs.lost_jobs import NOT_CHECKED, lost_jobs
from appsec_review.runtime import launch
from appsec_review.runtime.artifacts import unseal_tree
from appsec_review.runtime.registry import builtin_registry
from tests.dossier_fixture import settings as dossier_settings
from tests.guarded_step import ROOT, guard_steps, launch_with_failing_first_step
from tests.openvex_support import enabled_settings
from tests.unit.job_change_context_analysis.support import context as change_context_unit, handler as change_context_handler
from tests.unit.review_decision_audit_wiring.helpers import put, verified_document

builtin_registry()  # importing every job module takes longer than one test
OPTIONAL_PRODUCERS = ("job_dossier_publication", "job_poc_generation", "job_remediation_validation")


@pytest.fixture
def lose(monkeypatch, tmp_path):
    """Let jobs of one run fail twice through the real runner; returns the run's folder."""
    guard_steps(monkeypatch)
    monkeypatch.setattr(os, "fsync", lambda _descriptor: None)

    def _lose(*job_ids: str):
        run_id = None
        for job_id in job_ids:
            runner, job, claim = launch_with_failing_first_step(job_id, tmp_path / "runs", run_id=run_id)
            run_id = str(claim["run_id"])
            launch.complete(runner, job, claim)
        return runner.runs.resolve(run_id)

    yield _lose
    unseal_tree(tmp_path)


def test_every_optional_job_that_ends_before_the_gate_says_what_was_not_checked() -> None:
    registry = builtin_registry()
    jobs = {job_id: registry.build(job_id) for job_id in registry.job_ids()}
    before_gate, open_ = set(), ["job_final_publication_gate"]
    while open_:
        job = jobs[open_.pop()]
        new = ({artifact.job for artifact in job.consumes} | set(job.schedule_after)) & set(jobs) - before_gate
        before_gate |= new
        open_ += new
    assert set(NOT_CHECKED) == {job_id for job_id in before_gate if not jobs[job_id].stop_on_fault}


def test_the_recovery_runbook_gives_a_reason_for_every_job_that_does_not_stop_the_review() -> None:
    registry = builtin_registry()
    runbook = (ROOT / "docs/operations/recovery-repair.md").read_text(encoding="utf-8")
    section = runbook.split("#### Jobs the review can go on without\n", 1)[1].split("\n### ", 1)[0]
    listed = [line.split("`")[1] for line in section.splitlines() if line.startswith("| `job_")]
    assert listed == sorted(job_id for job_id in registry.job_ids() if not registry.build(job_id).stop_on_fault)


def test_the_report_names_each_lost_job_and_what_was_not_checked(lose) -> None:
    root = lose("job_dependency_intelligence", "job_document_issue_analysis")
    document = {**verified_document(), "jobs_lost": lost_jobs(root)}
    assert [row["job"] for row in document["jobs_lost"]] == ["job_dependency_intelligence", "job_document_issue_analysis"]
    assert all(row["steps"] for row in document["jobs_lost"])

    classified = classify.classify(document)

    (row,) = [row for row in classified["limitations"] if row["limitation_id"] == "jobs_lost"]
    assert (row["kind"], row["count"], classified["status"]) == ("gap", 2, "PUBLISHABLE_WITH_LIMITATIONS")
    for text in ("job_dependency_intelligence", "known vulnerabilities", "job_document_issue_analysis"):
        assert text in row["statement"]


def test_a_statement_about_every_job_at_once_names_them_all_within_the_schema_limit() -> None:
    jobs = sorted(NOT_CHECKED)
    statement = classify.lost_jobs_statement(jobs)
    assert len(statement) <= 2000 and all(job_id in statement for job_id in jobs)
    assert "unknown, not absent" in statement and re.search(r"; and \d more\.$", statement)

    # The vulnerability export derives the gate of an existing run again: a text that fits keeps its wording.
    first, second = jobs[:2]
    assert classify.lost_jobs_statement([first, second]) == (
        "2 optional job(s) failed twice and the review went on without their results: "
        f"{NOT_CHECKED[first]} ({first}); {NOT_CHECKED[second]} ({second}). "
        "What they would have found is unknown, not absent.")


def test_a_lost_producer_is_absent_for_the_jobs_that_read_its_result(lose) -> None:
    root = lose(*OPTIONAL_PRODUCERS)
    review = {**verified_document(), "run_id": root.name}
    review["inputs"] = {"job_handoff": put(root, "data/job.json", {}), "review_handoff": put(root, "data/review.json", {})}
    review["bindings"] = list(review["inputs"].values())
    enabled = {name: job in OPTIONAL_PRODUCERS for name, (job, *_rest) in PRODUCERS.items()}

    verified = verify_attachments(root, review, repository_root=ROOT, enabled=enabled)

    for name, on in enabled.items():
        record = verified["capabilities"][name]
        assert (record["handoff"], record["disposition"]) == (None, "GAP" if on else "SKIPPED_POLICY")
        if on:
            # The check before the gate is sealed sees the same absence.
            reverify_snapshot(root, {"bindings": [], "inputs": {"job_handoff": None}, "capabilities": {name: record}})
    settings = dossier_settings(render_pdf=False)
    for job_id in OPTIONAL_PRODUCERS[1:]:
        assert accepted_producer(root, job_id, review["inputs"]["review_handoff"], {}, settings) is None
    assert _load_accepted_poc_harnesses(SimpleNamespace(), root, ROOT, review) == {}


def test_the_vulnerability_export_goes_on_without_a_lost_dependency_job(lose) -> None:
    root = lose("job_dependency_intelligence")
    reader = BoundedInputReader(root, enabled_settings())
    assert _accepted(reader, "job_dependency_intelligence", optional=True) is None


def test_the_jobs_that_use_the_change_history_go_on_without_it(lose, tmp_path, monkeypatch) -> None:
    root = lose("job_source_history_analysis")
    assert load_accepted_history(root) is None

    unit = change_context_unit(tmp_path, "load.accepted_history")
    unit = replace(unit, job=replace(unit.job, run_root=root))
    monkeypatch.setattr(change_context, "_load_catalog", lambda _root: {
        "source_fingerprint": unit.job.source_fingerprint, "catalog_handoff_sha256": "c", "components": []})
    loaded = change_context_handler(unit)(unit)
    assert (loaded["available"], loaded["reason"]) == (False, "source_history_unavailable")
