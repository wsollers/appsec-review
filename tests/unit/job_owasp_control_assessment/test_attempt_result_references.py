"""The attempt result refers to the rows of internal units; every reader gets what the inline rows gave."""
from __future__ import annotations

from dataclasses import replace
import json
import os
from types import SimpleNamespace

import pytest

from appsec_review.acceptance.normalize import Masks, normalize_job_output
from appsec_review.indexing.store import accepted_handoff, accepted_handoff_outline, clear_handoff_memo
from appsec_review.jobs.job_owasp_control_assessment import build_job
from appsec_review.jobs.job_owasp_control_assessment.job import INTERNAL_UNITS
from appsec_review.jobs.job_review_data_indexing.job import owasp_status
from appsec_review.runtime import capacity
from appsec_review.runtime.artifacts import unit_step_dir
from appsec_review.runtime.runner import JobRunner
from appsec_review.runtime.unit_results import reference_internal_outputs, unit_output, unit_result_of
from appsec_review.storage import atomic_json
from tests.unit.job_owasp_control_assessment.support import (
    ScriptedAssessment, _base_app_config, accepted_fixture, context_for,
)

JOB = "job_owasp_control_assessment"
JOIN = "join.deterministic_join"
BULK = 300_000


def with_bulk_rows(job):
    """``job`` whose join also returns ``BULK`` bytes of rows."""
    def bulky(handler):
        return lambda unit: {**handler(unit), "bulk": [{"row": n, "text": "x" * 200} for n in range(BULK // 200)]}
    return replace(job, units=tuple(
        replace(unit, handler=bulky(unit.handler)) if unit.unit_id == JOIN else unit for unit in job.units))


@pytest.fixture
def finished(tmp_path, monkeypatch):
    """An accepted attempt that the runner finished unit by unit, and the rows its units returned."""
    monkeypatch.setattr(os, "fsync", lambda _descriptor: None)
    # Fixed worker counts: measuring the host before every task is slow and differs per machine.
    monkeypatch.setattr(capacity, "dispatcher", lambda: None)
    clear_handoff_memo()
    fixture = accepted_fixture(tmp_path)
    base = _base_app_config()
    config = replace(base, runtime=replace(base.runtime, runs_dir=fixture.runs_dir),
                     jobs={**base.jobs, JOB: context_for(fixture).config})
    job, runner = with_bulk_rows(build_job(infer=ScriptedAssessment())), JobRunner(config)
    claim = runner.begin_attempt(job, run_id=fixture.run_id, trigger="manual_rerun")
    rows = {unit.unit_id: runner.execute_or_reuse_unit(job, claim, unit.unit_id) for unit in job.units}
    runner.finalize_attempt(job, claim)
    attempt_root = fixture.run_root / claim["attempt_path"]
    yield SimpleNamespace(run_root=fixture.run_root, attempt_root=attempt_root, rows=json.loads(json.dumps(rows)),
                          result=attempt_root / "result.json")
    clear_handoff_memo()


def write_inline_result(finished) -> None:
    """Rewrite the attempt result the way it was written before internal units were referred to."""
    document = json.loads(finished.result.read_text())
    atomic_json(finished.result, {**document, "outputs": finished.rows})
    clear_handoff_memo()


def test_the_result_stays_small_and_loses_nothing(finished):
    outputs = json.loads(finished.result.read_text())["outputs"]
    assert (unit_step_dir(finished.attempt_root, JOIN) / "result.json").stat().st_size > BULK
    assert finished.result.stat().st_size < BULK // 3
    assert set(outputs) == set(finished.rows)
    for unit_id, output in outputs.items():
        assert (unit_result_of(output) is not None) == (unit_id in INTERNAL_UNITS)
        assert unit_output(finished.run_root, output) == finished.rows[unit_id]
        assert output.get("terminal_status") == finished.rows[unit_id].get("terminal_status")


def test_review_data_reads_the_same_from_a_result_with_inline_rows(finished):
    def read():
        accepted = accepted_handoff(finished.run_root, JOB)
        return (owasp_status(finished.run_root, accepted), accepted.handoff["completion_status"],
                {item["path"] for item in accepted.handoff["artifacts"]})

    *new, new_paths = read()
    write_inline_result(finished)
    *old, old_paths = read()
    assert new == old
    # Nothing the rows name leaves the handoff; the unit files themselves are bound in addition.
    assert new_paths - old_paths == {
        (unit_step_dir(finished.attempt_root, unit_id) / "result.json").relative_to(finished.run_root).as_posix()
        for unit_id in INTERNAL_UNITS}
    assert not old_paths - new_paths


def test_normalization_reads_the_same_from_a_result_with_inline_rows(finished):
    def read():
        normalized = normalize_job_output(finished.run_root, JOB, Masks("unit"))
        return normalized["outputs"], normalized["gaps"], normalized["findings"]

    new = read()
    write_inline_result(finished)
    assert read() == new


@pytest.mark.parametrize("damage", ["changed", "missing"])
@pytest.mark.parametrize("warm", [False, True], ids=["first-read", "after-a-read"])
def test_a_damaged_unit_file_is_refused(finished, damage, warm):
    if warm:
        accepted_handoff(finished.run_root, JOB)
        accepted_handoff_outline(finished.run_root, JOB)
    path = unit_step_dir(finished.attempt_root, JOIN) / "result.json"
    if damage == "missing":
        path.unlink()
    else:
        path.write_bytes(path.read_bytes().replace(b"xxx", b"xyx", 1))
    message = "missing" if damage == "missing" else "hash mismatch"
    for read in (accepted_handoff, accepted_handoff_outline):
        with pytest.raises(ValueError, match=message):
            read(finished.run_root, JOB)
    with pytest.raises(ValueError, match=message):
        normalize_job_output(finished.run_root, JOB, Masks("unit"))


def test_the_handler_route_refuses_a_result_without_its_unit_file(finished):
    document = {"outputs": finished.rows}
    written = json.loads(finished.result.read_text())["outputs"]
    assert reference_internal_outputs(
        finished.run_root, finished.attempt_root, INTERNAL_UNITS, document)["outputs"] == written
    (unit_step_dir(finished.attempt_root, JOIN) / "result.json").unlink()
    with pytest.raises(ValueError, match="missing"):
        reference_internal_outputs(finished.run_root, finished.attempt_root, INTERNAL_UNITS, document)
