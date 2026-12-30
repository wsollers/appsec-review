"""A step that fails twice stops the review where the review cannot go on without the job, and leaves no result."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
from functools import cache
import os
from pathlib import Path
import threading

import pytest

from appsec_review.config import AppConfig, load_config
from appsec_review.observability import PipelineLog
from appsec_review.runtime import (
    Artifact, GraphRunner, Job, JobRunner, TargetAccess, Unit, UnitExecutor, launch, oom_guard,
)
from appsec_review.runtime.artifacts import read_instance_status, resolve_current_attempt, unseal_tree
from appsec_review.runtime.registry import builtin_registry
from tests.capture_fakes import build_capture_toml

ROOT = Path(__file__).resolve().parents[3]
# Without the result of one of these jobs, a later paid job or the report would look complete and be empty.
STOPS = (
    "job_artifact_indexing", "job_artifact_security_analysis", "job_build_environment_analysis",
    "job_clang_static_analysis", "job_code_graph_index", "job_codeql_analysis", "job_cpp_compiled_analysis",
    "job_detailed_finding_report", "job_evidence_collection", "job_final_publication_gate",
    "job_final_report_publication", "job_image_pin_verification", "job_independent_review_club",
    "job_inference_security_review", "job_language_build", "job_model_connectivity", "job_openvex_export",
    "job_owasp_control_assessment", "job_program_reachability", "job_project_build", "job_results_repository_push",
    "job_review_data_indexing", "job_review_intake", "job_review_package_assembly", "job_review_prioritization",
    "job_security_tagging", "job_source_history_analysis", "job_target_acquisition", "job_target_analysis_plan",
    "job_target_catalog", "job_threat_model_generation", "job_tree_sitter_ast",
)
FAULT = "can't start new thread"
registry = builtin_registry()  # importing every job module takes longer than one test


@cache
def _config() -> AppConfig:
    return load_config(ROOT / "appsec-review.toml")


@pytest.fixture(autouse=True)
def _guarded(monkeypatch, tmp_path):
    monkeypatch.setattr(os, "fsync", lambda _descriptor: None)
    for name, value in ((oom_guard.OOM_GUARD_ENV, "1"), (oom_guard.OOM_WORKER_START_METHOD_ENV, "fork"),
                        (oom_guard.OOM_QUIESCE_MAX_SECONDS_ENV, "0.05"),
                        (oom_guard.OOM_QUIESCE_POLL_SECONDS_ENV, "0.01")):
        monkeypatch.setenv(name, value)
    yield
    unseal_tree(tmp_path)


def _always_fails(_context):
    raise RuntimeError(FAULT)


def _launch_with_failing_first_step(job_id: str, runs_dir: Path) -> tuple[JobRunner, Job, dict]:
    """Launch the registered job as configured, except that it reads nothing and its first step cannot run."""
    job = registry.build(job_id)
    if job.units:
        units = (Unit(job.units[0].unit_id, _always_fails),)
        changes = {"units": units, "handler": UnitExecutor(units).execute}
    else:
        changes = {"handler": _always_fails}
    job = replace(job, consumes=(), schedule_after=(), target_access=TargetAccess.NONE, input_validators=(),
                  internal_units=(), input_identity=None, run_input_identity=None, external_input_identity=None,
                  **changes)
    config = _config()
    runner = JobRunner(replace(config, runtime=replace(config.runtime, runs_dir=runs_dir)))
    return runner, job, runner.begin_attempt(job)


@pytest.mark.parametrize("job_id", STOPS)
def test_a_job_that_the_review_needs_stops_it_and_seals_nothing(tmp_path, job_id):
    runner, job, claim = _launch_with_failing_first_step(job_id, tmp_path)
    with pytest.raises(RuntimeError, match=f"{job_id}.* failed twice, and the review cannot continue") as stopped:
        launch.complete(runner, job, claim)
    assert FAULT in str(stopped.value)
    assert resolve_current_attempt(runner.runs.resolve(str(claim["run_id"])), job_id) is None


@pytest.mark.parametrize("job_id", ("job_poc_generation", "job_sanitizer_build"))
def test_an_optional_job_ends_with_a_named_gap(tmp_path, job_id):
    runner, job, claim = _launch_with_failing_first_step(job_id, tmp_path)
    launch.complete(runner, job, claim)
    status = read_instance_status(runner.runs.resolve(str(claim["run_id"])), job_id)
    assert status["terminal_status"] == "COMPLETED_WITH_GAPS" and status["gap_count"] >= 1


def test_the_review_stops_at_the_fault_and_its_restart_runs_only_what_is_missing(tmp_path):
    """The paid job fails while another job runs beside it. The job that reads both must not start."""
    base, paid, side = (Artifact(f"job_{name}", f"{name}_out", f"{name}.json", kind="json")
                        for name in ("base", "paid", "side"))
    broken = tmp_path / "broken"
    broken.touch()
    ran = tmp_path / "ran.log"
    beside = threading.Event()

    def note(step: str) -> None:
        with ran.open("a", encoding="utf-8") as log:
            log.write(step + "\n")

    def writes(artifact: Artifact, step: str):
        def handler(context):
            note(step)
            context.write_json(artifact, artifact.pattern, {"step": step})
            return {"done_count": 1}
        return handler

    def first(_unit):
        note("paid.first")
        return {"done_count": 1}

    def second(unit):
        note("paid.second")
        if broken.exists():
            _always_fails(unit)
        unit.job.write_json(paid, "paid.json", {"step": "second"})
        return {"done_count": 1}

    units = (Unit("ask.first", first), Unit("ask.second", second, dependencies=("ask.first",)))
    jobs = (
        Job("job_base", "base", writes(base, "base"), produces=(base,)),
        Job("job_paid", "paid", UnitExecutor(units).execute, units=units, produces=(paid,), consumes=(base,),
            stop_on_fault=True),
        Job("job_side", "side", writes(side, "side"), produces=(side,), consumes=(base,)),
        Job("job_report", "report", lambda _context: note("report") or {"done_count": 1}, consumes=(paid, side)),
    )
    toml = tmp_path / "appsec-review.toml"
    toml.write_text('[runtime]\nruns_dir = "runs"\ndata_dir = "data"\n' + "".join(
        f'[jobs.{job.job_id}]\nname = "{job.name}"\nworkers = 1\n' for job in jobs) + build_capture_toml(),
        encoding="utf-8")
    config = load_config(toml)

    with pytest.raises(RuntimeError, match=f"job_paid.ask.second failed twice.*{FAULT}"):
        GraphRunner(config, jobs, max_workers=2).run(now=datetime(2026, 12, 16, tzinfo=timezone.utc))
    [run_root] = (tmp_path / "runs").glob("2026-12-16-*")

    def current() -> dict[str, str | None]:
        found = {job.job_id: resolve_current_attempt(run_root, job.job_id) for job in jobs}
        return {job_id: path and path.name for job_id, path in found.items()}

    assert current() == {"job_base": "attempt_0001", "job_paid": None, "job_side": "attempt_0001", "job_report": None}
    assert sorted(ran.read_text(encoding="utf-8").split()) == [
        "base", "paid.first", "paid.second", "paid.second", "side"]
    assert "GRAPH_FAILED" in {event["event_type"] for event in PipelineLog(run_root).read()[0]}

    broken.unlink()
    ran.unlink()
    GraphRunner(config, jobs, max_workers=2).run(run_id=run_root.name)
    assert ran.read_text(encoding="utf-8").split() == ["paid.first", "paid.second", "report"]
    assert current() == {"job_base": "attempt_0001", "job_paid": "attempt_0002", "job_side": "attempt_0001",
                         "job_report": "attempt_0001"}


@pytest.mark.parametrize("stop_on_fault", (False, True))
def test_a_placeholder_that_is_already_there_is_not_sealed_for_a_job_the_review_needs(tmp_path, stop_on_fault):
    """An attempt can hold one from a version that still wrote it."""
    units = (Unit("ask.only", _always_fails),)
    job = Job("job_paid", "paid", UnitExecutor(units).execute, units=units)
    toml = tmp_path / "appsec-review.toml"
    toml.write_text('[runtime]\nruns_dir = "runs"\ndata_dir = "data"\n[jobs.job_paid]\nname = "paid"\nworkers = 1\n'
                    + build_capture_toml(), encoding="utf-8")
    runner = JobRunner(load_config(toml))
    claim = runner.begin_attempt(job)
    runner.execute_unit(job, claim, "ask.only")
    job = replace(job, stop_on_fault=stop_on_fault)
    if stop_on_fault:
        with pytest.raises(oom_guard.JobStoppedByFaultError, match="job_paid has placeholder results.*ask.only"):
            runner.finalize_attempt(job, claim)
    else:
        runner.finalize_attempt(job, claim)
    assert (read_instance_status(runner.runs.resolve(str(claim["run_id"])), "job_paid") is None) == stop_on_fault
