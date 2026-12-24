"""Manual only: real local/Dagster lifecycle and crash boundaries, no live inference."""
from __future__ import annotations

from dataclasses import replace
import json
import multiprocessing
import os
from pathlib import Path

import pytest

from appsec_review.config import load_config
from appsec_review.runtime import GraphRunner, Job, JobRunner, TargetAccess, Unit
from appsec_review.runtime.artifacts import Artifact
from appsec_review.runtime.registry import JobRegistry
from appsec_review.runtime.repair import plan_repair, prepare_topological_restart
from appsec_review.runtime.resume import ResumePlanner
from appsec_review.storage import atomic_json
from tests.capture_fakes import build_capture_toml

FIXTURE_OUT = Artifact(job="job_fixture", name="fixture_out", kind="json", description="Fixture output")
DOWNSTREAM_OUT = Artifact(job="job_downstream", name="downstream_out", kind="json", description="Downstream output")


def _fixture(root: Path, *, include_downstream: bool = False):
    extra = (
        "\n[jobs.job_downstream]\nname = \"downstream\"\nworkers = 1\n"
        "\n[jobs.job_downstream.steps.work.tasks.only]\nworkers = 1\n"
        if include_downstream
        else ""
    )
    config_path = root / "appsec-review.toml"
    config_path.write_text(
        f"""
[runtime]
runs_dir = "runs"
data_dir = "data"

[jobs.job_fixture]
name = "fixture"
workers = 1

[jobs.job_fixture.steps.work.tasks.only]
workers = 1
{extra}
{build_capture_toml()}
""".lstrip(),
        encoding="utf-8",
    )
    config = load_config(config_path)

    def run_unit(unit):
        atomic_json(unit.job.output_file(FIXTURE_OUT, "value.json"), {"value": 7})
        return {"value": 7}

    job = Job(
        "job_fixture",
        "fixture",
        run_unit,
        units=(Unit("work.only", run_unit),),
        produces=(FIXTURE_OUT,),
        target_access=TargetAccess.NONE,
    )
    if not include_downstream:
        return config, (job,)

    def run_downstream(unit):
        payload = unit.job.read_first_json(FIXTURE_OUT)
        unit.job.write_json(DOWNSTREAM_OUT, "derived.json", payload)
        return {"derived": payload["value"]}

    downstream = Job(
        "job_downstream",
        "downstream",
        run_downstream,
        units=(Unit("work.only", run_downstream),),
        produces=(DOWNSTREAM_OUT,),
        consumes=(FIXTURE_OUT,),
        schedule_after=("job_fixture",),
        target_access=TargetAccess.NONE,
    )
    return config, (job, downstream)


def _crash_at_pointer(config_path: str) -> None:
    import appsec_review.runtime.runner as module

    config = load_config(Path(config_path))

    def handler(unit):
        atomic_json(unit.job.output_file(FIXTURE_OUT, "value.json"), {"value": 1})
        return {"value": 1}

    original = module.flip_current_symlink

    def crash_before_symlink(instance_dir: Path, attempt_id: str) -> Path:
        os._exit(71)
        return original(instance_dir, attempt_id)

    module.flip_current_symlink = crash_before_symlink
    JobRunner(config).run(
        Job(
            "job_fixture",
            "fixture",
            handler,
            units=(Unit("work.only", handler),),
            produces=(FIXTURE_OUT,),
            target_access=TargetAccess.NONE,
        )
    )


def test_process_interruption_between_pointer_and_commit_is_not_admitted(tmp_path: Path) -> None:
    config, (job,) = _fixture(tmp_path)
    process = multiprocessing.get_context("spawn").Process(
        target=_crash_at_pointer, args=(str(config.source_path),))
    process.start()
    process.join(30)
    if process.is_alive():
        process.terminate()
        process.join()
        pytest.fail("bounded publication worker did not reach its interruption point")
    assert process.exitcode == 71
    root, = config.runtime.runs_dir.glob("????-??-??-????")
    reasons, _ = ResumePlanner(config, root, (job,), "none").accepted(job, {})
    assert reasons
    assert (root / "jobs/job_fixture/default/attempt_0001/status.json").is_file()
    assert not (root / "jobs/job_fixture/default/current").is_symlink()


def test_real_dagster_failure_then_admitted_local_repair(tmp_path: Path, monkeypatch) -> None:
    from appsec_review.orchestration.dagster.adapter import _build_dagster_graph, build_definitions
    from appsec_review.reporting import telemetry_finalize

    monkeypatch.setattr(telemetry_finalize, "render_telemetry_report", lambda *args, **kwargs: None)
    # Otherwise a step that fails twice ends as a gap, and there is no failed job to repair.
    monkeypatch.setenv("APPSEC_REVIEW_OOM_GUARD", "0")
    config, (job,) = _fixture(tmp_path)
    with config.source_path.open("a", encoding="utf-8") as stream:
        stream.write("\n[jobs.job_fixture.steps.work.tasks.failure]\nworkers = 1\n")
    config = load_config(config.source_path)

    def fail(_context):
        raise RuntimeError("deterministic external failure")

    broken = replace(job, units=(*job.units, Unit("work.failure", fail)))
    registry = JobRegistry()
    registry.register(job.job_id, lambda: broken)
    dagster_job = build_definitions(config.source_path, registry=registry).get_job_def("fixture")
    result = dagster_job.execute_in_process(raise_on_error=False)
    assert not result.success
    root, = config.runtime.runs_dir.glob("????-??-??-????")
    fixed = replace(job, units=(*job.units, Unit("work.failure", lambda _context: {"fixed": True})))
    plan = plan_repair(config, root, (fixed,), "none")
    assert fixed.job_id in plan["reexecute_jobs"]
    assert fixed.job_id not in plan["preserved_upstreams"]
    assert not (root / "jobs/job_fixture/default/current").is_symlink()
    repaired = JobRunner(config).run(fixed, run_id=root.name, source_fingerprint="none")
    assert repaired["status"]["attempt_id"] == "attempt_0002"
    assert repaired["result"]["outputs"]["work.only"] == {"value": 7}
    assert (root / "jobs/job_fixture/default/current").resolve().name == "attempt_0002"
    assert (root / "jobs/job_fixture/default/attempt_0001").is_dir()
    failed = json.loads((root / "jobs/job_fixture/default/attempt_0001/status.json").read_text(encoding="utf-8"))
    assert failed["terminal_status"] == "FAILED"


def test_repaired_shared_dependency_invalidates_both_drivers(tmp_path: Path, monkeypatch) -> None:
    from appsec_review.orchestration.dagster.adapter import _build_dagster_graph, build_definitions
    from appsec_review.reporting import telemetry_finalize

    monkeypatch.setattr(telemetry_finalize, "render_telemetry_report", lambda *args, **kwargs: None)
    config, (upstream, downstream) = _fixture(tmp_path, include_downstream=True)
    graph = GraphRunner(config, (upstream, downstream))
    first = graph.run(source_fingerprint="none")
    run_id = first["run_id"]
    root = config.runtime.runs_dir / run_id
    assert first["jobs"]["job_fixture"]["attempt_id"] == "attempt_0001"
    assert first["jobs"]["job_downstream"]["attempt_id"] == "attempt_0001"

    reused = graph.run(run_id=run_id, source_fingerprint="none")
    assert reused["jobs"]["job_downstream"].get("reused") is True
    assert reused["jobs"]["job_downstream"]["attempt_id"] == "attempt_0001"

    plan = plan_repair(config, root, (upstream, downstream), "none", restart_from_job=upstream.job_id)
    assert plan["invalidated_jobs"] == [upstream.job_id, downstream.job_id]
    assert plan["reexecute_jobs"] == [upstream.job_id, downstream.job_id]

    restart = prepare_topological_restart(
        root,
        upstream.job_id,
        {upstream.job_id: (), downstream.job_id: (upstream.job_id,)},
    )
    assert set(restart["unlinked_instances"]) == {upstream.job_id, downstream.job_id}

    dagster_job = _build_dagster_graph("repair_graph", (upstream, downstream), config, JobRunner)
    dagster_result = dagster_job.execute_in_process(
        tags={
            "appsec/application_run_id": run_id,
            "appsec/restart_from_job": upstream.job_id,
        }
    )
    assert dagster_result.success
    assert (root / "jobs/job_fixture/default/current").resolve().name == "attempt_0002"
    assert (root / "jobs/job_downstream/default/current").resolve().name == "attempt_0002"
