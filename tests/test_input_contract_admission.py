"""Tests for Artifact CONSUMES admission, graph dependencies, and reuse invalidation."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from appsec_review.config import load_config
from appsec_review.orchestration.topology import wave1_dependencies
from appsec_review.runtime import Job, JobRunner, Unit, UnitExecutor
from appsec_review.runtime.artifacts import Artifact
from appsec_review.runtime.contracts import DispatchClass
from appsec_review.runtime.dependencies import graph_dependencies, semantic_dependencies
from appsec_review.runtime.registry import builtin_registry
from appsec_review.runtime.resume import ResumePlanner
from tests.test_inventory_publication import SNAPSHOT, _fixture
from tests.test_job_runtime import write_config

ROOT = Path(__file__).resolve().parents[1]


def setup(
    tmp_path: Path,
    *,
    mode: str = "strict",
    read: bool = True,
    optional: bool = False,
) -> tuple[JobRunner, Job, Job, Path]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    _runner, producer, target = _fixture(tmp_path, mode)
    path = write_config(tmp_path)
    path.write_text(
        path.read_text(encoding="utf-8") + "\n[jobs.job_reader]\nname = \"reader\"\nworkers = 1\n",
        encoding="utf-8",
    )
    config = load_config(path)
    runner = JobRunner(config)

    artifact = replace(producer.produces[0], optional=optional)

    def handle(unit):
        if read:
            items = unit.job.require_inputs(artifact) if not optional else unit.job.inputs(artifact)
            return {"count": len(items)}
        return {"count": 0}

    units = (Unit("work.read", handle),)
    consumer = Job(
        "job_reader",
        "reader",
        UnitExecutor(units).execute,
        consumes=(artifact,),
        units=units,
    )
    return runner, producer, consumer, target


def run(runner: JobRunner, job: Job, target: Path, run_id: str | None = None, **kwargs):
    return runner.run(job, run_id=run_id, source_fingerprint=SNAPSHOT, target_root=target, **kwargs)


def test_builtin_registry_contracts_and_wave1_dependencies_are_aligned() -> None:
    registry = builtin_registry(validate=True)
    jobs = registry.build_all(validate=True)
    assert len(jobs) == 51
    assert [j.job_id for j in jobs if j.dispatch is DispatchClass.MAINTENANCE] == ["job_third_party_data_sync"]
    assert [j.job_id for j in jobs if j.dispatch is DispatchClass.INTERNAL_TRANSACTION] == ["job_build_iteration"]
    review_jobs = [j for j in jobs if j.dispatch is DispatchClass.REVIEW_GRAPH]
    assert len(review_jobs) == 49

    sem = semantic_dependencies(review_jobs)
    graph = graph_dependencies(review_jobs)
    for job in review_jobs:
        assert set(sem[job.job_id]) == set(job.upstream_jobs)
        assert set(graph[job.job_id]) == set(job.all_dependencies)

    wave1 = wave1_dependencies(set(registry.job_ids()))
    assert wave1 is not None
    for job in review_jobs:
        assert set(wave1[job.job_id]) <= set(job.all_dependencies)


def test_required_and_undeclared_artifact_reads_enforce_closed_consumes(tmp_path: Path) -> None:
    runner, producer, consumer, target = setup(tmp_path, read=True, optional=False)
    first = run(runner, producer, target)
    run_id = first["status"]["run_id"]
    output = run(runner, consumer, target, run_id)
    assert output["status"]["status"] == "SUCCEEDED"

    undeclared = Artifact(name="secret", job="job_other", kind="json")
    bad_units = (Unit("work.read", lambda u: u.job.inputs(undeclared) and {}),)
    bad_consumer = replace(consumer, units=bad_units, handler=UnitExecutor(bad_units).execute)
    with pytest.raises(RuntimeError, match="undeclared upstream artifact"):
        run(runner, bad_consumer, target, run_id)


def test_missing_required_vs_optional_upstream_artifact(tmp_path: Path) -> None:
    req_runner, _prod, req_consumer, req_target = setup(tmp_path / "req", read=True, optional=False)
    with pytest.raises(RuntimeError, match="no completed instance"):
        run(req_runner, req_consumer, req_target)

    opt_runner, _prod2, opt_consumer, opt_target = setup(tmp_path / "opt", read=True, optional=True)
    res = run(opt_runner, opt_consumer, opt_target)
    assert res["status"]["status"] == "SUCCEEDED"


def test_schedule_after_orders_graph_without_invalidating_downstream_reuse(tmp_path: Path) -> None:
    runner, producer, _consumer, target = setup(tmp_path, read=False)
    units = (Unit("work.read", lambda _u: {"value": 7}),)
    scheduled_only = Job(
        "job_reader",
        "reader",
        UnitExecutor(units).execute,
        schedule_after=("job_fixture",),
        units=units,
    )
    assert semantic_dependencies((producer, scheduled_only))["job_reader"] == ()
    assert graph_dependencies((producer, scheduled_only))["job_reader"] == ("job_fixture",)

    first = run(runner, producer, target)
    run_id = first["status"]["run_id"]
    root = runner.runs.resolve(run_id)
    run(runner, scheduled_only, target, run_id)
    second_prod = run(runner, producer, target, run_id)
    assert second_prod["status"]["attempt_id"] == "attempt_0002"

    decisions = ResumePlanner(
        runner.config,
        root,
        (producer, scheduled_only),
        SNAPSHOT,
        target_root=target,
    ).plan(emit_event=False)
    assert [(d.job_id, d.action) for d in decisions] == [("job_fixture", "REUSE"), ("job_reader", "REUSE")]


def test_external_input_identity_change_invalidates_reuse(tmp_path: Path) -> None:
    runner, _prod, _cons, target = setup(tmp_path, read=False)
    state = {"pin": "v1"}
    units = (Unit("work.sync", lambda _u: {"pin": state["pin"]}),)
    job = Job(
        "job_fixture",
        "fixture",
        UnitExecutor(units).execute,
        units=units,
        external_input_identity=lambda _target, _run, _repo: state["pin"],
    )
    first = run(runner, job, target)
    run_id = first["status"]["run_id"]
    root = runner.runs.resolve(run_id)

    same = ResumePlanner(runner.config, root, (job,), SNAPSHOT, target_root=target).plan(emit_event=False)
    assert same[0].action == "REUSE"

    state["pin"] = "v2"
    changed = ResumePlanner(runner.config, root, (job,), SNAPSHOT, target_root=target).plan(emit_event=False)
    assert changed[0].action == "RUN"
    assert "input identity changed" in changed[0].reasons
