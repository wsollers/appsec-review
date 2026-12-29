from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import threading

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.cataloging import source_fingerprint
from appsec_review.jobs.job_review_intake import build_job as build_intake
from appsec_review.jobs.job_target_catalog import build_job as build_catalog
from appsec_review.retrieval import RunIndexBackend, SearchRequest
from appsec_review.runtime import GraphRunner, prepare_topological_restart
from appsec_review.runtime.artifacts import flip_current_symlink
from appsec_review.runtime.runner import JobRunner
from appsec_review.storage import LockUnavailable, atomic_json
from tests.resume_conformance import assert_reuse_without_execution


ROOT = Path(__file__).parents[1]


@pytest.fixture(autouse=True)
def _fast_wave1_resume(monkeypatch):
    monkeypatch.setattr(os, "fsync", lambda _fd: None)


def _expand_job_units(job):
    if not job.units:
        return job
    by_id = {u.unit_id: u for u in job.units}
    def closure(uid):
        seen = []
        for d in by_id[uid].dependencies:
            for td in closure(d):
                if td not in seen:
                    seen.append(td)
            if d not in seen:
                seen.append(d)
        return tuple(seen)
    return replace(job, units=tuple(replace(u, dependencies=closure(u.unit_id)) for u in job.units))


def _wave1_jobs(intake=None, catalog=None):
    jobs = [intake or build_intake(), catalog or build_catalog()]
    present = {j.job_id for j in jobs}
    return [
        _expand_job_units(replace(
            j,
            consumes=tuple(a for a in j.consumes if a.job in present or a.optional),
            schedule_after=tuple(d for d in j.schedule_after if d in present),
        ))
        for j in jobs
    ]


def _fixture(tmp_path: Path):
    profiles = tmp_path / "profiles"
    if not profiles.exists():
        profiles.symlink_to(ROOT / "profiles")
    config = tmp_path / "appsec-review.toml"
    source = (ROOT / "appsec-review.toml").read_text(encoding="utf-8")
    config.write_text(source, encoding="utf-8")
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    (target / "src" / "main.py").write_text("def main():\n    return 1\n", encoding="utf-8")
    (target / "package.json").write_text('{"dependencies":{"fixture":"1.0.0"}}', encoding="utf-8")
    return load_config(config, profile="dev"), target


def test_warm_graph_preserves_gap_completion_status(tmp_path: Path) -> None:
    config, target = _fixture(tmp_path)
    intake = build_intake()
    original = intake.result_transform

    def with_gap(context, result):
        value = dict(original(context, result) if original else result)
        value["status"] = "COMPLETED_WITH_GAPS"
        value["terminal_status"] = "COMPLETED_WITH_GAPS"
        return value

    graph = GraphRunner(config, _wave1_jobs(replace(intake, result_transform=with_gap), build_catalog()))
    first = graph.run(target_root=target, source_fingerprint=source_fingerprint(target))
    second = graph.run(target_root=target, source_fingerprint=source_fingerprint(target), run_id=first["run_id"])
    assert [item["action"] for item in second["decisions"]] == ["REUSE", "REUSE"]
    assert first["status"] == second["status"] == "COMPLETED_WITH_GAPS"


def _counted(job, calls: dict[str, int]):
    """Count each executed attempt of ``job`` once, whichever of its units runs."""
    attempts: set[tuple[str, str]] = set()

    def wrap(unit):
        handler = unit.handler

        def wrapped(context):
            attempt = (context.job.run_id, context.job.attempt_id)
            if attempt not in attempts:
                attempts.add(attempt)
                calls[job.job_id] = calls.get(job.job_id, 0) + 1
            return handler(context)

        return replace(unit, handler=wrapped)

    return replace(job, units=tuple(wrap(unit) for unit in job.units))


def test_every_wave1_job_is_reused_without_handler_execution(tmp_path: Path) -> None:
    config, target = _fixture(tmp_path)
    calls: dict[str, int] = {}
    jobs = _wave1_jobs(_counted(build_intake(), calls), _counted(build_catalog(), calls))
    graph = GraphRunner(config, jobs)
    assert_reuse_without_execution(graph, target, calls)
    assert calls == {"job_review_intake": 1, "job_target_catalog": 1}


@pytest.mark.parametrize("field", ["job_config", "input_identity", "upstream_attempt"])
def test_identity_change_invalidates_exact_downstream_closure(tmp_path: Path, field: str) -> None:
    config, target = _fixture(tmp_path)
    intake = replace(build_intake(), input_identity=lambda _t: "v1", external_input_identity=None)
    catalog = replace(build_catalog(), input_identity=lambda _t: "v1")
    jobs = _wave1_jobs(intake, catalog)
    graph = GraphRunner(config, jobs)
    fingerprint = source_fingerprint(target)
    first = graph.run(target_root=target, source_fingerprint=fingerprint)
    run_root = config.runtime.runs_dir / first["run_id"]

    if field == "job_config":
        base_text = config.source_path.read_text(encoding="utf-8")
        cat_cfg = tmp_path / "catalog-changed.toml"
        cat_cfg.write_text(base_text.replace("max_document_files = 250000", "max_document_files = 40000", 1),
                           encoding="utf-8")
        downstream = GraphRunner(load_config(cat_cfg, profile="dev"), jobs)
        downstream_plan = downstream.plan(first["run_id"], fingerprint, target_root=target)
        assert [item.action for item in downstream_plan] == ["REUSE", "RUN"]
        assert "job configuration identity changed" in downstream_plan[1].reasons

        in_cfg = tmp_path / "intake-changed.toml"
        in_cfg.write_text(base_text.replace("[jobs.job_review_intake]\nname = \"review_intake\"\nworkers = 1", "[jobs.job_review_intake]\nname = \"review_intake\"\nworkers = 2", 1),
                          encoding="utf-8")
        upstream = GraphRunner(load_config(in_cfg, profile="dev"), jobs)
        upstream_plan = upstream.plan(first["run_id"], fingerprint, target_root=target)
        assert [item.action for item in upstream_plan] == ["RUN", "RUN"]
        assert "job configuration identity changed" in upstream_plan[0].reasons
        assert "upstream job_review_intake will run" in upstream_plan[1].reasons
    elif field == "input_identity":
        downstream = GraphRunner(config, [jobs[0], replace(jobs[1], input_identity=lambda _t: "v2")])
        downstream_plan = downstream.plan(first["run_id"], fingerprint, target_root=target)
        assert [item.action for item in downstream_plan] == ["REUSE", "RUN"]
        assert "input identity changed" in downstream_plan[1].reasons

        upstream = GraphRunner(config, [replace(jobs[0], input_identity=lambda _t: "v2"), jobs[1]])
        upstream_plan = upstream.plan(first["run_id"], fingerprint, target_root=target)
        assert [item.action for item in upstream_plan] == ["RUN", "RUN"]
        assert "input identity changed" in upstream_plan[0].reasons
        assert "upstream job_review_intake will run" in upstream_plan[1].reasons
    else:
        inst_dir = run_root / "jobs/job_review_intake/default"
        shutil.copytree(inst_dir / "attempt_0001", inst_dir / "attempt_0002")
        flip_current_symlink(inst_dir, "attempt_0002")
        plan = graph.plan(first["run_id"], fingerprint, target_root=target)
        assert [item.action for item in plan] == ["REUSE", "RUN"]
        assert "upstream job_review_intake current attempt changed" in plan[1].reasons


def test_target_change_invalidates_entire_closure(tmp_path: Path) -> None:
    config, target = _fixture(tmp_path)
    graph = GraphRunner(config, _wave1_jobs())
    first = graph.run(target_root=target, source_fingerprint=source_fingerprint(target))
    (target / "src/main.py").write_text("def main():\n    return 2\n", encoding="utf-8")
    plan = graph.plan(first["run_id"], source_fingerprint(target))
    assert [item.action for item in plan] == ["RUN", "RUN"]
    assert "target fingerprint identity changed" in plan[0].reasons
    assert "upstream job_review_intake will run" in plan[1].reasons


def test_catalog_indices_are_queried_without_target_scan(tmp_path: Path) -> None:
    from appsec_review.retrieval import RetrievalCore
    config, target = _fixture(tmp_path)
    outcome = GraphRunner(config, _wave1_jobs()).run(
        target_root=target, source_fingerprint=source_fingerprint(target))
    shutil.rmtree(target)
    run_root = config.runtime.runs_dir / outcome["run_id"]
    manifest_path = run_root / "jobs/job_target_catalog/default/current/out/catalog_documents/index-manifest.json"
    core = RetrievalCore(config.runtime.runs_dir, outcome["run_id"], manifest_path=manifest_path)
    hits = core.find(path="src/main.py", indexes=("source",), limit=5)["results"]
    assert [hit["location"]["path"] for hit in hits] == ["src/main.py"]
    assert hits[0]["identity"]


def test_graph_publishes_bidirectional_orchestration_receipt(tmp_path: Path) -> None:
    config, target = _fixture(tmp_path)
    outcome = GraphRunner(config, _wave1_jobs()).run(
        target_root=target, source_fingerprint=source_fingerprint(target),
        orchestration={"system": "fixture", "run_id": "orchestrator-1"})
    receipt = json.loads(Path(outcome["orchestration_receipt"]).read_text(encoding="utf-8"))
    assert receipt["application_run_id"] == outcome["run_id"]
    assert receipt["orchestrator"] == {"system": "fixture", "run_id": "orchestrator-1"}
    assert [item["action"] for item in receipt["decisions"]] == ["RUN", "RUN"]
    assert receipt["attempts"] == {
        "job_review_intake": "attempt_0001",
        "job_target_catalog": "attempt_0001",
    }


def test_failure_resume_preserves_attempt_and_starts_at_failed_job(tmp_path: Path) -> None:
    config, target = _fixture(tmp_path)
    runner = JobRunner(config)
    run_id, _ = runner.runs.create(datetime(2026, 10, 8, tzinfo=timezone.utc))
    fingerprint = source_fingerprint(target)
    failing = GraphRunner(config, _wave1_jobs(build_intake(), build_catalog(fail_task="retrieval_indexes.build_path_index")))
    with pytest.raises(RuntimeError, match="partial failure"):
        failing.run(target_root=target, source_fingerprint=fingerprint, run_id=run_id)

    failed = config.runtime.runs_dir / run_id / "jobs/job_target_catalog/default/attempt_0001/status.json"
    assert json.loads(failed.read_text(encoding="utf-8"))["terminal_status"] == "FAILED"
    assert not (config.runtime.runs_dir / run_id / "jobs/job_target_catalog/default/current").exists()
    resumed = GraphRunner(config, _wave1_jobs()).run(
        target_root=target, source_fingerprint=fingerprint, run_id=run_id)
    assert [item["action"] for item in resumed["decisions"]] == ["REUSE", "RUN"]
    assert "no completed current attempt" in resumed["decisions"][1]["reasons"]
    assert failed.is_file()
    assert resumed["jobs"]["job_target_catalog"]["attempt_id"] == "attempt_0002"
    assert os.readlink(config.runtime.runs_dir / run_id / "jobs/job_target_catalog/default/current") == "attempt_0002"


@pytest.mark.parametrize("damage", ["corrupt", "missing"])
def test_corrupt_or_missing_artifact_and_force_from_invalidate_downstream(tmp_path: Path, damage: str) -> None:
    config, target = _fixture(tmp_path)
    jobs = _wave1_jobs()
    graph = GraphRunner(config, jobs)
    first = graph.run(target_root=target, source_fingerprint=source_fingerprint(target))
    run_root = config.runtime.runs_dir / first["run_id"]
    if damage == "corrupt":
        status_path = run_root / "jobs/job_review_intake/default/attempt_0001/status.json"
        status_path.chmod(0o644)
        status_path.write_text("corrupt", encoding="utf-8")
    else:
        prepare_topological_restart(run_root, "job_review_intake", graph.dependencies)
        assert (run_root / "jobs/job_review_intake/default/attempt_0001/status.json").is_file()

    plan = graph.plan(first["run_id"], source_fingerprint(target))
    assert plan[0].action == "RUN"
    expected_reason = "current status is unreadable" if damage == "corrupt" else "no completed current attempt"
    assert any(expected_reason in reason for reason in plan[0].reasons), plan[0].reasons
    assert plan[1].action == "RUN"
    assert "upstream job_review_intake will run" in plan[1].reasons

    forced = graph.plan(first["run_id"], source_fingerprint(target), force_from="job_target_catalog")
    assert forced[0].action == "RUN"  # damage remains truthful before the forced boundary
    assert forced[1].action == "RUN"
    assert forced[1].reasons == ("restart requested from job_target_catalog",)


@pytest.mark.parametrize(("old", "new", "expected"), [
    ('[jobs.job_review_intake]\nname = "review_intake"\nworkers = 1', '[jobs.job_review_intake]\nname = "review_intake"\nworkers = 2', ["RUN", "RUN"]),
    ("max_document_files = 250000", "max_document_files = 40000", ["REUSE", "RUN"]),
    ('execution_mode = "auto"', 'execution_mode = "source"', ["REUSE", "REUSE"]),
])
def test_processing_mode_change_invalidates_entire_closure(
        tmp_path: Path, old: str, new: str, expected: list[str]) -> None:
    config, target = _fixture(tmp_path)
    jobs = _wave1_jobs()
    graph = GraphRunner(config, jobs)
    fingerprint = source_fingerprint(target)
    first = graph.run(target_root=target, source_fingerprint=fingerprint)
    source = config.source_path.read_text(encoding="utf-8")
    assert old in source
    config.source_path.write_text(source.replace(old, new, 1), encoding="utf-8")
    changed = load_config(config.source_path, profile="dev")
    plan = GraphRunner(changed, jobs).plan(first["run_id"], fingerprint)
    assert [item.action for item in plan] == expected
    if expected[0] == "RUN":
        assert "job configuration identity changed" in plan[0].reasons
        assert "upstream job_review_intake will run" in plan[1].reasons
    elif expected[1] == "RUN":
        assert "job configuration identity changed" in plan[1].reasons


def test_interrupted_running_attempt_is_not_accepted_and_is_retried(tmp_path: Path) -> None:
    config, target = _fixture(tmp_path)
    runner = JobRunner(config)
    run_id, run_root = runner.runs.create(datetime(2026, 10, 8, tzinfo=timezone.utc))
    runner._bind_configuration(run_root)
    interrupted = run_root / "jobs/job_review_intake/default/attempt_0001/status.json"
    atomic_json(interrupted, {"status": "RUNNING", "terminal_status": None, "attempt_id": "attempt_0001"})

    graph = GraphRunner(config, _wave1_jobs())
    plan = graph.plan(run_id, source_fingerprint(target))
    assert plan[0].action == "RUN"
    assert "no completed current attempt" in plan[0].reasons

    outcome = graph.run(target_root=target, source_fingerprint=source_fingerprint(target), run_id=run_id)
    assert outcome["jobs"]["job_review_intake"]["attempt_id"] == "attempt_0002"
    assert os.readlink(run_root / "jobs/job_review_intake/default/current") == "attempt_0002"
    assert json.loads(interrupted.read_text(encoding="utf-8"))["status"] == "RUNNING"


def test_concurrent_resume_attempts_cannot_claim_same_run(tmp_path: Path) -> None:
    config, target = _fixture(tmp_path)
    runner = JobRunner(config)
    run_id, _ = runner.runs.create(datetime(2026, 10, 8, tzinfo=timezone.utc))
    entered = threading.Event()
    release = threading.Event()
    original = build_intake()
    first_unit = original.units[0]

    def blocked(context):
        entered.set()
        assert release.wait(10)
        return first_unit.handler(context)

    jobs = _wave1_jobs(
        replace(original, units=(replace(first_unit, handler=blocked), *original.units[1:])),
        build_catalog(),
    )
    first_error: list[BaseException] = []

    def first() -> None:
        try:
            GraphRunner(config, jobs).run(target_root=target, source_fingerprint=source_fingerprint(target),
                                          run_id=run_id)
        except BaseException as exc:  # pragma: no cover - asserted below
            first_error.append(exc)

    thread = threading.Thread(target=first)
    thread.start()
    assert entered.wait(10)
    with pytest.raises(LockUnavailable, match="already held"):
        GraphRunner(config, jobs).run(target_root=target, source_fingerprint=source_fingerprint(target),
                                      run_id=run_id)
    release.set()
    thread.join(15)
    assert not first_error


def test_graph_terminal_paths_render_the_telemetry_report_after_metrics_outside_the_lock(
        tmp_path: Path, monkeypatch) -> None:
    from appsec_review.reporting import telemetry_finalize
    from appsec_review.storage import FileLock

    config, target = _fixture(tmp_path)
    rendered: list[tuple[str, dict]] = []

    def render(run_root, settings, *, repository_root=None):
        with FileLock(run_root / "data" / "resume.lock"):  # the graph has released its claim
            summary = json.loads((run_root / "data/telemetry/summary.json").read_text(encoding="utf-8"))
        assert settings == config.telemetry_report and repository_root == config.runtime.repository_root
        rendered.append((run_root.name, summary["event_counts"]))

    monkeypatch.setattr(telemetry_finalize, "render_telemetry_report", render)
    fingerprint = source_fingerprint(target)
    with pytest.raises(RuntimeError, match="partial failure"):
        GraphRunner(config, _wave1_jobs(build_intake(), build_catalog(fail_task="retrieval_indexes.build_path_index"))).run(
            target_root=target, source_fingerprint=fingerprint)
    failed_run, counts = rendered[-1]
    assert counts["GRAPH_FAILED"] == 1  # final metrics were written after the terminal event
    outcome = GraphRunner(config, _wave1_jobs()).run(
        target_root=target, source_fingerprint=fingerprint, run_id=failed_run)
    assert [name for name, _ in rendered] == [failed_run, outcome["run_id"]]
    assert rendered[-1][1]["RUN_COMPLETED"] == 1
