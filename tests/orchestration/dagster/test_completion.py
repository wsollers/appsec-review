from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("dagster")

from appsec_review.config import load_config
from appsec_review.observability import PipelineLog
from appsec_review.orchestration.dagster import adapter
from appsec_review.orchestration.dagster.adapter import build_definitions
from appsec_review.review.models import IntegrityError
from appsec_review.runtime import Job, JobRunner, TargetAccess, Unit
from appsec_review.runtime.artifacts import resolve_current_attempt, unit_step_dir
from tests.capture_fakes import build_capture_toml


def _ancestors(graph, node_name: str) -> set[str]:
    seen: set[str] = set()
    pending = [
        output.node_name
        for outputs in graph.dependency_structure.input_to_upstream_outputs_for_node(node_name).values()
        for output in outputs
    ]
    while pending:
        cur = pending.pop()
        if cur not in seen:
            seen.add(cur)
            pending.extend(
                output.node_name
                for outputs in graph.dependency_structure.input_to_upstream_outputs_for_node(cur).values()
                for output in outputs
            )
    return seen


@pytest.mark.parametrize("export_enabled", [True, False])
def test_real_completion_graph_certifies_every_producer_before_gate_only_report(
    tmp_path: Path, export_enabled: bool
) -> None:
    config = Path(__file__).resolve().parents[3] / "appsec-review.toml"
    if not export_enabled:
        source = config.read_text(encoding="utf-8")
        header = "[jobs.job_openvex_export.settings]\nenabled = true"
        assert source.count(header) == 1
        config = tmp_path / "appsec-review.toml"
        config.write_text(source.replace(header, header.replace("true", "false"), 1), encoding="utf-8")
    definitions = build_definitions(config)
    definitions.get_repository_def().load_all_definitions()
    graph = definitions.get_job_def("wave1_review").graph
    expected_ancestors = {
        "poc_generation": ("inference_security_review",),
        "remediation_planning": ("inference_security_review",),
        "remediation_validation": ("remediation_planning",),
        "dossier_publication": (
            "inference_security_review",
            "poc_generation",
            "remediation_planning",
            "remediation_validation",
        ),
        "final_publication_gate": (
            "inference_security_review",
            "poc_generation",
            "remediation_planning",
            "remediation_validation",
            "dossier_publication",
        ),
        "final_report_publication": ("final_publication_gate",),
    }
    for job_name, parents in expected_ancestors.items():
        actual = _ancestors(graph, f"{job_name}__begin")
        assert {f"{parent}__finalize" for parent in parents} <= actual

    report_deps = graph.dependency_structure.input_to_upstream_outputs_for_node("final_report_publication__begin")
    assert {o.node_name for outs in report_deps.values() for o in outs} == {"final_publication_gate__finalize"}

    completion = graph.dependency_structure.input_to_upstream_outputs_for_node("wave1_review__complete")
    completion_nodes = {output.node_name for outputs in completion.values() for output in outputs}
    assert "final_report_publication__finalize" in completion_nodes
    if export_enabled:
        dependencies = graph.dependency_structure.input_to_upstream_outputs_for_node("openvex_export__begin")
        assert {output.node_name for outputs in dependencies.values() for output in outputs} == {
            "final_publication_gate__finalize"
        }
        assert "openvex_export__finalize" in completion_nodes
    else:
        assert not any(node.name.startswith("openvex_export__") for node in graph.node_defs)
        assert "openvex_export__finalize" not in completion_nodes


def _execute_terminal_fixture(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    gap_job: str | None = None,
    export_enabled: bool = True,
    failed_job: str | None = None,
) -> None:
    job_ids = ("job_gate", "job_report", "job_export") if export_enabled else ("job_gate", "job_report")
    source = '[runtime]\nruns_dir = "runs"\ndata_dir = "data"\n' + build_capture_toml()
    for job_id in job_ids:
        source += (
            f'\n[jobs.{job_id}]\nname = "{job_id}"\nworkers = 1\n'
            f"[jobs.{job_id}.steps.work]\nworkers = 1\n"
            f"[jobs.{job_id}.steps.work.tasks.execute]\nworkers = 1\n"
        )
    config_path = tmp_path / "appsec-review.toml"
    config_path.write_text(source, encoding="utf-8")
    config = load_config(config_path)
    jobs = tuple(
        Job(job_id, job_id, lambda _: {}, units=(Unit("work.execute", lambda _: {}),), target_access=TargetAccess.NONE)
        for job_id in job_ids
    )
    attempts = {job_id: "attempt_0001" for job_id in job_ids}
    run_root = tmp_path / "runs" / "2026-10-28-0001"
    # Finalize runs in the fault guard's child process, so only a file shows it to the parent.
    finalized = tmp_path / "finalized.log"
    metrics: list[Path] = []

    def assert_incomplete() -> None:
        records, _ = PipelineLog(run_root).read()
        assert not any(
            record["event_type"] in {"RUN_COMPLETED", "GRAPH_SUCCEEDED", "GRAPH_COMPLETED_WITH_GAPS"}
            for record in records
        )
        assert not list((run_root / "data" / "orchestration").glob("dagster/*.json"))
        assert not metrics

    class Runner:
        def __init__(self, _config) -> None:
            pass

        def begin_attempt(self, job, **kwargs):
            assert_incomplete()
            return {
                "run_id": kwargs["run_id"] or "2026-10-28-0001",
                "attempt_id": "attempt_0001",
                "trigger": kwargs["trigger"],
                "orchestration": kwargs["orchestration"],
                "attempt_path": f"jobs/{job.job_id}/default/attempt_0001",
                "attempt_root": str(run_root / "jobs" / job.job_id / "default" / "attempt_0001"),
                "source_fingerprint": "none",
                "upstream_attempts": {},
                "started_at": "2026-10-28T00:00:00+00:00",
            }

        def execute_or_reuse_unit(self, job, claim, unit_id):
            assert_incomplete()
            return {}

        def finalize_attempt(self, job, claim):
            assert_incomplete()
            if job.job_id == failed_job:
                raise IntegrityError("terminal failed")
            with finalized.open("a", encoding="utf-8") as stream:
                stream.write(f"{job.job_id}\n")
            return {
                "status": {
                    "run_id": claim["run_id"],
                    "attempt_id": claim["attempt_id"],
                    "trigger": claim["trigger"],
                    "status": "COMPLETED_WITH_GAPS" if job.job_id == gap_job else "SUCCEEDED",
                },
                "instances": {"default": "attempt_0001"},
                "attempt_root": str(tmp_path / job.job_id),
                "result": {"steps": {}, "units": {}, "outputs": {}, "failed_units": [], "skipped_units": []},
            }

    def write_metrics(path: Path) -> None:
        assert sorted(finalized.read_text(encoding="utf-8").split()) == sorted(job_ids)
        assert path == run_root
        metrics.append(path)

    monkeypatch.setattr(adapter, "write_run_metrics", write_metrics)
    job = adapter._build_dagster_graph(
        "terminal_fixture",
        jobs,
        config,
        Runner,
        job_dependencies={job_id: (() if job_id == "job_gate" else ("job_gate",)) for job_id in job_ids},
    )
    result = job.execute_in_process(raise_on_error=False)
    if failed_job:
        assert not result.success
        assert_incomplete()
        return
    assert result.success
    expected_status = "COMPLETED_WITH_GAPS" if gap_job in job_ids else "SUCCEEDED"
    records, _ = PipelineLog(run_root).read()
    assert sum(record["event_type"] == "RUN_COMPLETED" for record in records) == 1
    assert sum(
        record["event_type"] in {"GRAPH_SUCCEEDED", "GRAPH_COMPLETED_WITH_GAPS"} for record in records
    ) == 1
    receipt = json.loads(
        (run_root / "data" / "orchestration" / "dagster" / f"{result.run_id}.json").read_bytes()
    )
    assert receipt["schema"] == "appsec-review/orchestration-receipt/2"
    assert receipt["completion_status"] == expected_status
    assert receipt["attempts"] == attempts
    assert receipt["decisions"] == [{"job_id": job_id, "action": "execute"} for job_id in job_ids]
    assert metrics == [run_root]
    completed = result.output_for_node("terminal_fixture__complete")
    assert completed["completion_status"] == expected_status
    assert completed["completed_attempts"] == attempts


@pytest.mark.parametrize("gap_job", [None, "job_gate", "job_report", "job_export"])
@pytest.mark.parametrize("export_enabled", [True, False])
def test_graph_completion_waits_for_all_terminals_and_merges_receipts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    gap_job: str | None,
    export_enabled: bool,
) -> None:
    _execute_terminal_fixture(tmp_path, monkeypatch, gap_job=gap_job, export_enabled=export_enabled)


def test_failed_terminal_never_publishes_success_or_final_metrics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _execute_terminal_fixture(tmp_path, monkeypatch, failed_job="job_export")


def _run_real_graph(tmp_path: Path, finalize=None):
    import dagster

    job_ids = ("job_gate", "job_export")
    source = '[runtime]\nruns_dir = "runs"\ndata_dir = "data"\n' + build_capture_toml()
    for job_id in job_ids:
        source += (
            f'\n[jobs.{job_id}]\nname = "{job_id}"\nworkers = 1\n'
            f"[jobs.{job_id}.steps.work]\nworkers = 1\n"
            f"[jobs.{job_id}.steps.work.tasks.execute]\nworkers = 1\n"
        )
    config_path = tmp_path / "appsec-review.toml"
    config_path.write_text(source, encoding="utf-8")
    config = load_config(config_path)
    jobs = tuple(
        Job(job_id, job_id, lambda _: {}, units=(Unit("work.execute", lambda _: {"value": 1}),),
            target_access=TargetAccess.NONE, result_transform=finalize if job_id == "job_export" else None)
        for job_id in job_ids
    )
    graph = adapter._build_dagster_graph(
        "wave1_review", jobs, config, JobRunner,
        job_dependencies={"job_gate": (), "job_export": ("job_gate",)})
    with dagster.instance_for_test() as instance:
        result = graph.execute_in_process(instance=instance, raise_on_error=False)
    root, = config.runtime.runs_dir.glob("20*")
    records, _ = PipelineLog(root).read()
    receipt = json.loads((root / f"data/orchestration/dagster/{result.run_id}.json").read_bytes())
    return result, root, [record["event_type"] for record in records], receipt


def test_ordinary_finalize_fault_is_a_recorded_gap_and_never_a_clean_success(tmp_path: Path) -> None:
    def finalize(_context, _result):
        raise ValueError("terminal failed")

    result, root, events, receipt = _run_real_graph(tmp_path, finalize)
    assert result.success
    assert receipt["completion_status"] == "COMPLETED_WITH_GAPS"
    assert events.count("GRAPH_COMPLETED_WITH_GAPS") == events.count("RUN_COMPLETED") == 1
    assert "GRAPH_SUCCEEDED" not in events
    attempt = resolve_current_attempt(root, "job_export", "default")
    assert attempt is not None
    status = json.loads((attempt / "status.json").read_bytes())
    assert status["terminal_status"] == "COMPLETED_WITH_GAPS" and status["gap_count"] == 1
    assert "terminal failed" in (attempt / "gaps.jsonl").read_text(encoding="utf-8")


def test_failed_metrics_write_does_not_fail_a_completed_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def full_disk(_run_root):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(adapter, "write_run_metrics", full_disk)
    result, _, events, receipt = _run_real_graph(tmp_path)
    assert result.success
    assert receipt["status"] == receipt["completion_status"] == "SUCCEEDED"
    assert events.count("GRAPH_SUCCEEDED") == events.count("RUN_COMPLETED") == 1
    assert "GRAPH_FAILED" not in events


def test_failed_metrics_write_drops_the_summary_of_an_earlier_failed_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from appsec_review.observability import write_run_metrics
    from appsec_review.reporting.telemetry.inputs import SUMMARY_PATH, load_inputs

    earlier = []

    def earlier_summary(context, result):
        write_run_metrics(context.run_root)
        return result

    def full_disk(run_root):
        earlier.append(load_inputs(run_root).summary_source)
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(adapter, "write_run_metrics", full_disk)
    result, root, _, _ = _run_real_graph(tmp_path, earlier_summary)
    assert result.success and earlier == ["summary.json"]
    assert not (root / SUMMARY_PATH).exists()
    inputs = load_inputs(root)
    assert inputs.summary_source == "recomputed"
    assert "metrics_summary_missing" in inputs.named_gaps


def test_real_split_failure_records_live_step_then_terminal_run_once(tmp_path: Path) -> None:
    import dagster
    from appsec_review.orchestration.dagster.error_state import record_error_state, record_step_failures
    from appsec_review.runtime import JobRunner
    from appsec_review.storage import file_sha256

    source = '[runtime]\nruns_dir = "runs"\ndata_dir = "data"\n' + build_capture_toml()
    source += '\n[jobs.job_fixture]\nname = "fixture"\nworkers = 1\n'
    for step, task in (("first", "fail"), ("second", "observe"), ("publish", "export")):
        source += (
            f"\n[jobs.job_fixture.steps.{step}]\nworkers = 1\n"
            f"[jobs.job_fixture.steps.{step}.tasks.{task}]\nworkers = 1\n"
        )
    config_path = tmp_path / "appsec-review.toml"
    config_path.write_text(source, encoding="utf-8")
    config = load_config(config_path)
    platform = tmp_path / "containers/tool.toml"
    platform.parent.mkdir()
    platform.write_text("supplied platform, not customer evidence", encoding="utf-8")
    runner = JobRunner(config)
    accepted = runner.run(
        Job("job_fixture", "fixture", lambda _: {}, units=(Unit("first.fail", lambda _: {}),), target_access=TargetAccess.NONE)
    )
    root = config.runtime.runs_dir / accepted["status"]["run_id"]
    current_before = resolve_current_attempt(root, "job_fixture", "default")
    assert current_before is not None and current_before.name == "attempt_0001"
    observed_log = tmp_path / "observed.json"

    def fail(unit):
        with pytest.raises(ValueError, match="supplied platform payload"):
            file_sha256(platform)
        raise IntegrityError("strict scope rejected platform payload")

    with dagster.instance_for_test() as instance:
        def observe(unit):
            run_id = unit.job.orchestration["run_id"]
            assert instance.get_run_by_id(run_id).status == dagster.DagsterRunStatus.STARTED
            paths, _ = record_step_failures(instance, config.runtime.runs_dir, None)
            assert len(paths) == 1
            assert not (config.runtime.runs_dir / "metadata/dagster-error-state" / f"{run_id}.log").exists()
            assert not (root / f"data/orchestration/dagster/{run_id}.json").exists()
            observed_log.write_text(json.dumps([str(path) for path in paths]), encoding="utf-8")
            return {"terminal_status": "SUCCEEDED"}

        def forbidden(unit):
            pytest.fail("publication ran after a failed prerequisite")

        units = (
            Unit("first.fail", fail),
            Unit("second.observe", observe),
            Unit("publish.export", forbidden, ("first.fail",)),
        )
        job = Job("job_fixture", "fixture", lambda _: {}, units=units, target_access=TargetAccess.NONE)
        graph = adapter._build_dagster_graph("wave1_review", (job,), config, JobRunner)
        result = graph.execute_in_process(
            instance=instance,
            raise_on_error=False,
            tags={"appsec/application_run_id": root.name, "appsec/restart_from_job": "job_fixture"},
        )
        assert not result.success
        observed = [Path(path) for path in json.loads(observed_log.read_bytes())]
        assert len(observed) == 1
        terminal = record_error_state(instance, result.run_id, config.runtime.runs_dir)
        receipt = root / f"data/orchestration/dagster/{result.run_id}.json"
        assert json.loads(receipt.read_bytes())["status"] == "FAILURE"
        attempt = root / "jobs/job_fixture/default/attempt_0002"
        failed = json.loads((unit_step_dir(attempt, "first.fail") / "status.json").read_bytes())
        assert failed["status"] == "FAILED"
        assert failed["error"]["message"] == "strict scope rejected platform payload"
        assert json.loads((unit_step_dir(attempt, "second.observe") / "status.json").read_bytes())["status"] == "SUCCEEDED"
        assert not (attempt / "export" / "publish").exists()
        assert json.loads((attempt / "status.json").read_bytes())["terminal_status"] == "FAILED"
        assert resolve_current_attempt(root, "job_fixture", "default") is None
        assert (current_before / "status.json").is_file()
        retained = {
            path: (path.read_bytes(), path.stat().st_mtime_ns)
            for path in (*observed, terminal, receipt)
        }
        record_step_failures(instance, config.runtime.runs_dir, json.dumps({result.run_id: None}))
        record_error_state(instance, result.run_id, config.runtime.runs_dir)
        assert retained == {path: (path.read_bytes(), path.stat().st_mtime_ns) for path in retained}
        records, _ = PipelineLog(root).read()
        current = [
            event for event in records if event.get("details", {}).get("dagster_run_id") == result.run_id
        ]
        assert sum(event["event_type"] == "GRAPH_FAILED" for event in current) == 1
        assert sum(event["event_type"] == "RUN_COMPLETED" for event in current) == 1
        assert not any(event["event_type"] == "GRAPH_SUCCEEDED" for event in current)


def test_legacy_run_error_state_does_not_backfill_terminal_artifacts(tmp_path: Path) -> None:
    import dagster
    from appsec_review.orchestration.dagster.error_state import record_error_state
    from appsec_review.runtime import JobRunner

    source = '[runtime]\nruns_dir = "runs"\ndata_dir = "data"\n' + build_capture_toml()
    source += (
        '\n[jobs.job_fixture]\nname = "fixture"\nworkers = 1\n'
        "[jobs.job_fixture.steps.first]\nworkers = 1\n"
        "[jobs.job_fixture.steps.first.tasks.fail]\nworkers = 1\n"
    )
    config_path = tmp_path / "appsec-review.toml"
    config_path.write_text(source, encoding="utf-8")
    config = load_config(config_path)
    root = config.runtime.runs_dir / "2026-10-16-0001"
    legacy_manifest = root / "data/configuration/manifest.json"
    legacy_manifest.parent.mkdir(parents=True)
    legacy_manifest.write_text('{"schema":"appsec-review/run-configuration/1"}\n', encoding="utf-8")
    (root / "data/configuration/resolved.json").write_bytes(config.resolved_json)
    units = (Unit("first.fail", lambda context: (_ for _ in ()).throw(RuntimeError("boom"))),)
    dagster_job = adapter._build_dagster_graph(
        "wave1_review",
        (Job("job_fixture", "fixture", lambda _: {}, units=units),),
        config,
        JobRunner,
    )
    with dagster.instance_for_test() as instance:
        result = dagster_job.execute_in_process(
            instance=instance,
            raise_on_error=False,
            tags={"appsec/application_run_id": root.name},
        )
        assert not result.success
        error_path = record_error_state(instance, result.run_id, config.runtime.runs_dir)
    assert error_path.is_file()
    assert not (root / f"data/orchestration/dagster/{result.run_id}.json").exists()
