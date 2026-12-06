from __future__ import annotations

import json
from pathlib import Path

import pytest

from appsec_review.config import load_config
from appsec_review.orchestration.topology import verify_completed_upstreams
from appsec_review.runtime import Job, JobRunner, TargetAccess, Unit
from appsec_review.runtime.artifacts import resolve_current_attempt
from appsec_review.runtime.launch import LaunchInputs, launch, launch_inputs, unit_order
from appsec_review.runtime.registry import builtin_registry
from tests.test_job_runtime import write_config


def _job(calls: list[str], *, fail: str | None = None) -> Job:
    def unit(name: str):
        def handler(context):
            calls.append(name)
            if name == fail:
                raise RuntimeError(f"{name} failed")
            return {"unit": name, "terminal_status": "SUCCEEDED"}
        return handler

    def pre(context, result):
        calls.append("pre")

    def post(context, result):
        calls.append("post")

    # Declared out of dependency order: the launcher must run collect.all before report.final.
    return Job("job_fixture", "fixture", lambda context: {}, input_validators=(pre,), output_validators=(post,), units=(
        Unit("report.final", unit("report"), ("collect.all",)),
        Unit("collect.all", unit("collect")),
    ))


def test_launch_claims_runs_units_in_dependency_order_and_publishes(tmp_path: Path) -> None:
    calls: list[str] = []
    runner = JobRunner(load_config(write_config(tmp_path)))
    outcome = launch(runner, _job(calls), LaunchInputs(None, "none"), run_id=None)

    assert calls == ["pre", "collect", "report", "post"]
    attempt = Path(outcome["attempt_root"])
    claim = json.loads((attempt / "claim.json").read_text(encoding="utf-8"))
    assert claim["orchestration"] == {"system": "local"}
    assert outcome["status"]["status"] == "SUCCEEDED"
    run_root = tmp_path / "runs" / outcome["status"]["run_id"]
    current = resolve_current_attempt(run_root, "job_fixture", "default")
    assert current == attempt


def test_job_runner_run_uses_the_same_lifecycle(tmp_path: Path) -> None:
    launched_calls: list[str] = []
    run_calls: list[str] = []
    runner = JobRunner(load_config(write_config(tmp_path)))
    launched = launch(runner, _job(launched_calls), LaunchInputs(None, "none"), run_id=None)
    ran = runner.run(_job(run_calls), run_id=launched["status"]["run_id"])

    assert run_calls == launched_calls
    assert (Path(ran["attempt_root"]) / "claim.json").is_file()
    assert dict(ran["result"]["outputs"]) == dict(launched["result"]["outputs"])
    assert ran["result"]["status"] == launched["result"]["status"]


def test_a_failed_unit_marks_the_attempt_failed(tmp_path: Path) -> None:
    calls: list[str] = []
    runner = JobRunner(load_config(write_config(tmp_path)))
    with pytest.raises(RuntimeError, match="report failed"):
        launch(runner, _job(calls, fail="report"), LaunchInputs(None, "none"), run_id=None)

    attempt = next((tmp_path / "runs").glob("*/jobs/job_fixture/default/attempt_0001"))
    assert json.loads((attempt / "status.json").read_text(encoding="utf-8"))["terminal_status"] == "FAILED"
    assert not (attempt.parent / "current").exists()


def test_a_standalone_launch_writes_the_run_metrics_summary_once_after_its_attempt(
        tmp_path: Path, monkeypatch) -> None:
    import appsec_review.observability as observability

    real, written = observability.write_run_metrics, []
    monkeypatch.setattr(observability, "write_run_metrics",
                        lambda root: written.append(root.name) or real(root))
    runner = JobRunner(load_config(write_config(tmp_path)))
    outcome = launch(runner, _job([]), LaunchInputs(None, "none"), run_id=None)
    run_id = outcome["status"]["run_id"]
    summary = tmp_path / "runs" / run_id / "data/telemetry/summary.json"
    assert written == [run_id]
    assert json.loads(summary.read_text(encoding="utf-8"))["event_counts"]["JOB_SUCCEEDED"] == 1

    with pytest.raises(RuntimeError, match="report failed"):
        launch(runner, _job([], fail="report"), LaunchInputs(None, "none"), run_id=run_id, force=True)
    assert written == [run_id, run_id]
    assert json.loads(summary.read_text(encoding="utf-8"))["event_counts"]["JOB_FAILED"] == 1


def test_unit_order_rejects_cycles_and_unknown_dependencies() -> None:
    handler = lambda context: {}  # noqa: E731
    cyclic = Job("job_fixture", "fixture", handler, units=(
        Unit("a.one", handler, ("b.two",)), Unit("b.two", handler, ("a.one",))))
    with pytest.raises(ValueError, match="cycle"):
        unit_order(cyclic)
    dangling = Job("job_fixture", "fixture", handler, units=(Unit("a.one", handler, ("z.none",)),))
    with pytest.raises(ValueError, match="unknown dependency"):
        unit_order(dangling)


def test_launch_inputs_give_a_target_only_to_target_reading_jobs(tmp_path: Path) -> None:
    handler = lambda context: {}  # noqa: E731
    target = tmp_path / "target"
    target.mkdir()
    (target / "main.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")
    gate = launch_inputs(
        Job("job_model_connectivity", "gate", handler, target_access=TargetAccess.NONE),
        target=target,
    )
    reader = launch_inputs(
        Job("job_target_catalog", "catalog", handler, target_access=TargetAccess.CHECKOUT),
        target=target,
    )

    assert (gate.target_root, gate.source_fingerprint) == (None, "none")
    assert reader.target_root == target.resolve()
    assert reader.source_fingerprint not in {"", "none"}


def test_every_registered_job_outside_the_target_set_is_named() -> None:
    registry = builtin_registry()
    non_checkout = {
        job_id
        for job_id in registry.job_ids()
        if registry.build(job_id).target_access is not TargetAccess.CHECKOUT
    }
    assert non_checkout >= {
        "job_model_connectivity", "job_image_pin_verification", "job_target_acquisition",
        "job_third_party_data_sync", "job_inference_security_review", "job_final_publication_gate",
        "job_poc_generation", "job_final_report_publication", "job_openvex_export",
        "job_remediation_planning", "job_remediation_validation", "job_dossier_publication",
    }


def test_accepted_upstream_handoffs_requires_and_verifies_each_pointer(tmp_path: Path) -> None:
    runner = JobRunner(load_config(write_config(tmp_path)))
    outcome = launch(runner, _job([]), LaunchInputs(None, "none"), run_id=None)
    run_root = tmp_path / "runs" / outcome["status"]["run_id"]

    assert verify_completed_upstreams(run_root, ["job_fixture"]) == {"job_fixture": "default:attempt_0001"}
    with pytest.raises(ValueError, match="no completed current/"):
        verify_completed_upstreams(run_root, ["job_missing"])
