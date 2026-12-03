from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
from subprocess import TimeoutExpired

import pytest

from appsec_review.observability.costs import account_calls
from appsec_review.observability.diagnostics import execution_category, execution_summary
from appsec_review.observability.dispatch_evidence import load_verifier_manifest
from appsec_review.observability.events import EventCursor, PipelineLog
from appsec_review.observability.operator import OperatorFollower
from appsec_review.observability.otlp import BoundedOTLP
from appsec_review.observability.telemetry import aggregate_run_metrics, emit_model_event


def emit(log, kind, **details):
    return log.write(kind, run_id=log.path.parents[2].name, job_id="job", attempt_id="attempt-1",
                     details=details)


def dispatch(root, status="STARTED", identity="dispatch-1"):
    return {"runId": identity, "status": status, "startTime": 1,
            "tags": [{"key": "appsec/application_run_id", "value": root.name}], "stepStats": []}


def test_cursor_pages_restart_torn_tail_and_replacement(tmp_path, monkeypatch):
    log = PipelineLog(tmp_path)
    for number in range(10):
        emit(log, "TEST", number=number)
    monkeypatch.setattr(Path, "read_bytes", lambda *_: pytest.fail("full-log read is forbidden"))
    page = log.follow(max_records=3)
    assert len(page.records) == 3 and page.status == "backlog"
    cursor = EventCursor(**json.loads(json.dumps(asdict(page.cursor))))
    second = log.follow(cursor, max_records=10)
    assert [row["sequence"] for row in second.records] == list(range(4, 11))
    with log.path.open("ab") as stream:
        stream.write(b'{"sequence":11')
    torn = log.follow(second.cursor)
    assert torn.status == "torn_tail" and torn.cursor == second.cursor
    emit(log, "RECOVERED")
    assert log.follow(torn.cursor).records[0]["sequence"] == 11
    log.path.unlink()
    emit(log, "NEW")
    replaced = log.follow(second.cursor)
    assert replaced.reset_reason == "log_replaced_or_truncated"
    assert replaced.records[0]["sequence"] == 1


def test_complete_corruption_and_invalid_cursor_are_not_skipped(tmp_path):
    log = PipelineLog(tmp_path)
    emit(log, "OK")
    with log.path.open("ab") as stream:
        stream.write(b"broken\n")
    with pytest.raises(ValueError, match="malformed complete"):
        log.follow()
    with pytest.raises(ValueError, match="cursor"):
        log.follow(EventCursor(offset=10))


def test_unknown_schema_and_wrong_run_fail_explicitly(tmp_path):
    log = PipelineLog(tmp_path)
    event = emit(log, "OK")
    event["schema"] = "future/99"
    log.path.write_text(json.dumps(event) + "\n")
    with pytest.raises(ValueError, match="unsupported"):
        OperatorFollower(tmp_path).poll()
    event["schema"] = "appsec-review/telemetry-event/1"
    event["run_id"] = "another"
    log.path.write_text(json.dumps(event) + "\n")
    with pytest.raises(ValueError, match="provenance"):
        OperatorFollower(tmp_path).poll()


def test_live_long_operation_is_not_dead_without_heartbeat(tmp_path):
    log = PipelineLog(tmp_path)
    start = emit(log, "JOB_STARTED")
    now = datetime.fromisoformat(start["timestamp"]) + timedelta(days=2)
    follower = OperatorFollower(tmp_path)
    follower.poll()
    report = follower.snapshot(now=now, dispatches=[dispatch(tmp_path)])
    assert report["liveness"] == "active"
    assert report["alerts"][0]["category"] == "progress_unconfirmed"
    assert follower.snapshot(now=now, dispatches=[dispatch(tmp_path)])["alerts"] == []
    assert follower.snapshot(now=now)["liveness"] == "unknown"
    assert report["analysis_completeness"] == "unknown"


def test_coalescing_is_incremental_and_capacity_never_loses_critical_records(tmp_path):
    log = PipelineLog(tmp_path)
    follower = OperatorFollower(tmp_path, capacity=2)
    emit(log, "JOB_STARTED")
    for number in range(20):
        emit(log, "OPERATION_PROGRESS", span_id="span", progress_sequence=number)
    assert follower.poll() == "caught_up"
    assert len(follower.records) == 2
    assert follower.counts["OPERATION_PROGRESS"] == 20
    before = follower.cursor
    emit(log, "JOB_SUCCEEDED")
    assert follower.poll() == "capacity_reached"
    assert follower.cursor == before
    assert log.follow(before).records[0]["event_type"] == "JOB_SUCCEEDED"


def test_multiple_attempts_dispatches_reused_gaps_and_conflicting_completion(tmp_path):
    log = PipelineLog(tmp_path)
    emit(log, "RUN_STARTED")
    emit(log, "JOB_STARTED")
    emit(log, "JOB_FAILED", terminal_status="FAILED")
    log.write("JOB_STARTED", run_id=tmp_path.name, job_id="job", attempt_id="attempt-2")
    log.write("JOB_COMPLETED_WITH_GAPS", run_id=tmp_path.name, job_id="job", attempt_id="attempt-2")
    emit(log, "TASK_REUSED", completion_status="COMPLETED_WITH_GAPS", gap_count=1,
         metrics_receipt={"path": "do-not-print-secret-path", "sha256": "a" * 64})
    emit(log, "RUN_COMPLETED", completion_status="SUCCEEDED")
    follower = OperatorFollower(tmp_path)
    follower.poll()
    report = follower.snapshot(dispatches=[dispatch(tmp_path, "FAILURE"), dispatch(tmp_path, identity="dispatch-2")])
    assert report["liveness"] == "conflicting_evidence"
    assert len(report["dispatches"]) == 2
    assert report["jobs"][0]["retry_attempts_observed"] == 1
    assert report["analysis_completeness"] == "declared_gaps"
    assert any(gap["reused"] for gap in report["gaps"])
    assert "do-not-print" not in json.dumps(report)
    emit(log, "GRAPH_FAILED", completion_status="FAILED")
    follower.poll()
    assert follower.snapshot()["operational_status"] == "CONFLICT"


@pytest.mark.parametrize(("details", "category"), [
    ({"error_class": "TimeoutExpired", "terminal_status": "FAILED"}, "timeout"),
    ({"timed_out": True, "exit_code": -9}, "timeout"),
    ({"oom_killed": True, "exit_code": -9}, "oom"),
    ({"exit_code": -9}, "exit_failure"),
    ({"terminal_status": "CANCELED"}, "cancelled"),
    ({"exit_code": 0}, "success"), ({}, "unknown"),
])
def test_execution_classification_does_not_guess_oom(details, category):
    assert execution_category(details) == category
    summary = execution_summary({**details, "stderr": "private stderr", "prompt": "private prompt",
                                 "stderr_sha256": "b" * 64})
    assert "private" not in json.dumps(summary)
    assert summary["diagnostics"]["stderr"]["sha256"] == "b" * 64


def model_event(log, invocation, **details):
    return emit(log, "MODEL_CALL_COMPLETED", model_invocation_id=invocation, provider="p", model="m",
                input_tokens=100, output_tokens=20, cache_tokens=10, **details)


def test_cost_provenance_unknowns_replays_duplicates_and_shared_allocations(tmp_path):
    log = PipelineLog(tmp_path)
    events = [
        model_event(log, "actual", provider_charge={"source": "provider_reported", "amount": "0.25", "currency": "USD"}),
        model_event(log, "estimated"),
        model_event(log, "subscription", billing_mode="subscription"),
        model_event(log, "replay", execution_mode="replay"),
    ]
    events.append(events[0])
    prices = {"schema": "appsec-review/api-prices/1", "version": "fixture-v1", "rates": {
        "p/m": {"input_per_million": "1", "output_per_million": "2", "cache_per_million": "0.5",
                "currency": "USD", "cache_semantics": "included_in_input"}}}
    key = f"{tmp_path.name}/job/attempt-1/actual"
    report = account_calls(events, prices=prices, finding_links={key: ["f1", "f2", "f1"]})
    assert report["run"]["known_amounts"] == {"api_estimate/USD": "0.000135", "provider_reported/USD": "0.25"}
    assert report["run"]["status"] == "partial"
    assert report["duplicate_records"] == 1
    assert report["finding_allocations"][0]["share_denominator"] == 2
    assert report["finding_allocations"][0]["total_amount"] == "0.25"
    assert report["run"]["usage"]["input_tokens"] == 300
    assert account_calls(events)["calls"][1]["provenance"] == "unknown"


def test_missing_usage_legacy_identity_and_conflicts_are_not_zero(tmp_path):
    log = PipelineLog(tmp_path)
    events = [emit(log, "MODEL_CALL_STARTED", model_invocation_id="missing"),
              emit(log, "MODEL_CALL_COMPLETED", invocation_id="legacy", input_tokens=None,
                   output_tokens=3, cache_tokens=None),
              model_event(log, "conflict", provider_charge={"source": "provider_reported", "amount": 1, "currency": "USD"}),
              model_event(log, "conflict", provider_charge={"source": "provider_reported", "amount": 2, "currency": "USD"})]
    report = account_calls(events)
    assert report["run"]["usage"]["input_tokens"] is None
    assert len(report["calls"]) == 3 and len(report["conflicting_calls"]) == 1
    metrics = aggregate_run_metrics(tmp_path)
    assert any(row["invocation_id"] == "legacy" for row in metrics["model_invocations"])
    assert metrics["cost_provenance"]["run"]["status"] == "partial"
    assert metrics["cost_provenance"]["conflicting_calls"]
    assert metrics["cost_provenance"]["run"]["known_amounts"] == {}


def test_timeout_expired_telemetry_is_reported_and_rethrown(tmp_path):
    from appsec_review.inference.request import ReviewModelRequest
    from appsec_review.observability.model_calls import call_model

    request = ReviewModelRequest(schema="fixture", role="role", persona="persona", stack_profile="stack",
                                 guidance_bundle_sha256="a" * 64, guidance_text="",
                                 task_input={}, transcript=(), provider="p", model="m", reasoning="high",
                                 max_input_tokens=100, max_output_tokens=100)
    def timeout(*args, **kwargs):
        raise TimeoutExpired("private command", 1, stderr=b"private diagnostic")
    with pytest.raises(TimeoutExpired):
        call_model(timeout, request, timeout_seconds=1, run_root=tmp_path, run_id=tmp_path.name,
                   job_id="job", attempt_id="a", step_id="step", task_id="task")
    events, _ = PipelineLog(tmp_path).read()
    assert events[-1]["details"]["terminal_status"] == "TIMED_OUT"
    assert "private" not in json.dumps(events)


def test_otlp_redacts_and_preserves_queue_on_failure_and_backpressure(tmp_path):
    event = emit(PipelineLog(tmp_path), "PROMPT_SECRET", prompt="private", stderr_text="private")
    failures = []
    def unavailable(batch):
        failures.append(batch)
        raise OSError("private collector details")
    exporter = BoundedOTLP(unavailable, capacity=1, batch_size=1)
    assert exporter.offer(event) == "disabled"
    exporter.enabled = True
    assert exporter.offer(event) == "queued"
    assert exporter.offer(event) == "backpressure_retry_same_event"
    result = exporter.flush()
    assert result["status"] == "export_failed" and result["pending"] == 1
    assert "private" not in json.dumps(result) + json.dumps(failures)
    exported = []
    exporter.exporter = exported.append
    assert exporter.flush()["pending"] == 0
    assert exported[0] == failures[0]


def _native_report():
    script = Path(__file__).parents[1] / "deploy/dagster/bin/run_report.py"
    spec = importlib.util.spec_from_file_location("ops_run_report", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.build_report


def test_legacy_run_report_preserves_keys_and_does_not_mark_age_as_dead(tmp_path):
    run = tmp_path / "runs/2026-11-06-0001"
    run.mkdir(parents=True)
    emit(PipelineLog(run), "JOB_STARTED")
    report = _native_report()(tmp_path, [dispatch(run)], now=datetime.now(timezone.utc))
    assert report["schema"] == "appsec-review/operator-performance-report/1"
    assert len(report["dagster"]["genuinelyRunning"]) == 1
    assert report["dagster"]["stale"] == []
    assert report["operator"]["runs"][0]["liveness"] == "active"


def test_checkpoint_restart_preserves_cursor_counts_and_alert_deduplication(tmp_path, monkeypatch):
    log = PipelineLog(tmp_path)
    event = emit(log, "JOB_STARTED")
    now = datetime.fromisoformat(event["timestamp"]) + timedelta(days=1)
    first = OperatorFollower(tmp_path)
    first.poll()
    assert first.snapshot(now=now, dispatches=[dispatch(tmp_path)])["alerts"]
    checkpoint = tmp_path / "checkpoint.json"
    first.save_checkpoint(checkpoint)
    restored = OperatorFollower(tmp_path)
    restored.restore_checkpoint(checkpoint)
    monkeypatch.setattr(Path, "read_bytes", lambda *_: pytest.fail("must follow, not replay full log"))
    restored.poll()
    assert restored.counts == first.counts and restored.cursor == first.cursor
    assert restored.snapshot(now=now, dispatches=[dispatch(tmp_path)])["alerts"] == []


def test_cleanup_alerts_need_terminal_evidence_and_are_deduplicated(tmp_path):
    log = PipelineLog(tmp_path)
    event = emit(log, "RESOURCE_ADMITTED", resource_lease_id="lease")
    now = datetime.fromisoformat(event["timestamp"]) + timedelta(days=1)
    follower = OperatorFollower(tmp_path)
    follower.poll()
    assert follower.snapshot(now=now)["alerts"] == []
    emit(log, "RUN_COMPLETED", completion_status="SUCCEEDED")
    follower.poll()
    assert follower.snapshot(now=now)["alerts"][0]["category"] == "cleanup_unconfirmed"
    emit(log, "RESOURCE_RELEASED", resource_lease_id="lease")
    follower.poll()
    assert follower.snapshot(now=now)["resources"][0]["cleanup"] == "confirmed"


def test_hash_bound_receipts_are_read_via_existing_verifier_and_redacted(tmp_path):
    from appsec_review.observability.diagnostics import read_execution_receipt
    from appsec_review.storage import atomic_json
    from appsec_review.storage.verify import run_artifact
    receipt = tmp_path / "data/execution.json"
    atomic_json(receipt, {"schema": "appsec-review/container-execution/1", "exit_code": -9,
                         "oom_killed": True, "stderr": "private", "stderr_sha256": "e" * 64})
    identity = run_artifact(tmp_path, receipt)
    emit(PipelineLog(tmp_path), "TOOL_INVOCATION_COMPLETED", execution_receipt=identity)
    follower = OperatorFollower(tmp_path)
    follower.poll()
    report = follower.snapshot()
    assert report["execution_receipts"][0]["category"] == "oom"
    assert "private" not in json.dumps(report)
    receipt.write_text("{}")
    with pytest.raises(ValueError):
        read_execution_receipt(tmp_path, identity)


def test_writer_and_aggregator_overhead_is_visible_in_existing_spans(tmp_path):
    from appsec_review.observability.events import EventLog
    from appsec_review.observability.spans import operation_span
    log = PipelineLog(tmp_path)
    local = EventLog(tmp_path / "local.jsonl", pipeline=log, base={"run_id": tmp_path.name})
    with operation_span(local, "fixture") as span:
        emit(log, "DURABLE_LIFECYCLE")
        aggregate_run_metrics(tmp_path)
    phases = span.phase_view()
    assert {"telemetry.lock_wait", "telemetry.aggregate"} <= phases.keys() and "telemetry.fsync" not in phases
    with operation_span(local, "failure") as span:      # errors, failures and stops still fsync (T-5027)
        log.write("FIXTURE_FAILED", run_id=tmp_path.name, level="ERROR")
    assert {"telemetry.lock_wait", "telemetry.fsync"} <= span.phase_view().keys()


def test_oversized_critical_events_fail_and_only_progress_can_be_sampled(tmp_path):
    log = PipelineLog(tmp_path)
    oversized = {f"field-{index}": "x" * 8192 for index in range(20)}
    with pytest.raises(ValueError, match="critical"):
        emit(log, "JOB_COMPLETED", **oversized)
    record = emit(log, "OPERATION_PROGRESS", span_id="span", progress_sequence=1, **oversized)
    assert record["details"]["truncated"] is True
    assert record["details"]["span_id"] == "span"
    assert record["sequence"] == 1


def test_bounded_byte_pages_and_empty_unknown_liveness(tmp_path):
    log = PipelineLog(tmp_path)
    for number in range(20):
        emit(log, "PAD", padding="x" * 8192, number=number)
    page = log.follow(max_bytes=65536)
    assert page.bytes_read <= 65536 and page.status == "backlog"
    assert 0 < len(page.records) < 20
    follower = OperatorFollower(tmp_path / "absent")
    assert follower.poll() == "missing"
    report = follower.snapshot()
    assert report["liveness"] == report["analysis_completeness"] == "unknown"


def test_raw_stderr_source_and_credentials_do_not_enter_central_details(tmp_path):
    log = PipelineLog(tmp_path)
    emit(log, "ERROR", stderr="private stderr", stdout="private stdout", error="private stack",
         source_text="private source", api_key="private key",
         receipt={"path": "data/a", "sha256": "a" * 64})
    assert "private" not in log.path.read_text()


def test_unsupported_and_incomplete_lifecycles_are_not_success(tmp_path):
    log = PipelineLog(tmp_path)
    emit(log, "JOB_STARTED")
    emit(log, "RUN_COMPLETED", completion_status="SUCCEEDED")
    follower = OperatorFollower(tmp_path)
    follower.poll()
    report = follower.snapshot()
    assert report["operational_status"] == "UNKNOWN"
    assert report["lifecycle_gaps"][0]["reason"] == "missing_job_terminal"
    emit(log, "RUN_STARTED")
    emit(log, "RUN_COMPLETED", completion_status="future-status")
    follower.poll()
    report = follower.snapshot()
    assert report["operational_status"] == report["analysis_completeness"].upper() == "UNKNOWN"
    assert report["lifecycle_gaps"][0]["reason"] == "unsupported_run_completion_status"


def test_conflicting_model_status_with_equal_usage_does_not_estimate_cost(tmp_path):
    log = PipelineLog(tmp_path)
    events = [model_event(log, "same", terminal_status="SUCCEEDED"),
              model_event(log, "same", terminal_status="FAILED")]
    result = account_calls(events)
    assert result["calls"][0]["reason"] == "conflicting_call_records"
    assert result["run"]["usage"]["input_tokens"] is None


def test_step_and_task_attempts_remain_correlated(tmp_path):
    log = PipelineLog(tmp_path)
    for attempt in ("a1", "a2"):
        for task in ("t1", "t2"):
            log.write("TASK_STARTED", run_id=tmp_path.name, job_id="job", attempt_id=attempt,
                      step_id="step", task_id=task)
    log.write("TASK_COMPLETED", run_id=tmp_path.name, job_id="job", attempt_id="a1", step_id="step", task_id="t1")
    follower = OperatorFollower(tmp_path)
    follower.poll()
    units = follower.snapshot()["units"]
    assert len(units) == 4
    assert [unit["reported_status"] for unit in units] == ["COMPLETED", "RUNNING", "RUNNING", "RUNNING"]


def test_legacy_job_reuse_preserves_unknown_completeness_and_handoff_identity(tmp_path):
    log = PipelineLog(tmp_path)
    emit(log, "JOB_REUSED", handoff_sha256="a" * 64)
    emit(log, "JOB_SUCCEEDED")
    emit(log, "RUN_COMPLETED", completion_status="SUCCEEDED")
    follower = OperatorFollower(tmp_path)
    follower.poll()
    report = follower.snapshot()
    assert report["operational_status"] == "SUCCEEDED"
    assert report["analysis_completeness"] == "unknown"
    assert report["reuse_gaps"][0]["reason"] == "reuse_completion_unavailable"
    assert report["reusable_evidence"][0]["sha256"] == "a" * 64


PARENT = "00000000-0000-4000-8000-000000000001"
CHILD = "00000000-0000-4000-8000-000000000002"


def _published_attempt(root, job, origin, *, attempt="attempt_0001", gap=False):
    from appsec_review.interchange import ATTEMPT_STATUS_SCHEMA, producer_gap
    from appsec_review.runtime.repair import PUBLICATION_PROTOCOL
    from appsec_review.storage import atomic_json, file_sha256
    from tests.handoff_fixture import write_fixture_handoff

    base = root / "data" / "jobs" / job / "attempts" / attempt
    status = "COMPLETED_WITH_GAPS" if gap else "SUCCEEDED"
    gaps = [producer_gap("input_unavailable", "synthetic missing unit")] if gap else []
    handoff = write_fixture_handoff(root, base / "handoff.json", {
        "job_id": job, "attempt_id": attempt, "completion_status": status,
        "outputs": {"scan.collect": {"terminal_status": status, "gaps": gaps}}})
    atomic_json(base / "status.json", {"schema": ATTEMPT_STATUS_SCHEMA, "run_id": root.name, "job_id": job,
                "attempt_id": attempt, "status": status, "orchestration": {"system": "dagster", "run_id": origin}})
    pins = {f"{name}_sha256": file_sha256(base / f"{name}.json") for name in ("handoff", "status", "outcomes")}
    atomic_json(base / "published.json", {"schema": PUBLICATION_PROTOCOL, "handoff_sha256": pins["handoff_sha256"],
                                          "status_sha256": pins["status_sha256"]})
    atomic_json(base.parents[1] / "latest.json", {"schema": "appsec-review/latest-handoff/1", "attempt_id": attempt,
                "handoff_path": handoff.relative_to(root).as_posix(), "handoff_sha256": pins["handoff_sha256"]})
    return {"job_id": job, "attempt_id": attempt, **pins, "report_path": f"private/{job}.md"}


def _completion(root, records, completion):
    from appsec_review.storage import atomic_json
    atomic_json(root / "data" / "orchestration" / "dagster" / f"{CHILD}.json", {
        "schema": "appsec-review/orchestration-receipt/1", "application_run_id": root.name,
        "orchestrator": {"system": "dagster", "run_id": CHILD}, "status": "SUCCEEDED", "completion_status": completion,
        "decisions": [{"job_id": rec["job_id"], "action": "execute"} for rec in records],
        "handoff_sha256": {rec["job_id"]: rec["handoff_sha256"] for rec in records}})


def _audit(path, root, rows, dispatch_id=CHILD):
    from appsec_review.storage import atomic_json
    atomic_json(path, {"schema": "appsec-review/verifier-manifest/1", "application_run_id": root.name,
                       "dagster_run_id": dispatch_id, "jobs": rows, "counts": {"PASS": 99}})
    return load_verifier_manifest(path)


def test_native_success_with_a_coverage_gap_does_not_supply_an_audit(tmp_path):
    root = tmp_path / "runs" / "2026-01-01-0001"
    record = _published_attempt(root, "job_fixture", CHILD, gap=True)
    _completion(root, [record], "COMPLETED_WITH_GAPS")
    native = dispatch(root, "SUCCESS", CHILD)
    native["tags"].append({"key": "appsec/job_unknown/attempt", "value": "attempt_0001"})
    log = PipelineLog(root)
    emit(log, "JOB_STARTED")
    log.path.write_bytes(b"broken\n")
    report = _native_report()(tmp_path, [native], now=datetime.now(timezone.utc))
    assert f"run_events_unavailable:{root.name}" in report["operator"]["gaps"]
    evidence = report["operator"]["runs"][0]["dispatches"][0]
    assert evidence["status"] == "SUCCESS"
    assert evidence["evidence"]["application_completion"] == "COMPLETED_WITH_GAPS"
    job, missing = evidence["evidence"]["jobs"]
    assert evidence["evidence"]["jobs_with_bound_coverage"] == 1 and evidence["evidence"]["identified_jobs"] == 2
    assert missing["producer_coverage"] is missing["verifier_verdict"] is None
    assert (job["work_origin"], job["producer_coverage"]["disposition"]) == ("executed", "partial")
    assert job["producer_coverage"]["gaps_by_code"] == {"input_unavailable": 1}
    assert job["verifier_verdict"] is evidence["evidence"]["verifier_verdict_counts"] is None
    assert "verifier_manifest_not_supplied" in evidence["evidence"]["gaps"]


def test_delta_restart_keeps_retained_and_fresh_evidence_and_audits_separate(tmp_path):
    root = tmp_path / "runs" / "2026-01-01-0002"
    retained = _published_attempt(root, "job_fixture", PARENT, gap=True)
    fresh = _published_attempt(root, "job_target_catalog", CHILD)
    _completion(root, [retained, fresh], "COMPLETED_WITH_GAPS")
    log = PipelineLog(root)

    def event(kind, owner, **details):
        log.write(kind, run_id=root.name, orchestrator="dagster", details={"dagster_run_id": owner, **details})

    event("RUN_STARTED", PARENT)
    event("RUN_COMPLETED", PARENT, completion_status="FAILED")
    event("RUN_GRAPH_SNAPSHOT", CHILD)
    event("RUN_COMPLETED", CHILD, completion_status="COMPLETED_WITH_GAPS")
    event("RUN_COMPLETED", PARENT, completion_status="FAILED")  # late parent terminal
    newer = _published_attempt(root, "job_fixture", CHILD, attempt="attempt_0002")
    native = dispatch(root, "SUCCESS", CHILD)
    native["tags"].append({"key": "appsec/job_target_catalog/attempt", "value": fresh["attempt_id"]})
    follower = OperatorFollower(root)
    follower.poll()
    audit = _audit(tmp_path / "manifest.json", root, [{**retained, "verdict": "BLOCKED"}, {**fresh, "verdict": "PASS"}])
    snapshot = follower.snapshot(dispatches=[native], verifier_manifest=audit)
    assert snapshot["operational_dispatch_id"] == CHILD and snapshot["operational_status"] == "COMPLETED_WITH_GAPS"
    evidence = snapshot["dispatches"][0]["evidence"]
    old, new = evidence["jobs"]
    assert (old["work_origin"], old["producer_dispatch_id"], old["handoff_sha256"]) == (
        "retained_or_reused", PARENT, retained["handoff_sha256"])
    assert (new["work_origin"], new["producer_dispatch_id"], new["handoff_sha256"]) == ("executed", CHILD, fresh["handoff_sha256"])
    assert old["producer_coverage"]["gap_count"] == 1 and new["producer_coverage"]["gap_count"] == 0
    assert evidence["verifier_verdict_counts"] == {"BLOCKED": 1, "PASS": 1}
    assert evidence["verifier_manifest_sha256"] == audit.sha256 and "private/" not in json.dumps(evidence)
    stale = _audit(tmp_path / "stale.json", root, [{**newer, "verdict": "PASS"}, {**fresh, "verdict": "FAIL"}])
    evidence = follower.snapshot(dispatches=[native], verifier_manifest=stale)["dispatches"][0]["evidence"]
    assert evidence["jobs"][0]["verifier_verdict"] is None and evidence["verifier_verdict_counts"] == {"FAIL": 1}
    foreign = _audit(tmp_path / "parent.json", root, [{**retained, "verdict": "PASS"}], PARENT)
    evidence = follower.snapshot(dispatches=[native], verifier_manifest=foreign)["dispatches"][0]["evidence"]
    assert "verifier_manifest_scope_mismatch" in evidence["gaps"] and evidence["verifier_verdict_counts"] is None


@pytest.mark.parametrize("damage", ["handoff_sha256", "outcomes_sha256", "status_sha256", "committed_bytes"])
def test_verdict_requires_all_three_publication_pins_and_preserves_unknown_origin(tmp_path, damage):
    root = tmp_path / "runs" / "2026-01-01-0003"
    record = _published_attempt(root, "job_fixture", CHILD if damage == "committed_bytes" else None)
    _completion(root, [record], "SUCCEEDED")
    checked = {**record, "verdict": "PASS"}
    if damage == "committed_bytes":
        (root / "data/jobs/job_fixture/attempts/attempt_0001/outcomes.json").write_text("{}")
    else:
        checked[damage] = "f" * 64
    audit = _audit(tmp_path / "audit.json", root, [checked])
    evidence = OperatorFollower(root).snapshot(dispatches=[dispatch(root, "SUCCESS", CHILD)],
                                               verifier_manifest=audit)["dispatches"][0]["evidence"]
    row, = evidence["jobs"]
    assert row["verifier_verdict"] is evidence["verifier_verdict_counts"] is None
    if damage == "committed_bytes":
        assert row["work_origin"] == "executed" and row["producer_coverage"] is None
        assert row["gap"] == "outcomes_unavailable_or_invalid"
    else:
        assert row["work_origin"] == "unknown" and row["producer_coverage"]["disposition"] == "complete"
        assert "verification_gap" in row


def test_checkpoint_writer_and_reader_share_the_exact_byte_bound(tmp_path, monkeypatch):
    from appsec_review.observability import operator
    emit(PipelineLog(tmp_path), "JOB_STARTED")
    follower = OperatorFollower(tmp_path)
    follower.poll()
    path = tmp_path / "checkpoint.json"
    follower.save_checkpoint(path)
    original = path.read_bytes()
    monkeypatch.setattr(operator, "MAX_CHECKPOINT_BYTES", len(original))
    follower.save_checkpoint(path)
    OperatorFollower(tmp_path).restore_checkpoint(path)
    monkeypatch.setattr(operator, "MAX_CHECKPOINT_BYTES", len(original) - 1)
    with pytest.raises(ValueError, match="exceeds bound"):
        follower.save_checkpoint(path)
    assert path.read_bytes() == original
    with pytest.raises(ValueError, match="exceeds bound"):
        OperatorFollower(tmp_path).restore_checkpoint(path)


@pytest.mark.parametrize(("kind", "category"), [
    ("JOB_CANCELED", "cancelled"), ("TASK_CANCELLED", "cancelled"),
    ("JOB_TIMED_OUT", "timeout"), ("TASK_FAILED", "failure"),
])
def test_legacy_terminal_event_names_preserve_categories_without_details(tmp_path, kind, category):
    event = emit(PipelineLog(tmp_path), kind)
    follower = OperatorFollower(tmp_path)
    follower.poll()
    assert follower.snapshot()["failures"][0]["category"] == category
    batches = []
    exporter = BoundedOTLP(batches.append, enabled=True)
    exporter.offer(event)
    assert exporter.flush()["status"] == "exported"
    assert batches[0]["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]["body"]["stringValue"] == category


@pytest.mark.parametrize(("kind", "cleanup"), [
    ("RESOURCE_RELEASED", "confirmed"), ("RESOURCE_TIMED_OUT", "not_acquired"),
])
def test_late_progress_does_not_override_authoritative_resource_outcomes(tmp_path, kind, cleanup):
    log = PipelineLog(tmp_path)
    started = emit(log, "JOB_STARTED")
    emit(log, kind, resource_lease_id="lease")
    emit(log, "OPERATION_PROGRESS", span_id="span", resource_lease_id="lease", progress_sequence=1)
    emit(log, "JOB_SUCCEEDED")
    emit(log, "RUN_COMPLETED", completion_status="SUCCEEDED")
    follower = OperatorFollower(tmp_path)
    follower.poll()
    report = follower.snapshot(now=datetime.fromisoformat(started["timestamp"]) + timedelta(days=1))
    assert report["resources"][0]["cleanup"] == cleanup
    assert report["alerts"] == []


def test_verdict_accepts_authenticated_outcomes_above_default_json_limit(tmp_path):
    from appsec_review.observability.monitor_inputs import MAX_JSON_BYTES
    from appsec_review.storage import atomic_json, file_sha256

    root = tmp_path / "runs" / "2026-01-01-0004"
    record = _published_attempt(root, "job_fixture", CHILD)
    base = root / "data" / "jobs" / "job_fixture" / "attempts" / "attempt_0001"
    outcomes_path = base / "outcomes.json"
    outcomes_doc = json.loads(outcomes_path.read_text(encoding="utf-8"))
    outcomes_doc["units"][0]["padding"] = "x" * (MAX_JSON_BYTES + 65536)
    atomic_json(outcomes_path, outcomes_doc)
    assert outcomes_path.stat().st_size > MAX_JSON_BYTES
    outcomes_sha = file_sha256(outcomes_path)
    outcomes_size = outcomes_path.stat().st_size

    handoff_path = base / "handoff.json"
    handoff_doc = json.loads(handoff_path.read_text(encoding="utf-8"))
    handoff_doc["outcomes"] = {"path": handoff_doc["outcomes"]["path"], "sha256": outcomes_sha, "size_bytes": outcomes_size}
    for item in handoff_doc["artifacts"]:
        if item["path"] == handoff_doc["outcomes"]["path"]:
            item["sha256"] = outcomes_sha
            item["size_bytes"] = outcomes_size
    atomic_json(handoff_path, handoff_doc)
    handoff_sha = file_sha256(handoff_path)

    published_doc = json.loads((base / "published.json").read_text(encoding="utf-8"))
    published_doc["handoff_sha256"] = handoff_sha
    atomic_json(base / "published.json", published_doc)
    latest_doc = json.loads((base.parents[1] / "latest.json").read_text(encoding="utf-8"))
    latest_doc["handoff_sha256"] = handoff_sha
    atomic_json(base.parents[1] / "latest.json", latest_doc)

    updated = {**record, "handoff_sha256": handoff_sha, "outcomes_sha256": outcomes_sha}
    _completion(root, [updated], "SUCCEEDED")
    audit = _audit(tmp_path / "large-audit.json", root, [{**updated, "verdict": "PASS"}])
    evidence = OperatorFollower(root).snapshot(
        dispatches=[dispatch(root, "SUCCESS", CHILD)],
        verifier_manifest=audit,
    )["dispatches"][0]["evidence"]
    row, = evidence["jobs"]
    assert row["verifier_verdict"] == "PASS"
    assert evidence["verifier_verdict_counts"] == {"PASS": 1}
    assert "gap" not in row and "verification_gap" not in row
