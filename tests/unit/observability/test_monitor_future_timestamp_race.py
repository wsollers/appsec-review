"""Regression tests for live wall-clock observation timing during incremental monitor polls."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import time

import pytest

from appsec_review.observability import monitor as monitor_mod
from appsec_review.observability.events import PipelineLog
from appsec_review.observability.monitor import MonitorFollower, main, poll_run
from appsec_review.observability.monitor_inputs import freeze_run_graph
from appsec_review.reporting.telemetry.inputs import event_timestamp
from appsec_review.runtime.artifacts import instance_root, next_attempt_dir
from appsec_review.runtime.release import digest
from appsec_review.storage import atomic_json, canonical_json

DAGSTER = "11111111-2222-4333-8444-555555555555"


def _emit(root: Path, kind: str, job: str = "-", attempt: str = "-", **details: object) -> dict[str, object]:
    details.setdefault("dagster_run_id", DAGSTER)
    return PipelineLog(root).write(
        kind,
        run_id=root.name,
        job_id=job,
        attempt_id=attempt,
        orchestrator="dagster" if details["dagster_run_id"] else "application",
        details=details,
    )


def _configure_run(root: Path, jobs: tuple[str, ...] = ("job_a", "job_b")) -> None:
    root.mkdir(parents=True, exist_ok=True)
    config = {
        "jobs": {
            job: {"settings": {"enabled": True, "model": "fixture-model", "provider": "fixture"}}
            for job in jobs
        }
    }
    payload = canonical_json(config)
    sha = hashlib.sha256(payload).hexdigest()
    cfg_dir = root / "data/configuration"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "resolved.json").write_bytes(payload)
    atomic_json(
        cfg_dir / "manifest.json",
        {
            "schema": "appsec-review/run-configuration/2",
            "resolved_sha256": sha,
            "selection": {"profile": "fixture-profile"},
        },
    )
    release = {
        "schema": "appsec-review/implementation-release/1",
        "dependency_manifest": "a" * 64,
        "files": {},
        "jobs": {job: {"implementation": "b" * 64, "validation": "c" * 64} for job in jobs},
        "scripts_sha256": "d" * 64,
        "environment_requirements": [],
    }
    release["sha256"] = digest(release)
    release_payload = canonical_json(release)
    (cfg_dir / "release.json").write_bytes(release_payload)
    atomic_json(
        root / "data/recovery/current.json",
        {
            "schema": "appsec-review/implementation-binding/1",
            "release_sha256": release["sha256"],
            "release": {
                "path": "data/configuration/release.json",
                "sha256": hashlib.sha256(release_payload).hexdigest(),
            },
        },
    )
    _emit(root, "RUN_STARTED")
    graph_ref = freeze_run_graph(
        root,
        {job: [] for job in jobs},
        config_sha256=sha,
        dagster_run_id=DAGSTER,
        profile="fixture-profile",
        source_sha256=release["sha256"],
    )
    _emit(root, "GRAPH_STARTED", graph_reference=graph_ref)


def _append_model_call(root: Path, invocation_id: str) -> None:
    details = {
        "model_invocation_id": invocation_id,
        "provider": "fixture",
        "model": "fixture-model",
        "role": "reviewer",
        "retry_count": 0,
        "execution_mode": "inference",
    }
    _emit(root, "MODEL_CALL_STARTED", "job_a", "attempt_0001", **details)
    _emit(
        root,
        "MODEL_CALL_COMPLETED",
        "job_a",
        "attempt_0001",
        **details,
        terminal_status="SUCCEEDED",
        call_latency_ms=100,
        queue_delay_ms=5,
        duration_ms=105,
        input_tokens=50,
        output_tokens=10,
        cache_tokens=0,
        reasoning_tokens=0,
    )


def _rewrite_last_timestamp(root: Path, new_stamp: datetime) -> None:
    log = PipelineLog(root)
    records, _ = log.read()
    records[-1]["timestamp"] = new_stamp.isoformat()
    log.path.write_bytes(b"".join(canonical_json(record) for record in records))


def test_live_poll_events_appended_during_follower_poll_do_not_trigger_future_timestamp_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Events appended with live wall-clock timestamps while follower.poll() pages pipeline.jsonl
    must be <= observed_at and must not trigger a false future_event_timestamp gap."""
    run_root = tmp_path / "2026-12-15-0001"
    _configure_run(run_root)
    _emit(run_root, "JOB_STARTED", "job_a", "attempt_0001")
    for idx in range(260):
        _emit(run_root, "TASK_STARTED", "job_a", "attempt_0001", unit_id=f"unit.{idx}")

    inst_a = instance_root(run_root, "job_a", "default")
    _, attempt_dir_a = next_attempt_dir(inst_a)
    step_dir_a = attempt_dir_a / "review" / "only"
    step_dir_a.mkdir(parents=True)

    original_poll = MonitorFollower.poll
    call_index = 0

    def concurrent_writer_poll(self: MonitorFollower, **bounds: object) -> str:
        nonlocal call_index
        if self.cursor.sequence > 0:
            time.sleep(0.01)
            call_index += 1
            now_iso = datetime.now(timezone.utc).isoformat()
            atomic_json(attempt_dir_a / "claim.json", {"started_at": now_iso})
            atomic_json(step_dir_a / "status.json", {"status": "RUNNING", "started_at": now_iso})
            _append_model_call(run_root, f"live-call-{call_index}")
        return original_poll(self, **bounds)

    monkeypatch.setattr(MonitorFollower, "poll", concurrent_writer_poll)

    entry_clock = datetime.now(timezone.utc)
    exit_code = main(
        ["--runs-root", str(tmp_path), "--run-id", run_root.name, "--dagster-run-id", DAGSTER, "--json", "--save"]
    )
    first = json.loads(capsys.readouterr().out)

    last_event_ts = event_timestamp(first["coverage"]["last_event_at"])
    observed_ts = event_timestamp(first["observed_at"])
    assert last_event_ts is not None and observed_ts is not None
    assert last_event_ts > entry_clock
    assert last_event_ts <= observed_ts
    assert (observed_ts - last_event_ts).total_seconds() >= 0
    assert exit_code == 0
    assert "future_event_timestamp" not in first["gaps"]
    assert first["gaps"] == []
    assert first["coverage"]["complete"] is True
    assert first["coverage"]["last_event_age_seconds"] is not None
    assert first["coverage"]["last_event_age_seconds"] >= 0
    assert first["state"]["status"] == "ACTIVE_UNCONFIRMED"
    assert first["state"]["jobs"]["accounting_complete"] is True
    active_attempt = first["state"]["instances"]["active_attempts"][0]
    active_step = first["state"]["instances"]["active_steps"][0]
    assert event_timestamp(active_attempt["started_at"]) <= observed_ts
    assert active_attempt["elapsed_seconds"] >= 0
    assert event_timestamp(active_step["started_at"]) <= observed_ts
    assert active_step["elapsed_seconds"] >= 0

    # A second live poll while another multi-page batch arrives must keep complete coverage and compute deltas.
    calls_after_first = call_index
    for idx in range(260, 520):
        _emit(run_root, "TASK_STARTED", "job_a", "attempt_0001", unit_id=f"unit.{idx}")
    second_exit = main(
        ["--runs-root", str(tmp_path), "--run-id", run_root.name, "--dagster-run-id", DAGSTER, "--json", "--save"]
    )
    second = json.loads(capsys.readouterr().out)
    assert second_exit == 0
    assert "future_event_timestamp" not in second["gaps"]
    assert second["coverage"]["complete"] is True
    assert second["state"]["status"] == "ACTIVE_UNCONFIRMED"
    assert second["delta"]["available"] is True
    assert second["delta"]["fresh_calls"] == call_index - calls_after_first == 2


def test_live_poll_genuine_future_clock_skew_still_emits_future_event_timestamp_and_exit_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """When now is None and an event carries genuine future clock skew (+5 minutes), monitor
    must still report future_event_timestamp, mark coverage incomplete, and return exit code 2."""
    run_root = tmp_path / "skewed-live-run"
    _configure_run(run_root)
    _emit(run_root, "JOB_STARTED", "job_a", "attempt_0001")
    _rewrite_last_timestamp(run_root, datetime.now(timezone.utc) + timedelta(minutes=5))

    direct = poll_run(run_root, dagster_run_id=DAGSTER)
    assert "future_event_timestamp" in direct["gaps"]
    assert direct["coverage"]["complete"] is False
    assert direct["state"]["status"] == "UNKNOWN"

    exit_code = main(
        ["--runs-root", str(tmp_path), "--run-id", run_root.name, "--dagster-run-id", DAGSTER, "--json"]
    )
    cli_report = json.loads(capsys.readouterr().out)
    assert exit_code == 2
    assert "future_event_timestamp" in cli_report["gaps"]
    assert cli_report["coverage"]["complete"] is False
    assert cli_report["state"]["status"] == "UNKNOWN"


def test_explicit_now_100ms_before_event_still_emits_future_event_timestamp_and_exit_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """When a caller explicitly passes now=fixed_ts, monitor must treat fixed_ts as the exact
    reference clock rather than refreshing from datetime.now(timezone.utc) after polling."""
    fixed_ts = datetime(2026, 12, 15, 18, 8, 14, 597533, tzinfo=timezone.utc)
    run_root = tmp_path / "explicit-clock-run"
    _configure_run(run_root)
    _emit(run_root, "JOB_STARTED", "job_a", "attempt_0001")

    records, _ = PipelineLog(run_root).read()
    records[0]["timestamp"] = (fixed_ts - timedelta(seconds=2)).isoformat()
    records[1]["timestamp"] = (fixed_ts - timedelta(seconds=1)).isoformat()
    records[2]["timestamp"] = (fixed_ts + timedelta(milliseconds=100)).isoformat()
    PipelineLog(run_root).path.write_bytes(b"".join(canonical_json(record) for record in records))

    report = poll_run(run_root, dagster_run_id=DAGSTER, now=fixed_ts)
    assert report["observed_at"] == fixed_ts.isoformat()
    assert "future_event_timestamp" in report["gaps"]
    assert report["coverage"]["complete"] is False
    assert report["state"]["status"] == "UNKNOWN"

    at_boundary = poll_run(run_root, dagster_run_id=DAGSTER, now=fixed_ts + timedelta(milliseconds=100))
    assert "future_event_timestamp" not in at_boundary["gaps"]
    assert at_boundary["coverage"]["complete"] is True
    assert at_boundary["coverage"]["last_event_age_seconds"] == 0
    assert at_boundary["state"]["status"] == "ACTIVE_UNCONFIRMED"

    with pytest.raises(ValueError, match="timezone aware"):
        poll_run(run_root, now=datetime(2026, 12, 15, 18, 8, 14))

    real_poll_run = monitor_mod.poll_run
    monkeypatch.setattr(
        monitor_mod,
        "poll_run",
        lambda root, **kwargs: real_poll_run(root, now=fixed_ts, **kwargs),
    )
    exit_code = main(
        ["--runs-root", str(tmp_path), "--run-id", run_root.name, "--dagster-run-id", DAGSTER, "--json"]
    )
    cli_report = json.loads(capsys.readouterr().out)
    assert exit_code == 2
    assert "future_event_timestamp" in cli_report["gaps"]
