"""Contract tests for the telemetry report inputs and document assembly."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from appsec_review.reporting.latex import render_latex
from appsec_review.reporting.telemetry import RENDERER, load_inputs, telemetry_document

from .telemetry_fixture import JOBS, RUN_ID, T0, build_telemetry_run


def test_completed_run_inputs(tmp_path: Path) -> None:
    inputs = load_inputs(build_telemetry_run(tmp_path))
    assert inputs.run_id == RUN_ID
    assert inputs.summary_source == "summary.json" and len(inputs.summary_sha256 or "") == 64
    assert inputs.completion_status == "COMPLETED_WITH_GAPS"
    assert inputs.named_gaps == ()
    assert inputs.source_date_epoch == int(T0.timestamp()) + 1012  # the RUN_COMPLETED event
    assert [(job.job_id, job.attempt_id, job.status) for job in inputs.jobs] == [
        (JOBS[0], "a1", "SUCCEEDED"), (JOBS[1], "a1", "COMPLETED_WITH_GAPS"),
        (JOBS[2], "a1", "SUCCEEDED"), (JOBS[3], "a1", "FAILED"), (JOBS[3], "a2", "SUCCEEDED")]
    first = inputs.jobs[0]
    assert (first.start_ms, first.end_ms) == (1000, 61000)


def test_failed_and_running_runs(tmp_path: Path) -> None:
    failed = load_inputs(build_telemetry_run(tmp_path / "f", outcome="FAILED"))
    assert failed.completion_status == "FAILED"
    running = load_inputs(build_telemetry_run(tmp_path / "r", outcome="RUNNING"))
    assert running.completion_status == "UNKNOWN"
    review = next(job for job in running.jobs if job.job_id == JOBS[2])
    assert review.status == "RUNNING" and review.end_ms is None


def test_missing_summary_is_recomputed_in_memory_and_named(tmp_path: Path) -> None:
    run_dir = build_telemetry_run(tmp_path, write_summary=False)
    inputs = load_inputs(run_dir)
    assert inputs.summary_source == "recomputed" and inputs.summary_sha256 is None
    assert inputs.summary["run_id"] == RUN_ID
    assert "metrics_summary_missing" in inputs.named_gaps
    assert not (run_dir / "data" / "telemetry" / "summary.json").exists()


def test_previous_schema_summary_is_recomputed_with_triage_reduction(tmp_path: Path) -> None:
    run_dir = build_telemetry_run(tmp_path)
    summary = run_dir / "data" / "telemetry" / "summary.json"
    stale = json.dumps({"schema": "appsec-review/run-metrics/6", "run_id": RUN_ID})
    summary.write_text(stale, encoding="utf-8")
    inputs = load_inputs(run_dir)
    assert inputs.summary_source == "recomputed" and "metrics_summary_schema_mismatch" in inputs.named_gaps
    assert inputs.summary["schema"] == "appsec-review/run-metrics/7"
    triage = inputs.summary["triage_reduction"]
    # The fixture run has no accepted review handoff: a named gap, never zero reduction.
    assert triage["available"] is False and triage["leads"]["admitted"] is None
    assert triage["integrity_gap_codes"] == ["review_handoff_unavailable"]
    assert summary.read_text(encoding="utf-8") == stale


def test_mismatched_summary_and_missing_log_are_gaps(tmp_path: Path) -> None:
    run_dir = build_telemetry_run(tmp_path)
    summary = run_dir / "data" / "telemetry" / "summary.json"
    summary.write_text(json.dumps({"schema": "appsec-review/run-metrics/4", "run_id": RUN_ID}), encoding="utf-8")
    (run_dir / "data" / "logs" / "pipeline.jsonl").unlink()
    inputs = load_inputs(run_dir)
    assert inputs.summary == {} and inputs.summary_source == "unavailable"
    assert {"metrics_summary_schema_mismatch", "pipeline_event_log_missing"} <= set(inputs.named_gaps)
    assert inputs.events == () and inputs.jobs == () and inputs.completion_status == "UNKNOWN"


BAD_LINES = {
    "json": b"{broken", "utf8": b'{"a": "\xff"}', "long_integer": b'{"sequence": ' + b"9" * 5000 + b"}",
    "nesting": b"[" * 60_000, "not_an_object": b"[]", "contract": b'{"sequence": 3}',
}


@pytest.mark.parametrize("kind", sorted(BAD_LINES))
def test_a_bad_record_is_counted_and_the_rest_is_reported(tmp_path: Path, kind: str) -> None:
    run_dir = build_telemetry_run(tmp_path, write_summary=False)
    clean = load_inputs(run_dir)
    log = run_dir / "data" / "logs" / "pipeline.jsonl"
    lines = log.read_bytes().splitlines(keepends=True)
    lines[2] = BAD_LINES[kind] + b"\n"
    payload = b"".join(lines) + b'{"torn'
    log.write_bytes(payload)
    inputs = load_inputs(run_dir)
    assert inputs.named_gaps == (
        "pipeline_event_log_invalid_records_skipped:1", "pipeline_event_log_torn_tail_ignored",
        "metrics_summary_missing", "metrics_summary_recompute_failed")
    assert inputs.events_read == clean.events_read - 1 and inputs.summary_source == "unavailable"
    assert inputs.completion_status == clean.completion_status and inputs.jobs[-1] == clean.jobs[-1]
    assert inputs.events_sha256 == hashlib.sha256(payload).hexdigest()


def test_missing_records_are_a_sequence_break_and_no_usable_record_is_unreadable(tmp_path: Path) -> None:
    run_dir = build_telemetry_run(tmp_path)
    log = run_dir / "data" / "logs" / "pipeline.jsonl"
    lines = log.read_bytes().splitlines(keepends=True)
    log.write_bytes(b"".join(lines[:2] + lines[5:]))
    inputs = load_inputs(run_dir)
    assert inputs.named_gaps == ("pipeline_event_log_sequence_breaks:1",)
    assert inputs.events_read == len(lines) - 3
    log.write_bytes(b'{broken\n{"torn')
    unreadable = load_inputs(run_dir)
    assert unreadable.named_gaps == (
        "pipeline_event_log_unreadable", "pipeline_event_log_invalid_records_skipped:1",
        "pipeline_event_log_torn_tail_ignored")
    assert unreadable.events == () and unreadable.events_sha256 is None


def test_document_is_deterministic_and_renders(tmp_path: Path) -> None:
    first = telemetry_document(build_telemetry_run(tmp_path / "a"))
    second = telemetry_document(build_telemetry_run(tmp_path / "b"))
    assert first == second
    assert first.renderer == RENDERER and first.head_label == "metrics summary sha256"
    assert render_latex(first) == render_latex(second)


def test_format_helpers() -> None:
    from appsec_review.reporting.telemetry import format as fmt
    assert [fmt.duration(v) for v in (850, 4200, 1012000, 7_500_000, None, -1)] == [
        "850 ms", "4.2 s", "16m 52s", "2h 05m", "unavailable", "unavailable"]
    assert (fmt.count(7810), fmt.compact(7810), fmt.compact(950), fmt.percent(0.825889), fmt.count(True)) == (
        "7,810", "7.8k", "950", "82.6%", "unavailable")
    assert (fmt.plural(1, "gap"), fmt.plural(0, "gap"), fmt.plural(1204, "step"), fmt.plural(None, "gap"),
            fmt.plural(1, "step or task", "steps and tasks"), fmt.plural(2, "step or task", "steps and tasks")) == (
        "1 gap", "0 gaps", "1,204 steps", "unavailable", "1 step or task", "2 steps and tasks")
