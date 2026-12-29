"""Contract tests for the telemetry report inputs and document assembly."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from appsec_review.reporting.latex import render_latex
from appsec_review.reporting.telemetry import RENDERER, load_inputs, telemetry_document
from appsec_review.reporting.telemetry.inputs import _read_log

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


def _records(run_dir: Path) -> tuple[Path, list[dict]]:
    log = run_dir / "data" / "logs" / "pipeline.jsonl"
    return log, [json.loads(line) for line in log.read_bytes().splitlines()]


def _write(log: Path, records: list[dict | None]) -> None:
    """Write the records with ``None`` as a damaged line; sequence numbers are the given ones."""
    log.write_bytes(b"".join(b"{broken\n" if record is None else json.dumps(record).encode() + b"\n"
                             for record in records))


SECOND_ATTEMPT = {  # after the readable end of the first one
    "damaged end": ((None,), "UNKNOWN"),
    "damaged end, then other records": ((None, "GRAPH_NOTE"), "UNKNOWN"),
    "damaged end, then an end without a status": ((None, "RUN_COMPLETED"), "UNKNOWN"),
    "damaged record, then its end": ((None, "GRAPH_FAILED"), "FAILED"),
    "lost end, then other records": (("LOST", "GRAPH_NOTE"), "UNKNOWN"),
    "lost record, then its end": (("LOST", "GRAPH_FAILED"), "FAILED"),
    "nothing damaged": (("GRAPH_NOTE",), "COMPLETED_WITH_GAPS"),
}


@pytest.mark.parametrize("case", sorted(SECOND_ATTEMPT))
def test_a_run_end_is_unknown_when_records_after_it_are_missing(tmp_path: Path, case: str) -> None:
    tail, expected = SECOND_ATTEMPT[case]
    log, records = _records(build_telemetry_run(tmp_path))
    end = records[-1]
    for kind in ("GRAPH_STARTED", *tail):
        records.append(kind and {**end, "sequence": len(records) + 1, "event_type": kind, "details": {},
                                 "timestamp": "2026-10-21T11:00:00+00:00"})
    _write(log, [record for record in records if record is None or record["event_type"] != "LOST"])
    inputs = load_inputs(log.parents[2])
    assert inputs.completion_status == expected
    assert inputs.run_ended_at == (end["timestamp"] if case == "nothing damaged" else "2026-10-21T11:00:00+00:00")


@pytest.mark.parametrize("lost", (False, True))
@pytest.mark.parametrize("outcome", ("COMPLETED_WITH_GAPS", "FAILED"))
def test_a_job_end_is_unknown_when_its_record_is_damaged(tmp_path: Path, outcome: str, lost: bool) -> None:
    run_dir = build_telemetry_run(tmp_path, outcome=outcome)
    clean = load_inputs(run_dir)
    log, records = _records(run_dir)
    at = next(i for i, record in enumerate(records) if record["event_type"] == "JOB_FAILED")
    _write(log, records[:at] + ([] if lost else [None]) + records[at + 1:])
    inputs = load_inputs(run_dir)
    changed = [(old.job_id, old.status, new.status) for old, new in zip(clean.jobs, inputs.jobs, strict=True)
               if old.status != new.status]
    assert changed == [(JOBS[3], "FAILED", "UNKNOWN")]  # also when a later attempt succeeded: not CANCELLED
    assert inputs.completion_status == clean.completion_status
    text = render_latex(telemetry_document(run_dir))
    assert "1 with an unknown end" in text and "0 still running" in text
    assert "how it ended is unknown" in text and ("(end unknown)" in text) == (outcome == "FAILED")


def test_a_job_started_after_the_damage_is_still_running(tmp_path: Path) -> None:
    run_dir = build_telemetry_run(tmp_path, outcome="RUNNING")
    log, records = _records(run_dir)
    at = next(i for i, record in enumerate(records)
              if record["event_type"] == "JOB_STARTED" and record["job_id"] == JOBS[2])
    _write(log, records[:at - 1] + [None] + records[at:])
    assert {job.job_id: job.status for job in load_inputs(run_dir).jobs}[JOBS[2]] == "RUNNING"
    _write(log, records[:at] + [None] + records[at + 1:])
    assert {job.job_id: job.status for job in load_inputs(run_dir).jobs}[JOBS[2]] == "UNKNOWN"


@pytest.mark.parametrize("raw", (False, True))
@pytest.mark.parametrize("field", ("job_id", "attempt_id", "message"))
def test_a_record_that_is_not_encodable_is_invalid_and_the_report_is_made(
        tmp_path: Path, field: str, raw: bool) -> None:
    run_dir = build_telemetry_run(tmp_path)
    log, records = _records(run_dir)
    records[3][field] = "x\ud800"
    _write(log, records)
    if raw:
        log.write_bytes(log.read_bytes().replace(b"\\ud800", b"\xed\xa0\x80"))
    assert load_inputs(run_dir).named_gaps == ("pipeline_event_log_invalid_records_skipped:1",)
    assert render_latex(telemetry_document(run_dir))


def test_a_log_that_keeps_growing_is_read_to_its_size_at_open(tmp_path: Path) -> None:
    log, records = _records(build_telemetry_run(tmp_path))
    before = log.read_bytes()
    log.write_bytes(before + b'{"half": ')
    seen = []

    def keep(record) -> bool:
        seen.append(record)
        assert len(seen) <= len(records), "the reader follows the writer"
        with log.open("ab") as stream:
            stream.write(before)
        return True

    result = _read_log(log, keep)
    assert (len(result.kept), result.torn, result.invalid) == (len(records), True, 0)
    assert result.sha256 == hashlib.sha256(before + b'{"half": ').hexdigest()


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
