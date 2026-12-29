"""Read-only inputs of the run telemetry report.

``load_inputs`` reads ``data/logs/pipeline.jsonl`` (authoritative) and ``data/telemetry/summary.json``
(``appsec-review/run-metrics/7``). A missing, unreadable or mismatched summary (including an older
``run-metrics/6`` summary without ``triage_reduction``) is recomputed in memory with
:func:`aggregate_run_metrics` and never written back. Anything that cannot be read is a named gap;
it is never reported as zero work or as a clean run.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Callable, Mapping

SUMMARY_PATH = Path("data") / "telemetry" / "summary.json"
EVENTS_PATH = Path("data") / "logs" / "pipeline.jsonl"
JOB_TERMINALS = {
    "JOB_SUCCEEDED": "SUCCEEDED", "JOB_COMPLETED_WITH_GAPS": "COMPLETED_WITH_GAPS",
    "JOB_FAILED": "FAILED", "JOB_CANCELLED": "CANCELLED", "JOB_CANCELED": "CANCELLED",
    "JOB_TIMED_OUT": "TIMED_OUT",
}
RUN_TERMINALS = {
    "GRAPH_SUCCEEDED": "SUCCEEDED", "GRAPH_COMPLETED_WITH_GAPS": "COMPLETED_WITH_GAPS",
    "GRAPH_FAILED": "FAILED", "GRAPH_CANCELED": "CANCELLED", "RUN_COMPLETED": None,
}
STATUS_ALIASES = {"FAILURE": "FAILED", "CANCELED": "CANCELLED", "SUCCESS": "SUCCEEDED"}
# Run and job statuses reuse the verdict colours of tokens.py.
STATUS_TONE = {"SUCCEEDED": "confirmed", "COMPLETED_WITH_GAPS": "insufficient_evidence",
               "FAILED": "contradicted", "CANCELLED": "unresolved", "TIMED_OUT": "contradicted",
               "RUNNING": "proposed", "UNKNOWN": "unresolved"}


@dataclass(frozen=True, slots=True)
class JobSpan:
    """One job attempt on the run timeline; offsets are milliseconds from the run's first event."""

    job_id: str
    attempt_id: str
    status: str                       # a JOB_TERMINALS value, RUNNING when no terminal was seen, or UNKNOWN
                                      # when none was seen and records after the attempt's start are missing
    start_ms: int
    end_ms: int | None                # None while RUNNING, or when the end is unknown
    started_at: str
    ended_at: str | None
    event_count: int


@dataclass(frozen=True, slots=True)
class TelemetryInputs:
    run_id: str
    summary: Mapping[str, Any]        # run-metrics/7 document, or {} when unavailable
    summary_source: str               # "summary.json" | "recomputed" | "unavailable"
    summary_sha256: str | None        # of the summary bytes on disk (summary.json source only)
    events: tuple[Mapping[str, Any], ...]
    events_sha256: str | None         # of the pipeline.jsonl bytes read
    torn_tail: bool
    run_started_at: str | None
    run_ended_at: str | None
    completion_status: str            # a STATUS_TONE key; the last run/graph terminal wins
    source_date_epoch: int
    jobs: tuple[JobSpan, ...]         # ordered by (start_ms, job_id, attempt_id)
    named_gaps: tuple[str, ...]
    events_read: int = 0              # every record of the log, with the lookups that ``events`` leaves out


def event_timestamp(value: Any) -> datetime | None:
    """Normalize an event timestamp for public reporting consumers."""
    try:
        parsed = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _offset(origin: datetime, value: datetime) -> int:
    return max(0, int((value - origin).total_seconds() * 1000))


def job_spans(events: tuple[Mapping[str, Any], ...], origin: datetime | None = None,
              damaged_at: int = -1) -> tuple[JobSpan, ...]:
    """Job attempts from JOB_STARTED (else the attempt's first event) to its JOB_* terminal.

    ``origin`` is the first moment of the run when ``events`` isn't the whole log. ``damaged_at`` is the index
    in ``events`` before which records were last lost; an attempt open at that point may have ended there.
    """
    if origin is None:
        stamps = [stamp for stamp in (event_timestamp(event.get("timestamp")) for event in events) if stamp]
        if not stamps:
            return ()
        origin = min(stamps)
    attempts: dict[tuple[str, str], dict[str, Any]] = {}
    for index, event in enumerate(events):
        raw_job = event.get("job_id")
        raw_attempt = event.get("attempt_id")
        job = str(raw_job or "-")
        attempt = str(raw_attempt or "-")
        stamp = event_timestamp(event.get("timestamp"))
        if (
            job in {"", "-", "retrieval", "orchestration", "telemetry", "runtime", "pipeline"}
            or raw_attempt in (None, "", "-")
            or attempt in ("", "-")
            or stamp is None
        ):
            continue
        key = (job, attempt)
        state = attempts.setdefault(key, {"first": stamp, "last": stamp, "started": None, "end": None,
                                          "status": "RUNNING", "count": 0,
                                          "started_at": -1})
        state["count"] += 1
        state["first"] = min(state["first"], stamp)
        state["last"] = max(state["last"], stamp)
        kind = str(event.get("event_type"))
        if kind == "JOB_STARTED" and state["started"] is None:
            state["started"], state["started_at"] = stamp, index
        elif kind in JOB_TERMINALS:
            state["end"], state["status"] = stamp, JOB_TERMINALS[kind]

    for (job, attempt), state in attempts.items():
        if state["end"] is not None:
            continue
        damaged = damaged_at > state["started_at"]
        if damaged:
            state["status"] = "UNKNOWN"
        begun = state["started"] or state["first"]
        newer_starts = [
            other_state["started"] or other_state["first"]
            for (other_job, other_attempt), other_state in attempts.items()
            if other_job == job
            and other_attempt != attempt
            and other_state["end"] is not None
            and ((other_state["started"] or other_state["first"]), other_attempt) > (begun, attempt)
        ]
        if newer_starts:
            if not damaged:
                state["status"] = "CANCELLED"
            state["end"] = max(begun, min(state["last"], min(newer_starts)))

    spans = []
    for (job, attempt), state in attempts.items():
        begun = state["started"] or state["first"]
        ended = state["end"]
        start_ms = _offset(origin, begun)
        spans.append(JobSpan(job_id=job, attempt_id=attempt, status=state["status"], start_ms=start_ms,
                             end_ms=None if ended is None else max(start_ms, _offset(origin, ended)),
                             started_at=begun.isoformat(), ended_at=None if ended is None else ended.isoformat(),
                             event_count=state["count"]))
    return tuple(sorted(spans, key=lambda span: (span.start_ms, span.job_id, span.attempt_id)))


from appsec_review.observability.events import LOOKUP_EVENTS  # noqa: E402
from appsec_review.observability.telemetry import (  # noqa: E402
    RUN_METRICS_SCHEMA,
    aggregate_run_metrics,
    validate_event,
)


def _completion(events: tuple[Mapping[str, Any], ...], damaged_at: int = -1) -> tuple[str, str | None]:
    """The last run or graph end; unknown when records after it are missing, as one may be a later end."""
    status, ended, ended_at = "UNKNOWN", None, -1
    for index, event in enumerate(events):
        kind = str(event.get("event_type"))
        if kind not in RUN_TERMINALS:
            continue
        details = event.get("details") if isinstance(event.get("details"), Mapping) else {}
        raw = details.get("completion_status") or RUN_TERMINALS[kind]
        if raw:
            raw = STATUS_ALIASES.get(str(raw), str(raw))
            status = raw if raw in STATUS_TONE else "UNKNOWN"
            ended, ended_at = str(event.get("timestamp")), index
    return ("UNKNOWN", None) if damaged_at > ended_at else (status, ended)


@dataclass
class _LogRead:
    kept: list[Mapping[str, Any]] = field(default_factory=list)
    sha256: str = ""
    invalid: int = 0           # complete lines that aren't a usable record; skipped
    sequence_breaks: int = 0   # reading went on at the sequence number found
    damaged_at: int = -1       # ``len(kept)`` at the last skipped line or sequence break
    torn: bool = False


def _read_log(path: Path, keep: Callable[[Mapping[str, Any]], bool]) -> _LogRead:
    """Read the log once, hashing the bytes it parses. Unlike ``PipelineLog.read`` a bad line doesn't end it:
    a report on a damaged log is still worth having, as long as it says what is missing.

    The read stops at the size the log had when it was opened, so active writers can't keep it going; a record
    cut off there is a torn tail."""
    result, digest, expected = _LogRead(), hashlib.sha256(), 1
    with path.open("rb") as stream:
        remaining = os.fstat(stream.fileno()).st_size
        while line := stream.readline(remaining):
            remaining -= len(line)
            digest.update(line)
            if not line.endswith(b"\n"):
                result.torn = True
                break
            try:
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise ValueError("a log record is an object")
                if b"\\u" in line or b"\xed" in line:  # the only ways to a lone surrogate, which no report can encode
                    json.dumps(record, ensure_ascii=False).encode("utf-8")
                sequence = record.get("sequence")
                if type(sequence) is int and sequence > 0:
                    if sequence != expected:
                        result.sequence_breaks += 1
                        result.damaged_at = len(result.kept)
                    expected = sequence
                if keep(record):
                    result.kept.append(record)
            except (ValueError, RecursionError):  # JSON, UTF-8, an over-long integer, nesting, the event contract
                result.invalid += 1
                result.damaged_at = len(result.kept)
            expected += 1
    result.sha256 = digest.hexdigest()
    return result


def load_inputs(run_dir: Path) -> TelemetryInputs:
    run_dir = Path(run_dir)
    gaps: list[str] = []
    events: tuple[Mapping[str, Any], ...] = ()
    events_sha256 = None
    torn = False
    damaged_at = -1
    events_read = 0
    first = last = None

    def keep(record: Mapping[str, Any]) -> bool:
        """Lookups belong to no job attempt; they are counted, not held (3-4 GB for a large review)."""
        nonlocal events_read, first, last
        validate_event(record)
        events_read += 1
        if stamp := event_timestamp(record.get("timestamp")):
            first, last = min(first or stamp, stamp), max(last or stamp, stamp)
        return str(record.get("event_type")) not in LOOKUP_EVENTS or record.get("attempt_id") != "-"

    if not (run_dir / EVENTS_PATH).is_file():
        gaps.append("pipeline_event_log_missing")
    else:
        try:
            log = _read_log(run_dir / EVENTS_PATH, keep)
            torn, damaged_at = log.torn, log.damaged_at
            if log.invalid and not events_read:
                gaps.append("pipeline_event_log_unreadable")
            else:
                events, events_sha256 = tuple(log.kept), log.sha256
            if log.invalid:
                gaps.append(f"pipeline_event_log_invalid_records_skipped:{log.invalid}")
            if log.sequence_breaks:
                gaps.append(f"pipeline_event_log_sequence_breaks:{log.sequence_breaks}")
        except OSError:
            events_read, first, last = 0, None, None
            gaps.append("pipeline_event_log_unreadable")
    if torn:
        gaps.append("pipeline_event_log_torn_tail_ignored")

    summary: Mapping[str, Any] = {}
    summary_source, summary_sha256 = "unavailable", None
    try:
        payload = (run_dir / SUMMARY_PATH).read_bytes()
        candidate = json.loads(payload)
        if (isinstance(candidate, Mapping) and candidate.get("schema") == RUN_METRICS_SCHEMA
                and candidate.get("run_id") == run_dir.name):
            summary, summary_source = candidate, "summary.json"
            summary_sha256 = hashlib.sha256(payload).hexdigest()
        else:
            gaps.append("metrics_summary_schema_mismatch")
    except FileNotFoundError:
        gaps.append("metrics_summary_missing")
    except (OSError, ValueError):
        gaps.append("metrics_summary_unreadable")
    if not summary and events_read:
        try:
            summary, summary_source = aggregate_run_metrics(run_dir), "recomputed"
        except Exception:  # noqa: BLE001 - any derivation failure is a named gap, not a crash
            gaps.append("metrics_summary_recompute_failed")

    status, ended = _completion(events, damaged_at)
    ended_stamp = (event_timestamp(ended) if ended else None) or last
    return TelemetryInputs(
        run_id=run_dir.name, summary=summary, summary_source=summary_source,
        summary_sha256=summary_sha256, events=events, events_sha256=events_sha256, torn_tail=torn,
        run_started_at=first.isoformat() if first else None,
        run_ended_at=ended_stamp.isoformat() if ended_stamp else None,
        completion_status=status,
        source_date_epoch=int(ended_stamp.timestamp()) if ended_stamp else 0,
        jobs=job_spans(events, first, damaged_at), named_gaps=tuple(gaps), events_read=events_read)
