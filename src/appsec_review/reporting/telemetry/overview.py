"""Part I of the run telemetry report: the whole-run overview, and the closing appendix.

Pure, deterministic functions of :class:`TelemetryInputs` returning renderer-neutral blocks. Every
string taken from the run (job, tool, model and operation names, error classes, gap records) is
cleaned and bounded through ``reporting.text``. A value that was not recorded is shown as
``unavailable``, never as zero.
"""
from __future__ import annotations

from collections import Counter
from typing import Any, Iterable, Mapping

from appsec_review.observability.triage_reduction import (DISMISSED_STATES, DISPOSITIONS, REDUCED_DISPOSITIONS,
                                                        SCOPE, TRIAGE_REDUCTION_SCHEMA, UNRESOLVED_REASONS)

from ..model import (Bar, BarChart, Block, Box, Bullets, Cell, Field, Fields, Heading, Lane, Note, Para,
                     Segment, Stat, Stats, Table, Timeline, Truncation)
from ..text import anchor, bound, clean, sha256_value
from ..tokens import BoxKind
from . import format as fmt
from .inputs import STATUS_TONE, JobSpan, TelemetryInputs

LANE_LIMIT = 24
BAR_LIMIT = 16
OPERATION_LIMIT = 12
MODEL_LIMIT = 12
TOOL_LIMIT = 12
GAP_LIMIT = 16
TRIAGE_LIMIT = 12
LABEL_CHARS = 64
CELL_CHARS = 96
VALUE_CHARS = 220
FAILED = {"FAILED", "TIMED_OUT"}
_OK_TERMINALS = {"succeeded", "success", "completed", "accepted"}


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _short(value: Any, limit: int = CELL_CHARS) -> str:
    """Cleaned and cut; a cut is marked with an ellipsis (cells and labels carry no truncation slot)."""
    text, cut = bound(value, limit)
    return f"{text}\u2026" if cut else text


def _operation_label(value: Any) -> str:
    """``job/step/task/tool`` with unset trailing parts dropped; run- and job-level operations are named."""
    parts = clean(value).split("/")
    while parts and parts[-1] in ("", "-"):
        parts.pop()
    if not parts:
        return "(run)"
    return f"{parts[0]} (job)" if len(parts) == 1 else "/".join(parts)


def _field(label: str, value: Any, *, mono: bool = False, badge: str | None = None) -> Field:
    text, cut = bound(value if value not in (None, "") else fmt.UNAVAILABLE, VALUE_CHARS)
    return Field(label, text, mono=mono, badge=badge, truncation=cut)


def _cap(items: list[Any], limit: int, unit: str = "rows") -> tuple[list[Any], Truncation | None]:
    if len(items) <= limit:
        return items, None
    rest = items[limit:]
    return items[:limit], Truncation(omitted=len(rest), unit=unit, sha256=sha256_value(rest))


def _mapping(summary: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    value = summary.get(key)
    return value if isinstance(value, Mapping) else {}


def _records(summary: Mapping[str, Any], key: str) -> list[Mapping[str, Any]] | None:
    value = summary.get(key)
    if not isinstance(value, list):
        return None
    return [item for item in value if isinstance(item, Mapping)]


def _status_tone(status: str) -> str:
    return STATUS_TONE.get(status, STATUS_TONE["UNKNOWN"])


def _total_ms(inputs: TelemetryInputs) -> int:
    wall = _number(inputs.summary.get("wall_time_ms"))
    ends = [max(span.start_ms, span.end_ms or 0) for span in inputs.jobs]
    return max(int(wall or 0), *ends, 0) if ends else int(wall or 0)


def _end(span: JobSpan, total_ms: int) -> int:
    return max(span.start_ms, total_ms if span.end_ms is None else span.end_ms)


def _attempt_counts(jobs: Iterable[JobSpan]) -> Counter[str]:
    return Counter(span.job_id for span in jobs)


def _job_counts(inputs: TelemetryInputs) -> dict[str, int]:
    statuses = Counter(span.status for span in inputs.jobs)
    return {"jobs": len({span.job_id for span in inputs.jobs}), "attempts": len(inputs.jobs),
            "succeeded": statuses["SUCCEEDED"], "gaps": statuses["COMPLETED_WITH_GAPS"],
            "failed": sum(statuses[status] for status in FAILED), "cancelled": statuses["CANCELLED"],
            "running": statuses["RUNNING"], "unknown": statuses["UNKNOWN"]}


def _model_calls(inputs: TelemetryInputs) -> list[Mapping[str, Any]] | None:
    return _records(inputs.summary, "model_invocations")


# --- executive summary -------------------------------------------------------------------------

def _summary_blocks(inputs: TelemetryInputs) -> tuple[Block, ...]:
    summary = inputs.summary
    counts = _job_counts(inputs)
    calls = _model_calls(inputs)
    tokens = _mapping(summary, "model_tokens")
    token_values = [_number(tokens.get(key)) for key in ("input_tokens", "output_tokens")]
    missing_usage = sum(1 for call in calls or () if _number(call.get("input_tokens")) is None)
    total_tokens = (fmt.compact(sum(token_values)) if tokens and all(v is not None for v in token_values)
                    else fmt.UNAVAILABLE)
    tool_calls = _mapping(summary, "tool_calls")
    tool_total = sum(int(v) for v in tool_calls.values() if _number(v) is not None)
    findings = _mapping(summary, "finding_states")
    finding_total = sum(int(v) for v in findings.values() if _number(v) is not None) if findings else None
    if counts["failed"]:
        job_tone = "contradicted"
    elif counts["unknown"]:
        job_tone = "unresolved"
    elif counts["running"]:
        job_tone = "proposed"
    elif counts["gaps"]:
        job_tone = "insufficient_evidence"
    else:
        job_tone = "confirmed" if counts["attempts"] else "neutral"
    gap_count = len(inputs.named_gaps)
    stats = Stats((
        Stat("Completion", inputs.completion_status.replace("_", " ").lower(),
             _status_tone(inputs.completion_status)),
        Stat("Wall time", fmt.duration(summary.get("wall_time_ms"))),
        Stat("Jobs", fmt.count(counts["jobs"]) if counts["attempts"] else fmt.UNAVAILABLE, job_tone),
        Stat("Model calls", fmt.count(len(calls)) if calls is not None else fmt.UNAVAILABLE),
        Stat("Tokens (in + out)", total_tokens, "insufficient_evidence" if missing_usage else "neutral"),
        Stat("Tool calls", fmt.count(tool_total) if "tool_calls" in summary else fmt.UNAVAILABLE),
        Stat("Finding transitions", fmt.count(finding_total) if finding_total is not None else fmt.UNAVAILABLE),
        Stat("Named gaps", fmt.count(gap_count), "coverage_gap" if gap_count else "neutral"),
    ))
    if counts["attempts"]:
        jobs_line = (f"{fmt.plural(counts['attempts'], 'attempt')} of {fmt.plural(counts['jobs'], 'job')}: "
                     f"{fmt.count(counts['succeeded'])} succeeded, {fmt.count(counts['gaps'])} completed with gaps, "
                     f"{fmt.count(counts['failed'])} failed, {fmt.count(counts['cancelled'])} cancelled, "
                     f"{fmt.count(counts['running'])} still running"
                     + (f", {fmt.count(counts['unknown'])} with an unknown end." if counts["unknown"] else "."))
    else:
        jobs_line = "No job attempts were recorded; job counts are unavailable."
    notes: list[Block] = [stats, Note(jobs_line)]
    if missing_usage:
        notes.append(Note(f"{fmt.plural(missing_usage, 'model call')} recorded no token usage; the token total "
                          "covers only the calls that did and is a lower bound."))
    return tuple(notes)


# --- run timeline ------------------------------------------------------------------------------

def _timeline(inputs: TelemetryInputs) -> Block:
    if not inputs.jobs:
        return Note("No job spans were recorded; the run timeline is unavailable.")
    total = max(_total_ms(inputs), 1)
    attempts = _attempt_counts(inputs.jobs)
    lanes = []
    for span in inputs.jobs:
        name = _short(span.job_id, LABEL_CHARS)
        if attempts[span.job_id] > 1:
            name = f"{name} ({_short(span.attempt_id, 24)})"
        end = _end(span, total)
        state = span.status.replace("_", " ").lower()
        annotation = fmt.duration(end - span.start_ms)
        if span.end_ms is None:
            annotation += " (end unknown)" if span.status == "UNKNOWN" else " (running)"
        lanes.append(Lane(name, (Segment(span.start_ms, end, _status_tone(span.status), state),), annotation))
    shown, omitted = _cap(lanes, LANE_LIMIT, "lanes")
    return Timeline(
        title="Job attempts over the run", total_ms=total, lanes=tuple(shown), omitted=omitted,
        caption=(f"One lane per job attempt on a 0 to {fmt.duration(total)} axis from the run's first event; "
                 "colour follows the attempt's terminal status. Running attempts extend to the last event."))


# --- where the time went ------------------------------------------------------------------------

def _job_bars(inputs: TelemetryInputs) -> Block:
    total = _total_ms(inputs)
    last_status: dict[str, str] = {}
    bounds: dict[str, tuple[int, int]] = {}
    for span in inputs.jobs:
        last_status[span.job_id] = span.status
        low, high = bounds.get(span.job_id, (span.start_ms, span.start_ms))
        bounds[span.job_id] = (min(low, span.start_ms), max(high, _end(span, total)))
    derived = {job: high - low for job, (low, high) in bounds.items()}
    family = {str(job): int(value) for job, value in _mapping(inputs.summary, "job_family_wall_span_ms").items()
              if job != "-" and _number(value) is not None and value >= 0}
    spans = family or derived
    if not spans:
        return Note("No job wall spans were recorded; per-job wall time is unavailable.")
    ordered = sorted(spans.items(), key=lambda item: (-item[1], item[0]))
    bars = [Bar(_short(job, LABEL_CHARS), float(value), fmt.duration(value),
                _status_tone(last_status[job]) if job in last_status else "neutral")
            for job, value in ordered]
    shown, omitted = _cap(bars, BAR_LIMIT, "bars")
    source = "the metrics summary" if family else "the job spans in the event log"
    return BarChart(title="Wall span per job", unit="longest first", bars=tuple(shown), omitted=omitted,
                    caption=(f"First to last event of each job across all attempts, from {source}; "
                             "colour follows the job's latest attempt."))


def _time_fields(inputs: TelemetryInputs) -> Box:
    summary = inputs.summary
    critical = _mapping(summary, "critical_path_candidate")
    queue = _mapping(summary, "queue_delay_ms")
    wall = _number(summary.get("wall_time_ms"))
    summed = _number(summary.get("summed_concurrent_task_ms"))
    ratio = f"{summed / wall:.2f}x" if wall and summed is not None else fmt.UNAVAILABLE
    critical_operation = critical.get("operation")
    rows = [
        _field("Critical path candidate", _operation_label(critical_operation) if critical_operation else None,
               mono=True),
        Field("Its duration", fmt.duration(critical.get("duration_ms"))),
        Field("Share of wall time", fmt.percent(critical.get("contribution_ratio"))),
        Field("Wall time", fmt.duration(wall)),
        Field("Summed task time", fmt.duration(summed)),
        Field("Parallelism", f"{ratio} (task time / wall time)" if ratio != fmt.UNAVAILABLE else ratio),
        Field("Queue delays observed", fmt.count(queue.get("count"))),
        Field("Queue delay p50 / p95 / max", " / ".join(fmt.duration(queue.get(key)) for key in ("p50", "p95", "max"))),
    ]
    return Box(BoxKind.RESULT, "Critical path and concurrency", chip="TIME", items=(
        Fields(tuple(rows)),
        Para("The critical path candidate is the longest single task interval; it bounds, not proves, "
             "what limited the run.", muted=True)))


def _operations(inputs: TelemetryInputs) -> Box:
    records = _records(inputs.summary, "operations")
    if not records:
        return Box(BoxKind.GAP, "Slowest operations", items=(
            Para("Operation timings are unavailable: the metrics summary recorded none."),))
    ordered = sorted(records, key=lambda item: (-(_number(item.get("p95_ms")) or 0), clean(item.get("operation"))))
    shown, omitted = _cap(ordered, OPERATION_LIMIT)
    rows = tuple((Cell(_short(_operation_label(item.get("operation"))), mono=True), Cell(fmt.count(item.get("count"))),
                  Cell(fmt.duration(item.get("p50_ms"))), Cell(fmt.duration(item.get("p95_ms"))),
                  Cell(fmt.duration(item.get("max_ms")))) for item in shown)
    return Box(BoxKind.RESULT, "Slowest operations", meta="by p95 duration", chip="TIME", items=(
        Table(("Operation (job/step/task/tool)", "Count", "p50", "p95", "Max"), rows,
              (0.52, 0.10, 0.12, 0.13, 0.13), omitted),))


def _span_label(item: Mapping[str, Any]) -> str:
    stage = clean(item.get("stage") or "-")
    unit = clean(item.get("unit_id") or "")
    return _short(f"{stage} [{unit}]" if unit else stage)


def _completion(item: Mapping[str, Any]) -> str:
    work = item.get("work") if isinstance(item.get("work"), Mapping) else {}
    expected = item.get("expected") if isinstance(item.get("expected"), Mapping) else {}
    ratios = item.get("completion_ratio") if isinstance(item.get("completion_ratio"), Mapping) else {}
    parts = [f"{clean(name)} {fmt.count(work.get(name, 0))}/{fmt.count(total)} ({fmt.percent(ratios.get(name))})"
             for name, total in sorted(expected.items(), key=lambda pair: clean(pair[0]))]
    return _short("; ".join(parts)) if parts else fmt.NA


def _progress(inputs: TelemetryInputs) -> Box:
    records = _records(inputs.summary, "operation_progress")
    title = "Operations in progress"
    if records is None:
        return Box(BoxKind.GAP, title, items=(
            Para("In-progress operation state is unavailable: the metrics summary predates heartbeats."),))
    if not records:
        return Box(BoxKind.RESULT, title, chip="TIME", items=(
            Para("Every started operation span recorded a completion."),))
    ordered = sorted(records, key=lambda item: (clean(item.get("state")) != "lost",
                                                clean(item.get("started_at")), clean(item.get("span_id"))))
    shown, omitted = _cap(ordered, OPERATION_LIMIT)
    rows = tuple((Cell(_span_label(item), mono=True), Cell(_short(item.get("state") or fmt.NA, 16)),
                  Cell(fmt.duration(item.get("elapsed_ms")) if item.get("elapsed_ms") is not None else fmt.NA),
                  Cell(_short(item.get("last_progress_at") or "none", 40)),
                  Cell(_completion(item)),
                  Cell(_short(" ".join(clean(value) for value in (item.get("thread_state_now"),
                                                                   item.get("wait_channel_now")) if value)
                              or fmt.NA, 48), mono=True)) for item in shown)
    lost = sum(1 for item in records if clean(item.get("state")) == "lost")
    return Box(BoxKind.GAP if lost else BoxKind.RESULT, title, meta=f"{fmt.count(lost)} lost",
               chip="TIME", items=(
        Table(("Operation [unit]", "State", "Elapsed", "Last heartbeat", "Progress vs expected",
               "Thread now"), rows, (0.26, 0.08, 0.10, 0.18, 0.26, 0.12), omitted),
        Para("A lost span started but never completed: its attempt closed or its heartbeats stopped. "
             "The last heartbeat is its last known state; n/a means not recorded.", muted=True)))


def _hotspots(inputs: TelemetryInputs) -> Box:
    records = _records(inputs.summary, "operation_hotspots")
    title = "Operation hotspots"
    if records is None:
        return Box(BoxKind.GAP, title, items=(
            Para("Operation hotspots are unavailable: the metrics summary predates them."),))
    if not records:
        return Box(BoxKind.RESULT, title, chip="TIME", items=(Para("No completed operation spans were timed."),))
    shown, omitted = _cap(list(records), OPERATION_LIMIT)
    rows = []
    for item in shown:
        rates = []
        if item.get("ms_per_artifact") is not None:
            rates.append(f"{fmt.duration(item.get('ms_per_artifact'))}/artifact")
        if item.get("fsync_calls_per_shard") is not None:
            rates.append(f"{_number(item.get('fsync_calls_per_shard')) or 0:.1f} fsync/shard")
        rows.append((Cell(_span_label(item), mono=True), Cell(fmt.duration(item.get("duration_ms"))),
                     Cell(fmt.percent(item.get("thread_off_cpu_ratio")) if item.get("thread_off_cpu_ratio")
                          is not None else fmt.NA),
                     Cell(fmt.percent(item.get("d_state_ratio")) if item.get("d_state_ratio") is not None
                          else fmt.NA),
                     Cell(_short(item.get("top_wait_channel") or fmt.NA, 40), mono=True),
                     Cell(_short(item.get("dominant_phase") or fmt.NA, 40), mono=True),
                     Cell(_short(", ".join(rates) or fmt.NA, 48))))
    return Box(BoxKind.RESULT, title, meta="longest completed spans", chip="TIME", items=(
        Table(("Operation [unit]", "Duration", "Off-CPU", "D state", "Top wait", "Dominant phase", "Per item"),
              tuple(rows), (0.24, 0.10, 0.09, 0.09, 0.16, 0.16, 0.16), omitted),
        Para("Off-CPU is span-thread wall time not spent on CPU; D state is the share of 1 s thread samples "
             "in uninterruptible (usually I/O) sleep. n/a means not recorded.", muted=True)))


# --- run-wide usage ----------------------------------------------------------------------------

def _token_cell(values: list[float | None]) -> str:
    present = [value for value in values if value is not None]
    if not present:
        return fmt.NA
    text = fmt.count(sum(present))
    return text if len(present) == len(values) else f"{text} (partial)"


def _models(inputs: TelemetryInputs) -> Box:
    calls = _model_calls(inputs)
    if calls is None:
        return Box(BoxKind.GAP, "Model usage", items=(Para("Model usage is unavailable: no metrics summary."),))
    if not calls:
        return Box(BoxKind.RESULT, "Model usage", chip="USAGE", items=(Para("No model calls were recorded."),))
    groups: dict[tuple[str, str], list[Mapping[str, Any]]] = {}
    for call in calls:
        groups.setdefault((_short(call.get("model") or "unknown", 64),
                           _short(call.get("role") or "-", 32)), []).append(call)
    rows = []
    for (model, role), members in sorted(groups.items()):
        failed = sum(1 for call in members if clean(call.get("terminal_status")).lower() not in _OK_TERMINALS)
        durations = [_number(call.get("duration_ms")) for call in members]
        rows.append((Cell(model, mono=True), Cell(role), Cell(fmt.count(len(members))), Cell(fmt.count(failed)),
                     *(Cell(_token_cell([_number(call.get(key)) for call in members]))
                       for key in ("input_tokens", "output_tokens", "cache_tokens", "cache_write_tokens")),
                     Cell(_token_cell(durations) if None in durations else fmt.duration(sum(durations)))))
    shown, omitted = _cap(rows, MODEL_LIMIT)
    errors = sorted({_short(call.get("error_class"), CELL_CHARS) for call in calls if call.get("error_class")})
    errors_shown, errors_omitted = _cap(errors, 6, "error classes")
    items: list[Any] = [Table(("Model", "Role", "Calls", "Failed", "Input", "Output", "Read", "Write", "Time"),
                              tuple(shown), (0.22, 0.10, 0.07, 0.07, 0.12, 0.11, 0.10, 0.10, 0.11), omitted),
                        Para("Read and Write are provider cache tokens. Unreported counts are n/a, never zero; "
                             "'partial' sums only the calls that reported usage.", muted=True)]
    if errors_shown:
        items.append(Bullets(tuple(f"Error class: {error}" for error in errors_shown), errors_omitted))
    return Box(BoxKind.RESULT, "Model usage", meta="by model and role", chip="USAGE", items=tuple(items))


def _tools(inputs: TelemetryInputs) -> Box:
    counts = _mapping(inputs.summary, "tool_calls")
    stats: dict[str, dict[str, Any]] = {}
    for event in inputs.events:
        if event.get("event_type") != "TOOL_INVOCATION_COMPLETED":
            continue
        details = event.get("details") if isinstance(event.get("details"), Mapping) else {}
        tool = clean(details.get("tool_id") or details.get("mcp_tool") or "unknown")
        entry = stats.setdefault(tool, {"failed": 0, "ms": 0, "timed": 0})
        if clean(details.get("terminal_status") or details.get("disposition")).lower() not in _OK_TERMINALS:
            entry["failed"] += 1
        if _number(details.get("duration_ms")) is not None:
            entry["ms"] += int(details["duration_ms"])
            entry["timed"] += 1
    names = {clean(name): value for name, value in counts.items()}
    if not names and not stats:
        reason = "No tool calls were recorded." if "tool_calls" in inputs.summary else (
            "Tool usage is unavailable: no metrics summary or tool events.")
        return Box(BoxKind.RESULT, "Tool calls", chip="USAGE", items=(Para(reason),))
    rows = []
    for name in sorted(set(names) | set(stats)):
        entry = stats.get(name)
        rows.append((Cell(_short(name), mono=True), Cell(fmt.count(names.get(name))),
                     Cell(fmt.count(entry["failed"]) if entry else fmt.UNAVAILABLE),
                     Cell(fmt.duration(entry["ms"]) if entry and entry["timed"] else fmt.UNAVAILABLE)))
    shown, omitted = _cap(rows, TOOL_LIMIT)
    return Box(BoxKind.RESULT, "Tool calls", meta="by tool", chip="USAGE", items=(
        Table(("Tool", "Calls", "Failed", "Total time"), tuple(shown), (0.55, 0.15, 0.15, 0.15), omitted),))


def _builds_and_findings(inputs: TelemetryInputs) -> Box:
    builds = _mapping(inputs.summary, "project_image_builds")
    rows = [Field(label, fmt.count(builds.get(key)) if builds else fmt.UNAVAILABLE)
            for label, key in (("Image builds started", "started"), ("Built", "built"),
                               ("Reused", "reused"), ("Failed", "failed"))]
    by_family = _mapping(builds, "failed_by_family")
    if by_family:
        rows.append(_field("Failed by family", ", ".join(
            f"{clean(family)}: {fmt.count(value)}" for family, value in sorted(by_family.items()))))
    findings = _mapping(inputs.summary, "finding_states")
    if findings:
        finding_rows = tuple((Cell(_short(state)), Cell(fmt.count(value)))
                             for state, value in sorted(findings.items(), key=lambda item: clean(item[0])))
        finding_item: Any = Table(("Finding state reached", "Transitions"), finding_rows, (0.6, 0.4))
    else:
        finding_item = Para("Finding state transitions: unavailable." if "finding_states" not in inputs.summary
                            else "No finding state transitions were recorded.")
    return Box(BoxKind.RESULT, "Project images and finding lifecycle", chip="USAGE", items=(
        Fields(tuple(rows)), finding_item,
        Para("Finding transitions count lifecycle events, not security conclusions; see the review report.",
             muted=True)))


def _engine_builds(inputs: TelemetryInputs) -> Block:
    builds = _mapping(_mapping(inputs.summary, "review"), "build_units")
    discovered = _mapping(builds, "discovered_by_engine")
    outcomes = _mapping(builds, "by_engine")
    if not discovered and not outcomes:
        return Note("No engine-specific build receipts were recorded; engine execution is not established.")
    rows = []
    for engine in sorted(set(discovered) | set(outcomes), key=clean):
        result = outcomes.get(engine)
        result = result if isinstance(result, Mapping) else {}
        states = _mapping(result, "outcomes")
        rows.append((Cell(_short(engine)), Cell(fmt.count(discovered.get(engine))),
                    Cell(_short(", ".join(f"{clean(key)}: {fmt.count(value)}"
                                          for key, value in sorted(states.items())) or fmt.UNAVAILABLE)),
                    Cell(fmt.count(result.get("gap_count")))))
    shown, omitted = _cap(rows, TOOL_LIMIT)
    return Box(BoxKind.RESULT, "Engine build coverage", items=(
        Table(("Engine", "Discovered", "Execution outcomes", "Gaps"), tuple(shown),
             (0.15, 0.15, 0.55, 0.15), omitted=omitted),
        Para("Detection and installed capability are not execution. Source inventories remain available "
             "when engine builds are not requested, unavailable, or failed.", muted=True)))


# --- triage reduction --------------------------------------------------------------------------

TRIAGE_TITLE = "Triage reduction"
TRIAGE_READING = ("These are triage outcomes for admitted lane A scanner leads, not security conclusions: "
                  "dismissed and no-claim leads are not confirmed false positives, and unresolved or unadmitted "
                  "leads are never counted as reduced.")
_DISPOSITION_LABELS = {
    "survived_confirmed": "Survived as confirmed claim", "survived_supported": "Survived as supported claim",
    "dismissed_by_adjudication": "Dismissed by adjudication", "no_claim_raised": "Examined, no claim raised",
    "unresolved": "Unresolved (never counted as reduced)",
}


def _yes_no(value: Any) -> str:
    return fmt.UNAVAILABLE if not isinstance(value, bool) else ("yes" if value else "no")


def _breakdown(value: Any, order: tuple[str, ...] = ()) -> str | None:
    """``a: 1, b: 2`` in contract order, then any further keys sorted; None when not a mapping."""
    if not isinstance(value, Mapping):
        return None
    names = [name for name in order if name in value]
    names += sorted((name for name in value if name not in order), key=clean)
    return ", ".join(f"{clean(name)}: {fmt.count(value[name])}" for name in names) or "none"


def _reduction(ratio: Any, denominator: Any, unit: str) -> str:
    if _number(ratio) is None:
        return (f"{fmt.UNAVAILABLE} (no {unit}s)" if _number(denominator) == 0 else fmt.UNAVAILABLE)
    return f"{fmt.percent(ratio)} of {fmt.plural(denominator, unit)}"


def _triage_slices(label: str, value: Any) -> Table | None:
    if not isinstance(value, Mapping) or not value:
        return None
    entries = [(clean(name), entry if isinstance(entry, Mapping) else {}) for name, entry in value.items()]
    entries.sort(key=lambda item: (-(_number(item[1].get("admitted")) or 0), item[0]))
    shown, omitted = _cap(entries, TRIAGE_LIMIT)

    def cell(entry: Mapping[str, Any], key: str) -> Cell:
        return Cell(fmt.NA if _number(entry.get(key)) is None else fmt.count(entry.get(key)))

    rows = tuple((Cell(_short(name, LABEL_CHARS), mono=True), cell(entry, "admitted"),
                  *(cell(entry, key) for key in DISPOSITIONS)) for name, entry in shown)
    return Table((label, "Admitted", "Confirmed", "Supported", "Dismissed", "No claim", "Unresolved"),
                 rows, (0.28, 0.12, 0.12, 0.12, 0.12, 0.12, 0.12), omitted)


def _triage_reduction(inputs: TelemetryInputs) -> Box:
    section = inputs.summary.get("triage_reduction")
    if not isinstance(section, Mapping) or section.get("schema") != TRIAGE_REDUCTION_SCHEMA:
        reason = ("the metrics summary does not record it (older schema or recomputation failure)"
                  if not isinstance(section, Mapping) else "the metrics summary records an unrecognised schema")
        return Box(BoxKind.GAP, TRIAGE_TITLE, meta=fmt.UNAVAILABLE, items=(
            Para(f"Triage reduction: unavailable; {reason}. This is a gap, not zero reduction."),
            Para(TRIAGE_READING, muted=True)))
    available = section.get("available") is True
    complete = section.get("accounting_complete") is True
    leads = _mapping(section, "leads")
    dispositions = _mapping(section, "admitted_dispositions")
    reduction = _mapping(section, "reduction")
    codes = section.get("integrity_gap_codes")
    codes = [_short(code, LABEL_CHARS) for code in codes] if isinstance(codes, list) else []
    scope = section.get("scope")
    not_admitted = fmt.count(leads.get("not_admitted"))
    by_coverage = _breakdown(leads.get("not_admitted_by_residual_coverage"))
    if by_coverage not in (None, "none") and not_admitted != fmt.UNAVAILABLE:
        not_admitted = f"{not_admitted} (by residual coverage: {by_coverage})"
    rows = [
        _field("Scope", "lane A scanner leads" if scope == SCOPE else _short(scope or fmt.UNAVAILABLE)),
        Field("Leads collected", fmt.count(leads.get("collected"))),
        Field("Admitted for review", fmt.count(leads.get("admitted"))),
        _field("Not admitted (unreviewed)", not_admitted),
        Field("Non-lead observations", fmt.count(leads.get("non_lead_observations"))),
        Field("Hunt-lane claims excluded", fmt.count(section.get("hunt_lane_claims_excluded"))),
        Field("Dismissed or no claim, of resolved", _reduction(
            reduction.get("ratio_over_resolved"), reduction.get("resolved_denominator"), "resolved lead")),
        Field("Lower bound, of admitted", _reduction(
            reduction.get("lower_bound_over_admitted"), reduction.get("admitted_denominator"), "admitted lead")),
        Field("Accounting complete", _yes_no(section.get("accounting_complete"))),
        Field("Review incomplete", _yes_no(section.get("review_incomplete"))),
    ]
    disposition_rows = tuple((Cell(_DISPOSITION_LABELS[key]), Cell(fmt.count(dispositions.get(key))))
                             for key in DISPOSITIONS)
    items: list[Any] = [Fields(tuple(rows)),
                        Table(("Admitted-lead disposition", "Leads"), disposition_rows, (0.7, 0.3))]
    detail = [(label, _breakdown(section.get(key), order)) for label, key, order in (
        ("Dismissed by claim state", "dismissed_by_claim_state", DISMISSED_STATES),
        ("Unresolved by reason", "unresolved_by_reason", UNRESOLVED_REASONS))]
    items.append(Fields(tuple(_field(label, value) for label, value in detail)))
    slices = [table for table in (_triage_slices("Lead family", section.get("by_family")),
                                  _triage_slices("Scanner", section.get("by_scanner"))) if table]
    items.extend(slices)
    if slices:
        items.append(Para("Per-family and per-scanner counts are admitted leads by disposition; n/a means not "
                          "recorded.", muted=True))
    if not available:
        items.append(Para("Triage reduction is unavailable: its inputs could not be read and verified. Counts "
                          "are shown as unavailable, not zero."))
    elif not complete:
        items.append(Para("Accounting is incomplete: unresolved leads, an incomplete review or integrity gaps "
                          "leave these figures partial. This is a named gap, not a clean result."))
    shown, omitted = _cap(codes, GAP_LIMIT, "codes")
    if shown:
        items.append(Bullets(tuple(f"Integrity gap: {code}" for code in shown), omitted))
    items.append(Para(TRIAGE_READING, muted=True))
    reduced = [_number(dispositions.get(key)) for key in REDUCED_DISPOSITIONS]
    if not available:
        meta = fmt.UNAVAILABLE
    else:
        meta = (f"{fmt.count(sum(reduced))} of {fmt.count(leads.get('admitted'))} admitted reduced"
                if None not in reduced else "reduced count unavailable")
        if not complete:
            meta += ", accounting incomplete"
    gap = not available or not complete or bool(codes)
    return Box(BoxKind.GAP if gap else BoxKind.RESULT, TRIAGE_TITLE, meta=meta,
               chip=None if gap else "TRIAGE", items=tuple(items))


# --- independent review club -------------------------------------------------------------------

SOURCE_ONLY_TITLE = "Judgment from the source code alone"
LIBRARY_TITLE = "Known vulnerabilities in bundled libraries"
ISSUE_GATE_TITLE = "Filter before vetting"
#: The rows of the filter's table: what is counted, and where it is in the numbers of a source.
_GATE_ROWS = (
    ("Issues scored", ("steps", "severity", "in")),
    ("– severity not rated", ("steps", "severity", "by_severity", "not_rated")),
    ("– severity from a CVSS score", ("steps", "severity", "from_cvss")),
    ("– not vetted: severity below the setting", ("steps", "severity", "below_severity")),
    ("– held: not scored", ("steps", "severity", "not_scored")),
    ("– – not scored, critical by the tool", ("steps", "severity", "not_scored_by_reported", "critical")),
    ("– – not scored, high by the tool", ("steps", "severity", "not_scored_by_reported", "high")),
    ("Checked for reachability", ("steps", "reachability", "in")),
    ("– reachable", ("steps", "reachability", "reachable")),
    ("– reachable by model judgement", ("steps", "reachability", "model_judged")),
    ("– reachability unknown, went on", ("steps", "reachability", "unknown")),
    ("– not reachable", ("steps", "reachability", "not_reachable")),
    ("– no input path found (model-judged)", ("steps", "reachability", "set_aside_by_model")),
    ("– held: no route found, not ruled out", ("steps", "reachability", "no_route_found")),
    ("– – no route found, critical", ("steps", "reachability", "held", "no_route_found", "critical")),
    ("– – no route found, high", ("steps", "reachability", "held", "no_route_found", "high")),
    ("– held: no route found, not ruled out (missing fact)", ("steps", "reachability", "missing_fact")),
    ("– – missing fact, critical", ("steps", "reachability", "held", "missing_fact", "critical")),
    ("– – missing fact, high", ("steps", "reachability", "held", "missing_fact", "high")),
    ("– held: route not checked, file in no build", ("steps", "reachability", "file_not_built")),
    ("– – file in no build, critical", ("steps", "reachability", "held", "file_not_built", "critical")),
    ("– – file in no build, high", ("steps", "reachability", "held", "file_not_built", "high")),
    ("– held: route not checked, file not parsed", ("steps", "reachability", "file_not_parsed")),
    ("– – file not parsed, critical", ("steps", "reachability", "held", "file_not_parsed", "critical")),
    ("– – file not parsed, high", ("steps", "reachability", "held", "file_not_parsed", "high")),
    ("Went on to vetting", ("passed",)),
    ("– a named fact is missing, kept for its weakness type",
     ("marks", "a named fact is missing, kept for its weakness type")),
    ("– rated below the setting, kept for its weakness type",
     ("marks", "rated below the setting, kept for its weakness type")),
)
#: Reachability states that the setting of a run may rule out. Its numbers don't name those.
_GATE_BY_SETTING = {"not_reachable", "no_route_found", "missing_fact"}
#: Outcomes and marks that few runs have.
_GATE_IF_ANY = {"not_scored", "not_scored_by_reported", "file_not_built", "file_not_parsed",
                "a named fact is missing, kept for its weakness type"}
CLUB_TITLE = "Independent Review Club"
_CLUB_LIFECYCLE_ORDER = (
    "unstarted",
    "dispatched_no_result",
    "returned_not_included",
    "included_in_dispatched_turn",
    "signed_off_final",
    "no_claim",
    "wrapper_failed",
    "cli_failed",
    "model_failed",
    "schema_failed",
    "expired_no_dispatch",
)
_CLUB_FAILURE_LAYERS = ("wrapper", "cli", "model", "schema", "deadline")
_CLUB_BLUE_DISPOSITIONS = ("contradicts", "narrows", "unresolved")
_CLUB_FOLLOWUP_ORDER = (
    "dispatched_depth1",
    "settled",
    "unresolved_missing_evidence",
    "denied_depth_limit",
    "denied_expired",
    "denied_out_of_scope",
)


def _club_Sub_or_flat(section: Mapping[str, Any], nested_key: str, nested_field: str, flat_key: str) -> Any:
    nested = section.get(nested_key)
    if isinstance(nested, Mapping) and nested_field in nested:
        return nested.get(nested_field)
    return section.get(flat_key)


def _issue_gate(inputs: TelemetryInputs) -> tuple[Block, ...]:
    section = _mapping(inputs.summary, "issue_gate")
    if section.get("available") is not True:
        # A review from before the filter has nothing to show, and one that isn't finished has no numbers yet.
        return ()
    lanes = _mapping(section, "lanes")
    sources = [_mapping(lanes, "lead"), _mapping(lanes, "hunt"), _mapping(section, "sast"), _mapping(lanes, "club"),
               _mapping(section, "total")]

    def number(numbers: Any, keys: tuple[str, ...]) -> Any:
        for key in keys:
            numbers = numbers.get(key) if isinstance(numbers, Mapping) else None
        return numbers

    rows = tuple(
        (Cell(title), *(Cell(fmt.count(number(numbers, keys))) for numbers in sources)) for title, keys in _GATE_ROWS
        if (_GATE_BY_SETTING.isdisjoint(keys) or any(number(numbers, keys) is not None for numbers in sources))
        and (_GATE_IF_ANY.isdisjoint(keys) or any(number(numbers, keys) for numbers in sources)))
    leads = _mapping(section, "lead_scoring")
    details = [_field("Severities that are vetted", ", ".join(section.get("severities") or ())),
               Field("Scanner leads rated before the review", fmt.count(leads.get("in"))),
               Field("– below the setting", fmt.count(leads.get("below_severity"))),
               *((Field("– held, not scored", fmt.count(leads["not_scored"])),) if leads.get("not_scored") else ())]
    for label, numbers in (("SAST leads", sources[0]), ("Review club", sources[3])):
        severity = _mapping(_mapping(numbers, "steps"), "severity")
        details.append(_field(f"Not vetted although the weakness type is usually critical, {label}",
                              _breakdown(severity.get("usually_critical"))))
    for label, numbers in (("SAST", sources[2]), ("Review club", sources[3])):
        reached = _mapping(_mapping(numbers, "steps"), "reachability")
        details.append(_field(f"Why unknown, {label}", _breakdown(reached.get("unknown_because"))))
        if reached.get("without_a_function"):
            details.append(_field(f"In no function of any build, {label}", _breakdown(reached["without_a_function"])))
        if "missing_fact" in reached:
            details.append(_field(f"Missing facts, {label}", _breakdown(reached.get("missing_facts"))))
    limits = tuple(Para(f"{text[:1].upper()}{text[1:]}.") for text in section.get("reachability_limits") or ())
    return (Box(BoxKind.GAP if limits else BoxKind.RESULT, ISSUE_GATE_TITLE, items=(
        *limits,
        Table(("", "SAST leads", "SAST hunt", "SAST together", "Review club", "Each issue once"), rows,
              (.40, .12, .12, .12, .12, .12)),
        Fields(tuple(details)),
        Para("An issue that did not go on was not examined further. That says nothing about whether it is real.",
             muted=True))),)


def _source_only_judgment(inputs: TelemetryInputs) -> tuple[Block, ...]:
    section = inputs.summary.get("source_only_judgment")
    if not isinstance(section, Mapping):
        return ()
    if section.get("available") is not True:
        return (Box(BoxKind.GAP, SOURCE_ONLY_TITLE, meta=fmt.UNAVAILABLE, items=(
            Para("The run has no accepted verdicts from the source code alone. This is a gap, not agreement."),)),)
    if section.get("status") == "disabled":
        return (Box(BoxKind.RESULT, SOURCE_ONLY_TITLE, items=(Para("Switched off for this run."),)),)
    counts, usage = _mapping(section, "counts"), _mapping(section, "usage")
    ratio = _number(section.get("agreement_ratio"))
    return (Box(BoxKind.GAP if section.get("gap_codes") else BoxKind.RESULT, SOURCE_ONLY_TITLE, items=(Fields((
        Field("Findings", fmt.count(counts.get("findings"))),
        Field("Judged", fmt.count(counts.get("judged"))),
        Field("Without a verdict", fmt.count(counts.get("gaps"))),
        _field("Why without a verdict", _breakdown(section.get("gap_codes"))),
        Field("Same as the review", fmt.count(counts.get("agree"))),
        Field("Different from the review", fmt.count(counts.get("differ"))),
        Field("Not comparable", fmt.count(counts.get("not_comparable"))),
        Field("Same, of those compared", f"{ratio:.1%}" if ratio is not None else fmt.UNAVAILABLE),
        _field("Answered by", _breakdown(section.get("answered_by"))),
        Field("Input tokens", fmt.count(usage.get("input_tokens"))),
        Field("Output tokens", fmt.count(usage.get("output_tokens"))),
    )), Para(str(section.get("interpretation") or ""), muted=True))),)


def _library_reachability(inputs: TelemetryInputs) -> tuple[Block, ...]:
    section = inputs.summary.get("library_reachability")
    if not isinstance(section, Mapping) or section.get("enabled") is not True and section.get("available") is not True:
        return ()
    if section.get("available") is not True:
        return (Box(BoxKind.GAP, LIBRARY_TITLE, meta=fmt.UNAVAILABLE, items=(
            Para("The run has no accepted result about bundled libraries. This is a gap, not a clean result."),)),)
    libraries, cves, binaries, paths = (_mapping(section, name) for name in ("libraries", "cves", "binaries", "paths"))
    share = _number(section.get("answered_share"))
    return (Box(BoxKind.GAP if section.get("gap_counts") else BoxKind.RESULT, LIBRARY_TITLE, items=(Fields((
        Field("Libraries found", fmt.count(libraries.get("found"))),
        _field("Versions", _breakdown(section.get("versions"))),
        _field("Linkage", _breakdown(section.get("linkage"))),
        Field("CVEs", fmt.count(cves.get("distinct"))),
        Field("Results with a known vulnerable function", fmt.count(cves.get("with_known_function"))),
        Field("Results without one", fmt.count(cves.get("without_known_function"))),
        Field("Binaries analysed", fmt.count(binaries.get("analysed"))),
        Field("Functions disassembled", fmt.count(binaries.get("functions_disassembled"))),
        Field("Indirect calls not resolved", fmt.count(binaries.get("indirect_calls_unresolved"))),
        Field("Call trees with a product caller", fmt.count(paths.get("traces_with_product_caller"))),
        _field("Results", _breakdown(section.get("statuses"))),
        Field("Answered", f"{share:.1%}" if share is not None else fmt.UNAVAILABLE),
        _field("Gaps", _breakdown(section.get("gap_counts"))),
    )), Para(str(section.get("interpretation") or ""), muted=True))),)


def _independent_review_club(inputs: TelemetryInputs) -> tuple[Block, ...]:
    if "independent_review_club" not in inputs.summary or inputs.summary.get("independent_review_club") is None:
        return ()
    section = inputs.summary.get("independent_review_club")
    if not isinstance(section, Mapping) or section.get("available") is False:
        return (
            Box(
                BoxKind.GAP,
                CLUB_TITLE,
                meta=fmt.UNAVAILABLE,
                items=(
                    Para(
                        "Independent Review Club telemetry: unavailable; its cohort accounting record was not "
                        "published or could not be verified. Unavailable values are never shown as zero."
                    ),
                ),
            ),
        )

    teams = fmt.count(section.get("teams_configured"))
    participants = fmt.count(section.get("logical_participants_total"))
    inflight = fmt.count(section.get("max_concurrent_inflight_observed"))

    elapsed_ms = _number(section.get("club_elapsed_ms"))
    deadline_s = _number(section.get("club_deadline_seconds"))
    deadline_ms = deadline_s * 1000.0 if deadline_s is not None else None
    deadline_display = "no total limit" if deadline_s == 0 else (
        f"{fmt.duration(deadline_ms)} ({fmt.count(deadline_s)}s)"
        if deadline_s is not None
        else fmt.UNAVAILABLE
    )
    expired = _yes_no(section.get("deadline_expired"))

    areas_available = _club_Sub_or_flat(section, "board_coverage", "areas_available", "areas_available")
    over_limit = _number(_club_Sub_or_flat(section, "board_coverage", "areas_over_limit", "areas_over_limit"))
    left_out = f"; {fmt.count(over_limit)} more not checked because of max_areas_per_run" if over_limit else ""
    areas_claimed = _club_Sub_or_flat(section, "board_coverage", "areas_claimed", "areas_claimed")
    areas_closed = _club_Sub_or_flat(section, "board_coverage", "areas_closed", "areas_closed")
    areas_uncovered = _club_Sub_or_flat(section, "board_coverage", "areas_uncovered", "areas_uncovered")
    collisions = section.get("area_claim_collisions")
    untagged_total = _club_Sub_or_flat(
        section,
        "untagged_first_party_coverage",
        "total",
        "untagged_first_party_components_total",
    )

    outside_in = _club_Sub_or_flat(section, "sealed_observations", "outside_in", "sealed_outside_in_count")
    inside_out = _club_Sub_or_flat(section, "sealed_observations", "inside_out", "sealed_inside_out_count")
    indep_facts = _club_Sub_or_flat(section, "fact_origins", "independent", "independent_facts_count")
    collab_facts = _club_Sub_or_flat(section, "fact_origins", "collaborative", "collaborative_facts_count")

    blue_nested = section.get("blue_challenges") if isinstance(section.get("blue_challenges"), Mapping) else {}
    blue_disp_raw = (
        blue_nested.get("dispositions")
        if "dispositions" in blue_nested
        else section.get("blue_dispositions")
    )
    blue_disp = _breakdown(blue_disp_raw, _CLUB_BLUE_DISPOSITIONS) or fmt.UNAVAILABLE
    props_emitted = blue_nested.get("propositions_emitted", section.get("propositions_emitted"))
    props_disputed = blue_nested.get("propositions_disputed_by_blue", section.get("propositions_disputed_by_blue"))
    zero_prop_skips = blue_nested.get("zero_proposition_blue_skips", section.get("zero_proposition_blue_skips"))
    disagreements = blue_nested.get(
        "lead_blue_disagreements_preserved",
        section.get("lead_blue_disagreements_preserved"),
    )

    fu_nested = section.get("autonomous_followups") if isinstance(section.get("autonomous_followups"), Mapping) else {}
    fu_raw = (
        fu_nested.get("by_resolution")
        if "by_resolution" in fu_nested
        else section.get("autonomous_followups_by_resolution")
    )
    followups_txt = _breakdown(fu_raw, _CLUB_FOLLOWUP_ORDER) or fmt.UNAVAILABLE

    failures_raw = section.get("failures_by_layer")
    failures_txt = _breakdown(failures_raw, _CLUB_FAILURE_LAYERS) or fmt.UNAVAILABLE
    lifecycle_txt = _breakdown(section.get("assignments_by_lifecycle"), _CLUB_LIFECYCLE_ORDER) or fmt.UNAVAILABLE

    verifier_handoffs = section.get("verifier_handoffs_emitted")
    handoff_places = section.get("verifier_handoff_places")
    sast_blind = section.get("sast_blind")
    raw_leaked = section.get("leaked_sast_fields")
    if isinstance(raw_leaked, list):
        leaked_clean = [_short(item, LABEL_CHARS) for item in raw_leaked if clean(item)]
        leaked_txt = ", ".join(leaked_clean) if leaked_clean else "none"
    else:
        leaked_clean = []
        leaked_txt = fmt.UNAVAILABLE

    rows = (
        _field(
            "Participants / max concurrent in-flight",
            f"{participants} logical ({teams} teams) / {inflight} max in-flight",
        ),
        _field(
            "Wall-clock vs deadline",
            f"{fmt.duration(elapsed_ms)} / {deadline_display} (expired: {expired})",
        ),
        _field(
            "Board areas (claimed / closed / uncovered)",
            f"{fmt.count(areas_claimed)} claimed, {fmt.count(areas_closed)} closed, "
            f"{fmt.count(areas_uncovered)} uncovered (of {fmt.count(areas_available)} available{left_out}; "
            f"collisions: {fmt.count(collisions)}; untagged first-party: {fmt.count(untagged_total)})",
        ),
        _field(
            "SAST-blind verification",
            f"sast_blind: {_yes_no(sast_blind)}, leaked fields: {leaked_txt}",
        ),
        _field(
            "Sealed observations",
            f"outside-in: {fmt.count(outside_in)}, inside-out: {fmt.count(inside_out)} "
            f"(independent facts: {fmt.count(indep_facts)}, collaborative: {fmt.count(collab_facts)})",
        ),
        _field(
            "Embedded Blue challenges",
            f"propositions: {fmt.count(props_emitted)}, disputed: {fmt.count(props_disputed)} "
            f"({blue_disp}); disagreements preserved: {fmt.count(disagreements)}; "
            f"zero-proposition skips: {fmt.count(zero_prop_skips)}",
        ),
        _field("Autonomous follow-ups", followups_txt),
        Field(
            "Verifier handoffs emitted",
            fmt.count(verifier_handoffs) if handoff_places in (None, verifier_handoffs)
            else f"{fmt.count(verifier_handoffs)} about {fmt.count(handoff_places)} places",
        ),
        _field("Assignment lifecycles", lifecycle_txt),
        _field("Failure layers", failures_txt),
    )

    layer_failures = 0
    if isinstance(failures_raw, Mapping):
        layer_failures = sum(
            int(v)
            for k, v in failures_raw.items()
            if clean(k) in _CLUB_FAILURE_LAYERS and _number(v) is not None and v > 0
        )
    has_gap = (
        sast_blind is False
        or bool(leaked_clean)
        or section.get("deadline_expired") is True
        or layer_failures > 0
    )
    meta = (
        f"{fmt.count(areas_closed)}/{fmt.count(areas_available)} areas closed{left_out}, "
        f"{fmt.count(verifier_handoffs)} verifier handoffs"
    )
    items: list[Any] = [
        Fields(rows),
        Para(
            "Independent Review Club telemetry records SAST-blind process activity and neutral verifier handoffs, "
            "never security conclusions. Zero-proposition Blue skips are never counted as refutations, and "
            "unavailable values were not recorded.",
            muted=True,
        ),
    ]
    return (
        Box(
            BoxKind.GAP if has_gap else BoxKind.RESULT,
            CLUB_TITLE,
            meta=_short(meta, LABEL_CHARS),
            chip=None if has_gap else "CLUB",
            items=tuple(items),
        ),
    )


# --- data quality ------------------------------------------------------------------------------

def _gap_line(record: Mapping[str, Any]) -> str:
    where = "/".join(clean(record.get(key) or "-") for key in ("job_id", "attempt_id"))
    parts = [clean(record.get("family") or "-"), where]
    if record.get("invocation_id"):
        parts.append(clean(record.get("invocation_id")))
    return _short(f"{' '.join(parts)}: {clean(record.get('reason') or 'unspecified')}", VALUE_CHARS)


def _quality(inputs: TelemetryInputs) -> Box:
    summary = inputs.summary
    named = [_short(gap, VALUE_CHARS) for gap in inputs.named_gaps]
    lifecycle = [_gap_line(item) for item in _records(summary, "lifecycle_gaps") or ()]
    running = [_gap_line({**item, "reason": f"started {clean(item.get('started_at'))}, no terminal yet"})
               for item in _records(summary, "genuinely_running") or ()]
    source = {"summary.json": "read from data/telemetry/summary.json",
              "recomputed": "recomputed in memory from the event log (summary.json was not usable)",
              }.get(inputs.summary_source, "unavailable")
    rows = (Field("Metrics summary", source),
            Field("Lifecycle accounting", _short(summary.get("lifecycle_accounting") or fmt.UNAVAILABLE)),
            Field("Event log", "present" if inputs.events_sha256 else fmt.UNAVAILABLE),
            Field("Torn final record", "ignored" if inputs.torn_tail or summary.get("torn_tail_ignored") else "none"),
            Field("Named gaps", fmt.count(len(named))),
            Field("Lifecycle gaps", fmt.count(len(lifecycle)) if "lifecycle_gaps" in summary else fmt.UNAVAILABLE),
            Field("Still running", fmt.count(len(running)) if "genuinely_running" in summary else fmt.UNAVAILABLE))
    items: list[Any] = [Fields(rows), Para(
        "Missing, unreadable or incomplete telemetry is a named gap, not zero work and not a clean run. "
        "Values shown as unavailable were not recorded.")]
    for label, entries in (("Named gap", named), ("Lifecycle gap", lifecycle), ("Running", running)):
        shown, omitted = _cap(entries, GAP_LIMIT, "entries")
        if shown:
            items.append(Bullets(tuple(f"{label}: {entry}" for entry in shown), omitted))
    gap_total = len(named) + len(lifecycle)
    # Only an observed gap gets gap styling; a clean data-quality record reads as provenance.
    return Box(BoxKind.GAP if gap_total or running else BoxKind.PROVENANCE, "Data quality",
               meta=fmt.plural(gap_total, "gap"), items=tuple(items))


def overview_sections(inputs: TelemetryInputs) -> tuple[Block, ...]:
    """Executive summary, run timeline, where the time went, run-wide usage, data quality."""
    return (
        Heading(1, "Run overview", anchor("telemetry", "overview"),
                subtitle=f"Whole-run rollup for {_short(inputs.run_id, LABEL_CHARS)}; per-job detail follows in Part II"),
        *_summary_blocks(inputs),
        Heading(2, "Run timeline", anchor("telemetry", "timeline")),
        _timeline(inputs),
        Heading(2, "Where the time went", anchor("telemetry", "time")),
        _time_fields(inputs),
        _job_bars(inputs),
        _operations(inputs),
        _progress(inputs),
        _hotspots(inputs),
        Heading(2, "Run-wide usage", anchor("telemetry", "usage")),
        _models(inputs),
        _tools(inputs),
        _builds_and_findings(inputs),
        _engine_builds(inputs),
        _triage_reduction(inputs),
        *_issue_gate(inputs),
        *_source_only_judgment(inputs),
        *_library_reachability(inputs),
        *_independent_review_club(inputs),
        Heading(2, "Data quality", anchor("telemetry", "quality")),
        _quality(inputs),
    )


def appendix_sections(inputs: TelemetryInputs) -> tuple[Block, ...]:
    """Provenance (summary / event-log hashes and sources) and how to read the report."""
    from . import RENDERER  # deferred: the package imports this module

    rows = (_field("Run id", inputs.run_id, mono=True),
            _field("Metrics summary source", inputs.summary_source),
            _field("Metrics summary sha256", inputs.summary_sha256, mono=True),
            _field("Event log sha256", inputs.events_sha256, mono=True),
            Field("Events read", fmt.count(inputs.events_read) if inputs.events_sha256 else fmt.UNAVAILABLE),
            _field("Run started", inputs.run_started_at, mono=True),
            _field("Run ended", inputs.run_ended_at, mono=True),
            _field("Report renderer", RENDERER, mono=True))
    return (
        Heading(1, "Provenance", anchor("telemetry", "provenance"), new_page=True,
                subtitle="Where every number in this report came from"),
        Box(BoxKind.PROVENANCE, "Sources", items=(Fields(rows),)),
        Box(BoxKind.PROVENANCE, "Reading this report", items=(Bullets((
            "Telemetry is observational process data about how the review ran; it is never security evidence.",
            "The event log (data/logs/pipeline.jsonl) is authoritative; the metrics summary is derived from it.",
            "'unavailable' (or 'n/a' in narrow table columns) means the value was not recorded, "
            "not that it was zero.",
            "Durations are wall-clock offsets from the run's first event; concurrent work overlaps.",
        )),)),
    )
