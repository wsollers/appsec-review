"""Artifact #4 production renderer: Run Performance, Critical-Path & Parallelization Waterfall.

Renders a self-contained, offline, interactive HTML dossier from the multi-run bundle
returned by ``extract_multi_run_bundle(...)`` (or a raw ``extracted-run-data.json`` dict).
"""
from __future__ import annotations

from collections import deque
from collections.abc import Mapping
import math
import re
from typing import Any

from appsec_review.reporting.suite._common import (
    PALETTE,
    PIPELINE_STAGES,
    STAGE_COLORS,
    STAGE_NAMES,
    esc,
    esc_json_script,
    fmt_dur,
    fmt_int,
    fmt_ms,
    fmt_pct,
    short_job_name,
    stage_for_job,
)
from appsec_review.reporting.suite._run_extractor import (
    _compute_critical_path,
    _parse_iso_ts,
)

# Shared SVG geometry for 1:1 synchronized Gantt (§01) and Concurrency Curve (§02)
SVG_W = 1120
PLOT_X0 = 232
PLOT_X1 = 1084
PLOT_W = PLOT_X1 - PLOT_X0  # 852 px
CONCURRENCY_BINS = 180

STAGE_ORDER: tuple[str, ...] = ("S1", "S2", "S3", "S4", "S5", "S6")
STAGE_CODE_TO_NUM: dict[str, int] = {f"S{i}": i for i in range(1, 7)}
STAGE_SHORT_NAME: dict[str, str] = {
    f"S{idx}": name for idx, (_code, name, _jobs) in enumerate(PIPELINE_STAGES, start=1)
}
STAGE_COLOR_BY_CODE: dict[str, str] = {
    f"S{idx}": STAGE_COLORS[idx] for idx in range(1, 7)
}

_FAILED_STATUSES = frozenset({"FAILED", "TIMED_OUT", "TIMEOUT", "OOM_KILLED", "ERROR", "CANCELLED"})
_TICK_STEPS_S: tuple[float, ...] = (
    1.0,
    2.0,
    5.0,
    10.0,
    15.0,
    30.0,
    60.0,
    120.0,
    300.0,
    600.0,
    900.0,
    1800.0,
    3600.0,
    7200.0,
    10800.0,
    14400.0,
    21600.0,
    28800.0,
    43200.0,
)


_REDACTED_RE = re.compile(r"<redacted:[^>]*>", re.IGNORECASE)


def _scrub_redacted_any(obj: Any) -> Any:
    if isinstance(obj, str):
        return _REDACTED_RE.sub("[REDACTED]", obj)
    if isinstance(obj, Mapping):
        return {_scrub_redacted_any(k): _scrub_redacted_any(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_scrub_redacted_any(x) for x in obj]
    if isinstance(obj, tuple):
        return tuple(_scrub_redacted_any(x) for x in obj)
    return obj


def _load_live_dag_dependencies(
    job_ids: set[str] | None = None,
    s2_fallback: Mapping[str, Any] | None = None,
) -> dict[str, set[str]]:
    """Import live pipeline DAG dependencies passing builtin_registry().ids() | job_ids."""
    try:
        from appsec_review.orchestration.topology import wave1_dependencies
        from appsec_review.runtime.registry import builtin_registry

        registered = set(builtin_registry().ids()) | set(job_ids or ())
        raw = wave1_dependencies(registered)
        if raw:
            return {str(k): {str(d) for d in v} for k, v in raw.items()}
    except Exception:
        pass
    if isinstance(s2_fallback, Mapping):
        fb = s2_fallback.get("dag_dependencies")
        if isinstance(fb, Mapping) and fb:
            return {
                str(k): {str(d) for d in (v if isinstance(v, (list, tuple, set)) else ())}
                for k, v in fb.items()
            }
    return {}


def _compute_dag_critical_path(
    job_durations: Mapping[str, float],
    dag_deps: Mapping[str, set[str]],
) -> tuple[list[str], float]:
    """Compute longest weighted DAG critical path across executed jobs."""
    if not job_durations:
        return [], 0.0
    memo: dict[str, tuple[float, list[str]]] = {}
    visiting: set[str] = set()

    def _best(u: str) -> tuple[float, list[str]]:
        if u in memo:
            return memo[u]
        if u in visiting:
            return float(job_durations.get(u, 0.0)), [u]
        visiting.add(u)
        d = float(job_durations.get(u, 0.0))
        parents = [p for p in sorted(dag_deps.get(u, ())) if p in job_durations]
        if not parents:
            res = (d, [u])
        else:
            bp = max((_best(p) for p in parents), key=lambda x: (x[0], len(x[1])))
            res = (bp[0] + d, [*bp[1], u])
        visiting.remove(u)
        memo[u] = res
        return res

    best_dur, best_path = max((_best(u) for u in sorted(job_durations)), key=lambda x: (x[0], len(x[1])))
    return best_path, best_dur


def _safe_float(val: Any, default: float = 0.0) -> float:
    if val is None or isinstance(val, bool):
        return default
    try:
        f = float(val)
        return f if math.isfinite(f) else default
    except (TypeError, ValueError):
        return default


def _opt_float(val: Any) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        f = float(val)
        return f if math.isfinite(f) else None
    except (TypeError, ValueError):
        return None


def _safe_int(val: Any, default: int = 0) -> int:
    if val is None or isinstance(val, bool):
        return default
    try:
        return int(round(float(val)))
    except (TypeError, ValueError):
        return default


def _fmt_hms(seconds: float | int | None) -> str:
    if seconds is None:
        return "n/a"
    s = _safe_float(seconds, 0.0)
    sign = "-" if s < 0 else ""
    total = int(round(abs(s)))
    if abs(s) < 10.0 and abs(s) > 0 and total == 0:
        return f"{sign}{abs(s):.1f}s"
    h = total // 3600
    m = (total % 3600) // 60
    rem = total % 60
    if h > 0:
        return f"{sign}{h}h {m:02d}m {rem:02d}s"
    if m > 0:
        return f"{sign}{m}m {rem:02d}s"
    return f"{sign}{rem}s"


def _fmt_delta(seconds: float | None) -> str:
    if seconds is None:
        return "n/a"
    s = _safe_float(seconds, 0.0)
    sign = "+" if s > 0 else ("-" if s < 0 else "")
    return f"{sign}{_fmt_hms(abs(s))}"


def _fmt_clock_offset(seconds: float | None) -> str:
    if seconds is None:
        return "n/a"
    total = max(0, int(round(_safe_float(seconds, 0.0))))
    h = total // 3600
    m = (total % 3600) // 60
    s = total % 60
    if h > 0:
        return f"+{h}:{m:02d}"
    return f"+{m}:{s:02d}"


def _fmt_tick_label(sec: float, step_s: float) -> str:
    s = max(0, int(round(sec)))
    if step_s >= 3600.0:
        return f"{s // 3600}h"
    if step_s >= 60.0:
        if s == 0:
            return "0m"
        h = s // 3600
        m = (s % 3600) // 60
        if h > 0 and m > 0:
            return f"{h}h{m:02d}"
        if h > 0:
            return f"{h}h"
        return f"{m}m"
    return f"{s}s"


def _choose_time_axis(job_span_s: float) -> tuple[float, float, list[float]]:
    """Choose a clean dynamic X-axis ceiling and 6-12 ticks for any run span."""
    span = max(0.0, _safe_float(job_span_s, 0.0))
    if span <= 0.0:
        max_t = 60.0
        step = 10.0
        return max_t, step, [i * step for i in range(7)]

    chosen_step = _TICK_STEPS_S[-1]
    for step in _TICK_STEPS_S:
        n_ticks = math.ceil(span / step)
        if 4 <= n_ticks <= 12:
            chosen_step = step
            break
    else:
        chosen_step = max(3600.0, math.ceil(span / 10.0 / 3600.0) * 3600.0)

    n_steps = max(1, int(math.ceil(span / chosen_step)))
    max_t = float(n_steps * chosen_step)
    ticks = [float(i * chosen_step) for i in range(n_steps + 1)]
    return max_t, chosen_step, ticks


def _tx(sec: float, max_t_s: float) -> float:
    denom = max(1e-9, max_t_s)
    clamped = max(0.0, min(max_t_s, _safe_float(sec, 0.0)))
    return PLOT_X0 + (clamped / denom) * PLOT_W


def _stage_code_for_job(job_id: str) -> str:
    stage_num, _label, _color = stage_for_job(job_id)
    return f"S{stage_num}"


def _short_run_label(run_id: str) -> str:
    rid = str(run_id or "")
    if len(rid) <= 20:
        return rid
    return rid[-16:]


def _merge_status(statuses: list[str]) -> str:
    upper = [str(s or "").upper() for s in statuses if s]
    if not upper:
        return "UNKNOWN"
    for st in upper:
        if st in _FAILED_STATUSES:
            return st
    if "COMPLETED_WITH_GAPS" in upper:
        return "COMPLETED_WITH_GAPS"
    if "SUCCEEDED" in upper:
        return "SUCCEEDED"
    if "NOT_APPLICABLE" in upper:
        return "NOT_APPLICABLE"
    return upper[0]


def _extract_job_llm(raw_llm: Any) -> dict[str, Any]:
    if not isinstance(raw_llm, Mapping):
        return {
            "calls": 0,
            "timed_out": 0,
            "retries": 0,
            "p50_ms": None,
            "p95_ms": None,
            "max_ms": None,
            "sum_ms": 0.0,
            "warm_pct": None,
            "cache_hit_pct": None,
            "models_used": {},
            "input_tokens": 0,
            "output_tokens": 0,
        }
    lat = raw_llm.get("latency") if isinstance(raw_llm.get("latency"), Mapping) else {}
    warm = raw_llm.get("warm_client_reuse") if isinstance(raw_llm.get("warm_client_reuse"), Mapping) else {}
    models = raw_llm.get("models_used") if isinstance(raw_llm.get("models_used"), Mapping) else {}
    calls = _safe_int(raw_llm.get("calls_total") if "calls_total" in raw_llm else raw_llm.get("calls"), 0)
    return {
        "calls": max(0, calls),
        "timed_out": max(0, _safe_int(raw_llm.get("timed_out"), 0)),
        "retries": max(0, _safe_int(raw_llm.get("retry_calls") if "retry_calls" in raw_llm else raw_llm.get("retries"), 0)),
        "p50_ms": _opt_float(lat.get("p50_ms") if "p50_ms" in lat else raw_llm.get("p50_ms")),
        "p95_ms": _opt_float(lat.get("p95_ms") if "p95_ms" in lat else raw_llm.get("p95_ms")),
        "max_ms": _opt_float(lat.get("max_ms") if "max_ms" in lat else raw_llm.get("max_ms")),
        "sum_ms": max(0.0, _safe_float(lat.get("sum_ms") if "sum_ms" in lat else raw_llm.get("sum_latency_ms"), 0.0)),
        "warm_pct": _opt_float(warm.get("reuse_rate_pct") if "reuse_rate_pct" in warm else raw_llm.get("warm_reuse_pct")),
        "cache_hit_pct": _opt_float(raw_llm.get("cache_hit_rate_of_input_pct") if "cache_hit_rate_of_input_pct" in raw_llm else raw_llm.get("cache_hit_pct")),
        "models_used": {str(k): _safe_int(v, 0) for k, v in models.items() if _safe_int(v, 0) > 0},
        "input_tokens": max(0, _safe_int(raw_llm.get("input_tokens"), 0)),
        "output_tokens": max(0, _safe_int(raw_llm.get("output_tokens"), 0)),
    }


def _compute_sweep_concurrency(
    intervals: list[tuple[float, float]],
    span_start: float,
    span_end: float,
    n_bins: int = CONCURRENCY_BINS,
) -> dict[str, Any]:
    """Compute exact sweep-line concurrency stats, 5-bucket histogram, and N-bin series."""
    span_s = max(0.0, span_end - span_start)
    clipped: list[tuple[float, float]] = []
    zero_dur_count = 0
    for s, e in intervals:
        cs = max(span_start, min(span_end, s))
        ce = max(span_start, min(span_end, e))
        if ce > cs:
            clipped.append((cs, ce))
        elif s >= span_start and s <= span_end:
            zero_dur_count += 1

    if span_s <= 0.0 or not clipped:
        peak_c = 1 if (zero_dur_count > 0 or intervals) else 0
        hist = [
            {"key": "c0", "label": "c = 0 (Idle)", "seconds": 0.0, "pct": 0.0, "color": "#94A3B8"},
            {"key": "c1", "label": "c = 1 (Serial)", "seconds": 0.0, "pct": 0.0, "color": "#B45309"},
            {"key": "c2", "label": "c = 2", "seconds": 0.0, "pct": 0.0, "color": "#0F766E"},
            {"key": "c34", "label": "c = 3–4", "seconds": 0.0, "pct": 0.0, "color": "#1D4ED8"},
            {"key": "c5p", "label": "c >= 5 (Fanout)", "seconds": 0.0, "pct": 0.0, "color": "#6D28D9"},
        ]
        return {
            "max_c": peak_c,
            "max_c_window": (0.0, 0.0),
            "time_weighted_avg": 0.0,
            "idle_seconds": 0.0,
            "idle_pct": 0.0,
            "serial_seconds": 0.0,
            "serial_pct": 0.0,
            "parallel_seconds": 0.0,
            "parallel_pct": 0.0,
            "histogram": hist,
            "series": [],
            "segments": [],
        }

    events: list[tuple[float, int]] = []
    for cs, ce in clipped:
        events.append((cs, 1))
        events.append((ce, -1))
    # Process ends before starts at identical timestamps so back-to-back handoffs don't inflate c.
    events.sort(key=lambda item: (item[0], item[1]))

    segments: list[tuple[float, float, int]] = []
    cur_c = 0
    prev_t = span_start
    idx = 0
    n_ev = len(events)
    while idx < n_ev:
        t = events[idx][0]
        if t > prev_t:
            segments.append((prev_t, t, cur_c))
        while idx < n_ev and events[idx][0] == t:
            cur_c += events[idx][1]
            idx += 1
        prev_t = t
    if span_end > prev_t:
        segments.append((prev_t, span_end, cur_c))

    time_by_c: dict[int, float] = {}
    max_c = 0
    weighted_area = 0.0
    max_c_window = (0.0, 0.0)
    max_c_win_dur = -1.0

    for a, b, c in segments:
        dt = b - a
        if dt <= 0:
            continue
        time_by_c[c] = time_by_c.get(c, 0.0) + dt
        weighted_area += c * dt
        if c > max_c:
            max_c = c
            max_c_window = (a - span_start, b - span_start)
            max_c_win_dur = dt
        elif c == max_c and dt > max_c_win_dur:
            max_c_window = (a - span_start, b - span_start)
            max_c_win_dur = dt

    idle_s = time_by_c.get(0, 0.0)
    serial_s = time_by_c.get(1, 0.0)
    c2_s = time_by_c.get(2, 0.0)
    c34_s = time_by_c.get(3, 0.0) + time_by_c.get(4, 0.0)
    c5p_s = sum(dt for c, dt in time_by_c.items() if c >= 5)
    parallel_s = sum(dt for c, dt in time_by_c.items() if c >= 2)

    def pct(sec: float) -> float:
        return round(100.0 * sec / span_s, 1) if span_s > 0 else 0.0

    histogram = [
        {"key": "c0", "label": "c = 0 (Idle)", "seconds": round(idle_s, 2), "pct": pct(idle_s), "color": "#94A3B8"},
        {"key": "c1", "label": "c = 1 (Serial)", "seconds": round(serial_s, 2), "pct": pct(serial_s), "color": "#B45309"},
        {"key": "c2", "label": "c = 2", "seconds": round(c2_s, 2), "pct": pct(c2_s), "color": "#0F766E"},
        {"key": "c34", "label": "c = 3–4", "seconds": round(c34_s, 2), "pct": pct(c34_s), "color": "#1D4ED8"},
        {"key": "c5p", "label": "c >= 5 (Fanout)", "seconds": round(c5p_s, 2), "pct": pct(c5p_s), "color": "#6D28D9"},
    ]

    # Build exact N-bin series over [span_start, span_end]
    bins = max(1, int(n_bins))
    bin_w = span_s / bins
    series: list[dict[str, Any]] = []
    seg_idx = 0
    n_seg = len(segments)
    for bi in range(bins):
        b0 = span_start + bi * bin_w
        b1 = span_end if bi == bins - 1 else span_start + (bi + 1) * bin_w
        while seg_idx < n_seg and segments[seg_idx][1] <= b0:
            seg_idx += 1
        j = seg_idx
        area = 0.0
        peak_bin = 0
        while j < n_seg and segments[j][0] < b1:
            sa, sb, sc = segments[j]
            ov = min(b1, sb) - max(b0, sa)
            if ov > 0:
                area += sc * ov
                if sc > peak_bin:
                    peak_bin = sc
            j += 1
        avg_bin = area / max(1e-9, b1 - b0)
        series.append({
            "t_mid_s": round(((b0 + b1) * 0.5) - span_start, 2),
            "t0_s": round(b0 - span_start, 2),
            "t1_s": round(b1 - span_start, 2),
            "avg_c": round(avg_bin, 3),
            "peak_c": int(peak_bin),
        })

    return {
        "max_c": int(max_c),
        "max_c_window": (round(max_c_window[0], 2), round(max_c_window[1], 2)),
        "time_weighted_avg": round(weighted_area / span_s, 3),
        "idle_seconds": round(idle_s, 2),
        "idle_pct": pct(idle_s),
        "serial_seconds": round(serial_s, 2),
        "serial_pct": pct(serial_s),
        "parallel_seconds": round(parallel_s, 2),
        "parallel_pct": pct(parallel_s),
        "histogram": histogram,
        "series": series,
        "segments": [(a - span_start, b - span_start, c) for a, b, c in segments],
    }


def _normalize_single_run(
    run_id: str,
    s1_run: Mapping[str, Any],
    s2_run: Mapping[str, Any],
    dag_deps: dict[str, set[str]],
    s4_run: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute complete dynamic timeline, concurrency, stage, and critical-path metrics for one run."""
    s4_map: Mapping[str, Any] = s4_run if isinstance(s4_run, Mapping) else {}
    raw_jobs = s2_run.get("jobs") if isinstance(s2_run.get("jobs"), list) else []
    par_in = (
        s2_run.get("parallelization")
        if isinstance(s2_run.get("parallelization"), Mapping)
        else (s1_run.get("parallelization") if isinstance(s1_run.get("parallelization"), Mapping) else {})
    )
    telem = s1_run.get("telemetry_summary") if isinstance(s1_run.get("telemetry_summary"), Mapping) else {}
    llm_global = s1_run.get("llm") if isinstance(s1_run.get("llm"), Mapping) else {}
    if not llm_global and isinstance(telem.get("llm"), Mapping):
        llm_global = telem["llm"]

    # Pass 1: parse timestamps and durations
    parsed_raw: list[dict[str, Any]] = []
    valid_starts: list[float] = []
    for raw in raw_jobs:
        if not isinstance(raw, Mapping):
            continue
        jid = str(raw.get("job_id") or "").strip()
        if not jid:
            continue
        inst_name = str(raw.get("instance") or "default")
        started_at = str(raw.get("started_at")) if raw.get("started_at") else None
        finished_at = str(raw.get("finished_at") or raw.get("completed_at") or "") or None
        s_ts = _parse_iso_ts(started_at)
        f_ts = _parse_iso_ts(finished_at)
        dur = _opt_float(raw.get("duration_s"))
        if dur is None and s_ts is not None and f_ts is not None:
            dur = max(0.0, f_ts - s_ts)
        if dur is None:
            dur = 0.0
        dur = max(0.0, dur)
        if s_ts is not None:
            valid_starts.append(s_ts)
        raw_status = raw.get("terminal_status") or raw.get("status") or "UNKNOWN"
        att_str = str(raw.get("attempt") or "")
        att_cnt = _safe_int(
            raw.get("attempt_count"),
            int(att_str.split("_")[-1]) if att_str.startswith("attempt_") and att_str.split("_")[-1].isdigit() else 1,
        )
        att_cnt = max(1, att_cnt)
        prior_atts_raw = raw.get("prior_attempts") if isinstance(raw.get("prior_attempts"), list) else []
        prior_atts: list[dict[str, Any]] = []
        for pa in prior_atts_raw:
            if isinstance(pa, Mapping):
                prior_atts.append({
                    "attempt": str(pa.get("attempt") or pa.get("attempt_id") or ""),
                    "status": str(pa.get("terminal_status") or pa.get("status") or "FAILED").upper(),
                    "duration_s": _opt_float(pa.get("duration_s")),
                    "error": pa.get("error"),
                })
        if att_cnt > 1 and not prior_atts:
            for k in range(1, att_cnt):
                prior_atts.append({"attempt": f"attempt_{k:04d}", "status": "FAILED", "duration_s": None, "error": None})
        parsed_raw.append({
            "job_id": jid,
            "instance": inst_name,
            "attempt": att_str or f"attempt_{att_cnt:04d}",
            "attempt_count": att_cnt,
            "prior_attempts": prior_atts,
            "is_unit_instance": bool(raw.get("is_unit_instance")) or (inst_name != "default"),
            "llm_invocations_shared": bool(raw.get("llm_invocations_shared")),
            "status": str(raw_status).strip().upper(),
            "started_at": started_at,
            "finished_at": finished_at,
            "s_ts": s_ts,
            "f_ts": f_ts,
            "duration_s": dur,
            "gap_count": max(0, _safe_int(raw.get("gap_count"), 0)),
            "error": raw.get("error"),
            "llm": _extract_job_llm(raw.get("llm")),
            "resource_spans_count": max(0, _safe_int(raw.get("resource_spans_count"), 0)),
            "resource_admissions_count": max(0, _safe_int(raw.get("resource_admissions_count"), 0)),
        })

    # Pass 2: compute relative offsets [start_s, end_s] safely even when timestamps are missing
    t0: float | None = min(valid_starts) if valid_starts else None
    fallback_cursor = 0.0
    instances: list[dict[str, Any]] = []
    first_iso: str | None = None
    last_iso: str | None = None
    min_ts: float | None = None
    max_ts: float | None = None

    for item in parsed_raw:
        s_ts = item["s_ts"]
        f_ts = item["f_ts"]
        dur = item["duration_s"]
        if t0 is not None and s_ts is not None:
            start_s = max(0.0, s_ts - t0)
            if f_ts is not None and f_ts >= s_ts:
                end_s = max(start_s, f_ts - t0)
                if dur <= 0.0:
                    dur = end_s - start_s
            else:
                end_s = start_s + dur
            if min_ts is None or s_ts < min_ts:
                min_ts = s_ts
                first_iso = item["started_at"]
            eff_f = f_ts if (f_ts is not None and f_ts >= s_ts) else (s_ts + dur)
            if max_ts is None or eff_f > max_ts:
                max_ts = eff_f
                last_iso = item["finished_at"] or item["started_at"]
        else:
            start_s = fallback_cursor
            end_s = start_s + dur
            fallback_cursor = end_s

        stage = _stage_code_for_job(item["job_id"])
        instances.append({
            "job_id": item["job_id"],
            "instance": item["instance"],
            "attempt": item["attempt"],
            "attempt_count": item["attempt_count"],
            "prior_attempts": item["prior_attempts"],
            "is_unit_instance": item["is_unit_instance"],
            "llm_invocations_shared": item["llm_invocations_shared"],
            "stage": stage,
            "stage_name": STAGE_SHORT_NAME[stage],
            "stage_color": STAGE_COLOR_BY_CODE[stage],
            "status": item["status"],
            "started_at": item["started_at"],
            "finished_at": item["finished_at"],
            "start_s": round(start_s, 3),
            "end_s": round(end_s, 3),
            "duration_s": round(dur, 3),
            "gap_count": item["gap_count"],
            "error": item["error"],
            "llm": item["llm"],
            "resource_spans_count": item["resource_spans_count"],
            "resource_admissions_count": item["resource_admissions_count"],
        })

    # Compute span & wall clock
    if instances:
        min_start_s = min(i["start_s"] for i in instances)
        max_end_s = max(i["end_s"] for i in instances)
        computed_span_s = max(0.0, max_end_s - min_start_s)
        if min_start_s > 0.0:
            for inst in instances:
                inst["start_s"] = round(inst["start_s"] - min_start_s, 3)
                inst["end_s"] = round(inst["end_s"] - min_start_s, 3)
    else:
        computed_span_s = 0.0

    reported_wall_s = _opt_float(par_in.get("wall_clock_s"))
    if reported_wall_s is None:
        reported_wall_s = _opt_float(s1_run.get("wall_clock_duration_s"))
    if reported_wall_s is None:
        reported_wall_s = _opt_float(s1_run.get("wall_clock_s"))
    job_span_s = round(computed_span_s, 3)
    wall_clock_s = round(reported_wall_s if (reported_wall_s is not None and reported_wall_s > 0) else job_span_s, 3)
    eff_denom_s = job_span_s if job_span_s > 0 else wall_clock_s

    # Multi-dispatch active wall vs calendar E2E & inter-dispatch idle gap
    rep_active_s = _opt_float(s1_run.get("active_dispatch_wall_s") or par_in.get("active_dispatch_wall_s"))
    rep_idle_s = _opt_float(s1_run.get("inter_dispatch_idle_s") or par_in.get("inter_dispatch_idle_s"))
    raw_disps = s1_run.get("dagster_dispatches")
    rep_disp_cnt = len(raw_disps) if isinstance(raw_disps, list) else _safe_int(raw_disps, 0)
    if (rep_active_s is None or rep_idle_s is None or rep_disp_cnt == 0) and instances:
        rel_ivs = sorted((i["start_s"], i["end_s"]) for i in instances if i["end_s"] >= i["start_s"])
        clusters: list[list[float]] = []
        for st_r, en_r in rel_ivs:
            if not clusters or (st_r - clusters[-1][1]) > 300.0:
                clusters.append([st_r, en_r])
            else:
                clusters[-1][1] = max(clusters[-1][1], en_r)
        act_calc = round(sum(c[1] - c[0] for c in clusters), 3)
        if rep_active_s is None:
            rep_active_s = act_calc
        if rep_idle_s is None:
            rep_idle_s = round(max(0.0, wall_clock_s - rep_active_s), 3)
        if rep_disp_cnt == 0:
            rep_disp_cnt = len(clusters)
    active_dispatch_wall_s = round(rep_active_s if (rep_active_s is not None and rep_active_s > 0) else wall_clock_s, 3)
    inter_dispatch_idle_s = round(rep_idle_s if (rep_idle_s is not None and rep_idle_s > 0) else 0.0, 3)
    dispatch_count = max(1, rep_disp_cnt) if instances else 0

    sum_job_durations_s = round(sum(i["duration_s"] for i in instances), 3)
    parallelism_factor = (
        round(sum_job_durations_s / eff_denom_s, 3)
        if (eff_denom_s > 0 and sum_job_durations_s > 0)
        else 0.0
    )

    # Group instances into job families
    by_jid: dict[str, list[dict[str, Any]]] = {}
    for inst in instances:
        by_jid.setdefault(inst["job_id"], []).append(inst)

    family_jobs: list[dict[str, Any]] = []
    job_max_dur: dict[str, float] = {}
    total_llm_calls = 0
    total_llm_timeouts = 0
    total_llm_sum_ms = 0.0

    for jid, inst_list in by_jid.items():
        inst_list.sort(key=lambda r: (r["start_s"], r["instance"]))
        f_start = min(r["start_s"] for r in inst_list)
        f_end = max(r["end_s"] for r in inst_list)
        f_wall = max(0.0, f_end - f_start)
        f_sum = sum(r["duration_s"] for r in inst_list)
        f_par = round(f_sum / f_wall, 2) if f_wall > 0 else 1.0
        stage = _stage_code_for_job(jid)
        job_max_dur[jid] = max((r["duration_s"] for r in inst_list), default=f_wall)

        # Merge LLM metrics: if instances have identical family-level llm blocks attached, avoid overcounting
        # while cleanly summing distinct per-instance llm metrics.
        llm_calls_list = [r["llm"]["calls"] for r in inst_list]
        non_zero_llms = [
            r["llm"]
            for r in inst_list
            if r["llm"]["calls"] > 0 and not r.get("llm_invocations_shared")
        ]
        if not non_zero_llms:
            non_zero_llms = [r["llm"] for r in inst_list[:1] if r["llm"]["calls"] > 0]
        if len(non_zero_llms) > 1 and all(
            m["calls"] == non_zero_llms[0]["calls"] and m["sum_ms"] == non_zero_llms[0]["sum_ms"]
            for m in non_zero_llms
        ):
            # Same family-level LLM summary attached to every instance
            llm_merged = dict(non_zero_llms[0])
        elif non_zero_llms:
            models_agg: dict[str, int] = {}
            for m in non_zero_llms:
                for mk, mv in m["models_used"].items():
                    models_agg[mk] = models_agg.get(mk, 0) + mv
            primary_llm = max(non_zero_llms, key=lambda m: m["calls"])
            llm_merged = {
                "calls": sum(m["calls"] for m in non_zero_llms),
                "timed_out": sum(m["timed_out"] for m in non_zero_llms),
                "retries": sum(m["retries"] for m in non_zero_llms),
                "p50_ms": primary_llm["p50_ms"],
                "p95_ms": max((m["p95_ms"] for m in non_zero_llms if m["p95_ms"] is not None), default=None),
                "max_ms": max((m["max_ms"] for m in non_zero_llms if m["max_ms"] is not None), default=None),
                "sum_ms": sum(m["sum_ms"] for m in non_zero_llms),
                "warm_pct": primary_llm["warm_pct"],
                "cache_hit_pct": primary_llm["cache_hit_pct"],
                "models_used": models_agg,
                "input_tokens": sum(m["input_tokens"] for m in non_zero_llms),
                "output_tokens": sum(m["output_tokens"] for m in non_zero_llms),
            }
        else:
            llm_merged = _extract_job_llm(None)

        total_llm_calls += llm_merged["calls"]
        total_llm_timeouts += llm_merged["timed_out"]
        total_llm_sum_ms += llm_merged["sum_ms"]

        err_obj = next((r["error"] for r in inst_list if r["error"]), None)
        started_isos = [r["started_at"] for r in inst_list if r["started_at"]]
        finished_isos = [r["finished_at"] for r in inst_list if r["finished_at"]]
        deps_sorted = sorted(dag_deps.get(jid, set()) & set(by_jid.keys()))

        family_jobs.append({
            "job_id": jid,
            "stage": stage,
            "stage_name": STAGE_SHORT_NAME[stage],
            "stage_color": STAGE_COLOR_BY_CODE[stage],
            "status": _merge_status([r["status"] for r in inst_list]),
            "start_s": round(f_start, 3),
            "end_s": round(f_end, 3),
            "wall_span_s": round(f_wall, 3),
            "sum_duration_s": round(f_sum, 3),
            "share_wall_pct": round(100.0 * f_wall / eff_denom_s, 1) if eff_denom_s > 0 else 0.0,
            "internal_parallelism": f_par,
            "instance_count": len(inst_list),
            "instances": [r["instance"] for r in inst_list],
            "attempt": max((r["attempt"] for r in inst_list), default="attempt_0001"),
            "attempt_count": max((r["attempt_count"] for r in inst_list), default=1),
            "prior_attempts": next((r["prior_attempts"] for r in inst_list if r["prior_attempts"]), []),
            "instance_details": [
                {
                    "instance": r["instance"],
                    "attempt": r["attempt"],
                    "attempt_count": r["attempt_count"],
                    "prior_attempts": r["prior_attempts"],
                    "start_s": r["start_s"],
                    "end_s": r["end_s"],
                    "duration_s": r["duration_s"],
                    "status": r["status"],
                    "error": r["error"],
                }
                for r in inst_list
            ],
            "started_at": min(started_isos) if started_isos else None,
            "finished_at": max(finished_isos) if finished_isos else None,
            "gap_count": sum(r["gap_count"] for r in inst_list),
            "error": err_obj,
            "deps": deps_sorted,
            "on_cp": False,
            "llm_calls": llm_merged["calls"],
            "llm_timed_out": llm_merged["timed_out"],
            "llm_retries": llm_merged["retries"],
            "llm_p50_ms": llm_merged["p50_ms"],
            "llm_p95_ms": llm_merged["p95_ms"],
            "llm_max_ms": llm_merged["max_ms"],
            "llm_sum_ms": llm_merged["sum_ms"],
            "llm_warm_pct": llm_merged["warm_pct"],
            "llm_cache_hit_pct": llm_merged["cache_hit_pct"],
            "llm_models_used": llm_merged["models_used"],
            "resource_spans_count": sum(r["resource_spans_count"] for r in inst_list),
            "resource_admissions_count": sum(r["resource_admissions_count"] for r in inst_list),
        })

    family_jobs.sort(key=lambda r: (r["start_s"], -r["wall_span_s"], r["job_id"]))
    fam_map = {f["job_id"]: f for f in family_jobs}

    # Critical path computation (prefer valid extractor list if all exist, else compute dynamically)
    cp_jobs_raw = par_in.get("critical_path_jobs") if isinstance(par_in.get("critical_path_jobs"), list) else []
    cp_jobs_valid = [str(j) for j in cp_jobs_raw if str(j) in fam_map]
    if (len(cp_jobs_valid) <= 1 and len(fam_map) > 1) and job_max_dur and dag_deps:
        computed_cp, _computed_secs = _compute_dag_critical_path(job_max_dur, dag_deps)
        if len(computed_cp) > len(cp_jobs_valid):
            cp_jobs_valid = [str(j) for j in computed_cp if str(j) in fam_map]
    if not cp_jobs_valid and job_max_dur:
        try:
            computed_cp, _computed_secs = _compute_critical_path(job_max_dur)
            cp_jobs_valid = [str(j) for j in computed_cp if str(j) in fam_map]
        except Exception:
            cp_jobs_valid = []
    if not cp_jobs_valid and family_jobs:
        # Fallback longest single-job chain if topology unavailable
        longest = max(family_jobs, key=lambda f: f["wall_span_s"])
        cp_jobs_valid = [longest["job_id"]]

    cp_set = set(cp_jobs_valid)
    for f in family_jobs:
        f["on_cp"] = f["job_id"] in cp_set

    cp_ordered = sorted(
        (fam_map[j] for j in cp_jobs_valid if j in fam_map),
        key=lambda f: (f["start_s"], f["end_s"], f["job_id"]),
    )
    cp_total_s = round(sum(f["wall_span_s"] for f in cp_ordered), 3)
    cp_chain: list[dict[str, Any]] = []
    total_handoff_gap_s = 0.0
    for step_idx, fj in enumerate(cp_ordered, start=1):
        if step_idx == 1:
            gap_s = 0.0
        else:
            prev_end = cp_ordered[step_idx - 2]["end_s"]
            gap_s = max(0.0, fj["start_s"] - prev_end)
            total_handoff_gap_s += gap_s
        cp_chain.append({
            "step": step_idx,
            "job_id": fj["job_id"],
            "stage": fj["stage"],
            "stage_color": fj["stage_color"],
            "start_s": fj["start_s"],
            "end_s": fj["end_s"],
            "wall_span_s": fj["wall_span_s"],
            "share_cp_pct": round(100.0 * fj["wall_span_s"] / cp_total_s, 1) if cp_total_s > 0 else 0.0,
            "handoff_gap_s": round(gap_s, 3),
            "instance_count": fj["instance_count"],
            "attempt": fj["attempt"],
            "attempt_count": fj["attempt_count"],
            "prior_attempts": fj["prior_attempts"],
            "llm_calls": fj["llm_calls"],
            "llm_timed_out": fj["llm_timed_out"],
            "status": fj["status"],
        })

    cp_share_pct = round(100.0 * cp_total_s / eff_denom_s, 1) if eff_denom_s > 0 else 0.0

    # Sweep-line concurrency across entire run (180 bins)
    all_intervals = [(inst["start_s"], inst["end_s"]) for inst in instances]
    concurrency = _compute_sweep_concurrency(all_intervals, 0.0, job_span_s, n_bins=CONCURRENCY_BINS)

    # Stage swimlane metrics including Overlap Ratio %
    stages: list[dict[str, Any]] = []
    for stg in STAGE_ORDER:
        s_fams = [f for f in family_jobs if f["stage"] == stg]
        s_insts = [i for i in instances if i["stage"] == stg]
        if not s_fams:
            stages.append({
                "stage": stg,
                "name": STAGE_SHORT_NAME[stg],
                "color": STAGE_COLOR_BY_CODE[stg],
                "job_count": 0,
                "instance_count": 0,
                "start_s": None,
                "end_s": None,
                "wall_span_s": 0.0,
                "sum_duration_s": 0.0,
                "share_run_pct": 0.0,
                "stage_parallelism": 0.0,
                "overlap_ratio_pct": 0.0,
                "max_c": 0,
                "serial_pct": 0.0,
                "cp_jobs": 0,
                "llm_calls": 0,
                "llm_timed_out": 0,
            })
            continue
        s_start = min(i["start_s"] for i in s_insts)
        s_end = max(i["end_s"] for i in s_insts)
        s_wall = max(0.0, s_end - s_start)
        s_sum = sum(i["duration_s"] for i in s_insts)
        s_par = round(s_sum / s_wall, 2) if s_wall > 0 else (1.0 if s_insts else 0.0)
        s_conc = _compute_sweep_concurrency(
            [(i["start_s"], i["end_s"]) for i in s_insts], s_start, s_end, n_bins=32
        )
        stages.append({
            "stage": stg,
            "name": STAGE_SHORT_NAME[stg],
            "color": STAGE_COLOR_BY_CODE[stg],
            "job_count": len(s_fams),
            "instance_count": len(s_insts),
            "start_s": round(s_start, 3),
            "end_s": round(s_end, 3),
            "wall_span_s": round(s_wall, 3),
            "sum_duration_s": round(s_sum, 3),
            "share_run_pct": round(100.0 * s_wall / eff_denom_s, 1) if eff_denom_s > 0 else 0.0,
            "stage_parallelism": s_par,
            "overlap_ratio_pct": s_conc["parallel_pct"],
            "max_c": s_conc["max_c"],
            "serial_pct": s_conc["serial_pct"],
            "cp_jobs": sum(1 for f in s_fams if f["on_cp"]),
            "llm_calls": sum(f["llm_calls"] for f in s_fams),
            "llm_timed_out": sum(f["llm_timed_out"] for f in s_fams),
        })

    # In-job LLM concurrency
    global_llm_calls = _safe_int(llm_global.get("calls_total"), 0)
    if global_llm_calls > total_llm_calls:
        total_llm_calls = global_llm_calls
    global_llm_to = _safe_int(llm_global.get("timed_out"), 0)
    if global_llm_to > total_llm_timeouts:
        total_llm_timeouts = global_llm_to

    summed_llm_s = _opt_float(par_in.get("summed_llm_call_latency_s"))
    if summed_llm_s is None:
        g_lat = llm_global.get("latency") if isinstance(llm_global.get("latency"), Mapping) else {}
        g_sum_ms = _opt_float(g_lat.get("sum_ms"))
        summed_llm_s = round((g_sum_ms if g_sum_ms is not None else total_llm_sum_ms) / 1000.0, 3)

    conc_disp_s = _opt_float(par_in.get("concurrent_llm_dispatch_wall_s"))
    if conc_disp_s is None:
        cd_ms = _opt_float(llm_global.get("concurrent_dispatch_wall_ms"))
        conc_disp_s = round(cd_ms / 1000.0, 3) if (cd_ms is not None and cd_ms > 0) else None

    eff_llm_conc = _opt_float(par_in.get("effective_llm_concurrency"))
    if eff_llm_conc is None:
        if conc_disp_s and conc_disp_s > 0 and summed_llm_s > 0:
            eff_llm_conc = round(summed_llm_s / conc_disp_s, 2)
        elif eff_denom_s > 0 and summed_llm_s > 0:
            eff_llm_conc = round(summed_llm_s / eff_denom_s, 2)
        else:
            eff_llm_conc = 0.0

    # Halted downstream jobs discovered dynamically from failed jobs + live DAG topology
    failed_jobs = [f for f in family_jobs if f["status"] in _FAILED_STATUSES]
    halted_job_ids: list[str] = []
    if failed_jobs and dag_deps:
        downstream_adj: dict[str, set[str]] = {}
        for child, parents in dag_deps.items():
            for p in parents:
                downstream_adj.setdefault(p, set()).add(child)
        visited: set[str] = set()
        queue: deque[str] = deque(f["job_id"] for f in failed_jobs)
        while queue:
            cur = queue.popleft()
            for nxt in sorted(downstream_adj.get(cur, set())):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(nxt)
        halted_job_ids = sorted(j for j in visited if j not in fam_map)

    def _pick_dict(*sources: Any) -> dict[str, Any]:
        for src in sources:
            if isinstance(src, Mapping) and src:
                return dict(src)
        return {}

    raw_cql = _pick_dict(
        s2_run.get("codeql_totals"),
        telem.get("codeql_totals"),
        telem.get("codeql"),
        s1_run.get("codeql_totals"),
        s1_run.get("codeql"),
    )
    codeql_totals = (
        dict(raw_cql["totals"])
        if isinstance(raw_cql.get("totals"), Mapping)
        else raw_cql
    )
    retrieval_queries = _pick_dict(
        s2_run.get("retrieval_queries"),
        s4_map.get("retrieval_queries"),
        telem.get("retrieval_queries"),
        s1_run.get("retrieval_queries"),
    )
    tool_calls = _pick_dict(
        s2_run.get("tool_calls"),
        s4_map.get("tool_calls"),
        telem.get("tool_calls"),
        s1_run.get("tool_calls"),
    )
    resource_spans = _pick_dict(
        s4_map.get("resource_spans"),
        telem.get("resource_spans"),
        s1_run.get("resource_spans"),
    )
    resource_admissions = _pick_dict(
        s4_map.get("resource_admissions"),
        telem.get("resource_admissions"),
        s1_run.get("resource_admissions"),
    )

    raw_repo = str(s1_run.get("target_repo") or s1_run.get("target_root") or s1_run.get("repo") or "")
    raw_commit = str(s1_run.get("target_commit") or s1_run.get("target_sha") or s1_run.get("commit") or "")
    if len(raw_commit) >= 32 and all(c in "0123456789abcdefABCDEF" for c in raw_commit):
        raw_commit = raw_commit[:12]

    raw_run_status = (
        s1_run.get("run_status")
        or s1_run.get("status")
        or ("FAILED" if failed_jobs else ("SUCCEEDED" if family_jobs else "EMPTY"))
    )

    return {
        "run_id": run_id,
        "profile": str(s1_run.get("profile") or s1_run.get("profile_name") or "default"),
        "target_repo": raw_repo,
        "target_commit": raw_commit,
        "run_status": str(raw_run_status).strip().upper(),
        "first_job_started_at": first_iso or str(par_in.get("first_job_started_at") or ""),
        "last_job_finished_at": last_iso or str(par_in.get("last_job_finished_at") or ""),
        "job_span_s": job_span_s,
        "wall_clock_s": wall_clock_s,
        "active_dispatch_wall_s": active_dispatch_wall_s,
        "inter_dispatch_idle_s": inter_dispatch_idle_s,
        "dispatch_count": dispatch_count,
        "dedup_family_durations_s": round(sum(f["wall_span_s"] for f in family_jobs), 3),
        "active_parallelism_factor": (
            round(sum(f["wall_span_s"] for f in family_jobs) / active_dispatch_wall_s, 2)
            if active_dispatch_wall_s > 0 and family_jobs
            else parallelism_factor
        ),
        "retried_jobs_count": sum(1 for f in family_jobs if f["attempt_count"] > 1),
        "sum_job_durations_s": sum_job_durations_s,
        "parallelism_factor": parallelism_factor,
        "time_weighted_avg_concurrency": concurrency["time_weighted_avg"],
        "max_concurrent_job_instances": concurrency["max_c"],
        "effective_llm_concurrency": round(_safe_float(eff_llm_conc, 0.0), 2),
        "summed_llm_call_latency_s": round(_safe_float(summed_llm_s, 0.0), 3),
        "concurrent_llm_dispatch_wall_s": round(_safe_float(conc_disp_s, 0.0), 3) if conc_disp_s else 0.0,
        "total_llm_calls": total_llm_calls,
        "total_llm_timeouts": total_llm_timeouts,
        "critical_path_seconds": cp_total_s,
        "critical_path_count": len(cp_chain),
        "critical_path_share_pct": cp_share_pct,
        "total_cp_handoff_gap_s": round(total_handoff_gap_s, 3),
        "cp_chain": cp_chain,
        "concurrency": concurrency,
        "stages": stages,
        "family_jobs": family_jobs,
        "family_map": fam_map,
        "instances": instances,
        "failed_jobs": failed_jobs,
        "halted_job_ids": halted_job_ids,
        "codeql_totals": codeql_totals,
        "retrieval_queries": retrieval_queries,
        "tool_calls": tool_calls,
        "resource_spans": resource_spans,
        "resource_admissions": resource_admissions,
    }


def _build_bottlenecks(
    primary: dict[str, Any],
    prev_run: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    """Dynamically attribute top wall-clock stragglers & terminal failure bottlenecks."""
    fams = primary["family_jobs"]
    if not fams:
        return []

    ranked = sorted(fams, key=lambda f: (-f["wall_span_s"], -f["llm_calls"], f["job_id"]))
    chosen: list[dict[str, Any]] = ranked[:5]
    chosen_ids = {f["job_id"] for f in chosen}
    for failed in primary["failed_jobs"]:
        if failed["job_id"] not in chosen_ids:
            if len(chosen) >= 5:
                chosen[-1] = failed
            else:
                chosen.append(failed)
            chosen_ids.add(failed["job_id"])

    prev_map = prev_run["family_map"] if prev_run else {}
    cql_bn = primary["codeql_totals"].get("totals") if isinstance(primary["codeql_totals"].get("totals"), Mapping) else primary["codeql_totals"]
    codeql_exp_rt = (
        ((cql_bn.get("by_action") or {}).get("export") or {}).get("runtime_ms")
        or {}
    )

    cards: list[dict[str, Any]] = []
    for idx, fj in enumerate(chosen, start=1):
        jid = fj["job_id"]
        is_failed = fj["status"] in _FAILED_STATUSES
        share = fj["share_wall_pct"]
        priority = "P0" if (is_failed or share >= 25.0) else ("P1" if (share >= 8.0 or fj["on_cp"]) else "P2")

        prev_fj = prev_map.get(jid)
        delta_prev_s = round(fj["wall_span_s"] - prev_fj["wall_span_s"], 2) if prev_fj else None

        # Dynamic title, cause, lever, and analytical recovery from observed telemetry
        if is_failed:
            err = fj.get("error")
            err_msg = ""
            if isinstance(err, Mapping):
                err_msg = f"{err.get('type') or 'Error'}: {err.get('message') or ''}".strip(": ")
            elif err:
                err_msg = str(err)
            title = f"Terminal Failure Gate in {short_job_name(jid)}"
            halted_cnt = len(primary["halted_job_ids"])
            cause = (
                f"Job terminated with status {fj['status']} after {_fmt_hms(fj['wall_span_s'])}"
                + (f" ({err_msg})" if err_msg else "")
                + (f", gating {halted_cnt} downstream DAG job(s)." if halted_cnt else ".")
            )
            lever = (
                "Resolve the failing invariant/upstream contract at this job boundary, then perform targeted "
                "job-level recovery to preserve already accepted upstream outputs."
            )
            est_recovery = f"Unblocks {halted_cnt} halted job(s)" if halted_cnt else "Restores clean run completion"
        elif "codeql" in jid and codeql_exp_rt.get("max"):
            title = f"CodeQL Export Straggler Tail ({_fmt_hms(fj['wall_span_s'])})"
            cause = (
                f"Held Stage {fj['stage']} for {_fmt_hms(fj['wall_span_s'])} ({share:.1f}% of wall"
                f", {fj['instance_count']} instance(s)). Export runtime max reached "
                f"{fmt_ms(codeql_exp_rt.get('max'))} vs p50 {fmt_ms(codeql_exp_rt.get('p50'))}."
            )
            lever = (
                "Bound CodeQL export timeout/retry caps, shard heavy languages independently, "
                "and decouple non-CodeQL Stage 4 consumers where contracts allow."
            )
            p50_s = _safe_float(codeql_exp_rt.get("p50"), 0.0) / 1000.0
            saved = max(0.0, fj["wall_span_s"] - max(p50_s, fj["wall_span_s"] * 0.45))
            est_recovery = f"~{_fmt_hms(saved)} wall reduction"
        elif fj["llm_calls"] > 0:
            to_part = f" with {fmt_int(fj['llm_timed_out'])} timeout(s)" if fj["llm_timed_out"] else ""
            p95_part = f", p95 latency {fmt_ms(fj['llm_p95_ms'])}" if fj["llm_p95_ms"] is not None else ""
            title = f"Monolithic LLM Execution Window ({fmt_int(fj['llm_calls'])} calls)"
            cause = (
                f"Consumed {_fmt_hms(fj['wall_span_s'])} ({share:.1f}% of wall"
                f"{', on critical path' if fj['on_cp'] else ''}) across {fmt_int(fj['llm_calls'])} LLM calls"
                f"{to_part}{p95_part}."
            )
            lever = (
                "Tighten per-call timeout budgets and retry backoff, increase in-job async worker fanout "
                "within provider rate limits, or split independent work units into parallel DAG jobs."
            )
            est_saved = fj["wall_span_s"] * (0.25 if fj["llm_timed_out"] > 0 else 0.15)
            est_recovery = f"~{_fmt_hms(est_saved)} wall reduction"
        elif fj["instance_count"] > 1:
            title = f"Multi-Instance Fanout Straggler ({fj['instance_count']} instances)"
            cause = (
                f"Span {_fmt_hms(fj['wall_span_s'])} ({share:.1f}% of wall) across {fj['instance_count']} "
                f"instances with {fj['internal_parallelism']:.2f}x internal overlap (sum {_fmt_hms(fj['sum_duration_s'])})."
            )
            lever = (
                "Balance partition sizes across instances so the tail instance finishes near the median "
                "instance duration rather than extending the stage barrier."
            )
            est_saved = max(0.0, fj["wall_span_s"] - (fj["sum_duration_s"] / max(1, fj["instance_count"])))
            est_recovery = f"~{_fmt_hms(est_saved)} tail trim"
        else:
            title = f"Serial Pipeline Span in {short_job_name(jid)}"
            cause = (
                f"Executed for {_fmt_hms(fj['wall_span_s'])} ({share:.1f}% of wall"
                f"{', on critical path' if fj['on_cp'] else ''}) as a single-instance step in {fj['stage']}."
            )
            lever = (
                "Profile step CPU/IO wait and relax unnecessary DAG barriers so sibling jobs in adjacent "
                "stages can overlap with this step."
            )
            est_recovery = f"~{_fmt_hms(fj['wall_span_s'] * 0.2)} overlap gain"

        cards.append({
            "id": f"BN-{idx:02d}",
            "priority": priority,
            "job_id": jid,
            "stage": fj["stage"],
            "wall_s": fj["wall_span_s"],
            "share_wall_pct": share,
            "delta_prev_s": delta_prev_s,
            "title": title,
            "cause": cause,
            "lever": lever,
            "est_recovery": est_recovery,
        })
    return cards


def _prepare_model(bundle: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize any multi-run or single-run bundle into the full dynamic rendering model."""
    bundle = _scrub_redacted_any(bundle) if isinstance(bundle, Mapping) else {}
    extracted = bundle.get("extracted_data") if isinstance(bundle.get("extracted_data"), Mapping) else bundle
    raw_s1 = extracted.get("section_1_run_over_run_summary")
    if raw_s1 is None:
        raw_s1 = extracted.get("section_1_executive_summary")
    s1_all: dict[str, Mapping[str, Any]] = {}
    if isinstance(raw_s1, list):
        for entry in raw_s1:
            if isinstance(entry, Mapping) and entry.get("run_id"):
                s1_all[str(entry["run_id"])] = entry
    elif isinstance(raw_s1, Mapping):
        for k, v in raw_s1.items():
            if isinstance(v, Mapping):
                s1_all[str(k)] = v

    s2_all = extracted.get("section_2_detailed_job_timelines") if isinstance(extracted.get("section_2_detailed_job_timelines"), Mapping) else {}
    s4_all = extracted.get("section_4_system_resource_telemetry_and_gaps") if isinstance(extracted.get("section_4_system_resource_telemetry_and_gaps"), Mapping) else {}

    observed_jids: set[str] = set()
    for s2_entry in s2_all.values():
        if isinstance(s2_entry, Mapping) and isinstance(s2_entry.get("jobs"), list):
            for jr in s2_entry["jobs"]:
                if isinstance(jr, Mapping) and jr.get("job_id"):
                    observed_jids.add(str(jr["job_id"]))
    first_s2 = next((v for v in s2_all.values() if isinstance(v, Mapping)), None)
    dag_deps = _load_live_dag_dependencies(observed_jids, first_s2)

    # Determine ordered peer runs that have section_2 entries
    raw_order = bundle.get("run_order") if isinstance(bundle.get("run_order"), list) else []
    if not raw_order and isinstance(extracted.get("runs_inspected"), list):
        raw_order = extracted["runs_inspected"]
    run_ids: list[str] = []
    for rid in raw_order:
        srid = str(rid)
        if srid in s2_all and srid not in run_ids:
            run_ids.append(srid)
    for rid in s2_all.keys():
        srid = str(rid)
        if srid not in run_ids:
            run_ids.append(srid)

    req_primary = str(bundle.get("primary_run_id") or "")
    if req_primary and req_primary in s2_all:
        primary_id = req_primary
    elif run_ids:
        primary_id = run_ids[-1]
    else:
        primary_id = req_primary or "unknown-run"

    runs_by_id: dict[str, dict[str, Any]] = {}
    for rid in run_ids:
        s1_r = s1_all.get(rid) if isinstance(s1_all.get(rid), Mapping) else {}
        s2_r = s2_all.get(rid) if isinstance(s2_all.get(rid), Mapping) else {}
        s4_r = s4_all.get(rid) if isinstance(s4_all.get(rid), Mapping) else {}
        runs_by_id[rid] = _normalize_single_run(rid, s1_r, s2_r, dag_deps, s4_r)

    if primary_id not in runs_by_id:
        s1_r = s1_all.get(primary_id) if isinstance(s1_all.get(primary_id), Mapping) else {}
        s2_r = s2_all.get(primary_id) if isinstance(s2_all.get(primary_id), Mapping) else {}
        s4_r = s4_all.get(primary_id) if isinstance(s4_all.get(primary_id), Mapping) else {}
        runs_by_id[primary_id] = _normalize_single_run(primary_id, s1_r, s2_r, dag_deps, s4_r)
        run_ids.append(primary_id)

    primary = runs_by_id[primary_id]
    active_dag_ids = set(primary["family_map"].keys()) | set(primary["halted_job_ids"])
    if active_dag_ids and dag_deps:
        active_dag_deps = {k: (v & active_dag_ids) for k, v in dag_deps.items() if k in active_dag_ids}
        dag_edge_count = sum(len(v) for v in active_dag_deps.values())
    else:
        active_dag_deps = dag_deps
        dag_edge_count = sum(len(v) for v in dag_deps.values())

    # Identify immediate previous peer run and earliest other peer run dynamically
    other_ids = [r for r in run_ids if r != primary_id]
    prim_idx = run_ids.index(primary_id) if primary_id in run_ids else len(run_ids) - 1
    if prim_idx > 0:
        prev_id: str | None = run_ids[prim_idx - 1]
    elif other_ids:
        prev_id = other_ids[-1]
    else:
        prev_id = None

    remaining_peers = [r for r in other_ids if r != prev_id]
    earlier_id: str | None = remaining_peers[0] if remaining_peers else None

    prev_run = runs_by_id.get(prev_id) if prev_id else None
    earlier_run = runs_by_id.get(earlier_id) if earlier_id else None

    # Build aligned job union across all peer runs + halted primary jobs
    all_job_ids: set[str] = set()
    for r in runs_by_id.values():
        all_job_ids.update(r["family_map"].keys())
    all_job_ids.update(primary["halted_job_ids"])

    halted_set = set(primary["halted_job_ids"])
    aligned_jobs: list[dict[str, Any]] = []
    for jid in sorted(all_job_ids):
        pf = primary["family_map"].get(jid)
        vf = prev_run["family_map"].get(jid) if prev_run else None
        ef = earlier_run["family_map"].get(jid) if earlier_run else None
        stage = _stage_code_for_job(jid)
        deps_sorted = sorted(active_dag_deps.get(jid, set()))

        dur_p = pf["wall_span_s"] if pf else None
        dur_v = vf["wall_span_s"] if vf else None
        dur_e = ef["wall_span_s"] if ef else None

        delta_prev_s: float | None = None
        delta_prev_pct: float | None = None
        if dur_p is not None and dur_v is not None:
            delta_prev_s = round(dur_p - dur_v, 2)
            if dur_v > 0:
                delta_prev_pct = round(100.0 * (dur_p - dur_v) / dur_v, 1)

        if pf:
            status_p = pf["status"]
        elif jid in halted_set:
            status_p = "HALTED_UPSTREAM"
        else:
            status_p = "NOT_RUN"

        aligned_jobs.append({
            "job_id": jid,
            "stage": stage,
            "stage_name": STAGE_SHORT_NAME[stage],
            "stage_color": STAGE_COLOR_BY_CODE[stage],
            "status_primary": status_p,
            "on_cp_primary": bool(pf["on_cp"]) if pf else False,
            "start_primary_s": pf["start_s"] if pf else None,
            "end_primary_s": pf["end_s"] if pf else None,
            "dur_primary_s": dur_p,
            "sum_dur_primary_s": pf["sum_duration_s"] if pf else None,
            "share_wall_primary_pct": pf["share_wall_pct"] if pf else 0.0,
            "internal_par_primary": pf["internal_parallelism"] if pf else 1.0,
            "instances_primary": pf["instance_count"] if pf else 0,
            "instances_list_primary": pf["instances"] if pf else [],
            "dur_prev_s": dur_v,
            "delta_prev_s": delta_prev_s,
            "delta_prev_pct": delta_prev_pct,
            "dur_earlier_s": dur_e,
            "llm_calls_primary": pf["llm_calls"] if pf else 0,
            "llm_timed_out_primary": pf["llm_timed_out"] if pf else 0,
            "llm_retries_primary": pf["llm_retries"] if pf else 0,
            "llm_p50_primary_ms": pf["llm_p50_ms"] if pf else None,
            "llm_p95_primary_ms": pf["llm_p95_ms"] if pf else None,
            "llm_warm_primary_pct": pf["llm_warm_pct"] if pf else None,
            "llm_cache_hit_primary_pct": pf["llm_cache_hit_pct"] if pf else None,
            "llm_models_primary": pf["llm_models_used"] if pf else {},
            "attempt_primary": pf["attempt"] if pf else "",
            "attempt_count_primary": pf["attempt_count"] if pf else 0,
            "prior_attempts_primary": pf["prior_attempts"] if pf else [],
            "error_primary": pf["error"] if pf else None,
            "gap_count_primary": pf["gap_count"] if pf else 0,
            "deps": deps_sorted,
        })

    aligned_jobs.sort(
        key=lambda r: (
            -(r["dur_primary_s"] if r["dur_primary_s"] is not None else -1.0),
            r["job_id"],
        )
    )

    bottlenecks = _build_bottlenecks(primary, prev_run)

    # Provenance notes
    prov_notes: list[str] = []
    raw_prov = bundle.get("provenance_notes")
    if isinstance(raw_prov, list):
        prov_notes.extend(str(n) for n in raw_prov if n)
    elif isinstance(raw_prov, Mapping):
        for k, v in raw_prov.items():
            prov_notes.append(f"{k}: {v}")
    if not prov_notes:
        prov_notes.append(
            f"Primary run {primary_id} timing intervals derived from sealed per-attempt status records "
            f"({len(primary['family_jobs'])} executed job families, {len(primary['instances'])} instances)."
        )
        prov_notes.append(
            f"DAG dependencies loaded from appsec_review.orchestration.topology ({dag_edge_count} edges)."
            if dag_edge_count
            else "Live DAG topology unavailable in current environment; fallback critical-path derivation used."
        )
        prov_notes.append(
            f"Two-tier parallelism reconciliation: Dagster job overlap ({primary['parallelism_factor']:.3f}x) "
            f"vs in-job async LLM worker concurrency ({primary['effective_llm_concurrency']:.2f}x)."
        )
        prov_notes.append(
            f"Exact sweep-line concurrency integrated across {CONCURRENCY_BINS} time bins and 5 integer concurrency buckets."
        )

    max_t_s, tick_step_s, ticks = _choose_time_axis(primary["job_span_s"])

    return {
        "primary_run_id": primary_id,
        "prev_run_id": prev_id,
        "earlier_run_id": earlier_id,
        "run_order": run_ids,
        "runs_by_id": runs_by_id,
        "primary": primary,
        "prev_run": prev_run,
        "earlier_run": earlier_run,
        "aligned_jobs": aligned_jobs,
        "bottlenecks": bottlenecks,
        "dag_edge_count": dag_edge_count,
        "provenance_notes": prov_notes,
        "max_t_s": max_t_s,
        "tick_step_s": tick_step_s,
        "ticks": ticks,
    }


def _status_badge(status: str) -> str:
    st = str(status or "").upper()
    if st == "SUCCEEDED":
        return '<span class="badge badge-xs badge-green">SUCCEEDED</span>'
    if st == "COMPLETED_WITH_GAPS":
        return '<span class="badge badge-xs badge-amber">WITH GAPS</span>'
    if st in _FAILED_STATUSES:
        return f'<span class="badge badge-xs badge-red">{esc(st)}</span>'
    if st == "HALTED_UPSTREAM":
        return '<span class="badge badge-xs badge-red">HALTED</span>'
    if st == "NOT_APPLICABLE":
        return '<span class="badge badge-xs badge-slate">N/A</span>'
    return f'<span class="badge badge-xs badge-slate">{esc(st or "NOT_RUN")}</span>'


def _stage_pill(stage: str) -> str:
    col = STAGE_COLOR_BY_CODE.get(stage, PALETTE["teal"])
    return (
        f'<span class="stage-pill mono" style="background:{col}14;color:{col};border-color:{col}44;">'
        f'{esc(stage)}</span>'
    )


def _build_gantt_svg(model: dict[str, Any]) -> str:
    """Render the interactive 6-stage DAG Gantt Waterfall SVG with zero text overlaps."""
    prim = model["primary"]
    max_t_s = model["max_t_s"]
    tick_step_s = model["tick_step_s"]
    ticks = model["ticks"]

    fam_by_stage: dict[str, list[dict[str, Any]]] = {s: [] for s in STAGE_ORDER}
    for fj in prim["family_jobs"]:
        fam_by_stage[fj["stage"]].append(fj)
    for s in STAGE_ORDER:
        fam_by_stage[s].sort(key=lambda r: (r["start_s"], -r["wall_span_s"], r["job_id"]))

    aligned_map = {a["job_id"]: a for a in model["aligned_jobs"]}
    halted_by_stage: dict[str, list[dict[str, Any]]] = {s: [] for s in STAGE_ORDER}
    for hj_id in prim["halted_job_ids"]:
        aj = aligned_map.get(hj_id)
        if aj:
            halted_by_stage[aj["stage"]].append(aj)

    stage_summary_map = {s["stage"]: s for s in prim["stages"]}

    fail_job = prim["failed_jobs"][0] if prim["failed_jobs"] else None
    fail_s = fail_job["end_s"] if fail_job else None
    fail_x = _tx(fail_s, max_t_s) if fail_s is not None else None

    TOP_AXIS_H = 38
    STAGE_HDR_H = 26
    ROW_H = 22
    STAGE_GAP = 8
    BOT_AXIS_H = 34

    row_records: list[dict[str, Any]] = []
    stage_bands: list[dict[str, Any]] = []
    y_cursor = TOP_AXIS_H

    for stg in STAGE_ORDER:
        jobs = fam_by_stage[stg]
        halted_here = halted_by_stage[stg]
        if not jobs and not halted_here:
            continue
        stg_y0 = y_cursor
        y_cursor += STAGE_HDR_H
        for idx, fj in enumerate(jobs):
            row_records.append({
                "kind": "executed",
                "stage": stg,
                "row_idx_in_stage": idx,
                "y": y_cursor,
                "job": fj,
            })
            y_cursor += ROW_H
        for hidx, hj in enumerate(halted_here):
            row_records.append({
                "kind": "halted",
                "stage": stg,
                "row_idx_in_stage": len(jobs) + hidx,
                "y": y_cursor,
                "job": hj,
            })
            y_cursor += ROW_H
        stage_bands.append({
            "stage": stg,
            "y0": stg_y0,
            "y1": y_cursor,
            "summary": stage_summary_map.get(stg),
            "executed_count": len(jobs),
            "halted_count": len(halted_here),
        })
        y_cursor += STAGE_GAP

    if not row_records:
        # Clean empty-state Gantt SVG for 0-job runs
        svg_h = 180
        parts = [
            f'<svg id="ganttSvg" class="gantt-svg" viewBox="0 0 {SVG_W} {svg_h}" width="100%" role="img" '
            f'aria-label="Empty Gantt Waterfall — zero executed jobs">',
            f'<rect x="0" y="0" width="{SVG_W}" height="{svg_h}" rx="10" fill="#FFFFFF"/>',
            f'<rect x="0" y="0" width="{SVG_W}" height="{TOP_AXIS_H}" fill="#0F172A"/>',
            '<text x="14" y="23" fill="#94A3B8" font-family="ui-monospace,Consolas,monospace" '
            'font-size="10.5" font-weight="700" letter-spacing="0.06em">JOB FAMILY (0 EXECUTED)</text>',
            f'<text x="{SVG_W / 2:.1f}" y="112" text-anchor="middle" fill="#64748B" '
            'font-family="ui-monospace,Consolas,monospace" font-size="12" font-weight="700">'
            'No executed job timelines recorded for this run.</text>',
            "</svg>",
        ]
        return "\n".join(parts)

    svg_h = y_cursor + BOT_AXIS_H

    cp_geom: dict[str, tuple[float, float, float]] = {}
    for rec in row_records:
        if rec["kind"] == "executed":
            fj = rec["job"]
            x1 = _tx(fj["start_s"], max_t_s)
            x2 = max(x1 + 4.5, _tx(fj["end_s"], max_t_s))
            cy = rec["y"] + ROW_H / 2.0
            cp_geom[fj["job_id"]] = (x1, x2, cy)

    n_exec = len(prim["family_jobs"])
    n_halt = len(prim["halted_job_ids"])
    hdr_lbl = f"JOB FAMILY ({n_exec} RUN" + (f" + {n_halt} HALTED)" if n_halt else ")")

    parts = [
        f'<svg id="ganttSvg" class="gantt-svg" viewBox="0 0 {SVG_W} {svg_h}" '
        f'width="100%" role="img" '
        f'aria-label="{esc(prim["run_id"])} 6-Stage Critical-Path Gantt Waterfall">',
        "<defs>"
        '<pattern id="hatch-halted" width="6" height="6" patternTransform="rotate(45 0 0)" patternUnits="userSpaceOnUse">'
        '<rect width="6" height="6" fill="#FEF2F2"/>'
        '<line x1="0" y1="0" x2="0" y2="6" stroke="#DC2626" stroke-width="1.5" stroke-opacity="0.45"/>'
        "</pattern>"
        '<linearGradient id="cp-halo" x1="0" y1="0" x2="1" y2="0">'
        '<stop offset="0%" stop-color="#B91C1C" stop-opacity="0.22"/>'
        '<stop offset="100%" stop-color="#B45309" stop-opacity="0.22"/>'
        "</linearGradient>"
        "</defs>",
        f'<rect x="0" y="0" width="{SVG_W}" height="{svg_h}" rx="10" fill="#FFFFFF"/>',
        f'<rect x="0" y="0" width="{SVG_W}" height="{TOP_AXIS_H}" fill="#0F172A"/>',
        f'<text x="14" y="23" fill="#94A3B8" font-family="ui-monospace,Consolas,monospace" '
        f'font-size="10" font-weight="700" letter-spacing="0.05em">{esc(hdr_lbl)}</text>',
        '<g id="ganttGrid">',
    ]

    last_tick_x = -999.0
    for idx_t, t_val in enumerate(ticks):
        gx = _tx(t_val, max_t_s)
        is_major = idx_t == 0 or idx_t == len(ticks) - 1 or (idx_t % 3 == 0)
        stroke = "#CBD5E1" if is_major else "#E2E8F0"
        dash = "" if idx_t == 0 else ' stroke-dasharray="3,3"'
        parts.append(
            f'<line x1="{gx:.1f}" y1="{TOP_AXIS_H}" x2="{gx:.1f}" y2="{svg_h - BOT_AXIS_H}" '
            f'stroke="{stroke}" stroke-width="1"{dash}/>'
        )
        # Avoid crowding tick labels when ticks are close
        if gx - last_tick_x >= 38.0 or idx_t == len(ticks) - 1:
            tlbl = _fmt_tick_label(t_val, tick_step_s)
            parts.append(
                f'<text x="{gx:.1f}" y="23" text-anchor="middle" fill="#E2E8F0" '
                f'font-family="ui-monospace,Consolas,monospace" font-size="10" font-weight="700">{esc(tlbl)}</text>'
            )
            parts.append(
                f'<text x="{gx:.1f}" y="{svg_h - 12}" text-anchor="middle" fill="#475569" '
                f'font-family="ui-monospace,Consolas,monospace" font-size="10" font-weight="700">{esc(tlbl)}</text>'
            )
            last_tick_x = gx
    parts.append("</g>")

    parts.append(
        f'<line x1="{PLOT_X0}" y1="{TOP_AXIS_H}" x2="{PLOT_X0}" y2="{svg_h - BOT_AXIS_H}" '
        f'stroke="#94A3B8" stroke-width="1.2"/>'
    )

    if fail_x is not None:
        parts.append(
            f'<line id="ganttFailLine" x1="{fail_x:.1f}" y1="{TOP_AXIS_H}" x2="{fail_x:.1f}" y2="{svg_h - BOT_AXIS_H}" '
            f'stroke="#B91C1C" stroke-width="1.4" stroke-dasharray="4,3" stroke-opacity="0.85"/>'
        )

    for band in stage_bands:
        stg = band["stage"]
        color = STAGE_COLOR_BY_CODE[stg]
        sy = band["y0"]
        sm = band["summary"]
        parts.append(f'<g class="gantt-stage-hdr" data-stage="{stg}" data-orig-y="{sy}">')
        parts.append(f'<rect x="0" y="{sy}" width="{SVG_W}" height="{STAGE_HDR_H}" fill="#F1F5F9"/>')
        parts.append(f'<rect x="0" y="{sy}" width="5" height="{STAGE_HDR_H}" fill="{color}"/>')
        parts.append(f'<line x1="0" y1="{sy}" x2="{SVG_W}" y2="{sy}" stroke="#CBD5E1" stroke-width="1"/>')
        parts.append(
            f'<line x1="0" y1="{sy + STAGE_HDR_H}" x2="{SVG_W}" y2="{sy + STAGE_HDR_H}" stroke="#E2E8F0" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="14" y="{sy + 17}" fill="{color}" font-family="ui-monospace,Consolas,monospace" '
            f'font-size="11" font-weight="800">{esc(stg)} · {esc(STAGE_SHORT_NAME[stg].upper())}</text>'
        )
        if sm and sm["job_count"] > 0:
            extra = f" +{band['halted_count']} halted" if band["halted_count"] else ""
            meta = (
                f"{sm['job_count']}j ({sm['instance_count']}i){extra} | "
                f"span {_fmt_hms(sm['wall_span_s'])} ({sm['share_run_pct']}%) | "
                f"par {sm['stage_parallelism']}x | ovlp {sm['overlap_ratio_pct']}% | "
                f"pk {sm['max_c']}c | CP {sm['cp_jobs']}"
            )
            parts.append(
                f'<text x="{PLOT_X1}" y="{sy + 17}" text-anchor="end" fill="#475569" '
                f'font-family="ui-monospace,Consolas,monospace" font-size="9.5" font-weight="600">{esc(meta)}</text>'
            )
        parts.append("</g>")

    # CP handoff connectors
    parts.append('<g id="ganttCpConnectors">')
    cp_chain = prim["cp_chain"]
    for i in range(len(cp_chain) - 1):
        j_a = cp_chain[i]["job_id"]
        j_b = cp_chain[i + 1]["job_id"]
        if j_a in cp_geom and j_b in cp_geom:
            _, ax2, ay = cp_geom[j_a]
            bx1, _, by = cp_geom[j_b]
            mid_x = max(ax2, bx1) if abs(bx1 - ax2) < 2 else (ax2 + bx1) / 2.0
            parts.append(
                f'<path class="cp-conn" data-from="{esc(j_a)}" data-to="{esc(j_b)}" '
                f'd="M {ax2:.1f} {ay:.1f} L {mid_x:.1f} {ay:.1f} L {mid_x:.1f} {by:.1f} L {bx1:.1f} {by:.1f}" '
                f'fill="none" stroke="#B91C1C" stroke-width="1" stroke-dasharray="2.5,2.5" stroke-opacity="0.55"/>'
            )
    parts.append("</g>")

    parts.append('<g id="ganttRows">')
    for rec in row_records:
        ry = rec["y"]
        stg = rec["stage"]
        zebra = "#FFFFFF" if rec["row_idx_in_stage"] % 2 == 0 else "#F8FAFC"

        if rec["kind"] == "executed":
            fj = rec["job"]
            jid = fj["job_id"]
            on_cp = fj["on_cp"]
            is_failed = fj["status"] in _FAILED_STATUSES
            is_multi = fj["instance_count"] > 1
            is_llm = fj["llm_calls"] > 0

            x1 = _tx(fj["start_s"], max_t_s)
            x2 = _tx(fj["end_s"], max_t_s)
            bw = max(5.0, min(PLOT_X1 - x1, x2 - x1))
            bar_color = "#B91C1C" if is_failed else STAGE_COLOR_BY_CODE[stg]
            row_bg = "#FEF2F2" if is_failed else zebra
            short_lbl = short_job_name(jid)
            if len(short_lbl) > 28:
                short_lbl = short_lbl[:26] + ".."

            parts.append(
                f'<g class="gantt-row" data-job="{esc(jid)}" data-stage="{stg}" '
                f'data-cp="{1 if on_cp else 0}" data-multi="{1 if is_multi else 0}" '
                f'data-llm="{1 if is_llm else 0}" data-halted="0" data-orig-y="{ry}" '
                f'tabindex="0" role="button" aria-label="{esc(jid)}">'
            )
            parts.append(f'<rect class="row-bg" x="0" y="{ry}" width="{SVG_W}" height="{ROW_H}" fill="{row_bg}"/>')
            parts.append(
                f'<line x1="0" y1="{ry + ROW_H}" x2="{SVG_W}" y2="{ry + ROW_H}" stroke="#F1F5F9" stroke-width="1"/>'
            )

            if is_failed:
                parts.append(f'<rect x="10" y="{ry + 6}" width="7" height="10" rx="2" fill="#B91C1C"/>')
            elif on_cp:
                parts.append(f'<rect x="10" y="{ry + 6}" width="7" height="10" rx="2" fill="#B45309"/>')
            else:
                parts.append(f'<circle cx="13.5" cy="{ry + 11}" r="2.8" fill="#CBD5E1"/>')

            lbl_fill = "#991B1B" if is_failed else ("#0F172A" if on_cp else "#475569")
            lbl_weight = "700" if (on_cp or is_failed) else "500"
            parts.append(
                f'<text x="23" y="{ry + 14.5}" fill="{lbl_fill}" '
                f'font-family="ui-monospace,Consolas,monospace" font-size="9.5" font-weight="{lbl_weight}">'
                f'{esc(short_lbl)}</text>'
            )

            if on_cp and not is_failed:
                parts.append(
                    f'<rect x="{x1 - 2:.1f}" y="{ry + 2.5}" width="{bw + 4:.1f}" height="{ROW_H - 5}" '
                    f'rx="4" fill="url(#cp-halo)" stroke="#B45309" stroke-width="1.1"/>'
                )

            bar_stroke = "#7F1D1D" if is_failed else ("#0F172A" if on_cp else "none")
            bar_sw = "1.2" if (on_cp or is_failed) else "0"
            parts.append(
                f'<rect class="g-bar" x="{x1:.1f}" y="{ry + 4.5}" width="{bw:.1f}" height="{ROW_H - 9}" '
                f'rx="3" fill="{bar_color}" fill-opacity="{0.96 if (on_cp or is_failed) else 0.78}" '
                f'stroke="{bar_stroke}" stroke-width="{bar_sw}"/>'
            )

            dur_txt = _fmt_hms(fj["wall_span_s"])
            if is_failed:
                ann = f"{fj['status']} ({dur_txt})"
                est_w = len(ann) * 6.0 + 10
                if x1 - 6 - est_w >= PLOT_X0 + 4:
                    parts.append(
                        f'<text x="{x1 - 6:.1f}" y="{ry + 14.5}" text-anchor="end" fill="#B91C1C" '
                        f'font-family="ui-monospace,Consolas,monospace" font-size="9.5" font-weight="800">{esc(ann)}</text>'
                    )
                elif x1 + bw + 6 + est_w <= PLOT_X1 - 2:
                    parts.append(
                        f'<text x="{x1 + bw + 6:.1f}" y="{ry + 14.5}" text-anchor="start" fill="#B91C1C" '
                        f'font-family="ui-monospace,Consolas,monospace" font-size="9.5" font-weight="800">{esc(ann)}</text>'
                    )
            elif bw >= 84:
                extra_tag = (
                    f" ({fj['instance_count']}x)"
                    if is_multi
                    else (f" [{fmt_int(fj['llm_calls'])} LLM]" if is_llm else "")
                )
                inside_txt = f"{dur_txt}{extra_tag}"
                if len(inside_txt) * 6.0 + 14 > bw:
                    inside_txt = dur_txt
                if len(inside_txt) * 6.0 + 10 <= bw:
                    parts.append(
                        f'<text x="{x1 + bw / 2.0:.1f}" y="{ry + 14.5}" text-anchor="middle" fill="#FFFFFF" '
                        f'font-family="ui-monospace,Consolas,monospace" font-size="9.5" font-weight="700">{esc(inside_txt)}</text>'
                    )
            elif fj["wall_span_s"] >= max(5.0, prim["job_span_s"] * 0.005) or is_multi or is_llm or on_cp:
                extra_tag = (
                    f" ({fj['instance_count']}x)"
                    if is_multi
                    else (f" [{fmt_int(fj['llm_calls'])} LLM]" if is_llm else "")
                )
                ann = f"{dur_txt}{extra_tag}"
                est_w = len(ann) * 5.8 + 10
                if x1 + bw + 5 + est_w <= PLOT_X1 - 2:
                    parts.append(
                        f'<text x="{x1 + bw + 5:.1f}" y="{ry + 14.5}" text-anchor="start" fill="#334155" '
                        f'font-family="ui-monospace,Consolas,monospace" font-size="9" font-weight="600">{esc(ann)}</text>'
                    )
                elif x1 - 5 - est_w >= PLOT_X0 + 4:
                    parts.append(
                        f'<text x="{x1 - 5:.1f}" y="{ry + 14.5}" text-anchor="end" fill="#334155" '
                        f'font-family="ui-monospace,Consolas,monospace" font-size="9" font-weight="600">{esc(ann)}</text>'
                    )
            parts.append("</g>")
        else:
            hj = rec["job"]
            jid = hj["job_id"]
            short_lbl = short_job_name(jid)
            if len(short_lbl) > 28:
                short_lbl = short_lbl[:26] + ".."
            hx = min(fail_x if fail_x is not None else PLOT_X1 - 14, PLOT_X1 - 14)
            parts.append(
                f'<g class="gantt-row gantt-row-halted" data-job="{esc(jid)}" data-stage="{stg}" '
                f'data-cp="0" data-multi="0" data-llm="0" data-halted="1" data-orig-y="{ry}" '
                f'tabindex="0" role="button" aria-label="{esc(jid)} halted upstream">'
            )
            parts.append(f'<rect class="row-bg" x="0" y="{ry}" width="{SVG_W}" height="{ROW_H}" fill="#FFF7F7"/>')
            parts.append(
                f'<line x1="0" y1="{ry + ROW_H}" x2="{SVG_W}" y2="{ry + ROW_H}" stroke="#FEE2E2" stroke-width="1"/>'
            )
            parts.append(
                f'<rect x="10" y="{ry + 6}" width="7" height="10" rx="2" fill="url(#hatch-halted)" stroke="#DC2626" stroke-width="0.9"/>'
            )
            parts.append(
                f'<text x="23" y="{ry + 14.5}" fill="#991B1B" font-style="italic" '
                f'font-family="ui-monospace,Consolas,monospace" font-size="9.5" font-weight="500">'
                f'{esc(short_lbl)}</text>'
            )
            parts.append(
                f'<rect class="g-bar" x="{hx:.1f}" y="{ry + 4.5}" width="11" height="{ROW_H - 9}" rx="2" '
                f'fill="url(#hatch-halted)" stroke="#DC2626" stroke-width="1" stroke-dasharray="2,1.5"/>'
            )
            halt_txt = "HALTED UPSTREAM"
            if hx - 6 - len(halt_txt) * 5.8 >= PLOT_X0 + 4:
                parts.append(
                    f'<text x="{hx - 6:.1f}" y="{ry + 14.5}" text-anchor="end" fill="#991B1B" '
                    f'font-family="ui-monospace,Consolas,monospace" font-size="9" font-weight="600">'
                    f'{halt_txt}</text>'
                )
            elif hx + 16 + len(halt_txt) * 5.8 <= PLOT_X1 - 2:
                parts.append(
                    f'<text x="{hx + 16:.1f}" y="{ry + 14.5}" text-anchor="start" fill="#991B1B" '
                    f'font-family="ui-monospace,Consolas,monospace" font-size="9" font-weight="600">'
                    f'{halt_txt}</text>'
                )
            parts.append("</g>")

    parts.append("</g>")
    t0_utc = prim["first_job_started_at"][11:16] + "Z" if len(prim["first_job_started_at"]) >= 16 else "T0"
    parts.append(
        f'<text x="14" y="{svg_h - 12}" fill="#64748B" font-family="ui-monospace,Consolas,monospace" '
        f'font-size="9" font-weight="700">{esc(f"OFFSET FROM {t0_utc}")}</text>'
    )
    parts.append("</svg>")
    return "\n".join(parts)


def _rect_overlaps(a: tuple[float, float, float, float], b: tuple[float, float, float, float], pad: float = 8.0) -> bool:
    return not (a[2] + pad <= b[0] or b[2] + pad <= a[0] or a[3] + pad <= b[1] or b[3] + pad <= a[1])


def _build_concurrency_svg(model: dict[str, Any]) -> str:
    """Render synchronized 180-bin Concurrency Area + Peak Step SVG aligned 1:1 to Gantt X-axis."""
    prim = model["primary"]
    conc = prim["concurrency"]
    series = conc["series"]
    max_t_s = model["max_t_s"]
    tick_step_s = model["tick_step_s"]
    ticks = model["ticks"]

    max_y = max(4.0, float(math.ceil((max(conc["max_c"], 2) + 1) / 2.0) * 2))
    svg_h = 274
    top_y = 28.0
    bot_y = 224.0
    plot_h = bot_y - top_y

    def ty(c: float) -> float:
        return bot_y - (min(max_y, max(0.0, c)) / max_y) * plot_h

    parts = [
        f'<svg id="concSvg" class="conc-svg" viewBox="0 0 {SVG_W} {svg_h}" '
        f'width="100%" role="img" '
        f'aria-label="Synchronized {CONCURRENCY_BINS}-bin Job Concurrency Curve">',
        "<defs>"
        '<linearGradient id="conc-area-grad" x1="0" y1="0" x2="0" y2="1">'
        '<stop offset="0%" stop-color="#0F766E" stop-opacity="0.42"/>'
        '<stop offset="100%" stop-color="#0F766E" stop-opacity="0.06"/>'
        "</linearGradient>"
        "</defs>",
        f'<rect x="0" y="0" width="{SVG_W}" height="{svg_h}" rx="10" fill="#FFFFFF"/>',
        '<rect x="10" y="18" width="194" height="214" rx="8" fill="#F8FAFC" stroke="#E2E8F0" stroke-width="1"/>',
        '<text x="22" y="38" fill="#0F172A" font-family="ui-monospace,Consolas,monospace" '
        'font-size="10" font-weight="800" letter-spacing="0.05em">CONCURRENCY AXIS</text>',
        '<text x="22" y="54" fill="#64748B" font-family="-apple-system,Segoe UI,sans-serif" '
        'font-size="10.5">Active Dagster job instances</text>',
        '<rect x="22" y="68" width="14" height="9" rx="2" fill="#0F766E" fill-opacity="0.45" stroke="#0F766E" stroke-width="1.2"/>',
        f'<text x="42" y="76" fill="#0F172A" font-family="-apple-system,Segoe UI,sans-serif" font-size="10.5" font-weight="700">Avg Active ({CONCURRENCY_BINS} bins)</text>',
        '<line x1="22" y1="95" x2="36" y2="95" stroke="#1D4ED8" stroke-width="2" stroke-dasharray="4,2"/>',
        '<text x="42" y="99" fill="#0F172A" font-family="-apple-system,Segoe UI,sans-serif" font-size="10.5" font-weight="700">Peak Active in Bin</text>',
        '<line x1="22" y1="117" x2="36" y2="117" stroke="#B45309" stroke-width="1.5" stroke-dasharray="3,3"/>',
        '<text x="42" y="121" fill="#0F172A" font-family="-apple-system,Segoe UI,sans-serif" font-size="10.5" font-weight="700">c = 1 Serial Baseline</text>',
        '<line x1="22" y1="136" x2="192" y2="136" stroke="#E2E8F0" stroke-width="1"/>',
        '<text x="22" y="155" fill="#64748B" font-family="ui-monospace,Consolas,monospace" font-size="9.5" font-weight="700">TIME-WEIGHTED AVG</text>',
        f'<text x="192" y="155" text-anchor="end" fill="#0F766E" font-family="ui-monospace,Consolas,monospace" font-size="11" font-weight="800">{prim["time_weighted_avg_concurrency"]:.2f}x</text>',
        '<text x="22" y="177" fill="#64748B" font-family="ui-monospace,Consolas,monospace" font-size="9.5" font-weight="700">PEAK INSTANCES</text>',
        f'<text x="192" y="177" text-anchor="end" fill="#1D4ED8" font-family="ui-monospace,Consolas,monospace" font-size="11" font-weight="800">{conc["max_c"]} jobs</text>',
        '<text x="22" y="199" fill="#64748B" font-family="ui-monospace,Consolas,monospace" font-size="9.5" font-weight="700">SERIAL (c = 1)</text>',
        f'<text x="192" y="199" text-anchor="end" fill="#B45309" font-family="ui-monospace,Consolas,monospace" font-size="11" font-weight="800">{conc["serial_pct"]:.1f}%</text>',
        '<text x="22" y="221" fill="#64748B" font-family="ui-monospace,Consolas,monospace" font-size="9.5" font-weight="700">PARALLEL (c &gt;= 2)</text>',
        f'<text x="192" y="221" text-anchor="end" fill="#15803D" font-family="ui-monospace,Consolas,monospace" font-size="11" font-weight="800">{conc["parallel_pct"]:.1f}%</text>',
        f'<rect x="{PLOT_X0}" y="{top_y}" width="{PLOT_W}" height="{plot_h}" fill="#FCFDFE" stroke="#CBD5E1" stroke-width="1"/>',
    ]

    # Dynamic Y-ticks (always include 0 and 1, avoid label overlap)
    y_step = max(1, int(math.ceil(max_y / 4.0)))
    y_ticks: list[int] = sorted({0, 1} | {v for v in range(0, int(max_y) + 1, y_step)})
    last_y_px = 9999.0
    for yv in y_ticks:
        gy = ty(float(yv))
        if yv == 1:
            parts.append(
                f'<line x1="{PLOT_X0}" y1="{gy:.1f}" x2="{PLOT_X1}" y2="{gy:.1f}" '
                f'stroke="#B45309" stroke-width="1.3" stroke-dasharray="4,3" stroke-opacity="0.8"/>'
            )
        else:
            parts.append(
                f'<line x1="{PLOT_X0}" y1="{gy:.1f}" x2="{PLOT_X1}" y2="{gy:.1f}" '
                f'stroke="#E2E8F0" stroke-width="1"/>'
            )
        if abs(last_y_px - gy) >= 14.0 or yv in (0, 1):
            parts.append(
                f'<text x="{PLOT_X0 - 8}" y="{gy + 3.5:.1f}" text-anchor="end" '
                f'fill="{"#B45309" if yv == 1 else "#64748B"}" '
                f'font-family="ui-monospace,Consolas,monospace" font-size="10" font-weight="700">{yv}</text>'
            )
            last_y_px = gy

    # Vertical gridlines matching Gantt 1:1
    last_tx = -999.0
    for idx_t, t_val in enumerate(ticks):
        gx = _tx(t_val, max_t_s)
        is_major = idx_t == 0 or idx_t == len(ticks) - 1 or (idx_t % 3 == 0)
        parts.append(
            f'<line x1="{gx:.1f}" y1="{top_y}" x2="{gx:.1f}" y2="{bot_y}" '
            f'stroke="{"#CBD5E1" if is_major else "#E2E8F0"}" stroke-width="1" stroke-dasharray="3,3"/>'
        )
        if gx - last_tx >= 38.0 or idx_t == len(ticks) - 1:
            tlbl = _fmt_tick_label(t_val, tick_step_s)
            parts.append(
                f'<text x="{gx:.1f}" y="{bot_y + 18}" text-anchor="middle" fill="#475569" '
                f'font-family="ui-monospace,Consolas,monospace" font-size="10" font-weight="700">{esc(tlbl)}</text>'
            )
            last_tx = gx

    if series and prim["job_span_s"] > 0:
        avg_pts = [(round(_tx(p["t_mid_s"], max_t_s), 1), round(ty(p["avg_c"]), 1)) for p in series]
        avg_line = " ".join(f"{x},{y}" for x, y in avg_pts)
        area_pts = f"{avg_pts[0][0]},{bot_y:.1f} " + avg_line + f" {avg_pts[-1][0]},{bot_y:.1f}"

        peak_cmds: list[str] = []
        for i, p in enumerate(series):
            x0 = _tx(p["t0_s"], max_t_s)
            x1 = _tx(p["t1_s"], max_t_s)
            py = ty(float(p["peak_c"]))
            if i == 0:
                peak_cmds.append(f"M {x0:.1f} {py:.1f}")
            else:
                peak_cmds.append(f"L {x0:.1f} {py:.1f}")
            peak_cmds.append(f"L {x1:.1f} {py:.1f}")
        peak_path = " ".join(peak_cmds)

        parts.append(f'<polygon points="{area_pts}" fill="url(#conc-area-grad)"/>')
        parts.append(f'<polyline points="{avg_line}" fill="none" stroke="#0F766E" stroke-width="2"/>')
        parts.append(
            f'<path d="{peak_path}" fill="none" stroke="#1D4ED8" stroke-width="1.5" '
            f'stroke-dasharray="4,2.5" stroke-opacity="0.9"/>'
        )

        if prim["failed_jobs"]:
            fx = _tx(prim["failed_jobs"][0]["end_s"], max_t_s)
            parts.append(
                f'<line x1="{fx:.1f}" y1="{top_y}" x2="{fx:.1f}" y2="{bot_y}" '
                f'stroke="#B91C1C" stroke-width="1.3" stroke-dasharray="4,3"/>'
            )

        # Dynamic collision-free callout placement
        placed: list[tuple[float, float, float, float]] = []

        if conc["max_c"] >= 2:
            w0, w1 = conc["max_c_window"]
            peak_x = _tx((w0 + w1) * 0.5, max_t_s)
            peak_y = ty(float(conc["max_c"]))
            parts.append(
                f'<circle cx="{peak_x:.1f}" cy="{peak_y:.1f}" r="4.5" fill="#1D4ED8" stroke="#FFFFFF" stroke-width="1.5"/>'
            )
            box_w, box_h = 216.0, 34.0
            bx = peak_x + 28.0 if (peak_x + 28.0 + box_w <= PLOT_X1 - 8) else max(PLOT_X0 + 8.0, peak_x - 28.0 - box_w)
            by = top_y + 8.0
            rect = (bx, by, bx + box_w, by + box_h)
            placed.append(rect)
            lx = bx if bx > peak_x else bx + box_w
            parts.append(
                f'<line x1="{peak_x:.1f}" y1="{peak_y:.1f}" x2="{lx:.1f}" y2="{by + box_h / 2:.1f}" '
                f'stroke="#1D4ED8" stroke-width="1.1"/>'
            )
            parts.append(
                f'<rect x="{bx:.1f}" y="{by:.1f}" width="{box_w:.1f}" height="{box_h:.1f}" rx="6" '
                f'fill="#EFF6FF" stroke="#93C5FD" stroke-width="1"/>'
            )
            parts.append(
                f'<text x="{bx + 10:.1f}" y="{by + 14:.1f}" fill="#1D4ED8" '
                f'font-family="ui-monospace,Consolas,monospace" font-size="10" font-weight="800">'
                f'PEAK = {conc["max_c"]} ACTIVE JOBS</text>'
            )
            win_lbl = f"{_fmt_clock_offset(w0)} to {_fmt_clock_offset(w1)}"
            parts.append(
                f'<text x="{bx + 10:.1f}" y="{by + 27:.1f}" fill="#334155" '
                f'font-family="ui-monospace,Consolas,monospace" font-size="9">{esc(win_lbl)}</text>'
            )

        # Up to 2 longest serial-plateau or top-job callouts (strictly non-overlapping)
        top_serial = sorted(
            [f for f in prim["family_jobs"] if f["share_wall_pct"] >= 10.0],
            key=lambda f: -f["wall_span_s"],
        )[:2]
        for fj in top_serial:
            mid_x = _tx((fj["start_s"] + fj["end_s"]) * 0.5, max_t_s)
            box_w, box_h = 200.0, 34.0
            bx = max(PLOT_X0 + 8.0, min(PLOT_X1 - 8.0 - box_w, mid_x - box_w / 2.0))
            cand_ys = [top_y + 76.0, top_y + 118.0, top_y + 38.0]
            chosen_rect: tuple[float, float, float, float] | None = None
            for cy in cand_ys:
                cand = (bx, cy, bx + box_w, cy + box_h)
                if cy + box_h <= bot_y - 16 and not any(_rect_overlaps(cand, p) for p in placed):
                    chosen_rect = cand
                    break
            if chosen_rect is None:
                continue
            placed.append(chosen_rect)
            rx, ry, _, _ = chosen_rect
            s_lbl = f"{fj['stage']} {short_job_name(fj['job_id'])[:16].upper()}"
            sub_lbl = _fmt_hms(fj["wall_span_s"]) + (
                f" · {fmt_int(fj['llm_calls'])} LLM" if fj["llm_calls"] > 0 else f" · {fj['share_wall_pct']}% wall"
            )
            fill_bg = "#F0FDFA" if fj["llm_calls"] > 0 else "#FFFBEB"
            stroke_c = "#5EEAD4" if fj["llm_calls"] > 0 else "#FCD34D"
            txt_c = "#0F766E" if fj["llm_calls"] > 0 else "#B45309"
            parts.append(
                f'<rect x="{rx:.1f}" y="{ry:.1f}" width="{box_w:.1f}" height="{box_h:.1f}" rx="6" '
                f'fill="{fill_bg}" stroke="{stroke_c}" stroke-width="1"/>'
            )
            parts.append(
                f'<text x="{rx + box_w / 2:.1f}" y="{ry + 14:.1f}" text-anchor="middle" fill="{txt_c}" '
                f'font-family="ui-monospace,Consolas,monospace" font-size="9.5" font-weight="800">{esc(s_lbl)}</text>'
            )
            parts.append(
                f'<text x="{rx + box_w / 2:.1f}" y="{ry + 27:.1f}" text-anchor="middle" fill="#334155" '
                f'font-family="ui-monospace,Consolas,monospace" font-size="9">{esc(sub_lbl)}</text>'
            )
    else:
        parts.append(
            f'<text x="{PLOT_X0 + PLOT_W / 2:.1f}" y="{(top_y + bot_y) / 2:.1f}" text-anchor="middle" '
            'fill="#64748B" font-family="ui-monospace,Consolas,monospace" font-size="11" font-weight="700">'
            'Zero-duration or empty run — no concurrency curve available</text>'
        )

    parts.append(
        f'<line id="concCrosshair" x1="{PLOT_X0}" y1="{top_y}" x2="{PLOT_X0}" y2="{bot_y}" '
        f'stroke="#0F172A" stroke-width="1" stroke-dasharray="3,2" opacity="0"/>'
    )
    parts.append(
        f'<rect id="concHitArea" x="{PLOT_X0}" y="{top_y}" width="{PLOT_W}" height="{plot_h}" '
        f'fill="transparent" style="cursor:crosshair"/>'
    )
    end_lbl = _fmt_tick_label(max_t_s, tick_step_s)
    parts.append(
        f'<text x="{PLOT_X0 + PLOT_W / 2:.1f}" y="{svg_h - 10}" text-anchor="middle" fill="#64748B" '
        f'font-family="ui-monospace,Consolas,monospace" font-size="9.5" font-weight="700">'
        f'{esc(f"SYNCHRONIZED RUN CLOCK (0 - {end_lbl} · EXACT 1:1 X-AXIS ALIGNMENT WITH GANTT ABOVE)")}</text>'
    )
    parts.append("</svg>")
    return "\n".join(parts)


def _build_cp_table_rows(model: dict[str, Any]) -> str:
    prim = model["primary"]
    cp_chain = prim["cp_chain"]
    if not cp_chain:
        return (
            '<tr><td colspan="9" class="muted" style="text-align:center;padding:18px;">'
            'No critical-path steps recorded for this run.</td></tr>'
        )

    max_span = max((c["wall_span_s"] for c in cp_chain), default=1.0)
    if max_span <= 0:
        max_span = 1.0
    rows: list[str] = []
    tot_llm = 0
    tot_to = 0
    for c in cp_chain:
        tot_llm += c["llm_calls"]
        tot_to += c["llm_timed_out"]
        bar_pct = max(1.0, min(100.0, 100.0 * c["wall_span_s"] / max_span))
        is_failed = c["status"] in _FAILED_STATUSES
        row_cls = (
            "click-row cp-fail-row"
            if is_failed
            else ("click-row cp-hot-row" if c["share_cp_pct"] >= 15.0 else "click-row")
        )
        llm_cell = (
            f'<span class="mono strong">{fmt_int(c["llm_calls"])}</span>'
            + (f' <span class="badge badge-xs badge-red">{c["llm_timed_out"]} TO</span>' if c["llm_timed_out"] else "")
            if c["llm_calls"]
            else '<span class="muted">&mdash;</span>'
        )
        inst_tag = f' <span class="badge badge-xs badge-purple">{c["instance_count"]}x</span>' if c["instance_count"] > 1 else ""
        if c.get("attempt_count", 1) > 1:
            p0 = (c.get("prior_attempts") or [{}])[0]
            p_lbl = f"{p0.get('attempt') or 'attempt_0001'} {p0.get('status') or 'FAILED'}"
            inst_tag += f' <span class="badge badge-xs badge-amber">{esc(p_lbl)} &rarr; {esc(c.get("attempt") or "attempt_0002")}</span>'
        gap_cls = "amber-txt" if c["handoff_gap_s"] >= 30.0 else "muted"
        rows.append(
            f'<tr class="{row_cls}" data-inspect-job="{esc(c["job_id"])}">'
            f'<td class="mono muted">#{c["step"]:02d}</td>'
            f'<td><code class="job-link">{esc(c["job_id"])}</code>{inst_tag}</td>'
            f'<td>{_stage_pill(c["stage"])}</td>'
            f'<td class="mono muted">{esc(_fmt_clock_offset(c["start_s"]))} &rarr; {esc(_fmt_clock_offset(c["end_s"]))}</td>'
            f'<td class="num">'
            f'  <div class="span-cell">'
            f'    <span class="mono strong">{esc(_fmt_hms(c["wall_span_s"]))}</span>'
            f'    <div class="mini-track"><div class="mini-fill" style="width:{bar_pct:.1f}%;background:{c["stage_color"]};"></div></div>'
            f'  </div>'
            f'</td>'
            f'<td class="num mono {"bad" if c["share_cp_pct"] >= 20 else "strong"}">{c["share_cp_pct"]:.1f}%</td>'
            f'<td class="num mono {gap_cls}">{"+" + esc(_fmt_hms(c["handoff_gap_s"])) if c["step"] > 1 else "0s"}</td>'
            f'<td class="num">{llm_cell}</td>'
            f'<td>{_status_badge(c["status"])}</td>'
            f'</tr>'
        )

    term_badge = (
        f'<span class="badge badge-xs badge-red">HALTED @ #{len(cp_chain)}</span>'
        if prim["failed_jobs"]
        else '<span class="badge badge-xs badge-green">COMPLETE</span>'
    )
    rows.append(
        '<tr class="totals-row">'
        '<td class="mono">TOT</td>'
        f'<td class="strong">{len(cp_chain)} Critical-Path Job(s) (sum of spans = {esc(_fmt_hms(prim["critical_path_seconds"]))})</td>'
        '<td><span class="badge badge-xs badge-teal">S1&ndash;S6</span></td>'
        f'<td class="mono">+0:00 &rarr; {esc(_fmt_clock_offset(prim["job_span_s"]))}</td>'
        f'<td class="num mono strong">{esc(_fmt_hms(prim["critical_path_seconds"]))}</td>'
        f'<td class="num mono strong">{prim["critical_path_share_pct"]:.1f}% wall</td>'
        f'<td class="num mono amber-txt">+{esc(_fmt_hms(prim["total_cp_handoff_gap_s"]))}</td>'
        f'<td class="num mono strong">{fmt_int(tot_llm)}'
        + (f' <span class="badge badge-xs badge-red">{tot_to} TO</span>' if tot_to else "")
        + "</td>"
        f"<td>{term_badge}</td>"
        "</tr>"
    )
    return "\n".join(rows)


def _build_bottleneck_cards(model: dict[str, Any]) -> str:
    bns = model["bottlenecks"]
    if not bns:
        return (
            '<div class="md-box" style="text-align:center;">'
            'No executed job spans available to rank bottlenecks for this run.</div>'
        )
    prev_lbl = _short_run_label(model["prev_run_id"]) if model["prev_run_id"] else None
    prio_style = {
        "P0": ("#B91C1C", "badge-red"),
        "P1": ("#B45309", "badge-amber"),
        "P2": ("#0F766E", "badge-teal"),
    }
    cards: list[str] = []
    for bn in bns:
        accent, pcls = prio_style.get(bn["priority"], ("#0F766E", "badge-teal"))
        d_prev = bn["delta_prev_s"]
        if not prev_lbl:
            delta_html = ""
        elif d_prev is None:
            delta_html = f'<span class="badge badge-slate mono">vs {esc(prev_lbl)}: N/A</span>'
        elif d_prev < 0:
            delta_html = f'<span class="badge badge-green mono">{esc(_fmt_delta(d_prev))} vs {esc(prev_lbl)}</span>'
        else:
            delta_html = f'<span class="badge badge-red mono">{esc(_fmt_delta(d_prev))} vs {esc(prev_lbl)}</span>'

        cards.append(
            f'<article class="bn-card" style="border-left-color:{accent};">'
            f'  <div class="bn-top">'
            f'    <div class="bn-badges">'
            f'      <span class="badge {pcls} mono">{esc(bn["id"])} &middot; {esc(bn["priority"])}</span>'
            f'      {_stage_pill(bn["stage"])}'
            f'      <code>{esc(bn["job_id"])}</code>'
            f'    </div>'
            f'    <div class="bn-metrics">'
            f'      <span class="bn-cost mono">{esc(_fmt_hms(bn["wall_s"]))} <span class="muted">({bn["share_wall_pct"]:.1f}% wall)</span></span>'
            f'      {delta_html}'
            f'    </div>'
            f'  </div>'
            f'  <h3 class="bn-title">{esc(bn["title"])}</h3>'
            f'  <div class="bn-grid">'
            f'    <div class="bn-col">'
            f'      <div class="bn-lbl">OBSERVED ROOT CAUSE</div>'
            f'      <p class="bn-txt">{esc(bn["cause"])}</p>'
            f'    </div>'
            f'    <div class="bn-col">'
            f'      <div class="bn-lbl">ENGINEERING LEVER</div>'
            f'      <p class="bn-txt">{esc(bn["lever"])}</p>'
            f'    </div>'
            f'    <div class="bn-col bn-rec-box">'
            f'      <div class="bn-lbl">ANALYTICAL RECOVERY</div>'
            f'      <div class="bn-rec-val mono">{esc(bn["est_recovery"])}</div>'
            f'      <div class="bn-rec-note">Upper-bound projection from observed timestamps</div>'
            f'      <button type="button" class="btn-mini bn-inspect" data-inspect-job="{esc(bn["job_id"])}">Inspect in Waterfall &uarr;</button>'
            f'    </div>'
            f'  </div>'
            f'</article>'
        )
    return "\n".join(cards)


def _build_histogram_html(model: dict[str, Any]) -> str:
    conc = model["primary"]["concurrency"]
    rows: list[str] = []
    for b in conc["histogram"]:
        w = max(1.2, b["pct"]) if b["pct"] > 0 else 0.0
        rows.append(
            '<div class="hist-row">'
            f'  <div class="hist-lbl mono">{esc(b["label"])}</div>'
            '  <div class="hist-track">'
            f'    <div class="hist-fill" style="width:{w:.1f}%;background:{b["color"]};"></div>'
            '  </div>'
            f'  <div class="hist-val mono"><strong>{b["pct"]:.1f}%</strong> <span class="muted">({esc(_fmt_hms(b["seconds"]))})</span></div>'
            '</div>'
        )
    return "\n".join(rows)


def _build_stage_mini_table(model: dict[str, Any]) -> str:
    rows: list[str] = []
    for s in model["primary"]["stages"]:
        if s["job_count"] == 0:
            rows.append(
                "<tr>"
                f'<td>{_stage_pill(s["stage"])} <span class="muted">{esc(s["name"])}</span></td>'
                '<td class="num mono muted">0/0</td>'
                '<td class="num mono muted">&mdash;</td>'
                '<td class="num mono muted">0.0%</td>'
                '<td class="num mono muted">&mdash;</td>'
                '<td class="num mono muted">0.0%</td>'
                '<td class="num mono muted">0</td>'
                '<td class="num mono muted">&mdash;</td>'
                '<td class="num mono muted">&mdash;</td>'
                "</tr>"
            )
            continue
        rows.append(
            "<tr>"
            f'<td>{_stage_pill(s["stage"])} <span class="strong">{esc(s["name"])}</span></td>'
            f'<td class="num mono">{s["job_count"]}/{s["instance_count"]}</td>'
            f'<td class="num mono strong">{esc(_fmt_hms(s["wall_span_s"]))}</td>'
            f'<td class="num mono">{s["share_run_pct"]:.1f}%</td>'
            f'<td class="num mono {"good" if s["stage_parallelism"] >= 1.4 else ""}">{s["stage_parallelism"]:.2f}x</td>'
            f'<td class="num mono {"good" if s["overlap_ratio_pct"] >= 30.0 else ""}">{s["overlap_ratio_pct"]:.1f}%</td>'
            f'<td class="num mono">{s["max_c"]}</td>'
            f'<td class="num mono {"amber-txt" if s["serial_pct"] >= 80 else ""}">{s["serial_pct"]:.1f}%</td>'
            f'<td class="num mono">{fmt_int(s["llm_calls"]) if s["llm_calls"] else "&mdash;"}</td>'
            "</tr>"
        )
    return "\n".join(rows)


def _build_trajectory_rows(model: dict[str, Any]) -> str:
    """Build Multi-Run Performance Trajectory table rows across all runs in run_order."""
    rows: list[str] = []
    prev_wall: float | None = None
    primary_id = model["primary_run_id"]
    for rid in model["run_order"]:
        r = model["runs_by_id"][rid]
        is_prim = rid == primary_id
        delta_s = (r["wall_clock_s"] - prev_wall) if (prev_wall is not None and r["wall_clock_s"] > 0 and prev_wall > 0) else None
        prev_wall = r["wall_clock_s"] if r["wall_clock_s"] > 0 else prev_wall
        d_cls = "muted" if delta_s is None else ("good" if delta_s < -30 else ("bad" if delta_s > 30 else ""))
        prim_tag = ' <span class="badge badge-xs badge-teal">PRIMARY</span>' if is_prim else ""
        to_tag = f' <span class="badge badge-xs badge-red">{r["total_llm_timeouts"]} TO</span>' if r["total_llm_timeouts"] else ""
        rows.append(
            f'<tr class="{"cp-hot-row" if is_prim else ""}">'
            f'<td><code class="strong">{esc(rid)}</code>{prim_tag}</td>'
            f'<td class="mono muted">{esc(r["profile"])}</td>'
            f'<td>{_status_badge(r["run_status"])}</td>'
            f'<td class="num mono strong">{esc(_fmt_hms(r["wall_clock_s"]))}</td>'
            f'<td class="num mono {d_cls}">{esc(_fmt_delta(delta_s)) if delta_s is not None else "&mdash;"}</td>'
            f'<td class="num mono">{len(r["family_jobs"])}/{len(r["instances"])}</td>'
            f'<td class="num mono">{r["parallelism_factor"]:.2f}x</td>'
            f'<td class="num mono">{r["max_concurrent_job_instances"]}</td>'
            f'<td class="num mono {"amber-txt" if r["concurrency"]["serial_pct"] >= 75 else ""}">{r["concurrency"]["serial_pct"]:.1f}%</td>'
            f'<td class="num mono teal-txt">{r["effective_llm_concurrency"]:.1f}x</td>'
            f'<td class="num mono">{fmt_int(r["total_llm_calls"]) if r["total_llm_calls"] else "&mdash;"}{to_tag}</td>'
            f'</tr>'
        )
    return "\n".join(rows)


def _prepare_client_payload(model: dict[str, Any]) -> dict[str, Any]:
    prim = model["primary"]
    aligned_map = {a["job_id"]: a for a in model["aligned_jobs"]}
    job_details: dict[str, dict[str, Any]] = {}

    for fj in prim["family_jobs"]:
        jid = fj["job_id"]
        aj = aligned_map.get(jid, {})
        job_details[jid] = {
            "job_id": jid,
            "stage": fj["stage"],
            "stage_name": fj["stage_name"],
            "stage_color": fj["stage_color"],
            "status": fj["status"],
            "on_cp": fj["on_cp"],
            "start_s": fj["start_s"],
            "end_s": fj["end_s"],
            "wall_span_s": fj["wall_span_s"],
            "sum_duration_s": fj["sum_duration_s"],
            "share_wall_pct": fj["share_wall_pct"],
            "internal_parallelism": fj["internal_parallelism"],
            "attempt": fj["attempt"],
            "attempt_count": fj["attempt_count"],
            "prior_attempts": fj["prior_attempts"],
            "instance_count": fj["instance_count"],
            "instances": fj["instance_details"],
            "started_at": fj["started_at"],
            "finished_at": fj["finished_at"],
            "gap_count": fj["gap_count"],
            "error": fj["error"],
            "deps": fj["deps"],
            "llm_calls": fj["llm_calls"],
            "llm_timed_out": fj["llm_timed_out"],
            "llm_retries": fj["llm_retries"],
            "llm_p50_ms": fj["llm_p50_ms"],
            "llm_p95_ms": fj["llm_p95_ms"],
            "llm_warm_pct": fj["llm_warm_pct"],
            "llm_cache_hit_pct": fj["llm_cache_hit_pct"],
            "llm_models_used": fj["llm_models_used"],
            "dur_prev_s": aj.get("dur_prev_s"),
            "dur_earlier_s": aj.get("dur_earlier_s"),
            "delta_prev_s": aj.get("delta_prev_s"),
            "delta_prev_pct": aj.get("delta_prev_pct"),
            "halted": False,
        }

    fail_job = prim["failed_jobs"][0] if prim["failed_jobs"] else None
    fail_ref = fail_job["job_id"] if fail_job else "upstream job"
    for hj_id in prim["halted_job_ids"]:
        aj = aligned_map.get(hj_id)
        if aj and hj_id not in job_details:
            job_details[hj_id] = {
                "job_id": hj_id,
                "stage": aj["stage"],
                "stage_name": aj["stage_name"],
                "stage_color": aj["stage_color"],
                "status": "HALTED_UPSTREAM",
                "on_cp": False,
                "start_s": None,
                "end_s": None,
                "wall_span_s": None,
                "sum_duration_s": None,
                "share_wall_pct": 0.0,
                "internal_parallelism": 1.0,
                "instance_count": 0,
                "instances": [],
                "started_at": None,
                "finished_at": None,
                "gap_count": 0,
                "error": {"type": "UpstreamHalt", "message": f"Halted because upstream {fail_ref} did not succeed."},
                "deps": aj.get("deps") or [],
                "llm_calls": 0,
                "llm_timed_out": 0,
                "llm_retries": 0,
                "llm_p50_ms": None,
                "llm_p95_ms": None,
                "llm_warm_pct": None,
                "llm_cache_hit_pct": None,
                "llm_models_used": {},
                "dur_prev_s": aj.get("dur_prev_s"),
                "dur_earlier_s": aj.get("dur_earlier_s"),
                "delta_prev_s": None,
                "delta_prev_pct": None,
                "halted": True,
            }

    default_job_id = (
        max(prim["family_jobs"], key=lambda f: f["wall_span_s"])["job_id"]
        if prim["family_jobs"]
        else (prim["halted_job_ids"][0] if prim["halted_job_ids"] else "")
    )
    safe_slug = re.sub(r"[^A-Za-z0-9._-]+", "_", model["primary_run_id"]).strip("_") or "run"

    return {
        "primary_run_id": model["primary_run_id"],
        "prev_run_id": model["prev_run_id"],
        "earlier_run_id": model["earlier_run_id"],
        "primary_short": _short_run_label(model["primary_run_id"]),
        "prev_short": _short_run_label(model["prev_run_id"]) if model["prev_run_id"] else None,
        "earlier_short": _short_run_label(model["earlier_run_id"]) if model["earlier_run_id"] else None,
        "export_slug": safe_slug,
        "default_job_id": default_job_id,
        "job_details": job_details,
        "aligned_jobs": model["aligned_jobs"],
        "conc_series": prim["concurrency"]["series"],
        "plot_x0": PLOT_X0,
        "plot_x1": PLOT_X1,
        "max_t_s": model["max_t_s"],
        "stage_names": STAGE_SHORT_NAME,
        "stage_colors": STAGE_COLOR_BY_CODE,
    }


def render_performance_waterfall_html(bundle: Mapping[str, Any]) -> str:
    """Render Artifact #4 (Run Performance, Critical-Path & Parallelization Waterfall) as a self-contained HTML string."""
    model = _prepare_model(bundle if isinstance(bundle, Mapping) else {})
    prim = model["primary"]
    prev_run = model["prev_run"]
    earlier_run = model["earlier_run"]
    conc = prim["concurrency"]

    prim_id = model["primary_run_id"]
    prev_id = model["prev_run_id"]
    earlier_id = model["earlier_run_id"]
    prev_short = _short_run_label(prev_id) if prev_id else None
    earlier_short = _short_run_label(earlier_id) if earlier_id else None

    is_multi_disp = prim["inter_dispatch_idle_s"] > 900.0 and prim["active_dispatch_wall_s"] > 0
    prim_eff_wall = prim["active_dispatch_wall_s"] if is_multi_disp else prim["wall_clock_s"]
    prev_eff_wall = (
        (prev_run["active_dispatch_wall_s"] if prev_run["inter_dispatch_idle_s"] > 900.0 else prev_run["wall_clock_s"])
        if prev_run
        else 0.0
    )
    earlier_eff_wall = (
        (earlier_run["active_dispatch_wall_s"] if earlier_run["inter_dispatch_idle_s"] > 900.0 else earlier_run["wall_clock_s"])
        if earlier_run
        else 0.0
    )
    delta_prev_s = (
        (prim_eff_wall - prev_eff_wall)
        if (prev_run and prim_eff_wall > 0 and prev_eff_wall > 0)
        else None
    )
    delta_earlier_s = (
        (prim_eff_wall - earlier_eff_wall)
        if (earlier_run and prim_eff_wall > 0 and earlier_eff_wall > 0)
        else None
    )
    disp_par = prim["active_parallelism_factor"] if is_multi_disp else prim["parallelism_factor"]
    llm_tot = prim["total_llm_calls"]
    prev_llm_tot = prev_run["total_llm_calls"] if prev_run else 0
    llm_mult = round(llm_tot / prev_llm_tot, 1) if (prev_llm_tot > 0 and llm_tot > 0) else None
    llm_job_cnt = sum(1 for j in prim["family_jobs"] if j["llm_calls"] > 0)
    multi_job_cnt = sum(1 for j in prim["family_jobs"] if j["instance_count"] > 1)
    total_timeouts = prim["total_llm_timeouts"]
    n_aligned = len(model["aligned_jobs"])
    n_exec = len(prim["family_jobs"])
    n_inst = len(prim["instances"])
    n_halted = len(prim["halted_job_ids"])

    gantt_svg = _build_gantt_svg(model)
    conc_svg = _build_concurrency_svg(model)
    cp_rows = _build_cp_table_rows(model)
    bn_cards = _build_bottleneck_cards(model)
    hist_html = _build_histogram_html(model)
    stage_mini_rows = _build_stage_mini_table(model)
    trajectory_rows = _build_trajectory_rows(model)

    # 3-box micro-diagnostics: CodeQL, Bounded Retrieval, Tool/Resource Spans
    cql_raw = prim["codeql_totals"]
    cql = cql_raw.get("totals") if isinstance(cql_raw.get("totals"), Mapping) else cql_raw
    cql_cnt = _safe_int(cql.get("count"), 0)
    cql_res = _safe_int(cql.get("result_count"), 0)
    cql_tot_ms = (cql.get("runtime_ms") or {}).get("total") if isinstance(cql.get("runtime_ms"), Mapping) else None
    cql_exp = ((cql.get("by_action") or {}).get("export") or {}) if isinstance(cql.get("by_action"), Mapping) else {}
    cql_exp_rt = cql_exp.get("runtime_ms") if isinstance(cql.get("runtime_ms"), Mapping) else {}
    cql_rt_str = (
        f"{float(cql_tot_ms) / 1000.0:,.1f}s"
        if (cql_tot_ms is not None and float(cql_tot_ms) >= 1000.0)
        else fmt_ms(cql_tot_ms)
    )
    if cql_cnt > 0:
        cql_diag_html = (
            f'<strong>{fmt_int(cql_cnt)}</strong> CodeQL executions ({fmt_int(cql_res)} results, total runtime '
            f'<code>{esc(cql_rt_str)}</code>).'
            + (
                f' Export latency p50 <code>{esc(fmt_ms(cql_exp_rt.get("p50")))}</code> / '
                f'max <code>{esc(fmt_ms(cql_exp_rt.get("max")))}</code>.'
                if cql_exp_rt
                else ""
            )
        )
    else:
        cql_diag_html = '<span class="muted">No CodeQL telemetry invocations recorded for this run.</span>'

    rq = prim["retrieval_queries"]
    rq_cnt = _safe_int(rq.get("count"), 0)
    snap_hits = _safe_int(rq.get("snapshot_cache_hits"), 0)
    snap_miss = _safe_int(rq.get("snapshot_cache_misses"), 0)
    shards_cand = _safe_int(rq.get("shards_candidate"), 0)
    shards_open = _safe_int(rq.get("shards_opened"), 0)
    if rq_cnt > 0:
        snap_hit_pct = 100.0 * snap_hits / max(1, snap_hits + snap_miss)
        shard_open_pct = 100.0 * shards_open / max(1, shards_cand)
        rq_diag_html = (
            f'<strong>{fmt_int(rq_cnt)}</strong> retrieval queries &middot; '
            f'snapshot cache hit rate <strong class="good">{snap_hit_pct:.2f}%</strong> '
            f'({fmt_int(snap_hits)} hits / {fmt_int(snap_miss)} misses) &middot; '
            f'shards opened <strong>{shard_open_pct:.2f}%</strong> ({fmt_int(shards_open)} / {fmt_int(shards_cand)}).'
        )
    else:
        rq_diag_html = '<span class="muted">No bounded retrieval query telemetry recorded for this run.</span>'

    tc = prim["tool_calls"]
    rs = prim["resource_spans"]
    ra = prim["resource_admissions"]
    if "count" in tc or "total" in tc:
        tc_cnt = _safe_int(tc.get("count") if "count" in tc else tc.get("total"), 0)
        tc_fail = _safe_int(tc.get("failed") if "failed" in tc else tc.get("error_count"), 0)
        tc_top_str = ""
    else:
        tool_pairs = sorted(
            ((str(k), _safe_int(v, 0)) for k, v in tc.items() if isinstance(v, (int, float)) and not isinstance(v, bool)),
            key=lambda kv: (-kv[1], kv[0]),
        )
        tc_cnt = sum(v for _, v in tool_pairs)
        tc_fail = 0
        tc_top_str = (
            " (" + ", ".join(f"<code>{esc(k)}</code>:{fmt_int(v)}" for k, v in tool_pairs[:3]) + ")"
            if tool_pairs
            else ""
        )
    rs_cnt = _safe_int(rs.get("total_spans") if "total_spans" in rs else rs.get("count"), 0)
    ra_cnt = _safe_int(ra.get("total_admissions") if "total_admissions" in ra else ra.get("count"), 0)
    ra_qd = ra.get("queue_delay") if isinstance(ra.get("queue_delay"), Mapping) else {}
    ra_qd_part = (
        f' (queue p50 <code>{esc(fmt_ms(ra_qd.get("p50_ms")))}</code> / p95 <code>{esc(fmt_ms(ra_qd.get("p95_ms")))}</code>)'
        if ra_qd.get("p50_ms") is not None
        else ""
    )
    if tc_cnt > 0 or rs_cnt > 0 or ra_cnt > 0:
        tc_diag_html = (
            f'<strong>{fmt_int(tc_cnt)}</strong> tool calls{tc_top_str}'
            + (f' (<span class="bad">{fmt_int(tc_fail)} failed</span>)' if tc_fail else "")
            + f' &middot; <strong>{fmt_int(rs_cnt)}</strong> resource spans &middot; '
            f'<strong>{fmt_int(ra_cnt)}</strong> admissions{ra_qd_part}.'
        )
    else:
        tc_diag_html = '<span class="muted">No tool-call or resource-span telemetry recorded for this run.</span>'

    # Verdict right status
    if prim["failed_jobs"]:
        f0 = prim["failed_jobs"][0]
        verdict_right = f"HALTED AT {f0['job_id'].upper()}" + (f" ({n_halted} GATED)" if n_halted else "")
    elif n_exec == 0:
        verdict_right = "NO EXECUTED JOBS"
    else:
        verdict_right = f"RUN STATUS: {prim['run_status']} ({n_exec} FAMILIES)"

    # Peer comparison copy for hero & verdict
    if delta_prev_s is not None and prev_short:
        dir_word = "FASTER" if delta_prev_s < 0 else ("SLOWER" if delta_prev_s > 0 else "MATCHED")
        delta_verdict_cls = "vb-green" if delta_prev_s <= 0 else "vb-amber"
        mult_note = f" ({llm_mult}x LLM CALLS)" if llm_mult is not None else ""
        verdict_delta_html = (
            f'<span class="vb-sep">|</span>'
            f'<span class="{delta_verdict_cls}">{esc(_fmt_delta(delta_prev_s))} {dir_word} VS {esc(prev_short)}{esc(mult_note)}</span>'
        )
    else:
        verdict_delta_html = (
            f'<span class="vb-sep">|</span>'
            f'<span class="vb-green">SINGLE-RUN SNAPSHOT &middot; {n_exec} FAMILIES / {n_inst} INSTANCES</span>'
        )

    wall_sub_parts: list[str] = []
    if is_multi_disp:
        wall_sub_parts.append(
            f'E2E {esc(_fmt_hms(prim["wall_clock_s"]))} ({prim["dispatch_count"]} dispatches &middot; '
            f'<span class="hk-amber">{esc(_fmt_hms(prim["inter_dispatch_idle_s"]))}</span> inter-dispatch pause)'
        )
    if delta_prev_s is not None and prev_short:
        cls = "hk-good" if delta_prev_s <= 0 else "hk-amber"
        wall_sub_parts.append(f'<span class="{cls}">{esc(_fmt_delta(delta_prev_s))}</span> vs {esc(prev_short)}')
    elif not is_multi_disp and delta_earlier_s is not None and earlier_short:
        cls = "hk-good" if delta_earlier_s <= 0 else "hk-amber"
        wall_sub_parts.append(f'<span class="{cls}">{esc(_fmt_delta(delta_earlier_s))}</span> vs {esc(earlier_short)}')
    wall_sub_html = " &middot; ".join(wall_sub_parts) if wall_sub_parts else f"Job span {esc(_fmt_hms(prim['job_span_s']))}"

    target_pill = ""
    if prim["target_repo"] or prim["target_commit"]:
        t_txt = prim["target_repo"]
        if prim["target_commit"]:
            t_txt = f"{t_txt} @ {prim['target_commit']}" if t_txt else prim["target_commit"]
        target_pill = f'<span class="hpill mono">{esc(t_txt)}</span>'

    peer_pill = ""
    peer_ids = [r for r in model["run_order"] if r != prim_id]
    if peer_ids:
        peer_pill = f'<span class="hpill mono">PEERS &middot; {esc(", ".join(peer_ids))}</span>'

    # Dynamic matrix header columns
    prev_th_html = ""
    if prev_short:
        prev_th_html = (
            f'<th class="num sortable" data-sort="dur_prev_s">{esc(prev_short)} <span class="sort-ind"></span></th>'
            f'<th class="num sortable" data-sort="delta_prev_s">&Delta; vs {esc(prev_short)} <span class="sort-ind"></span></th>'
        )
    earlier_th_html = ""
    if earlier_short:
        earlier_th_html = (
            f'<th class="num sortable" data-sort="dur_earlier_s">{esc(earlier_short)} <span class="sort-ind"></span></th>'
        )

    reg_imp_pills = ""
    if prev_short:
        reg_imp_pills = (
            '<button type="button" class="fpill" data-mfilter="regressed">Regressed &gt; +60s</button>'
            '<button type="button" class="fpill" data-mfilter="improved">Improved &lt; -60s</button>'
        )

    # Named gaps summary for §06
    gap_parts: list[str] = []
    if prim["failed_jobs"]:
        f0 = prim["failed_jobs"][0]
        err = f0.get("error")
        err_txt = ""
        if isinstance(err, Mapping):
            err_txt = f" ({err.get('type') or 'Error'}: {err.get('message') or ''})"
        elif err:
            err_txt = f" ({err})"
        gap_parts.append(
            f"Run terminated with <code>{esc(f0['job_id'])}</code> status <code>{esc(f0['status'])}</code>{esc(err_txt)}."
        )
        if prim["halted_job_ids"]:
            halted_codes = ", ".join(f"<code>{esc(h)}</code>" for h in prim["halted_job_ids"])
            gap_parts.append(
                f"Consequently, <strong>{len(prim['halted_job_ids'])} downstream job(s)</strong> "
                f"({halted_codes}) were halted upstream with no execution interval."
            )
    else:
        gap_parts.append("No terminal job failures recorded in this run.")
    if total_timeouts > 0:
        gap_parts.append(f"Observed <strong>{fmt_int(total_timeouts)}</strong> LLM call timeout(s) across {llm_job_cnt} LLM job(s).")
    total_producer_gaps = sum(f["gap_count"] for f in prim["family_jobs"])
    if total_producer_gaps > 0:
        gap_parts.append(f"Recorded <strong>{fmt_int(total_producer_gaps)}</strong> producer-reported gap record(s) across executed jobs.")
    named_gaps_html = " ".join(gap_parts)

    prov_items = "\n".join(
        f'<li><span class="prov-idx mono">P{i:02d}</span><span>{esc(note)}</span></li>'
        for i, note in enumerate(model["provenance_notes"], start=1)
    )

    stage_options = "\n".join(
        f'<option value="{s}">{s} &middot; {esc(STAGE_SHORT_NAME[s])}</option>'
        for s in STAGE_ORDER
    )

    end_axis_lbl = _fmt_tick_label(model["max_t_s"], model["tick_step_s"])
    top_bn_share = round(sum(b["share_wall_pct"] for b in model["bottlenecks"]), 1)

    idle_pause_note = (
        f' Calendar E2E span was <strong>{esc(_fmt_hms(prim["wall_clock_s"]))}</strong> across '
        f'<strong>{prim["dispatch_count"]} Dagster dispatches</strong>; the <strong>{esc(_fmt_hms(prim["inter_dispatch_idle_s"]))}</strong> '
        f'window with c = 0 between dispatches is an <strong>inter-dispatch operator idle pause</strong>, not worker starvation.'
        if is_multi_disp
        else ''
    )
    tier_callout_body = (
        f'Active DAG job overlap averaged <strong>~{disp_par:.2f}x</strong> over '
        f'<strong>{esc(_fmt_hms(prim_eff_wall))}</strong> active dispatch wall '
        f'(serial share <strong>{conc["serial_pct"]:.1f}%</strong>), while in-job async LLM workers '
        f'achieved <strong>{prim["effective_llm_concurrency"]:.1f}x</strong> effective overlap across '
        f'<strong>{fmt_int(llm_tot)}</strong> LLM calls.' + idle_pause_note
        if llm_tot > 0
        else (
            f'Active DAG job overlap averaged <strong>~{disp_par:.2f}x</strong> across '
            f'{n_exec} job families (serial share <strong>{conc["serial_pct"]:.1f}%</strong>, '
            f'parallel share <strong>{conc["parallel_pct"]:.1f}%</strong>).' + idle_pause_note
        )
    )

    payload_json = (
        esc_json_script(_prepare_client_payload(model))
        .replace("<", r"\u003c")
        .replace(">", r"\u003e")
        .replace("&", r"\u0026")
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <title>AppSec Review &middot; Run Performance, Critical-Path &amp; Parallelization Waterfall &mdash; {esc(prim_id)}</title>
  <style>
:root {{
  --bg: {PALETTE["canvas"]};
  --surface: {PALETTE["white"]};
  --ink: {PALETTE["ink"]};
  --ink-2: {PALETTE["slate_mid"]};
  --muted: {PALETTE["slate_muted"]};
  --rule: {PALETTE["rule"]};
  --border: {PALETTE["border"]};
  --teal: {PALETTE["teal"]};
  --teal-dark: {PALETTE["teal_dark"]};
  --teal-tint: {PALETTE["teal_tint"]};
  --green: {PALETTE["green"]};
  --green-tint: {PALETTE["green_tint"]};
  --red: {PALETTE["red"]};
  --red-tint: {PALETTE["red_tint"]};
  --amber: {PALETTE["amber"]};
  --amber-tint: {PALETTE["amber_tint"]};
  --blue: {PALETTE["cobalt"]};
  --blue-tint: {PALETTE["cobalt_tint"]};
  --sky: {PALETTE["blue"]};
  --sky-tint: {PALETTE["blue_tint"]};
  --purple: {PALETTE["purple"]};
  --purple-tint: {PALETTE["purple_tint"]};
  --font-sans: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --font-mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}}

*, *::before, *::after {{ box-sizing: border-box; }}
html {{ scroll-behavior: smooth; }}
body {{
  margin: 0;
  background: var(--bg);
  color: var(--ink);
  font-family: var(--font-sans);
  font-size: 13.5px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}}
.mono {{ font-family: var(--font-mono); }}
.good {{ color: var(--green); font-weight: 700; }}
.bad {{ color: var(--red); font-weight: 700; }}
.muted {{ color: var(--muted); }}
.strong {{ font-weight: 700; color: var(--ink); }}
.teal-txt {{ color: var(--teal); font-weight: 700; }}
.amber-txt {{ color: var(--amber); font-weight: 700; }}
.hidden {{ display: none !important; }}
code {{
  font-family: var(--font-mono);
  font-size: 0.87em;
  background: #F1F5F9;
  color: #0F172A;
  padding: 1px 5px;
  border-radius: 4px;
}}

/* Page Shell */
.app-shell {{
  max-width: 1580px;
  margin: 0 auto;
  padding: 20px 22px 56px;
  display: grid;
  grid-template-columns: 225px minmax(0, 1fr);
  gap: 22px;
  align-items: start;
}}

/* Sticky Left Document Outline Rail */
.doc-rail {{
  position: sticky;
  top: 16px;
  background: var(--surface);
  border: 1px solid var(--rule);
  border-radius: 12px;
  padding: 14px 12px;
  box-shadow: 0 1px 3px rgba(15, 23, 42, 0.05);
}}
.rail-eyebrow {{
  font-family: var(--font-mono);
  font-size: 9.5px;
  font-weight: 700;
  letter-spacing: 0.08em;
  color: var(--teal);
  background: var(--teal-tint);
  border: 1px solid #99F6E4;
  border-radius: 5px;
  padding: 3px 7px;
  display: inline-block;
  margin-bottom: 8px;
}}
.rail-title {{
  font-size: 13px;
  font-weight: 800;
  color: var(--ink);
  margin-bottom: 8px;
  padding-bottom: 8px;
  border-bottom: 1px solid var(--rule);
}}
.rail-nav {{ display: flex; flex-direction: column; gap: 2px; }}
.rail-link {{
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 6px 8px;
  border-left: 3px solid transparent;
  border-radius: 0 6px 6px 0;
  text-decoration: none;
  color: var(--ink-2);
  font-size: 12px;
  font-weight: 500;
  transition: background 0.14s ease, border-color 0.14s ease, color 0.14s ease;
}}
.rail-link:hover {{ background: #F8FAFC; color: var(--ink); }}
.rail-link.active {{
  border-left-color: var(--teal);
  background: var(--teal-tint);
  color: var(--teal-dark);
  font-weight: 700;
}}
.rail-num {{ font-family: var(--font-mono); font-size: 10.5px; color: var(--muted); min-width: 18px; }}
.rail-link.active .rail-num {{ color: var(--teal); font-weight: 700; }}

.rail-facts {{
  margin-top: 12px;
  padding-top: 10px;
  border-top: 1px solid var(--rule);
  display: flex;
  flex-direction: column;
  gap: 5px;
}}
.rail-facts-hdr {{
  font-size: 10px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--muted);
  margin-bottom: 2px;
}}
.rf-row {{ display: flex; justify-content: space-between; align-items: center; font-size: 11.5px; gap: 6px; }}
.rf-k {{ color: var(--muted); }}
.rf-v {{ font-weight: 700; color: var(--ink); text-align: right; }}
.rf-pill-amber {{
  background: var(--amber-tint);
  color: var(--amber);
  border: 1px solid #FCD34D;
  border-radius: 999px;
  padding: 1px 7px;
  font-size: 10.5px;
  font-weight: 700;
}}

.rail-actions {{
  margin-top: 12px;
  padding-top: 10px;
  border-top: 1px solid var(--rule);
  display: flex;
  flex-direction: column;
  gap: 6px;
}}
.btn-print {{
  width: 100%;
  padding: 8px 10px;
  border-radius: 7px;
  border: 1px solid var(--teal);
  background: var(--teal);
  color: #FFFFFF;
  font-weight: 700;
  font-size: 12px;
  cursor: pointer;
}}
.btn-print:hover {{ background: var(--teal-dark); }}
.rail-export-row {{ display: grid; grid-template-columns: 1fr 1fr; gap: 6px; }}
.btn-mini {{
  padding: 5px 8px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: #F8FAFC;
  color: var(--ink-2);
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 700;
  cursor: pointer;
}}
.btn-mini:hover {{ background: #E2E8F0; color: var(--ink); }}

/* Main column & Sections */
.doc-main {{ display: flex; flex-direction: column; gap: 22px; min-width: 0; }}
.sec-block {{
  background: var(--surface);
  border: 1px solid var(--rule);
  border-radius: 12px;
  padding: 20px 22px;
  box-shadow: 0 1px 3px rgba(15, 23, 42, 0.04);
  scroll-margin-top: 16px;
}}
.sec-hdr {{
  display: flex;
  justify-content: space-between;
  align-items: flex-end;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 16px;
  padding-bottom: 10px;
  border-bottom: 1px solid var(--rule);
}}
.sec-eyebrow {{
  font-family: var(--font-mono);
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.08em;
  color: var(--teal);
  margin-bottom: 2px;
}}
.sec-title {{ margin: 0; font-size: 18px; font-weight: 800; color: var(--ink); letter-spacing: -0.01em; }}
.sec-note {{ font-size: 11.5px; color: var(--muted); }}

/* Badges & Stage Pills */
.badge {{
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 10.5px;
  font-weight: 700;
  letter-spacing: 0.03em;
  border: 1px solid transparent;
  white-space: nowrap;
}}
.badge-xs {{ padding: 1px 6px; font-size: 9.5px; }}
.badge-green {{ background: var(--green-tint); color: var(--green); border-color: #86EFAC; }}
.badge-teal {{ background: var(--teal-tint); color: var(--teal); border-color: #5EEAD4; }}
.badge-purple {{ background: var(--purple-tint); color: var(--purple); border-color: #C4B5FD; }}
.badge-red {{ background: var(--red-tint); color: var(--red); border-color: #FCA5A5; }}
.badge-amber {{ background: var(--amber-tint); color: var(--amber); border-color: #FCD34D; }}
.badge-blue {{ background: var(--blue-tint); color: var(--blue); border-color: #93C5FD; }}
.badge-slate {{ background: #F1F5F9; color: #475569; border-color: #CBD5E1; }}
.stage-pill {{
  display: inline-flex;
  align-items: center;
  padding: 1px 7px;
  border-radius: 5px;
  border: 1px solid transparent;
  font-size: 10.5px;
  font-weight: 800;
  letter-spacing: 0.03em;
}}

/* §00 Hero */
.hero-card {{
  background: linear-gradient(115deg, #0F172A 0%, #1E293B 55%, #115E59 100%);
  color: #F8FAFC;
  border-radius: 14px;
  padding: 24px 26px 20px;
  box-shadow: 0 8px 24px rgba(15, 23, 42, 0.16);
  scroll-margin-top: 16px;
}}
.hero-eyebrow {{
  font-family: var(--font-mono);
  font-size: 10.5px;
  font-weight: 700;
  letter-spacing: 0.1em;
  color: #5EEAD4;
  margin-bottom: 6px;
}}
.hero-title {{ margin: 0; font-size: 25px; font-weight: 800; letter-spacing: -0.02em; color: #FFFFFF; }}
.hero-sub {{ margin: 8px 0 0; max-width: 980px; font-size: 13.5px; color: #CBD5E1; }}
.hero-sub strong {{ color: #FFFFFF; }}
.hero-sub code {{ background: rgba(255, 255, 255, 0.12); color: #F8FAFC; padding: 1px 6px; }}

.hero-pills {{
  display: flex;
  justify-content: flex-start;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  margin-top: 12px;
}}
.hpill {{
  display: inline-flex;
  align-items: center;
  padding: 4px 10px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 700;
  border: 1px solid rgba(255, 255, 255, 0.2);
  background: rgba(15, 23, 42, 0.45);
  color: #E2E8F0;
}}
.hpill-primary {{ background: rgba(15, 118, 110, 0.48); border-color: #5EEAD4; color: #CCFBF1; }}
.hpill-teal {{ background: rgba(3, 105, 161, 0.35); border-color: #7DD3FC; color: #E0F2FE; }}

.verdict-bar {{
  margin-top: 14px;
  padding: 10px 14px;
  border-radius: 8px;
  background: rgba(15, 23, 42, 0.54);
  border: 1px solid rgba(255, 255, 255, 0.15);
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  font-size: 11.5px;
  font-weight: 700;
}}
.vb-left {{ display: flex; align-items: center; flex-wrap: wrap; gap: 10px; }}
.vb-teal {{ color: #5EEAD4; }}
.vb-amber {{ color: #FCD34D; }}
.vb-green {{ color: #86EFAC; }}
.vb-sep {{ color: rgba(255, 255, 255, 0.28); }}
.vb-right {{ color: #FCA5A5; font-weight: 700; font-size: 10.5px; }}

.hero-kpis {{
  margin-top: 14px;
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  gap: 10px;
}}
.hkpi {{
  background: rgba(255, 255, 255, 0.08);
  border: 1px solid rgba(255, 255, 255, 0.14);
  border-radius: 9px;
  padding: 10px 11px;
}}
.hkpi-lbl {{ font-size: 9.5px; font-weight: 700; letter-spacing: 0.07em; color: #94A3B8; margin-bottom: 3px; }}
.hkpi-val {{ font-size: 19px; font-weight: 800; color: #FFFFFF; line-height: 1.2; }}
.hkpi-sub {{ font-size: 10.5px; color: #CBD5E1; margin-top: 3px; }}
.hk-good {{ color: #86EFAC; font-weight: 700; }}
.hk-amber {{ color: #FCD34D; font-weight: 700; }}

/* §01 Gantt Controls, SVG & Waterfall Drawer */
.gantt-toolbar {{
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
  margin-bottom: 12px;
  padding: 10px 12px;
  background: #F8FAFC;
  border: 1px solid var(--rule);
  border-radius: 9px;
}}
.gantt-pills {{ display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }}
.fpill {{
  padding: 5px 10px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: #FFFFFF;
  color: var(--ink-2);
  font-size: 11.5px;
  font-weight: 700;
  cursor: pointer;
  transition: all 0.12s ease;
}}
.fpill:hover {{ border-color: var(--teal); color: var(--teal); }}
.fpill.active {{ background: var(--teal); border-color: var(--teal); color: #FFFFFF; }}
.stage-sel {{
  padding: 5px 10px;
  border-radius: 7px;
  border: 1px solid var(--border);
  background: #FFFFFF;
  color: var(--ink);
  font-family: var(--font-mono);
  font-size: 11.5px;
  font-weight: 600;
}}
.gantt-right-ctrls {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
.chk-lbl {{ display: inline-flex; align-items: center; gap: 5px; font-size: 11.5px; font-weight: 600; color: var(--ink-2); cursor: pointer; }}

.gantt-legend {{
  display: flex;
  flex-wrap: wrap;
  gap: 12px 18px;
  align-items: center;
  margin-bottom: 10px;
  font-size: 11.5px;
  color: var(--ink-2);
}}
.lg-item {{ display: inline-flex; align-items: center; gap: 6px; }}
.lg-sw {{ display: inline-block; width: 12px; height: 9px; border-radius: 2px; }}
.lg-cp {{ background: #FEF3C7; border: 1.5px solid #B45309; }}
.lg-fail {{ background: #B91C1C; }}
.lg-halt {{ background: repeating-linear-gradient(45deg, #FEF2F2, #FEF2F2 2px, #FCA5A5 2px, #FCA5A5 4px); border: 1px solid #DC2626; }}

.svg-frame {{
  border: 1px solid var(--border);
  border-radius: 10px;
  overflow: hidden;
  background: #FFFFFF;
  position: relative;
}}
.gantt-svg, .conc-svg {{ display: block; width: 100%; height: auto; }}
.gantt-row {{ cursor: pointer; }}
.gantt-row:hover .row-bg {{ fill: #F0FDFA !important; }}
.gantt-row.selected .row-bg {{ fill: #CCFBF1 !important; }}
.gantt-row:focus {{ outline: none; }}
.gantt-row:focus .row-bg {{ fill: #E0F2FE !important; }}

/* Floating tooltip */
.wf-tooltip {{
  position: fixed;
  z-index: 9999;
  pointer-events: none;
  max-width: 340px;
  background: #0F172A;
  color: #F8FAFC;
  border: 1px solid #334155;
  border-radius: 9px;
  padding: 10px 12px;
  box-shadow: 0 12px 28px rgba(15, 23, 42, 0.35);
  font-size: 11.5px;
  line-height: 1.45;
  display: none;
}}
.wf-tt-hdr {{ font-family: var(--font-mono); font-weight: 800; color: #5EEAD4; font-size: 12px; margin-bottom: 4px; }}
.wf-tt-grid {{ display: grid; grid-template-columns: auto 1fr; gap: 2px 10px; font-family: var(--font-mono); font-size: 11px; }}
.wf-tt-k {{ color: #94A3B8; }}
.wf-tt-v {{ color: #FFFFFF; font-weight: 700; text-align: right; }}

/* Job Waterfall Inspector Drawer */
.job-drawer {{
  margin-top: 14px;
  border: 1px solid #99F6E4;
  border-left: 5px solid var(--teal);
  border-radius: 10px;
  background: #F8FAFC;
  padding: 14px 16px;
}}
.jd-top {{
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  padding-bottom: 10px;
  border-bottom: 1px solid var(--rule);
  margin-bottom: 12px;
}}
.jd-title-wrap {{ display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }}
.jd-job {{ font-family: var(--font-mono); font-size: 14.5px; font-weight: 800; color: var(--ink); }}
.jd-grid {{
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}}
.jd-box {{
  background: #FFFFFF;
  border: 1px solid var(--rule);
  border-radius: 8px;
  padding: 10px 12px;
}}
.jd-lbl {{
  font-family: var(--font-mono);
  font-size: 9.5px;
  font-weight: 800;
  letter-spacing: 0.06em;
  color: var(--muted);
  margin-bottom: 6px;
}}
.jd-kv {{ display: flex; justify-content: space-between; gap: 6px; font-size: 11.5px; margin-bottom: 3px; }}
.jd-kv span:first-child {{ color: var(--muted); }}
.jd-kv span:last-child {{ font-weight: 700; color: var(--ink); text-align: right; }}
.dep-chips {{ display: flex; flex-wrap: wrap; gap: 5px; margin-top: 4px; }}
.dep-chip {{
  border: 1px solid #93C5FD;
  background: var(--blue-tint);
  color: var(--blue);
  border-radius: 5px;
  padding: 2px 7px;
  font-family: var(--font-mono);
  font-size: 10.5px;
  font-weight: 700;
  cursor: pointer;
}}
.dep-chip:hover {{ background: var(--blue); color: #FFFFFF; }}
.jd-err {{
  margin-top: 10px;
  padding: 8px 11px;
  border-radius: 7px;
  background: var(--red-tint);
  border: 1px solid #FCA5A5;
  color: #991B1B;
  font-size: 11.5px;
}}

/* §02 Concurrency Breakdown */
.conc-split {{
  margin-top: 16px;
  display: grid;
  grid-template-columns: minmax(0, 1.05fr) minmax(0, 1fr);
  gap: 16px;
  align-items: start;
}}
.sub-card {{
  border: 1px solid var(--rule);
  border-radius: 10px;
  background: #F8FAFC;
  padding: 14px 16px;
}}
.sub-card h3 {{ margin: 0 0 10px; font-size: 14px; font-weight: 800; color: var(--ink); }}
.hist-stack {{ display: flex; flex-direction: column; gap: 8px; }}
.hist-row {{
  display: grid;
  grid-template-columns: 112px minmax(0, 1fr) 136px;
  gap: 10px;
  align-items: center;
  font-size: 11.5px;
}}
.hist-lbl {{ font-weight: 700; color: var(--ink-2); }}
.hist-track {{ height: 14px; border-radius: 999px; background: #E2E8F0; overflow: hidden; }}
.hist-fill {{ height: 100%; border-radius: 999px; }}
.hist-val {{ text-align: right; font-size: 11px; }}
.hist-foot {{
  margin-top: 10px;
  padding-top: 9px;
  border-top: 1px dashed var(--border);
  display: flex;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
  font-size: 11.5px;
  color: var(--ink-2);
}}

.tier-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-bottom: 10px; }}
.tier-box {{
  background: #FFFFFF;
  border: 1px solid var(--rule);
  border-radius: 8px;
  padding: 10px 12px;
}}
.tier-dag {{ border-top: 3px solid var(--amber); }}
.tier-llm {{ border-top: 3px solid var(--teal); }}
.tier-eyebrow {{ font-family: var(--font-mono); font-size: 9.5px; font-weight: 800; color: var(--muted); letter-spacing: 0.06em; }}
.tier-big {{ font-size: 24px; font-weight: 800; line-height: 1.15; margin: 3px 0; }}
.tier-desc {{ font-size: 11px; color: var(--ink-2); line-height: 1.45; }}
.tier-callout {{
  padding: 9px 11px;
  border-radius: 7px;
  background: var(--teal-tint);
  border: 1px solid #99F6E4;
  font-size: 11.5px;
  color: var(--ink-2);
}}

/* Tables */
.tbl-wrap {{ overflow-x: auto; border: 1px solid var(--rule); border-radius: 9px; }}
.tbl-scroll-tall {{ max-height: 540px; overflow-y: auto; }}
.data-tbl {{ width: 100%; border-collapse: collapse; font-size: 12.2px; background: #FFFFFF; }}
.data-tbl th {{
  text-align: left;
  padding: 9px 10px;
  font-size: 10.5px;
  font-weight: 800;
  letter-spacing: 0.05em;
  color: var(--ink-2);
  background: #F1F5F9;
  border-bottom: 1px solid var(--border);
  white-space: nowrap;
  position: sticky;
  top: 0;
  z-index: 2;
}}
.data-tbl td {{
  padding: 7px 10px;
  border-bottom: 1px solid var(--rule);
  vertical-align: middle;
}}
.data-tbl tbody tr:last-child td {{ border-bottom: none; }}
.num {{ text-align: right !important; }}
.dark-tbl thead th {{
  background: #0F172A;
  color: #E2E8F0;
  border-bottom: 2px solid #0F766E;
}}
.dark-tbl thead th.sortable {{ cursor: pointer; user-select: none; }}
.dark-tbl thead th.sortable:hover {{ background: #1E293B; color: #FFFFFF; }}
.sort-ind {{ font-size: 9.5px; color: #5EEAD4; margin-left: 3px; }}

.click-row {{ cursor: pointer; transition: background 0.1s ease; }}
.click-row:hover td {{ background: #F0FDFA !important; }}
.cp-hot-row td {{ background: #FFFBEB; }}
.cp-fail-row td {{ background: #FEF2F2; }}
.totals-row td {{
  background: #F1F5F9 !important;
  border-top: 2px solid #0F172A;
  font-weight: 700;
}}
.job-link {{ cursor: pointer; border-bottom: 1px dotted #94A3B8; }}
.span-cell {{ display: flex; flex-direction: column; align-items: flex-end; gap: 3px; min-width: 110px; }}
.mini-track {{ width: 96px; height: 5px; border-radius: 999px; background: #E2E8F0; overflow: hidden; }}
.mini-fill {{ height: 100%; border-radius: 999px; }}

/* §04 Bottleneck Cards */
.bn-stack {{ display: flex; flex-direction: column; gap: 12px; }}
.bn-card {{
  background: #FFFFFF;
  border: 1px solid var(--rule);
  border-left: 5px solid var(--teal);
  border-radius: 10px;
  padding: 14px 16px;
  box-shadow: 0 2px 6px rgba(15, 23, 42, 0.04);
}}
.bn-top {{
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 6px;
}}
.bn-badges, .bn-metrics {{ display: flex; align-items: center; flex-wrap: wrap; gap: 7px; }}
.bn-cost {{ font-size: 13px; font-weight: 800; color: var(--ink); }}
.bn-title {{ margin: 0 0 10px; font-size: 15px; font-weight: 800; color: var(--ink); }}
.bn-grid {{
  display: grid;
  grid-template-columns: minmax(0, 1.35fr) minmax(0, 1.35fr) minmax(0, 0.85fr);
  gap: 12px;
}}
.bn-col {{
  background: #F8FAFC;
  border: 1px solid var(--rule);
  border-radius: 8px;
  padding: 9px 11px;
}}
.bn-lbl {{
  font-family: var(--font-mono);
  font-size: 9.5px;
  font-weight: 800;
  letter-spacing: 0.07em;
  color: var(--muted);
  margin-bottom: 4px;
}}
.bn-txt {{ margin: 0; font-size: 12px; color: var(--ink-2); line-height: 1.5; }}
.bn-rec-box {{
  background: var(--teal-tint);
  border-color: #99F6E4;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
}}
.bn-rec-val {{ font-size: 17px; font-weight: 800; color: var(--teal-dark); margin: 2px 0; }}
.bn-rec-note {{ font-size: 10px; color: var(--muted); margin-bottom: 8px; }}
.bn-inspect {{ align-self: flex-start; }}

.micro-diag {{
  margin-top: 14px;
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
}}
.md-box {{
  border: 1px solid var(--rule);
  border-radius: 9px;
  background: #F8FAFC;
  padding: 11px 14px;
  font-size: 12px;
  color: var(--ink-2);
}}
.md-hdr {{ font-family: var(--font-mono); font-size: 10.5px; font-weight: 800; color: var(--ink); margin-bottom: 4px; }}

/* §05 Trajectory & Matrix Controls */
.traj-wrap {{ margin-bottom: 18px; }}
.traj-title {{
  font-family: var(--font-mono);
  font-size: 10.5px;
  font-weight: 800;
  letter-spacing: 0.07em;
  color: var(--muted);
  margin: 0 0 8px;
}}
.matrix-controls {{
  display: flex;
  flex-direction: column;
  gap: 9px;
  margin-bottom: 12px;
  padding: 11px 13px;
  background: #F8FAFC;
  border: 1px solid var(--rule);
  border-radius: 9px;
}}
.mc-row {{ display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }}
.search-inp {{
  flex: 1 1 260px;
  padding: 7px 11px;
  border: 1px solid var(--border);
  border-radius: 7px;
  font-size: 12.5px;
  background: #FFFFFF;
  color: var(--ink);
}}
.search-inp:focus, .stage-sel:focus {{ outline: 2px solid #5EEAD4; border-color: var(--teal); }}
.btn-outline {{
  padding: 6px 11px;
  border-radius: 7px;
  border: 1px solid var(--border);
  background: #FFFFFF;
  color: var(--ink-2);
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 700;
  cursor: pointer;
}}
.btn-outline:hover {{ border-color: var(--teal); color: var(--teal); background: var(--teal-tint); }}
.exp-btn {{
  border: 1px solid var(--border);
  background: #FFFFFF;
  color: var(--ink-2);
  border-radius: 5px;
  width: 24px;
  height: 22px;
  font-size: 11px;
  cursor: pointer;
}}
.m-row.open td {{ background: #F0FDFA !important; border-bottom-color: #99F6E4; }}
.drawer-row td {{ background: #F8FAFC !important; padding: 0 !important; border-bottom: 2px solid #CBD5E1; }}
.inline-drw {{
  padding: 12px 16px;
  border-left: 4px solid var(--teal);
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
  font-size: 12px;
}}
.matrix-foot {{
  margin-top: 9px;
  display: flex;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
  font-size: 11.5px;
  color: var(--muted);
}}

/* §06 Provenance & Custody */
.custody-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 14px; margin-bottom: 14px; }}
.cust-box {{ border-radius: 9px; padding: 12px 14px; border: 1px solid var(--rule); }}
.cust-box p {{ margin: 5px 0 0; font-size: 12px; color: var(--ink-2); line-height: 1.55; }}
.cust-teal {{ background: var(--teal-tint); border-color: #99F6E4; }}
.cust-amber {{ background: var(--amber-tint); border-color: #FCD34D; }}
.cust-hdr {{ font-family: var(--font-mono); font-size: 10.5px; font-weight: 800; letter-spacing: 0.06em; color: var(--ink); }}

.ref-drawer {{ border: 1px solid var(--rule); border-radius: 9px; background: #FFFFFF; overflow: hidden; }}
.ref-drawer summary {{
  list-style: none;
  cursor: pointer;
  padding: 11px 14px;
  background: #F8FAFC;
  display: flex;
  align-items: center;
  gap: 10px;
  font-size: 13px;
  font-weight: 700;
  color: var(--ink);
}}
.ref-drawer summary::-webkit-details-marker {{ display: none; }}
.ref-drawer[open] summary {{ border-bottom: 1px solid var(--rule); background: var(--teal-tint); }}
.dr-num {{ background: var(--ink); color: #FFFFFF; border-radius: 5px; padding: 1px 6px; font-size: 10.5px; font-weight: 800; }}
.dr-title {{ flex: 1; }}
.dr-meta {{ font-size: 11px; color: var(--muted); }}
.dr-body {{ padding: 12px 14px; }}
.prov-list {{ list-style: none; padding: 0; margin: 0; display: flex; flex-direction: column; gap: 8px; }}
.prov-list li {{ display: flex; gap: 10px; align-items: flex-start; font-size: 12.2px; color: var(--ink-2); }}
.prov-idx {{
  background: #F1F5F9;
  color: var(--teal-dark);
  border: 1px solid #CBD5E1;
  border-radius: 4px;
  padding: 1px 6px;
  font-size: 10.5px;
  font-weight: 800;
  flex-shrink: 0;
}}

/* Responsive */
@media (max-width: 1200px) {{
  .app-shell {{ grid-template-columns: 1fr; }}
  .doc-rail {{ position: static; }}
  .hero-kpis {{ grid-template-columns: repeat(3, minmax(0, 1fr)); }}
  .jd-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
  .conc-split, .bn-grid, .micro-diag, .custody-grid, .inline-drw {{ grid-template-columns: 1fr; }}
}}

/* Print */
@media print {{
  .doc-rail, .gantt-toolbar, .matrix-controls, .btn-outline, .bn-inspect, .exp-btn, .wf-tooltip {{ display: none !important; }}
  .app-shell {{ display: block; padding: 0; max-width: none; }}
  .sec-block, .hero-card, .bn-card {{ break-inside: avoid; box-shadow: none; margin-bottom: 14px; }}
  .tbl-scroll-tall {{ max-height: none; overflow: visible; }}
  body {{ background: #FFFFFF; font-size: 11px; }}
}}
  </style>
</head>
<body>
<div class="app-shell">
  <!-- Sticky Left Document Outline Rail -->
  <aside class="doc-rail" aria-label="Document Outline">
    <div class="rail-eyebrow">APPSEC REVIEW &middot; WATERFALL</div>
    <div class="rail-title">Document Outline</div>
    <nav class="rail-nav" id="railNav">
      <a class="rail-link active" href="#sec-hero" data-target="sec-hero"><span class="rail-num">00</span><span>Waterfall Verdict Hero</span></a>
      <a class="rail-link" href="#sec-gantt" data-target="sec-gantt"><span class="rail-num">01</span><span>6-Stage Gantt Waterfall</span></a>
      <a class="rail-link" href="#sec-concurrency" data-target="sec-concurrency"><span class="rail-num">02</span><span>Concurrency &amp; Overlap</span></a>
      <a class="rail-link" href="#sec-cp-chain" data-target="sec-cp-chain"><span class="rail-num">03</span><span>Critical Path Ledger</span></a>
      <a class="rail-link" href="#sec-bottlenecks" data-target="sec-bottlenecks"><span class="rail-num">04</span><span>Bottleneck Attribution</span></a>
      <a class="rail-link" href="#sec-matrix" data-target="sec-matrix"><span class="rail-num">05</span><span>Trajectory &amp; Matrix</span></a>
      <a class="rail-link" href="#sec-provenance" data-target="sec-provenance"><span class="rail-num">06</span><span>Provenance &amp; Custody</span></a>
    </nav>

    <div class="rail-facts">
      <div class="rail-facts-hdr">Quick Facts ({esc(_short_run_label(prim_id))})</div>
      <div class="rf-row"><span class="rf-k">{"Active Wall" if is_multi_disp else "Wall Clock"}</span><span class="rf-v mono">{esc(_fmt_hms(prim_eff_wall))}</span></div>
      {f'<div class="rf-row"><span class="rf-k">Calendar E2E</span><span class="rf-v mono">{esc(_fmt_hms(prim["wall_clock_s"]))} ({prim["dispatch_count"]}d)</span></div>' if is_multi_disp else ''}
      <div class="rf-row"><span class="rf-k">DAG / LLM</span><span class="rf-v mono teal-txt">{disp_par:.2f}x / {prim["effective_llm_concurrency"]:.1f}x</span></div>
      <div class="rf-row"><span class="rf-k">Critical Path</span><span class="rf-v mono">{prim["critical_path_share_pct"]:.1f}% ({prim["critical_path_count"]})</span></div>
      <div class="rf-row"><span class="rf-k">Serial Share</span><span class="rf-pill-amber mono">{conc["serial_pct"]:.1f}%</span></div>
      <div class="rf-row"><span class="rf-k">Peak Jobs</span><span class="rf-v mono">{conc["max_c"]}</span></div>
      <div class="rf-row"><span class="rf-k">LLM Calls</span><span class="rf-v mono">{fmt_int(llm_tot)}</span></div>
    </div>

    <div class="rail-actions">
      <button type="button" class="btn-print" onclick="window.print()">Print / Export PDF</button>
      <div class="rail-export-row">
        <button type="button" class="btn-mini" id="railExportCsv">CSV</button>
        <button type="button" class="btn-mini" id="railExportJson">JSON</button>
      </div>
    </div>
  </aside>

  <main class="doc-main">
    <!-- §00 HERO -->
    <section id="sec-hero" class="hero-card">
      <div class="hero-eyebrow">APPSEC REVIEW &middot; RUN PERFORMANCE, CRITICAL-PATH &amp; PARALLELIZATION WATERFALL &middot; {esc(prim["profile"].upper())}</div>
      <h1 class="hero-title">Run Performance, Critical-Path &amp; Parallelization Waterfall</h1>
      <p class="hero-sub">
        End-to-end execution anatomy for primary run <code>{esc(prim_id)}</code> (profile <code>{esc(prim["profile"])}</code>).
        Separates <strong>Dagster DAG job overlap ({prim["parallelism_factor"]:.2f}x)</strong> from
        <strong>in-job async LLM worker concurrency ({prim["effective_llm_concurrency"]:.1f}x)</strong> across
        6 pipeline stages, {n_exec} executed job families ({n_inst} instances), and the {prim["critical_path_count"]}-step critical path.
      </p>

      <div class="hero-pills">
        {target_pill}
        <span class="hpill hpill-primary mono">PRIMARY &middot; {esc(prim_id)}</span>
        {peer_pill}
        <span class="hpill mono">PROFILE &middot; {esc(prim["profile"])}</span>
        <span class="hpill hpill-teal mono">{n_exec} FAMILIES &middot; {n_inst} INSTANCES &middot; {model["dag_edge_count"]} DAG EDGES</span>
      </div>

      <div class="verdict-bar">
        <div class="vb-left">
          <span class="vb-teal">TWO-TIER PARALLELISM: ~{disp_par:.2f}x ACTIVE DAG vs {prim["effective_llm_concurrency"]:.1f}x IN-JOB LLM</span>
          <span class="vb-sep">|</span>
          <span class="vb-amber">{f'ACTIVE {esc(_fmt_hms(prim_eff_wall))} ACROSS {prim["dispatch_count"]} DISPATCHES ({esc(_fmt_hms(prim["inter_dispatch_idle_s"]))} INTER-DISPATCH PAUSE)' if is_multi_disp else f'{conc["serial_pct"]:.1f}% SERIAL WALL-CLOCK SHARE ({esc(_fmt_hms(conc["serial_seconds"]))})'}</span>
          {verdict_delta_html}
        </div>
        <div class="vb-right mono">{esc(verdict_right + (f" · {prim['retried_jobs_count']} RETRIED" if prim["retried_jobs_count"] else ""))}</div>
      </div>

      <div class="hero-kpis">
        <div class="hkpi">
          <div class="hkpi-lbl">{"ACTIVE DISPATCH WALL" if is_multi_disp else "TOTAL WALL CLOCK"}</div>
          <div class="hkpi-val mono">{esc(_fmt_hms(prim_eff_wall))}</div>
          <div class="hkpi-sub">{wall_sub_html}</div>
        </div>
        <div class="hkpi">
          <div class="hkpi-lbl">DAG PARALLELISM</div>
          <div class="hkpi-val mono">{disp_par:.2f}x</div>
          <div class="hkpi-sub">{"Active (~" + f"{disp_par:.2f}x) &middot; Cal {prim['parallelism_factor']:.2f}x &middot; Peak {conc['max_c']}" if is_multi_disp else f"Sum {esc(_fmt_hms(prim['sum_job_durations_s']))} &middot; Peak {conc['max_c']} jobs"}</div>
        </div>
        <div class="hkpi">
          <div class="hkpi-lbl">IN-JOB LLM CONCURRENCY</div>
          <div class="hkpi-val mono" style="color:#5EEAD4;">{prim["effective_llm_concurrency"]:.1f}x</div>
          <div class="hkpi-sub">{fmt_int(round(prim["summed_llm_call_latency_s"]))}s calls / {fmt_int(round(prim["concurrent_llm_dispatch_wall_s"] or prim["wall_clock_s"]))}s wall</div>
        </div>
        <div class="hkpi">
          <div class="hkpi-lbl">CRITICAL PATH SHARE</div>
          <div class="hkpi-val mono">{prim["critical_path_share_pct"]:.1f}%</div>
          <div class="hkpi-sub">{esc(_fmt_hms(prim["critical_path_seconds"]))} across {prim["critical_path_count"]} job(s)</div>
        </div>
        <div class="hkpi">
          <div class="hkpi-lbl">SERIAL WALL TIME (C=1)</div>
          <div class="hkpi-val mono hk-amber">{conc["serial_pct"]:.1f}%</div>
          <div class="hkpi-sub">{esc(_fmt_hms(conc["serial_seconds"]))} single-job execution</div>
        </div>
        <div class="hkpi">
          <div class="hkpi-lbl">LLM CALL VOLUME</div>
          <div class="hkpi-val mono">{fmt_int(llm_tot)}</div>
          <div class="hkpi-sub"><span class="{"hk-amber" if total_timeouts else "hk-good"}">{fmt_int(total_timeouts)} timeouts</span> across {llm_job_cnt} job(s)</div>
        </div>
      </div>
    </section>

    <!-- §01 FULL-RUN INTERACTIVE 6-STAGE GANTT WATERFALL -->
    <section id="sec-gantt" class="sec-block">
      <div class="sec-hdr">
        <div>
          <div class="sec-eyebrow">SECTION 01 &middot; INTERACTIVE TIMELINE WATERFALL</div>
          <h2 class="sec-title">Full-Run 6-Stage DAG Gantt Waterfall (0 &ndash; {esc(end_axis_lbl)})</h2>
        </div>
        <div class="sec-note mono" id="ganttCountNote">Showing {n_exec} executed families{f" + {n_halted} halted jobs" if n_halted else ""} &middot; click any bar to inspect</div>
      </div>

      <div class="gantt-toolbar">
        <div class="gantt-pills" id="ganttFilterPills">
          <button type="button" class="fpill active" data-gfilter="all">All Jobs ({n_exec})</button>
          <button type="button" class="fpill" data-gfilter="cp">Critical Path Only ({prim["critical_path_count"]})</button>
          <button type="button" class="fpill" data-gfilter="multi">Multi-Instance Fanout ({multi_job_cnt})</button>
          <button type="button" class="fpill" data-gfilter="llm">LLM Jobs ({llm_job_cnt})</button>
          <select id="ganttStageSel" class="stage-sel" aria-label="Filter Gantt by Stage">
            <option value="ALL">All Stages (S1&ndash;S6)</option>
            {stage_options}
          </select>
        </div>
        <div class="gantt-right-ctrls">
          <label class="chk-lbl">
            <input type="checkbox" id="toggleCpConn" checked="checked"/>
            <span>CP Handoff Connectors</span>
          </label>
          <button type="button" class="btn-mini" id="ganttResetBtn">Reset View</button>
        </div>
      </div>

      <div class="gantt-legend">
        <span class="lg-item"><span class="lg-sw lg-cp"></span>Critical Path Halo ({prim["critical_path_count"]})</span>
        <span class="lg-item"><span class="lg-sw lg-fail"></span>Failed Job ({len(prim["failed_jobs"])})</span>
        <span class="lg-item"><span class="lg-sw lg-halt"></span>Halted Upstream ({n_halted})</span>
        <span class="lg-item"><span class="lg-sw" style="background:{STAGE_COLOR_BY_CODE["S1"]};"></span>S1</span>
        <span class="lg-item"><span class="lg-sw" style="background:{STAGE_COLOR_BY_CODE["S2"]};"></span>S2</span>
        <span class="lg-item"><span class="lg-sw" style="background:{STAGE_COLOR_BY_CODE["S3"]};"></span>S3</span>
        <span class="lg-item"><span class="lg-sw" style="background:{STAGE_COLOR_BY_CODE["S4"]};"></span>S4</span>
        <span class="lg-item"><span class="lg-sw" style="background:{STAGE_COLOR_BY_CODE["S5"]};"></span>S5</span>
        <span class="lg-item"><span class="lg-sw" style="background:{STAGE_COLOR_BY_CODE["S6"]};"></span>S6</span>
      </div>

      <div class="svg-frame">
        {gantt_svg}
      </div>

      <div id="jobDrawer" class="job-drawer" aria-live="polite"></div>
    </section>

    <!-- §02 SYNCHRONIZED CONCURRENCY AREA CURVE & STAGE OVERLAP RATIOS -->
    <section id="sec-concurrency" class="sec-block">
      <div class="sec-hdr">
        <div>
          <div class="sec-eyebrow">SECTION 02 &middot; SYNCHRONIZED CONCURRENCY TELEMETRY</div>
          <h2 class="sec-title">Concurrency Area Curve, Histogram &amp; Stage Overlap Ratios</h2>
        </div>
        <div class="sec-note mono">{CONCURRENCY_BINS} sweep-line bins{f" &middot; {esc(_fmt_hms(prim['inter_dispatch_idle_s']))} inter-dispatch operator idle gap across {prim['dispatch_count']} dispatches (not worker starvation)" if is_multi_disp else " &middot; X-axis aligned 1:1 with Section 01 Gantt"}</div>
      </div>

      <div class="svg-frame">
        {conc_svg}
      </div>

      <div class="conc-split">
        <div class="sub-card">
          <h3>5-Bucket Time-at-Concurrency Histogram</h3>
          <div class="hist-stack">
            {hist_html}
          </div>
          <div class="hist-foot mono">
            <span>Serial + Idle (c &le; 1): <strong class="amber-txt">{round(conc["serial_pct"] + conc["idle_pct"], 1):.1f}%</strong> ({esc(_fmt_hms(conc["serial_seconds"] + conc["idle_seconds"]))})</span>
            <span>Parallel (c &ge; 2): <strong class="good">{conc["parallel_pct"]:.1f}%</strong> ({esc(_fmt_hms(conc["parallel_seconds"]))})</span>
          </div>
        </div>

        <div class="sub-card">
          <h3>Two-Tier Parallelism Reconciliation</h3>
          <div class="tier-grid">
            <div class="tier-box tier-dag">
              <div class="tier-eyebrow">TIER 1 &middot; DAGSTER JOB OVERLAP</div>
              <div class="tier-big mono amber-txt">~{disp_par:.2f}x</div>
              <div class="tier-desc">
                <code>{fmt_int(round(prim["dedup_family_durations_s"]))}s</code> family spans &divide;
                <code>{fmt_int(round(prim_eff_wall))}s</code> {"active dispatch wall (E2E " + esc(_fmt_hms(prim["wall_clock_s"])) + ")" if is_multi_disp else "wall clock"}.
                Peak <strong>{conc["max_c"]}</strong> concurrent job instances.
              </div>
            </div>
            <div class="tier-box tier-llm">
              <div class="tier-eyebrow">TIER 2 &middot; IN-JOB ASYNC LLM WORKERS</div>
              <div class="tier-big mono teal-txt">{prim["effective_llm_concurrency"]:.1f}x</div>
              <div class="tier-desc">
                <code>{fmt_int(round(prim["summed_llm_call_latency_s"]))}s</code> summed call latency compressed into
                <code>{fmt_int(round(prim["concurrent_llm_dispatch_wall_s"] or prim["wall_clock_s"]))}s</code> dispatch wall.
              </div>
            </div>
          </div>
          <div class="tier-callout">
            {tier_callout_body}
          </div>
        </div>
      </div>

      <div class="tbl-wrap" style="margin-top:14px;">
        <table class="data-tbl">
          <thead>
            <tr>
              <th>Stage Swimlane</th>
              <th class="num">Jobs / Inst</th>
              <th class="num">Stage Span</th>
              <th class="num">% of Wall</th>
              <th class="num">Stage Par.</th>
              <th class="num">Overlap Ratio</th>
              <th class="num">Peak C</th>
              <th class="num">Serial %</th>
              <th class="num">LLM Calls</th>
            </tr>
          </thead>
          <tbody>
            {stage_mini_rows}
          </tbody>
        </table>
      </div>
    </section>

    <!-- §03 CRITICAL PATH CHAIN LEDGER -->
    <section id="sec-cp-chain" class="sec-block">
      <div class="sec-hdr">
        <div>
          <div class="sec-eyebrow">SECTION 03 &middot; LONGEST DEPENDENCY CHAIN</div>
          <h2 class="sec-title">{prim["critical_path_count"]}-Job Critical Path Chain &amp; Handoff Gaps</h2>
        </div>
        <div class="sec-note mono">Ordered T0 &rarr; terminal &middot; {esc(_fmt_hms(prim["critical_path_seconds"]))} ({prim["critical_path_share_pct"]:.1f}% of wall) &middot; {esc(_fmt_hms(prim["total_cp_handoff_gap_s"]))} handoff gaps</div>
      </div>

      <div class="tbl-wrap">
        <table class="data-tbl dark-tbl">
          <thead>
            <tr>
              <th>Step</th>
              <th>Job ID</th>
              <th>Stage</th>
              <th>Start &rarr; End</th>
              <th class="num">Wall Span</th>
              <th class="num">% of CP</th>
              <th class="num">Handoff Gap</th>
              <th class="num">LLM Calls / TO</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {cp_rows}
          </tbody>
        </table>
      </div>
    </section>

    <!-- §04 STRAGGLER & BOTTLENECK ATTRIBUTION CARDS -->
    <section id="sec-bottlenecks" class="sec-block">
      <div class="sec-hdr">
        <div>
          <div class="sec-eyebrow">SECTION 04 &middot; ACTIONABLE WALL-CLOCK ATTRIBUTION</div>
          <h2 class="sec-title">Straggler &amp; Bottleneck Attribution (BN-01 &ndash; BN-{len(model["bottlenecks"]):02d})</h2>
        </div>
        <div class="sec-note mono">Top {len(model["bottlenecks"])} job(s) account for {top_bn_share:.1f}% of primary wall clock</div>
      </div>

      <div class="bn-stack">
        {bn_cards}
      </div>

      <div class="micro-diag">
        <div class="md-box">
          <div class="md-hdr">CODEQL STRAGGLER TELEMETRY</div>
          <div>{cql_diag_html}</div>
        </div>
        <div class="md-box">
          <div class="md-hdr">BOUNDED RETRIEVAL INDEX EFFICIENCY</div>
          <div>{rq_diag_html}</div>
        </div>
        <div class="md-box">
          <div class="md-hdr">TOOL CALLS &amp; RESOURCE SPANS</div>
          <div>{tc_diag_html}</div>
        </div>
      </div>
    </section>

    <!-- §05 MULTI-RUN TRAJECTORY & COMPLETE SORTABLE JOB TIMING MATRIX -->
    <section id="sec-matrix" class="sec-block">
      <div class="sec-hdr">
        <div>
          <div class="sec-eyebrow">SECTION 05 &middot; CROSS-RUN TRAJECTORY &amp; TIMING MATRIX</div>
          <h2 class="sec-title">Multi-Run Performance Trajectory &amp; {n_aligned}-Job Timing Matrix</h2>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button type="button" class="btn-outline" id="matrixExportCsv">Export CSV</button>
          <button type="button" class="btn-outline" id="matrixExportJson">Export JSON</button>
        </div>
      </div>

      <div class="traj-wrap">
        <div class="traj-title">MULTI-RUN PERFORMANCE TRAJECTORY ({len(model["run_order"])} RUN{"S" if len(model["run_order"]) != 1 else ""})</div>
        <div class="tbl-wrap">
          <table class="data-tbl">
            <thead>
              <tr>
                <th>Run ID</th>
                <th>Profile</th>
                <th>Status</th>
                <th class="num">Wall Clock</th>
                <th class="num">&Delta; vs Prev</th>
                <th class="num">Jobs / Inst</th>
                <th class="num">DAG Par.</th>
                <th class="num">Peak C</th>
                <th class="num">Serial %</th>
                <th class="num">LLM Conc.</th>
                <th class="num">LLM Calls</th>
              </tr>
            </thead>
            <tbody>
              {trajectory_rows}
            </tbody>
          </table>
        </div>
      </div>

      <div class="matrix-controls">
        <div class="mc-row">
          <input type="search" id="matrixSearch" class="search-inp" placeholder="Search job_id, stage, status, or upstream dependency..."/>
          <select id="matrixStageSel" class="stage-sel" aria-label="Filter matrix by stage">
            <option value="ALL">All Stages (S1&ndash;S6)</option>
            {stage_options}
          </select>
          <button type="button" class="btn-mini" id="matrixResetBtn">Reset</button>
        </div>
        <div class="mc-row" id="matrixQuickPills">
          <button type="button" class="fpill active" data-mfilter="all">All ({n_aligned})</button>
          <button type="button" class="fpill" data-mfilter="cp">Critical Path ({prim["critical_path_count"]})</button>
          <button type="button" class="fpill" data-mfilter="llm">LLM Jobs ({llm_job_cnt})</button>
          {reg_imp_pills}
          <button type="button" class="fpill" data-mfilter="halted">Failed / Halted / Not Run</button>
        </div>
      </div>

      <div class="tbl-wrap tbl-scroll-tall">
        <table class="data-tbl dark-tbl" id="matrixTable">
          <thead>
            <tr>
              <th style="width:32px;"></th>
              <th class="sortable" data-sort="job_id">Job ID <span class="sort-ind"></span></th>
              <th class="sortable" data-sort="stage">Stage <span class="sort-ind"></span></th>
              <th class="sortable" data-sort="status_primary">Status <span class="sort-ind"></span></th>
              <th class="num sortable" data-sort="dur_primary_s">{esc(_short_run_label(prim_id))} Span <span class="sort-ind">&#9660;</span></th>
              <th class="num sortable" data-sort="share_wall_primary_pct">% Wall <span class="sort-ind"></span></th>
              {prev_th_html}
              {earlier_th_html}
              <th class="num sortable" data-sort="instances_primary">Inst <span class="sort-ind"></span></th>
              <th class="num sortable" data-sort="llm_calls_primary">LLM (TO) <span class="sort-ind"></span></th>
            </tr>
          </thead>
          <tbody id="matrixTbody"></tbody>
        </table>
      </div>
      <div class="matrix-foot">
        <span id="matrixCountNote" class="mono"></span>
        <span>Click any column header to sort &middot; click any row to expand DAG deps, instances &amp; LLM latencies</span>
      </div>
    </section>

    <!-- §06 PROVENANCE & EPISTEMIC CUSTODY FOOTER -->
    <section id="sec-provenance" class="sec-block">
      <div class="sec-hdr">
        <div>
          <div class="sec-eyebrow">SECTION 06 &middot; SOURCE CUSTODY &amp; NAMED GAPS</div>
          <h2 class="sec-title">Provenance &amp; Epistemic Custody</h2>
        </div>
        <div class="sec-note mono">Read-only sealed attempt status records &amp; live topology &middot; zero fabricated timings</div>
      </div>

      <div class="custody-grid">
        <div class="cust-box cust-teal">
          <div class="cust-hdr">AUTHORITATIVE SOURCES &amp; TWO-TIER METRIC DEFINITIONS</div>
          <p>
            Timing intervals are extracted from sealed per-attempt status records for primary run
            <code>{esc(prim_id)}</code>{f' (T0 <code>{esc(prim["first_job_started_at"])}</code> &rarr; <code>{esc(prim["last_job_finished_at"])}</code>)' if prim["first_job_started_at"] else ""}
            {f' and {len(peer_ids)} peer run(s)' if peer_ids else ""}.
            DAG edges ({model["dag_edge_count"]} edges) are imported dynamically from
            <code>appsec_review.orchestration.topology.wave1_dependencies()</code>.
            <code>parallelism_factor</code> ({prim["parallelism_factor"]:.3f}x) measures Dagster step overlap;
            <code>effective_llm_concurrency</code> ({prim["effective_llm_concurrency"]:.1f}x) measures in-job async LLM worker overlap.
          </p>
        </div>
        <div class="cust-box cust-amber">
          <div class="cust-hdr">NAMED COVERAGE GAPS &amp; TERMINAL BOUNDARY</div>
          <p>{named_gaps_html}</p>
        </div>
      </div>

      <details class="ref-drawer" open="open">
        <summary>
          <span class="dr-num mono">P1&ndash;P{len(model["provenance_notes"])}</span>
          <span class="dr-title">Verified Provenance &amp; Methodology Ledger</span>
          <span class="dr-meta mono">{len(model["provenance_notes"])} note(s)</span>
        </summary>
        <div class="dr-body">
          <ul class="prov-list">
            {prov_items}
          </ul>
        </div>
      </details>
    </section>
  </main>
</div>

<div id="wfTooltip" class="wf-tooltip" role="tooltip"></div>

<script id="perfPayload" type="application/json">{payload_json}</script>
<script>
(function() {{
  "use strict";
  var DATA = JSON.parse(document.getElementById("perfPayload").textContent);
  var JOB_DETAILS = DATA.job_details || {{}};
  var ALIGNED = DATA.aligned_jobs || [];
  var CONC_SERIES = DATA.conc_series || [];
  var HAS_PREV = !!DATA.prev_run_id;
  var HAS_EARLIER = !!DATA.earlier_run_id;
  var MATRIX_COLSPAN = 8 + (HAS_PREV ? 2 : 0) + (HAS_EARLIER ? 1 : 0);

  function escHtml(s) {{
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }}

  function fmtHms(sec) {{
    if (sec === null || sec === undefined || isNaN(sec)) return "n/a";
    var sign = sec < 0 ? "-" : "";
    var absVal = Math.abs(sec);
    var s = Math.round(absVal);
    if (absVal > 0 && absVal < 10 && s === 0) return sign + absVal.toFixed(1) + "s";
    var h = Math.floor(s / 3600);
    var m = Math.floor((s % 3600) / 60);
    var ss = s % 60;
    var pad = function(n) {{ return n < 10 ? "0" + n : String(n); }};
    if (h > 0) return sign + h + "h " + pad(m) + "m " + pad(ss) + "s";
    if (m > 0) return sign + m + "m " + pad(ss) + "s";
    return sign + ss + "s";
  }}

  function fmtDelta(sec) {{
    if (sec === null || sec === undefined || isNaN(sec)) return "n/a";
    var sign = sec > 0 ? "+" : (sec < 0 ? "-" : "");
    return sign + fmtHms(Math.abs(sec));
  }}

  function fmtOffset(sec) {{
    if (sec === null || sec === undefined || isNaN(sec)) return "n/a";
    var s = Math.max(0, Math.round(sec));
    var h = Math.floor(s / 3600);
    var m = Math.floor((s % 3600) / 60);
    var ss = s % 60;
    var pad = function(n) {{ return n < 10 ? "0" + n : String(n); }};
    if (h > 0) return "+" + h + ":" + pad(m);
    return "+" + m + ":" + pad(ss);
  }}

  function fmtMs(ms) {{
    if (ms === null || ms === undefined || isNaN(ms)) return "n/a";
    if (ms >= 1000) return (ms / 1000).toFixed(1) + "s";
    return Math.round(ms) + "ms";
  }}

  function fmtInt(n) {{
    return Number(n || 0).toLocaleString("en-US");
  }}

  function statusBadge(st) {{
    var u = String(st || "").toUpperCase();
    if (u === "SUCCEEDED") return '<span class="badge badge-xs badge-green">SUCCEEDED</span>';
    if (u === "COMPLETED_WITH_GAPS") return '<span class="badge badge-xs badge-amber">WITH GAPS</span>';
    if (u === "FAILED" || u === "TIMED_OUT" || u === "TIMEOUT" || u === "OOM_KILLED" || u === "ERROR") {{
      return '<span class="badge badge-xs badge-red">' + escHtml(u) + '</span>';
    }}
    if (u === "HALTED_UPSTREAM") return '<span class="badge badge-xs badge-red">HALTED</span>';
    if (u === "NOT_APPLICABLE") return '<span class="badge badge-xs badge-slate">N/A</span>';
    return '<span class="badge badge-xs badge-slate">' + escHtml(u || "NOT_RUN") + '</span>';
  }}

  function stagePill(stg) {{
    var col = (DATA.stage_colors && DATA.stage_colors[stg]) || "#0F766E";
    return '<span class="stage-pill mono" style="background:' + col + '14;color:' + col + ';border-color:' + col + '44;">' + escHtml(stg) + '</span>';
  }}

  /* ===== Sticky Outline Rail Active Section ===== */
  var railLinks = Array.prototype.slice.call(document.querySelectorAll(".rail-link"));
  var sections = railLinks.map(function(a) {{ return document.getElementById(a.getAttribute("data-target")); }}).filter(Boolean);
  if ("IntersectionObserver" in window && sections.length) {{
    var obs = new IntersectionObserver(function(entries) {{
      entries.forEach(function(ent) {{
        if (ent.isIntersecting) {{
          var id = ent.target.id;
          railLinks.forEach(function(a) {{
            a.classList.toggle("active", a.getAttribute("data-target") === id);
          }});
        }}
      }});
    }}, {{ rootMargin: "-15% 0px -70% 0px", threshold: 0.01 }});
    sections.forEach(function(s) {{ obs.observe(s); }});
  }}

  /* ===== Tooltip Helper ===== */
  var tt = document.getElementById("wfTooltip");
  function showTooltip(evt, html) {{
    tt.innerHTML = html;
    tt.style.display = "block";
    moveTooltip(evt);
  }}
  function moveTooltip(evt) {{
    if (tt.style.display !== "block") return;
    var pad = 14;
    var w = tt.offsetWidth || 260;
    var h = tt.offsetHeight || 120;
    var x = evt.clientX + pad;
    var y = evt.clientY + pad;
    if (x + w > window.innerWidth - 10) x = evt.clientX - w - pad;
    if (y + h > window.innerHeight - 10) y = evt.clientY - h - pad;
    tt.style.left = Math.max(8, x) + "px";
    tt.style.top = Math.max(8, y) + "px";
  }}
  function hideTooltip() {{
    tt.style.display = "none";
  }}

  /* ===== Section 01: Job Waterfall Inspector Drawer ===== */
  var selectedJobId = DATA.default_job_id || "";
  var drawerEl = document.getElementById("jobDrawer");

  function renderJobDrawer(jobId) {{
    var d = JOB_DETAILS[jobId];
    if (!d) {{
      drawerEl.innerHTML = '<div class="muted mono">No job selected — click any executed bar in the Gantt waterfall to inspect timing, DAG dependencies, and LLM telemetry.</div>';
      return;
    }}
    selectedJobId = jobId;
    document.querySelectorAll(".gantt-row").forEach(function(el) {{
      el.classList.toggle("selected", el.getAttribute("data-job") === jobId);
    }});

    var cpBadge = d.on_cp ? '<span class="badge badge-amber">CRITICAL PATH</span>' : '<span class="badge badge-slate">OFF-CP</span>';
    var retryBadge = "";
    var priorRowsHtml = "";
    if ((d.attempt_count || 1) > 1) {{
      var pa0 = (d.prior_attempts && d.prior_attempts[0]) ? d.prior_attempts[0] : {{ attempt: "attempt_0001", status: "FAILED" }};
      var chainTxt = (pa0.attempt || "attempt_0001") + " " + (pa0.status || "FAILED") + " → " + (d.attempt || ("attempt_000" + d.attempt_count));
      retryBadge = '<span class="badge badge-amber">' + escHtml(chainTxt) + '</span>';
      priorRowsHtml = '<div class="jd-kv"><span>Attempt Chain</span><span class="mono amber-txt">' + escHtml(chainTxt) + '</span></div>';
    }}
    var depsHtml = (d.deps && d.deps.length)
      ? d.deps.map(function(dep) {{
          return '<button type="button" class="dep-chip" data-inspect-job="' + escHtml(dep) + '">' + escHtml(dep.replace(/^job_/, "")) + '</button>';
        }}).join("")
      : '<span class="muted">Root DAG job (no upstream dependencies)</span>';

    var instHtml = "";
    if (d.instances && d.instances.length) {{
      instHtml = d.instances.map(function(ins) {{
        return '<div class="jd-kv"><span class="mono">' + escHtml(ins.instance) + '</span><span class="mono">' + fmtHms(ins.duration_s) + ' &middot; ' + escHtml(ins.status) + '</span></div>';
      }}).join("");
    }} else {{
      instHtml = '<div class="muted">No execution instances (halted upstream)</div>';
    }}

    var modelsStr = "n/a";
    if (d.llm_models_used && Object.keys(d.llm_models_used).length) {{
      modelsStr = Object.keys(d.llm_models_used).map(function(k) {{
        return k + ": " + fmtInt(d.llm_models_used[k]);
      }}).join(", ");
    }}

    var dPrevCls = d.delta_prev_s == null ? "muted" : (d.delta_prev_s < 0 ? "good" : (d.delta_prev_s > 0 ? "bad" : ""));
    var dPrevPct = d.delta_prev_pct != null ? " (" + (d.delta_prev_pct > 0 ? "+" : "") + d.delta_prev_pct + "%)" : "";

    var peerRowsHtml =
      '<div class="jd-kv"><span>Primary (' + escHtml(DATA.primary_short) + ')</span><span class="mono">' + fmtHms(d.wall_span_s) + '</span></div>';
    if (HAS_PREV) {{
      peerRowsHtml +=
        '<div class="jd-kv"><span>Prev (' + escHtml(DATA.prev_short) + ')</span><span class="mono">' + fmtHms(d.dur_prev_s) + '</span></div>' +
        '<div class="jd-kv"><span>&Delta; vs Prev</span><span class="mono ' + dPrevCls + '">' + fmtDelta(d.delta_prev_s) + dPrevPct + '</span></div>';
    }}
    if (HAS_EARLIER) {{
      peerRowsHtml +=
        '<div class="jd-kv"><span>Earlier (' + escHtml(DATA.earlier_short) + ')</span><span class="mono">' + fmtHms(d.dur_earlier_s) + '</span></div>';
    }}
    peerRowsHtml += '<div class="jd-kv"><span>Producer Gaps</span><span class="mono">' + fmtInt(d.gap_count) + '</span></div>';

    var errHtml = "";
    if (d.error) {{
      var emsg = typeof d.error === "string"
        ? d.error
        : ((d.error.type || "Error") + ": " + (d.error.message || "") + (d.error.fault_context_id ? " [fault_context_id=" + d.error.fault_context_id + "]" : ""));
      errHtml = '<div class="jd-err mono"><strong>FAULT RECORD:</strong> ' + escHtml(emsg) + '</div>';
    }}

    drawerEl.innerHTML =
      '<div class="jd-top">' +
        '<div class="jd-title-wrap">' +
          '<span class="jd-job">' + escHtml(d.job_id) + '</span>' +
          stagePill(d.stage) +
          statusBadge(d.status) +
          cpBadge +
          retryBadge +
          (d.instance_count > 1 ? '<span class="badge badge-purple">' + d.instance_count + ' INSTANCES (' + d.internal_parallelism + 'x)</span>' : '') +
        '</div>' +
        '<span class="mono muted">Click any Gantt bar or upstream dep chip to pivot</span>' +
      '</div>' +
      '<div class="jd-grid">' +
        '<div class="jd-box">' +
          '<div class="jd-lbl">EXECUTION WINDOW</div>' +
          '<div class="jd-kv"><span>Clock Offset</span><span class="mono">' + (d.halted ? "Halted upstream" : (fmtOffset(d.start_s) + " &rarr; " + fmtOffset(d.end_s))) + '</span></div>' +
          '<div class="jd-kv"><span>Wall Span</span><span class="mono">' + fmtHms(d.wall_span_s) + ' (' + d.share_wall_pct + '%)</span></div>' +
          '<div class="jd-kv"><span>Sum Inst. Dur</span><span class="mono">' + fmtHms(d.sum_duration_s) + '</span></div>' +
          '<div class="jd-kv"><span>UTC Start</span><span class="mono">' + escHtml(d.started_at && d.started_at.length >= 19 ? d.started_at.slice(11, 19) + "Z" : "n/a") + '</span></div>' +
          '<div class="jd-kv"><span>UTC Finish</span><span class="mono">' + escHtml(d.finished_at && d.finished_at.length >= 19 ? d.finished_at.slice(11, 19) + "Z" : "n/a") + '</span></div>' +
          priorRowsHtml +
        '</div>' +
        '<div class="jd-box">' +
          '<div class="jd-lbl">LLM TELEMETRY</div>' +
          '<div class="jd-kv"><span>Calls / Retries</span><span class="mono">' + fmtInt(d.llm_calls) + ' / ' + fmtInt(d.llm_retries) + '</span></div>' +
          '<div class="jd-kv"><span>Timeouts</span><span class="mono ' + (d.llm_timed_out ? 'bad' : '') + '">' + fmtInt(d.llm_timed_out) + '</span></div>' +
          '<div class="jd-kv"><span>Latency p50 / p95</span><span class="mono">' + fmtMs(d.llm_p50_ms) + ' / ' + fmtMs(d.llm_p95_ms) + '</span></div>' +
          '<div class="jd-kv"><span>Warm Reuse / Cache</span><span class="mono">' + (d.llm_warm_pct != null ? d.llm_warm_pct + '%' : 'n/a') + ' / ' + (d.llm_cache_hit_pct != null ? d.llm_cache_hit_pct + '%' : 'n/a') + '</span></div>' +
          '<div class="jd-kv"><span>Models</span><span class="mono">' + escHtml(modelsStr) + '</span></div>' +
        '</div>' +
        '<div class="jd-box">' +
          '<div class="jd-lbl">CROSS-RUN DELTA</div>' +
          peerRowsHtml +
        '</div>' +
        '<div class="jd-box">' +
          '<div class="jd-lbl">INSTANCES &amp; UPSTREAM DEPS (' + (d.deps ? d.deps.length : 0) + ')</div>' +
          instHtml +
          '<div class="dep-chips">' + depsHtml + '</div>' +
        '</div>' +
      '</div>' +
      errHtml;
  }}

  /* ===== Section 01: Gantt Filtering & Row Compaction ===== */
  var ganttFilter = "all";
  var ganttStage = "ALL";
  var ganttSvg = document.getElementById("ganttSvg");
  var ganttStageHdrs = ganttSvg ? Array.prototype.slice.call(ganttSvg.querySelectorAll(".gantt-stage-hdr")) : [];
  var ganttRows = ganttSvg ? Array.prototype.slice.call(ganttSvg.querySelectorAll(".gantt-row")) : [];
  var ganttGrid = document.getElementById("ganttGrid");
  var ganttFailLine = document.getElementById("ganttFailLine");
  var ganttConns = document.getElementById("ganttCpConnectors");
  var toggleCpConn = document.getElementById("toggleCpConn");
  var ganttCountNote = document.getElementById("ganttCountNote");

  function applyGanttFilter() {{
    if (!ganttSvg || !ganttRows.length) return;
    var TOP_H = 38, HDR_H = 26, ROW_H = 22, GAP = 8, BOT_H = 34;
    var y = TOP_H;
    var visExec = 0, visHalt = 0;
    var isDefaultAll = (ganttFilter === "all" && ganttStage === "ALL");

    ganttStageHdrs.forEach(function(hdr) {{
      var stg = hdr.getAttribute("data-stage");
      var stgRows = ganttRows.filter(function(r) {{ return r.getAttribute("data-stage") === stg; }});
      var matched = stgRows.filter(function(r) {{
        if (ganttStage !== "ALL" && stg !== ganttStage) return false;
        if (ganttFilter === "all") return true;
        if (ganttFilter === "cp") return r.getAttribute("data-cp") === "1";
        if (ganttFilter === "multi") return r.getAttribute("data-multi") === "1";
        if (ganttFilter === "llm") return r.getAttribute("data-llm") === "1";
        return true;
      }});
      if (!matched.length) {{
        hdr.style.display = "none";
        stgRows.forEach(function(r) {{ r.style.display = "none"; }});
        return;
      }}
      hdr.style.display = "";
      var origHdrY = parseFloat(hdr.getAttribute("data-orig-y"));
      hdr.setAttribute("transform", "translate(0," + (y - origHdrY) + ")");
      y += HDR_H;

      stgRows.forEach(function(r) {{
        if (matched.indexOf(r) === -1) {{
          r.style.display = "none";
        }} else {{
          r.style.display = "";
          var origY = parseFloat(r.getAttribute("data-orig-y"));
          r.setAttribute("transform", "translate(0," + (y - origY) + ")");
          y += ROW_H;
          if (r.getAttribute("data-halted") === "1") visHalt++; else visExec++;
        }}
      }});
      y += GAP;
    }});

    var newH = Math.max(160, y + BOT_H);
    ganttSvg.setAttribute("viewBox", "0 0 1120 " + newH);
    var bgRect = ganttSvg.querySelector('rect[x="0"][y="0"][fill="#FFFFFF"]');
    if (bgRect) bgRect.setAttribute("height", newH);
    if (ganttGrid) {{
      ganttGrid.querySelectorAll("line").forEach(function(ln) {{ ln.setAttribute("y2", newH - BOT_H); }});
      ganttGrid.querySelectorAll("text").forEach(function(tx) {{
        if (parseFloat(tx.getAttribute("y")) > 40) tx.setAttribute("y", newH - 12);
      }});
    }}
    var leftSep = ganttSvg.querySelector('line[x1="232"][x2="232"]');
    if (leftSep) leftSep.setAttribute("y2", newH - BOT_H);
    if (ganttFailLine) ganttFailLine.setAttribute("y2", newH - BOT_H);
    var botLabel = ganttSvg.querySelector('text[x="14"][fill="#64748B"]');
    if (botLabel) botLabel.setAttribute("y", newH - 12);

    if (ganttConns) {{
      ganttConns.style.display = (toggleCpConn && toggleCpConn.checked && isDefaultAll) ? "" : "none";
    }}

    if (ganttCountNote) {{
      ganttCountNote.textContent = "Showing " + visExec + " executed families" + (visHalt ? " + " + visHalt + " halted jobs" : "") + " \u00b7 click any bar to inspect";
    }}
  }}

  document.getElementById("ganttFilterPills").addEventListener("click", function(e) {{
    var btn = e.target.closest("[data-gfilter]");
    if (!btn) return;
    ganttFilter = btn.getAttribute("data-gfilter");
    document.querySelectorAll("#ganttFilterPills [data-gfilter]").forEach(function(b) {{
      b.classList.toggle("active", b === btn);
    }});
    applyGanttFilter();
  }});
  document.getElementById("ganttStageSel").addEventListener("change", function(e) {{
    ganttStage = e.target.value;
    applyGanttFilter();
  }});
  if (toggleCpConn) toggleCpConn.addEventListener("change", applyGanttFilter);
  document.getElementById("ganttResetBtn").addEventListener("click", function() {{
    ganttFilter = "all";
    ganttStage = "ALL";
    document.getElementById("ganttStageSel").value = "ALL";
    if (toggleCpConn) toggleCpConn.checked = true;
    document.querySelectorAll("#ganttFilterPills [data-gfilter]").forEach(function(b) {{
      b.classList.toggle("active", b.getAttribute("data-gfilter") === "all");
    }});
    applyGanttFilter();
  }});

  ganttRows.forEach(function(row) {{
    var jid = row.getAttribute("data-job");
    row.addEventListener("mouseenter", function(ev) {{
      var d = JOB_DETAILS[jid];
      if (!d) return;
      var deltaRow = HAS_PREV
        ? '<span class="wf-tt-k">&Delta; vs ' + escHtml(DATA.prev_short) + '</span><span class="wf-tt-v">' + fmtDelta(d.delta_prev_s) + '</span>'
        : '';
      var html =
        '<div class="wf-tt-hdr">' + escHtml(d.job_id) + '</div>' +
        '<div class="wf-tt-grid">' +
          '<span class="wf-tt-k">Stage</span><span class="wf-tt-v">' + escHtml(d.stage + " \u00b7 " + d.stage_name) + '</span>' +
          '<span class="wf-tt-k">Window</span><span class="wf-tt-v">' + (d.halted ? "Halted upstream" : (fmtOffset(d.start_s) + " \u2192 " + fmtOffset(d.end_s))) + '</span>' +
          '<span class="wf-tt-k">Wall Span</span><span class="wf-tt-v">' + fmtHms(d.wall_span_s) + ' (' + d.share_wall_pct + '%)</span>' +
          '<span class="wf-tt-k">Status / CP</span><span class="wf-tt-v">' + escHtml(d.status) + (d.on_cp ? " \u00b7 CP" : "") + '</span>' +
          '<span class="wf-tt-k">Instances</span><span class="wf-tt-v">' + d.instance_count + (d.instance_count > 1 ? " (" + d.internal_parallelism + "x)" : "") + '</span>' +
          '<span class="wf-tt-k">LLM Calls</span><span class="wf-tt-v">' + fmtInt(d.llm_calls) + (d.llm_timed_out ? " (" + d.llm_timed_out + " TO)" : "") + '</span>' +
          deltaRow +
        '</div>';
      showTooltip(ev, html);
    }});
    row.addEventListener("mousemove", moveTooltip);
    row.addEventListener("mouseleave", hideTooltip);
    row.addEventListener("click", function() {{ renderJobDrawer(jid); }});
    row.addEventListener("keydown", function(ev) {{
      if (ev.key === "Enter" || ev.key === " ") {{ ev.preventDefault(); renderJobDrawer(jid); }}
    }});
  }});

  document.addEventListener("click", function(ev) {{
    var trg = ev.target.closest("[data-inspect-job]");
    if (!trg) return;
    var jid = trg.getAttribute("data-inspect-job");
    if (!JOB_DETAILS[jid]) return;
    renderJobDrawer(jid);
    if (!trg.closest("#jobDrawer")) {{
      document.getElementById("jobDrawer").scrollIntoView({{ behavior: "smooth", block: "center" }});
    }}
  }});

  /* ===== Section 02: Concurrency Curve Interactive Hover Crosshair ===== */
  var concHit = document.getElementById("concHitArea");
  var concCross = document.getElementById("concCrosshair");
  var concSvg = document.getElementById("concSvg");
  if (concHit && concCross && concSvg && CONC_SERIES.length) {{
    concHit.addEventListener("mousemove", function(ev) {{
      var rect = concSvg.getBoundingClientRect();
      if (!rect.width) return;
      var svgX = ((ev.clientX - rect.left) / rect.width) * 1120;
      var clampedX = Math.max(DATA.plot_x0, Math.min(DATA.plot_x1, svgX));
      concCross.setAttribute("x1", clampedX.toFixed(1));
      concCross.setAttribute("x2", clampedX.toFixed(1));
      concCross.setAttribute("opacity", "0.75");
      var tSec = ((clampedX - DATA.plot_x0) / (DATA.plot_x1 - DATA.plot_x0)) * DATA.max_t_s;
      var best = CONC_SERIES[0];
      var bestDist = Infinity;
      for (var i = 0; i < CONC_SERIES.length; i++) {{
        var dist = Math.abs(CONC_SERIES[i].t_mid_s - tSec);
        if (dist < bestDist) {{ bestDist = dist; best = CONC_SERIES[i]; }}
      }}
      showTooltip(ev,
        '<div class="wf-tt-hdr">Concurrency @ ' + fmtOffset(best.t_mid_s) + '</div>' +
        '<div class="wf-tt-grid">' +
          '<span class="wf-tt-k">Bin Midpoint</span><span class="wf-tt-v">' + fmtHms(best.t_mid_s) + '</span>' +
          '<span class="wf-tt-k">Avg Active</span><span class="wf-tt-v">' + best.avg_c.toFixed(2) + ' jobs</span>' +
          '<span class="wf-tt-k">Peak Active</span><span class="wf-tt-v">' + best.peak_c + ' jobs</span>' +
        '</div>'
      );
    }});
    concHit.addEventListener("mouseleave", function() {{
      concCross.setAttribute("opacity", "0");
      hideTooltip();
    }});
  }}

  /* ===== Section 05: Sortable & Searchable Job Timing Matrix ===== */
  var mState = {{
    search: "",
    stage: "ALL",
    quick: "all",
    sortKey: "dur_primary_s",
    sortDir: -1,
    openIds: {{}}
  }};

  function getFilteredMatrix() {{
    var q = mState.search.trim().toLowerCase();
    var out = ALIGNED.filter(function(r) {{
      if (mState.stage !== "ALL" && r.stage !== mState.stage) return false;
      if (mState.quick === "cp" && !r.on_cp_primary) return false;
      if (mState.quick === "llm" && !(r.llm_calls_primary > 0)) return false;
      if (mState.quick === "regressed" && !(r.delta_prev_s != null && r.delta_prev_s > 60)) return false;
      if (mState.quick === "improved" && !(r.delta_prev_s != null && r.delta_prev_s < -60)) return false;
      if (mState.quick === "halted") {{
        var st = String(r.status_primary || "").toUpperCase();
        if (st !== "FAILED" && st !== "TIMED_OUT" && st !== "TIMEOUT" && st !== "OOM_KILLED" && st !== "HALTED_UPSTREAM" && st !== "NOT_RUN") return false;
      }}
      if (q) {{
        var hay = (r.job_id + " " + r.stage + " " + r.stage_name + " " + r.status_primary + " " + (r.deps || []).join(" ")).toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }}
      return true;
    }});

    out.sort(function(a, b) {{
      var k = mState.sortKey;
      var va = a[k], vb = b[k];
      if (va === null || va === undefined) va = (typeof vb === "string") ? "" : -1e15;
      if (vb === null || vb === undefined) vb = (typeof va === "string") ? "" : -1e15;
      if (typeof va === "string" || typeof vb === "string") {{
        return String(va).localeCompare(String(vb)) * mState.sortDir;
      }}
      if (va === vb) return a.job_id.localeCompare(b.job_id);
      return (va < vb ? -1 : 1) * mState.sortDir;
    }});
    return out;
  }}

  function renderMatrix() {{
    var rows = getFilteredMatrix();
    var tbody = document.getElementById("matrixTbody");
    var html = [];
    if (!rows.length) {{
      html.push('<tr><td colspan="' + MATRIX_COLSPAN + '" class="muted" style="text-align:center;padding:18px;">No matching jobs.</td></tr>');
    }}
    rows.forEach(function(r) {{
      var isOpen = !!mState.openIds[r.job_id];
      var dPrevCls = r.delta_prev_s == null ? "muted" : (r.delta_prev_s < -30 ? "good" : (r.delta_prev_s > 30 ? "bad" : ""));
      var llmTxt = r.llm_calls_primary > 0
        ? fmtInt(r.llm_calls_primary) + (r.llm_timed_out_primary ? ' <span class="badge badge-xs badge-red">' + r.llm_timed_out_primary + '</span>' : '')
        : '<span class="muted">&mdash;</span>';
      var cpTag = r.on_cp_primary ? ' <span class="badge badge-xs badge-amber">CP</span>' : '';
      if ((r.attempt_count_primary || 1) > 1) {{
        var rpa0 = (r.prior_attempts_primary && r.prior_attempts_primary[0]) ? r.prior_attempts_primary[0] : {{ attempt: "attempt_0001", status: "FAILED" }};
        cpTag += ' <span class="badge badge-xs badge-amber">' + escHtml((rpa0.attempt || "attempt_0001") + " " + (rpa0.status || "FAILED") + " → " + (r.attempt_primary || "attempt_0002")) + '</span>';
      }}

      var prevCells = HAS_PREV
        ? ('<td class="num mono muted">' + fmtHms(r.dur_prev_s) + '</td>' +
           '<td class="num mono ' + dPrevCls + '">' + fmtDelta(r.delta_prev_s) + '</td>')
        : '';
      var earlierCell = HAS_EARLIER
        ? ('<td class="num mono muted">' + fmtHms(r.dur_earlier_s) + '</td>')
        : '';

      html.push(
        '<tr class="m-row click-row' + (isOpen ? ' open' : '') + '" data-mjob="' + escHtml(r.job_id) + '">' +
          '<td><button type="button" class="exp-btn" aria-expanded="' + (isOpen ? 'true' : 'false') + '">' + (isOpen ? '&#9662;' : '&#9656;') + '</button></td>' +
          '<td><code>' + escHtml(r.job_id) + '</code>' + cpTag + '</td>' +
          '<td>' + stagePill(r.stage) + '</td>' +
          '<td>' + statusBadge(r.status_primary) + '</td>' +
          '<td class="num mono strong">' + fmtHms(r.dur_primary_s) + '</td>' +
          '<td class="num mono">' + (r.dur_primary_s != null ? r.share_wall_primary_pct.toFixed(1) + '%' : '&mdash;') + '</td>' +
          prevCells +
          earlierCell +
          '<td class="num mono">' + (r.instances_primary || '&mdash;') + '</td>' +
          '<td class="num mono">' + llmTxt + '</td>' +
        '</tr>'
      );

      if (isOpen) {{
        var deps = (r.deps && r.deps.length) ? r.deps.map(function(x) {{ return '<code>' + escHtml(x) + '</code>'; }}).join(" ") : '<span class="muted">None</span>';
        var insts = (r.instances_list_primary && r.instances_list_primary.length) ? r.instances_list_primary.map(function(x) {{ return '<code>' + escHtml(x) + '</code>'; }}).join(" ") : '<span class="muted">Not executed</span>';
        var errStr = "";
        if (r.error_primary) {{
          var em = typeof r.error_primary === "string" ? r.error_primary : ((r.error_primary.type || "Error") + " \u2014 " + (r.error_primary.message || ""));
          errStr = '<div class="bad" style="margin-top:4px;">Error: ' + escHtml(em) + '</div>';
        }}
        html.push(
          '<tr class="drawer-row"><td colspan="' + MATRIX_COLSPAN + '"><div class="inline-drw">' +
            '<div><div class="jd-lbl">EXECUTION &amp; INSTANCES</div>' +
              '<div>Window: <strong class="mono">' + (r.start_primary_s != null ? (fmtOffset(r.start_primary_s) + ' &rarr; ' + fmtOffset(r.end_primary_s)) : 'Not executed') + '</strong></div>' +
              '<div>Sum Duration: <strong class="mono">' + fmtHms(r.sum_dur_primary_s) + '</strong> &middot; Internal Par: <strong class="mono">' + r.internal_par_primary + 'x</strong></div>' +
              '<div style="margin-top:4px;">Instances: ' + insts + '</div>' + errStr +
            '</div>' +
            '<div><div class="jd-lbl">LLM LATENCY &amp; REUSE</div>' +
              '<div>Calls: <strong class="mono">' + fmtInt(r.llm_calls_primary) + '</strong> &middot; Retries: <strong class="mono">' + fmtInt(r.llm_retries_primary) + '</strong> &middot; Timeouts: <strong class="mono">' + fmtInt(r.llm_timed_out_primary) + '</strong></div>' +
              '<div>p50 / p95: <strong class="mono">' + fmtMs(r.llm_p50_primary_ms) + ' / ' + fmtMs(r.llm_p95_primary_ms) + '</strong></div>' +
              '<div>Warm Reuse / Cache Hit: <strong class="mono">' + (r.llm_warm_primary_pct != null ? r.llm_warm_primary_pct + '%' : 'n/a') + ' / ' + (r.llm_cache_hit_primary_pct != null ? r.llm_cache_hit_primary_pct + '%' : 'n/a') + '</strong></div>' +
            '</div>' +
            '<div><div class="jd-lbl">UPSTREAM DAG DEPENDENCIES (' + (r.deps ? r.deps.length : 0) + ')</div>' +
              '<div style="display:flex;flex-wrap:wrap;gap:4px;margin-top:2px;">' + deps + '</div>' +
            '</div>' +
          '</div></td></tr>'
        );
      }}
    }});
    tbody.innerHTML = html.join("");
    document.getElementById("matrixCountNote").textContent = "Showing " + rows.length + " of " + ALIGNED.length + " jobs";

    document.querySelectorAll("#matrixTable thead th.sortable").forEach(function(th) {{
      var ind = th.querySelector(".sort-ind");
      if (!ind) return;
      if (th.getAttribute("data-sort") === mState.sortKey) {{
        ind.innerHTML = mState.sortDir === -1 ? "&#9660;" : "&#9650;";
      }} else {{
        ind.textContent = "";
      }}
    }});
  }}

  document.getElementById("matrixTbody").addEventListener("click", function(ev) {{
    var tr = ev.target.closest("tr.m-row");
    if (!tr) return;
    var jid = tr.getAttribute("data-mjob");
    mState.openIds[jid] = !mState.openIds[jid];
    renderMatrix();
  }});
  document.querySelectorAll("#matrixTable thead th.sortable").forEach(function(th) {{
    th.addEventListener("click", function() {{
      var k = th.getAttribute("data-sort");
      if (mState.sortKey === k) {{
        mState.sortDir *= -1;
      }} else {{
        mState.sortKey = k;
        mState.sortDir = (k === "job_id" || k === "stage" || k === "status_primary") ? 1 : -1;
      }}
      renderMatrix();
    }});
  }});
  document.getElementById("matrixSearch").addEventListener("input", function(e) {{
    mState.search = e.target.value;
    renderMatrix();
  }});
  document.getElementById("matrixStageSel").addEventListener("change", function(e) {{
    mState.stage = e.target.value;
    renderMatrix();
  }});
  document.getElementById("matrixQuickPills").addEventListener("click", function(e) {{
    var btn = e.target.closest("[data-mfilter]");
    if (!btn) return;
    mState.quick = btn.getAttribute("data-mfilter");
    document.querySelectorAll("#matrixQuickPills [data-mfilter]").forEach(function(b) {{
      b.classList.toggle("active", b === btn);
    }});
    renderMatrix();
  }});
  document.getElementById("matrixResetBtn").addEventListener("click", function() {{
    mState.search = "";
    mState.stage = "ALL";
    mState.quick = "all";
    mState.sortKey = "dur_primary_s";
    mState.sortDir = -1;
    mState.openIds = {{}};
    document.getElementById("matrixSearch").value = "";
    document.getElementById("matrixStageSel").value = "ALL";
    document.querySelectorAll("#matrixQuickPills [data-mfilter]").forEach(function(b) {{
      b.classList.toggle("active", b.getAttribute("data-mfilter") === "all");
    }});
    renderMatrix();
  }});

  /* ===== CSV & JSON Export Helpers ===== */
  function downloadBlob(filename, content, mime) {{
    var blob = new Blob([content], {{ type: mime }});
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function() {{ URL.revokeObjectURL(url); }}, 1000);
  }}

  function exportCsv() {{
    var rows = getFilteredMatrix();
    var cols = ["job_id", "stage", "status_primary", "on_cp_primary", "dur_primary_s", "share_wall_primary_pct"];
    if (HAS_PREV) cols.push("dur_prev_s", "delta_prev_s");
    if (HAS_EARLIER) cols.push("dur_earlier_s");
    cols.push("instances_primary", "llm_calls_primary", "llm_timed_out_primary", "llm_p50_primary_ms", "llm_p95_primary_ms");
    var lines = [cols.join(",")];
    rows.forEach(function(r) {{
      lines.push(cols.map(function(c) {{
        var v = r[c];
        if (v === null || v === undefined) return "";
        var s = String(v);
        return s.indexOf(",") >= 0 || s.indexOf('"') >= 0 ? '"' + s.replace(/"/g, '""') + '"' : s;
      }}).join(","));
    }});
    downloadBlob(DATA.export_slug + "-performance-timing-matrix.csv", lines.join("\\n"), "text/csv;charset=utf-8");
  }}

  function exportJson() {{
    var rows = getFilteredMatrix();
    downloadBlob(DATA.export_slug + "-performance-timing-matrix.json", JSON.stringify(rows, null, 2), "application/json;charset=utf-8");
  }}

  document.getElementById("matrixExportCsv").addEventListener("click", exportCsv);
  document.getElementById("matrixExportJson").addEventListener("click", exportJson);
  document.getElementById("railExportCsv").addEventListener("click", exportCsv);
  document.getElementById("railExportJson").addEventListener("click", exportJson);

  renderJobDrawer(selectedJobId);
  renderMatrix();
}})();
</script>
</body>
</html>
"""
