"""Production Artifact #1 renderer: Metrics & Run Telemetry Deep-Dive.

Renders a self-contained, single-file HTML telemetry report from the multi-run
bundle produced by ``extract_multi_run_bundle(...)`` (or a compatible
``extracted_data`` mapping). Uses the canonical Job-Card Shell design system,
sticky document outline rail, automated health gates, diagnostic triage table,
subsystem cards, model/lane telemetry cards, interactive sortable master job
matrix with expandable drilldowns, and collapsible epistemic custody drawers.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import re
from typing import Any

from appsec_review.reporting.revision_display import revision_from_fields

from ._common import (
    JOB_TO_STAGE,
    PALETTE,
    PIPELINE_STAGES,
    esc,
    esc_json_script,
    fmt_bytes,
    fmt_dur,
    fmt_int,
    fmt_ms,
    fmt_tokens,
)

# ---------------------------------------------------------------------------
# Internal Safe Coercion & Formatting Helpers
# ---------------------------------------------------------------------------

_NON_TERMINAL_STATUSES = frozenset({"RUNNING", "STARTED", "STARTING", "QUEUED", "PENDING", "IN_PROGRESS", "PARTIAL"})
_MODEL_ACCENTS = (
    ("mc-purple", "m-purple", "purple"),
    ("mc-teal", "m-teal", "teal"),
    ("mc-blue", "m-blue", "blue"),
    ("mc-amber", "m-amber", "amber"),
)


def _as_map(val: Any) -> Mapping[str, Any]:
    return val if isinstance(val, Mapping) else {}


def _as_list(val: Any) -> list[Any]:
    return list(val) if isinstance(val, Sequence) and not isinstance(val, (str, bytes, bytearray)) else []


def _to_int(val: Any, default: int = 0) -> int:
    if isinstance(val, bool):
        return int(val)
    if isinstance(val, (int, float)):
        return int(round(val))
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return default


def _to_float(val: Any, default: float = 0.0) -> float:
    if isinstance(val, bool):
        return float(int(val))
    if isinstance(val, (int, float)):
        return float(val)
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def _to_opt_float(val: Any) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        return float(val)
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def _fmt_si_bytes(b: int | float | None) -> str:
    """Format byte counts in base-10 SI units (B, KB, MB, GB, TB)."""
    if b is None:
        return "—"
    return fmt_bytes(b, si=True)


def _fmt_iec_bytes(b: int | float | None) -> str:
    """Format byte counts in binary IEC units (B, KiB, MiB, GiB, TiB)."""
    if b is None:
        return "—"
    raw = fmt_bytes(b, si=False)
    for src, dst in ((" PB", " PiB"), (" TB", " TiB"), (" GB", " GiB"), (" MB", " MiB"), (" KB", " KiB")):
        if raw.endswith(src):
            return raw[: -len(src)] + dst
    return raw


def _fmt_pct(val: float | int | None, digits: int = 1) -> str:
    if val is None:
        return "—"
    return f"{float(val):.{digits}f}%"


def _fmt_short_ts(ts: Any) -> str:
    if not ts:
        return "—"
    s = str(ts).strip()
    if len(s) >= 19 and "T" in s:
        return s.replace("T", " ")[:19] + ("Z" if s.endswith("Z") else "")
    return s


def _fmt_delta(cur: int | float | None, prev: int | float | None, suffix: str = "") -> str:
    if cur is None or prev is None:
        return ""
    diff = cur - prev
    sign = "+" if diff > 0 else ""
    if isinstance(cur, float) or isinstance(prev, float):
        return f"{sign}{diff:.1f}{suffix}"
    return f"{sign}{int(diff):,}{suffix}"


def _status_badge_class(status: str) -> str:
    s = str(status or "").upper()
    if s in ("FAILED", "FAILURE", "ERROR", "CRASHED"):
        return "b-red"
    if s in ("COMPLETED_WITH_GAPS", "PARTIAL", "DEGRADED", "WARN"):
        return "b-amber"
    if s in ("SUCCEEDED", "SUCCESS", "COMPLETED", "OK"):
        return "b-green"
    if s in ("RUNNING", "STARTED", "IN_PROGRESS", "QUEUED"):
        return "b-teal"
    return "b-slate"


def _status_short(status: str) -> str:
    s = str(status or "UNKNOWN").upper()
    return {
        "COMPLETED_WITH_GAPS": "GAPS",
        "SUCCEEDED": "OK",
        "FAILED": "FAILED",
        "RUNNING": "RUN",
        "SKIPPED": "SKIP",
    }.get(s, s[:10] if s else "UNK")


def _normalize_cgroup(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize terminal summary.json cgroup, live-snapshot cgroup, or empty cgroup dicts."""
    if not raw:
        return {
            "present": False,
            "is_live": False,
            "invocations": 0,
            "files_parsed": None,
            "memory_peak_bytes": None,
            "memory_max_bytes": None,
            "memory_headroom_pct": None,
            "cpu_usage_usec": None,
            "cpu_user_usec": None,
            "cpu_system_usec": None,
            "cpu_throttled_usec": None,
            "cpu_nr_throttled": None,
            "cpu_nr_periods": None,
            "pids_peak": None,
            "oom_events": 0,
            "oom_kill_events": 0,
        }

    if "measurements" in raw or "counts" in raw or "invocation_count" in raw:
        meas = _as_map(raw.get("measurements"))
        cnts = _as_map(raw.get("counts"))

        def _mval(key: str) -> float | None:
            entry = meas.get(key)
            if isinstance(entry, Mapping):
                return _to_opt_float(entry.get("value"))
            return _to_opt_float(entry)

        def _cval(key: str) -> int | None:
            entry = cnts.get(key)
            if isinstance(entry, Mapping):
                v = entry.get("value")
                return _to_int(v) if v is not None else None
            return _to_int(entry) if entry is not None else None

        peak = _mval("memory_peak_bytes")
        limit = _mval("memory_max_bytes")
        headroom = (
            round(100.0 * peak / limit, 2)
            if (peak is not None and limit is not None and limit > 0)
            else None
        )
        return {
            "present": True,
            "is_live": False,
            "invocations": _to_int(raw.get("invocation_count"), 0),
            "files_parsed": _cval("files_parsed"),
            "memory_peak_bytes": int(peak) if peak is not None else None,
            "memory_max_bytes": int(limit) if limit is not None else None,
            "memory_headroom_pct": headroom,
            "cpu_usage_usec": _mval("cpu_usage_usec"),
            "cpu_user_usec": _mval("cpu_user_usec"),
            "cpu_system_usec": _mval("cpu_system_usec"),
            "cpu_throttled_usec": _mval("cpu_throttled_usec"),
            "cpu_nr_throttled": _to_int(_mval("cpu_nr_throttled"), 0) if _mval("cpu_nr_throttled") is not None else None,
            "cpu_nr_periods": _to_int(_mval("cpu_nr_periods"), 0) if _mval("cpu_nr_periods") is not None else None,
            "pids_peak": _to_int(_mval("pids_peak"), 0) if _mval("pids_peak") is not None else None,
            "oom_events": _to_int(_mval("oom_events"), 0),
            "oom_kill_events": _to_int(_mval("oom_kill_events"), 0),
        }

    # Live-snapshot or flat shape
    peak = _to_opt_float(raw.get("max_individual_memory_peak_bytes") or raw.get("memory_peak_bytes"))
    limit = _to_opt_float(raw.get("memory_max_bytes"))
    headroom = (
        round(100.0 * peak / limit, 2)
        if (peak is not None and limit is not None and limit > 0)
        else None
    )
    inv_cnt = _to_int(raw.get("live_snapshot_invocations") or raw.get("invocations"), 0)
    return {
        "present": bool(inv_cnt > 0 or peak is not None or raw.get("sum_cpu_usage_usec") is not None),
        "is_live": "live_snapshot_invocations" in raw,
        "invocations": inv_cnt,
        "files_parsed": _to_int(raw.get("files_parsed")) if raw.get("files_parsed") is not None else None,
        "memory_peak_bytes": int(peak) if peak is not None else None,
        "memory_max_bytes": int(limit) if limit is not None else None,
        "memory_headroom_pct": headroom,
        "cpu_usage_usec": _to_opt_float(raw.get("sum_cpu_usage_usec") or raw.get("cpu_usage_usec")),
        "cpu_user_usec": _to_opt_float(raw.get("cpu_user_usec")),
        "cpu_system_usec": _to_opt_float(raw.get("cpu_system_usec")),
        "cpu_throttled_usec": _to_opt_float(raw.get("cpu_throttled_usec")),
        "cpu_nr_throttled": _to_int(raw.get("cpu_nr_throttled")) if raw.get("cpu_nr_throttled") is not None else None,
        "cpu_nr_periods": _to_int(raw.get("cpu_nr_periods")) if raw.get("cpu_nr_periods") is not None else None,
        "pids_peak": _to_int(raw.get("pids_peak")) if raw.get("pids_peak") is not None else None,
        "oom_events": _to_int(raw.get("oom_events_total") or raw.get("oom_events"), 0),
        "oom_kill_events": _to_int(raw.get("oom_kill_events_total") or raw.get("oom_kill_events"), 0),
    }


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


def _normalize_retrieval(raw: Mapping[str, Any]) -> dict[str, Any]:
    r = _as_map(raw)
    total = _to_int(
        r.get("total_queries") if r.get("total_queries") is not None else r.get("count"),
        0,
    )
    snap_pct = _to_opt_float(r.get("snapshot_hit_rate_pct"))
    hits = _to_int(r.get("snapshot_cache_hits"), 0)
    misses = _to_int(r.get("snapshot_cache_misses"), 0)
    if snap_pct is None and (hits + misses) > 0:
        snap_pct = round(100.0 * hits / (hits + misses), 2)

    shard_pct = _to_opt_float(r.get("shard_pruning_pct"))
    cand = _to_int(r.get("shards_candidate"), 0)
    opened = _to_int(r.get("shards_opened"), 0)
    if shard_pct is None and cand > 0:
        shard_pct = round(100.0 * max(0, cand - opened) / cand, 2)

    route_pct = _to_opt_float(r.get("route_table_hit_rate_pct"))
    rhits = _to_int(r.get("route_hits"), 0)
    rlookups = _to_int(r.get("route_lookups"), 0)
    if route_pct is None and rlookups > 0:
        route_pct = round(100.0 * rhits / rlookups, 2)

    return {
        **dict(r),
        "total_queries": total,
        "snapshot_hit_rate_pct": snap_pct,
        "shard_pruning_pct": shard_pct,
        "route_table_hit_rate_pct": route_pct,
    }


def _parse_iso_epoch(ts: Any) -> float | None:
    if not ts or not isinstance(ts, str):
        return None
    s = ts.strip()
    if not s:
        return None
    try:
        from datetime import datetime as _dt
        return _dt.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _compute_dispatch_timing(
    run_row: Mapping[str, Any],
    parallel: Mapping[str, Any],
    jobs: list[Mapping[str, Any]],
) -> dict[str, Any]:
    cal_wall_s = (
        _to_opt_float(run_row.get("wall_clock_s"))
        or _to_opt_float(run_row.get("wall_clock_duration_s"))
        or _to_opt_float(parallel.get("wall_clock_s"))
    )
    active_s = _to_opt_float(run_row.get("active_dispatch_wall_s"))
    idle_s = _to_opt_float(run_row.get("inter_dispatch_idle_s"))
    dispatches_raw = run_row.get("dagster_dispatches")
    if isinstance(dispatches_raw, list):
        dispatch_cnt = len(dispatches_raw)
    else:
        dispatch_cnt = _to_int(dispatches_raw, 0)

    if (active_s is None or idle_s is None or dispatch_cnt == 0) and jobs:
        ivs: list[tuple[float, float]] = []
        for j in jobs:
            st = _parse_iso_epoch(j.get("started_at"))
            ft = _parse_iso_epoch(j.get("finished_at"))
            if st is not None and ft is not None and ft >= st:
                ivs.append((st, ft))
        if ivs:
            ivs.sort()
            clusters: list[list[float]] = []
            for st, ft in ivs:
                if not clusters or (st - clusters[-1][1]) > 300.0:
                    clusters.append([st, ft])
                else:
                    clusters[-1][1] = max(clusters[-1][1], ft)
            span_calc = clusters[-1][1] - clusters[0][0]
            act_calc = sum(c[1] - c[0] for c in clusters)
            if cal_wall_s is None or cal_wall_s <= 0:
                cal_wall_s = span_calc
            if active_s is None:
                active_s = act_calc
            if idle_s is None:
                idle_s = max(0.0, (cal_wall_s or span_calc) - act_calc)
            if dispatch_cnt == 0:
                dispatch_cnt = len(clusters)

    return {
        "wall_clock_s": cal_wall_s,
        "active_dispatch_wall_s": active_s,
        "inter_dispatch_idle_s": idle_s if idle_s is not None else 0.0,
        "dispatch_count": max(1, dispatch_cnt) if (cal_wall_s or jobs) else 0,
    }


def _compute_semantic_job_counts(
    run_row: Mapping[str, Any],
    jobs: list[Mapping[str, Any]] | None = None,
) -> dict[str, int]:
    jsnap = _as_map(run_row.get("jobs_snapshot"))
    jfs = _as_map(run_row.get("jobs_filesystem_scan"))
    jlist = jobs or []

    inst_total = _to_int(
        jsnap.get("instances_total") or jfs.get("instances_total"),
        len(jlist) if jlist else _to_int(jsnap.get("total"), 0),
    )
    retried_jobs = _to_int(jsnap.get("retried_jobs"), 0)

    if jlist:
        by_jid: dict[str, list[Mapping[str, Any]]] = {}
        for j in jlist:
            jid = str(j.get("job_id") or "")
            if jid:
                by_jid.setdefault(jid, []).append(j)
        sem_count = len(by_jid)
        raw_tot = _to_int(jsnap.get("total"), sem_count)
        raw_comp = _to_int(jsnap.get("completed"), 0)
        # If jsnap.total counted instances (51) rather than semantic jobs (46), normalize to semantic jobs
        if sem_count > 0 and raw_tot > sem_count and raw_tot == len(jlist):
            sem_total = sem_count
            sem_failed = sum(
                1
                for grp in by_jid.values()
                if any(str(x.get("terminal_status") or "").upper() == "FAILED" for x in grp)
            )
            sem_running = sum(
                1
                for grp in by_jid.values()
                if any(str(x.get("terminal_status") or "").upper() in _NON_TERMINAL_STATUSES for x in grp)
            )
            sem_completed = max(0, sem_total - sem_failed - sem_running)
        else:
            sem_total = raw_tot if raw_tot > 0 else sem_count
            has_explicit_comp = "completed" in jsnap and jsnap.get("completed") is not None
            if has_explicit_comp:
                sem_completed = max(0, raw_comp)
            else:
                sem_failed = sum(
                    1
                    for grp in by_jid.values()
                    if any(str(x.get("terminal_status") or "").upper() == "FAILED" for x in grp)
                )
                sem_running = sum(
                    1
                    for grp in by_jid.values()
                    if any(str(x.get("terminal_status") or "").upper() in _NON_TERMINAL_STATUSES for x in grp)
                )
                sem_completed = max(0, sem_count - sem_failed - sem_running)
        if retried_jobs == 0:
            retried_jobs = sum(
                1
                for grp in by_jid.values()
                if any(
                    _to_int(x.get("attempt_count"), 1) > 1
                    or (str(x.get("attempt") or "") not in ("", "attempt_0001"))
                    for x in grp
                )
            )
        return {
            "total": sem_total,
            "completed": sem_completed,
            "instances_total": max(inst_total, len(jlist)),
            "retried_jobs": retried_jobs,
        }

    raw_tot = _to_int(jsnap.get("total"), inst_total)
    raw_comp = _to_int(jsnap.get("completed"), 0)
    sem_jfs = _to_int(jfs.get("jobs_total") or jfs.get("semantic_jobs_total"), 0)
    if sem_jfs > 0 and raw_tot > sem_jfs and raw_tot == inst_total:
        raw_comp = min(sem_jfs, raw_comp)
        raw_tot = sem_jfs
    return {
        "total": raw_tot,
        "completed": raw_comp,
        "instances_total": max(inst_total, raw_tot),
        "retried_jobs": retried_jobs,
    }


def _normalize_bundle(bundle: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize either an ``extract_multi_run_bundle`` result or a bare ``extracted_data`` dict."""
    root = _as_map(_scrub_redacted_any(bundle))
    if "extracted_data" in root and isinstance(root.get("extracted_data"), Mapping):
        extracted = _as_map(root["extracted_data"])
        prov_notes_top = [str(x) for x in _as_list(root.get("provenance_notes")) if x]
        raw_order = [str(x) for x in _as_list(root.get("run_order")) if x]
        requested_primary = str(root.get("primary_run_id") or "").strip()
    else:
        extracted = root
        prov_notes_top = []
        raw_order = [str(x) for x in _as_list(extracted.get("runs_inspected")) if x]
        requested_primary = str(root.get("primary_run_id") or "").strip()

    s1_rows = [dict(r) for r in _as_list(extracted.get("section_1_run_over_run_summary")) if isinstance(r, Mapping)]
    s2_map = _as_map(extracted.get("section_2_detailed_job_timelines"))
    s3_root = _as_map(extracted.get("section_3_model_and_lane_effectiveness"))
    s3_models_map = _as_map(s3_root.get("by_run_models"))
    s4_map = _as_map(extracted.get("section_4_system_resource_telemetry_and_gaps"))

    by_id: dict[str, dict[str, Any]] = {}
    for row in s1_rows:
        rid = str(row.get("run_id") or "").strip()
        if rid:
            by_id[rid] = row

    run_order: list[str] = []
    for rid in raw_order:
        if rid and rid not in run_order and (rid in by_id or rid in s2_map or rid in s4_map):
            run_order.append(rid)
    for rid in by_id:
        if rid not in run_order:
            run_order.append(rid)
    for rid in s2_map:
        rid_s = str(rid)
        if rid_s and rid_s not in run_order:
            run_order.append(rid_s)

    if requested_primary and (requested_primary in by_id or requested_primary in s2_map or requested_primary in s4_map or not run_order):
        primary_id = requested_primary
        if primary_id not in run_order:
            run_order.append(primary_id)
    elif run_order:
        # Prefer the last terminal run if present, otherwise the last run.
        terminal_ids = [rid for rid in run_order if _as_map(by_id.get(rid)).get("terminal_confirmed")]
        primary_id = terminal_ids[-1] if terminal_ids else run_order[-1]
    else:
        primary_id = "unknown-run"
        run_order = [primary_id]

    p_idx = run_order.index(primary_id) if primary_id in run_order else 0
    prev_id = run_order[p_idx - 1] if p_idx > 0 else None
    next_id = run_order[p_idx + 1] if p_idx + 1 < len(run_order) else None

    # If there are older runs and no newer run, keep prev_id; if there are 3+ runs before primary,
    # prev_id is the immediate predecessor.
    run = dict(by_id.get(primary_id) or {"run_id": primary_id})
    prev_run = dict(by_id[prev_id]) if prev_id and prev_id in by_id else None
    next_run = dict(by_id[next_id]) if next_id and next_id in by_id else None

    s2 = _as_map(s2_map.get(primary_id))
    s3_models = _as_map(s3_models_map.get(primary_id))
    s4 = _as_map(s4_map.get(primary_id))
    s4_next = _as_map(s4_map.get(next_id)) if next_id else {}

    # Build enriched job records
    spans_by_job = _as_map(_as_map(s4.get("resource_spans")).get("by_job"))
    parallel = _as_map(s2.get("parallelization"))
    crit_set = {str(x) for x in _as_list(parallel.get("critical_path_jobs")) if x}

    raw_jobs = [j for j in _as_list(s2.get("jobs")) if isinstance(j, Mapping)]
    default_llm_by_jid: dict[str, int] = {}
    inst_cnt_by_jid: dict[str, int] = {}
    for rj in raw_jobs:
        rjid = str(rj.get("job_id") or "unknown_job")
        inst_cnt_by_jid[rjid] = inst_cnt_by_jid.get(rjid, 0) + 1
        if str(rj.get("instance") or "default") == "default":
            default_llm_by_jid[rjid] = _to_int(_as_map(rj.get("llm")).get("calls_total"), 0)

    enriched_jobs: list[dict[str, Any]] = []
    for j in raw_jobs:
        jid = str(j.get("job_id") or "unknown_job")
        inst_name = str(j.get("instance") or "default")
        st_code, st_name = JOB_TO_STAGE.get(jid, ("Other", "Other"))
        llm = _as_map(j.get("llm"))
        span = _as_map(spans_by_job.get(jid))
        lat = _as_map(llm.get("latency"))
        warm = _as_map(llm.get("warm_client_reuse"))
        err_raw = j.get("error")
        err_str = str(err_raw) if err_raw is not None and str(err_raw).strip() else None
        j_calls_tot = _to_int(llm.get("calls_total"), 0)
        is_shared_llm = bool(j.get("llm_invocations_shared")) or (
            inst_name != "default"
            and inst_cnt_by_jid.get(jid, 1) > 1
            and j_calls_tot > 0
            and j_calls_tot == default_llm_by_jid.get(jid, -1)
        )
        att_str = str(j.get("attempt") or "")
        att_cnt = _to_int(
            j.get("attempt_count"),
            int(att_str.split("_")[-1]) if att_str.startswith("attempt_") and att_str.split("_")[-1].isdigit() else 1,
        )

        enriched_jobs.append(
            {
                "job_id": jid,
                "instance": inst_name,
                "is_unit_instance": bool(j.get("is_unit_instance")) or (inst_name != "default"),
                "llm_invocations_shared": is_shared_llm,
                "attempt_count": att_cnt,
                "prior_attempts": _as_list(j.get("prior_attempts")),
                "stage_code": st_code,
                "stage_name": st_name,
                "terminal_status": str(j.get("terminal_status") or "UNKNOWN"),
                "sealed_current": bool(j.get("sealed_current")),
                "attempt": att_str,
                "started_at": str(j.get("started_at") or ""),
                "finished_at": str(j.get("finished_at") or ""),
                "duration_s": _to_float(j.get("duration_s"), 0.0),
                "duration_known": _to_opt_float(j.get("duration_s")) is not None,
                "on_critical_path": jid in crit_set,
                "gap_count": _to_int(j.get("gap_count"), 0),
                "retryable_gap_count": _to_int(j.get("retryable_gap_count"), 0),
                "gap_codes": dict(_as_map(j.get("gap_codes"))),
                "top_gap_reasons": dict(_as_map(j.get("top_gap_reasons"))),
                "error": err_str,
                "has_llm": _to_int(llm.get("calls_total"), 0) > 0,
                "llm_calls": _to_int(llm.get("calls_total"), 0),
                "llm_ok": _to_int(llm.get("succeeded"), 0),
                "llm_to": _to_int(llm.get("timed_out"), 0),
                "llm_fail": _to_int(llm.get("failed"), 0),
                "llm_retries": _to_int(llm.get("retry_calls"), 0),
                "llm_retry_sum": _to_int(llm.get("retry_count_sum"), 0),
                "llm_in_tok": _to_int(llm.get("input_tokens"), 0),
                "llm_out_tok": _to_int(llm.get("output_tokens"), 0),
                "llm_cache_tok": _to_int(llm.get("cache_read_tokens"), 0),
                "llm_cache_pct": _to_float(llm.get("cache_hit_rate_of_input_pct"), 0.0),
                "llm_missing_usage": _to_int(llm.get("missing_usage_calls"), 0),
                "llm_p50_ms": _to_opt_float(lat.get("p50_ms")),
                "llm_p95_ms": _to_opt_float(lat.get("p95_ms")),
                "llm_max_ms": _to_opt_float(lat.get("max_ms")),
                "llm_warm_pct": _to_opt_float(warm.get("reuse_rate_pct")),
                "llm_models": dict(_as_map(llm.get("models_used"))),
                "llm_failure_codes": dict(_as_map(llm.get("failure_codes"))),
                "resource_spans_count": _to_int(j.get("resource_spans_count"), 0),
                "span_cpu_s": _to_opt_float(span.get("max_thread_cpu_s")),
                "span_lread_b": _to_int(span.get("max_logical_read_bytes"), 0) if span else None,
                "span_pread_b": _to_int(span.get("max_physical_read_bytes"), 0) if span else None,
                "span_fsync": _to_int(span.get("fsync_phase_count"), 0) if span else 0,
                "span_lock_ms": _to_opt_float(span.get("lock_wait_max_ms")),
            }
        )

    # Deduplicated provenance notes
    provenance_notes: list[str] = []
    seen_notes: set[str] = set()
    for note in [str(x) for x in _as_list(extracted.get("data_provenance_and_known_gaps")) if x] + prov_notes_top:
        if note not in seen_notes:
            seen_notes.add(note)
            provenance_notes.append(note)

    raw_ret = (
        _as_map(run.get("retrieval_queries"))
        or _as_map(s4.get("retrieval_queries"))
        or _as_map(s2.get("retrieval_queries"))
    )
    norm_ret = _normalize_retrieval(raw_ret)
    job_counts = _compute_semantic_job_counts(run, enriched_jobs)
    dispatch_timing = _compute_dispatch_timing(run, parallel, enriched_jobs)

    return {
        "primary_run_id": primary_id,
        "run_order": run_order,
        "extracted_at_utc": str(extracted.get("extracted_at_utc") or ""),
        "run": run,
        "prev_run": prev_run,
        "next_run": next_run,
        "s2": s2,
        "s3_models": s3_models,
        "s4": s4,
        "s4_next": s4_next,
        "jobs": enriched_jobs,
        "retrieval": norm_ret,
        "job_counts": job_counts,
        "dispatch_timing": dispatch_timing,
        "provenance_notes": provenance_notes,
    }


# ---------------------------------------------------------------------------
# Dynamic Gate & Diagnostic Builders
# ---------------------------------------------------------------------------

def _build_health_gates(ctx: Mapping[str, Any]) -> list[dict[str, Any]]:
    run = ctx["run"]
    s4 = ctx["s4"]
    jobs = ctx["jobs"]
    llm = _as_map(run.get("llm"))
    jsnap = _as_map(run.get("jobs_snapshot"))
    gaps = _as_map(run.get("gaps"))
    cgroup = ctx["cgroup"]
    ret = ctx["retrieval"]
    jc = ctx["job_counts"]

    run_status = str(run.get("run_status") or "UNKNOWN").upper()
    failed_jobs = [j for j in jobs if str(j["terminal_status"]).upper() == "FAILED"]
    gaps_jobs = [j for j in jobs if str(j["terminal_status"]).upper() == "COMPLETED_WITH_GAPS"]
    total_jobs = jc["total"]
    completed_jobs = jc["completed"]
    inst_total = jc["instances_total"]
    retried_cnt = jc["retried_jobs"]
    remaining_jobs = _to_int(jsnap.get("remaining"), 0)
    inst_note = (
        f" · {inst_total} inst" + (f" ({retried_cnt} retried)" if retried_cnt > 0 else "")
        if inst_total > total_jobs or retried_cnt > 0
        else ""
    )

    # Gate 1: Run / Job Execution Status
    if failed_jobs or run_status == "FAILED":
        first_fail = failed_jobs[0]["job_id"] if failed_jobs else "run"
        g1_state = "fail"
        g1_metric = f"{len(failed_jobs)} failed" if failed_jobs else run_status
        g1_sub = f"{first_fail} ({completed_jobs}/{total_jobs} done)" if total_jobs else first_fail
        g1_facet = "failed"
    elif run_status in _NON_TERMINAL_STATUSES:
        g1_state = "unclear"
        g1_metric = run_status
        g1_sub = f"{completed_jobs}/{total_jobs} done · {remaining_jobs} left" if total_jobs else "In flight"
        g1_facet = "all"
    elif total_jobs == 0 and not jobs:
        g1_state = "unclear"
        g1_metric = "0 jobs"
        g1_sub = "No sealed job telemetry found"
        g1_facet = "all"
    elif gaps_jobs:
        g1_state = "warn"
        g1_metric = f"{completed_jobs}/{total_jobs}"
        g1_sub = f"0 failed · {len(gaps_jobs)} with gaps{inst_note}"
        g1_facet = "gaps"
    else:
        g1_state = "pass"
        g1_metric = f"{completed_jobs}/{total_jobs}"
        g1_sub = f"All scheduled jobs succeeded{inst_note}"
        g1_facet = "all"

    # Gate 2: LLM Timeouts & Retries
    calls_total = _to_int(llm.get("calls_total"), 0)
    timed_out = _to_int(llm.get("timed_out"), 0)
    failed_llm = _to_int(llm.get("failed"), 0)
    retry_calls = _to_int(llm.get("retry_calls"), 0)
    retry_sum = _to_int(llm.get("retry_count_sum"), 0)
    to_pct = (100.0 * timed_out / calls_total) if calls_total > 0 else 0.0
    if calls_total == 0:
        g2_state = "pass"
        g2_metric = "0 calls"
        g2_sub = "No LLM invocations in run"
        g2_facet = "all"
    elif timed_out > 0 or failed_llm > 0:
        g2_state = "fail" if (to_pct >= 5.0 or failed_llm > 0) else "warn"
        g2_metric = f"{timed_out} TO · {failed_llm} fail" if failed_llm else f"{timed_out} TO"
        g2_sub = f"{to_pct:.1f}% TO · {retry_calls} retried ({retry_sum}x)"
        g2_facet = "to" if timed_out > 0 else "llm"
    elif retry_calls > 0:
        g2_state = "warn"
        g2_metric = f"{retry_calls} retried"
        g2_sub = f"0 TO · {retry_sum} retry attempts"
        g2_facet = "llm"
    else:
        g2_state = "pass"
        g2_metric = f"{fmt_int(calls_total)} OK"
        g2_sub = "0 timeouts · 0 retries"
        g2_facet = "llm"

    # Gate 3: Prompt Cache Hit Rate
    cache_pct = _to_opt_float(llm.get("cache_hit_rate_of_input_pct"))
    cache_tok = _to_int(llm.get("cache_read_tokens"), 0)
    in_tok = _to_int(llm.get("input_tokens"), 0)
    if calls_total == 0 or in_tok == 0:
        g3_state = "unclear"
        g3_metric = "—"
        g3_sub = "No input tokens measured"
    elif (cache_pct or 0.0) >= 60.0:
        g3_state = "pass"
        g3_metric = f"{cache_pct:.1f}%"
        g3_sub = f"{fmt_tokens(cache_tok)} / {fmt_tokens(in_tok)} cached"
    elif (cache_pct or 0.0) >= 25.0:
        g3_state = "warn"
        g3_metric = f"{cache_pct:.1f}%"
        g3_sub = f"{fmt_tokens(cache_tok)} cached (moderate reuse)"
    else:
        g3_state = "warn"
        g3_metric = f"{(cache_pct or 0.0):.1f}%"
        g3_sub = f"{fmt_tokens(cache_tok)} cached (low prefix reuse)"

    # Gate 4: Token & Usage Accounting Custody
    missing_usage = _to_int(llm.get("missing_usage_calls"), 0)
    is_lb = bool(llm.get("usage_is_lower_bound")) or missing_usage > 0
    if calls_total == 0:
        g4_state = "pass"
        g4_metric = "N/A"
        g4_sub = "No LLM token receipts expected"
    elif is_lb:
        g4_state = "warn"
        g4_metric = f"{fmt_int(missing_usage)} unbilled"
        g4_sub = "Lower-bound token totals (≥ LB)"
    else:
        g4_state = "pass"
        g4_metric = "100% receipted"
        g4_sub = f"All {fmt_int(calls_total)} calls carry usage"

    # Gate 5: Producer Gaps
    total_gaps = _to_int(gaps.get("total_gaps"), 0)
    retryable_gaps = _to_int(gaps.get("retryable_gaps"), 0)
    prev_run = ctx["prev_run"]
    prev_gaps = _to_int(_as_map(prev_run.get("gaps")).get("total_gaps"), 0) if prev_run else None
    if total_gaps == 0:
        g5_state = "pass"
        g5_metric = "0 gaps"
        g5_sub = "Clean producer coverage"
    else:
        g5_state = "warn" if total_gaps < 200 else "fail"
        g5_metric = f"{fmt_int(total_gaps)} gaps"
        delta_s = f" ({_fmt_delta(total_gaps, prev_gaps)} vs prior)" if prev_gaps is not None else ""
        g5_sub = f"{fmt_int(retryable_gaps)} retryable{delta_s}"

    # Gate 6: Retrieval & Cgroup Headroom
    ret_total = _to_int(ret.get("total_queries"), 0)
    ret_snap_pct = _to_opt_float(ret.get("snapshot_hit_rate_pct"))
    oom_tot = _to_int(cgroup.get("oom_events"), 0) + _to_int(cgroup.get("oom_kill_events"), 0)
    peak_b = cgroup.get("memory_peak_bytes")
    headroom_pct = cgroup.get("memory_headroom_pct")
    if oom_tot > 0:
        g6_state = "fail"
        g6_metric = f"{oom_tot} OOM"
        g6_sub = f"Peak {_fmt_si_bytes(peak_b)} · check container limits"
    elif cgroup["present"] or ret_total > 0:
        g6_state = "warn" if (headroom_pct is not None and headroom_pct >= 80.0) else "pass"
        g6_metric = _fmt_si_bytes(peak_b) if peak_b is not None else f"{fmt_int(ret_total)} qry"
        parts = []
        if headroom_pct is not None:
            parts.append(f"{headroom_pct:.1f}% cap")
        if ret_snap_pct is not None:
            parts.append(f"{ret_snap_pct:.1f}% snap hit")
        if not parts:
            parts.append(f"{fmt_int(ret_total)} queries · 0 OOM")
        g6_sub = " · ".join(parts)
    else:
        g6_state = "unclear"
        g6_metric = "Unmeasured"
        g6_sub = "No cgroup or retrieval stats recorded"

    # Gate 7: Host / Daemon Instrumentation Boundary
    spans = _as_map(s4.get("resource_spans"))
    span_count = _to_int(spans.get("count"), 0)
    unavail_rss = spans.get("peak_rss_unavailable_reason")
    unavail_tot = spans.get("resource_totals_unavailable_reason")
    if unavail_rss or unavail_tot or s4.get("daemon_fd_host_rss_note"):
        g7_state = "unclear"
        g7_metric = f"{fmt_int(span_count)} spans"
        g7_sub = "Host RSS/FD not persisted; subprocess spans only"
    elif span_count > 0:
        g7_state = "pass"
        g7_metric = f"{fmt_int(span_count)} spans"
        g7_sub = "Subprocess resource spans recorded"
    else:
        g7_state = "unclear"
        g7_metric = "0 spans"
        g7_sub = "No resource spans persisted"

    return [
        {
            "id": "gate-exec",
            "title": "Execution Status",
            "state": g1_state,
            "metric": g1_metric,
            "sub": g1_sub,
            "target": "#sec-matrix",
            "facet": g1_facet,
        },
        {
            "id": "gate-llm",
            "title": "LLM Timeouts",
            "state": g2_state,
            "metric": g2_metric,
            "sub": g2_sub,
            "target": "#sec-llm",
            "facet": g2_facet,
        },
        {
            "id": "gate-cache",
            "title": "Prompt Cache",
            "state": g3_state,
            "metric": g3_metric,
            "sub": g3_sub,
            "target": "#sec-llm",
            "facet": "llm",
        },
        {
            "id": "gate-custody",
            "title": "Usage Custody",
            "state": g4_state,
            "metric": g4_metric,
            "sub": g4_sub,
            "target": "#sec-deepdive",
            "facet": "llm",
        },
        {
            "id": "gate-gaps",
            "title": "Producer Gaps",
            "state": g5_state,
            "metric": g5_metric,
            "sub": g5_sub,
            "target": "#sec-matrix",
            "facet": "gaps",
        },
        {
            "id": "gate-cgroup",
            "title": "Retrieval & Cgroup",
            "state": g6_state,
            "metric": g6_metric,
            "sub": g6_sub,
            "target": "#sec-subsystems",
            "facet": "spans",
        },
        {
            "id": "gate-host",
            "title": "Host Telemetry",
            "state": g7_state,
            "metric": g7_metric,
            "sub": g7_sub,
            "target": "#sec-deepdive",
            "facet": "spans",
        },
    ]


def _build_triage_rows(ctx: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Build dynamic Symptom -> Evidence -> Affected Jobs -> Runbook Action triage rows."""
    run = ctx["run"]
    s4 = ctx["s4"]
    jobs = ctx["jobs"]
    llm = _as_map(run.get("llm"))
    jsnap = _as_map(run.get("jobs_snapshot"))
    gaps = _as_map(run.get("gaps"))
    cgroup = ctx["cgroup"]

    rows: list[dict[str, Any]] = []

    # 1. Failed jobs
    failed_jobs = [j for j in jobs if str(j["terminal_status"]).upper() == "FAILED"]
    if failed_jobs:
        err_snippets = []
        for fj in failed_jobs[:3]:
            if fj["error"]:
                err_snippets.append(f"{fj['job_id']}: {fj['error'][:160]}")
        remaining = _to_int(jsnap.get("remaining"), 0)
        ev_text = (
            "; ".join(err_snippets)
            if err_snippets
            else f"{len(failed_jobs)} job instance(s) ended in terminal FAILED status."
        )
        if remaining > 0:
            ev_text += f" ({remaining} downstream job(s) remained unexecuted.)"
        rows.append(
            {
                "sev": "fail",
                "sev_label": "CRITICAL",
                "symptom": f"{len(failed_jobs)} Failed Job Instance{'s' if len(failed_jobs) != 1 else ''}",
                "evidence": ev_text,
                "affected_jobs": [j["job_id"] for j in failed_jobs[:6]],
                "static_chips": [f"+{remaining} unrun downstream"] if remaining > 0 else [],
                "action": "Inspect the failed job error and attempt status in Section 05, resolve the root defect, and perform targeted job-level re-execution preserving valid upstream outputs.",
                "target": "#sec-matrix",
                "facet": "failed",
            }
        )

    # 2. LLM Timeouts & Retries
    calls_total = _to_int(llm.get("calls_total"), 0)
    timed_out = _to_int(llm.get("timed_out"), 0)
    failed_llm = _to_int(llm.get("failed"), 0)
    retry_calls = _to_int(llm.get("retry_calls"), 0)
    retry_sum = _to_int(llm.get("retry_count_sum"), 0)
    if timed_out > 0 or failed_llm > 0:
        to_jobs = sorted(
            [j for j in jobs if j["llm_to"] > 0 or j["llm_fail"] > 0],
            key=lambda x: (-(x["llm_to"] + x["llm_fail"]), -x["llm_calls"], x["job_id"]),
        )
        to_pct = (100.0 * timed_out / calls_total) if calls_total > 0 else 0.0
        rows.append(
            {
                "sev": "fail" if (to_pct >= 5.0 or failed_llm > 0) else "warn",
                "sev_label": "HIGH" if (to_pct >= 5.0 or failed_llm > 0) else "WARN",
                "symptom": f"LLM Timeouts / Failures ({timed_out} TO, {failed_llm} Fail)",
                "evidence": (
                    f"{fmt_int(timed_out)} timed-out ({to_pct:.1f}%) and {fmt_int(failed_llm)} failed calls "
                    f"out of {fmt_int(calls_total)} total invocations; {fmt_int(retry_calls)} calls retried "
                    f"({fmt_int(retry_sum)} retry attempts)."
                ),
                "affected_jobs": [j["job_id"] for j in to_jobs[:6]],
                "static_chips": [],
                "action": "Review per-model p95/max latencies and failure codes in Section 04; verify per-lane timeout caps, prompt sizing, and failover concurrency.",
                "target": "#sec-matrix",
                "facet": "to" if timed_out > 0 else "llm",
            }
        )

    # 3. Missing usage / lower-bound token accounting
    missing_usage = _to_int(llm.get("missing_usage_calls"), 0)
    if missing_usage > 0 or bool(llm.get("usage_is_lower_bound")):
        mu_jobs = sorted(
            [j for j in jobs if j["llm_missing_usage"] > 0],
            key=lambda x: (-x["llm_missing_usage"], x["job_id"]),
        )
        rows.append(
            {
                "sev": "warn",
                "sev_label": "CUSTODY",
                "symptom": f"Lower-Bound Token Accounting ({fmt_int(missing_usage)} Calls Without Usage)",
                "evidence": (
                    f"{fmt_int(missing_usage)} of {fmt_int(calls_total)} model invocations lacked provider "
                    f"usage receipts (commonly timed-out or aborted calls). Reported token totals are lower bounds (≥ LB)."
                ),
                "affected_jobs": [j["job_id"] for j in mu_jobs[:6]],
                "static_chips": [],
                "action": "Treat reported token totals as strict lower bounds; never divide by total calls without excluding unreceipted invocations.",
                "target": "#sec-deepdive",
                "facet": "llm",
            }
        )

    # 4. Producer Gaps
    total_gaps = _to_int(gaps.get("total_gaps"), 0)
    retryable_gaps = _to_int(gaps.get("retryable_gaps"), 0)
    if total_gaps > 0:
        gap_jobs = sorted(
            [j for j in jobs if j["gap_count"] > 0],
            key=lambda x: (-x["gap_count"], x["job_id"]),
        )
        top_reason_items = list(_as_map(gaps.get("top_reasons")).items())[:2]
        top_reason_txt = "; ".join(f"{r[:90]} ({c}x)" for r, c in top_reason_items)
        rows.append(
            {
                "sev": "warn" if total_gaps < 200 else "fail",
                "sev_label": "COVERAGE",
                "symptom": f"Named Producer Coverage Gaps ({fmt_int(total_gaps)} Total)",
                "evidence": (
                    f"{fmt_int(total_gaps)} gap records ({fmt_int(retryable_gaps)} retryable) across "
                    f"{len(gap_jobs)} job instance(s)."
                    + (f" Top reasons: {top_reason_txt}." if top_reason_txt else "")
                ),
                "affected_jobs": [j["job_id"] for j in gap_jobs[:6]],
                "static_chips": [],
                "action": "Click any recurring gap reason in Subsystem D or Drawer 1 to isolate impacted jobs in the master matrix and separate expected gaps from actionable defects.",
                "target": "#sec-matrix",
                "facet": "gaps",
            }
        )

    # 5. Cgroup OOM / High Memory Pressure
    oom_tot = _to_int(cgroup.get("oom_events"), 0) + _to_int(cgroup.get("oom_kill_events"), 0)
    headroom = cgroup.get("memory_headroom_pct")
    if oom_tot > 0 or (headroom is not None and headroom >= 80.0):
        rows.append(
            {
                "sev": "fail" if oom_tot > 0 else "warn",
                "sev_label": "RESOURCE",
                "symptom": "Container Memory Pressure / OOM Events",
                "evidence": (
                    f"Cgroup peak {_fmt_si_bytes(cgroup.get('memory_peak_bytes'))} "
                    f"vs cap {_fmt_si_bytes(cgroup.get('memory_max_bytes'))} "
                    f"({_fmt_pct(headroom)}), OOM events={oom_tot}."
                ),
                "affected_jobs": ["job_tree_sitter_ast"] if any(j["job_id"] == "job_tree_sitter_ast" for j in jobs) else [],
                "static_chips": [],
                "action": "Inspect cgroup raw measurements in Drawer 3 and raise container memory allocation or reduce parser batch parallelism.",
                "target": "#sec-deepdive",
                "facet": "spans",
            }
        )

    # 6. Instrumentation / Host Telemetry Boundary (always surfaced as epistemic note if present)
    spans = _as_map(s4.get("resource_spans"))
    if spans.get("peak_rss_unavailable_reason") or spans.get("resource_totals_unavailable_reason") or s4.get("daemon_fd_host_rss_note"):
        reason_parts = [
            str(x)
            for x in (
                spans.get("peak_rss_unavailable_reason"),
                spans.get("resource_totals_unavailable_reason"),
                s4.get("daemon_fd_host_rss_note"),
            )
            if x
        ]
        rows.append(
            {
                "sev": "unclear",
                "sev_label": "BOUNDARY",
                "symptom": "Host-Wide Daemon RSS & FD Telemetry Not Persisted",
                "evidence": " ".join(reason_parts)[:260],
                "affected_jobs": [],
                "static_chips": ["Host / Daemon Scope"],
                "action": "Rely on per-subprocess resource spans (Drawer 3) and container cgroup peaks for measured bounds; treat host-level daemon memory/FD ceilings as unmeasured.",
                "target": "#sec-deepdive",
                "facet": "spans",
            }
        )

    if not rows:
        rows.append(
            {
                "sev": "pass",
                "sev_label": "NOMINAL",
                "symptom": "No Critical Execution, LLM, or Coverage Anomalies Detected",
                "evidence": (
                    f"{len(jobs)} job instance(s) inspected; {fmt_int(calls_total)} LLM calls, "
                    f"{fmt_int(total_gaps)} producer gaps."
                ),
                "affected_jobs": [],
                "static_chips": ["All Gates Nominal"],
                "action": "Verify findings quality and coverage completeness in downstream reporting artifacts.",
                "target": "#sec-matrix",
                "facet": "all",
            }
        )

    return rows


# ---------------------------------------------------------------------------
# Section Renderers
# ---------------------------------------------------------------------------

def _render_pulse_card(run_row: Mapping[str, Any], badge_label: str, card_cls: str, ref_gaps: int | None = None) -> str:
    rid = str(run_row.get("run_id") or "—")
    status = str(run_row.get("run_status") or "UNKNOWN").upper()
    is_live = bool(run_row.get("is_live_snapshot"))
    jsnap = _as_map(run_row.get("jobs_snapshot"))
    jfs = _as_map(run_row.get("jobs_filesystem_scan"))
    llm = _as_map(run_row.get("llm"))
    gaps = _as_map(run_row.get("gaps"))

    act_s = _to_opt_float(run_row.get("active_dispatch_wall_s"))
    cal_s = _to_opt_float(run_row.get("wall_clock_s")) or _to_opt_float(run_row.get("wall_clock_duration_s"))
    idle_s = _to_opt_float(run_row.get("inter_dispatch_idle_s")) or 0.0
    wall_s = act_s if (act_s and idle_s > 900.0) else (cal_s or act_s)
    jc_p = _compute_semantic_job_counts(run_row)
    completed = jc_p["completed"]
    total = jc_p["total"]
    failed_cnt = _to_int(_as_map(jsnap.get("by_status")).get("FAILED"), 0)
    calls = _to_int(llm.get("calls_total"), 0)
    to_cnt = _to_int(llm.get("timed_out"), 0)
    in_tok = _to_int(llm.get("input_tokens"), 0)
    out_tok = _to_int(llm.get("output_tokens"), 0)
    is_lb = bool(llm.get("usage_is_lower_bound")) or _to_int(llm.get("missing_usage_calls"), 0) > 0
    gap_tot = _to_int(gaps.get("total_gaps"), 0)
    gap_delta = f" ({_fmt_delta(gap_tot, ref_gaps)})" if ref_gaps is not None else ""

    st_cls = _status_badge_class(status)
    live_tag = ' <span class="badge b-teal">LIVE</span>' if is_live else ""

    return (
        f'<div class="pulse-card {esc(card_cls)}">'
        f'  <div class="pc-head">'
        f'    <span class="pc-role">{esc(badge_label)}</span>'
        f'    <span class="badge {st_cls}">{esc(status)}</span>{live_tag}'
        f'  </div>'
        f'  <div class="pc-id mono">{esc(rid)}</div>'
        f'  <div class="pc-stats">'
        f'    <div><span class="pc-k">Wall</span><span class="pc-v mono">{esc(fmt_dur(wall_s))}</span></div>'
        f'    <div><span class="pc-k">Jobs</span><span class="pc-v mono">{fmt_int(completed)}/{fmt_int(total)}'
        + (f' ({failed_cnt}F)' if failed_cnt else '')
        + f'</span></div>'
        f'    <div><span class="pc-k">LLM</span><span class="pc-v mono">{fmt_int(calls)}'
        + (f' ({to_cnt} TO)' if to_cnt else '')
        + f'</span></div>'
        f'    <div><span class="pc-k">Tokens</span><span class="pc-v mono">{esc(fmt_tokens(in_tok + out_tok, lower_bound=is_lb))}</span></div>'
        f'    <div><span class="pc-k">Gaps</span><span class="pc-v mono">{fmt_int(gap_tot)}{esc(gap_delta)}</span></div>'
        f'  </div>'
        f'</div>'
    )


def _render_subsystem_cards(ctx: Mapping[str, Any]) -> str:
    run = ctx["run"]
    s2 = ctx["s2"]
    s3_models = ctx["s3_models"]
    s4 = ctx["s4"]
    prev_run = ctx["prev_run"]
    cgroup = ctx["cgroup"]

    llm = _as_map(run.get("llm"))
    gaps = _as_map(run.get("gaps"))
    ret = ctx["retrieval"]
    wc = _as_map(s4.get("work_counters")) or _as_map(run.get("work_counters"))
    adm = _as_map(s4.get("resource_admissions"))
    spans = _as_map(s4.get("resource_spans"))

    # --- Subsystem A: LLM Reliability ---
    calls_total = _to_int(llm.get("calls_total"), 0)
    ok_cnt = _to_int(llm.get("succeeded"), 0)
    to_cnt = _to_int(llm.get("timed_out"), 0)
    fail_cnt = _to_int(llm.get("failed"), 0)
    other_cnt = max(0, calls_total - ok_cnt - to_cnt - fail_cnt)
    denom = calls_total or 1
    ok_w = 100.0 * ok_cnt / denom
    to_w = 100.0 * to_cnt / denom
    fail_w = 100.0 * (fail_cnt + other_cnt) / denom

    err_classes = _as_map(llm.get("error_classes"))
    fail_cats = _as_map(llm.get("failure_categories"))
    retry_reasons = _as_map(llm.get("retry_reasons"))
    failure_codes = _as_map(llm.get("failure_codes"))
    cyber_rej = _to_int(llm.get("cyber_filter_rejections"), 0)
    invalid_schema = _to_int(
        llm.get("invalid_output_calls")
        if llm.get("invalid_output_calls") is not None
        else (err_classes.get("ModelOutputError") or fail_cats.get("schema")),
        0,
    )
    rem_map = _as_map(llm.get("response_remediation"))
    ev_counts = _as_map(s4.get("event_counts")) or _as_map(run.get("event_counts"))
    rem_started = _to_int(
        rem_map.get("started")
        if rem_map.get("started") is not None
        else ev_counts.get("LLM_RESPONSE_REMEDIATION_STARTED"),
        0,
    )
    rem_succeeded = _to_int(
        rem_map.get("succeeded")
        if rem_map.get("succeeded") is not None
        else ev_counts.get("LLM_RESPONSE_REMEDIATION_SUCCEEDED"),
        0,
    )
    rem_exhausted = _to_int(
        rem_map.get("exhausted")
        if rem_map.get("exhausted") is not None
        else ev_counts.get("LLM_RESPONSE_REMEDIATION_EXHAUSTED"),
        0,
    )
    rem_input_shape = _to_int(
        rem_map.get("input_shape_remediated")
        if rem_map.get("input_shape_remediated") is not None
        else ev_counts.get("LLM_INPUT_SHAPE_REMEDIATED"),
        0,
    )

    if calls_total > 0:
        err_pills = "".join(
            f'<span class="mini-pill mp-amber">{esc(k)}: <strong>{fmt_int(v)}</strong></span>'
            for k, v in sorted(err_classes.items(), key=lambda kv: (-_to_int(kv[1]), str(kv[0])))[:6]
        )
        if cyber_rej > 0:
            err_pills += f'<span class="mini-pill mp-red">cyber_filter: <strong>{fmt_int(cyber_rej)}</strong></span>'
        if invalid_schema > 0:
            err_pills += f'<span class="mini-pill mp-red">invalid_output_calls: <strong>{fmt_int(invalid_schema)}</strong></span>'
        if rem_started > 0 or rem_succeeded > 0 or rem_exhausted > 0:
            err_pills += (
                f'<span class="mini-pill mp-teal">response_remediation: '
                f'<strong>{fmt_int(rem_started)} started / {fmt_int(rem_succeeded)} ok / {fmt_int(rem_exhausted)} exh</strong>'
                + (f' (+{fmt_int(rem_input_shape)} shape)' if rem_input_shape > 0 else '')
                + '</span>'
            )
        if not err_pills:
            err_pills = '<span class="mini-pill mp-green">0 error classes recorded</span>'

        rr_items = sorted(retry_reasons.items(), key=lambda kv: (-_to_int(kv[1]), str(kv[0])))[:4]
        rr_html = "".join(
            f'<div class="kv-row"><span class="kv-k mono">{esc(k)}</span><span class="kv-v mono">{fmt_int(v)}</span></div>'
            for k, v in rr_items
        ) or '<div class="empty-note">No retry reasons recorded.</div>'

        fc_items = sorted(failure_codes.items(), key=lambda kv: (-_to_int(kv[1]), str(kv[0])))[:4]
        fc_html = "".join(
            f'<div class="kv-row"><span class="kv-k mono">{esc(k)}</span><span class="kv-v mono">{fmt_int(v)}</span></div>'
            for k, v in fc_items
        ) or '<div class="empty-note">No failure codes recorded.</div>'

        sub_a_body = (
            f'<div class="sub-stat-row">'
            f'  <div><div class="ss-num" style="color:var(--green)">{fmt_int(ok_cnt)}</div><div class="ss-lbl">Succeeded ({ok_w:.1f}%)</div></div>'
            f'  <div><div class="ss-num" style="color:var(--amber)">{fmt_int(to_cnt)}</div><div class="ss-lbl">Timed Out ({to_w:.1f}%)</div></div>'
            f'  <div><div class="ss-num" style="color:var(--red)">{fmt_int(fail_cnt)}</div><div class="ss-lbl">Failed ({fail_w:.1f}%)</div></div>'
            f'</div>'
            f'<div class="stack-bar" title="OK {ok_cnt} · TO {to_cnt} · Fail {fail_cnt}">'
            f'  <span class="sb-seg" style="width:{ok_w:.2f}%;background:var(--green)"></span>'
            f'  <span class="sb-seg" style="width:{to_w:.2f}%;background:var(--amber)"></span>'
            f'  <span class="sb-seg" style="width:{fail_w:.2f}%;background:var(--red)"></span>'
            f'</div>'
            f'<div class="sub-label">Error Classes &amp; Rejections</div>'
            f'<div class="pill-wrap">{err_pills}</div>'
            f'<div class="sub-split">'
            f'  <div><div class="sub-label">Top Retry Reasons</div>{rr_html}</div>'
            f'  <div><div class="sub-label">Failure Codes</div>{fc_html}</div>'
            f'</div>'
        )
    else:
        sub_a_body = '<div class="empty-box">No LLM invocations recorded for this run (0 calls).</div>'

    # --- Subsystem B: Model Lanes & Pooling ---
    models_dict = _as_map(s3_models.get("models"))
    sorted_models = sorted(
        ((str(m), _as_map(d)) for m, d in models_dict.items()),
        key=lambda kv: (-_to_int(kv[1].get("calls_total"), 0), kv[0]),
    )
    lat_global = _as_map(llm.get("latency"))
    q_global = _as_map(llm.get("queue_delay"))
    warm_global = _as_map(llm.get("warm_client_reuse"))
    cs_global = _as_map(warm_global.get("cold_start_non_reused_ms")) or _as_map(llm.get("cold_start"))
    g_p50 = _to_opt_float(lat_global.get("p50_ms"))
    g_p95 = _to_opt_float(lat_global.get("p95_ms"))
    g_p90 = _to_opt_float(lat_global.get("p90_ms") or llm.get("p90_ms"))
    g_p90_est = False
    if g_p90 is None and g_p50 is not None and g_p95 is not None:
        g_p90 = g_p50 + (g_p95 - g_p50) * (40.0 / 45.0)
        g_p90_est = True

    if sorted_models:
        lane_rows = []
        for idx, (mname, mdata) in enumerate(sorted_models):
            _, dot_cls, _ = _MODEL_ACCENTS[idx % len(_MODEL_ACCENTS)]
            mc = _to_int(mdata.get("calls_total"), 0)
            mshare = (100.0 * mc / denom) if calls_total > 0 else 0.0
            mlat = _as_map(mdata.get("latency"))
            mcache = _to_opt_float(mdata.get("cache_hit_rate_of_input_pct"))
            mwarm = _to_opt_float(_as_map(mdata.get("warm_client_reuse")).get("reuse_rate_pct"))
            lane_rows.append(
                f'<div class="lane-row">'
                f'  <div class="lane-top"><span class="m-dot {dot_cls}"></span>'
                f'    <span class="lane-name mono">{esc(mname)}</span>'
                f'    <span class="lane-share mono">{fmt_int(mc)} ({mshare:.1f}%)</span></div>'
                f'  <div class="lane-meta mono">p50 {esc(fmt_ms(mlat.get("p50_ms")))} · p95 {esc(fmt_ms(mlat.get("p95_ms")))}'
                f' · cache {esc(_fmt_pct(mcache))} · warm {esc(_fmt_pct(mwarm))}</div>'
                f'</div>'
            )
        sub_b_body = (
            f'<div class="sub-stat-row">'
            f'  <div><div class="ss-num">{esc(fmt_ms(lat_global.get("p50_ms")))}</div><div class="ss-lbl">Global p50</div></div>'
            f'  <div><div class="ss-num">{esc(fmt_ms(lat_global.get("p95_ms")))}</div><div class="ss-lbl">Global p95</div></div>'
            f'  <div><div class="ss-num">{esc(_fmt_pct(_to_opt_float(warm_global.get("reuse_rate_pct"))))}</div><div class="ss-lbl">Warm Reuse</div></div>'
            f'</div>'
            f'<div class="kv-grid-2">'
            f'  <div class="kv-row"><span class="kv-k">Queue Delay p95</span><span class="kv-v mono">{esc(fmt_ms(q_global.get("p95_ms")))}</span></div>'
            f'  <div class="kv-row"><span class="kv-k">Cold Start p95</span><span class="kv-v mono">{esc(fmt_ms(cs_global.get("p95_ms")))}</span></div>'
            f'  <div class="kv-row"><span class="kv-k">Global p90{" (est)" if g_p90_est else ""}</span><span class="kv-v mono">{esc(fmt_ms(g_p90))}</span></div>'
            f'  <div class="kv-row"><span class="kv-k">Global Max</span><span class="kv-v mono">{esc(fmt_ms(lat_global.get("max_ms")))}</span></div>'
            f'</div>'
            f'<div class="sub-label">Active Model Lanes ({len(sorted_models)})</div>'
            f'<div class="lane-list">{"".join(lane_rows)}</div>'
        )
    else:
        sub_b_body = '<div class="empty-box">No model lane telemetry recorded for this run.</div>'

    # --- Subsystem C: Retrieval, Cgroups & I/O ---
    ret_total = _to_int(ret.get("total_queries"), 0)
    ret_snap = _to_opt_float(ret.get("snapshot_hit_rate_pct"))
    ret_shard = _to_opt_float(ret.get("shard_pruning_pct"))
    ret_route = _to_opt_float(ret.get("route_table_hit_rate_pct"))
    fsync_calls = sum(_to_int(v, 0) for k, v in wc.items() if "fsync" in str(k).lower())
    if fsync_calls == 0:
        fsync_calls = sum(_to_int(j.get("span_fsync"), 0) for j in ctx["jobs"])
    bytes_hashed = _to_int(wc.get("target_hash_bytes") or wc.get("target_bytes_hashed") or wc.get("bytes_hashed"), 0)
    entities_written = _to_int(wc.get("entities_written") or wc.get("graph_writes") or wc.get("code_graph_writes"), 0)
    copy_bytes = _to_int(wc.get("copy_bytes"), 0)
    native_out_bytes = _to_int(wc.get("native_output_bytes"), 0)
    adm_cnt = _to_int(adm.get("count"), 0)
    span_cnt = _to_int(spans.get("count"), 0)

    sub_c_body = (
        f'<div class="sub-stat-row">'
        f'  <div><div class="ss-num">{fmt_int(ret_total)}</div><div class="ss-lbl">Retrieval Queries</div></div>'
        f'  <div><div class="ss-num">{esc(_fmt_si_bytes(cgroup.get("memory_peak_bytes")))}</div><div class="ss-lbl">Max Cgroup Peak</div></div>'
        f'  <div><div class="ss-num">{fmt_int(fsync_calls)}</div><div class="ss-lbl">fsync Calls</div></div>'
        f'</div>'
        f'<div class="kv-grid-2">'
        f'  <div class="kv-row"><span class="kv-k">Snapshot Hit Rate</span><span class="kv-v mono">{esc(_fmt_pct(ret_snap))}</span></div>'
        f'  <div class="kv-row"><span class="kv-k">Shard Pruning</span><span class="kv-v mono">{esc(_fmt_pct(ret_shard))}</span></div>'
        f'  <div class="kv-row"><span class="kv-k">Route Table Hit</span><span class="kv-v mono">{esc(_fmt_pct(ret_route))}</span></div>'
        f'  <div class="kv-row"><span class="kv-k">Entities Written</span><span class="kv-v mono">{esc(fmt_int(entities_written) if entities_written else "—")}</span></div>'
        f'  <div class="kv-row"><span class="kv-k">Copy / Native Out</span><span class="kv-v mono">{esc((_fmt_si_bytes(copy_bytes) + " / " + _fmt_si_bytes(native_out_bytes)) if (copy_bytes or native_out_bytes) else "—")}</span></div>'
        f'  <div class="kv-row"><span class="kv-k">Target Hashed</span><span class="kv-v mono">{esc(_fmt_si_bytes(bytes_hashed) if bytes_hashed else "—")}</span></div>'
        f'  <div class="kv-row"><span class="kv-k">Admissions / Spans</span><span class="kv-v mono">{fmt_int(adm_cnt)} / {fmt_int(span_cnt)}</span></div>'
        f'  <div class="kv-row"><span class="kv-k">Tree-Sitter / OOM</span><span class="kv-v mono">{esc(fmt_int(cgroup.get("files_parsed")))} / {fmt_int(_to_int(cgroup.get("oom_events"), 0) + _to_int(cgroup.get("oom_kill_events"), 0))}</span></div>'
        f'</div>'
    )

    # --- Subsystem D: Coverage & Gaps ---
    gap_tot = _to_int(gaps.get("total_gaps"), 0)
    gap_retry = _to_int(gaps.get("retryable_gaps"), 0)
    gap_codes = _as_map(gaps.get("by_code"))
    top_reasons = _as_map(gaps.get("top_reasons")) or _as_map(_as_map(s4.get("gaps_summary")).get("top_25_reasons"))
    prev_gaps = _to_int(_as_map(prev_run.get("gaps")).get("total_gaps"), 0) if prev_run else None
    delta_txt = _fmt_delta(gap_tot, prev_gaps) if prev_gaps is not None else "—"

    code_pills = "".join(
        f'<span class="mini-pill mp-amber">{esc(k)}: <strong>{fmt_int(v)}</strong></span>'
        for k, v in sorted(gap_codes.items(), key=lambda kv: (-_to_int(kv[1]), str(kv[0])))[:6]
    ) or '<span class="mini-pill mp-green">0 gap codes</span>'

    sorted_reasons = sorted(top_reasons.items(), key=lambda kv: (-_to_int(kv[1]), str(kv[0])))[:8]
    max_r = max((_to_int(v, 0) for _, v in sorted_reasons), default=1) or 1
    reason_bars = []
    for r_txt, r_cnt in sorted_reasons:
        cnt_i = _to_int(r_cnt, 0)
        pct_w = max(4.0, 100.0 * cnt_i / max_r)
        reason_bars.append(
            f'<button type="button" class="gap-bar-btn" data-gap-reason="{esc(r_txt)}" '
            f'title="Filter Section 05 matrix by this gap reason">'
            f'  <div class="gb-top"><span class="gb-txt">{esc(r_txt)}</span>'
            f'    <span class="gb-cnt mono">{fmt_int(cnt_i)}</span></div>'
            f'  <div class="gb-track"><span class="gb-fill" style="width:{pct_w:.1f}%"></span></div>'
            f'</button>'
        )
    reasons_html = "".join(reason_bars) or '<div class="empty-note">No producer gaps recorded in this run.</div>'

    sub_d_body = (
        f'<div class="sub-stat-row">'
        f'  <div><div class="ss-num" style="color:{"var(--amber)" if gap_tot else "var(--green)"}">{fmt_int(gap_tot)}</div><div class="ss-lbl">Total Gaps</div></div>'
        f'  <div><div class="ss-num">{fmt_int(gap_retry)}</div><div class="ss-lbl">Retryable</div></div>'
        f'  <div><div class="ss-num">{esc(delta_txt)}</div><div class="ss-lbl">{"vs Prior Run" if prev_run else "Single Run"}</div></div>'
        f'</div>'
        f'<div class="sub-label">Gap Codes</div>'
        f'<div class="pill-wrap">{code_pills}</div>'
        f'<div class="sub-label">Top Recurring Reasons <span class="sub-hint">(click to filter matrix)</span></div>'
        f'<div class="gap-bars">{reasons_html}</div>'
    )

    return (
        f'<div class="subsystems-grid">'
        f'  <article class="sub-card"><header class="sub-head"><span class="sub-tag st-purple">SUBSYSTEM A</span><h3>LLM Reliability &amp; Error Taxonomy</h3></header><div class="sub-body">{sub_a_body}</div></article>'
        f'  <article class="sub-card"><header class="sub-head"><span class="sub-tag st-teal">SUBSYSTEM B</span><h3>Model Lanes, Pooling &amp; Latency</h3></header><div class="sub-body">{sub_b_body}</div></article>'
        f'  <article class="sub-card"><header class="sub-head"><span class="sub-tag st-blue">SUBSYSTEM C</span><h3>Retrieval, Cgroups &amp; Storage I/O</h3></header><div class="sub-body">{sub_c_body}</div></article>'
        f'  <article class="sub-card"><header class="sub-head"><span class="sub-tag st-amber">SUBSYSTEM D</span><h3>Producer Coverage &amp; Gap Drivers</h3></header><div class="sub-body">{sub_d_body}</div></article>'
        f'</div>'
    )


def _render_llm_section(ctx: Mapping[str, Any]) -> str:
    run = ctx["run"]
    s3_models = ctx["s3_models"]
    jobs = ctx["jobs"]
    llm = _as_map(run.get("llm"))
    models_dict = _as_map(s3_models.get("models"))
    failover = _as_map(s3_models.get("failover_analysis"))

    calls_total = _to_int(llm.get("calls_total"), 0)
    sorted_models = sorted(
        ((str(m), _as_map(d)) for m, d in models_dict.items()),
        key=lambda kv: (-_to_int(kv[1].get("calls_total"), 0), kv[0]),
    )

    # Dynamic shared latency scale across all observed models
    max_obs_ms = 0.0
    for _, mdata in sorted_models:
        mlat = _as_map(mdata.get("latency"))
        for k in ("p50_ms", "p90_ms", "p95_ms", "max_ms"):
            v = _to_opt_float(mlat.get(k))
            if v is not None and v > max_obs_ms:
                max_obs_ms = v
    lat_scale_max = max(max_obs_ms * 1.05, 1000.0)

    if sorted_models:
        cards_html: list[str] = []
        for idx, (mname, mdata) in enumerate(sorted_models):
            mc_cls, _, accent_var = _MODEL_ACCENTS[idx % len(_MODEL_ACCENTS)]
            mc = _to_int(mdata.get("calls_total"), 0)
            m_ok = _to_int(mdata.get("succeeded"), 0)
            m_to = _to_int(mdata.get("timed_out"), 0)
            m_fail = _to_int(mdata.get("failed"), 0)
            m_ret = _to_int(mdata.get("retry_calls"), 0)
            m_in = _to_int(mdata.get("input_tokens"), 0)
            m_out = _to_int(mdata.get("output_tokens"), 0)
            m_cache = _to_int(mdata.get("cache_read_tokens"), 0)
            m_cpct = _to_opt_float(mdata.get("cache_hit_rate_of_input_pct"))
            m_mu = _to_int(mdata.get("missing_usage_calls"), 0)
            m_lb = bool(mdata.get("usage_is_lower_bound")) or m_mu > 0
            m_lat = _as_map(mdata.get("latency"))
            m_warm = _as_map(mdata.get("warm_client_reuse"))
            m_share = (100.0 * mc / (calls_total or 1)) if calls_total > 0 else 0.0
            m_ok_pct = (100.0 * m_ok / (mc or 1)) if mc > 0 else 0.0

            lat_bars = []
            mp50 = _to_opt_float(m_lat.get("p50_ms"))
            mp95 = _to_opt_float(m_lat.get("p95_ms"))
            for label, key in (("p50", "p50_ms"), ("p90", "p90_ms"), ("p95", "p95_ms"), ("max", "max_ms")):
                v = _to_opt_float(m_lat.get(key))
                est_tag = ""
                if key == "p90_ms" and v is None and mp50 is not None and mp95 is not None:
                    v = mp50 + (mp95 - mp50) * (40.0 / 45.0)
                    est_tag = "~"
                w = min(100.0, max(1.5, 100.0 * (v or 0.0) / lat_scale_max)) if v is not None else 0.0
                lat_bars.append(
                    f'<div class="lat-row">'
                    f'  <span class="lat-k mono">{label}</span>'
                    f'  <div class="lat-track"><span class="lat-fill" style="width:{w:.1f}%;background:var(--{accent_var})"></span></div>'
                    f'  <span class="lat-v mono">{est_tag}{esc(fmt_ms(v))}</span>'
                    f'</div>'
                )

            by_job = _as_map(mdata.get("by_job_calls"))
            top_jobs = sorted(by_job.items(), key=lambda kv: (-_to_int(kv[1]), str(kv[0])))[:4]
            job_chips = "".join(
                f'<button type="button" class="job-chip" data-jump-job="{esc(jid)}">{esc(jid)} ({fmt_int(cnt)})</button>'
                for jid, cnt in top_jobs
            ) or '<span class="empty-note">Per-job breakdown unavailable</span>'

            cards_html.append(
                f'<article class="model-card {mc_cls}">'
                f'  <div class="mc-head">'
                f'    <div>'
                f'      <div class="mc-eyebrow">MODEL LANE #{idx + 1} · {m_share:.1f}% OF RUN CALLS</div>'
                f'      <h3 class="mc-title mono">{esc(mname)}</h3>'
                f'    </div>'
                f'    <span class="badge {"b-green" if m_to == 0 and m_fail == 0 else "b-amber"}">{m_ok_pct:.1f}% OK</span>'
                f'  </div>'
                f'  <div class="mc-kpi-grid">'
                f'    <div><div class="mk-v mono">{fmt_int(mc)}</div><div class="mk-k">Calls ({m_ok} OK · {m_to} TO · {m_fail} F)</div></div>'
                f'    <div><div class="mk-v mono">{esc(fmt_tokens(m_in + m_out, lower_bound=m_lb))}</div><div class="mk-k">Tokens ({esc(fmt_tokens(m_in))} in / {esc(fmt_tokens(m_out))} out)</div></div>'
                f'    <div><div class="mk-v mono">{esc(_fmt_pct(m_cpct))}</div><div class="mk-k">Prompt Cache ({esc(fmt_tokens(m_cache))} read)</div></div>'
                f'    <div><div class="mk-v mono">{esc(_fmt_pct(_to_opt_float(m_warm.get("reuse_rate_pct"))))}</div><div class="mk-k">Warm Reuse · {fmt_int(m_ret)} retried</div></div>'
                f'  </div>'
                f'  <div class="lat-head">LATENCY PROFILE <span class="mono">(SHARED 0–{esc(fmt_ms(lat_scale_max))} SCALE)</span></div>'
                f'  <div class="lat-bars">{"".join(lat_bars)}</div>'
                f'  <div class="mc-jobs"><span class="mc-jobs-lbl">Top Callers:</span> {job_chips}</div>'
                f'</article>'
            )

        models_grid_html = f'<div class="models-grid">{"".join(cards_html)}</div>'
    else:
        models_grid_html = '<div class="empty-box">No model invocations were recorded in this run.</div>'

    # Dynamic Failover & Dispatch Strip (rendered whenever multiple models or failover metrics exist)
    failover_html = ""
    model_shares = _as_map(failover.get("model_call_shares"))
    h_calls = _to_int(failover.get("hydrogen_calls"), 0)
    h_ret = _to_int(failover.get("hydrogen_retry_calls"), 0)
    h_first = _to_int(failover.get("hydrogen_first_attempt_calls"), 0)
    h_share = _to_opt_float(failover.get("hydrogen_share_pct"))
    if len(sorted_models) > 1 or h_calls > 0:
        if model_shares:
            share_pills = "".join(
                f'<span class="mini-pill mp-teal mono">{esc(m)}: <strong>{float(p):.1f}%</strong></span>'
                for m, p in sorted(model_shares.items(), key=lambda kv: (-_to_float(kv[1]), str(kv[0])))
            )
        else:
            share_pills = "".join(
                f'<span class="mini-pill mp-teal mono">{esc(m)}: <strong>{(100.0 * _to_int(d.get("calls_total")) / (calls_total or 1)):.1f}%</strong></span>'
                for m, d in sorted_models
            )
        extra_fo = ""
        if h_calls > 0:
            extra_fo = (
                f' · Secondary/Failover lane: <strong>{fmt_int(h_calls)}</strong> calls '
                f'({esc(_fmt_pct(h_share))}; {fmt_int(h_first)} first-attempt, {fmt_int(h_ret)} retry)'
            )
        refusals = _as_map(failover.get("refusal_fallback"))
        refused_requests = _to_int(refusals.get("refused_requests"), 0)
        if refused_requests > 0:
            unanswered = _to_int(refusals.get("unanswered_requests"), 0)
            extra_fo += (
                f' · Refused requests: <strong>{fmt_int(refused_requests)}</strong> '
                f'({fmt_int(refused_requests - unanswered)} answered by a fallback model, '
                f'{fmt_int(unanswered)} by none)'
            )
        failover_html = (
            f'<div class="failover-bar">'
            f'  <span class="fo-lbl">DISPATCH &amp; FAILOVER MIX</span>'
            f'  <div class="fo-content">{share_pills}<span class="fo-meta">{extra_fo}</span></div>'
            f'</div>'
        )

    # Per-Job LLM Telemetry Table
    llm_jobs = sorted(
        [j for j in jobs if j["has_llm"] and not j.get("llm_invocations_shared")],
        key=lambda x: (-x["llm_calls"], -(x["llm_in_tok"] + x["llm_out_tok"]), x["job_id"]),
    )
    if llm_jobs:
        trows = []
        tot_calls = tot_ok = tot_to = tot_fail = tot_ret = tot_in = tot_out = tot_cache = tot_mu = 0
        for j in llm_jobs:
            tot_calls += j["llm_calls"]
            tot_ok += j["llm_ok"]
            tot_to += j["llm_to"]
            tot_fail += j["llm_fail"]
            tot_ret += j["llm_retries"]
            tot_in += j["llm_in_tok"]
            tot_out += j["llm_out_tok"]
            tot_cache += j["llm_cache_tok"]
            tot_mu += j["llm_missing_usage"]
            models_str = ", ".join(
                f"{m} ({fmt_int(c)})"
                for m, c in sorted(j["llm_models"].items(), key=lambda kv: (-_to_int(kv[1]), str(kv[0])))[:3]
            ) or "—"
            j_lb = j["llm_missing_usage"] > 0
            trows.append(
                f'<tr class="llm-jump-row" data-jump-job="{esc(j["job_id"])}" title="Jump to {esc(j["job_id"])} in master matrix">'
                f'  <td class="mono"><strong>{esc(j["job_id"])}</strong>'
                + (f' <span class="muted">[{esc(j["instance"])}]</span>' if j["instance"] != "default" else '')
                + f'</td>'
                f'  <td class="mono">{esc(models_str)}</td>'
                f'  <td class="num mono">{fmt_int(j["llm_calls"])}</td>'
                f'  <td class="num mono" style="color:var(--green)">{fmt_int(j["llm_ok"])}</td>'
                f'  <td class="num mono" style="color:{"var(--amber)" if j["llm_to"] else "var(--slate-muted)"}">{fmt_int(j["llm_to"])}</td>'
                f'  <td class="num mono" style="color:{"var(--red)" if j["llm_fail"] else "var(--slate-muted)"}">{fmt_int(j["llm_fail"])}</td>'
                f'  <td class="num mono">{fmt_int(j["llm_retries"])}</td>'
                f'  <td class="num mono">{esc(fmt_tokens(j["llm_in_tok"], lower_bound=j_lb))}</td>'
                f'  <td class="num mono">{esc(fmt_tokens(j["llm_out_tok"], lower_bound=j_lb))}</td>'
                f'  <td class="num mono">{esc(_fmt_pct(j["llm_cache_pct"]))}</td>'
                f'  <td class="num mono">{esc(fmt_ms(j["llm_p50_ms"]))}</td>'
                f'  <td class="num mono">{esc(fmt_ms(j["llm_p95_ms"]))}</td>'
                f'  <td class="num mono">{esc(_fmt_pct(j["llm_warm_pct"]))}</td>'
                f'</tr>'
            )
        tot_cpct = (100.0 * tot_cache / tot_in) if tot_in > 0 else 0.0
        tot_lb = tot_mu > 0 or bool(llm.get("usage_is_lower_bound"))
        llm_table_html = (
            f'<div class="tbl-wrap">'
            f'  <table class="data-tbl">'
            f'    <thead><tr>'
            f'      <th>Job</th><th>Models Used</th><th class="num">Calls</th><th class="num">OK</th>'
            f'      <th class="num">TO</th><th class="num">Fail</th><th class="num">Retries</th>'
            f'      <th class="num">Input Tok</th><th class="num">Output Tok</th><th class="num">Cache %</th>'
            f'      <th class="num">p50</th><th class="num">p95</th><th class="num">Warm %</th>'
            f'    </tr></thead>'
            f'    <tbody>{"".join(trows)}</tbody>'
            f'    <tfoot><tr>'
            f'      <td colspan="2"><strong>Run LLM Total ({len(llm_jobs)} active jobs)</strong></td>'
            f'      <td class="num mono"><strong>{fmt_int(tot_calls)}</strong></td>'
            f'      <td class="num mono"><strong>{fmt_int(tot_ok)}</strong></td>'
            f'      <td class="num mono"><strong>{fmt_int(tot_to)}</strong></td>'
            f'      <td class="num mono"><strong>{fmt_int(tot_fail)}</strong></td>'
            f'      <td class="num mono"><strong>{fmt_int(tot_ret)}</strong></td>'
            f'      <td class="num mono"><strong>{esc(fmt_tokens(tot_in, lower_bound=tot_lb))}</strong></td>'
            f'      <td class="num mono"><strong>{esc(fmt_tokens(tot_out, lower_bound=tot_lb))}</strong></td>'
            f'      <td class="num mono"><strong>{tot_cpct:.1f}%</strong></td>'
            f'      <td class="num mono">{esc(fmt_ms(_as_map(llm.get("latency")).get("p50_ms")))}</td>'
            f'      <td class="num mono">{esc(fmt_ms(_as_map(llm.get("latency")).get("p95_ms")))}</td>'
            f'      <td class="num mono">{esc(_fmt_pct(_to_opt_float(_as_map(llm.get("warm_client_reuse")).get("reuse_rate_pct"))))}</td>'
            f'    </tr></tfoot>'
            f'  </table>'
            f'</div>'
        )
    else:
        llm_table_html = '<div class="empty-box">No jobs executed LLM invocations in this run.</div>'

    return f"{models_grid_html}{failover_html}<h3 class=\"sub-h3\">Per-Job LLM Telemetry Breakdown <span class=\"muted-sm\">(click any row to jump to matrix)</span></h3>{llm_table_html}"


def _render_matrix_section(ctx: Mapping[str, Any]) -> str:
    jobs = ctx["jobs"]
    s2 = ctx["s2"]
    parallel = _as_map(s2.get("parallelization"))
    cp_jobs = [str(x) for x in _as_list(parallel.get("critical_path_jobs")) if x]
    cp_inst_cnt = sum(1 for j in jobs if j["on_critical_path"])

    # Build stage summary cards (all 6 canonical stages + Other if any unmapped jobs exist)
    stage_order: list[tuple[str, str]] = [(code, name) for code, name, _ in PIPELINE_STAGES]
    if any(j["stage_code"] == "Other" for j in jobs):
        stage_order.append(("Other", "Other"))

    stage_cards = []
    stage_opts = ['<option value="all">All Stages</option>']
    for scode, sname in stage_order:
        sjobs = [j for j in jobs if j["stage_code"] == scode]
        sdur = sum(j["duration_s"] for j in sjobs)
        sfail = sum(1 for j in sjobs if str(j["terminal_status"]).upper() == "FAILED")
        sgaps = sum(j["gap_count"] for j in sjobs)
        sllm = sum(j["llm_calls"] for j in sjobs if not j.get("llm_invocations_shared"))
        stage_opts.append(f'<option value="{esc(scode)}">{esc(scode)} · {esc(sname)} ({len(sjobs)})</option>')
        stage_cards.append(
            f'<button type="button" class="stage-card" data-stage="{esc(scode)}">'
            f'  <div class="sc-top"><span class="sc-code">{esc(scode)}</span>'
            + (f'<span class="badge b-red">{sfail}F</span>' if sfail else f'<span class="sc-cnt mono">{len(sjobs)}</span>')
            + f'</div>'
            f'  <div class="sc-name">{esc(sname)}</div>'
            f'  <div class="sc-meta mono">{esc(fmt_dur(sdur) if sjobs else "0.0s")} · {fmt_int(sllm)} LLM · {fmt_int(sgaps)} gaps</div>'
            f'</button>'
        )

    # Facet counts
    n_all = len(jobs)
    n_failed = sum(1 for j in jobs if str(j["terminal_status"]).upper() == "FAILED")
    n_gaps = sum(1 for j in jobs if j["gap_count"] > 0 or str(j["terminal_status"]).upper() == "COMPLETED_WITH_GAPS")
    n_llm = sum(1 for j in jobs if j["has_llm"])
    n_to = sum(1 for j in jobs if j["llm_to"] > 0 or j["llm_fail"] > 0)
    n_crit = cp_inst_cnt
    n_spans = sum(1 for j in jobs if j["resource_spans_count"] > 0)

    # Server-rendered initial rows (so the HTML is immediately readable even without JS)
    max_dur = max((j["duration_s"] for j in jobs), default=1.0) or 1.0
    init_rows = []
    tot_dur = 0.0
    tot_calls = tot_to = tot_in = tot_out = tot_gaps = tot_spans = 0
    for idx, j in enumerate(jobs):
        tot_dur += j["duration_s"]
        if not j.get("llm_invocations_shared"):
            tot_calls += j["llm_calls"]
            tot_to += j["llm_to"]
            tot_in += j["llm_in_tok"]
            tot_out += j["llm_out_tok"]
        tot_gaps += j["gap_count"]
        tot_spans += j["resource_spans_count"]
        dur_pct = min(100.0, max(2.0, 100.0 * j["duration_s"] / max_dur)) if j["duration_s"] > 0 else 0.0
        st_cls = _status_badge_class(j["terminal_status"])
        cp_badge = (
            f'<span class="cp-badge" title="On critical path ({len(cp_jobs)} jobs / {cp_inst_cnt} instances)">CP</span>'
            if j["on_critical_path"]
            else ""
        )
        j_lb = j["llm_missing_usage"] > 0
        span_cpu_str = f"{j['span_cpu_s']:.2f}s" if j["span_cpu_s"] is not None else "—"
        init_rows.append(
            f'<tr class="m-row" data-idx="{idx}" data-job-id="{esc(j["job_id"])}">'
            f'  <td class="exp-col"><button type="button" class="exp-btn" aria-expanded="false" title="Expand job drilldown">+</button></td>'
            f'  <td class="mono job-col"><strong>{esc(j["job_id"])}</strong> {cp_badge}'
            + (f'<div class="inst-sub">{esc(j["instance"])}</div>' if j["instance"] != "default" else '')
            + f'</td>'
            f'  <td><span class="st-pill">{esc(j["stage_code"])}</span></td>'
            f'  <td><span class="badge {st_cls}">{esc(_status_short(j["terminal_status"]))}</span></td>'
            f'  <td class="num mono">{esc(j["attempt"] or "—")}</td>'
            f'  <td class="num mono"><div class="dur-cell"><span>{esc(fmt_dur(j["duration_s"]) if j["duration_known"] else "—")}</span>'
            f'    <span class="dur-bar"><span style="width:{dur_pct:.1f}%"></span></span></div></td>'
            f'  <td class="num mono">{fmt_int(j["llm_calls"]) if j["has_llm"] else "—"}</td>'
            f'  <td class="num mono" style="color:{"var(--amber)" if j["llm_to"] else "inherit"}">{fmt_int(j["llm_to"]) if j["has_llm"] else "—"}</td>'
            f'  <td class="num mono">{esc(fmt_tokens(j["llm_in_tok"], lower_bound=j_lb)) if j["has_llm"] else "—"}</td>'
            f'  <td class="num mono">{esc(fmt_tokens(j["llm_out_tok"], lower_bound=j_lb)) if j["has_llm"] else "—"}</td>'
            f'  <td class="num mono">{esc(_fmt_pct(j["llm_cache_pct"])) if j["has_llm"] else "—"}</td>'
            f'  <td class="num mono">{esc(fmt_ms(j["llm_p95_ms"])) if j["llm_p95_ms"] is not None else "—"}</td>'
            f'  <td class="num mono" style="color:{"var(--amber)" if j["gap_count"] else "inherit"}">{fmt_int(j["gap_count"])}</td>'
            f'  <td class="num mono">{fmt_int(j["resource_spans_count"])}</td>'
            f'  <td class="num mono">{esc(span_cpu_str)}</td>'
            f'</tr>'
        )

    if not init_rows:
        init_rows.append(
            '<tr><td colspan="15" class="empty-cell">No job instances recorded in this run.</td></tr>'
        )

    return (
        f'<div class="stage-strip" id="stage-strip">{"".join(stage_cards)}</div>'
        f'<div class="toolbar" id="matrix-toolbar">'
        f'  <div class="tb-row">'
        f'    <div class="search-wrap">'
        f'      <input type="search" id="m-search" placeholder="Filter job, stage, error, gap reason... (press /)" autocomplete="off" />'
        f'    </div>'
        f'    <select id="m-stage" aria-label="Filter by pipeline stage">{"".join(stage_opts)}</select>'
        f'    <button type="button" class="tb-btn" id="m-reset">Reset</button>'
        f'    <span class="active-chip" id="m-gap-chip" hidden><span id="m-gap-chip-txt"></span> <button type="button" id="m-gap-chip-clear" aria-label="Clear gap filter">×</button></span>'
        f'    <div class="tb-spacer"></div>'
        f'    <button type="button" class="tb-btn" id="m-expand-vis">Expand Visible</button>'
        f'    <button type="button" class="tb-btn" id="m-collapse-all">Collapse All</button>'
        f'    <button type="button" class="tb-btn tb-teal" id="m-export-csv">Export CSV</button>'
        f'    <button type="button" class="tb-btn" id="m-export-json">JSON</button>'
        f'    <button type="button" class="tb-btn" id="m-copy-md">Copy MD</button>'
        f'  </div>'
        f'  <div class="facet-row" id="facet-row">'
        f'    <button type="button" class="facet active" data-facet="all">All <span class="fc mono">{n_all}</span></button>'
        f'    <button type="button" class="facet f-red" data-facet="failed">Failed <span class="fc mono">{n_failed}</span></button>'
        f'    <button type="button" class="facet f-amber" data-facet="gaps">Has Gaps <span class="fc mono">{n_gaps}</span></button>'
        f'    <button type="button" class="facet f-purple" data-facet="llm">Has LLM <span class="fc mono">{n_llm}</span></button>'
        f'    <button type="button" class="facet f-amber" data-facet="to">LLM TO/Fail <span class="fc mono">{n_to}</span></button>'
        f'    <button type="button" class="facet f-teal" data-facet="crit">Critical Path <span class="fc mono">{n_crit}</span></button>'
        f'    <button type="button" class="facet f-blue" data-facet="spans">Has Spans <span class="fc mono">{n_spans}</span></button>'
        f'    <span class="vis-count mono" id="m-vis-count">Showing {n_all} of {n_all}</span>'
        f'  </div>'
        f'</div>'
        f'<div class="tbl-wrap matrix-wrap">'
        f'  <table class="data-tbl matrix-tbl" id="master-matrix">'
        f'    <thead><tr>'
        f'      <th class="exp-col"></th>'
        f'      <th class="sortable" data-sort="job_id">Job / Instance</th>'
        f'      <th class="sortable" data-sort="stage_code">Stage</th>'
        f'      <th class="sortable" data-sort="terminal_status">Status</th>'
        f'      <th class="num sortable" data-sort="attempt">Att</th>'
        f'      <th class="num sortable" data-sort="duration_s">Duration</th>'
        f'      <th class="num sortable" data-sort="llm_calls">LLM</th>'
        f'      <th class="num sortable" data-sort="llm_to">TO</th>'
        f'      <th class="num sortable" data-sort="llm_in_tok">In Tok</th>'
        f'      <th class="num sortable" data-sort="llm_out_tok">Out Tok</th>'
        f'      <th class="num sortable" data-sort="llm_cache_pct">Cache</th>'
        f'      <th class="num sortable" data-sort="llm_p95_ms">p95</th>'
        f'      <th class="num sortable" data-sort="gap_count">Gaps</th>'
        f'      <th class="num sortable" data-sort="resource_spans_count">Spans</th>'
        f'      <th class="num sortable" data-sort="span_cpu_s">CPU</th>'
        f'    </tr></thead>'
        f'    <tbody id="m-tbody">{"".join(init_rows)}</tbody>'
        f'    <tfoot id="m-tfoot"><tr>'
        f'      <td colspan="5"><strong>Visible Total ({n_all} instances)</strong></td>'
        f'      <td class="num mono"><strong>{esc(fmt_dur(tot_dur))}</strong></td>'
        f'      <td class="num mono"><strong>{fmt_int(tot_calls)}</strong></td>'
        f'      <td class="num mono"><strong>{fmt_int(tot_to)}</strong></td>'
        f'      <td class="num mono"><strong>{esc(fmt_tokens(tot_in))}</strong></td>'
        f'      <td class="num mono"><strong>{esc(fmt_tokens(tot_out))}</strong></td>'
        f'      <td class="num mono">—</td><td class="num mono">—</td>'
        f'      <td class="num mono"><strong>{fmt_int(tot_gaps)}</strong></td>'
        f'      <td class="num mono"><strong>{fmt_int(tot_spans)}</strong></td>'
        f'      <td class="num mono">—</td>'
        f'    </tr></tfoot>'
        f'  </table>'
        f'</div>'
    )


def _render_deepdive_section(ctx: Mapping[str, Any]) -> str:
    run = ctx["run"]
    s2 = ctx["s2"]
    s4 = ctx["s4"]
    cgroup = ctx["cgroup"]
    llm = _as_map(run.get("llm"))
    gaps_sum = _as_map(s4.get("gaps_summary"))
    adm = _as_map(s4.get("resource_admissions"))
    wpc = _as_map(s4.get("worker_pool_config"))
    wc = _as_map(s4.get("work_counters"))
    spans = _as_map(s4.get("resource_spans"))
    tool_calls = _as_map(s4.get("tool_calls")) or _as_map(s2.get("tool_calls"))
    codeql_totals = _as_map(s2.get("codeql_totals"))
    club_metrics = _as_map(s4.get("club_coordination_metrics"))

    calls_total = _to_int(llm.get("calls_total"), 0)
    missing_usage = _to_int(llm.get("missing_usage_calls"), 0)
    in_tok = _to_int(llm.get("input_tokens"), 0)
    out_tok = _to_int(llm.get("output_tokens"), 0)
    cache_tok = _to_int(llm.get("cache_read_tokens"), 0)
    is_lb = bool(llm.get("usage_is_lower_bound")) or missing_usage > 0

    # --- 2 Epistemic Custody Boxes ---
    if calls_total == 0:
        custody_llm_text = (
            "No LLM invocations were executed in this run (0 calls). Token and cache totals are zero by direct observation."
        )
    elif is_lb:
        custody_llm_text = (
            f"Of {fmt_int(calls_total)} total LLM invocations, <strong>{fmt_int(missing_usage)}</strong> lacked provider usage receipts "
            f"(typically timed-out or aborted calls). Reported totals ({esc(fmt_tokens(in_tok, lower_bound=True))} input, "
            f"{esc(fmt_tokens(out_tok, lower_bound=True))} output, {esc(fmt_tokens(cache_tok, lower_bound=True))} cache read) "
            f"are verified strict <strong>lower bounds (≥ LB)</strong> — actual billed consumption may be higher."
        )
    else:
        custody_llm_text = (
            f"All <strong>{fmt_int(calls_total)}</strong> recorded LLM invocations carried usage receipts "
            f"({esc(fmt_tokens(in_tok))} input, {esc(fmt_tokens(out_tok))} output, {esc(fmt_tokens(cache_tok))} cache read). "
            f"No unreceipted lower-bound gap was observed."
        )

    span_cnt = _to_int(spans.get("count"), 0)
    host_note = str(
        s4.get("daemon_fd_host_rss_note")
        or spans.get("peak_rss_unavailable_reason")
        or spans.get("resource_totals_unavailable_reason")
        or "Subprocess resource spans and container cgroup peaks are measured per job; host-wide daemon RSS/FD telemetry is outside run-scoped telemetry files."
    )
    custody_boxes = (
        f'<div class="custody-grid">'
        f'  <div class="custody-box {"cb-amber" if is_lb else "cb-green"}">'
        f'    <div class="cb-head"><span class="badge {"b-amber" if is_lb else "b-green"}">EPISTEMIC CUSTODY · TOKENS</span></div>'
        f'    <p>{custody_llm_text}</p>'
        f'  </div>'
        f'  <div class="custody-box cb-slate">'
        f'    <div class="cb-head"><span class="badge b-slate">INSTRUMENTATION BOUNDARY · HOST &amp; CGROUPS</span></div>'
        f'    <p>{esc(host_note)} Recorded spans: <strong class="mono">{fmt_int(span_cnt)}</strong>; '
        f'cgroup peak: <strong class="mono">{esc(_fmt_si_bytes(cgroup.get("memory_peak_bytes")))}</strong>.</p>'
        f'  </div>'
        f'</div>'
    )

    # --- Drawer 1: Normalized Producer Gap Reasons & Top 15 Affected Jobs ---
    top_reasons = _as_map(gaps_sum.get("top_25_reasons")) or _as_map(_as_map(run.get("gaps")).get("top_reasons"))
    d1_reasons = "".join(
        f'<tr><td class="mono"><button type="button" class="link-btn" data-gap-reason="{esc(r)}">{esc(r)}</button></td>'
        f'<td class="num mono">{fmt_int(c)}</td></tr>'
        for r, c in sorted(top_reasons.items(), key=lambda kv: (-_to_int(kv[1]), str(kv[0])))[:25]
    ) or '<tr><td colspan="2" class="empty-cell">No producer gap reasons recorded.</td></tr>'

    aff_jobs = _as_list(gaps_sum.get("affected_jobs_ranked"))
    if not aff_jobs:
        aff_jobs = [
            {"job_id": j["job_id"], "gap_count": j["gap_count"], "retryable_gap_count": j["retryable_gap_count"]}
            for j in sorted(ctx["jobs"], key=lambda x: (-x["gap_count"], x["job_id"]))
            if j["gap_count"] > 0
        ]
    d1_jobs = "".join(
        f'<tr><td class="mono"><button type="button" class="job-chip" data-jump-job="{esc(a.get("job_id"))}">{esc(a.get("job_id"))}</button></td>'
        f'<td class="num mono">{fmt_int(a.get("gap_count"))}</td>'
        f'<td class="num mono">{fmt_int(a.get("retryable_gap_count") or 0)}</td></tr>'
        for a in aff_jobs[:15]
        if isinstance(a, Mapping)
    ) or '<tr><td colspan="3" class="empty-cell">No affected jobs with gaps.</td></tr>'

    drawer1 = (
        f'<details class="drawer">'
        f'  <summary><span>Drawer 1 · Top Normalized Producer Gap Reasons &amp; Top 15 Affected Jobs</span>'
        f'    <span class="dr-meta mono">{fmt_int(_to_int(gaps_sum.get("total_gaps") or _as_map(run.get("gaps")).get("total_gaps"), 0))} total gaps</span></summary>'
        f'  <div class="drawer-body split-2">'
        f'    <div><h4>Top Recurring Gap Reasons (click to filter matrix)</h4>'
        f'      <table class="data-tbl compact"><thead><tr><th>Normalized Reason</th><th class="num">Count</th></tr></thead><tbody>{d1_reasons}</tbody></table></div>'
        f'    <div><h4>Top 15 Affected Jobs</h4>'
        f'      <table class="data-tbl compact"><thead><tr><th>Job</th><th class="num">Gaps</th><th class="num">Retryable</th></tr></thead><tbody>{d1_jobs}</tbody></table></div>'
        f'  </div>'
        f'</details>'
    )

    # --- Drawer 2: Resource Admissions by Stage & Worker Pool / Concurrency Config ---
    by_stage = _as_map(adm.get("by_stage"))
    d2_adm = "".join(
        f'<tr><td class="mono">{esc(st)}</td><td class="num mono">{fmt_int(cnt)}</td></tr>'
        for st, cnt in sorted(by_stage.items(), key=lambda kv: (-_to_int(kv[1]), str(kv[0])))
    ) or '<tr><td colspan="2" class="empty-cell">No stage admission counts persisted.</td></tr>'

    def _flatten_cfg(obj: Mapping[str, Any], prefix: str = "") -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        for k, v in sorted(obj.items()):
            fk = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, Mapping):
                out.extend(_flatten_cfg(v, fk))
            else:
                out.append((fk, str(v)))
        return out

    flat_wpc = _flatten_cfg(wpc)
    d2_cfg = "".join(
        f'<tr><td class="mono">{esc(k)}</td><td class="num mono">{esc(v)}</td></tr>'
        for k, v in flat_wpc[:40]
    ) or '<tr><td colspan="2" class="empty-cell">Worker pool configuration not recorded in bundle.</td></tr>'

    q_adm = _as_map(adm.get("queue_delay"))
    drawer2 = (
        f'<details class="drawer">'
        f'  <summary><span>Drawer 2 · Resource Admissions by Stage &amp; Worker Pool Concurrency</span>'
        f'    <span class="dr-meta mono">{fmt_int(_to_int(adm.get("count"), 0))} admissions · q-p95 {esc(fmt_ms(q_adm.get("p95_ms")))}</span></summary>'
        f'  <div class="drawer-body split-2">'
        f'    <div><h4>Admissions by Stage (max CPU: {esc(str(adm.get("max_reserved_cpu") if adm.get("max_reserved_cpu") is not None else "—"))}, max Mem MB: {esc(str(adm.get("max_reserved_memory_mb") if adm.get("max_reserved_memory_mb") is not None else "—"))})</h4>'
        f'      <table class="data-tbl compact"><thead><tr><th>Stage</th><th class="num">Admissions</th></tr></thead><tbody>{d2_adm}</tbody></table></div>'
        f'    <div><h4>Configured Dagster Pools &amp; Concurrency Knobs</h4>'
        f'      <table class="data-tbl compact"><thead><tr><th>Knob</th><th class="num">Value</th></tr></thead><tbody>{d2_cfg}</tbody></table></div>'
        f'  </div>'
        f'</details>'
    )

    # --- Drawer 3: Work Counters, Cgroup Raw Measurements, Top 10 Resource Spans, Tool Calls, CodeQL, Club ---
    d3_wc = "".join(
        f'<tr><td class="mono">{esc(k)}</td><td class="num mono">{esc(fmt_int(v) if isinstance(v, (int, float)) else str(v))}</td></tr>'
        for k, v in sorted(wc.items())
    ) or '<tr><td colspan="2" class="empty-cell">No work counters persisted.</td></tr>'

    cg_rows = [
        ("Invocations", fmt_int(cgroup.get("invocations")) if cgroup["present"] else "—"),
        ("Files Parsed", fmt_int(cgroup.get("files_parsed")) if cgroup.get("files_parsed") is not None else "—"),
        ("Memory Peak (SI / IEC)", f"{_fmt_si_bytes(cgroup.get('memory_peak_bytes'))} ({_fmt_iec_bytes(cgroup.get('memory_peak_bytes'))})" if cgroup.get("memory_peak_bytes") is not None else "—"),
        ("Memory Limit (SI / IEC)", f"{_fmt_si_bytes(cgroup.get('memory_max_bytes'))} ({_fmt_iec_bytes(cgroup.get('memory_max_bytes'))})" if cgroup.get("memory_max_bytes") is not None else "—"),
        ("Memory Headroom Used", _fmt_pct(cgroup.get("memory_headroom_pct"), 2)),
        ("CPU Usage", f"{_to_float(cgroup.get('cpu_usage_usec')) / 1e6:.2f}s" if cgroup.get("cpu_usage_usec") is not None else "—"),
        ("CPU Throttled", f"{_to_float(cgroup.get('cpu_throttled_usec')) / 1e6:.2f}s ({fmt_int(cgroup.get('cpu_nr_throttled'))}x)" if cgroup.get("cpu_throttled_usec") is not None else "—"),
        ("PIDs Peak", fmt_int(cgroup.get("pids_peak")) if cgroup.get("pids_peak") is not None else "—"),
        ("OOM / OOM Kill Events", f"{fmt_int(cgroup.get('oom_events'))} / {fmt_int(cgroup.get('oom_kill_events'))}"),
    ]
    d3_cg = "".join(f'<tr><td>{esc(k)}</td><td class="num mono">{esc(v)}</td></tr>' for k, v in cg_rows)

    top_spans = [sp for sp in _as_list(spans.get("top_15_spans_by_duration")) if isinstance(sp, Mapping)][:10]
    d3_spans = "".join(
        f'<tr>'
        f'  <td class="mono"><button type="button" class="job-chip" data-jump-job="{esc(sp.get("job_id"))}">{esc(sp.get("job_id"))}</button></td>'
        f'  <td class="mono">{esc(sp.get("stage") or "—")}</td>'
        f'  <td class="num mono">{esc(fmt_ms(sp.get("duration_ms")))}</td>'
        f'  <td class="num mono">{_to_float(sp.get("thread_cpu_seconds")):.2f}s</td>'
        f'  <td class="num mono">{esc(_fmt_si_bytes(sp.get("logical_read_bytes")))}</td>'
        f'  <td class="num mono">{esc(_fmt_si_bytes(sp.get("physical_read_bytes")))}</td>'
        f'  <td class="num mono">{fmt_int(sp.get("voluntary_ctx_switches"))}</td>'
        f'</tr>'
        for sp in top_spans
    ) or '<tr><td colspan="7" class="empty-cell">No resource spans recorded.</td></tr>'

    # Optional Tool Calls / CodeQL / Club sub-panels when data exists
    extras_blocks: list[str] = []
    if tool_calls:
        tc_rows = "".join(
            f'<tr><td class="mono">{esc(k)}</td><td class="num mono">{esc(fmt_int(v) if isinstance(v, (int, float)) else str(v))}</td></tr>'
            for k, v in sorted(tool_calls.items())[:20]
            if not isinstance(v, (Mapping, list))
        )
        if tc_rows:
            extras_blocks.append(
                f'<div><h4>Tool Call Telemetry</h4>'
                f'<table class="data-tbl compact"><thead><tr><th>Metric</th><th class="num">Value</th></tr></thead><tbody>{tc_rows}</tbody></table></div>'
            )
    if codeql_totals:
        cq_rows = "".join(
            f'<tr><td class="mono">{esc(k)}</td><td class="num mono">{esc(fmt_int(v) if isinstance(v, (int, float)) else str(v))}</td></tr>'
            for k, v in sorted(codeql_totals.items())[:20]
            if not isinstance(v, (Mapping, list))
        )
        if cq_rows:
            extras_blocks.append(
                f'<div><h4>CodeQL Totals</h4>'
                f'<table class="data-tbl compact"><thead><tr><th>Metric</th><th class="num">Value</th></tr></thead><tbody>{cq_rows}</tbody></table></div>'
            )
    if club_metrics:
        acct = _as_map(club_metrics.get("accounting"))
        cm_rows = "".join(
            f'<tr><td class="mono">{esc(k)}</td><td class="num mono">{esc(fmt_int(v) if isinstance(v, (int, float)) else str(v))}</td></tr>'
            for k, v in sorted(acct.items())[:20]
            if not isinstance(v, (Mapping, list))
        )
        if cm_rows:
            extras_blocks.append(
                f'<div><h4>Independent Review Club Accounting</h4>'
                f'<table class="data-tbl compact"><thead><tr><th>Metric</th><th class="num">Value</th></tr></thead><tbody>{cm_rows}</tbody></table></div>'
            )
    extras_html = f'<div class="split-2" style="margin-top:14px">{"".join(extras_blocks)}</div>' if extras_blocks else ""

    drawer3 = (
        f'<details class="drawer">'
        f'  <summary><span>Drawer 3 · Work Counters, Cgroup Raw Measurements &amp; Top 10 Resource Spans</span>'
        f'    <span class="dr-meta mono">{fmt_int(len(wc))} counters · {fmt_int(span_cnt)} spans</span></summary>'
        f'  <div class="drawer-body">'
        f'    <div class="split-2">'
        f'      <div><h4>Work Counters</h4><table class="data-tbl compact"><thead><tr><th>Counter</th><th class="num">Value</th></tr></thead><tbody>{d3_wc}</tbody></table></div>'
        f'      <div><h4>Tree-Sitter Cgroup Raw Measurements</h4><table class="data-tbl compact"><thead><tr><th>Measurement</th><th class="num">Value</th></tr></thead><tbody>{d3_cg}</tbody></table></div>'
        f'    </div>'
        f'    <h4 style="margin-top:14px">Top 10 Resource Spans by Duration</h4>'
        f'    <div class="tbl-wrap"><table class="data-tbl compact"><thead><tr>'
        f'      <th>Job</th><th>Stage</th><th class="num">Duration</th><th class="num">Thread CPU</th>'
        f'      <th class="num">Logical Read</th><th class="num">Physical Read</th><th class="num">Vol Ctx</th>'
        f'    </tr></thead><tbody>{d3_spans}</tbody></table></div>'
        f'    {extras_html}'
        f'  </div>'
        f'</details>'
    )

    # --- Drawer 4: Epistemic Provenance & Instrumentation Caveats ---
    notes = ctx["provenance_notes"]
    notes_html = "".join(f'<li>{esc(n)}</li>' for n in notes) or '<li>No additional extractor caveats were recorded for this bundle.</li>'
    drawer4 = (
        f'<details class="drawer">'
        f'  <summary><span>Drawer 4 · Epistemic Provenance &amp; Instrumentation Caveats</span>'
        f'    <span class="dr-meta mono">{len(notes)} notes</span></summary>'
        f'  <div class="drawer-body">'
        f'    <ul class="prov-list">{notes_html}</ul>'
        f'  </div>'
        f'</details>'
    )

    return f"{custody_boxes}<div class=\"drawers-stack\">{drawer1}{drawer2}{drawer3}{drawer4}</div>"


# ---------------------------------------------------------------------------
# CSS & JS Assets (Canonical Job-Card Shell + Interactive Telemetry Controls)
# ---------------------------------------------------------------------------

def _build_css() -> str:
    p = PALETTE
    return f"""
:root {{
  --ink: {p["ink"]};
  --ink-body: {p["ink_body"]};
  --slate-deep: {p["slate_deep"]};
  --slate-mid: {p["slate_mid"]};
  --slate-sec: {p["slate_sec"]};
  --slate-muted: {p["slate_muted"]};
  --border: {p["border"]};
  --rule: {p["rule"]};
  --canvas: {p["canvas"]};
  --surface-alt: {p["surface_alt"]};
  --white: {p["white"]};
  --teal: {p["teal"]};
  --teal-dark: {p["teal_dark"]};
  --teal-eyebrow: {p["teal_eyebrow"]};
  --teal-tint: {p["teal_tint"]};
  --blue: {p["blue"]};
  --blue-tint: {p["blue_tint"]};
  --cobalt: {p["cobalt"]};
  --cobalt-tint: {p["cobalt_tint"]};
  --green: {p["green"]};
  --green-tint: {p["green_tint"]};
  --amber: {p["amber"]};
  --amber-tint: {p["amber_tint"]};
  --red: {p["red"]};
  --red-tint: {p["red_tint"]};
  --purple: {p["purple"]};
  --purple-tint: {p["purple_tint"]};
  --magenta: {p["magenta"]};
  --gap-tint: {p["gap_tint"]};
  --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
}}
* {{ box-sizing: border-box; }}
html {{ scroll-behavior: smooth; }}
body {{
  margin: 0;
  background: var(--canvas);
  color: var(--ink-body);
  font-family: var(--font-sans);
  font-size: 13.5px;
  line-height: 1.48;
  -webkit-font-smoothing: antialiased;
}}
.mono {{ font-family: var(--font-mono); font-variant-numeric: tabular-nums; }}
.muted {{ color: var(--slate-muted); font-weight: 400; }}
.muted-sm {{ color: var(--slate-muted); font-size: 12px; font-weight: 400; }}

/* Two-Column App Shell */
.shell {{
  display: grid;
  grid-template-columns: 225px minmax(0, 1460px);
  gap: 20px;
  max-width: 1720px;
  margin: 0 auto;
  padding: 16px 18px 40px;
  align-items: start;
}}

/* Sticky Left Outline Rail */
.outline-rail {{
  position: sticky;
  top: 14px;
  background: var(--white);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 14px 12px;
  box-shadow: 0 1px 3px rgba(15, 23, 42, 0.05);
}}
.rail-badge {{
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.08em;
  color: var(--teal);
  background: var(--teal-tint);
  border: 1px solid #99F6E4;
  border-radius: 5px;
  padding: 4px 7px;
  margin-bottom: 10px;
  text-align: center;
}}
.rail-nav {{ display: flex; flex-direction: column; gap: 3px; }}
.rail-link {{
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 6px 8px;
  border-radius: 6px;
  color: var(--slate-mid);
  text-decoration: none;
  font-size: 12.2px;
  font-weight: 500;
  border-left: 3px solid transparent;
  transition: background 0.12s, color 0.12s, border-color 0.12s;
}}
.rail-link:hover {{ background: var(--surface-alt); color: var(--ink); }}
.rail-link.active {{
  background: var(--teal-tint);
  color: var(--teal-dark);
  border-left-color: var(--teal);
  font-weight: 700;
}}
.rail-num {{
  font-family: var(--font-mono);
  font-size: 10.5px;
  color: var(--slate-muted);
  min-width: 18px;
}}
.rail-facts {{
  margin-top: 12px;
  padding-top: 10px;
  border-top: 1px solid var(--rule);
  display: flex;
  flex-direction: column;
  gap: 6px;
  font-size: 11.8px;
}}
.rf-row {{ display: flex; justify-content: space-between; align-items: center; gap: 6px; }}
.rf-k {{ color: var(--slate-muted); }}
.rf-v {{ color: var(--ink); font-weight: 600; text-align: right; word-break: break-all; }}
.rail-actions {{
  margin-top: 12px;
  padding-top: 10px;
  border-top: 1px solid var(--rule);
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 6px;
}}
.rail-btn {{
  padding: 6px 8px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--surface-alt);
  color: var(--slate-deep);
  font-size: 11.5px;
  font-weight: 600;
  cursor: pointer;
}}
.rail-btn:hover {{ background: var(--rule); }}
.rail-btn.rb-wide {{ grid-column: 1 / -1; background: var(--teal); color: #fff; border-color: var(--teal-dark); }}
.rail-btn.rb-wide:hover {{ background: var(--teal-dark); }}

/* Main Content Column */
.main-col {{ display: flex; flex-direction: column; gap: 18px; min-width: 0; }}
.sec-card {{
  background: var(--white);
  border: 1px solid var(--border);
  border-radius: 11px;
  padding: 18px 20px;
  box-shadow: 0 1px 3px rgba(15, 23, 42, 0.04);
  scroll-margin-top: 14px;
}}
.sec-header {{
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding-bottom: 10px;
  margin-bottom: 14px;
  border-bottom: 1px solid var(--rule);
}}
.sec-title-wrap {{ display: flex; align-items: baseline; gap: 10px; }}
.sec-num {{
  font-family: var(--font-mono);
  font-size: 11.5px;
  font-weight: 700;
  color: var(--teal);
  background: var(--teal-tint);
  border: 1px solid #99F6E4;
  border-radius: 5px;
  padding: 2px 7px;
}}
.sec-header h2 {{ margin: 0; font-size: 16.5px; font-weight: 700; color: var(--ink); }}
.sec-sub {{ color: var(--slate-muted); font-size: 12px; }}

/* Hero Section (Slate-to-Teal Banner) */
.hero-card {{ padding: 0; overflow: hidden; }}
.hero-banner {{
  background: linear-gradient(125deg, var(--ink) 0%, var(--slate-deep) 58%, var(--teal-dark) 100%);
  color: #fff;
  padding: 20px 22px 18px;
}}
.hero-eyebrow {{
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.1em;
  color: var(--teal-eyebrow);
  text-transform: uppercase;
  margin-bottom: 5px;
}}
.hero-top {{
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 16px;
  flex-wrap: wrap;
}}
.hero-title {{ margin: 0; font-size: 22px; font-weight: 800; letter-spacing: -0.015em; color: #fff; }}
.hero-meta {{
  margin-top: 6px;
  font-size: 12.2px;
  color: #CBD5E1;
  display: flex;
  flex-wrap: wrap;
  gap: 8px 16px;
}}
.hero-meta strong {{ color: #F8FAFC; }}
.hero-pills {{ display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }}
.hpill {{
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 4px 10px;
  border-radius: 999px;
  font-size: 11.5px;
  font-weight: 700;
  background: rgba(255, 255, 255, 0.12);
  color: #F8FAFC;
  border: 1px solid rgba(255, 255, 255, 0.22);
}}
.hpill-red {{ background: rgba(185, 28, 28, 0.85); border-color: #FCA5A5; }}
.hpill-green {{ background: rgba(21, 128, 61, 0.85); border-color: #86EFAC; }}
.hpill-amber {{ background: rgba(180, 83, 9, 0.88); border-color: #FCD34D; }}
.hpill-teal {{ background: rgba(15, 118, 110, 0.85); border-color: #5EEAD4; }}

/* Verdict Alert Bar */
.verdict-bar {{
  padding: 11px 22px;
  font-size: 12.8px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  border-bottom: 1px solid var(--rule);
}}
.vb-fail {{ background: var(--red-tint); color: #7F1D1D; border-left: 5px solid var(--red); }}
.vb-warn {{ background: var(--amber-tint); color: #78350F; border-left: 5px solid var(--amber); }}
.vb-pass {{ background: var(--green-tint); color: #14532D; border-left: 5px solid var(--green); }}
.vb-live {{ background: var(--teal-tint); color: var(--teal-dark); border-left: 5px solid var(--teal); }}
.hero-body {{ padding: 16px 20px 18px; display: flex; flex-direction: column; gap: 14px; }}

/* 6-KPI Strip */
.kpi-strip {{
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  gap: 10px;
}}
.kpi-box {{
  background: var(--canvas);
  border: 1px solid var(--rule);
  border-top: 3px solid var(--teal);
  border-radius: 8px;
  padding: 10px 11px;
}}
.kpi-box.kt-red {{ border-top-color: var(--red); }}
.kpi-box.kt-amber {{ border-top-color: var(--amber); }}
.kpi-box.kt-green {{ border-top-color: var(--green); }}
.kpi-box.kt-purple {{ border-top-color: var(--purple); }}
.kpi-box.kt-blue {{ border-top-color: var(--blue); }}
.kpi-k {{ font-size: 10.5px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: var(--slate-muted); }}
.kpi-v {{ font-size: 19px; font-weight: 800; color: var(--ink); margin: 3px 0 2px; line-height: 1.15; }}
.kpi-sub {{ font-size: 11.2px; color: var(--slate-sec); line-height: 1.3; }}

/* Provenance Strip */
.prov-pills {{
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  align-items: center;
  font-size: 11.3px;
}}
.prov-pill {{
  background: var(--surface-alt);
  border: 1px solid var(--rule);
  border-radius: 5px;
  padding: 3px 8px;
  color: var(--slate-mid);
}}
.prov-pill strong {{ color: var(--ink); }}

/* Comparison Pulse Strip */
.pulse-strip {{ display: grid; gap: 10px; }}
.pulse-strip-1 {{ grid-template-columns: 1fr; }}
.pulse-strip-2 {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
.pulse-strip-3 {{ grid-template-columns: repeat(3, minmax(0, 1fr)); }}
.pulse-card {{
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px 12px;
  background: var(--white);
}}
.pulse-card.pc-primary {{
  border-color: var(--teal);
  background: var(--teal-tint);
  box-shadow: inset 0 0 0 1px rgba(15, 118, 110, 0.15);
}}
.pulse-card.pc-peer {{ background: var(--canvas); }}
.pc-head {{ display: flex; justify-content: space-between; align-items: center; gap: 6px; margin-bottom: 4px; }}
.pc-role {{ font-size: 10px; font-weight: 700; letter-spacing: 0.06em; text-transform: uppercase; color: var(--slate-muted); }}
.pc-id {{ font-size: 12.5px; font-weight: 700; color: var(--ink); margin-bottom: 7px; }}
.pc-stats {{ display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 6px; }}
.pc-k {{ display: block; font-size: 10px; color: var(--slate-muted); text-transform: uppercase; }}
.pc-v {{ display: block; font-size: 11.8px; font-weight: 700; color: var(--ink); }}

/* Badges */
.badge {{
  display: inline-block;
  padding: 2px 7px;
  border-radius: 999px;
  font-size: 10.5px;
  font-weight: 700;
  letter-spacing: 0.03em;
  white-space: nowrap;
}}
.b-red {{ background: var(--red-tint); color: var(--red); border: 1px solid #FECACA; }}
.b-amber {{ background: var(--amber-tint); color: var(--amber); border: 1px solid #FDE68A; }}
.b-green {{ background: var(--green-tint); color: var(--green); border: 1px solid #BBF7D0; }}
.b-teal {{ background: var(--teal-tint); color: var(--teal-dark); border: 1px solid #99F6E4; }}
.b-slate {{ background: var(--surface-alt); color: var(--slate-sec); border: 1px solid var(--border); }}
.b-purple {{ background: var(--purple-tint); color: var(--purple); border: 1px solid #DDD6FE; }}

/* Section 01: Health-Gate Command Strip */
.gates-grid {{
  display: grid;
  grid-template-columns: repeat(7, minmax(0, 1fr));
  gap: 8px;
}}
.gate-card {{
  text-align: left;
  background: var(--canvas);
  border: 1px solid var(--border);
  border-top: 3px solid var(--slate-muted);
  border-radius: 8px;
  padding: 9px 10px;
  cursor: pointer;
  display: flex;
  flex-direction: column;
  gap: 3px;
  transition: transform 0.1s, box-shadow 0.12s;
}}
.gate-card:hover {{ transform: translateY(-1px); box-shadow: 0 3px 8px rgba(15, 23, 42, 0.08); }}
.gate-card.gs-fail {{ border-top-color: var(--red); background: var(--red-tint); }}
.gate-card.gs-warn {{ border-top-color: var(--amber); background: var(--amber-tint); }}
.gate-card.gs-pass {{ border-top-color: var(--green); background: var(--green-tint); }}
.gate-card.gs-unclear {{ border-top-color: var(--slate-muted); background: var(--surface-alt); }}
.g-top {{ display: flex; justify-content: space-between; align-items: center; gap: 4px; }}
.g-title {{ font-size: 10.5px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; color: var(--slate-mid); }}
.g-metric {{ font-size: 15px; font-weight: 800; color: var(--ink); line-height: 1.2; }}
.g-sub {{ font-size: 11px; color: var(--slate-sec); line-height: 1.3; }}
.gate-cta {{ font-size: 10.5px; font-weight: 600; color: var(--teal); margin-top: auto; padding-top: 3px; }}

/* Section 02: Triage Table */
.job-chip {{
  display: inline-block;
  margin: 1px 3px 2px 0;
  padding: 2px 7px;
  border-radius: 5px;
  border: 1px solid #99F6E4;
  background: var(--teal-tint);
  color: var(--teal-dark);
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 600;
  cursor: pointer;
}}
.job-chip:hover {{ background: #CCFBF1; }}
.chip-static {{
  display: inline-block;
  margin: 1px 3px 2px 0;
  padding: 2px 7px;
  border-radius: 5px;
  border: 1px solid var(--border);
  background: var(--surface-alt);
  color: var(--slate-sec);
  font-family: var(--font-mono);
  font-size: 11px;
}}

/* Section 03: Subsystem Cards */
.subsystems-grid {{
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
}}
.sub-card {{
  border: 1px solid var(--border);
  border-radius: 9px;
  overflow: hidden;
  background: var(--white);
  display: flex;
  flex-direction: column;
}}
.sub-head {{
  padding: 10px 14px;
  background: var(--surface-alt);
  border-bottom: 1px solid var(--rule);
  display: flex;
  align-items: center;
  gap: 8px;
}}
.sub-head h3 {{ margin: 0; font-size: 13.8px; font-weight: 700; color: var(--ink); }}
.sub-tag {{
  font-family: var(--font-mono);
  font-size: 10px;
  font-weight: 700;
  padding: 2px 6px;
  border-radius: 4px;
  color: #fff;
}}
.st-purple {{ background: var(--purple); }}
.st-teal {{ background: var(--teal); }}
.st-blue {{ background: var(--blue); }}
.st-amber {{ background: var(--amber); }}
.sub-body {{ padding: 12px 14px; display: flex; flex-direction: column; gap: 10px; }}
.sub-stat-row {{ display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; }}
.ss-num {{ font-family: var(--font-mono); font-size: 17px; font-weight: 800; color: var(--ink); }}
.ss-lbl {{ font-size: 11px; color: var(--slate-muted); }}
.stack-bar {{
  height: 9px;
  border-radius: 999px;
  background: var(--rule);
  overflow: hidden;
  display: flex;
}}
.sb-seg {{ height: 100%; display: block; }}
.sub-label {{
  font-size: 10.8px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--slate-muted);
}}
.sub-hint {{ text-transform: none; font-weight: 400; letter-spacing: 0; }}
.pill-wrap {{ display: flex; flex-wrap: wrap; gap: 5px; }}
.mini-pill {{
  font-size: 11px;
  padding: 2px 7px;
  border-radius: 5px;
  border: 1px solid var(--border);
  background: var(--surface-alt);
  color: var(--slate-deep);
}}
.mp-amber {{ background: var(--amber-tint); border-color: #FDE68A; color: #92400E; }}
.mp-red {{ background: var(--red-tint); border-color: #FECACA; color: #991B1B; }}
.mp-green {{ background: var(--green-tint); border-color: #BBF7D0; color: #166534; }}
.mp-teal {{ background: var(--teal-tint); border-color: #99F6E4; color: var(--teal-dark); }}
.sub-split {{ display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }}
.kv-grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 4px 12px; }}
.kv-row {{
  display: flex;
  justify-content: space-between;
  gap: 8px;
  padding: 3px 0;
  border-bottom: 1px dashed var(--rule);
  font-size: 12px;
}}
.kv-k {{ color: var(--slate-sec); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
.kv-v {{ color: var(--ink); font-weight: 600; white-space: nowrap; }}
.lane-list {{ display: flex; flex-direction: column; gap: 6px; }}
.lane-row {{
  padding: 6px 8px;
  border: 1px solid var(--rule);
  border-radius: 6px;
  background: var(--canvas);
}}
.lane-top {{ display: flex; align-items: center; gap: 6px; }}
.m-dot {{ width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; }}
.m-purple {{ background: var(--purple); }}
.m-teal {{ background: var(--teal); }}
.m-blue {{ background: var(--blue); }}
.m-amber {{ background: var(--amber); }}
.lane-name {{ font-weight: 700; font-size: 12px; color: var(--ink); overflow: hidden; text-overflow: ellipsis; }}
.lane-share {{ margin-left: auto; font-size: 11.5px; color: var(--slate-mid); }}
.lane-meta {{ font-size: 11px; color: var(--slate-muted); margin-top: 2px; }}
.gap-bars {{ display: flex; flex-direction: column; gap: 5px; }}
.gap-bar-btn {{
  width: 100%;
  text-align: left;
  background: var(--canvas);
  border: 1px solid var(--rule);
  border-radius: 6px;
  padding: 5px 8px;
  cursor: pointer;
}}
.gap-bar-btn:hover {{ border-color: var(--amber); background: var(--amber-tint); }}
.gb-top {{ display: flex; justify-content: space-between; gap: 8px; font-size: 11.5px; margin-bottom: 3px; }}
.gb-txt {{ color: var(--ink-body); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
.gb-cnt {{ color: var(--amber); font-weight: 700; flex-shrink: 0; }}
.gb-track {{ height: 5px; background: var(--rule); border-radius: 999px; overflow: hidden; }}
.gb-fill {{ display: block; height: 100%; background: var(--amber); }}

/* Section 04: Model Telemetry Cards */
.models-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(360px, 1fr));
  gap: 14px;
  margin-bottom: 14px;
}}
.model-card {{
  border: 1px solid var(--border);
  border-top: 4px solid var(--purple);
  border-radius: 9px;
  padding: 14px 16px;
  background: var(--white);
  display: flex;
  flex-direction: column;
  gap: 10px;
}}
.model-card.mc-teal {{ border-top-color: var(--teal); }}
.model-card.mc-blue {{ border-top-color: var(--blue); }}
.model-card.mc-amber {{ border-top-color: var(--amber); }}
.mc-head {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; }}
.mc-eyebrow {{ font-size: 10px; font-weight: 700; letter-spacing: 0.06em; color: var(--slate-muted); }}
.mc-title {{ margin: 2px 0 0; font-size: 15px; font-weight: 800; color: var(--ink); word-break: break-all; }}
.mc-kpi-grid {{ display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }}
.mk-v {{ font-size: 15px; font-weight: 800; color: var(--ink); }}
.mk-k {{ font-size: 11px; color: var(--slate-muted); }}
.lat-head {{ font-size: 10.5px; font-weight: 700; color: var(--slate-muted); letter-spacing: 0.05em; }}
.lat-bars {{ display: flex; flex-direction: column; gap: 4px; }}
.lat-row {{ display: grid; grid-template-columns: 32px 1fr 56px; align-items: center; gap: 8px; font-size: 11.5px; }}
.lat-k {{ color: var(--slate-muted); }}
.lat-track {{ height: 7px; background: var(--surface-alt); border-radius: 999px; overflow: hidden; }}
.lat-fill {{ display: block; height: 100%; border-radius: 999px; }}
.lat-v {{ text-align: right; font-weight: 600; color: var(--ink); }}
.mc-jobs {{ font-size: 11.5px; padding-top: 6px; border-top: 1px solid var(--rule); }}
.mc-jobs-lbl {{ color: var(--slate-muted); font-weight: 600; margin-right: 4px; }}
.failover-bar {{
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 9px 12px;
  margin-bottom: 14px;
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}}
.fo-lbl {{ font-size: 10.5px; font-weight: 800; letter-spacing: 0.06em; color: var(--slate-deep); }}
.fo-content {{ display: flex; align-items: center; gap: 6px; flex-wrap: wrap; font-size: 12px; }}
.fo-meta {{ color: var(--slate-sec); }}
.sub-h3 {{ margin: 12px 0 8px; font-size: 14px; font-weight: 700; color: var(--ink); }}
.llm-jump-row {{ cursor: pointer; }}
.llm-jump-row:hover td {{ background: var(--teal-tint) !important; }}

/* Section 05: Stage Strip, Toolbar & Sortable Matrix */
.stage-strip {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 8px;
  margin-bottom: 12px;
}}
.stage-card {{
  text-align: left;
  background: var(--canvas);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 8px 10px;
  cursor: pointer;
}}
.stage-card:hover {{ border-color: var(--teal); }}
.stage-card.active {{ background: var(--teal-tint); border-color: var(--teal); box-shadow: inset 0 0 0 1px var(--teal); }}
.sc-top {{ display: flex; justify-content: space-between; align-items: center; }}
.sc-code {{ font-size: 10px; font-weight: 800; text-transform: uppercase; color: var(--teal); }}
.sc-cnt {{ font-size: 11px; color: var(--slate-muted); font-weight: 700; }}
.sc-name {{ font-size: 12.5px; font-weight: 700; color: var(--ink); margin: 2px 0; }}
.sc-meta {{ font-size: 10.8px; color: var(--slate-sec); }}
.toolbar {{
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px 12px;
  margin-bottom: 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}}
.tb-row {{ display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}
.search-wrap input {{
  width: 280px;
  max-width: 100%;
  padding: 6px 10px;
  border-radius: 6px;
  border: 1px solid var(--border);
  font-size: 12.5px;
  background: var(--white);
  color: var(--ink);
}}
.toolbar select {{
  padding: 6px 8px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--white);
  font-size: 12.5px;
  color: var(--ink);
}}
.tb-spacer {{ flex: 1; }}
.tb-btn {{
  padding: 5px 10px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--white);
  color: var(--slate-deep);
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
}}
.tb-btn:hover {{ background: var(--rule); }}
.tb-btn.tb-teal {{ background: var(--teal); border-color: var(--teal-dark); color: #fff; }}
.tb-btn.tb-teal:hover {{ background: var(--teal-dark); }}
.active-chip {{
  display: inline-flex;
  align-items: center;
  gap: 6px;
  background: var(--amber-tint);
  border: 1px solid #F59E0B;
  color: #92400E;
  padding: 3px 8px;
  border-radius: 999px;
  font-size: 11.5px;
  font-weight: 600;
  max-width: 340px;
}}
.active-chip span {{ overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
.active-chip button {{ border: 0; background: transparent; color: inherit; font-weight: 800; cursor: pointer; padding: 0 2px; }}
.facet-row {{ display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }}
.facet {{
  padding: 4px 9px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: var(--white);
  color: var(--slate-mid);
  font-size: 11.8px;
  font-weight: 600;
  cursor: pointer;
}}
.facet .fc {{ margin-left: 3px; opacity: 0.8; }}
.facet.active {{ background: var(--slate-deep); color: #fff; border-color: var(--ink); }}
.facet.f-red.active {{ background: var(--red); border-color: var(--red); }}
.facet.f-amber.active {{ background: var(--amber); border-color: var(--amber); }}
.facet.f-purple.active {{ background: var(--purple); border-color: var(--purple); }}
.facet.f-teal.active {{ background: var(--teal); border-color: var(--teal); }}
.facet.f-blue.active {{ background: var(--blue); border-color: var(--blue); }}
.vis-count {{ margin-left: auto; font-size: 11.8px; color: var(--slate-muted); }}

/* Dark-Header Data Tables */
.tbl-wrap {{ overflow-x: auto; border: 1px solid var(--border); border-radius: 8px; }}
.data-tbl {{ width: 100%; border-collapse: collapse; font-size: 12.2px; background: var(--white); }}
.data-tbl thead th {{
  background: var(--slate-deep);
  color: #F8FAFC;
  font-weight: 700;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  padding: 8px 9px;
  text-align: left;
  white-space: nowrap;
  border-bottom: 2px solid var(--ink);
}}
.data-tbl thead th.sortable {{ cursor: pointer; user-select: none; }}
.data-tbl thead th.sortable:hover {{ background: #334155; }}
.data-tbl thead th.sort-asc::after {{ content: " ▲"; font-size: 9px; color: var(--teal-eyebrow); }}
.data-tbl thead th.sort-desc::after {{ content: " ▼"; font-size: 9px; color: var(--teal-eyebrow); }}
.data-tbl tbody td, .data-tbl tfoot td {{
  padding: 7px 9px;
  border-bottom: 1px solid var(--rule);
  vertical-align: middle;
}}
.data-tbl tbody tr:nth-child(even) td {{ background: #FAFBFD; }}
.data-tbl tbody tr:hover td {{ background: var(--blue-tint); }}
.data-tbl tfoot td {{ background: var(--surface-alt); border-top: 2px solid var(--border); }}
.data-tbl.compact thead th, .data-tbl.compact tbody td {{ padding: 6px 8px; font-size: 11.8px; }}
.num {{ text-align: right !important; white-space: nowrap; }}
.exp-col {{ width: 30px; text-align: center; }}
.exp-btn {{
  width: 21px;
  height: 21px;
  border-radius: 5px;
  border: 1px solid var(--border);
  background: var(--white);
  color: var(--slate-deep);
  font-weight: 700;
  cursor: pointer;
  line-height: 1;
}}
.exp-btn:hover {{ background: var(--teal-tint); border-color: var(--teal); }}
.inst-sub {{ font-size: 10.5px; color: var(--slate-muted); }}
.st-pill {{
  display: inline-block;
  padding: 2px 6px;
  border-radius: 4px;
  background: var(--surface-alt);
  color: var(--slate-mid);
  font-size: 10.8px;
  font-weight: 600;
  white-space: nowrap;
}}
.cp-badge {{
  display: inline-block;
  padding: 1px 5px;
  border-radius: 4px;
  background: var(--teal);
  color: #fff;
  font-size: 9.5px;
  font-weight: 800;
  margin-left: 4px;
  vertical-align: middle;
}}
.dur-cell {{ display: flex; flex-direction: column; align-items: flex-end; gap: 2px; }}
.dur-bar {{ width: 64px; height: 4px; background: var(--rule); border-radius: 999px; overflow: hidden; display: block; }}
.dur-bar > span {{ display: block; height: 100%; background: var(--teal); }}
.m-row.row-highlight td {{ background: #FEF3C7 !important; transition: background 0.3s; }}
.detail-row td {{ background: #F8FAFC !important; padding: 12px 16px !important; border-bottom: 2px solid var(--border); }}
.detail-grid {{ display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }}
.dbox {{ background: var(--white); border: 1px solid var(--rule); border-radius: 7px; padding: 10px 12px; }}
.dbox h5 {{ margin: 0 0 6px; font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--teal-dark); }}
.err-pre {{
  margin: 6px 0 0;
  padding: 8px 10px;
  background: var(--red-tint);
  border: 1px solid #FECACA;
  border-radius: 6px;
  color: #7F1D1D;
  font-family: var(--font-mono);
  font-size: 11.2px;
  white-space: pre-wrap;
  word-break: break-word;
}}

/* Section 06: Custody Boxes & Collapsible Drawers */
.custody-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 14px; }}
.custody-box {{ border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; font-size: 12.6px; }}
.custody-box p {{ margin: 6px 0 0; }}
.cb-amber {{ background: var(--amber-tint); border-color: #FDE68A; }}
.cb-green {{ background: var(--green-tint); border-color: #BBF7D0; }}
.cb-slate {{ background: var(--surface-alt); border-color: var(--border); }}
.drawers-stack {{ display: flex; flex-direction: column; gap: 10px; }}
.drawer {{
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--white);
  overflow: hidden;
}}
.drawer summary {{
  padding: 11px 14px;
  background: var(--surface-alt);
  font-weight: 700;
  color: var(--ink);
  cursor: pointer;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  list-style: none;
}}
.drawer summary::-webkit-details-marker {{ display: none; }}
.drawer summary::before {{ content: "▸ "; color: var(--teal); margin-right: 4px; }}
.drawer[open] summary::before {{ content: "▾ "; }}
.dr-meta {{ font-size: 11.5px; color: var(--slate-muted); font-weight: 600; }}
.drawer-body {{ padding: 14px; }}
.drawer-body h4 {{ margin: 0 0 8px; font-size: 12.5px; color: var(--slate-deep); }}
.split-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }}
.link-btn {{
  border: 0;
  background: transparent;
  padding: 0;
  text-align: left;
  color: var(--teal-dark);
  font-family: var(--font-mono);
  font-size: 11.5px;
  cursor: pointer;
  text-decoration: underline;
}}
.prov-list {{ margin: 0; padding-left: 18px; display: flex; flex-direction: column; gap: 5px; font-size: 12.5px; }}
.empty-box {{
  padding: 16px;
  border: 1px dashed var(--border);
  border-radius: 8px;
  text-align: center;
  color: var(--slate-muted);
  background: var(--canvas);
}}
.empty-note {{ font-size: 11.8px; color: var(--slate-muted); font-style: italic; }}
.empty-cell {{ text-align: center; color: var(--slate-muted); padding: 14px !important; }}
.report-footer {{
  text-align: center;
  font-size: 11.5px;
  color: var(--slate-muted);
  padding: 8px 0 4px;
}}

/* Responsive Breakpoints */
@media (max-width: 1440px) {{
  .kpi-strip {{ grid-template-columns: repeat(3, minmax(0, 1fr)); }}
  .gates-grid {{ grid-template-columns: repeat(4, minmax(0, 1fr)); }}
}}
@media (max-width: 1199px) {{
  .shell {{ grid-template-columns: 1fr; }}
  .outline-rail {{ position: static; }}
  .rail-nav {{ flex-direction: row; flex-wrap: wrap; }}
  .subsystems-grid, .custody-grid, .split-2, .detail-grid {{ grid-template-columns: 1fr; }}
  .pulse-strip-3 {{ grid-template-columns: 1fr; }}
}}
@media (max-width: 880px) {{
  .kpi-strip, .gates-grid, .pulse-strip-2 {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
  .pc-stats {{ grid-template-columns: repeat(3, minmax(0, 1fr)); }}
}}

/* Print / PDF Rules */
@page {{ size: landscape; margin: 9mm; }}
@media print {{
  body {{ background: #fff; font-size: 11px; }}
  .shell {{ display: block; padding: 0; max-width: none; }}
  .outline-rail, .toolbar, .gate-cta, .rail-actions {{ display: none !important; }}
  .sec-card {{ box-shadow: none; break-inside: avoid; margin-bottom: 10px; }}
  .hero-banner {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
}}
"""


def _build_js(payload_json: str) -> str:
    return f"""
(function() {{
  "use strict";
  const DATA = {payload_json};
  const RECORDS = Array.isArray(DATA.jobs) ? DATA.jobs : [];
  const state = {{
    search: "",
    stage: "all",
    facet: "all",
    gapReason: "",
    sortKey: "duration_s",
    sortDir: "desc",
    expanded: new Set()
  }};

  function escHtml(v) {{
    return String(v == null ? "" : v)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }}
  function fmtInt(n) {{
    if (n == null || isNaN(n)) return "—";
    return Math.round(Number(n)).toLocaleString("en-US");
  }}
  function fmtDur(s) {{
    if (s == null || isNaN(s)) return "—";
    const v = Number(s);
    if (v < 60) return v.toFixed(1) + "s";
    if (v < 3600) {{
      const m = Math.floor(v / 60);
      const r = v - m * 60;
      return m + "m " + (r < 10 ? "0" : "") + r.toFixed(1) + "s";
    }}
    const h = Math.floor(v / 3600);
    const m = Math.floor((v % 3600) / 60);
    const r = Math.floor(v % 60);
    return h + "h " + String(m).padStart(2, "0") + "m " + String(r).padStart(2, "0") + "s";
  }}
  function fmtTok(n, lb) {{
    if (n == null || isNaN(n)) return "—";
    const p = lb ? "≥" : "";
    const v = Number(n);
    if (v >= 1e9) return p + (v / 1e9).toFixed(2) + "B";
    if (v >= 1e6) return p + (v / 1e6).toFixed(2) + "M";
    if (v >= 1e3) return p + (v / 1e3).toFixed(1) + "K";
    return p + Math.round(v);
  }}
  function fmtMs(ms) {{
    if (ms == null || isNaN(ms)) return "—";
    const v = Number(ms);
    return v >= 1000 ? (v / 1000).toFixed(1) + "s" : Math.round(v) + "ms";
  }}
  function fmtBytesSI(b) {{
    if (b == null || isNaN(b)) return "—";
    let v = Number(b);
    const units = ["B", "KB", "MB", "GB", "TB"];
    for (let i = 0; i < units.length; i++) {{
      if (Math.abs(v) < 1000 || i === units.length - 1) {{
        return i === 0 ? Math.round(v) + " B" : v.toFixed(2) + " " + units[i];
      }}
      v /= 1000;
    }}
    return v.toFixed(2) + " PB";
  }}
  function statusBadge(st) {{
    const s = String(st || "UNKNOWN").toUpperCase();
    let cls = "b-slate", lbl = s.slice(0, 10) || "UNK";
    if (s === "FAILED" || s === "FAILURE" || s === "ERROR") {{ cls = "b-red"; lbl = "FAILED"; }}
    else if (s === "COMPLETED_WITH_GAPS") {{ cls = "b-amber"; lbl = "GAPS"; }}
    else if (s === "SUCCEEDED" || s === "SUCCESS" || s === "OK") {{ cls = "b-green"; lbl = "OK"; }}
    else if (s === "RUNNING" || s === "STARTED") {{ cls = "b-teal"; lbl = "RUN"; }}
    return '<span class="badge ' + cls + '">' + escHtml(lbl) + '</span>';
  }}

  function matchesFacet(r, facet) {{
    if (facet === "failed") return String(r.terminal_status || "").toUpperCase() === "FAILED";
    if (facet === "gaps") return (r.gap_count || 0) > 0 || String(r.terminal_status || "").toUpperCase() === "COMPLETED_WITH_GAPS";
    if (facet === "llm") return !!r.has_llm;
    if (facet === "to") return (r.llm_to || 0) > 0 || (r.llm_fail || 0) > 0;
    if (facet === "crit") return !!r.on_critical_path;
    if (facet === "spans") return (r.resource_spans_count || 0) > 0;
    return true;
  }}

  function getFiltered() {{
    const q = state.search.trim().toLowerCase();
    const gr = state.gapReason.trim().toLowerCase();
    const out = RECORDS.filter(function(r) {{
      if (state.stage !== "all" && r.stage_code !== state.stage) return false;
      if (!matchesFacet(r, state.facet)) return false;
      if (gr) {{
        const reasons = Object.keys(r.top_gap_reasons || {{}});
        const found = reasons.some(function(k) {{ return k.toLowerCase().indexOf(gr) !== -1; }});
        if (!found) return false;
      }}
      if (q) {{
        const hay = [
          r.job_id, r.instance, r.stage_code, r.stage_name, r.terminal_status,
          r.error || "", Object.keys(r.top_gap_reasons || {{}}).join(" "),
          Object.keys(r.llm_models || {{}}).join(" ")
        ].join(" ").toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }}
      return true;
    }});
    const key = state.sortKey;
    const dir = state.sortDir === "asc" ? 1 : -1;
    out.sort(function(a, b) {{
      const va = a[key], vb = b[key];
      if (va == null && vb == null) return 0;
      if (va == null) return 1;
      if (vb == null) return -1;
      if (typeof va === "number" && typeof vb === "number") return (va - vb) * dir;
      return String(va).localeCompare(String(vb)) * dir;
    }});
    return out;
  }}

  function renderDetailRow(r) {{
    const models = Object.entries(r.llm_models || {{}}).map(function(kv) {{
      return '<div class="kv-row"><span class="kv-k mono">' + escHtml(kv[0]) + '</span><span class="kv-v mono">' + fmtInt(kv[1]) + ' calls</span></div>';
    }}).join("") || '<div class="empty-note">No LLM calls.</div>';
    const reasons = Object.entries(r.top_gap_reasons || {{}}).slice(0, 6).map(function(kv) {{
      return '<div class="kv-row"><span class="kv-k mono">' + escHtml(kv[0]) + '</span><span class="kv-v mono">' + fmtInt(kv[1]) + '</span></div>';
    }}).join("") || '<div class="empty-note">No producer gaps recorded.</div>';
    const errHtml = r.error ? '<pre class="err-pre">' + escHtml(r.error) + '</pre>' : '';
    return '<tr class="detail-row"><td colspan="15"><div class="detail-grid">' +
      '<div class="dbox"><h5>Execution &amp; Timing</h5>' +
        '<div class="kv-row"><span class="kv-k">Instance</span><span class="kv-v mono">' + escHtml(r.instance) + '</span></div>' +
        '<div class="kv-row"><span class="kv-k">Attempt / Sealed</span><span class="kv-v mono">' + escHtml(r.attempt || "—") + ' · ' + (r.sealed_current ? "sealed" : "unsealed") + '</span></div>' +
        '<div class="kv-row"><span class="kv-k">Started</span><span class="kv-v mono">' + escHtml(r.started_at || "—") + '</span></div>' +
        '<div class="kv-row"><span class="kv-k">Finished</span><span class="kv-v mono">' + escHtml(r.finished_at || "—") + '</span></div>' +
        '<div class="kv-row"><span class="kv-k">Spans / Logical Read</span><span class="kv-v mono">' + fmtInt(r.resource_spans_count) + ' / ' + fmtBytesSI(r.span_lread_b) + '</span></div>' +
        '<div class="kv-row"><span class="kv-k">fsync / Lock Wait</span><span class="kv-v mono">' + fmtInt(r.span_fsync) + ' / ' + fmtMs(r.span_lock_ms) + '</span></div>' +
      '</div>' +
      '<div class="dbox"><h5>LLM &amp; Model Breakdown</h5>' +
        '<div class="kv-row"><span class="kv-k">OK / TO / Fail / Retries</span><span class="kv-v mono">' + fmtInt(r.llm_ok) + ' / ' + fmtInt(r.llm_to) + ' / ' + fmtInt(r.llm_fail) + ' / ' + fmtInt(r.llm_retries) + '</span></div>' +
        '<div class="kv-row"><span class="kv-k">p50 / p95 / max</span><span class="kv-v mono">' + fmtMs(r.llm_p50_ms) + ' / ' + fmtMs(r.llm_p95_ms) + ' / ' + fmtMs(r.llm_max_ms) + '</span></div>' +
        '<div class="kv-row"><span class="kv-k">Warm Reuse / Missing Usage</span><span class="kv-v mono">' + (r.llm_warm_pct != null ? Number(r.llm_warm_pct).toFixed(1) + "%" : "—") + ' / ' + fmtInt(r.llm_missing_usage) + '</span></div>' +
        models +
      '</div>' +
      '<div class="dbox"><h5>Producer Gaps &amp; Errors</h5>' +
        '<div class="kv-row"><span class="kv-k">Total / Retryable</span><span class="kv-v mono">' + fmtInt(r.gap_count) + ' / ' + fmtInt(r.retryable_gap_count) + '</span></div>' +
        reasons + errHtml +
      '</div>' +
    '</div></td></tr>';
  }}

  function renderTable() {{
    const tbody = document.getElementById("m-tbody");
    const tfoot = document.getElementById("m-tfoot");
    const visLbl = document.getElementById("m-vis-count");
    if (!tbody) return;
    const rows = getFiltered();
    if (visLbl) visLbl.textContent = "Showing " + rows.length + " of " + RECORDS.length;

    const maxDur = Math.max.apply(null, RECORDS.map(function(r) {{ return r.duration_s || 0; }}).concat([1]));
    let html = "";
    let tDur = 0, tCalls = 0, tTo = 0, tIn = 0, tOut = 0, tGaps = 0, tSpans = 0;

    if (!rows.length) {{
      html = '<tr><td colspan="15" class="empty-cell">No job instances match the current filters.</td></tr>';
    }} else {{
      rows.forEach(function(r) {{
        const key = r.job_id + "::" + r.instance;
        const isExp = state.expanded.has(key);
        tDur += r.duration_s || 0;
        if (!r.llm_invocations_shared) {{
          tCalls += r.llm_calls || 0;
          tTo += r.llm_to || 0;
          tIn += r.llm_in_tok || 0;
          tOut += r.llm_out_tok || 0;
        }}
        tGaps += r.gap_count || 0;
        tSpans += r.resource_spans_count || 0;
        const dPct = r.duration_s > 0 ? Math.min(100, Math.max(2, 100 * r.duration_s / maxDur)) : 0;
        const cp = r.on_critical_path ? '<span class="cp-badge" title="On critical path (' + fmtInt(DATA.cp_job_count) + ' jobs / ' + fmtInt(DATA.cp_inst_count) + ' instances)">CP</span>' : '';
        const instSub = r.instance && r.instance !== "default" ? '<div class="inst-sub">' + escHtml(r.instance) + '</div>' : '';
        const jLb = (r.llm_missing_usage || 0) > 0;
        html += '<tr class="m-row" data-key="' + escHtml(key) + '" data-job-id="' + escHtml(r.job_id) + '">' +
          '<td class="exp-col"><button type="button" class="exp-btn" data-toggle-key="' + escHtml(key) + '" aria-expanded="' + (isExp ? "true" : "false") + '">' + (isExp ? "−" : "+") + '</button></td>' +
          '<td class="mono job-col"><strong>' + escHtml(r.job_id) + '</strong> ' + cp + instSub + '</td>' +
          '<td><span class="st-pill">' + escHtml(r.stage_code) + '</span></td>' +
          '<td>' + statusBadge(r.terminal_status) + '</td>' +
          '<td class="num mono">' + escHtml(r.attempt || "—") + '</td>' +
          '<td class="num mono"><div class="dur-cell"><span>' + (r.duration_known ? fmtDur(r.duration_s) : "—") + '</span><span class="dur-bar"><span style="width:' + dPct.toFixed(1) + '%"></span></span></div></td>' +
          '<td class="num mono">' + (r.has_llm ? fmtInt(r.llm_calls) : "—") + '</td>' +
          '<td class="num mono" style="color:' + (r.llm_to ? "var(--amber)" : "inherit") + '">' + (r.has_llm ? fmtInt(r.llm_to) : "—") + '</td>' +
          '<td class="num mono">' + (r.has_llm ? fmtTok(r.llm_in_tok, jLb) : "—") + '</td>' +
          '<td class="num mono">' + (r.has_llm ? fmtTok(r.llm_out_tok, jLb) : "—") + '</td>' +
          '<td class="num mono">' + (r.has_llm ? Number(r.llm_cache_pct || 0).toFixed(1) + "%" : "—") + '</td>' +
          '<td class="num mono">' + (r.llm_p95_ms != null ? fmtMs(r.llm_p95_ms) : "—") + '</td>' +
          '<td class="num mono" style="color:' + (r.gap_count ? "var(--amber)" : "inherit") + '">' + fmtInt(r.gap_count) + '</td>' +
          '<td class="num mono">' + fmtInt(r.resource_spans_count) + '</td>' +
          '<td class="num mono">' + (r.span_cpu_s != null ? Number(r.span_cpu_s).toFixed(2) + "s" : "—") + '</td>' +
        '</tr>';
        if (isExp) html += renderDetailRow(r);
      }});
    }}
    tbody.innerHTML = html;
    if (tfoot) {{
      tfoot.innerHTML = '<tr>' +
        '<td colspan="5"><strong>Visible Total (' + rows.length + ' instances)</strong></td>' +
        '<td class="num mono"><strong>' + fmtDur(tDur) + '</strong></td>' +
        '<td class="num mono"><strong>' + fmtInt(tCalls) + '</strong></td>' +
        '<td class="num mono"><strong>' + fmtInt(tTo) + '</strong></td>' +
        '<td class="num mono"><strong>' + fmtTok(tIn, false) + '</strong></td>' +
        '<td class="num mono"><strong>' + fmtTok(tOut, false) + '</strong></td>' +
        '<td class="num mono">—</td><td class="num mono">—</td>' +
        '<td class="num mono"><strong>' + fmtInt(tGaps) + '</strong></td>' +
        '<td class="num mono"><strong>' + fmtInt(tSpans) + '</strong></td>' +
        '<td class="num mono">—</td>' +
      '</tr>';
    }}
    syncControls();
  }}

  function syncControls() {{
    const stSel = document.getElementById("m-stage");
    if (stSel) stSel.value = state.stage;
    document.querySelectorAll(".stage-card").forEach(function(btn) {{
      btn.classList.toggle("active", btn.getAttribute("data-stage") === state.stage);
    }});
    document.querySelectorAll("#facet-row .facet").forEach(function(btn) {{
      btn.classList.toggle("active", btn.getAttribute("data-facet") === state.facet);
    }});
    document.querySelectorAll("#master-matrix thead th.sortable").forEach(function(th) {{
      th.classList.remove("sort-asc", "sort-desc");
      if (th.getAttribute("data-sort") === state.sortKey) {{
        th.classList.add(state.sortDir === "asc" ? "sort-asc" : "sort-desc");
      }}
    }});
    const chip = document.getElementById("m-gap-chip");
    const chipTxt = document.getElementById("m-gap-chip-txt");
    if (chip && chipTxt) {{
      if (state.gapReason) {{
        chip.hidden = false;
        chipTxt.textContent = "Gap: " + state.gapReason;
      }} else {{
        chip.hidden = true;
      }}
    }}
  }}

  function downloadFile(filename, content, mime) {{
    const blob = new Blob([content], {{ type: mime }});
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function() {{ URL.revokeObjectURL(url); }}, 1000);
  }}

  function exportCsv() {{
    const cols = ["job_id","instance","stage_code","terminal_status","attempt","duration_s","llm_calls","llm_ok","llm_to","llm_fail","llm_in_tok","llm_out_tok","llm_cache_pct","llm_p95_ms","gap_count","resource_spans_count","span_cpu_s"];
    const rows = getFiltered();
    const lines = [cols.join(",")];
    rows.forEach(function(r) {{
      lines.push(cols.map(function(c) {{
        const v = r[c] == null ? "" : String(r[c]);
        return '"' + v.replace(/"/g, '""') + '"';
      }}).join(","));
    }});
    downloadFile("telemetry-" + (DATA.run_id || "run") + ".csv", lines.join("\\n"), "text/csv;charset=utf-8");
  }}

  function exportJson() {{
    downloadFile("telemetry-" + (DATA.run_id || "run") + ".json", JSON.stringify({{ run_id: DATA.run_id, jobs: getFiltered() }}, null, 2), "application/json;charset=utf-8");
  }}

  function copyMarkdown() {{
    const rows = getFiltered();
    const lines = [
      "| Job | Stage | Status | Duration | LLM | TO | Gaps |",
      "|---|---|---|---:|---:|---:|---:|"
    ];
    rows.forEach(function(r) {{
      lines.push("| " + r.job_id + " | " + r.stage_code + " | " + r.terminal_status + " | " + fmtDur(r.duration_s) + " | " + r.llm_calls + " | " + r.llm_to + " | " + r.gap_count + " |");
    }});
    const text = lines.join("\\n");
    if (navigator.clipboard && navigator.clipboard.writeText) {{
      navigator.clipboard.writeText(text).catch(function() {{}});
    }}
  }}

  function jumpToJob(jobId) {{
    if (!jobId) return;
    state.search = "";
    state.stage = "all";
    state.facet = "all";
    state.gapReason = "";
    const sInp = document.getElementById("m-search");
    if (sInp) sInp.value = "";
    const match = RECORDS.find(function(r) {{ return r.job_id === jobId; }});
    if (match) state.expanded.add(match.job_id + "::" + match.instance);
    renderTable();
    const sec = document.getElementById("sec-matrix");
    if (sec) sec.scrollIntoView({{ behavior: "smooth", block: "start" }});
    setTimeout(function() {{
      const tr = document.querySelector('#m-tbody tr.m-row[data-job-id="' + CSS.escape(jobId) + '"]');
      if (tr) {{
        tr.scrollIntoView({{ behavior: "smooth", block: "center" }});
        tr.classList.add("row-highlight");
        setTimeout(function() {{ tr.classList.remove("row-highlight"); }}, 1800);
      }}
    }}, 120);
  }}

  // Wire events
  const searchEl = document.getElementById("m-search");
  if (searchEl) searchEl.addEventListener("input", function(e) {{ state.search = e.target.value; renderTable(); }});
  const stageEl = document.getElementById("m-stage");
  if (stageEl) stageEl.addEventListener("change", function(e) {{ state.stage = e.target.value; renderTable(); }});
  const resetBtn = document.getElementById("m-reset");
  if (resetBtn) resetBtn.addEventListener("click", function() {{
    state.search = ""; state.stage = "all"; state.facet = "all"; state.gapReason = "";
    if (searchEl) searchEl.value = "";
    renderTable();
  }});
  const gapClear = document.getElementById("m-gap-chip-clear");
  if (gapClear) gapClear.addEventListener("click", function() {{ state.gapReason = ""; renderTable(); }});
  const expVis = document.getElementById("m-expand-vis");
  if (expVis) expVis.addEventListener("click", function() {{
    getFiltered().forEach(function(r) {{ state.expanded.add(r.job_id + "::" + r.instance); }});
    renderTable();
  }});
  const colAll = document.getElementById("m-collapse-all");
  if (colAll) colAll.addEventListener("click", function() {{ state.expanded.clear(); renderTable(); }});

  ["m-export-csv", "rail-csv"].forEach(function(id) {{
    const el = document.getElementById(id);
    if (el) el.addEventListener("click", exportCsv);
  }});
  ["m-export-json", "rail-json"].forEach(function(id) {{
    const el = document.getElementById(id);
    if (el) el.addEventListener("click", exportJson);
  }});
  const mdBtn = document.getElementById("m-copy-md");
  if (mdBtn) mdBtn.addEventListener("click", copyMarkdown);
  const printBtn = document.getElementById("rail-print");
  if (printBtn) printBtn.addEventListener("click", function() {{ window.print(); }});

  document.addEventListener("click", function(ev) {{
    const expBtn = ev.target.closest("[data-toggle-key]");
    if (expBtn) {{
      const k = expBtn.getAttribute("data-toggle-key");
      if (state.expanded.has(k)) state.expanded.delete(k); else state.expanded.add(k);
      renderTable();
      return;
    }}
    const stCard = ev.target.closest(".stage-card[data-stage]");
    if (stCard) {{
      const sc = stCard.getAttribute("data-stage");
      state.stage = (state.stage === sc) ? "all" : sc;
      renderTable();
      return;
    }}
    const fac = ev.target.closest("#facet-row .facet[data-facet]");
    if (fac) {{
      state.facet = fac.getAttribute("data-facet") || "all";
      renderTable();
      return;
    }}
    const th = ev.target.closest("#master-matrix thead th.sortable[data-sort]");
    if (th) {{
      const sk = th.getAttribute("data-sort");
      if (state.sortKey === sk) state.sortDir = state.sortDir === "asc" ? "desc" : "asc";
      else {{ state.sortKey = sk; state.sortDir = (sk === "job_id" || sk === "stage_code" || sk === "terminal_status") ? "asc" : "desc"; }}
      renderTable();
      return;
    }}
    const gate = ev.target.closest("[data-gate-target]");
    if (gate) {{
      const tgt = gate.getAttribute("data-gate-target");
      const facet = gate.getAttribute("data-gate-facet");
      if (facet) {{ state.facet = facet; renderTable(); }}
      if (tgt) {{
        const el = document.querySelector(tgt);
        if (el) el.scrollIntoView({{ behavior: "smooth", block: "start" }});
      }}
      return;
    }}
    const gapBtn = ev.target.closest("[data-gap-reason]");
    if (gapBtn) {{
      state.gapReason = gapBtn.getAttribute("data-gap-reason") || "";
      state.facet = "gaps";
      renderTable();
      const sec = document.getElementById("sec-matrix");
      if (sec) sec.scrollIntoView({{ behavior: "smooth", block: "start" }});
      return;
    }}
    const jump = ev.target.closest("[data-jump-job]");
    if (jump) {{
      jumpToJob(jump.getAttribute("data-jump-job"));
      return;
    }}
  }});

  document.addEventListener("keydown", function(ev) {{
    if (ev.key === "/" && document.activeElement !== searchEl && !ev.ctrlKey && !ev.metaKey && !ev.altKey) {{
      if (searchEl) {{ ev.preventDefault(); searchEl.focus(); }}
    }} else if (ev.key === "Escape" && document.activeElement === searchEl) {{
      searchEl.blur();
    }}
  }});

  // Outline Rail IntersectionObserver scroll-spy
  if (typeof IntersectionObserver !== "undefined") {{
    const links = Array.prototype.slice.call(document.querySelectorAll(".rail-link[href^='#']"));
    const byId = {{}};
    links.forEach(function(a) {{ byId[a.getAttribute("href").slice(1)] = a; }});
    const obs = new IntersectionObserver(function(entries) {{
      entries.forEach(function(ent) {{
        if (ent.isIntersecting && byId[ent.target.id]) {{
          links.forEach(function(a) {{ a.classList.remove("active"); }});
          byId[ent.target.id].classList.add("active");
        }}
      }});
    }}, {{ rootMargin: "-15% 0px -70% 0px", threshold: 0 }});
    Object.keys(byId).forEach(function(id) {{
      const el = document.getElementById(id);
      if (el) obs.observe(el);
    }});
  }}

  renderTable();
}})();
"""


# ---------------------------------------------------------------------------
# Public Entrypoint
# ---------------------------------------------------------------------------

def render_metrics_telemetry_html(bundle: Mapping[str, Any]) -> str:
    """Render Artifact #1 (Metrics & Run Telemetry Deep-Dive) as a self-contained HTML string."""
    ctx = _normalize_bundle(bundle)
    run = ctx["run"]
    prev_run = ctx["prev_run"]
    next_run = ctx["next_run"]
    s2 = ctx["s2"]
    s4 = ctx["s4"]
    jobs = ctx["jobs"]

    ctx["cgroup"] = _normalize_cgroup(_as_map(s4.get("tree_sitter_cgroup")))
    cgroup = ctx["cgroup"]

    run_id = str(ctx["primary_run_id"] or "unknown-run")
    run_status = str(run.get("run_status") or "UNKNOWN").upper()
    is_live = bool(run.get("is_live_snapshot"))
    profile = str(run.get("profile") or "—")
    target_root = str(run.get("target_root") or "—")
    revision = revision_from_fields(run)
    has_revision = revision.kind != "unknown"
    source_sha = str(run.get("source_sha256") or "")
    dagster_id = str(run.get("dagster_run_id") or "")
    observed_at = _fmt_short_ts(run.get("observed_at"))
    extracted_at = _fmt_short_ts(ctx["extracted_at_utc"])

    jsnap = _as_map(run.get("jobs_snapshot"))
    jfs = _as_map(run.get("jobs_filesystem_scan"))
    llm = _as_map(run.get("llm"))
    gaps = _as_map(run.get("gaps"))
    parallel = _as_map(s2.get("parallelization"))
    ret = ctx["retrieval"]
    jc = ctx["job_counts"]
    dt = ctx["dispatch_timing"]

    failed_jobs = [j for j in jobs if str(j["terminal_status"]).upper() == "FAILED"]
    total_jobs = jc["total"]
    completed_jobs = jc["completed"]
    inst_total_hdr = jc["instances_total"]
    retried_jobs_hdr = jc["retried_jobs"]
    non_failed_ratio = f"{completed_jobs}/{total_jobs}"

    cal_wall_s = dt["wall_clock_s"]
    act_wall_s = dt["active_dispatch_wall_s"]
    idle_gap_s = dt["inter_dispatch_idle_s"]
    disp_cnt = dt["dispatch_count"]
    wall_s = act_wall_s if (act_wall_s and idle_gap_s > 900.0) else (cal_wall_s or act_wall_s)
    par_factor = _to_opt_float(parallel.get("parallelism_factor"))
    if act_wall_s and idle_gap_s > 900.0 and _to_opt_float(parallel.get("sum_job_durations_s")):
        par_factor = round(float(parallel["sum_job_durations_s"]) / act_wall_s, 2)
    max_conc = _to_int(parallel.get("max_concurrent_job_instances"), 0)
    wall_kpi_sub = (
        f"Active across {disp_cnt} dispatches · E2E {fmt_dur(cal_wall_s)} ({fmt_dur(idle_gap_s)} idle)"
        if (act_wall_s and idle_gap_s > 900.0)
        else f"Parallelism {f'{par_factor:.2f}x' if par_factor is not None else '—'} · max {fmt_int(max_conc)} active"
    )
    job_kpi_sub = (
        f"{len(failed_jobs)} failed · {fmt_int(inst_total_hdr)} instances"
        + (f" · {fmt_int(retried_jobs_hdr)} retried jobs" if retried_jobs_hdr > 0 else "")
    )

    calls_total = _to_int(llm.get("calls_total"), 0)
    ok_cnt = _to_int(llm.get("succeeded"), 0)
    to_cnt = _to_int(llm.get("timed_out"), 0)
    fail_cnt = _to_int(llm.get("failed"), 0)
    in_tok = _to_int(llm.get("input_tokens"), 0)
    out_tok = _to_int(llm.get("output_tokens"), 0)
    cache_pct = _to_opt_float(llm.get("cache_hit_rate_of_input_pct"))
    missing_usage = _to_int(llm.get("missing_usage_calls"), 0)
    is_lb = bool(llm.get("usage_is_lower_bound")) or missing_usage > 0

    gap_tot = _to_int(gaps.get("total_gaps"), 0)
    gap_retry = _to_int(gaps.get("retryable_gaps"), 0)
    prev_gaps = _to_int(_as_map(prev_run.get("gaps")).get("total_gaps"), 0) if prev_run else None
    gap_delta_str = f" · {_fmt_delta(gap_tot, prev_gaps)} vs prior" if prev_gaps is not None else ""

    # Verdict Bar & Hero Status Pill
    if run_status == "FAILED" or failed_jobs:
        verdict_cls = "vb-fail"
        status_pill_cls = "hpill-red"
        verdict_badge = "FAILED"
        fail_names = ", ".join(j["job_id"] for j in failed_jobs[:3]) or "execution failure"
        verdict_text = (
            f"Run <strong>{esc(run_id)}</strong> terminated in <strong>FAILED</strong> state "
            f"({len(failed_jobs)} failed job instance{'s' if len(failed_jobs) != 1 else ''}: "
            f"<span class=\"mono\">{esc(fail_names)}</span>). "
            f"{fmt_int(completed_jobs)}/{fmt_int(total_jobs)} scheduled jobs completed; inspect Sections 01–05 for root cause."
        )
    elif is_live or run_status in _NON_TERMINAL_STATUSES:
        verdict_cls = "vb-live"
        status_pill_cls = "hpill-teal"
        verdict_badge = run_status
        verdict_text = (
            f"Run <strong>{esc(run_id)}</strong> is an active / non-terminal snapshot "
            f"({fmt_int(completed_jobs)}/{fmt_int(total_jobs)} completed). Metrics reflect observed progress at {esc(observed_at)}."
        )
    elif not jobs and total_jobs == 0:
        verdict_cls = "vb-live"
        status_pill_cls = "hpill-teal"
        verdict_badge = "EMPTY"
        verdict_text = (
            f"Run <strong>{esc(run_id)}</strong> contains 0 measured job instances and 0 LLM calls. "
            f"Verify run extraction inputs or wait for sealed job attempts."
        )
    elif gap_tot > 0 or run_status == "COMPLETED_WITH_GAPS":
        verdict_cls = "vb-warn"
        status_pill_cls = "hpill-amber"
        verdict_badge = "COMPLETED WITH GAPS"
        verdict_text = (
            f"Run <strong>{esc(run_id)}</strong> completed with 0 failed jobs and "
            f"<strong>{fmt_int(gap_tot)}</strong> named producer gaps ({fmt_int(gap_retry)} retryable). "
            f"Review Subsystem D and Drawer 1 to classify expected vs. actionable coverage gaps."
        )
    else:
        verdict_cls = "vb-pass"
        status_pill_cls = "hpill-green"
        verdict_badge = "SUCCEEDED"
        verdict_text = (
            f"Run <strong>{esc(run_id)}</strong> succeeded cleanly across "
            f"<strong>{fmt_int(completed_jobs)}/{fmt_int(total_jobs)}</strong> jobs with 0 failures and 0 producer gaps."
        )

    # Pulse Comparison Strip (1, 2, or 3 cards dynamically)
    pulse_cards: list[str] = []
    if prev_run:
        pulse_cards.append(_render_pulse_card(prev_run, "Prior Baseline Run", "pc-peer"))
    pulse_cards.append(_render_pulse_card(run, "Primary Run (Inspected)", "pc-primary", ref_gaps=prev_gaps))
    if next_run:
        next_lbl = "Live / Subsequent Run" if next_run.get("is_live_snapshot") else "Subsequent Run"
        pulse_cards.append(_render_pulse_card(next_run, next_lbl, "pc-peer", ref_gaps=gap_tot))
    pulse_strip_cls = f"pulse-strip pulse-strip-{len(pulse_cards)}"

    # Health Gates & Triage Rows
    gates = _build_health_gates(ctx)
    gates_html = "".join(
        f'<button type="button" class="gate-card gs-{esc(g["state"])}" '
        f'data-gate-target="{esc(g["target"])}" data-gate-facet="{esc(g["facet"])}">'
        f'  <div class="g-top"><span class="g-title">{esc(g["title"])}</span>'
        f'    <span class="badge {"b-red" if g["state"]=="fail" else ("b-amber" if g["state"]=="warn" else ("b-green" if g["state"]=="pass" else "b-slate"))}">{esc(g["state"].upper())}</span></div>'
        f'  <div class="g-metric mono">{esc(g["metric"])}</div>'
        f'  <div class="g-sub">{esc(g["sub"])}</div>'
        f'  <div class="gate-cta">Inspect →</div>'
        f'</button>'
        for g in gates
    )

    triage_rows = _build_triage_rows(ctx)
    triage_html = "".join(
        f'<tr>'
        f'  <td><span class="badge {"b-red" if r["sev"]=="fail" else ("b-amber" if r["sev"]=="warn" else ("b-green" if r["sev"]=="pass" else "b-slate"))}">{esc(r["sev_label"])}</span></td>'
        f'  <td><strong>{esc(r["symptom"])}</strong></td>'
        f'  <td>{esc(r["evidence"])}</td>'
        f'  <td>'
        + "".join(f'<button type="button" class="job-chip" data-jump-job="{esc(jid)}">{esc(jid)}</button>' for jid in r["affected_jobs"])
        + "".join(f'<span class="chip-static">{esc(sc)}</span>' for sc in r["static_chips"])
        + f'</td>'
        f'  <td>{esc(r["action"])}</td>'
        f'</tr>'
        for r in triage_rows
    )

    # Provenance Pills
    root_dag_id = str(run.get("root_dagster_run_id") or "")
    dag_lbl = dagster_id[:12] if dagster_id else "—"
    if disp_cnt > 1:
        dag_lbl = f"{dag_lbl} ({disp_cnt} dispatches" + (f", root {root_dag_id[:8]}" if root_dag_id and root_dag_id != dagster_id else "") + ")"
    prov_items = [
        ("Dagster Run", dag_lbl),
        (revision.label, revision.short),
        ("Source SHA", source_sha[:12] if source_sha else "—"),
        ("Observed", observed_at),
        ("Extracted", extracted_at),
    ]
    prov_pills_html = "".join(
        f'<span class="prov-pill">{esc(k)}: <strong class="mono">{esc(v)}</strong></span>'
        for k, v in prov_items
    )

    subsystems_html = _render_subsystem_cards(ctx)
    llm_html = _render_llm_section(ctx)
    matrix_html = _render_matrix_section(ctx)
    deepdive_html = _render_deepdive_section(ctx)

    cp_jobs = [str(x) for x in _as_list(parallel.get("critical_path_jobs")) if x]
    cp_inst_cnt = sum(1 for j in jobs if j["on_critical_path"])
    payload = {
        "run_id": run_id,
        "cp_job_count": len(cp_jobs),
        "cp_inst_count": cp_inst_cnt,
        "jobs": jobs,
    }
    payload_json = esc_json_script(payload)

    css_text = _build_css()
    js_text = _build_js(payload_json)

    ret_total = _to_int(ret.get("total_queries"), 0)
    inst_total = inst_total_hdr

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>AppSec Review · Metrics &amp; Run Telemetry Deep-Dive — {esc(run_id)}</title>
<style>{css_text}</style>
</head>
<body>
<div class="shell">
  <aside class="outline-rail" aria-label="Document Outline">
    <div class="rail-badge">ARTIFACT #1 · METRICS &amp; TELEMETRY</div>
    <nav class="rail-nav">
      <a class="rail-link active" href="#sec-hero"><span class="rail-num">00</span><span>Run Overview &amp; KPIs</span></a>
      <a class="rail-link" href="#sec-gates"><span class="rail-num">01</span><span>Health-Gate Strip</span></a>
      <a class="rail-link" href="#sec-triage"><span class="rail-num">02</span><span>Diagnostic Triage</span></a>
      <a class="rail-link" href="#sec-subsystems"><span class="rail-num">03</span><span>Subsystem Cards</span></a>
      <a class="rail-link" href="#sec-llm"><span class="rail-num">04</span><span>Model &amp; Lane Telemetry</span></a>
      <a class="rail-link" href="#sec-matrix"><span class="rail-num">05</span><span>Master Job Matrix</span></a>
      <a class="rail-link" href="#sec-deepdive"><span class="rail-num">06</span><span>Custody &amp; Drawers</span></a>
    </nav>
    <div class="rail-facts">
      <div class="rf-row"><span class="rf-k">Run ID</span><span class="rf-v mono">{esc(run_id)}</span></div>
      <div class="rf-row"><span class="rf-k">Verdict</span><span class="badge {_status_badge_class(run_status)}">{esc(verdict_badge)}</span></div>
      <div class="rf-row"><span class="rf-k">Non-Failed</span><span class="rf-v mono">{esc(non_failed_ratio)}</span></div>
      <div class="rf-row"><span class="rf-k">Instances</span><span class="rf-v mono">{fmt_int(inst_total)}</span></div>
      <div class="rf-row"><span class="rf-k">Gaps</span><span class="rf-v mono">{fmt_int(gap_tot)}</span></div>
    </div>
    <div class="rail-actions">
      <button type="button" class="rail-btn rb-wide" id="rail-print">Print / Save PDF</button>
      <button type="button" class="rail-btn" id="rail-csv">CSV</button>
      <button type="button" class="rail-btn" id="rail-json">JSON</button>
    </div>
  </aside>

  <main class="main-col">
    <!-- SECTION 00: HERO, VERDICT, KPI STRIP & RUN PULSE -->
    <section class="sec-card hero-card" id="sec-hero">
      <div class="hero-banner">
        <div class="hero-eyebrow">APPSEC REVIEW · METRICS &amp; RUN TELEMETRY DEEP-DIVE</div>
        <div class="hero-top">
          <div>
            <h1 class="hero-title">Run <span class="mono">{esc(run_id)}</span> Telemetry Deep-Dive</h1>
            <div class="hero-meta">
              <span>Profile: <strong class="mono">{esc(profile)}</strong></span>
              <span>Target: <strong class="mono">{esc(target_root)}</strong></span>
              {f'<span>{esc(revision.label)}: <strong class="mono">{esc(revision.short)}</strong></span>' if has_revision else ''}
            </div>
          </div>
          <div class="hero-pills">
            <span class="hpill {status_pill_cls}">{esc(verdict_badge)}</span>
            <span class="hpill">Non-Failed {esc(non_failed_ratio)}</span>
            <span class="hpill mono">{esc(profile)}</span>
            {f'<span class="hpill mono">{esc(revision.text)}</span>' if has_revision else ''}
          </div>
        </div>
      </div>

      <div class="verdict-bar {verdict_cls}">
        <div>{verdict_text}</div>
        <span class="mono"><strong>{fmt_int(len(jobs))}</strong> measured instances · <strong>{fmt_int(calls_total)}</strong> LLM calls</span>
      </div>

      <div class="hero-body">
        <div class="kpi-strip">
          <div class="kpi-box">
            <div class="kpi-k">{"Active Dispatch Wall" if (act_wall_s and idle_gap_s > 900.0) else "Wall Clock &amp; Concurrency"}</div>
            <div class="kpi-v mono">{esc(fmt_dur(wall_s))}</div>
            <div class="kpi-sub">{esc(wall_kpi_sub)}</div>
          </div>
          <div class="kpi-box {"kt-red" if failed_jobs else ("kt-amber" if gap_tot else "kt-green")}">
            <div class="kpi-k">Semantic Jobs</div>
            <div class="kpi-v mono">{fmt_int(completed_jobs)}/{fmt_int(total_jobs)}</div>
            <div class="kpi-sub">{esc(job_kpi_sub)}</div>
          </div>
          <div class="kpi-box kt-purple">
            <div class="kpi-k">LLM Calls &amp; Outcomes</div>
            <div class="kpi-v mono">{fmt_int(calls_total)}</div>
            <div class="kpi-sub">{fmt_int(ok_cnt)} OK · {fmt_int(to_cnt)} TO · {fmt_int(fail_cnt)} fail</div>
          </div>
          <div class="kpi-box {"kt-amber" if is_lb else "kt-green"}">
            <div class="kpi-k">Tokens &amp; Cache</div>
            <div class="kpi-v mono">{esc(fmt_tokens(in_tok + out_tok, lower_bound=is_lb))}</div>
            <div class="kpi-sub">Cache {esc(_fmt_pct(cache_pct))}{" · ≥ LB custody" if is_lb else ""}</div>
          </div>
          <div class="kpi-box kt-blue">
            <div class="kpi-k">Retrieval &amp; Cgroups</div>
            <div class="kpi-v mono">{esc(_fmt_si_bytes(cgroup.get("memory_peak_bytes")) if cgroup["present"] else fmt_int(ret_total) + " qry")}</div>
            <div class="kpi-sub">{fmt_int(ret_total)} queries · {fmt_int(_to_int(cgroup.get("oom_events"), 0))} OOM</div>
          </div>
          <div class="kpi-box {"kt-amber" if gap_tot else "kt-green"}">
            <div class="kpi-k">Producer Gaps</div>
            <div class="kpi-v mono">{fmt_int(gap_tot)}</div>
            <div class="kpi-sub">{fmt_int(gap_retry)} retryable{esc(gap_delta_str)}</div>
          </div>
        </div>

        <div class="prov-pills">{prov_pills_html}</div>

        <div class="{pulse_strip_cls}">
          {"".join(pulse_cards)}
        </div>
      </div>
    </section>

    <!-- SECTION 01: AUTOMATED HEALTH-GATE COMMAND STRIP -->
    <section class="sec-card" id="sec-gates">
      <div class="sec-header">
        <div class="sec-title-wrap"><span class="sec-num">01</span><h2>Automated Health-Gate Command Strip</h2></div>
        <span class="sec-sub">Click any gate to jump directly to its supporting evidence and filter the master matrix</span>
      </div>
      <div class="gates-grid">{gates_html}</div>
    </section>

    <!-- SECTION 02: SYMPTOM -> EVIDENCE -> RUNBOOK TRIAGE -->
    <section class="sec-card" id="sec-triage">
      <div class="sec-header">
        <div class="sec-title-wrap"><span class="sec-num">02</span><h2>Diagnostic Triage &amp; Runbook Actions</h2></div>
        <span class="sec-sub">Synthesized directly from observed job statuses, LLM errors, producer gaps, and instrumentation boundaries</span>
      </div>
      <div class="tbl-wrap">
        <table class="data-tbl">
          <thead><tr>
            <th>Severity</th><th>Symptom</th><th>Observed Evidence</th><th>Affected Jobs</th><th>Runbook Action</th>
          </tr></thead>
          <tbody>{triage_html}</tbody>
        </table>
      </div>
    </section>

    <!-- SECTION 03: SUBSYSTEM DIAGNOSTIC CARDS -->
    <section class="sec-card" id="sec-subsystems">
      <div class="sec-header">
        <div class="sec-title-wrap"><span class="sec-num">03</span><h2>Subsystem Diagnostic Cards</h2></div>
        <span class="sec-sub">LLM reliability, model lane pooling, retrieval/cgroup headroom, and top recurring producer gap drivers</span>
      </div>
      {subsystems_html}
    </section>

    <!-- SECTION 04: MODEL & LANE TELEMETRY -->
    <section class="sec-card" id="sec-llm">
      <div class="sec-header">
        <div class="sec-title-wrap"><span class="sec-num">04</span><h2>Model &amp; Lane Telemetry Deep-Dive</h2></div>
        <span class="sec-sub">Observed per-model latency percentiles on a shared scale, token/cache efficiency, and per-job caller breakdown</span>
      </div>
      {llm_html}
    </section>

    <!-- SECTION 05: INTERACTIVE MASTER JOB TELEMETRY MATRIX -->
    <section class="sec-card" id="sec-matrix">
      <div class="sec-header">
        <div class="sec-title-wrap"><span class="sec-num">05</span><h2>Interactive Master {len(jobs)}-Instance Job Telemetry Matrix</h2></div>
        <span class="sec-sub">Sortable 15-column matrix with inline drilldown panels, stage filters, facet pills, and CSV/JSON/Markdown export</span>
      </div>
      {matrix_html}
    </section>

    <!-- SECTION 06: EPISTEMIC CUSTODY & COLLAPSIBLE DEEP-DIVE DRAWERS -->
    <section class="sec-card" id="sec-deepdive">
      <div class="sec-header">
        <div class="sec-title-wrap"><span class="sec-num">06</span><h2>Epistemic Custody &amp; Raw Telemetry Drawers</h2></div>
        <span class="sec-sub">Lower-bound accounting rules, host instrumentation boundaries, raw cgroup/span tables, and extractor provenance notes</span>
      </div>
      {deepdive_html}
    </section>

    <footer class="report-footer">
      AppSec Review · Metrics &amp; Run Telemetry Deep-Dive · Run <span class="mono">{esc(run_id)}</span> · Self-contained extracted telemetry
    </footer>
  </main>
</div>
<script>{js_text}</script>
</body>
</html>
"""
