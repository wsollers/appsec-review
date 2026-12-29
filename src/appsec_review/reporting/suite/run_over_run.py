"""Production Artifact #2 renderer: Run-over-Run Trajectory & Regression Diff.

Renders a self-contained, zero-external-dependency HTML report comparing a
chronological cohort of AppSec Review runs produced by
``extract_multi_run_bundle(...)`` (or a single-run baseline when no peer runs
exist yet).
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
import math
import re
from typing import Any

from appsec_review.reporting.revision_display import revision_from_fields

from ._common import (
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
    fmt_tokens,
    short_job_name,
    stage_for_job,
)

# Accent palette cycled dynamically across runs in run_order (never hardcoded to run IDs).
_RUN_ACCENTS: tuple[str, ...] = (
    "#64748B",  # Slate (earliest baseline)
    "#0369A1",  # Sky blue
    "#6D28D9",  # Violet
    "#1D4ED8",  # Cobalt
    "#0F766E",  # Teal (primary / latest completed)
    "#B45309",  # Amber (live / canary / trailing)
    "#BE185D",  # Magenta
    "#15803D",  # Green
)

_NON_TERMINAL_STATUSES = frozenset({"RUNNING", "IN_PROGRESS", "STARTED", "QUEUED", "PENDING", "LIVE"})
_FAILED_STATUSES = frozenset({"FAILED", "ERROR", "CRASHED", "CANCELED", "CANCELLED", "ABORTED"})
_GAP_STATUSES = frozenset({"COMPLETED_WITH_GAPS", "SUCCEEDED_WITH_GAPS", "PARTIAL"})
_CLEAN_STATUSES = frozenset({"SUCCEEDED", "COMPLETED", "PASSED", "OK"})


def _safe_json_script(obj: Any) -> str:
    """Embed JSON safely inside ``<script>`` tags with zero raw HTML angle brackets."""
    return esc_json_script(obj).replace("<", r"\u003c").replace(">", r"\u003e")


def _as_mapping(val: Any) -> Mapping[str, Any]:
    return val if isinstance(val, Mapping) else {}


def _as_list(val: Any) -> list[Any]:
    return list(val) if isinstance(val, list) else []


def _to_int(val: Any, default: int = 0) -> int:
    if isinstance(val, bool) or val is None:
        return default
    try:
        return int(round(float(val)))
    except (TypeError, ValueError):
        return default


def _to_float(val: Any) -> float | None:
    if isinstance(val, bool) or val is None:
        return None
    try:
        f = float(val)
        return f if math.isfinite(f) else None
    except (TypeError, ValueError):
        return None


def _short_run_id(run_id: str) -> str:
    """Compact label for axis ticks & pills derived dynamically from any run ID."""
    rid = str(run_id or "").strip()
    if not rid:
        return "run"
    # YYYY-MM-DD-NNNN -> MM-DD #N
    parts = rid.split("-")
    if len(parts) == 4 and len(parts[0]) == 4 and parts[0].isdigit() and parts[3].isdigit():
        return f"{parts[1]}-{parts[2]} #{int(parts[3])}"
    if len(rid) <= 14:
        return rid
    return rid[:13] + "…"


def _extract_model_name(item: Any) -> str:
    """Extract a clean model identifier from either a string or a ``{model, provider}`` mapping."""
    if isinstance(item, Mapping):
        raw = item.get("model") or item.get("name") or item.get("id") or ""
        return str(raw).strip()
    return str(item or "").strip()


def _model_short(models: Sequence[Any], profile: str) -> str:
    """Summarize configured models concisely for badges & subtitles."""
    cleaned = [name for name in (_extract_model_name(m) for m in models) if name]
    if cleaned:
        uniq: list[str] = []
        for m in cleaned:
            short = m.replace("gemini-", "G").replace("claude-", "C-").replace("gpt-", "GPT-")
            if short not in uniq:
                uniq.append(short)
        joined = " / ".join(uniq[:2])
        return joined if len(joined) <= 28 else joined[:27] + "…"
    prof = str(profile or "").strip()
    if prof:
        return prof if len(prof) <= 28 else prof[:27] + "…"
    return "default"


def _parse_reason_counts(raw: Any) -> dict[str, int]:
    """Normalize gap reason counts from either ``{reason: count}`` or ``[[reason, count], ...]``."""
    out: dict[str, int] = {}
    if isinstance(raw, Mapping):
        for k, v in raw.items():
            rk = str(k or "").strip()
            cnt = _to_int(v, 0)
            if rk and cnt > 0:
                out[rk] = out.get(rk, 0) + cnt
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                rk = str(item[0] or "").strip()
                cnt = _to_int(item[1], 0)
                if rk and cnt > 0:
                    out[rk] = out.get(rk, 0) + cnt
    return out


def _nice_ceil(val: float, min_val: float = 10.0) -> float:
    """Compute a clean chart y-axis ceiling >= max(val, min_val)."""
    target = max(float(val or 0.0), min_val)
    if target <= 0:
        return min_val
    exp = math.floor(math.log10(target))
    base = 10.0 ** exp
    frac = target / base
    if frac <= 1.0:
        nice = 1.0
    elif frac <= 1.25:
        nice = 1.25
    elif frac <= 1.5:
        nice = 1.5
    elif frac <= 2.0:
        nice = 2.0
    elif frac <= 2.5:
        nice = 2.5
    elif frac <= 3.0:
        nice = 3.0
    elif frac <= 4.0:
        nice = 4.0
    elif frac <= 5.0:
        nice = 5.0
    elif frac <= 6.0:
        nice = 6.0
    elif frac <= 8.0:
        nice = 8.0
    else:
        nice = 10.0
    return nice * base


def _pct_delta(new: float | int | None, old: float | int | None) -> float | None:
    n = _to_float(new)
    o = _to_float(old)
    if n is None or o is None or o == 0:
        return None
    return ((n - o) / abs(o)) * 100.0


def _fmt_signed_int(delta: int | None) -> str:
    if delta is None:
        return "—"
    if delta > 0:
        return f"+{delta:,}"
    if delta < 0:
        return f"−{abs(delta):,}"
    return "0"


def _fmt_signed_pct(pct: float | None, digits: int = 1) -> str:
    if pct is None:
        return "—"
    if pct > 0:
        return f"+{pct:.{digits}f}%"
    if pct < 0:
        return f"−{abs(pct):.{digits}f}%"
    return f"0.{'0' * digits}%"


def _fmt_signed_dur(delta_s: float | None) -> str:
    if delta_s is None:
        return "—"
    if abs(delta_s) < 0.05:
        return "0.0s"
    sign = "+" if delta_s > 0 else "−"
    return f"{sign}{fmt_dur(abs(delta_s))}"


def _status_dot_class(status: str | None) -> str:
    if not status:
        return "dot-miss"
    s = str(status).strip().upper()
    if s in _CLEAN_STATUSES:
        return "dot-ok"
    if s in _GAP_STATUSES or "GAP" in s:
        return "dot-amber"
    if s in _FAILED_STATUSES:
        return "dot-red"
    if s in _NON_TERMINAL_STATUSES:
        return "dot-live"
    return "dot-miss"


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


def _parse_iso_epoch_ror(ts: Any) -> float | None:
    if not ts or not isinstance(ts, str):
        return None
    s = ts.strip()
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _normalize_tracker_block(raw: Any) -> dict[str, int]:
    """Normalize flat, summary-wrapped, or nested tracker count structures."""
    m = _as_mapping(raw)
    summary = _as_mapping(m.get("summary"))
    raw_counts = _as_mapping(m.get("counts"))
    counts = raw_counts if raw_counts else (summary if summary else m)

    real_issue = _to_int(
        counts.get("real_issue")
        if counts.get("real_issue") is not None
        else (counts.get("confirmed") if counts.get("confirmed") is not None else summary.get("real_issue")),
        0,
    )
    fp = _to_int(
        counts.get("false_positive")
        if counts.get("false_positive") is not None
        else (counts.get("not_an_issue") if counts.get("not_an_issue") is not None else summary.get("not_an_issue")),
        0,
    )
    unclear = _to_int(
        counts.get("unclear")
        if counts.get("unclear") is not None
        else (
            counts.get("undetermined")
            if counts.get("undetermined") is not None
            else (counts.get("inconclusive") if counts.get("inconclusive") is not None else summary.get("undetermined"))
        ),
        0,
    )
    unreviewed = _to_int(counts.get("unreviewed") or counts.get("pending"), 0)
    total = _to_int(
        m.get("total")
        or summary.get("total_findings")
        or summary.get("total_rows")
        or summary.get("total_leads")
        or summary.get("total"),
        0,
    )
    if total == 0:
        total = real_issue + fp + unclear + unreviewed
    return {
        "total": total,
        "real_issue": real_issue,
        "false_positive": fp,
        "unclear": unclear,
        "unreviewed": unreviewed,
    }


def _pick_tracker_block(*candidates: Any) -> dict[str, int]:
    parsed = [_normalize_tracker_block(c) for c in candidates if c is not None]
    for b in parsed:
        if (b["real_issue"] + b["false_positive"] + b["unclear"]) > 0:
            return b
    for b in parsed:
        if b["total"] > 0:
            return b
    return {"total": 0, "real_issue": 0, "false_positive": 0, "unclear": 0, "unreviewed": 0}


def _normalize_pocs(raw: Any) -> dict[str, int]:
    """Normalize PoC counts unwrapping nested ``counts.by_status`` when present."""
    m = _as_mapping(raw)
    nested_counts = m.get("counts")
    if isinstance(nested_counts, Mapping) and ("by_status" in nested_counts or "candidates" in nested_counts):
        by_st = _as_mapping(nested_counts.get("by_status"))
        total = _to_int(
            nested_counts.get("candidates")
            or m.get("candidates_total")
            or m.get("candidates")
            or m.get("total"),
            0,
        )
        omitted = _to_int(nested_counts.get("omitted") or m.get("omitted"), 0)
    else:
        by_st = _as_mapping(m.get("by_status") or m.get("statuses") or m.get("counts"))
        total = _to_int(m.get("candidates_total") or m.get("candidates") or m.get("total"), 0)
        omitted = _to_int(m.get("omitted"), 0)

    comp = _to_int(
        m.get("compile_verified")
        if m.get("compile_verified") is not None
        else by_st.get("compile_verified") or by_st.get("verified"),
        0,
    )
    art = _to_int(
        m.get("artifact_generated")
        if m.get("artifact_generated") is not None
        else by_st.get("artifact_generated") or by_st.get("generated"),
        0,
    )
    if total == 0 and by_st:
        total = sum(_to_int(v, 0) for v in by_st.values())
    if total == 0:
        total = max(comp, art)

    if art >= comp and (art + comp) > total and total > 0:
        built_only = max(0, art - comp)
    elif (comp + art) <= total:
        built_only = max(0, art)
    else:
        built_only = max(0, total - comp)
    unbuilt = max(0, total - comp - built_only)
    return {
        "total": total,
        "compile_verified": comp,
        "artifact_generated": art,
        "built_only": built_only,
        "unbuilt": unbuilt,
        "omitted": omitted,
    }


def _normalize_remediations(rem_raw: Any, val_raw: Any, jobs_raw: list[Mapping[str, Any]] | None = None) -> dict[str, int]:
    """Normalize remediation proposal & validation counts across flat, nested, and item-list schemas."""
    rm_outer = _as_mapping(rem_raw)
    vm_outer = _as_mapping(val_raw)
    rm = _as_mapping(rm_outer.get("counts")) if isinstance(rm_outer.get("counts"), Mapping) and "by_status" in rm_outer["counts"] else rm_outer
    vm = _as_mapping(vm_outer.get("counts")) if isinstance(vm_outer.get("counts"), Mapping) and "by_status" in vm_outer["counts"] else vm_outer

    r_st = dict(_as_mapping(rm.get("by_status") or rm.get("statuses") or (rm.get("counts") if not isinstance(_as_mapping(rm.get("counts")).get("by_status"), Mapping) else {})))
    if not r_st and isinstance(rm_outer.get("items"), list):
        for it in rm_outer["items"]:
            if isinstance(it, Mapping) and it.get("status"):
                st_k = str(it["status"])
                r_st[st_k] = r_st.get(st_k, 0) + 1

    v_st = dict(_as_mapping(vm.get("by_status") or vm.get("statuses") or (vm.get("counts") if not isinstance(_as_mapping(vm.get("counts")).get("by_status"), Mapping) else {})))
    if not v_st and isinstance(vm_outer.get("items"), list):
        for it in vm_outer["items"]:
            if isinstance(it, Mapping) and it.get("status"):
                st_k = str(it["status"])
                v_st[st_k] = v_st.get(st_k, 0) + 1

    admitted = _to_int(
        rm.get("admitted_total") or rm.get("admitted") or rm.get("candidates") or rm.get("total") or rm_outer.get("total"),
        0,
    )
    if admitted == 0 and isinstance(rm_outer.get("items"), list):
        admitted = len(rm_outer["items"])
    if admitted == 0 and r_st:
        admitted = sum(_to_int(v, 0) for v in r_st.values())

    proposed = _to_int(
        rm_outer.get("patches_with_diff")
        or rm.get("patches_with_diff")
        or rm_outer.get("proposed")
        or (
            rm.get("proposal_generated")
            if rm.get("proposal_generated") is not None
            else r_st.get("proposal_generated") or r_st.get("generated")
        ),
        0,
    )
    validated_total = _to_int(
        vm.get("validated_total") or vm.get("candidates") or vm.get("total") or vm_outer.get("total"),
        0,
    )
    if validated_total == 0 and isinstance(vm_outer.get("items"), list):
        validated_total = len(vm_outer["items"])
    if validated_total == 0 and v_st:
        validated_total = sum(_to_int(v, 0) for v in v_st.values())

    build_checked = _to_int(
        vm.get("build_checked") if vm.get("build_checked") is not None else v_st.get("build_checked"),
        0,
    )
    static_checked = _to_int(
        vm.get("static_checked") if vm.get("static_checked") is not None else v_st.get("static_checked"),
        0,
    )
    manual = _to_int(
        vm.get("manual_validation_required")
        if vm.get("manual_validation_required") is not None
        else v_st.get("manual_validation_required") or v_st.get("manual"),
        0,
    )
    rejected = _to_int(
        vm.get("rejected") if vm.get("rejected") is not None else v_st.get("rejected"),
        0,
    )

    if admitted == 0 and jobs_raw:
        for jr in jobs_raw:
            if str(jr.get("job_id") or "") == "job_remediation_planning":
                jc = _as_mapping(jr.get("counts"))
                admitted = _to_int(jc.get("acceptance.publish_handoff.item_count") or jc.get("load.verify_inputs.item_count"), 0)
                break
    if validated_total == 0 and jobs_raw:
        for jr in jobs_raw:
            if str(jr.get("job_id") or "") == "job_remediation_validation":
                jc = _as_mapping(jr.get("counts"))
                validated_total = _to_int(jc.get("acceptance.publish_handoff.item_count") or jc.get("load.verify_inputs.item_count"), 0)
                break

    if admitted == 0:
        admitted = max(proposed, validated_total, build_checked + static_checked + manual + rejected)
    if proposed == 0 and (build_checked + static_checked) > 0:
        proposed = build_checked + static_checked + manual + rejected
    denom = max(validated_total, build_checked + static_checked + manual + rejected, 0)
    other = max(0, denom - build_checked - static_checked - manual - rejected)
    return {
        "admitted": admitted,
        "proposed": proposed,
        "validated_total": denom,
        "auto_validated": build_checked + static_checked,
        "build_checked": build_checked,
        "static_checked": static_checked,
        "manual": manual,
        "rejected": rejected,
        "other": other,
    }


def _normalize_bundle(bundle: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize ``extract_multi_run_bundle(...)`` (or raw extracted data) into a rich report model."""
    root = _as_mapping(_scrub_redacted_any(bundle))
    extracted = _as_mapping(root.get("extracted_data")) if isinstance(root.get("extracted_data"), Mapping) else root

    s1_raw = [r for r in _as_list(extracted.get("section_1_run_over_run_summary")) if isinstance(r, Mapping)]
    s1_by_id: dict[str, Mapping[str, Any]] = {}
    for row in s1_raw:
        rid = str(row.get("run_id") or "").strip()
        if rid:
            s1_by_id[rid] = row

    s2_map = _as_mapping(extracted.get("section_2_detailed_job_timelines"))
    s3_root = _as_mapping(extracted.get("section_3_model_and_lane_effectiveness"))
    s3_models_map = _as_mapping(s3_root.get("by_run_models"))
    s3_lanes_map = _as_mapping(s3_root.get("by_run_lanes"))
    s4_map = _as_mapping(extracted.get("section_4_system_resource_telemetry_and_gaps"))
    gap_diff_map = _as_mapping(root.get("gap_diff") or root.get("multi_run_gap_diff"))
    top_trackers = _as_mapping(root.get("trackers"))

    # Derive canonical chronological run_order dynamically.
    raw_order = root.get("run_order") or extracted.get("runs_inspected") or list(s1_by_id.keys())
    run_order: list[str] = []
    for item in _as_list(raw_order):
        rid = str(item or "").strip()
        if rid and rid not in run_order:
            run_order.append(rid)
    for rid in s1_by_id:
        if rid not in run_order:
            run_order.append(rid)
    if not run_order:
        fallback_rid = str(root.get("primary_run_id") or "run-0001").strip() or "run-0001"
        run_order = [fallback_rid]

    # Identify primary, prev, and anchor runs dynamically.
    raw_primary = str(root.get("primary_run_id") or "").strip()
    if raw_primary and raw_primary in run_order:
        primary_id = raw_primary
    else:
        non_live = [
            rid
            for rid in run_order
            if not bool(_as_mapping(s1_by_id.get(rid)).get("is_live_snapshot"))
            and str(_as_mapping(s1_by_id.get(rid)).get("run_status") or "").upper() not in _NON_TERMINAL_STATUSES
        ]
        primary_id = non_live[-1] if non_live else run_order[-1]

    p_idx = run_order.index(primary_id)
    prev_id: str | None = None
    if len(run_order) >= 2:
        if p_idx > 0:
            prev_id = run_order[p_idx - 1]
        else:
            prev_id = run_order[1]

    anchor_id: str | None = None
    if len(run_order) >= 3:
        for rid in run_order:
            if rid != primary_id and rid != prev_id:
                anchor_id = rid
                break

    # Build normalized per-run records.
    runs: list[dict[str, Any]] = []
    runs_by_id: dict[str, dict[str, Any]] = {}

    for idx, rid in enumerate(run_order):
        s1 = _as_mapping(s1_by_id.get(rid))
        if not s1 and isinstance(extracted.get(rid), Mapping):
            s1 = _as_mapping(extracted.get(rid))
        s2 = _as_mapping(s2_map.get(rid))
        s3m = _as_mapping(s3_models_map.get(rid))
        s3l = _as_mapping(s3_lanes_map.get(rid))
        s4 = _as_mapping(s4_map.get(rid))
        gd = _as_mapping(gap_diff_map.get(rid))

        js = _as_mapping(s1.get("jobs_snapshot"))
        jfs = _as_mapping(s1.get("jobs_filesystem_scan"))
        llm = _as_mapping(s1.get("llm"))
        gaps_obj = _as_mapping(s1.get("gaps"))
        fnd = _as_mapping(s1.get("findings"))
        par = _as_mapping(s2.get("parallelization"))

        run_status = str(s1.get("run_status") or "UNKNOWN").strip().upper()
        is_live = bool(s1.get("is_live_snapshot")) or run_status in _NON_TERMINAL_STATUSES

        jobs_raw = [j for j in _as_list(s2.get("jobs")) if isinstance(j, Mapping)]
        if not jobs_raw and isinstance(s1.get("jobs"), Mapping):
            for jid_k, jval in s1["jobs"].items():
                if isinstance(jval, Mapping):
                    jrow = dict(jval)
                    jrow.setdefault("job_id", str(jid_k))
                    if "terminal_status" not in jrow and "status" in jrow:
                        jrow["terminal_status"] = jrow["status"]
                    jobs_raw.append(jrow)
        completed = _to_int(js.get("completed"), 0)
        total_jobs = _to_int(js.get("total"), 0)
        running = _to_int(js.get("running"), 0)
        remaining = _to_int(js.get("remaining"), 0)
        instances_total = _to_int(js.get("instances_total") or jfs.get("instances_total"), len(jobs_raw) or total_jobs)
        retried_jobs_cnt = _to_int(js.get("retried_jobs"), 0)

        if jobs_raw:
            sem_by_jid: dict[str, list[Mapping[str, Any]]] = {}
            for j in jobs_raw:
                jk = str(j.get("job_id") or "").strip()
                if jk:
                    sem_by_jid.setdefault(jk, []).append(j)
            sem_cnt = len(sem_by_jid)
            if total_jobs == 0:
                total_jobs = sem_cnt
            elif sem_cnt > 0 and total_jobs > sem_cnt and total_jobs == len(jobs_raw):
                # Normalize instance count (e.g. 51) to semantic job families (e.g. 46)
                total_jobs = sem_cnt
            sem_clean = sem_gaps = sem_fail = sem_run = 0
            for grp in sem_by_jid.values():
                sts = [str(x.get("terminal_status") or "").upper() for x in grp]
                if any(s in _FAILED_STATUSES for s in sts):
                    sem_fail += 1
                elif any(s in _NON_TERMINAL_STATUSES for s in sts):
                    sem_run += 1
                elif any(s in _GAP_STATUSES or "GAP" in s for s in sts) or any(_to_int(x.get("gap_count"), 0) > 0 for x in grp):
                    sem_gaps += 1
                else:
                    sem_clean += 1
            if completed == 0 or completed > total_jobs:
                completed = max(0, total_jobs - sem_fail - sem_run)
            if retried_jobs_cnt == 0:
                retried_jobs_cnt = sum(
                    1
                    for grp in sem_by_jid.values()
                    if any(
                        _to_int(x.get("attempt_count"), 1) > 1
                        or (str(x.get("attempt") or "") not in ("", "attempt_0001"))
                        for x in grp
                    )
                )
        else:
            sem_clean = sem_gaps = sem_fail = 0

        reach_pct = round(100.0 * completed / total_jobs, 1) if total_jobs > 0 else 0.0

        by_job_st = _as_mapping(jfs.get("by_job_status") or js.get("by_status"))
        clean_ok = _to_int(by_job_st.get("SUCCEEDED") or by_job_st.get("COMPLETED"), 0)
        with_gaps = _to_int(
            by_job_st.get("COMPLETED_WITH_GAPS")
            or by_job_st.get("SUCCEEDED_WITH_GAPS")
            or by_job_st.get("PARTIAL"),
            0,
        )
        failed_jobs = sum(_to_int(by_job_st.get(st), 0) for st in _FAILED_STATUSES)
        if jobs_raw and ((clean_ok == 0 and with_gaps == 0 and failed_jobs == 0) or (clean_ok + with_gaps + failed_jobs) > total_jobs):
            clean_ok, with_gaps, failed_jobs = sem_clean, sem_gaps, sem_fail

        cal_wall_s = (
            _to_float(s1.get("wall_clock_s"))
            or _to_float(s1.get("wall_clock_duration_s"))
            or _to_float(s1.get("run_duration_s"))
            or _to_float(par.get("wall_clock_s"))
        )
        active_wall_s = _to_float(s1.get("active_dispatch_wall_s") or par.get("active_dispatch_wall_s"))
        idle_gap_s = _to_float(s1.get("inter_dispatch_idle_s") or par.get("inter_dispatch_idle_s"))
        raw_disps = s1.get("dagster_dispatches")
        disp_cnt = len(raw_disps) if isinstance(raw_disps, list) else _to_int(raw_disps, 0)
        if (active_wall_s is None or idle_gap_s is None or disp_cnt == 0) and jobs_raw:
            ivs_r: list[tuple[float, float]] = []
            for j in jobs_raw:
                st_e = _parse_iso_epoch_ror(j.get("started_at"))
                ft_e = _parse_iso_epoch_ror(j.get("finished_at"))
                if st_e is not None and ft_e is not None and ft_e >= st_e:
                    ivs_r.append((st_e, ft_e))
            if ivs_r:
                ivs_r.sort()
                cl_r: list[list[float]] = []
                for st_e, ft_e in ivs_r:
                    if not cl_r or (st_e - cl_r[-1][1]) > 300.0:
                        cl_r.append([st_e, ft_e])
                    else:
                        cl_r[-1][1] = max(cl_r[-1][1], ft_e)
                act_c = sum(c[1] - c[0] for c in cl_r)
                span_c = cl_r[-1][1] - cl_r[0][0]
                if cal_wall_s is None:
                    cal_wall_s = span_c
                if active_wall_s is None:
                    active_wall_s = act_c
                if idle_gap_s is None:
                    idle_gap_s = max(0.0, (cal_wall_s or span_c) - act_c)
                if disp_cnt == 0:
                    disp_cnt = len(cl_r)

        has_idle_gap = bool(idle_gap_s is not None and idle_gap_s > 900.0 and active_wall_s is not None and active_wall_s > 0)
        wall_s = active_wall_s if has_idle_gap else (cal_wall_s if cal_wall_s is not None else active_wall_s)

        total_gaps = _to_int(
            gaps_obj.get("total_gaps")
            if gaps_obj.get("total_gaps") is not None
            else (
                gd.get("total_gaps")
                if gd.get("total_gaps") is not None
                else (gd.get("total") if gd.get("total") is not None else s1.get("gaps_total"))
            ),
            0,
        )
        retryable_gaps = _to_int(gaps_obj.get("retryable_gaps"), 0)
        gap_codes = {str(k): _to_int(v, 0) for k, v in _as_mapping(gaps_obj.get("by_code") or gd.get("codes")).items()}
        gap_reasons = _parse_reason_counts(gaps_obj.get("top_reasons"))
        if not gap_reasons:
            gap_reasons = _parse_reason_counts(gd.get("top_reasons") or gd.get("by_reason"))
        job_gaps = {
            str(k): _to_int(v, 0)
            for k, v in _as_mapping(gd.get("job_gaps") or gd.get("by_job") or s1.get("gaps_by_job")).items()
        }
        if not job_gaps and jobs_raw:
            for j in jobs_raw:
                jid = str(j.get("job_id") or "")
                gc = _to_int(j.get("gap_count"), 0)
                if jid and gc > 0:
                    job_gaps[jid] = job_gaps.get(jid, 0) + gc

        # LLM metrics (supports both _run_extractor canonical keys and legacy/nested keys)
        llm_calls = _to_int(
            llm.get("calls_total")
            if llm.get("calls_total") is not None
            else (llm.get("total_calls") if llm.get("total_calls") is not None else llm.get("calls")),
            0,
        )
        llm_timeouts = _to_int(
            llm.get("timed_out") if llm.get("timed_out") is not None else llm.get("timeouts"),
            0,
        )
        llm_retries = _to_int(
            llm.get("retry_calls")
            if llm.get("retry_calls") is not None
            else (llm.get("retries_total") if llm.get("retries_total") is not None else llm.get("retry_count_sum")),
            0,
        )
        llm_retry_pct = _to_float(llm.get("retry_rate_pct"))
        if llm_retry_pct is None:
            llm_retry_pct = round(100.0 * llm_retries / llm_calls, 2) if llm_calls > 0 else 0.0
        tok = _as_mapping(llm.get("tokens"))
        lat = _as_mapping(llm.get("latency"))
        tok_input = _to_int(
            llm.get("input_tokens") if llm.get("input_tokens") is not None else tok.get("input_sum"),
            0,
        )
        tok_output = _to_int(
            llm.get("output_tokens") if llm.get("output_tokens") is not None else tok.get("output_sum"),
            0,
        )
        tok_total = _to_int(tok.get("total_sum"), 0)
        if tok_total == 0:
            tok_total = tok_input + tok_output
        tok_missing = _to_int(
            llm.get("missing_usage_calls")
            if llm.get("missing_usage_calls") is not None
            else tok.get("calls_missing_tokens"),
            0,
        )
        tok_avail = _to_int(tok.get("calls_with_tokens"), max(0, llm_calls - tok_missing))
        tok_lower_bound = (
            bool(llm.get("usage_is_lower_bound"))
            or tok_missing > 0
            or (llm_calls > 0 and tok_avail < llm_calls)
        )
        lat_p50 = _to_float(lat.get("p50_ms"))
        lat_p95 = _to_float(lat.get("p95_ms"))
        cyber_rej = _to_int(llm.get("cyber_filter_rejections"), 0)

        # Trackers (per-run section_1.findings, section_3_lanes, or top-level fallback for primary)
        top_sum_trks = _as_mapping(_as_mapping(top_trackers.get("summary")).get("trackers"))
        t_sast = _pick_tracker_block(
            fnd.get("tracker_critical_sast"),
            s3l.get("critical_sast"),
            top_sum_trks.get("critical_sast") if rid == primary_id else None,
            top_trackers.get("critical_sast") if rid == primary_id else None,
        )
        t_hunt = _pick_tracker_block(
            fnd.get("tracker_hunt_and_blind"),
            s3l.get("hunt_and_blind_combined"),
            top_sum_trks.get("hunt_and_blind") if rid == primary_id else None,
            top_trackers.get("hunt_and_blind") if rid == primary_id else None,
        )
        t_ver = _pick_tracker_block(
            fnd.get("tracker_verifier_leads"),
            s3l.get("verifier_leads"),
            top_sum_trks.get("verifier_leads") if rid == primary_id else None,
            top_trackers.get("verifier_leads") if rid == primary_id else None,
        )

        pocs = _normalize_pocs(fnd.get("pocs"))
        rems = _normalize_remediations(fnd.get("remediations"), fnd.get("remediation_validations"), jobs_raw)

        isr_confirmed = _to_int(fnd.get("isr_confirmed"), 0)
        isr_supported = _to_int(fnd.get("isr_supported"), 0)
        isr_claims = _to_int(fnd.get("isr_claims_total"), 0)
        isr_packages = _to_int(fnd.get("isr_finding_packages"), 0)
        hunt_props = _to_int(fnd.get("hunt_club_propositions"), 0)
        has_explicit_club_conf = "hunt_club_confirmed" in fnd and fnd.get("hunt_club_confirmed") is not None
        hunt_conf = _to_int(fnd.get("hunt_club_confirmed"), 0)
        if not has_explicit_club_conf:
            s3_club = _as_mapping(_as_mapping(s3l.get("lanes")).get("independent_hunt_club"))
            hunt_conf = _to_int(s3_club.get("confirmed"), 0)
        hunt_unique = _to_int(fnd.get("hunt_club_promoted_unique") or fnd.get("blind_only_real_issues"), 0)

        combined_confirmed = _to_int(
            fnd.get("total_combined_confirmed") or fnd.get("final_report_confirmed"),
            0,
        )
        if combined_confirmed == 0 and jobs_raw:
            for jr in jobs_raw:
                if str(jr.get("job_id") or "") == "job_dossier_publication":
                    d_items = _to_int(_as_mapping(jr.get("counts")).get("dossiers.create.item_count"), 0)
                    if d_items > pocs["total"] > 0:
                        combined_confirmed = d_items - pocs["total"]
                    break
        if combined_confirmed == 0:
            dedup_b = _to_int(fnd.get("deduplicated_blind_real_issues"), 0)
            if dedup_b > 0:
                combined_confirmed = dedup_b + t_sast["real_issue"]
            else:
                combined_confirmed = max(isr_confirmed + hunt_conf, t_sast["real_issue"] + t_hunt["real_issue"])

        raw_ac = fnd.get("attack_chains")
        attack_chains = len(raw_ac) if isinstance(raw_ac, list) else _to_int(raw_ac, 0)

        models_cfg = _as_list(s1.get("configured_models"))
        profile = str(s1.get("profile") or s3m.get("profile") or "default").strip()
        src_sha = str(s1.get("source_sha256") or "").strip()
        target_root = str(s1.get("target_root") or "").strip()
        target_sha = str(s1.get("target_sha") or "").strip()
        dagster_id = str(s1.get("dagster_run_id") or "").strip()

        # Assign distinct accent cleanly (primary -> teal, live -> amber, else cycle palette)
        if rid == primary_id and not is_live:
            accent = PALETTE["teal"]
        elif is_live:
            accent = PALETTE["amber"]
        else:
            accent = _RUN_ACCENTS[idx % len(_RUN_ACCENTS)]

        role_tag = (
            "PRIMARY"
            if rid == primary_id
            else ("LIVE" if is_live else ("PREV" if rid == prev_id else ("ANCHOR" if rid == anchor_id else f"R{idx + 1}")))
        )

        # Build concise dynamic run note from observed telemetry
        note_parts = [f"{completed}/{total_jobs} jobs" if total_jobs else f"{len(jobs_raw)} jobs"]
        if wall_s is not None:
            if has_idle_gap and cal_wall_s is not None:
                note_parts.append(f"{fmt_dur(wall_s)} active ({fmt_dur(cal_wall_s)} E2E, {disp_cnt}d)")
            else:
                note_parts.append(fmt_dur(wall_s))
        note_parts.append(f"{fmt_int(total_gaps)} gaps")
        if isr_confirmed or combined_confirmed:
            note_parts.append(f"{fmt_int(combined_confirmed)} confirmed")
        if is_live:
            note_parts.append("live in-flight")

        rec: dict[str, Any] = {
            "index": idx,
            "run_id": rid,
            "short": _short_run_id(rid),
            "role": role_tag,
            "accent": accent,
            "is_primary": rid == primary_id,
            "is_prev": rid == prev_id,
            "is_anchor": rid == anchor_id,
            "is_live": is_live,
            "run_status": run_status,
            "terminal_confirmed": bool(s1.get("terminal_confirmed")),
            "profile": profile,
            "model_short": _model_short(models_cfg, profile),
            "configured_models": [name for name in (_extract_model_name(m) for m in models_cfg) if name],
            "source_sha256": src_sha,
            "source_sha_short": src_sha[:12] if src_sha else "—",
            "target_root": target_root,
            "target_sha": target_sha,
            **revision_from_fields(s1).report_fields(),
            "dagster_run_id": dagster_id,
            "dagster_short": dagster_id[:8] if dagster_id else "—",
            "created_at": str(s1.get("created_at") or s1.get("start_timestamp") or ""),
            "observed_at": str(s1.get("observed_at") or ""),
            "wall_clock_s": wall_s,
            "calendar_wall_s": cal_wall_s,
            "inter_dispatch_idle_s": idle_gap_s or 0.0,
            "dispatch_count": disp_cnt,
            "has_idle_gap": has_idle_gap,
            "instances_total": instances_total,
            "retried_jobs": retried_jobs_cnt,
            "wall_clock_hr": round(wall_s / 3600.0, 2) if wall_s is not None else None,
            "sum_job_dur_s": _to_float(par.get("sum_job_durations_s")),
            "parallelism_factor": _to_float(par.get("parallelism_factor")),
            "max_concurrent": _to_int(par.get("max_concurrent_job_instances"), 0),
            "eff_llm_concurrency": _to_float(par.get("effective_llm_concurrency")),
            "jobs_completed": completed,
            "jobs_total": total_jobs,
            "jobs_running": running,
            "jobs_remaining": remaining,
            "jobs_clean": clean_ok,
            "jobs_with_gaps": with_gaps,
            "jobs_failed": failed_jobs,
            "reach_pct": reach_pct,
            "total_gaps": total_gaps,
            "retryable_gaps": retryable_gaps,
            "gap_codes": gap_codes,
            "gap_reasons": gap_reasons,
            "job_gaps": job_gaps,
            "llm_calls": llm_calls,
            "llm_timeouts": llm_timeouts,
            "llm_retries": llm_retries,
            "llm_retry_pct": round(llm_retry_pct, 2),
            "tok_total": tok_total,
            "tok_input": tok_input,
            "tok_output": tok_output,
            "tok_avail": tok_avail,
            "tok_missing": tok_missing,
            "tok_lower_bound": tok_lower_bound,
            "lat_p50_ms": lat_p50,
            "lat_p95_ms": lat_p95,
            "cyber_rejections": cyber_rej,
            "isr_claims": isr_claims,
            "isr_confirmed": isr_confirmed,
            "isr_supported": isr_supported,
            "isr_packages": isr_packages,
            "hunt_props": hunt_props,
            "hunt_confirmed": hunt_conf,
            "hunt_unique": hunt_unique,
            "combined_confirmed": combined_confirmed,
            "attack_chains": attack_chains,
            "raw_sast": _to_int(fnd.get("raw_sast_observations"), 0),
            "in_scope_leads": _to_int(fnd.get("in_scope_leads"), 0),
            "triaged_admitted": _to_int(fnd.get("triaged_admitted"), 0),
            "tracker_sast": t_sast,
            "tracker_hunt": t_hunt,
            "tracker_ver": t_ver,
            "pocs": pocs,
            "rems": rems,
            "note": " · ".join(note_parts),
            "jobs_raw": jobs_raw,
            "models_breakdown": _as_mapping(s3m.get("models")),
            "failover": _as_mapping(s3m.get("failover_analysis")),
            "resource_spans_count": _to_int(_as_mapping(s4.get("resource_spans")).get("count"), 0),
        }
        runs.append(rec)
        runs_by_id[rid] = rec

    # Build unified per-job matrix across all runs.
    job_ids_ordered: list[str] = []
    seen_jids: set[str] = set()
    # First seed with canonical stage order for jobs actually observed in any run.
    observed_jids: set[str] = set()
    for r in runs:
        for j in r["jobs_raw"]:
            jid = str(j.get("job_id") or "").strip()
            if jid:
                observed_jids.add(jid)
        for jid in r["job_gaps"]:
            if jid:
                observed_jids.add(jid)

    for _sc, _sn, jlist in PIPELINE_STAGES:
        for jid in jlist:
            if jid in observed_jids and jid not in seen_jids:
                job_ids_ordered.append(jid)
                seen_jids.add(jid)
    for jid in sorted(observed_jids):
        if jid not in seen_jids:
            job_ids_ordered.append(jid)
            seen_jids.add(jid)

    job_rows: list[dict[str, Any]] = []
    for jid in job_ids_ordered:
        st_num, st_label, st_color = stage_for_job(jid)
        per_run: dict[str, dict[str, Any] | None] = {}
        for r in runs:
            rid = r["run_id"]
            matches = [j for j in r["jobs_raw"] if str(j.get("job_id") or "").strip() == jid]
            if not matches:
                # Check if job_gaps reported gaps without a job timeline row.
                jg_cnt = r["job_gaps"].get(jid, 0)
                if jg_cnt > 0:
                    per_run[rid] = {
                        "status": "COMPLETED_WITH_GAPS",
                        "dur": None,
                        "gaps": jg_cnt,
                        "retryable_gaps": 0,
                        "llm_calls": 0,
                        "llm_timeouts": 0,
                        "llm_retries": 0,
                        "llm_p95_ms": None,
                        "models_used": [],
                        "top_gap_reasons": [],
                        "error": None,
                    }
                else:
                    per_run[rid] = None
                continue

            # Aggregate multiple instances of the same job_id without multiplying shared family spans (e.g. default + unit-*).
            fam_spans = [_to_float(m.get("job_family_wall_span_s")) for m in matches]
            valid_fam_spans = [d for d in fam_spans if d is not None and d > 0]
            agg_dur: float | None = None
            if len(matches) == 1:
                agg_dur = _to_float(matches[0].get("duration_s"))
            else:
                st_epochs = [_parse_iso_epoch_ror(m.get("started_at")) for m in matches]
                ft_epochs = [_parse_iso_epoch_ror(m.get("finished_at")) for m in matches]
                valid_st = [x for x in st_epochs if x is not None]
                valid_ft = [x for x in ft_epochs if x is not None]
                if valid_st and valid_ft and max(valid_ft) >= min(valid_st):
                    agg_dur = round(max(valid_ft) - min(valid_st), 2)
                elif valid_fam_spans:
                    agg_dur = round(max(valid_fam_spans), 2)
                else:
                    durs = [_to_float(m.get("duration_s")) for m in matches]
                    valid_durs = [d for d in durs if d is not None]
                    has_default_and_unit = any(str(m.get("instance") or "default") == "default" for m in matches) and any(
                        str(m.get("instance") or "default") != "default" for m in matches
                    )
                    if valid_durs:
                        agg_dur = round(max(valid_durs) if has_default_and_unit else sum(valid_durs), 2)
            if agg_dur is not None:
                agg_dur = round(agg_dur, 2)
            agg_gaps = sum(_to_int(m.get("gap_count"), 0) for m in matches)
            agg_retry_gaps = sum(_to_int(m.get("retryable_gap_count"), 0) for m in matches)

            # Worst status wins across instances
            statuses = [str(m.get("terminal_status") or "UNKNOWN").upper() for m in matches]
            if any(s in _FAILED_STATUSES for s in statuses):
                agg_st = next(s for s in statuses if s in _FAILED_STATUSES)
            elif any(s in _NON_TERMINAL_STATUSES for s in statuses):
                agg_st = next(s for s in statuses if s in _NON_TERMINAL_STATUSES)
            elif any(s in _GAP_STATUSES or "GAP" in s for s in statuses) or agg_gaps > 0:
                agg_st = "COMPLETED_WITH_GAPS"
            else:
                agg_st = statuses[0]

            llm_calls = 0
            llm_to = 0
            llm_ret = 0
            p95_vals: list[float] = []
            models_set: list[str] = []
            reasons_acc: dict[str, int] = {}
            err_msg: str | None = None

            def _m_calls(row_m: Mapping[str, Any]) -> int:
                jl = _as_mapping(row_m.get("llm"))
                return _to_int(
                    jl.get("calls_total")
                    if jl.get("calls_total") is not None
                    else (jl.get("total_calls") if jl.get("total_calls") is not None else jl.get("calls")),
                    0,
                )

            def_calls = next(
                (_m_calls(m) for m in matches if str(m.get("instance") or "default") == "default"),
                -1,
            )
            for m in matches:
                jllm = _as_mapping(m.get("llm"))
                m_inst = str(m.get("instance") or "default")
                m_shared = bool(m.get("llm_invocations_shared")) or (
                    len(matches) > 1 and m_inst != "default" and _m_calls(m) > 0 and _m_calls(m) == def_calls
                )
                if jllm and not m_shared:
                    llm_calls += _m_calls(m)
                    llm_to += _to_int(
                        jllm.get("timed_out") if jllm.get("timed_out") is not None else jllm.get("timeouts"),
                        0,
                    )
                    llm_ret += _to_int(
                        jllm.get("retry_calls")
                        if jllm.get("retry_calls") is not None
                        else (
                            jllm.get("retries_total")
                            if jllm.get("retries_total") is not None
                            else jllm.get("retry_count_sum")
                        ),
                        0,
                    )
                    p95 = _to_float(_as_mapping(jllm.get("latency")).get("p95_ms"))
                    if p95 is not None:
                        p95_vals.append(p95)
                    mu = jllm.get("models_used")
                    if isinstance(mu, Mapping):
                        for mk in sorted(mu.keys(), key=lambda x: (-_to_int(mu[x], 0), str(x))):
                            if str(mk) not in models_set:
                                models_set.append(str(mk))
                    elif isinstance(mu, list):
                        for mk in mu:
                            if str(mk) not in models_set:
                                models_set.append(str(mk))
                tgr = m.get("top_gap_reasons")
                if isinstance(tgr, Mapping):
                    for rk, rv in tgr.items():
                        reasons_acc[str(rk)] = reasons_acc.get(str(rk), 0) + _to_int(rv, 0)
                elif isinstance(tgr, list):
                    for item in tgr:
                        if isinstance(item, (list, tuple)) and len(item) >= 2:
                            reasons_acc[str(item[0])] = reasons_acc.get(str(item[0]), 0) + _to_int(item[1], 0)
                if m.get("error") and not err_msg:
                    err_msg = str(m.get("error"))[:220]

            sorted_reasons = sorted(reasons_acc.items(), key=lambda kv: (-kv[1], kv[0]))[:6]
            per_run[rid] = {
                "status": agg_st,
                "dur": agg_dur,
                "gaps": agg_gaps,
                "retryable_gaps": agg_retry_gaps,
                "llm_calls": llm_calls,
                "llm_timeouts": llm_to,
                "llm_retries": llm_ret,
                "llm_p95_ms": round(max(p95_vals), 1) if p95_vals else None,
                "models_used": models_set,
                "top_gap_reasons": [[k, v] for k, v in sorted_reasons],
                "error": err_msg,
            }

        job_rows.append(
            {
                "job_id": jid,
                "short_name": short_job_name(jid),
                "stage_num": st_num,
                "stage_label": st_label,
                "stage_color": st_color,
                "per_run": per_run,
            }
        )

    # Compute gap churn between prev_id (baseline) and primary_id.
    prim = runs_by_id[primary_id]
    prev = runs_by_id.get(prev_id) if prev_id else None
    anchor = runs_by_id.get(anchor_id) if anchor_id else None

    churn_rows: list[dict[str, Any]] = []
    churn_counts = {"fixed": 0, "reduced": 0, "new": 0, "increased": 0, "persisting": 0}
    if prev is not None:
        all_reasons = sorted(set(prev["gap_reasons"].keys()) | set(prim["gap_reasons"].keys()))
        for reason in all_reasons:
            before = prev["gap_reasons"].get(reason, 0)
            after = prim["gap_reasons"].get(reason, 0)
            delta = after - before
            if before > 0 and after == 0:
                bucket = "fixed"
            elif before == 0 and after > 0:
                bucket = "new"
            elif delta < 0:
                bucket = "reduced"
            elif delta > 0:
                bucket = "increased"
            else:
                bucket = "persisting"
            churn_counts[bucket] += 1
            churn_rows.append(
                {
                    "reason": reason,
                    "before": before,
                    "after": after,
                    "delta": delta,
                    "bucket": bucket,
                }
            )
        churn_rows.sort(key=lambda x: (-abs(x["delta"]), -x["after"], -x["before"], x["reason"]))
    else:
        for reason, cnt in sorted(prim["gap_reasons"].items(), key=lambda kv: (-kv[1], kv[0])):
            churn_counts["persisting"] += 1
            churn_rows.append(
                {
                    "reason": reason,
                    "before": None,
                    "after": cnt,
                    "delta": None,
                    "bucket": "persisting",
                }
            )

    # Provenance notes (deduplicated)
    prov_notes: list[str] = []
    for src_list in (root.get("provenance_notes"), extracted.get("data_provenance_and_known_gaps")):
        for item in _as_list(src_list):
            s = str(item or "").strip()
            if s and s not in prov_notes:
                prov_notes.append(s)

    target_name = prim["target_root"] or next((r["target_root"] for r in runs if r["target_root"]), "")
    if target_name:
        target_short = target_name.rstrip("/\\").split("/")[-1].split("\\")[-1] or target_name
    else:
        target_short = "Target Repository"

    extracted_at = str(
        extracted.get("extracted_at_utc")
        or prim["observed_at"]
        or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )

    return {
        "run_order": run_order,
        "runs": runs,
        "runs_by_id": runs_by_id,
        "primary_id": primary_id,
        "prev_id": prev_id,
        "anchor_id": anchor_id,
        "primary": prim,
        "prev": prev,
        "anchor": anchor,
        "is_single_run": len(runs) == 1,
        "job_rows": job_rows,
        "churn_rows": churn_rows,
        "churn_counts": churn_counts,
        "provenance_notes": prov_notes,
        "target_root": target_name,
        "target_short": target_short,
        "extracted_at": extracted_at,
    }


# ---------------------------------------------------------------------------
# Promotion Gates & Verdict Classification (100% Dynamic)
# ---------------------------------------------------------------------------


def _evaluate_verdict_and_gates(model: dict[str, Any]) -> dict[str, Any]:
    """Derive verdict posture, promotion gates, wins, and blockers dynamically from run metrics."""
    prim = model["primary"]
    prev = model["prev"]
    anchor = model["anchor"]
    is_single = model["is_single_run"]

    def _build_gates(base: dict[str, Any] | None, label_prefix: str) -> list[dict[str, Any]]:
        gates: list[dict[str, Any]] = []
        if base is None:
            # Single-run baseline readiness gates
            g_reach = "PASS" if prim["jobs_failed"] == 0 and prim["reach_pct"] >= 90 else ("WARN" if prim["jobs_failed"] == 0 else "FAIL")
            gates.append(
                {
                    "id": "reach",
                    "name": "Pipeline Completion",
                    "status": g_reach,
                    "metric": f"{prim['jobs_completed']}/{prim['jobs_total']} ({prim['reach_pct']:.1f}%)",
                    "detail": f"{prim['jobs_clean']} clean · {prim['jobs_with_gaps']} w/ gaps · {prim['jobs_failed']} failed",
                    "filter": "failed" if prim["jobs_failed"] > 0 else "all",
                }
            )
            g_gaps = "PASS" if prim["total_gaps"] == 0 else ("WARN" if prim["total_gaps"] <= 25 else "FAIL")
            gates.append(
                {
                    "id": "gaps",
                    "name": "Producer Gap Volume",
                    "status": g_gaps,
                    "metric": f"{fmt_int(prim['total_gaps'])} gaps",
                    "detail": f"{fmt_int(prim['retryable_gaps'])} retryable · {len(prim['job_gaps'])} jobs affected",
                    "filter": "gaps",
                }
            )
            g_to = "PASS" if prim["llm_timeouts"] == 0 else ("WARN" if prim["llm_timeouts"] <= 5 else "FAIL")
            gates.append(
                {
                    "id": "timeouts",
                    "name": "LLM Timeouts & Retries",
                    "status": g_to,
                    "metric": f"{fmt_int(prim['llm_timeouts'])} TO · {prim['llm_retry_pct']:.1f}% retry",
                    "detail": f"{fmt_int(prim['llm_calls'])} calls · P95 {fmt_ms(prim['lat_p95_ms'])}",
                    "filter": "timeouts",
                }
            )
            g_yield = "PASS" if prim["combined_confirmed"] > 0 else "WARN"
            gates.append(
                {
                    "id": "yield",
                    "name": "Security Yield & Verification",
                    "status": g_yield,
                    "metric": f"{fmt_int(prim['combined_confirmed'])} confirmed",
                    "detail": f"ISR {fmt_int(prim['isr_confirmed'])} · Hunt {fmt_int(prim['hunt_confirmed'])} · PoCs {fmt_int(prim['pocs']['compile_verified'])}/{fmt_int(prim['pocs']['total'])}",
                    "filter": "llm",
                }
            )
            return gates

        # Multi-run comparison gates: prim vs base
        gap_d = prim["total_gaps"] - base["total_gaps"]
        gap_pct = _pct_delta(prim["total_gaps"], base["total_gaps"])
        if prim["total_gaps"] == 0 or gap_d <= 0:
            g_gaps = "PASS"
        elif gap_d <= 10:
            g_gaps = "WARN"
        else:
            g_gaps = "FAIL"
        gates.append(
            {
                "id": "gaps",
                "name": f"Gap Regression ({label_prefix})",
                "status": g_gaps,
                "metric": f"{fmt_int(base['total_gaps'])} → {fmt_int(prim['total_gaps'])} ({_fmt_signed_pct(gap_pct)})",
                "detail": f"Δ {_fmt_signed_int(gap_d)} gaps · {len(prim['job_gaps'])} jobs affected",
                "filter": "gaps",
            }
        )

        # Wall-clock runtime
        dur_d = (
            (prim["wall_clock_s"] - base["wall_clock_s"])
            if (prim["wall_clock_s"] is not None and base["wall_clock_s"] is not None)
            else None
        )
        dur_pct = _pct_delta(prim["wall_clock_s"], base["wall_clock_s"])
        if dur_pct is None:
            g_dur = "WARN"
        elif dur_pct <= 15.0:
            g_dur = "PASS"
        elif dur_pct <= 40.0:
            g_dur = "WARN"
        else:
            g_dur = "FAIL"
        gates.append(
            {
                "id": "duration",
                "name": f"Wall-Clock Latency ({label_prefix})",
                "status": g_dur,
                "metric": f"{fmt_dur(base['wall_clock_s'])} → {fmt_dur(prim['wall_clock_s'])}",
                "detail": f"Δ {_fmt_signed_dur(dur_d)} ({_fmt_signed_pct(dur_pct)})",
                "filter": "regressions",
            }
        )

        # LLM Timeouts & Retries
        to_d = prim["llm_timeouts"] - base["llm_timeouts"]
        if prim["llm_timeouts"] == 0 and prim["llm_retry_pct"] <= 10.0:
            g_to = "PASS"
        elif to_d <= 0 and prim["llm_timeouts"] <= 5:
            g_to = "WARN"
        else:
            g_to = "FAIL" if prim["llm_timeouts"] > base["llm_timeouts"] or prim["llm_timeouts"] > 10 else "WARN"
        gates.append(
            {
                "id": "timeouts",
                "name": f"LLM Stability ({label_prefix})",
                "status": g_to,
                "metric": f"{fmt_int(base['llm_timeouts'])} → {fmt_int(prim['llm_timeouts'])} TO",
                "detail": f"Retry {base['llm_retry_pct']:.1f}% → {prim['llm_retry_pct']:.1f}% · {fmt_int(prim['llm_calls'])} calls",
                "filter": "timeouts",
            }
        )

        # Security Yield & Reach
        yield_d = prim["combined_confirmed"] - base["combined_confirmed"]
        reach_d = round(prim["reach_pct"] - base["reach_pct"], 1)
        if prim["jobs_failed"] > 0:
            g_yld = "FAIL"
        elif yield_d >= 0 and reach_d >= -2.0:
            g_yld = "PASS"
        else:
            g_yld = "WARN"
        gates.append(
            {
                "id": "yield",
                "name": f"Reach & Security Yield ({label_prefix})",
                "status": g_yld,
                "metric": f"{fmt_int(base['combined_confirmed'])} → {fmt_int(prim['combined_confirmed'])} confirmed",
                "detail": f"Reach {base['reach_pct']:.1f}% → {prim['reach_pct']:.1f}% · {prim['jobs_failed']} failed jobs",
                "filter": "failed" if prim["jobs_failed"] > 0 else "improved",
            }
        )
        return gates

    gates_prev = _build_gates(prev, f"vs {prev['short']}" if prev else "Baseline")
    gates_anchor = _build_gates(anchor, f"vs {anchor['short']}") if anchor is not None else []

    # Overall verdict status
    fail_cnt = sum(1 for g in gates_prev if g["status"] == "FAIL")
    warn_cnt = sum(1 for g in gates_prev if g["status"] == "WARN")
    if is_single:
        if prim["jobs_failed"] > 0:
            v_tone = "fail"
            v_badge = "BASELINE WITH FAILURES"
            v_headline = f"Single-run baseline {prim['run_id']} completed with {prim['jobs_failed']} failed job(s) and {fmt_int(prim['total_gaps'])} producer gaps."
        elif prim["total_gaps"] > 0:
            v_tone = "warn"
            v_badge = "SINGLE-RUN BASELINE"
            v_headline = f"Baseline run {prim['run_id']} reached {prim['jobs_completed']}/{prim['jobs_total']} jobs ({prim['reach_pct']:.1f}%) with {fmt_int(prim['total_gaps'])} producer gaps and {fmt_int(prim['combined_confirmed'])} confirmed findings."
        else:
            v_tone = "pass"
            v_badge = "CLEAN BASELINE"
            v_headline = f"Clean baseline run {prim['run_id']} reached {prim['jobs_completed']}/{prim['jobs_total']} jobs with 0 producer gaps and {fmt_int(prim['combined_confirmed'])} confirmed findings."
    elif fail_cnt > 0:
        v_tone = "fail"
        v_badge = f"HOLD · {fail_cnt} FAIL / {warn_cnt} WARN"
        v_headline = (
            f"{prim['run_id']} vs {prev['run_id']}: {fail_cnt} blocking gate(s) failed — inspect regressions in §07 before promotion."
            if prev
            else f"{prim['run_id']}: {fail_cnt} gate(s) failed."
        )
    elif warn_cnt > 0:
        v_tone = "warn"
        v_badge = f"CONDITIONAL PASS · {warn_cnt} WARN"
        v_headline = (
            f"{prim['run_id']} vs {prev['run_id']}: gaps {fmt_int(prev['total_gaps'])} → {fmt_int(prim['total_gaps'])}, confirmed findings {fmt_int(prev['combined_confirmed'])} → {fmt_int(prim['combined_confirmed'])}; {warn_cnt} non-blocking warning(s)."
            if prev
            else f"{prim['run_id']}: {warn_cnt} warning(s)."
        )
    else:
        v_tone = "pass"
        v_badge = "PROMOTE · ALL GATES PASS"
        v_headline = (
            f"{prim['run_id']} vs {prev['run_id']}: all promotion gates green — gaps {fmt_int(prev['total_gaps'])} → {fmt_int(prim['total_gaps'])}, confirmed findings {fmt_int(prev['combined_confirmed'])} → {fmt_int(prim['combined_confirmed'])}."
            if prev
            else f"{prim['run_id']}: all gates passed."
        )

    # Dynamic Wins & Blockers computed from cohort telemetry
    wins: list[tuple[str, str]] = []
    blockers: list[tuple[str, str]] = []

    if prev is not None:
        gap_d = prim["total_gaps"] - prev["total_gaps"]
        if gap_d < 0:
            pct = _pct_delta(prim["total_gaps"], prev["total_gaps"])
            wins.append(
                (
                    f"Producer gaps reduced by {fmt_int(abs(gap_d))} ({_fmt_signed_pct(pct)})",
                    f"{prev['short']} ({fmt_int(prev['total_gaps'])}) → {prim['short']} ({fmt_int(prim['total_gaps'])}), with {model['churn_counts']['fixed']} gap reason(s) fully eliminated.",
                )
            )
        elif gap_d > 0:
            blockers.append(
                (
                    f"Producer gaps increased by +{fmt_int(gap_d)}",
                    f"{prev['short']} ({fmt_int(prev['total_gaps'])}) → {prim['short']} ({fmt_int(prim['total_gaps'])}), with {model['churn_counts']['new']} new gap signature(s).",
                )
            )
        else:
            wins.append(
                (
                    f"Producer gap count held steady at {fmt_int(prim['total_gaps'])}",
                    f"Zero net gap growth between {prev['short']} and {prim['short']}.",
                )
            )

        if prim["combined_confirmed"] > prev["combined_confirmed"]:
            wins.append(
                (
                    f"Confirmed security yield rose +{fmt_int(prim['combined_confirmed'] - prev['combined_confirmed'])}",
                    f"{fmt_int(prev['combined_confirmed'])} → {fmt_int(prim['combined_confirmed'])} confirmed findings (ISR {fmt_int(prim['isr_confirmed'])}, Hunt Club {fmt_int(prim['hunt_confirmed'])}, Attack Chains {fmt_int(prim['attack_chains'])}).",
                )
            )
        elif prim["combined_confirmed"] < prev["combined_confirmed"]:
            blockers.append(
                (
                    f"Confirmed security yield dropped {fmt_int(prim['combined_confirmed'] - prev['combined_confirmed'])}",
                    f"{fmt_int(prev['combined_confirmed'])} → {fmt_int(prim['combined_confirmed'])} confirmed findings between {prev['short']} and {prim['short']}.",
                )
            )

        if prim["wall_clock_s"] is not None and prev["wall_clock_s"] is not None:
            dd = prim["wall_clock_s"] - prev["wall_clock_s"]
            dp = _pct_delta(prim["wall_clock_s"], prev["wall_clock_s"])
            if dd < 0:
                wins.append(
                    (
                        f"Wall-clock runtime improved by {fmt_dur(abs(dd))} ({_fmt_signed_pct(dp)})",
                        f"{fmt_dur(prev['wall_clock_s'])} → {fmt_dur(prim['wall_clock_s'])}.",
                    )
                )
            elif dp is not None and dp > 20.0:
                blockers.append(
                    (
                        f"Wall-clock latency grew by +{fmt_dur(dd)} ({_fmt_signed_pct(dp)})",
                        f"{fmt_dur(prev['wall_clock_s'])} → {fmt_dur(prim['wall_clock_s'])}; check slowest regressed jobs in §07.",
                    )
                )

        if prim["llm_timeouts"] > prev["llm_timeouts"] or prim["llm_timeouts"] > 0:
            to_d = prim["llm_timeouts"] - prev["llm_timeouts"]
            blockers.append(
                (
                    f"{fmt_int(prim['llm_timeouts'])} LLM timeout(s) ({_fmt_signed_int(to_d)} vs {prev['short']})",
                    f"Retry rate {prim['llm_retry_pct']:.1f}% across {fmt_int(prim['llm_calls'])} calls (P95 latency {fmt_ms(prim['lat_p95_ms'])}).",
                )
            )
        elif prim["llm_calls"] > 0:
            wins.append(
                (
                    f"Zero LLM timeouts across {fmt_int(prim['llm_calls'])} calls",
                    f"Retry rate {prim['llm_retry_pct']:.1f}%, P50 {fmt_ms(prim['lat_p50_ms'])}, P95 {fmt_ms(prim['lat_p95_ms'])}.",
                )
            )
    else:
        wins.append(
            (
                f"Pipeline reached {prim['jobs_completed']}/{prim['jobs_total']} jobs ({prim['reach_pct']:.1f}%)",
                f"{prim['jobs_clean']} clean, {prim['jobs_with_gaps']} completed with gaps, wall clock {fmt_dur(prim['wall_clock_s'])}.",
            )
        )
        if prim["combined_confirmed"] > 0:
            wins.append(
                (
                    f"{fmt_int(prim['combined_confirmed'])} confirmed finding(s) produced",
                    f"ISR confirmed {fmt_int(prim['isr_confirmed'])}, Hunt Club confirmed {fmt_int(prim['hunt_confirmed'])}, PoCs verified {fmt_int(prim['pocs']['compile_verified'])}/{fmt_int(prim['pocs']['total'])}.",
                )
            )
        if prim["llm_timeouts"] > 0:
            blockers.append(
                (
                    f"{fmt_int(prim['llm_timeouts'])} LLM timeout(s) observed",
                    f"Retry rate {prim['llm_retry_pct']:.1f}% across {fmt_int(prim['llm_calls'])} calls.",
                )
            )

    if prim["pocs"]["compile_verified"] > 0:
        wins.append(
            (
                f"{fmt_int(prim['pocs']['compile_verified'])}/{fmt_int(prim['pocs']['total'])} PoCs compile-verified",
                f"{fmt_int(prim['rems']['proposed'])}/{fmt_int(prim['rems']['admitted'])} remediations proposed ({fmt_int(prim['rems']['build_checked'] + prim['rems']['static_checked'])} auto-checked).",
            )
        )

    if prim["jobs_failed"] > 0:
        failed_names = [
            j["job_id"]
            for j in model["job_rows"]
            if (j["per_run"].get(prim["run_id"]) or {}).get("status") in _FAILED_STATUSES
        ]
        blockers.append(
            (
                f"{prim['jobs_failed']} failed job(s) in {prim['short']}",
                f"Affected: {', '.join(failed_names[:5]) if failed_names else 'see §07 matrix'}.",
            )
        )

    if prim["total_gaps"] > 0 and prim["gap_reasons"]:
        top_r, top_c = next(iter(sorted(prim["gap_reasons"].items(), key=lambda kv: (-kv[1], kv[0]))))
        blockers.append(
            (
                f"Top remaining gap signature ({fmt_int(top_c)} occurrences)",
                f"{top_r}",
            )
        )

    if prim["cyber_rejections"] > 0:
        blockers.append(
            (
                f"{fmt_int(prim['cyber_rejections'])} model cyber-filter rejection(s)",
                f"Recorded during {prim['short']}; review prompt hygiene & fallback coverage.",
            )
        )

    if not wins:
        wins.append(("Baseline telemetry captured", f"Run {prim['run_id']} artifacts parsed cleanly with full epistemic provenance."))
    if not blockers:
        blockers.append(("No blocking regressions detected", f"All evaluated promotion gates passed for {prim['run_id']}."))

    return {
        "tone": v_tone,
        "badge": v_badge,
        "headline": v_headline,
        "gates_prev": gates_prev,
        "gates_anchor": gates_anchor,
        "wins": wins[:5],
        "blockers": blockers[:5],
    }


# ---------------------------------------------------------------------------
# 4 Inline Zero-Dependency SVG Charts (viewBox="0 0 640 316", 0 Text Overlaps)
# ---------------------------------------------------------------------------


def _svg_x_positions(n: int, plot_l: float, plot_w: float, pad: float = 40.0) -> list[float]:
    if n <= 1:
        return [plot_l + plot_w / 2.0]
    usable = max(10.0, plot_w - 2.0 * pad)
    step = usable / (n - 1)
    return [plot_l + pad + i * step for i in range(n)]


def _svg_bar_centers(n: int, plot_l: float, plot_w: float) -> list[float]:
    if n <= 1:
        return [plot_l + plot_w / 2.0]
    slot = plot_w / n
    return [plot_l + slot * (i + 0.5) for i in range(n)]


def _avoid_label_y(
    x: float,
    y: float,
    text: str,
    placed: list[tuple[float, float, float, float]],
    *,
    font_size: float = 10.0,
    min_y: float = 44.0,
    max_y: float = 236.0,
    alt_offsets: Sequence[float] = (0.0, -14.0, 18.0, -26.0, 30.0),
) -> float:
    """Pick a vertical label position that does not overlap any already-placed SVG text box."""
    half_w = max(10.0, len(text) * font_size * 0.34 + 3.0)
    h = font_size + 4.0

    def _collides(cy: float) -> bool:
        x0, x1 = x - half_w, x + half_w
        y0, y1 = cy - h + 2.0, cy + 3.0
        for px0, py0, px1, py1 in placed:
            if not (x1 <= px0 or x0 >= px1 or y1 <= py0 or y0 >= py1):
                return True
        return False

    chosen = max(min_y, min(max_y, y))
    for off in alt_offsets:
        cand = max(min_y, min(max_y, y + off))
        if not _collides(cand):
            chosen = cand
            break
    placed.append((x - half_w, chosen - h + 2.0, x + half_w, chosen + 3.0))
    return chosen


def _chart_01_gaps(model: dict[str, Any]) -> str:
    runs = model["runs"]
    n = len(runs)
    W, H = 640, 316
    plot_l, plot_r, plot_t, plot_b = 58.0, 616.0, 56.0, 240.0
    plot_w = plot_r - plot_l
    plot_h = plot_b - plot_t

    vals = [r["total_gaps"] for r in runs]
    max_y = _nice_ceil(max(vals, default=0) * 1.15, min_val=10.0)
    xs = _svg_x_positions(n, plot_l, plot_w, pad=42.0 if n > 1 else 0.0)

    def y_for(v: float) -> float:
        return plot_b - (max(0.0, v) / max_y) * plot_h

    parts: list[str] = [
        f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="Producer Gap Trajectory across runs">',
        '<defs><linearGradient id="c1Area" x1="0" y1="0" x2="0" y2="1">'
        '<stop offset="0%" stop-color="#0F766E" stop-opacity="0.22"/>'
        '<stop offset="100%" stop-color="#0F766E" stop-opacity="0.02"/>'
        "</linearGradient></defs>",
        f'<text x="16" y="22" font-size="12" font-weight="700" fill="{PALETTE["ink"]}">Chart 01 · Producer Gap Trajectory</text>',
        f'<text x="16" y="38" font-size="10" fill="{PALETTE["slate_muted"]}">Total recorded producer gaps per run (lower is better)</text>',
    ]

    # Top-right header delta pill (strictly in y=10..34 band above plot_t=56 so 0 data overlap is guaranteed)
    prim = model["primary"]
    prev = model["prev"]
    if prev is not None:
        gd = prim["total_gaps"] - prev["total_gaps"]
        gp = _pct_delta(prim["total_gaps"], prev["total_gaps"])
        pill_txt = f"{prev['short']}→{prim['short']}: {_fmt_signed_int(gd)} ({_fmt_signed_pct(gp, 0)})"
        pill_bg = PALETTE["green_tint"] if gd <= 0 else PALETTE["red_tint"]
        pill_bd = "#86EFAC" if gd <= 0 else "#FCA5A5"
        pill_fg = PALETTE["green"] if gd <= 0 else PALETTE["red"]
    else:
        pill_txt = f"Baseline: {fmt_int(prim['total_gaps'])} gaps"
        pill_bg = PALETTE["teal_tint"]
        pill_bd = "#99F6E4"
        pill_fg = PALETTE["teal"]
    pw = min(230.0, max(124.0, len(pill_txt) * 6.0 + 18.0))
    px = W - 14.0 - pw
    parts.append(
        f'<rect x="{px:.1f}" y="10" width="{pw:.1f}" height="24" rx="6" fill="{pill_bg}" stroke="{pill_bd}" stroke-width="1"/>'
        f'<text x="{px + pw / 2:.1f}" y="26" font-size="9.5" font-weight="700" fill="{pill_fg}" text-anchor="middle">{esc(pill_txt)}</text>'
    )

    # Gridlines (4 horizontal bands)
    for step_i in range(5):
        gv = max_y * step_i / 4.0
        gy = y_for(gv)
        parts.append(
            f'<line x1="{plot_l:.1f}" y1="{gy:.1f}" x2="{plot_r:.1f}" y2="{gy:.1f}" '
            f'stroke="{PALETTE["rule"]}" stroke-dasharray="{"none" if step_i == 0 else "3,3"}" stroke-width="1"/>'
            f'<text x="{plot_l - 8:.1f}" y="{gy + 3.5:.1f}" font-size="9.5" fill="{PALETTE["slate_muted"]}" text-anchor="end">{fmt_int(gv)}</text>'
        )

    pts = [(xs[i], y_for(vals[i])) for i in range(n)]
    if n >= 2:
        poly_pts = " ".join(f"{x:.1f},{y:.1f}" for x, y in pts)
        area_d = f"M {pts[0][0]:.1f},{plot_b:.1f} " + " ".join(f"L {x:.1f},{y:.1f}" for x, y in pts) + f" L {pts[-1][0]:.1f},{plot_b:.1f} Z"
        parts.append(f'<path d="{area_d}" fill="url(#c1Area)"/>')
        parts.append(f'<polyline points="{poly_pts}" fill="none" stroke="{PALETTE["teal"]}" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round"/>')

    placed: list[tuple[float, float, float, float]] = []
    for i, r in enumerate(runs):
        cx, cy = pts[i]
        is_p = r["is_primary"]
        dot_fill = PALETTE["amber"] if r["is_live"] else (PALETTE["teal"] if is_p else PALETTE["white"])
        dot_stroke = PALETTE["amber"] if r["is_live"] else PALETTE["teal"]
        rad = 6.0 if is_p else 4.5
        if is_p:
            parts.append(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="10" fill="{PALETTE["teal"]}" fill-opacity="0.14"/>')
        parts.append(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{rad:.1f}" fill="{dot_fill}" stroke="{dot_stroke}" stroke-width="2.2"/>')
        lbl = fmt_int(r["total_gaps"])
        ly = _avoid_label_y(cx, cy - 11.0, lbl, placed, font_size=10.0, min_y=plot_t + 10.0, max_y=plot_b - 6.0)
        parts.append(
            f'<text x="{cx:.1f}" y="{ly:.1f}" font-size="10" font-weight="700" '
            f'fill="{PALETTE["ink"] if is_p else PALETTE["slate_mid"]}" text-anchor="middle">{esc(lbl)}</text>'
        )

        # X-axis labels
        short_lbl = r["short"] if n <= 7 else f"R{i + 1}"
        sub_lbl = r["role"] if n <= 7 else r["short"][:7]
        parts.append(
            f'<text x="{cx:.1f}" y="258" font-size="9.5" font-weight="{"700" if is_p else "600"}" '
            f'fill="{PALETTE["teal"] if is_p else PALETTE["slate_sec"]}" text-anchor="middle">{esc(short_lbl)}</text>'
            f'<text x="{cx:.1f}" y="271" font-size="8.5" fill="{PALETTE["slate_muted"]}" text-anchor="middle">{esc(sub_lbl)}</text>'
        )

    # Legend (y=298)
    parts.append(
        f'<line x1="20" y1="296" x2="36" y2="296" stroke="{PALETTE["teal"]}" stroke-width="2.5"/>'
        f'<text x="42" y="300" font-size="9.5" fill="{PALETTE["slate_sec"]}">Producer Gaps</text>'
        f'<circle cx="150" cy="296" r="4.5" fill="{PALETTE["teal"]}"/>'
        f'<text x="160" y="300" font-size="9.5" fill="{PALETTE["slate_sec"]}">Primary Run</text>'
        f'<circle cx="256" cy="296" r="4.5" fill="{PALETTE["amber"]}"/>'
        f'<text x="266" y="300" font-size="9.5" fill="{PALETTE["slate_sec"]}">Live Snapshot</text>'
    )
    parts.append("</svg>")
    return "".join(parts)


def _chart_02_duration_reach(model: dict[str, Any]) -> str:
    runs = model["runs"]
    n = len(runs)
    W, H = 640, 316
    plot_l, plot_r, plot_t, plot_b = 54.0, 588.0, 56.0, 240.0
    plot_w = plot_r - plot_l
    plot_h = plot_b - plot_t

    hrs = [r["wall_clock_hr"] or 0.0 for r in runs]
    max_hr = _nice_ceil(max(hrs, default=0.0) * 1.18, min_val=1.0)
    xs = _svg_bar_centers(n, plot_l, plot_w)
    bw = min(44.0, max(16.0, (plot_w / max(n, 1)) * 0.44))

    def y_hr(h: float) -> float:
        return plot_b - (max(0.0, h) / max_hr) * plot_h

    def y_pct(p: float) -> float:
        return plot_b - (max(0.0, min(100.0, p)) / 100.0) * plot_h

    parts: list[str] = [
        f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="Wall-Clock Duration and Pipeline Reach">',
        f'<text x="16" y="22" font-size="12" font-weight="700" fill="{PALETTE["ink"]}">Chart 02 · Wall-Clock Duration &amp; Pipeline Reach</text>',
        f'<text x="16" y="38" font-size="10" fill="{PALETTE["slate_muted"]}">Left axis: wall-clock hours (bars) · Right axis: jobs reached % (line)</text>',
    ]

    for step_i in range(5):
        hv = max_hr * step_i / 4.0
        pv = 25 * step_i
        gy = plot_b - (step_i / 4.0) * plot_h
        parts.append(
            f'<line x1="{plot_l:.1f}" y1="{gy:.1f}" x2="{plot_r:.1f}" y2="{gy:.1f}" '
            f'stroke="{PALETTE["rule"]}" stroke-dasharray="{"none" if step_i == 0 else "3,3"}" stroke-width="1"/>'
            f'<text x="{plot_l - 8:.1f}" y="{gy + 3.5:.1f}" font-size="9.5" fill="{PALETTE["slate_muted"]}" text-anchor="end">{hv:.1f}h</text>'
            f'<text x="{plot_r + 8:.1f}" y="{gy + 3.5:.1f}" font-size="9.5" fill="{PALETTE["teal"]}" text-anchor="start">{pv}%</text>'
        )

    placed: list[tuple[float, float, float, float]] = []
    # Bars first
    for i, r in enumerate(runs):
        cx = xs[i]
        hr = r["wall_clock_hr"]
        h_val = hr or 0.0
        by = y_hr(h_val)
        bh = max(2.0, plot_b - by) if hr is not None else 2.0
        fill = PALETTE["amber"] if r["is_live"] else (PALETTE["cobalt"] if r["is_primary"] else "#94A3B8")
        parts.append(
            f'<rect x="{cx - bw / 2:.1f}" y="{by:.1f}" width="{bw:.1f}" height="{bh:.1f}" rx="4" '
            f'fill="{fill}" fill-opacity="{"0.88" if r["is_primary"] else "0.75"}"/>'
        )
        dur_lbl = f"{hr:.1f}h" if hr is not None else "—"
        if bh >= 28.0:
            dl_y = by + 15.0
            dl_col = PALETTE["white"]
            # Register placed box so reach line label never overlaps bar text
            half_w = max(12.0, len(dur_lbl) * 3.5 + 3.0)
            placed.append((cx - half_w, dl_y - 11.0, cx + half_w, dl_y + 3.0))
        else:
            dl_y = _avoid_label_y(cx, by - 7.0, dur_lbl, placed, font_size=9.5, min_y=plot_t + 10.0, max_y=plot_b - 6.0)
            dl_col = PALETTE["slate_mid"]
        parts.append(
            f'<text x="{cx:.1f}" y="{dl_y:.1f}" font-size="9.5" font-weight="700" fill="{dl_col}" text-anchor="middle">{esc(dur_lbl)}</text>'
        )

    # Reach line overlay
    r_pts = [(xs[i], y_pct(runs[i]["reach_pct"])) for i in range(n)]
    if n >= 2:
        pts_s = " ".join(f"{x:.1f},{y:.1f}" for x, y in r_pts)
        parts.append(f'<polyline points="{pts_s}" fill="none" stroke="{PALETTE["teal"]}" stroke-width="2.2" stroke-linejoin="round"/>')

    for i, r in enumerate(runs):
        cx, ry = r_pts[i]
        parts.append(f'<circle cx="{cx:.1f}" cy="{ry:.1f}" r="4.2" fill="{PALETTE["white"]}" stroke="{PALETTE["teal"]}" stroke-width="2.2"/>')
        rlbl = f"{r['reach_pct']:.0f}%"
        rly = _avoid_label_y(
            cx,
            ry - 9.0,
            rlbl,
            placed,
            font_size=9.5,
            min_y=plot_t + 10.0,
            max_y=plot_b - 6.0,
            alt_offsets=(0.0, 18.0, -16.0, 30.0, -28.0),
        )
        parts.append(
            f'<text x="{cx:.1f}" y="{rly:.1f}" font-size="9.5" font-weight="700" fill="{PALETTE["teal_dark"]}" text-anchor="middle">{esc(rlbl)}</text>'
        )

        short_lbl = r["short"] if n <= 7 else f"R{i + 1}"
        sub_lbl = f"{r['jobs_completed']}/{r['jobs_total']}" if r["jobs_total"] else "0/0"
        parts.append(
            f'<text x="{cx:.1f}" y="258" font-size="9.5" font-weight="{"700" if r["is_primary"] else "600"}" '
            f'fill="{PALETTE["teal"] if r["is_primary"] else PALETTE["slate_sec"]}" text-anchor="middle">{esc(short_lbl)}</text>'
            f'<text x="{cx:.1f}" y="271" font-size="8.5" fill="{PALETTE["slate_muted"]}" text-anchor="middle">{esc(sub_lbl)}</text>'
        )

    parts.append(
        f'<rect x="20" y="290" width="12" height="10" rx="2" fill="{PALETTE["cobalt"]}"/>'
        f'<text x="38" y="299" font-size="9.5" fill="{PALETTE["slate_sec"]}">Primary Wall Hours</text>'
        f'<rect x="166" y="290" width="12" height="10" rx="2" fill="#94A3B8"/>'
        f'<text x="184" y="299" font-size="9.5" fill="{PALETTE["slate_sec"]}">Peer Wall Hours</text>'
        f'<line x1="298" y1="295" x2="316" y2="295" stroke="{PALETTE["teal"]}" stroke-width="2.2"/>'
        f'<text x="322" y="299" font-size="9.5" fill="{PALETTE["slate_sec"]}">Jobs Reached %</text>'
    )
    parts.append("</svg>")
    return "".join(parts)


def _chart_03_yield(model: dict[str, Any]) -> str:
    runs = model["runs"]
    n = len(runs)
    W, H = 640, 316
    plot_l, plot_r, plot_t, plot_b = 54.0, 616.0, 56.0, 240.0
    plot_w = plot_r - plot_l
    plot_h = plot_b - plot_t

    series_vals = [
        max(r["combined_confirmed"], r["isr_supported"], r["hunt_confirmed"], r["tracker_hunt"]["real_issue"])
        for r in runs
    ]
    max_y = _nice_ceil(max(series_vals, default=0) * 1.18, min_val=10.0)
    xs = _svg_bar_centers(n, plot_l, plot_w)
    slot_w = plot_w / max(n, 1)
    bw = min(15.0, max(6.0, (slot_w - 20.0) / 3.0))
    gap = 3.0

    def y_for(v: float) -> float:
        return plot_b - (max(0.0, v) / max_y) * plot_h

    parts: list[str] = [
        f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="Security Yield and Confirmation Progression">',
        f'<text x="16" y="22" font-size="12" font-weight="700" fill="{PALETTE["ink"]}">Chart 03 · Security Yield &amp; Verification</text>',
        f'<text x="16" y="38" font-size="10" fill="{PALETTE["slate_muted"]}">Combined Confirmed vs ISR Supported vs Hunt/Blind Real Issues</text>',
    ]

    for step_i in range(5):
        gv = max_y * step_i / 4.0
        gy = y_for(gv)
        parts.append(
            f'<line x1="{plot_l:.1f}" y1="{gy:.1f}" x2="{plot_r:.1f}" y2="{gy:.1f}" '
            f'stroke="{PALETTE["rule"]}" stroke-dasharray="{"none" if step_i == 0 else "3,3"}" stroke-width="1"/>'
            f'<text x="{plot_l - 8:.1f}" y="{gy + 3.5:.1f}" font-size="9.5" fill="{PALETTE["slate_muted"]}" text-anchor="end">{fmt_int(gv)}</text>'
        )

    placed: list[tuple[float, float, float, float]] = []
    colors = (PALETTE["teal"], PALETTE["blue"], PALETTE["purple"])

    for i, r in enumerate(runs):
        cx = xs[i]
        group_w = 3 * bw + 2 * gap
        start_x = cx - group_w / 2.0
        triple = (
            r["combined_confirmed"],
            r["isr_supported"],
            max(r["hunt_confirmed"], r["tracker_hunt"]["real_issue"]),
        )
        for bi, val in enumerate(triple):
            bx = start_x + bi * (bw + gap)
            by = y_for(val)
            bh = max(0.0, plot_b - by)
            if val > 0:
                bh = max(3.0, bh)
                parts.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bw:.1f}" height="{bh:.1f}" rx="2.5" fill="{colors[bi]}"/>')
                lbl = str(val)
                lx = bx + bw / 2.0
                ly = _avoid_label_y(
                    lx,
                    by - 5.0,
                    lbl,
                    placed,
                    font_size=9.0,
                    min_y=plot_t + 9.0,
                    max_y=plot_b - 4.0,
                    alt_offsets=(0.0, -11.0, -22.0, 14.0),
                )
                parts.append(
                    f'<text x="{lx:.1f}" y="{ly:.1f}" font-size="9" font-weight="700" fill="{colors[bi]}" text-anchor="middle">{esc(lbl)}</text>'
                )

        short_lbl = r["short"] if n <= 7 else f"R{i + 1}"
        sub_lbl = f"PoC {r['pocs']['compile_verified']}" if r["pocs"]["total"] else r["role"]
        parts.append(
            f'<text x="{cx:.1f}" y="258" font-size="9.5" font-weight="{"700" if r["is_primary"] else "600"}" '
            f'fill="{PALETTE["teal"] if r["is_primary"] else PALETTE["slate_sec"]}" text-anchor="middle">{esc(short_lbl)}</text>'
            f'<text x="{cx:.1f}" y="271" font-size="8.5" fill="{PALETTE["slate_muted"]}" text-anchor="middle">{esc(sub_lbl)}</text>'
        )

    parts.append(
        f'<rect x="20" y="290" width="11" height="10" rx="2" fill="{PALETTE["teal"]}"/>'
        f'<text x="37" y="299" font-size="9.5" fill="{PALETTE["slate_sec"]}">Combined Confirmed</text>'
        f'<rect x="172" y="290" width="11" height="10" rx="2" fill="{PALETTE["blue"]}"/>'
        f'<text x="189" y="299" font-size="9.5" fill="{PALETTE["slate_sec"]}">ISR Supported</text>'
        f'<rect x="292" y="290" width="11" height="10" rx="2" fill="{PALETTE["purple"]}"/>'
        f'<text x="309" y="299" font-size="9.5" fill="{PALETTE["slate_sec"]}">Hunt / Blind Real Issues</text>'
    )
    parts.append("</svg>")
    return "".join(parts)


def _chart_04_llm_tradeoff(model: dict[str, Any]) -> str:
    runs = model["runs"]
    n = len(runs)
    W, H = 640, 316
    plot_l, plot_r, plot_t, plot_b = 56.0, 586.0, 56.0, 240.0
    plot_w = plot_r - plot_l
    plot_h = plot_b - plot_t

    calls = [r["llm_calls"] for r in runs]
    retries = [r["llm_retry_pct"] for r in runs]
    max_calls = _nice_ceil(max(calls, default=0) * 1.18, min_val=100.0)
    max_retry = _nice_ceil(max(retries, default=0.0) * 1.25, min_val=10.0)
    xs = _svg_bar_centers(n, plot_l, plot_w)
    bw = min(40.0, max(16.0, (plot_w / max(n, 1)) * 0.42))

    def y_calls(v: float) -> float:
        return plot_b - (max(0.0, v) / max_calls) * plot_h

    def y_ret(p: float) -> float:
        return plot_b - (max(0.0, p) / max_retry) * plot_h

    parts: list[str] = [
        f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="LLM Volume versus Retry Rate and Timeouts">',
        f'<text x="16" y="22" font-size="12" font-weight="700" fill="{PALETTE["ink"]}">Chart 04 · LLM Volume vs Retry / Timeout Trade-Off</text>',
        f'<text x="16" y="38" font-size="10" fill="{PALETTE["slate_muted"]}">Left axis: total LLM calls (bars; red cap = timeouts) · Right axis: retry rate %</text>',
    ]

    for step_i in range(5):
        cv = max_calls * step_i / 4.0
        rv = max_retry * step_i / 4.0
        gy = plot_b - (step_i / 4.0) * plot_h
        parts.append(
            f'<line x1="{plot_l:.1f}" y1="{gy:.1f}" x2="{plot_r:.1f}" y2="{gy:.1f}" '
            f'stroke="{PALETTE["rule"]}" stroke-dasharray="{"none" if step_i == 0 else "3,3"}" stroke-width="1"/>'
            f'<text x="{plot_l - 8:.1f}" y="{gy + 3.5:.1f}" font-size="9.5" fill="{PALETTE["slate_muted"]}" text-anchor="end">{fmt_int(cv)}</text>'
            f'<text x="{plot_r + 8:.1f}" y="{gy + 3.5:.1f}" font-size="9.5" fill="{PALETTE["amber"]}" text-anchor="start">{rv:.0f}%</text>'
        )

    placed: list[tuple[float, float, float, float]] = []
    for i, r in enumerate(runs):
        cx = xs[i]
        c_val = r["llm_calls"]
        by = y_calls(c_val)
        bh = max(2.0, plot_b - by) if c_val > 0 else 0.0
        fill = PALETTE["slate_mid"] if r["is_primary"] else "#94A3B8"
        if bh > 0:
            parts.append(f'<rect x="{cx - bw / 2:.1f}" y="{by:.1f}" width="{bw:.1f}" height="{bh:.1f}" rx="3.5" fill="{fill}" fill-opacity="0.82"/>')
            if r["llm_timeouts"] > 0:
                cap_h = min(bh, max(4.0, (r["llm_timeouts"] / max(c_val, 1)) * bh))
                parts.append(f'<rect x="{cx - bw / 2:.1f}" y="{by:.1f}" width="{bw:.1f}" height="{cap_h:.1f}" rx="2" fill="{PALETTE["red"]}"/>')
            clbl = fmt_int(c_val)
            if bh >= 30.0:
                cl_y = by + 16.0
                cl_col = PALETTE["white"]
                hw = max(12.0, len(clbl) * 3.4 + 3.0)
                placed.append((cx - hw, cl_y - 11.0, cx + hw, cl_y + 3.0))
            else:
                cl_y = _avoid_label_y(cx, by - 7.0, clbl, placed, font_size=9.5, min_y=plot_t + 10.0, max_y=plot_b - 6.0)
                cl_col = PALETTE["slate_mid"]
            parts.append(
                f'<text x="{cx:.1f}" y="{cl_y:.1f}" font-size="9.5" font-weight="700" fill="{cl_col}" text-anchor="middle">{esc(clbl)}</text>'
            )

    r_pts = [(xs[i], y_ret(retries[i])) for i in range(n)]
    if n >= 2:
        pts_s = " ".join(f"{x:.1f},{y:.1f}" for x, y in r_pts)
        parts.append(f'<polyline points="{pts_s}" fill="none" stroke="{PALETTE["amber"]}" stroke-width="2.2" stroke-linejoin="round"/>')

    for i, r in enumerate(runs):
        cx, ry = r_pts[i]
        parts.append(f'<circle cx="{cx:.1f}" cy="{ry:.1f}" r="4.2" fill="{PALETTE["white"]}" stroke="{PALETTE["amber"]}" stroke-width="2.2"/>')
        rlbl = f"{r['llm_retry_pct']:.1f}%"
        rly = _avoid_label_y(
            cx,
            ry - 9.0,
            rlbl,
            placed,
            font_size=9.5,
            min_y=plot_t + 10.0,
            max_y=plot_b - 6.0,
            alt_offsets=(0.0, 18.0, -16.0, 30.0, -28.0),
        )
        parts.append(
            f'<text x="{cx:.1f}" y="{rly:.1f}" font-size="9.5" font-weight="700" fill="{PALETTE["amber"]}" text-anchor="middle">{esc(rlbl)}</text>'
        )

        short_lbl = r["short"] if n <= 7 else f"R{i + 1}"
        sub_lbl = f"{r['llm_timeouts']} TO" if r["llm_timeouts"] else "0 TO"
        parts.append(
            f'<text x="{cx:.1f}" y="258" font-size="9.5" font-weight="{"700" if r["is_primary"] else "600"}" '
            f'fill="{PALETTE["teal"] if r["is_primary"] else PALETTE["slate_sec"]}" text-anchor="middle">{esc(short_lbl)}</text>'
            f'<text x="{cx:.1f}" y="271" font-size="8.5" fill="{PALETTE["red"] if r["llm_timeouts"] else PALETTE["slate_muted"]}" text-anchor="middle">{esc(sub_lbl)}</text>'
        )

    parts.append(
        f'<rect x="20" y="290" width="11" height="10" rx="2" fill="{PALETTE["slate_mid"]}"/>'
        f'<text x="37" y="299" font-size="9.5" fill="{PALETTE["slate_sec"]}">LLM Calls</text>'
        f'<rect x="116" y="290" width="11" height="10" rx="2" fill="{PALETTE["red"]}"/>'
        f'<text x="133" y="299" font-size="9.5" fill="{PALETTE["slate_sec"]}">Timeout Cap</text>'
        f'<line x1="226" y1="295" x2="244" y2="295" stroke="{PALETTE["amber"]}" stroke-width="2.2"/>'
        f'<text x="250" y="299" font-size="9.5" fill="{PALETTE["slate_sec"]}">Retry Rate %</text>'
    )
    parts.append("</svg>")
    return "".join(parts)


# ---------------------------------------------------------------------------
# Section Renderers (§00 .. §08)
# ---------------------------------------------------------------------------


def _render_hero(model: dict[str, Any], verdict: dict[str, Any]) -> str:
    prim = model["primary"]
    prev = model["prev"]
    runs = model["runs"]
    n = len(runs)

    cohort_label = f"{n}-Run Cohort" if n > 1 else "Single-Run Baseline"
    tone_cls = f"verdict-{verdict['tone']}"

    # 6 KPI strip cards
    gap_sub = (
        f"vs {prev['short']}: {_fmt_signed_int(prim['total_gaps'] - prev['total_gaps'])} ({_fmt_signed_pct(_pct_delta(prim['total_gaps'], prev['total_gaps']), 0)})"
        if prev
        else f"{fmt_int(prim['retryable_gaps'])} retryable · {len(prim['job_gaps'])} jobs"
    )
    idle_note_hero = (
        f" · E2E {fmt_dur(prim['calendar_wall_s'])} ({prim['dispatch_count']}d, {fmt_dur(prim['inter_dispatch_idle_s'])} idle)"
        if prim.get("has_idle_gap") and prim.get("calendar_wall_s")
        else ""
    )
    dur_sub = (
        (
            f"vs {prev['short']}: {_fmt_signed_dur((prim['wall_clock_s'] - prev['wall_clock_s']) if (prim['wall_clock_s'] is not None and prev['wall_clock_s'] is not None) else None)}"
            + idle_note_hero
        )
        if prev
        else (f"Active runtime{idle_note_hero}" if idle_note_hero else "Single-run duration")
    )
    inst_extra = (
        f" · {prim['instances_total']} inst" + (f" ({prim['retried_jobs']} retried)" if prim.get("retried_jobs") else "")
        if prim.get("instances_total", 0) > prim["jobs_total"] or prim.get("retried_jobs", 0) > 0
        else ""
    )
    reach_sub = f"{prim['jobs_clean']} clean · {prim['jobs_with_gaps']} w/ gaps · {prim['jobs_failed']} fail{inst_extra}"
    yield_sub = (
        f"vs {prev['short']}: {_fmt_signed_int(prim['combined_confirmed'] - prev['combined_confirmed'])} · ISR {fmt_int(prim['isr_confirmed'])}"
        if prev
        else f"ISR {fmt_int(prim['isr_confirmed'])} · Hunt {fmt_int(prim['hunt_confirmed'])}"
    )
    llm_sub = (
        f"{fmt_int(prim['llm_timeouts'])} TO · {prim['llm_retry_pct']:.1f}% retry · {fmt_tokens(prim['tok_total'], lower_bound=prim['tok_lower_bound'])} tok"
    )
    poc_sub = (
        f"PoCs {fmt_int(prim['pocs']['compile_verified'])}/{fmt_int(prim['pocs']['total'])} · Rems {fmt_int(prim['rems']['proposed'])}/{fmt_int(prim['rems']['admitted'])}"
    )

    kpis = [
        ("Producer Gaps", fmt_int(prim["total_gaps"]), gap_sub, "kpi-good" if prim["total_gaps"] == 0 or (prev and prim["total_gaps"] <= prev["total_gaps"]) else "kpi-warn"),
        ("Wall-Clock Runtime", fmt_dur(prim["wall_clock_s"]), dur_sub, "kpi-neutral"),
        ("Pipeline Reach", f"{prim['jobs_completed']}/{prim['jobs_total']} ({prim['reach_pct']:.1f}%)", reach_sub, "kpi-good" if prim["jobs_failed"] == 0 else "kpi-bad"),
        ("Confirmed Findings", fmt_int(prim["combined_confirmed"]), yield_sub, "kpi-good" if prim["combined_confirmed"] > 0 else "kpi-neutral"),
        ("LLM Invocations", fmt_int(prim["llm_calls"]), llm_sub, "kpi-bad" if prim["llm_timeouts"] > 5 else ("kpi-warn" if prim["llm_timeouts"] > 0 else "kpi-good")),
        ("Verified Deliverables", f"{fmt_int(prim['pocs']['compile_verified'])} PoCs", poc_sub, "kpi-good" if prim["pocs"]["compile_verified"] > 0 else "kpi-neutral"),
    ]

    kpi_html = "".join(
        f'<div class="kpi-card {cls}">'
        f'<div class="kpi-lbl">{esc(lbl)}</div>'
        f'<div class="kpi-val">{esc(val)}</div>'
        f'<div class="kpi-sub">{esc(sub)}</div>'
        f"</div>"
        for lbl, val, sub, cls in kpis
    )

    # Epoch Ribbon across all runs
    epoch_chips: list[str] = []
    for i, r in enumerate(runs):
        active_cls = " epoch-primary" if r["is_primary"] else (" epoch-live" if r["is_live"] else "")
        arrow = '<span class="epoch-arrow" aria-hidden="true">→</span>' if i < n - 1 else ""
        epoch_chips.append(
            f'<div class="epoch-chip{active_cls}" style="border-top-color:{esc(r["accent"])}">'
            f'<div class="epoch-top"><span class="epoch-id">{esc(r["short"])}</span><span class="epoch-role">{esc(r["role"])}</span></div>'
            f'<div class="epoch-meta">{esc(r["model_short"])}</div>'
            f'<div class="epoch-stat">{fmt_int(r["total_gaps"])} gaps · {fmt_dur(r["wall_clock_s"])}</div>'
            f"</div>{arrow}"
        )

    single_callout = ""
    if model["is_single_run"]:
        single_callout = (
            '<div class="single-run-banner" role="status">'
            '<span class="sr-badge">SINGLE-RUN BASELINE</span>'
            '<span class="sr-text">Single-run baseline — no prior peer runs found for comparison yet; '
            "run a subsequent review or pass --compare-run to view regression deltas.</span>"
            "</div>"
        )

    return (
        '<section id="sec-hero" class="hero-card">'
        '<div class="hero-eyebrow">APPSEC REVIEW · ARTIFACT #2 · RUN-OVER-RUN TRAJECTORY &amp; REGRESSION DIFF</div>'
        '<h1 class="hero-title">AppSec Review · Run-over-Run Trajectory &amp; Regression Diff</h1>'
        f'<p class="hero-sub">Target <strong>{esc(model["target_short"])}</strong> · '
        f'<strong>{esc(cohort_label)}</strong> · Primary Run <code>{esc(prim["run_id"])}</code>'
        + (f' vs Baseline <code>{esc(prev["run_id"])}</code>' if prev else "")
        + "</p>"
        '<div class="hero-pills">'
        f'<span class="hpill hpill-teal">{esc(cohort_label)}</span>'
        f'<span class="hpill">Primary: {esc(prim["run_id"])}</span>'
        f'<span class="hpill">Profile: {esc(prim["profile"])}</span>'
        f'<span class="hpill">Model: {esc(prim["model_short"])}</span>'
        f'<span class="hpill">Status: {esc(prim["run_status"])}</span>'
        f'<span class="hpill">Extracted: {esc(model["extracted_at"][:19].replace("T", " "))} UTC</span>'
        "</div>"
        f"{single_callout}"
        f'<div class="verdict-bar {tone_cls}">'
        f'<span class="vb-badge">{esc(verdict["badge"])}</span>'
        f'<span class="vb-text">{esc(verdict["headline"])}</span>'
        "</div>"
        f'<div class="hero-kpis">{kpi_html}</div>'
        f'<div class="epoch-ribbon" aria-label="Run cohort timeline">{"".join(epoch_chips)}</div>'
        "</section>"
    )


def _render_charts(model: dict[str, Any]) -> str:
    return (
        '<section id="sec-charts" class="sec-block">'
        '<div class="sec-hdr">'
        '<span class="sec-num">§01</span>'
        '<div><h2>Multi-Run Trajectory Charts</h2>'
        '<p class="sec-desc">Zero-dependency inline SVG trajectories across producer gaps, wall-clock duration, security confirmation yield, and LLM call reliability.</p></div>'
        "</div>"
        '<div class="charts-grid">'
        f'<div class="chart-card">{_chart_01_gaps(model)}</div>'
        f'<div class="chart-card">{_chart_02_duration_reach(model)}</div>'
        f'<div class="chart-card">{_chart_03_yield(model)}</div>'
        f'<div class="chart-card">{_chart_04_llm_tradeoff(model)}</div>'
        "</div>"
        "</section>"
    )


def _render_gates_and_milestones(model: dict[str, Any], verdict: dict[str, Any]) -> str:
    prim = model["primary"]
    prev = model["prev"]
    anchor = model["anchor"]
    runs = model["runs"]

    def _gate_cards(gates: list[dict[str, Any]], scope_id: str, hidden: bool) -> str:
        cards = []
        for g in gates:
            st = g["status"]
            st_cls = "gate-pass" if st == "PASS" else ("gate-warn" if st == "WARN" else "gate-fail")
            cards.append(
                f'<button type="button" class="gate-card {st_cls}" data-jump-filter="{esc(g["filter"])}">'
                f'<div class="gc-top"><span class="gc-name">{esc(g["name"])}</span><span class="gc-pill">{esc(st)}</span></div>'
                f'<div class="gc-metric">{esc(g["metric"])}</div>'
                f'<div class="gc-detail">{esc(g["detail"])}</div>'
                f'<div class="gc-cta">Inspect in §07 Workbench →</div>'
                f"</button>"
            )
        style = ' style="display:none"' if hidden else ""
        return f'<div class="gates-grid" data-gate-scope="{esc(scope_id)}"{style}>{"".join(cards)}</div>'

    toggle_btns = ""
    if anchor is not None and prev is not None:
        toggle_btns = (
            '<div class="gate-toggle" role="tablist" aria-label="Promotion Gate Baseline">'
            f'<button type="button" class="gt-btn active" data-gate-btn="prev">vs Prev ({esc(prev["short"])})</button>'
            f'<button type="button" class="gt-btn" data-gate-btn="anchor">vs Anchor ({esc(anchor["short"])})</button>'
            "</div>"
        )

    # Horizontal Milestone Timeline
    ms_cards: list[str] = []
    for r in runs:
        badge_cls = "ms-primary" if r["is_primary"] else ("ms-live" if r["is_live"] else "")
        ms_cards.append(
            f'<div class="ms-card {badge_cls}" style="border-top-color:{esc(r["accent"])}">'
            f'<div class="ms-head"><span class="ms-short">{esc(r["short"])}</span><span class="ms-role">{esc(r["role"])}</span></div>'
            f'<div class="ms-rid">{esc(r["run_id"])}</div>'
            f'<div class="ms-model">{esc(r["model_short"])}</div>'
            f'<div class="ms-kv"><span>Reach</span><strong>{r["jobs_completed"]}/{r["jobs_total"]} ({r["reach_pct"]:.0f}%)</strong></div>'
            f'<div class="ms-kv"><span>Gaps</span><strong>{fmt_int(r["total_gaps"])}</strong></div>'
            f'<div class="ms-kv"><span>Confirmed</span><strong>{fmt_int(r["combined_confirmed"])}</strong></div>'
            f'<div class="ms-kv"><span>Wall Clock</span><strong>{fmt_dur(r["wall_clock_s"])}</strong></div>'
            f"</div>"
        )

    return (
        '<section id="sec-gates" class="sec-block">'
        '<div class="sec-hdr sec-hdr-split">'
        '<div class="sec-hdr-left"><span class="sec-num">§02</span>'
        '<div><h2>Promotion Gates &amp; Cohort Milestones</h2>'
        '<p class="sec-desc">Click any gate card to filter the §07 Per-Job Diff Workbench to its contributing jobs.</p></div></div>'
        f"{toggle_btns}"
        "</div>"
        + _gate_cards(verdict["gates_prev"], "prev", False)
        + (_gate_cards(verdict["gates_anchor"], "anchor", True) if verdict["gates_anchor"] else "")
        + '<div class="ms-panel">'
        f'<div class="ms-title">Chronological Run Cohort ({len(runs)} run{"s" if len(runs) != 1 else ""} · Primary {esc(prim["short"])})</div>'
        f'<div class="ms-grid">{"".join(ms_cards)}</div>'
        "</div>"
        "</section>"
    )


def _render_verdict_grid(verdict: dict[str, Any]) -> str:
    wins_li = "".join(
        f'<li><div class="v-item-title">{esc(t)}</div><div class="v-item-desc">{esc(d)}</div></li>'
        for t, d in verdict["wins"]
    )
    blk_li = "".join(
        f'<li><div class="v-item-title">{esc(t)}</div><div class="v-item-desc">{esc(d)}</div></li>'
        for t, d in verdict["blockers"]
    )
    return (
        '<section id="sec-verdict" class="sec-block">'
        '<div class="sec-hdr"><span class="sec-num">§03</span>'
        '<div><h2>Executive Release Verdict</h2>'
        '<p class="sec-desc">Data-derived release improvements contrasted against remaining regressions and action items.</p></div></div>'
        '<div class="verdict-grid">'
        '<div class="v-card v-card-wins">'
        '<div class="v-card-hdr"><span class="v-dot v-dot-green"></span><h3>Confirmed Release Wins</h3></div>'
        f'<ul class="v-list">{wins_li}</ul>'
        "</div>"
        '<div class="v-card v-card-blockers">'
        '<div class="v-card-hdr"><span class="v-dot v-dot-red"></span><h3>Blocking Regressions &amp; Action Items</h3></div>'
        f'<ul class="v-list">{blk_li}</ul>'
        "</div>"
        "</div>"
        "</section>"
    )


def _render_changelog(model: dict[str, Any]) -> str:
    runs = model["runs"]
    entries: list[str] = []
    for i, r in enumerate(runs):
        prev_r = runs[i - 1] if i > 0 else None
        if prev_r is not None:
            gd = r["total_gaps"] - prev_r["total_gaps"]
            yd = r["combined_confirmed"] - prev_r["combined_confirmed"]
            dd = (
                (r["wall_clock_s"] - prev_r["wall_clock_s"])
                if (r["wall_clock_s"] is not None and prev_r["wall_clock_s"] is not None)
                else None
            )
            delta_str = (
                f"vs {prev_r['short']}: gaps {_fmt_signed_int(gd)}, confirmed {_fmt_signed_int(yd)}, "
                f"wall clock {_fmt_signed_dur(dd)}."
            )
        else:
            delta_str = "Initial cohort baseline run."

        top_reason_note = ""
        if r["gap_reasons"]:
            tr, tc = next(iter(sorted(r["gap_reasons"].items(), key=lambda kv: (-kv[1], kv[0]))))
            top_reason_note = f" Top gap signature: {tr} ({fmt_int(tc)})."

        nar = f"Status {r['run_status']} · {r['jobs_completed']}/{r['jobs_total']} jobs ({r['reach_pct']:.1f}% reach). {delta_str}{top_reason_note}"
        primary_cls = " cl-primary" if r["is_primary"] else ""
        entries.append(
            f'<article class="cl-entry{primary_cls}">'
            f'<div class="cl-dot" style="background:{esc(r["accent"])}"></div>'
            '<div class="cl-card">'
            '<div class="cl-head">'
            f'<div><span class="cl-rid">{esc(r["run_id"])}</span>'
            f'<span class="cl-role">{esc(r["role"])}</span>'
            f'<span class="cl-status st-{esc(r["run_status"].lower())}">{esc(r["run_status"])}</span></div>'
            f'<div class="cl-chips">'
            f'<span class="cl-chip">profile: {esc(r["profile"])}</span>'
            f'<span class="cl-chip">src: {esc(r["source_sha_short"])}</span>'
            f'<span class="cl-chip">dagster: {esc(r["dagster_short"])}</span>'
            "</div></div>"
            f'<p class="cl-nar">{esc(nar)}</p>'
            '<div class="cl-kpis">'
            f'<div><span>Wall Clock</span><strong>{esc(fmt_dur(r["wall_clock_s"]))}</strong></div>'
            f'<div><span>Jobs Reached</span><strong>{r["jobs_completed"]}/{r["jobs_total"]}</strong></div>'
            f'<div><span>Total Gaps</span><strong>{fmt_int(r["total_gaps"])}</strong></div>'
            f'<div><span>LLM Calls</span><strong>{fmt_int(r["llm_calls"])}</strong></div>'
            f'<div><span>Timeouts / Retry</span><strong>{fmt_int(r["llm_timeouts"])} / {r["llm_retry_pct"]:.1f}%</strong></div>'
            f'<div><span>Confirmed Yield</span><strong>{fmt_int(r["combined_confirmed"])}</strong></div>'
            "</div></div></article>"
        )

    return (
        '<section id="sec-changelog" class="sec-block">'
        '<div class="sec-hdr"><span class="sec-num">§04</span>'
        '<div><h2>Release Changelog Ledger</h2>'
        '<p class="sec-desc">Chronological provenance and run-to-run progression across every inspected run in the cohort.</p></div></div>'
        f'<div class="cl-timeline">{"".join(entries)}</div>'
        "</section>"
    )


def _render_quantified_ledger(model: dict[str, Any]) -> str:
    prim = model["primary"]
    prev = model["prev"]
    anchor = model["anchor"]

    cols: list[tuple[str, dict[str, Any]]] = []
    if anchor is not None:
        cols.append((f"Anchor ({anchor['short']})", anchor))
    if prev is not None:
        cols.append((f"Prev ({prev['short']})", prev))
    cols.append((f"Primary ({prim['short']})", prim))

    has_delta = prev is not None
    colspan = 1 + len(cols) + (1 if has_delta else 0)

    def _band_hdr(title: str) -> str:
        return f'<tr class="ledger-band"><td colspan="{colspan}">{esc(title)}</td></tr>'

    def _row(
        label: str,
        getter: Any,
        formatter: Any,
        *,
        better: str = "none",  # "lower", "higher", "none"
        delta_fn: Any = None,
    ) -> str:
        vals = [getter(c[1]) for c in cols]
        tds = "".join(
            f'<td class="num{" col-prim" if idx == len(cols) - 1 else ""}">{esc(formatter(v))}</td>'
            for idx, v in enumerate(vals)
        )
        delta_td = ""
        if has_delta and prev is not None:
            v_old = getter(prev)
            v_new = getter(prim)
            if delta_fn is not None:
                d_txt, d_raw = delta_fn(v_new, v_old)
            else:
                f_new, f_old = _to_float(v_new), _to_float(v_old)
                if f_new is None or f_old is None:
                    d_txt, d_raw = "—", 0.0
                else:
                    d_raw = f_new - f_old
                    d_txt = _fmt_signed_int(int(round(d_raw)))
            d_cls = "d-flat"
            if d_raw != 0 and better != "none":
                is_good = (d_raw < 0) if better == "lower" else (d_raw > 0)
                d_cls = "d-good" if is_good else "d-bad"
            delta_td = f'<td class="num {d_cls}">{esc(d_txt)}</td>'
        return f'<tr><td class="ledger-lbl">{esc(label)}</td>{tds}{delta_td}</tr>'

    def _dur_delta(new: Any, old: Any) -> tuple[str, float]:
        fn, fo = _to_float(new), _to_float(old)
        if fn is None or fo is None:
            return "—", 0.0
        d = fn - fo
        return _fmt_signed_dur(d), d

    def _pct_diff(new: Any, old: Any) -> tuple[str, float]:
        fn, fo = _to_float(new), _to_float(old)
        if fn is None or fo is None:
            return "—", 0.0
        d = fn - fo
        return (f"+{d:.1f}pp" if d > 0 else (f"−{abs(d):.1f}pp" if d < 0 else "0.0pp")), d

    def _ms_delta(new: Any, old: Any) -> tuple[str, float]:
        fn, fo = _to_float(new), _to_float(old)
        if fn is None or fo is None:
            return "—", 0.0
        d = fn - fo
        sign = "+" if d > 0 else ("−" if d < 0 else "")
        return f"{sign}{fmt_ms(abs(d))}" if d != 0 else "0ms", d

    ths = "".join(
        f'<th class="num{" th-prim" if idx == len(cols) - 1 else ""}">{esc(lbl)}</th>'
        for idx, (lbl, _r) in enumerate(cols)
    )
    if has_delta:
        ths += '<th class="num">Δ vs Prev</th>'

    rows_html = "".join(
        [
            _band_hdr("A · Execution Throughput & Pipeline Reach"),
            _row("Wall-Clock Duration", lambda r: r["wall_clock_s"], fmt_dur, better="lower", delta_fn=_dur_delta),
            _row("Sum of Job Durations", lambda r: r["sum_job_dur_s"], fmt_dur, better="none", delta_fn=_dur_delta),
            _row("Jobs Completed", lambda r: r["jobs_completed"], fmt_int, better="higher"),
            _row("Pipeline Reach %", lambda r: r["reach_pct"], lambda v: fmt_pct(v, 1), better="higher", delta_fn=_pct_diff),
            _row("Clean Jobs (0 gaps)", lambda r: r["jobs_clean"], fmt_int, better="higher"),
            _row("Failed Jobs", lambda r: r["jobs_failed"], fmt_int, better="lower"),
            _band_hdr("B · Producer Coverage & Gap Volume"),
            _row("Total Producer Gaps", lambda r: r["total_gaps"], fmt_int, better="lower"),
            _row("Retryable Gaps", lambda r: r["retryable_gaps"], fmt_int, better="lower"),
            _row("Jobs Emitting Gaps", lambda r: len(r["job_gaps"]), fmt_int, better="lower"),
            _row("Distinct Gap Codes", lambda r: len(r["gap_codes"]), fmt_int, better="lower"),
            _band_hdr("C · LLM Reliability & Token Economics"),
            _row("Total LLM Calls", lambda r: r["llm_calls"], fmt_int, better="none"),
            _row("LLM Timeouts", lambda r: r["llm_timeouts"], fmt_int, better="lower"),
            _row("LLM Retries Total", lambda r: r["llm_retries"], fmt_int, better="lower"),
            _row("LLM Retry Rate %", lambda r: r["llm_retry_pct"], lambda v: fmt_pct(v, 1), better="lower", delta_fn=_pct_diff),
            _row("LLM Latency P50", lambda r: r["lat_p50_ms"], fmt_ms, better="lower", delta_fn=_ms_delta),
            _row("LLM Latency P95", lambda r: r["lat_p95_ms"], fmt_ms, better="lower", delta_fn=_ms_delta),
            _row(
                "Total Tokens (lower-bound ≥ if partial)",
                lambda r: (r["tok_total"], r["tok_lower_bound"]),
                lambda pair: fmt_tokens(pair[0], lower_bound=pair[1]),
                better="none",
                delta_fn=lambda n, o: (_fmt_signed_int(n[0] - o[0]), float(n[0] - o[0])),
            ),
            _row("Cyber-Filter Rejections", lambda r: r["cyber_rejections"], fmt_int, better="lower"),
            _band_hdr("D · Security Findings, Trackers & Deliverables"),
            _row("Combined Confirmed Findings", lambda r: r["combined_confirmed"], fmt_int, better="higher"),
            _row("ISR Confirmed Claims", lambda r: r["isr_confirmed"], fmt_int, better="higher"),
            _row("ISR Supported Claims", lambda r: r["isr_supported"], fmt_int, better="higher"),
            _row("Hunt Club Confirmed", lambda r: r["hunt_confirmed"], fmt_int, better="higher"),
            _row("Attack Chains Synthesized", lambda r: r["attack_chains"], fmt_int, better="higher"),
            _row("PoCs Compile-Verified", lambda r: r["pocs"]["compile_verified"], fmt_int, better="higher"),
            _row("Remediations Proposed", lambda r: r["rems"]["proposed"], fmt_int, better="higher"),
            _row(
                "Remediations Auto-Validated (Build + Static)",
                lambda r: r["rems"]["build_checked"] + r["rems"]["static_checked"],
                fmt_int,
                better="higher",
            ),
        ]
    )

    return (
        '<section id="sec-ledger" class="sec-block">'
        '<div class="sec-hdr"><span class="sec-num">§05</span>'
        '<div><h2>Quantified 4-Band Ledger</h2>'
        '<p class="sec-desc">Side-by-side comparison across throughput, producer gap coverage, LLM economics, and verified security deliverables.</p></div></div>'
        '<div class="table-wrap">'
        '<table class="ledger-table">'
        f'<thead><tr><th>Metric</th>{ths}</tr></thead>'
        f"<tbody>{rows_html}</tbody>"
        "</table></div>"
        "</section>"
    )


def _prop_bar(segments: list[tuple[str, int, str]], total: int, empty_msg: str) -> str:
    if total <= 0:
        return f'<div class="prop-empty">{esc(empty_msg)}</div>'
    bars = []
    legs = []
    for lbl, cnt, color in segments:
        if cnt <= 0:
            continue
        pct = 100.0 * cnt / total
        bars.append(
            f'<div class="prop-seg" style="width:{pct:.2f}%;background:{esc(color)}" '
            f'title="{esc(lbl)}: {fmt_int(cnt)} ({pct:.1f}%)"></div>'
        )
        legs.append(
            f'<span class="prop-leg"><i style="background:{esc(color)}"></i>{esc(lbl)}: <strong>{fmt_int(cnt)}</strong> ({pct:.1f}%)</span>'
        )
    if not bars:
        return f'<div class="prop-empty">{esc(empty_msg)}</div>'
    return (
        f'<div class="prop-track">{"".join(bars)}</div>'
        f'<div class="prop-legend">{"".join(legs)}</div>'
    )


def _render_security_yield(model: dict[str, Any]) -> str:
    runs = model["runs"]
    prim = model["primary"]

    # 6.1 ISR & Hunt Club table
    isr_rows = "".join(
        f'<tr class="{"row-prim" if r["is_primary"] else ""}">'
        f'<td><strong>{esc(r["short"])}</strong></td>'
        f'<td class="num">{fmt_int(r["isr_claims"])}</td>'
        f'<td class="num">{fmt_int(r["isr_confirmed"])}</td>'
        f'<td class="num">{fmt_int(r["isr_supported"])}</td>'
        f'<td class="num">{fmt_int(r["hunt_confirmed"])}</td>'
        f'<td class="num"><strong>{fmt_int(r["combined_confirmed"])}</strong></td>'
        f"</tr>"
        for r in runs
    )

    # 6.2 3-Artifact Tracker Progression
    trk_rows = "".join(
        f'<tr class="{"row-prim" if r["is_primary"] else ""}">'
        f'<td><strong>{esc(r["short"])}</strong></td>'
        f'<td class="num">{fmt_int(r["tracker_sast"]["real_issue"])}/{fmt_int(r["tracker_sast"]["total"])}</td>'
        f'<td class="num">{fmt_int(r["tracker_hunt"]["real_issue"])}/{fmt_int(r["tracker_hunt"]["total"])}</td>'
        f'<td class="num">{fmt_int(r["tracker_ver"]["real_issue"])}/{fmt_int(r["tracker_ver"]["total"])}</td>'
        f'<td class="num">{fmt_int(r["attack_chains"])}</td>'
        f"</tr>"
        for r in runs
    )

    # 6.3 PoC Verification proportion bar (primary run)
    pocs = prim["pocs"]
    poc_bar = _prop_bar(
        [
            ("Compile-Verified", pocs["compile_verified"], PALETTE["green"]),
            ("Artifact Generated (unverified)", pocs["built_only"], PALETTE["blue"]),
            ("Not Built / Pending", pocs["unbuilt"], "#CBD5E1"),
        ],
        pocs["total"],
        "No PoC candidates recorded for primary run.",
    )

    # 6.4 Remediation Planning & Validation proportion bar (primary run)
    rems = prim["rems"]
    rem_bar = _prop_bar(
        [
            ("Build-Checked", rems["build_checked"], PALETTE["green"]),
            ("Static-Checked", rems["static_checked"], PALETTE["teal"]),
            ("Manual Validation Required", rems["manual"], PALETTE["amber"]),
            ("Rejected", rems["rejected"], PALETTE["red"]),
            ("Other / Pending", rems["other"], "#CBD5E1"),
        ],
        rems["validated_total"],
        "No remediation validation outcomes recorded for primary run.",
    )

    return (
        '<section id="sec-yield" class="sec-block">'
        '<div class="sec-hdr"><span class="sec-num">§06</span>'
        '<div><h2>Security Yield &amp; Verification</h2>'
        '<p class="sec-desc">Findings confirmation, live tracker progression, and PoC / remediation verification rates.</p></div></div>'
        '<div class="yield-grid">'
        '<div class="y-card">'
        '<h3>6.1 · ISR &amp; Hunt Club Confirmation Progression</h3>'
        '<div class="table-wrap"><table class="mini-table">'
        '<thead><tr><th>Run</th><th class="num">ISR Claims</th><th class="num">ISR Conf.</th><th class="num">ISR Supp.</th><th class="num">Hunt Conf.</th><th class="num">Combined</th></tr></thead>'
        f"<tbody>{isr_rows}</tbody></table></div>"
        "</div>"
        '<div class="y-card">'
        '<h3>6.2 · 3-Artifact Tracker Progression (Real / Total)</h3>'
        '<div class="table-wrap"><table class="mini-table">'
        '<thead><tr><th>Run</th><th class="num">Critical SAST</th><th class="num">Hunt &amp; Blind</th><th class="num">Verifier Leads</th><th class="num">Chains</th></tr></thead>'
        f"<tbody>{trk_rows}</tbody></table></div>"
        "</div>"
        '<div class="y-card">'
        f'<h3>6.3 · PoC Verification ({esc(prim["short"])} · {fmt_int(pocs["total"])} Candidates)</h3>'
        f'<p class="y-note">Compile-verified rate: <strong>{fmt_pct(100.0 * pocs["compile_verified"] / pocs["total"], 1) if pocs["total"] else "—"}</strong> · Artifact generated: {fmt_int(pocs["artifact_generated"])}</p>'
        f"{poc_bar}"
        "</div>"
        '<div class="y-card">'
        f'<h3>6.4 · Remediation Planning &amp; Validation ({esc(prim["short"])})</h3>'
        f'<p class="y-note">Proposed: <strong>{fmt_int(rems["proposed"])}/{fmt_int(rems["admitted"])}</strong> · Auto-Validated: <strong>{fmt_int(rems["build_checked"] + rems["static_checked"])}/{fmt_int(rems["validated_total"])}</strong> ({fmt_int(rems["build_checked"])} build + {fmt_int(rems["static_checked"])} static)</p>'
        f"{rem_bar}"
        "</div>"
        "</div>"
        "</section>"
    )


def _render_job_workbench(model: dict[str, Any]) -> str:
    runs = model["runs"]
    prim_id = model["primary_id"]
    prev_id = model["prev_id"] or prim_id

    # Stage summary filter cards (6 canonical stages)
    stage_cards: list[str] = []
    for st_num in range(1, 7):
        st_name = STAGE_NAMES[st_num]
        st_color = STAGE_COLORS[st_num]
        st_jobs = [j for j in model["job_rows"] if j["stage_num"] == st_num]
        gap_cnt = sum((j["per_run"].get(prim_id) or {}).get("gaps", 0) for j in st_jobs)
        fail_cnt = sum(1 for j in st_jobs if ((j["per_run"].get(prim_id) or {}).get("status") in _FAILED_STATUSES))
        stage_cards.append(
            f'<button type="button" class="stage-card" data-stage="{st_num}" style="border-top-color:{esc(st_color)}">'
            f'<div class="sc-name">{esc(st_name)}</div>'
            f'<div class="sc-stat"><strong>{len(st_jobs)}</strong> jobs</div>'
            f'<div class="sc-sub" data-stage-sub="{st_num}">{fmt_int(gap_cnt)} gaps · {fail_cnt} fail</div>'
            "</button>"
        )

    # Interactive Run A (Baseline) vs Run B (Candidate) comparator selectors
    opts_a = "".join(
        f'<option value="{esc(r["run_id"])}"{" selected" if r["run_id"] == prev_id else ""}>{esc(r["short"])} · {esc(r["run_id"])} ({esc(r["role"])})</option>'
        for r in runs
    )
    opts_b = "".join(
        f'<option value="{esc(r["run_id"])}"{" selected" if r["run_id"] == prim_id else ""}>{esc(r["short"])} · {esc(r["run_id"])} ({esc(r["role"])})</option>'
        for r in runs
    )

    stage_opts = '<option value="all">All 6 Stages</option>' + "".join(
        f'<option value="{n}">{esc(STAGE_NAMES[n])}</option>' for n in range(1, 7)
    )

    return (
        '<section id="sec-matrix" class="sec-block">'
        '<div class="sec-hdr"><span class="sec-num">§07</span>'
        '<div><h2>Interactive Per-Job Diff Workbench</h2>'
        '<p class="sec-desc">Compare any two runs side-by-side, filter by pipeline stage or regression facet, sort columns, and expand any job row for full multi-run diagnostics.</p></div></div>'
        f'<div class="stage-cards-grid">{"".join(stage_cards)}</div>'
        '<div class="compare-bar">'
        '<div class="cmp-pair">'
        '<label class="cmp-field"><span>Run A (Baseline)</span>'
        f'<select id="cmpRunA" aria-label="Baseline Run A">{opts_a}</select></label>'
        '<span class="cmp-vs" aria-hidden="true">→</span>'
        '<label class="cmp-field"><span>Run B (Candidate)</span>'
        f'<select id="cmpRunB" aria-label="Candidate Run B">{opts_b}</select></label>'
        "</div>"
        '<div class="cmp-summary" id="cmpSummary">Loading comparison summary…</div>'
        "</div>"
        '<div class="wb-toolbar">'
        '<div class="wb-controls">'
        '<input type="search" id="jobSearch" placeholder="Filter job ID, stage, or gap reason… (press /)" aria-label="Filter jobs"/>'
        f'<select id="stageSelect" aria-label="Filter by pipeline stage">{stage_opts}</select>'
        '<div class="facet-pills" role="group" aria-label="Quick facets">'
        '<button type="button" class="fpill active" data-facet="all">All</button>'
        '<button type="button" class="fpill" data-facet="regressions">Regressions</button>'
        '<button type="button" class="fpill" data-facet="improved">Improved</button>'
        '<button type="button" class="fpill" data-facet="gaps">Gaps &gt; 0</button>'
        '<button type="button" class="fpill" data-facet="timeouts">Timeouts / Retries</button>'
        '<button type="button" class="fpill" data-facet="llm">LLM Jobs</button>'
        '<button type="button" class="fpill" data-facet="failed">Failed</button>'
        "</div>"
        "</div>"
        '<div class="wb-actions">'
        '<span class="wb-count" id="wbCount">0 jobs</span>'
        '<button type="button" class="act-btn" id="btnExportCsv">Export CSV</button>'
        '<button type="button" class="act-btn" id="btnExportJson">Export JSON</button>'
        '<button type="button" class="act-btn" id="btnCopyMd">Copy MD</button>'
        "</div>"
        "</div>"
        '<div class="table-wrap">'
        '<table class="job-table" id="jobMatrixTable">'
        '<thead><tr>'
        '<th class="sortable" data-sort="job">Job &amp; Stage</th>'
        '<th>Run Trajectory</th>'
        '<th class="num sortable" data-sort="dur_b" id="thDurB">Dur (B)</th>'
        '<th class="num sortable" data-sort="dur_delta">Δ Dur (B−A)</th>'
        '<th class="num sortable" data-sort="gaps_b" id="thGapsB">Gaps (B)</th>'
        '<th class="num sortable" data-sort="gaps_delta">Δ Gaps</th>'
        '<th class="num sortable" data-sort="llm_calls">LLM / TO</th>'
        '<th class="sortable" data-sort="verdict">Verdict</th>'
        "</tr></thead>"
        '<tbody id="jobTableBody"></tbody>'
        "</table></div>"
        "</section>"
    )


def _render_custody_and_drawers(model: dict[str, Any]) -> str:
    runs = model["runs"]
    prim = model["primary"]
    prev = model["prev"]
    cc = model["churn_counts"]

    # Drawer 01: Gap Churn (Fixed vs Reduced vs New/Increased vs Persisting)
    bucket_meta = {
        "fixed": ("FIXED", "cb-green"),
        "reduced": ("REDUCED", "cb-teal"),
        "new": ("NEW", "cb-red"),
        "increased": ("INCREASED", "cb-amber"),
        "persisting": ("PERSISTING", "cb-slate"),
    }
    churn_tr: list[str] = []
    for row in model["churn_rows"][:50]:
        blbl, bcls = bucket_meta.get(row["bucket"], ("OTHER", "cb-slate"))
        before_s = fmt_int(row["before"]) if row["before"] is not None else "—"
        delta_s = _fmt_signed_int(row["delta"]) if row["delta"] is not None else "—"
        churn_tr.append(
            f'<tr>'
            f'<td><span class="churn-badge {bcls}">{blbl}</span></td>'
            f'<td class="mono-sm">{esc(row["reason"])}</td>'
            f'<td class="num">{esc(before_s)}</td>'
            f'<td class="num"><strong>{fmt_int(row["after"])}</strong></td>'
            f'<td class="num">{esc(delta_s)}</td>'
            f"</tr>"
        )
    if not churn_tr:
        churn_tr.append('<tr><td colspan="5" class="empty-cell">Zero producer gap signatures recorded across the compared runs.</td></tr>')

    # Drawer 02: Top 20 Per-Job Gap Collapse Trajectory
    job_gap_totals: list[tuple[str, int, list[int]]] = []
    for j in model["job_rows"]:
        jid = j["job_id"]
        seq = [(j["per_run"].get(r["run_id"]) or {}).get("gaps", 0) for r in runs]
        tot = sum(seq)
        if tot > 0:
            job_gap_totals.append((jid, tot, seq))
    job_gap_totals.sort(key=lambda x: (-x[1], x[0]))
    top20_ths = "".join(f'<th class="num">{esc(r["short"])}</th>' for r in runs)
    top20_rows = "".join(
        f'<tr><td class="mono-sm">{esc(jid)}</td>'
        + "".join(f'<td class="num">{fmt_int(v) if v > 0 else "0"}</td>' for v in seq)
        + f'<td class="num"><strong>{fmt_int(tot)}</strong></td></tr>'
        for jid, tot, seq in job_gap_totals[:20]
    )
    if not top20_rows:
        top20_rows = f'<tr><td colspan="{len(runs) + 2}" class="empty-cell">No jobs reported producer gaps in this cohort.</td></tr>'

    # Drawer 03: Benchmark Anchor & Tracker Reconciliation
    rec_rows = "".join(
        f'<tr>'
        f'<td><strong>{esc(r["run_id"])}</strong></td>'
        f'<td>{esc(r["profile"])}</td>'
        f'<td class="num">{fmt_int(r["raw_sast"])}</td>'
        f'<td class="num">{fmt_int(r["in_scope_leads"])}</td>'
        f'<td class="num">{fmt_int(r["triaged_admitted"])}</td>'
        f'<td class="num">{fmt_int(r["tracker_sast"]["real_issue"])}/{fmt_int(r["tracker_sast"]["total"])}</td>'
        f'<td class="num">{fmt_int(r["tracker_hunt"]["real_issue"])}/{fmt_int(r["tracker_hunt"]["total"])}</td>'
        f'<td class="num">{fmt_int(r["tracker_ver"]["real_issue"])}/{fmt_int(r["tracker_ver"]["total"])}</td>'
        f'<td class="num">{fmt_int(r["resource_spans_count"])}</td>'
        f"</tr>"
        for r in runs
    )

    # Drawer 04: Epistemic Provenance & Instrumentation Caveats
    prov_items = list(model["provenance_notes"])
    live_runs = [r["run_id"] for r in runs if r["is_live"]]
    lb_runs = [r["run_id"] for r in runs if r["tok_lower_bound"]]
    if lb_runs:
        prov_items.append(
            f"Token totals marked ≥ are lower bounds because some LLM invocations lacked token usage receipts in: {', '.join(lb_runs)}."
        )
    if live_runs:
        prov_items.append(
            f"Non-terminal / live snapshots ({', '.join(live_runs)}) reflect partial in-flight progress and are not apples-to-apples comparable against terminal runs."
        )
    if not prov_items:
        prov_items.append("All inspected runs resolved terminal metadata, sealed job statuses, and telemetry summaries without missing provenance notices.")
    prov_li = "".join(f"<li>{esc(p)}</li>" for p in prov_items)

    return (
        '<section id="sec-custody" class="sec-block">'
        '<div class="sec-hdr"><span class="sec-num">§08</span>'
        '<div><h2>Epistemic Custody &amp; Reference Drawers</h2>'
        '<p class="sec-desc">Auditability guardrails, gap churn accounting, top-20 gap collapse matrix, and telemetry provenance notes.</p></div></div>'
        '<div class="custody-grid">'
        '<div class="custody-card custody-amber">'
        '<div class="custody-title">Lower-Bound Token Accounting (≥)</div>'
        f'<p>Primary run <code>{esc(prim["run_id"])}</code> measured tokens on <strong>{fmt_int(prim["tok_avail"])}/{fmt_int(prim["llm_calls"])}</strong> LLM calls '
        f'({fmt_int(prim["tok_missing"])} missing receipts). Any total prefixed with <code>≥</code> is a strict lower bound, never an imputed estimate.</p>'
        "</div>"
        '<div class="custody-card custody-teal">'
        '<div class="custody-title">Terminal Comparability &amp; Gap Custody</div>'
        '<p>Missing, skipped, or failed job coverage is preserved as a named gap and never treated as clean. '
        + (f"Live in-flight run(s): <code>{esc(', '.join(live_runs))}</code>." if live_runs else "All runs in this cohort are terminal snapshots.")
        + "</p></div>"
        "</div>"
        '<details class="ref-drawer" open>'
        f'<summary><span>Drawer 01 · Gap Churn ({esc(prev["short"]) + " → " + esc(prim["short"]) if prev else esc(prim["short"]) + " Baseline"})</span>'
        f'<span class="drw-pills">'
        f'<em class="cb-green">Fixed {cc["fixed"]}</em>'
        f'<em class="cb-teal">Reduced {cc["reduced"]}</em>'
        f'<em class="cb-red">New {cc["new"]}</em>'
        f'<em class="cb-amber">Increased {cc["increased"]}</em>'
        f'<em class="cb-slate">Persisting {cc["persisting"]}</em>'
        "</span></summary>"
        '<div class="drawer-body"><div class="table-wrap"><table class="mini-table">'
        f'<thead><tr><th>Status</th><th>Gap Signature</th><th class="num">{esc(prev["short"]) if prev else "Prior"}</th><th class="num">{esc(prim["short"])}</th><th class="num">Δ</th></tr></thead>'
        f"<tbody>{''.join(churn_tr)}</tbody></table></div></div>"
        "</details>"
        '<details class="ref-drawer">'
        f'<summary><span>Drawer 02 · Top 20 Per-Job Gap Trajectory</span><span class="drw-pills"><em class="cb-slate">{min(20, len(job_gap_totals))} jobs</em></span></summary>'
        '<div class="drawer-body"><div class="table-wrap"><table class="mini-table">'
        f'<thead><tr><th>Job ID</th>{top20_ths}<th class="num">Cohort Total</th></tr></thead>'
        f"<tbody>{top20_rows}</tbody></table></div></div>"
        "</details>"
        '<details class="ref-drawer">'
        f'<summary><span>Drawer 03 · Funnel &amp; Tracker Reconciliation</span><span class="drw-pills"><em class="cb-slate">{len(runs)} runs</em></span></summary>'
        '<div class="drawer-body"><div class="table-wrap"><table class="mini-table">'
        '<thead><tr><th>Run ID</th><th>Profile</th><th class="num">Raw SAST</th><th class="num">In-Scope</th><th class="num">Triaged</th><th class="num">Crit SAST</th><th class="num">Hunt/Blind</th><th class="num">Verifier</th><th class="num">Spans</th></tr></thead>'
        f"<tbody>{rec_rows}</tbody></table></div></div>"
        "</details>"
        '<details class="ref-drawer">'
        f'<summary><span>Drawer 04 · Epistemic Provenance &amp; Instrumentation Caveats</span><span class="drw-pills"><em class="cb-slate">{len(prov_items)} notes</em></span></summary>'
        f'<div class="drawer-body"><ul class="prov-list">{prov_li}</ul></div>'
        "</details>"
        "</section>"
    )


def _render_rail(model: dict[str, Any], verdict: dict[str, Any]) -> str:
    prim = model["primary"]
    prev = model["prev"]
    nav_items = [
        ("sec-hero", "§00", "Executive Summary"),
        ("sec-charts", "§01", "Trajectory Charts"),
        ("sec-gates", "§02", "Promotion Gates"),
        ("sec-verdict", "§03", "Release Verdict"),
        ("sec-changelog", "§04", "Release Changelog"),
        ("sec-ledger", "§05", "4-Band Ledger"),
        ("sec-yield", "§06", "Security Yield"),
        ("sec-matrix", "§07", "Job Diff Workbench"),
        ("sec-custody", "§08", "Epistemic Custody"),
    ]
    nav_html = "".join(
        f'<a class="rail-link{" active" if idx == 0 else ""}" href="#{sid}" data-sec="{sid}">'
        f'<span class="rail-num">{num}</span><span>{esc(lbl)}</span></a>'
        for idx, (sid, num, lbl) in enumerate(nav_items)
    )
    return (
        '<aside class="doc-rail" aria-label="Document Outline">'
        '<div class="rail-brand">'
        '<div class="rb-eye">APPSEC REVIEW</div>'
        '<div class="rb-title">Run-over-Run Diff</div>'
        f'<div class="rb-sub">{len(model["runs"])}-run cohort · {esc(prim["short"])}</div>'
        "</div>"
        f'<nav class="rail-nav">{nav_html}</nav>'
        '<div class="rail-facts">'
        '<div class="rf-title">Quick Facts</div>'
        f'<div class="rf-row"><span>Primary</span><strong>{esc(prim["short"])}</strong></div>'
        f'<div class="rf-row"><span>Baseline</span><strong>{esc(prev["short"]) if prev else "Single-Run"}</strong></div>'
        f'<div class="rf-row"><span>Posture</span><strong>{esc(verdict["badge"].split("·")[0].strip())}</strong></div>'
        f'<div class="rf-row"><span>Gaps</span><strong>{fmt_int(prim["total_gaps"])}</strong></div>'
        f'<div class="rf-row"><span>Confirmed</span><strong>{fmt_int(prim["combined_confirmed"])}</strong></div>'
        f'<div class="rf-row"><span>Jobs</span><strong>{prim["jobs_completed"]}/{prim["jobs_total"]}</strong></div>'
        "</div>"
        '<div class="rail-actions">'
        '<button type="button" class="rail-btn rail-btn-primary" id="railPrint">Print / Save PDF</button>'
        '<button type="button" class="rail-btn" id="railCsv">Export Job CSV</button>'
        '<button type="button" class="rail-btn" id="railJson">Export Bundle JSON</button>'
        "</div>"
        "</aside>"
    )


# ---------------------------------------------------------------------------
# CSS & Client-Side Interactive JavaScript
# ---------------------------------------------------------------------------


_CSS = """
:root {
  --ink: #0F172A;
  --ink-body: #111827;
  --slate-deep: #1E293B;
  --slate-mid: #334155;
  --slate-sec: #475569;
  --slate-muted: #64748B;
  --border: #CBD5E1;
  --rule: #E2E8F0;
  --canvas: #F8FAFC;
  --surface-alt: #F1F5F9;
  --white: #FFFFFF;
  --teal: #0F766E;
  --teal-dark: #115E59;
  --teal-eyebrow: #5EEAD4;
  --teal-tint: #F0FDFA;
  --blue: #0369A1;
  --cobalt: #1D4ED8;
  --green: #15803D;
  --green-tint: #F0FDF4;
  --amber: #B45309;
  --amber-tint: #FFFBEB;
  --red: #B91C1C;
  --red-tint: #FEF2F2;
  --purple: #6D28D9;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
}
*, *::before, *::after { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0;
  font-family: var(--sans);
  font-size: 13.5px;
  line-height: 1.5;
  color: var(--ink-body);
  background: var(--canvas);
}
code {
  font-family: var(--mono);
  font-size: 0.9em;
  background: rgba(15, 23, 42, 0.06);
  padding: 1px 5px;
  border-radius: 4px;
}
.app-shell {
  display: grid;
  grid-template-columns: 225px minmax(0, 1fr);
  min-height: 100vh;
}
/* Sticky Document Outline Rail */
.doc-rail {
  position: sticky;
  top: 0;
  height: 100vh;
  overflow-y: auto;
  background: var(--white);
  border-right: 1px solid var(--rule);
  padding: 18px 14px;
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.rail-brand {
  padding-bottom: 12px;
  border-bottom: 1px solid var(--rule);
}
.rb-eye { font-size: 10px; font-weight: 700; letter-spacing: 0.09em; color: var(--teal); }
.rb-title { font-size: 15px; font-weight: 800; color: var(--ink); margin-top: 2px; }
.rb-sub { font-size: 11px; color: var(--slate-muted); margin-top: 2px; }
.rail-nav { display: flex; flex-direction: column; gap: 3px; }
.rail-link {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 6px 8px;
  border-radius: 6px;
  color: var(--slate-sec);
  text-decoration: none;
  font-size: 12px;
  font-weight: 600;
  border-left: 3px solid transparent;
  transition: background 0.12s, color 0.12s;
}
.rail-link:hover { background: var(--surface-alt); color: var(--ink); }
.rail-link.active {
  background: var(--teal-tint);
  color: var(--teal-dark);
  border-left-color: var(--teal);
}
.rail-num { font-family: var(--mono); font-size: 10.5px; color: var(--slate-muted); min-width: 24px; }
.rail-link.active .rail-num { color: var(--teal); font-weight: 700; }
.rail-facts {
  background: var(--canvas);
  border: 1px solid var(--rule);
  border-radius: 8px;
  padding: 10px;
  display: flex;
  flex-direction: column;
  gap: 5px;
}
.rf-title { font-size: 10px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.07em; color: var(--slate-muted); margin-bottom: 2px; }
.rf-row { display: flex; justify-content: space-between; font-size: 11.5px; color: var(--slate-sec); }
.rf-row strong { color: var(--ink); font-family: var(--mono); font-size: 11px; }
.rail-actions { display: flex; flex-direction: column; gap: 6px; margin-top: auto; }
.rail-btn {
  width: 100%;
  padding: 7px 10px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--white);
  color: var(--slate-deep);
  font-size: 11.5px;
  font-weight: 600;
  cursor: pointer;
}
.rail-btn:hover { background: var(--surface-alt); }
.rail-btn-primary {
  background: var(--ink);
  border-color: var(--ink);
  color: var(--white);
}
.rail-btn-primary:hover { background: var(--slate-deep); }

/* Main Column */
.doc-main {
  padding: 22px 26px 56px;
  max-width: 1380px;
  width: 100%;
  margin: 0 auto;
  display: flex;
  flex-direction: column;
  gap: 24px;
}

/* Hero Card */
.hero-card {
  background: linear-gradient(115deg, #0F172A 0%, #1E293B 55%, #115E59 100%);
  color: var(--white);
  border-radius: 14px;
  padding: 24px 26px;
  box-shadow: 0 8px 24px rgba(15, 23, 42, 0.14);
}
.hero-eyebrow {
  font-size: 10.5px;
  font-weight: 700;
  letter-spacing: 0.11em;
  color: var(--teal-eyebrow);
  text-transform: uppercase;
}
.hero-title { margin: 6px 0 6px; font-size: 24px; font-weight: 800; letter-spacing: -0.02em; line-height: 1.2; }
.hero-sub { margin: 0 0 14px; font-size: 13px; color: #CBD5E1; }
.hero-sub code { background: rgba(255, 255, 255, 0.12); color: #F8FAFC; }
.hero-pills { display: flex; flex-wrap: wrap; gap: 7px; margin-bottom: 14px; }
.hpill {
  background: rgba(255, 255, 255, 0.1);
  border: 1px solid rgba(255, 255, 255, 0.18);
  color: #E2E8F0;
  font-size: 11px;
  font-weight: 600;
  padding: 3px 9px;
  border-radius: 999px;
}
.hpill-teal { background: rgba(94, 234, 212, 0.16); border-color: rgba(94, 234, 212, 0.45); color: #CCFBF1; }

.single-run-banner {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  background: rgba(251, 191, 36, 0.15);
  border: 1px solid rgba(251, 191, 36, 0.45);
  border-radius: 9px;
  padding: 10px 14px;
  margin-bottom: 12px;
}
.sr-badge {
  background: #F59E0B;
  color: #0F172A;
  font-size: 10px;
  font-weight: 800;
  letter-spacing: 0.06em;
  padding: 2px 8px;
  border-radius: 5px;
}
.sr-text { font-size: 12.5px; color: #FEF3C7; font-weight: 500; }

.verdict-bar {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  border-radius: 10px;
  padding: 10px 14px;
  margin-bottom: 16px;
}
.verdict-pass { background: rgba(21, 128, 61, 0.25); border: 1px solid rgba(134, 239, 172, 0.45); }
.verdict-warn { background: rgba(180, 83, 9, 0.28); border: 1px solid rgba(252, 211, 77, 0.45); }
.verdict-fail { background: rgba(185, 28, 28, 0.32); border: 1px solid rgba(252, 165, 165, 0.5); }
.vb-badge {
  font-size: 10.5px;
  font-weight: 800;
  letter-spacing: 0.06em;
  padding: 3px 9px;
  border-radius: 5px;
  background: rgba(255, 255, 255, 0.92);
  color: var(--ink);
}
.vb-text { font-size: 12.5px; color: #F8FAFC; font-weight: 500; }

.hero-kpis {
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  gap: 10px;
  margin-bottom: 16px;
}
.kpi-card {
  background: rgba(255, 255, 255, 0.09);
  border: 1px solid rgba(255, 255, 255, 0.14);
  border-top: 3px solid #94A3B8;
  border-radius: 9px;
  padding: 10px 12px;
}
.kpi-good { border-top-color: #5EEAD4; }
.kpi-warn { border-top-color: #FBBF24; }
.kpi-bad { border-top-color: #F87171; }
.kpi-lbl { font-size: 10.5px; color: #CBD5E1; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; }
.kpi-val { font-size: 18px; font-weight: 800; color: var(--white); margin: 3px 0 2px; font-family: var(--mono); }
.kpi-sub { font-size: 10.5px; color: #CBD5E1; line-height: 1.3; }

.epoch-ribbon {
  display: flex;
  align-items: center;
  gap: 6px;
  overflow-x: auto;
  padding-bottom: 2px;
}
.epoch-chip {
  flex: 1 1 130px;
  min-width: 122px;
  background: rgba(15, 23, 42, 0.42);
  border: 1px solid rgba(255, 255, 255, 0.15);
  border-top: 3px solid #94A3B8;
  border-radius: 8px;
  padding: 7px 10px;
}
.epoch-primary { background: rgba(15, 118, 110, 0.35); border-color: rgba(94, 234, 212, 0.55); }
.epoch-live { background: rgba(180, 83, 9, 0.30); border-color: rgba(251, 191, 36, 0.55); }
.epoch-top { display: flex; justify-content: space-between; align-items: center; gap: 4px; }
.epoch-id { font-weight: 700; font-size: 11.5px; color: #F8FAFC; }
.epoch-role { font-size: 9px; font-weight: 800; padding: 1px 5px; border-radius: 4px; background: rgba(255, 255, 255, 0.14); color: #E2E8F0; }
.epoch-meta { font-size: 10px; color: #94A3B8; margin-top: 2px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.epoch-stat { font-size: 10.5px; font-family: var(--mono); color: #E2E8F0; margin-top: 3px; }
.epoch-arrow { color: #64748B; font-weight: 700; flex: 0 0 auto; }

/* Sections */
.sec-block {
  background: var(--white);
  border: 1px solid var(--rule);
  border-radius: 12px;
  padding: 20px 22px;
  box-shadow: 0 1px 3px rgba(15, 23, 42, 0.04);
}
.sec-hdr {
  display: flex;
  align-items: flex-start;
  gap: 12px;
  margin-bottom: 16px;
  padding-bottom: 12px;
  border-bottom: 1px solid var(--rule);
}
.sec-hdr-split { justify-content: space-between; flex-wrap: wrap; }
.sec-hdr-left { display: flex; align-items: flex-start; gap: 12px; }
.sec-num {
  font-family: var(--mono);
  font-size: 11px;
  font-weight: 800;
  color: var(--teal);
  background: var(--teal-tint);
  border: 1px solid #99F6E4;
  padding: 3px 8px;
  border-radius: 6px;
  margin-top: 2px;
}
.sec-hdr h2 { margin: 0; font-size: 17px; font-weight: 800; color: var(--ink); letter-spacing: -0.01em; }
.sec-desc { margin: 2px 0 0; font-size: 12.5px; color: var(--slate-muted); }

/* §01 Charts */
.charts-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; }
.chart-card {
  background: var(--canvas);
  border: 1px solid var(--rule);
  border-radius: 10px;
  padding: 8px;
}
.chart-card svg { display: block; width: 100%; height: auto; }

/* §02 Gates & Milestones */
.gate-toggle { display: inline-flex; background: var(--surface-alt); border: 1px solid var(--border); border-radius: 8px; padding: 3px; gap: 3px; }
.gt-btn {
  border: none;
  background: transparent;
  padding: 5px 11px;
  border-radius: 6px;
  font-size: 11.5px;
  font-weight: 700;
  color: var(--slate-sec);
  cursor: pointer;
}
.gt-btn.active { background: var(--ink); color: var(--white); }
.gates-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-bottom: 16px; }
.gate-card {
  text-align: left;
  background: var(--canvas);
  border: 1px solid var(--rule);
  border-left: 4px solid var(--border);
  border-radius: 9px;
  padding: 12px 13px;
  cursor: pointer;
  transition: transform 0.1s, box-shadow 0.12s;
}
.gate-card:hover { transform: translateY(-1px); box-shadow: 0 4px 12px rgba(15, 23, 42, 0.08); }
.gate-pass { border-left-color: var(--green); background: var(--green-tint); }
.gate-warn { border-left-color: var(--amber); background: var(--amber-tint); }
.gate-fail { border-left-color: var(--red); background: var(--red-tint); }
.gc-top { display: flex; justify-content: space-between; align-items: center; gap: 6px; }
.gc-name { font-size: 11.5px; font-weight: 700; color: var(--ink); }
.gc-pill { font-size: 9.5px; font-weight: 800; padding: 2px 6px; border-radius: 4px; background: rgba(15, 23, 42, 0.09); color: var(--ink); }
.gate-pass .gc-pill { background: var(--green); color: var(--white); }
.gate-warn .gc-pill { background: var(--amber); color: var(--white); }
.gate-fail .gc-pill { background: var(--red); color: var(--white); }
.gc-metric { font-family: var(--mono); font-size: 13.5px; font-weight: 800; color: var(--ink); margin: 6px 0 3px; }
.gc-detail { font-size: 11px; color: var(--slate-sec); }
.gc-cta { font-size: 10.5px; font-weight: 700; color: var(--teal); margin-top: 7px; }

.ms-panel { background: var(--canvas); border: 1px solid var(--rule); border-radius: 10px; padding: 14px; }
.ms-title { font-size: 11.5px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.06em; color: var(--slate-sec); margin-bottom: 10px; }
.ms-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 10px; }
.ms-card {
  background: var(--white);
  border: 1px solid var(--rule);
  border-top: 3px solid var(--slate-muted);
  border-radius: 8px;
  padding: 10px 11px;
}
.ms-primary { box-shadow: 0 0 0 1px var(--teal); }
.ms-head { display: flex; justify-content: space-between; align-items: center; }
.ms-short { font-weight: 800; font-size: 12.5px; color: var(--ink); }
.ms-role { font-size: 9.5px; font-weight: 800; padding: 1px 6px; border-radius: 4px; background: var(--surface-alt); color: var(--slate-mid); }
.ms-rid { font-family: var(--mono); font-size: 10px; color: var(--slate-muted); margin-top: 2px; word-break: break-all; }
.ms-model { font-size: 10.5px; color: var(--teal-dark); font-weight: 600; margin: 4px 0 6px; }
.ms-kv { display: flex; justify-content: space-between; font-size: 11px; color: var(--slate-sec); padding: 2px 0; border-top: 1px dashed var(--rule); }
.ms-kv strong { font-family: var(--mono); color: var(--ink); }

/* §03 Verdict */
.verdict-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; }
.v-card { border: 1px solid var(--rule); border-radius: 10px; padding: 16px; background: var(--canvas); }
.v-card-wins { border-top: 3px solid var(--green); }
.v-card-blockers { border-top: 3px solid var(--red); }
.v-card-hdr { display: flex; align-items: center; gap: 8px; margin-bottom: 10px; }
.v-card-hdr h3 { margin: 0; font-size: 14px; font-weight: 800; color: var(--ink); }
.v-dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; }
.v-dot-green { background: var(--green); }
.v-dot-red { background: var(--red); }
.v-list { margin: 0; padding: 0; list-style: none; display: flex; flex-direction: column; gap: 10px; }
.v-list li { background: var(--white); border: 1px solid var(--rule); border-radius: 8px; padding: 10px 12px; }
.v-item-title { font-weight: 700; font-size: 12.5px; color: var(--ink); }
.v-item-desc { font-size: 11.5px; color: var(--slate-sec); margin-top: 2px; word-break: break-word; }

/* §04 Changelog */
.cl-timeline { position: relative; padding-left: 22px; display: flex; flex-direction: column; gap: 14px; }
.cl-timeline::before { content: ""; position: absolute; left: 7px; top: 8px; bottom: 8px; width: 2px; background: var(--rule); }
.cl-entry { position: relative; }
.cl-dot { position: absolute; left: -20px; top: 14px; width: 12px; height: 12px; border-radius: 50%; border: 2px solid var(--white); box-shadow: 0 0 0 2px var(--border); }
.cl-card { background: var(--canvas); border: 1px solid var(--rule); border-radius: 10px; padding: 13px 15px; }
.cl-primary .cl-card { border-color: var(--teal); background: var(--teal-tint); }
.cl-head { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; }
.cl-rid { font-family: var(--mono); font-weight: 800; font-size: 13px; color: var(--ink); margin-right: 8px; }
.cl-role { font-size: 9.5px; font-weight: 800; padding: 2px 6px; border-radius: 4px; background: var(--ink); color: var(--white); margin-right: 6px; }
.cl-status { font-size: 10px; font-weight: 700; padding: 2px 7px; border-radius: 999px; background: var(--surface-alt); color: var(--slate-mid); }
.cl-chips { display: flex; flex-wrap: wrap; gap: 6px; }
.cl-chip { font-family: var(--mono); font-size: 10.5px; background: var(--white); border: 1px solid var(--rule); padding: 2px 7px; border-radius: 5px; color: var(--slate-sec); }
.cl-nar { margin: 8px 0 10px; font-size: 12px; color: var(--slate-mid); word-break: break-word; }
.cl-kpis { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 8px; }
.cl-kpis > div { background: var(--white); border: 1px solid var(--rule); border-radius: 6px; padding: 6px 8px; }
.cl-kpis span { display: block; font-size: 10px; color: var(--slate-muted); }
.cl-kpis strong { font-family: var(--mono); font-size: 12px; color: var(--ink); }

/* Tables */
.table-wrap { overflow-x: auto; border: 1px solid var(--rule); border-radius: 9px; }
table { width: 100%; border-collapse: collapse; font-size: 12px; }
th, td { padding: 8px 10px; text-align: left; border-bottom: 1px solid var(--rule); vertical-align: middle; }
th.num, td.num { text-align: right; font-family: var(--mono); font-variant-numeric: tabular-nums; white-space: nowrap; }
.ledger-table thead th { background: var(--ink); color: var(--white); font-weight: 700; font-size: 11.5px; }
.ledger-table thead th.th-prim { background: var(--teal-dark); }
.ledger-band td { background: var(--surface-alt); font-weight: 800; font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--slate-deep); padding: 7px 10px; }
.ledger-lbl { font-weight: 600; color: var(--ink); }
.col-prim { background: rgba(15, 118, 110, 0.04); font-weight: 700; }
.d-good { color: var(--green); font-weight: 700; }
.d-bad { color: var(--red); font-weight: 700; }
.d-flat { color: var(--slate-muted); }

/* §06 Yield */
.yield-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; }
.y-card { background: var(--canvas); border: 1px solid var(--rule); border-radius: 10px; padding: 14px; }
.y-card h3 { margin: 0 0 8px; font-size: 13px; font-weight: 800; color: var(--ink); }
.y-note { margin: 0 0 10px; font-size: 12px; color: var(--slate-sec); }
.mini-table thead th { background: var(--surface-alt); color: var(--slate-deep); font-size: 11px; font-weight: 700; }
.row-prim td { background: var(--teal-tint); font-weight: 600; }
.prop-track { display: flex; height: 18px; border-radius: 6px; overflow: hidden; background: var(--surface-alt); border: 1px solid var(--rule); }
.prop-seg { height: 100%; }
.prop-legend { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 9px; font-size: 11.5px; color: var(--slate-sec); }
.prop-leg { display: inline-flex; align-items: center; gap: 5px; }
.prop-leg i { width: 9px; height: 9px; border-radius: 2px; display: inline-block; }
.prop-empty { padding: 12px; border: 1px dashed var(--border); border-radius: 8px; color: var(--slate-muted); font-size: 12px; text-align: center; }

/* §07 Workbench */
.stage-cards-grid { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 9px; margin-bottom: 14px; }
.stage-card {
  text-align: left;
  background: var(--canvas);
  border: 1px solid var(--rule);
  border-top: 3px solid var(--teal);
  border-radius: 8px;
  padding: 9px 10px;
  cursor: pointer;
}
.stage-card:hover { background: var(--surface-alt); }
.stage-card.active { background: var(--teal-tint); border-color: var(--teal); box-shadow: 0 0 0 1px var(--teal); }
.sc-name { font-size: 11px; font-weight: 800; color: var(--ink); }
.sc-stat { font-size: 12px; color: var(--slate-mid); margin-top: 3px; }
.sc-sub { font-size: 10.5px; color: var(--slate-muted); margin-top: 2px; font-family: var(--mono); }

.compare-bar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 12px;
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 9px;
  padding: 10px 14px;
  margin-bottom: 12px;
}
.cmp-pair { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.cmp-field { display: flex; align-items: center; gap: 6px; font-size: 11.5px; font-weight: 700; color: var(--slate-deep); }
.cmp-field select {
  padding: 5px 8px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--white);
  font-family: var(--mono);
  font-size: 11.5px;
  color: var(--ink);
}
.cmp-vs { font-weight: 800; color: var(--teal); }
.cmp-summary { font-size: 12px; font-family: var(--mono); color: var(--slate-deep); font-weight: 600; }

.wb-toolbar { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; margin-bottom: 12px; }
.wb-controls { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
#jobSearch {
  width: 240px;
  padding: 6px 10px;
  border-radius: 6px;
  border: 1px solid var(--border);
  font-size: 12px;
}
#stageSelect {
  padding: 6px 8px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--white);
  font-size: 12px;
}
.facet-pills { display: flex; flex-wrap: wrap; gap: 5px; }
.fpill {
  padding: 4px 9px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: var(--white);
  font-size: 11px;
  font-weight: 700;
  color: var(--slate-sec);
  cursor: pointer;
}
.fpill.active { background: var(--ink); border-color: var(--ink); color: var(--white); }
.wb-actions { display: flex; align-items: center; gap: 7px; }
.wb-count { font-size: 11.5px; font-family: var(--mono); color: var(--slate-muted); margin-right: 4px; }
.act-btn {
  padding: 5px 10px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--white);
  font-size: 11.5px;
  font-weight: 700;
  color: var(--slate-deep);
  cursor: pointer;
}
.act-btn:hover { background: var(--surface-alt); }

.job-table thead th { background: var(--ink); color: var(--white); font-size: 11px; font-weight: 700; user-select: none; }
.job-table thead th.sortable { cursor: pointer; }
.job-table thead th.sortable:hover { background: var(--slate-deep); }
.job-row { cursor: pointer; transition: background 0.1s; }
.job-row:hover { background: var(--teal-tint); }
.job-id-main { font-family: var(--mono); font-weight: 700; font-size: 11.5px; color: var(--ink); }
.job-stage-tag { display: inline-block; font-size: 9.5px; font-weight: 700; padding: 1px 6px; border-radius: 4px; margin-top: 2px; color: var(--white); }
.dots-strip { display: inline-flex; align-items: center; gap: 4px; }
.sdot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; border: 1px solid rgba(15, 23, 42, 0.18); }
.dot-ok { background: var(--green); }
.dot-amber { background: #F59E0B; }
.dot-red { background: var(--red); }
.dot-live { background: #38BDF8; }
.dot-miss { background: #E2E8F0; }
.vpill { font-size: 10px; font-weight: 800; padding: 2px 7px; border-radius: 5px; display: inline-block; white-space: nowrap; }
.vp-improved { background: var(--green-tint); color: var(--green); border: 1px solid #86EFAC; }
.vp-regressed { background: var(--red-tint); color: var(--red); border: 1px solid #FCA5A5; }
.vp-failed { background: var(--red); color: var(--white); }
.vp-steady { background: var(--surface-alt); color: var(--slate-sec); border: 1px solid var(--border); }
.vp-new { background: var(--teal-tint); color: var(--teal-dark); border: 1px solid #99F6E4; }
.vp-missing { background: var(--amber-tint); color: var(--amber); border: 1px solid #FCD34D; }

.detail-row td { background: var(--canvas); padding: 12px 14px; }
.detail-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px; }
.d-run-card { background: var(--white); border: 1px solid var(--rule); border-radius: 8px; padding: 10px; }
.d-run-hdr { display: flex; justify-content: space-between; font-weight: 800; font-size: 11.5px; margin-bottom: 5px; color: var(--ink); }
.d-kv { display: flex; justify-content: space-between; font-size: 11px; color: var(--slate-sec); padding: 2px 0; }
.d-kv strong { font-family: var(--mono); color: var(--ink); }
.d-reasons { margin: 6px 0 0; padding-left: 15px; font-size: 10.5px; color: var(--red); font-family: var(--mono); }
.d-err { margin-top: 6px; padding: 5px 7px; border-radius: 5px; background: var(--red-tint); color: var(--red); font-family: var(--mono); font-size: 10.5px; word-break: break-word; }

/* §08 Custody & Drawers */
.custody-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; margin-bottom: 16px; }
.custody-card { border: 1px solid var(--rule); border-left: 4px solid var(--teal); border-radius: 9px; padding: 12px 14px; background: var(--canvas); }
.custody-amber { border-left-color: var(--amber); background: var(--amber-tint); }
.custody-teal { border-left-color: var(--teal); background: var(--teal-tint); }
.custody-title { font-weight: 800; font-size: 12.5px; color: var(--ink); margin-bottom: 4px; }
.custody-card p { margin: 0; font-size: 12px; color: var(--slate-mid); }

.ref-drawer { border: 1px solid var(--rule); border-radius: 9px; margin-bottom: 10px; background: var(--white); overflow: hidden; }
.ref-drawer summary {
  padding: 11px 14px;
  cursor: pointer;
  font-weight: 700;
  font-size: 12.5px;
  color: var(--ink);
  background: var(--canvas);
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}
.drw-pills { display: inline-flex; flex-wrap: wrap; gap: 5px; }
.drw-pills em { font-style: normal; font-size: 10px; font-weight: 800; padding: 2px 7px; border-radius: 999px; }
.drawer-body { padding: 12px 14px; border-top: 1px solid var(--rule); }
.churn-badge { font-size: 9.5px; font-weight: 800; padding: 2px 7px; border-radius: 4px; display: inline-block; }
.cb-green { background: var(--green-tint); color: var(--green); border: 1px solid #86EFAC; }
.cb-teal { background: var(--teal-tint); color: var(--teal-dark); border: 1px solid #99F6E4; }
.cb-red { background: var(--red-tint); color: var(--red); border: 1px solid #FCA5A5; }
.cb-amber { background: var(--amber-tint); color: var(--amber); border: 1px solid #FCD34D; }
.cb-slate { background: var(--surface-alt); color: var(--slate-sec); border: 1px solid var(--border); }
.mono-sm { font-family: var(--mono); font-size: 11px; word-break: break-word; }
.empty-cell { text-align: center; color: var(--slate-muted); padding: 16px; }
.prov-list { margin: 0; padding-left: 18px; display: flex; flex-direction: column; gap: 6px; font-size: 12px; color: var(--slate-mid); }

/* Responsive */
@media (max-width: 1120px) {
  .hero-kpis { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .gates-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .stage-cards-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .cl-kpis { grid-template-columns: repeat(3, minmax(0, 1fr)); }
}
@media (max-width: 880px) {
  .app-shell { grid-template-columns: 1fr; }
  .doc-rail { display: none; }
  .charts-grid, .verdict-grid, .yield-grid, .custody-grid { grid-template-columns: 1fr; }
}

/* Print / PDF */
@media print {
  body { background: #FFFFFF; font-size: 11px; }
  .app-shell { display: block; }
  .doc-rail, .wb-toolbar, .compare-bar, .gate-toggle { display: none !important; }
  .doc-main { padding: 0; max-width: none; }
  .sec-block, .hero-card { break-inside: avoid; box-shadow: none; }
  .ref-drawer { break-inside: avoid; }
}
"""


_JS = r"""
(function () {
  "use strict";
  const DATA = window.__ROR_DATA__ || { runs: [], job_rows: [], primary_id: "", prev_id: "" };
  const RUNS = DATA.runs || [];
  const RUN_BY_ID = Object.create(null);
  RUNS.forEach(function (r) { RUN_BY_ID[r.run_id] = r; });

  const FAILED_SET = new Set(["FAILED", "ERROR", "CRASHED", "CANCELED", "CANCELLED", "ABORTED"]);
  const CLEAN_SET = new Set(["SUCCEEDED", "COMPLETED", "PASSED", "OK"]);
  const GAP_SET = new Set(["COMPLETED_WITH_GAPS", "SUCCEEDED_WITH_GAPS", "PARTIAL"]);
  const LIVE_SET = new Set(["RUNNING", "IN_PROGRESS", "STARTED", "QUEUED", "PENDING", "LIVE"]);

  function esc(v) {
    if (v === null || v === undefined) return "";
    return String(v)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function fmtDur(s) {
    if (s === null || s === undefined || !isFinite(s)) return "—";
    var v = Number(s);
    if (v < 0) return "−" + fmtDur(-v);
    if (v < 60) return v.toFixed(1) + "s";
    if (v < 3600) {
      var m = Math.floor(v / 60);
      var rem = v - m * 60;
      return m + "m " + (rem < 10 ? "0" : "") + rem.toFixed(1) + "s";
    }
    var h = Math.floor(v / 3600);
    var mm = Math.floor((v % 3600) / 60);
    return h + "h " + (mm < 10 ? "0" : "") + mm + "m";
  }

  function fmtSignedDur(d) {
    if (d === null || d === undefined || !isFinite(d)) return "—";
    if (Math.abs(d) < 0.05) return "0.0s";
    return (d > 0 ? "+" : "−") + fmtDur(Math.abs(d));
  }

  function fmtSignedInt(d) {
    if (d === null || d === undefined || !isFinite(d)) return "—";
    if (d > 0) return "+" + d.toLocaleString();
    if (d < 0) return "−" + Math.abs(d).toLocaleString();
    return "0";
  }

  function dotClass(st) {
    if (!st) return "dot-miss";
    var u = String(st).toUpperCase();
    if (CLEAN_SET.has(u)) return "dot-ok";
    if (GAP_SET.has(u) || u.indexOf("GAP") >= 0) return "dot-amber";
    if (FAILED_SET.has(u)) return "dot-red";
    if (LIVE_SET.has(u)) return "dot-live";
    return "dot-miss";
  }

  var state = {
    runA: DATA.prev_id || DATA.primary_id || (RUNS[0] ? RUNS[0].run_id : ""),
    runB: DATA.primary_id || (RUNS[RUNS.length - 1] ? RUNS[RUNS.length - 1].run_id : ""),
    search: "",
    stage: "all",
    facet: "all",
    sortKey: "gaps_delta",
    sortDir: "desc",
    expanded: Object.create(null)
  };

  function computeRowDiff(job) {
    var a = job.per_run[state.runA] || null;
    var b = job.per_run[state.runB] || null;
    var sameRun = state.runA === state.runB;
    var durA = a && a.dur !== null ? a.dur : null;
    var durB = b && b.dur !== null ? b.dur : null;
    var durDelta = (!sameRun && durA !== null && durB !== null) ? (durB - durA) : null;
    var gapsA = a ? (a.gaps || 0) : 0;
    var gapsB = b ? (b.gaps || 0) : 0;
    var gapsDelta = sameRun ? 0 : (gapsB - gapsA);
    var stA = a ? String(a.status || "").toUpperCase() : "";
    var stB = b ? String(b.status || "").toUpperCase() : "";
    var llmCalls = b ? (b.llm_calls || 0) : 0;
    var llmTo = b ? (b.llm_timeouts || 0) : 0;
    var llmRet = b ? (b.llm_retries || 0) : 0;

    var verdict = "steady";
    var verdictLabel = "Steady";
    var verdictRank = 3;
    if (FAILED_SET.has(stB)) {
      verdict = "failed";
      verdictLabel = "Failed";
      verdictRank = 6;
    } else if (!sameRun && !b && a) {
      verdict = "missing";
      verdictLabel = "Missing in B";
      verdictRank = 5;
    } else if (!sameRun && b && !a) {
      verdict = "new";
      verdictLabel = "New in B";
      verdictRank = 2;
    } else if (!sameRun && (gapsDelta > 0 || (durDelta !== null && durA > 5 && durDelta / durA > 0.35 && durDelta > 15))) {
      verdict = "regressed";
      verdictLabel = gapsDelta > 0 ? "Gaps +" + gapsDelta : "Slower";
      verdictRank = 5;
    } else if (!sameRun && (gapsDelta < 0 || (durDelta !== null && durA > 5 && durDelta / durA < -0.20 && durDelta < -10))) {
      verdict = "improved";
      verdictLabel = gapsDelta < 0 ? "Gaps " + gapsDelta : "Faster";
      verdictRank = 1;
    } else if (sameRun && gapsB > 0) {
      verdict = "regressed";
      verdictLabel = gapsB + " Gaps";
      verdictRank = 4;
    }

    return {
      job: job,
      a: a,
      b: b,
      durA: durA,
      durB: durB,
      durDelta: durDelta,
      gapsA: gapsA,
      gapsB: gapsB,
      gapsDelta: gapsDelta,
      stA: stA,
      stB: stB,
      llmCalls: llmCalls,
      llmTo: llmTo,
      llmRet: llmRet,
      verdict: verdict,
      verdictLabel: verdictLabel,
      verdictRank: verdictRank
    };
  }

  function updateStageCards(computed) {
    for (var s = 1; s <= 6; s++) {
      var subEl = document.querySelector('[data-stage-sub="' + s + '"]');
      if (!subEl) continue;
      var gSum = 0, fSum = 0;
      computed.forEach(function (d) {
        if (d.job.stage_num === s) {
          gSum += d.gapsB;
          if (FAILED_SET.has(d.stB)) fSum++;
        }
      });
      subEl.textContent = gSum.toLocaleString() + " gaps · " + fSum + " fail";
    }
    document.querySelectorAll(".stage-card").forEach(function (btn) {
      btn.classList.toggle("active", String(btn.getAttribute("data-stage")) === String(state.stage));
    });
  }

  function renderTable() {
    var computed = (DATA.job_rows || []).map(computeRowDiff);
    updateStageCards(computed);

    var rA = RUN_BY_ID[state.runA];
    var rB = RUN_BY_ID[state.runB];
    var thDurB = document.getElementById("thDurB");
    var thGapsB = document.getElementById("thGapsB");
    if (thDurB) thDurB.textContent = "Dur (" + (rB ? rB.short : "B") + ")";
    if (thGapsB) thGapsB.textContent = "Gaps (" + (rB ? rB.short : "B") + ")";

    // Update comparator summary
    var cmpSum = document.getElementById("cmpSummary");
    if (cmpSum) {
      if (state.runA === state.runB) {
        cmpSum.textContent = "Single-run inspection: " + (rB ? rB.run_id : "—") + " · " + computed.length + " jobs";
      } else {
        var regCnt = 0, impCnt = 0, failCnt = 0, totGapDelta = 0;
        computed.forEach(function (d) {
          if (d.verdict === "regressed" || d.verdict === "missing") regCnt++;
          if (d.verdict === "improved") impCnt++;
          if (d.verdict === "failed") failCnt++;
          totGapDelta += d.gapsDelta;
        });
        cmpSum.textContent =
          (rA ? rA.short : "A") + " → " + (rB ? rB.short : "B") +
          " · Δ Gaps " + fmtSignedInt(totGapDelta) +
          " · " + impCnt + " improved · " + regCnt + " regressed · " + failCnt + " failed";
      }
    }

    var q = state.search.trim().toLowerCase();
    var filtered = computed.filter(function (d) {
      if (state.stage !== "all" && String(d.job.stage_num) !== String(state.stage)) return false;
      if (state.facet === "regressions" && d.verdict !== "regressed" && d.verdict !== "failed" && d.verdict !== "missing") return false;
      if (state.facet === "improved" && d.verdict !== "improved") return false;
      if (state.facet === "gaps" && d.gapsB <= 0) return false;
      if (state.facet === "timeouts" && d.llmTo <= 0 && d.llmRet <= 0) return false;
      if (state.facet === "llm" && d.llmCalls <= 0) return false;
      if (state.facet === "failed" && !FAILED_SET.has(d.stB)) return false;
      if (q) {
        var hay = (d.job.job_id + " " + d.job.short_name + " " + d.job.stage_label).toLowerCase();
        if (d.b && d.b.top_gap_reasons) {
          d.b.top_gap_reasons.forEach(function (pair) { hay += " " + String(pair[0]).toLowerCase(); });
        }
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });

    var dir = state.sortDir === "asc" ? 1 : -1;
    filtered.sort(function (x, y) {
      var aVal, bVal;
      switch (state.sortKey) {
        case "job": return dir * x.job.job_id.localeCompare(y.job.job_id);
        case "dur_b": aVal = x.durB === null ? -1 : x.durB; bVal = y.durB === null ? -1 : y.durB; break;
        case "dur_delta": aVal = x.durDelta === null ? -1e9 : x.durDelta; bVal = y.durDelta === null ? -1e9 : y.durDelta; break;
        case "gaps_b": aVal = x.gapsB; bVal = y.gapsB; break;
        case "gaps_delta": aVal = x.gapsDelta; bVal = y.gapsDelta; break;
        case "llm_calls": aVal = x.llmCalls; bVal = y.llmCalls; break;
        case "verdict": aVal = x.verdictRank; bVal = y.verdictRank; break;
        default: aVal = x.gapsB; bVal = y.gapsB;
      }
      if (aVal !== bVal) return dir * (aVal - bVal);
      return x.job.job_id.localeCompare(y.job.job_id);
    });

    var countEl = document.getElementById("wbCount");
    if (countEl) countEl.textContent = filtered.length + " / " + computed.length + " jobs";

    var tbody = document.getElementById("jobTableBody");
    if (!tbody) return;
    if (!filtered.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="empty-cell">No jobs match the current filter criteria.</td></tr>';
      return;
    }

    var rowsHtml = [];
    filtered.forEach(function (d) {
      var jid = d.job.job_id;
      var isExp = !!state.expanded[jid];
      var dots = RUNS.map(function (r) {
        var cell = d.job.per_run[r.run_id];
        var st = cell ? cell.status : "";
        var title = r.short + ": " + (st || "not run") + (cell ? (" · " + fmtDur(cell.dur) + " · " + cell.gaps + " gaps") : "");
        return '<span class="sdot ' + dotClass(st) + '" title="' + esc(title) + '"></span>';
      }).join("");

      var durCls = d.durDelta === null ? "d-flat" : (d.durDelta < 0 ? "d-good" : (d.durDelta > 0 ? "d-bad" : "d-flat"));
      var gapCls = d.gapsDelta < 0 ? "d-good" : (d.gapsDelta > 0 ? "d-bad" : "d-flat");
      var vpCls = "vp-" + d.verdict;
      var llmTxt = d.llmCalls > 0 ? (d.llmCalls.toLocaleString() + " / " + d.llmTo + " TO") : "—";

      rowsHtml.push(
        '<tr class="job-row" data-jid="' + esc(jid) + '">' +
        '<td><div class="job-id-main">' + (isExp ? "▾ " : "▸ ") + esc(jid) + '</div>' +
        '<span class="job-stage-tag" style="background:' + esc(d.job.stage_color) + '">' + esc(d.job.stage_label) + '</span></td>' +
        '<td><div class="dots-strip">' + dots + '</div></td>' +
        '<td class="num">' + esc(fmtDur(d.durB)) + '</td>' +
        '<td class="num ' + durCls + '">' + esc(fmtSignedDur(d.durDelta)) + '</td>' +
        '<td class="num">' + esc(d.gapsB.toLocaleString()) + '</td>' +
        '<td class="num ' + gapCls + '">' + esc(state.runA === state.runB ? "—" : fmtSignedInt(d.gapsDelta)) + '</td>' +
        '<td class="num">' + esc(llmTxt) + '</td>' +
        '<td><span class="vpill ' + vpCls + '">' + esc(d.verdictLabel) + '</span></td>' +
        '</tr>'
      );

      if (isExp) {
        var cards = RUNS.map(function (r) {
          var c = d.job.per_run[r.run_id];
          if (!c) {
            return '<div class="d-run-card"><div class="d-run-hdr"><span>' + esc(r.short) + '</span><span>NOT RUN</span></div><div class="d-kv"><span>Status</span><strong>—</strong></div></div>';
          }
          var reasonsHtml = "";
          if (c.top_gap_reasons && c.top_gap_reasons.length) {
            reasonsHtml = '<ul class="d-reasons">' + c.top_gap_reasons.map(function (pair) {
              return '<li>' + esc(pair[0]) + ' (' + esc(pair[1]) + ')</li>';
            }).join("") + '</ul>';
          }
          var errHtml = c.error ? '<div class="d-err">' + esc(c.error) + '</div>' : '';
          return (
            '<div class="d-run-card">' +
            '<div class="d-run-hdr"><span>' + esc(r.short) + ' (' + esc(r.role) + ')</span><span>' + esc(c.status) + '</span></div>' +
            '<div class="d-kv"><span>Duration</span><strong>' + esc(fmtDur(c.dur)) + '</strong></div>' +
            '<div class="d-kv"><span>Gaps (retryable)</span><strong>' + esc(c.gaps) + ' (' + esc(c.retryable_gaps || 0) + ')</strong></div>' +
            '<div class="d-kv"><span>LLM Calls / TO / Retries</span><strong>' + esc(c.llm_calls) + ' / ' + esc(c.llm_timeouts) + ' / ' + esc(c.llm_retries) + '</strong></div>' +
            (c.models_used && c.models_used.length ? '<div class="d-kv"><span>Models</span><strong>' + esc(c.models_used.join(", ")) + '</strong></div>' : '') +
            reasonsHtml + errHtml +
            '</div>'
          );
        }).join("");
        rowsHtml.push('<tr class="detail-row"><td colspan="8"><div class="detail-grid">' + cards + '</div></td></tr>');
      }
    });
    tbody.innerHTML = rowsHtml.join("");
  }

  function downloadFile(filename, content, mime) {
    var blob = new Blob([content], { type: mime });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function exportCsv() {
    var computed = (DATA.job_rows || []).map(computeRowDiff);
    var header = ["job_id", "stage", "run_a", "run_b", "dur_a_s", "dur_b_s", "dur_delta_s", "gaps_a", "gaps_b", "gaps_delta", "llm_calls_b", "llm_timeouts_b", "verdict"];
    var lines = [header.join(",")];
    computed.forEach(function (d) {
      var vals = [
        d.job.job_id,
        d.job.stage_label,
        state.runA,
        state.runB,
        d.durA === null ? "" : d.durA,
        d.durB === null ? "" : d.durB,
        d.durDelta === null ? "" : d.durDelta.toFixed(2),
        d.gapsA,
        d.gapsB,
        d.gapsDelta,
        d.llmCalls,
        d.llmTo,
        d.verdictLabel
      ];
      lines.push(vals.map(function (v) { return '"' + String(v).replace(/"/g, '""') + '"'; }).join(","));
    });
    downloadFile("run-over-run-jobs-" + (DATA.primary_id || "report") + ".csv", lines.join("\n"), "text/csv;charset=utf-8");
  }

  function exportJson() {
    downloadFile("run-over-run-bundle-" + (DATA.primary_id || "report") + ".json", JSON.stringify(DATA, null, 2), "application/json;charset=utf-8");
  }

  function copyMarkdown() {
    var computed = (DATA.job_rows || []).map(computeRowDiff);
    var lines = [
      "| Job | Stage | Dur B | Δ Dur | Gaps B | Δ Gaps | Verdict |",
      "|---|---|---:|---:|---:|---:|---|"
    ];
    computed.forEach(function (d) {
      lines.push("| `" + d.job.job_id + "` | " + d.job.stage_label + " | " + fmtDur(d.durB) + " | " + fmtSignedDur(d.durDelta) + " | " + d.gapsB + " | " + fmtSignedInt(d.gapsDelta) + " | " + d.verdictLabel + " |");
    });
    var md = lines.join("\n");
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(md).then(function () {
        var btn = document.getElementById("btnCopyMd");
        if (btn) { btn.textContent = "Copied!"; setTimeout(function () { btn.textContent = "Copy MD"; }, 1400); }
      });
    }
  }

  // Event wiring
  var selA = document.getElementById("cmpRunA");
  var selB = document.getElementById("cmpRunB");
  if (selA) selA.addEventListener("change", function () { state.runA = selA.value; renderTable(); });
  if (selB) selB.addEventListener("change", function () { state.runB = selB.value; renderTable(); });

  var searchEl = document.getElementById("jobSearch");
  if (searchEl) searchEl.addEventListener("input", function () { state.search = searchEl.value; renderTable(); });

  var stageSel = document.getElementById("stageSelect");
  if (stageSel) stageSel.addEventListener("change", function () { state.stage = stageSel.value; renderTable(); });

  document.querySelectorAll(".stage-card").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var st = btn.getAttribute("data-stage");
      state.stage = (String(state.stage) === String(st)) ? "all" : st;
      if (stageSel) stageSel.value = state.stage;
      renderTable();
    });
  });

  document.querySelectorAll(".fpill").forEach(function (btn) {
    btn.addEventListener("click", function () {
      state.facet = btn.getAttribute("data-facet") || "all";
      document.querySelectorAll(".fpill").forEach(function (b) { b.classList.toggle("active", b === btn); });
      renderTable();
    });
  });

  document.querySelectorAll("#jobMatrixTable th.sortable").forEach(function (th) {
    th.addEventListener("click", function () {
      var key = th.getAttribute("data-sort");
      if (state.sortKey === key) {
        state.sortDir = state.sortDir === "asc" ? "desc" : "asc";
      } else {
        state.sortKey = key;
        state.sortDir = key === "job" ? "asc" : "desc";
      }
      renderTable();
    });
  });

  var tbody = document.getElementById("jobTableBody");
  if (tbody) {
    tbody.addEventListener("click", function (ev) {
      var tr = ev.target.closest("tr.job-row");
      if (!tr) return;
      var jid = tr.getAttribute("data-jid");
      if (!jid) return;
      state.expanded[jid] = !state.expanded[jid];
      renderTable();
    });
  }

  // Gate toggle & jump-to-filter
  document.querySelectorAll("[data-gate-btn]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var scope = btn.getAttribute("data-gate-btn");
      document.querySelectorAll("[data-gate-btn]").forEach(function (b) { b.classList.toggle("active", b === btn); });
      document.querySelectorAll("[data-gate-scope]").forEach(function (g) {
        g.style.display = g.getAttribute("data-gate-scope") === scope ? "" : "none";
      });
    });
  });

  document.querySelectorAll("[data-jump-filter]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var f = btn.getAttribute("data-jump-filter") || "all";
      state.facet = f;
      document.querySelectorAll(".fpill").forEach(function (b) { b.classList.toggle("active", b.getAttribute("data-facet") === f); });
      renderTable();
      var sec = document.getElementById("sec-matrix");
      if (sec) sec.scrollIntoView({ behavior: "smooth" });
    });
  });

  // Keyboard shortcuts
  document.addEventListener("keydown", function (ev) {
    if (ev.key === "/" && document.activeElement !== searchEl && document.activeElement.tagName !== "INPUT" && document.activeElement.tagName !== "SELECT") {
      ev.preventDefault();
      if (searchEl) searchEl.focus();
    } else if (ev.key === "Escape" && document.activeElement === searchEl) {
      searchEl.value = "";
      state.search = "";
      searchEl.blur();
      renderTable();
    }
  });

  // Export & Print buttons
  var bCsv = document.getElementById("btnExportCsv");
  var bJson = document.getElementById("btnExportJson");
  var bMd = document.getElementById("btnCopyMd");
  var rPrint = document.getElementById("railPrint");
  var rCsv = document.getElementById("railCsv");
  var rJson = document.getElementById("railJson");
  if (bCsv) bCsv.addEventListener("click", exportCsv);
  if (bJson) bJson.addEventListener("click", exportJson);
  if (bMd) bMd.addEventListener("click", copyMarkdown);
  if (rPrint) rPrint.addEventListener("click", function () { window.print(); });
  if (rCsv) rCsv.addEventListener("click", exportCsv);
  if (rJson) rJson.addEventListener("click", exportJson);

  // IntersectionObserver for sticky Document Outline rail
  if ("IntersectionObserver" in window) {
    var railLinks = document.querySelectorAll(".rail-link[data-sec]");
    var obs = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          var id = entry.target.id;
          railLinks.forEach(function (a) { a.classList.toggle("active", a.getAttribute("data-sec") === id); });
        }
      });
    }, { rootMargin: "-18% 0px -68% 0px", threshold: 0.01 });
    document.querySelectorAll("section[id]").forEach(function (sec) { obs.observe(sec); });
  }

  renderTable();
})();
"""


def render_run_over_run_html(bundle: Mapping[str, Any]) -> str:
    """Render Artifact #2 (Run-over-Run Trajectory & Regression Diff) as a self-contained HTML string."""
    model = _normalize_bundle(bundle)
    verdict = _evaluate_verdict_and_gates(model)
    prim = model["primary"]

    # Trim client-side JSON payload to only the fields needed by the interactive workbench & export.
    client_payload = {
        "primary_id": model["primary_id"],
        "prev_id": model["prev_id"],
        "anchor_id": model["anchor_id"],
        "run_order": model["run_order"],
        "target_short": model["target_short"],
        "extracted_at": model["extracted_at"],
        "runs": [
            {
                "run_id": r["run_id"],
                "short": r["short"],
                "role": r["role"],
                "run_status": r["run_status"],
                "is_live": r["is_live"],
                "profile": r["profile"],
                "model_short": r["model_short"],
                "wall_clock_s": r["wall_clock_s"],
                "jobs_completed": r["jobs_completed"],
                "jobs_total": r["jobs_total"],
                "total_gaps": r["total_gaps"],
                "llm_calls": r["llm_calls"],
                "llm_timeouts": r["llm_timeouts"],
                "combined_confirmed": r["combined_confirmed"],
            }
            for r in model["runs"]
        ],
        "job_rows": model["job_rows"],
    }

    title_txt = f"AppSec Review · Run-over-Run Trajectory & Regression Diff · {prim['run_id']}"

    parts = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{esc(title_txt)}</title>",
        f"<style>{_CSS}</style>",
        "</head>",
        "<body>",
        '<div class="app-shell">',
        _render_rail(model, verdict),
        '<main class="doc-main">',
        _render_hero(model, verdict),
        _render_charts(model),
        _render_gates_and_milestones(model, verdict),
        _render_verdict_grid(verdict),
        _render_changelog(model),
        _render_quantified_ledger(model),
        _render_security_yield(model),
        _render_job_workbench(model),
        _render_custody_and_drawers(model),
        "</main>",
        "</div>",
        f"<script>window.__ROR_DATA__={_safe_json_script(client_payload)};</script>",
        f"<script>{_JS}</script>",
        "</body>",
        "</html>",
        "",
    ]
    return "\n".join(parts)
