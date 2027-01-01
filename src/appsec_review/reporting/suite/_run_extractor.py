"""Strictly read-only multi-run, telemetry, and developer-findings extractor for the HTML Report Suite.

Reads directly from run directories (``data/configuration/resolved.json``, ``data/telemetry/summary.json``,
``data/telemetry/trackers/*.json``, and sealed ``jobs/<job_id>/<instance>/current/`` outputs) with zero
hardcoded run IDs or machine paths and graceful degradation on partial, synthetic, or single-run layouts.
"""
from __future__ import annotations

import ast
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import difflib
import json
from pathlib import Path
import re
from typing import Any

from appsec_review.reporting.revision_display import run_revision
from appsec_review.reporting.suite._common import (
    connect_sqlite_ro,
    discover_peer_runs,
    iter_jsonl_ro,
    read_json_ro,
)
from appsec_review.review.secret_redaction import (
    redact_address_passwords,
    redact_arguments_for_people,
    redact_diff_for_people,
    redact_source_for_display,
)
from appsec_review.review.verifier_facts import objection_words
from appsec_review.review.verifier_models import DISAGREES
from appsec_review.storage import repository_root_of_run

_MAX_INMEMORY_LOG_BYTES = 32 * 1024 * 1024

SEV_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "unrated": 5,
}
SEV_COLORS: dict[str, str] = {
    "critical": "#B91C1C",
    "high": "#C2410C",
    "medium": "#B45309",
    "low": "#0369A1",
    "info": "#475569",
    "unrated": "#475569",
}

VAL_RANK: dict[str, int] = {
    "build_checked": 0,
    "static_checked": 1,
    "manual_validation_required": 2,
    "inconclusive": 3,
    "rejected": 4,
    "none": 5,
}
VAL_LABELS: dict[str, str] = {
    "build_checked": "Build Checked",
    "static_checked": "Static Checked",
    "manual_validation_required": "Manual Validation",
    "inconclusive": "Inconclusive",
    "rejected": "Patch Rejected",
    "none": "No Patch",
}
VAL_COLORS: dict[str, str] = {
    "build_checked": "#15803D",
    "static_checked": "#0F766E",
    "manual_validation_required": "#B45309",
    "inconclusive": "#6D28D9",
    "rejected": "#B91C1C",
    "none": "#64748B",
}

POC_LABELS: dict[str, str] = {
    "compile_verified": "Compile Verified",
    "artifact_generated": "PoC Artifact Generated",
    "compile_failed": "Compile Failed",
    "insufficient_evidence": "Insufficient Evidence",
    "policy_denied": "Policy Denied",
    "not_applicable": "Not Applicable",
    "none": "No PoC",
}
POC_COLORS: dict[str, str] = {
    "compile_verified": "#15803D",
    "artifact_generated": "#0369A1",
    "compile_failed": "#B91C1C",
    "insufficient_evidence": "#B45309",
    "policy_denied": "#6D28D9",
    "not_applicable": "#64748B",
    "none": "#94A3B8",
}

_CWE_RE = re.compile(r"CWE-\d+")
_HEX_HASH_RE = re.compile(r"\b[0-9a-fA-F]{16,64}\b")
_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_TAGGED_ID_RE = re.compile(r"\b(evrel|build-unit|chain|claim|unit|node|edge|pkg)-[A-Za-z0-9_]+\b")
_REDACTED_RE = re.compile(r"<redacted:[^>]*>", re.IGNORECASE)
_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")
_README_SOURCE_SECTION_RE = re.compile(r"\n##\s+Source\s*\n+```[\s\S]*$")

_CODE_EXTS: frozenset[str] = frozenset({
    ".cpp", ".cc", ".cxx", ".c", ".h", ".hpp", ".py", ".js", ".ts",
    ".go", ".rs", ".java", ".cs", ".rb", ".php", ".sh", ".ps1",
})

_NON_TERMINAL_STATUSES: frozenset[str] = frozenset({
    "RUNNING", "STARTED", "IN_PROGRESS", "PENDING", "QUEUED", "UNKNOWN", "",
})
_FAILED_JOB_STATUSES: frozenset[str] = frozenset({
    "FAILED", "TIMED_OUT", "TIMEOUT", "OOM_KILLED", "BLOCKED", "BLOCKED_BY_COMPILE",
})


@dataclass(frozen=True, slots=True)
class AttemptLocation:
    """Resolved read-only job instance attempt directory."""

    job_id: str
    instance: str
    attempt_name: str
    attempt_dir: Path
    sealed_current: bool
    attempt_count: int = 1
    prior_attempts: tuple[dict[str, Any], ...] = ()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso_ts(raw: Any) -> float | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        return datetime.fromisoformat(raw.strip().replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _sanitize_redacted(val: Any) -> Any:
    if isinstance(val, str):
        return _REDACTED_RE.sub("[REDACTED]", val)
    if isinstance(val, Mapping):
        return {k: _sanitize_redacted(v) for k, v in val.items()}
    if isinstance(val, list):
        return [_sanitize_redacted(x) for x in val]
    if isinstance(val, tuple):
        return tuple(_sanitize_redacted(x) for x in val)
    return val


def _cap_text(val: Any, max_chars: int = 8192) -> str:
    if val is None:
        return ""
    text = _REDACTED_RE.sub("[REDACTED]", str(val)).strip()
    if len(text) <= max_chars:
        return text
    cut = text.rfind(" ", max(0, max_chars - 240), max_chars)
    if cut <= 0:
        cut = max_chars
    return text[:cut].rstrip() + "?"


def _percentile(sorted_vals: Sequence[float], pct: float) -> float | int | None:
    if not sorted_vals:
        return None
    n = len(sorted_vals)
    if n == 1:
        v = sorted_vals[0]
        return int(v) if float(v).is_integer() else round(float(v), 2)
    idx = (pct / 100.0) * (n - 1)
    lo = int(idx)
    hi = min(lo + 1, n - 1)
    frac = idx - lo
    val = sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac
    return int(val) if float(val).is_integer() else round(val, 2)


def _dist_stats(values: Iterable[int | float]) -> dict[str, Any]:
    nums = sorted(float(v) for v in values if isinstance(v, (int, float)) and v >= 0)
    if not nums:
        return {"count": 0, "p50_ms": None, "p90_ms": None, "p95_ms": None, "max_ms": None, "sum_ms": 0}
    total = sum(nums)
    mx = nums[-1]
    return {
        "count": len(nums),
        "p50_ms": _percentile(nums, 50.0),
        "p90_ms": _percentile(nums, 90.0),
        "p95_ms": _percentile(nums, 95.0),
        "max_ms": int(mx) if mx.is_integer() else round(mx, 2),
        "sum_ms": int(total) if total.is_integer() else round(total, 2),
    }


def _normalize_gap_reason(raw: str, *, code: str = "", unit_id: str = "") -> str:
    text = " ".join(str(raw or "").strip().split())
    if not text:
        return "unspecified"
    text = _REDACTED_RE.sub("[REDACTED]", text)
    if text.strip() == "[REDACTED]":
        c_clean = str(code or "").strip()
        u_clean = str(unit_id or "").strip()
        if c_clean and u_clean and u_clean != c_clean:
            text = f"{c_clean} ({u_clean}): [REDACTED]"
        elif u_clean or c_clean:
            text = f"{u_clean or c_clean}: [REDACTED]"
    text = _UUID_RE.sub("<id>", text)
    text = _TAGGED_ID_RE.sub(r"\1-<id>", text)
    text = _HEX_HASH_RE.sub("<hash>", text)
    return text[:200]


def _extract_target_repo(target_root: str | None, resolved_cfg: Mapping[str, Any]) -> str:
    repo = ""
    tgt = resolved_cfg.get("target") if isinstance(resolved_cfg.get("target"), Mapping) else {}
    for cand in (
        tgt.get("repository"),
        tgt.get("repo"),
        tgt.get("name"),
        resolved_cfg.get("target_repository"),
        resolved_cfg.get("target_repo"),
        resolved_cfg.get("target_name"),
    ):
        if isinstance(cand, str) and cand.strip():
            repo = cand.strip()
            break
    if not repo and target_root:
        norm = str(target_root).replace("\\", "/").rstrip("/")
        parts = [p for p in norm.split("/") if p]
        repo = parts[-1] if parts else norm
    return repo or "unknown-target"


def _status_duration_s(st_map: Mapping[str, Any]) -> float | None:
    if isinstance(st_map.get("duration_ms"), (int, float)):
        return round(float(st_map["duration_ms"]) / 1000.0, 3)
    if isinstance(st_map.get("duration_s"), (int, float)):
        return round(float(st_map["duration_s"]), 3)
    if isinstance(st_map.get("duration_seconds"), (int, float)):
        return round(float(st_map["duration_seconds"]), 3)
    s_ts = _parse_iso_ts(st_map.get("started_at"))
    f_ts = _parse_iso_ts(st_map.get("completed_at") or st_map.get("finished_at"))
    if s_ts is not None and f_ts is not None and f_ts >= s_ts:
        return round(f_ts - s_ts, 3)
    return None


def _extract_dagster_dispatches(run_root: Path, run_doc: Mapping[str, Any]) -> dict[str, Any]:
    """Extract multi-dispatch Dagster history, active wall clock, and latest release SHA256."""
    attempt_intervals: list[tuple[float, float, str, str, str, str]] = []
    jobs_root = run_root / "jobs"
    if jobs_root.is_dir():
        try:
            jdirs = sorted((p for p in jobs_root.iterdir() if p.is_dir()), key=lambda p: p.name)
        except OSError:
            jdirs = []
        for jdir in jdirs:
            try:
                idirs = sorted((p for p in jdir.iterdir() if p.is_dir()), key=lambda p: p.name)
            except OSError:
                continue
            for idir in idirs:
                try:
                    atts = sorted(
                        (p for p in idir.glob("attempt_*") if p.is_dir() and not p.is_symlink()),
                        key=lambda p: p.name,
                    )
                except OSError:
                    atts = []
                if not atts and (idir / "current").is_dir():
                    atts = [(idir / "current").resolve()]
                for ap in atts:
                    st = read_json_ro(ap / "status.json")
                    if not isinstance(st, Mapping):
                        continue
                    s_iso = st.get("started_at")
                    f_iso = st.get("completed_at") or st.get("finished_at")
                    s_ts = _parse_iso_ts(s_iso)
                    f_ts = _parse_iso_ts(f_iso)
                    if s_ts is not None and f_ts is not None and f_ts >= s_ts:
                        attempt_intervals.append((s_ts, f_ts, str(s_iso), str(f_iso), jdir.name, ap.name))

    attempt_intervals.sort(key=lambda x: (x[0], x[1], x[4], x[5]))

    active_epochs: list[tuple[float, float, str, str]] = []
    for s_ts, f_ts, s_iso, f_iso, _jid, _att in attempt_intervals:
        if not active_epochs:
            active_epochs.append((s_ts, f_ts, s_iso, f_iso))
        else:
            prev_s, prev_f, prev_s_iso, prev_f_iso = active_epochs[-1]
            if s_ts <= prev_f + 120.0:
                if f_ts > prev_f:
                    active_epochs[-1] = (prev_s, f_ts, prev_s_iso, f_iso)
            else:
                active_epochs.append((s_ts, f_ts, s_iso, f_iso))

    active_dispatch_wall_s = (
        round(sum(ep_f - ep_s for ep_s, ep_f, _, _ in active_epochs), 3)
        if active_epochs
        else None
    )

    dagster_receipts: dict[str, dict[str, Any]] = {}
    orch_dir = run_root / "data" / "orchestration" / "dagster"
    if orch_dir.is_dir():
        for df in sorted(orch_dir.glob("*.json")):
            doc = read_json_ro(df)
            if not isinstance(doc, Mapping):
                continue
            orch = doc.get("orchestrator") if isinstance(doc.get("orchestrator"), Mapping) else {}
            did = str(orch.get("run_id") or doc.get("dagster_run_id") or df.stem).strip()
            if not did:
                continue
            try:
                mtime = df.stat().st_mtime
            except OSError:
                mtime = 0.0
            dagster_receipts[did] = {
                "dagster_run_id": did,
                "status": str(doc.get("completion_status") or doc.get("status") or "UNKNOWN").strip().upper(),
                "mtime": mtime,
            }

    graphs_by_did: dict[str, dict[str, Any]] = {}
    max_graph_jobs: set[str] = set()
    graphs_dir = run_root / "data" / "configuration" / "graphs"
    if graphs_dir.is_dir():
        for gf in sorted(graphs_dir.glob("*.json")):
            gdoc = read_json_ro(gf)
            if not isinstance(gdoc, Mapping):
                continue
            gjobs_raw = gdoc.get("jobs")
            gjobs = dict(gjobs_raw) if isinstance(gjobs_raw, Mapping) else {}
            if len(gjobs) > len(max_graph_jobs):
                max_graph_jobs = set(gjobs.keys())
            did = str(gdoc.get("dagster_run_id") or "").strip()
            if did:
                root_jobs = sorted(j for j, ups in gjobs.items() if isinstance(ups, list) and not ups)
                graphs_by_did[did] = {
                    "jobs": set(gjobs.keys()),
                    "root_jobs": root_jobs,
                    "source_sha256": str(gdoc.get("source_sha256") or "").strip() or None,
                }

    reexec_docs: list[Mapping[str, Any]] = []
    reexec_dir = run_root / "data" / "recovery" / "reexecutions"
    if reexec_dir.is_dir():
        for rf in sorted(reexec_dir.glob("*.json")):
            rdoc = read_json_ro(rf)
            if isinstance(rdoc, Mapping):
                reexec_docs.append(rdoc)

    reexec_docs.sort(key=lambda d: (int(d.get("retained_step_count") or 0), str(d.get("sha256") or "")))
    root_run_id: str | None = None
    latest_release_sha256: str | None = None
    reexec_by_release: dict[str, Mapping[str, Any]] = {}
    for rdoc in reexec_docs:
        rr = str(rdoc.get("root_run_id") or "").strip()
        if rr and root_run_id is None:
            root_run_id = rr
        rel = str(rdoc.get("release_sha256") or "").strip()
        if rel:
            latest_release_sha256 = rel
            reexec_by_release[rel] = rdoc

    monitor_did: str | None = None
    if isinstance(run_doc.get("dagster_run_id"), str) and run_doc["dagster_run_id"].strip():
        monitor_did = run_doc["dagster_run_id"].strip()
    if monitor_did is None:
        mon_dir = run_root / "data" / "telemetry" / "monitor"
        if mon_dir.is_dir():
            for mf in sorted(mon_dir.glob("*.json"), reverse=True)[:4]:
                mdoc = read_json_ro(mf)
                if isinstance(mdoc, Mapping):
                    cand = mdoc.get("dagster_run_id") or (
                        mdoc.get("dispatch", {}).get("dagster_run_id")
                        if isinstance(mdoc.get("dispatch"), Mapping)
                        else None
                    )
                    if isinstance(cand, str) and cand.strip() and cand.strip() != "-":
                        monitor_did = cand.strip()
                        break

    all_dids = set(dagster_receipts.keys()) | set(graphs_by_did.keys())
    if not all_dids and monitor_did:
        all_dids.add(monitor_did)

    dispatch_meta: list[dict[str, Any]] = []
    for did in all_dids:
        rcpt = dagster_receipts.get(did) or {}
        ginfo = graphs_by_did.get(did) or {}
        g_jobs: set[str] = ginfo.get("jobs") or set()
        g_src = ginfo.get("source_sha256")
        from_job: str | None = None
        order_hint = (1, float(rcpt.get("mtime") or 0.0), -len(g_jobs), did)
        if root_run_id and did == root_run_id:
            from_job = None
            order_hint = (0, 0.0, -len(g_jobs), did)
        elif g_src and g_src in reexec_by_release:
            rx = reexec_by_release[g_src]
            from_job = str(rx.get("from_job") or "").strip() or None
            idx = reexec_docs.index(rx) + 1
            order_hint = (idx, float(rcpt.get("mtime") or 0.0), -len(g_jobs), did)
        elif g_jobs and max_graph_jobs and len(g_jobs) < len(max_graph_jobs):
            rjobs = ginfo.get("root_jobs") or []
            if len(rjobs) == 1:
                from_job = rjobs[0]
        elif len(all_dids) == 1:
            from_job = None
            order_hint = (0, 0.0, -len(g_jobs), did)

        dispatch_meta.append(
            {
                "dagster_run_id": did,
                "status": str(rcpt.get("status") or ("RUNNING" if not rcpt else "UNKNOWN")),
                "from_job": from_job,
                "graph_jobs": g_jobs,
                "_order_hint": order_hint,
            }
        )

    dispatch_meta.sort(key=lambda d: d["_order_hint"])

    dispatches: list[dict[str, Any]] = []
    for idx, dm in enumerate(dispatch_meta):
        s_iso: str | None = None
        f_iso: str | None = None
        dur_s: float | None = None
        if len(dispatch_meta) == len(active_epochs):
            ep_s, ep_f, s_iso, f_iso = active_epochs[idx]
            dur_s = round(ep_f - ep_s, 3)
        else:
            fj = dm.get("from_job")
            g_jobs = dm.get("graph_jobs") or set()
            scoped = [iv for iv in attempt_intervals if (not g_jobs or iv[4] in g_jobs)]
            if fj:
                fj_atts = [iv for iv in attempt_intervals if iv[4] == fj]
                if fj_atts:
                    pick = fj_atts[min(idx, len(fj_atts) - 1)]
                    win_start = pick[0]
                    later = [o[0] for o in fj_atts if o[0] > win_start + 1.0]
                    win_end = min(later) if later else float("inf")
                    scoped = [iv for iv in scoped if iv[0] >= win_start - 5.0 and iv[1] <= win_end]
            if scoped:
                ep_s = min(iv[0] for iv in scoped)
                ep_f = max(iv[1] for iv in scoped)
                s_iso = min(scoped, key=lambda iv: iv[0])[2]
                f_iso = max(scoped, key=lambda iv: iv[1])[3]
                dur_s = round(ep_f - ep_s, 3)
            elif idx < len(active_epochs):
                ep_s, ep_f, s_iso, f_iso = active_epochs[idx]
                dur_s = round(ep_f - ep_s, 3)

        dispatches.append(
            {
                "dagster_run_id": dm["dagster_run_id"],
                "status": dm["status"],
                "from_job": dm["from_job"],
                "started_at": s_iso,
                "completed_at": f_iso,
                "duration_s": dur_s,
            }
        )

    dispatches.sort(key=lambda d: (_parse_iso_ts(d.get("started_at")) or float("inf"), d["dagster_run_id"]))
    if root_run_id is None:
        root_run_id = dispatches[0]["dagster_run_id"] if dispatches else monitor_did
    latest_did = dispatches[-1]["dagster_run_id"] if dispatches else monitor_did

    return {
        "dagster_run_id": latest_did,
        "root_dagster_run_id": root_run_id,
        "dagster_dispatches": dispatches,
        "active_dispatch_wall_s": active_dispatch_wall_s,
        "latest_release_sha256": latest_release_sha256,
        "max_graph_jobs": max_graph_jobs,
    }


def _extract_resolved_config_facts(
    run_root: Path,
    resolved_cfg: Mapping[str, Any],
    run_doc: Mapping[str, Any],
) -> dict[str, Any]:
    raw_prof = (
        resolved_cfg.get("configuration_profile")
        if isinstance(resolved_cfg.get("configuration_profile"), Mapping)
        else resolved_cfg.get("profile")
    )
    prof = raw_prof if isinstance(raw_prof, Mapping) else {}
    profile_name: str | None = None
    if isinstance(prof.get("name"), str) and prof["name"].strip():
        profile_name = prof["name"].strip()
    elif isinstance(resolved_cfg.get("profile"), str) and resolved_cfg["profile"].strip():
        profile_name = resolved_cfg["profile"].strip()
    elif isinstance(run_doc.get("profile"), str) and run_doc["profile"].strip():
        profile_name = run_doc["profile"].strip()

    tgt = resolved_cfg.get("target") if isinstance(resolved_cfg.get("target"), Mapping) else {}
    rp = resolved_cfg.get("review_policy") if isinstance(resolved_cfg.get("review_policy"), Mapping) else {}
    target_root: str | None = None
    for cand in (
        tgt.get("root"),
        tgt.get("path"),
        tgt.get("target_root"),
        resolved_cfg.get("target_root"),
        rp.get("target_root"),
        run_doc.get("target_root"),
    ):
        if isinstance(cand, str) and cand.strip():
            target_root = cand.strip()
            break

    revision = run_revision(run_root, run_doc=run_doc, config=resolved_cfg)

    manifest_doc = read_json_ro(run_root / "data" / "configuration" / "manifest.json")
    manifest_map = manifest_doc if isinstance(manifest_doc, Mapping) else {}

    source_sha256: str | None = None
    for cand in (
        manifest_map.get("source_sha256"),
        run_doc.get("source_sha256"),
        run_doc.get("implementation_sha256"),
        resolved_cfg.get("source_sha256"),
    ):
        if isinstance(cand, str) and cand.strip():
            source_sha256 = cand.strip()
            break
    if source_sha256 is None:
        rel_doc = read_json_ro(run_root / "data" / "provenance" / "implementation-release.json")
        if not isinstance(rel_doc, Mapping):
            rel_doc = read_json_ro(run_root / "data" / "configuration" / "implementation-release.json")
        if isinstance(rel_doc, Mapping):
            for k in ("source_sha256", "sha256", "tree_sha256"):
                v = rel_doc.get(k)
                if isinstance(v, str) and v.strip():
                    source_sha256 = v.strip()
                    break

    jobs_cfg = resolved_cfg.get("jobs") if isinstance(resolved_cfg.get("jobs"), Mapping) else {}
    model_pairs: set[tuple[str, str]] = set()
    job_concurrency_knobs: dict[str, dict[str, Any]] = {}

    for jid, jdoc in sorted(jobs_cfg.items()):
        if not isinstance(jdoc, Mapping):
            continue
        settings = jdoc.get("settings")
        if not isinstance(settings, Mapping):
            continue
        single_m = settings.get("model")
        if isinstance(single_m, Mapping) and single_m.get("model"):
            model_pairs.add((str(single_m.get("model")), str(single_m.get("provider") or "unknown")))
        models_map = settings.get("models")
        if isinstance(models_map, Mapping):
            for mdoc in models_map.values():
                if isinstance(mdoc, Mapping) and mdoc.get("model"):
                    model_pairs.add((str(mdoc.get("model")), str(mdoc.get("provider") or "unknown")))
        knobs: dict[str, Any] = {}
        for k, v in settings.items():
            if any(
                tok in k.lower()
                for tok in ("worker", "concurren", "parallel", "thread", "team", "agent", "pool", "slot", "batch")
            ):
                if isinstance(v, (int, float, bool, str)):
                    knobs[k] = v
                elif isinstance(v, Mapping):
                    sub = {sk: sv for sk, sv in v.items() if isinstance(sv, (int, float, bool, str))}
                    if sub:
                        knobs[k] = sub
        if knobs:
            job_concurrency_knobs[str(jid)] = knobs

    configured_models = [
        {"model": m, "provider": p}
        for m, p in sorted(model_pairs, key=lambda item: (item[0], item[1]))
    ]

    orch = resolved_cfg.get("orchestration") if isinstance(resolved_cfg.get("orchestration"), Mapping) else {}
    dagster_cfg = orch.get("dagster") if isinstance(orch.get("dagster"), Mapping) else {}
    dagster_knobs: dict[str, Any] = {}
    if isinstance(dagster_cfg, Mapping):
        for k in ("max_concurrent", "pools", "run_coordinator", "step_concurrency", "tag_concurrency_limits"):
            if k in dagster_cfg:
                dagster_knobs[k] = dagster_cfg[k]

    dispatch_info = _extract_dagster_dispatches(run_root, run_doc)
    created_at = (
        str(run_doc["created_at"]).strip()
        if isinstance(run_doc.get("created_at"), str) and run_doc["created_at"].strip()
        else None
    )

    return {
        "run_id": str(run_doc.get("run_id") or resolved_cfg.get("run_id") or run_root.name),
        "dagster_run_id": dispatch_info["dagster_run_id"],
        "root_dagster_run_id": dispatch_info["root_dagster_run_id"],
        "dagster_dispatches": dispatch_info["dagster_dispatches"],
        "active_dispatch_wall_s": dispatch_info["active_dispatch_wall_s"],
        "latest_release_sha256": dispatch_info["latest_release_sha256"],
        "max_graph_jobs": dispatch_info["max_graph_jobs"],
        "profile": profile_name,
        "target_root": target_root,
        "target_sha": revision.fingerprint,
        "revision_fields": revision.report_fields(),
        "source_sha256": source_sha256,
        "created_at": created_at,
        "configured_models": configured_models,
        "worker_pool_config": {
            "dagster": dagster_knobs,
            "job_concurrency_knobs": job_concurrency_knobs,
        },
    }


def _scan_job_attempts(run_root: Path, *, include_inflight: bool = False) -> list[AttemptLocation]:
    jobs_root = run_root / "jobs"
    if not jobs_root.is_dir():
        return []
    found: list[AttemptLocation] = []
    try:
        job_dirs = sorted((p for p in jobs_root.iterdir() if p.is_dir()), key=lambda p: p.name)
    except OSError:
        return []
    for jdir in job_dirs:
        try:
            inst_dirs = sorted((p for p in jdir.iterdir() if p.is_dir()), key=lambda p: p.name)
        except OSError:
            continue
        for idir in inst_dirs:
            try:
                all_attempts = sorted(
                    (p for p in idir.glob("attempt_*") if p.is_dir() and not p.is_symlink()),
                    key=lambda p: p.name,
                )
            except OSError:
                all_attempts = []
            cur = idir / "current"
            chosen: Path | None = None
            sealed_current = False
            if cur.exists() and cur.is_dir():
                try:
                    chosen = cur.resolve()
                except OSError:
                    chosen = cur
                sealed_current = True
            elif include_inflight and all_attempts:
                chosen = all_attempts[-1]
                sealed_current = False
            if chosen is None:
                continue

            prior_records: list[dict[str, Any]] = []
            for ap in all_attempts:
                try:
                    is_same = ap.resolve() == chosen.resolve()
                except OSError:
                    is_same = ap.name == chosen.name
                if is_same or ap.name == chosen.name:
                    continue
                ast_doc = read_json_ro(ap / "status.json")
                ast_map = ast_doc if isinstance(ast_doc, Mapping) else {}
                a_term = str(ast_map.get("terminal_status") or ast_map.get("status") or "UNKNOWN").strip().upper()
                a_dur = _status_duration_s(ast_map)
                a_gaps = ast_map.get("gap_count")
                if not isinstance(a_gaps, int):
                    a_gaps = sum(1 for _ in iter_jsonl_ro(ap / "gaps.jsonl"))
                prior_records.append(
                    {
                        "attempt_id": str(ast_map.get("attempt_id") or ap.name),
                        "terminal_status": a_term,
                        "duration_s": a_dur,
                        "gap_count": int(a_gaps or 0),
                        "error": _sanitize_redacted(ast_map.get("error")),
                    }
                )

            found.append(
                AttemptLocation(
                    job_id=jdir.name,
                    instance=idir.name,
                    attempt_name=chosen.name,
                    attempt_dir=chosen,
                    sealed_current=sealed_current,
                    attempt_count=max(1, len(all_attempts)),
                    prior_attempts=tuple(prior_records),
                )
            )
    return found


def _load_summary_doc(run_root: Path, provenance_notes: list[str]) -> tuple[dict[str, Any], str]:
    summary_path = run_root / "data" / "telemetry" / "summary.json"
    doc = read_json_ro(summary_path)
    if isinstance(doc, Mapping):
        return dict(doc), "summary.json"

    log_path = run_root / "data" / "logs" / "pipeline.jsonl"
    try:
        if log_path.is_file() and not log_path.is_symlink() and log_path.stat().st_size <= _MAX_INMEMORY_LOG_BYTES:
            from appsec_review.observability.telemetry import aggregate_run_metrics

            agg = aggregate_run_metrics(run_root)
            if isinstance(agg, Mapping):
                provenance_notes.append(
                    "data/telemetry/summary.json was absent; metrics were aggregated in-memory from data/logs/pipeline.jsonl."
                )
                return dict(agg), "pipeline.jsonl:in_memory"
    except Exception:
        pass

    provenance_notes.append(
        "data/telemetry/summary.json was absent or unreadable; metrics fall back to sealed job status/gap records."
    )
    return {}, "filesystem_scan"


_TRACKER_LEAF_REPORT_JOBS: frozenset[str] = frozenset({
    "job_final_report_publication",
    "job_detailed_finding_report",
    "job_threat_model_report",
    "job_openvex_export",
})


def _are_on_disk_trackers_stale(
    run_root: Path,
    sast_doc: Any,
    hunt_doc: Any,
    ver_doc: Any,
    sum_doc: Any,
) -> bool:
    """Return True when a real pipeline run has stale/legacy on-disk tracker JSONs."""
    jobs_dir = run_root / "jobs"
    has_real_pipeline_jobs = (
        (jobs_dir / "job_inference_security_review").is_dir()
        and (
            (jobs_dir / "job_review_prioritization").is_dir()
            or (jobs_dir / "job_evidence_collection").is_dir()
        )
    )
    if not has_real_pipeline_jobs:
        return False

    if not (isinstance(sast_doc, Mapping) and isinstance(hunt_doc, Mapping) and isinstance(sum_doc, Mapping)):
        return True

    for doc, list_key in (
        (sast_doc, "findings"),
        (hunt_doc, "vulnerabilities"),
        (ver_doc, "leads"),
    ):
        if not isinstance(doc, Mapping):
            continue
        rows = doc.get(list_key)
        if isinstance(rows, list) and rows and isinstance(rows[0], Mapping):
            if "remediation" not in rows[0] or "poc_detail" not in rows[0]:
                return True

    lanes = hunt_doc.get("lanes")
    if isinstance(lanes, Mapping):
        isr_lane = lanes.get("isr_blind_hunt")
        if isinstance(isr_lane, Mapping):
            if int(isr_lane.get("claims_proposed") or 0) > 0 and "settled_tickets_total" in isr_lane:
                if int(isr_lane.get("settled_tickets_total") or 0) == 0:
                    return True

    obs_ts = _parse_iso_ts(sum_doc.get("observed_at"))
    if obs_ts is None:
        return True

    max_upstream_ts: float | None = None
    try:
        for jdir in jobs_dir.iterdir():
            if not jdir.is_dir() or jdir.name in _TRACKER_LEAF_REPORT_JOBS:
                continue
            for idir in jdir.iterdir():
                if not idir.is_dir():
                    continue
                cur = idir / "current"
                if not cur.exists():
                    continue
                st_doc = read_json_ro(cur / "status.json")
                if isinstance(st_doc, Mapping):
                    c_ts = _parse_iso_ts(st_doc.get("completed_at") or st_doc.get("finished_at"))
                    if c_ts is not None and (max_upstream_ts is None or c_ts > max_upstream_ts):
                        max_upstream_ts = c_ts
    except OSError:
        pass

    if max_upstream_ts is not None and obs_ts + 1e-6 < max_upstream_ts:
        return True

    return False


def _load_trackers_ro(
    run_root: Path,
    *,
    include_inflight: bool = False,
    repository_root: Path | None = None,
    provenance_notes: list[str] | None = None,
) -> tuple[dict[str, Any], str | None]:
    tdir = run_root / "data" / "telemetry" / "trackers"
    sast_doc = read_json_ro(tdir / "critical-sast-tracker.json")
    hunt_doc = read_json_ro(tdir / "hunt-and-blind-vulns-tracker.json")
    ver_doc = read_json_ro(tdir / "verifier-leads-tracker.json")
    sum_path = tdir / "tracker-summary.json"
    sum_doc = read_json_ro(sum_path)

    has_on_disk = any(isinstance(d, Mapping) and bool(d) for d in (sast_doc, hunt_doc, ver_doc, sum_doc))
    on_disk_bundle = {
        "critical_sast": dict(sast_doc) if isinstance(sast_doc, Mapping) else {},
        "hunt_and_blind": dict(hunt_doc) if isinstance(hunt_doc, Mapping) else {},
        "verifier_leads": dict(ver_doc) if isinstance(ver_doc, Mapping) else {},
        "summary": dict(sum_doc) if isinstance(sum_doc, Mapping) else {},
    }
    on_disk_source = str(sum_path if isinstance(sum_doc, Mapping) else tdir)

    is_stale = (
        _are_on_disk_trackers_stale(run_root, sast_doc, hunt_doc, ver_doc, sum_doc)
        if has_on_disk
        else False
    )

    if has_on_disk and not is_stale:
        return on_disk_bundle, on_disk_source

    if (run_root / "jobs").is_dir():
        try:
            from appsec_review.reporting.live_issue_trackers import render_issue_tracker_artifacts

            rendered = render_issue_tracker_artifacts(
                run_root,
                include_inflight=include_inflight,
                repository_root=repository_root,
            )
            files = rendered.get("files") if isinstance(rendered, Mapping) else {}
            parsed: dict[str, dict[str, Any]] = {}
            for key, fname in (
                ("critical_sast", "critical-sast-tracker.json"),
                ("hunt_and_blind", "hunt-and-blind-vulns-tracker.json"),
                ("verifier_leads", "verifier-leads-tracker.json"),
                ("summary", "tracker-summary.json"),
            ):
                raw_bytes = files.get(fname) if isinstance(files, Mapping) else None
                if isinstance(raw_bytes, (bytes, bytearray)):
                    try:
                        obj = json.loads(raw_bytes.decode("utf-8"))
                        if isinstance(obj, Mapping):
                            parsed[key] = dict(obj)
                            continue
                    except (UnicodeDecodeError, ValueError):
                        pass
                parsed[key] = {}
            if not parsed["summary"] and isinstance(rendered, Mapping) and isinstance(rendered.get("summary"), Mapping):
                parsed["summary"] = dict(rendered["summary"])
            has_rendered_trackers = any(
                bool(parsed.get(k)) for k in ("critical_sast", "hunt_and_blind", "verifier_leads")
            )
            if has_rendered_trackers or (not has_on_disk and any(parsed.values())):
                if provenance_notes is not None:
                    if is_stale:
                        provenance_notes.append(
                            "On-disk tracker JSONs were stale/legacy; re-rendered live issue trackers in-memory (read-only)."
                        )
                    else:
                        provenance_notes.append(
                            "Pre-written tracker JSONs were absent; rendered live issue trackers in-memory (read-only)."
                        )
                return parsed, "in_memory:render_issue_tracker_artifacts"
        except Exception:
            pass

    if has_on_disk:
        return on_disk_bundle, on_disk_source

    return ({"critical_sast": {}, "hunt_and_blind": {}, "verifier_leads": {}, "summary": {}}, None)


def _aggregate_invocations(
    invocations: Sequence[Mapping[str, Any]],
    *,
    include_by_job: bool = False,
    include_models_used: bool = False,
) -> dict[str, Any]:
    statuses: Counter[str] = Counter()
    error_classes: Counter[str] = Counter()
    failure_categories: Counter[str] = Counter()
    failure_codes: Counter[str] = Counter()
    retry_reasons: Counter[str] = Counter()
    served_model_counts: Counter[str] = Counter()
    by_job_calls: Counter[str] = Counter()
    retry_by_job: Counter[str] = Counter()
    models_used: Counter[str] = Counter()

    latencies: list[float] = []
    queue_delays: list[float] = []
    cold_non_reused: list[float] = []
    cold_all: list[float] = []

    input_tokens = 0
    output_tokens = 0
    cache_read_tokens = 0
    cache_write_tokens = 0
    missing_usage_calls = 0
    retry_calls = 0
    retry_count_sum = 0
    reused_true = 0
    reused_false = 0
    reused_null = 0
    invalid_output_calls = 0

    for row in invocations:
        raw_st = str(row.get("terminal_status") or row.get("status") or "UNKNOWN").strip().upper()
        if raw_st in ("SUCCESS", "OK"):
            raw_st = "SUCCEEDED"
        elif raw_st == "TIMEOUT":
            raw_st = "TIMED_OUT"
        statuses[raw_st] += 1

        rc = row.get("retry_count")
        rc_int = int(rc) if isinstance(rc, int) and rc > 0 else 0
        if rc_int > 0:
            retry_calls += 1
            retry_count_sum += rc_int
            jid = str(row.get("job_id") or "")
            if jid:
                retry_by_job[jid] += 1

        rr = row.get("retry_reason")
        if isinstance(rr, str) and rr.strip():
            retry_reasons[rr.strip()] += 1
        elif isinstance(rr, Sequence) and not isinstance(rr, (str, bytes)):
            for item in rr:
                if isinstance(item, str) and item.strip():
                    retry_reasons[item.strip()] += 1

        ec = row.get("error_class")
        ec_s = ec.strip() if isinstance(ec, str) else ""
        if ec_s:
            error_classes[ec_s] += 1
        fc = row.get("failure_category")
        fc_s = fc.strip() if isinstance(fc, str) else ""
        if fc_s:
            failure_categories[fc_s] += 1
        fcode = row.get("failure_code")
        fcode_s = fcode.strip() if isinstance(fcode, str) else ""
        if fcode_s:
            failure_codes[fcode_s] += 1

        if (
            fc_s.lower() == "schema"
            or ec_s == "ModelOutputError"
            or "schema" in fcode_s.lower()
            or "invalid" in fcode_s.lower()
        ):
            invalid_output_calls += 1

        in_t = row.get("input_tokens")
        out_t = row.get("output_tokens")
        cr_t = row.get("cache_tokens") if row.get("cache_tokens") is not None else row.get("cache_read_tokens")
        cw_t = row.get("cache_write_tokens")

        if isinstance(in_t, int) and in_t >= 0:
            input_tokens += in_t
        if isinstance(out_t, int) and out_t >= 0:
            output_tokens += out_t
        if isinstance(cr_t, int) and cr_t >= 0:
            cache_read_tokens += cr_t
        if isinstance(cw_t, int) and cw_t >= 0:
            cache_write_tokens += cw_t
        if row.get("usage_unavailable_reason") or (in_t is None and out_t is None):
            missing_usage_calls += 1

        lat = row.get("call_latency_ms")
        if not isinstance(lat, (int, float)):
            lat = row.get("duration_ms")
        if isinstance(lat, (int, float)) and lat >= 0:
            latencies.append(float(lat))

        qd = row.get("queue_delay_ms")
        if isinstance(qd, (int, float)) and qd >= 0:
            queue_delays.append(float(qd))

        reused = row.get("client_reused")
        cold_ms = row.get("client_cold_start_ms")
        if reused is True:
            reused_true += 1
            cold_all.append(float(cold_ms) if isinstance(cold_ms, (int, float)) and cold_ms >= 0 else 0.0)
        elif reused is False:
            reused_false += 1
            if isinstance(cold_ms, (int, float)) and cold_ms >= 0:
                cold_non_reused.append(float(cold_ms))
                cold_all.append(float(cold_ms))
        else:
            reused_null += 1

        sm = row.get("served_model") or row.get("model")
        if isinstance(sm, str) and sm.strip():
            served_model_counts[sm.strip()] += 1
            models_used[sm.strip()] += 1

        jid = str(row.get("job_id") or "")
        if jid:
            by_job_calls[jid] += 1

    measured_reuse = reused_true + reused_false
    reuse_rate_pct = round(100.0 * reused_true / measured_reuse, 2) if measured_reuse > 0 else None
    cache_of_input = round(100.0 * cache_read_tokens / input_tokens, 2) if input_tokens > 0 else None
    cache_of_total = (
        round(100.0 * cache_read_tokens / (input_tokens + cache_read_tokens), 2)
        if (input_tokens + cache_read_tokens) > 0
        else None
    )

    out: dict[str, Any] = {
        "calls_total": len(invocations),
        "total_calls": len(invocations),
        "statuses": dict(statuses),
        "succeeded": statuses.get("SUCCEEDED", 0),
        "failed": statuses.get("FAILED", 0),
        "timed_out": statuses.get("TIMED_OUT", 0),
        "retry_calls": retry_calls,
        "retry_count_sum": retry_count_sum,
        "invalid_output_calls": invalid_output_calls,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "total_tokens": input_tokens + output_tokens,
        "cache_read_tokens": cache_read_tokens,
        "cache_write_tokens": cache_write_tokens,
        "missing_usage_calls": missing_usage_calls,
        "usage_is_lower_bound": missing_usage_calls > 0,
        "cache_hit_rate_of_input_pct": cache_of_input,
        "cache_hit_rate_of_input_plus_cache_pct": cache_of_total,
        "latency": _dist_stats(latencies),
        "queue_delay": _dist_stats(queue_delays),
        "error_classes": dict(error_classes),
        "failure_categories": dict(failure_categories),
        "failure_codes": dict(failure_codes),
        "retry_reasons": dict(retry_reasons),
        "warm_client_reuse": {
            "reused_true": reused_true,
            "reused_false": reused_false,
            "reused_null": reused_null,
            "reuse_rate_pct": reuse_rate_pct,
            "cold_start_non_reused_ms": _dist_stats(cold_non_reused),
            "cold_start_all_measured_ms": _dist_stats(cold_all),
        },
    }
    if include_by_job:
        out["served_model_counts"] = dict(served_model_counts)
        out["by_job_calls"] = dict(by_job_calls)
        out["retry_calls_with_retry_gt_0_by_job"] = dict(retry_by_job)
    if include_models_used:
        out["models_used"] = dict(models_used)
    return out


def _load_dag_dependencies(
    job_ids: Iterable[str],
    *,
    run_root: Path | None = None,
) -> dict[str, set[str]]:
    present = set(job_ids)
    deps: dict[str, set[str]] = {jid: set() for jid in present}
    if not present:
        return deps
    loaded_edges = 0
    try:
        from appsec_review.orchestration.topology import wave1_dependencies
        from appsec_review.runtime.registry import builtin_registry

        registered = set(builtin_registry().ids()) | set(present)
        raw_deps = wave1_dependencies(registered) or {}
        for jid in present:
            upstream = raw_deps.get(jid)
            if upstream:
                filtered = {u for u in upstream if u in present and u != jid}
                deps[jid] = filtered
                loaded_edges += len(filtered)
    except Exception:
        pass

    if loaded_edges == 0 and run_root is not None:
        graphs_dir = run_root / "data" / "configuration" / "graphs"
        if graphs_dir.is_dir():
            best_jobs: Mapping[str, Any] = {}
            for gf in sorted(graphs_dir.glob("*.json")):
                gdoc = read_json_ro(gf)
                if isinstance(gdoc, Mapping) and isinstance(gdoc.get("jobs"), Mapping):
                    if len(gdoc["jobs"]) > len(best_jobs):
                        best_jobs = gdoc["jobs"]
            for jid in present:
                ups = best_jobs.get(jid)
                if isinstance(ups, Sequence) and not isinstance(ups, (str, bytes)):
                    deps[jid] = {str(u) for u in ups if str(u) in present and str(u) != jid}
    return deps


def _compute_critical_path(
    job_durations: Mapping[str, float],
    *,
    run_root: Path | None = None,
) -> tuple[list[str], float, int]:
    if not job_durations:
        return [], 0.0, 0
    deps = _load_dag_dependencies(job_durations.keys(), run_root=run_root)
    edges_count = sum(len(v) for v in deps.values())

    in_deg = {j: len(deps.get(j, set())) for j in job_durations}
    children: dict[str, list[str]] = defaultdict(list)
    for j, ups in deps.items():
        for u in ups:
            children[u].append(j)

    queue = sorted(j for j, d in in_deg.items() if d == 0)
    topo: list[str] = []
    while queue:
        cur = queue.pop(0)
        topo.append(cur)
        for nxt in sorted(children.get(cur, [])):
            in_deg[nxt] -= 1
            if in_deg[nxt] == 0:
                queue.append(nxt)
    if len(topo) < len(job_durations):
        seen = set(topo)
        topo.extend(sorted(j for j in job_durations if j not in seen))

    best_time: dict[str, float] = {}
    prev_node: dict[str, str | None] = {}
    for j in topo:
        dur = max(0.0, float(job_durations[j]))
        best_u: str | None = None
        best_u_t = 0.0
        for u in deps.get(j, set()):
            ut = best_time.get(u, 0.0)
            if ut > best_u_t:
                best_u_t = ut
                best_u = u
        best_time[j] = best_u_t + dur
        prev_node[j] = best_u

    end_job = max(best_time.keys(), key=lambda j: (best_time[j], j))
    path: list[str] = []
    cursor: str | None = end_job
    guard: set[str] = set()
    while cursor is not None and cursor not in guard:
        guard.add(cursor)
        path.append(cursor)
        cursor = prev_node.get(cursor)
    path.reverse()
    return path, round(best_time[end_job], 3), edges_count


def _compute_parallelization(
    jobs_list: Sequence[Mapping[str, Any]],
    wall_clock_s: float | None,
    summed_concurrent_task_ms: int | float | None,
    llm_stats: Mapping[str, Any],
    *,
    active_dispatch_wall_s: float | None = None,
    inter_dispatch_idle_s: float | None = None,
    run_root: Path | None = None,
) -> dict[str, Any]:
    by_jid: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for j in jobs_list:
        jid = str(j.get("job_id") or "")
        if jid:
            by_jid[jid].append(j)

    measured_rows: list[Mapping[str, Any]] = []
    for _jid, jrows in by_jid.items():
        if len(jrows) <= 1:
            measured_rows.extend(jrows)
            continue
        def_rows = [r for r in jrows if str(r.get("instance") or "") == "default"]
        unit_rows = [r for r in jrows if str(r.get("instance") or "") != "default"]
        if def_rows and unit_rows:
            def_iv = (def_rows[0].get("started_at"), def_rows[0].get("finished_at"))
            if all((u.get("started_at"), u.get("finished_at")) == def_iv for u in unit_rows):
                measured_rows.extend(def_rows)
            else:
                measured_rows.extend(unit_rows)
        else:
            measured_rows.extend(jrows)

    intervals: list[tuple[float, float]] = []
    first_iso: str | None = None
    first_ts: float | None = None
    last_iso: str | None = None
    last_ts: float | None = None
    sum_dur = 0.0
    job_max_dur: dict[str, float] = {}

    for j in measured_rows:
        dur = j.get("duration_s")
        if isinstance(dur, (int, float)) and dur >= 0:
            sum_dur += float(dur)
            jid = str(j.get("job_id") or "")
            if jid:
                job_max_dur[jid] = max(job_max_dur.get(jid, 0.0), float(dur))
        st_iso = j.get("started_at")
        fn_iso = j.get("finished_at")
        s_ts = _parse_iso_ts(st_iso)
        f_ts = _parse_iso_ts(fn_iso)
        if s_ts is not None:
            if first_ts is None or s_ts < first_ts:
                first_ts = s_ts
                first_iso = str(st_iso)
        if f_ts is not None:
            if last_ts is None or f_ts > last_ts:
                last_ts = f_ts
                last_iso = str(fn_iso)
        if s_ts is not None and f_ts is not None and f_ts >= s_ts:
            intervals.append((s_ts, f_ts))

    job_span_s: float | None = None
    if first_ts is not None and last_ts is not None and last_ts >= first_ts:
        job_span_s = round(last_ts - first_ts, 3)

    effective_wall_s = wall_clock_s if (isinstance(wall_clock_s, (int, float)) and wall_clock_s > 0) else job_span_s

    if active_dispatch_wall_s is None and intervals:
        merged_ivs: list[list[float]] = []
        for s_ts, f_ts in sorted(intervals):
            if not merged_ivs or s_ts > merged_ivs[-1][1] + 120.0:
                merged_ivs.append([s_ts, f_ts])
            elif f_ts > merged_ivs[-1][1]:
                merged_ivs[-1][1] = f_ts
        active_dispatch_wall_s = round(sum(iv[1] - iv[0] for iv in merged_ivs), 3)

    if inter_dispatch_idle_s is None and effective_wall_s is not None and active_dispatch_wall_s is not None:
        inter_dispatch_idle_s = round(max(0.0, float(effective_wall_s) - float(active_dispatch_wall_s)), 3)

    calendar_parallelism_factor = (
        round(sum_dur / effective_wall_s, 3)
        if (effective_wall_s is not None and effective_wall_s > 0 and sum_dur > 0)
        else None
    )
    use_active = (
        isinstance(inter_dispatch_idle_s, (int, float))
        and inter_dispatch_idle_s > 900.0
        and isinstance(active_dispatch_wall_s, (int, float))
        and active_dispatch_wall_s > 0
    )
    denom_wall_s = float(active_dispatch_wall_s) if use_active and active_dispatch_wall_s else effective_wall_s
    parallelism_factor = (
        round(sum_dur / denom_wall_s, 3)
        if (denom_wall_s is not None and denom_wall_s > 0 and sum_dur > 0)
        else calendar_parallelism_factor
    )

    events: list[tuple[float, int]] = []
    for s_ts, f_ts in intervals:
        events.append((s_ts, 1))
        events.append((f_ts, -1))
    events.sort(key=lambda e: (e[0], e[1]))

    cur_active = 0
    max_concurrent = 0
    weighted_area = 0.0
    prev_t: float | None = None
    for t, delta in events:
        if prev_t is not None and t > prev_t and cur_active > 0:
            weighted_area += cur_active * (t - prev_t)
        cur_active += delta
        if cur_active > max_concurrent:
            max_concurrent = cur_active
        prev_t = t

    avg_denom = float(active_dispatch_wall_s) if (use_active and active_dispatch_wall_s) else job_span_s
    time_weighted_avg = (
        round(weighted_area / avg_denom, 3) if (avg_denom is not None and avg_denom > 0) else None
    )

    summed_task_s = (
        round(float(summed_concurrent_task_ms) / 1000.0, 3)
        if isinstance(summed_concurrent_task_ms, (int, float))
        else None
    )
    lat_sum_ms = (llm_stats.get("latency") or {}).get("sum_ms") if isinstance(llm_stats, Mapping) else None
    summed_llm_s = round(float(lat_sum_ms) / 1000.0, 3) if isinstance(lat_sum_ms, (int, float)) else 0.0
    conc_disp_ms = llm_stats.get("concurrent_dispatch_wall_ms") if isinstance(llm_stats, Mapping) else None
    conc_disp_s = (
        round(float(conc_disp_ms) / 1000.0, 3) if isinstance(conc_disp_ms, (int, float)) and conc_disp_ms > 0 else None
    )
    eff_llm_conc = (
        round(summed_llm_s / conc_disp_s, 2)
        if (conc_disp_s is not None and conc_disp_s > 0 and summed_llm_s > 0)
        else (
            round(summed_llm_s / denom_wall_s, 2)
            if (denom_wall_s is not None and denom_wall_s > 0 and summed_llm_s > 0)
            else None
        )
    )

    crit_jobs, crit_secs, dag_edges_count = _compute_critical_path(job_max_dur, run_root=run_root)

    return {
        "intervals_measured": len(intervals),
        "first_job_started_at": first_iso,
        "last_job_finished_at": last_iso,
        "job_span_s": job_span_s,
        "sum_job_durations_s": round(sum_dur, 3),
        "wall_clock_s": round(effective_wall_s, 3) if effective_wall_s is not None else None,
        "active_dispatch_wall_s": round(active_dispatch_wall_s, 3) if active_dispatch_wall_s is not None else None,
        "inter_dispatch_idle_s": round(inter_dispatch_idle_s, 3) if inter_dispatch_idle_s is not None else None,
        "parallelism_factor": parallelism_factor,
        "calendar_parallelism_factor": calendar_parallelism_factor,
        "max_concurrent_job_instances": max_concurrent,
        "time_weighted_avg_concurrency": time_weighted_avg,
        "summed_concurrent_task_s": summed_task_s,
        "concurrent_llm_dispatch_wall_s": conc_disp_s,
        "summed_llm_call_latency_s": summed_llm_s,
        "effective_llm_concurrency": eff_llm_conc,
        "critical_path_jobs": crit_jobs,
        "critical_path_seconds": crit_secs,
        "dag_edges_count": dag_edges_count,
    }


def _build_resource_spans_summary(summary_doc: Mapping[str, Any]) -> tuple[dict[str, Any], Counter[str]]:
    raw_spans = summary_doc.get("resource_spans")
    spans = [s for s in raw_spans if isinstance(s, Mapping)] if isinstance(raw_spans, list) else []

    by_job_acc: dict[str, dict[str, Any]] = {}
    counts_by_job: Counter[str] = Counter()
    top_rows: list[dict[str, Any]] = []

    for sp in spans:
        jid = str(sp.get("job_id") or "unknown")
        counts_by_job[jid] += 1
        dur_ms = float(sp.get("duration_ms") or 0.0)
        res = sp.get("resources") if isinstance(sp.get("resources"), Mapping) else {}
        phases = sp.get("phases") if isinstance(sp.get("phases"), Mapping) else {}

        t_cpu = float(res.get("thread_cpu_seconds") or 0.0)
        t_off = float(res.get("thread_off_cpu_seconds") or max(0.0, dur_ms / 1000.0 - t_cpu))
        l_read = int(res.get("logical_read_bytes") or 0)
        l_write = int(res.get("logical_write_bytes") or 0)
        p_read = int(res.get("physical_read_bytes") or 0)
        p_write = int(res.get("physical_write_bytes") or 0)
        v_ctx = int(res.get("voluntary_ctx_switches") or 0)
        iv_ctx = int(res.get("involuntary_ctx_switches") or 0)
        maj_flt = int(res.get("major_page_faults") or 0)

        fsync_cnt = 0
        lock_max = 0.0
        for pname, pval in phases.items():
            if not isinstance(pval, Mapping):
                continue
            if "fsync" in str(pname).lower():
                fsync_cnt += int(pval.get("count") or 1)
            if "lock" in str(pname).lower():
                lm = pval.get("max_ms") or pval.get("duration_ms") or 0.0
                if isinstance(lm, (int, float)):
                    lock_max = max(lock_max, float(lm))

        slot = by_job_acc.setdefault(
            jid,
            {
                "span_count": 0,
                "max_duration_ms": 0.0,
                "max_thread_cpu_s": 0.0,
                "max_logical_read_bytes": 0,
                "max_physical_read_bytes": 0,
                "fsync_phase_count": 0,
                "lock_wait_max_ms": 0.0,
            },
        )
        slot["span_count"] += 1
        slot["max_duration_ms"] = round(max(slot["max_duration_ms"], dur_ms), 2)
        slot["max_thread_cpu_s"] = round(max(slot["max_thread_cpu_s"], t_cpu), 3)
        slot["max_logical_read_bytes"] = max(slot["max_logical_read_bytes"], l_read)
        slot["max_physical_read_bytes"] = max(slot["max_physical_read_bytes"], p_read)
        slot["fsync_phase_count"] += fsync_cnt
        slot["lock_wait_max_ms"] = round(max(slot["lock_wait_max_ms"], lock_max), 2)

        top_rows.append(
            {
                "job_id": jid,
                "stage": str(sp.get("stage") or ""),
                "duration_ms": round(dur_ms, 2),
                "thread_cpu_seconds": round(t_cpu, 3),
                "thread_off_cpu_seconds": round(t_off, 3),
                "logical_read_bytes": l_read,
                "logical_write_bytes": l_write,
                "physical_read_bytes": p_read,
                "physical_write_bytes": p_write,
                "voluntary_ctx_switches": v_ctx,
                "involuntary_ctx_switches": iv_ctx,
                "major_page_faults": maj_flt,
            }
        )

    top_rows.sort(key=lambda r: (-float(r["duration_ms"]), r["job_id"], r["stage"]))
    return (
        {
            "count": len(spans),
            "resource_totals_unavailable_reason": summary_doc.get("resource_totals_unavailable_reason"),
            "peak_rss_unavailable_reason": summary_doc.get("peak_rss_unavailable_reason"),
            "by_job": dict(sorted(by_job_acc.items())),
            "top_15_spans_by_duration": top_rows[:15],
        },
        counts_by_job,
    )


def _build_resource_admissions_summary(summary_doc: Mapping[str, Any]) -> tuple[dict[str, Any], Counter[str]]:
    raw_adm = summary_doc.get("resource_admissions")
    by_job: Counter[str] = Counter()
    if isinstance(raw_adm, Mapping):
        return (
            {
                "count": int(raw_adm.get("count") or 0),
                "by_stage": dict(raw_adm.get("by_stage") or {}) if isinstance(raw_adm.get("by_stage"), Mapping) else {},
                "queue_delay": (
                    dict(raw_adm["queue_delay"])
                    if isinstance(raw_adm.get("queue_delay"), Mapping)
                    else _dist_stats([])
                ),
                "max_reserved_cpu": raw_adm.get("max_reserved_cpu"),
                "max_reserved_memory_mb": raw_adm.get("max_reserved_memory_mb"),
            },
            by_job,
        )

    admissions = [a for a in raw_adm if isinstance(a, Mapping)] if isinstance(raw_adm, list) else []
    by_stage: Counter[str] = Counter()
    q_delays: list[float] = []
    max_cpu: float | None = None
    max_mem: float | None = None
    for row in admissions:
        jid = str(row.get("job_id") or "")
        if jid:
            by_job[jid] += 1
        st = str(row.get("stage") or jid or "unknown")
        by_stage[st] += 1
        qd = row.get("queue_delay_ms")
        if isinstance(qd, (int, float)) and qd >= 0:
            q_delays.append(float(qd))
        rcpu = row.get("reserved_cpu")
        if isinstance(rcpu, (int, float)):
            max_cpu = float(rcpu) if max_cpu is None else max(max_cpu, float(rcpu))
        rmem = row.get("reserved_memory_mb")
        if isinstance(rmem, (int, float)):
            max_mem = float(rmem) if max_mem is None else max(max_mem, float(rmem))

    return (
        {
            "count": len(admissions),
            "by_stage": dict(by_stage),
            "queue_delay": _dist_stats(q_delays),
            "max_reserved_cpu": max_cpu,
            "max_reserved_memory_mb": max_mem,
        },
        by_job,
    )


def _extract_club_coordination_metrics(run_root: Path, *, include_inflight: bool = False) -> dict[str, Any] | None:
    """Read sealed (or inflight) Independent Review Club accounting & area turnarounds if present."""
    club_dir = run_root / "jobs" / "job_independent_review_club" / "default"
    if not club_dir.is_dir():
        return None
    attempt_dir: Path | None = None
    cur = club_dir / "current"
    if cur.exists() and cur.is_dir():
        attempt_dir = cur.resolve()
    elif include_inflight:
        attempts = sorted((p for p in club_dir.glob("attempt_*") if p.is_dir() and not p.is_symlink()), key=lambda p: p.name)
        if attempts:
            attempt_dir = attempts[-1]
    if attempt_dir is None:
        return None
    acct_dir = attempt_dir / "out" / "club_accounting_and_metrics"
    if not acct_dir.is_dir():
        return None
    accounting = read_json_ro(acct_dir / "accounting.json") or read_json_ro(acct_dir / "metrics.json")
    turnarounds = read_json_ro(acct_dir / "area-turnarounds.json") or read_json_ro(acct_dir / "area_turnarounds.json")
    if accounting is None and turnarounds is None:
        for jf in sorted(acct_dir.glob("*.json"))[:4]:
            doc = read_json_ro(jf)
            if isinstance(doc, Mapping) and accounting is None:
                accounting = doc
    if accounting is None and turnarounds is None:
        return None
    return {
        "accounting": accounting if isinstance(accounting, Mapping) else {},
        "area_turnarounds": turnarounds if isinstance(turnarounds, (Mapping, list)) else {},
    }


def _build_failover_analysis(invocations: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Compute generic primary-vs-secondary/failover model distribution (preserving neon/hydrogen keys when present)."""
    by_model: Counter[str] = Counter()
    neon_calls = 0
    hydrogen_calls = 0
    hydrogen_retry_calls = 0
    hydrogen_first_attempt = 0
    hydrogen_by_job: Counter[str] = Counter()
    hydrogen_by_retry_reason: Counter[str] = Counter()

    for row in invocations:
        model = str(row.get("served_model") or row.get("model") or "unknown").strip()
        by_model[model] += 1
        ml = model.lower()
        rc = row.get("retry_count")
        is_retry = isinstance(rc, int) and rc > 0
        if "neon" in ml:
            neon_calls += 1
        elif "hydrogen" in ml:
            hydrogen_calls += 1
            if is_retry:
                hydrogen_retry_calls += 1
                rr = row.get("retry_reason")
                if isinstance(rr, str) and rr.strip():
                    hydrogen_by_retry_reason[rr.strip()] += 1
            else:
                hydrogen_first_attempt += 1
            jid = str(row.get("job_id") or "")
            if jid:
                hydrogen_by_job[jid] += 1

    total = len(invocations)
    hydrogen_share = round(100.0 * hydrogen_calls / total, 1) if total > 0 else 0.0
    return {
        "neon_calls": neon_calls,
        "hydrogen_calls": hydrogen_calls,
        "hydrogen_share_pct": hydrogen_share,
        "hydrogen_retry_calls": hydrogen_retry_calls,
        "hydrogen_first_attempt_calls": hydrogen_first_attempt,
        "hydrogen_by_job": dict(hydrogen_by_job),
        "hydrogen_by_retry_reason": dict(hydrogen_by_retry_reason),
        "model_call_shares": {
            m: round(100.0 * c / total, 1) if total > 0 else 0.0
            for m, c in by_model.most_common()
        },
    }


def _tracker_status_counts(indiv_doc: Mapping[str, Any], ts_entry: Mapping[str, Any]) -> dict[str, int]:
    for src_c in (indiv_doc.get("counts"), ts_entry.get("counts")):
        if isinstance(src_c, Mapping) and src_c:
            return {str(k): int(v) for k, v in src_c.items() if isinstance(v, (int, float))}
    indiv_sum = indiv_doc.get("summary") if isinstance(indiv_doc.get("summary"), Mapping) else {}
    out: dict[str, int] = {}
    for k in ("real_issue", "not_an_issue", "undetermined", "unclear"):
        if isinstance(indiv_sum.get(k), int):
            out[k] = int(indiv_sum[k])
        elif isinstance(ts_entry.get(k), int):
            out[k] = int(ts_entry[k])
    return out


def _enrich_retrieval_queries(raw_rq: Mapping[str, Any] | None) -> dict[str, Any]:
    if not isinstance(raw_rq, Mapping) or not raw_rq:
        return {}
    rq = dict(raw_rq)
    total_q = rq.get("total_queries")
    if not isinstance(total_q, int):
        total_q = int(rq.get("count") or 0)
    rq["total_queries"] = total_q

    sh_hits = rq.get("snapshot_cache_hits")
    sh_miss = rq.get("snapshot_cache_misses")
    if isinstance(sh_hits, (int, float)) and isinstance(sh_miss, (int, float)) and (sh_hits + sh_miss) > 0:
        rq["snapshot_hit_rate_pct"] = round(100.0 * float(sh_hits) / float(sh_hits + sh_miss), 2)
    else:
        rq.setdefault("snapshot_hit_rate_pct", None)

    cand = rq.get("shards_candidate")
    opened = rq.get("shards_opened")
    if isinstance(cand, (int, float)) and cand > 0 and isinstance(opened, (int, float)):
        rq["shard_pruning_pct"] = round(100.0 * (1.0 - float(opened) / float(cand)), 2)
    else:
        rq.setdefault("shard_pruning_pct", None)

    r_hits = rq.get("route_hits")
    r_look = rq.get("route_lookups")
    if isinstance(r_look, (int, float)) and r_look > 0 and isinstance(r_hits, (int, float)):
        rq["route_table_hit_rate_pct"] = round(100.0 * float(r_hits) / float(r_look), 2)
    else:
        rq.setdefault("route_table_hit_rate_pct", None)
    return rq


def _extract_findings_summary_from_trackers_and_jobs(
    run_root: Path,
    trackers: Mapping[str, Any],
    summary_doc: Mapping[str, Any],
    *,
    include_inflight: bool = False,
) -> dict[str, Any]:
    t_sum = trackers.get("summary") if isinstance(trackers.get("summary"), Mapping) else {}
    t_tracks = t_sum.get("trackers") if isinstance(t_sum.get("trackers"), Mapping) else t_sum
    sast_t = trackers.get("critical_sast") if isinstance(trackers.get("critical_sast"), Mapping) else {}
    hunt_t = trackers.get("hunt_and_blind") if isinstance(trackers.get("hunt_and_blind"), Mapping) else {}
    ver_t = trackers.get("verifier_leads") if isinstance(trackers.get("verifier_leads"), Mapping) else {}

    ts_sast = t_tracks.get("critical_sast") if isinstance(t_tracks.get("critical_sast"), Mapping) else {}
    ts_hb = (
        t_tracks.get("hunt_and_blind")
        if isinstance(t_tracks.get("hunt_and_blind"), Mapping)
        else (
            t_tracks.get("hunt_and_blind_combined")
            if isinstance(t_tracks.get("hunt_and_blind_combined"), Mapping)
            else {}
        )
    )
    ts_ver = t_tracks.get("verifier_leads") if isinstance(t_tracks.get("verifier_leads"), Mapping) else {}

    triage = summary_doc.get("triage_reduction") if isinstance(summary_doc.get("triage_reduction"), Mapping) else {}
    sast_alert_sum = triage.get("sast_alert_summary") if isinstance(triage.get("sast_alert_summary"), Mapping) else {}
    leads_doc = triage.get("leads") if isinstance(triage.get("leads"), Mapping) else {}

    leads_collected = leads_doc.get("collected")
    non_lead_obs = leads_doc.get("non_lead_observations")
    eligible_total = sast_alert_sum.get("eligible_total")

    raw_sast = sast_alert_sum.get("raw_observations")
    if raw_sast is None:
        raw_sast = sast_alert_sum.get("total_raw_alerts")
    if raw_sast is None and isinstance(leads_collected, int):
        raw_sast = leads_collected + (int(non_lead_obs) if isinstance(non_lead_obs, int) else 0)

    in_scope = eligible_total
    if in_scope is None:
        in_scope = leads_doc.get("in_scope") or leads_doc.get("total_in_scope") or leads_collected
    triaged_admitted = leads_doc.get("admitted") if leads_doc.get("admitted") is not None else leads_doc.get("triaged_admitted")

    sast_counts = _tracker_status_counts(sast_t, ts_sast)
    hunt_counts = _tracker_status_counts(hunt_t, ts_hb)
    ver_counts = _tracker_status_counts(ver_t, ts_ver)

    hunt_rows = hunt_t.get("vulnerabilities") if isinstance(hunt_t.get("vulnerabilities"), list) else []
    blind_only_real = 0
    sast_corr_real = 0
    both_real = 0
    dedup_blind_cids: set[str] = set()
    real_issue_cids: set[str] = set()
    confirmed_cids: set[str] = set()

    for h in hunt_rows:
        if not isinstance(h, Mapping):
            continue
        cid = str(h.get("claim_id") or "").strip()
        st_l = str(h.get("status") or "").strip().lower()
        adj_l = str(h.get("adjudicated_state") or "").strip().lower()
        if st_l in ("real_issue", "confirmed"):
            if cid:
                real_issue_cids.add(cid)
            if adj_l == "confirmed" and cid:
                confirmed_cids.add(cid)
            ov = str(h.get("sast_overlap") or "").strip().lower()
            if ov == "sast_corroborated":
                sast_corr_real += 1
            else:
                blind_only_real += 1
                if cid:
                    dedup_blind_cids.add(cid)
            if h.get("club_and_hunt_both"):
                both_real += 1

    for s_row in (sast_t.get("findings") if isinstance(sast_t.get("findings"), list) else []):
        if not isinstance(s_row, Mapping):
            continue
        if str(s_row.get("status") or "").strip().lower() in ("real_issue", "confirmed"):
            for scid in (s_row.get("claim_ids") or []):
                if scid:
                    real_issue_cids.add(str(scid))

    hunt_sum = hunt_t.get("summary") if isinstance(hunt_t.get("summary"), Mapping) else {}
    for src_map in (hunt_sum, ts_hb):
        if isinstance(src_map.get("blind_only_real_issues"), int):
            blind_only_real = int(src_map["blind_only_real_issues"])
        if isinstance(src_map.get("sast_corroborated_real_issues"), int):
            sast_corr_real = int(src_map["sast_corroborated_real_issues"])
        if isinstance(src_map.get("club_and_hunt_both_real_issues"), int):
            both_real = int(src_map["club_and_hunt_both_real_issues"])

    dedup_blind_real = (
        int(hunt_sum["deduplicated_blind_real_issues"])
        if isinstance(hunt_sum.get("deduplicated_blind_real_issues"), int)
        else (
            int(ts_hb["deduplicated_blind_real_issues"])
            if isinstance(ts_hb.get("deduplicated_blind_real_issues"), int)
            else (len(dedup_blind_cids) if dedup_blind_cids else blind_only_real)
        )
    )

    isr_states: Counter[str] = Counter()
    isr_packages: set[str] = set()
    isr_claims_total = 0
    attack_chains_count = 0
    hunt_club_confirmed_icv: int | None = None
    hunt_club_supported_icv = 0
    hunt_club_promoted_count = 0
    final_report_confirmed: int | None = None

    for loc in _scan_job_attempts(run_root, include_inflight=include_inflight):
        if loc.job_id == "job_inference_security_review":
            out_dir = loc.attempt_dir / "out"
            fdir = out_dir / "scores_and_findings" / "findings"
            if fdir.is_dir():
                for fp in sorted(fdir.glob("*.json")):
                    fdoc = read_json_ro(fp)
                    if isinstance(fdoc, Mapping):
                        cid = str(fdoc.get("claim_id") or "").strip()
                        st = str(fdoc.get("state") or fdoc.get("label") or fdoc.get("adjudicated_state") or "unknown").lower()
                        isr_states[st] += 1
                        isr_claims_total += 1
                        pkg = fdoc.get("finding_package_id")
                        if isinstance(pkg, str) and pkg:
                            isr_packages.add(pkg)
                        if cid and st in ("confirmed", "supported"):
                            real_issue_cids.add(cid)
                        if cid and st == "confirmed":
                            confirmed_cids.add(cid)

            adj_doc = read_json_ro(out_dir / "review_decisions" / "adjudications.json")
            if isinstance(adj_doc, Mapping) and isinstance(adj_doc.get("adjudications"), list):
                adj_states: Counter[str] = Counter()
                for ad in adj_doc["adjudications"]:
                    if isinstance(ad, Mapping):
                        ast_l = str(ad.get("state") or "unknown").lower()
                        adj_states[ast_l] += 1
                        acid = str(ad.get("claim_id") or "").strip()
                        if acid and ast_l not in ("confirmed", "supported"):
                            real_issue_cids.discard(acid)
                if adj_states:
                    isr_claims_total = sum(adj_states.values())
                    isr_states = adj_states

            icv_dir = out_dir / "independent_club_verification"
            icv_rep = read_json_ro(icv_dir / "report.json")
            if isinstance(icv_rep, Mapping):
                cbs = icv_rep.get("claims_by_state")
                if isinstance(cbs, Mapping):
                    hunt_club_confirmed_icv = int(cbs.get("confirmed") or 0)
                    hunt_club_supported_icv = int(cbs.get("supported") or 0)
                pf_list = icv_rep.get("promoted_findings")
                if isinstance(pf_list, list):
                    hunt_club_promoted_count = max(hunt_club_promoted_count, len(pf_list))

            prom_fdir = icv_dir / "promoted" / "findings"
            if prom_fdir.is_dir():
                prom_files = sorted(prom_fdir.glob("*.json"))
                hunt_club_promoted_count = max(hunt_club_promoted_count, len(prom_files))
                for pfp in prom_files:
                    pfdoc = read_json_ro(pfp)
                    if isinstance(pfdoc, Mapping):
                        cid = str(pfdoc.get("claim_id") or "").strip()
                        pst = str(pfdoc.get("state") or pfdoc.get("label") or "").lower()
                        if cid and pst in ("confirmed", "supported"):
                            real_issue_cids.add(cid)
                        if cid and pst == "confirmed":
                            confirmed_cids.add(cid)

            ac_dir = out_dir / "attack_chains"
            if ac_dir.is_dir():
                chain_files = list(ac_dir.glob("chain-*.json"))
                if chain_files:
                    attack_chains_count += len(chain_files)
                else:
                    ac_man = read_json_ro(ac_dir / "manifest.json")
                    if isinstance(ac_man, Mapping) and isinstance(ac_man.get("accounting"), Mapping):
                        admitted_ac = ac_man["accounting"].get("admitted")
                        if isinstance(admitted_ac, int):
                            attack_chains_count += admitted_ac
            else:
                legacy_cdir = out_dir / "scores_and_findings" / "attack_chains"
                if legacy_cdir.is_dir():
                    attack_chains_count += sum(1 for _ in legacy_cdir.glob("chain-*.json"))
                else:
                    cdoc = read_json_ro(out_dir / "scores_and_findings" / "chains.json")
                    if isinstance(cdoc, list):
                        attack_chains_count += len(cdoc)
                    elif isinstance(cdoc, Mapping) and isinstance(cdoc.get("chains"), list):
                        attack_chains_count += len(cdoc["chains"])

        elif loc.job_id == "job_final_report_publication":
            fr_doc = read_json_ro(loc.attempt_dir / "out" / "final_report_publications" / "final-report.json")
            if isinstance(fr_doc, Mapping) and isinstance(fr_doc.get("findings"), list):
                final_report_confirmed = len(fr_doc["findings"])

    pocs_summary = _quick_count_job_summary(
        run_root, "job_poc_generation", "poc_generation_summary/poc-generation.json", include_inflight=include_inflight
    )
    rem_summary = (
        _quick_count_job_summary(
            run_root, "job_remediation_planning", "remediation_planning_summary/remediation-planning.json", include_inflight=include_inflight
        )
        or _quick_count_job_summary(
            run_root, "job_remediation_planning", "remediation_proposals/remediation-planning.json", include_inflight=include_inflight
        )
    )
    val_summary = _quick_count_job_summary(
        run_root, "job_remediation_validation", "remediation_validation_summary/remediation-validations.json", include_inflight=include_inflight
    )

    raw_lanes = hunt_t.get("lanes") or ts_hb.get("lanes") or t_sum.get("lanes") or {}
    lanes = dict(raw_lanes) if isinstance(raw_lanes, Mapping) else {}
    club_lane = lanes.get("independent_hunt_club") if isinstance(lanes.get("independent_hunt_club"), Mapping) else {}
    ver_sum = ver_t.get("summary") if isinstance(ver_t.get("summary"), Mapping) else {}

    hunt_props = club_lane.get("propositions_proposed")
    if hunt_props is None:
        hunt_props = ver_sum.get("propositions_proposed")
    if hunt_props is None:
        hunt_props = (
            ts_ver.get("total")
            if isinstance(ts_ver.get("total"), int)
            else (len(ver_t.get("leads") or []) if ver_t else 0)
        )

    hunt_real_issues = (
        int(club_lane["real_issue"])
        if isinstance(club_lane.get("real_issue"), int)
        else ver_counts.get("real_issue", 0)
    )
    hunt_conf = hunt_club_confirmed_icv if hunt_club_confirmed_icv is not None else hunt_real_issues
    hunt_supp = hunt_club_supported_icv

    if final_report_confirmed is not None:
        total_combined_confirmed = final_report_confirmed
    elif confirmed_cids:
        total_combined_confirmed = len(confirmed_cids)
    elif real_issue_cids:
        total_combined_confirmed = len(real_issue_cids)
    else:
        total_combined_confirmed = sast_counts.get("real_issue", 0) + hunt_counts.get("real_issue", 0)

    total_combined_real_issues = (
        len(real_issue_cids)
        if real_issue_cids
        else (len(isr_packages) + hunt_club_promoted_count or total_combined_confirmed)
    )
    total_combined_findings = max(
        len(isr_packages) + hunt_club_promoted_count,
        total_combined_real_issues,
        isr_claims_total,
    )

    sast_total = int(
        ts_sast.get("total")
        or (sast_t.get("summary") or {}).get("total_findings")
        or sast_t.get("total")
        or len(sast_t.get("findings") or [])
    )
    hunt_total = int(
        ts_hb.get("total")
        or hunt_sum.get("total_rows")
        or hunt_t.get("total")
        or len(hunt_rows)
    )
    ver_total = int(
        ts_ver.get("total")
        or ver_sum.get("total_leads")
        or ver_t.get("total")
        or len(ver_t.get("leads") or [])
    )

    return {
        "raw_sast_observations": raw_sast,
        "leads_collected": leads_collected,
        "non_lead_observations": non_lead_obs,
        "sast_eligible_total": eligible_total,
        "in_scope_leads": in_scope,
        "triaged_admitted": triaged_admitted,
        "isr_claims_total": isr_claims_total,
        "isr_confirmed": isr_states.get("confirmed", 0),
        "isr_supported": isr_states.get("supported", 0),
        "isr_finding_packages": len(isr_packages),
        "hunt_club_propositions": hunt_props,
        "hunt_club_confirmed": hunt_conf,
        "hunt_club_supported": hunt_supp,
        "hunt_club_real_issues": hunt_real_issues,
        "hunt_club_promoted": hunt_club_promoted_count,
        "hunt_club_promoted_unique": hunt_club_promoted_count if hunt_club_promoted_count > 0 else blind_only_real,
        "final_report_confirmed": final_report_confirmed,
        "total_combined_findings": total_combined_findings,
        "total_combined_confirmed": total_combined_confirmed,
        "total_combined_real_issues": total_combined_real_issues,
        "deduplicated_blind_real_issues": dedup_blind_real,
        "blind_only_real_issues": blind_only_real,
        "sast_corroborated_real_issues": sast_corr_real,
        "club_and_hunt_both_real_issues": both_real,
        "pocs": pocs_summary,
        "remediations": rem_summary,
        "remediation_validations": val_summary,
        "attack_chains": attack_chains_count,
        "isr_claims_by_state": dict(isr_states),
        "hunt_club_overlapping_with_lanes": sast_corr_real,
        "tracker_critical_sast": {"total": sast_total, "counts": sast_counts},
        "tracker_hunt_and_blind": {"total": hunt_total, "counts": hunt_counts},
        "tracker_verifier_leads": {"total": ver_total, "counts": ver_counts},
    }


def _quick_count_job_summary(
    run_root: Path,
    job_id: str,
    rel_out_path: str,
    *,
    include_inflight: bool = False,
) -> dict[str, Any]:
    jroot = run_root / "jobs" / job_id / "default"
    if not jroot.is_dir():
        return {}
    attempt: Path | None = None
    cur = jroot / "current"
    if cur.exists() and cur.is_dir():
        attempt = cur.resolve()
    elif include_inflight:
        atts = sorted((p for p in jroot.glob("attempt_*") if p.is_dir() and not p.is_symlink()), key=lambda p: p.name)
        if atts:
            attempt = atts[-1]
    if attempt is None:
        return {}
    doc = read_json_ro(attempt / "out" / rel_out_path)
    if not isinstance(doc, Mapping):
        return {}
    out: dict[str, Any] = {}
    for k in ("total", "counts", "by_status", "statuses", "execution_policy"):
        if k in doc:
            out[k] = doc[k]

    counts = doc.get("counts")
    if isinstance(counts, Mapping):
        if isinstance(counts.get("by_status"), Mapping) and "by_status" not in out:
            out["by_status"] = dict(counts["by_status"])
        if "total" not in out:
            if isinstance(counts.get("total"), int):
                out["total"] = int(counts["total"])
            elif isinstance(counts.get("candidates"), int):
                out["total"] = int(counts["candidates"])
            elif isinstance(out.get("by_status"), Mapping):
                out["total"] = sum(int(v) for v in out["by_status"].values() if isinstance(v, (int, float)))
        if isinstance(counts.get("omitted"), int):
            out["omitted"] = int(counts["omitted"])

    if "omitted" not in out and isinstance(doc.get("omitted_claims"), list):
        out["omitted"] = len(doc["omitted_claims"])

    for list_key in ("outcomes", "items", "candidates", "proposals", "validations"):
        rows = doc.get(list_key)
        if isinstance(rows, list):
            if "total" not in out:
                out["total"] = len(rows)
            if "by_status" not in out:
                c = Counter(
                    str(r.get("status") or r.get("validation_status") or "unknown")
                    for r in rows
                    if isinstance(r, Mapping)
                )
                out["by_status"] = dict(c)
            break
    return out


def extract_single_run(
    run_root: Path,
    *,
    include_inflight: bool = False,
    repository_root: Path | None = None,
) -> dict[str, Any]:
    """Extract all telemetry, timeline, model/lane, resource, and gap structures for a single run."""
    root = Path(run_root).resolve()
    observed_at = _utc_now_iso()
    provenance_notes: list[str] = []

    resolved_cfg = read_json_ro(root / "data" / "configuration" / "resolved.json")
    if not isinstance(resolved_cfg, Mapping):
        resolved_cfg = {}
        provenance_notes.append("data/configuration/resolved.json was missing or unreadable.")
    run_doc = read_json_ro(root / "run.json")
    if not isinstance(run_doc, Mapping):
        run_doc = {}

    cfg_facts = _extract_resolved_config_facts(root, resolved_cfg, run_doc)
    run_id = cfg_facts["run_id"]

    summary_doc, summary_source = _load_summary_doc(root, provenance_notes)
    trackers, tracker_source = _load_trackers_ro(
        root,
        include_inflight=include_inflight,
        repository_root=repository_root,
        provenance_notes=provenance_notes,
    )

    raw_invs = summary_doc.get("model_invocations")
    invocations: list[Mapping[str, Any]] = (
        [r for r in raw_invs if isinstance(r, Mapping)] if isinstance(raw_invs, list) else []
    )
    invs_by_job: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    invs_by_model: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for inv in invocations:
        jid = str(inv.get("job_id") or "")
        if jid:
            invs_by_job[jid].append(inv)
        mname = str(inv.get("served_model") or inv.get("model") or "unknown").strip() or "unknown"
        invs_by_model[mname].append(inv)

    cyber_dir = root / "data" / "logs" / "cyber-filter-rejections"
    cyber_files = 0
    if cyber_dir.is_dir():
        try:
            cyber_files = sum(1 for p in cyber_dir.iterdir() if p.is_file() and p.suffix == ".json")
        except OSError:
            cyber_files = 0
    ev_counts = summary_doc.get("event_counts") if isinstance(summary_doc.get("event_counts"), Mapping) else {}
    cyber_events = ev_counts.get("MODEL_CYBER_FILTER_REJECTED")
    cyber_rejections = max(cyber_events if isinstance(cyber_events, int) else 0, cyber_files)

    global_llm = _aggregate_invocations(invocations, include_by_job=False, include_models_used=False)
    global_llm["concurrent_dispatch_wall_ms"] = (
        summary_doc.get("concurrent_llm_dispatch_wall_ms")
        or summary_doc.get("summed_concurrent_task_ms")
    )
    global_llm["cyber_filter_rejections"] = cyber_rejections
    global_llm["response_remediation"] = {
        "started": int(ev_counts.get("LLM_RESPONSE_REMEDIATION_STARTED") or 0),
        "succeeded": int(ev_counts.get("LLM_RESPONSE_REMEDIATION_SUCCEEDED") or 0),
        "exhausted": int(ev_counts.get("LLM_RESPONSE_REMEDIATION_EXHAUSTED") or 0),
        "input_shape_remediated": int(ev_counts.get("LLM_INPUT_SHAPE_REMEDIATED") or 0),
    }

    spans_summary, spans_by_job_count = _build_resource_spans_summary(summary_doc)
    admissions_summary, admissions_by_job_count = _build_resource_admissions_summary(summary_doc)

    fam_spans_ms = (
        summary_doc.get("job_family_wall_span_ms")
        if isinstance(summary_doc.get("job_family_wall_span_ms"), Mapping)
        else {}
    )

    attempts = _scan_job_attempts(root, include_inflight=include_inflight)
    instances_by_job: dict[str, list[str]] = defaultdict(list)
    for loc in attempts:
        instances_by_job[loc.job_id].append(loc.instance)
    primary_llm_instance_by_job: dict[str, str] = {
        jid: ("default" if "default" in insts else sorted(insts)[0])
        for jid, insts in instances_by_job.items()
        if insts
    }

    jobs_list: list[dict[str, Any]] = []
    fs_status_counts: Counter[str] = Counter()
    statuses_by_job: dict[str, dict[str, str]] = defaultdict(dict)
    retried_job_ids: set[str] = set()
    all_gap_codes: Counter[str] = Counter()
    all_gap_reasons: Counter[str] = Counter()
    total_gaps = 0
    retryable_gaps = 0
    job_gaps_map: dict[str, int] = {}
    affected_jobs_ranked: list[dict[str, Any]] = []
    job_dirs_seen: set[str] = set()

    for loc in attempts:
        job_dirs_seen.add(loc.job_id)
        if loc.attempt_count > 1:
            retried_job_ids.add(loc.job_id)
        st_doc = read_json_ro(loc.attempt_dir / "status.json")
        st_map = st_doc if isinstance(st_doc, Mapping) else {}

        term_status = str(
            st_map.get("terminal_status") or st_map.get("status") or ("RUNNING" if not loc.sealed_current else "SUCCEEDED")
        ).strip().upper()
        fs_status_counts[term_status] += 1
        statuses_by_job[loc.job_id][loc.instance] = term_status

        started_at = st_map.get("started_at")
        finished_at = st_map.get("completed_at") or st_map.get("finished_at")
        dur_s = _status_duration_s(st_map)

        j_gap_codes: Counter[str] = Counter()
        j_gap_reasons: Counter[str] = Counter()
        j_gap_count = 0
        j_retryable = 0
        gaps_path = loc.attempt_dir / "gaps.jsonl"
        for grecord in iter_jsonl_ro(gaps_path):
            j_gap_count += 1
            code = str(grecord.get("code") or grecord.get("gap_code") or grecord.get("category") or "producer_reported_gap")
            unit_id = str(grecord.get("unit_id") or "")
            j_gap_codes[code] += 1
            all_gap_codes[code] += 1
            reason_raw = str(grecord.get("message") or grecord.get("reason") or grecord.get("detail") or code)
            norm_r = _normalize_gap_reason(reason_raw, code=code, unit_id=unit_id)
            j_gap_reasons[norm_r] += 1
            all_gap_reasons[norm_r] += 1
            if grecord.get("retryable") is True:
                j_retryable += 1

        st_gap_cnt = st_map.get("gap_count")
        if j_gap_count == 0 and isinstance(st_gap_cnt, int) and st_gap_cnt > 0:
            j_gap_count = st_gap_cnt
        st_retry_cnt = st_map.get("retryable_gap_count")
        if j_retryable == 0 and isinstance(st_retry_cnt, int) and st_retry_cnt > 0:
            j_retryable = st_retry_cnt

        total_gaps += j_gap_count
        retryable_gaps += j_retryable
        if j_gap_count > 0:
            job_gaps_map[loc.job_id] = job_gaps_map.get(loc.job_id, 0) + j_gap_count
            affected_jobs_ranked.append(
                {
                    "job_id": loc.job_id,
                    "instance": loc.instance,
                    "terminal_status": term_status,
                    "gap_count": j_gap_count,
                    "retryable_gap_count": j_retryable,
                    "top_gap_reasons": dict(j_gap_reasons.most_common(10)),
                }
            )

        is_unit_instance = loc.instance != "default"
        is_primary_llm_inst = loc.instance == primary_llm_instance_by_job.get(loc.job_id, "default")
        j_invs = invs_by_job.get(loc.job_id) or []
        if is_primary_llm_inst and j_invs:
            j_llm = _aggregate_invocations(j_invs, include_by_job=False, include_models_used=True)
            llm_shared = False
        else:
            j_llm = None
            llm_shared = bool(j_invs) and not is_primary_llm_inst

        fam_ms = fam_spans_ms.get(loc.job_id)
        fam_s = round(float(fam_ms) / 1000.0, 3) if isinstance(fam_ms, (int, float)) else None

        jobs_list.append(
            {
                "job_id": loc.job_id,
                "instance": loc.instance,
                "is_unit_instance": is_unit_instance,
                "attempt": loc.attempt_name,
                "attempt_count": loc.attempt_count,
                "prior_attempts": list(loc.prior_attempts),
                "sealed_current": loc.sealed_current,
                "terminal_status": term_status,
                "started_at": started_at,
                "finished_at": finished_at,
                "duration_s": dur_s,
                "job_family_wall_span_s": fam_s,
                "gap_count": j_gap_count,
                "retryable_gap_count": j_retryable,
                "gap_codes": dict(j_gap_codes),
                "top_gap_reasons": dict(j_gap_reasons.most_common(10)),
                "counts": dict(st_map.get("counts")) if isinstance(st_map.get("counts"), Mapping) else {},
                "error": _sanitize_redacted(st_map.get("error")),
                "llm": j_llm,
                "llm_invocations_shared": llm_shared,
                "resource_spans_count": spans_by_job_count.get(loc.job_id, 0),
                "resource_admissions_count": admissions_by_job_count.get(loc.job_id, 0),
                "extra_telemetry": {},
            }
        )

    jobs_list.sort(key=lambda j: (_parse_iso_ts(j.get("started_at")) or float("inf"), j["job_id"], j["instance"]))
    affected_jobs_ranked.sort(key=lambda r: (-int(r["gap_count"]), r["job_id"]))

    wall_ms = summary_doc.get("wall_time_ms")
    wall_clock_s: float | None = None
    wall_clock_source = "unknown"
    if isinstance(wall_ms, (int, float)) and wall_ms > 0:
        wall_clock_s = round(float(wall_ms) / 1000.0, 3)
        wall_clock_source = f"{summary_source}:wall_time_ms"

    active_wall_s = cfg_facts.get("active_dispatch_wall_s")
    inter_idle_s: float | None = None
    if wall_clock_s is not None and isinstance(active_wall_s, (int, float)):
        inter_idle_s = round(max(0.0, float(wall_clock_s) - float(active_wall_s)), 3)

    parallelization = _compute_parallelization(
        jobs_list,
        wall_clock_s=wall_clock_s,
        summed_concurrent_task_ms=summary_doc.get("summed_concurrent_task_ms"),
        llm_stats=global_llm,
        active_dispatch_wall_s=active_wall_s,
        inter_dispatch_idle_s=inter_idle_s,
        run_root=root,
    )
    if wall_clock_s is None and parallelization["job_span_s"] is not None:
        wall_clock_s = parallelization["job_span_s"]
        wall_clock_source = "jobs_scan:first_start_to_last_finish"
        parallelization["wall_clock_s"] = wall_clock_s
    active_wall_s = parallelization.get("active_dispatch_wall_s")
    inter_idle_s = parallelization.get("inter_dispatch_idle_s")

    semantic_status_counts: Counter[str] = Counter()
    for _jid, inst_map in sorted(statuses_by_job.items()):
        if "default" in inst_map:
            sem_st = inst_map["default"]
        else:
            vals = list(inst_map.values())
            if any(v in _NON_TERMINAL_STATUSES for v in vals):
                sem_st = next(v for v in vals if v in _NON_TERMINAL_STATUSES)
            elif any(v in _FAILED_JOB_STATUSES for v in vals):
                sem_st = next(v for v in vals if v in _FAILED_JOB_STATUSES)
            elif "COMPLETED_WITH_GAPS" in vals:
                sem_st = "COMPLETED_WITH_GAPS"
            else:
                sem_st = vals[0]
        semantic_status_counts[sem_st] += 1

    comp_doc = summary_doc.get("completion") if isinstance(summary_doc.get("completion"), Mapping) else {}
    running_cnt = sum(c for st, c in semantic_status_counts.items() if st in _NON_TERMINAL_STATUSES)
    failed_cnt = sum(c for st, c in semantic_status_counts.items() if st in _FAILED_JOB_STATUSES)
    completed_cnt = len(job_dirs_seen) - running_cnt

    max_graph_jobs: set[str] = cfg_facts.get("max_graph_jobs") or set()
    if max_graph_jobs:
        configured_total = len(max_graph_jobs | job_dirs_seen)
    else:
        jobs_cfg = resolved_cfg.get("jobs") if isinstance(resolved_cfg.get("jobs"), Mapping) else {}
        if jobs_cfg:
            enabled_cfg_ids = {
                str(jid)
                for jid, jdoc in jobs_cfg.items()
                if isinstance(jdoc, Mapping)
                and jdoc.get("enabled") is not False
                and (not isinstance(jdoc.get("settings"), Mapping) or jdoc["settings"].get("enabled") is not False)
                and not isinstance(jdoc.get("schedule"), Mapping)
            }
            try:
                from appsec_review.orchestration.topology import wave1_dependencies
                from appsec_review.runtime.registry import builtin_registry

                wave1_ids = set((wave1_dependencies(set(builtin_registry().ids())) or {}).keys())
                if wave1_ids and job_dirs_seen <= wave1_ids:
                    enabled_cfg_ids &= wave1_ids
            except Exception:
                pass
            configured_total = len(enabled_cfg_ids | job_dirs_seen) if enabled_cfg_ids else len(job_dirs_seen)
        else:
            configured_total = len(job_dirs_seen)

    total_jobs = max(configured_total, len(job_dirs_seen))
    remaining_cnt = max(0, total_jobs - completed_cnt - running_cnt)
    retried_jobs_cnt = len(retried_job_ids)

    by_status_snap = dict(semantic_status_counts)
    if remaining_cnt > 0:
        by_status_snap["REMAINING"] = remaining_cnt

    explicit_status = str(comp_doc.get("status") or run_doc.get("status") or "").strip().upper()
    has_gaps_outcome = (
        semantic_status_counts.get("COMPLETED_WITH_GAPS", 0) > 0
        or fs_status_counts.get("COMPLETED_WITH_GAPS", 0) > 0
        or total_gaps > 0
    )
    if running_cnt > 0:
        run_status = "RUNNING"
    elif failed_cnt > 0:
        run_status = explicit_status if explicit_status in _FAILED_JOB_STATUSES else "FAILED"
    elif completed_cnt > 0 and remaining_cnt == 0:
        if has_gaps_outcome:
            run_status = "COMPLETED_WITH_GAPS"
        elif explicit_status and explicit_status not in _NON_TERMINAL_STATUSES:
            run_status = explicit_status
        else:
            run_status = "SUCCEEDED"
    else:
        run_status = explicit_status or "PARTIAL"

    terminal_confirmed = run_status not in _NON_TERMINAL_STATUSES and running_cnt == 0 and (
        bool(comp_doc.get("terminal_confirmed")) or bool(summary_doc) or (completed_cnt > 0 and remaining_cnt == 0)
    )
    is_live_snapshot = not terminal_confirmed or running_cnt > 0

    findings_summary = _extract_findings_summary_from_trackers_and_jobs(
        root, trackers, summary_doc, include_inflight=include_inflight
    )

    smoke_bench = read_json_ro(root / "data" / "telemetry" / "smoke-benchmark.json")
    if not isinstance(smoke_bench, Mapping):
        smoke_bench = None

    retrieval_queries = _enrich_retrieval_queries(
        summary_doc.get("retrieval_queries") if isinstance(summary_doc.get("retrieval_queries"), Mapping) else None
    )

    section_1: dict[str, Any] = {
        "run_id": run_id,
        "dagster_run_id": cfg_facts["dagster_run_id"],
        "root_dagster_run_id": cfg_facts["root_dagster_run_id"],
        "dagster_dispatches": cfg_facts["dagster_dispatches"],
        "is_live_snapshot": is_live_snapshot,
        "observed_at": observed_at,
        "run_status": run_status,
        "terminal_confirmed": terminal_confirmed,
        "target_root": cfg_facts["target_root"],
        "target_sha": cfg_facts["target_sha"],
        **cfg_facts["revision_fields"],
        "profile": cfg_facts["profile"],
        "configured_models": cfg_facts["configured_models"],
        "source_sha256": cfg_facts["source_sha256"],
        "latest_release_sha256": cfg_facts["latest_release_sha256"],
        "created_at": cfg_facts["created_at"] or parallelization["first_job_started_at"],
        "start_timestamp": parallelization["first_job_started_at"] or cfg_facts["created_at"],
        "end_timestamp": parallelization["last_job_finished_at"],
        "wall_clock_duration_s": wall_clock_s,
        "active_dispatch_wall_s": active_wall_s,
        "inter_dispatch_idle_s": inter_idle_s,
        "wall_clock_source": wall_clock_source,
        "jobs_snapshot": {
            "accounting_complete": remaining_cnt == 0 and running_cnt == 0 and total_jobs > 0,
            "by_status": by_status_snap,
            "completed": completed_cnt,
            "remaining": remaining_cnt,
            "running": running_cnt,
            "total": total_jobs,
            "instances_total": len(jobs_list),
            "retried_jobs": retried_jobs_cnt,
        },
        "jobs_filesystem_scan": {
            "job_dirs_total": len(job_dirs_seen),
            "instances_total": len(jobs_list),
            "retried_jobs": retried_jobs_cnt,
            "by_job_status": dict(fs_status_counts),
        },
        "llm": global_llm,
        "retrieval_queries": retrieval_queries,
        "gaps": {
            "total_gaps": total_gaps,
            "retryable_gaps": retryable_gaps,
            "by_code": dict(all_gap_codes),
            "top_reasons": dict(all_gap_reasons.most_common(15)),
        },
        "findings": findings_summary,
        "smoke_benchmark_metrics": dict(smoke_bench) if smoke_bench is not None else None,
        "tracker_source_path": tracker_source,
    }

    tool_calls = dict(summary_doc["tool_calls"]) if isinstance(summary_doc.get("tool_calls"), Mapping) else {}
    codeql_totals = dict(summary_doc["codeql"]) if isinstance(summary_doc.get("codeql"), Mapping) else {}

    section_2: dict[str, Any] = {
        "parallelization": parallelization,
        "dagster_dispatches": cfg_facts["dagster_dispatches"],
        "retrieval_queries": retrieval_queries,
        "tool_calls": tool_calls,
        "codeql_totals": codeql_totals,
        "jobs": jobs_list,
    }

    section_3_models: dict[str, Any] = {
        "profile": cfg_facts["profile"],
        "models": {
            mname: _aggregate_invocations(m_invs, include_by_job=True, include_models_used=False)
            for mname, m_invs in sorted(invs_by_model.items())
        },
        "failover_analysis": {
            **_build_failover_analysis(invocations),
            "refusal_fallback": summary_doc.get("refusal_fallback")
            if isinstance(summary_doc.get("refusal_fallback"), Mapping) else {},
        },
    }

    t_sum = trackers.get("summary") if isinstance(trackers.get("summary"), Mapping) else {}
    t_tracks = t_sum.get("trackers") if isinstance(t_sum.get("trackers"), Mapping) else t_sum
    sast_t = trackers.get("critical_sast") if isinstance(trackers.get("critical_sast"), Mapping) else {}
    hunt_t = trackers.get("hunt_and_blind") if isinstance(trackers.get("hunt_and_blind"), Mapping) else {}
    ts_sast = t_tracks.get("critical_sast") if isinstance(t_tracks.get("critical_sast"), Mapping) else {}
    ts_hb = (
        t_tracks.get("hunt_and_blind")
        if isinstance(t_tracks.get("hunt_and_blind"), Mapping)
        else (
            t_tracks.get("hunt_and_blind_combined")
            if isinstance(t_tracks.get("hunt_and_blind_combined"), Mapping)
            else {}
        )
    )

    sast_sum_map = sast_t.get("summary") if isinstance(sast_t.get("summary"), Mapping) else {}
    sast_sev_counts = (
        dict(ts_sast["severity_counts"])
        if isinstance(ts_sast.get("severity_counts"), Mapping)
        else (
            dict(sast_t["severity_counts"])
            if isinstance(sast_t.get("severity_counts"), Mapping)
            else {
                k: int(sast_sum_map[k])
                for k in ("critical", "high", "medium", "low")
                if isinstance(sast_sum_map.get(k), int)
            }
        )
    )
    raw_corr_alerts = (
        ts_sast.get("raw_corroborating_alerts")
        if ts_sast.get("raw_corroborating_alerts") is not None
        else (
            sast_t.get("raw_corroborating_alerts")
            if sast_t.get("raw_corroborating_alerts") is not None
            else sast_sum_map.get("raw_corroborating_alerts")
        )
    )
    raw_lanes_s3 = hunt_t.get("lanes") or ts_hb.get("lanes") or t_sum.get("lanes") or {}

    section_3_lanes: dict[str, Any] = {
        "tracker_stage": t_sum.get("stage") or hunt_t.get("stage") or ("terminal" if terminal_confirmed else "inflight"),
        "tracker_observed_at": t_sum.get("observed_at") or hunt_t.get("observed_at") or observed_at,
        "lanes": dict(raw_lanes_s3) if isinstance(raw_lanes_s3, Mapping) else {},
        "critical_sast": {
            "total": findings_summary["tracker_critical_sast"]["total"],
            "counts": findings_summary["tracker_critical_sast"]["counts"],
            "severity_counts": sast_sev_counts,
            "raw_corroborating_alerts": raw_corr_alerts,
        },
        "hunt_and_blind_combined": {
            "total": findings_summary["tracker_hunt_and_blind"]["total"],
            "counts": findings_summary["tracker_hunt_and_blind"]["counts"],
            "blind_only_real_issues": findings_summary["blind_only_real_issues"],
            "deduplicated_blind_real_issues": findings_summary["deduplicated_blind_real_issues"],
            "sast_corroborated_real_issues": findings_summary["sast_corroborated_real_issues"],
            "club_and_hunt_both_real_issues": findings_summary["club_and_hunt_both_real_issues"],
        },
        "verifier_leads": {
            "total": findings_summary["tracker_verifier_leads"]["total"],
            "counts": findings_summary["tracker_verifier_leads"]["counts"],
        },
        "triage_reduction": (
            dict(summary_doc["triage_reduction"])
            if isinstance(summary_doc.get("triage_reduction"), Mapping)
            else {}
        ),
        "review_flow": (
            dict(summary_doc["review_flow"])
            if isinstance(summary_doc.get("review_flow"), Mapping)
            else {}
        ),
    }

    tree_sitter_cgroup = dict(summary_doc["tree_sitter"]) if isinstance(summary_doc.get("tree_sitter"), Mapping) else {}
    work_counters = dict(summary_doc["work_counters"]) if isinstance(summary_doc.get("work_counters"), Mapping) else {}
    club_metrics = _extract_club_coordination_metrics(root, include_inflight=include_inflight)

    section_4: dict[str, Any] = {
        "worker_pool_config": cfg_facts["worker_pool_config"],
        "resource_admissions": admissions_summary,
        "resource_spans": spans_summary,
        "tree_sitter_cgroup": tree_sitter_cgroup,
        "retrieval_queries": retrieval_queries,
        "work_counters": work_counters,
        "tool_calls": tool_calls,
        "club_coordination_metrics": club_metrics,
        "daemon_fd_host_rss_note": (
            "Host-wide daemon FD/RSS telemetry is not persisted in run-scoped telemetry artifacts; "
            "per-span CPU/IO and cgroup peaks reflect measured job subprocesses only."
        ),
        "live_pipeline_summary": None,
        "gaps_summary": {
            "total_gaps": total_gaps,
            "retryable_gaps": retryable_gaps,
            "by_code": dict(all_gap_codes),
            "top_25_reasons": dict(all_gap_reasons.most_common(25)),
            "affected_jobs_ranked": affected_jobs_ranked,
        },
    }

    gap_diff_entry: dict[str, Any] = {
        "total_gaps": total_gaps,
        "codes": dict(all_gap_codes),
        "top_reasons": dict(all_gap_reasons.most_common(25)),
        "job_gaps": job_gaps_map,
        "instance_count": len(jobs_list),
    }

    return {
        "run_id": run_id,
        "section_1": section_1,
        "section_2": section_2,
        "section_3_models": section_3_models,
        "section_3_lanes": section_3_lanes,
        "section_4": section_4,
        "gap_diff_entry": gap_diff_entry,
        "trackers": trackers,
        "provenance_notes": provenance_notes,
    }


def extract_multi_run_bundle(
    run_root: Path,
    *,
    runs_dir: Path | None = None,
    compare_runs: Sequence[Path] = (),
    include_inflight: bool = False,
    repository_root: Path | None = None,
) -> dict[str, Any]:
    """Discover peer runs and assemble the canonical multi-run bundle matching ``section_1..4`` and ``gap_diff``."""
    primary_root = Path(run_root).resolve()
    peer_roots = discover_peer_runs(
        primary_root,
        runs_dir=runs_dir,
        compare_runs=compare_runs,
    )

    section_1_rows: list[dict[str, Any]] = []
    section_2_map: dict[str, dict[str, Any]] = {}
    by_run_models: dict[str, dict[str, Any]] = {}
    by_run_lanes: dict[str, dict[str, Any]] = {}
    section_4_map: dict[str, dict[str, Any]] = {}
    gap_diff: dict[str, dict[str, Any]] = {}
    run_order: list[str] = []
    primary_run_id = primary_root.name
    primary_trackers: dict[str, Any] = {
        "critical_sast": {},
        "hunt_and_blind": {},
        "verifier_leads": {},
        "summary": {},
    }
    all_notes: list[str] = []

    for peer in peer_roots:
        is_primary = peer.resolve() == primary_root
        extracted = extract_single_run(
            peer,
            include_inflight=include_inflight if is_primary else False,
            repository_root=repository_root,
        )
        rid = extracted["run_id"]
        run_order.append(rid)
        section_1_rows.append(extracted["section_1"])
        section_2_map[rid] = extracted["section_2"]
        by_run_models[rid] = extracted["section_3_models"]
        by_run_lanes[rid] = extracted["section_3_lanes"]
        section_4_map[rid] = extracted["section_4"]
        gap_diff[rid] = extracted["gap_diff_entry"]
        if is_primary:
            primary_run_id = rid
            primary_trackers = extracted["trackers"]
        for note in extracted["provenance_notes"]:
            tagged = f"[{rid}] {note}"
            if tagged not in all_notes:
                all_notes.append(tagged)

    extracted_data: dict[str, Any] = {
        "extracted_at_utc": _utc_now_iso(),
        "runs_inspected": list(run_order),
        "section_1_run_over_run_summary": section_1_rows,
        "section_2_detailed_job_timelines": section_2_map,
        "section_3_model_and_lane_effectiveness": {
            "by_run_models": by_run_models,
            "by_run_lanes": by_run_lanes,
        },
        "section_4_system_resource_telemetry_and_gaps": section_4_map,
        "data_provenance_and_known_gaps": list(all_notes),
    }

    return {
        "primary_run_id": primary_run_id,
        "run_order": run_order,
        "extracted_data": extracted_data,
        "gap_diff": gap_diff,
        "trackers": primary_trackers,
        "provenance_notes": all_notes,
    }


# ---------------------------------------------------------------------------
# Developer Findings & Remediation / PoC Bundle Extractor
# ---------------------------------------------------------------------------


def _norm_sev(val: Any, fallback_list: Sequence[Any] | None = None) -> str:
    if isinstance(val, str) and val.strip():
        v = val.strip().lower()
        if v in SEV_RANK:
            return v
    if fallback_list:
        cands = [str(x).strip().lower() for x in fallback_list if str(x).strip().lower() in SEV_RANK]
        if cands:
            cands.sort(key=lambda x: SEV_RANK[x])
            return cands[0]
    return "unrated"


def _extract_cwe(*texts: Any) -> str:
    for t in texts:
        if isinstance(t, str) and t:
            m = _CWE_RE.search(t)
            if m:
                return m.group(0)
        elif isinstance(t, Sequence) and not isinstance(t, (str, bytes)):
            for x in t:
                if isinstance(x, str):
                    m = _CWE_RE.search(x)
                    if m:
                        return m.group(0)
    return ""


def _parse_file_line(loc: str) -> tuple[str, int | None]:
    if not loc:
        return "", None
    s = str(loc).strip()
    m = re.match(r"^([^:]+):(\d+)", s)
    if m:
        return m.group(1).replace("\\", "/"), int(m.group(2))
    return s.replace("\\", "/"), None


def _derive_component(path: str, explicit: str = "") -> str:
    if path:
        p = path.replace("\\", "/").lstrip("./")
        parts = [x for x in p.split("/") if x]
        if len(parts) >= 2:
            return parts[0]
        if len(parts) == 1:
            return "root"
    if explicit and explicit.lower() not in ("none", "unknown", ""):
        return explicit
    return "unassigned"


def _language_from_path(path: str) -> str:
    ext = Path(path).suffix.lower() if path else ""
    return {
        ".cpp": "C++",
        ".cc": "C++",
        ".cxx": "C++",
        ".hpp": "C++",
        ".h": "C/C++",
        ".c": "C",
        ".py": "Python",
        ".js": "JavaScript",
        ".ts": "TypeScript",
        ".html": "HTML",
        ".sh": "Shell",
        ".yml": "YAML",
        ".yaml": "YAML",
        ".toml": "TOML",
        ".json": "JSON",
        ".go": "Go",
        ".rs": "Rust",
        ".java": "Java",
        ".cs": "C#",
        ".dockerfile": "Docker",
    }.get(ext, "Dockerfile" if path.lower().endswith("dockerfile") else "Other")


def _byte_offset_to_line(text: str, offset: int) -> int:
    """Convert a UTF-8 byte offset (or character offset) into a 1-based line number."""
    if not text or offset <= 0:
        return 1
    raw = text.encode("utf-8", errors="replace")
    clamped = min(max(0, int(offset)), len(raw))
    return raw[:clamped].count(b"\n") + 1


def _split_unified_diff_hunks(
    diff_lines: Sequence[str],
    *,
    offset_old: int = 0,
    offset_new: int = 0,
    fallback_start_line: int | None = None,
    fallback_end_line: int | None = None,
) -> list[dict[str, Any]]:
    """Split ``difflib.unified_diff`` output into exact, untruncated hunks at ``@@ `` headers."""
    hunks: list[dict[str, Any]] = []
    cur_lines: list[str] = []
    cur_start: int | None = fallback_start_line
    cur_end: int | None = fallback_end_line

    def _flush() -> None:
        if not cur_lines:
            return
        added = sum(1 for ln in cur_lines if ln.startswith("+") and not ln.startswith("+++"))
        removed = sum(1 for ln in cur_lines if ln.startswith("-") and not ln.startswith("---"))
        hunks.append(
            {
                "start_line": cur_start,
                "end_line": cur_end,
                "added": added,
                "removed": removed,
                "diff_lines": list(cur_lines),
                "truncated": False,
            }
        )

    for ln in diff_lines:
        if ln.startswith("--- ") or ln.startswith("+++ "):
            continue
        m = _HUNK_HEADER_RE.match(ln)
        if m:
            _flush()
            cur_lines = []
            o_start = int(m.group(1))
            o_len_s = m.group(2)
            o_len = int(o_len_s) if o_len_s is not None else 1
            n_start = int(m.group(3))
            n_len_s = m.group(4)
            n_len = int(n_len_s) if n_len_s is not None else 1
            tail = m.group(5) or ""

            if offset_old != 0 or offset_new != 0:
                new_o = (o_start + offset_old) if o_start > 0 else max(0, offset_old)
                new_n = (n_start + offset_new) if n_start > 0 else max(0, offset_new)
                o_fmt = f"{new_o},{o_len}" if o_len_s is not None else str(new_o)
                n_fmt = f"{new_n},{n_len}" if n_len_s is not None else str(new_n)
                header_ln = f"@@ -{o_fmt} +{n_fmt} @@{tail}"
                cur_start = new_o if new_o > 0 else 1
            else:
                header_ln = ln
                cur_start = o_start if o_start > 0 else 1

            cur_end = cur_start + max(0, o_len - 1)
            cur_lines.append(header_ln)
        else:
            cur_lines.append(ln)

    _flush()
    return hunks


def _hydrate_patch_files(
    patch_doc: Mapping[str, Any] | None,
    source_ctx: Mapping[str, Any] | None,
) -> list[dict[str, Any]]:
    """Hydrate ``patch.json`` + ``source-context.json`` into full-file unified diff hunks and exact line numbers."""
    if not isinstance(patch_doc, Mapping):
        return []

    source_text_by_path: dict[str, str] = {}
    if isinstance(source_ctx, Mapping):
        for fentry in source_ctx.get("files") or []:
            if isinstance(fentry, Mapping) and fentry.get("path") and isinstance(fentry.get("text"), str):
                norm = str(fentry["path"]).replace("\\", "/").lstrip("./")
                source_text_by_path[norm] = fentry["text"]

    raw_files = patch_doc.get("files")
    if not isinstance(raw_files, list):
        raw_files = patch_doc.get("patch_files") if isinstance(patch_doc.get("patch_files"), list) else []

    out_files: list[dict[str, Any]] = []
    for pf in raw_files:
        if not isinstance(pf, Mapping):
            continue
        path = str(pf.get("path") or "").replace("\\", "/").lstrip("./")
        src_text = source_text_by_path.get(path, "")
        raw_bytes = src_text.encode("utf-8") if src_text else b""
        raw_edits = pf.get("edits") if isinstance(pf.get("edits"), list) else []

        hydrated_edits: list[dict[str, Any]] = []
        byte_edits: list[tuple[int, int, bytes]] = []
        can_apply_bytes = bool(src_text and raw_edits)

        for ed in raw_edits:
            if not isinstance(ed, Mapping):
                continue
            old_txt = ed.get("old")
            if old_txt is None:
                old_txt = ed.get("old_text") or ed.get("original") or ""
            new_txt = ed.get("new")
            if new_txt is None:
                new_txt = ed.get("new_text") or ed.get("replacement") or ""

            b_start = ed.get("start")
            b_end = ed.get("end")
            start_line = ed.get("start_line")
            end_line = ed.get("end_line")
            if start_line is None and isinstance(b_start, int) and src_text:
                start_line = _byte_offset_to_line(src_text, b_start)
            if end_line is None and isinstance(b_end, int) and src_text:
                end_line = _byte_offset_to_line(src_text, b_end)
            if not old_txt and src_text and isinstance(b_start, int) and isinstance(b_end, int):
                old_txt = raw_bytes[max(0, b_start) : max(0, b_end)].decode("utf-8", errors="replace")
            if start_line is not None and end_line is None:
                end_line = int(start_line) + max(0, len(str(old_txt).splitlines()) - 1)

            if can_apply_bytes:
                if (
                    isinstance(b_start, int)
                    and isinstance(b_end, int)
                    and 0 <= b_start <= b_end <= len(raw_bytes)
                ):
                    slice_str = raw_bytes[b_start:b_end].decode("utf-8", errors="replace")
                    if str(old_txt) and slice_str != str(old_txt):
                        can_apply_bytes = False
                    else:
                        byte_edits.append((b_start, b_end, str(new_txt).encode("utf-8")))
                else:
                    can_apply_bytes = False

            hydrated_edits.append(
                {
                    "start_line": int(start_line) if isinstance(start_line, int) else None,
                    "end_line": int(end_line) if isinstance(end_line, int) else None,
                    "old": str(old_txt),
                    "new": str(new_txt),
                }
            )

        precomputed_hunks: list[dict[str, Any]] = []
        if can_apply_bytes and byte_edits:
            sorted_be = sorted(byte_edits, key=lambda x: (x[0], x[1]))
            non_overlapping = all(
                sorted_be[i][1] <= sorted_be[i + 1][0] for i in range(len(sorted_be) - 1)
            )
            if non_overlapping:
                patched_buf = bytearray(raw_bytes)
                for b_start, b_end, new_b in reversed(sorted_be):
                    patched_buf[b_start:b_end] = new_b
                patched_text = patched_buf.decode("utf-8", errors="replace")
                full_diff = list(
                    difflib.unified_diff(
                        src_text.splitlines(),
                        patched_text.splitlines(),
                        fromfile=f"a/{path}",
                        tofile=f"b/{path}",
                        lineterm="",
                        n=3,
                    )
                )
                precomputed_hunks = _split_unified_diff_hunks(full_diff)

        if hydrated_edits:
            file_rec: dict[str, Any] = {"path": path, "edits": hydrated_edits}
            if precomputed_hunks:
                file_rec["precomputed_hunks"] = precomputed_hunks
            out_files.append(file_rec)
    return out_files


def _build_unified_diff(patch_files: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Generate clean unified diff hunks + line stats from full-file context or offset-rewritten edits."""
    rendered_files: list[dict[str, Any]] = []
    total_added = 0
    total_removed = 0
    for pf in patch_files or []:
        path = str(pf.get("path") or "")
        pre_hunks = pf.get("precomputed_hunks")
        if isinstance(pre_hunks, list) and pre_hunks:
            hunks: list[dict[str, Any]] = []
            for h in pre_hunks:
                if not isinstance(h, Mapping):
                    continue
                dlines = [str(ln) for ln in (h.get("diff_lines") or [])]
                added = int(h.get("added") if isinstance(h.get("added"), int) else sum(1 for ln in dlines if ln.startswith("+") and not ln.startswith("+++")))
                removed = int(h.get("removed") if isinstance(h.get("removed"), int) else sum(1 for ln in dlines if ln.startswith("-") and not ln.startswith("---")))
                total_added += added
                total_removed += removed
                hunks.append(
                    {
                        "start_line": h.get("start_line"),
                        "end_line": h.get("end_line"),
                        "added": added,
                        "removed": removed,
                        "diff_lines": dlines,
                        "truncated": False,
                    }
                )
            if hunks:
                rendered_files.append({"path": path, "hunks": hunks})
            continue

        hunks = []
        cumulative_line_delta = 0
        raw_edits = [ed for ed in (pf.get("edits") or []) if isinstance(ed, Mapping)]
        if all(isinstance(ed.get("start_line"), int) for ed in raw_edits) and len(raw_edits) > 1:
            raw_edits = sorted(raw_edits, key=lambda ed: int(ed["start_line"]))

        for ed in raw_edits:
            old_txt = str(ed.get("old") or "")
            new_txt = str(ed.get("new") or "")
            if not old_txt and not new_txt:
                continue
            old_lines = old_txt.splitlines()
            new_lines = new_txt.splitlines()
            ed_start = ed.get("start_line")
            ed_end = ed.get("end_line")
            base_offset = (int(ed_start) - 1) if (isinstance(ed_start, int) and ed_start >= 1) else 0

            diff_lines = list(
                difflib.unified_diff(
                    old_lines,
                    new_lines,
                    fromfile=f"a/{path}",
                    tofile=f"b/{path}",
                    lineterm="",
                    n=3,
                )
            )
            ed_hunks = _split_unified_diff_hunks(
                diff_lines,
                offset_old=base_offset,
                offset_new=base_offset + cumulative_line_delta,
                fallback_start_line=ed_start if isinstance(ed_start, int) else 1,
                fallback_end_line=ed_end if isinstance(ed_end, int) else None,
            )
            if not ed_hunks and (old_lines or new_lines):
                o_s = int(ed_start) if isinstance(ed_start, int) and ed_start >= 1 else 1
                n_s = max(1, o_s + cumulative_line_delta)
                hdr = f"@@ -{o_s},{len(old_lines)} +{n_s},{len(new_lines)} @@"
                body_lines = [hdr] + [f"-{ln}" for ln in old_lines] + [f"+{ln}" for ln in new_lines]
                ed_hunks = [
                    {
                        "start_line": o_s,
                        "end_line": ed_end,
                        "added": len(new_lines),
                        "removed": len(old_lines),
                        "diff_lines": body_lines,
                        "truncated": False,
                    }
                ]
            for hk in ed_hunks:
                total_added += int(hk["added"])
                total_removed += int(hk["removed"])
                hunks.append(hk)
            cumulative_line_delta += len(new_lines) - len(old_lines)

        if hunks:
            rendered_files.append({"path": path, "hunks": hunks})
    for rendered in rendered_files:
        for hunk in rendered["hunks"]:
            hunk["diff_lines"] = redact_diff_for_people("\n".join(hunk["diff_lines"])).split("\n")
    return {
        "files": rendered_files,
        "file_count": len(rendered_files),
        "lines_added": total_added,
        "lines_removed": total_removed,
    }


def _estimate_effort(f: Mapping[str, Any]) -> tuple[str, int]:
    """Deterministic engineering effort bucket & story points grounded strictly in patch/validation facts."""
    val = f["validation_status"]
    rem = f["remediation_status"]
    fc = f["diff"]["file_count"]
    churn = f["diff"]["lines_added"] + f["diff"]["lines_removed"]
    if val in ("build_checked", "static_checked") and fc == 1 and churn <= 25:
        return "XS · Drop-in Validated Patch", 1
    if val in ("build_checked", "static_checked"):
        return "S · Validated Patch Review", 2
    if rem == "proposal_generated" and val == "manual_validation_required":
        return "M · Patch + Manual Test", 3
    if val in ("rejected", "inconclusive"):
        return "L · Rework Rejected Patch", 5
    return "XL · Manual Design & Fix", 8


_BLUE_STANCE_NORM: dict[str, str] = {
    "contradicts": "contradicts",
    "contradicted": "contradicts",
    "narrows": "narrows",
    "narrowed": "narrows",
    "qualifies": "qualifies",
    "qualified": "qualifies",
    "unresolved": "unresolved",
}
_BLUE_STANCE_RANK: dict[str, int] = {
    "contradicts": 0,
    "narrows": 1,
    "qualifies": 2,
    "unresolved": 3,
}


def _normalize_judge_verdict(raw_jv: Any, *, isr_sealed: bool = False) -> tuple[str, str, bool]:
    """Normalize ``judge_verdict`` (Mapping or str) into ``(verdict, rationale, disagrees)``."""
    if isinstance(raw_jv, Mapping):
        verdict = str(raw_jv.get("verdict") or "").strip()
        reasons = [
            str(j.get("reason")).strip()
            for j in (raw_jv.get("judges") or [])
            if isinstance(j, Mapping) and j.get("reason")
        ]
        if not reasons and raw_jv.get("reason"):
            reasons = [str(raw_jv["reason"]).strip()]
        rationale = " | ".join(dict.fromkeys(r for r in reasons if r))
        disagrees = bool(raw_jv.get("disagrees_with_state"))
        return verdict, rationale, disagrees
    if isinstance(raw_jv, str):
        s = raw_jv.strip()
        if not s:
            return "", "", False
        if s.startswith("{"):
            for parser in (ast.literal_eval, json.loads):
                try:
                    parsed = parser(s)
                    if isinstance(parsed, Mapping):
                        return _normalize_judge_verdict(parsed, isr_sealed=isr_sealed)
                except Exception:
                    pass
            return "", "", False
        if isr_sealed and s.lower() == "pending":
            return "", "", False
        return s, "", False
    return "", "", False


def _extract_cell_rationale(res: Mapping[str, Any], comp: Mapping[str, Any]) -> str:
    direct = str(res.get("rationale") or res.get("reason") or "").strip()
    if direct:
        return direct
    per_pred = comp.get("per_predicate")
    if isinstance(per_pred, Mapping):
        parts: list[str] = []
        for pk, pv in per_pred.items():
            if isinstance(pv, Mapping) and pv.get("why"):
                parts.append(f"{pk}: {str(pv['why']).strip()}")
        if parts:
            return " | ".join(parts)
    return ""


def _scan_succeeded_cells_dir(
    cells_dir: Path,
    blue_by_claim: dict[str, list[tuple[str, str]]],
    verifier_by_claim: dict[str, list[tuple[str, str]]],
    judge_by_claim: dict[str, list[tuple[str, str]]],
) -> None:
    if not cells_dir.is_dir():
        return
    try:
        cell_subdirs = sorted((p for p in cells_dir.iterdir() if p.is_dir() and p.name.startswith("cell-")), key=lambda p: p.name)
    except OSError:
        return
    for csub in cell_subdirs:
        try:
            att_files = sorted(csub.glob("attempt-*.json"), key=lambda p: p.name)
        except OSError:
            continue
        best_doc: Mapping[str, Any] | None = None
        best_att = -1
        for af in att_files:
            doc = read_json_ro(af)
            if not isinstance(doc, Mapping) or str(doc.get("status") or "").lower() != "succeeded":
                continue
            att_num = int(doc.get("attempt") or 0)
            if att_num >= best_att:
                best_att = att_num
                best_doc = doc
        if best_doc is None:
            continue
        res = best_doc.get("result") if isinstance(best_doc.get("result"), Mapping) else {}
        comp = best_doc.get("compact_result") if isinstance(best_doc.get("compact_result"), Mapping) else {}
        schema = str(res.get("schema") or "")
        cid = str(res.get("claim_id") or comp.get("claim") or comp.get("claim_id") or "").strip()
        if not cid:
            continue
        rat = _extract_cell_rationale(res, comp)
        if schema == "appsec-review/blue-result/1":
            disp = str(res.get("disposition") or comp.get("disposition") or "").strip().lower()
            blue_by_claim[cid].append((disp, rat))
        elif schema == "appsec-review/verifier-result/1":
            disp = str(res.get("proposed_disposition") or comp.get("disposition") or "").strip().lower()
            verifier_by_claim[cid].append((disp, rat))
        elif schema == "appsec-review/judge-result/1":
            verd = str(res.get("verdict") or comp.get("verdict") or "").strip()
            judge_by_claim[cid].append((verd, rat))


def _build_evidence_preview(
    rels: Sequence[Mapping[str, Any]],
    preferred_ids: Sequence[str] = (),
    limit: int = 12,
) -> list[dict[str, Any]]:
    if not rels:
        return []
    pref_rank = {rid: idx for idx, rid in enumerate(preferred_ids) if rid}
    seen_ids: set[str] = set()
    unique_rels: list[Mapping[str, Any]] = []
    for r in rels:
        if not isinstance(r, Mapping):
            continue
        rid = str(r.get("relation_id") or r.get("id") or "").strip()
        key = rid or f"{r.get('locator')}|{r.get('predicate')}|{r.get('kind')}"
        if key in seen_ids:
            continue
        seen_ids.add(key)
        unique_rels.append(r)

    def _sort_key(r: Mapping[str, Any]) -> tuple[int, int, str]:
        rid = str(r.get("relation_id") or r.get("id") or "").strip()
        in_pref = pref_rank.get(rid, 10_000)
        adm = str(r.get("admissibility") or "").lower()
        adm_rank = 0 if adm == "direct" else (1 if adm.startswith("direct") else 2)
        return (0 if rid in pref_rank else 1, adm_rank if rid not in pref_rank else in_pref, rid)

    unique_rels.sort(key=_sort_key)
    out: list[dict[str, Any]] = []
    for r in unique_rels[:limit]:
        out.append(
            {
                "relation_id": str(r.get("relation_id") or r.get("id") or ""),
                "locator": str(r.get("locator") or ""),
                "predicate": str(r.get("predicate") or ""),
                "kind": str(r.get("kind") or ""),
                "admissibility": str(r.get("admissibility") or ""),
            }
        )
    return out


def _read_isr_bundle(
    run_root: Path,
    *,
    include_inflight: bool = False,
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]], dict[str, dict[str, Any]], bool]:
    """Read ISR + promoted Hunt Club findings, attack chains, ledger relations, and adversarial receipts."""
    by_claim: dict[str, dict[str, Any]] = {}
    chains: list[dict[str, Any]] = []
    seen_chain_ids: set[str] = set()
    isr_sealed = False

    prop_to_claim: dict[str, str] = {}
    red_by_claim: dict[str, str] = {}
    red_by_prop: dict[str, str] = {}
    club_challenges_by_prop: dict[str, list[Mapping[str, Any]]] = defaultdict(list)

    blue_by_claim: dict[str, list[tuple[str, str]]] = defaultdict(list)
    verifier_by_claim: dict[str, list[tuple[str, str]]] = defaultdict(list)
    judge_by_claim: dict[str, list[tuple[str, str]]] = defaultdict(list)
    relations_by_claim: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    scores_by_claim: dict[str, dict[str, Any]] = {}
    adj_by_claim: dict[str, Mapping[str, Any]] = {}
    bas_by_claim: dict[str, Mapping[str, Any]] = {}
    icv_by_claim: dict[str, Mapping[str, Any]] = {}
    proj_jv_by_claim: dict[str, list[Mapping[str, Any]]] = defaultdict(list)

    all_attempts = _scan_job_attempts(run_root, include_inflight=include_inflight)

    # 1) Read Independent Review Club propositions & embedded Blue challenges first
    for loc in all_attempts:
        if loc.job_id != "job_independent_review_club":
            continue
        c_out = loc.attempt_dir / "out"
        vh_doc = read_json_ro(c_out / "verifier_handoffs" / "verifier-handoffs.json")
        if isinstance(vh_doc, Mapping):
            for prop in vh_doc.get("propositions") or []:
                if not isinstance(prop, Mapping):
                    continue
                pid = str(prop.get("proposition_id") or "").strip()
                cid = str(prop.get("claim_id") or "").strip()
                if pid and cid:
                    prop_to_claim[pid] = cid
                stmt = str(prop.get("neutral_predicate") or prop.get("statement") or "").strip()
                if pid and stmt:
                    red_by_prop[pid] = stmt
                if cid and stmt and cid not in red_by_claim:
                    red_by_claim[cid] = stmt
        bc_doc = read_json_ro(c_out / "embedded_blue_challenges" / "blue-challenges.json")
        if isinstance(bc_doc, Mapping):
            for ch in bc_doc.get("challenges") or []:
                if isinstance(ch, Mapping) and ch.get("proposition_id"):
                    club_challenges_by_prop[str(ch["proposition_id"]).strip()].append(ch)

    # 2) Read ISR + independent_club_verification outputs & cell receipts
    for loc in all_attempts:
        if loc.job_id != "job_inference_security_review":
            continue
        isr_sealed = isr_sealed or loc.sealed_current
        att_dir = loc.attempt_dir
        out_dir = att_dir / "out"

        _scan_succeeded_cells_dir(att_dir / "cells", blue_by_claim, verifier_by_claim, judge_by_claim)
        _scan_succeeded_cells_dir(
            out_dir / "independent_club_verification" / "cells",
            blue_by_claim,
            verifier_by_claim,
            judge_by_claim,
        )

        scores_doc = read_json_ro(out_dir / "scores_and_findings" / "scores.json")
        if isinstance(scores_doc, Mapping):
            for sc in scores_doc.get("scores") or []:
                if not isinstance(sc, Mapping):
                    continue
                cid = str(sc.get("claim_id") or "").strip()
                if not cid:
                    continue
                sa = sc.get("severity_assessment") if isinstance(sc.get("severity_assessment"), Mapping) else {}
                scores_by_claim[cid] = {
                    "rating": sc.get("technical_severity") or sc.get("band"),
                    "floor": sa.get("severity_floor"),
                }
        prom_scores_dir = out_dir / "independent_club_verification" / "promoted" / "scores"
        if prom_scores_dir.is_dir():
            for ps_file in sorted(prom_scores_dir.glob("score-*.json")):
                ps_doc = read_json_ro(ps_file)
                if not isinstance(ps_doc, Mapping):
                    continue
                cid = str(ps_doc.get("claim_id") or "").strip()
                if not cid or cid in scores_by_claim:
                    continue
                ts_dim = ps_doc.get("technical_severity") if isinstance(ps_doc.get("technical_severity"), Mapping) else {}
                sa = ps_doc.get("severity_assessment") if isinstance(ps_doc.get("severity_assessment"), Mapping) else {}
                scores_by_claim[cid] = {
                    "rating": ts_dim.get("rating") or (ps_doc.get("native") or {}).get("rating"),
                    "floor": sa.get("severity_floor"),
                }

        proj_doc = read_json_ro(out_dir / "claim_ledger" / "projection.json")
        if isinstance(proj_doc, Mapping):
            for cl in proj_doc.get("claims") or []:
                if not isinstance(cl, Mapping):
                    continue
                cid = str(cl.get("claim_id") or "").strip()
                if not cid:
                    continue
                subs = cl.get("origin_submissions")
                if isinstance(subs, list) and subs and isinstance(subs[0], Mapping):
                    stmt = str(subs[0].get("statement") or "").strip()
                    if stmt:
                        red_by_claim[cid] = stmt
            rels_map = proj_doc.get("relations")
            if isinstance(rels_map, Mapping):
                for cid, rlist in rels_map.items():
                    if isinstance(rlist, list):
                        relations_by_claim[str(cid)].extend(r for r in rlist if isinstance(r, Mapping))
            jvs_map = proj_doc.get("judge_verdicts")
            if isinstance(jvs_map, Mapping):
                for cid, jlist in jvs_map.items():
                    if isinstance(jlist, list):
                        proj_jv_by_claim[str(cid)].extend(j for j in jlist if isinstance(j, Mapping))

        adj_doc = read_json_ro(out_dir / "review_decisions" / "adjudications.json")
        if isinstance(adj_doc, Mapping):
            for ad in adj_doc.get("adjudications") or []:
                if isinstance(ad, Mapping) and ad.get("claim_id"):
                    adj_by_claim[str(ad["claim_id"]).strip()] = ad

        bas_doc = read_json_ro(out_dir / "review_decisions" / "blue-adjudication-summary.json")
        if isinstance(bas_doc, Mapping):
            for bcl in bas_doc.get("claims") or []:
                if isinstance(bcl, Mapping) and bcl.get("claim_id"):
                    bas_by_claim[str(bcl["claim_id"]).strip()] = bcl

        icv_dir = out_dir / "independent_club_verification"
        icv_rep = read_json_ro(icv_dir / "report.json")
        if isinstance(icv_rep, Mapping):
            for prop in icv_rep.get("propositions") or []:
                if not isinstance(prop, Mapping):
                    continue
                cid = str(prop.get("claim_id") or "").strip()
                pid = str(prop.get("proposition_id") or "").strip()
                if pid and cid:
                    prop_to_claim[pid] = cid
                if cid:
                    if red_by_prop.get(pid):        # the review can have given the statement another claim ID
                        red_by_claim.setdefault(cid, red_by_prop[pid])
                    icv_by_claim[cid] = prop
                    rrels = prop.get("resolved_relations")
                    if isinstance(rrels, list):
                        relations_by_claim[cid].extend(r for r in rrels if isinstance(r, Mapping))
                    for emb in prop.get("embedded_blue_challenges") or []:
                        if isinstance(emb, Mapping):
                            disp = str(emb.get("disposition") or "").strip().lower()
                            rp = [str(emb.get("scope_critique") or "").strip(), str(emb.get("alternative_explanation") or "").strip()]
                            blue_by_claim[cid].append((disp, " ? ".join(p for p in rp if p)))

        prom_rdir = icv_dir / "promoted" / "relations"
        if prom_rdir.is_dir():
            for prf in sorted(prom_rdir.glob("*.json")):
                prdoc = read_json_ro(prf)
                if isinstance(prdoc, Mapping):
                    cid = str(prdoc.get("claim_id") or "").strip()
                    rlist = prdoc.get("relations")
                    if cid and isinstance(rlist, list):
                        relations_by_claim[cid].extend(r for r in rlist if isinstance(r, Mapping))

        # Finding packages: BOTH scores_and_findings/findings/*.json AND promoted/findings/*.json
        for fdir, origin_src in (
            (out_dir / "scores_and_findings" / "findings", "isr"),
            (icv_dir / "promoted" / "findings", "independent_club_verification"),
        ):
            if not fdir.is_dir():
                continue
            for fp in sorted(fdir.glob("*.json")):
                doc = read_json_ro(fp)
                if not isinstance(doc, Mapping):
                    continue
                cid = str(doc.get("claim_id") or fp.stem).strip()
                if not cid:
                    continue
                de_raw = doc.get("direct_evidence")
                ae_raw = doc.get("analyst_assessed_evidence")
                de_cnt = len(de_raw) if isinstance(de_raw, list) else int(doc.get("direct_evidence_count") or 0)
                ae_cnt = len(ae_raw) if isinstance(ae_raw, list) else int(doc.get("analyst_assessed_evidence_count") or 0)
                pref_ev_ids: list[str] = []
                if isinstance(de_raw, list):
                    pref_ev_ids.extend(str(x) for x in de_raw if isinstance(x, str))
                if isinstance(ae_raw, list):
                    pref_ev_ids.extend(str(x) for x in ae_raw if isinstance(x, str))

                sb = doc.get("ship_block") if isinstance(doc.get("ship_block"), Mapping) else {}
                sb_in = sb.get("inputs") if isinstance(sb.get("inputs"), Mapping) else {}
                sb_ts = sb_in.get("technical_severity") if isinstance(sb_in.get("technical_severity"), Mapping) else {}
                sc_info = scores_by_claim.get(cid) or {}

                sb_status = str(sb.get("status") or doc.get("ship_block_status") or "")
                sb_reasons = list(sb.get("reasons") or doc.get("ship_block_reasons") or [])
                tech_sev = (
                    sb.get("technical_severity")
                    or sb_ts.get("rating")
                    or sc_info.get("rating")
                    or doc.get("technical_severity")
                    or doc.get("severity")
                )
                tech_floor = str(
                    sb.get("technical_severity_floor")
                    or sb_ts.get("severity_floor")
                    or sc_info.get("floor")
                    or ""
                )

                jv_verdict, jv_rat, jv_dis = _normalize_judge_verdict(doc.get("judge_verdict"), isr_sealed=isr_sealed)
                indep_map = doc.get("independence") if isinstance(doc.get("independence"), Mapping) else {}
                indep_val = indep_map.get("independent") if isinstance(indep_map.get("independent"), bool) else None

                existing = by_claim.get(cid)
                if existing is not None and existing.get("origin_source") == "isr" and origin_src != "isr":
                    continue

                by_claim[cid] = {
                    "claim_id": cid,
                    "origin_source": origin_src,
                    "finding_package_id": str(doc.get("finding_package_id") or ""),
                    "title": str(doc.get("title") or doc.get("topic") or ""),
                    "state": str(doc.get("state") or doc.get("label") or doc.get("adjudicated_state") or ""),
                    "lane": str(doc.get("lane") or ""),
                    "technical_severity": tech_sev,
                    "technical_severity_floor": tech_floor,
                    "lead_severities": list(doc.get("lead_severities") or []),
                    "ship_block_status": sb_status,
                    "ship_block_reasons": sb_reasons,
                    "judge_verdict": jv_verdict,
                    "judge_rationale": jv_rat,
                    "judge_disagrees": jv_dis,
                    "verifier_independent": indep_val,
                    "direct_evidence_count": de_cnt,
                    "analyst_assessed_evidence_count": ae_cnt,
                    "_preferred_evidence_ids": pref_ev_ids,
                    "attack_chains": list(doc.get("attack_chains") or []),
                }

        # Attack chains: out/attack_chains/manifest.json + chain-*.json (fallback scores_and_findings/attack_chains/chain-*.json)
        chain_files: list[Path] = []
        ac_dir = out_dir / "attack_chains"
        if ac_dir.is_dir():
            chain_files = sorted(ac_dir.glob("chain-*.json"))
        if not chain_files:
            legacy_cdir = out_dir / "scores_and_findings" / "attack_chains"
            if legacy_cdir.is_dir():
                chain_files = sorted(legacy_cdir.glob("chain-*.json"))

        if chain_files:
            for cp in chain_files:
                cdoc = read_json_ro(cp)
                if not isinstance(cdoc, Mapping):
                    continue
                prop = cdoc.get("proposal") if isinstance(cdoc.get("proposal"), Mapping) else {}
                assess = cdoc.get("assessment") if isinstance(cdoc.get("assessment"), Mapping) else {}
                chid = str(cdoc.get("chain_id") or prop.get("chain_id") or cp.stem).strip()
                if not chid or chid in seen_chain_ids:
                    continue
                seen_chain_ids.add(chid)
                comp_cids: list[str] = []
                for raw_cid in cdoc.get("component_claim_ids") or []:
                    if raw_cid and str(raw_cid) not in comp_cids:
                        comp_cids.append(str(raw_cid))
                for comp_item in prop.get("components") or []:
                    if isinstance(comp_item, Mapping) and comp_item.get("claim_id"):
                        scid = str(comp_item["claim_id"])
                        if scid not in comp_cids:
                            comp_cids.append(scid)
                ch_status = str(cdoc.get("status") or "")
                ch_disp = str(cdoc.get("disposition") or assess.get("shipment_decision") or ch_status or "")
                ch_sev = assess.get("composed_severity") or cdoc.get("composed_severity")
                ch_obj = str(assess.get("objective") or prop.get("objective") or cdoc.get("objective") or "")
                norm_chain: dict[str, Any] = {
                    **dict(cdoc),
                    "chain_id": chid,
                    "status": ch_status,
                    "disposition": ch_disp,
                    "composed_severity": ch_sev,
                    "objective": ch_obj,
                    "component_claim_ids": comp_cids,
                }
                chains.append(norm_chain)
        else:
            for cname in ("chains.json", "attack-chain-manifest.json", "attack_chains.json"):
                cdoc = read_json_ro(out_dir / "scores_and_findings" / cname)
                raw_list = cdoc if isinstance(cdoc, list) else (cdoc.get("chains") if isinstance(cdoc, Mapping) else None)
                if isinstance(raw_list, list):
                    for c_item in raw_list:
                        if isinstance(c_item, Mapping):
                            chains.append(dict(c_item))
                    break

    # Join Club blue challenges by proposition_id -> claim_id
    for pid, ch_list in club_challenges_by_prop.items():
        cid = prop_to_claim.get(pid)
        if not cid:
            continue
        for ch in ch_list:
            disp = str(ch.get("disposition") or "").strip().lower()
            rp = [str(ch.get("scope_critique") or "").strip(), str(ch.get("alternative_explanation") or "").strip()]
            blue_by_claim[cid].append((disp, " ? ".join(p for p in rp if p)))

    # Reverse-index attack chains onto participating claims
    chains_by_claim: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ch in chains:
        ref = {
            "chain_id": str(ch.get("chain_id") or ""),
            "status": str(ch.get("status") or ""),
            "disposition": str(ch.get("disposition") or ""),
            "composed_severity": ch.get("composed_severity"),
            "objective": str(ch.get("objective") or ""),
            "component_claim_ids": list(ch.get("component_claim_ids") or []),
        }
        for ccid in ref["component_claim_ids"]:
            chains_by_claim[ccid].append(ref)

    # Assemble authoritative per-claim metadata across all known claim IDs
    all_known_cids = (
        set(by_claim)
        | set(adj_by_claim)
        | set(bas_by_claim)
        | set(icv_by_claim)
        | set(relations_by_claim)
        | set(blue_by_claim)
        | set(verifier_by_claim)
        | set(judge_by_claim)
        | set(red_by_claim)
    )
    claim_meta: dict[str, dict[str, Any]] = {}

    for cid in all_known_cids:
        pkg = by_claim.get(cid)
        adj = adj_by_claim.get(cid) or {}
        bas = bas_by_claim.get(cid) or {}
        icv = icv_by_claim.get(cid) or {}

        auth_state = str(
            adj.get("state")
            or icv.get("state")
            or (pkg.get("state") if pkg else "")
            or bas.get("final_state")
            or ""
        ).strip().lower()

        # Deterministic Blue aggregation: contradicts > narrows > qualifies > unresolved > classification
        b_entries = blue_by_claim.get(cid) or []
        norm_b_stances: list[str] = []
        b_rats: list[str] = []
        for disp, rat in b_entries:
            nd = _BLUE_STANCE_NORM.get(disp, disp)
            if nd:
                norm_b_stances.append(nd)
            if rat and rat not in b_rats:
                b_rats.append(rat)
        if norm_b_stances:
            norm_b_stances.sort(key=lambda s: (_BLUE_STANCE_RANK.get(s, 9), s))
            b_stance = norm_b_stances[0]
        else:
            icv_bd = str(icv.get("blue_disposition") or "").strip().lower()
            b_stance = (
                _BLUE_STANCE_NORM.get(icv_bd, icv_bd)
                or str(bas.get("classification") or "").strip()
            )
        b_classification = str(bas.get("classification") or b_stance or "").strip()
        b_rationale = " | ".join(b_rats)

        # Verifier aggregation
        v_entries = verifier_by_claim.get(cid) or []
        v_stances = [d for d, _ in v_entries if d]
        v_rats: list[str] = []
        for _, rat in v_entries:
            if rat and rat not in v_rats:
                v_rats.append(rat)
        v_stance = v_stances[0] if v_stances else str(icv.get("verifier_status") or "").strip().lower()
        v_rationale = " | ".join(v_rats)
        if (objection := objection_words(adj) or objection_words(icv)) is not None:
            v_stance, v_rationale = DISAGREES, objection

        v_indep: bool | None = None
        for cand_ind in (
            adj.get("verifier_independent"),
            icv.get("verifier_independent"),
            pkg.get("verifier_independent") if pkg else None,
        ):
            if isinstance(cand_ind, bool):
                v_indep = cand_ind
                break

        # Judge normalization
        jv_v = str(pkg.get("judge_verdict") or "") if pkg else ""
        jv_r = str(pkg.get("judge_rationale") or "") if pkg else ""
        jv_d = bool(pkg.get("judge_disagrees")) if pkg else False
        if not jv_v:
            j_cells = judge_by_claim.get(cid) or []
            if j_cells:
                jv_v = j_cells[0][0]
                jv_r = " | ".join(dict.fromkeys(r for _, r in j_cells if r))
            elif cid in proj_jv_by_claim and proj_jv_by_claim[cid]:
                pjv = proj_jv_by_claim[cid]
                jv_v = str(pjv[0].get("verdict") or "").strip()
                jv_r = " | ".join(dict.fromkeys(str(j.get("reason")).strip() for j in pjv if j.get("reason")))

        pref_ids = (pkg.get("_preferred_evidence_ids") if pkg else None) or list(adj.get("counted_relation_ids") or [])
        ev_preview = _build_evidence_preview(relations_by_claim.get(cid) or [], preferred_ids=pref_ids, limit=12)

        claim_chains = list(chains_by_claim.get(cid) or [])
        if pkg:
            existing_cids = {c.get("chain_id") for c in claim_chains if isinstance(c, Mapping)}
            for raw_c in pkg.get("attack_chains") or []:
                if isinstance(raw_c, Mapping) and raw_c.get("chain_id") not in existing_cids:
                    claim_chains.append(dict(raw_c))

        meta_entry = {
            "claim_id": cid,
            "adjudicated_state": auth_state,
            "blue_stance": b_stance,
            "blue_classification": b_classification,
            "blue_rationale": b_rationale,
            "verifier_stance": v_stance,
            "verifier_rationale": v_rationale,
            "verifier_independent": v_indep,
            "judge_verdict": jv_v,
            "judge_rationale": jv_r,
            "judge_disagrees": jv_d,
            "red_statement": redact_address_passwords(red_by_claim.get(cid, "")),
            "evidence_preview": ev_preview,
            "attack_chains": claim_chains,
        }
        claim_meta[cid] = meta_entry

        if pkg is not None:
            pkg.pop("_preferred_evidence_ids", None)
            if auth_state and not pkg.get("state"):
                pkg["state"] = auth_state
            pkg["adjudicated_state"] = auth_state or pkg.get("state") or ""
            pkg["blue_stance"] = b_stance
            pkg["blue_classification"] = b_classification
            pkg["blue_rationale"] = b_rationale
            pkg["verifier_stance"] = v_stance
            pkg["verifier_rationale"] = v_rationale
            if v_indep is not None:
                pkg["verifier_independent"] = v_indep
            pkg["judge_verdict"] = jv_v
            pkg["judge_rationale"] = jv_r
            pkg["judge_disagrees"] = jv_d
            pkg["red_statement"] = redact_address_passwords(red_by_claim.get(cid, ""))
            pkg["evidence_preview"] = ev_preview
            pkg["attack_chains"] = claim_chains

    return by_claim, chains, claim_meta, isr_sealed


def _read_isr_findings_and_chains(
    run_root: Path,
    *,
    include_inflight: bool = False,
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    """Read sealed (or inflight) ISR + promoted Hunt Club findings & attack chains."""
    by_claim, chains, _meta, _sealed = _read_isr_bundle(run_root, include_inflight=include_inflight)
    return by_claim, chains

def _extract_row_claim_id(doc: Mapping[str, Any]) -> str:
    """Resolve ``claim_id`` from either top-level ``claim_id`` or nested ``finding`` / ``finding_package``."""
    direct = str(doc.get("claim_id") or "").strip()
    if direct:
        return direct
    for nested_key in ("finding", "finding_package"):
        nested = doc.get(nested_key)
        if isinstance(nested, Mapping):
            cid = str(nested.get("claim_id") or "").strip()
            if cid:
                return cid
    return ""


def _read_remediation_proposals(
    run_root: Path,
    *,
    include_inflight: bool = False,
) -> dict[str, dict[str, Any]]:
    """Read remediation proposals + hydrated old->new source diffs directly from ``job_remediation_planning``."""
    by_claim: dict[str, dict[str, Any]] = {}

    for loc in _scan_job_attempts(run_root, include_inflight=include_inflight):
        if loc.job_id != "job_remediation_planning":
            continue
        out_root = loc.attempt_dir / "out"
        pdir = out_root / "remediation_proposals"

        summary_candidates = [
            out_root / "remediation_planning_summary" / "remediation-planning.json",
            pdir / "remediation-planning.json",
            pdir / "outcomes.json",
            pdir / "index.json",
        ]
        for idx_path in summary_candidates:
            idoc = read_json_ro(idx_path)
            if not isinstance(idoc, Mapping):
                continue
            rows = idoc.get("outcomes") or idoc.get("proposals") or idoc.get("items") or []
            if isinstance(rows, list):
                for row in rows:
                    if not isinstance(row, Mapping):
                        continue
                    cid = _extract_row_claim_id(row)
                    if not cid:
                        continue
                    entry = by_claim.setdefault(cid, {"claim_id": cid})
                    entry.setdefault("status", str(row.get("status") or "none"))
                    entry.setdefault("reason", str(row.get("reason") or row.get("summary") or ""))

        if not pdir.is_dir():
            continue

        try:
            subdirs = sorted((p for p in pdir.iterdir() if p.is_dir()), key=lambda p: p.name)
        except OSError:
            subdirs = []
        for sdir in subdirs:
            plan_doc = read_json_ro(sdir / "plan.json")
            patch_doc = read_json_ro(sdir / "patch.json")
            src_ctx = read_json_ro(sdir / "source-context.json")
            if not isinstance(plan_doc, Mapping) and not isinstance(patch_doc, Mapping):
                continue
            plan_map = plan_doc if isinstance(plan_doc, Mapping) else {}
            patch_map = patch_doc if isinstance(patch_doc, Mapping) else {}
            cid = _extract_row_claim_id(plan_map) or _extract_row_claim_id(patch_map)
            if not cid and sdir.name.startswith("claim-"):
                cid = sdir.name.strip()
            if not cid:
                continue

            hydrated_files = _hydrate_patch_files(patch_map, src_ctx if isinstance(src_ctx, Mapping) else None)
            entry = by_claim.setdefault(cid, {"claim_id": cid})
            entry["status"] = str(
                plan_map.get("status")
                or entry.get("status")
                or ("proposal_generated" if hydrated_files else "none")
            )
            entry["reason"] = str(plan_map.get("reason") or plan_map.get("summary") or entry.get("reason") or "")
            entry["violated_invariant"] = str(plan_map.get("violated_invariant") or "")
            entry["corrected_invariant"] = str(plan_map.get("corrected_invariant") or "")
            entry["compatibility_effects"] = plan_map.get("compatibility_effects")
            entry["affected_interfaces"] = plan_map.get("affected_interfaces")
            entry["deployment_prerequisites"] = plan_map.get("deployment_prerequisites")
            entry["regression_spec"] = plan_map.get("regression_spec")
            entry["residual_risks"] = plan_map.get("residual_risks")
            entry["validation_checks"] = plan_map.get("validation_checks")
            if hydrated_files:
                entry["patch_files"] = hydrated_files
            else:
                entry.setdefault("patch_files", [])

        for fp in sorted(pdir.glob("*.json")):
            if fp.name in ("remediation-planning.json", "outcomes.json", "index.json"):
                continue
            doc = read_json_ro(fp)
            if not isinstance(doc, Mapping):
                continue
            cid = _extract_row_claim_id(doc)
            if not cid:
                continue
            entry = by_claim.setdefault(cid, {"claim_id": cid})
            entry.setdefault("status", str(doc.get("status") or "proposal_generated"))
            entry.setdefault("reason", str(doc.get("reason") or doc.get("summary") or ""))
            if not entry.get("patch_files") and isinstance(doc.get("patch_files"), list):
                entry["patch_files"] = doc["patch_files"]
    return by_claim


def _normalize_build_comparison(bc: Mapping[str, Any]) -> dict[str, Any]:
    if not bc:
        return {}
    base_raw = bc.get("baseline")
    patch_raw = bc.get("patched")
    base_map = base_raw if isinstance(base_raw, Mapping) else {}
    patch_map = patch_raw if isinstance(patch_raw, Mapping) else {}
    tool_map = bc.get("tool") if isinstance(bc.get("tool"), Mapping) else {}

    base_ec = base_map.get("exit_code") if isinstance(base_map.get("exit_code"), int) else bc.get("baseline_exit_code")
    patch_ec = patch_map.get("exit_code") if isinstance(patch_map.get("exit_code"), int) else bc.get("patched_exit_code")

    base_status = str(bc.get("baseline_status") or "").strip()
    if not base_status:
        if base_ec == 0:
            base_status = "passed"
        elif base_map.get("timed_out"):
            base_status = "timed_out"
        elif isinstance(base_ec, int):
            base_status = "failed"
        elif isinstance(base_raw, str):
            base_status = base_raw

    patch_status = str(bc.get("patched_status") or "").strip()
    if not patch_status:
        if patch_ec == 0:
            patch_status = "passed"
        elif patch_map.get("timed_out"):
            patch_status = "timed_out"
        elif isinstance(patch_ec, int):
            patch_status = "failed"
        elif isinstance(patch_raw, str):
            patch_status = patch_raw

    patched_stderr = (
        str(patch_map["stderr"])
        if isinstance(patch_map.get("stderr"), str)
        else str(bc.get("patched_stderr") or "")
    )
    out: dict[str, Any] = {
        "status": str(bc.get("status") or ""),
        "reason": _cap_text(bc.get("reason"), 4096),
        "compiler": str(tool_map.get("compiler") or bc.get("compiler") or ""),
        "tool": dict(tool_map) if tool_map else {},
        "baseline": {k: v for k, v in base_map.items() if k != "execution_evidence"} if base_map else base_raw,
        "patched": {k: v for k, v in patch_map.items() if k != "execution_evidence"} if patch_map else patch_raw,
        "baseline_exit_code": base_ec,
        "patched_exit_code": patch_ec,
        "patched_stderr": _cap_text(patched_stderr, 4096),
        "baseline_status": base_status,
        "patched_status": patch_status,
    }
    for extra_k in ("delta", "checks_passed", "checks_failed"):
        if extra_k in bc:
            out[extra_k] = bc[extra_k]
    return out


def _normalize_static_checks(sc: Mapping[str, Any]) -> dict[str, Any]:
    if not sc:
        return {}
    spv = sc.get("static_patch_validation") if isinstance(sc.get("static_patch_validation"), Mapping) else {}
    spv_files = spv.get("files") if isinstance(spv.get("files"), list) else []
    parser_val = sc.get("parser") or spv.get("parser")
    if parser_val is None:
        parser_val = next((f.get("parser") for f in spv_files if isinstance(f, Mapping) and f.get("parser")), None)
    syn_val = sc.get("syntax_valid") if "syntax_valid" in sc else spv.get("syntax_valid")
    if syn_val is None:
        syn_val = next((f.get("syntax_valid") for f in spv_files if isinstance(f, Mapping) and f.get("syntax_valid") is not None), None)
    fn_pres = sc.get("function_names_preserved") if "function_names_preserved" in sc else spv.get("function_names_preserved")
    gd_det = sc.get("guard_pattern_detected") if "guard_pattern_detected" in sc else spv.get("guard_pattern_detected")

    return {
        "status": str(sc.get("patched") or sc.get("status") or ""),
        "baseline": sc.get("baseline"),
        "patched": sc.get("patched"),
        "checks": list(sc.get("checks") or []),
        "languages": list(sc.get("languages") or spv.get("languages") or []),
        "parser": parser_val,
        "syntax_valid": syn_val,
        "function_names_preserved": fn_pres,
        "guard_pattern_detected": gd_det,
        "diagnostics": list(sc.get("diagnostics") or []),
    }


def _normalize_semantic_assessment(raw_sem: Any) -> dict[str, Any] | str | None:
    if raw_sem is None:
        return None
    if isinstance(raw_sem, str):
        return _cap_text(raw_sem, 4096)
    if not isinstance(raw_sem, Mapping) or not raw_sem:
        return None
    inner = raw_sem.get("assessment") if isinstance(raw_sem.get("assessment"), Mapping) else raw_sem
    ev_ids = inner.get("evidence_ids") if isinstance(inner.get("evidence_ids"), list) else []
    ev_cnt = int(inner["evidence_count"]) if isinstance(inner.get("evidence_count"), int) else len(ev_ids)
    concerns = inner.get("residual_concerns")
    if not isinstance(concerns, list):
        concerns = raw_sem.get("residual_concerns") if isinstance(raw_sem.get("residual_concerns"), list) else []
    return {
        "decision": str(inner.get("decision") or ""),
        "reason": _cap_text(inner.get("reason"), 4096),
        "residual_concerns": [_cap_text(c, 2048) for c in concerns if c is not None],
        "evidence_count": ev_cnt,
    }


def _read_remediation_validations(
    run_root: Path,
    *,
    include_inflight: bool = False,
) -> dict[str, dict[str, Any]]:
    """Read validation receipts and sidecars directly from ``job_remediation_validation``."""
    by_claim: dict[str, dict[str, Any]] = {}

    for loc in _scan_job_attempts(run_root, include_inflight=include_inflight):
        if loc.job_id != "job_remediation_validation":
            continue
        out_root = loc.attempt_dir / "out"

        sum_doc = read_json_ro(out_root / "remediation_validation_summary" / "remediation-validations.json")
        if isinstance(sum_doc, Mapping):
            rows = sum_doc.get("outcomes") or sum_doc.get("validations") or sum_doc.get("items") or []
            if isinstance(rows, list):
                for row in rows:
                    if not isinstance(row, Mapping):
                        continue
                    cid = _extract_row_claim_id(row)
                    if not cid:
                        continue
                    entry = by_claim.setdefault(cid, {"claim_id": cid})
                    entry["status"] = str(row.get("status") or row.get("validation_status") or "none")
                    entry["reason"] = str(row.get("reason") or row.get("summary") or "")
                    if row.get("semantic_assessment") is not None:
                        entry["semantic_assessment"] = _normalize_semantic_assessment(row["semantic_assessment"])
                    if isinstance(row.get("build_comparison_summary"), Mapping):
                        bc_norm = _normalize_build_comparison(row["build_comparison_summary"])
                        entry["build_comparison_summary"] = bc_norm
                        entry["build_comparison"] = bc_norm

        rdir = out_root / "remediation_validation_receipts"
        if rdir.is_dir():
            try:
                children = sorted(rdir.iterdir(), key=lambda p: p.name)
            except OSError:
                children = []
            for child in children:
                if child.is_dir():
                    vdoc = (
                        read_json_ro(child / "validation.json")
                        or read_json_ro(child / "receipt.json")
                        or read_json_ro(child / "outcome.json")
                    )
                    sem_doc = read_json_ro(child / "semantic-review.json")
                    bld_doc = read_json_ro(child / "build-comparison.json")
                    stc_doc = read_json_ro(child / "static-checks.json")
                    vmap = vdoc if isinstance(vdoc, Mapping) else {}
                    smap = sem_doc if isinstance(sem_doc, Mapping) else {}
                    bmap = bld_doc if isinstance(bld_doc, Mapping) else {}
                    scmap = stc_doc if isinstance(stc_doc, Mapping) else {}
                    cid = _extract_row_claim_id(vmap) or _extract_row_claim_id(smap) or _extract_row_claim_id(bmap)
                    if not cid and child.name.startswith("claim-"):
                        cid = child.name.strip()
                    if not cid:
                        continue
                    entry = by_claim.setdefault(cid, {"claim_id": cid})
                    if vmap.get("status") or vmap.get("validation_status"):
                        entry["status"] = str(vmap.get("status") or vmap.get("validation_status"))
                    if vmap.get("reason") or vmap.get("summary"):
                        entry["reason"] = str(vmap.get("reason") or vmap.get("summary"))
                    if isinstance(vmap.get("checks"), Mapping):
                        entry["validation_gate_checks"] = dict(vmap["checks"])
                    if smap:
                        entry["semantic_assessment"] = _normalize_semantic_assessment(smap)
                    if bmap:
                        bc_norm = _normalize_build_comparison(bmap)
                        entry["build_comparison_summary"] = bc_norm
                        entry["build_comparison"] = bc_norm
                    if scmap:
                        entry["static_checks"] = _normalize_static_checks(scmap)
                elif child.is_file() and child.suffix == ".json":
                    if child.name in ("outcomes.json", "remediation-validations.json", "index.json"):
                        continue
                    doc = read_json_ro(child)
                    if not isinstance(doc, Mapping):
                        continue
                    cid = _extract_row_claim_id(doc)
                    if not cid:
                        continue
                    entry = by_claim.setdefault(cid, {"claim_id": cid})
                    entry.setdefault("status", str(doc.get("status") or doc.get("validation_status") or "none"))
                    entry.setdefault("reason", str(doc.get("reason") or doc.get("summary") or ""))
                    if doc.get("semantic_assessment") is not None:
                        entry["semantic_assessment"] = _normalize_semantic_assessment(doc["semantic_assessment"])
                    if isinstance(doc.get("build_comparison_summary"), Mapping):
                        bc_norm = _normalize_build_comparison(doc["build_comparison_summary"])
                        entry["build_comparison_summary"] = bc_norm
                        entry["build_comparison"] = bc_norm
    return by_claim


def _resolve_poc_file(run_root: Path, cand_dir: Path | None, spec: Any) -> Path | None:
    rel = ""
    if isinstance(spec, Mapping):
        rel = str(spec.get("path") or spec.get("name") or "").strip()
    elif isinstance(spec, str):
        rel = spec.strip()
    if not rel:
        return None
    p_root = run_root / rel
    if p_root.is_file():
        return p_root
    if cand_dir is not None:
        p_cand = cand_dir / rel
        if p_cand.is_file():
            return p_cand
        p_leaf = cand_dir / Path(rel).name
        if p_leaf.is_file():
            return p_leaf
    return None


def _apply_compile_meta(entry: dict[str, Any], cmap: Mapping[str, Any], default_exec_policy: str = "") -> None:
    if not cmap:
        return
    if cmap.get("status") or cmap.get("compile_status"):
        entry["compile_status"] = str(cmap.get("status") or cmap.get("compile_status"))
    if cmap.get("reason"):
        entry["compile_reason"] = _cap_text(cmap.get("reason"), 4096)
    pol = cmap.get("policy") if isinstance(cmap.get("policy"), Mapping) else {}
    if pol.get("verdict"):
        entry["policy_verdict"] = str(pol["verdict"])
    if isinstance(pol.get("violations"), list):
        entry["policy_violations"] = [str(v) for v in pol["violations"] if v is not None]
    if isinstance(cmap.get("diagnostics"), list):
        entry["diagnostics"] = list(cmap["diagnostics"])
    if isinstance(cmap.get("static_check"), Mapping):
        entry["static_check"] = dict(cmap["static_check"])
    if isinstance(cmap.get("symbol_check"), Mapping):
        entry["symbol_check"] = dict(cmap["symbol_check"])
    exec_pol = str(cmap.get("execution_policy") or default_exec_policy or "")
    if exec_pol:
        entry["execution_policy"] = exec_pol


def _clean_poc_readme(raw_readme: str, has_primary_code: bool) -> str:
    txt = _REDACTED_RE.sub("[REDACTED]", raw_readme or "")
    if has_primary_code:
        txt = _README_SOURCE_SECTION_RE.sub("", txt).rstrip()
    return txt[:8000]


def _read_poc_reproducers_bundle(
    run_root: Path,
    *,
    include_inflight: bool = False,
) -> tuple[dict[str, dict[str, Any]], set[str]]:
    """Read PoC candidates, omitted budget claims, standalone reproducers, compile/policy receipts, and READMEs."""
    by_claim: dict[str, dict[str, Any]] = {}
    omitted_claims: set[str] = set()

    for loc in _scan_job_attempts(run_root, include_inflight=include_inflight):
        if loc.job_id != "job_poc_generation":
            continue
        out_root = loc.attempt_dir / "out"
        exec_policy = ""

        sum_doc = read_json_ro(out_root / "poc_generation_summary" / "poc-generation.json")
        if isinstance(sum_doc, Mapping):
            exec_policy = str(sum_doc.get("execution_policy") or sum_doc.get("execution") or "")
            exec_mode = str(sum_doc.get("execution") or exec_policy)
            for om in (sum_doc.get("omitted_claims") or sum_doc.get("omitted") or []):
                if isinstance(om, str) and om.strip():
                    omitted_claims.add(om.strip())
                elif isinstance(om, Mapping) and om.get("claim_id"):
                    omitted_claims.add(str(om["claim_id"]).strip())

            rows = sum_doc.get("outcomes") or sum_doc.get("candidates") or sum_doc.get("items") or []
            if isinstance(rows, list):
                for row in rows:
                    if not isinstance(row, Mapping):
                        continue
                    cid = str(row.get("claim_id") or "").strip()
                    if not cid:
                        continue
                    entry = by_claim.setdefault(cid, {"claim_id": cid})
                    entry["status"] = str(row.get("status") or "none")
                    entry["description"] = _cap_text(row.get("description") or row.get("summary") or "", 4096)
                    entry["reason"] = _cap_text(row.get("reason") or "", 4096)
                    entry["execution"] = str(row.get("execution") or exec_mode)
                    entry["execution_policy"] = exec_policy
                    entry["runtime_verified"] = bool(row.get("runtime_verified"))
                    entry["compile_status"] = str(row.get("compile_status") or "")

                    rfiles = row.get("files") if isinstance(row.get("files"), Mapping) else {}
                    src_p = _resolve_poc_file(run_root, None, rfiles.get("source"))
                    cand_dir_hint = src_p.parent if src_p is not None else None
                    if src_p is not None:
                        try:
                            full_code = src_p.read_text(encoding="utf-8", errors="replace")
                            entry["code"] = full_code
                            entry["code_snippet"] = full_code[:8000]
                            entry["code_filename"] = src_p.name
                        except OSError:
                            pass
                    comp_p = _resolve_poc_file(run_root, cand_dir_hint, rfiles.get("compile"))
                    if comp_p is not None:
                        cdoc = read_json_ro(comp_p)
                        if isinstance(cdoc, Mapping):
                            _apply_compile_meta(entry, cdoc, exec_policy)
                    rd_p = _resolve_poc_file(run_root, cand_dir_hint, rfiles.get("readme"))
                    if rd_p is not None:
                        try:
                            raw_rd = rd_p.read_text(encoding="utf-8", errors="replace")
                            entry["_raw_readme"] = raw_rd
                        except OSError:
                            pass

        pdir = out_root / "poc_reproducers"
        if pdir.is_dir():
            cand_container = pdir / "candidates"
            scan_items: list[Path] = []
            try:
                if cand_container.is_dir():
                    scan_items.extend(sorted(cand_container.iterdir(), key=lambda p: p.name))
                    scan_items.extend(sorted((p for p in pdir.iterdir() if p.is_file() and p.suffix == ".json"), key=lambda p: p.name))
                else:
                    scan_items.extend(sorted(pdir.iterdir(), key=lambda p: p.name))
            except OSError:
                scan_items = []

            for child in scan_items:
                if child.is_dir():
                    slim = read_json_ro(child / "slim_reproducer.json") or read_json_ro(child / "candidate.json")
                    comp = read_json_ro(child / "compile.json")
                    prov = read_json_ro(child / "provenance.json")
                    smap = slim if isinstance(slim, Mapping) else {}
                    cmap = comp if isinstance(comp, Mapping) else {}
                    pmap = prov if isinstance(prov, Mapping) else {}

                    explicit_cid = str(
                        smap.get("claim_id") or cmap.get("claim_id") or pmap.get("claim_id") or ""
                    ).strip()
                    if explicit_cid:
                        cid = explicit_cid
                    elif child.name.startswith("claim-"):
                        cid = child.name.strip()
                    else:
                        continue

                    entry = by_claim.setdefault(cid, {"claim_id": cid})
                    if smap.get("status") and not entry.get("status"):
                        entry["status"] = str(smap["status"])
                    if smap.get("description") and not entry.get("description"):
                        entry["description"] = _cap_text(smap["description"], 4096)
                    if smap.get("reason") and not entry.get("reason"):
                        entry["reason"] = _cap_text(smap["reason"], 4096)

                    if smap.get("one_line_command"):
                        entry["one_line_command"] = str(smap["one_line_command"])
                    if smap.get("entrypoint"):
                        entry["entrypoint"] = str(smap["entrypoint"])
                    if smap.get("control_entrypoint"):
                        entry["control_entrypoint"] = str(smap["control_entrypoint"])

                    _apply_compile_meta(entry, cmap, exec_policy)

                    pfiles = pmap.get("files") if isinstance(pmap.get("files"), Mapping) else {}
                    try:
                        code_files = sorted(
                            (p for p in child.iterdir() if p.is_file() and p.suffix.lower() in _CODE_EXTS),
                            key=lambda p: p.name,
                        )
                    except OSError:
                        code_files = []

                    slim_fname = str(smap.get("file_name") or "").strip()
                    standalone_files = [
                        p for p in code_files
                        if p.stem.lower().startswith("repro_standalone") or (slim_fname and p.name == slim_fname)
                    ]
                    primary_files = [p for p in code_files if p not in standalone_files]
                    primary_files.sort(key=lambda p: (0 if p.name.lower().startswith("poc_") else 1, p.name))

                    if not entry.get("code"):
                        prov_src = _resolve_poc_file(run_root, child, pfiles.get("source"))
                        chosen_src = prov_src or (primary_files[0] if primary_files else (standalone_files[0] if standalone_files else None))
                        if chosen_src is not None:
                            try:
                                full_code = chosen_src.read_text(encoding="utf-8", errors="replace")
                                entry["code"] = full_code
                                entry["code_snippet"] = full_code[:8000]
                                entry["code_filename"] = chosen_src.name
                            except OSError:
                                pass

                    if not entry.get("standalone_code"):
                        prov_slim = _resolve_poc_file(run_root, child, pfiles.get("slim_reproducer"))
                        chosen_slim = prov_slim or (standalone_files[0] if standalone_files else None)
                        if chosen_slim is not None:
                            try:
                                entry["standalone_code"] = chosen_slim.read_text(encoding="utf-8", errors="replace")
                                entry["standalone_filename"] = chosen_slim.name
                            except OSError:
                                pass
                        elif isinstance(smap.get("source"), str) and smap["source"].strip():
                            src_val = smap["source"]
                            maybe_p = _resolve_poc_file(run_root, child, src_val)
                            if maybe_p is not None:
                                try:
                                    entry["standalone_code"] = maybe_p.read_text(encoding="utf-8", errors="replace")
                                    entry["standalone_filename"] = maybe_p.name
                                except OSError:
                                    pass
                            else:
                                entry["standalone_code"] = src_val
                                entry["standalone_filename"] = slim_fname or "repro_standalone"

                    readme_path = child / "README.md"
                    if readme_path.is_file():
                        try:
                            entry["_raw_readme"] = readme_path.read_text(encoding="utf-8", errors="replace")
                        except OSError:
                            pass

                elif child.is_file() and child.suffix == ".json":
                    doc = read_json_ro(child)
                    if not isinstance(doc, Mapping) or not doc.get("claim_id"):
                        continue
                    cid = str(doc["claim_id"]).strip()
                    if not cid:
                        continue
                    entry = by_claim.setdefault(cid, {"claim_id": cid})
                    entry.setdefault("status", str(doc.get("status") or "artifact_generated"))
                    entry.setdefault("description", _cap_text(doc.get("description") or doc.get("summary") or "", 4096))
                    entry.setdefault("reason", _cap_text(doc.get("reason") or "", 4096))
                    if doc.get("code") or doc.get("code_snippet"):
                        raw_c = str(doc.get("code") or doc.get("code_snippet") or "")
                        entry["code"] = raw_c
                        entry["code_snippet"] = raw_c[:8000]
                        entry["code_filename"] = str(doc.get("code_filename") or child.stem)

    for entry in by_claim.values():
        for key in ("code", "standalone_code"):
            if entry.get(key):
                entry[key] = redact_source_for_display(str(entry[key]))
        if entry.get("code"):
            entry["code_snippet"] = entry["code"][:8000]
        raw_rd = entry.pop("_raw_readme", None)
        if isinstance(raw_rd, str) and raw_rd:
            entry["readme_snippet"] = _clean_poc_readme(redact_arguments_for_people(raw_rd, prose=True), bool(entry.get("code")))

    return by_claim, omitted_claims


def _read_poc_reproducers(
    run_root: Path,
    *,
    include_inflight: bool = False,
) -> dict[str, dict[str, Any]]:
    """Read PoC candidates, compile receipts, READMEs, and companion source files from ``job_poc_generation``."""
    by_claim, _omitted = _read_poc_reproducers_bundle(run_root, include_inflight=include_inflight)
    return by_claim


def _merge_tracker_rows(existing: dict[str, Any], incoming: Mapping[str, Any]) -> dict[str, Any]:
    """Merge duplicate tracker rows sharing a ``claim_id`` without overwriting non-empty stances or lists."""
    merged = dict(existing)
    disc_set = list(merged.get("_discovery_sources") or [])
    for ds_cand in (existing.get("discovery_source"), incoming.get("discovery_source")):
        if isinstance(ds_cand, str) and ds_cand.strip() and ds_cand.strip() not in disc_set:
            disc_set.append(ds_cand.strip())
    if disc_set:
        merged["_discovery_sources"] = disc_set

    for list_k in (
        "affected_locations",
        "affected_symbols",
        "asvs_sections",
        "cited_labels",
        "sast_tools",
        "sast_rules",
        "tools",
        "rule_ids",
        "all_cwes",
        "claim_ids",
    ):
        a_list = merged.get(list_k) if isinstance(merged.get(list_k), list) else []
        b_list = incoming.get(list_k) if isinstance(incoming.get(list_k), list) else []
        if a_list or b_list:
            combined: list[Any] = []
            for item in [*a_list, *b_list]:
                if item is not None and item != "" and item not in combined:
                    combined.append(item)
            merged[list_k] = combined

    if incoming.get("club_and_hunt_both") or merged.get("club_and_hunt_both") or len(disc_set) > 1:
        merged["club_and_hunt_both"] = True

    ov_a = str(merged.get("sast_overlap") or "").strip().lower()
    ov_b = str(incoming.get("sast_overlap") or "").strip().lower()
    if ov_b == "sast_corroborated" or ov_a == "sast_corroborated":
        merged["sast_overlap"] = "sast_corroborated"
    elif not ov_a and ov_b:
        merged["sast_overlap"] = incoming.get("sast_overlap")

    sev_a = _norm_sev(merged.get("severity"))
    sev_b = _norm_sev(incoming.get("severity"))
    if SEV_RANK.get(sev_b, 9) < SEV_RANK.get(sev_a, 9):
        merged["severity"] = incoming.get("severity")

    for k, v in incoming.items():
        if k in merged and merged[k] not in (None, "", [], {}):
            cur_s = str(merged[k]).strip().lower() if isinstance(merged[k], str) else ""
            inc_s = str(v).strip().lower() if isinstance(v, str) else ""
            if cur_s == "pending" and inc_s and inc_s != "pending":
                merged[k] = v
            continue
        if v not in (None, "", [], {}):
            merged[k] = v
    return merged


def _resolve_asvs_sections_and_titles(
    raw_sections: Sequence[str],
    raw_asvs_data: Any,
    cwe_candidates: Sequence[str],
    crosswalk: Any | None,
) -> tuple[list[str], list[str]]:
    sections: list[str] = []
    for s in raw_sections or ():
        sc = str(s or "").strip()
        if sc and sc not in ("no-cwe", "no-link") and sc not in sections:
            sections.append(sc)

    titles: list[str] = []
    if isinstance(raw_asvs_data, str):
        for part in raw_asvs_data.split("|"):
            sc = part.strip()
            if sc and sc not in ("no-cwe", "no-link") and sc not in sections:
                sections.append(sc)
    elif isinstance(raw_asvs_data, list):
        for item in raw_asvs_data:
            if isinstance(item, Mapping):
                sec = str(item.get("section") or "").strip()
                ttl = str(item.get("title") or "").strip()
                if sec and sec not in sections:
                    sections.append(sec)
                lbl = f"{sec} {ttl}".strip()
                if lbl and lbl not in titles:
                    titles.append(lbl)

    if crosswalk is not None:
        matches_by_sec: dict[str, Any] = {}
        try:
            valid_cwes = [c for c in cwe_candidates if c and c != "Unmapped"]
            if valid_cwes:
                for m in crosswalk.lookup(valid_cwes):
                    matches_by_sec[m.section_id] = m
                    if m.section_id not in sections:
                        sections.append(m.section_id)
        except Exception:
            matches_by_sec = {}

        sec_titles_map = getattr(crosswalk, "section_titles", {}) or {}
        if not titles:
            for sec_id in sections:
                m = matches_by_sec.get(sec_id)
                sec_title = (getattr(m, "title", "") if m is not None else "") or sec_titles_map.get(sec_id, "")
                reqs = getattr(m, "requirements", ()) if m is not None else ()
                if reqs:
                    lbl = f"{sec_id} {sec_title} ({', '.join(reqs[:6])})".strip()
                else:
                    lbl = f"{sec_id} {sec_title}".strip()
                if lbl and lbl not in titles:
                    titles.append(lbl)

    return sections, titles


def _clean_tracker_stance(val: Any, isr_sealed: bool) -> str:
    if val is None or isinstance(val, Mapping):
        return ""
    s = str(val).strip()
    if isr_sealed and s.lower() == "pending":
        return ""
    return s


def _set_aside_label(row: Mapping[str, Any]) -> str:
    """What a lead is called that the filter before vetting set aside; empty for every other row."""
    from appsec_review.review.team_contracts import SAST_SET_ASIDE_PREFIX
    from appsec_review.review.verification_queue import SET_ASIDE_LABELS

    stage = str(row.get("live_stage") or "")
    if not stage.startswith(SAST_SET_ASIDE_PREFIX):
        return ""
    return f"Unclear: {SET_ASIDE_LABELS[stage.removeprefix(SAST_SET_ASIDE_PREFIX)]}"


def _scope_notes(run_root: Path) -> list[str]:
    """The totals of the filter before vetting and of the OWASP controls, for a run with a published review."""
    from appsec_review.jobs.review_scope_view import review_scope
    from appsec_review.reporting.review_scope import ATTACHED, summary_line
    from appsec_review.review.models import IntegrityError
    from appsec_review.runtime.artifacts import completed_instances

    try:
        if not completed_instances(run_root, "job_inference_security_review"):
            return []
        scope = review_scope(run_root)
    except (IntegrityError, OSError, ValueError, KeyError) as exc:
        return [f"How many issues were not examined further could not be read ({type(exc).__name__})."]
    return [line for line in (summary_line({ATTACHED: scope}), scope["owasp"]["statement"]) if line]


def extract_findings_bundle(
    run_root: Path,
    *,
    trackers: Mapping[str, Any] | None = None,
    include_inflight: bool = False,
    repository_root: Path | None = None,
) -> dict[str, Any]:
    """Build the unified developer-findings bundle directly from sealed job outputs and 3 live trackers."""
    root = Path(run_root).resolve()
    provenance_notes: list[str] = []

    resolved_cfg = read_json_ro(root / "data" / "configuration" / "resolved.json")
    cfg_map = resolved_cfg if isinstance(resolved_cfg, Mapping) else {}
    run_doc = read_json_ro(root / "run.json")
    run_map = run_doc if isinstance(run_doc, Mapping) else {}
    cfg_facts = _extract_resolved_config_facts(root, cfg_map, run_map)

    if trackers is None:
        loaded_trackers, _ = _load_trackers_ro(
            root,
            include_inflight=include_inflight,
            repository_root=repository_root,
            provenance_notes=provenance_notes,
        )
    else:
        loaded_trackers = dict(trackers)

    crosswalk: Any | None = None
    try:
        from appsec_review.reporting._tracker_common import load_asvs_crosswalk

        crosswalk = load_asvs_crosswalk(repository_root)
    except Exception:
        crosswalk = None

    sast_raw = loaded_trackers.get("critical_sast") if isinstance(loaded_trackers.get("critical_sast"), Mapping) else {}
    hunt_raw = loaded_trackers.get("hunt_and_blind") if isinstance(loaded_trackers.get("hunt_and_blind"), Mapping) else {}
    ver_raw = loaded_trackers.get("verifier_leads") if isinstance(loaded_trackers.get("verifier_leads"), Mapping) else {}

    isr_by_claim, attack_chains, claim_meta, isr_sealed = _read_isr_bundle(root, include_inflight=include_inflight)
    rem_by_claim = _read_remediation_proposals(root, include_inflight=include_inflight)
    val_by_claim = _read_remediation_validations(root, include_inflight=include_inflight)
    poc_by_claim, poc_omitted_claims = _read_poc_reproducers_bundle(root, include_inflight=include_inflight)
    poc_authoritative = bool(poc_by_claim or poc_omitted_claims)

    sast_by_claim: dict[str, dict[str, Any]] = {}
    sast_unclaimed: list[Mapping[str, Any]] = []
    for s in sast_raw.get("findings") or []:
        if not isinstance(s, Mapping):
            continue
        cids = s.get("claim_ids") or []
        if isinstance(cids, list) and cids:
            for raw_cid in cids:
                scid = str(raw_cid or "").strip()
                if not scid:
                    continue
                if scid in sast_by_claim:
                    sast_by_claim[scid] = _merge_tracker_rows(sast_by_claim[scid], s)
                else:
                    sast_by_claim[scid] = dict(s)
        else:
            sast_unclaimed.append(s)

    hunt_by_claim: dict[str, dict[str, Any]] = {}
    for h in hunt_raw.get("vulnerabilities") or []:
        if not isinstance(h, Mapping):
            continue
        cid = str(h.get("claim_id") or "").strip()
        if not cid:
            continue
        if cid in hunt_by_claim:
            hunt_by_claim[cid] = _merge_tracker_rows(hunt_by_claim[cid], h)
        else:
            hunt_by_claim[cid] = _merge_tracker_rows({}, h)

    ver_by_claim: dict[str, dict[str, Any]] = {}
    for v in ver_raw.get("leads") or []:
        if not isinstance(v, Mapping):
            continue
        cid = str(v.get("claim_id") or "").strip()
        if not cid:
            continue
        if cid in ver_by_claim:
            ver_by_claim[cid] = _merge_tracker_rows(ver_by_claim[cid], v)
        else:
            ver_by_claim[cid] = dict(v)

    all_cids = sorted(
        set(isr_by_claim)
        | set(rem_by_claim)
        | set(val_by_claim)
        | set(poc_by_claim)
        | set(sast_by_claim)
        | set(hunt_by_claim)
        | set(ver_by_claim)
    )

    findings: list[dict[str, Any]] = []
    for cid in all_cids:
        isr = isr_by_claim.get(cid) or {}
        meta = claim_meta.get(cid) or {}
        rem = rem_by_claim.get(cid) or {}
        val = val_by_claim.get(cid) or {}
        poc = poc_by_claim.get(cid) or {}
        sast = sast_by_claim.get(cid) or {}
        hunt = hunt_by_claim.get(cid) or {}
        ver = ver_by_claim.get(cid) or {}

        # Authoritative per-claim adjudication state FIRST (never letting multi-claim SAST fan-out override!)
        auth_state = str(meta.get("adjudicated_state") or isr.get("state") or "").strip().lower()
        if auth_state in ("confirmed", "supported"):
            triage_status = "real_issue"
        elif auth_state in ("contradicted", "not_reachable", "not_exploitable_in_observed_configuration", "out_of_scope"):
            triage_status = "not_an_issue"
        elif auth_state in ("insufficient_evidence", "coverage_gap", "proposed"):
            triage_status = "unclear"
        else:
            raw_triage = str(hunt.get("status") or ver.get("status") or sast.get("status") or "").strip().lower()
            if raw_triage in ("real_issue", "confirmed"):
                triage_status = "real_issue"
            elif raw_triage in ("not_an_issue", "false_positive", "dismissed"):
                triage_status = "not_an_issue"
            elif raw_triage in ("undetermined", "unclear", "unresolved"):
                triage_status = "unclear"
            elif rem.get("status") == "proposal_generated":
                triage_status = "real_issue"
            else:
                triage_status = "unclear"

        triage_label = {
            "real_issue": "Real issue",
            "not_an_issue": "Not an issue",
            "unclear": _set_aside_label(sast) or _set_aside_label(ver) or "Unclear",
        }[triage_status]

        adjudicated_state = (
            auth_state
            or str(hunt.get("adjudicated_state") or ver.get("adjudicated_state") or "").strip()
            or (
                str(sast.get("adjudicated_state") or "").strip()
                if len(sast.get("claim_ids") or []) <= 1
                else ""
            )
        )

        # Discovery lane & blind-only vs SAST-corroborated
        disc_sources = list(hunt.get("_discovery_sources") or [])
        disc_src = str(hunt.get("discovery_source") or "")
        if hunt:
            if any("isr" in ds for ds in disc_sources) or isr.get("origin_source") == "isr" and "club" not in disc_src:
                lane = "ISR Blind Hunt"
                lane_key = "isr_blind"
            elif "club" in disc_src or any("club" in ds for ds in disc_sources):
                lane = "Independent Hunt Club"
                lane_key = "hunt_club"
            else:
                lane = "ISR Blind Hunt"
                lane_key = "isr_blind"
            raw_ov = str(hunt.get("sast_overlap") or "").strip().lower()
            sast_overlap = (raw_ov == "sast_corroborated") or (raw_ov != "blind_only" and bool(sast))
            overlap_tag = "SAST-Corroborated" if sast_overlap else "Blind-Only"
        elif sast or isr.get("lane") == "lead":
            lane = "SAST Lead Review"
            lane_key = "sast_lead"
            sast_overlap = True
            overlap_tag = "SAST Lead"
        elif ver or isr.get("origin_source") == "independent_club_verification":
            lane = "Independent Hunt Club"
            lane_key = "hunt_club"
            sast_overlap = False
            overlap_tag = "Blind-Only"
        else:
            lane = "ISR Finding"
            lane_key = "isr_blind"
            sast_overlap = False
            overlap_tag = "Blind-Only"

        locs: list[str] = []
        for src_locs in (
            hunt.get("affected_locations"),
            ver.get("affected_locations"),
            [sast.get("location")] if sast.get("location") else [],
            [ev.get("locator", "").split("#")[0] for ev in (isr.get("evidence_preview") or meta.get("evidence_preview") or []) if isinstance(ev, Mapping) and ev.get("locator")],
            [pf.get("path") for pf in (rem.get("patch_files") or []) if isinstance(pf, Mapping) and pf.get("path")],
        ):
            for loc_item in src_locs or []:
                if loc_item and str(loc_item) not in locs:
                    locs.append(str(loc_item))

        primary_loc = locs[0] if locs else ""
        file_path, line_num = _parse_file_line(primary_loc)
        if file_path and "-" in str(primary_loc.split(":")[1] if ":" in primary_loc else "") and line_num is None:
            m_rng = re.match(r"^([^:]+):(\d+)", primary_loc)
            if m_rng:
                file_path = m_rng.group(1).replace("\\", "/")
                line_num = int(m_rng.group(2))
        if not file_path and sast.get("path"):
            file_path = str(sast["path"]).replace("\\", "/")
            line_num = sast.get("line") if isinstance(sast.get("line"), int) else None
        if not file_path and rem.get("patch_files"):
            pf0 = rem["patch_files"][0]
            if isinstance(pf0, Mapping):
                file_path = str(pf0.get("path") or "").replace("\\", "/")
                eds = pf0.get("edits") or []
                ed0 = eds[0] if eds and isinstance(eds[0], Mapping) else {}
                line_num = ed0.get("start_line") if isinstance(ed0.get("start_line"), int) else None
                primary_loc = f"{file_path}:{line_num}" if line_num else file_path

        component = _derive_component(file_path, str(sast.get("component") or ""))
        language = _language_from_path(file_path)

        symbols: list[str] = []
        for src_syms in (
            hunt.get("affected_symbols"),
            ver.get("affected_symbols"),
            [sast.get("symbol")] if sast.get("symbol") else [],
        ):
            for sy in src_syms or []:
                if sy and str(sy) not in symbols:
                    symbols.append(str(sy))

        cwe_id = _extract_cwe(
            hunt.get("cwe_id"),
            sast.get("cwe_id"),
            ver.get("cwe_id"),
            isr.get("title"),
            sast.get("all_cwes"),
        ) or "Unmapped"

        raw_asvs_secs: list[str] = []
        for src_a in (hunt.get("asvs_sections"), sast.get("asvs_sections"), ver.get("asvs_sections")):
            for a in src_a or []:
                if a and str(a) not in raw_asvs_secs:
                    raw_asvs_secs.append(str(a))
        raw_asvs_data = hunt.get("asvs_data") or sast.get("asvs_data") or ver.get("asvs_data") or []
        cwe_cands = [cwe_id, *(str(x) for x in (sast.get("all_cwes") or []) if x)]
        asvs_sections, asvs_titles = _resolve_asvs_sections_and_titles(
            raw_asvs_secs, raw_asvs_data, cwe_cands, crosswalk
        )

        tech_sev_raw = isr.get("technical_severity")
        if isr.get("finding_package_id"):
            severity = _norm_sev(tech_sev_raw or isr.get("technical_severity_floor"))
        else:
            severity = _norm_sev(
                tech_sev_raw or isr.get("technical_severity_floor") or hunt.get("severity") or sast.get("severity") or ver.get("severity"),
            )

        raw_title = (
            hunt.get("topic")
            or ver.get("topic")
            or sast.get("vuln_class")
            or isr.get("title")
            or f"Finding {cid[:12]}"
        )
        title = _cap_text(raw_title, 512)
        display_title = f"{title} ({cwe_id})" if (cwe_id != "Unmapped" and cwe_id not in title) else title

        summary_txt = _cap_text(
            hunt.get("summary")
            or meta.get("red_statement")
            or sast.get("summary")
            or ver.get("security_predicate")
            or rem.get("reason")
            or "",
            8192,
        )
        rationale_txt = _cap_text(
            hunt.get("rationale")
            or ver.get("rationale")
            or meta.get("verifier_rationale")
            or sast.get("rationale")
            or "",
            8192,
        )
        red_statement = _cap_text(meta.get("red_statement") or isr.get("red_statement") or summary_txt, 8192)

        blue_stance = str(
            meta.get("blue_stance")
            or _clean_tracker_stance(hunt.get("blue_stance") or sast.get("blue_stance"), isr_sealed)
            or ""
        ).strip()
        blue_challenge = _cap_text(
            _clean_tracker_stance(hunt.get("blue_challenge") or ver.get("club_challenge"), isr_sealed)
            or meta.get("blue_classification")
            or blue_stance,
            4096,
        )
        blue_rationale = _cap_text(
            meta.get("blue_rationale")
            or _clean_tracker_stance(hunt.get("blue_rationale"), isr_sealed),
            8192,
        )

        verifier_stance = str(
            meta.get("verifier_stance")
            or _clean_tracker_stance(
                hunt.get("verifier_stance") or sast.get("verifier_stance") or ver.get("verifier_stance"),
                isr_sealed,
            )
            or ""
        ).strip()
        verifier_rationale = _cap_text(meta.get("verifier_rationale") or "", 8192)

        verifier_independent = meta.get("verifier_independent")
        if verifier_independent is None:
            verifier_independent = isr.get("verifier_independent")
        if verifier_independent is None:
            verifier_independent = hunt.get("verifier_independent")
        if verifier_independent is None:
            verifier_independent = ver.get("verifier_independent")

        jv_v = str(meta.get("judge_verdict") or isr.get("judge_verdict") or "").strip()
        jv_r = str(meta.get("judge_rationale") or isr.get("judge_rationale") or "").strip()
        jv_dis = bool(meta.get("judge_disagrees") or isr.get("judge_disagrees"))
        if not jv_v:
            for raw_jv_cand in (hunt.get("judge_verdict"), sast.get("judge_verdict"), ver.get("judge_verdict")):
                if raw_jv_cand is not None and raw_jv_cand != "":
                    jv_v, cand_r, cand_d = _normalize_judge_verdict(raw_jv_cand, isr_sealed=isr_sealed)
                    if cand_r and not jv_r:
                        jv_r = cand_r
                    jv_dis = jv_dis or cand_d
                    if jv_v:
                        break
        if not jv_r and hunt.get("judge_rationale"):
            jv_r = _clean_tracker_stance(hunt.get("judge_rationale"), isr_sealed)

        cited_labels = list(hunt.get("cited_labels") or ver.get("cited_labels") or [])
        cited_summary = _cap_text(hunt.get("cited_summary") or ver.get("cited_summary") or "", 4096)
        sast_tools = sorted(set(list(hunt.get("sast_tools") or []) + list(sast.get("tools") or [])))
        sast_rules = sorted(set(list(hunt.get("sast_rules") or []) + list(sast.get("rule_ids") or [])))
        review_area = str(hunt.get("review_area") or ver.get("review_area") or "").strip()
        proposing_team = str(ver.get("proposing_team") or hunt.get("proposing_actor") or "").strip()

        rem_status = str(rem.get("status") or "none")
        val_status = str(val.get("status") or "none")
        diff_obj = _build_unified_diff(rem.get("patch_files") or [])

        poc_omitted_by_budget = cid in poc_omitted_claims
        if poc_authoritative:
            poc_status = str(poc.get("status") or "none").strip()
        else:
            poc_status = str(
                poc.get("status")
                or hunt.get("poc_status")
                or sast.get("poc_status")
                or ver.get("poc_status")
                or "none"
            ).strip()
        if poc_status in ("", "None", "null"):
            poc_status = "none"

        poc_code_full = str(poc.get("code") or poc.get("code_snippet") or "")
        poc_code_snip = str(poc.get("code_snippet") or poc_code_full[:8000])[:8000]
        poc_standalone_code = str(poc.get("standalone_code") or "")
        poc_standalone_fname = str(poc.get("standalone_filename") or "")
        has_poc_code = bool(poc_code_snip or poc_standalone_code)

        ev_preview = list(isr.get("evidence_preview") or meta.get("evidence_preview") or [])
        de_count = int(isr.get("direct_evidence_count") or 0)
        ae_count = int(isr.get("analyst_assessed_evidence_count") or 0)
        if de_count == 0 and ae_count == 0 and ev_preview:
            de_count = sum(1 for e in ev_preview if str(e.get("admissibility") or "").startswith("direct"))
            ae_count = len(ev_preview) - de_count

        bc_dict = (
            dict(val["build_comparison"])
            if isinstance(val.get("build_comparison"), Mapping)
            else (
                dict(val["build_comparison_summary"])
                if isinstance(val.get("build_comparison_summary"), Mapping)
                else {}
            )
        )

        rec: dict[str, Any] = {
            "claim_id": cid,
            "short_id": cid.replace("claim-", "")[:8].upper(),
            "finding_package_id": str(
                isr.get("finding_package_id") or hunt.get("finding_package_id") or ver.get("finding_package_id") or ""
            ),
            "title": display_title,
            "short_title": title,
            "triage_status": triage_status,
            "triage_label": triage_label,
            "adjudicated_state": adjudicated_state,
            "severity": severity,
            "technical_severity": _norm_sev(tech_sev_raw) if tech_sev_raw else None,
            "technical_severity_floor": str(isr.get("technical_severity_floor") or ""),
            "severity_color": SEV_COLORS.get(severity, "#475569"),
            "ship_block_status": str(isr.get("ship_block_status") or ""),
            "ship_block_reasons": list(isr.get("ship_block_reasons") or []),
            "cwe_id": cwe_id,
            "asvs_sections": asvs_sections,
            "asvs_titles": asvs_titles,
            "lane": lane,
            "lane_key": lane_key,
            "sast_overlap": sast_overlap,
            "overlap_tag": overlap_tag,
            "club_and_hunt_both": bool(hunt.get("club_and_hunt_both")),
            "sast_tools": sast_tools,
            "sast_rules": sast_rules[:12],
            "component": component,
            "language": language,
            "review_area": review_area,
            "proposing_team": proposing_team,
            "file_path": file_path,
            "line": line_num,
            "primary_location": primary_loc or file_path or "Unresolved location",
            "affected_locations": locs[:12],
            "affected_symbols": symbols[:10],
            "summary": summary_txt,
            "rationale": rationale_txt,
            "red_statement": red_statement,
            "blue_stance": blue_stance,
            "blue_challenge": blue_challenge,
            "blue_rationale": blue_rationale,
            "verifier_stance": verifier_stance,
            "verifier_rationale": verifier_rationale,
            "verifier_independent": verifier_independent,
            "judge_verdict": jv_v,
            "judge_rationale": _cap_text(jv_r, 8192),
            "judge_disagrees": jv_dis,
            "cited_labels": cited_labels[:16],
            "cited_summary": cited_summary,
            "direct_evidence_count": de_count,
            "analyst_evidence_count": ae_count,
            "evidence_preview": ev_preview,
            "attack_chains": list(isr.get("attack_chains") or meta.get("attack_chains") or []),
            "remediation_status": rem_status,
            "remediation_reason": _cap_text(rem.get("reason"), 8192),
            "violated_invariant": _cap_text(rem.get("violated_invariant"), 8192),
            "corrected_invariant": _cap_text(rem.get("corrected_invariant"), 8192),
            "compatibility_effects": rem.get("compatibility_effects"),
            "affected_interfaces": rem.get("affected_interfaces"),
            "deployment_prerequisites": rem.get("deployment_prerequisites"),
            "regression_spec": rem.get("regression_spec"),
            "residual_risks": rem.get("residual_risks"),
            "validation_checks": rem.get("validation_checks"),
            "diff": diff_obj,
            "has_patch": diff_obj["file_count"] > 0,
            "validation_status": val_status,
            "validation_label": VAL_LABELS.get(val_status, val_status),
            "validation_color": VAL_COLORS.get(val_status, "#64748B"),
            "validation_reason": _cap_text(val.get("reason"), 8192),
            "validation_gate_checks": dict(val["validation_gate_checks"]) if isinstance(val.get("validation_gate_checks"), Mapping) else {},
            "semantic_assessment": val.get("semantic_assessment"),
            "static_checks": dict(val["static_checks"]) if isinstance(val.get("static_checks"), Mapping) else {},
            "build_comparison": bc_dict,
            "poc_status": poc_status,
            "poc_omitted_by_budget": poc_omitted_by_budget,
            "poc_label": POC_LABELS.get(poc_status, poc_status),
            "poc_color": POC_COLORS.get(poc_status, "#94A3B8"),
            "poc_description": _cap_text(poc.get("description"), 4096),
            "poc_reason": _cap_text(poc.get("reason"), 4096),
            "poc_execution": str(poc.get("execution") or ""),
            "poc_runtime_verified": bool(poc.get("runtime_verified")),
            "poc_compile_status": str(poc.get("compile_status") or ""),
            "poc_compile_reason": _cap_text(poc.get("compile_reason"), 4096),
            "poc_policy_verdict": str(poc.get("policy_verdict") or ""),
            "poc_policy_violations": list(poc.get("policy_violations") or []),
            "poc_code": poc_code_full,
            "poc_code_snippet": poc_code_snip,
            "poc_code_filename": str(poc.get("code_filename") or ""),
            "poc_standalone_code": poc_standalone_code,
            "poc_standalone_filename": poc_standalone_fname,
            "poc_one_line_command": str(poc.get("one_line_command") or ""),
            "poc_entrypoint": str(poc.get("entrypoint") or ""),
            "poc_control_entrypoint": str(poc.get("control_entrypoint") or ""),
            "poc_readme": str(poc.get("readme_snippet") or "")[:8000],
            "has_poc_code": has_poc_code,
        }
        effort_label, points = _estimate_effort(rec)
        rec["effort_label"] = effort_label
        rec["story_points"] = points
        findings.append(rec)

    # Unclaimed SAST tracker rows
    for idx, s in enumerate(sast_unclaimed):
        fpath = str(s.get("path") or "").replace("\\", "/")
        lnum = s.get("line") if isinstance(s.get("line"), int) else None
        sev = _norm_sev(s.get("severity"))
        cwe = _extract_cwe(s.get("cwe_id"), s.get("all_cwes")) or "Unmapped"
        raw_t = str(s.get("status") or "undetermined").strip().lower()
        triage = (
            "real_issue"
            if raw_t in ("real_issue", "confirmed")
            else ("not_an_issue" if raw_t in ("not_an_issue", "false_positive", "dismissed") else "unclear")
        )
        fnum = s.get("finding_number", idx)
        short_num = f"{int(fnum):02d}" if isinstance(fnum, int) else str(fnum)
        vclass = _cap_text(s.get("vuln_class") or "SAST Lead", 512)
        u_cwes = [cwe, *(str(x) for x in (s.get("all_cwes") or []) if x)]
        u_asvs_secs, u_asvs_titles = _resolve_asvs_sections_and_titles(
            list(s.get("asvs_sections") or []),
            s.get("asvs_data"),
            u_cwes,
            crosswalk,
        )
        u_jv, u_jrat, u_jdis = _normalize_judge_verdict(s.get("judge_verdict"), isr_sealed=isr_sealed)
        findings.append(
            {
                "claim_id": f"sast-unclaimed-{fnum}",
                "short_id": f"SAST-{short_num}",
                "finding_package_id": "",
                "title": f"{vclass} ({cwe})" if cwe != "Unmapped" else vclass,
                "short_title": vclass,
                "triage_status": triage,
                "triage_label": {"real_issue": "Real issue", "not_an_issue": "Not an issue",
                                 "unclear": _set_aside_label(s) or "Unclear"}[triage],
                "adjudicated_state": str(s.get("adjudicated_state") or ""),
                "severity": sev,
                "technical_severity": None,
                "technical_severity_floor": "",
                "severity_color": SEV_COLORS.get(sev, "#475569"),
                "ship_block_status": "",
                "ship_block_reasons": [],
                "cwe_id": cwe,
                "asvs_sections": u_asvs_secs,
                "asvs_titles": u_asvs_titles,
                "lane": "SAST Lead Review",
                "lane_key": "sast_lead",
                "sast_overlap": True,
                "overlap_tag": "SAST Lead",
                "club_and_hunt_both": False,
                "sast_tools": list(s.get("tools") or []),
                "sast_rules": list(s.get("rule_ids") or [])[:12],
                "component": _derive_component(fpath, str(s.get("component") or "")),
                "language": _language_from_path(fpath),
                "review_area": "",
                "proposing_team": "",
                "file_path": fpath,
                "line": lnum,
                "primary_location": str(s.get("location") or fpath or "Unresolved location"),
                "affected_locations": [str(s.get("location") or fpath)] if (s.get("location") or fpath) else [],
                "affected_symbols": [str(s.get("symbol"))] if s.get("symbol") else [],
                "summary": _cap_text(s.get("summary"), 8192),
                "rationale": _cap_text(s.get("rationale"), 8192),
                "red_statement": "",
                "blue_stance": _clean_tracker_stance(s.get("blue_stance"), isr_sealed),
                "blue_challenge": "",
                "blue_rationale": "",
                "verifier_stance": _clean_tracker_stance(s.get("verifier_stance"), isr_sealed),
                "verifier_rationale": "",
                "verifier_independent": None,
                "judge_verdict": u_jv,
                "judge_rationale": _cap_text(u_jrat, 8192),
                "judge_disagrees": u_jdis,
                "cited_labels": [],
                "cited_summary": "",
                "direct_evidence_count": 0,
                "analyst_evidence_count": 0,
                "evidence_preview": [],
                "attack_chains": [],
                "remediation_status": "none",
                "remediation_reason": "",
                "violated_invariant": "",
                "corrected_invariant": "",
                "compatibility_effects": None,
                "affected_interfaces": None,
                "deployment_prerequisites": None,
                "regression_spec": None,
                "residual_risks": None,
                "validation_checks": None,
                "diff": {"files": [], "file_count": 0, "lines_added": 0, "lines_removed": 0},
                "has_patch": False,
                "validation_status": "none",
                "validation_label": "No Patch",
                "validation_color": "#64748B",
                "validation_reason": "",
                "validation_gate_checks": {},
                "semantic_assessment": None,
                "static_checks": {},
                "build_comparison": {},
                "poc_status": "none",
                "poc_omitted_by_budget": False,
                "poc_label": "No PoC",
                "poc_color": "#94A3B8",
                "poc_description": "",
                "poc_reason": "",
                "poc_execution": "",
                "poc_runtime_verified": False,
                "poc_compile_status": "",
                "poc_compile_reason": "",
                "poc_policy_verdict": "",
                "poc_policy_violations": [],
                "poc_code": "",
                "poc_code_snippet": "",
                "poc_code_filename": "",
                "poc_standalone_code": "",
                "poc_standalone_filename": "",
                "poc_one_line_command": "",
                "poc_entrypoint": "",
                "poc_control_entrypoint": "",
                "poc_readme": "",
                "has_poc_code": False,
                "effort_label": "Triage Closed / Dismissed",
                "story_points": 0,
            }
        )

    findings.sort(
        key=lambda f: (
            0 if f["triage_status"] == "real_issue" else (1 if f["triage_status"] == "unclear" else 2),
            SEV_RANK.get(f["severity"], 9),
            VAL_RANK.get(f["validation_status"], 9),
            0 if f["poc_status"] == "compile_verified" else (1 if f["has_poc_code"] else 2),
            f["file_path"],
            f["line"] or 0,
            f["short_id"],
        )
    )
    for i, f in enumerate(findings, 1):
        f["ticket_id"] = f"DEV-{i:03d}"

    actionable = [f for f in findings if f["triage_status"] == "real_issue" or f["has_patch"]]
    dismissed = [f for f in findings if f["triage_status"] == "not_an_issue" and not f["has_patch"]]
    unclear = [f for f in findings if f["triage_status"] == "unclear" and not f["has_patch"]]

    by_sev = Counter(f["severity"] for f in actionable)
    by_val = Counter(f["validation_status"] for f in actionable)
    by_poc = Counter(f["poc_status"] for f in actionable)
    by_lane = Counter(f["lane"] for f in actionable)
    by_overlap = Counter(f["overlap_tag"] for f in actionable)
    by_lang = Counter(f["language"] for f in actionable)
    by_cwe = Counter(f["cwe_id"] for f in actionable if f["cwe_id"] != "Unmapped")
    by_asvs = Counter(a for f in actionable for a in f["asvs_sections"])

    comp_map: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in actionable:
        comp_map[f["component"]].append(f)
    components = [
        {
            "component": comp,
            "total": len(rows),
            "critical": sum(1 for r in rows if r["severity"] == "critical"),
            "high": sum(1 for r in rows if r["severity"] == "high"),
            "medium": sum(1 for r in rows if r["severity"] == "medium"),
            "low": sum(1 for r in rows if r["severity"] == "low"),
            "unrated": sum(1 for r in rows if r["severity"] == "unrated"),
            "validated_patches": sum(1 for r in rows if r["validation_status"] in ("build_checked", "static_checked")),
            "build_checked": sum(1 for r in rows if r["validation_status"] == "build_checked"),
            "static_checked": sum(1 for r in rows if r["validation_status"] == "static_checked"),
            "manual_or_rework": sum(1 for r in rows if r["validation_status"] not in ("build_checked", "static_checked")),
            "poc_compile_verified": sum(1 for r in rows if r["poc_status"] == "compile_verified"),
            "poc_with_code": sum(1 for r in rows if r["has_poc_code"]),
            "blind_only": sum(1 for r in rows if r["overlap_tag"] == "Blind-Only"),
            "story_points": sum(r["story_points"] for r in rows),
            "files": sorted({r["file_path"] for r in rows if r["file_path"]}),
        }
        for comp, rows in sorted(comp_map.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    ]

    file_map: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in actionable:
        if f["file_path"]:
            file_map[f["file_path"]].append(f)
    file_hotspots = [
        {
            "file_path": fp,
            "component": rows[0]["component"],
            "language": rows[0]["language"],
            "count": len(rows),
            "critical": sum(1 for r in rows if r["severity"] == "critical"),
            "high": sum(1 for r in rows if r["severity"] == "high"),
            "validated": sum(1 for r in rows if r["validation_status"] in ("build_checked", "static_checked")),
            "poc_verified": sum(1 for r in rows if r["poc_status"] == "compile_verified"),
            "cwes": sorted({r["cwe_id"] for r in rows if r["cwe_id"] != "Unmapped"}),
            "ticket_ids": [r["ticket_id"] for r in rows],
        }
        for fp, rows in sorted(file_map.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    ]

    target_repo = _extract_target_repo(cfg_facts["target_root"], cfg_map)

    summary: dict[str, Any] = {
        "run_id": cfg_facts["run_id"],
        "target_repo": target_repo,
        **cfg_facts["revision_fields"],
        "profile": cfg_facts["profile"] or "unknown",
        "total_unified_records": len(findings),
        "actionable_count": len(actionable),
        "dismissed_count": len(dismissed),
        "unclear_count": len(unclear),
        "critical_count": by_sev["critical"],
        "high_count": by_sev["high"],
        "medium_count": by_sev["medium"],
        "low_count": by_sev["low"],
        "unrated_count": by_sev["unrated"],
        "remediation_plans": len(rem_by_claim),
        "patches_with_diff": sum(1 for f in actionable if f["has_patch"]),
        "validated_patches": by_val["build_checked"] + by_val["static_checked"],
        "build_checked": by_val["build_checked"],
        "static_checked": by_val["static_checked"],
        "manual_validation": by_val["manual_validation_required"],
        "rejected_or_inconclusive": by_val["rejected"] + by_val["inconclusive"],
        "poc_candidates": len(poc_by_claim),
        "poc_omitted_by_budget": len(poc_omitted_claims),
        "poc_compile_verified": by_poc["compile_verified"],
        "poc_artifact_generated": by_poc["artifact_generated"],
        "poc_with_code": sum(1 for f in actionable if f["has_poc_code"]),
        "blind_only_count": by_overlap["Blind-Only"],
        "sast_corroborated_count": by_overlap["SAST-Corroborated"],
        "sast_lead_count": by_overlap["SAST Lead"],
        "unique_files": len(file_hotspots),
        "unique_components": len(components),
        "unique_cwes": len(by_cwe),
        "unique_asvs": len(by_asvs),
        "total_story_points": sum(f["story_points"] for f in actionable),
        "attack_chains_count": len(attack_chains),
    }

    provenance_notes.extend([
        (
            f"Read-only join of run {cfg_facts['run_id']} outputs: "
            f"{len(isr_by_claim)} ISR claims, {len(rem_by_claim)} remediation proposals "
            f"({summary['patches_with_diff']} actionable diffs), {len(val_by_claim)} validation receipts "
            f"({summary['validated_patches']} validated), {len(poc_by_claim)} PoC candidates "
            f"({summary['poc_compile_verified']} compile_verified), and live issue trackers."
        ),
        "Story points and effort buckets are deterministic triage estimates derived strictly from validation readiness and patch line churn.",
        *_scope_notes(root),
    ])

    return {
        "summary": summary,
        "findings": findings,
        "actionable": actionable,
        "dismissed": dismissed,
        "unclear": unclear,
        "components": components,
        "file_hotspots": file_hotspots,
        "attack_chains": attack_chains,
        "top_cwes": [{"cwe": k, "count": v} for k, v in by_cwe.most_common(15)],
        "top_asvs": [{"section": k, "count": v} for k, v in by_asvs.most_common(15)],
        "by_severity": dict(by_sev),
        "by_validation": dict(by_val),
        "by_poc": dict(by_poc),
        "by_lane": dict(by_lane),
        "by_language": dict(by_lang),
        "provenance_notes": provenance_notes,
    }


_LEAN_VERDICT_LABELS: dict[str, str] = {
    "corroborated_by_counterexample": "Corroborated by Counterexample",
    "refuted_by_proof": "Refuted by Kernel Proof",
    "model_proven_correspondence_assumed": "Model Proven (Correspondence Assumed)",
    "inconclusive": "Inconclusive",
    "unmodeled_scope": "Outside Formalized Scope",
}

_LEAN_VERDICT_BUCKETS: dict[str, str] = {
    "corroborated_by_counterexample": "counterexample",
    "refuted_by_proof": "refuted",
    "model_proven_correspondence_assumed": "model_proven",
    "inconclusive": "inconclusive",
    "unmodeled_scope": "unmodeled",
}

_P_LAW_RANGE_RE = re.compile(r"\bP([1-9]\d?)(?:\s*[-–]\s*P?([1-9]\d?))?\b")


def _norm_lean_rel_path(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    cleaned = raw.strip().replace("\\", "/")
    if not cleaned or "://" in cleaned or cleaned.startswith(("binary:", "asr:")):
        return ""
    cleaned = cleaned.split("#", 1)[0].split(":", 1)[0].strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("/")
    if not cleaned:
        return ""
    parts = [p for p in cleaned.split("/") if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        return ""
    return "/".join(parts)[:512]


def _parse_locator_span(raw: Any) -> tuple[str, tuple[int, int] | None]:
    if not isinstance(raw, str):
        return "", None
    head = raw.split("#", 1)[0].strip()
    if not head or "://" in head or head.startswith(("binary:", "asr:")):
        return "", None
    m = re.match(r"^([^:]+?)(?::(\d+)(?:-(\d+))?)?$", head)
    if not m:
        return _norm_lean_rel_path(head), None
    norm_p = _norm_lean_rel_path(m.group(1))
    if not norm_p:
        return "", None
    if m.group(2) is None:
        return norm_p, None
    s_ln = max(1, int(m.group(2)))
    e_ln = max(s_ln, int(m.group(3))) if m.group(3) is not None else s_ln
    return norm_p, (s_ln, e_ln)


def _resolve_lean_job_state(
    run_root: Path,
    job_id: str,
    resolved_cfg: Mapping[str, Any],
    *,
    include_inflight: bool = False,
) -> dict[str, Any]:
    """Inspect ``jobs/<job_id>`` read-only without touching unsealed attempts unless ``include_inflight``."""
    job_dir = run_root / "jobs" / job_id
    attempt_dir: Path | None = None
    sealed = False
    has_inflight_attempt = False

    if job_dir.is_dir():
        try:
            inst_dirs = sorted((p for p in job_dir.iterdir() if p.is_dir()), key=lambda p: p.name)
        except OSError:
            inst_dirs = []
        pref = [d for d in inst_dirs if d.name == "default"] + [d for d in inst_dirs if d.name != "default"]
        for idir in pref:
            cur = idir / "current"
            if cur.exists() and cur.is_dir():
                attempt_dir = cur.resolve()
                sealed = True
                break
            try:
                atts = sorted(
                    (p for p in idir.glob("attempt_*") if p.is_dir() and not p.is_symlink()),
                    key=lambda p: p.name,
                )
            except OSError:
                atts = []
            if atts:
                has_inflight_attempt = True
                if include_inflight:
                    attempt_dir = atts[-1]
                break

    if attempt_dir is not None:
        st_doc = read_json_ro(attempt_dir / "status.json")
        st_map = st_doc if isinstance(st_doc, Mapping) else {}
        term = str(
            st_map.get("terminal_status")
            or st_map.get("status")
            or ("SUCCEEDED" if sealed else "RUNNING")
        ).strip().upper()
        if not term or term == "UNKNOWN":
            term = "SUCCEEDED" if sealed else "RUNNING"
        dur_s = _status_duration_s(st_map)
        gaps_records = list(iter_jsonl_ro(attempt_dir / "gaps.jsonl"))
        gap_reasons = [
            _cap_text(g.get("reason") or g.get("message") or "", 480)
            for g in gaps_records
            if isinstance(g, Mapping) and (g.get("reason") or g.get("message"))
        ]
        return {
            "job_id": job_id,
            "present": True,
            "sealed": sealed,
            "attempt_dir": attempt_dir,
            "badge_status": term,
            "terminal_status": term if sealed else None,
            "duration_s": dur_s,
            "started_at": st_map.get("started_at"),
            "completed_at": st_map.get("completed_at"),
            "gap_count": max(len(gap_reasons), int(st_map.get("gap_count") or 0)),
            "gap_reasons": gap_reasons,
            "state_reason": "sealed_current" if sealed else "inflight_attempt",
        }

    if has_inflight_attempt:
        return {
            "job_id": job_id,
            "present": True,
            "sealed": False,
            "attempt_dir": None,
            "badge_status": "PENDING",
            "terminal_status": None,
            "duration_s": None,
            "started_at": None,
            "completed_at": None,
            "gap_count": 0,
            "gap_reasons": [],
            "state_reason": "attempt_in_progress",
        }

    jobs_cfg = resolved_cfg.get("jobs") if isinstance(resolved_cfg.get("jobs"), Mapping) else {}
    in_graph = job_id in jobs_cfg
    enabled = True
    if in_graph and isinstance(jobs_cfg.get(job_id), Mapping):
        j_settings = jobs_cfg[job_id].get("settings")
        if isinstance(j_settings, Mapping) and isinstance(j_settings.get("enabled"), bool):
            enabled = j_settings["enabled"]

    if not in_graph:
        graphs_dir = run_root / "data" / "configuration" / "graphs"
        if graphs_dir.is_dir():
            for gf in sorted(graphs_dir.glob("*.json"))[:4]:
                gdoc = read_json_ro(gf)
                if isinstance(gdoc, Mapping) and job_id in json.dumps(gdoc):
                    in_graph = True
                    break

    run_finished = (
        run_root / "jobs" / "job_final_report_publication" / "default" / "current"
    ).is_dir()

    if not in_graph or not enabled or run_finished:
        reason = (
            "disabled_in_configuration"
            if (in_graph and not enabled)
            else ("not_scheduled_in_completed_run" if run_finished else "pre_lean_historical_run")
        )
        return {
            "job_id": job_id,
            "present": False,
            "sealed": False,
            "attempt_dir": None,
            "badge_status": "NOT_APPLICABLE",
            "terminal_status": None,
            "duration_s": None,
            "started_at": None,
            "completed_at": None,
            "gap_count": 0,
            "gap_reasons": [],
            "state_reason": reason,
        }

    return {
        "job_id": job_id,
        "present": False,
        "sealed": False,
        "attempt_dir": None,
        "badge_status": "PENDING",
        "terminal_status": None,
        "duration_s": None,
        "started_at": None,
        "completed_at": None,
        "gap_count": 0,
        "gap_reasons": [],
        "state_reason": "awaiting_upstream_jobs",
    }


def _load_run_source_texts_ro(
    run_root: Path,
    wanted_paths: set[str],
    cfg_target_root: str | None = None,
) -> tuple[dict[str, str], dict[str, str]]:
    """Load source file texts strictly read-only from ``source_files`` SQLite (``?mode=ro``) or run context."""
    clean_wanted = sorted({p for p in (_norm_lean_rel_path(x) for x in wanted_paths) if p})
    if not clean_wanted:
        return {}, {}

    texts: dict[str, str] = {}
    origins: dict[str, str] = {}

    tc_cur = run_root / "jobs" / "job_target_catalog" / "default" / "current" / "out"
    if tc_cur.is_dir():
        for sub_name in ("source_files", "target_documents"):
            sub_dir = tc_cur / sub_name
            if not sub_dir.is_dir():
                continue
            for db_path in sorted(sub_dir.glob("*.sqlite")):
                remaining = [p for p in clean_wanted if p not in texts]
                if not remaining:
                    break
                try:
                    con = connect_sqlite_ro(db_path)
                except Exception:
                    continue
                try:
                    for start in range(0, len(remaining), 150):
                        batch = remaining[start : start + 150]
                        placeholders = ",".join("?" for _ in batch)
                        query = (
                            f"SELECT l.path, e.text FROM entities e "
                            f"JOIN locations l ON l.entity_id = e.identity "
                            f"WHERE l.path IN ({placeholders}) AND e.text IS NOT NULL"
                        )
                        for row_path, row_text in con.execute(query, batch).fetchall():
                            if isinstance(row_path, str) and isinstance(row_text, str) and row_path not in texts:
                                texts[row_path] = row_text
                                origins[row_path] = f"sqlite_ro:{sub_name}"
                except Exception:
                    pass
                finally:
                    try:
                        con.close()
                    except Exception:
                        pass

    remaining_after_sqlite = [p for p in clean_wanted if p not in texts]
    if remaining_after_sqlite:
        rp_cur = (
            run_root / "jobs" / "job_remediation_planning" / "default" / "current"
            / "out" / "remediation_proposals"
        )
        if rp_cur.is_dir():
            rem_set = set(remaining_after_sqlite)
            for sctx_file in sorted(rp_cur.glob("*/source-context.json"))[:128]:
                sdoc = read_json_ro(sctx_file)
                if not isinstance(sdoc, Mapping):
                    continue
                for f_entry in sdoc.get("files") or ():
                    if not isinstance(f_entry, Mapping):
                        continue
                    fp = _norm_lean_rel_path(f_entry.get("path"))
                    ftxt = f_entry.get("text")
                    if fp in rem_set and fp not in texts and isinstance(ftxt, str) and ftxt:
                        texts[fp] = ftxt
                        origins[fp] = "run_source_context"

    still_missing = [p for p in clean_wanted if p not in texts]
    if still_missing and cfg_target_root:
        try:
            cand_root = Path(cfg_target_root)
            if not cand_root.is_dir() and str(cfg_target_root).startswith("/opt/app/"):
                rel_from_app = str(cfg_target_root).removeprefix("/opt/app/").strip("/")
                for host_base in (
                    repository_root_of_run(run_root.resolve()),
                    Path(__file__).resolve().parents[4],
                ):
                    alt = host_base.joinpath(*rel_from_app.split("/"))
                    if alt.is_dir() and not alt.is_symlink():
                        cand_root = alt
                        break
            if cand_root.is_dir() and not cand_root.is_symlink():
                resolved_troot = cand_root.resolve()
                for rel_p in still_missing:
                    target_file = cand_root.joinpath(*rel_p.split("/"))
                    try:
                        st = target_file.lstat()
                    except OSError:
                        continue
                    if not (st.st_mode & 0o170000 == 0o100000) or target_file.is_symlink():
                        continue
                    if st.st_size > 8 * 1024 * 1024:
                        continue
                    try:
                        if not target_file.resolve().is_relative_to(resolved_troot):
                            continue
                        texts[rel_p] = target_file.read_text(encoding="utf-8", errors="replace")
                        origins[rel_p] = "target_snapshot_ro"
                    except OSError:
                        continue
        except OSError:
            pass

    return texts, origins


def _expand_file_laws(cov_entry: Mapping[str, Any] | None) -> list[str]:
    if not isinstance(cov_entry, Mapping):
        return []
    laws: list[str] = []
    for item in cov_entry.get("laws") or ():
        s = str(item).strip()
        if s and s not in laws:
            laws.append(s)
    notes = str(cov_entry.get("notes") or "")
    for m in _P_LAW_RANGE_RE.finditer(notes):
        p_start = int(m.group(1))
        p_end = int(m.group(2)) if m.group(2) is not None else p_start
        if 1 <= p_start <= p_end <= 16:
            for num in range(p_start, p_end + 1):
                tok = f"P{num}"
                if tok not in laws:
                    laws.append(tok)
    return laws


def _build_cpp_excerpt_record(
    *,
    affected_files: Sequence[str],
    explicit_spans: Mapping[str, Sequence[tuple[int, int]]],
    finding_row: Mapping[str, Any] | None,
    source_texts: Mapping[str, str],
    source_origins: Mapping[str, str],
    coverage_by_path: Mapping[str, Mapping[str, Any]],
    max_window_lines: int = 48,
) -> dict[str, Any]:
    """Resolve a non-empty C++/target source excerpt read-only for the per-finding Lean inspector."""
    cand_paths: list[str] = []
    spans_map: dict[str, list[tuple[int, int]]] = defaultdict(list)

    for p in affected_files:
        np = _norm_lean_rel_path(p)
        if np and np not in cand_paths:
            cand_paths.append(np)
    for p, sp_list in explicit_spans.items():
        np = _norm_lean_rel_path(p)
        if np:
            if np not in cand_paths:
                cand_paths.append(np)
            for s_ln, e_ln in sp_list:
                if s_ln >= 1 and e_ln >= s_ln:
                    spans_map[np].append((int(s_ln), int(e_ln)))

    if isinstance(finding_row, Mapping):
        fp = _norm_lean_rel_path(finding_row.get("file_path"))
        ln = finding_row.get("line")
        if fp:
            if fp not in cand_paths:
                cand_paths.append(fp)
            if isinstance(ln, int) and not isinstance(ln, bool) and ln >= 1:
                spans_map[fp].append((ln, ln))
        for raw_loc in (
            finding_row.get("primary_location"),
            *(finding_row.get("affected_locations") or ()),
            *(
                ev.get("locator")
                for ev in (finding_row.get("evidence_preview") or ())
                if isinstance(ev, Mapping)
            ),
        ):
            loc_p, loc_sp = _parse_locator_span(raw_loc)
            if loc_p:
                if loc_p not in cand_paths:
                    cand_paths.append(loc_p)
                if loc_sp is not None:
                    spans_map[loc_p].append(loc_sp)

    primary_path = next((p for p in cand_paths if p in source_texts), cand_paths[0] if cand_paths else "")
    cov_entry = coverage_by_path.get(primary_path) if primary_path else None
    cov_status = str(cov_entry.get("coverage_status") or "Unlisted") if isinstance(cov_entry, Mapping) else "Unlisted"
    fidelity = str(cov_entry.get("model_fidelity") or "unmodeled") if isinstance(cov_entry, Mapping) else "unmodeled"
    modeled_ranges: list[tuple[int, int]] = []
    if isinstance(cov_entry, Mapping):
        for pair in cov_entry.get("modeled_line_ranges") or ():
            if isinstance(pair, Sequence) and len(pair) == 2 and int(pair[0]) >= 1 and int(pair[1]) >= int(pair[0]):
                modeled_ranges.append((int(pair[0]), int(pair[1])))

    def _is_modeled_line(lineno: int) -> bool:
        return any(rs <= lineno <= re_ for rs, re_ in modeled_ranges)

    file_spans = sorted(set(spans_map.get(primary_path) or ()))

    if primary_path and primary_path in source_texts:
        raw_lines = source_texts[primary_path].splitlines()
        total_lines = len(raw_lines)
        if total_lines > 0:
            if file_spans:
                focus_start = min(s for s, _ in file_spans)
                focus_end = max(e for _, e in file_spans)
            elif modeled_ranges:
                focus_start, focus_end = modeled_ranges[0]
            else:
                focus_start, focus_end = 1, min(total_lines, 28)

            win_start = max(1, focus_start - 6)
            win_end = min(total_lines, max(focus_end + 8, win_start + 18))
            if (win_end - win_start + 1) > max_window_lines:
                win_end = win_start + max_window_lines - 1

            focus_line_set = {
                ln
                for s_ln, e_ln in (file_spans or [(focus_start, focus_end)])
                for ln in range(max(1, s_ln), min(total_lines, e_ln) + 1)
            }
            lines_out: list[dict[str, Any]] = []
            rendered_lines: list[str] = []
            shown_lines = redact_source_for_display("\n".join(raw_lines[win_start - 1:win_end])).split("\n")
            for ln, shown_line in zip(range(win_start, win_end + 1), shown_lines, strict=True):
                code_line = _sanitize_redacted(shown_line)
                is_foc = ln in focus_line_set
                is_mod = _is_modeled_line(ln)
                tag = "M*" if (is_mod and is_foc) else ("M " if is_mod else ("* " if is_foc else "  "))
                lines_out.append(
                    {
                        "line": ln,
                        "code": code_line,
                        "is_focus": is_foc,
                        "is_modeled": is_mod,
                    }
                )
                rendered_lines.append(f"{ln:4d} {tag}| {code_line}")

            if cov_status == "Partial":
                if not file_spans:
                    range_status = "partial" if fidelity == "projection" else "full"
                elif focus_line_set and all(_is_modeled_line(ln) for ln in focus_line_set):
                    range_status = "full"
                elif focus_line_set and any(_is_modeled_line(ln) for ln in focus_line_set):
                    range_status = "partial"
                else:
                    range_status = "outside"
            else:
                range_status = "unmodeled_file"

            return {
                "path": primary_path,
                "locator": f"{primary_path}:{win_start}-{win_end}",
                "focus_locator": (
                    f"{primary_path}:{focus_start}-{focus_end}"
                    if focus_end > focus_start
                    else f"{primary_path}:{focus_start}"
                ),
                "start_line": win_start,
                "end_line": win_end,
                "text": "\n".join(rendered_lines),
                "lines": lines_out,
                "coverage_status": cov_status,
                "model_fidelity": fidelity,
                "in_modeled_range": range_status,
                "source_origin": source_origins.get(primary_path, "source_snapshot"),
            }

    # Fallback 1: Remediation unified diff context lines when source snapshot is absent in synthetic runs
    if isinstance(finding_row, Mapping) and isinstance(finding_row.get("diff"), Mapping):
        for df in finding_row["diff"].get("files") or ():
            if not isinstance(df, Mapping):
                continue
            df_path = _norm_lean_rel_path(df.get("path")) or primary_path or "target"
            hunks = df.get("hunks") or ()
            if hunks and isinstance(hunks[0], Mapping):
                hk0 = hunks[0]
                s_ln = max(1, int(hk0.get("start_line") or 1))
                cur_ln = s_ln
                lines_out = []
                rendered_lines = []
                for raw_dl in hk0.get("diff_lines") or ():
                    dl = str(raw_dl)
                    if dl.startswith(("@@", "+++", "---", "+")):
                        continue
                    clean_code = _sanitize_redacted(dl[1:] if dl.startswith((" ", "-")) else dl)
                    is_foc = dl.startswith("-")
                    is_mod = _is_modeled_line(cur_ln)
                    lines_out.append(
                        {"line": cur_ln, "code": clean_code, "is_focus": is_foc, "is_modeled": is_mod}
                    )
                    rendered_lines.append(f"{cur_ln:4d} {'* ' if is_foc else '  '}| {clean_code}")
                    cur_ln += 1
                if rendered_lines:
                    e_ln = max(s_ln, cur_ln - 1)
                    return {
                        "path": df_path,
                        "locator": f"{df_path}:{s_ln}-{e_ln}",
                        "focus_locator": f"{df_path}:{s_ln}-{e_ln}",
                        "start_line": s_ln,
                        "end_line": e_ln,
                        "text": "\n".join(rendered_lines),
                        "lines": lines_out,
                        "coverage_status": cov_status,
                        "model_fidelity": fidelity,
                        "in_modeled_range": "partial" if cov_status == "Partial" else "unmodeled_file",
                        "source_origin": "remediation_diff_context",
                    }

    # Fallback 2: Finding evidence preview / summary locator when synthetic fixture has no source files
    loc_label = (
        f"{primary_path}:{file_spans[0][0]}-{file_spans[0][1]}"
        if (primary_path and file_spans and file_spans[0][1] > file_spans[0][0])
        else (
            f"{primary_path}:{file_spans[0][0]}"
            if (primary_path and file_spans)
            else (primary_path or "unspecified-target-file")
        )
    )
    ev_lines: list[str] = [f"// Resolved locator: {loc_label}"]
    if isinstance(finding_row, Mapping):
        for ev in (finding_row.get("evidence_preview") or ())[:4]:
            if isinstance(ev, Mapping) and (ev.get("locator") or ev.get("predicate")):
                ev_lines.append(
                    f"// Evidence [{ev.get('locator') or loc_label}]: {_cap_text(ev.get('predicate'), 220)}"
                )
        if finding_row.get("summary"):
            ev_lines.append(f"// Claim summary: {_cap_text(finding_row.get('summary'), 280)}")
    s_default = file_spans[0][0] if file_spans else 1
    e_default = file_spans[-1][1] if file_spans else s_default
    return {
        "path": primary_path,
        "locator": loc_label,
        "focus_locator": loc_label,
        "start_line": s_default,
        "end_line": e_default,
        "text": "\n".join(ev_lines),
        "lines": [],
        "coverage_status": cov_status,
        "model_fidelity": fidelity,
        "in_modeled_range": "outside" if cov_status == "Partial" else "unmodeled_file",
        "source_origin": "finding_evidence_fallback",
    }


def _format_lean_module_fallback(
    *,
    lean_source: str,
    lean_imports: Sequence[str],
    declaration_name: str | None,
) -> str:
    body = lean_source.strip()
    if not body:
        return ""
    parts: list[str] = []
    if not re.search(r"(?m)^\s*import\s+\S+", body):
        imps = [f"import {m.strip()}" for m in dict.fromkeys(lean_imports) if str(m).strip()]
        if imps:
            parts.append("\n".join(imps))
    parts.append(body)
    if declaration_name and f"#print axioms {declaration_name}" not in body:
        parts.append(f"#print axioms {declaration_name}")
    return "\n\n".join(parts) + "\n"


def extract_lean_bundle(
    run_root: Path,
    *,
    findings_bundle: Mapping[str, Any] | None = None,
    trackers: Mapping[str, Any] | None = None,
    include_inflight: bool = False,
    repository_root: Path | None = None,
) -> dict[str, Any]:
    """Extract read-only Lean 4 formalization, finding verification, crossover, and ROI bundle."""
    from appsec_review.jobs.job_lean_formalization.excerpts import (
        extract_sed_excerpt_bytes,
        parse_check_sources_script,
    )
    from appsec_review.lean.contracts import LEAN_TOOLCHAIN_DEFAULT, parse_print_axioms

    root = Path(run_root).resolve()
    provenance_notes: list[str] = []

    resolved_cfg = read_json_ro(root / "data" / "configuration" / "resolved.json")
    cfg_map = resolved_cfg if isinstance(resolved_cfg, Mapping) else {}
    run_doc = read_json_ro(root / "run.json")
    run_map = run_doc if isinstance(run_doc, Mapping) else {}
    cfg_facts = _extract_resolved_config_facts(root, cfg_map, run_map)

    target_repo = _extract_target_repo(cfg_facts["target_root"], cfg_map)

    eff_findings_bundle = (
        findings_bundle
        if isinstance(findings_bundle, Mapping)
        else extract_findings_bundle(
            root,
            trackers=trackers,
            include_inflight=include_inflight,
            repository_root=repository_root,
        )
    )
    all_findings = [
        dict(f)
        for f in (eff_findings_bundle.get("findings") or ())
        if isinstance(f, Mapping)
    ]
    findings_by_claim: dict[str, dict[str, Any]] = {
        str(f["claim_id"]): f for f in all_findings if f.get("claim_id")
    }
    findings_by_pkg: dict[str, dict[str, Any]] = {
        str(f["finding_package_id"]): f
        for f in all_findings
        if f.get("finding_package_id")
    }

    # Index fine-grained line spans from sealed ISR / Club finding packages so locations[] are never lost
    claim_line_spans: dict[str, dict[str, list[tuple[int, int]]]] = defaultdict(lambda: defaultdict(list))
    isr_cur_out = root / "jobs" / "job_inference_security_review" / "default" / "current" / "out"
    for fpkg_dir in (
        isr_cur_out / "scores_and_findings" / "findings",
        isr_cur_out / "independent_club_verification" / "promoted" / "findings",
    ):
        if not fpkg_dir.is_dir():
            continue
        for fp_json in sorted(fpkg_dir.glob("*.json")):
            fp_doc = read_json_ro(fp_json)
            if not isinstance(fp_doc, Mapping):
                continue
            fcid = str(fp_doc.get("claim_id") or "").strip()
            if not fcid:
                continue
            for loc_key in ("locations", "source_spans", "spans"):
                for loc_obj in fp_doc.get(loc_key) or ():
                    if isinstance(loc_obj, Mapping):
                        lp = _norm_lean_rel_path(
                            loc_obj.get("path") or loc_obj.get("file") or loc_obj.get("locator")
                        )
                        sl = loc_obj.get("start_line") or loc_obj.get("line")
                        el = loc_obj.get("end_line") or sl
                        if lp and isinstance(sl, int) and not isinstance(sl, bool) and sl >= 1:
                            e_val = el if (isinstance(el, int) and not isinstance(el, bool) and el >= sl) else sl
                            claim_line_spans[fcid][lp].append((sl, e_val))
                        elif lp:
                            claim_line_spans[fcid].setdefault(lp, [])
            for raw_loc_str in (*(fp_doc.get("locator_paths") or ()), *(fp_doc.get("locators") or ())):
                lp, lsp = _parse_locator_span(raw_loc_str)
                if lp:
                    if lsp is not None:
                        claim_line_spans[fcid][lp].append(lsp)
                    else:
                        claim_line_spans[fcid].setdefault(lp, [])
            if fcid in findings_by_claim and not findings_by_claim[fcid].get("file_path") and claim_line_spans.get(fcid):
                first_p = sorted(claim_line_spans[fcid])[0]
                findings_by_claim[fcid]["file_path"] = first_p
                if claim_line_spans[fcid][first_p]:
                    findings_by_claim[fcid]["line"] = claim_line_spans[fcid][first_p][0][0]

    form_state = _resolve_lean_job_state(
        root, "job_lean_formalization", cfg_map, include_inflight=include_inflight
    )
    verif_state = _resolve_lean_job_state(
        root, "job_lean_finding_verification", cfg_map, include_inflight=include_inflight
    )

    # Read job_lean_formalization outputs if available
    form_summary: Mapping[str, Any] | None = None
    cov_doc: Mapping[str, Any] | None = None
    form_tool_steps: list[dict[str, Any]] = []
    audited_declarations: list[dict[str, Any]] = []
    container_caps: dict[str, Any] = {
        "tool_id": "tool-lean",
        "image_tag": "appsec-review/tool-lean:4.37.1",
        "image_digest": "",
        "cpus": "2",
        "memory": "4g",
        "memory_swap": "4g",
        "network": "none",
        "root_filesystem": "read-only",
        "pids": 256,
        "lean_memory_mb": 3072,
        "lean_max_heartbeats": 200000,
    }

    jobs_cfg = cfg_map.get("jobs") if isinstance(cfg_map.get("jobs"), Mapping) else {}
    lf_cfg_settings = (
        (jobs_cfg.get("job_lean_formalization") or {}).get("settings")
        if isinstance(jobs_cfg.get("job_lean_formalization"), Mapping)
        else {}
    )
    if isinstance(lf_cfg_settings, Mapping):
        if lf_cfg_settings.get("memory"):
            container_caps["memory"] = str(lf_cfg_settings["memory"])
        if lf_cfg_settings.get("memory_swap"):
            container_caps["memory_swap"] = str(lf_cfg_settings["memory_swap"])
        if isinstance(lf_cfg_settings.get("lean_memory_mb"), int):
            container_caps["lean_memory_mb"] = int(lf_cfg_settings["lean_memory_mb"])
        if isinstance(lf_cfg_settings.get("lean_max_heartbeats"), int):
            container_caps["lean_max_heartbeats"] = int(lf_cfg_settings["lean_max_heartbeats"])
        if isinstance(lf_cfg_settings.get("lean_num_threads"), int):
            container_caps["cpus"] = str(lf_cfg_settings["lean_num_threads"])

    form_att = form_state["attempt_dir"]
    if isinstance(form_att, Path):
        f_sum_raw = read_json_ro(
            form_att / "out" / "lean_formalization_summary" / "lean-formalization-summary.json"
        )
        if isinstance(f_sum_raw, Mapping):
            form_summary = f_sum_raw
        f_cov_raw = read_json_ro(
            form_att / "out" / "lean_formalization_coverage" / "lean-formalization-coverage.json"
        )
        if isinstance(f_cov_raw, Mapping):
            cov_doc = f_cov_raw

        tio_dir = form_att / "out" / "lean_formalization_tool_io"
        if tio_dir.is_dir():
            for step_dir in sorted((p for p in tio_dir.iterdir() if p.is_dir()), key=lambda p: p.name):
                rec_doc = read_json_ro(step_dir / "receipt.json")
                rec_map = rec_doc if isinstance(rec_doc, Mapping) else {}
                stdout_txt = ""
                stderr_txt = ""
                try:
                    if (step_dir / "stdout.txt").is_file():
                        stdout_txt = (step_dir / "stdout.txt").read_text(encoding="utf-8", errors="replace")
                    if (step_dir / "stderr.txt").is_file():
                        stderr_txt = (step_dir / "stderr.txt").read_text(encoding="utf-8", errors="replace")
                except OSError:
                    pass

                lims = rec_map.get("limits") if isinstance(rec_map.get("limits"), Mapping) else {}
                if rec_map.get("image_tag"):
                    container_caps["image_tag"] = str(rec_map["image_tag"])
                if rec_map.get("image_digest"):
                    container_caps["image_digest"] = str(rec_map["image_digest"])
                if lims.get("cpus"):
                    container_caps["cpus"] = str(lims["cpus"])
                if lims.get("memory"):
                    container_caps["memory"] = str(lims["memory"])
                if lims.get("memory_swap"):
                    container_caps["memory_swap"] = str(lims["memory_swap"])
                if lims.get("network"):
                    container_caps["network"] = str(lims["network"])
                if lims.get("root_filesystem"):
                    container_caps["root_filesystem"] = str(lims["root_filesystem"])
                if isinstance(lims.get("pids"), int):
                    container_caps["pids"] = int(lims["pids"])

                s_ts = _parse_iso_ts(rec_map.get("started_at"))
                c_ts = _parse_iso_ts(rec_map.get("completed_at"))
                step_dur = round(c_ts - s_ts, 3) if (s_ts is not None and c_ts is not None and c_ts >= s_ts) else None
                form_tool_steps.append(
                    {
                        "step": step_dir.name,
                        "argv": [str(a) for a in (rec_map.get("argv") or ())][:12],
                        "exit_code": rec_map.get("exit_code"),
                        "status": str(rec_map.get("terminal_status") or rec_map.get("status") or "COMPLETED"),
                        "timed_out": bool(rec_map.get("timed_out")),
                        "oom_killed": bool(rec_map.get("oom_killed")),
                        "duration_s": step_dur,
                        "stdout_preview": _cap_text(stdout_txt, 3000),
                        "stderr_preview": _cap_text(stderr_txt, 2000),
                    }
                )
                if "axiom_audit" in step_dir.name and (stdout_txt or stderr_txt):
                    ax_map = parse_print_axioms(f"{stdout_txt}\n{stderr_txt}")
                    for decl_name, axs in ax_map.items():
                        mod_prefix = decl_name.split(".", 1)[0] if "." in decl_name else "Root"
                        audited_declarations.append(
                            {
                                "declaration": decl_name,
                                "module": mod_prefix,
                                "axioms": list(axs),
                            }
                        )

    # Refine job_lean_finding_verification badge when formalization is NOT_APPLICABLE vs verified mid-flight
    if verif_state["attempt_dir"] is None:
        if form_state["badge_status"] == "NOT_APPLICABLE" or (
            isinstance(form_summary, Mapping) and form_summary.get("status") == "not_applicable"
        ):
            verif_state["badge_status"] = "NOT_APPLICABLE"
            verif_state["state_reason"] = "upstream_formalization_not_applicable"
        elif (
            isinstance(form_summary, Mapping)
            and form_summary.get("formalization_present") is True
            and verif_state["state_reason"] != "disabled_in_configuration"
            and not (root / "jobs" / "job_final_report_publication" / "default" / "current").is_dir()
        ):
            verif_state["badge_status"] = "PENDING"
            verif_state["state_reason"] = "awaiting_inference_security_review"

    # Index coverage.md entries
    coverage_files_raw = [
        dict(entry)
        for entry in ((cov_doc.get("files") if isinstance(cov_doc, Mapping) else None) or ())
        if isinstance(entry, Mapping) and entry.get("path")
    ]
    coverage_by_path: dict[str, dict[str, Any]] = {}
    for entry in coverage_files_raw:
        np = _norm_lean_rel_path(entry.get("path"))
        if np:
            entry_copy = dict(entry)
            entry_copy["path"] = np
            entry_copy["expanded_laws"] = _expand_file_laws(entry_copy)
            coverage_by_path[np] = entry_copy

    # Read job_lean_finding_verification outputs if available
    verif_summary: Mapping[str, Any] | None = None
    verif_results_raw: list[tuple[str, dict[str, Any]]] = []
    witness_by_claim: dict[str, dict[str, Any]] = {}
    witness_by_slug: dict[str, dict[str, Any]] = {}
    cell_module_by_slug: dict[str, str] = {}
    cell_module_by_claim: dict[str, str] = {}
    kernel_receipt_by_slug: dict[str, dict[str, Any]] = {}
    kernel_receipt_by_claim: dict[str, dict[str, Any]] = {}
    formulation_receipt_by_slug: dict[str, dict[str, Any]] = {}
    formulation_receipt_by_claim: dict[str, dict[str, Any]] = {}

    verif_att = verif_state["attempt_dir"]
    if isinstance(verif_att, Path):
        v_sum_raw = read_json_ro(
            verif_att
            / "out"
            / "lean_finding_verification_summary"
            / "lean-finding-verification-summary.json"
        )
        if isinstance(v_sum_raw, Mapping):
            verif_summary = v_sum_raw

        w_dir = verif_att / "out" / "lean_finding_witnesses"
        if w_dir.is_dir():
            for wf in sorted(w_dir.glob("*.json")):
                wdoc = read_json_ro(wf)
                if isinstance(wdoc, Mapping):
                    w_dict = dict(wdoc)
                    witness_by_slug[wf.stem] = w_dict
                    wcid = str(w_dict.get("claim_id") or "").strip()
                    if wcid:
                        witness_by_claim[wcid] = w_dict

        cells_dir = verif_att / "out" / "lean_verification_cells" / "cells"
        if cells_dir.is_dir():
            for cdir in sorted((p for p in cells_dir.iterdir() if p.is_dir()), key=lambda p: p.name):
                slug = cdir.name
                lean_mod_file = cdir / "_AppsecFindingCheck.lean"
                mod_txt = ""
                if lean_mod_file.is_file():
                    try:
                        mod_txt = lean_mod_file.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        mod_txt = ""
                if not mod_txt:
                    for alt_lean in sorted(cdir.glob("*.lean"))[:1]:
                        try:
                            mod_txt = alt_lean.read_text(encoding="utf-8", errors="replace")
                        except OSError:
                            mod_txt = ""
                if mod_txt.strip():
                    cell_module_by_slug[slug] = mod_txt

                kdoc = read_json_ro(cdir / "kernel-receipt.json")
                if isinstance(kdoc, Mapping):
                    kd = dict(kdoc)
                    kernel_receipt_by_slug[slug] = kd
                    kcid = str(kd.get("claim_id") or "").strip()
                    if kcid:
                        kernel_receipt_by_claim[kcid] = kd
                        if mod_txt.strip():
                            cell_module_by_claim[kcid] = mod_txt

                fdoc = read_json_ro(cdir / "formulation-receipt.json")
                if isinstance(fdoc, Mapping):
                    fd = dict(fdoc)
                    formulation_receipt_by_slug[slug] = fd
                    fcid = str(fd.get("claim_id") or "").strip()
                    if fcid:
                        formulation_receipt_by_claim[fcid] = fd
                        if mod_txt.strip() and fcid not in cell_module_by_claim:
                            cell_module_by_claim[fcid] = mod_txt

        # Load per-finding results in summary order when summary exists, else directory order
        seen_result_claims: set[str] = set()
        if isinstance(verif_summary, Mapping) and isinstance(verif_summary.get("items"), list):
            for s_item in verif_summary["items"]:
                if not isinstance(s_item, Mapping):
                    continue
                r_ref = s_item.get("result_ref")
                r_path = (
                    (root / str(r_ref["path"]))
                    if isinstance(r_ref, Mapping) and isinstance(r_ref.get("path"), str)
                    else None
                )
                rdoc = read_json_ro(r_path) if r_path is not None else None
                if isinstance(rdoc, Mapping):
                    cid = str(rdoc.get("claim_id") or "").strip()
                    slug = r_path.stem if r_path is not None else cid
                    if cid and cid not in seen_result_claims:
                        seen_result_claims.add(cid)
                        verif_results_raw.append((slug, dict(rdoc)))
                w_ref = s_item.get("witness_ref")
                if isinstance(w_ref, Mapping) and isinstance(w_ref.get("path"), str):
                    w_path = root / str(w_ref["path"])
                    wdoc = read_json_ro(w_path)
                    if isinstance(wdoc, Mapping):
                        wcid = str(wdoc.get("claim_id") or "").strip()
                        if wcid and wcid not in witness_by_claim:
                            witness_by_claim[wcid] = dict(wdoc)

        res_dir = verif_att / "out" / "lean_finding_results"
        if res_dir.is_dir():
            for rf in sorted(res_dir.glob("*.json")):
                rdoc = read_json_ro(rf)
                if not isinstance(rdoc, Mapping):
                    continue
                cid = str(rdoc.get("claim_id") or "").strip()
                if cid and cid not in seen_result_claims:
                    seen_result_claims.add(cid)
                    verif_results_raw.append((rf.stem, dict(rdoc)))

        sel_unit_doc = read_json_ro(verif_att / "select_candidates" / "load" / "selection.json") or read_json_ro(
            verif_att / "load" / "select_candidates" / "selection.json"
        )
        if isinstance(sel_unit_doc, Mapping):
            for c_entry in sel_unit_doc.get("candidates") or ():
                if isinstance(c_entry, Mapping) and isinstance(c_entry.get("claim_id"), str):
                    ccid = c_entry["claim_id"].strip()
                    raw_ls = c_entry.get("line_spans")
                    if ccid and isinstance(raw_ls, Mapping):
                        for lp_raw, pairs in raw_ls.items():
                            np = _norm_lean_rel_path(lp_raw)
                            if np and isinstance(pairs, Sequence):
                                for pr in pairs:
                                    if isinstance(pr, Sequence) and len(pr) == 2 and int(pr[0]) >= 1:
                                        claim_line_spans[ccid][np].append((int(pr[0]), int(pr[1])))

    # Collect all source paths needed for check-sources.sh verification & C++ finding excerpts
    form_root_rel = _norm_lean_rel_path(
        (form_summary.get("formalization_root") if isinstance(form_summary, Mapping) else None)
        or "formalization"
    ) or "formalization"
    check_sources_rel = f"{form_root_rel}/check-sources.sh"

    wanted_source_paths: set[str] = {check_sources_rel}
    for p in coverage_by_path:
        wanted_source_paths.add(p)
    for _slug, rdoc in verif_results_raw:
        for af in rdoc.get("affected_files") or ():
            np = _norm_lean_rel_path(af)
            if np:
                wanted_source_paths.add(np)
    for f in all_findings[:120]:
        fp = _norm_lean_rel_path(f.get("file_path"))
        if fp:
            wanted_source_paths.add(fp)

    # First pass load to get check-sources.sh (and known files); if check-sources.sh names extra files (e.g. openapi.yaml, design.md), load those too!
    source_texts, source_origins = _load_run_source_texts_ro(
        root, wanted_source_paths, cfg_target_root=cfg_facts["target_root"]
    )
    cs_script_text = source_texts.get(check_sources_rel)
    parsed_cs_specs = ()
    if cs_script_text:
        parsed_cs_specs, _ = parse_check_sources_script(cs_script_text)
        extra_cs_paths = {
            _norm_lean_rel_path(sp.rel_path)
            for sp in parsed_cs_specs
            if _norm_lean_rel_path(sp.rel_path) and _norm_lean_rel_path(sp.rel_path) not in source_texts
        }
        if extra_cs_paths:
            more_texts, more_origins = _load_run_source_texts_ro(
                root, extra_cs_paths, cfg_target_root=cfg_facts["target_root"]
            )
            source_texts.update(more_texts)
            source_origins.update(more_origins)

    # Build check-sources.sh SHA-256 excerpt pin table
    excerpt_pins: list[dict[str, Any]] = []
    ex_summary_map = (
        form_summary.get("excerpt_checks")
        if isinstance(form_summary, Mapping) and isinstance(form_summary.get("excerpt_checks"), Mapping)
        else {}
    )
    all_excerpts_matched_in_summary = (
        bool(ex_summary_map.get("total"))
        and int(ex_summary_map.get("matched") or 0) == int(ex_summary_map.get("total") or 0)
        and int(ex_summary_map.get("mismatched") or 0) == 0
        and int(ex_summary_map.get("missing_files") or 0) == 0
    )

    if parsed_cs_specs:
        import hashlib as _hashlib

        for sp in parsed_cs_specs:
            rel_p = _norm_lean_rel_path(sp.rel_path) or sp.rel_path
            cov_e = coverage_by_path.get(rel_p)
            if rel_p in source_texts:
                ex_bytes = extract_sed_excerpt_bytes(source_texts[rel_p].encode("utf-8"), sp.ranges)
                obs_sha: str | None = _hashlib.sha256(ex_bytes).hexdigest()
                matched = obs_sha == sp.expected_sha256
                pin_status = "MATCHED" if matched else "MISMATCHED"
            elif isinstance(cov_e, Mapping) and cov_e.get("observed_sha256"):
                obs_sha = str(cov_e["observed_sha256"])
                matched = obs_sha == sp.expected_sha256
                pin_status = "MATCHED" if matched else "MISMATCHED"
            elif all_excerpts_matched_in_summary:
                obs_sha = sp.expected_sha256
                matched = True
                pin_status = "MATCHED"
            else:
                obs_sha = None
                matched = False
                pin_status = "MISSING"

            excerpt_pins.append(
                {
                    "path": rel_p,
                    "sed_spec": sp.sed_spec,
                    "ranges": [[s, e] for s, e in sp.ranges],
                    "expected_sha256": sp.expected_sha256,
                    "observed_sha256": obs_sha,
                    "matched": matched,
                    "status": pin_status,
                    "coverage_status": (
                        str(cov_e.get("coverage_status"))
                        if isinstance(cov_e, Mapping) and cov_e.get("coverage_status")
                        else "Spec / Auxiliary"
                    ),
                    "model_fidelity": (
                        str(cov_e.get("model_fidelity"))
                        if isinstance(cov_e, Mapping) and cov_e.get("model_fidelity")
                        else "spec_anchor"
                    ),
                    "laws": list(cov_e.get("expanded_laws") or ()) if isinstance(cov_e, Mapping) else [],
                }
            )
    else:
        for cov_e in coverage_files_raw:
            exp_sha = cov_e.get("expected_sha256")
            obs_sha = cov_e.get("observed_sha256")
            raw_rngs = cov_e.get("modeled_line_ranges") or ()
            if not exp_sha and not obs_sha and not cov_e.get("excerpt_verified"):
                continue
            sed_parts = [
                f"{int(r[0])}p" if int(r[0]) == int(r[1]) else f"{int(r[0])},{int(r[1])}p"
                for r in raw_rngs
                if isinstance(r, Sequence) and len(r) == 2
            ]
            matched = bool(cov_e.get("excerpt_verified")) or (
                isinstance(exp_sha, str) and exp_sha == obs_sha
            )
            pin_status = "MATCHED" if matched else ("MISSING" if obs_sha is None else "MISMATCHED")
            np = _norm_lean_rel_path(cov_e.get("path"))
            excerpt_pins.append(
                {
                    "path": np,
                    "sed_spec": ";".join(sed_parts) or "full-excerpt",
                    "ranges": [[int(r[0]), int(r[1])] for r in raw_rngs if isinstance(r, Sequence) and len(r) == 2],
                    "expected_sha256": str(exp_sha) if isinstance(exp_sha, str) else "",
                    "observed_sha256": str(obs_sha) if isinstance(obs_sha, str) else None,
                    "matched": matched,
                    "status": pin_status,
                    "coverage_status": str(cov_e.get("coverage_status") or "Partial"),
                    "model_fidelity": str(cov_e.get("model_fidelity") or "projection"),
                    "laws": _expand_file_laws(cov_e),
                }
            )

    # Enrich negative controls with tool_io output
    neg_controls_out: list[dict[str, Any]] = []
    raw_negs = form_summary.get("negative_controls") if isinstance(form_summary, Mapping) else None
    for idx, nc in enumerate(raw_negs or ()):
        if not isinstance(nc, Mapping):
            continue
        nc_path = str(nc.get("path") or f"negative_{idx}")
        stem = Path(nc_path).stem
        matched_step = next(
            (st for st in form_tool_steps if "negative" in st["step"] and stem in st["step"]),
            next((st for st in form_tool_steps if f"negative_{idx:02d}" in st["step"]), None),
        )
        neg_controls_out.append(
            {
                "path": nc_path,
                "passed": bool(nc.get("passed")),
                "forbidden_axioms": [str(a) for a in (nc.get("forbidden_axioms") or ())],
                "compiler_output": (
                    (matched_step.get("stdout_preview") or matched_step.get("stderr_preview") or "")
                    if isinstance(matched_step, Mapping)
                    else ""
                ),
                "duration_s": matched_step.get("duration_s") if isinstance(matched_step, Mapping) else None,
            }
        )

    # Build vetted findings list (Per-Finding Lean Inspector)
    vetted_findings: list[dict[str, Any]] = []
    vetted_by_claim: dict[str, dict[str, Any]] = {}

    for idx, (slug, rdoc) in enumerate(verif_results_raw, 1):
        cid = str(rdoc.get("claim_id") or f"lean-claim-{idx:03d}").strip()
        pkg_id = str(rdoc.get("finding_package_id") or "").strip()
        f_row = findings_by_claim.get(cid) or (findings_by_pkg.get(pkg_id) if pkg_id else None) or {}

        w_doc = witness_by_claim.get(cid) or witness_by_slug.get(slug)
        k_rec = kernel_receipt_by_claim.get(cid) or kernel_receipt_by_slug.get(slug) or {}
        f_rec = formulation_receipt_by_claim.get(cid) or formulation_receipt_by_slug.get(slug) or {}
        proposal = f_rec.get("proposal") if isinstance(f_rec.get("proposal"), Mapping) else {}

        verdict = str(rdoc.get("verdict") or "inconclusive").strip()
        proof_strength = str(rdoc.get("proof_strength") or "NONE").strip()
        corr_status = str(rdoc.get("correspondence_status") or "UNMODELED").strip()
        ob_kind = str(rdoc.get("obligation_kind") or "none").strip()
        decl_name = (
            str(rdoc["declaration_name"]).strip()
            if isinstance(rdoc.get("declaration_name"), str) and rdoc["declaration_name"].strip()
            else (
                str(w_doc["declaration_name"]).strip()
                if isinstance(w_doc, Mapping) and isinstance(w_doc.get("declaration_name"), str)
                else None
            )
        )
        lean_mods = [
            str(m)
            for m in (
                rdoc.get("lean_modules")
                or (w_doc.get("lean_modules") if isinstance(w_doc, Mapping) else None)
                or proposal.get("lean_imports")
                or ()
            )
            if str(m).strip()
        ]
        affected_files = [
            np
            for af in (rdoc.get("affected_files") or ([f_row.get("file_path")] if f_row.get("file_path") else ()))
            for np in (_norm_lean_rel_path(af),)
            if np
        ]

        # Resolve .lean module text (cell _AppsecFindingCheck.lean -> witness.lean_source -> proposal.lean_source)
        cell_mod = cell_module_by_claim.get(cid) or cell_module_by_slug.get(slug) or ""
        if cell_mod.strip():
            lean_source = _sanitize_redacted(cell_mod)
            lean_source_origin = "cell_module"
        elif isinstance(w_doc, Mapping) and str(w_doc.get("lean_source") or "").strip():
            lean_source = _sanitize_redacted(
                _format_lean_module_fallback(
                    lean_source=str(w_doc["lean_source"]),
                    lean_imports=lean_mods,
                    declaration_name=decl_name,
                )
            )
            lean_source_origin = "witness_artifact"
        elif isinstance(proposal.get("lean_source"), str) and proposal["lean_source"].strip():
            lean_source = _sanitize_redacted(
                _format_lean_module_fallback(
                    lean_source=str(proposal["lean_source"]),
                    lean_imports=[str(x) for x in (proposal.get("lean_imports") or lean_mods)],
                    declaration_name=decl_name,
                )
            )
            lean_source_origin = "formulation_proposal"
        else:
            lean_source = ""
            lean_source_origin = "none"

        # Explicit line spans from ISR/Club finding packages, selection.json, or formulation candidate
        explicit_spans: dict[str, list[tuple[int, int]]] = {
            p: list(spans) for p, spans in (claim_line_spans.get(cid) or {}).items()
        }
        cand_meta = f_rec.get("candidate") if isinstance(f_rec.get("candidate"), Mapping) else {}
        if isinstance(cand_meta.get("line_spans"), Mapping):
            for sp_path, pairs in cand_meta["line_spans"].items():
                np = _norm_lean_rel_path(sp_path)
                if np and isinstance(pairs, Sequence):
                    explicit_spans.setdefault(np, []).extend(
                        (int(pr[0]), int(pr[1]))
                        for pr in pairs
                        if isinstance(pr, Sequence) and len(pr) == 2 and int(pr[0]) >= 1
                    )

        cpp_excerpt = _build_cpp_excerpt_record(
            affected_files=affected_files,
            explicit_spans=explicit_spans,
            finding_row=f_row,
            source_texts=source_texts,
            source_origins=source_origins,
            coverage_by_path=coverage_by_path,
        )

        file_laws: list[str] = []
        for af in affected_files:
            for lw in _expand_file_laws(coverage_by_path.get(af)):
                if lw not in file_laws:
                    file_laws.append(lw)

        witness_bindings: list[dict[str, str]] = []
        raw_wb = (
            (w_doc.get("witness_bindings") if isinstance(w_doc, Mapping) else None)
            or proposal.get("witness_bindings")
            or ()
        )
        for wb in raw_wb:
            if isinstance(wb, Mapping):
                witness_bindings.append(
                    {
                        "parameter": _cap_text(wb.get("parameter"), 128),
                        "lean_value": _cap_text(wb.get("lean_value"), 512),
                        "concrete_summary": _cap_text(wb.get("concrete_summary"), 512),
                    }
                )

        expected_violation = _cap_text(
            (w_doc.get("expected_violation") if isinstance(w_doc, Mapping) else None)
            or proposal.get("rationale")
            or rdoc.get("summary")
            or "",
            2000,
        )

        lean_chk = k_rec.get("lean_check") if isinstance(k_rec.get("lean_check"), Mapping) else {}
        lc_chk = k_rec.get("leanchecker") if isinstance(k_rec.get("leanchecker"), Mapping) else {}
        lean_stdout = _cap_text(lean_chk.get("stdout"), 4096)
        lean_stderr = _cap_text(lean_chk.get("stderr"), 4096)
        axioms_used = [str(a) for a in (rdoc.get("axioms_used") or ())]
        forbidden_axioms = [str(a) for a in (rdoc.get("forbidden_axioms") or ())]
        if not lean_stdout and bool(rdoc.get("kernel_checked")) and decl_name:
            if axioms_used:
                lean_stdout = f"'{decl_name}' depends on axioms: [{', '.join(axioms_used)}]"
            else:
                lean_stdout = f"'{decl_name}' does not depend on any axioms"

        sev = str(f_row.get("severity") or "unrated").lower()
        cwe_id = str(f_row.get("cwe_id") or cand_meta.get("weakness_cwe") or "Unmapped")
        lane_key = str(f_row.get("lane_key") or "isr_blind")
        lane_label = str(
            f_row.get("lane")
            or {
                "sast_lead": "SAST Lead Review",
                "hunt_club": "Independent Hunt Club",
                "isr_blind": "ISR Blind Hunt",
            }.get(lane_key, "ISR Blind Hunt")
        )
        adj_state = str(
            f_row.get("adjudicated_state") or cand_meta.get("state") or "supported"
        ).lower()
        title = _cap_text(
            f_row.get("title") or cand_meta.get("title") or rdoc.get("summary") or cid,
            260,
        )

        item_rec: dict[str, Any] = {
            "index": idx,
            "slug": slug,
            "claim_id": cid,
            "short_id": str(f_row.get("short_id") or cid.replace("claim-", "")[:8].upper()),
            "ticket_id": str(f_row.get("ticket_id") or f"LEAN-{idx:03d}"),
            "finding_package_id": pkg_id,
            "finding_package_sha256": str(rdoc.get("finding_package_sha256") or ""),
            "title": title,
            "severity": sev,
            "severity_color": SEV_COLORS.get(sev, "#475569"),
            "cwe_id": cwe_id,
            "lane": lane_label,
            "lane_key": lane_key,
            "adjudicated_state": adj_state,
            "triage_status": str(f_row.get("triage_status") or "real_issue"),
            "poc_status": str(f_row.get("poc_status") or "none"),
            "validation_status": str(f_row.get("validation_status") or "none"),
            "verdict": verdict,
            "verdict_label": _LEAN_VERDICT_LABELS.get(verdict, verdict),
            "filter_bucket": _LEAN_VERDICT_BUCKETS.get(verdict, "inconclusive"),
            "proof_strength": proof_strength,
            "correspondence_status": corr_status,
            "obligation_kind": ob_kind,
            "declaration_name": decl_name or "",
            "lean_modules": lean_mods,
            "laws": file_laws,
            "modeled_symbols": [str(s) for s in (proposal.get("modeled_symbols") or ())],
            "affected_files": affected_files,
            "primary_location": cpp_excerpt["focus_locator"] or str(f_row.get("primary_location") or ""),
            "cpp_excerpt": cpp_excerpt,
            "lean_source": lean_source,
            "has_lean_source": bool(lean_source.strip()),
            "lean_source_origin": lean_source_origin,
            "kernel_checked": bool(rdoc.get("kernel_checked")),
            "leanchecker_verified": bool(rdoc.get("leanchecker_verified")),
            "axioms_used": axioms_used,
            "forbidden_axioms": forbidden_axioms,
            "witness_bindings": witness_bindings,
            "expected_violation": expected_violation,
            "compiler_output": {
                "lean_ok": lean_chk.get("ok", bool(rdoc.get("kernel_checked"))),
                "lean_status": str(
                    lean_chk.get("status")
                    or ("succeeded" if rdoc.get("kernel_checked") else "not_run")
                ),
                "lean_exit_code": lean_chk.get("exit_code"),
                "lean_stdout": lean_stdout,
                "lean_stderr": lean_stderr,
                "lean_error_detail": _cap_text(lean_chk.get("error_detail"), 1000),
                "leanchecker_ok": (
                    lc_chk.get("ok") if lc_chk else (True if rdoc.get("leanchecker_verified") else None)
                ),
                "leanchecker_status": str(
                    lc_chk.get("status")
                    if lc_chk
                    else ("succeeded" if rdoc.get("leanchecker_verified") else "not_run")
                ),
                "leanchecker_stdout": _cap_text(lc_chk.get("stdout"), 2000) if lc_chk else "",
                "leanchecker_stderr": _cap_text(lc_chk.get("stderr"), 2000) if lc_chk else "",
            },
            "formulation": {
                "status": str(f_rec.get("status") or ("succeeded" if lean_source else "not_applicable")),
                "attempts": int(f_rec.get("attempts") or (1 if lean_source else 0)),
                "remediation_attempts_used": int(f_rec.get("remediation_attempts_used") or 0),
                "rationale": _cap_text(proposal.get("rationale") or rdoc.get("summary") or "", 2000),
                "errors": [_cap_text(e, 400) for e in (f_rec.get("errors") or ())][:8],
            },
            "summary": _cap_text(rdoc.get("summary"), 2000),
            "finding_summary": _cap_text(f_row.get("summary") or f_row.get("red_statement") or "", 2000),
            "gaps": [_cap_text(g, 512) for g in (rdoc.get("gaps") or ())],
        }
        vetted_findings.append(item_rec)
        vetted_by_claim[cid] = item_rec

    # Cross-tabulate ALL pipeline findings against coverage.md & Lean outcomes
    coverage_buckets = (
        "whole_value_model",
        "projection",
        "Excluded",
        "Unsupported",
        "outside_formalization_tree",
    )
    lane_keys_order = ("sast_lead", "hunt_club", "isr_blind")
    lane_display_names = {
        "sast_lead": "SAST",
        "hunt_club": "Hunt Club",
        "isr_blind": "ISR Blind Hunt",
    }

    by_coverage_bucket: dict[str, dict[str, int]] = {
        b: {
            "total": 0,
            "confirmed": 0,
            "supported": 0,
            "refuted_or_dismissed": 0,
            "undetermined": 0,
            "sast_lead": 0,
            "hunt_club": 0,
            "isr_blind": 0,
            "lean_corroborated": 0,
            "lean_refuted": 0,
            "lean_model_proven": 0,
            "lean_inconclusive": 0,
            "lean_unmodeled": 0,
        }
        for b in coverage_buckets
    }

    agreement_rows = ("confirmed", "supported", "refuted_dismissed", "undetermined")
    agreement_cols = (
        "corroborated_by_counterexample",
        "refuted_by_proof",
        "model_proven_correspondence_assumed",
        "inconclusive",
        "unmodeled_scope",
        "not_vetted",
    )
    agreement_matrix: dict[str, dict[str, int]] = {
        rk: {ck: 0 for ck in agreement_cols} for rk in agreement_rows
    }

    file_finding_stats: dict[str, dict[str, Any]] = defaultdict(
        lambda: {
            "total": 0,
            "actionable": 0,
            "confirmed": 0,
            "supported": 0,
            "refuted_dismissed": 0,
            "crit_high": 0,
            "poc_count": 0,
            "cwes": set(),
            "lanes": set(),
            "lean_verdicts": Counter(),
        }
    )

    law_intersection_acc: dict[str, dict[str, Any]] = {}
    raw_laws_list = cov_doc.get("laws") if isinstance(cov_doc, Mapping) else None
    for lw_entry in raw_laws_list or ():
        if not isinstance(lw_entry, Mapping) or not lw_entry.get("law_id"):
            continue
        lid = str(lw_entry["law_id"]).strip()
        law_intersection_acc[lid] = {
            "law_id": lid,
            "origin": "laws_table",
            "lean_modules": [str(m) for m in (lw_entry.get("lean_modules") or ())],
            "summary": _cap_text(lw_entry.get("summary"), 600),
            "modeled_files_count": 0,
            "sast_lead": 0,
            "hunt_club": 0,
            "isr_blind": 0,
            "confirmed": 0,
            "supported": 0,
            "refuted_dismissed": 0,
            "total_findings": 0,
            "lean_corroborated": 0,
            "lean_refuted": 0,
            "lean_model_proven": 0,
            "lean_inconclusive": 0,
        }

    # Include auxiliary P1-P3 laws referenced in coverage.md notes
    for cov_p, cov_e in sorted(coverage_by_path.items()):
        if cov_e.get("coverage_status") == "Partial":
            for lid in cov_e.get("expanded_laws") or ():
                if lid not in law_intersection_acc:
                    law_intersection_acc[lid] = {
                        "law_id": lid,
                        "origin": "coverage_notes",
                        "lean_modules": [str(m) for m in (cov_e.get("lean_modules") or ())],
                        "summary": f"Auxiliary property {lid} referenced in {cov_p} ({_cap_text(cov_e.get('notes'), 200)})",
                        "modeled_files_count": 0,
                        "sast_lead": 0,
                        "hunt_club": 0,
                        "isr_blind": 0,
                        "confirmed": 0,
                        "supported": 0,
                        "refuted_dismissed": 0,
                        "total_findings": 0,
                        "lean_corroborated": 0,
                        "lean_refuted": 0,
                        "lean_model_proven": 0,
                        "lean_inconclusive": 0,
                    }
                law_intersection_acc[lid]["modeled_files_count"] += 1

    # Helper to classify LLM finding state into the 4 agreement rows
    def _llm_state_bucket(f: Mapping[str, Any]) -> str:
        adj = str(f.get("adjudicated_state") or "").strip().lower()
        tri = str(f.get("triage_status") or "").strip().lower()
        if adj == "confirmed":
            return "confirmed"
        if adj == "supported" or tri == "real_issue":
            return "supported"
        if tri == "not_an_issue" or adj in {"contradicted", "not_reachable", "not_exploitable_in_observed_configuration", "out_of_scope", "rejected"}:
            return "refuted_dismissed"
        return "undetermined"

    # Merge any vetted findings whose claim_id wasn't in all_findings so matrix sums stay exact
    combined_findings_for_crossover: list[Mapping[str, Any]] = list(all_findings)
    for vf in vetted_findings:
        if vf["claim_id"] not in findings_by_claim:
            combined_findings_for_crossover.append(
                {
                    "claim_id": vf["claim_id"],
                    "file_path": vf["affected_files"][0] if vf["affected_files"] else "",
                    "lane_key": vf["lane_key"],
                    "adjudicated_state": vf["adjudicated_state"],
                    "triage_status": vf["triage_status"],
                    "severity": vf["severity"],
                    "cwe_id": vf["cwe_id"],
                    "poc_status": vf["poc_status"],
                    "has_poc_code": False,
                }
            )

    for f in combined_findings_for_crossover:
        cid = str(f.get("claim_id") or "")
        fp = _norm_lean_rel_path(f.get("file_path"))
        lk = str(f.get("lane_key") or "isr_blind")
        if lk not in lane_keys_order:
            lk = "isr_blind"
        llm_bucket = _llm_state_bucket(f)
        vf_match = vetted_by_claim.get(cid)
        v_col = vf_match["verdict"] if (vf_match and vf_match["verdict"] in agreement_cols) else "not_vetted"
        agreement_matrix[llm_bucket][v_col] += 1

        cov_e = coverage_by_path.get(fp) if fp else None
        if isinstance(cov_e, Mapping):
            c_st = str(cov_e.get("coverage_status") or "")
            c_fid = str(cov_e.get("model_fidelity") or "")
            if c_st == "Partial" and c_fid == "whole_value_model":
                cb_key = "whole_value_model"
            elif c_st == "Partial":
                cb_key = "projection"
            elif c_st == "Excluded":
                cb_key = "Excluded"
            elif c_st == "Unsupported":
                cb_key = "Unsupported"
            else:
                cb_key = "outside_formalization_tree"
        else:
            cb_key = "outside_formalization_tree"

        b_row = by_coverage_bucket[cb_key]
        b_row["total"] += 1
        b_row[lk] += 1
        if llm_bucket == "confirmed":
            b_row["confirmed"] += 1
        elif llm_bucket == "supported":
            b_row["supported"] += 1
        elif llm_bucket == "refuted_dismissed":
            b_row["refuted_or_dismissed"] += 1
        else:
            b_row["undetermined"] += 1

        if vf_match:
            vd = vf_match["verdict"]
            if vd == "corroborated_by_counterexample":
                b_row["lean_corroborated"] += 1
            elif vd == "refuted_by_proof":
                b_row["lean_refuted"] += 1
            elif vd == "model_proven_correspondence_assumed":
                b_row["lean_model_proven"] += 1
            elif vd == "inconclusive":
                b_row["lean_inconclusive"] += 1
            elif vd == "unmodeled_scope":
                b_row["lean_unmodeled"] += 1

        if fp:
            f_stat = file_finding_stats[fp]
            f_stat["total"] += 1
            if llm_bucket in {"confirmed", "supported"}:
                f_stat["actionable"] += 1
            if llm_bucket == "confirmed":
                f_stat["confirmed"] += 1
            elif llm_bucket == "supported":
                f_stat["supported"] += 1
            elif llm_bucket == "refuted_dismissed":
                f_stat["refuted_dismissed"] += 1
            if str(f.get("severity") or "").lower() in {"critical", "high"} and llm_bucket in {"confirmed", "supported"}:
                f_stat["crit_high"] += 1
            if f.get("poc_status") in {"compile_verified", "artifact_generated"} or f.get("has_poc_code"):
                f_stat["poc_count"] += 1
            cwe_v = str(f.get("cwe_id") or "")
            if cwe_v and cwe_v != "Unmapped" and llm_bucket in {"confirmed", "supported"}:
                f_stat["cwes"].add(cwe_v)
            f_stat["lanes"].add(lane_display_names[lk])
            if vf_match:
                f_stat["lean_verdicts"][vf_match["verdict"]] += 1

        if isinstance(cov_e, Mapping) and cov_e.get("coverage_status") == "Partial":
            for lid in cov_e.get("expanded_laws") or ():
                if lid not in law_intersection_acc:
                    continue
                l_acc = law_intersection_acc[lid]
                l_acc["total_findings"] += 1
                l_acc[lk] += 1
                if llm_bucket == "confirmed":
                    l_acc["confirmed"] += 1
                elif llm_bucket == "supported":
                    l_acc["supported"] += 1
                elif llm_bucket == "refuted_dismissed":
                    l_acc["refuted_dismissed"] += 1
                if vf_match:
                    vd = vf_match["verdict"]
                    if vd == "corroborated_by_counterexample":
                        l_acc["lean_corroborated"] += 1
                    elif vd == "refuted_by_proof":
                        l_acc["lean_refuted"] += 1
                    elif vd == "model_proven_correspondence_assumed":
                        l_acc["lean_model_proven"] += 1
                    elif vd == "inconclusive":
                        l_acc["lean_inconclusive"] += 1

    # Enrich coverage.md per-file table with finding statistics
    coverage_table_rows: list[dict[str, Any]] = []
    for cov_p, cov_e in sorted(coverage_by_path.items()):
        fst = file_finding_stats.get(cov_p)
        coverage_table_rows.append(
            {
                "path": cov_p,
                "coverage_status": str(cov_e.get("coverage_status") or "Unsupported"),
                "model_fidelity": str(cov_e.get("model_fidelity") or "unmodeled"),
                "excerpt_verified": bool(cov_e.get("excerpt_verified")),
                "expected_sha256": cov_e.get("expected_sha256"),
                "observed_sha256": cov_e.get("observed_sha256"),
                "modeled_line_ranges": list(cov_e.get("modeled_line_ranges") or ()),
                "laws": list(cov_e.get("expanded_laws") or ()),
                "lean_modules": [str(m) for m in (cov_e.get("lean_modules") or ())],
                "notes": _cap_text(cov_e.get("notes"), 600),
                "confirmed_findings": int(fst["confirmed"]) if fst else 0,
                "supported_findings": int(fst["supported"]) if fst else 0,
                "actionable_findings": int(fst["actionable"]) if fst else 0,
                "poc_count": int(fst["poc_count"]) if fst else 0,
                "cwes": sorted(fst["cwes"]) if fst else [],
            }
        )

    # Formalization Expansion ROI Backlog ("What To Formalize Next")
    roi_candidates_paths = sorted(
        {
            *(
                p
                for p, ce in coverage_by_path.items()
                if ce.get("coverage_status") in {"Excluded", "Unsupported"}
                or ce.get("model_fidelity") == "projection"
            ),
            *(
                p
                for p, fst in file_finding_stats.items()
                if fst["actionable"] > 0
                and (
                    p not in coverage_by_path
                    or coverage_by_path[p].get("model_fidelity") != "whole_value_model"
                )
            ),
        }
    )

    roi_backlog: list[dict[str, Any]] = []
    for rp in roi_candidates_paths:
        cov_e = coverage_by_path.get(rp)
        fst = file_finding_stats.get(rp)
        c_status = str(cov_e.get("coverage_status") or "Unlisted") if isinstance(cov_e, Mapping) else "Unlisted"
        c_fid = str(cov_e.get("model_fidelity") or "unmodeled") if isinstance(cov_e, Mapping) else "unmodeled"
        is_test_file = rp.endswith(("_test.cpp", "_test.cc", "_test.py")) or "/test/" in f"/{rp}"
        confirmed_n = int(fst["confirmed"]) if fst else 0
        supported_n = int(fst["supported"]) if fst else 0
        actionable_n = int(fst["actionable"]) if fst else 0
        crit_high_n = int(fst["crit_high"]) if fst else 0
        poc_n = int(fst["poc_count"]) if fst else 0
        cwes_list = sorted(fst["cwes"]) if fst else []
        lanes_list = sorted(fst["lanes"]) if fst else []
        is_cpp = Path(rp).suffix.lower() in {".cpp", ".cc", ".cxx", ".c", ".h", ".hpp"}

        # Skip zero-finding test files so the engineering backlog stays focused on production code
        if is_test_file and actionable_n == 0:
            continue

        roi_score = (
            confirmed_n * 6
            + crit_high_n * 5
            + poc_n * 5
            + supported_n * 3
            + len(cwes_list) * 2
            + (4 if is_cpp else 1)
            + (3 if c_fid == "projection" and actionable_n > 0 else 0)
        )
        if c_fid == "projection":
            rec_action = (
                "Upgrade Projection -> Whole-Value Model (model framing/error/bounds branches & pin check-sources.sh)"
            )
            gap_kind = "Partial (Projection Only)"
        elif c_status == "Excluded":
            rec_action = (
                "Bring Excluded C++/Service File Into Scope (author new formalization/LEAN/*.lean module + SHA-256 excerpt)"
                if is_cpp
                else "Add Interface / Protocol Specification Module in formalization/LEAN/"
            )
            gap_kind = "Excluded"
        elif c_status == "Unsupported":
            rec_action = "Author Behavioral State/Route Model in formalization/LEAN/ + check-sources.sh Pin"
            gap_kind = "Unsupported"
        else:
            rec_action = (
                "Extend formalization/coverage.md & Add Lean Specification Module"
                if is_cpp
                else "Outside C++ Formalization Tree (Add Cross-Component Spec or Keep in SAST/ISR)"
            )
            gap_kind = "Outside coverage.md"

        roi_backlog.append(
            {
                "path": rp,
                "language": _language_from_path(rp),
                "is_cpp": is_cpp,
                "coverage_status": c_status,
                "model_fidelity": c_fid,
                "gap_kind": gap_kind,
                "confirmed_count": confirmed_n,
                "supported_count": supported_n,
                "actionable_count": actionable_n,
                "crit_high_count": crit_high_n,
                "poc_count": poc_n,
                "cwes": cwes_list,
                "lanes": lanes_list,
                "existing_laws": list(cov_e.get("expanded_laws") or ()) if isinstance(cov_e, Mapping) else [],
                "existing_modules": [str(m) for m in (cov_e.get("lean_modules") or ())] if isinstance(cov_e, Mapping) else [],
                "notes": _cap_text(cov_e.get("notes"), 320) if isinstance(cov_e, Mapping) else "",
                "roi_score": roi_score,
                "recommended_action": rec_action,
            }
        )

    roi_backlog.sort(
        key=lambda r: (
            -int(r["actionable_count"] > 0),
            -int(r["roi_score"]),
            -int(r["confirmed_count"]),
            -int(r["poc_count"]),
            -int(r["is_cpp"]),
            r["path"],
        )
    )
    for rank_idx, row in enumerate(roi_backlog, 1):
        row["rank"] = rank_idx

    # Telemetry for lean_obligation_writer & tool-lean
    tsum_raw = read_json_ro(root / "data" / "telemetry" / "summary.json")
    tsum_map = tsum_raw if isinstance(tsum_raw, Mapping) else {}
    lean_invs = [
        inv
        for inv in (tsum_map.get("model_invocations") or ())
        if isinstance(inv, Mapping)
        and (
            inv.get("job_id") == "job_lean_finding_verification"
            or inv.get("role") == "lean_obligation_writer"
        )
    ]
    receipt_calls = sum(int(fr.get("attempts") or 0) for fr in formulation_receipt_by_slug.values())
    receipt_rems = sum(
        int(fr.get("remediation_attempts_used") or 0) for fr in formulation_receipt_by_slug.values()
    )
    llm_calls = max(len(lean_invs), receipt_calls)
    llm_in_toks = sum(
        int(inv["input_tokens"])
        for inv in lean_invs
        if isinstance(inv.get("input_tokens"), int) and inv["input_tokens"] >= 0
    )
    llm_out_toks = sum(
        int(inv["output_tokens"])
        for inv in lean_invs
        if isinstance(inv.get("output_tokens"), int) and inv["output_tokens"] >= 0
    )
    served_models = sorted(
        {
            str(inv.get("served_model") or inv.get("model") or "").strip()
            for inv in lean_invs
            if str(inv.get("served_model") or inv.get("model") or "").strip()
        }
    )
    if not served_models:
        lfv_cfg = (
            (jobs_cfg.get("job_lean_finding_verification") or {}).get("settings")
            if isinstance(jobs_cfg.get("job_lean_finding_verification"), Mapping)
            else {}
        )
        m_def = (
            ((lfv_cfg.get("models") or {}).get("default") or {})
            if isinstance(lfv_cfg, Mapping) and isinstance(lfv_cfg.get("models"), Mapping)
            else {}
        )
        if isinstance(m_def, Mapping) and m_def.get("model"):
            served_models = [f"{m_def.get('provider', 'configured')}/{m_def['model']}"]

    kernel_checks_total = len(kernel_receipt_by_slug)
    kernel_timeouts = sum(
        1
        for kr in kernel_receipt_by_slug.values()
        if isinstance(kr.get("lean_check"), Mapping) and kr["lean_check"].get("status") == "timeout"
    ) + sum(1 for st in form_tool_steps if st.get("timed_out"))
    kernel_ooms = sum(
        1
        for kr in kernel_receipt_by_slug.values()
        if isinstance(kr.get("lean_check"), Mapping) and kr["lean_check"].get("status") == "oom"
    ) + sum(1 for st in form_tool_steps if st.get("oom_killed"))
    form_step_wall_s = round(
        sum(float(st["duration_s"]) for st in form_tool_steps if isinstance(st.get("duration_s"), (int, float))),
        3,
    )

    # Counts & top-level KPI summary
    f_counts = (
        form_summary.get("counts")
        if isinstance(form_summary, Mapping) and isinstance(form_summary.get("counts"), Mapping)
        else {}
    )
    ax_audit = (
        form_summary.get("axiom_audit")
        if isinstance(form_summary, Mapping) and isinstance(form_summary.get("axiom_audit"), Mapping)
        else {}
    )
    v_counts = (
        verif_summary.get("counts")
        if isinstance(verif_summary, Mapping) and isinstance(verif_summary.get("counts"), Mapping)
        else {}
    )

    whole_value_files_count = sum(
        1
        for c in coverage_table_rows
        if c["coverage_status"] == "Partial" and c["model_fidelity"] == "whole_value_model"
    )
    projection_files_count = sum(
        1
        for c in coverage_table_rows
        if c["coverage_status"] == "Partial" and c["model_fidelity"] == "projection"
    )
    modeled_files_count = (
        int(f_counts["modeled_files_count"])
        if isinstance(f_counts.get("modeled_files_count"), int)
        else (whole_value_files_count + projection_files_count)
    )
    excluded_files_count = (
        int(f_counts["excluded_files_count"])
        if isinstance(f_counts.get("excluded_files_count"), int)
        else sum(1 for c in coverage_table_rows if c["coverage_status"] == "Excluded")
    )
    unsupported_files_count = (
        int(f_counts["unsupported_files_count"])
        if isinstance(f_counts.get("unsupported_files_count"), int)
        else sum(1 for c in coverage_table_rows if c["coverage_status"] == "Unsupported")
    )
    laws_count = (
        int(f_counts["laws_count"])
        if isinstance(f_counts.get("laws_count"), int)
        else sum(1 for lw in law_intersection_acc.values() if lw["origin"] == "laws_table")
    )

    excerpts_total = (
        int(ex_summary_map["total"])
        if isinstance(ex_summary_map.get("total"), int)
        else len(excerpt_pins)
    )
    excerpts_matched = (
        int(ex_summary_map["matched"])
        if isinstance(ex_summary_map.get("matched"), int)
        else sum(1 for p in excerpt_pins if p["matched"])
    )
    excerpts_mismatched = (
        int(ex_summary_map["mismatched"])
        if isinstance(ex_summary_map.get("mismatched"), int)
        else sum(1 for p in excerpt_pins if p["status"] == "MISMATCHED")
    )
    excerpts_missing = (
        int(ex_summary_map["missing_files"])
        if isinstance(ex_summary_map.get("missing_files"), int)
        else sum(1 for p in excerpt_pins if p["status"] == "MISSING")
    )

    declarations_audited = (
        int(ax_audit["declarations_audited"])
        if isinstance(ax_audit.get("declarations_audited"), int)
        else len(audited_declarations)
    )
    forbidden_axioms_found = [str(a) for a in (ax_audit.get("forbidden_axioms_found") or ())]

    total_candidates = (
        int(v_counts["total_candidates"])
        if isinstance(v_counts.get("total_candidates"), int)
        else len(vetted_findings)
    )
    modeled_candidates = (
        int(v_counts["modeled_candidates"])
        if isinstance(v_counts.get("modeled_candidates"), int)
        else sum(1 for vf in vetted_findings if vf["verdict"] != "unmodeled_scope")
    )
    corroborated_count = (
        int(v_counts["corroborated_count"])
        if isinstance(v_counts.get("corroborated_count"), int)
        else sum(1 for vf in vetted_findings if vf["verdict"] == "corroborated_by_counterexample")
    )
    refuted_source_proven_count = (
        int(v_counts["refuted_source_proven_count"])
        if isinstance(v_counts.get("refuted_source_proven_count"), int)
        else sum(1 for vf in vetted_findings if vf["verdict"] == "refuted_by_proof")
    )
    model_proven_assumed_count = (
        int(v_counts["model_proven_assumed_count"])
        if isinstance(v_counts.get("model_proven_assumed_count"), int)
        else sum(1 for vf in vetted_findings if vf["verdict"] == "model_proven_correspondence_assumed")
    )
    unmodeled_count = (
        int(v_counts["unmodeled_count"])
        if isinstance(v_counts.get("unmodeled_count"), int)
        else sum(1 for vf in vetted_findings if vf["verdict"] == "unmodeled_scope")
    )
    inconclusive_count = (
        int(v_counts["inconclusive_count"])
        if isinstance(v_counts.get("inconclusive_count"), int)
        else sum(1 for vf in vetted_findings if vf["verdict"] == "inconclusive")
    )
    witnesses_count = (
        int(v_counts["witnesses_count"])
        if isinstance(v_counts.get("witnesses_count"), int)
        else sum(1 for vf in vetted_findings if vf["witness_bindings"])
    )

    toolchain_val = str(
        (form_summary.get("toolchain") if isinstance(form_summary, Mapping) and form_summary.get("toolchain") else None)
        or LEAN_TOOLCHAIN_DEFAULT
    )

    all_lean_gaps: list[str] = []
    for g_src in (
        form_state["gap_reasons"],
        (form_summary.get("gaps") if isinstance(form_summary, Mapping) else None) or (),
        verif_state["gap_reasons"],
        (verif_summary.get("gaps") if isinstance(verif_summary, Mapping) else None) or (),
    ):
        for g_item in g_src:
            gs = _cap_text(g_item, 480)
            if gs and gs not in all_lean_gaps:
                all_lean_gaps.append(gs)

    if not form_state["present"] and not verif_state["present"]:
        provenance_notes.append(
            f"Run {cfg_facts['run_id']} has no Lean formalization/verification job outputs ({form_state['state_reason']}); "
            "rendering truthful NOT_APPLICABLE / PENDING baseline."
        )
    elif form_state["sealed"] and not verif_state["sealed"]:
        provenance_notes.append(
            f"Run {cfg_facts['run_id']} sealed job_lean_formalization ({excerpts_matched}/{excerpts_total} excerpts, "
            f"{declarations_audited} kernel-audited declarations); job_lean_finding_verification is {verif_state['badge_status']}."
        )

    lean_summary: dict[str, Any] = {
        "run_id": cfg_facts["run_id"],
        "target_repo": target_repo,
        **cfg_facts["revision_fields"],
        "target_git_sha": cfg_facts["revision_fields"]["target_commit"] or "",
        "target_sha": str(cfg_facts["target_sha"] or ""),
        "profile": cfg_facts["profile"] or "default",
        "toolchain": toolchain_val,
        "package_name": str(form_summary.get("package_name") or "") if isinstance(form_summary, Mapping) else "",
        "roots": [str(r) for r in ((form_summary.get("roots") if isinstance(form_summary, Mapping) else None) or ())],
        "formalization_present": bool(form_summary.get("formalization_present")) if isinstance(form_summary, Mapping) else False,
        "formalization_job_status": form_state["badge_status"],
        "verification_job_status": verif_state["badge_status"],
        "formalization_payload_status": str(form_summary.get("status") or "unavailable") if isinstance(form_summary, Mapping) else "unavailable",
        "verification_payload_status": str(verif_summary.get("status") or "unavailable") if isinstance(verif_summary, Mapping) else "unavailable",
        "build_verified": bool(form_summary.get("build_verified")) if isinstance(form_summary, Mapping) else False,
        "leanchecker_verified": bool(form_summary.get("leanchecker_verified")) if isinstance(form_summary, Mapping) else False,
        "axiom_audit_passed": bool(ax_audit.get("passed")),
        "cache_published": bool(form_summary.get("cache_published")) if isinstance(form_summary, Mapping) else False,
        "modeled_files_count": modeled_files_count,
        "whole_value_files_count": whole_value_files_count,
        "projection_files_count": projection_files_count,
        "excluded_files_count": excluded_files_count,
        "unsupported_files_count": unsupported_files_count,
        "laws_count": laws_count,
        "excerpts_total": excerpts_total,
        "excerpts_matched": excerpts_matched,
        "excerpts_mismatched": excerpts_mismatched,
        "excerpts_missing": excerpts_missing,
        "declarations_audited": declarations_audited,
        "forbidden_axioms_count": len(forbidden_axioms_found),
        "forbidden_axioms_found": forbidden_axioms_found,
        "negative_controls_total": len(neg_controls_out),
        "negative_controls_passed": sum(1 for nc in neg_controls_out if nc["passed"]),
        "total_candidates": total_candidates,
        "modeled_candidates": modeled_candidates,
        "corroborated_count": corroborated_count,
        "refuted_source_proven_count": refuted_source_proven_count,
        "model_proven_assumed_count": model_proven_assumed_count,
        "unmodeled_count": unmodeled_count,
        "inconclusive_count": inconclusive_count,
        "witnesses_count": witnesses_count,
        "vetted_with_lean_source": sum(1 for vf in vetted_findings if vf["has_lean_source"]),
        "pipeline_findings_total": len(combined_findings_for_crossover),
        "pipeline_actionable_total": sum(
            1 for f in combined_findings_for_crossover if _llm_state_bucket(f) in {"confirmed", "supported"}
        ),
        "lean_gaps_count": len(all_lean_gaps),
    }

    return {
        "summary": lean_summary,
        "formalization_job": {k: v for k, v in form_state.items() if k != "attempt_dir"},
        "verification_job": {k: v for k, v in verif_state.items() if k != "attempt_dir"},
        "vetted_findings": vetted_findings,
        "crossover": {
            "by_coverage_bucket": by_coverage_bucket,
            "agreement_matrix": agreement_matrix,
            "law_intersections": list(law_intersection_acc.values()),
        },
        "roi_backlog": roi_backlog[:60],
        "excerpt_pins": excerpt_pins,
        "coverage_files": coverage_table_rows,
        "whole_value_models": [
            {
                "symbols": [str(s) for s in (w.get("symbols") or ())],
                "lean_modules": [str(m) for m in (w.get("lean_modules") or ())],
                "assumptions": _cap_text(w.get("assumptions"), 1000),
            }
            for w in ((cov_doc.get("whole_value_models") if isinstance(cov_doc, Mapping) else None) or ())
            if isinstance(w, Mapping)
        ],
        "projections": [
            {
                "symbols": [str(s) for s in (p.get("symbols") or ())],
                "lean_modules": [str(m) for m in (p.get("lean_modules") or ())],
                "assumptions": _cap_text(p.get("assumptions"), 1000),
            }
            for p in ((cov_doc.get("projections") if isinstance(cov_doc, Mapping) else None) or ())
            if isinstance(p, Mapping)
        ],
        "audited_declarations": audited_declarations,
        "negative_controls": neg_controls_out,
        "telemetry": {
            "formalization_wall_s": form_state["duration_s"],
            "verification_wall_s": verif_state["duration_s"],
            "formalization_tool_wall_s": form_step_wall_s,
            "container_caps": container_caps,
            "formalization_steps": form_tool_steps,
            "kernel_checks_total": kernel_checks_total,
            "kernel_timeouts": kernel_timeouts,
            "kernel_ooms": kernel_ooms,
            "llm_role": "lean_obligation_writer",
            "llm_calls": llm_calls,
            "llm_input_tokens": llm_in_toks,
            "llm_output_tokens": llm_out_toks,
            "llm_total_tokens": llm_in_toks + llm_out_toks,
            "llm_remediations_used": receipt_rems,
            "served_models": served_models,
            "fault_barrier": {
                "layers": [
                    {
                        "layer": "Layer 1 · Item Barrier",
                        "mechanism": "safe_item_call",
                        "guarantee": "Isolates per-finding formulation/kernel faults to inconclusive + producer-gap/1 without aborting sibling candidates.",
                    },
                    {
                        "layer": "Layer 2 · Unit Barrier",
                        "mechanism": "wrap_non_halting_unit + salvage_degraded",
                        "guarantee": "Catches unit exceptions, records traceback & bounded gap, and writes schema-valid unit fallback JSON.",
                    },
                    {
                        "layer": "Layer 3 · Job Barrier",
                        "mechanism": "wrap_non_halting_job",
                        "guarantee": "Seals schema-valid degraded summaries under COMPLETED_WITH_GAPS—never halting Dagster or downstream reporting.",
                    },
                ],
                "formalization_gaps_count": int(form_state["gap_count"]),
                "verification_gaps_count": int(verif_state["gap_count"]),
                "gaps": all_lean_gaps,
            },
        },
        "provenance_notes": provenance_notes,
    }


__all__ = [
    "AttemptLocation",
    "POC_COLORS",
    "POC_LABELS",
    "SEV_COLORS",
    "SEV_RANK",
    "VAL_COLORS",
    "VAL_LABELS",
    "VAL_RANK",
    "extract_findings_bundle",
    "extract_lean_bundle",
    "extract_multi_run_bundle",
    "extract_single_run",
]
