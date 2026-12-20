"""Strictly read-only multi-run, telemetry, and developer-findings extractor for the HTML Report Suite.

Reads directly from run directories (``data/configuration/resolved.json``, ``data/telemetry/summary.json``,
``data/telemetry/trackers/*.json``, and sealed ``jobs/<job_id>/<instance>/current/`` outputs) with zero
hardcoded run IDs or machine paths and graceful degradation on partial, synthetic, or single-run layouts.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import difflib
import json
from pathlib import Path
import re
from typing import Any

from appsec_review.reporting.suite._common import (
    discover_peer_runs,
    iter_jsonl_ro,
    read_json_ro,
)

# Max pipeline.jsonl size (32 MiB) for in-memory aggregate_run_metrics fallback when summary.json is missing.
_MAX_INMEMORY_LOG_BYTES = 32 * 1024 * 1024

# Severity, validation, and PoC presentation constants (exact schema fidelity with Dev Workbench & Sprint Board).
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


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso_ts(raw: Any) -> float | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        return datetime.fromisoformat(raw.strip().replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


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
    return int(val) if float(val).is_integer() else round(float(val), 2)


def _dist_stats(values: Iterable[int | float]) -> dict[str, Any]:
    nums = sorted(float(v) for v in values if isinstance(v, (int, float)) and v >= 0)
    if not nums:
        return {"count": 0, "p50_ms": None, "p95_ms": None, "max_ms": None, "sum_ms": 0}
    total = sum(nums)
    mx = nums[-1]
    return {
        "count": len(nums),
        "p50_ms": _percentile(nums, 50.0),
        "p95_ms": _percentile(nums, 95.0),
        "max_ms": int(mx) if mx.is_integer() else round(mx, 2),
        "sum_ms": int(total) if total.is_integer() else round(total, 2),
    }


def _normalize_gap_reason(raw: str) -> str:
    text = " ".join(str(raw or "").strip().split())
    if not text:
        return "unspecified"
    text = _UUID_RE.sub("<id>", text)
    text = _TAGGED_ID_RE.sub(r"\1-<id>", text)
    text = _HEX_HASH_RE.sub("<hash>", text)
    return text[:180]


def _extract_target_display(target_root: str | None, resolved_cfg: Mapping[str, Any]) -> tuple[str, str]:
    """Return ``(target_repo_display, short_target_commit)`` dynamically from config/run metadata."""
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
    commit = ""
    for cand in (
        tgt.get("sha"),
        tgt.get("commit"),
        tgt.get("target_sha"),
        resolved_cfg.get("target_sha"),
    ):
        if isinstance(cand, str) and cand.strip():
            commit = cand.strip()[:12]
            break
    return repo or "unknown-target", commit


def _extract_resolved_config_facts(
    run_root: Path,
    resolved_cfg: Mapping[str, Any],
    run_doc: Mapping[str, Any],
) -> dict[str, Any]:
    """Extract profile, configured models, target info, source sha256, and concurrency knobs."""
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

    # Target root & target sha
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

    target_sha: str | None = None
    for cand in (
        run_doc.get("target_sha"),
        tgt.get("sha"),
        tgt.get("commit"),
        tgt.get("target_sha"),
        resolved_cfg.get("target_sha"),
    ):
        if isinstance(cand, str) and cand.strip():
            target_sha = cand.strip()
            break

    # Source / implementation release sha256
    source_sha256: str | None = None
    for cand in (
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

    # Configured models + per-job concurrency knobs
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

    dagster_run_id: str | None = None
    if isinstance(run_doc.get("dagster_run_id"), str) and run_doc["dagster_run_id"].strip():
        dagster_run_id = run_doc["dagster_run_id"].strip()
    if dagster_run_id is None:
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
                        dagster_run_id = cand.strip()
                        break

    created_at = (
        str(run_doc["created_at"]).strip()
        if isinstance(run_doc.get("created_at"), str) and run_doc["created_at"].strip()
        else None
    )

    return {
        "run_id": str(run_doc.get("run_id") or run_root.name),
        "dagster_run_id": dagster_run_id,
        "profile": profile_name,
        "target_root": target_root,
        "target_sha": target_sha,
        "source_sha256": source_sha256,
        "created_at": created_at,
        "configured_models": configured_models,
        "worker_pool_config": {
            "dagster": dagster_knobs,
            "job_concurrency_knobs": job_concurrency_knobs,
        },
    }


def _scan_job_attempts(run_root: Path, *, include_inflight: bool = False) -> list[AttemptLocation]:
    """Discover sealed ``current`` (and optionally latest inflight ``attempt_*``) job instances."""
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
            cur = idir / "current"
            if cur.exists() and cur.is_dir():
                try:
                    resolved = cur.resolve()
                except OSError:
                    resolved = cur
                found.append(
                    AttemptLocation(
                        job_id=jdir.name,
                        instance=idir.name,
                        attempt_name=resolved.name,
                        attempt_dir=resolved,
                        sealed_current=True,
                    )
                )
                continue
            if include_inflight:
                try:
                    attempts = sorted(
                        (p for p in idir.glob("attempt_*") if p.is_dir() and not p.is_symlink()),
                        key=lambda p: p.name,
                    )
                except OSError:
                    attempts = []
                if attempts:
                    latest = attempts[-1]
                    found.append(
                        AttemptLocation(
                            job_id=jdir.name,
                            instance=idir.name,
                            attempt_name=latest.name,
                            attempt_dir=latest,
                            sealed_current=False,
                        )
                    )
    return found


def _load_summary_doc(run_root: Path, provenance_notes: list[str]) -> tuple[dict[str, Any], str]:
    """Read ``data/telemetry/summary.json``, with bounded in-memory fallback to ``pipeline.jsonl``."""
    summary_path = run_root / "data" / "telemetry" / "summary.json"
    doc = read_json_ro(summary_path)
    if isinstance(doc, Mapping):
        return dict(doc), "summary.json"

    log_path = run_root / "data" / "logs" / "pipeline.jsonl"
    try:
        if log_path.is_file() and not log_path.is_symlink() and log_path.stat().st_size <= _MAX_INMEMORY_LOG_BYTES:
            from appsec_review.observability.telemetry import aggregate_run_metrics

            events = list(iter_jsonl_ro(log_path))
            if events:
                agg = aggregate_run_metrics(run_root.name, events)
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


def _load_trackers_ro(
    run_root: Path,
    *,
    include_inflight: bool = False,
    repository_root: Path | None = None,
    provenance_notes: list[str] | None = None,
) -> tuple[dict[str, Any], str | None]:
    """Load the 3 live issue trackers + summary strictly read-only, with in-memory render fallback."""
    tdir = run_root / "data" / "telemetry" / "trackers"
    sast_path = tdir / "critical-sast-tracker.json"
    hunt_path = tdir / "hunt-and-blind-vulns-tracker.json"
    ver_path = tdir / "verifier-leads-tracker.json"
    sum_path = tdir / "tracker-summary.json"

    sast_doc = read_json_ro(sast_path)
    hunt_doc = read_json_ro(hunt_path)
    ver_doc = read_json_ro(ver_path)
    sum_doc = read_json_ro(sum_path)

    if any(isinstance(d, Mapping) for d in (sast_doc, hunt_doc, ver_doc, sum_doc)):
        source_path = str(sum_path if isinstance(sum_doc, Mapping) else tdir)
        return (
            {
                "critical_sast": dict(sast_doc) if isinstance(sast_doc, Mapping) else {},
                "hunt_and_blind": dict(hunt_doc) if isinstance(hunt_doc, Mapping) else {},
                "verifier_leads": dict(ver_doc) if isinstance(ver_doc, Mapping) else {},
                "summary": dict(sum_doc) if isinstance(sum_doc, Mapping) else {},
            },
            source_path,
        )

    # In-memory fallback via render_issue_tracker_artifacts (never writes to disk).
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
            if any(parsed.values()):
                if provenance_notes is not None:
                    provenance_notes.append(
                        "Pre-written tracker JSONs were absent; rendered live issue trackers in-memory (read-only)."
                    )
                return parsed, "in_memory:render_issue_tracker_artifacts"
        except Exception:
            pass

    return (
        {"critical_sast": {}, "hunt_and_blind": {}, "verifier_leads": {}, "summary": {}},
        None,
    )


def _aggregate_invocations(
    invocations: Sequence[Mapping[str, Any]],
    *,
    include_by_job: bool = False,
    include_models_used: bool = False,
) -> dict[str, Any]:
    """Build the canonical LLM stats dict used in ``section_1.llm``, ``section_2.jobs[].llm``, and ``section_3_models``."""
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
        if isinstance(ec, str) and ec.strip():
            error_classes[ec.strip()] += 1
        fc = row.get("failure_category")
        if isinstance(fc, str) and fc.strip():
            failure_categories[fc.strip()] += 1
        fcode = row.get("failure_code")
        if isinstance(fcode, str) and fcode.strip():
            failure_codes[fcode.strip()] += 1
            if "schema" in fcode.lower() or "invalid" in fcode.lower():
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
        "statuses": dict(statuses),
        "succeeded": statuses.get("SUCCEEDED", 0),
        "failed": statuses.get("FAILED", 0),
        "timed_out": statuses.get("TIMED_OUT", 0),
        "retry_calls": retry_calls,
        "retry_count_sum": retry_count_sum,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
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
    else:
        out["invalid_output_calls"] = invalid_output_calls
    return out


def _load_dag_dependencies(job_ids: Iterable[str]) -> dict[str, set[str]]:
    """Fetch live DAG upstream dependencies from ``orchestration.topology``, failing open safely."""
    present = set(job_ids)
    deps: dict[str, set[str]] = {jid: set() for jid in present}
    try:
        from appsec_review.orchestration.topology import wave1_dependencies

        raw_deps = wave1_dependencies()
        for jid in present:
            upstream = raw_deps.get(jid)
            if upstream:
                deps[jid] = {u for u in upstream if u in present and u != jid}
    except Exception:
        pass
    return deps


def _compute_critical_path(job_durations: Mapping[str, float]) -> tuple[list[str], float]:
    """Compute the longest weighted dependency path across observed jobs using live DAG edges."""
    if not job_durations:
        return [], 0.0
    deps = _load_dag_dependencies(job_durations.keys())

    # Kahn topological sort (guarding against unexpected cycles gracefully).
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
    return path, round(best_time[end_job], 3)


def _compute_parallelization(
    jobs_list: Sequence[Mapping[str, Any]],
    wall_clock_s: float | None,
    summed_concurrent_task_ms: int | float | None,
    llm_stats: Mapping[str, Any],
) -> dict[str, Any]:
    """Compute sweep-line concurrency, parallelism factor, and live-DAG critical path."""
    intervals: list[tuple[float, float]] = []
    first_iso: str | None = None
    first_ts: float | None = None
    last_iso: str | None = None
    last_ts: float | None = None
    sum_dur = 0.0
    job_max_dur: dict[str, float] = {}

    for j in jobs_list:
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
    parallelism_factor = (
        round(sum_dur / effective_wall_s, 3)
        if (effective_wall_s is not None and effective_wall_s > 0 and sum_dur > 0)
        else None
    )

    # Sweep-line max concurrent job instances & time-weighted average concurrency.
    events: list[tuple[float, int]] = []
    for s_ts, f_ts in intervals:
        events.append((s_ts, 1))
        events.append((f_ts, -1))
    # Sort starts after ends at exact same timestamp so back-to-back jobs don't overcount.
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

    time_weighted_avg = (
        round(weighted_area / job_span_s, 3) if (job_span_s is not None and job_span_s > 0) else None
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
            round(summed_llm_s / effective_wall_s, 2)
            if (effective_wall_s is not None and effective_wall_s > 0 and summed_llm_s > 0)
            else None
        )
    )

    crit_jobs, crit_secs = _compute_critical_path(job_max_dur)

    return {
        "intervals_measured": len(intervals),
        "first_job_started_at": first_iso,
        "last_job_finished_at": last_iso,
        "job_span_s": job_span_s,
        "sum_job_durations_s": round(sum_dur, 3),
        "wall_clock_s": round(effective_wall_s, 3) if effective_wall_s is not None else None,
        "parallelism_factor": parallelism_factor,
        "max_concurrent_job_instances": max_concurrent,
        "time_weighted_avg_concurrency": time_weighted_avg,
        "summed_concurrent_task_s": summed_task_s,
        "concurrent_llm_dispatch_wall_s": conc_disp_s,
        "summed_llm_call_latency_s": summed_llm_s,
        "effective_llm_concurrency": eff_llm_conc,
        "critical_path_jobs": crit_jobs,
        "critical_path_seconds": crit_secs,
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


def _extract_findings_summary_from_trackers_and_jobs(
    run_root: Path,
    trackers: Mapping[str, Any],
    summary_doc: Mapping[str, Any],
    *,
    include_inflight: bool = False,
) -> dict[str, Any]:
    """Assemble ``section_1.findings`` from trackers, ``summary.json``, and sealed outputs."""
    t_sum = trackers.get("summary") if isinstance(trackers.get("summary"), Mapping) else {}
    sast_t = trackers.get("critical_sast") if isinstance(trackers.get("critical_sast"), Mapping) else {}
    hunt_t = trackers.get("hunt_and_blind") if isinstance(trackers.get("hunt_and_blind"), Mapping) else {}
    ver_t = trackers.get("verifier_leads") if isinstance(trackers.get("verifier_leads"), Mapping) else {}

    triage = summary_doc.get("triage_reduction") if isinstance(summary_doc.get("triage_reduction"), Mapping) else {}
    sast_alert_sum = triage.get("sast_alert_summary") if isinstance(triage.get("sast_alert_summary"), Mapping) else {}
    leads_doc = triage.get("leads") if isinstance(triage.get("leads"), Mapping) else {}

    raw_sast = sast_alert_sum.get("raw_observations") or sast_alert_sum.get("total_raw_alerts")
    in_scope = leads_doc.get("in_scope") or leads_doc.get("total_in_scope")
    triaged_admitted = leads_doc.get("admitted") or leads_doc.get("triaged_admitted")

    # Counts from tracker summary / individual trackers
    sast_counts = (
        dict(sast_t.get("counts"))
        if isinstance(sast_t.get("counts"), Mapping)
        else (dict(t_sum.get("critical_sast", {}).get("counts") or {}) if isinstance(t_sum.get("critical_sast"), Mapping) else {})
    )
    hunt_counts = (
        dict(hunt_t.get("counts"))
        if isinstance(hunt_t.get("counts"), Mapping)
        else (dict(t_sum.get("hunt_and_blind_combined", {}).get("counts") or {}) if isinstance(t_sum.get("hunt_and_blind_combined"), Mapping) else {})
    )
    ver_counts = (
        dict(ver_t.get("counts"))
        if isinstance(ver_t.get("counts"), Mapping)
        else (dict(t_sum.get("verifier_leads", {}).get("counts") or {}) if isinstance(t_sum.get("verifier_leads"), Mapping) else {})
    )

    hunt_rows = hunt_t.get("vulnerabilities") if isinstance(hunt_t.get("vulnerabilities"), list) else []
    blind_only_real = 0
    sast_corr_real = 0
    both_real = 0
    for h in hunt_rows:
        if not isinstance(h, Mapping):
            continue
        if str(h.get("status") or "").strip().lower() in ("real_issue", "confirmed"):
            ov = str(h.get("sast_overlap") or "").strip().lower()
            if ov == "sast_corroborated":
                sast_corr_real += 1
            else:
                blind_only_real += 1
            if h.get("club_and_hunt_both"):
                both_real += 1

    # Prefer explicit tracker-summary totals when present.
    hbc = t_sum.get("hunt_and_blind_combined") if isinstance(t_sum.get("hunt_and_blind_combined"), Mapping) else {}
    if isinstance(hbc.get("blind_only_real_issues"), int):
        blind_only_real = hbc["blind_only_real_issues"]
    if isinstance(hbc.get("sast_corroborated_real_issues"), int):
        sast_corr_real = hbc["sast_corroborated_real_issues"]
    if isinstance(hbc.get("club_and_hunt_both_real_issues"), int):
        both_real = hbc["club_and_hunt_both_real_issues"]

    # Lightweight scan of ISR findings / PoCs / Remediations / Validations / Attack chains counts
    isr_states: Counter[str] = Counter()
    isr_packages: set[str] = set()
    isr_claims_total = 0
    attack_chains_count = 0

    for loc in _scan_job_attempts(run_root, include_inflight=include_inflight):
        if loc.job_id == "job_inference_security_review":
            fdir = loc.attempt_dir / "out" / "scores_and_findings" / "findings"
            if fdir.is_dir():
                for fp in sorted(fdir.glob("*.json")):
                    fdoc = read_json_ro(fp)
                    if isinstance(fdoc, Mapping):
                        isr_claims_total += 1
                        st = str(fdoc.get("state") or fdoc.get("adjudicated_state") or "unknown").lower()
                        isr_states[st] += 1
                        pkg = fdoc.get("finding_package_id")
                        if isinstance(pkg, str) and pkg:
                            isr_packages.add(pkg)
            cdir = loc.attempt_dir / "out" / "scores_and_findings" / "attack_chains"
            if cdir.is_dir():
                attack_chains_count += sum(1 for _ in cdir.glob("*.json"))
            else:
                cfile = loc.attempt_dir / "out" / "scores_and_findings" / "chains.json"
                cdoc = read_json_ro(cfile)
                if isinstance(cdoc, list):
                    attack_chains_count += len(cdoc)
                elif isinstance(cdoc, Mapping) and isinstance(cdoc.get("chains"), list):
                    attack_chains_count += len(cdoc["chains"])

    pocs_summary = _quick_count_job_summary(run_root, "job_poc_generation", "poc_generation_summary/poc-generation.json", include_inflight=include_inflight)
    rem_summary = (
        _quick_count_job_summary(run_root, "job_remediation_planning", "remediation_planning_summary/remediation-planning.json", include_inflight=include_inflight)
        or _quick_count_job_summary(run_root, "job_remediation_planning", "remediation_proposals/remediation-planning.json", include_inflight=include_inflight)
    )
    val_summary = _quick_count_job_summary(run_root, "job_remediation_validation", "remediation_validation_summary/remediation-validations.json", include_inflight=include_inflight)

    lanes = t_sum.get("lanes") if isinstance(t_sum.get("lanes"), Mapping) else {}
    club_lane = lanes.get("independent_hunt_club") if isinstance(lanes.get("independent_hunt_club"), Mapping) else {}

    hunt_props = club_lane.get("propositions_proposed")
    if hunt_props is None:
        hunt_props = ver_t.get("total") if isinstance(ver_t.get("total"), int) else (len(ver_t.get("leads") or []) if ver_t else 0)
    hunt_conf = club_lane.get("real_issue") if isinstance(club_lane.get("real_issue"), int) else ver_counts.get("real_issue", 0)

    total_combined_confirmed = (
        sast_counts.get("real_issue", 0)
        + hunt_counts.get("real_issue", 0)
    )
    total_combined_findings = max(
        isr_claims_total,
        int(sast_t.get("total") or len(sast_t.get("findings") or []))
        + int(hunt_t.get("total") or len(hunt_rows)),
    )

    return {
        "raw_sast_observations": raw_sast,
        "in_scope_leads": in_scope,
        "triaged_admitted": triaged_admitted,
        "isr_claims_total": isr_claims_total,
        "isr_confirmed": isr_states.get("confirmed", 0),
        "isr_supported": isr_states.get("supported", 0),
        "isr_finding_packages": len(isr_packages),
        "hunt_club_propositions": hunt_props,
        "hunt_club_confirmed": hunt_conf,
        "hunt_club_supported": 0,
        "hunt_club_promoted_unique": blind_only_real,
        "total_combined_findings": total_combined_findings,
        "total_combined_confirmed": total_combined_confirmed,
        "blind_only_real_issues": blind_only_real,
        "sast_corroborated_real_issues": sast_corr_real,
        "club_and_hunt_both_real_issues": both_real,
        "pocs": pocs_summary,
        "remediations": rem_summary,
        "remediation_validations": val_summary,
        "attack_chains": attack_chains_count,
        "isr_claims_by_state": dict(isr_states),
        "hunt_club_overlapping_with_lanes": sast_corr_real,
        "tracker_critical_sast": {
            "total": int(sast_t.get("total") or len(sast_t.get("findings") or [])),
            "counts": sast_counts,
        },
        "tracker_hunt_and_blind": {
            "total": int(hunt_t.get("total") or len(hunt_rows)),
            "counts": hunt_counts,
        },
        "tracker_verifier_leads": {
            "total": int(ver_t.get("total") or len(ver_t.get("leads") or [])),
            "counts": ver_counts,
        },
    }


def _quick_count_job_summary(
    run_root: Path,
    job_id: str,
    rel_out_path: str,
    *,
    include_inflight: bool = False,
) -> dict[str, Any]:
    """Read a lightweight status-counter dict from a sealed (or inflight) summary artifact."""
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
    if "outcomes" in doc and isinstance(doc["outcomes"], list) and "by_status" not in out:
        c = Counter(str(r.get("status") or "unknown") for r in doc["outcomes"] if isinstance(r, Mapping))
        out["total"] = len(doc["outcomes"])
        out["by_status"] = dict(c)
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

    # Model invocations grouped globally, per-job, and per-model.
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

    # Cyber filter rejections count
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

    # Resource spans & admissions
    spans_summary, spans_by_job_count = _build_resource_spans_summary(summary_doc)
    admissions_summary, admissions_by_job_count = _build_resource_admissions_summary(summary_doc)

    # Job family wall spans from summary.json
    fam_spans_ms = (
        summary_doc.get("job_family_wall_span_ms")
        if isinstance(summary_doc.get("job_family_wall_span_ms"), Mapping)
        else {}
    )

    # Scan sealed (and optionally inflight) job attempts
    attempts = _scan_job_attempts(root, include_inflight=include_inflight)
    jobs_list: list[dict[str, Any]] = []
    fs_status_counts: Counter[str] = Counter()
    all_gap_codes: Counter[str] = Counter()
    all_gap_reasons: Counter[str] = Counter()
    total_gaps = 0
    retryable_gaps = 0
    job_gaps_map: dict[str, int] = {}
    affected_jobs_ranked: list[dict[str, Any]] = []
    job_dirs_seen: set[str] = set()

    for loc in attempts:
        job_dirs_seen.add(loc.job_id)
        st_doc = read_json_ro(loc.attempt_dir / "status.json")
        st_map = st_doc if isinstance(st_doc, Mapping) else {}

        term_status = str(
            st_map.get("terminal_status") or st_map.get("status") or ("RUNNING" if not loc.sealed_current else "SUCCEEDED")
        ).strip().upper()
        fs_status_counts[term_status] += 1

        started_at = st_map.get("started_at")
        finished_at = st_map.get("completed_at") or st_map.get("finished_at")
        dur_s: float | None = None
        if isinstance(st_map.get("duration_ms"), (int, float)):
            dur_s = round(float(st_map["duration_ms"]) / 1000.0, 3)
        elif isinstance(st_map.get("duration_s"), (int, float)):
            dur_s = round(float(st_map["duration_s"]), 3)
        else:
            s_ts = _parse_iso_ts(started_at)
            f_ts = _parse_iso_ts(finished_at)
            if s_ts is not None and f_ts is not None and f_ts >= s_ts:
                dur_s = round(f_ts - s_ts, 3)

        # Gaps streaming from gaps.jsonl
        j_gap_codes: Counter[str] = Counter()
        j_gap_reasons: Counter[str] = Counter()
        j_gap_count = 0
        j_retryable = 0
        gaps_path = loc.attempt_dir / "gaps.jsonl"
        for grecord in iter_jsonl_ro(gaps_path):
            j_gap_count += 1
            code = str(grecord.get("code") or grecord.get("gap_code") or "producer_reported_gap")
            j_gap_codes[code] += 1
            all_gap_codes[code] += 1
            reason_raw = str(grecord.get("message") or grecord.get("reason") or grecord.get("detail") or code)
            norm_r = _normalize_gap_reason(reason_raw)
            j_gap_reasons[norm_r] += 1
            all_gap_reasons[norm_r] += 1
            if grecord.get("retryable") is True:
                j_retryable += 1

        # Reconcile with status.json gap_count if gaps.jsonl was absent/empty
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

        j_invs = invs_by_job.get(loc.job_id) or []
        j_llm = (
            _aggregate_invocations(j_invs, include_by_job=False, include_models_used=True)
            if j_invs
            else None
        )

        fam_ms = fam_spans_ms.get(loc.job_id)
        fam_s = round(float(fam_ms) / 1000.0, 3) if isinstance(fam_ms, (int, float)) else None

        jobs_list.append(
            {
                "job_id": loc.job_id,
                "instance": loc.instance,
                "attempt": loc.attempt_name,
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
                "error": st_map.get("error"),
                "llm": j_llm,
                "resource_spans_count": spans_by_job_count.get(loc.job_id, 0),
                "resource_admissions_count": admissions_by_job_count.get(loc.job_id, 0),
                "extra_telemetry": {},
            }
        )

    # Sort jobs chronologically by start time, then job_id.
    jobs_list.sort(key=lambda j: (_parse_iso_ts(j.get("started_at")) or float("inf"), j["job_id"], j["instance"]))
    affected_jobs_ranked.sort(key=lambda r: (-int(r["gap_count"]), r["job_id"]))

    # Wall clock duration & start/end timestamps
    wall_ms = summary_doc.get("wall_time_ms")
    wall_clock_s: float | None = None
    wall_clock_source = "unknown"
    if isinstance(wall_ms, (int, float)) and wall_ms > 0:
        wall_clock_s = round(float(wall_ms) / 1000.0, 3)
        wall_clock_source = f"{summary_source}:wall_time_ms"

    parallelization = _compute_parallelization(
        jobs_list,
        wall_clock_s=wall_clock_s,
        summed_concurrent_task_ms=summary_doc.get("summed_concurrent_task_ms"),
        llm_stats=global_llm,
    )
    if wall_clock_s is None and parallelization["job_span_s"] is not None:
        wall_clock_s = parallelization["job_span_s"]
        wall_clock_source = "jobs_scan:first_start_to_last_finish"
        parallelization["wall_clock_s"] = wall_clock_s

    # Determine run status and jobs_snapshot
    comp_doc = summary_doc.get("completion") if isinstance(summary_doc.get("completion"), Mapping) else {}
    running_cnt = sum(c for st, c in fs_status_counts.items() if st in _NON_TERMINAL_STATUSES)
    failed_cnt = sum(c for st, c in fs_status_counts.items() if st in _FAILED_JOB_STATUSES)
    completed_cnt = len(jobs_list) - running_cnt

    # Configured job count if known
    jobs_cfg = resolved_cfg.get("jobs") if isinstance(resolved_cfg.get("jobs"), Mapping) else {}
    configured_total = len(jobs_cfg) if jobs_cfg else len(job_dirs_seen)
    total_jobs = max(configured_total, len(jobs_list))
    remaining_cnt = max(0, total_jobs - completed_cnt - running_cnt)

    by_status_snap = dict(fs_status_counts)
    if remaining_cnt > 0:
        by_status_snap["REMAINING"] = remaining_cnt

    run_status = str(
        comp_doc.get("status")
        or run_doc.get("status")
        or (
            "RUNNING"
            if running_cnt > 0
            else ("FAILED" if failed_cnt > 0 else ("SUCCEEDED" if completed_cnt > 0 and remaining_cnt == 0 else "PARTIAL"))
        )
    ).strip().upper()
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

    section_1: dict[str, Any] = {
        "run_id": run_id,
        "dagster_run_id": cfg_facts["dagster_run_id"],
        "is_live_snapshot": is_live_snapshot,
        "observed_at": observed_at,
        "run_status": run_status,
        "terminal_confirmed": terminal_confirmed,
        "target_root": cfg_facts["target_root"],
        "target_sha": cfg_facts["target_sha"],
        "profile": cfg_facts["profile"],
        "configured_models": cfg_facts["configured_models"],
        "source_sha256": cfg_facts["source_sha256"],
        "created_at": cfg_facts["created_at"] or parallelization["first_job_started_at"],
        "start_timestamp": parallelization["first_job_started_at"] or cfg_facts["created_at"],
        "end_timestamp": parallelization["last_job_finished_at"],
        "wall_clock_duration_s": wall_clock_s,
        "wall_clock_source": wall_clock_source,
        "jobs_snapshot": {
            "accounting_complete": remaining_cnt == 0 and running_cnt == 0 and total_jobs > 0,
            "by_status": by_status_snap,
            "completed": completed_cnt,
            "remaining": remaining_cnt,
            "running": running_cnt,
            "total": total_jobs,
        },
        "jobs_filesystem_scan": {
            "job_dirs_total": len(job_dirs_seen),
            "instances_total": len(jobs_list),
            "by_job_status": dict(fs_status_counts),
        },
        "llm": global_llm,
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

    retrieval_queries = (
        dict(summary_doc["retrieval_queries"])
        if isinstance(summary_doc.get("retrieval_queries"), Mapping)
        else {}
    )
    tool_calls = (
        dict(summary_doc["tool_calls"])
        if isinstance(summary_doc.get("tool_calls"), Mapping)
        else {}
    )
    codeql_totals = (
        dict(summary_doc["codeql"])
        if isinstance(summary_doc.get("codeql"), Mapping)
        else {}
    )

    section_2: dict[str, Any] = {
        "parallelization": parallelization,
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
        "failover_analysis": _build_failover_analysis(invocations),
    }

    t_sum = trackers.get("summary") if isinstance(trackers.get("summary"), Mapping) else {}
    sast_t = trackers.get("critical_sast") if isinstance(trackers.get("critical_sast"), Mapping) else {}
    hunt_t = trackers.get("hunt_and_blind") if isinstance(trackers.get("hunt_and_blind"), Mapping) else {}
    ver_t = trackers.get("verifier_leads") if isinstance(trackers.get("verifier_leads"), Mapping) else {}

    section_3_lanes: dict[str, Any] = {
        "tracker_stage": t_sum.get("stage") or ("terminal" if terminal_confirmed else "inflight"),
        "tracker_observed_at": t_sum.get("observed_at") or observed_at,
        "lanes": dict(t_sum["lanes"]) if isinstance(t_sum.get("lanes"), Mapping) else {},
        "critical_sast": (
            dict(t_sum["critical_sast"])
            if isinstance(t_sum.get("critical_sast"), Mapping)
            else {
                "total": int(sast_t.get("total") or len(sast_t.get("findings") or [])),
                "counts": dict(sast_t.get("counts") or {}) if isinstance(sast_t.get("counts"), Mapping) else {},
                "severity_counts": (
                    dict(sast_t.get("severity_counts") or {})
                    if isinstance(sast_t.get("severity_counts"), Mapping)
                    else {}
                ),
                "raw_corroborating_alerts": sast_t.get("raw_corroborating_alerts"),
            }
        ),
        "hunt_and_blind_combined": (
            dict(t_sum["hunt_and_blind_combined"])
            if isinstance(t_sum.get("hunt_and_blind_combined"), Mapping)
            else {
                "total": int(hunt_t.get("total") or len(hunt_t.get("vulnerabilities") or [])),
                "counts": dict(hunt_t.get("counts") or {}) if isinstance(hunt_t.get("counts"), Mapping) else {},
                "blind_only_real_issues": findings_summary["blind_only_real_issues"],
                "sast_corroborated_real_issues": findings_summary["sast_corroborated_real_issues"],
                "club_and_hunt_both_real_issues": findings_summary["club_and_hunt_both_real_issues"],
            }
        ),
        "verifier_leads": (
            dict(t_sum["verifier_leads"])
            if isinstance(t_sum.get("verifier_leads"), Mapping)
            else {
                "total": int(ver_t.get("total") or len(ver_t.get("leads") or [])),
                "counts": dict(ver_t.get("counts") or {}) if isinstance(ver_t.get("counts"), Mapping) else {},
            }
        ),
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

    tree_sitter_cgroup = (
        dict(summary_doc["tree_sitter"])
        if isinstance(summary_doc.get("tree_sitter"), Mapping)
        else {}
    )
    work_counters = (
        dict(summary_doc["work_counters"])
        if isinstance(summary_doc.get("work_counters"), Mapping)
        else {}
    )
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


def _hydrate_patch_files(
    patch_doc: Mapping[str, Any] | None,
    source_ctx: Mapping[str, Any] | None,
) -> list[dict[str, Any]]:
    """Hydrate ``patch.json`` + ``source-context.json`` into old->new edits with exact line numbers."""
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
        raw_edits = pf.get("edits") if isinstance(pf.get("edits"), list) else []
        hydrated_edits: list[dict[str, Any]] = []
        for ed in raw_edits:
            if not isinstance(ed, Mapping):
                continue
            old_txt = ed.get("old")
            if old_txt is None:
                old_txt = ed.get("old_text") or ed.get("original") or ""
            new_txt = ed.get("new")
            if new_txt is None:
                new_txt = ed.get("new_text") or ed.get("replacement") or ""

            start_line = ed.get("start_line")
            end_line = ed.get("end_line")
            if start_line is None and isinstance(ed.get("start"), int) and src_text:
                start_line = _byte_offset_to_line(src_text, ed["start"])
            if end_line is None and isinstance(ed.get("end"), int) and src_text:
                end_line = _byte_offset_to_line(src_text, ed["end"])
            if not old_txt and src_text and isinstance(ed.get("start"), int) and isinstance(ed.get("end"), int):
                raw_bytes = src_text.encode("utf-8", errors="replace")
                old_txt = raw_bytes[max(0, ed["start"]) : max(0, ed["end"])].decode("utf-8", errors="replace")
            if start_line is not None and end_line is None:
                end_line = int(start_line) + max(0, len(str(old_txt).splitlines()) - 1)

            hydrated_edits.append(
                {
                    "start_line": int(start_line) if isinstance(start_line, int) else None,
                    "end_line": int(end_line) if isinstance(end_line, int) else None,
                    "old": str(old_txt),
                    "new": str(new_txt),
                }
            )
        if hydrated_edits:
            out_files.append({"path": path, "edits": hydrated_edits})
    return out_files


def _build_unified_diff(patch_files: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Generate clean unified diff hunks + line stats from real old->new edits."""
    rendered_files: list[dict[str, Any]] = []
    total_added = 0
    total_removed = 0
    for pf in patch_files or []:
        path = str(pf.get("path") or "")
        hunks: list[dict[str, Any]] = []
        for ed in pf.get("edits") or []:
            if not isinstance(ed, Mapping):
                continue
            old_txt = str(ed.get("old") or "")
            new_txt = str(ed.get("new") or "")
            if not old_txt and not new_txt:
                continue
            old_lines = old_txt.splitlines()
            new_lines = new_txt.splitlines()
            diff_lines = list(
                difflib.unified_diff(
                    old_lines,
                    new_lines,
                    fromfile=f"a/{path}",
                    tofile=f"b/{path}",
                    lineterm="",
                    n=2,
                )
            )
            body_lines = [ln for ln in diff_lines if not ln.startswith("--- ") and not ln.startswith("+++ ")]
            if not body_lines:
                body_lines = [f"-{ln}" for ln in old_lines[:20]] + [f"+{ln}" for ln in new_lines[:20]]
            added = sum(1 for ln in body_lines if ln.startswith("+"))
            removed = sum(1 for ln in body_lines if ln.startswith("-"))
            total_added += added
            total_removed += removed
            hunks.append(
                {
                    "start_line": ed.get("start_line"),
                    "end_line": ed.get("end_line"),
                    "added": added,
                    "removed": removed,
                    "diff_lines": body_lines[:65],
                    "truncated": len(body_lines) > 65,
                }
            )
        if hunks:
            rendered_files.append({"path": path, "hunks": hunks})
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


def _read_isr_findings_and_chains(
    run_root: Path,
    *,
    include_inflight: bool = False,
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    """Read sealed (or inflight) ISR findings & attack chains directly from ``jobs/job_inference_security_review``."""
    by_claim: dict[str, dict[str, Any]] = {}
    chains: list[dict[str, Any]] = []

    for loc in _scan_job_attempts(run_root, include_inflight=include_inflight):
        if loc.job_id != "job_inference_security_review":
            continue
        out_root = loc.attempt_dir / "out" / "scores_and_findings"
        fdir = out_root / "findings"
        if fdir.is_dir():
            for fp in sorted(fdir.glob("*.json")):
                doc = read_json_ro(fp)
                if not isinstance(doc, Mapping):
                    continue
                cid = str(doc.get("claim_id") or fp.stem).strip()
                if not cid:
                    continue
                by_claim[cid] = {
                    "claim_id": cid,
                    "finding_package_id": str(doc.get("finding_package_id") or ""),
                    "title": str(doc.get("title") or doc.get("topic") or ""),
                    "state": str(doc.get("state") or doc.get("adjudicated_state") or ""),
                    "lane": str(doc.get("lane") or ""),
                    "technical_severity": doc.get("technical_severity") or doc.get("severity"),
                    "lead_severities": list(doc.get("lead_severities") or []),
                    "ship_block_status": str(doc.get("ship_block_status") or ""),
                    "ship_block_reasons": list(doc.get("ship_block_reasons") or []),
                    "judge_verdict": str(doc.get("judge_verdict") or ""),
                    "direct_evidence_count": int(doc.get("direct_evidence_count") or 0),
                    "analyst_assessed_evidence_count": int(doc.get("analyst_assessed_evidence_count") or 0),
                    "attack_chains": list(doc.get("attack_chains") or []),
                }

        # Attack chains: either attack_chains/*.json or chains.json / attack-chain-manifest.json
        cdir = out_root / "attack_chains"
        if cdir.is_dir():
            for cp in sorted(cdir.glob("*.json")):
                cdoc = read_json_ro(cp)
                if isinstance(cdoc, Mapping):
                    chains.append(dict(cdoc))
        else:
            for cname in ("chains.json", "attack-chain-manifest.json", "attack_chains.json"):
                cdoc = read_json_ro(out_root / cname)
                if isinstance(cdoc, list):
                    chains.extend(dict(c) for c in cdoc if isinstance(c, Mapping))
                    break
                if isinstance(cdoc, Mapping) and isinstance(cdoc.get("chains"), list):
                    chains.extend(dict(c) for c in cdoc["chains"] if isinstance(c, Mapping))
                    break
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

        # 1) Read index / summary outcomes if present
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

        # 2) Walk per-proposal subdirectories (<idx>/plan.json, patch.json, source-context.json)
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
            entry["regression_spec"] = plan_map.get("regression_spec")
            entry["residual_risks"] = plan_map.get("residual_risks")
            entry["validation_checks"] = plan_map.get("validation_checks")
            if hydrated_files:
                entry["patch_files"] = hydrated_files
            else:
                entry.setdefault("patch_files", [])

        # 3) Also handle flat JSON proposal files directly inside remediation_proposals/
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


def _read_remediation_validations(
    run_root: Path,
    *,
    include_inflight: bool = False,
) -> dict[str, dict[str, Any]]:
    """Read validation receipts directly from ``job_remediation_validation``."""
    by_claim: dict[str, dict[str, Any]] = {}

    for loc in _scan_job_attempts(run_root, include_inflight=include_inflight):
        if loc.job_id != "job_remediation_validation":
            continue
        out_root = loc.attempt_dir / "out"

        # Summary file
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
                    if isinstance(row.get("semantic_assessment"), (Mapping, str)):
                        entry["semantic_assessment"] = row["semantic_assessment"]
                    if isinstance(row.get("build_comparison_summary"), Mapping):
                        entry["build_comparison_summary"] = dict(row["build_comparison_summary"])

        # Per-receipt directories or JSON files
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
                    vmap = vdoc if isinstance(vdoc, Mapping) else {}
                    smap = sem_doc if isinstance(sem_doc, Mapping) else {}
                    bmap = bld_doc if isinstance(bld_doc, Mapping) else {}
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
                    if smap:
                        entry["semantic_assessment"] = smap.get("assessment") or smap
                    if bmap:
                        entry["build_comparison_summary"] = {
                            k: bmap[k]
                            for k in ("status", "baseline_status", "patched_status", "delta", "checks_passed", "checks_failed")
                            if k in bmap
                        } or dict(bmap)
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
                        entry["semantic_assessment"] = doc["semantic_assessment"]
                    if isinstance(doc.get("build_comparison_summary"), Mapping):
                        entry["build_comparison_summary"] = dict(doc["build_comparison_summary"])
    return by_claim


def _read_poc_reproducers(
    run_root: Path,
    *,
    include_inflight: bool = False,
) -> dict[str, dict[str, Any]]:
    """Read PoC candidates, compile receipts, READMEs, and companion source files from ``job_poc_generation``."""
    by_claim: dict[str, dict[str, Any]] = {}

    for loc in _scan_job_attempts(run_root, include_inflight=include_inflight):
        if loc.job_id != "job_poc_generation":
            continue
        out_root = loc.attempt_dir / "out"

        sum_doc = read_json_ro(out_root / "poc_generation_summary" / "poc-generation.json")
        if isinstance(sum_doc, Mapping):
            exec_policy = str(sum_doc.get("execution_policy") or sum_doc.get("execution") or "")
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
                    entry["description"] = str(row.get("description") or row.get("summary") or "")
                    entry["reason"] = str(row.get("reason") or "")
                    entry["execution"] = str(row.get("execution") or exec_policy)
                    entry["runtime_verified"] = bool(row.get("runtime_verified"))
                    entry["compile_status"] = str(row.get("compile_status") or "")

        pdir = out_root / "poc_reproducers"
        if pdir.is_dir():
            try:
                children = sorted(pdir.iterdir(), key=lambda p: p.name)
            except OSError:
                children = []
            for child in children:
                if child.is_dir():
                    slim = read_json_ro(child / "slim_reproducer.json") or read_json_ro(child / "candidate.json")
                    comp = read_json_ro(child / "compile.json")
                    smap = slim if isinstance(slim, Mapping) else {}
                    cmap = comp if isinstance(comp, Mapping) else {}
                    cid = str(smap.get("claim_id") or cmap.get("claim_id") or child.name).strip()
                    if not cid:
                        continue
                    entry = by_claim.setdefault(cid, {"claim_id": cid})
                    if smap.get("status") and not entry.get("status"):
                        entry["status"] = str(smap["status"])
                    if smap.get("description") and not entry.get("description"):
                        entry["description"] = str(smap["description"])
                    if smap.get("reason") and not entry.get("reason"):
                        entry["reason"] = str(smap["reason"])
                    if cmap.get("status") or cmap.get("compile_status"):
                        entry["compile_status"] = str(cmap.get("status") or cmap.get("compile_status"))

                    # Companion README.md
                    readme_path = child / "README.md"
                    if readme_path.is_file():
                        try:
                            entry["readme_snippet"] = readme_path.read_text(encoding="utf-8", errors="replace")[:1000]
                        except OSError:
                            pass

                    # Companion source code file (prefer C++/C/Python/etc.)
                    try:
                        code_files = sorted(
                            (p for p in child.iterdir() if p.is_file() and p.suffix.lower() in _CODE_EXTS),
                            key=lambda p: p.name,
                        )
                    except OSError:
                        code_files = []
                    if code_files:
                        cf = code_files[0]
                        try:
                            entry["code_filename"] = cf.name
                            entry["code_snippet"] = cf.read_text(encoding="utf-8", errors="replace")[:3000]
                        except OSError:
                            pass
                elif child.is_file() and child.suffix == ".json":
                    doc = read_json_ro(child)
                    if not isinstance(doc, Mapping) or not doc.get("claim_id"):
                        continue
                    cid = str(doc["claim_id"]).strip()
                    entry = by_claim.setdefault(cid, {"claim_id": cid})
                    entry.setdefault("status", str(doc.get("status") or "artifact_generated"))
                    entry.setdefault("description", str(doc.get("description") or doc.get("summary") or ""))
                    entry.setdefault("reason", str(doc.get("reason") or ""))
                    if doc.get("code_snippet"):
                        entry["code_snippet"] = str(doc["code_snippet"])[:3000]
                        entry["code_filename"] = str(doc.get("code_filename") or child.stem)
    return by_claim


def extract_findings_bundle(
    run_root: Path,
    *,
    trackers: Mapping[str, Any] | None = None,
    include_inflight: bool = False,
    repository_root: Path | None = None,
) -> dict[str, Any]:
    """Build the unified developer-findings bundle directly from sealed job outputs and 3 live trackers.

    Matches the exact ``load_dev_findings_bundle()`` schema consumed by the Developer Action Workbench
    and Engineering Triage / Sprint Planning Board.
    """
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

    sast_raw = loaded_trackers.get("critical_sast") if isinstance(loaded_trackers.get("critical_sast"), Mapping) else {}
    hunt_raw = loaded_trackers.get("hunt_and_blind") if isinstance(loaded_trackers.get("hunt_and_blind"), Mapping) else {}
    ver_raw = loaded_trackers.get("verifier_leads") if isinstance(loaded_trackers.get("verifier_leads"), Mapping) else {}

    isr_by_claim, attack_chains = _read_isr_findings_and_chains(root, include_inflight=include_inflight)
    rem_by_claim = _read_remediation_proposals(root, include_inflight=include_inflight)
    val_by_claim = _read_remediation_validations(root, include_inflight=include_inflight)
    poc_by_claim = _read_poc_reproducers(root, include_inflight=include_inflight)

    # Index trackers by claim_id (preserving unclaimed SAST rows).
    sast_by_claim: dict[str, Mapping[str, Any]] = {}
    sast_unclaimed: list[Mapping[str, Any]] = []
    for s in sast_raw.get("findings") or []:
        if not isinstance(s, Mapping):
            continue
        cids = s.get("claim_ids") or []
        if isinstance(cids, list) and cids:
            for cid in cids:
                if cid:
                    sast_by_claim[str(cid)] = s
        else:
            sast_unclaimed.append(s)

    hunt_by_claim: dict[str, Mapping[str, Any]] = {}
    for h in hunt_raw.get("vulnerabilities") or []:
        if not isinstance(h, Mapping):
            continue
        cid = str(h.get("claim_id") or "").strip()
        if cid:
            hunt_by_claim[cid] = h

    ver_by_claim: dict[str, Mapping[str, Any]] = {}
    for v in ver_raw.get("leads") or []:
        if not isinstance(v, Mapping):
            continue
        cid = str(v.get("claim_id") or "").strip()
        if cid:
            ver_by_claim[cid] = v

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
        rem = rem_by_claim.get(cid) or {}
        val = val_by_claim.get(cid) or {}
        poc = poc_by_claim.get(cid) or {}
        sast = sast_by_claim.get(cid) or {}
        hunt = hunt_by_claim.get(cid) or {}
        ver = ver_by_claim.get(cid) or {}

        # Monitor triage status (real_issue / not_an_issue / unclear), normalizing "undetermined" -> "unclear".
        raw_triage = str(hunt.get("status") or sast.get("status") or ver.get("status") or "").strip().lower()
        if raw_triage in ("real_issue", "confirmed"):
            triage_status = "real_issue"
        elif raw_triage in ("not_an_issue", "false_positive", "dismissed"):
            triage_status = "not_an_issue"
        elif raw_triage in ("undetermined", "unclear", "unresolved"):
            triage_status = "unclear"
        elif isr.get("state") in ("confirmed", "supported") or rem.get("status") == "proposal_generated":
            triage_status = "real_issue"
        else:
            triage_status = "unclear"
        triage_label = {
            "real_issue": "Real issue",
            "not_an_issue": "Not an issue",
            "unclear": "Unclear",
        }[triage_status]

        # Discovery lane & blind-only vs SAST-corroborated (explicit string handling for "blind_only"/"sast_corroborated").
        if hunt:
            disc_src = str(hunt.get("discovery_source") or "")
            if "club" in disc_src:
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
        elif ver:
            lane = "Independent Hunt Club"
            lane_key = "hunt_club"
            sast_overlap = False
            overlap_tag = "Blind-Only"
        else:
            lane = "ISR Finding"
            lane_key = "isr_blind"
            sast_overlap = False
            overlap_tag = "Blind-Only"

        # Primary location, file, line, symbol
        locs: list[str] = []
        for src_locs in (
            hunt.get("affected_locations"),
            ver.get("affected_locations"),
            [sast.get("location")] if sast.get("location") else [],
            [pf.get("path") for pf in (rem.get("patch_files") or []) if isinstance(pf, Mapping) and pf.get("path")],
        ):
            for loc_item in src_locs or []:
                if loc_item and str(loc_item) not in locs:
                    locs.append(str(loc_item))

        primary_loc = locs[0] if locs else ""
        file_path, line_num = _parse_file_line(primary_loc)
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

        asvs_sections: list[str] = []
        for src_a in (hunt.get("asvs_sections"), sast.get("asvs_sections"), ver.get("asvs_sections")):
            for a in src_a or []:
                if a and str(a) not in asvs_sections:
                    asvs_sections.append(str(a))
        asvs_data = hunt.get("asvs_data") or sast.get("asvs_data") or ver.get("asvs_data") or []

        severity = _norm_sev(
            hunt.get("severity") or sast.get("severity") or ver.get("severity") or isr.get("technical_severity"),
            isr.get("lead_severities"),
        )

        raw_title = (
            hunt.get("topic")
            or ver.get("topic")
            or sast.get("vuln_class")
            or isr.get("title")
            or f"Finding {cid[:12]}"
        )
        title = str(raw_title).strip()
        display_title = f"{title} ({cwe_id})" if (cwe_id != "Unmapped" and cwe_id not in title) else title

        summary_txt = str(
            hunt.get("summary")
            or sast.get("summary")
            or ver.get("security_predicate")
            or rem.get("reason")
            or ""
        ).strip()
        rationale_txt = str(
            hunt.get("rationale")
            or sast.get("rationale")
            or ver.get("rationale")
            or ""
        ).strip()

        blue_stance = str(hunt.get("blue_stance") or sast.get("blue_stance") or "").strip()
        blue_challenge = str(hunt.get("blue_challenge") or ver.get("club_challenge") or "").strip()
        blue_rationale = str(hunt.get("blue_rationale") or "").strip()
        verifier_stance = str(
            hunt.get("verifier_stance") or sast.get("verifier_stance") or ver.get("verifier_stance") or ""
        ).strip()
        verifier_independent = hunt.get("verifier_independent")
        if verifier_independent is None:
            verifier_independent = ver.get("verifier_independent")
        judge_verdict = str(
            hunt.get("judge_verdict")
            or sast.get("judge_verdict")
            or ver.get("judge_verdict")
            or isr.get("judge_verdict")
            or ""
        ).strip()
        judge_rationale = str(hunt.get("judge_rationale") or "").strip()

        cited_labels = list(hunt.get("cited_labels") or ver.get("cited_labels") or [])
        cited_summary = str(hunt.get("cited_summary") or ver.get("cited_summary") or "").strip()
        sast_tools = sorted(set(list(hunt.get("sast_tools") or []) + list(sast.get("tools") or [])))
        sast_rules = sorted(set(list(hunt.get("sast_rules") or []) + list(sast.get("rule_ids") or [])))
        review_area = str(hunt.get("review_area") or ver.get("review_area") or "").strip()
        proposing_team = str(ver.get("proposing_team") or hunt.get("proposing_actor") or "").strip()

        rem_status = str(rem.get("status") or "none")
        val_status = str(val.get("status") or "none")
        diff_obj = _build_unified_diff(rem.get("patch_files") or [])

        poc_status = str(
            poc.get("status")
            or hunt.get("poc_status")
            or sast.get("poc_status")
            or ver.get("poc_status")
            or "none"
        )
        if poc_status in ("", "None"):
            poc_status = "none"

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
            "adjudicated_state": str(isr.get("state") or hunt.get("adjudicated_state") or sast.get("adjudicated_state") or ""),
            "severity": severity,
            "severity_color": SEV_COLORS.get(severity, "#475569"),
            "ship_block_status": str(isr.get("ship_block_status") or ""),
            "ship_block_reasons": list(isr.get("ship_block_reasons") or []),
            "cwe_id": cwe_id,
            "asvs_sections": asvs_sections,
            "asvs_titles": [
                f"{a.get('section', '')} {a.get('title', '')}".strip()
                for a in (asvs_data if isinstance(asvs_data, list) else [])
                if isinstance(a, Mapping)
            ],
            "lane": lane,
            "lane_key": lane_key,
            "sast_overlap": sast_overlap,
            "overlap_tag": overlap_tag,
            "club_and_hunt_both": bool(hunt.get("club_and_hunt_both")),
            "sast_tools": sast_tools,
            "sast_rules": sast_rules[:6],
            "component": component,
            "language": language,
            "review_area": review_area,
            "proposing_team": proposing_team,
            "file_path": file_path,
            "line": line_num,
            "primary_location": primary_loc or file_path or "Unresolved location",
            "affected_locations": locs[:8],
            "affected_symbols": symbols[:6],
            "summary": summary_txt[:700],
            "rationale": rationale_txt[:900],
            "blue_stance": blue_stance,
            "blue_challenge": blue_challenge[:500],
            "blue_rationale": blue_rationale[:500],
            "verifier_stance": verifier_stance,
            "verifier_independent": verifier_independent,
            "judge_verdict": judge_verdict,
            "judge_rationale": judge_rationale[:500],
            "cited_labels": cited_labels[:12],
            "cited_summary": cited_summary[:450],
            "direct_evidence_count": int(isr.get("direct_evidence_count") or 0),
            "analyst_evidence_count": int(isr.get("analyst_assessed_evidence_count") or 0),
            "attack_chains": list(isr.get("attack_chains") or []),
            "remediation_status": rem_status,
            "remediation_reason": str(rem.get("reason") or "")[:650],
            "violated_invariant": str(rem.get("violated_invariant") or "")[:450],
            "corrected_invariant": str(rem.get("corrected_invariant") or "")[:450],
            "compatibility_effects": rem.get("compatibility_effects"),
            "regression_spec": rem.get("regression_spec"),
            "residual_risks": rem.get("residual_risks"),
            "validation_checks": rem.get("validation_checks"),
            "diff": diff_obj,
            "has_patch": diff_obj["file_count"] > 0,
            "validation_status": val_status,
            "validation_label": VAL_LABELS.get(val_status, val_status),
            "validation_color": VAL_COLORS.get(val_status, "#64748B"),
            "validation_reason": str(val.get("reason") or "")[:400],
            "semantic_assessment": val.get("semantic_assessment"),
            "build_comparison": dict(val.get("build_comparison_summary") or {}) if isinstance(val.get("build_comparison_summary"), Mapping) else {},
            "poc_status": poc_status,
            "poc_label": POC_LABELS.get(poc_status, poc_status),
            "poc_color": POC_COLORS.get(poc_status, "#94A3B8"),
            "poc_description": str(poc.get("description") or "")[:450],
            "poc_reason": str(poc.get("reason") or "")[:400],
            "poc_execution": str(poc.get("execution") or ""),
            "poc_runtime_verified": bool(poc.get("runtime_verified")),
            "poc_compile_status": str(poc.get("compile_status") or ""),
            "poc_code_filename": str(poc.get("code_filename") or ""),
            "poc_code_snippet": str(poc.get("code_snippet") or "")[:2400],
            "poc_readme": str(poc.get("readme_snippet") or "")[:700],
            "has_poc_code": bool(poc.get("code_snippet")),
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
        triage = "real_issue" if raw_t in ("real_issue", "confirmed") else ("not_an_issue" if raw_t in ("not_an_issue", "false_positive", "dismissed") else "unclear")
        fnum = s.get("finding_number", idx)
        short_num = f"{int(fnum):02d}" if isinstance(fnum, int) else str(fnum)
        vclass = str(s.get("vuln_class") or "SAST Lead")
        findings.append(
            {
                "claim_id": f"sast-unclaimed-{fnum}",
                "short_id": f"SAST-{short_num}",
                "finding_package_id": "",
                "title": f"{vclass} ({cwe})" if cwe != "Unmapped" else vclass,
                "short_title": vclass,
                "triage_status": triage,
                "triage_label": {"real_issue": "Real issue", "not_an_issue": "Not an issue", "unclear": "Unclear"}[triage],
                "adjudicated_state": str(s.get("adjudicated_state") or ""),
                "severity": sev,
                "severity_color": SEV_COLORS.get(sev, "#475569"),
                "ship_block_status": "",
                "ship_block_reasons": [],
                "cwe_id": cwe,
                "asvs_sections": list(s.get("asvs_sections") or []),
                "asvs_titles": [],
                "lane": "SAST Lead Review",
                "lane_key": "sast_lead",
                "sast_overlap": True,
                "overlap_tag": "SAST Lead",
                "club_and_hunt_both": False,
                "sast_tools": list(s.get("tools") or []),
                "sast_rules": list(s.get("rule_ids") or [])[:6],
                "component": _derive_component(fpath, str(s.get("component") or "")),
                "language": _language_from_path(fpath),
                "review_area": "",
                "proposing_team": "",
                "file_path": fpath,
                "line": lnum,
                "primary_location": str(s.get("location") or fpath or "Unresolved location"),
                "affected_locations": [str(s.get("location") or fpath)] if (s.get("location") or fpath) else [],
                "affected_symbols": [str(s.get("symbol"))] if s.get("symbol") else [],
                "summary": str(s.get("summary") or "")[:700],
                "rationale": str(s.get("rationale") or "")[:900],
                "blue_stance": str(s.get("blue_stance") or ""),
                "blue_challenge": "",
                "blue_rationale": "",
                "verifier_stance": str(s.get("verifier_stance") or ""),
                "verifier_independent": None,
                "judge_verdict": str(s.get("judge_verdict") or ""),
                "judge_rationale": "",
                "cited_labels": [],
                "cited_summary": "",
                "direct_evidence_count": 0,
                "analyst_evidence_count": 0,
                "attack_chains": [],
                "remediation_status": "none",
                "remediation_reason": "",
                "violated_invariant": "",
                "corrected_invariant": "",
                "compatibility_effects": None,
                "regression_spec": None,
                "residual_risks": None,
                "validation_checks": None,
                "diff": {"files": [], "file_count": 0, "lines_added": 0, "lines_removed": 0},
                "has_patch": False,
                "validation_status": "none",
                "validation_label": "No Patch",
                "validation_color": "#64748B",
                "validation_reason": "",
                "semantic_assessment": None,
                "build_comparison": {},
                "poc_status": "none",
                "poc_label": "No PoC",
                "poc_color": "#94A3B8",
                "poc_description": "",
                "poc_reason": "",
                "poc_execution": "",
                "poc_runtime_verified": False,
                "poc_compile_status": "",
                "poc_code_filename": "",
                "poc_code_snippet": "",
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

    target_repo, target_commit = _extract_target_display(cfg_facts["target_root"], cfg_map)
    if not target_commit and cfg_facts["target_sha"]:
        target_commit = cfg_facts["target_sha"][:12]

    summary: dict[str, Any] = {
        "run_id": cfg_facts["run_id"],
        "target_repo": target_repo,
        "target_commit": target_commit,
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
    "extract_multi_run_bundle",
    "extract_single_run",
]
