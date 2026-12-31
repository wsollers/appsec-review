"""Progressive read-only HTML + JSON live issue trackers for Verifier Leads, Critical SAST/SCA,
and Scanner-Blind Hunt Discovery & Lift.

Reads sealed ``jobs/*/current/out/`` artifacts and (when ``include_inflight=True``) latest
``attempt_*`` artifacts strictly read-only without mutating any job directory. Atomically writes
``verifier-leads-tracker.{html,json}``, ``critical-sast-tracker.{html,json}``,
``hunt-and-blind-vulns-tracker.{html,json}``, and ``tracker-summary.json`` into ``out_dir``
(defaulting to ``run_root / "data/telemetry/trackers"``).
"""
from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import hashlib
import logging
from pathlib import Path
import sys
from typing import Any

from appsec_review.review.risk_exceptions import FROM_RUN, TrackerExceptions
from appsec_review.storage import atomic_bytes, atomic_json, canonical_json, refuse_archived

from ._critical_sast_tracker import CRITICAL_SAST_TRACKER_SCHEMA, build_critical_sast_tracker
from ._hunt_blind_tracker import HUNT_BLIND_TRACKER_SCHEMA, build_hunt_blind_tracker
from ._tracker_common import (
    STATUS_LABELS,
    STATUS_NOT_AN_ISSUE,
    STATUS_REAL_ISSUE,
    STATUS_UNDETERMINED,
    collect_downstream_decisions,
    default_repo_root,
    is_epoch_placeholder,
    load_asvs_crosswalk,
    read_run_metadata,
    safe_read_json,
    utc_now_iso,
)
from ._verifier_leads_tracker import VERIFIER_LEADS_TRACKER_SCHEMA, build_verifier_leads_tracker

LOGGER = logging.getLogger(__name__)

TRACKER_SUMMARY_SCHEMA = "appsec-review/live-issue-trackers-summary/1"
VERIFIER_LEADS_HTML_NAME = "verifier-leads-tracker.html"
VERIFIER_LEADS_JSON_NAME = "verifier-leads-tracker.json"
CRITICAL_SAST_HTML_NAME = "critical-sast-tracker.html"
CRITICAL_SAST_JSON_NAME = "critical-sast-tracker.json"
HUNT_BLIND_HTML_NAME = "hunt-and-blind-vulns-tracker.html"
HUNT_BLIND_JSON_NAME = "hunt-and-blind-vulns-tracker.json"
TRACKER_SUMMARY_NAME = "tracker-summary.json"

TRACKER_HTML_FILENAMES: tuple[str, ...] = (
    VERIFIER_LEADS_HTML_NAME,
    CRITICAL_SAST_HTML_NAME,
    HUNT_BLIND_HTML_NAME,
)



_TERMINAL_REPORT_JOBS: frozenset[str] = frozenset({
    "job_final_report_publication",
    "job_final_publication_gate",
})



def _resolve_run_dir(run: str | Path, runs_root: str | Path | None = None) -> Path:
    raw = str(run).strip()
    if not raw:
        raise ValueError("--run-id is required")
    candidate = Path(raw)
    if runs_root is not None and not candidate.is_absolute() and "/" not in raw and "\\" not in raw:
        if raw in {".", ".."} or ".." in raw:
            raise ValueError(f"invalid run identifier: {raw!r}")
        base = Path(runs_root).resolve()
        target = (base / raw).resolve()
        if base not in target.parents:
            raise ValueError(f"run path escapes runs root: {raw!r}")
        if not target.is_dir():
            raise FileNotFoundError(f"run directory not found: {target}")
        return refuse_archived(target)
    if candidate.is_dir():
        return refuse_archived(candidate.resolve())
    if runs_root is not None:
        fallback = (Path(runs_root) / candidate).resolve()
        if fallback.is_dir():
            return refuse_archived(fallback)
    raise FileNotFoundError(f"run directory not found: {raw}")


def _resolve_observed_at(run_root: Path, observed_at: str | None) -> str:
    if observed_at is None:
        return utc_now_iso()
    if not is_epoch_placeholder(observed_at):
        return observed_at
    jobs_root = run_root / "jobs"
    completed_stamps: list[str] = []
    if jobs_root.is_dir():
        for job_dir in sorted(jobs_root.iterdir()):
            if not job_dir.is_dir() or job_dir.name in _TERMINAL_REPORT_JOBS:
                continue
            cur = job_dir / "default" / "current"
            if not cur.exists() or not cur.is_dir():
                continue
            st_doc = safe_read_json(cur / "status.json")
            if isinstance(st_doc, Mapping) and isinstance(st_doc.get("completed_at"), str):
                ca = st_doc["completed_at"].strip()
                if ca and not is_epoch_placeholder(ca):
                    completed_stamps.append(ca)
    if completed_stamps:
        return max(completed_stamps)
    return observed_at

def _bytes_digest_record(filename: str, payload: bytes) -> dict[str, Any]:
    return {
        "file": filename,
        "sha256": hashlib.sha256(payload).hexdigest(),
        "size_bytes": len(payload),
    }


def render_issue_tracker_artifacts(
    run_root: Path,
    *,
    include_inflight: bool = True,
    repository_root: Path | None = None,
    observed_at: str | None = None,
    stage_hint: str | None = None,
    final_report_doc: Mapping[str, Any] | None = None,
    final_report_ref: Mapping[str, Any] | None = None,
    risk_exceptions: Any = FROM_RUN,
) -> dict[str, Any]:
    """Pure read-only builder returning rendered HTML/JSON payloads and summary metadata."""
    resolved_run = Path(run_root).resolve()
    repo_root = (repository_root or default_repo_root()).resolve()
    stamp = _resolve_observed_at(resolved_run, observed_at)
    run_meta = read_run_metadata(resolved_run)
    crosswalk = load_asvs_crosswalk(repo_root)
    downstream = collect_downstream_decisions(
        resolved_run,
        include_inflight=include_inflight,
        stage_hint=stage_hint,
        final_report_doc=final_report_doc,
        final_report_ref=final_report_ref,
    )
    downstream.risk_exceptions = (
        TrackerExceptions.for_run(resolved_run) if risk_exceptions is FROM_RUN else risk_exceptions)

    verifier_built = build_verifier_leads_tracker(
        resolved_run,
        downstream=downstream,
        crosswalk=crosswalk,
        run_meta=run_meta,
        observed_at=stamp,
        include_inflight=include_inflight,
    )
    sast_built = build_critical_sast_tracker(
        resolved_run,
        downstream=downstream,
        crosswalk=crosswalk,
        run_meta=run_meta,
        observed_at=stamp,
        repository_root=repo_root,
        include_inflight=include_inflight,
    )
    hunt_blind_built = build_hunt_blind_tracker(
        resolved_run,
        downstream=downstream,
        crosswalk=crosswalk,
        run_meta=run_meta,
        observed_at=stamp,
        verifier_doc=verifier_built[0] if verifier_built is not None else None,
        sast_doc=sast_built[0] if sast_built is not None else None,
        repository_root=repo_root,
        include_inflight=include_inflight,
    )

    files_bytes: dict[str, bytes] = {}
    artifacts_summary: dict[str, Any] = {}

    if verifier_built is not None:
        v_json_doc, v_html_text = verifier_built
        v_html_bytes = v_html_text.encode("utf-8")
        v_json_bytes = canonical_json(v_json_doc)
        files_bytes[VERIFIER_LEADS_HTML_NAME] = v_html_bytes
        files_bytes[VERIFIER_LEADS_JSON_NAME] = v_json_bytes
        v_sum = v_json_doc["summary"]
        artifacts_summary["verifier_leads"] = {
            "available": True,
            "state": "ready",
            "total": int(v_sum["total_leads"]),
            "counts": {
                STATUS_REAL_ISSUE: int(v_sum["real_issue"]),
                STATUS_NOT_AN_ISSUE: int(v_sum["not_an_issue"]),
                STATUS_UNDETERMINED: int(v_sum["undetermined"]),
            },
            "html": _bytes_digest_record(VERIFIER_LEADS_HTML_NAME, v_html_bytes),
            "json": _bytes_digest_record(VERIFIER_LEADS_JSON_NAME, v_json_bytes),
        }
    else:
        artifacts_summary["verifier_leads"] = {
            "available": False,
            "state": "waiting_for_independent_review_club",
            "total": 0,
            "counts": {
                STATUS_REAL_ISSUE: 0,
                STATUS_NOT_AN_ISSUE: 0,
                STATUS_UNDETERMINED: 0,
            },
            "html": None,
            "json": None,
        }

    if sast_built is not None:
        s_json_doc, s_html_text = sast_built
        s_html_bytes = s_html_text.encode("utf-8")
        s_json_bytes = canonical_json(s_json_doc)
        files_bytes[CRITICAL_SAST_HTML_NAME] = s_html_bytes
        files_bytes[CRITICAL_SAST_JSON_NAME] = s_json_bytes
        s_sum = s_json_doc["summary"]
        artifacts_summary["critical_sast"] = {
            "available": True,
            "state": "ready",
            "total": int(s_sum["total_findings"]),
            "raw_corroborating_alerts": int(s_sum["raw_corroborating_alerts"]),
            "severity_counts": {
                "critical": int(s_sum["critical"]),
                "high": int(s_sum["high"]),
            },
            "counts": {
                STATUS_REAL_ISSUE: int(s_sum["real_issue"]),
                STATUS_NOT_AN_ISSUE: int(s_sum["not_an_issue"]),
                STATUS_UNDETERMINED: int(s_sum["undetermined"]),
            },
            "html": _bytes_digest_record(CRITICAL_SAST_HTML_NAME, s_html_bytes),
            "json": _bytes_digest_record(CRITICAL_SAST_JSON_NAME, s_json_bytes),
        }
    else:
        artifacts_summary["critical_sast"] = {
            "available": False,
            "state": "waiting_for_sast_or_prioritization",
            "total": 0,
            "raw_corroborating_alerts": 0,
            "severity_counts": {"critical": 0, "high": 0},
            "counts": {
                STATUS_REAL_ISSUE: 0,
                STATUS_NOT_AN_ISSUE: 0,
                STATUS_UNDETERMINED: 0,
            },
            "html": None,
            "json": None,
        }

    if hunt_blind_built is not None:
        hb_json_doc, hb_html_text = hunt_blind_built
        hb_html_bytes = hb_html_text.encode("utf-8")
        hb_json_bytes = canonical_json(hb_json_doc)
        files_bytes[HUNT_BLIND_HTML_NAME] = hb_html_bytes
        files_bytes[HUNT_BLIND_JSON_NAME] = hb_json_bytes
        hb_sum = hb_json_doc["summary"]
        artifacts_summary["hunt_and_blind"] = {
            "available": True,
            "state": "ready",
            "total": int(hb_sum["total_rows"]),
            "counts": {
                STATUS_REAL_ISSUE: int(hb_sum["real_issue"]),
                STATUS_NOT_AN_ISSUE: int(hb_sum["not_an_issue"]),
                STATUS_UNDETERMINED: int(hb_sum["undetermined"]),
            },
            "blind_only_real_issues": int(hb_sum["blind_only_real_issues"]),
            "sast_corroborated_real_issues": int(hb_sum["sast_corroborated_real_issues"]),
            "club_and_hunt_both_real_issues": int(hb_sum["club_and_hunt_both_real_issues"]),
            "lanes": hb_json_doc["lanes"],
            "html": _bytes_digest_record(HUNT_BLIND_HTML_NAME, hb_html_bytes),
            "json": _bytes_digest_record(HUNT_BLIND_JSON_NAME, hb_json_bytes),
        }
    else:
        artifacts_summary["hunt_and_blind"] = {
            "available": False,
            "state": "waiting_for_club_or_hunt_review",
            "total": 0,
            "counts": {
                STATUS_REAL_ISSUE: 0,
                STATUS_NOT_AN_ISSUE: 0,
                STATUS_UNDETERMINED: 0,
            },
            "blind_only_real_issues": 0,
            "sast_corroborated_real_issues": 0,
            "club_and_hunt_both_real_issues": 0,
            "lanes": None,
            "html": None,
            "json": None,
        }

    summary_doc: dict[str, Any] = {
        "schema": TRACKER_SUMMARY_SCHEMA,
        "run_id": run_meta.run_id,
        "dagster_run_id": run_meta.dagster_run_id,
        "profile": run_meta.profile,
        "observed_at": stamp,
        "stage": downstream.stage,
        "include_inflight": include_inflight,
        "status_labels": dict(STATUS_LABELS),
        "trackers": artifacts_summary,
    }
    return {
        "summary": summary_doc,
        "files": files_bytes,
    }


def refresh_run_issue_trackers(
    run_root: Path,
    *,
    out_dir: Path | None = None,
    include_inflight: bool = True,
    repository_root: Path | None = None,
    observed_at: str | None = None,
    stage_hint: str | None = None,
    final_report_doc: Mapping[str, Any] | None = None,
    final_report_ref: Mapping[str, Any] | None = None,
    risk_exceptions: Any = FROM_RUN,
) -> dict[str, Any]:
    """Read ``run_root`` strictly read-only and atomically refresh live tracker HTML/JSON files."""
    resolved_run = Path(run_root).resolve()
    target_dir = Path(out_dir).resolve() if out_dir is not None else (resolved_run / "data" / "telemetry" / "trackers")

    jobs_dir = resolved_run / "jobs"
    if target_dir == jobs_dir or jobs_dir in target_dir.parents:
        raise ValueError(f"refusing to write telemetry trackers inside immutable jobs directory: {target_dir}")

    rendered = render_issue_tracker_artifacts(
        resolved_run,
        include_inflight=include_inflight,
        repository_root=repository_root,
        observed_at=observed_at,
        stage_hint=stage_hint,
        final_report_doc=final_report_doc,
        final_report_ref=final_report_ref,
        risk_exceptions=risk_exceptions,
    )
    target_dir.mkdir(parents=True, exist_ok=True)
    for filename, payload in sorted(rendered["files"].items()):
        atomic_bytes(target_dir / filename, payload)

    summary_doc = dict(rendered["summary"])
    summary_doc["out_dir"] = str(target_dir)
    atomic_json(target_dir / TRACKER_SUMMARY_NAME, summary_doc)
    return summary_doc


def safe_refresh_run_issue_trackers(
    run_root: Path,
    *,
    out_dir: Path | None = None,
    include_inflight: bool = True,
    repository_root: Path | None = None,
    stage_hint: str | None = None,
    final_report_doc: Mapping[str, Any] | None = None,
    final_report_ref: Mapping[str, Any] | None = None,
    risk_exceptions: Any = FROM_RUN,
) -> dict[str, Any] | None:
    """Non-fatal pipeline hook wrapper around ``refresh_run_issue_trackers``."""
    try:
        return refresh_run_issue_trackers(
            run_root,
            out_dir=out_dir,
            include_inflight=include_inflight,
            repository_root=repository_root,
            stage_hint=stage_hint,
            final_report_doc=final_report_doc,
            final_report_ref=final_report_ref,
            risk_exceptions=risk_exceptions,
        )
    except Exception as exc:  # pragma: no cover - defensive non-fatal telemetry boundary
        LOGGER.warning("Live issue tracker refresh skipped at %s: %s", stage_hint or "step", exc)
        return None


def build_parser() -> argparse.ArgumentParser:
    default_runs = default_repo_root() / "runs"
    parser = argparse.ArgumentParser(
        prog="python -m appsec_review.reporting.live_issue_trackers",
        description="Generate or refresh read-only interactive HTML + JSON issue trackers for a review run.",
    )
    parser.add_argument(
        "--run-id",
        "--run",
        dest="run_id",
        required=True,
        help="Application run ID under --runs-root (e.g. 2026-12-17-0002) or path to a run directory.",
    )
    parser.add_argument(
        "--runs-root",
        "--runs-dir",
        dest="runs_root",
        type=Path,
        default=default_runs,
        help=f"Runs root directory when --run-id is an ID (default: {default_runs}).",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Output directory for HTML/JSON tracker files (defaults to <run-root>/data/telemetry/trackers).",
    )
    parser.add_argument(
        "--sealed-only",
        action="store_true",
        help="Read only sealed jobs/*/current/out/ directories and ignore in-flight attempt_* artifacts.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        run_dir = _resolve_run_dir(args.run_id, args.runs_root)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        summary = refresh_run_issue_trackers(
            run_dir,
            out_dir=args.out_dir,
            include_inflight=not bool(args.sealed_only),
        )
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    v_tr = summary["trackers"]["verifier_leads"]
    s_tr = summary["trackers"]["critical_sast"]
    hb_tr = summary["trackers"]["hunt_and_blind"]
    print(f"Run {summary['run_id']} ({summary['stage']}) -> {summary['out_dir']}")
    if v_tr["available"]:
        vc = v_tr["counts"]
        print(
            f"  verifier-leads-tracker:        {v_tr['total']} leads "
            f"(real_issue={vc[STATUS_REAL_ISSUE]}, not_an_issue={vc[STATUS_NOT_AN_ISSUE]}, undetermined={vc[STATUS_UNDETERMINED]})"
        )
    else:
        print(f"  verifier-leads-tracker:        {v_tr['state']}")
    if s_tr["available"]:
        sc = s_tr["counts"]
        print(
            f"  critical-sast-tracker:         {s_tr['total']} findings "
            f"(real_issue={sc[STATUS_REAL_ISSUE]}, not_an_issue={sc[STATUS_NOT_AN_ISSUE]}, undetermined={sc[STATUS_UNDETERMINED]})"
        )
    else:
        print(f"  critical-sast-tracker:         {s_tr['state']}")
    if hb_tr["available"]:
        hc = hb_tr["counts"]
        print(
            f"  hunt-and-blind-vulns-tracker:  {hb_tr['total']} items "
            f"(real_issue={hc[STATUS_REAL_ISSUE]}, blind_only_real={hb_tr['blind_only_real_issues']}, "
            f"not_an_issue={hc[STATUS_NOT_AN_ISSUE]}, undetermined={hc[STATUS_UNDETERMINED]})"
        )
    else:
        print(f"  hunt-and-blind-vulns-tracker:  {hb_tr['state']}")
    return 0


__all__ = [
    "CRITICAL_SAST_HTML_NAME",
    "CRITICAL_SAST_JSON_NAME",
    "CRITICAL_SAST_TRACKER_SCHEMA",
    "HUNT_BLIND_HTML_NAME",
    "HUNT_BLIND_JSON_NAME",
    "HUNT_BLIND_TRACKER_SCHEMA",
    "STATUS_LABELS",
    "STATUS_NOT_AN_ISSUE",
    "STATUS_REAL_ISSUE",
    "STATUS_UNDETERMINED",
    "TRACKER_HTML_FILENAMES",
    "TRACKER_SUMMARY_NAME",
    "TRACKER_SUMMARY_SCHEMA",
    "VERIFIER_LEADS_HTML_NAME",
    "VERIFIER_LEADS_JSON_NAME",
    "VERIFIER_LEADS_TRACKER_SCHEMA",
    "build_parser",
    "main",
    "refresh_run_issue_trackers",
    "render_issue_tracker_artifacts",
    "safe_refresh_run_issue_trackers",
]


if __name__ == "__main__":
    raise SystemExit(main())
