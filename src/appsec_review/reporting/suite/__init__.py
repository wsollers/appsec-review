"""Interactive Job-Card HTML Report Suite for AppSec Review.

Produces up to six self-contained, read-only-extracted HTML reports plus a
machine-readable ``suite-summary.json`` manifest:

1. ``metrics`` -> ``metrics-telemetry-report.html``
   (Metrics & Run Telemetry Deep-Dive)
2. ``ror``     -> ``run-over-run-report.html``
   (Run-over-Run Trajectory & Regression Diff)
3. ``model``   -> ``model-lane-effectiveness-report.html``
   (Model & Lane Effectiveness Scorecard)
4. ``perf``    -> ``performance-waterfall-report.html``
   (Run Performance, Critical-Path & Parallelization Waterfall)
5. ``dev``     -> ``developer-remediation-workbench.html``
   (Developer Action & Remediation Workbench)
6. ``lean``    -> ``lean-verification-report.html``
   (Lean 4 Formalization & Finding Verification Scorecard)
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import logging
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from appsec_review.storage import atomic_bytes, atomic_json

from ._run_extractor import (
    extract_findings_bundle,
    extract_lean_bundle,
    extract_multi_run_bundle,
    extract_single_run,
)
from .developer_workbench import render_developer_workbench_html
from .lean_verification import render_lean_verification_html
from .metrics_telemetry import render_metrics_telemetry_html
from .model_lane import render_model_lane_html
from .performance_waterfall import render_performance_waterfall_html
from typing import TYPE_CHECKING

from .run_over_run import render_run_over_run_html

if TYPE_CHECKING:
    from .truth_audit import (
        TruthAuditCheck,
        TruthAuditReport,
        audit_html_text_integrity,
        audit_run_html_truth,
        collect_raw_run_truth,
    )

LOGGER = logging.getLogger(__name__)

SUITE_SUMMARY_SCHEMA = "appsec-review/report-suite-summary/1"
SUITE_SUMMARY_FILENAME = "suite-summary.json"
DEFAULT_REPORTS_SUBDIR = Path("data") / "telemetry" / "reports"

SUITE_ARTIFACTS: tuple[tuple[str, str, str], ...] = (
    ("metrics", "metrics-telemetry-report.html", "Metrics & Run Telemetry Deep-Dive"),
    ("ror", "run-over-run-report.html", "Run-over-Run Trajectory & Regression Diff"),
    ("model", "model-lane-effectiveness-report.html", "Model & Lane Effectiveness Scorecard"),
    ("perf", "performance-waterfall-report.html", "Run Performance, Critical-Path & Parallelization Waterfall"),
    ("dev", "developer-remediation-workbench.html", "Developer Action & Remediation Workbench"),
    ("lean", "lean-verification-report.html", "Lean 4 Formalization & Finding Verification Scorecard"),
)
SUITE_KEYS: tuple[str, ...] = tuple(item[0] for item in SUITE_ARTIFACTS)
_ARTIFACT_META: dict[str, tuple[str, str]] = {
    key: (filename, title) for key, filename, title in SUITE_ARTIFACTS
}
_MULTI_RUN_RENDERERS: dict[str, Callable[[Mapping[str, Any]], str]] = {
    "metrics": render_metrics_telemetry_html,
    "ror": render_run_over_run_html,
    "model": render_model_lane_html,
    "perf": render_performance_waterfall_html,
}


def parse_suite_selection(only: Sequence[str] | str | None = None) -> tuple[str, ...]:
    """Validate and normalize an artifact-key subset in canonical order."""
    if only is None:
        return SUITE_KEYS
    if isinstance(only, str):
        raw_items = [part.strip().lower() for part in only.split(",") if part.strip()]
    else:
        raw_items = []
        for item in only:
            for part in str(item).split(","):
                cleaned = part.strip().lower()
                if cleaned:
                    raw_items.append(cleaned)
    if not raw_items:
        return SUITE_KEYS
    unknown = sorted({item for item in raw_items if item not in _ARTIFACT_META})
    if unknown:
        raise ValueError(
            f"unknown report suite key(s): {', '.join(unknown)}; "
            f"expected a subset of {', '.join(SUITE_KEYS)}"
        )
    selected_set = set(raw_items)
    return tuple(key for key in SUITE_KEYS if key in selected_set)


def render_report_suite(
    run_root: Path,
    *,
    runs_dir: Path | None = None,
    compare_runs: Sequence[Path] = (),
    only: Sequence[str] | str | None = None,
    include_inflight: bool = False,
    repository_root: Path | None = None,
) -> dict[str, Any]:
    """Extract read-only run telemetry/findings and render selected HTML reports in memory.

    Never writes into ``run_root`` or any peer run directory.
    """
    primary_root = Path(run_root).resolve()
    if not (primary_root / "data").is_dir():
        raise ValueError(f"{primary_root} is not a run directory (missing data/ subdirectory)")

    selected_keys = parse_suite_selection(only)
    need_multi = any(key in _MULTI_RUN_RENDERERS for key in selected_keys)
    need_dev = "dev" in selected_keys
    need_lean = "lean" in selected_keys

    multi_bundle: dict[str, Any] | None = None
    if need_multi:
        multi_bundle = extract_multi_run_bundle(
            primary_root,
            runs_dir=runs_dir,
            compare_runs=compare_runs,
            include_inflight=include_inflight,
            repository_root=repository_root,
        )

    findings_bundle: dict[str, Any] | None = None
    if need_dev or need_lean:
        reuse_trackers = multi_bundle.get("trackers") if isinstance(multi_bundle, dict) else None
        findings_bundle = extract_findings_bundle(
            primary_root,
            trackers=reuse_trackers,
            include_inflight=include_inflight,
            repository_root=repository_root,
        )

    lean_bundle: dict[str, Any] | None = None
    if need_lean:
        reuse_trackers = multi_bundle.get("trackers") if isinstance(multi_bundle, dict) else None
        lean_bundle = extract_lean_bundle(
            primary_root,
            findings_bundle=findings_bundle,
            trackers=reuse_trackers,
            include_inflight=include_inflight,
            repository_root=repository_root,
        )

    named_gaps: list[str] = []
    seen_gaps: set[str] = set()

    def _add_gaps(items: Sequence[Any]) -> None:
        for item in items:
            text = str(item).strip()
            if text and text not in seen_gaps:
                seen_gaps.add(text)
                named_gaps.append(text)

    if isinstance(multi_bundle, dict):
        _add_gaps(multi_bundle.get("provenance_notes") or ())
        extracted = multi_bundle.get("extracted_data") or {}
        if isinstance(extracted, Mapping):
            _add_gaps(extracted.get("data_provenance_and_known_gaps") or ())
    if isinstance(findings_bundle, dict):
        _add_gaps(findings_bundle.get("provenance_notes") or ())
    if isinstance(lean_bundle, dict):
        _add_gaps(lean_bundle.get("provenance_notes") or ())

    rendered: dict[str, dict[str, Any]] = {}
    for key in selected_keys:
        filename, title = _ARTIFACT_META[key]
        if key in _MULTI_RUN_RENDERERS:
            assert multi_bundle is not None
            html = _MULTI_RUN_RENDERERS[key](multi_bundle)
        elif key == "dev":
            assert findings_bundle is not None
            html = render_developer_workbench_html(findings_bundle)
        else:
            assert lean_bundle is not None
            html = render_lean_verification_html(lean_bundle)
        rendered[key] = {
            "key": key,
            "filename": filename,
            "title": title,
            "html": html,
        }

    run_id = primary_root.name
    peer_run_ids: list[str] = []
    if isinstance(multi_bundle, dict):
        run_id = str(multi_bundle.get("primary_run_id") or run_id)
        peer_run_ids = [
            str(rid) for rid in (multi_bundle.get("run_order") or ()) if str(rid) != run_id
        ]
    elif isinstance(findings_bundle, dict):
        summary = findings_bundle.get("summary") or {}
        if isinstance(summary, Mapping) and summary.get("run_id"):
            run_id = str(summary["run_id"])

    return {
        "run_id": run_id,
        "peer_run_ids": peer_run_ids,
        "selected_keys": list(selected_keys),
        "artifacts": rendered,
        "named_gaps": named_gaps,
    }


def write_report_suite(
    run_root: Path,
    *,
    out_dir: Path | None = None,
    runs_dir: Path | None = None,
    compare_runs: Sequence[Path] = (),
    only: Sequence[str] | str | None = None,
    include_inflight: bool = False,
    repository_root: Path | None = None,
) -> dict[str, Any]:
    """Render and atomically publish the HTML report suite plus ``suite-summary.json``.

    When ``out_dir`` is given, writes strictly into ``out_dir`` and never mutates ``run_root``.
    When ``out_dir`` is omitted, publishes under ``<run_root>/data/telemetry/reports/``.
    """
    primary_root = Path(run_root).resolve()
    target_dir = Path(out_dir).resolve() if out_dir is not None else (primary_root / DEFAULT_REPORTS_SUBDIR)

    rendered = render_report_suite(
        primary_root,
        runs_dir=runs_dir,
        compare_runs=compare_runs,
        only=only,
        include_inflight=include_inflight,
        repository_root=repository_root,
    )

    target_dir.mkdir(parents=True, exist_ok=True)
    artifact_records: dict[str, dict[str, Any]] = {}
    written_files: list[str] = []

    for key in rendered["selected_keys"]:
        entry = rendered["artifacts"][key]
        payload = entry["html"].encode("utf-8")
        dest = target_dir / entry["filename"]
        atomic_bytes(dest, payload)
        digest = hashlib.sha256(payload).hexdigest()
        artifact_records[key] = {
            "key": key,
            "title": entry["title"],
            "filename": entry["filename"],
            "path": str(dest),
            "bytes": len(payload),
            "sha256": digest,
        }
        written_files.append(str(dest))

    summary_path = target_dir / SUITE_SUMMARY_FILENAME
    summary_doc: dict[str, Any] = {
        "schema_version": SUITE_SUMMARY_SCHEMA,
        "status": "rendered",
        "run_id": rendered["run_id"],
        "peer_run_ids": rendered["peer_run_ids"],
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "output_dir": str(target_dir),
        "selected_keys": rendered["selected_keys"],
        "artifacts": artifact_records,
        "named_gaps": rendered["named_gaps"],
        "summary_path": str(summary_path),
        "files": [*written_files, str(summary_path)],
    }
    atomic_json(summary_path, summary_doc)
    return summary_doc


def finalize_report_suite(
    run_root: Path,
    *,
    runs_dir: Path | None = None,
    repository_root: Path | None = None,
    only: Sequence[str] | str | None = None,
) -> dict[str, Any] | None:
    """Best-effort end-of-run suite publication into ``<run_root>/data/telemetry/reports/``.

    Never raises, never writes ``pipeline.jsonl``, and never alters run completion status.
    """
    primary_root = Path(run_root)
    if not (primary_root / "data").is_dir():
        return None
    try:
        if (primary_root / "jobs" / "job_review_prioritization").is_dir():
            from appsec_review.reporting.live_issue_trackers import safe_refresh_run_issue_trackers

            safe_refresh_run_issue_trackers(
                primary_root,
                include_inflight=False,
                repository_root=repository_root,
                stage_hint="finalize_report_suite",
            )
        effective_runs_dir = runs_dir if runs_dir is not None else primary_root.resolve().parent
        return write_report_suite(
            primary_root,
            out_dir=None,
            runs_dir=effective_runs_dir,
            only=only,
            include_inflight=False,
            repository_root=repository_root,
        )
    except Exception as exc:  # advisory end-of-run artifact; must never fail run completion
        LOGGER.warning(
            "interactive report suite for run %s was not produced: %s",
            primary_root.name,
            type(exc).__name__,
        )
        return None



_TRUTH_AUDIT_EXPORTS = frozenset({
    "TruthAuditCheck",
    "TruthAuditReport",
    "audit_html_text_integrity",
    "audit_run_html_truth",
    "collect_raw_run_truth",
})


def __getattr__(name: str) -> Any:
    if name in _TRUTH_AUDIT_EXPORTS:
        from . import truth_audit as _ta

        return getattr(_ta, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "DEFAULT_REPORTS_SUBDIR",
    "SUITE_ARTIFACTS",
    "SUITE_KEYS",
    "SUITE_SUMMARY_FILENAME",
    "SUITE_SUMMARY_SCHEMA",
    "TruthAuditCheck",
    "TruthAuditReport",
    "audit_html_text_integrity",
    "audit_run_html_truth",
    "collect_raw_run_truth",
    "extract_findings_bundle",
    "extract_lean_bundle",
    "extract_multi_run_bundle",
    "extract_single_run",
    "finalize_report_suite",
    "parse_suite_selection",
    "render_developer_workbench_html",
    "render_lean_verification_html",
    "render_metrics_telemetry_html",
    "render_model_lane_html",
    "render_performance_waterfall_html",
    "render_report_suite",
    "render_run_over_run_html",
    "write_report_suite",
]
