"""Read the library vulnerability rows of a run for the publication gate, the reports and the run metrics."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import json
from pathlib import Path
from typing import Any

from appsec_review.jobs.artifacts import LIBRARY_REACHABILITY_SUMMARY, LIBRARY_VULNERABILITIES
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound, read_bound_json
from appsec_review.library_reachability.report import LABELS, gap_texts, grouped
from appsec_review.library_reachability.score import STATUSES
from appsec_review.review.models import IntegrityError
from appsec_review.runtime.artifacts import resolve_artifact_inputs

LIBRARY_JOB = LIBRARY_REACHABILITY_SUMMARY.job
SUMMARY_SCHEMA = "appsec-review/library-reachability/1"
TITLE = "Known vulnerabilities in bundled libraries"
NOTE = ("Known CVEs of the libraries found in the build and its binaries, traced from the vulnerable function back to its callers. "
        "These are not confirmed findings of this review. An unknown answer or a gap never means that the product is not affected.")
HEADINGS = ("CVE", "Library", "Result", "CVSS", "Exploited", "Binaries", "Why")
_MAX_ROWS = 200
_MAX_BINARIES = 6


def published_refs(run_root: Path) -> list[dict[str, str]]:
    """The accepted summary and rows of the run as ``{path, sha256}``; empty when either is missing or unreadable."""
    root = Path(run_root)
    try:
        for summary in resolve_artifact_inputs(root, LIBRARY_REACHABILITY_SUMMARY):
            references = [artifact_ref(root, summary.path.resolve())]
            references += [artifact_ref(root, found.path.resolve()) for found in resolve_artifact_inputs(root, LIBRARY_VULNERABILITIES)]
            if read(root, references) is not None:
                return references
    except (IntegrityError, OSError, ValueError):
        return []
    return []


def read(run_root: Path, references: Sequence[Mapping[str, str]]) -> dict[str, Any] | None:
    """The summary with its ``rows``, if bytes, schema and run are the expected ones."""
    try:
        summary, vulnerabilities = references
        document = read_bound_json(Path(run_root), summary)
        rows = [json.loads(line) for line in read_bound(Path(run_root), vulnerabilities).decode("utf-8").splitlines()]
    except (IntegrityError, OSError, ValueError):
        return None
    if not isinstance(document, dict) or document.get("schema") != SUMMARY_SCHEMA or document.get("run_id") != Path(run_root).name:
        return None
    return {**document, "rows": rows}


def certified(run_root: Path, gate: Mapping[str, Any], configuration: Mapping[str, Any]) -> dict[str, Any] | None:
    """What the reports show: the rows the gate certified, a named gap, or nothing for a run without the job."""
    bound = {}
    for row in gate.get("bindings") or ():
        path = str(row.get("path")) if isinstance(row, Mapping) else ""
        for artifact in (LIBRARY_REACHABILITY_SUMMARY, LIBRARY_VULNERABILITIES):
            if path.startswith(f"jobs/{LIBRARY_JOB}/") and f"/out/{artifact.name}/" in path:
                bound[artifact.name] = {"path": path, "sha256": str(row.get("sha256"))}
    document = read(run_root, [bound[name] for name in (LIBRARY_REACHABILITY_SUMMARY.name, LIBRARY_VULNERABILITIES.name) if name in bound])
    if document is not None:
        return document
    settings = ((configuration.get("jobs") or {}).get(LIBRARY_JOB) or {}).get("settings") or {}
    if settings.get("enabled") is not True:
        return None
    return {"status": "unavailable", "rows": [], "metrics": None, "gaps": [
        {"gap": "result_missing", "scope": "job", "effect": "this run has no published result about bundled libraries"}]}


def summary_lines(document: Mapping[str, Any]) -> list[tuple[str, str]]:
    metrics = document.get("metrics")
    if not metrics:
        return [("Status", "not available; nothing is known about the vulnerabilities of bundled libraries")]
    cves, share = metrics["cves"], metrics["answered_share"]
    counts = ", ".join(f"{count} × {LABELS[name].lower()}" for name in STATUSES if (count := metrics["statuses"].get(name)))
    feeds = ", ".join(f"{name} {str(item.get('date') or 'date unknown')[:10]}" for name, item in sorted((document.get("feeds") or {}).items()))
    return [
        ("Libraries found", str(metrics["libraries"]["found"])),
        ("CVEs that match a library version", f"{cves['distinct']} in {cves['rows']} library copies and binaries"),
        ("Results", counts or "no match; read the gaps before taking this as good news"),
        ("Answered", f"{share:.0%} of the results" if share is not None else "nothing to answer"),
        ("Feeds", feeds or "none available")]


def table_rows(document: Mapping[str, Any]) -> tuple[list[tuple[str, ...]], int]:
    """One row per CVE and library version, the worst first, and how many are not shown."""
    groups = sorted(grouped(document.get("rows") or ()), key=lambda group: (
        STATUSES.index(group[0]["status"]), -float(group[0]["score"]["cvss_base"] or 0), group[0]["cve_id"], group[0]["library"]))
    shown = []
    for group in groups[:_MAX_ROWS]:
        worst, score = group[0], group[0]["score"]
        binaries = [row["binary"] or "none checked" for row in group]
        more = f" and {len(binaries) - _MAX_BINARIES} more" if len(binaries) > _MAX_BINARIES else ""
        epss = (score.get("epss") or {}).get("score")
        exploited = "known (KEV)" if (score.get("kev") or {}).get("listed") else f"EPSS {epss:.3f}" if epss is not None else "no data"
        shown.append((worst["cve_id"], f"{worst['library']} {worst['version'] or 'version unknown'}", f"{LABELS[worst['status']]} ({worst['confidence']} confidence)",
                      str(score["cvss_base"]) if score["cvss_base"] is not None else "unknown", exploited,
                      ", ".join(binaries[:_MAX_BINARIES]) + more, worst["reason"]))
    return shown, max(0, len(groups) - _MAX_ROWS)


def gaps(document: Mapping[str, Any]) -> list[str]:
    return gap_texts(document.get("gaps") or ())


def notes(document: Mapping[str, Any]) -> list[str]:
    """Gaps, then what the table leaves out."""
    _rows, left_out = table_rows(document)
    return [*(f"gap: {text}" for text in gaps(document)),
            *([f"{left_out} more rows are in the library_vulnerabilities output of {LIBRARY_JOB}"] if left_out else [])]
