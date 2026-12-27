"""The ``library_reachability`` section of the run metrics.

It repeats the counts of the accepted summary. A run without one has null counts and a named gap code, never zeros;
``enabled`` tells whether the run was meant to have one.
"""

from __future__ import annotations

from collections.abc import Mapping
import json
from pathlib import Path
from typing import Any

LIBRARY_REACHABILITY_SCHEMA = "appsec-review/library-reachability-metrics/1"
SECTIONS = ("libraries", "versions", "linkage", "cves", "vulnerable_functions", "binaries", "source", "paths", "statuses", "confidence")
INTERPRETATION = ("answered_share is the share of matched CVEs with an answer other than unknown; an unknown answer and a gap are "
                  "both missing knowledge, not safety")


def _enabled(run_root: Path) -> bool:
    try:
        configuration = json.loads((run_root / "data/configuration/resolved.json").read_bytes())
        return configuration["jobs"]["job_library_reachability"]["settings"]["enabled"] is True
    except (OSError, ValueError, KeyError, TypeError):
        return False


def library_reachability_metrics(run_root: Path) -> dict[str, Any]:
    from appsec_review.jobs.library_reachability_view import published_refs, read  # imports this package

    references = published_refs(run_root)
    document = read(run_root, references) if references else None
    metrics: Mapping[str, Any] = (document or {}).get("metrics") or {}
    gaps: dict[str, int] = {}
    for gap in (document or {}).get("gaps") or ():
        gaps[gap["gap"]] = gaps.get(gap["gap"], 0) + 1
    return {
        "schema": LIBRARY_REACHABILITY_SCHEMA,
        "enabled": _enabled(run_root),
        "available": bool(metrics),
        "status": document["status"] if document else None,
        "source": references[0] if references else None,
        **{name: metrics.get(name) for name in SECTIONS},
        "answered_share": metrics.get("answered_share"),
        "steps": document.get("steps") if document else None,
        "gap_counts": gaps if document else None,
        "integrity_gap_codes": [] if metrics else ["summary_unavailable"],
        "interpretation": INTERPRETATION,
    }
