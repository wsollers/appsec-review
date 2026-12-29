"""The ``issue_gate`` section of the run metrics: what the filter before vetting let through and left out.

The numbers come from the review's own summary, per step and for the SAST lanes and the review club separately. A run
without that summary has null here, never zeros.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

ISSUE_GATE_SCHEMA = "appsec-review/issue-gate-metrics/1"
PUBLISHED, NOT_IN_THIS_RUN, REVIEW_NOT_PUBLISHED = "published", "not_in_this_run", "review_not_published"
NUMBERS = ("severities", "not_reachable_is_proof", "reachability_limits", "lanes", "sast", "total", "lead_scoring", "proposals",
           "vetted_without_record")


def issue_gate_metrics(run_root: Path) -> dict[str, Any]:
    from appsec_review.jobs.artifacts import ISSUE_GATE  # imports this package
    from appsec_review.review.issue_stream import SUMMARY_FILE, artifact_files
    from appsec_review.runtime.artifacts import completed_instances

    path = artifact_files(run_root, ISSUE_GATE).get(SUMMARY_FILE)
    summary = json.loads(path.read_bytes()) if path else {}
    status = (PUBLISHED if path else
              NOT_IN_THIS_RUN if completed_instances(run_root, ISSUE_GATE.job) else REVIEW_NOT_PUBLISHED)
    return {"schema": ISSUE_GATE_SCHEMA, "available": status == PUBLISHED, "status": status,
            **{name: summary.get(name) for name in NUMBERS}}
