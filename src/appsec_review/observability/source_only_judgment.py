"""The ``source_only_judgment`` section of the run metrics.

It counts how often the verdict from the source code alone and the review's own state agree and
differ. Agreement is a comparison of two opinions, not a measure of correctness. A run without an
accepted summary has null counts and a named gap code, never zeros.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

SOURCE_ONLY_JUDGMENT_SCHEMA = "appsec-review/source-only-judgment-metrics/1"
COUNTS = ("findings", "judged", "gaps", "real", "not_real", "cannot_tell", "agree", "differ", "not_comparable")
USAGE = ("calls", "input_tokens", "output_tokens", "elapsed_ms", "model_ms")
INTERPRETATION = ("agreement between the verdict from the source alone and the review's own state; neither side is "
                  "proven correct by it, and a finding without a verdict is a gap")


def source_only_judgment_metrics(run_root: Path) -> dict[str, Any]:
    from appsec_review.jobs.source_only_view import published_summary_ref, read_summary  # imports this package

    reference = published_summary_ref(run_root)
    document = read_summary(run_root, reference) if reference else None
    counts: Mapping[str, Any] = document["counts"] if document else {}
    usage: Mapping[str, Any] = document["usage"] if document else {}
    compared = counts["agree"] + counts["differ"] if document else 0
    return {
        "schema": SOURCE_ONLY_JUDGMENT_SCHEMA,
        "available": document is not None,
        "status": document["status"] if document else None,
        "source": reference,
        "counts": {name: counts.get(name) for name in COUNTS},
        "agreement_ratio": round(counts["agree"] / compared, 6) if compared else None,
        "gap_codes": dict(document["gap_codes"]) if document else None,
        "answered_by": dict(document["answered_by"]) if document else None,
        "usage": {name: usage.get(name) for name in USAGE},
        "integrity_gap_codes": [] if document else ["summary_unavailable"],
        "interpretation": INTERPRETATION,
    }
