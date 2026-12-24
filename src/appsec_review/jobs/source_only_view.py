"""Read the source-only verdicts of a run for the publication gate, the report and the run metrics.

Only code that publishes or counts may use this module. The verdicts are kept from every job that
asks a model about a finding.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from appsec_review.jobs.artifacts import SOURCE_ONLY_JUDGMENT_SUMMARY
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound_json
from appsec_review.review.models import IntegrityError
from appsec_review.runtime.artifacts import resolve_artifact_inputs

SOURCE_ONLY_JOB = SOURCE_ONLY_JUDGMENT_SUMMARY.job
SUMMARY_SCHEMA = "appsec-review/source-only-judgment-summary/1"
TITLE = "Judgment from the source code alone"
NOTE = ("One AI judged each finding from the text of the finding and the source code alone, without seeing any other "
        "result. Its verdict is recorded beside the review and changed no finding.")

VERDICT_WORDS = {"real": "real", "not_real": "not real", "cannot_tell": "can't tell", None: "no verdict"}
GAP_WORDS = {
    "refusal": "the model refused", "timeout": "ran out of time", "provider_error": "the model could not be reached",
    "unusable_answer": "the answer was unusable", "limit_reached": "used up its reading limit",
    "source_unavailable": "the source was not available", "not_asked": "not asked, because the model was out of reach",
    "internal_error": "internal error",
}


def published_summary_ref(run_root: Path) -> dict[str, str] | None:
    """The accepted summary of the run as ``{path, sha256}``, or ``None`` when there is none."""
    root = Path(run_root)
    try:
        for found in resolve_artifact_inputs(root, SOURCE_ONLY_JUDGMENT_SUMMARY):
            reference = artifact_ref(root, found.path.resolve())
            if read_summary(root, reference) is not None:
                return reference
    except (IntegrityError, OSError, ValueError):
        return None
    return None


def read_summary(run_root: Path, reference: Mapping[str, str]) -> Mapping[str, Any] | None:
    """The summary behind a reference, if its bytes, schema and run are the expected ones."""
    try:
        document = read_bound_json(Path(run_root), reference)
    except (IntegrityError, OSError, ValueError):
        return None
    if (not isinstance(document, Mapping) or document.get("schema") != SUMMARY_SCHEMA
            or document.get("run_id") != Path(run_root).name):
        return None
    return document


def certified_summary(run_root: Path, gate: Mapping[str, Any], configuration: Mapping[str, Any]
                      ) -> Mapping[str, Any] | None:
    """What the report shows: the summary the gate certified, a named gap, or nothing for a run without the job."""
    marker = f"/out/{SOURCE_ONLY_JUDGMENT_SUMMARY.name}/"
    for row in gate.get("bindings") or ():
        if (isinstance(row, Mapping) and str(row.get("path")).startswith(f"jobs/{SOURCE_ONLY_JOB}/")
                and marker in str(row["path"])):
            document = read_summary(run_root, {"path": str(row["path"]), "sha256": str(row.get("sha256"))})
            if document is not None:
                return document
    settings = ((configuration.get("jobs") or {}).get(SOURCE_ONLY_JOB) or {}).get("settings") or {}
    if settings.get("enabled") is not True:
        return None
    return {"status": "unavailable", "counts": {}, "findings": [], "gap_codes": {},
            "gaps": ["this run has no published verdicts from the source code alone"]}


def ordered_rows(document: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """All findings, those on which the two verdicts differ first and those without a verdict last."""
    order = {"differ": 0, "not_comparable": 1, "agree": 2, "no_verdict": 3}
    return sorted((row for row in document.get("findings") or () if isinstance(row, Mapping)),
                  key=lambda row: (order.get(str(row.get("comparison")), 4), str(row.get("claim_id"))))


def general_gaps(document: Mapping[str, Any]) -> list[str]:
    """The gaps that no row of the table shows already."""
    unjudged = [str(row.get("claim_id")) for row in document.get("findings") or () if row.get("gap")]
    return [str(gap) for gap in document.get("gaps") or () if not any(claim in str(gap) for claim in unjudged)]


def summary_lines(document: Mapping[str, Any]) -> list[tuple[str, str]]:
    """The numbers of the section as label and text."""
    if document.get("status") == "disabled":
        return [("Status", "switched off for this run")]
    counts = document.get("counts") or {}
    if not counts:
        return [("Status", "not available")]
    if not counts["findings"]:
        return [("Status", "no finding to judge" if document.get("status") == "not_applicable" else
                 "no finding was judged")]
    model = document.get("model") or {}
    lines = [
        ("Findings judged", f"{counts['judged']} of {counts['findings']}"),
        ("Verdicts", f"{counts['real']} real, {counts['not_real']} not real, {counts['cannot_tell']} can't tell"),
        ("Compared with the review", f"{counts['agree']} the same, {counts['differ']} different, "
                                     f"{counts['not_comparable']} not comparable because one side is undecided"),
        ("Model", str(model.get("model") or "unknown")),
    ]
    codes = document.get("gap_codes") or {}
    if codes:
        lines.append(("Without a verdict", ", ".join(
            f"{count} × {GAP_WORDS.get(code, code)}" for code, count in sorted(codes.items()))))
    return lines


def row_reason(row: Mapping[str, Any]) -> str:
    gap = row.get("gap")
    if isinstance(gap, Mapping):
        return GAP_WORDS.get(str(gap.get("code")), str(gap.get("code")))
    return str(row.get("reason") or "")


def review_words(row: Mapping[str, Any]) -> str:
    return str(row.get("review_state") or "no state").replace("_", " ")
