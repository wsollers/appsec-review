"""What the two report jobs keep of the index: one separate file each, which no job and no export reads.

An exported report can come back as a claim list of a later run, so nothing of this goes into the report
itself. Nothing here can fail a report job.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
import logging
from typing import Any

from appsec_review.runtime.artifacts import Artifact
from appsec_review.runtime.job import JobContext

from .query import LOOKUP_ONLY, LeanCoverage, access_issues
from .records import Row

SCHEMA = "appsec-review/lean-coverage-report/1"
FILE_NAME = "lean-coverage.json"
_LOG = logging.getLogger(__name__)
_FUNCTION = ("function_key", "qualified_name", "path", "start_line", "end_line", "kind", "level", "why_no_model",
             "assumption_ids", "binary_status", "target_lean")
_ALL = 2**31


def write_run_summary(context: JobContext, artifact: Artifact) -> None:
    """Totals, components and gaps for the whole target, and who asked for the index without permission."""
    def content(index: LeanCoverage | None) -> Row:
        issues, log_gaps = access_issues(context.run_root)
        if index is None and not issues and not log_gaps:
            return {}
        components = index.query("summary", limit=_ALL, scope="component")[0] if index else []
        return {
            "functions": index.manifest["functions"] if index else None,
            "components": components,
            "gaps": index.query("gaps", limit=_ALL)[0] if index else [],
            "refused_requests": issues, "refused_requests_gaps": list(log_gaps),
        }

    _write(context, artifact, content)


def write_defects(context: JobContext, artifact: Artifact, defects: Iterable[Mapping[str, Any]]) -> None:
    """For each reported finding, the functions at its place and the Lean statements about them."""
    def content(index: LeanCoverage | None) -> Row:
        return {"findings": [_defect(index, row) for row in defects]} if index else {}

    _write(context, artifact, content)


def _defect(index: LeanCoverage, defect: Mapping[str, Any]) -> Row:
    place = defect["primary_location"]
    functions = index.functions_of(place["path"], place["start_line"], place["end_line"]) if place["start_line"] else []
    statements = {}
    for name in (defect["finding_id"], defect["finding_package_id"]):
        for row in index.query("findings", limit=_ALL, finding=name)[0]:
            statements[row["claim_id"]] = {key: row[key] for key in (
                "claim_id", "status", "outcome", "statements", "results", "checks", "this_round", "saved_round", "sources") if key in row}
    return {
        "finding_package_id": defect["finding_package_id"], "finding_id": defect["finding_id"], "location": dict(place),
        "functions": [{key: row[key] for key in (*_FUNCTION, "sources")} for row in functions],
        "no_function_because": None if functions else "the index has no function at this place",
        "lean": [statements[name] for name in sorted(statements)],
    }


def _write(context: JobContext, artifact: Artifact, content: Callable[[LeanCoverage | None], Row]) -> None:
    try:
        try:
            index, unusable = LeanCoverage.open(context.inputs), None
        except Exception as error:  # noqa: BLE001 - the report itself does not depend on the index
            index, unusable = None, type(error).__name__
        body = content(index)
        if index is None and not body and unusable is None:
            return
        context.write_json(artifact, FILE_NAME, {
            "schema": SCHEMA, "run_id": context.run_id, "note": LOOKUP_ONLY,
            "index": "unusable" if unusable else "available" if index else "none", "unusable_because": unusable,
            "missing_parts": index.manifest["missing_parts"] if index else {}, **body,
        })
    except Exception:  # noqa: BLE001 - see the module
        _LOG.warning("the Lean coverage file of %s could not be written", context.config.job_id, exc_info=True)
