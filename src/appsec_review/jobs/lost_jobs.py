"""Optional jobs that failed twice: the review goes on without them, and the report says what was not checked.

Such a job seals a placeholder so that later jobs can start. The placeholder is not a result: a consumer that reads
the job's own publication treats it as absent. ``docs/operations/recovery-repair.md`` lists why each job is optional.
"""
from __future__ import annotations

from collections.abc import Mapping
import json
from pathlib import Path
from typing import Any

from appsec_review.indexing.store import AcceptedHandoff
from appsec_review.review.models import IntegrityError
from appsec_review.runtime.artifacts import completed_instances

#: What the review did without, for every optional job that ends before the publication gate starts.
NOT_CHECKED: Mapping[str, str] = {
    "job_binary_evidence_indexing": "the decompiled code of prebuilt binaries was not available to the reviews",
    "job_cbmc_analysis": "no finding was checked with bounded model checking",
    "job_change_context_analysis": "recent changes and code ownership did not guide what was reviewed first",
    "job_ci_configuration_analysis": "the build pipeline configuration was not examined",
    "job_cpg_analysis": "the code property graph was not available for data-flow lookups",
    "job_cpp_symbol_index": "the C/C++ symbol index was not available for call lookups",
    "job_debug_symbol_indexing": "the debug symbols of the built binaries were not available to the reviews",
    "job_dependency_intelligence": "third-party packages were not checked for known vulnerabilities",
    "job_document_issue_analysis": "the target's documents were not compared with its code",
    "job_dossier_publication": "no evidence dossiers were written",
    "job_lean_finding_verification": "no finding was checked with a formal proof",
    "job_lean_formalization": "the baseline formal proofs were not checked",
    "job_library_reachability": "whether the code reaches known vulnerabilities of its libraries was not determined",
    "job_poc_generation": "no proof-of-concept code was written",
    "job_post_build_security_assessment": "the security settings of the built binaries were not assessed",
    "job_profile_data": "execution profiles did not guide what was reviewed first",
    "job_remediation_validation": "the proposed fixes were not checked",
    "job_sanitizer_build": "no sanitizer build was made",
    "job_source_only_judgment": "no finding was judged a second time from the source alone",
    "job_svf_alias_analysis": "pointer analysis was not available to resolve indirect calls",
    "job_test_coverage": "test coverage did not guide what was reviewed first",
}


def result_or_none(
    binding: tuple[AcceptedHandoff, dict[str, str]] | None,
) -> tuple[AcceptedHandoff, dict[str, str]] | None:
    """The accepted handoff of an optional job, or ``None`` when all it left is the placeholder of a failed job."""
    if binding is None or binding[0].handoff.get("degraded_after_retry_fault") is True:
        return None
    return binding


def lost_jobs(run_root: Path) -> list[dict[str, Any]]:
    """Every optional job whose accepted result is the placeholder of a failed step, with those steps."""
    rows = []
    for job_id in sorted(NOT_CHECKED):
        steps: set[str] = set()
        lost = False
        for _instance, attempt, _status in completed_instances(run_root, job_id):
            path = attempt / "result.json"
            try:
                result = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
            except ValueError as exc:
                raise IntegrityError(f"accepted {job_id} result cannot be read: {exc}") from exc
            if isinstance(result, Mapping) and result.get("degraded_after_retry_fault") is True:
                lost = True
                steps.update(str(step) for step in result.get("degraded_units") or ())
        if lost:
            rows.append({"job": job_id, "steps": sorted(steps)})
    return rows


__all__ = ["NOT_CHECKED", "lost_jobs", "result_or_none"]
