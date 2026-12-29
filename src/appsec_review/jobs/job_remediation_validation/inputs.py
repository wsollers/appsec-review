"""Verify the accepted planning handoff and every exact confirmed finding binding."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

from appsec_review.config.remediation import RemediationBounds
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.accepted_review import accepted_handoff_binding
from appsec_review.jobs.bound_artifacts import read_bound_json
from appsec_review.jobs.completion_contracts import REMEDIATION_PLANNING_HANDOFF_SCHEMA, REMEDIATION_PLANNING_JOB
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.jobs.job_remediation_planning.contracts import verify_plan
from appsec_review.jobs.job_remediation_planning.inputs import (
    binding,
    confirmed_findings,
    load_review,
    merge_promoted_club_review,
)
from appsec_review.review.models import IntegrityError


def load_planning(run_root: Path, review: Mapping[str, Any], schemas: SchemaSet
                  ) -> tuple[dict[str, str], dict[str, Any]]:
    try:
        bound = accepted_handoff_binding(run_root, REMEDIATION_PLANNING_JOB, lookup=accepted_handoff)
    except ValueError as exc:
        raise IntegrityError(f"accepted remediation planning handoff cannot be verified: {exc}") from exc
    if bound is None:
        raise IntegrityError("an accepted remediation planning handoff is required")
    accepted, handoff_ref = bound
    handoff = accepted.handoff
    if handoff.get("job_id") != REMEDIATION_PLANNING_JOB:
        raise IntegrityError("accepted remediation planning handoff belongs to another job")
    output = handoff.get("outputs", {}).get("acceptance.publish_handoff")
    if not isinstance(output, Mapping) or output.get("schema") != REMEDIATION_PLANNING_HANDOFF_SCHEMA:
        raise IntegrityError("accepted remediation planning publication schema is unsupported")
    summary = read_bound_json(run_root, output["artifact"])
    errors = schemas.errors("planning", summary)
    if errors:
        raise IntegrityError(f"accepted remediation planning summary schema mismatch: {'; '.join(errors[:3])}")
    effective_review = merge_promoted_club_review(run_root, review)
    expected = [binding(item) for item in confirmed_findings(run_root, effective_review)]
    expected_item_gaps = sorted({gap for row in summary["items"] for gap in row["gap_ids"]})
    is_degraded_upstream = effective_review.get("degraded_after_retry_fault") is True
    gaps_valid = (
        summary["gaps"] == expected_item_gaps
        or (
            is_degraded_upstream
            and not summary["items"]
            and isinstance(summary.get("gaps"), list)
            and all(isinstance(g, str) and g for g in summary["gaps"])
        )
    )
    if (summary["run_id"] != run_root.name or summary["upstream"]["review_handoff"] != effective_review["inputs"]["review_handoff"]
            or [item["finding"] for item in summary["items"]] != expected
            or output["item_count"] != len(expected) or output["gaps"] != summary["gaps"]
            or not gaps_valid):
        raise IntegrityError("accepted planning input has cross-review mixing or inexact candidate accounting")
    for row in summary["items"]:
        if row["status"] == "proposal_generated" and row["plan"] is None:
            raise IntegrityError("accepted planning proposal has no plan")
        if row["plan"] is not None:
            plan = verify_plan(run_root, row["plan"], review_handoff=review["inputs"]["review_handoff"],
                               finding=row["finding"], schemas=schemas)
            if plan["status"] != row["status"] or plan["reason"] != row["reason"]:
                raise IntegrityError("accepted planning outcome disagrees with its plan")
    return handoff_ref, summary


def reviewer_task(finding: Mapping[str, Any], plan: Mapping[str, Any],
                  relations: list[dict[str, Any]], context: Mapping[str, Any],
                  patch_document: Mapping[str, Any], bounds: RemediationBounds) -> dict[str, Any]:
    relation_cap = min(bounds.max_list_items, bounds.max_id_items)
    bounded_relations = relations[:relation_cap]
    gaps = list(context.get("gaps", ()))
    if len(relations) > len(bounded_relations) and "evidence_relation_bound_reached" not in gaps:
        gaps.append("evidence_relation_bound_reached")
    return {
        "kind": "independent_semantic_assessment",
        "accepted_finding": {
            "finding": binding(finding),
            "title": finding["title"],
            "adjudication_id": finding["adjudication_id"],
            "direct_evidence": [row["relation_id"] for row in bounded_relations],
        },
        "requirement": {
            "violated_invariant": plan["violated_invariant"],
            "corrected_invariant": plan["corrected_invariant"],
        },
        "accepted_evidence": bounded_relations,
        "source_files": context["files"],
        "source_gaps": gaps,
        "patch": patch_document,
        "regression_spec": plan["regression_spec"],
        "bounds": {
            "max_list_items": bounds.max_list_items,
            "max_text_chars": bounds.max_text_chars,
        },
        "answer_shape": {
            "decision": "supported | contradicted | unresolved",
            "reason": "<bounded explanation (<= bounds.max_text_chars)>",
            "evidence_ids": ["<1..bounds.max_list_items supplied relation_id values>"],
            "residual_concerns": ["<0..bounds.max_list_items bounded concerns>"],
        },
        "output_fields": ["decision", "reason", "evidence_ids", "residual_concerns"],
    }
