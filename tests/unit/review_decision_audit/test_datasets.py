from __future__ import annotations

import pytest

from appsec_review.jobs.artifacts import (
    REVIEW_AUDIT_CONTINUATIONS,
    REVIEW_AUDIT_METADATA,
    REVIEW_DECISION_AUDIT,
    REVIEW_DECISION_BASES,
    REVIEW_DECISIONS,
    REVIEW_VERIFICATION_COVERAGE,
    SCORES_AND_FINDINGS,
)
from appsec_review.jobs.job_dossier_publication.job import CONSUMES as DOSSIER_CONSUMES
from appsec_review.jobs.job_final_publication_gate.job import CONSUMES as GATE_CONSUMES
from appsec_review.jobs.job_inference_security_review.job import PRODUCES as REVIEW_PRODUCES
from appsec_review.jobs.job_poc_generation.job import CONSUMES as POC_CONSUMES
from appsec_review.jobs.job_remediation_planning.job import CONSUMES as REMEDIATION_CONSUMES

JOB = "job_inference_security_review"
AUDIT_ARTIFACTS = (
    (REVIEW_AUDIT_METADATA, "review_audit_metadata", "appsec-review/review-audit-publication/1"),
    (REVIEW_DECISION_AUDIT, "review_decision_audit", "appsec-review/review-audit-manifest/1"),
    (REVIEW_DECISIONS, "review_decisions", "appsec-review/review-decision/1"),
    (REVIEW_VERIFICATION_COVERAGE, "review_verification_coverage", "appsec-review/verification-coverage/1"),
    (REVIEW_DECISION_BASES, "review_decision_bases", "appsec-review/decision-basis/1"),
    (REVIEW_AUDIT_CONTINUATIONS, "review_audit_continuations", "application/x-ndjson"),
)
KINDS = frozenset(name for _, name, _ in AUDIT_ARTIFACTS)


@pytest.mark.parametrize("artifact,name,schema", AUDIT_ARTIFACTS, ids=[n for _, n, _ in AUDIT_ARTIFACTS])
def test_each_audit_file_has_one_exact_protected_operational_owner(artifact, name, schema):
    owners = [item for item in REVIEW_PRODUCES if item.name == name]
    assert owners == [artifact]
    owner = owners[0]
    assert owner.job == JOB
    assert owner.schema == schema
    assert owner.step == "publication"
    assert owner.authority == "operational"
    assert owner.disposition == "protected"
    assert owner.sensitivity == "sensitive"
    assert owner.indexes == ()
    assert "sanitized identity" in owner.query_route


@pytest.mark.parametrize("consumes", [DOSSIER_CONSUMES, GATE_CONSUMES], ids=["dossier", "gate"])
def test_only_declared_application_consumers_get_optional_audit_permissions(consumes):
    inputs = {item.name: item for item in consumes if item.job == JOB and item.name in KINDS}
    assert set(inputs) == KINDS
    for name, item in inputs.items():
        declaration = next(art for art, art_name, _ in AUDIT_ARTIFACTS if art_name == name)
        assert item == declaration
        assert item.authority == "operational"


@pytest.mark.parametrize("consumes", [POC_CONSUMES, REMEDIATION_CONSUMES], ids=["poc", "remediation"])
def test_shared_base_review_reader_does_not_grant_unrelated_jobs_audit_content(consumes):
    assert not any(item.job == JOB and item.name in KINDS for item in consumes)


def test_new_audit_routes_do_not_claim_existing_finding_payloads():
    assert SCORES_AND_FINDINGS in REVIEW_PRODUCES
    assert SCORES_AND_FINDINGS.name == "scores_and_findings"
    assert SCORES_AND_FINDINGS.name not in KINDS
    assert SCORES_AND_FINDINGS.disposition != "protected"
