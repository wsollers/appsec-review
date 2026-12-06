"""The OpenVEX contract declares every decision-audit and original-source input the gate declares."""
from __future__ import annotations

from appsec_review.jobs.accepted_review import AUDIT_SOURCE_ARTIFACTS
from appsec_review.jobs.decision_audit_inputs import ORIGINAL_AUDIT_SOURCES
from appsec_review.jobs.job_final_publication_gate.job import CONSUMES as GATE
from appsec_review.jobs.job_openvex_export.job import CONSUMES as OPENVEX

AUDIT_KINDS = {
    "review_audit_metadata",
    "review_decision_audit",
    "review_decisions",
    "review_verification_coverage",
    "review_decision_bases",
    "review_audit_continuations",
}


def test_openvex_declares_the_gates_decision_audit_inputs() -> None:
    gate = {(row.job, row.name): row for row in GATE if row.name in AUDIT_KINDS}
    openvex = {(row.job, row.name): row for row in OPENVEX if row.name in AUDIT_KINDS}
    assert set(gate) == set(openvex) == {("job_inference_security_review", kind) for kind in AUDIT_KINDS}
    for key, row in gate.items():
        assert openvex[key] == row


def test_openvex_declares_original_audit_source_inputs_matching_gate() -> None:
    expected_producers = {producer for producer, _kinds in ORIGINAL_AUDIT_SOURCES}
    assert {art.job for art in AUDIT_SOURCE_ARTIFACTS} == expected_producers
    expected = {(art.job, art.name): art for art in AUDIT_SOURCE_ARTIFACTS}
    gate = {(row.job, row.name): row for row in GATE if (row.job, row.name) in expected}
    openvex = {(row.job, row.name): row for row in OPENVEX if (row.job, row.name) in expected}
    assert set(gate) == set(openvex) == set(expected)
    for key, row in gate.items():
        assert openvex[key] == row
