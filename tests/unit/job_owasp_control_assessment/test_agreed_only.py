"""Two models that agree do not confirm a failure when no accepted fact shows outside input in the failing code."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path

import jsonschema
import pytest

from appsec_review.indexing import products
from appsec_review.owasp_workbench.assessment import AGREED_ONLY
from appsec_review.owasp_workbench.engine import (
    NEEDS_OUTSIDE_INPUT, extract_verified_control_gaps, untrusted_input_reach,
)
from appsec_review.owasp_workbench.evidence import EvidenceResolver
from appsec_review.owasp_workbench.obligations import PROCEDURES
from appsec_review.retrieval import RetrievalCore
from appsec_review.review.packages import compact_control_assessment
from appsec_review.review.scope import accept_manifest
from appsec_review.threat_model.index_view import IndexEvidenceView
from tests.test_owasp_downstream import _fixture, _publish, _record, _references, project_and_assemble
from tests.unit.job_owasp_control_assessment.test_reviewer_independence import answer, case, run  # noqa: F401

SCHEMA = Path(__file__).resolve().parents[3] / "docs/schemas/owasp-workbench/owasp-control-gap.schema.json"
C, REMOTE = {"language": "c-cpp"}, {"language": "c-cpp", "recognisers": {"c_remote_request/1": [3]}}


@pytest.mark.parametrize(("subject", "reach", "confirmed"), [
    (C, "not_shown", False), (REMOTE, "shown", True), ({"language": "python"}, None, True),
])
def test_a_failure_without_shown_input_is_published_but_not_verified(tmp_path, subject, reach, confirmed):
    fixture = _fixture(tmp_path)
    record = _record(*_references(fixture))
    record.update(verification_status="independently_assessed")
    [failed] = record["obligations"]
    failed["disposition"] = "independently_assessed"
    failed["obligation"]["subject"] = {"name": "lookup", "source_subject": subject}
    # A function that holds says nothing about the one that fails.
    holds = deepcopy(failed)
    holds.update(outcome="satisfied", final_outcome="satisfied")
    holds["obligation"]["subject"] = {"name": "other", "source_subject": REMOTE}
    record["obligations"].append(holds)
    resolver = EvidenceResolver(RetrievalCore(fixture.runs_dir, fixture.run_id), accept_manifest(fixture.run_root))

    summary = extract_verified_control_gaps(fixture.run_id, "assessment", [record], resolver=resolver)
    jsonschema.validate(summary, json.loads(SCHEMA.read_text(encoding="utf-8")))
    [gap] = summary["control_gaps"]
    assert gap.get("untrusted_input") == reach and summary["verified_gaps_indexed"] == confirmed
    indexed = products._control_assessment(record, {"assessment_mode": "assessment"}, {}, resolver)
    assert (indexed.get("untrusted_input"), indexed.get("verified_gap", False)) == (reach, confirmed)
    assert indexed["control_status"] == "not_satisfied" and indexed["lead_eligible"]
    modelled = IndexEvidenceView._normalize_owasp_control_gaps_payload(summary)["gaps"]
    assert len(modelled) == confirmed


@pytest.mark.parametrize(("control", "reach"), [
    ("V1.4.1", "not_shown"), ("V2.2.1", "not_shown"), ("V8.2.2", "not_shown"),
    ("V11.4.1", None), ("V11.5.1", None), ("V12.3.2", None), ("V16.2.5", None), ("V16.5.3", None),
])
def test_only_a_control_about_input_waits_for_shown_input(control, reach):
    record = {"control_identity": f"ASVS:5.0.0:{control}", "obligations": [
        {"final_outcome": "not_satisfied", "obligation": {"subject": {"source_subject": C}}}]}
    assert untrusted_input_reach(record) == reach


def test_every_control_that_needs_input_has_a_procedure():
    assert NEEDS_OUTSIDE_INPUT <= {rule.control for rule in PROCEDURES}


@pytest.mark.parametrize(("subject", "stated"), [(C, True), (REMOTE, False)])
def test_the_row_says_that_only_two_models_agree(case, tmp_path, subject, stated):  # noqa: F811
    package = deepcopy(case[1])
    for item in package["proof_obligations"]:
        if item["supported"]:
            item["subject"]["source_subject"] = subject
    row, = run((case[0], package, case[2]), tmp_path,
               lambda request, **_: answer(request, served=request.role))["results"]
    assert (row["status"], row["verification_status"]) == ("not_satisfied", "independently_assessed")
    assert (AGREED_ONLY in row["limitations"]) is stated


def test_a_failure_without_shown_input_is_still_a_lead_with_that_label(tmp_path):
    fixture = _fixture(tmp_path)
    record = _record(*_references(fixture))
    record.update(verification_status="independently_assessed", limitations=[AGREED_ONLY])
    [failed] = record["obligations"]
    failed["disposition"] = "independently_assessed"
    failed["obligation"]["subject"] = {"name": "lookup", "source_subject": C}
    _publish(fixture, [record])
    result = project_and_assemble(fixture)
    [lead] = [lead for lead in result.collection.leads if lead.family == "owasp_control"]
    assert lead.control_assessment["untrusted_input"] == "not_shown"
    assert "verified_gap" not in lead.control_assessment
    assert any(AGREED_ONLY in gap for gap in lead.control_assessment["limitations"])
    assert lead.observation_id in {name for package in result.assembly.packages for name in package.lead_ids}
    for tier in range(1, 5):
        assert compact_control_assessment(lead.control_assessment, tier=tier)["untrusted_input"] == "not_shown"
