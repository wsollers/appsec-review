"""Two models that agree do not confirm a failure when no accepted fact shows outside input in the failing code."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path

import jsonschema
import pytest

from appsec_review.indexing import products
from appsec_review.owasp_workbench.assessment import AGREED_ONLY
from appsec_review.owasp_workbench.engine import extract_verified_control_gaps
from appsec_review.owasp_workbench.evidence import EvidenceResolver
from appsec_review.retrieval import RetrievalCore
from appsec_review.review.scope import accept_manifest
from appsec_review.threat_model.index_view import IndexEvidenceView
from tests.test_owasp_downstream import _fixture, _record, _references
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
