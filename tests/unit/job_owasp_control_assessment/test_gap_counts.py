"""A request states thousands of gaps as counts; the asked function's own gaps and the source stay."""
from __future__ import annotations

import copy
import json

import pytest

from appsec_review.owasp_workbench.batching import assemble, estimate_tokens
from appsec_review.owasp_workbench.evidence import component_evidence
from appsec_review.owasp_workbench.gap_counts import condensed, condensed_reason
from tests.unit.job_owasp_control_assessment.test_caller_dependence import COPY
from tests.unit.job_owasp_control_assessment.test_request_code import _package

ASKED = {"src/label.cpp": [(10, 20)]}
FAR = [f"src/part_{n}.cpp: line {n + 1}: unrecognised block head; 1 block omitted" for n in range(3000)]


def test_gaps_are_counted_per_reason_and_the_asked_functions_own_gap_is_kept_whole():
    own = "src/label.cpp: line 12: unrecognised block head; 1 block omitted"
    elsewhere = "src/label.cpp: line 90: unrecognised block head; 1 block omitted"
    result = condensed([f"api: {gap}" for gap in [*FAR, own, elsewhere, "evidence cap reached"]], ASKED, prefix="api: ")
    assert result[0] == own
    assert any(line.startswith("3001 gaps like this") and "unrecognised block head" in line for line in result)
    assert "evidence cap reached" in result
    assert result[-1].startswith("3003 gaps in all")
    assert len(json.dumps(result)) < 1000


def test_a_short_list_is_sent_as_it_is_and_an_ambiguity_is_never_folded_away():
    assert condensed(FAR[:12], ASKED) == FAR[:12]
    reasons = [f"reason {chr(97 + n)}" for n in range(26) for _ in range(2)]
    assert any("ambiguous owner" in line for line in condensed([*reasons, "ambiguous owner"], {}))


def test_gaps_joined_to_one_reason_are_condensed_too():
    reason = "; ".join(FAR)
    assert condensed_reason(reason, ASKED).startswith("3000 gaps like this")
    assert condensed_reason("; ".join(FAR[:3]), ASKED) == "; ".join(FAR[:3])


@pytest.mark.parametrize("shared", [True, False])
def test_a_request_keeps_its_source_and_the_package_keeps_every_gap(accepted, settings, shared):
    fixture = accepted({"src/label.cpp": COPY}, languages={"src/label.cpp": "C++"})
    evidence, _ = component_evidence(fixture.resolver, "api", fixture.files, settings)
    plain = _package(fixture, evidence, "V1.4.1")
    package = copy.deepcopy(plain)
    package["limitations"] = [*package.get("limitations", ()), *(f"api: {gap}" for gap in FAR)]
    for record in package["evidence_references"]:
        record["limitations"] = [*record["limitations"], *FAR]
    other = {**copy.deepcopy(plain), "row_id": "another"}
    before = copy.deepcopy(package)
    view = assemble([package] if shared else [package, other])
    assert package == before
    assert estimate_tokens(view) - estimate_tokens(assemble([plain] if shared else [plain, other])) < 1500
    assert {key: record["excerpt"] for key, record in view["evidence"].items()} == {
        record["evidence_id"]: record["excerpt"] for record in plain["evidence_references"]}
