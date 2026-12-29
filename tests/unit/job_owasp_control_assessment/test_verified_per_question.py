"""A failure that both models agree on is verified, whatever became of the other questions in its row."""
from __future__ import annotations

from copy import deepcopy
import json

import jsonschema
import pytest

from appsec_review.indexing import products
from appsec_review.jobs.job_review_data_indexing.job import _supplement_control_evidence, owasp_status
from appsec_review.owasp_workbench.engine import extract_verified_control_gaps, verified_control_gap_candidate
from appsec_review.owasp_workbench.evidence import EvidenceResolver
from appsec_review.owasp_workbench.failures import split_failures
from appsec_review.retrieval import RetrievalCore
from appsec_review.review.scope import accept_manifest
from appsec_review.storage import file_sha256
from appsec_review.threat_model.index_view import IndexEvidenceView
from tests.test_owasp_downstream import ROOT, _fixture, _publish, _record, _references, project_and_assemble
from tests.unit.job_owasp_control_assessment.test_failure_leads import (
    HANDLER, HELPER, NATIVE, PARSER, failure, leads_of, one_row, rows_of,
)


def answered(record, state):
    """Give the only answer of this row the outcomes that the assessor and the reviewer reached together."""
    [answer] = record["obligations"]
    review = answer["independent_assessment"]
    cited = answer["contradictory"]
    assessor, reviewer, final, disposition = {
        "agreed": ("not_satisfied", "not_satisfied", "not_satisfied", "independently_assessed"),
        "disputed": ("satisfied", "not_satisfied", "cannot_verify", "dissent"),
        "contested": ("not_satisfied", "satisfied", "not_satisfied", "dissent"),
        "undecided": ("not_satisfied", "cannot_verify", "not_satisfied", "unresolved"),
    }[state]
    answer.update(outcome=assessor, final_outcome=final, disposition=disposition,
                  contradictory=[] if state == "disputed" else cited)
    review.update(outcome=reviewer, contradictory=cited if reviewer == "not_satisfied" else [], supporting=[])
    [observation] = record["observations"]
    observation.update(mechanism=f"{state} mechanism", verification_outcome=disposition,
                       cwe_ids=[{"agreed": "CWE-89", "disputed": "CWE-22", "contested": "CWE-78",
                                 "undecided": "CWE-79"}[state]])
    if state == "disputed":
        observation["dispute"] = {"assessor": "satisfied", "independent_reviewer": "not_satisfied"}
    if disposition != "dissent":
        record["disagreements"] = []
    return record


def mixed_row(fixture, **options):
    """One control of one component: a confirmed, a disputed and an undecided failure in three functions."""
    row = one_row(
        answered(failure(fixture, HANDLER, [1, 9], "handle", takes_input=True, **options), "agreed"),
        answered(failure(fixture, HELPER, [1, 4], "helper", takes_input=True), "disputed"),
        answered(failure(fixture, HANDLER, [3, 3], "inner", takes_input=True), "undecided"))
    return {**row, "verification_status": "dissent"}


def gaps_of(fixture, *rows):
    resolver = EvidenceResolver(RetrievalCore(fixture.runs_dir, fixture.run_id), accept_manifest(fixture.run_root))
    summary = extract_verified_control_gaps(fixture.run_id, "assessment", rows, resolver=resolver)
    jsonschema.validate(summary, json.loads(
        (ROOT / "docs/schemas/owasp-workbench/owasp-control-gap.schema.json").read_text(encoding="utf-8")))
    return summary


def test_an_agreed_failure_is_a_gap_beside_a_dispute_and_the_dispute_is_not(tmp_path):
    fixture = _fixture(tmp_path)
    summary = gaps_of(fixture, mixed_row(fixture))
    [gap] = summary["control_gaps"]
    assert summary["verified_gaps_indexed"] == 1
    assert gap["verification_status"] == "independently_assessed"
    assert [item["function"] for item in gap["failures"]] == ["handle"]
    assert gap["mechanisms"] == ["agreed mechanism"]
    assert "CWE-89" in gap["cwe_ids"] and not {"CWE-22", "CWE-78", "CWE-79"} & set(gap["cwe_ids"])
    payload = IndexEvidenceView._normalize_owasp_control_gaps_payload(summary)
    assert [item["path"] for item in payload["gaps"]] == [HANDLER] and payload["unconfirmed_gap_count"] == 0


def test_a_failure_with_unresolved_evidence_is_named_and_the_other_failures_stay(tmp_path):
    fixture = _fixture(tmp_path)
    row = {**one_row(answered(failure(fixture, HANDLER, [1, 9], "handle", takes_input=True), "agreed"),
                     answered(failure(fixture, HELPER, [1, 4], "helper", takes_input=True), "agreed"),
                     answered(failure(fixture, HANDLER, [3, 3], "inner", takes_input=True), "disputed")),
           "verification_status": "dissent"}
    row = deepcopy(row)

    def spoil(answer):
        for item in (answer, answer["independent_assessment"]):
            for citation in item["contradictory"]:
                citation["content_sha256"] = "0" * 64

    spoil(row["obligations"][2])
    summary = gaps_of(fixture, row)
    assert [item["function"] for item in summary["control_gaps"][0]["failures"]] == ["handle", "helper"]
    assert summary["coverage_gaps"] == []  # The disputed answer is no part of the gap, nor are its citations.

    spoil(row["obligations"][1])
    summary = gaps_of(fixture, row)
    [gap] = summary["control_gaps"]
    assert [item["function"] for item in gap["failures"]] == ["handle"]
    assert {span["path"] for span in gap["subject_spans"]} == {HANDLER}
    [missing] = summary["coverage_gaps"]
    assert (missing["row_id"], missing["code"]) == (row["row_id"], "unresolved_control_evidence")
    assert missing["summary"].startswith(row["obligations"][1]["obligation"]["obligation_id"])

    spoil(row["obligations"][0])
    summary = gaps_of(fixture, row)
    assert summary["control_gaps"] == [] and len(summary["coverage_gaps"]) == 2


def test_in_the_index_only_the_agreed_failure_is_verified_and_the_dispute_stays_visible(tmp_path):
    fixture = _fixture(tmp_path)
    row = mixed_row(fixture)
    gaps = gaps_of(fixture, row)
    _publish(fixture, [row])
    result = project_and_assemble(fixture)
    leads = {lead.control_assessment["failure"]["function"]: lead.control_assessment for lead in leads_of(result)}
    assert len(leads_of(result)) == len(leads) == 3  # One lead for each function and none for the row.
    assert {name: (item["verification_status"], item.get("verified_gap", False)) for name, item in leads.items()} == {
        "handle": ("independently_assessed", True), "helper": ("dissent", False), "inner": ("unresolved", False)}
    assert leads["helper"]["dispute"]["independent_reviewer"] == "not_satisfied"
    [summary] = rows_of(result)
    assert (summary["verification_status"], summary["verified_gap"]) == ("dissent", True)
    assert summary["failure_count"] == 3

    [found] = result.core.query_owasp_gaps()["results"]
    assert found["payload"]["result"]["failure"]["function"] == "handle"

    # The indexing job adds the published gap to the fact of the row; it is no second fact.
    path = fixture.run_root / "gaps.json"
    path.write_text(json.dumps(gaps), encoding="utf-8")
    scope = accept_manifest(fixture.run_root)
    before = len(result.derived.entities)
    merged = _supplement_control_evidence(
        result.derived, run_root=fixture.run_root, snapshot=fixture.snapshot,
        version=products.product_rule("control_evidence").version, max_facts=100, store=scope.store,
        owasp_doc=owasp_status(fixture.run_root),
        gap_artifact={"path": "gaps.json", "sha256": file_sha256(path)})
    assert len(merged.entities) == before
    [fact] = [item.payload["result"] for item in merged.entities if item.payload["result"].get("gap_id")]
    assert fact["verified_gap"] is True and fact["verification_status"] == "dissent"
    assert {item.payload["result"]["failure"]["function"] for item in merged.entities
            if item.payload["result"].get("verified_gap") and "failure" in item.payload["result"]} == {"handle"}


@pytest.mark.parametrize("status", ["independently_assessed", "dissent", "unresolved"])
@pytest.mark.parametrize("states", [("disputed", "undecided"), ("contested", "undecided"), ("undecided",)])
def test_a_row_without_an_agreed_failure_is_never_verified(tmp_path, states, status):
    fixture = _fixture(tmp_path)
    row = one_row(*(answered(failure(fixture, HANDLER, [1, 9], f"function_{state}", takes_input=True), state)
                    for state in states))
    row["verification_status"] = status  # What the row says as a whole does not count.
    assert not verified_control_gap_candidate(row)
    assert gaps_of(fixture, row)["control_gaps"] == []
    _publish(fixture, [row])
    result = project_and_assemble(fixture)
    assert not any(item["payload"]["result"].get("verified_gap") for item in result.product_rows)
    assert result.core.query_owasp_gaps()["results"] == []
    assert len(leads_of(result)) == len(states)


def test_a_confirmed_failure_without_shown_input_is_published_but_not_verified(tmp_path):
    fixture = _fixture(tmp_path)
    row = {**one_row(answered(failure(fixture, HELPER, [1, 4], "helper"), "agreed"),
                     answered(failure(fixture, HANDLER, [1, 9], "handle", takes_input=True), "disputed")),
           "verification_status": "dissent"}
    summary = gaps_of(fixture, row)
    [gap] = summary["control_gaps"]
    assert (gap["untrusted_input"], summary["verified_gaps_indexed"]) == ("not_shown", 0)
    _publish(fixture, [row])
    result = project_and_assemble(fixture)
    assert not any(item["payload"]["result"].get("verified_gap") for item in result.product_rows)


def test_the_same_agreed_failure_in_two_components_is_one_verified_finding(tmp_path):
    fixture = _fixture(tmp_path)
    asked = one_row(
        answered(failure(fixture, PARSER, [1, 4], "parse", component=NATIVE, row_id="owasp:asked", takes_input=True),
                 "agreed"),
        answered(failure(fixture, PARSER, [6, 9], "check", component=NATIVE, row_id="owasp:asked", takes_input=True),
                 "disputed"))
    copy = answered(failure(fixture, PARSER, [1, 4], "parse", component=NATIVE, row_id="owasp:copy", takes_input=True),
                    "agreed")
    for row, component in ((asked, "component:0008"), (copy, "component:0009")):
        row.update(component_id=component, verification_status="dissent")
    _publish(fixture, [asked, copy])
    result = project_and_assemble(fixture)
    verified = [item["payload"]["result"] for item in result.product_rows
                if "failure" in item["payload"]["result"]
                and item["payload"]["result"]["verification_status"] == "independently_assessed"]
    [finding] = verified
    assert finding["failure"]["function"] == "parse"
    assert finding["failure"]["components"] == ["component:0008", "component:0009"]


def test_failures_without_a_function_are_not_confirmed_by_their_neighbours(tmp_path):
    fixture = _fixture(tmp_path)
    nameless = [answered(_record(*_references(fixture)), state) for state in ("agreed", "contested", "undecided")]
    row = {**one_row(*nameless), "verification_status": "dissent"}
    _publish(fixture, [row])
    result = project_and_assemble(fixture)
    assert sorted((lead.control_assessment["verification_status"], lead.control_assessment.get("verified_gap", False),
                   len(lead.control_assessment["obligations"])) for lead in leads_of(result)) == [
        ("dissent", False, 2), ("independently_assessed", True, 1)]
    # Answers that all have the same standing stay the finding of the row, under the identity they always had.
    assert split_failures(one_row(nameless[0], deepcopy(nameless[0]))) == []
