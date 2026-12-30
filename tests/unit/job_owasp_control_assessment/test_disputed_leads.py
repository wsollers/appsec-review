"""A control that only the independent reviewer failed becomes one lead that says so."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace

import pytest

from appsec_review.inference import ModelResult
from appsec_review.owasp_workbench.engine import extract_verified_control_gaps, verified_control_gap_candidate
from appsec_review.owasp_workbench.observations import disputed_observations, missing_reviewer_only
from appsec_review.review.packages import compact_control_assessment
from tests.test_owasp_downstream import _fixture, _publish, _record, _references, project_and_assemble
from tests.unit.job_owasp_control_assessment.test_reviewer_independence import answer, case, run  # noqa: F401


def review_all(case):  # noqa: F811
    return {"settings": replace(case[2], cannot_verify_review_share=1.0)}


def judged(case, verdicts, hypotheses=()):  # noqa: F811
    """One verdict per obligation and role, cited in the relation that the verdict needs."""
    supported = [item["obligation_id"] for item in case[1]["proof_obligations"] if item["supported"]]

    def infer(request, **_):
        turn = answer(request).proposal
        for row in turn["results"]:
            for item in row["obligations"]:
                outcome = verdicts[request.role][supported.index(item["obligation_id"])]
                item["outcome"] = outcome
                if outcome in ("satisfied", "not_applicable"):
                    item["supporting"], item["contradictory"] = item["contradictory"], []
                elif outcome == "cannot_verify":
                    item["contradictory"] = []
                elif request.role == "independent_reviewer":
                    item["hypotheses"] = [dict(value) for value in hypotheses]
        return ModelResult(turn, served_model=request.model)
    return infer


def test_a_reviewer_who_fails_a_passed_control_leaves_a_disputed_lead_and_the_row_unverified(case, tmp_path):  # noqa: F811
    result = run(case, tmp_path, judged(case, {
        "control_assessor": ["satisfied"] * 4,
        "independent_reviewer": ["not_satisfied", "satisfied", "satisfied", "satisfied"]}))
    row, = result["results"]
    first = row["obligations"][0]
    [lead] = row["observations"]
    assert (lead["state"], lead["verification_outcome"]) == ("disputed", "dissent")
    assert lead["dispute"] == {"assessor": "satisfied", "independent_reviewer": "not_satisfied"}
    assert lead["obligation_id"] == first["obligation"]["obligation_id"]
    assert lead["mechanism"] == first["independent_assessment"]["rationale"]
    assert lead["evidence"] == first["independent_assessment"]["contradictory"] != []
    assert row["lead_eligible"]
    # The rules of the row are the same as before.
    assert (row["status"], row["verification_status"]) == ("cannot_verify", "dissent")
    assert first["outcome"] == "satisfied" and first["final_outcome"] == "cannot_verify"


@pytest.mark.parametrize(("assessor", "reviewer", "disputed"), [
    ("satisfied", "satisfied", 0), ("not_satisfied", "not_satisfied", 0), ("not_satisfied", "satisfied", 0),
    ("satisfied", "not_satisfied", 4), ("cannot_verify", "not_satisfied", 4), ("cannot_verify", "cannot_verify", 0),
    ("not_applicable", "not_satisfied", 4), ("not_applicable", "not_applicable", 0), ("not_satisfied", "not_applicable", 0),
    ("cannot_verify", "satisfied", 0), ("satisfied", "cannot_verify", 0), ("not_satisfied", "cannot_verify", 0)])
def test_only_a_control_that_the_reviewer_alone_failed_is_marked_and_each_once(
        case, tmp_path, assessor, reviewer, disputed):  # noqa: F811
    stated = {"mechanism": "The name is joined into the query", "severity": "high", "ship_blocking": False}
    row, = run(case, tmp_path, judged(
        case, {"control_assessor": [assessor] * 4, "independent_reviewer": [reviewer] * 4}, [stated]),
        **review_all(case))["results"]
    marked = [item for item in row["observations"] if item.get("dispute")]
    assert len(marked) == disputed
    assert {item["mechanism"] for item in marked} <= {stated["mechanism"]}
    assert len({item["observation_id"] for item in row["observations"]}) == len(row["observations"])
    assert len(row["observations"]) == (4 if "not_satisfied" in (assessor, reviewer) else 0)


REVIEWER_ONLY = {"assessor": "cannot_verify", "independent_reviewer": "not_satisfied", "reason": "reviewer_only"}


def test_a_failure_that_only_the_reviewer_found_is_a_lead_and_the_row_stays_unverified(case, tmp_path):  # noqa: F811
    row, = run(case, tmp_path, judged(case, {
        "control_assessor": ["cannot_verify", "satisfied", "satisfied", "satisfied"],
        "independent_reviewer": ["not_satisfied", "satisfied", "satisfied", "satisfied"]}),
        **review_all(case))["results"]
    first = row["obligations"][0]
    [lead] = row["observations"]
    assert (lead["state"], lead["verification_outcome"]) == ("reviewer_only", "unresolved")
    assert lead["dispute"] == REVIEWER_ONLY
    assert lead["mechanism"] == first["independent_assessment"]["rationale"]
    assert lead["evidence"] == first["independent_assessment"]["contradictory"] != []
    assert row["lead_eligible"]
    assert (row["status"], row["verification_status"], row["disagreements"]) == ("cannot_verify", "unresolved", [])
    assert (first["outcome"], first["final_outcome"], first["disposition"]) == (
        "cannot_verify", "cannot_verify", "unresolved")
    assert missing_reviewer_only(row["row_id"], row["obligations"], row["observations"]) == []
    assert missing_reviewer_only(row["row_id"], row["obligations"], []) == [lead]


def test_a_failure_that_the_reviewer_does_not_cite_is_no_lead(case, tmp_path):  # noqa: F811
    judge = judged(case, {"control_assessor": ["cannot_verify"] * 4, "independent_reviewer": ["not_satisfied"] * 4})

    def infer(request, **options):
        turn = judge(request, **options)
        if request.role == "independent_reviewer":
            for row in turn.proposal["results"]:
                for item in row["obligations"]:
                    item["contradictory"] = []
        return turn
    row, = run(case, tmp_path, infer, **review_all(case))["results"]
    assert row["observations"] == [] and not row["lead_eligible"]
    assert {item["independent_assessment"]["outcome"] for item in row["obligations"]} == {"cannot_verify"}


def disputed_record(fixture):
    failing, safe = _references(fixture)
    record = _record(failing, safe)
    [item] = record["obligations"]
    dispute = {"assessor": "satisfied", "independent_reviewer": "not_satisfied"}
    item.update(outcome="satisfied", final_outcome="cannot_verify", supporting=[safe], contradictory=[],
                citation_checks=[], rationale="The query looks bound")
    item["independent_assessment"].update(outcome="not_satisfied", supporting=[], contradictory=[failing],
                                          rationale="Request input is joined into the query")
    record["observations"][0].update(state="disputed", dispute=dispute, evidence=[failing],
                                     mechanism="Request input is joined into the query")
    record.update(control_status="cannot_verify", verification_status="dissent",
                  disagreements=[{"obligation_id": item["obligation"]["obligation_id"], "worker": "satisfied",
                                  "reviewer": "not_satisfied"}])
    return record, failing, dispute


def test_a_disputed_control_reaches_the_lead_collection_with_the_reviewers_evidence(tmp_path):
    fixture = _fixture(tmp_path)
    record, failing, dispute = disputed_record(fixture)
    _publish(fixture, [record])
    result = project_and_assemble(fixture)
    [lead] = [lead for lead in result.collection.leads if lead.family == "owasp_control"]
    assert lead.message.startswith("Disputed, the assessor passed this and the independent reviewer failed it: ")
    assessment = lead.control_assessment
    assert assessment["dispute"] == dispute and "verified_gap" not in assessment
    assert (failing["source_identity"], "source") in lead.related
    assert (assessment["control_status"], assessment["verification_status"]) == ("cannot_verify", "dissent")
    assert not verified_control_gap_candidate(record)
    for tier in range(5):
        assert compact_control_assessment(assessment, tier)["dispute"] == dispute


@pytest.mark.parametrize("change", ["assessor evidence", "no longer dissent", "reviewer passed"])
def test_a_dispute_that_the_obligations_do_not_show_is_no_lead(tmp_path, change):
    fixture = _fixture(tmp_path)
    record, _, _ = disputed_record(fixture)
    [item] = record["obligations"]
    if change == "assessor evidence":
        record["observations"][0]["evidence"] = deepcopy(item["supporting"])
    elif change == "no longer dissent":
        item["disposition"] = "unresolved"
    else:
        item["independent_assessment"]["outcome"] = "satisfied"
    _publish(fixture, [record])
    assert not [lead for lead in project_and_assemble(fixture).collection.leads if lead.family == "owasp_control"]


def reviewer_only_record(fixture, *, recorded):
    """A published row in which only the reviewer failed the obligation, with or without its observation."""
    record, failing, _ = disputed_record(fixture)
    [item] = record["obligations"]
    item.update(outcome="cannot_verify", disposition="unresolved", supporting=[], rationale="The caller is not shown")
    record.update(verification_status="unresolved", disagreements=[], observations=[], lead_eligible=False)
    if recorded:
        record["observations"] = missing_reviewer_only(record["row_id"], record["obligations"], [])
        record["lead_eligible"] = True
        assert len(record["observations"]) == 1
    return record, failing


@pytest.mark.parametrize(("reviewer", "label"), [
    ("cannot_verify", "Claimed by the assessor only, neither other model confirmed it: "),
    ("not_satisfied", "Claimed by one maker's models only, no other maker's model confirmed it: ")])
def test_a_failure_without_a_second_maker_is_a_lead_on_the_assessors_evidence(tmp_path, reviewer, label):
    fixture = _fixture(tmp_path)
    failing, safe = _references(fixture)
    record = _record(failing, safe)
    [item] = record["obligations"]
    item.update(outcome="not_satisfied", final_outcome="cannot_verify", disposition="unresolved",
                supporting=[], contradictory=[failing], rationale="Request input is joined into the query")
    item["independent_assessment"].update(
        outcome=reviewer, supporting=[], contradictory=[failing] if reviewer == "not_satisfied" else [],
        rationale="The caller is not shown")
    record["observations"] = disputed_observations(record["row_id"], item)
    record.update(control_status="cannot_verify", verification_status="unresolved", disagreements=[],
                  lead_eligible=True)
    result, [lead] = control_leads(fixture, record)
    assert lead.message == label + "Request input is joined into the query"
    assert lead.control_assessment["dispute"] == {
        "assessor": "not_satisfied", "independent_reviewer": reviewer, "reason": "assessor_only"}
    assert (failing["source_identity"], "source") in lead.related
    assert not verified_control_gap_candidate(record)


def control_leads(fixture, record):
    _publish(fixture, [record])
    result = project_and_assemble(fixture)
    return result, [lead for lead in result.collection.leads if lead.family == "owasp_control"]


def test_the_saved_obligations_give_the_same_single_lead_as_a_recorded_observation(tmp_path):
    found = []
    for recorded in (False, True):
        fixture = _fixture(tmp_path / str(recorded))
        record, failing = reviewer_only_record(fixture, recorded=recorded)
        saved = deepcopy(record)
        result, leads = control_leads(fixture, record)
        [lead] = leads
        assert lead.message == ("Found by the independent reviewer only, the assessor could not verify it: "
                                "Request input is joined into the query")
        assessment = lead.control_assessment
        assert assessment["dispute"] == REVIEWER_ONLY and "verified_gap" not in assessment
        assert (assessment["control_status"], assessment["verification_status"]) == ("cannot_verify", "unresolved")
        assert (failing["source_identity"], "source") in lead.related
        assert [item["state"] for item in assessment["observations"]] == ["reviewer_only"]
        for tier in range(5):
            compact = compact_control_assessment(assessment, tier)
            assert compact["dispute"] == compact["observations"][0]["dispute"] == REVIEWER_ONLY
        [row] = result.product_rows
        assert row["payload"]["result"]["production_eligible"] is True
        assert row["payload"]["result"]["dispute"] == REVIEWER_ONLY
        assert record == saved and not verified_control_gap_candidate(record)
        assert extract_verified_control_gaps("run", "assessment", [record])["control_gaps"] == []
        # Each fixture has its own evidence manifest, so the citations are compared by content.
        found.append((lead.observation_id, lead.message, lead.related, [
            {**item, "evidence": [cited["content_sha256"] for cited in item["evidence"]]}
            for item in assessment["observations"]]))
    assert found[0] == found[1]


@pytest.mark.parametrize("change", ["no citation", "assessor evidence", "unresolved citation", "never reviewed"])
def test_a_saved_reviewer_failure_without_accepted_evidence_is_no_lead(tmp_path, change):
    fixture = _fixture(tmp_path)
    record, failing = reviewer_only_record(fixture, recorded=change == "assessor evidence")
    [item] = record["obligations"]
    if change == "no citation":
        item["independent_assessment"]["contradictory"] = []
    elif change == "assessor evidence":
        record["observations"][0]["evidence"] = _references(fixture)[1:]
    elif change == "unresolved citation":
        item["independent_assessment"]["contradictory"] = [{**failing, "excerpt_sha256": "0" * 64}]
    else:
        item["disposition"] = "pending"
    assert not control_leads(fixture, record)[1]


def test_a_row_that_the_assessor_failed_is_not_marked_as_found_by_the_reviewer_only(tmp_path):
    fixture = _fixture(tmp_path)
    record = _record(*_references(fixture))
    [failed] = record["obligations"]
    other, _ = reviewer_only_record(fixture, recorded=False)
    [added] = other["obligations"]
    name = {**added["obligation"], "obligation_id": "owasp:sql:other"}
    added.update(obligation=name)
    added["independent_assessment"]["obligation"] = name
    record["obligations"] = [failed, added]
    [lead] = control_leads(fixture, record)[1]
    assert lead.control_assessment["control_status"] == "not_satisfied"
    assert "dispute" not in lead.control_assessment
    assert "; Found by the independent reviewer only, " in lead.message


def test_a_failure_that_only_the_reviewer_found_is_scored_like_any_other_lead(tmp_path):
    ranked = []
    for name in ("agreed", "reviewer_only"):
        fixture = _fixture(tmp_path / name)
        record = _record(*_references(fixture))
        stated = record["observations"][0].get("severity")
        if name == "reviewer_only":
            record, _ = reviewer_only_record(fixture, recorded=True)
            record["observations"][0].update({"severity": stated} if stated else {})
        [lead] = control_leads(fixture, record)[1]
        ranked.append((lead.native_severity, lead.reported_severity, lead.severity_basis, lead.assessed_severity,
                       lead.triage_state, lead.rule_cwe, lead.duplicate_of))
    assert ranked[0] == ranked[1]
