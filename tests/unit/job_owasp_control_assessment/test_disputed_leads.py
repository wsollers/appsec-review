"""A control the assessor passed and the independent reviewer failed becomes a lead marked as disputed."""
from __future__ import annotations

from copy import deepcopy

import pytest

from appsec_review.inference import ModelResult
from appsec_review.owasp_workbench.engine import verified_control_gap_candidate
from appsec_review.review.packages import compact_control_assessment
from tests.test_owasp_downstream import _fixture, _publish, _record, _references, project_and_assemble
from tests.unit.job_owasp_control_assessment.test_reviewer_independence import answer, case, run  # noqa: F401


def judged(case, verdicts, hypotheses=()):  # noqa: F811
    """One verdict per obligation and role, cited in the relation that the verdict needs."""
    supported = [item["obligation_id"] for item in case[1]["proof_obligations"] if item["supported"]]

    def infer(request, **_):
        turn = answer(request).proposal
        for row in turn["results"]:
            for item in row["obligations"]:
                outcome = verdicts[request.role][supported.index(item["obligation_id"])]
                item["outcome"] = outcome
                if outcome == "satisfied":
                    item["supporting"], item["contradictory"] = item["contradictory"], []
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
    ("satisfied", "not_satisfied", 4)])
def test_only_a_passed_and_then_failed_control_is_disputed_and_each_once(
        case, tmp_path, assessor, reviewer, disputed):  # noqa: F811
    stated = {"mechanism": "The name is joined into the query", "severity": "high", "ship_blocking": False}
    row, = run(case, tmp_path, judged(
        case, {"control_assessor": [assessor] * 4, "independent_reviewer": [reviewer] * 4}, [stated]))["results"]
    marked = [item for item in row["observations"] if item.get("dispute")]
    assert len(marked) == disputed
    assert {item["mechanism"] for item in marked} <= {stated["mechanism"]}
    assert len({item["observation_id"] for item in row["observations"]}) == len(row["observations"])
    assert len(row["observations"]) == (0 if (assessor, reviewer) == ("satisfied", "satisfied") else 4)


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
