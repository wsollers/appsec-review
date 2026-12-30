"""A question that does not fit the code it names is counted apart: not a pass, not clean, not a defect."""
from __future__ import annotations

from collections import Counter
from dataclasses import replace

import pytest

from appsec_review.jobs.job_owasp_control_assessment.job import coverage_disposition
from appsec_review.owasp_workbench.assessment import CONTROL_UNRESOLVED, SOME_NOT_APPLICABLE, SOME_WITHOUT_FAILURE
from appsec_review.owasp_workbench.engine import verified_control_gap_candidate
from appsec_review.owasp_workbench.observations import NO_FAILURE_FOUND
from tests.test_owasp_downstream import _fixture, _publish, _record, _references, project_and_assemble
from tests.unit.job_owasp_control_assessment.test_disputed_leads import disputed_record, judged
from tests.unit.job_owasp_control_assessment.test_reviewer_independence import case, run  # noqa: F401


NA = "not_applicable"


@pytest.fixture
def answerable(case):  # noqa: F811
    """The case without its note about file lines outside the functions, so that a row can have a verdict."""
    package = case[1]
    package["proof_obligations"] = [item for item in package["proof_obligations"] if item["supported"]]
    return case


def assessed(case, tmp_path, assessor, reviewer=None, change=None, **options):  # noqa: F811
    infer = judged(case, {"control_assessor": assessor, "independent_reviewer": reviewer or assessor})

    def changed(request, **details):
        result = infer(request, **details)
        for row in result.proposal["results"]:
            for item in row["obligations"]:
                (change or (lambda _: None))(item)
        return result
    row, = run(case, tmp_path, changed, **options)["results"]
    return row


def test_two_agreeing_answers_make_a_row_that_does_not_apply_and_no_lead(answerable, tmp_path):
    row = assessed(answerable, tmp_path, [NA] * 4)
    assert (row["status"], row["coverage_completeness"], row["verification_status"]) == (
        NA, NA, "independently_assessed")
    assert not row["observations"] and not row["lead_eligible"] and CONTROL_UNRESOLVED not in row["gaps"]
    published = {**row, "control_status": row["status"], "applicability": "applicable"}
    assert not verified_control_gap_candidate(published)
    assert coverage_disposition([published]) == "complete"


@pytest.mark.parametrize("reviewer", ["not_satisfied", "cannot_verify"])
def test_without_the_same_answer_of_the_reviewer_the_question_stays_open(case, tmp_path, reviewer):  # noqa: F811
    row = assessed(case, tmp_path, [NA] * 4, [reviewer] * 4)
    assert row["status"] == "cannot_verify" and CONTROL_UNRESOLVED in row["gaps"]
    assert {item["final_outcome"] for item in row["obligations"]} == {"cannot_verify"}


@pytest.mark.parametrize(("assessor", "reviewer"), [(NA, "satisfied"), ("satisfied", NA)])
def test_satisfied_against_does_not_apply_is_no_failure_and_no_pass(answerable, tmp_path, assessor, reviewer):
    row = assessed(answerable, tmp_path, [assessor] * 4, [reviewer] * 4)
    assert {(item["outcome"], item["independent_assessment"]["outcome"], item["disposition"], item["final_outcome"])
            for item in row["obligations"]} == {(assessor, reviewer, NO_FAILURE_FOUND, NO_FAILURE_FOUND)}
    assert (row["status"], row["coverage_completeness"], row["disagreements"]) == ("cannot_verify", "scoped", [])
    assert row["verification_status"] != "independently_assessed"
    assert [gap for gap in row["gaps"] if SOME_WITHOUT_FAILURE in gap] and CONTROL_UNRESOLVED not in row["gaps"]
    published = {**row, "control_status": row["status"], "applicability": "applicable"}
    assert not row["lead_eligible"] and not verified_control_gap_candidate(published)


@pytest.mark.parametrize(("assessor", "reviewer"), [(NA, "satisfied"), ("satisfied", NA)])
def test_two_such_answers_of_one_model_are_not_a_second_opinion(answerable, tmp_path, assessor, reviewer):
    infer = judged(answerable, {"control_assessor": [assessor] * 4, "independent_reviewer": [reviewer] * 4})
    row, = run(answerable, tmp_path, lambda request, **options: replace(
        infer(request, **options), served_model="one"))["results"]
    assert NO_FAILURE_FOUND not in {value for item in row["obligations"] for value in (
        item["disposition"], item["final_outcome"])}
    assert row["status"] == "cannot_verify" and not [gap for gap in row["gaps"] if SOME_WITHOUT_FAILURE in gap]


def test_a_failure_next_to_such_a_question_still_fails_the_row(answerable, tmp_path):
    row = assessed(answerable, tmp_path, ["satisfied"] + ["not_satisfied"] * 3, [NA] + ["not_satisfied"] * 3)
    assert row["status"] == "not_satisfied"


def test_without_a_reviewer_the_question_stays_open(case, tmp_path):  # noqa: F811
    assert assessed(case, tmp_path, [NA] * 4, independent=False)["status"] == "cannot_verify"


@pytest.mark.parametrize("change", [
    {"supporting": []}, {"assumptions": ["the caller removes entries only"]}, {"evidence_requests": ["the caller"]}])
def test_an_answer_without_an_established_reason_is_not_accepted(case, tmp_path, change):  # noqa: F811
    row = assessed(case, tmp_path, [NA] * 4, change=lambda item: item.update(change))
    assert row["status"] == "cannot_verify"
    assert all(item["gaps"] for item in row["obligations"])


@pytest.mark.parametrize(("others", "status"), [("satisfied", "cannot_verify"), ("not_satisfied", "not_satisfied")])
def test_a_question_that_does_not_apply_neither_completes_a_pass_nor_hides_a_failure(
        answerable, tmp_path, others, status):
    row = assessed(answerable, tmp_path, [NA, others, others, others])
    assert row["status"] == status
    assert Counter(item["final_outcome"] for item in row["obligations"]) == {NA: 1, others: 3}
    assert any(SOME_NOT_APPLICABLE in gap for gap in row["gaps"]) is (others == "satisfied")


def test_the_index_counts_such_a_row_apart_from_the_rows_nobody_assessed(tmp_path):
    fixture = _fixture(tmp_path)
    record = _record(*_references(fixture))
    record.update(control_status=NA, coverage_completeness=NA, observations=[])
    _publish(fixture, [record, _record(*_references(fixture), row_id="owasp:assessed")])
    result = project_and_assemble(fixture)
    assert result.derived.counts["questions_do_not_apply"] == 1
    assert not [gap for gap in result.derived.gaps if "coverage-only" in gap]
    assert len(result.derived.entities) == 1


def test_a_failure_that_the_assessor_said_does_not_apply_still_reaches_the_leads(tmp_path):
    fixture = _fixture(tmp_path)
    record, _, _ = disputed_record(fixture)
    dispute = {"assessor": NA, "independent_reviewer": "not_satisfied", "reason": "assessor_not_applicable"}
    record["obligations"][0]["outcome"] = NA
    record["observations"][0]["dispute"] = dispute
    record["disagreements"][0]["worker"] = NA
    _publish(fixture, [record])
    [lead] = [lead for lead in project_and_assemble(fixture).collection.leads if lead.family == "owasp_control"]
    assert lead.message.startswith("Disputed, the assessor said the question does not apply")
    assert lead.control_assessment["dispute"] == dispute
