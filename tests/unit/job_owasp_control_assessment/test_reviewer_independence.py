"""An answer counts as independently assessed only when another model reviewed it."""
from __future__ import annotations

from dataclasses import replace
import json

import pytest

from appsec_review.inference import ModelResult, ProviderError
from appsec_review.owasp_workbench import assessment
from appsec_review.owasp_workbench.batching import estimate_tokens
from tests.unit.job_owasp_control_assessment.test_audit_assessment import (
    BATCH, PROFILE, REVIEWER, ROOT, assessment_package, unknown_turn,
)

SOURCE = "\n\n".join(f"def lookup_{n}(cursor, name):\n    return cursor.execute('SELECT id FROM t WHERE n = ' + name)"
                     for n in range(4)) + "\n"


def answer(request, *, served=None, outcome="not_satisfied"):
    turn = unknown_turn(request)
    given = request.task_input["evidence"]
    for row, package in zip(turn["results"], request.task_input["packages"], strict=True):
        held = {item["obligation_id"]: item["evidence_ids"] for item in package["proof_obligations"]}
        for item in row["obligations"]:
            item.update(outcome=outcome, evidence_requests=[],
                        contradictory=[given[held[item["obligation_id"]][0]]["reference"]])
    return ModelResult(turn, served_model=served)


@pytest.fixture
def case(accepted, settings):
    boundary = accepted({"app.py": SOURCE})
    return four_questions(boundary, boundary.files, settings)


def four_questions(boundary, files, settings):
    from appsec_review.owasp_workbench.evidence import component_evidence
    from tests.unit.job_owasp_control_assessment.test_subject_acceptance import PROCEDURES, instantiate, package_for

    items, _ = component_evidence(boundary.resolver, "api", files, settings)
    package = assessment_package(items[0])
    rule = PROCEDURES[0]
    row = {"row_id": "row", "control_identity": f"{rule.family}:{rule.version}:{rule.control}", "component_id": "api", "run_id": "unit-run",
           "target_id": items[0]["reference"]["target_snapshot"], "evidence_mode": "static_source"}
    package["evidence_references"] = items
    package["proof_obligations"] = instantiate(package_for(items[0])["control"], row, items, max_subjects=8)
    assert sum(bool(item["supported"]) for item in package["proof_obligations"]) == 4
    return boundary, package, settings


def run(case, tmp_path, infer, **changes):
    boundary, package, limits = case
    return assessment.run_batch(**{
        "repository_root": ROOT, "run_root": tmp_path, "batch": BATCH, "packages": [package], "settings": limits,
        "worker_profile": PROFILE, "reviewer_profile": REVIEWER, "resolver": boundary.resolver, "infer": infer,
        **changes})


def dispositions(result):
    row, = result["results"]
    return {item["disposition"] for item in row["obligations"] if item["obligation"]["supported"]}


def test_an_answer_of_the_rescue_model_is_reviewed_by_the_assessors_model(case, tmp_path):
    reviewers = []

    def infer(request, **_):
        if request.role == "control_assessor" and request.model == PROFILE["model"]:
            raise TimeoutError("primary model unavailable")
        if request.role == "independent_reviewer":
            reviewers.append(request.model)
        return answer(request, served=request.model)

    result = run(case, tmp_path, infer)
    assert set(reviewers) == {PROFILE["model"]}
    assert dispositions(result) == {"independently_assessed"}


def test_the_same_served_model_on_both_sides_is_not_independent(case, tmp_path):
    result = run(case, tmp_path, lambda request, **_: answer(request, served="one-model"))
    row, = result["results"]
    assert dispositions(result) == {"unresolved"} and row["verification_status"] != "independently_assessed"
    assert [gap for gap in row["gaps"] if gap.startswith("review not independent")] == [
        f"review not independent (component api, control {case[1]['control']['id']}): "
        "one-model both answered and reviewed 4 obligation(s)"]


@pytest.mark.parametrize("fallbacks, expected", [
    (["inert", "inert-third"], "independently_assessed"), (["inert"], "unresolved")])
def test_a_refused_review_is_answered_by_the_writers_model_only_as_a_last_resort(
        case, tmp_path, fallbacks, expected):
    path = tmp_path / "data" / "configuration" / "resolved-configuration.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"inference": {"refusal_fallback_models": fallbacks}}), encoding="utf-8")
    reviewers = []

    def infer(request, **_):
        if request.model == REVIEWER["model"]:
            raise ProviderError("refused", code="content_filter")
        if request.role == "independent_reviewer":
            reviewers.append(request.model)
        return answer(request, served=request.model)

    result = run(case, tmp_path, infer, worker_profile={**PROFILE, "provider": "copilot-sdk"},
                 reviewer_profile={**REVIEWER, "provider": "copilot-sdk"})
    assert set(reviewers) == {fallbacks[-1]}
    assert dispositions(result) == {expected}


def test_an_oversized_review_is_split(case, tmp_path):
    first, sizes = [], []

    def infer(request, **_):
        if request.role == "control_assessor":
            return answer(request, served=request.model)
        count = sum(bool(item["supported"]) for row in request.task_input["packages"]
                    for item in row["proof_obligations"])
        sizes.append((count, estimate_tokens(request)))
        if count > 1 and not request.transcript:
            source = next(iter(request.task_input["evidence"].values()))
            reference = source["reference"]
            return ModelResult({"schema": assessment.TURN_SCHEMA, "action": "retrieve", "requests": [
                {key: reference[key] for key in ("source_identity", "locator")}] * 24})
        return answer(request, served=request.model)

    result = run(case, tmp_path, infer, reviewer_profile={**REVIEWER, "max_input_tokens": 14_900},
                 settings=replace(case[2], max_queries=48))
    assert {count for count, _ in sizes} == {1, 2}
    assert dispositions(result) == {"independently_assessed"}


def test_an_oversized_review_that_cannot_be_split_is_named(case, tmp_path):
    result = run(case, tmp_path, lambda request, **_: answer(request, served=request.model),
                 reviewer_profile={**REVIEWER, "max_input_tokens": 1})
    row, = result["results"]
    assert row["verification_status"] == "pending"
    assert any(gap.startswith(f"reviewer: input_budget (component api, control {case[1]['control']['id']}): "
                              "4 of 4 answered obligation(s) have no independent review: ")
               and "app.py:2" in gap for gap in row["gaps"])


def test_answers_lost_to_the_limit_name_component_control_and_count(case, tmp_path):
    result = run(case, tmp_path, lambda request, **_: answer(request), worker_profile={
        **PROFILE, "max_input_tokens": 1}, fallback_profile={**PROFILE, "max_input_tokens": 1}, independent=False)
    row, = result["results"]
    assert any(gap.startswith(f"worker: input_budget (component api, control {case[1]['control']['id']}): "
                              "4 of 4 supported obligation(s) have no answer: ") for gap in row["gaps"])
