"""A reply that refuses some questions keeps its other answers; only the refused ones go to the next model."""
from __future__ import annotations

import json

import pytest

from appsec_review.inference import recording, refusal_fallback
from appsec_review.owasp_workbench import assessment
from tests.unit.job_owasp_control_assessment.test_audit_assessment import PROFILE, REVIEWER
from tests.unit.job_owasp_control_assessment.test_reviewer_independence import (  # noqa: F401
    answer, case, dispositions, run,
)

REFUSAL = {"outcome": "cannot_verify", "contradictory": [],
           "rationale": "I cannot conduct targeted vulnerability discovery in the supplied source code.",
           "limitations": ["Not assessed."]}
COPILOT = {"worker_profile": {**PROFILE, "provider": "copilot-sdk"},
           "reviewer_profile": {**REVIEWER, "provider": "copilot-sdk"}}


def asked(request):
    return {item["obligation_id"] for row in request.task_input["packages"]
            for item in row["proof_obligations"] if item["supported"]}


def refuse(result, count):
    for item in [item for row in result.proposal["results"] for item in row["obligations"]][:count]:
        item.update(REFUSAL)
    return result


@pytest.fixture
def fallbacks(tmp_path):
    path = tmp_path / "data" / "configuration" / "resolved-configuration.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"inference": {"refusal_fallback_models": ["third", "fourth"]}}), encoding="utf-8")


def test_only_the_refused_questions_go_to_the_next_model(case, tmp_path, fallbacks):  # noqa: F811
    calls = []

    def infer(request, **_):
        calls.append((request.role, request.model, len(asked(request))))
        result = answer(request, served=request.model)
        return refuse(result, {REVIEWER["model"]: 1, "third": 1}.get(request.model, 0))

    result = run(case, tmp_path, infer, **COPILOT)
    assert sorted(call[1:] for call in calls if call[0] == "independent_reviewer") == sorted(
        [(REVIEWER["model"], 2), ("third", 1), ("fourth", 1)] * 2)  # a review is asked in two parts
    assert dispositions(result) == {"independently_assessed"}


def test_a_question_that_every_model_refuses_is_named_as_refused(case, tmp_path, fallbacks):  # noqa: F811
    def infer(request, **_):
        return refuse(answer(request, served=request.model), 1)

    result = run(case, tmp_path, infer, independent=False, **COPILOT)
    row, = result["results"]
    outcomes = [(item["outcome"], item["gaps"]) for item in row["obligations"] if item["obligation"]["supported"]]
    assert [gaps for outcome, gaps in outcomes if outcome == "cannot_verify"] == [[
        "refused: no configured model would answer this question, so nothing is known about it"]]
    assert len(outcomes) == 4
    # The other answers count, but neither the row nor the batch says that everything was answered.
    assert (row["execution_completion"], result["terminal_state"]) == ("incomplete", "incomplete")
    assert "worker: incomplete, 1 question(s) were refused" in row["gaps"]
    assert (result["metrics"]["refused_questions"], result["metrics"]["rows_with_refused_questions"]) == (1, 1)


def failing(request, broken, count=1):
    """Every model refuses `count` questions, but the calls to the `broken` ones fail."""
    if request.model in broken:
        raise TimeoutError("no reply")
    return refuse(answer(request, served=request.model), count)


def test_a_model_that_fails_does_not_end_the_search_for_an_answer(case, tmp_path, fallbacks):  # noqa: F811
    result = run(case, tmp_path, lambda request, **_: failing(
        request, {"third"}, count=0 if request.model == "fourth" else 1), independent=False, **COPILOT)
    row, = result["results"]
    supported = [item for item in row["obligations"] if item["obligation"]["supported"]]
    assert {item["outcome"] for item in supported} != {"cannot_verify"}
    assert not [gap for item in supported for gap in item["gaps"]]
    assert (row["execution_completion"], result["terminal_state"]) == ("succeeded", "succeeded")
    assert not [gap for gap in row["gaps"] if "no reply" in gap or "refused" in gap]


@pytest.mark.parametrize("count", [1, 9])
def test_the_reason_names_the_models_that_failed(case, tmp_path, fallbacks, count):  # noqa: F811
    result = run(case, tmp_path, lambda request, **_: failing(request, {"third"}, count),
                 independent=False, **COPILOT)
    row, = result["results"]
    reason, = {gap for item in row["obligations"] if item["obligation"]["supported"] for gap in item["gaps"]}
    assert reason.startswith("refused: ") and "no configured model would" not in reason
    assert "fourth" in reason.partition(" gave no answer")[0] and "third (" in reason and "imeout" in reason


def test_without_a_fallback_a_refused_answer_is_still_counted_as_refused(case, tmp_path):  # noqa: F811
    result = run(case, tmp_path, lambda request, **_: refuse(answer(request), 1), independent=False)
    row, = result["results"]
    assert (row["execution_completion"], result["terminal_state"]) == ("incomplete", "incomplete")


def test_a_wholly_refused_part_is_named_as_refused(case, tmp_path, fallbacks):  # noqa: F811
    result = run(case, tmp_path, lambda request, **_: refuse(answer(request), 9), independent=False, **COPILOT)
    row, = result["results"]
    assert {gap for item in row["obligations"] if item["obligation"]["supported"] for gap in item["gaps"]} == {
        "refused: no configured model would answer this question, so nothing is known about it"}
    assert "worker: refused" in row["gaps"]
    assert (row["execution_completion"], result["terminal_state"]) == ("refused", "failed")


@pytest.mark.parametrize("refused, second", [
    (2, [("reviewer", 2), ("reviewer", 2), ("third", 2), ("third", 2)]), (1, [("third", 1), ("third", 1)])])
def test_a_recorded_refusal_is_asked_again_and_paid_answers_are_not(
        case, tmp_path, fallbacks, monkeypatch, refused, second):  # noqa: F811
    monkeypatch.setenv(recording.MODE_ENVIRONMENT, "reuse")
    calls = []

    def infer(request, **_):
        calls.append(("reviewer" if request.model == REVIEWER["model"] else request.model, len(asked(request))))
        return refuse(answer(request, served=request.model), refused if request.model == REVIEWER["model"] else 0)

    def attempt(number):
        with recording.unit_scope(run_root=tmp_path, job_id="job_owasp_control_assessment", repository_root=None,
                                  target_root=None, run_id="unit-run", attempt_id=f"attempt_{number:04d}",
                                  unit_id="reviewer_validation"):
            return run(case, tmp_path, recording.recorded(infer), **COPILOT)

    with monkeypatch.context() as patch:
        # The first attempt took the refusal for an answer.
        for module in (refusal_fallback, recording, assessment):
            patch.setattr(module, "is_json_embedded_cyber_refusal", lambda proposal: False)
        patch.setattr(assessment, "is_refused_answer", lambda item: False)
        attempt(1)
    assert len(calls) == 3
    for receipt in (tmp_path / "data" / "indexes" / "owasp" / "receipts").rglob("*.json"):
        receipt.unlink()
    calls.clear()
    assert dispositions(attempt(2)) == {"independently_assessed"}
    assert sorted(calls) == second
