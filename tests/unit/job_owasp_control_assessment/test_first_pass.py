"""A cheaper model may set questions aside; it never answers one, and every doubt goes to the assessor."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
import errno
import json
from pathlib import Path

import pytest

from appsec_review.config.loader import load_config
from appsec_review.config.operational import operational_changes
from appsec_review.config.owasp import parse_settings
from appsec_review.inference import ModelResult
from appsec_review.inference.errors import CopilotRoutingError, ProviderError, process_limit_error
from appsec_review.owasp_workbench import first_pass
from tests.unit.job_owasp_control_assessment.support import ScriptedAssessment, accepted_fixture, execute
from tests.unit.job_owasp_control_assessment.test_disputed_leads import judged
from tests.unit.job_owasp_control_assessment.test_reviewer_independence import case, run
from tests.unit.job_owasp_control_assessment.test_review_share_and_rounds import body

JOB = "job_owasp_control_assessment"
QUICK = {"enabled": True, "provider": "claude-cli", "model": "quick", "reasoning": "low", "max_input_tokens": 100000,
         "max_output_tokens": 8000, "timeout_seconds": 30, "retries": 1}


def said(request, answers):
    return ModelResult({"schema": first_pass.SCHEMA, "answers": [
        {"id": question["id"], "applies": answer, "reason": f"because of {question['subject']['name']}"}
        for question, answer in zip(request.task_input["questions"], answers, strict=True)]})


def assess(case, tmp_path, quick, **changes):  # noqa: F811
    """The run with ``quick`` as the first pass; also the requests of both models."""
    calls = {"first": [], "assessor": []}
    script = judged(case, {"control_assessor": ["satisfied"] * 4, "independent_reviewer": ["satisfied"] * 4})

    def infer(request, **options):
        if request.role == first_pass.ROLE:
            calls["first"].append(request)
            return quick(request)
        calls["assessor"].append(request)
        return script(request, **options)

    result = run(case, tmp_path, infer, first_pass_profile={**QUICK, **changes})
    return result, calls


def asked(calls):
    return {item["obligation_id"] for request in calls["assessor"] for package in request.task_input["packages"]
            for item in package["proof_obligations"] if item.get("supported")}


def supported(case):  # noqa: F811
    return [item["obligation_id"] for item in case[1]["proof_obligations"] if item["supported"]]


def test_only_a_plain_no_is_set_aside_and_it_is_never_an_answer(case, tmp_path):  # noqa: F811
    result, calls = assess(case, tmp_path, lambda request: said(request, ["yes", "no", "unsure", "maybe"]))
    request, = calls["first"]
    assert request.model == "quick" and len(request.task_input["controls"]) == 1
    assert "cursor.execute" in json.dumps(request.task_input["evidence"])
    left = set(supported(case)) - asked(calls)
    assert len(left) == 1 and result["metrics"]["set_aside_by_first_pass"] == 1
    row, = result["results"]
    item, = [item for item in row["obligations"] if item["obligation"]["obligation_id"] in left]
    assert item["final_outcome"] == "cannot_verify" and item["obligation"]["not_asked"]["why"] == first_pass.WHY
    assert item["obligation"]["not_asked"]["reason"].startswith("because of query call")
    # The other three questions are satisfied, and the row still is not.
    assert (row["status"], row["coverage_completeness"]) == ("cannot_verify", "partial")
    assert any(first_pass.SET_ASIDE in gap for gap in row["gaps"])


def test_a_batch_without_a_question_left_succeeds_unassessed(case, tmp_path):  # noqa: F811
    result, calls = assess(case, tmp_path, lambda request: said(request, ["no"] * 4))
    assert not calls["assessor"] and result["terminal_state"] == "succeeded"
    row, = result["results"]
    assert (row["status"], row["worker_attempt_count"]) == ("cannot_verify", 0)
    assert result["worker"]["guidance"]["bundle_sha256"] == calls["first"][0].guidance_bundle_sha256
    again = run(case, tmp_path, None, first_pass_profile=QUICK, worker_result=result["worker"])
    assert again["results"] == result["results"]


def unusable(request):
    raise TimeoutError("no answer")


@pytest.mark.parametrize("quick", [
    unusable,
    lambda request: ModelResult({"schema": first_pass.SCHEMA, "answers": "no"}),
    lambda request: ModelResult({"schema": first_pass.SCHEMA, "answers": [
        {"id": "q1", "applies": "no", "reason": "a"}, {"id": "q1", "applies": "yes", "reason": "b"},
        {"id": "q2", "applies": "no", "reason": " "}, {"id": "q9", "applies": "no", "reason": "c"}]}),
], ids=["failed", "malformed", "unclear"])
def test_everything_that_is_not_clearly_answered_is_asked(case, tmp_path, quick):  # noqa: F811
    result, calls = assess(case, tmp_path, quick)
    assert asked(calls) == set(supported(case)) and result["metrics"]["set_aside_by_first_pass"] == 0
    assert result["worker"]["first_pass"]["failed_calls"] == (len(calls["first"]) == 2)


def _caused_by_machine(error):
    error.__cause__ = OSError(errno.EMFILE, "Too many open files")
    return error


@pytest.mark.parametrize("error, contained", [
    (ProviderError("upstream", code="upstream_error"), True), (CopilotRoutingError("served_model_mismatch"), True),
    (process_limit_error(), False), (_caused_by_machine(TimeoutError("no worker")), False),
    (_caused_by_machine(CopilotRoutingError("invalid_model_identity")), False),
], ids=["provider", "routing", "process-limit", "timeout-of-the-machine", "routing-with-a-cause"])
def test_only_a_failure_of_its_own_call_leaves_the_questions_to_the_assessor(case, tmp_path, error, contained):  # noqa: F811
    def quick(_request):
        raise error

    if contained:
        assert asked(assess(case, tmp_path, quick)[1]) == set(supported(case))
    else:
        with pytest.raises(type(error)):
            assess(case, tmp_path, quick)


def test_a_function_without_its_complete_source_goes_straight_to_the_assessor(case, tmp_path):  # noqa: F811
    package = deepcopy(case[1])
    for item in package["evidence_references"]:
        item["truncated"] = True
    result, calls = assess((case[0], package, case[2]), tmp_path, lambda request: said(request, ["no"] * 4))
    assert not calls["first"] and asked(calls) == set(supported(case))
    assert result["worker"]["first_pass"]["questions_without_complete_source"] == 4


def test_the_questions_are_split_by_the_profiles_limits(case, tmp_path):  # noqa: F811
    result, calls = assess(case, tmp_path, lambda request: said(request, ["no"] * len(request.task_input["questions"])),
                           max_output_tokens=2 * first_pass.ANSWER_TOKENS)
    assert [len(request.task_input["questions"]) for request in calls["first"]] == [2, 2]
    assert result["metrics"]["set_aside_by_first_pass"] == 4


def test_the_assessors_requests_do_not_depend_on_a_first_pass_that_sets_nothing_aside(case, tmp_path):  # noqa: F811
    _, calls = assess(case, tmp_path / "with", lambda request: said(request, ["yes"] * 4))
    without = {"assessor": []}
    script = judged(case, {"control_assessor": ["satisfied"] * 4, "independent_reviewer": ["satisfied"] * 4})
    run(case, tmp_path / "without", lambda request, **options: (
        without["assessor"].append(request), script(request, **options))[1])
    assert sorted(map(body, calls["assessor"])) == sorted(map(body, without["assessor"]))


@pytest.fixture(scope="module")
def resolved():
    return json.loads(load_config(Path(__file__).resolve().parents[3] / "appsec-review.toml").resolved_json)


def test_it_is_off_as_shipped_and_can_be_switched_on_for_an_existing_run(resolved):
    raw = resolved["jobs"][JOB]["settings"]
    assert parse_settings(raw).first_pass_profile == "" and "quick" not in raw["models"]
    with pytest.raises(ValueError, match="first_pass_profile"):
        parse_settings({**raw, "first_pass_profile": "quick"})
    changed = deepcopy(resolved)
    settings = changed["jobs"][JOB]["settings"]
    settings["first_pass_profile"] = "quick"
    settings["models"]["quick"] = QUICK
    assert parse_settings(settings).first_pass_profile == "quick"
    old = deepcopy(resolved)
    del old["jobs"][JOB]["settings"]["first_pass_profile"]
    assert {item["path"][-1] for item in operational_changes(old, changed)} >= {"first_pass_profile", "enabled"}
    assert {item["category"] for item in operational_changes(old, changed)} == {"coverage"}


class FirstPassSaysNo(ScriptedAssessment):
    def __call__(self, request, **options):
        if request.role == first_pass.ROLE:
            return said(request, ["no"] * len(request.task_input["questions"]))
        return super().__call__(request, **options)


def test_the_job_publishes_how_many_questions_were_set_aside(tmp_path):
    fixture = accepted_fixture(tmp_path)
    transport = FirstPassSaysNo()
    outputs = execute(fixture, transport, changes={"first_pass_profile": "quick", "models": {"quick": QUICK}})
    published = json.loads((fixture.run_root / outputs["publication.publish_handoff"]["artifact"]["path"]).read_text(
        encoding="utf-8"))
    assert not transport.calls
    count = published["coverage"]["questions_set_aside_by_first_pass"]
    assert count > 0 and published["coverage"]["assessed_rows"] == 0
    assert sum(batch["set_aside_by_first_pass"] for batch in published["telemetry"]) == count
    assert not any(row["control_status"] == "satisfied"
                   for row in outputs["join.deterministic_join"]["joined"]["results"])
