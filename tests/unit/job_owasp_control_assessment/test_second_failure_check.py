"""What the assessor fails is verified only when a second verifier on another model confirms it, asked without any answer."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path

import pytest

from appsec_review.config.loader import load_config
from appsec_review.config.owasp import parse_settings
from appsec_review.indexing.products import _control_assessment
from appsec_review.inference import ModelResult
from appsec_review.owasp_workbench import failure_check
from appsec_review.owasp_workbench.engine import agreed_failures
from appsec_review.owasp_workbench.failures import own_record
from tests.unit.job_owasp_control_assessment.test_audit_assessment import PROFILE, REVIEWER
from tests.unit.job_owasp_control_assessment.test_disputed_leads import judged
from tests.unit.job_owasp_control_assessment.support import ScriptedAssessment, execute
from tests.unit.job_owasp_control_assessment.test_repeats import one_store_in_two_components
from tests.unit.job_owasp_control_assessment.test_reviewer_independence import answer, case, run  # noqa: F401

JOB = "job_owasp_control_assessment"
CHECKER = {**PROFILE, "model": "claude-checker"}
FAILED = ["not_satisfied"] * 4


def asked(request):
    return [item["obligation_id"] for package in request.task_input["packages"] for item in package["proof_obligations"]]


def checked(case, tmp_path, third=None, *, assessor=FAILED, reviewer=FAILED, **changes):  # noqa: F811
    """The batch result and the requests that the second verifier got."""
    calls = []
    first_two = judged(case, {"control_assessor": assessor, "independent_reviewer": reviewer})
    second = third if callable(third) else judged(case, {"independent_reviewer": third or FAILED})

    def infer(request, **options):
        if request.model != CHECKER["model"]:
            return first_two(request, **options)
        calls.append(request)
        return second(request, **options)

    return run(case, tmp_path, infer, **{"failure_profile": CHECKER, **changes}), calls


def supported(case):  # noqa: F811
    return [item["obligation_id"] for item in case[1]["proof_obligations"] if item["supported"]]


def test_a_failure_that_all_agree_on_stays_verified_and_says_who_answered(case, tmp_path):  # noqa: F811
    result, calls = checked(case, tmp_path)
    row, = result["results"]
    assert row["verification_status"] == "independently_assessed" and len(agreed_failures(row)) == 4
    record = row["obligations"][0][failure_check.NAME]
    assert (record["outcome"], record["configured_model"], record["answered_by"]) == (
        "not_satisfied", CHECKER["model"], [CHECKER["model"]])
    assert record["contradictory"] and not record["gaps"]
    # Three answers were paid for and all are counted.
    assert result["metrics"]["model_calls"] == len(calls) + sum(
        len(result[role]["attempts"]) for role in ("worker", "independent_review"))
    assert calls


def test_the_second_verifier_gets_the_question_and_no_answer(case, tmp_path):  # noqa: F811
    reviewed = []
    reviewer = judged(case, {"control_assessor": FAILED, "independent_reviewer": FAILED})

    def first_two(request, **options):
        reviewed.append(request)
        return reviewer(request, **options)

    run(case, tmp_path / "first", first_two)
    _, calls = checked(case, tmp_path)
    reviewed = [request for request in reviewed if request.role == "independent_reviewer"]
    # The questions that the reviewer was asked, in a conversation of its own.
    questions, first = ({item["obligation_id"]: (item["subject"], item["evidence_ids"]) for request in requests
                         for package in request.task_input["packages"] for item in package["proof_obligations"]
                         if item["supported"]} for requests in (calls, reviewed))
    assert questions == first and len(questions) == 4
    assert not {request.cell_id for request in calls} & {request.cell_id for request in reviewed}
    assert not any(request.transcript for request in calls)
    sent = json.dumps([request.task_input for request in calls], default=str)
    assert not [name for name in (REVIEWER["model"], CHECKER["model"], "answered_by") if name in sent]


@pytest.mark.parametrize(("verdict", "disposition", "gap"), [
    ("satisfied", "dissent", failure_check.DISAGREE), ("not_applicable", "dissent", failure_check.DISAGREE),
    ("cannot_verify", "unresolved", failure_check.DISAGREE)])
def test_a_failure_that_the_second_verifier_does_not_confirm_is_kept_but_not_verified(
        case, tmp_path, verdict, disposition, gap):  # noqa: F811
    row, = checked(case, tmp_path, [verdict] + FAILED[1:])[0]["results"]
    first, *others = [item for item in row["obligations"] if item["obligation"]["supported"]]
    assert first["disposition"] == disposition and first not in agreed_failures(row) and len(agreed_failures(row)) == 3
    assert any(text.startswith(gap) for text in row["gaps"])
    assert {item["disposition"] for item in others} == {"independently_assessed"}
    lead = next(item for item in row["observations"] if item["obligation_id"] == first["obligation"]["obligation_id"])
    assert lead["state"] == "awaiting_independent_verification"
    if disposition == "dissent":
        both, = row["disagreements"]
        assert (both["reviewer"], both["second_verifier"]) == ("not_satisfied", verdict)
        assert both["reviewer_rationale"] and both["second_verifier_rationale"]


def test_what_limits_the_confirmation_of_the_second_verifier_is_in_the_finding(case, tmp_path):  # noqa: F811
    confirm = judged(case, {"independent_reviewer": FAILED})

    def limited(request, **options):
        turn = confirm(request, **options)
        for row in turn.proposal["results"]:
            for item in row["obligations"]:
                item["limitations"] = ["Seen only for the way over the network."]
        return turn

    row, = checked(case, tmp_path, limited)[0]["results"]
    assert len(agreed_failures(row)) == 4 and "Seen only for the way over the network." in row["limitations"]
    finding = own_record({**row, "control_identity": "ASVS:5.0.0:V1.2.4"}, row["obligations"][:1])
    assert "Seen only for the way over the network." in finding["limitations"]


def test_every_failure_of_the_assessor_is_asked_again_and_nothing_else(case, tmp_path):  # noqa: F811
    mixed = ["not_satisfied", "satisfied", "not_applicable", "not_satisfied"]
    _, calls = checked(case, tmp_path, assessor=mixed, reviewer=["satisfied", "not_satisfied", "cannot_verify", "not_satisfied"])
    assert sorted(name for request in calls for name in asked(request)) == sorted(
        (supported(case)[0], supported(case)[3]))
    for name, verdict in (("passed", "satisfied"), ("open", "cannot_verify")):
        assert not checked(case, tmp_path / name, assessor=[verdict] * 4, reviewer=[verdict] * 4)[1]


@pytest.mark.parametrize("reviewer", ["satisfied", "not_applicable", "cannot_verify"])
def test_a_failure_that_the_reviewer_leaves_open_is_verified_by_the_second_verifier_and_shows_the_dispute(
        case, tmp_path, reviewer):  # noqa: F811
    row, = checked(case, tmp_path, reviewer=[reviewer] + FAILED[1:])[0]["results"]
    first = row["obligations"][0]
    assert len(agreed_failures(row)) == 4 and row["verification_status"] == "independently_assessed"
    assert (first["final_outcome"], first["independent_assessment"]["outcome"]) == ("not_satisfied", reviewer)
    assert any(f"The reviewer says {reviewer}: " in text for text in row["limitations"])
    disputes = [item for item in row["disagreements"] if item["settled"]]
    assert len(disputes) == len(row["disagreements"]) == (reviewer != "cannot_verify")
    lead = next(item for item in row["observations"] if item["obligation_id"] == first["obligation"]["obligation_id"])
    assert lead["state"] == "provisional_independently_assessed" and "dispute" not in lead


@pytest.mark.parametrize(("reviewer", "third", "disposition"), [
    ("satisfied", "satisfied", "dissent"), ("cannot_verify", "cannot_verify", "unresolved"),
    ("cannot_verify", "not_applicable", "dissent"), ("satisfied", "cannot_verify", "dissent")])
def test_a_failure_that_only_the_assessor_claims_is_open_but_not_lost(
        case, tmp_path, reviewer, third, disposition):  # noqa: F811
    row, = checked(case, tmp_path, [third] * 4, reviewer=[reviewer] * 4)[0]["results"]
    first = row["obligations"][0]
    assert (row["status"], row["verification_status"]) == ("cannot_verify", disposition)
    assert (first["outcome"], first["final_outcome"], first["disposition"]) == (
        "not_satisfied", "cannot_verify", disposition)
    assert any(gap == f"{failure_check.CLAIMED}: the reviewer says {reviewer}, the second verifier says {third}"
               for gap in row["gaps"])
    lead, *others = row["observations"]
    assert len(others) == 3 and row["lead_eligible"]
    assert (lead["state"], lead["dispute"]) == ("assessor_only", {
        "assessor": "not_satisfied", "independent_reviewer": reviewer, "reason": "assessor_only"})
    assert (lead["mechanism"], lead["evidence"]) == (first["rationale"], first["contradictory"])


def test_a_refused_review_does_not_keep_the_failure_from_the_second_verifier(case, tmp_path):  # noqa: F811
    first_two = judged(case, {"control_assessor": FAILED, "independent_reviewer": FAILED})

    def refused(request, **options):
        if request.model == CHECKER["model"] or request.role == "control_assessor":
            return first_two(request, **options)
        raise TimeoutError("the model did not answer")

    for name, profile, count in (("with", CHECKER, 4), ("without", None, 0)):
        row, = run(case, tmp_path / name, refused, failure_profile=profile)["results"]
        assert len(agreed_failures(row)) == count


def test_no_answer_of_the_second_verifier_leaves_the_failure_unverified(case, tmp_path):  # noqa: F811
    def unavailable(request, **_):
        raise TimeoutError("the model did not answer")

    result, _ = checked(case, tmp_path, unavailable)
    row, = result["results"]
    assert not agreed_failures(row) and result["terminal_state"] == "succeeded"
    assert {item["disposition"] for item in row["obligations"] if item["obligation"]["supported"]} == {"unresolved"}
    assert any(gap.startswith(failure_check.MISSING) for gap in row["gaps"])


def test_a_confirmation_whose_citation_does_not_resolve_does_not_count(case, tmp_path):  # noqa: F811
    def uncited(request, **_):
        turn = answer(request).proposal
        for row in turn["results"]:
            for item in row["obligations"]:
                item["contradictory"], item["supporting"] = [], item["contradictory"]
        return ModelResult(turn, served_model=request.model)

    row, = checked(case, tmp_path, uncited)[0]["results"]
    assert not agreed_failures(row)
    assert any(gap.startswith(failure_check.DISAGREE) for gap in row["gaps"])


@pytest.mark.parametrize(("served", "counts"), [
    ("claude-older", True), ("gpt-other", False), ("gemini-assessor", False), ("gemini-other", False), ("grok-other", True)])
def test_a_stand_in_counts_only_when_it_is_no_earlier_model_and_not_from_an_earlier_models_maker(served, counts):
    first = {"gaps": []}
    third = {"outcome": "not_satisfied", "rationale": "The input reaches the query.", "gaps": []}
    disposition = failure_check.settle(first, {"outcome": "not_satisfied"}, third, configured="claude-checker",
                                       completion="succeeded", written=[
        {"asked": ["gemini-assessor"], "served": []}, {"asked": ["gpt-reviewer"], "served": []},
        {"asked": ["claude-checker"], "served": [served]}])
    assert (disposition == "independently_assessed") is counts
    assert first[failure_check.NAME]["answered_by"] == [served]
    assert counts or first["gaps"][0].startswith(failure_check.MISSING)


@pytest.mark.parametrize(("reviewer", "served", "agrees", "confirmed"), [
    ("gemini-other", "claude-checker", True, True),     # a stand-in of the assessor's maker never settles it alone
    ("gemini-other", "gemini-checker", True, False),
    ("claude-reviewer", "gpt-checker", True, True),
    ("gpt-reviewer", "gemini-checker", False, False),   # two models of one maker are not two opinions
    ("gpt-reviewer", "claude-checker", False, True)])
def test_a_failure_needs_the_models_of_two_makers(reviewer, served, agrees, confirmed):
    first = {"gaps": []}
    second = {"outcome": "not_satisfied" if agrees else "cannot_verify", "rationale": "The caller is not shown."}
    third = {"outcome": "not_satisfied", "rationale": "The input reaches the query.", "gaps": []}
    disposition = failure_check.settle(
        first, second, third, configured=served if agrees is False else "claude-checker", completion="succeeded",
        written=[{"asked": ["gemini-assessor"]}, {"asked": [reviewer]}, {"asked": [served]}], agrees=agrees)
    assert (disposition == "independently_assessed", failure_check.stands(first)) == (confirmed, confirmed)
    assert confirmed or first["gaps"][0].startswith(failure_check.CLAIMED_BY_MAKER if agrees else failure_check.CLAIMED)


@pytest.mark.parametrize(("reviewer", "stands", "gap"), [
    ("gemini-other", False, f"{failure_check.CLAIMED_BY_MAKER}: the reviewer failed it too, but on a model of the same maker, "
                            "the second verifier says satisfied"),
    ("gpt-reviewer", True, failure_check.DISAGREE)])
def test_two_failures_of_one_maker_against_a_pass_are_a_claim_and_no_result(reviewer, stands, gap):
    first = {"gaps": []}
    failed = {"outcome": "not_satisfied", "rationale": "The input reaches the query."}
    disposition = failure_check.settle(
        first, failed, {"outcome": "satisfied", "rationale": "The text is bound.", "gaps": []},
        configured="claude-checker", completion="succeeded", agrees=True,
        written=[{"asked": ["gemini-assessor"]}, {"asked": [reviewer]}, {"asked": ["claude-checker"]}])
    assert (disposition, failure_check.stands(first)) == ("dissent", stands)
    assert first["gaps"][0].startswith(gap)


@pytest.mark.parametrize("assessor", [None, {}, {"asked": [], "served": []}, {"asked": ["gemini-assessor"]}])
@pytest.mark.parametrize("agrees", [True, False])
def test_a_failure_of_an_unknown_assessor_is_confirmed_by_nobody(assessor, agrees):
    first = {"gaps": []}
    second = {"outcome": "not_satisfied" if agrees else "cannot_verify", "rationale": "The caller is not shown."}
    disposition = failure_check.settle(
        first, second, {"outcome": "not_satisfied", "rationale": "The input reaches the query.", "gaps": []},
        configured="claude-checker", completion="succeeded", agrees=agrees,
        written=[assessor, {"asked": ["gpt-reviewer"]}, {"asked": ["claude-checker"]}])
    known = bool((assessor or {}).get("asked"))
    assert ((disposition == "independently_assessed"), failure_check.stands(first)) == (known, known)
    if agrees and not known:
        assert first["gaps"][0].startswith(
            f"{failure_check.CLAIMED}: the reviewer failed it too, but the maker of the assessor's model is not known, ")


@pytest.mark.parametrize("reviewer", [None, {"asked": [], "served": []}])
def test_a_reviewer_of_an_unknown_maker_is_not_called_one_of_the_same_maker(reviewer):
    first = {"gaps": []}
    failed = {"outcome": "not_satisfied", "rationale": "The input reaches the query.", "gaps": []}
    assert failure_check.settle(
        first, failed, failed, configured="claude-checker", completion="succeeded",
        written=[{"asked": ["gemini-assessor"]}, reviewer, {"asked": ["claude-checker"]}]) == "independently_assessed"
    assert "failed it too, but the maker of the reviewer's model is not known" in first["limitations"][0]


def test_a_failure_of_one_maker_is_an_open_answer_and_a_named_lead(case, tmp_path):  # noqa: F811
    changed = {"worker_profile": {**PROFILE, "model": "gemini-assessor"}, "reviewer_profile": {**REVIEWER, "model": "gemini-other"}}
    row, = checked(case, tmp_path, ["satisfied"] * 4, **changed)[0]["results"]
    assert not agreed_failures(row) and {item["final_outcome"] for item in row["obligations"]
                                         if item["obligation"]["supported"]} == {"cannot_verify"}
    assert any(gap.startswith(failure_check.CLAIMED_BY_MAKER) for gap in row["gaps"]) and row["lead_eligible"]


def test_without_the_setting_nothing_changes(case, tmp_path):  # noqa: F811
    result, calls = checked(case, tmp_path, failure_profile=None)
    row, = result["results"]
    assert not calls and failure_check.NAME not in result and len(agreed_failures(row)) == 4
    assert all(failure_check.NAME not in item for item in row["obligations"])


def test_a_new_second_verifier_reuses_the_earlier_answers(case, tmp_path):  # noqa: F811
    from dataclasses import replace
    settings = replace(case[2], failure_verifier_profile="checker")
    checked(case, tmp_path, failure_profile=None)
    calls = []

    def infer(request, **options):
        calls.append(request.model)
        return judged(case, {"independent_reviewer": FAILED})(request, **options)

    again = run(case, tmp_path, infer, settings=settings, failure_profile=CHECKER)
    assert set(calls) == {CHECKER["model"]} and len(agreed_failures(again["results"][0])) == 4


def test_the_job_asks_the_second_verifier_and_shares_its_answer_between_components(tmp_path, raw):
    fixture = one_store_in_two_components(tmp_path)
    transport = ScriptedAssessment()
    outputs = execute(fixture, transport, changes={"failure_verifier_profile": "checker", "models": {
        "checker": {**raw["models"]["reviewer"], "model": "gpt-checker"}}})
    rows = {row["component_id"]: row for row in outputs["join.deterministic_join"]["joined"]["results"]
            if row["control_identity"] == "ASVS:5.0.0:V1.2.4"}
    first, second = rows["component:0003"], rows["component:0004"]
    assert any(call.model == "gpt-checker" for call in transport.calls)
    for row in (first, second):
        failure, = agreed_failures(row)
        assert failure[failure_check.NAME]["answered_by"] == ["gpt-checker"]
        # What later prompts are given never names a model.
        assert "gpt-checker" not in json.dumps(_control_assessment(row, {}, {}, None)["obligations"])


@pytest.fixture(scope="module")
def raw():
    root = Path(__file__).resolve().parents[3]
    return json.loads(load_config(root / "appsec-review.toml").resolved_json)["jobs"][JOB]["settings"]


def test_the_neon_profiles_ask_a_model_of_another_maker():
    root = Path(__file__).resolve().parents[3]
    for name in ("copilot-prod-neon", "copilot-prod-neon-no-build"):
        loaded = json.loads(load_config(root / "appsec-review.toml", profile=name,
                                        no_build=name.endswith("no-build")).resolved_json)["jobs"][JOB]["settings"]
        checker = loaded["models"][parse_settings(loaded).failure_verifier_profile]
        assert (checker["model"], checker["reasoning"]) == ("claude-opus-5.6", "high")


def test_the_setting_is_off_as_shipped_and_refuses_a_model_that_already_answers(raw):
    assert parse_settings(raw).failure_verifier_profile == "" and "failure_verifier_profile" not in raw
    changed = {**deepcopy(raw), "failure_verifier_profile": "checker"}
    with pytest.raises(ValueError, match="name a configured models profile"):
        parse_settings(changed)
    changed["models"]["checker"] = {**raw["model"], "model": "another-model"}
    assert parse_settings(changed).failure_verifier_profile == "checker"
    for taken in (raw["model"], raw["models"][raw["reviewer_profile"]], {**raw["model"], "model": "claude-other"}):
        changed["models"]["checker"] = dict(taken)
        with pytest.raises(ValueError, match="another model than the assessor and the reviewer"):
            parse_settings(changed)
