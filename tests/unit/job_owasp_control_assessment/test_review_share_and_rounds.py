"""Which answers the independent reviewer sees, and how many rounds the assessor of the direct flow gets."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import fields, replace
import json
from pathlib import Path

import pytest

from appsec_review.config.loader import load_config
from appsec_review.config.operational import MaterialConfigurationChange, operational_changes
from appsec_review.config.owasp import parse_resolved_settings, parse_settings
from appsec_review.inference import ModelResult
from appsec_review.inference.response_contract import compile_request_response_contract
from appsec_review.inference.wire_codec import encode_request_for_wire
from appsec_review.owasp_workbench import assessment
from appsec_review.owasp_workbench.standards import digest
from tests.unit.job_owasp_control_assessment.test_audit_assessment import PROFILE, unknown_turn
from tests.unit.job_owasp_control_assessment.test_disputed_leads import judged
from tests.unit.job_owasp_control_assessment.test_reviewer_independence import answer, case, run

JOB = "job_owasp_control_assessment"
MIXED = ["cannot_verify", "satisfied", "not_satisfied", "cannot_verify"]


def body(request):
    return digest({item.name: getattr(request, item.name) for item in fields(request)})


def recorded(infer, calls):
    def call(request, **options):
        calls.append(request)
        return infer(request, **options)
    return call


def reviewed(calls):
    """Large reviews run in parallel parts, so the order of the calls says nothing."""
    return {item["obligation_id"] for request in calls if request.role == "independent_reviewer"
            for package in request.task_input["packages"] for item in package["proof_obligations"]
            if item.get("supported")}


def assess(case, tmp_path, verdicts, share):  # noqa: F811
    calls = []
    result = run(case, tmp_path, recorded(judged(
        case, {"control_assessor": verdicts, "independent_reviewer": ["not_satisfied"] * 4}), calls),
        settings=replace(case[2], cannot_verify_review_share=share))
    return result, calls


def test_verdicts_are_reviewed_and_the_answers_left_out_are_counted_and_stay_unverified(case, tmp_path):  # noqa: F811
    result, calls = assess(case, tmp_path, MIXED, 0.0)
    ids = [item["obligation_id"] for item in case[1]["proof_obligations"] if item["supported"]]
    assert reviewed(calls) == set(ids[1:3])
    assert result["metrics"]["unreviewed_cannot_verify"] == 2
    row, = result["results"]
    first = row["obligations"][0]
    assert (first["final_outcome"], first["disposition"]) == ("cannot_verify", "pending")
    assert first["independent_assessment"]["gaps"] == [assessment.NOT_SELECTED_FOR_REVIEW]
    assert [item["disposition"] for item in row["obligations"][1:3]] == ["dissent", "independently_assessed"]
    assert [gap for gap in row["gaps"] if "reviewer" in gap or "review" in gap.split()] == [
        f"reviewer: 2 obligation(s) that the assessor could not verify were {assessment.NOT_SELECTED_FOR_REVIEW}"]
    assert not any("did not return" in gap for gap in row["gaps"])


def test_a_batch_without_a_verdict_asks_no_reviewer(case, tmp_path):  # noqa: F811
    result, calls = assess(case, tmp_path, ["cannot_verify"] * 4, 0.0)
    assert {request.role for request in calls} == {"control_assessor"}
    row, = result["results"]
    assert (row["status"], row["verification_status"], row["reviewer_attempt_count"]) == ("cannot_verify", "pending", 0)
    assert result["terminal_state"] == "succeeded" and result["metrics"]["unreviewed_cannot_verify"] == 4
    assert not any(gap.startswith("reviewer: not_dispatched") for gap in row["gaps"])


def test_the_whole_share_reviews_all_with_the_package_unchanged(case, tmp_path):  # noqa: F811
    result, calls = assess(case, tmp_path, ["cannot_verify"] * 4, 1.0)
    verdicts = assess(case, tmp_path / "verdicts", ["satisfied"] * 4, 0.0)[1]
    sent = [sorted(body(request) for request in given if request.role == "independent_reviewer")
            for given in (calls, verdicts)]
    assert sent[0] == sent[1] != []
    assert result["metrics"]["unreviewed_cannot_verify"] == 0


def test_the_sample_is_the_same_in_every_order_and_grows_with_the_share():
    packages = [{"row_id": f"row-{row}", "proof_obligations": [
        {"obligation_id": f"ob-{row}-{number}", "supported": True} for number in range(20)]} for row in range(20)]
    worker = {"proposal": {"results": []}}

    def left_out(share, given=packages):
        return {(row, item) for row, items in assessment._selected_for_review(given, worker, share)[1].items()
                for item in items}

    sizes = [len(left_out(share)) for share in (0.0, 0.1, 0.5, 1.0)]
    assert sizes[0] == 400 and sizes[3] == 0
    assert 330 < sizes[1] < 390 and 160 < sizes[2] < 240
    assert left_out(0.5) < left_out(0.1)
    turned = [{**package, "proof_obligations": package["proof_obligations"][::-1]} for package in packages[::-1]]
    assert left_out(0.5, turned) == left_out(0.5)
    # Fixed values: another platform or run must draw the same sample.
    assert ("row-0", "ob-0-0") in left_out(0.5) and ("row-0", "ob-0-3") not in left_out(0.5)


def always_reading(calls, final_at=None):
    def infer(request, **_):
        calls.append(request)
        if final_at and len(calls) >= final_at:
            return ModelResult(unknown_turn(request))
        reference = next(iter(request.task_input["evidence"].values()))["reference"]
        return ModelResult({"schema": assessment.TURN_SCHEMA, "action": "retrieve", "requests": [
            {key: reference[key] for key in ("source_identity", "locator")}]})
    return infer


def test_the_last_round_says_so_and_a_part_that_still_reads_ends_without_a_verdict(case, tmp_path):  # noqa: F811
    calls = []
    stopped = run(case, tmp_path, always_reading(calls),
                  settings=replace(case[2], max_turns=4, max_assessor_rounds=2),
                  reviewer_profile={**PROFILE, "model": "another"})
    first, last, repair = calls  # One turn that asks for the verdicts; no rescue model, no reviewer.
    assert first.task_input["contract"]["actions"] == ["retrieve", "final"]
    assert "last_round" not in first.task_input["contract"] and "retrieve" in first.task_input["contract"]
    for request in (last, repair):
        contract, left = request.task_input["contract"], request.task_input["remaining_budget"]
        assert contract["actions"] == ["final"] and "retrieve" not in contract
        assert contract["last_round"] == assessment.LAST_ROUND
        assert (left["final_required"], left["remaining_turns"], left["max_requests_this_turn"]) == (True, 1, 0)
        sent = compile_request_response_contract(request)
        assert sent["enumerated_fields"]["action"]["allowed"] == ["final"]
        assert "retrieve" not in sent["expected_format"]["variants"]
        prompt, _ = encode_request_for_wire(request)
        assert prompt.task_input["contract"]["last_round"] == assessment.LAST_ROUND
        assert "retrieve" not in prompt.task_input["contract"]
    assert not last.repair_errors and repair.repair_errors == (assessment.VERDICT_REPAIR,)
    row, = stopped["results"]
    assert stopped["worker"]["status"] == "round_limit" and stopped["terminal_state"] == "incomplete"
    # Only the first round's read was done: nothing could have used the second one.
    assert stopped["worker"]["retrieval_requests"] == 1
    assert (row["status"], row["execution_completion"]) == ("cannot_verify", "round_limit")
    assert "worker: round_limit, it still asked for source after 2 round(s) and gave no verdict" in row["gaps"]


@pytest.mark.parametrize("retries", [0, 1])
def test_one_more_turn_can_still_give_the_verdicts(case, tmp_path, retries):  # noqa: F811
    calls = []
    result = run(case, tmp_path, always_reading(calls, final_at=3),
                 settings=replace(case[2], max_turns=4, max_assessor_rounds=2),
                 worker_profile={**PROFILE, "retries": retries})
    assert len(calls) == 3 and result["terminal_state"] == "succeeded"
    assert [item["outcome"] for item in result["worker"]["attempts"]] == [
        "succeeded", "invalid_or_provider_error", "succeeded"]


def test_each_role_is_told_the_rounds_it_has(case, tmp_path):  # noqa: F811
    left = {"control_assessor": set(), "independent_reviewer": set()}

    def infer(request, **options):
        budget = request.task_input["remaining_budget"]
        left[request.role].add(budget["remaining_turns"])
        return answer(request, served=request.model) if budget["final_required"] else (
            always_reading([])(request, **options))

    result = run(case, tmp_path, infer, settings=replace(case[2], max_turns=4))
    assert left == {"control_assessor": {2, 1}, "independent_reviewer": {4, 3, 2, 1}}
    assert result["results"][0]["verification_status"] == "independently_assessed"


@pytest.fixture(scope="module")
def resolved():
    return json.loads(load_config(Path(__file__).resolve().parents[3] / "appsec-review.toml").resolved_json)


def test_the_shipped_settings_and_their_bounds(resolved):
    raw = resolved["jobs"][JOB]["settings"]
    typed = parse_settings(raw)
    assert (typed.max_assessor_rounds, typed.cannot_verify_review_share) == (2, 0.0)
    assert parse_settings({**raw, "cannot_verify_review_share": 1}).cannot_verify_review_share == 1.0
    for name, value in (("max_assessor_rounds", 0), ("max_assessor_rounds", 17), ("max_assessor_rounds", 2.0),
                        ("cannot_verify_review_share", -0.1), ("cannot_verify_review_share", 1.1),
                        ("cannot_verify_review_share", True), ("cannot_verify_review_share", "0")):
        with pytest.raises(ValueError, match=name):
            parse_settings({**raw, name: value})


def test_only_batches_takes_batch_ids_once_each_and_no_cap_beside_it(resolved):
    raw = resolved["jobs"][JOB]["settings"]
    one, two = "batch-" + "1" * 20, "batch-" + "2" * 20
    assert parse_settings(raw).only_batches == () and parse_settings({**raw, "only_batches": [one, two]}).only_batches
    for value, message in (([one, two, one], f"{one} twice"), (["batch-1"], "'batch-1'"), ([7], "7"), (one, "list")):
        with pytest.raises(ValueError, match=f"only_batches.*{message}"):
            parse_settings({**raw, "only_batches": value})
    with pytest.raises(ValueError, match="cannot both be set.*it is 12"):
        parse_settings({**raw, "only_batches": [one], "max_batches": 12})

    old, trial = deepcopy(resolved), deepcopy(resolved)
    del old["jobs"][JOB]["settings"]["only_batches"]
    assert not operational_changes(old, resolved)
    trial["jobs"][JOB]["settings"]["only_batches"] = [one]
    assert [(item["path"][-1], item["category"]) for item in operational_changes(old, trial)] == [
        ("only_batches", "coverage")]


def test_macro_facts_are_a_file_below_data_with_its_hash(resolved):
    raw, name, sha256 = resolved["jobs"][JOB]["settings"], "data/facts/expansions.jsonl", "a" * 64
    typed = parse_settings({**raw, "macro_facts": name, "macro_facts_sha256": sha256})
    assert (typed.macro_facts, typed.macro_facts_sha256) == (name, sha256) and not parse_settings(raw).macro_facts
    for path, digest, message in ((name, "", "together"), ("", sha256, "together"), (name, "A" * 64, "64 lower-case"),
                                  *((wrong, sha256, "below data/") for wrong in (
                                      "data", "data/", "/data/x", "data/../x", "data//x", "other/x", "data\\x"))):
        with pytest.raises(ValueError, match=message):
            parse_settings({**raw, "macro_facts": path, "macro_facts_sha256": digest})

    old, new = deepcopy(resolved), deepcopy(resolved)
    del old["jobs"][JOB]["settings"]["macro_facts"], old["jobs"][JOB]["settings"]["macro_facts_sha256"]
    assert not operational_changes(old, resolved)
    new["jobs"][JOB]["settings"].update(macro_facts=name, macro_facts_sha256=sha256)
    assert [(item["path"][-1], item["category"]) for item in operational_changes(old, new)] == [
        ("macro_facts", "coverage"), ("macro_facts_sha256", "coverage")]


def test_a_run_from_before_these_settings_takes_them_as_a_coverage_change(resolved):
    old = deepcopy(resolved)
    for name in ("max_assessor_rounds", "cannot_verify_review_share"):
        del old["jobs"][JOB]["settings"][name]
    earlier = parse_resolved_settings(old["jobs"][JOB]["settings"])
    assert (earlier.max_assessor_rounds, earlier.cannot_verify_review_share) == (16, 1.0)
    assert {(item["path"][-1], item["category"], item["before"], item["after"])
            for item in operational_changes(old, resolved)} == {
        ("max_assessor_rounds", "coverage", 16, 2), ("cannot_verify_review_share", "coverage", 1.0, 0.0)}
    wrong = deepcopy(resolved)
    wrong["jobs"][JOB]["settings"]["cannot_verify_review_share"] = 2
    with pytest.raises(MaterialConfigurationChange, match="share"):
        operational_changes(resolved, wrong)
