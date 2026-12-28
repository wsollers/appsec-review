"""A turn's reads must fit the next request; what does not fit is named to the model and in the results."""
from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.config.owasp import ReviewFlow
from appsec_review.inference import ModelResult
from appsec_review.owasp_workbench import assessment
from appsec_review.owasp_workbench.batching import estimate_tokens
from tests.unit.job_owasp_control_assessment.test_audit_assessment import (
    BATCH, PROFILE, ROOT, SQL, assessment_package, unknown_turn,
)

PRIMARY = {**PROFILE, "max_input_tokens": 200_000}
SECOND = {**PROFILE, "model": "inert-reviewer", "max_input_tokens": 256_000}
FILES = 24
BIG = "".join(f"value_{number} = compute({number})  # {'x' * 20}\n" for number in range(800))


@pytest.fixture
def case(accepted, settings):
    """One obligation, and 24 other files of 800 lines the model may read: about 300,000 tokens."""
    boundary = accepted({"app.py": SQL, **{f"big_{number:02d}.py": f"# {number}\n" + BIG for number in range(FILES)}})
    boundary.resolver.max_source_lines = 800
    package = assessment_package(boundary.resolver.materialize(boundary.files[0].identity, component_id="api"))
    package["expansion_identities"] += [item.identity for item in boundary.files[1:]]
    limits = replace(settings, max_source_lines=800, max_queries=60, max_requests_per_turn=FILES, max_turns=4,
                     max_assessor_rounds=3, cannot_verify_review_share=1.0)
    return boundary, package, limits


def read_all(boundary, lines=(1, 800)):
    result = []
    for item in boundary.files[1:]:
        location = boundary.entities[item.identity]["location"]
        result.append({"source_identity": item.identity, "locator": {
            "kind": "source", "path": item.path, "file_sha256": location["file_sha256"], "lines": list(lines),
            "source_custody": location.get("producer_location")}})
    return result


def ask(requests):
    return ModelResult({"schema": assessment.TURN_SCHEMA, "action": "retrieve", "requests": requests})


def run(case, tmp_path, infer, *, flow=ReviewFlow.DIRECT, **changes):
    boundary, package, limits = case
    return assessment.run_batch(**{
        "repository_root": ROOT, "run_root": tmp_path, "batch": BATCH, "packages": [package],
        "settings": replace(limits, review_flow=flow), "worker_profile": PRIMARY, "reviewer_profile": SECOND,
        "resolver": boundary.resolver, "infer": infer, "independent": False, **changes})


def last_reads(request):
    entries = request.transcript[-1]["evidence"]
    return [item for item in entries if "reference" in item], entries[-1]


def test_a_greedy_turn_leaves_room_and_the_missing_reads_can_be_asked_again(case, tmp_path):
    boundary, _, _ = case
    sizes = []

    def infer(request, **_):
        assert request.role == "control_assessor" and request.model == PRIMARY["model"]
        sizes.append(estimate_tokens(request))
        if len(sizes) == 1:
            return ask(read_all(boundary))
        given, notice = last_reads(request)
        for item in given:
            first, last = item["reference"]["locator"]["lines"]
            assert item["excerpt"].count("\n") + 1 == last - first + 1
            assert item["truncated"] or (first, last) == (1, 800)
        if len(sizes) == 2:
            assert notice["read_notice"].startswith("This request is full. Of 24 reads, 0 were not returned and 24 ")
            assert "ask for them again next turn" in notice["read_notice"]
            assert len(notice["reads_shortened"]) == len(given) == FILES
            return ask(read_all(boundary, (201, 400))[:4])
        assert [item["reference"]["locator"]["lines"] for item in given] == [[201, 400]] * 4
        return ModelResult(unknown_turn(request))

    result = run(case, tmp_path, infer)
    assert len(sizes) == 3 and max(sizes) <= PRIMARY["max_input_tokens"]
    assert sizes[1] > PRIMARY["max_input_tokens"] // 2
    assert result["worker"]["status"] == "succeeded"
    part, = result["worker"]["parts"]
    assert part["unread_sources"]
    [obligation] = [item for item in result["results"][0]["obligations"] if item["obligation"]["supported"]]
    assert any("was not returned because the request was full: big_" in note for note in obligation["limitations"])


def test_reads_without_room_for_a_useful_excerpt_are_named_and_not_counted(case, tmp_path):
    boundary, _, _ = case
    left, notices = [], []

    def infer(request, **_):
        left.append(request.task_input["remaining_budget"]["remaining_queries"])
        if len(left) == 1:
            return ask(read_all(boundary))
        given, notice = last_reads(request)
        notices.append((len(given), notice))
        return ModelResult(unknown_turn(request))

    run(case, tmp_path, infer, worker_profile={**PRIMARY, "max_input_tokens": 20_000})
    (given, notice), = notices
    missing = notice["reads_not_returned"]
    assert 0 < len(missing) == FILES - given and all(name.endswith(" lines 1-800") for name in missing)
    assert left[0] - left[1] == given


def test_reads_that_fit_are_unchanged(case, tmp_path):
    boundary, _, _ = case
    seen = []

    def infer(request, **_):
        seen.append(request)
        return ask(read_all(boundary)[:3]) if len(seen) == 1 else ModelResult(unknown_turn(request))

    result = run(case, tmp_path, infer)
    entries = seen[1].transcript[-1]["evidence"]
    assert [item["reference"]["locator"]["lines"] for item in entries] == [[1, 800]] * 3
    assert "unread_sources" not in result["worker"]["parts"][0]


def test_the_staged_flow_keeps_its_single_read_batch_within_the_limit(case, tmp_path):
    boundary, package, _ = case
    row = package["row_id"]
    obligation, = [item["obligation_id"] for item in package["proof_obligations"] if item["supported"]]
    sizes = []

    def infer(request, **_):
        sizes.append(estimate_tokens(request))
        stage = request.task_input["review_stage"]
        shape = {"schema": request.schema, "action": stage}
        if stage == "consider":
            return ModelResult({**shape, "questions": {row: "Is the query bound?"}})
        if stage == "elaborate":
            return ModelResult({**shape, "criteria": {row: "Complete source."}, "requests": read_all(boundary)})
        if stage == "assess":
            _, notice = last_reads(request)
            assert notice["reads_shortened"] and "No further read is possible" in notice["read_notice"]
            return ModelResult({**shape, "assessments": {row: {obligation: {
                "outcome": "cannot_verify", "basis": "Source is missing.", "evidence_ids": []}}}})
        return ModelResult(unknown_turn(request))

    result = run(case, tmp_path, infer, flow=ReviewFlow.STAGED)
    assert len(sizes) == 4 and max(sizes) <= PRIMARY["max_input_tokens"]
    assert result["worker"]["status"] == "succeeded" and result["worker"]["parts"][0]["unread_sources"]


@pytest.mark.parametrize("who", ["rescue", "reviewer"])
def test_the_second_model_reads_within_its_own_limit(case, tmp_path, who):
    boundary, _, _ = case
    seen = []

    def infer(request, **_):
        if who == "rescue" and request.model == PRIMARY["model"]:
            raise TimeoutError("primary model unavailable")
        if who == "reviewer" and request.role == "control_assessor":
            return ModelResult(unknown_turn(request))
        assert request.model == SECOND["model"]
        seen.append(estimate_tokens(request))
        return ModelResult(unknown_turn(request)) if request.transcript else ask(read_all(boundary))

    result = run(case, tmp_path, infer, independent=who == "reviewer")
    assert len(seen) == 2 and PRIMARY["max_input_tokens"] // 2 < seen[1] <= SECOND["max_input_tokens"]
    assert result["worker" if who == "rescue" else "independent_review"]["status"] == "succeeded"
