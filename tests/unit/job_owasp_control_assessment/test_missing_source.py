"""An answer that calls readable source missing is not taken before that source was read."""
from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.inference import ModelResult
from appsec_review.owasp_workbench import assessment
from appsec_review.owasp_workbench.assessment import ModelOutputError
from tests.unit.job_owasp_control_assessment.test_audit_assessment import (
    BATCH, PROFILE, ROOT, assessment_package, unknown_turn,
)

LISTED = "def clean_name(name):\n    return name.strip()\n\n\ndef unrelated():\n    return 1\n"
ROUTES = "def show_user(request):\n    return find_user(request.db, clean_name(request.name))\n\n\ndef other():\n    return 2\n"
QUERY = "def find_user(db, name):\n    return db.execute(\"select * from users where name = '%s'\" % name)\n"


@pytest.fixture
def case(accepted, settings):
    boundary = accepted({"app.py": QUERY, "names.py": LISTED, "routes.py": ROUTES, "unlisted.py": "def hidden_check():\n    pass\n"})
    first, *others = boundary.files
    package = assessment_package(boundary.resolver.materialize(first.identity, component_id="api"))
    package["expansion_identities"] += [item.identity for item in others if item.path != "unlisted.py"]
    for item in package["proof_obligations"]:
        if item["supported"]:
            item["subject"] = {**(item.get("subject") or {}), "name": "find_user"}
    return boundary, package, replace(settings, cannot_verify_review_share=0.0, max_turns=4, max_assessor_rounds=3)


def assess(case, tmp_path, reason, *, fail_after=None, **limits):
    boundary, package, settings = case
    calls = []

    def infer(request, **_):
        calls.append(request)
        if fail_after and len(calls) > fail_after:
            raise ModelOutputError("no usable answer")
        turn = unknown_turn(request)
        for item in turn["results"][0]["obligations"]:
            item["rationale"] = f"{reason} (answer {len(calls)})"
        return ModelResult(turn)

    result = assessment.run_batch(
        repository_root=ROOT, run_root=tmp_path, batch=BATCH, packages=[package],
        settings=replace(settings, **limits), worker_profile=PROFILE, reviewer_profile=None,
        resolver=boundary.resolver, infer=infer)
    rationale, = {item["rationale"] for item in result["results"][0]["obligations"] if item.get("rationale")}
    return calls, result, rationale


def read(request):
    return [record["excerpt"] for entry in request.transcript for record in entry.get("evidence", ())
            if "excerpt" in record]


@pytest.mark.parametrize("reason, given", [
    ("The body of clean_name is not in the evidence", "def clean_name"),
    ("The callers were not supplied, so the origin of name is unknown", "def show_user"),
    ("names.py was not supplied", "def clean_name"),
])
def test_source_called_missing_is_read_before_the_answer_counts(case, tmp_path, reason, given):
    calls, result, rationale = assess(case, tmp_path, reason)
    first, second = calls  # The second answer says the same again and is taken: this happens once.
    assert not read(first) and [given in text for text in read(second)] == [True]
    if not reason.startswith("names.py"):
        assert "unrelated" not in read(second)[0] and "def other" not in read(second)[0]
    assert second.transcript[0] == {"read_first": assessment.READ_FIRST}
    assert rationale.endswith("(answer 2)") and result["worker"]["status"] == "succeeded"
    assert result["worker"]["retrieval_requests"] == 1


@pytest.mark.parametrize("reason, limits", [
    ("hidden_check is defined in unlisted.py, which was not supplied", {}),
    ("The name may be unsafe", {}),
    ("The body of find_user does not settle it", {}),
    ("The body of clean_name is not in the evidence", {"max_queries": 0}),
])
def test_no_extra_turn_without_something_to_read_or_a_lookup_to_use_it(case, tmp_path, reason, limits):
    calls, result, _ = assess(case, tmp_path, reason, **limits)
    assert len(calls) == 1 and result["worker"]["status"] == "succeeded"


def test_the_last_round_is_followed_by_one_that_takes_only_verdicts(case, tmp_path):
    calls, result, rationale = assess(case, tmp_path, "The body of clean_name is not in the evidence",
                                      max_assessor_rounds=1)
    assert len(calls) == 2 and rationale.endswith("(answer 2)") and result["worker"]["status"] == "succeeded"
    assert calls[1].task_input["remaining_budget"]["final_required"]
    assert calls[1].task_input["contract"]["actions"] == ["final"]


def test_the_first_answer_stands_when_the_turn_after_it_fails(case, tmp_path):
    calls, result, rationale = assess(case, tmp_path, "The body of clean_name is not in the evidence", fail_after=1)
    assert len(calls) > 1 and rationale.endswith("(answer 1)")
    assert result["worker"]["status"] == "succeeded"
