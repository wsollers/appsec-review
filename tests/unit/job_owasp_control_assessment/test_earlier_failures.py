"""What both models failed in an earlier attempt of the run is named when this attempt does not say it again."""
from __future__ import annotations

from copy import deepcopy
import json
import shutil

import pytest

from appsec_review.inference.errors import ModelOutputError
from appsec_review.owasp_workbench import earlier_failures, first_pass
from appsec_review.owasp_workbench.engine import agreed_failures
from tests.unit.job_owasp_control_assessment.support import ScriptedAssessment, accepted_fixture, execute
from tests.unit.job_owasp_control_assessment.test_disputed_leads import judged
from tests.unit.job_owasp_control_assessment.test_first_pass import QUICK, said
from tests.unit.job_owasp_control_assessment.test_repeats import one_store_in_two_components
from tests.unit.job_owasp_control_assessment.test_reviewer_independence import case, run  # noqa: F401
from tests.unit.job_owasp_control_assessment.test_second_failure_check import (  # noqa: F401
    CHECKER, asked, checked, raw, supported,
)

FAILED = "earlier attempt failed, both models agreed (attempt_0001)"


@pytest.fixture
def attempts(tmp_path):
    """Run the job once per outcome and ask again each time; each attempt then ends as ``status`` says."""
    fixture = accepted_fixture(tmp_path)
    folder = fixture.run_root / "jobs" / "job_owasp_control_assessment" / "default"

    def run(*outcomes, status="COMPLETED_WITH_GAPS", between=lambda folder: None):
        for number, outcome in enumerate(outcomes, 1):
            shutil.rmtree(fixture.run_root / "data" / "indexes" / "owasp", ignore_errors=True)
            outputs = execute(fixture, ScriptedAssessment(outcome), attempt=number)
            (folder / f"attempt_{number:04d}" / "status.json").write_text(json.dumps({"terminal_status": status}))
            between(folder / f"attempt_{number:04d}")
        report = json.loads((fixture.run_root / outputs["publication.publish_handoff"]["artifact"]["path"]).read_text())
        return outputs["join.deterministic_join"], report

    return run


def notes_in(rows, kind):
    return sorted({text for row in rows for text in row[kind] if FAILED in text})


def test_a_failure_that_is_open_now_is_a_named_gap_and_no_verdict(attempts):
    joined, report = attempts("not_satisfied", "cannot_verify")
    rows = joined["joined"]["results"]
    gaps = notes_in(rows, "gaps")
    assert gaps and all(text.endswith("this attempt has no agreed answer") and "handler.py" in text for text in gaps)
    assert not any(agreed_failures(row) or row["lead_eligible"] for row in rows)
    assert set(gaps) <= set(report["gaps"]) & {item["reason"] for item in joined["gaps"]}
    assert report["coverage"]["earlier_failures"] == {
        "without_agreed_answer_now": len(gaps), "decided_otherwise": 0}


def test_a_failure_that_both_models_decide_otherwise_now_is_a_limitation(attempts):
    joined, report = attempts("not_satisfied", "satisfied")
    rows = joined["joined"]["results"]
    assert not notes_in(rows, "gaps")
    told = notes_in(rows, "limitations")
    assert told and all(text.endswith("now they agree on satisfied") for text in told)
    assert report["coverage"]["earlier_failures"]["decided_otherwise"] == len(told)


@pytest.mark.parametrize("outcomes", [
    ("not_satisfied", "not_satisfied"), ("cannot_verify", "cannot_verify"),
    ("not_satisfied", "satisfied", "cannot_verify"),  # the second attempt decided it and named it
])
def test_nothing_is_said_where_nothing_is_lost(attempts, outcomes):
    joined, _ = attempts(*outcomes)
    rows = joined["joined"]["results"]
    assert not notes_in(rows, "gaps") and not notes_in(rows, "limitations")


def test_a_failure_is_still_named_after_more_attempts_without_an_answer(attempts):
    joined, _ = attempts("not_satisfied", "cannot_verify", "cannot_verify")
    assert notes_in(joined["joined"]["results"], "gaps")


def test_an_attempt_that_did_not_complete_is_not_read(attempts):
    joined, _ = attempts("not_satisfied", "cannot_verify", status="FAILED")
    assert not notes_in(joined["joined"]["results"], "gaps")


def test_a_completed_attempt_that_cannot_be_read_is_a_gap(attempts):
    def damage(folder):
        for shard in (folder / "out" / "owasp_workbench" / "control-result").glob("*/*.json"):
            shard.write_bytes(shard.read_bytes() + b" ")

    joined, report = attempts("not_satisfied", "not_satisfied", between=damage)
    text = f"earlier attempt attempt_0001: {earlier_failures.NOT_READ} (ValueError)"
    assert text in {item["reason"] for item in joined["gaps"]} and text in report["gaps"]


def answered(outcome, *, content="same", control="V1.2.4", component="api", disposition="independently_assessed"):
    subject = {"name": "query in load", "content_sha256": content, "source_subject": {"name": "load"},
               "locator": {"kind": "source", "path": "app/a.py", "lines": [4, 9]}}
    row = {"row_id": f"{component}:{control}", "control_identity": f"ASVS:5:{control}", "component_id": component,
           "target_id": "t1", "target_snapshot": "t1"}
    return {**row, "obligations": [{"obligation": {"obligation_id": "o", "subject": subject}, "final_outcome": outcome,
                                    "disposition": disposition}]}


def earlier(record):
    [(key, _, answer)] = earlier_failures._agreed(record)
    return earlier_failures.Earlier("attempt_0001", key, record["control_identity"], (record["component_id"],), "t1",
                                    earlier_failures._named(record, answer, "attempt_0001"))


def test_only_the_same_code_in_the_same_snapshot_is_the_same_question():
    found = [earlier(answered("not_satisfied"))]
    now = answered("cannot_verify", disposition="unresolved")
    notes, _ = earlier_failures.note_earlier([now], [now], found)
    assert notes[now["row_id"]]["gaps"] == [
        f"V1.2.4, load (app/a.py, lines 4-9): {FAILED}; this attempt has no agreed answer"]
    other = {**deepcopy(now), "target_id": "t2"}
    assert earlier_failures.note_earlier([other], [other], found) == ({}, [])


def test_a_failure_that_this_attempt_does_not_ask_about_is_a_gap():
    found = [earlier(answered("not_satisfied"))]
    row = {**answered("satisfied"), "obligations": []}
    notes, _ = earlier_failures.note_earlier([row], [], found)
    assert notes[row["row_id"]]["gaps"][0].endswith("this attempt did not ask it")
    elsewhere = answered("satisfied", control="V6.2.1")
    assert earlier_failures.note_earlier([elsewhere], [elsewhere], found) == (
        {}, [f"V1.2.4, load (app/a.py, lines 4-9): {FAILED}; this attempt did not ask it"])


def test_one_answer_for_two_components_is_one_note_in_both_rows():
    found = [earlier(answered("not_satisfied"))]
    rows = [answered("cannot_verify", component=name, disposition="pending") for name in ("api", "tool")]
    notes, _ = earlier_failures.note_earlier(rows, rows, found)
    assert set(notes) == {row["row_id"] for row in rows}
    rows[1]["obligations"][0].update(final_outcome="not_satisfied", disposition="independently_assessed")
    assert earlier_failures.note_earlier(rows, rows, found) == ({}, [])


REASON = "The name is joined into the query text."


@pytest.fixture
def failed_before(case):  # noqa: F811
    """The first question was failed by two models in an earlier attempt."""
    package = case[1]
    reference = package["evidence_references"][0]["reference"]
    package[earlier_failures.FINDINGS] = {supported(case)[0]: {
        "attempt": "attempt_0001", "text": f"load: {FAILED}", "reason": REASON,
        "cited": [{key: reference[key] for key in ("source_identity", "locator")}]}}
    return case


def told(request):
    return {item["obligation_id"]: item["earlier_finding"] for package in request.task_input["packages"]
            for item in package["proof_obligations"] if "earlier_finding" in item}


@pytest.mark.parametrize("assessor", ["satisfied", "cannot_verify", "not_applicable"])
def test_an_earlier_failure_that_both_verifiers_reject_is_gone_and_says_so(failed_before, tmp_path, assessor):
    others = ["satisfied"] * 3
    result, calls = checked(failed_before, tmp_path, [assessor.replace("cannot_verify", "satisfied")] * 4,
                            assessor=[assessor, *others], reviewer=[assessor.replace("cannot_verify", "satisfied"), *others])
    row, = result["results"]
    first = row["obligations"][0]
    assert {name for request in calls for name in asked(request)} == {supported(failed_before)[0]}
    assert all(told(request)[supported(failed_before)[0]]["reason"] == REASON for request in calls)
    assert first[earlier_failures.RECORD]["settled"]
    assert any(FAILED in text for text in row["limitations"]) and not any(FAILED in text for text in row["gaps"])
    # Two models agree only where the assessor decided it too.
    assert first["final_outcome"] == assessor


@pytest.mark.parametrize(("reviewer", "third"), [
    ("satisfied", "cannot_verify"), ("cannot_verify", "satisfied"), ("satisfied", "not_satisfied"),
    ("not_satisfied", "not_satisfied")])
def test_an_earlier_failure_that_a_verifier_does_not_reject_is_open_and_named(failed_before, tmp_path, reviewer, third):
    result, _ = checked(failed_before, tmp_path, [third] * 4, assessor=["satisfied"] * 4,
                        reviewer=[reviewer] + ["satisfied"] * 3)
    row, = result["results"]
    first, *others = row["obligations"]
    assert first["final_outcome"] == "cannot_verify" and not agreed_failures(row)
    assert first["disposition"] in {"unresolved", "dissent"}
    assert {item["final_outcome"] for item in others if item["obligation"]["supported"]} == {"satisfied"}
    gap, = [text for text in row["gaps"] if text.startswith(earlier_failures.NOT_SETTLED)]
    assert gap.endswith(f"now the assessor says satisfied, the reviewer {reviewer}, the second verifier {third}")


def test_an_earlier_failure_without_an_answer_of_the_second_verifier_is_open(failed_before, tmp_path):
    def unavailable(request, **_):
        raise TimeoutError("the model did not answer")

    row, = checked(failed_before, tmp_path, unavailable, assessor=["satisfied"] * 4, reviewer=["satisfied"] * 4)[0]["results"]
    assert row["obligations"][0]["final_outcome"] == "cannot_verify"
    assert any(text.endswith("the second verifier no answer") for text in row["gaps"])


def test_only_the_verifiers_of_that_question_see_the_earlier_failure(failed_before, tmp_path):
    def requests(name, assessor):
        seen = []
        script = judged(failed_before, {"control_assessor": assessor, "independent_reviewer": ["satisfied"] * 4})

        def infer(request, **options):
            seen.append(request)
            return script(request, **options)

        run(failed_before, tmp_path / name, infer, failure_profile=CHECKER)
        return seen

    first = supported(failed_before)[0]
    passed = requests("passed", ["satisfied"] * 4)
    for request in passed:
        assert set(told(request)) == ({first} if request.role == "independent_reviewer" and first in asked(request) else set())
        assert earlier_failures.FINDINGS not in json.dumps(request.task_input, default=str)
    # Who finds the failure again is checked without a hint.
    assert not any(told(request) for request in requests("failed", ["not_satisfied"] + ["satisfied"] * 3))


def test_without_a_second_verifier_an_earlier_failure_changes_no_request(failed_before, tmp_path):
    result, _ = checked(failed_before, tmp_path, failure_profile=None, assessor=["satisfied"] * 4, reviewer=["satisfied"] * 4)
    assert all(earlier_failures.RECORD not in item for item in result["results"][0]["obligations"])


def not_asked_first(case, tmp_path, *, how, verdict="satisfied"):  # noqa: F811
    """A run in which the first pass set the first question aside, or the assessor never answered."""
    seen = []
    quick = ["no" if question["key"][1] == supported(case)[0] else "yes" for question in first_pass._questions([case[1]])[0]]
    assert quick.count("no") == 1
    script = judged(case, {"control_assessor": ["satisfied"] * 4, "independent_reviewer": [verdict] + ["satisfied"] * 3})

    def infer(request, **options):
        seen.append(request)
        if request.role == first_pass.ROLE:
            return said(request, quick)
        if how == "no answer" and request.role == "control_assessor":
            raise TimeoutError("the model did not answer")
        return script(request, **options)

    profile = {"first_pass_profile": QUICK} if how == "set aside" else {}
    result = run(case, tmp_path, infer, failure_profile=CHECKER, **profile)
    return result, seen


def answerable(request):
    return {item["obligation_id"] for package in request.task_input["packages"] for item in package["proof_obligations"]
            if item.get("supported")}


def verified(requests):
    return {name for request in requests if request.role == "independent_reviewer" and request.model == CHECKER["model"]
            for name in answerable(request)}


@pytest.mark.parametrize("how", ["set aside", "no answer"])
@pytest.mark.parametrize("verdict", ["satisfied", "not_satisfied", "cannot_verify"])
def test_an_earlier_failure_that_the_assessor_never_answered_is_checked_too(failed_before, tmp_path, how, verdict):
    result, seen = not_asked_first(failed_before, tmp_path, how=how, verdict=verdict)
    first = supported(failed_before)[0]
    assert verified(seen) == {first}
    assert all(told(request)[first]["reason"] == REASON for request in seen
               if request.role == "independent_reviewer" and first in asked(request))
    assert how == "no answer" or not any(first in answerable(request) for request in seen if request.role == "control_assessor")
    row, = result["results"]
    answer = next(item for item in row["obligations"] if item["obligation"]["obligation_id"] == first)
    # Nobody but the assessor can pass it; what both verifiers say of the earlier failure is told.
    assert answer["final_outcome"] == "cannot_verify" and not agreed_failures(row)
    assert answer[earlier_failures.RECORD]["settled"] is (verdict == "satisfied")
    if verdict == "satisfied":
        assert any(FAILED in text for text in row["limitations"]) and not any(FAILED in text for text in row["gaps"])
    else:
        assert any(text.startswith(earlier_failures.NOT_SETTLED) and "the assessor gave no answer" in text
                   for text in row["gaps"])


@pytest.mark.parametrize("how", ["set aside", "no answer"])
def test_a_question_without_an_earlier_failure_is_not_checked_and_no_request_changes(case, tmp_path, how):  # noqa: F811
    _, plain = not_asked_first(case, tmp_path / "plain", how=how)
    assert not verified(plain)
    first = supported(case)[0]
    assert not any(first in answerable(request) for request in plain if request.role == "independent_reviewer")
    package = case[1]
    reference = package["evidence_references"][0]["reference"]
    package[earlier_failures.FINDINGS] = {first: {"attempt": "attempt_0001", "text": f"load: {FAILED}", "reason": REASON,
                                                  "cited": [{key: reference[key] for key in ("source_identity", "locator")}]}}
    _, seen = not_asked_first(case, tmp_path / "found", how=how)

    def sent(requests):
        return [json.dumps(request.task_input, default=str, sort_keys=True) for request in requests
                if request.role != "independent_reviewer"]

    assert sent(seen) == sent(plain)


def test_two_answers_of_one_maker_do_not_reject_an_earlier_failure():
    first = {"outcome": "satisfied", "gaps": []}
    second = {"outcome": "satisfied", "rationale": "The text is bound."}
    finding = {"attempt": "attempt_0001", "text": "load: failed", "reason": REASON, "cited": []}
    for other, settled in (("claude-checker", True), ("gpt-other", False)):
        assert earlier_failures.settle(deepcopy(first), second, second, finding, written=[
            {"asked": ["gpt-reviewer"]}, {"asked": [other]}]) is settled


def test_a_changed_function_or_snapshot_has_no_earlier_finding():
    found = [earlier(answered("not_satisfied"))]

    def package(**changes):
        record = answered("satisfied", **changes)
        return {"row_id": record["row_id"], "control": {"identity": record["control_identity"]},
                "component": {"component_id": record["component_id"]},
                "proof_obligations": [item["obligation"] for item in record["obligations"]]}

    row = answered("satisfied")
    same, changed = package(), package(content="other")
    assert earlier_failures.with_findings([same, changed], [row], found) == 1
    assert earlier_failures.FINDINGS in same and earlier_failures.FINDINGS not in changed
    assert earlier_failures.with_findings([package()], [{**row, "target_id": "t2"}], found) == 0


class NoAssessor(ScriptedAssessment):
    def __call__(self, request, **options):
        if request.role == "control_assessor":
            self.calls.append(request)
            # Not a timeout: a provider that answers no assessor at all stops the job.
            raise ModelOutputError("the answer is not JSON")
        return super().__call__(request, **options)


def with_a_third_model(fixture, raw, *outcomes):
    """Run the job once per outcome; how often each attempt asked the third model, and the last attempt's rows."""
    folder = fixture.run_root / "jobs" / "job_owasp_control_assessment" / "default"
    changes = {"failure_verifier_profile": "checker", "models": {
        "checker": {**raw["models"]["reviewer"], "model": "gpt-checker"}}}
    asked_third = []
    for number, outcome in enumerate(outcomes, 1):
        shutil.rmtree(fixture.run_root / "data" / "indexes" / "owasp", ignore_errors=True)
        transport = NoAssessor("satisfied") if outcome is None else ScriptedAssessment(outcome)
        outputs = execute(fixture, transport, attempt=number, changes=changes)
        (folder / f"attempt_{number:04d}" / "status.json").write_text(json.dumps({"terminal_status": "COMPLETED_WITH_GAPS"}))
        asked_third.append(sum(call.model == "gpt-checker" for call in transport.calls))
    return asked_third, [row for row in outputs["join.deterministic_join"]["joined"]["results"]
                         if row["control_identity"] == "ASVS:5.0.0:V1.2.4"]


def checked_again(rows):
    return [row for row in rows if any(earlier_failures.RECORD in item for item in row["obligations"])]


def test_the_job_checks_an_earlier_failure_for_every_component(tmp_path, raw):  # noqa: F811
    asked_third, rows = with_a_third_model(one_store_in_two_components(tmp_path), raw, "not_satisfied", "satisfied")
    assert all(asked_third)
    assert len({row["component_id"] for row in checked_again(rows)}) >= 2
    assert all(any(FAILED in text for text in row["limitations"]) for row in checked_again(rows))
    assert not any(FAILED in text for row in rows for text in row["gaps"])


def test_the_job_checks_a_settled_earlier_failure_once(tmp_path, raw):  # noqa: F811
    asked_third, rows = with_a_third_model(
        accepted_fixture(tmp_path), raw, "not_satisfied", "satisfied", "satisfied")
    assert asked_third[0] and asked_third[1] and not asked_third[2]
    assert rows and not checked_again(rows)


def test_the_job_checks_an_earlier_failure_when_the_assessor_does_not_answer(tmp_path, raw):  # noqa: F811
    asked_third, rows = with_a_third_model(one_store_in_two_components(tmp_path), raw, "not_satisfied", None)
    assert all(asked_third)
    again = checked_again(rows)
    assert len({row["component_id"] for row in again}) >= 2
    assert all(any(FAILED in text for text in row["limitations"]) for row in again)
    assert {row["control_status"] for row in again} == {"cannot_verify"}
    # The component whose question was not asked again takes the check over and is just as incomplete.
    assert [(row["execution_completion"], row["shared_answer_count"], row in again)
            for row in rows if row.get("shared_answer_count")] == [("invalid_or_provider_error", 1, True)]
