"""With a cap, the questions about requests from other machines are asked first and logging last."""
from __future__ import annotations

from appsec_review.owasp_workbench.engine import admit_batches, question_ranks

REMOTE = {"recognisers": {"c_remote_request/1": [4]}}
ENTRY = {"entries": [{"kind": "parameter"}]}


def package(control, *subjects, tags=(), component="one"):
    return {"standard": "ASVS", "control": {"id": control}, "component": {"component_id": component},
            "routing_context": [{"name": tag, "basis": "declared"} for tag in tags],
            "proof_obligations": [{"supported": True, "subject": {"source_subject": subject}} for subject in subjects]}


def order(packages):
    batches, admitted, result = [{"batch_id": name} for name in packages], set(), []
    for limit in range(1, len(batches) + 1):
        chosen = admit_batches(batches, packages, limit) - admitted
        result.extend(sorted(chosen))
        admitted |= chosen
    return result


def test_access_control_on_requests_comes_first_and_logging_last():
    packages = {
        "log": [package("V16.2.5", {}, component="two")],
        "log-of-requests": [package("V16.2.5", REMOTE)],
        "crypto": [package("V11.4.1", {}, component="three")],
        "input-elsewhere": [package("V1.4.1", {})],
        "input": [package("V1.4.1", ENTRY)],
        "access-elsewhere": [package("V8.2.1", {})],
        "access": [package("V8.2.2", {}, REMOTE)],
    }
    result = order(packages)
    assert result[:2] == ["access", "input"]
    assert set(result[2:5]) == {"crypto", "input-elsewhere", "access-elsewhere"}
    assert result[5:] == ["log-of-requests", "log"]


def test_a_batch_that_is_mostly_logging_waits_for_an_equal_one_that_is_not():
    packages = {"mixed": [package("V1.4.1", ENTRY), package("V16.2.5", ENTRY, ENTRY)], "pure": [package("V1.4.2", ENTRY)]}
    assert order(packages) == ["pure", "mixed"]


def test_a_question_that_is_not_asked_gives_a_batch_no_rank():
    waiting = package("V8.2.2", REMOTE)
    waiting["proof_obligations"][0]["supported"] = False
    assert question_ranks(waiting) == []
    assert order({"empty": [waiting], "log": [package("V16.2.5", REMOTE)]}) == ["log", "empty"]


def test_a_component_that_receives_requests_counts_for_all_its_functions():
    assert question_ranks(package("V8.2.2", {}, tags=("mechanism:networked-listener",))) == [0]
    assert question_ranks(package("V8.2.2", {})) == [3]


def test_a_secret_in_a_log_call_comes_right_after_access_control_wherever_it_runs():
    signalled = package("V16.2.5", {})
    signalled["proof_obligations"][0]["evidence_ids"] = ["code"]
    signalled["evidence_references"] = [{
        "evidence_id": "code", "source_subject": {"language": "c-cpp", "name": "Check"},
        "excerpt": 'void Check() {\n  if (a != b) LOG_WARN("wrong {}", authToken);\n}'}]
    assert question_ranks(signalled) == [1]
    assert order({"log": [package("V16.2.5", REMOTE)], "input": [package("V1.4.1", ENTRY)], "secret": [signalled],
                  "access": [package("V8.2.2", REMOTE)]}) == ["access", "secret", "input", "log"]
