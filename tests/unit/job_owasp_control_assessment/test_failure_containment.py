"""One failed lookup, request or batch leaves named gaps; it does not end the assessment."""
from __future__ import annotations

from dataclasses import replace
import errno
import json
import sqlite3
from types import SimpleNamespace

import pytest

from appsec_review.inference.errors import ProviderError
from appsec_review.jobs.job_owasp_control_assessment import build_job, job as owasp_job
from appsec_review.inference import ModelResult
from appsec_review.owasp_workbench import assessment, evidence
from appsec_review.owasp_workbench.containment import (
    FailureTally, OwaspAssessmentError, containable_failure, require_mostly_assessed,
)
from appsec_review.retrieval.core import RetrievalGap, RetrievalIntegrityError
from appsec_review.retrieval.model import EntityKind, LogicalIdentity
from appsec_review.runtime.oom_guard import is_fail_closed_exception
from tests.unit.job_owasp_control_assessment.support import (
    ScriptedAssessment, accepted_fixture, context_for, publication_scope,
)
from tests.unit.job_owasp_control_assessment.test_linked_classes import _linked_fixture
from tests.unit.job_owasp_control_assessment.test_reviewer_independence import answer, case, run  # noqa: F401

LOOKUP = evidence.EvidenceResolver._entity


def lookups(monkeypatch, resolver, *answers):
    """Script the index answers behind the real lookup; returns the pauses taken between them."""
    pauses, pending = [], list(answers)

    def once(identity):
        item = pending.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    monkeypatch.setattr(evidence.time, "sleep", pauses.append)
    monkeypatch.setattr(resolver, "_entity_once", once)
    return pauses, pending


def test_an_interrupted_lookup_is_asked_again(case, monkeypatch):  # noqa: F811
    resolver = case[0].resolver
    pauses, _ = lookups(monkeypatch, resolver, RetrievalGap("interrupted"),
                        sqlite3.OperationalError("interrupted"), {"identity": "x"})
    assert LOOKUP(resolver, "x") == {"identity": "x"}
    assert pauses == list(evidence.LOOKUP_RETRY_PAUSES)


def test_a_lookup_that_never_completes_is_named_as_such(case, monkeypatch):  # noqa: F811
    resolver = case[0].resolver
    lookups(monkeypatch, resolver, *[RetrievalGap("interrupted")] * 3)
    with pytest.raises(evidence.EvidenceLookupError, match="did not complete: RetrievalGap: interrupted") as caught:
        LOOKUP(resolver, "x")
    assert containable_failure(caught.value)


@pytest.mark.parametrize("status, tries, error", [
    ("timeout", 3, evidence.EvidenceLookupError), ("error", 3, evidence.EvidenceLookupError),
    ("ok", 1, evidence.EvidenceRecordError)])
def test_only_an_unfinished_answer_is_asked_again_not_a_truncated_one(
        case, monkeypatch, status, tries, error):  # noqa: F811
    resolver, asked = case[0].resolver, []
    resolver.core.limits = SimpleNamespace(max_results=10)
    identity = LogicalIdentity.derive(EntityKind.SOURCE_FILE, "a" * 64, {"path": "x"}).value

    def query(tool, **_):
        asked.append(tool)
        return {"status": status, "truncated": True, "results": [], "coverage_gaps": ["why"]}

    monkeypatch.setattr(evidence.time, "sleep", lambda _: None)
    monkeypatch.setattr(resolver, "query", query)
    with pytest.raises(error) as caught:
        LOOKUP(resolver, identity)
    assert type(caught.value) is error and len(asked) == tries


def test_changed_evidence_is_never_asked_again(case, monkeypatch):  # noqa: F811
    resolver = case[0].resolver
    pauses, pending = lookups(monkeypatch, resolver, RetrievalIntegrityError("changed"), {"identity": "x"})
    with pytest.raises(RetrievalIntegrityError):
        LOOKUP(resolver, "x")
    assert not pauses and len(pending) == 1


@pytest.mark.parametrize("place", ["materialize", "resolve"])
@pytest.mark.parametrize("machine", [False, True], ids=["one-request", "machine"])
def test_a_lookup_that_this_machine_could_not_do_is_no_gap(case, tmp_path, monkeypatch, place, machine):  # noqa: F811
    """``materialize`` reads what the model asks for, ``resolve`` what its answer cites."""
    works, failed = getattr(case[0].resolver, place), []

    def fail(*args, **options):
        if place == "materialize" and failed:
            return works(*args, **options)  # The citations of the answer are read too.
        failed.append(args)
        error = evidence.EvidenceRecordError("unreadable record")
        error.__cause__ = OSError(errno.EMFILE, "Too many open files") if machine else None
        raise error

    def infer(request, **_):
        if place == "materialize" and not request.transcript:
            reference = next(iter(request.task_input["evidence"].values()))["reference"]
            return ModelResult({"schema": assessment.TURN_SCHEMA, "action": "retrieve", "requests": [
                {key: reference[key] for key in ("source_identity", "locator")}]})
        return answer(request, served=request.model)

    monkeypatch.setattr(case[0].resolver, place, fail)
    case = (*case[:2], replace(case[2], max_turns=4))
    if machine:
        with pytest.raises(evidence.EvidenceRecordError):
            run(case, tmp_path, infer)
    else:
        row, = run(case, tmp_path, infer)["results"]
        assert failed
        assert ({item["final_outcome"] for item in row["obligations"] if item["obligation"]["supported"]}
                == ({"cannot_verify"} if place == "resolve" else {"not_satisfied"}))


def one_question_per_part(case):  # noqa: F811
    return case[0], case[1], replace(case[2], max_obligations_per_part=1)


def failing_part(monkeypatch, error, *, number=1):
    real = assessment._investigate_part

    def part(item, **arguments):
        if arguments["role"] == "control_assessor" and arguments["number"] == number:
            raise error
        return real(item, **arguments)

    monkeypatch.setattr(assessment, "_investigate_part", part)


def events(root, name):
    return [item for path in root.rglob("*.jsonl") for line in path.read_text(encoding="utf-8").split("\n") if line
            for item in [json.loads(line)] if item.get("event_type") == name]


def test_a_failing_part_leaves_its_siblings_answered_and_names_its_reason(case, tmp_path, monkeypatch):  # noqa: F811
    failing_part(monkeypatch, evidence.EvidenceLookupError("citation lookup did not complete: x"))
    result = run(one_question_per_part(case), tmp_path, lambda request, **_: answer(request, served=request.model))
    parts = result["worker"]["parts"]
    assert len(parts) == 4 and [part["status"] for part in parts].count("part_failed") == 1
    row, = result["results"]
    supported = [item for item in row["obligations"] if item["obligation"]["supported"]]
    assert sorted(item["outcome"] for item in supported) == ["cannot_verify", *["not_satisfied"] * 3]
    assert "worker: EvidenceLookupError: citation lookup did not complete: x" in row["gaps"]
    assert result["terminal_state"] == "failed"
    [logged] = events(tmp_path, "OWASP_PART_FAILED")
    assert logged["details"]["error_class"] == "EvidenceLookupError"


@pytest.mark.parametrize("during_call", [False, True], ids=["after-the-call", "during-the-call"])
def test_a_part_that_fails_after_a_paid_call_keeps_the_call_in_its_result(
        case, tmp_path, monkeypatch, during_call):  # noqa: F811
    name = "_strip_unsupported_obligations" if during_call else "_answered_by"
    real, failures = getattr(assessment, name), [RetrievalGap("no such row")]

    def failing_once(*arguments):
        if failures:
            raise failures.pop()
        return real(*arguments)

    def infer(request, **_):
        return replace(answer(request, served=request.model), input_tokens=1000, output_tokens=70)

    monkeypatch.setattr(assessment, name, failing_once)
    result = run(one_question_per_part(case), tmp_path, infer, independent=False)
    [failed] = [part for part in result["worker"]["parts"] if part["status"] == "part_failed"]
    assert (failed["input_tokens"], failed["output_tokens"]) == (1000, 70)
    metrics = result["metrics"]
    assert (metrics["input_tokens"], metrics["output_tokens"], metrics["model_calls"]) == (4000, 280, 4)
    # The outcome of the call itself is kept; a call that never got one says that its part failed.
    assert sorted(attempt["outcome"] for attempt in metrics["attempts"]) == [
        "part_failed" if during_call else "succeeded", *["succeeded"] * 3]
    assert result["terminal_state"] == "failed"


@pytest.mark.parametrize("error", [
    RetrievalIntegrityError("changed"), MemoryError(), PermissionError("denied"),
    RuntimeError("can't start new thread"), KeyError("row_id"), TypeError("bad call"), ValueError("unexpected"),
    RuntimeError("unknown"), ProviderError("refused start", code="process_limit", retryable=True),
    *(OSError(getattr(errno, name), name) for name in (
        "EMFILE", "EIO", "ESTALE", "ENOTCONN", "EDQUOT", "ENOLCK", "ENOBUFS")),
    *(sqlite3.OperationalError(text) for text in (
        "disk I/O error", "unable to open database file", "database or disk is full"))], ids=lambda error: repr(error)[:40])
def test_custody_machine_and_code_failures_end_the_batch(case, tmp_path, monkeypatch, error):  # noqa: F811
    failing_part(monkeypatch, error)
    with pytest.raises(type(error)):
        run(one_question_per_part(case), tmp_path, lambda request, **_: answer(request, served=request.model))


def test_a_second_answer_is_saved_beside_a_receipt_that_could_not_be_reused(
        case, tmp_path, monkeypatch):  # noqa: F811
    def saved():
        return sorted(path for path in tmp_path.rglob("*.json") if "receipts" in path.parts)

    run(case, tmp_path, lambda request, **_: answer(request, served=request.model), independent=False)
    first = {path: path.read_bytes() for path in saved()}
    with monkeypatch.context() as broken:
        broken.setattr(assessment, "_rebind", _failing_once(assessment._rebind))
        second = run(case, tmp_path, lambda request, **_: answer(request, served="other-model"), independent=False)
    assert second["worker"]["status"] == "succeeded"
    assert {path: path.read_bytes() for path in first} == first and len(saved()) == len(first) + 1
    [denied] = events(tmp_path, "OWASP_REUSE_DENIED")
    assert denied["details"]["error_class"] == "EvidenceLookupError"

    def unpaid(*_, **__):
        raise AssertionError("a saved answer was available")

    with monkeypatch.context() as broken:
        broken.setattr(assessment, "_rebind", _failing_once(assessment._rebind))
        third = run(case, tmp_path, unpaid, independent=False)
    assert third["worker"]["status"] == "reused"


def _failing_once(real):
    state = []

    def rebind(*args, **kwargs):
        if not state:
            state.append(1)
            raise evidence.EvidenceLookupError("citation lookup did not complete")
        return real(*args, **kwargs)
    return rebind


def outcome(parts, failed, *, contained=False):
    return {"worker": {"parts": [{"dispatch": True, "status": "part_failed" if n < failed else "succeeded"}
                                 for n in range(parts)]},
            **({"contained_failure": "ValueError"} if contained else {})}


def test_an_assessment_that_mostly_failed_is_refused():
    require_mostly_assessed([outcome(4, 2), outcome(2, 1, contained=True)])
    with pytest.raises(OwaspAssessmentError, match="5 of 8 OWASP requests failed") as caught:
        require_mostly_assessed([outcome(4, 3), outcome(4, 2)])
    assert is_fail_closed_exception(caught.value)
    with pytest.raises(OwaspAssessmentError, match="2 of 3 OWASP batches failed"):
        require_mostly_assessed([outcome(4, 0), outcome(1, 0, contained=True), outcome(0, 0, contained=True)])


def test_a_few_early_failures_do_not_end_a_running_assessment():
    tally = FailureTally()
    tally.add(outcome(9, 9))
    tally.check(minimum=10)
    tally.add(outcome(1, 1))
    with pytest.raises(OwaspAssessmentError):
        tally.check(minimum=10)


def executed(tmp_path, monkeypatch, fails, error=evidence.EvidenceRecordError("unreadable record")):
    """The real job; ``fails`` picks the batches whose first pass fails with ``error``."""
    context = context_for(_linked_fixture(tmp_path, others=False), max_batch_size=1)
    real, seen = owasp_job.run_batch, []

    def batch(**arguments):
        name = arguments["batch"]["batch_id"]
        if arguments.get("worker_result") is None and name not in seen:
            seen.append(name)
        if arguments.get("worker_result") is None and fails(seen.index(name)):
            raise error
        return real(**arguments)

    monkeypatch.setattr(owasp_job, "run_batch", batch)
    built = build_job(infer=ScriptedAssessment())
    with publication_scope(context):
        for validator in built.input_validators:
            validator(context, None)
        return built.execute(context), context


def test_a_failing_batch_keeps_the_others_and_names_its_rows(tmp_path, monkeypatch):
    result, context = executed(tmp_path, monkeypatch, lambda number: number == 0)
    assert not result["failed_units"]
    [logged] = events(context.run_root, "OWASP_BATCH_FAILED")
    batches = [batch for name, value in result["outputs"].items() if name.startswith("validation.")
               for batch in value.get("batch_results", ())]
    [failed] = [item for item in batches if item.get("contained_failure")]
    assert failed["batch_id"] == logged["details"]["batch_id"] and len(batches) > 1
    assert all("EvidenceRecordError: unreadable record" in row["gaps"] for row in failed["results"])


def test_a_batch_that_fails_through_our_own_code_fails_its_step(tmp_path, monkeypatch):
    result, context = executed(tmp_path, monkeypatch, lambda number: number == 0, KeyError("row_id"))
    assert "publication.publish_handoff" not in result["outputs"]
    assert "KeyError" in {unit["error"]["type"] for unit in result["units"].values() if unit.get("error")}
    assert not events(context.run_root, "OWASP_BATCH_FAILED")


def test_a_job_whose_batches_mostly_fail_does_not_publish(tmp_path, monkeypatch):
    result, _ = executed(tmp_path, monkeypatch, lambda number: True)
    # Ten failures are enough: the cells stop instead of asking about every batch.
    assert "publication.publish_handoff" not in result["outputs"] and "validation.cell_01" in result["failed_units"]
    assert {unit["error"]["type"] for name, unit in result["units"].items()
            if name.startswith("validation.") and unit.get("error")} == {"OwaspAssessmentError"}


def test_job_lookups_use_the_configured_limit(tmp_path):
    context = context_for(accepted_fixture(tmp_path))
    core, _ = owasp_job._core(SimpleNamespace(job=context))
    assert core.limits.timeout_ms == context.config.timeouts.lookup_seconds * 1000 == 60_000
