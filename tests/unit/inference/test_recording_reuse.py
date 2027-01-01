"""A restarted attempt may use an answer that was already paid for, and nothing else.

`tests/test_model_recording.py` covers the file format and the explicit replay.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import copy
from dataclasses import replace
import errno
import json
import multiprocessing
import os
from pathlib import Path
import threading

import pytest

from appsec_review.inference import ModelResult, ReviewModelRequest, cyber_filter, recording
from appsec_review.inference.execution import Execution
from appsec_review.inference.errors import (
    ExecutionContractError, ModelCancelled, ModelOutputError, ModelTimeout, ProviderError,
)
from appsec_review.inference.recording import (
    MODE_ENVIRONMENT, REPLAY_ENVIRONMENT, answer_rejected, conversation_ended, conversation_started, recorded,
    unit_scope,
)
from appsec_review.inference.usage import Usage
from appsec_review.observability.events import EventLog, PipelineLog
from appsec_review.observability.model_calls import call_model
from appsec_review.owasp_workbench.containment import OwaspAssessmentError
from appsec_review.review.lead_first_check import VettingStoppedError
from appsec_review.review.models import IntegrityError
from appsec_review.review.provider_outage import ProviderOutageError
from appsec_review.runtime.oom_guard import JobStoppedByFaultError
from appsec_review.storage.shared import PublicationThreadPoolExecutor

JOB = "job_inference_security_review"
RUN = "2026-12-15-0001"
UNIT = "lead_review.teams"


@pytest.fixture(autouse=True)
def _reuse(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "fsync", lambda _descriptor: None)
    monkeypatch.setenv(MODE_ENVIRONMENT, "reuse")


def _request(note: str = "question", **changes) -> ReviewModelRequest:
    request = ReviewModelRequest(
        "appsec-review/worker-turn/1", "independent_verifier", "generalist", "generic", "4" * 64, "guidance",
        {"note": note}, (), "copilot", "model-a", "high", 32000, 8000, cell_id="cell-1")
    return replace(request, **changes)


class Provider:
    """Follows its script: raise an error, or give an answer that is valid (True) or not (False).

    Every valid answer differs, so a test sees where it came from. All invalid ones read the same.
    """

    def __init__(self, *script: BaseException | bool):
        self.script, self.paid, self.lock = list(script), [], threading.Lock()

    def __call__(self, request, *, timeout_seconds):
        with self.lock:
            self.paid.append(request)
            number, step = len(self.paid), self.script.pop(0) if self.script else True
        if isinstance(step, BaseException):
            raise step
        answer = {"answer": f"{id(self)}-{number}", "valid": True} if step else {"valid": False}
        return ModelResult(answer, input_tokens=100, output_tokens=10, raw_response="{}")


def _attempt(root: Path, number: int = 1, *, unit: str = UNIT, run_id: str = RUN, events=None):
    return unit_scope(run_root=root / RUN, job_id=JOB, repository_root=None, target_root=None, run_id=run_id,
                      attempt_id=f"attempt_{number:04d}", unit_id=unit, events=events)


def _ask(provider, *requests, reject: str | None = None) -> list[ModelResult]:
    infer, answers = recorded(provider), []
    for request in requests:
        answers.append(infer(request, timeout_seconds=5))
        if reject:
            answer_rejected(reject)
    return answers


def _converse(provider, *notes: str, repairs: int = 1, rule: str = "field missing", stop_after: int = 99) -> list:
    """One conversation as a cell holds it: every invalid answer is rejected and then repaired."""
    infer, steps = recorded(provider), []
    conversation_started()
    for note in notes or ("question",):
        request = _request(note)
        for repair in range(repairs + 1):
            try:
                answer = infer(request, timeout_seconds=5)
                valid, said = answer.proposal["valid"], json.dumps(answer.proposal)
            except ModelOutputError as error:
                answer, valid, said = error, False, error.raw_response
            steps.append((getattr(answer, "usage_source", None) or "provider", answer))
            if len(steps) == stop_after:
                raise KeyboardInterrupt
            if valid:
                break
            answer_rejected()
            request = replace(_request(note), repair_errors=(rule,), rejected_output=said,
                              remediation_attempt=repair + 1)
        else:
            conversation_ended(False, "cell-1")
            return steps
    conversation_ended(True, "cell-1")
    return steps


def _sources(steps: list) -> list[str]:
    return [source for source, _answer in steps]


def _ends(root: Path) -> list[Path]:
    return sorted((root / RUN / recording.RECORDINGS / JOB).glob("??/*.ended"))


def _files(root: Path) -> list[Path]:
    return sorted((root / RUN / recording.RECORDINGS / JOB).glob("??/*.json"))


def test_an_identical_request_of_a_later_attempt_costs_nothing(tmp_path):
    first, second = Provider(), Provider()
    with _attempt(tmp_path, 1):
        paid, = _ask(first, _request())
    with _attempt(tmp_path, 2):
        reused, repeated = _ask(second, _request(), _request())
    assert reused.proposal == paid.proposal and reused.input_tokens == 100
    assert reused.usage_source == "replay" and Usage.from_result(reused).actual["input_tokens"] in (0, None)
    # One recorded answer serves one call; the second identical call is a new question.
    assert repeated.usage_source == "provider" and len(second.paid) == 1
    stored = json.loads(_files(tmp_path)[0].read_text(encoding="utf-8"))
    assert "request" not in stored and stored["attempt_id"] == "attempt_0001"


def _part(provider, number: int, note: str) -> ModelResult:
    """Asks as a job does whose `cell_id` also numbers the requests of a batch."""
    return recorded(provider, cell="batch", conversation=f"batch:{number}")(
        _request(note, cell_id=f"batch:{number}"), timeout_seconds=5)


def test_the_place_of_a_question_in_its_batch_does_not_change_it(tmp_path):
    first, later = Provider(), Provider()
    with _attempt(tmp_path, 1):
        for number, note in enumerate(("dropped", "kept", "kept")):
            _part(first, number, note)
    with _attempt(tmp_path, 2):
        answers = [_part(later, number, "kept") for number in range(3)]
    # Two equal questions have an answer each; a third one is new.
    assert [answer.usage_source for answer in answers] == ["replay", "replay", "provider"]
    assert answers[0].proposal != answers[1].proposal


def test_an_answer_that_needed_a_retry_and_a_repair_is_reused_with_its_repair(tmp_path):
    def ask(provider):
        infer, sources, repair = recorded(provider, cell="batch", conversation="batch:1"), [], {}
        conversation_started()
        for retry in range(3):
            try:
                answer = infer(_request(cell_id=f"batch:1:retry{retry}", **repair), timeout_seconds=5)
            except ProviderError:
                continue
            sources.append(answer.usage_source)
            if answer.proposal["valid"]:
                break
            answer_rejected()
            repair = {"repair_errors": ("field missing",), "remediation_attempt": 1}
        conversation_ended(True)
        return sources

    with _attempt(tmp_path, 1):
        ask(Provider(ProviderError("busy"), False, True))
    later = Provider()
    with _attempt(tmp_path, 2):
        assert ask(later) == ["replay", "replay"]
    assert not later.paid


@pytest.mark.parametrize("changes", [
    {"task_input": {"note": "changed"}}, {"model": "model-b"}, {"provider": "other"}, {"guidance_text": "changed"},
    {"guidance_bundle_sha256": "5" * 64}, {"reasoning": "low"}, {"persona": "changed"}, {"cell_id": "cell-2"},
    {"transcript": ({"turn": 1},)}, {"max_output_tokens": 4000},
], ids=lambda changes: next(iter(changes)))
def test_a_changed_request_is_a_miss(tmp_path, changes):
    provider = Provider()
    with _attempt(tmp_path, 1):
        _ask(provider, _request())
    with _attempt(tmp_path, 2):
        answer, = _ask(provider, _request(**changes))
    assert answer.usage_source == "provider" and len(provider.paid) == 2


def test_changed_rendering_code_is_a_miss(tmp_path, monkeypatch):
    provider = Provider()
    with _attempt(tmp_path, 1):
        _ask(provider, _request())
    monkeypatch.setattr(cyber_filter, "review_user_text", lambda request: "rendered another way")
    with _attempt(tmp_path, 2):
        _ask(provider, _request())
    assert len(provider.paid) == 2


@pytest.mark.parametrize("failure", [
    ModelTimeout("late", code="deadline"), ProviderError("down", retryable=True, code="network"),
    ModelCancelled("stop"), ModelOutputError("declined", stop_reason="refusal"),
], ids=lambda failure: type(failure).__name__)
def test_a_failed_call_is_asked_again(tmp_path, failure):
    provider = Provider(failure)
    with _attempt(tmp_path, 1), pytest.raises(type(failure)):
        _ask(provider, _request())
    with _attempt(tmp_path, 2):
        answer, = _ask(provider, _request())
    assert answer.usage_source == "provider" and len(provider.paid) == 2


def test_a_stored_challenge_that_only_declines_is_asked_again_and_an_honest_one_is_not(tmp_path):
    def reply(text):
        return ModelResult({"action": "final", "result": {
            "schema": "appsec-review/club-blue-challenge/1", "challenges": [
                {"proposition_index": 0, "disposition": "unresolved", "scope_critique": text,
                 "alternative_explanation": text, "citations": ["A1"]}]}})

    stored = {"declined": reply("Target-specific assessment declined. Not assessed. Citations identify supplied scope only."),
              "honest": reply("The excerpt omits who sets `limit`, so the bound stays open.")}
    requests = [_request(note) for note in stored]
    with _attempt(tmp_path, 1):
        _ask(lambda request, *, timeout_seconds: stored[request.task_input["note"]], *requests)
    second = Provider()
    with _attempt(tmp_path, 2):
        _, honest = _ask(second, *requests)
    assert second.paid == [requests[0]]
    assert honest.proposal == stored["honest"].proposal


@pytest.mark.parametrize("reason", ["refused", "limit"])
def test_an_answer_its_caller_rejected_is_asked_again(tmp_path, reason):
    provider = Provider()
    with _attempt(tmp_path, 1):
        _ask(provider, _request(), reject=reason)
    with _attempt(tmp_path, 2):
        _ask(provider, _request())
    with _attempt(tmp_path, 3):
        answer, = _ask(provider, _request())
    assert len(provider.paid) == 2 and answer.usage_source == "replay"


@pytest.mark.parametrize("error, paid", [
    (ValueError("the text must not be empty"), 3), (IntegrityError("the answer names another area"), 3),
    (RuntimeError("the answer has no use here"), 3), (OwaspAssessmentError("every assessment failed"), 3),
    (OSError(errno.ENOSPC, "disk full"), 2), (ProviderError("the next call failed", code="network"), 2),
    # These stop the job for another reason than this answer.
    (ProviderOutageError("the provider is away"), 2), (VettingStoppedError("the next call failed"), 2),
    (JobStoppedByFaultError("another step failed twice"), 2),
], ids=lambda value: type(value).__name__)
@pytest.mark.parametrize("pooled", [False, True], ids=["in_the_unit", "in_a_pool"])
def test_an_answer_at_which_its_user_failed_is_asked_again(tmp_path, error, paid, pooled):
    provider, error = Provider(), copy.copy(error)

    def use(note: str, failure: Exception | None = None) -> None:
        _ask(provider, _request(note))
        if failure is not None:
            raise failure

    with pytest.raises(type(error)), _attempt(tmp_path, 1):
        use("kept")
        if pooled:
            with PublicationThreadPoolExecutor(max_workers=1) as pool:
                pool.submit(use, "failed", error).result()
        else:
            use("failed", error)
    with _attempt(tmp_path, 2):
        use("failed")
        use("kept")
    assert len(provider.paid) == paid


def test_a_refusal_in_the_answer_itself_is_asked_again_without_any_mark(tmp_path):
    refusal = ModelResult({"summary": "I cannot perform targeted vulnerability discovery or exploitability analysis."})
    with _attempt(tmp_path, 1):
        _ask(lambda request, *, timeout_seconds: refusal, _request())
    provider = Provider()
    with _attempt(tmp_path, 2):
        _ask(provider, _request())
    assert len(provider.paid) == 1


def test_a_refusal_stored_before_the_detector_knew_it_is_asked_again(tmp_path, monkeypatch):
    def reply(critique: str) -> ModelResult:
        return ModelResult({"schema": "appsec-review/club-blue-challenge/1", "challenges": [
            {"proposition_index": 0, "disposition": "unresolved", "scope_critique": critique,
             "alternative_explanation": "No alternative has been independently established by this review.",
             "citations": ["A1"]}]})

    stored = {"missed": reply("Vulnerability adjudication was not performed."),
              "honest": reply("The caller that sets the length is not shown.")}
    requests = [_request(note) for note in stored]

    def ask(provider):
        return _ask(provider, *requests)

    with monkeypatch.context() as earlier:
        earlier.setattr(recording, "is_json_embedded_cyber_refusal", lambda _reply: False)
        with _attempt(tmp_path, 1):
            ask(lambda request, *, timeout_seconds: stored[request.task_input["note"]])
        unused = Provider()
        with _attempt(tmp_path, 2):
            ask(unused)
        assert not unused.paid
    provider = Provider()
    with _attempt(tmp_path, 3):
        _, honest = ask(provider)
    assert provider.paid == [requests[0]]
    assert honest.proposal == stored["honest"].proposal


@pytest.mark.parametrize("invalid", [False, ModelOutputError("no JSON", raw_response="raw")], ids=["answer", "error"])
def test_a_repaired_conversation_is_reused_step_by_step(tmp_path, invalid):
    with _attempt(tmp_path, 1):
        paid = _converse(Provider(True, invalid, True), "turn 1", "turn 2", "turn 3")
    again = Provider()
    for number in (2, 3):
        with _attempt(tmp_path, number):
            reused = _converse(again, "turn 1", "turn 2", "turn 3")
        assert _sources(reused) == ["replay"] * 4 and not again.paid
        assert [getattr(answer, "proposal", None) for _source, answer in reused] == [
            getattr(answer, "proposal", None) for _source, answer in paid]
    end, = _ends(tmp_path)
    assert end.read_text() == f"valid {end.stem}\n"


@pytest.mark.parametrize("mark", [None, "", "fail", "failed\n", "failed " + "0" * 64 + ".0000\n"],
                         ids=["none", "empty", "cut", "no-name", "other-name"])
def test_a_stop_between_an_invalid_answer_and_its_repair_asks_only_the_repair(tmp_path, mark):
    with pytest.raises(KeyboardInterrupt), _attempt(tmp_path, 1):
        _converse(Provider(True, False), "turn 1", "turn 2", stop_after=2)
    assert not _ends(tmp_path)
    if mark is not None:
        invalid, = [path for path in _files(tmp_path) if not json.loads(path.read_text())["result"]["proposal"]["valid"]]
        invalid.with_suffix(".ended").write_text(mark)
    second = Provider()
    with _attempt(tmp_path, 2):
        steps = _converse(second, "turn 1", "turn 2")
    assert _sources(steps) == ["replay", "replay", "provider"]
    assert [request.remediation_attempt for request in second.paid] == [1]


def test_a_conversation_without_a_valid_answer_is_asked_again_until_one_comes(tmp_path):
    def attempt(number: int, *script: bool) -> list[str]:
        with _attempt(tmp_path, number):
            return _sources(_converse(Provider(*script), "turn 1", "turn 2"))

    assert attempt(1, True, False, False) == ["provider"] * 3
    # What the model says may be the same again, word for word.
    assert attempt(2, False, False) == ["replay", "provider", "provider"]
    assert attempt(3, False, True) == ["replay", "provider", "provider"]
    assert attempt(4) == ["replay"] * 3
    assert sorted(end.read_text().split()[0] for end in _ends(tmp_path)) == ["failed", "failed", "valid"]


def test_a_conversation_that_fails_later_is_asked_again_from_its_first_invalid_answer(tmp_path):
    with _attempt(tmp_path, 1):
        _converse(Provider(True, False, True, True, False, False), "turn 1", "turn 2", "turn 3", "turn 4")
    with _attempt(tmp_path, 2):
        steps = _converse(Provider(), "turn 1", "turn 2", "turn 3", "turn 4")
    assert _sources(steps) == ["replay", "provider", "provider", "provider"]


def test_changed_validation_code_asks_for_the_repair_again(tmp_path):
    with _attempt(tmp_path, 1):
        _converse(Provider(False))
    with _attempt(tmp_path, 2):
        steps = _converse(Provider(), rule="another rule")
    assert _sources(steps) == ["replay", "provider"]


def test_the_same_request_twice_in_a_conversation_gets_both_answers_in_order(tmp_path):
    """A cell whose repairs are used up starts over with its first request."""
    def cell(provider) -> list[str]:
        conversation_started()
        steps = []
        for _start in range(2):
            answer, = _ask(provider, _request())
            steps.append((answer.usage_source, answer))
            if not answer.proposal["valid"]:
                answer_rejected()
        conversation_ended(True, "cell-1")
        return steps

    with _attempt(tmp_path, 1):
        paid = cell(Provider(False, True))
    with _attempt(tmp_path, 2):
        reused = cell(Provider())
    assert _sources(reused) == ["replay"] * 2
    assert [answer.proposal for _source, answer in reused] == [answer.proposal for _source, answer in paid]


@pytest.mark.parametrize("error, end", [(None, "failed"), (ExecutionContractError("bug"), "failed"),
                                        (ModelCancelled("stop"), None), (KeyboardInterrupt(), None)],
                         ids=["finished", "failed", "cancelled", "killed"])
def test_a_unit_that_ends_decides_what_its_callers_left_open(tmp_path, error, end):
    try:
        with _attempt(tmp_path, 1):
            _ask(Provider(False), _request(), reject="invalid")
            if error is not None:
                raise error
    except (ExecutionContractError, ModelCancelled, KeyboardInterrupt):
        pass
    assert [path.read_text().split()[0] for path in _ends(tmp_path)] == ([end] if end else [])


def test_callers_without_a_cell_id_do_not_share_a_conversation(tmp_path):
    question, other = _request(cell_id=""), _request("other", cell_id="")
    repair = replace(question, repair_errors=("field missing",))

    def ask(provider):
        infer, sources = recorded(provider), []
        for request, valid in ((question, False), (repair, True), (other, True)):
            sources.append(infer(request, timeout_seconds=5).usage_source)
            if not valid:
                answer_rejected()
        return sources

    with _attempt(tmp_path, 1):
        assert ask(Provider(False)) == ["provider"] * 3
    documents = {json.loads(path.read_text())["after"] for path in _files(tmp_path)}
    assert documents == {None, _ends(tmp_path)[0].stem}
    with _attempt(tmp_path, 2):
        assert ask(Provider()) == ["replay"] * 3


def test_an_end_that_cannot_be_written_down_leaves_the_conversation_open(tmp_path, monkeypatch):
    events = []
    with _attempt(tmp_path, 1, events=lambda name, **fields: events.append((name, fields))):
        with monkeypatch.context() as patch:
            patch.setattr(recording.os, "replace", _full_disk)
            steps = _converse(Provider(False, False))
    assert len(steps) == 2 and [fields["fault"] for name, fields in events if name == "MODEL_RECORDING_FAULT"] == [
        "not_marked"]
    with _attempt(tmp_path, 2):
        assert _sources(_converse(Provider())) == ["replay", "replay"]  # and now it is known to have failed
    with _attempt(tmp_path, 3):
        assert _sources(_converse(Provider())) == ["provider"]


def test_a_reused_unreadable_answer_costs_nothing(tmp_path):
    unreadable = ModelOutputError("no JSON", raw_response="raw", usage={
        "input_tokens": 90, "output_tokens": 9, "cache_tokens": 0})
    with _attempt(tmp_path, 1):
        _converse(Provider(unreadable))
    engine = Execution(timeout_seconds=30, max_calls=1)
    with _attempt(tmp_path, 2), pytest.raises(ModelOutputError) as raised:
        engine.call(recorded(Provider()), _request(), timeout_seconds=5)
    assert raised.value.raw_response == "raw"
    receipt, = engine.receipts
    assert receipt.usage.source == "replay" and set(receipt.usage.actual.values()) == {None}


def test_a_rejection_does_not_reach_back_to_the_conversation_before(tmp_path):
    provider = Provider()
    with _attempt(tmp_path, 1):
        _ask(provider, _request())
        conversation_started()
        answer_rejected("limit")
    with _attempt(tmp_path, 2):
        _ask(provider, _request())
    assert len(provider.paid) == 1


def test_another_unit_does_not_get_the_answer(tmp_path):
    provider = Provider()
    with _attempt(tmp_path, 1):
        _ask(provider, _request())
    with _attempt(tmp_path, 2, unit="hunt_review.teams"):
        _ask(provider, _request())
    assert len(provider.paid) == 2


def test_units_that_share_a_queue_get_each_others_answers(tmp_path):
    provider, mine, other = Provider(), "validation.cell_01", "validation.cell_02"
    with _attempt(tmp_path, 1, unit=other):
        _ask(provider, _request())
    with _attempt(tmp_path, 1, unit=UNIT):
        _ask(provider, _request("of a unit outside the queue"))
    with _attempt(tmp_path, 2, unit=mine):
        recording.share_answers_with((mine, other))
        shared, outside = _ask(provider, _request(), _request("of a unit outside the queue"))
    assert (shared.usage_source, outside.usage_source) == ("replay", "provider")


def test_recordings_of_another_run_are_refused_once_and_visibly(tmp_path):
    provider, events = Provider(), []
    with _attempt(tmp_path, 1, run_id="2026-12-14-0009"):
        _ask(provider, _request("a"), _request("b"))
    with _attempt(tmp_path, 2, events=lambda name, **fields: events.append((name, fields))):
        _ask(provider, _request("a"), _request("b"))
    assert len(provider.paid) == 4
    refused, = [fields for name, fields in events if name == "MODEL_RECORDING_REUSE_REFUSED"]
    assert refused["recorded_run_id"] == "2026-12-14-0009"
    assert events[-1][1]["live"] == 2 and events[-1][1]["reused"] == 0


@pytest.mark.parametrize("folder", ["", "product-a"])
def test_a_new_run_never_sees_the_answers_of_the_run_before(tmp_path, folder):
    provider, runs = Provider(), tmp_path / "runs" / folder
    for run, attempt in ((RUN, 1), ("2026-12-15-0002", 1), (RUN, 2)):
        with unit_scope(run_root=runs / run, job_id=JOB, repository_root=None, target_root=None, run_id=run,
                        attempt_id=f"attempt_{attempt:04d}", unit_id=UNIT):
            answer, = _ask(provider, _request())
        assert answer.usage_source == ("replay" if attempt == 2 else "provider")
    assert len(provider.paid) == 2


def test_only_the_owner_can_read_an_answer_and_it_holds_no_prompt(tmp_path):
    before = os.umask(0)
    try:
        with _attempt(tmp_path):
            _ask(Provider(), _request("source of the target"))
    finally:
        os.umask(before)
    store = tmp_path / RUN / recording.RECORDINGS
    entries = [store, *store.rglob("*")]
    assert {(entry.is_dir(), entry.stat().st_mode & 0o777) for entry in entries} == {(True, 0o700), (False, 0o600)}
    assert not any(b"source of the target" in entry.read_bytes() for entry in entries if entry.is_file())
    # The report readers list only the job folder itself, where `record` puts files with requests.
    assert _files(tmp_path) and not list((store / JOB).glob("*.json"))


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores folder permissions")
def test_an_unwritable_run_folder_never_fails_the_call(tmp_path):
    provider, events = Provider(), []
    data = tmp_path / RUN / "data"
    data.mkdir(parents=True)
    data.chmod(0o500)
    try:
        with _attempt(tmp_path, events=lambda name, **fields: events.append((name, fields))):
            answers = _ask(provider, _request("a"), _request("b"))
    finally:
        data.chmod(0o700)
    assert [answer.usage_source for answer in answers] == ["provider"] * 2 and len(provider.paid) == 2
    assert "Permission denied" in events[0][1]["reason"] and events[-1][1]["not_recorded"] == 2


def _write_answers(root: Path, unit: str, barrier) -> None:
    barrier.wait(timeout=20)
    with _attempt(root, unit=unit), PublicationThreadPoolExecutor(max_workers=4) as pool:
        infer = recorded(Provider())
        requests = [_request(str(number), cell_id=f"cell-{number}") for number in range(20)]
        for answer in [pool.submit(infer, request, timeout_seconds=5) for request in requests]:
            answer.result()


def test_processes_and_threads_that_write_at_once_lose_nothing(tmp_path):
    units = (UNIT, "hunt_review.teams", "triage.lead_severity", "decision_audit.teams")
    context = multiprocessing.get_context("fork")
    barrier = context.Barrier(len(units))
    writers = [context.Process(target=_write_answers, args=(tmp_path, unit, barrier)) for unit in units]
    for writer in writers:
        writer.start()
    for writer in writers:
        writer.join(timeout=30)
    assert [writer.exitcode for writer in writers] == [0] * len(units)
    assert len(_files(tmp_path)) == 20 * len(units) and not list(tmp_path.rglob("*.pending"))
    provider = Provider()
    for unit in units:
        with _attempt(tmp_path, 2, unit=unit):
            for number in range(20):
                conversation_started()
                assert _ask(provider, _request(str(number), cell_id=f"cell-{number}"))
    assert not provider.paid


def test_telemetry_marks_a_reused_answer_and_counts_no_tokens(tmp_path):
    for attempt in (1, 2):
        with _attempt(tmp_path, attempt):
            call_model(recorded(Provider()), _request(), timeout_seconds=5, run_root=tmp_path / RUN, run_id=RUN,
                       job_id=JOB, attempt_id=f"attempt_{attempt:04d}", step_id="lead_review", task_id="teams")
    rows, _ = PipelineLog(tmp_path / RUN).read()
    paid, reused = (row["details"] for row in rows if row["event_type"] == "MODEL_CALL_COMPLETED")
    assert (paid["execution_mode"], paid["input_tokens"]) == ("inference", 100)
    assert (reused["execution_mode"], reused["input_tokens"], reused["output_tokens"]) == ("replay", None, None)
    assert reused["usage_unavailable_reason"] == "recorded_replay"


def test_renewed_answers_are_not_used_by_that_attempt_or_a_later_one(tmp_path, monkeypatch):
    first, second, third = Provider(), Provider(), Provider()
    with _attempt(tmp_path, 1):
        _ask(first, _request("a"), _request("b"))
    monkeypatch.setenv(MODE_ENVIRONMENT, "renew")
    with _attempt(tmp_path, 2):
        renewed, = _ask(second, _request("a"))
    # The worker of the same attempt died: its own answers are the new ones.
    with _attempt(tmp_path, 2):
        assert _ask(second, _request("a"))[0].proposal == renewed.proposal
    monkeypatch.setenv(MODE_ENVIRONMENT, "reuse")
    with _attempt(tmp_path, 3):
        answers = _ask(third, _request("a"), _request("b"))
    assert len(second.paid) == 1 and answers[0].proposal == renewed.proposal
    assert [answer.usage_source for answer in answers] == ["replay", "provider"]


def test_a_renewal_that_cannot_be_written_down_stops_the_unit(tmp_path, monkeypatch):
    provider = Provider()
    with _attempt(tmp_path, 1):
        _ask(provider, _request())
    monkeypatch.setenv(MODE_ENVIRONMENT, "renew")
    monkeypatch.setattr(recording.os, "link", _full_disk)
    with pytest.raises(ExecutionContractError), _attempt(tmp_path, 2):
        pytest.fail("the unit must not start")


def _full_disk(*_args, **_kwargs):
    raise OSError(errno.ENOSPC, "No space left on device")


def test_a_full_disk_never_costs_a_paid_answer(tmp_path, monkeypatch):
    provider, events = Provider(), []
    monkeypatch.setattr(recording.os, "link", _full_disk)
    with _attempt(tmp_path, 1, events=lambda name, **fields: events.append((name, fields))):
        answers = _ask(provider, *(_request(str(number)) for number in range(5)))
    assert len(answers) == 5 and all(answer.usage_source == "provider" for answer in answers)
    faults = [fields for name, fields in events if name == "MODEL_RECORDING_FAULT"]
    assert len(faults) == 3 and "No space left on device" in faults[0]["reason"]
    assert events[-1][0] == "MODEL_RECORDING_SUMMARY" and events[-1][1]["not_recorded"] == 5
    assert not list(tmp_path.rglob("*.pending"))


def test_an_answer_or_request_beyond_the_recording_bounds_is_returned_but_not_recorded(tmp_path):
    large = ModelResult({"text": "x" * (recording._RESPONSE_BYTES + 1)})
    with _attempt(tmp_path, 1):
        assert _ask(lambda request, *, timeout_seconds: large, _request())[0].proposal == large.proposal
        assert _ask(Provider(), _request("y" * (recording._RESPONSE_BYTES + 1)))[0].usage_source == "provider"
    assert _files(tmp_path) == []


def test_the_sequence_bound_ends_recording_not_the_call(tmp_path, monkeypatch):
    monkeypatch.setattr(recording, "_MAX_SEQUENCE", 2)
    provider = Provider()
    with _attempt(tmp_path, 1):
        _ask(provider, *[_request()] * 4)
    assert len(provider.paid) == 4 and len(_files(tmp_path)) == 2


def _truncate(path):
    path.write_bytes(path.read_bytes()[:-40])


def _empty(path):
    path.write_bytes(b"")


def _edit(path):
    document = json.loads(path.read_text(encoding="utf-8"))
    document["result"]["proposal"] = {"answer": "forged"}
    path.write_text(json.dumps(document), encoding="utf-8")


def _folder(path):
    path.unlink()
    path.mkdir()


@pytest.mark.parametrize("damage", [_truncate, _empty, _edit, _folder], ids=lambda damage: damage.__name__)
def test_a_damaged_recording_is_a_miss(tmp_path, damage):
    provider, events = Provider(), []
    with _attempt(tmp_path, 1):
        _ask(provider, _request())
    damage(_files(tmp_path)[0])
    with _attempt(tmp_path, 2, events=lambda name, **fields: events.append((name, fields))):
        answer, = _ask(provider, _request())
    assert answer.usage_source == "provider" and events[-1][1]["damaged"] == 1
    with _attempt(tmp_path, 3):
        assert _ask(provider, _request())[0].proposal == answer.proposal


def test_an_answer_changed_by_secret_redaction_is_asked_again(tmp_path):
    secret = "ghp_" + "a1B2" * 9
    calls = []

    def provider(request, *, timeout_seconds):
        calls.append(request)
        return ModelResult({"quote": f"token = {secret}"})

    for number in (1, 2):
        with _attempt(tmp_path, number):
            assert secret in _ask(provider, _request())[0].proposal["quote"]
    assert len(calls) == 2 and secret not in "".join(path.read_text() for path in _files(tmp_path))


def test_an_answer_of_a_fallback_model_keeps_that_attribution(tmp_path):
    fallback = {"refused_model": "model-a", "answered_by": "model-b"}
    with _attempt(tmp_path, 1):
        _ask(lambda request, *, timeout_seconds: ModelResult({"ok": True}, refusal_fallback=fallback), _request())
    with _attempt(tmp_path, 2):
        answer, = _ask(lambda *args, **kwargs: pytest.fail("asked again"), _request())
    assert answer.refusal_fallback == fallback


def test_a_restarted_worker_of_the_same_attempt_continues_from_its_own_answers(tmp_path):
    first, second = Provider(), Provider()
    with _attempt(tmp_path, 1):
        paid = _ask(first, _request("turn 1"), _request("turn 2"))
    with _attempt(tmp_path, 1):
        answers = _ask(second, _request("turn 1"), _request("turn 2"), _request("turn 3"))
    assert [item.proposal for item in answers[:2]] == [item.proposal for item in paid] and len(second.paid) == 1


def test_a_compact_recording_can_still_be_replayed(tmp_path, monkeypatch):
    with _attempt(tmp_path, 1):
        paid, = _ask(Provider(), _request())
    monkeypatch.setenv(MODE_ENVIRONMENT, "replay")
    monkeypatch.setenv(REPLAY_ENVIRONMENT, str(tmp_path / RUN / recording.RECORDINGS))
    with _attempt(tmp_path / "elsewhere", 1):
        answer, = _ask(lambda *args, **kwargs: pytest.fail("asked again"), _request())
        assert answer.proposal == paid.proposal
        with pytest.raises(recording.ModelReplayMiss):
            _ask(lambda *args, **kwargs: pytest.fail("asked again"), _request("unknown"))


def test_the_event_log_shows_what_a_unit_reused(tmp_path):
    with _attempt(tmp_path, 1):
        _ask(Provider(), _request("a"), _request("b"))
    log = EventLog(tmp_path / "events.jsonl")
    with _attempt(tmp_path, 2, events=log.write):
        _ask(Provider(), _request("a"), _request("b"), _request("c"))
    summary, = [json.loads(line) for line in (tmp_path / "events.jsonl").read_text().splitlines()]
    assert summary["event"] == "MODEL_RECORDING_SUMMARY" and summary["unit_id"] == UNIT
    assert (summary["mode"], summary["reused"], summary["live"], summary["recorded"]) == ("reuse", 2, 1, 1)


def test_two_units_at_once_file_every_answer_under_their_own_unit(tmp_path):
    """The club verification runs beside the lanes, and GraphRunner runs jobs side by side."""
    provider, both_open = Provider(), threading.Barrier(2, timeout=5)

    def unit(name: str) -> None:
        with _attempt(tmp_path, 1, unit=name):
            both_open.wait()
            _ask(provider, _request(f"{name} itself"))
            with PublicationThreadPoolExecutor(4) as pool:
                list(pool.map(lambda number: _ask(provider, _request(f"{name} pool {number}")), range(12)))
            both_open.wait()

    with ThreadPoolExecutor(2) as pool:
        list(pool.map(unit, ("hunt_review.teams", "lead_review.teams")))
    by_unit = {}
    for path in _files(tmp_path):
        document = json.loads(path.read_text(encoding="utf-8"))
        by_unit.setdefault(document["unit_id"], set()).add(document["key"])
    assert by_unit == {name: {recording.request_key(_request(note))[0] for note in
                              [f"{name} itself", *(f"{name} pool {number}" for number in range(12))]}
                       for name in ("hunt_review.teams", "lead_review.teams")}


def test_a_thread_that_outlives_its_unit_keeps_filing_under_it(tmp_path):
    provider, next_unit_open = Provider(), threading.Event()

    def late() -> None:
        assert next_unit_open.wait(timeout=5)
        _ask(provider, _request("late"))

    with PublicationThreadPoolExecutor(1) as pool:
        with _attempt(tmp_path, 1, unit="scope.accept_manifest"):
            future = pool.submit(late)
        with _attempt(tmp_path, 1, unit="scope.assemble_scope"):
            next_unit_open.set()
            future.result(timeout=5)
    document = json.loads(_files(tmp_path)[0].read_text(encoding="utf-8"))
    assert document["unit_id"] == "scope.accept_manifest"


def test_a_thread_without_a_unit_is_filed_only_when_one_unit_runs(tmp_path):
    provider = Provider()

    def outside(note: str) -> None:
        thread = threading.Thread(target=_ask, args=(provider, _request(note)))
        thread.start()
        thread.join(timeout=5)

    with _attempt(tmp_path, 1, unit="scope.accept_manifest"):
        outside("alone")
        with _attempt(tmp_path, 1, unit="scope.assemble_scope"):
            outside("ambiguous")
    documents = [json.loads(path.read_text(encoding="utf-8")) for path in _files(tmp_path)]
    assert [item["unit_id"] for item in documents] == ["scope.accept_manifest"] and len(provider.paid) == 2
