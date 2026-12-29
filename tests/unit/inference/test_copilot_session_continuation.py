"""A later turn of a conversation continues its Copilot session; what is asked and recorded stays the same.

The fake runtime keeps a session as the real one does: only in `events.jsonl` below its configuration directory.
"""
from __future__ import annotations

import asyncio
from dataclasses import replace
import json
from pathlib import Path
import sys
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.config.inference_settings import parse_inference_settings
from appsec_review.inference import _copilot_worker, copilot_sdk, worker_scope
from appsec_review.inference.conversation import _update, apply_update
from appsec_review.inference.errors import ExecutionLimit, ModelOutputError, ModelTimeout, ProviderError
from appsec_review.inference.execution import CallContext, Execution
from appsec_review.inference.recording import MODE_ENVIRONMENT, RECORDINGS, recorded, unit_scope
from appsec_review.inference.request import ReviewModelRequest, review_user_text

RUN, JOB = "2026-12-15-0001", "job_inference_security_review"
OPUS, NEON = "claude-opus-5.6", "gemini-4-neon"
SCHEMA = "appsec-review/worker-turn/1"
ROOT = Path(__file__).parents[3]


@pytest.fixture
def runtime(monkeypatch, tmp_path):
    """Copilot, as far as the adapter sees it. `script` holds what the next sends do; the default is an answer."""
    package, session, events = (ModuleType(name) for name in
                                ("copilot", "copilot.session", "copilot.session_events"))
    session.ModelCapabilitiesOverride = session.ModelLimitsOverride = SimpleNamespace
    session.PermissionDecisionUserNotAvailable = lambda: SimpleNamespace(kind="user-not-available")
    for name in ("RawSessionEventData", "AssistantMessageData", "AssistantUsageData", "SessionErrorData",
                 "SessionWarningData"):
        setattr(events, name, type(name, (SimpleNamespace,), {}))
    state = SimpleNamespace(script=[], sends=[], open=0, sessions=0, directories=[], resume_error=None,
                            input_tokens=1000)

    class Session:
        def __init__(self, options, session_id, resumed):
            self.options, self.session_id, self.resumed = options, session_id, resumed
            self.file = Path(options["config_directory"], "session-state", session_id, "events.jsonl")
            state.open += 1
            state.directories.append(Path(options["config_directory"]))

        def write(self, **event):
            self.file.parent.mkdir(parents=True, exist_ok=True)
            with self.file.open("a", encoding="utf-8", newline="\n") as stream:
                stream.write(json.dumps(event) + "\n")

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            self.write(type="session.shutdown")
            state.open -= 1

        async def abort(self):
            pass

        async def send_and_wait(self, prompt, *, timeout):
            before = [json.loads(line) for line in self.file.read_text(encoding="utf-8").splitlines()] \
                if self.file.exists() else []
            self.write(type="user.message", text=prompt)
            seen = [item["text"] for item in before if item["type"] == "user.message"] + [prompt]
            state.sends.append(SimpleNamespace(
                text=prompt, seen=seen, model=self.options["model"], resumed=self.resumed,
                answers=[item["text"] for item in before if item["type"] == "assistant.message"]))
            number, step = len(state.sends), state.script.pop(0) if state.script else None
            if isinstance(step, BaseException):
                raise step
            if isinstance(step, SimpleNamespace):
                self.options["on_event"](SimpleNamespace(agent_id=None, data=events.SessionErrorData(**vars(step))))
                raise Exception("Session error: refused")
            text = step or json.dumps({"schema": SCHEMA, "action": "retrieve", "answer": number})
            self.write(type="assistant.message", messageId=f"message-{number}", text=text)
            self.options["on_event"](SimpleNamespace(agent_id=None, data=events.AssistantUsageData(
                model=self.options["model"], input_tokens=state.input_tokens, output_tokens=number,
                cache_read_tokens=5)))
            return SimpleNamespace(data=events.AssistantMessageData(
                content=text, message_id=f"message-{number}", model=self.options["model"], tool_requests=None))

    class Client:
        def __init__(self, **_options):
            pass

        async def start(self):
            pass

        async def stop(self):
            pass

        async def ping(self):
            pass

        async def get_auth_status(self):
            return SimpleNamespace(isAuthenticated=True)

        async def delete_session(self, _session_id):
            pass

        async def list_models(self):
            return [SimpleNamespace(id=name, policy=SimpleNamespace(state="enabled"), billing=None,
                                    supported_reasoning_efforts=["high"], capabilities=None)
                    for name in (OPUS, NEON)]

        async def create_session(self, **options):
            state.sessions += 1
            return Session(options, f"session-{state.sessions}", False)

        async def resume_session(self, session_id, **options):
            if state.resume_error:
                raise state.resume_error
            assert Path(options["config_directory"], "session-state", session_id, "events.jsonl").is_file()
            return Session(options, session_id, True)

    package.CopilotClient = Client
    for module in (package, session, events):
        monkeypatch.setitem(sys.modules, module.__name__, module)
    monkeypatch.setenv("APPSEC_COPILOT_HOME", str(tmp_path))
    monkeypatch.setattr(_copilot_worker.tempfile, "tempdir", str(tmp_path))
    yield state
    assert state.open == 0 and not [path for path in state.directories if path.exists()]


def _request(turn: int, *, cell: str = "cell-1", note: str = "question", **changes: Any) -> ReviewModelRequest:
    """Turn `turn` of a cell: a growing transcript, a counter, and a protocol that is shorter after turn 1."""
    protocol = {"calls_left": 9 - turn, "forms": ["short"] if turn > 1 else [{"name": "find", "long": "x" * 50}]}
    if turn == 1:
        protocol["first_turn_only"] = True
    request = ReviewModelRequest(
        SCHEMA, "independent_verifier", "generalist", "generic", "4" * 64, "guidance",
        {"note": note, "package": f"{cell} " + "source line\n" * 400, "turn_protocol": protocol},
        tuple({"turn": number, "result": f"{cell} row {number}"} for number in range(1, turn)),
        "copilot-sdk", OPUS, "high", 100_000, 8_000, cell_id=cell)
    return replace(request, **changes)


def _execution(run_root: Path | None = None, *, max_calls: int = 9) -> Execution:
    context = CallContext(run_root, RUN, JOB, "attempt_0001", "unit", "propose") if run_root is not None else None
    return Execution(timeout_seconds=60, max_calls=max_calls, context=context, sleep=lambda _seconds: None)


def _stood(sent: SimpleNamespace) -> Any:
    """The request that stands for the model after everything it has read in this session."""
    first, *updates = (json.loads(text) for text in sent.seen)
    for update in updates:
        first = apply_update(first, update)
    return first


def _check(runtime, *asked: ReviewModelRequest) -> None:
    assert len(runtime.sends) == len(asked)
    for sent, request in zip(runtime.sends, asked, strict=True):
        assert _stood(sent) == json.loads(review_user_text(request)) and sent.model == request.model
        if not sent.resumed:
            assert sent.seen == [review_user_text(request)]


def _resumed(runtime) -> list[bool]:
    return [sent.resumed for sent in runtime.sends]


def test_a_later_turn_sends_only_what_changed(runtime):
    asked, execution = [_request(turn) for turn in range(1, 5)], _execution()
    with worker_scope():
        results = [execution.call(copilot_sdk.send, request, timeout_seconds=30) for request in asked]

    _check(runtime, *asked)
    assert _resumed(runtime) == [False, True, True, True] and runtime.sessions == 1
    assert all(len(sent.text) < 1500 and "source line" not in sent.text for sent in runtime.sends[1:])
    assert json.loads(runtime.sends[2].text)["append_to_transcript"] == [{"turn": 2, "result": "cell-1 row 2"}]
    # Each turn counts the tokens of its own send, once.
    assert [(item.usage.input_tokens, item.usage.output_tokens, item.usage.cache_tokens)
            for item in execution.receipts] == [(1000, number, 5) for number in range(1, 5)]
    assert [result.proposal["answer"] for result in results] == [1, 2, 3, 4]


def test_a_cell_that_numbers_its_turns_is_one_conversation_and_its_last_round_a_changed_contract(runtime):
    def asked(turn: int, part: int, **contract: Any) -> ReviewModelRequest:
        request = _request(turn, cell=f"owasp:batch-1:assessor:{turn}:0:part{part}")
        package = {"package": "row\n" * 400, "contract": {"actions": ["retrieve", "final"], **contract}}
        return replace(request, task_input={**request.task_input, **package}, transcript=tuple(
            {"turn": number, "result": "row"} for number in range(1, turn)))

    requests, execution = [asked(1, 1), asked(2, 1), asked(3, 1, actions=["final"], last_round="Answer."),
                           asked(4, 2)], _execution()
    with worker_scope():
        for request in requests:
            execution.call(copilot_sdk.send, request, timeout_seconds=30)

    _check(runtime, *requests)
    assert _resumed(runtime) == [False, True, True, False]
    assert json.loads(runtime.sends[2].text)["set"]["/task_input/contract"] == {
        "actions": ["final"], "last_round": "Answer."}


def test_the_recorded_answers_are_the_same_with_and_without_a_continued_session(runtime, tmp_path, monkeypatch):
    monkeypatch.setenv(MODE_ENVIRONMENT, "reuse")
    asked, names, hashes = [_request(turn) for turn in range(1, 4)], [], []
    for number, continued in enumerate((True, False)):
        root = tmp_path / str(number) / RUN
        (root / "data" / "configuration").mkdir(parents=True)
        (root / "data" / "configuration" / "resolved.json").write_text(
            json.dumps({"inference": parse_inference_settings({"continue_copilot_sessions": continued}).view()}))
        execution = _execution(root)
        with unit_scope(run_root=root, job_id=JOB, repository_root=None, target_root=None, run_id=RUN,
                        attempt_id="attempt_0001", unit_id="unit", events=None):
            for request in asked:
                execution.call(recorded(copilot_sdk.send), request, timeout_seconds=30)
        names.append(sorted(path.name for path in (root / RECORDINGS / JOB).glob("??/*.json")))
        hashes.append([item.request_sha256 for item in execution.receipts])
    _check(runtime, *asked, *asked)
    assert _resumed(runtime) == [False, True, True, False, False, False]
    assert len(names[0]) == 3 and names[0] == names[1] and hashes[0] == hashes[1]


def test_the_first_live_turn_after_recorded_ones_is_sent_whole(runtime, tmp_path, monkeypatch):
    monkeypatch.setenv(MODE_ENVIRONMENT, "reuse")
    for attempt, turns in ((1, 2), (2, 4)):
        execution = _execution(tmp_path / RUN)
        with unit_scope(run_root=tmp_path / RUN, job_id=JOB, repository_root=None, target_root=None, run_id=RUN,
                        attempt_id=f"attempt_{attempt:04d}", unit_id="unit", events=None):
            sources = [execution.call(recorded(copilot_sdk.send), _request(turn), timeout_seconds=30).usage_source
                       for turn in range(1, turns + 1)]
    assert sources == ["replay", "replay", "provider", "provider"]
    _check(runtime, *(_request(turn) for turn in range(1, 5)))
    assert _resumed(runtime) == [False, True, False, True]


@pytest.mark.parametrize("failure, raised", [
    (TimeoutError(), (ModelTimeout, TimeoutError)),
    (RuntimeError("Session was disconnected"), Exception),
    (SimpleNamespace(error_type="network", message="upstream failed", status_code=503), ProviderError),
    (asyncio.CancelledError(), BaseException),
], ids=["timeout", "error", "provider", "cancelled"])
def test_after_a_failure_the_same_turn_is_sent_whole_in_a_new_session(runtime, failure, raised):
    execution = _execution()
    execution.call(copilot_sdk.send, _request(1), timeout_seconds=30)
    runtime.script = [failure]
    with pytest.raises(raised):
        execution.call(copilot_sdk.send, _request(2), timeout_seconds=30)
    for turn in (2, 3):
        execution.call(copilot_sdk.send, _request(turn), timeout_seconds=30)
    _check(runtime, _request(1), _request(2), _request(2), _request(3))
    assert _resumed(runtime) == [False, True, False, True]
    assert [item.usage.output_tokens for item in execution.receipts] == [1, None, 3, 4]


def test_an_unreadable_answer_does_not_enter_the_conversation(runtime):
    execution = _execution()
    execution.call(copilot_sdk.send, _request(1), timeout_seconds=30)
    runtime.script = ["not an answer"]
    with pytest.raises(ModelOutputError):
        execution.call(copilot_sdk.send, _request(2), timeout_seconds=30)
    repair = _request(2, repair_errors=("not JSON",), rejected_output="not an answer", remediation_attempt=1)
    execution.call(copilot_sdk.send, repair, timeout_seconds=30)
    execution.call(copilot_sdk.send, _request(3), timeout_seconds=30)
    _check(runtime, _request(1), _request(2), repair, _request(3))
    assert _resumed(runtime) == [False, True, True, True]
    assert all(sent.answers == runtime.sends[1].answers for sent in runtime.sends[2:])


def test_a_repair_follows_the_rejected_answer_and_the_turn_after_it_does_not(runtime):
    execution, repairs = _execution(), [
        _request(2, repair_errors=(rule,), rejected_output="{}", remediation_attempt=number)
        for number, rule in enumerate(("field missing", "still missing"), start=1)]
    asked = [_request(1), _request(2), *repairs, _request(3)]
    for request in asked:
        execution.call(copilot_sdk.send, request, timeout_seconds=30)
    _check(runtime, *asked)
    assert [len(sent.answers) for sent in runtime.sends] == [0, 1, 2, 1, 1]
    assert "repair" not in _stood(runtime.sends[-1])


def test_the_model_that_takes_over_after_a_refusal_gets_the_whole_text_once(runtime, tmp_path):
    execution = _execution(tmp_path)
    runtime.script = [None, ProviderError("blocked", code="content_filter")]
    for turn in (1, 2, 3):
        execution.call(copilot_sdk.send, _request(turn), timeout_seconds=30)
    _check(runtime, _request(1), _request(2), _request(2, model=NEON), _request(3, model=NEON))
    assert _resumed(runtime) == [False, True, False, True]
    assert runtime.sends[-1].answers == [json.dumps({"schema": SCHEMA, "action": "retrieve", "answer": 3})]


def test_no_conversation_sees_another_one(runtime):
    first, second = _execution(), _execution()
    asked = []
    with worker_scope():
        for turn in (1, 2, 3):
            for execution, cell in ((first, "cell-1"), (second, "cell-2")):
                asked.append(_request(turn, cell=cell))
                execution.call(copilot_sdk.send, asked[-1], timeout_seconds=30)
        # The same execution with another cell, or another question of the same cell, starts again.
        for request in (_request(4, cell="cell-3"), _request(4, note="another question")):
            asked.append(request)
            first.call(copilot_sdk.send, request, timeout_seconds=30)
    _check(runtime, *asked)
    assert _resumed(runtime) == [False, False, True, True, True, True, False, False]
    for sent, request in zip(runtime.sends, asked, strict=True):
        others = {"cell-1", "cell-2", "cell-3"} - {request.cell_id}
        assert not [cell for cell in others if any(cell in text for text in sent.seen)]


@pytest.mark.parametrize("refused", [
    SimpleNamespace(error_type="query", message="invalid history", status_code=400),
    SimpleNamespace(error_type="query", message="prompt is too long: context length exceeded", status_code=413),
], ids=["request", "context"])
def test_a_request_the_provider_refuses_as_a_continuation_is_sent_whole_once(runtime, refused):
    execution = _execution()
    execution.call(copilot_sdk.send, _request(1), timeout_seconds=30)
    runtime.script = [refused]
    execution.call(copilot_sdk.send, _request(2), timeout_seconds=30)
    _check(runtime, _request(1), _request(2), _request(2))
    assert _resumed(runtime) == [False, True, False] and len(execution.receipts) == 2
    runtime.script = [refused, refused]
    with pytest.raises((ProviderError, ExecutionLimit)):
        execution.call(copilot_sdk.send, _request(3), timeout_seconds=30)
    assert _resumed(runtime)[3:] == [True, False]


def test_a_session_that_cannot_be_reopened_is_replaced(runtime):
    execution = _execution()
    execution.call(copilot_sdk.send, _request(1), timeout_seconds=30)
    runtime.resume_error = RuntimeError("Session file is corrupted")
    execution.call(copilot_sdk.send, _request(2), timeout_seconds=30)
    _check(runtime, _request(1), _request(2))
    assert _resumed(runtime) == [False, False]


def test_a_conversation_that_would_pass_the_input_limit_starts_again(runtime):
    execution, runtime.input_tokens = _execution(), 99_900
    for turn in (1, 2):
        execution.call(copilot_sdk.send, _request(turn), timeout_seconds=30)
    _check(runtime, _request(1), _request(2))
    assert _resumed(runtime) == [False, False]


@pytest.mark.parametrize("change", [
    {"role": "other"}, {"task": {"note": "other"}}, {"transcript": [{"turn": 1, "result": "shortened"}, {"turn": 2}]},
    {"transcript": [{"turn": 1}]}, {},
], ids=["role", "task", "rewritten", "same", "nothing"])
def test_only_the_next_turn_of_the_same_request_is_an_update(change):
    old = {"role": "verifier", "task": {"note": "question"}, "transcript": [{"turn": 1}]}
    assert _update(old, {**old, **change}) is None


def test_the_setting_leaves_the_resolved_configuration_of_earlier_runs_alone(tmp_path):
    source = (ROOT / "appsec-review.toml").read_text(encoding="utf-8")
    assert "continue_copilot_sessions" not in json.dumps(json.loads(
        load_config(ROOT / "appsec-review.toml", profile="dev").resolved_json)["inference"])
    assert parse_inference_settings({}).continue_copilot_sessions is True
    assert parse_inference_settings({"continue_copilot_sessions": False}).view()["continue_copilot_sessions"] is False
    with pytest.raises(ValueError, match="continue_copilot_sessions"):
        parse_inference_settings({"continue_copilot_sessions": "no"})
    assert source.count("[inference]") == 1
