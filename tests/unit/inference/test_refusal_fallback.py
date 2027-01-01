"""A refused Copilot request goes unchanged to the next configured model, and only then."""
from __future__ import annotations

from dataclasses import asdict, fields, replace
import errno
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config.inference_settings import DEFAULT_REFUSAL_FALLBACK_MODELS, parse_inference_settings
from appsec_review.inference import RefusalFallback, copilot_sdk, recording
from appsec_review.inference.errors import (
    ExecutionLimit, FailureCategory, ModelOutputError, ModelTimeout, ProviderError, process_limit_error,
)
from appsec_review.inference.execution import CallContext, Execution, RetryPolicy
from appsec_review.inference.refusal_fallback import (
    answered_by_author, fallback_request, independent_first, refusal_fallback_of, resolve_refusal_fallback_models, with_refusals,
)
from appsec_review.inference.request import FixedTextRequest, ModelRequest, ModelResult, plan_prompt
from appsec_review.observability.events import PipelineLog
from appsec_review.observability.telemetry import refusal_fallback_metrics

OPUS, NEON, HELIUM, HYDROGEN, OPUS_55 = (
    "claude-opus-5.6", "gemini-4-neon", "gemini-helium", "gemini-4-hydrogen", "claude-opus-5.5")
ORDER = (NEON, HELIUM, HYDROGEN, OPUS_55)
OPUS_56_REFUSAL = "The model returned no content because the response was blocked by content filtering."
SCHEMA = "appsec-review/target-analysis-proposal/2"
ANSWER = {"schema": SCHEMA, "component_proposals": [], "build_recipes": []}


def _request(model: str = OPUS, *, provider: str = "copilot-sdk", reasoning: str = "high",
             output: int = 32_768) -> ModelRequest:
    return ModelRequest(
        schema=SCHEMA, persona="native-engineer", role="build-engineer", guidance="Plan the build.",
        summary={"files": ["CMakeLists.txt"]}, allowed_scanners=(), allowed_build_systems=("cmake",),
        allowed_components=(), allowed_paths=("CMakeLists.txt",), allowed_build_units=(), provider=provider,
        model=model, reasoning=reasoning, max_input_tokens=200_000, max_output_tokens=output)


def _refusal(*, retryable: bool = False) -> ProviderError:
    return ProviderError(OPUS_56_REFUSAL, retryable=retryable, code="content_filter")


class _Models:
    """Scripted models: each call takes the model's next action, the last one repeats."""

    def __init__(self, **actions: Any) -> None:
        self.actions = {name.replace("_", "-").replace("55", "5.5").replace("56", "5.6"): value
                        for name, value in actions.items()}
        self.seen: list[ModelRequest] = []

    @property
    def models(self) -> list[str]:
        return [request.model for request in self.seen]

    def __call__(self, request: ModelRequest, *, timeout_seconds: float) -> ModelResult:
        self.seen.append(request)
        action = self.actions.get(request.model, ANSWER)
        if isinstance(action, list):
            action = action.pop(0) if len(action) > 1 else action[0]
        if isinstance(action, BaseException):
            raise action
        return ModelResult(action, input_tokens=10, output_tokens=5, served_model=request.model,
                           served_provider=request.provider)


def _refusing(count: int) -> dict[str, Any]:
    names = dict(zip(ORDER, ("gemini_4_neon", "gemini_helium", "gemini_4_hydrogen", "claude_opus_55"),
                     strict=True))
    return {"claude_opus_56": _refusal(), **{names[model]: _refusal() for model in ORDER[:count]}}


def _execution(run_root: Path | None = None, *, max_calls: int = 1, **options: Any) -> Execution:
    context = CallContext(run_root, "2026-12-23-0001", "job_target_analysis_plan", "attempt_0001",
                          "plan", "propose") if run_root is not None else None
    return Execution(timeout_seconds=60, max_calls=max_calls, context=context, sleep=lambda _s: None, **options)


def test_the_shipped_order_is_the_one_the_owner_asked_for() -> None:
    assert DEFAULT_REFUSAL_FALLBACK_MODELS == ORDER


@pytest.mark.parametrize("refusing", range(4))
def test_each_model_gets_the_same_request_until_one_answers(refusing: int, tmp_path: Path) -> None:
    models, asked = _Models(**_refusing(refusing)), _request()
    execution = _execution(tmp_path)

    result = execution.call(models, asked, timeout_seconds=30)

    assert models.models == [OPUS, *ORDER[:refusing + 1]]
    assert all(replace(sent, model=asked.model) == asked for sent in models.seen)
    assert result.served_model == ORDER[refusing]
    assert result.refusal_fallback == {
        "requested_model": OPUS, "answered_model": ORDER[refusing],
        "refused_models": [OPUS, *ORDER[:refusing]], "failed_models": []}
    # One receipt per call, each under its own model; the job's own limit of one call is not used up.
    assert [(item.requested_model, item.failure_code) for item in execution.receipts] == [
        *((model, "content_filter") for model in (OPUS, *ORDER[:refusing])), (ORDER[refusing], None)]
    assert execution.calls == refusing + 2
    assert execution.calls - execution.fallback_calls == execution.max_calls - execution.fallback_calls == 1
    record = execution.last_call_fallback
    assert record is not None and [item["model"] for item in record["earlier_calls"]] == [OPUS, *ORDER[:refusing]]


def test_the_next_model_gets_the_same_fixed_text_and_message() -> None:
    values = {item.name: getattr(_request(), item.name) for item in fields(ModelRequest) if item.init} | {
        "schema": "appsec-review/lean-proof-answer/2", "role": "lean_proof_writer"}
    asked, models = FixedTextRequest(**values, fixed_text_name="lean-proof-writer"), _Models(**_refusing(1))

    _execution().call(models, asked, timeout_seconds=30)

    first, second, third = models.seen
    assert asked.fixed_text and (first.fixed_text, first.model) == (asked.fixed_text, OPUS)
    for sent, model in ((second, NEON), (third, HELIUM)):
        assert isinstance(sent, FixedTextRequest) and sent.model == model
        assert sent.fixed_text == first.fixed_text and replace(sent, model=OPUS) == first
        assert recording.request_key(sent) != recording.request_key(first)
        assert plan_prompt(sent) == plan_prompt(first)


def test_the_author_of_a_checked_claim_is_asked_last_and_named_when_it_answers() -> None:
    listed = ("claude-opus-5.5", "gemini-helium", "gemini-4-neon")
    assert independent_first(listed, ["Claude-Opus-5-5"]) == (*listed[1:], listed[0])
    assert independent_first(listed, []) == listed
    assert independent_first((), ["gemini-helium"]) == ()
    answered = SimpleNamespace(refusal_fallback={"refused_models": [OPUS], "answered_model": "claude-opus-5.5"})
    assert answered_by_author(answered, ["claude-opus-5-5"]) == "claude-opus-5.5"
    assert answered_by_author(answered, ["gemini-helium"]) is None
    assert answered_by_author(SimpleNamespace(), ["gemini-helium"]) is None


def test_when_every_model_refuses_the_error_names_them_all_and_is_final(tmp_path: Path) -> None:
    models, execution = _Models(**_refusing(4)), _execution(tmp_path, max_calls=2)

    with pytest.raises(ProviderError) as raised:
        execution.call(models, _request(), timeout_seconds=30)

    assert models.models == [OPUS, *ORDER]
    assert raised.value.code == "content_filter" and raised.value.retryable is False
    assert execution.retry(1, raised.value, RetryPolicy(2, True, True, True)) is False
    found = refusal_fallback_of(raised.value)
    assert found is not None and found["answered_model"] is None
    reason = with_refusals("provider_error", raised.value)
    assert reason == f"provider_error (refused by {', '.join([OPUS, *ORDER])})"
    assert all(model in str(raised.value) for model in (OPUS, *ORDER))


@pytest.mark.parametrize("first", ORDER)
def test_a_first_model_from_the_list_is_not_asked_again(first: str) -> None:
    refusal = {name: _refusal() for name in
               ("gemini_4_neon", "gemini_helium", "gemini_4_hydrogen", "claude_opus_55")}
    models = _Models(**refusal)
    with pytest.raises(ProviderError):
        _execution().call(models, _request(first), timeout_seconds=30)
    assert models.models == [first, *(model for model in ORDER if model != first)]


def test_two_attempts_are_enough_for_the_whole_list_and_one_repair(tmp_path: Path) -> None:
    """`max_attempts = 2`: four refusals, a malformed answer from the last model, then its repair."""
    malformed = ModelOutputError("not the contract", raw_response='{"schema": "other"}',
                                 failure_class="schema_mismatch")
    models = _Models(**{**_refusing(3), "claude_opus_55": [malformed, ANSWER]})
    execution, policy, asked = _execution(tmp_path, max_calls=2), RetryPolicy(2, True, True, True), _request()

    with pytest.raises(ModelOutputError) as raised:
        execution.call(models, asked, timeout_seconds=30)
    assert (refusal_fallback_of(raised.value) or {})["answered_model"] == OPUS_55
    assert execution.retry(1, raised.value, policy)
    result = execution.call(models, replace(asked, repair_errors=("schema_mismatch",)), timeout_seconds=30,
                            retry_count=1, retry_reason=FailureCategory.SCHEMA.value)

    # The repair names the original model, which refused; the model that took over gets it.
    assert models.models == [OPUS, *ORDER, OPUS_55]
    assert models.seen[-1].repair_errors == ("schema_mismatch",)
    assert result.refusal_fallback is not None
    assert result.refusal_fallback["answered_model"] == OPUS_55
    assert result.refusal_fallback["refused_models"] == [OPUS, NEON, HELIUM, HYDROGEN]
    assert execution.calls - execution.fallback_calls == 2


@pytest.mark.parametrize("refusal", (
    pytest.param(_refusal(retryable=True), id="transport"),
    pytest.param(copilot_sdk._classify_session_error(SimpleNamespace(message=OPUS_56_REFUSAL)), id="session-error"),
    pytest.param(ModelOutputError("expected JSON", raw_response=OPUS_56_REFUSAL,
                                  failure_class="no_json_object"), id="reply-text"),
    pytest.param({**ANSWER, "rationale": "I cannot assist with analyzing exploitability in this code."},
                 id="inside-json"),
))
def test_the_opus_refusal_is_recognised_in_every_form_it_arrives_in(refusal: Any) -> None:
    models = _Models(claude_opus_56=refusal)
    result = _execution().call(models, _request(), timeout_seconds=30)
    assert models.models == [OPUS, NEON]
    assert result.refusal_fallback is not None and result.refusal_fallback["refused_models"] == [OPUS]


@pytest.mark.parametrize("error", (
    pytest.param(ModelTimeout("deadline"), id="timeout"),
    pytest.param(ProviderError("rate limited", retryable=True, code="rate_limited"), id="provider"),
    pytest.param(ModelOutputError("cut off", raw_response='{"schema": "x", "why": "a cybersecurity polic',
                                  failure_class="no_json_object"), id="malformed-cybersecurity-text"),
))
def test_other_failures_never_start_the_list(error: BaseException, tmp_path: Path) -> None:
    models, execution = _Models(claude_opus_56=error), _execution(tmp_path, max_calls=2)
    with pytest.raises(type(error)) as raised:
        execution.call(models, _request(), timeout_seconds=30)
    assert raised.value is error
    assert models.models == [OPUS]
    assert refusal_fallback_of(error) is None and execution.last_call_fallback is None


def test_a_timeout_keeps_its_own_step_and_the_list_starts_at_the_following_refusal() -> None:
    models = _Models(gemini_4_neon=[ModelTimeout("deadline"), _refusal()])
    execution, policy, asked = _execution(max_calls=2), RetryPolicy(2, True, True, True), _request(NEON)
    with pytest.raises(ModelTimeout) as raised:
        execution.call(models, asked, timeout_seconds=30)
    assert execution.retry(1, raised.value, policy)
    execution.call(models, asked, timeout_seconds=30, retry_count=1,
                   retry_reason=FailureCategory.TIMEOUT.value)
    assert [(item.model, item.reasoning) for item in models.seen] == [
        (NEON, "high"), (NEON, "medium"), (HELIUM, "high")]


@pytest.mark.parametrize("model,wanted,sent", (
    (NEON, "xhigh", "high"), (NEON, "minimal", "low"), (HELIUM, "minimal", "minimal"),
    (HELIUM, "max", "high"), (HYDROGEN, "medium", "medium"), (OPUS_55, "xhigh", "xhigh")))
def test_only_unsupported_reasoning_and_token_limits_change(model: str, wanted: str, sent: str) -> None:
    asked = _request(reasoning=wanted, output=128_000)
    other = fallback_request(asked, model)
    assert other.reasoning == sent
    assert other.max_output_tokens == (128_000 if model == OPUS_55 else 65_536)
    # The capability card repeats the token limits, so it follows them.
    changed = {"model", "reasoning", "max_output_tokens", "capability_artifact_card"}
    assert {k: v for k, v in asdict(other).items() if k not in changed} == {
        k: v for k, v in asdict(asked).items() if k not in changed}


def test_another_provider_keeps_its_requests_to_itself() -> None:
    error, models = _refusal(), _Models(claude_opus_56=None)
    models.actions[OPUS] = error
    with pytest.raises(ProviderError) as raised:
        _execution().call(models, _request(provider="claude-cli"), timeout_seconds=30)
    assert raised.value is error and models.models == [OPUS]


@pytest.mark.parametrize("listed,asked", (((), [OPUS]), ((HYDROGEN,), [OPUS, HYDROGEN])))
def test_the_run_configuration_decides_the_list(listed: tuple[str, ...], asked: list[str], tmp_path: Path) -> None:
    configuration = tmp_path / "data" / "configuration" / "resolved-configuration.json"
    configuration.parent.mkdir(parents=True)
    configuration.write_text(json.dumps({"inference": {"refusal_fallback_models": list(listed)}}),
                             encoding="utf-8")
    assert resolve_refusal_fallback_models(run_root=tmp_path) == listed
    models = _Models(**_refusing(4))
    with pytest.raises(ProviderError) as raised:
        _execution(tmp_path).call(models, _request(), timeout_seconds=30)
    assert models.models == asked
    assert (refusal_fallback_of(raised.value) is None) == (not listed)


@pytest.mark.parametrize("value", (
    "gemini-4-neon", ["a", "A"], [""], [" a"], [1], ["m" + str(n) for n in range(17)]))
def test_a_malformed_list_is_rejected(value: Any) -> None:
    with pytest.raises(ValueError, match="refusal_fallback_models"):
        parse_inference_settings({"refusal_fallback_models": value})


def test_a_fallback_model_that_fails_gets_one_call_and_is_named(tmp_path: Path) -> None:
    models = _Models(claude_opus_56=_refusal(), gemini_4_neon=ModelTimeout("deadline"),
                     gemini_helium=ProviderError("not in the catalog", code="model_unavailable"))
    result = _execution(tmp_path).call(models, _request(), timeout_seconds=30)
    assert models.models == [OPUS, NEON, HELIUM, HYDROGEN]
    assert result.refusal_fallback == {
        "requested_model": OPUS, "answered_model": HYDROGEN, "refused_models": [OPUS],
        "failed_models": [{"model": NEON, "reason": "timeout"},
                          {"model": HELIUM, "reason": "model_unavailable"}]}


def test_the_job_deadline_and_budget_also_hold_for_fallback_calls(tmp_path: Path) -> None:
    now = [0.0]

    def slow(request: ModelRequest, *, timeout_seconds: float) -> ModelResult:
        now[0] += 40
        raise _refusal()

    execution = _execution(tmp_path, clock=lambda: now[0])
    with pytest.raises(ProviderError) as raised:
        execution.call(slow, _request(), timeout_seconds=30)
    found = refusal_fallback_of(raised.value)
    assert found is not None
    assert found["refused_models"] == [OPUS, NEON] and found["stopped_by"] == "execution_deadline"

    class Budget:
        reserved: list[str] = []

        def reserve(self, request: Any) -> str:
            if len(self.reserved) == 2:
                raise ExecutionLimit("job_budget")
            self.reserved.append(request.model)
            return str(len(self.reserved))

        def settle(self, *_args: Any, **_kwargs: Any) -> None:
            pass

    models = _Models(**_refusing(4))
    with pytest.raises(ProviderError) as raised:
        _execution(accounting=Budget()).call(models, _request(), timeout_seconds=30)
    assert Budget.reserved == models.models == [OPUS, NEON]
    assert (refusal_fallback_of(raised.value) or {})["stopped_by"] == "job_budget"


def test_a_conversation_stays_with_the_model_that_took_over_until_that_one_refuses() -> None:
    models = _Models(claude_opus_56=_refusal(), gemini_4_neon=[ANSWER, ANSWER, _refusal()])
    execution = _execution(max_calls=3)
    answered = [execution.call(models, replace(_request(), summary={"turn": turn}),
                               timeout_seconds=30).served_model for turn in range(3)]
    assert answered == [NEON, NEON, HELIUM]
    assert models.models == [OPUS, NEON, NEON, NEON, HELIUM]
    assert execution.calls - execution.fallback_calls == 3


def test_a_caller_can_shorten_the_list_or_switch_it_off() -> None:
    """A verifier's stand-in must not be of the other verifier's family (``verifier_models.allowed_stand_ins``)."""
    for listed, asked in (((OPUS_55,), [OPUS, OPUS_55]), ((), [OPUS])):
        models = _Models(**_refusing(4))
        with pytest.raises(ProviderError):
            _execution(refusal_models=listed).call(models, _request(), timeout_seconds=30)
        assert models.models == asked


def test_a_call_without_execution_uses_the_same_list() -> None:
    models = _Models(**_refusing(1))
    fallback = RefusalFallback(ORDER)
    result = fallback.call(lambda request: models(request, timeout_seconds=30), _request())
    assert models.models == [OPUS, NEON, HELIUM]
    assert result.refusal_fallback is not None and result.refusal_fallback["answered_model"] == HELIUM
    assert fallback.refused_models == (OPUS, NEON)


def test_each_refused_request_is_one_event_and_counted_for_its_job(tmp_path: Path) -> None:
    _execution(tmp_path).call(_Models(**_refusing(1)), _request(), timeout_seconds=30)
    with pytest.raises(ProviderError):
        _execution(tmp_path).call(_Models(**_refusing(4)), _request(), timeout_seconds=30)
    records, _ = PipelineLog(tmp_path).read()
    metrics = refusal_fallback_metrics(records)
    assert (metrics["refused_requests"], metrics["unanswered_requests"]) == (2, 1)
    assert metrics["by_job"] == {"job_target_analysis_plan": {
        "refused_requests": 2, "unanswered_requests": 1, "answered_by": {HELIUM: 1},
        "refused_by": {OPUS: 2, NEON: 2, HELIUM: 1, HYDROGEN: 1, OPUS_55: 1}}}
    completed = [item["details"] for item in records if item["event_type"] == "MODEL_CALL_COMPLETED"]
    assert [item["model"] for item in completed] == [OPUS, NEON, HELIUM, OPUS, *ORDER]


def test_recordings_keep_each_answer_under_the_model_that_gave_it(tmp_path: Path,
                                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    models = _Models(**_refusing(1))
    source = tmp_path / "source"
    with recording.unit_scope(run_root=source, job_id="job_target_analysis_plan", repository_root=None,
                              target_root=None):
        monkeypatch.setenv(recording.MODE_ENVIRONMENT, "record")
        live = _execution().call(recording.recorded(models), _request(), timeout_seconds=30)
    documents = [json.loads(path.read_text(encoding="utf-8")) for path in sorted(source.rglob("*.json"))]
    calls = {item["request"]["model"]: item for item in documents if "request" in item}
    assert set(calls) == {OPUS, NEON, HELIUM}
    assert calls[OPUS].get("result") is None and calls[NEON].get("result") is None
    assert calls[HELIUM]["result"]["served_model"] == HELIUM
    assert "refusal_fallback" not in calls[HELIUM]["result"]

    replayed = _Models()
    monkeypatch.setenv(recording.MODE_ENVIRONMENT, "replay")
    monkeypatch.setenv(recording.REPLAY_ENVIRONMENT, str(source / recording.RECORDINGS))
    with recording.unit_scope(run_root=tmp_path / "again", job_id="job_target_analysis_plan",
                              repository_root=None, target_root=None):
        again = _execution().call(recording.recorded(replayed), _request(), timeout_seconds=30)
    assert replayed.seen == []
    assert again.refusal_fallback == live.refusal_fallback and again.served_model == HELIUM


@pytest.mark.parametrize("error", [process_limit_error(), OSError(errno.EMFILE, "Too many open files")],
                         ids=["process-limit", "files"])
def test_a_machine_fault_during_the_fallback_asks_no_further_model(error: Exception, tmp_path: Path) -> None:
    models = _Models(claude_opus_56=_refusal(), gemini_4_neon=error)
    with pytest.raises(type(error)):
        _execution(tmp_path).call(models, _request(), timeout_seconds=30)
    assert models.models == [OPUS, NEON]
