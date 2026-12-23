"""Small shared mechanics for bounded model conversations.

Adapters own prompts, retrieval, final validation and repair policy. An execution owns only
dispatch bounds, cancellation checkpoints, retry scheduling, usage and hash-only receipts.
Infer implementations must honor their timeout and finish cancellation before returning.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field, replace
import hashlib
import json
import math
import os
from pathlib import Path
import re
import subprocess
import time
from typing import Any, Protocol
from uuid import uuid4

from appsec_review.fault_context import fault_context_fields, model_activity
from appsec_review.runtime import execution_safety as safety
from appsec_review.storage import canonical_json
from appsec_review.storage.shared import current, immutable_bytes

from ._copilot_worker import last_queue_delay_ms, reset_last_queue_delay_ms
from .cyber_filter import (
    ActiveDispatch,
    active_dispatch_scope,
    build_policy_detail,
    is_cyber_refusal_exception,
    observe_inference_exception,
)
from .errors import (
    CopilotRoutingError, ExecutionContractError, ExecutionLimit, FailureCategory, ModelOutputError,
    ModelTimeout, ModelTokenCapExceeded, PromptLimitExceeded, ProviderError, failure_category,
)
from .request import Infer, ModelRequest, ModelResult, ReviewModelRequest, prepared_prompt
from .usage import Usage, token_count

EXECUTION_VERSION = "bounded-model-execution/1"
RECEIPT_SCHEMA = "appsec-review/model-execution-receipt/1"
_IDENTIFIER = re.compile(r"[A-Za-z0-9_.:/@+-]{1,256}\Z")
_GEMINI_HIGH_REASONING = frozenset({"high", "xhigh", "max"})
_GEMINI_FAILOVER_SOURCES = frozenset({"gemini-4-neon", "gemini-4-carbon"})
_GEMINI_FAILOVER_MODEL = "gemini-4-hydrogen"
_GEMINI_DELIBERATION_MARKERS = (
    "session_error",
    "query",
    "timeout",
    "timed out",
    "jsonrpc_error",
    "network",
)


def _is_gemini_timeout_or_query_error(last_error: BaseException | None) -> bool:
    if last_error is None:
        return False
    if isinstance(last_error, (TimeoutError, subprocess.TimeoutExpired)):
        return True
    if isinstance(last_error, ProviderError) and last_error.retryable:
        code = str(last_error.code or "").strip().lower()
        if code in {"session_error", "provider_failure"}:
            return True
        detail_text = json.dumps(last_error.provider_detail or {}, sort_keys=True, default=str).lower()
        combined = f"{code} {last_error} {detail_text}".lower()
        if any(marker in combined for marker in _GEMINI_DELIBERATION_MARKERS):
            return True
    return False


def _is_cyber_refusal_error(last_error: BaseException | None) -> bool:
    return is_cyber_refusal_exception(last_error)


def promote_copilot_cyber_refusal_for_failover(
    error: BaseException,
    *,
    provider: str,
    model: str,
) -> BaseException:
    """Allow cross-model Hydrogen rescue retry on hard or soft Copilot cyber/policy refusals."""
    if (
        not _is_cyber_refusal_error(error)
        or str(provider).strip().lower() != "copilot-sdk"
        or str(model).strip().lower() == _GEMINI_FAILOVER_MODEL
    ):
        return error
    if isinstance(error, ProviderError):
        norm_code = str(error.code or "").strip().lower()
        target_code = error.code if norm_code in {"content_filter", "content_filter_json"} else "content_filter"
        if error.retryable and target_code == error.code:
            return error
        return ProviderError(
            str(error),
            retryable=True,
            code=target_code,
            policy_detail=error.policy_detail,
            provider_detail=error.provider_detail,
        )
    if isinstance(error, ModelOutputError):
        raw_msg = f"{error.rejected_output or ''}\n{error.raw_response or ''}".strip() or str(error)
        detail = build_policy_detail(
            provider="copilot-sdk",
            error_code=error.stop_reason or error.failure_class or "soft_content_filter",
            error_type=error.failure_class or "soft_refusal",
            raw_message=raw_msg,
        )
        return ProviderError(
            "Copilot model returned a soft content-policy refusal",
            retryable=True,
            code="content_filter",
            policy_detail=detail,
            provider_detail={**detail, "soft_refusal": True},
        )
    return error


def step_down_gemini_reasoning_on_timeout(
    request: ModelRequest | ReviewModelRequest,
    attempt: int,
    last_error: BaseException | None,
) -> ModelRequest | ReviewModelRequest:
    """Apply the 3-tier Gemini deliberation-timeout ladder and Attempt-3 / cyber-refusal Hydrogen failover."""
    if (
        not isinstance(request, (ModelRequest, ReviewModelRequest))
        or type(attempt) is not int
        or attempt < 2
    ):
        return request
    if _is_cyber_refusal_error(last_error):
        if str(request.provider).strip().lower() == "copilot-sdk" and str(request.model).strip().lower() != _GEMINI_FAILOVER_MODEL:
            return replace(request, model=_GEMINI_FAILOVER_MODEL, reasoning="high")
        return request
    if not _is_gemini_timeout_or_query_error(last_error):
        return request
    provider = str(request.provider).strip().lower()
    model = str(request.model).strip().lower()
    reasoning = str(request.reasoning).strip().lower()
    if attempt >= 3:
        if provider == "copilot-sdk" and model in _GEMINI_FAILOVER_SOURCES:
            return replace(request, model=_GEMINI_FAILOVER_MODEL, reasoning="high")
        if model.startswith("gemini-") and model != _GEMINI_FAILOVER_MODEL:
            if reasoning in _GEMINI_HIGH_REASONING:
                return replace(request, reasoning="medium")
            if reasoning == "medium":
                return replace(request, reasoning="low")
        return request
    if model.startswith("gemini-"):
        if reasoning in _GEMINI_HIGH_REASONING:
            return replace(request, reasoning="medium")
        if reasoning == "medium":
            return replace(request, reasoning="low")
    return request


def _identity(value: str) -> str:
    return value if _IDENTIFIER.fullmatch(value) else "sha256:" + hashlib.sha256(value.encode()).hexdigest()


def _digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _json(value: Any, *, response: bool = False) -> bytes:
    try:
        json.dumps(value, allow_nan=False)
        return canonical_json(value)
    except (TypeError, ValueError, RecursionError, UnicodeError) as exc:
        if response:
            raise ModelOutputError("model reply must be finite JSON") from exc
        raise ExecutionContractError("model request must be finite JSON") from exc


@dataclass(frozen=True, slots=True)
class CallContext:
    run_root: Path
    run_id: str
    job_id: str
    attempt_id: str
    step_id: str = "-"
    task_id: str = "-"
    package_id: str | None = None
    lane: str | None = None
    batch_id: str | None = None
    build_unit_id: str | None = None
    case_id: str | None = None

    @classmethod
    def current(cls) -> CallContext | None:
        owner = current()
        if owner is None:
            return None
        return cls(owner.run_root, str(owner.actor["run_id"]), str(owner.actor["job_id"]),
                   str(owner.actor["attempt_id"]))


class CallAccounting(Protocol):
    def reserve(self, request: ModelRequest | ReviewModelRequest) -> str: ...

    def settle(self, reservation: str, *, usage: Usage, dispatched: bool) -> None: ...


class Deadline:
    def __init__(self, seconds: float, *, clock: Callable[[], float] = time.monotonic,
                 check_cancelled: Callable[[], None] = safety.check_running) -> None:
        if isinstance(seconds, bool) or not math.isfinite(seconds) or seconds <= 0:
            raise ValueError("execution deadline must be finite and positive")
        self.clock, self.check_cancelled = clock, check_cancelled
        self.started = clock()
        self.expires = self.started + seconds

    def remaining(self) -> float:
        self.check_cancelled()
        remaining = self.expires - self.clock()
        if remaining <= 0:
            raise ExecutionLimit("execution_deadline")
        return remaining

    def timeout(self, requested: int) -> int:
        if type(requested) is not int or requested <= 0:
            raise ValueError("model timeout must be a positive integer")
        return min(requested, max(1, math.ceil(self.remaining())))

    def extend(self, extra_seconds: float) -> None:
        if isinstance(extra_seconds, bool) or not math.isfinite(extra_seconds) or extra_seconds < 0:
            raise ValueError("extra_seconds must be finite and non-negative")
        self.expires += extra_seconds

    def wait(self, seconds: float, *, sleep: Callable[[float], None] = time.sleep) -> None:
        if isinstance(seconds, bool) or not math.isfinite(seconds) or seconds < 0:
            raise ValueError("backoff must be finite and non-negative")
        until = self.clock() + seconds
        while True:
            remaining = self.remaining()
            delay = until - self.clock()
            if delay <= 0:
                return
            sleep(min(delay, remaining, 0.1))


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    max_attempts: int = 1
    on_timeout: bool = False
    on_provider_error: bool = False
    on_invalid_output: bool = False
    backoff_seconds: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        if type(self.max_attempts) is not int or not 1 <= self.max_attempts <= 1000:
            raise ValueError("invalid model attempt bound")
        if any(type(value) is not int or not 0 <= value <= 3600 for value in self.backoff_seconds):
            raise ValueError("invalid model backoff schedule")
        if any(type(value) is not bool for value in
               (self.on_timeout, self.on_provider_error, self.on_invalid_output)):
            raise ValueError("retry switches must be booleans")

    @property
    def attempts(self) -> int:
        return 1 if safety.active() else self.max_attempts

    def allows(self, attempt: int, error: BaseException | FailureCategory) -> bool:
        if type(attempt) is not int or attempt < 1:
            raise ValueError("retry attempt must be a positive integer")
        if attempt >= self.attempts:
            return False
        if isinstance(error, CopilotRoutingError) or (isinstance(error, ProviderError) and not error.retryable):
            return False
        category = error if isinstance(error, FailureCategory) else failure_category(error)
        return {FailureCategory.TIMEOUT: self.on_timeout,
                FailureCategory.PROVIDER: self.on_provider_error,
                FailureCategory.SCHEMA: self.on_invalid_output}.get(category, False)

    def delay(self, attempt: int) -> int:
        return self.backoff_seconds[min(attempt - 1, len(self.backoff_seconds) - 1)] \
            if self.backoff_seconds else 0


@dataclass(frozen=True, slots=True)
class CallReceipt:
    schema: str
    execution_version: str
    execution_id: str
    invocation_id: str
    sequence: int
    dispatched: bool
    request_sha256: str
    guidance_sha256: str
    response_sha256: str | None
    category: str | None
    error_class: str | None
    status: str
    retry_count: int
    retry_reason: str | None
    elapsed_ms: int
    usage: Usage
    requested_provider: str
    requested_model: str
    served_provider: str | None
    served_model: str | None
    failure_code: str | None = None
    accounting_error_class: str | None = None
    queue_delay_ms: int | None = None
    call_latency_ms: int | None = None
    prompt_metrics: dict[str, int | bool] = field(default_factory=dict)
    client_reused: bool | None = None
    client_cold_start_ms: int | None = None
    provider_detail: dict[str, Any] | None = None
    model_limits: Mapping[str, Any] | None = None
    model_answer: Mapping[str, Any] | None = None


def _sanitize_provider_detail(error: BaseException | None) -> dict[str, Any] | None:
    if error is None:
        return None
    raw = getattr(error, "provider_detail", None)
    if not isinstance(raw, Mapping):
        raw = getattr(error, "policy_detail", None)
    if not isinstance(raw, Mapping):
        return None
    from .cyber_filter import scrub_provider_text

    cleaned: dict[str, Any] = {}
    for key, value in list(raw.items())[:16]:
        name = str(key).strip()[:64]
        if not name:
            continue
        if value is None or isinstance(value, bool):
            cleaned[name] = value
        elif isinstance(value, int):
            cleaned[name] = value
        elif isinstance(value, str):
            limit = 4096 if name == "provider_message" else 256
            scrubbed = scrub_provider_text(value, max_chars=limit).strip()
            cleaned[name] = scrubbed or None
        else:
            scrubbed = scrub_provider_text(str(value), max_chars=256).strip()
            cleaned[name] = scrubbed or None
    return cleaned or None


class Execution:
    """A sequential bounded conversation, with independent local authorization in its adapter."""

    def __init__(self, *, timeout_seconds: float, max_calls: int,
                 context: CallContext | None = None, max_request_bytes: int | None = None,
                 max_response_bytes: int | None = None, max_total_response_bytes: int | None = None,
                 guidance_sha256: str | None = None,
                 accounting: CallAccounting | None = None,
                 clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep,
                 check_cancelled: Callable[[], None] = safety.check_running) -> None:
        if type(max_calls) is not int or max_calls < 1:
            raise ValueError("execution call bound must be positive")
        for bound in (max_request_bytes, max_response_bytes, max_total_response_bytes):
            if bound is not None and (type(bound) is not int or bound < 1):
                raise ValueError("execution byte bounds must be positive integers")
        if guidance_sha256 is not None and re.fullmatch(r"[0-9a-f]{64}", guidance_sha256) is None:
            raise ExecutionContractError("guidance identity must be a SHA-256 digest")
        self.deadline = Deadline(timeout_seconds, clock=clock, check_cancelled=check_cancelled)
        self.sleep, self.max_calls, self.calls = sleep, max_calls, 0
        self.max_request_bytes, self.max_response_bytes = max_request_bytes, max_response_bytes
        self.max_total_response_bytes, self.response_bytes = max_total_response_bytes, 0
        self.context = context if context is not None else CallContext.current()
        self.guidance_sha256 = guidance_sha256
        self.accounting = accounting
        self.execution_id = uuid4().hex
        self.receipts: list[CallReceipt] = []
        self.receipt_refs: list[dict[str, Any]] = []  # populated only after immutable publication
        self._last_error: BaseException | None = None
        self._retry_origin: tuple[str, str, str] | None = None
        self._last_dispatched_target: tuple[str, str] | None = None

    def extend_for_remediation(self, *, extra_calls: int = 1, extra_timeout_seconds: float = 0.0) -> None:
        """Grant bounded call/deadline headroom for an active response-remediation attempt."""
        if safety.active():
            return
        if type(extra_calls) is int and extra_calls > 0:
            self.max_calls += extra_calls
        if isinstance(extra_timeout_seconds, (int, float)) and extra_timeout_seconds > 0:
            self.deadline.extend(float(extra_timeout_seconds))

    def retry(self, attempt: int, error: BaseException | FailureCategory, policy: RetryPolicy) -> bool:
        check_error: BaseException | FailureCategory = error
        if isinstance(error, BaseException):
            if self._last_dispatched_target is not None:
                check_error = promote_copilot_cyber_refusal_for_failover(
                    error,
                    provider=self._last_dispatched_target[0],
                    model=self._last_dispatched_target[1],
                )
            self._last_error = check_error
        allowed = policy.allows(attempt, check_error) or (
            check_error is not error
            and isinstance(error, BaseException)
            and policy.allows(attempt, error)
        )
        if not allowed:
            return False
        self.deadline.wait(policy.delay(attempt), sleep=self.sleep)
        return True

    def _fields(self, request: ModelRequest | ReviewModelRequest, invocation: str,
                request_hash: str, guidance_hash: str, retry_count: int,
                retry_reason: str | None) -> dict[str, Any]:
        assert self.context is not None
        context = self.context
        fields = {
            "run_id": context.run_id, "job_id": context.job_id, "attempt_id": context.attempt_id,
            "step_id": context.step_id, "task_id": context.task_id, "invocation_id": invocation,
            "provider": _identity(request.provider), "model": _identity(request.model),
            "reasoning_level": _identity(request.reasoning),
            "request_sha256": request_hash, "guidance_bundle_sha256": guidance_hash,
            "execution_id": self.execution_id, "retry_count": retry_count, "retry_reason": retry_reason,
        }
        fields.update(role=_identity(request.role), persona=_identity(request.persona))
        if isinstance(request, ReviewModelRequest):
            fields.update(cell_id=_identity(request.cell_id))
        for name in ("package_id", "lane", "batch_id", "build_unit_id", "case_id"):
            value = getattr(context, name)
            if value is not None:
                fields[name] = _identity(value)
        return fields

    def _emit(self, event: str, fields: dict[str, Any], **details: Any) -> None:
        if self.context is not None:
            from appsec_review.observability.events import PipelineLog
            from appsec_review.observability.telemetry import emit_model_event
            emit_model_event(PipelineLog(self.context.run_root), event_type=event, **fields, **details)

    def call(self, infer: Infer, request: ModelRequest | ReviewModelRequest, *,
             timeout_seconds: int, retry_count: int = 0, retry_reason: str | None = None,
             step_down_on_timeout: bool = True) -> ModelResult:
        if not isinstance(request, (ModelRequest, ReviewModelRequest)):
            raise ExecutionContractError("unsupported inference request contract")
        from .input_verification import verify_and_remediate_request_input
        request, _ = verify_and_remediate_request_input(
            request,
            run_root=self.context.run_root if self.context is not None else None,
            job_id=self.context.job_id if self.context is not None else "-",
            attempt_id=self.context.attempt_id if self.context is not None else "-",
        )
        if type(retry_count) is not int or retry_count < 0:
            raise ExecutionContractError("retry_count must be a non-negative integer")
        if retry_reason is not None and retry_reason not in {value.value for value in FailureCategory}:
            raise ExecutionContractError("retry_reason must be a closed failure category")
        if retry_count == 0:
            self._retry_origin = (request.provider, request.model, request.reasoning)
        elif (
            step_down_on_timeout
            and (
                retry_reason in {FailureCategory.TIMEOUT.value, FailureCategory.PROVIDER.value}
                or _is_cyber_refusal_error(self._last_error)
            )
            and (
                self._retry_origin is None
                or (request.provider, request.model, request.reasoning) == self._retry_origin
            )
        ):
            prior_error = self._last_error
            if prior_error is None:
                prior_error = (
                    ModelTimeout("retry after timeout")
                    if retry_reason == FailureCategory.TIMEOUT.value
                    else ProviderError("retry after provider error", retryable=True, code="session_error")
                )
            request = step_down_gemini_reasoning_on_timeout(request, retry_count + 1, prior_error)
        self._last_dispatched_target = (
            str(request.provider).strip().lower(),
            str(request.model).strip().lower(),
        )
        encoded = _json(asdict(request))
        request_hash = hashlib.sha256(encoded).hexdigest()
        guidance_hash = self.guidance_sha256 or (
            request.guidance_bundle_sha256 if isinstance(request, ReviewModelRequest)
            else request.summary.get("guidance_bundle_sha256"))
        if not isinstance(guidance_hash, str) or re.fullmatch(r"[0-9a-f]{64}", guidance_hash) is None:
            guidance_hash = _digest({"guidance": request.guidance_text
                                    if isinstance(request, ReviewModelRequest) else request.guidance,
                                    "role": request.role, "persona": request.persona})
        invocation, started = uuid4().hex, self.deadline.clock()
        fields = self._fields(request, invocation, request_hash, guidance_hash, retry_count, retry_reason) \
            if self.context is not None else {}
        result: ModelResult | None = None
        response_hash: str | None = None
        error: BaseException | None = None
        routing_error: CopilotRoutingError | None = None
        dispatched = False
        reservation: str | None = None
        queue_delay_ms: int | None = None
        call_latency_ms: int | None = None
        prompt_metrics = {}
        from .recording import MODE_ENVIRONMENT
        model_root = self.context.run_root if self.context is not None else None
        usage = (Usage(source="replay", unavailable_reason="recorded_replay")
                 if os.environ.get(MODE_ENVIRONMENT) == "replay" else Usage.from_result(None))
        try:
            timeout = self.deadline.timeout(timeout_seconds)
            if self.calls >= self.max_calls:
                raise ExecutionLimit("model_call_bound")
            if self.max_request_bytes is not None and len(encoded) > self.max_request_bytes:
                raise ExecutionLimit("input_byte_bound")
            if self.accounting is not None:
                queued = self.deadline.clock()
                try:
                    with model_activity(model_root, "model.reserve", fields):
                        reservation = self.accounting.reserve(request)
                finally:
                    queue_delay_ms = max(0, int((self.deadline.clock() - queued) * 1000))
            with prepared_prompt(request) as prompt_metrics:
                self.deadline.remaining()
                fields.update(prompt_metrics)
                self._emit("MODEL_CALL_STARTED", fields)
                dispatched = True
                self.calls += 1
                call_started = self.deadline.clock()
                reset_last_queue_delay_ms()
                try:
                    with active_dispatch_scope(
                        ActiveDispatch(
                            context=self.context,
                            execution_id=self.execution_id,
                            invocation_id=invocation,
                            sequence=len(self.receipts) + 1,
                            request_sha256=request_hash,
                            guidance_sha256=guidance_hash,
                            retry_count=retry_count,
                            retry_reason=retry_reason,
                        )
                    ):
                        dispatch_phase = "model.replay" if usage.source == "replay" else "model.dispatch"
                        try:
                            with model_activity(model_root, dispatch_phase, fields):
                                result = infer(request, timeout_seconds=timeout)
                        except BaseException as dispatch_exc:
                            if _is_cyber_refusal_error(dispatch_exc):
                                observe_inference_exception(request, dispatch_exc)
                            raise
                finally:
                    call_latency_ms = max(0, int((self.deadline.clock() - call_started) * 1000))
                    if usage.source != "replay":
                        worker_queue_ms = last_queue_delay_ms()
                        if worker_queue_ms is not None and type(worker_queue_ms) is int and worker_queue_ms >= 0:
                            queue_delay_ms = (
                                worker_queue_ms
                                if queue_delay_ms is None
                                else queue_delay_ms + worker_queue_ms
                            )
            usage = Usage.from_result(result)
            result = usage.normalize(result)
            payload = _json(result.proposal, response=True)
            if not isinstance(result.proposal, Mapping):
                raise ModelOutputError("model reply must be an object")
            response_hash = hashlib.sha256(payload).hexdigest()
            if result.raw_response is not None and not isinstance(result.raw_response, str):
                raise ExecutionContractError("ModelResult.raw_response must be text")
            try:
                size = max(len(payload), len(result.raw_response.encode()) if result.raw_response is not None else 0)
            except UnicodeError as exc:
                raise ModelOutputError("model response is not valid UTF-8") from exc
            self.response_bytes += size
            if self.max_response_bytes is not None and size > self.max_response_bytes:
                raise ModelOutputError("model reply exceeded response byte bound")
            if self.max_total_response_bytes is not None and self.response_bytes > self.max_total_response_bytes:
                raise ExecutionLimit("cumulative_output_byte_bound")
            effective_in = usage.peak_input_tokens if usage.peak_input_tokens is not None else usage.input_tokens
            if effective_in is not None and effective_in > request.max_input_tokens:
                # A prompt that tokenized denser than the 4-byte/token precheck still produced a parsed reply.
                raise ModelTokenCapExceeded(
                    result, tokens=int(effective_in), cap=int(request.max_input_tokens), dimension="input"
                )
            effective_out = usage.peak_output_tokens if usage.peak_output_tokens is not None else usage.output_tokens
            if effective_out is not None and effective_out > request.max_output_tokens:
                # The reply is complete and parsed; only the accounting tripped. The caller keeps or drops it.
                raise ModelTokenCapExceeded(
                    result, tokens=int(effective_out), cap=int(request.max_output_tokens), dimension="output"
                )
            self.deadline.remaining()
            self._last_error = None
            return result
        except BaseException as exc:
            error = exc
            self._last_error = exc
            # First-error admission may have latched a stop around the original dispatch error.
            # Retain the observation, never replace that cancellation or an accounting failure.
            routing_error = CopilotRoutingError.observed(exc)
            observed = routing_error or exc
            observed_usage = getattr(observed, "usage", None)
            if (isinstance(observed, (ModelOutputError, CopilotRoutingError, ProviderError, PromptLimitExceeded))
                    and result is None and isinstance(observed_usage, Mapping)):
                usage = Usage.from_result(ModelResult(
                    {}, **{name: observed_usage.get(name) for name in
                           ("input_tokens", "output_tokens", "cache_tokens", "cache_write_tokens")},
                    usage_source=usage.source))
            safety.retain_failure("inference.execution", exc, request_sha256=request_hash,
                                  execution_id=self.execution_id)
            raise
        finally:
            accounting_error: BaseException | None = None
            if reservation is not None:
                try:
                    assert self.accounting is not None
                    self.accounting.settle(reservation, usage=usage, dispatched=dispatched)
                except BaseException as exc:
                    accounting_error = exc
                    safety.retain_failure("inference.accounting", exc, execution_id=self.execution_id)
                    if error is not None and failure_category(error) is FailureCategory.CANCELLED:
                        error.add_note(f"model accounting settlement failed: {type(exc).__name__}")
                    else:
                        error = ExecutionContractError("model accounting settlement failed")
            category = failure_category(error) if error is not None else None
            if routing_error is not None and error is routing_error:
                category = routing_error.dispatch_category
            failure_code = (getattr(error, "code", None) if error is not None else None)
            failure_code = _identity(failure_code) if isinstance(failure_code, str) else None
            status = ("SUCCEEDED" if category is None else "TIMED_OUT" if category is FailureCategory.TIMEOUT
                      or failure_code == "execution_deadline"
                      else "CANCELLED" if category is FailureCategory.CANCELLED else "FAILED")
            served_provider = _identity(result.served_provider) if isinstance(result, ModelResult) \
                and isinstance(result.served_provider, str) else None
            served_model = _identity(result.served_model) if isinstance(result, ModelResult) \
                and isinstance(result.served_model, str) else None
            if routing_error is not None and routing_error.served_model is not None:
                served_provider = "copilot-sdk"
                served_model = _identity(routing_error.served_model)
            connection = (result or routing_error or error) if usage.source == "provider" else None
            reused = getattr(connection, "client_reused", None)
            provider_detail = _sanitize_provider_detail(error)
            if routing_error is not None:
                provider_detail = {"routing_reason": routing_error.code, **(routing_error.provider_detail or {})}
            receipt = CallReceipt(
                RECEIPT_SCHEMA, EXECUTION_VERSION, self.execution_id, invocation, len(self.receipts) + 1,
                dispatched, request_hash, guidance_hash, response_hash,
                category.value if category is not None else None,
                type(error).__name__ if error is not None else None, status, retry_count, retry_reason,
                max(0, int((self.deadline.clock() - started) * 1000)), usage,
                _identity(request.provider), _identity(request.model), served_provider, served_model, failure_code,
                type(accounting_error).__name__ if accounting_error is not None else None,
                queue_delay_ms, call_latency_ms, prompt_metrics, reused if type(reused) is bool else None,
                token_count(getattr(connection, "client_cold_start_ms", None)),
                provider_detail, getattr(connection, "model_limits", None),
                getattr(connection, "model_answer", None))
            self.receipts.append(receipt)
            if self.context is not None:
                context = self.context
                scope = _digest({"job_id": context.job_id, "attempt_id": context.attempt_id})
                self.receipt_refs.append(immutable_bytes(context.run_root,
                    f"data/inference-executions/{scope}/{self.execution_id}/{receipt.sequence:06d}.json",
                    canonical_json({**asdict(receipt), "run_id": context.run_id,
                                    "job_id": context.job_id, "attempt_id": context.attempt_id,
                                    "step_id": context.step_id, "task_id": context.task_id})))
            if error is not None:
                fields.update(fault_context_fields(error))
            if dispatched:
                self._emit("MODEL_CALL_COMPLETED", fields, terminal_status=status,
                    duration_ms=receipt.elapsed_ms, error_class=receipt.error_class,
                    queue_delay_ms=receipt.queue_delay_ms, call_latency_ms=receipt.call_latency_ms,
                    client_reused=receipt.client_reused, client_cold_start_ms=receipt.client_cold_start_ms,
                    cache_write_tokens=usage.actual_cache_write_tokens,
                    queue_scope="accounting_reserve", latency_scope="infer_dispatch",
                    failure_category=receipt.category, served_provider=served_provider, served_model=served_model,
                    failure_code=receipt.failure_code,
                    provider_detail=receipt.provider_detail,
                    model_limits=receipt.model_limits,
                    model_answer=receipt.model_answer,
                    accounting_error_class=receipt.accounting_error_class,
                    execution_mode="replay" if usage.source == "replay" else "inference",
                    usage_source=usage.source, usage_unavailable_reason=usage.unavailable_reason, **usage.actual)
                if (self.context is not None and usage.source != "replay"
                        and routing_error is not None and routing_error.notification):
                    from appsec_review.observability.events import PipelineLog
                    assert provider_detail is not None
                    PipelineLog(self.context.run_root).write(
                        routing_error.notification,
                        level="WARNING", run_id=self.context.run_id, job_id=self.context.job_id,
                        attempt_id=self.context.attempt_id, step_id=self.context.step_id, task_id=self.context.task_id,
                        details={"model_invocation_id": invocation, "requested_model": receipt.requested_model,
                                 "requested_provider": receipt.requested_provider, "served_model": served_model,
                                 "served_provider": served_provider, "cell_id": fields.get("cell_id"),
                                 "package_id": fields.get("package_id"), **provider_detail})
            if accounting_error is not None and category is not FailureCategory.CANCELLED:
                assert error is not None
                raise error from accounting_error
