"""Ask a model one question until it gives a usable answer, and record what every call cost."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
import time
from typing import Any, Generic, TypeVar

from appsec_review.guidance.workers import SPECIALIZED_WORKERS, publish_worker_guidance
from appsec_review.inference import (
    Infer,
    ModelOutputError,
    ModelRequest,
    ModelResult,
    ProviderError,
    emit_remediation_exhausted,
    emit_remediation_started,
    emit_remediation_succeeded,
    extract_output_fault_diagnostics,
    is_remediable_output_failure,
)
from appsec_review.inference.errors import CopilotRoutingError, ExecutionContractError, ModelTokenCapExceeded
from appsec_review.inference.refusal_fallback import (
    FALLBACK_PROVIDER, RefusalFallback, resolve_refusal_fallback_models, unanswered_refusal,
)
from appsec_review.inference.response_contract import compile_response_contract
from appsec_review.lean.contracts import LeanModelProfile, LeanRetrySettings
from appsec_review.lean.determination.identity import Agent, Cost
from appsec_review.lean.determination.vocabulary import AuthorKind
from appsec_review.observability.model_calls import call_model
from appsec_review.runtime import UnitContext
from appsec_review.runtime import execution_safety as safety

T = TypeVar("T")


def printable(text: str, limit: int = 4000) -> str:
    """Tool or model text as a record may hold it: bounded, not empty and without control characters."""
    return "".join(ch if ch.isprintable() or ch in "\n\t" else "?" for ch in text).strip()[:limit] or "no message"


def recorded(infer: Infer, unit: UnitContext) -> Infer:
    """Every call with its cost in the telemetry of the run, which is there even if this attempt never ends."""
    def call(request: Any, *, timeout_seconds: int) -> ModelResult:
        job = unit.job
        return call_model(infer, request, timeout_seconds=timeout_seconds, run_root=Path(job.run_root),
                          run_id=job.run_id, job_id=job.config.job_id, attempt_id=job.attempt_id, step_id=unit.step_id,
                          task_id=unit.task_id, retry_count=getattr(request, "remediation_attempt", 0))
    return call


class Fault(StrEnum):
    """Why a call gave nothing usable: its answer had the wrong form, or there was no answer."""

    BAD_ANSWER = "bad_answer"
    MODEL_FAILED = "model_failed"


@dataclass(frozen=True, slots=True)
class Reply(Generic[T]):
    """One question to the model. ``answer`` is null when it gave nothing usable, and ``fault`` says why.

    ``refused_by`` has the models that refused the question before the one that ``agent`` names was asked,
    or all that refused when no model answered. ``cost`` includes their calls.
    """

    answer: T | None
    fault: Fault | None
    explanation: str
    again: bool
    cost: Cost
    usage_reported: bool
    agent: Agent
    asked: Mapping[str, Any]
    answered: Any
    refused_by: tuple[str, ...] = ()


class ModelAgent(Generic[T]):
    """One worker with its model. Its guidance is published once and identifies it in every record.

    ``read`` turns a raw answer into its value, or says what is wrong with its form. It gets the
    question too. ``job_id`` is the running job, when a worker serves more than its own.
    ``fallback_models`` are asked in turn when the model refuses a question.
    """

    def __init__(self, repository_root: Path, run_root: Path, worker_id: str, name: str, *,
                 profile: LeanModelProfile, retry: LeanRetrySettings, infer: Infer,
                 read: Callable[[Any, Mapping[str, Any]], tuple[T | None, tuple[str, ...]]],
                 job_id: str | None = None) -> None:
        self.worker, self.name, self.run_root = SPECIALIZED_WORKERS[worker_id], name, run_root
        self.job_id = job_id or self.worker.job
        self.profile, self.retry, self.infer, self.read = profile, retry, infer, read
        self.fallback_models = (resolve_refusal_fallback_models(run_root=run_root)
                                if profile.provider == FALLBACK_PROVIDER else ())
        self.guidance, self.guidance_sha256 = publish_worker_guidance(
            repository_root, run_root, worker_id,
            model={"provider": profile.provider, "model": profile.model, "reasoning": profile.reasoning})

    def answer(self, summary: Mapping[str, Any], paths: tuple[str, ...], subject: str,
               calls: int) -> tuple[Reply[T], ...]:
        """Ask until an answer is usable, at most ``calls`` times. Only the last reply can have an answer.

        Asking the fallback models about a refused question counts as one time.
        """
        event = {"schema": self.worker.response, "role": self.worker.role, "cell_id": subject,
                 "provider": self.profile.provider, "model": self.profile.model, "run_root": self.run_root,
                 "job_id": self.job_id}
        replies: list[Reply[T]] = []
        errors: tuple[str, ...] = ()
        previous = cause = None
        repairs = 0
        refusals = RefusalFallback(self.fallback_models)
        while True:
            reply, fault = self._ask(summary, paths, errors, previous, repairs, refusals, retry=bool(replies))
            replies.append(reply)
            if reply.refused_by:
                event["model"] = reply.agent.model
            if reply.answer is not None:
                if repairs:
                    emit_remediation_succeeded(attempt=repairs, max_attempts=self.retry.max_attempts,
                                               fault_cause_resolved=cause or "schema_validation_error", **event)
                return tuple(replies)
            cause = fault.fault_cause if fault else cause
            if not reply.again or len(replies) >= calls:
                if repairs:
                    emit_remediation_exhausted(attempts_tried=repairs, last_fault_cause=cause or "provider_error",
                                               **event)
                return tuple(replies)
            if fault is not None:
                repairs += 1
                errors, previous = fault.fault_reasons, fault.previous_response
                emit_remediation_started(attempt=repairs, max_attempts=self.retry.max_attempts,
                                         fault_cause=fault.fault_cause, error_count=len(errors), **event)

    def _ask(self, summary: Mapping[str, Any], paths: tuple[str, ...], errors: tuple[str, ...],
             previous: str | None, repairs: int, refusals: RefusalFallback, *,
             retry: bool) -> tuple[Reply[T], Any]:
        profile, schema, role = self.profile, self.worker.response, self.worker.role
        asked = {**summary, "guidance_bundle_sha256": self.guidance_sha256,
                 "response_contract": compile_response_contract(schema, role=role)}
        request = ModelRequest(
            schema=schema, persona="", role=role, guidance=self.guidance, summary=asked,
            allowed_scanners=(), allowed_build_systems=(), allowed_components=(),
            allowed_paths=paths, allowed_build_units=(), provider=profile.provider, model=profile.model,
            reasoning=profile.reasoning,
            max_input_tokens=profile.max_input_tokens, max_output_tokens=profile.max_output_tokens,
            repair_errors=errors, prior_response=previous, remediation_attempt=repairs)
        started = time.monotonic_ns()
        result = answered = fault = None
        kind, explanation, again = None, "", False
        tokens: tuple[int | None, int | None] = (None, None)
        answer, unanswered = None, False
        models: list[str] = []
        received: list[ModelResult] = []

        def dispatch(candidate: ModelRequest) -> ModelResult:
            models.append(candidate.model)
            received.append(self.infer(candidate, timeout_seconds=profile.timeout_seconds))
            return received[-1]

        try:
            result = refusals.call(dispatch, request, retry=retry)
            answered, tokens = result.proposal, (result.input_tokens, result.output_tokens)
            answer, problems = self.read(answered, asked)
            if problems:
                fault = extract_output_fault_diagnostics(
                    problems, raw_output=result.raw_response, parsed_proposal=answered,
                    expected_schema=schema)
                kind, explanation = Fault.BAD_ANSWER, "; ".join(problems)
                again = self.retry.retry_on_invalid_output and not safety.active()
        except ModelOutputError as error:
            answered = error.rejected_output or error.raw_response
            if error.usage:
                tokens = error.usage.get("input_tokens"), error.usage.get("output_tokens")
            kind, explanation = Fault.BAD_ANSWER, _said(error)
            if is_remediable_output_failure(error, raw_output=error.raw_response):
                fault = extract_output_fault_diagnostics(error, raw_output=error.raw_response,
                                                         expected_schema=schema)
                again = self.retry.retry_on_invalid_output and not safety.active()
        except ExecutionContractError as error:
            if not isinstance(error, CopilotRoutingError) or safety.active() or error.__cause__ is not None:
                raise
            kind, explanation = Fault.MODEL_FAILED, _said(error)
        except ModelTokenCapExceeded as error:
            tokens = getattr(error.result, "input_tokens", None), getattr(error.result, "output_tokens", None)
            kind, explanation = Fault.MODEL_FAILED, _said(error)
        except Exception as error:  # noqa: BLE001 - one failed call must not stop the others
            kind, explanation = Fault.MODEL_FAILED, _said(error)
            wanted = self.retry.retry_on_timeout if isinstance(error, TimeoutError) else (
                self.retry.retry_on_provider_error)
            unanswered = unanswered_refusal(error)
            again = (wanted and isinstance(error, (ProviderError, TimeoutError, RuntimeError, OSError))
                     and not safety.active() and not unanswered)
        served = getattr(result, "served_provider", None), getattr(result, "served_model", None)
        asked_model = models[-1] if models and not unanswered else profile.model
        provider, model = served if all(served) else (profile.provider, served[1] or asked_model)
        refused = received if result is None else received[:-1]
        cost = Cost(wall_ms=(time.monotonic_ns() - started) // 1_000_000, model_calls=len(models) or 1,
                    input_tokens=(tokens[0] or 0) + sum(row.input_tokens or 0 for row in refused),
                    output_tokens=(tokens[1] or 0) + sum(row.output_tokens or 0 for row in refused))
        return Reply(answer, kind, printable(explanation) if kind else "", again, cost, None not in tokens,
                     Agent(AuthorKind.MODEL, self.name, provider, model, self.guidance_sha256),
                     {**asked, "repair_errors": list(errors), "prior_response": previous}, answered,
                     refusals.refused_models), fault


def _said(error: BaseException) -> str:
    return " ".join(f"{type(error).__name__}: {error}".split())
