"""The application's single path to a language model.

Every job reaches a model by calling `infer`. Each provider module holds one transport function,
and the provider named on the request is resolved to that function only here. Jobs never import
a provider module, and nothing else in the application opens a model connection.

`check_models` is the matching availability question, asked once at the start of a review run:
does each provider serve every model the configuration names?
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

# Initialize the runtime before transports load errors: its runner imports recording, while
# the cancellation contract derives from runtime.execution_safety.ReviewStopped.
from appsec_review.runtime import execution_safety as safety
from appsec_review.runtime.capacity import send_model_call

from . import anthropic_api, claude_cli, copilot_sdk, openai_api
from ._copilot_worker import worker_scope
from .claude_cli import ModelOutputError, parse_model_payload
from .cyber_filter import is_cyber_refusal_exception, observe_inference_exception
from .enum_meanings import describe_enum_value, describe_enum_values
from .errors import (
    CopilotRoutingError, ExecutionContractError, ExecutionLimit, ModelCancelled, ModelTimeout,
    PromptLimitExceeded, ProviderError,
)
from .input_verification import (
    verify_and_remediate_handoff_collections,
    verify_and_remediate_poc_candidates,
    verify_and_remediate_request_input,
)
from .refusal_fallback import RefusalFallback, resolve_refusal_fallback_models
from .request import Infer, ModelRequest, ModelResult, ReviewModelRequest
from .response_contract import ResponseContract, compile_request_response_contract
from .response_remediation import (
    FaultDiagnostics,
    REMEDIATION_EXHAUSTED_EVENT,
    REMEDIATION_STARTED_EVENT,
    REMEDIATION_SUCCEEDED_EVENT,
    build_remediation_envelope,
    emit_remediation_exhausted,
    emit_remediation_started,
    emit_remediation_succeeded,
    extract_output_fault_diagnostics,
    is_remediable_output_failure,
    resolve_response_remediation_attempts,
)
from .untrusted_boundary import (
    SanitizationResult,
    sanitize_transport_request,
    sanitize_untrusted_text,
    sanitize_user_prompt_injections,
    wrap_untrusted_target_data,
)
from .usage import Usage


PROVIDERS: dict[str, Infer] = {
    "anthropic-api": anthropic_api.send,
    "claude-cli": claude_cli.send,
    "copilot-sdk": copilot_sdk.send,
}


def infer(request: ModelRequest | ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
    """Send one bounded request to the provider it names and return the validated proposal.

    A `ReviewModelRequest` is one review-cell turn; its validated proposal is the worker turn.
    """
    try:
        send = PROVIDERS[request.provider]
    except KeyError as exc:
        raise ValueError(f"unsupported inference provider: {request.provider}") from exc
    planning = request.schema == "appsec-review/target-analysis-proposal/3"
    failure = None
    repairable = False
    with safety.operation(f"inference.{request.provider}.{request.model}"):
        try:
            result = send_model_call(send, request, timeout_seconds)
            result = Usage.from_result(result).normalize(result)
        except CopilotRoutingError as exc:
            observe_inference_exception(request, exc)
            safety.retain_failure("inference", exc, provider=request.provider, model=request.model)
            raise
        except (ModelOutputError, TimeoutError) as exc:
            if isinstance(exc, ModelOutputError):
                observe_inference_exception(request, exc)
            if not planning:
                safety.retain_failure("inference", exc, provider=request.provider, model=request.model)
                raise
            repairable = True
            failure = (ModelOutputError("planning model output could not be decoded")
                       if isinstance(exc, ModelOutputError) else
                       ModelTimeout("planning model call timed out",
                                    code=getattr(exc, "code", "provider_timeout")))
            if isinstance(exc, ModelOutputError) and is_cyber_refusal_exception(exc):
                failure.cyber_refusal = True  # the reply text stays here, the fact that it refused does not
        except ProviderError as exc:
            observe_inference_exception(request, exc)
            if not planning:
                safety.retain_failure("inference", exc, provider=request.provider, model=request.model)
                raise
            failure = ProviderError("planning inference provider failed", code=exc.code,
                                    retryable=exc.retryable)
        except Exception as exc:
            if planning and isinstance(exc, ExecutionLimit):
                # Planning can shrink its request, so the limit and its token counts must reach it.
                repairable = True
                failure = (PromptLimitExceeded(tokens=exc.tokens, cap=exc.cap, usage=exc.usage)
                           if isinstance(exc, PromptLimitExceeded) else ExecutionLimit(exc.code))
                failure.usage_unavailable_reason = getattr(exc, "usage_unavailable_reason", None)
            else:
                evidence = ExecutionContractError("inference application contract failed")
                safety.retain_failure("inference", evidence, provider=request.provider, model=request.model,
                                      exception_type=type(exc).__name__, category="contract")
                if not planning:
                    raise
                failure = ExecutionContractError(
                    f"planning inference application contract failed ({type(exc).__name__})")
        except BaseException as exc:
            try:
                safety.retain_failure("inference", ModelCancelled("model call cancelled"),
                                      provider=request.provider, model=request.model, category="cancelled")
            except Exception as publication_error:
                exc.add_note("model cancellation evidence could not be published")
                raise exc from publication_error
            raise
        if failure is not None:
            safety.retain_failure("inference", failure, provider=request.provider, model=request.model,
                                  outcome="REJECTED", repairable=repairable)
            if not repairable or safety.active():
                raise failure from None
    # A rejected bounded reply spends a call, not the global stop latch. Admission's final
    # cancellation check still runs before the sanitized repair signal leaves this boundary.
    if failure is not None:
        raise failure from None
    return result


MODEL_CHECKS: dict[str, Callable[..., dict[str, Any]]] = {
    "anthropic-api": anthropic_api.models,
    "claude-cli": claude_cli.models,
    "copilot-sdk": copilot_sdk.models,
    "openai": openai_api.models,
}


def check_models(provider: str, names: Sequence[str], *, timeout_seconds: int) -> dict[str, Any]:
    """Ask one provider whether it serves each named model; failures are returned, never raised.

    A provider that cannot be reached, is not authenticated, or has no inference transport makes
    every one of its models unavailable, with the provider's error retained.
    """
    wanted = sorted(set(names))
    report: dict[str, Any] = {"provider": provider, "transport": provider in PROVIDERS,
                              "method": None, "listed": None, "error": None, "models": {}}
    check = MODEL_CHECKS.get(provider)
    try:
        if check is None:
            raise ValueError(f"unsupported inference provider: {provider}")
        with safety.operation(f"model_catalog.{provider}"):
            report.update(check(wanted, timeout_seconds=timeout_seconds))
    except Exception as exc:  # every provider failure is evidence for the preflight report
        safety.fail(f"model catalog failed: {type(exc).__name__}", action=f"model_catalog.{provider}")
        report["error"] = f"{type(exc).__name__}: {exc}"[:2048]
    for name in wanted:
        entry = dict(report["models"].get(name) or {
            "available": False, "detail": report["error"] or "the provider did not report this model"})
        if not report["transport"]:
            entry = {"available": False,
                     "detail": f"no inference transport is implemented for provider {provider}"}
        report["models"][name] = entry
    return report


__all__ = [
    "FaultDiagnostics", "Infer", "MODEL_CHECKS", "ModelOutputError", "ModelRequest", "ModelResult", "PROVIDERS",
    "RefusalFallback",
    "REMEDIATION_EXHAUSTED_EVENT", "REMEDIATION_STARTED_EVENT", "REMEDIATION_SUCCEEDED_EVENT",
    "ResponseContract", "ReviewModelRequest", "SanitizationResult",
    "build_remediation_envelope", "check_models", "compile_request_response_contract",
    "describe_enum_value", "describe_enum_values",
    "emit_remediation_exhausted", "emit_remediation_started", "emit_remediation_succeeded",
    "extract_output_fault_diagnostics", "infer", "is_remediable_output_failure", "parse_model_payload",
    "resolve_refusal_fallback_models", "resolve_response_remediation_attempts",
    "sanitize_transport_request", "sanitize_untrusted_text", "sanitize_user_prompt_injections",
    "verify_and_remediate_handoff_collections", "verify_and_remediate_poc_candidates",
    "verify_and_remediate_request_input",
    "worker_scope", "wrap_untrusted_target_data",
]
