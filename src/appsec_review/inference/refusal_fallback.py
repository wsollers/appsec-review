"""Send a request that one Copilot model refused, unchanged, to the next configured model.

One `RefusalFallback` belongs to one conversation. The list of models is `[inference]
refusal_fallback_models`; only a recognised refusal starts it, never a timeout or another error.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
import subprocess
from typing import TYPE_CHECKING, Any, TypeVar

from appsec_review.config.inference_settings import (
    DEFAULT_REFUSAL_FALLBACK_MODELS, run_inference_setting, valid_model_list,
)
from appsec_review.runtime import execution_safety as safety

from .cyber_filter import (
    is_cyber_refusal_exception, is_json_embedded_cyber_refusal, observe_inference_exception,
)
from .errors import (
    CopilotRoutingError, ExecutionLimit, FailureCategory, ModelOutputError, ModelTokenCapExceeded,
    ProviderError, failure_category, shows_machine_fault,
)
from .recording import answer_rejected
from .request import ModelRequest, ModelResult, ReviewModelRequest
from .usage import attach_peak_tokens

if TYPE_CHECKING:
    from .execution import CallContext

FALLBACK_PROVIDER = "copilot-sdk"
REFUSAL_FALLBACK_EVENT = "MODEL_REFUSAL_FALLBACK"
_LEVELS = ("minimal", "low", "medium", "high", "xhigh", "max")

AnyRequest = TypeVar("AnyRequest", ModelRequest, ReviewModelRequest)


@dataclass(frozen=True, slots=True)
class _Limits:
    reasoning: tuple[str, ...] = ("low", "medium", "high")
    max_input_tokens: int | None = None
    max_output_tokens: int | None = None


# As listed in the Copilot model catalog. A model that is not here keeps the request's token limits.
_MODEL_LIMITS: Mapping[str, _Limits] = {
    "gemini-4-neon": _Limits(("low", "medium", "high"), 983_040, 65_536),
    "gemini-helium": _Limits(("minimal", "low", "medium", "high"), 983_040, 65_536),
    "gemini-4-hydrogen": _Limits(("low", "medium", "high"), 983_040, 65_536),
    "claude-opus-5.5": _Limits(("low", "medium", "high", "xhigh", "max"), 1_000_000, 128_000),
}


def _name(model: str) -> str:
    return str(model).strip().lower()


def _reasoning(wanted: str, supported: Sequence[str]) -> str:
    """The wanted level, else the nearest lower one, else the lowest the model has."""
    if wanted in supported:
        return wanted
    if wanted not in _LEVELS:
        return supported[-1]
    lower = [level for level in supported if _LEVELS.index(level) < _LEVELS.index(wanted)]
    return lower[-1] if lower else supported[0]


def fallback_request(request: AnyRequest, model: str) -> AnyRequest:
    """The same request for another model; only reasoning and token limits may shrink to fit it."""
    limits = _MODEL_LIMITS.get(_name(model), _Limits())
    return replace(
        request, model=model, reasoning=_reasoning(request.reasoning, limits.reasoning),
        max_input_tokens=min(request.max_input_tokens, limits.max_input_tokens or request.max_input_tokens),
        max_output_tokens=min(request.max_output_tokens, limits.max_output_tokens or request.max_output_tokens))


def fallback_profile(profile: Mapping[str, Any], model: str) -> dict[str, Any]:
    """The profile of a job's own call to a fallback model, with the limits `fallback_request` would set."""
    limits = _MODEL_LIMITS.get(_name(model), _Limits())
    most_input, most_output = int(profile["max_input_tokens"]), int(profile["max_output_tokens"])
    return {**profile, "model": model, "reasoning": _reasoning(str(profile["reasoning"]), limits.reasoning),
            "max_input_tokens": min(most_input, limits.max_input_tokens or most_input),
            "max_output_tokens": min(most_output, limits.max_output_tokens or most_output)}


def resolve_refusal_fallback_models(
    explicit: Sequence[str] | None = None, *, run_root: Path | None = None,
) -> tuple[str, ...]:
    """The list of this run: explicit, else its resolved configuration, else the default order."""
    if explicit is not None:
        if not valid_model_list(explicit):
            raise ValueError("refusal fallback models must be a list of different model names")
        return tuple(explicit)
    if run_root is None:
        from appsec_review.storage.shared import current
        owner = current()
        run_root = owner.run_root if owner is not None else None
    models = run_inference_setting(run_root, "refusal_fallback_models")
    return tuple(models) if valid_model_list(models) else DEFAULT_REFUSAL_FALLBACK_MODELS


def _spelling(model: str) -> str:
    """One spelling per model: providers write the same version with a dot or a dash."""
    return _name(model).replace(".", "-")


def same_model(one: str, other: str) -> bool:
    return _spelling(one) == _spelling(other)


def independent_first(models: Sequence[str], authors: Iterable[str]) -> tuple[str, ...]:
    """The fallback models for a call that checks a claim: a model that wrote the claim comes last.

    It stays in the list, because its answer is better than none; the caller records that it wasn't independent.
    """
    wrote = {_spelling(author) for author in authors}
    return tuple(sorted(models, key=lambda model: _spelling(model) in wrote))


def answered_by_author(value: Any, authors: Iterable[str]) -> str | None:
    """The model that took over a refused check although it wrote the checked claim, else None."""
    answered = (refusal_fallback_of(value) or {}).get("answered_model")
    return answered if answered and _spelling(answered) in map(_spelling, authors) else None


def refusal_fallback_of(value: Any) -> dict[str, Any] | None:
    """Which models refused before this result or error, or None when none did."""
    found = getattr(value, "refusal_fallback", None)
    return dict(found) if isinstance(found, Mapping) else None


def refusal_summary(value: Any) -> str:
    """The refusing models as short text for a gap, or "" when no model was refused here."""
    return _summary(refusal_fallback_of(value) or {})


def _summary(found: Mapping[str, Any]) -> str:
    refused = [str(model) for model in found.get("refused_models") or ()]
    if not refused:
        return ""
    text = "refused by " + ", ".join(refused)
    failed = [f"{item['model']} ({item['reason']})" for item in found.get("failed_models") or ()]
    if failed:
        text += "; no answer from " + ", ".join(failed)
    if found.get("stopped_by"):
        text += f"; stopped by {found['stopped_by']}"
    return text


def with_refusals(reason: str, error: Any) -> str:
    """A gap reason that also names the models that refused; unchanged when none did."""
    summary = refusal_summary(error)
    return f"{reason} ({summary})" if summary else reason


def unanswered_refusal(value: Any) -> bool:
    """Whether a model refused here and no other model answered instead."""
    found = refusal_fallback_of(value)
    return found is not None and not found.get("answered_model")


def raise_if_refused(request: ModelRequest | ReviewModelRequest, result: ModelResult,
                     refused_reply: Callable[[Any], bool] | None = None) -> None:
    """Turn a refusal written into a well-formed reply into the error every other refusal is.

    `refused_reply` is a job's own check of its reply format, in addition to the general one.
    """
    if is_json_embedded_cyber_refusal(result.proposal) or (
            refused_reply is not None and refused_reply(result.proposal)):
        error = ProviderError("the model refused inside a well-formed reply", retryable=True,
                              code="content_filter_json")
        observe_inference_exception(request, error)
        answer_rejected("refused")
        raise error


def _failure_reason(error: BaseException) -> str:
    if failure_category(error) is FailureCategory.TIMEOUT:
        return "timeout"
    code = getattr(error, "code", None)
    return code if isinstance(code, str) and code else type(error).__name__


class RefusalFallback:
    """The refusals of one conversation and the model that now answers it."""

    def __init__(self, models: Sequence[str] | None = None, *, context: CallContext | None = None,
                 refused_reply: Callable[[Any], bool] | None = None) -> None:
        self._models = tuple(models) if models is not None else None
        self._context = context
        self._refused_reply = refused_reply
        self._requested: str | None = None
        self._refused: list[str] = []
        self._tried: set[str] = set()
        self._answering: str | None = None

    @property
    def refused_models(self) -> tuple[str, ...]:
        return tuple(self._refused)

    def applies(self, request: ModelRequest | ReviewModelRequest) -> bool:
        return _name(request.provider) == FALLBACK_PROVIDER and not safety.active() and bool(self._list())

    def has_refused(self, model: str) -> bool:
        return _name(model) in {_name(item) for item in self._refused}

    def route(self, request: AnyRequest) -> AnyRequest:
        """Keep a conversation with the model that took it over."""
        if self._answering is None or not self.has_refused(request.model) or not self.applies(request):
            return request
        return fallback_request(request, self._answering)

    def provenance(self, answered: str | None = None, *, failed: Sequence[Mapping[str, str]] = (),
                   stopped_by: str | None = None) -> dict[str, Any] | None:
        if not self._refused:
            return None
        found: dict[str, Any] = {
            "requested_model": self._requested, "answered_model": answered,
            "refused_models": list(self._refused), "failed_models": [dict(item) for item in failed]}
        if stopped_by is not None:
            found["stopped_by"] = stopped_by
        return found

    def call(self, dispatch: Callable[[Any], ModelResult], request: ModelRequest | ReviewModelRequest, *,
             retry: bool = False, first: ModelRequest | ReviewModelRequest | None = None) -> ModelResult:
        """Dispatch the request and, when a model refuses it, ask each remaining model once.

        `retry` marks another attempt at the same request, so no fallback model is asked for it
        twice. `first` replaces only the first dispatch, for a caller that lowered the reasoning
        after a timeout. Errors that are not refusals pass through to the caller's own handling.
        """
        if not self.applies(request):
            return dispatch(request if first is None else first)

        def ask(candidate: ModelRequest | ReviewModelRequest) -> ModelResult:
            result = dispatch(candidate)
            raise_if_refused(candidate, result, self._refused_reply)
            return result

        if not retry:
            self._tried.clear()
            if self._answering is None:
                self._refused, self._requested = [], None
        routed = self.route(request) if first is None else first
        self._tried.add(_name(routed.model))
        try:
            return self._marked(ask(routed), routed.model)
        except BaseException as error:
            if not is_cyber_refusal_exception(error):
                self._mark_error(error, routed.model)
                raise
            refusal = error
        if self._requested is None:
            self._requested = request.model
        self._note_refusal(routed.model)
        return self._ask_others(ask, request, refusal)

    def _ask_others(self, ask: Callable[[Any], ModelResult],
                    request: ModelRequest | ReviewModelRequest, refusal: BaseException) -> ModelResult:
        refused_now = [self._refused[-1]]
        failed: list[dict[str, str]] = []
        stopped_by: str | None = None
        for model in self._list():
            if _name(model) in self._tried or self.has_refused(model):
                continue
            self._tried.add(_name(model))
            try:
                result = ask(fallback_request(request, model))
            except BaseException as error:
                if failure_category(error) is FailureCategory.CANCELLED:
                    raise
                if is_cyber_refusal_exception(error):
                    self._note_refusal(model)
                    refused_now.append(model)
                elif shows_machine_fault(error):
                    raise  # No other model was asked.
                elif isinstance(error, (ModelOutputError, ModelTokenCapExceeded)):
                    # It answered. What the answer is worth is decided as for any other model.
                    self._answering = model
                    self._mark_error(error, model, failed)
                    self._emit(request, self.provenance(model, failed=failed), "invalid_answer", refused_now)
                    raise
                elif isinstance(error, ExecutionLimit) and error.code != "model_token_cap":
                    stopped_by = error.code
                    break
                elif (isinstance(error, (ProviderError, TimeoutError, subprocess.TimeoutExpired,
                                         CopilotRoutingError, ExecutionLimit))
                      or type(error) is ValueError):
                    failed.append({"model": model, "reason": _failure_reason(error)})
                else:
                    raise
                continue
            self._answering = model
            self._emit(request, self.provenance(model, failed=failed), "answered", refused_now)
            return self._marked(result, model, failed)
        self._answering = None
        found = self.provenance(failed=failed, stopped_by=stopped_by)
        assert found is not None
        self._emit(request, found, "unanswered", refused_now)
        raise self._nobody_answered(refusal, found) from refusal

    def _nobody_answered(self, refusal: BaseException, found: Mapping[str, Any]) -> ProviderError:
        provider_error = refusal if isinstance(refusal, ProviderError) else None
        detail = dict((provider_error.provider_detail or provider_error.policy_detail or {})
                      if provider_error is not None else {})
        error = ProviderError(
            f"no model answered: {_summary(found)}", retryable=False,
            code=provider_error.code if provider_error is not None else "content_filter",
            policy_detail=provider_error.policy_detail if provider_error is not None else None,
            provider_detail={
                "refused_models": ", ".join(found["refused_models"]),
                "failed_models": ", ".join(f"{item['model']}: {item['reason']}"
                                            for item in found["failed_models"]) or None,
                **detail})
        error.refusal_fallback = dict(found)  # type: ignore[attr-defined]
        return error

    def _list(self) -> tuple[str, ...]:
        return resolve_refusal_fallback_models(
            self._models, run_root=self._context.run_root if self._context is not None else None)

    def _note_refusal(self, model: str) -> None:
        self._refused = [item for item in self._refused if _name(item) != _name(model)] + [model]

    def _marked(self, result: ModelResult, model: str,
                failed: Sequence[Mapping[str, str]] = ()) -> ModelResult:
        found = self.provenance(model, failed=failed)
        if found is None:
            return result
        return attach_peak_tokens(replace(result, refusal_fallback=found),
                                  peak_output_tokens=getattr(result, "peak_output_tokens", None))

    def _mark_error(self, error: BaseException, model: str,
                    failed: Sequence[Mapping[str, str]] = ()) -> None:
        found = self.provenance(model, failed=failed)
        if found is None or not isinstance(error, (ModelOutputError, ModelTokenCapExceeded)):
            return
        error.refusal_fallback = found  # type: ignore[union-attr]
        if isinstance(error, ModelTokenCapExceeded):
            error.result = self._marked(error.result, model, failed)

    def _emit(self, request: ModelRequest | ReviewModelRequest, found: Mapping[str, Any] | None,
              outcome: str, refused_now: Sequence[str]) -> None:
        from .execution import CallContext
        context = self._context if self._context is not None else CallContext.current()
        if context is None:
            return
        from appsec_review.observability.events import PipelineLog
        PipelineLog(context.run_root).write(
            REFUSAL_FALLBACK_EVENT, level="INFO" if outcome == "answered" else "WARNING",
            run_id=context.run_id, job_id=context.job_id, attempt_id=context.attempt_id,
            step_id=context.step_id, task_id=context.task_id,
            details={**(found or {}), "outcome": outcome, "provider": request.provider,
                     "refused_this_request": list(refused_now),
                     "cell_id": getattr(request, "cell_id", None) or None,
                     "package_id": context.package_id, "lane": context.lane})


__all__ = [
    "FALLBACK_PROVIDER", "REFUSAL_FALLBACK_EVENT", "RefusalFallback", "answered_by_author", "fallback_profile",
    "fallback_request", "independent_first", "refusal_fallback_of", "raise_if_refused", "refusal_summary",
    "resolve_refusal_fallback_models", "same_model", "unanswered_refusal",
    "with_refusals",
]
