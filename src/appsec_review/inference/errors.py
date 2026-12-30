"""Closed failure categories at the model transport/application boundary."""
from __future__ import annotations

from collections.abc import Iterator, Mapping
from concurrent.futures import BrokenExecutor
from typing import Any

import asyncio
from enum import Enum
import errno
import sqlite3
import subprocess

from appsec_review.runtime.execution_safety import ReviewStopped
from appsec_review.start_refusal import shows_start_refusal


class FailureCategory(str, Enum):
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"
    PROVIDER = "provider"
    SCHEMA = "schema"
    BUDGET = "budget"
    CONTRACT = "contract"


# Closed classes of a reply that failed its response contract; the recording and the job's gap
# carry one of these so a failed call is diagnosable from the run without the reply text.
SCHEMA_FAILURE_CLASSES = frozenset({
    "empty_reply",        # the transport delivered no text
    "no_json_object",     # text without any decodable JSON object
    "schema_mismatch",    # JSON object(s), none carrying the declared schema
    "several_objects",    # more than one distinct object carries the declared schema
    "truncated_output",   # the provider stopped at its output budget
    "refusal",            # the provider declined to answer
})


class ModelOutputError(ValueError):
    def __init__(self, message: str, *, raw_response: str | None = None,
                 rejected_output: str | None = None, failure_class: str | None = None,
                 stop_reason: str | None = None, usage: dict[str, int | None] | None = None,
                 raw_response_truncated: bool = False) -> None:
        super().__init__(message)
        if failure_class is not None and failure_class not in SCHEMA_FAILURE_CLASSES:
            raise ValueError(f"unknown model output failure class: {failure_class!r}")
        self.raw_response = raw_response
        self.rejected_output = rejected_output
        self.failure_class = failure_class
        self.stop_reason = stop_reason
        self.usage = dict(usage) if usage is not None else None
        self.raw_response_truncated = bool(raw_response_truncated)


class ProviderError(RuntimeError):
    """An identified transport failure, not an arbitrary application exception."""

    def __init__(
        self,
        message: str,
        *,
        retryable: bool = False,
        code: str = "provider_failure",
        policy_detail: Mapping[str, Any] | None = None,
        provider_detail: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.retryable = retryable
        self.code = code
        self.policy_detail = dict(policy_detail) if policy_detail is not None else None
        self.provider_detail = dict(provider_detail) if provider_detail is not None else None


class ModelTimeout(TimeoutError):
    def __init__(self, message: str = "model transport timed out", *, code: str = "provider_timeout") -> None:
        super().__init__(message)
        self.code = code


class ModelCancelled(ReviewStopped):
    """Cancellation remains control flow and cannot be converted into an ordinary gap."""


class ExecutionLimit(ValueError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class ModelTokenCapExceeded(ExecutionLimit):
    """``model_token_cap`` tripped by the token accounting of a reply that was already received and parsed.

    The call is still a failed execution (receipt, budget charge and telemetry are unchanged), but the parsed reply
    exists: the caller decides what it is worth. The reply stays off ``args`` so failure records never carry it."""

    def __init__(self, result: Any, *, tokens: int, cap: int, dimension: str = "output") -> None:
        if dimension not in {"input", "output"}:
            raise ValueError(f"unknown token cap dimension {dimension!r}")
        super().__init__("model_token_cap")
        self.result = result
        self.tokens = tokens
        self.cap = cap
        self.dimension = dimension


class PromptLimitExceeded(ExecutionLimit):
    """``model_token_cap`` tripped before the whole prompt was sent, so there is no reply to it.

    That costs nothing, unless the runtime sent a shortened prompt first: then ``usage`` holds what that used."""

    dimension = "input"
    usage = {"input_tokens": 0, "output_tokens": 0, "cache_tokens": 0, "cache_write_tokens": 0}

    def __init__(self, *, tokens: int, cap: int, usage: Mapping[str, int | None] | None = None) -> None:
        super().__init__("model_token_cap")
        self.tokens = tokens
        self.cap = cap
        if usage is not None:
            self.usage = dict(usage)


class ExecutionContractError(RuntimeError):
    """Malformed application/recording contracts must propagate to the job owner."""


class CopilotRoutingError(ExecutionContractError):
    """A rejected dispatch, never a reply to parse, repair or retry."""

    def __init__(self, code: str, *, served_model: str | None = None,
                 usage: dict[str, int | None] | None = None,
                 enforced_prompt_limit: int | None = None,
                 expected_prompt_limit: int | None = None) -> None:
        if code not in {"served_model_mismatch", "unexpected_tools_and_model_mismatch", "invalid_model_identity",
                        "missing_model_identity", "conflicting_model_identity", "unrequested_prompt_budget"}:
            raise ValueError("unknown Copilot routing failure")
        super().__init__(code)
        self.code = code
        self.served_model = served_model
        self.usage = usage
        self.provider_detail = ({"enforced_prompt_limit": enforced_prompt_limit,
                                 "expected_prompt_limit": expected_prompt_limit}
                                if enforced_prompt_limit is not None else None)

    @classmethod
    def observed(cls, error: BaseException) -> CopilotRoutingError | None:
        # A first-error stop retains the dispatch exception as its immediate context.
        original = error.__context__ if isinstance(error, ReviewStopped) else error
        return original if isinstance(original, cls) else None

    @property
    def dispatch_category(self) -> FailureCategory:
        """Report the original transport failure class without making it eligible for retry."""
        return FailureCategory.PROVIDER if self.code == "unrequested_prompt_budget" else FailureCategory.SCHEMA

    @property
    def notification(self) -> str | None:
        if self.served_model is not None:
            return "MODEL_SERVED_DOWNGRADED"
        if self.code == "unrequested_prompt_budget":
            return "MODEL_PROMPT_BUDGET_REJECTED"
        return None


PROCESS_LIMIT = "process_limit"


def process_limit_error() -> ProviderError:
    """The call did not fail: this machine had no room for the process or a thread it needed."""
    return ProviderError("This machine refused to start another process or thread", code=PROCESS_LIMIT,
                         retryable=True)


WORKER_DIED = "worker_died"
_KILLED_EXITS = frozenset({-9, 137})


def worker_died_error(returncode: int | None = None, *, out_of_memory: bool = False) -> ProviderError:
    """The provider did not fail: the local process that talked to it was gone before it answered."""
    killed = out_of_memory or returncode in _KILLED_EXITS
    text = ("The local model process was killed, most likely because memory ran out" if killed
            else "The local model process ended before it answered")
    return ProviderError(text if returncode is None else f"{text} (exit {returncode})", code=WORKER_DIED,
                         retryable=True)


def is_worker_death(error: BaseException | None) -> bool:
    return isinstance(error, ProviderError) and error.code == WORKER_DIED


def is_start_refusal(error: BaseException | None, _seen: frozenset[int] = frozenset()) -> bool:
    """Whether a refused process or thread start is what ended the call; a contract failure never is one."""
    if (error is None or id(error) in _seen
            or isinstance(error, (ExecutionContractError, ReviewStopped, ModelOutputError))):
        return False
    if isinstance(error, ProviderError) and error.code == PROCESS_LIMIT:
        return True
    seen = _seen | {id(error)}
    if isinstance(error, BaseExceptionGroup):
        return all(is_start_refusal(member, seen) for member in error.exceptions)
    return shows_start_refusal(error) or is_start_refusal(error.__cause__, seen)


def failure_category(error: BaseException) -> FailureCategory:
    if isinstance(error, (ReviewStopped, asyncio.CancelledError, KeyboardInterrupt, SystemExit)):
        return FailureCategory.CANCELLED
    if isinstance(error, (TimeoutError, subprocess.TimeoutExpired)):
        return FailureCategory.TIMEOUT
    if isinstance(error, ModelOutputError):
        return FailureCategory.SCHEMA
    if isinstance(error, ProviderError):
        return FailureCategory.PROVIDER
    if isinstance(error, ExecutionLimit):
        return FailureCategory.BUDGET
    return FailureCategory.CONTRACT


# This machine or this installation could not make the call or hear the answer. No provider failed.
_LOCAL_PROVIDER_CODES = frozenset({PROCESS_LIMIT, WORKER_DIED, "cli_io", "cli_unavailable", "sdk_unavailable"})
# EAGAIN is not here: it also means that a lock is taken. ``shows_start_refusal`` knows when it is a shortage.
_MACHINE_ERRNOS = frozenset({
    errno.ENOMEM, errno.EMFILE, errno.ENFILE, errno.ENOSPC, errno.EDQUOT, errno.EIO, errno.ESTALE, errno.ENOTCONN,
    errno.ENOBUFS, errno.ENOLCK,
})
_MACHINE_SQLITE_TEXTS = ("disk i/o error", "database or disk is full", "unable to open database file")


def error_chain(error: BaseException) -> Iterator[BaseException]:
    """The error with its causes and what it was raised from."""
    seen: set[int] = set()
    pending: list[BaseException | None] = [error]
    while pending:
        item = pending.pop()
        if item is None or id(item) in seen:
            continue
        seen.add(id(item))
        yield item
        pending.extend((item.__cause__, None if item.__suppress_context__ else item.__context__))
        if isinstance(item, BaseExceptionGroup):
            pending.extend(item.exceptions)


def shows_machine_fault(error: BaseException) -> bool:
    """Whether this machine ran out of something (memory, threads, files, disk) or could not make the call at all."""
    return any(
        isinstance(item, (MemoryError, ChildProcessError, BrokenExecutor))
        or (isinstance(item, OSError) and item.errno in _MACHINE_ERRNOS)
        or (isinstance(item, sqlite3.Error) and str(item).lower().startswith(_MACHINE_SQLITE_TEXTS))
        or (isinstance(item, ProviderError) and item.code in _LOCAL_PROVIDER_CODES)
        or shows_start_refusal(item)
        for item in error_chain(error)
    )


def is_system_fault(error: BaseException) -> bool:
    """Whether a failed package, cell, lead or batch says something about this system, not about the review.

    The review may go on with a named gap only after what is known to concern one question: a provider or time
    limit that remained after its retries, an answer that stayed invalid, a budget, a lookup without an answer.
    Everything else, also an unknown error, must reach the step. It then runs again, and the review stops if it
    fails again.
    """
    from appsec_review.retrieval.core import RetrievalGap

    category = failure_category(error)
    if category is FailureCategory.CANCELLED:
        return False
    return (category is FailureCategory.CONTRACT and not isinstance(error, RetrievalGap)) or shows_machine_fault(error)


# The provider turned this one request away for its size, or refused it. It did answer.
REQUEST_DECLINED = frozenset({"content_filter", "content_filter_json", "http_413", "output_limit_rejected"})


def is_provider_outage(error: object) -> bool:
    """Whether the provider gave no answer at all: it could not be reached, failed, or ran into the time limit.

    A refusal, an unusable answer, a budget and a request that is too large are not that, and neither is a fault of
    this machine.
    """
    if not isinstance(error, BaseException) or is_system_fault(error):
        return False
    if failure_category(error) not in {FailureCategory.TIMEOUT, FailureCategory.PROVIDER}:
        return False
    from appsec_review.inference.cyber_filter import is_cyber_refusal_exception
    from appsec_review.inference.refusal_fallback import unanswered_refusal

    return not (str(getattr(error, "code", "")).strip().lower() in REQUEST_DECLINED
                or (getattr(error, "provider_detail", None) or {}).get("unrequested_budget_limit")
                or is_cyber_refusal_exception(error) or unanswered_refusal(error))
