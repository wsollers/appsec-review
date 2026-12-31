"""Tool-free Copilot subscription inference using a dedicated operator login."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from itertools import accumulate
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import time
from typing import Any, Callable, Mapping, Sequence

from appsec_review.runtime import execution_safety as safety

from .claude_cli import ModelOutputError, parse_model_payload, storable_text
from .conversation import Conversation, HistoryCut, SessionNotContinued, current_conversation
from .cyber_filter import build_policy_detail, is_cyber_policy_rejection, raise_for_soft_cyber_refusal
from .request import ModelRequest, ModelResult, ReviewModelRequest, plan_wire, review_user_text
from .untrusted_boundary import sanitize_transport_request
from .errors import (
    PROCESS_LIMIT, WORKER_DIED, CopilotRoutingError, ExecutionLimit, ModelTimeout, PromptLimitExceeded, ProviderError,
    is_start_refusal,
)
from ._copilot_worker import (
    ConnectionObservation,
    _cleanup_failure,
    _connection,
    _current_worker_tainted,
    _managed,
    _private_directory,
    _reset_connection,
    _run,
    _send_and_wait,
    auth_home,
    kill_process_group,
    popen_in_process_group,
    shutdown_copilot_worker_pool,
    taint_current_worker,
)
from .usage import (
    INCOMPLETE_USAGE, Usage, attach_peak_tokens, peak_reported, token_count, total_counts, total_reported, usage_counts,
)


def _terminate_subprocess_group(proc: subprocess.Popen[Any]) -> None:
    if os.name == "posix":
        pid = getattr(proc, "pid", None)
        if isinstance(pid, int) and pid > 0 and pid != os.getpid() and pid != os.getpgrp():
            try:
                os.killpg(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                try:
                    proc.kill()
                except (ProcessLookupError, PermissionError, OSError):
                    pass
        else:
            try:
                proc.kill()
            except (ProcessLookupError, PermissionError, OSError):
                pass
    else:
        try:
            proc.kill()
        except (ProcessLookupError, PermissionError, OSError):
            pass


def run_worker_subprocess(
    argv: Sequence[str],
    *,
    timeout_seconds: float,
    input_text: str | None = None,
    env: Mapping[str, str] | None = None,
    cwd: str | Path | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a Copilot helper subprocess in its own process group and kill the full group on timeout."""
    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
    }
    if env is not None:
        popen_kwargs["env"] = dict(env)
    if cwd is not None:
        popen_kwargs["cwd"] = str(cwd)
    proc = popen_in_process_group(list(argv), **popen_kwargs)
    try:
        stdout, stderr = proc.communicate(input=input_text, timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        _terminate_subprocess_group(proc)
        try:
            proc.communicate(timeout=1.0)
        except Exception:
            pass
        raise ModelTimeout("Copilot worker subprocess timed out") from None
    except BaseException:
        if proc.poll() is None:
            _terminate_subprocess_group(proc)
            try:
                proc.communicate(timeout=1.0)
            except Exception:
                pass
        raise
    return subprocess.CompletedProcess(list(argv), proc.returncode, stdout, stderr)


def _available(model: Any) -> bool:
    return model.policy is None or model.policy.state == "enabled"


async def _models(names: Sequence[str]) -> dict[str, Any]:
    _, catalog = await _connection()
    return {
        "method": "catalog", "listed": sorted(catalog),
        "models": {name: {
            "available": name in catalog and _available(catalog[name]),
            "detail": ("listed and enabled for the Copilot worker account"
                       if name in catalog and _available(catalog[name])
                       else "not listed or not enabled for the Copilot worker account"),
        } for name in names},
    }


def _ephemeral_session_persisted(session_id: str) -> bool:
    state_dir = auth_home() / "session-state"
    return (state_dir / session_id).exists() or (state_dir / f"{session_id}.jsonl").exists()


def _cleanup_ephemeral_turn_session(client, session_id: str, working: str) -> bool:
    if _ephemeral_session_persisted(session_id):
        return False
    turn_state = Path(working) / "session-state"
    turn_dir = turn_state / session_id
    if turn_dir.is_dir():
        if any(turn_dir.glob("inuse.*")):
            return False
        shutil.rmtree(turn_dir)
    elif turn_dir.exists():
        turn_dir.unlink()
    (turn_state / f"{session_id}.jsonl").unlink(missing_ok=True)
    (turn_state / ".session-operation-locks" / f"{session_id}.lock").unlink(missing_ok=True)
    if turn_dir.exists() or (turn_state / f"{session_id}.jsonl").exists():
        return False
    sessions = getattr(client, "_sessions", None)
    if isinstance(sessions, dict):
        lock = getattr(client, "_sessions_lock", None)
        if lock is not None:
            with lock:
                sessions.pop(session_id, None)
        else:
            sessions.pop(session_id, None)
    return True


@asynccontextmanager
async def _session_scope(session, state: dict[str, bool]):
    await session.__aenter__()
    state["entered"] = True
    try:
        yield session
    except BaseException as exc:
        suppressed = await session.__aexit__(type(exc), exc, exc.__traceback__)
        state["disconnected"] = True
        if not suppressed:
            raise
    else:
        await session.__aexit__(None, None, None)
        state["disconnected"] = True


@asynccontextmanager
async def _delete_after_use(client, session_id: str, working: str, state: dict[str, bool],
                            on_closed: Callable[[], None]):
    # CopilotClient runs with base_directory=auth_home(), whereas each turn isolates
    # config_directory=working. On delete_session, Copilot CLI 1.0.25+ checks base_directory
    # and raises "Session file not found"; accept that exact error only after clean disconnect
    # (or pre-entry setup failure) when auth_home() has no session-state residue and per-turn
    # scratch state is unheld and removed.
    try:
        yield
        if state["disconnected"]:
            on_closed()
    finally:
        try:
            await client.delete_session(session_id)
        except RuntimeError as exc:
            expected = f"Failed to delete session {session_id}: Session file not found for {session_id}"
            if not ((state["disconnected"] or not state["entered"]) and str(exc) == expected
                    and _cleanup_ephemeral_turn_session(client, session_id, working)):
                _cleanup_ephemeral_turn_session(client, session_id, working)
                raise
        else:
            if not _cleanup_ephemeral_turn_session(client, session_id, working):
                raise _cleanup_failure(f"Copilot session {session_id} persisted after deletion")


_DISCONNECTED_SESSION_MESSAGES = frozenset({
    "Session closed before response completed",
    "Session aborted before response completed",
    "Session closed before structured output completed",
    "Session aborted before structured output completed",
    "Autopilot request failed",
    "Session is disconnected",
})
_CONTENT_FILTER_CODES = frozenset({
    "content_filter",
    "content_policy_violation",
    "policy_blocked",
    "cyber_policy_violation",
    "safety",
})
_CONTENT_FILTER_MARKERS = (
    "flagged for possible cybersecurity risk",
    "content_filter",
    "content management policy",
    "content policy",
    "safety system",
    "policy_blocked",
    "violates our usage policy",
)
_RATE_LIMIT_CODES = frozenset({"rate_limit", "rate_limit_exceeded", "too_many_requests"})
_TRANSIENT_STATUS_CODES = frozenset({408, 500, 502, 503, 504, 529})
_RETRYABLE_CLIENT_STATUS_CODES = frozenset({408, 425, 429, 499})
_PERMANENT_SESSION_ERROR_CODES = frozenset({
    "invalid_request_error",
    "invalid_request",
    "authentication_error",
    "permission_error",
    "not_found_error",
    "invalid_model",
    "model_not_found",
    "unauthorized",
    "forbidden",
    "bad_request",
})
_TRANSIENT_ERROR_CODES = frozenset({
    "server_error",
    "overloaded",
    "overloaded_error",
    "service_unavailable",
    "bad_gateway",
    "gateway_timeout",
})
_TRANSIENT_MARKERS = (
    "overloaded",
    "service unavailable",
    "bad gateway",
    "gateway timeout",
    "connection reset",
    "econnreset",
    "etimedout",
    "socket hang up",
)
_CONTEXT_LENGTH_CODES = frozenset({
    "context_length_exceeded",
    "prompt_too_long",
    "max_tokens_exceeded",
    "token_limit_exceeded",
    "invalid_prompt_length",
})
_CONTEXT_LENGTH_MARKERS = (
    "context_length_exceeded",
    "context length",
    "context window",
    "maximum context",
    "max_prompt_tokens",
    "prompt token limit",
    "prompt tokens exceed",
    "prompt is too long",
    "too many tokens",
    "input tokens exceed",
    "exceeds the limit of",
    "exceeds the model's prompt budget",
    "exceeds the model's context limit",
)
_EXECUTION_STATUS_RE = re.compile(r"(?:^|\bExecution failed:\s*)([1-5]\d\d)\b")
_REQUESTED_MODEL_ERROR_RE = re.compile(r'requested model ["\']([^"\']+)["\']', re.IGNORECASE)
_PROMPT_BUDGET_LIMIT_RE = re.compile(
    r"exceeds the model's (?:prompt budget(?: after reserving output)?|context limit)"
    r"\s*\(\s*(\d+)\s+tokens;\s*limit\s+(\d+)\s*\)",
    re.IGNORECASE,
)
_OUTPUT_LIMIT_REJECTED_RE = re.compile(
    r"output token limit \d+ exceeds the advertised maximum of \d+ tokens", re.IGNORECASE)
_MAX_UNREQUESTED_MODEL_RETRIES = 5


def _positive_int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None


def _context_tier_for_request(model: Any, max_input_tokens: int) -> str | None:
    token_prices = getattr(getattr(model, "billing", None), "token_prices", None)
    long_context = getattr(token_prices, "long_context", None) if token_prices is not None else None
    if long_context is None:
        return None
    std_max = getattr(token_prices, "max_prompt_tokens", None)
    lc_max = getattr(long_context, "max_prompt_tokens", None)
    if (
        isinstance(std_max, int)
        and not isinstance(std_max, bool)
        and isinstance(lc_max, int)
        and not isinstance(lc_max, bool)
        and lc_max > std_max
        and max_input_tokens > std_max
    ):
        return "long_context"
    return None


def _model_output_maximum(model: Any | None) -> int | None:
    limits = getattr(getattr(model, "capabilities", None), "limits", None)
    return _positive_int(getattr(limits, "max_output_tokens", None))


def _model_limits(request: ModelRequest | ReviewModelRequest, reported: Any = None,
                  prompt_limit: int | None = None) -> dict[str, dict[str, Any]]:
    """The configured limits next to the ones the runtime reports, so that an ignored limit shows in the record."""
    in_effect = {"input": prompt_limit or _positive_int(getattr(reported, "max_prompt_tokens", None)),
                 "output": _positive_int(getattr(reported, "max_output_tokens", None))}
    record = {}
    for name, configured in (("input", request.max_input_tokens), ("output", request.max_output_tokens)):
        limit = in_effect[name]
        if limit is None:
            # The runtime reports both limits or none; an output limit missing next to an input limit was not sent.
            status = "not_applied" if name == "output" and in_effect["input"] and prompt_limit is None else "unknown"
        else:
            status = "applied" if limit == configured else "capped" if limit < configured else "not_applied"
        record[name] = {"configured": configured, "in_effect": limit, "status": status}
    return record


def _model_answer(usage: Sequence[Any], parts: int | None = None) -> dict[str, Any]:
    """How the replies of this session ended and what they spent on reasoning. ``None`` is what nobody reported.

    ``parts`` counts the replies that make up the answer: more than one if the runtime let the model continue.
    """
    calls = []
    for item in usage:
        reason = getattr(item, "finish_reason", None)
        calls.append({"finish_reason": reason[:64] if isinstance(reason, str) else None,
                      "output_tokens": token_count(getattr(item, "output_tokens", None)),
                      "reasoning_tokens": token_count(getattr(item, "reasoning_tokens", None))})
    return {"finish_reason": calls[-1]["finish_reason"] if calls else None,
            "reasoning_tokens": total_reported([call["reasoning_tokens"] for call in calls]),
            "parts": parts if calls else None, "calls": calls}


def _expected_prompt_limit_floor(
    model: Any | None,
    request: ModelRequest | ReviewModelRequest,
) -> int | None:
    if model is None:
        return None
    limits = getattr(getattr(model, "capabilities", None), "limits", None)
    token_prices = getattr(getattr(model, "billing", None), "token_prices", None)
    long_context = getattr(token_prices, "long_context", None) if token_prices is not None else None
    if _context_tier_for_request(model, request.max_input_tokens) == "long_context":
        tier_max = _positive_int(getattr(long_context, "max_prompt_tokens", None))
    else:
        tier_max = _positive_int(getattr(token_prices, "max_prompt_tokens", None))
    cap_prompt_max = _positive_int(getattr(limits, "max_prompt_tokens", None))
    cap_window = _positive_int(getattr(limits, "max_context_window_tokens", None))
    req_in = _positive_int(request.max_input_tokens)
    req_out = _positive_int(request.max_output_tokens) or 0
    req_out = min(req_out, _model_output_maximum(model) or req_out)
    window_after_output = (
        cap_window - req_out
        if cap_window is not None and cap_window > req_out
        else None
    )
    catalog_bounds = [
        bound for bound in (tier_max, cap_prompt_max, window_after_output)
        if bound is not None
    ]
    if not catalog_bounds:
        return None
    bounds = [*catalog_bounds, *([req_in] if req_in is not None else [])]
    return min(bounds)


def _classify_session_error(
    error_data: Any | None,
    raw_message: str | None = None,
    *,
    requested_model: str | None = None,
    expected_prompt_limit: int | None = None,
    max_input_tokens: int | None = None,
) -> ProviderError | ExecutionLimit:
    event_message = str(getattr(error_data, "message", None) or "")
    if raw_message is None:
        raw_message = event_message
    raw_status = getattr(error_data, "status_code", None)
    if isinstance(raw_status, int) and not isinstance(raw_status, bool):
        status_code: int | None = raw_status
    else:
        match = _EXECUTION_STATUS_RE.search(raw_message)
        status_code = int(match.group(1)) if match else None
    error_code = str(getattr(error_data, "error_code", None) or "").strip().lower()
    error_type = str(getattr(error_data, "error_type", None) or "").strip().lower()
    provider_error_type = str(getattr(error_data, "provider_error_type", None) or "").strip().lower()
    data_msg = event_message.strip()
    caller_msg = raw_message.strip()
    raw_combined = data_msg if not caller_msg or caller_msg == data_msg else (
        f"{data_msg}\n{caller_msg}" if data_msg else caller_msg
    )
    combined_msg = raw_combined.lower()

    policy_detail = build_policy_detail(
        provider="copilot-sdk",
        status_code=status_code,
        error_code=error_code or None,
        error_type=error_type or None,
        provider_error_type=provider_error_type or None,
        request_id=str(getattr(error_data, "request_id", None) or "") or None,
        raw_message=raw_combined,
    )
    provider_detail = {**policy_detail, "error_type": error_type[:128] or None}

    if is_cyber_policy_rejection(
        status_code=status_code,
        error_code=error_code,
        provider_error_type=provider_error_type,
        message=raw_combined,
    ):
        return ProviderError(
            "Copilot provider blocked the request under content policy",
            retryable=False,
            code="content_filter",
            policy_detail=policy_detail,
            provider_detail=provider_detail,
        )
    budget_match = _PROMPT_BUDGET_LIMIT_RE.search(raw_combined)
    if budget_match is not None:
        actual_tokens = int(budget_match.group(1))
        enforced_limit = int(budget_match.group(2))
        if (
            expected_prompt_limit is not None
            and enforced_limit < expected_prompt_limit
            and (max_input_tokens is None or actual_tokens <= max_input_tokens)
        ):
            return ProviderError(
                "Copilot upstream enforced an unrequested model prompt budget",
                retryable=True,
                code="upstream_error",
                provider_detail={
                    **provider_detail,
                    "requested_model": requested_model,
                    "prompt_tokens": actual_tokens,
                    "enforced_prompt_limit": enforced_limit,
                    "expected_prompt_limit": expected_prompt_limit,
                    "unrequested_budget_limit": True,
                },
            )
        return PromptLimitExceeded(tokens=actual_tokens, cap=enforced_limit)
    if _OUTPUT_LIMIT_REJECTED_RE.search(raw_combined):
        return ProviderError(
            "Copilot runtime does not support this output limit for the model",
            code="output_limit_rejected",
            provider_detail=provider_detail,
        )
    if (status_code == 413
            or error_code in _CONTEXT_LENGTH_CODES
            or provider_error_type in _CONTEXT_LENGTH_CODES
            or any(marker in combined_msg for marker in _CONTEXT_LENGTH_MARKERS)):
        return ExecutionLimit("model_token_cap")
    if (status_code == 429
            or error_code in _RATE_LIMIT_CODES
            or provider_error_type in _RATE_LIMIT_CODES
            or "rate limit" in combined_msg
            or "too many requests" in combined_msg):
        return ProviderError(
            "Copilot provider rate limit exceeded",
            retryable=True,
            code="rate_limit",
            provider_detail=provider_detail,
        )
    if (status_code in _TRANSIENT_STATUS_CODES
            or error_code in _TRANSIENT_ERROR_CODES
            or provider_error_type in _TRANSIENT_ERROR_CODES
            or error_type in {"network", "connection", "transient"}
            or any(marker in combined_msg for marker in _TRANSIENT_MARKERS)):
        return ProviderError(
            "Copilot upstream provider failed transiently",
            retryable=True,
            code="upstream_error",
            provider_detail=provider_detail,
        )
    model_match = _REQUESTED_MODEL_ERROR_RE.search(raw_combined)
    routed_model = model_match.group(1).strip() if model_match else ""
    if requested_model and routed_model and routed_model.lower() != requested_model.strip().lower():
        return ProviderError(
            "Copilot upstream routed the request to an unrequested model",
            retryable=True,
            code="upstream_error",
            provider_detail={**provider_detail, "requested_model": requested_model, "routed_model": routed_model},
        )
    if (
        (status_code is not None and 400 <= status_code < 500 and status_code not in _RETRYABLE_CLIENT_STATUS_CODES)
        or error_code in _PERMANENT_SESSION_ERROR_CODES
        or provider_error_type in _PERMANENT_SESSION_ERROR_CODES
    ):
        return ProviderError(
            "Copilot session failed with a non-retryable provider error",
            retryable=False,
            code="session_error",
            provider_detail=provider_detail,
        )
    return ProviderError(
        "Copilot session failed with a transient session error",
        retryable=True,
        code="session_error",
        provider_detail=provider_detail,
    )


def _wire_texts(request: ModelRequest | ReviewModelRequest) -> tuple[str | None, str]:
    sanitized, _ = sanitize_transport_request(request)
    if not isinstance(sanitized, ReviewModelRequest):
        return plan_wire(sanitized)

    return None, review_user_text(sanitized)


def _is_unrequested_model_error(exc: ProviderError) -> bool:
    return (
        exc.code == "upstream_error"
        and isinstance(exc.provider_detail, Mapping)
        and bool(
            exc.provider_detail.get("routed_model")
            or exc.provider_detail.get("unrequested_budget_limit")
        )
    )


def _whole_text_may_help(exc: BaseException, observation: ConnectionObservation) -> bool:
    """Whether a continued session, not the request, may be why the provider answered nothing."""
    if (observation.turn is None or observation.turn.continuation is None
            or observation.model_answer is not None or observation.policy_refusal is not None):
        return False
    return (isinstance(exc, (SessionNotContinued, ExecutionLimit))
            or (isinstance(exc, ProviderError) and not exc.retryable
                and exc.code in {"session_error", "rpc_invalid_request"}))


async def _send(request: ModelRequest | ReviewModelRequest, timeout_seconds: int,
                observation: ConnectionObservation, conversation: Conversation | None = None) -> ModelResult:
    started = time.monotonic()
    client, catalog = await _connection(observation)
    attempt = 0
    call_timeout: float = timeout_seconds
    limit_output = resume = True
    while True:
        try:
            return await _send_once(client, catalog, request, call_timeout, observation, limit_output=limit_output,
                                    conversation=conversation, resume=resume)
        except (ProviderError, ExecutionLimit, ModelOutputError) as exc:
            continued = observation.turn is not None and observation.turn.continuation is not None
            if observation.history_cut and (continued or isinstance(exc, HistoryCut)):
                # Not an answer to this request, whatever it says.
                observation.discard_answer()
                if not continued:
                    limit = observation.runtime_limit or request.max_input_tokens
                    raise PromptLimitExceeded(tokens=max(observation.runtime_tokens or 0, limit + 1), cap=limit,
                                              usage=total_counts(observation.spent)) from None
                call_timeout = timeout_seconds - (time.monotonic() - started)
                if call_timeout <= 1.0:
                    raise ModelTimeout() from None
                safety.check_running()
                resume = False
                if _current_worker_tainted():
                    client, catalog = await _reset_connection(observation)
                continue
            if isinstance(exc, ProviderError) and exc.code == "output_limit_rejected" and limit_output:
                # The runtime's own limit for this model is higher and fixed. It refused before sending anything.
                safety.check_running()
                limit_output = False
                call_timeout = timeout_seconds - (time.monotonic() - started)
                continue
            if (resume and _whole_text_may_help(exc, observation)
                    and timeout_seconds - (time.monotonic() - started) > 5.0):
                safety.check_running()
                resume = False
                if isinstance(exc, SessionNotContinued) or _current_worker_tainted():
                    client, catalog = await _reset_connection(observation)
                call_timeout = timeout_seconds - (time.monotonic() - started)
                continue
            if not isinstance(exc, ProviderError):
                raise
            if exc.code in {"session_error", "network", PROCESS_LIMIT, WORKER_DIED}:
                taint_current_worker(exc.code)
            if observation.policy_refusal is not None:
                raise observation.policy_refusal from None
            attempt += 1
            remaining = timeout_seconds - (time.monotonic() - started)
            if (
                attempt > _MAX_UNREQUESTED_MODEL_RETRIES
                or not _is_unrequested_model_error(exc)
                or remaining <= 5.0
                or safety.active()
            ):
                raise
            safety.check_running()
            await asyncio.sleep(min(float(attempt), remaining * 0.05))
            safety.check_running()
            if attempt >= 2 or _current_worker_tainted():
                client, catalog = await _reset_connection(observation)
            call_timeout = timeout_seconds - (time.monotonic() - started)
            if call_timeout <= 1.0:
                raise


_JSON_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|[{}\[\]:,]|[^\s{}\[\]:,"]+', re.S)


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("repeated key")
    return value


def _joins_with_certainty(parts: Sequence[str]) -> bool:
    """Whether the parts of a continued reply, put together, are certainly the answer the model meant.

    Where the model continues, it can drop a space or repeat what it already wrote. Inside a string or number
    nothing would show that, so a joint counts as certain only between JSON tokens, in one complete object without
    a repeated key and without an array that starts again at a joint. Joints outside the object don't matter.
    """
    text = "".join(parts)
    start = text.find("{")
    try:
        _, end = json.JSONDecoder(object_pairs_hook=_unique_keys).raw_decode(text, max(start, 0))
    except (ValueError, RecursionError):
        return False
    joints = [offset for offset in accumulate(map(len, parts[:-1])) if start < offset < end]
    containers: list[tuple[int, list[tuple[int, int]] | None]] = []  # start; spans of the elements of an array
    for token in _JSON_TOKEN.finditer(text, start, end):
        first, last, kind = token.start(), token.end(), text[token.start()]
        if kind in "{[":
            containers.append((first, [] if kind == "[" else None))
            continue
        if kind in ":,":
            continue
        if kind in "}]":
            first, _ = containers.pop()
        elif any(first < joint < last or (joint == last and kind != '"') for joint in joints):
            return False
        elements = containers[-1][1] if containers else None
        if elements is None:
            continue
        if elements and any(elements[-1][1] <= joint <= first for joint in joints):
            value = json.loads(text[first:last])
            if any(json.loads(text[begin:stop]) == value for begin, stop in elements):
                return False
        elements.append((first, last))
    return True


def _whole_answer(final: Any, usage: Sequence[Any],
                  messages: Mapping[str, Sequence[Mapping[str, Any]]]) -> tuple[Any, bool, int]:
    """The text of every reply that belongs to the final answer, whether that is certainly all of it, and how
    many replies these are.

    When a reply reaches the output limit, the Copilot runtime asks the model to continue. It reports only the last
    reply as an assistant message; the text of the earlier ones is only in the raw ``message`` event of their call.
    A reply that ended for any other reason, or with a tool call, is not part of the answer after it.
    """
    calls = [getattr(item, "api_call_id", None) for item in usage]
    final_call = getattr(final, "api_call_id", None)
    last = len(calls) - 1 - (calls[::-1].index(final_call) if final_call in calls else 0)
    reasons = [getattr(item, "finish_reason", None) for item in usage]
    complete = not usage or reasons[last] != "length"
    parts, replies = [final.content], 1
    for index in range(last - 1, -1, -1):
        if reasons[index] != "length":
            break
        reported = messages.get(calls[index], ())
        if len(reported) == 1 and reported[0].get("tool_calls"):
            break
        replies += 1
        if len(reported) != 1:
            complete = False
            break
        if reported[0].get("content"):  # empty when the model was still reasoning at the limit
            parts.insert(0, reported[0]["content"])
    if len(parts) == 1:
        return final.content, complete, replies
    texts = [part for part in parts if isinstance(part, str)]
    return "".join(texts), complete and len(texts) == len(parts) and _joins_with_certainty(texts), replies


async def _send_once(client: Any, catalog: Mapping[str, Any],
                     request: ModelRequest | ReviewModelRequest, timeout_seconds: float,
                     observation: ConnectionObservation, *, limit_output: bool = True,
                     conversation: Conversation | None = None, resume: bool = True) -> ModelResult:
    async with _managed(_private_directory("appsec-copilot-turn-"), "turn directory") as working:
        from copilot.session import (
            ModelCapabilitiesOverride, ModelLimitsOverride, PermissionDecisionUserNotAvailable,
        )
        import copilot.session_events as session_events
        AssistantMessageData = session_events.AssistantMessageData
        AssistantUsageData = session_events.AssistantUsageData
        session_error_cls = getattr(session_events, "SessionErrorData", None)
        session_warning_cls = getattr(session_events, "SessionWarningData", None)
        raw_event_cls = getattr(session_events, "RawSessionEventData", None)
        usage_info_cls, truncation_cls, compaction_start_cls, compaction_complete_cls = (
            getattr(session_events, name, ()) for name in (
                "SessionUsageInfoData", "SessionTruncationData", "SessionCompactionStartData",
                "SessionCompactionCompleteData"))

        model = catalog.get(request.model)
        if model is None or not _available(model):
            raise ProviderError("Copilot model is unavailable", code="model_unavailable")
        if request.reasoning not in (model.supported_reasoning_efforts or []):
            raise ValueError(f"Copilot model {request.model} does not support reasoning "
                             f"effort {request.reasoning}")
        from .wire_codec import encode_request_for_wire
        wire_request, wire_codec = encode_request_for_wire(request)
        system_text, prompt = _wire_texts(wire_request)
        # Above its own maximum a model may reject the request, so without a known maximum send no output limit.
        output_maximum = _model_output_maximum(model)
        output_limit = min(request.max_output_tokens, output_maximum) if limit_output and output_maximum else None
        expected_prompt_limit = _expected_prompt_limit_floor(model, request)
        observation.model_limits = _model_limits(request)
        observation.model_answer = None
        observation.peak_input_tokens = None
        observation.peak_output_tokens = None
        observation.start_send(conversation.next_turn(
            wire_request, prompt, resume=resume,
            max_input_tokens=min(expected_prompt_limit or request.max_input_tokens, request.max_input_tokens),
        ) if conversation is not None and isinstance(wire_request, ReviewModelRequest) else None)
        continuation = observation.turn.continuation if observation.turn is not None else None
        answer_id: Any = None  # of an answer that the next turn can follow
        usage: list[AssistantUsageData] = []
        observation.reports = usage
        messages: dict[str, list[Mapping[str, Any]]] = {}
        last_session_error: Any | None = None
        summarized = False  # the runtime put a summary in the place of the history

        def classify_error(
            err_data: Any | None,
            raw_msg: str | None = None,
        ) -> ProviderError | ExecutionLimit:
            return _classify_session_error(
                err_data,
                raw_msg,
                requested_model=request.model,
                expected_prompt_limit=expected_prompt_limit,
                max_input_tokens=request.max_input_tokens,
            )

        def observe(event):
            nonlocal last_session_error, summarized
            if event.agent_id:
                return
            data = event.data
            if isinstance(data, AssistantUsageData):
                usage.append(data)
                observation.history_cut |= summarized
                observation.model_limits = _model_limits(request, data)
                observation.model_answer = _model_answer(usage)
            elif raw_event_cls is not None and isinstance(data, raw_event_cls):
                raw_event = data.raw if isinstance(data.raw, Mapping) else {}
                message = raw_event.get("message")
                if (raw_event.get("kind") == "message" and isinstance(message, Mapping)
                        and message.get("role") == "assistant" and isinstance(message.get("apiCallId"), str)):
                    messages.setdefault(message["apiCallId"], []).append(message)
            elif isinstance(data, usage_info_cls):
                observation.runtime_tokens = peak_reported(
                    [observation.runtime_tokens, getattr(data, "current_tokens", None)])
                observation.runtime_limit = _positive_int(getattr(data, "token_limit", None))
            elif isinstance(data, truncation_cls):
                removed = token_count(getattr(data, "messages_removed_during_truncation", None)) or 0
                observation.messages_removed += removed
                observation.history_cut |= bool(removed or getattr(data, "tokens_removed_during_truncation", None))
                observation.runtime_tokens = peak_reported(
                    [observation.runtime_tokens, getattr(data, "pre_truncation_tokens_in_messages", None)])
            elif isinstance(data, compaction_start_cls):
                # A model call of its own that has no usage event.
                observation.compacting = observation.compaction_seen = observation.usage_incomplete = True
            elif isinstance(data, compaction_complete_cls):
                observation.compacting = observation.compaction_seen = observation.usage_incomplete = True
                if getattr(data, "success", None) is not False:
                    summarized = True
                    observation.messages_removed += token_count(getattr(data, "messages_removed", None)) or 0
                spent = getattr(data, "compaction_tokens_used", None)
                if None not in (token_count(getattr(spent, name, None)) for name in ("input_tokens", "output_tokens")):
                    row = usage_counts(spent)
                    observation.spent.append({name: value or 0 for name, value in row.items()})
            elif session_error_cls is not None and isinstance(data, session_error_cls):
                last_session_error = data
                error = classify_error(data)
                if isinstance(error, PromptLimitExceeded):
                    observation.model_limits = _model_limits(request, prompt_limit=error.cap)
                if isinstance(error, ProviderError):
                    if error.code == "content_filter" and observation.policy_refusal is None:
                        observation.policy_refusal = error
                    if error.code in {"session_error", "network"}:
                        taint_current_worker(error.code)
            elif (observation.policy_refusal is None and session_warning_cls is not None
                  and isinstance(data, session_warning_cls)
                  and getattr(data, "warning_type", None) == "policy_blocked"):
                warning_detail = build_policy_detail(
                    provider="copilot-sdk", error_code="policy_blocked", error_type="warning",
                    raw_message=str(getattr(data, "message", "") or "policy_blocked"),
                )
                observation.policy_refusal = ProviderError(
                    "Copilot provider blocked the request under content policy",
                    retryable=False, code="content_filter",
                    policy_detail=warning_detail,
                    provider_detail={**warning_detail, "error_type": "warning"},
                )

        session_kwargs: dict[str, Any] = {}
        context_tier = _context_tier_for_request(model, request.max_input_tokens)
        if context_tier is not None:
            session_kwargs["context_tier"] = context_tier
        if system_text is not None:
            # Copilot caches only its system text across sessions, never the start of a message.
            session_kwargs["system_message"] = {"mode": "append", "content": system_text}
        options: dict[str, Any] = dict(
            model=request.model, reasoning_effort=request.reasoning,
            working_directory=working, config_directory=working,
            available_tools=[], tools=[], mcp_servers={}, custom_agents=[],
            excluded_tools=["builtin:*", "mcp:*", "custom:*"],
            on_permission_request=lambda *_: PermissionDecisionUserNotAvailable(),
            skip_custom_instructions=True, enable_config_discovery=False,
            enable_on_demand_instruction_discovery=False, enable_file_hooks=False,
            enable_host_git_operations=False, enable_skills=False, enable_session_store=False,
            enable_session_telemetry=False, request_extensions=False,
            # "enabled" alone does not stop the summary at 80%; both thresholds at the limit itself do.
            infinite_sessions={"enabled": False, "background_compaction_threshold": 1.0,
                               "buffer_exhaustion_threshold": 1.0},
            model_capabilities=ModelCapabilitiesOverride(limits=ModelLimitsOverride(
                max_prompt_tokens=expected_prompt_limit or request.max_input_tokens,
                max_output_tokens=output_limit)),
            on_event=observe,
            **session_kwargs,
        )
        if continuation is None:
            session = await client.create_session(**options)
        else:
            try:
                continuation.restore(working)
                session = await client.resume_session(continuation.session_id, **options)
            except Exception as error:
                if is_start_refusal(error):
                    raise
                raise SessionNotContinued() from error
        session_state = {"entered": False, "disconnected": False}

        def keep_turn() -> None:
            if observation.turn is not None:
                # The runtime and the provider count differently, and the runtime's limit follows its own count.
                size = None if observation.runtime_tokens is None or observation.compacting else total_reported(
                    [peak_reported([observation.runtime_tokens, observation.peak_input_tokens]),
                     observation.peak_output_tokens])
                observation.turn = observation.turn.answered(
                    working, session_id=session.session_id, message_id=answer_id, context_tokens=size,
                    token_limit=observation.runtime_limit)

        async with (
            _managed(_delete_after_use(client, session.session_id, working, session_state, keep_turn),
                     "session deletion"),
            _managed(_session_scope(session, session_state), "session"),
        ):
            # The outer deadline covers authentication, catalog lookup, creation, and inference.
            try:
                response = await _send_and_wait(session, prompt if continuation is None else continuation.text,
                                                timeout_seconds=timeout_seconds)
            except (asyncio.CancelledError, TimeoutError) as original:
                try:
                    # _run owns the single cleanup deadline; wait_for could itself wait forever
                    # for a cancellation-resistant abort coroutine.
                    await session.abort()
                except BaseException as error:
                    if is_start_refusal(error):
                        taint_current_worker(PROCESS_LIMIT)  # ends the process, and the turn with it
                        raise original
                    failure = _cleanup_failure("Copilot session abort failed")
                    original.add_note("Copilot session abort failed")
                    raise original from failure
                raise
            except RuntimeError as exc:
                if type(exc) is RuntimeError:
                    msg = str(exc)
                    if msg in _DISCONNECTED_SESSION_MESSAGES:
                        taint_current_worker("session_error" if last_session_error is not None else "network")
                        if last_session_error is not None:
                            raise classify_error(last_session_error) from None
                        raise ProviderError(
                            "Copilot session disconnected before response completed",
                            retryable=True,
                            code="network",
                        ) from None
                    if msg.startswith("Session error:") or "no response was returned" in msg.lower():
                        classified = classify_error(last_session_error, msg)
                        if isinstance(classified, ProviderError) and classified.code in {"session_error", "network"}:
                            taint_current_worker(classified.code)
                        raise classified from None
                    if msg == "Run completed without a structured assistant response":
                        if last_session_error is not None:
                            classified = classify_error(last_session_error)
                            if isinstance(classified, ProviderError) and classified.code in {"session_error", "network"}:
                                taint_current_worker(classified.code)
                            raise classified from None
                        raise ModelOutputError("Copilot returned no final assistant message") from None
                raise
            except Exception as exc:
                if type(exc) is Exception and (
                    last_session_error is not None
                    or str(exc).startswith("Session error:")
                    or "no response was returned" in str(exc).lower()
                ):
                    classified = classify_error(last_session_error, str(exc))
                    if isinstance(classified, ProviderError) and classified.code in {"session_error", "network"}:
                        taint_current_worker(classified.code)
                    raise classified from None
                raise
            if observation.history_cut or (summarized and not usage):
                observation.history_cut = True
                raise HistoryCut()
            if observation.policy_refusal is not None:
                raise observation.policy_refusal
            if (
                response is None
                or not isinstance(response.data, AssistantMessageData)
                or (
                    last_session_error is not None
                    and not str(getattr(response.data, "content", "") or "").strip()
                )
            ):
                if last_session_error is not None:
                    classified = classify_error(last_session_error)
                    if isinstance(classified, ProviderError) and classified.code in {"session_error", "network"}:
                        taint_current_worker(classified.code)
                    raise classified
                raise ModelOutputError("Copilot returned no final assistant message")
            data = response.data
            reported = [getattr(item, "model", None) for item in usage]
            final_model = getattr(data, "model", None)
            if final_model is not None and final_model != "":
                reported.append(final_model)

            reports = [usage_counts(item) for item in usage]
            own = total_counts(reports)
            totals = total_counts([*observation.spent, *reports])
            observation.usage_incomplete |= bool(observation.spent) and not usage
            invalid_usage = any(value is not None and token_count(value) is None
                                for row in reports for value in row.values())
            peak_input_tokens, peak_output_tokens = observation.record_subcall_peaks(
                reports,
                fallback_input_tokens=own["input_tokens"],
                fallback_output_tokens=own["output_tokens"],
                invalid=invalid_usage,
            )
            if any(value is not None and not isinstance(value, str) for value in reported):
                raise CopilotRoutingError("invalid_model_identity", usage=totals)
            served = set(reported)
            if served != {request.model}:
                named = {value for value in served if isinstance(value, str) and value.strip()}
                if len(named) == 1 and served == named:
                    identity = named.pop()
                    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}", identity):
                        raise CopilotRoutingError("invalid_model_identity", usage=totals)
                    raise CopilotRoutingError("unexpected_tools_and_model_mismatch" if data.tool_requests
                                              else "served_model_mismatch", served_model=identity, usage=totals)
                raise CopilotRoutingError("conflicting_model_identity" if len(named) > 1
                                          else "missing_model_identity", usage=totals)
            if data.tool_requests:
                raise ModelOutputError("Copilot requested tools in a tool-free inference session")
            raw, complete, parts = _whole_answer(data, usage, messages)
            observation.model_answer = _model_answer(usage, parts)
            usage_payload = totals if usage or observation.spent else None
            shown = storable_text(raw) if isinstance(raw, str) else ""
            if isinstance(raw, str) and "{" not in raw:
                raise_for_soft_cyber_refusal(
                    shown,
                    provider="copilot-sdk",
                    error_type="no_json_object",
                    usage=usage_payload,
                )
            try:
                if not complete:
                    raise ModelOutputError(
                        "Copilot answer cut off at the output limit; its parts cannot be joined with certainty",
                        failure_class="truncated_output", stop_reason="max_tokens")
                proposal = wire_codec.reconstitute(parse_model_payload(raw, request.schema))
            except ModelOutputError as exc:
                if isinstance(raw, str):
                    raise_for_soft_cyber_refusal(
                        shown,
                        provider="copilot-sdk",
                        error_type=exc.failure_class or "soft_refusal",
                        usage=usage_payload,
                    )
                bounded = shown.encode("utf-8")
                wrapped = ModelOutputError(
                    str(exc),
                    raw_response=bounded[:2 * 1024 * 1024].decode("utf-8", "ignore"),
                    rejected_output=bounded[:131072].decode("utf-8", "ignore"),
                    failure_class=exc.failure_class,
                    stop_reason=exc.stop_reason,
                    usage=usage_payload,
                    raw_response_truncated=len(bounded) > 2 * 1024 * 1024,
                )
                for note in getattr(exc, "__notes__", ()) or ():
                    if isinstance(note, str):
                        wrapped.add_note(note[:1024])
                raise wrapped from exc
            result = attach_peak_tokens(
                ModelResult(
                    proposal=proposal,
                    **totals,
                    raw_response=raw,
                    served_model=request.model,
                    served_provider="copilot-sdk",
                    usage_unavailable_reason=("invalid_provider_usage" if invalid_usage else
                                              INCOMPLETE_USAGE if observation.usage_incomplete else None),
                    peak_input_tokens=peak_input_tokens,
                ),
                peak_input_tokens=peak_input_tokens,
                peak_output_tokens=peak_output_tokens,
            )
            result = Usage.from_result(result).normalize(result)
            if parts == 1:
                answer_id = getattr(data, "message_id", None)
            return result

def send(request: ModelRequest | ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
    observation = ConnectionObservation()
    conversation = current_conversation()
    try:
        result = _run(_send(request, timeout_seconds, observation, conversation), timeout_seconds)
        if observation.policy_refusal is not None:
            raise observation.policy_refusal
    except BaseException as error:
        # The worker classifies disconnects and timeouts after abort/teardown. Only supersede
        # ordinary turn outcomes, never cancellation, unconfirmed cleanup or programming errors.
        failure = error
        if (observation.policy_refusal is not None
                and isinstance(error, (ProviderError, ModelTimeout, ModelOutputError, ExecutionLimit,
                                       CopilotRoutingError))):
            failure = observation.policy_refusal
        elif (isinstance(error, ProviderError) and error.code == "upstream_error"
              and error.provider_detail and error.provider_detail.get("unrequested_budget_limit") is True):
            failure = CopilotRoutingError(
                "unrequested_prompt_budget", enforced_prompt_limit=error.provider_detail["enforced_prompt_limit"],
                expected_prompt_limit=error.provider_detail["expected_prompt_limit"])
        failure.client_reused = observation.client_reused
        failure.client_cold_start_ms = observation.client_cold_start_ms
        failure.model_limits = observation.model_limits
        failure.model_answer = observation.model_answer
        failure.transport = observation.transport
        observation.account_failure(failure)
        if failure is not error:
            raise failure from None
        raise
    if conversation is not None and observation.turn is not None:
        if observation.compacting:
            conversation.clear()
        else:
            conversation.record(observation.turn)
    base = ModelResult(**{name: getattr(result, name) for name in ModelResult.__slots__})
    updated = replace(
        base,
        client_reused=observation.client_reused,
        client_cold_start_ms=observation.client_cold_start_ms,
        model_limits=observation.model_limits,
        model_answer=observation.model_answer,
        transport=observation.transport,
    )
    return attach_peak_tokens(
        updated,
        peak_input_tokens=(
            observation.peak_input_tokens
            if observation.peak_input_tokens is not None
            else getattr(result, "peak_input_tokens", None)
        ),
        peak_output_tokens=(
            observation.peak_output_tokens
            if observation.peak_output_tokens is not None
            else getattr(result, "peak_output_tokens", None)
        ),
    )


def models(names: Sequence[str], *, timeout_seconds: int) -> dict[str, Any]:
    return _run(_models(names), timeout_seconds)


def verify(profile: str | None = None) -> dict[str, Any]:
    """Check the selected profile's account/model catalog without running a review or inference.

    A model that only disabled jobs name isn't needed for a run, so its absence isn't a failure.
    """
    from appsec_review.config import load_config
    from appsec_review.jobs.job_review_intake.job import configured_models
    from appsec_review.runtime.selection import resolved_job_is_enabled

    config = load_config(os.environ.get("APPSEC_REVIEW_CONFIG") or "appsec-review.toml", profile=profile)
    document = json.loads(config.resolved_json)
    configured = configured_models(document)
    if not configured or any(item["provider"] != "copilot-sdk" for item in configured):
        raise RuntimeError(
            "Copilot worker authentication requires every configured model to use copilot-sdk; "
            f"profile {config.profile!r} contains non-Copilot models or no configured models"
        )
    jobs = document["jobs"]
    names = sorted({item["model"] for item in configured
                    if resolved_job_is_enabled(item["job_id"], jobs[item["job_id"]])})
    try:
        report = models(names, timeout_seconds=120)
    finally:
        shutdown_copilot_worker_pool(suppress_errors=True)
    unavailable = [name for name in names if not report["models"][name]["available"]]
    if unavailable:
        raise RuntimeError(f"Copilot worker models are unavailable: {', '.join(unavailable)}")
    return {"provider": "copilot-sdk", "method": "catalog", "models": names}
