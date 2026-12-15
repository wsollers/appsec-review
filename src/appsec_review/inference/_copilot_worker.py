"""Synchronous worker ownership of a single event loop and its authenticated SDK transport."""
from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from contextlib import AsyncExitStack, asynccontextmanager, contextmanager
from dataclasses import dataclass
import inspect
import json
import math
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time

from .errors import ExecutionContractError, ExecutionLimit, FailureCategory, ModelTimeout, ProviderError, failure_category


_CLEANUP_SECONDS = 5
_STOP_TIMEOUT_SECONDS = 3.0
_CATALOG_TTL_SECONDS = 300
_catalog_clock = time.monotonic
_startup_clock = time.monotonic
_local = threading.local()
_POPEN_PATCH_LOCK = threading.Lock()


class _GroupedSubprocessModule:
    """Ensure Copilot CLI subprocesses spawn in their own POSIX session/process group."""

    _appsec_pgroup_wrapped = True

    def __init__(self, underlying):
        self._underlying = underlying

    def Popen(self, *args, **kwargs):
        if os.name == "posix":
            kwargs.setdefault("start_new_session", True)
        return self._underlying.Popen(*args, **kwargs)

    def __getattr__(self, name: str):
        return getattr(self._underlying, name)


def _ensure_sdk_process_group_popen() -> None:
    client_mod = sys.modules.get("copilot.client")
    if client_mod is None:
        try:
            import copilot.client as client_mod  # type: ignore[no-redef]
        except ImportError:
            return
    subproc = getattr(client_mod, "subprocess", None)
    if subproc is None or getattr(subproc, "_appsec_pgroup_wrapped", False):
        return
    with _POPEN_PATCH_LOCK:
        subproc = getattr(client_mod, "subprocess", None)
        if subproc is not None and not getattr(subproc, "_appsec_pgroup_wrapped", False):
            client_mod.subprocess = _GroupedSubprocessModule(subproc)


def popen_in_process_group(*args, **kwargs) -> subprocess.Popen:
    if os.name == "posix":
        kwargs.setdefault("start_new_session", True)
    return subprocess.Popen(*args, **kwargs)


def kill_process_group(proc) -> bool:
    if proc is None:
        return False
    pid = getattr(proc, "pid", None)
    poll = getattr(proc, "poll", None)
    if callable(poll) and poll() is not None:
        return True
    if os.name == "posix" and isinstance(pid, int) and pid > 0 and pid != os.getpid() and pid != os.getpgrp():
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            kill_fn = getattr(proc, "kill", None)
            if callable(kill_fn):
                try:
                    kill_fn()
                except (ProcessLookupError, PermissionError, OSError):
                    pass
    else:
        kill_fn = getattr(proc, "kill", None)
        if callable(kill_fn):
            try:
                kill_fn()
            except (ProcessLookupError, PermissionError, OSError):
                pass
    wait_fn = getattr(proc, "wait", None)
    if callable(wait_fn):
        try:
            wait_fn(timeout=1.0)
        except Exception:
            pass
    return bool(callable(poll) and poll() is not None)


def _kill_client_processes(client) -> bool:
    if getattr(client, "_is_external_server", False):
        return False
    reaped_any = False
    seen_ids: set[int] = set()
    for attr in ("_cli_process", "_process"):
        proc = getattr(client, attr, None)
        if proc is None or id(proc) in seen_ids:
            continue
        seen_ids.add(id(proc))
        pid = getattr(proc, "pid", None)
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
            continue
        if kill_process_group(proc):
            reaped_any = True
    return reaped_any


def _accepts_timeout_kwarg(fn) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return True
    for param in sig.parameters.values():
        if param.kind is inspect.Parameter.VAR_KEYWORD or param.name == "timeout":
            return True
    return False


async def _send_and_wait(session, prompt: str, *, timeout_seconds: float):
    send_fn = session.send_and_wait
    if _accepts_timeout_kwarg(send_fn):
        return await send_fn(prompt, timeout=timeout_seconds)
    return await send_fn(prompt)


class _UnconfirmedTeardown(ExecutionContractError):
    """Never reuse a worker whose SDK cleanup could not be confirmed."""


@asynccontextmanager
async def _managed(manager, label: str):
    """Treat an interrupted/failed SDK exit as unconfirmed cleanup, never as success."""
    entered = False
    body_error = None
    try:
        async with manager as value:
            entered = True
            try:
                yield value
            except BaseException as error:
                body_error = error
                raise
    except BaseException as error:
        if not entered or error is body_error:
            raise
        failure = _cleanup_failure(f"Copilot {label} teardown failed")
        cancellation = next((item for item in (body_error, error) if item is not None and
                             failure_category(item) is FailureCategory.CANCELLED), None)
        if cancellation is not None:
            cancellation.add_note(str(failure))
            raise cancellation from failure
        if isinstance(body_error, _UnconfirmedTeardown):
            body_error.add_note(f"{failure}: {error}")
            raise body_error
        if body_error is not None:
            failure.add_note(f"Primary failure ({type(body_error).__name__}): {body_error}")
        raise failure from error
    if body_error is not None:
        # An SDK context manager may not suppress cancellation or an application failure.
        raise body_error


def auth_home() -> Path:
    return Path(os.environ.get("APPSEC_COPILOT_HOME") or
                Path.home() / ".config" / "appsec-review" / "copilot").expanduser().resolve()


@asynccontextmanager
async def _client():
    try:
        from copilot import CopilotClient
    except ImportError as exc:
        raise ProviderError("Copilot SDK is unavailable; install appsec-review[copilot]",
                            code="sdk_unavailable") from exc
    _ensure_sdk_process_group_popen()
    home = auth_home()
    if not home.is_dir():
        raise ProviderError("Copilot worker login is missing", code="authentication_missing")
    # Git's identity must never become the inference identity, even when inherited from CI.
    environment = {key: value for key, value in os.environ.items()
                   if key not in {"GH_TOKEN", "GITHUB_TOKEN", "COPILOT_GITHUB_TOKEN",
                                  "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "OPENAI_API_KEY"}}
    environment["COPILOT_HOME"] = str(home)
    environment["COPILOT_SKIP_CLI_DOWNLOAD"] = "1"
    environment["COPILOT_GITHUB_TELEMETRY_DISABLED"] = "true"
    async with _managed(_private_directory("appsec-copilot-"), "transport directory") as working:
        client = CopilotClient(
            mode="empty", base_directory=str(home), working_directory=working,
            env=environment, use_logged_in_user=True,
        )
        # Register stop before startup: cancellation can interrupt __aenter__ after spawning the CLI.
        async with _managed(_stopping(client), "client"):
            try:
                await client.start()
            except RuntimeError as exc:
                if type(exc) is RuntimeError:
                    msg = str(exc)
                    if msg == "Timeout waiting for CLI server to start":
                        raise ModelTimeout("Copilot CLI startup timed out") from None
                    if (
                        msg == "CLI process exited before announcing port"
                        or msg.startswith("Process exited with ")
                        or isinstance(exc.__cause__, BrokenPipeError)
                    ):
                        raise ProviderError("Copilot connection failed", code="network", retryable=True) from None
                raise
            status = await client.get_auth_status()
            if not status.isAuthenticated:
                raise ProviderError("Copilot worker subscription login is required in APPSEC_COPILOT_HOME",
                                    code="authentication_missing")
            yield client


@asynccontextmanager
async def _private_directory(prefix):
    with tempfile.TemporaryDirectory(prefix=prefix) as path:
        yield path


@asynccontextmanager
async def _stopping(client):
    try:
        yield
    finally:
        stop_timeout = max(0.001, min(float(_STOP_TIMEOUT_SECONDS), float(_CLEANUP_SECONDS)))
        stop_error: BaseException | None = None
        timed_out = False
        try:
            await asyncio.wait_for(client.stop(), timeout=stop_timeout)
        except TimeoutError as exc:
            timed_out = True
            stop_error = exc
        except BaseException as exc:
            stop_error = exc
        finally:
            force_stopped = False
            if timed_out:
                force_stop = getattr(client, "force_stop", None)
                if callable(force_stop):
                    try:
                        await asyncio.wait_for(
                            force_stop(),
                            timeout=max(0.001, min(1.0, float(_CLEANUP_SECONDS))),
                        )
                        force_stopped = True
                    except BaseException:
                        pass
            reaped = _kill_client_processes(client)
            if timed_out and (force_stopped or reaped):
                stop_error = None
        if stop_error is not None:
            raise stop_error


def _cleanup_failure(message: str, *, pending_tasks: int = 0) -> ExecutionContractError:
    from appsec_review.runtime import execution_safety as safety
    from appsec_review.runtime.resources import quarantine_resources
    error = _UnconfirmedTeardown(message)
    try:
        quarantine_resources("copilot_teardown_unconfirmed")
    except Exception as failure:
        error.add_note(f"Copilot resource quarantine failed ({type(failure).__name__})")
    try:
        safety.retain_failure("copilot.cleanup", error, pending_tasks=pending_tasks, category="contract")
    except Exception as failure:
        error.add_note(f"Copilot cleanup evidence publication failed ({type(failure).__name__})")
    return error


def _cleanup_over(original: BaseException | None, cleanup: BaseException):
    if original is not None and failure_category(original) is FailureCategory.CANCELLED:
        original.add_note(str(cleanup))
        raise original from cleanup
    raise cleanup from original


def _cancel_tasks(loop, tasks, deadline):
    if not tasks:
        return
    for task in tasks:
        task.cancel()
    done, pending = loop.run_until_complete(asyncio.wait(tasks, timeout=max(0, deadline - time.monotonic())))
    if pending:
        raise _cleanup_failure("Copilot teardown exceeded its cancellation bound", pending_tasks=len(pending))
    for task in done:
        try:
            task.result()
        except asyncio.CancelledError as cancelled:
            if isinstance(cancelled.__cause__, _UnconfirmedTeardown):
                raise cancelled.__cause__
        except _UnconfirmedTeardown:
            raise
        except BaseException as error:
            raise _cleanup_failure("Copilot cancellation cleanup failed") from error


@dataclass
class ConnectionObservation:
    client_reused: bool | None = None
    client_cold_start_ms: int | None = None
    policy_refusal: ProviderError | None = None
    peak_input_tokens: int | None = None
    peak_output_tokens: int | None = None

    def record_subcall_peaks(
        self,
        reports: Sequence[Mapping[str, object]],
        *,
        fallback_input_tokens: int | None = None,
        fallback_output_tokens: int | None = None,
        invalid: bool = False,
    ) -> tuple[int | None, int | None]:
        from .usage import peak_reported, token_count

        if invalid:
            self.peak_input_tokens = None
            self.peak_output_tokens = None
            return None, None
        peak_in = peak_reported([row.get("input_tokens") for row in reports])
        if peak_in is None:
            peak_in = token_count(fallback_input_tokens)
        peak_out = peak_reported([row.get("output_tokens") for row in reports])
        if peak_out is None:
            peak_out = token_count(fallback_output_tokens)
        self.peak_input_tokens = peak_in
        self.peak_output_tokens = peak_out
        return peak_in, peak_out


_JSONRPC_CALLER_ERROR_CODES = frozenset({-32700, -32600, -32601, -32602})
_AUTH_ERROR_MARKERS = (
    "not authenticated",
    "unauthenticated",
    "unauthorized",
    "authentication failed",
    "invalid token",
)


_RPC_CONTEXT_LENGTH_CODES = frozenset({
    "context_length_exceeded",
    "prompt_too_long",
    "max_tokens_exceeded",
    "token_limit_exceeded",
    "invalid_prompt_length",
})
_RPC_CONTEXT_LENGTH_MARKERS = (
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


def _classify_jsonrpc_error(error: BaseException) -> ProviderError | ExecutionLimit:
    from .cyber_filter import build_policy_detail, is_cyber_policy_rejection

    rpc_code = getattr(error, "code", None)
    message = str(getattr(error, "message", None) or "").strip()
    data = getattr(error, "data", None)
    data_text = ""
    kind = ""
    status_code: int | None = None
    if isinstance(data, Mapping):
        kind = str(data.get("kind") or "").strip().lower()
        raw_status = data.get("status_code") if "status_code" in data else data.get("status")
        if isinstance(raw_status, int) and not isinstance(raw_status, bool):
            status_code = raw_status
        data_text = json.dumps(data, sort_keys=True, default=str)
    elif data is not None:
        data_text = str(data).strip()

    if not kind and "{" in message:
        tail = message[message.find("{"):]
        try:
            parsed = json.loads(tail)
        except ValueError:
            parsed = None
        if isinstance(parsed, Mapping):
            kind = str(parsed.get("kind") or "").strip().lower()
            raw_status = parsed.get("status_code") if "status_code" in parsed else parsed.get("status")
            if status_code is None and isinstance(raw_status, int) and not isinstance(raw_status, bool):
                status_code = raw_status

    raw_combined = f"{message}\n{data_text}".strip() if data_text else message
    lower_msg = raw_combined.lower()

    detail = build_policy_detail(
        provider="copilot-sdk",
        status_code=status_code,
        error_code="jsonrpc_error",
        error_type=kind or None,
        raw_message=raw_combined or "jsonrpc_error",
    )

    if is_cyber_policy_rejection(
        status_code=status_code,
        error_code=kind or None,
        message=raw_combined,
    ):
        return ProviderError(
            "Copilot provider blocked the request under content policy",
            retryable=False,
            code="content_filter",
            policy_detail=detail,
            provider_detail=detail,
        )
    if (
        status_code == 413
        or kind in _RPC_CONTEXT_LENGTH_CODES
        or any(marker in lower_msg for marker in _RPC_CONTEXT_LENGTH_MARKERS)
    ):
        return ExecutionLimit("model_token_cap")
    if isinstance(rpc_code, int) and not isinstance(rpc_code, bool) and rpc_code in _JSONRPC_CALLER_ERROR_CODES:
        return ProviderError(
            "Copilot RPC request was rejected",
            retryable=False,
            code="rpc_invalid_request",
            provider_detail=detail,
        )
    if (
        status_code in (401, 403)
        or kind in {"auth", "authentication", "authorization"}
        or any(marker in lower_msg for marker in _AUTH_ERROR_MARKERS)
    ):
        return ProviderError(
            "Copilot worker authentication failed",
            retryable=False,
            code="authentication_missing",
            provider_detail=detail,
        )
    if (
        status_code == 429
        or kind in {"rate_limit", "rate_limit_exceeded", "too_many_requests"}
        or "rate limit" in lower_msg
        or "too many requests" in lower_msg
    ):
        return ProviderError(
            "Copilot provider rate limit exceeded",
            retryable=True,
            code="rate_limit",
            provider_detail=detail,
        )
    return ProviderError(
        "Copilot RPC request failed",
        retryable=True,
        code="network",
        provider_detail=detail,
    )


def _classify_sdk_error(error: BaseException) -> BaseException:
    if isinstance(error, (ConnectionError, EOFError)):
        return ProviderError("Copilot connection failed", code="network", retryable=True)
    cls = type(error)
    if cls.__module__.startswith("copilot"):
        if cls.__name__ == "ProcessExitedError":
            return ProviderError("Copilot connection failed", code="network", retryable=True)
        if cls.__name__ == "JsonRpcError":
            return _classify_jsonrpc_error(error)
    return error


class _Worker:
    def __init__(self):
        self.loop = None
        self.stack = AsyncExitStack()
        self.client = None
        self.catalog = {}
        self.home = None
        self.expires = 0.0
        self.transport_tasks = set()
        self.poisoned = False

    async def connection(self, observation: ConnectionObservation | None):
        if observation is not None:
            observation.client_reused = self.client is not None
            if observation.client_reused:
                observation.client_cold_start_ms = 0
        if self.client is not None:
            # A cached catalog must not make a dead connection look healthy.
            await self.client.ping()
        else:
            started = _startup_clock()
            before = asyncio.all_tasks()
            self.home = auth_home()
            try:
                self.client = await self.stack.enter_async_context(_client())
                self.catalog = {item.id: item for item in await self.client.list_models()}
                self.expires = _catalog_clock() + _CATALOG_TTL_SECONDS
            finally:
                self.transport_tasks = asyncio.all_tasks() - before
                if observation is not None:
                    observation.client_cold_start_ms = int((_startup_clock() - started) * 1000)
        return self.client, self.catalog

    async def reset_connection(self, observation: ConnectionObservation | None):
        prior_cold = (observation.client_cold_start_ms or 0) if observation is not None else 0
        self.client, self.catalog = None, {}
        self.transport_tasks.clear()
        stack, self.stack = self.stack, AsyncExitStack()
        close_task = asyncio.create_task(stack.aclose())
        done, _ = await asyncio.wait({close_task}, timeout=_CLEANUP_SECONDS)
        if not done:
            close_task.cancel()
            self.poisoned = True
            raise _cleanup_failure("Copilot client teardown exceeded its cancellation bound")
        try:
            close_task.result()
        except _UnconfirmedTeardown:
            self.poisoned = True
            raise
        except BaseException as error:
            self.poisoned = True
            failure = _cleanup_failure("Copilot client teardown failed")
            failure.__cause__ = error
            raise failure
        client, catalog = await self.connection(observation)
        if observation is not None and observation.client_cold_start_ms is not None:
            observation.client_cold_start_ms += prior_cold
        return client, catalog

    def close(self, deadline):
        loop = self.loop
        if loop is None:
            return
        self.loop, self.client, self.catalog = None, None, {}
        self.transport_tasks.clear()
        stack, self.stack = self.stack, AsyncExitStack()
        close_error: BaseException | None = None
        try:
            close = loop.create_task(stack.aclose())
            done, _ = loop.run_until_complete(asyncio.wait({close}, timeout=max(0, deadline - time.monotonic())))
            if not done:
                close.cancel()
                raise _cleanup_failure("Copilot client teardown exceeded its cancellation bound")
            close.result()
        except _UnconfirmedTeardown as error:
            self.poisoned = True
            close_error = error
        except BaseException as error:
            self.poisoned = True
            failure = _cleanup_failure("Copilot client teardown failed")
            failure.__cause__ = error
            close_error = failure
        cancel_deadline = max(deadline, time.monotonic() + min(1.0, _CLEANUP_SECONDS))
        try:
            _cancel_tasks(loop, asyncio.all_tasks(loop), cancel_deadline)
        except BaseException as cancel_error:
            self.poisoned = True
            if close_error is not None:
                cancel_error.add_note(f"Prior client teardown failure: {close_error}")
                raise cancel_error from close_error
            raise
        finally:
            loop.close()
        if close_error is not None:
            raise close_error

    def run(self, operation, timeout_seconds, *, one_shot=False):
        from appsec_review.runtime import execution_safety as safety
        deadline = time.monotonic() + timeout_seconds
        try:
            if self.poisoned:
                raise ExecutionContractError("Copilot worker teardown is unconfirmed")
            safety.check_running()
            if self.client is not None and self.home != auth_home():
                self.close(min(deadline, time.monotonic() + _CLEANUP_SECONDS))
                safety.check_running()
            elif self.client is not None and _catalog_clock() >= self.expires:
                self.close(min(deadline, time.monotonic() + _CLEANUP_SECONDS))
                safety.check_running()
            if self.loop is None:
                self.loop = asyncio.new_event_loop()
            if time.monotonic() >= deadline:
                raise ModelTimeout("Copilot call timed out")
            task = self.loop.create_task(operation)
        except BaseException:
            operation.close()
            raise

        async def bounded():
            while not task.done():
                safety.check_running()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ModelTimeout("Copilot call timed out")
                await asyncio.wait({task}, timeout=min(0.1, remaining))
            try:
                safety.check_running()
            except BaseException as stop:
                # The STOP poll can race a task that already raised a cleanup failure.
                # Observe that failure as well, preserving cancellation as control flow.
                try:
                    task.result()
                except BaseException as error:
                    cleanup = error if isinstance(error, _UnconfirmedTeardown) else error.__cause__
                    if isinstance(cleanup, _UnconfirmedTeardown):
                        _cleanup_over(stop, cleanup)
                raise
            return task.result()

        try:
            result = self.loop.run_until_complete(bounded())
        except TimeoutError as error:
            original = (error.__cause__ if isinstance(error.__cause__, _UnconfirmedTeardown)
                        else ModelTimeout("Copilot call timed out"))
        except BaseException as error:
            original = _classify_sdk_error(error)
        else:
            original = None

        cleanup_deadline = time.monotonic() + _CLEANUP_SECONDS
        try:
            # Startup RPC readers belong to the client, not the session. Leave them running
            # until stop; never let an unfinished request/abort task escape into another turn.
            _cancel_tasks(self.loop, asyncio.all_tasks(self.loop) - self.transport_tasks, cleanup_deadline)
        except BaseException as cleanup:
            self.poisoned = True
            try:
                self.close(cleanup_deadline)
            finally:
                _cleanup_over(original, cleanup)
        if original is not None:
            if isinstance(original, _UnconfirmedTeardown) or isinstance(original.__cause__, _UnconfirmedTeardown):
                self.poisoned = True
            try:
                self.close(cleanup_deadline)
            except BaseException as cleanup:
                _cleanup_over(original, cleanup)
            raise original
        if one_shot:
            self.close(min(deadline, cleanup_deadline))
        return result


@contextmanager
def worker_scope():
    """Own a lazy synchronous Copilot transport for one worker on this thread; close on exit.

    Nested scopes on the same thread reuse the outermost scope's transport and leave teardown
    to that outer owner. Standalone send/models calls are one-shot. Scopes never inherit
    another thread's client or session, including when a caller copies its context into a
    thread pool.
    """
    previous = getattr(_local, "worker", None)
    if previous is not None:
        yield
        return
    owner_ident = threading.get_ident()
    worker = _local.worker = _Worker()
    try:
        yield
    except BaseException as original:
        try:
            worker.close(time.monotonic() + _CLEANUP_SECONDS)
        except BaseException as cleanup:
            _cleanup_over(original, cleanup)
        raise
    else:
        worker.close(time.monotonic() + _CLEANUP_SECONDS)
    finally:
        if threading.get_ident() == owner_ident:
            _local.worker = previous


def _run(operation, timeout_seconds: int):
    if (type(timeout_seconds) not in (int, float) or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0):
        operation.close()
        raise ExecutionContractError("Copilot timeout_seconds must be finite and positive")
    worker = getattr(_local, "worker", None)
    if worker is not None:
        return worker.run(operation, timeout_seconds)
    with worker_scope():
        return _local.worker.run(operation, timeout_seconds, one_shot=True)


async def _connection(observation: ConnectionObservation | None = None):
    return await _local.worker.connection(observation)


async def _reset_connection(observation: ConnectionObservation | None = None):
    return await _local.worker.reset_connection(observation)
