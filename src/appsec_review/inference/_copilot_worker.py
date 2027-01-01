"""Bounded process-wide pool of warm Copilot SDK transports and their event loops."""
from __future__ import annotations

import asyncio
import atexit
from collections import deque
from collections.abc import Mapping, Sequence
from contextlib import AsyncExitStack, asynccontextmanager, contextmanager
from contextvars import ContextVar
from collections.abc import Callable
from dataclasses import dataclass, field
import errno
try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    _fcntl = None  # type: ignore[assignment]
import hashlib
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
from typing import TYPE_CHECKING, Any

from appsec_review.config.limits import AUTO

from .errors import (
    PROCESS_LIMIT, ExecutionContractError, ExecutionLimit, FailureCategory, ModelTimeout, ProviderError,
    failure_category, is_start_refusal, process_limit_error, worker_died_error,
)
from .usage import INCOMPLETE_USAGE, total_counts, usage_counts

if TYPE_CHECKING:
    from .conversation import Turn


_CLEANUP_SECONDS = 5
_STOP_TIMEOUT_SECONDS = 3.0
# After a lost connection the local process gets this long to show that it has ended.
_EXIT_WAIT_SECONDS = 0.5
_CATALOG_TTL_SECONDS = 300
_IDLE_TTL_SECONDS = 180.0
_SUSTAINED_SLOT_WAIT_EVICT_SECONDS = 2.0
_IDLE_CHECK_SECONDS = 5.0
_PARALLEL_CLOSES = 16

MAX_COPILOT_DAEMONS_ENV = "APPSEC_REVIEW_MAX_COPILOT_DAEMONS"
GLOBAL_MAX_COPILOT_DAEMONS_ENV = "APPSEC_REVIEW_GLOBAL_MAX_COPILOT_DAEMONS"
GLOBAL_COPILOT_SLOTS_DIR_ENV = "APPSEC_REVIEW_COPILOT_SLOTS_DIR"
REDUCED_CONCURRENCY_ENV = "APPSEC_REVIEW_REDUCED_CONCURRENCY"
IDLE_TTL_ENV = "APPSEC_REVIEW_COPILOT_IDLE_TTL_SECONDS"
DEFAULT_MAX_COPILOT_DAEMONS = 10
REDUCED_MAX_COPILOT_DAEMONS = 4
REDUCED_BORROWED_MAX_COPILOT_DAEMONS = 8
REDUCED_BORROW_MAX_FOREIGN_BUSY_SLOTS = 2
REDUCED_BORROW_MEMORY_PRESSURE_LIMIT = 0.65
DEFAULT_GLOBAL_MAX_COPILOT_DAEMONS = 10
DEFAULT_GLOBAL_COPILOT_SLOTS_DIR = "/tmp/appsec-review-copilot-slots"
MAX_CONTENDED_IDLE_COPILOT_DAEMONS = 2
_QUEUE_TIMEOUT_MULTIPLIER = 4.0
_MIN_QUEUE_TIMEOUT_SECONDS = 1200.0
_CGROUP_MEMORY_DIR = Path("/sys/fs/cgroup")

_STRIPPED_ENV_KEYS = frozenset({
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "COPILOT_GITHUB_TOKEN",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "OPENAI_API_KEY",
})
_NON_SIGNATURE_ENV_KEYS = frozenset({
    MAX_COPILOT_DAEMONS_ENV,
    GLOBAL_MAX_COPILOT_DAEMONS_ENV,
    GLOBAL_COPILOT_SLOTS_DIR_ENV,
    REDUCED_CONCURRENCY_ENV,
    IDLE_TTL_ENV,
    "APPSEC_REVIEW_CYBER_FILTER_LOG_DIR",
    "APPSEC_REVIEW_COPILOT_ROUTING_LOG_DIR",
    "PYTEST_CURRENT_TEST",
})

_catalog_clock = time.monotonic
_startup_clock = time.monotonic
_idle_clock = time.monotonic
_local = threading.local()
_ACTIVE_WORKER: ContextVar[_Worker | None] = ContextVar("appsec_active_copilot_worker", default=None)
_POPEN_PATCH_LOCK = threading.Lock()
_POOL_LOCK = threading.Lock()
_POOL: _CopilotWorkerPool | None = None
_GLOBAL_SLOT_LOCK = threading.Lock()
_GLOBAL_SLOT_COND = threading.Condition(_GLOBAL_SLOT_LOCK)
_LOCAL_HELD_GLOBAL_SLOTS: set[tuple[str, int]] = set()


class _ScopeMarker:
    """Lightweight scope marker (never owns a CopilotClient or event loop)."""

    __slots__ = ("poisoned",)

    def __init__(self) -> None:
        self.poisoned = False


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


_RUNTIME_LIMIT_NAMES = {"maxPromptTokens": "max_prompt_tokens", "maxOutputTokens": "max_output_tokens",
                        "maxContextWindowTokens": "max_context_window_tokens"}


def _ensure_sdk_limit_names() -> None:
    """The SDK sends token limits under names the Copilot runtime silently ignores; use the names it reads."""
    client_mod = sys.modules.get("copilot.client")
    with _POPEN_PATCH_LOCK:
        convert = getattr(client_mod, "_capabilities_to_dict", None)
        if convert is None or getattr(convert, "_appsec_limit_names", False):
            return

        def renamed(capabilities):
            wire = convert(capabilities)
            if isinstance(wire.get("limits"), dict):
                wire["limits"] = {_RUNTIME_LIMIT_NAMES.get(name, name): value
                                  for name, value in wire["limits"].items()}
            return wire

        renamed._appsec_limit_names = True
        client_mod._capabilities_to_dict = renamed


async def _load_catalog(client) -> dict[str, Any]:
    """The models by ID. The SDK leaves out their output maximum, so take it from the runtime's own list."""
    catalog = {item.id: item for item in await client.list_models()}
    rpc = getattr(client, "_client", None)
    if rpc is None:
        return catalog
    listed = await rpc.request("models.list", {})
    for entry in listed.get("models") or () if isinstance(listed, Mapping) else ():
        capabilities = entry.get("capabilities") if isinstance(entry, Mapping) else None
        known = capabilities.get("limits") if isinstance(capabilities, Mapping) else None
        item = catalog.get(entry.get("id")) if isinstance(known, Mapping) else None
        limits = getattr(getattr(item, "capabilities", None), "limits", None)
        if limits is not None:
            limits.max_output_tokens = known.get("max_output_tokens")
    return catalog


def popen_in_process_group(*args, **kwargs) -> subprocess.Popen:
    if os.name == "posix":
        kwargs.setdefault("start_new_session", True)
    return subprocess.Popen(*args, **kwargs)


def _close_stream_quietly(stream) -> None:
    if stream is None:
        return
    transport = getattr(stream, "_transport", None)
    if transport is not None and transport is not stream:
        close_tr = getattr(transport, "close", None)
        if callable(close_tr) and not inspect.iscoroutinefunction(close_tr):
            try:
                close_tr()
            except (OSError, ValueError, RuntimeError, BufferError):
                pass
    close_fn = getattr(stream, "close", None)
    if callable(close_fn) and not inspect.iscoroutinefunction(close_fn):
        try:
            close_fn()
        except (OSError, ValueError, RuntimeError, BufferError):
            pass


def _close_process_pipes(proc_or_transport) -> None:
    if proc_or_transport is None:
        return
    for pipe_name in ("stdin", "stdout", "stderr"):
        _close_stream_quietly(getattr(proc_or_transport, pipe_name, None))
    get_pipe = getattr(proc_or_transport, "get_pipe_transport", None)
    if callable(get_pipe):
        for fd_num in (0, 1, 2):
            try:
                pipe_transport = get_pipe(fd_num)
            except Exception:
                pipe_transport = None
            _close_stream_quietly(pipe_transport)
        _close_stream_quietly(proc_or_transport)
    sub_transport = getattr(proc_or_transport, "_transport", None)
    if sub_transport is not None and sub_transport is not proc_or_transport:
        _close_process_pipes(sub_transport)


def _collect_client_processes_and_transports(client) -> list[object]:
    if getattr(client, "_is_external_server", False):
        return []
    found: list[object] = []
    seen_ids: set[int] = set()
    candidates = [
        getattr(client, "_cli_process", None),
        getattr(client, "_process", None),
        getattr(client, "_transport", None),
    ]
    rpc_client = getattr(client, "_client", None)
    if rpc_client is not None:
        candidates.extend([
            getattr(rpc_client, "_process", None),
            getattr(rpc_client, "process", None),
            getattr(rpc_client, "_transport", None),
        ])
    for item in candidates:
        if item is not None and id(item) not in seen_ids:
            seen_ids.add(id(item))
            found.append(item)
    return found


def kill_process_group(proc) -> bool:
    if proc is None:
        return False
    pid = getattr(proc, "pid", None)
    poll = getattr(proc, "poll", None)
    if callable(poll) and poll() is not None:
        _close_process_pipes(proc)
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
    terminated = bool(callable(poll) and poll() is not None)
    if terminated:
        _close_process_pipes(proc)
    return terminated


def _kill_client_processes(client, *, tracked: Sequence[object] = ()) -> bool:
    if getattr(client, "_is_external_server", False):
        return False
    reaped_any = False
    seen_ids: set[int] = set()
    for proc in (*tracked, *_collect_client_processes_and_transports(client)):
        if proc is None or id(proc) in seen_ids:
            continue
        seen_ids.add(id(proc))
        pid = getattr(proc, "pid", None)
        terminated = False
        if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0:
            if kill_process_group(proc):
                reaped_any = True
                terminated = True
        poll = getattr(proc, "poll", None)
        if terminated or not callable(poll) or poll() is not None:
            _close_process_pipes(proc)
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
        if label.startswith("session") and is_start_refusal(error):
            # Nothing is left running: the worker's process is ended after this call, and that is confirmed.
            taint_current_worker(PROCESS_LIMIT)
            if body_error is not None:
                raise body_error
            return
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


def _worker_environment(home: Path) -> dict[str, str]:
    # Git's identity must never become the inference identity, even when inherited from CI.
    environment = {key: value for key, value in os.environ.items()
                   if key not in _STRIPPED_ENV_KEYS}
    environment["COPILOT_HOME"] = str(home)
    environment["COPILOT_SKIP_CLI_DOWNLOAD"] = "1"
    environment["COPILOT_GITHUB_TELEMETRY_DISABLED"] = "true"
    return environment


def _worker_compatibility_signature() -> tuple[object, str, str]:
    copilot_mod = sys.modules.get("copilot")
    if copilot_mod is None:
        try:
            import copilot as copilot_mod  # type: ignore[no-redef]
        except ImportError:
            copilot_mod = None
    client_cls = getattr(copilot_mod, "CopilotClient", None) if copilot_mod is not None else None
    home = auth_home()
    env = _worker_environment(home)
    sig_env = {key: value for key, value in env.items() if key not in _NON_SIGNATURE_ENV_KEYS}
    payload = {
        "cli_path": env.get("COPILOT_CLI_PATH") or "",
        "cli_url": env.get("COPILOT_CLI_URL") or "",
        "env": sig_env,
        "integration_id": os.environ.get("GITHUB_COPILOT_INTEGRATION_ID", "").strip(),
    }
    digest = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return (client_cls, str(home), digest)


def _cgroup_memory_pressure_ratio(*, cgroup_dir: Path | None = None) -> float | None:
    root = _CGROUP_MEMORY_DIR if cgroup_dir is None else cgroup_dir
    try:
        raw_current = (root / "memory.current").read_text(encoding="utf-8").strip()
        raw_max = (root / "memory.max").read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not raw_current or not raw_max or raw_max == "max":
        return None
    try:
        current_bytes = int(raw_current)
        max_bytes = int(raw_max)
    except ValueError:
        return None
    if current_bytes < 0 or max_bytes <= 0:
        return None
    reclaimable_file = 0
    try:
        stat_txt = (root / "memory.stat").read_text(encoding="utf-8")
        stats: dict[str, int] = {}
        for line in stat_txt.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1].isdigit():
                stats[parts[0]] = int(parts[1])
        reclaimable_file = stats.get("inactive_file") or stats.get("file", 0)
    except OSError:
        reclaimable_file = 0
    effective_bytes = max(0, current_bytes - reclaimable_file)
    return effective_bytes / max_bytes


def _can_borrow_in_reduced_mode() -> bool:
    global_max = global_max_copilot_daemons()
    slots_dir = global_copilot_slots_dir()
    foreign_busy = (
        _count_foreign_busy_slots(slots_dir, global_max)
        if global_max > 0 and slots_dir is not None
        else 0
    )
    if foreign_busy > REDUCED_BORROW_MAX_FOREIGN_BUSY_SLOTS:
        return False
    pressure = _cgroup_memory_pressure_ratio()
    if pressure is not None and pressure >= REDUCED_BORROW_MEMORY_PRESSURE_LIMIT:
        return False
    return True


def reduced_daemon_cap() -> int:
    """How many daemons a retry after a memory fault starts with."""
    return (
        REDUCED_BORROWED_MAX_COPILOT_DAEMONS
        if _can_borrow_in_reduced_mode()
        else REDUCED_MAX_COPILOT_DAEMONS
    )


def _daemons_by_capacity(raw: str) -> int | None:
    """The pool size from the shared dispatcher, unless a number is configured or none is running."""
    from appsec_review.runtime import capacity

    active = capacity.dispatcher() if raw in ("", AUTO) else None
    return active.daemons() if active is not None else None


def max_copilot_daemons() -> int:
    reduced = os.environ.get(REDUCED_CONCURRENCY_ENV, "").strip() == "1"
    raw = os.environ.get(MAX_COPILOT_DAEMONS_ENV, "").strip()
    configured: int | None = None
    if (sized := _daemons_by_capacity(raw)) is not None:
        return sized
    if raw and raw != AUTO:
        try:
            configured = int(raw)
        except ValueError as exc:
            raise ExecutionContractError(
                f"{MAX_COPILOT_DAEMONS_ENV} must be a positive integer"
            ) from exc
        if configured < 1:
            raise ExecutionContractError(
                f"{MAX_COPILOT_DAEMONS_ENV} must be a positive integer"
            )
    if not reduced:
        return DEFAULT_MAX_COPILOT_DAEMONS if configured is None else configured
    reduced_cap = reduced_daemon_cap()
    if configured is None:
        return reduced_cap
    return min(configured, reduced_cap)


def _idle_ttl_seconds() -> float:
    raw = os.environ.get(IDLE_TTL_ENV, "").strip()
    if not raw:
        return max(0.0, float(_IDLE_TTL_SECONDS))
    try:
        parsed = float(raw)
    except ValueError as exc:
        raise ExecutionContractError(
            f"{IDLE_TTL_ENV} must be a finite positive number"
        ) from exc
    if not math.isfinite(parsed) or parsed <= 0:
        raise ExecutionContractError(
            f"{IDLE_TTL_ENV} must be a finite positive number"
        )
    return parsed


def global_max_copilot_daemons() -> int:
    raw = os.environ.get(GLOBAL_MAX_COPILOT_DAEMONS_ENV, "").strip()
    if raw in ("", AUTO):
        from appsec_review.runtime import capacity

        # Every process sees the others' daemons in the shared memory reading; no slot is needed.
        if os.name != "posix" or _fcntl is None or capacity.dispatcher() is not None:
            return 0
        return DEFAULT_GLOBAL_MAX_COPILOT_DAEMONS
    try:
        configured = int(raw)
    except ValueError as exc:
        raise ExecutionContractError(
            f"{GLOBAL_MAX_COPILOT_DAEMONS_ENV} must be a non-negative integer"
        ) from exc
    if configured < 0:
        raise ExecutionContractError(
            f"{GLOBAL_MAX_COPILOT_DAEMONS_ENV} must be a non-negative integer"
        )
    if configured == 0 or os.name != "posix" or _fcntl is None:
        return 0
    return configured


def global_copilot_slots_dir() -> Path | None:
    raw = os.environ.get(GLOBAL_COPILOT_SLOTS_DIR_ENV, "").strip()
    if raw:
        return Path(raw)
    if "PYTEST_CURRENT_TEST" in os.environ:
        copilot_home = os.environ.get("APPSEC_COPILOT_HOME", "").strip()
        if copilot_home:
            return Path(copilot_home).expanduser().resolve().parent / ".copilot-slots"
        return None
    return Path(DEFAULT_GLOBAL_COPILOT_SLOTS_DIR)


@dataclass(slots=True)
class _GlobalSlotLease:
    fd: int
    slot_index: int
    slots_dir: str
    global_max: int
    contended: bool = False
    released: bool = False

    def release(self) -> None:
        if self.released:
            return
        self.released = True
        try:
            if _fcntl is not None:
                try:
                    _fcntl.flock(self.fd, _fcntl.LOCK_UN)
                except OSError:
                    pass
        finally:
            try:
                os.close(self.fd)
            except OSError:
                pass
            with _GLOBAL_SLOT_COND:
                _LOCAL_HELD_GLOBAL_SLOTS.discard((self.slots_dir, self.slot_index))
                _GLOBAL_SLOT_COND.notify_all()


def _acquire_global_slot(
    *,
    deadline: float,
    on_wait: Callable[..., Any] | None = None,
) -> _GlobalSlotLease | None:
    from appsec_review.runtime import execution_safety as safety

    global_max = global_max_copilot_daemons()
    slots_dir = global_copilot_slots_dir()
    if global_max <= 0 or slots_dir is None or os.name != "posix" or _fcntl is None:
        return None
    slots_dir.mkdir(parents=True, exist_ok=True)
    slots_dir_key = str(slots_dir)
    open_flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0)
    waited_for_slot = False
    wait_started: float | None = None
    notified_zero_arg = False
    on_wait_arity = 0
    if on_wait is not None:
        try:
            params = list(inspect.signature(on_wait).parameters.values())
            if any(
                p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.VAR_POSITIONAL)
                for p in params
            ):
                on_wait_arity = 1
        except (TypeError, ValueError):
            on_wait_arity = 0

    while True:
        safety.check_running()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ModelTimeout("Copilot call timed out")

        for idx in range(global_max):
            slot_key = (slots_dir_key, idx)
            with _GLOBAL_SLOT_LOCK:
                if slot_key in _LOCAL_HELD_GLOBAL_SLOTS:
                    continue
                _LOCAL_HELD_GLOBAL_SLOTS.add(slot_key)
            fd: int | None = None
            try:
                fd = os.open(slots_dir / f"slot-{idx:02d}.lock", open_flags, 0o600)
                os.set_inheritable(fd, False)
                _fcntl.flock(fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
                return _GlobalSlotLease(
                    fd=fd,
                    slot_index=idx,
                    slots_dir=slots_dir_key,
                    global_max=global_max,
                    contended=waited_for_slot,
                )
            except OSError as exc:
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                with _GLOBAL_SLOT_LOCK:
                    _LOCAL_HELD_GLOBAL_SLOTS.discard(slot_key)
                if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
                    continue
                raise
            except BaseException:
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                with _GLOBAL_SLOT_LOCK:
                    _LOCAL_HELD_GLOBAL_SLOTS.discard(slot_key)
                raise

        waited_for_slot = True
        now_wait = _idle_clock()
        if wait_started is None:
            wait_started = now_wait
        waited_seconds = max(0.0, now_wait - wait_started)
        if on_wait is not None:
            if on_wait_arity >= 1:
                on_wait(waited_seconds)
            elif not notified_zero_arg and waited_seconds >= _SUSTAINED_SLOT_WAIT_EVICT_SECONDS:
                notified_zero_arg = True
                on_wait()
        with _GLOBAL_SLOT_COND:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ModelTimeout("Copilot call timed out")
            _GLOBAL_SLOT_COND.wait(timeout=min(0.02, remaining))


def _count_foreign_busy_slots(slots_dir: Path, global_max: int) -> int:
    if global_max <= 0 or os.name != "posix" or _fcntl is None or not slots_dir.is_dir():
        return 0
    slots_dir_key = str(slots_dir)
    open_flags = os.O_RDWR | getattr(os, "O_CLOEXEC", 0)
    foreign_busy = 0
    for idx in range(global_max):
        slot_key = (slots_dir_key, idx)
        with _GLOBAL_SLOT_LOCK:
            if slot_key in _LOCAL_HELD_GLOBAL_SLOTS:
                continue
        lock_file = slots_dir / f"slot-{idx:02d}.lock"
        if not lock_file.is_file():
            continue
        fd: int | None = None
        try:
            fd = os.open(lock_file, open_flags)
            os.set_inheritable(fd, False)
            try:
                _fcntl.flock(fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
            except OSError as exc:
                if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
                    foreign_busy += 1
            else:
                try:
                    _fcntl.flock(fd, _fcntl.LOCK_UN)
                except OSError:
                    pass
        except OSError:
            continue
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
    return foreign_busy


@asynccontextmanager
async def _client():
    try:
        from copilot import CopilotClient
    except ImportError as exc:
        raise ProviderError("Copilot SDK is unavailable; install appsec-review[copilot]",
                            code="sdk_unavailable") from exc
    _ensure_sdk_process_group_popen()
    _ensure_sdk_limit_names()
    home = auth_home()
    if not home.is_dir():
        raise ProviderError("Copilot worker login is missing", code="authentication_missing")
    environment = _worker_environment(home)
    async with _managed(_private_directory("appsec-copilot-"), "transport directory") as working:
        client = CopilotClient(
            mode="empty", base_directory=str(home), working_directory=working,
            env=environment, use_logged_in_user=True,
        )
        # Register stop before startup: cancellation can interrupt __aenter__ after spawning the CLI.
        async with _managed(_stopping(client), "client"):
            try:
                await client.start()
            except Exception as exc:
                if is_start_refusal(exc):
                    raise process_limit_error() from None
                if type(exc) is RuntimeError:
                    msg = str(exc)
                    if msg == "Timeout waiting for CLI server to start":
                        raise ModelTimeout("Copilot CLI startup timed out") from None
                    if (
                        msg == "CLI process exited before announcing port"
                        or msg.startswith("Process exited with ")
                        or isinstance(exc.__cause__, BrokenPipeError)
                    ):
                        # Nothing remote is involved yet: this machine did not keep the process running.
                        raise worker_died_error(_ended_with(client)) from None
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


def _all_ended(processes: Sequence[object]) -> bool:
    """Whether every process of a client is known to have ended; true as well when none was ever started."""
    for process in processes:
        poll = getattr(process, "poll", None)
        if callable(poll):
            if poll() is None:
                return False
        elif getattr(process, "pid", None) is not None:
            return False
    return True


def _ended_with(client, *, wait_seconds: float = 0.0) -> int | None:
    """The exit code of the client's local process; ``None`` while it runs or when the client has none.

    A closed pipe can be noticed before the exit, so the caller may allow a moment for it.
    """
    deadline = time.monotonic() + wait_seconds
    while True:
        for process in _collect_client_processes_and_transports(client):
            poll = getattr(process, "poll", None)
            code = poll() if callable(poll) else None
            if type(code) is int:
                return code
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.02)


def _killed_here(client, error: BaseException, kills_before: int | None) -> ProviderError | None:
    """The same failure as a fault of this machine, when the local process, not the provider, ended the call.

    The process may live on while the kernel killed a child of it. Then only the container's count of such kills
    tells, and only for a lost connection without any word from the provider.
    """
    if client is None or not isinstance(error, (ProviderError, ModelTimeout)):
        return None
    lost = isinstance(error, ProviderError) and error.code == "network" and not error.provider_detail
    if not lost and not isinstance(error, ModelTimeout) and error.code != "session_error":
        return None
    if (code := _ended_with(client, wait_seconds=_EXIT_WAIT_SECONDS if lost else 0.0)) is not None:
        return worker_died_error(code)
    if lost and kills_before is not None and (_oom_kills() or 0) > kills_before:
        return worker_died_error(out_of_memory=True)
    return None


def _oom_kills() -> int | None:
    from appsec_review.runtime.oom_guard import oom_kill_count

    return oom_kill_count()


@asynccontextmanager
async def _stopping(client):
    try:
        yield
    finally:
        tracked = _collect_client_processes_and_transports(client)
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
            reaped = _kill_client_processes(client, tracked=tracked)
            if timed_out and (force_stopped or reaped):
                stop_error = None
            if is_start_refusal(stop_error) and _all_ended((*tracked, *_collect_client_processes_and_transports(client))):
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


def _cancel_tasks(loop, tasks, deadline) -> bool:
    """Cancel what is left; true if one of the tasks ended because a thread was refused."""
    refused = False
    if not tasks:
        return refused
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
            if not is_start_refusal(error):
                raise _cleanup_failure("Copilot cancellation cleanup failed") from error
            refused = True
    return refused


@dataclass
class ConnectionObservation:
    client_reused: bool | None = None
    client_cold_start_ms: int | None = None
    queue_delay_ms: int | None = None
    policy_refusal: ProviderError | None = None
    peak_input_tokens: int | None = None
    peak_output_tokens: int | None = None
    model_limits: Mapping[str, Any] | None = None
    model_answer: Mapping[str, Any] | None = None
    turn: Turn | None = None  # the request as sent, for the next turn of its conversation
    # What the runtime did with the session of the present send.
    reports: Sequence[Any] = ()  # its usage events
    runtime_tokens: int | None = None  # the largest size of the session by the runtime's own count
    runtime_limit: int | None = None
    history_cut: bool = False  # the model answered without a part of what it was sent
    compacting: bool = False
    # What the call has done so far, over all its sends.
    spent: list[dict[str, Any]] = field(default_factory=list)  # reported by the sends before
    usage_incomplete: bool = False
    messages_removed: int = 0
    compaction_seen: bool = False
    discarded_answers: int = 0

    def start_send(self, turn: Turn | None) -> None:
        """Forget the send before, but not what it spent."""
        self.spent.extend(map(usage_counts, self.reports))
        self.turn, self.reports = turn, ()
        self.runtime_tokens = self.runtime_limit = None
        self.history_cut = self.compacting = False

    def discard_answer(self) -> None:
        """Drop what came back from a send that did not have the whole request, but keep what it cost."""
        self.spent.extend(map(usage_counts, self.reports))
        self.usage_incomplete |= not self.reports
        self.reports = ()
        self.discarded_answers += 1
        self.policy_refusal = self.model_answer = None

    @property
    def transport(self) -> dict[str, Any]:
        """How the request was sent, for the receipt."""
        return {"sent": "continued" if self.turn is not None and self.turn.continuation is not None else "whole",
                "runtime_tokens": self.runtime_tokens, "messages_removed": self.messages_removed,
                "compaction": self.compaction_seen, "discarded_answers": self.discarded_answers}

    def account_failure(self, error: BaseException) -> None:
        """Give an error what the call spent before it. The failed send may have cost more, unless it was not sent."""
        from .errors import PromptLimitExceeded

        if self.spent and vars(error).get("usage") is None:
            error.usage = total_counts([*self.spent, *map(usage_counts, self.reports)])  # type: ignore[attr-defined]
            self.usage_incomplete |= not isinstance(error, PromptLimitExceeded)
        if self.usage_incomplete:
            error.usage_unavailable_reason = INCOMPLETE_USAGE  # type: ignore[attr-defined]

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
    if is_start_refusal(error):
        return process_limit_error()
    if isinstance(error, (ConnectionError, EOFError)):
        return ProviderError("Copilot connection failed", code="network", retryable=True)
    cls = type(error)
    if cls.__module__.startswith("copilot"):
        if cls.__name__ == "ProcessExitedError":
            return worker_died_error()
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
        self.tainted = False
        self.taint_reason: str | None = None
        self.last_queue_delay_ms: int = 0

    def taint(self, reason: str = "session_error") -> None:
        self.tainted = True
        self.taint_reason = str(reason or "session_error")

    async def connection(self, observation: ConnectionObservation | None):
        if observation is not None:
            observation.queue_delay_ms = self.last_queue_delay_ms
            observation.client_reused = self.client is not None
            if observation.client_reused:
                observation.client_cold_start_ms = 0
        if self.client is not None:
            # A cached catalog must not make a dead connection look healthy; refresh expired catalog in-place.
            await self.client.ping()
            if not self.catalog or _catalog_clock() >= self.expires:
                self.catalog = await _load_catalog(self.client)
                self.expires = _catalog_clock() + _CATALOG_TTL_SECONDS
        else:
            started = _startup_clock()
            before = asyncio.all_tasks()
            self.home = auth_home()
            try:
                self.client = await self.stack.enter_async_context(_client())
                self.catalog = await _load_catalog(self.client)
                self.expires = _catalog_clock() + _CATALOG_TTL_SECONDS
            finally:
                self.transport_tasks = asyncio.all_tasks() - before
                if observation is not None:
                    observation.client_cold_start_ms = int((_startup_clock() - started) * 1000)
        return self.client, self.catalog

    async def reset_connection(self, observation: ConnectionObservation | None):
        prior_cold = (observation.client_cold_start_ms or 0) if observation is not None else 0
        self.tainted = False
        self.taint_reason = None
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
        self.tainted = False
        self.taint_reason = None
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

    def run(self, operation, timeout_seconds, *, one_shot=False, deadline: float | None = None):
        from appsec_review.runtime import execution_safety as safety

        effective_deadline = time.monotonic() + timeout_seconds if deadline is None else deadline
        try:
            if self.poisoned:
                raise ExecutionContractError("Copilot worker teardown is unconfirmed")
            safety.check_running()
            if self.client is not None and self.home != auth_home():
                self.close(min(effective_deadline, time.monotonic() + _CLEANUP_SECONDS))
                safety.check_running()
            if self.loop is None:
                self.loop = asyncio.new_event_loop()
            if time.monotonic() >= effective_deadline:
                raise ModelTimeout("Copilot call timed out")
            kills_before = _oom_kills()
            task = self.loop.create_task(operation)
        except BaseException:
            operation.close()
            raise

        async def bounded():
            while not task.done():
                safety.check_running()
                remaining = effective_deadline - time.monotonic()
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
        if original is not None and (killed := _killed_here(self.client, original, kills_before)) is not None:
            killed.__cause__ = original.__cause__
            original = killed

        cleanup_deadline = time.monotonic() + _CLEANUP_SECONDS
        try:
            # Startup RPC readers belong to the client, not the session. Leave them running
            # until stop; never let an unfinished request/abort task escape into another turn.
            if _cancel_tasks(self.loop, asyncio.all_tasks(self.loop) - self.transport_tasks, cleanup_deadline):
                self.taint(PROCESS_LIMIT)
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
        if one_shot or self.tainted:
            self.close(min(effective_deadline, cleanup_deadline))
        return result


@dataclass(slots=True)
class _IdleWorkerEntry:
    worker: _Worker
    signature: tuple[object, str, str]
    returned_at: float


def _close_workers(
    workers: Sequence[_Worker],
    deadline: float,
    *,
    suppress_errors: bool = False,
    closed: Callable[[], None] | None = None,
) -> None:
    """Close these workers side by side; ``closed`` is called as each one is gone."""
    remaining = deque(workers)
    errors: list[BaseException] = []

    def close_next() -> None:
        while True:
            try:
                item = remaining.popleft()
            except IndexError:
                return
            try:
                item.close(max(deadline, time.monotonic() + min(1.0, float(_CLEANUP_SECONDS))))
            except BaseException as exc:
                errors.append(exc)
            finally:
                if closed is not None:
                    closed()

    helpers: list[threading.Thread] = []
    for _ in range(min(len(remaining), _PARALLEL_CLOSES) - 1):
        helper = threading.Thread(target=close_next, name="copilot-close", daemon=True)
        try:
            helper.start()
        except RuntimeError:  # At the thread limit this thread closes the rest alone.
            break
        helpers.append(helper)
    close_next()
    for helper in helpers:
        helper.join()
    if errors and not suppress_errors:
        for exc in errors[1:]:
            errors[0].add_note(f"Additional pooled Copilot teardown failure ({type(exc).__name__}): {exc}")
        raise errors[0]


@dataclass(slots=True)
class _FifoWaiter:
    enqueued_at: float


class _CopilotWorkerPool:
    """Thread-safe bounded checkout/checkin pool of warm CopilotClient workers."""

    def __init__(self, max_daemons: int) -> None:
        if type(max_daemons) is not int or max_daemons < 1:
            raise ExecutionContractError("max_daemons must be a positive integer")
        self.max_daemons = max_daemons
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._waiters: deque[_FifoWaiter] = deque()
        self._active_slots = 0
        self._acquiring_global = False
        self._last_queue_delay_ms = 0
        self._idle: deque[_IdleWorkerEntry] = deque()
        self._checked_out: set[_Worker] = set()
        self._checked_out_leases: dict[int, _GlobalSlotLease] = {}
        self._closing = 0
        self._idle_watch: threading.Thread | None = None
        self._stop_watch = threading.Event()
        self._closed = False

    def _retire_locked(self, workers: Sequence[_Worker]) -> None:
        """Count workers taken out of the pool as running processes until ``_close_retired`` has closed them."""
        self._closing += len(workers)

    def _close_retired(self, workers: Sequence[_Worker], deadline: float, *, suppress_errors: bool = False) -> None:
        def closed() -> None:
            with self._cond:
                self._closing -= 1
                self._cond.notify_all()

        _close_workers(workers, deadline, suppress_errors=suppress_errors, closed=closed)

    def _wait_for_room(self, cap: int, deadline: float) -> None:
        """Start no new process while ones that are still closing would put the pool over its limit."""
        from appsec_review.runtime import execution_safety as safety

        while True:
            safety.check_running()
            with self._cond:
                if not self._closing or len(self._checked_out) + len(self._idle) + self._closing <= cap:
                    return
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ModelTimeout("Copilot call timed out")
                self._cond.wait(timeout=min(0.05, remaining))

    def _watch_idle_locked(self) -> None:
        """Close idle workers on time even when no further call starts or ends."""
        if self._idle_watch is not None and self._idle_watch.is_alive():
            return
        watch = threading.Thread(target=self._close_idle_on_time, name="copilot-idle-watch", daemon=True)
        try:
            watch.start()
        except RuntimeError:  # At the thread limit the next call that ends tries again.
            return
        self._idle_watch = watch

    def _close_idle_on_time(self) -> None:
        while not self._stop_watch.wait(_IDLE_CHECK_SECONDS):
            try:
                self.follow_dispatcher()
                self.reap_idle(suppress_errors=True)
            except Exception:  # A bad setting is reported by the next call, not by this thread.
                pass
            with self._lock:
                if not self._idle:
                    self._idle_watch = None
                    return

    def set_max_daemons(self, max_daemons: int, *, suppress_errors: bool = True) -> None:
        if type(max_daemons) is not int or max_daemons < 1:
            raise ExecutionContractError("max_daemons must be a positive integer")
        evicted: list[_Worker] = []
        with self._cond:
            if self._closed:
                return
            self.max_daemons = max_daemons
            while self._idle and (len(self._checked_out) + len(self._idle)) > max_daemons:
                evicted.append(self._idle.popleft().worker)
            self._retire_locked(evicted)
            self._cond.notify_all()
        if evicted:
            self._close_retired(evicted, time.monotonic() + _CLEANUP_SECONDS, suppress_errors=suppress_errors)

    def follow_dispatcher(self) -> None:
        """Take the size wanted now, unless a number is configured, and close the idle daemons above it."""
        if self._closed or not (
            os.environ.get(REDUCED_CONCURRENCY_ENV, "").strip() == "1"
            or os.environ.get(MAX_COPILOT_DAEMONS_ENV, "").strip() in ("", AUTO)
        ):
            return
        try:
            wanted = max_copilot_daemons()
        except ExecutionContractError:
            return
        if wanted != self.max_daemons:
            self.set_max_daemons(wanted)

    def _record_queue_delay(self, queue_delay_ms: int) -> None:
        with self._lock:
            self._last_queue_delay_ms = max(0, int(queue_delay_ms))

    def _is_entry_expired_locked(
        self,
        entry: _IdleWorkerEntry,
        *,
        idle_now: float,
        idle_ttl: float,
        cat_now: float | None = None,
    ) -> bool:
        del cat_now  # Catalog TTL refreshes in-place via list_models() without killing warm daemons.
        worker = entry.worker
        return (
            self._closed
            or worker.poisoned
            or worker.tainted
            or worker.client is None
            or worker.loop is None
            or worker.loop.is_closed()
            or (idle_now - entry.returned_at) >= idle_ttl
        )

    def _collect_expired_locked(self, *, idle_now: float, idle_ttl: float, cat_now: float) -> list[_Worker]:
        if not self._idle:
            return []
        kept: deque[_IdleWorkerEntry] = deque()
        expired: list[_Worker] = []
        while self._idle:
            entry = self._idle.popleft()
            if self._is_entry_expired_locked(entry, idle_now=idle_now, idle_ttl=idle_ttl, cat_now=cat_now):
                expired.append(entry.worker)
            else:
                kept.append(entry)
        self._idle = kept
        return expired

    def _evict_excess_idle(self, max_keep: int, *, suppress_errors: bool = False) -> int:
        evicted: list[_Worker] = []
        with self._lock:
            while len(self._idle) > max(0, max_keep):
                evicted.append(self._idle.popleft().worker)
            self._retire_locked(evicted)
        if evicted:
            self._close_retired(evicted, time.monotonic() + _CLEANUP_SECONDS, suppress_errors=suppress_errors)
        return len(evicted)

    def _on_global_slot_wait(self, waited_seconds: float, *, sustained_evicted: list[bool]) -> None:
        # Never kill warm idle clients within local cap on a brief try_acquire miss;
        # evict excess over local process cap immediately, and all idle only on sustained wait.
        with self._lock:
            local_idle_cap = max(0, self.max_daemons - len(self._checked_out))
            over_local = len(self._idle) > local_idle_cap
        if over_local:
            self._evict_excess_idle(local_idle_cap, suppress_errors=True)
        if not sustained_evicted[0] and waited_seconds >= _SUSTAINED_SLOT_WAIT_EVICT_SECONDS:
            sustained_evicted[0] = True
            self._evict_excess_idle(0, suppress_errors=True)

    def checkout(self, signature: tuple[object, str, str], *, deadline: float) -> _Worker:
        from appsec_review.runtime import execution_safety as safety

        waiter = _FifoWaiter(enqueued_at=time.monotonic())
        with self._cond:
            self._waiters.append(waiter)

        acquired_local = False
        holding_global_gate = False
        try:
            while True:
                safety.check_running()
                self.follow_dispatcher()
                with self._cond:
                    if (
                        self._waiters
                        and self._waiters[0] is waiter
                        and not self._acquiring_global
                        and self._active_slots < self.max_daemons
                    ):
                        self._active_slots += 1
                        self._acquiring_global = True
                        acquired_local = True
                        holding_global_gate = True
                        break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise ModelTimeout("Copilot call timed out")
                    self._cond.wait(timeout=min(0.05, remaining))
        except BaseException:
            with self._cond:
                if waiter in self._waiters:
                    self._waiters.remove(waiter)
                if holding_global_gate:
                    self._acquiring_global = False
                if acquired_local:
                    self._active_slots = max(0, self._active_slots - 1)
                self._cond.notify_all()
            raise

        chosen: _Worker | None = None
        lease: _GlobalSlotLease | None = None
        to_close: list[_Worker] = []
        starts_process = False
        try:
            idle_ttl = _idle_ttl_seconds()
            sustained_evicted = [False]
            lease = _acquire_global_slot(
                deadline=deadline,
                on_wait=lambda waited_s: self._on_global_slot_wait(waited_s, sustained_evicted=sustained_evicted),
            )
            effective_cap = (
                min(self.max_daemons, lease.global_max)
                if lease is not None
                else self.max_daemons
            )
            with self._cond:
                if waiter in self._waiters:
                    self._waiters.remove(waiter)
                if holding_global_gate:
                    self._acquiring_global = False
                    holding_global_gate = False
                idle_now = _idle_clock()
                cat_now = _catalog_clock()
                to_close.extend(self._collect_expired_locked(idle_now=idle_now, idle_ttl=idle_ttl, cat_now=cat_now))

                matched_index: int | None = None
                for idx in range(len(self._idle) - 1, -1, -1):
                    if self._idle[idx].signature == signature:
                        matched_index = idx
                        break

                if matched_index is not None:
                    if matched_index == len(self._idle) - 1:
                        entry = self._idle.pop()
                    else:
                        temp: list[_IdleWorkerEntry] = []
                        while len(self._idle) - 1 > matched_index:
                            temp.append(self._idle.pop())
                        entry = self._idle.pop()
                        while temp:
                            self._idle.append(temp.pop())
                    chosen = entry.worker
                    self._checked_out.add(chosen)
                else:
                    while self._idle and (len(self._checked_out) + len(self._idle)) >= effective_cap:
                        to_close.append(self._idle.popleft().worker)
                    chosen = _Worker()
                    starts_process = True
                    self._checked_out.add(chosen)
                if lease is not None and lease.contended:
                    while len(self._idle) > MAX_CONTENDED_IDLE_COPILOT_DAEMONS:
                        to_close.append(self._idle.popleft().worker)
                if lease is not None:
                    self._checked_out_leases[id(chosen)] = lease
                self._retire_locked(to_close)
                self._cond.notify_all()

            if to_close:
                self._close_retired(to_close, time.monotonic() + _CLEANUP_SECONDS)
            if starts_process:
                self._wait_for_room(effective_cap, deadline)
            return chosen
        except BaseException:
            if chosen is not None:
                with self._cond:
                    self._checked_out.discard(chosen)
                    self._checked_out_leases.pop(id(chosen), None)
                try:
                    chosen.close(time.monotonic() + _CLEANUP_SECONDS)
                except BaseException:
                    pass
            if lease is not None:
                lease.release()
            with self._cond:
                if waiter in self._waiters:
                    self._waiters.remove(waiter)
                if holding_global_gate:
                    self._acquiring_global = False
                self._active_slots = max(0, self._active_slots - 1)
                self._cond.notify_all()
            raise

    def checkin(
        self,
        worker: _Worker,
        signature: tuple[object, str, str],
        *,
        healthy: bool,
        cleanup_deadline: float,
    ) -> None:
        to_close: list[_Worker] = []
        lease: _GlobalSlotLease | None = None
        try:
            try:
                idle_ttl = _idle_ttl_seconds()
            except ExecutionContractError:
                idle_ttl = float(_IDLE_TTL_SECONDS)
            with self._lock:
                self._checked_out.discard(worker)
                lease = self._checked_out_leases.pop(id(worker), None)
                checked_out_now = len(self._checked_out)
                idle_count_hint = len(self._idle)

            foreign_busy = 0
            if lease is not None and (
                lease.contended
                or (idle_count_hint + 1) > MAX_CONTENDED_IDLE_COPILOT_DAEMONS
                or (checked_out_now + idle_count_hint + 1) > min(self.max_daemons, lease.global_max)
            ):
                foreign_busy = _count_foreign_busy_slots(Path(lease.slots_dir), lease.global_max)

            with self._lock:
                idle_now = _idle_clock()
                cat_now = _catalog_clock()
                to_close.extend(self._collect_expired_locked(idle_now=idle_now, idle_ttl=idle_ttl, cat_now=cat_now))
                effective_cap = (
                    min(self.max_daemons, lease.global_max)
                    if lease is not None
                    else self.max_daemons
                )
                if lease is not None and (lease.contended or foreign_busy > 0):
                    max_idle_keep = min(
                        MAX_CONTENDED_IDLE_COPILOT_DAEMONS,
                        max(0, lease.global_max - foreign_busy - len(self._checked_out)),
                    )
                else:
                    max_idle_keep = max(0, effective_cap - len(self._checked_out))

                can_park = (
                    healthy
                    and not self._closed
                    and not worker.poisoned
                    and not worker.tainted
                    and worker.client is not None
                    and worker.loop is not None
                    and not worker.loop.is_closed()
                    and max_idle_keep >= 1
                )
                if can_park:
                    while self._idle and (
                        len(self._idle) >= max_idle_keep
                        or (len(self._checked_out) + len(self._idle)) >= effective_cap
                    ):
                        to_close.append(self._idle.popleft().worker)
                    self._idle.append(_IdleWorkerEntry(worker=worker, signature=signature, returned_at=idle_now))
                    self._watch_idle_locked()
                else:
                    while len(self._idle) > max_idle_keep:
                        to_close.append(self._idle.popleft().worker)
                    to_close.append(worker)
                self._retire_locked(to_close)
            if to_close:
                self._close_retired(to_close, cleanup_deadline)
        finally:
            if lease is not None:
                lease.release()
            with self._cond:
                self._active_slots = max(0, self._active_slots - 1)
                self._cond.notify_all()

    def reap_idle(self, *, suppress_errors: bool = False) -> int:
        idle_ttl = _idle_ttl_seconds()
        with self._lock:
            expired = self._collect_expired_locked(
                idle_now=_idle_clock(),
                idle_ttl=idle_ttl,
                cat_now=_catalog_clock(),
            )
            self._retire_locked(expired)
        if expired:
            self._close_retired(expired, time.monotonic() + _CLEANUP_SECONDS, suppress_errors=suppress_errors)
        return len(expired)

    def mark_closing(self) -> None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()
        self._stop_watch.set()

    def shutdown(self, deadline: float, *, suppress_errors: bool = False) -> int:
        with self._cond:
            self._closed = True
            drained = [entry.worker for entry in self._idle]
            self._idle.clear()
            self._retire_locked(drained)
            self._cond.notify_all()
        self._stop_watch.set()
        if drained:
            self._close_retired(drained, deadline, suppress_errors=suppress_errors)
        with self._cond:
            while self._closing and (remaining := deadline - time.monotonic()) > 0:
                self._cond.wait(timeout=remaining)
        return len(drained)

    def stats(self) -> dict[str, int]:
        try:
            idle_ttl = _idle_ttl_seconds()
        except ExecutionContractError:
            idle_ttl = float(_IDLE_TTL_SECONDS)
        with self._lock:
            idle_count = len(self._idle)
            idle_now = _idle_clock()
            usable_idle = sum(not self._is_entry_expired_locked(entry, idle_now=idle_now, idle_ttl=idle_ttl)
                              for entry in self._idle)
            closing = self._closing
            checked_out = len(self._checked_out)
            global_checked_out = len(self._checked_out_leases)
            waiting = len(self._waiters)
            last_queue_delay_ms = self._last_queue_delay_ms
        return {
            "max_daemons": self.max_daemons,
            "global_max_daemons": global_max_copilot_daemons(),
            "checked_out": checked_out,
            "global_checked_out": global_checked_out,
            "idle": idle_count,
            "live": checked_out + idle_count,
            "usable": checked_out + usable_idle,
            "closing": closing,
            "waiting": waiting,
            "last_queue_delay_ms": last_queue_delay_ms,
        }


def _acquire_active_pool() -> _CopilotWorkerPool:
    global _POOL
    desired_max = max_copilot_daemons()
    with _POOL_LOCK:
        if _POOL is None or _POOL._closed:
            _POOL = _CopilotWorkerPool(desired_max)
            return _POOL
        active = _POOL
    if active.max_daemons != desired_max:
        active.set_max_daemons(desired_max)
    return active


def release_spare_copilot_workers() -> None:
    """Close idle daemons the dispatcher no longer wants, without waiting for the next call to start or end."""
    with _POOL_LOCK:
        pool = _POOL
    if pool is not None:
        pool.follow_dispatcher()


def reap_idle_copilot_workers(*, suppress_errors: bool = False) -> int:
    """Reap idle pooled CopilotClient workers older than the configured idle TTL."""
    with _POOL_LOCK:
        pool = _POOL
    if pool is None:
        return 0
    return pool.reap_idle(suppress_errors=suppress_errors)


def shutdown_copilot_worker_pool(*, suppress_errors: bool = False) -> int:
    """Deterministically tear down all pooled CopilotClient daemons in this process."""
    global _POOL
    with _POOL_LOCK:
        pool = _POOL
        _POOL = None
    if pool is None:
        return 0
    return pool.shutdown(time.monotonic() + _CLEANUP_SECONDS, suppress_errors=suppress_errors)


def copilot_worker_pool_stats() -> dict[str, int]:
    """Return bounded pool occupancy counters for diagnostics and unit tests."""
    with _POOL_LOCK:
        pool = _POOL
    if pool is None:
        return {
            "max_daemons": max_copilot_daemons(),
            "global_max_daemons": global_max_copilot_daemons(),
            "checked_out": 0,
            "global_checked_out": 0,
            "idle": 0,
            "live": 0,
            "usable": 0,
            "closing": 0,
            "waiting": 0,
            "last_queue_delay_ms": 0,
        }
    return pool.stats()


def _atexit_shutdown_copilot_worker_pool() -> None:
    shutdown_copilot_worker_pool(suppress_errors=True)


atexit.register(_atexit_shutdown_copilot_worker_pool)


@contextmanager
def worker_scope():
    """Lightweight worker scope marker backed by the process-wide bounded CopilotClient pool.

    Warm CopilotClient daemons live in the bounded process-wide pool rather than thread-locals,
    allowing immediate reuse across ThreadPoolExecutors, roles, and stages without daemon sprawl.
    """
    previous = getattr(_local, "worker", None)
    if previous is not None:
        yield
        return
    owner_ident = threading.get_ident()
    _local.worker = _ScopeMarker()
    try:
        yield
    finally:
        if threading.get_ident() == owner_ident:
            _local.worker = previous


def last_queue_delay_ms() -> int | None:
    return getattr(_local, "last_queue_delay_ms", None)


def reset_last_queue_delay_ms() -> None:
    _local.last_queue_delay_ms = None


def add_queue_delay_ms(milliseconds: int) -> None:
    """Count another wait before this thread's call as queueing, not as response time."""
    _local.last_queue_delay_ms = (last_queue_delay_ms() or 0) + milliseconds


def _run(operation, timeout_seconds: int | float):
    from appsec_review.runtime import execution_safety as safety

    if (type(timeout_seconds) not in (int, float) or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0):
        operation.close()
        raise ExecutionContractError("Copilot timeout_seconds must be finite and positive")
    scope_marker = getattr(_local, "worker", None)
    if scope_marker is not None and getattr(scope_marker, "poisoned", False):
        operation.close()
        raise ExecutionContractError("Copilot worker teardown is unconfirmed")
    t_enqueue = time.monotonic()
    queue_timeout_seconds = max(
        float(timeout_seconds) * _QUEUE_TIMEOUT_MULTIPLIER,
        float(_MIN_QUEUE_TIMEOUT_SECONDS),
    )
    queue_deadline = t_enqueue + queue_timeout_seconds
    try:
        safety.check_running()
        signature = _worker_compatibility_signature()
        pool = _acquire_active_pool()
        worker = pool.checkout(signature, deadline=queue_deadline)
    except BaseException as exc:
        queue_delay_ms = max(0, int((time.monotonic() - t_enqueue) * 1000))
        _local.last_queue_delay_ms = queue_delay_ms
        try:
            exc.queue_delay_ms = queue_delay_ms  # type: ignore[attr-defined]
        except AttributeError:
            pass
        operation.close()
        raise

    t_checked_out = time.monotonic()
    queue_delay_ms = max(0, int((t_checked_out - t_enqueue) * 1000))
    worker.last_queue_delay_ms = queue_delay_ms
    _local.last_queue_delay_ms = queue_delay_ms
    pool._record_queue_delay(queue_delay_ms)
    cr_frame = getattr(operation, "cr_frame", None)
    if cr_frame is not None:
        obs = cr_frame.f_locals.get("observation")
        if isinstance(obs, ConnectionObservation):
            obs.queue_delay_ms = queue_delay_ms
    deadline = t_checked_out + float(timeout_seconds)

    token = _ACTIVE_WORKER.set(worker)
    healthy = False
    primary_error: BaseException | None = None
    try:
        result = worker.run(operation, float(timeout_seconds), deadline=deadline)
        healthy = (
            not worker.poisoned
            and not worker.tainted
            and worker.client is not None
            and worker.loop is not None
            and not worker.loop.is_closed()
        )
        return result
    except BaseException as exc:
        primary_error = exc
        if worker.poisoned and scope_marker is not None:
            scope_marker.poisoned = True
        raise
    finally:
        _ACTIVE_WORKER.reset(token)
        try:
            pool.checkin(
                worker,
                signature,
                healthy=healthy,
                cleanup_deadline=time.monotonic() + _CLEANUP_SECONDS,
            )
        except BaseException as checkin_error:
            if scope_marker is not None:
                scope_marker.poisoned = True
            if primary_error is not None:
                _cleanup_over(primary_error, checkin_error)
            raise


def _current_worker() -> _Worker:
    worker = _ACTIVE_WORKER.get()
    if worker is None:
        raise ExecutionContractError("Copilot connection requested outside an active worker run")
    return worker


async def _connection(observation: ConnectionObservation | None = None):
    return await _current_worker().connection(observation)


def taint_current_worker(reason: str = "session_error") -> bool:
    worker = _ACTIVE_WORKER.get()
    if worker is None:
        return False
    worker.taint(reason)
    return True


def _current_worker_tainted() -> bool:
    worker = _ACTIVE_WORKER.get()
    return bool(worker is not None and worker.tainted)


async def _reset_connection(observation: ConnectionObservation | None = None):
    return await _current_worker().reset_connection(observation)
