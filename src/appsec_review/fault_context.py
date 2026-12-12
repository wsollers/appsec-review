"""Local, run-partitioned observations. Never inspect descriptors, threads' stacks or file bytes."""
from __future__ import annotations

from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import itertools
import logging
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, Iterator
from uuid import uuid4
from weakref import WeakValueDictionary


_LIMIT = 32
_LOG = logging.getLogger(__name__)
_OFF = nullcontext()
_LOCK = threading.Lock()
_PUBLISH_LOCK = threading.RLock()
_PID = os.getpid()
_IDS = itertools.count(1)
_BOARDS: WeakValueDictionary[tuple[Path, str], _Board] = WeakValueDictionary()
_CURRENT: ContextVar[_Scope | None] = ContextVar("fault_scope", default=None)


class _Board:
    def __init__(self) -> None:
        self.pid = _PID
        self.rows: dict[int, _Operation] = {}
        self.omitted = 0


@dataclass(frozen=True, slots=True)
class _Scope:
    root: Path
    run_id: str
    job_id: str
    attempt_id: str
    inventory_id: str | None
    board: _Board


def _after_fork() -> None:
    global _LOCK, _PUBLISH_LOCK, _PID, _BOARDS
    _LOCK = threading.Lock()
    _PUBLISH_LOCK = threading.RLock()
    _PID = os.getpid()
    _BOARDS = WeakValueDictionary()
    _CURRENT.set(None)


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)


@contextmanager
def fault_scope(root: Path, run_id: str, *, job_id: str | None = None,
                attempt_id: str | None = None, inventory_id: str | None = None) -> Iterator[None]:
    previous = _CURRENT.get()
    key = (root, run_id)
    if previous is not None and previous.board.pid == _PID and (previous.root, previous.run_id) == key:
        board = previous.board
        job_id = job_id or previous.job_id
        attempt_id = attempt_id or previous.attempt_id
        inventory_id = inventory_id or previous.inventory_id
    else:
        with _LOCK:
            board = _BOARDS.get(key)
            if board is None:
                board = _BOARDS[key] = _Board()
    scope = _Scope(root, run_id,
                   job_id if isinstance(job_id, str) and re.fullmatch(r"job_[a-z0-9_]{1,96}", job_id) else "-",
                   attempt_id if isinstance(attempt_id, str) and re.fullmatch(r"attempt_[0-9]{4,16}", attempt_id) else "-",
                   inventory_id if isinstance(inventory_id, str) and re.fullmatch(r"[a-f0-9]{32}", inventory_id) else None,
                   board)
    token = _CURRENT.set(scope)
    try:
        yield
    finally:
        _CURRENT.reset(token)


def _path_fields(root: Path, path: str | Path) -> dict[str, str]:
    # Lexical join key only: never resolve links, stat a path or emit a target-controlled name.
    candidate = Path(path)
    if candidate.is_absolute():
        try:
            candidate = candidate.relative_to(root)
        except ValueError:
            return {"path_identity": "outside_run"}
    elif isinstance(path, Path):
        return {"path_identity": "unanchored"}
    if ".." in candidate.parts or not candidate.parts:
        return {"path_identity": "unavailable"}
    return {"run_relative_path_sha256": hashlib.sha256(os.fsencode(candidate.as_posix())).hexdigest()}


@dataclass(slots=True)
class _Operation:
    scope: _Scope
    phase: str
    path: Path | str | None
    invocation_id: str | None
    digest: str | None
    id: int = field(default_factory=lambda: next(_IDS))
    started: int = field(default_factory=time.monotonic_ns)
    thread: int = field(default_factory=threading.get_native_id)

    def row(self, now: int) -> dict[str, Any]:
        s = self.scope
        row: dict[str, Any] = {"operation_id": self.id, "phase": self.phase, "worker_tid": self.thread,
               "started_monotonic_ns": self.started, "elapsed_ns": now - self.started,
               "job_id": s.job_id, "attempt_id": s.attempt_id}
        if self.path is not None:
            row.update(_path_fields(s.root, self.path))
        if s.inventory_id is not None:
            row["inventory_request_id"] = s.inventory_id
        if isinstance(self.invocation_id, str) and re.fullmatch(r"[a-f0-9]{32}", self.invocation_id):
            row["model_invocation_id"] = self.invocation_id
        if isinstance(self.digest, str) and re.fullmatch(r"[a-f0-9]{64}", self.digest):
            row["request_sha256" if self.invocation_id else "object_sha256"] = self.digest
        return row

    def __enter__(self) -> None:
        board = self.scope.board
        with _LOCK:
            if len(board.rows) < _LIMIT:
                board.rows[self.id] = self
            else:
                board.omitted += 1

    def __exit__(self, kind, exc, tb) -> None:
        if self.scope.board.pid != _PID:
            return
        board = self.scope.board
        try:
            with _LOCK:
                try:
                    if exc is not None and not isinstance(exc, GeneratorExit) and _frozen(exc) is None:
                        now = time.monotonic_ns()
                        entries = list(board.rows.values())
                        omitted = board.omitted
                        if self.id not in board.rows:
                            entries.append(self)  # Always retain the observing operation, even at capacity.
                            omitted -= 1
                        details = {
                            "schema": "appsec-review/fault-context/1", "fault_context_id": uuid4().hex,
                            "observed_at": datetime.now(timezone.utc).isoformat(), "monotonic_ns": now,
                            "pid": os.getpid(), "scope": "instrumented_operations_in_run_and_process",
                            "observing_operation_id": self.id, "active_omitted": omitted,
                            "operations": [entry.row(now) for entry in entries],
                        }
                        vars(exc)["_appsec_frozen_fault"] = _Frozen(
                            self.scope.root, self.scope.run_id, self.scope.job_id,
                            self.scope.attempt_id, details)
                finally:
                    if board.rows.pop(self.id, None) is None:
                        board.omitted -= 1
        except Exception as diagnostic:
            _LOG.warning("Fault context capture unavailable: %s", type(diagnostic).__name__)


def activity(phase: str, *, path: Path | str | None = None, invocation_id: str | None = None,
             digest: str | None = None):
    """Call sites supply constant phase names and existing run-owned coordinates only."""
    scope = _CURRENT.get()
    if scope is None or scope.board.pid != _PID:
        return _OFF
    return _Operation(scope, phase, path, invocation_id, digest)


def inventory_sample(root: Path, run_id: str, request_id: str) -> dict[str, Any]:
    """Supplement the existing slow-call sample, not the fault or the terminal observation."""
    try:
        with _LOCK:
            board = _BOARDS.get((root, run_id))
            now = time.monotonic_ns()
            entries = tuple(op for op in board.rows.values() if op.scope.inventory_id == request_id) if board else ()
            omitted = board.omitted if board else 0
        return {"state": "sampled" if entries else "not_observed", "monotonic_ns": now,
                "active_omitted_in_run_process": omitted, "operations": [entry.row(now) for entry in entries]}
    except Exception as diagnostic:
        _LOG.warning("Inventory activity sample unavailable: %s", type(diagnostic).__name__)
        return {"state": "unavailable"}


@contextmanager
def model_activity(root: Path | None, phase: str, fields: dict[str, Any]) -> Iterator[None]:
    """Observe the application reservation or infer boundary, never the request/response payload."""
    if root is None:
        yield
        return
    with (
        fault_scope(root, fields["run_id"], job_id=fields["job_id"], attempt_id=fields["attempt_id"]),
        activity(phase, invocation_id=fields["invocation_id"], digest=fields["request_sha256"]),
    ):
        yield


@dataclass(slots=True)
class _Frozen:
    root: Path
    run_id: str
    job_id: str
    attempt_id: str
    details: dict[str, Any]
    reference: str | None = None


def _frozen(exc: BaseException) -> _Frozen | None:
    for _ in range(16):
        found = vars(exc).get("_appsec_frozen_fault")
        if isinstance(found, _Frozen):
            return found
        cause = exc.__cause__ or (None if exc.__suppress_context__ else exc.__context__)
        if cause is None:
            break
        exc = cause
    return None


def fault_context_fields(exc: BaseException) -> dict[str, str]:
    """Publish only an already frozen first observation; safe to call from a terminal/gap boundary."""
    try:
        frozen = _frozen(exc)
        if frozen is None:
            return {}
        # Concurrent reporters of the same exception must get the same durable reference.
        # This is not the registry lock: fault publication never stalls ordinary tracking.
        with _PUBLISH_LOCK:
            details, frozen.details = frozen.details, {}
            if not details:
                return {"fault_context_id": frozen.reference} if frozen.reference else {}
            if details["pid"] != _PID:
                return {}
            from appsec_review.observability.events import PipelineLog
            PipelineLog(frozen.root).write("FAULT_CONTEXT", run_id=frozen.run_id, job_id=frozen.job_id,
                                           attempt_id=frozen.attempt_id, level="ERROR", details=details)
            frozen.reference = details["fault_context_id"]
            return {"fault_context_id": details["fault_context_id"]}
    except Exception as diagnostic:
        _LOG.warning("Fault context publication unavailable: %s", type(diagnostic).__name__)
        return {}
