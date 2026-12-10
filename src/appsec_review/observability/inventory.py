"""Bounded flight recorder for a single caller's dataset inventory, never an evidence source."""
from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager, nullcontext
from contextvars import ContextVar
import logging
import os
from pathlib import Path
import threading
import time
from typing import Any
import uuid


_SLOW_NS = 5_000_000_000
_CAPACITY = 32
_HEALTHY_STRIDE = 128
_PHASES = ("shard_lock", "validation_lock", "file_checks", "digest", "sqlite", "assembly",
           "selected_validation", "unaccounted")
_CURRENT: ContextVar[InventoryCall | None] = ContextVar("inventory_call", default=None)
_NO_PHASE = nullcontext()
_LOG = logging.getLogger(__name__)


def _pressure() -> dict[str, float] | None:
    """Linux PSI some/avg10 percentages, not per-call attribution. Never log proc text."""
    values = {}
    for resource in ("cpu", "io", "memory"):
        try:
            with (Path("/proc/pressure") / resource).open("rb") as stream:
                first = stream.readline(160).split()
            if first[:1] == [b"some"]:
                avg = float(dict(item.split(b"=", 1) for item in first[1:])[b"avg10"])
                if 0 <= avg <= 100:
                    values[resource] = avg
        except (OSError, ValueError, KeyError):
            continue
    return values or None


class InventoryCall:
    def __init__(self, total: int, emit: Callable[[dict[str, Any]], None]):
        self.id = uuid.uuid4().hex
        self.emit = emit
        self.total = total
        self.completed = 0
        self.lock = threading.Lock()
        self.started = self.wall = time.monotonic_ns()
        self.cpu = time.thread_time_ns()
        self.phase = "unaccounted"
        self.failure_phase = None
        self.totals = {name: [0, 0] for name in _PHASES}
        self.finished = False
        self.watch = "registered"
        self.active_at_entry = 0

    def switch(self, name: str) -> str:
        with self.lock:
            wall, cpu = time.monotonic_ns(), time.thread_time_ns()
            old = self.phase
            self.totals[old][0] += wall - self.wall
            self.totals[old][1] += cpu - self.cpu
            self.wall, self.cpu, self.phase = wall, cpu, name
            return old

    @contextmanager
    def during(self, name: str) -> Iterator[None]:
        previous = self.switch(name)
        try:
            yield
        except Exception:
            if self.failure_phase is None:
                self.failure_phase = name
            raise
        finally:
            self.switch(previous)

    def shard_done(self) -> None:
        with self.lock:
            self.completed += 1

    def snapshot(self, reason: str, active: int) -> dict[str, Any] | None:
        with self.lock:
            if self.finished:
                return None
            terminal = reason != "in_flight"
            self.finished = terminal
            now = time.monotonic_ns()
            phases = {name: list(pair) for name, pair in self.totals.items()}
            phases[self.phase][0] += now - self.wall
            if terminal:
                phases[self.phase][1] += time.thread_time_ns() - self.cpu
            completed, phase = self.completed, self.phase
        return {"schema": "appsec-review/inventory-timing/1", "reason": reason,
                "inventory_request_id": self.id, "active_inventories_process": active,
                "active_inventories_at_entry": self.active_at_entry,
                "shards_completed": completed, "shards_expected": self.total,
                "current_phase": phase, "watch": self.watch, "wall_ns": now - self.started,
                **({"failure_phase": self.failure_phase or "unaccounted"} if reason == "failure" else {}),
                "thread_cpu_ns": sum(pair[1] for pair in phases.values()),
                "thread_cpu_lower_bound": not terminal,
                "phases": {k: {"wall_ns": w, "thread_cpu_ns": c} for k, (w, c) in phases.items()},
                "host_psi_some_avg10_pct": _pressure()}


class _Watch:
    """One lazy daemon per process; at most one threshold observation per registered request."""
    def __init__(self):
        self.changed = threading.Condition()
        self.pending: dict[str, InventoryCall] = {}
        self.active = self.sequence = 0
        self.thread: threading.Thread | None = None

    def enter(self, call: InventoryCall) -> bool:
        with self.changed:
            self.active += 1
            call.active_at_entry = self.active
            healthy_sample = self.sequence % _HEALTHY_STRIDE == 0
            self.sequence += 1
            if len(self.pending) >= _CAPACITY:
                call.watch = "capacity"
            else:
                self.pending[call.id] = call
                if self.thread is None:
                    self.thread = threading.Thread(target=self._run, name="inventory-threshold", daemon=True)
                    try:
                        self.thread.start()
                    except RuntimeError:
                        self.pending.pop(call.id)
                        self.thread = None
                        call.watch = "thread_unavailable"
                self.changed.notify()
            return healthy_sample

    def leave(self, call: InventoryCall) -> int:
        with self.changed:
            active = self.active
            self.active -= 1
            self.pending.pop(call.id, None)
            self.changed.notify()
            return active

    def _run(self) -> None:
        while True:
            with self.changed:
                if not self.pending:
                    if not self.changed.wait_for(lambda: self.pending, timeout=5):
                        self.thread = None
                        return
                call = min(self.pending.values(), key=lambda item: item.started)
                delay = (call.started + _SLOW_NS - time.monotonic_ns()) / 1e9
                if delay > 0:
                    del call  # Do not keep a finished caller's retrieval core alive while idle.
                    self.changed.wait(delay)
                    continue
                self.pending.pop(call.id)
                active = self.active
            sample = call.snapshot("in_flight", active)
            if sample is not None:
                try:
                    call.emit(sample)
                except (OSError, RuntimeError, ValueError) as exc:
                    _LOG.warning("Inventory threshold write failed: id=%s type=%s", call.id, type(exc).__name__)
            del call


_WATCH = _Watch()


def _reset_after_fork():
    global _WATCH
    _WATCH = _Watch()
    _CURRENT.set(None)


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_after_fork)


@contextmanager
def inventory_call(total: int, emit: Callable[[dict[str, Any]], None]) -> Iterator[dict[str, Any]]:
    call = InventoryCall(total, emit)
    audit: dict[str, Any] = {"inventory_request_id": call.id}
    watch = _WATCH
    healthy_sample = watch.enter(call)
    token = _CURRENT.set(call)
    failed = False
    try:
        yield audit
    except Exception as exc:
        failed = True
        vars(exc)["inventory_request_id"] = call.id
        raise
    finally:
        _CURRENT.reset(token)
        active = watch.leave(call)
        slow = time.monotonic_ns() - call.started >= _SLOW_NS
        if failed or slow or healthy_sample:
            audit["inventory_timing"] = call.snapshot("failure" if failed else "slow" if slow else "healthy", active)


def phase(name: str):
    call = _CURRENT.get()
    return call.during(name) if call is not None and call.phase != name else _NO_PHASE


def shard_done() -> None:
    call = _CURRENT.get()
    if call is not None:
        call.shard_done()


def validation_lock(lock):
    call = _CURRENT.get()
    return _timed_acquisition(call, lock) if call is not None else lock


@contextmanager
def _timed_acquisition(call, lock):
    with ExitStack() as stack:
        with call.during("validation_lock"):
            stack.enter_context(lock)
        yield
