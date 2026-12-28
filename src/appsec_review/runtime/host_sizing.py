"""How many workers a pool gets, and how much memory a host gives the review, from what the machine has.

``size`` and ``host_limits`` are pure: the same numbers in give the same numbers out, on any machine.
``workers`` and ``slots`` feed ``size`` with the readings of the process's dispatcher
(``runtime/capacity.py``) and write each decision to the pipeline log. Model calls and lookup workers are
sized by the dispatcher itself, not here.

A worker count never changes what a step produces, only how long it takes. It is therefore not part of a
job's configuration, its input identity or its output.

The numbers come from the run records of 36 runs on three machines of two sizes (16 processors and 47 GiB;
24 processors and 19 GiB), read with ``scripts/collect-step-resources.py``. Those records hold processor and
read figures but no memory per step, so every memory figure below is an assumption until runs with
``MEMORY_PEAK_MEASURED`` and ``process_peak_memory_bytes`` exist.
"""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
import os
from pathlib import Path
import threading
import time
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from appsec_review.runtime.capacity import Dispatcher, Room, Slots

EVENT = "WORKERS_CHOSEN"
MIB = 1024 * 1024
GIB = 1024 * MIB

# Measured: up to eight long steps of one run were active at once, so each may count on an eighth of the
# processors even when the machine is busy.
_STEPS_AT_ONCE = 8
# Assumed: one pool plans at most half of the machine, so a second step can still start.
_POOL_SHARE = 2
# The dispatcher's own floor and reserve, for a caller that names none.
_RESERVE_BYTES = 5 * GIB
_LOG_SECONDS = 30.0


@dataclass(frozen=True, slots=True)
class Kind:
    """One kind of work. ``unmeasured`` is the count used when free memory cannot be read."""

    name: str
    cores: float
    worker_bytes: int
    cap: int
    unmeasured: int


# One core per worker is measured: SQLite checks and hashing release the interpreter, and four threads used
# 3.5 to 3.6 cores at their peak. The memory per worker and the cap of 8 are assumptions.
SQLITE_THREADS = Kind("sqlite_threads", 1.0, 256 * MIB, 8, 4)
HASH_THREADS = Kind("hash_threads", 1.0, 32 * MIB, 8, 4)
# Processes do not share an interpreter. Memory and cap are assumptions.
READER_PROCESSES = Kind("reader_processes", 1.0, 512 * MIB, 8, 4)
# Measured: eight threads of pure Python parsing used one core together. The cap is the number used before,
# because such a pool still gains while it waits for files; more threads only cost memory.
PYTHON_THREADS = Kind("python_threads", 1.0, 512 * MIB, 4, 4)
# Measured: a parser container used at most one core. The cap is the number used before; how many containers
# run together is decided by the review's resource budget. The memory is an assumption.
TOOL_CONTAINERS = Kind("tool_containers", 1.0, 512 * MIB, 4, 4)
# Processes that work through the OWASP batches together, at most one per cell of that step. In a simulated run a
# working one held up to 765 MiB; twice that leaves room for larger indexes. Without a reading only one works.
ASSESSMENT_PROCESSES = Kind("assessment_processes", 1.0, 1536 * MIB, 4, 1)


@dataclass(frozen=True, slots=True)
class Sizing:
    workers: int
    memory_bytes: int
    limited_by: str
    reason: str


def size(kind: Kind, *, cpus: int, memory_total: int | None, memory_free: int | None, waiting: int,
         live: int = 0, cpus_free: float | None = None, worker_bytes: int | None = None,
         ceiling: int | None = None, reserve_bytes: int = _RESERVE_BYTES) -> Sizing:
    """How many workers of ``kind`` may run, ``live`` of which already do.

    ``cpus`` and ``memory_total`` are what this process may use: the smaller of the machine and its container.
    ``memory_free`` is already net of the reserve; ``None`` means it could not be read, and nothing then grows
    past ``kind.unmeasured``. The smallest of these limits decides, and at least one worker always runs:

    - work: the workers that run plus the items that wait;
    - cap: where more workers stop helping, or the caller's own ``ceiling``;
    - processors: half of them for one pool;
    - free processors: half of what is idle now, but never less than an eighth of all of them;
    - memory: half of the total less the reserve;
    - free memory: what is free now. Below zero a pool gives up one worker.
    """
    each = max(1, worker_bytes or kind.worker_bytes)
    cpus = max(1, cpus)
    limits = [("work", live + max(0, waiting)),
              ("cap", min(kind.cap, ceiling) if ceiling is not None else kind.cap),
              ("processors", int(cpus / _POOL_SHARE / kind.cores))]
    if cpus_free is not None:
        limits.append(("free processors", max(-(-cpus // _STEPS_AT_ONCE),
                                              live + int(max(0.0, cpus_free) / _POOL_SHARE / kind.cores))))
    if memory_total is not None:
        limits.append(("memory", max(0, memory_total - reserve_bytes) // _POOL_SHARE // each))
    if memory_free is None:
        limits.append(("unmeasured memory", kind.unmeasured))
    else:
        limits.append(("free memory", live + memory_free // each if memory_free >= 0 else live - 1))
    limited_by, allowed = min(limits, key=lambda item: item[1])
    count = max(1, allowed)
    return Sizing(count, count * each, limited_by, f"{limited_by} allows {max(0, allowed)}, at least 1 runs"
                  if allowed < 1 else f"{limited_by} allows {allowed}")


def usable_processors(cgroup_root: Path = Path("/sys/fs/cgroup")) -> int:
    """Processors this process may use: its affinity, or the limit of its container if that is less."""
    usable = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count() or 1
    try:
        quota, period = (cgroup_root / "cpu.max").read_text(encoding="ascii").split()
        return max(1, min(usable, int(quota) // int(period)))
    except (OSError, ValueError, ZeroDivisionError):
        return usable


def usable_memory(cgroup_root: Path = Path("/sys/fs/cgroup"),
                  meminfo: Path = Path("/proc/meminfo")) -> int | None:
    """Memory of the machine, or the limit of this process's container if that is less."""
    from appsec_review.runtime.oom_guard import sample_memory_telemetry

    try:
        sample = sample_memory_telemetry(cgroup_root=cgroup_root, meminfo_path=meminfo)
    except (OSError, ValueError):
        return None
    return min((item for item in (sample.cgroup_memory_max, sample.mem_total_bytes) if item), default=None)


def _idle_processors(room: Room, cpus: int) -> float | None:
    """Where the dispatcher can't measure this, the load average stands in."""
    if room.processors is not None:
        return room.processors
    try:
        return max(0.0, min(float(cpus), (os.cpu_count() or 1) - os.getloadavg()[0]))
    except (AttributeError, OSError):
        return None


def _decide(current: Dispatcher, kind: Kind, live: int, waiting: int, worker_bytes: int | None,
            ceiling: int | None) -> tuple[Sizing, dict[str, Any]]:
    from appsec_review.runtime.oom_guard import is_reduced_concurrency_enabled

    # A single item gets one worker whatever the reading says, so it does not wait for a new one.
    room = current.free_room(sample_processors=live + waiting > 1)
    cpus, total = usable_processors(), usable_memory()
    idle = _idle_processors(room, cpus)
    reduced = is_reduced_concurrency_enabled()
    if reduced:
        ceiling = max(1, (kind.cap if ceiling is None else min(kind.cap, ceiling)) // 2)
    settings = current.settings
    sizing = size(kind, cpus=cpus, memory_total=total, memory_free=room.memory_bytes, waiting=waiting, live=live,
                  cpus_free=idle, worker_bytes=worker_bytes, ceiling=ceiling,
                  reserve_bytes=(settings.host_memory_floor_mb + settings.memory_reserve_mb) * MIB)
    return sizing, {
        "work_kind": kind.name, "workers": sizing.workers, "live": live, "waiting": waiting,
        "limited_by": sizing.limited_by, "reason": sizing.reason, "after_memory_fault": reduced,
        "planned_memory_mb": sizing.memory_bytes // MIB, "processors": cpus,
        "free_processors": None if idle is None else round(idle, 1),
        "memory_total_mb": None if total is None else total // MIB,
        "free_memory_mb": None if room.memory_bytes is None else room.memory_bytes // MIB,
    }


def _log(pool: str, details: dict[str, Any]) -> None:
    from appsec_review.runtime.capacity import _write_event

    with suppress(Exception):
        _write_event({"pool": pool, **details}, event=EVENT)


class _Workers(int):
    """A worker count that is also the owner of its pool's promise."""

    _dispatcher: Dispatcher

    def close(self) -> None:
        self._dispatcher.release(self)


@contextmanager
def held(count: int) -> Iterator[None]:
    """Around the work of a pool sized by ``workers``: gives its memory and processors back at the end.

    Leave it only after the pool's workers have ended. Without it they stay counted for a few seconds more.
    """
    try:
        yield
    finally:
        if isinstance(count, _Workers):
            count.close()


def workers(pool: str, kind: Kind, waiting: int, *, fixed: int, worker_bytes: int | None = None,
            ceiling: int | None = None) -> int:
    """A count for a pool that keeps its size: many short items, or workers that hold something.

    ``fixed`` is the count without a dispatcher, as in unit tests and one-off tools. Do the work inside
    ``held(count)``.
    """
    from appsec_review.runtime.capacity import dispatcher

    current = dispatcher()
    if current is None:
        count = max(1, min(fixed, waiting))
        if waiting > 1:
            _log(pool, {"work_kind": kind.name, "workers": count, "live": 0, "waiting": waiting,
                        "limited_by": "fixed count", "reason": "there is no dispatcher to ask"})
        return count
    if waiting <= 1:
        return 1
    sizing, details = _decide(current, kind, 0, waiting, worker_bytes, ceiling)
    chosen = _Workers(sizing.workers)
    chosen._dispatcher = current
    current.promise(sizing.memory_bytes, sizing.workers * kind.cores, chosen)
    _log(pool, details)
    return chosen


def one_worker(pool: str, kind: Kind, waiting: int, reason: str) -> int:
    """Record that a pool does its work without starting workers, and why."""
    _log(pool, {"work_kind": kind.name, "workers": 1, "live": 0, "waiting": waiting,
                "limited_by": "caller", "reason": reason})
    return 1


class _PoolSlots:
    """What ``slots`` returns; the executor calls ``close`` once its threads have ended."""

    def __init__(self, current: Dispatcher, pool: str, kind: Kind, worker_bytes: int | None,
                 ceiling: int | None) -> None:
        self._dispatcher, self._pool, self._kind = current, pool, kind
        self._worker_bytes, self._ceiling = worker_bytes, ceiling
        self._lock = threading.Lock()
        self._promised, self._promised_until = 0, 0.0
        self._logged, self._logged_at = 0, 0.0

    def __call__(self, live: int, waiting: int) -> int:
        from appsec_review.runtime.capacity import _PROMISE_SECONDS

        sizing, details = _decide(self._dispatcher, self._kind, live, waiting, self._worker_bytes, self._ceiling)
        now = time.monotonic()
        with self._lock:
            if now >= self._promised_until:
                self._promised = live
            # Only a worker more than before needs room; one that follows a finished task has it already.
            starts = live < sizing.workers and live + 1 > self._promised
            if starts:
                self._promised, self._promised_until = live + 1, now + _PROMISE_SECONDS
            # While tasks are still being handed in, the count is only the number of tasks so far.
            report = sizing.limited_by != "work" and (
                not self._logged or (sizing.workers != self._logged and now - self._logged_at >= _LOG_SECONDS))
            if report:
                self._logged, self._logged_at = sizing.workers, now
        if starts:
            self._dispatcher.promise(sizing.memory_bytes // sizing.workers, self._kind.cores, self)
        if report:
            _log(self._pool, details)
        return sizing.workers

    def close(self) -> None:
        self._dispatcher.release(self)


def slots(pool: str, kind: Kind, *, fixed: int, worker_bytes: int | None = None,
          ceiling: int | None = None) -> Slots:
    """The size of a ``CapacityExecutor``: asked for again before each task and every second.

    A pool that runs for minutes so follows what other steps on the machine start and finish.
    """
    from appsec_review.runtime.capacity import dispatcher

    current = dispatcher()
    if current is None:
        return lambda live, waiting: fixed
    return _PoolSlots(current, pool, kind, worker_bytes, ceiling)


@dataclass(frozen=True, slots=True)
class HostLimits:
    """Memory limits in GiB and CodeQL settings for one host, with the reason for each."""

    slice_gib: int
    services_gib: int
    actions_gib: int
    code_location_gib: int
    codeql_threads: int
    codeql_ram_mb: int
    codeql_concurrency: int
    budget_cpu: int
    budget_mb: int
    windows_threads: int
    windows_ram_mb: int
    windows_concurrency: int
    reasons: dict[str, str]
    warnings: tuple[str, ...]


_CODEQL_EXTRA_MB = 1536  # What admission adds to CodeQL's own memory: 1024 for the container, 512 for staging.
_WINDOWS_EXTRA_MB = 3072  # The default ``memory_overhead_mb`` of a Windows container.
_CODEQL_RAM_MB = 8192  # The size every measured Linux CodeQL run used.
_WINDOWS_RAM_MB = 12288  # The size the measured Windows CodeQL runs used.
_CODEQL_MIN_RAM_MB = 2048
_CODEQL_THREADS = 8
_CODEQL_CONTAINERS = 4  # Assumed: more than two at once has not been tried.


def _codeql(budget_mb: int, cpus: int, ram_mb: int, extra_mb: int) -> tuple[int, int, int]:
    """Containers, memory and threads: the full size first, then as many containers as fit."""
    count = max(1, min(_CODEQL_CONTAINERS, budget_mb // (_CODEQL_RAM_MB + extra_mb), cpus // _CODEQL_THREADS))
    ram = max(_CODEQL_MIN_RAM_MB, min(ram_mb, (budget_mb // count - extra_mb) // 2048 * 2048))
    return count, ram, max(1, min(_CODEQL_THREADS, cpus // count))


def host_limits(*, cpus: int, memory_bytes: int, physical_bytes: int | None = None) -> HostLimits:
    """The memory limits and CodeQL settings for a host with this many processors and this much memory.

    ``memory_bytes`` is what Linux sees. ``physical_bytes`` is the whole computer's memory, which Windows
    containers share with WSL; without it they are sized from the Linux figure, which is less.
    """
    cpus = max(1, cpus)
    total = memory_bytes / GIB
    slice_gib = max(2, int(total * 0.9))
    services = max(2, -(-slice_gib * 3 // 4))
    actions = max(-(-slice_gib // 2), min(10, slice_gib - 4))
    others = min(6, services // 2)
    count, ram, threads = _codeql(actions * 1024, cpus, _CODEQL_RAM_MB, _CODEQL_EXTRA_MB)
    windows_total = physical_bytes or memory_bytes
    w_count, w_ram, w_threads = _codeql(windows_total // MIB // 2, cpus, _WINDOWS_RAM_MB, _WINDOWS_EXTRA_MB)
    budget = min(actions * 1024, count * (ram + _CODEQL_EXTRA_MB))
    warnings = []
    if budget < count * (ram + _CODEQL_EXTRA_MB):
        warnings.append("not even a small CodeQL container fits on this machine")
    elif actions * 1024 < _CODEQL_RAM_MB + _CODEQL_EXTRA_MB:
        warnings.append("too little memory for a CodeQL container of the usual size; large native targets will not fit")
    if services - others < 14:
        warnings.append("the code location gets less than 14 GiB; at that size steps on large targets ran out of memory")
    return HostLimits(
        slice_gib, services, actions, services - others, threads, ram, count, count * threads,
        budget, w_threads, w_ram, w_count,
        {"slice": f"nine tenths of the {total:.0f} GiB Linux sees; the rest is for the system",
         "services": "three quarters of the review's memory; it may overlap with the tool containers",
         "actions": "half of the review's memory, or 10 GiB if that is more and fits",
         "code_location": f"the services' memory less {others} GiB for the database, web server and daemon",
         "codeql": f"{count} container(s) of {ram + _CODEQL_EXTRA_MB} MiB fit in the tool containers' memory",
         "budget": "exactly the CodeQL containers above; other tools use the same room when no CodeQL runs",
         "windows": f"{w_count} container(s) of {w_ram + _WINDOWS_EXTRA_MB} MiB in half of "
                    f"{windows_total / GIB:.0f} GiB"},
        tuple(warnings))
