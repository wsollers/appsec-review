"""One dispatcher per process that answers: may another model call, thread, lookup worker or package start now?

It replaces fixed pool sizes. The answer follows what is measured: free memory in the container and
on the host, processor room, the provider's rate-limit answers and its response time. Every change
of a limit is written to the pipeline log with its reason. An unconfigured process (unit tests,
one-off tools) keeps fixed defaults and sends model calls straight through. Processes that do one job's
work together can keep their call limits in common (``share_calls``).
"""
from __future__ import annotations

from bisect import bisect_right
from collections import Counter, deque
from collections.abc import Callable, Iterator, Mapping
from concurrent.futures import Future
from contextlib import AbstractContextManager, ExitStack, contextmanager, nullcontext, suppress
from contextvars import Context, copy_context
from dataclasses import dataclass, field, fields
from itertools import count
import json
from math import log2, sqrt
import os
from pathlib import Path
from secrets import token_hex
from statistics import median
import sys
import threading
import time
from typing import Any, TypeAlias

from appsec_review.config.capacity import CapacitySettings
from appsec_review.config.limits import AUTO, CountOrAuto
from appsec_review.runtime.resources import process_identity
from appsec_review.stall import provider_refusing
from appsec_review.start_refusal import start_thread
from appsec_review.storage.shared import PublicationThreadPoolExecutor

# ``(live, waiting) -> allowed``: how many workers a pool may have, given its live and queued work.
Slots: TypeAlias = Callable[[int, int], int]

EVENT = "CAPACITY_CHANGED"
MIB = 1024 * 1024

_READING_SECONDS = 1.0
# Processor use is an average since the reading before. Over a longer time it says little about now.
_PROCESSOR_WINDOW_SECONDS = 5.0
# By then a started worker's memory is in the readings. It also ends the promise of a process that died.
_PROMISE_SECONDS = 5.0
_WORKER_MEASURE_SECONDS = 30.0
_COPILOT_WORKER_START_BYTES = 200 * MIB
_COPILOT_WORKER_FLOOR_BYTES = 150 * MIB
_LOOKUP_WORKER_START_BYTES = 256 * MIB
_THREAD_BYTES = 64 * MIB
# Processes and threads count against one limit of the container ("tasks"). A Copilot runtime was seen with 28-29.
_COPILOT_WORKER_START_TASKS = 32
_COPILOT_WORKER_FLOOR_TASKS = 24
_LOOKUP_WORKER_TASKS = 4
_THREAD_TASKS = 4
# Kept free for the threads and tools nobody asks here for; on a small limit an eighth of it.
_TASK_RESERVE = 256
# After a refused start the machine gets this long before the lane starts anything again.
_SHORTAGE_PAUSE_SECONDS = 2.0

_GROW_SECONDS = 5.0
_HOLD_AFTER_CUT_SECONDS = 60.0
_GROW_AFTER_CUT_SECONDS = 30.0
_GROWTH_SHARE = 12
# After a refusal: back to the limit that worked in steps of a quarter. A call that is still out after this long was
# accepted. Above a number the provider refuses, one more call is tried after this many answers or seconds.
_RETURN_SHARE = 4
_ACCEPTED_SECONDS = 10.0
_PROBE_ANSWERS = 30
_PROBE_SECONDS = 600.0
# How much of the longest wait for a refusal is kept when a later refusal comes sooner.
_FORGET = 0.8
# Above this share of refused calls, counted over about this many calls, the lane neither returns quickly nor tries more.
_REFUSED_SHARE = 0.10
# More calls at once should finish more calls per minute. Where a quarter more calls bring less than this share of a
# quarter more answers, the limit stays; a quarter more are tried again later, as the provider may have become faster.
_GAIN_SHARE = 0.3
_GAIN_STEP = 1.25
_GAIN_WINDOW_SECONDS = 60.0
_GAIN_DOUBT = 3.0
# Within one response time the limit about doubles at most: later answers must show in time what a step brought.
_GAIN_STEPS = 9
_GAIN_HISTORY_SECONDS = 1800.0
_LOAD_SECONDS = 5.0
_SHARE_CALLS = 1000
_CUT = 0.7
_PAUSE_MAX_SECONDS = 60.0
# How often a call is sent again after its local process was killed or ended.
_WORKER_DEATH_RESENDS = 2
# A refused call stays queued while its lane still completes calls; this long without one is an outage.
_REFUSAL_PATIENCE_SECONDS = 900.0
_WINDOW = 20
_WINDOW_MIN = 10
_HISTORY = 200
_SLOW_HOLD = 1.5
_SLOW_CUT = 2.5
_OVERLOAD_STATUS = frozenset({429, 503, 529})
_POLL_SECONDS = 1.0
_REDUCED_SLOTS = 4
# Without a memory or processor reading nothing grows past what is safe on a small machine.
_UNMEASURED_LOOKUP_WORKERS = 4
_SHARED_READ_SECONDS = 0.25
_SHARED_STALE_SECONDS = 300.0
# No other process can wake a waiting call, so it looks more often; all of a process together at most this often.
_SHARED_POLL_SECONDS = 0.25
_SHARED_ADMIT_SECONDS = 0.05

# What an open review package may still need. Its largest part is a follow-up answer: one lookup of all its entities.
# The first number comes from a measured review and counts like one answer about this many entities; every answer after
# it is measured. A quarter is added on top.
_ANSWER_START_ENTITIES = 10_000
_ANSWER_START_BYTES = _ANSWER_START_ENTITIES * 13 * 1024
_ANSWER_SAMPLE = 200
# Memory per byte of its stored document: for its view while it is built, and for its requests and claims after that.
_PACKAGE_VIEW_SHARE = 2
_PACKAGE_WORK_SHARE = 1


@dataclass(frozen=True, slots=True)
class Room:
    """What is free above the floors; ``None`` means it could not be measured."""

    memory_bytes: int | None = None
    processors: float | None = None
    tasks: int | None = None
    """Processes and threads that may still start; ``None`` also where there is no limit."""


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="ascii", errors="replace")
    except OSError:
        return None


def _is_recent(at: float | None, now: float, seconds: float) -> bool:
    """Whether ``at`` is less than ``seconds`` ago; a time in the future comes from a clock that was set back."""
    return at is not None and 0 <= now - at < seconds


class Machine:
    """Free memory and processor room of this container and its host, read at most once a second."""

    def __init__(self, settings: CapacitySettings, *, cgroup_root: Path = Path("/sys/fs/cgroup"),
                 proc_root: Path = Path("/proc"), clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        self._floor = settings.host_memory_floor_mb * MIB
        self._reserve = settings.memory_reserve_mb * MIB
        self._cgroup = cgroup_root
        self._proc = proc_root
        self._clock = clock
        self._sleep = sleep
        self._lock = threading.Lock()
        self._sampling = threading.Lock()
        self._room: Room | None = None
        self._memory: int | None = None
        self._tasks: int | None = None
        self._read_at: float | None = None
        self._cpu_at: float | None = None
        self._container_cpu: float | None = None
        self._host_cpu: tuple[float, float] | None = None
        self._processors: float | None = None
        self._processors_over: float | None = None
        self._worker_bytes = _COPILOT_WORKER_START_BYTES
        self._worker_tasks = _COPILOT_WORKER_START_TASKS
        self._worker_at: float | None = None
        self._worker_lock = threading.Lock()

    def read(self) -> Room:
        """The last reading, also while another thread takes a new one. Only the first is waited for."""
        last = self._room
        if last is None:
            self._lock.acquire()
        elif not self._lock.acquire(blocking=False):
            return last
        try:
            now = self._clock()
            if not _is_recent(self._read_at, now, _READING_SECONDS):
                self._read_at, self._memory, self._tasks = now, self._free_memory(), self._free_tasks()
            if not _is_recent(self._cpu_at, now, _READING_SECONDS):
                self._processors = self._free_processors(now)
            self._room = Room(self._memory, self._processors, self._tasks)
            return self._room
        finally:
            self._lock.release()

    def sample(self) -> None:
        """Have the next reading show the processor use of the last few seconds, not of a long step before.

        Waits for at most a second, and only if the last readings are too old. Callers at the same time share
        one wait. Without readable counters there is nothing to wait for.
        """
        with self._sampling:
            self.read()
            with self._lock:
                recent = self._processors_over is not None and self._processors_over <= _PROCESSOR_WINDOW_SECONDS
                if recent or self._cpu_at is None or (self._container_cpu is None and self._host_cpu is None):
                    return
                rest = self._cpu_at + _READING_SECONDS - self._clock()
            self._sleep(min(_READING_SECONDS, max(0.0, rest)))
            with self._lock:
                now = self._clock()
                # Half the time is enough: a sleep may end a little early, and another caller may have read since.
                if not _is_recent(self._cpu_at, now, _READING_SECONDS / 2):
                    self._processors = self._free_processors(now)
                    if self._room is not None:
                        self._room = Room(self._memory, self._processors, self._tasks)

    def forget(self) -> None:
        """Measure free memory and tasks again at the next reading, however recent the last one is."""
        with self._lock:
            self._read_at = self._room = None  # Without a last reading, the next caller waits for the new one.

    def _free_memory(self) -> int | None:
        from appsec_review.runtime.oom_guard import reclaimable_file_cache_bytes, sample_memory_telemetry

        own_group = self._proc / "self" / "cgroup"
        try:
            snapshot = sample_memory_telemetry(
                cgroup_root=self._cgroup, meminfo_path=self._proc / "meminfo", proc_cgroup_path=own_group)
        except (OSError, ValueError):
            return None
        free: list[int] = []
        current, limit = snapshot.cgroup_memory_current, snapshot.cgroup_memory_max
        if current is not None and limit is not None:
            needed = max(0, current - reclaimable_file_cache_bytes(self._cgroup, own_group))
            free.append(limit - needed - self._reserve)
        available = _meminfo_available(self._proc / "meminfo")
        if available is not None:
            free.append(available - self._floor - self._reserve)
        return min(free) if free else None

    def _free_tasks(self) -> int | None:
        """What the tightest process limit above this process leaves; a limit it cannot see is not counted."""
        folders = [self._cgroup]
        for line in (_read_text(self._proc / "self" / "cgroup") or "").splitlines():
            if line.startswith("0::") and ".." not in line:
                folder = self._cgroup / line[3:].strip().lstrip("/")
                while folder != self._cgroup:
                    folders.append(folder)
                    folder = folder.parent
        free: list[int] = []
        for folder in folders:
            limit = (_read_text(folder / "pids.max") or "").strip()
            current = (_read_text(folder / "pids.current") or "").strip()
            if limit.isdigit() and current.isdigit():
                free.append(int(limit) - int(current) - min(_TASK_RESERVE, int(limit) // 8))
        return min(free) if free else None

    def _free_processors(self, now: float) -> float | None:
        cores = float(os.cpu_count() or 1)
        quota, _, period = (_read_text(self._cgroup / "cpu.max") or "").partition(" ")
        if quota.isdigit() and period.strip().isdigit() and int(period) > 0:
            cores = min(cores, int(quota) / int(period))
        container = None
        for line in (_read_text(self._cgroup / "cpu.stat") or "").splitlines():
            name, _, value = line.partition(" ")
            if name == "usage_usec" and value.strip().isdigit():
                container = int(value) / 1e6
        host = None
        first = (_read_text(self._proc / "stat") or "").partition("\n")[0].split()
        if len(first) > 5 and first[0] == "cpu" and all(item.isdigit() for item in first[1:]):
            ticks = [int(item) for item in first[1:9]]
            host = (float(ticks[3] + ticks[4]), float(sum(ticks)))
        room: list[float] = []
        elapsed = now - self._cpu_at if self._cpu_at is not None else 0.0
        if elapsed > 0 and container is not None and self._container_cpu is not None and (
                container >= self._container_cpu):
            room.append(cores - (container - self._container_cpu) / elapsed)
        if host is not None and self._host_cpu is not None and host[1] > self._host_cpu[1]:
            idle = (host[0] - self._host_cpu[0]) / (host[1] - self._host_cpu[1])
            room.append(idle * float(os.cpu_count() or 1))
        self._cpu_at, self._container_cpu, self._host_cpu = now, container, host
        self._processors_over = elapsed if room and elapsed > 0 else None
        if room:
            return max(0.0, min(room))
        return None if container is None and host is None else self._processors

    def copilot_worker_bytes(self) -> int:
        """What one Copilot daemon really holds: the largest running one plus a quarter."""
        with self._worker_lock:
            self._measure_worker()
            return self._worker_bytes

    def copilot_worker_tasks(self) -> int:
        """How many processes and threads one Copilot daemon really has, measured the same way."""
        with self._lock:
            self._measure_worker()
            return self._worker_tasks

    def _measure_worker(self) -> None:
        now = self._clock()
        if self._worker_at is not None and now - self._worker_at < _WORKER_MEASURE_SECONDS:
            return
        self._worker_at = now
        memory, tasks = self._largest_copilot_child()
        if memory:
            self._worker_bytes = max(_COPILOT_WORKER_FLOOR_BYTES, memory + memory // 4)
        if tasks:
            self._worker_tasks = max(_COPILOT_WORKER_FLOOR_TASKS, tasks + tasks // 4)

    def _largest_copilot_child(self) -> tuple[int, int]:
        threads: dict[int, int] = {}
        children: dict[int, list[int]] = {}
        try:
            entries = [entry for entry in os.listdir(self._proc) if entry.isdigit()]
        except OSError:
            return 0, 0
        for entry in entries:
            after_name = (_read_text(self._proc / entry / "stat") or "").rpartition(")")[2].split()
            if len(after_name) > 1 and after_name[1].isdigit():
                children.setdefault(int(after_name[1]), []).append(int(entry))
                threads[int(entry)] = int(after_name[17]) if len(after_name) > 17 and after_name[17].isdigit() else 1
        largest = most = 0
        for child in children.get(os.getpid(), ()):
            if "copilot" not in (_read_text(self._proc / str(child) / "cmdline") or "").lower():
                continue
            total, tasks, pending = 0, 0, [child]
            while pending:
                pid = pending.pop()
                total += private_bytes(self._proc / str(pid))
                tasks += threads.get(pid, 0)
                pending.extend(children.get(pid, ()))
            largest, most = max(largest, total), max(most, tasks)
        return largest, most


def private_bytes(process: Path) -> int:
    """Memory only this process holds and the kernel cannot drop: private dirty pages plus swap."""
    total = 0
    for line in (_read_text(process / "smaps_rollup") or "").splitlines():
        name, _, value = line.partition(":")
        if name in {"Private_Dirty", "Swap"}:
            amount = value.split()
            if amount and amount[0].isdigit():
                total += int(amount[0]) * 1024
    return total


def _meminfo_available(path: Path) -> int | None:
    for line in (_read_text(path) or "").splitlines():
        if line.startswith("MemAvailable:"):
            amount = line.split()
            if len(amount) > 1 and amount[1].isdigit():
                return int(amount[1]) * 1024
    return None


class _Promises:
    """Memory, processors and tasks given to starts too recent to show up in a reading.

    A promise ends after ``_PROMISE_SECONDS``, or earlier when its owner is done. With a folder, every
    process writes its own file there and adds the others' to its count. A file has one writer and is
    replaced whole, so no process ever waits for another. Only files of the same ``ending``
    are counted together.
    """

    _names = count(1)

    def __init__(self, folder: Path | None, ending: str = ".json") -> None:
        self._own: list[tuple[float, int, float, int, object]] = []
        self._ended_early = False
        self._folder = folder
        self._ending = ending
        self._file = folder / f"{os.getpid()}-{next(self._names)}{ending}" if folder is not None else None
        self._others: list[tuple[float, int, float, int]] = []
        self._read_at: float | None = None

    def add(self, now: float, memory: int, processors: float, owner: object = None, *, tasks: int = 0) -> None:
        self._own.append((now + _PROMISE_SECONDS, memory, processors, tasks, owner))
        self._write()

    def release(self, owner: object) -> None:
        kept = [item for item in self._own if item[4] is not owner]
        if len(kept) < len(self._own):
            self._own, self._ended_early = kept, True
            self._write()

    def replace(self, now: float, memory: int) -> None:
        """One amount instead of all earlier ones. It ends by itself unless it is written again."""
        self._own = [(now + _PROMISE_SECONDS, memory, 0.0, 0, None)] if memory else []
        self._write()

    def _write(self) -> None:
        if self._file is None:
            return
        draft = self._file.with_suffix(".new")
        with suppress(OSError):
            draft.write_text(json.dumps([item[:4] for item in self._own]), encoding="ascii")
            os.replace(draft, self._file)

    def refresh(self, now: float) -> bool:
        """Read the other processes' promises. True if one has ended early since the last call.

        What its workers still hold then counts only through a reading taken after this call.
        """
        if self._folder is not None and not _is_recent(self._read_at, now, _SHARED_READ_SECONDS):
            self._read_at = now
            before = Counter(item for item in self._others if item[0] > now)
            self._others = list(self._read_others(now))
            self._ended_early = self._ended_early or bool(before - Counter(self._others))
        ended, self._ended_early = self._ended_early, False
        return ended

    def total(self, now: float) -> tuple[int, float, int]:
        # After a clock was set back an entry still counts for the usual time, not until the old time returns.
        latest = now + _PROMISE_SECONDS
        self._own = [(min(item[0], latest), *item[1:]) for item in self._own if item[0] > now]
        live = [*(item[:4] for item in self._own), *(item for item in self._others if item[0] > now)]
        return sum(item[1] for item in live), sum(item[2] for item in live), sum(item[3] for item in live)

    def others(self, now: float) -> int:
        """The memory that the other processes promised and did not take back."""
        self.refresh(now)
        return sum(item[1] for item in self._others if item[0] > now)

    def _read_others(self, now: float) -> Iterator[tuple[float, int, float, int]]:
        assert self._folder is not None and self._file is not None
        try:
            names = [name for name in os.listdir(self._folder)
                     if name.endswith(self._ending) and name != self._file.name]
        except OSError:
            return
        for name in names:
            path = self._folder / name
            try:
                if time.time() - path.stat().st_mtime > _SHARED_STALE_SECONDS:
                    path.unlink()
                    continue
                entries = json.loads(path.read_text(encoding="ascii"))
                for expires, memory, processors, *tasks in entries:
                    # A clock that restarted since would leave entries that never expire.
                    if now < expires <= now + 2 * _PROMISE_SECONDS:
                        yield float(expires), int(memory), float(processors), int(tasks[0]) if tasks else 0
            except (OSError, ValueError, TypeError):
                continue


def _shared_folder() -> Path | None:
    """Where the processes of one container tell each other what they are starting."""
    if "PYTEST_CURRENT_TEST" in os.environ or not hasattr(os, "getuid"):
        return None
    folder = Path("/tmp") / f"appsec-review-capacity-{os.getuid()}"
    try:
        folder.mkdir(mode=0o700, exist_ok=True)
        if folder.is_symlink() or folder.stat().st_uid != os.getuid():
            return None
    except OSError:
        return None
    return folder


def _is_refusal(error: BaseException) -> bool:
    """The provider said it has no room now; the request itself was not at fault."""
    from appsec_review.inference.errors import ProviderError

    if not isinstance(error, ProviderError):
        return False
    if error.code == "rate_limit":
        return True
    detail = error.provider_detail or {}
    return error.code == "network" and detail.get("status_code") in _OVERLOAD_STATUS


@dataclass(slots=True)
class _Lane:
    """Calls to one model of one provider: they share its rate limit and its response time."""

    provider: str
    model: str
    limit: int
    held: int = 0
    own: int = 0
    """The calls of this process among ``held``; the rest are of processes that share the limit."""
    others: dict[str, tuple[int, int]] = field(default_factory=dict)
    """For each of those processes, its calls and how many more wait there."""
    round: int = 0
    refusals: int = 0
    paused_until: float = 0.0
    changed_at: float = 0.0
    hold_until: float = 0.0
    finished_since_change: int = 0
    aim: int = 0
    """After a cut, the limit that worked before it; 0 once the limit is back there."""
    refused: bool = False
    """The cut was a refusal, so the return is quick; slow answers and timeouts return slowly."""
    probe: int = 0
    """How many calls to try above a number the provider is known to refuse beyond; 0 when none is known."""
    misses: int = 0
    """How often in a row the provider refused the attempt to go above that number."""
    accepted: int = 0
    """Most calls the provider held at once since the last cut, without those it refused later."""
    proved: bool = False
    """A call sent since the last cut was accepted."""
    most: int = 0
    calls: deque[_Ticket] = field(default_factory=deque)
    """Calls sent since the last cut whose number does not count as accepted yet, oldest first."""
    earlier: deque[_Ticket] = field(default_factory=deque)
    """The same calls of the round before; a slow refusal of one of them can still arrive."""
    supposed: tuple[int, int] | None = None
    """The number the last cut took for the provider's most, and the limit before that cut."""
    refusal_seconds: float = 0.0
    refused_share: float = 0.0
    """Share of the recent calls that the provider refused."""
    last_success: float = 0.0
    timeouts: deque[bool] = field(default_factory=lambda: deque(maxlen=_WINDOW))
    ratios: deque[float] = field(default_factory=lambda: deque(maxlen=_WINDOW))
    typical: dict[tuple[str, int], deque[float]] = field(default_factory=dict)
    responses: deque[float] = field(default_factory=lambda: deque(maxlen=_WINDOW))
    """Seconds of the latest answers."""
    finished: int = 0
    out_seconds: float = 0.0
    """Seconds of all calls together that they were out, up to ``out_at``."""
    out_at: float = 0.0
    load: deque[tuple[float, int, float]] = field(default_factory=deque)
    """Now and then the time, ``finished`` and ``out_seconds``."""
    flat_rate: float = 0.0
    """Finished calls a second at ``flat_limit`` where more calls no longer finished more; 0 while they do."""
    flat_limit: int = 0
    flat_at: float = 0.0
    trying: bool = False
    """The limit is above ``flat_limit`` to see whether more calls finish more by now."""

    def end_own(self, now: float) -> None:
        self.note_load(now)
        self.held -= 1
        self.own -= 1

    def set_others(self, others: dict[str, tuple[int, int]]) -> None:
        self.held, self.others = self.own + sum(held for held, _ in others.values()), others

    def share(self) -> int:
        """How many calls this process may plan for: an equal part, and what the others leave."""
        busy = 1 + sum(held + waiting > 0 for held, waiting in self.others.values())
        return max(1, -(-self.limit // busy), self.limit - (self.held - self.own))

    def is_others_turn(self) -> bool:
        """The free calls are for processes that wait and have less than an equal part; this one has its part."""
        if not self.others:
            return False
        part = -(-self.limit // (1 + sum(held + waiting > 0 for held, waiting in self.others.values())))
        lacking = sum(min(waiting, part - held) for held, waiting in self.others.values() if held < part)
        return self.own >= part and lacking > 0 and self.held + lacking >= self.limit

    def note_load(self, now: float) -> None:
        """Called before ``held`` changes."""
        self.out_seconds += self.held * max(0.0, now - self.out_at)
        self.out_at = now
        if not self.load or now - self.load[-1][0] >= _LOAD_SECONDS:
            self.load.append((now, self.finished, self.out_seconds))
            while now - self.load[0][0] > _GAIN_HISTORY_SECONDS:
                self.load.popleft()

    def _per_second(self, begin: float, end: float, column: int) -> float | None:
        """How much ``finished`` (1) or ``out_seconds`` (2) rose a second; None before the first note."""
        first = bisect_right(self.load, begin, key=lambda item: item[0]) - 1
        last = bisect_right(self.load, end, key=lambda item: item[0]) - 1
        if first < 0 or last <= first:
            return None
        return (self.load[last][column] - self.load[first][column]) / (self.load[last][0] - self.load[first][0])

    def _gain_window(self) -> tuple[float, float]:
        """How long to count answers for a rate, and how long after its start a call is answered."""
        response = median(self.responses)
        return max(_GAIN_WINDOW_SECONDS, 1.5 * response), response

    def gained_nothing(self, now: float) -> float:
        """The present rate if more calls than before did not bring more answers, otherwise 0.

        Answers are compared with the calls that were out one response time earlier: those are the calls answered.
        """
        if len(self.responses) < _WINDOW_MIN:
            return 0.0
        window, response = _GAIN_WINDOW_SECONDS, median(self.responses)
        rate = self._per_second(now - window, now, 1)
        out = self._per_second(now - window - response, now - response, 2)
        end = now - window
        while rate is not None and out is not None:
            rate_before = self._per_second(end - window, end, 1)
            out_before = self._per_second(end - window - response, end - response, 2)
            if rate_before is None or not out_before:
                return 0.0
            if (growth := out / out_before) >= _GAIN_STEP:
                expected = rate_before * window * growth
                # Counts vary by about their square root, so a small lack says nothing.
                if (rate < rate_before * (1 + _GAIN_SHARE * (growth - 1))
                        and expected - rate * window > _GAIN_DOUBT * sqrt(expected)):
                    return rate
            end -= window / 2
        return 0.0

    def more_brings_more(self, now: float) -> None:
        """Forget that more calls finished nothing more, and the older rates that would show it again."""
        window, response = self._gain_window()
        while self.load and now - self.load[0][0] > window + response:
            self.load.popleft()
        self.flat_rate, self.trying = 0.0, False

    def slowness(self) -> float:
        """How much longer recent answers took than earlier answers of the same kind and length."""
        return median(self.ratios) if len(self.ratios) >= _WINDOW_MIN else 1.0

    def careful(self) -> bool:
        """Too many calls were refused, whatever the reason: leave the quick return and the tries aside."""
        return self.refused_share > _REFUSED_SHARE

    def note_share(self, refused: bool) -> None:
        self.refused_share += (refused - self.refused_share) / max(_SHARE_CALLS, 10 * max(self.limit, self.aim))

    def note_sent(self, ticket: _Ticket, now: float) -> None:
        self.note_load(now)
        self.held += 1
        self.own += 1
        ticket.round, ticket.sent_at, ticket.running, ticket.accepted_before = self.round, now, self.held, self.accepted
        self.most = max(self.most, self.held)
        self.calls.append(ticket)

    def may_test(self) -> bool:
        """After a short overload one call shows whether it is over, even while older calls fill the lower limit."""
        return bool(self.aim and self.refused and not (self.probe or self.calls or self.proved))

    def note_refused(self, ticket: _Ticket, seconds: float) -> None:
        """The provider never held this call, so the calls sent after it ran beside one less than counted."""
        self.refusal_seconds = max(seconds, self.refusal_seconds * _FORGET)
        later = ticket not in self.calls and ticket not in self.earlier
        for call in (*self.earlier, *self.calls):
            if later:
                call.running -= 1
            later = later or call is ticket
        if ticket in self.calls:
            self.calls.remove(ticket)
        elif ticket.round == self.round:
            self.accepted = max(ticket.accepted_before, min(self.accepted, ticket.running - 1))
        else:
            self.accepted = max(min(1, self.accepted), self.accepted - 1)
            if (self.supposed and not self.careful() and ticket.round == self.round - 1
                    and ticket.running < self.supposed[0]):
                # Fewer calls than the provider had just held at once were refused too: a short overload.
                self.aim, self.probe, self.misses, self.refused = max(self.supposed[1], self.aim), 0, 0, True
                self.supposed = None

    def note_accepted(self, now: float, answered: _Ticket | None = None) -> int:
        """Count calls that are out for longer than a refusal takes, or that were answered."""
        quick = 2 * self.refusal_seconds
        if answered is not None:
            self.proved = True
            if now - answered.sent_at >= quick and answered in self.calls:
                self.accepted = max(self.accepted, answered.running)
        while self.calls and now - self.calls[0].sent_at >= max(_ACCEPTED_SECONDS, quick):
            self.accepted, self.proved, self.refusals = max(self.accepted, self.calls.popleft().running), True, 0
        return self.accepted

    def record(self, role: str, tokens: int, seconds: float) -> None:
        # Phases ask for very different answers; comparing across them reads a change of work as overload.
        history = self.typical.setdefault((role, int(log2(max(tokens, 64)))), deque(maxlen=_HISTORY))
        if len(history) >= _WINDOW_MIN:
            self.ratios.append(seconds / median(history))
        history.append(seconds)


@dataclass(slots=True, eq=False)
class _Ticket:
    lane: _Lane
    order: int
    granted: bool = False
    round: int = 0
    sent_at: float = 0.0
    running: int = 0
    """Calls of the lane that were out when this one was sent, itself included and later refusals taken out."""
    accepted_before: int = 0
    owner: str = ""
    """The process that sent it, where several share the lane."""
    number: int = 0
    """Counts the calls its process sent."""


# What a process keeps to itself, or what is written in another form.
_NOT_SHARED = frozenset({"provider", "model", "held", "own", "others", "typical", "calls", "earlier"})
_SHARED_FIELDS = tuple(item.name for item in fields(_Lane) if item.name not in _NOT_SHARED)
_TICKET_FIELDS = ("owner", "number", "round", "sent_at", "running", "accepted_before")


class _SharedLanes:
    """The lanes of several processes in one file. A lock file orders the changes; the state is replaced whole.

    A process that ends without a word is noticed, and its calls no longer count.
    """

    def __init__(self, folder: Path, clock: Callable[[], float]) -> None:
        folder.mkdir(parents=True, exist_ok=True)
        self.folder = folder
        self.owner = f"{os.getpid()}:{token_hex(4)}:{process_identity(os.getpid())}"
        self._file, self._lock_file = folder / "calls.json", folder / "calls.lock"
        self._clock = clock
        # The times in the file are of the clock that starts again with the machine.
        self._boot = (_read_text(Path("/proc/sys/kernel/random/boot_id")) or "").strip()
        self._seen = b""
        self._ends: dict[str, tuple[float, bool]] = {}

    @contextmanager
    def lock(self) -> Iterator[None]:
        import fcntl

        descriptor = os.open(self._lock_file, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            yield
        finally:
            # Closing alone keeps the lock while a child process that was just forked has the file open too.
            fcntl.flock(descriptor, fcntl.LOCK_UN)
            os.close(descriptor)

    def load(self, lanes: dict[tuple[str, str], _Lane], out: Mapping[int, _Ticket]) -> None:
        """Bring ``lanes`` up to date; ``out`` has this process's calls that are out, by their number."""
        now = self._clock()
        try:
            found = self._file.read_bytes()
        except FileNotFoundError:
            return
        if found != self._seen:
            state = json.loads(found)
            for entry in state["lanes"] if state["boot"] == self._boot else ():
                name = (entry["provider"], entry["model"])
                lane = lanes.get(name) or lanes.setdefault(name, _Lane(*name, 1))
                for item in _SHARED_FIELDS:
                    value = entry[item]
                    if isinstance(getattr(lane, item), deque):
                        value = deque(value, maxlen=getattr(lane, item).maxlen)
                    setattr(lane, item, value)
                for item in ("calls", "earlier"):
                    setattr(lane, item, deque(self._ticket(lane, values, out) for values in entry[item]))
                lane.set_others({owner: (held, waiting) for owner, (held, waiting) in entry["owners"].items()
                                 if owner != self.owner})
            self._seen = found
        for lane in lanes.values():
            if gone := {owner for owner in lane.others if self._has_ended(owner, now)}:
                lane.note_load(now)
                lane.set_others({owner: item for owner, item in lane.others.items() if owner not in gone})
                for calls in (lane.calls, lane.earlier):
                    for ticket in [item for item in calls if item.owner in gone]:
                        calls.remove(ticket)

    def _ticket(self, lane: _Lane, values: list[Any], out: Mapping[int, _Ticket]) -> _Ticket:
        entry = dict(zip(_TICKET_FIELDS, values, strict=True))
        ticket = out.get(entry["number"]) if entry["owner"] == self.owner else None
        ticket = ticket or _Ticket(lane, 0, granted=True)
        for name, value in entry.items():
            setattr(ticket, name, value)
        return ticket

    def _has_ended(self, owner: str, now: float) -> bool:
        checked = self._ends.get(owner)
        if checked is None or not (checked[1] or _is_recent(checked[0], now, _READING_SECONDS)):
            pid, _, identity = owner.split(":", 2)
            running = None
            with suppress(ProcessLookupError):
                running = process_identity(int(pid))
            checked = self._ends[owner] = now, running != identity
        return checked[1]

    def store(self, lanes: Mapping[tuple[str, str], _Lane], waiting: Mapping[int, int]) -> None:
        """``waiting`` has the number of this process's waiting calls by the ``id`` of their lane."""
        state = {"boot": self._boot, "lanes": [{
            "provider": lane.provider, "model": lane.model,
            **{name: list(value) if isinstance(value := getattr(lane, name), deque) else value
               for name in _SHARED_FIELDS},
            "owners": {**lane.others, self.owner: (lane.own, waiting.get(id(lane), 0))},
            **{name: [[getattr(ticket, item) for item in _TICKET_FIELDS] for ticket in getattr(lane, name)]
               for name in ("calls", "earlier")},
        } for lane in lanes.values()]}
        draft, content = self._file.with_suffix(".new"), json.dumps(state, separators=(",", ":")).encode("ascii")
        draft.write_bytes(content)
        os.replace(draft, self._file)
        self._seen = content


@dataclass(frozen=True, slots=True)
class _WorkerCost:
    """What a call that needs its own runtime takes, and how many runtimes are there without a call."""

    memory_bytes: int
    tasks: int
    idle: int

    def calls_that_fit(self, free: Room) -> int | None:
        """How many more calls the process limit has room for; ``None`` without such a limit."""
        return None if free.tasks is None else max(0, free.tasks) // self.tasks + self.idle


class Dispatcher:
    """Admits model calls and sizes the pools around them from one shared reading."""

    def __init__(self, settings: CapacitySettings | None = None, *, machine: Any | None = None,
                 clock: Callable[[], float] = time.monotonic, log: Callable[[Mapping[str, Any]], None] | None = None,
                 lookup_worker_bytes: Callable[[], int] | None = None, shared: Path | None = None) -> None:
        self.settings = settings or CapacitySettings()
        self._machine = machine or Machine(self.settings, clock=clock)
        self._clock = clock
        self._log = log or _write_event
        self._lookup_worker_bytes = lookup_worker_bytes
        self._cond = threading.Condition()
        self._lanes: dict[tuple[str, str], _Lane] = {}
        self._waiting: list[_Ticket] = []
        self._sent = 0
        self._out: dict[int, _Ticket] = {}
        self._shared_lanes: _SharedLanes | None = None
        self._admitted_at: float | None = None
        self._order = 0
        self._promises = _Promises(shared)
        self._pid = os.getpid()
        # Kept apart from the promises above: only the question whether one more package fits counts these.
        self._packages: set[PackagePlace] = set()
        self._package_promises = _Promises(shared, ".packages")
        self._packages_told_at: float | None = None
        self._answer_entities, self._answer_bytes = _ANSWER_START_ENTITIES, _ANSWER_START_BYTES
        self._memory_blocked = False
        self._memory_unknown = False
        self._tasks_blocked = False
        self._ceiling: int | None = None
        self._ceiling_at = 0.0
        self._extra = 0
        self._extra_at = clock()
        self._lookups_waiting_at: float | None = None
        self._sending = threading.local()
        self._requeued = 0
        self._peak_held = 0
        self._later: list[dict[str, Any]] = []

    # Limits for several processes together

    def share_calls(self, folder: Path) -> None:
        """Keep the call limits together with the other processes that name this folder.

        The first folder stays. Every process then sees all calls of a lane, whoever sent them, and grows, cuts
        and pauses the one limit; the memory of a retry that starts with fewer calls stays its own.
        """
        try:
            import fcntl  # noqa: F401
        except ImportError:
            return
        with self._cond:
            if self._shared_lanes is None:
                self._shared_lanes = _SharedLanes(folder, self._clock)
        with self._locked():
            pass

    @contextmanager
    def _locked(self, *, change: bool = True) -> Iterator[None]:
        """The lanes for this thread alone; shared ones are read first, and written afterwards on a ``change``."""
        with self._cond, ExitStack() as held:
            if (shared := self._shared_lanes) is not None:
                try:
                    if change:
                        held.enter_context(shared.lock())
                    shared.load(self._lanes, self._out)
                except (OSError, ValueError, KeyError, TypeError) as error:
                    self._stop_sharing_locked(error)
            try:
                yield
            finally:
                if change and (shared := self._shared_lanes) is not None:
                    try:
                        shared.store(self._lanes, self._waiting_locked())
                    except (OSError, ValueError) as error:
                        self._stop_sharing_locked(error)

    def _waiting_locked(self) -> dict[int, int]:
        """How many calls of each lane would start here if it had room."""
        room = None if self._ceiling is None else max(0, self._ceiling - self._own_locked())
        waiting = Counter(id(ticket.lane) for ticket in self._waiting)
        return {lane: number if room is None else min(number, room) for lane, number in waiting.items()}

    def _stop_sharing_locked(self, error: BaseException) -> None:
        """Without the file each process goes on with its part of the limit, so together they stay within it."""
        self._shared_lanes = None
        for lane in self._lanes.values():
            lane.limit = max(1, lane.limit // (1 + len(lane.others)))
            lane.aim = lane.flat_limit = 0
            lane.flat_rate = 0.0
            lane.note_load(self._clock())
            lane.set_others({})
        self._later.append({"kind": "model_calls", "reason": "limit_no_longer_shared",
                            "error_class": type(error).__name__})

    def _own_locked(self) -> int:
        return sum(lane.own for lane in self._lanes.values())

    # Model calls

    def send(self, send: Callable[..., Any], request: Any, timeout_seconds: float) -> Any:
        """Send one model call once there is room; a refused call queues again without failing.

        It may be the provider that refuses, or this machine that starts no more processes or threads. A call
        whose local process was killed is sent again too, with fewer beside it, but only a few times: the request
        itself may be what ends the process.

        Waiting happens before the transport starts, so it never uses up the call's own timeout. It is
        reported like the wait for a Copilot worker, so the caller's deadline moves by the same time.
        """
        from appsec_review.inference import _copilot_worker as worker
        from appsec_review.inference.errors import is_start_refusal, is_worker_death, process_limit_error
        from appsec_review.runtime import execution_safety as safety

        if getattr(self._sending, "active", False):
            return send(request, timeout_seconds=timeout_seconds)
        lane = self._lane(str(request.provider), str(request.model))
        entered = self._clock()
        with self._cond:
            self._order += 1
            order = self._order
        refused_at: float | None = None
        deaths = 0
        while True:
            ticket = self._acquire(lane, order, safety.check_running)
            started = self._clock()
            self._sending.active = True
            worker.reset_last_queue_delay_ms()
            result = failure = None
            try:
                result = send(request, timeout_seconds=timeout_seconds)
            except BaseException as error:
                failure = error
            self._sending.active = False
            elapsed = self._clock() - started
            in_worker_queue = (worker.last_queue_delay_ms() or 0) / 1000
            refused = failure is not None and _is_refusal(failure)
            starved = is_start_refusal(failure)
            died = is_worker_death(failure)
            self._settle(ticket, seconds=max(0.0, elapsed - in_worker_queue), error=failure, refused=refused,
                         starved=starved or died, tokens=getattr(result, "output_tokens", None),
                         role=str(getattr(request, "role", "")))
            _release_spare_daemons()
            now = self._clock()
            if refused or starved:
                refused_at = now if refused_at is None else refused_at
                if now - max(refused_at, lane.last_success) < _REFUSAL_PATIENCE_SECONDS:
                    failure = None
                    with self._cond:
                        self._requeued += 1
                    self._wait_while_paused(lane, safety.check_running, provider=refused)
                    continue
                if starved:
                    lasting = process_limit_error()
                    lasting.__cause__ = failure
                    failure = lasting
            if died and deaths < _WORKER_DEATH_RESENDS:
                deaths, failure = deaths + 1, None
                with self._cond:
                    self._requeued += 1
                self._wait_while_paused(lane, safety.check_running, provider=False)
                continue
            if (waited := int((started - entered) * 1000)) > 0:
                worker.add_queue_delay_ms(waited)
            if failure is not None:
                try:
                    raise failure
                finally:
                    failure = None
            return result

    def _wait_while_paused(self, lane: _Lane, check_running: Callable[[], None], *, provider: bool) -> None:
        with provider_refusing() if provider else nullcontext():
            while True:
                check_running()
                with self._locked(change=False):
                    pause = lane.paused_until - self._clock()
                    if pause <= 0:
                        return
                    self._cond.wait(timeout=min(_POLL_SECONDS, pause))

    def _lane(self, provider: str, model: str) -> _Lane:
        with self._locked():
            lane = self._lanes.get((provider, model))
            if lane is None:
                now = self._clock()
                lane = _Lane(provider, model, self.settings.start_model_calls, changed_at=now, last_success=now,
                             out_at=now)
                self._lanes[(provider, model)] = lane
            return lane

    def _acquire(self, lane: _Lane, order: int, check_running: Callable[[], None]) -> _Ticket:
        ticket = _Ticket(lane, order)
        with self._cond:
            self._waiting.append(ticket)
            self._waiting.sort(key=lambda item: item.order)
        try:
            again = False
            while True:
                check_running()
                self._admit(again=again)
                again = True
                with self._cond:
                    if ticket.granted:
                        return ticket
                    now = self._clock()
                    pause = lane.paused_until - now
                    poll = _POLL_SECONDS if self._shared_lanes is None else _SHARED_POLL_SECONDS
                    self._cond.wait(timeout=min(poll, pause) if pause > 0 else poll)
                    if ticket.granted:
                        return ticket
        except BaseException:
            with self._locked():
                if ticket.granted:
                    self._out.pop(ticket.number, None)
                    lane.end_own(self._clock())
                    if ticket in lane.calls:
                        lane.calls.remove(ticket)
                elif ticket in self._waiting:
                    self._waiting.remove(ticket)
                self._cond.notify_all()
            raise

    def _admit(self, *, again: bool = False) -> None:
        """Grant every waiting call there is room for, oldest first. ``again`` is a waiting call that looks again."""
        if again and self._shared_lanes is not None:
            with self._cond:
                if _is_recent(self._admitted_at, self._clock(), _SHARED_ADMIT_SECONDS):
                    return
        copilot_bytes = self._machine.copilot_worker_bytes()
        copilot_tasks = _copilot_worker_tasks(self._machine)
        usable_daemons = _usable_daemons()
        reduced = _reduced_call_ceiling(self.settings.start_model_calls)
        events: list[dict[str, Any]] = []
        with self._locked():
            now = self._admitted_at = self._clock()
            room = self._read_locked(now)
            free = self._free_locked(room, now)
            self._ceiling_locked(reduced, now)
            for lane in self._lanes.values():
                lane.note_load(now)
            if (room.memory_bytes is None) != self._memory_unknown:
                self._memory_unknown = room.memory_bytes is None
                total = sum(item.held for item in self._lanes.values())
                events.append(self._event_locked(
                    "memory", "cannot_be_measured_so_nothing_grows" if self._memory_unknown else "measured_again",
                    total, total, free))
            blocked_by_memory = blocked_by_tasks = False
            granted = False
            full: set[int] = set()
            for ticket in tuple(self._waiting):
                lane = ticket.lane
                if now < lane.paused_until or id(lane) in full:
                    continue
                if lane.is_others_turn():
                    full.add(id(lane))
                    continue
                worker = _WorkerCost(copilot_bytes, copilot_tasks,
                                     max(0, usable_daemons - self._copilot_held_locked()))
                if lane.held >= lane.limit and not lane.may_test():
                    if worker.calls_that_fit(free) == 0:
                        blocked_by_tasks = True
                        full.add(id(lane))
                        continue
                    if not self._grow_locked(lane, free, worker, now, events):
                        full.add(id(lane))
                        continue
                total = sum(item.held for item in self._lanes.values())
                if self._ceiling is not None and self._own_locked() >= self._ceiling:
                    if worker.calls_that_fit(free) == 0:
                        blocked_by_tasks = True
                        break
                    if not self._grow_ceiling_locked(lane, free, worker, now, events):
                        break
                cost = tasks = 0
                if _is_copilot(lane.provider):
                    cost, tasks = (copilot_bytes, copilot_tasks) if not worker.idle else (0, 0)
                elif lane.provider == "claude-cli":
                    cost, tasks = _COPILOT_WORKER_START_BYTES, _COPILOT_WORKER_START_TASKS
                if total and free.memory_bytes is not None and free.memory_bytes < max(cost, 1):
                    blocked_by_memory = True
                    break
                if total and free.tasks is not None and free.tasks < max(tasks, 1):
                    blocked_by_tasks = True
                    break
                self._waiting.remove(ticket)
                ticket.granted = True
                self._sent += 1
                ticket.number, self._out[self._sent] = self._sent, ticket
                if self._shared_lanes is not None:
                    ticket.owner = self._shared_lanes.owner
                lane.note_sent(ticket, now)
                self._peak_held = max(self._peak_held, total + 1)
                granted = True
                if cost:
                    self._promises.add(now, cost, 0.0, tasks=tasks)
                    free = self._free_locked(room, now)
            if blocked_by_memory != self._memory_blocked and (blocked_by_memory or granted):
                self._memory_blocked = blocked_by_memory
                total = sum(item.held for item in self._lanes.values())
                events.append(self._event_locked(
                    "model_calls", "memory_low_new_calls_wait" if blocked_by_memory else "memory_ok",
                    total, total, free, worker_mb=copilot_bytes // MIB))
            # Every call that ends makes a little room, so "enough" is more than one worker's.
            enough = free.tasks is None or free.tasks >= 2 * copilot_tasks
            if blocked_by_tasks != self._tasks_blocked and (blocked_by_tasks or enough):
                self._tasks_blocked = blocked_by_tasks
                total = sum(item.held for item in self._lanes.values())
                events.append(self._event_locked(
                    "model_calls", "process_limit_new_calls_wait" if blocked_by_tasks else "process_limit_ok",
                    total, total, free, worker_tasks=copilot_tasks))
            if granted:
                self._cond.notify_all()
        self._emit(events)
        if blocked_by_memory:
            _release_spare_daemons()

    def _copilot_held_locked(self) -> int:
        return sum(lane.own for lane in self._lanes.values() if _is_copilot(lane.provider))

    def _read_locked(self, now: float) -> Room:
        """A reading that has everything the current promises no longer count."""
        if self._promises.refresh(now):
            self._machine.forget()
        return self._machine.read()

    def _free_locked(self, room: Room, now: float) -> Room:
        """The reading less what was started since and is not yet visible in it."""
        memory, processors, tasks = self._promises.total(now)
        return Room(None if room.memory_bytes is None else room.memory_bytes - memory,
                    None if room.processors is None else room.processors - processors,
                    None if room.tasks is None else room.tasks - tasks)

    def free_room(self, *, sample_processors: bool = False) -> Room:
        """What a pool that is not sized here may still use; see ``runtime/host_sizing.py``.

        ``sample_processors`` may wait for up to a second, without holding up other callers.
        """
        if sample_processors:
            self._machine.sample()
        with self._cond:
            now = self._clock()
            return self._free_locked(self._read_locked(now), now)

    def promise(self, memory: int, processors: float, owner: object = None) -> None:
        """Count a start of such a pool, so model calls and lookups do not use the same room."""
        with self._cond:
            self._promises.add(self._clock(), memory, processors, owner)

    def release(self, owner: object) -> None:
        """End the promises of a pool whose workers are gone; a second call does nothing."""
        if os.getpid() != self._pid:
            return  # A forked child has a copy of the pool; the workers belong to the parent.
        with self._cond:
            self._promises.release(owner)

    def _ceiling_locked(self, reduced: int | None, now: float) -> None:
        """After a fault the retry starts with fewer calls over all models, then grows back."""
        if reduced is None:
            self._ceiling = None
        elif self._ceiling is None:
            self._ceiling, self._ceiling_at = max(1, reduced), now

    def _grow_ceiling_locked(self, lane: _Lane, free: Room, worker: _WorkerCost, now: float,
                             events: list[dict[str, Any]]) -> bool:
        assert self._ceiling is not None
        if now - self._ceiling_at < _GROW_AFTER_CUT_SECONDS or not self._healthy(lane, free, worker):
            return False
        before, self._ceiling_at = self._ceiling, now
        self._ceiling += max(1, before // _GROWTH_SHARE)
        reason = "healthy_after_memory_retry" if _memory_retry() else "healthy_after_retry"
        events.append(self._event_locked("model_calls", reason, before, self._ceiling, free))
        return True

    @staticmethod
    def _healthy(lane: _Lane, free: Room, worker: _WorkerCost) -> bool:
        return (lane.slowness() <= _SLOW_HOLD and worker.calls_that_fit(free) != 0
                and free.memory_bytes is not None and free.memory_bytes >= worker.memory_bytes
                and (free.processors is None or free.processors >= 1.0))

    def _grow_locked(self, lane: _Lane, free: Room, worker: _WorkerCost, now: float,
                     events: list[dict[str, Any]]) -> bool:
        """A full lane gets more calls while memory, processors and response time are all healthy.

        After a refusal it returns quickly to the limit that worked. Above a number the provider refused it
        tries one more call after a full round of answers, then twice as many each time. Every refused try
        doubles the answers it waits for. Where more calls no longer finish more a minute it stops as well.
        """
        before, accepted = lane.limit, lane.note_accepted(now)
        # Where refusals take long, the next step waits until the last one could have been refused.
        interval = max(_GROW_SECONDS, lane.refusal_seconds)
        step, ready = max(1, before // _GROWTH_SHARE), lane.finished_since_change > 0
        probing = not lane.aim and lane.probe > 0 and not lane.careful()
        if lane.careful():
            interval = max(_GROW_AFTER_CUT_SECONDS, lane.refusal_seconds)
        elif lane.aim and lane.refused:
            step, ready = min(max(1, before // _RETURN_SHARE), lane.aim - before), lane.proved
            if not lane.probe:
                interval = _GROW_SECONDS
        elif lane.aim:
            interval = _GROW_AFTER_CUT_SECONDS
        elif probing:
            answers = max(before, _PROBE_ANSWERS) * 2 ** lane.misses
            ready = accepted >= before and (lane.finished_since_change >= answers
                                            or now - lane.changed_at >= _PROBE_SECONDS)
            step = min(step, lane.probe)
        elif not lane.probe and lane.responses:
            interval = max(interval, median(lane.responses) / _GAIN_STEPS)
        if (now < lane.hold_until or now - lane.changed_at < interval or not ready
                or not self._healthy(lane, free, worker)):
            return False
        reason = "healthy_and_full"
        if not lane.aim and not lane.probe:
            if (verdict := self._plain_step_locked(lane, step, now, free, events)) is None:
                return False
            step, reason = verdict
        fitting = worker.calls_that_fit(free)
        lane.limit += step if fitting is None else min(step, fitting)
        lane.changed_at, lane.finished_since_change = now, 0
        if probing:
            # A second attempt in a row means that the provider took the first.
            lane.misses = lane.misses if lane.probe == 1 else 0
            lane.probe = lane.probe * 2 if lane.probe <= step else 0
        if lane.limit >= lane.aim:
            lane.aim = 0
        events.append(self._event_locked("model_calls", reason, before, lane.limit, free, lane=lane))
        return True

    def _plain_step_locked(self, lane: _Lane, step: int, now: float, free: Room,
                           events: list[dict[str, Any]]) -> tuple[int, str] | None:
        """The next step and its reason, or None while more calls would not finish more a minute."""
        def stop(rate: float) -> None:
            before, lane.limit = lane.limit, lane.flat_limit
            lane.flat_rate, lane.flat_at, lane.trying = rate, now, False
            lane.changed_at, lane.finished_since_change = now, 0
            events.append(self._event_locked("model_calls", "finished_calls_no_longer_grow", before, lane.limit, free,
                                             lane=lane, calls_per_minute=round(rate * 60, 1)))

        if not lane.flat_rate:
            if rate := lane.gained_nothing(now):
                lane.flat_limit = lane.limit
                stop(rate)
                return None
            return step, "healthy_and_full"
        window, response = lane._gain_window()
        count = 3 * window
        since = lane.changed_at if lane.trying else lane.flat_at
        if now - since < count + response:
            return None
        rate = lane._per_second(now - count, now, 1) or 0.0
        if rate >= lane.flat_rate * (1 + (_GAIN_STEP - 1) / (2 if lane.trying else 1)):
            lane.more_brings_more(now)
            return step, "finished_calls_grow_again"
        if lane.trying:
            stop(lane.flat_rate)
            return None
        if now - lane.flat_at < _PROBE_SECONDS:
            return None
        lane.flat_rate, lane.trying = rate or lane.flat_rate, True
        return max(1, int(lane.limit * (_GAIN_STEP - 1))), "trying_whether_more_calls_finish_more"

    def _cut_locked(self, lane: _Lane, reason: str, now: float, floor: int, *, refused: _Ticket | None = None,
                    **details: Any) -> dict[str, Any]:
        before, lane.refused, supposed = lane.limit, refused is not None, None
        if refused is None or lane.careful():
            # The calls that ran were too many, however many more the limit would have allowed.
            ran = min(before, max(lane.held, lane.most) if refused is None else lane.held)
            limit, lane.aim = max(floor, int(ran * _CUT)), max(ran, 0 if refused else lane.aim)
            lane.hold_until = now + _HOLD_AFTER_CUT_SECONDS
            if refused:
                lane.refused, lane.probe, lane.misses = False, 0, 0
        elif 0 < lane.accepted < refused.running:
            # Fewer calls were just accepted, so this looks like the most the provider takes at once.
            limit = refused.running - 1
            lane.aim = (max(refused.running, lane.aim) + limit) // 2
            lane.probe, lane.misses = 1, lane.misses + 1 if lane.probe else 0
            supposed = limit, before
        else:
            # A number of calls that worked is refused: a short overload. Every refusal in a row cuts deeper,
            # but always from the limit that worked, so overloads far apart do not add up.
            lane.aim, lane.probe, lane.misses = max(before, lane.aim), 0, 0
            limit = int(lane.aim * _CUT ** lane.refusals)
        lane.limit = max(1, min(before, limit))
        if lane.limit >= lane.aim:
            lane.aim = 0
        lane.round += 1
        lane.changed_at, lane.finished_since_change, lane.accepted, lane.proved, lane.most = now, 0, 0, False, 0
        lane.earlier, lane.calls, lane.supposed = lane.calls, deque(), supposed
        lane.ratios.clear()
        lane.flat_rate, lane.trying = 0.0, False
        return self._event_locked("model_calls", reason, before, lane.limit, self._free_locked(Room(), now),
                                  lane=lane, **details)

    def _settle(self, ticket: _Ticket, *, seconds: float, tokens: int | None = None, role: str = "",
                error: BaseException | None = None, refused: bool = False, starved: bool = False) -> None:
        from appsec_review.inference.errors import ModelTimeout, is_worker_death

        lane = ticket.lane
        events: list[dict[str, Any] | None] = []
        slow_floor = max(1, self.settings.start_model_calls // 4)
        with self._locked():
            now = self._clock()
            lane.note_load(now)
            if refused or error is None:
                lane.note_share(refused)
            if refused:
                lane.note_refused(ticket, seconds)
            if refused and ticket.round == lane.round:
                lane.note_accepted(now)
                pause = min(_PAUSE_MAX_SECONDS, 2.0 * 2 ** min(lane.refusals, 10))
                lane.refusals += 1
                lane.paused_until = now + pause
                events.append(self._cut_locked(lane, "provider_refused", now, 1, refused=ticket, pause_seconds=pause,
                                               code=str(getattr(error, "code", ""))))
            elif starved:
                # The call never ran, or its process did not live. How many the machine really has room for shows
                # only in a new reading.
                for calls in (lane.calls, lane.earlier):
                    if ticket in calls:
                        calls.remove(ticket)
                self._machine.forget()
                lane.paused_until = max(lane.paused_until, now + _SHORTAGE_PAUSE_SECONDS)
                if ticket.round == lane.round:
                    reason = "model_process_ended" if is_worker_death(error) else "process_limit_reached"
                    events.append(self._cut_locked(lane, reason, now, 1,
                                                   pause_seconds=_SHORTAGE_PAUSE_SECONDS))
            elif error is None:
                lane.last_success = now
                lane.finished += 1
                lane.finished_since_change += 1
                if seconds > 0:
                    lane.responses.append(seconds)
                if ticket.round == lane.round:
                    lane.refusals = 0
                    lane.note_accepted(now, ticket)
                    lane.timeouts.append(False)
                    if seconds > 0 and type(tokens) is int:
                        lane.record(role, tokens, seconds)
                    if (slowness := lane.slowness()) > _SLOW_CUT and lane.limit > slow_floor:
                        events.append(self._cut_locked(lane, "responses_slower", now, slow_floor,
                                                       slowness=round(slowness, 2)))
            elif isinstance(error, ModelTimeout) and ticket.round == lane.round:
                lane.timeouts.append(True)
                if sum(lane.timeouts) >= 2:
                    lane.timeouts.clear()
                    if lane.limit > slow_floor:
                        events.append(self._cut_locked(lane, "calls_timed_out", now, slow_floor))
            lane.end_own(now)
            self._out.pop(ticket.number, None)
            self._cond.notify_all()
        self._emit([item for item in events if item is not None])
        self._admit()

    # Pools around the calls

    def slots(self, live: int, waiting: int) -> int:
        """Threads for work that mostly waits for a model: the call limit plus what keeps it busy."""
        reduced = _reduced_call_ceiling(self.settings.start_model_calls)
        events: list[dict[str, Any]] = []
        with self._locked(change=False):
            now = self._clock()
            # A lane with open packages asks this at least once a second, so their promise never runs out.
            self._tell_packages_locked(now)
            room = self._read_locked(now)
            free = self._free_locked(room, now)
            self._ceiling_locked(reduced, now)
            base = max((lane.share() for lane in self._lanes.values() if lane.own or self._waits_locked(lane)),
                       default=max((lane.share() for lane in self._lanes.values()),
                                   default=self.settings.start_model_calls))
            if self._ceiling is not None and self._ceiling < base:
                self._extra = 0
                # One thread more than calls, so a waiting call can show that the ceiling is too low.
                return self._ceiling + 1
            before = base + self._extra
            tasks_low = free.tasks is not None and free.tasks < _THREAD_TASKS
            low = tasks_low or (free.memory_bytes is not None and free.memory_bytes < _THREAD_BYTES)
            step = max(1, base // _GROWTH_SHARE)
            if now - self._extra_at >= _GROW_SECONDS:
                reason = ""
                if self._extra and (low or self._waiting):
                    self._extra = max(0, self._extra - step)
                    reason = ("process_limit_low" if tasks_low else "memory_low" if low
                              else "calls_wait_for_the_provider")
                elif (waiting and live >= before and not low and not self._waiting
                        and not self._lookups_wait_locked(now)
                        and (free.processors is None or free.processors >= 1.0)
                        and free.memory_bytes is not None):
                    self._extra += step
                    reason = "work_waits_and_calls_have_room"
                if reason:
                    self._extra_at = now
                    events.append(self._event_locked("threads", reason, before, base + self._extra, free,
                                                     live=live, waiting=waiting))
            allowed = max(1, base + self._extra)
            if low:
                allowed = max(1, min(allowed, live - 1))
        self._emit(events)
        return allowed

    def _waits_locked(self, lane: _Lane) -> bool:
        return any(ticket.lane is lane for ticket in self._waiting)

    def _lookups_wait_locked(self, now: float) -> bool:
        return self._lookups_waiting_at is not None and now - self._lookups_waiting_at < _GROW_SECONDS

    def lookup_workers(self, live: int, waiting: int) -> int:
        """Lookup worker processes: more while queued lookups, memory and processors allow it."""
        size = self._lookup_bytes()
        with self._cond:
            now = self._clock()
            if waiting:
                self._lookups_waiting_at = now
            free = self._free_locked(self._read_locked(now), now)
            if (free.memory_bytes is not None and free.memory_bytes < 0) or (free.tasks is not None and free.tasks < 0):
                return max(1, live - 1)
            if not waiting:
                return max(1, live)
            unmeasured = max(0, _UNMEASURED_LOOKUP_WORKERS - live)
            by_memory = free.memory_bytes // size if free.memory_bytes is not None else unmeasured
            by_processor = unmeasured
            if free.processors is not None:
                by_processor = max(1, int(free.processors) // 2) if free.processors >= 1.0 else 0
            by_tasks = waiting if free.tasks is None else free.tasks // _LOOKUP_WORKER_TASKS
            more = max(0, min(waiting, by_memory, by_processor, by_tasks))
            if live + more <= 1:
                return 1
            if more:
                self._promises.add(now, more * size, float(more), tasks=more * _LOOKUP_WORKER_TASKS)
            return live + more

    def _lookup_bytes(self) -> int:
        if self._lookup_worker_bytes is not None:
            with suppress(Exception):
                measured = int(self._lookup_worker_bytes())
                if measured > 0:
                    return measured
        return _LOOKUP_WORKER_START_BYTES

    def copy_workers(self, live: int, waiting: int, size: int) -> int:
        """Threads that may copy or check build workspaces, each holding at most ``size`` bytes.

        They get half of the processors that are free without them. ``live`` of them already show in the reading, so
        their share is added back. No promise is recorded: it cannot be taken back, and many short copies in a row
        would add up and hold back model calls and lookups.
        """
        with self._cond:
            now = self._clock()
            free = self._free_locked(self._read_locked(now), now)
        if (free.memory_bytes is not None and free.memory_bytes < 0) or (free.tasks is not None and free.tasks < 0):
            return max(1, live - 1)
        by_memory = by_processor = _UNMEASURED_LOOKUP_WORKERS
        if free.memory_bytes is not None:
            by_memory = live + free.memory_bytes // size
        if free.processors is not None:
            by_processor = int(live + free.processors) // 2
        by_tasks = live + (waiting if free.tasks is None else free.tasks)
        return max(1, min(live + waiting, by_memory, by_processor, by_tasks))

    def daemons(self) -> int:
        """Copilot daemons to keep: one per call that may run, idle ones only while memory allows."""
        with self._locked(change=False):
            now = self._clock()
            held = self._copilot_held_locked()
            free = self._free_locked(self._read_locked(now), now)
            if (free.memory_bytes is not None and free.memory_bytes < 0) or (free.tasks is not None and free.tasks < 0):
                return max(1, held)
            wanted = sum(lane.share() for lane in self._lanes.values() if _is_copilot(lane.provider))
            wanted = wanted or self.settings.start_model_calls
            if self._ceiling is not None:
                wanted = min(wanted, self._ceiling)
            return max(1, held, wanted)

    # Review packages

    def _package_bytes_locked(self, package: PackagePlace, now: float) -> int:
        """What a package may still need that no reading shows yet, at the present cost of an answer."""
        answer = package.entities * self._answer_bytes * 5 // (self._answer_entities * 4)
        # A finished view counts a little longer, until a reading surely includes it.
        building = package.built_at is None or _is_recent(package.built_at, now, _PROMISE_SECONDS)
        return answer + package.document_bytes * (_PACKAGE_WORK_SHARE + _PACKAGE_VIEW_SHARE * building)

    def _promised_to_packages_locked(self, now: float) -> int:
        return (sum(self._package_bytes_locked(package, now) for package in self._packages)
                + self._package_promises.others(now))

    def _tell_packages_locked(self, now: float, *, changed: bool = False) -> None:
        """Keep the promise to this process's open packages alive for the other processes."""
        if changed or (self._packages and not _is_recent(self._packages_told_at, now, _READING_SECONDS)):
            self._packages_told_at = now
            self._package_promises.replace(
                now, sum(self._package_bytes_locked(package, now) for package in self._packages))

    # Reporting

    def snapshot(self) -> dict[str, Any]:
        """Current limits and totals for a stage's metrics."""
        with self._locked(change=False):
            return {
                "model_calls": [{"provider": lane.provider, "model": lane.model, "limit": lane.limit,
                                 "held": lane.held} for _, lane in sorted(self._lanes.items())],
                "waiting_calls": len(self._waiting), "peak_calls": self._peak_held,
                "requeued_calls": self._requeued, "extra_threads": self._extra,
                "calls_after_memory_retry": self._ceiling,
            }

    def _event_locked(self, kind: str, reason: str, before: int, after: int, free: Room, *,
                      lane: _Lane | None = None, **details: Any) -> dict[str, Any]:
        return {
            "kind": kind, "reason": reason, "before": before, "after": after,
            **({"provider": lane.provider, "model": lane.model, "held": lane.held} if lane else {}),
            "waiting_calls": len(self._waiting),
            **({"free_memory_mb": free.memory_bytes // MIB} if free.memory_bytes is not None else {}),
            **({"free_processors": round(free.processors, 1)} if free.processors is not None else {}),
            **({"free_tasks": free.tasks} if free.tasks is not None else {}),
            **details,
        }

    def _emit(self, events: list[dict[str, Any]]) -> None:
        # Outside the lock: the pipeline log waits for other processes.
        while self._later:
            with suppress(IndexError):
                events.append(self._later.pop())
        for event in events:
            with suppress(Exception):
                self._log(event)


@dataclass(slots=True, eq=False)
class PackagePlace:
    """One review package as the memory it may need, from the question whether it fits until its release."""

    room: PackageRoom
    entities: int
    document_bytes: int
    built_at: float | None = None

    def built(self) -> None:
        """Its view exists or never will: a reading shows that part from now on."""
        with self.room.dispatcher._cond:
            if self.built_at is None:
                self.built_at = self.room.dispatcher._clock()

    def release(self) -> None:
        """Nothing of it can come any more. Asking again changes nothing."""
        self.room.leave(self)

    def measure(self, answers: Mapping[str, Any]) -> None:
        """Learn from one follow-up answer what each of its entities costs while it is held."""
        with suppress(Exception):
            held = _held_bytes(answers)
            with self.room.dispatcher._cond:
                self.room.dispatcher._answer_entities += len(answers)
                self.room.dispatcher._answer_bytes += held


class PackageRoom:
    """Says for one lane whether there is memory for its next package. One package may always be open.

    It only holds back a package that isn't open yet. What the open ones may still need is counted here and
    nowhere else, so their own calls, threads and lookups never wait because of it.
    """

    def __init__(self, dispatcher: Dispatcher, lane: str) -> None:
        self.dispatcher = dispatcher
        self.lane = lane
        self._open: set[PackagePlace] = set()
        self._most = 0
        self._held_since: float | None = None
        self._held_times = 0
        self._held_seconds = 0.0

    def place(self, entities: int, document_bytes: int) -> PackagePlace:
        return PackagePlace(self, entities, document_bytes)

    def fits(self, package: PackagePlace) -> bool:
        """Whether the package may be opened now. Asked again at least every second until it may."""
        from appsec_review.runtime import execution_safety as safety

        current = self.dispatcher
        events: list[dict[str, Any]] = []
        with current._cond:
            now = current._clock()
            free = current._free_locked(current._read_locked(now), now)
            promised = current._promised_to_packages_locked(now)
            expected = current._package_bytes_locked(package, now)
            enough = free.memory_bytes is None or free.memory_bytes - promised >= expected
            fits = enough or not self._open
            if fits and self._held_since is not None:
                events.append(self._go_on_locked("memory_ok" if enough else "one_package_always_open",
                                                 package, free, now))
            elif not fits and self._held_since is None:
                self._held_since = now
                self._held_times += 1
                events.append(self._event_locked("memory_low_next_package_waits", len(self._open), free,
                                                 **self._amounts_locked(package, now)))
        current._emit(events)
        if not fits:
            safety.check_running()
        return fits

    def open(self, package: PackagePlace) -> None:
        """Count the package as open until it is released."""
        current = self.dispatcher
        events: list[dict[str, Any]] = []
        with current._cond:
            now = current._clock()
            if self._held_since is not None:
                # Opened without asking: nothing else was left to do, or the lane only clears what is left.
                events.append(self._go_on_locked("hold_ended" if self._open else "one_package_always_open",
                                                 package, current._free_locked(current._read_locked(now), now), now))
            self._open.add(package)
            self._most = max(self._most, len(self._open))
            current._packages.add(package)
            current._tell_packages_locked(now, changed=True)
        current._emit(events)

    def leave(self, package: PackagePlace) -> None:
        with self.dispatcher._cond:
            if package in self._open:
                self._open.remove(package)
                self.dispatcher._packages.remove(package)
                self.dispatcher._tell_packages_locked(self.dispatcher._clock(), changed=True)

    def close(self) -> None:
        """The lane has ended: take back every promise and log how often and how long it was held back."""
        current = self.dispatcher
        with current._cond:
            now = current._clock()
            self._stop_waiting_locked(now)
            left = len(self._open)
            current._packages -= self._open
            self._open.clear()
            current._tell_packages_locked(now, changed=True)
            event = self._event_locked(
                "lane_ended", 0, current._free_locked(current._read_locked(now), now), before=left,
                most_open_packages=self._most,
                answer_kb_per_entity=round(current._answer_bytes / current._answer_entities / 1024, 1))
        current._emit([event])

    def _stop_waiting_locked(self, now: float) -> float:
        waited = max(0.0, now - self._held_since) if self._held_since is not None else 0.0
        self._held_since = None
        self._held_seconds += waited
        return waited

    def _go_on_locked(self, reason: str, package: PackagePlace, free: Room, now: float) -> dict[str, Any]:
        waited = self._stop_waiting_locked(now)
        return self._event_locked(reason, len(self._open) + 1, free, held_seconds=round(waited, 1),
                                  **self._amounts_locked(package, now))

    def _amounts_locked(self, package: PackagePlace, now: float) -> dict[str, float]:
        current = self.dispatcher
        return {"expected_mb": round(current._package_bytes_locked(package, now) / MIB, 1),
                "promised_mb": round(current._promised_to_packages_locked(now) / MIB, 1)}

    def _event_locked(self, reason: str, after: int, free: Room, *, before: int | None = None,
                      **details: Any) -> dict[str, Any]:
        return self.dispatcher._event_locked(
            "packages", reason, len(self._open) if before is None else before, after, free, review_lane=self.lane,
            **details, held_times_total=self._held_times, held_seconds_total=round(self._held_seconds, 1))


def _held_bytes(answers: Mapping[str, Any]) -> int:
    """Memory that only these answers hold, from two samples of them.

    Answers of one batch share equal parts. The first sample pays for the shared parts; the second shows what each
    further answer adds.
    """
    values = list(answers.values())
    seen: set[int] = set()
    if len(values) <= 2 * _ANSWER_SAMPLE:
        return _sizes(values, seen)
    step = len(values) / _ANSWER_SAMPLE
    first, second = ([values[int(number * step + offset)] for number in range(_ANSWER_SAMPLE)]
                     for offset in (0, step / 2))
    shared = _sizes(first, seen)
    return shared + _sizes(second, seen) * (len(values) - _ANSWER_SAMPLE) // _ANSWER_SAMPLE


def _sizes(values: list[Any], seen: set[int]) -> int:
    """Bytes of these JSON-like values and all they contain, without what ``seen`` already counted."""
    total, pending = 0, list(values)
    while pending:
        value = pending.pop()
        if id(value) in seen:
            continue
        seen.add(id(value))
        total += sys.getsizeof(value)
        if isinstance(value, Mapping):
            pending.extend(value)
            pending.extend(value.values())
        elif isinstance(value, (list, tuple, set, frozenset)):
            pending.extend(value)
    return total


def _write_event(details: Mapping[str, Any], event: str = EVENT) -> None:
    from appsec_review.observability.events import PipelineLog
    from appsec_review.storage.shared import current

    owner = current()
    if owner is None:
        return
    PipelineLog(owner.run_root).write(
        event, run_id=str(owner.actor.get("run_id", "-")), job_id=str(owner.actor.get("job_id", "-")),
        attempt_id=str(owner.actor.get("attempt_id", "-")), details=dict(details))


def _is_copilot(provider: str) -> bool:
    return provider.startswith("copilot")


def _copilot_worker_tasks(machine: Any) -> int:
    measure = getattr(machine, "copilot_worker_tasks", None)
    return max(1, int(measure())) if measure is not None else _COPILOT_WORKER_START_TASKS


def _usable_daemons() -> int:
    """Daemons with a call or ready for one; an idle one past its time is closed, and its call starts another."""
    module = sys.modules.get("appsec_review.inference._copilot_worker")
    if module is None:
        return 0
    try:
        return int(module.copilot_worker_pool_stats().get("usable", 0))
    except Exception:
        return 0


def _release_spare_daemons() -> None:
    """Close idle daemons above the wanted number or past their time.

    While memory is short no new call starts that would do it.
    """
    module = sys.modules.get("appsec_review.inference._copilot_worker")
    if module is not None:
        with suppress(Exception):
            module.release_spare_copilot_workers()
            module.reap_idle_copilot_workers(suppress_errors=True)


def _lookup_worker_bytes() -> int:
    """Private memory of the largest lookup worker of this process, 0 until one has reported."""
    module = sys.modules.get("appsec_review.retrieval.workers")
    return int(module.worker_private_bytes() or 0) if module is not None else 0


def _memory_retry() -> bool:
    from appsec_review.runtime.oom_guard import is_memory_retry

    return is_memory_retry()


def _reduced_call_ceiling(start: int) -> int | None:
    """The number of calls a retry starts with: few after a memory fault, half after another; else ``None``."""
    from appsec_review.runtime.oom_guard import is_reduced_concurrency_enabled

    if not is_reduced_concurrency_enabled():
        return None
    if not _memory_retry():
        return max(1, start // 2)
    module = sys.modules.get("appsec_review.inference._copilot_worker")
    if module is None:
        return _REDUCED_SLOTS
    return int(module.reduced_daemon_cap())


_DISPATCHER: Dispatcher | None = None
_OPTIONS: dict[str, Any] = {}
_USERS = 0
_SWITCH = threading.Lock()


@contextmanager
def active(settings: CapacitySettings | None, **options: Any) -> Iterator[Dispatcher | None]:
    """Use the dispatcher in this process while a job runs; nested and parallel users share one."""
    global _DISPATCHER, _OPTIONS, _USERS
    if settings is None:
        yield _DISPATCHER
        return
    with _SWITCH:
        if _DISPATCHER is None:
            _OPTIONS = {"shared": _shared_folder(), "lookup_worker_bytes": _lookup_worker_bytes, **options}
            _DISPATCHER = Dispatcher(settings, **_OPTIONS)
        current = _DISPATCHER
        _USERS += 1
    try:
        yield current
    finally:
        with _SWITCH:
            _USERS -= 1
            if not _USERS:
                _DISPATCHER, _OPTIONS = None, {}


def dispatcher() -> Dispatcher | None:
    return _DISPATCHER


def share_calls(folder: Path) -> None:
    """Keep this process's call limits together with the processes that name the same folder."""
    current = _DISPATCHER
    if current is not None:
        current.share_calls(folder)


class _CopyPlaces:
    """The threads of all workspace copies and checks of this process, given out in the order they are asked for."""

    def __init__(self) -> None:
        self._changed = threading.Condition()
        self._queue: deque[object] = deque()
        self._live = 0

    @contextmanager
    def take(self, wanted: int, size: int) -> Iterator[int]:
        ticket, threads = object(), 0
        with self._changed:
            self._queue.append(ticket)
            try:
                while not (threads := self._free_locked(ticket, wanted, size)):
                    self._changed.wait(_POLL_SECONDS)
                self._live += threads
            finally:
                self._queue.remove(ticket)
                self._changed.notify_all()
        try:
            yield threads
        finally:
            with self._changed:
                self._live -= threads
                self._changed.notify_all()

    def _free_locked(self, ticket: object, wanted: int, size: int) -> int:
        if self._queue[0] is not ticket:
            return 0
        return min(wanted, max(0 if self._live else 1, copy_slots(self._live, wanted, size) - self._live))


_COPY_PLACES = _CopyPlaces()


def _after_fork() -> None:
    # The parent's other threads may have held these locks, and its calls are not this process's.
    global _DISPATCHER, _SWITCH, _IDLE_LOCK, _idle, _COPY_PLACES
    _SWITCH, _IDLE_LOCK, _idle = threading.Lock(), threading.Lock(), 0
    _COPY_PLACES = _CopyPlaces()
    if _DISPATCHER is not None:
        _DISPATCHER = Dispatcher(_DISPATCHER.settings, **_OPTIONS)


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)


def send_model_call(send: Callable[..., Any], request: Any, timeout_seconds: float) -> Any:
    current = _DISPATCHER
    if current is None:
        return send(request, timeout_seconds=timeout_seconds)
    return current.send(send, request, timeout_seconds)


_idle = 0
_IDLE_LOCK = threading.Lock()


@contextmanager
def idle_worker() -> Iterator[None]:
    """The calling worker only waits for others to finish, so ``model_slots`` lets another one work in its place."""
    global _idle
    with _IDLE_LOCK:
        _idle += 1
    try:
        yield
    finally:
        with _IDLE_LOCK:
            _idle -= 1


def model_slots(live: int, waiting: int) -> int:
    """How many threads may work on items that call a model."""
    current = _DISPATCHER
    start = CapacitySettings().start_model_calls if current is None else current.settings.start_model_calls
    idle = min(_idle, start)       # each one is a thread more, so only so many are replaced
    return idle + (current.slots(max(0, live - idle), waiting) if current is not None else start)


def lookup_slots(live: int, waiting: int) -> int:
    """How many lookup worker processes may run."""
    current = _DISPATCHER
    return current.lookup_workers(live, waiting) if current is not None else min(4, os.cpu_count() or 1)


def copy_slots(live: int, waiting: int, size: int) -> int:
    """How many threads may copy or check build workspaces."""
    current = _DISPATCHER
    return current.copy_workers(live, waiting, size) if current is not None else min(4, os.cpu_count() or 1)


def split_slots(live: int, waiting: int, size: int) -> int:
    """How many processes may share a stage's own work when each holds ``size`` bytes of its own.

    The same share as for copies: half of the free processors, and no more than fit into the free memory. A retry
    after a fault gets two at most.
    """
    allowed = copy_slots(live, waiting, size)
    return min(2, allowed) if os.environ.get("APPSEC_REVIEW_REDUCED_CONCURRENCY") == "1" else allowed


def copy_batch_bytes(largest: int) -> int:
    """How many bytes of files one copy thread takes at once when the largest file has ``largest`` bytes."""
    return max(_THREAD_BYTES, largest)


def copy_threads(batches: int, size: int) -> AbstractContextManager[int]:
    """Wait until this copy may run, then enter with its number of threads, at least one and at most one per batch.

    Whoever holds a place must not wait for anything else, so ask for room on the disk first.
    """
    return _COPY_PLACES.take(batches, size)


@contextmanager
def package_room(lane: str) -> Iterator[PackageRoom | None]:
    """Room for one lane's packages while the lane runs; ``None`` without a dispatcher, when nothing is held back."""
    current = _DISPATCHER
    if current is None:
        yield None
        return
    room = PackageRoom(current, lane)
    try:
        yield room
    finally:
        room.close()


def slots_for(count: CountOrAuto) -> Slots:
    """A configured worker count as a pool size: a number stays fixed, ``auto`` follows capacity."""
    if count == AUTO:
        return model_slots
    fixed = int(count)
    return lambda live, waiting: fixed


def snapshot() -> dict[str, Any] | None:
    current = _DISPATCHER
    return current.snapshot() if current is not None else None


@dataclass(slots=True)
class _Queued:
    outer: Future
    context: Context
    call: Callable[..., Any]
    args: tuple[Any, ...]
    kwargs: Mapping[str, Any]


class CapacityExecutor(PublicationThreadPoolExecutor):
    """The publication thread pool with a size asked for before each task instead of a fixed one."""

    def __init__(self, slots: Slots | CountOrAuto = AUTO, thread_name_prefix: str = "") -> None:
        super().__init__(max_workers=1, thread_name_prefix=thread_name_prefix)
        self._slots: Slots = slots if callable(slots) else slots_for(slots)
        self._state = threading.Condition(threading.RLock())
        self._queued: deque[_Queued] = deque()
        self._live = 0
        self._peak = 0
        self._closing = False
        self._ticker: threading.Thread | None = None
        self._context = copy_context()

    @property
    def peak_live(self) -> int:
        return self._peak

    def submit(self, fn: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Future:
        outer: Future = Future()
        with self._state:
            if self._closing:
                raise RuntimeError("cannot schedule new futures after shutdown")
            self._queued.append(_Queued(outer, copy_context(), fn, args, kwargs))
        self._start_ready()
        return outer

    def _start_ready(self) -> None:
        while True:
            with self._state:
                if not self._queued:
                    self._state.notify_all()
                    return
                live, waiting = self._live, len(self._queued)
            allowed = max(1, self._slots(live, waiting))
            with self._state:
                if not self._queued:
                    continue
                if self._live >= allowed:
                    if self._ticker is None:
                        ticker = threading.Thread(
                            target=self._context.copy().run, args=(self._tick,), daemon=True,
                            name=f"{self._thread_name_prefix or 'capacity'}-size")
                        # Without it the next task that finishes starts the queued ones.
                        self._ticker = ticker if start_thread(ticker) else None
                    return
                item = self._queued.popleft()
                if not item.outer.set_running_or_notify_cancel():
                    continue
                self._live += 1
                self._peak = max(self._peak, self._live)
                # A finishing thread is not idle yet when its task's callback runs; capping the pool
                # makes the next task wait for that thread instead of starting one more.
                self._max_workers = max(allowed, self._live)
            try:
                inner = item.context.run(super().submit, item.call, *item.args, **item.kwargs)
            except BaseException as error:
                with self._state:
                    self._live -= 1
                item.outer.set_exception(error)
                continue
            inner.add_done_callback(lambda done, outer=item.outer: self._finished(done, outer))

    def _finished(self, inner: Future, outer: Future) -> None:
        with self._state:
            self._live -= 1
        try:
            if inner.cancelled():
                outer.set_exception(RuntimeError("the task was cancelled before it started"))
            elif (error := inner.exception()) is not None:
                outer.set_exception(error)
            else:
                outer.set_result(inner.result())
        finally:
            self._start_ready()

    def _tick(self) -> None:
        """Capacity can return without any task of this pool finishing."""
        while True:
            with self._state:
                self._state.wait(timeout=_POLL_SECONDS)
                if not self._queued:
                    self._ticker = None
                    return
            self._start_ready()

    def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
        with self._state:
            self._closing = True
            if cancel_futures:
                while self._queued:
                    self._queued.popleft().outer.cancel()
        if not wait:
            if start_thread(threading.Thread(target=self._drain, args=(False,), daemon=True)):
                return
        self._drain(True)

    def _drain(self, wait: bool) -> None:
        with self._state:
            while self._queued or self._live:
                self._state.wait(timeout=_POLL_SECONDS)
            ticker = self._ticker
            self._state.notify_all()
        if ticker is not None and ticker is not threading.current_thread():
            # Code that forks only does so once no thread of a closed pool is left.
            ticker.join()
        super().shutdown(wait=wait)
        # Not reached when a wait above is interrupted: threads may still run then, so the promise ends by time.
        if (close := getattr(self._slots, "close", None)) is not None:
            close()
