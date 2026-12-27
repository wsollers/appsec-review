"""One dispatcher per process that answers: may another model call, thread or lookup worker start now?

It replaces fixed pool sizes. The answer follows what is measured: free memory in the container and
on the host, processor room, the provider's rate-limit answers and its response time. Every change
of a limit is written to the pipeline log with its reason. An unconfigured process (unit tests,
one-off tools) keeps fixed defaults and sends model calls straight through.
"""
from __future__ import annotations

from collections import Counter, deque
from collections.abc import Callable, Iterator, Mapping
from concurrent.futures import Future
from contextlib import contextmanager, suppress
from contextvars import Context, copy_context
from dataclasses import dataclass, field
from itertools import count
import json
from math import log2
import os
from pathlib import Path
from statistics import median
import sys
import threading
import time
from typing import Any, TypeAlias

from appsec_review.config.capacity import CapacitySettings
from appsec_review.config.limits import AUTO, CountOrAuto
from appsec_review.stall import provider_refusing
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
_SHARE_CALLS = 1000
_CUT = 0.7
_PAUSE_MAX_SECONDS = 60.0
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


@dataclass(frozen=True, slots=True)
class Room:
    """What is free above the floors; ``None`` means it could not be measured."""

    memory_bytes: int | None = None
    processors: float | None = None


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
        self._memory: int | None = None
        self._read_at: float | None = None
        self._cpu_at: float | None = None
        self._container_cpu: float | None = None
        self._host_cpu: tuple[float, float] | None = None
        self._processors: float | None = None
        self._processors_over: float | None = None
        self._worker_bytes = _COPILOT_WORKER_START_BYTES
        self._worker_at: float | None = None

    def read(self) -> Room:
        with self._lock:
            now = self._clock()
            if not _is_recent(self._read_at, now, _READING_SECONDS):
                self._read_at, self._memory = now, self._free_memory()
            if not _is_recent(self._cpu_at, now, _READING_SECONDS):
                self._processors = self._free_processors(now)
            return Room(self._memory, self._processors)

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

    def forget(self) -> None:
        """Measure free memory again at the next reading, however recent the last one is."""
        with self._lock:
            self._read_at = None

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
        with self._lock:
            now = self._clock()
            if self._worker_at is None or now - self._worker_at >= _WORKER_MEASURE_SECONDS:
                self._worker_at = now
                largest = self._largest_copilot_child()
                if largest:
                    self._worker_bytes = max(_COPILOT_WORKER_FLOOR_BYTES, largest + largest // 4)
            return self._worker_bytes

    def _largest_copilot_child(self) -> int:
        children: dict[int, list[int]] = {}
        try:
            entries = [entry for entry in os.listdir(self._proc) if entry.isdigit()]
        except OSError:
            return 0
        for entry in entries:
            after_name = (_read_text(self._proc / entry / "stat") or "").rpartition(")")[2].split()
            if len(after_name) > 1 and after_name[1].isdigit():
                children.setdefault(int(after_name[1]), []).append(int(entry))
        largest = 0
        for child in children.get(os.getpid(), ()):
            if "copilot" not in (_read_text(self._proc / str(child) / "cmdline") or "").lower():
                continue
            total, pending = 0, [child]
            while pending:
                pid = pending.pop()
                total += private_bytes(self._proc / str(pid))
                pending.extend(children.get(pid, ()))
            largest = max(largest, total)
        return largest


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
    """Memory and processors given to starts too recent to show up in a reading.

    A promise ends after ``_PROMISE_SECONDS``, or earlier when its owner is done. With a folder, every
    process writes its own file there and adds the others' to its count. A file has one writer and is
    replaced whole, so no process ever waits for another.
    """

    _names = count(1)

    def __init__(self, folder: Path | None) -> None:
        self._own: list[tuple[float, int, float, object]] = []
        self._ended_early = False
        self._folder = folder
        self._file = folder / f"{os.getpid()}-{next(self._names)}.json" if folder is not None else None
        self._others: list[tuple[float, int, float]] = []
        self._read_at: float | None = None

    def add(self, now: float, memory: int, processors: float, owner: object = None) -> None:
        self._own.append((now + _PROMISE_SECONDS, memory, processors, owner))
        self._write()

    def release(self, owner: object) -> None:
        kept = [item for item in self._own if item[3] is not owner]
        if len(kept) < len(self._own):
            self._own, self._ended_early = kept, True
            self._write()

    def _write(self) -> None:
        if self._file is None:
            return
        draft = self._file.with_suffix(".new")
        with suppress(OSError):
            draft.write_text(json.dumps([item[:3] for item in self._own]), encoding="ascii")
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

    def total(self, now: float) -> tuple[int, float]:
        # After a clock was set back an entry still counts for the usual time, not until the old time returns.
        latest = now + _PROMISE_SECONDS
        self._own = [(min(item[0], latest), *item[1:]) for item in self._own if item[0] > now]
        live = [*(item[:3] for item in self._own), *(item for item in self._others if item[0] > now)]
        return sum(item[1] for item in live), sum(item[2] for item in live)

    def _read_others(self, now: float) -> Iterator[tuple[float, int, float]]:
        assert self._folder is not None and self._file is not None
        try:
            names = [name for name in os.listdir(self._folder) if name.endswith(".json") and name != self._file.name]
        except OSError:
            return
        for name in names:
            path = self._folder / name
            try:
                if time.time() - path.stat().st_mtime > _SHARED_STALE_SECONDS:
                    path.unlink()
                    continue
                entries = json.loads(path.read_text(encoding="ascii"))
                for expires, memory, processors in entries:
                    # A clock that restarted since would leave entries that never expire.
                    if now < expires <= now + 2 * _PROMISE_SECONDS:
                        yield float(expires), int(memory), float(processors)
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

    def slowness(self) -> float:
        """How much longer recent answers took than earlier answers of the same kind and length."""
        return median(self.ratios) if len(self.ratios) >= _WINDOW_MIN else 1.0

    def careful(self) -> bool:
        """Too many calls were refused, whatever the reason: leave the quick return and the tries aside."""
        return self.refused_share > _REFUSED_SHARE

    def note_share(self, refused: bool) -> None:
        self.refused_share += (refused - self.refused_share) / max(_SHARE_CALLS, 10 * max(self.limit, self.aim))

    def note_sent(self, ticket: _Ticket, now: float) -> None:
        self.held += 1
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
        self._order = 0
        self._promises = _Promises(shared)
        self._pid = os.getpid()
        self._memory_blocked = False
        self._memory_unknown = False
        self._ceiling: int | None = None
        self._ceiling_at = 0.0
        self._extra = 0
        self._extra_at = clock()
        self._lookups_waiting_at: float | None = None
        self._sending = threading.local()
        self._requeued = 0
        self._peak_held = 0

    # Model calls

    def send(self, send: Callable[..., Any], request: Any, timeout_seconds: float) -> Any:
        """Send one model call once there is room; a refused call queues again without failing.

        Waiting happens before the transport starts, so it never uses up the call's own timeout. It is
        reported like the wait for a Copilot worker, so the caller's deadline moves by the same time.
        """
        from appsec_review.inference import _copilot_worker as worker
        from appsec_review.runtime import execution_safety as safety

        if getattr(self._sending, "active", False):
            return send(request, timeout_seconds=timeout_seconds)
        lane = self._lane(str(request.provider), str(request.model))
        entered = self._clock()
        with self._cond:
            self._order += 1
            order = self._order
        refused_at: float | None = None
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
            self._settle(ticket, seconds=max(0.0, elapsed - in_worker_queue), error=failure, refused=refused,
                         tokens=getattr(result, "output_tokens", None), role=str(getattr(request, "role", "")))
            now = self._clock()
            if refused:
                refused_at = now if refused_at is None else refused_at
                if now - max(refused_at, lane.last_success) < _REFUSAL_PATIENCE_SECONDS:
                    failure = None
                    with self._cond:
                        self._requeued += 1
                    self._wait_while_paused(lane, safety.check_running)
                    continue
            if (waited := int((started - entered) * 1000)) > 0:
                worker.add_queue_delay_ms(waited)
            if failure is not None:
                try:
                    raise failure
                finally:
                    failure = None
            return result

    def _wait_while_paused(self, lane: _Lane, check_running: Callable[[], None]) -> None:
        with provider_refusing():
            while True:
                check_running()
                with self._cond:
                    pause = lane.paused_until - self._clock()
                    if pause <= 0:
                        return
                    self._cond.wait(timeout=min(_POLL_SECONDS, pause))

    def _lane(self, provider: str, model: str) -> _Lane:
        with self._cond:
            lane = self._lanes.get((provider, model))
            if lane is None:
                now = self._clock()
                lane = _Lane(provider, model, self.settings.start_model_calls, changed_at=now, last_success=now)
                self._lanes[(provider, model)] = lane
            return lane

    def _acquire(self, lane: _Lane, order: int, check_running: Callable[[], None]) -> _Ticket:
        ticket = _Ticket(lane, order)
        with self._cond:
            self._waiting.append(ticket)
            self._waiting.sort(key=lambda item: item.order)
        try:
            while True:
                check_running()
                self._admit()
                with self._cond:
                    if ticket.granted:
                        return ticket
                    now = self._clock()
                    pause = lane.paused_until - now
                    self._cond.wait(timeout=min(_POLL_SECONDS, pause) if pause > 0 else _POLL_SECONDS)
                    if ticket.granted:
                        return ticket
        except BaseException:
            with self._cond:
                if ticket.granted:
                    lane.held -= 1
                    if ticket in lane.calls:
                        lane.calls.remove(ticket)
                elif ticket in self._waiting:
                    self._waiting.remove(ticket)
                self._cond.notify_all()
            raise

    def _admit(self) -> None:
        """Grant every waiting call there is room for, oldest first."""
        copilot_bytes = self._machine.copilot_worker_bytes()
        live_daemons = _live_daemons()
        reduced = _reduced_call_ceiling()
        events: list[dict[str, Any]] = []
        with self._cond:
            now = self._clock()
            room = self._read_locked(now)
            free = self._free_locked(room, now)
            self._ceiling_locked(reduced, now)
            if (room.memory_bytes is None) != self._memory_unknown:
                self._memory_unknown = room.memory_bytes is None
                total = sum(item.held for item in self._lanes.values())
                events.append(self._event_locked(
                    "memory", "cannot_be_measured_so_nothing_grows" if self._memory_unknown else "measured_again",
                    total, total, free))
            blocked_by_memory = False
            granted = False
            for ticket in tuple(self._waiting):
                lane = ticket.lane
                if now < lane.paused_until:
                    continue
                if lane.held >= lane.limit and not lane.may_test():
                    if not self._grow_locked(lane, free, copilot_bytes, now, events):
                        continue
                total = sum(item.held for item in self._lanes.values())
                if (self._ceiling is not None and total >= self._ceiling
                        and not self._grow_ceiling_locked(lane, free, copilot_bytes, now, events)):
                    break
                cost = 0
                if _is_copilot(lane.provider):
                    cost = copilot_bytes if self._copilot_held_locked() >= live_daemons else 0
                elif lane.provider == "claude-cli":
                    cost = _COPILOT_WORKER_START_BYTES
                if total and free.memory_bytes is not None and free.memory_bytes < max(cost, 1):
                    blocked_by_memory = True
                    break
                self._waiting.remove(ticket)
                ticket.granted = True
                lane.note_sent(ticket, now)
                self._peak_held = max(self._peak_held, total + 1)
                granted = True
                if cost:
                    self._promises.add(now, cost, 0.0)
                    free = self._free_locked(room, now)
            if blocked_by_memory != self._memory_blocked and (blocked_by_memory or granted):
                self._memory_blocked = blocked_by_memory
                total = sum(item.held for item in self._lanes.values())
                events.append(self._event_locked(
                    "model_calls", "memory_low_new_calls_wait" if blocked_by_memory else "memory_ok",
                    total, total, free, worker_mb=copilot_bytes // MIB))
            if granted:
                self._cond.notify_all()
        self._emit(events)

    def _copilot_held_locked(self) -> int:
        return sum(lane.held for lane in self._lanes.values() if _is_copilot(lane.provider))

    def _read_locked(self, now: float) -> Room:
        """A reading that has everything the current promises no longer count."""
        if self._promises.refresh(now):
            self._machine.forget()
        return self._machine.read()

    def _free_locked(self, room: Room, now: float) -> Room:
        """The reading less what was started since and is not yet visible in it."""
        memory, processors = self._promises.total(now)
        return Room(None if room.memory_bytes is None else room.memory_bytes - memory,
                    None if room.processors is None else room.processors - processors)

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
        """After a memory fault the retry starts with fewer calls over all models, then grows back."""
        if reduced is None:
            self._ceiling = None
        elif self._ceiling is None:
            self._ceiling, self._ceiling_at = max(1, reduced), now

    def _grow_ceiling_locked(self, lane: _Lane, free: Room, call_bytes: int, now: float,
                             events: list[dict[str, Any]]) -> bool:
        assert self._ceiling is not None
        if now - self._ceiling_at < _GROW_AFTER_CUT_SECONDS or not self._healthy(lane, free, call_bytes):
            return False
        before, self._ceiling_at = self._ceiling, now
        self._ceiling += max(1, before // _GROWTH_SHARE)
        events.append(self._event_locked("model_calls", "healthy_after_memory_retry", before, self._ceiling, free))
        return True

    @staticmethod
    def _healthy(lane: _Lane, free: Room, call_bytes: int) -> bool:
        return (lane.slowness() <= _SLOW_HOLD and free.memory_bytes is not None and free.memory_bytes >= call_bytes
                and (free.processors is None or free.processors >= 1.0))

    def _grow_locked(self, lane: _Lane, free: Room, call_bytes: int, now: float,
                     events: list[dict[str, Any]]) -> bool:
        """A full lane gets more calls while memory, processors and response time are all healthy.

        After a refusal it returns quickly to the limit that worked. Above a number the provider refused it
        tries one more call after a full round of answers, then twice as many each time. Every refused try
        doubles the answers it waits for.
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
        if (now < lane.hold_until or now - lane.changed_at < interval or not ready
                or not self._healthy(lane, free, call_bytes)):
            return False
        lane.limit += step
        lane.changed_at, lane.finished_since_change = now, 0
        if probing:
            # A second attempt in a row means that the provider took the first.
            lane.misses = lane.misses if lane.probe == 1 else 0
            lane.probe = lane.probe * 2 if lane.probe <= step else 0
        if lane.limit >= lane.aim:
            lane.aim = 0
        events.append(self._event_locked("model_calls", "healthy_and_full", before, lane.limit, free, lane=lane))
        return True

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
        return self._event_locked("model_calls", reason, before, lane.limit, self._free_locked(Room(), now),
                                  lane=lane, **details)

    def _settle(self, ticket: _Ticket, *, seconds: float, tokens: int | None = None, role: str = "",
                error: BaseException | None = None, refused: bool = False) -> None:
        from appsec_review.inference.errors import ModelTimeout

        lane = ticket.lane
        events: list[dict[str, Any] | None] = []
        slow_floor = max(1, self.settings.start_model_calls // 4)
        with self._cond:
            now = self._clock()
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
            elif error is None:
                lane.last_success = now
                lane.finished_since_change += 1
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
            lane.held -= 1
            self._cond.notify_all()
        self._emit([item for item in events if item is not None])
        self._admit()

    # Pools around the calls

    def slots(self, live: int, waiting: int) -> int:
        """Threads for work that mostly waits for a model: the call limit plus what keeps it busy."""
        reduced = _reduced_call_ceiling()
        events: list[dict[str, Any]] = []
        with self._cond:
            now = self._clock()
            room = self._read_locked(now)
            free = self._free_locked(room, now)
            self._ceiling_locked(reduced, now)
            base = max((lane.limit for lane in self._lanes.values() if lane.held or self._waits_locked(lane)),
                       default=max((lane.limit for lane in self._lanes.values()),
                                   default=self.settings.start_model_calls))
            if self._ceiling is not None and self._ceiling < base:
                self._extra = 0
                # One thread more than calls, so a waiting call can show that the ceiling is too low.
                return self._ceiling + 1
            before = base + self._extra
            low = free.memory_bytes is not None and free.memory_bytes < _THREAD_BYTES
            step = max(1, base // _GROWTH_SHARE)
            if now - self._extra_at >= _GROW_SECONDS:
                reason = ""
                if self._extra and (low or self._waiting):
                    self._extra = max(0, self._extra - step)
                    reason = "memory_low" if low else "calls_wait_for_the_provider"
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
            if free.memory_bytes is not None and free.memory_bytes < 0:
                return max(1, live - 1)
            if not waiting:
                return max(1, live)
            unmeasured = max(0, _UNMEASURED_LOOKUP_WORKERS - live)
            by_memory = free.memory_bytes // size if free.memory_bytes is not None else unmeasured
            by_processor = unmeasured
            if free.processors is not None:
                by_processor = max(1, int(free.processors) // 2) if free.processors >= 1.0 else 0
            more = max(0, min(waiting, by_memory, by_processor))
            if live + more <= 1:
                return 1
            if more:
                self._promises.add(now, more * size, float(more))
            return live + more

    def _lookup_bytes(self) -> int:
        if self._lookup_worker_bytes is not None:
            with suppress(Exception):
                measured = int(self._lookup_worker_bytes())
                if measured > 0:
                    return measured
        return _LOOKUP_WORKER_START_BYTES

    def daemons(self) -> int:
        """Copilot daemons to keep: one per call that may run, idle ones only while memory allows."""
        with self._cond:
            now = self._clock()
            held = self._copilot_held_locked()
            free = self._free_locked(self._read_locked(now), now)
            if free.memory_bytes is not None and free.memory_bytes < 0:
                return max(1, held)
            wanted = sum(lane.limit for lane in self._lanes.values() if _is_copilot(lane.provider))
            wanted = wanted or self.settings.start_model_calls
            if self._ceiling is not None:
                wanted = min(wanted, self._ceiling)
            return max(1, held, wanted)

    # Reporting

    def snapshot(self) -> dict[str, Any]:
        """Current limits and totals for a stage's metrics."""
        with self._cond:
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
            **details,
        }

    def _emit(self, events: list[dict[str, Any]]) -> None:
        # Outside the lock: the pipeline log waits for other processes.
        for event in events:
            with suppress(Exception):
                self._log(event)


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


def _live_daemons() -> int:
    module = sys.modules.get("appsec_review.inference._copilot_worker")
    if module is None:
        return 0
    try:
        return int(module.copilot_worker_pool_stats().get("live", 0))
    except Exception:
        return 0


def _lookup_worker_bytes() -> int:
    """Private memory of the largest lookup worker of this process, 0 until one has reported."""
    module = sys.modules.get("appsec_review.retrieval.workers")
    return int(module.worker_private_bytes() or 0) if module is not None else 0


def _reduced_call_ceiling() -> int | None:
    """The number of calls a retry after a memory fault starts with; ``None`` outside such a retry."""
    from appsec_review.runtime.oom_guard import is_reduced_concurrency_enabled

    if not is_reduced_concurrency_enabled():
        return None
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


def _after_fork() -> None:
    # The parent's other threads may have held these locks, and its calls are not this process's.
    global _DISPATCHER, _SWITCH
    _SWITCH = threading.Lock()
    if _DISPATCHER is not None:
        _DISPATCHER = Dispatcher(_DISPATCHER.settings, **_OPTIONS)


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)


def send_model_call(send: Callable[..., Any], request: Any, timeout_seconds: float) -> Any:
    current = _DISPATCHER
    if current is None:
        return send(request, timeout_seconds=timeout_seconds)
    return current.send(send, request, timeout_seconds)


def model_slots(live: int, waiting: int) -> int:
    """How many threads may work on items that call a model."""
    current = _DISPATCHER
    return current.slots(live, waiting) if current is not None else CapacitySettings().start_model_calls


def lookup_slots(live: int, waiting: int) -> int:
    """How many lookup worker processes may run."""
    current = _DISPATCHER
    return current.lookup_workers(live, waiting) if current is not None else min(4, os.cpu_count() or 1)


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
                        self._ticker = threading.Thread(
                            target=self._context.copy().run, args=(self._tick,), daemon=True,
                            name=f"{self._thread_name_prefix or 'capacity'}-size")
                        self._ticker.start()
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
            threading.Thread(target=self._drain, args=(False,), daemon=True).start()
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
