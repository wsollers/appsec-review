"""Read-only lookups in worker processes; ``retrieval/worker_process.py`` is the other side.

Python runs one thread of a process at a time, and ``sqlite3`` hands the interpreter over at every row, so
lookups in threads wait for each other. Here each lookup runs alone in a process of its own. The processes
are split off one helper that has opened the core once, so they share its memory.

``WorkerRetrievalCore`` is what a stage gets in place of a ``RetrievalCore``: the same lookups with the same
answers. ``LookupWorkers`` hands out the processes; open cores with the same view share them. How many may
exist is not a setting: ``workers_allowed`` answers it from the state of the machine whenever a lookup has to
wait and before a worker is added.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Iterator, KeysView, Mapping, ValuesView
from functools import wraps
import hashlib
from multiprocessing.connection import Connection
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from typing import Any
import weakref

from appsec_review.machine_faults import MachineFault
from appsec_review.observability import PipelineLog
from appsec_review.observability.spans import _ACTIVE
from appsec_review.retrieval._query_work import _QUERY
from appsec_review.retrieval.core import (
    _ACTIVE_MCP, _CALLER, OPEN_LIMIT_S, RetrievalCore, RetrievalGap, RetrievalIntegrityError, ShardGroup, _IndexGroups,
)
from appsec_review.retrieval.worker_process import CLOSE_GRACE_S, open_retrieval_core, packed, unpacked_error
from appsec_review.runtime import capacity
from appsec_review.stall import work_finished

RECHECK_S = 0.25  # A waiting lookup asks again after this time whether a worker may be added.
OVERRUN_GRACE_S = 60.0  # A worker this far over its lookup's own time limit hangs and is killed.
HELPER_ANSWER_S = 60.0  # A helper that needs longer to split off or end a worker hangs and is replaced.
MEMORY_RESERVE_BYTES = 4 << 30  # Left free for everything else; the memory guard acts at 3 GiB.
ASSUMED_WORKER_BYTES = 256 << 20  # Private memory of a worker until the first one has reported its own.


class LookupUnanswered(RetrievalGap):
    """No worker answered the lookup: it was over its time limit (``overrun``) or the stage is stopping (``stopped``)."""

    def __init__(self, outcome: str, reason: str):
        super().__init__(f"lookup unanswered: {reason}")
        self.outcome = outcome
        self.response: dict[str, Any] = {}  # What a lookup returns in place of results.


class LookupLost(ChildProcessError, MachineFault):
    """The machine lost the processes for the lookup, also at the second try.

    Not a ``RetrievalGap``: a gap may be read as "nothing recorded", and this says nothing about the index.
    """

    outcome = "lost"

    def __init__(self, reason: str):
        super().__init__(f"lookup lost: {reason}")


class _HelperLost(RuntimeError):
    pass


def processors() -> int:
    """Processors this process may use, with the limit of its container."""
    usable = len(os.sched_getaffinity(0))
    try:
        quota, period = Path("/sys/fs/cgroup/cpu.max").read_text(encoding="ascii").split()
        return max(1, min(usable, -(-int(quota) // int(period))))
    except (OSError, ValueError):
        return usable


def free_memory_bytes() -> int | None:
    """Memory that can still be used here: the machine's, or the container's if that is less."""
    from appsec_review.runtime.oom_guard import reclaimable_file_cache_bytes, sample_memory_telemetry

    sample = sample_memory_telemetry()
    free = [] if sample.mem_available_bytes is None else [sample.mem_available_bytes]
    if sample.cgroup_memory_max is not None and sample.cgroup_memory_current is not None:
        free.append(sample.cgroup_memory_max - sample.cgroup_memory_current + reclaimable_file_cache_bytes())
    return min(free, default=None)


class _Worker:
    __slots__ = ("pid", "calls", "held", "private_bytes")

    def __init__(self, pid: int, calls: Connection):
        self.pid = pid
        self.calls = calls
        self.held = 0  # Log records of finished lookups the worker still keeps; -1 is unknown.
        self.private_bytes: int | None = None


class LookupWorkers:
    """The helper process and its workers. A worker is used by one lookup at a time.

    The core that asks says how many workers may exist (``workers_allowed``), whether its lookups still want
    an answer (``stopping``) and hears of every finished one (``on_lookup``); see ``open_worker_core``.
    """

    def __init__(self, opener: Callable[..., RetrievalCore], options: Mapping[str, Any]):
        self.view = (opener, dict(options))
        self.users = 1  # Open cores; guarded by _POOLS_LOCK.
        # Guards only the lists below, for as long as it takes to change them; never held during a lookup.
        self._changed = threading.Condition()
        self._waiting: deque[object] = deque()
        self._idle: list[_Worker] = []
        self._workers: set[_Worker] = set()
        self._live = 0
        self._closed = False
        self._asked_at = 0.0
        self._allowed_now = 1
        self._last_private: int | None = None
        # One question to the helper at a time.
        self._helper_lock = threading.Lock()
        self._questions = 0
        self._helper: subprocess.Popen[bytes] | None = None
        self._control: Connection | None = None
        self.facts = self._start_helper()

    # -- the helper ------------------------------------------------------------------------------------
    def _start_helper(self) -> dict[str, Any]:
        ours, theirs = socket.socketpair()
        with theirs:
            self._helper = subprocess.Popen(
                [sys.executable, "-m", "appsec_review.retrieval.worker_process", str(theirs.fileno())],
                stdin=subprocess.DEVNULL, pass_fds=(theirs.fileno(),))
        self._control = Connection(ours.detach())
        try:
            self._control.send_bytes(packed(self.view))
            if not self._control.poll(OPEN_LIMIT_S):
                self._helper.kill()
                raise TimeoutError(f"it was not ready after {OPEN_LIMIT_S:.0f} s")
            state, result = self._control.recv()
        except (EOFError, OSError) as error:
            self._stop_helper()
            why = f"{error}, " if isinstance(error, TimeoutError) else ""
            raise RuntimeError(f"the lookup helper process ended while it opened the indexes "
                               f"({why}exit status {self._helper.returncode})") from error
        if state == "failed":
            self._stop_helper()
            raise unpacked_error(result)
        return result

    def _stop_helper(self) -> None:
        assert self._helper is not None and self._control is not None
        self._control.close()
        try:
            self._helper.wait(CLOSE_GRACE_S + 5)
        except subprocess.TimeoutExpired:
            self._helper.kill()
            self._helper.wait()

    def _ask_helper(self, command: str, pid: int = 0, handle: socket.socket | None = None) -> int | None:
        with self._helper_lock:
            assert self._helper is not None and self._control is not None
            self._questions += 1
            try:
                self._control.send((self._questions, command, pid))
                if handle is not None:
                    with socket.socket(fileno=os.dup(self._control.fileno())) as channel:
                        socket.send_fds(channel, [b"w"], [handle.fileno()])
                while self._control.poll(HELPER_ANSWER_S):
                    number, value = self._control.recv()
                    if number == "failed":
                        failure = unpacked_error(value)
                        raise _HelperLost(f"{type(failure).__name__}: {failure}") from failure
                    if number == self._questions:  # Another number answers a question that was interrupted.
                        return value
            except (EOFError, OSError) as error:
                raise _HelperLost("it closed its connection") from error
            self._helper.kill()
            raise _HelperLost(f"it did not answer for {HELPER_ANSWER_S:.0f} s")

    def _split_off(self) -> _Worker | None:
        """A new worker, or None if the system had no room for another process."""
        for last_attempt in (False, True):
            ours, theirs = socket.socketpair()
            helper = self._helper
            try:
                with theirs:
                    pid = self._ask_helper("split", handle=theirs) or 0
            except _HelperLost as error:
                ours.close()
                if last_attempt:
                    raise LookupLost(f"the lookup helper process ended: {error}") from error
                # Its workers ended with it. The same opening gives the same view, or it fails.
                with self._helper_lock:
                    if self._closed:
                        raise LookupUnanswered("stopped", "the stage is stopping") from error
                    if self._helper is helper:
                        self._stop_helper()
                        try:
                            facts = self._start_helper()
                        except RetrievalIntegrityError:
                            raise
                        except Exception as failure:  # noqa: BLE001 - whatever failed, there is no answer
                            raise LookupLost(f"the lookup helper process ended ({error}) and a new one did not "
                                             f"open: {failure}") from failure
                        if facts["read_view_sha256"] != self.facts["read_view_sha256"]:
                            raise RetrievalIntegrityError("the retrieval view changed during the stage")
                continue
            if pid > 0:
                return _Worker(pid, Connection(ours.detach()))
            ours.close()
            return None
        raise AssertionError("unreachable")

    # -- capacity --------------------------------------------------------------------------------------
    def worker_private_bytes(self) -> int | None:
        """The most memory a present worker has for itself; the last known value when there is none."""
        known = [worker.private_bytes for worker in tuple(self._workers) if worker.private_bytes is not None]
        if known:
            self._last_private = max(known)
        return self._last_private

    def system_allows(self, live: int, waiting: int) -> int:
        """How many workers processors and free memory allow now."""
        free = free_memory_bytes()
        if free is None:
            return processors()
        each = self.worker_private_bytes() or ASSUMED_WORKER_BYTES
        growing = sum(worker.private_bytes is None for worker in tuple(self._workers))
        return min(processors(), live + (free - MEMORY_RESERVE_BYTES - growing * each) // each)

    def _allowed(self, core: "WorkerRetrievalCore") -> int:
        self._asked_at = time.monotonic()
        self._allowed_now = max(1, core.workers_allowed(self._live, len(self._waiting)))
        return self._allowed_now

    # -- handing out workers ---------------------------------------------------------------------------
    def _lease(self, core: "WorkerRetrievalCore", lost: Callable[[Mapping[str, Any]], None]) -> _Worker:
        """The next free worker, in the order the lookups came, or a new one if there may be another."""
        me = object()
        with self._changed:
            self._waiting.append(me)
        try:
            while True:
                with self._changed:
                    if self._closed or core.stopping():
                        raise LookupUnanswered("stopped", "the stage is stopping")
                    worker = self._idle.pop() if self._idle and self._waiting[0] is me else None
                    first = self._waiting[0] is me
                if worker is not None:
                    if not worker.calls.poll(0):
                        return worker
                    try:
                        worker.calls.recv()  # It ended itself after its idle time.
                        self._forget(worker)
                    except (EOFError, ConnectionError):
                        self._lost(worker, lost, "lost", 0)
                    continue
                if first and self._live < self._allowed(core):
                    with self._changed:
                        self._live += 1
                        self._waiting.remove(me)
                        self._changed.notify_all()
                    try:
                        worker = self._split_off()
                    except BaseException:
                        with self._changed:
                            self._live -= 1
                        raise
                    with self._changed:
                        if worker is not None:
                            self._workers.add(worker)
                            return worker
                        self._live -= 1
                        self._waiting.appendleft(me)
                        if not self._live:
                            raise LookupLost("the system has no room for a lookup process")
                with self._changed:
                    if not (self._idle and self._waiting[0] is me) and not self._closed:
                        self._changed.wait(RECHECK_S)
        finally:
            with self._changed:
                if me in self._waiting:
                    self._waiting.remove(me)
                self._changed.notify_all()

    def _release(self, core: "WorkerRetrievalCore", worker: _Worker) -> None:
        allowed = self._allowed_now if time.monotonic() - self._asked_at < RECHECK_S else self._allowed(core)
        with self._changed:
            if self._live <= allowed and not self._closed:
                self._idle.append(worker)
                self._changed.notify_all()
            else:
                self._forget(worker)

    def _forget(self, worker: _Worker) -> None:
        """Let a worker go. It writes its last log records and ends when its socket closes."""
        worker.calls.close()
        with self._changed:
            self._workers.discard(worker)
            self._live -= 1
            self._changed.notify_all()

    def _lost(self, worker: _Worker, lost: Callable[[Mapping[str, Any]], None], outcome: str, attempt: int
              ) -> int | None:
        """Make sure a lost worker is gone and tell of it. Returns its exit status, None if the helper is gone."""
        try:
            status = self._ask_helper("end", worker.pid)
        except _HelperLost:
            status = None
        self._forget(worker)
        lost({"worker_pid": worker.pid, "worker_exit_status": status, "outcome": outcome, "attempt": attempt,
              # -1: unknown. The record of the lookup itself is written by whoever answers it.
              "lookup_records_possibly_missing": worker.held})
        return status

    # -- one lookup ------------------------------------------------------------------------------------
    def run(self, core: "WorkerRetrievalCore", request: dict[str, Any], limit_s: float,
            lost: Callable[[Mapping[str, Any]], None]) -> dict[str, Any]:
        """Answer ``request`` of ``core``. Its time limit starts when a worker takes it; waiting does not count.

        A worker that dies is replaced and the lookup asked once more. ``lost`` is told of every worker
        that ended before its time.
        """
        waited = 0.0
        attempt = 1
        while True:
            asked = time.monotonic()
            worker = self._lease(core, lost)
            started = time.monotonic()
            waited += started - asked
            answer = status = None
            outcome = "lost"
            try:
                payload = packed({**request, "waited_ms": int(waited * 1000)})
                try:
                    try:
                        worker.calls.send_bytes(payload)
                    except ConnectionError:
                        pass  # Its last message may still say that it ended itself.
                    if worker.calls.poll(limit_s + OVERRUN_GRACE_S):
                        answer = worker.calls.recv()
                    else:
                        outcome = "overrun"
                except (EOFError, ConnectionError):
                    pass
            finally:
                if answer is None:
                    status = self._lost(worker, lost, outcome, attempt)
            seconds = time.monotonic() - started
            if answer is not None and answer[0] == "retired":
                self._forget(worker)
                continue
            if answer is not None:
                _, reply, worker.held, private = answer
                worker.private_bytes = private if private is not None else worker.private_bytes
                self._release(core, worker)
                core.on_lookup(seconds, "answered")
                return reply
            core.on_lookup(seconds, outcome)
            if outcome == "overrun":
                raise LookupUnanswered(outcome, f"its worker ran {OVERRUN_GRACE_S:.0f} s over the time limit "
                                                "and was ended")
            if attempt == 2:
                raise LookupLost(f"its worker process ended twice (last exit status {status})")
            attempt += 1

    def close(self) -> int:
        """End all workers and the helper. Returns how many workers did not end by themselves."""
        with self._changed:
            if self._closed:
                return 0
            self._closed = True
            idle, self._idle = self._idle, []
            self._changed.notify_all()
        for worker in idle:
            self._forget(worker)
        try:
            failed = self._ask_helper("close") or 0
        except _HelperLost:
            failed = 0
        self._stop_helper()
        return failed


# The pools in use. Opening reads the whole index set, so equal views share one helper and its workers.
_POOLS: weakref.WeakSet[LookupWorkers] = weakref.WeakSet()
_POOLS_LOCK = threading.Lock()
_OPENING = threading.Lock()  # One at a time: for a moment an opening needs a few GB.


def _joined(view: tuple[Callable[..., RetrievalCore], dict[str, Any]]) -> LookupWorkers | None:
    if view[1].get("manifest_sha256") is None:
        return None  # What such a core reads is only known once it is open.
    with _POOLS_LOCK:
        for pool in _POOLS:
            if pool.view == view:
                pool.users += 1
                return pool
    return None


def _join(opener: Callable[..., RetrievalCore], options: dict[str, Any]) -> LookupWorkers:
    """The pool for this view: one that another core uses already, or a new one."""
    pool = _joined((opener, options))
    if pool is None:
        with _OPENING:
            pool = _joined((opener, options))
            if pool is None:
                pool = LookupWorkers(opener, options)
                with _POOLS_LOCK:
                    _POOLS.add(pool)
    return pool


def _leave(pool: LookupWorkers) -> int:
    """The last core to leave closes the pool. Returns how many workers did not end by themselves."""
    with _POOLS_LOCK:
        pool.users -= 1
        if pool.users:
            return 0
        _POOLS.discard(pool)
    return pool.close()


_DEFAULTS: dict[str, Callable[..., Any] | None] = {}


def set_lookup_defaults(*, workers_allowed: Callable[[int, int], int] | None = None,
                        on_lookup: Callable[[float, str], None] | None = None,
                        stopping: Callable[[], bool] | None = None) -> None:
    """Set what every core of this process uses that was opened without its own, open cores included.

    The arguments mean what they mean for ``open_worker_core``. One left out goes back to the built-in default.
    """
    _DEFAULTS.update(workers_allowed=workers_allowed, on_lookup=on_lookup, stopping=stopping)


def live_workers() -> int:
    """How many lookup workers this process has now, over all views."""
    with _POOLS_LOCK:
        return sum(pool._live for pool in _POOLS)


def worker_private_bytes() -> int | None:
    """The most memory a lookup worker of this process has for itself; None until one has reported."""
    with _POOLS_LOCK:
        return max((known for pool in _POOLS if (known := pool.worker_private_bytes()) is not None), default=None)


def _sendable(value: Any) -> Any:
    return tuple(value) if isinstance(value, (Iterator, KeysView, ValuesView)) else value


def _in_worker(name: str) -> Callable[..., Any]:
    @wraps(getattr(RetrievalCore, name))
    def lookup(self: "WorkerRetrievalCore", *args: Any, **kwargs: Any) -> Any:
        args = tuple(map(_sendable, args))
        kwargs = {key: _sendable(value) for key, value in kwargs.items()}
        try:
            return self.run_read(name, *args, **kwargs)
        except LookupUnanswered as gap:
            if name == "dataset_inventory":
                raise
            if name == "read_source_lines":
                return None, str(gap)
            if name == "resolve_identities":
                identities = args[0] if args else kwargs["identities"]
                return {identity: {**gap.response, "tool": "find", "coverage_gaps": [str(gap)]}
                        for identity in identities}
            return gap.response
    return lookup


class WorkerRetrievalCore(RetrievalCore):
    """The caller's side of a core whose lookups run in worker processes.

    It holds what the helper's core reports of itself (manifest, admitted shards, limits, view identity) and
    no index connection. It can be used from any number of threads.
    """

    def __init__(self, lookups: LookupWorkers, *, log: PipelineLog | None = None,
                 workers_allowed: Callable[[int, int], int] | None = None,
                 on_lookup: Callable[[float, str], None] | None = None,
                 stopping: Callable[[], bool] | None = None):
        self.lookups = lookups
        self._own = {"workers_allowed": workers_allowed, "on_lookup": on_lookup, "stopping": stopping}
        self._closed = threading.Event()
        for name, value in lookups.facts.items():
            setattr(self, name, value)
        self.indexes = _IndexGroups({name: ShardGroup(shards) for name, shards in lookups.facts["indexes"].items()})
        self.clock = time.monotonic
        self.log = log if log is not None else PipelineLog(self.run_root)

    def workers_allowed(self, live: int, waiting: int) -> int:
        chosen = self._own["workers_allowed"] or _DEFAULTS.get("workers_allowed")
        if chosen is None and capacity.dispatcher() is not None:
            others = max(0, live_workers() - live)  # Workers of other views use the same memory.
            return capacity.lookup_slots(live + others, waiting) - others
        chosen = chosen or self.lookups.system_allows
        return chosen(live, waiting)

    def on_lookup(self, seconds: float, outcome: str) -> None:
        if told := self._own["on_lookup"] or _DEFAULTS.get("on_lookup"):
            told(seconds, outcome)

    def stopping(self) -> bool:
        asked = self._own["stopping"] or _DEFAULTS.get("stopping")
        return self._closed.is_set() or (asked is not None and asked())

    def close(self) -> None:
        with _POOLS_LOCK:
            if self._closed.is_set():
                return
            self._closed.set()
        failed = _leave(self.lookups)
        if failed:
            self.log.write("RETRIEVAL_WORKER_LOST", run_id=self.run_id, job_id="retrieval", level="ERROR",
                           orchestrator="retrieval", details={
                               "outcome": "closed", "workers": failed, "lookup_records_possibly_missing": -1})

    def _close_current_thread_pool(self) -> None:
        """Nothing to close: the calling process has no index connections."""

    def warm_shard_digests(self, *, max_workers: int = 4, counts: bool = True) -> None:
        """Done by the helper before it split off the first worker."""

    prepare_graph_lookup = _close_current_thread_pool

    def _database(self, *_args: Any, **_kwargs: Any) -> sqlite3.Connection:
        raise RuntimeError("this process has no index connections; run the read with run_read")

    _execute = _routed_read = _database

    def run_read(self, read: str | Callable[..., Any], /, *args: Any, limit_s: float | None = None,
                 **kwargs: Any) -> Any:
        """Call the lookup named ``read``, or a function of a module that takes the core first, in a worker.

        The worker gets a function as the names of its module and itself, and imports the module when it needs it.
        """
        name = read if isinstance(read, str) else read.__name__
        parent, span, invocation = _QUERY.get(), _ACTIVE.get(), _ACTIVE_MCP.get()
        caller = dict(_CALLER.get())

        def lost(details: Mapping[str, Any]) -> None:
            self.log.write("RETRIEVAL_WORKER_LOST", run_id=self.run_id, job_id=caller.get("job_id", "retrieval"),
                           level="ERROR", orchestrator="retrieval",
                           details={**caller, "mcp_tool": name, **details})

        try:
            reply = self.lookups.run(self, {
                "read": packed(read), "args": args, "kwargs": kwargs, "limits": self.limits, "caller": caller,
                "invocation": invocation, "counted": span is not None,
                "parent": (parent.tool, parent.request_hash) if parent is not None else None,
            }, self.limits.timeout_ms / 1000 if limit_s is None else limit_s, lost)
        except LookupUnanswered as gap:
            gap.response = self._unanswered(name, args, kwargs, gap)
            raise
        except LookupLost as fault:
            self._unanswered(name, args, kwargs, fault)  # For the record of the lookup.
            raise
        if parent is not None:
            parent.include(reply["work"])
        if span is not None:
            span.merge(reply["counters"], reply["phases"])
        if "error" in reply:
            raise unpacked_error(reply["error"])
        value = reply["value"]
        if not (isinstance(value, Mapping) and value.get("status") == "timeout"):
            work_finished()
        return value

    def _unanswered(self, name: str, args: tuple[Any, ...], kwargs: Mapping[str, Any],
                    gap: LookupUnanswered | LookupLost) -> dict[str, Any]:
        """The answer for a lookup no worker answered: never ``ok``, never empty without a named gap."""
        request_sha256 = hashlib.sha256(repr((args, sorted(kwargs.items()))).encode()).hexdigest()
        with self._query_scope(name, {}, query_sha256=request_sha256) as work:
            work.diagnostics = {"lookup_unanswered": gap.outcome}
            response = self._envelope(tool=name, results=[], gaps=[str(gap)], started=work.started,
                                      request_hash=work.request_hash, truncated=True, status="timeout")
            work.complete(response)
        return response


LOOKUPS = (
    "coverage", "dataset_inventory", "expand", "find", "list_codeql_databases", "query_artifacts",
    "query_build_security", "query_call_paths", "query_cfg_function", "query_change_context",
    "query_ci_configuration", "query_code_graph", "query_codeql", "query_codeql_neighborhood", "query_cpg_slice",
    "query_dataset_inventory", "query_debug_symbols", "query_dfd_controls", "query_doc_drift",
    "query_engineering_signals", "query_guard_dominators", "query_hotspots", "query_observations",
    "query_owasp_gaps", "query_precomputed", "query_sanitizer_readiness", "query_sca_reachability",
    "query_syntax", "query_threat_boundaries", "read_excerpt", "read_source_lines", "resolve_evidence",
    "resolve_identities", "search", "trace",
)
for _name in LOOKUPS:
    setattr(WorkerRetrievalCore, _name, _in_worker(_name))


def open_worker_core(run_root: Path, *, opener: Callable[..., RetrievalCore] = open_retrieval_core,
                     log: PipelineLog | None = None,
                     workers_allowed: Callable[[int, int], int] | None = None,
                     on_lookup: Callable[[float, str], None] | None = None,
                     stopping: Callable[[], bool] | None = None, **options: Any) -> WorkerRetrievalCore:
    """Open a core whose lookups run in worker processes.

    ``opener`` is the function of a module that opens the core in the helper process; it gets ``run_root``
    and ``options``. Cores with the same opener and options, pinned to a manifest, share the
    helper and its workers until the last of them is closed.

    ``workers_allowed(live, waiting)`` says how many workers may exist now. It is asked whenever a lookup
    has to wait and before every new worker; without it, processors and free memory decide. ``on_lookup(
    seconds, outcome)`` is told of every finished lookup (``answered``, ``lost`` or ``overrun``). ``stopping()``
    ends the waiting of lookups that no worker has picked up, as closing the core does.
    ``set_lookup_defaults`` sets the three for the whole process.
    """
    lookups = _join(opener, {"run_root": Path(run_root).resolve(), **options})
    try:
        return WorkerRetrievalCore(lookups, log=log, workers_allowed=workers_allowed, on_lookup=on_lookup,
                                   stopping=stopping)
    except BaseException:
        _leave(lookups)
        raise
