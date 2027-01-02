"""Work on review packages in several processes split off from the one that read the review data.

Each process shares everything read so far with its parent. It gets a few numbered items at a time, writes what it
builds to disk and sends back a short record, so the results are put together in the order of the items, whatever
process worked on them. ``runtime.capacity`` decides how many processes run.
"""

from __future__ import annotations

import ctypes
import gc
import os
import signal
import sys
import time
import traceback
import warnings
from collections import Counter, deque
from collections.abc import Callable, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from multiprocessing.connection import Connection, Pipe, wait
from pathlib import Path
from typing import Any, TypeVar

from appsec_review.runtime import capacity
from appsec_review.runtime.work_accounting import account
from appsec_review.stall import work_finished

T = TypeVar("T")
#: ``(running, waiting, bytes per process)`` to the number of processes that may run.
WorkersAllowed = Callable[[int, int, int], int]

#: Fewer items than this are not worth a process.
MIN_ITEMS = 64
_FIRST_WORKERS = 2
_ADD_SECONDS = 3.0
_START_BYTES = 1024**3
_MEMORY_SECONDS = 15.0
_PR_SET_PDEATHSIG = 1


@dataclass(frozen=True, slots=True)
class SplitBuild:
    """How ``packages.assemble_packages`` splits its work; packages go to ``out_dir`` as soon as they are built."""

    out_dir: Path
    #: Opens the retrieval core that the processes share; each then reads through connections of its own.
    open_core: Callable[[], Any] | None = None
    allowed: WorkersAllowed = capacity.split_slots
    min_items: int = MIN_ITEMS


@dataclass(slots=True)
class _Worker:
    pid: int
    calls: Connection
    items: list[int] = field(default_factory=list)
    memory: int = 0


def _private_bytes() -> int:
    """Memory that only this process holds: what it built, and shared pages that it changed."""
    with suppress(OSError, ValueError), open("/proc/self/smaps_rollup", encoding="ascii") as rows:
        for row in rows:
            if row.startswith("Private_Dirty:"):
                return int(row.split()[1]) * 1024
    return 0


def _die_first() -> None:
    """Let the kernel end this process before its parent when memory runs out."""
    with suppress(OSError, ValueError):
        path = Path("/proc/self/oom_score_adj")
        path.write_text(str(min(1000, int(path.read_text(encoding="ascii")) + 100)), encoding="ascii")


def _serve(calls: Connection, parent: int, work: Callable[[int], Any], prepare: Callable[[], Callable[[], None] | None],
           ) -> None:
    ctypes.CDLL(None, use_errno=True).prctl(_PR_SET_PDEATHSIG, signal.SIGKILL)
    if os.getppid() != parent:
        return
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    _die_first()
    try:
        after = prepare()
        memory, read_at = _private_bytes(), time.monotonic()
        while (items := calls.recv()) is not None:
            done = [(item, work(item)) for item in items]
            if after is not None:
                after()
            if time.monotonic() - read_at >= _MEMORY_SECONDS:
                memory, read_at = _private_bytes(), time.monotonic()
            calls.send(("done", done, memory))
    except EOFError:
        return
    except BaseException as error:  # noqa: BLE001 - the calling process raises it
        from appsec_review.retrieval.worker_process import packed_error
        traceback.print_exc()
        calls.send(("failed", packed_error(error)))


def _start(work: Callable[[int], Any], prepare: Callable[[], Callable[[], None] | None],
           others: Sequence[_Worker]) -> _Worker:
    here, there = Pipe()
    parent = os.getpid()
    sys.stdout.flush()
    sys.stderr.flush()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        pid = os.fork()
    if pid == 0:
        status = 1
        try:
            here.close()
            for other in others:
                other.calls.close()
            _serve(there, parent, work, prepare)
            status = 0
        except BaseException:  # noqa: BLE001 - a worker never returns into the caller's code
            traceback.print_exc()
        finally:
            with suppress(Exception):
                sys.stdout.flush()
                sys.stderr.flush()
            os._exit(status)
    there.close()
    return _Worker(pid, here)


def _ended(worker: _Worker) -> str:
    worker.calls.close()
    pid, worker.pid = worker.pid, 0
    try:
        _, status = os.waitpid(pid, 0)
    except ChildProcessError:
        return "exit status unknown"
    code = os.waitstatus_to_exitcode(status)
    return f"signal {signal.Signals(-code).name}" if code < 0 else f"exit status {code}"


def _stop(worker: _Worker, *, kill: bool) -> None:
    if not worker.pid:
        return
    if kill:
        with suppress(ProcessLookupError):
            os.kill(worker.pid, signal.SIGKILL)
    else:
        with suppress(OSError):
            worker.calls.send(None)
    with suppress(ChildProcessError):
        os.waitpid(worker.pid, 0)
    worker.pid = 0
    worker.calls.close()


def split_work(count: int, work: Callable[[int], T], *, what: str, allowed: WorkersAllowed = capacity.split_slots,
               prepare: Callable[[], Callable[[], None] | None] = lambda: None) -> list[T]:
    """``[work(0), …, work(count - 1)]``, worked on by several processes split off from this one.

    ``prepare`` runs once in each process; what it returns is called after every few items. An error of ``work`` is
    raised here. A process that ends without an answer fails the whole call: no item is left out.
    """
    if count == 0:
        return []
    size = max(1, min(16, count // 256))
    waiting = deque(range(count))
    results: dict[int, T] = {}
    workers: list[_Worker] = []
    added = -_ADD_SECONDS
    failed = True
    gc.collect()
    gc.freeze()
    try:
        while len(results) < count:
            now = time.monotonic()
            wanted = len(workers)
            if waiting and now - added >= _ADD_SECONDS:
                added = now
                wanted = max(1, allowed(
                    len(workers), len(waiting), max([_START_BYTES, *(worker.memory for worker in workers)])))
                more = min(wanted - len(workers), len(waiting), _FIRST_WORKERS)
                for _ in range(more):
                    workers.append(_start(work, prepare, workers))
            for worker in list(workers):
                if worker.items:
                    continue
                if not waiting or len(workers) > max(1, wanted):
                    workers.remove(worker)
                    _stop(worker, kill=False)
                    continue
                worker.items = [waiting.popleft() for _ in range(min(size, len(waiting)))]
                with suppress(ConnectionError):  # A worker that is gone shows when its answer is read.
                    worker.calls.send(worker.items)
            by_call = {worker.calls: worker for worker in workers}
            for calls in wait(list(by_call), timeout=_ADD_SECONDS):
                worker = by_call[calls]
                try:
                    answer = worker.calls.recv()
                except (EOFError, ConnectionError):
                    raise ChildProcessError(
                        f"a process that worked on {what} ended without an answer ({_ended(worker)})") from None
                if answer[0] == "failed":
                    from appsec_review.retrieval.worker_process import unpacked_error
                    raise unpacked_error(answer[1])
                _, done, worker.memory = answer
                for item, result in done:
                    results[item] = result
                    work_finished()
                worker.items = []
        failed = False
    finally:
        for worker in workers:
            _stop(worker, kill=failed)
        gc.unfreeze()
    account(what, map(str, range(count)), done=map(str, results))
    return [results[item] for item in range(count)]


def _reset(assembler: Any) -> None:
    assembler.bound_counts, assembler.extra_gaps, assembler.unit_contexts = Counter(), [], {}


class SplitAssembler:
    """Builds packages with an ``_Assembler`` in several processes; every result is that of one process."""

    def __init__(self, assembler: Any, split: SplitBuild, listed: frozenset[str]) -> None:
        self._assembler = assembler
        self._split = split
        self._listed = listed
        #: The ids of ``listed`` that some package carries.
        self.delivered: set[str] = set()

    def _run(self, count: int, build: Callable[[int], Any], *, what: str) -> list[Any]:
        core = self._split.open_core() if self._split.open_core is not None else None
        reads = getattr(self._assembler.slice_sources, "read_through", None)

        def prepare() -> Callable[[], None] | None:
            if core is None or not callable(reads):
                return None
            core.renew_connection_state()
            core.log.hold_lookups()
            reads(core)
            return core.log.flush_lookups

        try:
            return split_work(count, build, what=what, allowed=self._split.allowed, prepare=prepare)
        finally:
            if core is not None:
                core.close()

    def _publish(self, built: Sequence[Any]) -> tuple[list[Any], list[Any], set[str], list[Any], Counter[str]]:
        """In a worker: put the packages on disk and keep what the parent needs of them."""
        from appsec_review.review.packages import publish_body

        contexts = self._assembler.unit_contexts
        for unit_context in contexts.values():
            publish_body(self._split.out_dir / unit_context.path, unit_context.body,
                         f"unit context differs from its reassembly: {unit_context.unit_key}")
        rows = []
        carried: set[str] = set()
        for package in built:
            publish_body(self._split.out_dir / "packages" / f"{package.package_id}.json", package.body,
                         f"package differs from its reassembly: {package.package_id}")
            rows.append((package.entry(), package.lead_ids,
                         None if package.unit_context is None else package.unit_context.entry()))
            if self._listed:
                carried.update(self._listed.intersection(entry["id"] for entry in package.resolved()["context"]))
        return (rows, [(key, value.entry()) for key, value in contexts.items()], carried,
                self._assembler.extra_gaps, self._assembler.bound_counts)

    def _merge(self, result: tuple[list[Any], list[Any], set[str], list[Any], Counter[str]], cache: Any) -> list[Any]:
        from appsec_review.review.packages import StoredPackage, StoredUnitContext

        rows, contexts, carried, gaps, bounds = result
        out_dir = self._split.out_dir
        self._assembler.unit_contexts.update(
            (key, StoredUnitContext.from_entry(entry, out_dir, cache)) for key, entry in contexts)
        self._assembler.extra_gaps.extend(gaps)
        self._assembler.bound_counts.update(bounds)
        self.delivered |= carried
        return [StoredPackage(
            entry["package_id"], entry["kind"], entry["lane"], entry["lead_family"], entry["partition_key"],
            tuple(lead_ids), entry["unit_key"], entry["sha256"], entry["bytes"],
            out_dir / "packages" / f"{entry['package_id']}.json",
            None if context is None else StoredUnitContext.from_entry(context, out_dir, cache),
        ) for entry, lead_ids, context in rows]

    def consolidate_lead_groups(self, groups: Sequence[tuple[Any, ...]]) -> list[tuple[Any, ...]]:
        """``_Assembler.consolidate_lead_groups`` of ``groups``."""
        sites = self._assembler.code_sites(groups)
        if len(sites) < self._split.min_items:
            return self._assembler.consolidate_lead_groups(groups)
        self._assembler.graph.function_headers()
        keys = {}
        for found in self._run(len(sites), lambda index: self._assembler.code_keys(*sites[index]),
                               what="functions of leads"):
            keys.update(found)
        return self._assembler.consolidate_lead_groups(groups, keys)

    def lead_packages(self, groups: Sequence[tuple[Any, ...]]) -> tuple[list[tuple[Any, ...]], list[Any]]:
        """``_Assembler.finding_leads_packages`` of ``groups``."""
        def build(index: int) -> Any:
            _reset(self._assembler)
            final, built = self._assembler.finding_leads_packages([groups[index]])
            return [len(group) for group in final], self._publish(built)

        final_groups: list[tuple[Any, ...]] = []
        packages: list[Any] = []
        cache = _cache()
        for group, (sizes, result) in zip(
                groups, self._run(len(groups), build, what="lead packages"), strict=True):
            start = 0
            for size in sizes:
                final_groups.append(group[start:start + size])
                start += size
            packages.extend(self._merge(result, cache))
        return final_groups, packages

    def hunt_packages(self, count: int, hunts: Callable[[int], Sequence[Any]]) -> list[Any]:
        """The packages of ``hunts(0)``, …, ``hunts(count - 1)``."""
        def build(index: int) -> Any:
            _reset(self._assembler)
            return self._publish(hunts(index))

        cache = _cache()
        return [package for result in self._run(count, build, what="hunt packages")
                for package in self._merge(result, cache)]


def _cache() -> Any:
    from appsec_review.review.packages import UnitContextCache
    return UnitContextCache()


__all__ = ["MIN_ITEMS", "SplitAssembler", "SplitBuild", "WorkersAllowed", "split_work"]
