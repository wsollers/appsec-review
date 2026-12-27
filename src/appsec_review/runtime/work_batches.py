"""Run a queue of batches side by side, asking for room before each new batch starts.

``slots(live, waiting)`` answers how many batches may run at the same time right now; ``live`` run already and
``waiting`` have not started. It is asked again before every start and while batches run, so the answer may follow
the load of the machine and the providers. The queue always moves: with nothing running, one batch starts whatever
the answer is. Every item that came to its end is reported to the stall clocks of the stage.
"""
from __future__ import annotations

from collections import deque
from collections.abc import Callable, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, wait
from typing import Any, TypeVar

from appsec_review.runtime.capacity import Slots, model_slots
from appsec_review.stall import work_finished
from appsec_review.storage.shared import PublicationThreadPoolExecutor

Item = TypeVar("Item")
Work = TypeVar("Work")
Result = TypeVar("Result")

_ASK_AGAIN_SECONDS = 2.0
#: Started items kept until their turn to finish, per item that may run: a slow first item holds the memory of these.
_HELD_PER_SLOT = 4
#: Threads are created on demand; ``slots`` decides how many are in use.
_THREAD_CEILING = 4096


#: Follows the job's capacity dispatcher; without one, the number of calls it would start with.
default_slots: Slots = model_slots


def nothing() -> None:
    """The default for a callback nobody asked for."""


def _limit_threads(pool: PublicationThreadPoolExecutor, busy: int) -> None:
    """Have the pool create no more threads than are ``busy`` with its next task.

    A thread whose task has just ended isn't idle for the pool yet. Without this the pool would create one more
    thread each time that happens, and keep them all until the queue is empty.
    """
    pool._max_workers = busy


def run_batches(items: Sequence[Item], run: Callable[[int, Item], Result], *, slots: Slots = default_slots,
                name: str = "batch") -> list[Result]:
    """``run(number, item)`` for every item (numbers from 1), results in queue order; the first error stops the queue."""
    if not items:
        return []
    results: dict[int, Any] = {}
    live: dict[Future, int] = {}
    started = 0
    with PublicationThreadPoolExecutor(max_workers=len(items), thread_name_prefix=name) as pool:
        try:
            while started < len(items) or live:
                while started < len(items) and (
                        not live or len(live) < slots(len(live), len(items) - started)):
                    _limit_threads(pool, len(live) + 1)
                    live[pool.submit(run, started + 1, items[started])] = started
                    started += 1
                timeout = _ASK_AGAIN_SECONDS if started < len(items) else None
                for future in wait(live, timeout=timeout, return_when=FIRST_COMPLETED).done:
                    results[live.pop(future)] = future.result()
                    work_finished()
        except BaseException:
            for future in live:
                future.cancel()
            raise
    return [results[index] for index in range(len(items))]


def drain_queue(queue: Any, prepare: Callable[[Item], Work], run: Callable[[Work], Any],
                finish: Callable[[Item, Work], None], *, slots: Slots | None, name: str = "queue",
                failed: Callable[[], None] = nothing) -> None:
    """Work through ``queue`` until it is empty, holding only the items near its head in memory.

    ``queue`` is a ``deque`` or a ``long_queue.LongQueue``.
    ``run(work)`` runs on worker threads. ``prepare(item)`` and ``finish(item, work)`` run on the calling thread, in
    queue order, so the outcome doesn't depend on timing; ``finish`` may append follow-up items to ``queue``.
    The first error calls ``failed()`` and ends the queue. Without ``slots`` everything runs on the calling thread.
    """
    def end(item: Item, work: Work) -> None:
        finish(item, work)
        work_finished()

    if slots is None:
        while queue:
            item = queue.popleft()
            work = prepare(item)
            run(work)
            end(item, work)
        return
    held: deque[tuple[Item, Work, Future]] = deque()
    with PublicationThreadPoolExecutor(max_workers=_THREAD_CEILING, thread_name_prefix=name) as pool:
        try:
            while queue or held:
                while queue:
                    live = sum(not future.done() for *_, future in held)
                    room = slots(live, len(queue))
                    if held and (live >= room or len(held) >= _HELD_PER_SLOT * max(1, room)):
                        break
                    item = queue.popleft()
                    work = prepare(item)
                    _limit_threads(pool, live + 1)
                    held.append((item, work, pool.submit(run, work)))
                running = {future for *_, future in held if not future.done()}
                if running:
                    wait(running, timeout=_ASK_AGAIN_SECONDS if queue else None, return_when=FIRST_COMPLETED)
                for *_, future in held:
                    if future.done():
                        future.result()
                while held and held[0][2].done():
                    item, work, _future = held.popleft()
                    end(item, work)
        except BaseException:
            failed()
            for *_, future in held:
                future.cancel()
            raise


__all__ = ["Slots", "default_slots", "drain_queue", "nothing", "run_batches"]
