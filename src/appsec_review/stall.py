"""A clock for a review stage that ends when nothing finishes any more, however long it runs in total."""
from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
import os
import threading
import time
from weakref import WeakSet

MAX_OUTAGE = 30     # provider failures in a row, over all requests, that end the dispatch

# A review job has a process to itself, so every clock here belongs to the same stage.
_CLOCKS: WeakSet[StallClock] = WeakSet()
_CLOCKS_LOCK = threading.Lock()
_refusals = 0


def _after_fork() -> None:
    """A forked child has none of the parent's threads: no stage of its own yet, and nobody to free a lock."""
    global _CLOCKS, _CLOCKS_LOCK, _refusals
    _CLOCKS, _CLOCKS_LOCK, _refusals = WeakSet(), threading.Lock(), 0


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)


class StallClock:
    """Expires when no ``progress()`` was reported for ``limit_seconds``. Safe to share between threads.

    An expiry that a caller has seen is final: work was already given up because of it. Paused time does not
    count, and pauses nest.
    """

    def __init__(self, limit_seconds: float, clock: Callable[[], float] = time.monotonic, *,
                 remaining: float | None = None) -> None:
        if isinstance(limit_seconds, bool) or not limit_seconds > 0:
            raise ValueError("stall limit must be positive")
        self.limit_seconds = limit_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._seen = clock()
        self._deadline = self._seen + (limit_seconds if remaining is None else remaining)
        self._expired = False
        with _CLOCKS_LOCK:
            self._pauses = _refusals
            _CLOCKS.add(self)

    def _advance(self) -> float:
        now = max(self._seen, self._clock())
        if self._pauses and not self._expired:
            self._deadline += now - self._seen
        self._seen = now
        return now

    def progress(self) -> None:
        with self._lock:
            now = self._advance()
            if not self._expired:
                self._deadline = now + self.limit_seconds

    def pause(self) -> None:
        with self._lock:
            self._advance()
            self._pauses += 1

    def resume(self) -> None:
        with self._lock:
            if self._pauses == 0:
                raise RuntimeError("stall clock is not paused")
            self._advance()
            self._pauses -= 1

    def remaining(self) -> float:
        with self._lock:
            now = self._advance()
            left = self._deadline - now
            self._expired = self._expired or left <= 0
            return 0.0 if self._expired else left

    def expired(self) -> bool:
        return self.remaining() <= 0

    def deadline(self) -> float:
        """The clock reading at which it expires if nothing finishes from now on."""
        with self._lock:
            self._advance()
            return self._deadline


def work_finished() -> None:
    """Report a finished piece of work of this process to every stall clock in it.

    Only for work that got done: a call that ran into its time limit must not keep a hanging stage alive.
    """
    with _CLOCKS_LOCK:
        for clock in _CLOCKS:
            clock.progress()


@contextmanager
def provider_refusing() -> Iterator[None]:
    """Stop every stall clock of this process while a model provider itself refuses calls.

    Any number of threads may be inside at once; the clocks run again when the last one leaves. A clock created
    in the meantime is stopped as well. The caller must bound how long it stays inside.
    """
    global _refusals
    with _CLOCKS_LOCK:
        _refusals += 1
        for clock in _CLOCKS:
            clock.pause()
    try:
        yield
    finally:
        with _CLOCKS_LOCK:
            _refusals -= 1
            for clock in _CLOCKS:
                clock.resume()


__all__ = ["MAX_OUTAGE", "StallClock", "provider_refusing", "work_finished"]
