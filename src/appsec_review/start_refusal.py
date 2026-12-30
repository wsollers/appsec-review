"""Recognise that this machine refused to start another process or thread, and thread pools that live with it.

The limit on processes and threads is shared by everything in the container. A refusal says nothing about the work
that needed the start: it is a local shortage that ends when other processes or threads do.
"""
from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
import errno
from multiprocessing.process import BaseProcess
import os
from queue import Empty
import threading
import time
from types import TracebackType

_MARKERS = (
    "can't start new thread",
    "can't spawn worker thread",
    "failed to spawn thread",
    "pthread_create",
    "fork: resource temporarily unavailable",
)
# EAGAIN also means that a lock is taken or a pipe is empty; only where a process starts is it this shortage.
_STARTING_MODULES = frozenset({
    "subprocess", "multiprocessing.popen_fork", "multiprocessing.popen_spawn_posix", "multiprocessing.util",
})
_FIRST_THREAD_SECONDS = 300.0
_RETRY_SECONDS = 0.5
_ONE_START = threading.Lock()


def _after_fork() -> None:
    global _ONE_START
    _ONE_START = threading.Lock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)


def names_start_refusal(text: str) -> bool:
    lowered = text.lower()
    return any(marker in lowered for marker in _MARKERS)


def _raised_while_starting(trace: TracebackType | None) -> bool:
    while trace is not None:
        if trace.tb_frame.f_globals.get("__name__") in _STARTING_MODULES:
            return True
        trace = trace.tb_next
    return False


def shows_start_refusal(error: BaseException) -> bool:
    """Whether this one exception, without its causes, reports a refused start."""
    if isinstance(error, OSError) and error.errno == errno.EAGAIN and _raised_while_starting(error.__traceback__):
        return True
    known = isinstance(error, (RuntimeError, OSError)) or type(error).__module__.startswith("copilot")
    return known and names_start_refusal(str(error))


def start_thread(thread: threading.Thread) -> bool:
    """Start a helper thread its owner can do without for now; False when the machine refused it."""
    try:
        thread.start()
    except RuntimeError as error:
        if not shows_start_refusal(error):
            raise
        return False
    return True


def start_process(process: BaseProcess) -> None:
    """Start ``process`` while no other thread starts one through here.

    ``filelock``, which Dagster loads, refuses every fork with a RuntimeError while another thread is forking.
    """
    with _ONE_START:
        process.start()


def _run_task(fn: Callable, args: tuple, kwargs: dict):
    from appsec_review.inference.recording import answers_handled

    with answers_handled():
        return fn(*args, **kwargs)


class SteadyThreadPoolExecutor(ThreadPoolExecutor):
    """A thread pool that goes on with the threads it has when the machine refuses another one.

    The task stays queued for a thread that becomes free. Only a pool without any thread waits for its first.
    """

    def _adjust_thread_count(self) -> None:
        try:
            super()._adjust_thread_count()
        except RuntimeError as error:
            if not shows_start_refusal(error):
                raise

    def submit(self, fn: Callable, /, *args, **kwargs) -> Future:
        future = super().submit(_run_task, fn, args, kwargs)
        # Outside the pool's own lock: that one also blocks every other pool of the process.
        deadline = time.monotonic() + _FIRST_THREAD_SECONDS
        while not self._threads and not future.done():
            if time.monotonic() >= deadline:
                self._give_up()
                raise RuntimeError("can't start new thread: a pool did not get its first thread")
            time.sleep(_RETRY_SECONDS)
            with self._shutdown_lock:
                self._adjust_thread_count()
        return future

    def _give_up(self) -> None:
        while True:
            try:
                item = self._work_queue.get_nowait()
            except Empty:
                return
            if item is not None:
                item.future.cancel()
