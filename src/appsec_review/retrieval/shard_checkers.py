"""Processes that check index shards, several at once; ``index._verified_shard_payloads`` uses them.

``sqlite3`` gives up the interpreter lock for every row it hands over, so threads of one process that check
shards together mostly wait for that lock. A process of its own has one. It is given a file and the
question its receipt is filed under, and it returns what the check returned or raised. Whatever goes on
the record stays with the calling process: digests, receipts, their locks and the validation context.

``python -m appsec_review.retrieval.shard_checkers SOCKET MEMORY PARENT`` is such a process. It is started as a new
program, not split off, so locks other threads hold at that moment don't matter and signed modules are
verified as in every other interpreter. It ends when the calling process ends or no longer needs it.
"""

from __future__ import annotations

import errno
from multiprocessing.connection import Connection
from multiprocessing.reduction import ForkingPickler
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Mapping

from appsec_review.retrieval.worker_process import limit_memory, packed_error, unpacked_error
from appsec_review.runtime import execution_safety, host_sizing
from appsec_review.start_refusal import shows_start_refusal, start_thread

# Below this size, starting processes costs about as much as they save.
PROCESS_MIN_BYTES = 32 * 1024 ** 2
_POLL_SECONDS = 1.0
_EXIT_SECONDS = 5.0  # How long a process that closed its socket may take to exit.

Request = tuple[Path, Path, str, str, Mapping[str, Any]]


def supported() -> bool:
    """Whether this system can hand a socket to another program; without it threads do the checks."""
    return os.name == "posix"


def _check(request: Request) -> Any:
    from appsec_review.retrieval import index

    return index._checked_payload(*request)


class _Ended(Exception):
    """A process ended without an answer."""


class _Closed(Exception):
    """The checks were ended while this one waited; what ended them is raised by the calling thread."""


class _Checker:
    def __init__(self, memory_bytes: int) -> None:
        ours, theirs = socket.socketpair()
        try:
            with theirs:
                self.process = subprocess.Popen(
                    [sys.executable, "-m", "appsec_review.retrieval.shard_checkers", str(theirs.fileno()),
                     str(memory_bytes), str(os.getpid())],
                    stdin=subprocess.DEVNULL, pass_fds=(theirs.fileno(),))
        except BaseException:
            ours.close()
            raise
        self._calls = Connection(ours.detach())

    def ask(self, request: Request) -> tuple[str, Any]:
        try:
            self._calls.send(request)
            while not self._calls.poll(_POLL_SECONDS):
                execution_safety.check_running()
                # A process another thread split off meanwhile may hold a copy of the socket, and then the
                # socket does not report the end.
                if self.process.poll() is not None and not self._calls.poll(0):
                    raise EOFError
            return self._calls.recv()
        except (EOFError, OSError) as error:
            raise _Ended from error

    def end(self, exit_seconds: float = 0) -> int:
        """End the process and return its exit code, its own one if it exits within ``exit_seconds``."""
        try:
            self.process.wait(exit_seconds)
        except subprocess.TimeoutExpired:
            self.process.kill()
        self._calls.close()
        return self.process.wait()


class ShardCheckers:
    """The processes of one pool of threads. Each thread uses one at a time, so there are never more of them."""

    def __init__(self, pool: str, kind: host_sizing.Kind) -> None:
        self._pool, self._kind = pool, kind
        self._lock = threading.Lock()
        self._idle: list[_Checker] = []
        self._busy: set[_Checker] = set()
        self._closed = False

    def check(self, request: Request) -> Any:
        """What ``index._checked_payload`` returns or raises for ``request``."""
        for last_attempt in (False, True):
            checker = self._take()
            if checker is None:
                return _check(request)
            try:
                state, value = checker.ask(request)
            except _Ended:
                status = self._drop(checker, _EXIT_SECONDS)
                self._stop_if_closed()
                if last_attempt:
                    raise RuntimeError(f"the process that checks index shard {request[1].name} ended twice "
                                       f"without a result (exit code {status})") from None
                continue
            except BaseException:
                self._drop(checker)  # Its answer would be taken for that of the next shard.
                raise
            with self._lock:
                closed = self._closed
                self._busy.discard(checker)
                if not closed:
                    self._idle.append(checker)
            if closed:
                checker.end()
            if state == "checked":
                return value
            error = unpacked_error(value)
            if not isinstance(error, MemoryError):
                raise error
            host_sizing.one_worker(self._pool, self._kind, 1,
                                   f"a shard needs more than the {self._kind.worker_bytes >> 20} MiB one process may use")
            return _check(request)
        raise AssertionError("unreachable")

    def close(self) -> None:
        """End every process at once. A thread that still waits for one gets no result."""
        with self._lock:
            self._closed = True
            idle, self._idle = self._idle, []
            for checker in self._busy:
                checker.process.kill()  # The thread that uses it does the rest.
        for checker in idle:
            checker.end()

    def _stop_if_closed(self) -> None:
        if self._closed:
            raise _Closed

    def _take(self) -> _Checker | None:
        """An idle process or a new one; None if the machine has no room for another."""
        with self._lock:
            self._stop_if_closed()
            if self._idle:
                checker = self._idle.pop()
                self._busy.add(checker)
                return checker
        try:
            checker = _Checker(self._kind.worker_bytes)
        except OSError as error:
            if error.errno == errno.ENOMEM or shows_start_refusal(error):
                return None
            raise
        with self._lock:
            if not self._closed:
                self._busy.add(checker)
                return checker
        checker.end()
        raise _Closed

    def _drop(self, checker: _Checker, exit_seconds: float = 0) -> int:
        status = checker.end(exit_seconds)
        with self._lock:
            self._busy.discard(checker)  # Only now, so that ``close`` can cut the wait short.
        return status


def _end_with(parent: int) -> None:
    while os.getppid() == parent:
        time.sleep(_POLL_SECONDS)
    os._exit(0)


def serve(socket_fd: int, memory_bytes: int, parent: int) -> None:
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # The calling process decides when checks stop.
    # Without this thread the end of the calling process is only noticed between two checks.
    start_thread(threading.Thread(target=_end_with, args=(parent,), daemon=True))
    limit_memory(memory_bytes)
    calls = Connection(socket_fd)
    while True:
        request = calls.recv()
        # What ``Connection.send`` does, but packed before the first byte is sent: a result that fits the
        # limit and cannot be packed within it is a failure like any other, and never half an answer.
        try:
            answer = ForkingPickler.dumps(("checked", _check(request)))
        except Exception as error:  # noqa: BLE001 - the calling thread raises it
            answer = ForkingPickler.dumps(("failed", packed_error(error.with_traceback(None))))
        calls.send_bytes(answer)
        del request, answer


if __name__ == "__main__":
    try:
        serve(*map(int, sys.argv[1:]))
    except (EOFError, ConnectionError):
        pass  # The calling process is gone.
