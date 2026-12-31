"""Read one compiler output file in a process of its own, so a file that takes too long ends alone.

A pattern that backtracks on one unusual line keeps the interpreter busy without end: no exception, no
result, and a thread cannot be stopped. The kernel ends the reading process instead, and the caller
records that file as a gap and goes on with the next one.
"""

from __future__ import annotations

from collections.abc import Callable
import multiprocessing
import signal
import threading
from typing import Any

from appsec_review.start_refusal import start_process

# Processor time, so that a busy host does not decide which files are read. The slowest
# file seen so far takes under 5 seconds.
CPU_SECONDS = 120
# Only for a process that waits without using the processor.
WALL_SECONDS = 1200
# One start at a time. filelock, which Dagster loads, refuses a fork while another thread is forking, and a
# process started between another reader's pipe and its start would keep that pipe open.
_STARTING = threading.Lock()


class ReaderStopped(Exception):
    """The reading process ended without a result; the message says why."""


def _limit_this_process(cpu_seconds: int, wall_seconds: int) -> None:
    import resource
    for number in (signal.SIGXCPU, signal.SIGALRM):
        signal.signal(number, signal.SIG_DFL)
    hard = resource.getrlimit(resource.RLIMIT_CPU)[1]
    resource.setrlimit(resource.RLIMIT_CPU, (
        cpu_seconds if hard == resource.RLIM_INFINITY else min(cpu_seconds, hard), hard))
    resource.setrlimit(resource.RLIMIT_CORE, (0, resource.getrlimit(resource.RLIMIT_CORE)[1]))
    signal.alarm(wall_seconds)


def _read(sender: Any, cpu_seconds: int, wall_seconds: int, reader: Callable[..., Any],
          args: tuple[Any, ...], kwargs: dict[str, Any]) -> None:
    _limit_this_process(cpu_seconds, wall_seconds)
    try:
        answer = (True, reader(*args, **kwargs))
    except Exception as exc:  # noqa: BLE001 - raised again in the calling process
        answer = (False, exc)
    sender.send(answer)
    sender.close()


def read_within_limit(reader: Callable[..., Any], *args: Any, cpu_seconds: int | None = None,
                      wall_seconds: int | None = None, **kwargs: Any) -> Any:
    """``reader(*args, **kwargs)`` from a separate process; ``ReaderStopped`` when it ended without a result.

    An exception of the reader itself is raised here unchanged. Without ``fork`` there is no limit.
    """
    if "fork" not in multiprocessing.get_all_start_methods():
        return reader(*args, **kwargs)
    cpu_seconds = CPU_SECONDS if cpu_seconds is None else cpu_seconds
    wall_seconds = WALL_SECONDS if wall_seconds is None else wall_seconds
    context = multiprocessing.get_context("fork")
    with _STARTING:
        receiver, sender = context.Pipe(duplex=False)
        process = context.Process(target=_read, daemon=True,
                                  args=(sender, cpu_seconds, wall_seconds, reader, args, kwargs))
        with sender:
            start_process(process)
    with receiver:
        try:
            succeeded, value = receiver.recv()
        except EOFError:
            process.join()
            raise ReaderStopped(_reason(process.exitcode, cpu_seconds, wall_seconds)) from None
        finally:
            if process.is_alive():
                process.join(5)
            if process.is_alive():
                process.kill()
            process.join()
    if succeeded:
        return value
    raise value


def _reason(exit_code: int | None, cpu_seconds: int, wall_seconds: int) -> str:
    if exit_code == -signal.SIGXCPU:
        return f"reading stopped after {cpu_seconds} seconds of processor time"
    if exit_code == -signal.SIGALRM:
        return f"reading stopped after {wall_seconds} seconds"
    return f"the reading process ended without a result (exit {exit_code})"
