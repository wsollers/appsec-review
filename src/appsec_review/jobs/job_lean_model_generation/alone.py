"""Follow one program in a process of its own, so that one which needs too much time or memory ends alone.

What normally stops a program that is too large is the number of steps, because that is the same on every host.
These limits only make sure that the job goes on if the steps say nothing about what a program costs.
"""

from __future__ import annotations

from collections.abc import Callable
import multiprocessing
from typing import TypeVar

from appsec_review.jobs.job_cpp_compiled_analysis.reader_process import ReaderStopped, read_within_limit
from appsec_review.lean.extract.object_access import Unfollowed

T = TypeVar("T")
#: The process may wait this many times as long as it may compute, because the host can be busy.
WAITING = 3


def alone(step: Callable[[], T], seconds: int, memory_mb: int) -> T:
    """What ``step`` returns, or ``Unfollowed`` with the limit that it went over. ``memory_mb`` is what it may use in
    addition to what this process has already loaded. A host that cannot set these limits follows no program."""
    if "fork" not in multiprocessing.get_all_start_methods():
        raise Unfollowed("this host cannot limit the time and memory that following every pointer in it takes")

    def limited() -> T:
        import resource  # Only Linux has it, and this module is also imported to read the job's settings.

        soft, hard = resource.getrlimit(resource.RLIMIT_AS)
        with open("/proc/self/statm", encoding="ascii") as sizes:
            loaded = int(sizes.read().split()[0]) * resource.getpagesize()
        most = loaded + memory_mb * 2**20
        resource.setrlimit(resource.RLIMIT_AS, (most if hard == resource.RLIM_INFINITY else min(most, hard), hard))
        try:
            return step()
        except MemoryError:
            pass  # Everything the step held is given back before the answer is sent.
        finally:
            resource.setrlimit(resource.RLIMIT_AS, (soft, hard))
        raise Unfollowed(f"following every pointer in it took more than {memory_mb} MB of memory")

    try:
        return read_within_limit(limited, cpu_seconds=seconds, wall_seconds=WAITING * seconds)
    except ReaderStopped as error:
        raise Unfollowed(f"following every pointer in it was given up: {error}") from None
