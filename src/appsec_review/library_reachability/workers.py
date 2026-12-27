"""Worker processes of the library analysis end with the process that started them."""

from __future__ import annotations

from collections.abc import Callable
from multiprocessing import parent_process
from multiprocessing.connection import wait
import os
import threading


def start(initializer: Callable | None = None, arguments: tuple = ()) -> None:
    """The first thing a pool worker does. A worker whose starter was killed would wait for work forever."""
    if (parent := parent_process()) is not None:
        threading.Thread(target=_end_with, args=(parent,), daemon=True).start()
    if initializer is not None:
        initializer(*arguments)


def _end_with(parent) -> None:  # noqa: ANN001 - multiprocessing has no public name for this type
    # The sentinel is enough on Windows, where the parent's id never changes. On Linux a process forked later
    # can hold it open, so a new parent id ends the wait as well.
    first = os.getppid()
    while not wait([parent.sentinel], 2) and os.getppid() == first:
        pass
    os._exit(1)


__all__ = ["start"]
