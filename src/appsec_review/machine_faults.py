"""Tell a fault of this machine from odd target content.

A missing, unreadable, oversized or oddly named file is a fact about the target and gets a named answer. Too many
open files, no memory, a failing disk or a lost process says nothing about the target: read as "no source" or "not
found" it would become a false statement about the code. It is raised, so that the step runs again.
"""
from __future__ import annotations

from collections.abc import Iterator
from concurrent.futures import BrokenExecutor
from contextlib import contextmanager
import errno
import sqlite3

from appsec_review.start_refusal import shows_start_refusal

# Not EACCES, ENOENT, ELOOP, ENAMETOOLONG and the like: they describe the file. EAGAIN also means that a lock is
# taken; ``shows_start_refusal`` knows when it is a shortage.
_ERRNOS = frozenset({
    errno.ENOMEM, errno.EMFILE, errno.ENFILE, errno.ENOSPC, errno.EDQUOT, errno.EIO, errno.ESTALE, errno.ENOTCONN,
    errno.ENOBUFS, errno.ENOLCK,
})
_SQLITE_TEXTS = ("disk i/o error", "database or disk is full", "unable to open database file")


class MachineFault(RuntimeError):
    """A fault of the machine that our own code named. No handler of unreadable content catches it."""


def _chain(error: BaseException) -> Iterator[BaseException]:
    seen: set[int] = set()
    pending: list[BaseException | None] = [error]
    while pending:
        item = pending.pop()
        if item is None or id(item) in seen:
            continue
        seen.add(id(item))
        yield item
        pending.extend((None if item.__suppress_context__ else item.__context__, item.__cause__))
        if isinstance(item, BaseExceptionGroup):
            pending.extend(item.exceptions)


def _is_fault(item: BaseException) -> bool:
    return (
        isinstance(item, (MachineFault, MemoryError, ChildProcessError, BrokenExecutor))
        or (isinstance(item, OSError) and item.errno in _ERRNOS)
        or (isinstance(item, sqlite3.Error) and str(item).lower().startswith(_SQLITE_TEXTS))
        or shows_start_refusal(item)
    )


def shows_machine_fault(error: BaseException) -> bool:
    """Whether the error, or what it was raised from, is a fault of this machine."""
    return any(map(_is_fault, _chain(error)))


def raise_machine_fault(error: BaseException) -> None:
    """Raise the error if it shows a fault of this machine, else return so that the caller can give its named answer.

    For the start of a handler of unreadable content. An error that only wraps the fault is raised as
    ``MachineFault``: as the ``ValueError`` it is, the next such handler would take it for content.
    """
    fault = next(filter(_is_fault, _chain(error)), None)
    if fault is error:
        raise error
    if fault is not None:
        raise MachineFault(f"{type(fault).__name__}: {fault}") from error


@contextmanager
def suppress_unless_machine_fault() -> Iterator[None]:
    """``contextlib.suppress(Exception)`` for a read that may fail on odd content, but not on this machine."""
    try:
        yield
    except Exception as exc:
        raise_machine_fault(exc)
