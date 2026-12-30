"""What counts as a fault of this machine, and what as odd content of the target (``machine_faults``)."""
from concurrent.futures.process import BrokenProcessPool
import errno
import gzip
import sqlite3
import zlib

import pytest

from appsec_review.machine_faults import MachineFault, raise_machine_fault, shows_machine_fault
from appsec_review.retrieval.core import RetrievalGap
from appsec_review.retrieval.worker_process import packed_error, unpacked_error
from appsec_review.retrieval.workers import LookupLost, LookupUnanswered

FAULTS = [
    OSError(errno.EMFILE, "too many open files"), OSError(errno.ENFILE, "file table overflow"),
    OSError(errno.EIO, "input/output error"), OSError(errno.ENOSPC, "no space left"), OSError(errno.ENOMEM, "no memory"),
    MemoryError(), RuntimeError("can't start new thread"), BrokenProcessPool("a worker died"),
    ChildProcessError("the reader ended"), LookupLost("its worker process ended twice"), MachineFault("no room"),
    sqlite3.OperationalError("disk I/O error"), sqlite3.OperationalError("unable to open database file"),
]
CONTENT = [
    FileNotFoundError(errno.ENOENT, "no such file"), PermissionError(errno.EACCES, "refused"),
    NotADirectoryError(errno.ENOTDIR, "not a directory"), OSError(errno.ELOOP, "too many links"),
    OSError(errno.ENAMETOOLONG, "name too long"), OSError(errno.EINVAL, "invalid"), OSError("no such file"),
    gzip.BadGzipFile("not a gzip file"), zlib.error("bad data"), UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad byte"),
    ValueError("too large"), KeyError("path"), RuntimeError("docker unavailable"),
    sqlite3.OperationalError("interrupted"), sqlite3.DatabaseError("file is not a database"),
    RetrievalGap("query time limit"), LookupUnanswered("overrun", "over the time limit"),
]


@pytest.mark.parametrize("error", FAULTS, ids=lambda error: repr(error)[:40])
def test_a_fault_of_the_machine_is_raised_as_it_is_and_when_another_error_wraps_it(error):
    with pytest.raises(type(error)) as raised:
        raise_machine_fault(error)
    assert raised.value is error
    try:
        raise ValueError("the source could not be read") from error
    except ValueError as caught:
        outer = caught
    with pytest.raises(MachineFault, match=type(error).__name__) as wrapped:
        raise_machine_fault(outer)
    assert wrapped.value.__cause__ is outer


@pytest.mark.parametrize("error", CONTENT, ids=lambda error: repr(error)[:40])
def test_odd_content_is_left_to_the_caller(error):
    assert raise_machine_fault(error) is None
    outer = ValueError("the source could not be read")
    outer.__cause__ = error
    assert not shows_machine_fault(outer)


def test_an_error_that_replaced_a_fault_on_purpose_does_not_show_it():
    try:
        try:
            raise OSError(errno.EMFILE, "too many open files")
        except OSError:
            raise ValueError("not in the snapshot") from None
    except ValueError as caught:
        assert not shows_machine_fault(caught)


def test_a_fault_in_a_group_of_errors_is_found():
    assert shows_machine_fault(ExceptionGroup("two reads", [ValueError("odd"), OSError(errno.EIO, "disk")]))
    assert not shows_machine_fault(ExceptionGroup("two reads", [ValueError("odd"), KeyError("path")]))


def test_a_lost_lookup_is_still_one_after_another_process_named_it():
    lost = unpacked_error(packed_error(LookupLost("its worker process ended twice")))
    assert isinstance(lost, LookupLost) and shows_machine_fault(lost)
