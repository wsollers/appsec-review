"""Which failures of one package say something about this system, and which about the review."""
from __future__ import annotations

from concurrent.futures.process import BrokenProcessPool
import errno
import json
import sqlite3
import subprocess

import pytest

from appsec_review.inference.errors import (
    ExecutionLimit, ModelCancelled, ModelOutputError, ProviderError, is_system_fault, process_limit_error,
)
from appsec_review.retrieval.core import RetrievalGap


def _caused_by(error: BaseException, cause: BaseException) -> BaseException:
    error.__cause__ = cause
    return error


class Unheard(Exception):
    pass


@pytest.mark.parametrize("error", [
    RuntimeError("can't start new thread"),
    BlockingIOError(errno.EAGAIN, "Resource temporarily unavailable"),
    process_limit_error(),
    MemoryError(),
    OSError(errno.EMFILE, "Too many open files"),
    OSError(errno.ENOSPC, "No space left on device"),
    PermissionError(errno.EACCES, "Permission denied"),
    FileNotFoundError(errno.ENOENT, "No such file or directory"),
    BrokenProcessPool("a worker ended"),
    ProviderError("The command line tool is missing", code="cli_unavailable"),
    sqlite3.OperationalError("database or disk is full"),
    TypeError("unexpected keyword"), KeyError("lost_key"), AttributeError("no such field"), ValueError("bad value"),
    Unheard(),
    _caused_by(ProviderError("The call ended"), OSError(errno.ENOMEM, "Cannot allocate memory")),
    _caused_by(RetrievalGap("no index"), OSError(errno.EMFILE, "Too many open files")),
    _caused_by(ProviderError("The call ended"), ExceptionGroup("workers", [ValueError("x"), MemoryError()])),
], ids=lambda error: type(error).__name__)
def test_a_fault_of_this_system(error) -> None:
    assert is_system_fault(error)


@pytest.mark.parametrize("error", [
    ProviderError("The provider is overloaded", retryable=True, code="rate_limit"),
    ProviderError("The model declined", code="content_filter"),
    TimeoutError("no answer in time"),
    subprocess.TimeoutExpired("cli", 60),
    ModelOutputError("not the agreed form"),
    _caused_by(ModelOutputError("not JSON"), json.JSONDecodeError("Expecting value", "", 0)),
    ExecutionLimit("model_token_cap"),
    RetrievalGap("no index for this package"),
    ModelCancelled("stopped by the operator"),
], ids=lambda error: type(error).__name__)
def test_a_named_gap_of_the_review_or_a_stop(error) -> None:
    assert not is_system_fault(error)
