"""Which failures of one package say something about this system, and which about the review."""
from __future__ import annotations

from concurrent.futures.process import BrokenProcessPool
import errno
import json
import sqlite3
import subprocess
from urllib.error import URLError
from urllib.request import Request

import pytest

from appsec_review.inference import anthropic_api
from appsec_review.inference.errors import (
    ExecutionLimit, ModelCancelled, ModelOutputError, ProviderError, is_provider_outage, is_system_fault,
    process_limit_error, shows_machine_fault,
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


@pytest.mark.parametrize("number", (
    errno.ENOMEM, errno.EMFILE, errno.ENFILE, errno.ENOSPC, errno.EDQUOT, errno.EIO, errno.ESTALE, errno.ENOTCONN,
    errno.ENOBUFS, errno.ENOLCK,
), ids=errno.errorcode.get)
def test_a_fault_of_the_machine_shows_through_the_error_that_wraps_it(number) -> None:
    fault = OSError(number, "a fault of the machine")
    assert shows_machine_fault(fault)
    assert is_system_fault(_caused_by(RetrievalGap("no index"), fault))


@pytest.mark.parametrize("number", (errno.ENOTCONN, errno.ENOBUFS), ids=errno.errorcode.get)
def test_a_lost_connection_to_the_provider_is_an_outage_and_no_fault_of_the_machine(monkeypatch, number) -> None:
    def lost(*_args, **_kwargs):
        raise URLError(OSError(number, "the connection is gone"))

    monkeypatch.setattr(anthropic_api, "urlopen", lost)
    with pytest.raises(ProviderError) as caught:
        anthropic_api._read_response(Request("https://provider.invalid"), 5, 100)
    assert is_provider_outage(caught.value)
