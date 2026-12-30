"""A local model process that was killed is a fault of this machine, never a provider's network error."""
from __future__ import annotations

import subprocess
import sys
from types import SimpleNamespace

import pytest

from appsec_review.inference import _copilot_worker as worker, claude_cli
from appsec_review.inference.errors import (
    WORKER_DIED, ExecutionLimit, ModelTimeout, ProviderError, is_system_fault,
)


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(worker, "_EXIT_WAIT_SECONDS", 0.05)
    monkeypatch.setattr(worker, "_oom_kills", lambda: 3)


@pytest.fixture
def process():
    started = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    yield started
    started.kill()
    started.wait()


def _call(client, failure, *, before=None):
    current = worker._Worker()
    current.client = client

    async def operation():
        if before is not None:
            before()
        raise failure

    with pytest.raises(Exception) as raised:
        current.run(operation(), 5)
    return raised.value


LOST = {
    "reset": lambda: ConnectionResetError("reset"),
    "end of stream": lambda: EOFError("end of stream"),
    "session closed": lambda: ProviderError("session disconnected", code="network", retryable=True),
    "no answer in time": lambda: ModelTimeout("timed out"),
}


@pytest.mark.parametrize("failure", LOST.values(), ids=LOST)
def test_a_dead_process_is_a_system_fault(process, failure):
    def kill():
        process.kill()
        process.wait()

    error = _call(SimpleNamespace(_cli_process=process), failure(), before=kill)

    assert isinstance(error, ProviderError) and error.code == WORKER_DIED and error.retryable
    assert "killed" in str(error) and is_system_fault(error)


@pytest.mark.parametrize("failure", LOST.values(), ids=LOST)
def test_the_same_failure_of_a_living_process_stays_the_providers(process, failure):
    error = _call(SimpleNamespace(_cli_process=process), failure())

    assert not is_system_fault(error)
    assert isinstance(error, ModelTimeout) or error.code == "network"


def test_a_child_killed_for_memory_is_seen_in_the_containers_count(process, monkeypatch):
    kills = iter([3, 4])
    monkeypatch.setattr(worker, "_oom_kills", lambda: next(kills))

    assert _call(SimpleNamespace(_cli_process=process), EOFError("end of stream")).code == WORKER_DIED


def test_what_the_provider_itself_reported_is_never_a_killed_process(process, monkeypatch):
    kills = iter([3, 4])
    monkeypatch.setattr(worker, "_oom_kills", lambda: next(kills))
    remote = ProviderError("bad gateway", code="network", retryable=True, provider_detail={"status_code": 502})

    assert _call(SimpleNamespace(_cli_process=process), remote) is remote


def test_other_outcomes_do_not_ask_about_the_process():
    limit = ExecutionLimit("model_token_cap")

    assert _call(SimpleNamespace(_cli_process=SimpleNamespace(poll=lambda: -9)), limit) is limit


@pytest.mark.parametrize(("code", "expected"), [(-9, WORKER_DIED), (137, WORKER_DIED), (1, "cli_exit")])
def test_a_command_line_worker_is_told_apart_by_its_exit(monkeypatch, code, expected):
    monkeypatch.setattr(claude_cli, "_invoke", lambda *_args, **_options: SimpleNamespace(
        returncode=code, stdout="", stderr=""))

    with pytest.raises(ProviderError) as raised:
        claude_cli._run("claude", "prompt", "schema/1", model="m", reasoning="low", timeout_seconds=5,
                        auth_mode="subscription")

    assert raised.value.code == expected
    assert is_system_fault(raised.value) is (expected == WORKER_DIED)
