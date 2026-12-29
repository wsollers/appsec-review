"""A lead review is killed and restarted: every answer it had recorded is used, none is paid for again."""
from __future__ import annotations

import multiprocessing
import os
from pathlib import Path
import signal

import pytest

from appsec_review.config import load_config
from appsec_review.inference import recording
from appsec_review.jobs.job_inference_security_review import build_job
from appsec_review.jobs.job_inference_security_review import job as review_job
from appsec_review.observability.events import PipelineLog
from appsec_review.retrieval.worker_process import open_retrieval_core
from appsec_review.runtime import capacity
from appsec_review.runtime.artifacts import unseal_tree
from appsec_review.runtime.registry import builtin_registry
from appsec_review.runtime.runner import JobRunner
from tests.fixtures.inference_review.acceptance import JOB, ROOT, write_config
from tests.fixtures.inference_review.builder import build_accepted_index_set
from tests.fixtures.inference_review.fake_infer import ScriptedInfer

pytestmark = [
    pytest.mark.integration,
    pytest.mark.time_budget(60, reason="two real review attempts, the first killed"),
]

builtin_registry()  # the index fixture needs every job module; importing them takes longer than the test
OFF = ("hunting", "triage", "decision_audit", "result_cache")
TRIAGE_UNIT = "triage.lead_severity"
LAST_UNIT = "lead_review.teams"
SCORER = "pre_vetting_scorer"
KILLED_AFTER = 5


class Provider(ScriptedInfer):
    """Every verifier looks something up first; each paid request is counted, and the last one kills."""

    def __init__(self, ids: dict[str, str], paid: Path, last_call: int | None):
        super().__init__({"ids": ids})
        self.paid, self.last_call = paid, last_call

    def __call__(self, request, *, timeout_seconds):
        with self.lock:
            with self.paid.open("a", encoding="utf-8") as handle:
                handle.write(f"{recording.request_key(request, ())[0]} {request.role}\n")
            if len(_lines(self.paid)) == self.last_call:
                os.kill(os.getpid(), signal.SIGKILL)
        if not request.transcript and request.role == "independent_verifier":
            return self._retrieve([{"tool": "find", "parameters": {"identity": min(self.ids.values())}}])
        return super().__call__(request, timeout_seconds=timeout_seconds)


def _lines(path: Path) -> list[list[str]]:
    """The key and the role of each paid request."""
    return [line.split() for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []


def _attempt(config: Path, fixture, paid: Path, last_call: int | None) -> None:
    job = build_job(infer=recording.recorded(Provider(fixture.ids, paid, last_call)), repository_root=ROOT)
    runner = JobRunner(load_config(config))
    claim = runner.begin_attempt(job, run_id=fixture.run_id, trigger="manual_rerun")
    units = [unit.unit_id for unit in job.units]
    for unit_id in units[:units.index(LAST_UNIT) + 1]:
        runner.execute_or_reuse_unit(job, claim, unit_id)


@pytest.fixture(scope="module")
def review(tmp_path_factory):
    base = tmp_path_factory.mktemp("review")
    config = write_config(base, base / "runs", overrides={
        "backoff_seconds": [0, 0], "budget_team_packages": 3, "max_attack_chains": 0})
    text = config.read_text(encoding="utf-8")
    for name in OFF:
        table = f"[jobs.{JOB}.settings.{name}]\nenabled = "
        assert text.count(table + "true") == 1
        text = text.replace(table + "true", table + "false")
    config.write_text(text, encoding="utf-8")
    yield config, build_accepted_index_set(base, config=config)
    unseal_tree(base)


def test_a_killed_review_continues_without_paying_twice(review, tmp_path, monkeypatch):
    config, fixture = review
    monkeypatch.setattr(os, "fsync", lambda _descriptor: None)
    # The lookup helper process takes seconds to start; opening the core here gives the same answers.
    monkeypatch.setattr(review_job, "open_worker_core", open_retrieval_core)
    # Fixed worker counts: measuring the host before every task is slow and differs per machine.
    monkeypatch.setattr(capacity, "dispatcher", lambda: None)
    monkeypatch.setenv(recording.MODE_ENVIRONMENT, "reuse")

    def attempt(name: str, last_call: int | None = None) -> tuple[int, list[list[str]]]:
        paid = tmp_path / f"{name}.paid"
        child = multiprocessing.get_context("fork").Process(target=_attempt, args=(config, fixture, paid, last_call))
        child.start()
        child.join(timeout=60)
        return child.exitcode, _lines(paid)

    killed, first = attempt("first", KILLED_AFTER)
    kept = {path.name.split(".")[0]
            for path in (fixture.run_root / recording.RECORDINGS / JOB).glob("??/*.json")}
    finished, second = attempt("second")

    assert (killed, finished) == (-signal.SIGKILL, 0)
    assert len(kept) >= KILLED_AFTER / 2 and kept < {key for key, _role in first}
    assert second and not kept & {key for key, _role in second}
    events, _ = PipelineLog(fixture.run_root).read()
    calls = {(event["attempt_id"], event["details"]["unit_id"]): event["details"] for event in events
             if event["event_type"] == "MODEL_RECORDING_SUMMARY"}
    triage, review_calls = calls["attempt_0001", TRIAGE_UNIT], calls["attempt_0002", LAST_UNIT]
    # The leads' first check finished before the kill; the restart takes its answers from the run's own store.
    assert triage["recorded"] == triage["live"] > 0
    assert calls.get(("attempt_0002", TRIAGE_UNIT), {"live": 0})["live"] == 0
    # So it does with the scorer's, unless the kill came between recording an answer and storing it.
    scored = {key for key, role in first if role == SCORER} & kept
    left = len(kept) - triage["recorded"]
    assert left - len(scored) <= review_calls["reused"] <= left and review_calls["live"] == len(second)
