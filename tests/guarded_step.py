"""Run one step under the rules of a registered job through the real runner: its fault guard, the second try and the sealing."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from contextvars import Context
from dataclasses import replace
from functools import cache
from pathlib import Path
from typing import Any

from appsec_review.config import AppConfig, load_config
from appsec_review.review.provider_outage import ProviderOutageError
from appsec_review.runtime import Job, JobRunner, TargetAccess, Unit, UnitExecutor, launch, oom_guard
from appsec_review.runtime.artifacts import read_instance_status
from appsec_review.runtime.registry import builtin_registry
from tests.capture_fakes import build_capture_toml

ROOT = Path(__file__).resolve().parents[1]
FAULT = "can't start new thread"


class Calls:
    """What was asked, kept in a file: every try of a step runs in its own process."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def add(self, key: str) -> int:
        """Record one call; returns how often ``key`` has been asked, this call included."""
        with self.path.open("a", encoding="utf-8") as log:
            log.write(key + "\n")
        return self.all().count(key)

    def all(self) -> list[str]:
        return self.path.read_text(encoding="utf-8").splitlines() if self.path.exists() else []


def guard_steps(monkeypatch) -> None:
    """Run every step in a process of its own, as in production, without waiting between the tries."""
    for name, value in ((oom_guard.OOM_GUARD_ENV, "1"), (oom_guard.OOM_WORKER_START_METHOD_ENV, "fork"),
                        (oom_guard.OOM_QUIESCE_MAX_SECONDS_ENV, "0.05"),
                        (oom_guard.OOM_QUIESCE_POLL_SECONDS_ENV, "0.01")):
        monkeypatch.setenv(name, value)


@cache
def _config() -> AppConfig:
    return load_config(ROOT / "appsec-review.toml")


def always_fails(_context):
    raise RuntimeError(FAULT)


def launch_with_failing_first_step(job_id: str, runs_dir: Path, *,
                                   run_id: str | None = None) -> tuple[JobRunner, Job, dict]:
    """Launch the registered job as configured, except that it reads nothing and its first step cannot run."""
    job = builtin_registry().build(job_id)
    if job.units:
        units = (Unit(job.units[0].unit_id, always_fails),)
        changes = {"units": units, "handler": UnitExecutor(units).execute}
    else:
        changes = {"handler": always_fails}
    job = replace(job, consumes=(), schedule_after=(), target_access=TargetAccess.NONE, input_validators=(),
                  internal_units=(), input_identity=None, run_input_identity=None, external_input_identity=None,
                  **changes)
    config = _config()
    runner = JobRunner(replace(config, runtime=replace(config.runtime, runs_dir=runs_dir)))
    return runner, job, runner.begin_attempt(job, run_id=run_id)


def run_step(folder: Path, monkeypatch, job_id: str, step: Callable[[], Mapping[str, Any]]) -> dict | None:
    """Launch a job with ``step`` as its only step and with the fault rule of the registered job ``job_id``.

    The step works on files of a run of its own, so it doesn't see the context of this job's run.
    Returns the published status, or None if the job stopped."""
    guard_steps(monkeypatch)
    folder.mkdir(parents=True)
    toml = folder / "appsec-review.toml"
    toml.write_text('[runtime]\nruns_dir = "runs"\ndata_dir = "data"\n[jobs.job_paid]\nname = "paid"\nworkers = 1\n'
                    + build_capture_toml(), encoding="utf-8")
    units = (Unit("review.packages", lambda _unit: dict(Context().run(step))),)
    job = Job("job_paid", "paid", UnitExecutor(units).execute, units=units,
              stop_on_fault=builtin_registry().build(job_id).stop_on_fault)
    runner = JobRunner(load_config(toml))
    claim = runner.begin_attempt(job)
    stopped = None
    try:
        launch.complete(runner, job, claim)
    except RuntimeError as exc:
        if not isinstance(exc.__cause__, (oom_guard.JobStoppedByFaultError, ProviderOutageError)):
            raise
        stopped = exc
    status = read_instance_status(runner.runs.resolve(str(claim["run_id"])), "job_paid")
    assert (status is None) == (stopped is not None)
    return status
