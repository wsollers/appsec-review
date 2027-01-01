"""A step's isolated worker is killed, not asked, so its parent must finish the leases it held."""
from __future__ import annotations

import json
import os
from pathlib import Path
import signal
import time

import pytest

from appsec_review.config.assurance import ResourceBudget
from appsec_review.container_runtime.executor import CommandOutcome
from appsec_review.observability import EventLog
from appsec_review.runtime import Job, JobRunner, TargetAccess, Unit, UnitExecutor
from appsec_review.runtime.artifacts import unseal_tree
from appsec_review.runtime.oom_guard import (
    OOM_QUIESCE_MAX_SECONDS_ENV, OOM_QUIESCE_POLL_SECONDS_ENV, OOM_WORKER_START_METHOD_ENV,
)
from appsec_review.runtime.resources import (
    Reservation, ResourceAdmission, reserve_execution, track_container,
)
from tests.unit.orchestration.test_oom_trap_quiesce_retry_gaps import _load_minimal_config

CONTAINER = "appsec-fixture-tool"


class Docker:
    """The only fake: a daemon with one container, which it either removes or fails to."""

    def __init__(self, *, reachable: bool = True) -> None:
        self.reachable, self.running, self.calls = reachable, True, []

    def __call__(self, argv, timeout):
        self.calls.append(tuple(argv))
        assert CONTAINER in argv
        if not self.reachable:
            return CommandOutcome(None, b"", b"client timed out", True)
        if argv[1] == "rm":
            self.running = False
            return CommandOutcome(0, b"", b"", False)
        return CommandOutcome(1, b"", f"Error: No such container: {CONTAINER}".encode(), False)


@pytest.fixture
def step(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(OOM_QUIESCE_MAX_SECONDS_ENV, "0.05")
    monkeypatch.setenv(OOM_QUIESCE_POLL_SECONDS_ENV, "0.01")
    monkeypatch.setenv(OOM_WORKER_START_METHOD_ENV, "fork")
    # A test run started in the background inherits an ignored SIGINT, and then Python raises nothing for it.
    previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    config = _load_minimal_config(tmp_path, job_blocks="""
[jobs.job_leases]
name = "leases"
[jobs.job_leases.steps.work]
[jobs.job_leases.steps.work.tasks.execute]
""")
    metadata = config.runtime.metadata_dir

    def run(unit, docker: Docker):
        monkeypatch.setattr("appsec_review.container_runtime.executor._default_runner", docker)
        units = (Unit("work.execute", unit),)
        job = Job("job_leases", "leases", UnitExecutor(units).execute, units=units,
                  target_access=TargetAccess.NONE)
        runner = JobRunner(config, oom_guard=True)
        claim = runner.begin_attempt(job)
        run.events = (runner.runs.resolve(str(claim["run_id"]))
                      / str(claim["attempt_path"]) / "logs" / "events.jsonl")
        return runner.execute_unit(job, claim, "work.execute")

    run.metadata = metadata
    try:
        yield run
    finally:
        signal.signal(signal.SIGINT, previous)
    unseal_tree(tmp_path)


def leases(metadata: Path) -> dict:
    root = metadata / "resource-admission"
    held = {path.stem: json.loads(path.read_text()) for path in (root / "leases").glob("*.json")}
    return {**json.loads((root / "leases.json").read_text())["leases"], **held}


def lease_events(path: Path) -> list[tuple[str, str | None]]:
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    return [(row["event"], row.get("reason")) for row in rows
            if row["event"] in {"RESOURCE_ADMITTED", "RESOURCE_RELEASED", "RESOURCE_QUARANTINED"}]


def interrupted_mid_tool(_context):
    with reserve_execution(cpu="6", memory="1g", action="codeql.export", timeout_seconds=5):
        track_container(CONTAINER)
        time.sleep(0.5)  # let the parent reach its wait
        os.kill(os.getppid(), signal.SIGINT)
        time.sleep(30)


def test_cancelling_a_step_mid_tool_stops_its_container_and_frees_its_lease(step):
    docker = Docker()
    with pytest.raises(KeyboardInterrupt):
        step(interrupted_mid_tool, docker)

    assert not docker.running
    assert leases(step.metadata) == {}
    assert lease_events(step.events) == [
        ("RESOURCE_ADMITTED", None), ("RESOURCE_RELEASED", "owner_process_died")]


def test_a_container_that_may_still_run_keeps_its_capacity_reserved(step):
    with pytest.raises(KeyboardInterrupt):
        step(interrupted_mid_tool, Docker(reachable=False))

    (lease,) = leases(step.metadata).values()
    assert lease["containers"] == [CONTAINER]
    assert lease["owner_finished"] is True and "unconfirmed" in lease["quarantine"]
    assert lease_events(step.events)[-1] == ("RESOURCE_QUARANTINED", "owner_process_died")


def test_a_crashed_worker_does_not_starve_its_own_retry(step, tmp_path):
    crashed = tmp_path / "crashed"

    def crash_then_finish(context):
        # More than half the budget, so the retry fits only if the first lease is gone.
        cpu = str(context.job.review_policy.resources.cpu - 1)
        with reserve_execution(cpu=cpu, memory="1g", action="codeql.export", timeout_seconds=2):
            if not crashed.exists():
                crashed.touch()
                track_container(CONTAINER)
                os.kill(os.getpid(), signal.SIGKILL)
            return {"finished": True}

    docker = Docker()
    assert step(crash_then_finish, docker)["finished"] is True
    assert not docker.running
    assert leases(step.metadata) == {}


def test_only_the_dead_workers_ordinary_leases_are_settled(tmp_path):
    admission = ResourceAdmission(tmp_path, ResourceBudget())
    events = EventLog(tmp_path / "events.jsonl")
    with admission.reserve(Reservation(1, 256, 1), events=events, action="tool") as lease_id:
        path = admission.leases_dir / f"{lease_id}.json"
        entry = json.loads(path.read_text())
        pid, identity = entry["pid"], entry["process_identity"]

        def docker(argv, timeout):
            raise AssertionError(argv)

        assert admission.settle_dead_owner(pid + 1, identity, docker) == []
        assert admission.settle_dead_owner(pid, "another-boot:1", docker) == []
        for owner in ({"persistent": {"scope": "x"}}, {"builds": [{"id": "x"}]},
                      {"native_engine_scope": "x"}, {"quarantine": "death"}):
            path.write_text(json.dumps({**entry, **owner}))
            assert admission.settle_dead_owner(pid, identity, docker) == []
        path.write_text(json.dumps(entry))
        assert [row[0] for row in admission.settle_dead_owner(pid, identity, docker)] == [lease_id]
        assert leases(tmp_path) == {}
