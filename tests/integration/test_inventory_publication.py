"""Manual process-boundary inventory check; no containers, targets or model services.

Prerequisites: Linux/private test storage and repository test dependencies.
Explicit invocation only; each spawned publication must stop within 15 seconds.
"""
from __future__ import annotations

from dataclasses import replace
import multiprocessing
import os
from pathlib import Path

import pytest

from appsec_review.config import load_config
from appsec_review.indexing.inventory import InventoryInputs, build_inventory
from appsec_review.indexing.store import accepted_handoff
from appsec_review.runtime import Job, JobRunner, TargetAccess, Unit
from appsec_review.runtime.artifacts import Artifact
from appsec_review.storage import atomic_json
from tests.capture_fakes import build_capture_toml

SNAPSHOT = "target-sha256:" + "7" * 64
FIXTURE_OUT = Artifact(job="job_fixture", name="fixture_out", kind="json", description="Fixture inventory output")


def _fixture(root: Path):
    target = root / "target"
    target.mkdir(parents=True, exist_ok=True)
    (target / "app.py").write_text("x = 1\n", encoding="utf-8")
    config_path = root / "appsec-review.toml"
    config_path.write_text(
        f"""
[runtime]
runs_dir = "runs"
data_dir = "data"

[jobs.job_fixture]
name = "fixture"
workers = 1

[jobs.job_fixture.steps.work.tasks.only]
workers = 1

{build_capture_toml()}
""".lstrip(),
        encoding="utf-8",
    )
    config = load_config(config_path)

    def run_unit(unit):
        out = unit.job.output_file(FIXTURE_OUT, "report.json")
        atomic_json(out, {"ok": True})
        return {"value": 1}

    job = Job(
        "job_fixture",
        "fixture",
        run_unit,
        units=(Unit("work.only", run_unit),),
        produces=(FIXTURE_OUT,),
        target_access=TargetAccess.CHECKOUT,
    )
    return JobRunner(config), job, target


def _publish(root: str, interrupted: bool) -> None:
    import appsec_review.runtime.runner as module

    path = Path(root)
    path.mkdir()
    runner, job, target = _fixture(path)
    original = module.flip_current_symlink

    def flip(instance_dir: Path, attempt_id: str) -> Path:
        if interrupted:
            os._exit(71)
        return original(instance_dir, attempt_id)

    module.flip_current_symlink = flip
    runner.run(job, target_root=target, source_fingerprint=SNAPSHOT)


@pytest.mark.time_budget(30, reason="One spawned inert publication and a parent-process strict audit")
@pytest.mark.parametrize("interrupted", (False, True), ids=("committed", "pointer-interrupted"))
def test_fresh_process_inventory_accounts_for_publication_crash(tmp_path: Path, interrupted: bool) -> None:
    process = multiprocessing.get_context("spawn").Process(
        target=_publish, args=(str(tmp_path / "child"), interrupted))
    process.start()
    process.join(15)
    if process.is_alive():
        process.terminate()
        process.join(5)
        pytest.fail("publication exceeded the declared process bound")
    assert process.exitcode == (71 if interrupted else 0)
    root, = (tmp_path / "child/runs").glob("????-??-??-????")
    attempt = root / "jobs/job_fixture/default/attempt_0001"
    current = root / "jobs/job_fixture/default/current"
    assert (attempt / "status.json").is_file()
    assert current.is_symlink() is not interrupted
    inputs = InventoryInputs(
        run_root=root,
        run_id=root.name,
        target_snapshot=SNAPSHOT,
        job_steps={} if interrupted else {"job_fixture": ["work"]},
        declarations={} if interrupted else {"job_fixture": (FIXTURE_OUT,)},
        handoffs={} if interrupted else {"job_fixture": accepted_handoff(root, "job_fixture")},
        artifacts={} if interrupted else {"job_fixture": (FIXTURE_OUT,)},
        file_job_steps={"job_fixture": ["work"]},
        file_declarations={"job_fixture": (FIXTURE_OUT,)},
    )
    report = build_inventory(inputs)
    assert report["audit"]["status"] == "PASSED", report["audit"]["violations"]
    if interrupted:
        assert accepted_handoff(root, "job_fixture") is None
        assert not any(row["job_id"] == "job_fixture" for row in report["rows"])
    else:
        assert report["file_ownership"]
        assert any(row["job_id"] == "job_fixture" for row in report["rows"])
    bad_inputs = replace(
        inputs,
        shards=(
            {
                "name": "source",
                "shard_id": "stray",
                "producer": {"job": "job_unregistered"},
                "sha256": "0" * 64,
                "fingerprint": "0" * 64,
                "schema": "appsec-review/retrieval-index/2",
            },
        ),
    )
    assert build_inventory(bad_inputs)["audit"]["status"] == "FAILED"
