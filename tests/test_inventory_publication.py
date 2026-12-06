"""Tests for immutable Artifact directory inventory accounting and audit."""

from __future__ import annotations

from dataclasses import replace
import os
from pathlib import Path
import shutil

import pytest

from appsec_review.config import load_config
from appsec_review.indexing.inventory import InventoryInputs, build_inventory
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.artifacts import ARTIFACTS_BY_JOB
from appsec_review.runtime import Job, JobRunner, Unit, UnitExecutor
from appsec_review.runtime.artifacts import Artifact, completed_instances
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.runtime.registry import builtin_registry
from tests.test_job_runtime import write_config

SNAPSHOT = "target-sha256:" + "7" * 64


def _fixture(tmp_path: Path, mode: str = "strict", *, internal: bool = False) -> tuple[JobRunner, Job, Path]:
    del mode
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = write_config(tmp_path)
    config = load_config(path)
    target = tmp_path / "target"
    target.mkdir(exist_ok=True)
    (target / "main.py").write_text("print('ok')\n", encoding="utf-8")

    produced = Artifact(
        job="job_fixture",
        name="fixture_output",
        pattern="*.json",
        kind="json",
        description="Fixture output artifact.",
    )

    def collect(_unit):
        return {"items": 1}

    def publish(unit):
        unit.job.write_json(produced, "output.json", {"ok": True})
        return {"published": True}

    units = (
        Unit("work.collect", collect),
        Unit("publish.emit", publish, dependencies=("work.collect",)),
    )
    job = Job(
        "job_fixture",
        "fixture",
        UnitExecutor(units).execute,
        produces=(produced,),
        dispatch=DispatchClass.MAINTENANCE if internal else DispatchClass.REVIEW_GRAPH,
        target_access=TargetAccess.CHECKOUT,
        units=units,
    )
    return JobRunner(config), job, target


def _chmod_writable(path: Path) -> None:
    if path.exists():
        os.chmod(path, 0o755)
        for child in path.rglob("*"):
            if not child.is_symlink():
                os.chmod(child, 0o755 if child.is_dir() else 0o644)


@pytest.mark.parametrize("mode", ("strict", "first_party_managed"))
def test_real_publication_failure_and_repair_are_owned(tmp_path: Path, mode: str) -> None:
    runner, job, target = _fixture(tmp_path, mode)
    first = runner.run(job, target_root=target, source_fingerprint=SNAPSHOT)
    root = runner.runs.resolve(first["status"]["run_id"])
    first_attempt = Path(first["attempt_root"])
    current = root / "jobs/job_fixture/default/current"
    assert current.is_symlink() and current.resolve() == first_attempt.resolve()

    def fail(_):
        raise RuntimeError("inert fixture failure")

    failed_units = (job.units[0], replace(job.units[1], handler=fail))
    broken = replace(job, units=failed_units, handler=UnitExecutor(failed_units).execute)
    with pytest.raises(RuntimeError, match="inert fixture failure"):
        runner.run(broken, run_id=root.name, target_root=target, source_fingerprint=SNAPSHOT)

    # Failed attempt is sealed in attempt_0002, while current still points to attempt_0001.
    assert current.resolve() == first_attempt.resolve()
    assert (root / "jobs/job_fixture/default/attempt_0002/status.json").is_file()

    inv = build_inventory(
        InventoryInputs(
            run_root=root,
            run_id=root.name,
            target_snapshot=SNAPSHOT,
            job_steps={"job_fixture": ("work", "publish")},
            handoffs={"job_fixture": accepted_handoff(root, "job_fixture")},
            artifacts={"job_fixture": job.produces},
        )
    )
    assert inv["audit"]["status"] == "PASSED"
    assert inv["run_tree"]["audit_scope"] == "immutable_artifact_directories"
    assert inv["run_tree"]["scratch_audited"] is False
    assert [r["disposition"] for r in inv["rows"]] == ["artifact_only"]

    repaired = runner.run(job, run_id=root.name, target_root=target, source_fingerprint=SNAPSHOT)
    assert current.resolve() == Path(repaired["attempt_root"]).resolve()
    assert len(completed_instances(root, "job_fixture")) == 1


def test_missing_required_artifact_records_violation_and_non_review_dispatch_is_isolated(tmp_path: Path) -> None:
    runner, job, target = _fixture(tmp_path, "strict", internal=True)
    first = runner.run(job, target_root=target, source_fingerprint=SNAPSHOT)
    root = runner.runs.resolve(first["status"]["run_id"])

    attempt_dir = Path(first["attempt_root"])
    _chmod_writable(attempt_dir / "out")
    shutil.rmtree(attempt_dir / "out" / "fixture_output")

    inv = build_inventory(
        InventoryInputs(
            run_root=root,
            run_id=root.name,
            target_snapshot=SNAPSHOT,
            job_steps={"job_fixture": ("work", "publish")},
            handoffs={"job_fixture": accepted_handoff(root, "job_fixture")},
            artifacts={"job_fixture": job.produces},
        )
    )
    assert inv["audit"]["status"] == "FAILED"
    assert any(v["code"] == "missing_required_output" for v in inv["audit"]["violations"])

    registry = builtin_registry()
    maint = [j.job_id for j in registry.build_all(validate=True) if j.dispatch is DispatchClass.MAINTENANCE]
    assert maint == ["job_third_party_data_sync"]


def test_build_inventory_is_deterministic(tmp_path: Path) -> None:
    runner, job, target = _fixture(tmp_path)
    first = runner.run(job, target_root=target, source_fingerprint=SNAPSHOT)
    root = runner.runs.resolve(first["status"]["run_id"])
    inputs = InventoryInputs(
        run_root=root,
        run_id=root.name,
        target_snapshot=SNAPSHOT,
        job_steps={"job_fixture": ("work", "publish"), "job_target_catalog": ("catalog",)},
        handoffs={"job_fixture": accepted_handoff(root, "job_fixture")},
        artifacts={
            "job_fixture": job.produces,
            "job_target_catalog": ARTIFACTS_BY_JOB["job_target_catalog"],
        },
    )
    one = build_inventory(inputs)
    two = build_inventory(inputs)
    assert one == two
