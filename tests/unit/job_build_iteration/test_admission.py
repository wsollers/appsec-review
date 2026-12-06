"""The iteration's mandatory project-build input must be refused when unavailable."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.artifacts import PROJECT_BUILD_DISPATCH
from appsec_review.jobs.build_iterations import REQUEST_SCHEMA, retain
from appsec_review.jobs.cataloging import source_fingerprint
from appsec_review.jobs.job_build_iteration.job import build_job, iteration_inputs
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from appsec_review.runtime.job import JobContext
from appsec_review.runtime.units import UnitContext

ROOT = Path(__file__).resolve().parents[3]


def test_missing_project_build_is_rejected_before_the_iteration_unit(tmp_path: Path) -> None:
    config = load_config(ROOT / "appsec-review.toml")
    target = tmp_path / "source"
    target.mkdir()
    (target / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    run_root = tmp_path / "2026-11-13-0001"
    configuration = run_root / "data/configuration"
    configuration.mkdir(parents=True)
    (configuration / "resolved.json").write_bytes(config.resolved_json)
    (configuration / "appsec-review.toml").write_bytes(config.source_path.read_bytes())
    if config.host_pins is not None:
        (configuration / "host-pins.toml").write_bytes(config.host_pins.content)
    source_layers = []
    if config.profile_path is not None:
        (configuration / "profile.toml").write_bytes(config.profile_path.read_bytes())
        source_layers.append({"file": "profile.toml", "sha256": config.profile_sha256})
    (configuration / "manifest.json").write_text(json.dumps({
        "schema": "appsec-review/run-configuration/2",
        "resolved_sha256": config.resolved_sha256,
        "source_sha256": config.source_sha256,
        "source_layers": source_layers,
        "sources": [dict(layer) for layer in config.layers],
        "selection": {"profile": config.profile, "overlay": None, "compiler_target": config.compiler_target.value},
    }), encoding="utf-8")
    source_identity = source_fingerprint(target)
    reference = {
        **retain(run_root, "requests", {
            "schema": REQUEST_SCHEMA, "run_id": run_root.name,
            "attempt_id": "attempt_0001",
            "node_id": "build-unit-" + "a" * 20,
            "target": str(target), "binding": {"source_identity": source_identity},
        }),
        "run_id": run_root.name,
    }
    pending = run_root / "data/build/iterations/pending.json"
    pending.parent.mkdir(parents=True)
    pending.write_text(json.dumps({"request": reference}), encoding="utf-8")
    inputs = iteration_inputs(run_root, reference)
    assert inputs.target_root == target.resolve()
    assert inputs.source_fingerprint == source_identity
    job = build_job()
    assert PROJECT_BUILD_DISPATCH in job.consumes and PROJECT_BUILD_DISPATCH.optional is False
    with pytest.raises(FileNotFoundError, match="required upstream artifact job_project_build:project_build_dispatch"):
        resolve_artifact_inputs(run_root, PROJECT_BUILD_DISPATCH)

    context = JobContext(
        run_id=run_root.name, attempt_id="attempt_0001", trigger="dagster",
        repository_root=ROOT, run_root=run_root,
        attempt_root=run_root / "jobs/job_build_iteration/default/attempt_0001",
        metadata_root=tmp_path / "metadata",
        orchestration={"run_id": "fixture-dagster-run", "iteration_request": json.dumps(reference)},
        config=config.job(job.job_id), events=None, target_root=target,
        source_fingerprint=source_identity,
        produces=job.produces, consumes=job.consumes,
    )
    unit = UnitContext(
        job=context, unit_id="execute.node", step_id="node", task_id="execute",
        unit_root=context.attempt_root / "execute/node", outputs={},
    )
    with pytest.raises(ValueError, match="job_project_build has no accepted handoff"):
        job.units[0].handler(unit)
