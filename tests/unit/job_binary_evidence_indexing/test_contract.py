"""Contract, configuration, topology, and artifact tests for job_binary_evidence_indexing."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config import load_config
from appsec_review.indexing.input_matrix import INPUT_SOURCES
from appsec_review.jobs.artifacts import (
    ARTIFACTS_BY_JOB,
    BINARY_EVIDENCE_SUMMARY,
    BINARY_FUNCTIONS,
    BINARY_PSEUDO_C,
)
from appsec_review.jobs.job_binary_evidence_indexing import JOB_ID, build_job
from appsec_review.jobs.job_binary_evidence_indexing.job import (
    CONSUMES,
    PRODUCES,
    SCHEMA,
    TOPOLOGY,
    _validate,
)
from appsec_review.orchestration.topology import describe_wave1
from appsec_review.runtime.contracts import (
    DispatchClass,
    TargetAccess,
    validate_job_artifacts,
)
from appsec_review.runtime.registry import builtin_registry


REPO_ROOT = Path(__file__).resolve().parents[3]


def test_registry_and_central_config_parity() -> None:
    config = load_config(REPO_ROOT / "appsec-review.toml")
    registry = builtin_registry()
    job = registry.build(JOB_ID)
    assert job.job_id == JOB_ID == "job_binary_evidence_indexing"
    assert job.name == "binary_evidence_indexing"
    assert job.schema_identity == SCHEMA == "appsec-review/binary-evidence-index/1"
    assert tuple(u.unit_id for u in job.units) == (
        "load.accepted_publications",
        "index.binaries",
        "acceptance.publish_handoff",
    )
    assert job.units[1].dependencies == ("load.accepted_publications",)
    assert job.units[2].dependencies == ("load.accepted_publications", "index.binaries")

    job_cfg = config.job(JOB_ID)
    assert tuple(job_cfg.steps) == tuple(TOPOLOGY) == ("load", "index", "acceptance")
    for step, tasks in TOPOLOGY.items():
        assert tuple(job_cfg.step(step).tasks) == tasks
    _validate(SimpleNamespace(config=job_cfg), {})


def test_validate_rejects_mismatched_steps_and_tasks() -> None:
    bad_steps = SimpleNamespace(steps=("load", "acceptance"))
    with pytest.raises(ValueError, match="topology does not match central configuration"):
        _validate(SimpleNamespace(config=bad_steps), {})

    for bad_step in TOPOLOGY:
        step_map = {step: SimpleNamespace(tasks=tasks) for step, tasks in TOPOLOGY.items()}
        step_map[bad_step] = SimpleNamespace(tasks=("wrong_task",))
        cfg = SimpleNamespace(steps=tuple(TOPOLOGY), step=step_map.__getitem__)
        with pytest.raises(ValueError, match=f"task configuration mismatch: {bad_step}"):
            _validate(SimpleNamespace(config=cfg), {})


def test_contract_inputs_and_datasets_are_complete() -> None:
    job = build_job()
    validate_job_artifacts(job)
    assert job.produces == PRODUCES == ARTIFACTS_BY_JOB[JOB_ID]
    assert job.consumes == CONSUMES
    assert job.consumed_jobs == ("job_review_intake", "job_target_catalog")
    assert job.schedule_after == ()
    assert job.dispatch == DispatchClass.REVIEW_GRAPH
    assert job.target_access == TargetAccess.NONE
    assert job.always_execute is False
    assert job.strict_gaps is False

    for req in CONSUMES:
        assert req in ARTIFACTS_BY_JOB[req.job]

    by_name = {item.name: item for item in PRODUCES}
    assert set(by_name) == {"binary_functions", "binary_pseudo_c", "binary_evidence_summary"}
    assert by_name["binary_functions"] == BINARY_FUNCTIONS
    assert by_name["binary_functions"].kind == "sqlite"
    assert by_name["binary_pseudo_c"] == BINARY_PSEUDO_C
    assert by_name["binary_pseudo_c"].kind == "file"
    assert by_name["binary_evidence_summary"] == BINARY_EVIDENCE_SUMMARY
    assert by_name["binary_evidence_summary"].kind == "json"


def test_shared_topology_and_input_matrix_registration() -> None:
    config = load_config(REPO_ROOT / "appsec-review.toml")
    wave = describe_wave1(config, builtin_registry())
    by_id = {entry["job_id"]: entry for entry in wave["jobs"]}
    entry = by_id[JOB_ID]
    assert set(entry["dependencies"]) == {"job_target_catalog"}
    assert {c["job"] for c in entry["consumes"]} == {"job_review_intake", "job_target_catalog"}
    order = [item["job_id"] for item in wave["jobs"]]
    assert order.index(JOB_ID) < order.index("job_review_data_indexing")
    assert JOB_ID in {c["job"] for c in by_id["job_review_data_indexing"]["consumes"]}
    assert any(
        row[0] == "binary_decompilation" and row[1] == (JOB_ID,)
        for row in INPUT_SOURCES
    )
