"""Contract, configuration, topology, and artifact tests for job_profile_data."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from types import MappingProxyType, SimpleNamespace

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.artifacts import (
    ARTIFACTS_BY_JOB,
    PROFILE_DATA,
    PROFILE_DATA_HANDOFF,
)
from appsec_review.jobs.job_profile_data import ProfileBounds, ProfileIntegrityError, build_job
from appsec_review.jobs.job_profile_data.job import (
    CONSUMES,
    MAPPING_IDENTITY,
    NORMALIZER_IDENTITY,
    PARSER_IDENTITY,
    PRODUCES,
    PROFILE_DATA_HANDOFF_SCHEMA,
    SEMANTICS,
    TOPOLOGY,
    _validate_config,
)
from appsec_review.runtime.contracts import (
    DispatchClass,
    TargetAccess,
    validate_job_artifacts,
)
from appsec_review.runtime.units import UnitContext


ROOT = Path(__file__).resolve().parents[3]


def test_inputs_are_pinned_with_producer_schema_and_availability_policies() -> None:
    job = build_job()
    validate_job_artifacts(job)
    assert job.job_id == "job_profile_data"
    assert job.produces == PRODUCES == ARTIFACTS_BY_JOB["job_profile_data"]
    assert job.consumes == CONSUMES
    assert job.consumed_jobs == (
        "job_target_catalog",
        "job_language_build",
        "job_artifact_indexing",
    )
    assert job.schedule_after == ("job_artifact_indexing",)
    assert job.dispatch == DispatchClass.REVIEW_GRAPH
    assert job.target_access == TargetAccess.CHECKOUT
    assert job.strict_gaps is False
    by_job = {}
    for req in CONSUMES:
        by_job.setdefault(req.job, []).append(req)
    assert set(by_job) == {"job_target_catalog", "job_language_build", "job_artifact_indexing"}


def test_every_dataset_input_matches_its_upstream_producer_declaration() -> None:
    for req in CONSUMES:
        upstream = {
            (item.job, item.name, item.pattern, item.kind)
            for item in ARTIFACTS_BY_JOB[req.job]
        }
        assert (req.job, req.name, req.pattern, req.kind) in upstream


def test_contract_topology_and_dataset_declarations_match_bounded_workflow() -> None:
    config = load_config(ROOT / "appsec-review.toml").job("job_profile_data")
    job = build_job()
    assert tuple(u.unit_id for u in job.units) == (
        "load.accepted_inputs",
        "normalize.profile_data",
        "index.profile_data",
        "acceptance.publish_handoff",
    )
    assert job.schema_identity == PROFILE_DATA_HANDOFF_SCHEMA
    assert SEMANTICS == "context_only"
    _validate_config(SimpleNamespace(config=config), {})

    bad_steps = replace(config, steps=tuple(item for k, item in config.steps.items() if k != "index"))
    with pytest.raises(ValueError, match="topology does not match"):
        _validate_config(SimpleNamespace(config=bad_steps), {})

    bad_id = replace(config, settings=MappingProxyType({**config.settings, "parser_identity": "wrong/0"}))
    with pytest.raises(ValueError, match="parser_identity is invalid"):
        _validate_config(SimpleNamespace(config=bad_id), {})

    with pytest.raises(ValueError, match="bounds must be positive"):
        ProfileBounds(max_artifacts=0)


def test_missing_load_prerequisites_are_rejected_at_admission_and_handler(tmp_path: Path) -> None:
    config = load_config(ROOT / "appsec-review.toml").job("job_profile_data")
    job = build_job()
    load_unit = next(u for u in job.units if u.unit_id == "load.accepted_inputs")
    job_ctx = SimpleNamespace(
        run_id="2026-10-08-0001",
        attempt_id="attempt_0001",
        run_root=tmp_path,
        attempt_root=tmp_path / "jobs" / "job_profile_data" / "default" / "attempt_0001",
        repository_root=ROOT,
        target_root=tmp_path,
        source_fingerprint="0" * 64,
        config=config,
    )
    with pytest.raises(ProfileIntegrityError, match="accepted job_target_catalog"):
        load_unit.handler(UnitContext(job=job_ctx, unit_id="load.accepted_inputs", step_id="load", task_id="accepted_inputs", unit_root=tmp_path / "u", outputs={}))


def test_published_handoff_and_shard_match_declared_globs_and_schemas() -> None:
    by_name = {item.name: item for item in PRODUCES}
    assert set(by_name) == {"profile_data", "profile_data_handoff"}
    assert by_name["profile_data"] == PROFILE_DATA
    assert by_name["profile_data"].pattern == "**/*.sqlite"
    assert by_name["profile_data"].indexes == ("analysis",)
    assert by_name["profile_data_handoff"] == PROFILE_DATA_HANDOFF
    assert by_name["profile_data_handoff"].pattern == "*.json"
    assert PARSER_IDENTITY.startswith("appsec-review/")
    assert NORMALIZER_IDENTITY.startswith("appsec-review/")
    assert MAPPING_IDENTITY.startswith("appsec-review/")
