"""Contract, artifact, configuration, and topology parity unit tests for job_review_data_indexing."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config import load_config
from appsec_review.jobs import job_review_data_indexing as package
from appsec_review.jobs.artifacts import (
    ACCEPTED_INPUT_SUMMARY,
    COVERAGE_MATRICES,
    CROSS_DOMAIN_LINKS,
    DATASET_AUDIT_REPORT,
    DATASET_INVENTORY,
    DERIVED_CHECKPOINTS,
    FTS_IMAGE_VALIDATION,
    PRECOMPUTED_PRODUCTS,
    REVIEW_INDEX_MANIFEST,
    VALIDATION_SNAPSHOT,
)
from appsec_review.jobs.job_review_data_indexing import job as job_module
from appsec_review.jobs.job_review_data_indexing.job import (
    CONSUMES,
    FOLLOW_UP_STATUS,
    GRAPH_DEPENDENT,
    GRAPH_FOLLOW_UP,
    INDEX_MANIFEST,
    INVENTORY_RULE,
    JOB_ID,
    PRODUCES,
    PRODUCT_SETS,
    SCHEDULE_AFTER,
    SCHEMA,
    TOPOLOGY,
    _validate,
    build_job,
    downstream_jobs,
    registry_providers,
)
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.runtime.registry import builtin_registry


REPO_ROOT = Path(__file__).resolve().parents[3]


def test_package_exports_and_lazy_downstream_jobs_attribute() -> None:
    assert package.__all__ == ["JOB_ID", "build_job"]
    assert package.JOB_ID == JOB_ID == "job_review_data_indexing"
    assert package.build_job is build_job
    expected_downstream = downstream_jobs()
    assert expected_downstream == job_module.DOWNSTREAM_JOBS
    assert "job_inference_security_review" in expected_downstream or "job_poc_generation" in expected_downstream
    assert JOB_ID not in expected_downstream
    with pytest.raises(AttributeError, match="NO_SUCH_EXPORT"):
        getattr(job_module, "NO_SUCH_EXPORT")


def test_datasets_and_contract_match_registry_and_central_configuration() -> None:
    config = load_config(REPO_ROOT / "appsec-review.toml")
    job_config = config.job(JOB_ID)
    assert tuple(job_config.steps) == tuple(TOPOLOGY)
    for step, tasks in TOPOLOGY.items():
        assert tuple(job_config.step(step).tasks) == tasks
    assert len(PRODUCT_SETS) == 11

    registry = builtin_registry()
    built = registry.build(JOB_ID)
    assert built.job_id == JOB_ID
    assert built.schema_identity == SCHEMA == "appsec-review/review-data-indexing/1"
    assert INVENTORY_RULE == "appsec-review/dataset-inventory-index/2"
    assert INDEX_MANIFEST == REVIEW_INDEX_MANIFEST
    assert built.produces == PRODUCES == (
        ACCEPTED_INPUT_SUMMARY,
        CROSS_DOMAIN_LINKS,
        PRECOMPUTED_PRODUCTS,
        DERIVED_CHECKPOINTS,
        FTS_IMAGE_VALIDATION,
        DATASET_AUDIT_REPORT,
        COVERAGE_MATRICES,
        DATASET_INVENTORY,
        REVIEW_INDEX_MANIFEST,
        VALIDATION_SNAPSHOT,
    )
    assert built.consumes == CONSUMES
    assert built.schedule_after == SCHEDULE_AFTER
    assert built.dispatch is DispatchClass.REVIEW_GRAPH
    assert built.target_access is TargetAccess.CHECKOUT
    assert built.always_execute is False
    assert built.propagate_handoff is True
    assert "job_threat_model_generation" in built.schedule_after
    assert "job_owasp_control_assessment" not in built.schedule_after
    assert "job_owasp_control_assessment" not in built.upstream_jobs
    assert "job_sanitizer_build" in built.upstream_jobs
    assert "job_codeql_analysis" in built.upstream_jobs

    by_name = {item.name: item for item in PRODUCES}
    assert set(by_name) == {
        "accepted_input_summary",
        "cross_domain_links",
        "precomputed_products",
        "derived_checkpoints",
        "fts_image_validation",
        "dataset_audit_report",
        "coverage_matrices",
        "dataset_inventory",
        "index_manifest",
        "validation_snapshot",
    }
    assert by_name["index_manifest"].optional is False
    assert by_name["dataset_inventory"].kind == "sqlite"
    assert by_name["cross_domain_links"].kind == "sqlite"
    assert by_name["precomputed_products"].kind == "sqlite"
    assert by_name["index_manifest"].kind == "json"

    unit_ids = tuple(unit.unit_id for unit in built.units)
    assert unit_ids == (
        "load.accepted_inputs",
        "links.cross_domain",
        *(f"precompute.{name}" for name in PRODUCT_SETS),
        "fts.image_validation",
        "audit.inventory",
        "matrix.coverage",
        "publish.inventory_index",
    )


def test_registry_providers_and_follow_up_constants() -> None:
    job_ids, declarations, consumes = registry_providers()
    registry = builtin_registry()
    built = registry.build(JOB_ID)
    assert job_ids == registry.job_ids()
    assert JOB_ID in declarations and declarations[JOB_ID] == PRODUCES
    assert consumes[JOB_ID] == tuple(sorted(built.consumed_jobs))
    assert FOLLOW_UP_STATUS == "pending_follow_up"
    assert GRAPH_DEPENDENT == frozenset({"hotspot_context", "review_package"})
    assert len(GRAPH_FOLLOW_UP) == 6


def test_input_validator_enforces_step_and_task_topology() -> None:
    config = load_config(REPO_ROOT / "appsec-review.toml")
    job_config = config.job(JOB_ID)
    _validate(SimpleNamespace(config=job_config), None)

    missing_step = dict(job_config.steps)
    missing_step.pop("publish")
    with pytest.raises(ValueError, match="topology does not match central configuration"):
        _validate(SimpleNamespace(config=replace(job_config, steps=missing_step)), None)

    bad_step = replace(job_config.step("audit"), tasks={})
    altered_steps = {**job_config.steps, "audit": bad_step}
    with pytest.raises(ValueError, match="task configuration mismatch: audit"):
        _validate(SimpleNamespace(config=replace(job_config, steps=altered_steps)), None)
