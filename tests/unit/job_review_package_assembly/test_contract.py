"""Contract, artifact, configuration, and topology parity unit tests for job_review_package_assembly."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from types import MappingProxyType, SimpleNamespace

import pytest

from appsec_review.config import load_config
from appsec_review.jobs import job_review_package_assembly as package
from appsec_review.jobs.accepted_review import SOURCE_CONTEXT_ARTIFACTS
from appsec_review.jobs.artifacts import ASSEMBLED_REVIEW_PACKAGES
from appsec_review.jobs.job_review_package_assembly.job import (
    CONSUMES,
    JOB_ID,
    PRODUCES,
    SCHEMA,
    TOPOLOGY,
    _validate_config,
    build_job,
)
from appsec_review.runtime.contracts import DispatchClass, TargetAccess, validate_job_artifacts
from appsec_review.runtime.registry import builtin_registry


REPO_ROOT = Path(__file__).resolve().parents[3]


def test_package_exports_and_registry_parity() -> None:
    assert package.__all__ == ("build_job",)
    assert package.build_job is build_job
    assert JOB_ID == "job_review_package_assembly"
    assert SCHEMA == "appsec-review/review-package-assembly/1"
    assert TOPOLOGY == {"publication": ("publish_packages",)}

    registry = builtin_registry()
    built = registry.build(JOB_ID)
    validate_job_artifacts(built)
    assert built.job_id == JOB_ID
    assert built.name == "review_package_assembly"
    assert built.schema_identity == SCHEMA
    assert built.produces == PRODUCES == (ASSEMBLED_REVIEW_PACKAGES,)
    assert built.consumes == CONSUMES == SOURCE_CONTEXT_ARTIFACTS
    assert tuple(unit.unit_id for unit in built.units) == ("publication.publish_packages",)


def test_datasets_and_contract_pins() -> None:
    built = build_job()
    validate_job_artifacts(built)
    assert len(PRODUCES) == 1
    declaration = PRODUCES[0]
    assert declaration is ASSEMBLED_REVIEW_PACKAGES
    assert declaration.job == JOB_ID
    assert declaration.name == "review_packages"
    assert declaration.pattern == "*.json"
    assert declaration.kind == "json"
    assert declaration.schema == "appsec-review/review-package-manifest/2"
    assert declaration.optional is False

    assert built.dispatch is DispatchClass.REVIEW_GRAPH
    assert built.target_access is TargetAccess.CHECKOUT
    assert built.always_execute is False
    assert built.propagate_handoff is True
    assert built.schedule_after == ("job_review_data_indexing",)
    assert "job_review_data_indexing" in built.upstream_jobs


def test_validate_config_accepts_central_config_and_rejects_mismatches() -> None:
    config = load_config(REPO_ROOT / "appsec-review.toml")
    job_cfg = config.job(JOB_ID)
    _validate_config(SimpleNamespace(config=job_cfg), None)

    with pytest.raises(ValueError, match="topology differs from central configuration"):
        _validate_config(SimpleNamespace(config=replace(job_cfg, steps={})), None)

    bad_step = replace(job_cfg.step("publication"), tasks={})
    with pytest.raises(ValueError, match="task differs from central configuration"):
        _validate_config(
            SimpleNamespace(config=replace(job_cfg, steps={"publication": bad_step})),
            None,
        )

    for invalid in (True, False, 0, -1, 101, "20", None):
        altered = replace(job_cfg, settings=MappingProxyType({"max_page_size": invalid}))
        with pytest.raises(ValueError, match="max_page_size must be an integer from 1 through 100"):
            _validate_config(SimpleNamespace(config=altered), None)

    for boundary in (1, 100):
        valid_cfg = replace(job_cfg, settings=MappingProxyType({"max_page_size": boundary}))
        _validate_config(SimpleNamespace(config=valid_cfg), None)
