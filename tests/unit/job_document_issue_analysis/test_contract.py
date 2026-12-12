"""Contract, artifact, topology, registry, and config validation tests for job_document_issue_analysis."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from types import MappingProxyType, SimpleNamespace

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.artifacts import (
    ASSEMBLED_REVIEW_PACKAGES,
    DOCUMENT_DRIFT_ISSUES,
    DOCUMENT_ISSUE_LEDGER,
    DOCUMENT_NAVIGATION,
    DOCUMENT_VALIDATION_SNAPSHOT,
)
from appsec_review.jobs.job_document_issue_analysis import build_job as package_build_job
from appsec_review.jobs.job_document_issue_analysis.job import (
    CONSUMES,
    JOB_ID,
    PRODUCES,
    SCHEMA,
    UNADJUDICATED_GAP,
    _schema_path,
    _validate_config,
    build_job,
)
from appsec_review.runtime.contracts import (
    DispatchClass,
    TargetAccess,
    validate_job_artifacts,
)
from appsec_review.runtime.registry import builtin_registry


REPO_ROOT = Path(__file__).resolve().parents[3]


def test_job_contract_datasets_and_registry_parity() -> None:
    assert package_build_job is build_job
    job = build_job()
    assert job.job_id == JOB_ID == "job_document_issue_analysis"
    assert job.name == "document_issue_analysis"
    assert job.schema_identity == SCHEMA == "appsec-review/document-issue-ledger/1"
    assert [unit.unit_id for unit in job.units] == ["analysis.map_and_adjudicate"]
    assert _schema_path().is_file()
    assert "not adjudicated" in UNADJUDICATED_GAP

    assert PRODUCES == (
        DOCUMENT_NAVIGATION,
        DOCUMENT_ISSUE_LEDGER,
        DOCUMENT_DRIFT_ISSUES,
        DOCUMENT_VALIDATION_SNAPSHOT,
    )
    assert {item.name for item in PRODUCES} == {
        "document_issue_ledger",
        "document_drift_issues",
        "document_navigation",
        "validation_snapshot",
    }
    assert DOCUMENT_ISSUE_LEDGER.step == "analysis"
    assert DOCUMENT_ISSUE_LEDGER.family == "documents"
    assert DOCUMENT_ISSUE_LEDGER.disposition == "artifact_only"
    assert DOCUMENT_ISSUE_LEDGER.authority == "provisional"
    assert DOCUMENT_ISSUE_LEDGER.kind == "json"

    assert DOCUMENT_NAVIGATION.disposition == "indexed"
    assert DOCUMENT_NAVIGATION.authority == "provisional"
    assert DOCUMENT_NAVIGATION.kind == "sqlite"

    validate_job_artifacts(job)
    assert job.produces == PRODUCES
    assert job.consumes == CONSUMES
    assert job.dispatch is DispatchClass.REVIEW_GRAPH
    assert job.target_access is TargetAccess.CHECKOUT
    assert job.schedule_after == ("job_review_package_assembly",)
    assert job.always_execute is False
    assert job.propagate_handoff is True
    assert ASSEMBLED_REVIEW_PACKAGES in CONSUMES

    reg = builtin_registry()
    built = reg.build(JOB_ID)
    assert built.job_id == JOB_ID
    assert built.produces == PRODUCES
    assert built.consumes == CONSUMES
    assert built.schedule_after == ("job_review_package_assembly",)


def test_central_config_matches_validator() -> None:
    cfg = load_config(REPO_ROOT / "appsec-review.toml")
    job_cfg = cfg.job(JOB_ID)
    assert dict(job_cfg.settings) == {
        "max_source_files": 200000,
        "max_source_file_bytes": 1048576,
        "max_comments_per_file": 4000,
        "max_comment_bytes": 32768,
        "max_prose_records": 200000,
        "max_prose_bytes": 32768,
        "max_issue_records": 200000,
    }
    _validate_config(SimpleNamespace(config=job_cfg), None)


@pytest.mark.parametrize(
    "bad_settings",
    [
        {},
        {"max_source_files": 20000},
        {"max_source_files": 20000, "max_source_file_bytes": 1024, "extra": 1},
        {"max_source_files": 0, "max_source_file_bytes": 1024},
        {"max_source_files": 10, "max_source_file_bytes": 0},
        {"max_source_files": -5, "max_source_file_bytes": 1024},
        {"max_source_files": True, "max_source_file_bytes": 1024},
        {"max_source_files": 10, "max_source_file_bytes": False},
        {"max_source_files": "10", "max_source_file_bytes": 1024},
        {"max_source_files": 10, "max_source_file_bytes": None},
    ],
    ids=[
        "empty",
        "missing-bytes",
        "extra-key",
        "zero-files",
        "zero-bytes",
        "negative-files",
        "bool-files",
        "bool-bytes",
        "str-files",
        "none-bytes",
    ],
)
def test_validate_config_rejects_invalid_settings(bad_settings: dict[str, object]) -> None:
    base_cfg = load_config(REPO_ROOT / "appsec-review.toml").job(JOB_ID)
    bad_cfg = replace(base_cfg, settings=MappingProxyType(bad_settings))
    with pytest.raises(ValueError, match="document issue analysis requires positive bounded source settings"):
        _validate_config(SimpleNamespace(config=bad_cfg), None)


def test_validate_config_rejects_mismatched_steps_or_tasks() -> None:
    base_cfg = load_config(REPO_ROOT / "appsec-review.toml").job(JOB_ID)
    wrong_steps = replace(base_cfg, steps=MappingProxyType({"other": base_cfg.step("analysis")}))
    with pytest.raises(ValueError, match="document issue analysis topology differs from central configuration"):
        _validate_config(SimpleNamespace(config=wrong_steps), None)

    existing_task = base_cfg.step("analysis").task("map_and_adjudicate")
    wrong_tasks = replace(
        base_cfg,
        steps=MappingProxyType(
            {
                "analysis": replace(
                    base_cfg.step("analysis"),
                    tasks=MappingProxyType({"wrong_task": replace(existing_task, task_id="wrong_task")}),
                )
            }
        ),
    )
    with pytest.raises(ValueError, match="document issue analysis topology differs from central configuration"):
        _validate_config(SimpleNamespace(config=wrong_tasks), None)
