from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config import load_config
from appsec_review.indexing.input_matrix import INPUT_SOURCES
from appsec_review.jobs.artifacts import (
    CPG_BINARY,
    CPG_GRAPH_COVERAGE,
    CPG_SCOPE_COVERAGE,
    CPG_SUMMARY,
)
import appsec_review.jobs.job_cpg_analysis as cpg_pkg
from appsec_review.jobs.job_cpg_analysis import JOB_ID, JOERN_DISABLED, JOERN_GAP, build_job
from appsec_review.jobs.job_cpg_analysis.job import CONSUMES, PRODUCES, SCHEMA, _validate
from appsec_review.orchestration.topology import describe_wave1
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.runtime.registry import builtin_registry


REPO_ROOT = Path(__file__).resolve().parents[3]


def test_package_exports_and_registry_topology_parity() -> None:
    assert set(cpg_pkg.__all__) == {
        "CONSUMES", "JOB_ID", "JOERN_DISABLED", "JOERN_GAP", "PRODUCES", "RETIREMENT_REASON", "build_job", "retirement_metadata",
    }
    assert cpg_pkg.RETIREMENT_REASON == "retired_by_policy_oom_replaced_by_alternate_cpg"
    assert cpg_pkg.retirement_metadata() == {
        "retired": True,
        "reason": "retired_by_policy_oom_replaced_by_alternate_cpg",
        "tool_id": "tool-joern",
        "manual_only": True,
        "replacement": "alternate_cpg",
    }
    assert JOB_ID == "job_cpg_analysis"
    assert JOERN_GAP.startswith("BLOCKED:")
    assert JOERN_DISABLED.startswith("DISABLED:")

    config = load_config(REPO_ROOT / "appsec-review.toml")
    registry = builtin_registry()
    registry.require_matches(config.jobs, surface="central configuration")
    job = registry.build(JOB_ID)
    assert job.job_id == JOB_ID
    assert job.name == "cpg_analysis"
    assert job.schema_identity == SCHEMA
    assert job.implementation_identity is None
    assert [u.unit_id for u in job.units] == [
        "load.accepted_cpp",
        "generate.scopes",
        "acceptance.publish_handoff",
    ]
    assert job.units[0].dependencies == ()
    assert job.units[1].dependencies == ("load.accepted_cpp",)
    assert job.units[2].dependencies == ("load.accepted_cpp", "generate.scopes")

    job_cfg = config.job(JOB_ID)
    assert job_cfg.settings["enabled"] is False
    assert job_cfg.settings["workers"] == 1
    assert job_cfg.settings["max_cpg_bytes"] == 2147483648
    assert job_cfg.settings["seeded"]["unit_limit"] == 50000
    assert job_cfg.settings["seeded"]["include_scan_files"] == 25000
    default_wave = describe_wave1(config, registry)
    assert JOB_ID not in {entry["job_id"] for entry in default_wave["jobs"]}
    enabled_wave = describe_wave1(config, registry, include=(JOB_ID,))
    wave1 = {entry["job_id"]: entry for entry in enabled_wave["jobs"]}
    assert JOB_ID in wave1
    assert "job_cpp_compiled_analysis" in wave1[JOB_ID]["dependencies"]
    assert set(job.upstream_jobs) >= {
        "job_cpp_compiled_analysis",
        "job_target_catalog",
        "job_evidence_collection",
    }
    order = [entry["job_id"] for entry in enabled_wave["jobs"]]
    assert order.index(JOB_ID) < order.index("job_review_data_indexing")

    matrix_by_name = {row[0]: row for row in INPUT_SOURCES}
    assert matrix_by_name["joern_cpg"] == (
        "joern_cpg",
        ("job_cpg_analysis",),
        "artifact_only",
        (),
        ("coverage",),
    )


def test_contract_and_dataset_declarations() -> None:
    job = build_job()
    assert job.dispatch is DispatchClass.REVIEW_GRAPH
    assert job.target_access is TargetAccess.CHECKOUT
    assert job.always_execute is False
    assert job.schedule_after == ("job_cpp_compiled_analysis",)
    assert job.produces == PRODUCES == (
        CPG_GRAPH_COVERAGE,
        CPG_SCOPE_COVERAGE,
        CPG_SUMMARY,
        CPG_BINARY,
    )
    assert job.consumes == CONSUMES
    assert len(CONSUMES) > 0
    assert set(job.upstream_jobs) >= {
        "job_cpp_compiled_analysis",
        "job_evidence_collection",
        "job_target_catalog",
    }


def test_input_validator_enforces_step_and_task_configuration() -> None:
    config = load_config(REPO_ROOT / "appsec-review.toml")
    _validate(SimpleNamespace(config=config.job(JOB_ID)), None)

    bad_steps = SimpleNamespace(config=SimpleNamespace(steps=("load", "acceptance")))
    with pytest.raises(ValueError, match="CPG-analysis topology does not match central configuration"):
        _validate(bad_steps, None)

    def _step_mismatch(step_name: str):
        if step_name == "generate":
            return SimpleNamespace(tasks=("wrong_task",))
        return config.job(JOB_ID).step(step_name)

    bad_tasks = SimpleNamespace(
        config=SimpleNamespace(
            steps=("load", "generate", "acceptance"),
            step=_step_mismatch,
        )
    )
    with pytest.raises(ValueError, match="CPG-analysis task configuration mismatch: generate"):
        _validate(bad_tasks, None)
