"""job_project_build: the declared Artifact inputs and outputs are the job's contract."""
from __future__ import annotations

from fnmatch import fnmatch
import json
from pathlib import Path

from jsonschema import Draft202012Validator, ValidationError
import pytest

from appsec_review.jobs.artifacts import (
    IMAGE_BUILD_STREAMS,
    PROBE_WORKSPACES,
    PROJECT_BUILD_DISPATCH,
    PROJECT_TOPOLOGY_REFINEMENT_INPUTS,
)
from appsec_review.jobs.job_project_build.job import CONSUMES, PRODUCES, SCHEMA, build_job
from appsec_review.jobs.job_project_build.repair import REPAIR_SCHEMA, apply_repair
from appsec_review.runtime.contracts import TargetAccess
from appsec_review.runtime.job import JobContext


def test_inputs_name_every_upstream_job_and_the_plan_handoff_is_the_one_hard_requirement() -> None:
    by_job: dict[str, set[str]] = {}
    for spec in CONSUMES:
        by_job.setdefault(spec.job, set()).add(spec.name)
    assert by_job == {
        "job_build_environment_analysis": {"build_environment"},
        "job_review_intake": {"model_preflight", "binary_evidence", "review_intake"},
        "job_target_analysis_plan": {"planning_feedback_cache", "analysis_plan", "analysis_plan_documents"},
        "job_target_catalog": {
            "target_artifact_inputs", "source_files", "declaration_symbols",
            "components", "target_documents", "build_units", "catalog_documents",
        },
    }
    job = build_job()
    assert job.upstream_jobs == tuple(sorted(by_job))
    assert job.target_access is TargetAccess.CHECKOUT
    assert job.always_execute is False and job.propagate_handoff is True


def test_outputs_are_declared_per_step_with_their_schema_and_disposition() -> None:
    declared = {item.name: item for item in PRODUCES}
    assert set(declared) == {
        "topology_refinement_inputs",
        "project_build_dispatch",
        "probe_workspaces",
        "image_build_streams",
    }
    assert PRODUCES == (
        PROJECT_TOPOLOGY_REFINEMENT_INPUTS,
        PROJECT_BUILD_DISPATCH,
        PROBE_WORKSPACES,
        IMAGE_BUILD_STREAMS,
    )
    assert declared["project_build_dispatch"].step == "acceptance"
    assert declared["project_build_dispatch"].schema == SCHEMA
    assert declared["project_build_dispatch"].sensitivity == "sensitive"
    assert declared["topology_refinement_inputs"].step == "plan"
    assert declared["probe_workspaces"].step == "probe" and declared["image_build_streams"].step == "image"
    steps = {unit.unit_id.split(".")[0] for unit in build_job().units}
    assert {item.step for item in PRODUCES} <= steps
    assert all(item.family == "build" for item in PRODUCES)
    assert all(item.pattern for item in PRODUCES)


def test_the_published_dispatch_document_lands_inside_its_declared_artifact_glob(tmp_path: Path) -> None:
    run_root = tmp_path / "run"
    attempt_root = run_root / "jobs" / "job_project_build" / "default" / "attempt_0001"
    ctx = JobContext(
        run_id="run", attempt_id="attempt_0001", trigger="test",
        repository_root=tmp_path, run_root=run_root, attempt_root=attempt_root,
        metadata_root=tmp_path / "meta", orchestration={}, config=build_job(), events=None,
        produces=PRODUCES, consumes=CONSUMES,
    )
    published = ctx.output_file(PROJECT_BUILD_DISPATCH, "accepted-project-build-dispatch.json")
    assert published == attempt_root / "out" / "project_build_dispatch" / "accepted-project-build-dispatch.json"
    assert fnmatch(published.name, PROJECT_BUILD_DISPATCH.pattern)
    assert PROBE_WORKSPACES.kind == "dir" and PROBE_WORKSPACES.pattern == "."


def test_the_job_carries_the_contract_and_declarations_it_was_built_from() -> None:
    job = build_job()
    assert job.produces == PRODUCES
    assert job.consumes == CONSUMES
    assert job.upstream_jobs == (
        "job_build_environment_analysis",
        "job_review_intake",
        "job_target_analysis_plan",
        "job_target_catalog",
    )


def test_every_input_requirement_and_dataset_field_is_pinned() -> None:
    for item in CONSUMES:
        expected_authority = (
            "operational"
            if item.job == "job_build_environment_analysis"
            else "producer_evidence"
        )
        assert item.authority == expected_authority
        assert item.store == "retrieval"
        assert item.description
    declared = {item.name: item for item in PRODUCES}
    assert declared["topology_refinement_inputs"].disposition == "protected"
    assert declared["project_build_dispatch"].disposition == "artifact_only"
    assert declared["probe_workspaces"].disposition == "protected"
    assert declared["image_build_streams"].disposition == "protected"
    assert declared["probe_workspaces"].optional is True
    assert declared["image_build_streams"].optional is True
    assert declared["project_build_dispatch"].optional is False
    assert all(item.description for item in PRODUCES)


@pytest.mark.parametrize("boundary", ["runtime", "json-schema"])
def test_repair_contract_rejects_legacy_schema(boundary: str) -> None:
    """The job-pass contract admits the current schema only, not a compatible older version."""
    recipe = {"image_profile": "native", "system_packages": [], "environment": {},
              "dependency_files": [], "reason": "accepted fixture recipe"}
    proposal = {"schema": REPAIR_SCHEMA, "system_packages": ["libssl-dev"], "environment": {},
                "package_manager": None, "dependency_restores": [], "reason": "fixture repair"}
    legacy = {**proposal, "schema": "appsec-review/build-image-repair/2"}
    if boundary == "runtime":
        repaired = apply_repair(recipe, proposal, build_system="cmake")
        assert repaired["system_packages"] == ["libssl-dev"]
        assert recipe["system_packages"] == []
        with pytest.raises(ValueError, match="repair proposal schema is unsupported"):
            apply_repair(recipe, legacy, build_system="cmake")
    else:
        path = Path(__file__).resolve().parents[3] / "docs/schemas/build-image-repair.schema.json"
        schema = json.loads(path.read_bytes())
        assert schema["$id"] == REPAIR_SCHEMA == "appsec-review/build-image-repair/3"
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema)
        validator.validate(proposal)
        with pytest.raises(ValidationError):
            validator.validate(legacy)
