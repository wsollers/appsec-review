"""job_build_iteration: the declared Artifact inputs and outputs are the job's contract."""
from __future__ import annotations

from fnmatch import fnmatch
import json
from pathlib import Path

import pytest

from appsec_review.jobs.artifacts import (
    BUILD_ITERATION_RECORDS,
    BUILD_ITERATION_WORKSPACES,
    PROJECT_BUILD_DISPATCH,
)
from appsec_review.jobs.build_iterations import REQUEST_SCHEMA, SCHEMA, read_reference, retain
from appsec_review.jobs.job_build_iteration.job import (
    CONSUMES, PRODUCES, build_job, iteration_input_identity,
)
from appsec_review.jobs.job_language_build.job import CONSUMES as LANGUAGE_CONSUMES
from appsec_review.runtime.contracts import TargetAccess
from appsec_review.storage.atomic import canonical_json_sha256

RETAINED_CATEGORIES = (
    "graphs", "configurations", "requests", "receipts", "prepared", "failures", "completed",
    "invalidations", "failure-generation-selections", "contexts", "selections",
)


def _declared() -> dict[str, object]:
    return {item.name: item for item in PRODUCES}


def test_inputs_require_project_build_handoff_and_iteration_request_while_keeping_other_lanes_optional() -> None:
    assert CONSUMES == LANGUAGE_CONSUMES
    by_job: dict[str, set[str]] = {}
    for spec in CONSUMES:
        by_job.setdefault(spec.job, set()).add(spec.name)
    assert by_job == {
        "job_build_environment_analysis": {"build_environment"},
        "job_project_build": {
            "topology_refinement_inputs", "project_build_dispatch",
            "probe_workspaces", "image_build_streams",
        },
        "job_review_intake": {"model_preflight", "binary_evidence", "review_intake"},
        "job_target_analysis_plan": {"planning_feedback_cache", "analysis_plan", "analysis_plan_documents"},
        "job_target_catalog": {
            "target_artifact_inputs", "source_files", "declaration_symbols",
            "components", "target_documents", "build_units", "catalog_documents",
        },
    }
    assert PROJECT_BUILD_DISPATCH in CONSUMES and PROJECT_BUILD_DISPATCH.optional is False
    assert REQUEST_SCHEMA == "appsec-review/build-iteration-request/1"


def test_the_transaction_is_dispatched_internally_and_never_propagates_a_graph_handoff() -> None:
    job = build_job()
    assert job.target_access is TargetAccess.CHECKOUT
    assert job.always_execute is True and job.propagate_handoff is False
    assert job.upstream_jobs == (
        "job_build_environment_analysis",
        "job_project_build",
        "job_review_intake",
        "job_target_analysis_plan",
        "job_target_catalog",
    )
    assert "build_controller" not in job.upstream_jobs


def test_outputs_are_protected_operational_state_of_the_execute_step() -> None:
    declared = _declared()
    assert PRODUCES == (BUILD_ITERATION_RECORDS, BUILD_ITERATION_WORKSPACES)
    assert [(k, v.step, v.family, v.disposition, v.schema) for k, v in declared.items()] == [
        ("iteration_records", "execute", "build", "protected", "appsec-review/build-iterations/1"),
        ("workspace_records", "execute", "build", "protected", "application/json"),
    ]
    assert declared["iteration_records"].schema == SCHEMA
    for item in PRODUCES:
        assert item.sensitivity == "sensitive" and item.authority == "operational", item.name
        assert item.indexes == () and item.store == "retrieval"
        assert item.optional is True and item.pattern == "*.json", item.name
        assert item.description
    steps = {unit.unit_id.split(".")[0] for unit in build_job().units}
    assert {item.step for item in PRODUCES} == steps == {"execute"}


def test_controller_pointers_and_every_retained_category_are_claimed_by_iteration_records(tmp_path: Path) -> None:
    run_root = tmp_path / "2026-11-12-0001"
    run_root.mkdir()
    for category in RETAINED_CATEGORIES:
        ref = retain(run_root, category, {"category": category})
        assert ref["path"].startswith(f"artifacts/build/iterations/{category}/")
        assert fnmatch(Path(ref["path"]).name, BUILD_ITERATION_RECORDS.pattern)


def test_workspace_custody_files_are_claimed_by_workspace_records_and_not_by_the_language_lanes() -> None:
    assert BUILD_ITERATION_WORKSPACES.job == "job_build_iteration"
    assert BUILD_ITERATION_WORKSPACES.kind == "json"
    assert fnmatch("owner.json", BUILD_ITERATION_WORKSPACES.pattern)
    assert not fnmatch("stdout.log", BUILD_ITERATION_WORKSPACES.pattern)


def test_a_retained_request_lands_inside_its_glob_carries_the_request_schema_and_rereads_verbatim(
        tmp_path: Path) -> None:
    run_root = tmp_path / "2026-11-12-0001"
    run_root.mkdir()
    value = {"schema": REQUEST_SCHEMA, "run_id": run_root.name, "node_id": "build-unit-" + "a" * 20,
             "target": str(tmp_path / "target"), "binding": {"source_identity": "f" * 64}}
    reference = {**retain(run_root, "requests", value), "run_id": run_root.name}
    assert set(reference) == {"path", "sha256", "size_bytes", "run_id"}
    assert reference["path"].startswith("artifacts/build/iterations/requests/") and reference["path"].endswith(".json")
    written = run_root / reference["path"]
    assert written.stat().st_size == reference["size_bytes"]
    assert json.loads(written.read_bytes())["schema"] == REQUEST_SCHEMA
    assert read_reference(run_root, reference) == value
    completion = retain(run_root, "completed", {"request": reference, "terminal_status": "SUCCEEDED"})
    assert completion["path"].startswith("artifacts/build/iterations/completed/")
    written.write_text(json.dumps({**value, "node_id": "build-unit-" + "b" * 20}), encoding="utf-8")
    with pytest.raises(ValueError, match="integrity mismatch"):
        read_reference(run_root, reference)
    with pytest.raises(ValueError, match="integrity mismatch"):
        read_reference(run_root, {**reference, "path": "artifacts/build/iterations/requests/missing.json"})


def test_the_run_input_identity_is_the_claimed_request_or_an_explicit_absence(tmp_path: Path) -> None:
    run_root = tmp_path / "2026-11-12-0001"
    (run_root / "data/build/iterations").mkdir(parents=True)
    assert iteration_input_identity(None, run_root) == canonical_json_sha256({"iteration_request": None})
    value = {"schema": REQUEST_SCHEMA, "run_id": run_root.name, "node_id": "n"}
    reference = {**retain(run_root, "requests", value), "run_id": run_root.name}
    pending = run_root / "data/build/iterations/pending.json"
    pending.write_text(json.dumps({"request": reference, "before_generation": "g0"}), encoding="utf-8")
    identity = iteration_input_identity(tmp_path / "target", run_root)
    assert identity == canonical_json_sha256({"iteration_request": reference})
    assert identity != canonical_json_sha256({"iteration_request": None})
    other = {**reference, "sha256": "0" * 64}
    pending.write_text(json.dumps({"request": other}), encoding="utf-8")
    with pytest.raises(ValueError, match="integrity mismatch"):
        iteration_input_identity(None, run_root)


def test_the_job_carries_the_contract_and_declarations_it_was_built_from() -> None:
    from appsec_review.indexing import input_matrix
    from appsec_review.orchestration.topology import wave1_dependencies
    from appsec_review.runtime import DispatchClass, TargetAccess
    from appsec_review.runtime.registry import builtin_registry

    job = build_job()
    assert job.produces == PRODUCES and job.consumes == CONSUMES
    assert (job.job_id, job.name) == ("job_build_iteration", "build_iteration")
    assert job.dispatch is DispatchClass.INTERNAL_TRANSACTION
    assert job.target_access is TargetAccess.CHECKOUT
    assert job.always_execute is True and job.propagate_handoff is False and job.strict_gaps is True
    assert job.run_input_identity is iteration_input_identity
    assert [unit.unit_id for unit in job.units] == ["execute.node"]
    assert "job_build_iteration" in input_matrix.internal_producers()
    deps = wave1_dependencies(set(builtin_registry().job_ids()))
    assert deps is not None and "job_build_iteration" not in deps
