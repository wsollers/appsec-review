"""job_language_build: the declared inputs and outputs are the job's contract."""
from __future__ import annotations

from fnmatch import fnmatch
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.jobs.artifacts import (
    BUILD_ACTIONS,
    BUILD_WORKSPACES,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    PROJECT_BUILD_DISPATCH,
)
from appsec_review.jobs.job_language_build.job import (
    CONSUMES,
    EXECUTOR_IDENTITY,
    PRODUCES,
    RECEIPT_SCHEMA,
    SCHEMA,
    _artifact,
    _safe_artifact,
    build_job,
)
from appsec_review.runtime.artifacts import Artifact
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from tests.unit.job_language_build.support import bind_job_io

FAMILIES = ("native", "go", "dotnet", "node", "python", "rust", "php", "java", "wasm")


def _declared() -> dict[str, Artifact]:
    return {item.name: item for item in PRODUCES}


def test_inputs_name_every_upstream_job_and_the_project_build_handoff_is_the_one_hard_requirement() -> None:
    by_job: dict[str, set[str]] = {}
    for art in CONSUMES:
        assert isinstance(art, Artifact)
        by_job.setdefault(art.job, set()).add(art.name)
    assert by_job == {
        "job_build_environment_analysis": {"build_environment"},
        "job_project_build": {"topology_refinement_inputs", "project_build_dispatch",
                              "probe_workspaces", "image_build_streams"},
        "job_review_intake": {"model_preflight", "binary_evidence", "review_intake"},
        "job_target_analysis_plan": {"planning_feedback_cache", "analysis_plan",
                                     "analysis_plan_documents"},
        "job_target_catalog": {"target_artifact_inputs", "source_files", "declaration_symbols",
                               "components", "target_documents", "build_units", "catalog_documents"},
    }
    assert PROJECT_BUILD_DISPATCH in CONSUMES and PROJECT_BUILD_DISPATCH.optional is False
    job = build_job()
    assert job.upstream_jobs == tuple(sorted(by_job))
    assert job.dispatch is DispatchClass.REVIEW_GRAPH and job.target_access is TargetAccess.CHECKOUT
    assert job.always_execute is False


def test_input_schemas_and_authority_are_pinned_per_dataset() -> None:
    schemas = {(item.job, item.name): item.schema for item in CONSUMES}
    assert schemas[("job_project_build", "project_build_dispatch")] == "appsec-review/project-build-dispatch/3"
    assert schemas[("job_project_build", "topology_refinement_inputs")] == "appsec-review/build-topology-refinement/1"
    assert schemas[("job_project_build", "probe_workspaces")] == "application/octet-stream"
    assert schemas[("job_project_build", "image_build_streams")] == "text/plain"
    assert schemas[("job_build_environment_analysis", "build_environment")] == "appsec-review/build-environment-analysis/1"
    assert schemas[("job_target_analysis_plan", "analysis_plan_documents")] == "appsec-review/target-analysis-plan/1"
    assert schemas[("job_target_catalog", "catalog_documents")] == "appsec-review/target-catalog/1"
    assert {schemas[("job_target_catalog", kind)] for kind in
            ("source_files", "declaration_symbols", "components", "target_documents", "build_units")} == {
        "appsec-review/retrieval-index/2"}
    authority = {
        producer: {item.authority for item in CONSUMES if item.job == producer}
        for producer in {item.job for item in CONSUMES}
    }
    assert authority["job_build_environment_analysis"] == {"operational"}
    for producer in ("job_project_build", "job_review_intake", "job_target_analysis_plan", "job_target_catalog"):
        assert authority[producer] == {"producer_evidence"}, producer


def test_outputs_are_declared_per_step_with_their_schema_and_disposition() -> None:
    declared = _declared()
    assert set(declared) == {"topology_refinement_inputs", "build_actions", "jvm_build_actions",
                             "language_build_receipts", "build_workspaces"}
    assert [(k, v.step, v.disposition, v.schema) for k, v in declared.items()] == [
        ("topology_refinement_inputs", "execute", "protected", "appsec-review/build-topology-refinement/1"),
        ("build_actions", "acceptance", "indexed", "appsec-review/retrieval-index/2"),
        ("jvm_build_actions", "execute", "indexed", "appsec-review/retrieval-index/2"),
        ("language_build_receipts", "acceptance", "artifact_only", SCHEMA),
        ("build_workspaces", "execute", "protected", "application/octet-stream"),
    ]
    assert declared["language_build_receipts"].sensitivity == "sensitive"
    assert declared["build_workspaces"].sensitivity == "sensitive"
    assert declared["topology_refinement_inputs"].sensitivity == "sensitive"
    assert declared["build_actions"].indexes == ("build",) and declared["build_actions"].pattern == "**/*.sqlite"
    assert declared["jvm_build_actions"].indexes == ("build",) and declared["jvm_build_actions"].pattern == "**/*.sqlite"
    assert declared["build_actions"].query_route == (
        "find/trace index=build; query_precomputed query_set=build_provenance")
    steps = {unit.unit_id.split(".")[0] for unit in build_job().units}
    assert {item.step for item in PRODUCES} <= steps
    assert all(item.family == "build" for item in PRODUCES)
    assert all(item.pattern or item.indexes for item in PRODUCES), "every output claims files or an index"
    assert SCHEMA == "appsec-review/language-build-handoff/2"
    assert RECEIPT_SCHEMA == "appsec-review/language-build-receipt/1"
    assert EXECUTOR_IDENTITY.startswith("appsec-review/generic-language-build-executor/5+")


def test_build_workspaces_claim_one_tree_per_family_lane() -> None:
    ws = _declared()["build_workspaces"]
    assert ws == BUILD_WORKSPACES
    assert ws.job == "job_language_build"
    assert ws.pattern == "." and ws.kind == "dir"
    ref = _declared()["topology_refinement_inputs"]
    assert ref == LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS
    assert fnmatch("abc.json", ref.pattern)


def test_the_published_receipt_set_lands_inside_its_declared_artifact_glob(tmp_path: Path) -> None:
    run_root = tmp_path / "run"
    attempt_root = run_root / "jobs" / "job_language_build" / "default" / "attempt_0001"
    job_ns = bind_job_io(SimpleNamespace(
        run_root=run_root, attempt_root=attempt_root,
        config=SimpleNamespace(job_id="job_language_build"),
    ))
    unit = SimpleNamespace(job=job_ns)
    document = {"schema": SCHEMA, "receipts": [], "gaps": []}
    identity = _artifact(unit, "accepted-language-builds.json", document)
    assert identity["path"] == (
        "jobs/job_language_build/default/attempt_0001/out/language_build_receipts/accepted-language-builds.json"
    )
    receipts = _declared()["language_build_receipts"]
    assert receipts == LANGUAGE_BUILD_RECEIPTS
    assert fnmatch("accepted-language-builds.json", receipts.pattern)
    written = json.loads((run_root / identity["path"]).read_text(encoding="utf-8"))
    assert written["schema"] == receipts.schema == SCHEMA
    assert identity["sha256"] and identity["size_bytes"] == (run_root / identity["path"]).stat().st_size
    assert _safe_artifact(run_root, identity) == document
    (run_root / identity["path"]).write_text(json.dumps({**document, "gaps": ["x"]}), encoding="utf-8")
    with pytest.raises(ValueError, match="artifact identity changed"):
        _safe_artifact(run_root, identity)
    with pytest.raises(ValueError, match="artifact path is invalid"):
        _safe_artifact(run_root, {**identity, "path": "../outside.json"})


def test_the_build_index_shard_carries_the_declared_prefix() -> None:
    declared = _declared()["build_actions"]
    assert declared == BUILD_ACTIONS
    shard = "language-build-attempt_0001-" + "f" * 64 + ".sqlite"
    from appsec_review.indexing.inventory import compile_glob
    assert compile_glob(declared.pattern).fullmatch(shard) is not None
    assert compile_glob(declared.pattern).fullmatch(f"default/{shard}") is not None
    assert compile_glob(JVM_BUILD_ACTIONS.pattern).fullmatch("jvm-build-unit-attempt_0001.sqlite") is not None


def test_the_job_carries_the_contract_and_declarations_it_was_built_from() -> None:
    job = build_job()
    assert job.produces == PRODUCES and job.consumes == CONSUMES
    assert (job.job_id, job.name, job.schema_identity) == ("job_language_build", "language_build", SCHEMA)


def test_every_input_requirement_and_dataset_declaration_field_is_pinned() -> None:
    assert len(CONSUMES) == 18
    assert len(PRODUCES) == 5
    for item in (*CONSUMES, *PRODUCES):
        assert item.description
        assert item.store == "retrieval"
