"""Exact input, artifact, graph, upstream handoff, and document contracts for job_change_context_analysis."""
from __future__ import annotations

import ast
from dataclasses import replace
import inspect
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.artifacts import (
    BUILD_UNITS, CATALOG_DOCUMENTS, CHANGE_CONTEXT, CHANGE_CONTEXT_DOCUMENTS,
    CHANGE_CONTEXT_TOOL_IO, CHANGE_OPERATOR_EXPORTS, COMPONENTS, DECLARATION_SYMBOLS,
    GENERATED_SOURCE_BACKING, HISTORY_DOCUMENTS, HISTORY_SIGNALS, HISTORY_TOOL_IO,
    RAW_GIT_HISTORY, SOURCE_FILES, TARGET_ARTIFACT_INPUTS, TARGET_DOCUMENTS,
    TREE_SITTER_ACCEPTANCE, TREE_SITTER_AST, TREE_SITTER_COVERAGE,
    TREE_SITTER_NODE_SHARDS, TREE_SITTER_TOOL_IO,
)
from appsec_review.jobs.job_change_context_analysis import build_job, job
from appsec_review.runtime import plan_jobs
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.storage import atomic_json
from tests.handoff_fixture import write_fixture_handoff
from .support import artifact, context, document, raw_settings, write_resolved_config


EXPECTED_CONSUMES = (
    TARGET_ARTIFACT_INPUTS, SOURCE_FILES, DECLARATION_SYMBOLS,
    COMPONENTS, TARGET_DOCUMENTS, BUILD_UNITS, CATALOG_DOCUMENTS,
    HISTORY_SIGNALS, HISTORY_DOCUMENTS, RAW_GIT_HISTORY, HISTORY_TOOL_IO,
    TREE_SITTER_AST, TREE_SITTER_COVERAGE, TREE_SITTER_NODE_SHARDS,
    TREE_SITTER_ACCEPTANCE, GENERATED_SOURCE_BACKING, TREE_SITTER_TOOL_IO,
)
EXPECTED_PRODUCES = (
    CHANGE_CONTEXT, CHANGE_CONTEXT_DOCUMENTS, CHANGE_OPERATOR_EXPORTS, CHANGE_CONTEXT_TOOL_IO,
)
GRAPH = {
    "load.accepted_history": (),
    "load.external_sources": ("load.accepted_history",),
    "attribute.line_attribution": ("load.accepted_history",),
    "attribute.fix_on_fix": ("load.accepted_history",),
    "analyze.change_signals": ("load.external_sources",),
    "analyze.unit_signals": ("analyze.change_signals", "attribute.line_attribution", "attribute.fix_on_fix"),
    "analyze.rank": ("analyze.unit_signals",),
    "publish.index_change_context": ("analyze.rank",),
    "publish.publish_handoff": ("publish.index_change_context",),
}
WRITES = {
    "load_history_source": {"lifetime.json"},
    "external": {"external-sources.json"},
    "attribute_lines": {"attribution.json"},
    "fix_on_fix": {"fix-on-fix.json"},
    "change_signals": {"change-records.json"},
    "unit_signals": {"units.json"},
    "rank": {"signals.json"},
    "publish": {"change-context.json"},
    "publish_sources": {"change-context.json"},
}


def test_every_input_requirement_field_and_job_policy() -> None:
    built = build_job()
    assert built.consumes == job.CONSUMES == EXPECTED_CONSUMES
    assert built.upstream_jobs == (
        "job_target_catalog", "job_source_history_analysis", "job_tree_sitter_ast",
    )
    assert (built.dispatch, built.target_access, built.always_execute, built.propagate_handoff) == (
        DispatchClass.REVIEW_GRAPH, TargetAccess.CHECKOUT, False, True,
    )


def test_every_dataset_field() -> None:
    assert job.PRODUCES == EXPECTED_PRODUCES
    assert job.OPERATOR_EXPORTS is CHANGE_OPERATOR_EXPORTS
    assert all(item.job == job.PRODUCER for item in job.PRODUCES)
    assert CHANGE_CONTEXT.indexes == ("history",)
    assert CHANGE_CONTEXT_DOCUMENTS.indexes == ()
    assert CHANGE_OPERATOR_EXPORTS.indexes == ()
    assert CHANGE_CONTEXT_TOOL_IO.indexes == ()
    assert (
        CHANGE_CONTEXT.schema,
        CHANGE_CONTEXT_DOCUMENTS.schema,
        CHANGE_OPERATOR_EXPORTS.schema,
        CHANGE_CONTEXT_TOOL_IO.schema,
    ) == (
        "appsec-review/retrieval-index/2",
        "appsec-review/change-context-analysis/1",
        "application/json",
        "appsec-review/container-execution/1",
    )


def test_dag_shape_and_job_metadata(tmp_path: Path) -> None:
    built = build_job()
    assert {unit.unit_id: unit.dependencies for unit in built.units} == GRAPH
    assert [unit.unit_id for unit in built.units] == list(GRAPH)
    plan = plan_jobs((built,))
    assert plan.node("job_change_context_analysis.analyze.unit_signals").dependencies == (
        "job_change_context_analysis.analyze.change_signals",
        "job_change_context_analysis.attribute.line_attribution",
        "job_change_context_analysis.attribute.fix_on_fix",
    )
    assert built.produces == job.PRODUCES and built.consumes == job.CONSUMES
    assert built.schema_identity == "appsec-review/change-context-analysis/1"
    assert built.input_validators == (job._validate,)
    assert built.output_validators == () and all(unit.output_validators == () for unit in built.units)
    assert built.result_transform is None and built.strict_gaps is True
    result = {"outputs": {"publish.publish_handoff": {"schema": job.SCHEMA}}, "status": "SUCCEEDED"}
    assert built.finalize_result(context(tmp_path, "publish.publish_handoff").job, result) is result


def test_catalog_handoff_is_required_and_history_is_when_enabled_reject(tmp_path: Path) -> None:
    ctx = context(tmp_path, "load.accepted_history", source_fingerprint="fixture-snapshot").job
    job._validate(ctx, None)

    load_unit = next(unit.handler for unit in job.build_job().units if unit.unit_id == "load.accepted_history")
    with pytest.raises(ValueError, match="accepted job_target_catalog output is unavailable"):
        load_unit(SimpleNamespace(job=ctx))


def test_admission_enforces_required_catalog_and_conditional_history(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run_root = tmp_path / "run_with_catalog"
    with pytest.raises(ValueError, match="accepted upstream output is unavailable: job_target_catalog"):
        job._accepted_handoff(run_root, "job_target_catalog", required=True)
    assert job._accepted_handoff(run_root, "job_source_history_analysis", required=False) is None

    attempt_dir = run_root / "jobs/job_target_catalog/default/attempt_0001"
    cat_doc_dir = attempt_dir / "out/catalog_documents"
    child_docs = {
        "repository_discovery.partition_repository": (
            "partition.json",
            {"schema": "appsec-review/repository-partition/1", "source_fingerprint": "fixture-snapshot", "files": [], "gaps": []},
        ),
        "repository_discovery.discover_projects": (
            "projects.json",
            {"schema": "appsec-review/project-catalog/1", "projects": [], "gaps": []},
        ),
        "component_discovery.catalog_components": (
            "components.json",
            {"schema": "appsec-review/component-catalog/1", "components": [{"component_id": "root", "root": ""}], "gaps": []},
        ),
        "build_discovery.discover_build_systems": (
            "builds.json",
            {"schema": "appsec-review/build-systems/4", "systems": [], "source_only_scopes": [], "gaps": []},
        ),
        "build_discovery.discover_compile_commands": (
            "compile-commands.json",
            {"schema": "appsec-review/compile-commands/1", "files": [], "gaps": []},
        ),
        "build_discovery.catalog_build_targets": (
            "targets.json",
            {"schema": "appsec-review/build-targets/2", "targets": [], "gaps": []},
        ),
    }
    child_refs = {}
    for key, (fname, payload) in child_docs.items():
        cp = cat_doc_dir / fname
        atomic_json(cp, payload)
        child_refs[key] = job._artifact(run_root, cp)
    catalog_doc_path = cat_doc_dir / "target-catalog.json"
    atomic_json(catalog_doc_path, {
        "schema": "appsec-review/target-catalog/1",
        "source_fingerprint": "fixture-snapshot",
        "artifacts": child_refs,
    })
    handoff_path = attempt_dir / "handoff.json"
    write_fixture_handoff(run_root, handoff_path, {
        "application_run_id": run_root.name,
        "job_id": "job_target_catalog", "attempt_id": "attempt_0001", "source_fingerprint": "fixture-snapshot",
        "status": "ACCEPTED",
        "outputs": {"publish_catalog.publish_handoff": {"artifact": job._artifact(run_root, catalog_doc_path)}},
    })
    found_cat = accepted_handoff(run_root, "job_target_catalog")
    assert found_cat is not None
    catalog_sha = found_cat.sha256
    monkeypatch.setattr(
        job, "accepted_handoff",
        lambda root, jid: (
            SimpleNamespace(as_tuple=lambda: (found_cat.handoff, found_cat.sha256))
            if accepted_handoff(root, jid) is not None else None
        ),
    )
    got_handoff, got_sha = job._accepted_handoff(run_root, "job_target_catalog", required=True)
    assert got_sha == catalog_sha and got_handoff["job_id"] == "job_target_catalog"
    assert job._accepted_handoff(run_root, "job_tree_sitter_ast", required=False) is None

    ctx = context(tmp_path / "ctx", "load.accepted_history", source_fingerprint="fixture-snapshot").job
    ctx = replace(ctx, run_root=run_root)
    load_unit = next(unit.handler for unit in job.build_job().units if unit.unit_id == "load.accepted_history")
    degraded = load_unit(SimpleNamespace(job=ctx))
    assert degraded["available"] is False and degraded["terminal_status"] == "SKIPPED_NA"
    assert degraded["catalog_handoff_sha256"] == catalog_sha


def test_input_validation_checks_topology_task_order_and_glob_braces(tmp_path: Path) -> None:
    ctx = context(tmp_path, "load.accepted_history").job
    job._validate(ctx, None)

    with pytest.raises(ValueError, match="topology does not match"):
        job._validate(replace(ctx, config=SimpleNamespace(steps={})), None)

    fake_steps = SimpleNamespace(steps=job.TOPOLOGY, step=lambda _key: SimpleNamespace(tasks=("wrong",)))
    with pytest.raises(ValueError, match="task order mismatch: load"):
        job._validate(replace(ctx, config=fake_steps), None)

    bad_glob = raw_settings(**{"test_association.test_patterns": ["tests/{unclosed.py"]})
    with pytest.raises(ValueError, match="unbalanced brace in pattern"):
        job._validate(replace(ctx, config=replace(ctx.config, settings=bad_glob)), None)


def test_handlers_write_only_declared_document_names() -> None:
    tree = ast.parse(inspect.getsource(job.build_job))
    actual = {}
    for function in tree.body[0].body:
        if not isinstance(function, ast.FunctionDef):
            continue
        names = {
            node.args[1].value
            for node in ast.walk(function)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "_write"
            and len(node.args) > 1 and isinstance(node.args[1], ast.Constant)
        }
        if names:
            actual[function.name] = names
    assert actual == WRITES


def test_artifact_and_upstream_helpers_verify_identities_and_schemas(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    unit = context(tmp_path, "publish.publish_handoff")
    ref = job._write(unit, "change-context.json", {"schema": job.SCHEMA, "ok": True})
    assert document(unit, {"artifact": ref}) == {"schema": job.SCHEMA, "ok": True}
    assert job._read(unit.job.run_root, ref) == {"schema": job.SCHEMA, "ok": True}
    assert ref["path"].startswith("jobs/job_change_context_analysis/default/attempt_0001/out/change_context_documents/")

    with pytest.raises(ValueError, match="artifact identity mismatch"):
        job._read_bytes(unit.job.run_root, {"path": "../outside.json", "sha256": ref["sha256"]})
    with pytest.raises(ValueError, match="artifact identity mismatch"):
        job._read_bytes(unit.job.run_root, {"path": "missing.json", "sha256": ref["sha256"]})
    with pytest.raises(ValueError, match="artifact identity mismatch"):
        job._read_bytes(unit.job.run_root, {"path": ref["path"], "sha256": "0" * 64})

    result_ref = artifact(unit, "result.json", {"outputs": {"x": 1}})
    assert job._accepted_outputs(unit.job.run_root, {
        "resolving_paths": {"result": result_ref["path"]}, "artifacts": [result_ref],
    }) == {"x": 1}
    with pytest.raises(ValueError, match="accepted handoff does not pin its result"):
        job._accepted_outputs(unit.job.run_root, {"resolving_paths": {"result": "unlisted.json"}, "artifacts": []})

    write_resolved_config(unit.job.run_root, history_overrides={"bulk_change_file_threshold": 123})
    assert job._resolved_job_settings(unit.job.run_root, "job_source_history_analysis")["bulk_change_file_threshold"] == 123

    monkeypatch.setattr(job, "load_accepted_catalog", lambda _root: {
        "source_fingerprint": "snapshot",
        "catalog_handoff_sha256": "cat-sha",
        "components": [{"component_id": "root", "root": ""}, {"component_id": "svc", "root": "services/api"}],
    })
    loaded = job._load_catalog(unit.job.run_root)
    assert loaded == {
        "source_fingerprint": "snapshot",
        "catalog_handoff_sha256": "cat-sha",
        "components": [{"component_id": "root", "root": "."}, {"component_id": "svc", "root": "services/api"}],
    }
