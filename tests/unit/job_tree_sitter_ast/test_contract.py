"""Code-level contract pins, Artifact declarations, validator bounds, and node-shard schema parity."""

from __future__ import annotations

from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.job_tree_sitter_ast.job import (
    CONSUMES,
    PRODUCES,
    TOPOLOGY as JOB_TOPOLOGY,
    _grammar_locks,
    _read_verified,
    _validate,
    build_job,
)
from appsec_review.jobs.job_tree_sitter_ast.model import GrammarLock, Scope
from appsec_review.jobs.job_tree_sitter_ast.normalize import normalize_scope
from appsec_review.orchestration.topology import wave1_dependencies
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.runtime.registry import builtin_registry
from appsec_review.storage import atomic_json, file_sha256

ROOT = Path(__file__).resolve().parents[3]


def test_every_input_requirement_and_dispatch_field_is_pinned() -> None:
    expected = [
        ("job_review_intake", "review_intake", "json", False, "appsec-review/review-intake/1"),
        ("job_target_catalog", "target_artifact_inputs", "json", False, "appsec-review/target-artifact-intake/1"),
        ("job_target_catalog", "source_files", "sqlite", False, "appsec-review/retrieval-index/2"),
        ("job_target_catalog", "declaration_symbols", "sqlite", False, "appsec-review/retrieval-index/2"),
        ("job_target_catalog", "components", "sqlite", False, "appsec-review/retrieval-index/2"),
        ("job_target_catalog", "target_documents", "sqlite", False, "appsec-review/retrieval-index/2"),
        ("job_target_catalog", "build_units", "sqlite", False, "appsec-review/retrieval-index/2"),
        ("job_target_catalog", "catalog_documents", "json", False, "appsec-review/target-catalog/1"),
        ("job_language_build", "topology_refinement_inputs", "json", False, "appsec-review/build-topology-refinement/1"),
        ("job_language_build", "build_actions", "sqlite", False, "appsec-review/retrieval-index/2"),
        ("job_language_build", "jvm_build_actions", "sqlite", True, "appsec-review/retrieval-index/2"),
        ("job_language_build", "language_build_receipts", "json", False, "appsec-review/language-build-handoff/2"),
        ("job_language_build", "build_workspaces", "dir", True, "application/octet-stream"),
    ]
    assert [(item.job, item.name, item.kind, item.optional, item.schema) for item in CONSUMES] == expected
    job = build_job()
    registered = builtin_registry().build("job_tree_sitter_ast")
    assert registered.job_id == job.job_id == "job_tree_sitter_ast"
    assert job.produces == PRODUCES
    assert job.consumes == CONSUMES
    assert job.upstream_jobs == ("job_review_intake", "job_target_catalog", "job_language_build")
    assert job.schedule_after == ()
    assert job.dispatch == DispatchClass.REVIEW_GRAPH
    assert job.target_access == TargetAccess.CHECKOUT
    assert job.always_execute is False


def test_wave1_dependencies_toggle_language_build_ordering() -> None:
    registered = set(builtin_registry().job_ids())
    deps = wave1_dependencies(registered)
    assert deps is not None
    assert "job_language_build" in deps["job_tree_sitter_ast"]
    deps_no_lb = wave1_dependencies(registered - {"job_language_build"})
    assert deps_no_lb is not None
    assert "job_language_build" not in deps_no_lb["job_tree_sitter_ast"]


def test_every_dataset_field_is_pinned() -> None:
    common = {
        "job": "job_tree_sitter_ast",
        "family": "syntax",
        "authority": "producer_evidence",
        "sensitivity": "internal",
        "store": "retrieval",
        "indexes": (),
        "query_route": "query_dataset_inventory (sanitized identity, hash, status and coverage only)",
    }
    expected = [
        {
            **common,
            "name": "tree_sitter_ast",
            "pattern": "**/*.sqlite",
            "kind": "sqlite",
            "optional": False,
            "description": "Retrieval index shard of Tree-sitter syntax definitions, calls, and AST entities.",
            "schema": "appsec-review/tree-sitter-normalizer/1",
            "step": "parse",
            "disposition": "indexed",
            "indexes": ("analysis",),
            "query_route": "query_syntax subject=source_file/ast_node; find/trace/search index=analysis kind=ast_node",
        },
        {
            **common,
            "name": "tree_sitter_coverage",
            "pattern": "**/*.sqlite",
            "kind": "sqlite",
            "optional": True,
            "description": "Retrieval index shard of Tree-sitter parse coverage across target files.",
            "schema": "appsec-review/tree-sitter-ast/1",
            "step": "acceptance",
            "disposition": "indexed",
            "indexes": ("analysis",),
            "query_route": "coverage index=analysis",
        },
        {
            **common,
            "name": "tree_sitter_node_shards",
            "pattern": "**/*.sqlite",
            "kind": "sqlite",
            "optional": True,
            "description": "Detailed Tree-sitter AST node SQLite shards per language/partition.",
            "schema": "appsec-review/tree-sitter-normalizer/1",
            "step": "parse",
            "disposition": "artifact_only",
        },
        {
            **common,
            "name": "tree_sitter_cfg",
            "pattern": "**/*.sqlite",
            "kind": "sqlite",
            "optional": True,
            "description": "Per-function Tree-sitter control-flow graph SQLite shards.",
            "schema": "appsec-review/tree-sitter-cfg/1",
            "step": "parse",
            "disposition": "artifact_only",
        },
        {
            **common,
            "name": "tree_sitter_scope_results",
            "pattern": "*.json",
            "kind": "json",
            "optional": True,
            "description": "Per-language/scope Tree-sitter parse metrics.",
            "schema": "appsec-review/tree-sitter-ast/1",
            "step": "parse",
            "disposition": "artifact_only",
        },
        {
            **common,
            "name": "tree_sitter_acceptance",
            "pattern": "*.json",
            "kind": "json",
            "optional": False,
            "description": "Tree-sitter parse summary, shard directory index, and coverage report.",
            "schema": "appsec-review/tree-sitter-ast/1",
            "step": "acceptance",
            "disposition": "artifact_only",
        },
        {
            **common,
            "name": "generated_source_backing",
            "pattern": "**/*",
            "kind": "file",
            "optional": True,
            "description": "Backed generated source snapshots parsed from build workspaces.",
            "schema": "appsec-review/generated-source-backing/1",
            "step": "load",
            "disposition": "artifact_only",
        },
        {
            **common,
            "name": "tree_sitter_tool_io",
            "pattern": "**/*",
            "kind": "file",
            "optional": True,
            "description": "Tree-sitter worker batch execution logs.",
            "schema": "appsec-review/container-execution/1",
            "step": "parse",
            "disposition": "protected",
            "sensitivity": "sensitive",
        },
    ]
    assert [asdict(item) for item in PRODUCES] == expected


def test_validator_enforces_topology_step_order_and_numeric_bounds() -> None:
    job_cfg = load_config(ROOT / "appsec-review.toml").job("job_tree_sitter_ast")
    _validate(SimpleNamespace(config=job_cfg), None)

    bad_steps = replace(job_cfg, steps={})
    with pytest.raises(ValueError, match="topology does not match"):
        _validate(SimpleNamespace(config=bad_steps), None)

    bad_load_step = replace(job_cfg.steps["load"], tasks={})
    bad_tasks = replace(job_cfg, steps={**job_cfg.steps, "load": bad_load_step})
    with pytest.raises(ValueError, match="task order mismatch: load"):
        _validate(SimpleNamespace(config=bad_tasks), None)
    assert tuple(JOB_TOPOLOGY) == ("load", "plan", "parse", "acceptance")

    for key, bad_value, match in (
        ("workers", True, "setting is invalid: workers"),
        ("workers", 0, "setting is invalid: workers"),
        ("workers", 65, "exceed the production ceiling"),
        ("max_file_bytes", 64 * 1024 * 1024 + 1, "exceed the production ceiling"),
        ("max_files_per_scope", 100_001, "exceed the production ceiling"),
        ("max_source_bytes_per_scope", 2_147_483_649, "exceed the production ceiling"),
        ("max_nodes_per_file", 2_000_001, "exceed the production ceiling"),
        ("max_nodes_per_scope", 20_000_001, "exceed the production ceiling"),
    ):
        mutated = replace(job_cfg, settings={**job_cfg.settings, key: bad_value})
        with pytest.raises(ValueError, match=match):
            _validate(SimpleNamespace(config=mutated), None)
    assert job_cfg.settings["max_nodes_per_scope"] >= 3 * job_cfg.settings["max_nodes_per_file"]
    assert job_cfg.settings["max_files_per_scope"] <= 100_000
    assert job_cfg.settings["max_source_bytes_per_scope"] >= job_cfg.settings["max_file_bytes"]


def test_grammar_locks_and_read_verified_enforce_invariants(tmp_path: Path) -> None:
    locks, doc = _grammar_locks(ROOT)
    assert doc["image_id"] == "tool-tree-sitter"
    assert locks["C/C++"] == locks["C++"]

    fake_repo = tmp_path / "repo"
    lock_file = fake_repo / "containers" / "tools" / "tree-sitter" / "assets.lock.json"
    atomic_json(lock_file, {"schema": "wrong/1", "image_id": "tool-tree-sitter"})
    with pytest.raises(ValueError, match="asset lock identity is invalid"):
        _grammar_locks(fake_repo)

    atomic_json(lock_file, {"schema": "appsec-review/assets-lock/1", "image_id": "wrong-tool"})
    with pytest.raises(ValueError, match="asset lock identity is invalid"):
        _grammar_locks(fake_repo)

    run_root = tmp_path / "run"
    run_root.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="unavailable or outside the run"):
        _read_verified(run_root, {"path": "../outside.json", "sha256": file_sha256(outside)})
    with pytest.raises(ValueError, match="unavailable or outside the run"):
        _read_verified(run_root, {"path": "missing.json", "sha256": "0" * 64})

    inside = run_root / "list.json"
    inside.write_text("[1, 2]", encoding="utf-8")
    with pytest.raises(ValueError, match="hash changed"):
        _read_verified(run_root, {"path": "list.json", "sha256": "0" * 64})
    with pytest.raises(ValueError, match="must be an object"):
        _read_verified(run_root, {"path": "list.json", "sha256": file_sha256(inside)})


def test_emitted_node_shard_matches_its_declared_artifact_schema(tmp_path: Path) -> None:
    data = b"x = 1\n"
    digest = hashlib.sha256(data).hexdigest()
    fingerprint = "f" * 64
    scope = Scope(
        "python-scope", "component", ".", "source:component", ".", "Python",
        ({"path": "app.py", "sha256": digest, "size_bytes": len(data), "language": "Python"},),
    )
    grammar = GrammarLock(
        "Python", "python", "https://example.invalid/grammar", "a" * 40, "MIT", "python.so", "b" * 64,
    )
    output = {
        "schema": "appsec-review/tree-sitter-container-output/1",
        "scope_id": scope.scope_id,
        "language": "Python",
        "records": [{
            "path": "app.py",
            "sha256": digest,
            "status": "SUCCEEDED",
            "bytes": len(data),
            "nodes": [{
                "ordinal_path": [],
                "type": "module",
                "named": True,
                "start_byte": 0,
                "end_byte": len(data),
                "start_point": [0, 0],
                "end_point": [1, 0],
            }],
        }],
    }
    artifact_path = tmp_path / "jobs/job_tree_sitter_ast/default/attempt_0001/out/tree_sitter_tool_io/shards" / f"{fingerprint}.jsonl"
    index_path = tmp_path / "jobs/job_tree_sitter_ast/default/attempt_0001/out/tree_sitter_ast" / f"{fingerprint}.sqlite"
    artifact, identity, counts = normalize_scope(
        run_root=tmp_path, target_snapshot="c" * 64, scope=scope, grammar=grammar,
        fingerprint=fingerprint, container_output=output,
        producer={"job": "job_tree_sitter_ast", "scope_id": scope.scope_id},
        artifact_path=artifact_path, index_path=index_path, source_bytes={"app.py": data},
    )
    assert artifact["path"] == f"jobs/job_tree_sitter_ast/default/attempt_0001/out/tree_sitter_tool_io/shards/{fingerprint}.jsonl"
    assert artifact["sha256"] == hashlib.sha256(artifact_path.read_bytes()).hexdigest()
    assert artifact["size_bytes"] == artifact_path.stat().st_size
    assert identity.shard_id == "python-scope"
    assert identity.gaps == ()
    assert counts == {
        "files_parsed": 1,
        "bytes_parsed": 6,
        "nodes_parsed": 1,
        "diagnostic_count": 0,
        "gap_count": 0,
        "cfg_functions_built": 0,
        "cfg_nodes_emitted": 0,
        "cfg_edges_emitted": 0,
        "cfg_guards_classified": 0,
        "cfg_partial_functions": 0,
        "cfg_truncated_functions": 0,
        "cfg_unmodeled_constructs": 0,
        "cfg_languages": [],
        "dispositions": {
            "files": {"first_party": 1},
            "nodes": {"first_party": 1},
            "excluded_files": {},
        },
        "excluded_files": [],
    }
    [record] = [json.loads(line) for line in artifact_path.read_text(encoding="utf-8").splitlines()]
    assert record["path"] == "app.py"
    assert record["file_sha256"] == digest
    assert record["location"]["start_byte"] == 0
    assert record["location"]["end_byte"] == len(data)
    [declaration] = [item for item in PRODUCES if item.name == "tree_sitter_node_shards"]
    assert record["schema"] == declaration.schema
