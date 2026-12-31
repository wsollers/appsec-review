"""Fast (<2s) unit tests for universal Alternate CPG & inter-procedural CFG synthesis (T-169)."""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import time
from contextlib import contextmanager
from dataclasses import asdict, replace
from functools import partial
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from appsec_review.jobs.job_code_graph_index import (
    ALTERNATE_CPG_SCHEMA,
    AlternateCpgSettings,
    compute_cpg_slice,
    find_interprocedural_paths,
    synthesize_alternate_cpg,
)
from appsec_review.jobs.job_code_graph_index.alternate_cpg import (
    RESOLUTION_TIERS,
    SUPPORTED_LANGUAGES,
    _canonical_json_sha256,
    publish_alternate_cpg,
    _extract_tree_sitter_files,
    build_run_alternate_cpg,
)
from appsec_review.jobs.job_tree_sitter_ast.cfg import synthesize_file_cfg, write_scope_cfg_artifacts
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.artifacts import TREE_SITTER_ACCEPTANCE, TREE_SITTER_CFG, TREE_SITTER_AST
from appsec_review.jobs.job_code_graph_index.job import CONSUMES
from appsec_review.retrieval import IndexBuilder, IndexIdentity
from appsec_review.retrieval.core import RetrievalCore
from appsec_review.review.models import IntegrityError
import shutil
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.retrieval.graph import query_call_paths, query_cpg_slice
from appsec_review.retrieval.index import write_manifest
from tests.handoff_fixture import write_fixture_handoff

SCHEMA_PATH = Path("docs/schemas/code-graph-index/alternate-cpg.schema.json")
SNAPSHOT = "a" * 64


def _accepted_tree_sitter(root, *, gaps=(), amend_summary=None, amend_handoff=None):
    ast = _make_two_fn_ast(
        fn_type="function_definition", body_type="block", if_type="if_statement",
        ret_type="return_statement", call_type="call", entry_name="handle", helper_name="parse",
        guard_expr="input_val is not None", sink_call="eval",
    )
    cfg = synthesize_file_cfg(ast, language="python", path="app.py")
    refs, _ = write_scope_cfg_artifacts(
        run_root=root,
        cfg_dir=root / "jobs/job_tree_sitter_ast/default/attempt_0001/out/tree_sitter_cfg" / ("f" * 64),
        scope_id="python-s1", language="python", grammar="python", target_snapshot=SNAPSHOT,
        file_results=[cfg],
    )
    path = root / "jobs/job_tree_sitter_ast/default/attempt_0001/out/tree_sitter_ast/tree-sitter.sqlite"
    builder = IndexBuilder(path, name="analysis", fingerprint="f" * 64,
                           target_snapshot=SNAPSHOT, shard_id="python-s1")
    sha = builder.build()
    shard = json.loads(json.dumps(asdict(IndexIdentity(
        "analysis", "appsec-review/retrieval-index/2", sha, "f" * 64,
        path.relative_to(root).as_posix(), {"job": "job_tree_sitter_ast"}, (), "python-s1",
    ))))
    attempt = root / "data/jobs/job_tree_sitter_ast/attempts/attempt_0001"
    summary = {
        "schema": "appsec-review/tree-sitter-ast/1", "target_snapshot": SNAPSHOT,
        "dispositions": [{
            "scope_id": "python-s1", "index_identity": shard, "cfg_artifacts": refs,
        }], "gaps": list(gaps),
    }
    if amend_summary is not None:
        amend_summary(summary)
    summary_path = root / "jobs/job_tree_sitter_ast/default/attempt_0001/out/tree_sitter_acceptance/accepted-tree-sitter-ast.json"
    atomic_json(summary_path, summary)
    summary_ref = {"path": summary_path.relative_to(root).as_posix(),
                   "sha256": file_sha256(summary_path), "size_bytes": summary_path.stat().st_size}
    handoff = write_fixture_handoff(root, attempt / "handoff.json", {
        "job_id": "job_tree_sitter_ast", "attempt_id": "attempt_0001", "target_snapshot": SNAPSHOT,
        "outputs": {"acceptance.publish_handoff": {
            "artifact": summary_ref, "gaps": list(gaps),
        }}, "artifacts": [summary_ref, *refs.values(), {
            "path": path.relative_to(root).as_posix(), "sha256": sha,
        }],
    })
    if amend_handoff is not None:
        from appsec_review.runtime.artifacts import unseal_tree
        unseal_tree(root / "jobs" / "job_tree_sitter_ast")
        (root / "jobs" / "job_tree_sitter_ast" / "default" / "current").unlink(missing_ok=True)
        (root / "jobs" / "job_tree_sitter_ast" / "default" / "attempt_0001" / "status.json").unlink(missing_ok=True)
        document = json.loads(handoff.read_bytes())
        amend_handoff(document)
        atomic_json(handoff, document)
    digest = file_sha256(handoff)
    atomic_json(root / "data/jobs/job_tree_sitter_ast/latest.json", {
        "handoff_path": handoff.relative_to(root).as_posix(), "handoff_sha256": digest,
    })
    context = SimpleNamespace(run_root=root, config=SimpleNamespace(job_id="job_code_graph_index"),
                              upstream_handoffs={"job_tree_sitter_ast": digest},
                              summary_reference=summary_ref)
    return context, shard, refs


def _drop_tree_sitter_producer(root: Path) -> None:
    shutil.rmtree(root / "jobs" / "job_tree_sitter_ast", ignore_errors=True)
    shutil.rmtree(root / "data" / "jobs" / "job_tree_sitter_ast", ignore_errors=True)


def test_cfg_uses_accepted_scope_and_ignores_unaccepted_files(tmp_path):
    _, shard, _ = _accepted_tree_sitter(tmp_path)
    foreign = tmp_path / "data/treesitter/cfg/unaccepted/cfg-nodes.jsonl"
    foreign.parent.mkdir(parents=True)
    foreign.write_text("not JSON", encoding="utf-8")
    gaps = []
    files = _extract_tree_sitter_files(tmp_path, [shard], target_snapshot=SNAPSHOT, gaps=gaps)
    assert len(files) == 1 and files[0]["path"] == "app.py"
    assert files[0]["functions"] and files[0]["cfg_nodes"] and files[0]["cfg_edges"]
    cpg, _ = build_run_alternate_cpg(
        tmp_path, run_id=tmp_path.name, target_snapshot=SNAPSHOT,
        upstream_shards=[shard], graph_shards=[],
    )
    assert cpg["counts"]["alternate_cpg_nodes"] > 0 and cpg["gaps"] == []
    assert gaps == []


def _local_tree_sitter_runner_setup(tmp_path: Path, source: Path):
    from datetime import datetime, timezone
    from appsec_review.container_runtime import ExecutionResult
    from appsec_review.runtime.runner import JobRunner
    from tests.fixtures.graph.job.builder import configured

    config = configured(tmp_path)
    runner = JobRunner(config)
    run_id, root = runner.runs.create(datetime(2026, 10, 12, tzinfo=timezone.utc))
    snapshot = SNAPSHOT
    src_bytes = source.read_bytes()
    src_sha = file_sha256(source)

    intake_path = root / "jobs/job_review_intake/default/attempt_0001/out/review_intake/review-intake.json"
    atomic_json(intake_path, {
        "schema": "appsec-review/review-intake/1",
        "fingerprint": {"sha256": snapshot},
    })
    intake_ref = {"path": intake_path.relative_to(root).as_posix(), "sha256": file_sha256(intake_path), "size_bytes": intake_path.stat().st_size}
    write_fixture_handoff(root, root / "data/jobs/job_review_intake/attempts/attempt_0001/handoff.json", {
        "job_id": "job_review_intake", "attempt_id": "attempt_0001", "source_fingerprint": snapshot,
        "outputs": {"publish_intake.publish_handoff": {"artifact": intake_ref}},
        "artifacts": [intake_ref],
    })

    cat_dir = root / "jobs/job_target_catalog/default/attempt_0001/out/catalog_documents"
    child_docs = {
        "repository_discovery.partition_repository": ("partition.json", {
            "schema": "appsec-review/repository-partition/1",
            "source_fingerprint": snapshot,
            "files": [{"path": "app.js", "sha256": src_sha, "size_bytes": len(src_bytes), "language": "JavaScript", "role": "production"}],
            "gaps": [],
        }),
        "repository_discovery.discover_projects": ("projects.json", {"schema": "appsec-review/project-catalog/1", "projects": [], "gaps": []}),
        "component_discovery.catalog_components": ("components.json", {"schema": "appsec-review/component-catalog/1", "components": [], "gaps": []}),
        "build_discovery.discover_build_systems": ("builds.json", {"schema": "appsec-review/build-systems/4", "systems": [], "gaps": []}),
        "build_discovery.discover_compile_commands": ("compile_commands.json", {"schema": "appsec-review/compile-commands/1", "databases": [], "gaps": []}),
        "build_discovery.catalog_build_targets": ("targets.json", {"schema": "appsec-review/build-targets/2", "build_units": [], "gaps": []}),
    }
    child_refs = {}
    for key, (fname, doc) in child_docs.items():
        cp = cat_dir / fname
        atomic_json(cp, doc)
        child_refs[key] = {"path": cp.relative_to(root).as_posix(), "sha256": file_sha256(cp), "size_bytes": cp.stat().st_size}
    catalog_path = cat_dir / "target-catalog.json"
    atomic_json(catalog_path, {
        "schema": "appsec-review/target-catalog/1",
        "source_fingerprint": snapshot,
        "artifacts": child_refs,
    })
    cat_man = root / "jobs/job_target_catalog/default/attempt_0001/out/catalog_documents/index-manifest.json"
    write_manifest(cat_man, run_id=run_id, target_snapshot=snapshot, target_root=source.parent, indexes=[])
    cat_man_ref = {"path": cat_man.relative_to(root).as_posix(), "sha256": file_sha256(cat_man), "size_bytes": cat_man.stat().st_size}
    cat_ref = {"path": catalog_path.relative_to(root).as_posix(), "sha256": file_sha256(catalog_path), "size_bytes": catalog_path.stat().st_size}
    write_fixture_handoff(root, root / "data/jobs/job_target_catalog/attempts/attempt_0001/handoff.json", {
        "job_id": "job_target_catalog", "attempt_id": "attempt_0001", "source_fingerprint": snapshot,
        "outputs": {"publish_catalog.publish_handoff": {"artifact": cat_ref, "index_manifest": cat_man_ref}},
        "artifacts": [cat_ref, cat_man_ref, *child_refs.values()],
    })
    acc_cat = accepted_handoff(root, "job_target_catalog")
    atomic_json(root / "data/indices/accepted.json", {
        "schema": "appsec-review/accepted-index-set/1",
        "run_id": run_id, "target_snapshot": snapshot,
        "handoff_path": acc_cat.path, "handoff_sha256": acc_cat.sha256,
        "manifest_path": cat_man_ref["path"], "manifest_sha256": cat_man_ref["sha256"],
    })
    lb_path = root / "jobs/job_language_build/default/attempt_0001/out/language_build_receipts/accepted-language-builds.json"
    atomic_json(lb_path, {"schema": 'appsec-review/language-build-handoff/2', "source_fingerprint": snapshot, "receipts": [], "gaps": []})
    lb_ref = {"path": lb_path.relative_to(root).as_posix(), "sha256": file_sha256(lb_path), "size_bytes": lb_path.stat().st_size}
    write_fixture_handoff(root, root / "data/jobs/job_language_build/attempts/attempt_0001/handoff.json", {
        "job_id": "job_language_build", "attempt_id": "attempt_0001", "source_fingerprint": snapshot,
        "completion_status": "SUCCEEDED",
        "outputs": {"acceptance.publish_handoff": {"artifact": lb_ref}}, "artifacts": [lb_ref],
    })

    lock_doc = json.loads(Path("containers/tools/tree-sitter/assets.lock.json").read_text(encoding="utf-8"))

    class _LocalFakeTreeSitterExecutor:
        def __init__(self) -> None:
            self.calls = 0

        def resolve_image(self, _tool) -> str:
            return 'sha256:' + '1' * 64

        def execute(self, request):
            self.calls += 1
            req = json.loads((request.scratch_root / "request.json").read_text(encoding="utf-8"))
            nodes = [
                {"ordinal_path": [], "field": None, "type": "program", "named": True, "error": False, "missing": False, "extra": False, "has_error": False, "start_byte": 0, "end_byte": len(src_bytes), "start_point": [0, 0], "end_point": [3, 0]},
                {"ordinal_path": [0], "field": None, "type": "function_declaration", "named": True, "error": False, "missing": False, "extra": False, "has_error": False, "start_byte": 0, "end_byte": len(src_bytes) - 1, "start_point": [0, 0], "end_point": [2, 1]},
                {"ordinal_path": [0, 1], "field": "name", "type": "identifier", "named": True, "error": False, "missing": False, "extra": False, "has_error": False, "start_byte": 9, "end_byte": 14, "start_point": [0, 9], "end_point": [0, 14]},
                {"ordinal_path": [0, 2], "field": "parameters", "type": "formal_parameters", "named": True, "error": False, "missing": False, "extra": False, "has_error": False, "start_byte": 14, "end_byte": 17, "start_point": [0, 14], "end_point": [0, 17]},
                {"ordinal_path": [0, 2, 1], "field": None, "type": "identifier", "named": True, "error": False, "missing": False, "extra": False, "has_error": False, "start_byte": 15, "end_byte": 16, "start_point": [0, 15], "end_point": [0, 16]},
                {"ordinal_path": [0, 3], "field": "body", "type": "statement_block", "named": True, "error": False, "missing": False, "extra": False, "has_error": False, "start_byte": 18, "end_byte": len(src_bytes) - 1, "start_point": [0, 18], "end_point": [2, 1]},
                {"ordinal_path": [0, 3, 1], "field": None, "type": "return_statement", "named": True, "error": False, "missing": False, "extra": False, "has_error": False, "start_byte": 22, "end_byte": 35, "start_point": [1, 2], "end_point": [1, 15]},
            ]
            out_doc = {
                "schema": "appsec-review/tree-sitter-container-output/1",
                "tool": {
                    "id": "tool-tree-sitter",
                    "version": lock_doc["tool_version"],
                    "tree_sitter": lock_doc["tree_sitter"]["version"],
                    "language_pack": lock_doc["language_pack"]["version"],
                    "normalizer_schema": lock_doc["normalizer_schema"],
                    "architecture": "x86_64",
                },
                "scope_id": req["scope_id"],
                "language": req["language"],
                "records": [{
                    "kind": "file", "path": "app.js", "status": "SUCCEEDED",
                    "sha256": src_sha, "bytes": len(src_bytes), "grammar": "javascript",
                    "root_has_error": False, "node_count": len(nodes), "truncated": False,
                    "nodes": nodes,
                }],
            }
            atomic_json(request.scratch_root / "output.json", out_doc)
            return ExecutionResult(
                schema="appsec-review/container-execution/1",
                tool_id="tool-tree-sitter",
                image_tag="local/tool-tree-sitter:test",
                image_id="sha256:" + "1" * 64,
                image_digest="sha256:" + "1" * 64,
                argv_identity=request.argv,
                mounts=(),
                limits={},
                started_at="2026-10-12T00:00:00Z",
                completed_at="2026-10-12T00:00:01Z",
                exit_code=0,
                timed_out=False,
                oom_killed=False,
                stdout_truncated=False,
                stderr_truncated=False,
                stdout_path="",
                stderr_path="",
                receipt_path="",
                file_size_limit_bytes=0,
                file_size_limit_reached=False,
                environment_sha256="0" * 64,
                argv=request.argv,
            )

    return runner, run_id, root, snapshot, _LocalFakeTreeSitterExecutor()


def test_cfg_reads_summary_published_by_real_tree_sitter_job_runner(tmp_path):
    from appsec_review.jobs.job_tree_sitter_ast import build_job as build_tree_sitter

    target = tmp_path / "target"
    target.mkdir()
    source = target / "app.js"
    source.write_text("function check(x) {\n  return x + 1;\n}\n", encoding="utf-8")
    runner, run_id, root, snapshot, executor = _local_tree_sitter_runner_setup(tmp_path, source)
    outcome = runner.run(
        build_tree_sitter(executor_factory=lambda _unit: executor),
        run_id=run_id, target_root=target, source_fingerprint=snapshot,
    )
    assert outcome["status"]["terminal_status"] == "SUCCEEDED"
    assert executor.calls == 1
    acc = accepted_handoff(root, "job_tree_sitter_ast")
    assert acc is not None
    handoff = acc.handoff
    assert "artifact" in handoff["outputs"]["acceptance.publish_handoff"]
    reference = handoff["outputs"]["acceptance.publish_handoff"]["artifact"]
    summary = json.loads((root / reference["path"]).read_bytes())
    shards = [record["index_identity"] for record in summary["dispositions"] if "index_identity" in record]
    assert len(shards) == 1
    gaps = []
    files = _extract_tree_sitter_files(root, shards, target_snapshot=snapshot, gaps=gaps)
    assert len(files) == 1 and files[0]["path"] == "app.js"
    assert files[0]["functions"] and files[0]["cfg_nodes"] and files[0]["cfg_edges"]
    assert {f"tree_sitter_cfg_partial: {gap}" for gap in summary["gaps"]} == set(gaps)


@pytest.mark.parametrize("defect", ["tampered", "symlink", "different-shard", "unpinned"])
def test_cfg_rejects_unaccepted_or_changed_artifacts(tmp_path, defect):
    _, shard, refs = _accepted_tree_sitter(tmp_path)
    if defect == "tampered":
        target = tmp_path / refs["nodes"]["path"]
        target.chmod(0o644)
        target.write_text("{}", encoding="utf-8")
    elif defect == "symlink":
        path = tmp_path / refs["nodes"]["path"]
        path.parent.chmod(0o755)
        other = path.with_suffix(".other")
        path.rename(other)
        path.symlink_to(other)
    elif defect == "different-shard":
        shard = {**shard, "fingerprint": "d" * 64}
    else:
        _drop_tree_sitter_producer(tmp_path)
    with pytest.raises((ValueError, IntegrityError)):
        _extract_tree_sitter_files(tmp_path, [shard], target_snapshot=SNAPSHOT, gaps=[])


@pytest.mark.parametrize("defect", ["missing", "changed", "symlink"])
def test_cfg_rejects_missing_or_changed_summary(tmp_path, defect):
    context, shard, _ = _accepted_tree_sitter(tmp_path)
    path = tmp_path / context.summary_reference["path"]
    path.parent.chmod(0o755)
    if defect == "missing":
        path.chmod(0o644)
        path.unlink()
    elif defect == "changed":
        path.chmod(0o644)
        path.write_text("{}", encoding="utf-8")
    else:
        other = path.with_suffix(".other")
        path.rename(other)
        path.symlink_to(other)
    with pytest.raises((ValueError, OSError, IntegrityError)):
        _extract_tree_sitter_files(tmp_path, [shard], target_snapshot=SNAPSHOT, gaps=[])


def test_cfg_requires_declared_acceptance_summary_grant():
    assert TREE_SITTER_ACCEPTANCE in CONSUMES
    assert TREE_SITTER_CFG in CONSUMES
    assert TREE_SITTER_AST in CONSUMES


@pytest.mark.parametrize("defect", ["reference", "unbound", "attempt", "target", "size"])
def test_cfg_summary_is_bound_to_the_pinned_handoff(tmp_path, defect):
    def amend(handoff):
        output = handoff["outputs"]["acceptance.publish_handoff"]
        if defect == "reference":
            output["artifact"] = {}
        elif defect == "unbound":
            handoff["artifacts"] = [item for item in handoff["artifacts"]
                                    if item["path"] != output["artifact"]["path"]]
        elif defect == "attempt":
            reference = output["artifact"]
            original = tmp_path / reference["path"]
            reference["path"] = reference["path"].replace("attempt_0001", "attempt_0002")
            other = tmp_path / reference["path"]
            other.parent.mkdir(parents=True)
            other.write_bytes(original.read_bytes())
        elif defect == "size":
            output["artifact"]["size_bytes"] += 1
        else:
            handoff["target_snapshot"] = "b" * 64
            handoff["source_fingerprint"] = "b" * 64

    _, shard, _ = _accepted_tree_sitter(tmp_path, amend_handoff=amend)
    expected = ("target snapshot mismatch" if defect == "target" else
                "artifact identity mismatch" if defect == "size" else "summary")
    with pytest.raises((ValueError, IntegrityError), match=expected):
        _extract_tree_sitter_files(tmp_path, [shard], target_snapshot=SNAPSHOT, gaps=[])


def test_cfg_rejects_shards_from_a_different_consumer_target(tmp_path):
    _, shard, _ = _accepted_tree_sitter(tmp_path)
    with pytest.raises(IntegrityError, match="producer target snapshot mismatch"):
        _extract_tree_sitter_files(tmp_path, [shard], target_snapshot="b" * 64, gaps=[])


@pytest.mark.parametrize(("field", "value"), [
    ("schema", "appsec-review/tree-sitter-ast/unknown"),
    ("target_snapshot", "b" * 64),
    ("dispositions", None),
    ("dispositions", {}),
    ("dispositions", [None]),
    ("dispositions", [{"scope_id": "python-s1", "index_identity": []}]),
    ("dispositions", [{"index_identity": {}}]),
], ids=["schema", "target", "missing", "mapping", "record", "index", "scope"])
def test_cfg_rejects_malformed_acceptance_summary(tmp_path, field, value):
    def amend(summary):
        if value is None:
            summary.pop(field)
        else:
            summary[field] = value

    _, shard, _ = _accepted_tree_sitter(tmp_path, amend_summary=amend)
    with pytest.raises(IntegrityError, match="accepted Tree-sitter summary"):
        _extract_tree_sitter_files(tmp_path, [shard], target_snapshot=SNAPSHOT, gaps=[])


def test_cfg_rejects_conflicting_scope_records_in_summary(tmp_path):
    def amend(summary):
        summary["dispositions"].append({**summary["dispositions"][0], "scope_id": "other"})

    _, shard, _ = _accepted_tree_sitter(tmp_path, amend_summary=amend)
    with pytest.raises(IntegrityError, match="conflicting Tree-sitter CFG scope records"):
        _extract_tree_sitter_files(tmp_path, [shard], target_snapshot=SNAPSHOT, gaps=[])


def test_cfg_valid_scope_without_artifacts_keeps_named_gap(tmp_path):
    _, shard, _ = _accepted_tree_sitter(
        tmp_path, amend_summary=lambda summary: summary["dispositions"][0].pop("cfg_artifacts"),
    )
    cpg, _ = build_run_alternate_cpg(
        tmp_path, run_id=tmp_path.name, target_snapshot=SNAPSHOT,
        upstream_shards=[shard], graph_shards=[],
    )
    assert cpg["gaps"] == ["tree_sitter_cfg_unavailable: python-s1 has no accepted CFG artifacts"]


def test_cfg_summary_does_not_replace_manifest_binding_checks(tmp_path):
    def amend(summary):
        record = summary["dispositions"][0]
        reference = record["cfg_artifacts"]["manifest"]
        path = tmp_path / reference["path"]
        manifest = json.loads(path.read_bytes())
        manifest["target_snapshot"] = "b" * 64
        atomic_json(path, manifest)
        reference.update(sha256=file_sha256(path), size_bytes=path.stat().st_size)

    _, shard, _ = _accepted_tree_sitter(tmp_path, amend_summary=amend)
    with pytest.raises(IntegrityError, match="CFG scope or artifact binding mismatch"):
        _extract_tree_sitter_files(tmp_path, [shard], target_snapshot=SNAPSHOT, gaps=[])


def test_cfg_absence_is_a_gap_not_a_directory_scan(tmp_path, monkeypatch):
    _accepted_tree_sitter(tmp_path)
    _drop_tree_sitter_producer(tmp_path)
    monkeypatch.setattr(Path, "iterdir", lambda *_: pytest.fail("no directory discovery"))
    cpg, _ = build_run_alternate_cpg(
        tmp_path, run_id=tmp_path.name, target_snapshot=SNAPSHOT,
        upstream_shards=[], graph_shards=[],
    )
    assert cpg["nodes"] == []
    assert cpg["gaps"] == ["tree_sitter_cfg_unavailable: no admitted Tree-sitter producer"]


def test_partial_cfg_input_remains_partial_when_other_scope_has_no_shard(tmp_path):
    _, shard, _ = _accepted_tree_sitter(tmp_path, gaps=["python-s2: parser byte limit"])
    cpg, _ = build_run_alternate_cpg(
        tmp_path, run_id=tmp_path.name, target_snapshot=SNAPSHOT,
        upstream_shards=[shard], graph_shards=[],
    )
    assert cpg["counts"]["alternate_cpg_nodes"] > 0
    assert cpg["gaps"] == ["tree_sitter_cfg_partial: python-s2: parser byte limit"]


def _validator() -> Draft202012Validator:
    return Draft202012Validator(json.loads(SCHEMA_PATH.read_text(encoding="utf-8")))


def _make_two_fn_ast(
    *,
    fn_type: str,
    body_type: str,
    if_type: str,
    ret_type: str,
    call_type: str,
    entry_name: str,
    helper_name: str,
    guard_expr: str,
    sink_call: str,
    c_declarators: bool = False,
) -> dict[str, Any]:
    def signature(name: str, parameter: str, line: int) -> list[dict[str, Any]]:
        span = {"start_line": line, "end_line": line}
        if not c_declarators:
            return [
                {"type": "identifier", "field": "name", "text": name, **span},
                {"type": "parameters", "field": "parameters", **span,
                 "children": [{"type": "identifier", "text": parameter, **span}]},
            ]
        declared = {"type": "parameter_declaration", **span, "children": [
            {"type": "primitive_type", "field": "type", "text": "char", **span},
            {"type": "pointer_declarator", "field": "declarator", **span,
             "children": [{"type": "identifier", "field": "declarator", "text": parameter, **span}]},
        ]}
        return [
            {"type": "primitive_type", "field": "type", "text": "int", **span},
            {"type": "function_declarator", "field": "declarator", **span, "children": [
                {"type": "identifier", "field": "declarator", "text": name, **span},
                {"type": "parameter_list", "field": "parameters", **span, "children": [declared]},
            ]},
        ]

    return {
        "type": "program",
        "start_line": 1,
        "end_line": 20,
        "children": [
            {
                "type": fn_type,
                "start_line": 2,
                "end_line": 8,
                "children": [
                    *signature(entry_name, "input_val", 2),
                    {
                        "type": body_type,
                        "field": "body",
                        "start_line": 3,
                        "end_line": 8,
                        "children": [
                            {
                                "type": if_type,
                                "start_line": 3,
                                "end_line": 5,
                                "children": [
                                    {"type": "binary_expression", "field": "condition", "text": guard_expr, "start_line": 3, "end_line": 3},
                                    {
                                        "type": body_type,
                                        "field": "consequence",
                                        "start_line": 4,
                                        "end_line": 4,
                                        "children": [{"type": ret_type, "text": "return", "start_line": 4, "end_line": 4}],
                                    },
                                ],
                            },
                            {
                                "type": ret_type,
                                "text": f"return {helper_name}(input_val)",
                                "start_line": 7,
                                "end_line": 7,
                                "children": [
                                    {
                                        "type": call_type,
                                        "text": f"{helper_name}(input_val)",
                                        "start_line": 7,
                                        "end_line": 7,
                                        "children": [
                                            {"type": "identifier", "field": "function", "text": helper_name, "start_line": 7, "end_line": 7},
                                            {"type": "identifier", "text": "input_val", "start_line": 7, "end_line": 7},
                                        ],
                                    }
                                ],
                            },
                        ],
                    },
                ],
            },
            {
                "type": fn_type,
                "start_line": 10,
                "end_line": 15,
                "children": [
                    *signature(helper_name, "payload", 10),
                    {
                        "type": body_type,
                        "field": "body",
                        "start_line": 11,
                        "end_line": 15,
                        "children": [
                            {
                                "type": call_type,
                                "text": f"{sink_call}(payload)",
                                "start_line": 12,
                                "end_line": 12,
                                "children": [
                                    {"type": "identifier", "field": "function", "text": sink_call, "start_line": 12, "end_line": 12},
                                    {"type": "identifier", "text": "payload", "start_line": 12, "end_line": 12},
                                ],
                            }
                        ],
                    },
                ],
            },
        ],
    }


NINE_LANGUAGE_SPECS = [
    ("cpp", "src/cmd_handler.cpp", "function_definition", "compound_statement", "if_statement", "return_statement", "call_expression", "input_val == nullptr", "system", "null_check", "command_injection"),
    ("java", "src/UserController.java", "method_declaration", "block", "if_statement", "return_statement", "method_invocation", "!hasRole(input_val)", "executeQuery", "auth_or_role_check", "sql_injection"),
    ("javascript", "src/routes/exec.js", "function_declaration", "statement_block", "if_statement", "return_statement", "call_expression", "input_val.length > 256", "child_process.exec", "bounds_check", "command_injection"),
    ("python", "app/views.py", "function_definition", "block", "if_statement", "return_statement", "call", "input_val is None", "subprocess.run", "null_check", "command_injection"),
    ("ruby", "app/controllers/users_controller.rb", "method", "body_statement", "if", "return", "call", "input_val.nil?", "Kernel.system", "null_check", "command_injection"),
    ("go", "cmd/server/handlers.go", "function_declaration", "block", "if_statement", "return_statement", "call_expression", "err != nil", "exec.Command", "error_return_guard", "command_injection"),
    ("csharp", "Controllers/AdminController.cs", "method_declaration", "block", "if_statement", "return_statement", "invocation_expression", "!IsAuthorized(input_val)", "Process.Start", "auth_or_role_check", "command_injection"),
    ("rust", "src/handlers.rs", "function_item", "block", "if_expression", "return_expression", "call_expression", "input_val.len() >= 1024", "Command::new", "bounds_check", "command_injection"),
    ("php", "app/Http/Controllers/ExecController.php", "method_declaration", "compound_statement", "if_statement", "return_statement", "function_call_expression", "!isset($input_val)", "shell_exec", "null_check", "command_injection"),
]


@pytest.mark.parametrize(
    ("lang", "rel_path", "fn_type", "body_type", "if_type", "ret_type", "call_type", "guard_expr", "sink_call", "expected_pol", "expected_sink"),
    NINE_LANGUAGE_SPECS,
    ids=[spec[0] for spec in NINE_LANGUAGE_SPECS],
)
def test_syntactic_fallback_across_all_nine_smoke_languages(
    lang: str,
    rel_path: str,
    fn_type: str,
    body_type: str,
    if_type: str,
    ret_type: str,
    call_type: str,
    guard_expr: str,
    sink_call: str,
    expected_pol: str,
    expected_sink: str,
) -> None:
    assert set(SUPPORTED_LANGUAGES) == {"cpp", "java", "javascript", "python", "ruby", "go", "csharp", "rust", "php"}
    validator = _validator()
    # A C++ name such as handle_request says nothing about its callers; a program entry name does.
    entry_name = "main" if lang == "cpp" else "handle_request"
    ast_tree = _make_two_fn_ast(
        fn_type=fn_type,
        body_type=body_type,
        if_type=if_type,
        ret_type=ret_type,
        call_type=call_type,
        entry_name=entry_name,
        helper_name="run_worker",
        guard_expr=guard_expr,
        sink_call=sink_call,
        c_declarators=lang == "cpp",
    )
    ts_cfg = synthesize_file_cfg(ast_tree, language=lang, path=rel_path)
    cpg = synthesize_alternate_cpg(
        tree_sitter_files=[ts_cfg],
        run_id=f"run-{lang}",
        target_snapshot=SNAPSHOT,
    )

    assert cpg["schema"] == ALTERNATE_CPG_SCHEMA
    assert lang in cpg["languages"]
    assert cpg["counts"]["alternate_cpg_nodes"] >= 6
    assert cpg["counts"]["Syntactic" if False else "syntactic_fallback_edges_count"] > 0
    assert cpg["counts"]["semantic_edges_count"] == 0
    assert cpg["counts"]["entrypoints_linked"] >= 1
    assert cpg["counts"]["reachable_sink_paths_precomputed"] >= 1

    edge_kinds = {e["edge_kind"] for e in cpg["edges"]}
    assert {"CALLS", "ARG_TO_PARAM", "DEF_USE", "FLOWS_TO", "GUARDS", "ENTRYPOINT_TO_FN", "FN_TO_SINK"} <= edge_kinds
    assert "payload" in {e["variable"] for e in cpg["edges"] if e["edge_kind"] == "ARG_TO_PARAM"}

    for node in cpg["nodes"]:
        validator.validate(node)
    for edge in cpg["edges"]:
        validator.validate(edge)
        assert edge["resolution_tier"] == "syntactic_fallback"
    for path_rec in cpg["paths"]:
        validator.validate(path_rec)

    paths = find_interprocedural_paths(cpg, entrypoint_only=True, sink_class=expected_sink, language=lang, max_hops=10)
    assert len(paths) >= 1
    top = paths[0]
    assert top["source_name"] == entry_name
    assert top["hop_count"] == 2
    assert top["entrypoint_linked"] is True
    assert top["resolution_tier"] == "syntactic_fallback"
    assert expected_pol in top["guard_polarities"]
    assert any(d["guard_polarity"] == expected_pol and d["branch"] == "false_branch" for d in top["guard_dominators"])


def test_dual_seeded_fusion_codeql_sarif_clangd_routes_and_resolution_tiers() -> None:
    validator = _validator()
    py_ast = _make_two_fn_ast(
        fn_type="function_definition",
        body_type="block",
        if_type="if_statement",
        ret_type="return_statement",
        call_type="call",
        entry_name="api_exec",
        helper_name="dispatch_cmd",
        guard_expr="not sanitize_cmd(input_val)",
        sink_call="os.system",
    )
    cpp_ast = _make_two_fn_ast(
        fn_type="function_definition",
        body_type="compound_statement",
        if_type="if_statement",
        ret_type="return_statement",
        call_type="call_expression",
        entry_name="cpp_entry",
        helper_name="cpp_exec",
        guard_expr="input_val == nullptr",
        sink_call="popen",
    )
    ts_py = synthesize_file_cfg(py_ast, language="python", path="app/api.py")
    ts_cpp = synthesize_file_cfg(cpp_ast, language="cpp", path="src/native.cpp")

    codeql_facts = [
        {
            "kind": "entry_point",
            "language": "python",
            "path": "app/api.py",
            "start_line": 2,
            "name": "api_exec",
        },
        {
            "kind": "call_site",
            "language": "python",
            "path": "app/api.py",
            "start_line": 7,
            "callee": "dispatch_cmd",
            "target_path": "app/api.py",
            "target_line": 10,
        },
        {
            "kind": "dataflow_path",
            "language": "python",
            "steps": [
                {"path": "app/api.py", "start_line": 2},
                {"path": "app/api.py", "start_line": 12},
            ],
        },
        {
            "kind": "sink_site",
            "language": "python",
            "path": "app/api.py",
            "start_line": 12,
            "name": "os.system",
            "sink_class": "command_injection",
        },
    ]
    sarif_observations = [
        {
            "rule_id": "py/command-line-injection",
            "code_flows": [
                {
                    "steps": [
                        {"path": "app/api.py", "start_line": 2},
                        {"path": "app/api.py", "start_line": 12},
                    ]
                }
            ],
        }
    ]
    for fact in codeql_facts:
        fact["producer"] = {"name": "codeql-export"}
    clangd_symbols = [
        {"identity": "c:@F@cpp_entry", "kind": "Function", "name": "cpp_entry", "path": "src/native.cpp", "start_line": 2, "end_line": 8},
        {"identity": "c:@F@cpp_exec", "kind": "Function", "name": "cpp_exec", "path": "src/native.cpp", "start_line": 10, "end_line": 15},
    ]
    clangd_relations = [
        {
            "kind": "CALLS",
            "source_id": "c:@F@cpp_entry",
            "target_id": "c:@F@cpp_exec",
            "payload": {"locations": [{"path": "src/native.cpp", "line": 7, "column": 1}],
                        "occurrences": 1},
        }
    ]
    route_entrypoints = [
        {
            "route_pattern": "/api/exec",
            "http_method": "POST",
            "handler_symbol": "api_exec",
            "path": "app/api.py",
            "line": 2,
            "framework": "fastapi",
            "language": "python",
        }
    ]

    cpg = synthesize_alternate_cpg(
        tree_sitter_files=[ts_py, ts_cpp],
        codeql_facts=codeql_facts,
        sarif_observations=sarif_observations,
        clangd_symbols=clangd_symbols,
        clangd_relations=clangd_relations,
        route_entrypoints=route_entrypoints,
        run_id="2026-11-17-0001",
        target_snapshot=SNAPSHOT,
    )

    tiers_seen = {e["resolution_tier"] for e in cpg["edges"]}
    assert tiers_seen <= set(RESOLUTION_TIERS)
    assert "hybrid_fused" in tiers_seen
    assert "codeql_semantic" in tiers_seen
    assert cpg["counts"]["semantic_edges_count"] >= 3
    assert cpg["counts"]["syntactic_fallback_edges_count"] >= 1
    assert cpg["counts"]["entrypoints_linked"] >= 2

    edge_kinds = {e["edge_kind"] for e in cpg["edges"]}
    assert "TAINT_STEP" in edge_kinds
    assert "ENTRYPOINT_TO_FN" in edge_kinds

    py_call = [
        e for e in cpg["edges"]
        if e["edge_kind"] == "CALLS" and e["path"] == "app/api.py" and e["line"] == 7
    ]
    assert len(py_call) >= 1
    assert any(e["resolution_tier"] in {"hybrid_fused", "codeql_semantic"} for e in py_call)

    cpp_call = [
        e for e in cpg["edges"]
        if e["edge_kind"] == "CALLS" and e["path"] == "src/native.cpp" and e["line"] == 7
    ]
    assert len(cpp_call) >= 1
    assert any(e["resolution_tier"] in {"hybrid_fused", "clangd_semantic"} for e in cpp_call)

    clangd_only_cpg = synthesize_alternate_cpg(
        tree_sitter_files=[],
        clangd_symbols=clangd_symbols,
        clangd_relations=clangd_relations,
        run_id="2026-11-17-0002",
        target_snapshot=SNAPSHOT,
    )
    assert any(e["resolution_tier"] == "clangd_semantic" for e in clangd_only_cpg["edges"])

    for rec in (*cpg["nodes"], *cpg["edges"], *cpg["paths"]):
        validator.validate(rec)


def test_ten_hop_interprocedural_reachability_guard_dominators_and_max_hops_cutoff() -> None:
    functions: list[dict[str, Any]] = []
    guard_by_idx = {
        0: ("!check_auth(req)", "if_statement"),
        3: ("req == None", "if_statement"),
        6: ("len(req) > 512", "if_statement"),
        9: ("not escape_shell(req)", "if_statement"),
    }
    for idx in range(11):
        fn_name = "handle_entry_0" if idx == 0 else f"hop_{idx}"
        callee = f"hop_{idx + 1}" if idx < 10 else "subprocess.Popen"
        base_line = idx * 10 + 1
        stmts: list[dict[str, Any]] = []
        if idx in guard_by_idx:
            g_expr, g_type = guard_by_idx[idx]
            stmts.append(
                {
                    "type": g_type,
                    "start_line": base_line + 1,
                    "end_line": base_line + 3,
                    "children": [
                        {"type": "binary_expression", "field": "condition", "text": g_expr, "start_line": base_line + 1, "end_line": base_line + 1},
                        {
                            "type": "block",
                            "field": "consequence",
                            "start_line": base_line + 2,
                            "end_line": base_line + 2,
                            "children": [{"type": "return_statement", "text": "return None", "start_line": base_line + 2, "end_line": base_line + 2}],
                        },
                    ],
                }
            )
        stmts.append(
            {
                "type": "call",
                "text": f"{callee}(req)",
                "start_line": base_line + 5,
                "end_line": base_line + 5,
                "children": [
                    {"type": "identifier", "field": "function", "text": callee, "start_line": base_line + 5, "end_line": base_line + 5},
                    {"type": "identifier", "text": "req", "start_line": base_line + 5, "end_line": base_line + 5},
                ],
            }
        )
        functions.append(
            {
                "type": "function_definition",
                "start_line": base_line,
                "end_line": base_line + 7,
                "children": [
                    {"type": "identifier", "field": "name", "text": fn_name, "start_line": base_line, "end_line": base_line},
                    {
                        "type": "parameters",
                        "field": "parameters",
                        "start_line": base_line,
                        "end_line": base_line,
                        "children": [{"type": "identifier", "text": "req", "start_line": base_line, "end_line": base_line}],
                    },
                    {"type": "block", "field": "body", "start_line": base_line + 1, "end_line": base_line + 7, "children": stmts},
                ],
            }
        )

    ts_chain = synthesize_file_cfg(
        {"type": "module", "start_line": 1, "end_line": 120, "children": functions},
        language="python",
        path="service/pipeline.py",
    )
    cpg_12 = synthesize_alternate_cpg(
        tree_sitter_files=[ts_chain],
        settings=AlternateCpgSettings(max_hops=12),
        run_id="2026-11-17-0003",
        target_snapshot=SNAPSHOT,
    )

    short_paths = find_interprocedural_paths(
        cpg_12, source="handle_entry_0", entrypoint_only=True, max_hops=8
    )
    assert short_paths == []

    full_paths = find_interprocedural_paths(
        cpg_12, source="handle_entry_0", entrypoint_only=True, max_hops=12
    )
    assert len(full_paths) >= 1
    p = full_paths[0]
    assert p["hop_count"] >= 10
    assert set(p["guard_polarities"]) >= {
        "auth_or_role_check",
        "null_check",
        "bounds_check",
        "sanitization_guard",
    }
    assert len(p["guard_dominators"]) >= 4


def test_cycle_handling_and_deterministic_ordering() -> None:
    def _fn(name: str, line: int, calls: list[str]) -> dict[str, Any]:
        return {
            "type": "function_definition",
            "start_line": line,
            "end_line": line + 5,
            "children": [
                {"type": "identifier", "field": "name", "text": name, "start_line": line, "end_line": line},
                {"type": "parameters", "field": "parameters", "start_line": line, "end_line": line, "children": []},
                {
                    "type": "block",
                    "field": "body",
                    "start_line": line + 1,
                    "end_line": line + 5,
                    "children": [
                        {
                            "type": "call",
                            "text": f"{c}()",
                            "start_line": line + idx + 1,
                            "end_line": line + idx + 1,
                            "children": [{"type": "identifier", "field": "function", "text": c, "start_line": line + idx + 1, "end_line": line + idx + 1}],
                        }
                        for idx, c in enumerate(calls)
                    ],
                },
            ],
        }

    ts_files = [
        synthesize_file_cfg({"type": "module", "start_line": 1, "end_line": 10, "children": [_fn("handle_a", 1, ["cycle_b"])]}, language="python", path="app/handle_a.py"),
        synthesize_file_cfg({"type": "module", "start_line": 1, "end_line": 10, "children": [_fn("cycle_b", 1, ["cycle_c", "eval"])]}, language="python", path="app/cycle_b.py"),
        synthesize_file_cfg({"type": "module", "start_line": 1, "end_line": 10, "children": [_fn("cycle_c", 1, ["handle_a"])]}, language="python", path="app/cycle_c.py"),
    ]

    cpg_1 = synthesize_alternate_cpg(
        tree_sitter_files=ts_files,
        run_id="2026-11-17-0004",
        target_snapshot=SNAPSHOT,
    )
    cpg_2 = synthesize_alternate_cpg(
        tree_sitter_files=list(reversed(ts_files)),
        run_id="2026-11-17-0004",
        target_snapshot=SNAPSHOT,
    )

    assert [n["node_id"] for n in cpg_1["nodes"]] == [n["node_id"] for n in cpg_2["nodes"]]
    assert [e["edge_id"] for e in cpg_1["edges"]] == [e["edge_id"] for e in cpg_2["edges"]]
    assert [p["path_id"] for p in cpg_1["paths"]] == [p["path_id"] for p in cpg_2["paths"]]
    assert len(cpg_1["paths"]) >= 1

    bwd = compute_cpg_slice(cpg_1, function_name="eval", direction="backward", max_depth=10)
    fwd = compute_cpg_slice(cpg_1, function_name="handle_a", direction="forward", max_depth=10)
    assert len(bwd["nodes"]) >= 3
    assert len(fwd["nodes"]) >= 3


def test_sqlite_publication_and_retrieval_queries_cpg_slice_and_call_paths(tmp_path: Path) -> None:
    run_id = "2026-11-17-0010"
    run_root = tmp_path / "runs" / run_id
    target_dir = tmp_path / "target"
    (target_dir / "auth").mkdir(parents=True)
    login_file = target_dir / "auth" / "login.py"
    login_file.write_text("# fixture\n" * 16, encoding="utf-8")

    unit_root = run_root / "data" / "jobs" / "job_code_graph_index" / "attempts" / "attempt-001" / "steps" / "acceptance" / "tasks" / "publish_handoff"
    unit_root.mkdir(parents=True)

    py_ast = _make_two_fn_ast(
        fn_type="function_definition",
        body_type="block",
        if_type="if_statement",
        ret_type="return_statement",
        call_type="call",
        entry_name="handle_login",
        helper_name="exec_sql",
        guard_expr="input_val is None",
        sink_call="cursor.execute",
    )
    ts_py = synthesize_file_cfg(py_ast, language="python", path="auth/login.py",
                               file_sha256=file_sha256(login_file))
    cpg = synthesize_alternate_cpg(
        tree_sitter_files=[ts_py],
        route_entrypoints=[
            {
                "route_pattern": "/login",
                "http_method": "POST",
                "handler_symbol": "handle_login",
                "path": "auth/login.py",
                "line": 2,
                "framework": "flask",
                "language": "python",
            }
        ],
        run_id=run_id,
        target_snapshot=SNAPSHOT,
    )

    summary_doc, shard_identity = publish_alternate_cpg(
        run_root,
        unit_root,
        cpg,
        job_id="job_code_graph_index",
        unit_id="acceptance.publish_handoff",
        file_shas={"auth/login.py": file_sha256(login_file)},
    )

    assert summary_doc["counts"]["alternate_cpg_nodes"] >= 6
    assert summary_doc["counts"]["alternate_cpg_edges"] >= 6
    assert summary_doc["counts"]["entrypoints_linked"] >= 1
    assert summary_doc["counts"]["reachable_sink_paths_precomputed"] >= 1
    assert (run_root / summary_doc["artifacts"]["nodes"]).is_file()
    assert (run_root / summary_doc["artifacts"]["edges"]).is_file()
    assert (run_root / summary_doc["artifacts"]["paths"]).is_file()
    assert (unit_root / "alternate-cpg-summary.json").is_file()

    manifest_path = run_root / "data" / "indices" / "manifest.json"
    write_manifest(
        manifest_path,
        run_id=run_id,
        target_snapshot=SNAPSHOT,
        target_root=target_dir,
        indexes=[shard_identity],
    )
    core = RetrievalCore(
        tmp_path / "runs",
        run_id,
        manifest_path=manifest_path,
        manifest_sha256=file_sha256(manifest_path),
    )
    core.prepare_graph_lookup()

    # 1. query_call_paths
    paths_res = query_call_paths(
        core,
        entrypoint_only=True,
        sink_class="sql_injection",
        language="python",
        max_hops=10,
    )
    assert len(paths_res["results"]) >= 1
    first_path = paths_res["results"][0]
    assert first_path["source_name"] == "handle_login"
    assert first_path["sink_class"] == "sql_injection"
    assert "null_check" in first_path["guard_polarities"]

    # 2. Backward query_cpg_slice from sink line
    bwd_res = query_cpg_slice(
        core,
        direction="backward",
        path="auth/login.py",
        line=12,
        max_depth=8,
    )
    slice_names = {item["name"] for item in bwd_res["results"]}
    assert "exec_sql" in slice_names
    assert "handle_login" in slice_names

    # 3. Forward query_cpg_slice with pagination (limit=2)
    fwd_page1 = query_cpg_slice(
        core,
        direction="forward",
        function_name="handle_login",
        max_depth=8,
        limit=2,
    )
    assert len(fwd_page1["results"]) == 2
    assert fwd_page1["truncated"] is True
    assert fwd_page1["pagination"]["next_cursor"] is not None

    fwd_page2 = query_cpg_slice(
        core,
        direction="forward",
        function_name="handle_login",
        max_depth=8,
        limit=2,
        cursor=fwd_page1["pagination"]["next_cursor"],
    )
    assert len(fwd_page2["results"]) >= 1

    # 4. Validation & named gaps
    with pytest.raises(ValueError, match="direction"):
        query_cpg_slice(core, direction="sideways", function_name="handle_login")
    with pytest.raises(ValueError, match="max_hops"):
        query_call_paths(core, max_hops=99)

    missing_res = query_cpg_slice(core, direction="backward", function_name="nonexistent_symbol_xyz")
    assert missing_res["results"] == []
    assert any("no Alternate CPG node matched" in g for g in missing_res["coverage_gaps"])

    # Empty run manifest -> named gap accepted analysis/alternate-cpg shard is unavailable
    empty_run_id = "2026-11-17-0011"
    empty_run_root = tmp_path / "runs" / empty_run_id
    empty_manifest = empty_run_root / "data" / "indices" / "manifest.json"
    write_manifest(
        empty_manifest,
        run_id=empty_run_id,
        target_snapshot=SNAPSHOT,
        target_root=target_dir,
        indexes=[],
    )
    empty_core = RetrievalCore(
        tmp_path / "runs",
        empty_run_id,
        manifest_path=empty_manifest,
        manifest_sha256=file_sha256(empty_manifest),
    )
    empty_core.prepare_graph_lookup()
    unavail = query_call_paths(empty_core)
    assert unavail["results"] == []
    assert any("alternate-cpg shard is unavailable" in g for g in unavail["coverage_gaps"])


def test_streaming_canonical_json_sha256_matches_canonical_json_bytes() -> None:
    import hashlib
    from appsec_review.retrieval.model import canonical_json

    samples: list[Any] = [
        {},
        [],
        {"z": 1, "a": [True, False, None, 0, -42, 3.14159, "héllo 🌍 世界 \n\t\"\\"]},
        {
            "nested": {
                "b": [{"k2": "v2", "k1": "v1"}, ()],
                "a": {"unicode_key_é": "カフェ", "empty": {}, "nums": [10**20, -0.0, 1e-9]},
            }
        },
    ]
    for sample in samples:
        expected = hashlib.sha256(canonical_json(sample)).hexdigest()
        assert _canonical_json_sha256(sample) == expected


def test_calls_edge_index_upgrade_and_enclosing_fn_scaling() -> None:
    import time
    from appsec_review.retrieval.model import EntityKind, LogicalIdentity

    # 1. Verify existing CALLS edge is upgraded in O(1) when Tree-sitter call matches (caller, callee, path, line, occurrence).
    sym_caller_id = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"sym": "caller"}).value
    sym_callee_id = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"sym": "callee"}).value
    loc_caller = {"path": "src/main.c", "file_sha256": "b" * 64, "start_line": 1, "end_line": 10,
                  "start_byte": 0, "end_byte": 100, "start_column": 1, "end_column": 1}
    loc_callee = {"path": "src/main.c", "file_sha256": "b" * 64, "start_line": 12, "end_line": 20,
                  "start_byte": 101, "end_byte": 200, "start_column": 1, "end_column": 1}
    clangd_syms = [
        {
            "identity": sym_caller_id,
            "name": "entry_handle",
            "payload": {"kind": "Function", "qualified_name": "entry_handle", "language": "cpp"},
            "location": loc_caller,
        },
        {
            "identity": sym_callee_id,
            "name": "target_helper",
            "payload": {"kind": "Function", "qualified_name": "target_helper", "language": "cpp"},
            "location": loc_callee,
        },
    ]
    clangd_rels = [
        {
            "relation_id": "rel-call-1",
            "kind": "CALLS",
            "source_id": sym_caller_id,
            "target_id": sym_callee_id,
            "exact": True,
            "payload": {"path": "src/main.c", "line": 5},
        }
    ]
    ts_files_upgrade = [
        {
            "path": "src/main.c",
            "language": "cpp",
            "functions": [
                {"function_id": "fn-1", "name": "entry_handle", "qualified_name": "entry_handle",
                 "start_line": 1, "end_line": 10, "parameters": [], "location": loc_caller},
                {"function_id": "fn-2", "name": "target_helper", "qualified_name": "target_helper",
                 "start_line": 12, "end_line": 20, "parameters": [], "location": loc_callee},
            ],
            "cfg_nodes": [],
            "cfg_edges": [],
            "calls": [{"name": "target_helper", "start_line": 5, "identity": "rel-call-1:0"}],
            "route_candidates": [],
        }
    ]
    upgraded_cpg = synthesize_alternate_cpg(
        tree_sitter_files=ts_files_upgrade,
        clangd_symbols=clangd_syms,
        clangd_relations=clangd_rels,
        run_id="upgrade-check",
        target_snapshot=SNAPSHOT,
    )
    call_edges = [e for e in upgraded_cpg["edges"] if e["edge_kind"] == "CALLS"]
    assert len(call_edges) == 1
    assert {"clangd", "tree_sitter"} <= set(call_edges[0]["producers"])

    # 2. Verify O(N+M) scaling across 300 files / 1,500 functions / 1,500 calls (< 5s budget).
    many_files = []
    for f_idx in range(300):
        fpath = f"pkg/mod_{f_idx}.c"
        fns = []
        calls = []
        for k in range(5):
            fn_name = f"fn_{f_idx}_{k}"
            sline = k * 10 + 1
            fns.append({
                "function_id": f"{fpath}:{fn_name}",
                "name": fn_name,
                "qualified_name": fn_name,
                "start_line": sline,
                "end_line": sline + 8,
                "parameters": ["x"],
            })
            target_name = f"fn_{(f_idx + 1) % 300}_{k}"
            calls.append({"name": target_name, "start_line": sline + 3, "identity": f"call:{fpath}:{k}"})
        many_files.append({
            "path": fpath,
            "language": "cpp",
            "functions": fns,
            "cfg_nodes": [],
            "cfg_edges": [],
            "calls": calls,
            "route_candidates": [],
        })
    t0 = time.perf_counter()
    scaled_cpg = synthesize_alternate_cpg(
        tree_sitter_files=many_files,
        run_id="scale-check",
        target_snapshot=SNAPSHOT,
    )
    elapsed = time.perf_counter() - t0
    assert scaled_cpg["counts"]["alternate_cpg_nodes"] == 1500
    assert len([e for e in scaled_cpg["edges"] if e["edge_kind"] == "CALLS"]) == 1500
    assert elapsed < 5.0


def test_extract_tree_sitter_files_prefilters_irrelevant_ast_nodes(tmp_path: Path, monkeypatch) -> None:
    from appsec_review.jobs.job_code_graph_index import alternate_cpg as alt
    from appsec_review.retrieval import EntityKind, EntityRecord, LogicalIdentity, SourceLocation
    from appsec_review.retrieval.index import INDEX_SCHEMA

    sha = "c" * 64
    fp = "d" * 64
    shard_path = tmp_path / "data" / "indices" / "analysis" / "ts-prefilter.sqlite"
    builder = IndexBuilder(shard_path, name="analysis", fingerprint=fp, target_snapshot=SNAPSHOT, shard_id="c-scope-1")

    def _loc(line: int) -> SourceLocation:
        return SourceLocation(
            SNAPSHOT, "src/server.c", sha, 0, 50, line, line + 2, 1, 10,
            {"source_domain": "target", "source_backing": "snapshot"}, "exact", 1.0, False,
        )

    builder.add_entity(EntityRecord(
        LogicalIdentity.derive(EntityKind.AST_NODE, SNAPSHOT, {"k": "fn"}),
        "ast:fn", "serve_packet", "fn serve_packet",
        {"language": "c", "grammar_native_type": "function_definition",
         "syntax": {"category": "function", "written_name": "serve_packet"},
         "cfg": {"function_id": "fn:serve_packet", "function_name": "serve_packet", "parameters": ["pkt"]}},
        _loc(10),
    ))
    builder.add_entity(EntityRecord(
        LogicalIdentity.derive(EntityKind.AST_NODE, SNAPSHOT, {"k": "call"}),
        "ast:call", "dispatch_pkt", "call dispatch_pkt",
        {"language": "c", "grammar_native_type": "call_expression",
         "syntax": {"category": "call", "written_name": "dispatch_pkt"}},
        _loc(12),
    ))
    for idx in range(250):
        builder.add_entity(EntityRecord(
            LogicalIdentity.derive(EntityKind.AST_NODE, SNAPSHOT, {"noise": idx}),
            f"ast:noise:{idx}", f"tok_{idx}", "tok",
            {"language": "c", "grammar_native_type": "identifier", "syntax": {"category": "identifier"}},
            _loc(20 + idx),
        ))
    builder.add_coverage("analysis:c-scope-1", "complete", None)
    shard_sha = builder.build()
    shard = asdict(IndexIdentity(
        "analysis", INDEX_SCHEMA, shard_sha, fp,
        shard_path.relative_to(tmp_path).as_posix(),
        {"job": "job_tree_sitter_ast", "language": "c"}, (), "c-scope-1",
    ))

    monkeypatch.setattr(alt, "_accepted_cfg", lambda *args: [])
    orig_located = alt._located_entities
    yielded_count = 0

    def _counting_located(*args, **kwargs):
        nonlocal yielded_count
        for row in orig_located(*args, **kwargs):
            yielded_count += 1
            yield row

    monkeypatch.setattr(alt, "_located_entities", _counting_located)
    files = _extract_tree_sitter_files(tmp_path, [shard], target_snapshot=SNAPSHOT, gaps=[])
    assert yielded_count == 2
    assert len(files) == 1 and files[0]["path"] == "src/server.c"
    assert [f["name"] for f in files[0]["functions"]] == ["serve_packet"]
    assert [c["name"] for c in files[0]["calls"]] == ["dispatch_pkt"]


def test_publish_alternate_cpg_consume_cpg_produces_byte_identical_outputs(tmp_path: Path) -> None:
    import copy

    run_id = "2026-12-03-consume-eq"
    login_sha = "d" * 64
    py_ast = _make_two_fn_ast(
        fn_type="function_definition",
        body_type="block",
        if_type="if_statement",
        ret_type="return_statement",
        call_type="call",
        entry_name="handle_login",
        helper_name="exec_sql",
        guard_expr="input_val is None",
        sink_call="cursor.execute",
    )
    ts_py = synthesize_file_cfg(py_ast, language="python", path="auth/login.py", file_sha256=login_sha)
    routes_keep = [
        {
            "route": "/login",
            "handler_name": "handle_login",
            "path": "auth/login.py",
            "start_line": 2,
            "language": "python",
        }
    ]
    ts_list_consume = [copy.deepcopy(ts_py)]
    routes_consume = copy.deepcopy(routes_keep)

    cpg_keep = synthesize_alternate_cpg(
        tree_sitter_files=[ts_py],
        route_entrypoints=routes_keep,
        run_id=run_id,
        target_snapshot=SNAPSHOT,
        consume_inputs=False,
    )
    cpg_consume = synthesize_alternate_cpg(
        tree_sitter_files=ts_list_consume,
        route_entrypoints=routes_consume,
        run_id=run_id,
        target_snapshot=SNAPSHOT,
        consume_inputs=True,
    )
    assert cpg_consume == cpg_keep
    assert ts_list_consume == []
    assert routes_consume == []

    # Include an unmapped-file node so gap emission is also exercised identically.
    extra_node = {
        "schema": cpg_keep["schema"],
        "record_type": "cpg_node",
        "node_id": "cpg:fn:unmapped",
        "node_kind": "function",
        "name": "unmapped_helper",
        "qualified_name": "unmapped_helper",
        "language": "python",
        "path": "auth/missing_sha.py",
        "start_line": 3,
        "end_line": 7,
        "function_id": "cpg:fn:unmapped",
        "block_kind": None,
        "guard_expression": None,
        "guard_polarity": None,
        "guard_dominators": [],
        "parameters": ["q"],
        "calls": [],
        "defs": [],
        "uses": [],
        "is_entrypoint": False,
        "entrypoint_sources": [],
        "sink_class": None,
        "resolution_tier": "syntactic_fallback",
        "producers": ["tree_sitter"],
        "location": None,
    }
    cpg_keep["nodes"].append(copy.deepcopy(extra_node))
    cpg_consume["nodes"].append(copy.deepcopy(extra_node))
    snapshot_before_keep = copy.deepcopy(cpg_keep)

    rel_unit = Path("data/jobs/job_code_graph_index/attempts/attempt_0001/units/acceptance.publish_handoff")
    run_a = tmp_path / "run_keep"
    run_b = tmp_path / "run_consume"
    unit_a = run_a / rel_unit
    unit_b = run_b / rel_unit
    unit_a.mkdir(parents=True)
    unit_b.mkdir(parents=True)

    shas_keep = {"auth/login.py": login_sha}
    shas_consume = {"auth/login.py": login_sha}

    summary_a, shard_a = publish_alternate_cpg(
        run_a,
        unit_a,
        cpg_keep,
        job_id="job_code_graph_index",
        unit_id="acceptance.publish_handoff",
        file_shas=shas_keep,
        attempt_id="attempt_0001",
        consume_cpg=False,
    )
    summary_b, shard_b = publish_alternate_cpg(
        run_b,
        unit_b,
        cpg_consume,
        job_id="job_code_graph_index",
        unit_id="acceptance.publish_handoff",
        file_shas=shas_consume,
        attempt_id="attempt_0001",
        consume_cpg=True,
    )

    assert cpg_keep == snapshot_before_keep
    assert shas_keep == {"auth/login.py": login_sha}
    assert cpg_consume == {}
    assert shas_consume == {}

    assert shard_b == shard_a
    assert shard_b.fingerprint == shard_a.fingerprint
    assert shard_b.sha256 == shard_a.sha256
    assert summary_b == summary_a

    for artifact_key in ("nodes", "edges", "paths", "shard"):
        bytes_a = (run_a / summary_a["artifacts"][artifact_key]).read_bytes()
        bytes_b = (run_b / summary_b["artifacts"][artifact_key]).read_bytes()
        assert bytes_b == bytes_a


def test_dispositions_exclude_third_party_internal_fanout_and_preserve_boundary_callees() -> None:
    from appsec_review.review.dispositions import SourceDispositions

    dispositions = SourceDispositions(vendored=("third_party/**",), test=("tests/**",))
    fp_file = {
        "path": "src/packet_handler.cpp",
        "language": "cpp",
        "functions": [
            {
                "function_id": "fn:handle_packet",
                "name": "handle_packet",
                "qualified_name": "handle_packet",
                "start_line": 1,
                "end_line": 20,
                "parameters": ["buf", "len"],
            },
            {
                "function_id": "fn:parse_payload",
                "name": "parse_payload",
                "qualified_name": "parse_payload",
                "start_line": 22,
                "end_line": 40,
                "parameters": ["buf", "len"],
            },
        ],
        "cfg_nodes": [
            {
                "node_id": "blk:1",
                "function_id": "fn:handle_packet",
                "function_name": "handle_packet",
                "block_kind": "statement",
                "start_line": 5,
                "end_line": 10,
                "calls": ["parse_payload", "cJSON_Parse"],
            },
            {
                "node_id": "blk:2",
                "function_id": "fn:parse_payload",
                "function_name": "parse_payload",
                "block_kind": "statement",
                "start_line": 25,
                "end_line": 30,
                "calls": ["memcpy"],
            },
        ],
        "cfg_edges": [],
    }
    # Build a dense vendored call fan-out that would exhaust MAX_PATH_STATES (1024) if traversed internally.
    tp_functions = [
        {
            "function_id": "tp:cjson",
            "name": "cJSON_Parse",
            "qualified_name": "cJSON_Parse",
            "start_line": 10,
            "end_line": 30,
            "parameters": ["value"],
        }
    ]
    tp_cfg_nodes = [
        {
            "node_id": "tp:blk:cjson",
            "function_id": "tp:cjson",
            "function_name": "cJSON_Parse",
            "block_kind": "statement",
            "start_line": 12,
            "end_line": 20,
            "calls": ["tp_hub_0", "memcpy"],
        }
    ]
    for idx in range(45):
        next_calls = [f"tp_leaf_{idx}_{j}" for j in range(30)] + (["tp_hub_" + str(idx + 1)] if idx + 1 < 45 else [])
        tp_functions.append({
            "function_id": f"tp:hub:{idx}",
            "name": f"tp_hub_{idx}",
            "qualified_name": f"tp_hub_{idx}",
            "start_line": 100 + idx * 5,
            "end_line": 104 + idx * 5,
            "parameters": ["x"],
        })
        tp_cfg_nodes.append({
            "node_id": f"tp:blk:hub:{idx}",
            "function_id": f"tp:hub:{idx}",
            "function_name": f"tp_hub_{idx}",
            "block_kind": "statement",
            "start_line": 101 + idx * 5,
            "end_line": 103 + idx * 5,
            "calls": next_calls,
        })
        for j in range(30):
            tp_functions.append({
                "function_id": f"tp:leaf:{idx}:{j}",
                "name": f"tp_leaf_{idx}_{j}",
                "qualified_name": f"tp_leaf_{idx}_{j}",
                "start_line": 500 + idx * 40 + j,
                "end_line": 500 + idx * 40 + j,
                "parameters": ["x"],
            })
            tp_cfg_nodes.append({
                "node_id": f"tp:blk:leaf:{idx}:{j}",
                "function_id": f"tp:leaf:{idx}:{j}",
                "function_name": f"tp_leaf_{idx}_{j}",
                "block_kind": "statement",
                "start_line": 500 + idx * 40 + j,
                "end_line": 500 + idx * 40 + j,
                "calls": ["memcpy"],
            })

    tp_file = {
        "path": "third_party/cjson/cJSON.c",
        "language": "cpp",
        "functions": tp_functions,
        "cfg_nodes": tp_cfg_nodes,
        "cfg_edges": [],
    }
    routes = [
        {
            "kind": "entrypoint_inventory",
            "route": "/packet",
            "handler_name": "handle_packet",
            "path": "src/packet_handler.cpp",
            "start_line": 1,
            "language": "cpp",
        },
        # Non-ingress review_signal must NOT become a framework_route entrypoint.
        {
            "kind": "review_signal",
            "category": "sink",
            "name": "parse_payload",
            "path": "src/packet_handler.cpp",
            "start_line": 22,
            "language": "cpp",
        },
    ]

    cpg = synthesize_alternate_cpg(
        tree_sitter_files=[fp_file, tp_file],
        route_entrypoints=routes,
        run_id="2026-12-05-0001",
        target_snapshot=SNAPSHOT,
        dispositions=dispositions,
    )
    assert cpg["traversal"]["cuts"] == {}
    assert cpg["traversal"]["gaps"] == []
    assert not any("work_limit" in g or "frontier_limit" in g for g in cpg["gaps"])
    assert not any("third_party/" in g for g in cpg["gaps"])

    tp_nodes = [n for n in cpg["nodes"] if str(n.get("path") or "").startswith("third_party/")]
    assert len(tp_nodes) == 1
    assert tp_nodes[0]["node_kind"] == "function"
    assert tp_nodes[0]["name"] == "cJSON_Parse"
    assert tp_nodes[0]["is_entrypoint"] is False

    parse_fn = next(n for n in cpg["nodes"] if n["node_kind"] == "function" and n["name"] == "parse_payload")
    assert parse_fn["is_entrypoint"] is False

    sink_paths = [p for p in cpg["paths"] if "memcpy" in p["sink_name"]]
    assert len(sink_paths) == 1
    boundary_paths = find_interprocedural_paths(cpg, sink="cJSON_Parse", language="cpp", dispositions=dispositions)
    assert len(boundary_paths) == 1
    assert boundary_paths[0]["sink_name"] == "cJSON_Parse"


def test_block_scoped_semantic_fusion_and_multilanguage_path_budgets() -> None:
    caller_sym = "asr:symbol:" + ("1" * 64)
    callee_sym = "asr:symbol:" + ("2" * 64)
    call_fact = "asr:call_site:" + ("3" * 64)
    sink_fact = "asr:sink_site:" + ("4" * 64)
    sha = "b" * 64
    entry_loc = {
        "path": "app/service.py", "file_sha256": sha,
        "start_line": 1, "end_line": 20, "start_byte": 0, "end_byte": 100,
        "start_column": 1, "end_column": 10,
    }
    helper_loc = {
        "path": "app/service.py", "file_sha256": sha,
        "start_line": 22, "end_line": 35, "start_byte": 110, "end_byte": 200,
        "start_column": 1, "end_column": 10,
    }

    py_file = {
        "path": "app/service.py",
        "language": "python",
        "functions": [
            {
                "function_id": "py:entry", "name": "handle_req", "qualified_name": "handle_req",
                "start_line": 1, "end_line": 20, "location": entry_loc,
            },
            {
                "function_id": "py:helper", "name": "run_fetch", "qualified_name": "run_fetch",
                "start_line": 22, "end_line": 35, "location": helper_loc,
            },
        ],
        "cfg_nodes": [
            {
                "node_id": "py:blk:1",
                "function_id": "py:entry",
                "function_name": "handle_req",
                "block_kind": "statement",
                "start_line": 8,
                "end_line": 15,
                "calls": ["run_fetch"],
            },
            {
                "node_id": "py:blk:2",
                "function_id": "py:helper",
                "function_name": "run_fetch",
                "block_kind": "statement",
                "start_line": 24,
                "end_line": 32,
                "calls": ["fetch"],
            },
        ],
        "cfg_edges": [],
    }
    cpp_file = {
        "path": "src/main.cpp",
        "language": "cpp",
        "functions": [
            {"function_id": "cpp:main", "name": "main", "qualified_name": "main", "start_line": 1, "end_line": 12},
        ],
        "cfg_nodes": [
            {
                "node_id": "cpp:blk:1",
                "function_id": "cpp:main",
                "function_name": "main",
                "block_kind": "statement",
                "start_line": 3,
                "end_line": 8,
                "calls": ["system"],
            },
        ],
        "cfg_edges": [],
    }
    codeql_facts = [
        {
            "identity": caller_sym,
            "kind": "symbol",
            "name": "handle_req",
            "location": entry_loc,
            "payload": {"kind": "function", "scope": {"language": "python"}},
        },
        {
            "identity": callee_sym,
            "kind": "symbol",
            "name": "run_fetch",
            "location": helper_loc,
            "payload": {"kind": "function", "scope": {"language": "python"}},
        },
        {
            "identity": call_fact,
            "kind": "call_site",
            "name": "run_fetch",
            "location": {"path": "app/service.py", "file_sha256": sha, "start_line": 12, "end_line": 12, "start_byte": 40, "end_byte": 52},
            "payload": {
                "exact": True,
                "admissibility": {"direct_eligible": True},
                "producer": {"name": "codeql-export"},
                "scope": {"language": "python"},
                "result": {
                    "caller": {"symbol": caller_sym},
                    "callee": {"symbol": callee_sym, "display": "run_fetch"},
                },
            },
        },
        {
            "identity": sink_fact,
            "kind": "sink_site",
            "name": "fetch [server_side_request]",
            "location": {"path": "app/service.py", "file_sha256": sha, "start_line": 28, "end_line": 28, "start_byte": 140, "end_byte": 160},
            "payload": {
                "exact": True,
                "admissibility": {"direct_eligible": True},
                "producer": {"name": "codeql-export"},
                "scope": {"language": "python"},
                "result": {"sink_class": "server_side_request", "callee": "fetch"},
            },
        },
    ]

    cpg = synthesize_alternate_cpg(
        tree_sitter_files=[py_file, cpp_file],
        codeql_facts=codeql_facts,
        route_entrypoints=[{
            "kind": "entrypoint_inventory",
            "route": "/fetch",
            "handler_name": "handle_req",
            "path": "app/service.py",
            "start_line": 1,
            "language": "python",
        }],
        run_id="2026-12-05-0001",
        target_snapshot=SNAPSHOT,
    )
    py_calls = [e for e in cpg["edges"] if e["edge_kind"] == "CALLS" and e["language"] == "python"]
    assert len(py_calls) == 1
    assert py_calls[0]["resolution_tier"] == "hybrid_fused"
    py_sinks = [n for n in cpg["nodes"] if n["node_kind"] == "sink" and n["language"] == "python"]
    assert len(py_sinks) == 1
    assert py_sinks[0]["name"] == "fetch [server_side_request]"
    assert {p["language"] for p in cpg["paths"]} == {"cpp", "python"}



def test_accepted_cfg_extracts_producer_gap_reason_and_filters_third_party(tmp_path: Path) -> None:
    from appsec_review.review.dispositions import SourceDispositions

    _, shard, _ = _accepted_tree_sitter(
        tmp_path,
        gaps=[
            "app/src/parser.cpp: cfg_unmodeled_construct:try_statement",
            "third_party/zlib/inflate.c: cfg_unmodeled_construct:goto_statement",
        ],
    )
    dispositions = SourceDispositions(vendored=("third_party/**",))
    cpg, _ = build_run_alternate_cpg(
        tmp_path,
        run_id=tmp_path.name,
        target_snapshot=SNAPSHOT,
        upstream_shards=[shard],
        graph_shards=[],
        dispositions=dispositions,
    )
    assert "tree_sitter_cfg_partial: app/src/parser.cpp: cfg_unmodeled_construct:try_statement" in cpg["gaps"]
    assert not any("third_party/zlib/inflate.c" in g for g in cpg["gaps"])
    assert not any("{'code':" in g for g in cpg["gaps"])


def _accepted_scopes(root: Path, count: int, *, functions: int) -> list[dict[str, Any]]:
    """Accepted tree-sitter scopes of equal size: one file each, calling into the next one."""
    shards, dispositions, artifacts = [], [], []
    for index in range(count):
        scope_id, digest, path = f"python-m{index}", f"{index:064x}", f"pkg/mod_{index}.py"
        files = [
            synthesize_file_cfg(_make_two_fn_ast(
                fn_type="function_definition", body_type="block", if_type="if_statement",
                ret_type="return_statement", call_type="call", entry_name=f"handle_{index}_{number}",
                helper_name=f"handle_{(index + 1) % count}_{number}", guard_expr="input_val is not None",
                sink_call="eval",
            ), language="python", path=path if not number else f"pkg/mod_{index}_{number}.py")
            for number in range(functions)
        ]
        refs, _ = write_scope_cfg_artifacts(
            run_root=root,
            cfg_dir=root / "jobs/job_tree_sitter_ast/default/attempt_0001/out/tree_sitter_cfg" / digest,
            scope_id=scope_id, language="python", grammar="python", target_snapshot=SNAPSHOT, file_results=files,
        )
        database = root / f"jobs/job_tree_sitter_ast/default/attempt_0001/out/tree_sitter_ast/{digest}.sqlite"
        sha = IndexBuilder(database, name="analysis", fingerprint=digest, target_snapshot=SNAPSHOT,
                           shard_id=scope_id).build()
        shard = json.loads(json.dumps(asdict(IndexIdentity(
            "analysis", "appsec-review/retrieval-index/2", sha, digest, database.relative_to(root).as_posix(),
            {"job": "job_tree_sitter_ast"}, (), scope_id,
        ))))
        shards.append(shard)
        dispositions.append({"scope_id": scope_id, "index_identity": shard, "cfg_artifacts": refs})
        artifacts += [*refs.values(), {"path": shard["relative_path"], "sha256": sha}]
    _accepted_tree_sitter(
        root,
        amend_summary=lambda summary: summary["dispositions"].extend(dispositions),
        amend_handoff=lambda handoff: handoff["artifacts"].extend(artifacts),
    )
    return shards


def _extraction_peak(root: Path, count: int) -> int:
    import tracemalloc

    from appsec_review.jobs.job_code_graph_index.cpg_spill import SpillArea

    shards = _accepted_scopes(root, count, functions=30)
    _extract_tree_sitter_files(root, shards[:1], target_snapshot=SNAPSHOT, gaps=[])
    with SpillArea(root) as spill:
        tracemalloc.start()
        try:
            files = _extract_tree_sitter_files(root, shards, target_snapshot=SNAPSHOT, gaps=[], spill=spill)
            assert sum(1 for file in files if file["cfg_nodes"]) == 30 * count
            return tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()


def test_extraction_memory_does_not_grow_with_the_number_of_scopes(tmp_path: Path) -> None:
    few = _extraction_peak(tmp_path / "few", 2)
    many = _extraction_peak(tmp_path / "many", 10)
    assert many < 2 * few, (few, many)


def test_spilled_build_publishes_the_same_bytes_as_the_in_memory_build(tmp_path: Path, monkeypatch) -> None:
    from appsec_review.jobs.job_code_graph_index import cpg_spill

    shards = _accepted_scopes(tmp_path, 4, functions=3)
    settings = {"run_id": tmp_path.name, "target_snapshot": SNAPSHOT,
                "upstream_shards": shards, "graph_shards": []}
    published = []
    for spilled in (False, True):
        if spilled:
            monkeypatch.setattr(cpg_spill, "_LIVE_RECORD_LIMIT", 0)
            monkeypatch.setattr(cpg_spill, "_BUCKET_BUFFER_BYTES", 300)
            monkeypatch.setattr(cpg_spill, "_WRITE_BUFFER_BYTES", 64)
        root = tmp_path / f"out-{spilled}"
        unit = root / "data/unit"
        unit.mkdir(parents=True)
        with cpg_spill.SpillArea(unit) as spill:
            cpg, shas = build_run_alternate_cpg(tmp_path, **settings, **({"spill": spill} if spilled else {}))
            assert cpg["counts"]["alternate_cpg_edges"] > 0 and cpg["paths"]
            publish_alternate_cpg(root, unit, cpg, job_id="job_code_graph_index", unit_id="u",
                                  file_shas=shas, consume_cpg=True)
        assert not list(unit.glob(".scratch-*"))
        published.append({path.relative_to(root): path.read_bytes() for path in root.rglob("*") if path.is_file()})
    assert len(published[0]) >= 5
    assert published[0] == published[1]


def _graph_with_large_records() -> dict[str, Any]:
    """A graph whose nodes and edges include records the index must shorten, in identity order."""
    graph = synthesize_alternate_cpg(**_contradicted_calls(12, 3), target_snapshot=SNAPSHOT)
    nodes, edges = list(graph["nodes"]), list(graph["edges"])
    nodes[1] = {**nodes[1], "note": "n" * 9000}
    nodes[4] = {**nodes[4], "note": {f"key {index}": 'quote " \\ \u00e9 \0' for index in range(300, 0, -1)}}
    edges[2] = {**edges[2], "note": "e" * 9000}
    edges[8] = {**edges[8], "note": {f"key {index}": "\U0001f600" * 3 for index in range(300, 0, -1)}}
    edges[5] = {**edges[5], "target_id": "node:unknown"}
    # Groups of several edges between two nodes: a few that differ, and more than the index keeps of a list.
    for original, copies, changes in (
        (edges[4], 3, [{"resolution_tier": "other"}, {"resolution_tier": "codeql_semantic", "path": "unknown"},
                       {"evidence": [{"confidence": 0.25}, {"confidence": True}]}]),
        (edges[6], 3, [{}, {"disputed": True}]),
        (edges[7], 600, [{"exact": False}, {}]),
    ):
        for index in range(copies):
            edge_id = f"{original['edge_id'][:-6]}{index:06x}"
            edges.append({**original, **changes[index % len(changes)], "edge_id": edge_id})
    return {**graph, "nodes": nodes, "edges": sorted(edges, key=lambda edge: edge["edge_id"])}


def _published(root: Path, graph: dict[str, Any], *, spilled: bool, shas: dict[str, str] | None = None) -> dict[Any, bytes]:
    from appsec_review.jobs.job_code_graph_index.cpg_spill import BucketSpill, SortedRecords, SpillArea

    unit = root / "data/unit"
    unit.mkdir(parents=True)
    graph = dict(graph)
    with SpillArea(root) as area:
        if spilled:
            for records, identity in (("nodes", "node_id"), ("edges", "edge_id")):
                file = area.file()
                spill = BucketSpill(file)
                for record in graph[records]:
                    spill.add(record[identity], record)
                graph[records] = SortedRecords(file, spill)
        publish_alternate_cpg(root, unit, graph, job_id="job_code_graph_index", unit_id="u", file_shas=shas)
    assert not [path for path in root.rglob("*") if path.name.startswith(".")]
    return {path.relative_to(root): path.read_bytes() for path in root.rglob("*") if path.is_file()}


def _two_record_writers(monkeypatch) -> None:
    from appsec_review.jobs.job_code_graph_index import alternate_cpg as alt

    for name, value in {"_PARALLEL_NODES": 0, "_PARALLEL_EDGES": 0, "_PARALLEL_GROUPED_EDGES": 0,
                        "_NODE_BATCH": 3, "_EDGE_BATCH": 2}.items():
        monkeypatch.setattr(alt, name, value)


@pytest.mark.skipif(sys.platform == "win32", reason="Windows cannot hand an open file to another process")
def test_records_written_by_several_processes_are_the_same_bytes(tmp_path: Path, monkeypatch, reader_choices) -> None:
    graph = _graph_with_large_records()
    in_memory = _published(tmp_path / "memory", graph, spilled=False)
    one = _published(tmp_path / "one", graph, spilled=True)
    assert [workers for workers, _reason in reader_choices] == [1] * len(reader_choices)
    reasons = [reason for _workers, reason in reader_choices]
    assert reasons[0] == "the graph is held in memory"
    assert "records are written before more processes would have started" in reasons[-1]
    reader_choices.clear()
    _two_record_writers(monkeypatch)
    several = _published(tmp_path / "several", graph, spilled=True)
    assert {workers for workers, _reason in reader_choices} == {2} and len(reader_choices) == len(reasons) // 2
    assert in_memory == one == several and len(one) == 5
    summary = json.loads(next(data for path, data in one.items() if path.name.endswith("summary.json")))
    assert [gap for gap in summary["gaps"] if gap.startswith("alternate_cpg_projection_limited") and "count=5" in gap]


@pytest.mark.parametrize("processes", (False, True))
def test_a_node_with_two_source_identities_fails_the_publication(tmp_path: Path, monkeypatch, processes) -> None:
    if processes:
        if sys.platform == "win32":
            pytest.skip("Windows cannot hand an open file to another process")
        _two_record_writers(monkeypatch)
    graph = _graph_with_large_records()
    position, node = next((position, node) for position, node in enumerate(graph["nodes"]) if node.get("path"))
    graph["nodes"][position] = {**node, "location": {"path": node["path"], "file_sha256": "a" * 64}}
    with pytest.raises(IntegrityError, match="conflicting source identity"):
        _published(tmp_path / "out", graph, spilled=True, shas={node["path"]: "b" * 64})


def test_large_records_end_a_batch(monkeypatch) -> None:
    from appsec_review.jobs.job_code_graph_index import alternate_cpg as alt

    monkeypatch.setattr(alt, "_BATCH_BYTES", 10)
    assert list(alt._batches([b"123456", b"123456", b"1", {}, {}], 3)) == [[b"123456", b"123456"], [b"1", {}, {}]]


def test_groups_of_edges_stay_whole_in_batches_of_even_size(monkeypatch) -> None:
    from appsec_review.jobs.job_code_graph_index import alternate_cpg as alt

    monkeypatch.setattr(alt, "_EDGE_BATCH", 3)
    monkeypatch.setattr(alt, "_BATCH_BYTES", 10)
    entries = [("a", 0, b"1"), *(("b", 0, b"2") for _ in range(5)), ("c", 0, b"1234567890"), ("d", 0, b"4")]
    assert list(alt._group_batches(entries)) == [
        [("a", [b"1"]), ("b", [b"2"] * 5)], [("c", [b"1234567890"])], [("d", [b"4"])]]


def _syntax_shards(root: Path, count: int, *, rows: int) -> list[dict[str, Any]]:
    """Analysis shards of functions, calls and other nodes; files are shared between shards."""
    from appsec_review.retrieval import EntityKind, EntityRecord, LogicalIdentity, SourceLocation
    from appsec_review.retrieval.index import INDEX_SCHEMA

    shards = []
    for index in range(count):
        path = root / f"data/indices/analysis/syntax-{index}.sqlite"
        builder = IndexBuilder(path, name="analysis", fingerprint="d" * 64, target_snapshot=SNAPSHOT,
                               shard_id=f"c-scope-{index}")
        for row in range(rows):
            category = ("function", "call", "loop")[row % 3]
            native = {"source_domain": "target", "row": row} if row % 2 else {}
            builder.add_entity(EntityRecord(
                LogicalIdentity.derive(EntityKind.AST_NODE, SNAPSHOT, {"shard": index, "row": row}),
                f"ast:{index}:{row}", f"name_{row}", "node",
                {"language": "c", "syntax": {"category": category, "written_name": f"name_{row}"},
                 "cfg": {"function_id": f"fn:{index}:{row}", "gaps": [f"gap {index} {row}"],
                         "truncated": row % 6 == 0} if category == "function" else {}},
                SourceLocation(SNAPSHOT, f"src/file_{(index + row) % 7}.c", "c" * 64, row, row + 5, row + 1, row + 2,
                               1, 9, native, "exact", 1.0, False),
            ))
        sha = builder.build()
        shards.append(asdict(IndexIdentity(
            "analysis", INDEX_SCHEMA, sha, "d" * 64, path.relative_to(root).as_posix(),
            {"job": "job_tree_sitter_ast", "language": "c"}, (), f"c-scope-{index}")))
    return shards


def _read_shards(root: Path, shards: list[dict[str, Any]], *, spilled: bool = True) -> tuple[list[Any], list[str]]:
    from appsec_review.jobs.job_code_graph_index.cpg_spill import SpillArea
    from appsec_review.review.dispositions import SourceDispositions

    gaps: list[str] = []
    with SpillArea(root) as spill:
        # A verified manifest gives read-only mappings.
        files = _extract_tree_sitter_files(root, [MappingProxyType(shard) for shard in shards], gaps=gaps,
                                           target_snapshot=SNAPSHOT,
                                           dispositions=SourceDispositions(vendored=("src/file_3.c",)),
                                           spill=spill if spilled else None)
        return list(files), gaps


@pytest.fixture
def reader_choices(monkeypatch) -> list[tuple[int, str]]:
    """The worker counts and reasons written to the pipeline log; two readers start for any shard size."""
    from appsec_review.jobs.job_code_graph_index import alternate_cpg as alt
    from appsec_review.runtime import capacity

    choices: list[tuple[int, str]] = []
    monkeypatch.setattr(capacity, "_write_event", lambda details, event=None: choices.append(
        (details["workers"], details["reason"])))
    monkeypatch.setattr(alt, "_accepted_cfg", lambda *args: [])
    monkeypatch.setattr(alt, "_SHARD_READERS", 2)
    monkeypatch.setattr(alt, "_PARALLEL_READ_BYTES", 0)
    return choices


@pytest.mark.skipif(sys.platform == "win32", reason="Windows cannot hand an open file to another process")
def test_shards_are_read_by_several_processes_while_the_telemetry_sampler_runs(
        tmp_path: Path, monkeypatch, reader_choices) -> None:
    from appsec_review.jobs.job_code_graph_index import alternate_cpg as alt, cpg_spill
    from appsec_review.observability import spans
    from appsec_review.observability.events import EventLog

    shards = _syntax_shards(tmp_path, 5, rows=40)
    pids: list[int] = []
    start = cpg_spill._Reader.start
    monkeypatch.setattr(cpg_spill._Reader, "start",
                        lambda self, item, file: (pids.append(self._process.pid), start(self, item, file))[1])
    monkeypatch.setattr(spans, "_settings", spans.SamplingSettings(0.02, 0.01))
    events = EventLog(tmp_path / "events.jsonl")
    with spans.operation_span(events, "publish") as span:
        sampler = spans._SAMPLER.thread
        assert sampler is not None and sampler.is_alive()
        in_processes = _read_shards(tmp_path, shards)
        samples = span.state_counts["samples"]
        deadline = time.monotonic() + 5
        while span.state_counts["samples"] < samples + 3 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert span.state_counts["samples"] >= samples + 3 and spans._SAMPLER.thread is sampler
    assert len(pids) == 5 and len(set(pids)) == 2
    assert not [pid for pid in set(pids) if Path(f"/proc/{pid}").exists()]

    monkeypatch.setattr(alt, "_PARALLEL_READ_BYTES", 1 << 40)
    assert in_processes == _read_shards(tmp_path, shards) == _read_shards(tmp_path, shards, spilled=False)
    assert len(in_processes[0]) == 7 and len(in_processes[1]) > 60
    assert [workers for workers, _reason in reader_choices] == [2, 1, 1]


@pytest.mark.skipif(sys.platform == "win32", reason="Windows cannot hand an open file to another process")
def test_a_shard_a_process_cannot_read_fails_the_build(tmp_path: Path, reader_choices) -> None:
    shards = _syntax_shards(tmp_path, 3, rows=6)
    path = tmp_path / shards[1]["relative_path"]
    path.chmod(0o600)
    path.write_bytes(b"no database" * 1000)
    with pytest.raises(sqlite3.DatabaseError, match="not a database"):
        _read_shards(tmp_path, shards)


@pytest.mark.skipif(sys.platform == "win32", reason="Windows cannot hand an open file to another process")
def test_an_error_in_a_reading_process_is_raised_and_the_item_not_read_again(
        tmp_path: Path, monkeypatch, reader_choices) -> None:
    from appsec_review.jobs.job_code_graph_index.cpg_spill import SpillArea, read_in_processes

    # A module of its own, so that a new process can import the function too.
    (tmp_path / "reader_failing_once.py").write_text(
        "def read(path):\n"
        "    with open(path, 'a+') as calls:\n"
        "        calls.write('called ')\n"
        "        calls.seek(0)\n"
        "        first = calls.read() == 'called '\n"
        "    yield 1\n"
        "    if first:\n"
        "        raise ValueError('only the first time')\n"
        "    yield 2\n", encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setenv("PYTHONPATH", str(tmp_path), prepend=os.pathsep)
    from reader_failing_once import read

    calls = tmp_path / "calls"
    values = []
    with SpillArea(tmp_path) as spill, pytest.raises(ValueError, match="only the first time"):
        for value in read_in_processes(read, [str(calls)], spill, workers=2, pool="shard-readers"):
            values.append(value)
    assert values == [1]
    assert calls.read_text(encoding="utf-8") == "called "
    assert reader_choices == []


@pytest.mark.skipif(sys.platform == "win32", reason="Windows cannot hand an open file to another process")
def test_a_reading_process_that_dies_is_an_error_and_not_a_wait(tmp_path: Path) -> None:
    from appsec_review.jobs.job_code_graph_index.cpg_spill import SpillArea, read_in_processes

    with SpillArea(tmp_path) as spill, pytest.raises(RuntimeError, match=r"without a result \(exit code 9\)"):
        list(read_in_processes(os._exit, [9, 9, 9], spill, workers=2, pool="shard-readers"))


@pytest.mark.skipif(sys.platform == "win32", reason="Windows cannot hand an open file to another process")
def test_an_item_over_the_memory_limit_of_a_process_is_read_by_the_calling_one(
        tmp_path: Path, monkeypatch, reader_choices) -> None:
    from appsec_review.jobs.job_code_graph_index.cpg_spill import SpillArea, read_in_processes
    from appsec_review.runtime import host_sizing

    monkeypatch.setattr(host_sizing, "READER_PROCESSES",
                        replace(host_sizing.READER_PROCESSES, worker_bytes=256 * host_sizing.MIB))
    large = 300 * host_sizing.MIB  # Zeros nothing writes to, so the memory is reserved but never used.
    with SpillArea(tmp_path) as spill:
        values = read_in_processes(partial(map, bytes), [(1, 2, large, 3), (4,)], spill, workers=2,
                                   pool="shard-readers")
        assert [len(value) for value in values] == [1, 2, large, 3, 4]
    assert reader_choices == [(1, "an item needs more than the 256 MiB one process may use")]


def test_syntax_rows_are_read_in_table_order_and_not_through_the_kind_index(tmp_path: Path, monkeypatch) -> None:
    from appsec_review.jobs.job_code_graph_index import alternate_cpg as alt

    shards = _syntax_shards(tmp_path, 1, rows=40)
    plans: list[str] = []
    open_shard = alt.open_shard

    @contextmanager
    def explaining(*args, **kwargs):
        with open_shard(*args, **kwargs) as database:
            def execute(sql, params):
                plans.append(" / ".join(row[3] for row in database.execute("EXPLAIN QUERY PLAN " + sql, params)))
                return database.execute(sql, params)

            yield SimpleNamespace(execute=execute)

    monkeypatch.setattr(alt, "open_shard", explaining)
    rows = list(alt._tree_sitter_ast_rows(tmp_path, shards[0], target_snapshot=SNAPSHOT, dispositions=None,
                                          encoded=True))
    assert len(rows) >= 40 and len(plans) == 1
    assert plans[0].startswith("SCAN e") and "entities_kind" not in plans[0] and "TEMP B-TREE" not in plans[0]

    shard_set = alt.ShardSet(tmp_path, shards)
    by_index = list(alt._located_entities(shard_set, kinds=("ast_node",)))
    assert "entities_kind" in plans[1]
    assert by_index == list(alt._located_entities(shard_set, kinds=("ast_node",), most_rows=True))


def test_reading_in_one_process_records_why(tmp_path: Path, monkeypatch, reader_choices) -> None:
    from appsec_review.jobs.job_code_graph_index import alternate_cpg as alt, cpg_spill

    def refuse(*_args, **_kwargs):
        raise AssertionError("started a reading process")

    monkeypatch.setattr(alt, "read_in_processes", refuse)
    shards = _syntax_shards(tmp_path, 2, rows=6)
    with monkeypatch.context() as other_system:
        other_system.delattr(cpg_spill.socket, "send_fds", raising=False)
        _read_shards(tmp_path, shards)
    _read_shards(tmp_path, shards[:1])
    monkeypatch.setattr(alt, "_PARALLEL_READ_BYTES", 1 << 40)
    _read_shards(tmp_path, shards)
    assert [workers for workers, _reason in reader_choices] == [1, 1, 1]
    for (_workers, reason), part in zip(reader_choices, ("cannot hand an open file", "fewer than two shards", "MiB of shards"),
                                        strict=True):
        assert part in reason


def _contradicted_calls(callers: int, contradictions: int) -> dict[str, Any]:
    """Functions that all call one function on line 5, and contradictions of some of these calls."""
    def symbol(name: str) -> dict[str, Any]:
        path = f"src/{name}.c"
        return {"identity": f"sym:{name}", "kind": "symbol", "name": name,
                "payload": {"family": "symbol", "kind": "function", "exact": True},
                "location": {"path": path, "start_line": 1, "end_line": 9}}

    names = [f"caller_{index}" for index in range(callers)]
    facts = [symbol(name) for name in ("shared", *names)]
    relations = []
    for name in names:
        facts.append({
            "identity": f"call:{name}", "kind": "call_site", "name": "shared",
            "payload": {"family": "call_site", "exact": True, "result": {
                "caller": {"symbol": f"sym:{name}", "display": name},
                "callee": {"symbol": "sym:shared", "display": "shared", "dispatch": "direct"}}},
            "location": {"path": f"src/{name}.c", "start_line": 5, "end_line": 5}})
    for index in range(contradictions):
        name = names[index]
        # The fact is unknown, so only the target and the named site select the disputed call.
        relations.append({
            "kind": "CONTRADICTS", "source_id": f"other:{name}", "target_id": "sym:shared",
            "ambiguity": f"another target at {name}",
            "payload": {"producer": "clangd", "references": [{"path": f"src/{name}.c", "line": 5, "column": 1}]}})
    return {"codeql_facts": facts, "codeql_relations": relations}


def _calls_by_path(cpg: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {edge["path"]: edge for edge in cpg["edges"] if edge["edge_kind"] == "CALLS"}


def test_contradictions_dispute_only_the_named_calls_spilled_or_in_memory(tmp_path: Path, monkeypatch) -> None:
    from appsec_review.jobs.job_code_graph_index import cpg_spill

    monkeypatch.setattr(cpg_spill, "_LIVE_RECORD_LIMIT", 0)
    inputs = _contradicted_calls(6, 2)
    first = inputs["codeql_relations"][0]
    inputs["codeql_relations"].append({**first, "ambiguity": "a second reason"})
    in_memory = synthesize_alternate_cpg(**inputs)
    calls = _calls_by_path(in_memory)
    assert len(calls) == 6
    reasons = {path: str(edge["evidence"]) for path, edge in calls.items()}
    assert "another target at caller_0" in reasons["src/caller_0.c"] and "a second reason" in reasons["src/caller_0.c"]
    assert "another target at caller_1" in reasons["src/caller_1.c"]
    assert [path for path, edge in sorted(calls.items()) if not edge["exact"]] == ["src/caller_0.c", "src/caller_1.c"]
    with cpg_spill.SpillArea(tmp_path) as spill:
        spilled = synthesize_alternate_cpg(**inputs, spill=spill)
        assert list(spilled["edges"]) == list(in_memory["edges"])
        assert list(spilled["gaps"]) == list(in_memory["gaps"])

    unlocated = [{**first, "payload": {"producer": "svf"}}]
    everywhere = synthesize_alternate_cpg(**{**inputs, "codeql_relations": unlocated})
    assert not any(edge["exact"] for edge in _calls_by_path(everywhere).values())


def test_a_contradiction_does_not_read_every_call_of_its_target(tmp_path: Path, monkeypatch) -> None:
    from appsec_review.jobs.job_code_graph_index import cpg_spill

    loads = []
    load = cpg_spill.RecordStore.__getitem__
    monkeypatch.setattr(cpg_spill.RecordStore, "__getitem__",
                        lambda store, key: (loads.append(key), load(store, key))[1])
    counts = []
    for contradictions in (0, 60):
        loads.clear()
        with cpg_spill.SpillArea(tmp_path) as spill:
            synthesize_alternate_cpg(**_contradicted_calls(60, contradictions), spill=spill)
        counts.append(len(loads))
    assert counts[1] - counts[0] < 60 * 10, counts


def test_a_fact_decodes_the_guards_of_its_own_block_only(tmp_path: Path, monkeypatch) -> None:
    from appsec_review.jobs.job_code_graph_index import cpg_spill

    blocks, calls = 40, 30
    inputs = _contradicted_calls(calls, 0)
    path = "src/caller_0.c"
    span = {"path": path, "start_line": 1, "end_line": blocks}
    for fact in inputs["codeql_facts"]:
        if fact["identity"] == "sym:caller_0":
            fact["location"] = span
        elif fact["kind"] == "call_site":  # Every call is in one function, each in a block of its own.
            line = 2 + int(fact["identity"].rpartition("_")[2])
            fact["location"] = {"path": path, "start_line": line, "end_line": line}
            fact["payload"]["result"]["caller"] = {"symbol": "sym:caller_0", "display": "caller_0"}

    def syntax(guards: int) -> dict[str, Any]:
        return {"path": path, "language": "c", "calls": [], "cfg_edges": [],
                "functions": [{"function_id": "f", "name": "caller_0", "start_line": 1, "end_line": blocks}],
                "cfg_nodes": [{
                    "node_id": f"b{line}", "function_id": "f", "function_name": "caller_0", "block_kind": "statement",
                    "start_line": line, "end_line": line, "calls": [], "defs": [], "uses": [],
                    "guard_dominators": [{"node_id": f"b{line}", "branch": "true_branch", "line": line,
                                          "guard_expression": f"check_{line}_{guard}(value)",
                                          "guard_polarity": "null_check"} for guard in range(guards)],
                } for line in range(1, blocks + 1)]}

    decoded = []
    decode = cpg_spill.decode_record
    monkeypatch.setattr(cpg_spill, "decode_record", lambda raw: (decoded.append(len(raw)), decode(raw))[1])
    # Without its cache, as on a large program where neighbouring facts are in different functions.
    get = cpg_spill.ValueLog.get
    monkeypatch.setattr(cpg_spill.ValueLog, "get", lambda log, handle: (log._cache.clear(), get(log, handle))[1])
    read = {}
    for guards in (1, 9):
        decoded.clear()
        with cpg_spill.SpillArea(tmp_path) as spill:
            graph = synthesize_alternate_cpg(**{**inputs, "tree_sitter_files": [syntax(guards)]}, spill=spill)
            edges = [edge for edge in graph["edges"] if edge["edge_kind"] == "CALLS"]
        read[guards] = sum(decoded)
        assert sorted((edge["line"], [guard["guard_expression"] for guard in edge["guard_dominators"]])
                      for edge in edges) == [
            (line, [f"check_{line}_{guard}(value)" for guard in range(guards)]) for line in range(2, calls + 2)]
    # Reading the whole function for every call would add the guards of every block, over 500,000 bytes.
    assert read[9] - read[1] < 60_000, read


@pytest.mark.skipif(sys.platform == "win32", reason="Windows cannot hand an open file to another process")
def test_a_digest_table_finds_whole_entries_only_and_works_in_another_process(tmp_path: Path) -> None:
    from appsec_review.jobs.job_code_graph_index import cpg_spill

    # The second key also occurs across the first entry and the start of the next one.
    first = b"\x01\x02" + b"\x01\x02\x05" + b"\x07" * 11
    inside = (first + b"\x05" + b"\x01\x02")[2:18]
    values = {first: 5, b"\x01\x02" + b"\xff" * 14: 3, b"\xff" * 16: 0, b"\0" * 16: 255}
    keys = [*values, inside, b"\x01\x02" + b"\0" * 14, b"\x09" * 16]
    expected = [5, 3, 0, 255, None, None, None]
    with cpg_spill.SpillArea(tmp_path) as spill:
        file = spill.file()
        file.append(b"something before the table")
        table = cpg_spill.DigestTable(file, values)
        assert [table.get(key) for key in keys] == expected
        found = cpg_spill.read_in_processes(
            partial(map, table.get), [keys, keys[::-1]], spill, workers=2, pool="edge-records", inherited=(file,))
        assert list(found) == [*expected, *expected[::-1]]
        empty = cpg_spill.DigestTable(spill.file(), {})
        assert empty.get(first) is None


def test_spill_file_returns_neighbouring_and_scattered_values_in_the_requested_order(tmp_path: Path) -> None:
    from appsec_review.jobs.job_code_graph_index import cpg_spill

    with cpg_spill.SpillArea(tmp_path) as spill:
        file = spill.file()
        values = [bytes([index % 251]) * (index * 37 % 9000) for index in range(400)]
        handles = [file.append(value) for value in values]
        order = [*range(400), *range(399, -1, -7), 5, 5, *range(0, 400, 3)]
        assert list(file.read_many(handles[index] for index in order)) == [values[index] for index in order]


def test_record_store_items_keep_order_and_do_not_make_records_live(tmp_path: Path) -> None:
    from appsec_review.jobs.job_code_graph_index import cpg_spill

    with cpg_spill.SpillArea(tmp_path) as spill:
        store = cpg_spill.RecordStore(spill.file())
        for index in range(20):
            store[f"k{index}"] = {"value": index}
        store._evict(15)
        store["k3"]["value"] = 300
        live = list(store._live)
        assert [(key, item["value"]) for key, item in store.items()] == [
            (f"k{index}", 300 if index == 3 else index) for index in range(20)]
        assert list(store._live) == live
