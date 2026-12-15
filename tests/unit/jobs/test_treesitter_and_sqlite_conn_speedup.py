"""Focused unit regressions for Wave-7 Chunk 21:
1. RetrievalCore thread-local read-only SQLite connection pooling, per-call deadline
   progress-handler rebinding, clean close(), and immediate tamper detection.
2. job_tree_sitter_ast validation_scope digest reuse across multi-MB AST/CFG shards,
   generated-source hard-link staging, empty/duplicate-input scope container avoidance,
   and fail-closed tamper detection.
"""
from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from typing import Any

import pytest

from appsec_review.container_runtime import ExecutionResult, load_catalog
from appsec_review.jobs.job_tree_sitter_ast import Scope, build_job as build_tree_sitter
import appsec_review.jobs.job_tree_sitter_ast.cfg as ts_cfg_mod
import appsec_review.jobs.job_tree_sitter_ast.job as ts_job_mod
import appsec_review.jobs.job_tree_sitter_ast.normalize as ts_norm_mod
import appsec_review.jobs.job_tree_sitter_ast.scope_execution as ts_scope_mod
from appsec_review.jobs.job_tree_sitter_ast.scope_execution import (
    _invalidate_mode_changed_paths,
    _reusable_shard_scoped,
    _verified_file_digest,
    parse_scope,
)
from appsec_review.retrieval import RetrievalCore, RetrievalLimits
import appsec_review.retrieval.core as rcore_mod
import appsec_review.retrieval.index as rindex_mod
from appsec_review.retrieval.core import RetrievalIntegrityError
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.retrieval.model import EntityKind, LogicalIdentity
from appsec_review.retrieval.source_resolution import generated_path, publish_source
from appsec_review.storage import file_sha256
import appsec_review.storage.atomic as atomic_mod
from appsec_review.storage.shared import publication_scope_for_owner
import appsec_review.storage.validation as val_mod
from appsec_review.storage.validation import validation_scope
from tests.test_retrieval_code_graph import RUN_ID as GRAPH_RUN_ID, build_graph_run
from tests.unit.job_tree_sitter_ast.test_job_and_dagster import (
    _configured_runner,
    _seed_upstream_run,
)
from tests.unit.job_tree_sitter_ast.test_scope_execution import (
    _FakeScopeExecutor,
    _make_unit,
)

ROOT = Path(__file__).resolve().parents[3]


def _is_sqlite_closed(conn: sqlite3.Connection) -> bool:
    try:
        conn.set_authorizer(None)
    except sqlite3.ProgrammingError:
        return True
    return False


def test_retrieval_core_thread_local_pooling_reuses_connections_updates_deadline_and_closes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs, ids = build_graph_run(tmp_path)
    run_root = runs / GRAPH_RUN_ID

    opened_uris: list[str] = []
    raw_connections: list[sqlite3.Connection] = []
    orig_connect_shard = rcore_mod.connect_shard

    def counting_connect_shard(uri: str, *, timeout: float = 5.0) -> sqlite3.Connection:
        opened_uris.append(uri)
        conn = orig_connect_shard(uri, timeout=timeout)
        raw_connections.append(conn)
        return conn

    monkeypatch.setattr(rcore_mod, "connect_shard", counting_connect_shard)

    clock_now = [10.0]
    tick_step = [0.0]

    def clock() -> float:
        clock_now[0] += tick_step[0]
        return clock_now[0]

    core = RetrievalCore(
        runs,
        GRAPH_RUN_ID,
        limits=RetrievalLimits(timeout_ms=2_000),
        clock=clock,
    )

    with validation_scope(run_root):
        for _ in range(50):
            found = core.find(identity=ids["sym_handle"], limit=5)
            assert [r["identity"] for r in found["results"]] == [ids["sym_handle"]]
            callees = core.query_code_graph(mode="callees", subject=ids["sym_handle"])
            assert [r["identity"] for r in callees["results"]] == sorted([
                ids["call_handle_helper"],
                ids["call_handle_parse"],
            ])

        assert opened_uris, "expected shards to be opened at least once"
        counts_by_uri = Counter(opened_uris)
        assert set(counts_by_uri.values()) == {1}, (
            f"expected connect_shard once per shard across 100 queries, got {counts_by_uri}"
        )
        opens_after_single_thread = len(opened_uris)

        # Verify logical shards_opened telemetry counter remains populated on warm pooled queries.
        log_path = run_root / "data" / "logs" / "pipeline.jsonl"
        query_events = [
            json.loads(line)["details"]
            for line in log_path.read_text(encoding="utf-8").splitlines()
            if '"RETRIEVAL_QUERY"' in line
        ]
        assert query_events[-1]["shards_opened"] >= 1

        # Verify per-call deadline rebinding on the pooled connection triggers timeout when exceeded,
        # and recovers cleanly on the next call using the same pooled connection without reopening.
        tick_step[0] = 5.0
        timed_out = core.query_code_graph(mode="callees", subject=ids["sym_handle"])
        assert timed_out["status"] == "timeout"
        assert timed_out["results"] == []

        tick_step[0] = 0.0
        recovered = core.query_code_graph(mode="callees", subject=ids["sym_handle"])
        assert [r["identity"] for r in recovered["results"]] == sorted([
            ids["call_handle_helper"],
            ids["call_handle_parse"],
        ])
        assert len(opened_uris) == opens_after_single_thread

        # Worker threads get isolated thread-local pooled connections and close cleanly via core.close().
        def _worker_queries(_idx: int) -> int:
            for _ in range(10):
                res = core.find(identity=ids["sym_handle"], limit=5)
                assert len(res["results"]) == 1
            return 10

        with ThreadPoolExecutor(max_workers=2) as pool:
            assert list(pool.map(_worker_queries, range(2))) == [10, 10]

    # Main-thread connections are still open in the pool prior to core.close().
    assert any(not _is_sqlite_closed(c) for c in raw_connections)
    core.close()
    core.close()  # idempotent
    # Context-manager protocol also closes cleanly on exit.
    with RetrievalCore(runs, GRAPH_RUN_ID) as scoped_core:
        assert scoped_core.find(identity=ids["sym_handle"], limit=1)["results"]
    assert all(_is_sqlite_closed(c) for c in raw_connections if _same_thread_usable(c))


def _same_thread_usable(conn: sqlite3.Connection) -> bool:
    try:
        conn.set_authorizer(None)
    except sqlite3.ProgrammingError as exc:
        if "created in a thread" in str(exc):
            return False
        return True
    return True


def test_retrieval_core_pooled_connection_fails_closed_immediately_on_shard_tamper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs, ids = build_graph_run(tmp_path)
    run_root = runs / GRAPH_RUN_ID

    raw_by_uri: dict[str, sqlite3.Connection] = {}
    orig_connect_shard = rcore_mod.connect_shard

    def tracking_connect(uri: str, *, timeout: float = 5.0) -> sqlite3.Connection:
        conn = orig_connect_shard(uri, timeout=timeout)
        raw_by_uri[uri] = conn
        return conn

    monkeypatch.setattr(rcore_mod, "connect_shard", tracking_connect)

    core = RetrievalCore(runs, GRAPH_RUN_ID)
    try:
        assert core.query_code_graph(mode="callees", subject=ids["sym_handle"])["results"]
        assert core.find(identity=ids["file"], indexes=("source",))["results"]

        # 1. In-place byte flip on a pooled graph shard with restored (atime_ns, mtime_ns)
        graph_shard = next(
            s for s in core.indexes["graph"] if s.get("producer", {}).get("family") == "call_site"
        )
        graph_path = run_root / graph_shard["relative_path"]
        graph_uri = f"{graph_path.as_uri()}?mode=ro&immutable=1"
        pooled_graph_conn = raw_by_uri[graph_uri]
        assert not _is_sqlite_closed(pooled_graph_conn)

        orig_stat = graph_path.stat()
        os.chmod(graph_path, 0o644)
        with graph_path.open("r+b") as fh:
            fh.seek(32)
            b0 = fh.read(1)
            fh.seek(32)
            fh.write(bytes([b0[0] ^ 0xFF]))
        os.utime(graph_path, ns=(orig_stat.st_atime_ns, orig_stat.st_mtime_ns))

        with pytest.raises(RetrievalIntegrityError, match="integrity mismatch"):
            core.query_code_graph(mode="callees", subject=ids["sym_handle"])
        assert _is_sqlite_closed(pooled_graph_conn), "tampered shard connection must be evicted and closed"

        # 2. Size-changing tamper on pooled source shard also fails closed and evicts immediately
        source_shard = core.indexes["source"][0]
        source_path = run_root / source_shard["relative_path"]
        source_uri = f"{source_path.as_uri()}?mode=ro&immutable=1"
        pooled_source_conn = raw_by_uri[source_uri]
        assert not _is_sqlite_closed(pooled_source_conn)

        os.chmod(source_path, 0o644)
        with source_path.open("ab") as fh:
            fh.write(b"tampered-tail")

        with pytest.raises(RetrievalIntegrityError, match="integrity mismatch"):
            core.find(identity=ids["file"], indexes=("source",))
        assert _is_sqlite_closed(pooled_source_conn)
    finally:
        core.close()


class _DenseAstExecutor:
    """Emit a multi-MB AST/CFG output deterministically to verify shard digest reuse."""

    def __init__(self, *, fn_count: int = 180) -> None:
        self.fn_count = fn_count
        self.image_id = load_catalog(ROOT).tool("tool-tree-sitter").expected_image_id
        self.lock = json.loads(
            (ROOT / "containers" / "tools" / "tree-sitter" / "assets.lock.json").read_text(encoding="utf-8")
        )
        self.calls = 0

    def resolve_image(self, _tool: Any) -> str:
        return self.image_id

    def execute(self, request: Any) -> ExecutionResult:
        self.calls += 1
        payload = json.loads((request.scratch_root / "request.json").read_text(encoding="utf-8"))
        grammar_by_lang = {item["language"]: item["grammar"] for item in self.lock["grammars"]}
        now = "2026-12-15T00:00:00+00:00"
        records: list[dict[str, Any]] = []
        for item in payload["files"]:
            source = (request.target_root / item["path"]).read_bytes()
            lines = source.splitlines()
            end_line = max(0, len(lines) - 1)
            end_col = len(lines[-1]) if lines else 0
            nodes: list[dict[str, Any]] = [
                {
                    "ordinal_path": [],
                    "field": None,
                    "type": "module",
                    "named": True,
                    "error": False,
                    "missing": False,
                    "extra": False,
                    "has_error": False,
                    "start_byte": 0,
                    "end_byte": len(source),
                    "start_point": [0, 0],
                    "end_point": [end_line, end_col],
                }
            ]
            cursor = 0
            for idx in range(self.fn_count):
                token = f"def check_{idx:04d}(val):".encode("utf-8")
                fn_start = source.index(token, cursor)
                ret_tail = f"return {idx + 1}".encode("utf-8")
                fn_end = source.index(ret_tail, fn_start) + len(ret_tail)
                cursor = fn_end
                name_start = fn_start + 4
                name_end = source.index(b"(", name_start)
                if_start = source.index(b"if ", fn_start)
                cond_start = if_start + 3
                cond_end = source.index(b":", cond_start)
                ret0_start = source.index(b"return 0", cond_end)
                ret0_end = ret0_start + len(b"return 0")
                ret1_start = fn_end - len(ret_tail)

                def _pt(off: int) -> list[int]:
                    ln = source[:off].count(b"\n")
                    col = off - source.rfind(b"\n", 0, off) - 1
                    return [ln, col]

                for ord_path, kind, fld, sb, eb in (
                    ([idx], "function_definition", None, fn_start, fn_end),
                    ([idx, 1], "identifier", "name", name_start, name_end),
                    ([idx, 3], "block", "body", if_start, fn_end),
                    ([idx, 3, 0], "if_statement", None, if_start, ret0_end),
                    ([idx, 3, 0, 0], "comparison_operator", "condition", cond_start, cond_end),
                    ([idx, 3, 0, 1], "block", "consequence", ret0_start, ret0_end),
                    ([idx, 3, 0, 1, 0], "return_statement", None, ret0_start, ret0_end),
                    ([idx, 3, 1], "return_statement", None, ret1_start, fn_end),
                ):
                    nodes.append(
                        {
                            "ordinal_path": ord_path,
                            "field": fld,
                            "type": kind,
                            "named": True,
                            "error": False,
                            "missing": False,
                            "extra": False,
                            "has_error": False,
                            "start_byte": sb,
                            "end_byte": eb,
                            "start_point": _pt(sb),
                            "end_point": _pt(eb),
                        }
                    )
            records.append(
                {
                    "kind": "file",
                    "path": item["path"],
                    "status": "SUCCEEDED",
                    "sha256": item["sha256"],
                    "bytes": len(source),
                    "grammar": grammar_by_lang[payload["language"]],
                    "root_has_error": False,
                    "node_count": len(nodes),
                    "truncated": False,
                    "nodes": nodes,
                }
            )
        output = {
            "schema": "appsec-review/tree-sitter-container-output/1",
            "tool": {
                "id": "tool-tree-sitter",
                "version": self.lock["tool_version"],
                "tree_sitter": self.lock["tree_sitter"]["version"],
                "language_pack": self.lock["language_pack"]["version"],
                "normalizer_schema": self.lock["normalizer_schema"],
                "architecture": "x86_64",
            },
            "scope_id": payload["scope_id"],
            "language": payload["language"],
            "records": records,
        }
        (request.scratch_root / "output.json").write_text(json.dumps(output), encoding="utf-8")
        return ExecutionResult(
            "appsec-review/container-execution/1",
            "tool-tree-sitter",
            "tool-tree-sitter:test",
            self.image_id,
            self.image_id,
            "fake",
            (),
            {},
            now,
            now,
            0,
            False,
            False,
            False,
            False,
            "",
            "",
            "",
        )


def test_tree_sitter_ast_validation_scope_hashes_multi_mb_shards_once_and_fails_closed_on_tamper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _configured_runner(tmp_path)
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    dense_py = target / "src" / "service.py"
    source_text = "".join(
        f"def check_{idx:04d}(val):\n    if val < {idx}:\n        return 0\n    return {idx + 1}\n\n"
        for idx in range(180)
    )
    dense_py.write_text(source_text, encoding="utf-8")
    py_sha = file_sha256(dense_py)

    run_id, run_root, snapshot, upstream = _seed_upstream_run(
        runner,
        target,
        files=[
            {
                "path": "src/service.py",
                "sha256": py_sha,
                "size_bytes": dense_py.stat().st_size,
                "language": "Python",
            }
        ],
    )

    hash_calls: list[Path] = []
    real_file_sha256 = atomic_mod.file_sha256

    def counting_sha256(candidate: Path) -> str:
        hash_calls.append(Path(candidate).resolve())
        return real_file_sha256(candidate)

    for mod in (atomic_mod, val_mod, rindex_mod, rcore_mod, ts_job_mod, ts_scope_mod, ts_norm_mod, ts_cfg_mod):
        if hasattr(mod, "file_sha256"):
            monkeypatch.setattr(mod, "file_sha256", counting_sha256)

    fake_exec = _DenseAstExecutor(fn_count=180)
    ts_job = build_tree_sitter(executor_factory=lambda _u: fake_exec)  # type: ignore[arg-type]
    ts_job = replace(
        ts_job,
        consumes=tuple(
            replace(c, optional=True) if c.job == "job_language_build" else c for c in ts_job.consumes
        ),
    )

    ts_out = runner.run(
        ts_job,
        run_id=run_id,
        target_root=target,
        source_fingerprint=snapshot,
        upstream_handoffs=upstream,
    )
    assert ts_out["status"]["status"] == "SUCCEEDED"
    assert fake_exec.calls == 1

    pub = ts_out["result"]["outputs"]["acceptance.publish_handoff"]
    disp = pub["dispositions"][0]
    ast_sqlite = (run_root / disp["index_identity"]["relative_path"]).resolve()
    ast_jsonl = (run_root / disp["artifact"]["path"]).resolve()
    manifest_file = (run_root / pub["index_manifest"]["path"]).resolve()
    accepted_file = (run_root / pub["artifact"]["path"]).resolve()
    cfg_files = [
        (run_root / ref["path"]).resolve() for ref in disp["cfg_artifacts"].values()
    ]

    # Confirm we produced a genuine multi-MB combined shard/artifact set (>1 MB).
    produced_bytes = (
        ast_sqlite.stat().st_size
        + ast_jsonl.stat().st_size
        + sum(p.stat().st_size for p in cfg_files)
    )
    assert produced_bytes > 1_000_000, f"expected >1 MB produced AST/CFG artifacts, got {produced_bytes}"

    # Every produced shard, JSONL artifact, CFG artifact, manifest, and acceptance summary was hashed ONCE!
    call_counts = Counter(hash_calls)
    assert call_counts[manifest_file] == 1
    assert call_counts[accepted_file] == 1
    assert call_counts[ast_jsonl] == 1
    for cfg_p in cfg_files:
        assert call_counts[cfg_p] == 1
    # During load/plan/parse/publish, ast_sqlite is hashed 0 extra times after IndexBuilder.build()
    # (only JobRunner post-attempt finalization inspects published out/ files at most once).
    assert call_counts[ast_sqlite] <= 1

    # Within an enclosing validation_scope, repeated manifest + shard reuse checks do 0 extra hashes,
    # and immediately fail closed when a shard's bytes are tampered with.
    metadata_path = (
        run_root
        / "jobs"
        / "job_tree_sitter_ast"
        / "default"
        / "attempt_0001"
        / "out"
        / "tree_sitter_scope_results"
        / f"{disp['fingerprint']}.json"
    )
    with validation_scope(run_root):
        hash_calls.clear()
        load_verified_manifest(run_root, manifest_file, pub["index_manifest"]["sha256"])
        hits_first = len(hash_calls)
        load_verified_manifest(run_root, manifest_file, pub["index_manifest"]["sha256"])
        assert len(hash_calls) == hits_first
        reused = _reusable_shard_scoped(
            run_root, metadata_path, ast_jsonl, ast_sqlite, disp["fingerprint"]
        )
        assert reused is not None
        assert len(hash_calls) <= hits_first + 4  # JSONL + 3 CFG files hashed once, SQLite reused

        # Repeat reuse check inside the same validation_scope performs 0 hashes.
        before_repeat = len(hash_calls)
        assert _reusable_shard_scoped(
            run_root, metadata_path, ast_jsonl, ast_sqlite, disp["fingerprint"]
        ) is not None
        assert len(hash_calls) == before_repeat

        # Tamper with ast_sqlite in-place (preserving exact size and mtime/atime) -> fail closed!
        orig_st = ast_sqlite.stat()
        os.chmod(ast_sqlite.parent, 0o755)
        os.chmod(ast_sqlite, 0o644)
        with ast_sqlite.open("r+b") as fh:
            fh.seek(48)
            b0 = fh.read(1)
            fh.seek(48)
            fh.write(bytes([b0[0] ^ 0xFF]))
        os.utime(ast_sqlite, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))

        assert _reusable_shard_scoped(
            run_root, metadata_path, ast_jsonl, ast_sqlite, disp["fingerprint"]
        ) is None
        _invalidate_mode_changed_paths(run_root, [ast_sqlite])
        with pytest.raises(ValueError, match="integrity mismatch"):
            _verified_file_digest(run_root, ast_sqlite, disp["index_identity"]["sha256"])
        with pytest.raises(ValueError, match="integrity mismatch"):
            load_verified_manifest(run_root, manifest_file, pub["index_manifest"]["sha256"])


def test_tree_sitter_duplicate_file_scopes_empty_scope_and_generated_hardlink_staging(
    tmp_path: Path,
) -> None:
    target = tmp_path / "target"
    (target / "python").mkdir(parents=True)
    body = b"def check():\n    return 1\n"
    (target / "python" / "app.py").write_bytes(body)
    body_sha = file_sha256(target / "python" / "app.py")

    unit, owner, asset_lock, image_id = _make_unit(tmp_path, target)
    fake = _FakeScopeExecutor(image_id=image_id, asset_lock=asset_lock)

    # 1. Empty scope short-circuits without launching a container.
    empty_scope = Scope(
        "scope-empty", "component:0001", ".", "source:empty", ".", "Python", (),
        ({"path": "python/huge.py", "reason": "scope_source_byte_limit"},),
    )
    with publication_scope_for_owner(owner):
        empty_res = parse_scope(unit, asdict(empty_scope), lambda _: fake)  # type: ignore[arg-type]
    assert fake.calls == 0
    assert empty_res["terminal_status"] == "PARTIAL"
    assert empty_res["counts"]["files_parsed"] == 0

    # 2. Two distinct scopes sharing identical (language, files) in one batch run the container ONCE.
    batch_cache = ts_scope_mod._ParserBatchCache()
    file_entry = {"path": "python/app.py", "sha256": body_sha, "size_bytes": len(body), "language": "Python"}
    scope_a = Scope("scope-bu-a", "component:0001", ".", "bu:a", ".", "Python", (file_entry,))
    scope_b = Scope("scope-bu-b", "component:0001", ".", "bu:b", ".", "Python", (file_entry,))
    with publication_scope_for_owner(owner):
        res_a = parse_scope(unit, asdict(scope_a), lambda _: fake, parser_cache=batch_cache)  # type: ignore[arg-type]
        res_b = parse_scope(unit, asdict(scope_b), lambda _: fake, parser_cache=batch_cache)  # type: ignore[arg-type]
    assert fake.calls == 1
    assert res_a["fingerprint"] != res_b["fingerprint"]
    assert res_a["counts"]["nodes_parsed"] == res_b["counts"]["nodes_parsed"] == 1
    assert res_a["tree_sitter_invocation_id"] == res_b["tree_sitter_invocation_id"]

    # 3. Generated source staging hard-links the verified run-owned 0o444 blob instead of copying.
    gen_data = b"def generated_fn():\n    return 42\n"
    gen_sha = hashlib.sha256(gen_data).hexdigest()
    canonical = LogicalIdentity.derive(
        EntityKind.BUILD_ARTIFACT,
        unit.job.source_fingerprint,
        {"build_unit_id": "bu:gen", "workspace_path": "gen.py", "sha256": gen_sha, "format": "generated-code"},
    )
    logical = generated_path(canonical.value, "gen.py")
    with publication_scope_for_owner(owner):
        backing = publish_source(
            unit.job.run_root,
            target_snapshot=unit.job.source_fingerprint,
            logical_path=logical,
            artifact={
                "path": "data/build/gen.py",
                "workspace_path": "gen.py",
                "sha256": gen_sha,
                "size_bytes": len(gen_data),
                "canonical_identity": canonical.value,
                "kind": "generated-code",
                "scope_role": "deliverable",
                "artifact_origin": "build-output",
            },
            build_unit_id="bu:gen",
            handoff_sha256="c" * 64,
            data=gen_data,
        )
        gen_scope = Scope(
            "scope-gen-link",
            "component:0001",
            ".",
            "generated:bu:gen",
            ".",
            "Python",
            (
                {
                    "path": logical,
                    "sha256": gen_sha,
                    "size_bytes": len(gen_data),
                    "language": "Python",
                    "generated": True,
                    "source_domain": "generated",
                    "source_backing": backing,
                },
            ),
        )
        gen_res = parse_scope(unit, asdict(gen_scope), lambda _: fake)  # type: ignore[arg-type]
    blob_path = unit.job.run_root / "data/treesitter/sources/blobs" / gen_sha
    staged_path = unit.unit_root / "inputs" / gen_res["fingerprint"] / logical
    assert staged_path.read_bytes() == gen_data
    assert staged_path.stat().st_ino == blob_path.stat().st_ino
