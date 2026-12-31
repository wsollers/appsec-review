"""Focused regression tests for Tree-sitter AST normalization memory bounds and byte-identity."""

from __future__ import annotations

from contextlib import closing
from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
import sqlite3
import threading
import time
from types import MappingProxyType, SimpleNamespace
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.container_runtime import ExecutionResult, load_catalog
from appsec_review.jobs.job_tree_sitter_ast import GrammarLock, Scope, build_job
from appsec_review.jobs.job_tree_sitter_ast.job import _grammar_locks
import appsec_review.jobs.job_tree_sitter_ast.normalize as normalize_mod
import appsec_review.jobs.job_tree_sitter_ast.scope_execution as scope_execution_mod
from appsec_review.jobs.job_tree_sitter_ast.normalize import normalize_scope
from appsec_review.jobs.job_tree_sitter_ast.normalize_process import normalize_in_process
from appsec_review.observability import EventLog
from appsec_review.review.dispositions import SourceDispositions
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage.shared import SharedArtifacts, reference

ROOT = Path(__file__).resolve().parents[3]


def _lock(language: str = "Python", grammar: str = "python") -> GrammarLock:
    return GrammarLock(
        language,
        grammar,
        f"https://example.invalid/tree-sitter-{grammar}",
        "a" * 40,
        "MIT",
        f"libtree_sitter_{grammar}.so",
        "b" * 64,
    )


def _python_ast_record(path: str, source: bytes) -> dict[str, Any]:
    sha = hashlib.sha256(source).hexdigest()
    fn_name_start = source.index(b"check_")
    fn_name_end = source.index(b"(", fn_name_start)
    cond_start = source.index(b"val")
    cond_end = source.index(b":", cond_start)
    ret_guard_start = source.index(b"return 0")
    ret_guard_end = ret_guard_start + len(b"return 0")
    ret_tail_start = source.index(b"return 1")
    ret_tail_end = ret_tail_start + len(b"return 1")
    body_start = source.index(b"if ")
    lines = source.splitlines()
    end_line = max(0, len(lines) - 1)
    end_col = len(lines[-1]) if lines else 0

    def _pt(offset: int) -> list[int]:
        line = source[:offset].count(b"\n")
        col = offset - source.rfind(b"\n", 0, offset) - 1
        return [line, col]

    def _nd(
        ordinal: list[int],
        kind: str,
        field: str | None,
        start: int,
        end: int,
        *,
        named: bool = True,
    ) -> dict[str, Any]:
        return {
            "ordinal_path": ordinal,
            "field": field,
            "type": kind,
            "named": named,
            "error": False,
            "missing": False,
            "extra": False,
            "has_error": False,
            "start_byte": start,
            "end_byte": end,
            "start_point": _pt(start) if ordinal else [0, 0],
            "end_point": _pt(end) if ordinal else [end_line, end_col],
        }

    nodes = [
        _nd([], "module", None, 0, len(source)),
        _nd([0], "function_definition", None, 0, len(source)),
        _nd([0, 0], "def", None, 0, 3, named=False),
        _nd([0, 1], "identifier", "name", fn_name_start, fn_name_end),
        _nd([0, 2], "parameters", "parameters", fn_name_end, source.index(b":") ),
        _nd([0, 3], "block", "body", body_start, len(source)),
        _nd([0, 3, 0], "if_statement", None, body_start, ret_guard_end),
        _nd([0, 3, 0, 0], "comparison_operator", "condition", cond_start, cond_end),
        _nd([0, 3, 0, 1], "block", "consequence", ret_guard_start, ret_guard_end),
        _nd([0, 3, 0, 1, 0], "return_statement", None, ret_guard_start, ret_guard_end),
        _nd([0, 3, 1], "return_statement", None, ret_tail_start, ret_tail_end),
    ]
    return {
        "kind": "file",
        "path": path,
        "status": "SUCCEEDED",
        "sha256": sha,
        "bytes": len(source),
        "grammar": "python",
        "root_has_error": False,
        "truncated": False,
        "node_count": len(nodes),
        "nodes": nodes,
    }


def test_streaming_jsonl_and_progressive_release_match_baseline_bytes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src_a = b"def check_alpha(val):\n    if val is None:\n        return 0\n    return 1\n"
    src_b = b"def check_beta(val):\n    if val < 0:\n        return 0\n    return 1\n"
    src_vendor = b"x = 1\n"
    files = (
        {
            "path": "pkg/b_mod.py",
            "sha256": hashlib.sha256(src_b).hexdigest(),
            "size_bytes": len(src_b),
            "language": "Python",
            "disposition": "first_party",
        },
        {
            "path": "pkg/a_mod.py",
            "sha256": hashlib.sha256(src_a).hexdigest(),
            "size_bytes": len(src_a),
            "language": "Python",
            "disposition": "first_party",
        },
        {
            "path": "vendor/skip.py",
            "sha256": hashlib.sha256(src_vendor).hexdigest(),
            "size_bytes": len(src_vendor),
            "language": "Python",
            "disposition": "third_party",
        },
    )
    scope = Scope(
        "scope-python-batch",
        "component:0001",
        "python",
        "source:component:0001",
        "python",
        "Python",
        files,
    )
    grammar = _lock()
    fp = "ab" * 32
    producer = {"job": "job_tree_sitter_ast", "scope_id": scope.scope_id}

    def _make_payload() -> tuple[dict[str, Any], dict[str, bytes]]:
        out = {
            "schema": "appsec-review/tree-sitter-container-output/1",
            "scope_id": scope.scope_id,
            "language": scope.language,
            "records": [
                _python_ast_record("pkg/b_mod.py", src_b),
                _python_ast_record("pkg/a_mod.py", src_a),
                {
                    "kind": "file",
                    "path": "vendor/skip.py",
                    "status": "TRUNCATED",
                    "reason": "scope_node_budget",
                    "sha256": hashlib.sha256(src_vendor).hexdigest(),
                    "bytes": len(src_vendor),
                },
            ],
        }
        sb = {"pkg/a_mod.py": src_a, "pkg/b_mod.py": src_b, "vendor/skip.py": src_vendor}
        return out, sb

    base_root = tmp_path / "baseline"
    stream_root = tmp_path / "streaming"
    rel_jsonl = Path("data/treesitter/attempts/attempt_0001/shards") / f"{fp}.jsonl"
    rel_sqlite = Path("data/indices/analysis/attempts/attempt_0001") / f"{fp}.sqlite"
    rel_cfg = Path("data/treesitter/cfg/attempt_0001") / fp

    co_base, sb_base = _make_payload()
    art_base, ident_base, counts_base = normalize_scope(
        run_root=base_root,
        target_snapshot="snap-1",
        scope=scope,
        grammar=grammar,
        fingerprint=fp,
        container_output=co_base,
        producer=producer,
        artifact_path=base_root / rel_jsonl,
        index_path=base_root / rel_sqlite,
        source_bytes=sb_base,
        dispositions=SourceDispositions(),
        cfg_dir=base_root / rel_cfg,
        consume_input=False,
        sort_chunk_lines=100_000,
    )
    assert len(co_base["records"]) == 3
    assert len(sb_base) == 3

    monkeypatch.setattr(normalize_mod._SortedJsonlWriter, "_MAX_MERGE_FAN_IN", 2)
    co_stream, sb_stream = _make_payload()
    art_stream, ident_stream, counts_stream = normalize_scope(
        run_root=stream_root,
        target_snapshot="snap-1",
        scope=scope,
        grammar=grammar,
        fingerprint=fp,
        container_output=co_stream,
        producer=producer,
        artifact_path=stream_root / rel_jsonl,
        index_path=stream_root / rel_sqlite,
        source_bytes=sb_stream,
        dispositions=SourceDispositions(),
        cfg_dir=stream_root / rel_cfg,
        consume_input=True,
        sort_chunk_lines=2,
    )

    assert co_stream["records"] == []
    assert sb_stream == {}
    assert list(stream_root.rglob(".tmp-*")) == []
    assert art_stream == art_base
    assert (stream_root / rel_jsonl).read_bytes() == (base_root / rel_jsonl).read_bytes()
    # Streaming writes larger pages, so the files differ; written with one page size they must be the same bytes.
    assert ident_stream.sha256 == file_sha256(stream_root / rel_sqlite)
    assert replace(ident_stream, sha256=ident_base.sha256) == ident_base
    assert counts_stream == counts_base

    for cfg_file in ("cfg-nodes.jsonl", "cfg-edges.jsonl", "cfg-manifest.json"):
        assert (stream_root / rel_cfg / cfg_file).read_bytes() == (base_root / rel_cfg / cfg_file).read_bytes()

    def _repaged(db_path: Path, name: str) -> tuple[int, bytes]:
        with closing(sqlite3.connect(db_path)) as conn:
            [written] = conn.execute("PRAGMA page_size").fetchone()
            conn.execute("PRAGMA page_size=16384")
            conn.execute("VACUUM INTO ?", (str(tmp_path / name),))
        return written, (tmp_path / name).read_bytes()

    stream_page, stream_bytes = _repaged(stream_root / rel_sqlite, "stream.sqlite")
    base_page, base_bytes = _repaged(base_root / rel_sqlite, "base.sqlite")
    assert (stream_page, base_page) == (16384, 4096)
    assert stream_bytes == base_bytes

    def _dump_sqlite(db_path: Path) -> dict[str, list[tuple[Any, ...]]]:
        with sqlite3.connect(db_path) as conn:
            tables = [
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
                )
            ]
            return {tbl: list(conn.execute(f"SELECT * FROM {tbl}").fetchall()) for tbl in tables}

    assert _dump_sqlite(stream_root / rel_sqlite) == _dump_sqlite(base_root / rel_sqlite)

    monkeypatch.setenv("PYTHONPATH", str(ROOT / "src"))
    process_root = tmp_path / "process"
    co_process, sb_process = _make_payload()
    prepared_sha = "cd" * 32
    original_sha = co_process["records"][0]["sha256"]
    co_process["records"][0]["sha256"] = prepared_sha
    co_process["scope_id"] = "the-scope-that-first-parsed-these-files"
    output_path = tmp_path / "output.json"
    atomic_json(output_path, co_process)
    request: dict[str, Any] = {
        "output_path": output_path,
        "neutralized": {"pkg/b_mod.py": (prepared_sha, original_sha)},
        "cfg_limits": (None, None, None),
        "arguments": {
            "run_root": process_root,
            "target_snapshot": "snap-1",
            "scope": scope,
            "grammar": grammar,
            "fingerprint": fp,
            "producer": producer,
            "artifact_path": process_root / rel_jsonl,
            "index_path": process_root / rel_sqlite,
            "source_bytes": sb_process,
            "dispositions": SourceDispositions(),
            "cfg_dir": process_root / rel_cfg,
            "consume_input": True,
        },
    }
    assert normalize_in_process(**request) == (art_stream, ident_stream, counts_stream)
    assert (process_root / rel_jsonl).read_bytes() == (base_root / rel_jsonl).read_bytes()
    assert file_sha256(process_root / rel_sqlite) == file_sha256(stream_root / rel_sqlite)

    with pytest.raises(ValueError, match="does not match prepared input"):
        normalize_in_process(**{**request, "neutralized": {"pkg/b_mod.py": ("ef" * 32, original_sha)}})


def test_sorted_jsonl_writer_cleans_up_spills_on_mid_scope_validation_error(tmp_path: Path) -> None:
    src_ok = b"def check_ok(val):\n    if val:\n        return 0\n    return 1\n"
    src_bad = b"x = 2\n"
    scope = Scope(
        "scope-err",
        "component:0001",
        "python",
        "source:component:0001",
        "python",
        "Python",
        (
            {
                "path": "pkg/ok.py",
                "sha256": hashlib.sha256(src_ok).hexdigest(),
                "size_bytes": len(src_ok),
                "language": "Python",
            },
            {
                "path": "pkg/bad.py",
                "sha256": hashlib.sha256(src_bad).hexdigest(),
                "size_bytes": len(src_bad),
                "language": "Python",
            },
        ),
    )
    out = {
        "schema": "appsec-review/tree-sitter-container-output/1",
        "scope_id": scope.scope_id,
        "language": scope.language,
        "records": [
            _python_ast_record("pkg/ok.py", src_ok),
            {"kind": "file", "path": "pkg/bad.py", "status": "SUCCEEDED", "sha256": "0" * 64, "bytes": 6},
        ],
    }
    artifact_path = tmp_path / "shards" / "err.jsonl"
    with pytest.raises(ValueError, match="source hash mismatch"):
        normalize_scope(
            run_root=tmp_path,
            target_snapshot="snap-1",
            scope=scope,
            grammar=_lock(),
            fingerprint="cd" * 32,
            container_output=out,
            producer={"job": "fixture"},
            artifact_path=artifact_path,
            index_path=tmp_path / "idx" / "err.sqlite",
            source_bytes={"pkg/ok.py": src_ok, "pkg/bad.py": src_bad},
            consume_input=True,
            sort_chunk_lines=2,
        )
    assert not artifact_path.exists()
    assert list(tmp_path.rglob(".tmp-*")) == []


def test_concurrent_parse_scopes_bounds_in_memory_normalization(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target_root = tmp_path / "target"
    target_root.mkdir(parents=True, exist_ok=True)
    num_scopes = 6
    raw_scopes: list[dict[str, Any]] = []
    for idx in range(num_scopes):
        rel = f"src/mod_{idx}.py"
        code = f"def check_{idx}(val):\n    if val == {idx}:\n        return 0\n    return 1\n".encode("utf-8")
        full = target_root / rel
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_bytes(code)
        scope = Scope(
            f"scope-py-{idx}",
            "component:0001",
            "python",
            "source:component:0001",
            "python",
            "Python",
            ({"path": rel, "sha256": hashlib.sha256(code).hexdigest(), "size_bytes": len(code), "language": "Python"},),
        )
        raw_scopes.append(asdict(scope))

    run_root = tmp_path / "run-1"
    attempt_id = "attempt_0001"
    attempt_root = run_root / "data/jobs/job_tree_sitter_ast/attempts" / attempt_id
    actor = {
        "run_id": "run-1",
        "job_id": "job_tree_sitter_ast",
        "attempt_id": attempt_id,
        "orchestration": {"system": "fixture"},
    }
    atomic_json(
        attempt_root / "claim.json",
        {
            **actor,
            "attempt_path": attempt_root.relative_to(run_root).as_posix(),
        },
    )
    _ = SharedArtifacts(
        run_root,
        attempt_root,
        {**actor, "claim": reference(run_root, attempt_root / "claim.json")},
    )
    locks, asset_lock = _grammar_locks(ROOT)
    image_id = load_catalog(ROOT).tool("tool-tree-sitter").expected_image_id
    base_job_cfg = load_config(ROOT / "appsec-review.toml").job("job_tree_sitter_ast")
    job_cfg = replace(base_job_cfg, settings={**base_job_cfg.settings, "workers": 8})

    lock = threading.Lock()
    active_executors = 0
    max_active_executors = 0
    all_started = threading.Barrier(num_scopes, timeout=5.0)

    class _OverlappingExecutor:
        def execute(self, request: Any) -> ExecutionResult:
            nonlocal active_executors, max_active_executors
            with lock:
                active_executors += 1
                max_active_executors = max(max_active_executors, active_executors)
            try:
                all_started.wait()
                payload = json.loads((request.scratch_root / "request.json").read_text(encoding="utf-8"))
                records = [
                    _python_ast_record(item["path"], (request.target_root / item["path"]).read_bytes())
                    for item in payload["files"]
                ]
                output = {
                    "schema": "appsec-review/tree-sitter-container-output/1",
                    "tool": {
                        "id": "tool-tree-sitter",
                        "version": asset_lock["tool_version"],
                        "tree_sitter": asset_lock["tree_sitter"]["version"],
                        "language_pack": asset_lock["language_pack"]["version"],
                        "normalizer_schema": asset_lock["normalizer_schema"],
                        "architecture": "x86_64",
                    },
                    "scope_id": payload["scope_id"],
                    "language": payload["language"],
                    "records": records,
                }
                (request.scratch_root / "output.json").write_text(json.dumps(output), encoding="utf-8")
                now = "2026-10-10T00:00:00+00:00"
                return ExecutionResult(
                    "appsec-review/container-execution/1",
                    "tool-tree-sitter",
                    "tool-tree-sitter:test",
                    image_id,
                    image_id,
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
            finally:
                with lock:
                    active_executors -= 1

    real_normalize = scope_execution_mod.normalize_scope
    active_normalizers = 0
    max_active_normalizers = 0
    receipt_counts_before_consume: list[int] = []

    def _tracked_normalize(**kwargs: Any) -> Any:
        nonlocal active_normalizers, max_active_normalizers
        with lock:
            active_normalizers += 1
            max_active_normalizers = max(max_active_normalizers, active_normalizers)
            output_receipts = list((run_root / "data").rglob("*output*.json"))
            receipt_counts_before_consume.append(len(output_receipts))
        try:
            time.sleep(0.03)
            return real_normalize(**kwargs)
        finally:
            with lock:
                active_normalizers -= 1

    monkeypatch.setattr(scope_execution_mod, "normalize_scope", _tracked_normalize)

    loaded = {
        "grammar_locks": {k: asdict(v) for k, v in locks.items()},
        "asset_lock": asset_lock,
        "image_id": image_id,
    }
    planned = {
        "scopes": raw_scopes,
        "gaps": [],
        "scope_count": num_scopes,
        "runnable_scope_count": num_scopes,
        "terminal_status": "SUCCEEDED",
    }
    outputs = MappingProxyType({"load.accepted_inputs": loaded, "plan.route_scopes": planned})
    def _out_dir(art: Any) -> Path:
        name = art.name if hasattr(art, "name") else str(art)
        d = attempt_root / "out" / name
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _out_file(art: Any, rel: str) -> Path:
        f = _out_dir(art) / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        return f

    job_ctx = SimpleNamespace(
        job_id="job_tree_sitter_ast",
        run_id="run-1",
        attempt_id=attempt_id,
        run_root=run_root,
        attempt_root=attempt_root,
        target_root=target_root,
        repository_root=ROOT,
        source_fingerprint="snap-1",
        config=job_cfg,
        events=EventLog(attempt_root / "events.jsonl"),
        output_dir=_out_dir,
        output_file=_out_file,
        open_sqlite_output=_out_file,
    )
    unit = SimpleNamespace(
        job=job_ctx,
        unit_id="parse.dynamic_scopes",
        step_id="parse",
        task_id="dynamic_scopes",
        unit_root=attempt_root / "steps/parse/tasks/dynamic_scopes",
        outputs=outputs,
        output=lambda name: outputs[name],
    )

    job = build_job(executor_factory=lambda _u: _OverlappingExecutor())
    parse_unit = next(u for u in job.units if u.unit_id == "parse.dynamic_scopes")
    result = parse_unit.handler(unit)

    assert result["terminal_status"] == "SUCCEEDED"
    assert result["successful_scope_count"] == num_scopes
    assert max_active_executors == num_scopes
    assert 1 <= max_active_normalizers <= scope_execution_mod.MAX_CONCURRENT_NORMALIZATIONS
    assert all(count >= 1 for count in receipt_counts_before_consume)
