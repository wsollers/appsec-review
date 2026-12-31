"""Focused Wave-10 unit tests for change-context and source-history I/O speedups.

Covers:
1. ``validation_scope`` mode+stat+ctime tamper-guarded single-hash reuse across both
   ``job_source_history_analysis`` and ``job_change_context_analysis`` (including manifest
   verification and accepted-history loaders), failing closed on in-place byte tamper even when
   size, mtime, and read-only ``0o444`` mode are restored.
2. Elimination of multi-GB full-directory handoff ``rglob`` hashing on ``job_tree_sitter_ast`` and
   ``job_source_history_analysis``, disjoint-language node-shard pruning, and SHA-256-verified
   ``HISTORY_TOOL_IO`` ``git blame`` reuse in ``attribute.line_attribution`` with partial fallback
   and fail-closed tamper refusal.
3. Streamed batched ``line_history`` (``lines-renames`` + ``lines-batch``) with automatic
   ``--follow`` fallback on renamed files, proving byte-for-byte parity against per-file execution.
4. Per-worker ``batch_scope`` lease reuse for parallel ``blame_age`` and language-batched
   ``symbol_spans`` with per-file fault isolation on batch failure.
5. Every handler of both jobs, on a real repository with commits whose date Git can't read.
"""
from __future__ import annotations

import ast
from collections import Counter
from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import threading
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config.assurance import ResourceBudget
from appsec_review.container_runtime import ContainerExecutor, load_catalog
from appsec_review.container_runtime.executor import CommandOutcome
from appsec_review.indexing.store import gap_reason_text
from appsec_review.jobs.job_change_context_analysis import job as cc_job
from appsec_review.jobs.job_change_context_analysis.sources import identity_hash
from appsec_review.jobs.job_source_history_analysis import (
    job as sh_job,
    load_accepted_history,
    load_accepted_hotspots,
)
from appsec_review.jobs.job_source_history_analysis.git import _PROTECTED_CONFIG
from appsec_review.jobs.job_source_history_analysis.sources import GitSource, blob_id, resolve_git_source
from appsec_review.observability import EventLog
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    write_manifest,
)
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.runtime.resources import review_resource_scope
from appsec_review.signing.images import DisabledImageVerifier
from appsec_review.storage import atomic as atomic_mod
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage import validation as val_mod
from appsec_review.storage.validation import validation_scope
from tests.unit.job_change_context_analysis import support as cc_support
from tests.unit.job_source_history_analysis import support as sh_support
from tests.unit.job_source_history_analysis.test_handlers import baseline as sh_baseline

GIT = shutil.which("git")
ROOT = sh_support.ROOT
TREE_SITTER_LOCK = json.loads((ROOT / "containers/tools/tree-sitter/assets.lock.json").read_text(encoding="utf-8"))


def _fp_hex(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _build_sqlite_shard(path: Path, *, shard_id: str, snapshot: str = "snapshot") -> str:
    builder = IndexBuilder(path, name="analysis", fingerprint=_fp_hex(shard_id), target_snapshot=snapshot, shard_id=shard_id)
    ident = LogicalIdentity.derive(EntityKind.COMPONENT, snapshot, {"id": shard_id})
    builder.add_entity(EntityRecord(ident, shard_id, shard_id, f"component {shard_id}", {"id": shard_id}))
    builder.add_coverage(f"area-{shard_id}", "complete", None)
    builder.build()
    path.chmod(0o444)
    return file_sha256(path)


def _tamper_flip_byte_preserving_stat_and_mode(path: Path, offset: int = 32) -> None:
    orig_st = path.stat()
    parent_mode = path.parent.stat().st_mode
    path.parent.chmod(0o755)
    try:
        os.chmod(path, 0o644)
        with path.open("r+b") as fh:
            fh.seek(offset)
            byte_val = fh.read(1)
            assert byte_val, "file too short for tamper offset"
            fh.seek(offset)
            fh.write(bytes([byte_val[0] ^ 0xFF]))
        os.utime(path, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))
        os.chmod(path, orig_st.st_mode & 0o777)
    finally:
        path.parent.chmod(parent_mode & 0o777)


def _seal_instance(run_root: Path, job_id: str, attempt_dir: Path, *, source_fingerprint: str = "snapshot",
                   outputs: dict[str, Any] | None = None, resolved_config_sha256: str | None = None) -> None:
    attempt_dir.mkdir(parents=True, exist_ok=True)
    atomic_json(attempt_dir / "result.json", {"outputs": outputs or {}})
    status_doc: dict[str, Any] = {
        "schema": "appsec-review/instance-status/1",
        "run_id": run_root.name,
        "job_id": job_id,
        "instance": "default",
        "attempt_id": attempt_dir.name,
        "terminal_status": "SUCCEEDED",
        "source_fingerprint": source_fingerprint,
        "job_config_sha256": "a" * 64,
        "completed_at": "2026-12-15T00:00:00Z",
    }
    if resolved_config_sha256:
        status_doc["resolved_config_sha256"] = resolved_config_sha256
    atomic_json(attempt_dir / "status.json", status_doc)
    current_link = attempt_dir.parent / "current"
    if current_link.is_symlink() or current_link.exists():
        current_link.unlink()
    current_link.symlink_to(attempt_dir.name)


def test_validation_scope_single_hash_reuse_and_tamper_fail_closed_both_jobs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_root = tmp_path / "run"
    run_root.mkdir(parents=True)

    shard1 = run_root / "jobs/job_tree_sitter_ast/default/attempt_0001/out/tree_sitter_ast/s1.sqlite"
    shard2 = run_root / "jobs/job_tree_sitter_ast/default/attempt_0001/out/tree_sitter_ast/s2.sqlite"
    sha1 = _build_sqlite_shard(shard1, shard_id="ts-s1")
    sha2 = _build_sqlite_shard(shard2, shard_id="ts-s2")
    _seal_instance(run_root, "job_tree_sitter_ast", shard1.parents[2])

    upstream_manifest = run_root / "jobs/job_tree_sitter_ast/default/attempt_0001/out/tree_sitter_acceptance/index-manifest.json"
    write_manifest(
        upstream_manifest,
        run_id="fixture",
        target_snapshot="snapshot",
        target_root=(tmp_path / "target"),
        indexes=[
            IndexIdentity("analysis", "appsec-review/retrieval-index/2", sha1, _fp_hex("ts-s1"),
                          shard1.relative_to(run_root).as_posix(), {"job": "job_tree_sitter_ast"}, (), "ts-s1"),
            IndexIdentity("analysis", "appsec-review/retrieval-index/2", sha2, _fp_hex("ts-s2"),
                          shard2.relative_to(run_root).as_posix(), {"job": "job_tree_sitter_ast"}, (), "ts-s2"),
        ],
    )
    up_sha = file_sha256(upstream_manifest)

    hash_calls: list[Path] = []
    real_sha = atomic_mod.file_sha256

    def counting_sha(candidate: Path) -> str:
        hash_calls.append(Path(candidate).resolve())
        return real_sha(candidate)

    for mod in (atomic_mod, val_mod, sh_job, cc_job):
        monkeypatch.setattr(mod, "file_sha256", counting_sha)
    monkeypatch.setattr(sh_job, "resolve_context_manifest", lambda _ctx: (upstream_manifest, up_sha))
    monkeypatch.setattr(cc_job, "resolve_context_manifest", lambda _ctx: (upstream_manifest, up_sha))

    sh_unit = sh_baseline(sh_support.context(tmp_path, "publish.index_history", files={"a.py": sh_support.SOURCE}))
    hash_calls.clear()
    sh_idx_out = sh_support.handler(sh_unit)(sh_unit)
    counts_sh = Counter(hash_calls)
    assert counts_sh[shard1.resolve()] == 1
    assert counts_sh[shard2.resolve()] == 1
    new_sh_shard = (run_root / sh_idx_out["index_identity"]["relative_path"]).resolve()
    assert counts_sh[new_sh_shard] == 0

    cc_unit = cc_support.context(tmp_path, "publish.index_change_context", files={"a.py": cc_support.SOURCE})
    cc_unit.outputs.update({
        "load.accepted_history": {
            "available": True, "history_handoff_sha256": "h" * 64, "history_identity": "id",
            "snapshot_commit": cc_support.HEAD, "source": {"source_id": ".", "root": "."},
            "eligible": {"a.py": cc_support.eligible_entry(cc_support.SOURCE, "a.py")}, "gaps": [],
            "classification_gaps": [],
        },
        "load.external_sources": {"gaps": [], "sources": {}},
        "attribute.line_attribution": {"gaps": []},
        "attribute.fix_on_fix": {"gaps": []},
        "analyze.change_signals": {"gaps": []},
        "analyze.rank": {"gaps": []},
    })
    hash_calls.clear()
    cc_idx_out = cc_support.handler(cc_unit)(cc_unit)
    counts_cc = Counter(hash_calls)
    assert counts_cc[shard1.resolve()] == 1
    assert counts_cc[shard2.resolve()] == 1
    new_cc_shard = (run_root / cc_idx_out["shard_artifact"]["path"]).resolve()
    assert counts_cc[new_cc_shard] == 0

    sh_attempt = run_root / "jobs/job_source_history_analysis/default/attempt_0001"
    hotspots_doc_path = sh_attempt / "out/history_documents/hotspots.json"
    atomic_json(hotspots_doc_path, {
        "schema": sh_job.HOTSPOT_SCHEMA, "target_snapshot": "snapshot", "entries": [],
    })
    hotspots_doc_path.chmod(0o444)
    hotspots_ref = {"path": hotspots_doc_path.relative_to(run_root).as_posix(),
                    "sha256": real_sha(hotspots_doc_path), "size_bytes": hotspots_doc_path.stat().st_size}
    sh_doc_path = sh_attempt / "out/history_documents/source-history.json"
    atomic_json(sh_doc_path, {
        "schema": sh_job.SCHEMA, "target_snapshot": "snapshot", "history_identity": "id",
        "authority": sh_job.AUTHORITY, "sources": {"git": {"decision": "SUCCEEDED", "reason": "resolved"}},
        "hotspots": {"artifact": hotspots_ref},
    })
    sh_doc_path.chmod(0o444)
    sh_doc_ref = {"path": sh_doc_path.relative_to(run_root).as_posix(),
                  "sha256": real_sha(sh_doc_path), "size_bytes": sh_doc_path.stat().st_size}
    _seal_instance(run_root, "job_source_history_analysis", sh_attempt, outputs={
        "publish.publish_handoff": {"artifact": sh_doc_ref},
    })

    cc_doc_path = run_root / "jobs/job_change_context_analysis/default/attempt_0001/out/change_context_documents/sample.json"
    atomic_json(cc_doc_path, {"schema": cc_job.SCHEMA, "value": "intact-payload-for-tamper-check"})
    cc_doc_path.chmod(0o444)
    cc_doc_ref = {"path": cc_doc_path.relative_to(run_root).as_posix(),
                  "sha256": real_sha(cc_doc_path), "size_bytes": cc_doc_path.stat().st_size}

    # An output is hashed from the bytes that were read for decoding, and its digest is then remembered.
    remembered: list[Path] = []
    real_remember = val_mod.ValidationContext.remember

    def counting_remember(self: Any, path: Path, digest: str) -> None:
        remembered.append(Path(path).resolve())
        real_remember(self, path, digest)

    monkeypatch.setattr(val_mod.ValidationContext, "remember", counting_remember)
    with validation_scope(run_root):
        hash_calls.clear()
        assert load_accepted_history(run_root) is not None
        assert load_accepted_hotspots(run_root) is not None
        assert load_accepted_hotspots(run_root) is not None
        assert cc_job._read(run_root, cc_doc_ref)["value"] == "intact-payload-for-tamper-check"
        assert cc_job._read(run_root, cc_doc_ref)["value"] == "intact-payload-for-tamper-check"
        assert cc_job._artifact(run_root, cc_doc_path)["sha256"] == cc_doc_ref["sha256"]

        scoped_counts = Counter(hash_calls)
        assert scoped_counts[cc_doc_path.resolve()] == 1
        for document in (hotspots_doc_path.resolve(), sh_doc_path.resolve()):
            assert (scoped_counts[document], remembered.count(document)) == (0, 1)

        _tamper_flip_byte_preserving_stat_and_mode(cc_doc_path, offset=16)
        with pytest.raises(ValueError, match="artifact identity mismatch"):
            cc_job._read(run_root, cc_doc_ref)

        _tamper_flip_byte_preserving_stat_and_mode(hotspots_doc_path, offset=16)
        with pytest.raises(ValueError, match="artifact identity mismatch"):
            load_accepted_hotspots(run_root)

        _tamper_flip_byte_preserving_stat_and_mode(shard2, offset=64)
        with pytest.raises(ValueError, match="integrity mismatch"):
            cc_job._sync_manifest_shard_guards(run_root, [{"relative_path": shard2.relative_to(run_root).as_posix(), "sha256": sha2}])
            load_verified_manifest(run_root, upstream_manifest, up_sha)


def _ast_node_line(path: str, sha: str, ordinal: list[int], kind: str, start_b: int, end_b: int,
                   start_l: int, end_l: int, *, language: str = "Python", field: str | None = None) -> str:
    return json.dumps({
        "identity": f"node:{path}:{ordinal}",
        "path": path,
        "file_sha256": sha,
        "grammar_native_type": kind,
        "field": field,
        "has_error": False,
        "error": False,
        "missing": False,
        "language": language,
        "location": {
            "start_byte": start_b,
            "end_byte": end_b,
            "start_line": start_l,
            "end_line": end_l,
            "start_column": 1,
            "end_column": 1,
            "producer_location": {"ordinal_path": ordinal},
        },
    })


def _porcelain_for(commit: str, email: str, content: bytes) -> bytes:
    lines = content.splitlines()
    rows = [f"{commit} 1 1 {len(lines)}\nauthor-mail <{email}>\n\t{lines[0].decode()}"]
    for idx, line in enumerate(lines[1:], start=2):
        rows.append(f"{commit} {idx} {idx}\n\t{line.decode()}")
    return ("\n".join(rows) + "\n").encode("utf-8")


def _write_upstream_blame_receipt(
    run_root: Path,
    sh_attempt: Path,
    index: int,
    rel_path: str,
    porcelain: bytes,
    *,
    snapshot_commit: str,
) -> Path:
    base = sh_attempt / "out/history_tool_io/analyze_blame_age/default"
    head_file = base / "gitdir/HEAD"
    head_file.parent.mkdir(parents=True, exist_ok=True)
    head_file.write_text(f"{snapshot_commit}\n", encoding="ascii")
    exec_dir = base / "executions" / f"blame-{index:05d}"
    stdout_file = exec_dir / "raw/stdout.bin"
    stdout_file.parent.mkdir(parents=True, exist_ok=True)
    stdout_file.write_bytes(porcelain)
    stdout_sha = file_sha256(stdout_file)
    atomic_json(exec_dir / "execution.json", {
        "schema": "appsec-review/container-execution/1",
        "tool_id": "tool-git",
        "argv": ["/opt/tool/bin/git", *_PROTECTED_CONFIG, "--no-pager",
                 "blame", "--porcelain", "-w", "--no-progress", "HEAD", "--", rel_path],
        "exit_code": 0,
        "timed_out": False,
        "oom_killed": False,
        "stdout_truncated": False,
        "file_size_limit_reached": False,
        "stdout_path": stdout_file.relative_to(run_root).as_posix(),
        "stdout_sha256": stdout_sha,
    })
    return stdout_file


def test_change_context_skips_unrelated_shards_and_reuses_verified_upstream_blames(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {
        f"pkg/mod_{idx}.py": f"def fn_{idx}(val):\n    return val + {idx}\n".encode("utf-8")
        for idx in range(6)
    }
    unit = cc_support.context(tmp_path / "reuse", "attribute.line_attribution", files=files)
    run_root = unit.job.run_root
    cc_support.write_resolved_config(run_root)

    ts_attempt = run_root / "jobs/job_tree_sitter_ast/default/attempt_0001"
    unrelated_sqlite = ts_attempt / "out/tree_sitter_ast/heavy.sqlite"
    unrelated_sqlite.parent.mkdir(parents=True, exist_ok=True)
    unrelated_sqlite.write_bytes(b"SQLite-heavy-unreferenced" * 400)
    unrelated_cfg = ts_attempt / "out/tree_sitter_tool_io/cfg/s1/cfg-nodes.jsonl"
    unrelated_cfg.parent.mkdir(parents=True, exist_ok=True)
    unrelated_cfg.write_bytes(b'{"cfg": 1}\n' * 200)

    java_shard = ts_attempt / "out/tree_sitter_tool_io/shards/java-nodes.jsonl"
    java_shard.parent.mkdir(parents=True, exist_ok=True)
    java_shard.write_bytes(b'{"path": "App.java"}\n' * 200)
    java_ref = {"path": java_shard.relative_to(run_root).as_posix(),
                "sha256": file_sha256(java_shard), "size_bytes": java_shard.stat().st_size}

    py_lines: list[str] = []
    for path, raw in sorted(files.items()):
        sha = hashlib.sha256(raw).hexdigest()
        fn_name = f"fn_{path.rsplit('_', 1)[1].split('.')[0]}"
        ns = raw.index(fn_name.encode())
        ne = ns + len(fn_name)
        py_lines.extend((
            _ast_node_line(path, sha, [], "module", 0, len(raw), 1, 2),
            _ast_node_line(path, sha, [0], "function_definition", 0, len(raw), 1, 2),
            _ast_node_line(path, sha, [0, 0], "identifier", ns, ne, 1, 1, field="name"),
        ))
    py_shard = ts_attempt / "out/tree_sitter_tool_io/shards/py-nodes.jsonl"
    py_shard.write_text("\n".join(py_lines) + "\n", encoding="utf-8")
    py_ref = {"path": py_shard.relative_to(run_root).as_posix(),
              "sha256": file_sha256(py_shard), "size_bytes": py_shard.stat().st_size}

    accepted_ts_path = ts_attempt / "out/tree_sitter_acceptance/accepted-tree-sitter-ast.json"
    atomic_json(accepted_ts_path, {
        "schema": "appsec-review/tree-sitter-ast/1",
        "target_snapshot": "snapshot",
        "dispositions": [
            {"scope_id": "java-scope", "language": "Java", "artifact": java_ref},
            {"scope_id": "py-scope", "language": "Python", "artifact": py_ref},
        ],
    })
    ts_doc_ref = {"path": accepted_ts_path.relative_to(run_root).as_posix(),
                  "sha256": file_sha256(accepted_ts_path), "size_bytes": accepted_ts_path.stat().st_size}
    _seal_instance(run_root, "job_tree_sitter_ast", ts_attempt, outputs={
        "acceptance.publish_handoff": {"artifact": ts_doc_ref},
    })

    sh_attempt = run_root / "jobs/job_source_history_analysis/default/attempt_0001"
    unrelated_io_files: list[Path] = []
    for idx in range(10):
        scratch_f = sh_attempt / f"out/history_tool_io/analyze_line_history/default/executions/lines-{idx:05d}/raw/stdout.bin"
        scratch_f.parent.mkdir(parents=True, exist_ok=True)
        scratch_f.write_bytes(b"unrelated-scratch-data\n")
        unrelated_io_files.append(scratch_f.resolve())

    sorted_paths = sorted(files)
    upstream_stdout_files: dict[str, Path] = {}
    for idx, rel_path in enumerate(sorted_paths[:5]):
        upstream_stdout_files[rel_path] = _write_upstream_blame_receipt(
            run_root, sh_attempt, idx, rel_path,
            _porcelain_for(cc_support.HEAD, "dev@example.test", files[rel_path]),
            snapshot_commit=cc_support.HEAD,
        )
    cfg_manifest = json.loads((run_root / "data/configuration/manifest.json").read_text(encoding="utf-8"))
    _seal_instance(
        run_root, "job_source_history_analysis", sh_attempt,
        resolved_config_sha256=cfg_manifest["resolved_sha256"],
    )

    unit.outputs["load.accepted_history"] = {
        "available": True,
        "snapshot_commit": cc_support.HEAD,
        "eligible": {p: cc_support.eligible_entry(raw, p) for p, raw in files.items()},
        "history_signals": cc_support.artifact(unit, "hs.json", {
            "files": {p: {"churn_lines": 100 - idx, "rank_eligibility": "eligible"}
                      for idx, p in enumerate(sorted_paths)},
        }),
        "lifetime": cc_support.artifact(unit, "lt.json", {
            "identities": {"author-0001": identity_hash("dev@example.test")}, "gaps": [],
        }),
        "git": GitSource("SUCCEEDED", "resolved", ".git",
                         snapshot_commit=cc_support.HEAD, head_commit=cc_support.HEAD).as_dict(),
        "source": {"root": "."},
    }

    hash_calls: list[Path] = []
    real_sha = atomic_mod.file_sha256

    def counting_sha(candidate: Path) -> str:
        hash_calls.append(Path(candidate).resolve())
        return real_sha(candidate)

    for mod in (atomic_mod, val_mod, sh_job, cc_job):
        monkeypatch.setattr(mod, "file_sha256", counting_sha)

    executed_git_paths: list[str] = []

    @dataclass
    class _FakeExecResult:
        stdout_path: str
        stderr_path: str
        receipt_path: str
        exit_code: int = 0
        timed_out: bool = False
        stdout_truncated: bool = False
        file_size_limit_reached: bool = False

    class SingleFallbackExecutor:
        def __init__(self, r_root: Path):
            self.run_root = r_root
            self.catalog = SimpleNamespace(tool=lambda _tid: SimpleNamespace(executable="/opt/tool/bin/git"))

        def execute(self, request: Any) -> Any:
            rel_target = request.argv[-1]
            executed_git_paths.append(rel_target)
            raw_dir = request.scratch_root / "raw"
            raw_dir.mkdir(parents=True, exist_ok=True)
            stdout_p = raw_dir / "stdout.bin"
            stdout_p.write_bytes(_porcelain_for(cc_support.HEAD, "dev@example.test", files[rel_target]))
            stderr_p = raw_dir / "stderr.bin"
            stderr_p.write_bytes(b"")
            rec_p = request.scratch_root / "execution.json"
            atomic_json(rec_p, {"status": "COMPLETED"})
            return _FakeExecResult(
                stdout_path=stdout_p.relative_to(self.run_root).as_posix(),
                stderr_path=stderr_p.relative_to(self.run_root).as_posix(),
                receipt_path=rec_p.relative_to(self.run_root).as_posix(),
            )

    hash_calls.clear()
    out_partial = cc_support.handler(unit, executor_factory=lambda u: SingleFallbackExecutor(u.job.run_root))(unit)
    assert out_partial["terminal_status"] == "SUCCEEDED"
    assert out_partial["attributed_file_count"] == 6
    assert out_partial["function_count"] == 6
    assert executed_git_paths == [sorted_paths[5]]

    counts = Counter(hash_calls)
    assert counts[unrelated_sqlite.resolve()] == 0
    assert counts[unrelated_cfg.resolve()] == 0
    assert counts[java_shard.resolve()] == 0
    assert counts[py_shard.resolve()] == 1
    assert all(counts[p] == 0 for p in unrelated_io_files)

    shutil.rmtree(sh_attempt / "out/history_tool_io/analyze_blame_age")
    executed_git_paths.clear()
    unit_full = replace(
        unit,
        job=replace(unit.job, attempt_id="attempt_0002",
                    attempt_root=run_root / "jobs/job_change_context_analysis/default/attempt_0002"),
        unit_root=run_root / "jobs/job_change_context_analysis/default/attempt_0002/attribute/line_attribution",
    )
    out_full = cc_support.handler(unit_full, executor_factory=lambda u: SingleFallbackExecutor(u.job.run_root))(unit_full)
    assert executed_git_paths == sorted_paths
    assert (run_root / out_partial["artifact"]["path"]).read_bytes() == (run_root / out_full["artifact"]["path"]).read_bytes()

    for idx, rel_path in enumerate(sorted_paths):
        upstream_stdout_files[rel_path] = _write_upstream_blame_receipt(
            run_root, sh_attempt, idx, rel_path,
            _porcelain_for(cc_support.HEAD, "dev@example.test", files[rel_path]),
            snapshot_commit=cc_support.HEAD,
        )
    unit_all = replace(
        unit,
        job=replace(unit.job, attempt_id="attempt_0003",
                    attempt_root=run_root / "jobs/job_change_context_analysis/default/attempt_0003"),
        unit_root=run_root / "jobs/job_change_context_analysis/default/attempt_0003/attribute/line_attribution",
    )
    out_all = cc_support.handler(
        unit_all,
        executor_factory=lambda _u: pytest.fail("executor_factory must not run when all blames are reused"),
    )(unit_all)
    assert (run_root / out_all["artifact"]["path"]).read_bytes() == (run_root / out_full["artifact"]["path"]).read_bytes()

    _tamper_flip_byte_preserving_stat_and_mode(upstream_stdout_files[sorted_paths[2]], offset=8)
    unit_tampered = replace(
        unit,
        job=replace(unit.job, attempt_id="attempt_0004",
                    attempt_root=run_root / "jobs/job_change_context_analysis/default/attempt_0004"),
        unit_root=run_root / "jobs/job_change_context_analysis/default/attempt_0004/attribute/line_attribution",
    )
    with pytest.raises(ValueError, match="artifact identity mismatch"):
        cc_support.handler(unit_tampered)(unit_tampered)


def _git_cmd(repo: Path, *args: str, when: int = 1_700_000_000, author: str = "one@example.test") -> str:
    assert GIT is not None
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(repo.parent),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_AUTHOR_NAME": "Dev",
        "GIT_AUTHOR_EMAIL": author,
        "GIT_COMMITTER_NAME": "Dev",
        "GIT_COMMITTER_EMAIL": author,
        "GIT_AUTHOR_DATE": f"@{when} +0000",
        "GIT_COMMITTER_DATE": f"@{when} +0000",
    }
    res = subprocess.run([GIT, "-c", "safe.directory=*", *args], cwd=repo, env=env,
                         capture_output=True, text=True, check=True)
    return res.stdout.strip()


def _py_tree_sitter_nodes(source: bytes) -> list[dict[str, Any]]:
    lines = source.split(b"\n")
    offsets = [0]
    for ln in lines:
        offsets.append(offsets[-1] + len(ln) + 1)
    tree = ast.parse(source.decode("utf-8"))
    nodes: list[dict[str, Any]] = [{
        "ordinal_path": [], "field": None, "type": "module", "named": True,
        "error": False, "missing": False, "extra": False, "has_error": False,
        "start_byte": 0, "end_byte": len(source), "start_point": [0, 0],
        "end_point": [len(lines) - 1, len(lines[-1])],
    }]
    for idx, stmt in enumerate(tree.body):
        if isinstance(stmt, ast.FunctionDef):
            sb = offsets[stmt.lineno - 1] + stmt.col_offset
            eb = offsets[(stmt.end_lineno or stmt.lineno) - 1] + (stmt.end_col_offset or 0)
            nodes.append({
                "ordinal_path": [idx], "field": None, "type": "function_definition", "named": True,
                "error": False, "missing": False, "extra": False, "has_error": False,
                "start_byte": sb, "end_byte": eb,
                "start_point": [stmt.lineno - 1, stmt.col_offset],
                "end_point": [(stmt.end_lineno or stmt.lineno) - 1, stmt.end_col_offset or 0],
            })
            col = lines[stmt.lineno - 1].find(stmt.name.encode("utf-8"), stmt.col_offset)
            ns = offsets[stmt.lineno - 1] + col
            nodes.append({
                "ordinal_path": [idx, 0], "field": "name", "type": "identifier", "named": True,
                "error": False, "missing": False, "extra": False, "has_error": False,
                "start_byte": ns, "end_byte": ns + len(stmt.name),
                "start_point": [stmt.lineno - 1, col],
                "end_point": [stmt.lineno - 1, col + len(stmt.name)],
            })
    return nodes


class HostGitAndTreeSitterRunner:
    """Thread-safe in-process/host-git ContainerExecutor runner without Docker daemon calls."""

    thread_safe = True
    supports_batch_parse = True

    def __init__(self, *, fail_batch_with_path: str | None = None, fail_single_path: str | None = None) -> None:
        self._lock = threading.Lock()
        self.containers: set[str] = set()
        self.git_invocations: list[tuple[str, ...]] = []
        self.ts_requests: list[dict[str, Any]] = []
        self.fail_batch_with_path = fail_batch_with_path
        self.fail_single_path = fail_single_path

    def __call__(self, argv: Any, timeout: int) -> CommandOutcome:
        argv = list(argv)
        if argv[:3] == ["docker", "rm", "--force"]:
            with self._lock:
                self.containers.discard(argv[3])
            return CommandOutcome(0, b"", b"")
        if argv[:3] == ["docker", "container", "inspect"]:
            with self._lock:
                present = argv[3] in self.containers
            if present:
                return CommandOutcome(0, b"true\n", b"")
            return CommandOutcome(1, b"", f"Error: No such container: {argv[3]}\n".encode("utf-8"))
        if argv[:3] == ["docker", "image", "inspect"]:
            digest = "sha256:" + hashlib.sha256(argv[3].encode("utf-8")).hexdigest()
            return CommandOutcome(0, (digest + "\n").encode("ascii"), b"")

        assert argv[:2] == ["docker", "run"], argv
        name = argv[argv.index("--name") + 1]
        with self._lock:
            self.containers.add(name)
        mounts: dict[str, str] = {}
        environment: dict[str, str] = {}
        workdir = "/"
        idx = 2
        while True:
            flag = argv[idx]
            if flag in {"--rm", "--read-only"}:
                idx += 1
            elif flag == "--entrypoint":
                entrypoint = argv[idx + 1]
                arguments = argv[idx + 3:]
                break
            else:
                val = argv[idx + 1]
                if flag == "--mount":
                    spec = dict(item.split("=", 1) for item in val.split(",") if "=" in item)
                    mounts[spec["dst"]] = spec["src"]
                elif flag == "--env":
                    k, _, v = val.partition("=")
                    environment[k] = v
                elif flag == "--workdir":
                    workdir = val
                idx += 2

        def host_path(container_val: str) -> str:
            for dst in sorted(mounts, key=len, reverse=True):
                if container_val == dst or container_val.startswith(dst + "/"):
                    return mounts[dst] + container_val[len(dst):]
            return container_val

        def map_arg(arg: str) -> str:
            if arg.startswith("--") and "=/" in arg:
                k, _, p = arg.partition("=")
                return f"{k}={host_path(p)}"
            return host_path(arg)

        if entrypoint == "/usr/local/bin/python":
            from appsec_review.container_runtime.measurement import unavailable_resources
            atomic_json(Path(host_path(arguments[2])), unavailable_resources("fixture_has_no_cgroup"))
            sep = arguments.index("--")
            entrypoint, arguments = arguments[sep + 1], arguments[sep + 2:]

        if entrypoint == "/opt/appsec/parser.py":
            req_file = Path(host_path(arguments[2]))
            out_file = Path(host_path(arguments[4]))
            target_dir = Path(host_path("/target"))
            req = json.loads(req_file.read_text(encoding="utf-8"))
            with self._lock:
                self.ts_requests.append(req)
            req_paths = [f["path"] for f in req["files"]]
            if self.fail_batch_with_path and len(req_paths) > 1 and self.fail_batch_with_path in req_paths:
                return CommandOutcome(1, b"", b"simulated batch failure")
            if self.fail_single_path and req_paths == [self.fail_single_path]:
                return CommandOutcome(1, b"", b"simulated single-file failure")
            records = []
            for item in req["files"]:
                raw = (target_dir / item["path"]).read_bytes()
                if req["language"] in {"C", "C++", "C/C++"}:
                    id_pos = raw.find(b"fn_")
                    nodes = [
                        {"ordinal_path": [], "field": None, "type": "translation_unit", "named": True,
                         "error": False, "missing": False, "extra": False, "has_error": False,
                         "start_byte": 0, "end_byte": len(raw), "start_point": [0, 0], "end_point": [1, 0]},
                    ]
                    if id_pos >= 0:
                        end_id = id_pos + 4
                        nodes.extend([
                            {"ordinal_path": [0], "field": None, "type": "function_definition", "named": True,
                             "error": False, "missing": False, "extra": False, "has_error": False,
                             "start_byte": 0, "end_byte": len(raw) - 1, "start_point": [0, 0], "end_point": [0, len(raw) - 1]},
                            {"ordinal_path": [0, 0], "field": "declarator", "type": "identifier", "named": True,
                             "error": False, "missing": False, "extra": False, "has_error": False,
                             "start_byte": id_pos, "end_byte": end_id, "start_point": [0, id_pos], "end_point": [0, end_id]},
                        ])
                    grammar = "c" if req["language"] == "C" else "cpp"
                else:
                    nodes = _py_tree_sitter_nodes(raw)
                    grammar = "python"
                records.append({
                    "kind": "file", "path": item["path"], "status": "SUCCEEDED",
                    "sha256": item["sha256"], "bytes": len(raw), "grammar": grammar,
                    "root_has_error": False, "node_count": len(nodes), "truncated": False, "nodes": nodes,
                })
            out_file.write_text(json.dumps({
                "schema": "appsec-review/tree-sitter-container-output/1",
                "tool": {
                    "id": "tool-tree-sitter",
                    "version": TREE_SITTER_LOCK["tool_version"],
                    "tree_sitter": TREE_SITTER_LOCK["tree_sitter"]["version"],
                    "language_pack": TREE_SITTER_LOCK["language_pack"]["version"],
                    "normalizer_schema": TREE_SITTER_LOCK["normalizer_schema"],
                    "architecture": "x86_64",
                },
                "scope_id": req["scope_id"],
                "language": req["language"],
                "records": records,
            }), encoding="utf-8")
            return CommandOutcome(0, b"", b"")

        assert GIT is not None
        with self._lock:
            self.git_invocations.append(tuple(arguments))
        env = {k: host_path(v) for k, v in environment.items()}
        env["PATH"] = os.environ.get("PATH", "/usr/bin:/bin")
        home_dir = Path(host_path("/scratch")) / "home"
        home_dir.mkdir(parents=True, exist_ok=True)
        env["HOME"] = str(home_dir)
        proc = subprocess.run(
            [GIT, *[map_arg(a) for a in arguments]],
            cwd=host_path(workdir),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        return CommandOutcome(proc.returncode, proc.stdout, proc.stderr)


@pytest.mark.skipif(GIT is None, reason="host git is required to verify batched line_history")
def test_batched_line_history_matches_per_file_follow_across_renames_merges_and_binaries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git_cmd(repo, "init", "-q", "-b", "main")

    (repo / "src").mkdir()
    for idx in range(5):
        (repo / f"src/mod_{idx}.py").write_bytes(f"def f_{idx}(x):\n    return x + {idx}\n".encode("utf-8"))
    (repo / "src/old_util.py").write_bytes(b"def helper(a):\n    x = a + 1\n    y = x * 2\n    return y\n")
    (repo / "src/with space.py").write_bytes(b"def spaced():\n    return 42\n")
    (repo / "src/blob.bin").write_bytes(b"\x00\x01\x02\x03binary\x00\xff")
    _git_cmd(repo, "add", "-A", when=1_700_000_000)
    _git_cmd(repo, "commit", "-q", "-m", "initial", when=1_700_000_000)

    (repo / "src/old_util.py").write_bytes(b"def helper(a):\n    x = a + 10\n    y = x * 2\n    return y\n")
    (repo / "src/blob.bin").write_bytes(b"\x00\x09\x08\x07binary2\x00\xfe")
    _git_cmd(repo, "add", "-A", when=1_700_010_000)
    _git_cmd(repo, "commit", "-q", "-m", "update old_util and binary", when=1_700_010_000)

    _git_cmd(repo, "checkout", "-q", "-b", "feat", when=1_700_020_000)
    (repo / "src/mod_1.py").write_bytes(b"def f_1(x):\n    return x + 101\n")
    (repo / "src/mod_2.py").write_bytes(b"def f_2(x):\n    return x + 202\n")
    _git_cmd(repo, "add", "-A", when=1_700_020_000)
    _git_cmd(repo, "commit", "-q", "-m", "feat changes", when=1_700_020_000, author="two@example.test")
    _git_cmd(repo, "checkout", "-q", "main", when=1_700_025_000)
    (repo / "src/mod_0.py").write_bytes(b"def f_0(x):\n    return x + 99\n")
    _git_cmd(repo, "add", "-A", when=1_700_025_000)
    _git_cmd(repo, "commit", "-q", "-m", "main mod_0", when=1_700_025_000)
    _git_cmd(repo, "merge", "-q", "--no-ff", "feat", "-m", "merge feat", when=1_700_030_000)

    _git_cmd(repo, "mv", "src/old_util.py", "src/util.py", when=1_700_040_000)
    (repo / "src/util.py").write_bytes(b"def helper(a):\n    x = a + 10\n    y = x * 3\n    return y\n")
    (repo / "src/mod_3.py").chmod(0o755)
    _git_cmd(repo, "add", "-A", when=1_700_040_000)
    _git_cmd(repo, "commit", "-q", "-m", "rename util and chmod mod_3", when=1_700_040_000)

    tracked_paths = [
        *[f"src/mod_{idx}.py" for idx in range(5)],
        "src/util.py",
        "src/with space.py",
        "src/blob.bin",
    ]
    git_src = resolve_git_source(repo)
    assert git_src.decision == "SUCCEEDED"

    elig_map: dict[str, dict[str, Any]] = {}
    sig_files: dict[str, dict[str, Any]] = {}
    for idx, rel in enumerate(tracked_paths):
        raw = (repo / rel).read_bytes()
        elig_map[rel] = {
            "sha256": hashlib.sha256(raw).hexdigest(),
            "size_bytes": len(raw),
            "exact": True,
            "source_path": rel,
            "source_root": ".",
            "source_id": ".",
            "blob_id": blob_id(raw, "sha1"),
            "language": None if rel.endswith(".bin") else "Python",
            "line_count": max(1, raw.count(b"\n")),
            "span_lines": max(1, raw.count(b"\n")),
            "pinned_revision": git_src.snapshot_commit,
        }
        sig_files[rel] = {"rank_eligibility": "eligible", "churn_lines": 100 - idx}

    catalog = load_catalog(ROOT)

    def _make_lh_unit(sub_dir: Path) -> Any:
        base_u = sh_support.context(sub_dir, "analyze.line_history")
        base_u = replace(base_u, job=replace(base_u.job, target_root=repo))
        raw_sig = sh_support.artifact(base_u, "raw-signals.json", {"files": sig_files, "components": {}})
        base_u.outputs.update({
            "resolve_sources.resolve_history_source": {
                **sh_support.resolved(),
                "git": git_src.as_dict(),
            },
            "resolve_sources.bind_snapshot": {
                "eligible": elig_map, "binding": "exact", "gaps": [], "terminal_status": "SUCCEEDED",
            },
            "analyze.compute_signals": {"artifact": raw_sig, "rank_exclusions": {}},
        })
        return base_u

    batched_runner = HostGitAndTreeSitterRunner()
    u_batched = _make_lh_unit(tmp_path / "batched")
    out_batched = sh_support.handler(
        u_batched,
        executor_factory=lambda u: ContainerExecutor(
            catalog, u.job.run_root, runner=batched_runner, image_verifier=DisabledImageVerifier()
        ),
    )(u_batched)
    assert out_batched["terminal_status"] == "SUCCEEDED"
    assert out_batched["file_count"] == len(tracked_paths)
    assert len(batched_runner.git_invocations) == 3
    follow_calls = [inv for inv in batched_runner.git_invocations if "--follow" in inv]
    assert len(follow_calls) == 1 and follow_calls[0][-1] == "src/util.py"

    per_file_runner = HostGitAndTreeSitterRunner()
    u_per_file = _make_lh_unit(tmp_path / "per_file")
    orig_exec_lh = sh_job._execute_line_history

    def _force_per_file(git_obj: Any, selected: list[str], eligible: Any, **kw: Any):
        runs = [git_obj.file_history(i, p, kw["max_changes"]) for i, p in enumerate(selected)]
        sts = {p: "complete" for p in selected}
        hists = {p: sh_job.parse_file_history(r.stdout) for p, r in zip(selected, runs)}
        return sts, hists, False

    monkeypatch.setattr(sh_job, "_execute_line_history", _force_per_file)
    out_per_file = sh_support.handler(
        u_per_file,
        executor_factory=lambda u: ContainerExecutor(
            catalog, u.job.run_root, runner=per_file_runner, image_verifier=DisabledImageVerifier()
        ),
    )(u_per_file)
    monkeypatch.setattr(sh_job, "_execute_line_history", orig_exec_lh)

    assert len(per_file_runner.git_invocations) == len(tracked_paths)
    batched_bytes = (u_batched.job.run_root / out_batched["artifact"]["path"]).read_bytes()
    per_file_bytes = (u_per_file.job.run_root / out_per_file["artifact"]["path"]).read_bytes()
    assert batched_bytes == per_file_bytes
    parsed_doc = json.loads(batched_bytes)
    assert len(parsed_doc["files"]["src/util.py"]) == 3
    assert parsed_doc["files"]["src/blob.bin"][0]["binary"] is True


@pytest.mark.skipif(GIT is None, reason="host git is required to verify parallel blame_age")
def test_parallel_blame_and_batched_symbol_spans_lease_reuse_and_byte_parity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git_cmd(repo, "init", "-q", "-b", "main")
    (repo / "src").mkdir()
    file_contents: dict[str, tuple[str, bytes]] = {}
    for idx in range(6):
        p = f"src/py_{idx}.py"
        raw = f"def fn_{idx}(a):\n    return a + {idx}\n".encode("utf-8")
        (repo / p).write_bytes(raw)
        file_contents[p] = ("Python", raw)
    for idx in range(4):
        p = f"src/c_{idx}.c"
        raw = f"int fn_{idx}(int a) {{ return a + {idx}; }}\n".encode("utf-8")
        (repo / p).write_bytes(raw)
        file_contents[p] = ("C", raw)
    _git_cmd(repo, "add", "-A", when=1_700_000_000)
    _git_cmd(repo, "commit", "-q", "-m", "initial", when=1_700_000_000)

    git_src = resolve_git_source(repo)
    elig_map = {
        p: {
            "sha256": hashlib.sha256(raw).hexdigest(),
            "size_bytes": len(raw),
            "exact": True,
            "source_path": p,
            "source_root": ".",
            "source_id": ".",
            "blob_id": blob_id(raw, "sha1"),
            "language": lang,
            "line_count": max(1, raw.count(b"\n")),
            "span_lines": max(1, raw.count(b"\n")),
            "pinned_revision": git_src.snapshot_commit,
        }
        for p, (lang, raw) in file_contents.items()
    }
    sig_files = {p: {"rank_eligibility": "eligible", "churn_lines": 50 - i}
                 for i, p in enumerate(sorted(file_contents))}
    catalog = load_catalog(ROOT)

    meta_root = tmp_path / "meta_blame"
    res_events_path = tmp_path / "res_blame_events.jsonl"
    res_events = EventLog(res_events_path)
    budget = ResourceBudget(cpu=8, memory_mb=10240, io_slots=4, staging_memory_mb=256)

    u_blame = sh_support.context(tmp_path / "blame_par", "analyze.blame_age")
    u_blame = replace(u_blame, job=replace(u_blame.job, target_root=repo))
    u_blame.outputs.update({
        "resolve_sources.resolve_history_source": {**sh_support.resolved(), "git": git_src.as_dict()},
        "resolve_sources.bind_snapshot": {"eligible": elig_map, "binding": "exact", "gaps": [], "terminal_status": "SUCCEEDED"},
        "acquire.normalize_changes": {"anchor_time": 1_700_000_100, "gaps": []},
        "analyze.compute_signals": {"artifact": sh_support.artifact(u_blame, "raw.json", {"files": sig_files}), "rank_exclusions": {}},
    })
    par_runner = HostGitAndTreeSitterRunner()
    with review_resource_scope(meta_root, budget, res_events):
        out_blame = sh_support.handler(
            u_blame,
            executor_factory=lambda u: ContainerExecutor(
                catalog, u.job.run_root, runner=par_runner, image_verifier=DisabledImageVerifier()
            ),
        )(u_blame)
    assert out_blame["terminal_status"] == "SUCCEEDED"
    assert out_blame["blamed_file_count"] == 10
    assert all(v == 1.0 for v in out_blame["young_line_share"].values())
    admitted_events = [
        json.loads(ln) for ln in res_events_path.read_text(encoding="utf-8").splitlines()
        if json.loads(ln).get("event") == "RESOURCE_ADMITTED"
    ]
    assert 1 <= len(admitted_events) <= 4

    meta_sym = tmp_path / "meta_sym"
    sym_events_path = tmp_path / "res_sym_events.jsonl"
    sym_events = EventLog(sym_events_path)

    def _make_sym_unit(sub_dir: Path) -> Any:
        u_s = sh_support.context(sub_dir, "analyze.symbol_spans")
        u_s = replace(u_s, job=replace(u_s.job, target_root=repo))
        u_s.outputs.update({
            "resolve_sources.resolve_history_source": {**sh_support.resolved(), "git": git_src.as_dict()},
            "resolve_sources.bind_snapshot": {"eligible": elig_map, "binding": "exact", "gaps": [], "terminal_status": "SUCCEEDED"},
            "analyze.compute_signals": {"artifact": sh_support.artifact(u_s, "raw.json", {"files": sig_files}), "rank_exclusions": {}},
        })
        return u_s

    batched_ts_runner = HostGitAndTreeSitterRunner()
    u_sym_batched = _make_sym_unit(tmp_path / "sym_batched")
    with review_resource_scope(meta_sym, budget, sym_events):
        out_sym_batched = sh_support.handler(
            u_sym_batched,
            executor_factory=lambda u: ContainerExecutor(
                catalog, u.job.run_root, runner=batched_ts_runner, image_verifier=DisabledImageVerifier()
            ),
        )(u_sym_batched)
    assert out_sym_batched["terminal_status"] == "SUCCEEDED"
    assert out_sym_batched["file_count"] == 10
    assert len(batched_ts_runner.ts_requests) == 2
    sym_admitted = [
        json.loads(ln) for ln in sym_events_path.read_text(encoding="utf-8").splitlines()
        if json.loads(ln).get("event") == "RESOURCE_ADMITTED"
    ]
    assert len(sym_admitted) == 1

    unbatched_ts_runner = HostGitAndTreeSitterRunner()
    unbatched_ts_runner.supports_batch_parse = False  # type: ignore[assignment]
    u_sym_single = _make_sym_unit(tmp_path / "sym_single")
    out_sym_single = sh_support.handler(
        u_sym_single,
        executor_factory=lambda u: ContainerExecutor(
            catalog, u.job.run_root, runner=unbatched_ts_runner, image_verifier=DisabledImageVerifier()
        ),
    )(u_sym_single)
    assert len(unbatched_ts_runner.ts_requests) == 10
    assert (
        (u_sym_batched.job.run_root / out_sym_batched["artifact"]["path"]).read_bytes()
        == (u_sym_single.job.run_root / out_sym_single["artifact"]["path"]).read_bytes()
    )

    fault_runner = HostGitAndTreeSitterRunner(fail_batch_with_path="src/py_3.py", fail_single_path="src/py_3.py")
    u_sym_fault = _make_sym_unit(tmp_path / "sym_fault")
    out_sym_fault = sh_support.handler(
        u_sym_fault,
        executor_factory=lambda u: ContainerExecutor(
            catalog, u.job.run_root, runner=fault_runner, image_verifier=DisabledImageVerifier()
        ),
    )(u_sym_fault)
    assert out_sym_fault["terminal_status"] == "PARTIAL"
    assert out_sym_fault["file_count"] == 9
    fault_doc = sh_support.document(u_sym_fault, out_sym_fault)
    assert fault_doc["statuses"]["src/py_3.py"] == "unavailable:tree_sitter_execution_failed"
    assert sum(1 for st in fault_doc["statuses"].values() if st == "complete") == 9


NO_DATE = "Mon Jan 5 1998"


def _repo_with_raw_dates(repo: Path, dates: list[str]) -> list[str]:
    """One commit per date, oldest first and each by its own author; Git itself refuses to write such dates."""
    repo.mkdir()
    _git_cmd(repo, "init", "-q", "-b", "main")
    ids: list[str] = []
    for number, date in enumerate(dates):
        (repo / "a.py").write_bytes(b"def f(x):\n" + b"".join(b"    x += %d\n" % line for line in range(number + 1)))
        (repo / f"b{number}.py").write_bytes(b"def g():\n    return %d\n" % number)
        _git_cmd(repo, "add", "-A")
        who = f"Dev <dev{number}@example.test> {date}"
        raw = "\n".join([f"tree {_git_cmd(repo, 'write-tree')}", *(f"parent {item}" for item in ids[-1:]),
                         f"author {who}", f"committer {who}", "", f"fix: change {number}", ""])
        ids.append(subprocess.run([GIT, "hash-object", "-t", "commit", "-w", "--stdin", "--literally"], cwd=repo,
                                  input=raw.encode(), capture_output=True, check=True).stdout.decode().strip())
        _git_cmd(repo, "update-ref", "HEAD", ids[-1])
    return ids


def _run_units(unit: Any, units: Any) -> dict[str, Any]:
    """Run the handlers in job order, each with the outputs of those before it."""
    for item in units:
        if item.unit_id not in unit.outputs:
            step, task = item.unit_id.split(".")
            unit.outputs[item.unit_id] = item.handler(replace(
                unit, unit_id=item.unit_id, step_id=step, task_id=task,
                unit_root=unit.unit_root.parent / item.unit_id))
    return unit.outputs


@pytest.mark.skipif(GIT is None, reason="host git is required to read commits with a damaged date")
@pytest.mark.parametrize(("commits", "damaged"), [
    pytest.param(3, {0}, id="root"), pytest.param(3, {1}, id="middle"), pytest.param(3, {2}, id="head"),
    pytest.param(3, {0, 1, 2}, id="all"), pytest.param(1, {0}, id="single")])
def test_commits_without_a_readable_date_never_stop_either_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, commits: int, damaged: set[int]
) -> None:
    repo = tmp_path / "target"
    stamps = [1_700_000_000 + number * 86_400 for number in range(commits)]
    ids = _repo_with_raw_dates(repo, [NO_DATE if number in damaged else f"{stamp} +0000"
                                      for number, stamp in enumerate(stamps)])
    git = resolve_git_source(repo)
    files = [{"path": path.name, **sh_support.eligible(path.read_bytes(), path.name)[path.name],
              "line_count": path.read_bytes().count(b"\n")} for path in sorted(repo.glob("*.py"))]
    manifest = tmp_path / "run/data/indices/manifests/upstream.json"
    write_manifest(manifest, run_id="fixture", target_snapshot="snapshot", target_root=repo.resolve(), indexes=[])
    for module in (sh_job, cc_job):
        monkeypatch.setattr(module, "resolve_context_manifest", lambda _ctx: (manifest, file_sha256(manifest)))

    def executor(unit: Any) -> ContainerExecutor:
        return ContainerExecutor(load_catalog(ROOT), unit.job.run_root, runner=HostGitAndTreeSitterRunner(),
                                 image_verifier=DisabledImageVerifier())

    named = {f"commit_date_unreadable:{ids[number]}" for number in damaged}
    dated = [ids[number] for number in range(commits) if number not in damaged]
    start = sh_support.context(tmp_path, "resolve_sources.bind_snapshot")
    resolved = sh_support.resolved()
    start.outputs["resolve_sources.resolve_history_source"] = {
        **resolved, "identity": sh_job._run_history_identity(repo, start.job.run_root), "git": git.as_dict(),
        "inputs": {**resolved["inputs"], "files": files}}
    history = _run_units(start, sh_job.build_job(executor_factory=executor).units)

    normalized = history["acquire.normalize_changes"]
    assert set(normalized["gaps"]) == named and normalized["terminal_status"] == "PARTIAL"
    assert normalized["change_count"] == len(dated) and normalized["author_count"] == commits
    blamed = history["analyze.blame_age"]
    assert blamed["gaps"] == ([] if dated else ["blame_skipped:no_dated_commit"])
    assert bool(blamed["young_line_share"]) is bool(dated)
    assert named <= {gap_reason_text(gap) for gap in history["publish.publish_handoff"]["gaps"]}

    cc_support.write_resolved_config(start.job.run_root)
    monkeypatch.setattr(cc_job, "_load_catalog", lambda _root: {
        "source_fingerprint": "snapshot", "catalog_handoff_sha256": "catalog",
        "components": [{"component_id": "component", "root": "."}]})
    monkeypatch.setattr(cc_job, "_accepted_handoff", lambda _root, job_id, **_kw: (
        ({}, "history") if job_id == "job_source_history_analysis" else None))
    monkeypatch.setattr(cc_job, "load_accepted_history", lambda _root: {"history_identity": "history"})
    monkeypatch.setattr(cc_job, "_accepted_outputs", lambda _root, _handoff: history)
    unit = cc_support.context(tmp_path, "load.accepted_history", target_root=repo)
    context = _run_units(unit, cc_job.build_job(executor_factory=executor).units)

    loaded = context["load.accepted_history"]
    lifetime = cc_support.document(unit, loaded, "lifetime")
    first = min(number for number in range(commits) if number not in damaged) if dated else None
    assert lifetime["first_commit_time"] == (None if first is None else stamps[first])
    assert named <= set(lifetime["gaps"]) and loaded["terminal_status"] == "PARTIAL"
    assert named <= set(context["publish.publish_handoff"]["gaps"])
    # Every pseudonym names the same person in the change list and in the identities.
    changes = json.loads((start.job.run_root / normalized["artifact"]["path"]).read_text(encoding="utf-8"))["changes"]
    assert {change["change_id"]: lifetime["identities"][change["author"]] for change in changes} == {
        ids[number]: identity_hash(f"dev{number}@example.test") for number in range(commits) if number not in damaged}
