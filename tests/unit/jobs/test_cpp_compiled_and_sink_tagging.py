"""Focused unit tests for Wave-8 Chunk 24:
- job_cpp_compiled_analysis validation_scope digest reuse, os.link staging, and cross-unit compilation dedup.
- job_security_tagging sink_site disposition filtering and unambiguous line-located sink recovery.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import asdict, replace
import errno
import hashlib
import json
import os
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.container_runtime.executor import ExecutionResult
from appsec_review.graph.contract import AUTHORITY, GRAPH_FACT_SCHEMA, admissibility, fact_identity
from appsec_review.jobs.job_cpp_compiled_analysis import build_job as build_cpp_job
from appsec_review.jobs.job_cpp_compiled_analysis import job as cpp_job
from appsec_review.jobs.job_security_tagging import job as tagging_job
from appsec_review.jobs.job_security_tagging.operations import collect_behavior_facts
from appsec_review.jobs.job_security_tagging.producers import Row, collect_graph_facts
from appsec_review.jobs.job_security_tagging.taxonomy import validate_assignment
from appsec_review.retrieval import index as rindex_mod
from appsec_review.retrieval import core as rcore_mod
from appsec_review.retrieval import EntityKind, LogicalIdentity, SourceLocation, write_manifest
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.review.dispositions import SourceDispositions
from appsec_review.storage import atomic as atomic_mod
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage import validation as val_mod
from appsec_review.storage.validation import validation_scope
from tests.unit.job_cpp_compiled_analysis.test_job_pipeline import (
    ROOT,
    _exec_result,
    _make_unit,
)
from tests.unit.job_security_tagging.helpers import (
    CannedIndexes,
    SNAPSHOT as TAG_SNAPSHOT,
    fact as graph_fact,
    scope as tag_scope,
    shard as tag_shard,
    taxonomy as load_tag_taxonomy,
)


class _CountingNativeExecutor:
    """Deterministic fake executor for tool-native-cpp and tool-infer recording per-mode invocations."""

    def __init__(self, run_root: Path) -> None:
        self.run_root = run_root
        self.calls: list[tuple[str, str, tuple[str, ...]]] = []

    def execute(self, request: Any) -> ExecutionResult:
        scratch = Path(request.scratch_root)
        case_id = scratch.parent.parent.name if scratch.name == "infer-run" else scratch.name
        if request.tool_id == "tool-infer":
            db = json.loads((scratch / "compile_commands.json").read_text(encoding="utf-8"))
            files = tuple(str(row["file"]) for row in db)
            self.calls.append((case_id, "infer", files))
            infer_out = scratch / "infer-out"
            (infer_out / "stats").mkdir(parents=True, exist_ok=True)
            target_first = db[0]["file"].removeprefix("/target/") if db else "source/src/camera_api.cpp"
            report = [{
                "bug_type": "NULL_DEREFERENCE",
                "qualifier": "pointer may be null",
                "severity": "ERROR",
                "category": "Logic error",
                "line": 2,
                "column": 5,
                "procedure": "camera_api",
                "file": f"/target/{target_first}",
                "hash": "infer-hash-1",
                "key": "infer-key-1",
                "bug_trace": [{"line_number": 2, "column_number": 5, "description": "deref"}],
            }]
            (infer_out / "report.json").write_text(json.dumps(report), encoding="utf-8")
            (infer_out / "logs").write_text(
                f"Found {len({row['file'] for row in db})} source files to analyze\n",
                encoding="utf-8",
            )
            (infer_out / "stats" / "stats.jsonl").write_text('{"event":"ok"}\n', encoding="utf-8")
            return _exec_result(self.run_root, scratch, "tool-infer", 0)

        mode = str(request.argv[1])
        if mode == "symbols":
            build_dir = scratch / "build"
            bins = sorted(
                p for p in build_dir.rglob("*")
                if p.is_file() and not p.is_symlink() and p.suffix in {".o", ".a", ".so"}
            )
            self.calls.append((case_id, "symbols", tuple(p.relative_to(scratch).as_posix() for p in bins)))
            dest = scratch / "analysis" / "binary"
            dest.mkdir(parents=True, exist_ok=True)
            records = [
                {
                    "path": p.relative_to(scratch).as_posix(),
                    "kind": "object" if p.suffix == ".o" else "library",
                    "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
                    "symbols": ["camera_entry T 10 20", "economy_apply T 30 18"],
                    "metadata": "ELF Header:\n  Type: REL\n",
                    "tools": {
                        "nm": {"exit_code": 0, "timeout": False, "stderr": "", "output_truncated": False},
                        "readelf": {"exit_code": 0, "timeout": False, "stderr": "", "output_truncated": False},
                    },
                }
                for p in bins
            ]
            (dest / "records.json").write_text(json.dumps(records, sort_keys=True), encoding="utf-8")
            return _exec_result(self.run_root, scratch, "tool-native-cpp", 0)

        replay_path = scratch / f"replay-{mode}.json"
        commands_path = replay_path if replay_path.is_file() else (scratch / "normalized-compile-commands.json")
        commands = json.loads(commands_path.read_text(encoding="utf-8"))
        self.calls.append((case_id, mode, tuple(str(row["target_path"]) for row in commands)))
        dest = scratch / "analysis" / mode
        dest.mkdir(parents=True, exist_ok=True)
        receipt: list[dict[str, Any]] = []
        for idx, row in enumerate(commands):
            rel_src = str(row["file"]).removeprefix("/scratch/source/")
            fn_name = Path(rel_src).stem
            if mode == "ir":
                out_file = dest / f"tu-{idx:04d}.ll"
                padding = "; " + ("x" * 256) + "\n"
                ir_body = (
                    padding * 64
                    + f"define dso_local i32 @{fn_name}(i32 %x) !dbg !1 {{\n"
                    + "entry:\n"
                    + "  %r = add nsw i32 %x, 1, !dbg !4\n"
                    + "  ret i32 %r, !dbg !4\n"
                    + "}\n"
                    + f'!1 = distinct !DISubprogram(name: "{fn_name}", linkageName: "{fn_name}", file: !2, line: 1, scopeLine: 1)\n'
                    + f'!2 = !DIFile(filename: "{rel_src}", directory: "/scratch/source")\n'
                    + "!4 = !DILocation(line: 2, column: 3, scope: !1)\n"
                )
                out_file.write_text(ir_body, encoding="utf-8")
            elif mode == "cfg":
                out_file = dest / f"tu-{idx:04d}.cfg.txt"
                out_file.write_text(
                    f"int {fn_name}(int x)\n"
                    " [B2 (ENTRY)]\n   Succs (1): B1\n"
                    " [B1]\n   1: return x + 1;\n   Preds (1): B2\n   Succs (1): B0\n"
                    " [B0 (EXIT)]\n   Preds (1): B1\n",
                    encoding="utf-8",
                )
            else:
                out_file = dest / f"tu-{idx:04d}.json"
                ast_doc = {
                    "kind": "TranslationUnitDecl",
                    "inner": [{
                        "id": f"0x10{idx}",
                        "kind": "FunctionDecl",
                        "name": fn_name,
                        "mangledName": fn_name,
                        "loc": {"file": str(row["file"]), "line": 1, "col": 5, "tokLen": len(fn_name)},
                        "range": {
                            "begin": {"file": str(row["file"]), "line": 1, "col": 1, "tokLen": 3},
                            "end": {"file": str(row["file"]), "line": 3, "col": 1, "tokLen": 1},
                        },
                        "inner": [{
                            "id": f"0x20{idx}",
                            "kind": "ParmVarDecl",
                            "name": "x",
                            "loc": {"file": str(row["file"]), "line": 1, "col": 6 + len(fn_name), "tokLen": 1},
                        }],
                    }],
                }
                out_file.write_text(json.dumps(ast_doc), encoding="utf-8")
            receipt.append({
                "index": idx,
                "source": row["file"],
                "exit_code": 0,
                "output": out_file.relative_to(scratch).as_posix(),
                "output_truncated": False,
                "stderr": "",
            })
        (dest / "receipt.json").write_text(json.dumps(receipt), encoding="utf-8")
        return _exec_result(self.run_root, scratch, "tool-native-cpp", 0)


def _stage_cpp_receipt(
    run_root: Path,
    target_root: Path,
    build_unit_id: str,
    root_rel: str,
    source_files: dict[str, str],
    compile_sources: list[str],
    *,
    build_system: str = "cmake",
    obj_bytes: bytes = b"ELF-OBJ-CAMERA-API-PAYLOAD",
) -> dict[str, Any]:
    src_dir = target_root / root_rel if root_rel != "." else target_root
    src_dir.mkdir(parents=True, exist_ok=True)
    for rel, body in source_files.items():
        fp = src_dir / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(body, encoding="utf-8")

    ws = run_root / "data" / "language_build" / "workspaces" / build_unit_id
    (ws / "build").mkdir(parents=True, exist_ok=True)
    obj_names: list[str] = []
    entries: list[dict[str, Any]] = []
    ws_src_prefix = f"/workspace/{root_rel}".rstrip("/") if root_rel != "." else "/workspace"
    for src_rel in compile_sources:
        stem = Path(src_rel).stem
        obj_rel = f"build/{stem}.o"
        (ws / obj_rel).write_bytes(obj_bytes + stem.encode("utf-8"))
        obj_names.append(obj_rel)
        entries.append({
            "directory": ws_src_prefix,
            "file": f"{ws_src_prefix}/{src_rel}",
            "arguments": [
                "clang++",
                "-DNDEBUG",
                "-std=c++17",
                f"-I{ws_src_prefix}/include",
                "-c",
                f"{ws_src_prefix}/{src_rel}",
                "-o",
                f"/workspace/{obj_rel}",
            ],
            "output": f"/workspace/{obj_rel}",
        })
    lib_path = ws / "build" / "libcamera_economy.a"
    lib_path.write_bytes(obj_bytes + b"-ARCHIVE")
    link_path = ws / "build" / f".appsec-review-link-{build_unit_id}.json"
    link_path.write_text(
        json.dumps([{
            "output_path": "build/libcamera_economy.a",
            "input_paths": obj_names,
            "receipt": "link-0",
            "command_sha256": "d" * 64,
        }]),
        encoding="utf-8",
    )
    ws_files = {p.relative_to(ws).as_posix(): file_sha256(p) for p in ws.rglob("*") if p.is_file()}
    ws_manifest = run_root / "data" / "language_build" / f"ws-manifest-{build_unit_id}.json"
    atomic_json(ws_manifest, {"schema": "appsec-review/build-workspace-manifest/1", "files": ws_files})

    native_db = run_root / "data" / "language_build" / f"native-db-{build_unit_id}.json"
    atomic_json(native_db, {"schema": "appsec-review/native-component-compile-database/2", "entries": entries})

    return {
        "schema": "appsec-review/language-build-receipt/1",
        "build_unit_id": build_unit_id,
        "family": "native",
        "build_system": build_system,
        "root": root_rel,
        "terminal_status": "SUCCEEDED",
        "fingerprint": hashlib.sha256(build_unit_id.encode("utf-8")).hexdigest(),
        "workspace": ws.relative_to(run_root).as_posix(),
        "workspace_manifest": {
            "path": ws_manifest.relative_to(run_root).as_posix(),
            "sha256": file_sha256(ws_manifest),
        },
        "native_compile_database": {
            "path": native_db.relative_to(run_root).as_posix(),
            "sha256": file_sha256(native_db),
            "entry_count": len(entries),
        },
        "recipe": {"build_dir": "build"},
        "link_database": {
            **cpp_job._artifact(run_root, link_path),
            "relationship_count": 1,
        },
        "image": {"image_id": "sha256:" + "a" * 64},
        "artifacts": [
            {
                "path": lib_path.relative_to(run_root).as_posix(),
                "sha256": file_sha256(lib_path),
            }
        ],
        "gaps": [],
    }


def _run_cpp_unit(handlers: dict[str, Any], base_unit: Any, unit_id: str) -> dict[str, Any]:
    u = SimpleNamespace(
        job=base_unit.job,
        unit_id=unit_id,
        unit_root=base_unit.job.run_root / "units" / unit_id.replace(".", "-"),
        output=lambda dep: base_unit._store[dep],
    )
    u.unit_root.mkdir(parents=True, exist_ok=True)
    res = handlers[unit_id](u)
    base_unit._store[unit_id] = res
    return res


def test_cpp_compiled_validation_scope_hashes_once_links_evidence_and_detects_tamper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.unit.job_cpp_compiled_analysis.test_job_pipeline import _write_language_build_handoff

    base = _make_unit(tmp_path)
    run_root = base.job.run_root
    target_root = base.job.target_root
    sources = {
        "include/api.hpp": "int camera_api(int x);\nint economy_policy(int x);\n",
        "src/camera_api.cpp": "int camera_api(int x) {\n  return x + 1;\n}\n",
        "src/economy_policy.cpp": "int economy_policy(int x) {\n  return x + 2;\n}\n",
    }
    receipt = _stage_cpp_receipt(
        run_root,
        target_root,
        "build-unit-camera",
        "app",
        sources,
        ["src/camera_api.cpp", "src/economy_policy.cpp"],
    )
    _write_language_build_handoff(run_root, base.job.source_fingerprint, [receipt])

    upstream_manifest = run_root / "data" / "upstream-index-manifest.json"
    write_manifest(
        upstream_manifest,
        run_id=base.job.run_id,
        target_snapshot=base.job.source_fingerprint,
        target_root=target_root,
        indexes=[],
    )
    base.job.input_manifest_path = upstream_manifest
    base.job.input_manifest_sha256 = file_sha256(upstream_manifest)

    hash_calls: list[Path] = []
    real_sha = atomic_mod.file_sha256

    def counting_sha(candidate: Path) -> str:
        hash_calls.append(Path(candidate).resolve())
        return real_sha(candidate)

    for mod in (atomic_mod, val_mod, rindex_mod, rcore_mod, cpp_job):
        if hasattr(mod, "file_sha256"):
            monkeypatch.setattr(mod, "file_sha256", counting_sha)

    executor = _CountingNativeExecutor(run_root)
    job_def = build_cpp_job(executor_factory=lambda _u: executor)
    handlers = {u.unit_id: u.handler for u in job_def.units}

    with validation_scope(run_root):
        for uid in (
            "plan.accepted_cpp_plan",
            "prepare.projects",
            "catalog.projects",
            "compiled.projects",
            "ir.projects",
            "ast.projects",
            "infer.projects",
            "binary.projects",
            "acceptance.publish_handoff",
        ):
            _run_cpp_unit(handlers, base, uid)

    pub = base._store["acceptance.publish_handoff"]
    assert pub["terminal_status"] == "SUCCEEDED"

    counts = Counter(hash_calls)
    manifest_file = (run_root / pub["index_manifest"]["path"]).resolve()
    summary_file = (run_root / pub["artifact"]["path"]).resolve()
    assert counts[manifest_file] == 1
    assert counts[summary_file] == 0

    for branch_name in cpp_job.BRANCHES:
        proj_out = base._store[f"{branch_name}.projects"]["projects"]["build-unit-camera"]
        sqlite_path = (run_root / proj_out["artifact"]["path"]).resolve()
        # IndexBuilder returns sha256 on creation and _remember_file_digest avoids re-hashing the SQLite shard!
        assert counts[sqlite_path] == 0

    # Verify zero-copy os.link staging between analysis/{ir,ast} and evidence/{ir,ast}
    case_root = cpp_job._case_root(base, "build-unit-camera")
    ir_src = case_root / "analysis" / "ir" / "tu-0000.ll"
    ir_ev = next((case_root / "evidence" / "ir").glob("*-tu-0000.ll"))
    assert ir_src.stat().st_ino == ir_ev.stat().st_ino
    assert ir_ev.stat().st_nlink >= 2

    # Verify EXDEV copy fallback in _link_or_copy_file
    fallback_dst = tmp_path / "fallback-copy.ll"
    monkeypatch.setattr(os, "link", lambda *_a, **_kw: (_ for _ in ()).throw(OSError(errno.EXDEV, "cross-device")))
    assert cpp_job._link_or_copy_file(ir_src, fallback_dst) is False
    assert fallback_dst.read_bytes() == ir_src.read_bytes()

    # Verify repeated verification inside validation_scope calls file_sha256 once, and tamper fails closed!
    ir_sqlite = (
        run_root / base._store["ir.projects"]["projects"]["build-unit-camera"]["artifact"]["path"]
    ).resolve()
    ir_sqlite_sha = base._store["ir.projects"]["projects"]["build-unit-camera"]["artifact"]["sha256"]
    with validation_scope(run_root):
        hash_calls.clear()
        assert cpp_job._verified_file_digest(run_root, ir_sqlite, ir_sqlite_sha) == ir_sqlite_sha
        assert len(hash_calls) == 1
        # Repeated verification + observed_digest + manifest verification do 0 extra hashes on ir_sqlite!
        assert cpp_job._verified_file_digest(run_root, ir_sqlite, ir_sqlite_sha) == ir_sqlite_sha
        assert cpp_job._observed_file_digest(run_root, ir_sqlite) == ir_sqlite_sha
        assert hash_calls.count(ir_sqlite) == 1

        # Tamper with sealed 0o444 SQLite shard in place (preserving size and mtime) -> fail closed!
        orig_st = ir_sqlite.stat()
        os.chmod(ir_sqlite, 0o644)
        with ir_sqlite.open("r+b") as fh:
            fh.seek(64)
            byte0 = fh.read(1)
            fh.seek(64)
            fh.write(bytes([byte0[0] ^ 0xFF]))
        os.utime(ir_sqlite, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))

        with pytest.raises(ValueError, match="integrity mismatch"):
            cpp_job._verified_file_digest(run_root, ir_sqlite, ir_sqlite_sha)
        with pytest.raises(ValueError, match="integrity mismatch"):
            load_verified_manifest(run_root, manifest_file, pub["index_manifest"]["sha256"])


def test_cpp_compiled_deduplicates_identical_compilations_across_duplicate_build_units(
    tmp_path: Path,
) -> None:
    from tests.unit.job_cpp_compiled_analysis.test_job_pipeline import _write_language_build_handoff

    base = _make_unit(tmp_path)
    run_root = base.job.run_root
    target_root = base.job.target_root
    sources = {
        "include/api.hpp": "int camera_api(int x);\nint economy_policy(int x);\nint extra_route(int x);\n",
        "src/camera_api.cpp": "int camera_api(int x) {\n  return x + 10;\n}\n",
        "src/economy_policy.cpp": "int economy_policy(int x) {\n  return x + 20;\n}\n",
        "src/extra_route.cpp": "int extra_route(int x) {\n  return x + 30;\n}\n",
    }
    # Unit A and Unit B compile the exact same camera_api + economy_policy TUs (mirroring 2026-12-15-0001).
    # Unit C compiles those 2 shared TUs plus 1 additional unique TU (extra_route.cpp).
    receipt_a = _stage_cpp_receipt(
        run_root,
        target_root,
        "build-unit-b9c931",
        "app",
        sources,
        ["src/camera_api.cpp", "src/economy_policy.cpp"],
        build_system="cmake",
    )
    receipt_b = _stage_cpp_receipt(
        run_root,
        target_root,
        "build-unit-2ece1c",
        "app",
        sources,
        ["src/camera_api.cpp", "src/economy_policy.cpp"],
        build_system="make",
    )
    receipt_c = _stage_cpp_receipt(
        run_root,
        target_root,
        "build-unit-partial",
        "app",
        sources,
        ["src/camera_api.cpp", "src/economy_policy.cpp", "src/extra_route.cpp"],
        build_system="meson",
    )
    _write_language_build_handoff(
        run_root, base.job.source_fingerprint, [receipt_a, receipt_b, receipt_c]
    )

    executor = _CountingNativeExecutor(run_root)
    job_def = build_cpp_job(executor_factory=lambda _u: executor)
    handlers = {u.unit_id: u.handler for u in job_def.units}

    for uid in ("plan.accepted_cpp_plan", "prepare.projects", "catalog.projects"):
        _run_cpp_unit(handlers, base, uid)

    ir_res = _run_cpp_unit(handlers, base, "ir.projects")
    ast_res = _run_cpp_unit(handlers, base, "ast.projects")
    infer_res = _run_cpp_unit(handlers, base, "infer.projects")
    bin_res = _run_cpp_unit(handlers, base, "binary.projects")

    # Duplicate Unit B ("build-unit-2ece1c") must execute 0 containers across ir, cfg, ast, infer, and symbols!
    unit_b_calls = [c for c in executor.calls if c[0] == "build-unit-2ece1c"]
    assert unit_b_calls == []

    # Partial Unit C ("build-unit-partial") must execute ONLY the 1 uncached TU ("app/src/extra_route.cpp") for ir/cfg/ast!
    unit_c_ir = [c for c in executor.calls if c[0] == "build-unit-partial" and c[1] == "ir"]
    unit_c_ast = [c for c in executor.calls if c[0] == "build-unit-partial" and c[1] == "ast"]
    assert unit_c_ir == [("build-unit-partial", "ir", ("app/src/extra_route.cpp",))]
    assert unit_c_ast == [("build-unit-partial", "ast", ("app/src/extra_route.cpp",))]

    # All three build units produce complete, valid shards with matching entity counts on A and B.
    assert ir_res["projects"]["build-unit-b9c931"]["terminal_status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}
    assert ir_res["projects"]["build-unit-2ece1c"]["terminal_status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}
    assert ast_res["projects"]["build-unit-b9c931"]["entity_count"] == ast_res["projects"]["build-unit-2ece1c"]["entity_count"] > 0
    assert ast_res["projects"]["build-unit-partial"]["entity_count"] > ast_res["projects"]["build-unit-b9c931"]["entity_count"]
    assert infer_res["projects"]["build-unit-b9c931"]["observation_count"] == infer_res["projects"]["build-unit-2ece1c"]["observation_count"] == 1
    assert bin_res["projects"]["build-unit-b9c931"]["symbol_count"] == bin_res["projects"]["build-unit-2ece1c"]["symbol_count"] > 0

    # Tamper safety on dedup cache: corrupting a cached output file forces re-execution instead of reusing bad bytes.
    with cpp_job.compilation_dedup_scope(run_root) as dedup_state:
        cataloged_a = base._store["catalog.projects"]["projects"]["build-unit-b9c931"]
        cataloged_b = base._store["catalog.projects"]["projects"]["build-unit-2ece1c"]
        # Clear checkpoints so replay runs through dedup scope
        for cid in ("build-unit-b9c931", "build-unit-2ece1c"):
            shutil.rmtree(cpp_job._case_root(base, cid) / "checkpoints", ignore_errors=True)
        factory = lambda _u: executor
        executor.calls.clear()
        cpp_job._run_replay_with_dedup(
            base, "build-unit-b9c931", cataloged_a, cataloged_a["compile_commands"], "ir",
            factory, write_subset_file=False,
        )
        assert len(executor.calls) == 1
        assert len(dedup_state.replays) == 2
        # Tamper with Unit A's cached tu-0000.ll
        cached_ll = cpp_job._case_root(base, "build-unit-b9c931") / "analysis" / "ir" / "tu-0000.ll"
        cached_ll.write_text("; tampered ir bytes\n", encoding="utf-8")
        cpp_job._run_replay_with_dedup(
            base, "build-unit-2ece1c", cataloged_b, cataloged_b["compile_commands"], "ir",
            factory, write_subset_file=False,
        )
        # Only the 1 tampered TU had to be re-executed; the 1 intact TU was still safely reused!
        assert executor.calls[-1] == ("build-unit-2ece1c", "ir", ("app/src/camera_api.cpp",))


def _analyzer_diagnostic_sink(
    klass: str,
    *,
    path: str,
    data: bytes,
    line: int = 1,
    col: int = 5,
    offset: int = 4,
    snapshot: str = TAG_SNAPSHOT,
    scope_id: str = "codeql-unit-0ede7d0c2ad7f76f426e7091",
) -> Row:
    """Construct the exact clang-static analyzer-diagnostic-point sink_site shape from run 2026-12-15-0001."""
    location = SourceLocation(
        snapshot,
        path,
        hashlib.sha256(data).hexdigest(),
        offset,
        offset,
        line,
        line,
        col,
        col,
        {"producer": "clang-static", "line": line, "column": col},
        "analyzer-diagnostic-point",
        0.5,
        True,
    )
    native = {
        "scope_id": scope_id,
        "path": path,
        "start_byte": offset,
        "end_byte": offset,
        "sink_class": klass,
        "argument_index": -1,
    }
    payload = {
        "schema": GRAPH_FACT_SCHEMA,
        "family": "sink_site",
        "authority": AUTHORITY,
        "producer": {
            "name": "clang-static",
            "tool_version": "18.1.3",
            "export_pack_sha256": None,
            "catalog_version": None,
            "rule_version": "graph-analyzer-sinks/1",
        },
        "scope": {
            "scope_id": scope_id,
            "language": "cpp",
            "build_unit_id": "build-unit-b9c931fa551e02bd12b2",
            "component_id": None,
        },
        "exact": False,
        "coverage_status": "partial",
        "gaps": [
            "analyzer_only: no CodeQL sink_site of this class covers this diagnostic line; this is missing CodeQL coverage, not a CodeQL negative",
            "location is the diagnostic point, not the sink expression; the enclosing function and the argument are not identified",
        ],
        "cross_check": {
            "rule": "graph-cross-check/1",
            "state": "partial",
            "producers": [{"name": "clang-static", "method": "analyzer-diagnostic-point", "state": "agree"}],
        },
        "upstream": [{"index": "observations", "shard_id": "clang-static", "sha256": "b" * 64}],
        "result": {
            "sink_class": klass,
            "argument_index": -1,
            "catalog_rule": "cert-err34-c" if klass == "integer_conversion" else "security.insecureAPI.strcpy",
            "model": "graph-analyzer-sinks/1",
            "enclosing_function": {"symbol": None, "display": None},
        },
    }
    payload["admissibility"] = admissibility(payload)
    ident = fact_identity("sink_site", snapshot, native).value
    return Row(ident, "sink_site", ident, f"{klass} diagnostic", payload, asdict(location))


def test_security_tagging_skips_non_first_party_diagnostic_points_and_preserves_first_party_gap() -> None:
    vocabulary, rules, _ = load_tag_taxonomy()
    dispositions = SourceDispositions(
        vendored=("**/third_party/**",),
        test=("*_test.*", "**/tests/**"),
    )
    sc = replace(tag_scope(), dispositions=dispositions)

    lz4_bytes = b"int LZ4_compress(char *dst, const char *src) { memcpy(dst, src, 4); return 0; }\n"
    test_bytes = b"int main() { return atoi(\"42\"); }\n"
    store_bytes = b"void write_buf(char *dst, const char *src) { memcpy(dst, src, 8); }\n"
    util_bytes = b"void copy_tag(char *dst, const char *src) { strcpy(dst, src); }\n"

    shard_id = "graph-codeql-unit-0ede7d0c2ad7f76f426e7091-sink_site"
    shard_meta = tag_shard(shard_id=shard_id)
    shard_meta["producer"]["scope_id"] = "codeql-unit-0ede7d0c2ad7f76f426e7091"

    vendored_mem = _analyzer_diagnostic_sink("memory_write", path="third_party/lz4/lib/lz4.c", data=lz4_bytes)
    vendored_int = _analyzer_diagnostic_sink("integer_conversion", path="third_party/cjson/cJSON.c", data=lz4_bytes, offset=8)
    test_int = _analyzer_diagnostic_sink("integer_conversion", path="app/src/media_test.cpp", data=test_bytes)
    fp_exact = graph_fact(
        "memory_write",
        family="sink_site",
        language="cpp",
        path="src/store.cpp",
        data=store_bytes,
        scope_id="codeql-unit-0ede7d0c2ad7f76f426e7091",
        start=45,
        end=64,
    )
    fp_diag = _analyzer_diagnostic_sink("memory_write", path="src/util.c", data=util_bytes, offset=44)

    indexes = CannedIndexes(
        groups=[(shard_meta, [vendored_mem, vendored_int, test_int, fp_exact, fp_diag])],
        data={
            "src/store.cpp": store_bytes,
            "src/util.c": util_bytes,
        },
    )
    records, gaps = collect_graph_facts(indexes, sc, vocabulary, rules, 100)
    assert [r["tag"] for r in records] == ["func:exec:unmanaged-memory"]
    assert records[0]["subject"]["path"] == "src/store.cpp"
    # Vendored and test diagnostic points are excluded by disposition; only the 1 first-party diagnostic point is counted!
    assert gaps == [
        f"graph-capability:inexact_location: {shard_id}: 1 sink_site fact(s) carry an inexact source "
        "location (analyzer-diagnostic-point); the sites are not tagged"
    ]
    assert set(indexes.source_reads[0]) >= {"path"} and len(indexes.source_reads) == 1

    # Behavior collector likewise skips non-first-party inexactCodeQL sites without emitting invalid_site noise.
    vendored_codeql_inexact = replace(
        graph_fact(
            "allocation_size",
            family="sink_site",
            language="cpp",
            path="third_party/lz4/lib/lz4.c",
            data=lz4_bytes,
            scope_id="codeql-unit-0ede7d0c2ad7f76f426e7091",
        ),
        location={
            **asdict(
                SourceLocation(
                    TAG_SNAPSHOT, "third_party/lz4/lib/lz4.c", hashlib.sha256(lz4_bytes).hexdigest(),
                    0, 0, 1, 1, 1, 1, {}, "codeql-line-only", 0.5, True,
                )
            )
        },
    )
    beh_records, beh_gaps = collect_behavior_facts(
        CannedIndexes(groups=[(shard_meta, [vendored_codeql_inexact])], data={"third_party/lz4/lib/lz4.c": lz4_bytes}),
        sc,
        vocabulary,
        rules,
        100,
    )
    assert beh_records == [] and beh_gaps == []

    # Foreign-snapshot and traversal paths inside vendored-looking paths still fail closed as malformed_fact!
    foreign_vendored = _analyzer_diagnostic_sink(
        "memory_write", path="third_party/lz4/lib/lz4.c", data=lz4_bytes, snapshot="foreign-snapshot"
    )
    bad_records, bad_gaps = collect_graph_facts(
        CannedIndexes(groups=[(shard_meta, [foreign_vendored])], data={}), sc, vocabulary, rules, 100
    )
    assert bad_records == []
    assert len(bad_gaps) == 1 and "malformed_fact" in bad_gaps[0] and "belongs to another snapshot" in bad_gaps[0]


def test_security_tagging_recovers_unambiguous_line_located_sinks_and_rejects_ambiguous_or_unlocated() -> None:
    vocabulary, rules, _ = load_tag_taxonomy()
    sc = tag_scope()
    source_data = "# header\ndb.execute(user_query)\n\n".encode("utf-8")
    source_sha = hashlib.sha256(source_data).hexdigest()

    # 1. Unambiguous SARIF/CodeQL line-located sink_site without UTF-8 byte offsets (start_byte=None, end_byte=None).
    line_native = {
        "scope_id": "scope",
        "path": "src/app.py",
        "start_line": 2,
        "end_line": 2,
        "sink_class": "sql_query",
        "argument_index": 0,
    }
    base_row = graph_fact("sql_query", family="sink_site", language="python", path="src/app.py", data=source_data)
    line_ident = LogicalIdentity.derive(EntityKind.SINK_SITE, TAG_SNAPSHOT, line_native).value
    unambiguous_line_row = Row(
        line_ident,
        "sink_site",
        line_ident,
        "sql_query",
        base_row.payload,
        {
            "schema": "appsec-review/source-location/1",
            "target_snapshot": TAG_SNAPSHOT,
            "path": "src/app.py",
            "file_sha256": source_sha,
            "start_byte": None,
            "end_byte": None,
            "start_line": 2,
            "end_line": 2,
            "start_column": None,
            "end_column": None,
            "producer_location": {"producer": "codeql-export", "export_path": "src/app.py", "start_line": 2, "end_line": 2},
            "mapping_method": "codeql-sarif-line",
            "confidence": 0.9,
            "ambiguous": False,
        },
    )

    records, gaps = collect_graph_facts(
        CannedIndexes([unambiguous_line_row], data={"src/app.py": source_data}),
        sc,
        vocabulary,
        rules,
        100,
    )
    assert gaps == []
    assert len(records) == 1
    rec = records[0]
    assert (rec["tag"], rec["basis"], rec["flow_role"]) == ("func:data:sql-query", "invoked", "sink")
    validate_assignment(vocabulary, rec)
    subj_loc = tagging_job._subject_location(rec)
    assert subj_loc is not None
    assert source_data[subj_loc.start_byte : subj_loc.end_byte] == b"db.execute(user_query)"

    # 2. Genuinely ambiguous, empty-line, or unlocated sink_site facts remain strictly rejected!
    ambig_low_native = {**line_native, "start_line": 1, "end_line": 1}
    ambig_low_id = LogicalIdentity.derive(EntityKind.SINK_SITE, TAG_SNAPSHOT, ambig_low_native).value
    ambig_low_conf = Row(
        ambig_low_id,
        "sink_site",
        ambig_low_id,
        "sql_query",
        base_row.payload,
        {**unambiguous_line_row.location, "start_line": 1, "end_line": 1, "ambiguous": True, "confidence": 0.5},
    )
    ambig_exact_conf = replace(
        unambiguous_line_row,
        location={**unambiguous_line_row.location, "ambiguous": True, "confidence": 1.0},
    )
    empty_line_native = {**line_native, "start_line": 3, "end_line": 3}
    empty_line_id = LogicalIdentity.derive(EntityKind.SINK_SITE, TAG_SNAPSHOT, empty_line_native).value
    empty_line_row = Row(
        empty_line_id,
        "sink_site",
        empty_line_id,
        "sql_query",
        base_row.payload,
        {**unambiguous_line_row.location, "start_line": 3, "end_line": 3},
    )
    unlocated_row = replace(base_row, location=None)

    rej_records, rej_gaps = collect_graph_facts(
        CannedIndexes(
            [ambig_low_conf, ambig_exact_conf, empty_line_row, unlocated_row],
            data={"src/app.py": source_data},
        ),
        sc,
        vocabulary,
        rules,
        100,
    )
    assert rej_records == []
    assert any("inexact_location: scope: 2 sink_site fact(s)" in g for g in rej_gaps)
    assert sum("malformed_fact" in g for g in rej_gaps) == 2
