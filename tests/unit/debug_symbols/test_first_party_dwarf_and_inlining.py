"""Focused unit tests for first-party DWARF slimming, deduplication, name-based retrieval, and layout inlining."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
import tracemalloc
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest

from appsec_review.config import JobConfig, StepConfig, TaskConfig
from appsec_review.config.compiler_target import CompilerTarget
from appsec_review.config.debug_symbols import parse_debug_symbol_settings
from appsec_review.debug_symbols._reader_dwarf import parse_dwarf
from appsec_review.debug_symbols.contract import Extraction, INDEX_NAME, RecordKind
from appsec_review.debug_symbols.filtering import is_system_or_builtin_path
from appsec_review.debug_symbols.inlining import (
    MAX_COMPILED_DEBUG_BYTES,
    MAX_COMPILED_DEBUG_RECORDS,
    build_compiled_debug_layouts,
)
from appsec_review.jobs.job_artifact_indexing.job import canonical_target_artifact_identity
from appsec_review.jobs.job_debug_symbol_indexing import job as job_module
from appsec_review.jobs.job_debug_symbol_indexing.job import (
    _TOPOLOGY,
    _effective_extraction_workers,
    build_job,
)
from appsec_review.debug_symbols import inlining
from appsec_review.jobs.job_independent_review_club.manager import (
    build_inline_binary_dissection_context,
)
from appsec_review.observability import EventLog
from appsec_review.retrieval import (
    INDEX_SCHEMA,
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RetrievalCore,
    SourceLocation,
    write_manifest,
)
from appsec_review.retrieval.debug_symbols import row_in_scope
from appsec_review.review import packages
from appsec_review.review.cell_retrieval import bind_cell_core
from appsec_review.review.package_view import (
    ViewLimits,
    audit_scanner_blind_leakage,
    build_view,
)
from appsec_review.runtime import JobContext, UnitContext
from appsec_review.storage import file_sha256
from appsec_review.storage.shared import put_bytes

SNAPSHOT = "a" * 64
RUN_ID = "2026-12-17-0001"
ATTEMPT = "attempt_0001"
ELF_BASE = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56

ENDPOINT_H = (
    b"#pragma once\n"
    b"#include <stdint.h>\n"
    b"struct EndpointRecord {\n"
    b"  char *uri_buf;\n"
    b"  char host[64];\n"
    b"  uint16_t port;\n"
    b"};\n"
    b"namespace camera {\n"
    b"struct ParsedSaveSlot {\n"
    b"  char slot_name[32];\n"
    b"  uint32_t flags;\n"
    b"};\n"
    b"}\n"
)

ENDPOINT_CPP = (
    b'#include "endpoint.h"\n'
    b"static inline int sanitize_slot(camera::ParsedSaveSlot *s) { return s != nullptr; }\n"
    b"int update_endpoint_uri(EndpointRecord *rec, camera::ParsedSaveSlot *slot) {\n"
    b"  return sanitize_slot(slot) ? rec->port : 0;\n"
    b"}\n"
)


def _sample_dwarf_text(*, comp_dir: str = "/workspace/build", base_pc: int = 0x401000) -> str:
    fn_lo = f"0x{base_pc:016x}"
    fn_mid = f"0x{base_pc + 0x10:016x}"
    fn_hi = f"0x{base_pc + 0x30:016x}"
    stl_lo = f"0x{base_pc + 0x40:016x}"
    stl_hi = f"0x{base_pc + 0x50:016x}"
    tp_lo = f"0x{base_pc + 0x60:016x}"
    tp_hi = f"0x{base_pc + 0x70:016x}"
    return f"""file format elf64-x86-64

.debug_info contents:
0x00000000: Compile Unit: length = 0x00000200, format = DWARF32, version = 0x0005, unit_type = DW_UT_compile, abbr_offset = 0x0000, addr_size = 0x08

0x0000000c: DW_TAG_compile_unit
              DW_AT_producer ("Ubuntu clang version 18.1.3")
              DW_AT_language (DW_LANG_C_plus_plus_17)
              DW_AT_name ("../src/endpoint.cpp")
              DW_AT_stmt_list (0x00000000)
              DW_AT_comp_dir ("{comp_dir}")
              DW_AT_low_pc ({fn_lo})
              DW_AT_high_pc ({tp_hi})

0x00000020:   DW_TAG_base_type
                DW_AT_name ("char")
                DW_AT_byte_size (0x01)

0x00000024:   DW_TAG_base_type
                DW_AT_name ("uint16_t")
                DW_AT_byte_size (0x02)

0x00000028:   DW_TAG_base_type
                DW_AT_name ("uint32_t")
                DW_AT_byte_size (0x04)

0x0000002c:   DW_TAG_base_type
                DW_AT_name ("int")
                DW_AT_byte_size (0x04)

0x00000030:   DW_TAG_pointer_type
                DW_AT_type (0x00000020 "char")
                DW_AT_byte_size (0x08)

0x00000036:   DW_TAG_array_type
                DW_AT_type (0x00000020 "char")
                DW_AT_byte_size (0x40)
0x0000003c:     DW_TAG_subrange_type
                  DW_AT_lower_bound (0)
                  DW_AT_count (64)
0x00000040:     NULL

0x00000042:   DW_TAG_array_type
                DW_AT_type (0x00000020 "char")
                DW_AT_byte_size (0x20)
0x00000048:     DW_TAG_subrange_type
                  DW_AT_lower_bound (0)
                  DW_AT_count (32)
0x0000004c:     NULL

0x00000050:   DW_TAG_structure_type
                DW_AT_name ("EndpointRecord")
                DW_AT_byte_size (0x58)
                DW_AT_decl_file ("../include/endpoint.h")
                DW_AT_decl_line (3)
0x00000058:     DW_TAG_member
                  DW_AT_name ("uri_buf")
                  DW_AT_type (0x00000030 "char *")
                  DW_AT_data_member_location (0x00)
0x00000060:     DW_TAG_member
                  DW_AT_name ("host")
                  DW_AT_type (0x00000036 "char[64]")
                  DW_AT_data_member_location (0x08)
0x00000068:     DW_TAG_member
                  DW_AT_name ("port")
                  DW_AT_type (0x00000024 "uint16_t")
                  DW_AT_data_member_location (0x48)
0x00000070:     NULL

0x00000072:   DW_TAG_pointer_type
                DW_AT_type (0x00000050 "EndpointRecord")
                DW_AT_byte_size (0x08)

0x00000078:   DW_TAG_namespace
                DW_AT_name ("camera")
0x0000007c:     DW_TAG_structure_type
                  DW_AT_name ("ParsedSaveSlot")
                  DW_AT_byte_size (0x24)
                  DW_AT_decl_file ("../include/endpoint.h")
                  DW_AT_decl_line (9)
0x00000084:       DW_TAG_member
                    DW_AT_name ("slot_name")
                    DW_AT_type (0x00000042 "char[32]")
                    DW_AT_data_member_location (0x00)
0x0000008c:       DW_TAG_member
                    DW_AT_name ("flags")
                    DW_AT_type (0x00000028 "uint32_t")
                    DW_AT_data_member_location (0x20)
0x00000094:       NULL
0x00000095:     NULL

0x00000098:   DW_TAG_pointer_type
                DW_AT_type (0x0000007c "ParsedSaveSlot")
                DW_AT_byte_size (0x08)

0x000000a0:   DW_TAG_subprogram
                DW_AT_name ("sanitize_slot")
                DW_AT_decl_file ("../src/endpoint.cpp")
                DW_AT_decl_line (2)
                DW_AT_inline (DW_INL_inlined)
                DW_AT_type (0x0000002c "int")

0x000000a8:   DW_TAG_subprogram
                DW_AT_name ("basic_string_size")
                DW_AT_linkage_name ("_ZNKSt7__cxx1112basic_stringIcE4sizeEv")
                DW_AT_decl_file ("/usr/include/c++/13/bits/basic_string.h")
                DW_AT_decl_line (1050)
                DW_AT_low_pc ({stl_lo})
                DW_AT_high_pc ({stl_hi})
                DW_AT_type (0x0000002c "int")

0x000000b4:   DW_TAG_namespace
                DW_AT_name ("std")
0x000000b8:     DW_TAG_class_type
                  DW_AT_name ("allocator<char>")
                  DW_AT_byte_size (0x01)
0x000000be:       DW_TAG_member
                    DW_AT_name ("_M_unused")
                    DW_AT_type (0x00000020 "char")
                    DW_AT_data_member_location (0x00)
0x000000c4:       NULL
0x000000c5:     NULL

0x000000c8:   DW_TAG_structure_type
                DW_AT_name ("httplib_detail_buf")
                DW_AT_byte_size (0x100)
                DW_AT_decl_file ("../third_party/httplib.h")
                DW_AT_decl_line (400)
0x000000d0:     DW_TAG_member
                  DW_AT_name ("raw")
                  DW_AT_type (0x00000036 "char[64]")
                  DW_AT_data_member_location (0x00)
0x000000d8:     NULL

0x000000dc:   DW_TAG_subprogram
                DW_AT_name ("httplib_parse")
                DW_AT_decl_file ("../third_party/httplib.h")
                DW_AT_decl_line (410)
                DW_AT_low_pc ({tp_lo})
                DW_AT_high_pc ({tp_hi})
                DW_AT_type (0x0000002c "int")

0x000000e8:   DW_TAG_subprogram
                DW_AT_low_pc ({fn_lo})
                DW_AT_high_pc ({fn_hi})
                DW_AT_name ("update_endpoint_uri")
                DW_AT_decl_file ("../src/endpoint.cpp")
                DW_AT_decl_line (3)
                DW_AT_type (0x0000002c "int")
0x000000f4:     DW_TAG_formal_parameter
                  DW_AT_name ("rec")
                  DW_AT_type (0x00000072 "EndpointRecord *")
0x000000fa:     DW_TAG_formal_parameter
                  DW_AT_name ("slot")
                  DW_AT_type (0x00000098 "ParsedSaveSlot *")
0x00000100:     DW_TAG_inlined_subroutine
                  DW_AT_abstract_origin (0x000000a0 "sanitize_slot")
                  DW_AT_low_pc ({fn_mid})
                  DW_AT_high_pc ({fn_hi})
                  DW_AT_call_file ("../src/endpoint.cpp")
                  DW_AT_call_line (4)
0x0000010a:     DW_TAG_inlined_subroutine
                  DW_AT_abstract_origin (0x000000a8 "basic_string_size")
                  DW_AT_low_pc ({fn_lo})
                  DW_AT_high_pc ({fn_mid})
                  DW_AT_call_file ("../src/endpoint.cpp")
                  DW_AT_call_line (4)
0x00000114:     NULL

0x00000118:   NULL

.debug_line contents:
debug_line[0x00000000]
include_directories[  0] = "{comp_dir}"
include_directories[  1] = "../src"
include_directories[  2] = "/usr/include/c++/13/bits"
include_directories[  3] = "../third_party"
file_names[  1]:
           name: "endpoint.cpp"
      dir_index: 1
file_names[  2]:
           name: "basic_string.h"
      dir_index: 2
file_names[  3]:
           name: "httplib.h"
      dir_index: 3

Address            Line   Column File   ISA Discriminator OpIndex Flags
------------------ ------ ------ ------ --- ------------- ------- -------------
{fn_lo}      3      3      1   0             0       0  is_stmt
{fn_mid}      4     10      1   0             0       0  is_stmt
{fn_hi}      4     10      1   0             0       0  end_sequence
{stl_lo}   1051      5      2   0             0       0  is_stmt
{stl_hi}   1051      5      2   0             0       0  end_sequence
{tp_lo}    412      2      3   0             0       0  is_stmt
{tp_hi}    412      2      3   0             0       0  end_sequence

.debug_ranges contents:

.debug_rnglists contents:
"""


def _setup_job_env(
    tmp_path: Path,
    artifacts_spec: list[tuple[str, bytes, str]],
) -> tuple[JobContext, list[dict[str, Any]], dict[str, str], dict[str, Any]]:
    run_root = tmp_path / RUN_ID
    run_root.mkdir(parents=True, exist_ok=True)
    parsed = parse_debug_symbol_settings({"compiler_target": "clang"})
    config = JobConfig(
        "job_debug_symbol_indexing",
        "debug_symbol_indexing",
        1,
        None,
        parsed,
        {step: StepConfig(step, 1, {}, {t: TaskConfig(t, 1, {}) for t in tasks}) for step, tasks in _TOPOLOGY.items()},
    )
    attempt_root = run_root / "data" / "jobs" / "job_debug_symbol_indexing" / "attempts" / ATTEMPT
    attempt_root.mkdir(parents=True, exist_ok=True)
    ctx = JobContext(
        RUN_ID,
        ATTEMPT,
        "test",
        tmp_path,
        run_root,
        attempt_root,
        run_root / "metadata",
        {},
        config,
        EventLog(attempt_root / "events.jsonl"),
        source_fingerprint=SNAPSHOT,
    )

    src_files = [
        ("include/endpoint.h", ENDPOINT_H),
        ("src/endpoint.cpp", ENDPOINT_CPP),
        ("third_party/httplib.h", b"// vendored third party\n" * 20),
    ]
    source_ids: dict[str, str] = {}
    src_shard_path = run_root / "data" / "indices" / "source" / "source.sqlite"
    s_builder = IndexBuilder(
        src_shard_path, name="source", fingerprint="b" * 64, target_snapshot=SNAPSHOT, shard_id="catalog-source"
    )
    for rel_path, raw_bytes in src_files:
        digest = put_bytes(run_root, raw_bytes)["sha256"]
        sid = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": rel_path, "sha256": digest})
        source_ids[rel_path] = sid.value
        loc = SourceLocation(
            SNAPSHOT, rel_path, digest, 0, len(raw_bytes), 1, raw_bytes.count(b"\n") + 1, 1, 1, {}, "inventory-exact", 1.0
        )
        s_builder.add_entity(
            EntityRecord(sid, rel_path, Path(rel_path).name, raw_bytes.decode("utf-8"), {"path": rel_path, "sha256": digest}, loc)
        )
    s_builder.add_coverage("fixture", "complete")
    src_idx = IndexIdentity(
        "source", INDEX_SCHEMA, s_builder.build(), "b" * 64, src_shard_path.relative_to(run_root).as_posix(), {}, (), "catalog-source"
    )

    built_artifacts: list[dict[str, Any]] = []
    for ws_path, content, kind in artifacts_spec:
        stored = put_bytes(run_root, content)
        reference = {**stored, "workspace_path": ws_path, "kind": kind, "artifact_origin": "build-output"}
        aid = canonical_target_artifact_identity(SNAPSHOT, reference).value
        built_artifacts.append(
            {"artifact_identity": aid, "kind": kind, "reference": {**reference, "canonical_identity": aid}, "build_image": None}
        )

    art_shard_path = run_root / "data" / "indices" / "artifacts" / "artifacts.sqlite"
    a_builder = IndexBuilder(
        art_shard_path, name="artifacts", fingerprint="c" * 64, target_snapshot=SNAPSHOT, shard_id="catalog-artifacts"
    )
    for item in built_artifacts:
        ref_d = item["reference"]
        a_builder.add_entity(
            EntityRecord(LogicalIdentity.parse(item["artifact_identity"]), ref_d["sha256"], ref_d["workspace_path"], "", ref_d)
        )
    a_builder.add_coverage("fixture", "complete")
    art_idx = IndexIdentity(
        "artifacts", INDEX_SCHEMA, a_builder.build(), "c" * 64, art_shard_path.relative_to(run_root).as_posix(), {}, (), "catalog-artifacts"
    )

    manifest_path = run_root / "data" / "indices" / "manifests" / "upstream.json"
    write_manifest(manifest_path, run_id=RUN_ID, target_snapshot=SNAPSHOT, target_root=tmp_path, indexes=[src_idx, art_idx])
    upstream_ref = {
        "path": manifest_path.relative_to(run_root).as_posix(),
        "sha256": file_sha256(manifest_path),
        "size_bytes": manifest_path.stat().st_size,
    }
    inputs = {
        "artifacts": built_artifacts,
        "gaps": [],
        "upstream_manifest": upstream_ref,
        "artifact_handoff_sha256": "1" * 64,
        "language_build_handoff_sha256": None,
    }
    return ctx, built_artifacts, source_ids, inputs


def _unit_ctx(context: JobContext, unit_id: str, outputs: dict[str, Any] | None = None) -> UnitContext:
    step, task = unit_id.split(".")
    return UnitContext(context, unit_id, step, task, context.attempt_root / "steps" / step / "tasks" / task, dict(outputs or {}))


def _run_pipeline(monkeypatch, ctx: JobContext, inputs: dict[str, Any], extractor_fn):
    job = build_job(extractor=extractor_fn)
    hmap = {u.unit_id: u.handler for u in job.units}
    monkeypatch.setattr(job_module, "_accepted_inputs", lambda _u, _s: inputs)
    decision = hmap["decide.target"](_unit_ctx(ctx, "decide.target"))
    selected = hmap["extract.clang_dwarf"](_unit_ctx(ctx, "extract.clang_dwarf", {"decide.target": decision}))
    skipped = hmap["extract.msvc_pdb"](_unit_ctx(ctx, "extract.msvc_pdb", {"decide.target": decision}))
    published = hmap["acceptance.publish_handoff"](
        _unit_ctx(ctx, "acceptance.publish_handoff", {"decide.target": decision, "extract.clang_dwarf": selected, "extract.msvc_pdb": skipped})
    )
    return selected, published


def test_first_party_dwarf_filtering_and_cu_accounting(tmp_path: Path, monkeypatch) -> None:
    limits = {"max_records": 10_000, "max_depth": 128}
    records, gaps = parse_dwarf(_sample_dwarf_text(), limits)
    ctx, _arts, _src_ids, inputs = _setup_job_env(tmp_path, [("build/camera-api", ELF_BASE + b"1", "executable")])
    selected, published = _run_pipeline(
        monkeypatch,
        ctx,
        inputs,
        lambda *_a, **_kw: Extraction(tuple(records), tuple(sorted(gaps - {"source_paths_unverified"})), "llvm_dwarfdump"),
    )

    assert selected["filtered_system_records"] >= 3
    assert selected["filtered_third_party_records"] >= 3
    summary_doc = json.loads((ctx.run_root / published["artifact"]["path"]).read_text(encoding="utf-8"))
    assert summary_doc["filtered_system_records"] == selected["filtered_system_records"]
    assert summary_doc["filtered_third_party_records"] == selected["filtered_third_party_records"]

    raw_doc = json.loads((ctx.run_root / selected["artifact"]["path"]).read_text(encoding="utf-8"))
    assert raw_doc["artifacts"][0]["filtered_system_records"] == selected["filtered_system_records"]
    assert raw_doc["artifacts"][0]["filtered_third_party_records"] == selected["filtered_third_party_records"]

    shard_path = ctx.run_root / selected["indexes"][0]["relative_path"]
    with sqlite3.connect(shard_path) as db:
        rows = [(name, json.loads(pjson)) for name, pjson in db.execute("SELECT name, payload_json FROM entities").fetchall()]
    names = {name for name, _ in rows}
    assert {"EndpointRecord", "ParsedSaveSlot", "update_endpoint_uri", "sanitize_slot"} <= names
    assert "basic_string_size" not in names
    assert "allocator<char>" not in names
    assert "httplib_parse" not in names
    assert "httplib_detail_buf" not in names

    cu_payload = next(p for _, p in rows if p["record_kind"] == "compilation_unit")
    assert cu_payload["filtered_system_records"] == selected["filtered_system_records"]
    assert cu_payload["filtered_third_party_records"] == selected["filtered_third_party_records"]


def test_duplicate_cmake_build_artifacts_and_static_archives_deduplicated(tmp_path: Path, monkeypatch) -> None:
    limits = {"max_records": 10_000, "max_depth": 128}
    rec_build1, _ = parse_dwarf(_sample_dwarf_text(comp_dir="/workspace/build", base_pc=0x401000), limits)
    rec_build2, _ = parse_dwarf(_sample_dwarf_text(comp_dir="/workspace/app/build", base_pc=0x501000), limits)

    ctx, arts, _src_ids, inputs = _setup_job_env(
        tmp_path,
        [
            ("build/camera-api", ELF_BASE + b"build1", "executable"),
            ("app/build/camera-api", ELF_BASE + b"build2", "executable"),
            ("build/libcamera.a", b"!<arch>\nstatic-archive-bytes", "library"),
            ("build/CMakeFiles/camera-api.dir/src/endpoint.cpp.o", ELF_BASE + b"obj1", "object"),
        ],
    )
    by_sha = {
        arts[0]["reference"]["sha256"]: Extraction(tuple(rec_build1), (), "llvm_dwarfdump"),
        arts[1]["reference"]["sha256"]: Extraction(tuple(rec_build2), (), "llvm_dwarfdump"),
        arts[3]["reference"]["sha256"]: Extraction(tuple(rec_build1), (), "llvm_dwarfdump"),
    }

    def fake_reader(binary_path: Path, *_a, **_kw):
        return by_sha[hashlib.sha256(binary_path.read_bytes()).hexdigest()]

    selected, published = _run_pipeline(monkeypatch, ctx, inputs, fake_reader)
    # libcamera.a is skipped as non-applicable; app/build/camera-api and endpoint.cpp.o are deduplicated!
    assert selected["artifact_count"] == 3
    assert selected["deduplicated_artifact_count"] == 2
    summary_doc = json.loads((ctx.run_root / published["artifact"]["path"]).read_text(encoding="utf-8"))
    assert summary_doc["deduplicated_artifact_count"] == 2

    shard_path = ctx.run_root / selected["indexes"][0]["relative_path"]
    with sqlite3.connect(shard_path) as db:
        ep_count = db.execute("SELECT COUNT(*) FROM entities WHERE name='EndpointRecord'").fetchone()[0]
    assert ep_count == 1


@pytest.mark.parametrize(("path", "standard_library"), [
    ("/rustc/4d91de4e48198da2e33413efdcd9cd2cc0c46688/library/core/src/ptr/mod.rs", True),
    ("/build/rustc-1.85-HSgzT4/rustc-1.85-1.85.1+dfsg0ubuntu2/library/std/src/sync/once.rs", True),
    ("/build/rustc-1.85/library/alloc/src/vec/mod.rs", True),
    ("/DDNet/src/engine/shared/rust_version.rs", False),
    ("/build/rustc-tools/src/library/loader.rs", False),
    ("/workspace/rustc/library/loader.rs", False),
])
def test_only_the_rust_toolchains_own_library_counts_as_a_system_path(path: str, standard_library: bool) -> None:
    assert is_system_or_builtin_path(path) is standard_library


def test_reduced_concurrency_env_clamps_extraction_workers(monkeypatch) -> None:
    monkeypatch.delenv("APPSEC_REVIEW_REDUCED_CONCURRENCY", raising=False)
    assert _effective_extraction_workers(8) == 4
    monkeypatch.setenv("APPSEC_REVIEW_REDUCED_CONCURRENCY", "1")
    assert _effective_extraction_workers(8) == 1


def test_query_debug_symbols_human_names_and_source_file_type_layouts(tmp_path: Path, monkeypatch) -> None:
    limits = {"max_records": 10_000, "max_depth": 128}
    records, _ = parse_dwarf(_sample_dwarf_text(), limits)
    ctx, _arts, src_ids, inputs = _setup_job_env(tmp_path, [("build/camera-api", ELF_BASE + b"q", "executable")])
    _selected, published = _run_pipeline(
        monkeypatch, ctx, inputs, lambda *_a, **_kw: Extraction(tuple(records), (), "llvm_dwarfdump")
    )
    manifest_ref = published["index_manifest"]
    core = RetrievalCore(
        tmp_path, RUN_ID, manifest_sha256=manifest_ref["sha256"], manifest_path=ctx.run_root / manifest_ref["path"]
    )
    blind_core = bind_cell_core(core, scanner_blind=True)

    # 1. Struct / qualified class name lookup in type_layout mode
    ep_res = blind_core.query_debug_symbols(mode="type_layout", subject="EndpointRecord", limit=10)["results"]
    assert len(ep_res) == 1
    assert ep_res[0]["payload"]["byte_size"] == 88
    host_member = next(m for m in ep_res[0]["payload"]["members"] if m["name"] == "host")
    assert host_member["offset"] == 8 and host_member["byte_size"] == 64 and host_member["array_bounds"] == [64]

    qual_res = blind_core.query_debug_symbols(mode="type_layout", subject="camera::ParsedSaveSlot", limit=10)["results"]
    unqual_res = blind_core.query_debug_symbols(mode="type_layout", subject="ParsedSaveSlot", limit=10)["results"]
    assert len(qual_res) == 1 and qual_res[0]["identity"] == unqual_res[0]["identity"]
    assert qual_res[0]["payload"]["byte_size"] == 36

    # 2. Function name lookup across symbol, inline_frames, and source_ranges
    sym_res = blind_core.query_debug_symbols(mode="symbol", subject="update_endpoint_uri", limit=10)["results"]
    assert len(sym_res) == 1 and sym_res[0]["name"] == "update_endpoint_uri"

    inl_by_parent = blind_core.query_debug_symbols(mode="inline_frames", subject="update_endpoint_uri", limit=10)["results"]
    inl_by_self = blind_core.query_debug_symbols(mode="inline_frames", subject="sanitize_slot", limit=10)["results"]
    assert len(inl_by_parent) == 1 and inl_by_parent[0]["name"] == "sanitize_slot"
    assert inl_by_self[0]["identity"] == inl_by_parent[0]["identity"]

    rng_res = blind_core.query_debug_symbols(mode="source_ranges", subject="update_endpoint_uri", limit=10)["results"]
    assert rng_res and all(r["payload"]["source_identity"] == src_ids["src/endpoint.cpp"] for r in rng_res)

    # 3. mode="type_layout" on asr:source_file:... and asr:source_span:...
    cpp_layouts = core.query_debug_symbols(mode="type_layout", subject=src_ids["src/endpoint.cpp"], limit=10)["results"]
    cpp_layout_names = {r["name"] for r in cpp_layouts}
    assert {"EndpointRecord", "ParsedSaveSlot"} <= cpp_layout_names
    for row in cpp_layouts:
        assert row_in_scope(row, lambda ident: ident == src_ids["src/endpoint.cpp"])

    span_id = rng_res[0]["identity"]
    span_layouts = core.query_debug_symbols(mode="type_layout", subject=span_id, limit=10)["results"]
    assert {"EndpointRecord", "ParsedSaveSlot"} <= {r["name"] for r in span_layouts}

    # 4. Reject invalid / unsafe subject strings
    for bad in ("", "x" * 257, "../src/endpoint.cpp", "EndpointRecord; DROP TABLE entities", "asr:bad:123"):
        with pytest.raises(ValueError):
            core.query_debug_symbols(mode="symbol", subject=bad)


def test_package_view_and_hunt_club_pre_inline_compiled_debug_layouts(tmp_path: Path, monkeypatch) -> None:
    limits = {"max_records": 10_000, "max_depth": 128}
    records, _ = parse_dwarf(_sample_dwarf_text(), limits)
    ctx, arts, src_ids, inputs = _setup_job_env(tmp_path, [("build/camera-api", ELF_BASE + b"v", "executable")])
    _selected, published = _run_pipeline(
        monkeypatch, ctx, inputs, lambda *_a, **_kw: Extraction(tuple(records), (), "llvm_dwarfdump")
    )
    manifest_ref = published["index_manifest"]
    core = RetrievalCore(
        tmp_path, RUN_ID, manifest_sha256=manifest_ref["sha256"], manifest_path=ctx.run_root / manifest_ref["path"]
    )

    # 1. Direct helper bounds & formatting
    layouts, layout_eids = build_compiled_debug_layouts(
        core, source_paths=("src/endpoint.cpp", "include/endpoint.h"), function_names=("update_endpoint_uri",)
    )
    assert 1 <= len(layouts) <= MAX_COMPILED_DEBUG_RECORDS
    encoded_bytes = len(json.dumps(layouts, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    assert encoded_bytes <= MAX_COMPILED_DEBUG_BYTES
    ep_layout = next(r for r in layouts if r["name"] == "EndpointRecord")
    assert "88B" in ep_layout["summary"] and "host @ +8 (64B char[64])" in ep_layout["summary"]
    assert any(r["kind"] == "inline_frame" and r["name"] == "sanitize_slot" for r in layouts)

    # 2. Hunt Club Turn-0 inline binary dissection context (even without build_security!)
    club_records, club_eids = build_inline_binary_dissection_context(core, ("src/endpoint.cpp",))
    assert len(club_records) == len(club_eids) and len(club_records) >= 2
    assert "asr:" not in json.dumps(club_records)
    assert any(r.get("record_source") == "dwarf_debug_symbols" and r.get("byte_size") == 88 for r in club_records)

    # 3. PackageView (both SAST-seeded and scanner_blind=True)
    cpp_sha = hashlib.sha256(ENDPOINT_CPP).hexdigest()
    obs_id = "asr:tool_observation:" + "9" * 64
    fn_id = core.query_debug_symbols(mode="symbol", subject="update_endpoint_uri")["results"][0]["identity"]
    pkg = {
        "schema": "appsec-review/review-package/7",
        "kind": "finding_lead",
        "lane": "lead",
        "lead_family": "source_sast",
        "package_id": "finding_lead-" + "2" * 64,
        "run_id": RUN_ID,
        "manifest_sha256": core.manifest_sha256,
        "target_snapshot": SNAPSHOT,
        "input_fingerprint": "3" * 64,
        "assembly_rule": "appsec-review/assemble-review-packages/17",
        "scope": {
            "component_id": "comp-camera",
            "trust_boundary_id": None,
            "build_unit_id": "native-main",
            "partition_key": "lead/src/endpoint.cpp",
            "source_ids": [src_ids["src/endpoint.cpp"], src_ids["include/endpoint.h"]],
            "artifact_ids": [arts[0]["artifact_identity"]],
        },
        "partition": {"number": 0, "count": 1},
        "rank": None,
        "persona": None,
        "stack_profile": None,
        "lead_menu": [
            {
                "observation_id": obs_id,
                "lead_family": "source_sast",
                "scanner": "semgrep",
                "rule_id": "c.buffer.copy",
                "message": "check buffer bounds",
                "rule_cwe": ["CWE-120"],
                "native_severity": "ERROR",
                "reported_severity": "high",
                "severity_rule": "appsec-review/lead-family/source_sast/1",
                "severity_basis": "reported",
                "severity_record": None,
                "component_id": "comp-camera",
                "build_unit_id": "native-main",
                "suppression_status": "not_suppressed",
                "duplicate_of": None,
                "location_exact": True,
                "location": {
                    "mapping_method": "inventory-exact",
                    "source_path": "src/endpoint.cpp",
                    "file_sha256": cpp_sha,
                    "start_line": 3,
                    "end_line": 5,
                },
                "flow_ids": [],
                "weaknesses": [],
                "advisory_summary": None,
            }
        ],
        "evidence": [],
        "context": [],
        "neighborhood": {
            "rule": "appsec-review/package-neighborhood/3",
            "call_depth": 2,
            "function": {"symbol": fn_id, "name": "update_endpoint_uri", "path": "src/endpoint.cpp", "start_line": 3, "basis": "exact"},
            "sinks": [],
            "ranges": [],
            "guards": [],
            "callers": [],
            "callees": [],
            "flows": [],
            "entries": [],
            "corroboration": [],
            "build": {
                "rule": "appsec-review/package-build-summary/1",
                "ref": arts[0]["artifact_identity"],
                "compiler": "clang++",
                "flags": ["-g", "-O2"],
                "flags_omitted": 0,
                "hardening": [],
                "actions": 1,
                "complete": True,
            },
            "chain": {"reached": False, "depth_limit": 2, "hops": [], "entries": []},
            "omitted": {k: 0 for k in ("sinks", "ranges", "guards", "callers", "callees", "flows", "entries", "corroboration")},
            "bound": {"kind": "call_depth", "paths": [], "call_depth": 2},
            "slice": None,
        },
        "proof_obligations": ["affected_construct"],
        "retrieval": {
            "indexes": ["source", "artifacts", INDEX_NAME],
            "query_sets": [],
            "graph_families": [],
            "graph_scopes": [],
            "entity_ids": sorted(
                {obs_id, fn_id, src_ids["src/endpoint.cpp"], src_ids["include/endpoint.h"], arts[0]["artifact_identity"], *layout_eids}
            ),
            "max_page_size": 20,
            "max_pages": 5,
            "max_depth": 4,
        },
        "coverage_gaps": [],
        "truncation": {"omitted_leads": 0, "omitted_context": 0, "next_partition": None},
        "unit_context": None,
    }

    seeded_view = build_view(pkg, core, ViewLimits(48 * 1024, 160, 6), scanner_blind=False)
    blind_view = build_view(pkg, core, ViewLimits(48 * 1024, 160, 6), scanner_blind=True)

    for v in (seeded_view, blind_view):
        assert v.compiled_debug_layouts
        assert len(v.compiled_debug_layouts) <= MAX_COMPILED_DEBUG_RECORDS
        assert any(r["name"] == "EndpointRecord" and r["byte_size"] == 88 for r in v.compiled_debug_layouts)
        assert any(r["kind"] == "inline_frame" and r["name"] == "sanitize_slot" for r in v.compiled_debug_layouts)
        assert any(r.get("role") == "compiled_debug_layout" for r in v.document["neighborhood"]["memory"])
        assert v.document["build"] is not None and v.document["build"].get("compiled_debug_layouts")

    assert set(seeded_view.labels.values()) <= set(pkg["retrieval"]["entity_ids"])
    assert audit_scanner_blind_leakage(dict(blind_view.document)) == ()

    # 4. A lookup that ran out of time is reported to the job, never to the model
    assert seeded_view.lookup_gaps == ()
    monkeypatch.setattr(inlining, "COMPILED_DEBUG_LOOKUP_SECONDS", -1.0)
    late_view = build_view(pkg, core, ViewLimits(48 * 1024, 160, 6), scanner_blind=False)
    assert len(late_view.lookup_gaps) == 1 and "time budget" in late_view.lookup_gaps[0]
    assert "time budget" not in json.dumps(late_view.document, default=str)



def _shared_layout_core(tmp_path: Path, monkeypatch) -> tuple[RetrievalCore, dict[str, Any]]:
    records, _ = parse_dwarf(_sample_dwarf_text(), {"max_records": 10_000, "max_depth": 128})
    ctx, _arts, _src_ids, inputs = _setup_job_env(tmp_path, [("build/camera-api", ELF_BASE + b"g", "executable")])
    _selected, published = _run_pipeline(
        monkeypatch, ctx, inputs, lambda *_a, **_kw: Extraction(tuple(records), (), "llvm_dwarfdump")
    )
    manifest_ref = published["index_manifest"]
    core = RetrievalCore(
        tmp_path, RUN_ID, manifest_sha256=manifest_ref["sha256"], manifest_path=ctx.run_root / manifest_ref["path"]
    )
    return core, dict(core.indexes[INDEX_NAME][0])


class _TwoShards:
    """The real shard first, then a second one whose opening is up to the test."""

    def __init__(self, core: RetrievalCore, shard: dict[str, Any], open_second) -> None:
        self.indexes = {INDEX_NAME: [shard, {**shard, "shard_id": "second"}]}
        self._real, self._open_second = core, open_second

    def _database(self, shard: Any, deadline: float) -> sqlite3.Connection:
        return self._open_second() if shard["shard_id"] == "second" else self._real._database(shard, deadline)


def _unreadable() -> sqlite3.Connection:
    raise ValueError("index integrity mismatch")


def test_layout_lookup_names_a_shard_it_could_not_open_and_keeps_the_others(tmp_path: Path, monkeypatch) -> None:
    core, shard = _shared_layout_core(tmp_path, monkeypatch)
    expected = build_compiled_debug_layouts(core, source_paths=("src/endpoint.cpp",))
    assert expected[0]

    gaps: list[str] = []
    found = build_compiled_debug_layouts(
        _TwoShards(core, shard, _unreadable), source_paths=("src/endpoint.cpp",), gaps_out=gaps
    )
    assert found == expected
    assert gaps == ["debug symbol shard second could not be opened (ValueError)"]

    club_gaps: list[str] = []
    build_inline_binary_dissection_context(
        _TwoShards(core, shard, _unreadable), ("src/endpoint.cpp",), gaps_out=club_gaps
    )
    assert club_gaps == gaps


@pytest.mark.parametrize("where", ["opening", "query"])
def test_layout_lookup_out_of_time_keeps_what_it_found_and_says_so(tmp_path: Path, monkeypatch, where: str) -> None:
    core, shard = _shared_layout_core(tmp_path, monkeypatch)
    expected = build_compiled_debug_layouts(core, source_paths=("src/endpoint.cpp",))

    def second() -> sqlite3.Connection:
        if where == "opening":
            monkeypatch.setattr(inlining.time, "monotonic", lambda: float("inf"))
            raise ValueError("opening was interrupted")
        database = core._database(shard, float("inf"))
        database.set_progress_handler(lambda: 1, 1)
        return database

    gaps: list[str] = []
    found = build_compiled_debug_layouts(
        _TwoShards(core, shard, second), source_paths=("src/endpoint.cpp",), gaps_out=gaps
    )
    assert found == expected
    assert len(gaps) == 1 and "time budget" in gaps[0]


def test_layout_lookup_returns_a_record_matched_in_several_ways_once(tmp_path: Path, monkeypatch) -> None:
    core, shard = _shared_layout_core(tmp_path, monkeypatch)
    database = core._database(shard, float("inf"))
    kinds = ("compilation_unit", "symbol", "type_layout", "inline_frame")
    rows = database.execute(
        "SELECT d.identity, d.artifact_identity, d.record_kind, d.source_identity, d.parent_key, e.name, l.path "
        "FROM debug_symbol_records d JOIN entities e ON e.identity = d.identity "
        "LEFT JOIN locations l ON l.entity_id = d.identity"
    ).fetchall()
    row = next(r for r in rows if all(r[3:]) and r[2] in kinds)
    match = {"sources": [row[3]], "paths": [row[6]], "names": [row[5]], "parents": [row[4]]}
    where, args = inlining._matching_records(kinds, **match, artifacts=inlining._shard_artifacts(database))
    found = [r[0] for r in database.execute(f"SELECT d.identity FROM debug_symbol_records d WHERE {where}", args)]
    expected = [r[0] for r in rows if r[2] in kinds and (r[3] == row[3] or r[4] == row[4] or r[5] == row[5] or r[6] == row[6])]
    assert sorted(found) == sorted(expected) and row[0] in found


def test_hunt_club_followup_lookup_and_type_error_propagation(tmp_path: Path, monkeypatch) -> None:
    from appsec_review.jobs.job_independent_review_club import manager as club_manager
    from appsec_review.review.capability import AuthorityDenied

    limits = {"max_records": 10_000, "max_depth": 128}
    records, _ = parse_dwarf(_sample_dwarf_text(), limits)
    ctx, _arts, _src_ids, inputs = _setup_job_env(tmp_path, [("build/camera-api", ELF_BASE + b"club", "executable")])
    _selected, published = _run_pipeline(
        monkeypatch, ctx, inputs, lambda *_a, **_kw: Extraction(tuple(records), (), "llvm_dwarfdump")
    )
    manifest_ref = published["index_manifest"]
    core = RetrievalCore(
        tmp_path, RUN_ID, manifest_sha256=manifest_ref["sha256"], manifest_path=ctx.run_root / manifest_ref["path"]
    )
    blind_lookup = bind_cell_core(core, scanner_blind=True)

    # Simulate the exact Hunt Club followup fallback loop (mode="symbol" then mode="type_layout").
    for anchor, expected_kind in (
        ("update_endpoint_uri", "symbol"),
        ("EndpointRecord", "type_layout"),
        ("camera::ParsedSaveSlot", "type_layout"),
    ):
        matched_rows: list[dict[str, Any]] = []
        for dbg_mode in ("symbol", "type_layout"):
            if matched_rows:
                break
            try:
                dbg_resp = blind_lookup.query_debug_symbols(mode=dbg_mode, subject=anchor, limit=10)
            except club_manager._DEBUG_SYMBOL_LOOKUP_ERRORS:
                dbg_resp = None
            if isinstance(dbg_resp, dict) and not isinstance(dbg_resp, AuthorityDenied):
                for row in dbg_resp.get("results", ()) or ():
                    if isinstance(row, dict):
                        matched_rows.append(dict(row))
        assert len(matched_rows) == 1
        assert matched_rows[0]["payload"]["record_kind"] == expected_kind

    # Verify TypeError is NOT in _DEBUG_SYMBOL_LOOKUP_ERRORS and propagates immediately!
    assert not issubclass(TypeError, club_manager._DEBUG_SYMBOL_LOOKUP_ERRORS)
    with pytest.raises(TypeError):
        blind_lookup.query_debug_symbols(symbol="EndpointRecord", limit=10)


def test_review_symbol_lookup_shares_one_entry_between_all_keys_of_a_compile_unit() -> None:
    """Every inline frame is reachable from every symbol of its unit; that must not cost a tuple per pair."""
    symbols, frames = 400, 400

    def row(number: int, kind: str, name: str, key: str, parent: str | None, line: int) -> dict[str, Any]:
        return {
            "identity": f"asr:ir_entity:{number:064x}",
            "name": name,
            "payload": {
                "record_kind": kind, "artifact_identity": "asr:artifact:one", "native_key": key,
                "parent_key": parent, "qualified_name": name,
            },
            "location": {"path": "src/game/unit.cpp", "start_line": line},
        }

    rows = [
        row(1, "compilation_unit", "unit.cpp", "cu", None, 1),
        *(row(10_000 + n, "symbol", f"CGame::Step{n}", f"fn{n}", "cu", n + 1) for n in range(symbols)),
        *(row(20_000 + n, "inline_frame", f"CGame::Inlined{n}", f"in{n}", f"fn{n}", n + 1) for n in range(frames)),
    ]
    scope = SimpleNamespace(
        select=lambda matches: [s for s in [{"name": "debug_symbols"}] if matches(s)],
        dispositions=SimpleNamespace(vendored=()),
        source_files=(),
        store=SimpleNamespace(entities=lambda _shards, kinds: iter(rows)),
        shard_sha256=lambda _shard: "a" * 64,
    )

    tracemalloc.start()
    try:
        with patch.object(packages, "shard_key", lambda shard: shard["name"]):
            lookup = packages._DebugSymbolContext(scope)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()

    first = tuple(f"asr:ir_entity:{20_000 + n:064x}" for n in range(packages.MAX_DEBUG_ENTITIES_PER_SOURCE))
    assert lookup.for_scope(function_names=("Step399",)) == (first, ("a" * 64,))
    assert lookup.for_scope(paths=("src/game/unit.cpp",)) == (first, ("a" * 64,))
    assert peak < symbols * frames * 60
