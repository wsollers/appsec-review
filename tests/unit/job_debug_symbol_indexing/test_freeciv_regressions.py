"""Regression tests for FreeCiv debug-symbol indexing fixes (S1-S4):
- DWARF system-header filtering, cross-CU type deduplication, cross-CU decl_file resolution,
  and intra-function line coalescing
- Deliverable-first candidate ordering, transitive LINKS_INTO object-file deduplication,
  and function/line co-located multi-shard partitioning
- Enclosing CU comp_dir inheritance, ./ path normalization, promoted generated-source binding,
  and >128 KiB target_root source fallback
"""
from __future__ import annotations

from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path

from appsec_review.config.compiler_target import CompilerTarget
from appsec_review.debug_symbols.contract import (
    AddressRange, Extraction, RecordKind, SourceSpan, SymbolRecord,
)
from appsec_review.debug_symbols.readers import (
    _COMPACT_JSON_ENCODER, extract_symbols, record_to_dict,
)
from appsec_review.jobs.job_debug_symbol_indexing import job as job_module
from appsec_review.retrieval import (
    INDEX_SCHEMA, EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity,
    RelationKind, RelationRecord,
)
from appsec_review.storage.shared import put_bytes
from tests.test_debug_symbol_readers import FIXTURES, settings as reader_settings
from tests.unit.job_debug_symbol_indexing.support import (
    ELF, SNAPSHOT, accepted_inputs, artifact, build_job, catalog_shard, decide, extracted,
    handlers, job_context, manifest, payloads, shard, source_shard, unit,
)


def test_dwarf_filters_system_headers_deduplicates_types_and_coalesces_lines(tmp_path: Path) -> None:
    dwarf_text = """
.debug_info contents:
0x0000000b: DW_TAG_compile_unit
              DW_AT_name ("../common/packets.c")
              DW_AT_comp_dir ("/workspace/build")
              DW_AT_stmt_list (0x00000000)

0x00000020:   DW_TAG_structure_type
                DW_AT_name ("GtkWidget")
                DW_AT_byte_size (32)
                DW_AT_decl_file ("/usr/include/gtk-4.0/gtk/gtkwidget.h")
                DW_AT_decl_line (10)
0x00000028:     DW_TAG_member
                  DW_AT_name ("priv")
                  DW_AT_type (0x00000040 "int")
                  DW_AT_data_member_location (0)
0x0000002f:     NULL

0x00000030:   DW_TAG_structure_type
                DW_AT_name ("packet_header")
                DW_AT_byte_size (8)
                DW_AT_decl_file ("../common/packets.h")
                DW_AT_decl_line (14)
0x00000038:     DW_TAG_member
                  DW_AT_name ("length")
                  DW_AT_type (0x00000040 "int")
                  DW_AT_data_member_location (0)
0x0000003f:     NULL

0x00000040:   DW_TAG_base_type
                DW_AT_name ("int")
                DW_AT_byte_size (4)

0x00000050:   DW_TAG_subprogram
                DW_AT_name ("g_slice_helper")
                DW_AT_decl_file ("/usr/include/glib-2.0/glib/gslice.h")
                DW_AT_decl_line (40)
                DW_AT_inline (DW_INL_inlined)

0x00000060:   DW_TAG_subprogram
                DW_AT_name ("send_packet_data")
                DW_AT_decl_file (1)
                DW_AT_decl_line (25)
                DW_AT_low_pc (0x0000000000401000)
                DW_AT_high_pc (0x0000000000401030)

0x00000070:   NULL

0x00000080: DW_TAG_compile_unit
              DW_AT_name ("../server/srv_main.c")
              DW_AT_comp_dir ("/workspace/build")
              DW_AT_stmt_list (0x00000100)

0x00000090:   DW_TAG_structure_type
                DW_AT_name ("packet_header")
                DW_AT_byte_size (8)
                DW_AT_decl_file ("../common/packets.h")
                DW_AT_decl_line (14)
0x00000098:     DW_TAG_member
                  DW_AT_name ("length")
                  DW_AT_type (0x00000040 "int")
                  DW_AT_data_member_location (0)
0x0000009f:     NULL

0x000000a0:   DW_TAG_subprogram
                DW_AT_abstract_origin (0x00000060 "send_packet_data")
                DW_AT_low_pc (0x0000000000403000)
                DW_AT_high_pc (0x0000000000403010)

0x000000b0:   NULL

.debug_line contents:
debug_line[0x00000000]
include_directories[  0] = "/workspace/build"
include_directories[  1] = "../common"
file_names[  1]:
           name: "packets.c"
      dir_index: 1
file_names[  2]:
           name: "glib.h"
      dir_index: 2
include_directories[  2] = "/usr/include/glib-2.0"

Address            Line   Column File   ISA Discriminator OpIndex Flags
------------------ ------ ------ ------ --- ------------- ------- -------------
0x0000000000401000     26      3      1   0             0       0  is_stmt
0x0000000000401008     26     12      1   0             0       0
0x0000000000401010     99      5      2   0             0       0
0x0000000000401018     27      3      1   0             0       0  is_stmt
0x0000000000401020     26      7      1   0             0       0
0x0000000000401030     27      3      1   0             0       0  end_sequence

debug_line[0x00000100]
include_directories[  0] = "/workspace/build"
file_names[  1]:
           name: "../server/srv_main.c"
      dir_index: 0

Address            Line   Column File   ISA Discriminator OpIndex Flags
------------------ ------ ------ ------ --- ------------- ------- -------------
0x0000000000403000     10      1      1   0             0       0  is_stmt
0x0000000000403010     10      1      1   0             0       0  end_sequence

.debug_ranges contents:

.debug_rnglists contents:
"""
    result = extract_symbols(
        FIXTURES / "tiny.elf", None, target=CompilerTarget.CLANG,
        settings=reader_settings(tmp_path), runner=lambda *a, **k: dwarf_text,
    )
    type_names = [r.name for r in result.records if r.kind is RecordKind.TYPE_LAYOUT]
    assert "GtkWidget" not in type_names
    assert type_names.count("packet_header") == 1

    symbols = [r for r in result.records if r.kind is RecordKind.SYMBOL]
    assert [r.name for r in symbols] == ["send_packet_data", "send_packet_data"]
    # Second CU subprogram resolved abstract_origin file_id=1 from first CU's stmt_list!
    assert symbols[1].source is not None and "packets.c" in symbols[1].source.path

    lines_cu1 = [
        r for r in result.records
        if r.kind is RecordKind.SOURCE_RANGE and r.parent_key == "dwarf:info:000000000000000b"
    ]
    assert all("/usr/include" not in r.source.path for r in lines_cu1)
    by_line = {r.source.line: [(iv.start, iv.end) for iv in r.ranges] for r in lines_cu1}
    assert by_line[26] == [(0x401000, 0x401010), (0x401020, 0x401030)]
    assert by_line[27] == [(0x401018, 0x401020)]

    serialized = _COMPACT_JSON_ENCODER.encode({
        "records": [record_to_dict(r) for r in result.records],
        "gaps": list(result.gaps),
        "producer": result.producer,
    }).encode("utf-8")
    parsed = json.loads(serialized)
    assert parsed["records"] == [
        {**asdict(r), "kind": r.kind.value, "ranges": list(asdict(r)["ranges"])}
        for r in result.records
    ]


def test_enclosing_cu_comp_dir_generated_sources_and_large_target_root_fallback(
    tmp_path: Path, monkeypatch,
) -> None:
    target_root = tmp_path / "target_repo"
    (target_root / "common").mkdir(parents=True)
    # >128 KiB target C source whose catalog entities.text is truncated at 131,072 bytes.
    large_c = (b"/* header */\n" + b"int pad_line = 1;\n" * 8000 + b"int packet_entry(void) { return 0; }\n")
    assert len(large_c) > 131_072
    (target_root / "common" / "packets.c").write_bytes(large_c)

    gen_c = b"/* generated */\nint gen_send(void) {\n  return 42;\n}\n"

    base_ctx = job_context(tmp_path)
    context = replace(base_ctx, target_root=target_root)
    run_root = context.run_root

    # Truncated SQLite text + no shared object copy, mimicking job_target_catalog >128 KiB behavior.
    src_index = source_shard(
        run_root, large_c, path="common/packets.c",
        store_object=False, text=large_c[:131_072].decode("utf-8"),
    )

    gen_stored = put_bytes(run_root, gen_c)
    gen_ref = {
        **gen_stored,
        "workspace_path": "build/packets_gen.c",
        "kind": "generated-source",
        "artifact_origin": "build-output",
    }
    gen_id = LogicalIdentity.derive(
        EntityKind.EVIDENCE_ARTIFACT, SNAPSHOT,
        {"workspace_path": "build/packets_gen.c", "sha256": gen_stored["sha256"]},
    ).value
    gen_item = {
        "artifact_identity": gen_id,
        "kind": "generated-source",
        "reference": {**gen_ref, "canonical_identity": gen_id},
        "build_image": None,
    }

    binary = artifact(run_root, "build/freeciv-server", ELF)
    binary["reference"]["artifact_origin"] = "build-output"
    art_index = catalog_shard(run_root, [binary, gen_item])

    target_line = large_c.count(b"\n")
    records = (
        SymbolRecord(
            "cu:1", RecordKind.COMPILATION_UNIT, "../common/packets.c",
            source=SourceSpan("../common/packets.c", 1),
            data={"compilation_directory": "/workspace/build"},
        ),
        SymbolRecord(
            "fn:1", RecordKind.SYMBOL, "packet_entry",
            ranges=(AddressRange(0x1000, 0x1020),),
            source=SourceSpan("../common/packets.c", target_line, 5),
            parent_key="cu:1",
        ),
        SymbolRecord(
            "cu:gen", RecordKind.COMPILATION_UNIT, "./packets_gen.c",
            source=SourceSpan("./packets_gen.c", 1),
            data={"compilation_directory": "/workspace/build"},
        ),
        SymbolRecord(
            "line:gen", RecordKind.SOURCE_RANGE,
            ranges=(AddressRange(0x2000, 0x2010),),
            source=SourceSpan("./packets_gen.c", 3, 3),
            parent_key="cu:gen",
        ),
    )

    job = build_job(extractor=lambda *a, **k: extracted(records))
    decision = decide(
        monkeypatch, job, context,
        accepted_inputs([binary], manifest(run_root, [src_index, art_index])),
    )
    result = handlers(job)["extract.clang_dwarf"](unit(context, "extract.clang_dwarf", {"decide.target": decision}))
    assert result["terminal_status"] == "SUCCEEDED"
    assert result["gaps"] == []

    by_key = {row["native_key"]: row for row in payloads(context, result)}
    assert by_key["fn:1"]["source_path"] == "common/packets.c"
    assert by_key["fn:1"]["source_mapping"] == "workspace-verified"
    gen_hex = gen_id.rsplit(":", 1)[-1]
    assert by_key["line:gen"]["source_path"] == f"@generated/{gen_hex}/packets_gen.c"
    assert by_key["line:gen"]["source_mapping"] == "workspace-verified"


def test_links_into_skips_redundant_objects_and_oversized_cu_sharding_colocates_lines(
    tmp_path: Path, monkeypatch,
) -> None:
    monkeypatch.setattr(job_module, "_SHARD_MAX_ENTITIES", 4)
    context = job_context(tmp_path)
    run_root = context.run_root

    exe = artifact(run_root, "build/freeciv-server", ELF, "executable")
    exe["reference"]["artifact_origin"] = "build-output"
    obj_linked = artifact(run_root, "build/srv_main.c.o", ELF, "object_file")
    obj_linked["reference"]["artifact_origin"] = "build-output"
    obj_unlinked = artifact(run_root, "build/standalone.c.o", ELF, "object_file")
    obj_unlinked["reference"]["artifact_origin"] = "build-output"
    archive_id = LogicalIdentity.derive(
        EntityKind.LIBRARY, SNAPSHOT, {"name": "libfc_server.a"},
    )

    # Build catalog shard with transitive LINKS_INTO: obj_linked -> libfc_server.a -> exe
    shard_path = run_root / "data" / "indices" / "artifacts" / "links.sqlite"
    builder = IndexBuilder(
        shard_path, name="artifacts", fingerprint="c" * 64,
        target_snapshot=SNAPSHOT, shard_id="catalog-links",
    )
    for item in (exe, obj_linked, obj_unlinked):
        ref_data = item["reference"]
        builder.add_entity(EntityRecord(
            LogicalIdentity.parse(item["artifact_identity"]), ref_data["sha256"],
            ref_data["workspace_path"], "", ref_data,
        ))
    builder.add_entity(EntityRecord(archive_id, "0" * 64, "build/libfc_server.a", "", {"kind": "static_library"}))
    builder.add_relation(RelationRecord(
        RelationKind.LINKS_INTO, obj_linked["artifact_identity"], archive_id.value, True, 1.0,
    ))
    builder.add_relation(RelationRecord(
        RelationKind.LINKS_INTO, archive_id.value, exe["artifact_identity"], True, 1.0,
    ))
    builder.add_coverage("fixture", "complete")
    art_index = IndexIdentity(
        "artifacts", INDEX_SCHEMA, builder.build(), "c" * 64,
        shard_path.relative_to(run_root).as_posix(), {}, (), "catalog-links",
    )

    src = b"int a() { return 1; }\nint b() { return 2; }\nint c() { return 3; }\n"
    checksum = hashlib.md5(src).hexdigest()
    src_index = source_shard(run_root, src, path="server/srv_main.c")

    seen_paths: list[str] = []

    def fake_reader(binary_path: Path, *args, **kwargs) -> Extraction:
        seen_paths.append(str(binary_path))
        if len(seen_paths) == 1:
            # Oversized single CU (> _MAX_ENTITIES_PER_SHARD = 4) requiring CU split with co-location!
            return extracted((
                SymbolRecord("cu:1", RecordKind.COMPILATION_UNIT, "server/srv_main.c",
                             source=SourceSpan("server/srv_main.c", 1, checksum=checksum, checksum_kind="md5")),
                SymbolRecord("fn:a", RecordKind.SYMBOL, "a", (AddressRange(0x1000, 0x1010),),
                             SourceSpan("server/srv_main.c", 1, checksum=checksum, checksum_kind="md5"), "cu:1"),
                SymbolRecord("fn:b", RecordKind.SYMBOL, "b", (AddressRange(0x2000, 0x2010),),
                             SourceSpan("server/srv_main.c", 2, checksum=checksum, checksum_kind="md5"), "cu:1"),
                SymbolRecord("line:a", RecordKind.SOURCE_RANGE, ranges=(AddressRange(0x1000, 0x1008),),
                             source=SourceSpan("server/srv_main.c", 1, checksum=checksum, checksum_kind="md5"),
                             parent_key="cu:1"),
                SymbolRecord("line:b", RecordKind.SOURCE_RANGE, ranges=(AddressRange(0x2000, 0x2008),),
                             source=SourceSpan("server/srv_main.c", 2, checksum=checksum, checksum_kind="md5"),
                             parent_key="cu:1"),
            ))
        return extracted((
            SymbolRecord("cu:u", RecordKind.COMPILATION_UNIT, "server/srv_main.c",
                         source=SourceSpan("server/srv_main.c", 3, checksum=checksum, checksum_kind="md5")),
            SymbolRecord("fn:c", RecordKind.SYMBOL, "c", (AddressRange(0x3000, 0x3010),),
                         SourceSpan("server/srv_main.c", 3, checksum=checksum, checksum_kind="md5"), "cu:u"),
        ))

    job = build_job(extractor=fake_reader)
    # Pass object files BEFORE executable in input list; _accepted_inputs sorts deliverables first,
    # or here we verify _extract skips obj_linked once exe is indexed while still indexing obj_unlinked!
    decision = decide(
        monkeypatch, job, context,
        accepted_inputs([exe, obj_linked, obj_unlinked], manifest(run_root, [src_index, art_index])),
    )
    result = handlers(job)["extract.clang_dwarf"](unit(context, "extract.clang_dwarf", {"decide.target": decision}))
    assert result["terminal_status"] == "SUCCEEDED" and result["gaps"] == []
    # Only exe and obj_unlinked invoked the reader; obj_linked was skipped via transitive LINKS_INTO!
    assert len(seen_paths) == 2
    assert len(result["indexes"]) >= 2

    # Verify every split shard containing fn:a or fn:b also co-locates its overlapping line record and cu:1!
    found_fn_shards = 0
    for idx_meta in result["indexes"]:
        single = {**result, "indexes": [idx_meta]}
        with shard(context, single) as db:
            keys = {row[0] for row in db.execute("SELECT native_key FROM debug_symbol_records").fetchall()}
            if "fn:a" in keys:
                assert {"cu:1", "line:a"} <= keys
                found_fn_shards += 1
            if "fn:b" in keys:
                assert {"cu:1", "line:b"} <= keys
                found_fn_shards += 1
    assert found_fn_shards == 2
