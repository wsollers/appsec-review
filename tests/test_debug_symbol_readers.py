"""Offline format readers: genuine tool fixtures and fail-closed boundaries."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

import pytest

from appsec_review.config.compiler_target import CompilerTarget
from appsec_review.debug_symbols.contract import RecordKind
from appsec_review.debug_symbols.readers import extract_symbols


FIXTURES = Path(__file__).parent / "fixtures" / "debug_symbols"


def settings(tmp_path: Path, tool: str = "llvm_dwarfdump", **changes):
    executable = tmp_path / "approved-tool"
    executable.write_bytes(b"test executable identity, never executed")
    result = {
        "max_input_bytes": 1_000_000,
        "max_output_bytes": 2_000_000,
        "max_records": 10_000,
        "max_depth": 128,
        "timeout_seconds": 5,
        "tools": {tool: {"path": str(executable), "sha256": hashlib.sha256(executable.read_bytes()).hexdigest()}},
    }
    result.update(changes)
    return result


def fixture_runner(name: str):
    def run(argv, *, timeout_seconds, max_output_bytes):
        assert timeout_seconds > 0 and max_output_bytes > 0
        assert all(isinstance(arg, str) for arg in argv)
        return (FIXTURES / name).read_bytes()
    return run


def test_genuine_embedded_dwarf_families(tmp_path):
    result = extract_symbols(
        FIXTURES / "tiny.elf", None, target=CompilerTarget.CLANG,
        settings=settings(tmp_path), runner=fixture_runner("tiny.dwarf.txt"),
    )
    kinds = {record.kind for record in result.records}
    assert {RecordKind.SYMBOL, RecordKind.TYPE_LAYOUT, RecordKind.SOURCE_RANGE,
            RecordKind.COMPILATION_UNIT} <= kinds
    pair = next(record for record in result.records if record.kind is RecordKind.TYPE_LAYOUT and record.name == "Pair")
    assert pair.data["byte_size"] == 16
    assert [(member["name"], member["offset"]) for member in pair.data["members"]] == [("left", 0), ("right", 8)]
    entry = next(record for record in result.records if record.kind is RecordKind.SYMBOL and record.name == "entry")
    assert entry.ranges and entry.data["signature"]
    assert all(record.source is None or record.data.get("source_binding") != "exact" for record in result.records)
    assert result.producer == "llvm_dwarfdump"
    again = extract_symbols(FIXTURES / "tiny.elf", None, target=CompilerTarget.CLANG,
                            settings=settings(tmp_path), runner=fixture_runner("tiny.dwarf.txt"))
    assert again == result


def test_genuine_native_pdb_families_and_rva(tmp_path):
    result = extract_symbols(
        FIXTURES / "tiny.exe", FIXTURES / "tiny.pdb", target=CompilerTarget.MSVC,
        settings=settings(tmp_path, "llvm_pdbutil"), runner=fixture_runner("tiny.pdb.yaml"),
    )
    kinds = {record.kind for record in result.records}
    assert {RecordKind.SYMBOL, RecordKind.TYPE_LAYOUT, RecordKind.SOURCE_RANGE,
            RecordKind.COMPILATION_UNIT} <= kinds
    entry = next(record for record in result.records if record.kind is RecordKind.SYMBOL and record.name == "entry")
    assert entry.ranges[0].start >= 0x1000
    assert entry.ranges[0].end < 2**32
    pair = next(record for record in result.records if record.kind is RecordKind.TYPE_LAYOUT and record.name == "Pair")
    assert pair.data["byte_size"] == 16
    assert [member["offset"] for member in pair.data["members"]] == [0, 8]
    assert result.producer == "llvm_pdbutil"


@pytest.mark.parametrize("target,binary,debug", [
    (CompilerTarget.CLANG, "tiny.elf", None),
    (CompilerTarget.MSVC, "tiny.exe", "tiny.pdb"),
])
def test_missing_tool_is_gap_without_records(tmp_path, target, binary, debug):
    result = extract_symbols(FIXTURES / binary, FIXTURES / debug if debug else None,
                            target=target, settings={"tools": {}})
    assert result.records == ()
    assert "tool_unavailable" in result.gaps


def test_pdb_guid_mismatch_never_invokes_tool(tmp_path):
    data = bytearray((FIXTURES / "tiny.exe").read_bytes())
    rsds = data.index(b"RSDS")
    data[rsds + 4] ^= 1
    binary = tmp_path / "other.exe"
    binary.write_bytes(data)
    def forbidden(*args, **kwargs):
        pytest.fail("unverified symbols reached exporter")
    result = extract_symbols(binary, FIXTURES / "tiny.pdb", target=CompilerTarget.MSVC,
                            settings=settings(tmp_path, "llvm_pdbutil"), runner=forbidden)
    assert result.records == ()
    assert "pdb_identity_mismatch" in result.gaps


def test_output_limit_discards_all_records(tmp_path):
    result = extract_symbols(FIXTURES / "tiny.elf", None, target=CompilerTarget.CLANG,
                            settings=settings(tmp_path, max_output_bytes=16),
                            runner=fixture_runner("tiny.dwarf.txt"))
    assert not result.records
    assert "output_limit" in result.gaps


def test_pinned_executable_drift_is_refused(tmp_path):
    config = settings(tmp_path)
    Path(config["tools"]["llvm_dwarfdump"]["path"]).write_bytes(b"changed")
    result = extract_symbols(FIXTURES / "tiny.elf", None, target=CompilerTarget.CLANG,
                            settings=config, runner=lambda *a, **k: pytest.fail("executed unpinned tool"))
    assert result.records == ()
    assert "tool_identity_mismatch" in result.gaps


def test_compiler_selector_is_not_inferred_from_extension(tmp_path):
    with pytest.raises(ValueError):
        extract_symbols(FIXTURES / "tiny.elf", None, target="clang", settings=settings(tmp_path))


@pytest.mark.parametrize("data", [b"", b"\x7fELF", b"MZ" + bytes(63), b"garbage"])
def test_malformed_content_is_gap(tmp_path, data):
    binary = tmp_path / "pretend.elf"
    binary.write_bytes(data)
    result = extract_symbols(binary, None, target=CompilerTarget.CLANG, settings=settings(tmp_path))
    assert not result.records and result.gaps


def test_separate_dwarf_build_id_and_debuglink(tmp_path):
    result = extract_symbols(FIXTURES / "stripped.elf", FIXTURES / "tiny.debug",
                            target=CompilerTarget.CLANG, settings=settings(tmp_path),
                            runner=fixture_runner("tiny.dwarf.txt"))
    assert any(record.kind is RecordKind.SYMBOL for record in result.records)
    assert not any("mismatch" in gap for gap in result.gaps)


def test_wrong_build_id_is_not_name_pairing(tmp_path):
    result = extract_symbols(FIXTURES / "stripped.elf", FIXTURES / "optimized.elf",
                            target=CompilerTarget.CLANG, settings=settings(tmp_path),
                            runner=lambda *a, **k: pytest.fail("unverified pair exported"))
    assert result.records == () and "elf_build_id_mismatch" in result.gaps


def test_debuglink_checksum_failure_even_with_matching_build_id(tmp_path):
    debug = tmp_path / "tiny.debug"
    debug.write_bytes((FIXTURES / "tiny.debug").read_bytes() + b"changed")
    result = extract_symbols(FIXTURES / "stripped.elf", debug, target=CompilerTarget.CLANG,
                            settings=settings(tmp_path), runner=lambda *a, **k: pytest.fail("bad CRC accepted"))
    assert result.records == () and "elf_debuglink_mismatch" in result.gaps


def test_pdb_age_mismatch_is_refused(tmp_path):
    data = bytearray((FIXTURES / "tiny.exe").read_bytes())
    struct.pack_into("<I", data, data.index(b"RSDS") + 20, 2)
    binary = tmp_path / "wrong-age.exe"
    binary.write_bytes(data)
    result = extract_symbols(binary, FIXTURES / "tiny.pdb", target=CompilerTarget.MSVC,
                            settings=settings(tmp_path, "llvm_pdbutil"),
                            runner=lambda *a, **k: pytest.fail("bad age accepted"))
    assert result.records == () and "pdb_identity_mismatch" in result.gaps


@pytest.mark.parametrize("target,binary,debug,output", [
    (CompilerTarget.CLANG, "inline.elf", None, "inline.dwarf.txt"),
    (CompilerTarget.MSVC, "inline.exe", "inline.pdb", "inline.pdb.yaml"),
])
def test_genuine_optimized_inline_ancestry(tmp_path, target, binary, debug, output):
    result = extract_symbols(FIXTURES / binary, FIXTURES / debug if debug else None, target=target,
                            settings=settings(tmp_path, "llvm_dwarfdump" if target is CompilerTarget.CLANG else "llvm_pdbutil"),
                            runner=fixture_runner(output))
    frames = [record for record in result.records if record.kind is RecordKind.INLINE_FRAME]
    assert len(frames) == 1 and frames[0].name == "add"
    parent = next(record for record in result.records if record.key == frames[0].parent_key)
    assert parent.name == "entry" and parent.kind is RecordKind.SYMBOL
    assert frames[0].source is not None
    if target is CompilerTarget.CLANG:
        assert frames[0].ranges
    else:
        assert [(interval.start, interval.end) for interval in frames[0].ranges] == [(0x1000, 0x100f)]
        assert "inline_ranges_unavailable" not in result.gaps
    assert "optimized_debug_information" in result.gaps


@pytest.mark.parametrize("target,binary,debug,output,source", [
    (CompilerTarget.CLANG, "tiny.elf", None, "tiny.dwarf.txt", "tiny.c"),
    (CompilerTarget.MSVC, "tiny.exe", "tiny.pdb", "tiny.pdb.yaml", "tiny.c"),
])
def test_recorded_checksum_is_preserved_without_source_authority(tmp_path, target, binary, debug, output, source):
    result = extract_symbols(FIXTURES / binary, FIXTURES / debug if debug else None, target=target,
                            settings=settings(tmp_path, "llvm_dwarfdump" if target is CompilerTarget.CLANG else "llvm_pdbutil"),
                            runner=fixture_runner(output))
    rows = [record for record in result.records if record.kind is RecordKind.SOURCE_RANGE]
    assert rows and all(record.source.checksum_kind == "md5" for record in rows)
    assert all(record.source.checksum == hashlib.md5((FIXTURES / source).read_bytes()).hexdigest() for record in rows)
    assert all(record.data["source_binding"] == "path_only" for record in rows)


def test_recorded_external_source_path_is_never_opened(tmp_path, monkeypatch):
    output = (FIXTURES / "tiny.dwarf.txt").read_text().replace("fixture/tests/fixtures/debug_symbols/tiny.c",
                                                            "Z:/private/never-open.c")
    real_open = Path.open
    def checked_open(path, *args, **kwargs):
        assert "never-open" not in str(path)
        return real_open(path, *args, **kwargs)
    monkeypatch.setattr(Path, "open", checked_open)
    result = extract_symbols(FIXTURES / "tiny.elf", None, target=CompilerTarget.CLANG,
                            settings=settings(tmp_path), runner=lambda *a, **k: output)
    assert result.records and any(record.source and "never-open" in record.source.path for record in result.records)


def test_full_64_bit_half_open_dwarf_addresses(tmp_path):
    text = (FIXTURES / "tiny.dwarf.txt").read_text()
    text = re.sub(r"0x000000000040([0-9a-f]{4})", r"0xf00000000040\1", text)
    result = extract_symbols(FIXTURES / "tiny.elf", None, target=CompilerTarget.CLANG,
                            settings=settings(tmp_path), runner=lambda *a, **k: text)
    entry = next(record for record in result.records if record.name == "entry")
    assert entry.ranges[0].start == 0xf000000000401000
    assert entry.ranges[0].end == 0xf00000000040102f
    assert entry.ranges[0].end - entry.ranges[0].start == 47


@pytest.mark.parametrize("name,value,gap", [
    ("max_input_bytes", 16, "input_limit"),
    ("max_records", 1, "record_limit"),
    ("max_depth", 1, "depth_limit"),
])
def test_resource_limits_publish_no_partial_records(tmp_path, name, value, gap):
    result = extract_symbols(FIXTURES / "tiny.elf", None, target=CompilerTarget.CLANG,
                            settings=settings(tmp_path, **{name: value}), runner=fixture_runner("tiny.dwarf.txt"))
    assert not result.records and gap in result.gaps


@pytest.mark.parametrize("name,value", [("max_records", 0), ("max_depth", 257),
                                      ("timeout_seconds", float("nan")), ("max_output_bytes", True)])
def test_bad_central_limits_fail_validation(tmp_path, name, value):
    with pytest.raises(ValueError):
        extract_symbols(FIXTURES / "tiny.elf", None, target=CompilerTarget.CLANG,
                        settings=settings(tmp_path, **{name: value}))


@pytest.mark.parametrize("error,gap", [(subprocess.TimeoutExpired("private-path", 1), "tool_timeout"),
                                      (subprocess.CalledProcessError(1, "secret-path", b"secret output"), "tool_failed")])
def test_tool_failure_has_no_private_detail(tmp_path, error, gap):
    def fail(*args, **kwargs):
        raise error
    result = extract_symbols(FIXTURES / "tiny.elf", None, target=CompilerTarget.CLANG,
                            settings=settings(tmp_path), runner=fail)
    assert not result.records and result.gaps == (gap,)
    assert "secret" not in repr(result) and "private" not in repr(result)


def test_changed_input_during_export_is_refused(tmp_path):
    binary = tmp_path / "mutable"
    binary.write_bytes((FIXTURES / "tiny.elf").read_bytes())
    def mutate(*args, **kwargs):
        binary.write_bytes(binary.read_bytes() + b"mutation")
        return (FIXTURES / "tiny.dwarf.txt").read_bytes()
    result = extract_symbols(binary, None, target=CompilerTarget.CLANG, settings=settings(tmp_path), runner=mutate)
    assert not result.records and "input_identity_changed" in result.gaps


def test_pdb_yaml_alias_refused(tmp_path):
    output = (FIXTURES / "tiny.pdb.yaml").read_text().replace("StringTable:", "Aliased: &a [1]\nAlias: *a\nStringTable:")
    result = extract_symbols(FIXTURES / "tiny.exe", FIXTURES / "tiny.pdb", target=CompilerTarget.MSVC,
                            settings=settings(tmp_path, "llvm_pdbutil"), runner=lambda *a, **k: output)
    assert not result.records and "pdb_yaml_alias_refused" in result.gaps


@pytest.mark.parametrize(("target_key", "replacement", "expected_gap"), [
    ("StringTable:", "StringTable:\n  - !!python/name:os.system ''", "malformed_tool_output"),
    ("PdbStream:", "PdbStream: !EvilSubsection", "unsupported_pdb_yaml_tag"),
    ("StringTable:", "StringTable:\n  - 'a'\nStringTable:", "malformed_tool_output"),
])
def test_pdb_yaml_rejects_unsafe_unknown_tags_and_duplicate_keys(tmp_path, target_key, replacement, expected_gap):
    output = (FIXTURES / "tiny.pdb.yaml").read_text().replace(target_key, replacement, 1)
    result = extract_symbols(
        FIXTURES / "tiny.exe", FIXTURES / "tiny.pdb", target=CompilerTarget.MSVC,
        settings=settings(tmp_path, "llvm_pdbutil"), runner=lambda *a, **k: output,
    )
    assert not result.records and expected_gap in result.gaps


@pytest.mark.parametrize("target,output", [
    (CompilerTarget.CLANG, "tiny.dwarf.txt"),
    (CompilerTarget.MSVC, "tiny.pdb.yaml"),
])
def test_truncated_export_is_not_partial_success(tmp_path, target, output):
    text = (FIXTURES / output).read_text()
    text = text[:len(text) // 2]
    result = extract_symbols(
        FIXTURES / ("tiny.elf" if target is CompilerTarget.CLANG else "tiny.exe"),
        None if target is CompilerTarget.CLANG else FIXTURES / "tiny.pdb", target=target,
        settings=settings(tmp_path, "llvm_dwarfdump" if target is CompilerTarget.CLANG else "llvm_pdbutil"),
        runner=lambda *a, **k: text,
    )
    assert not result.records and "malformed_tool_output" in result.gaps


def test_bounded_subprocess_runner_is_real(tmp_path):
    from appsec_review.debug_symbols.readers import _run
    assert _run([sys.executable, "-c", "print('ok')"], timeout_seconds=5, max_output_bytes=100).strip() == b"ok"
    from appsec_review.debug_symbols._reader_binary import ReaderFailure
    with pytest.raises(ReaderFailure, match="output_limit"):
        _run([sys.executable, "-c", "print('x'*1000000)"], timeout_seconds=5, max_output_bytes=100)
    with pytest.raises(ReaderFailure, match="tool_timeout"):
        _run([sys.executable, "-c", "import time; time.sleep(2)"], timeout_seconds=0.1, max_output_bytes=100)


@pytest.mark.parametrize("target,binary,debug,output", [
    (CompilerTarget.CLANG, "tiny.elf", None, "tiny.dwarf.txt"),
    (CompilerTarget.MSVC, "tiny.exe", "tiny.pdb", "tiny.pdb.yaml"),
])
def test_private_source_and_compilation_paths_stay_out_of_data(tmp_path, target, binary, debug, output):
    text = (FIXTURES / output).read_text().replace("fixture", "private-tenant-location")
    result = extract_symbols(
        FIXTURES / binary, FIXTURES / debug if debug else None, target=target,
        settings=settings(tmp_path, "llvm_dwarfdump" if target is CompilerTarget.CLANG else "llvm_pdbutil"),
        runner=lambda *a, **k: text,
    )
    assert result.records
    for record in result.records:
        assert "private-tenant-location" not in json.dumps(record.data)
        assert not record.name.startswith(("/", "\\"))
    assert any("sha256" in str(record.data) for record in result.records if record.kind is RecordKind.COMPILATION_UNIT)


def test_pdb_yaml_duplicate_identity_refused(tmp_path):
    text = (FIXTURES / "tiny.pdb.yaml").read_text().replace("  Age:             1", "  Age:             1\n  Age:             1", 1)
    result = extract_symbols(FIXTURES / "tiny.exe", FIXTURES / "tiny.pdb", target=CompilerTarget.MSVC,
                            settings=settings(tmp_path, "llvm_pdbutil"), runner=lambda *a, **k: text)
    assert not result.records and "malformed_tool_output" in result.gaps


def test_public_only_pdb_reports_missing_families(tmp_path):
    import yaml
    from appsec_review.debug_symbols._reader_pdb import _document
    document = _document((FIXTURES / "tiny.pdb.yaml").read_text(), {"max_records": 10000, "max_depth": 128})
    for section in ("TpiStream", "IpiStream"):
        document.pop(section)
    document["DbiStream"]["Modules"] = []
    output = yaml.safe_dump(document, explicit_start=True, explicit_end=True)
    result = extract_symbols(FIXTURES / "tiny.exe", FIXTURES / "tiny.pdb", target=CompilerTarget.MSVC,
                            settings=settings(tmp_path, "llvm_pdbutil"), runner=lambda *a, **k: output)
    assert len(result.records) == 1 and result.records[0].name == "entry"
    assert not result.records[0].ranges and result.records[0].data["rva"] == 0x1000
    assert {"type_layouts_unavailable", "source_ranges_unavailable",
            "compilation_units_unavailable", "function_ranges_unavailable"} <= set(result.gaps)


def test_mixed_pdb_retains_public_names_without_inventing_ranges(tmp_path):
    import yaml
    from appsec_review.debug_symbols._reader_pdb import _document
    document = _document((FIXTURES / "msvc-inline.pdb.yaml").read_text(),
                         {"max_records": 10000, "max_depth": 128})
    publics = document["PublicsStream"]["Records"]
    entry = next(item for item in publics if item["PublicSym32"]["Name"] == "entry")
    alias = {**entry, "PublicSym32": {**entry["PublicSym32"], "Name": "public_function_alias"}}
    publics.extend([alias, dict(alias)])
    class NoAliases(yaml.SafeDumper):
        def ignore_aliases(self, data):
            return True
    output = yaml.dump(document, Dumper=NoAliases, explicit_start=True, explicit_end=True)
    result = extract_symbols(FIXTURES / "msvc-inline.exe", FIXTURES / "msvc-inline.pdb",
                             target=CompilerTarget.MSVC, settings=settings(tmp_path, "llvm_pdbutil"),
                             runner=lambda *a, **k: output)
    assert result.records, result.gaps
    symbols = [record for record in result.records if record.kind is RecordKind.SYMBOL]
    assert sorted(record.name for record in symbols) == ["entry", "global_pair", "public_function_alias"]
    private = next(record for record in symbols if record.name == "entry")
    assert private.ranges and not private.data.get("public_only")
    for record in symbols:
        if record.name != "entry":
            assert record.data["public_only"] is True
            assert record.data["signature"] is None and not record.ranges
            public = next(item["PublicSym32"] for item in publics if item["PublicSym32"]["Name"] == record.name)
            from appsec_review.debug_symbols._reader_binary import pe
            image = pe((FIXTURES / "msvc-inline.exe").read_bytes(), 10000)
            assert record.data["rva"] == image.rva(public["Segment"], public["Offset"], 0)
    assert "public_symbols_have_no_lengths_or_signatures" in result.gaps


@pytest.mark.parametrize("dynamic", [False, True])
def test_dwarf_array_element_and_dimension_facts_are_not_silently_discarded(tmp_path, dynamic):
    dimension = "DW_OP_fbreg -8" if dynamic else "3"
    array = f"""
0x00001000:   DW_TAG_array_type
                DW_AT_type (0x00000023 "int")
                DW_AT_byte_size (12)
0x00001001:     DW_TAG_subrange_type
                  DW_AT_lower_bound (1)
                  DW_AT_count ({dimension})
0x00001002:     NULL
"""
    text = (FIXTURES / "tiny.dwarf.txt").read_text().replace("0x0000007e:   NULL", array)
    result = extract_symbols(FIXTURES / "tiny.elf", None, target=CompilerTarget.CLANG,
                             settings=settings(tmp_path), runner=lambda *a, **k: text)
    record = next(row for row in result.records if row.key == "dwarf:info:0000000000001000")
    assert record.data["element_type"] == "int" and record.data["element_type_offset"] == 0x23
    assert record.data["dimensions"] == [{"lower_bound": 1, "upper_bound": None,
                                          "count": None if dynamic else 3}]
    assert ("array_dimensions_unavailable" in result.gaps) is dynamic


def test_pdb_array_retains_element_index_and_size_without_inventing_dimensions(tmp_path):
    import yaml
    from appsec_review.debug_symbols._reader_pdb import _document
    document = _document((FIXTURES / "tiny.pdb.yaml").read_text(), {"max_records": 10000, "max_depth": 128})
    index = 0x1000 + len(document["TpiStream"]["Records"])
    document["TpiStream"]["Records"].append({
        "Kind": "LF_ARRAY", "Array": {"ElementType": 0x74, "IndexType": 0x75, "Size": 12, "Name": ""}})
    text = yaml.safe_dump(document, explicit_start=True, explicit_end=True)
    result = extract_symbols(FIXTURES / "tiny.exe", FIXTURES / "tiny.pdb", target=CompilerTarget.MSVC,
                             settings=settings(tmp_path, "llvm_pdbutil"), runner=lambda *a, **k: text)
    record = next(row for row in result.records if row.key == f"pdb:tpi:{index:08x}")
    assert record.data["element_type_index"] == 0x74 and record.data["element_type"] == "int"
    assert record.data["index_type_index"] == 0x75 and record.data["byte_size"] == 12
    assert record.data["dimensions"] is None and "array_dimensions_unavailable" in result.gaps


def test_dwarf_declaration_without_checksum_does_not_borrow_line_checksum(tmp_path):
    result = extract_symbols(FIXTURES / "tiny.elf", None, target=CompilerTarget.CLANG,
                             settings=settings(tmp_path), runner=fixture_runner("tiny.dwarf.txt"))
    entry = next(row for row in result.records if row.kind is RecordKind.SYMBOL and row.name == "entry")
    lines = [row for row in result.records if row.kind is RecordKind.SOURCE_RANGE]
    assert entry.source and entry.source.checksum is None and entry.source.checksum_kind is None
    assert lines and all(row.source.checksum for row in lines)


def test_dwarf_shared_line_table_does_not_invent_unique_compilation_unit_ownership(tmp_path):
    text = (FIXTURES / "tiny.dwarf.txt").read_text().replace("0x0000007e:   NULL", """
0x00001000: DW_TAG_compile_unit
              DW_AT_name ("other.c")
              DW_AT_stmt_list (0x00000000)
""")
    result = extract_symbols(FIXTURES / "tiny.elf", None, target=CompilerTarget.CLANG,
                             settings=settings(tmp_path), runner=lambda *a, **k: text)
    lines = [row for row in result.records if row.kind is RecordKind.SOURCE_RANGE]
    assert lines and all(row.parent_key is None for row in lines)
    assert all(row.source.checksum for row in lines)
    assert "source_range_compilation_unit_ambiguous" in result.gaps


def test_unsupported_pdb_subsection_is_named_gap_not_evaluated(tmp_path):
    output = (FIXTURES / "tiny.pdb.yaml").read_text().replace(
        "      Subsections:", "      Subsections:\n        - !Unknown\n          Value: 'https://private/source-server?cmd=do-not-execute'", 1)
    result = extract_symbols(FIXTURES / "tiny.exe", FIXTURES / "tiny.pdb", target=CompilerTarget.MSVC,
                            settings=settings(tmp_path, "llvm_pdbutil"), runner=lambda *a, **k: output)
    assert result.records and "pdb_subsection_unsupported" in result.gaps
    assert "private/source" not in repr(result)


def test_optimized_out_variables_are_not_invented(tmp_path):
    result = extract_symbols(FIXTURES / "optimized.elf", None, target=CompilerTarget.CLANG,
                            settings=settings(tmp_path), runner=fixture_runner("optimized.dwarf.txt"))
    assert result.records
    assert "location_expressions_not_evaluated" in result.gaps
    assert all(record.name != "p" for record in result.records)


@pytest.mark.parametrize("output", [
    "---\nPdbStream: []\n...\n",
    "---\nPdbStream: {Age: 1, Guid: ''}\nDbiStream: []\n...\n",
    "---\nPdbStream: {Age: 1, Guid: '{ABE8BD73-C161-3D95-4C4C-44205044422E}'}\nTpiStream: []\n...\n",
    "---\nPdbStream: {Age: 1, Guid: '{ABE8BD73-C161-3D95-4C4C-44205044422E}'}\nDbiStream: {Modules: [null]}\n...\n",
], ids=["empty-pdb-stream", "invalid-dbi-stream", "invalid-tpi-stream", "null-module"])
def test_malformed_pdb_nested_schema_cannot_escape_reader(tmp_path, output):
    result = extract_symbols(FIXTURES / "tiny.exe", FIXTURES / "tiny.pdb", target=CompilerTarget.MSVC,
                            settings=settings(tmp_path, "llvm_pdbutil"), runner=lambda *a, **k: output)
    assert not result.records and result.gaps


def test_malformed_dwarf_interval_is_gap(tmp_path):
    text = (FIXTURES / "inline.dwarf.txt").read_text().replace(
        "DW_AT_high_pc\t(0x000000000040100f)", "DW_AT_ranges\t(0x00\n [0x100, 0x10))", 1)
    result = extract_symbols(FIXTURES / "inline.elf", None, target=CompilerTarget.CLANG,
                            settings=settings(tmp_path), runner=lambda *a, **k: text)
    assert not result.records and "malformed_tool_output" in result.gaps


def test_name_only_elf_companion_is_not_identity(tmp_path):
    binary = tmp_path / "same-name"
    debug = tmp_path / "same-name.debug"
    binary.write_bytes((FIXTURES / "tiny.elf").read_bytes().replace(b"GNU\0", b"NONE"))
    debug.write_bytes((FIXTURES / "tiny.debug").read_bytes().replace(b"GNU\0", b"NONE"))
    result = extract_symbols(binary, debug, target=CompilerTarget.CLANG, settings=settings(tmp_path),
                            runner=lambda *a, **k: pytest.fail("name-paired symbols"))
    assert not result.records and "elf_pairing_unavailable" in result.gaps


def test_ambiguous_pe_identity_is_refused(tmp_path):
    data = bytearray((FIXTURES / "tiny.exe").read_bytes())
    header = struct.unpack_from("<I", data, 60)[0]
    optional_size = struct.unpack_from("<H", data, header + 20)[0]
    optional = header + 24
    directory = optional + 112 + 6 * 8
    original_rva, _ = struct.unpack_from("<II", data, directory)
    sections = header + 24 + optional_size
    for index in range(struct.unpack_from("<H", data, header + 6)[0]):
        base = sections + index * 40
        _, va, raw_size, raw = struct.unpack_from("<IIII", data, base + 8)
        if va <= original_rva < va + raw_size:
            original = bytes(data[raw + original_rva - va:raw + original_rva - va + 28])
            location = raw + raw_size - 56
            data[location:location + 56] = original * 2
            struct.pack_into("<II", data, directory, va + raw_size - 56, 56)
            break
    binary = tmp_path / "ambiguous.exe"
    binary.write_bytes(data)
    result = extract_symbols(binary, FIXTURES / "tiny.pdb", target=CompilerTarget.MSVC,
                            settings=settings(tmp_path, "llvm_pdbutil"),
                            runner=lambda *a, **k: pytest.fail("ambiguous PDB identity accepted"))
    assert not result.records and "ambiguous_codeview_identity" in result.gaps


def test_exported_pdb_identity_cannot_drift(tmp_path):
    output = (FIXTURES / "tiny.pdb.yaml").read_text().replace("ABE8BD73", "ABE8BD74")
    result = extract_symbols(FIXTURES / "tiny.exe", FIXTURES / "tiny.pdb", target=CompilerTarget.MSVC,
                            settings=settings(tmp_path, "llvm_pdbutil"), runner=lambda *a, **k: output)
    assert not result.records and "pdb_export_identity_mismatch" in result.gaps


def test_raw_tool_output_does_not_count_as_records(tmp_path):
    for output in (b"nothing", b"\xff", b"fatal: private source-path compiler detail"):
        result = extract_symbols(FIXTURES / "tiny.elf", None, target=CompilerTarget.CLANG,
                                settings=settings(tmp_path), runner=lambda *a, **k: output)
        assert not result.records and result.gaps == ("malformed_tool_output",)


def test_missing_pdb_is_explicit(tmp_path):
    result = extract_symbols(FIXTURES / "tiny.exe", None, target=CompilerTarget.MSVC,
                            settings=settings(tmp_path, "llvm_pdbutil"))
    assert not result.records and result.gaps == ("pdb_missing",)


def test_supplementary_dwarf_is_refused_before_any_external_lookup(tmp_path):
    binary = tmp_path / "supplementary.elf"
    binary.write_bytes((FIXTURES / "tiny.elf").read_bytes().replace(b".debug_str\0", b".debug_sup\0"))
    result = extract_symbols(binary, None, target=CompilerTarget.CLANG, settings=settings(tmp_path),
                            runner=lambda *a, **k: pytest.fail("supplementary lookup reached exporter"))
    assert not result.records and "dwarf_supplementary_unavailable" in result.gaps


@pytest.mark.parametrize("address,contained", [(0xfff, False), (0x1000, True), (0x100e, True),
                                               (0x100f, False), (0x1010, False)])
def test_genuine_pdb_inline_address_boundaries(tmp_path, address, contained):
    result = extract_symbols(FIXTURES / "inline.exe", FIXTURES / "inline.pdb",
                            target=CompilerTarget.MSVC, settings=settings(tmp_path, "llvm_pdbutil"),
                            runner=fixture_runner("inline.pdb.yaml"))
    frames = [record for record in result.records if record.kind is RecordKind.INLINE_FRAME
              and any(interval.start <= address < interval.end for interval in record.ranges)]
    assert bool(frames) is contained
    assert not any("inline_ranges" in gap for gap in result.gaps)
    if frames:
        assert frames[0].name == "add"
        assert next(record for record in result.records if record.key == frames[0].parent_key).name == "entry"


def _mutated_inline_pdb(tmp_path, annotations):
    data = bytearray((FIXTURES / "inline.pdb").read_bytes())
    header = struct.pack("<HHIII", 18, 0x114d, 100, 224, 4098)
    position = data.index(header) + len(header)
    assert len(annotations) == 4
    data[position:position + 4] = annotations
    path = tmp_path / "mutated-inline.pdb"
    path.write_bytes(data)
    return path


@pytest.mark.parametrize("annotations,gap", [
    (b"\x0e\x00\x04\x0f", "inline_annotation_opcode_unsupported"),
    (b"\x0b\x00\x04\xc0", "inline_annotations_malformed"),
    (b"\x0b\x00\x04\x7f", "inline_annotation_address_invalid"),
    (b"\x0b\x00\x03\x0f", "inline_annotation_ranges_ambiguous"),
    (b"\x02\x01\x04\x0f", "inline_separated_code_unavailable"),
])
def test_native_inline_bad_annotations_keep_frame_but_no_guessed_ranges(tmp_path, annotations, gap):
    pdb = _mutated_inline_pdb(tmp_path, annotations)
    result = extract_symbols(FIXTURES / "inline.exe", pdb, target=CompilerTarget.MSVC,
                            settings=settings(tmp_path, "llvm_pdbutil"),
                            runner=fixture_runner("inline.pdb.yaml"))
    frame = next(record for record in result.records if record.kind is RecordKind.INLINE_FRAME)
    assert not frame.ranges and gap in result.gaps
    assert "inline_ranges_unavailable" in result.gaps
    assert any(record.kind is RecordKind.SYMBOL for record in result.records)


def test_native_inline_export_parent_mismatch_is_not_guessed(tmp_path):
    output = (FIXTURES / "inline.pdb.yaml").read_text().replace(
        "PtrParent:       100", "PtrParent:       101")
    result = extract_symbols(FIXTURES / "inline.exe", FIXTURES / "inline.pdb",
                            target=CompilerTarget.MSVC, settings=settings(tmp_path, "llvm_pdbutil"),
                            runner=lambda *a, **k: output)
    frame = next(record for record in result.records if record.kind is RecordKind.INLINE_FRAME)
    assert not frame.ranges and "inline_native_export_mismatch" in result.gaps


@pytest.mark.parametrize("annotations,expected", [
    (bytes.fromhex("0b00040f"), [(0, 15)]),
    (bytes.fromhex("010203040406"), [(2, 12)]),
    (bytes.fromhex("0b00040303020402"), [(0, 3), (5, 7)]),
    (bytes.fromhex("0c04020c0307"), [(2, 6), (9, 12)]),
    (bytes.fromhex("0b00060105000701080109010a020d04040f"), [(0, 15)]),
    (bytes.fromhex("0b00048080"), [(0, 128)]),
    (bytes.fromhex("0b0004c0004000"), [(0, 16384)]),
    (bytes.fromhex("0b00040f0000"), [(0, 15)]),
])
def test_codeview_decoder_common_unsigned_signed_and_combined_ops(annotations, expected):
    from appsec_review.debug_symbols._reader_codeview import decode_inline_ranges
    ranges = decode_inline_ranges(annotations, procedure_size=20000, max_records=100)
    assert [(interval.start, interval.end) for interval in ranges] == expected


@pytest.mark.parametrize("annotations,gap", [
    (b"\x0b", "inline_annotations_malformed"),
    (b"\x04\x80", "inline_annotations_malformed"),
    (b"\x04\xc0\x00", "inline_annotations_malformed"),
    (b"\x04\xe0\x00\x00\x00", "inline_annotations_malformed"),
    (bytes.fromhex("0b00040f0e"), "inline_annotation_opcode_unsupported"),
    (bytes.fromhex("0b00040f0001"), "inline_annotations_malformed"),
    (bytes.fromhex("0b00040f00000000"), "inline_annotations_malformed"),
    (bytes.fromhex("0b000400"), "inline_annotation_ranges_ambiguous"),
    (bytes.fromhex("0b00030f"), "inline_annotation_ranges_ambiguous"),
    (bytes.fromhex("0c08000c0801"), "inline_annotation_ranges_ambiguous"),
])
def test_codeview_decoder_rejects_malformed_and_ambiguous_ranges(annotations, gap):
    from appsec_review.debug_symbols._reader_codeview import decode_inline_ranges
    from appsec_review.debug_symbols._reader_binary import ReaderFailure
    with pytest.raises(ReaderFailure, match=gap):
        decode_inline_ranges(annotations, procedure_size=100, max_records=100)


def test_codeview_decoder_has_opcode_and_address_bounds():
    from appsec_review.debug_symbols._reader_codeview import decode_inline_ranges
    from appsec_review.debug_symbols._reader_binary import ReaderFailure
    with pytest.raises(ReaderFailure, match="record_limit"):
        decode_inline_ranges(bytes.fromhex("0b00040f"), procedure_size=100, max_records=1)
    with pytest.raises(ReaderFailure, match="inline_annotation_address_invalid"):
        decode_inline_ranges(bytes.fromhex("0b00040f"), procedure_size=14, max_records=100)


def test_native_inline_addresses_are_section_and_procedure_relative(tmp_path):
    data = bytearray((FIXTURES / "inline.pdb").read_bytes())
    header = struct.pack("<HHIIII", 46, 0x1110, 0, 228, 0, 16)
    position = data.index(header)
    assert struct.unpack_from("<I", data, position + 32)[0] == 0
    struct.pack_into("<I", data, position + 32, 32)
    pdb = tmp_path / "nonzero-procedure.pdb"
    pdb.write_bytes(data)
    output = (FIXTURES / "inline.pdb.yaml").read_text().replace(
        "FunctionType:    4104\n              Offset:          0",
        "FunctionType:    4104\n              Offset:          32",
    )
    result = extract_symbols(FIXTURES / "inline.exe", pdb, target=CompilerTarget.MSVC,
                            settings=settings(tmp_path, "llvm_pdbutil"), runner=lambda *a, **k: output)
    frame = next(record for record in result.records if record.kind is RecordKind.INLINE_FRAME)
    assert [(interval.start, interval.end) for interval in frame.ranges] == [(0x1020, 0x102f)]
    assert "inline_ranges_unavailable" not in result.gaps


def test_native_inline_procedure_export_mismatch_does_not_rebase_guess(tmp_path):
    output = (FIXTURES / "inline.pdb.yaml").read_text().replace(
        "FunctionType:    4104\n              Offset:          0",
        "FunctionType:    4104\n              Offset:          32",
    )
    result = extract_symbols(FIXTURES / "inline.exe", FIXTURES / "inline.pdb",
                            target=CompilerTarget.MSVC, settings=settings(tmp_path, "llvm_pdbutil"),
                            runner=lambda *a, **k: output)
    frame = next(record for record in result.records if record.kind is RecordKind.INLINE_FRAME)
    assert not frame.ranges and "inline_native_export_mismatch" in result.gaps


def test_native_inline_damaged_parent_pointer_is_not_followed(tmp_path):
    data = bytearray((FIXTURES / "inline.pdb").read_bytes())
    header = struct.pack("<HHIII", 18, 0x114d, 100, 224, 4098)
    position = data.index(header)
    struct.pack_into("<I", data, position + 4, 192)
    pdb = tmp_path / "bad-parent.pdb"
    pdb.write_bytes(data)
    result = extract_symbols(FIXTURES / "inline.exe", pdb, target=CompilerTarget.MSVC,
                            settings=settings(tmp_path, "llvm_pdbutil"),
                            runner=fixture_runner("inline.pdb.yaml"))
    frame = next(record for record in result.records if record.kind is RecordKind.INLINE_FRAME)
    assert not frame.ranges and "inline_native_parent_invalid" in result.gaps


def test_genuine_msvc_produced_pdb_types_functions_and_source_checksum(tmp_path):
    result = extract_symbols(
        FIXTURES / "msvc-tiny.exe", FIXTURES / "msvc-tiny.pdb",
        target=CompilerTarget.MSVC, settings=settings(tmp_path, "llvm_pdbutil"),
        runner=fixture_runner("msvc-tiny.pdb.yaml"),
    )
    kinds = {record.kind for record in result.records}
    assert {RecordKind.SYMBOL, RecordKind.TYPE_LAYOUT, RecordKind.SOURCE_RANGE,
            RecordKind.COMPILATION_UNIT} <= kinds
    pair = next(record for record in result.records if record.kind is RecordKind.TYPE_LAYOUT and record.name == "Pair")
    assert pair.data["byte_size"] == 16
    assert [(member["name"], member["offset"]) for member in pair.data["members"]] == [("left", 0), ("right", 8)]
    entry = next(record for record in result.records if record.kind is RecordKind.SYMBOL and record.name == "entry")
    assert entry.ranges and entry.data["signature"]["return_type"] == "int"
    assert any("Microsoft" in record.data.get("producer", "") for record in result.records
               if record.kind is RecordKind.COMPILATION_UNIT)
    rows = [record for record in result.records if record.kind is RecordKind.SOURCE_RANGE]
    assert rows and all(record.source is not None and record.source.checksum for record in rows)
    for row in rows:
        assert row.source.checksum == hashlib.new(row.source.checksum_kind, (FIXTURES / "tiny.c").read_bytes()).hexdigest()
        assert row.data["source_binding"] == "path_only"


def test_genuine_msvc_optimized_inline_ranges(tmp_path):
    result = extract_symbols(
        FIXTURES / "msvc-inline.exe", FIXTURES / "msvc-inline.pdb",
        target=CompilerTarget.MSVC, settings=settings(tmp_path, "llvm_pdbutil"),
        runner=fixture_runner("msvc-inline.pdb.yaml"),
    )
    frame = next(record for record in result.records if record.kind is RecordKind.INLINE_FRAME)
    assert frame.name == "add"
    assert [(interval.start, interval.end) for interval in frame.ranges] == [(0x1000, 0x100f)]
    assert frame.source.checksum_kind == "sha256"
    assert frame.source.checksum == hashlib.sha256((FIXTURES / "inline.c").read_bytes()).hexdigest()
    parent = next(record for record in result.records if record.key == frame.parent_key)
    assert parent.name == "entry" and parent.ranges[0].end == 0x1010
    assert "inline_ranges_unavailable" not in result.gaps
    assert "optimized_debug_information" in result.gaps
    assert any(interval.start <= 0x100e < interval.end for interval in frame.ranges)
    assert not any(interval.start <= 0x100f < interval.end for interval in frame.ranges)


@pytest.mark.parametrize("filename", ["msvc-tiny.exe", "msvc-tiny.pdb", "msvc-tiny.pdb.yaml",
                                      "msvc-inline.exe", "msvc-inline.pdb", "msvc-inline.pdb.yaml"])
def test_msvc_fixtures_contain_no_private_or_installed_host_paths(filename):
    data = (FIXTURES / filename).read_bytes().lower()
    for token in ("c:\\users\\", "c:/users/", ".copilot", "copilot-worktrees",
                  "c:\\program files", "c:/program files", "windows kits", "/home/", "/users/"):
        assert token.encode("utf-8") not in data
        assert token.encode("utf-16le") not in data
    if filename.endswith(".exe"):
        pdb = filename.removesuffix(".exe") + ".pdb"
        assert ("fixture\\" + pdb).encode() in data


def test_dwarf_v5_cpp_without_md5_composes_workspace_and_system_paths(tmp_path):
    dwarf_cpp = b"""file format elf64-x86-64

.debug_info contents:
0x00000000: Compile Unit: length = 0x00000060, format = DWARF32, version = 0x0005, unit_type = DW_UT_compile, abbr_offset = 0x0000, addr_size = 0x08

0x0000000c: DW_TAG_compile_unit
              DW_AT_producer	("Ubuntu clang version 18.1.3")
              DW_AT_language	(DW_LANG_C_plus_plus_14)
              DW_AT_name	("../src/request.cpp")
              DW_AT_stmt_list	(0x00000000)
              DW_AT_comp_dir	("/workspace/build")
              DW_AT_low_pc	(0x0000000000001000)
              DW_AT_high_pc	(0x0000000000001020)

0x00000020:   DW_TAG_subprogram
                DW_AT_low_pc	(0x0000000000001000)
                DW_AT_high_pc	(0x0000000000001010)
                DW_AT_name	("handle_request")
                DW_AT_decl_file	(0x01)
                DW_AT_decl_line	(12)

0x00000030:   DW_TAG_subprogram
                DW_AT_low_pc	(0x0000000000001010)
                DW_AT_high_pc	(0x0000000000001020)
                DW_AT_name	("basic_string")
                DW_AT_decl_file	(0x02)
                DW_AT_decl_line	(80)

0x00000040:   NULL

.debug_line contents:
debug_line[0x00000000]
include_directories[  0] = "/workspace/build"
include_directories[  1] = "../src"
include_directories[  2] = "/usr/include/c++/13"
file_names[  0]:
           name: "../src/request.cpp"
      dir_index: 0
file_names[  1]:
           name: "request.cpp"
      dir_index: 1
file_names[  2]:
           name: "string"
      dir_index: 2

Address            Line   Column File   ISA Discriminator OpIndex Flags
------------------ ------ ------ ------ --- ------------- ------- -------------
0x0000000000001000     12      5      1   0             0       0  is_stmt
0x0000000000001010     80      3      2   0             0       0  is_stmt
0x0000000000001020     80      3      2   0             0       0  end_sequence

.debug_ranges contents:

.debug_rnglists contents:
"""
    result = extract_symbols(
        FIXTURES / "tiny.elf", None, target=CompilerTarget.CLANG,
        settings=settings(tmp_path), runner=lambda *a, **k: dwarf_cpp,
    )
    cu = next(r for r in result.records if r.kind is RecordKind.COMPILATION_UNIT)
    assert cu.name == "request.cpp" and cu.source.path == "/workspace/build/../src/request.cpp"
    assert cu.source.checksum is None and cu.source.checksum_kind is None
    fn = next(r for r in result.records if r.kind is RecordKind.SYMBOL and r.name == "handle_request")
    assert fn.source.path == "/workspace/build/../src/request.cpp" and fn.source.line == 12
    std_fn = next(r for r in result.records if r.kind is RecordKind.SYMBOL and r.name == "basic_string")
    assert std_fn.source.path == "/usr/include/c++/13/string"
    ranges = [r for r in result.records if r.kind is RecordKind.SOURCE_RANGE]
    assert [r.source.path for r in ranges] == ["/workspace/build/../src/request.cpp", "/usr/include/c++/13/string"]
    assert "source_checksums_unavailable" in result.gaps

    tiny_result = extract_symbols(
        FIXTURES / "tiny.elf", None, target=CompilerTarget.CLANG,
        settings=settings(tmp_path), runner=fixture_runner("tiny.dwarf.txt"),
    )
    entry = next(r for r in tiny_result.records if r.kind is RecordKind.SYMBOL and r.name == "entry")
    assert entry.source.path == "fixture/tests/fixtures/debug_symbols/tiny.c"


def test_macho_binary_remains_unsupported_binary_format(tmp_path):
    macho = tmp_path / "macho.bin"
    macho.write_bytes(b"\xcf\xfa\xed\xfe" + bytes(60))
    result = extract_symbols(macho, None, target=CompilerTarget.CLANG, settings=settings(tmp_path))
    assert result.records == () and "unsupported_binary_format" in result.gaps


def _build_elf64_rel(section_specs: list[tuple[str, int, bytes]], *, extra_raw_header: bytes | None = None) -> bytes:
    """Build a minimal 64-bit little-endian ET_REL ELF with the requested sections."""
    strtab = bytearray(b"\x00")
    name_offsets: list[int] = []
    for sec_name, _, _ in section_specs:
        name_offsets.append(len(strtab))
        strtab.extend(sec_name.encode("ascii") + b"\x00")
    shstr_name_off = len(strtab)
    strtab.extend(b".shstrtab\x00")

    body = bytearray(64)  # Reserve ELF64 header.
    shdrs = bytearray(64)  # Section 0: SHT_NULL.
    for (sec_name, kind, payload), name_off in zip(section_specs, name_offsets, strict=True):
        offset = len(body)
        if kind != 8:
            body.extend(payload)
        shdrs.extend(struct.pack("<IIQQQQIIQQ", name_off, kind, 0, 0, offset, len(payload), 0, 0, 1, 0))
    if extra_raw_header is not None:
        shdrs.extend(extra_raw_header)
    shstr_offset = len(body)
    body.extend(strtab)
    shstr_index = 1 + len(section_specs) + (1 if extra_raw_header is not None else 0)
    shdrs.extend(struct.pack("<IIQQQQIIQQ", shstr_name_off, 3, 0, 0, shstr_offset, len(strtab), 0, 0, 1, 0))

    shoff = len(body)
    body.extend(shdrs)
    shnum = shstr_index + 1
    e_ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    body[:64] = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        1,        # ET_REL
        62,       # EM_X86_64
        1,        # EV_CURRENT
        0,        # e_entry
        0,        # e_phoff
        shoff,    # e_shoff
        0,        # e_flags
        64,       # e_ehsize
        0,        # e_phentsize
        0,        # e_phnum
        64,       # e_shentsize
        shnum,    # e_shnum
        shstr_index,
    )
    return bytes(body)


def test_elf_comdat_groups_and_duplicate_non_debug_sections_are_accepted(tmp_path):
    from appsec_review.debug_symbols._reader_binary import ReaderFailure, elf, verify_elf

    note_desc = bytes.fromhex("0123456789abcdef0123456789abcdef01234567")
    gnu_note = struct.pack("<III", 4, len(note_desc), 3) + b"GNU\x00" + note_desc
    comdat_obj = _build_elf64_rel([
        (".group", 17, struct.pack("<II", 1, 3)),
        (".group", 17, struct.pack("<II", 1, 4)),
        (".group", 17, struct.pack("<II", 1, 5)),
        (".text", 1, b"\x90\xc3"),
        (".text", 1, b"\x31\xc0\xc3"),
        (".rodata", 1, b"const-a\x00"),
        (".rodata", 1, b"const-b\x00"),
        (".rela.debug_info", 4, bytes(24)),
        (".rela.debug_info", 4, bytes(24)),
        (".note.gnu.build-id", 7, gnu_note),
        (".debug_info", 1, b"info"),
        (".debug_abbrev", 1, b"abbrev"),
        (".debug_line", 1, b"line"),
        (".debug_str", 1, b"str\x00"),
    ])
    parsed = elf(comdat_obj, 10_000)
    assert parsed.build_ids == (note_desc,)
    assert sorted(parsed.sections) == [".debug_abbrev", ".debug_info", ".debug_line", ".debug_str"]
    assert verify_elf(comdat_obj, None, 10_000) == parsed

    obj_path = tmp_path / "request.cpp.o"
    obj_path.write_bytes(comdat_obj)
    result = extract_symbols(
        obj_path, None, target=CompilerTarget.CLANG,
        settings=settings(tmp_path), runner=fixture_runner("tiny.dwarf.txt"),
    )
    assert result.records
    assert "ambiguous_elf_sections" not in result.gaps

    # SHT_GROUP section headers must still enforce file bounds.
    bad_group_hdr = struct.pack("<IIQQQQIIQQ", 1, 17, 0, 0, 1_000_000, 16, 0, 0, 1, 0)
    truncated_group_obj = _build_elf64_rel([(".debug_info", 1, b"info")], extra_raw_header=bad_group_hdr)
    with pytest.raises(ReaderFailure, match="malformed_input"):
        elf(truncated_group_obj, 10_000)


@pytest.mark.parametrize("section_name", [
    ".debug_info",
    ".zdebug_info",
    ".gnu_debuglink",
    ".gnu_debugaltlink",
])
def test_elf_duplicate_debug_or_link_sections_still_raise_ambiguous_elf_sections(tmp_path, section_name):
    from appsec_review.debug_symbols._reader_binary import ReaderFailure, elf

    payload = b"target.debug\x00\x00\x00\x00\x12\x34\x56\x78" if section_name == ".gnu_debuglink" else b"debug-bytes"
    specs = [(section_name, 1, payload), (section_name, 1, payload)]
    if section_name != ".debug_info":
        specs.append((".debug_info", 1, b"info"))
    dup_obj = _build_elf64_rel(specs)
    with pytest.raises(ReaderFailure, match="ambiguous_elf_sections"):
        elf(dup_obj, 10_000)

    obj_path = tmp_path / "dup.o"
    obj_path.write_bytes(dup_obj)
    result = extract_symbols(
        obj_path, None, target=CompilerTarget.CLANG,
        settings=settings(tmp_path), runner=lambda *a, **k: pytest.fail("duplicate debug section reached tool"),
    )
    assert result.records == ()
    assert result.gaps == ("ambiguous_elf_sections",)


def test_exporter_queue_wait_is_excluded_from_post_export_timeout(tmp_path, monkeypatch):
    import time
    from appsec_review.debug_symbols import _reader_dwarf
    from appsec_review.debug_symbols._reader_binary import ReaderFailure

    dwarf_bytes = (FIXTURES / "tiny.dwarf.txt").read_bytes()

    class QueuedExporter:
        identity = "llvm_dwarfdump@sha256:fixture:2.0.0"

        def __call__(self, name, arguments, source, *, timeout_seconds, max_output_bytes):
            assert name == "llvm_dwarfdump"
            assert timeout_seconds == pytest.approx(0.15)
            time.sleep(0.22)  # Simulates host reserve_execution semaphore wait > timeout_seconds.
            return dwarf_bytes

    ok = extract_symbols(
        FIXTURES / "tiny.elf", None, target=CompilerTarget.CLANG,
        settings=settings(tmp_path, timeout_seconds=0.15), exporter=QueuedExporter(),
    )
    assert ok.records
    assert "tool_timeout" not in ok.gaps
    assert ok.producer == QueuedExporter.identity

    class TimedOutExporter:
        identity = "llvm_dwarfdump@sha256:fixture:2.0.0"

        def __call__(self, name, arguments, source, *, timeout_seconds, max_output_bytes):
            raise ReaderFailure("tool_timeout")

    timed_out = extract_symbols(
        FIXTURES / "tiny.elf", None, target=CompilerTarget.CLANG,
        settings=settings(tmp_path, timeout_seconds=0.15), exporter=TimedOutExporter(),
    )
    assert timed_out.records == ()
    assert timed_out.gaps == ("tool_timeout",)

    real_parse_dwarf = _reader_dwarf.parse_dwarf

    def slow_parse_dwarf(text, limits):
        records, gaps = real_parse_dwarf(text, limits)
        time.sleep(0.12)
        return records, gaps

    monkeypatch.setattr(_reader_dwarf, "parse_dwarf", slow_parse_dwarf)

    class FastExporter:
        identity = "llvm_dwarfdump@sha256:fixture:2.0.0"

        def __call__(self, name, arguments, source, *, timeout_seconds, max_output_bytes):
            return dwarf_bytes

    parse_timed_out = extract_symbols(
        FIXTURES / "tiny.elf", None, target=CompilerTarget.CLANG,
        settings=settings(tmp_path, timeout_seconds=0.05), exporter=FastExporter(),
    )
    assert parse_timed_out.records == ()
    assert parse_timed_out.gaps == ("tool_timeout",)


def test_dwarf_type_name_memoization_preserves_signatures_and_depth_bounds():
    from appsec_review.debug_symbols._reader_binary import ReaderFailure
    from appsec_review.debug_symbols._reader_dwarf import parse_dwarf

    dwarf_text = """file format elf64-x86-64

.debug_info contents:
0x00000000: Compile Unit: length = 0x00000080, format = DWARF32, version = 0x0005, unit_type = DW_UT_compile, abbr_offset = 0x0000, addr_size = 0x08

0x0000000c: DW_TAG_compile_unit
              DW_AT_name	("types.cpp")

0x00000010:   DW_TAG_pointer_type
                DW_AT_type	(0x00000011)

0x00000011:   DW_TAG_const_type
                DW_AT_type	(0x00000012)

0x00000012:   DW_TAG_reference_type
                DW_AT_type	(0x00000013)

0x00000013:   DW_TAG_base_type
                DW_AT_name	("int")
                DW_AT_byte_size	(0x04)

0x00000020:   DW_TAG_rvalue_reference_type
                DW_AT_type	(0x00000010)

0x00000030:   DW_TAG_subprogram
                DW_AT_name	("first")
                DW_AT_type	(0x00000010)

0x00000040:   DW_TAG_subprogram
                DW_AT_name	("second")
                DW_AT_type	(0x00000020)

0x00000050:   NULL

.debug_line contents:

.debug_ranges contents:

.debug_rnglists contents:
"""
    records, _ = parse_dwarf(dwarf_text, {"max_records": 1000, "max_depth": 5})
    by_name = {r.name: r.data["signature"] for r in records if r.kind is RecordKind.SYMBOL}
    assert by_name["first"] == {"return_type": "const int & *", "parameter_types": [], "variadic": False}
    assert by_name["second"] == {"return_type": "const int & * &&", "parameter_types": [], "variadic": False}

    # Even after 0x10 is memoized at top level for "first", "second" reaches depth 4 via 0x20 -> 0x10 -> 0x11 -> 0x12 -> 0x13.
    with pytest.raises(ReaderFailure, match="depth_limit"):
        parse_dwarf(dwarf_text, {"max_records": 1000, "max_depth": 4})


def test_dwarf_dump_streamed_from_disk_matches_the_text_parse_and_is_hash_checked(tmp_path):
    from appsec_review.debug_symbols.contract import RetainedDump, SymbolIntegrityError

    data = (FIXTURES / "tiny.dwarf.txt").read_bytes()
    path = tmp_path / "export.bin"
    path.write_bytes(data)

    def read(output, **changes):
        class Exporter:
            identity = "llvm_dwarfdump@sha256:fixture:2.0.0"

            def __call__(self, name, arguments, source, *, timeout_seconds, max_output_bytes):
                return output

        return extract_symbols(FIXTURES / "tiny.elf", None, target=CompilerTarget.CLANG,
                               settings=settings(tmp_path, **changes), exporter=Exporter())

    retained = RetainedDump(path, hashlib.sha256(data).hexdigest(), len(data))
    streamed = read(retained)
    assert streamed.records and streamed == read(data)
    assert read(retained, max_dump_bytes=len(data) - 1).gaps == ("output_limit",)
    with pytest.raises(SymbolIntegrityError, match="retained export changed"):
        read(RetainedDump(path, "0" * 64, len(data)))


def test_dwarf_dump_limit_does_not_raise_the_parsed_record_limit(tmp_path):
    result = extract_symbols(FIXTURES / "tiny.elf", None, target=CompilerTarget.CLANG,
                             settings=settings(tmp_path, max_output_bytes=64, max_dump_bytes=2_000_000),
                             runner=fixture_runner("tiny.dwarf.txt"))
    assert (result.records, result.gaps) == ((), ("output_limit",))


def test_dwarf_references_resolve_across_compile_units_in_both_directions():
    from appsec_review.debug_symbols._reader_dwarf import parse_dwarf

    def compile_unit(offset, name, body):
        return f"""0x{offset:08x}: Compile Unit: length = 0x00000040, format = DWARF32, version = 0x0005, unit_type = DW_UT_compile, abbr_offset = 0x0000, addr_size = 0x08

0x{offset + 12:08x}: DW_TAG_compile_unit
              DW_AT_name	("{name}")

{body}
0x{offset + 0x3f:08x}:   NULL

"""

    dump = ("file format elf64-x86-64\n\n.debug_info contents:\n"
            + compile_unit(0x00, "a.cpp", """0x00000010:   DW_TAG_base_type
                DW_AT_name	("int")
                DW_AT_byte_size	(0x04)

0x00000020:   DW_TAG_subprogram
                DW_AT_name	("forward")
                DW_AT_type	(0x00000090)
""")
            + compile_unit(0x80, "b.cpp", """0x00000090:   DW_TAG_base_type
                DW_AT_name	("long")
                DW_AT_byte_size	(0x08)

0x000000a0:   DW_TAG_subprogram
                DW_AT_name	("backward")
                DW_AT_type	(0x00000010)
""")
            + ".debug_line contents:\n\n.debug_ranges contents:\n\n.debug_rnglists contents:\n")
    records, _ = parse_dwarf(dump, {"max_records": 100, "max_depth": 8})
    types = {row.name: row.data["signature"]["return_type"] for row in records if row.kind is RecordKind.SYMBOL}
    assert types == {"forward": "long", "backward": "int"}
