"""The direct PDB reader over tiny invented PDBs, built in memory from the MSF 7.00 layout."""
from __future__ import annotations

import json
import struct

import pytest

from appsec_review.config.compiler_target import CompilerTarget
from appsec_review.debug_symbols._reader_binary import pe
from appsec_review.debug_symbols.contract import RecordKind
from appsec_review.debug_symbols.execution import diagnostic_excerpt
from appsec_review.debug_symbols.readers import extract_symbols
from appsec_review.jobs.job_debug_symbol_indexing.job import _pdb_record_budgets
from tests.test_debug_symbol_readers import FIXTURES, export_pdb, fixture_runner, settings


IMAGE = FIXTURES / "tiny.exe"
BLOCK = 512
INT = 0x74


def _padded(data: bytes) -> bytes:
    return data + bytes(-len(data) % 4)


def _record(kind: int, data: bytes) -> bytes:
    body = _padded(struct.pack("<HH", 0, kind) + data)
    return struct.pack("<H", len(body) - 2) + body[2:]


def _member(name: bytes, offset: int) -> bytes:
    data = struct.pack("<HHIH", 0x150d, 3, INT, offset) + name + b"\0"
    return data + bytes(0xf0 + left for left in range(-len(data) % 4, 0, -1))


def _procedure(name: str, offset: int, size: int, type_index: int) -> bytes:
    return b"".join((
        _record(0x1110, struct.pack("<8IHB", 0, 0, 0, size, 0, 0, type_index, offset, 1, 0)
                + name.encode() + b"\0"),
        _record(0x1111, struct.pack("<iIH", 32, INT, 335) + b"local\0"),  # S_REGREL32
        _record(6, b"")))


def _public(name: str, offset: int, segment: int = 1) -> bytes:
    return _record(0x110e, struct.pack("<IIH", 2, offset, segment) + name.encode() + b"\0")


def _types() -> list[bytes]:
    members = _member(b"left", 0) + _member(b"right", 4)
    return [_record(0x1201, struct.pack("<II", 1, INT)),                                  # 0x1000
            _record(0x1008, struct.pack("<IBBHI", INT, 0, 0, 1, 0x1000)),                 # 0x1001
            _record(0x1203, members),                                                     # 0x1002
            _record(0x1505, struct.pack("<HHIIIH", 2, 0, 0x1002, 0, 0, 8) + b"Point\0"),  # 0x1003
            _record(0x1503, struct.pack("<IIH", INT, 0x75, 12) + b"\0")]                  # 0x1004


def _lines(offset: int, size: int, *lines: tuple[int, int]) -> bytes:
    rows = b"".join(struct.pack("<II", start, line | 0x80000000) for start, line in lines)
    data = struct.pack("<IHHI", offset, 1, 0, size) + struct.pack("<III", 0, len(lines), 12 + len(rows)) + rows
    return struct.pack("<II", 0xf2, len(data)) + data


def _pdb(*, functions=(), publics=(), types=(), module: str = "main.obj", stripped: bool = False) -> bytes:
    """A complete PDB with the identity of ``IMAGE``; ``functions`` are (name, offset, size)."""
    image = pe(IMAGE.read_bytes(), 1000)
    names = b"\0src\\main.c\0"
    info = (struct.pack("<III", 20000404, 1, image.age) + image.guid + struct.pack("<I", 8) + b"/names\0\0"
            + struct.pack("<IIII", 1, 1, 1, 1) + struct.pack("<III", 0, 0, 5) + bytes(4))

    def type_stream(records) -> bytes:
        body = b"".join(records)
        return struct.pack("<5I", 20040203, 56, 0x1000, 0x1000 + len(records), len(body)) + bytes(36) + body

    symbols = struct.pack("<I", 4) + b"".join(_procedure(*item, 0x1001) for item in functions)
    checksums = _padded(struct.pack("<IBB", 1, 16, 1) + bytes(range(16)))
    c13 = struct.pack("<II", 0xf4, len(checksums)) + checksums + b"".join(
        _lines(offset, size, (0, 10), (size // 2, 11)) for _, offset, size in functions)
    entry = bytearray(64)
    struct.pack_into("<HIII", entry, 34, 0xffff if stripped else 7, len(symbols), 0, len(c13))
    modules = _padded(bytes(entry) + module.encode() + b"\0" + module.encode() + b"\0")
    dbi = struct.pack("<iIIHHHHHHiiiiiIiiHHI", -1, 19990903, image.age, 0xffff, 0, 0xffff, 0, 6, 0,
                      len(modules), 0, 0, 0, 0, 0, 0, 0, 2 if stripped else 0, 0x8664, 0) + modules
    return _msf([b"", info, type_stream(types), dbi, type_stream([]),
                 struct.pack("<III", 0xeffeeffe, 1, len(names)) + names + struct.pack("<II", 0, 0),
                 b"".join(publics), b"" if stripped else symbols + c13])


def _msf(streams: list[bytes]) -> bytes:
    blocks, numbers = [bytes(BLOCK)] * 3, []
    for data in streams:
        numbers.append([])
        for start in range(0, len(data), BLOCK):
            numbers[-1].append(len(blocks))
            blocks.append(data[start:start + BLOCK].ljust(BLOCK, b"\0"))
    directory = struct.pack(f"<{len(streams) + 1}I", len(streams), *map(len, streams)) + b"".join(
        struct.pack(f"<{len(row)}I", *row) for row in numbers)
    first = len(blocks)
    for start in range(0, len(directory), BLOCK):
        blocks.append(directory[start:start + BLOCK].ljust(BLOCK, b"\0"))
    table = struct.pack(f"<{len(blocks) - first}I", *range(first, len(blocks))).ljust(BLOCK, b"\0")
    blocks[0] = (b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0" + struct.pack(
        "<6I", BLOCK, 1, len(blocks) + 1, len(directory), 0, len(blocks))).ljust(BLOCK, b"\0")
    return b"".join([*blocks, table])


def _extract(tmp_path, data: bytes, **limits):
    path = tmp_path / "program.pdb"
    path.write_bytes(data)
    return extract_symbols(IMAGE, path, target=CompilerTarget.MSVC,
                           settings=settings(tmp_path, "native_pdb", **limits),
                           runner=fixture_runner("program.pdb", tmp_path))


def _of(result, kind: RecordKind):
    return [record for record in result.records if record.kind is kind]


def test_unoptimized_functions_lines_types_and_publics_are_read(tmp_path):
    result = _extract(tmp_path, _pdb(
        functions=[("first", 0, 16), ("second", 16, 8)], types=_types(),
        publics=[_public("first", 0), _public("alias", 4), _public("alias", 4)]))
    symbols = {record.name: record for record in _of(result, RecordKind.SYMBOL)}
    assert sorted(symbols) == ["alias", "first", "second"]
    assert [(span.start, span.end) for name in ("first", "second") for span in symbols[name].ranges] == [
        (0x1000, 0x1010), (0x1010, 0x1018)]
    assert symbols["first"].data["signature"]["return_type"] == "int"
    assert symbols["first"].data["signature"]["parameter_types"] == ["int"]
    assert symbols["alias"].data["public_only"] and not symbols["alias"].ranges
    assert symbols["alias"].data["rva"] == 0x1004
    lines = sorted((row.ranges[0].start, row.ranges[0].end, row.source.line, row.source.checksum)
                   for row in _of(result, RecordKind.SOURCE_RANGE))
    digest = bytes(range(16)).hex()
    assert lines == [(0x1000, 0x1008, 10, digest), (0x1008, 0x1010, 11, digest),
                     (0x1010, 0x1014, 10, digest), (0x1014, 0x1018, 11, digest)]
    layouts = {record.key: record for record in _of(result, RecordKind.TYPE_LAYOUT)}
    point, array = layouts["pdb:tpi:00001003"], layouts["pdb:tpi:00001004"]
    assert point.name == "Point" and point.data["byte_size"] == 8
    assert [(item["name"], item["offset"]) for item in point.data["members"]] == [("left", 0), ("right", 4)]
    assert array.data["byte_size"] == 12 and array.data["element_type"] == "int"
    assert array.data["dimensions"] is None and "array_dimensions_unavailable" in result.gaps
    assert not any("partial" in gap for gap in result.gaps)


def test_stripped_pdb_gives_its_public_symbols_and_names_what_is_missing(tmp_path):
    result = _extract(tmp_path, _pdb(publics=[_public("first", 0), _public("second", 16)], stripped=True))
    symbols = _of(result, RecordKind.SYMBOL)
    assert [(record.name, record.data["rva"]) for record in symbols] == [("first", 0x1000), ("second", 0x1010)]
    assert all(record.data["public_only"] and not record.ranges for record in symbols)
    assert {"pdb_private_symbols_stripped", "type_layouts_unavailable", "source_ranges_unavailable",
            "function_ranges_unavailable"} <= set(result.gaps)


def _whole() -> bytes:
    return _pdb(functions=[("first", 0, 16)], types=_types(), publics=[_public("first", 0)])


def _patched(at: int, value: int) -> bytes:
    data = bytearray(_whole())
    struct.pack_into("<I", data, at, value)
    return bytes(data)


@pytest.mark.parametrize("data,gap", [
    (lambda: _whole()[:BLOCK * 4], "malformed_input"),
    (lambda: _whole()[:40], "unsupported_pdb_format"),
    (lambda: _patched(32, 3), "malformed_input"),
    (lambda: _patched(44, 0xffffffff), "malformed_input"),
    (lambda: _patched(52, 0xfffffff0), "malformed_input"),
    (lambda: b"Microsoft C/C++ program database 2.00\r\n\x1aJG\0\0" + bytes(1000), "unsupported_pdb_format"),
], ids=["truncated", "short", "block-size", "directory-size", "directory-block", "old-format"])
def test_damaged_container_is_a_named_failure_with_its_reason(tmp_path, data, gap):
    path = tmp_path / "damaged.pdb"
    path.write_bytes(data())
    with pytest.raises(Exception) as failure:
        export_pdb(tmp_path, path)
    assert failure.value.gap == gap and failure.value.detail.startswith("pdb reader: ")


def test_damaged_module_is_skipped_and_named_while_the_rest_is_kept(tmp_path):
    data = bytearray(_whole())
    record = data.index(b"first\0", data.index(b"local\0") - 80) - 39
    assert struct.unpack_from("<H", data, record + 2)[0] == 0x1110
    struct.pack_into("<H", data, record, 0xffff)
    result = _extract(tmp_path, bytes(data))
    assert [(item.name, item.data["public_only"]) for item in _of(result, RecordKind.SYMBOL)] == [("first", True)]
    assert "Point" in {record.name for record in _of(result, RecordKind.TYPE_LAYOUT)}
    assert "pdb_module_malformed" in result.gaps and "pdb_private_symbols_stripped" not in result.gaps


@pytest.mark.parametrize("limits,suffix,gap", [
    ({"max_records": 60}, "", "record_limit"),
    ({"max_output_bytes": 24_000}, "", "output_limit"),
    ({"max_output_bytes": 24_000}, "x" * 1500, "output_limit"),
], ids=["records", "bytes", "long-names"])
def test_a_reached_cap_keeps_complete_records_and_reports_counts(tmp_path, limits, suffix, gap):
    data = _pdb(functions=[(f"function_{index}{suffix}", 0, 16) for index in range(200)], types=_types(),
                publics=[_public("alias", 4)])
    path = tmp_path / "capped.pdb"
    path.write_bytes(data)
    output = export_pdb(tmp_path, path, **limits)
    rows = [json.loads(line) for line in output.splitlines()]
    assert len(output) <= limits.get("max_output_bytes", len(output))
    assert rows[-1]["end"] and rows[-1]["partial"] == [gap]
    assert 0 < rows[-1]["emitted"]["functions"] < rows[-1]["available"]["functions"] == 200
    result = _extract(tmp_path, data, **limits)
    assert _of(result, RecordKind.SYMBOL)
    assert gap in result.gaps
    assert any(item.startswith("pdb_records_partial: ") and "of 200" in item for item in result.gaps)


def test_the_total_record_limit_is_shared_by_matching_pairs_only(tmp_path):
    def item(name, size, debug):
        return {"path": FIXTURES / name, "is_debug": debug, "reference": {"sha256": name, "size_bytes": size}}

    budgets = _pdb_record_budgets(
        [item("tiny.exe", 1, False), item("inline.exe", 1, False)],
        [item("tiny.pdb", 100, True), item("inline.pdb", 900, True), item("msvc-tiny.pdb", 900, True)],
        settings(tmp_path, "native_pdb"), 1000)
    assert set(budgets) == {("tiny.exe", "tiny.pdb"), ("inline.exe", "inline.pdb")}
    assert sum(budgets.values()) <= 1000
    assert 125 <= budgets["tiny.exe", "tiny.pdb"] < budgets["inline.exe", "inline.pdb"]


def test_diagnostic_excerpt_is_short_and_has_no_control_bytes_or_paths():
    text = diagnostic_excerpt(b"\0\x1b[31mfirst; line\n\n/private/place/file.pdb: bad \xff\n" + b"x" * 5000)
    assert text.startswith("[31mfirst, line | <path> bad")
    assert text.isprintable() and len(text) <= 303 and "private" not in text
    assert diagnostic_excerpt(b"\0\n \n") is None
