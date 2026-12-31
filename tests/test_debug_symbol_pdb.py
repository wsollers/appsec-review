"""The direct PDB reader over tiny invented PDBs, built in memory from the MSF 7.00 layout."""
from __future__ import annotations

import hashlib
import json
import struct

import pytest

from appsec_review.config.compiler_target import CompilerTarget
from appsec_review.debug_symbols import _reader_pdb
from appsec_review.debug_symbols._reader_binary import ReaderFailure, pe
from appsec_review.debug_symbols._reader_pdb import parse_pdb
from appsec_review.debug_symbols.contract import (
    BatchedExtraction, Extraction, RecordKind, RetainedDump, SymbolIntegrityError,
)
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


def _pdb(*, functions=(), publics=(), types=(), module: str = "main.obj", stripped: bool = False,
         modules=None, markers: int = 0) -> bytes:
    """A complete PDB with the identity of ``IMAGE``; ``functions`` are (name, offset, size).

    ``modules`` lists (module name, functions) pairs instead of one module, and ``markers`` adds that
    many compiler-generated line rows, which are not records, to each function.
    """
    modules = [(module, functions)] if modules is None else modules
    image = pe(IMAGE.read_bytes(), 1000)
    names = b"\0src\\main.c\0"
    info = (struct.pack("<III", 20000404, 1, image.age) + image.guid + struct.pack("<I", 8) + b"/names\0\0"
            + struct.pack("<IIII", 1, 1, 1, 1) + struct.pack("<III", 0, 0, 5) + bytes(4))

    def type_stream(records) -> bytes:
        body = b"".join(records)
        return struct.pack("<5I", 20040203, 56, 0x1000, 0x1000 + len(records), len(body)) + bytes(36) + body

    checksums = _padded(struct.pack("<IBB", 1, 16, 1) + bytes(range(16)))
    entries, contents = [], []
    for number, (name, items) in enumerate(modules):
        symbols = struct.pack("<I", 4) + b"".join(_procedure(*item, 0x1001) for item in items)
        c13 = struct.pack("<II", 0xf4, len(checksums)) + checksums + b"".join(
            _lines(offset, size, (0, 10), (size // 2, 11), *((size - 1, 0xfeefee),) * markers)
            for _, offset, size in items)
        entry = bytearray(64)
        struct.pack_into("<HIII", entry, 34, 0xffff if stripped else 7 + number, len(symbols), 0, len(c13))
        entries.append(_padded(bytes(entry) + name.encode() + b"\0" + name.encode() + b"\0"))
        contents.append(b"" if stripped else symbols + c13)
    table = b"".join(entries)
    dbi = struct.pack("<iIIHHHHHHiiiiiIiiHHI", -1, 19990903, image.age, 0xffff, 0, 0xffff, 0, 6, 0,
                      len(table), 0, 0, 0, 0, 0, 0, 0, 2 if stripped else 0, 0x8664, 0) + table
    return _msf([b"", info, type_stream(types), dbi, type_stream([]),
                 struct.pack("<III", 0xeffeeffe, 1, len(names)) + names + struct.pack("<II", 0, 0),
                 b"".join(publics), *contents])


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
    # The reader's own output bound is that of a retained dump; max_output_bytes is what is held at once.
    result = _extract(tmp_path, data, **{
        "max_dump_bytes" if name == "max_output_bytes" else name: value for name, value in limits.items()})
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
    shares = _pdb_record_budgets(
        [item("tiny.exe", 1, False)], [item("tiny.pdb", 100, True)],
        settings(tmp_path, "native_pdb", max_records=500), 1000)
    assert shares == {("tiny.exe", "tiny.pdb"): 1000}, "max_records is not a cap on one program"


def _functions(prefix: str, count: int) -> list[tuple[str, int, int]]:
    return [(f"{prefix}_{index}", 16 * (index % 4), 16) for index in range(count)]


_LIBRARY = "C:\\Program Files (x86)\\Windows Kits\\10\\lib\\ucrt.lib"


def test_a_short_budget_goes_to_first_party_functions_before_anything_else(tmp_path):
    # The library module comes first in the file, and types and lines outnumber the functions.
    path = tmp_path / "large.pdb"
    path.write_bytes(_pdb(types=_types() * 40, markers=3, modules=[
        (_LIBRARY, _functions("library", 200)), ("one.obj", _functions("one", 100)),
        ("two.obj", _functions("two", 100))]))
    output = [json.loads(line) for line in export_pdb(tmp_path, path, max_records=260).splitlines()]
    names = [row[3] for row in output if isinstance(row, list) and row[0] == "p"]
    assert sum(name.startswith(("one_", "two_")) for name in names) == 200
    assert 0 < sum(name.startswith("library_") for name in names) <= 57
    trailer = output[-1]
    assert trailer["available"]["functions"] == 400
    assert trailer["available"]["source_lines"] == 800, "rows that are never written are not counted"
    assert trailer["emitted"]["functions"] == len(names)
    assert sum(trailer["emitted"].values()) <= 260 and trailer["partial"] == ["record_limit"]


def test_a_budget_below_the_function_count_is_shared_between_the_modules(tmp_path):
    path = tmp_path / "large.pdb"
    path.write_bytes(_pdb(modules=[("big.obj", _functions("big", 300)), ("small.obj", _functions("small", 20)),
                                   ("last.obj", _functions("last", 100))]))
    output = [json.loads(line) for line in export_pdb(tmp_path, path, max_records=123).splitlines()]
    names = [row[3].split("_")[0] for row in output if isinstance(row, list) and row[0] == "p"]
    assert names.count("small") == 20 and names.count("last") == 50 and names.count("big") == 50


def _joined(result) -> list:
    return [record for batch in result.batches() for record in batch.records]


def test_a_program_over_the_held_records_is_read_in_batches_of_whole_modules(tmp_path, monkeypatch):
    data = _pdb(types=_types(), publics=[_public("main_1", 16), _public("alias", 4)], modules=[
        (f"unit{number}.obj", _functions("main" if not number else f"f{number}", 30)) for number in range(6)]
        + [("empty.obj", [])])
    whole = _extract(tmp_path, data)
    assert isinstance(whole, Extraction) and not any("partial" in gap for gap in whole.gaps)
    monkeypatch.setattr(_reader_pdb, "_BATCH_RECORDS", 200)
    result = _extract(tmp_path, data, max_records=200, record_budget=5000)
    assert isinstance(result, BatchedExtraction) and result.gaps == whole.gaps
    assert result.producer == whole.producer and result.record_count == len(whole.records)
    batches = [batch.records for batch in result.batches()]
    assert len(batches) > 2
    for records in batches:
        keys = {record.key for record in records}
        assert all(record.parent_key is None or record.parent_key in keys for record in records)
    assert sorted(_joined(result), key=lambda item: item.key) == sorted(whole.records, key=lambda item: item.key)


@pytest.mark.parametrize("change", ["no-end", "module-returns", "repeated-symbol"])
def test_a_malformed_large_export_is_refused_as_a_whole(tmp_path, monkeypatch, change):
    path = tmp_path / "large.pdb"
    path.write_bytes(_pdb(modules=[(f"unit{number}.obj", _functions("f", 30)) for number in range(6)]))
    lines = export_pdb(tmp_path, path).splitlines(keepends=True)
    procedures = [line for line in lines if line.startswith(b'["p"')]
    if change == "no-end":
        lines.pop()
    else:
        lines.insert(-1 if change == "module-returns" else lines.index(procedures[-1]), procedures[
            0 if change == "module-returns" else -1])
    monkeypatch.setattr(_reader_pdb, "_BATCH_RECORDS", 50)
    with pytest.raises(ReaderFailure, match="malformed_tool_output"):
        parse_pdb(b"".join(lines), pe(IMAGE.read_bytes(), 1000), settings(tmp_path, "native_pdb"))


@pytest.mark.parametrize("batch", [50, 100_000])
def test_a_repeated_line_record_refuses_the_export_whatever_its_size(tmp_path, monkeypatch, batch):
    path = tmp_path / "large.pdb"
    path.write_bytes(_pdb(modules=[(f"unit{number}.obj", _functions("f", 30)) for number in range(3)]))
    export = export_pdb(tmp_path, path)
    monkeypatch.setattr(_reader_pdb, "_BATCH_RECORDS", batch)
    parsed = parse_pdb(export, pe(IMAGE.read_bytes(), 1000), settings(tmp_path, "native_pdb"))
    assert isinstance(parsed, BatchedExtraction if batch == 50 else Extraction), "the same rows in another module are fine"
    lines = export.splitlines(keepends=True)
    record = next(line for line in lines if line.startswith(b'["l"'))
    # Not next to each other, and counted by the closing line, which is checked on its own.
    last = max(place for place, line in enumerate(lines) if line.startswith(b'["l",0,'))
    trailer = json.loads(lines[-1])
    trailer["emitted"]["source_lines"] += len(json.loads(record)[-1])
    damaged = [*lines[:last + 1], record, *lines[last + 1:-1], json.dumps(trailer).encode()]
    with pytest.raises(ReaderFailure, match="duplicate_record_keys"):
        parse_pdb(b"".join(damaged), pe(IMAGE.read_bytes(), 1000), settings(tmp_path, "native_pdb"))


def test_a_retained_export_that_changes_between_the_two_reads_stops_the_job(tmp_path, monkeypatch):
    path, dump = tmp_path / "large.pdb", tmp_path / "dump"
    path.write_bytes(_pdb(modules=[(f"unit{number}.obj", _functions("f", 30)) for number in range(3)]))
    output = export_pdb(tmp_path, path)
    dump.write_bytes(output)
    monkeypatch.setattr(_reader_pdb, "_BATCH_RECORDS", 50)
    result = parse_pdb(RetainedDump(dump, hashlib.sha256(output).hexdigest(), len(output)),
                       pe(IMAGE.read_bytes(), 1000), settings(tmp_path, "native_pdb"))
    assert len(_joined(result)) == result.record_count
    dump.write_bytes(output.replace(b"f_1", b"g_1"))
    with pytest.raises(SymbolIntegrityError, match="retained export changed"):
        _joined(result)


def test_diagnostic_excerpt_is_short_and_has_no_control_bytes_or_paths():
    text = diagnostic_excerpt(b"\0\x1b[31mfirst; line\n\n/private/place/file.pdb: bad \xff\n" + b"x" * 5000)
    assert text.startswith("[31mfirst, line | <path> bad")
    assert text.isprintable() and len(text) <= 303 and "private" not in text
    assert diagnostic_excerpt(b"\0\n \n") is None
