"""Host side of the direct PDB reader: normalize the bounded export written inside the container.

``_container_export.py`` parses the untrusted PDB and writes one JSON value per line. This module
checks that export, binds it to the verified image, and builds the normalized records. A small
export becomes one list of records. A large one is read line by line, twice: once to check all of
it and count its records, and once more, in batches of whole modules, while it is indexed.
"""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import re
from typing import BinaryIO, Iterator

from appsec_review.debug_symbols._container_export import PDB_FORMAT
from appsec_review.debug_symbols._reader_binary import Pe, ReaderFailure
from appsec_review.debug_symbols._reader_codeview import decode_inline_ranges
from appsec_review.debug_symbols.contract import (
    AddressRange, BatchedExtraction, Extraction, RecordKind, RetainedDump, SourceSpan,
    SymbolIntegrityError, SymbolRecord,
)
from appsec_review.debug_symbols.readers import record_to_dict


_FAMILIES = {"m": "modules", "t": "types", "g": "public_symbols", "p": "functions",
             "i": "inline_frames", "l": "source_lines"}
_WIDTHS = {"m": 5, "t": 7, "g": 5, "f": 5, "p": 8, "i": 12, "l": 9}
_LIMITS = {"record_limit", "output_limit", "time_limit"}
_GAP = re.compile(r"[a-z][a-z0-9_]{0,79}")
_ENCODE = json.JSONEncoder(ensure_ascii=False, separators=(",", ":")).encode
# Room for the gap list, the producer name and separators in the job's own size check.
_RESERVE = 65536
# Every opcode is at least one byte of an annotation the exporter has already bounded.
_MAX_ANNOTATION_OPERATIONS = 65536
# A batch closes at the end of the module that reaches either size.
_BATCH_RECORDS = 100_000
_BATCH_BYTES = 64 << 20
_MAX_TRAILER = 65536


def _require(condition: object) -> None:
    if not condition:
        raise ReaderFailure("malformed_tool_output")


def _naturals(*values: object) -> None:
    _require(all(type(value) is int and value >= 0 for value in values))


def _counts(value: object) -> dict[str, int]:
    _require(isinstance(value, dict) and set(value) == set(_FAMILIES.values()))
    _naturals(*value.values())
    return value


class _Export:
    """The records of one export. With ``batched`` they are taken out as whole modules."""

    def __init__(self, image: Pe, limits, *, batched: bool = False):
        self.image = image
        self.size_limit = limits["max_output_bytes"]
        self.size_limit -= min(_RESERVE, self.size_limit // 4)
        self.size = 0
        self.oversized = False
        self.records: list[SymbolRecord] = []
        self.gaps = {"source_paths_unverified", "variable_locations_not_indexed",
                     "signature_parameter_names_unavailable"}
        self.kept = dict.fromkeys(_FAMILIES.values(), 0)
        self.files: list[tuple[str, str | None, str | None]] = []
        self.represented: set[int] = set()
        self.kinds: set[RecordKind] = set()
        self.has_function = False
        # Compilation units wait here, when batched, until the first record of their module.
        self.units: dict[int, SymbolRecord] | None = {} if batched else None
        # Of the module being read: symbols by record index, as an inline frame needs its parent,
        # and the keys of its line records, which come in address order and not in key order.
        self.module: int | None = None
        self.finished_modules: set[int] = set()
        self.last_symbol = -1
        self.scopes: dict[int, tuple[AddressRange, ...] | None] = {}
        self.line_keys: set[str] = set()

    def take(self) -> tuple[SymbolRecord, ...]:
        records, self.records = tuple(self.records), []
        return records

    def add(self, record: SymbolRecord) -> None:
        self.kinds.add(record.kind)
        if self.units is None and not self.oversized:
            self.size += len(_ENCODE(record_to_dict(record)).encode("utf-8")) + 1
            self.oversized = self.size > self.size_limit
        if not self.oversized:
            self.records.append(record)

    def rva(self, segment: int, offset: int, size: int) -> int | None:
        try:
            return self.image.rva(segment, offset, size)
        except ReaderFailure as error:
            self.gaps.add(error.gap)
            return None

    def source(self, number: int | None, line: int, column: int = 0) -> SourceSpan | None:
        if number is None:
            return None
        _require(type(number) is int and 0 <= number < len(self.files))
        path, digest, algorithm = self.files[number]
        return SourceSpan(path, line, column, digest, algorithm)

    def scope(self, module: int) -> str:
        if module != self.module:
            _require(module not in self.finished_modules)
            self.finished_modules.add(module)
            self.module, self.scopes, self.last_symbol = module, {}, -1
            self.line_keys = set()
            if self.units and (unit := self.units.pop(module, None)) is not None:
                self.records.append(unit)
        return f"pdb:module:{module:08x}"

    def symbol(self, index: int) -> None:
        """Symbols of a module come in record order, so a repeated one cannot pass."""
        _require(index > self.last_symbol)
        self.last_symbol = index

    def m(self, module, name, producer, sources):
        _naturals(module)
        _require(isinstance(name, str) and isinstance(producer, str) and isinstance(sources, list)
                 and all(isinstance(path, str) for path in sources))
        record = SymbolRecord(
            f"pdb:module:{module:08x}", RecordKind.COMPILATION_UNIT, re.split(r"[/\\]", name)[-1],
            data={"module_index": module,
                  "module_name_sha256": hashlib.sha256(name.encode("utf-8")).hexdigest(),
                  "source_names_sha256": [hashlib.sha256(path.encode("utf-8")).hexdigest()
                                          for path in sources],
                  "producer": producer, "source_binding": "path_only"})
        if self.units is None:
            self.add(record)
        else:
            _require(self.module is None)
            self.units[module] = record
            self.kinds.add(record.kind)
        self.kept["modules"] += 1

    def t(self, index, kind, name, size, members, extra):
        _naturals(index)
        _require(isinstance(kind, str) and (size is None or type(size) is int)
                 and isinstance(members, list) and all(isinstance(item, dict) for item in members))
        data = {"type_index": index, "type_kind": kind, "byte_size": size, "members": members}
        if kind == "LF_ARRAY":
            _require(isinstance(extra, list) and len(extra) == 3)
            element, element_name, index_type = extra
            data.update(element_type_index=element, element_type=element_name,
                        index_type_index=index_type, dimensions=None)
            self.gaps.add("array_dimensions_unavailable")
        self.add(SymbolRecord(f"pdb:tpi:{index:08x}", RecordKind.TYPE_LAYOUT, name, data=data))
        self.kept["types"] += 1

    def g(self, index, name, segment, offset):
        _naturals(index, segment, offset)
        _require(isinstance(name, str))
        rva = self.rva(segment, offset, 0)
        # The exporter writes the names that a private function may already have after all functions.
        self.kept["public_symbols"] += 1
        if rva is None or hash((name, rva)) in self.represented:
            return
        self.represented.add(hash((name, rva)))
        self.add(SymbolRecord(
            f"pdb:public:{index:08x}", RecordKind.SYMBOL, name,
            data={"rva": rva, "address_kind": "rva", "signature": None, "public_only": True}))

    def f(self, number, path, digest, algorithm):
        _require(number == len(self.files) and isinstance(path, str) and path
                 and (digest is None or isinstance(digest, str))
                 and (algorithm is None) == (digest is None))
        self.files.append((path, digest, algorithm))

    def p(self, module, index, name, segment, offset, size, signature):
        _naturals(module, index, segment, offset, size)
        _require(signature is None or isinstance(signature, dict))
        parent = self.scope(module)
        self.symbol(index)
        self.kept["functions"] += 1
        start = self.rva(segment, offset, size)
        if start is None:
            return
        ranges = (AddressRange(start, start + size),) if size else ()
        if not size:
            self.gaps.add("functions_without_address_ranges")
        self.add(SymbolRecord(
            f"{parent}:symbol:{index:08x}", RecordKind.SYMBOL, name, ranges, parent_key=parent,
            data={"signature": signature, "address_kind": "rva", "rva": start,
                  "module_index": module, "native_record_index": index}))
        self.has_function = True
        self.represented.add(hash((name, start)))
        self.scopes[index] = None

    def i(self, module, index, owner, name, inlinee, record, source, line, problem, annotations,
          procedure):
        _naturals(module, index, owner, inlinee, record, line)
        parent = self.scope(module)
        self.symbol(index)
        if owner not in self.scopes:
            return
        ranges: tuple[AddressRange, ...] = ()
        try:
            if problem is not None:
                _require(isinstance(problem, str) and _GAP.fullmatch(problem))
                raise ReaderFailure(problem)
            _require(isinstance(procedure, list) and len(procedure) == 3)
            segment, offset, size = procedure
            _naturals(segment, offset, size)
            relative = decode_inline_ranges(bytes.fromhex(annotations), procedure_size=size,
                                            max_records=_MAX_ANNOTATION_OPERATIONS)
            start = self.image.rva(segment, offset, size)
            ranges = tuple(AddressRange(start + item.start, start + item.end) for item in relative)
            outer = self.scopes[owner]
            if outer is not None and any(
                    not any(item.start <= inner.start and inner.end <= item.end for item in outer)
                    for inner in ranges):
                ranges = ()
                raise ReaderFailure("inline_annotation_parent_range_mismatch")
        except ReaderFailure as error:
            if error.gap == "malformed_tool_output":
                raise
            self.gaps.update(("inline_ranges_unavailable", error.gap))
        self.add(SymbolRecord(
            f"{parent}:symbol:{index:08x}", RecordKind.INLINE_FRAME, name, ranges,
            self.source(source, line), f"{parent}:symbol:{owner:08x}",
            {"inlinee_index": inlinee, "address_kind": "rva",
             "source_role": "inlinee_definition", "source_binding": "path_only",
             "native_record_offset": record}))
        self.kept["inline_frames"] += 1
        self.scopes[index] = ranges

    def l(self, module, section, segment, offset, size, source, block, rows):
        _naturals(module, section, segment, offset, size, block)
        _require(isinstance(rows, list))
        parent = self.scope(module)
        base = self.rva(segment, offset, size)
        if base is None:
            self.kept["source_lines"] += len(rows)
            return
        for row, start, end, line, column in rows:
            _naturals(row, start, end, line, column)
            _require(start < end <= size)
            span = self.source(source, line, column)
            _require(span is not None)
            key = f"{parent}:lines:{section}:{block}:{row}"
            if key in self.line_keys:
                raise ReaderFailure("duplicate_record_keys")
            self.line_keys.add(key)
            self.add(SymbolRecord(
                key, RecordKind.SOURCE_RANGE,
                ranges=(AddressRange(base + start, base + end),), source=span, parent_key=parent,
                data={"source_binding": "path_only", "address_kind": "rva"}))
            if span.checksum is None:
                self.gaps.add("source_checksums_unavailable")
            self.kept["source_lines"] += 1

    def finish(self, trailer: dict) -> None:
        _require(set(trailer) == {"end", "partial", "gaps", "available", "emitted"})
        partial, gaps = trailer["partial"], trailer["gaps"]
        available, emitted = _counts(trailer["available"]), _counts(trailer["emitted"])
        _require(isinstance(partial, list) and set(partial) <= _LIMITS and isinstance(gaps, dict)
                 and all(_GAP.fullmatch(name) for name in gaps))
        if available["public_symbols"]:
            self.gaps.add("public_symbols_have_no_lengths_or_signatures")
        self.gaps.update(gaps)
        if partial:
            short = ", ".join(f"{name} {self.kept[name]} of {available[name]}" for name in available
                              if self.kept[name] < available[name])
            self.gaps.update(partial)
            self.gaps.add(f"pdb_records_partial: {short or 'the count pass did not finish'}")
        _require(all(self.kept[name] <= emitted[name] for name in emitted))
        if self.units:
            self.records.extend(self.units.values())
            self.units = {}
        if not self.has_function:
            self.gaps.add("function_ranges_unavailable")
        for kind, gap in ((RecordKind.COMPILATION_UNIT, "compilation_units_unavailable"),
                          (RecordKind.TYPE_LAYOUT, "type_layouts_unavailable"),
                          (RecordKind.SOURCE_RANGE, "source_ranges_unavailable"),
                          (RecordKind.INLINE_FRAME, "inline_frames_not_emitted")):
            if kind not in self.kinds:
                self.gaps.add(gap)


def _parse(lines: BinaryIO, image: Pe, export: _Export) -> Iterator[None]:
    """Feed every line to ``export``; pauses where its records can be taken as a batch."""
    header = json.loads(lines.readline())
    _require(isinstance(header, dict) and header.get("format") == PDB_FORMAT)
    if not isinstance(header.get("guid"), str) or type(header.get("age")) is not int:
        raise ReaderFailure("pdb_export_identity_unavailable")
    if (header["guid"], header["age"]) != (image.guid.hex(), image.age):
        raise ReaderFailure("pdb_export_identity_mismatch")
    seen: dict[str, set[int]] = {"m": set(), "t": set(), "g": set()}
    ended, size = False, 0
    for line in lines:
        _require(not ended)
        value = json.loads(line)
        if isinstance(value, dict):
            export.finish(value)
            ended = True
            continue
        _require(isinstance(value, list) and value and value[0] in _WIDTHS
                 and len(value) == _WIDTHS[value[0]])
        kind = value[0]
        if (len(export.records) >= _BATCH_RECORDS or size >= _BATCH_BYTES) and not (
                kind in "pil" and value[1] == export.module or kind == "f"):
            yield
            size = 0
        size += len(line)
        if kind in seen:
            _naturals(value[1])
            _require(value[1] not in seen[kind])
            seen[kind].add(value[1])
        getattr(export, kind)(*value[1:])
    _require(ended)


def _exported_records(output: bytes | RetainedDump) -> int:
    """How many records the closing line announces, read from the end of the export."""
    if isinstance(output, RetainedDump):
        with output.path.open("rb") as stream:
            stream.seek(max(0, output.size_bytes - _MAX_TRAILER))
            tail = stream.read(_MAX_TRAILER + 1)
    else:
        tail = output[-_MAX_TRAILER:]
    lines = tail.splitlines()
    _require(lines)
    trailer = json.loads(lines[-1])
    _require(isinstance(trailer, dict))
    return sum(_counts(trailer.get("emitted")).values())


def parse_pdb(output: bytes | RetainedDump, image: Pe, limits, producer: str = "",
              ) -> Extraction | BatchedExtraction:
    """Return the records and gaps; an export without its closing line is refused as a whole.

    ``max_records`` and ``max_output_bytes`` bound what is held at once. An export over either of
    them is not cut: it is returned as batches.
    """
    def checked(export: _Export) -> Iterator[None]:
        with output.path.open("rb") if isinstance(output, RetainedDump) else io.BytesIO(output) as stream:
            if isinstance(output, RetainedDump):
                if hashlib.file_digest(stream, "sha256").hexdigest() != output.sha256:
                    raise SymbolIntegrityError("debug-symbol retained export changed")
                stream.seek(0)
            yield from _parse(stream, image, export)

    if _exported_records(output) <= min(_BATCH_RECORDS, limits["max_records"]):
        export = _Export(image, limits)
        for _ in checked(export):
            pass
        if not export.oversized:
            return Extraction(export.take(), tuple(sorted(export.gaps)), producer)
    export, count = _Export(image, limits, batched=True), 0
    for _ in checked(export):
        count += len(export.take())
    count += len(export.take())
    gaps = tuple(sorted(export.gaps))

    def batches() -> Iterator[Extraction]:
        again = _Export(image, limits, batched=True)
        for _ in checked(again):
            yield Extraction(again.take(), gaps, producer)
        if again.records:
            yield Extraction(again.take(), gaps, producer)

    return BatchedExtraction(count, batches, gaps, producer)
