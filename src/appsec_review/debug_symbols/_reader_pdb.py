"""Host side of the direct PDB reader: normalize the bounded export written inside the container.

``_container_export.py`` parses the untrusted PDB and writes one JSON value per line. This module
checks that export, binds it to the verified image, and builds the normalized records.
"""
from __future__ import annotations

import hashlib
import io
import json
import re

from appsec_review.debug_symbols._container_export import PDB_FORMAT
from appsec_review.debug_symbols._reader_binary import Pe, ReaderFailure
from appsec_review.debug_symbols._reader_codeview import decode_inline_ranges
from appsec_review.debug_symbols.contract import AddressRange, RecordKind, SourceSpan, SymbolRecord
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
    def __init__(self, image: Pe, limits):
        self.image = image
        self.maximum = limits["max_records"]
        self.size_limit = limits["max_output_bytes"]
        self.size_limit -= min(_RESERVE, self.size_limit // 4)
        self.size = 0
        self.full: str | None = None
        self.records: list[SymbolRecord] = []
        self.gaps = {"source_paths_unverified", "variable_locations_not_indexed",
                     "signature_parameter_names_unavailable"}
        self.kept = dict.fromkeys(_FAMILIES.values(), 0)
        self.files: list[tuple[str, str | None, str | None]] = []
        self.publics: list[tuple[int, str, int]] = []
        self.functions: set[tuple[str, int]] = set()
        # Symbols of the module being read, by record index; an inline frame needs its parent.
        self.module: int | None = None
        self.scopes: dict[int, tuple[AddressRange, ...] | None] = {}

    def add(self, record: SymbolRecord) -> bool:
        """Keep a record unless a bound is reached; nothing is kept after the first refusal."""
        if self.full is None:
            self.size += len(_ENCODE(record_to_dict(record)).encode("utf-8")) + 1
            if self.size > self.size_limit:
                self.full = "output_limit"
            elif len(self.records) >= self.maximum:
                self.full = "record_limit"
        if self.full is not None:
            return False
        self.records.append(record)
        return True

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
            self.module, self.scopes = module, {}
        return f"pdb:module:{module:08x}"

    def m(self, module, name, producer, sources):
        _naturals(module)
        _require(isinstance(name, str) and isinstance(producer, str) and isinstance(sources, list)
                 and all(isinstance(path, str) for path in sources))
        self.kept["modules"] += self.add(SymbolRecord(
            f"pdb:module:{module:08x}", RecordKind.COMPILATION_UNIT, re.split(r"[/\\]", name)[-1],
            data={"module_index": module,
                  "module_name_sha256": hashlib.sha256(name.encode("utf-8")).hexdigest(),
                  "source_names_sha256": [hashlib.sha256(path.encode("utf-8")).hexdigest()
                                          for path in sources],
                  "producer": producer, "source_binding": "path_only"}))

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
        self.kept["types"] += self.add(SymbolRecord(
            f"pdb:tpi:{index:08x}", RecordKind.TYPE_LAYOUT, name, data=data))

    def g(self, index, name, segment, offset):
        _naturals(index, segment, offset)
        _require(isinstance(name, str))
        rva = self.rva(segment, offset, 0)
        if rva is None:
            self.kept["public_symbols"] += 1
        else:
            self.publics.append((index, name, rva))

    def f(self, number, path, digest, algorithm):
        _require(number == len(self.files) and isinstance(path, str) and path
                 and (digest is None or isinstance(digest, str))
                 and (algorithm is None) == (digest is None))
        self.files.append((path, digest, algorithm))

    def p(self, module, index, name, segment, offset, size, signature):
        _naturals(module, index, segment, offset, size)
        _require(signature is None or isinstance(signature, dict))
        parent = self.scope(module)
        start = self.rva(segment, offset, size)
        if start is None:
            self.kept["functions"] += 1
            return
        ranges = (AddressRange(start, start + size),) if size else ()
        if not size:
            self.gaps.add("functions_without_address_ranges")
        if self.add(SymbolRecord(
                f"{parent}:symbol:{index:08x}", RecordKind.SYMBOL, name, ranges, parent_key=parent,
                data={"signature": signature, "address_kind": "rva", "rva": start,
                      "module_index": module, "native_record_index": index})):
            self.kept["functions"] += 1
            self.functions.add((name, start))
            self.scopes[index] = None

    def i(self, module, index, owner, name, inlinee, record, source, line, problem, annotations,
          procedure):
        _naturals(module, index, owner, inlinee, record, line)
        parent = self.scope(module)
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
        if self.add(SymbolRecord(
                f"{parent}:symbol:{index:08x}", RecordKind.INLINE_FRAME, name, ranges,
                self.source(source, line), f"{parent}:symbol:{owner:08x}",
                {"inlinee_index": inlinee, "address_kind": "rva",
                 "source_role": "inlinee_definition", "source_binding": "path_only",
                 "native_record_offset": record})):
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
            if not self.add(SymbolRecord(
                    f"{parent}:lines:{section}:{block}:{row}", RecordKind.SOURCE_RANGE,
                    ranges=(AddressRange(base + start, base + end),), source=span, parent_key=parent,
                    data={"source_binding": "path_only", "address_kind": "rva"})):
                break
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
        represented = self.functions
        for index, name, rva in self.publics:
            if (name, rva) not in represented:
                represented.add((name, rva))
                if not self.add(SymbolRecord(
                        f"pdb:public:{index:08x}", RecordKind.SYMBOL, name,
                        data={"rva": rva, "address_kind": "rva", "signature": None,
                              "public_only": True})):
                    continue
            self.kept["public_symbols"] += 1
        self.gaps.update(gaps)
        limits = {*partial, *([self.full] if self.full else [])}
        if limits:
            short = ", ".join(f"{name} {self.kept[name]} of {available[name]}" for name in available
                              if self.kept[name] < available[name])
            self.gaps.update(limits)
            self.gaps.add(f"pdb_records_partial: {short or 'the count pass did not finish'}")
        _require(self.full or all(self.kept[name] <= emitted[name] for name in emitted))
        kinds = {record.kind for record in self.records}
        if not any(record.kind is RecordKind.SYMBOL and not record.data.get("public_only")
                   for record in self.records):
            self.gaps.add("function_ranges_unavailable")
        for kind, gap in ((RecordKind.COMPILATION_UNIT, "compilation_units_unavailable"),
                          (RecordKind.TYPE_LAYOUT, "type_layouts_unavailable"),
                          (RecordKind.SOURCE_RANGE, "source_ranges_unavailable"),
                          (RecordKind.INLINE_FRAME, "inline_frames_not_emitted")):
            if kind not in kinds:
                self.gaps.add(gap)


def parse_pdb(output: bytes, image: Pe, limits) -> tuple[list[SymbolRecord], set[str]]:
    """Return records and gaps; an export without its closing line is refused as a whole."""
    lines = io.BytesIO(output)
    header = json.loads(lines.readline())
    _require(isinstance(header, dict) and header.get("format") == PDB_FORMAT)
    if not isinstance(header.get("guid"), str) or type(header.get("age")) is not int:
        raise ReaderFailure("pdb_export_identity_unavailable")
    if (header["guid"], header["age"]) != (image.guid.hex(), image.age):
        raise ReaderFailure("pdb_export_identity_mismatch")
    export, seen, ended = _Export(image, limits), set(), False
    for line in lines:
        _require(not ended)
        value = json.loads(line)
        if isinstance(value, dict):
            export.finish(value)
            ended = True
            continue
        _require(isinstance(value, list) and value and value[0] in _WIDTHS
                 and len(value) == _WIDTHS[value[0]])
        identity = {"m": 2, "t": 2, "g": 2, "p": 3, "i": 3}.get(value[0])
        if identity is not None:
            key = ("s" if value[0] in "pi" else value[0], *value[1:identity])
            _require(key not in seen)
            seen.add(key)
        getattr(export, value[0])(*value[1:])
    _require(ended)
    return export.records, export.gaps
