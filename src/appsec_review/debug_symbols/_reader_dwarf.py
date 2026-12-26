"""Parser for LLVM dwarfdump's bounded, resolved DWARF presentation."""
from __future__ import annotations

from bisect import bisect_right
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
import hashlib
import io
import json
import posixpath
import re
from typing import Any, BinaryIO

from appsec_review.debug_symbols._reader_binary import ReaderFailure
from appsec_review.debug_symbols.contract import (
    AddressRange,
    RecordKind,
    SourceSpan,
    SymbolIntegrityError,
    SymbolRecord,
)
from appsec_review.debug_symbols.filtering import is_system_or_builtin_path, is_third_party_path


_DIE = re.compile(r"^0x([0-9a-fA-F]+):(\s+)(DW_TAG_\w+|NULL)\s*$")
_QUOTED = re.compile(r'"(?:\\.|[^"\\])*"')
_INTERVAL = re.compile(r"\[(0x[0-9a-fA-F]+),\s*(0x[0-9a-fA-F]+)\)")
_LINE = re.compile(r"^(0x[0-9a-fA-F]+)\s+(\d+)\s+(\d+)\s+(\d+)\s+.*$")


def _is_system_source(span: SourceSpan | None) -> bool:
    if span is None or not span.path:
        return False
    return is_system_or_builtin_path(span.path)


def _compose_dir(directory: str, path: str) -> str:
    """Pure lexical composition; neither path is opened or resolved on the host."""
    if directory and path and not path.startswith(("/", "\\")) and not re.match(r"^[A-Za-z]:", path):
        prefix = directory.rstrip("/\\")
        if (not directory.startswith(("/", "\\"))
                and not re.match(r"^[A-Za-z]:", directory)
                and (path == prefix or path.startswith(prefix + "/"))):
            return path
        return prefix + "/" + path
    return path


def _number(value: str, default=None):
    match = re.match(r"\(?\s*(0x[0-9a-fA-F]+|\d+)(?:\s|[)\" ]|$)", value)
    if not match:
        return default
    raw = match.group(1)
    return int(raw, 16 if raw.startswith("0x") else 10)


def _string(value: str) -> str:
    match = _QUOTED.search(value)
    if not match:
        return ""
    try:
        return json.loads(match.group())
    except ValueError:
        return match.group()[1:-1]


@dataclass(slots=True)
class Die:
    offset: int
    tag: str
    parent: Die | None
    depth: int
    attrs: dict[str, str] = field(default_factory=dict)
    children: list[Die] = field(default_factory=list)

    @property
    def key(self):
        return f"dwarf:info:{self.offset:016x}"


_UNIT_TAGS = ("compile_unit", "skeleton_unit")
_REFERENCES = ("abstract_origin", "specification", "type")
_REFERENCE_BYTES = re.compile(
    rb"\s+DW_AT_(?:abstract_origin|specification|type)\s+\(?\s*(0x[0-9a-fA-F]+)")
_DIE_BYTES = re.compile(rb"0x([0-9a-fA-F]+):(\s+)(?:DW_TAG_\w+|(NULL))\s*$")
_HASH_BLOCK_BYTES = 1 << 20
_SECTION_BYTES = re.compile(rb"\.(\w+) contents:")
_REQUIRED_SECTIONS = frozenset({b"debug_info", b"debug_line", b"debug_ranges", b"debug_rnglists"})


@dataclass(slots=True)
class _Unit:
    """One top-level DIE and the byte span of its text in the dump."""
    root: Die
    start: int
    end: int


def _unit_dies(lines, limits) -> dict[int, Die]:
    dies: dict[int, Die] = {}
    stack: list[Die] = []
    current = None
    attribute = None
    for line in lines:
        if line.startswith("0x"):
            match = _DIE.match(line)
            if match:
                offset, whitespace, tag = match.groups()
                depth = (len(whitespace) - 1) // 2
                if depth >= limits["max_depth"]:
                    raise ReaderFailure("depth_limit")
                while stack and stack[-1].depth >= depth:
                    stack.pop()
                current, attribute = None, None
                if tag == "NULL":
                    continue
                number = int(offset, 16)
                if number in dies or (depth and not stack):
                    raise ReaderFailure("malformed_tool_output")
                current = Die(number, tag[7:], stack[-1] if stack else None, depth)
                if current.parent:
                    current.parent.children.append(current)
                dies[number] = current
                stack.append(current)
                continue
            if "Compile Unit:" in line:
                current, attribute = None, None
                continue
        if current is None:
            continue
        parts = line.split(None, 1)
        if len(parts) == 2 and line[0].isspace() and parts[0].startswith("DW_AT_"):
            attribute, value = parts[0][6:], parts[1]
            if attribute in current.attrs:
                raise ReaderFailure("malformed_tool_output")
            current.attrs[attribute] = value
        elif attribute and parts:
            current.attrs[attribute] += "\n" + line.strip()
    return dies


class _Dump:
    """Reads a dwarfdump presentation one compile unit at a time.

    A linked program's dump is several times larger than its records, so only the unit being
    converted, plus the few entries other units refer to, are held in memory.
    """

    def __init__(self, stream: BinaryIO, limits: Mapping[str, Any], gaps: set[str]):
        self.stream = stream
        self.limits = limits
        self.units: list[_Unit] = []
        self.sha256 = ""
        self._external: set[int] = set()
        lines = _LineTables(limits, gaps)
        self._scan(lines)
        self.tables, self.line_records = lines.finish()
        self.shared = self._shared_dies()

    def _scan(self, line_tables: _LineTables) -> None:
        digest = hashlib.sha256()
        # Hashed in blocks: hashlib gives up the interpreter lock on every update once it has seen
        # one long line, which makes readers on several threads wait for each other at each line.
        unhashed: list[bytes] = []
        unhashed_bytes = 0
        sections: set[bytes] = set()
        section = b""
        position = count = 0
        last_offset = -1
        root_offset = 0
        root_lines: list[str] | None = None
        references: set[int] = set()

        def close(end: int) -> None:
            nonlocal references, root_lines
            if self.units and self.units[-1].end < 0:
                self.units[-1].end = end
                self._external.update(
                    item for item in references if item < root_offset or item > last_offset)
            references, root_lines = set(), None

        def finish_root() -> None:
            nonlocal root_lines
            if root_lines is not None:
                self.units[-1].root = next(iter(_unit_dies(root_lines, self.limits).values()))
                root_lines = None

        for raw in self.stream:
            unhashed.append(raw)
            unhashed_bytes += len(raw)
            if unhashed_bytes >= _HASH_BLOCK_BYTES:
                digest.update(b"".join(unhashed))
                unhashed, unhashed_bytes = [], 0
            here, position = position, position + len(raw)
            if raw.startswith(b".") and (match := _SECTION_BYTES.match(raw)):
                finish_root()
                close(here)
                section = match.group(1)
                sections.add(section)
                continue
            if section == b"debug_line":
                line_tables.feed(raw.rstrip(b"\r\n").decode("utf-8", "strict"))
                continue
            if section != b"debug_info":
                continue
            if raw.startswith(b"0x"):
                match = _DIE_BYTES.match(raw)
                if match is None:
                    if b"Compile Unit:" in raw:
                        finish_root()
                        close(here)
                        version = re.search(rb"version = (0x[0-9a-fA-F]+)", raw)
                        if version and not 2 <= int(version.group(1), 16) <= 5:
                            raise ReaderFailure("unsupported_dwarf_version")
                    continue
                finish_root()
                if match.group(3):
                    continue
                offset = int(match.group(1), 16)
                if offset <= last_offset:
                    raise ReaderFailure("malformed_tool_output")
                if len(match.group(2)) <= 2:
                    close(here)
                    root_offset = offset
                    root_lines = [raw.decode("utf-8", "strict").rstrip("\r\n")]
                    self.units.append(_Unit(Die(offset, "", None, 0), here, -1))
                elif not self.units or self.units[-1].end >= 0:
                    raise ReaderFailure("malformed_tool_output")
                last_offset = offset
                count += 1
                if count > self.limits["max_records"] * 8:
                    raise ReaderFailure("record_limit")
                continue
            if root_lines is not None:
                root_lines.append(raw.decode("utf-8", "strict").rstrip("\r\n"))
            match = _REFERENCE_BYTES.match(raw)
            if match:
                reference = int(match.group(1), 16)
                if reference < root_offset or reference > last_offset:
                    references.add(reference)
        finish_root()
        close(position)
        digest.update(b"".join(unhashed))
        self.sha256 = digest.hexdigest()
        if not _REQUIRED_SECTIONS <= sections:
            raise ReaderFailure("malformed_tool_output")
        if not any(unit.root.tag in _UNIT_TAGS for unit in self.units):
            raise ReaderFailure("dwarf_compilation_units_unavailable")

    def dies(self, unit: _Unit) -> dict[int, Die]:
        self.stream.seek(unit.start)
        return _unit_dies(
            self.stream.read(unit.end - unit.start).decode("utf-8", "strict").split("\n"), self.limits)

    def _shared_dies(self) -> dict[int, Die]:
        """Copy only the entries reachable from another compile unit (cross-unit LTO references)."""
        shared: dict[int, Die] = {}
        starts = [unit.root.offset for unit in self.units]
        wanted: dict[int, list[int]] = {}
        for offset in sorted(self._external):
            index = bisect_right(starts, offset) - 1
            if index >= 0:
                wanted.setdefault(index, []).append(offset)
        for index, pending in wanted.items():
            dies = self.dies(self.units[index])

            def keep(die: Die) -> Die:
                chain = []
                cur: Die | None = die
                while cur is not None and cur.offset not in shared:
                    chain.append(cur)
                    cur = cur.parent
                parent = shared[cur.offset] if cur is not None else None
                for item in reversed(chain):
                    parent = shared[item.offset] = Die(item.offset, item.tag, parent, item.depth, item.attrs)
                return shared[die.offset]

            expanded: set[int] = set()
            while pending:
                offset = pending.pop()
                die = dies.get(offset)
                if die is None or offset in expanded:
                    continue
                expanded.add(offset)
                keep(die).children = [keep(child) for child in die.children if child.tag == "subrange_type"]
                pending.extend(
                    reference for name in _REFERENCES
                    if (reference := _number(die.attrs.get(name, ""))) is not None)
            _unlink(dies)
        return shared


def _unlink(dies: Mapping[int, Die]) -> None:
    """Break parent/child cycles so a finished unit is freed at once, not at a later collection."""
    for die in dies.values():
        die.parent = None
        die.children = []


class _LineTables:
    """Incremental reader of the ``.debug_line`` presentation."""

    def __init__(self, limits, gaps):
        self.limits, self.gaps = limits, gaps
        self.tables: dict[int, dict[int, dict[str, str]]] = {}
        self.records: list[SymbolRecord] = []
        self.current: int | None = None
        self.directories: dict[int, str] = {}
        self.files: dict[int, dict[str, str]] = {}
        self.file_index: int | None = None
        self.pending: tuple[int, int, int, int, int] | None = None
        self.row_index = 0
        self.last_table: int | None = None
        self.max_raw_rows = max(limits["max_records"] * 8, 64)

    def feed(self, line: str) -> None:
        if line.startswith("0x"):
            self._row(line)
            return
        match = re.match(r"debug_line\[(0x[0-9a-fA-F]+)\]", line)
        if match:
            if self.pending:
                self.gaps.add("source_ranges_unterminated_sequence")
            self.current = int(match.group(1), 16)
            self.directories, self.files, self.pending = {}, {}, None
            self.tables[self.current] = self.files
            self.row_index = 0
            return
        match = re.match(r"include_directories\[\s*(\d+)\]\s*=\s*(.*)", line)
        if match:
            self.directories[int(match.group(1))] = _string(match.group(2))
            return
        match = re.match(r"file_names\[\s*(\d+)\]:", line)
        if match:
            self.file_index = int(match.group(1))
            self.files[self.file_index] = {}
            return
        match = re.match(r"\s+(name|dir_index|md5_checksum):\s*(.*)", line)
        if match and self.file_index is not None:
            key, value = match.groups()
            self.files[self.file_index][key] = value
            if key == "dir_index":
                self.files[self.file_index]["directory"] = self._directory(value)

    def _directory(self, value: str) -> str:
        dir_idx = _number(value, 0)
        directory = self.directories.get(dir_idx, "")
        return _compose_dir(self.directories.get(0, ""), directory) if dir_idx else directory

    def _row(self, line: str) -> None:
        match = _LINE.match(line)
        if not match or self.current is None:
            return
        address = int(match.group(1), 16)
        if address >= 2**64:
            raise ReaderFailure("malformed_tool_output")
        lineno, column, index = map(int, match.groups()[1:])
        if self.pending:
            start, number, col, old_index, old_row = self.pending
            if address < start:
                raise ReaderFailure("malformed_tool_output")
            if address > start and number:
                self._range(start, address, number, col, old_index, old_row)
        self.pending = (None if "end_sequence" in line
                        else (address, lineno, column, index, self.row_index))
        self.row_index += 1
        if self.row_index > self.max_raw_rows:
            raise ReaderFailure("record_limit")

    def _range(self, start: int, end: int, number: int, col: int, index: int, row: int) -> None:
        info = self.files.get(index)
        if not info or "name" not in info:
            self.gaps.add("source_ranges_file_unavailable")
            return
        # Pure string composition; neither path is opened or resolved.
        path = _compose_dir(self._directory(info.get("dir_index", "")), _string(info["name"]))
        checksum = info.get("md5_checksum")
        if checksum and not re.fullmatch(r"[a-fA-F0-9]{32}", checksum):
            raise ReaderFailure("malformed_tool_output")
        checksum = checksum.lower() if checksum else None
        prev = self.records[-1] if self.records and self.last_table == self.current else None
        if (prev is not None and prev.source is not None and prev.ranges
                and prev.ranges[-1].end == start and prev.source.path == path
                and prev.source.line == number and prev.source.checksum == checksum):
            self.records[-1] = replace(prev, ranges=(AddressRange(prev.ranges[0].start, end),))
            return
        self.records.append(SymbolRecord(
            f"dl:{self.current:x}:{row}", RecordKind.SOURCE_RANGE,
            ranges=(AddressRange(start, end),),
            source=SourceSpan(path, number, col, checksum, "md5" if checksum else None),
            data={"source_binding": "path_only", "address_kind": "link_virtual_address"},
        ))
        self.last_table = self.current
        if len(self.records) > self.limits["max_records"]:
            raise ReaderFailure("record_limit")

    def finish(self):
        if self.pending:
            self.gaps.add("source_ranges_unterminated_sequence")
        return self.tables, self.records


def parse_dwarf(
    dump: str | bytes | BinaryIO, limits, *, expected_sha256: str | None = None,
) -> tuple[list[SymbolRecord], set[str]]:
    """Convert a dwarfdump presentation, given as text or as an open binary file, to records."""
    if isinstance(dump, str):
        dump = dump.encode("utf-8")
    gaps = {"variable_locations_not_indexed", "source_paths_unverified"}
    reader = _Dump(io.BytesIO(dump) if isinstance(dump, bytes) else dump, limits, gaps)
    if expected_sha256 is not None and reader.sha256 != expected_sha256:
        raise SymbolIntegrityError("debug-symbol retained export changed")
    tables, line_records, shared = reader.tables, reader.line_records, reader.shared
    dies: dict[int, Die] = {}
    line_owners: dict[int, list[Die]] = {}
    for die in (item.root for item in reader.units):
        if die.tag in _UNIT_TAGS:
            table = _number(die.attrs.get("stmt_list", ""))
            if table is not None:
                line_owners.setdefault(table, []).append(die)
    for index, record in enumerate(line_records):
        parts = record.key.split(":")
        table = int(parts[1] if parts[0] == "dl" else parts[2], 16)
        owners = line_owners.get(table, [])
        if len(owners) == 1:
            cu_comp_dir = _string(owners[0].attrs.get("comp_dir", ""))
            updated_source = record.source
            if updated_source is not None:
                composed = _compose_dir(cu_comp_dir, updated_source.path)
                if composed != updated_source.path:
                    updated_source = replace(updated_source, path=composed)
            line_records[index] = replace(record, parent_key=owners[0].key, source=updated_source)
        else:
            if owners and record.source is not None:
                shared_dirs = {_string(owner.attrs.get("comp_dir", "")) for owner in owners} - {""}
                if len(shared_dirs) == 1:
                    composed = _compose_dir(next(iter(shared_dirs)), record.source.path)
                    if composed != record.source.path:
                        line_records[index] = replace(record, source=replace(record.source, path=composed))
            gaps.add("source_range_compilation_unit_ambiguous" if owners
                     else "source_range_compilation_unit_unavailable")

    def lookup(reference: int) -> Die | None:
        return dies.get(reference) or shared.get(reference)

    def inherited_with_owner(die: Die, attribute: str) -> tuple[Die, str]:
        seen = set()
        for _ in range(limits["max_depth"]):
            if attribute in die.attrs:
                return die, die.attrs[attribute]
            reference = _number(die.attrs.get("abstract_origin", die.attrs.get("specification", "")))
            if reference is None:
                return die, ""
            if reference in seen:
                raise ReaderFailure("dwarf_reference_cycle")
            seen.add(reference)
            target = lookup(reference)
            if target is None:
                gaps.add("dwarf_reference_unavailable")
                return die, ""
            die = target
        raise ReaderFailure("depth_limit")

    def inherited(die: Die, attribute: str):
        return inherited_with_owner(die, attribute)[1]

    def name(die):
        return _string(inherited(die, "name"))

    def qualified_name(die):
        owner_die, _ = inherited_with_owner(die, "name")
        leaf = name(die)
        if not leaf or "/" in leaf or "\\" in leaf:
            return ""
        parts = [leaf]
        cur = owner_die.parent
        depth_guard = 0
        while cur is not None and depth_guard < limits["max_depth"]:
            depth_guard += 1
            if cur.tag in ("compile_unit", "skeleton_unit", "partial_unit", "type_unit"):
                break
            if cur.tag in ("namespace", "structure_type", "class_type", "union_type"):
                scope_part = _string(cur.attrs.get("name", ""))
                if scope_part and "/" not in scope_part and "\\" not in scope_part:
                    parts.append(scope_part)
            cur = cur.parent
        if len(parts) <= 1:
            return ""
        return "::".join(reversed(parts))

    def unit(die):
        while die.parent:
            die = die.parent
        return die

    def source(die, prefix="decl"):
        owner_die, raw_file = inherited_with_owner(die, prefix + "_file")
        owner_cu = unit(owner_die)
        cu = unit(die)
        path = _string(raw_file)
        line = _number(inherited(die, prefix + "_line"), 0)
        if not path:
            file_id = _number(raw_file)
            table = tables.get(_number(owner_cu.attrs.get("stmt_list", ""), 0), {})
            entry = table.get(file_id, {})
            path = _compose_dir(entry.get("directory", ""), _string(entry.get("name", "")))
        comp_dir = _string(owner_cu.attrs.get("comp_dir", "")) or _string(cu.attrs.get("comp_dir", ""))
        path = _compose_dir(comp_dir, path)
        if not path or not line:
            return None
        return SourceSpan(path, line, _number(inherited(die, prefix + "_column"), 0))

    type_cache: dict[int, str] = {}

    def type_name(reference, seen=()):
        if reference is None or reference == 0:
            return "void"
        if not seen and reference in type_cache:
            return type_cache[reference]
        if reference in seen:
            gaps.add("types_recursive_reference")
            return f"<type@{reference:x}>"
        if len(seen) >= limits["max_depth"]:
            raise ReaderFailure("depth_limit")
        die = lookup(reference)
        if not die:
            gaps.add("types_reference_unavailable")
            return f"<type@{reference:x}>"
        result = name(die)
        if not result:
            inner = _number(inherited(die, "type"))
            wrapped = type_name(inner, (*seen, reference))
            result = {
                "pointer_type": wrapped + " *", "reference_type": wrapped + " &",
                "rvalue_reference_type": wrapped + " &&", "const_type": "const " + wrapped,
                "volatile_type": "volatile " + wrapped, "restrict_type": "restrict " + wrapped,
                "array_type": wrapped + "[]",
            }.get(die.tag, f"<{die.tag}@{reference:x}>")
        if not seen:
            type_cache[reference] = result
        return result

    def type_size_and_bounds(reference, seen=()):
        if reference is None or reference == 0 or reference in seen or len(seen) >= limits["max_depth"]:
            return None, []
        tdie = lookup(reference)
        if tdie is None:
            return None, []
        direct_size = _number(tdie.attrs.get("byte_size", ""))
        if tdie.tag == "array_type":
            bounds = []
            for child in tdie.children:
                if child.tag != "subrange_type":
                    continue
                cnt = _number(child.attrs.get("count", ""))
                if cnt is None:
                    lb = _number(child.attrs.get("lower_bound", ""), 0)
                    ub = _number(child.attrs.get("upper_bound", ""))
                    if lb is not None and ub is not None and ub >= lb:
                        cnt = ub - lb + 1
                if isinstance(cnt, int) and cnt > 0:
                    bounds.append(cnt)
            if direct_size is None and bounds:
                inner_ref = _number(inherited(tdie, "type"))
                elem_size, _ = type_size_and_bounds(inner_ref, (*seen, reference))
                if isinstance(elem_size, int) and elem_size > 0:
                    prod = elem_size
                    for b in bounds:
                        prod *= b
                    direct_size = prod
            return direct_size, bounds
        if tdie.tag in ("pointer_type", "reference_type", "rvalue_reference_type", "ptr_to_member_type"):
            return (direct_size if isinstance(direct_size, int) and direct_size > 0 else 8), []
        if tdie.tag in ("const_type", "volatile_type", "restrict_type", "typedef", "atomic_type"):
            inner_ref = _number(inherited(tdie, "type"))
            inner_size, inner_bounds = type_size_and_bounds(inner_ref, (*seen, reference))
            return (direct_size if isinstance(direct_size, int) and direct_size > 0 else inner_size), inner_bounds
        return (direct_size if isinstance(direct_size, int) and direct_size >= 0 else None), []

    def intervals(die):
        ranges = die.attrs.get("ranges", "")
        result = tuple(AddressRange(int(a, 16), int(b, 16)) for a, b in _INTERVAL.findall(ranges))
        if ranges and not result:
            gaps.add("address_ranges_unavailable")
        if not result:
            low, high = _number(die.attrs.get("low_pc", "")), _number(die.attrs.get("high_pc", ""))
            if low is not None and high is not None and high > low:
                result = (AddressRange(low, high),)
        return result

    records: list[SymbolRecord] = []
    seen_types: set[tuple[Any, ...]] = set()

    def convert(die: Die) -> None:
        metadata: dict[str, Any] = {
            "native_offset": die.offset, "source_binding": "path_only",
            "address_kind": "link_virtual_address",
        }
        if die.tag in ("compile_unit", "skeleton_unit"):
            if "dwo_name" in die.attrs or "GNU_dwo_name" in die.attrs or die.tag == "skeleton_unit":
                gaps.add("split_dwarf_unavailable")
            metadata.update({
                "producer": _string(die.attrs.get("producer", "")),
                "language": die.attrs.get("language", "").strip("()"),
                "compilation_directory_sha256": hashlib.sha256(
                    _string(die.attrs.get("comp_dir", "")).encode("utf-8")).hexdigest(),
                "source_name_sha256": hashlib.sha256(name(die).encode("utf-8")).hexdigest(),
            })
            recorded_name = name(die)
            span_path = _compose_dir(_string(die.attrs.get("comp_dir", "")), recorded_name)
            display_name = re.split(r"[/\\]", recorded_name)[-1]
            records.append(SymbolRecord(die.key, RecordKind.COMPILATION_UNIT, display_name,
                                        intervals(die), SourceSpan(span_path, 1) if span_path else None,
                                        data=metadata))
        elif die.tag == "subprogram":
            ranges = intervals(die)
            decl_source = source(die)
            if not ranges and _is_system_source(decl_source):
                return
            parameters = [type_name(_number(inherited(child, "type"))) for child in die.children
                          if child.tag == "formal_parameter"]
            if any(child.tag == "unspecified_parameters" for child in die.children):
                parameters.append("...")
            metadata["signature"] = {
                "return_type": type_name(_number(inherited(die, "type"))),
                "parameter_types": parameters,
                "variadic": "..." in parameters,
            }
            metadata["linkage_name"] = _string(inherited(die, "linkage_name"))
            qname = qualified_name(die)
            if qname:
                metadata["qualified_name"] = qname
            if not ranges:
                gaps.add("functions_without_address_ranges")
            records.append(SymbolRecord(die.key, RecordKind.SYMBOL, name(die), ranges,
                                        decl_source, unit(die).key, metadata))
        elif die.tag == "inlined_subroutine":
            parent = die.parent
            while parent and parent.tag not in ("subprogram", "inlined_subroutine"):
                parent = parent.parent
            metadata["abstract_origin"] = _number(die.attrs.get("abstract_origin", ""))
            qname = qualified_name(die)
            if qname:
                metadata["qualified_name"] = qname
            inline_decl = source(die, "decl")
            if inline_decl is not None and inline_decl.path:
                if is_system_or_builtin_path(inline_decl.path):
                    metadata["inlinee_is_system"] = True
                elif is_third_party_path(inline_decl.path):
                    metadata["inlinee_is_third_party"] = True
            ranges = intervals(die)
            if not ranges:
                gaps.add("inline_ranges_unavailable")
            records.append(SymbolRecord(die.key, RecordKind.INLINE_FRAME, name(die), ranges,
                                        source(die, "call"), parent.key if parent else None, metadata))
        elif die.tag in ("structure_type", "class_type", "union_type", "enumeration_type",
                         "array_type", "typedef", "base_type", "pointer_type"):
            decl_source = source(die)
            if _is_system_source(decl_source):
                return
            byte_size = _number(die.attrs.get("byte_size", ""))
            if (
                "declaration" in die.attrs
                and byte_size is None
                and not die.children
                and die.tag in ("structure_type", "class_type", "union_type", "enumeration_type")
            ):
                return
            members = []
            for child in die.children:
                if child.tag not in ("member", "inheritance"):
                    continue
                location = child.attrs.get("data_member_location", "")
                offset = 0 if die.tag == "union_type" and not location else _number(location)
                if offset is None:
                    gaps.add("type_member_location_unavailable")
                mtype_ref = _number(inherited(child, "type"))
                msize, mbounds = type_size_and_bounds(mtype_ref)
                member_entry = {
                    "name": name(child), "offset": offset,
                    "type": type_name(mtype_ref),
                    "bit_size": _number(child.attrs.get("bit_size", "")),
                    "data_bit_offset": _number(child.attrs.get("data_bit_offset", "")),
                }
                if isinstance(msize, int) and msize > 0:
                    member_entry["byte_size"] = msize
                if mbounds:
                    member_entry["array_bounds"] = mbounds
                members.append(member_entry)
            qname = qualified_name(die)
            if qname:
                metadata["qualified_name"] = qname
            if die.tag in ("pointer_type", "typedef"):
                inner_ref = _number(inherited(die, "type"))
                if inner_ref is not None:
                    metadata["target_type"] = type_name(inner_ref)
            metadata.update({
                "type_kind": die.tag, "byte_size": byte_size,
                "members": members,
            })
            if die.tag == "array_type":
                element = _number(inherited(die, "type"))
                dimensions = []
                for child in die.children:
                    if child.tag != "subrange_type":
                        continue
                    dimension = {}
                    for field in ("lower_bound", "upper_bound", "count"):
                        raw = child.attrs.get(field, "").strip().removeprefix("(").removesuffix(")").strip()
                        dimension[field] = (int(raw, 16 if raw.lstrip("-").startswith("0x") else 10)
                                            if re.fullmatch(r"-?(?:0x[0-9a-fA-F]+|\d+)", raw) else None)
                    if "count" not in child.attrs and all(
                            dimension[field] is not None for field in ("lower_bound", "upper_bound")):
                        dimension["count"] = dimension["upper_bound"] - dimension["lower_bound"] + 1
                    if dimension["count"] is None or dimension["count"] < 0:
                        dimension["count"] = None
                        gaps.add("array_dimensions_unavailable")
                    dimensions.append(dimension)
                if not dimensions:
                    gaps.add("array_dimensions_unavailable")
                if element is None:
                    gaps.add("array_element_type_unavailable")
                metadata.update(element_type_offset=element,
                                element_type=type_name(element) if element is not None else None,
                                dimensions=dimensions)
            norm_decl = None
            if decl_source is not None:
                cu_dir = _string(unit(die).attrs.get("comp_dir", ""))
                raw_decl = _compose_dir(cu_dir, decl_source.path) if cu_dir else decl_source.path
                norm_decl = (posixpath.normpath(raw_decl), decl_source.line, decl_source.column)
            dedup_key = (
                die.tag,
                name(die) or type_name(die.offset),
                byte_size,
                metadata.get("element_type"),
                norm_decl,
                tuple((m["name"], m["offset"], m["type"], m["bit_size"], m["data_bit_offset"]) for m in members),
                tuple((d.get("lower_bound"), d.get("upper_bound"), d.get("count"))
                      for d in metadata.get("dimensions", ())),
            )
            if dedup_key in seen_types:
                return
            seen_types.add(dedup_key)
            if metadata["byte_size"] is None:
                gaps.add("type_size_unavailable")
            records.append(SymbolRecord(die.key, RecordKind.TYPE_LAYOUT, name(die),
                                        source=decl_source, parent_key=unit(die).key, data=metadata))
        if "location" in die.attrs:
            gaps.add("location_expressions_not_evaluated")
        if any(key in die.attrs for key in ("optimized", "GNU_all_call_sites", "call_all_calls")):
            gaps.add("optimized_debug_information")
        if len(records) > limits["max_records"]:
            raise ReaderFailure("record_limit")

    for item in reader.units:
        dies = reader.dies(item)
        type_cache.clear()
        for die in dies.values():
            convert(die)
        _unlink(dies)
    line_records = _coalesce_function_line_records(records, line_records)
    if not line_records:
        gaps.add("source_ranges_unavailable")
    if any(record.source and not record.source.checksum for record in line_records):
        gaps.add("source_checksums_unavailable")
    if not any(record.kind is RecordKind.SYMBOL for record in records):
        gaps.add("functions_unavailable")
    if not any(record.kind is RecordKind.INLINE_FRAME for record in records):
        gaps.add("inline_frames_not_emitted")
    if not any(record.kind is RecordKind.TYPE_LAYOUT for record in records):
        gaps.add("type_layouts_unavailable")
    records.extend(line_records)
    if len(records) > limits["max_records"]:
        raise ReaderFailure("record_limit")
    return records, gaps


def _coalesce_function_line_records(
    records: list[SymbolRecord], line_records: list[SymbolRecord],
) -> list[SymbolRecord]:
    """Merge non-contiguous intervals of the same (CU, unique enclosing function, file, line)."""
    if len(line_records) <= 1:
        return line_records
    sym_is_system: dict[str, bool] = {}
    cu_raw: dict[str, list[tuple[int, int, str]]] = {}
    for rec in records:
        if rec.kind is RecordKind.SYMBOL and rec.parent_key and rec.ranges:
            sym_is_system[rec.key] = _is_system_source(rec.source)
            bucket = cu_raw.setdefault(rec.parent_key, [])
            for iv in rec.ranges:
                bucket.append((iv.start, iv.end, rec.key))
    if not cu_raw:
        return [lr for lr in line_records if not _is_system_source(lr.source)]
    cu_index: dict[str, tuple[list[int], list[int], list[tuple[int, int, str]]]] = {}
    for cu_key, items in cu_raw.items():
        items.sort(key=lambda entry: (entry[0], -entry[1], entry[2]))
        starts = [entry[0] for entry in items]
        prefix_max: list[int] = []
        running = 0
        for _, end, _ in items:
            if end > running:
                running = end
            prefix_max.append(running)
        cu_index[cu_key] = (starts, prefix_max, items)

    def unique_enclosing(cu_key: str, start: int, end: int) -> str | None:
        indexed = cu_index.get(cu_key)
        if indexed is None:
            return None
        starts, prefix_max, items = indexed
        idx = bisect_right(starts, start) - 1
        found: str | None = None
        while idx >= 0 and prefix_max[idx] >= end:
            fn_start, fn_end, fn_key = items[idx]
            if fn_start <= start and end <= fn_end and fn_key != found:
                if found is not None:
                    return None
                found = fn_key
            idx -= 1
        return found

    slots: list[list[Any]] = []
    active: dict[tuple[Any, ...], list[Any]] = {}
    for lr in line_records:
        if lr.parent_key is None or lr.source is None or len(lr.ranges) != 1:
            slots.append([lr, None])
            continue
        iv = lr.ranges[0]
        fn_key = unique_enclosing(lr.parent_key, iv.start, iv.end)
        if _is_system_source(lr.source) and (fn_key is None or not sym_is_system.get(fn_key, False)):
            continue
        if fn_key is None:
            slots.append([lr, None])
            continue
        gkey = (
            lr.parent_key, fn_key, lr.source.path, lr.source.line,
            lr.source.checksum, lr.source.checksum_kind,
        )
        existing = active.get(gkey)
        if existing is not None and len(existing[1]) < 32:
            existing[1].append((iv.start, iv.end))
        else:
            slot = [lr, [(iv.start, iv.end)]]
            slots.append(slot)
            active[gkey] = slot

    coalesced: list[SymbolRecord] = []
    for base, intervals in slots:
        if not intervals or len(intervals) == 1:
            coalesced.append(base)
            continue
        intervals.sort()
        merged: list[AddressRange] = []
        cur_s, cur_e = intervals[0]
        for nxt_s, nxt_e in intervals[1:]:
            if nxt_s <= cur_e:
                if nxt_e > cur_e:
                    cur_e = nxt_e
            else:
                merged.append(AddressRange(cur_s, cur_e))
                cur_s, cur_e = nxt_s, nxt_e
        merged.append(AddressRange(cur_s, cur_e))
        coalesced.append(replace(base, ranges=tuple(merged)))
    return coalesced
