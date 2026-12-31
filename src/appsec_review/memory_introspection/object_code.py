"""Read calls to named functions, with their source lines, out of compiled object files.

This is a third account of the program that shares nothing with the compiler's intermediate code or the source
parser: the machine code the build really produced. It sees what the optimiser left, so a call missing here proves
nothing, but a call present here that no other route found is a real miss. Only the ELF reader is specific to one
kind of build; a COFF and PDB reader would produce the same ``ObjectCall`` rows.
"""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
import posixpath
import struct
import zlib

from ..jobs.job_cpp_compiled_analysis.reader_process import ReaderStopped, read_within_limit
from ..storage.shared import PublicationThreadPoolExecutor
from .clang_ir import PROJECT, VENDORED, PathMap

CALL, JUMP, ADDRESS = "call", "tail call", "address taken"
_CPU_SECONDS = 120
_X86_64, _AARCH64 = 62, 183
_EXECUTABLE, _COMPRESSED = 0x4, 0x800
_MAX_SECTION = 1 << 30


@dataclass(frozen=True, slots=True)
class ObjectCall:
    """One place in the machine code that names a function defined or used elsewhere."""

    symbol: str
    how: str
    path: str  # as the debug information spells it; "" when there is none for this address
    line: int
    column: int


@dataclass(frozen=True, slots=True)
class ObjectFile:
    """One object file and the source file it was compiled from."""

    path: Path
    unit: str
    source: str


@dataclass(slots=True)
class ObjectCode:
    """Every named call in a program's object files."""

    calls: dict[ObjectCall, list[str]] = field(default_factory=dict)  # which units hold it
    read: list[ObjectFile] = field(default_factory=list)
    unread: list[tuple[str, str]] = field(default_factory=list)  # (source file, reason)


@dataclass(frozen=True, slots=True)
class ObjectSite:
    """An ``ObjectCall`` placed in the target."""

    symbol: str
    path: str
    origin: str
    line: int
    column: int
    units: tuple[str, ...]


class ObjectRoute:
    """The calls of one program, with the build's file names translated to target paths."""

    def __init__(self, code: ObjectCode, vendored: tuple[str, ...] = (), vendored_files: frozenset[str] = frozenset()) -> None:
        self.read, self.unread = code.read, code.unread
        paths = PathMap(roots=tuple((root, "") for root in source_roots(code)), vendored=vendored, vendored_files=vendored_files)
        self.sites: list[ObjectSite] = []
        self.unplaced = 0  # calls the optimiser left without a source line
        for call, units in code.calls.items():
            if call.how == ADDRESS:
                continue
            path, origin = paths.resolve(call.path)
            if call.line and origin in {PROJECT, VENDORED}:
                self.sites.append(ObjectSite(call.symbol, path, origin, call.line, call.column, tuple(units)))
            elif not call.line:
                self.unplaced += 1
        self.sites.sort(key=lambda site: (site.path, site.line, site.column, site.symbol))


def source_roots(code: ObjectCode) -> list[str]:
    """Where the build kept the sources, worked out from files whose place in the target is known.

    Builds run in their own folder and may rewrite it in the debug information, so it cannot be assumed.
    """
    sources = {item.unit: item.source for item in code.read}
    roots = set()
    for call, units in code.calls.items():
        path = posixpath.normpath(call.path)
        for unit in units:
            if path.endswith("/" + sources[unit]):
                roots.add(path[:-len(sources[unit])])
    return sorted(roots, key=lambda root: (-len(root), root))


@dataclass(slots=True)
class _Section:
    name: str
    kind: int
    flags: int
    offset: int
    size: int
    link: int
    info: int
    entry: int


class _Elf:
    """The few parts of a 64-bit little-endian ELF relocatable file this reader needs."""

    def __init__(self, data: bytes) -> None:
        if data[:4] == b"BC\xc0\xde":
            raise ValueError("this is LLVM bitcode from link-time optimisation, not machine code")
        if data[:4] != b"\x7fELF":
            raise ValueError("this is not an ELF object file")
        if data[4] != 2 or data[5] != 1:
            raise ValueError("only 64-bit little-endian object files are supported")
        self.data = data
        kind, self.machine = struct.unpack_from("<HH", data, 16)
        if kind != 1:
            raise ValueError("this ELF file is not an object file")
        if self.machine not in (_X86_64, _AARCH64):
            raise ValueError(f"machine type {self.machine} is not supported")
        table = struct.unpack_from("<Q", data, 40)[0]
        entry, count, names = struct.unpack_from("<HHH", data, 58)
        if count == 0:
            count = struct.unpack_from("<Q", data, table + 32)[0]
        if names == 0xFFFF:
            names = struct.unpack_from("<I", data, table + 40)[0]
        raw = [struct.unpack_from("<IIQQQQIIQQ", data, table + index * entry) for index in range(count)]
        start = raw[names][4]
        self.sections = [_Section(self._text(start + row[0]), row[1], row[2], row[4], row[5], row[6], row[7], row[9])
                         for row in raw]
        self.symbols = self._symbols()

    def _text(self, offset: int) -> str:
        return self.data[offset:self.data.index(b"\0", offset)].decode("utf-8", "replace")

    def _symbols(self) -> list[tuple[str, int, int]]:
        """(name, section number, value) for each symbol; section 0 means defined elsewhere."""
        table = next((section for section in self.sections if section.kind == 2), None)
        if table is None:
            return []
        extended = next((section for section in self.sections if section.kind == 18), None)
        names, rows = self.sections[table.link].offset, []
        for index in range(table.size // 24):
            name, _info, _other, section, value, _size = struct.unpack_from("<IBBHQQ", self.data, table.offset + index * 24)
            if section == 0xFFFF and extended is not None:
                section = struct.unpack_from("<I", self.data, extended.offset + index * 4)[0]
            rows.append((self._text(names + name) if name else "", section, value))
        return rows

    def content(self, name: str) -> tuple[int, bytes]:
        """(section number, bytes), decompressed; (0, b"") when the file has no such section."""
        for number, section in enumerate(self.sections):
            if section.name == name:
                data = self.data[section.offset:section.offset + section.size]
                if section.flags & _COMPRESSED:
                    kind, _, size, _ = struct.unpack_from("<IIQQ", data)
                    if kind != 1:
                        raise ValueError("the debug information uses a compression this reader does not support")
                    if size > _MAX_SECTION:
                        raise ValueError("the debug information is too big")
                    data = zlib.decompressobj().decompress(data[24:], size)
                return number, data
        return 0, b""

    def relocations(self, target: int) -> Iterable[tuple[int, int, int, int]]:
        """(offset, kind, symbol number, addend) for every relocation that applies to one section."""
        for section in self.sections:
            if section.kind == 4 and section.info == target:
                for position in range(section.offset, section.offset + section.size, 24):
                    offset, info, addend = struct.unpack_from("<QQq", self.data, position)
                    yield offset, info & 0xFFFFFFFF, info >> 32, addend


class _Cursor:
    def __init__(self, data: bytes, position: int = 0) -> None:
        self.data, self.position = data, position

    def number(self, size: int) -> int:
        value = int.from_bytes(self.data[self.position:self.position + size], "little")
        self.position += size
        return value

    def unsigned(self) -> int:
        value = shift = 0
        while True:
            byte = self.data[self.position]
            self.position += 1
            value |= (byte & 0x7F) << shift
            shift += 7
            if byte < 0x80:
                return value

    def signed(self) -> int:
        value = shift = 0
        while True:
            byte = self.data[self.position]
            self.position += 1
            value |= (byte & 0x7F) << shift
            shift += 7
            if byte < 0x80:
                return value - (1 << shift) if byte & 0x40 else value

    def text(self) -> str:
        end = self.data.index(b"\0", self.position)
        value = self.data[self.position:end].decode("utf-8", "replace")
        self.position = end + 1
        return value


def _string(data: bytes, offset: int) -> str:
    return data[offset:data.index(b"\0", offset)].decode("utf-8", "replace") if offset < len(data) else ""


class _Lines:
    """The line tables of one object file: which source position each machine address came from."""

    def __init__(self, elf: _Elf) -> None:
        self.rows: dict[int, list[tuple[int, str, int, int]]] = {}  # section number -> (address, file, line, column)
        number, data = elf.content(".debug_line")
        if not data:
            return
        self.fixed: dict[int, tuple[int, int]] = {}  # place in the table -> (section number, value)
        for offset, _kind, symbol, addend in elf.relocations(number):
            _name, section, value = elf.symbols[symbol]
            self.fixed[offset] = section, value + addend
        self.strings = elf.content(".debug_str")[1]
        self.line_strings = elf.content(".debug_line_str")[1]
        cursor = _Cursor(data)
        while cursor.position + 4 <= len(data):
            cursor.position = self._unit(cursor)
        for section, rows in self.rows.items():
            rows.sort(key=lambda row: row[0])

    def _value(self, cursor: _Cursor, size: int) -> int:
        place = cursor.position
        value = cursor.number(size)
        return self.fixed[place][1] if place in self.fixed else value

    def _unit(self, cursor: _Cursor) -> int:
        size, wide = cursor.number(4), 4
        if size == 0xFFFFFFFF:
            size, wide = cursor.number(8), 8
        end = cursor.position + size
        version = cursor.number(2)
        if not 2 <= version <= 5:
            raise ValueError(f"line table version {version} is not supported")
        if version >= 5:
            cursor.number(2)
        header = cursor.number(wide)
        program = cursor.position + header
        shortest = cursor.number(1)
        if version >= 4:
            cursor.number(1)
        cursor.number(1)
        base = cursor.number(1)
        base = base - 256 if base > 127 else base
        span, first = cursor.number(1), cursor.number(1)
        lengths = [0] + [cursor.number(1) for _ in range(first - 1)]
        files = self._files_5(cursor, wide) if version >= 5 else self._files_4(cursor)
        cursor.position = program
        self._program(cursor, end, files, shortest, base, span, first, lengths)
        return end

    @staticmethod
    def _files_4(cursor: _Cursor) -> list[str]:
        folders = [""]
        while (name := cursor.text()):
            folders.append(name)
        files = [""]
        while (name := cursor.text()):
            folder = cursor.unsigned()
            cursor.unsigned(), cursor.unsigned()
            files.append(posixpath.join(folders[folder] if folder < len(folders) else "", name))
        return files

    def _files_5(self, cursor: _Cursor, wide: int) -> list[str]:
        folders = [row.get(1, "") for row in self._entries(cursor, wide)]
        top = str(folders[0]) if folders else ""
        paths = []
        for row in self._entries(cursor, wide):
            index = row.get(2, 0)
            folder = str(folders[index]) if isinstance(index, int) and index < len(folders) else ""
            paths.append(posixpath.join(top, folder, str(row.get(1, ""))))
        return paths

    def _entries(self, cursor: _Cursor, wide: int) -> list[dict[int, str | int]]:
        layout = [(cursor.unsigned(), cursor.unsigned()) for _ in range(cursor.number(1))]
        rows = []
        for _ in range(cursor.unsigned()):
            row: dict[int, str | int] = {}
            for content, form in layout:
                if form == 0x08:
                    row[content] = cursor.text()
                elif form == 0x1F:
                    row[content] = _string(self.line_strings, self._value(cursor, wide))
                elif form == 0x0E:
                    row[content] = _string(self.strings, self._value(cursor, wide))
                elif form == 0x0F:
                    row[content] = cursor.unsigned()
                elif form in (0x0B, 0x05, 0x06, 0x07):
                    row[content] = cursor.number({0x0B: 1, 0x05: 2, 0x06: 4, 0x07: 8}[form])
                elif form == 0x1E:
                    cursor.position += 16
                elif form == 0x09:
                    size = cursor.unsigned()
                    cursor.position += size
                else:
                    raise ValueError(f"line table form {form:#x} is not supported")
            rows.append(row)
        return rows

    def _program(self, cursor: _Cursor, end: int, files: list[str], shortest: int, base: int, span: int, first: int,
                 lengths: list[int]) -> None:
        address, section, file, line, column = 0, -1, 1, 1, 0
        rows: list[tuple[int, str, int, int]] = []

        def emit() -> None:
            rows.append((address, files[file] if file < len(files) else "", line, column))

        while cursor.position < end:
            code = cursor.number(1)
            if code >= first:
                step = code - first
                address += step // span * shortest
                line += base + step % span
                emit()
            elif code == 0:
                size = cursor.unsigned()
                after = cursor.position + size
                if size:
                    extended = cursor.number(1)
                    if extended == 1:
                        rows.append((address, "", 0, 0))
                        self.rows.setdefault(section, []).extend(rows)
                        rows = []
                        address, section, file, line, column = 0, -1, 1, 1, 0
                    elif extended == 2:
                        section, address = self.fixed.get(cursor.position, (-1, 0))
                cursor.position = after
            elif code == 1:
                emit()
            elif code == 2:
                address += cursor.unsigned() * shortest
            elif code == 3:
                line += cursor.signed()
            elif code == 4:
                file = cursor.unsigned()
            elif code == 5:
                column = cursor.unsigned()
            elif code == 8:
                address += (255 - first) // span * shortest
            elif code == 9:
                address += cursor.number(2)
            else:
                for _ in range(lengths[code]):
                    cursor.unsigned()

    def at(self, section: int, address: int) -> tuple[str, int, int]:
        rows = self.rows.get(section)
        if not rows:
            return "", 0, 0
        index = bisect_right(rows, address, key=lambda row: row[0]) - 1
        return rows[index][1:] if index >= 0 else ("", 0, 0)


def _how(machine: int, code: bytes, offset: int, kind: int) -> str:
    """Whether the instruction holding this relocation calls the symbol or only names it."""
    if machine == _AARCH64:
        return {283: CALL, 282: JUMP}.get(kind, ADDRESS)
    before, two = code[offset - 1:offset], code[max(0, offset - 2):offset]
    if two == b"\xff\x15":
        return CALL
    if two == b"\xff\x25":
        return JUMP
    if kind in (2, 4) and before == b"\xe8":
        return CALL
    if kind in (2, 4) and (before == b"\xe9" or two[:1] == b"\x0f" and before and 0x80 <= before[0] <= 0x8F):
        return JUMP
    return ADDRESS


def read_object(path: Path) -> list[ObjectCall]:
    """Every distinct named function use in one object file's code."""
    elf = _Elf(path.read_bytes())
    lines = _Lines(elf)
    found: dict[ObjectCall, None] = {}
    for number, section in enumerate(elf.sections):
        if section.kind != 1 or not section.flags & _EXECUTABLE:
            continue
        code = elf.data[section.offset:section.offset + section.size]
        for offset, kind, symbol, _addend in elf.relocations(number):
            name = elf.symbols[symbol][0]
            if name:
                how = _how(elf.machine, code, offset, kind)
                found.setdefault(ObjectCall(name, how, *lines.at(number, offset)))
    if found and not lines.rows:
        raise ValueError("this object file has no line information")
    return list(found)


def _bounded(item: ObjectFile) -> tuple[list[ObjectCall] | None, str]:
    try:
        return read_within_limit(read_object, item.path, cpu_seconds=_CPU_SECONDS), ""
    except (ReaderStopped, OSError, ValueError, KeyError, IndexError, MemoryError, struct.error, zlib.error) as exc:
        return None, f"{type(exc).__name__}: {exc}"[:300]


def load_objects(files: Iterable[ObjectFile], workers: int, unread: Mapping[str, str] | None = None) -> ObjectCode:
    """Read every object file in its own bounded process; one bad file never affects the others."""
    result = ObjectCode(unread=sorted((unread or {}).items()))
    ordered = sorted(files, key=lambda item: item.unit)
    with PublicationThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for item, (calls, error) in zip(ordered, pool.map(_bounded, ordered), strict=True):
            if calls is None:
                result.unread.append((item.source, error))
                continue
            result.read.append(item)
            for call in calls:
                result.calls.setdefault(call, []).append(item.unit)
    return result
