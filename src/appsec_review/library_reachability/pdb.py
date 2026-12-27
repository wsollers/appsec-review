"""Modules, source files, functions, data symbols and inlined calls of a PDB file.

The file is mapped and read one module at a time, so its size doesn't matter for memory.
Paths that the PDB records are evidence; they are never opened.
"""
from __future__ import annotations

from array import array
from collections.abc import Iterator
from dataclasses import dataclass, field
import mmap
from pathlib import Path
import struct

_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"
_PROCEDURES = frozenset((0x1110, 0x110F, 0x1147, 0x1146))
_DATA = frozenset((0x110D, 0x110C))
_PUBLIC, _INLINE = 0x110E, 0x114D
_FASTLINK = 0x494E494D
_ARRAY, _STRUCTURES, _MODIFIER, _POINTER = 0x1503, (0x1504, 0x1505), 0x1001, 0x1002
_FORWARD = 0x80
_NUMBERS = {0x8000: "<b", 0x8001: "<h", 0x8002: "<H", 0x8003: "<i", 0x8004: "<I", 0x8009: "<q", 0x800A: "<Q"}


class PdbError(ValueError):
    """The file isn't a PDB this reader understands."""


@dataclass(slots=True)
class Module:
    name: str
    object_name: str
    stream: int
    symbol_bytes: int
    sources: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class Procedure:
    segment: int
    offset: int
    size: int
    name: str


@dataclass(slots=True)
class ModuleSymbols:
    procedures: list[Procedure] = field(default_factory=list)
    data: list[tuple[int, int, int, str]] = field(default_factory=list)  # segment, offset, type, name
    inlined: set[tuple[int, int, int]] = field(default_factory=set)  # caller segment, caller offset, function id


class Pdb:
    def __init__(self, path: Path):
        self.path = path
        with path.open("rb") as stream:
            try:
                self.data = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ)
            except ValueError as exc:
                raise PdbError("empty_file") from exc
        try:
            self._open()
        except (struct.error, IndexError) as exc:
            self.close()
            raise PdbError("malformed_pdb") from exc
        except PdbError:
            self.close()
            raise

    def close(self) -> None:
        self.data.close()

    def _open(self) -> None:
        if self.data[:32] != _MAGIC:
            raise PdbError("not_a_pdb")
        self.block, _free, _count, size, _unknown, address = struct.unpack_from("<IIIIII", self.data, 32)
        if self.block not in (512, 1024, 2048, 4096, 8192, 16384, 32768):
            raise PdbError("malformed_pdb")
        blocks = -(-size // self.block)
        listed = struct.unpack_from(f"<{blocks}I", self.data, address * self.block)
        directory = b"".join(self._block(item) for item in listed)[:size]
        count, = struct.unpack_from("<I", directory)
        sizes = struct.unpack_from(f"<{count}I", directory, 4)
        at = 4 + 4 * count
        self.streams: list[tuple[int, tuple[int, ...]]] = []
        for length in sizes:
            length = 0 if length == 0xFFFFFFFF else length
            used = -(-length // self.block)
            self.streams.append((length, struct.unpack_from(f"<{used}I", directory, at)))
            at += 4 * used
        info = self.stream(1)
        _version, _stamp, self.age = struct.unpack_from("<III", info)
        self.guid = info[12:28].hex()
        self.fastlink = any(value == _FASTLINK for value, in struct.iter_unpack("<I", info[len(info) % 4:]))
        self._debug_information()

    def _block(self, index: int) -> bytes:
        return self.data[index * self.block:(index + 1) * self.block]

    def stream(self, index: int, limit: int | None = None) -> bytes:
        if not 0 <= index < len(self.streams):
            return b""
        size, blocks = self.streams[index]
        if limit is not None:
            size = min(size, limit)
            blocks = blocks[:-(-size // self.block)]
        return b"".join(self._block(item) for item in blocks)[:size]

    def _debug_information(self) -> None:
        raw = self.stream(3)
        self.modules: list[Module] = []
        self.symbol_stream = 0xFFFF
        if len(raw) < 64:
            return
        header = struct.unpack_from("<iIIHHHHHHiiiiiIiiHHI", raw)
        self.dbi_age = header[2]
        self.symbol_stream = header[7]
        module_size, contributions, section_map, sources = header[9:13]
        at, end = 64, 64 + module_size
        while at + 64 <= end:
            stream, = struct.unpack_from("<H", raw, at + 34)
            symbol_bytes, = struct.unpack_from("<I", raw, at + 36)
            name_end = raw.index(b"\0", at + 64)
            object_end = raw.index(b"\0", name_end + 1)
            self.modules.append(Module(raw[at + 64:name_end].decode("utf-8", "replace"),
                                       raw[name_end + 1:object_end].decode("utf-8", "replace"), stream, symbol_bytes))
            at = (object_end + 1 + 3) & ~3
        self._sources(raw[64 + module_size + contributions + section_map:][:sources])

    def _sources(self, raw: bytes) -> None:
        if len(raw) < 4:
            return
        count, = struct.unpack_from("<H", raw)
        if count != len(self.modules) & 0xFFFF:
            return
        count = len(self.modules)
        files = struct.unpack_from(f"<{count}H", raw, 4 + 2 * count)
        offsets_at = 4 + 4 * count
        names_at = offsets_at + 4 * sum(files)
        at = offsets_at
        for module, number in zip(self.modules, files, strict=True):
            for offset, in struct.iter_unpack("<I", raw[at:at + 4 * number]):
                start = names_at + offset
                stop = raw.find(b"\0", start)
                if stop >= 0:
                    module.sources.append(raw[start:stop].decode("utf-8", "replace"))
            at += 4 * number

    def symbols(self, module: Module) -> ModuleSymbols:
        result = ModuleSymbols()
        if module.stream == 0xFFFF:
            return result
        raw = self.stream(module.stream, module.symbol_bytes)
        current: tuple[int, int] | None = None
        for kind, at, end in _records(raw, 4):
            if kind in _PROCEDURES:
                size, = struct.unpack_from("<I", raw, at + 12)
                offset, segment = struct.unpack_from("<IH", raw, at + 28)
                result.procedures.append(Procedure(segment, offset, size, _name(raw, at + 35, end)))
                current = segment, offset
            elif kind in _DATA:
                item, offset, segment = struct.unpack_from("<IIH", raw, at)
                result.data.append((segment, offset, item, _name(raw, at + 10, end)))
            elif kind == _INLINE and current is not None:
                result.inlined.add((*current, struct.unpack_from("<I", raw, at + 8)[0]))
        return result

    def publics(self) -> Iterator[tuple[int, int, str, bool]]:
        """(segment, offset, name, is code) of every public symbol."""
        raw = self.stream(self.symbol_stream)
        for kind, at, end in _records(raw, 0):
            if kind == _PUBLIC:
                flags, offset, segment = struct.unpack_from("<IIH", raw, at)
                yield segment, offset, _name(raw, at + 10, end), bool(flags & 2)

    def function_ids(self, wanted: set[int]) -> dict[int, str]:
        """Names of inlined functions by their id."""
        raw = self.stream(4)
        if len(raw) < 56 or not wanted:
            return {}
        header_size, first = struct.unpack_from("<II", raw, 4)
        names = {}
        for number, (kind, at, end) in enumerate(_records(raw, header_size), first):
            if number in wanted and kind in (0x1601, 0x1602):
                names[number] = _name(raw, at + 8, end)
        return names


    def type_sizes(self, wanted: set[int]) -> dict[int, int]:
        """Bytes that an object of each type takes. A type whose size isn't recorded is left out."""
        raw = self.stream(2)
        if len(raw) < 56 or not wanted:
            return {}
        header_size, first = struct.unpack_from("<II", raw, 4)
        offsets = array("I")
        at, size, length_at = header_size, len(raw), struct.Struct("<H").unpack_from
        while at + 4 <= size:
            offsets.append(at)
            at += 2 + max(2, length_at(raw, at)[0])

        def size_of(item: int) -> int:
            for _ in range(8):
                if item < first:
                    return 8 if item else 0  # a simple type: never holds more than one address
                if item - first >= len(offsets):
                    return 0
                at = offsets[item - first]
                kind, = length_at(raw, at + 2)
                if kind == _POINTER:
                    return 8
                if kind != _MODIFIER:
                    if kind == _ARRAY:
                        return _number(raw, at + 12)
                    if kind in _STRUCTURES and not length_at(raw, at + 6)[0] & _FORWARD:
                        return _number(raw, at + 20)
                    return 0
                item, = struct.unpack_from("<I", raw, at + 4)
            return 0

        found = {item: size_of(item) for item in wanted}
        return {item: size for item, size in found.items() if size > 0}


def _number(raw: bytes, at: int) -> int:
    """A numeric leaf: small values as they are, others behind their format."""
    value, = struct.unpack_from("<H", raw, at)
    if value < 0x8000:
        return value
    form = _NUMBERS.get(value)
    return struct.unpack_from(form, raw, at + 2)[0] if form else 0


def _records(raw: bytes, at: int) -> Iterator[tuple[int, int, int]]:
    size = len(raw)
    while at + 4 <= size:
        length, kind = struct.unpack_from("<HH", raw, at)
        end = at + 2 + length
        if length < 2 or end > size:
            break
        yield kind, at + 4, end
        at = end


def _name(raw: bytes, at: int, end: int) -> str:
    stop = raw.find(b"\0", at, end)
    return raw[at:stop if stop >= 0 else end].decode("utf-8", "replace")
