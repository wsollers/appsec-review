"""PE and ELF images: sections, functions, imports, exports and pointers in data.

Files are mapped, not read. All addresses are relative to the image base (ELF addresses are used as they are,
because a shared object is linked to base 0 and an executable's symbols are absolute).
"""
from __future__ import annotations

from array import array
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass, field
import mmap
from pathlib import Path
import struct
import zlib

MACHINES = {("pe", 0x8664): "x64", ("pe", 0x14C): "x86", ("pe", 0xAA64): "arm64",
            ("elf", 62): "x64", ("elf", 3): "x86", ("elf", 183): "arm64"}
_NAME_LIMIT = 8192


class ImageError(ValueError):
    """The file isn't an image this reader understands."""


@dataclass(frozen=True, slots=True)
class Section:
    name: str
    rva: int
    size: int
    offset: int
    file_size: int
    executable: bool


@dataclass(frozen=True, slots=True)
class Import:
    library: str
    symbol: str
    slot: int
    delayed: bool = False


@dataclass(slots=True)
class Function:
    start: int
    end: int  # not after ``start`` if it isn't known
    names: list[str] = field(default_factory=list)
    certain: bool = True  # false if only a public symbol, an export or a call says that a function starts here


class Pointers:
    """(slot, target) pairs of the relocation table: millions in a game, so without a tuple for each."""
    __slots__ = ("_slots", "_targets")

    def __init__(self) -> None:
        self._slots, self._targets = array("q"), array("q")

    def add(self, slot: int, target: int) -> None:
        if abs(target) < 1 << 62:
            self._slots.append(slot)
            self._targets.append(target)

    def __iter__(self) -> Iterator[tuple[int, int]]:
        return zip(self._slots, self._targets, strict=True)

    def __len__(self) -> int:
        return len(self._slots)


@dataclass(slots=True)
class Image:
    path: Path
    kind: str
    machine: str
    data: mmap.mmap
    base: int = 0
    fixed_base: bool = False
    linked: bool = True
    managed: bool = False
    sections: list[Section] = field(default_factory=list)
    imports: list[Import] = field(default_factory=list)
    exports: dict[str, int] = field(default_factory=dict)
    forwards: dict[str, str] = field(default_factory=dict)
    needed: list[str] = field(default_factory=list)
    functions: dict[int, Function] = field(default_factory=dict)
    fragments: dict[int, int] = field(default_factory=dict)
    data_symbols: dict[int, tuple[int, str]] = field(default_factory=dict)
    pointers: Pointers = field(default_factory=Pointers)
    entry: int = 0
    debug_id: str = ""
    soname: str = ""
    version: dict[str, str] = field(default_factory=dict)
    has_symbols: bool = False
    gaps: list[str] = field(default_factory=list)

    def close(self) -> None:
        self.data.close()

    def section_at(self, rva: int) -> Section | None:
        for section in self.sections:
            if section.rva <= rva < section.rva + section.size:
                return section
        return None

    def offset(self, rva: int) -> int | None:
        section = self.section_at(rva)
        if section is None or rva - section.rva >= section.file_size:
            return None
        return section.offset + rva - section.rva

    def read(self, rva: int, size: int) -> bytes:
        section = self.section_at(rva)
        if section is None:
            return b""
        available = max(0, section.file_size - (rva - section.rva))
        start = section.offset + rva - section.rva
        return self.data[start:start + min(size, available)]

    def text(self, rva: int) -> str:
        start = self.offset(rva)
        if start is None:
            return ""
        stop = self.data.find(b"\0", start, start + _NAME_LIMIT)
        return self.data[start:stop if stop >= 0 else start].decode("utf-8", "replace")

    def section_bytes(self, *names: str) -> Iterator[bytes]:
        for section in self.sections:
            if section.name in names:
                yield self.data[section.offset:section.offset + section.file_size]


def open_image(path: Path) -> Image:
    """Map one linked image. The caller closes it."""
    with path.open("rb") as stream:
        try:
            data = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ)
        except ValueError as exc:
            raise ImageError("empty_file") from exc
    try:
        if data[:4] == b"\x7fELF":
            return _elf(path, data)
        if data[:2] == b"MZ":
            return _pe(path, data)
        raise ImageError("not_an_image")
    except (struct.error, IndexError, OverflowError) as exc:
        data.close()
        raise ImageError("malformed_image") from exc
    except ImageError:
        data.close()
        raise


# --- PE -------------------------------------------------------------------------------------------------------


def _pe(path: Path, data: mmap.mmap) -> Image:
    header, = struct.unpack_from("<I", data, 60)
    if data[header:header + 4] != b"PE\0\0":
        raise ImageError("not_an_image")
    machine, count, _stamp, _symbols, _number, optional_size, _flags = struct.unpack_from("<HHIIIHH", data, header + 4)
    optional = header + 24
    magic, = struct.unpack_from("<H", data, optional)
    wide = magic == 0x20B
    base, = struct.unpack_from("<Q" if wide else "<I", data, optional + (24 if wide else 28))
    image = Image(path, "pe", MACHINES.get(("pe", machine), f"0x{machine:x}"), data, base=base)
    image.entry, = struct.unpack_from("<I", data, optional + 16)
    directories = optional + (112 if wide else 96)
    directory_count, = struct.unpack_from("<I", data, directories - 4)
    table = optional + optional_size
    for index in range(count):
        name, size, rva, file_size, offset, _r, _l, _n, _m, flags = struct.unpack_from("<8sIIIIIIHHI", data, table + 40 * index)
        image.sections.append(Section(name.rstrip(b"\0").decode("ascii", "replace"), rva, max(size, file_size), offset,
                                      min(file_size, size or file_size), bool(flags & 0x20000000)))

    def directory(index: int) -> tuple[int, int]:
        return struct.unpack_from("<II", data, directories + 8 * index) if index < directory_count else (0, 0)

    _pe_exports(image, *directory(0))
    _pe_imports(image, directory(1)[0], wide)
    _pe_delayed(image, directory(13)[0], wide)
    if machine == 0x8664:
        _pe_functions(image, *directory(3))
        _pe_relocations(image, *directory(5))
    _pe_version(image, *directory(2))
    _pe_debug(image, *directory(6))
    image.managed = directory(14)[0] != 0
    if image.managed:
        image.gaps.append("managed_code_not_disassembled")
    return image


def _pe_exports(image: Image, rva: int, size: int) -> None:
    raw = image.read(rva, 40) if rva else b""
    if len(raw) < 40:
        return
    image.soname = image.text(struct.unpack_from("<I", raw, 12)[0])
    ordinal_base, functions, names, function_table, name_table, ordinal_table = struct.unpack_from("<IIIIII", raw, 16)
    addresses = image.read(function_table, 4 * functions)
    targets = [item[0] for item in struct.iter_unpack("<I", addresses[:len(addresses) // 4 * 4])]
    name_bytes, ordinals = image.read(name_table, 4 * names), image.read(ordinal_table, 2 * names)
    named = {}
    for index in range(min(len(name_bytes) // 4, len(ordinals) // 2)):
        number, = struct.unpack_from("<H", ordinals, 2 * index)
        named.setdefault(number, []).append(image.text(struct.unpack_from("<I", name_bytes, 4 * index)[0]))
    for number, target in enumerate(targets):
        if not target:
            continue
        for name in [*named.get(number, ()), f"#{ordinal_base + number}"]:
            if rva <= target < rva + size:
                image.forwards[name] = image.text(target)
            else:
                image.exports[name] = target


def _thunks(image: Image, library: str, names: int, slots: int, wide: bool, delayed: bool, bias: int = 0) -> None:
    width, mark = (8, 1 << 63) if wide else (4, 1 << 31)
    index = 0
    while names:
        raw = image.read(names + index * width, width)
        value = int.from_bytes(raw, "little")
        if len(raw) < width or not value:
            break
        symbol = f"#{value & 0xFFFF}" if value & mark else image.text(value - bias + 2)
        image.imports.append(Import(library, symbol, slots + index * width, delayed))
        index += 1


def _pe_imports(image: Image, rva: int, wide: bool) -> None:
    while rva:
        raw = image.read(rva, 20)
        if len(raw) < 20 or not any(raw):
            break
        names, _stamp, _chain, name, slots = struct.unpack("<IIIII", raw)
        library = image.text(name)
        image.needed.append(library)
        _thunks(image, library, names or slots, slots, wide, False)
        rva += 20


def _pe_delayed(image: Image, rva: int, wide: bool) -> None:
    while rva:
        raw = image.read(rva, 32)
        if len(raw) < 32 or not any(raw):
            break
        attributes, name, _module, slots, names = struct.unpack_from("<IIIII", raw)
        bias = 0 if attributes & 1 else image.base
        library = image.text(name - bias)
        image.needed.append(library)
        _thunks(image, library, names - bias, slots - bias, wide, True, bias)
        rva += 32


def _pe_functions(image: Image, rva: int, size: int) -> None:
    table = image.read(rva, size) if rva else b""
    for start, end, unwind in struct.iter_unpack("<III", table[:len(table) // 12 * 12]):
        if not start or end <= start:
            continue
        parent, hops = start, 0
        while unwind and not unwind & 1 and hops < 32:
            info = image.read(unwind, 4)
            if len(info) < 4 or not (info[0] >> 3) & 4:
                break
            chained = image.read(unwind + 4 + ((info[2] + 1) & ~1) * 2, 12)
            if len(chained) < 12:
                break
            parent, _end, unwind = struct.unpack("<III", chained)
            hops += 1
        image.functions[start] = Function(start, end)
        if parent != start:
            image.fragments[start] = parent


def _pe_relocations(image: Image, rva: int, size: int) -> None:
    raw = image.read(rva, size) if rva else b""
    if not raw:
        image.gaps.append("no_relocation_table")
        return
    code = [item for item in image.sections if item.executable]
    at = 0
    while at + 8 <= len(raw):
        page, block = struct.unpack_from("<II", raw, at)
        if block < 8:
            break
        section = image.section_at(page)
        if section is None or section in code and len(code) == 1:
            at += block
            continue
        for value, in struct.iter_unpack("<H", raw[at + 8:at + block // 2 * 2]):
            if value >> 12 == 10:
                slot = page + (value & 0xFFF)
                target = image.read(slot, 8)
                if len(target) == 8:
                    image.pointers.add(slot, int.from_bytes(target, "little") - image.base)
        at += block


def _pe_version(image: Image, rva: int, size: int) -> None:
    """The texts of the version resource. Its keys are unique enough to find them without walking the resource tree."""
    raw = image.read(rva, size) if rva else b""
    at = raw.find("VS_VERSION_INFO".encode("utf-16-le"))
    block = raw[at:at + 8192] if at >= 0 else b""
    for key in ("ProductName", "ProductVersion", "FileVersion"):
        wanted = (key + "\0").encode("utf-16-le")
        place = block.find(wanted)
        if place >= 4 and struct.unpack_from("<H", block, place - 4)[0]:
            rest = block[place + len(wanted):]
            text = rest[:len(rest) // 2 * 2].decode("utf-16-le", "ignore").lstrip("\0").split("\0", 1)[0].strip()
            if text:
                image.version[key] = text[:120]


def _pe_debug(image: Image, rva: int, size: int) -> None:
    raw = image.read(rva, size) if rva else b""
    for item in struct.iter_unpack("<IIHHIIII", raw[:len(raw) // 28 * 28]):
        if item[4] == 2:
            record = image.data[item[7]:item[7] + 24]
            if record[:4] == b"RSDS":
                image.debug_id = f"{record[4:20].hex()}-{int.from_bytes(record[20:24], 'little'):x}"


# --- ELF ------------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Header:
    name: str
    type: int
    flags: int
    address: int
    offset: int
    size: int
    link: int
    info: int
    entry_size: int


def _elf(path: Path, data: mmap.mmap) -> Image:
    if data[5] != 1:
        raise ImageError("unsupported_byte_order")
    if data[4] != 2:
        machine, = struct.unpack_from("<H", data, 18)
        image = Image(path, "elf", MACHINES.get(("elf", machine), f"0x{machine:x}"), data)
        image.gaps.append("unsupported_elf_class")
        return image
    kind, machine, _version, entry, _ph, sections, _flags = struct.unpack_from("<HHIQQQI", data, 16)
    entry_size, count, string_index = struct.unpack_from("<HHH", data, 58)
    image = Image(path, "elf", MACHINES.get(("elf", machine), f"0x{machine:x}"), data, entry=entry,
                  fixed_base=kind == 2, linked=kind in (2, 3))
    raw = [struct.unpack_from("<IIQQQQIIQQ", data, sections + entry_size * index) for index in range(count)] if sections else []
    if not raw:
        image.gaps.append("no_section_headers")
        return image
    names = raw[string_index][4]
    headers = [_Header(_z(data, names + item[0]), item[1], item[2], item[3], item[4], item[5], item[6], item[7], item[9])
               for item in raw]
    for item in headers:
        if item.type:
            image.sections.append(Section(item.name, item.address if item.flags & 2 else -1, item.size if item.flags & 2 else 0,
                                          item.offset, 0 if item.type == 8 else item.size, bool(item.flags & 4)))
    if not image.linked:
        return image
    symbols = {index: _elf_symbols(image, item, headers) for index, item in enumerate(headers) if item.type in (2, 11)}
    image.has_symbols = any(item.type == 2 for item in headers)
    if not image.has_symbols:
        image.gaps.append("stripped_binary")
    _elf_dynamic(image, headers)
    _elf_relocations(image, headers, symbols)
    if not image.has_symbols:
        _elf_unwind(image)
    note = next(image.section_bytes(".note.gnu.build-id"), b"")
    if len(note) > 16:
        image.debug_id = note[16:].hex()
    return image


def _z(data: mmap.mmap, offset: int) -> str:
    stop = data.find(b"\0", offset, offset + _NAME_LIMIT)
    return data[offset:stop if stop >= 0 else offset].decode("utf-8", "replace")


def _elf_symbols(image: Image, table: _Header, headers: list[_Header]) -> list[tuple[str, int, int]]:
    strings = headers[table.link].offset
    rows: list[tuple[str, int, int]] = []
    raw = image.data[table.offset:table.offset + table.size // 24 * 24]
    for name_at, info, _other, section, value, size in struct.iter_unpack("<IBBHQQ", raw):
        name = _z(image.data, strings + name_at) if name_at else ""
        rows.append((name, value, section))
        kind = info & 15
        if not section or not name or not value:
            continue
        if kind in (2, 10):
            function = image.functions.get(value)
            if function is None:
                function = image.functions[value] = Function(value, value + size)
            function.end = max(function.end, value + size)
            if name not in function.names:
                function.names.append(name)
        elif kind == 1:
            image.data_symbols.setdefault(value, (size, name))
        if table.type == 11 and kind in (2, 10) and info >> 4:
            image.exports[name] = value
    return rows


def _elf_dynamic(image: Image, headers: list[_Header]) -> None:
    for table in headers:
        if table.type != 6:
            continue
        strings = headers[table.link].offset
        raw = image.data[table.offset:table.offset + table.size // 16 * 16]
        for tag, value in struct.iter_unpack("<QQ", raw):
            if tag == 0:
                break
            if tag == 1:
                image.needed.append(_z(image.data, strings + value))
            elif tag == 14:
                image.soname = _z(image.data, strings + value)


def _elf_relocations(image: Image, headers: list[_Header], symbols: dict[int, list[tuple[str, int, int]]]) -> None:
    if image.machine != "x64":
        return
    starts = image.functions
    for table in headers:
        if table.type == 4 and table.flags & 2:
            rows = symbols.get(table.link, [])
            raw = image.data[table.offset:table.offset + table.size // 24 * 24]
            for slot, info, addend in struct.iter_unpack("<QQq", raw):
                kind, index = info & 0xFFFFFFFF, info >> 32
                if kind in (8, 37):
                    image.pointers.add(slot, addend)
                elif kind in (1, 6, 7) and index < len(rows):
                    name, value, section = rows[index]
                    if section and value and kind == 1:
                        image.pointers.add(slot, value + addend)
                    else:
                        image.imports.append(Import("", name, slot))
        elif table.type == 19:
            _elf_relr(image, table)
    if image.fixed_base and starts:
        for section in image.sections:
            if section.name in (".data", ".rodata", ".data.rel.ro", ".init_array", ".fini_array"):
                raw = image.data[section.offset:section.offset + section.file_size // 8 * 8]
                for index, (value,) in enumerate(struct.iter_unpack("<Q", raw)):
                    if value in starts or value in image.data_symbols:
                        image.pointers.add(section.rva + 8 * index, value)


def _elf_relr(image: Image, table: _Header) -> None:
    where = 0
    slots: list[int] = []
    for value, in struct.iter_unpack("<Q", image.data[table.offset:table.offset + table.size // 8 * 8]):
        if not value & 1:
            slots.append(value)
            where = value + 8
        else:
            slots.extend(where + 8 * bit for bit in range(63) if value >> (bit + 1) & 1)
            where += 63 * 8
    for slot in slots:
        raw = image.read(slot, 8)
        if len(raw) == 8:
            image.pointers.add(slot, int.from_bytes(raw, "little"))


def _elf_unwind(image: Image) -> None:
    """Function ranges of a stripped image, from the unwind table that every exception-capable build keeps."""
    header = next((item for item in image.sections if item.name == ".eh_frame_hdr"), None)
    if header is None:
        return
    raw = image.data[header.offset:header.offset + header.file_size]
    if len(raw) < 12 or raw[1:4] != b"\x1b\x03\x3b":
        image.gaps.append("unwind_table_encoding_not_supported")
        return
    count, = struct.unpack_from("<I", raw, 8)
    for location, entry in struct.iter_unpack("<ii", raw[12:12 + 8 * count]):
        start = header.rva + location
        fields = image.read(header.rva + entry, 16)
        if len(fields) == 16:
            length, = struct.unpack_from("<I", fields, 12)
            section = image.section_at(start)
            if length and start not in image.functions and section is not None and not section.name.startswith(".plt"):
                image.functions[start] = Function(start, start + length)


def debug_text(image: Image, *names: str) -> Iterator[bytes]:
    """Contents of debug sections, unpacked when the linker compressed them."""
    for section in image.sections:
        plain = section.name.replace(".zdebug", ".debug")
        if plain not in names:
            continue
        raw = image.data[section.offset:section.offset + section.file_size]
        try:
            if section.name.startswith(".zdebug") and raw[:4] == b"ZLIB":
                raw = zlib.decompress(raw[12:])
            elif raw[:4] == b"\x01\0\0\0" and raw[4:8] == b"\0\0\0\0" and raw[24:25] == b"\x78":
                raw = zlib.decompress(raw[24:])
        except zlib.error:
            continue
        yield raw


def archive_symbols(path: Path, limit: int = 64 * 1024 * 1024) -> tuple[set[str], list[str]]:
    """Names in the index of a static library, and its member file names."""
    names: set[str] = set()
    members: list[str] = []
    with path.open("rb") as stream:
        if stream.read(8) != b"!<arch>\n":
            raise ImageError("not_an_archive")
        long_names = b""
        first = True
        while True:
            header = stream.read(60)
            if len(header) < 60:
                break
            name = header[:16].decode("latin-1").rstrip()
            try:
                size = int(header[48:58])
            except ValueError as exc:
                raise ImageError("malformed_archive") from exc
            following = stream.tell() + size + (size & 1)
            if name in ("/", "/SYM64/") and first and size <= limit:
                body = stream.read(size)
                width = 8 if name == "/SYM64/" else 4
                count = int.from_bytes(body[:width], "big")
                names.update(item.decode("utf-8", "replace") for item in body[width * (count + 1):].split(b"\0") if item)
            elif name == "//" and size <= limit:
                long_names = stream.read(size)
            elif name.startswith("/") and name[1:].isdigit():
                start = int(name[1:])
                stops = [at for at in (long_names.find(b"/\n", start), long_names.find(b"\0", start)) if at >= 0]
                members.append(long_names[start:min(stops, default=len(long_names))].decode("utf-8", "replace"))
            elif name not in ("/", "//", "/SYM64/"):
                members.append(name.rstrip("/"))
            first = False
            stream.seek(following)
    return names, members


class Starts:
    """Which function covers an address."""

    def __init__(self, functions: dict[int, Function]):
        self.starts = sorted(functions)
        self.functions = functions

    def containing(self, rva: int) -> int | None:
        at = bisect_right(self.starts, rva) - 1
        if at < 0:
            return None
        start = self.starts[at]
        return start if rva < max(self.functions[start].end, start + 1) else None

    def following(self, rva: int) -> int | None:
        at = bisect_right(self.starts, rva)
        return self.starts[at] if at < len(self.starts) else None
