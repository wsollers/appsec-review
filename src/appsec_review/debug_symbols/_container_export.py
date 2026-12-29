"""Package-owned container entrypoint; no application installation is required in a build image.

DWARF is exported by LLVM. A PDB is read directly from its MSF 7.00 container: every byte of it is
untrusted, so all parsing happens here, inside the locked-down container, and only a bounded
JSON-lines export leaves. Layouts follow Microsoft's published cvinfo.h/PDB sources and LLVM's PDB
file-format documentation. Standard library only: this file is staged and run by itself.
"""
from __future__ import annotations

from array import array
from itertools import repeat
import json
import mmap
from pathlib import Path
import re
import struct
import subprocess
import sys
import time


TOOLS = {"llvm_dwarfdump": "/usr/bin/llvm-dwarfdump-18"}
PDB_READER = "native_pdb"
ARGUMENTS = {"llvm_dwarfdump": ("--debug-info", "--debug-line", "--debug-ranges", "--debug-rnglists"),
             PDB_READER: ()}
PDB_FORMAT = "appsec-review/pdb-export/1"
MAX_PDB_RECORDS = 10_000_000
MAX_DUMP_BYTES = 4294967296

_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"
_BLOCK_SIZES = (512, 1024, 2048, 4096, 8192, 16384, 32768)
_MISSING = 0xffffffff
_WINDOW = 4 << 20
_MAX_DIRECTORY = 256 << 20
_MAX_MODULE = 256 << 20
_MAX_MODULES = 65535
# Lookup entries kept in memory at once; no real module or index comes near this.
_MAX_ITEMS = 4_000_000
_MAX_DEPTH = 128
_MAX_NAME = 4096
_MAX_TYPE_NAME = 1024
_MAX_MEMBERS = 4096
_MAX_PARAMETERS = 1024
_MAX_SOURCE_NAMES = 64
_MAX_ANNOTATIONS = 32768
_CACHE = 100_000
_ROWS_PER_LINE = 1000
# The host indexes whole modules at a time, so one module may not outgrow what it can hold.
_MAX_MODULE_RECORDS = 500_000
# A typical exported record; a budget that cannot fit in the output is shared out as one that can.
_TYPICAL_RECORD = 200
# Who gets the record budget first: every function, first-party ones before library ones, then one
# source line for each function, then the rest. Families of one step share it by these weights.
_BUDGET_ORDER = (
    (0, {"modules": 1}),
    (0, {"functions": 1}), (1, {"functions": 1}),
    (0, {"first_lines": 1}),
    (0, {"lines": 50, "types": 25, "inline_frames": 15, "public_symbols": 10}),
    (1, {"first_lines": 1}),
    (1, {"lines": 50, "types": 25, "inline_frames": 15, "public_symbols": 10}),
)
# The count pass decides how the record budget is shared, so it may not use up the whole deadline.
_COUNT_TIME = 0.4
_EMIT_TIME = 0.9

_PROCEDURES = {0x110f: False, 0x1110: False, 0x1146: True, 0x1147: True}
_OTHER_FUNCTIONS = {0x1102, 0x112c, 0x1155, 0x1156}
_INLINES = {0x114d: 16, 0x115d: 20}
_BLOCKS = {0x1102, 0x1103, 0x1132, 0x1155, 0x1156}
_ENDS = {0x0006, 0x114e, 0x114f}
_LAYOUTS = {0x1503: "LF_ARRAY", 0x1504: "LF_CLASS", 0x1505: "LF_STRUCTURE",
            0x1506: "LF_UNION", 0x1507: "LF_ENUM", 0x1519: "LF_INTERFACE"}
_PLAIN_TYPES = {0x1001, 0x1002, 0x1008, 0x1009, 0x1201, 0x1203, 0x1205}
_NUMERIC = {0x8000: "<b", 0x8001: "<h", 0x8002: "<H", 0x8003: "<i", 0x8004: "<I",
            0x8009: "<q", 0x800a: "<Q"}
_PRIMITIVES = {
    0: "<no type>", 3: "void", 8: "HRESULT", 16: "char", 17: "short", 18: "long",
    19: "long long", 32: "unsigned char", 33: "unsigned short", 34: "unsigned long",
    35: "unsigned long long", 48: "bool", 64: "float", 65: "double",
    112: "char", 113: "wchar_t", 114: "short", 115: "unsigned short",
    116: "int", 117: "unsigned int", 118: "long long", 119: "unsigned long long",
    122: "char16_t", 123: "char32_t", 124: "char8_t",
}
_CONVENTIONS = {
    0: "NearC", 1: "FarC", 2: "NearPascal", 3: "FarPascal", 4: "NearFast", 5: "FarFast",
    7: "NearStdCall", 8: "FarStdCall", 9: "NearSysCall", 10: "FarSysCall", 11: "ThisCall",
    12: "MipsCall", 13: "Generic", 14: "AlphaCall", 15: "PpcCall", 16: "SHCall", 17: "ArmCall",
    18: "AM33Call", 19: "TriCall", 20: "SH5Call", 21: "M32RCall", 22: "ClrCall", 23: "Inline",
    24: "NearVector", 25: "Swift",
}
_CHECKSUMS = {1: ("md5", 16), 2: ("sha1", 20), 3: ("sha256", 32)}
# Only an emission order and a budget preference: nothing is discarded because of these names.
_LIBRARY_PATH = re.compile(
    r"/(?:microsoft visual studio|windows kits|vc/tools|vctools|minkernel|onecore|"
    r"usr/include|usr/lib|include/c\+\+|third[_-]?party|3rd[_-]?party|external|vendor)(?:/|$)"
    r"|(?:^|/)(?:lib(?:cmt|cpmt|ucrt|vcruntime)d?|msvc[rp]td?|ucrtd?|vcruntimed?|oldnames)\.lib$"
    r"|\.dll$")
_LIBRARY_NAMES = (b"std::", b"stdext::", b"__", b"_RTC_", b"`")


class PdbError(Exception):
    """The PDB cannot be used at all; ``code`` is the launcher exit code."""

    def __init__(self, message, code=47):
        super().__init__(message)
        self.code = code


class Damaged(Exception):
    """One stream, module or type is unusable; the others can still be read."""


class Stop(Exception):
    """An output or time bound was reached; everything already written is complete."""


class Stream:
    def __init__(self, data, block_size, blocks, size):
        self.data, self.block_size, self.blocks, self.size = data, block_size, blocks, size

    def read(self, offset, size):
        if offset < 0 or size < 0 or offset + size > self.size:
            raise Damaged("read outside a stream")
        parts = []
        width, blocks = self.block_size, self.blocks
        while size:
            index, inside = divmod(offset, width)
            last, wanted = index, inside + size
            while (last - index + 1) * width < wanted and blocks[last + 1] == blocks[last] + 1:
                last += 1
            count = min(size, (last - index + 1) * width - inside)
            start = blocks[index] * width + inside
            parts.append(self.data[start:start + count])
            offset += count
            size -= count
        return parts[0] if len(parts) == 1 else b"".join(parts)

    def text(self, offset):
        return self.read(offset, min(_MAX_NAME * 4, self.size - offset)).partition(b"\0")[0]


class Msf:
    def __init__(self, data):
        if len(data) < 56 or data[:32] != _MAGIC:
            raise PdbError("not an MSF 7.00 PDB", 48)
        block_size, _, block_count, directory_size, _, block_map = struct.unpack_from("<6I", data, 32)
        if block_size not in _BLOCK_SIZES:
            raise PdbError("unsupported MSF block size")
        if block_count * block_size > len(data):
            raise PdbError("file is shorter than its MSF block count")
        if not 4 <= directory_size <= min(len(data), _MAX_DIRECTORY):
            raise PdbError("invalid stream directory size")
        count = -(-directory_size // block_size)
        if block_map * block_size + count * 4 > len(data):
            raise PdbError("stream directory map is outside the file")
        numbers = struct.unpack_from("<%dI" % count, data, block_map * block_size)
        if max(numbers) >= block_count:
            raise PdbError("stream directory block is outside the file")
        raw = b"".join(data[n * block_size:(n + 1) * block_size] for n in numbers)[:directory_size]
        words = array("I")
        words.frombytes(raw[:len(raw) & ~3])
        self.data, self.block_size, self.count = data, block_size, words[0]
        if 1 + self.count > len(words):
            raise PdbError("stream directory is truncated")
        self.sizes = words[1:1 + self.count]
        # Each block belongs to one stream, so the streams together cannot exceed the file. This also
        # stops a small hostile directory from describing an enormous stream of repeated blocks.
        if sum(size for size in self.sizes if size != _MISSING) > len(data):
            raise PdbError("stream sizes exceed the file")
        self.starts, position = [], 1 + self.count
        for size in self.sizes:
            self.starts.append(position)
            position += 0 if size == _MISSING else -(-size // block_size)
        if position > len(words):
            raise PdbError("stream directory is truncated")
        if position > 1 + self.count and max(words[1 + self.count:position]) >= block_count:
            raise PdbError("stream block is outside the file")
        self.words = words

    def stream(self, index):
        if not 0 <= index < self.count or self.sizes[index] == _MISSING:
            raise Damaged("a stream is absent")
        size, start = self.sizes[index], self.starts[index]
        return Stream(self.data, self.block_size,
                      self.words[start:start + -(-size // self.block_size)], size)


def _records(stream, start, end, clock):
    """Yield (offset, leaf kind, body) for length-prefixed records without loading the stream."""
    position = start
    while position < end:
        clock()
        window = stream.read(position, min(_WINDOW, end - position))
        inside, size = 0, len(window)
        while inside + 4 <= size:
            length, kind = struct.unpack_from("<HH", window, inside)
            if length < 2:
                raise Damaged("invalid record length")
            stop = inside + 2 + length
            if stop > size:
                break
            yield position + inside, kind, window[inside + 4:stop]
            inside = stop
        if not inside:
            raise Damaged("a record is truncated")
        position += inside


def _number(data, offset):
    value, = struct.unpack_from("<H", data, offset)
    if value < 0x8000:
        return value, offset + 2
    layout = _NUMERIC.get(value)
    if layout is None:
        raise Damaged("unsupported numeric leaf")
    return struct.unpack_from(layout, data, offset + 2)[0], offset + 2 + struct.calcsize(layout)


def _raw_name(data, offset, limit=65536):
    """Bytes up to a NUL, the end of the data or ``limit``, and the offset after them."""
    if offset > len(data):
        raise Damaged("a name is outside its record")
    end = data.find(b"\0", offset, offset + limit)
    if end < 0:
        end = min(len(data), offset + limit)
    return data[offset:end], end + 1


def _text(raw, limit=_MAX_NAME):
    return raw[:limit * 4].decode("utf-8", "replace")[:limit]


def _is_library(path):
    return _LIBRARY_PATH.search(path.replace("\\", "/").lower()) is not None


def _bounded(items):
    if len(items) >= _MAX_ITEMS:
        raise Damaged("a table is too large")


def allot(budget, needs, shares):
    """Split a record budget by share, handing what one family does not need to the others."""
    grants = dict.fromkeys(needs, 0)
    while budget > 0:
        waiting = [name for name in needs if grants[name] < needs[name]]
        if not waiting:
            break
        total, given = sum(shares[name] for name in waiting), 0
        for name in waiting:
            add = min(needs[name] - grants[name], max(1, budget * shares[name] // total), budget - given)
            grants[name] += add
            given += add
        budget -= given
    return grants


def level(budget, needs):
    """Grant every module the same number of records, or all it needs when that is less."""
    if sum(needs) <= budget:
        return list(needs)
    grants = [0] * len(needs)
    for place, (need, index) in enumerate(sorted((need, index) for index, need in enumerate(needs))):
        grants[index] = min(need, budget // (len(needs) - place))
        budget -= grants[index]
    return grants


def line_rows(data, blocks, columns, code):
    """The rows of one line table that name a source line, in address order, and whether all were
    valid. Both passes use this, so what is counted is what can be written."""
    rows = []
    for block, (_, count, start) in enumerate(blocks):
        values = struct.unpack_from("<%dI" % (2 * count), data, start)
        widths = (struct.unpack_from("<%dH" % (2 * count), data, start + 8 * count)[::2]
                  if columns else repeat(0, count))
        rows.extend(zip(values[::2], repeat(block), range(count), values[1::2], widths))
    rows.sort()
    kept, last = [], len(rows) - 1
    for place, (position, block, row, flags, column) in enumerate(rows):
        end = rows[place + 1][0] if place < last else code
        if end > code or position > code:
            return kept, False
        # 0xfeefee and 0xf00f00 are the compiler's "no source line" markers.
        if position != end and flags & 0xffffff not in (0, 0xfeefee, 0xf00f00):
            kept.append((block, row, position, end, flags & 0xffffff, column))
    return kept, True


class Types:
    """Random access to one type stream; only the record offsets stay in memory."""

    def __init__(self, stream=None, clock=None):
        self.stream, self.clock, self.first = stream, clock, 0x1000
        self.offsets = array("I")
        if stream is None:
            return
        _, self.header, self.first, last, size = struct.unpack("<5I", stream.read(0, 20))
        self.end = self.header + size
        if self.header < 20 or self.end > stream.size or not self.first <= last:
            raise Damaged("invalid type stream header")

    def scan(self, visit):
        for offset, kind, body in _records(self.stream, self.header, self.end, self.clock):
            self.offsets.append(offset)
            visit(self.first + len(self.offsets) - 1, kind, body)

    def get(self, index):
        position = index - self.first
        if not 0 <= position < len(self.offsets):
            return None, b""
        offset = self.offsets[position]
        length, kind = struct.unpack("<HH", self.stream.read(offset, 4))
        return kind, self.stream.read(offset + 4, length - 2)


class PdbExport:
    def __init__(self, data, output, maximum, seconds, budget):
        self.output, self.maximum, self.budget = output, maximum, budget
        self.reserve = min(65536, maximum // 4)
        self.written = 0
        self.started, self.seconds = time.monotonic(), seconds
        self.deadline = self.started + seconds * _COUNT_TIME
        self.gaps = {}
        self.partial = set()
        self.available = dict.fromkeys(
            ("modules", "functions", "inline_frames", "types", "public_symbols", "source_lines"), 0)
        self.emitted = dict(self.available)
        self.type_names, self.signatures, self.id_names = {}, {}, {}
        self.files, self.libraries = {}, {}
        self.names = None
        self.types, self.ids = Types(), Types()
        self.layouts = array("I"), array("I")
        self.module_list, self.countable = [], []
        # Records each countable module needs, as [first-party, library] lists in module order.
        self.needs = {name: ([], []) for name in ("functions", "first_lines", "lines", "inline_frames")}
        self.publics = [0, 0]
        self.starts = set()
        self.msf = Msf(data)

    # -- output ----------------------------------------------------------------------------------
    def clock(self):
        if time.monotonic() > self.deadline:
            raise Stop("time_limit")

    def gap(self, name):
        self.gaps[name] = self.gaps.get(name, 0) + 1

    def write(self, value, *, last=False):
        line = json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n"
        if self.written + len(line) > self.maximum - (0 if last else self.reserve):
            if last:
                raise PdbError("the output limit is too small", 45)
            raise Stop("output_limit")
        self.output.write(line)
        self.written += len(line)

    # -- names and types -------------------------------------------------------------------------
    def type_name(self, index):
        cached = self.type_names.get(index)
        if cached is not None:
            return cached
        prefix, suffix, current, seen = "", "", index, set()
        while True:
            name = f"<type@{current:x}>"
            if current < 0x1000:
                primitive = _PRIMITIVES.get(current & 0xff)
                if primitive is None:
                    self.gap("type_primitive_unavailable")
                else:
                    name = primitive + (" *" if current & 0xf00 else "")
                break
            if current in seen or len(seen) >= _MAX_DEPTH:
                self.gap("types_recursive_reference")
                break
            seen.add(current)
            kind, body = self.types.get(current)
            if kind is None:
                self.gap("types_reference_unavailable")
                break
            if kind in _LAYOUTS:
                name = _text(self.layout(kind, body)["name"], _MAX_TYPE_NAME) or name
                if name.startswith("<type@"):
                    self.gap("type_name_unavailable")
                break
            if kind == 0x1002:
                suffix += " *"
                current, = struct.unpack_from("<I", body, 0)
            elif kind == 0x1001:
                current, flags = struct.unpack_from("<IH", body, 0)
                prefix += "".join(word + " " for bit, word in
                                  ((1, "const"), (2, "volatile"), (4, "unaligned")) if flags & bit)
            elif kind in (0x1008, 0x1009):
                name = f"<function@{current:x}>"
                break
            else:
                self.gap("type_name_unavailable")
                break
        result = (prefix + name + suffix)[:_MAX_TYPE_NAME]
        if len(self.type_names) >= _CACHE:
            self.type_names.clear()
        self.type_names[index] = result
        return result

    @staticmethod
    def layout(kind, body):
        result = {"fields": 0, "size": None, "forward": False}
        if kind == 0x1503:
            result["element"], result["index"] = struct.unpack_from("<II", body, 0)
            result["size"], offset = _number(body, 8)
        elif kind == 0x1507:
            _, properties, _, result["fields"] = struct.unpack_from("<HHII", body, 0)
            result["forward"], offset = bool(properties & 0x80), 12
        else:
            _, properties, result["fields"] = struct.unpack_from("<HHI", body, 0)
            result["forward"] = bool(properties & 0x80)
            result["size"], offset = _number(body, 8 if kind == 0x1506 else 16)
        result["name"], _ = _raw_name(body, offset)
        return result

    def signature(self, index, is_id):
        if is_id:
            _, index = self.function_id(index)
        if index in self.signatures:
            return self.signatures[index]
        value = None
        kind, body = self.types.get(index) if index is not None else (None, b"")
        if kind in (0x1008, 0x1009):
            if kind == 0x1008:
                returned, convention, _, count, arguments = struct.unpack_from("<IBBHI", body, 0)
            else:
                returned, _, _, convention, _, count, arguments = struct.unpack_from("<IIIBBHI", body, 0)
            list_kind, listed = self.types.get(arguments)
            parameters = ()
            if list_kind == 0x1201:
                size, = struct.unpack_from("<I", listed, 0)
                if size * 4 + 4 > len(listed):
                    raise Damaged("an argument list is truncated")
                if size > _MAX_PARAMETERS:
                    self.gap("function_parameters_truncated")
                    size = _MAX_PARAMETERS
                parameters = struct.unpack_from("<%dI" % size, listed, 4)
            else:
                self.gap("function_parameters_unavailable")
            value = {"return_type": self.type_name(returned),
                     "parameter_types": [self.type_name(item) for item in parameters],
                     "calling_convention": _CONVENTIONS.get(convention, f"Unknown{convention}"),
                     "parameter_count": count}
        else:
            self.gap("function_signature_unavailable")
        if len(self.signatures) >= _CACHE:
            self.signatures.clear()
        self.signatures[index] = value
        return value

    def function_id(self, index):
        cached = self.id_names.get(index)
        if cached is None:
            kind, body = self.ids.get(index)
            cached = "", None
            if kind in (0x1601, 0x1602):
                cached = _text(_raw_name(body, 8)[0]), struct.unpack_from("<I", body, 4)[0]
            if len(self.id_names) >= _CACHE:
                self.id_names.clear()
            self.id_names[index] = cached
        return cached

    def members(self, index):
        result, seen = [], set()
        while index:
            if index in seen or len(seen) >= _MAX_DEPTH:
                self.gap("pdb_type_cycle")
                break
            seen.add(index)
            kind, body = self.types.get(index)
            if kind != 0x1203:
                self.gap("type_fields_unavailable")
                break
            index = position = 0
            while position < len(body):
                if body[position] >= 0xf0:
                    position += max(1, body[position] & 15)
                    continue
                if len(result) >= _MAX_MEMBERS:
                    self.gap("type_members_truncated")
                    return result
                leaf, attributes = struct.unpack_from("<HH", body, position)
                if leaf in (0x150d, 0x1400, 0x151a):
                    referent, = struct.unpack_from("<I", body, position + 4)
                    offset, position = _number(body, position + 8)
                    raw = b""
                    if leaf == 0x150d:
                        raw, position = _raw_name(body, position)
                    if offset < 0:
                        self.gap("type_member_location_unavailable")
                        offset = None
                    member = {"name": _text(raw), "offset": offset}
                    bits_kind, bits = self.types.get(referent) if referent >= 0x1000 else (0, b"")
                    if bits_kind == 0x1205:
                        referent, size, start = struct.unpack_from("<IBB", bits, 0)
                        member.update(bit_size=size, data_bit_offset=start)
                    member["type"] = self.type_name(referent)
                    result.append(member)
                elif leaf == 0x1502:
                    value, position = _number(body, position + 4)
                    raw, position = _raw_name(body, position)
                    result.append({"name": _text(raw), "value": value})
                elif leaf == 0x1404:
                    index, = struct.unpack_from("<I", body, position + 4)
                    position += 8
                else:
                    self.gap("type_layout_member_unsupported")
                    if leaf in (0x1401, 0x1402):
                        _, position = _number(body, position + 12)
                        _, position = _number(body, position)
                    elif leaf == 0x1409:
                        position += 8
                    elif leaf in (0x150e, 0x150f, 0x1510):
                        _, position = _raw_name(body, position + 8)
                    elif leaf == 0x1511:
                        introduces = (attributes >> 2) & 7 in (4, 6)
                        _, position = _raw_name(body, position + (12 if introduces else 8))
                    else:
                        # The length of an unknown member is unknown, so the rest cannot be read.
                        break
        return result

    # -- container -------------------------------------------------------------------------------
    def open(self):
        try:
            info = self.msf.stream(1)
            version, _, age = struct.unpack("<3I", info.read(0, 12))
            guid = info.read(12, 16)
        except Damaged as error:
            raise PdbError(f"PDB information stream: {error}") from None
        if version < 20000404:
            raise PdbError("unsupported PDB information version", 48)
        try:
            self.names = self.name_table(info)
        except (Damaged, struct.error):
            self.gap("source_name_table_unavailable")
        self.write({"format": PDB_FORMAT, "guid": guid.hex(), "age": age})
        try:
            self.dbi = self.msf.stream(3)
            header = struct.unpack("<iIIHHHHHHiiiiiIiiHHI", self.dbi.read(0, 64))
        except Damaged as error:
            raise PdbError(f"DBI stream: {error}") from None
        if header[0] != -1 or header[1] != 19990903:
            raise PdbError("unsupported DBI version", 48)
        self.symbol_stream, self.stripped = header[7], bool(header[17] & 2)
        sizes = (*header[9:14], header[15], header[16])
        if min(sizes) < 0 or 64 + sum(sizes) > self.dbi.size:
            raise PdbError("DBI substreams are outside the DBI stream")
        self.module_info = self.dbi.read(64, header[9])
        self.file_info = 64 + sum(header[9:12]), header[12]

    @staticmethod
    def name_table(info):
        def words(offset):
            count, = struct.unpack("<I", info.read(offset, 4))
            return info.read(offset + 4, count * 4), offset + 4 + count * 4

        size, = struct.unpack("<I", info.read(28, 4))
        strings, offset = info.read(32, size), 32 + size
        count, _ = struct.unpack("<II", info.read(offset, 8))
        _, offset = words(offset + 8)
        _, offset = words(offset)
        for key, value in struct.iter_unpack("<II", info.read(offset, count * 8)):
            if _raw_name(strings, key)[0] == b"/names":
                return value
        raise Damaged("no name table")

    def open_names(self):
        if self.names is None:
            return
        try:
            stream = self.msf.stream(self.names)
            signature, version, length = struct.unpack("<3I", stream.read(0, 12))
            if signature != 0xeffeeffe or version not in (1, 2) or 12 + length > stream.size:
                raise Damaged("invalid name table")
            self.names = stream
        except Damaged:
            self.names = None
            self.gap("source_name_table_unavailable")

    def source_name(self, offset):
        if self.names is None:
            return ""
        try:
            return _text(self.names.text(12 + offset))
        except Damaged:
            return ""

    def is_library_source(self, offset):
        known = self.libraries.get(offset)
        if known is None:
            if len(self.libraries) >= _CACHE:
                self.libraries.clear()
            known = self.libraries[offset] = _is_library(self.source_name(offset))
        return known

    def modules(self):
        data, position = self.module_info, 0
        while position < len(data):
            if position + 64 > len(data) or len(self.module_list) >= _MAX_MODULES:
                raise Damaged("module table is truncated")
            stream, symbols, c11, c13 = struct.unpack_from("<HIII", data, position + 34)
            name, end = _raw_name(data, position + 64)
            archive, end = _raw_name(data, end)
            position = (end + 3) & ~3
            self.module_list.append((stream, symbols, c11, c13, name, archive))

    def source_names(self):
        """Return a lookup from module index to that module's recorded source names."""
        start, size = self.file_info
        if size < 4:
            return lambda index: []
        data = self.dbi.read(start, size)
        count, = struct.unpack_from("<H", data, 0)
        counts = struct.unpack_from("<%dH" % count, data, 4 + 2 * count)
        position, positions = 4 + 4 * count, []
        for number in counts:
            positions.append(position)
            position += 4 * number
        if position > size:
            raise Damaged("module source table is truncated")

        def lookup(index):
            if index >= count:
                return []
            if counts[index] > _MAX_SOURCE_NAMES:
                self.gap("module_source_names_truncated")
            offsets = struct.unpack_from(
                "<%dI" % min(counts[index], _MAX_SOURCE_NAMES), data, positions[index])
            return [_text(_raw_name(data, position + offset, _MAX_NAME * 4)[0]) for offset in offsets]
        return lookup

    # -- module contents -------------------------------------------------------------------------
    def load(self, module):
        stream, symbols, c11, c13, _, _ = module
        if stream == 0xffff:
            return b"", 0, []
        if symbols + c11 + c13 > _MAX_MODULE:
            raise Damaged("a module stream is too large")
        data = self.msf.stream(stream).read(0, symbols + c11 + c13)
        if symbols and struct.unpack_from("<I", data, 0)[0] != 4:
            raise Damaged("unsupported module symbol version")
        subsections, position = [], symbols + c11
        while position + 8 <= len(data):
            kind, size = struct.unpack_from("<II", data, position)
            if position + 8 + size > len(data):
                raise Damaged("a line subsection is truncated")
            _bounded(subsections)
            subsections.append((kind, position + 8, size))
            position += 8 + ((size + 3) & ~3)
        return data, symbols, subsections

    @staticmethod
    def checksums(data, subsections):
        result = {}
        for kind, start, size in subsections:
            if kind != 0xf4:
                continue
            position, end = start, start + size
            while position + 6 <= end:
                name, length, algorithm = struct.unpack_from("<IBB", data, position)
                if position + 6 + length > end:
                    raise Damaged("a file checksum is truncated")
                _bounded(result)
                result[position - start] = name, algorithm, data[position + 6:position + 6 + length]
                position += (6 + length + 3) & ~3
        return result

    def line_tables(self, data, subsections, checksums, library):
        """Line subsections with a library flag; also that flag for each function start address."""
        tables, sources, total = [], {}, 0
        for number, (kind, start, size) in enumerate(subsections):
            if kind != 0xf2:
                continue
            if size < 12:
                raise Damaged("a line table is truncated")
            offset, segment, flags, code = struct.unpack_from("<IHHI", data, start)
            position, end, blocks, width = start + 12, start + size, [], 12 if flags & 1 else 8
            while position < end:
                if position + 12 > end:
                    raise Damaged("a line block is truncated")
                source, rows, length = struct.unpack_from("<III", data, position)
                if length < 12 + rows * width or position + length > end:
                    raise Damaged("a line block is truncated")
                blocks.append((source, rows, position + 12))
                position += length
            total += len(blocks)
            if total > _MAX_ITEMS:
                raise Damaged("a table is too large")
            entry = checksums.get(blocks[0][0]) if blocks else None
            low = library or entry is not None and self.is_library_source(entry[0])
            if blocks:
                sources.setdefault((segment, offset), low)
            tables.append((number, offset, segment, bool(flags & 1), code, blocks, low))
        return tables, sources

    @staticmethod
    def is_library_module(module):
        return any(_is_library(_text(value)) for value in module[4:6])

    def count_module(self, module):
        data, symbols, subsections = self.load(module)
        library = self.is_library_module(module)
        tables, sources = self.line_tables(
            data, subsections, self.checksums(data, subsections), library)
        functions, inlines, first_lines, lines, starts = [0, 0], [0, 0], [0, 0], [0, 0], []
        position, unpack, depth, owner = 4, struct.unpack_from, 0, None
        while position < symbols:
            length, kind = unpack("<HH", data, position)
            if length < 2 or position + 2 + length > symbols:
                raise Damaged("a module symbol is truncated")
            if kind in _ENDS:
                depth = max(0, depth - 1)
                owner = owner if depth else None
            elif kind in _PROCEDURES:
                offset, segment = unpack("<IH", data, position + 32)
                depth, owner = depth + 1, None
                if segment:
                    owner = low = sources.get((segment, offset), library) or data.startswith(
                        _LIBRARY_NAMES, position + 39)
                    functions[low] += 1
                    starts.append(segment << 32 | offset)
            elif kind in _INLINES:
                depth += 1
                if owner is not None:
                    inlines[owner] += 1
            elif kind in _BLOCKS:
                depth += 1
            position += 2 + length
        for _, _, segment, columns, code, blocks, low in tables:
            if segment and sum(block[1] for block in blocks) <= _MAX_ITEMS:
                rows = len(line_rows(data, blocks, columns, code)[0])
                if rows:
                    first_lines[low] += 1
                    lines[low] += rows - 1
        return {"functions": functions, "first_lines": first_lines, "lines": lines,
                "inline_frames": inlines}, starts

    # -- passes ----------------------------------------------------------------------------------
    def survey(self):
        """Count everything first, so a tight record budget can be shared instead of cut off."""
        system = set()

        def visit_id(index, kind, body):
            if kind == 0x1607 and len(body) >= 8 and len(system) < _MAX_ITEMS:
                udt, source = struct.unpack_from("<II", body, 0)
                if self.is_library_source(source):
                    system.add(udt)

        def visit_type(index, kind, body):
            if kind in _LAYOUTS:
                try:
                    layout = self.layout(kind, body)
                except (Damaged, struct.error):
                    self.gap("type_record_malformed")
                    return
                if not layout["forward"]:
                    low = kind == 0x1503 or index in system or layout["name"].startswith(_LIBRARY_NAMES)
                    self.layouts[low].append(index)
            elif kind not in _PLAIN_TYPES:
                self.gap("type_record_unsupported")

        for number, name, visit in ((4, "ids", visit_id), (2, "types", visit_type)):
            if not (number < self.msf.count and self.msf.sizes[number] not in (0, _MISSING)):
                continue
            try:
                table = Types(self.msf.stream(number), self.clock)
                setattr(self, name, table)
                table.scan(visit)
            except (Damaged, struct.error):
                self.gap("type_stream_malformed" if number == 2 else "id_stream_malformed")
        try:
            self.modules()
        except (Damaged, struct.error):
            self.gap("module_table_malformed")
        for number, module in enumerate(self.module_list):
            self.clock()
            try:
                needs, starts = self.count_module(module)
            except (Damaged, struct.error):
                self.gap("pdb_module_malformed")
                continue
            for name, tiers in needs.items():
                for tier, need in enumerate(tiers):
                    self.needs[name][tier].append(need)
            if len(self.starts) < _MAX_ITEMS:
                self.starts.update(starts)
            self.countable.append(number)
        for _, offset, segment, _ in self.public_symbols():
            self.publics[segment << 32 | offset in self.starts] += 1

    def public_symbols(self):
        if self.symbol_stream == 0xffff:
            return
        try:
            stream, index = self.msf.stream(self.symbol_stream), 0
            for _, kind, body in _records(stream, 0, stream.size, self.clock):
                if kind == 0x110e:
                    _, offset, segment = struct.unpack_from("<IIH", body, 0)
                    yield index, offset, segment, body
                    index += 1
        except (Damaged, struct.error):
            self.gaps["public_symbol_stream_malformed"] = 1

    def share(self):
        # The linker's own module names no object file and describes no compiled code.
        named = [index for index, module in enumerate(self.module_list) if module[5]]
        needs = {name: [list(tier) for tier in tiers] for name, tiers in self.needs.items()}
        totals = {name: sum(map(sum, tiers)) for name, tiers in needs.items()}
        self.available.update(
            modules=len(named), functions=totals["functions"], inline_frames=totals["inline_frames"],
            types=sum(map(len, self.layouts)), public_symbols=sum(self.publics),
            source_lines=totals["first_lines"] + totals["lines"])
        for place in range(len(self.countable)):
            room = _MAX_MODULE_RECORDS
            for name in ("functions", "first_lines", "inline_frames", "lines"):
                for tier in needs[name]:
                    if tier[place] > room:
                        tier[place] = room
                        self.partial.add("record_limit")
                    room -= tier[place]
        needs.update(modules=[[len(named)], []], types=[[len(tier)] for tier in self.layouts],
                     public_symbols=[[count] for count in self.publics])
        fitting = max(1, self.maximum // _TYPICAL_RECORD)
        budget = min(self.budget, fitting)
        if sum(sum(map(sum, tiers)) for tiers in needs.values()) > budget:
            self.partial.add("record_limit" if budget == self.budget else "output_limit")
        self.quota = {name: [[], []] for name in needs}
        for tier, weights in _BUDGET_ORDER:
            for name, grant in allot(budget, {name: sum(needs[name][tier]) for name in weights},
                                     weights).items():
                self.quota[name][tier] = level(grant, needs[name][tier])
                budget -= grant
        self.slots = {number: place for place, number in enumerate(self.countable)}
        return named

    def take(self, name, tier, slot=0):
        left = self.quota[name][tier]
        if left[slot] <= 0:
            return False
        left[slot] -= 1
        return True

    def producer(self, module):
        """The compiler version a module records, from its first symbols."""
        stream, symbols = module[:2]
        try:
            if stream == 0xffff or symbols <= 4:
                return ""
            head, position = self.msf.stream(stream).read(0, min(symbols, 65536)), 4
            for _ in range(16):
                length, kind = struct.unpack_from("<HH", head, position)
                if kind == 0x113c:
                    return _text(_raw_name(head[:position + 2 + length], position + 26)[0])
                position += 2 + length
        except (Damaged, struct.error):
            pass
        return ""

    def emit_modules(self, named):
        try:
            sources = self.source_names()
        except (Damaged, struct.error):
            self.gap("module_source_names_unavailable")
            sources = lambda index: []
        shown = set()
        for index in named:
            if not self.take("modules", 0):
                break
            self.clock()
            module = self.module_list[index]
            try:
                names = sources(index)
            except (Damaged, struct.error):
                self.gap("module_source_names_unavailable")
                names = []
            self.write(["m", index, _text(module[4]), self.producer(module), names])
            self.emitted["modules"] += 1
            shown.add(index)
        return shown

    def emit_types(self, tier):
        for index in self.layouts[tier]:
            if not self.take("types", tier):
                break
            self.clock()
            try:
                kind, body = self.types.get(index)
                layout, extra = self.layout(kind, body), None
                if kind == 0x1503:
                    extra = [layout["element"], self.type_name(layout["element"]), layout["index"]]
                line = ["t", index, _LAYOUTS[kind], _text(layout["name"]), layout["size"],
                        self.members(layout["fields"]), extra]
            except (Damaged, struct.error):
                self.gap("type_record_malformed")
                continue
            self.write(line)
            self.emitted["types"] += 1

    def emit_publics(self, described):
        """Public names; one for an address that no private function describes is worth more."""
        if not self.quota["public_symbols"][described][0]:
            return
        for index, offset, segment, body in self.public_symbols():
            if (segment << 32 | offset in self.starts) != described:
                continue
            if not self.take("public_symbols", described):
                break
            self.write(["g", index, _text(_raw_name(body, 10)[0]), segment, offset])
            self.emitted["public_symbols"] += 1

    def file(self, checksums, offset):
        entry = checksums.get(offset)
        if entry is None:
            self.gap("source_checksum_reference_unavailable")
            return None
        known = self.files.get(entry)
        if known is None:
            name, algorithm, digest = entry
            path = self.source_name(name)
            if not path:
                self.gap("source_name_unavailable")
                return None
            kind, size = _CHECKSUMS.get(algorithm, (None, 0))
            if algorithm and (kind is None or len(digest) != size):
                self.gap("source_checksum_unsupported")
                kind = None
            self.write(["f", len(self.files), path, digest.hex() if kind else None, kind])
            known = self.files[entry] = len(self.files)
        return known

    def emit_granted(self, number):
        self.clock()
        slot = self.slots[number]
        if any(tier[slot] for name in ("functions", "first_lines", "lines") for tier in self.quota[name]):
            try:
                self.emit_module(number)
            except (Damaged, struct.error):
                self.gap("pdb_module_malformed")

    def emit_module(self, number):
        module = self.module_list[number]
        data, symbols, subsections = self.load(module)
        checksums, library = self.checksums(data, subsections), self.is_library_module(module)
        tables, sources = self.line_tables(data, subsections, checksums, library)
        if any(kind not in (0xf2, 0xf4, 0xf6) for kind, _, _ in subsections):
            self.gap("pdb_subsection_unsupported")
        if module[2]:
            self.gap("c11_line_information_unsupported")
        self.emit_symbols(number, data, symbols, checksums, sources,
                          self.inlinees(data, subsections), library)
        for table in tables:
            self.emit_lines(number, data, table, checksums)

    @staticmethod
    def inlinees(data, subsections):
        result = {}
        for kind, start, size in subsections:
            if kind != 0xf6 or size < 4:
                continue
            extended, = struct.unpack_from("<I", data, start)
            position, end = start + 4, start + size
            while position + 12 <= end:
                item, source, line = struct.unpack_from("<III", data, position)
                _bounded(result)
                result[item] = source, line
                position += 12
                if extended == 1:
                    position += 4 + 4 * struct.unpack_from("<I", data, position)[0]
        return result

    def emit_symbols(self, number, data, symbols, checksums, sources, inlinees, library):
        # Scope entries: record offset, declared end offset, kind, symbol index, emitted, procedure.
        stack, position, index, unpack = [], 4, -1, struct.unpack_from
        slot, tier = self.slots[number], 0
        while position < symbols:
            start = position
            length, kind = unpack("<HH", data, start)
            position, index = start + 2 + length, index + 1
            if kind in _ENDS:
                if stack:
                    stack.pop()
                continue
            if kind in _PROCEDURES:
                _, end, _, code, _, _, reference, offset, segment, flags = unpack("<8IHB", data, start + 4)
                shown = False
                if not segment:
                    self.gap("functions_without_image_address")
                else:
                    raw = _raw_name(data[start + 39:position], 0)[0]
                    low = sources.get((segment, offset), library) or raw.startswith(_LIBRARY_NAMES)
                    shown = self.take("functions", low, slot)
                if shown:
                    try:
                        signature = self.signature(reference, _PROCEDURES[kind])
                    except (Damaged, struct.error):
                        self.gap("function_signature_unavailable")
                        signature = None
                    self.write(["p", number, index, _text(raw), segment, offset, code, signature])
                    self.emitted["functions"] += 1
                if flags & 0x80:
                    self.gap("optimized_debug_information")
                stack.append((start, end, kind, index, shown, (segment, offset, code)))
                tier = low if shown else 0
            elif kind in _INLINES:
                stack.append(self.emit_inline(number, index, data, start, position, kind, symbols,
                                              stack, checksums, inlinees, tier))
            elif kind in _BLOCKS:
                stack.append((start, unpack("<I", data, start + 8)[0], kind, index, False, None))
            if kind in _OTHER_FUNCTIONS:
                self.gap("function_record_unsupported")
            elif 0x113f <= kind <= 0x1145:
                self.gaps["location_expressions_not_evaluated"] = 1
            elif kind == 0x113e and unpack("<H", data, start + 8)[0] & 0x100:
                self.gap("optimized_debug_information")
            if len(stack) > _MAX_DEPTH:
                raise Damaged("symbol scopes are nested too deeply")

    def emit_inline(self, number, index, data, start, stop, kind, symbols, stack, checksums, inlinees,
                    tier):
        header = _INLINES[kind]
        parent, end, inlinee = struct.unpack_from("<III", data, start + 4)
        owner = next((scope for scope in reversed(stack) if scope[2] not in _BLOCKS), None)
        procedure = next((scope[5] for scope in reversed(stack) if scope[2] in _PROCEDURES), None)
        hidden = start, end, kind, index, False, None
        if owner is None:
            self.gap("inline_frames_without_function")
            return hidden
        if not owner[4] or not self.take("inline_frames", tier, self.slots[number]):
            return hidden
        problem = None
        if (parent != stack[-1][0] or not start < end < stack[-1][1] or end + 4 > symbols
                or struct.unpack_from("<H", data, end + 2)[0] != 0x114e):
            problem = "inline_native_parent_invalid"
        elif not 0 <= stop - start - header <= _MAX_ANNOTATIONS:
            problem = "inline_annotations_malformed"
        try:
            name, _ = self.function_id(inlinee)
        except (Damaged, struct.error):
            name = ""
        source, line = inlinees.get(inlinee, (None, 0))
        source = self.file(checksums, source) if source is not None and line else None
        self.write(["i", number, index, owner[3], name, inlinee, start, source, line, problem,
                    "" if problem else data[start + header:stop].hex(), procedure])
        self.emitted["inline_frames"] += 1
        return *hidden[:4], True, None

    def emit_lines(self, number, data, table, checksums):
        section, offset, segment, columns, code, blocks, low = table
        slot = self.slots[number]
        if not segment or not (self.quota["first_lines"][low][slot] or self.quota["lines"][low][slot]):
            return
        if sum(block[1] for block in blocks) > _MAX_ITEMS:
            self.gap("source_line_table_too_large")
            return
        rows, valid = line_rows(data, blocks, columns, code)
        if not valid:
            self.gap("source_line_address_invalid")
        pending, current = [], None

        def flush():
            if pending and current[0] is not None:
                self.write(["l", number, section, segment, offset, code, current[0], current[1], pending])
                self.emitted["source_lines"] += len(pending)

        for place, (block, row, position, end, line, column) in enumerate(rows):
            if not self.take("lines" if place else "first_lines", low, slot):
                break
            if current is None or current[1] != block or len(pending) >= _ROWS_PER_LINE:
                flush()
                pending = []
                current = self.file(checksums, blocks[block][0]), block
            pending.append([row, position, end, line, column])
        flush()

    def run(self):
        try:
            self.open()
            self.open_names()
        except Stop:
            raise PdbError("the output limit is too small", 45) from None
        try:
            self.survey()
        except Stop as stop:
            self.partial.add(stop.args[0])
            self.gap("pdb_count_incomplete")
        named = self.share()
        self.deadline = self.started + self.seconds * _EMIT_TIME
        try:
            shown = self.emit_modules(named)
            # A time or output bound that is reached here loses the least important records.
            for tier in (0, 1):
                for number in self.countable:
                    if (self.is_library_module(self.module_list[number]) == bool(tier)
                            and (number in shown or not self.module_list[number][5])):
                        self.emit_granted(number)
                self.emit_types(tier)
                self.emit_publics(tier)
        except Stop as stop:
            self.partial.add(stop.args[0])
        if self.stripped or not (self.available["functions"] or self.partial
                                 or "pdb_module_malformed" in self.gaps or "module_table_malformed" in self.gaps):
            self.gap("pdb_private_symbols_stripped")
        self.write({"end": True, "partial": sorted(self.partial), "gaps": self.gaps,
                    "available": self.available, "emitted": self.emitted}, last=True)


def read_pdb(source: Path, output: Path, maximum: int, timeout: float, records: int) -> int:
    with output.open("xb") as stdout, output.with_suffix(".stderr").open("xb") as stderr:
        try:
            with source.open("rb") as stream:
                try:
                    data = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ)
                except ValueError:
                    raise PdbError("the file is empty") from None
                with data:
                    PdbExport(data, stdout, maximum, timeout, records).run()
            return 0
        except PdbError as error:
            message, code = str(error), error.code
        except MemoryError:
            message, code = "the reader ran out of memory", 43
        except (Damaged, struct.error, IndexError, OverflowError) as error:
            message, code = f"malformed PDB structure ({type(error).__name__})", 47
        stderr.write(b"pdb reader: " + message.encode("ascii", "replace") + b"\n")
        return code


def export(name: str, source: Path, output: Path, maximum: int, timeout: float,
           records: int = MAX_PDB_RECORDS) -> int:
    # ContainerExecutor supplies RLIMIT_FSIZE=maximum+1 to bound both streams before host reads.
    if name == PDB_READER:
        return read_pdb(source, output, maximum, timeout, records)
    diagnostics = output.with_suffix(".stderr")
    with output.open("xb") as stdout, diagnostics.open("xb") as stderr:
        try:
            result = subprocess.run(
                (TOOLS[name], *ARGUMENTS[name], str(source)), stdin=subprocess.DEVNULL,
                stdout=stdout, stderr=stderr, timeout=timeout, check=False,
            )
        except FileNotFoundError:
            return 42
        except subprocess.TimeoutExpired:
            return 44
    if max(output.stat().st_size, diagnostics.stat().st_size) > maximum:
        return 45
    return 0 if result.returncode == 0 else 43


if __name__ == "__main__":
    name, maximum, timeout, *extra = sys.argv[1:]
    if (name not in ARGUMENTS or len(extra) > (name == PDB_READER)
            or not 0 < int(maximum) <= MAX_DUMP_BYTES
            or not 0 < float(timeout) <= 1800
            or not all(0 < int(value) <= MAX_PDB_RECORDS for value in extra)):
        raise SystemExit(46)
    raise SystemExit(export(name, Path("/target"), Path("/scratch/export.bin"),
                            int(maximum), float(timeout), *map(int, extra)))
