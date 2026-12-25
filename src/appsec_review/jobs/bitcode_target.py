"""Read the target a compiler recorded in LLVM bitcode, without LLVM.

Link-time optimisation leaves bitcode where an object file is expected. It holds no machine code, but its
module block states the target triple. The reader follows the documented bitstream container down to that one
record and returns ``None`` for anything it can't follow, so a caller never treats a guess as proof.
"""
from __future__ import annotations

BITCODE_MAGIC = b"BC\xc0\xde"
#: The triple follows the type and attribute tables, which are small. More than this is not read.
PREFIX_BYTES = 4 * 1024 * 1024
_MODULE_BLOCK, _TRIPLE_RECORD = 8, 2
_END_BLOCK, _ENTER_SUBBLOCK, _UNABBREVIATED_RECORD = 0, 1, 3
_MAX_TRIPLE = 256
_MAX_ENTRIES = 100_000


class _Unreadable(ValueError):
    pass


class _Bits:
    def __init__(self, data: bytes):
        self.data, self.position, self.end = data, 0, len(data) * 8

    def fixed(self, width: int) -> int:
        if self.position + width > self.end:
            raise _Unreadable("bitcode ends early")
        start = self.position // 8
        value = int.from_bytes(self.data[start:start + 9], "little") >> (self.position % 8)
        self.position += width
        return value & ((1 << width) - 1)

    def variable(self, width: int) -> int:
        more, value, shift = 1 << (width - 1), 0, 0
        while shift < 64:
            chunk = self.fixed(width)
            value |= (chunk & (more - 1)) << shift
            if not chunk & more:
                return value
            shift += width - 1
        raise _Unreadable("bitcode number is too long")

    def skip(self, bits: int) -> None:
        if bits < 0 or self.position + bits > self.end:
            raise _Unreadable("bitcode block ends outside the data read")
        self.position += bits

    def align(self) -> None:
        self.skip(-self.position % 32)


def _enter(bits: _Bits) -> tuple[int, int, int]:
    block, width = bits.variable(8), bits.variable(4)
    bits.align()
    words = bits.fixed(32)
    if not 2 <= width <= 32:
        raise _Unreadable("bitcode block declares an invalid code width")
    return block, width, words


def _module_triple(bits: _Bits, width: int) -> str | None:
    for _ in range(_MAX_ENTRIES):
        code = bits.fixed(width)
        if code == _END_BLOCK:
            return None
        if code == _ENTER_SUBBLOCK:
            _, _, words = _enter(bits)
            bits.skip(words * 32)
        elif code == _UNABBREVIATED_RECORD:
            record, count = bits.variable(6), bits.variable(6)
            if record != _TRIPLE_RECORD:
                for _ in range(count):
                    bits.variable(6)
                continue
            if not 0 < count <= _MAX_TRIPLE:
                return None
            values = [bits.variable(6) for _ in range(count)]
            return bytes(values).decode("ascii") if all(32 < value < 127 for value in values) else None
        else:
            # Writers put the triple before the first abbreviated module record.
            return None
    return None


def bitcode_triple(data: bytes) -> str | None:
    """The target triple of the first module in ``data``, or ``None`` when it can't be read."""
    if data[:4] != BITCODE_MAGIC:
        return None
    bits = _Bits(data)
    bits.skip(32)
    try:
        for _ in range(_MAX_ENTRIES):
            if bits.fixed(2) != _ENTER_SUBBLOCK:
                return None
            block, width, words = _enter(bits)
            if block == _MODULE_BLOCK:
                return _module_triple(bits, width)
            bits.skip(words * 32)
    except _Unreadable:
        pass
    return None


def bitcode_machine(data: bytes) -> tuple[str, int] | None:
    """``(isa, pointer bits)`` from the recorded triple, or ``None`` when it is absent or not known here."""
    parts = (bitcode_triple(data) or "").split("-")
    if len(parts) < 2 or parts[-1].endswith(("x32", "_ilp32")):
        return None  # 32-bit pointers on a 64-bit machine match neither class.
    if parts[0] in {"i386", "i486", "i586", "i686"}:
        return "x86", 32
    return {"x86_64": ("x86_64", 64), "aarch64": ("arm64", 64), "arm64": ("arm64", 64)}.get(parts[0])
