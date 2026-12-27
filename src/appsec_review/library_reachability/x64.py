"""Instruction lengths, branches and rip-relative references of x86-64 machine code.

This isn't a disassembler: it knows how long each instruction is and what it calls, jumps to or
refers to. Bytes it can't decode are counted, never guessed.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
import struct

NONE, IB, IW, IZ, IV, MOFFS, IW_IB, REL8, REL32 = range(9)
_MODRM = 16
_BAD = 255

CALL, JUMP, SLOT_CALL, SLOT_JUMP, REFERENCE, ABSOLUTE = "call", "jump", "slot_call", "slot_jump", "ref", "absolute"


def _one_byte() -> bytes:
    table = [NONE] * 256
    for row in range(0, 0x40, 8):
        for column in range(4):
            table[row + column] = _MODRM
        table[row + 4], table[row + 5] = IB, IZ
        table[row + 6] = table[row + 7] = _BAD
    for op in (0x60, 0x61, 0x62, 0x82, 0x9A, 0xC4, 0xC5, 0xCE, 0xD4, 0xD5, 0xD6, 0xEA):
        table[op] = _BAD
    table[0x63] = _MODRM
    table[0x68], table[0x69], table[0x6A], table[0x6B] = IZ, _MODRM | IZ, IB, _MODRM | IB
    for op in range(0x70, 0x80):
        table[op] = REL8
    table[0x80], table[0x81], table[0x83] = _MODRM | IB, _MODRM | IZ, _MODRM | IB
    for op in range(0x84, 0x90):
        table[op] = _MODRM
    for op in range(0xA0, 0xA4):
        table[op] = MOFFS
    table[0xA8], table[0xA9] = IB, IZ
    for op in range(0xB0, 0xB8):
        table[op] = IB
    for op in range(0xB8, 0xC0):
        table[op] = IV
    table[0xC0] = table[0xC1] = _MODRM | IB
    table[0xC2] = table[0xCA] = IW
    table[0xC6], table[0xC7] = _MODRM | IB, _MODRM | IZ
    table[0xC8], table[0xCD] = IW_IB, IB
    for op in (*range(0xD0, 0xD4), *range(0xD8, 0xE0)):
        table[op] = _MODRM
    for op in range(0xE0, 0xE4):
        table[op] = REL8
    for op in (0xE4, 0xE5, 0xE6, 0xE7):
        table[op] = IB
    table[0xE8] = table[0xE9] = REL32
    table[0xEB] = REL8
    for op in (0xF6, 0xF7, 0xFE, 0xFF):
        table[op] = _MODRM
    return bytes(table)


_IMM8_0F = frozenset((0x70, 0x71, 0x72, 0x73, 0xA4, 0xAC, 0xBA, 0xC2, 0xC4, 0xC5, 0xC6))


def _two_byte() -> bytes:
    table = [_MODRM] * 256
    for op in (0x05, 0x06, 0x07, 0x08, 0x09, 0x0B, 0x0E, *range(0x30, 0x38), 0x77, 0xA0, 0xA1, 0xA2,
               0xA8, 0xA9, 0xAA, *range(0xC8, 0xD0)):
        table[op] = NONE
    for op in (0x04, 0x0A, 0x0C, 0x24, 0x25, 0x26, 0x27, 0x36, 0x39, *range(0x3B, 0x40), 0xA6, 0xA7):
        table[op] = _BAD
    for op in range(0x80, 0x90):
        table[op] = REL32
    for op in (*_IMM8_0F, 0x0F):
        table[op] = _MODRM | IB
    return bytes(table)


_ONE, _TWO = _one_byte(), _two_byte()
_PREFIX = frozenset((0x66, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65, 0x67, 0xF0))
_from_bytes = int.from_bytes


@dataclass(slots=True)
class FunctionCode:
    """What one function does: ``refs`` holds (kind, target rva) pairs without duplicates."""
    refs: set[tuple[str, int]] = field(default_factory=set)
    instructions: int = 0
    indirect_calls: int = 0
    indirect_jumps: int = 0
    undecoded_bytes: int = 0
    swept_bytes: int = 0
    doubtful: int = 0  # branches in swept bytes to addresses where no function is known; they aren't in ``refs``
    reached: int = 0  # bytes from the start to the end of the last instruction that was followed


def decode(code: bytes, position: int, rva: int) -> tuple[int, str, int]:
    """One instruction at ``position``: (length, kind, target). Length 0 means it can't be decoded.

    ``rva`` is the address of ``code[0]``. Kinds besides the module constants: ``jcc``, ``ret``, ``stop``,
    ``indirect_call``, ``indirect_jump`` and an empty string for everything else.
    """
    size = len(code)
    at = position
    operand16 = address32 = wide = False
    try:
        byte = code[at]
        while byte in _PREFIX:
            if byte == 0x66:
                operand16 = True
            elif byte == 0x67:
                address32 = True
            at += 1
            if at - position > 14:
                return 0, "", 0
            byte = code[at]
        if 0x40 <= byte <= 0x4F:
            wide = bool(byte & 8)
            at += 1
            byte = code[at]
        one = -1
        if byte == 0x0F:
            at += 1
            byte = code[at]
            if byte == 0x38:
                at += 1
                flags = _MODRM
            elif byte == 0x3A:
                at += 1
                flags = _MODRM | IB
            else:
                flags = _TWO[byte]
                if flags == REL32:
                    at += 5
                    if at > size:
                        return 0, "", 0
                    return at - position, "jcc", rva + at + _from_bytes(code[at - 4:at], "little", signed=True)
                if byte == 0x0B:
                    return at + 1 - position, "stop", 0
        elif byte in (0xC4, 0xC5, 0x62) or (byte == 0x8F and code[at + 1] & 0x1F >= 8):
            if byte == 0xC5:
                space, at = 1, at + 2
            elif byte == 0x62:
                space, at = code[at + 1] & 7, at + 4
            else:
                space, at = code[at + 1] & 0x1F, at + 3
            op = code[at]
            if byte == 0x8F:
                flags = _MODRM | {8: IB, 9: NONE, 10: IZ}.get(space, NONE)
                operand16 = False
            elif space == 1:
                flags = NONE if op == 0x77 and byte != 0x62 else _MODRM | (IB if op in _IMM8_0F else NONE)
            elif space == 3:
                flags = _MODRM | IB
            elif space in (2, 5, 6):
                flags = _MODRM
            else:
                return 0, "", 0
        else:
            one = byte
            flags = _ONE[byte]
        if flags == _BAD:
            return 0, "", 0
        at += 1
        relative = None
        group = 0
        register_form = False
        if flags & _MODRM:
            modrm = code[at]
            at += 1
            mode, low, group = modrm >> 6, modrm & 7, (modrm >> 3) & 7
            if mode == 3:
                register_form = True
            else:
                if low == 4:
                    base = code[at] & 7
                    at += 1
                    if mode == 0 and base == 5:
                        at += 4
                elif mode == 0 and low == 5:
                    relative = _from_bytes(code[at:at + 4], "little", signed=True)
                    at += 4
                if mode == 1:
                    at += 1
                elif mode == 2:
                    at += 4
            if one in (0xF6, 0xF7) and group < 2:
                flags = _MODRM | (IB if one == 0xF6 else IZ)
        immediate = flags & 15
        absolute = None
        if immediate == IB:
            at += 1
        elif immediate == IZ:
            if operand16 and not wide:
                at += 2
            else:
                if one == 0xC7 or one == 0x68:
                    absolute = _from_bytes(code[at:at + 4], "little")
                at += 4
        elif immediate == IV:
            width = 8 if wide else 2 if operand16 else 4
            if width != 2:
                absolute = _from_bytes(code[at:at + width], "little")
            at += width
        elif immediate == IW:
            at += 2
        elif immediate == MOFFS:
            at += 4 if address32 else 8
        elif immediate == IW_IB:
            at += 3
        elif immediate == REL8:
            at += 1
            if at > size:
                return 0, "", 0
            target = rva + at + _from_bytes(code[at - 1:at], "little", signed=True)
            return at - position, JUMP if one == 0xEB else "jcc", target
        elif immediate == REL32:
            at += 4
            if at > size:
                return 0, "", 0
            target = rva + at + _from_bytes(code[at - 4:at], "little", signed=True)
            return at - position, CALL if one == 0xE8 else JUMP, target
    except IndexError:
        return 0, "", 0
    length = at - position
    if at > size or length > 15:
        return 0, "", 0
    if one == 0xFF:
        if group == 2:
            return (length, SLOT_CALL, rva + at + relative) if relative is not None else (length, "indirect_call", 0)
        if group == 4:
            return (length, SLOT_JUMP, rva + at + relative) if relative is not None else (length, "indirect_jump", 0)
        if group in (3, 5) and register_form or group == 7:
            return 0, "", 0
    if one in (0xC3, 0xC2, 0xCB, 0xCA, 0xCF):
        return length, "ret", 0
    if one in (0xCC, 0xF4):
        return length, "stop", 0
    if relative is not None:
        return length, REFERENCE, rva + at + relative
    if absolute is not None:
        return length, ABSOLUTE, absolute
    return length, "", 0


def analyse(code: bytes, rva: int, is_start: Callable[[int], bool], *, absolute: bool = False,
            whole: bool = True, tables: bool = False, entries: Iterable[int] = ()) -> FunctionCode:
    """Follow the code of one function from its first byte, then sweep whatever wasn't reached.

    Compilers put jump tables between instructions. A sweep over such data produces nonsense, so a
    swept branch counts only if it hits the start of a known function. ``absolute`` keeps immediates
    that equal a function's address, for images linked to a fixed base. ``whole`` says that ``code`` is
    exactly one function; if its end is only an upper bound, what the code doesn't reach may belong to
    something else and isn't read. ``tables`` finds the MSVC kind of jump table: 4-byte addresses
    relative to the image base. ``entries`` are addresses inside ``code`` that other parts of the function jump to.
    """
    result = FunctionCode()
    size = len(code)
    end = rva + size
    seen = bytearray(size)
    _follow(code, rva, end, seen, [0, *(entry - rva for entry in entries)], is_start, absolute, result)
    if whole:
        if tables and result.indirect_jumps:
            while cases := _table_cases(code, rva, seen):
                _follow(code, rva, end, seen, cases, is_start, absolute, result)
        result.reached = size
        _sweep(code, rva, end, seen, is_start, result)
    else:
        result.reached = seen.rfind(1) + 1
    return result


def _table_cases(code: bytes, rva: int, seen: bytearray) -> list[int]:
    """Case labels of the jump tables in bytes that weren't reached. The tables are marked as seen."""
    found: set[int] = set()
    size = len(code)
    at = seen.find(0)
    while 0 <= at < size:
        stop = seen.find(1, at)
        stop = size if stop < 0 else stop
        word = at + -(rva + at) % 4
        while word + 4 <= stop:
            target, = struct.unpack_from("<I", code, word)
            if rva < target < rva + size:
                found.add(target - rva)
                seen[word:word + 4] = b"\x01" * 4
            word += 4
        at = seen.find(0, stop)
    return sorted(item for item in found if not seen[item])


def _follow(code: bytes, rva: int, end: int, seen: bytearray, todo: list[int], is_start: Callable[[int], bool], absolute: bool,
            result: FunctionCode) -> None:
    size = len(code)
    refs = result.refs
    while todo:
        at = todo.pop()
        while at < size and not seen[at]:
            length, kind, target = decode(code, at, rva)
            if not length:
                break
            seen[at:at + length] = b"\x01" * length
            result.instructions += 1
            at += length
            if not kind:
                continue
            if kind == "jcc" or kind == JUMP:
                if rva <= target < end:
                    if not seen[target - rva]:
                        todo.append(target - rva)
                else:
                    refs.add((JUMP, target))
                if kind == JUMP:
                    break
            elif kind == "ret" or kind == "stop":
                break
            elif kind == "indirect_call":
                result.indirect_calls += 1
            elif kind == "indirect_jump":
                result.indirect_jumps += 1
                break
            elif kind == ABSOLUTE:
                if absolute and is_start(target):
                    refs.add((kind, target))
            else:
                refs.add((kind, target))
                if kind == SLOT_JUMP:
                    break


def _sweep(code: bytes, rva: int, end: int, seen: bytearray, is_start: Callable[[int], bool],
           result: FunctionCode) -> None:
    at = seen.find(0)
    size = len(code)
    while 0 <= at < size:
        if code[at] in (0xCC, 0x90, 0x00):
            seen[at] = 1
        else:
            length, kind, target = decode(code, at, rva)
            if not length:
                result.undecoded_bytes += 1
                seen[at] = 1
            else:
                result.swept_bytes += length
                stop = min(at + length, size)
                seen[at:stop] = b"\x01" * (stop - at)
                if kind == "indirect_call":
                    result.indirect_calls += 1
                elif kind in (CALL, JUMP, "jcc") and not rva <= target < end:
                    if is_start(target):
                        result.refs.add((CALL if kind == CALL else JUMP, target))
                    else:
                        result.doubtful += 1
                elif kind in (SLOT_CALL, SLOT_JUMP, REFERENCE):
                    result.refs.add((kind, target))
        at = seen.find(0, at)
