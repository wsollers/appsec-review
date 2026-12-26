"""Bounded decoding of CodeView inline-site annotations into procedure-relative ranges.

Format references: Microsoft's cvinfo.h (BinaryAnnotationOpcode/INLINESITESYM),
and LLVM 18's SymbolRecord.h and NativeFunctionSymbol.cpp. These describe the
compressed operands and procedure-relative offsets. No names, source files,
URLs, external streams or executable code are followed.
"""
from __future__ import annotations

from appsec_review.debug_symbols._reader_binary import ReaderFailure
from appsec_review.debug_symbols.contract import AddressRange


def decode_inline_ranges(data: bytes, *, procedure_size: int, max_records: int) -> tuple[AddressRange, ...]:
    """Decode common main-chunk annotations, retaining only complete intervals."""
    position = cursor = operations = 0
    pending = None
    ranges: list[AddressRange] = []

    def integer():
        nonlocal position
        if position >= len(data):
            raise ReaderFailure("inline_annotations_malformed")
        first = data[position]
        position += 1
        if first < 0x80:
            return first
        width = 2 if first < 0xc0 else 4 if first < 0xe0 else 0
        if not width or position + width - 1 > len(data):
            raise ReaderFailure("inline_annotations_malformed")
        value = first & (0x3f if width == 2 else 0x1f)
        for byte in data[position:position + width - 1]:
            value = (value << 8) | byte
        position += width - 1
        return value

    def emit(start, end):
        if not 0 <= start < end <= procedure_size:
            raise ReaderFailure("inline_annotation_address_invalid")
        if ranges and start < ranges[-1].end:
            raise ReaderFailure("inline_annotation_ranges_ambiguous")
        if ranges and start == ranges[-1].end:
            ranges[-1] = AddressRange(ranges[-1].start, end)
        else:
            ranges.append(AddressRange(start, end))
        if len(ranges) > max_records:
            raise ReaderFailure("record_limit")

    def advance(delta):
        nonlocal cursor, pending
        new = cursor + delta
        if new > procedure_size:
            raise ReaderFailure("inline_annotation_address_invalid")
        # Without an explicit length, the next start terminates the prior row.
        if pending is not None and pending < new:
            emit(pending, new)
        cursor = pending = new

    while position < len(data):
        start = position
        opcode = integer()
        operations += 1
        if operations > max_records:
            raise ReaderFailure("record_limit")
        if opcode == 0:
            if len(data) - start > 3 or any(data[start:]):
                raise ReaderFailure("inline_annotations_malformed")
            break
        if opcode > 13:
            raise ReaderFailure("inline_annotation_opcode_unsupported")
        operand = integer()
        if opcode in (1, 3, 11):
            if opcode == 1 and (pending is not None or cursor):
                raise ReaderFailure("inline_annotation_ranges_ambiguous")
            advance(operand & 15 if opcode == 11 else operand)
        elif opcode == 4:
            if pending is None or operand == 0:
                raise ReaderFailure("inline_annotation_ranges_ambiguous")
            emit(pending, cursor + operand)
            # ChangeCodeLength advances the cursor; the combined opcode below
            # does not. This distinction matters for disjoint inline regions.
            cursor += operand
            pending = None
        elif opcode == 12:
            delta = integer()
            advance(delta)
            if operand == 0:
                raise ReaderFailure("inline_annotation_ranges_ambiguous")
            emit(cursor, cursor + operand)
            pending = None
        elif opcode == 2:
            # Operand is a separated-code chunk index, NOT an RVA delta.
            if operand:
                raise ReaderFailure("inline_separated_code_unavailable")
            if cursor or pending is not None:
                raise ReaderFailure("inline_annotation_ranges_ambiguous")
        elif opcode == 8 and operand not in (0, 1):
            raise ReaderFailure("inline_annotations_malformed")
        # Other documented operands change file/line/column state, not address
        # membership. SourceSpan remains explicitly the inlinee's definition.
    if pending is not None or not ranges:
        raise ReaderFailure("inline_annotation_ranges_ambiguous")
    return tuple(ranges)
