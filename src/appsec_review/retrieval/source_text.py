"""Decoding of target source text. Hashes, byte offsets and lines always refer to the original bytes.

The order is fixed: strict UTF-8, then UTF-16 when a byte order mark declares it, then
Windows-1252. The five bytes Windows-1252 leaves undefined (81, 8D, 8F, 90, 9D) decode to the
control characters with the same number, so every byte is one character and the original bytes
can always be rebuilt. Data that is not UTF-8 and holds a NUL byte is binary, not text.

This is for target-owned text only. Our own records, JSON and model output stay strict UTF-8.
"""

from __future__ import annotations

import codecs
from dataclasses import dataclass


UTF_8 = "utf-8"
UTF_16_LE = "utf-16-le"
UTF_16_BE = "utf-16-be"
WINDOWS_1252 = "windows-1252"

_UNDEFINED = frozenset({0x81, 0x8D, 0x8F, 0x90, 0x9D})
_DECODE_TABLE = "".join(
    chr(value) if value in _UNDEFINED else bytes([value]).decode("cp1252") for value in range(256)
)
_ENCODE_TABLE = codecs.charmap_build(_DECODE_TABLE)
_UTF_16_MARKS = ((codecs.BOM_UTF16_LE, UTF_16_LE), (codecs.BOM_UTF16_BE, UTF_16_BE))


class SourceEncodingError(UnicodeError):
    """The bytes are binary or not text in any supported encoding."""


@dataclass(frozen=True, slots=True)
class SourceText:
    """Decoded source. A byte order mark stays in ``text`` as U+FEFF so that offsets remain exact."""

    text: str
    encoding: str

    def encode(self, part: str) -> bytes:
        """The original bytes of a part of ``text``."""
        if self.encoding == WINDOWS_1252:
            return codecs.charmap_encode(part, "strict", _ENCODE_TABLE)[0]
        return part.encode(self.encoding)

    def decode(self, part: bytes) -> str:
        """The text of a part of the original bytes that starts and ends on a character."""
        if self.encoding == WINDOWS_1252:
            return codecs.charmap_decode(part, "strict", _DECODE_TABLE)[0]
        return part.decode(self.encoding)


def has_utf_16_mark(data: bytes) -> bool:
    """Whether the data starts with a UTF-16 byte order mark. The start of a file is enough."""
    return data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))


def utf_16_text(data: bytes) -> SourceText | None:
    """The decoded source if it is UTF-16 with a byte order mark, else None."""
    if not has_utf_16_mark(data):
        return None
    try:
        return decode_source_text(data)
    except SourceEncodingError:
        return None


def decode_source_text(data: bytes) -> SourceText:
    """Decode a whole source file, or raise ``SourceEncodingError``."""
    try:
        return SourceText(data.decode(UTF_8), UTF_8)
    except UnicodeDecodeError:
        pass
    for mark, encoding in _UTF_16_MARKS:
        if data.startswith(mark):
            try:
                text = data.decode(encoding)
            except UnicodeDecodeError as exc:
                raise SourceEncodingError("source has a UTF-16 byte order mark but is not UTF-16 text") from exc
            if "\x00" in text:
                raise SourceEncodingError("source is binary data")
            return SourceText(text, encoding)
    if b"\x00" in data:
        raise SourceEncodingError("source is binary data")
    return SourceText(codecs.charmap_decode(data, "strict", _DECODE_TABLE)[0], WINDOWS_1252)


def decode_source_lossy(data: bytes) -> str:
    """Text for display and search only; undecodable data keeps replacement characters."""
    try:
        return decode_source_text(data).text
    except SourceEncodingError:
        return data.decode(UTF_8, errors="replace")
