"""Whole-file reads through one small buffer whose memory is already in use.

``Path.read_bytes`` lets the kernel copy the file into memory the process has never touched. On some Linux
hosts that copy takes 100 to 450 ms per MB for a cached file that was not read recently. The same copy into
memory that is already in use takes about 2 ms, and moving the data on from there costs next to nothing, even
into new memory. Use these functions where a file can hold megabytes; for small files it makes no difference.
"""

from __future__ import annotations

from collections.abc import Iterator
from io import BytesIO
from pathlib import Path
import threading
from typing import BinaryIO

_PIECE_BYTES = 256 * 1024
_kept = threading.local()


def read_pieces(stream: BinaryIO, limit: int | None = None) -> Iterator[memoryview]:
    """The rest of ``stream``, at most ``limit`` bytes of it. A piece is only valid until the next one."""
    # Taken, not shared: a second read that starts in this thread before this one ends gets its own buffer.
    buffer = _kept.__dict__.pop("buffer", None) or bytearray(_PIECE_BYTES)
    try:
        with memoryview(buffer) as view:
            left = limit
            while left is None or left > 0:
                size = stream.readinto(view if left is None else view[:left])
                if not size:
                    break
                if left is not None:
                    left -= size
                yield view[:size]
    finally:
        _kept.buffer = buffer


def read_stream(stream: BinaryIO, limit: int | None = None) -> bytes:
    """Like ``stream.read(limit)`` of a buffered stream: up to ``limit`` bytes, or everything that is left."""
    # The buffer hands over its memory in getvalue, so the content is never held twice.
    content = BytesIO()
    for piece in read_pieces(stream, limit):
        content.write(piece)
    return content.getvalue()


def read_file_bytes(path: Path) -> bytes:
    """``path.read_bytes()``."""
    with Path(path).open("rb", buffering=0) as stream:
        return read_stream(stream)


def read_file_text(path: Path, encoding: str = "utf-8") -> str:
    """``path.read_text(encoding)``: strict decoding, and every line ends in a line feed."""
    text = read_file_bytes(path).decode(encoding)
    return text.replace("\r\n", "\n").replace("\r", "\n") if "\r" in text else text
