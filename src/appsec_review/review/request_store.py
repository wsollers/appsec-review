"""The exact requests of verifier and judge cells, kept on disk until the blindness checks no longer need them.

Whether a verifier or judge saw a narrative or identity of the other side is checked against the bytes that were
sent. That happens when a claim ends and once more at the end of the lane, with the final list of forbidden texts. A
lane of a large program sends many gigabytes of such requests, so they wait in an unnamed file next to the receipts,
compressed. The file has no name and is gone as soon as the process ends.
"""
from __future__ import annotations

from collections.abc import Iterator, Sequence
import hashlib
import os
from pathlib import Path
import tempfile
import threading
from typing import Any, BinaryIO

import zstandard

#: The largest window every zstd decompressor accepts. A cell's later requests repeat its earlier ones.
_MAX_WINDOW_LOG = 27


class RequestStore:
    """One unnamed file for the requests of a lane's finished cells. Cells write to it side by side."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self._lock = threading.Lock()
        self._file: BinaryIO | None = None
        self._size = 0

    def put(self, requests: Sequence[bytes]) -> "StoredRequests":
        """Store one cell's requests. Raises ``OSError`` if the file can't be written; nothing is lost then."""
        raw = b"".join(requests)
        window = max(zstandard.WINDOWLOG_MIN, min(_MAX_WINDOW_LOG, len(raw).bit_length()))
        packed = zstandard.ZstdCompressor(compression_params=zstandard.ZstdCompressionParameters.from_level(
            3, source_size=len(raw), window_log=window, enable_ldm=True)).compress(raw)
        with self._lock:
            if self._file is None:
                self.directory.mkdir(parents=True, exist_ok=True)
                self._file = tempfile.TemporaryFile(dir=self.directory)  # noqa: SIM115 - lives as long as the store
            stream, offset = self._file, self._size
            self._size += len(packed)
        written = 0
        while written < len(packed):
            written += os.pwrite(stream.fileno(), memoryview(packed)[written:], offset + written)
        return StoredRequests(stream, offset, len(packed), tuple(map(len, requests)),
                              hashlib.sha256(packed).digest())


class StoredRequests(Sequence[bytes]):
    """One cell's requests in a ``RequestStore``, read again on every use: take them once with ``tuple(...)``.

    If the bytes can't be read back exactly, every request is empty. The checks already refuse an empty request, so a
    damaged file makes a check fail and never pass.
    """

    __slots__ = ("_stream", "_offset", "_packed", "_lengths", "_sha256")

    def __init__(self, stream: BinaryIO, offset: int, packed: int, lengths: tuple[int, ...], sha256: bytes) -> None:
        self._stream, self._offset, self._packed = stream, offset, packed
        self._lengths, self._sha256 = lengths, sha256

    def __len__(self) -> int:
        return len(self._lengths)

    def __iter__(self) -> Iterator[bytes]:
        return iter(self._read())

    def __getitem__(self, index: Any) -> Any:
        return self._read()[index]

    def _read(self) -> tuple[bytes, ...]:
        try:
            packed = os.pread(self._stream.fileno(), self._packed, self._offset)
        except OSError:
            packed = b""
        if hashlib.sha256(packed).digest() != self._sha256:
            return (b"",) * len(self._lengths)
        raw = zstandard.ZstdDecompressor().decompress(packed)
        requests, start = [], 0
        for length in self._lengths:
            requests.append(raw[start:start + length])
            start += length
        return tuple(requests)
