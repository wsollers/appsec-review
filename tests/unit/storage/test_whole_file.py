"""Whole-file reads through one reused buffer: the same answers as ``read_bytes`` and ``read_text``."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import os
from pathlib import Path

import pytest

from appsec_review.storage import whole_file
from appsec_review.storage.atomic import file_sha256
from appsec_review.storage.whole_file import read_file_bytes, read_file_text, read_pieces, read_stream

BORDER = whole_file._PIECE_BYTES


class _Trickle(io.RawIOBase):
    """A stream that gives at most 7 bytes per read, as a raw stream is allowed to."""

    def __init__(self, data: bytes) -> None:
        self._data = io.BytesIO(data)

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        return self._data.readinto(memoryview(buffer)[:7])


@pytest.mark.parametrize("size", [0, 1, BORDER - 1, BORDER, BORDER + 1, 3 * BORDER + 5])
def test_bytes_and_digest_are_those_of_the_file(tmp_path: Path, size: int) -> None:
    path = tmp_path / "f"
    data = os.urandom(size)
    path.write_bytes(data)
    read = read_file_bytes(path)
    assert type(read) is bytes and read == data
    assert file_sha256(path) == hashlib.sha256(data).hexdigest()


def test_short_reads_are_continued() -> None:
    data = bytes(range(256)) * 3
    assert read_stream(_Trickle(data)) == data
    assert read_stream(_Trickle(data), 100) == data[:100]


@pytest.mark.parametrize("limit", [0, 1, BORDER, BORDER + 9, BORDER + 10, BORDER + 11])
def test_a_limit_takes_exactly_what_read_takes(limit: int) -> None:
    data = os.urandom(BORDER + 10)
    ours, theirs = io.BytesIO(data), io.BytesIO(data)
    assert read_stream(ours, limit) == theirs.read(limit)
    assert ours.read() == theirs.read(), "nothing behind the limit is consumed"


def test_a_file_that_changes_while_it_is_read(tmp_path: Path) -> None:
    path = tmp_path / "f"
    path.write_bytes(b"a" * (2 * BORDER))
    with path.open("rb", buffering=0) as stream:
        pieces = read_pieces(stream)
        read = bytes(next(pieces))
        with path.open("ab") as more:
            more.write(b"b" * 10)
        read += b"".join(bytes(piece) for piece in pieces)
    assert read == path.read_bytes(), "an appended end is read, as read_bytes does"
    with path.open("rb", buffering=0) as stream:
        pieces = read_pieces(stream)
        first = bytes(next(pieces))
        os.truncate(path, BORDER + 3)
        assert first + b"".join(bytes(piece) for piece in pieces) == path.read_bytes()


@pytest.mark.parametrize("middle", ["?", "?", "??", "\r\n", "\r", "\n\r", "\r\r\n"], ids=ascii)
def test_text_is_that_of_read_text_across_a_buffer_border(tmp_path: Path, middle: str) -> None:
    path = tmp_path / "f"
    path.write_bytes(b"x" * (BORDER - 1) + middle.encode() + b"end\r\n")
    assert read_file_text(path) == path.read_text(encoding="utf-8")


def test_a_byte_order_mark_is_kept_or_dropped_by_the_encoding(tmp_path: Path) -> None:
    path = tmp_path / "f"
    path.write_bytes(b"\xef\xbb\xbf{}")
    assert read_file_text(path) == "\ufeff{}"
    assert read_file_text(path, "utf-8-sig") == "{}"


def test_errors_are_those_of_a_plain_read(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        read_file_bytes(tmp_path / "missing")
    path = tmp_path / "f"
    path.write_bytes(b"ok\xff")
    with pytest.raises(UnicodeDecodeError):
        read_file_text(path)


def test_reads_inside_a_read_and_in_threads_do_not_share_a_buffer(tmp_path: Path) -> None:
    paths = [tmp_path / str(number) for number in range(8)]
    for number, path in enumerate(paths):
        path.write_bytes(bytes([number]) * (2 * BORDER + number))
    with paths[1].open("rb") as stream:
        for piece in read_pieces(stream):
            assert read_file_bytes(paths[2]) == paths[2].read_bytes()
            assert set(piece) == {1}
    with ThreadPoolExecutor(8) as pool:
        assert list(pool.map(read_file_bytes, paths * 4)) == [path.read_bytes() for path in paths] * 4


def test_the_buffer_is_used_again_after_a_read_that_was_given_up() -> None:
    read_stream(io.BytesIO(b"first"))
    kept = whole_file._kept.buffer
    pieces = read_pieces(io.BytesIO(b"second"))
    next(pieces)
    pieces.close()
    read_stream(io.BytesIO(b"third"))
    assert whole_file._kept.buffer is kept
