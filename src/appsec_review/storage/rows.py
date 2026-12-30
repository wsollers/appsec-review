"""Lists of JSON rows that stay on disk, and documents written and read around them.

A large program has a hundred thousand attack chains, and as Python objects every list of them takes gigabytes.
Here the rows are in a file and the process only keeps where each one is. The bytes of a document are the same as
if it had been built whole: :func:`document_chunks` yields exactly ``canonical_json(document)``.
"""
from __future__ import annotations

from array import array
from collections import OrderedDict
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
import hashlib
import json
import os
from pathlib import Path
import tempfile
import threading
from typing import Any, BinaryIO
import weakref

from appsec_review.storage.atomic import canonical_json
from appsec_review.storage.verify import ArtifactIntegrityError

_OPEN_FILES = 64
_WINDOW = 1 << 20
_DECODER = json.JSONDecoder()
_READ_ONLY = os.O_RDONLY | getattr(os, "O_BINARY", 0)    # Windows would change line ends and stop at a Ctrl-Z
_MOVES = threading.Lock()


def row_check(row: bytes) -> int:
    """Eight bytes of the row's SHA-256: enough to notice a file that changed since the row was indexed."""
    return int.from_bytes(hashlib.sha256(row).digest()[:8], "big")


def _read_at(handle: int, offset: int, length: int) -> bytes:
    if hasattr(os, "pread"):
        return os.pread(handle, length, offset)
    # Windows has no positioned read. The place is put back because a spool goes on writing there.
    with _MOVES:
        place = os.lseek(handle, 0, os.SEEK_CUR)
        try:
            os.lseek(handle, offset, os.SEEK_SET)
            return os.read(handle, length)
        finally:
            os.lseek(handle, place, os.SEEK_SET)


def _close(handles: "OrderedDict[int, int]") -> None:
    while handles:
        os.close(handles.popitem()[1])


class FileSet:
    """Positioned reads from many files with a bounded number of them open."""

    def __init__(self, paths: Sequence[Path]) -> None:
        self._paths = tuple(paths)
        self._handles: OrderedDict[int, int] = OrderedDict()
        self._lock = threading.Lock()
        weakref.finalize(self, _close, self._handles)

    def read(self, number: int, offset: int, length: int) -> bytes:
        with self._lock:
            handle = self._handles.get(number)
            if handle is None:
                if len(self._handles) >= _OPEN_FILES:
                    os.close(self._handles.popitem(last=False)[1])
                handle = self._handles[number] = os.open(self._paths[number], _READ_ONLY)
            else:
                self._handles.move_to_end(number)
            return _read_at(handle, offset, length)


class _Spool:
    """Positioned reads from one unnamed file, which exists as long as somebody uses it."""

    def __init__(self, stream: BinaryIO) -> None:
        self._stream = stream

    def read(self, _number: int, offset: int, length: int) -> bytes:
        return _read_at(self._stream.fileno(), offset, length)


class DiskRows(Sequence[Any]):
    """JSON values in files, read when they are used and checked against what was there when they were indexed."""

    def __init__(self, files: FileSet | _Spool, places: Iterable[tuple[int, int, int, int]]) -> None:
        self._files = files
        self._number, self._offset = array("L"), array("Q")
        self._length, self._check = array("Q"), array("Q")
        for number, offset, length, check in places:
            self._number.append(number)
            self._offset.append(offset)
            self._length.append(length)
            self._check.append(check)

    def __len__(self) -> int:
        return len(self._offset)

    def raw(self, index: int) -> bytes:
        """The row's bytes as they are in its file."""
        row = self._files.read(self._number[index], self._offset[index], self._length[index])
        if len(row) != self._length[index] or row_check(row) != self._check[index]:
            raise ArtifactIntegrityError("a file changed while its rows were in use")
        return row

    def raws(self) -> Iterator[bytes]:
        return map(self.raw, range(len(self)))

    def __getitem__(self, index: Any) -> Any:
        if isinstance(index, slice):
            return [json.loads(self.raw(place)) for place in range(*index.indices(len(self)))]
        return json.loads(self.raw(range(len(self))[index]))

    def __iter__(self) -> Iterator[Any]:
        return map(json.loads, self.raws())

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Sequence) or isinstance(other, (str, bytes)):
            return NotImplemented
        return len(self) == len(other) and all(mine == theirs for mine, theirs in zip(self, other))

    __hash__ = None  # type: ignore[assignment]


class RowSpool:
    """Collects rows in any order; only their keys and places stay in memory."""

    def __init__(self, directory: Path) -> None:
        directory.mkdir(parents=True, exist_ok=True)
        self._stream: BinaryIO = tempfile.TemporaryFile(dir=directory)  # noqa: SIM115 - lives as long as its rows
        self._size = 0
        self._places: list[tuple[str, int, int, int]] = []

    def __len__(self) -> int:
        return len(self._places)

    def add(self, key: str, row: Any) -> None:
        line = canonical_json(row)[:-1]
        self._stream.write(line)
        self._places.append((key, self._size, len(line), row_check(line)))
        self._size += len(line)

    def rows(self) -> DiskRows:
        """Every row so far, ordered by key; rows with equal keys in the order they came."""
        self._stream.flush()
        return DiskRows(_Spool(self._stream), (
            (0, offset, length, check) for _key, offset, length, check in sorted(
                self._places, key=lambda place: place[:2])))


class RowStream:
    """Already encoded members of one array, or of one object when ``mapping`` is set."""

    def __init__(self, members: Iterable[bytes], *, mapping: bool = False) -> None:
        self.members, self.mapping = members, mapping


def encoded_member(name: str, value: Any) -> bytes:
    return canonical_json(name)[:-1] + b":" + canonical_json(value)[:-1]


def document_chunks(document: Mapping[str, Any]) -> Iterator[bytes]:
    """``canonical_json(document)`` in pieces; ``DiskRows`` and ``RowStream`` values are never whole in memory."""
    before = b"{"
    for name in sorted(document):
        value = document[name]
        yield before + canonical_json(name)[:-1] + b":"
        before = b","
        if isinstance(value, DiskRows):
            value = RowStream(value.raws())
        if not isinstance(value, RowStream):
            yield canonical_json(value)[:-1]
            continue
        yield b"{" if value.mapping else b"["
        between = b""
        for member in value.members:
            yield between + member
            between = b","
        yield b"}" if value.mapping else b"]"
    yield b"}\n" if before == b"," else b"{}\n"


def document_sha256(document: Mapping[str, Any]) -> str:
    """The hash of the file that :func:`document_chunks` makes."""
    digest = hashlib.sha256()
    for chunk in document_chunks(document):
        digest.update(chunk)
    return digest.hexdigest()


class _Window:
    """A moving part of a JSON file. It is decoded as Latin-1, so a place in the text is a place in the file."""

    def __init__(self, stream: BinaryIO) -> None:
        self._stream, self._text, self._base, self._at = stream, "", 0, 0

    def _more(self) -> bool:
        kept = self._text[self._at:]
        block = self._stream.read(max(_WINDOW, len(kept)))
        self._text, self._base, self._at = kept + block.decode("latin-1"), self._base + self._at, 0
        return bool(block)

    def peek(self) -> str:
        while True:
            while self._at < len(self._text):
                if self._text[self._at] not in " \t\r\n":
                    return self._text[self._at]
                self._at += 1
            if not self._more():
                return ""

    def take(self, expected: str) -> str:
        found = self.peek()
        if not found or found not in expected:
            raise ValueError(f"expected one of {expected!r} at byte {self._base + self._at}")
        self._at += 1
        return found

    def value(self) -> tuple[int, int]:
        """Pass one JSON value; its offset and length."""
        self.peek()
        while True:
            try:
                _value, end = _DECODER.raw_decode(self._text, self._at)
            except json.JSONDecodeError:
                if not self._more():
                    raise
                continue
            if end == len(self._text) and self._more():
                continue                      # a number at the end of the window may go on
            place = self._base + self._at, end - self._at
            self._at = end
            return place


def read_document(path: Path, rows: Collection[str]) -> dict[str, Any]:
    """The object in a JSON file, with the named arrays left in the file as :class:`DiskRows`."""
    files, document = FileSet((path,)), {}
    with path.open("rb") as stream:
        window = _Window(stream)
        window.take("{")
        if window.peek() == "}":
            window.take("}")
        else:
            while True:
                name = json.loads(files.read(0, *window.value()))
                window.take(":")
                if name in document or not isinstance(name, str):
                    raise ValueError("a JSON object repeats a name")
                if name in rows and window.peek() == "[":
                    document[name] = DiskRows(files, _members(window, files))
                else:
                    document[name] = json.loads(files.read(0, *window.value()))
                if window.take(",}") == "}":
                    break
        if window.peek():
            raise ValueError("a JSON file goes on after its object")
    return document


def _members(window: _Window, files: FileSet) -> Iterator[tuple[int, int, int, int]]:
    window.take("[")
    if window.peek() == "]":
        window.take("]")
        return
    while True:
        offset, length = window.value()
        yield 0, offset, length, row_check(files.read(0, offset, length))
        if window.take(",]") == "]":
            return
