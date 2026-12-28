"""Reading a large ``canonical_json`` file record by record, with the large documents in it left in the file."""
from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
import hashlib
import json
import mmap
from pathlib import Path
import re
from typing import Any

_BLOCK = 1024 * 1024
_OTHER_FORM = "not the expected canonical JSON"
_NO_MARK = bytes(set(range(256)) - set(b'"{}'))
_MEMBER = re.compile(rb',"\w++":')


@dataclass(frozen=True, slots=True)
class StoredJson:
    """One JSON value in a file: read when it is needed, and only if it is still the one that was found there."""

    path: str
    offset: int
    size: int
    sha256: str

    def read(self) -> bytes:
        with Path(self.path).open("rb") as stream:
            stream.seek(self.offset)
            found = stream.read(self.size)
        if len(found) != self.size or hashlib.sha256(found).hexdigest() != self.sha256:
            raise ValueError(f"stored document changed after it was indexed: {Path(self.path).name}")
        return found


class CanonicalReader:
    """Reads such a file from front to back.

    ``canonical_json`` escapes every quote inside a text, so ``,"name":`` occurs only where a member begins.
    """

    def __init__(self, path: str, data: mmap.mmap) -> None:
        self.path, self.data, self.at = path, data, 0

    def skip(self, text: bytes) -> None:
        if self.data[self.at:self.at + len(text)] != text:
            raise ValueError(f"{_OTHER_FORM}: {text.decode()} is missing")
        self.at += len(text)

    def rest(self) -> bytes:
        return self.data[self.at:]

    def upto(self, mark: bytes) -> bytes:
        """What comes before the mark. Goes on behind it."""
        end = self._find(mark, self.at)
        found = self.data[self.at:end]
        self.at = end + len(mark)
        return found

    def records(self, first: str, end: bytes) -> Iterator[dict[str, Any]]:
        """The records of a list that ends with ``end``. Each begins with the member ``first`` and has no object in it."""
        last, between = self._find(end, self.at), f'}},{{"{first}":'.encode()
        while self.at < last:
            comma = self.data.find(between, self.at + _BLOCK, last) + 1
            yield from json.loads(b"[" + self.data[self.at:comma or last] + b"]")
            self._go_on(comma + 1 if comma else last)
        self.skip(end)

    def documents(self, member: str, following: str) -> Iterator[tuple[dict[str, Any], StoredJson]]:
        """The records of a list whose ``member`` is a document of any size, each without it, and where the document is.

        ``following`` is the member after it. A document may have one of that name too, but not where it ends.
        """
        opening, closing = f',"{member}":'.encode(), f',"{following}":'.encode()
        while self.data[self.at:self.at + 1] == b"{":
            start = end = self._find(opening, self.at) + len(opening)
            digest, depth = hashlib.sha256(), 0
            while end == start or depth:
                further = self._find(closing, end + 1)
                for piece in self._pieces(end, further):
                    digest.update(piece)
                    outside = b"".join(_marks(piece).replace(b'""', b"").split(b'"')[::2])
                    depth += outside.count(b"{") - outside.count(b"}")
                end = further
            last = self._find(b"}", end)
            while _marks(self.data[end:last]).count(b'"') % 2:
                last = self._find(b"}", last + 1)
            yield json.loads(self.data[self.at:start] + b"null" + self.data[end:last + 1]), StoredJson(
                self.path, start, end - start, digest.hexdigest())
            self._go_on(last + 1 + (self.data[last + 1:last + 2] == b","))

    def _pieces(self, start: int, end: int) -> Iterator[bytes]:
        """The text from one member to another, cut where a member begins."""
        while start < end:
            member = _MEMBER.search(self.data, start + _BLOCK, end)
            cut = member.start() if member else end
            yield self.data[start:cut]
            start = cut

    def _find(self, mark: bytes, start: int) -> int:
        found = self.data.find(mark, start)
        if found < 0:
            raise ValueError(f"{_OTHER_FORM}: {mark.decode()} is missing")
        return found

    def _go_on(self, at: int) -> None:
        self.at = at
        if hasattr(mmap, "MADV_DONTNEED"):          # the part already read shall not count as this process's memory
            self.data.madvise(mmap.MADV_DONTNEED, 0, at - at % mmap.PAGESIZE)


def _marks(text: bytes) -> bytes:
    """The braces in some JSON, and the quotes around its texts but not those in them."""
    return text.replace(b"\\\\", b"").replace(b'\\"', b"").translate(None, _NO_MARK)


__all__ = ["CanonicalReader", "StoredJson"]
