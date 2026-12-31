"""What a damaged, encrypted or unsupported archive raises while it is read. Targets supply such archives."""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
import io
import lzma
from pathlib import Path
import struct
import tarfile
import zipfile
import zlib

from appsec_review.inference.errors import shows_machine_fault
from appsec_review.machine_faults import raise_machine_fault


#: ``RuntimeError`` covers encrypted members and, as ``NotImplementedError``, unsupported versions and methods.
ARCHIVE_ERRORS = (OSError, EOFError, ValueError, RuntimeError, struct.error, zlib.error, lzma.LZMAError,
                  tarfile.TarError, zipfile.BadZipFile)


def blame_archive(error: BaseException) -> None:
    """Return if the archive itself caused ``error``; raise it again if this machine ran out of something."""
    if shows_machine_fault(error):
        raise error


class _Stream(io.BufferedReader):
    """Remembers a failed read. ``zipfile`` and ``tarfile`` take one for a sign that the file has another format."""

    failed: OSError | None = None

    def __init__(self, path: Path) -> None:
        super().__init__(io.FileIO(path))

    def read(self, size: int | None = -1, /) -> bytes:
        try:
            return super().read(size)
        except OSError as error:
            self.failed = error
            raise

    def blame_machine(self) -> None:
        if self.failed is not None:
            raise_machine_fault(self.failed)


def is_zip(path: Path) -> bool:
    """``zipfile.is_zipfile`` that raises a fault of this machine instead of answering no."""
    with _Stream(path) as stream:
        found = zipfile.is_zipfile(stream)
        stream.blame_machine()
    return found


@contextmanager
def open_tar(path: Path) -> Iterator[tarfile.TarFile]:
    """A tar file of any compression. A fault of this machine is raised as itself, not as an unknown format."""
    with _Stream(path) as stream:
        try:
            with tarfile.open(path, mode="r:*", fileobj=stream) as archive:
                yield archive
        except ARCHIVE_ERRORS:
            stream.blame_machine()
            raise


__all__ = ["ARCHIVE_ERRORS", "blame_archive", "is_zip", "open_tar"]
