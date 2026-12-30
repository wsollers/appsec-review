"""What a damaged, encrypted or unsupported archive raises while it is read. Targets supply such archives."""
from __future__ import annotations

import lzma
import struct
import tarfile
import zipfile
import zlib

from appsec_review.inference.errors import shows_machine_fault


#: ``RuntimeError`` covers encrypted members and, as ``NotImplementedError``, unsupported versions and methods.
ARCHIVE_ERRORS = (OSError, EOFError, ValueError, RuntimeError, struct.error, zlib.error, lzma.LZMAError,
                  tarfile.TarError, zipfile.BadZipFile)


def blame_archive(error: BaseException) -> None:
    """Return if the archive itself caused ``error``; raise it again if this machine ran out of something."""
    if shows_machine_fault(error):
        raise error


__all__ = ["ARCHIVE_ERRORS", "blame_archive"]
