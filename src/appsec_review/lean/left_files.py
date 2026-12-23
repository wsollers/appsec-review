"""Read files that a container left in the folder it was given.

What ran in the container decides what is found there: a link to another file on the host, a pipe
that never ends, or a file that is far too large. Only a regular file within the limit is read.
Everything else raises ``UnusableFile``.

The folder itself has to be the one that was mounted. A container cannot replace that, but it can
replace any folder inside it.
"""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Iterator
from pathlib import Path

READ_LIMIT_BYTES = 512 << 20
DIGEST_LIMIT_BYTES = 4 << 30
_CHUNK_BYTES = 1 << 20


class UnusableFile(RuntimeError):
    """The file is missing, is not a regular file, or is too large."""


def is_regular(path: Path) -> bool:
    """Whether the path itself is a regular file. A link to one is not."""
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except FileNotFoundError:
        return False


def _chunks(path: Path, limit: int) -> Iterator[bytes]:
    try:
        # Without O_NONBLOCK, opening a pipe waits for a writer.
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        what = "is not a regular file" if path.is_symlink() else f"cannot be read: {error.strerror}"
        raise UnusableFile(f"{path.name} {what}") from error
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise UnusableFile(f"{path.name} is not a regular file")
        size = 0
        while data := os.read(descriptor, _CHUNK_BYTES):
            size += len(data)
            if size > limit:
                raise UnusableFile(f"{path.name} is larger than {limit} bytes")
            yield data
    finally:
        os.close(descriptor)


def read_left_file(path: Path, limit: int = READ_LIMIT_BYTES) -> bytes:
    return b"".join(_chunks(path, limit))


def left_file_sha256(path: Path, limit: int = DIGEST_LIMIT_BYTES) -> str:
    digest = hashlib.sha256()
    for data in _chunks(path, limit):
        digest.update(data)
    return digest.hexdigest()
