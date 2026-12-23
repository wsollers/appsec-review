"""Write the host's output files into a folder that a container can also write to.

A container may leave a link, a folder or a special file at a name the host is about to write, and
it may still be running at that moment. Only ``root``, the mount point itself, is taken as given.
Each folder below it is opened without following links, and each file is written under a new name
and then renamed to its final one, so nothing already at that name is opened or written through.

A container that is still running can replace the file again afterwards. Hash the bytes that were
captured (:func:`output_sha256`), never the file, so a reader can tell.
"""
from __future__ import annotations

from collections.abc import Sequence
from contextlib import suppress
import errno
import hashlib
import os
from pathlib import Path, PurePosixPath
from typing import Any
from uuid import uuid4

from appsec_review.fault_context import activity
from appsec_review.storage.atomic import canonical_json, timed_fsync

_ATTEMPTS = 16
_FOLDER_DESCRIPTORS = {os.open, os.mkdir, os.rename, os.unlink} <= os.supports_dir_fd


def output_sha256(data: bytes) -> str:
    """Hash captured bytes, counted as the same work as hashing the file they are written to."""
    from appsec_review.observability.spans import count_work
    count_work("target_hash_bytes", len(data))
    count_work("target_hash_objects")
    return hashlib.sha256(data).hexdigest()


def write_output(root: Path, relative: str, data: bytes, *, folder_mode: int = 0o777) -> None:
    """Write ``data`` to ``root/relative``. ``folder_mode`` applies to the last folder created."""
    _write(root, relative, data, file_mode=0o666, folder_mode=folder_mode, durable=False)


def write_output_json(root: Path, relative: str, value: Any, *, folder_mode: int = 0o777) -> None:
    """Write a canonical JSON receipt with the mode and durability of ``storage.atomic_json``."""
    _write(root, relative, canonical_json(value), file_mode=0o600, folder_mode=folder_mode, durable=True)


def _write(root: Path, relative: str, data: bytes, *, file_mode: int, folder_mode: int,
           durable: bool) -> None:
    path = PurePosixPath(relative)
    if path.is_absolute() or not path.parts or ".." in path.parts:
        raise ValueError(f"output path must stay below its root: {relative}")
    *folders, name = path.parts
    modes = [0o777] * (len(folders) - 1) + [folder_mode] * bool(folders)
    write = _write_by_descriptor if _FOLDER_DESCRIPTORS else _write_by_path
    with activity("file.write_output", path=Path(root) / relative):
        write(Path(root), list(zip(folders, modes)), name, data, file_mode, durable)


def _write_by_descriptor(root: Path, folders: Sequence[tuple[str, int]], name: str, data: bytes,
                         file_mode: int, durable: bool) -> None:
    folder = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part, mode in folders:
            child = _open_folder(folder, part, mode)
            os.close(folder)
            folder = child
        temporary = f".tmp-{uuid4().hex}"
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                             file_mode, dir_fd=folder)
        try:
            _fill(descriptor, data, durable)
            _rename_over(folder, temporary, name)
        except BaseException:
            with suppress(OSError):
                os.unlink(temporary, dir_fd=folder)
            raise
    finally:
        os.close(folder)


def _open_folder(parent: int, name: str, mode: int) -> int:
    """Open the real folder ``name``, creating it, or replacing whatever else has that name."""
    for _ in range(_ATTEMPTS):
        try:
            return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        except FileNotFoundError:
            with suppress(FileExistsError):
                os.mkdir(name, mode, dir_fd=parent)
        except OSError as exc:
            if exc.errno not in (errno.ELOOP, errno.ENOTDIR):
                raise
            with suppress(FileNotFoundError, IsADirectoryError):
                os.unlink(name, dir_fd=parent)
    raise OSError(errno.EAGAIN, "output folder keeps changing", name)


def _rename_over(folder: int, temporary: str, name: str) -> None:
    for _ in range(_ATTEMPTS):
        try:
            os.rename(temporary, name, src_dir_fd=folder, dst_dir_fd=folder)
            return
        except IsADirectoryError:
            with suppress(FileNotFoundError):
                os.rename(name, _aside(name), src_dir_fd=folder, dst_dir_fd=folder)
    raise OSError(errno.EAGAIN, "output file keeps changing", name)


def _write_by_path(root: Path, folders: Sequence[tuple[str, int]], name: str, data: bytes,
                   file_mode: int, durable: bool) -> None:
    """The same steps for a platform that cannot open files relative to a folder (Windows)."""
    folder = root
    for part, mode in folders:
        folder = folder / part
        if _is_link(folder) or (folder.exists() and not folder.is_dir()):
            folder.unlink()
        folder.mkdir(mode, exist_ok=True)
    path = folder / name
    if path.is_dir() and not _is_link(path):
        path.rename(folder / _aside(name))
    temporary = folder / f".tmp-{uuid4().hex}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    descriptor = os.open(temporary, flags, file_mode)
    try:
        _fill(descriptor, data, durable)
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def _is_link(path: Path) -> bool:
    return path.is_symlink() or getattr(os.path, "isjunction", lambda _path: False)(path)


def _fill(descriptor: int, data: bytes, durable: bool) -> None:
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)
        if durable:
            stream.flush()
            timed_fsync(stream.fileno())


def _aside(name: str) -> str:
    return f"{name}.replaced-{uuid4().hex}"
