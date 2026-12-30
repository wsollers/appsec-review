"""Free disk space shared by large temporary copies that are made at the same time.

Each copier reserves what its copies need before it writes, and holds the reservation until its copies are
gone. A reservation is a pair of files in one folder per disk: a lock that its holder keeps, and the number of
bytes with the folders the copies are in. The kernel drops the lock when the holder's process ends, so a killed
job reserves nothing, and ``remove_leftovers`` finds the copies it left behind.
"""
from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
import json
import math
from pathlib import Path, PurePosixPath
import shutil
from typing import Any
import uuid

from .atomic import atomic_json
from .host_disk import HostDisk
from .lock import FileLock, LockUnavailable, bounded_file_lock

GATE = "reserve.gate"


class NoDiskRoom(ValueError):
    """The disk could not take the copies even if no other copy were on it."""

    def __init__(self, needed: int, free: int) -> None:
        super().__init__(f"not enough free disk space: {needed} bytes are needed, {free} bytes are free")
        self.needed, self.free = needed, free


class DiskRoom:
    """Room for ``needed`` bytes on the disk of ``destination``.

    ``folder`` is shared by every process that copies to this disk. ``copies`` are the folders the bytes go to,
    all below ``below``. ``host`` is the drive that holds the disk itself, where there is one: it can make a
    caller wait for the copies of others, but it never refuses, and it never stops a caller that is alone.
    """

    def __init__(self, folder: Path, destination: Path, needed: int, *, host: HostDisk | None = None,
                 below: Path | None = None, copies: Sequence[Path] = ()) -> None:
        self._disk = next(path for path in (destination, *destination.parents) if path.exists())
        self._folder = Path(folder) / str(self._disk.stat().st_dev)
        self._name = uuid.uuid4().hex
        self._lock = FileLock(self._folder / f"{self._name}.lock")
        self._host, self._below = host, below
        self._needed, self._written = needed, 0
        self._copies = self._relative(copies)

    def reserve(self) -> dict[str, int | None] | None:
        """Reserve the room, or say what it has to wait for.

        A caller that waits must hold no other room: two callers that each hold some and wait for more would
        wait for each other.
        """
        with self._gate():
            waiting = self._shortage(self._needed)
            if waiting is None:
                self._lock.__enter__()
                try:
                    self._record()
                except BaseException:
                    self.release()
                    raise
            return waiting

    def hold(self, needed: int, copies: Sequence[Path]) -> bool:
        """Change the held room to ``needed`` bytes in ``copies``; ``False``, and no change, if that has to wait."""
        with self._gate():
            if needed > self._needed and self._shortage(needed) is not None:
                return False
            before = self._needed, self._copies
            self._needed, self._copies = needed, self._relative(copies)
            try:
                self._record()
            except BaseException:
                self._needed, self._copies = before
                raise
            return True

    def wrote(self, count: int) -> None:
        """``count`` more of the reserved bytes are on the disk now, so its free space no longer includes them.

        Negative before written bytes are deleted to be written again.
        """
        self._written += count
        self._record()

    def release(self) -> None:
        """Give the room back. The record of a copy that could not be deleted stays for ``remove_leftovers``."""
        self._lock.__exit__(None, None, None)
        self._forget(self._folder, self._name, self._copies)

    def _gate(self) -> Any:
        return bounded_file_lock(self._folder / GATE, math.inf)

    def _relative(self, copies: Sequence[Path]) -> tuple[str, ...]:
        # The job container and the host see the same folder under different names.
        return tuple(path.relative_to(self._below).as_posix() for path in copies) if self._below is not None else ()

    def _shortage(self, needed: int) -> dict[str, int | None] | None:
        """``None`` if what is still to be written of ``needed`` bytes fits now, else what there is to wait for."""
        # Read before the free space: room that is released in between is then counted once too often as taken,
        # never as free.
        others = list(self._others())
        free = shutil.disk_usage(self._disk).free
        to_write = sum(row["needed"] - row["written"] for row in others)
        held = sum(row["needed"] for row in others)
        more = needed - self._written
        # Asked only when others hold copies: alone, a caller goes on whatever the drive says.
        host_room = self._host.room() if self._host is not None and others and more > 0 else None
        # On the drive a written copy counts in full until it is gone. Linux flushes it later, and only then does
        # the disk image grow, so the drive's free space does not say whether the copy is already in it.
        host_fits = self._host is None or not others or more <= 0 or (
            host_room is not None and more <= host_room - held)
        if more <= free - to_write and host_fits:
            return None
        if more > free + held:
            raise NoDiskRoom(needed, free + self._written)
        waiting = {"needed_bytes": needed, "free_bytes": free, "copies_under_way": len(others),
                   "bytes_still_to_write": to_write}
        return waiting if self._host is None else {**waiting, "host_room_bytes": host_room, "bytes_held": held}

    def _others(self) -> Iterator[Mapping[str, Any]]:
        for name, row, live in _records(self._folder):
            if name == self._name:
                continue
            if live:
                yield row
            else:
                self._forget(self._folder, name, row.get("copies", ()))

    def _record(self) -> None:
        atomic_json(self._folder / f"{self._name}.json",
                    {"needed": self._needed, "written": self._written, "copies": list(self._copies)})

    def _forget(self, folder: Path, name: str, copies: Sequence[str]) -> None:
        if not copies or (self._below is not None and not any((self._below / copy).exists() for copy in copies)):
            _remove(folder, name)


def remove_leftovers(folder: Path, below: Path) -> int:
    """Delete the copies whose holder ended without deleting them (a killed job); returns how many folders it were.

    Call it before the first copy of a job. A record that names anything but a plain folder inside a run below
    ``below``, or a folder a living holder uses, deletes nothing and stays.
    """
    removed = 0
    # One folder per device number; a restarted machine can give the same disk another number.
    for disk in sorted(path for path in Path(folder).glob("*") if path.is_dir()):
        with bounded_file_lock(disk / GATE, math.inf):
            records = list(_records(disk))
            used = {copy for _name, row, live in records if live for copy in row.get("copies", ())}
            for name, row, live in records:
                if live:
                    continue
                gone = True
                for copy in row.get("copies", ()):
                    path = _leftover(below, copy)
                    if path is None or any(_overlap(copy, other) for other in used):
                        gone = False
                    elif path.exists():
                        shutil.rmtree(path, ignore_errors=True)
                        gone = gone and not path.exists()
                        removed += not path.exists()
                if gone:
                    _remove(disk, name)
    return removed


def _records(folder: Path) -> Iterator[tuple[str, Mapping[str, Any], bool]]:
    """Name, content and "its holder lives" of every record; the caller holds the gate of ``folder``."""
    for path in sorted(folder.glob("*.lock")):
        try:
            with FileLock(path):
                live = False
        except LockUnavailable:
            live = True
        try:
            row = json.loads((folder / f"{path.stem}.json").read_bytes())
        except FileNotFoundError:
            if live:
                continue
            row = {}
        except ValueError:
            if live:
                raise
            row = {}        # cut off by the end of the machine
        yield path.stem, row, live


def _remove(folder: Path, name: str) -> None:
    for suffix in ("json", "lock"):
        (folder / f"{name}.{suffix}").unlink(missing_ok=True)


def _leftover(below: Path, copy: str) -> Path | None:
    parts = PurePosixPath(copy).parts
    # A single part would be a whole run.
    if len(parts) < 2 or parts[0] == "/" or ".." in parts:
        return None
    path = Path(below)
    for part in parts:
        path = path / part
        if path.is_symlink():
            return None
    return path


def _overlap(one: str, other: str) -> bool:
    first, second = PurePosixPath(one), PurePosixPath(other)
    return first == second or first in second.parents or second in first.parents
