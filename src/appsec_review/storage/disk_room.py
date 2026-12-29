"""Free disk space shared by large temporary copies that are made at the same time.

Each copier reserves what its copies need before it writes, and holds the reservation until its copies are
gone. A reservation is a pair of files in one folder per disk: a lock that its holder keeps, and the number of
bytes. The kernel drops the lock when the holder's process ends, so a killed job reserves nothing.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
import json
import math
from pathlib import Path
import shutil
import time
import uuid

from .atomic import atomic_json
from .lock import FileLock, LockUnavailable, bounded_file_lock

WAIT_SECONDS = 1.0


class NoDiskRoom(ValueError):
    """The disk could not take the copies even if no other copy were on it."""

    def __init__(self, needed: int, free: int) -> None:
        super().__init__(f"not enough free disk space: {needed} bytes are needed, {free} bytes are free")
        self.needed, self.free = needed, free


class DiskRoom:
    """Room for ``needed`` bytes on the disk of ``destination``, waited for while other copies hold it.

    ``folder`` is shared by every process that copies to this disk. ``waits`` is called once when the room has
    to be waited for. Enter it only when this caller holds no other room: two callers that each hold some and
    ask for more would wait for each other.
    """

    def __init__(self, folder: Path, destination: Path, needed: int, *,
                 waits: Callable[[Mapping[str, int]], None] | None = None) -> None:
        self._disk = next(path for path in (destination, *destination.parents) if path.exists())
        self._folder = Path(folder) / str(self._disk.stat().st_dev)
        self._name = uuid.uuid4().hex
        self._lock = FileLock(self._folder / f"{self._name}.lock")
        self._waits = waits
        self._needed, self._written = needed, 0

    def __enter__(self) -> DiskRoom:
        told = False
        while (waiting := self._reserve()) is not None:
            if self._waits is not None and not told:
                self._waits(waiting)
            told = True
            time.sleep(WAIT_SECONDS)
        return self

    def __exit__(self, *_exc: object) -> None:
        self._lock.__exit__(None, None, None)
        self._remove(self._name)

    def wrote(self, count: int) -> None:
        """``count`` more of the reserved bytes are on the disk now, so its free space no longer includes them."""
        self._written += count
        self._record()

    def _reserve(self) -> dict[str, int] | None:
        """Reserve the room, or say what it waits for."""
        with bounded_file_lock(self._folder / "reserve.gate", math.inf):
            # Read before the free space: room that is released in between is then counted once too often as
            # taken, never as free.
            others = list(self._others())
            free = shutil.disk_usage(self._disk).free
            to_write = sum(needed - written for needed, written in others)
            if self._needed <= free - to_write:
                self._lock.__enter__()
                try:
                    self._record()
                except BaseException:
                    self.__exit__()
                    raise
                return None
            if self._needed > free + sum(needed for needed, _written in others):
                raise NoDiskRoom(self._needed, free)
            return {"needed_bytes": self._needed, "free_bytes": free, "copies_under_way": len(others),
                    "bytes_still_to_write": to_write}

    def _others(self) -> Iterator[tuple[int, int]]:
        for path in sorted(self._folder.glob("*.lock")):
            try:
                with FileLock(path):
                    pass
            except LockUnavailable:
                try:
                    row = json.loads((self._folder / f"{path.stem}.json").read_bytes())
                except FileNotFoundError:
                    continue
                yield row["needed"], row["written"]
            else:
                self._remove(path.stem)

    def _record(self) -> None:
        atomic_json(self._folder / f"{self._name}.json", {"needed": self._needed, "written": self._written})

    def _remove(self, name: str) -> None:
        for suffix in ("json", "lock"):
            (self._folder / f"{name}.{suffix}").unlink(missing_ok=True)
