"""Copies of an accepted build workspace that one step uses again instead of writing them for every finding.

A finding leases its copies from the step's ``WorkspaceCopies``. After its last check it may give them back; the
next finding of the same build then gets the same folders. The step never has more sets of copies than findings at
work, and deletes all of them at its end.

The build container mounts a copy WRITABLE at ``/workspace``, so whatever ran in it could have changed anything
there. A copy is therefore kept only when all of this was found after the container was gone:

* every accepted file has its accepted hash (the validation job has just compared both trees; for the PoC job,
  which has no such check of its own, it is done here);
* the files the finding changed were written again from the accepted source, and read back with the accepted hash;
* the tree is then exactly the one that was made: no name more or less, and the same type, inode, link count,
  owner, mode, extended attributes, size and modification time for each, empty folders included.

Anything else (a difference, an error, a time limit, a finding that ended early) deletes the copy. That is never an
error of the finding, whose own checks have already passed; the next one gets a fresh copy.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import threading
from typing import Any
import uuid

from appsec_review.container_runtime.identity import application_runtime_user, grant_runtime_user
from appsec_review.review.models import IntegrityError
from appsec_review.storage import DiskRoom, HostDisk, NoDiskRoom, file_sha256, remove_leftovers

from .buildctx import AcceptedTree, _accepted_bytes, _does_not_fit, _owned_path, _write, each_batch

#: How long a finding that waits for room sleeps before it looks again; a copy given back here wakes it at once.
WAIT_SECONDS = 1.0


class _Changed(Exception):
    """Why a copy is not used again."""


@dataclass(frozen=True, slots=True)
class _Kept:
    """Proven copies of ``tree`` in ``folder/0``, ``folder/1``, ... and the disk room they occupy."""

    folder: Path
    tree: AcceptedTree
    user: str
    source: str                       # what the accepted workspace looked like when the copies were made
    states: tuple[str, ...]           # what each copy looked like then
    room: DiskRoom

    def fits(self, lease: Lease) -> bool:
        return self.tree == lease.tree and self.user == lease.user and len(self.states) == len(lease.targets)


class WorkspaceCopies:
    """The copies of one step. Enter it around the step's workers: it ends when none of them holds a copy."""

    def __init__(self, *, metadata_root: Path, runs_root: Path, unit_root: Path, events: Any,
                 host: HostDisk | None = None) -> None:
        self._records, self._runs_root = Path(metadata_root) / "workspace-copies", Path(runs_root)
        self._folder, self._events, self._host = Path(unit_root) / "workspace-copies", events, host
        self._changed = threading.Condition()
        self._kept: list[_Kept] = []
        self._closed = False
        self._counts = {"written": 0, "reused": 0, "discarded": 0}

    @classmethod
    def of(cls, unit: Any) -> WorkspaceCopies:
        """The copies of a unit's step, with the drive below its disk where the configuration names one."""
        events, settings, host = unit.job.events, getattr(unit.job.config, "host_disk", None), None
        if settings is not None and settings.folder:
            host = HostDisk(Path(settings.folder), settings.keep_free_mb * 1024 * 1024,
                            unknown=lambda reason: events.write("HOST_DISK_ROOM_UNKNOWN", folder=settings.folder,
                                                                reason=reason))
        return cls(metadata_root=unit.job.metadata_root, runs_root=unit.job.run_root.parent,
                   unit_root=unit.unit_root, events=events, host=host)

    def __enter__(self) -> WorkspaceCopies:
        if removed := remove_leftovers(self._records, self._runs_root):
            self._events.write("WORKSPACE_COPY_LEFTOVERS_REMOVED", folders=removed)
        return self

    def __exit__(self, exc_type: object, *_exc: object) -> None:
        with self._changed:
            self._closed = True
        self._drop_kept()
        shutil.rmtree(self._folder, ignore_errors=True)
        if any(self._counts.values()):
            self._events.write("WORKSPACE_COPIES_REMOVED", **self._counts)
        if self._folder.exists() and exc_type is None:
            raise IntegrityError("the step's workspace copies could not be removed")

    def lease(self, claim_id: str, tree: AcceptedTree, scratch: Path, targets: Sequence[Path], *,
              user: str, extra: int = 0) -> Lease:
        """Room for a copy of ``tree`` in each of ``targets``, all in ``scratch``, and for ``extra`` copies the
        caller makes and deletes there itself. ``user`` is the one the build container falls back to.

        Entering it waits while the copies of others take the space; it is refused only when the disk could not
        take these copies with no other copy on it.
        """
        return Lease(self, claim_id, tree, scratch, targets, user, extra)

    def _take(self, lease: Lease) -> tuple[DiskRoom, _Kept | None]:
        tree, needed, told = lease.tree, lease.tree.total * (len(lease.targets) + lease.extra), False
        while True:
            with self._changed:
                same = [kept for kept in self._kept if kept.fits(lease)]
                # One that does not fit makes place for the new one: there are never more sets than findings at work.
                found = (same or self._kept or [None])[0]
                if found is not None:
                    self._kept.remove(found)
            try:
                if same and found is not None:
                    if found.room.hold(needed, (found.folder, lease.scratch)):
                        return found.room, found
                    self._drop(found)
                    continue
                if found is not None:
                    self._drop(found)
                room = DiskRoom(self._records, lease.scratch, needed, host=self._host, below=self._runs_root,
                                copies=(lease.folder, lease.scratch))
                waiting = room.reserve()
            except NoDiskRoom as exc:
                if same and found is not None and not self._keep(found):    # still good for a smaller lease
                    self._drop(found)
                raise _does_not_fit(tree.total, len(lease.targets) + lease.extra, exc.free) from exc
            except BaseException:
                if same and found is not None:
                    self._drop(found)
                raise
            if waiting is None:
                return room, None
            with self._changed:
                returned = any(kept.fits(lease) for kept in self._kept)
            # Nobody waits while holding room, not even that of unused copies: another job may wait for it too.
            if returned or self._drop_kept():
                continue
            if not told:
                self._events.write("WORKSPACE_COPY_WAITS_FOR_DISK", claim_id=lease.claim_id, **waiting)
            told = True
            with self._changed:
                self._changed.wait(WAIT_SECONDS)

    def _keep(self, kept: _Kept) -> bool:
        with self._changed:
            if not self._closed:
                self._kept.append(kept)
            self._changed.notify_all()
            return not self._closed

    def _drop_kept(self) -> bool:
        with self._changed:
            kept, self._kept = self._kept, []
        for item in kept:
            self._drop(item)
        return bool(kept)

    def _drop(self, kept: _Kept) -> None:
        shutil.rmtree(kept.folder, ignore_errors=True)
        kept.room.release()

    def _count(self, what: str) -> None:
        with self._changed:
            self._counts[what] += 1

    def _released(self) -> None:
        with self._changed:
            self._changed.notify_all()


class Lease:
    """The copies of one finding. Leaving it deletes them and gives their room back, unless they were given back."""

    def __init__(self, pool: WorkspaceCopies, claim_id: str, tree: AcceptedTree, scratch: Path,
                 targets: Sequence[Path], user: str, extra: int) -> None:
        self.claim_id, self.tree, self.scratch, self.targets = claim_id, tree, scratch, tuple(targets)
        self.user, self.extra = user, extra
        self.folder = pool._folder / uuid.uuid4().hex
        self._pool = pool
        self._room: DiskRoom | None = None
        self._kept: _Kept | None = None
        self._changes: dict[Path, dict[str, int]] = {}

    def __enter__(self) -> Lease:
        self._room, self._kept = self._pool._take(self)
        if self._kept is not None:
            self.folder = self._kept.folder
        return self

    def __exit__(self, *_exc: object) -> None:
        for path in (*self.targets, *(() if self._room is None else (self.folder,))):
            shutil.rmtree(path, ignore_errors=True)
        if not self.targets:
            shutil.rmtree(self.scratch, ignore_errors=True)
        if self._room is not None:
            self._room.release()
        self._pool._released()

    def fill(self, make: Callable[[], None], changes: Mapping[Path, Sequence[str]] | None = None) -> None:
        """Put the accepted files into the targets: kept copies if there are any, else those that ``make`` writes.

        ``changes`` names per target the accepted files the caller is going to change there.
        """
        assert self._room is not None
        # Taken before the files are read. A source that changes from now on looks different for the next finding,
        # which then reads it again and reports it like any other copy.
        source = _source_state(self.tree)
        reused = self._kept is not None and self._use_kept(source)
        if not reused:
            make()
            self._room.wrote(self.tree.total * len(self.targets))
            self._kept = None if source is None else self._remember(source)
        self._pool._count("reused" if reused else "written")
        try:
            self._changes = {target: {name: (target / name).lstat().st_mtime_ns for name in names}
                             for target, names in (changes or {}).items()}
        except OSError:
            self._kept = None                # a file the patch adds; the finding goes on with these copies

    def _use_kept(self, source: str | None) -> bool:
        kept, room = self._kept, self._room
        assert kept is not None and room is not None
        made = [kept.folder / str(index) for index in range(len(self.targets))]
        if (source == kept.source and not any(os.path.lexists(target) for target in self.targets)
                and all(_tree_state(path)[0] == state for path, state in zip(made, kept.states))):
            for path, target in zip(made, self.targets):
                target.parent.mkdir(parents=True, exist_ok=True)
                os.rename(path, target)
            return True
        # Counted as unwritten before they are deleted: their space must not look free to others in between.
        room.wrote(-self.tree.total * len(self.targets))
        shutil.rmtree(kept.folder)
        return False

    def _remember(self, source: str) -> _Kept | None:
        """What the fresh copies look like once the build container's user can write to them."""
        assert self._room is not None
        states = []
        try:
            for target in self.targets:
                # Every execution does the same again and finds nothing left to change.
                grant_runtime_user(target, application_runtime_user(self.user), recursive=True, writable_files=True)
                state, sizes = _tree_state(target)
                if sizes != self.tree.sizes:
                    return None
                states.append(state)
        except (OSError, ValueError):
            return None                      # used now, but not a second time
        return _Kept(self.folder, self.tree, self.user, source, tuple(states), self._room)

    def give_back(self, *, made: str = "", compared: bool = False) -> None:
        """Offer the copies to the next finding. Call it only after the last check of a finding that ended normally.

        ``made`` is the folder the caller added to each copy. ``compared`` says that every accepted file, apart
        from the changed ones, was compared with its accepted hash after the last container was gone.
        """
        kept, room = self._kept, self._room
        if kept is None or room is None:
            return self._discarded("the state of the fresh copy could not be recorded")
        try:
            for target, state in zip(self.targets, kept.states):
                self._restore(target, made, compared, state)
            self.folder.mkdir(parents=True, exist_ok=True)
            for index, target in enumerate(self.targets):
                os.rename(target, self.folder / str(index))
            room.hold(self.tree.total * len(self.targets), (self.folder,))
        except (_Changed, IntegrityError) as exc:
            # An accepted file that changed in the meantime ends the job when the next copy reads it, as always.
            return self._discarded(str(exc))
        except (OSError, ValueError) as exc:
            return self._discarded(f"the copy could not be checked: {type(exc).__name__}")
        if self._pool._keep(kept):
            self._room = None                # it is the room of the kept copies now

    def _discarded(self, reason: str) -> None:
        self._pool._count("discarded")
        self._pool._events.write("WORKSPACE_COPY_DISCARDED", claim_id=self.claim_id, reason=reason)

    def _restore(self, target: Path, made: str, compared: bool, state: str) -> None:
        if made:
            shutil.rmtree(target / made)
        changes = self._changes.get(target, {})
        for name, written_at in changes.items():
            path = _owned_path(target, name, "workspace copy")
            _write(str(path), _accepted_bytes(self.tree, name))
            os.utime(path, ns=(written_at, written_at))
        for name in _wrong_files(self.tree, target, changes if compared else self.tree.sizes):
            raise _Changed(f"a file differs from the accepted one: {name}")
        now, sizes = _tree_state(target)
        if now != state:
            other = sorted(sizes.items() ^ self.tree.sizes.items())
            raise _Changed(f"the copy has other files than the accepted build: {other[0][0]}" if other else
                           "a folder, link or attribute of the copy changed")


def _wrong_files(tree: AcceptedTree, root: Path, names: Mapping[str, int]) -> Iterator[str]:
    def wrong(batch: Sequence[str]) -> list[str]:
        return [name for name in batch if file_sha256(root / name) != tree.manifest[name]]

    for names_of_batch in each_batch({name: tree.sizes[name] for name in names}, wrong):
        yield from names_of_batch


def _source_state(tree: AcceptedTree) -> str | None:
    """One hash over what the kernel records about each accepted file and its folders; ``None`` if one is missing.

    The change time cannot be set back by a program, so a file written since then gives another hash.
    """
    digest = hashlib.sha256(os.path.realpath(tree.workspace).encode("utf-8", "surrogateescape"))
    folders = {parent for name in tree.sizes for parent in PurePosixPath(name).parents}
    try:
        for name in (*sorted(folders), *tree.sizes):
            row = os.lstat(tree.workspace / name)
            # A folder's own times and size say only that some name was added to it, accepted or not.
            facts = (row.st_mode, row.st_dev, row.st_ino) if stat.S_ISDIR(row.st_mode) else (
                row.st_mode, row.st_dev, row.st_ino, row.st_size, row.st_mtime_ns, row.st_ctime_ns)
            digest.update(repr((str(name), facts)).encode("utf-8", "surrogateescape"))
    except OSError:
        return None
    return digest.hexdigest()


def _tree_state(root: Path) -> tuple[str, dict[str, int]]:
    """One hash over all names below ``root`` and what a program there can notice about them, and the file sizes.

    Left out are the access and change times, which our own reading and permission calls change, and a folder's
    own size and times.
    """
    digest, sizes = hashlib.sha256(), {}

    def note(path: str, name: str, row: os.stat_result) -> None:
        facts: tuple[Any, ...] = (row.st_mode, row.st_uid, row.st_gid, row.st_ino)
        if not stat.S_ISDIR(row.st_mode):
            facts = (*facts, row.st_nlink, row.st_size, row.st_mtime_ns)
            sizes[name] = row.st_size
        digest.update(repr((name, facts, _attributes(path))).encode("utf-8", "surrogateescape"))

    def walk(folder: str, prefix: str) -> None:
        with os.scandir(folder) as entries:
            rows = sorted(entries, key=lambda entry: entry.name)
        for entry in rows:
            row = entry.stat(follow_symlinks=False)
            note(entry.path, prefix + entry.name, row)
            if stat.S_ISDIR(row.st_mode):
                walk(entry.path, f"{prefix}{entry.name}/")

    note(str(root), "", os.lstat(root))
    walk(str(root), "")
    return digest.hexdigest(), sizes


def _attributes(path: str) -> list[tuple[str, bytes]]:
    if not hasattr(os, "listxattr"):
        return []
    return [(name, os.getxattr(path, name, follow_symlinks=False))
            for name in sorted(os.listxattr(path, follow_symlinks=False))]
