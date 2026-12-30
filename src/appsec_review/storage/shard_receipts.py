"""Receipts that let the later steps and jobs of one run accept a full check of a sealed index shard.

A step is a new process, so what a validation context verified is gone when the step ends. A receipt
says that some process of this run read a shard in full and what the check returned. It holds for the
file with exactly the recorded device, inode, size, mtime and ctime, while that file is read-only. This
is the evidence the validation snapshot accepts too: it does not prove that the bytes are unchanged, and
it says nothing about the reviewed target. Anything that doesn't match leads to a full check.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import stat
import time
from typing import Any, TypeVar

from .atomic import atomic_bytes, canonical_json
from .lock import FileLock, LockUnavailable
from .validation_snapshot import _HASH_RE, _SETTLED_NS

RECEIPT_SCHEMA = "appsec-review/shard-validation-receipt/1"
RECEIPT_DIRECTORY = "data/indexing/shard-validation"
DIGEST = "sha256"
PAYLOAD = "payload"
DIGEST_VALIDATOR = "sha256/1"
# Checking a smaller shard costs about as much as writing its receipt durably.
RECEIPT_MIN_BYTES = 4 * 1024 ** 2
_RECEIPT_MAX_BYTES = 256 * 1024 ** 2
# The kernel releases the lock of a process that died. These bound the wait for one that hangs, and are
# far above what a check needs.
_WAIT_BASE_SECONDS = 60
_WAIT_BYTES_PER_SECOND = 16 * 1024 ** 2
_POLL_SECONDS = 0.1

FileStamp = tuple[int, int, int, int, int]
T = TypeVar("T")
# Runs a command of this process only reads. Every thread must see it: shards are checked in a pool.
_READ_ONLY_RUNS: Counter[str] = Counter()


@contextmanager
def read_only_run(run_root: Path) -> Iterator[None]:
    """Write no receipt and no lock into this run; the receipts it already has still count."""
    root = os.path.realpath(run_root)
    _READ_ONLY_RUNS[root] += 1
    try:
        yield
    finally:
        _READ_ONLY_RUNS[root] -= 1


def may_have_receipt(path: Path, status: os.stat_result) -> bool:
    """Whether a change to this file's mode could cost the run a receipt."""
    return (path.suffix == ".sqlite" and stat.S_ISREG(status.st_mode) and not status.st_mode & 0o222
            and status.st_size >= RECEIPT_MIN_BYTES)


def _stamp(status: os.stat_result) -> FileStamp:
    return status.st_dev, status.st_ino, status.st_size, status.st_mtime_ns, status.st_ctime_ns


def _sealed_stamp(path: Path, read_at_ns: int) -> FileStamp | None:
    """The stamp of a read-only regular file that was last touched well before ``read_at_ns``."""
    status = path.lstat()
    if not stat.S_ISREG(status.st_mode) or status.st_mode & 0o222:
        return None
    if read_at_ns - max(status.st_mtime_ns, status.st_ctime_ns) <= _SETTLED_NS:
        return None
    return _stamp(status)


@dataclass(frozen=True)
class ShardCheck:
    """One kind of full check of one shard, with everything its outcome depends on."""

    run_root: Path
    path: Path
    kind: str
    # None when the version of the check can't be told; then the check always runs.
    validator: str | None
    expected_sha256: str | None
    parameters: Mapping[str, Any] = field(default_factory=dict)
    # A payload check does not read the digest itself: the stamp under which its caller verified it.
    digest_stamp: FileStamp | None = None
    # Earlier versions known to be the same check; their receipts count too, but new ones never name them.
    same_validators: tuple[str, ...] = ()

    def _receipt_path(self, stamp: FileStamp) -> Path | None:
        directory = os.path.join(os.path.realpath(self.run_root), RECEIPT_DIRECTORY, self.kind)
        if os.path.realpath(directory) != directory:
            return None
        name = f"{stamp[0]}-{stamp[1]}"
        if self.parameters:
            name += "-" + hashlib.sha256(canonical_json(self.parameters)).hexdigest()
        return Path(directory) / f"{name}.json"

    def _identity(self, stamp: FileStamp) -> dict[str, Any]:
        return {
            "schema": RECEIPT_SCHEMA, "run_id": Path(os.path.realpath(self.run_root)).name, "kind": self.kind,
            "validator": self.validator, "parameters": dict(self.parameters),
            "file": dict(zip(("device", "inode", "size_bytes", "mtime_ns", "ctime_ns"), stamp, strict=True)),
        }

    def find(self) -> tuple[str, Any] | None:
        """The digest and result of an earlier check that holds for the file as it is now."""
        try:
            stamp = _sealed_stamp(self.path, time.time_ns())
            path = None if stamp is None else self._receipt_path(stamp)
            if path is None:
                return None
            descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(descriptor, "rb") as stream:
                payload = stream.read(_RECEIPT_MAX_BYTES + 1)
            document = json.loads(payload) if len(payload) <= _RECEIPT_MAX_BYTES else None
            if not isinstance(document, dict):
                return None
            content = document.pop("content_sha256", None)
            if content != hashlib.sha256(canonical_json(document)).hexdigest():
                return None
        except (OSError, ValueError, RecursionError):
            return None
        sha256, expected, result = (document.pop(key, None) for key in ("sha256", "expected_sha256", "result"))
        if document.get("validator") in self.same_validators:
            document["validator"] = self.validator
        if document != self._identity(stamp) or not isinstance(sha256, str) or not _HASH_RE.fullmatch(sha256):
            return None
        if expected not in (None, sha256) or self.expected_sha256 not in (None, sha256):
            return None
        return sha256, result

    def record(self, stamp: FileStamp | None, sha256: str, result: Any) -> None:
        """Write the receipt of a check that passed, if the file still is the one that was read."""
        if stamp is None or (self.kind != DIGEST and stamp != self.digest_stamp):
            return
        try:
            path = self._receipt_path(stamp)
            if path is None or _sealed_stamp(self.path, time.time_ns()) != stamp:
                return
            document = {**self._identity(stamp), "sha256": sha256, "expected_sha256": self.expected_sha256,
                        "result": result}
            document["content_sha256"] = hashlib.sha256(canonical_json(document)).hexdigest()
            payload = canonical_json(document)
            if len(payload) <= _RECEIPT_MAX_BYTES:
                atomic_bytes(path, payload)
        except (OSError, ValueError):
            # The check itself passed; without a receipt the next process repeats it.
            return

    @contextmanager
    def turn(self, stamp: FileStamp) -> Iterator[None]:
        """Wait while another process does the same check, for a bounded time; then go ahead regardless."""
        from appsec_review.observability.spans import operation_phase
        path = self._receipt_path(stamp)
        lock = None if path is None else FileLock(path.with_name(path.name + ".lock"))
        deadline = time.monotonic() + _WAIT_BASE_SECONDS + stamp[2] // _WAIT_BYTES_PER_SECOND
        with operation_phase("index.lock_wait"):
            while lock is not None:
                try:
                    lock.__enter__()
                    break
                except LockUnavailable as exc:
                    if not isinstance(exc.__cause__, BlockingIOError) or time.monotonic() >= deadline:
                        lock = None
                    else:
                        time.sleep(_POLL_SECONDS)
                except OSError:
                    lock = None
        try:
            yield
        finally:
            if lock is not None:
                lock.__exit__(None, None, None)


def checked_once(check: ShardCheck, perform: Callable[[], T], *,
                 describe: Callable[[T], tuple[str, Any]], restore: Callable[[str, Any], T],
                 wait: bool = True) -> T:
    """Return what ``perform`` returns, or what it returned to another process of this run.

    ``describe`` turns an outcome into its digest and a JSON result, ``restore`` turns them back. Only an
    outcome with the expected digest gets a receipt; an exception leaves none. With ``wait=False`` it does
    not wait for another process that is doing the same check.
    """
    from appsec_review.observability.spans import count_work
    from appsec_review.runtime.scope import require_hashable_evidence

    def earlier() -> tuple[T] | None:
        found = check.find()
        if found is None:
            return None
        try:
            value = restore(*found)
        except (TypeError, ValueError):
            return None
        count_work("receipt_references")
        return (value,)

    require_hashable_evidence(check.path)
    stamp = None
    if check.path.suffix == ".sqlite" and check.validator is not None:
        stamp = _sealed_stamp(check.path, time.time_ns())
    if stamp is None or stamp[2] < RECEIPT_MIN_BYTES:
        return perform()
    if (known := earlier()) is not None:
        return known[0]
    if (check.kind != DIGEST and check.digest_stamp is None) or _READ_ONLY_RUNS[os.path.realpath(check.run_root)] > 0:
        return perform()
    with check.turn(stamp) if wait else nullcontext():
        if (known := earlier()) is not None:
            return known[0]
        stamp = _sealed_stamp(check.path, time.time_ns())
        value = perform()
        sha256, result = describe(value)
        if check.expected_sha256 in (None, sha256):
            check.record(stamp, sha256, result)
        return value
