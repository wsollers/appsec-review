"""Explicit, bounded-lifetime verification state, never proof of immutable custody."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from functools import wraps
import os
from pathlib import Path
from threading import RLock
from typing import Any, Callable, Iterator, ParamSpec, TypeVar

from appsec_review.fault_context import activity

from .atomic import file_sha256
from .shard_receipts import DIGEST, DIGEST_VALIDATOR, ShardCheck, checked_once
from .validation_snapshot import (
    ValidationSnapshot,
    resolve_run_validation_snapshot_copy,
)

AliasKey = tuple[int, int, int, int, int]


def _alias_key(path: Path) -> AliasKey:
    status = path.stat()
    return status.st_dev, status.st_ino, status.st_size, status.st_mtime_ns, status.st_ctime_ns


@dataclass
class ValidationContext:
    run_root: Path
    target_snapshot: str = "unknown"
    policy_identity: str = "strict-legacy"
    hashes: dict[tuple[Path, str], str] = field(default_factory=dict)
    # Hard-link alias digests: one inode published under several run paths is hashed once per
    # validation context. Never shared across contexts or attempts.
    aliases: dict[AliasKey, str] = field(default_factory=dict)
    records: dict[tuple[str, str, str], Any] = field(default_factory=dict)
    admitted: dict[tuple[str, str], int] = field(default_factory=dict)
    admitted_receipts: dict[str, Any] = field(default_factory=dict)
    admitted_manifests: dict[str, Any] = field(default_factory=dict)
    snapshot: ValidationSnapshot | None = None
    lock: Any = field(default_factory=RLock)
    _run_root_real: str = field(init=False, repr=False, compare=False)
    _run_root_prefix: str = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        self._run_root_real = os.path.realpath(self.run_root)
        self._run_root_prefix = os.path.join(self._run_root_real, "")

    def copy(self) -> "ValidationContext":
        """Return a thread/process-private copy with its own ``dict`` views and unshared lock."""
        return ValidationContext(
            run_root=self.run_root,
            target_snapshot=self.target_snapshot,
            policy_identity=self.policy_identity,
            hashes=dict(self.hashes),
            aliases=dict(self.aliases),
            records=dict(self.records),
            admitted=dict(self.admitted),
            admitted_receipts=dict(self.admitted_receipts),
            admitted_manifests=dict(self.admitted_manifests),
            snapshot=self.snapshot.copy() if self.snapshot is not None else None,
        )

    def adopt(self, worker: "ValidationContext") -> None:
        """Take over what a worker thread verified in its private copy of this context."""
        if worker is self:
            return
        with self.lock:
            self.hashes.update(worker.hashes)
            self.aliases.update(worker.aliases)
            self.records.update(worker.records)

    def _resolved(self, path: Path) -> Path:
        real = os.path.realpath(path)
        if real == self._run_root_real or not real.startswith(self._run_root_prefix):
            raise ValueError("validation object escapes its run")
        return Path(real)

    def remember(self, path: Path, digest: str) -> None:
        """Record bytes this context wrote and hashed itself, keyed by inode alias."""
        self._resolved(path)
        with self.lock:
            self.aliases[_alias_key(path)] = digest

    def verified_stamp(self, path: Path, digest: str) -> AliasKey | None:
        """The identity of ``path`` when this context has read its bytes and found ``digest``."""
        stamp = _alias_key(path)
        with self.lock:
            return stamp if self.aliases.get(stamp) == digest else None

    def accept_stamp(self, path: Path, digest: str, stamp: AliasKey) -> bool:
        """Take over a digest an earlier step of the same attempt verified, if the file is still that one.

        Any write changes the inode's ctime, so a file that differs in any part is read again.
        """
        self._resolved(path)
        if _alias_key(path) != stamp:
            return False
        with self.lock:
            self.aliases[stamp] = digest
        return True

    def _observe_resolved(self, path: Path, expected: str | None = None) -> str:
        from appsec_review.observability.inventory import phase, validation_lock
        with validation_lock(self.lock):
            with phase("file_checks"), activity("file.metadata", path=path):
                before = _alias_key(path)
            cached = self.aliases.get(before)
            if cached is not None:
                return cached
            with phase("digest"):
                # Another process of this run may have hashed a large sealed shard already.
                actual = checked_once(
                    ShardCheck(Path(self._run_root_real), path, DIGEST, DIGEST_VALIDATOR, expected),
                    lambda: file_sha256(path),
                    describe=lambda digest: (digest, None), restore=lambda digest, _result: digest)
            with phase("file_checks"), activity("file.metadata", path=path):
                if _alias_key(path) == before:
                    self.aliases[before] = actual
            return actual

    def observe(self, path: Path) -> str:
        """Return the digest of ``path``, using the immutable snapshot copy when available."""
        if self.snapshot is not None:
            verified = self.snapshot.verify_run_file(path)
            if verified is not None:
                return verified[1].sha256
        self._resolved(path)
        return self._observe_resolved(path)

    def digest(self, path: Path, expected: str) -> str:
        from appsec_review.observability.inventory import phase, validation_lock
        if self.snapshot is not None:
            with phase("file_checks"), activity("file.metadata", path=path):
                try:
                    verified = self.snapshot.verify_run_file(path, expected_sha256=expected)
                except (FileNotFoundError, ValueError) as exc:
                    raise ValueError("target evidence integrity mismatch") from exc
                if verified is not None:
                    return expected
        with phase("file_checks"), activity("file.metadata", path=path):
            resolved = self._resolved(path)
        key = (resolved, expected)
        with validation_lock(self.lock):
            if self.admitted:
                admitted = self.admitted.get((resolved.relative_to(self.run_root).as_posix(), expected))
                with phase("file_checks"), activity("file.metadata", path=path):
                    if admitted is not None and path.stat().st_size == admitted:
                        return expected
            if key not in self.hashes:
                actual = self._observe_resolved(path, expected)
                if actual != expected:
                    raise ValueError("target evidence integrity mismatch")
                self.hashes[key] = actual
            return self.hashes[key]


_ACTIVE: ContextVar[ValidationContext | None] = ContextVar("validation_operation", default=None)


def current_validation(root: Path) -> ValidationContext | None:
    current = _ACTIVE.get()
    if current is None:
        return None
    if current.run_root == root:
        return current
    return current if current.run_root == root.resolve() else None


def bind_validation_copy(context: ValidationContext) -> Token[ValidationContext | None]:
    """Install a thread-private copy of ``context`` in the current ``ContextVar`` scope."""
    return _ACTIVE.set(context.copy())


def reset_validation(token: Token[ValidationContext | None]) -> None:
    _ACTIVE.reset(token)


@contextmanager
def validation_scope(root: Path, *, target_snapshot: str | None = None,
                     policy_identity: str | None = None,
                     snapshot: ValidationSnapshot | None = None,
                     use_run_snapshot: bool = True) -> Iterator[ValidationContext]:
    existing = current_validation(root)
    if existing is not None:
        if ((target_snapshot is not None and target_snapshot != existing.target_snapshot)
                or (policy_identity is not None and policy_identity != existing.policy_identity)):
            raise ValueError("nested validation target or policy identity changed")
        if existing.snapshot is None and snapshot is not None:
            existing.snapshot = snapshot.copy()
        yield existing
        return
    resolved_root = root.resolve()
    snap_copy = snapshot.copy() if snapshot is not None else None
    if snap_copy is None and use_run_snapshot:
        resolved_snap = resolve_run_validation_snapshot_copy(resolved_root)
        if resolved_snap is not None:
            snap_copy = resolved_snap[0]
    context = ValidationContext(
        resolved_root,
        target_snapshot or "unknown",
        policy_identity or "strict-legacy",
        snapshot=snap_copy,
    )
    token = _ACTIVE.set(context)
    try:
        yield context
    finally:
        _ACTIVE.reset(token)


@contextmanager
def isolated_validation_scope(root: Path, *, target_snapshot: str | None = None,
                              policy_identity: str | None = None,
                              snapshot: ValidationSnapshot | None = None) -> Iterator[ValidationContext]:
    """Verify an admitted optional-prior publication in its own snapshot scope without widening the caller."""
    resolved_root = root.resolve()
    snap_copy = snapshot.copy() if snapshot is not None else None
    context = ValidationContext(
        resolved_root,
        target_snapshot or "unknown",
        policy_identity or "strict-legacy",
        snapshot=snap_copy,
    )
    token = _ACTIVE.set(context)
    try:
        yield context
    finally:
        _ACTIVE.reset(token)


def verified_digest(root: Path, path: Path, expected: str) -> str:
    context = current_validation(root)
    if context is None:
        with validation_scope(root) as context:
            return context.digest(path, expected)
    return context.digest(path, expected)


def remember_digest(root: Path, path: Path, digest: str) -> None:
    """Let the active context reuse a digest the caller computed from bytes it just wrote."""
    context = current_validation(root)
    if context is not None:
        context.remember(path, digest)


def observed_digest(root: Path, path: Path) -> str:
    context = current_validation(root)
    return file_sha256(path) if context is None else context.observe(path)


P = ParamSpec("P")
T = TypeVar("T")


def validation_operation(function: Callable[P, T]) -> Callable[P, T]:
    @wraps(function)
    def wrapped(*args: P.args, **kwargs: P.kwargs) -> T:
        root = args[0] if args else kwargs.get("run_root", kwargs.get("root"))
        if not isinstance(root, Path):
            raise TypeError("validation operation requires an explicit run root")
        with validation_scope(root):
            return function(*args, **kwargs)
    return wrapped
