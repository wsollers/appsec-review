"""Run-local immutable file primitives and active execution scope."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar, copy_context
from dataclasses import dataclass
import errno
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import tempfile
import threading
from typing import Any, Mapping, TYPE_CHECKING
import weakref

from appsec_review.fault_context import activity, fault_context_fields, fault_scope
from appsec_review.start_refusal import SteadyThreadPoolExecutor, start_thread

from .atomic import canonical_json, file_sha256, timed_fsync
from .validation import (
    observed_digest,
    remember_digest,
    validation_scope,
    verified_digest,
)
from .whole_file import read_file_bytes

if TYPE_CHECKING:
    from appsec_review.runtime.job import JobContext

OBJECTS = "data/shared/objects"
REQUESTS = "data/shared/requests"
NAMED = "data/shared/named"
RECEIPT_SCHEMA = "appsec-review/shared-receipt/1"
REQUEST_SCHEMA = "appsec-review/shared-request/1"
NAMED_LAYOUTS = {
    "index-shard": ("jobs/", "data/indices/"),
    "owasp-shard": ("jobs/", "data/indexes/owasp/"),
    "guidance": ("data/guidance/", "jobs/"),
    "review-package": ("jobs/", "data/review-packages/"),
    "review-cell": ("jobs/", "data/jobs/job_inference_security_review/cells/"),
    "cell-check": ("jobs/", "data/jobs/job_inference_security_review/cells/"),
}

_HASH = re.compile(r"[0-9a-f]{64}")
_ATTEMPT_TARGET_RE = re.compile(r"^attempt_[0-9]{4,}$")
_ACTIVE: ContextVar[SharedArtifacts | None] = ContextVar("shared_artifact_attempt", default=None)


def _hash(value: str) -> str:
    if not isinstance(value, str) or not _HASH.fullmatch(value):
        raise ValueError("invalid shared content/fingerprint hash")
    return value


def _is_canonical_current_symlink(candidate: Path, parts: tuple[str, ...], index: int) -> bool:
    """Permit only ``jobs/<job_id>/<instance>/current -> attempt_<NNNN>``."""
    if index != 3 or len(parts) < 4 or parts[0] != "jobs" or parts[3] != "current":
        return False
    try:
        target = os.readlink(candidate)
    except OSError:
        return False
    return bool(_ATTEMPT_TARGET_RE.fullmatch(target))


@lru_cache(maxsize=32768)
def _path_components(root: Path, relative: str) -> tuple[tuple[str, ...], tuple[Path, ...]]:
    parts = PurePosixPath(relative).parts
    if (
        not parts
        or PurePosixPath(relative).is_absolute()
        or "\\" in relative
        or ":" in relative
        or any(part in {".", ".."} for part in parts)
        or "/".join(parts) != relative
    ):
        raise ValueError(f"shared artifact path is not run-relative canonical POSIX: {relative}")
    path = root
    paths = [root]
    for part in parts:
        path = path / part
        paths.append(path)
    return parts, tuple(paths)


def safe_path(root: Path, relative: str) -> Path:
    """Resolve a canonical run-relative path, allowing only ``jobs/<job>/<instance>/current`` symlinks."""
    parts, paths = _path_components(Path(root).absolute(), relative)
    root_abs, path = paths[0], paths[-1]
    if root_abs.is_symlink():
        raise ValueError("shared artifact path escapes run")
    for idx, candidate in enumerate(paths[1:]):
        if candidate.is_symlink() and not _is_canonical_current_symlink(candidate, parts, idx):
            raise ValueError(f"shared artifact symlink: {relative}")
    root_real = os.path.realpath(root_abs)
    path_real = os.path.realpath(path)
    if path_real == root_real or not path_real.startswith(os.path.join(root_real, "")):
        raise ValueError("shared artifact path escapes run")
    return path


def _relative_in_run(root: Path, path: Path) -> str:
    root_abs = Path(root).absolute()
    try:
        return Path(path).absolute().relative_to(root_abs).as_posix()
    except ValueError:
        return Path(path).resolve().relative_to(root_abs.resolve()).as_posix()


def reference(root: Path, path: Path, *, expected_sha256: str | None = None) -> dict[str, Any]:
    from .validation import current_validation

    relative = _relative_in_run(root, path)
    val = current_validation(Path(root))
    if val is not None and val.snapshot is not None:
        exp = _hash(expected_sha256) if expected_sha256 is not None else None
        if relative.startswith(OBJECTS + "/"):
            identity = _hash(PurePosixPath(relative).name)
            if exp is not None and exp != identity:
                raise ValueError("shared object path differs from expected identity")
            exp = identity
        try:
            verified = val.snapshot.verify_run_file(relative, expected_sha256=exp)
        except (FileNotFoundError, ValueError) as exc:
            raise ValueError(f"shared artifact integrity mismatch: {relative}") from exc
        if verified is not None:
            _, rec = verified
            return {"path": relative, "sha256": rec.sha256, "size_bytes": rec.size_bytes}
    checked = safe_path(root, relative)
    if not checked.is_file():
        raise ValueError(f"shared artifact missing: {relative}")
    if relative.startswith(OBJECTS + "/"):
        identity = _hash(checked.name)
        if expected_sha256 is not None and expected_sha256 != identity:
            raise ValueError("shared object path differs from expected identity")
        expected_sha256 = identity
    digest = (
        verified_digest(root, checked, _hash(expected_sha256))
        if expected_sha256 is not None
        else observed_digest(root, checked)
    )
    return {"path": relative, "sha256": digest, "size_bytes": checked.stat().st_size}


def verify_reference(root: Path, ref: Mapping[str, Any]) -> Path:
    from .validation import current_validation

    if not isinstance(ref, Mapping) or "path" not in ref or "sha256" not in ref:
        raise ValueError("shared artifact reference is malformed")
    rel_str = str(ref["path"])
    expected = _hash(str(ref["sha256"]))
    declared_size = int(ref["size_bytes"]) if ("size_bytes" in ref and ref["size_bytes"] is not None) else None
    val = current_validation(Path(root))
    if val is not None and val.snapshot is not None:
        try:
            verified = val.snapshot.verify_run_file(
                rel_str, expected_sha256=expected, expected_size=declared_size
            )
        except (FileNotFoundError, ValueError) as exc:
            raise ValueError(f"shared artifact integrity mismatch: {ref['path']}") from exc
        if verified is not None:
            return verified[0]
    path = safe_path(root, rel_str)
    if (
        not path.is_file()
        or verified_digest(root, path, expected) != expected
        or (declared_size is not None and path.stat().st_size != declared_size)
    ):
        raise ValueError(f"shared artifact integrity mismatch: {ref['path']}")
    return path


def verify_receipt(run_root: Path, receipt: Mapping[str, Any]) -> dict[str, Any]:
    """Verify a shared retention/request receipt reference and its referenced artifacts."""
    path = verify_reference(run_root, receipt)
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError("shared artifact receipt is not valid JSON") from exc
    if not isinstance(value, dict) or value.get("schema") != RECEIPT_SCHEMA:
        raise ValueError("invalid shared receipt schema")
    obj = value.get("object")
    if not isinstance(obj, Mapping):
        raise ValueError("shared receipt missing object reference")
    verify_reference(run_root, obj)
    dependencies = value.get("dependencies", [])
    if not isinstance(dependencies, (list, tuple)):
        raise ValueError("shared receipt dependencies must be a sequence")
    verified_deps: list[dict[str, Any]] = []
    for dep in dependencies:
        if not isinstance(dep, Mapping):
            raise ValueError("shared receipt dependency must be a mapping")
        verify_reference(run_root, dep)
        verified_deps.append(dict(dep))
    computation = value.get("computation", {})
    if not isinstance(computation, Mapping):
        raise ValueError("shared receipt computation must be a mapping")
    out = dict(value)
    out["object"] = dict(obj)
    out["dependencies"] = verified_deps
    out["computation"] = dict(computation)
    return out


def immutable_bytes(root: Path, relative: str, payload: bytes) -> dict[str, Any]:
    """Publish complete, fsynced bytes with an atomic no-replace write."""
    path = safe_path(root, relative)
    digest = hashlib.sha256(payload).hexdigest()
    if path.exists() or path.is_symlink():
        with activity("file.verify_existing", path=path):
            if not path.is_file() or path.is_symlink() or read_file_bytes(path) != payload:
                raise ValueError(f"immutable shared artifact conflicts: {relative}")
        remember_digest(root, path, digest)
        return reference(root, path, expected_sha256=digest)
    with activity("file.open_temporary", path=path):
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(prefix=".publish-", dir=path.parent)
    try:
        with activity("file.write_temporary", path=path), os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            timed_fsync(stream.fileno())
        safe_path(root, relative)
        with activity("file.publish_link", path=path):
            try:
                os.link(temporary, path)
            except FileExistsError:
                if not path.is_file() or path.is_symlink() or read_file_bytes(path) != payload:
                    raise ValueError(f"immutable shared artifact conflicts: {relative}") from None
        remember_digest(root, path, digest)
        return reference(root, path, expected_sha256=digest)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def put_bytes(root: Path, payload: bytes) -> dict[str, Any]:
    return immutable_bytes(root, f"{OBJECTS}/{hashlib.sha256(payload).hexdigest()}", payload)


def _conflict_free(root: Path, path: Path, relative: str, digest: str) -> None:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"immutable shared artifact conflicts: {relative}")
    try:
        verified_digest(root, path, digest)
    except ValueError:
        raise ValueError(f"immutable shared artifact conflicts: {relative}") from None


def _link(root: Path, source: Path, relative: str, digest: str) -> dict[str, Any]:
    path = safe_path(root, relative)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.link(source, path)
    except FileExistsError:
        _conflict_free(root, path, relative, digest)
    except OSError as error:
        if error.errno != errno.EXDEV:
            raise
        shutil.copy2(source, path)
    ref = reference(root, path)
    if ref["sha256"] != digest:
        raise ValueError("immutable source changed during publication")
    return ref


def put_file(root: Path, source: Path) -> dict[str, Any]:
    """Publish a file atomically into the run-local content store."""
    safe_path(root, _relative_in_run(root, source))
    digest = file_sha256(source)
    relative = f"{OBJECTS}/{digest}"
    path = safe_path(root, relative)
    if path.is_file() and not path.is_symlink():
        _conflict_free(root, path, relative, digest)
        return reference(root, path, expected_sha256=digest)
    with activity("file.open_temporary", path=path):
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(prefix=".publish-", dir=path.parent)
    try:
        with (activity("file.write_temporary", path=path), os.fdopen(descriptor, "wb") as output,
              activity("file.read_for_copy", path=source), source.open("rb") as stream):
            shutil.copyfileobj(stream, output)
            output.flush()
            timed_fsync(output.fileno())
        if file_sha256(Path(temporary)) != digest:
            raise ValueError("shared artifact changed during publication")
        with activity("file.publish_link", path=path):
            try:
                os.link(temporary, path)
            except FileExistsError:
                _conflict_free(root, path, relative, digest)
        return reference(root, path, expected_sha256=digest)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def put_private_file(root: Path, source: Path) -> dict[str, Any]:
    return put_file(root, source)


def adopt_private_file(root: Path, source: Path, digest: str) -> dict[str, Any]:
    safe_path(root, _relative_in_run(root, source))
    return _link(root, source, f"{OBJECTS}/{_hash(digest)}", _hash(digest))


@contextmanager
def receipt_read_scope(root: Path, policy: Any = None):
    del root, policy
    yield


@dataclass(frozen=True)
class SharedArtifacts:
    """Lightweight active-attempt context without custody-receipt overhead."""

    run_root: Path
    attempt_root: Path
    actor: Mapping[str, Any]
    context: "JobContext | None" = None

    @classmethod
    def for_job(cls, context: "JobContext") -> "SharedArtifacts":
        actor = {
            "run_id": context.run_id,
            "job_id": context.config.job_id,
            "attempt_id": context.attempt_id,
            "orchestration": dict(context.orchestration),
        }
        return cls(
            run_root=Path(context.run_root),
            attempt_root=Path(context.attempt_root),
            actor=actor,
            context=context,
        )

    @property
    def attempt_id(self) -> str:
        raw = self.actor.get("attempt_id")
        if isinstance(raw, str) and raw:
            return raw
        return self.attempt_root.name

    def claim(self) -> dict[str, Any]:
        claim_path = self.attempt_root / "claim.json"
        if not claim_path.is_file():
            return {}
        loaded = json.loads(claim_path.read_text(encoding="utf-8"))
        return dict(loaded) if isinstance(loaded, Mapping) else {}

    _claim = claim

    def lookup(self, namespace: str, fingerprint: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
        slot = f"{REQUESTS}/{namespace}/{_hash(fingerprint)}.json"
        path = safe_path(self.run_root, slot)
        if not path.is_file():
            return None
        value = json.loads(path.read_text(encoding="utf-8"))
        obj = value.get("object")
        if not isinstance(obj, Mapping):
            return None
        try:
            verify_reference(self.run_root, obj)
        except (OSError, ValueError, KeyError):
            return None
        out_val = dict(value)
        out_val.setdefault("legacy", False)
        return out_val, reference(self.run_root, path)

    def consume_receipt(self, receipt_ref: Mapping[str, Any]) -> dict[str, Any]:
        ref_dict = receipt_ref.as_dict() if hasattr(receipt_ref, "as_dict") else dict(receipt_ref)  # type: ignore[union-attr]
        verify_receipt(self.run_root, ref_dict)
        return reference(
            self.run_root,
            safe_path(self.run_root, str(ref_dict["path"])),
            expected_sha256=str(ref_dict["sha256"]),
        )

    def computed(
        self,
        namespace: str,
        fingerprint: str,
        obj: Mapping[str, Any],
        *,
        computation: Mapping[str, Any] | None = None,
        dependencies: tuple[Mapping[str, Any], ...] = (),
        layout: str | None = None,
        legacy: bool | None = None,
    ) -> dict[str, Any]:
        slot = f"{REQUESTS}/{namespace}/{_hash(fingerprint)}.json"
        payload = {
            "schema": RECEIPT_SCHEMA,
            "namespace": namespace,
            "fingerprint": fingerprint,
            "actor": dict(self.actor),
            "mode": "computed",
            "object": dict(obj),
            "dependencies": [dict(d) for d in dependencies],
            "computation": dict(computation or {}),
            "layout": layout,
            "legacy": legacy,
        }
        path = safe_path(self.run_root, slot)
        if path.is_file():
            return reference(self.run_root, path)
        return immutable_bytes(self.run_root, slot, canonical_json(payload))

    def legacy(
        self,
        namespace: str,
        fingerprint: str,
        obj: Mapping[str, Any],
        *,
        computation: Mapping[str, Any] | None = None,
        dependencies: tuple[Mapping[str, Any], ...] = (),
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        ref = self.computed(
            namespace, fingerprint, obj, computation=computation, dependencies=dependencies, legacy=True
        )
        value = json.loads(safe_path(self.run_root, ref["path"]).read_text(encoding="utf-8"))
        return value, ref


def current() -> SharedArtifacts | None:
    return _ACTIVE.get()


def _close_worker_scope_entries(
    scope_lock: threading.Lock,
    entries: list[tuple[threading.Thread, Any]],
    *,
    wait_for_threads: bool,
    suppress_errors: bool = False,
) -> list[threading.Thread]:
    with scope_lock:
        pending = list(entries)
        entries.clear()
    if not pending:
        return []

    def _exit_entries(items: list[tuple[threading.Thread, Any]]) -> None:
        first_error: BaseException | None = None
        for _thread, scope in items:
            try:
                scope.__exit__(None, None, None)
            except BaseException as exc:
                if suppress_errors:
                    continue
                if first_error is None:
                    first_error = exc
                else:
                    first_error.add_note(
                        f"Additional worker teardown failure ({type(exc).__name__}): {exc}"
                    )
        if first_error is not None:
            raise first_error

    if wait_for_threads:
        current_thread = threading.current_thread()
        for thread, _scope in pending:
            if thread is not current_thread and thread.is_alive():
                thread.join()
        _exit_entries(pending)
        return []

    ready: list[tuple[threading.Thread, Any]] = []
    running: list[tuple[threading.Thread, Any]] = []
    for item in pending:
        if item[0].is_alive():
            running.append(item)
        else:
            ready.append(item)
    reapers: list[threading.Thread] = []
    try:
        if ready:
            _exit_entries(ready)
    finally:
        if running:
            def _reap_after_join() -> None:
                current_thread = threading.current_thread()
                for thread, scope in running:
                    if thread is not current_thread and thread.is_alive():
                        thread.join()
                    try:
                        scope.__exit__(None, None, None)
                    except BaseException:
                        pass

            reaper = threading.Thread(
                target=_reap_after_join,
                name="appsec-worker-scope-reaper",
                daemon=True,
            )
            if start_thread(reaper):
                reapers.append(reaper)
            else:
                _reap_after_join()
    return reapers


class PublicationThreadPoolExecutor(SteadyThreadPoolExecutor):
    """Preserve the invoking attempt context across parallel worker threads with isolated validation copies."""

    def __init__(
        self,
        max_workers: int | None = None,
        thread_name_prefix: str = "",
        initializer=None,
        initargs: tuple[Any, ...] = (),
    ) -> None:
        super().__init__(
            max_workers=max_workers,
            thread_name_prefix=thread_name_prefix,
            initializer=initializer,
            initargs=initargs,
        )
        self._worker_scope_lock = threading.Lock()
        self._worker_scopes: list[tuple[threading.Thread, Any]] = []
        self._worker_reapers: list[threading.Thread] = []
        self._thread_worker_scope = threading.local()
        self._scope_finalizer = weakref.finalize(
            self,
            _close_worker_scope_entries,
            self._worker_scope_lock,
            self._worker_scopes,
            wait_for_threads=True,
            suppress_errors=True,
        )

    def _ensure_thread_worker_scope(self) -> None:
        if getattr(self._thread_worker_scope, "entered", False):
            return
        from appsec_review.inference._copilot_worker import worker_scope

        scope = worker_scope()
        scope.__enter__()
        self._thread_worker_scope.entered = True
        with self._worker_scope_lock:
            self._worker_scopes.append((threading.current_thread(), scope))

    def submit(self, fn, /, *args, **kwargs):
        from appsec_review.runtime.execution_safety import operation
        from .validation import _ACTIVE as _VAL_ACTIVE, bind_validation_copy, reset_validation

        parent_validation = _VAL_ACTIVE.get()

        def guarded():
            self._ensure_thread_worker_scope()
            token = bind_validation_copy(parent_validation) if parent_validation is not None else None
            try:
                with (operation(f"thread.{getattr(fn, '__name__', type(fn).__name__)}"),
                      activity("worker.task")):
                    return fn(*args, **kwargs)
            except BaseException as exc:
                fault_context_fields(exc)
                raise
            finally:
                try:
                    from appsec_review.retrieval.core import close_current_thread_retrieval_pools

                    close_current_thread_retrieval_pools()
                finally:
                    if token is not None:
                        reset_validation(token)

        return super().submit(copy_context().run, guarded)

    def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
        super().shutdown(wait=wait, cancel_futures=cancel_futures)
        new_reapers = _close_worker_scope_entries(
            self._worker_scope_lock,
            self._worker_scopes,
            wait_for_threads=wait,
        )
        if new_reapers:
            with self._worker_scope_lock:
                self._worker_reapers.extend(new_reapers)
        if wait:
            with self._worker_scope_lock:
                reapers = list(self._worker_reapers)
                self._worker_reapers.clear()
            current_thread = threading.current_thread()
            for reaper in reapers:
                if reaper is not current_thread and reaper.is_alive():
                    reaper.join()
            self._scope_finalizer.detach()

    def __exit__(self, exc_type, exc_val, exc_tb):
        try:
            self.shutdown(wait=True)
        except BaseException as cleanup:
            if exc_val is not None:
                from appsec_review.inference._copilot_worker import _cleanup_over

                _cleanup_over(exc_val, cleanup)
            raise
        return False


def _same_folder(first: Path, second: Path) -> bool:
    """Also for a relative or linked path, another mount of the folder, or a Windows path in another case."""
    try:
        return os.path.samefile(first, second)
    except OSError:
        return Path(first).resolve() == Path(second).resolve()


def active_configuration_sha256(run_root: Path) -> str | None:
    """The configuration admitted for the active attempt of this run, or None without one.

    It comes from the attempt itself, never from the newest revision on disk: that one may not be admitted.
    """
    owner = current()
    if owner is None or not _same_folder(owner.run_root, run_root):
        return None
    sha = getattr(owner.context, "resolved_config_sha256", None)
    if sha:
        return str(sha)
    claim_path = owner.attempt_root / "claim.json"
    if claim_path.is_file():
        sha = json.loads(claim_path.read_bytes()).get("resolved_config_sha256")
        if isinstance(sha, str) and sha:
            return sha
    return None


@contextmanager
def publication_scope_for_owner(owner: SharedArtifacts):
    token = _ACTIVE.set(owner)
    try:
        yield
    finally:
        _ACTIVE.reset(token)


@contextmanager
def publication_scope(context: "JobContext"):
    """Bind resource, container, review-path, and hash-cache scopes for an active job attempt."""
    from appsec_review.container_runtime.image_builder import image_builder_scope
    from appsec_review.container_runtime.native_client import native_engine_scope
    from appsec_review.inference._copilot_worker import worker_scope
    from appsec_review.runtime.resources import review_resource_scope
    from appsec_review.runtime.scope import review_scope

    from .validation_snapshot import POST_GATHER_JOBS

    job_id = getattr(getattr(context, "config", None), "job_id", "")
    is_post_gather = job_id in POST_GATHER_JOBS
    snap_copy = (
        context.validation_snapshot_copy()
        if is_post_gather and hasattr(context, "validation_snapshot_copy")
        else None
    )

    with (
        fault_scope(context.run_root, context.run_id, job_id=context.config.job_id, attempt_id=context.attempt_id),
        activity("job.publication_scope"),
        review_resource_scope(
            context.metadata_root,
            context.review_policy.resources,
            context.events,
            dispatch=(
                context.orchestration.get("run_id")
                if context.orchestration.get("system") == "dagster"
                else None
            ),
        ),
        image_builder_scope(context),
        native_engine_scope(context),
        review_scope(context.repository_root, context.run_root, context.target_root),
        validation_scope(
            context.run_root,
            target_snapshot=getattr(context, "evidence_target_snapshot", None) or context.source_fingerprint,
            policy_identity=hashlib.sha256(canonical_json(context.review_policy.view())).hexdigest(),
            snapshot=snap_copy,
            use_run_snapshot=is_post_gather,
        ),
        worker_scope(),
        publication_scope_for_owner(SharedArtifacts.for_job(context)),
    ):
        yield


def publish_named(
    root: Path,
    path: Path,
    payload: bytes,
    *,
    namespace: str,
    computation: Mapping[str, Any] | None = None,
    shared: SharedArtifacts | None = None,
) -> dict[str, Any]:
    del namespace, computation, shared
    relative = _relative_in_run(root, path)
    return immutable_bytes(root, relative, payload)


def consume_named(
    root: Path,
    path: Path,
    *,
    namespace: str,
    shared: SharedArtifacts | None = None,
    expected_sha256: str | None = None,
) -> None:
    del namespace, shared
    reference(root, path, expected_sha256=expected_sha256)
