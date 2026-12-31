"""Generic ingestion of hash-bound, textual execution profiles from accepted builds.

Profile hotness is context only. It is neither a security finding nor an estimate of defect
probability, and this producer never executes the target or invokes a profile converter.
Accepted upstream artifacts, manifests, and SQLite shards reuse mode+stat+ctime-guarded
digests within ``validation_scope(run_root)``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import codecs
from contextlib import nullcontext
from dataclasses import asdict, dataclass, replace
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
from typing import Any

from appsec_review.indexing import store as _indexing_store
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.artifacts import (
    ARCHIVE_MEMBERS,
    ARTIFACT_CATALOG,
    ARTIFACT_INDEX_SUMMARY,
    ARTIFACT_RELATIONSHIPS,
    BUILD_ACTIONS,
    BUILD_UNITS,
    BUILD_WORKSPACES,
    CATALOG_DOCUMENTS,
    COMPONENTS,
    DECLARATION_SYMBOLS,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    PROFILE_DATA,
    PROFILE_DATA_HANDOFF,
    SOURCE_FILES,
    TARGET_ARTIFACT_INPUTS,
    TARGET_DOCUMENTS,
)
from appsec_review.jobs.engineering_contracts import PROFILE_DATA_HANDOFF_SCHEMA
from appsec_review.jobs.job_artifact_indexing import load_accepted_artifact_index
from appsec_review.jobs.job_language_build import load_accepted_language_build
from appsec_review.jobs.job_language_build.node import is_profile_exchange_path
from appsec_review.jobs.job_target_catalog.reader import load_accepted_catalog
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    index_fingerprint,
    write_manifest,
)
from appsec_review.retrieval.index import IndexSelection, load_verified_manifest
from appsec_review.retrieval.model import canonical_json
from appsec_review.runtime import Job, JobContext, TargetAccess, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import (
    completed_instances,
    resolve_artifact_inputs,
    resolve_current_attempt,
)
from appsec_review.runtime.selection import missing_producer_reason
from appsec_review.storage import atomic as _storage_atomic
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage import validation as _storage_validation
from appsec_review.storage.shared import safe_path
from appsec_review.storage.validation import (
    ValidationContext,
    current_validation,
    observed_digest,
    remember_digest,
    validation_scope,
    verified_digest,
)

from .parsers import ProfileDocument, parse_profile

PRODUCES = (PROFILE_DATA, PROFILE_DATA_HANDOFF)

CONSUMES = (
    TARGET_ARTIFACT_INPUTS,
    SOURCE_FILES,
    DECLARATION_SYMBOLS,
    COMPONENTS,
    TARGET_DOCUMENTS,
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
    LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    BUILD_ACTIONS,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    BUILD_WORKSPACES,
    ARTIFACT_CATALOG,
    ARCHIVE_MEMBERS,
    ARTIFACT_RELATIONSHIPS,
    ARTIFACT_INDEX_SUMMARY,
)

TOPOLOGY = {
    "load": ("accepted_inputs",),
    "normalize": ("profile_data",),
    "index": ("profile_data",),
    "acceptance": ("publish_handoff",),
}
PARSER_IDENTITY = "appsec-review/profile-data-parsers/1"
NORMALIZER_IDENTITY = "appsec-review/profile-data-normalizer/1"
MAPPING_IDENTITY = "appsec-review/profile-data-report-binding/1"
SEMANTICS = "context_only"
_SUPPORTED = frozenset({"folded-stacks", "perf-script", "callgrind", "llvm-sample"})
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_DEFAULT_FILE_SHA256 = file_sha256
_DEFAULT_ACCEPTED_HANDOFF = accepted_handoff
_DEFAULT_LOAD_ACCEPTED_ARTIFACT_INDEX = load_accepted_artifact_index
_SKIPPED_BUILD_STATUSES = frozenset({"NOT_APPLICABLE", "SKIPPED_NA", "SKIPPED_POLICY"})
_PRUNED_DISCOVERY_DIRS = frozenset({".git", ".hg", ".svn", "__pycache__"})
_PROFILE_INDEX_SELECTION = IndexSelection((("job_profile_data", "analysis"),))


class ProfileIntegrityError(ValueError):
    """An accepted identity changed, escaped the run, or contradicted its handoff."""


@dataclass(frozen=True, slots=True)
class ProfileBounds:
    max_artifacts: int = 256
    max_artifact_bytes: int = 32 * 1024 * 1024
    max_rows_per_artifact: int = 250_000
    max_line_bytes: int = 64 * 1024
    max_frames_per_sample: int = 256

    def __post_init__(self) -> None:
        if any(value < 1 for value in asdict(self).values()):
            raise ValueError("profile-data bounds must be positive")

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "ProfileBounds":
        return cls(**{field: int(value[field]) for field in asdict(cls()) if field in value})


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256.fullmatch(value))


def _run_validation_scope(root: Path):
    resolved = Path(root)
    return validation_scope(resolved) if resolved.is_dir() else nullcontext()


def _is_within_validation_root(validation: ValidationContext, path: Path) -> bool:
    real = os.path.realpath(path)
    return real != validation._run_root_real and real.startswith(validation._run_root_prefix)


def _resolve_active_validation(
    path: Path, run_root: Path | None = None
) -> tuple[Path, ValidationContext] | None:
    if run_root is not None:
        val = current_validation(Path(run_root))
        if val is not None and _is_within_validation_root(val, path):
            return val.run_root, val
        return None
    val = _storage_validation._ACTIVE.get()
    if val is not None and _is_within_validation_root(val, path):
        return val.run_root, val
    return None


def _is_custom_sha256() -> bool:
    return (
        file_sha256 is not _DEFAULT_FILE_SHA256
        or _storage_atomic.file_sha256 is not _storage_validation.file_sha256
    )


def _compute_file_sha256(path: Path) -> str:
    if file_sha256 is not _DEFAULT_FILE_SHA256:
        return file_sha256(path)
    return _storage_atomic.file_sha256(path)


def _evict_validation_entry(
    validation: ValidationContext,
    real_path: Path,
    *aliases: tuple[int, int, int, int, int],
) -> None:
    for alias in aliases:
        validation.aliases.pop(alias, None)
        ino_pair = alias[:2]
        for akey in [k for k in validation.aliases if k[:2] == ino_pair]:
            validation.aliases.pop(akey, None)
    for hkey in [k for k in validation.hashes if k[0] == real_path]:
        validation.hashes.pop(hkey, None)
    try:
        rel_posix = real_path.relative_to(validation.run_root).as_posix()
        for akey in [k for k in validation.admitted if k[0] == rel_posix]:
            validation.admitted.pop(akey, None)
    except ValueError:
        rel_posix = None
    validation.records[("prof-bypass-snapshot", str(real_path))] = True
    for rkey in [
        k
        for k in validation.records
        if isinstance(k, tuple) and k and k[0] in {"shard", "manifest", "profile-data-doc"}
    ]:
        validation.records.pop(rkey, None)
    snap = getattr(validation, "snapshot", None)
    if snap is not None:
        snap_rel = snap.run_relative(real_path) or rel_posix
        if snap_rel is not None:
            for fkey in [
                k
                for k, rec in snap.files.items()
                if k == snap_rel or getattr(rec, "resolved_rel_path", None) == snap_rel
            ]:
                snap.files.pop(fkey, None)
            for skey in [k for k in snap.shards if k[0] == snap_rel]:
                snap.shards.pop(skey, None)
        snap.manifests.clear()


def _sync_validation_guard(
    validation: ValidationContext,
    path: Path,
) -> tuple[Path, os.stat_result, tuple[int, int, int, int, int], int, tuple[int, int, int, int, int, int], bool] | None:
    real_str = os.path.realpath(path)
    real_path = Path(real_str)
    path_key = ("prof-path-guard", real_str)
    try:
        st = path.lstat()
    except OSError:
        prev = validation.records.pop(path_key, None)
        if prev is not None:
            _evict_validation_entry(validation, real_path, prev[:5])
        else:
            _evict_validation_entry(validation, real_path)
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        prev = validation.records.pop(path_key, None)
        if prev is not None:
            _evict_validation_entry(validation, real_path, prev[:5])
        else:
            _evict_validation_entry(validation, real_path)
        return None
    alias = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    mode_val = stat.S_IMODE(st.st_mode)
    guard = (*alias, mode_val)
    ino_key = ("prof-ino-guard", f"{st.st_dev}:{st.st_ino}")
    prev_path = validation.records.get(path_key)
    prev_ino = validation.records.get(ino_key)
    evicted = False
    if prev_path is not None and prev_path != guard:
        _evict_validation_entry(validation, real_path, alias, prev_path[:5])
        evicted = True
    if prev_ino is not None and prev_ino != guard:
        _evict_validation_entry(validation, real_path, alias, prev_ino[:5])
        evicted = True
    bypass_snapshot = bool(
        evicted
        or validation.records.get(("prof-bypass-snapshot", real_str))
        or (validation.snapshot is not None and (mode_val & 0o222) != 0)
    )
    return real_path, st, alias, mode_val, guard, bypass_snapshot


def _record_validation_guard(
    validation: ValidationContext,
    real_path: Path,
    st: os.stat_result,
    guard: tuple[int, int, int, int, int, int],
) -> None:
    validation.records[("prof-path-guard", str(real_path))] = guard
    validation.records[("prof-ino-guard", f"{st.st_dev}:{st.st_ino}")] = guard


def _record_manifest_stat_guards(
    run_root: Path,
    manifest_path: Path,
    manifest_doc: Mapping[str, Any],
) -> None:
    validation = current_validation(Path(run_root))
    if validation is None:
        return
    with validation.lock:
        synced = _sync_validation_guard(validation, manifest_path)
        if synced is not None:
            _record_validation_guard(validation, synced[0], synced[1], synced[4])
        for item in manifest_doc.get("indexes", ()):
            rel = item.get("relative_path") if isinstance(item, Mapping) else None
            if isinstance(rel, str) and rel:
                s_guard = _sync_validation_guard(validation, Path(run_root) / rel)
                if s_guard is not None:
                    _record_validation_guard(validation, s_guard[0], s_guard[1], s_guard[4])
        for up in manifest_doc.get("upstream_manifests", ()):
            up_rel = up.get("path") if isinstance(up, Mapping) else None
            if isinstance(up_rel, str) and up_rel:
                u_guard = _sync_validation_guard(validation, Path(run_root) / up_rel)
                if u_guard is not None:
                    _record_validation_guard(validation, u_guard[0], u_guard[1], u_guard[4])


def _sync_manifest_and_shards_stat_guard(run_root: Path, manifest_path: Path) -> None:
    validation = current_validation(Path(run_root))
    if validation is None:
        return
    with validation.lock:
        _sync_validation_guard(validation, manifest_path)
        for hashed_path, _expected in list(validation.hashes):
            _sync_validation_guard(validation, hashed_path)
        cached_docs = [
            val
            for key, val in list(validation.records.items())
            if isinstance(key, tuple) and key and key[0] == "manifest" and isinstance(val, Mapping)
        ]
        for doc in cached_docs:
            for item in doc.get("indexes", ()):
                rel = item.get("relative_path") if isinstance(item, Mapping) else None
                if isinstance(rel, str) and rel:
                    _sync_validation_guard(validation, Path(run_root) / rel)
            for up in doc.get("upstream_manifests", ()):
                up_rel = up.get("path") if isinstance(up, Mapping) else None
                if isinstance(up_rel, str) and up_rel:
                    _sync_validation_guard(validation, Path(run_root) / up_rel)


def _observed_file_digest(run_root: Path | None, path: Path) -> str:
    try:
        st_check = path.lstat()
    except OSError:
        return _compute_file_sha256(path)
    if stat.S_ISLNK(st_check.st_mode) or not stat.S_ISREG(st_check.st_mode):
        return _compute_file_sha256(path)
    resolved_ctx = _resolve_active_validation(path, run_root)
    if resolved_ctx is None:
        return _compute_file_sha256(path)
    eff_root, validation = resolved_ctx
    with validation.lock:
        synced = _sync_validation_guard(validation, path)
        if synced is None:
            return _compute_file_sha256(path)
        real_path, st, alias, _mode_val, guard, bypass_snapshot = synced
        cached = validation.aliases.get(alias)
        if cached is not None:
            _record_validation_guard(validation, real_path, st, guard)
            return cached
        if not bypass_snapshot and not _is_custom_sha256():
            digest = observed_digest(eff_root, real_path)
        else:
            digest = _compute_file_sha256(path)
        try:
            cur = path.lstat()
        except OSError:
            return digest
        cur_alias = (cur.st_dev, cur.st_ino, cur.st_size, cur.st_mtime_ns, cur.st_ctime_ns)
        cur_mode = stat.S_IMODE(cur.st_mode)
        if not stat.S_ISLNK(cur.st_mode) and cur_alias == alias and cur_mode == guard[5]:
            validation.aliases[alias] = digest
            validation.hashes[(real_path, digest)] = digest
            _record_validation_guard(validation, real_path, cur, guard)
        return digest


def _verified_file_digest(
    run_root: Path | None,
    path: Path,
    expected: str,
    *,
    label: str = "profile artifact",
) -> str:
    if not _is_hex64(expected):
        raise ProfileIntegrityError(f"{label} identity changed")
    try:
        st_check = path.lstat()
    except OSError as exc:
        raise ProfileIntegrityError(f"{label} is unavailable, a symlink, or outside the run") from exc
    if stat.S_ISLNK(st_check.st_mode) or not stat.S_ISREG(st_check.st_mode):
        raise ProfileIntegrityError(f"{label} is unavailable, a symlink, or outside the run")
    resolved_ctx = _resolve_active_validation(path, run_root)
    if resolved_ctx is None:
        actual = _compute_file_sha256(path)
        if actual != expected:
            raise ProfileIntegrityError(f"{label} identity changed")
        return actual
    eff_root, validation = resolved_ctx
    with validation.lock:
        synced = _sync_validation_guard(validation, path)
        if synced is None:
            raise ProfileIntegrityError(f"{label} is unavailable, a symlink, or outside the run")
        real_path, st, alias, _mode_val, guard, bypass_snapshot = synced
        hkey = (real_path, expected)
        if hkey in validation.hashes and validation.aliases.get(alias) == expected:
            _record_validation_guard(validation, real_path, st, guard)
            return expected
        cached_alias = validation.aliases.get(alias)
        if cached_alias is not None:
            if cached_alias != expected:
                raise ProfileIntegrityError(f"{label} identity changed")
            validation.hashes[hkey] = expected
            _record_validation_guard(validation, real_path, st, guard)
            return expected
        if not bypass_snapshot and not _is_custom_sha256():
            try:
                digest = verified_digest(eff_root, real_path, expected)
            except ValueError as exc:
                raise ProfileIntegrityError(f"{label} identity changed") from exc
        else:
            digest = _compute_file_sha256(path)
            if digest != expected:
                raise ProfileIntegrityError(f"{label} identity changed")
        try:
            cur = path.lstat()
        except OSError as exc:
            raise ProfileIntegrityError(f"{label} is unavailable, a symlink, or outside the run") from exc
        cur_alias = (cur.st_dev, cur.st_ino, cur.st_size, cur.st_mtime_ns, cur.st_ctime_ns)
        cur_mode = stat.S_IMODE(cur.st_mode)
        if not stat.S_ISLNK(cur.st_mode) and cur_alias == alias and cur_mode == guard[5]:
            validation.aliases[alias] = digest
            validation.hashes[hkey] = digest
            _record_validation_guard(validation, real_path, cur, guard)
        return digest


def _remember_file_digest(
    run_root: Path | None,
    path: Path,
    digest: str,
    *,
    expected_size: int | None = None,
) -> None:
    if not _is_hex64(digest):
        return
    resolved_ctx = _resolve_active_validation(path, run_root)
    if resolved_ctx is None:
        return
    eff_root, validation = resolved_ctx
    try:
        st = path.lstat()
    except OSError:
        return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return
    if expected_size is not None and st.st_size != expected_size:
        return
    with validation.lock:
        try:
            remember_digest(eff_root, path, digest)
        except (OSError, ValueError):
            return
        real_path = Path(os.path.realpath(path))
        alias = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        mode_val = stat.S_IMODE(st.st_mode)
        guard = (*alias, mode_val)
        validation.aliases[alias] = digest
        validation.hashes[(real_path, digest)] = digest
        validation.records.pop(("prof-bypass-snapshot", str(real_path)), None)
        _record_validation_guard(validation, real_path, st, guard)


def stage_readonly_artifact(
    source: Path,
    destination: Path,
    *,
    run_root: Path | None = None,
) -> bool:
    """Stage an immutable profile/shard artifact via ``os.link`` with ``copyfile`` fallback.

    Returns ``True`` when hard-linked (zero-copy) and ``False`` when copied (cross-device or
    unsealed writable source).
    """
    try:
        st = source.lstat()
    except OSError as exc:
        raise ProfileIntegrityError(f"cannot stage unavailable profile artifact: {source}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ProfileIntegrityError(f"cannot stage symbolic or non-regular profile artifact: {source}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists() or destination.is_symlink():
        destination.unlink()
    known_digest: str | None = None
    resolved_ctx = _resolve_active_validation(source, run_root)
    if resolved_ctx is not None:
        _eff_root, val = resolved_ctx
        src_alias = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        with val.lock:
            known_digest = val.aliases.get(src_alias)
    linked = False
    if (stat.S_IMODE(st.st_mode) & 0o222) == 0:
        try:
            os.link(source, destination)
            linked = True
        except OSError:
            linked = False
    if not linked:
        shutil.copyfile(source, destination)
        try:
            os.chmod(destination, 0o444)
        except OSError:
            pass
    if known_digest is not None and run_root is not None:
        _remember_file_digest(run_root, destination, known_digest, expected_size=st.st_size)
    return linked


def discover_profile_candidates(
    run_root: Path,
    workspace_dir: Path,
    *,
    bounds: ProfileBounds = ProfileBounds(),
    artifact_origin: str = "build-output",
) -> tuple[list[dict[str, Any]], list[str]]:
    """Walk ``workspace_dir`` pre-filtering by profile filename/extension and byte bound BEFORE hashing."""
    if artifact_origin not in {"accepted-input", "build-output"}:
        raise ProfileIntegrityError(f"profile discovery has invalid artifact origin: {artifact_origin}")
    resolved_run = Path(run_root).resolve()
    if workspace_dir.is_symlink():
        raise ProfileIntegrityError("profile workspace is unavailable, a symlink, or outside the run")
    resolved_ws = Path(workspace_dir).resolve()
    if resolved_run not in resolved_ws.parents or not resolved_ws.is_dir():
        raise ProfileIntegrityError("profile workspace is unavailable, a symlink, or outside the run")

    matched_files: list[tuple[str, Path, int]] = []
    gaps: list[str] = []
    with _run_validation_scope(resolved_run):
        for root_str, dirnames, filenames in os.walk(resolved_ws, followlinks=False):
            root_path = Path(root_str)
            dirnames[:] = sorted(
                d
                for d in dirnames
                if d not in _PRUNED_DISCOVERY_DIRS and not (root_path / d).is_symlink()
            )
            for fname in sorted(filenames):
                rel_ws = (
                    (root_path.relative_to(resolved_ws) / fname).as_posix()
                    if root_path != resolved_ws
                    else fname
                )
                if not is_profile_exchange_path(rel_ws):
                    continue
                fpath = root_path / fname
                try:
                    st = fpath.lstat()
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    continue
                matched_files.append((rel_ws, fpath, st.st_size))

        matched_files.sort(key=lambda item: item[0])
        if len(matched_files) > bounds.max_artifacts:
            gaps.append(
                f"artifact_count_truncation: retained {bounds.max_artifacts} of {len(matched_files)} profiles"
            )
            matched_files = matched_files[: bounds.max_artifacts]

        candidates: list[dict[str, Any]] = []
        for rel_ws, fpath, size_bytes in matched_files:
            if size_bytes > bounds.max_artifact_bytes:
                gaps.append(f"artifact_byte_bound: {rel_ws} exceeds {bounds.max_artifact_bytes} bytes")
                continue
            digest = _observed_file_digest(resolved_run, fpath)
            candidates.append(
                {
                    "path": fpath.relative_to(resolved_run).as_posix(),
                    "workspace_path": rel_ws,
                    "sha256": digest,
                    "size_bytes": size_bytes,
                    "kind": "execution-profile",
                    "artifact_origin": artifact_origin,
                }
            )
    return candidates, gaps


def _verified_run_path(run_root: Path, identity: Mapping[str, Any], label: str) -> tuple[Path, str]:
    try:
        candidate = safe_path(run_root, str(identity.get("path", "")))
    except ValueError as exc:
        raise ProfileIntegrityError(f"{label} is unavailable, a symlink, or outside the run") from exc
    if candidate.is_symlink():
        raise ProfileIntegrityError(f"{label} is unavailable, a symlink, or outside the run")
    path = candidate.resolve()
    if Path(run_root).resolve() not in path.parents or path.is_symlink() or not path.is_file():
        raise ProfileIntegrityError(f"{label} is unavailable, a symlink, or outside the run")
    expected = identity.get("sha256")
    if not isinstance(expected, str) or not _SHA256.fullmatch(expected):
        raise ProfileIntegrityError(f"{label} identity changed")
    return path, expected


def _safe_file(run_root: Path, identity: Mapping[str, Any], label: str) -> Path:
    path, expected = _verified_run_path(run_root, identity, label)
    _verified_file_digest(run_root, path, expected, label=label)
    return path


def _has_custom_accepted_handoff() -> bool:
    return (
        accepted_handoff is not _DEFAULT_ACCEPTED_HANDOFF
        or _indexing_store.accepted_handoff is not _DEFAULT_ACCEPTED_HANDOFF
    )


def _has_language_build(run_root: Path) -> bool:
    if _has_custom_accepted_handoff():
        return (
            accepted_handoff(run_root, "job_language_build") is not None
            or bool(resolve_artifact_inputs(run_root, replace(LANGUAGE_BUILD_RECEIPTS, optional=True)))
        )
    if completed_instances(run_root, "job_language_build"):
        return True
    if resolve_artifact_inputs(run_root, replace(LANGUAGE_BUILD_RECEIPTS, optional=True)):
        return True
    if (Path(run_root) / "data" / "jobs" / "job_language_build" / "latest.json").is_file():
        return accepted_handoff(run_root, "job_language_build") is not None
    return False


def _has_artifact_indexing(run_root: Path) -> bool:
    if _has_custom_accepted_handoff():
        return (
            accepted_handoff(run_root, "job_artifact_indexing") is not None
            or bool(resolve_artifact_inputs(run_root, replace(ARTIFACT_INDEX_SUMMARY, optional=True)))
        )
    if completed_instances(run_root, "job_artifact_indexing"):
        return True
    if resolve_artifact_inputs(run_root, replace(ARTIFACT_INDEX_SUMMARY, optional=True)):
        return True
    if (Path(run_root) / "data" / "jobs" / "job_artifact_indexing" / "latest.json").is_file():
        return accepted_handoff(run_root, "job_artifact_indexing") is not None
    return False


def _load_artifact_index_fast(run_root: Path) -> Mapping[str, Any]:
    """Load accepted artifact-indexing summary without hashing all upstream SQLite shards on zero profile inputs."""
    if (
        _has_custom_accepted_handoff()
        or load_accepted_artifact_index is not _DEFAULT_LOAD_ACCEPTED_ARTIFACT_INDEX
        or (Path(run_root) / "data" / "jobs" / "job_artifact_indexing" / "latest.json").is_file()
    ):
        return load_accepted_artifact_index(run_root)
    accepted = accepted_handoff(run_root, "job_artifact_indexing")
    handoff_sha = accepted.sha256 if accepted is not None else ""
    for candidate in resolve_artifact_inputs(run_root, replace(ARTIFACT_INDEX_SUMMARY, optional=True)):
        if candidate.path.name == "index-manifest.json":
            continue
        document = candidate.read_json()
        if isinstance(document, Mapping) and document.get("schema") == "appsec-review/artifact-indexing/1":
            manifest = document.get("index_manifest")
            if not isinstance(manifest, Mapping):
                raise ProfileIntegrityError("artifact-indexing publication is unavailable")
            _safe_file(run_root, manifest, "artifact-indexing manifest")
            return {
                **document,
                "handoff_sha256": handoff_sha or _observed_file_digest(run_root, candidate.path),
            }
    return load_accepted_artifact_index(run_root)


def _load_verified_manifest_zero_input(
    run_root: Path,
    path: Path,
    expected_sha256: str,
) -> tuple[Mapping[str, Any], str]:
    try:
        raw_doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raw_doc = None
    can_select = (
        not _is_custom_sha256()
        and isinstance(raw_doc, Mapping)
        and raw_doc.get("run_id") == Path(run_root).resolve().name
        and isinstance(raw_doc.get("indexes"), list)
        and all(
            isinstance(item, Mapping)
            and isinstance(item.get("producer"), Mapping)
            and isinstance(item["producer"].get("job"), str)
            for item in raw_doc["indexes"]
        )
    )
    if can_select:
        return load_verified_manifest(
            run_root, path, expected_sha256, selection=_PROFILE_INDEX_SELECTION
        )
    return load_verified_manifest(run_root, path, expected_sha256)


def _resolve_catalog_manifest(run_root: Path) -> Mapping[str, Any] | None:
    legacy_latest = Path(run_root) / "data" / "jobs" / "job_target_catalog" / "latest.json"
    if not _has_custom_accepted_handoff() and not legacy_latest.is_file():
        manifest_entry = next(
            (
                item
                for item in resolve_artifact_inputs(run_root, replace(CATALOG_DOCUMENTS, optional=True))
                if item.path.name == "index-manifest.json"
            ),
            None,
        )
        if manifest_entry is not None:
            resolved_manifest = manifest_entry.path.resolve()
            return {
                "path": resolved_manifest.relative_to(Path(run_root).resolve()).as_posix(),
                "sha256": _observed_file_digest(run_root, resolved_manifest),
                "size_bytes": resolved_manifest.stat().st_size,
            }
    pointer = accepted_handoff(run_root, "job_target_catalog")
    if pointer is not None:
        published = pointer.handoff.get("outputs", {}).get("publish_catalog.publish_handoff", {})
        raw_manifest = published.get("index_manifest") if isinstance(published, Mapping) else None
        if isinstance(raw_manifest, Mapping) and (
            not pointer.handoff.get("artifacts")
            or any(
                item.get("path") == raw_manifest.get("path")
                and item.get("sha256") == raw_manifest.get("sha256")
                for item in pointer.handoff.get("artifacts", ())
                if isinstance(item, Mapping)
            )
        ):
            return raw_manifest
    manifest_entry = next(
        (
            item
            for item in resolve_artifact_inputs(run_root, replace(CATALOG_DOCUMENTS, optional=True))
            if item.path.name == "index-manifest.json"
        ),
        None,
    )
    if manifest_entry is not None:
        resolved_manifest = manifest_entry.path.resolve()
        return {
            "path": resolved_manifest.relative_to(Path(run_root).resolve()).as_posix(),
            "sha256": _observed_file_digest(run_root, resolved_manifest),
            "size_bytes": resolved_manifest.stat().st_size,
        }
    return None


def _load_catalog_identity(run_root: Path) -> tuple[str, str | None, Mapping[str, Any] | None]:
    with _run_validation_scope(run_root):
        try:
            catalog_data = load_accepted_catalog(run_root)
        except (ValueError, KeyError, TypeError) as exc:
            raise ProfileIntegrityError(f"accepted job_target_catalog output is invalid: {exc}") from exc
        catalog_manifest = _resolve_catalog_manifest(run_root)
        fingerprint = catalog_data.get("source_fingerprint")
        return (
            str(catalog_data["catalog_handoff_sha256"]),
            (str(fingerprint) if fingerprint is not None else None),
            catalog_manifest,
        )


def _fallback_upstream_manifest(
    unit: UnitContext, catalog_manifest: Mapping[str, Any] | None
) -> dict[str, Any]:
    with _run_validation_scope(unit.job.run_root):
        if unit.job.input_manifest_path is not None and unit.job.input_manifest_sha256 is not None:
            identity = {
                "path": unit.job.input_manifest_path.relative_to(unit.job.run_root).as_posix(),
                "sha256": str(unit.job.input_manifest_sha256),
            }
            path = _safe_file(unit.job.run_root, identity, "attempt input manifest")
            _sync_manifest_and_shards_stat_guard(unit.job.run_root, path)
            doc, _ = load_verified_manifest(unit.job.run_root, path, str(identity["sha256"]))
            _record_manifest_stat_guards(unit.job.run_root, path, doc)
            return {**identity, "size_bytes": path.stat().st_size}
        if not isinstance(catalog_manifest, Mapping):
            raise ProfileIntegrityError("upstream index manifest is unavailable")
        path = _safe_file(unit.job.run_root, catalog_manifest, "target catalog manifest")
        _sync_manifest_and_shards_stat_guard(unit.job.run_root, path)
        doc, _ = load_verified_manifest(unit.job.run_root, path, str(catalog_manifest["sha256"]))
        _record_manifest_stat_guards(unit.job.run_root, path, doc)
        return dict(catalog_manifest)


def detect_profile_format(
    path: str, data: bytes, declared_format: str | None = None
) -> tuple[str | None, str | None]:
    """Return ``(format, gap)`` without interpreting opaque serialized profile bytes."""
    declared = (declared_format or "").strip().lower()
    if declared:
        if declared in _SUPPORTED:
            return declared, None
        if declared in {"gmon", "pprof", "llvm-raw", "llvm-indexed"}:
            return None, f"unsupported_profile_format: {path}: {declared} requires a pinned converter"
        return None, f"unsupported_profile_format: {path}: {declared}"
    name = PurePosixPath(path.replace("\\", "/")).name.lower()
    if name == "gmon.out" or name.endswith(".gmon"):
        return None, f"unsupported_profile_format: {path}: opaque gmon"
    if name.endswith((".pprof", ".pb", ".pb.gz")):
        return None, f"unsupported_profile_format: {path}: opaque pprof"
    if name.endswith(".profraw"):
        return None, f"unsupported_profile_format: {path}: opaque LLVM raw profile"
    if name.endswith(".profdata"):
        return None, f"unsupported_profile_format: {path}: opaque LLVM indexed profile"
    try:
        prefix = codecs.getincrementaldecoder("utf-8-sig")(errors="strict").decode(
            data[:65536], final=len(data) <= 65536
        )
    except UnicodeError:
        return None, f"unsupported_profile_format: {path}: unrecognized opaque profile"
    matches: list[str] = []
    meaningful = [
        line for line in prefix.splitlines() if line.strip() and not line.lstrip().startswith("#")
    ]
    if name.startswith("callgrind") or any(line.startswith("events:") for line in meaningful):
        matches.append("callgrind")
    if name.endswith((".folded", ".stacks")) or (
        meaningful
        and all(re.search(r"\S(?:;\S)*\s+[0-9]+\s*$", line) for line in meaningful[:20])
    ):
        matches.append("folded-stacks")
    if name.endswith((".perf-script", ".perf.txt")) or any(
        re.match(r"^\s*.+?\s+\d+(?:/\d+)?\s+(?:\[\d+\]\s+)?[0-9.]+:\s+[^:]+:", line)
        for line in meaningful[:100]
    ):
        matches.append("perf-script")
    if name.endswith((".llvm-sample", ".sample.prof", ".prof")) or any(
        re.match(r"^[^\s:#].*:[0-9]+:[0-9]+(?:\s+.*)?$", line) for line in meaningful[:20]
    ):
        matches.append("llvm-sample")
    matches = list(dict.fromkeys(matches))
    if len(matches) == 1:
        return matches[0], None
    if len(matches) > 1:
        return None, f"ambiguous_profile_format: {path}: matched {', '.join(sorted(matches))}"
    return None, f"unsupported_profile_format: {path}: unrecognized text profile"


def _candidate(artifact: Mapping[str, Any]) -> bool:
    return artifact.get("kind") == "execution-profile"


def _slim_profile_receipt(receipt: Mapping[str, Any]) -> dict[str, Any]:
    candidates = [
        dict(item)
        for item in receipt.get("artifacts", ())
        if isinstance(item, Mapping) and _candidate(item)
    ]
    return {
        "build_unit_id": receipt.get("build_unit_id", ""),
        "family": receipt.get("family"),
        "root": receipt.get("root", "."),
        "terminal_status": receipt.get("terminal_status"),
        "artifacts": candidates,
    }


def ingest_profile_artifacts(
    run_root: Path,
    receipts: Sequence[Mapping[str, Any]],
    *,
    bounds: ProfileBounds = ProfileBounds(),
) -> dict[str, Any]:
    """Normalize profile artifacts listed by accepted build receipts and assign stable hotness ranks."""
    units: list[dict[str, Any]] = []
    global_gaps: list[str] = []
    with _run_validation_scope(run_root):
        for receipt in sorted(receipts, key=lambda item: str(item.get("build_unit_id", ""))):
            build_unit_id = str(receipt.get("build_unit_id", ""))
            candidates = sorted(
                (
                    item
                    for item in receipt.get("artifacts", ())
                    if isinstance(item, Mapping) and _candidate(item)
                ),
                key=lambda item: (str(item.get("path", "")), str(item.get("sha256", ""))),
            )
            if not candidates:
                status = str(receipt.get("terminal_status") or "").upper()
                if status in _SKIPPED_BUILD_STATUSES:
                    continue
                empty_gap = "missing_profile_data: accepted build receipt has no execution-profile artifact"
                units.append(
                    {
                        "build_unit_id": build_unit_id,
                        "family": receipt.get("family"),
                        "root": receipt.get("root", "."),
                        "reports": [],
                        "rows": [],
                        "coverage_state": "unavailable",
                        "gaps": [empty_gap],
                        "semantics": SEMANTICS,
                    }
                )
                global_gaps.append(f"{build_unit_id}: {empty_gap}")
                continue

            gaps: list[str] = []
            if len(candidates) > bounds.max_artifacts:
                gaps.append(
                    f"artifact_count_truncation: retained {bounds.max_artifacts} of {len(candidates)} profiles"
                )
                candidates = candidates[: bounds.max_artifacts]
            reports: list[dict[str, Any]] = []
            rows: list[dict[str, Any]] = []
            seen: set[tuple[str, str]] = set()
            for candidate in candidates:
                label = str(
                    candidate.get("workspace_path") or candidate.get("path") or "profile artifact"
                )
                origin = candidate.get("artifact_origin", "build-output")
                if origin not in {"accepted-input", "build-output"}:
                    raise ProfileIntegrityError(
                        f"profile artifact {label} has invalid artifact origin"
                    )
                identity = (str(candidate.get("path", "")), str(candidate.get("sha256", "")))
                if identity in seen:
                    gaps.append(f"ambiguous_profile_identity: duplicate accepted artifact {label}")
                    continue
                seen.add(identity)
                file_label = f"profile artifact {label}"
                path, expected_sha = _verified_run_path(run_root, candidate, file_label)
                try:
                    st_before = path.lstat()
                except OSError as exc:
                    raise ProfileIntegrityError(
                        f"{file_label} is unavailable, a symlink, or outside the run"
                    ) from exc
                if not stat.S_ISREG(st_before.st_mode):
                    raise ProfileIntegrityError(
                        f"{file_label} is unavailable, a symlink, or outside the run"
                    )
                if st_before.st_size > bounds.max_artifact_bytes:
                    gaps.append(
                        f"artifact_byte_bound: {label} exceeds {bounds.max_artifact_bytes} bytes"
                    )
                    continue
                with path.open("rb") as stream:
                    st_open = os.fstat(stream.fileno())
                    if (
                        not stat.S_ISREG(st_open.st_mode)
                        or st_open.st_ino != st_before.st_ino
                        or st_open.st_dev != st_before.st_dev
                    ):
                        raise ProfileIntegrityError(
                            f"{file_label} is unavailable, a symlink, or outside the run"
                        )
                    if st_open.st_size > bounds.max_artifact_bytes:
                        gaps.append(
                            f"artifact_byte_bound: {label} exceeds {bounds.max_artifact_bytes} bytes"
                        )
                        continue
                    data = stream.read(bounds.max_artifact_bytes + 1)
                if len(data) > bounds.max_artifact_bytes:
                    gaps.append(
                        f"artifact_byte_bound: {label} exceeds {bounds.max_artifact_bytes} bytes"
                    )
                    continue
                if hashlib.sha256(data).hexdigest() != expected_sha:
                    raise ProfileIntegrityError(f"{file_label} identity changed")
                _remember_file_digest(run_root, path, expected_sha, expected_size=len(data))
                format_name, format_gap = detect_profile_format(
                    label, data, str(candidate.get("profile_format", "")) or None
                )
                if format_gap:
                    gaps.append(format_gap)
                if format_name is None:
                    reports.append(
                        {
                            "path": candidate.get("path"),
                            "workspace_path": candidate.get("workspace_path"),
                            "sha256": candidate.get("sha256"),
                            "format": None,
                            "artifact_origin": origin,
                            "row_count": 0,
                        }
                    )
                    continue
                try:
                    document = parse_profile(
                        data,
                        format_name,
                        max_rows=bounds.max_rows_per_artifact,
                        max_line_bytes=bounds.max_line_bytes,
                        max_frames_per_sample=bounds.max_frames_per_sample,
                    )
                except ValueError as exc:
                    gaps.append(f"malformed_profile: {label}: {exc}")
                    continue
                parsed_rows = list(document.rows)
                if len(parsed_rows) > bounds.max_rows_per_artifact:
                    gaps.append(
                        f"profile_row_truncation: {label} retained {bounds.max_rows_per_artifact} "
                        f"of {len(parsed_rows)} normalized rows"
                    )
                    parsed_rows = parsed_rows[: bounds.max_rows_per_artifact]
                gaps.extend(f"{label}: {gap}" for gap in document.gaps)
                report = {
                    "path": candidate.get("path"),
                    "workspace_path": candidate.get("workspace_path"),
                    "sha256": candidate.get("sha256"),
                    "format": document.format,
                    "artifact_origin": origin,
                    "row_count": len(parsed_rows),
                }
                reports.append(report)
                for item in parsed_rows:
                    rows.append(
                        {
                            **asdict(item),
                            "build_unit_id": build_unit_id,
                            "report_path": candidate.get("path"),
                            "report_sha256": candidate.get("sha256"),
                            "report_format": document.format,
                            "artifact_origin": origin,
                            "semantics": SEMANTICS,
                            "is_finding": False,
                            "defect_probability": None,
                        }
                    )
            ordered = sorted(
                range(len(rows)),
                key=lambda i: (
                    -int(rows[i]["count"]),
                    str(rows[i]["event"]),
                    str(rows[i]["symbol"]),
                    str(rows[i].get("module") or ""),
                    str(rows[i].get("source") or ""),
                    int(rows[i].get("line") or 0),
                    str(rows[i].get("cost_kind") or ""),
                    str(rows[i].get("callsite_symbol") or ""),
                    str(rows[i].get("callsite_source") or ""),
                    int(rows[i].get("callsite_line") or 0),
                    str(rows[i]["report_sha256"]),
                    str(rows[i]["report_path"]),
                ),
            )
            for rank, idx in enumerate(ordered, 1):
                rows[idx]["hotness_rank"] = rank
                rows[idx]["hotness_population"] = len(rows)
            state = "unavailable" if not rows else "partial" if gaps else "complete"
            unit_value = {
                "build_unit_id": build_unit_id,
                "family": receipt.get("family"),
                "root": receipt.get("root", "."),
                "reports": reports,
                "rows": rows,
                "coverage_state": state,
                "gaps": list(dict.fromkeys(gaps)),
                "semantics": SEMANTICS,
            }
            units.append(unit_value)
            global_gaps.extend(f"{build_unit_id}: {gap}" for gap in unit_value["gaps"])
    return {
        "units": units,
        "gaps": list(dict.fromkeys(global_gaps)),
        "semantics": SEMANTICS,
        "interpretation": "hotness is context only, not a finding or defect probability",
    }


def _relative_to_run(run_root: Path, path: Path) -> str:
    try:
        return path.relative_to(run_root).as_posix()
    except ValueError:
        return path.resolve().relative_to(Path(run_root).resolve()).as_posix()


def _artifact(
    unit: UnitContext,
    path: Path,
    value: Any | None = None,
    *,
    known_sha256: str | None = None,
) -> dict[str, Any]:
    if value is not None:
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_json(path, value)
    sha = known_sha256 or _observed_file_digest(unit.job.run_root, path)
    size_bytes = path.stat().st_size
    _remember_file_digest(unit.job.run_root, path, sha, expected_size=size_bytes)
    return {
        "path": _relative_to_run(unit.job.run_root, path),
        "sha256": sha,
        "size_bytes": size_bytes,
    }


def _settings(unit: UnitContext) -> ProfileBounds:
    value = unit.job.config.settings.get("bounds", {})
    if not isinstance(value, Mapping):
        raise ValueError("profile-data bounds are invalid")
    return ProfileBounds.from_mapping(value)


def _validate_config(context, _result) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY):
        raise ValueError("profile-data topology does not match central configuration")
    for step, tasks in TOPOLOGY.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"profile-data task order mismatch: {step}")
    bounds = context.config.settings.get("bounds")
    if not isinstance(bounds, Mapping):
        raise ValueError("profile-data bounds are required")
    ProfileBounds.from_mapping(bounds)
    for key, expected in (
        ("parser_identity", PARSER_IDENTITY),
        ("normalizer_identity", NORMALIZER_IDENTITY),
        ("mapping_identity", MAPPING_IDENTITY),
    ):
        if context.config.settings.get(key) != expected:
            raise ValueError(f"profile-data {key} is invalid")


def _job_run_id(job_ctx: Any) -> str:
    return str(getattr(job_ctx, "run_id", None) or Path(job_ctx.run_root).name)


def _job_output_dir(job_ctx: Any, artifact_spec: Any, *, instance: str = "default") -> Path:
    if hasattr(job_ctx, "output_dir"):
        return job_ctx.output_dir(artifact_spec, instance=instance)
    inst = instance or "default"
    attempt_root = getattr(job_ctx, "attempt_root", None)
    if inst == "default" and isinstance(attempt_root, Path):
        base = attempt_root
    else:
        attempt_id = str(getattr(job_ctx, "attempt_id", None) or "attempt_0001")
        base = Path(job_ctx.run_root) / "jobs" / artifact_spec.job / inst / attempt_id
    out = base / "out" / artifact_spec.name
    out.mkdir(parents=True, exist_ok=True)
    return out


def _job_output_file(
    job_ctx: Any, artifact_spec: Any, filename: str, *, instance: str = "default"
) -> Path:
    if hasattr(job_ctx, "output_file"):
        return job_ctx.output_file(artifact_spec, filename, instance=instance)
    target = _job_output_dir(job_ctx, artifact_spec, instance=instance) / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    return target


def _job_open_sqlite(
    job_ctx: Any, artifact_spec: Any, filename: str, *, instance: str = "default"
) -> Path:
    if hasattr(job_ctx, "open_sqlite_output"):
        return job_ctx.open_sqlite_output(artifact_spec, filename, instance=instance)
    return _job_output_file(job_ctx, artifact_spec, filename, instance=instance)


def _job_write_json(
    job_ctx: Any, artifact_spec: Any, filename: str, payload: Any, *, instance: str = "default"
) -> Path:
    if hasattr(job_ctx, "write_json"):
        return job_ctx.write_json(artifact_spec, filename, payload, instance=instance)
    target = _job_output_file(job_ctx, artifact_spec, filename, instance=instance)
    atomic_json(target, payload)
    return target


def _job_write_bytes(
    job_ctx: Any, artifact_spec: Any, filename: str, payload: bytes, *, instance: str = "default"
) -> Path:
    if hasattr(job_ctx, "write_bytes"):
        return job_ctx.write_bytes(artifact_spec, filename, payload, instance=instance)
    from appsec_review.storage import atomic_bytes

    target = _job_output_file(job_ctx, artifact_spec, filename, instance=instance)
    atomic_bytes(target, payload)
    return target


def _job_record_gap(
    job_ctx: Any, gap: Mapping[str, Any], *, unit_id: str | None = None
) -> None:
    if hasattr(job_ctx, "record_gap"):
        job_ctx.record_gap(gap, unit_id=unit_id)


def _try_stage_prior_shard(
    run_root: Path,
    target_path: Path,
    fingerprint: str,
) -> Path | None:
    prior_attempt = resolve_current_attempt(run_root, "job_profile_data", "default")
    if prior_attempt is None:
        return None
    candidate = prior_attempt / "out" / PROFILE_DATA.name / f"{fingerprint}.sqlite"
    try:
        if candidate.resolve() == target_path.resolve():
            return None
        st = candidate.lstat()
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return None
    try:
        stage_readonly_artifact(candidate, target_path, run_root=run_root)
    except (OSError, ProfileIntegrityError):
        return None
    return target_path


def build_job() -> Job:
    def load(unit: UnitContext) -> Mapping[str, Any]:
        run_root = unit.job.run_root
        with _run_validation_scope(run_root):
            catalog_handoff_sha, catalog_fingerprint, catalog_manifest = (
                _load_catalog_identity(run_root)
            )
            if (
                catalog_fingerprint is not None
                and catalog_fingerprint != unit.job.source_fingerprint
            ):
                raise ProfileIntegrityError(
                    "target catalog differs from the accepted target snapshot"
                )
            language = (
                load_accepted_language_build(run_root)
                if _has_language_build(run_root)
                else None
            )
            slim_receipts = (
                [
                    _slim_profile_receipt(item)
                    for item in language.get("receipts", ())
                    if isinstance(item, Mapping)
                ]
                if language is not None
                else []
            )
            has_any_candidates = any(item["artifacts"] for item in slim_receipts)
            artifacts = (
                (
                    load_accepted_artifact_index(run_root)
                    if has_any_candidates
                    else _load_artifact_index_fast(run_root)
                )
                if _has_artifact_indexing(run_root)
                else None
            )
            for value, label in (
                (language, "language-build"),
                (artifacts, "artifact-indexing"),
            ):
                if (
                    value is not None
                    and value.get("source_fingerprint") != unit.job.source_fingerprint
                ):
                    raise ProfileIntegrityError(
                        f"{label} differs from the accepted target snapshot"
                    )
            load_gaps: list[str] = []
            upstream_handoffs: dict[str, str] = {"job_target_catalog": catalog_handoff_sha}
            if language is not None:
                upstream_handoffs["job_language_build"] = language[
                    "language_build_handoff_sha256"
                ]
            else:
                load_gaps.append(
                    f"language_build_unavailable: {missing_producer_reason(unit.job, 'job_language_build')}"
                )
            if artifacts is not None:
                upstream_handoffs["job_artifact_indexing"] = artifacts["handoff_sha256"]
                upstream_manifest = artifacts["index_manifest"]
            else:
                load_gaps.append(
                    f"artifact_indexing_unavailable: {missing_producer_reason(unit.job, 'job_artifact_indexing')}"
                )
                upstream_manifest = _fallback_upstream_manifest(unit, catalog_manifest)
            applicable_receipts = [
                item
                for item in slim_receipts
                if item["artifacts"]
                or str(item.get("terminal_status") or "").upper() not in _SKIPPED_BUILD_STATUSES
            ]
            return {
                "receipts": applicable_receipts,
                "upstream_handoffs": upstream_handoffs,
                "upstream_manifest": upstream_manifest,
                "gaps": load_gaps,
                **({"terminal_status": "NOT_APPLICABLE"} if not applicable_receipts and not load_gaps else {}),
            }

    def normalize(unit: UnitContext) -> Mapping[str, Any]:
        with _run_validation_scope(unit.job.run_root):
            loaded = unit.output("load.accepted_inputs")
            result = ingest_profile_artifacts(
                unit.job.run_root,
                loaded["receipts"],
                bounds=_settings(unit),
            )
            if not result["units"] and not result["gaps"] and not loaded.get("gaps"):
                return {**result, "terminal_status": "NOT_APPLICABLE"}
            return result

    def index(unit: UnitContext) -> Mapping[str, Any]:
        run_root = unit.job.run_root
        with _run_validation_scope(run_root):
            loaded = unit.output("load.accepted_inputs")
            normalized = unit.output("normalize.profile_data")
            upstream_identity = loaded["upstream_manifest"]
            has_profile_reports = any(value.get("reports") for value in normalized["units"])
            prior_path = _safe_file(run_root, upstream_identity, "artifact-index manifest")
            _sync_manifest_and_shards_stat_guard(run_root, prior_path)
            prior, _ = (
                load_verified_manifest(run_root, prior_path, str(upstream_identity["sha256"]))
                if has_profile_reports
                else _load_verified_manifest_zero_input(
                    run_root, prior_path, str(upstream_identity["sha256"])
                )
            )
            _record_manifest_stat_guards(run_root, prior_path, prior)
            existing = [
                IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))})
                for raw in prior["indexes"]
                if not (
                    raw["name"] == "analysis"
                    and str(raw.get("shard_id", "")).startswith("profile-data-")
                )
            ]
            current: list[IndexIdentity] = []
            for value in normalized["units"]:
                producer_artifacts = [
                    {
                        "build_unit_id": value["build_unit_id"],
                        "normalized_sha256": hashlib.sha256(canonical_json(value)).hexdigest(),
                    },
                    *(
                        {"path": item.get("path"), "sha256": item.get("sha256")}
                        for item in value["reports"]
                    ),
                ]
                fingerprint = index_fingerprint(
                    name="analysis",
                    target_snapshot=unit.job.source_fingerprint,
                    producer_artifacts=producer_artifacts,
                    tool_identity={"producer": "accepted-profile-data"},
                    parser_identity=PARSER_IDENTITY,
                    normalizer_identity=NORMALIZER_IDENTITY,
                    mapping_identity=MAPPING_IDENTITY,
                    upstream_manifests=(str(upstream_identity["sha256"]),),
                )
                shard_id = f"profile-data-{value['build_unit_id']}"
                path = _job_open_sqlite(unit.job, PROFILE_DATA, f"{fingerprint}.sqlite")
                if not path.exists():
                    _try_stage_prior_shard(run_root, path, fingerprint)
                if path.exists():
                    sha = IndexBuilder(
                        path,
                        name="analysis",
                        fingerprint=fingerprint,
                        target_snapshot=unit.job.source_fingerprint,
                        shard_id=shard_id,
                    ).attest_existing()
                    _remember_file_digest(run_root, path, sha)
                else:
                    builder = IndexBuilder(
                        path,
                        name="analysis",
                        fingerprint=fingerprint,
                        target_snapshot=unit.job.source_fingerprint,
                        shard_id=shard_id,
                    )
                    for row in value["rows"]:
                        native = {
                            key: row.get(key)
                            for key in (
                                "build_unit_id",
                                "report_path",
                                "report_sha256",
                                "symbol",
                                "event",
                                "module",
                                "source",
                                "line",
                                "cost_kind",
                                "callsite_symbol",
                                "callsite_source",
                                "callsite_line",
                            )
                        }
                        identity = LogicalIdentity.derive(
                            EntityKind.HOTSPOT, unit.job.source_fingerprint, native
                        )
                        builder.add_entity(
                            EntityRecord(
                                identity,
                                json.dumps(native, sort_keys=True),
                                str(row["symbol"]),
                                f"profile hotspot {row['symbol']} rank {row['hotness_rank']}",
                                row,
                            )
                        )
                    builder.add_coverage(
                        f"profile-data:{value['build_unit_id']}",
                        value["coverage_state"],
                        "; ".join(value["gaps"][:10])[:1000] or None,
                    )
                    sha = builder.build()
                    _remember_file_digest(run_root, path, sha)
                current.append(
                    IndexIdentity(
                        "analysis",
                        "appsec-review/retrieval-index/2",
                        sha,
                        fingerprint,
                        _relative_to_run(run_root, path),
                        {
                            "job": "job_profile_data",
                            "unit": unit.unit_id,
                            "parser_identity": PARSER_IDENTITY,
                            "normalizer_identity": NORMALIZER_IDENTITY,
                            "mapping_identity": MAPPING_IDENTITY,
                            "semantics": SEMANTICS,
                        },
                        tuple(value["gaps"]),
                        shard_id,
                    )
                )
            manifest_path = _job_output_file(
                unit.job, PROFILE_DATA_HANDOFF, "index-manifest.json"
            )
            write_manifest(
                manifest_path,
                run_id=_job_run_id(unit.job),
                target_snapshot=unit.job.source_fingerprint,
                target_root=(
                    getattr(unit.job, "target_root", None)
                    or getattr(unit.job, "repository_root", None)
                    or Path()
                ),
                indexes=(*existing, *current),
                upstream_manifests=(upstream_identity,),
            )
            manifest_sha = _observed_file_digest(run_root, manifest_path)
            verified_doc, _ = (
                load_verified_manifest(run_root, manifest_path, manifest_sha)
                if has_profile_reports
                else _load_verified_manifest_zero_input(run_root, manifest_path, manifest_sha)
            )
            _record_manifest_stat_guards(run_root, manifest_path, verified_doc)
            gaps = list(dict.fromkeys([*loaded.get("gaps", ()), *normalized["gaps"]]))
            return {
                "indexes": [asdict(item) for item in current],
                "index_manifest": _artifact(unit, manifest_path, known_sha256=manifest_sha),
                "gaps": gaps,
                **({"terminal_status": "NOT_APPLICABLE"} if not normalized["units"] and not gaps else {}),
            }

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        with _run_validation_scope(unit.job.run_root):
            loaded = unit.output("load.accepted_inputs")
            normalized = unit.output("normalize.profile_data")
            indexed = unit.output("index.profile_data")
            gaps = list(dict.fromkeys([*loaded.get("gaps", ()), *normalized["gaps"]]))
            document = {
                "schema": PROFILE_DATA_HANDOFF_SCHEMA,
                "source_fingerprint": unit.job.source_fingerprint,
                "upstream_handoff_sha256": loaded["upstream_handoffs"],
                "parser_identity": PARSER_IDENTITY,
                "normalizer_identity": NORMALIZER_IDENTITY,
                "mapping_identity": MAPPING_IDENTITY,
                "semantics": SEMANTICS,
                "interpretation": normalized["interpretation"],
                "build_units": normalized["units"],
                "gaps": gaps,
                "index_manifest": indexed["index_manifest"],
            }
            path = _job_write_json(
                unit.job, PROFILE_DATA_HANDOFF, "accepted-profile-data.json", document
            )
            artifact = _artifact(unit, path)
            for gap in gaps:
                _job_record_gap(
                    unit.job,
                    {"code": "profile_data_gap", "message": str(gap)},
                    unit_id=unit.unit_id,
                )
            return {
                "schema": PROFILE_DATA_HANDOFF_SCHEMA,
                "artifact": artifact,
                "index_manifest": indexed["index_manifest"],
                "item_count": sum(len(value["rows"]) for value in normalized["units"]),
                "gaps": gaps,
                "terminal_status": (
                    "COMPLETED_WITH_GAPS"
                    if gaps
                    else "SUCCEEDED"
                    if normalized["units"]
                    else "NOT_APPLICABLE"
                ),
            }

    units = (
        Unit("load.accepted_inputs", load),
        Unit("normalize.profile_data", normalize, ("load.accepted_inputs",)),
        Unit("index.profile_data", index, ("load.accepted_inputs", "normalize.profile_data")),
        Unit(
            "acceptance.publish_handoff",
            publish,
            ("load.accepted_inputs", "normalize.profile_data", "index.profile_data"),
        ),
    )
    executor = UnitExecutor(units)

    def execute(context: JobContext) -> Mapping[str, Any]:
        with _run_validation_scope(context.run_root):
            return executor.execute(context)

    def transform_result(_context: JobContext, result: Mapping[str, Any]) -> Mapping[str, Any]:
        pub = (result.get("outputs") or {}).get("acceptance.publish_handoff")
        if (
            isinstance(pub, Mapping)
            and pub.get("terminal_status") == "NOT_APPLICABLE"
            and result.get("status") == "SUCCEEDED"
        ):
            return {**result, "terminal_status": "NOT_APPLICABLE"}
        return result

    implementation = None
    return Job(
        "job_profile_data",
        "profile_data",
        execute,
        input_validators=(_validate_config,),
        schema_identity=PROFILE_DATA_HANDOFF_SCHEMA,
        implementation_identity=implementation,
        validation_identity=implementation,
        units=units,
        result_transform=transform_result,
        produces=PRODUCES,
        strict_gaps=False,
        consumes=CONSUMES,
        target_access=TargetAccess.CHECKOUT,
        schedule_after=("job_artifact_indexing",),
    )


def load_accepted_profile_data(run_root: Path) -> Mapping[str, Any]:
    """Load and integrity-check the accepted profile document and its immutable index manifest."""
    root = Path(run_root)
    with _run_validation_scope(root):
        summary_inputs = [
            item
            for item in resolve_artifact_inputs(root, replace(PROFILE_DATA_HANDOFF, optional=True))
            if item.path.name != "index-manifest.json"
        ]
        if summary_inputs:
            summary_path = summary_inputs[-1].path
            handoff_sha = _observed_file_digest(root, summary_path)
            validation = current_validation(root)
            doc_cache_key = ("profile-data-doc", os.path.realpath(summary_path), handoff_sha)
            cached_doc = validation.records.get(doc_cache_key) if validation is not None else None
            if isinstance(cached_doc, Mapping):
                document = cached_doc
            else:
                try:
                    document = json.loads(summary_path.read_text(encoding="utf-8"))
                except (OSError, ValueError) as exc:
                    raise ProfileIntegrityError("profile-data publication is unavailable") from exc
                if validation is not None and isinstance(document, Mapping):
                    validation.records[doc_cache_key] = document
            manifest = document.get("index_manifest") if isinstance(document, Mapping) else None
            if not isinstance(manifest, Mapping):
                raise ProfileIntegrityError("profile-data publication is unavailable")
        else:
            pointer = accepted_handoff(root, "job_profile_data")
            if pointer is None:
                raise ProfileIntegrityError("accepted job_profile_data handoff is required")
            handoff, handoff_sha = pointer.handoff, pointer.sha256
            published = handoff.get("outputs", {}).get("acceptance.publish_handoff", {})
            identity = published.get("artifact") if isinstance(published, Mapping) else None
            manifest = published.get("index_manifest") if isinstance(published, Mapping) else None
            if not isinstance(identity, Mapping) or not isinstance(manifest, Mapping):
                raise ProfileIntegrityError("profile-data publication is unavailable")
            artifacts = handoff.get("artifacts", ())
            for expected in (identity, manifest):
                if not any(
                    item.get("path") == expected.get("path")
                    and item.get("sha256") == expected.get("sha256")
                    for item in artifacts
                    if isinstance(item, Mapping)
                ):
                    raise ProfileIntegrityError("profile-data publication is not bound to its handoff")
            summary_file = _safe_file(root, identity, "profile-data handoff")
            validation = current_validation(root)
            doc_cache_key = (
                "profile-data-doc",
                os.path.realpath(summary_file),
                str(identity["sha256"]),
            )
            cached_doc = validation.records.get(doc_cache_key) if validation is not None else None
            if isinstance(cached_doc, Mapping):
                document = cached_doc
            else:
                try:
                    document = json.loads(summary_file.read_text(encoding="utf-8"))
                except (OSError, ValueError) as exc:
                    raise ProfileIntegrityError("profile-data publication is unavailable") from exc
                if validation is not None and isinstance(document, Mapping):
                    validation.records[doc_cache_key] = document
        if (
            not isinstance(document, Mapping)
            or document.get("schema") != PROFILE_DATA_HANDOFF_SCHEMA
            or document.get("semantics") != SEMANTICS
        ):
            raise ProfileIntegrityError("profile-data handoff schema or semantics is unsupported")
        manifest_path = _safe_file(root, manifest, "profile-data manifest")
        _sync_manifest_and_shards_stat_guard(root, manifest_path)
        try:
            manifest_doc, _ = load_verified_manifest(
                root, manifest_path, str(manifest["sha256"])
            )
        except ValueError as exc:
            raise ProfileIntegrityError(f"profile-data manifest identity changed: {exc}") from exc
        _record_manifest_stat_guards(root, manifest_path, manifest_doc)
        return {**document, "handoff_sha256": handoff_sha}
