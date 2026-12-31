"""Generic, bounded ingestion of test coverage emitted by accepted builds.

This producer never executes target tests and never scans an unbounded target tree. Candidate files
must be enumerated and hash-bound in an accepted language-build receipt (or explicitly discovered
with pre-hash filename/extension/size filtering). Accepted upstream artifacts, manifests, and
SQLite shards reuse mode+stat+ctime-guarded digests within ``validation_scope(run_root)``.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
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
    SOURCE_FILES,
    TARGET_ARTIFACT_INPUTS,
    TARGET_DOCUMENTS,
    TEST_COVERAGE,
    TEST_COVERAGE_HANDOFF,
)
from appsec_review.jobs.engineering_contracts import TEST_COVERAGE_HANDOFF_SCHEMA
from appsec_review.jobs.job_artifact_indexing import load_accepted_artifact_index
from appsec_review.jobs.job_language_build import load_accepted_language_build
from appsec_review.jobs.job_language_build.node import is_coverage_exchange_path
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

from .parsers import (
    CoverageDocument,
    CoverageFile,
    CoverageTotals,
    _llvm_from_root,
    parse_coverage,
)

PRODUCES = (TEST_COVERAGE, TEST_COVERAGE_HANDOFF)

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
    "normalize": ("coverage",),
    "index": ("coverage",),
    "acceptance": ("publish_handoff",),
}
PARSER_IDENTITY = "appsec-review/test-coverage-parsers/1"
NORMALIZER_IDENTITY = "appsec-review/test-coverage-normalizer/1"
MAPPING_IDENTITY = "appsec-review/test-coverage-source-binding/1"

_DEFAULT_FILE_SHA256 = file_sha256
_DEFAULT_ACCEPTED_HANDOFF = accepted_handoff
_DEFAULT_PARSE_COVERAGE = parse_coverage
_DEFAULT_LOAD_ACCEPTED_ARTIFACT_INDEX = load_accepted_artifact_index
_DEFAULT_LOAD_ACCEPTED_CATALOG = load_accepted_catalog
_SKIPPED_BUILD_STATUSES = frozenset({"NOT_APPLICABLE", "SKIPPED_NA", "SKIPPED_POLICY"})
_PRUNED_DISCOVERY_DIRS = frozenset({".git", ".hg", ".svn", "__pycache__"})
_COVERAGE_INDEX_SELECTION = IndexSelection((("job_test_coverage", "analysis"),))
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ZERO_TOTALS_DICT = CoverageTotals().as_dict()
_UNSET = object()


class CoverageIntegrityError(ValueError):
    """An accepted identity changed or escaped the run boundary."""


@dataclass(frozen=True, slots=True)
class CoverageBounds:
    max_artifacts: int = 256
    max_artifact_bytes: int = 32 * 1024 * 1024
    max_rows_per_artifact: int = 250_000
    max_files_per_artifact: int = 50_000
    max_path_candidates: int = 20

    def __post_init__(self) -> None:
        if any(value < 1 for value in asdict(self).values()):
            raise ValueError("test-coverage bounds must be positive")

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "CoverageBounds":
        return cls(**{field: int(value[field]) for field in asdict(cls()) if field in value})


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_RE.fullmatch(value))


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
    validation.records[("cov-bypass-snapshot", str(real_path))] = True
    for rkey in [
        k
        for k in validation.records
        if isinstance(k, tuple) and k and k[0] in {"shard", "manifest", "test-coverage-doc"}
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
    path_key = ("cov-path-guard", real_str)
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
    ino_key = ("cov-ino-guard", f"{st.st_dev}:{st.st_ino}")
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
        or validation.records.get(("cov-bypass-snapshot", real_str))
        or (validation.snapshot is not None and (mode_val & 0o222) != 0)
    )
    return real_path, st, alias, mode_val, guard, bypass_snapshot


def _record_validation_guard(
    validation: ValidationContext,
    real_path: Path,
    st: os.stat_result,
    guard: tuple[int, int, int, int, int, int],
) -> None:
    validation.records[("cov-path-guard", str(real_path))] = guard
    validation.records[("cov-ino-guard", f"{st.st_dev}:{st.st_ino}")] = guard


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
    label: str = "coverage artifact",
) -> str:
    if not _is_hex64(expected):
        raise CoverageIntegrityError(f"{label} identity changed")
    try:
        st_check = path.lstat()
    except OSError as exc:
        raise CoverageIntegrityError(f"{label} is unavailable or outside the run") from exc
    if stat.S_ISLNK(st_check.st_mode) or not stat.S_ISREG(st_check.st_mode):
        raise CoverageIntegrityError(f"{label} is unavailable or outside the run")
    resolved_ctx = _resolve_active_validation(path, run_root)
    if resolved_ctx is None:
        actual = _compute_file_sha256(path)
        if actual != expected:
            raise CoverageIntegrityError(f"{label} identity changed")
        return actual
    eff_root, validation = resolved_ctx
    with validation.lock:
        synced = _sync_validation_guard(validation, path)
        if synced is None:
            raise CoverageIntegrityError(f"{label} is unavailable or outside the run")
        real_path, st, alias, _mode_val, guard, bypass_snapshot = synced
        hkey = (real_path, expected)
        if hkey in validation.hashes and validation.aliases.get(alias) == expected:
            _record_validation_guard(validation, real_path, st, guard)
            return expected
        cached_alias = validation.aliases.get(alias)
        if cached_alias is not None:
            if cached_alias != expected:
                raise CoverageIntegrityError(f"{label} identity changed")
            validation.hashes[hkey] = expected
            _record_validation_guard(validation, real_path, st, guard)
            return expected
        if not bypass_snapshot and not _is_custom_sha256():
            try:
                digest = verified_digest(eff_root, real_path, expected)
            except ValueError as exc:
                raise CoverageIntegrityError(f"{label} identity changed") from exc
        else:
            digest = _compute_file_sha256(path)
            if digest != expected:
                raise CoverageIntegrityError(f"{label} identity changed")
        try:
            cur = path.lstat()
        except OSError as exc:
            raise CoverageIntegrityError(f"{label} is unavailable or outside the run") from exc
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
        validation.records.pop(("cov-bypass-snapshot", str(real_path)), None)
        _record_validation_guard(validation, real_path, st, guard)


def stage_readonly_artifact(
    source: Path,
    destination: Path,
    *,
    run_root: Path | None = None,
) -> bool:
    """Stage an immutable coverage/shard artifact via ``os.link`` with ``copyfile`` fallback.

    Returns ``True`` when hard-linked (zero-copy) and ``False`` when copied (cross-device or
    unsealed writable source).
    """
    try:
        st = source.lstat()
    except OSError as exc:
        raise CoverageIntegrityError(f"cannot stage unavailable coverage artifact: {source}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise CoverageIntegrityError(f"cannot stage symbolic or non-regular coverage artifact: {source}")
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


def discover_coverage_candidates(
    run_root: Path,
    workspace_dir: Path,
    *,
    bounds: CoverageBounds = CoverageBounds(),
    artifact_origin: str = "build-output",
) -> tuple[list[dict[str, Any]], list[str]]:
    """Walk ``workspace_dir`` pre-filtering by coverage filename/extension and byte bound BEFORE hashing."""
    if artifact_origin not in {"accepted-input", "build-output"}:
        raise CoverageIntegrityError(f"coverage discovery has invalid artifact origin: {artifact_origin}")
    resolved_run = Path(run_root).resolve()
    if workspace_dir.is_symlink():
        raise CoverageIntegrityError("coverage workspace is unavailable or outside the run")
    resolved_ws = Path(workspace_dir).resolve()
    if resolved_run not in resolved_ws.parents or not resolved_ws.is_dir():
        raise CoverageIntegrityError("coverage workspace is unavailable or outside the run")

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
                if not is_coverage_exchange_path(rel_ws):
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
                f"artifact_count_truncation: retained {bounds.max_artifacts} of {len(matched_files)} coverage artifacts"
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
                    "kind": "test-coverage",
                    "artifact_origin": artifact_origin,
                }
            )
    return candidates, gaps


def _verified_run_path(run_root: Path, identity: Mapping[str, Any], label: str) -> tuple[Path, str]:
    try:
        candidate = safe_path(run_root, str(identity.get("path", "")))
    except ValueError as exc:
        raise CoverageIntegrityError(f"{label} is unavailable or outside the run") from exc
    if candidate.is_symlink():
        raise CoverageIntegrityError(f"{label} is unavailable or outside the run")
    resolved = candidate.resolve()
    if Path(run_root).resolve() not in resolved.parents or resolved.is_symlink() or not resolved.is_file():
        raise CoverageIntegrityError(f"{label} is unavailable or outside the run")
    expected = identity.get("sha256")
    if not _is_hex64(expected):
        raise CoverageIntegrityError(f"{label} identity changed")
    return resolved, str(expected)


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
    """Load accepted artifact-indexing summary without hashing all upstream SQLite shards on zero coverage inputs."""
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
                raise CoverageIntegrityError("artifact-indexing publication is unavailable")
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
            run_root, path, expected_sha256, selection=_COVERAGE_INDEX_SELECTION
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


def _load_catalog_files(
    run_root: Path,
) -> tuple[list[Mapping[str, Any]], str, Mapping[str, str], str | None, Mapping[str, Any] | None]:
    with _run_validation_scope(run_root):
        try:
            catalog_data = load_accepted_catalog(run_root)
        except (ValueError, KeyError, TypeError) as exc:
            raise CoverageIntegrityError(f"accepted job_target_catalog output is invalid: {exc}") from exc
        files = list(catalog_data.get("files", ()))
        hashes: dict[str, str] = {}
        for item in files:
            if (
                not isinstance(item, Mapping)
                or not isinstance(item.get("path"), str)
                or not _is_hex64(str(item.get("sha256", "")))
            ):
                raise CoverageIntegrityError("target source inventory contains an invalid row")
            if item["path"] in hashes:
                raise CoverageIntegrityError("target source inventory contains a duplicate path")
            hashes[item["path"]] = str(item["sha256"])
        catalog_manifest = _resolve_catalog_manifest(run_root)
        fingerprint = catalog_data.get("source_fingerprint")
        return (
            files,
            str(catalog_data["catalog_handoff_sha256"]),
            hashes,
            (str(fingerprint) if fingerprint is not None else None),
            catalog_manifest,
        )


def _load_catalog_identity_without_files(
    run_root: Path,
) -> tuple[str, str | None, Mapping[str, Any] | None]:
    """Verify accepted job_target_catalog identity without building a source-hash table when 0 coverage inputs exist."""
    if (
        _has_custom_accepted_handoff()
        or load_accepted_catalog is not _DEFAULT_LOAD_ACCEPTED_CATALOG
        or (Path(run_root) / "data" / "jobs" / "job_target_catalog" / "latest.json").is_file()
    ):
        _files, sha, _hashes, fp, manifest = _load_catalog_files(run_root)
        return sha, fp, manifest
    with _run_validation_scope(run_root):
        accepted = accepted_handoff(run_root, "job_target_catalog")
        if accepted is None:
            raise CoverageIntegrityError("accepted job_target_catalog output is invalid: unavailable")
        resolved_docs = resolve_artifact_inputs(run_root, replace(CATALOG_DOCUMENTS, optional=True))
        catalog_entry = next(
            (item for item in resolved_docs if item.path.name in {"target-catalog.json", "catalog.json"}),
            None,
        )
        if catalog_entry is None:
            _files, sha, _hashes, fp, manifest = _load_catalog_files(run_root)
            return sha, fp, manifest
        try:
            catalog_doc = catalog_entry.read_json()
        except (OSError, ValueError) as exc:
            raise CoverageIntegrityError(f"accepted job_target_catalog output is invalid: {exc}") from exc
        if not isinstance(catalog_doc, Mapping) or catalog_doc.get("schema") != "appsec-review/target-catalog/1":
            raise CoverageIntegrityError("accepted job_target_catalog output is invalid: target catalog schema is unsupported")
        fingerprint = catalog_doc.get("source_fingerprint")
        return (
            str(accepted.sha256),
            (str(fingerprint) if fingerprint is not None else None),
            _resolve_catalog_manifest(run_root),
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
            raise CoverageIntegrityError("upstream index manifest is unavailable")
        path = _safe_file(unit.job.run_root, catalog_manifest, "target catalog manifest")
        _sync_manifest_and_shards_stat_guard(unit.job.run_root, path)
        doc, _ = load_verified_manifest(unit.job.run_root, path, str(catalog_manifest["sha256"]))
        _record_manifest_stat_guards(unit.job.run_root, path, doc)
        return dict(catalog_manifest)


def _format_and_parsed(path: str, data: bytes) -> tuple[str | None, Any]:
    name = PurePosixPath(path.replace("\\", "/")).name.lower()
    prefix = data[:4096].lstrip()
    if name.endswith((".info", ".lcov")) or name == "lcov" or prefix.startswith((b"TN:", b"SF:")):
        return "lcov", _UNSET
    if prefix.startswith((b"{", b"[")):
        try:
            value = json.loads(data.decode("utf-8-sig", errors="strict"))
        except (UnicodeError, json.JSONDecodeError):
            return ("llvm" if name.endswith(".json") else None), _UNSET
        if isinstance(value, Mapping) and isinstance(value.get("data"), list) and "type" in value:
            return "llvm", value
        return None, _UNSET
    lowered = prefix.lower()
    if b"<coverage" in lowered:
        return "cobertura", _UNSET
    if b"<report" in lowered and (b"jacoco" in lowered or name.startswith("jacoco")):
        return "jacoco", _UNSET
    return None, _UNSET


def _format(path: str, data: bytes) -> str | None:
    fmt, _ = _format_and_parsed(path, data)
    return fmt


def _is_candidate(artifact: Mapping[str, Any]) -> bool:
    path = str(artifact.get("workspace_path") or artifact.get("path") or "").replace("\\", "/")
    kind = str(artifact.get("kind", "")).lower()
    return is_coverage_exchange_path(path) or "coverage" in kind


def _slim_coverage_receipt(receipt: Mapping[str, Any]) -> dict[str, Any]:
    candidates = [
        dict(item)
        for item in receipt.get("artifacts", ())
        if isinstance(item, Mapping) and _is_candidate(item)
    ]
    return {
        "build_unit_id": receipt.get("build_unit_id", ""),
        "family": receipt.get("family", ""),
        "root": receipt.get("root", "."),
        "terminal_status": receipt.get("terminal_status"),
        "artifacts": candidates,
    }


def _normalize_report_path(value: str) -> str:
    raw = value.strip().replace("\\", "/")
    if raw.startswith("file://"):
        raw = raw[7:]
    raw = re.sub(r"^[A-Za-z]:", "", raw).lstrip("/")
    return PurePosixPath(raw).as_posix()


@dataclass(slots=True)
class CatalogPathIndex:
    """Reusable suffix index over an accepted target catalog path mapping."""

    hashes: Mapping[str, str]
    _by_suffix: dict[str, tuple[str, ...]] | None = None

    @classmethod
    def from_hashes(cls, catalog_hashes: Mapping[str, str]) -> "CatalogPathIndex":
        index = cls(hashes=catalog_hashes)
        _ = index.by_suffix
        return index

    @property
    def by_suffix(self) -> Mapping[str, tuple[str, ...]]:
        if self._by_suffix is None:
            suffixes: dict[str, list[str]] = defaultdict(list)
            for path in sorted(self.hashes):
                pos = path.find("/")
                while pos != -1:
                    suffixes[path[pos + 1 :]].append(path)
                    pos = path.find("/", pos + 1)
            self._by_suffix = {suffix: tuple(paths) for suffix, paths in suffixes.items()}
        return self._by_suffix


def bind_coverage_paths(
    document: CoverageDocument,
    catalog_hashes: Mapping[str, str],
    *,
    build_root: str = ".",
    max_path_candidates: int = 20,
    catalog_index: CatalogPathIndex | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Bind producer paths to exactly one accepted catalog path and SHA-256 identity."""
    if not document.files:
        return [], []
    rows: list[dict[str, Any]] = []
    bound_by_path: dict[str, tuple[int, Any]] = {}
    gaps: list[str] = []
    index: CatalogPathIndex | None = (
        catalog_index if catalog_index is not None and catalog_index.hashes is catalog_hashes else None
    )
    normalized_root = "" if build_root in {"", "."} else build_root.strip("/").replace("\\", "/")
    for item in document.files:
        normalized = _normalize_report_path(item.source_path)
        direct = [normalized]
        if normalized_root:
            if normalized.startswith(normalized_root + "/"):
                direct.append(normalized[len(normalized_root) + 1 :])
            else:
                direct.append(f"{normalized_root}/{normalized}")
        exact = [path for path in direct if path in catalog_hashes]
        if exact:
            matches = sorted(set(exact))
            total_matches = len(matches)
        else:
            if index is None:
                index = CatalogPathIndex.from_hashes(catalog_hashes)
            matches_a = index.by_suffix.get(normalized, ())
            matches_b: list[str] = []
            pos = normalized.find("/")
            while pos != -1:
                candidate_suffix = normalized[pos + 1 :]
                if candidate_suffix in catalog_hashes:
                    matches_b.append(candidate_suffix)
                pos = normalized.find("/", pos + 1)
            total_matches = len(matches_a) + len(matches_b)
            if not matches_b:
                matches = list(matches_a[:max_path_candidates]) if total_matches > 1 else list(matches_a)
            elif not matches_a:
                matches_b.sort()
                matches = matches_b[:max_path_candidates]
            else:
                matches = sorted((*matches_a[:max_path_candidates], *matches_b))[:max_path_candidates]
        row = {
            "producer_path": item.source_path,
            "normalized_path": normalized,
            "format": document.format,
            "totals": item.totals.as_dict(),
        }
        if total_matches == 1:
            matched_path = matches[0]
            existing = bound_by_path.get(matched_path)
            if existing is not None:
                row_idx, prev_state = existing
                if (
                    prev_state is None
                    or item._merge_state is None
                    or type(prev_state) is not type(item._merge_state)
                ):
                    raise ValueError(
                        f"overlapping source summaries cannot be unioned: {matched_path}"
                    )
                merged_state = prev_state.merge(item._merge_state)
                rows[row_idx]["totals"] = merged_state.totals().as_dict()
                if exact and rows[row_idx]["binding"] != "exact":
                    rows[row_idx]["binding"] = "exact"
                    rows[row_idx]["producer_path"] = item.source_path
                    rows[row_idx]["normalized_path"] = normalized
                bound_by_path[matched_path] = (row_idx, merged_state)
            else:
                bound_by_path[matched_path] = (len(rows), item._merge_state)
                rows.append(
                    {
                        **row,
                        "path": matched_path,
                        "file_sha256": catalog_hashes[matched_path],
                        "binding": "exact" if exact else "unique-suffix",
                        "binding_candidates": matches,
                    }
                )
        elif total_matches == 0:
            rows.append(
                {
                    **row,
                    "path": None,
                    "file_sha256": None,
                    "binding": "unresolved",
                    "binding_candidates": [],
                }
            )
            gaps.append(f"unresolved_source_path: {item.source_path}")
        else:
            retained = matches[:max_path_candidates]
            rows.append(
                {
                    **row,
                    "path": None,
                    "file_sha256": None,
                    "binding": "ambiguous",
                    "binding_candidates": retained,
                }
            )
            gaps.append(f"ambiguous_source_path: {item.source_path} matched {total_matches} catalog paths")
            if total_matches > max_path_candidates:
                gaps.append(
                    f"path_candidate_truncation: {item.source_path} retained {max_path_candidates} of {total_matches}"
                )
    return rows, gaps


def _read_bounded_coverage_bytes(
    run_root: Path,
    candidate: Mapping[str, Any],
    *,
    label: str,
    max_artifact_bytes: int,
) -> tuple[Path, bytes | None]:
    file_label = f"coverage artifact {label}"
    path, expected_sha = _verified_run_path(run_root, candidate, file_label)
    try:
        st_before = path.lstat()
    except OSError as exc:
        raise CoverageIntegrityError(f"{file_label} is unavailable or outside the run") from exc
    if not stat.S_ISREG(st_before.st_mode):
        raise CoverageIntegrityError(f"{file_label} is unavailable or outside the run")
    if st_before.st_size > max_artifact_bytes:
        return path, None
    with path.open("rb") as stream:
        st_open = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(st_open.st_mode)
            or st_open.st_ino != st_before.st_ino
            or st_open.st_dev != st_before.st_dev
        ):
            raise CoverageIntegrityError(f"{file_label} is unavailable or outside the run")
        if st_open.st_size > max_artifact_bytes:
            return path, None
        data = stream.read(max_artifact_bytes + 1)
    if len(data) > max_artifact_bytes:
        return path, None
    if hashlib.sha256(data).hexdigest() != expected_sha:
        raise CoverageIntegrityError(f"{file_label} identity changed")
    _remember_file_digest(run_root, path, expected_sha, expected_size=len(data))
    return path, data


def ingest_coverage_artifacts(
    run_root: Path,
    receipts: Sequence[Mapping[str, Any]],
    catalog_hashes: Mapping[str, str],
    *,
    bounds: CoverageBounds = CoverageBounds(),
    applicable_families: Sequence[str] = (),
) -> dict[str, Any]:
    """Normalize only coverage files enumerated by accepted build receipts."""
    allowed = frozenset(applicable_families)
    units: list[dict[str, Any]] = []
    global_gaps: list[str] = []
    catalog_index = CatalogPathIndex(catalog_hashes)
    with _run_validation_scope(run_root):
        for receipt in sorted(receipts, key=lambda item: str(item.get("build_unit_id", ""))):
            build_unit_id = str(receipt.get("build_unit_id", ""))
            family = str(receipt.get("family", ""))
            if allowed and family not in allowed:
                continue
            candidates = [
                item
                for item in receipt.get("artifacts", ())
                if isinstance(item, Mapping) and _is_candidate(item)
            ]
            status = str(receipt.get("terminal_status") or "UNKNOWN")
            if not candidates:
                if status.upper() in _SKIPPED_BUILD_STATUSES:
                    continue
                empty_gap = (
                    "missing_applicable_coverage: accepted build receipt has no coverage artifact"
                    if status in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}
                    else f"upstream_build_unavailable: accepted build receipt status is {status}"
                )
                units.append(
                    {
                        "build_unit_id": build_unit_id,
                        "family": family,
                        "root": receipt.get("root", "."),
                        "artifacts": [],
                        "files": [],
                        "totals": dict(_ZERO_TOTALS_DICT),
                        "gaps": [empty_gap],
                        "coverage_state": "unavailable",
                    }
                )
                global_gaps.append(f"{build_unit_id}: {empty_gap}")
                continue

            unit_gaps: list[str] = []
            if len(candidates) > bounds.max_artifacts:
                unit_gaps.append(
                    f"artifact_count_truncation: retained {bounds.max_artifacts} of {len(candidates)} coverage artifacts"
                )
                candidates = candidates[: bounds.max_artifacts]
            rows: list[dict[str, Any]] = []
            artifacts: list[dict[str, Any]] = []
            seen_paths: set[str] = set()
            for candidate in candidates:
                label = str(
                    candidate.get("workspace_path") or candidate.get("path") or "coverage artifact"
                )
                artifact_origin = candidate.get("artifact_origin", "build-output")
                if artifact_origin not in {"accepted-input", "build-output"}:
                    raise CoverageIntegrityError(
                        f"coverage artifact {label} has invalid artifact origin"
                    )
                _path, data = _read_bounded_coverage_bytes(
                    run_root,
                    candidate,
                    label=label,
                    max_artifact_bytes=bounds.max_artifact_bytes,
                )
                if data is None:
                    unit_gaps.append(
                        f"artifact_byte_bound: {label} exceeds {bounds.max_artifact_bytes} bytes"
                    )
                    continue
                try:
                    format_name, pre_parsed = _format_and_parsed(label, data)
                    if format_name is None:
                        unit_gaps.append(f"unsupported_coverage_format: {label}")
                        continue
                    if (
                        format_name == "llvm"
                        and pre_parsed is not _UNSET
                        and parse_coverage is _DEFAULT_PARSE_COVERAGE
                    ):
                        document = _llvm_from_root(pre_parsed, bounds.max_rows_per_artifact)
                    else:
                        document = parse_coverage(
                            data, format_name, max_rows=bounds.max_rows_per_artifact
                        )
                except CoverageIntegrityError:
                    raise
                except (ValueError, RecursionError) as exc:
                    unit_gaps.append(f"malformed_coverage: {label}: {exc}")
                    continue
                if len(document.files) > bounds.max_files_per_artifact:
                    unit_gaps.append(
                        f"coverage_file_truncation: {label} retained {bounds.max_files_per_artifact} "
                        f"of {len(document.files)} source rows"
                    )
                    document = CoverageDocument(
                        document.format,
                        document.files[: bounds.max_files_per_artifact],
                        document.gaps,
                    )
                try:
                    bound, binding_gaps = bind_coverage_paths(
                        document,
                        catalog_hashes,
                        build_root=str(receipt.get("root", ".")),
                        max_path_candidates=bounds.max_path_candidates,
                        catalog_index=catalog_index,
                    )
                except CoverageIntegrityError:
                    raise
                except ValueError as exc:
                    unit_gaps.append(f"malformed_coverage: {label}: {exc}")
                    continue
                for row in bound:
                    if row.get("path") and row["path"] in seen_paths:
                        unit_gaps.append(
                            f"overlapping_coverage_reports: {row['path']} occurs in multiple artifacts"
                        )
                    if row.get("path"):
                        seen_paths.add(str(row["path"]))
                    rows.append(
                        {
                            **row,
                            "artifact_path": candidate.get("path"),
                            "artifact_sha256": candidate.get("sha256"),
                            "artifact_origin": artifact_origin,
                        }
                    )
                unit_gaps.extend(binding_gaps)
                artifacts.append(
                    {
                        "path": candidate.get("path"),
                        "workspace_path": candidate.get("workspace_path"),
                        "sha256": candidate.get("sha256"),
                        "format": format_name,
                        "source_row_count": len(document.files),
                        "artifact_origin": artifact_origin,
                    }
                )
            bound_rows = [row for row in rows if row.get("path")]
            if not bound_rows and not unit_gaps:
                unit_gaps.append(
                    "empty_coverage_report: no catalog source files bound from coverage artifacts"
                )
            totals = CoverageTotals()
            for row in bound_rows:
                value = row["totals"]
                totals += CoverageTotals(
                    *(
                        int(value[key])
                        for key in (
                            "lines_total",
                            "lines_covered",
                            "branches_total",
                            "branches_covered",
                            "functions_total",
                            "functions_covered",
                        )
                    )
                )
            dedup_unit_gaps = list(dict.fromkeys(unit_gaps))
            units.append(
                {
                    "build_unit_id": build_unit_id,
                    "family": family,
                    "root": receipt.get("root", "."),
                    "artifacts": artifacts,
                    "files": rows,
                    "totals": totals.as_dict(),
                    "gaps": dedup_unit_gaps,
                    "coverage_state": (
                        "unavailable"
                        if not bound_rows
                        else "partial"
                        if dedup_unit_gaps
                        else "complete"
                    ),
                }
            )
            global_gaps.extend(f"{build_unit_id}: {gap}" for gap in dedup_unit_gaps)
    return {"units": units, "gaps": list(dict.fromkeys(global_gaps))}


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


def _settings(unit: UnitContext) -> tuple[CoverageBounds, tuple[str, ...]]:
    value = unit.job.config.settings
    bounds_value = value.get("bounds", {})
    if not isinstance(bounds_value, Mapping):
        raise ValueError("test-coverage bounds are invalid")
    families = value.get("applicable_families", ())
    if (
        not isinstance(families, list)
        or any(not isinstance(item, str) or not item for item in families)
        or len(families) != len(set(families))
    ):
        raise ValueError("test-coverage applicable families are invalid")
    return CoverageBounds.from_mapping(bounds_value), tuple(families)


def _validate_config(context, _result) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY):
        raise ValueError("test-coverage topology does not match central configuration")
    for step, tasks in TOPOLOGY.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"test-coverage task order mismatch: {step}")
    bounds = context.config.settings.get("bounds")
    if not isinstance(bounds, Mapping):
        raise ValueError("test-coverage bounds are required")
    CoverageBounds.from_mapping(bounds)
    for key, expected in (
        ("parser_identity", PARSER_IDENTITY),
        ("normalizer_identity", NORMALIZER_IDENTITY),
        ("mapping_identity", MAPPING_IDENTITY),
    ):
        if context.config.settings.get(key) != expected:
            raise ValueError(f"test-coverage {key} is invalid")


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
    prior_attempt = resolve_current_attempt(run_root, "job_test_coverage", "default")
    if prior_attempt is None:
        return None
    candidate = prior_attempt / "out" / TEST_COVERAGE.name / f"{fingerprint}.sqlite"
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
    except (OSError, CoverageIntegrityError):
        return None
    return target_path


def build_job() -> Job:
    def load(unit: UnitContext) -> Mapping[str, Any]:
        run_root = unit.job.run_root
        with _run_validation_scope(run_root):
            language = (
                load_accepted_language_build(run_root)
                if _has_language_build(run_root)
                else None
            )
            slim_receipts = (
                [
                    _slim_coverage_receipt(item)
                    for item in language.get("receipts", ())
                    if isinstance(item, Mapping)
                ]
                if language is not None
                else []
            )
            has_any_candidates = any(item["artifacts"] for item in slim_receipts)
            if has_any_candidates:
                _files, catalog_handoff_sha, hashes, catalog_fingerprint, catalog_manifest = (
                    _load_catalog_files(run_root)
                )
            else:
                hashes = {}
                catalog_handoff_sha, catalog_fingerprint, catalog_manifest = (
                    _load_catalog_identity_without_files(run_root)
                )
            if (
                catalog_fingerprint is not None
                and catalog_fingerprint != unit.job.source_fingerprint
            ):
                raise CoverageIntegrityError(
                    "coverage inputs disagree with the accepted target snapshot"
                )
            artifacts = (
                (
                    load_accepted_artifact_index(run_root)
                    if has_any_candidates
                    else _load_artifact_index_fast(run_root)
                )
                if _has_artifact_indexing(run_root)
                else None
            )
            if (
                language is not None
                and language.get("source_fingerprint") != unit.job.source_fingerprint
            ) or (
                artifacts is not None
                and artifacts.get("source_fingerprint") != unit.job.source_fingerprint
            ):
                raise CoverageIntegrityError(
                    "coverage inputs disagree with the accepted target snapshot"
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
                "catalog_hashes": hashes if has_any_candidates else {},
                "upstream_handoffs": upstream_handoffs,
                "upstream_manifest": upstream_manifest,
                "gaps": load_gaps,
                **({"terminal_status": "NOT_APPLICABLE"} if not applicable_receipts and not load_gaps else {}),
            }

    def normalize(unit: UnitContext) -> Mapping[str, Any]:
        with _run_validation_scope(unit.job.run_root):
            loaded = unit.output("load.accepted_inputs")
            bounds, families = _settings(unit)
            result = ingest_coverage_artifacts(
                unit.job.run_root,
                loaded["receipts"],
                loaded["catalog_hashes"],
                bounds=bounds,
                applicable_families=families,
            )
            if not result["units"] and not result["gaps"] and not loaded.get("gaps"):
                return {**result, "terminal_status": "NOT_APPLICABLE"}
            return result

    def index(unit: UnitContext) -> Mapping[str, Any]:
        run_root = unit.job.run_root
        with _run_validation_scope(run_root):
            loaded = unit.output("load.accepted_inputs")
            normalized = unit.output("normalize.coverage")
            upstream_identity = loaded["upstream_manifest"]
            has_coverage_artifacts = any(value.get("artifacts") for value in normalized["units"])
            prior_path = _safe_file(run_root, upstream_identity, "artifact-index manifest")
            _sync_manifest_and_shards_stat_guard(run_root, prior_path)
            prior, _ = (
                load_verified_manifest(run_root, prior_path, str(upstream_identity["sha256"]))
                if has_coverage_artifacts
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
                    and str(raw.get("shard_id", "")).startswith("test-coverage-")
                )
            ]
            current: list[IndexIdentity] = []
            for value in normalized["units"]:
                artifacts = [
                    {"build_unit_id": value["build_unit_id"]},
                    *(
                        {"path": item.get("path"), "sha256": item.get("sha256")}
                        for item in value["artifacts"]
                    ),
                ]
                fingerprint = index_fingerprint(
                    name="analysis",
                    target_snapshot=unit.job.source_fingerprint,
                    producer_artifacts=artifacts,
                    tool_identity={"producer": "accepted-test-coverage"},
                    parser_identity=PARSER_IDENTITY,
                    normalizer_identity=NORMALIZER_IDENTITY,
                    mapping_identity=MAPPING_IDENTITY,
                    upstream_manifests=(str(upstream_identity["sha256"]),),
                )
                shard_id = f"test-coverage-{value['build_unit_id']}"
                path = _job_open_sqlite(unit.job, TEST_COVERAGE, f"{fingerprint}.sqlite")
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
                    for row in value["files"]:
                        native = {
                            "build_unit_id": value["build_unit_id"],
                            "artifact_sha256": row["artifact_sha256"],
                            "artifact_path": row["artifact_path"],
                            "producer_path": row["producer_path"],
                            "path": row.get("path"),
                        }
                        identity = LogicalIdentity.derive(
                            EntityKind.COVERAGE_CELL, unit.job.source_fingerprint, native
                        )
                        name = str(row.get("path") or row["producer_path"])
                        builder.add_entity(
                            EntityRecord(
                                identity,
                                json.dumps(native, sort_keys=True),
                                name,
                                f"test coverage {name}",
                                {
                                    **row,
                                    "build_unit_id": value["build_unit_id"],
                                    "family": value["family"],
                                },
                            )
                        )
                    aggregate_identity = LogicalIdentity.derive(
                        EntityKind.COVERAGE_CELL,
                        unit.job.source_fingerprint,
                        {"build_unit_id": value["build_unit_id"], "aggregate": True},
                    )
                    builder.add_entity(
                        EntityRecord(
                            aggregate_identity,
                            value["build_unit_id"],
                            value["build_unit_id"],
                            f"test coverage totals for {value['build_unit_id']}",
                            {
                                "build_unit_id": value["build_unit_id"],
                                "family": value["family"],
                                "totals": value["totals"],
                                "coverage_state": value["coverage_state"],
                            },
                        )
                    )
                    builder.add_coverage(
                        f"test-coverage:{value['build_unit_id']}",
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
                            "job": "job_test_coverage",
                            "unit": unit.unit_id,
                            "parser_identity": PARSER_IDENTITY,
                            "normalizer_identity": NORMALIZER_IDENTITY,
                            "mapping_identity": MAPPING_IDENTITY,
                        },
                        tuple(value["gaps"]),
                        shard_id,
                    )
                )
            manifest_path = _job_output_file(
                unit.job, TEST_COVERAGE_HANDOFF, "index-manifest.json"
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
                if has_coverage_artifacts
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
            normalized = unit.output("normalize.coverage")
            indexed = unit.output("index.coverage")
            gaps = list(dict.fromkeys([*loaded.get("gaps", ()), *normalized["gaps"]]))
            totals = CoverageTotals()
            for value in normalized["units"]:
                raw = value["totals"]
                totals += CoverageTotals(
                    *(
                        int(raw[key])
                        for key in (
                            "lines_total",
                            "lines_covered",
                            "branches_total",
                            "branches_covered",
                            "functions_total",
                            "functions_covered",
                        )
                    )
                )
            document = {
                "schema": TEST_COVERAGE_HANDOFF_SCHEMA,
                "source_fingerprint": unit.job.source_fingerprint,
                "upstream_handoff_sha256": loaded["upstream_handoffs"],
                "parser_identity": PARSER_IDENTITY,
                "normalizer_identity": NORMALIZER_IDENTITY,
                "mapping_identity": MAPPING_IDENTITY,
                "build_units": normalized["units"],
                "totals": totals.as_dict(),
                "gaps": gaps,
                "index_manifest": indexed["index_manifest"],
            }
            path = _job_write_json(
                unit.job, TEST_COVERAGE_HANDOFF, "accepted-test-coverage.json", document
            )
            artifact = _artifact(unit, path)
            for gap in gaps:
                _job_record_gap(
                    unit.job,
                    {"code": "test_coverage_gap", "message": str(gap)},
                    unit_id=unit.unit_id,
                )
            return {
                "schema": TEST_COVERAGE_HANDOFF_SCHEMA,
                "artifact": artifact,
                "index_manifest": indexed["index_manifest"],
                "item_count": len(normalized["units"]),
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
        Unit("normalize.coverage", normalize, ("load.accepted_inputs",)),
        Unit("index.coverage", index, ("load.accepted_inputs", "normalize.coverage")),
        Unit(
            "acceptance.publish_handoff",
            publish,
            ("load.accepted_inputs", "normalize.coverage", "index.coverage"),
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
        "job_test_coverage",
        "test_coverage",
        execute,
        input_validators=(_validate_config,),
        schema_identity=TEST_COVERAGE_HANDOFF_SCHEMA,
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


def load_accepted_test_coverage(run_root: Path) -> Mapping[str, Any]:
    """Load and verify the immutable accepted coverage document and its full manifest."""
    root = Path(run_root)
    with _run_validation_scope(root):
        summary_inputs = [
            item
            for item in resolve_artifact_inputs(root, replace(TEST_COVERAGE_HANDOFF, optional=True))
            if item.path.name != "index-manifest.json"
        ]
        if summary_inputs:
            summary_path = summary_inputs[-1].path
            handoff_sha = _observed_file_digest(root, summary_path)
            validation = current_validation(root)
            doc_cache_key = ("test-coverage-doc", os.path.realpath(summary_path), handoff_sha)
            cached_doc = validation.records.get(doc_cache_key) if validation is not None else None
            if isinstance(cached_doc, Mapping):
                document = cached_doc
            else:
                try:
                    document = json.loads(summary_path.read_text(encoding="utf-8"))
                except (OSError, ValueError) as exc:
                    raise CoverageIntegrityError("test-coverage publication is unavailable") from exc
                if validation is not None and isinstance(document, Mapping):
                    validation.records[doc_cache_key] = document
            manifest = document.get("index_manifest") if isinstance(document, Mapping) else None
            if not isinstance(manifest, Mapping):
                raise CoverageIntegrityError("test-coverage publication is unavailable")
        else:
            pointer = accepted_handoff(root, "job_test_coverage")
            if pointer is None:
                raise CoverageIntegrityError("accepted job_test_coverage handoff is required")
            handoff, handoff_sha = pointer.handoff, pointer.sha256
            published = handoff.get("outputs", {}).get("acceptance.publish_handoff", {})
            identity = published.get("artifact") if isinstance(published, Mapping) else None
            manifest = published.get("index_manifest") if isinstance(published, Mapping) else None
            if not isinstance(identity, Mapping) or not isinstance(manifest, Mapping):
                raise CoverageIntegrityError("test-coverage publication is unavailable")
            artifacts = handoff.get("artifacts", ())
            for expected in (identity, manifest):
                if not any(
                    item.get("path") == expected.get("path")
                    and item.get("sha256") == expected.get("sha256")
                    for item in artifacts
                    if isinstance(item, Mapping)
                ):
                    raise CoverageIntegrityError("test-coverage publication is not bound to its handoff")
            summary_file = _safe_file(root, identity, "test-coverage handoff")
            validation = current_validation(root)
            doc_cache_key = (
                "test-coverage-doc",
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
                    raise CoverageIntegrityError("test-coverage publication is unavailable") from exc
                if validation is not None and isinstance(document, Mapping):
                    validation.records[doc_cache_key] = document
        if not isinstance(document, Mapping) or document.get("schema") != TEST_COVERAGE_HANDOFF_SCHEMA:
            raise CoverageIntegrityError("test-coverage handoff schema is unsupported")
        manifest_path = _safe_file(root, manifest, "test-coverage manifest")
        _sync_manifest_and_shards_stat_guard(root, manifest_path)
        try:
            manifest_doc, _ = load_verified_manifest(
                root, manifest_path, str(manifest["sha256"])
            )
        except ValueError as exc:
            raise CoverageIntegrityError(f"test-coverage manifest identity changed: {exc}") from exc
        _record_manifest_stat_guards(root, manifest_path, manifest_doc)
        return {**document, "handoff_sha256": handoff_sha}
