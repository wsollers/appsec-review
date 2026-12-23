"""Attempt-owned, budgeted GOTO/CBMC execution over verified accepted source copies."""

from collections.abc import Callable, Mapping, Sequence
from contextlib import nullcontext
import copy
from dataclasses import dataclass, field, replace
import errno
import hashlib
import math
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import shutil
import stat
import tempfile
import time
from typing import Any

from appsec_review.container_runtime import ContainerExecutor, ExecutionRequest, load_catalog
from appsec_review.container_runtime.executor import ImageUnavailableError, Mount
from appsec_review.jobs.artifacts import CBMC_RAW
from appsec_review.jobs.cpp_index_scopes import IndexScope, project_prefix
from appsec_review.signing.core import SignatureVerificationError
from appsec_review.storage import ArtifactIntegrityError, canonical_json, file_sha256
from appsec_review.storage import atomic as _storage_atomic
from appsec_review.storage import validation as _storage_validation
from appsec_review.storage.validation import (
    ValidationContext,
    current_validation,
    observed_digest,
    remember_digest,
    validation_scope,
    verified_digest,
)
from .protocol import (
    ASSUMPTIONS,
    CHECKS,
    CompilePreflight,
    CompileRejected,
    OutputRejected,
    compile_argv,
    compile_working_directory,
    function_entries,
    goto_functions_output,
    judgment,
    native_json,
    preflight_compile_row,
)

TOOL_ID = "tool-cbmc"
_ATTEMPT_TARGET_RE = re.compile(r"^attempt_[0-9]{4,}$")
_HEX64_CHARS = frozenset("0123456789abcdef")
_BINARY_BUILD_SUFFIXES = frozenset({".o", ".obj", ".a", ".so", ".dylib", ".dll", ".exe", ".pch", ".gch"})


class BudgetExhausted(RuntimeError):
    pass


class ExecutionIncomplete(RuntimeError):
    pass


_STAGEABLE_SOURCE_SUFFIXES = frozenset({
    ".c", ".h", ".cc", ".cpp", ".cxx", ".c++", ".cp",
    ".hpp", ".hh", ".hxx", ".h++", ".hp",
    ".inc", ".inl", ".ipp", ".tpp", ".tcc",
    ".def", ".tbl", ".x", ".xm", ".i", ".ii", ".xpm", ".xbm",
})
_NON_HEADER_EXTENSIONLESS_NAMES = frozenset({
    "authors", "changelog", "copying", "faq", "hacking", "howtoplay",
    "install", "license", "makefile", "news", "readme",
})


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and set(value) <= _HEX64_CHARS


def _run_validation_scope(root: Path):
    resolved = Path(root)
    return validation_scope(resolved) if resolved.is_dir() else nullcontext()


def _is_within_validation_root(validation: ValidationContext, path: Path) -> bool:
    real = os.path.realpath(path)
    return real != validation._run_root_real and real.startswith(validation._run_root_prefix)


def _resolve_active_validation(path: Path, run_root: Path | None = None) -> tuple[Path, ValidationContext] | None:
    if run_root is not None:
        val = current_validation(run_root)
        if val is not None and _is_within_validation_root(val, path):
            return val.run_root, val
        return None
    val = _storage_validation._ACTIVE.get()
    if val is not None and _is_within_validation_root(val, path):
        return val.run_root, val
    return None


def _evict_validation_entry(
    validation: ValidationContext,
    real_path: Path,
    *aliases: tuple[int, int, int, int, int],
) -> None:
    for alias in aliases:
        validation.aliases.pop(alias, None)
    for hkey in [k for k in validation.hashes if k[0] == real_path]:
        validation.hashes.pop(hkey, None)
    try:
        rel_posix = real_path.relative_to(validation.run_root).as_posix()
        for akey in [k for k in validation.admitted if k[0] == rel_posix]:
            validation.admitted.pop(akey, None)
    except ValueError:
        pass
    validation.records[("cbmc-bypass-snapshot", str(real_path))] = True
    for rkey in [
        k for k in validation.records
        if isinstance(k, tuple) and k and k[0] in {"shard", "manifest", "cbmc-admitted-shard", "cbmc-cpp-scopes"}
    ]:
        validation.records.pop(rkey, None)


def _sync_validation_guard(
    validation: ValidationContext,
    path: Path,
) -> tuple[Path, os.stat_result, tuple[int, int, int, int, int], int, tuple[int, int, int, int, int, int], bool]:
    real_path = Path(os.path.realpath(path))
    st = path.stat()
    alias = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    mode_val = stat.S_IMODE(st.st_mode)
    guard = (*alias, mode_val)
    path_key = ("cbmc-path-guard", str(real_path))
    ino_key = ("cbmc-ino-guard", f"{st.st_dev}:{st.st_ino}")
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
        or validation.records.get(("cbmc-bypass-snapshot", str(real_path)))
        or (validation.snapshot is not None and (mode_val & 0o222) != 0)
    )
    return real_path, st, alias, mode_val, guard, bypass_snapshot


def _record_validation_guard(
    validation: ValidationContext,
    real_path: Path,
    st: os.stat_result,
    guard: tuple[int, int, int, int, int, int],
) -> None:
    validation.records[("cbmc-path-guard", str(real_path))] = guard
    validation.records[("cbmc-ino-guard", f"{st.st_dev}:{st.st_ino}")] = guard


def _compute_file_sha256(path: Path) -> str:
    return _storage_atomic.file_sha256(path)


def _observed_file_digest(run_root: Path | None, path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        return _compute_file_sha256(path)
    resolved_ctx = _resolve_active_validation(path, run_root)
    if resolved_ctx is None:
        return _compute_file_sha256(path)
    eff_root, validation = resolved_ctx
    with validation.lock:
        real_path, st, alias, _mode_val, guard, bypass_snapshot = _sync_validation_guard(validation, path)
        cached = validation.aliases.get(alias)
        if cached is not None:
            _record_validation_guard(validation, real_path, st, guard)
            return cached
        custom_sha = _storage_atomic.file_sha256 is not _storage_validation.file_sha256
        if not bypass_snapshot and not custom_sha:
            digest = observed_digest(eff_root, path)
        else:
            digest = _compute_file_sha256(path)
        cur = path.stat()
        cur_alias = (cur.st_dev, cur.st_ino, cur.st_size, cur.st_mtime_ns, cur.st_ctime_ns)
        cur_mode = stat.S_IMODE(cur.st_mode)
        if cur_alias == alias and cur_mode == guard[5]:
            validation.aliases[alias] = digest
            _record_validation_guard(validation, real_path, cur, guard)
        return digest


def _verified_file_digest(
    run_root: Path | None,
    path: Path,
    expected: str,
    *,
    error_message: str = "target evidence integrity mismatch",
) -> str:
    if not _is_hex64(expected) or path.is_symlink() or not path.is_file():
        raise ValueError(error_message)
    resolved_ctx = _resolve_active_validation(path, run_root)
    if resolved_ctx is None:
        actual = _compute_file_sha256(path)
        if actual != expected:
            raise ValueError(error_message)
        return actual
    eff_root, validation = resolved_ctx
    with validation.lock:
        real_path, st, alias, _mode_val, guard, bypass_snapshot = _sync_validation_guard(validation, path)
        hkey = (real_path, expected)
        if hkey in validation.hashes:
            _record_validation_guard(validation, real_path, st, guard)
            return expected
        cached_alias = validation.aliases.get(alias)
        if cached_alias is not None:
            if cached_alias != expected:
                raise ValueError(error_message)
            validation.hashes[hkey] = expected
            _record_validation_guard(validation, real_path, st, guard)
            return expected
        custom_sha = _storage_atomic.file_sha256 is not _storage_validation.file_sha256
        if not bypass_snapshot and not custom_sha:
            try:
                digest = verified_digest(eff_root, path, expected)
            except ValueError as exc:
                raise ValueError(error_message) from exc
        else:
            digest = _compute_file_sha256(path)
            if digest != expected:
                raise ValueError(error_message)
        cur = path.stat()
        cur_alias = (cur.st_dev, cur.st_ino, cur.st_size, cur.st_mtime_ns, cur.st_ctime_ns)
        cur_mode = stat.S_IMODE(cur.st_mode)
        if cur_alias == alias and cur_mode == guard[5]:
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
    if not _is_hex64(digest) or path.is_symlink() or not path.is_file():
        return
    resolved_ctx = _resolve_active_validation(path, run_root)
    if resolved_ctx is None:
        return
    eff_root, validation = resolved_ctx
    try:
        st = path.stat()
    except OSError:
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
        validation.hashes[(real_path, digest)] = digest
        validation.records.pop(("cbmc-bypass-snapshot", str(real_path)), None)
        _record_validation_guard(validation, real_path, st, guard)


def _is_canonical_current_symlink(candidate: Path, parts: tuple[str, ...], index: int) -> bool:
    if index != 3 or len(parts) < 4 or parts[0] != "jobs" or parts[3] != "current":
        return False
    try:
        target = os.readlink(candidate)
    except OSError:
        return False
    return bool(_ATTEMPT_TARGET_RE.fullmatch(target))


def _artifact_identity(run_root: Path, path: Path) -> dict[str, Any]:
    root = Path(run_root).resolve()
    candidate = Path(path)
    if candidate.is_symlink():
        raise ArtifactIntegrityError(f"artifact is not a run-owned file: {path}")
    try:
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError as exc:
        raise ArtifactIntegrityError(f"artifact is not a run-owned file: {path}") from exc
    if root not in resolved.parents or candidate.is_symlink():
        raise ArtifactIntegrityError(f"artifact is not a run-owned file: {path}")
    try:
        rel = candidate.absolute().relative_to(Path(run_root).absolute()).as_posix()
        pure = PurePosixPath(rel)
        for idx, part in enumerate(pure.parts):
            comp = Path(run_root).absolute() / Path(*pure.parts[: idx + 1])
            if comp.is_symlink() and not _is_canonical_current_symlink(comp, pure.parts, idx):
                raise ArtifactIntegrityError(f"artifact path contains a non-canonical symlink: {path}")
        relative = rel
    except ValueError:
        relative = resolved.relative_to(root).as_posix()
    digest = _observed_file_digest(root, resolved)
    return {"path": relative, "sha256": digest, "size_bytes": resolved.stat().st_size}


def _verify_artifact_identity(run_root: Path, identity: Mapping[str, Any], *, path_key: str = "path") -> Path:
    relative = identity.get(path_key)
    expected = identity.get("sha256")
    if not isinstance(relative, str) or not isinstance(expected, str) or len(expected) != 64:
        raise ArtifactIntegrityError("artifact identity is incomplete")
    pure = PurePosixPath(relative)
    if (
        pure.is_absolute()
        or not pure.parts
        or any(part in {"", ".", ".."} for part in pure.parts)
        or pure.as_posix() != relative
    ):
        raise ArtifactIntegrityError(f"artifact path is not a normalized run path: {relative!r}")
    root = Path(run_root).resolve()
    current = root
    for index, part in enumerate(pure.parts):
        current = current / part
        try:
            mode = current.lstat().st_mode
        except FileNotFoundError as exc:
            raise ArtifactIntegrityError(f"accepted artifact is missing: {relative}") from exc
        if stat.S_ISLNK(mode):
            if not _is_canonical_current_symlink(current, pure.parts, index):
                raise ArtifactIntegrityError(f"accepted artifact path contains a symlink: {relative}")
            try:
                mode = current.stat().st_mode
            except FileNotFoundError as exc:
                raise ArtifactIntegrityError(f"accepted artifact is missing: {relative}") from exc
    resolved = current.resolve(strict=False)
    if resolved == root or root not in resolved.parents:
        raise ArtifactIntegrityError(f"accepted artifact escapes run: {relative}")
    if not stat.S_ISREG(mode):
        raise ArtifactIntegrityError(f"accepted artifact is not a regular file: {relative}")
    size = identity.get("size_bytes")
    if size is not None and current.stat().st_size != size:
        raise ArtifactIntegrityError(f"accepted artifact size changed: {relative}")
    try:
        _verified_file_digest(
            root,
            current,
            expected,
            error_message=f"accepted artifact identity changed: {relative}",
        )
    except ValueError as exc:
        raise ArtifactIntegrityError(f"accepted artifact identity changed: {relative}") from exc
    return current


def _is_stageable_source(relative: PurePosixPath) -> bool:
    suffix = relative.suffix.lower()
    if suffix in _STAGEABLE_SOURCE_SUFFIXES:
        return True
    return suffix == "" and relative.name.lower() not in _NON_HEADER_EXTENSIONLESS_NAMES


def _stage_readonly_file(
    source: Path,
    target: Path,
    *,
    expected_sha256: str,
    remaining_bytes: int,
    run_root: Path | None = None,
) -> tuple[int, bool]:
    st_before = source.stat()
    if not stat.S_ISREG(st_before.st_mode):
        raise ValueError("accepted source is not a regular file")
    size = st_before.st_size
    if size > remaining_bytes:
        raise CompileRejected("accepted source bytes exceed the staging bound")
    _verified_file_digest(
        run_root,
        source,
        expected_sha256,
        error_message="accepted source bytes changed before CBMC staging",
    )
    mode_val = stat.S_IMODE(st_before.st_mode)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() or target.is_symlink():
        if target.is_symlink() or not target.is_file():
            raise ValueError("staged CBMC target path is invalid")
        _verified_file_digest(
            run_root,
            target,
            expected_sha256,
            error_message="accepted source bytes changed before CBMC staging",
        )
        if os.name != "nt" and stat.S_IMODE(target.stat().st_mode) != 0o444:
            target.chmod(0o444)
        return target.stat().st_size, False

    can_hardlink = os.name != "nt" and (mode_val & 0o222) == 0 and (mode_val & 0o444) == 0o444
    if can_hardlink:
        try:
            os.link(source, target)
            st_after = source.stat()
            if (
                st_after.st_dev != st_before.st_dev
                or st_after.st_ino != st_before.st_ino
                or st_after.st_size != size
                or st_after.st_mtime_ns != st_before.st_mtime_ns
            ):
                target.unlink(missing_ok=True)
                raise ValueError("accepted source bytes changed before CBMC staging")
            _remember_file_digest(run_root, target, expected_sha256, expected_size=size)
            return size, True
        except OSError as exc:
            if exc.errno not in {errno.EXDEV, errno.EMLINK, errno.EPERM, errno.EACCES}:
                raise

    fd, tmp_name = tempfile.mkstemp(prefix=".stage-", dir=target.parent)
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        shutil.copyfile(source, tmp_path)
        copied_size = tmp_path.stat().st_size
        if copied_size > remaining_bytes:
            raise CompileRejected("accepted source bytes exceed the staging bound")
        st_after = source.stat()
        if (
            st_after.st_dev != st_before.st_dev
            or st_after.st_ino != st_before.st_ino
            or st_after.st_size != size
            or st_after.st_mtime_ns != st_before.st_mtime_ns
        ):
            if hashlib.sha256(tmp_path.read_bytes()).hexdigest() != expected_sha256:
                raise ValueError("accepted source bytes changed before CBMC staging")
        os.chmod(tmp_path, 0o444)
        os.replace(tmp_path, target)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
    _remember_file_digest(run_root, target, expected_sha256, expected_size=copied_size)
    return copied_size, False


def stage_source(
    scope: IndexScope,
    destination: Path,
    settings: Any,
    *,
    run_root: Path | None = None,
    support_dirs_cache: dict[tuple[Path, str], Path | None] | None = None,
) -> tuple[Path, ...]:
    """Only accepted C/C++ source and header files reach the mount; unlisted files and symlinks cannot supply headers."""
    candidates: list[tuple[Mapping[str, Any], PurePosixPath]] = []
    for item in sorted(scope.files, key=lambda row: row["scratch_path"]):
        relative = PurePosixPath(str(item["scratch_path"]))
        if relative.is_absolute() or ".." in relative.parts or relative.parts[:1] != ("source",):
            raise ValueError("invalid accepted source-map path")
        if _is_stageable_source(relative):
            candidates.append((item, relative))
    if len(candidates) > settings.max_source_files:
        raise CompileRejected("accepted source file count exceeds the staging bound")
    resolved_case = scope.case_root.resolve()
    total = 0
    staged_paths: list[Path] = []
    for item, relative in candidates:
        source = scope.case_root / str(relative)
        if resolved_case not in source.resolve().parents:
            raise ValueError("accepted source escapes its case root")
        cursor = source
        while cursor != scope.case_root:
            if cursor.is_symlink():
                raise ValueError("symlink in accepted source path")
            cursor = cursor.parent
        remaining = settings.max_source_bytes - total
        target = destination / str(relative)
        staged_bytes, _ = _stage_readonly_file(
            source,
            target,
            expected_sha256=str(item["sha256"]),
            remaining_bytes=remaining,
            run_root=run_root,
        )
        total += staged_bytes
        staged_paths.append(target)
    for support_name in ("build", "sysroot"):
        key = (scope.case_root, support_name)
        if support_dirs_cache is not None and key in support_dirs_cache:
            verified_dir = support_dirs_cache[key]
        else:
            verified_dir = _verified_support_dir(scope.case_root, support_name)
            if support_dirs_cache is not None:
                support_dirs_cache[key] = verified_dir
        if verified_dir is not None:
            (destination / support_name).mkdir(parents=True, exist_ok=True)
    return tuple(staged_paths)


def _verified_support_dir(case_root: Path, name: str) -> Path | None:
    candidate = case_root / name
    if candidate.is_symlink():
        raise ValueError(f"symlink in accepted {name} path")
    if not candidate.exists():
        return None
    if not candidate.is_dir():
        raise ValueError(f"accepted {name} path is not a directory")
    resolved_case = case_root.resolve()
    resolved_root = candidate.resolve()
    if resolved_case not in resolved_root.parents:
        raise ValueError(f"accepted {name} directory escapes its case root")
    for dirpath, dirnames, filenames in os.walk(candidate, followlinks=False):
        parent = Path(dirpath)
        for entry_name in (*dirnames, *filenames):
            entry = parent / entry_name
            if entry.is_symlink():
                if name == "build":
                    raise ValueError("symlink in accepted build path")
                target = entry.resolve()
                if target != resolved_root and resolved_root not in target.parents:
                    raise ValueError("symlink in accepted sysroot escapes sysroot")
    return candidate


def seed_locations(scope: IndexScope, seeds: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    mapped = {str(item["scratch_path"]).removeprefix("source/"): item for item in scope.files}
    result = []
    for seed in seeds:
        source = mapped.get(str(seed["path"]))
        if source is None:
            raise ValueError("selected seed is outside the accepted source mapping")
        result.append({"path": source["target_path"], "file_sha256": source["sha256"],
                       "start_line": seed["start_line"], "end_line": seed["end_line"],
                       "observation_ids": list(seed["observation_ids"])})
    return result


def _verified_line_count(
    file_path: Path,
    expected_sha256: str,
    *,
    run_root: Path | None = None,
    cache: dict[tuple[Path, str], int] | None = None,
    error_message: str = "CBMC staged source changed after input verification",
) -> int:
    _verified_file_digest(run_root, file_path, expected_sha256, error_message=error_message)
    key = (Path(os.path.realpath(file_path)), expected_sha256)
    if cache is not None and key in cache:
        return cache[key]
    count = len(file_path.read_bytes().splitlines())
    if cache is not None:
        cache[key] = count
    return count


def resolve_native_locations(
    result: dict[str, Any],
    scope: IndexScope,
    target: Path,
    *,
    run_root: Path | None = None,
    line_counts_cache: dict[tuple[Path, str], int] | None = None,
) -> None:
    """Replace each native position with its accepted target source location, or None."""
    sources = {str(item["scratch_path"]).removeprefix("source/"): item for item in scope.files
               if _is_stageable_source(PurePosixPath(str(item["scratch_path"])))}
    local_counts: dict[str, int] = {}

    def resolve(position):
        if position is None or position[0] not in sources:
            return None
        path, line = position
        source = sources[path]
        if path not in local_counts:
            local_counts[path] = _verified_line_count(
                target / source["scratch_path"],
                str(source["sha256"]),
                run_root=run_root,
                cache=line_counts_cache,
                error_message="CBMC staged source changed after input verification",
            )
        if line > local_counts[path]:
            return None
        return {"path": source["target_path"], "line": line, "file_sha256": source["sha256"]}

    for prop in result["properties"]:
        prop["source"] = resolve(prop["source"])
        for step in prop["trace"]:
            step["source"] = resolve(step["source"])


def map_native_locations(
    result: dict[str, Any],
    scope: IndexScope,
    target: Path,
    *,
    run_root: Path | None = None,
    line_counts_cache: dict[tuple[Path, str], int] | None = None,
) -> None:
    resolve_native_locations(result, scope, target, run_root=run_root, line_counts_cache=line_counts_cache)
    unmapped = [prop for prop in result["properties"]
                if prop["status"] == "FAILURE" and prop["kind"] == "safety" and prop["source"] is None]
    if unmapped:
        result["gaps"].append("failed_property_source_unresolved")
        result["candidate_count"] = sum(
            prop["status"] == "FAILURE" and prop["kind"] == "safety" and prop["trace_steps"] > 0
            and prop["source"] is not None for prop in result["properties"])
        result["judgment"] = "counterexample_candidate" if result["candidate_count"] else "inconclusive"
        result["retry_unwind"] = False


def _rebase_parsed_to_target(raw_parsed: Mapping[str, Any], prefix: str) -> dict[str, Any]:
    rebased = copy.deepcopy(dict(raw_parsed))

    def _to_target(pos: Any) -> tuple[str, int] | None:
        if pos is None:
            return None
        rel, line = pos
        target_rel = posixpath.normpath(f"{prefix}{rel}") if (prefix or rel) else ""
        return target_rel, int(line)

    for prop in rebased["properties"]:
        prop["source"] = _to_target(prop["source"])
        for step in prop["trace"]:
            step["source"] = _to_target(step["source"])
    return rebased


def _map_target_locations(
    target_parsed: Mapping[str, Any],
    scope: IndexScope,
    verify_root: Path,
    *,
    run_root: Path | None = None,
    line_counts_cache: dict[tuple[Path, str], int] | None = None,
) -> dict[str, Any]:
    mapped = copy.deepcopy(dict(target_parsed))
    by_target = {
        str(item["target_path"]): item
        for item in scope.files
        if _is_stageable_source(PurePosixPath(str(item["scratch_path"])))
    }
    local_counts: dict[str, int] = {}

    def resolve(position: Any) -> dict[str, Any] | None:
        if position is None or position[0] not in by_target:
            return None
        tpath, line = position
        source = by_target[tpath]
        if tpath not in local_counts:
            local_counts[tpath] = _verified_line_count(
                verify_root / str(source["scratch_path"]),
                str(source["sha256"]),
                run_root=run_root,
                cache=line_counts_cache,
                error_message="CBMC staged source changed after input verification",
            )
        if line > local_counts[tpath]:
            return None
        return {"path": source["target_path"], "line": line, "file_sha256": source["sha256"]}

    for prop in mapped["properties"]:
        prop["source"] = resolve(prop["source"])
        for step in prop["trace"]:
            step["source"] = resolve(step["source"])
    unmapped = [
        prop for prop in mapped["properties"]
        if prop["status"] == "FAILURE" and prop["kind"] == "safety" and prop["source"] is None
    ]
    if unmapped:
        mapped["gaps"].append("failed_property_source_unresolved")
        mapped["candidate_count"] = sum(
            prop["status"] == "FAILURE" and prop["kind"] == "safety" and prop["trace_steps"] > 0
            and prop["source"] is not None
            for prop in mapped["properties"]
        )
        mapped["judgment"] = "counterexample_candidate" if mapped["candidate_count"] else "inconclusive"
        mapped["retry_unwind"] = False
    return mapped


def _functions_to_target(records: Sequence[Mapping[str, Any]], prefix: str) -> tuple[dict[str, Any], ...]:
    tables = [record["functions"] for record in records if "functions" in record]
    if len(tables) != 1 or not isinstance(tables[0], list):
        return ()
    converted: list[dict[str, Any]] = []
    for fn in tables[0]:
        entry = copy.deepcopy(dict(fn))
        if isinstance(entry.get("sourceSpans"), Mapping):
            entry["sourceSpans"] = {
                (posixpath.normpath(f"{prefix}{rel}") if (prefix or rel) else ""): list(span)
                for rel, span in entry["sourceSpans"].items()
            }
        converted.append(entry)
    return tuple(converted)


def _project_target_functions(target_functions: Sequence[Mapping[str, Any]], prefix: str) -> list[dict[str, Any]]:
    projected: list[dict[str, Any]] = []
    for fn in target_functions:
        entry = copy.deepcopy(dict(fn))
        spans = entry.get("sourceSpans")
        if isinstance(spans, Mapping):
            scoped_spans: dict[str, list[int]] = {}
            for target_path, span in spans.items():
                tpath = str(target_path)
                if not prefix:
                    scoped_spans[tpath] = list(span)
                elif tpath.startswith(prefix):
                    rel = tpath[len(prefix):]
                    if rel:
                        scoped_spans[rel] = list(span)
            entry["sourceSpans"] = scoped_spans
        projected.append(entry)
    return [{"functions": projected}]


@dataclass
class _CachedFunctionOutcome:
    validated_target_parsed: dict[str, Any] | None
    terminal_override: tuple[str, int, str, tuple[str, ...]] | None
    unwind_limits_attempted: tuple[int, ...]
    rounds: tuple[dict[str, Any], ...]
    fn_executions: tuple[dict[str, Any], ...]
    native_output: dict[str, Any] | None
    native_execution: dict[str, Any] | None


@dataclass
class _CachedTuOutcome:
    failed_kind: str | None = None
    failed_reason: str | None = None
    failed_gaps: tuple[str, ...] = ()
    tu_executions: tuple[dict[str, Any], ...] = ()
    goto: dict[str, Any] | None = None
    target_functions: tuple[dict[str, Any], ...] = ()
    function_outcomes: dict[str, _CachedFunctionOutcome] = field(default_factory=dict)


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


def _job_output_file(job_ctx: Any, artifact_spec: Any, filename: str, *, instance: str = "default") -> Path:
    if hasattr(job_ctx, "output_file"):
        return job_ctx.output_file(artifact_spec, filename, instance=instance)
    target = _job_output_dir(job_ctx, artifact_spec, instance=instance) / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    return target


def _job_open_sqlite(job_ctx: Any, artifact_spec: Any, filename: str, *, instance: str = "default") -> Path:
    if hasattr(job_ctx, "open_sqlite_output"):
        return job_ctx.open_sqlite_output(artifact_spec, filename, instance=instance)
    return _job_output_file(job_ctx, artifact_spec, filename, instance=instance)


def _job_record_gap(job_ctx: Any, gap: Mapping[str, Any], *, unit_id: str | None = None) -> None:
    if hasattr(job_ctx, "record_gap"):
        job_ctx.record_gap(gap, unit_id=unit_id)


class Analysis:
    """Budgeted executions and records for one run; ``job_esbmc_analysis`` replaces the engine steps."""

    label = "CBMC"
    raw_artifact = CBMC_RAW
    assumptions = ASSUMPTIONS
    #: Exit codes after which the engine's partial output is discarded.
    deadline_exit_codes = frozenset({124})
    #: A ``(gap, reason)`` that stops every later check, such as an engine image this host lacks.
    refusal: tuple[str, str] | None = None

    def __init__(self, unit: Any, settings: Any, *,
                 executor_factory: Callable[..., Any] | None = None,
                 clock: Callable[[], float] = time.monotonic):
        self.unit, self.settings, self.factory, self.clock = unit, settings, executor_factory, clock
        self.deadline = clock() + settings.total_timeout_seconds
        self.root = _job_output_dir(unit.job, self.raw_artifact)
        self.calls: list[dict[str, Any]] = []
        self.function_count = 0
        self.counter = 0
        self._support_dirs: dict[tuple[Path, str], Path | None] = {}
        self._line_counts: dict[tuple[Path, str], int] = {}
        self._build_header_fps: dict[Path, tuple[tuple[str, str], ...]] = {}
        self._tu_cache: dict[str, _CachedTuOutcome] = {}

    @property
    def image_id(self) -> str | None:
        return self.settings.image_id

    def _confirm_image(self, image_id: str) -> None:
        if image_id != self.settings.image_id:
            raise ValueError("CBMC execution did not use the admitted image ID")

    def _admitted_tool(self, catalog: Any) -> Any:
        tool = replace(catalog.tool(TOOL_ID), expected_image_id=self.settings.image_id)
        if tool.tag != self.settings.tag:
            raise ValueError("CBMC job tag does not match the catalog recipe")
        return tool

    def _executor(self, timeout: int) -> Any:
        if self.factory is not None:
            return self.factory(self.unit, timeout)
        catalog = load_catalog(self.unit.job.repository_root)
        tool = replace(self._admitted_tool(catalog), timeout_seconds=timeout,
                       output_bytes=self.settings.max_output_bytes)
        return ContainerExecutor(replace(catalog, tools={**catalog.tools, tool.tool_id: tool}),
                                 self.unit.job.run_root)

    def _request_options(self, argv: tuple[str, ...], expected_counterexample: bool) -> dict[str, Any]:
        expected = {0, 124}
        if expected_counterexample:
            expected.add(10)
        elif argv[0] == "/usr/bin/goto-cc":
            expected.update({1, 6, 64})
        return {"tool_id": TOOL_ID, "accepted_exit_codes": frozenset(expected)}

    def _verify_scope_support_dirs(self, scope: IndexScope) -> dict[str, Path | None]:
        verified: dict[str, Path | None] = {}
        for name in ("build", "sysroot"):
            key = (scope.case_root, name)
            if key not in self._support_dirs:
                self._support_dirs[key] = _verified_support_dir(scope.case_root, name)
            verified[name] = self._support_dirs[key]
        return verified

    def _compile_mounts(self, scope: IndexScope, target: Path) -> tuple[Mount, ...]:
        same_target = target.resolve() == scope.case_root.resolve()
        verified = self._verify_scope_support_dirs(scope)
        mounts: list[Mount] = []
        for name in ("build", "sysroot"):
            support_dir = verified[name]
            if support_dir is None:
                continue
            if not same_target:
                (target / name).mkdir(parents=True, exist_ok=True)
                mounts.append(Mount(support_dir, f"/target/{name}"))
        return tuple(mounts)

    def _build_headers_fingerprint(self, scope: IndexScope) -> tuple[tuple[str, str], ...]:
        resolved_case = scope.case_root.resolve()
        if resolved_case in self._build_header_fps:
            return self._build_header_fps[resolved_case]
        verified = self._verify_scope_support_dirs(scope)
        build_dir = verified["build"]
        if build_dir is None:
            self._build_header_fps[resolved_case] = ()
            return ()
        entries: list[tuple[str, str]] = []
        for dirpath, dirnames, filenames in os.walk(build_dir, followlinks=False):
            dirnames.sort()
            parent = Path(dirpath)
            for fname in sorted(filenames):
                fpath = parent / fname
                if fpath.is_symlink() or not fpath.is_file():
                    continue
                if fpath.suffix.lower() in _BINARY_BUILD_SUFFIXES:
                    continue
                rel = fpath.relative_to(build_dir).as_posix()
                if _is_stageable_source(PurePosixPath(rel)):
                    entries.append((rel, _observed_file_digest(self.unit.job.run_root, fpath)))
        fp = tuple(entries)
        self._build_header_fps[resolved_case] = fp
        return fp

    def tu_dedup_key(self, scope: IndexScope, preflight: CompilePreflight) -> str | None:
        by_target = {str(item["target_path"]): item for item in scope.files}
        src_item = by_target.get(preflight.target_source)
        if src_item is None:
            return None
        resolved_case = scope.case_root.resolve()
        src_path = scope.case_root / str(src_item["scratch_path"])
        if resolved_case not in src_path.resolve().parents:
            raise ValueError("accepted source escapes its case root")
        cursor = src_path
        while cursor != scope.case_root:
            if cursor.is_symlink():
                raise ValueError("symlink in accepted source path")
            cursor = cursor.parent
        source_sha = _verified_file_digest(
            self.unit.job.run_root,
            src_path,
            str(src_item["sha256"]),
            error_message="accepted source bytes changed before CBMC staging",
        )
        self._verify_scope_support_dirs(scope)

        candidate_dirs = [posixpath.dirname(preflight.target_source), *preflight.logical_source_includes]
        cleaned_dirs = [d.strip("/") for d in candidate_dirs]
        if any(d == "" for d in cleaned_dirs):
            common_prefix = ""
        else:
            common_prefix = posixpath.commonpath(cleaned_dirs) if cleaned_dirs else ""

        headers_fp: list[tuple[str, str]] = []
        for item in sorted(scope.files, key=lambda row: str(row["target_path"])):
            rel_scratch = PurePosixPath(str(item["scratch_path"]))
            if not _is_stageable_source(rel_scratch):
                continue
            tpath = str(item["target_path"])
            if common_prefix == "" or tpath == common_prefix or tpath.startswith(common_prefix + "/"):
                hpath = scope.case_root / str(rel_scratch)
                if resolved_case not in hpath.resolve().parents:
                    raise ValueError("accepted source escapes its case root")
                hsha = _verified_file_digest(
                    self.unit.job.run_root,
                    hpath,
                    str(item["sha256"]),
                    error_message="accepted source bytes changed before CBMC staging",
                )
                headers_fp.append((tpath, hsha))

        build_fp = self._build_headers_fingerprint(scope) if preflight.uses_build_include else ()
        return hashlib.sha256(canonical_json({
            "schema": "appsec-review/cbmc-tu-dedup/1",
            "target_source": preflight.target_source,
            "source_sha256": source_sha,
            "normalized_flags": list(preflight.normalized_flags),
            "headers": headers_fp,
            "build_headers": list(build_fp),
            "settings": {
                "image_id": self.settings.image_id,
                "max_goto_bytes": self.settings.max_goto_bytes,
                "max_output_bytes": self.settings.max_output_bytes,
                "max_instructions": self.settings.max_instructions,
                "max_properties": self.settings.max_properties,
                "max_trace_steps": self.settings.max_trace_steps,
                "max_trace_value_chars": self.settings.max_trace_value_chars,
                "unwind_limits": list(self.settings.unwind_limits),
                "command_timeout_seconds": self.settings.command_timeout_seconds,
            },
        })).hexdigest()

    def _executions_intact(self, executions: Sequence[Mapping[str, Any]]) -> bool:
        run_root = self.unit.job.run_root
        try:
            for ex in executions:
                for field_name in ("receipt", "stdout", "stderr"):
                    if field_name in ex:
                        _verify_artifact_identity(run_root, ex[field_name])
                if "goto" in ex:
                    _verify_artifact_identity(run_root, ex["goto"])
        except (ValueError, OSError):
            return False
        return True

    def _get_valid_cached_tu(self, dedup_key: str) -> _CachedTuOutcome | None:
        cached = self._tu_cache.get(dedup_key)
        if cached is None:
            return None
        if not self._executions_intact(cached.tu_executions):
            self._tu_cache.pop(dedup_key, None)
            return None
        if cached.goto is not None:
            try:
                _verify_artifact_identity(self.unit.job.run_root, cached.goto)
            except (ValueError, OSError):
                self._tu_cache.pop(dedup_key, None)
                return None
        return cached

    def _get_valid_cached_fn(self, cached_tu: _CachedTuOutcome, fn_name: str) -> _CachedFunctionOutcome | None:
        cached_fn = cached_tu.function_outcomes.get(fn_name)
        if cached_fn is None:
            return None
        if not self._executions_intact(cached_fn.fn_executions):
            cached_tu.function_outcomes.pop(fn_name, None)
            return None
        try:
            if cached_fn.native_output is not None:
                _verify_artifact_identity(self.unit.job.run_root, cached_fn.native_output)
            if cached_fn.native_execution is not None:
                _verify_artifact_identity(self.unit.job.run_root, cached_fn.native_execution)
        except (ValueError, OSError):
            cached_tu.function_outcomes.pop(fn_name, None)
            return None
        return cached_fn

    def can_reuse_without_staging(
        self,
        scope: IndexScope,
        seeds: Sequence[Mapping[str, Any]],
        *,
        preflight: CompilePreflight,
    ) -> tuple[str | None, bool]:
        dedup_key = self.tu_dedup_key(scope, preflight)
        if dedup_key is None:
            return None, False
        cached_tu = self._get_valid_cached_tu(dedup_key)
        if cached_tu is None:
            return dedup_key, False
        if cached_tu.failed_kind is not None:
            return dedup_key, True
        projected = _project_target_functions(cached_tu.target_functions, project_prefix(scope.root))
        entries, _ = function_entries(projected, seeds, max_instructions=self.settings.max_instructions)
        all_cached = all(self._get_valid_cached_fn(cached_tu, entry["function"]) is not None for entry in entries)
        return dedup_key, all_cached

    def _materialize_cached_fn_record(
        self,
        scope: IndexScope,
        row: Mapping[str, Any],
        preflight: CompilePreflight,
        entry: Mapping[str, Any],
        cached_tu: _CachedTuOutcome,
        cached_fn: _CachedFunctionOutcome,
        verify_root: Path,
    ) -> dict[str, Any]:
        assert cached_tu.goto is not None
        record = self.record(
            scope,
            entry["seeds"],
            "inconclusive",
            "no accepted result",
            function=entry["function"],
            goto=dict(cached_tu.goto),
            accepted_compile_database=dict(scope.compile_database),
            normalized_compile_arguments=list(row["arguments"]),
            admitted_compile_arguments=list(preflight.argv),
            replaced_build_arguments=list(preflight.replaced),
            executions=[*copy.deepcopy(list(cached_tu.tu_executions)), *copy.deepcopy(list(cached_fn.fn_executions))],
        )
        if cached_fn.validated_target_parsed is not None:
            mapped = _map_target_locations(
                cached_fn.validated_target_parsed,
                scope,
                verify_root,
                run_root=self.unit.job.run_root,
                line_counts_cache=self._line_counts,
            )
            record.update(
                mapped,
                reason="conditional function-entry analysis",
            )
            if cached_fn.native_output is not None:
                record["native_output"] = dict(cached_fn.native_output)
            if cached_fn.native_execution is not None:
                record["native_execution"] = dict(cached_fn.native_execution)
        if cached_fn.terminal_override is not None:
            ov_judgment, ov_candidates, ov_reason, ov_extra_gaps = cached_fn.terminal_override
            record.update(
                judgment=ov_judgment,
                candidate_count=ov_candidates,
                reason=ov_reason,
                gaps=[*record["gaps"], *ov_extra_gaps],
            )
        self._finish_record(record, cached_fn.unwind_limits_attempted, copy.deepcopy(list(cached_fn.rounds)))
        return record

    def execute(self, target: Path, argv: tuple[str, ...], *, goto: Mapping[str, Any] | None = None,
                file_bound: int | None = None, expected_counterexample: bool = False,
                working_directory: str = "/target/source", extra_mounts: Sequence[Mount] = ()):
        remaining = math.floor(self.deadline - self.clock())
        if remaining <= 3:
            raise BudgetExhausted(f"total {self.label} analysis budget exhausted")
        timeout = min(self.settings.command_timeout_seconds, remaining)
        if timeout <= 3:
            raise BudgetExhausted("insufficient command budget for bounded process cleanup")
        invocation = ("/usr/bin/timeout", "--signal=TERM", "--kill-after=2s", str(timeout - 3), *argv)
        self.counter += 1
        scratch = self.root / "executions" / f"{self.counter:05d}"
        scratch.mkdir(parents=True, exist_ok=False)
        mounts: list[Mount] = list(extra_mounts)
        if goto is not None:
            source = _verify_artifact_identity(self.unit.job.run_root, goto)
            mounts.insert(0, Mount(source, "/inputs/unit.goto"))
        result = self._executor(timeout).execute(ExecutionRequest(
            argv=invocation, target_root=target, scratch_root=scratch, working_directory=working_directory,
            extra_mounts=tuple(mounts),
            file_size_limit_bytes=file_bound or self.settings.max_output_bytes,
            **self._request_options(argv, expected_counterexample),
        ))
        self._confirm_image(result.image_id)
        run_root = self.unit.job.run_root
        receipt = _artifact_identity(run_root, run_root / result.receipt_path)
        output_path = run_root / result.stdout_path
        output = _artifact_identity(run_root, output_path)
        stderr = _artifact_identity(run_root, run_root / result.stderr_path)
        self.calls.append({"receipt": receipt, "stdout": output, "stderr": stderr, "argv": list(invocation),
                           "image_id": result.image_id, "timeout_seconds": timeout})
        if (result.timed_out or result.oom_killed or result.file_size_limit_reached
                or result.stdout_truncated or result.stderr_truncated):
            raise ExecutionIncomplete("tool execution timed out, was killed, or exceeded an output/resource bound")
        if result.exit_code in self.deadline_exit_codes:
            raise ExecutionIncomplete("tool reached its bounded command deadline")
        verified_out = _verify_artifact_identity(run_root, output)
        data = verified_out.read_bytes()
        if len(data) > self.settings.max_output_bytes:
            raise ExecutionIncomplete("tool stdout exceeds the configured bound")
        return result, data, scratch, output

    def record(self, scope: IndexScope, seeds: Sequence[Mapping[str, Any]], result: str, reason: str,
               **extra: Any) -> dict[str, Any]:
        return {
            "scope_id": scope.scope_id, "project_id": scope.project_id, "judgment": result,
            "reason": reason, "seed_locations": seed_locations(scope, seeds),
            "seed_observation_ids": sorted({identity for seed in seeds for identity in seed["observation_ids"]}),
            "function": None, "properties": [], "property_count": 0, "candidate_count": 0,
            "omitted_properties": 0,
            "unwind_limits_attempted": [], "assumptions": list(self.assumptions),
            "image_id": self.image_id, "gaps": [], **extra,
        }

    def _finish_record(self, record: dict[str, Any], unwind_limits: Sequence[int],
                       rounds: list[dict[str, Any]]) -> None:
        record["unwind_limits_attempted"] = list(unwind_limits)
        record["rounds"] = rounds
        record.pop("retry_unwind", None)
        properties = sorted(record["properties"], key=lambda prop: (
            prop["status"] != "FAILURE", prop["kind"] != "safety" or prop["source"] is None,
            prop["property_id"]))
        record["omitted_properties"] = max(0, len(properties) - self.settings.max_property_summaries)
        record["properties"] = properties[:self.settings.max_property_summaries]

    def translation_unit(
        self,
        scope: IndexScope,
        row: Mapping[str, Any],
        seeds: Sequence[Mapping[str, Any]],
        target: Path,
        *,
        preflight: CompilePreflight | None = None,
        dedup_key: str | None = None,
    ) -> list[dict[str, Any]]:
        first_call = len(self.calls)
        try:
            resolved_preflight = preflight or preflight_compile_row(row, project_root=scope.root)
        except CompileRejected as exc:
            return [self.record(scope, seeds, "not_attempted", str(exc)[:500],
                                executions=[], gaps=["CompileRejected"])]

        argv = resolved_preflight.argv
        replaced = resolved_preflight.replaced
        workdir = resolved_preflight.working_directory
        prefix = project_prefix(scope.root)

        resolved_key = dedup_key
        if resolved_key is None:
            resolved_key = self.tu_dedup_key(scope, resolved_preflight)

        cached_tu = self._get_valid_cached_tu(resolved_key) if resolved_key is not None else None
        if cached_tu is not None and cached_tu.failed_kind is not None:
            return [
                self.record(
                    scope,
                    seeds,
                    cached_tu.failed_kind,
                    cached_tu.failed_reason or "",
                    executions=copy.deepcopy(list(cached_tu.tu_executions)),
                    gaps=list(cached_tu.failed_gaps),
                )
            ]

        if cached_tu is not None and cached_tu.goto is not None:
            goto = dict(cached_tu.goto)
            tu_executions = list(cached_tu.tu_executions)
            try:
                projected_records = _project_target_functions(cached_tu.target_functions, prefix)
                entries, unresolved = function_entries(
                    projected_records, seeds, max_instructions=self.settings.max_instructions
                )
            except OutputRejected as exc:
                return [
                    self.record(
                        scope,
                        seeds,
                        "inconclusive",
                        str(exc)[:500],
                        executions=copy.deepcopy(tu_executions),
                        gaps=[type(exc).__name__],
                    )
                ]
        else:
            try:
                compile_mounts = self._compile_mounts(scope, target)
                result, compiler_output, scratch, _ = self.execute(
                    target, argv, file_bound=self.settings.max_goto_bytes,
                    working_directory=workdir, extra_mounts=compile_mounts,
                )
                binary = scratch / "unit.goto"
                if result.exit_code != 0:
                    raise ExecutionIncomplete(f"GOTO compilation failed with exit {result.exit_code}")
                compiler_output += _verify_artifact_identity(
                    self.unit.job.run_root, self.calls[-1]["stderr"]
                ).read_bytes()
                if re.search(rb"(?i)\bwarning\b|ignor(?:e|ing).{0,30}option|unsupported.{0,30}option", compiler_output):
                    raise ExecutionIncomplete("GOTO compiler reported a warning or ignored an option")
                if (not binary.is_file() or binary.is_symlink()
                        or not 1 <= binary.stat().st_size <= self.settings.max_goto_bytes):
                    raise ExecutionIncomplete("compiler omitted or exceeded the bounded GOTO artifact")
                goto = _artifact_identity(self.unit.job.run_root, binary)
                self.calls[-1]["goto"] = goto
                result, data, _, _ = self.execute(target, (
                    "/usr/bin/goto-instrument", "--show-goto-functions", "/inputs/unit.goto"), goto=goto)
                if result.exit_code != 0:
                    raise ExecutionIncomplete(f"GOTO function discovery failed with exit {result.exit_code}")
                raw_fn_records = goto_functions_output(
                    data, self.settings.max_output_bytes, max_instructions=self.settings.max_instructions
                )
                entries, unresolved = function_entries(
                    raw_fn_records, seeds, max_instructions=self.settings.max_instructions
                )
                tu_executions = copy.deepcopy(self.calls[first_call:])
                if resolved_key is not None:
                    cached_tu = _CachedTuOutcome(
                        tu_executions=tuple(tu_executions),
                        goto=dict(goto),
                        target_functions=_functions_to_target(raw_fn_records, prefix),
                    )
                    self._tu_cache[resolved_key] = cached_tu
            except (CompileRejected, OutputRejected, ExecutionIncomplete, BudgetExhausted,
                    ImageUnavailableError, SignatureVerificationError, OSError) as exc:
                kind = "not_attempted" if isinstance(exc, (CompileRejected, BudgetExhausted)) else "inconclusive"
                tu_execs = self.calls[first_call:]
                gap_names = (type(exc).__name__,)
                if resolved_key is not None and isinstance(exc, (CompileRejected, OutputRejected, ExecutionIncomplete)):
                    self._tu_cache[resolved_key] = _CachedTuOutcome(
                        failed_kind=kind,
                        failed_reason=str(exc)[:500],
                        failed_gaps=gap_names,
                        tu_executions=tuple(copy.deepcopy(tu_execs)),
                    )
                return [self.record(scope, seeds, kind, str(exc)[:500],
                                    executions=tu_execs, gaps=list(gap_names))]

        records = [self.record(scope, [seed], "not_attempted", seed["reason"], gaps=[seed["reason"]])
                   for seed in unresolved]
        for entry in entries:
            if cached_tu is not None:
                cached_fn = self._get_valid_cached_fn(cached_tu, entry["function"])
                if cached_fn is not None:
                    records.append(
                        self._materialize_cached_fn_record(
                            scope, row, resolved_preflight, entry, cached_tu, cached_fn, target
                        )
                    )
                    continue

            if self.function_count >= self.settings.max_functions:
                records.append(self.record(scope, entry["seeds"], "not_attempted", "function budget exhausted",
                                           function=entry["function"], gaps=["function_budget"]))
                continue
            self.function_count += 1
            record = self.record(scope, entry["seeds"], "inconclusive", "no accepted result",
                                 function=entry["function"], goto=dict(goto),
                                 accepted_compile_database=dict(scope.compile_database),
                                 normalized_compile_arguments=list(row["arguments"]),
                                 admitted_compile_arguments=list(argv),
                                 replaced_build_arguments=list(replaced),
                                 executions=copy.deepcopy(tu_executions))
            rounds = []
            fn_call_start = len(self.calls)
            validated_target_parsed: dict[str, Any] | None = None
            terminal_override: tuple[str, int, str, tuple[str, ...]] | None = None
            cacheable_fn = True
            for bound in self.settings.unwind_limits:
                call_start = len(self.calls)
                round_ = {"unwind": bound, "status": "not_attempted", "gaps": []}
                try:
                    result, data, _, output = self.execute(
                        target, ("/usr/bin/cbmc", "/inputs/unit.goto", "--function", entry["function"],
                                 "--drop-unused-functions", "--object-bits", "16",
                                 "--unwind", str(bound), *CHECKS, "--trace", "--json-ui"),
                        goto=goto, expected_counterexample=True)
                    parsed = judgment(native_json(data, self.settings.max_output_bytes), result.exit_code,
                                      max_properties=self.settings.max_properties,
                                      max_trace_steps=self.settings.max_trace_steps,
                                      max_trace_value_chars=self.settings.max_trace_value_chars)
                    validated_target_parsed = _rebase_parsed_to_target(parsed, prefix)
                    terminal_override = None
                    map_native_locations(
                        parsed,
                        scope,
                        target,
                        run_root=self.unit.job.run_root,
                        line_counts_cache=self._line_counts,
                    )
                    round_.update(status="validated", judgment=parsed["judgment"], gaps=list(parsed["gaps"]))
                    record.update(parsed, native_output=output, native_execution=self.calls[-1]["receipt"],
                                  reason="conditional function-entry analysis")
                    if not parsed["retry_unwind"]:
                        break
                except (OutputRejected, ExecutionIncomplete, BudgetExhausted, ImageUnavailableError,
                        SignatureVerificationError, OSError) as exc:
                    gaps = [type(exc).__name__]
                    if not isinstance(exc, (OutputRejected, ExecutionIncomplete)):
                        cacheable_fn = False
                    terminal_override = ("inconclusive", 0, str(exc)[:500], tuple(gaps))
                    round_.update(status="failed" if len(self.calls) > call_start else "not_attempted",
                                  reason=str(exc)[:500], gaps=gaps)
                    record.update(judgment="inconclusive", candidate_count=0, reason=str(exc)[:500],
                                  gaps=[*record["gaps"], *gaps])
                    break
                finally:
                    calls = self.calls[call_start:]
                    record["executions"].extend(calls)
                    if calls:
                        round_.update(output=calls[-1]["stdout"], execution=calls[-1]["receipt"])
                    rounds.append(round_)
            self._finish_record(record, [round_["unwind"] for round_ in rounds if "execution" in round_], rounds)
            if cached_tu is not None and cacheable_fn:
                cached_tu.function_outcomes[entry["function"]] = _CachedFunctionOutcome(
                    validated_target_parsed=validated_target_parsed,
                    terminal_override=terminal_override,
                    unwind_limits_attempted=tuple(record["unwind_limits_attempted"]),
                    rounds=tuple(copy.deepcopy(rounds)),
                    fn_executions=tuple(copy.deepcopy(self.calls[fn_call_start:])),
                    native_output=dict(record["native_output"]) if "native_output" in record else None,
                    native_execution=dict(record["native_execution"]) if "native_execution" in record else None,
                )
            records.append(record)
        return records
