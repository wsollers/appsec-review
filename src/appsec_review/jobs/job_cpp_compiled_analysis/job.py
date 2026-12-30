from __future__ import annotations

from appsec_review.interchange import bounded_gap_messages

from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import closing, contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import asdict, dataclass, field, replace
import bisect
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import shlex
import shutil
import sqlite3
import stat
import time
from typing import Any, Iterator
from appsec_review import seeding
from appsec_review.container_runtime import (
    BuildContainerExecutor, BuildProfile, ContainerExecutor, ExecutionRequest,
    ToolImage, derived_base_image_id, ensure_retained_project_image, load_catalog,
)
from appsec_review.container_runtime.executor import SignatureVerificationError, default_image_verifier
from appsec_review.jobs.artifacts import (
    ANALYSIS_PLAN,
    ANALYSIS_PLAN_DOCUMENTS,
    BUILD_ACTIONS,
    BUILD_UNITS,
    BUILD_WORKSPACES,
    CATALOG_DOCUMENTS,
    CLANG_AST,
    COMPONENTS,
    CPP_BINARY_SYMBOLS,
    CPP_BLOCKED_BRANCHES,
    CPP_BUILD_GRAPH,
    CPP_CASE_MATERIAL,
    CPP_PLAN_AND_SUMMARY,
    DECLARATION_SYMBOLS,
    INFER_OBSERVATIONS,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    LLVM_IR,
    PLANNING_FEEDBACK_CACHE,
    SOURCE_FILES,
    STATIC_TOOL_EVIDENCE,
    STATIC_TOOL_IO,
    STATIC_TOOL_OBSERVATIONS,
    TARGET_ARTIFACT_INPUTS,
    TARGET_DOCUMENTS,
)
from appsec_review.jobs.compiler_options import (
    PATH_FLAGS,
    may_carry_macros_or_includes,
    split_code_loading_options,
    split_compiler,
    split_replayed_options,
)
from appsec_review.jobs.cpp_index_scopes import container_compile_database, project_prefix, workspace_root
from appsec_review.jobs.precompiled_headers import split_forced_headers, wrapped_headers
from appsec_review.jobs.build_bookkeeping import bookkeeping_reason
from appsec_review.jobs.build_outcome import build_succeeded
from appsec_review.config.windows_msvc import uses_windows_container
from appsec_review.jobs.job_language_build import load_accepted_language_build
from appsec_review.jobs.job_language_build.native_components import (
    compile_commands as native_component_compile_commands,
)
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationKind,
    RelationRecord, SourceLocation, index_fingerprint, write_manifest,
)
from appsec_review.retrieval.core import resolve_context_manifest
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.contracts import TargetAccess
from appsec_review.storage import atomic_bytes, atomic_json, canonical_json, file_sha256, protected_json, tool_input_json
from appsec_review.storage.validation import (
    current_validation,
    observed_digest,
    remember_digest,
    validation_scope,
    verified_digest,
)
from appsec_review.jobs.job_cpp_compiled_analysis import seeded

PRODUCES = (
    CPP_BUILD_GRAPH,
    CLANG_AST,
    LLVM_IR,
    INFER_OBSERVATIONS,
    CPP_BINARY_SYMBOLS,
    CPP_BLOCKED_BRANCHES,
    CPP_PLAN_AND_SUMMARY,
    CPP_CASE_MATERIAL,
)

CONSUMES = (
    STATIC_TOOL_OBSERVATIONS,
    STATIC_TOOL_EVIDENCE,
    STATIC_TOOL_IO,
    LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    BUILD_ACTIONS,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    BUILD_WORKSPACES,
    PLANNING_FEEDBACK_CACHE,
    ANALYSIS_PLAN,
    ANALYSIS_PLAN_DOCUMENTS,
    TARGET_ARTIFACT_INPUTS,
    SOURCE_FILES,
    DECLARATION_SYMBOLS,
    COMPONENTS,
    TARGET_DOCUMENTS,
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
)

_BRANCH_ARTIFACTS = {
    ("build", "compiled"): CPP_BUILD_GRAPH,
    ("analysis", "ast"): CLANG_AST,
    ("analysis", "ir"): LLVM_IR,
    ("observations", "infer"): INFER_OBSERVATIONS,
    ("compiled", "binary"): CPP_BINARY_SYMBOLS,
}

SCHEMA = "appsec-review/cpp-compiled-analysis/2"
PROJECT_TASKS = ("projects",)
BRANCHES = ("compiled", "ast", "ir", "infer", "binary")
AST_NODE_LIMIT = 200000
AST_CALLABLE_KINDS = frozenset({"FunctionDecl", "CXXMethodDecl", "CXXConversionDecl",
                               "CXXConstructorDecl", "CXXDestructorDecl"})
AST_ENTITY_KINDS = AST_CALLABLE_KINDS | {"VarDecl", "RecordDecl", "CallExpr", "DeclRefExpr",
                                        "FieldDecl", "ParmVarDecl", "TypedefDecl"}
BRANCH_IDENTITY = {"compiled": "cpp-compiled-index/5", "ast": "clang-ast/9",
                   "ir": "llvm-ir/6",
                   "infer": "infer-cpp-adapter/6",
                   "binary": "elf-symbols/5"}
BINARY_SYMBOL_LIMIT = 250_000
BINARY_RECORDS_MAX_BYTES = 512 * 1024 * 1024
NATIVE_CPP_CPUS = "4"
NATIVE_CPP_MEMORY = "4g"
NATIVE_CPP_TIMEOUT_SECONDS = 1800
# Clang writes one syntax tree dump of every included header per translation unit, so this step's
# time grows with the unit count. Units the limit cuts off stay named gaps.
NATIVE_CPP_AST_SECONDS_PER_UNIT = 20
NATIVE_CPP_AST_TIMEOUT_MAX_SECONDS = 7200
NATIVE_CPP_PIDS_LIMIT = 512
_DEFAULT_CONTAINER_EXECUTOR = ContainerExecutor
_SKIPPED_UPSTREAM_STATUSES = frozenset({
    "SKIPPED_NA", "NOT_APPLICABLE", "SKIPPED_POLICY", "CONFIGURED_DISABLED",
})
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
INFER_CPUS = "4"
INFER_MEMORY_LIMIT = "4g"
# Capture and analysis share one limit that grows with the source file count. Capture may use half
# of it, so the files it captured are still analyzed when it is cut off.
INFER_TIMEOUT_SECONDS = 3600
INFER_SECONDS_PER_FILE = 20
INFER_TIMEOUT_MAX_SECONDS = 7200
INFER_PIDS_LIMIT = 512
INFER_CAPTURE_JOBS = "4"
# The heap limit below is per process, so only one analysis process fits in the container.
INFER_ANALYSIS_JOBS = "1"
INFER_LOG_SCAN_BYTES = 256 * 1024 * 1024
# 192 Mi words * 8 bytes/word = 1.5 GiB on 64-bit Linux, leaving 2.5 GiB inside the 4g cgroup
# for single-instruction allocation spikes, SQLite WAL, OCaml runtime pools, and Clang capture.
INFER_PULSE_MAX_HEAP_WORDS = 192 * 1024 * 1024
INFER_PROCEDURE_TIMEOUT_SECONDS = "60"
INFER_COMPACTION_HEAP_GB = "1"
INFER_OCAMLRUNPARAM = "o=40"


def _project_key(root: PurePosixPath) -> str:
    return "project-" + hashlib.sha256(root.as_posix().encode()).hexdigest()[:16]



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


def _case_root(unit: UnitContext, case_id: str) -> Path:
    return _job_output_dir(unit.job, CPP_CASE_MATERIAL) / case_id


def _checkpoint_root(unit: UnitContext, case_id: str) -> Path:
    """Beside ``out`` in the attempt: the tool containers can write to the case folder, not here."""
    return _job_output_dir(unit.job, CPP_CASE_MATERIAL).parents[1] / "checkpoints" / case_id


_DEFAULT_FILE_SHA256 = file_sha256
_HEX64_CHARS = frozenset("0123456789abcdef")
_CPP_SOURCE_SUFFIXES = frozenset({".c", ".cc", ".cpp", ".cxx", ".c++", ".m", ".mm"})
_DROPPED_OPTIONS_LISTED = 50
_DROPPED_OPTION_CHARS = 300
_BINARY_ARTIFACT_SUFFIXES = frozenset({".o", ".obj", ".a", ".so", ".dylib", ".dll", ".exe"})
_REPLAY_OUTPUT_SUFFIX = {"ir": ".ll", "cfg": ".cfg.txt", "ast": ".json"}


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and set(value) <= _HEX64_CHARS


def _run_validation_scope(root: Path):
    resolved = Path(root)
    return validation_scope(resolved) if resolved.is_dir() else nullcontext()


def _is_within_validation_root(validation: Any, path: Path) -> bool:
    real = os.path.realpath(path)
    return real != validation._run_root_real and real.startswith(validation._run_root_prefix)


def _evict_validation_path(validation: Any, path: Path, alias: tuple[int, int, int, int, int]) -> None:
    validation.aliases.pop(alias, None)
    real_path = Path(os.path.realpath(path))
    for hkey in [k for k in validation.hashes if k[0] == real_path]:
        validation.hashes.pop(hkey, None)
    ino_tag = f"{alias[0]}:{alias[1]}"
    for rkey in [
        k for k in validation.records
        if isinstance(k, tuple) and k and (
            k[0] in {"shard", "manifest"}
            or (k[0] == "cpp-ext-digest" and len(k) >= 2 and k[1] == ino_tag)
        )
    ]:
        validation.records.pop(rkey, None)


def _invalidate_mode_changed_paths(run_root: Path, paths: Iterable[Path]) -> None:
    validation = current_validation(run_root)
    if validation is None:
        return
    with validation.lock:
        for path in paths:
            if path.is_symlink() or not path.is_file():
                continue
            try:
                st = path.stat()
            except OSError:
                continue
            alias = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
            mode_key = ("cpp-compiled-mode", f"{st.st_dev}:{st.st_ino}", str(st.st_size))
            mode_val = stat.S_IMODE(st.st_mode)
            prev_mode = validation.records.get(mode_key)
            if prev_mode is not None and prev_mode != mode_val:
                _evict_validation_path(validation, path, alias)
                validation.records[mode_key] = mode_val


def _observed_file_digest(
    run_root: Path,
    path: Path,
    *,
    sha_fn: Callable[[Path], str] | None = None,
) -> str:
    fn = sha_fn or file_sha256
    if path.is_symlink() or not path.is_file():
        return fn(path)
    validation = current_validation(run_root)
    if validation is None:
        return fn(path)
    st = path.stat()
    alias = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    ino_tag = f"{st.st_dev}:{st.st_ino}"
    mode_key = ("cpp-compiled-mode", ino_tag, str(st.st_size))
    mode_val = stat.S_IMODE(st.st_mode)
    with validation.lock:
        prev_mode = validation.records.get(mode_key)
        if prev_mode is not None and prev_mode != mode_val:
            _evict_validation_path(validation, path, alias)
        if _is_within_validation_root(validation, path):
            if fn is _DEFAULT_FILE_SHA256:
                try:
                    digest = observed_digest(run_root, path)
                except ValueError:
                    digest = fn(path)
            else:
                cached = validation.aliases.get(alias)
                if cached is not None:
                    digest = cached
                else:
                    digest = fn(path)
                    cur = path.stat()
                    if (cur.st_dev, cur.st_ino, cur.st_size, cur.st_mtime_ns, cur.st_ctime_ns) == alias:
                        try:
                            remember_digest(run_root, path, digest)
                        except ValueError:
                            pass
        else:
            ext_key = ("cpp-ext-digest", ino_tag, alias, mode_val)
            cached_ext = validation.records.get(ext_key)
            if isinstance(cached_ext, str):
                digest = cached_ext
            else:
                for stale in [
                    k for k in validation.records
                    if isinstance(k, tuple) and len(k) >= 2 and k[0] == "cpp-ext-digest" and k[1] == ino_tag
                ]:
                    validation.records.pop(stale, None)
                digest = fn(path)
                cur = path.stat()
                if (cur.st_dev, cur.st_ino, cur.st_size, cur.st_mtime_ns, cur.st_ctime_ns) == alias:
                    validation.records[ext_key] = digest
        validation.records[mode_key] = mode_val
        return digest


def _verified_file_digest(
    run_root: Path,
    path: Path,
    expected: str,
    *,
    error_message: str = "target evidence integrity mismatch",
    sha_fn: Callable[[Path], str] | None = None,
) -> str:
    if not _is_hex64(expected):
        raise ValueError(error_message)
    fn = sha_fn or file_sha256
    if path.is_symlink() or not path.is_file():
        raise ValueError(error_message)
    validation = current_validation(run_root)
    if validation is None:
        actual = fn(path)
        if actual != expected:
            raise ValueError(error_message)
        return actual
    st = path.stat()
    alias = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    mode_key = ("cpp-compiled-mode", f"{st.st_dev}:{st.st_ino}", str(st.st_size))
    mode_val = stat.S_IMODE(st.st_mode)
    with validation.lock:
        prev_mode = validation.records.get(mode_key)
        if prev_mode is not None and prev_mode != mode_val:
            _evict_validation_path(validation, path, alias)
        if _is_within_validation_root(validation, path) and fn is _DEFAULT_FILE_SHA256:
            try:
                digest = verified_digest(run_root, path, expected)
            except ValueError as exc:
                raise ValueError(error_message) from exc
        else:
            digest = _observed_file_digest(run_root, path, sha_fn=fn)
            if digest != expected:
                raise ValueError(error_message)
        validation.records[mode_key] = mode_val
        return digest


def _remember_file_digest(
    run_root: Path,
    path: Path,
    digest: str,
    *,
    expected_size: int | None = None,
) -> None:
    if not _is_hex64(digest):
        return
    validation = current_validation(run_root)
    if validation is None or path.is_symlink() or not path.is_file():
        return
    try:
        st = path.stat()
    except OSError:
        return
    if expected_size is not None and st.st_size != expected_size:
        return
    if not _is_within_validation_root(validation, path):
        return
    try:
        remember_digest(run_root, path, digest)
    except (OSError, ValueError):
        return
    mode_key = ("cpp-compiled-mode", f"{st.st_dev}:{st.st_ino}", str(st.st_size))
    with validation.lock:
        validation.records[mode_key] = stat.S_IMODE(st.st_mode)


def _link_or_copy_file(source: Path, destination: Path) -> bool:
    if source.is_symlink() or not source.is_file():
        raise ValueError(f"cannot stage missing or symbolic file: {source}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists() or destination.is_symlink():
        destination.unlink()
    try:
        os.link(source, destination)
        return True
    except OSError:
        shutil.copyfile(source, destination)
        return False


def _link_or_copy_tree(source_dir: Path, destination_dir: Path) -> None:
    shutil.rmtree(destination_dir, ignore_errors=True)
    destination_dir.mkdir(parents=True, exist_ok=True)
    try:
        destination_dir.chmod(0o755)
    except OSError:
        pass
    for root_str, dirs, files in os.walk(source_dir, followlinks=False):
        root_path = Path(root_str)
        rel = root_path.relative_to(source_dir)
        dst_root = destination_dir / rel if rel.parts else destination_dir
        dirs[:] = sorted(d for d in dirs if not (root_path / d).is_symlink())
        for dname in dirs:
            sub = dst_root / dname
            sub.mkdir(parents=True, exist_ok=True)
            try:
                sub.chmod(0o755)
            except OSError:
                pass
        for fname in sorted(files):
            src_file = root_path / fname
            if src_file.is_symlink() or not src_file.is_file():
                continue
            dst_file = dst_root / fname
            if not _link_or_copy_file(src_file, dst_file):
                try:
                    dst_file.chmod(0o644)
                except OSError:
                    pass


def _artifact(run_root: Path, path: Path) -> dict[str, Any]:
    return {"path": path.relative_to(run_root).as_posix(), "sha256": _observed_file_digest(run_root, path),
            "size_bytes": path.stat().st_size}


def _json_artifact(unit: UnitContext, path: Path, value: Any, *, immutable: bool = False) -> dict[str, Any]:
    payload = canonical_json(value)
    digest = hashlib.sha256(payload).hexdigest()
    if immutable:
        path = path.with_name(f"{path.stem}-{digest}{path.suffix}")
        if path.exists():
            _verified_file_digest(unit.job.run_root, path, digest, error_message="immutable C++ artifact changed")
        else:
            protected_json(path, value)
            _remember_file_digest(unit.job.run_root, path, digest, expected_size=len(payload))
    else:
        atomic_bytes(path, payload)
        _remember_file_digest(unit.job.run_root, path, digest, expected_size=len(payload))
    return _artifact(unit.job.run_root, path)


# A language build that completed with named gaps (build-output classification heuristics, an unrecognised
# compiler probe) still materialised a workspace and an exact command set; its gaps travel with the case. On
# smoke-cpp run 2026-11-14-0005 a single low-confidence build-output heuristic gap made the only build unit
# BLOCKED_BY_COMPILE, so clangd, the Clang AST/IR producers and SVF indexed nothing (T-5016). The CodeQL
# planner applies the same rule (planning.py _USABLE_BUILD_STATUSES).
_USABLE_BUILD_STATUSES = frozenset({"SUCCEEDED", "NOT_APPLICABLE", "COMPLETED_WITH_GAPS"})


def _terminal_gap(output: Mapping[str, Any]) -> str | None:
    if output.get("terminal_status") in _USABLE_BUILD_STATUSES:
        receipt = output.get("build_receipt", output)
        database = receipt.get("native_compile_database")
        if receipt.get("family") == "native" and isinstance(database, Mapping) and database.get("entry_count") == 0:
            return "capture-backed native compile database is empty"
        return None
    gaps = output.get("gaps", ())
    from appsec_review.jobs.job_project_build.enforcement import gap_text
    return gap_text(gaps[0]) if gaps else "upstream C++ case action did not succeed"


def _checkpoint_identity(unit: UnitContext, case_id: str, stage: str, values: Mapping[str, Any],
                         *, tool_id: str = "tool-native-cpp") -> str:
    from appsec_review.config.assurance import ReviewPolicy
    policy = getattr(unit.job, "review_policy", ReviewPolicy())
    tool = load_catalog(unit.job.repository_root).tool(tool_id) if (
        unit.job.repository_root / "containers" / "catalog.toml").is_file() else None
    tool_identity = ({"tag": tool.tag, "version": tool.version,
                      "expected_image_id": tool.expected_image_id} if tool else
                     {"injected_executor": True})
    return hashlib.sha256(canonical_json({"schema": "appsec-review/cpp-checkpoint/1",
        "project": case_id, "stage": stage,
        "tool": tool_identity, "values": values,
        "releases": {key: policy.releases.values.get(key) for key in ("platform", "validation", tool_id)}
        })).hexdigest()


def _load_checkpoint(unit: UnitContext, case_id: str, stage: str, identity: str) -> Mapping[str, Any] | None:
    from appsec_review.config.assurance import ReviewPolicy
    policy = getattr(unit.job, "review_policy", ReviewPolicy())
    tool_id = "tool-infer" if stage == "branch-infer" else "tool-native-cpp"
    reusable, reason = policy.releases.require("platform", "validation", tool_id)
    if not reusable:
        unit.job.events.write("CHECKPOINT_MISSED", scope_id=case_id, action=stage, reason=reason)
        return None
    path = _checkpoint_root(unit, case_id) / f"{stage}.json"
    if not path.is_file() or path.is_symlink():
        return None
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    if document.get("identity") != identity or not isinstance(document.get("result"), Mapping):
        return None
    result = dict(document["result"])
    def intact(value: Any) -> bool:
        if isinstance(value, Mapping):
            if isinstance(value.get("path"), str) and isinstance(value.get("sha256"), str):
                artifact = unit.job.run_root / value["path"]
                if (artifact.is_symlink() or unit.job.run_root.resolve() not in artifact.resolve().parents
                        or not artifact.is_file()):
                    return False
                try:
                    _verified_file_digest(unit.job.run_root, artifact, str(value["sha256"]))
                except ValueError:
                    return False
            return True
        return all(intact(item) for item in value) if isinstance(value, list) else True

    if not all(intact(value) for key, value in result.items() if key == "evidence" or isinstance(value, Mapping)):
        return None
    if result.get("checkpointable") is False or (
            result.get("terminal_status") != "SUCCEEDED" and result.get("checkpointable") is not True):
        return None
    return {**result, "checkpoint_reused": True}


def _save_checkpoint(unit: UnitContext, case_id: str, stage: str, identity: str,
                     result: Mapping[str, Any]) -> None:
    if result.get("checkpointable") is False or (
            result.get("terminal_status") != "SUCCEEDED" and result.get("checkpointable") is not True):
        return
    atomic_json(_checkpoint_root(unit, case_id) / f"{stage}.json",
                {"schema": "appsec-review/cpp-checkpoint/1", "identity": identity,
                 "project_key": case_id, "stage": stage, "result": dict(result)})


_SYSROOT_EXPORT_SCRIPT = """\
import os, shutil

MAX_FILES = 50000
MAX_BYTES = 512 * 1024 * 1024
MAX_FILE_BYTES = 8 * 1024 * 1024
files = 0
total = 0

def copy_entry(src, dst):
    global files, total
    if files >= MAX_FILES or total >= MAX_BYTES:
        return
    try:
        real = os.path.realpath(src)
        if not (real == "/usr" or real.startswith("/usr/")) or not os.path.isfile(real):
            return
        size = os.path.getsize(real)
        if size > MAX_FILE_BYTES or total + size > MAX_BYTES:
            return
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copyfile(real, dst)
        os.chmod(dst, 0o644)
        files += 1
        total += size
    except OSError:
        return

inc = "/usr/include"
if os.path.isdir(inc):
    for root, dirs, names in os.walk(inc, followlinks=True):
        rel = os.path.relpath(root, inc)
        parts = [] if rel == "." else rel.split(os.sep)
        if "c++" in parts:
            dirs[:] = []
            continue
        dirs.sort()
        for name in sorted(names):
            copy_entry(os.path.join(root, name), os.path.join("/workspace/usr/include", rel, name))

lib = "/usr/lib"
if os.path.isdir(lib):
    for root, dirs, names in os.walk(lib, followlinks=False):
        rel = os.path.relpath(root, lib)
        parts = [] if rel == "." else rel.split(os.sep)
        if parts and (parts[0] == "gcc" or parts[0].startswith("llvm-")):
            dirs[:] = []
            continue
        dirs.sort()
        if any(part in ("include", "mkspecs") for part in parts):
            for name in sorted(names):
                copy_entry(os.path.join(root, name), os.path.join("/workspace/usr/lib", rel, name))
"""


def _scrub_staged_sysroot(sysroot_dir: Path) -> str | None:
    if not sysroot_dir.exists():
        return None
    if sysroot_dir.is_symlink():
        sysroot_dir.unlink(missing_ok=True)
        return None
    for entry in sorted(sysroot_dir.rglob("*"), key=lambda item: len(item.parts), reverse=True):
        try:
            if entry.is_symlink() or (not entry.is_file() and not entry.is_dir()):
                entry.unlink(missing_ok=True)
            elif entry.is_file():
                entry.chmod(0o644)
            elif entry.is_dir():
                if not any(entry.iterdir()):
                    entry.rmdir()
                else:
                    entry.chmod(0o755)
        except OSError:
            continue
    usr_dir = sysroot_dir / "usr"
    if not usr_dir.is_dir():
        shutil.rmtree(sysroot_dir, ignore_errors=True)
        return None
    hasher = hashlib.sha256()
    file_count = 0
    for path in sorted(usr_dir.rglob("*")):
        if path.is_file() and not path.is_symlink():
            rel = path.relative_to(sysroot_dir).as_posix()
            hasher.update(rel.encode("utf-8") + b"\x00")
            hasher.update(hashlib.sha256(path.read_bytes()).digest() + b"\n")
            file_count += 1
    if file_count == 0:
        shutil.rmtree(sysroot_dir, ignore_errors=True)
        return None
    try:
        sysroot_dir.chmod(0o755)
    except OSError:
        pass
    return hasher.hexdigest()


def _sysroot_digest(case_root: Path) -> str | None:
    marker = case_root / "sysroot" / ".sysroot-sha256"
    if marker.is_file() and not marker.is_symlink():
        value = marker.read_text(encoding="utf-8", errors="replace").strip()
        if re.fullmatch(r"[0-9a-f]{64}", value):
            return value
    return _scrub_staged_sysroot(case_root / "sysroot")


def _receipt_build_image(receipt: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(receipt, Mapping):
        return None
    merged: dict[str, Any] = {}
    for key in ("accepted_image", "image"):
        candidate = receipt.get(key)
        if isinstance(candidate, Mapping):
            merged.update(candidate)
    tag = merged.get("image_tag") or merged.get("tag")
    image_id = merged.get("image_id")
    if not isinstance(tag, str) or not tag or not isinstance(image_id, str) or not image_id:
        return None
    merged["tag"] = tag
    merged["image_tag"] = tag
    merged.setdefault("family", receipt.get("family") or merged.get("profile") or "native")
    merged.setdefault("user", "1000:1000")
    return merged


def _reuse_prior_attempt_sysroot(
    case_root: Path,
    *,
    run_root: Path | None,
    language_build_handoff_sha256: str | None,
) -> str | None:
    """Reuse a verified sysroot staged from the identical ``job_language_build`` handoff in an earlier attempt."""
    if run_root is None or not language_build_handoff_sha256:
        return None
    case_id = case_root.name
    instance_dir = run_root / "jobs" / "job_cpp_compiled_analysis" / "default"
    if not instance_dir.is_dir():
        return None
    for prior_dir in sorted(instance_dir.glob("attempt_*"), reverse=True):
        if not prior_dir.is_dir() or prior_dir.is_symlink():
            continue
        prior_sysroot = prior_dir / "out" / CPP_CASE_MATERIAL.name / case_id / "sysroot"
        if prior_sysroot == case_root / "sysroot" or not prior_sysroot.is_dir() or prior_sysroot.is_symlink():
            continue
        plan_path = prior_dir / "out" / CPP_PLAN_AND_SUMMARY.name / "accepted-cpp-plan.json"
        if not plan_path.is_file() or plan_path.is_symlink():
            continue
        try:
            plan_doc = json.loads(plan_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        actions = plan_doc.get("actions") if isinstance(plan_doc, Mapping) else None
        if not isinstance(actions, list) or not any(
            isinstance(item, Mapping)
            and item.get("project_key") == case_id
            and item.get("language_build_handoff_sha256") == language_build_handoff_sha256
            for item in actions
        ):
            continue
        dst = case_root / "sysroot"
        shutil.rmtree(dst, ignore_errors=True)
        shutil.copytree(prior_sysroot, dst, symlinks=False)
        digest = _scrub_staged_sysroot(dst)
        if digest is not None:
            marker = dst / ".sysroot-sha256"
            marker.write_text(digest + "\n", encoding="utf-8")
            marker.chmod(0o644)
            return digest
        shutil.rmtree(dst, ignore_errors=True)
    return None


def stage_build_sysroot(case_root: Path, receipt: Mapping[str, Any], *,
                        repository_root: Path | None = None,
                        metadata_root: Path | None = None,
                        run_root: Path | None = None,
                        language_build_handoff_sha256: str | None = None,
                        runner=None, image_verifier=None) -> str | None:
    """Stage ``/usr/include`` and ``/usr/lib`` header trees from the build image into ``case_root/sysroot``.

    Handles missing or untagged ephemeral derived images gracefully by re-materializing retained
    run-scoped project images or reusing verified same-handoff sysroots before falling back to the
    pinned native build image when available, or returning ``None`` in offline environments.
    """
    if uses_windows_container(receipt):
        return None
    image = _receipt_build_image(receipt)
    if image is None:
        return None
    base_id = derived_base_image_id(image)
    profile_name = str(image.get("family") or "native")
    user = str(image.get("user") or "1000:1000")
    primary_image_id = str(image["image_id"])
    if base_id is not None and (metadata_root is not None or run_root is not None):
        remat_id = ensure_retained_project_image(
            image,
            metadata_root=metadata_root,
            run_root=run_root,
            runner=runner,
            image_verifier=image_verifier,
        )
        if remat_id is not None:
            primary_image_id = remat_id
    try:
        candidates: list[BuildProfile] = [BuildProfile(
            name=profile_name,
            tag=str(image["tag"]),
            image_id=primary_image_id,
            user=user,
            derived_from_image_id=base_id,
        )]
    except ValueError:
        return None
    if base_id is not None:
        base_tag = "appsec-review/build-native:1.0.0"
        if repository_root is not None and (repository_root / "containers" / "catalog.toml").is_file():
            import tomllib
            try:
                catalog_doc = tomllib.loads((repository_root / "containers" / "catalog.toml").read_text(encoding="utf-8"))
                for entry in catalog_doc.get("images", ()):
                    if isinstance(entry, Mapping) and entry.get("id") == f"build-{profile_name}" and entry.get("tag"):
                        base_tag = str(entry["tag"])
                        break
            except (OSError, ValueError):
                pass
        try:
            candidates.append(BuildProfile(name=profile_name, tag=base_tag, image_id=base_id, user=user))
        except ValueError:
            pass
    sysroot_dir = case_root / "sysroot"
    for index, profile in enumerate(candidates):
        if index == 1 and base_id is not None:
            reused = _reuse_prior_attempt_sysroot(
                case_root,
                run_root=run_root,
                language_build_handoff_sha256=language_build_handoff_sha256,
            )
            if reused is not None:
                return reused
        shutil.rmtree(sysroot_dir, ignore_errors=True)
        sysroot_dir.mkdir(parents=True, exist_ok=True)
        executor = BuildContainerExecutor(
            profile, timeout_seconds=120, output_bytes=4 * 1024 * 1024,
            network="none", runner=runner, image_verifier=image_verifier,
        )
        try:
            executor.resolve()
            outcome = executor.execute(
                ["/usr/bin/python3", "-c", _SYSROOT_EXPORT_SCRIPT],
                workspace=sysroot_dir, working_directory=".", environment={},
            )
        except (KeyError, RuntimeError, ValueError, TimeoutError, OSError, SignatureVerificationError):
            shutil.rmtree(sysroot_dir, ignore_errors=True)
            continue
        if outcome.exit_code != 0 or outcome.timed_out:
            shutil.rmtree(sysroot_dir, ignore_errors=True)
            continue
        digest = _scrub_staged_sysroot(sysroot_dir)
        if digest is not None:
            marker = sysroot_dir / ".sysroot-sha256"
            marker.write_text(digest + "\n", encoding="utf-8")
            marker.chmod(0o644)
            return digest
    shutil.rmtree(sysroot_dir, ignore_errors=True)
    return None


class _NativeCppCatalog:
    """Apply C++ replay resource bounds and optional verified derived-image override without mutating catalog files."""

    def __init__(self, base_catalog: Any, override_tool: ToolImage, target_tool_id: str = "tool-native-cpp"):
        self._base = base_catalog
        self._override = override_tool
        self._target_tool_id = target_tool_id

    def __getattr__(self, name: str) -> Any:
        return getattr(self._base, name)

    @property
    def admission_timeout_seconds(self) -> int:
        base_timeout = int(getattr(self._base, "admission_timeout_seconds", 3600))
        if base_timeout < 3600:
            return base_timeout
        return max(base_timeout, INFER_TIMEOUT_MAX_SECONDS + NATIVE_CPP_AST_TIMEOUT_MAX_SECONDS + 1800)

    def tool(self, tool_id: str) -> ToolImage:
        if tool_id == self._target_tool_id:
            return self._override
        return self._base.tool(tool_id)


def _native_cpp_timeout_seconds(mode: str, translation_units: int) -> int:
    if mode != "ast":
        return NATIVE_CPP_TIMEOUT_SECONDS
    return max(NATIVE_CPP_TIMEOUT_SECONDS,
               min(translation_units * NATIVE_CPP_AST_SECONDS_PER_UNIT, NATIVE_CPP_AST_TIMEOUT_MAX_SECONDS))


class _NativeCppExecutor(ContainerExecutor):
    """Run ``tool-native-cpp`` with staged ``native.py``, raised bounds, and live derived build images when present."""

    def __init__(self, catalog: Any, run_root: Path, *, repository_root: Path,
                 metadata_root: Path | None = None,
                 build_receipt: Mapping[str, Any] | None = None,
                 timeout_seconds: int = NATIVE_CPP_TIMEOUT_SECONDS, **kwargs: Any):
        base_tool = catalog.tool("tool-native-cpp")
        upgraded = replace(
            base_tool,
            cpus=NATIVE_CPP_CPUS,
            memory=NATIVE_CPP_MEMORY,
            timeout_seconds=max(base_tool.timeout_seconds, timeout_seconds),
            pids_limit=max(base_tool.pids_limit, NATIVE_CPP_PIDS_LIMIT),
        )
        self._fallback_tool = upgraded
        self._derived_base_id: str | None = None
        self._metadata_root = metadata_root
        self.repository_root = repository_root
        image = _receipt_build_image(build_receipt)
        self._receipt_image = image
        base_id = derived_base_image_id(image) if (isinstance(image, Mapping)
                                                   and not uses_windows_container(build_receipt or {})) else None
        active_tool = upgraded
        if isinstance(image, Mapping) and base_id is not None and image.get("tag") and image.get("image_id"):
            self._derived_base_id = base_id
            active_tool = replace(
                upgraded,
                tag=str(image["tag"]),
                expected_image_id=str(image["image_id"]),
                user=str(image.get("user") or upgraded.user),
            )
        super().__init__(_NativeCppCatalog(catalog, active_tool), run_root, **kwargs)

    def resolve_image(self, tool: ToolImage) -> str:
        if tool.tool_id == "tool-native-cpp" and self._derived_base_id is not None:
            outcome = self._run_control(("docker", "image", "inspect", tool.tag, "--format", "{{.Id}}"))
            image_id = outcome.stdout.decode("utf-8", "replace").strip() if outcome.exit_code == 0 and not outcome.timed_out else ""
            expected_id = tool.expected_image_id
            if (not image_id or image_id != expected_id) and isinstance(self._receipt_image, Mapping):
                remat_id = ensure_retained_project_image(
                    self._receipt_image,
                    metadata_root=self._metadata_root,
                    run_root=self.run_root,
                    image_verifier=self._image_verifier,
                )
                if remat_id is not None:
                    expected_id = remat_id
                    image_id = remat_id
            if image_id and image_id == expected_id and re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
                # Check that the derived image carries clang-18 (or fall back to pinned tool-native-cpp + /scratch/sysroot).
                probe = self._run_control(("docker", "run", "--rm", "--network", "none", "--entrypoint", "/usr/bin/test",
                                           image_id, "-x", "/usr/bin/clang-18"))
                if probe.exit_code == 0 and not probe.timed_out:
                    verifier = self._image_verifier if self._image_verifier is not None else default_image_verifier()
                    verifier.verify(self._derived_base_id, reference=f"base of {tool.tag}")
                    return image_id
            # Derived image was untagged or lacks clang-18: fall back seamlessly to pinned tool-native-cpp.
            self._derived_base_id = None
            self.catalog = _NativeCppCatalog(self.catalog._base, self._fallback_tool)
            return super().resolve_image(self._fallback_tool)
        return super().resolve_image(tool)

    def execute(self, request: ExecutionRequest):
        if request.tool_id == "tool-native-cpp" and request.argv and request.argv[0] == "/opt/appsec/native.py":
            driver_src = _native_driver(self.repository_root)
            if driver_src is not None:
                scratch = request.scratch_root.resolve()
                scratch.mkdir(parents=True, exist_ok=True)
                staged_driver = scratch / "_native_driver.py"
                shutil.copyfile(driver_src, staged_driver)
                staged_driver.chmod(0o644)
                request = replace(
                    request,
                    argv=("/usr/bin/python3", "/scratch/_native_driver.py", *request.argv[1:]),
                    memory=request.memory or NATIVE_CPP_MEMORY,
                )
        return super().execute(request)


def _native_driver(repository_root: Path) -> Path | None:
    """The checkout's driver script, which replaces the image's own copy, or None to use that copy."""
    path = repository_root / "containers" / "tools" / "native-cpp" / "native.py"
    return path if path.is_file() and not path.is_symlink() else None


def native_driver_identity(_target: Path | None, _run_root: Path, repository_root: Path) -> str:
    """The driver decides what the analyzers do, but neither the job's settings nor its image change with it."""
    driver = _native_driver(repository_root)
    return hashlib.sha256(canonical_json({"native_driver": file_sha256(driver) if driver else None})).hexdigest()


def _lookup_build_receipt(unit: UnitContext, case_id: str) -> Mapping[str, Any] | None:
    for upstream_id in ("catalog.projects", "prepare.projects"):
        try:
            projects = unit.output(upstream_id).get("projects", {})
        except Exception:
            continue
        if isinstance(projects, Mapping):
            entry = projects.get(case_id)
            if isinstance(entry, Mapping) and isinstance(entry.get("build_receipt"), Mapping):
                return entry["build_receipt"]
    return None


def _run_tool(unit: UnitContext, case_id: str, argv: tuple[str, ...], executor_factory=None,
              label: str = "", *, translation_units: int = 0) -> Mapping[str, Any]:
    root = _case_root(unit, case_id)
    if executor_factory is not None:
        executor = executor_factory(unit)
    elif ContainerExecutor is _DEFAULT_CONTAINER_EXECUTOR:
        executor = _NativeCppExecutor(
            load_catalog(unit.job.repository_root), unit.job.run_root,
            repository_root=unit.job.repository_root,
            metadata_root=getattr(unit.job, "metadata_root", None),
            build_receipt=_lookup_build_receipt(unit, case_id),
            timeout_seconds=_native_cpp_timeout_seconds(argv[0], translation_units),
        )
    else:
        executor = ContainerExecutor(load_catalog(unit.job.repository_root), unit.job.run_root)
    result = executor.execute(ExecutionRequest(
        tool_id="tool-native-cpp", argv=("/opt/appsec/native.py", *argv),
        target_root=unit.job.target_root or unit.job.repository_root, scratch_root=root,
    ))
    receipt = root / "execution.json"
    receipt_digest = _observed_file_digest(unit.job.run_root, receipt)
    retained = unit.unit_root / f"{case_id}-{label or argv[0]}-{receipt_digest}-execution.json"
    retained.parent.mkdir(parents=True, exist_ok=True)
    if retained.exists():
        if retained.is_symlink() or _observed_file_digest(unit.job.run_root, retained) != receipt_digest:
            raise ValueError("retained compiler execution changed")
    else:
        shutil.copyfile(receipt, retained)
        _remember_file_digest(unit.job.run_root, retained, receipt_digest)
    retained_artifact = _artifact(unit.job.run_root, retained)
    evidence = [retained_artifact]
    stream_artifacts: list[dict[str, Any]] = []
    for stream in ("stdout", "stderr"):
        source = unit.job.run_root / getattr(result, f"{stream}_path")
        digest = _observed_file_digest(unit.job.run_root, source)
        destination = root / "evidence" / "execution" / f"{digest}-{stream}.bin"
        destination.parent.mkdir(parents=True, exist_ok=True)
        if not destination.exists():
            _link_or_copy_file(source, destination)
            _remember_file_digest(unit.job.run_root, destination, digest)
        elif destination.is_symlink() or _observed_file_digest(unit.job.run_root, destination) != digest:
            raise ValueError("retained compiler stream changed")
        stream_entry = {**_artifact(unit.job.run_root, destination),
                        "original_path": source.relative_to(unit.job.run_root).as_posix()}
        evidence.append(stream_entry)
        stream_artifacts.append(stream_entry)
    mode = "binary" if argv[0] == "symbols" else argv[0]
    exec_ev_path = root / "analysis" / mode / "execution-evidence.json"
    exec_ev_payload = canonical_json({"artifacts": evidence})
    atomic_bytes(exec_ev_path, exec_ev_payload)
    _remember_file_digest(
        unit.job.run_root,
        exec_ev_path,
        hashlib.sha256(exec_ev_payload).hexdigest(),
        expected_size=len(exec_ev_payload),
    )
    return {"execution": retained_artifact, "stream_evidence": stream_artifacts,
            "exit_code": result.exit_code,
            "timed_out": result.timed_out, "oom_killed": result.oom_killed,
            "image_id": result.image_id, "image_digest": result.image_digest,
            "argv_identity": result.argv_identity}


@dataclass(frozen=True, slots=True)
class _CachedTuReplay:
    output_path: Path
    output_sha256: str
    stderr: str
    execution: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class _CachedInferRun:
    report_path: Path
    report_sha256: str
    log_path: Path | None
    log_sha256: str | None
    stats_path: Path | None
    stats_sha256: str | None
    execution: Mapping[str, Any]


@dataclass
class _CompilationDedupState:
    run_root: Path
    replays: dict[str, _CachedTuReplay] = field(default_factory=dict)
    infer_runs: dict[str, _CachedInferRun] = field(default_factory=dict)
    binaries: dict[tuple[str, str, str], tuple[dict[str, Any], Mapping[str, Any]]] = field(default_factory=dict)


_ACTIVE_DEDUP: ContextVar[_CompilationDedupState | None] = ContextVar("cpp_compilation_dedup", default=None)


@contextmanager
def compilation_dedup_scope(run_root: Path) -> Iterator[_CompilationDedupState]:
    resolved = Path(run_root).resolve()
    existing = _ACTIVE_DEDUP.get()
    if existing is not None and existing.run_root == resolved:
        yield existing
        return
    state = _CompilationDedupState(run_root=resolved)
    token = _ACTIVE_DEDUP.set(state)
    try:
        yield state
    finally:
        _ACTIVE_DEDUP.reset(token)


def _current_dedup(run_root: Path) -> _CompilationDedupState | None:
    state = _ACTIVE_DEDUP.get()
    if state is None:
        return None
    return state if state.run_root == Path(run_root).resolve() else None


_NON_HEADER_BUILD_NAMES = frozenset({
    "CMakeLists.txt", "CMakeCache.txt", "Makefile", "GNUmakefile", "meson.build", "configure", "configure.ac",
    "compile_commands.json", "link-commands.json",
})
_NON_HEADER_BUILD_SUFFIXES = frozenset({
    ".cmake", ".ninja", ".mk", ".md", ".json", ".toml", ".yaml", ".yml", ".log", ".stamp", ".d",
})


def _is_candidate_include_path(scratch_path: str, excluded_suffixes: frozenset[str]) -> bool:
    posix = PurePosixPath(scratch_path)
    if posix.name in _NON_HEADER_BUILD_NAMES:
        return False
    suffix = posix.suffix.lower()
    return suffix not in excluded_suffixes and suffix not in _NON_HEADER_BUILD_SUFFIXES


def _case_headers_fingerprint(mapping: Mapping[str, Any]) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    headers = sorted(
        (str(item["scratch_path"]), str(item["sha256"]))
        for item in mapping.get("files", ())
        if isinstance(item, Mapping)
        and isinstance(item.get("scratch_path"), str)
        and isinstance(item.get("sha256"), str)
        and _is_candidate_include_path(str(item["scratch_path"]), _CPP_SOURCE_SUFFIXES)
    )
    build_headers = sorted(
        (str(item["scratch_path"]), str(item["sha256"]))
        for item in mapping.get("build_files", ())
        if isinstance(item, Mapping)
        and isinstance(item.get("scratch_path"), str)
        and isinstance(item.get("sha256"), str)
        and _is_candidate_include_path(str(item["scratch_path"]), _BINARY_ARTIFACT_SUFFIXES)
    )
    return headers, build_headers


def _executor_cache_identity(cataloged: Mapping[str, Any], executor_factory: Any, default_tool: str) -> str:
    if executor_factory is not None:
        return f"factory:{id(executor_factory)}"
    image = _receipt_build_image(cataloged.get("build_receipt"))
    if default_tool == "tool-native-cpp" and isinstance(image, Mapping) and image.get("image_id"):
        return f"image:{image['image_id']}"
    return f"tool:{default_tool}"


def _tu_replay_cache_key(
    unit: UnitContext,
    case_root: Path,
    row: Mapping[str, Any],
    mode: str,
    *,
    headers_fp: tuple[list[tuple[str, str]], list[tuple[str, str]]],
    sysroot_fp: str,
    image_fp: str,
) -> str | None:
    raw_file = row.get("file")
    source_sha = row.get("source_sha256")
    if not isinstance(raw_file, str) or not _is_hex64(source_sha):
        return None
    rel_scratch = raw_file.removeprefix("/scratch/")
    staged_src = case_root / Path(*PurePosixPath(rel_scratch).parts)
    if staged_src.is_symlink() or not staged_src.is_file():
        return None
    try:
        if _observed_file_digest(unit.job.run_root, staged_src) != source_sha:
            return None
    except (OSError, ValueError):
        return None
    cmd_sha = row.get("command_sha256")
    if not _is_hex64(cmd_sha):
        cmd_sha = hashlib.sha256(canonical_json({
            "arguments": list(row.get("arguments", ())),
            "directory": str(row.get("directory", "")),
        })).hexdigest()
    uses_build_inc = (
        row.get("directory") == "/scratch/build"
        or any("/scratch/build" in str(arg) for arg in row.get("arguments", ()))
    )
    extra: dict[str, Any] = {}
    if mode == "ast":
        extra["ast_filters"] = sorted({str(x) for x in (row.get("ast_filters") or ()) if str(x)})
        extra["ast_linkages"] = sorted({str(x) for x in (row.get("ast_linkages") or ()) if str(x)})
    return hashlib.sha256(canonical_json({
        "schema": "appsec-review/cpp-tu-replay-key/1",
        "mode": mode,
        "command_sha256": cmd_sha,
        "source_sha256": source_sha,
        "file": raw_file,
        "headers": headers_fp[0],
        "build_headers": headers_fp[1] if uses_build_inc else [],
        "sysroot": sysroot_fp,
        "image": image_fp,
        **extra,
    })).hexdigest()


def _is_valid_replay_output_for_cache(mode: str, path: Path) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    size = path.stat().st_size
    if mode == "ast":
        if size == 0 or size > 512 * 1024 * 1024:
            return False
        try:
            _load_ast_document(path)
        except Exception:
            return False
        return True
    if mode == "ir":
        return 0 < size <= seeded.MAX_IR_BYTES
    if mode == "cfg":
        return size <= seeded.MAX_CFG_BYTES
    return False


def _stage_reused_execution_evidence(
    unit: UnitContext,
    case_id: str,
    root: Path,
    mode: str,
    source_execution: Mapping[str, Any],
    *,
    label: str = "",
) -> Mapping[str, Any]:
    run_root = unit.job.run_root
    src_exec_meta = source_execution["execution"]
    src_exec_path = run_root / str(src_exec_meta["path"])
    exec_sha = _verified_file_digest(run_root, src_exec_path, str(src_exec_meta["sha256"]))
    retained = unit.unit_root / f"{case_id}-{label or mode}-{exec_sha}-execution.json"
    retained.parent.mkdir(parents=True, exist_ok=True)
    if retained.exists():
        if retained.is_symlink() or _observed_file_digest(run_root, retained) != exec_sha:
            raise ValueError("retained compiler execution changed")
    else:
        shutil.copyfile(src_exec_path, retained)
        _remember_file_digest(run_root, retained, exec_sha)
    retained_art = _artifact(run_root, retained)
    evidence: list[dict[str, Any]] = [retained_art]
    staged_streams: list[dict[str, Any]] = []
    for stream_item in source_execution.get("stream_evidence", ()):
        if not isinstance(stream_item, Mapping):
            continue
        src_stream = run_root / str(stream_item["path"])
        stream_sha = _verified_file_digest(run_root, src_stream, str(stream_item["sha256"]))
        dst_stream = root / "evidence" / "execution" / Path(str(stream_item["path"])).name
        if not dst_stream.exists():
            _link_or_copy_file(src_stream, dst_stream)
            _remember_file_digest(run_root, dst_stream, stream_sha)
        elif dst_stream.is_symlink() or _observed_file_digest(run_root, dst_stream) != stream_sha:
            raise ValueError("retained compiler stream changed")
        entry = {
            **_artifact(run_root, dst_stream),
            "original_path": str(stream_item.get("original_path") or stream_item["path"]),
        }
        evidence.append(entry)
        staged_streams.append(entry)
    exec_ev_path = root / "analysis" / mode / "execution-evidence.json"
    exec_ev_payload = canonical_json({"artifacts": evidence})
    atomic_bytes(exec_ev_path, exec_ev_payload)
    _remember_file_digest(
        run_root,
        exec_ev_path,
        hashlib.sha256(exec_ev_payload).hexdigest(),
        expected_size=len(exec_ev_payload),
    )
    return {
        **source_execution,
        "execution": retained_art,
        "stream_evidence": staged_streams,
    }


def _write_replay_json_artifact(unit: UnitContext, root: Path, mode: str, rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    replay_path = root / seeded.REPLAY[mode]
    normalized_rows = [dict(row) for row in rows]
    payload = canonical_json(normalized_rows)
    tool_input_json(replay_path, normalized_rows)
    _remember_file_digest(
        unit.job.run_root,
        replay_path,
        hashlib.sha256(payload).hexdigest(),
        expected_size=len(payload),
    )
    return _artifact(unit.job.run_root, replay_path)


def _run_replay_with_dedup(
    unit: UnitContext,
    case_id: str,
    cataloged: Mapping[str, Any],
    subset: Sequence[Mapping[str, Any]],
    mode: str,
    executor_factory: Any = None,
    *,
    write_subset_file: bool,
    label: str = "",
) -> tuple[dict[str, Any] | None, Mapping[str, Any]]:
    root = _case_root(unit, case_id)
    run_root = unit.job.run_root
    suffix = _REPLAY_OUTPUT_SUFFIX[mode]
    destination = root / "analysis" / mode
    state = _current_dedup(run_root)
    cache = state.replays if state is not None else {}
    headers_fp = _case_headers_fingerprint(cataloged["mapping"])
    sysroot_fp = _sysroot_digest(root) or ""
    image_fp = _executor_cache_identity(cataloged, executor_factory, "tool-native-cpp")

    keys_by_pos: list[str | None] = []
    cached_by_pos: dict[int, _CachedTuReplay] = {}
    to_execute_positions: list[int] = []
    first_exec_idx_for_key: dict[str, int] = {}
    intra_dup_of_exec_idx: dict[int, int] = {}

    for pos, row in enumerate(subset):
        key = _tu_replay_cache_key(
            unit, root, row, mode,
            headers_fp=headers_fp, sysroot_fp=sysroot_fp, image_fp=image_fp,
        )
        keys_by_pos.append(key)
        if key is not None:
            hit = cache.get(key)
            if hit is not None:
                try:
                    _verified_file_digest(run_root, hit.output_path, hit.output_sha256)
                    cached_by_pos[pos] = hit
                    continue
                except ValueError:
                    cache.pop(key, None)
            if key in first_exec_idx_for_key:
                intra_dup_of_exec_idx[pos] = first_exec_idx_for_key[key]
                continue
            first_exec_idx_for_key[key] = len(to_execute_positions)
        to_execute_positions.append(pos)

    if len(to_execute_positions) == len(subset):
        replay_artifact = _write_replay_json_artifact(unit, root, mode, subset) if write_subset_file else None
        execution = _run_tool(unit, case_id, (mode,), executor_factory, label=label,
                              translation_units=len(subset))
        if not execution["timed_out"] and not execution["oom_killed"] and execution["exit_code"] in (0, 2):
            receipt_path = destination / "receipt.json"
            if receipt_path.is_file() and not receipt_path.is_symlink():
                try:
                    records = json.loads(receipt_path.read_text(encoding="utf-8"))
                except Exception:
                    records = None
                if isinstance(records, list) and len(records) == len(subset):
                    for pos, rec in enumerate(records):
                        key = keys_by_pos[pos]
                        if (
                            key is not None
                            and isinstance(rec, Mapping)
                            and rec.get("index") == pos
                            and rec.get("exit_code") == 0
                            and not rec.get("timeout")
                            and not rec.get("output_truncated")
                        ):
                            out_path = destination / f"tu-{pos:04d}{suffix}"
                            if _is_valid_replay_output_for_cache(mode, out_path):
                                out_sha = _observed_file_digest(run_root, out_path)
                                cache[key] = _CachedTuReplay(
                                    output_path=out_path,
                                    output_sha256=out_sha,
                                    stderr=str(rec.get("stderr", "")),
                                    execution=execution,
                                )
        return replay_artifact, execution

    if not to_execute_positions and subset:
        shutil.rmtree(destination, ignore_errors=True)
        destination.mkdir(parents=True, exist_ok=True)
        receipt_items: list[dict[str, Any]] = []
        for pos, row in enumerate(subset):
            hit = cached_by_pos[pos]
            out_path = destination / f"tu-{pos:04d}{suffix}"
            _link_or_copy_file(hit.output_path, out_path)
            _remember_file_digest(run_root, out_path, hit.output_sha256)
            receipt_items.append({
                "index": pos,
                "source": row["file"],
                "exit_code": 0,
                "output": out_path.relative_to(root).as_posix(),
                "output_truncated": False,
                "stderr": hit.stderr,
            })
        receipt_payload = canonical_json(receipt_items)
        atomic_bytes(destination / "receipt.json", receipt_payload)
        _remember_file_digest(
            run_root,
            destination / "receipt.json",
            hashlib.sha256(receipt_payload).hexdigest(),
            expected_size=len(receipt_payload),
        )
        replay_artifact = _write_replay_json_artifact(unit, root, mode, subset) if write_subset_file else None
        execution = _stage_reused_execution_evidence(
            unit, case_id, root, mode, cached_by_pos[0].execution, label=label,
        )
        events = getattr(unit.job, "events", None)
        if events is not None:
            events.write(
                "CPP_REPLAY_DEDUPLICATED",
                project_key=case_id,
                mode=mode,
                reused_units=len(subset),
                executed_units=0,
            )
        return replay_artifact, execution

    exec_subset = [subset[pos] for pos in to_execute_positions]
    _write_replay_json_artifact(unit, root, mode, exec_subset)
    execution = _run_tool(unit, case_id, (mode,), executor_factory, label=label,
                          translation_units=len(exec_subset))
    receipt_path = destination / "receipt.json"
    assembled_ok = False
    if (
        not execution["timed_out"]
        and not execution["oom_killed"]
        and execution["exit_code"] in (0, 2)
        and receipt_path.is_file()
        and not receipt_path.is_symlink()
    ):
        try:
            sub_records = json.loads(receipt_path.read_text(encoding="utf-8"))
        except Exception:
            sub_records = None
        if isinstance(sub_records, list) and len(sub_records) == len(exec_subset):
            staging_dir = destination / ".assembled"
            shutil.rmtree(staging_dir, ignore_errors=True)
            staging_dir.mkdir(parents=True, exist_ok=True)
            sub_outputs: dict[int, Path] = {}
            for sub_idx in range(len(sub_records)):
                src_out = destination / f"tu-{sub_idx:04d}{suffix}"
                if src_out.is_file() and not src_out.is_symlink():
                    staged_tmp = staging_dir / f"sub-{sub_idx:04d}{suffix}"
                    os.replace(src_out, staged_tmp)
                    sub_outputs[sub_idx] = staged_tmp
            full_receipt: list[dict[str, Any]] = []
            exec_pos_to_sub_idx = {orig_pos: idx for idx, orig_pos in enumerate(to_execute_positions)}
            for pos, row in enumerate(subset):
                out_path = destination / f"tu-{pos:04d}{suffix}"
                if out_path.exists() or out_path.is_symlink():
                    out_path.unlink()
                if pos in cached_by_pos:
                    hit = cached_by_pos[pos]
                    _link_or_copy_file(hit.output_path, out_path)
                    _remember_file_digest(run_root, out_path, hit.output_sha256)
                    full_receipt.append({
                        "index": pos,
                        "source": row["file"],
                        "exit_code": 0,
                        "output": out_path.relative_to(root).as_posix(),
                        "output_truncated": False,
                        "stderr": hit.stderr,
                    })
                else:
                    sub_idx = (
                        exec_pos_to_sub_idx[pos]
                        if pos in exec_pos_to_sub_idx
                        else intra_dup_of_exec_idx[pos]
                    )
                    sub_rec = sub_records[sub_idx]
                    if sub_idx in sub_outputs:
                        _link_or_copy_file(sub_outputs[sub_idx], out_path)
                        if (
                            sub_rec.get("exit_code") == 0
                            and not sub_rec.get("timeout")
                            and not sub_rec.get("output_truncated")
                            and _is_valid_replay_output_for_cache(mode, out_path)
                        ):
                            out_sha = _observed_file_digest(run_root, out_path)
                            key = keys_by_pos[pos]
                            if key is not None and key not in cache:
                                cache[key] = _CachedTuReplay(
                                    output_path=out_path,
                                    output_sha256=out_sha,
                                    stderr=str(sub_rec.get("stderr", "")),
                                    execution=execution,
                                )
                    full_receipt.append({
                        **dict(sub_rec),
                        "index": pos,
                        "source": row["file"],
                        "output": out_path.relative_to(root).as_posix(),
                    })
            shutil.rmtree(staging_dir, ignore_errors=True)
            receipt_payload = canonical_json(full_receipt)
            atomic_bytes(receipt_path, receipt_payload)
            _remember_file_digest(
                run_root,
                receipt_path,
                hashlib.sha256(receipt_payload).hexdigest(),
                expected_size=len(receipt_payload),
            )
            any_failed = any(item.get("exit_code") != 0 or item.get("output_truncated") for item in full_receipt)
            execution = {**execution, "exit_code": 2 if any_failed else 0}
            assembled_ok = True
    if not assembled_ok:
        if write_subset_file:
            replay_artifact = _write_replay_json_artifact(unit, root, mode, subset)
        else:
            (root / seeded.REPLAY[mode]).unlink(missing_ok=True)
            replay_artifact = None
        return replay_artifact, _run_tool(unit, case_id, (mode,), executor_factory, label=label,
                                          translation_units=len(subset))

    if write_subset_file:
        replay_artifact = _write_replay_json_artifact(unit, root, mode, subset)
    else:
        (root / seeded.REPLAY[mode]).unlink(missing_ok=True)
        replay_artifact = None
    events = getattr(unit.job, "events", None)
    if events is not None:
        events.write(
            "CPP_REPLAY_DEDUPLICATED",
            project_key=case_id,
            mode=mode,
            reused_units=len(subset) - len(to_execute_positions),
            executed_units=len(to_execute_positions),
        )
    return replay_artifact, execution


THIRD_PARTY_CPP_DIR_SEGMENTS: frozenset[str] = frozenset({
    "third_party",
    "third-party",
    "thirdparty",
    "3rdparty",
    "3rd_party",
    "3rd-party",
    "vendor",
    "vendors",
    "vendored",
    "external",
    "externals",
    "extern",
    "deps",
    "node_modules",
    "bower_components",
})
CPPCHECK_DEFAULT_IGNORE_DIRS: tuple[str, ...] = (
    "third_party",
    "vendor",
    "external",
    "deps",
    "node_modules",
)
# Infer uses OCaml Str regex syntax and treats leading "^" as option negation.
INFER_SKIP_THIRD_PARTY_REGEX: str = (
    r"\(\|.*/\)\("
    + r"\|".join(sorted(THIRD_PARTY_CPP_DIR_SEGMENTS))
    + r"\)/.*"
)


def is_third_party_cpp_path(raw_path: str | None) -> bool:
    """Return True when ``raw_path`` resolves inside a third-party/vendor source directory."""
    if not raw_path:
        return False
    raw = str(raw_path).strip().replace("\\", "/")
    if not raw:
        return False
    trailing_slash = raw.endswith("/")
    stripped = raw
    for prefix in ("/target/source/", "/scratch/source/", "/target/", "/scratch/"):
        if stripped.startswith(prefix):
            stripped = stripped[len(prefix):]
            break
    while stripped.startswith("./"):
        stripped = stripped[2:]
    stripped = stripped.lstrip("/")
    if stripped.lower().startswith("@generated/"):
        gen_parts = [seg for seg in stripped.split("/") if seg and seg != "."]
        stripped = "/".join(gen_parts[2:] if len(gen_parts) >= 3 else gen_parts[1:])
    parts = [seg for seg in stripped.split("/") if seg and seg != "."]
    if not parts:
        return False
    dir_parts = parts if trailing_slash else parts[:-1]
    return any(seg.lower() in THIRD_PARTY_CPP_DIR_SEGMENTS for seg in dir_parts)


def filter_first_party_compile_commands(
    rows: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Drop third-party/vendor translation units while retaining 100% of 1st-party TUs and include flags."""
    kept: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        target_path = row.get("target_path")
        file_path = row.get("file")
        if (
            (isinstance(target_path, str) and is_third_party_cpp_path(target_path))
            or (isinstance(file_path, str) and is_third_party_cpp_path(file_path))
        ):
            continue
        kept.append(dict(row))
    return kept


def cppcheck_third_party_ignore_args(
    ignore_dirs: Iterable[str] | None = None,
) -> tuple[str, ...]:
    """Build deterministic ``-i <dir>`` CLI ignore flags excluding third-party/vendor trees from cppcheck."""
    dirs = tuple(dict.fromkeys(str(d).strip().strip("/") for d in (ignore_dirs or CPPCHECK_DEFAULT_IGNORE_DIRS) if str(d).strip().strip("/")))
    out: list[str] = []
    for item in dirs:
        out.extend(("-i", item))
    return tuple(out)


def filter_first_party_cpp_findings(
    records: Iterable[Mapping[str, Any]],
    *,
    path_keys: Sequence[str] = ("target_path", "path", "file"),
) -> list[dict[str, Any]]:
    """Post-filter cppcheck/infer findings whose normalized path resolves into third_party/vendor trees."""
    kept: list[dict[str, Any]] = []
    for rec in records:
        if not isinstance(rec, Mapping):
            continue
        candidates: list[str] = []
        for key in path_keys:
            val = rec.get(key)
            if isinstance(val, str) and val:
                candidates.append(val)
        loc = rec.get("location")
        if isinstance(loc, Mapping):
            loc_path = loc.get("path")
            if isinstance(loc_path, str) and loc_path:
                candidates.append(loc_path)
        if any(is_third_party_cpp_path(path) for path in candidates):
            continue
        kept.append(dict(rec))
    return kept


def _rewrite_compiled_sast_database(catalog: Mapping[str, Any]) -> list[dict[str, Any]]:
    first_party_commands = filter_first_party_compile_commands(catalog.get("compile_commands", ()))
    if not first_party_commands:
        return []
    rows = container_compile_database(catalog["mapping"]["root"], first_party_commands)
    flags = ("--sysroot=", "-isystem", "-iquote", "-idirafter", "-include", "-imacros", "-I")
    for row in rows:
        args = row.get("arguments")
        if not isinstance(args, list):
            continue
        rewritten: list[str] = []
        for idx, token in enumerate(args):
            prev = args[idx - 1] if idx > 0 else ""
            if prev in {"-isystem", "-iquote", "-idirafter", "-include", "-imacros", "-I", "--sysroot"}:
                if token == "/scratch/sysroot" or token.startswith("/scratch/sysroot/"):
                    rewritten.append("/target/sysroot" + token[len("/scratch/sysroot"):])
                    continue
            matched = next((flag for flag in flags if token.startswith(flag) and len(token) > len(flag)), None)
            if matched is not None:
                rest = token[len(matched):]
                sep = "=" if rest.startswith("=") and not matched.endswith("=") else ""
                val = rest[len(sep):]
                if val == "/scratch/sysroot" or val.startswith("/scratch/sysroot/"):
                    rewritten.append(matched + sep + "/target/sysroot" + val[len("/scratch/sysroot"):])
                    continue
            rewritten.append(token)
        row["arguments"] = rewritten
    deduped: list[dict[str, Any]] = []
    seen_rows: set[tuple[str, str, tuple[str, ...]]] = set()
    for row in rows:
        sig = (
            str(row.get("directory", "")),
            str(row.get("file", "")),
            tuple(str(x) for x in row.get("arguments", ())),
        )
        if sig not in seen_rows:
            seen_rows.add(sig)
            deduped.append(row)
    return deduped


def _infer_compile_database(catalog: Mapping[str, Any]) -> list[dict[str, Any]]:
    return _rewrite_compiled_sast_database(catalog)


def _cppcheck_compile_database(catalog: Mapping[str, Any]) -> list[dict[str, Any]]:
    return _rewrite_compiled_sast_database(catalog)


_INFER_SUBPROCESS_SIGNAL_RE = re.compile(
    r"Subprocess\s+\d+:\s+died after receiving signal number\s+(-?\d+)"
)
# OCaml Stdlib.Sys encodes SIGKILL as -7; POSIX wait/signal logs use 9 or -9.
_INFER_SIGKILL_NUMBERS = frozenset({-7, -9, 9})
_INFER_FILE_START_RE = re.compile(r"^\[\d+\]\[\s*progress\]\s+(.+?)\s+starting\s*$")
_INFER_FILE_DONE_RE = re.compile(r"^\[\d+\]\[\s*progress\]\s+(.+?)\s+DONE\s*$")
_INFER_HEAP_ABORT_RE = re.compile(
    r"OOM danger: heap size is (\d+) words, more than the specified threshold of (\d+) words\. "
    r"Aborting the analysis of the procedure (.+?) to avoid running out of memory\."
)
_INFER_CFG_SKIP_RE = re.compile(
    r"Skipped large procedure \((.+), size:(\d+)\) in ([^.\r\n]+)\."
)
_INFER_CHECKER_TIMEOUT_RE = re.compile(
    r"TIMEOUT in (\S+) after ([0-9.]+)s of CPU time analyzing ([^\r\n]+)"
)
_INFER_PREANAL_TIMEOUT_RE = re.compile(
    r"TIMEOUT after ([0-9.]+)s of CPU time analyzing ([^\r\n]+?), outside of any checkers"
)
_INFER_CAPTURED_TIMEOUT_RE = re.compile(
    r"TIMEOUT in ComputeCapturedInfo\.process after ([0-9.]+)s of CPU time"
)


def _infer_log_lines(path: Path) -> Iterator[str]:
    """Yield the lines of an Infer log one at a time; the log of a large build exceeds what is kept in memory."""
    if path.is_symlink() or not path.is_file():
        return
    remaining = INFER_LOG_SCAN_BYTES
    with path.open("rb") as stream:
        while remaining > 0 and (raw := stream.readline(min(remaining, 1024 * 1024))):
            remaining -= len(raw)
            yield raw.decode("utf-8", "replace")


def _infer_subprocess_signal(infer_run_root: Path) -> int | None:
    for candidate in (
        infer_run_root / "raw" / "stderr.bin",
        infer_run_root / "infer-out" / "logs",
    ):
        try:
            for line in _infer_log_lines(candidate):
                match = _INFER_SUBPROCESS_SIGNAL_RE.search(line)
                if match is not None:
                    return int(match.group(1))
        except OSError:
            continue
    return None


def _infer_captured_files(infer_out: Path) -> int | None:
    """Count the source files Infer captured, also when it was stopped before it logged a total."""
    database = infer_out / "capture.db"
    if database.is_symlink() or not database.is_file():
        return None
    try:
        with closing(sqlite3.connect(f"{database.absolute().as_uri()}?mode=ro", uri=True)) as db:
            return int(db.execute("SELECT count(*) FROM source_files").fetchone()[0])
    except sqlite3.Error:
        return None


def _parse_infer_analysis_diagnostics(log_lines: Iterable[str], stats_text: str = "") -> dict[str, Any]:
    active_file: str | None = None
    started_files: list[str] = []
    started_seen: set[str] = set()
    done_files: set[str] = set()
    heap_bounded: list[str] = []
    cfg_skipped: list[str] = []
    timed_out_procs: list[str] = []

    for line in log_lines:
        start_match = _INFER_FILE_START_RE.match(line)
        if start_match is not None:
            active_file = start_match.group(1)
            if active_file not in started_seen:
                started_seen.add(active_file)
                started_files.append(active_file)
            continue
        done_match = _INFER_FILE_DONE_RE.match(line)
        if done_match is not None:
            finished = done_match.group(1)
            done_files.add(finished)
            if active_file == finished:
                active_file = None
            continue
        heap_match = _INFER_HEAP_ABORT_RE.search(line)
        if heap_match is not None:
            actual_words, threshold_words, proc = heap_match.groups()
            target = f"{active_file}:{proc}" if active_file else proc
            heap_bounded.append(
                f"infer_procedure_heap_bounded: {target} exceeded --pulse-max-heap "
                f"{threshold_words} words ({actual_words} words)"
            )
            continue
        cfg_match = _INFER_CFG_SKIP_RE.search(line)
        if cfg_match is not None:
            proc, size, checker = cfg_match.groups()
            target = f"{active_file}:{proc}" if active_file else proc
            cfg_skipped.append(
                f"infer_procedure_cfg_skipped: {target} skipped in {checker} (cfg size {size})"
            )
            continue
        timeout_match = _INFER_CHECKER_TIMEOUT_RE.search(line)
        if timeout_match is not None:
            checker, secs, file_proc = timeout_match.groups()
            timed_out_procs.append(
                f"infer_procedure_timed_out: {file_proc} timed out in {checker} after {secs}s CPU time"
            )
            continue
        preanal_match = _INFER_PREANAL_TIMEOUT_RE.search(line)
        if preanal_match is not None:
            secs, file_proc = preanal_match.groups()
            timed_out_procs.append(
                f"infer_procedure_timed_out: {file_proc} timed out in pre-analysis after {secs}s CPU time"
            )
            continue
        captured_timeout = _INFER_CAPTURED_TIMEOUT_RE.search(line)
        if captured_timeout is not None:
            secs = captured_timeout.group(1)
            scope = active_file or "ComputeCapturedInfo.process"
            timed_out_procs.append(
                f"infer_procedure_timed_out: {scope} timed out in ComputeCapturedInfo.process after {secs}s CPU time"
            )

    stats_timeouts = 0
    for raw_line in stats_text.splitlines():
        raw_line = raw_line.strip()
        if not raw_line:
            continue
        entry: Any = None
        try:
            entry = json.loads(raw_line)
        except json.JSONDecodeError:
            pass
        candidate_text = (str(entry.get("message", "")) if isinstance(entry, Mapping) and "message" in entry
                          else raw_line)
        heap_match = _INFER_HEAP_ABORT_RE.search(candidate_text)
        if heap_match is not None:
            actual_words, threshold_words, proc = heap_match.groups()
            if not any(proc in item for item in heap_bounded):
                heap_bounded.append(
                    f"infer_procedure_heap_bounded: {proc} exceeded --pulse-max-heap "
                    f"{threshold_words} words ({actual_words} words)"
                )
        if isinstance(entry, Mapping):
            if (entry.get("event") == "count.backend_stats.timeouts"
                    or entry.get("name") == "count.backend_stats.timeouts"):
                val = entry.get("value")
                if isinstance(val, int) and val > stats_timeouts:
                    stats_timeouts = val
            elif isinstance(entry.get("count.backend_stats.timeouts"), int):
                stats_timeouts = max(stats_timeouts, int(entry["count.backend_stats.timeouts"]))

    timed_out_procs = list(dict.fromkeys(timed_out_procs))
    if stats_timeouts > len(timed_out_procs):
        timed_out_procs.append(
            f"infer_procedure_timed_out: Infer backend_stats recorded {stats_timeouts} procedure timeout(s)"
        )
    unfinished_files = [item for item in started_files if item not in done_files]
    return {
        "started_files": started_files,
        "done_files": done_files,
        "unfinished_files": unfinished_files,
        "heap_bounded": list(dict.fromkeys(heap_bounded)),
        "cfg_skipped": list(dict.fromkeys(cfg_skipped)),
        "timed_out_procs": timed_out_procs,
    }


def _infer_timeout_seconds(source_files: int) -> int:
    return max(INFER_TIMEOUT_SECONDS, min(source_files * INFER_SECONDS_PER_FILE, INFER_TIMEOUT_MAX_SECONDS))


def _infer_executor(unit: UnitContext, tool_catalog: Any, timeout_seconds: int) -> Any:
    if ContainerExecutor is not _DEFAULT_CONTAINER_EXECUTOR or tool_catalog is None:
        return ContainerExecutor(tool_catalog, unit.job.run_root)
    base_infer = tool_catalog.tool("tool-infer")
    upgraded_infer = replace(
        base_infer,
        cpus=INFER_CPUS,
        memory=INFER_MEMORY_LIMIT,
        timeout_seconds=max(base_infer.timeout_seconds, timeout_seconds),
        pids_limit=max(base_infer.pids_limit, INFER_PIDS_LIMIT),
    )
    return ContainerExecutor(
        _NativeCppCatalog(tool_catalog, upgraded_infer, target_tool_id="tool-infer"),
        unit.job.run_root,
    )


def _run_infer(unit: UnitContext, case_id: str, catalog: Mapping[str, Any],
               executor_factory=None) -> Mapping[str, Any]:
    case_root = _case_root(unit, case_id)
    scratch = case_root / "analysis" / "infer-run"
    if scratch.exists():
        shutil.rmtree(scratch)
    scratch.mkdir(parents=True, exist_ok=True)
    compile_database = scratch / "compile_commands.json"
    rows = _infer_compile_database(catalog)
    tool_input_json(compile_database, rows)
    tool_catalog = (load_catalog(unit.job.repository_root) if
                    (unit.job.repository_root / "containers" / "catalog.toml").is_file() else None)
    injected = executor_factory(unit) if executor_factory is not None else None
    stderr_path = scratch / "raw" / "stderr.bin"
    unit.unit_root.mkdir(parents=True, exist_ok=True)

    def phase(name: str, argv: tuple[str, ...], timeout_seconds: int) -> tuple[Any, Path, Path | None]:
        executor = injected if injected is not None else _infer_executor(unit, tool_catalog, timeout_seconds)
        outcome = executor.execute(ExecutionRequest(
            tool_id="tool-infer",
            argv=("/opt/infer/bin/infer", name, "--no-progress-bar", "--keep-going", *argv,
                  "--compaction-if-heap-greater-equal-to-GB", INFER_COMPACTION_HEAP_GB,
                  "--skip-analysis-in-path", INFER_SKIP_THIRD_PARTY_REGEX,
                  "--results-dir", "/scratch/infer-out"),
            environment={"OCAMLRUNPARAM": INFER_OCAMLRUNPARAM},
            target_root=case_root, scratch_root=scratch, memory=INFER_MEMORY_LIMIT,
        ))
        label = "infer-capture" if name == "capture" else "infer"
        receipt = unit.unit_root / f"{case_id}-{label}-execution.json"
        shutil.copyfile(scratch / "execution.json", receipt)
        errors: Path | None = None
        if stderr_path.is_file() and not stderr_path.is_symlink() and stderr_path.stat().st_size > 0:
            errors = unit.unit_root / "logs" / f"{case_id}-{label}-stderr.bin"
            errors.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(stderr_path, errors)
        return outcome, receipt, errors

    limit = _infer_timeout_seconds(len({str(row.get("file", "")) for row in rows}))
    started = time.monotonic()
    capture, capture_receipt, capture_stderr = phase(
        "capture",
        ("--jobs", INFER_CAPTURE_JOBS, "--compilation-database", "/scratch/compile_commands.json"),
        limit // 2,
    )
    capture_signal = _infer_subprocess_signal(scratch)
    capture_ok = capture.exit_code == 0 and not capture.timed_out and not capture.oom_killed
    if capture_ok or (scratch / "infer-out" / "capture.db").is_file():
        result, retained, retained_stderr = phase(
            "analyze",
            ("--jobs", INFER_ANALYSIS_JOBS,
             "--pulse-max-heap", str(INFER_PULSE_MAX_HEAP_WORDS),
             "--timeout", INFER_PROCEDURE_TIMEOUT_SECONDS),
            max(limit // 2, limit - int(time.monotonic() - started)),
        )
    else:
        result, retained, retained_stderr = capture, capture_receipt, capture_stderr
    subprocess_signal = capture_signal if capture_signal is not None else _infer_subprocess_signal(scratch)
    oom_killed = bool(capture.oom_killed or result.oom_killed or subprocess_signal in _INFER_SIGKILL_NUMBERS)

    infer_out = scratch / "infer-out"
    report_path = infer_out / "report.json"
    results_db = infer_out / "results.db"
    runstate_path = infer_out / ".infer_runstate.json"
    value: dict[str, Any] = {
        "execution": _artifact(unit.job.run_root, retained),
        "compile_database": _artifact(unit.job.run_root, compile_database),
        "tool_version": tool_catalog.tool("tool-infer").version if tool_catalog else "injected",
        "exit_code": result.exit_code if capture_ok else capture.exit_code,
        "timed_out": bool(capture.timed_out or result.timed_out),
        "capture_timed_out": bool(capture.timed_out),
        "oom_killed": oom_killed, "image_id": result.image_id,
        "image_digest": result.image_digest, "argv_identity": result.argv_identity,
        "capture_execution": _artifact(unit.job.run_root, capture_receipt),
    }
    if subprocess_signal is not None:
        value["subprocess_signal"] = subprocess_signal
    if capture_stderr is not None and capture_stderr != retained_stderr:
        value["capture_stderr"] = _artifact(unit.job.run_root, capture_stderr)
    if retained_stderr is not None:
        value["stderr"] = _artifact(unit.job.run_root, retained_stderr)
    if (not report_path.is_file() and results_db.is_file() and not results_db.is_symlink()
            and runstate_path.is_file() and not runstate_path.is_symlink()):
        reporter = injected if injected is not None else _infer_executor(unit, tool_catalog, INFER_TIMEOUT_SECONDS)
        report_result = reporter.execute(ExecutionRequest(
            tool_id="tool-infer",
            argv=("/opt/infer/bin/infer", "report", "--quiet",
                  "--results-dir", "/scratch/infer-out"),
            environment={"OCAMLRUNPARAM": INFER_OCAMLRUNPARAM},
            target_root=case_root, scratch_root=scratch, memory="2g",
        ))
        retained_report_exec = unit.unit_root / f"{case_id}-infer-report-execution.json"
        shutil.copyfile(scratch / "execution.json", retained_report_exec)
        shutil.copyfile(retained, scratch / "execution.json")
        if retained_stderr is not None:
            shutil.copyfile(retained_stderr, stderr_path)
        value["report_execution"] = _artifact(unit.job.run_root, retained_report_exec)
        value["report_recovered"] = bool(
            report_result.exit_code == 0 and not report_result.timed_out
            and not report_result.oom_killed and report_path.is_file()
            and not report_path.is_symlink()
        )
    if report_path.is_file() and not report_path.is_symlink():
        value["report"] = _artifact(unit.job.run_root, report_path)
    return value


def _infer_cache_key(
    unit: UnitContext,
    case_root: Path,
    catalog: Mapping[str, Any],
    infer_rows: Sequence[Mapping[str, Any]],
    executor_factory: Any,
) -> str | None:
    mapping = catalog["mapping"]
    for item in mapping.get("files", ()):
        if not isinstance(item, Mapping):
            return None
        scratch_rel = str(item.get("scratch_path", ""))
        sha = item.get("sha256")
        if not scratch_rel or not _is_hex64(sha):
            return None
        staged = case_root / Path(*PurePosixPath(scratch_rel).parts)
        if staged.is_symlink() or not staged.is_file():
            return None
        try:
            if _observed_file_digest(unit.job.run_root, staged) != sha:
                return None
        except (OSError, ValueError):
            return None
    headers_fp = _case_headers_fingerprint(mapping)
    sysroot_fp = _sysroot_digest(case_root) or ""
    image_fp = _executor_cache_identity(catalog, executor_factory, "tool-infer")
    compiled_sources = sorted(
        (str(cmd.get("file", "")), str(cmd.get("source_sha256", "")))
        for cmd in filter_first_party_compile_commands(catalog.get("compile_commands", ()))
    )
    return hashlib.sha256(canonical_json({
        "schema": "appsec-review/cpp-infer-cache-key/2",
        "infer_rows": list(infer_rows),
        "compiled_sources": compiled_sources,
        "headers": headers_fp[0],
        "build_headers": headers_fp[1],
        "sysroot": sysroot_fp,
        "image": image_fp,
    })).hexdigest()


def _run_infer_with_dedup(
    unit: UnitContext,
    case_id: str,
    catalog: Mapping[str, Any],
    executor_factory: Any = None,
) -> Mapping[str, Any]:
    state = _current_dedup(unit.job.run_root)
    if state is None:
        return _run_infer(unit, case_id, catalog, executor_factory)
    cache = state.infer_runs
    case_root = _case_root(unit, case_id)
    run_root = unit.job.run_root
    infer_rows = _infer_compile_database(catalog)
    key = _infer_cache_key(unit, case_root, catalog, infer_rows, executor_factory)
    hit = cache.get(key) if key is not None else None
    if hit is not None:
        try:
            _verified_file_digest(run_root, hit.report_path, hit.report_sha256)
            if hit.log_path is not None and hit.log_sha256 is not None:
                _verified_file_digest(run_root, hit.log_path, hit.log_sha256)
            if hit.stats_path is not None and hit.stats_sha256 is not None:
                _verified_file_digest(run_root, hit.stats_path, hit.stats_sha256)
            src_exec = run_root / str(hit.execution["execution"]["path"])
            exec_sha = _verified_file_digest(run_root, src_exec, str(hit.execution["execution"]["sha256"]))
        except ValueError:
            if key is not None:
                cache.pop(key, None)
            hit = None
        else:
            scratch = case_root / "analysis" / "infer-run"
            shutil.rmtree(scratch, ignore_errors=True)
            infer_out = scratch / "infer-out"
            infer_out.mkdir(parents=True, exist_ok=True)
            compile_db = scratch / "compile_commands.json"
            db_payload = canonical_json(infer_rows)
            tool_input_json(compile_db, infer_rows)
            _remember_file_digest(run_root, compile_db, hashlib.sha256(db_payload).hexdigest(), expected_size=len(db_payload))
            dst_report = infer_out / "report.json"
            _link_or_copy_file(hit.report_path, dst_report)
            _remember_file_digest(run_root, dst_report, hit.report_sha256)
            if hit.log_path is not None and hit.log_sha256 is not None:
                dst_log = infer_out / "logs"
                _link_or_copy_file(hit.log_path, dst_log)
                _remember_file_digest(run_root, dst_log, hit.log_sha256)
            if hit.stats_path is not None and hit.stats_sha256 is not None:
                dst_stats = infer_out / "stats" / "stats.jsonl"
                _link_or_copy_file(hit.stats_path, dst_stats)
                _remember_file_digest(run_root, dst_stats, hit.stats_sha256)
            retained = unit.unit_root / f"{case_id}-infer-execution.json"
            retained.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src_exec, retained)
            _remember_file_digest(run_root, retained, exec_sha)
            shutil.copyfile(src_exec, scratch / "execution.json")
            _remember_file_digest(run_root, scratch / "execution.json", exec_sha)
            events = getattr(unit.job, "events", None)
            if events is not None:
                events.write("CPP_INFER_DEDUPLICATED", project_key=case_id)
            return {
                **hit.execution,
                "execution": _artifact(run_root, retained),
                "compile_database": _artifact(run_root, compile_db),
                "report": _artifact(run_root, dst_report),
            }

    execution = _run_infer(unit, case_id, catalog, executor_factory)
    if (
        key is not None
        and execution.get("exit_code") == 0
        and not execution.get("timed_out")
        and not execution.get("oom_killed")
        and execution.get("subprocess_signal") is None
        and not execution.get("report_recovered")
    ):
        infer_out = case_root / "analysis" / "infer-run" / "infer-out"
        report_file = infer_out / "report.json"
        if report_file.is_file() and not report_file.is_symlink():
            try:
                _bounded_infer_report(report_file)
                rep_sha = _observed_file_digest(run_root, report_file)
                log_file = infer_out / "logs"
                log_sha = _observed_file_digest(run_root, log_file) if log_file.is_file() and not log_file.is_symlink() else None
                stats_file = infer_out / "stats" / "stats.jsonl"
                stats_sha = (
                    _observed_file_digest(run_root, stats_file)
                    if stats_file.is_file() and not stats_file.is_symlink() and stats_file.stat().st_size > 0
                    else None
                )
                cache[key] = _CachedInferRun(
                    report_path=report_file,
                    report_sha256=rep_sha,
                    log_path=log_file if log_sha is not None else None,
                    log_sha256=log_sha,
                    stats_path=stats_file if stats_sha is not None else None,
                    stats_sha256=stats_sha,
                    execution=execution,
                )
            except Exception:
                pass
    return execution


def _run_binary_with_dedup(
    unit: UnitContext,
    case_id: str,
    catalog: Mapping[str, Any],
    executor_factory: Any = None,
) -> Mapping[str, Any]:
    root = _case_root(unit, case_id)
    run_root = unit.job.run_root
    state = _current_dedup(run_root)
    binary_cache = state.binaries if state is not None else None
    image_fp = _executor_cache_identity(catalog, executor_factory, "tool-native-cpp")
    outputs = list(catalog.get("outputs", ()))
    if binary_cache is not None and outputs:
        reusable_records: list[dict[str, Any]] = []
        first_exec: Mapping[str, Any] | None = None
        can_reuse = True
        for item in outputs:
            rel_path = str(item.get("path", ""))
            kind = str(item.get("kind", ""))
            sha = str(item.get("sha256", ""))
            bin_file = root / Path(*PurePosixPath(rel_path).parts)
            cached_entry = binary_cache.get((image_fp, kind, sha))
            if cached_entry is None:
                can_reuse = False
                break
            try:
                _verified_file_digest(run_root, bin_file, sha)
            except ValueError:
                can_reuse = False
                break
            rec_template, src_exec = cached_entry
            if first_exec is None:
                first_exec = src_exec
            reusable_records.append({**dict(rec_template), "path": rel_path})
        if can_reuse and first_exec is not None:
            try:
                dest = root / "analysis" / "binary"
                shutil.rmtree(dest, ignore_errors=True)
                dest.mkdir(parents=True, exist_ok=True)
                reusable_records.sort(key=lambda r: str(r.get("path", "")))
                rec_payload = canonical_json(reusable_records)
                atomic_bytes(dest / "records.json", rec_payload)
                _remember_file_digest(
                    run_root,
                    dest / "records.json",
                    hashlib.sha256(rec_payload).hexdigest(),
                    expected_size=len(rec_payload),
                )
                staged_exec = _stage_reused_execution_evidence(unit, case_id, root, "binary", first_exec, label="symbols")
                events = getattr(unit.job, "events", None)
                if events is not None:
                    events.write("CPP_BINARY_DEDUPLICATED", project_key=case_id, artifact_count=len(outputs))
                return staged_exec
            except ValueError:
                pass

    shutil.rmtree(root / "analysis" / "binary", ignore_errors=True)
    execution = _run_tool(unit, case_id, ("symbols",), executor_factory)
    if (
        binary_cache is not None
        and execution.get("exit_code") == 0
        and not execution.get("timed_out")
        and not execution.get("oom_killed")
    ):
        rec_path = root / "analysis" / "binary" / "records.json"
        if rec_path.is_file() and not rec_path.is_symlink() and rec_path.stat().st_size <= BINARY_RECORDS_MAX_BYTES:
            try:
                parsed = json.loads(rec_path.read_text(encoding="utf-8"))
            except Exception:
                parsed = None
            if isinstance(parsed, list):
                for rec in parsed:
                    if not isinstance(rec, Mapping):
                        continue
                    tools = rec.get("tools")
                    if (
                        isinstance(rec.get("kind"), str)
                        and _is_hex64(rec.get("sha256"))
                        and isinstance(rec.get("symbols"), list)
                        and isinstance(rec.get("metadata"), str)
                        and isinstance(tools, Mapping)
                        and all(
                            isinstance(tools.get(t), Mapping)
                            and tools[t].get("exit_code") == 0
                            and not tools[t].get("timeout")
                            and not tools[t].get("output_truncated")
                            for t in ("nm", "readelf")
                        )
                    ):
                        binary_cache[(image_fp, str(rec["kind"]), str(rec["sha256"]))] = (dict(rec), execution)
    return execution


def _source_files(root: Path) -> list[Path]:
    return [path for path in sorted(root.rglob("*")) if path.is_file() and not path.is_symlink()]


def _raw_compile_db(root: Path) -> Path:
    values = [root / "build" / "compile_commands.json", root / "source" / "compile_commands.json"]
    for path in values:
        if path.is_file() and not path.is_symlink():
            return path
    raise ValueError("build completed without compile_commands.json")


def _mapped_path(value: str, case_root: Path, target_root: str) -> str:
    normalized = value.replace("\\", "/")
    source = (case_root / "source").as_posix()
    if normalized == "/scratch/source" or normalized == source:
        return project_prefix(target_root).rstrip("/") or "."
    for prefix in ("/scratch/source/", source + "/"):
        if normalized.startswith(prefix):
            return project_prefix(target_root) + normalized[len(prefix):]
    return normalized


def _raw_arguments(row: Mapping[str, Any]) -> list[str]:
    raw = row.get("arguments")
    if not isinstance(raw, list):
        command = row.get("command")
        if not isinstance(command, str) or len(command) > 131072:
            raise ValueError("compile command must use bounded command or arguments form")
        raw = shlex.split(command)
    if not raw or len(raw) > 2048 or any(not isinstance(value, str) or "\x00" in value for value in raw):
        raise ValueError("compile command arguments are invalid")
    raw, forced = split_forced_headers(raw)
    return [*raw, *(value for header in forced for value in ("-include", header))]


def _compile_path(value: str, root: Path, mapping: Mapping[str, Any], *, directory: str = "",
                  source_only: bool = False) -> str:
    source_dir = workspace_root(str(mapping.get("source_dir", mapping["root"])))
    build_dir = workspace_root(str(mapping.get("build_dir", project_prefix(mapping["root"]) + "build")))
    value = value.replace("\\", "/")
    if not value.startswith("/"):
        cwd = directory.replace("\\", "/")
        if not cwd.startswith("/"):
            cwd = posixpath.join(source_dir, cwd)
        value = posixpath.join(cwd or source_dir, value)
    value = posixpath.normpath(value)
    aliases = [(root.as_posix() + "/source", "/scratch/source"), (source_dir, "/scratch/source")]
    if not source_only:
        aliases = [(root.as_posix() + "/build", "/scratch/build"), (build_dir, "/scratch/build"), *aliases]
    for prefix, destination in sorted(aliases, key=lambda pair: -len(pair[0])):
        if value == prefix or value.startswith(prefix + "/"):
            return destination + value[len(prefix):]
    return value


def _rewrite_sysroot_include(flag: str, path_value: str, has_sysroot: bool) -> tuple[str, str]:
    if not has_sysroot or flag == "--sysroot":
        return flag, path_value
    norm = posixpath.normpath(path_value.replace("\\", "/"))
    if (norm.startswith(("/usr/include/c++", "/usr/lib/gcc", "/usr/lib/llvm-"))
            or re.match(r"^/usr/include/[^/]+/c\+\+(/|$)", norm)):
        return flag, path_value
    if norm == "/usr/include":
        return "-idirafter", "/scratch/sysroot/usr/include"
    if norm.startswith(("/usr/include/", "/usr/lib/")):
        return flag, "/scratch/sysroot" + norm
    return flag, path_value


def _expand_precompiled_headers(arguments: list[str], case_root: Path, mapping: Mapping[str, Any]) -> list[str]:
    """Replace each CMake precompiled-header wrapper with the headers it names, when the case has them all.

    A replay cannot include the wrapper itself. It names headers by their path in the build container, and the
    compiler would load the precompiled file next to it, which only fits the options of the original build.
    """
    def headers(option: list[str]) -> list[str]:
        wrapper = option[-1].removeprefix("-include")
        if not option[0].startswith("-include") or not wrapper.startswith("/scratch/build/"):
            return []
        path = case_root / wrapper.removeprefix("/scratch/")
        if path.is_symlink() or not path.is_file() or case_root.resolve() not in path.resolve().parents:
            return []
        named = [_compile_path(name, case_root, mapping) if name.startswith("/") else name
                 for name in wrapped_headers(path, cxx=arguments[0] == "clang++-18")]
        inside = all(name.startswith(("/scratch/source/", "/scratch/build/")) for name in named if name.startswith("/"))
        return named if inside else []

    result: list[str] = []
    index = 0
    while index < len(arguments):
        option = arguments[index:index + 2] if arguments[index] == "-include" else arguments[index:index + 1]
        index += len(option)
        result.extend([value for header in headers(option) for value in ("-include", header)] or option)
    return result


def _sanitize_arguments(row: Mapping[str, Any], case_root: Path, source_path: str,
                        target_root: str = "", *, mapping: Mapping[str, Any] | None = None,
                        dropped: list[str] | None = None, left_out: list[str] | None = None) -> list[str]:
    build_compiler, raw = split_compiler(_raw_arguments(row))
    raw, code_loading = split_code_loading_options(raw)
    kept, not_kept = split_replayed_options(raw)
    if dropped is not None:
        dropped.extend(code_loading)
    if left_out is not None:
        left_out.extend(shlex.join(option) for option in not_kept)
    cxx = "++" in build_compiler or PurePosixPath(source_path).suffix.lower() in {".cc", ".cpp", ".cxx", ".c++", ".mm"}
    result = ["clang++-18" if cxx else "clang-18"]
    context = mapping or {"root": target_root}
    has_sysroot = (case_root / "sysroot" / "usr").is_dir()
    for option in kept:
        flag = next((flag for flag in PATH_FLAGS if option[0].startswith(flag)), None)
        if flag is None:
            result.extend(option)
            continue
        joined = option[0][len(flag):]
        separator = "=" if joined.startswith("=") else ""
        path = option[1] if len(option) > 1 else joined[len(separator):]
        mapped = _compile_path(path, case_root, context, directory=str(row.get("directory", "")))
        new_flag, mapped = _rewrite_sysroot_include(flag, mapped, has_sysroot)
        if len(option) > 1:
            result.extend((new_flag, mapped))
        else:
            result.append(new_flag + (separator if new_flag == flag else "") + mapped)
    if has_sysroot and (case_root / "sysroot" / "usr" / "include").is_dir():
        sysroot_inc = case_root / "sysroot" / "usr" / "include"
        for child in sorted(sysroot_inc.iterdir(), key=lambda p: p.name):
            if child.is_dir() and not child.is_symlink() and "linux-gnu" in child.name:
                arch_flag = f"-idirafter/scratch/sysroot/usr/include/{child.name}"
                if arch_flag not in result:
                    result.append(arch_flag)
        base_flag = "-idirafter/scratch/sysroot/usr/include"
        if base_flag not in result and not (
            len(result) >= 2 and any(
                result[idx] == "-idirafter" and result[idx + 1] == "/scratch/sysroot/usr/include"
                for idx in range(len(result) - 1)
            )
        ):
            result.append(base_flag)
    return [*_expand_precompiled_headers(result, case_root, context), source_path]


def _output_path(row: Mapping[str, Any], root: Path, target_root: str = "",
                 *, mapping: Mapping[str, Any] | None = None) -> str | None:
    raw = _raw_arguments(row)
    value = row.get("output") if isinstance(row.get("output"), str) else None
    if value is None:
        for index, argument in enumerate(raw[:-1]):
            if argument == "-o":
                value = raw[index + 1]
                break
    if not value:
        return None
    normalized = _compile_path(value, root, mapping or {"root": target_root},
                               directory=str(row.get("directory", "")))
    if normalized == "/scratch/build":
        return "build"
    if normalized.startswith("/scratch/build/"):
        return "build/" + normalized[len("/scratch/build/"):]
    return None


def normalize_link_commands(value: Any, outputs: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Retain only bounded link edges between cataloged build artifacts."""
    if not isinstance(value, list) or len(value) > 250_000:
        return []
    known = {str(item["path"]) for item in outputs}
    result = []
    for item in value:
        if not isinstance(item, Mapping) or str(item.get("output_path")) not in known:
            continue
        inputs = sorted({str(path) for path in item.get("input_paths", ()) if str(path) in known
                         and str(path) != str(item["output_path"])})
        if not inputs:
            continue
        result.append({"output_path": str(item["output_path"]), "input_paths": inputs,
                       "receipt": str(item.get("receipt", "")),
                       "command_sha256": str(item.get("command_sha256", ""))})
    return result


def _accepted_links(unit: UnitContext, receipt: Mapping[str, Any]) -> tuple[list[Mapping[str, Any]], list[str]]:
    identity = receipt.get("link_database")
    if not isinstance(identity, Mapping):
        return [], ["accepted link database is unavailable"]
    path = unit.job.run_root / str(identity.get("path", ""))
    if path.is_symlink() or unit.job.run_root.resolve() not in path.resolve().parents or not path.is_file():
        raise ValueError("accepted link database identity changed")
    _verified_file_digest(unit.job.run_root, path, str(identity.get("sha256")), error_message="accepted link database identity changed")
    if path.stat().st_size > 256 * 1024 * 1024:
        raise ValueError("accepted link database exceeds bound")
    rows = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(rows, list) or len(rows) > 250_000 or
            identity.get("relationship_count") != len(rows) or any(
                not isinstance(row, Mapping) or not isinstance(row.get("output_path"), str) or
                not isinstance(row.get("input_paths"), list) or
                any(not isinstance(value, str) for value in row["input_paths"]) for row in rows)):
        raise ValueError("accepted link database shape/count is invalid")
    return rows, []


def _tu_identity(mapping: Mapping[str, Any], row: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json({
        "schema": "appsec-review/cpp-translation-unit/1",
        "project_id": mapping["project_id"], "case_snapshot": mapping["case_snapshot"],
        "target_path": row["target_path"], "source_sha256": row["source_sha256"],
        "command_sha256": row["command_sha256"],
    })).hexdigest()


def _is_generated_build_source(raw_file: str, scratch_any: str, root: Path,
                               mapping: Mapping[str, Any],
                               build_files_by_scratch: Mapping[str, Mapping[str, Any]]) -> bool:
    if scratch_any in build_files_by_scratch:
        return True
    normalized_raw = raw_file.replace("\\", "/")
    if normalized_raw == "/scratch/source" or normalized_raw.startswith((
            "/scratch/source/", root.as_posix() + "/source/")):
        return False
    source_dir = workspace_root(str(mapping.get("source_dir", mapping["root"])))
    build_dir = workspace_root(str(mapping.get("build_dir", project_prefix(mapping["root"]) + "build")))
    return build_dir != source_dir and scratch_any.startswith("/scratch/build/")


def _normalize_compile_db(root: Path, mapping: Mapping[str, Any], *,
                          dropped_options: Counter[str] | None = None,
                          left_out_options: Counter[str] | None = None) -> tuple[list[dict[str, Any]], list[str]]:
    """Return the replay commands and the skipped generated sources.

    ``dropped_options`` receives each dropped code-loading option with the number of commands that had it,
    and ``left_out_options`` the same for every other option that is not repeated and may matter.
    """
    raw_path = _raw_compile_db(root)
    if raw_path.stat().st_size > 512 * 1024 * 1024:
        raise ValueError("compile database exceeds the 512 MiB bound")
    rows = json.loads(raw_path.read_text(encoding="utf-8"))
    if not isinstance(rows, list) or not rows or len(rows) > 250_000:
        raise ValueError("compile database must contain 1..250000 entries")
    target_root = str(mapping["root"])
    sources_by_scratch: dict[str, list[Mapping[str, Any]]] = {}
    for item in mapping.get("files", ()):
        sources_by_scratch.setdefault("/scratch/" + str(item["scratch_path"]), []).append(item)
    build_files_by_scratch = {
        "/scratch/" + str(item["scratch_path"]): item
        for item in mapping.get("build_files", ())
        if isinstance(item, Mapping) and isinstance(item.get("scratch_path"), str)
    }
    result: list[dict[str, Any]] = []
    skipped_generated: list[str] = []
    for index, row in enumerate(rows):
        if not isinstance(row, Mapping) or not isinstance(row.get("file"), str):
            raise ValueError("compile database row is malformed")
        raw_arguments = list(row.get("arguments") or shlex.split(str(row.get("command", ""))))
        if "-cc1" in raw_arguments:
            continue
        if not isinstance(row.get("directory"), str) or not row["directory"].replace("\\", "/").startswith("/"):
            raise ValueError("compile directory has no accepted absolute identity")
        directory = _compile_path(str(row.get("directory", "")), root, mapping)
        if not any(directory == prefix or directory.startswith(prefix + "/")
                   for prefix in ("/scratch/source", "/scratch/build")):
            raise ValueError(f"compile directory is outside accepted source/build context: {row.get('directory')}")
        scratch_source = _compile_path(row["file"], root, mapping, directory=str(row.get("directory", "")),
                                       source_only=True)
        matches = sources_by_scratch.get(scratch_source, ())
        if len(matches) != 1:
            if not matches:
                scratch_any = _compile_path(row["file"], root, mapping, directory=str(row.get("directory", "")),
                                            source_only=False)
                if _is_generated_build_source(row["file"], scratch_any, root, mapping, build_files_by_scratch):
                    skipped_generated.append(scratch_any.removeprefix("/scratch/"))
                    continue
            raise ValueError(f"compile database source is not in the accepted case mapping: {row['file']}")
        source_record = matches[0]
        target_path = source_record["target_path"]
        dropped: list[str] = []
        left_out: list[str] = []
        arguments = _sanitize_arguments(row, root, scratch_source, target_root, mapping=mapping, dropped=dropped,
                                        left_out=left_out)
        if dropped_options is not None:
            dropped_options.update(set(dropped))
        if left_out_options is not None:
            left_out_options.update(set(left_out))
        result.append({"project_key": mapping["project_key"], "index": index, "directory": directory,
                       "file": scratch_source, "target_path": target_path, "arguments": arguments,
                       "source_sha256": source_record["sha256"],
                       "output_path": _output_path(row, root, target_root, mapping=mapping),
                       "command_sha256": hashlib.sha256(canonical_json({
                           "arguments": arguments, "directory": directory})).hexdigest()})
        result[-1]["compile_unit_id"] = _tu_identity(mapping, result[-1])
        result[-1]["build_compiler"] = split_compiler(_raw_arguments(row))[0]
        if dropped:
            result[-1]["dropped_options"] = sorted(set(dropped))
        if left_out:
            result[-1]["left_out_options"] = left_out
    return (
        sorted(result, key=lambda item: (item["target_path"], item["command_sha256"])),
        sorted(set(skipped_generated)),
    )


def _dropped_options_record(options: Counter[str]) -> dict[str, Any]:
    """Bounded record of the dropped options, the most frequent first."""
    ordered = sorted(options.items(), key=lambda item: (-item[1], item[0]))
    return {"distinct_options": len(ordered),
            "options": [{"option": option[:_DROPPED_OPTION_CHARS], "compile_units": count}
                        for option, count in ordered[:_DROPPED_OPTIONS_LISTED]]}


def lost_context_gaps(commands: Iterable[Mapping[str, Any]]) -> list[str]:
    """The gap for commands whose replay may lack macros or include paths, because of what was dropped."""
    rows = list(commands)
    affected = sum(any(map(may_carry_macros_or_includes, (*row.get("dropped_options", ()),
                                                          *row.get("left_out_options", ())))) for row in rows)
    return [f"{affected} of {len(rows)} compile command(s) are replayed without an option that can set macros or "
            "include paths, so their analysis may lack them"] if affected else []


def normalize_compile_db(root: Path, mapping: Mapping[str, Any]) -> list[dict[str, Any]]:
    commands, _ = _normalize_compile_db(root, mapping)
    return commands


def _restore_replay_commands(unit: UnitContext, case_id: str, catalog: Mapping[str, Any]) -> None:
    """Recreate tool staging only from the accepted, hash-bound command artifact."""
    identity = catalog["compile_database"]
    path = unit.job.run_root / str(identity.get("path", ""))
    if (path.is_symlink() or unit.job.run_root.resolve() not in path.resolve().parents
            or not path.is_file() or path.stat().st_size > 512 * 1024 * 1024):
        raise ValueError("accepted compile database is unavailable or unsafe")
    _verified_file_digest(
        unit.job.run_root,
        path,
        str(identity.get("sha256")),
        error_message="accepted compile database identity changed",
    )
    commands = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(commands, list) or len(commands) > 250_000 or commands != catalog["compile_commands"]:
        raise ValueError("accepted compile database command context changed")
    destination = _case_root(unit, case_id) / "normalized-compile-commands.json"
    # Historical catalogs can pin this same file. Verify their bytes, never rewrite their authority.
    if destination.resolve() != path.resolve():
        tool_input_json(destination, commands)


_MISSING_HEADER = (
    re.compile(r"fatal error: '([^'\n]{1,512})' file not found"),
    re.compile(r"fatal error: ([^:\n]{1,512}): No such file or directory"),
)


def _strip_ansi(text: str) -> str:
    return _ANSI_ESCAPE_RE.sub("", text)


def replay_failures(root: Path, mode: str, commands: list[Mapping[str, Any]],
                    *, allow_partial: bool = False,
                    interruption_reason: str = "timed out") -> dict[int, str] | None:
    """Name each translation unit the AST or IR replay could not compile, from its bounded receipt.

    A header the replay image does not carry is named as such, so a missing include path is a
    visible gap rather than an empty index. Returns ``None`` when the receipt is unusable.
    When ``allow_partial`` is True (timeout/OOM salvage), completed translation units recorded
    before the interruption are retained and missing units are marked timed out.
    """
    from appsec_review.runtime import execution_safety as safety
    path = root / "analysis" / mode / "receipt.json"
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 256 * 1024 * 1024:
        safety.fail("required replay receipt is missing or unsafe", action=f"compiled.{mode}")
        return None
    try:
        records = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        safety.retain_failure(f"compiled.{mode}", exc)
        safety.fail("required replay receipt is malformed", action=f"compiled.{mode}")
        return None
    if not isinstance(records, list):
        safety.fail("replay receipt does not cover its commands", action=f"compiled.{mode}")
        return None
    if not allow_partial and len(records) != len(commands):
        safety.fail("replay receipt does not cover its commands", action=f"compiled.{mode}")
        return None
    if allow_partial and (not records or len(records) > len(commands)):
        safety.fail("replay receipt does not cover its commands", action=f"compiled.{mode}")
        return None
    failures: dict[int, str] = {}
    seen_indices: set[int] = set()
    for expected_pos, record in enumerate(records):
        if not isinstance(record, Mapping) or type(record.get("index")) is not int:
            safety.fail("replay receipt command identity is invalid", action=f"compiled.{mode}")
            return None
        index = record["index"]
        if not (0 <= index < len(commands)) or index in seen_indices or (not allow_partial and index != expected_pos):
            safety.fail("replay receipt command identity is invalid", action=f"compiled.{mode}")
            return None
        command = commands[index]
        if "source" in record and "file" in command and record["source"] != command["file"]:
            safety.fail("replay receipt command identity is invalid", action=f"compiled.{mode}")
            return None
        seen_indices.add(index)
        if record.get("output_truncated"):
            failures[index] = f"{command['target_path']}: {mode} replay output was truncated"
            continue
        if type(record.get("exit_code")) is int and record["exit_code"] == 0 and not record.get("timeout"):
            continue
        stderr = _strip_ansi(str(record.get("stderr", ""))[:8192])
        prefix = f"{command['target_path']}: {mode} replay"
        missing = next((match.group(1) for pattern in _MISSING_HEADER
                        for match in [pattern.search(stderr)] if match), None)
        if record.get("timeout"):
            failures[index] = f"{prefix} timed out"
        elif missing is not None:
            failures[index] = (f"{prefix} header not found in tool-native-cpp: {missing} "
                               "(an include path the build image had is absent from the replay image)")
        else:
            first = next((line.strip() for line in stderr.splitlines() if "error" in line.lower()), "")
            failures[index] = f"{prefix} failed with exit {record.get('exit_code')}" + (
                f": {first[:512]}" if first else "")
    if allow_partial:
        for missing_idx in range(len(commands)):
            if missing_idx not in seen_indices:
                failures[missing_idx] = (
                    f"{commands[missing_idx]['target_path']}: {mode} replay {interruption_reason} before completion"
                )
    if failures:
        safety.fail("replay contains failed compilation commands", action=f"compiled.{mode}")
    return failures


def _location(snapshot: str, target: Path, path: str, line: int = 1, column: int = 1,
              *, ambiguous: bool = False, method: str = "exact-path") -> SourceLocation:
    file_path = target / Path(*PurePosixPath(path).parts)
    data = file_path.read_bytes()
    safe_line = max(1, line)
    return SourceLocation(snapshot, path, hashlib.sha256(data).hexdigest(), 0, len(data), safe_line,
                          safe_line, max(1, column), max(1, column),
                          {"path": path, "line": safe_line, "column": max(1, column)},
                          method, 0.5 if ambiguous else 1.0, ambiguous)


def _new_builder(unit: UnitContext, name: str, case_id: str, branch: str,
                 artifacts: list[Mapping[str, Any]], gaps: list[str], tool: Mapping[str, Any],
                 scope_snapshot: str):
    evidence = []
    root = _case_root(unit, case_id)
    modes = ("ir", "cfg") if branch == "ir" else (branch,) if branch in {"ast", "binary"} else ()
    for mode in modes:
        paths = sorted((root / "analysis" / mode).glob("*"))
        paths += [root / f"replay-{mode}.json"]
        for source in paths:
            if not source.is_file() or source.is_symlink() or source.stat().st_size > 256 * 1024 * 1024:
                continue
            digest = _observed_file_digest(unit.job.run_root, source)
            retained = root / "evidence" / mode / f"{digest}-{source.name}"
            retained.parent.mkdir(parents=True, exist_ok=True)
            if not retained.exists():
                _link_or_copy_file(source, retained)
                _remember_file_digest(unit.job.run_root, retained, digest)
            elif retained.is_symlink() or _observed_file_digest(unit.job.run_root, retained) != digest:
                raise ValueError("retained compiler evidence changed")
            evidence.append(_artifact(unit.job.run_root, retained))
            if source.name == "execution-evidence.json":
                evidence.extend(json.loads(source.read_text(encoding="utf-8"))["artifacts"])
    fingerprint = index_fingerprint(name=name, target_snapshot=scope_snapshot,
        producer_artifacts=[*artifacts, *evidence], tool_identity=tool,
        parser_identity=BRANCH_IDENTITY[branch],
        normalizer_identity=f"cpp-{branch}-normalizer/5", mapping_identity="cpp-source-mapping/4")
    shard = f"cpp-{case_id}-{branch}"
    physical_shard = hashlib.sha256(shard.encode()).hexdigest()[:16]
    target_artifact = (
        CPP_BLOCKED_BRANCHES
        if tool.get("status") == "blocked-by-build"
        else _BRANCH_ARTIFACTS.get((name, branch), CPP_BLOCKED_BRANCHES)
    )
    path = _job_open_sqlite(unit.job, target_artifact, f"{fingerprint}-{physical_shard}.sqlite")
    builder = IndexBuilder(path, name=name, fingerprint=fingerprint,
                           target_snapshot=unit.job.source_fingerprint, shard_id=shard)
    builder.cpp_evidence = evidence
    return builder, path, fingerprint, shard


def _index_content_sha256(builder: IndexBuilder, inputs: str, gaps: list[str]) -> str:
    """SHA-256 of the canonical JSON of one index's records, encoded a record at a time.

    A review-sized AST index holds over half a million records; encoding them as one document needs a
    second and third copy of them all in memory.
    """
    digest = hashlib.sha256()

    def value(item: Any) -> bytes:
        return canonical_json(item).rstrip(b"\n")

    def array(items: Any) -> None:
        digest.update(b"[")
        for position, item in enumerate(items):
            digest.update((b"," if position else b"") + value(asdict(item)))
        digest.update(b"]")

    digest.update(b'{"coverage":' + value(builder.coverage) + b',"entities":')
    array(builder.entities)
    digest.update(b',"gaps":' + value(gaps) + b',"inputs":' + value(inputs) + b',"relations":')
    array(builder.relations)
    digest.update(b"}\n")
    return digest.hexdigest()


def _finish_index(unit: UnitContext, builder: IndexBuilder, path: Path, fingerprint: str,
                  shard: str, name: str, branch: str, gaps: list[str],
                  seeded: Mapping[str, Any] | None = None) -> Mapping[str, Any]:
    # Outcomes and late parse/location gaps are semantic inputs too. A retry must not select an
    # earlier shard merely because the executor's receipt and compile command did not change.
    fingerprint = _index_content_sha256(builder, fingerprint, gaps)
    path = path.with_name(f"{fingerprint}-{hashlib.sha256(shard.encode()).hexdigest()[:16]}.sqlite")
    builder.path, builder.fingerprint = path, fingerprint
    sha, reused = builder.build_or_reuse()
    _remember_file_digest(unit.job.run_root, path, sha)
    producer: dict[str, Any] = {"job": "job_cpp_compiled_analysis", "unit": unit.unit_id, "branch": branch}
    if seeded is not None:
        producer["seeded"] = dict(seeded)
    identity = IndexIdentity(name, "appsec-review/retrieval-index/2", sha, fingerprint,
                             path.relative_to(unit.job.run_root).as_posix(),
                             producer, tuple(gaps), shard)
    return {"index_identity": asdict(identity), "index_reused": reused,
            "artifact": _artifact(unit.job.run_root, path), "gaps": gaps,
            "evidence": builder.cpp_evidence,
            "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}


def _build_entities(unit: UnitContext, case_id: str, catalog: Mapping[str, Any]) -> Mapping[str, Any]:
    root = _case_root(unit, case_id)
    mapping = catalog["mapping"]
    commands = catalog["compile_commands"]
    artifacts = [catalog["compile_database"], catalog["artifact_catalog"], catalog["link_database"]]
    builder, path, fingerprint, shard = _new_builder(unit, "build", case_id, "compiled", artifacts, [],
        {"compiler_image": catalog["image_id"], "compiler": "clang-18"}, mapping["case_snapshot"])
    project = LogicalIdentity.derive(EntityKind.PROJECT, mapping["case_snapshot"],
                                     {"project_id": mapping["project_id"], "root": mapping["root"]})
    builder.add_entity(EntityRecord(project, mapping["project_id"], mapping["display_name"],
                                    mapping["root"], {**mapping, "shard_id": shard}))
    action = LogicalIdentity.derive(EntityKind.BUILD_ACTION, mapping["case_snapshot"],
                                    {"project_id": mapping["project_id"],
                                     "case_snapshot": mapping["case_snapshot"],
                                     "profile": mapping["build_system"]})
    builder.add_entity(EntityRecord(action, case_id, mapping["display_name"],
                                    f"{mapping['build_system']} build action",
                                    {**mapping, "shard_id": shard}))
    builder.add_relation(RelationRecord(RelationKind.CONTAINS, project.value, action.value, True, 1.0))
    source_entities: dict[str, str] = {}
    for record in mapping["files"]:
        source = LogicalIdentity.derive(EntityKind.SOURCE_FILE, mapping["case_snapshot"],
                                        {"project_id": mapping["project_id"],
                                         "path": record["target_path"], "sha256": record["sha256"]})
        source_entities[record["target_path"]] = source.value
        builder.add_entity(EntityRecord(source, record["target_path"],
                                        PurePosixPath(record["target_path"]).name,
                                        record["target_path"],
                                        {**record, "project_id": mapping["project_id"], "shard_id": shard},
                                        _location(unit.job.source_fingerprint, unit.job.target_root or Path(),
                                                  record["target_path"])))
        builder.add_relation(RelationRecord(RelationKind.CONTAINS, project.value, source.value, True, 1.0))
    compile_entities: dict[str, str] = {}
    for row in commands:
        compile_id = LogicalIdentity.derive(EntityKind.COMPILE_UNIT, mapping["case_snapshot"],
                                            {"compile_unit_id": row["compile_unit_id"]})
        compile_entities[row["compile_unit_id"]] = compile_id.value
        builder.add_entity(EntityRecord(compile_id, row["command_sha256"], row["target_path"],
                                        " ".join(row["arguments"]),
                                        {**row, "project_id": mapping["project_id"], "shard_id": shard},
                                        _location(unit.job.source_fingerprint,
                                                  unit.job.target_root or Path(), row["target_path"])))
        builder.add_relation(RelationRecord(RelationKind.DERIVED_FROM, compile_id.value, action.value, True, 1.0))
        source_id = source_entities.get(row["target_path"])
        if source_id is not None:
            builder.add_relation(RelationRecord(RelationKind.GENERATED_FROM,
                                                compile_id.value, source_id, True, 1.0))
    output_entities: dict[str, str] = {}
    for item in catalog["outputs"]:
        kind = {"object": EntityKind.OBJECT_FILE, "library": EntityKind.LIBRARY,
                "executable": EntityKind.EXECUTABLE}[item["kind"]]
        identity = LogicalIdentity.derive(kind, mapping["case_snapshot"],
                                          {"project_id": mapping["project_id"], "path": item["path"],
                                           "sha256": item["sha256"]})
        output_entities[item["path"]] = identity.value
        builder.add_entity(EntityRecord(identity, item["path"], PurePosixPath(item["path"]).name,
                                        item["kind"], {**item, "project_id": mapping["project_id"],
                                                              "artifact_id": identity.value,
                                                              "shard_id": shard}))
    related = 0
    for row in commands:
        output_id = output_entities.get(str(row.get("output_path")))
        if output_id is not None:
            builder.add_relation(RelationRecord(RelationKind.COMPILES_TO,
                compile_entities[row["compile_unit_id"]], output_id, True, 1.0,
                payload={"mapping": "compile-database-output"}))
            related += 1
    for receipt in catalog.get("link_commands", ()):
        output_id = output_entities.get(str(receipt.get("output_path")))
        if output_id is None:
            continue
        for input_path in receipt.get("input_paths", ()):
            input_id = output_entities.get(str(input_path))
            if input_id is not None:
                builder.add_relation(RelationRecord(RelationKind.LINKS_INTO, input_id, output_id,
                    True, 1.0, payload={"mapping": "captured-link-command"}))
                related += 1
    gaps = list(catalog.get("gaps", ()))
    if not related:
        gaps.append("no exact compile-output or captured link relation was available")
    builder.add_coverage("compile-and-link", "partial" if gaps else "complete", "; ".join(gaps) or None)
    return _finish_index(unit, builder, path, fingerprint, shard, "build", "compiled",
                         gaps)


def _walk_ast(value: Any, *, limit: int | None = 20000):
    stack = [value]
    count = 0
    while stack and (limit is None or count < limit):
        item = stack.pop()
        if not isinstance(item, Mapping):
            continue
        count += 1
        yield item
        children = item.get("inner", ())
        if isinstance(children, list):
            stack.extend(reversed(children))


def _load_ast_document(path: Path) -> Mapping[str, Any]:
    if path.is_symlink() or path.stat().st_size > 512 * 1024 * 1024:
        raise ValueError("Clang AST output is unsafe or over bound")
    text = path.read_text(encoding="utf-8")
    decoder = json.JSONDecoder()
    documents: list[Mapping[str, Any]] = []
    offset = 0
    while offset < len(text):
        while offset < len(text) and text[offset].isspace():
            offset += 1
        if offset == len(text):
            break
        value, offset = decoder.raw_decode(text, offset)
        if not isinstance(value, Mapping):
            raise ValueError("Clang AST record is not an object")
        if not isinstance(value.get("kind"), str) or not value["kind"]:
            raise ValueError("Clang AST record has no node kind")
        documents.append(value)
        if len(documents) > 500_000:
            raise ValueError("Clang AST declaration count exceeds bound")
    if not documents:
        raise ValueError("Clang AST output is empty")
    if len(documents) == 1:
        return documents[0]
    return {"kind": "TranslationUnitDecl", "inner": documents}


def _callee_decl(node: Mapping[str, Any]) -> Any:
    """The declaration a call or reference names. Clang nests a call's callee under ``inner``."""
    declaration = node.get("referencedDecl") or node.get("referencedMemberDecl")
    if declaration is not None or str(node.get("kind", "")) != "CallExpr":
        return declaration
    frontier = [node]
    for _ in range(4):
        following = []
        for value in frontier:
            for child in value.get("inner", ()) if isinstance(value.get("inner"), list) else ():
                if not isinstance(child, Mapping):
                    continue
                found = child.get("referencedDecl") or child.get("referencedMemberDecl")
                if found is not None:
                    return found
                following.append(child)
        frontier = following
    return None


class _AstLocations:
    """Resolve Clang's dump-order file elision, never ``includedFrom`` or a TU fallback.

    Offsets and columns are byte positions in the original accepted file, not decoded text.
    Macro spelling/expansion alternatives remain raw evidence rather than one invented location.
    """

    @staticmethod
    def build_file_lookup(
        mapping: Mapping[str, Any],
    ) -> tuple[dict[str, list[Mapping[str, Any]]], dict[str, list[Mapping[str, Any]]]]:
        by_source: dict[str, list[Mapping[str, Any]]] = {}
        for row in mapping.get("files", ()):
            if isinstance(row, Mapping) and "scratch_path" in row:
                by_source.setdefault("/scratch/" + str(row["scratch_path"]), []).append(row)
        by_build: dict[str, list[Mapping[str, Any]]] = {}
        for row in mapping.get("build_files", ()):
            if isinstance(row, Mapping) and row.get("scratch_path"):
                by_build.setdefault("/scratch/" + str(row["scratch_path"]), []).append(row)
        return by_source, by_build

    def __init__(
        self,
        unit: UnitContext,
        mapping: Mapping[str, Any],
        command: Mapping[str, Any],
        *,
        cache: dict[str, tuple[Mapping[str, Any], bytes] | None] | None = None,
        line_index_cache: dict[str, tuple[list[int], list[int], list[int]]] | None = None,
        file_lookup: tuple[dict[str, list[Mapping[str, Any]]], dict[str, list[Mapping[str, Any]]]] | None = None,
    ):
        self.snapshot = unit.job.source_fingerprint
        self.target = unit.job.target_root or Path()
        self.target_resolved = self.target.resolve()
        self.command = command
        self.files = mapping["files"]
        self.build_files = mapping.get("build_files", ())
        self.case_root = _case_root(unit, str(mapping["project_key"])) if mapping.get("project_key") else None
        self.case_root_resolved = self.case_root.resolve() if self.case_root is not None else None
        self.current_file: str | None = None
        self.last_file: str | None = None
        self.node_files: list[str | None] = []
        self.cache: dict[str, tuple[Mapping[str, Any], bytes] | None] = cache if cache is not None else {}
        self.line_index_cache: dict[str, tuple[list[int], list[int], list[int]]] = (
            line_index_cache if line_index_cache is not None else {}
        )
        self._files_by_scratch, self._build_by_scratch = (
            file_lookup if file_lookup is not None else self.build_file_lookup(mapping)
        )

    def _line_index(self, key: str, data: bytes) -> tuple[list[int], list[int], list[int]]:
        cached = self.line_index_cache.get(key)
        if cached is not None:
            return cached
        raw_lines = data.splitlines(keepends=True)
        starts: list[int] = []
        stripped_lens: list[int] = []
        cursor = 0
        for raw_line in raw_lines:
            starts.append(cursor)
            stripped_lens.append(len(raw_line.rstrip(b"\r\n")))
            cursor += len(raw_line)
        newlines: list[int] = []
        nl_pos = data.find(b"\n")
        while nl_pos != -1:
            newlines.append(nl_pos)
            nl_pos = data.find(b"\n", nl_pos + 1)
        built = (starts, stripped_lens, newlines)
        self.line_index_cache[key] = built
        return built

    def _source(self, raw: str) -> tuple[Mapping[str, Any], bytes] | None:
        path = posixpath.normpath(raw if raw.startswith("/") else
                                 posixpath.join(str(self.command["directory"]), raw))
        if path not in self.cache:
            matches = self._files_by_scratch.get(path, ())
            result = None
            if len(matches) == 1:
                row = matches[0]
                source = self.target / row["target_path"]
                try:
                    if not source.is_symlink() and source.resolve().is_relative_to(self.target_resolved):
                        data = source.read_bytes()
                        if hashlib.sha256(data).hexdigest() == row["sha256"]:
                            result = (row, data)
                except OSError:
                    pass
            elif not matches and self.case_root is not None and self.case_root_resolved is not None:
                build_matches = self._build_by_scratch.get(path, ())
                if len(build_matches) == 1:
                    row = build_matches[0]
                    candidate = self.case_root / Path(*PurePosixPath(str(row["scratch_path"])).parts)
                    try:
                        if not candidate.is_symlink() and candidate.resolve().is_relative_to(self.case_root_resolved):
                            data = candidate.read_bytes()
                            if hashlib.sha256(data).hexdigest() == row.get("sha256"):
                                result = (row, data)
                    except OSError:
                        pass
            self.cache[path] = result
        return self.cache[path]

    def _advance_ast_file(self, point: Any) -> bool:
        """Advance the stream and retain each node-local provenance branch, including unknowns."""
        if not isinstance(point, Mapping):
            self.current_file = None
            self.node_files.append(None)
            return False
        macro = "spellingLoc" in point or "expansionLoc" in point
        # JSONNodeDumper writes spelling before expansion; either can elide its filename.
        emitted = (point.get("spellingLoc"), point.get("expansionLoc")) if macro else (point,)
        if macro and any(key in point for key in ("file", "offset", "line", "col", "tokLen")):
            self.node_files.append(None)  # Conflicting macro and bare-location forms.
        for bare in emitted:
            if not isinstance(bare, Mapping):
                self.current_file = None
                self.node_files.append(None)
                continue
            if "file" in bare:
                filename = bare["file"]
                self.current_file = (filename if isinstance(filename, str) and filename
                                     and "\x00" not in filename else None)
            positioned = "offset" in bare or ("line" in bare and "col" in bare)
            valid = positioned and all(
                type(bare[key]) is int and bare[key] >= minimum
                for key, minimum in (("offset", 0), ("line", 1), ("col", 1), ("tokLen", 0))
                if key in bare)
            valid = valid and not ("spellingLoc" in bare or "expansionLoc" in bare)
            self.node_files.append(self.current_file if valid else None)
        return macro

    def wholly_foreign(self, accepted_paths: set[str]) -> bool:
        """Only known foreign branches permit exclusion; the stream's final filename is not ownership."""
        if not self.node_files:
            return False
        for raw in self.node_files:
            if raw is None:
                return False
            if not raw.startswith("/"):
                directory = self.command.get("directory")
                if not isinstance(directory, str) or not directory.startswith("/") or "\x00" in directory:
                    return False
                raw = posixpath.join(directory, raw)
            if posixpath.normpath(raw) in accepted_paths:
                return False
        return True

    def resolve(self, node: Mapping[str, Any]) -> tuple[SourceLocation | None, str | None]:
        loc = node.get("loc") if isinstance(node.get("loc"), Mapping) else {}
        span = node.get("range") if isinstance(node.get("range"), Mapping) else {}
        begin = span.get("begin") if isinstance(span.get("begin"), Mapping) else {}
        selected = loc or begin
        points = [(node.get("loc"), "loc" in node, selected is loc),
                  (span.get("begin"), "range" in node, selected is begin),
                  (span.get("end"), "range" in node, False)]
        selected_file = None
        macro = False
        self.node_files = []
        for point, relevant, is_selected in points:
            if not relevant:
                continue
            point_macro = self._advance_ast_file(point)
            macro |= point_macro
            if is_selected:
                selected_file = None if point_macro else self.current_file
        self.last_file = selected_file
        if macro:
            return None, "macro spelling/expansion location is ambiguous"
        if not selected or not selected_file:
            return None, "source file or position is absent"
        source = self._source(selected_file)
        if source is None:
            return None, "source file is unmapped, ambiguous or its accepted bytes changed"
        row, data = source

        def integer(key: str, minimum: int) -> int | None:
            value = selected.get(key)
            return value if type(value) is int and value >= minimum else None

        offset, line, column = integer("offset", 0), integer("line", 1), integer("col", 1)
        if any(key in selected and value is None for key, value in
               (("offset", offset), ("line", line), ("col", column))):
            return None, "invalid source coordinates"
        cache_key = str(row.get("sha256") or row.get("scratch_path") or selected_file)
        starts, stripped_lens, newlines = self._line_index(cache_key, data)
        if offset is None:
            if line is None or column is None:
                return None, "source line/column and byte offset are incomplete"
            if not 1 <= line <= len(starts) or column > stripped_lens[line - 1] + 1:
                return None, "source line/column lies outside accepted bytes"
            offset = starts[line - 1] + column - 1
        if offset > len(data):
            return None, "source byte offset lies outside accepted bytes"
        nl_idx = bisect.bisect_left(newlines, offset)
        actual_line = nl_idx + 1
        actual_column = offset - (newlines[nl_idx - 1] if nl_idx > 0 else -1)
        if (line is not None and line != actual_line) or (column is not None and column != actual_column):
            return None, "source line/column conflicts with byte offset"
        token = integer("tokLen", 0)
        if "tokLen" in selected and token is None:
            return None, "invalid source token length"
        stop = offset + (token or 0)
        if stop > len(data):
            return None, "source token lies outside accepted bytes"
        if "target_path" not in row:
            # Generated build-directory file verified against mapping["build_files"]; valid coordinates
            # carry no target_root SourceLocation and must not be reported as unresolved.
            return None, None
        last = max(offset, stop - 1)
        last_nl_idx = bisect.bisect_left(newlines, last)
        end_line = last_nl_idx + 1
        end_column = last - (newlines[last_nl_idx - 1] if last_nl_idx > 0 else -1)
        producer = {"loc": dict(loc), "range": dict(span), "resolved_file": selected_file,
                    "compile_unit_id": self.command["compile_unit_id"]}
        return SourceLocation(self.snapshot, row["target_path"], row["sha256"], offset, stop,
                              actual_line, end_line, actual_column,
                              end_column, producer,
                              "clang-source-position", 1.0), None


def _ast_index(unit: UnitContext, case_id: str, catalog: Mapping[str, Any], execution: Mapping[str, Any],
               failures: Mapping[int, str] | None = None) -> Mapping[str, Any]:
    gaps = lost_context_gaps(catalog["compile_commands"])
    failures = dict(failures or {})
    builder, path, fingerprint, shard = _new_builder(unit, "analysis", case_id, "ast",
        [execution["execution"], catalog["compile_database"]], gaps,
        {"tool": "clang-18", "image": execution["image_id"], "callee_decl": 1},
        catalog["mapping"]["case_snapshot"])
    count = _add_ast_entities(unit, case_id, catalog, failures, builder, shard, gaps)
    builder.add_coverage("clang-ast", "partial" if gaps else "complete",
                         "; ".join(bounded_gap_messages(gaps, 10)) or None)
    result = dict(_finish_index(unit, builder, path, fingerprint, shard, "analysis", "ast", gaps))
    result.update(entity_count=count, checkpointable=not failures)
    return result


def _add_ast_entities(unit: UnitContext, case_id: str, catalog: Mapping[str, Any],
                      failures: dict[int, str], builder: IndexBuilder, shard: str,
                      gaps: list[str], parsed_units: dict[int, set[str]] | None = None,
                      bounded_units: set[int] | None = None) -> int:
    root = _case_root(unit, case_id)
    count = 0
    seen_entities: set[str] = set()
    shared_source_cache: dict[str, tuple[Mapping[str, Any], bytes] | None] = {}
    shared_line_cache: dict[str, tuple[list[int], list[int], list[int]]] = {}
    shared_lookup = _AstLocations.build_file_lookup(catalog["mapping"])
    accepted_paths = (
        {"/scratch/" + row["scratch_path"] for row in catalog["mapping"]["files"]}
        | {
            "/scratch/" + str(row["scratch_path"])
            for row in catalog["mapping"].get("build_files", ())
            if isinstance(row, Mapping) and isinstance(row.get("scratch_path"), str)
        }
    )
    for index, command in enumerate(catalog["compile_commands"]):
        if index in failures:
            gaps.append(failures[index])
            continue
        ast_path = root / "analysis" / "ast" / f"tu-{index:04d}.json"
        try:
            document = _load_ast_document(ast_path)
        except (OSError, ValueError, UnicodeDecodeError):
            from appsec_review.runtime import execution_safety as safety
            safety.fail("Clang AST output is unavailable or malformed", action="cpp.ast")
            failures[index] = f"{command['target_path']}: Clang AST output unavailable or invalid"
            gaps.append(failures[index])
            continue
        if parsed_units is not None:
            parsed_units[index] = set()
        locations = _AstLocations(
            unit, catalog["mapping"], command,
            cache=shared_source_cache,
            line_index_cache=shared_line_cache,
            file_lookup=shared_lookup,
        )
        admitted = set(command.get("ast_linkages", ()))
        admitted_subtree: set[int] = set()
        excluded: set[int] = set()
        location_gaps: set[str] = set()
        retained = filtered = 0
        for node in _walk_ast(document, limit=None):
            location, location_gap = locations.resolve(node)
            if id(node) in excluded:
                continue
            if admitted and node.get("kind") in AST_CALLABLE_KINDS:
                linkage = node.get("mangledName")
                if linkage and linkage not in admitted:
                    excluded.update(id(child) for child in _walk_ast(node))
                    continue
                if not linkage:
                    location_gaps.add("function linkage is absent; neighborhood membership is unresolved")
                admitted_subtree.update(id(child) for child in _walk_ast(node))
            kind = str(node.get("kind", ""))
            if kind not in AST_ENTITY_KINDS:
                continue
            if not command.get("ast_filters") and locations.wholly_foreign(accepted_paths):
                filtered += 1
                continue
            if command.get("ast_filters") and id(node) not in admitted_subtree and locations.wholly_foreign(accepted_paths):
                continue
            if retained >= AST_NODE_LIMIT:
                gaps.append(f"ast_truncated: {command['target_path']}: node detail cut at {AST_NODE_LIMIT}")
                if bounded_units is not None:
                    bounded_units.add(index)
                break
            retained += 1
            if parsed_units is not None and kind in AST_CALLABLE_KINDS:
                linkage = node.get("mangledName")
                if isinstance(linkage, str) and linkage:
                    parsed_units[index].add(linkage)
            declared = _callee_decl(node)
            name = str(node.get("name") or (declared.get("name") if isinstance(declared, Mapping) else None) or kind)
            if location_gap:
                location_gaps.add(location_gap)
            line = location.start_line if location else None
            column = location.start_column if location else None
            native = str(node.get("id") or hashlib.sha256(canonical_json({
                "tu": command["compile_unit_id"], "ordinal": count, "kind": kind,
                "line": line, "column": column, "node": node,
            })).hexdigest())
            identity = LogicalIdentity.derive(EntityKind.AST_NODE, catalog["mapping"]["case_snapshot"],
                {"compile_unit_id": command["compile_unit_id"], "native": native, "kind": kind,
                 "line": line, "column": column})
            if identity.value in seen_entities:
                continue
            seen_entities.add(identity.value)
            builder.add_entity(EntityRecord(identity, native, name, f"{kind} {name}",
                {"kind": kind, "type": node.get("type"), "referenced_decl": _callee_decl(node),
                 "mangled_name": node.get("mangledName"),
                 "clang_location": {"loc": node.get("loc"), "range": node.get("range")},
                 "location_gap": location_gap,
                 "project_id": catalog["mapping"]["project_id"],
                 "compile_unit_id": command["compile_unit_id"], "shard_id": shard},
                location))
            count += 1
        if filtered:
            gaps.append(f"ast_source_filtered: {command['target_path']}: {filtered} nodes outside accepted sources")
        gaps.extend(f"ast_location_unresolved: {command['target_path']} "
                    f"({command['compile_unit_id']}): {message}" for message in sorted(location_gaps))
    return count


def _ir_source(
    unit: UnitContext,
    mapping: Mapping[str, Any],
    command: Mapping[str, Any],
    function,
    *,
    resolver: _AstLocations | None = None,
):
    """Admit debug paths through the accepted mapping and bytes, not a TU/display-name fallback."""
    relative = function.path
    if relative.startswith("/"):
        raw = relative
    elif relative == "build" or relative.startswith("build/"):
        raw = posixpath.join("/scratch", relative)
    else:
        raw = posixpath.join("/scratch/source", relative)
    active_resolver = resolver if resolver is not None else _AstLocations(unit, mapping, command)
    source = active_resolver._source(raw)
    if source is None:
        normalized = posixpath.normpath(raw)
        if normalized.startswith(("/scratch/sysroot/", "/usr/", "/lib/")):
            return False, None, None
        return False, None, f"ir_source_unresolved: {function.linkage_name}: {relative}"
    location, gap = active_resolver.resolve({"loc": {"file": raw, "line": function.start_line, "col": 1}})
    if location is not None:
        location = replace(location, mapping_method="ir-debug-info")
    return True, location, f"ir_location_unresolved: {function.linkage_name}: {gap}" if gap else None


def _read_ir_module(path: Path, *, block_limit: int):
    from .llvm_ir import IrModule, parse_module
    from .reader_process import ReaderStopped, read_within_limit
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return IrModule((), unparsed=("LLVM IR text is unreadable",))
    try:
        return read_within_limit(parse_module, text, block_limit=block_limit)
    except ReaderStopped as exc:
        return IrModule((), unparsed=(str(exc),))


def _ir_index(unit: UnitContext, case_id: str, catalog: Mapping[str, Any], execution: Mapping[str, Any],
              failures: Mapping[int, str] | None = None, *, cfgs=None, cfg_gaps=(),
              block_limit: int = 4000) -> Mapping[str, Any]:
    root = _case_root(unit, case_id)
    gaps = [*lost_context_gaps(catalog["compile_commands"]), *cfg_gaps]
    failures = dict(failures or {})
    commands, mapping = catalog["compile_commands"], catalog["mapping"]
    parsed, locations = [], {}
    shared_source_cache: dict[str, tuple[Mapping[str, Any], bytes] | None] = {}
    shared_line_cache: dict[str, tuple[list[int], list[int], list[int]]] = {}
    shared_lookup = _AstLocations.build_file_lookup(mapping)
    for index, command in enumerate(commands):
        if index in failures:
            gaps.append(failures[index])
            continue
        ir_path = root / "analysis" / "ir" / f"tu-{index:04d}.ll"
        if not ir_path.is_file() or ir_path.is_symlink() or ir_path.stat().st_size > seeded.MAX_IR_BYTES:
            failures[index] = f"{command['target_path']}: LLVM IR output unavailable or over bound"
            gaps.append(failures[index])
            continue
        module = _read_ir_module(ir_path, block_limit=block_limit)
        if module.unparsed:
            failures[index] = f"{command['target_path']}: LLVM IR could not be fully parsed: " + "; ".join(module.unparsed[:10])
            gaps.append(failures[index])
        resolver = _AstLocations(
            unit, mapping, command,
            cache=shared_source_cache,
            line_index_cache=shared_line_cache,
            file_lookup=shared_lookup,
        )
        for fn in module.functions:
            admitted, location, gap = _ir_source(unit, mapping, command, fn, resolver=resolver)
            if gap:
                gaps.append(gap)
            if admitted:
                parsed.append((index, fn))
                locations[(index, fn.linkage_name)] = location
            if fn.truncated:
                gaps.append(f"export_truncated: {fn.linkage_name} flow detail: {', '.join(fn.truncated)}")
    gaps = list(dict.fromkeys(gaps))
    cfgs = cfgs or {}
    source_cfg, ambiguous_cfg, missing_cfg = seeded._match_cfgs(
        parsed, {(pos, fn.linkage_name) for pos, fn in parsed}, cfgs)
    if source_cfg:
        gaps.append(seeded.NO_BLOCK_LINES_GAP)
    if ambiguous_cfg:
        gaps.append("source_cfg_ambiguous: " + ", ".join(ambiguous_cfg[:20]))
    if missing_cfg:
        gaps.append("source_cfg_unmatched: " + ", ".join(missing_cfg[:20]))
    builder, path, fingerprint, shard = _new_builder(unit, "analysis", case_id, "ir",
        [execution["execution"], catalog["compile_database"]], gaps,
        {"tool": "clang-18-llvm-ir", "image": execution["image_id"], "block_limit": block_limit},
        mapping["case_snapshot"])
    entities, external = {}, {}
    for index, fn in parsed:
        command = commands[index]
        identity = LogicalIdentity.derive(EntityKind.IR_ENTITY, mapping["case_snapshot"], {
            "compile_unit_id": command["compile_unit_id"], "function": fn.linkage_name,
            "definition_line": fn.start_line})
        entities[(index, fn.linkage_name)] = identity.value
        if not fn.internal:
            external.setdefault(fn.linkage_name, []).append(identity.value)
        builder.add_entity(EntityRecord(identity, f"{index}:{fn.linkage_name}", fn.name,
            f"define {fn.linkage_name}", {
                "kind": "function", "linkage_name": fn.linkage_name, "internal": fn.internal,
                "flow": fn.flow(), "seeded": False, "project_id": mapping["project_id"],
                "compile_unit_id": command["compile_unit_id"], "shard_id": shard,
                **({"source_cfg": source_cfg[(index, fn.linkage_name)].to_payload()}
                   if (index, fn.linkage_name) in source_cfg else {}),
            }, locations[(index, fn.linkage_name)]))
    call_edges = 0
    seen_calls: set[tuple[str, str]] = set()
    ambiguous_names: set[str] = set()
    for index, fn in parsed:
        caller = entities[(index, fn.linkage_name)]
        for call in fn.calls:
            local = entities.get((index, call.callee_linkage))
            resolved = [local] if local else external.get(call.callee_linkage, ())
            if len(resolved) == 1:
                edge = (caller, resolved[0])
                if edge not in seen_calls:
                    seen_calls.add(edge)
                    builder.add_relation(RelationRecord(RelationKind.CALLS, caller, resolved[0], True, 1.0,
                        payload={"mapping": "unique-ir-definition", "line": call.line,
                                 "callee_linkage": call.callee_linkage}))
                    call_edges += 1
            elif len(resolved) > 1:
                ambiguous_names.add(call.callee_linkage)
    if ambiguous_names:
        gaps.append("ambiguous cross-translation-unit IR callees were not related: " +
                    ", ".join(sorted(ambiguous_names)[:20]))
    builder.add_coverage("llvm-ir", "partial" if gaps else "complete",
                         "; ".join(bounded_gap_messages(gaps, 10)) or None)
    result = dict(_finish_index(unit, builder, path, fingerprint, shard, "analysis", "ir", gaps))
    result.update(entity_count=len(entities), basic_block_count=sum(len(fn.blocks) for _, fn in parsed),
                  instruction_count=sum(fn.instruction_count for _, fn in parsed),
                  call_edge_count=call_edges, source_cfg_count=len(source_cfg),
                  checkpointable=not failures and not cfg_gaps and not missing_cfg)
    return result


def _bounded_infer_report(path: Path) -> list[Mapping[str, Any]]:
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 64 * 1024 * 1024:
        raise ValueError("Infer report is missing, linked, or exceeds 64 MiB")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, list) or len(value) > 100000 or any(
            not isinstance(item, Mapping) for item in value):
        raise ValueError("Infer report must be a bounded list of objects")
    return value


def _infer_index(unit: UnitContext, case_id: str, catalog: Mapping[str, Any],
                 execution: Mapping[str, Any]) -> Mapping[str, Any]:
    root = _case_root(unit, case_id)
    report_path = root / "analysis" / "infer-run" / "infer-out" / "report.json"
    log_path = root / "analysis" / "infer-run" / "infer-out" / "logs"
    gaps = lost_context_gaps(catalog["compile_commands"])
    subprocess_signal = execution.get("subprocess_signal")
    if subprocess_signal is None:
        subprocess_signal = _infer_subprocess_signal(root / "analysis" / "infer-run")
    oom_killed = bool(execution.get("oom_killed") or subprocess_signal in _INFER_SIGKILL_NUMBERS)
    report_valid = False
    try:
        records = _bounded_infer_report(report_path)
        report_valid = True
    except (OSError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        from appsec_review.runtime import execution_safety as safety
        safety.fail(f"Infer output is invalid: {type(exc).__name__}", action="cpp.infer")
        records = []
        gaps.append(f"Infer report unavailable or invalid: {exc}")

    captured_count = None

    def analysis_log() -> Iterator[str]:
        nonlocal captured_count
        for line in _infer_log_lines(log_path):
            if (found := re.search(r"Found ([0-9]+) source files? to analyze", line)) is not None:
                captured_count = int(found.group(1))
            elif captured_count is None and "There was nothing to analyze" in line:
                captured_count = 0
            yield line

    stats_path = root / "analysis" / "infer-run" / "infer-out" / "stats" / "stats.jsonl"
    stats_text = ""
    if stats_path.is_file() and not stats_path.is_symlink() and stats_path.stat().st_size <= 4 * 1024 * 1024:
        stats_text = stats_path.read_text(encoding="utf-8", errors="replace")
    diagnostics = _parse_infer_analysis_diagnostics(analysis_log(), stats_text)
    if captured_count is None:
        captured_count = _infer_captured_files(log_path.parent)
    analyzed_count = len(diagnostics["done_files"]) if log_path.is_file() and not log_path.is_symlink() else None

    first_party_commands = filter_first_party_compile_commands(catalog["compile_commands"])
    expected_count = len({str(item["target_path"]) for item in first_party_commands})
    if (
        expected_count == 0
        and captured_count is None
        and execution.get("exit_code") in (None, 0)
        and not execution.get("timed_out")
        and not oom_killed
        and subprocess_signal is None
    ):
        captured_count = 0
    progress = (f"{'unknown' if captured_count is None else captured_count} of {expected_count} source files "
                f"captured, {'unknown' if analyzed_count is None else analyzed_count} analyzed")
    if execution.get("timed_out"):
        stopped = "capture" if execution.get("capture_timed_out") else "analysis"
        gaps.append(f"Infer {stopped} was cut off at its time limit: {progress}")
    if oom_killed:
        cause = f" (worker subprocess died after signal {subprocess_signal})" if subprocess_signal is not None else ""
        gaps.append(f"Infer was OOM-killed{cause}: {progress}")
    elif subprocess_signal is not None:
        gaps.append(f"Infer worker subprocess died after signal {subprocess_signal}: {progress}")
    elif not execution.get("timed_out") and execution.get("exit_code") != 0:
        gaps.append(f"Infer exited with status {execution.get('exit_code')}: {progress}")
    report_recovered = bool(execution.get("report_recovered"))
    if report_recovered and report_valid and (records or analyzed_count):
        gaps.append(
            "infer_report_recovered: extracted partial observations from results.db after incomplete Infer run"
        )
    has_progress = bool(diagnostics["started_files"] or diagnostics["done_files"])
    incomplete_progress = False
    if captured_count is None:
        gaps.append("Infer capture count was unavailable")
    elif captured_count != expected_count:
        gaps.append(f"Infer captured {captured_count} of {expected_count} source files")
    if captured_count is not None and has_progress and len(diagnostics["done_files"]) != captured_count:
        incomplete_progress = True
        unfinished = diagnostics["unfinished_files"]
        suffix = f" (unfinished: {', '.join(unfinished[:5])})" if unfinished else ""
        gaps.append(
            f"Infer completed {len(diagnostics['done_files'])} of {captured_count} captured source files{suffix}"
        )
    gaps.extend(diagnostics["heap_bounded"])
    gaps.extend(diagnostics["timed_out_procs"])
    gaps.extend(diagnostics["cfg_skipped"])

    artifacts = [execution["execution"], execution["compile_database"], catalog["compile_database"]]
    for name in ("capture_execution", "capture_stderr", "report_execution"):
        if isinstance(execution.get(name), Mapping):
            artifacts.append(execution[name])
    if isinstance(execution.get("report"), Mapping):
        artifacts.append(execution["report"])
    if isinstance(execution.get("stderr"), Mapping):
        artifacts.append(execution["stderr"])
    if log_path.is_file() and not log_path.is_symlink():
        artifacts.append(_artifact(unit.job.run_root, log_path))
    if stats_path.is_file() and not stats_path.is_symlink() and stats_path.stat().st_size > 0:
        artifacts.append(_artifact(unit.job.run_root, stats_path))
    builder, path, fingerprint, shard = _new_builder(
        unit, "observations", case_id, "infer", artifacts, gaps,
        {"tool": "infer", "version": execution["tool_version"], "adapter": BRANCH_IDENTITY["infer"],
         "image": execution["image_id"], "image_digest": execution["image_digest"],
         "pulse_max_heap_words": INFER_PULSE_MAX_HEAP_WORDS,
         "procedure_timeout_seconds": int(INFER_PROCEDURE_TIMEOUT_SECONDS)},
        catalog["mapping"]["case_snapshot"])

    by_relative = {
        str(item["scratch_path"])[len("source/"):]: item
        for item in catalog["mapping"].get("files", ())
        if str(item.get("scratch_path", "")).startswith("source/")
    }
    by_build = {
        str(item["scratch_path"]): item
        for item in catalog["mapping"].get("build_files", ())
        if isinstance(item, Mapping) and str(item.get("scratch_path", "")).startswith("build/")
    }
    verified_targets: dict[str, tuple[str, int]] = {}
    seen_identities: set[str] = set()
    target_root = unit.job.target_root or Path()
    case_root = _case_root(unit, case_id)
    count = 0
    filtered_third_party = 0
    unresolved_observations = 0
    for ordinal, record in enumerate(records):
        raw_path = str(record.get("file", "")).replace("\\", "/")
        stripped = raw_path.removeprefix("/target/").removeprefix("/scratch/")
        relative = stripped[len("source/"):] if stripped.startswith("source/") else ""
        source = by_relative.get(relative)
        build_source = by_build.get(stripped) if source is None and stripped.startswith("build/") else None
        if source is None and build_source is None:
            if is_third_party_cpp_path(relative or stripped or raw_path):
                filtered_third_party += 1
                continue
            unresolved_observations += 1
            gaps.append(f"Infer observation path did not resolve to accepted source: {raw_path[:512]}")
            continue
        line = int(record.get("line", 1)) if str(record.get("line", "1")).isdigit() else 1
        column = int(record.get("column", 1)) if str(record.get("column", "1")).isdigit() else 1
        if source is not None:
            target_path = str(source["target_path"])
            if is_third_party_cpp_path(target_path):
                filtered_third_party += 1
                continue
            source_sha256 = str(source["sha256"])
            verified = verified_targets.get(target_path)
            if verified is None:
                target_file = target_root / Path(*PurePosixPath(target_path).parts)
                if not target_file.is_file() or target_file.is_symlink():
                    raise ValueError(f"Infer observation source changed after accepted mapping: {target_path}")
                data = target_file.read_bytes()
                actual_sha256 = hashlib.sha256(data).hexdigest()
                if actual_sha256 != source_sha256:
                    raise ValueError(f"Infer observation source changed after accepted mapping: {target_path}")
                verified = (actual_sha256, len(data))
                verified_targets[target_path] = verified
            safe_line = max(1, line)
            safe_column = max(1, column)
            obs_location: SourceLocation | None = SourceLocation(
                unit.job.source_fingerprint, target_path, verified[0], 0, verified[1],
                safe_line, safe_line, safe_column, safe_column,
                {"tool": "infer", "path": target_path, "line": safe_line, "column": safe_column},
                "exact-path", 1.0,
            )
        else:
            assert build_source is not None
            scratch_rel = str(build_source["scratch_path"])
            target_path = f"@generated/{scratch_rel}"
            source_sha256 = str(build_source["sha256"])
            if target_path not in verified_targets:
                gen_file = case_root / Path(*PurePosixPath(scratch_rel).parts)
                if not gen_file.is_file() or gen_file.is_symlink() or _observed_file_digest(unit.job.run_root, gen_file) != source_sha256:
                    raise ValueError(f"Infer observation source changed after accepted mapping: {scratch_rel}")
                verified_targets[target_path] = (source_sha256, 0)
            obs_location = None
        bug_type = str(record.get("bug_type") or "INFER_OBSERVATION")[:256]
        qualifier = str(record.get("qualifier") or bug_type)[:16384]
        severity = str(record.get("severity") or "UNKNOWN")[:64]
        category = str(record.get("category") or "")[:256]
        procedure = str(record.get("procedure") or "")[:2048]
        trace = []
        for step in record.get("bug_trace", ())[:100] if isinstance(record.get("bug_trace"), list) else ():
            if isinstance(step, Mapping):
                trace.append({"line": step.get("line_number"), "column": step.get("column_number"),
                              "description": str(step.get("description", ""))[:4096]})
        raw_hash = str(record.get("hash") or "")[:256]
        raw_key = str(record.get("key") or "")[:2048]
        evidence_sha256 = hashlib.sha256(canonical_json({
            "bug_type": bug_type,
            "path": target_path,
            "line": line,
            "column": column,
            "procedure": procedure,
            "severity": severity,
            "category": category,
            "qualifier": qualifier,
            "trace": trace,
            "hash": raw_hash,
            "key": raw_key,
        })).hexdigest()
        native = str(raw_hash or raw_key or f"{bug_type}:{ordinal}")[:2048]
        identity = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION,
            catalog["mapping"]["case_snapshot"], {"project_id": catalog["mapping"]["project_id"],
            "tool": "infer", "bug_type": bug_type, "path": target_path, "line": line,
            "column": column, "native": native, "evidence_sha256": evidence_sha256})
        if identity.value in seen_identities:
            continue
        seen_identities.add(identity.value)
        builder.add_entity(EntityRecord(identity, native, bug_type, qualifier,
            {"tool": "infer", "tool_version": execution["tool_version"], "rule_id": bug_type,
             "severity": severity,
             "category": category,
             "procedure": procedure,
             "project_id": catalog["mapping"]["project_id"], "target_path": target_path,
             "source_sha256": source_sha256, "trace": trace, "shard_id": shard},
            obs_location))
        count += 1
    unique_gaps = list(dict.fromkeys(gaps))
    infer_failed = bool(execution.get("timed_out") or oom_killed or subprocess_signal is not None or not report_valid)
    coverage_status = ("unavailable" if (infer_failed and count == 0)
                       else ("partial" if unique_gaps else "complete"))
    builder.add_coverage("infer", coverage_status,
                         "; ".join(bounded_gap_messages(unique_gaps, 10)) or None)
    result = dict(_finish_index(unit, builder, path, fingerprint, shard,
                                "observations", "infer", unique_gaps))
    non_checkpointable = (
        infer_failed
        or execution.get("exit_code") not in (None, 0)
        or captured_count != expected_count
        or incomplete_progress
        or unresolved_observations > 0
        or bool(diagnostics["timed_out_procs"])
    )
    result.update(
        observation_count=count,
        filtered_third_party_observations=filtered_third_party,
        expected_source_files=expected_count,
        captured_source_files=captured_count,
        analyzed_source_files=analyzed_count,
        oom_killed=oom_killed,
        bounded_procedures=len(diagnostics["heap_bounded"]),
        timed_out_procedures=len(diagnostics["timed_out_procs"]),
        cfg_skipped_procedures=len(diagnostics["cfg_skipped"]),
        checkpointable=not non_checkpointable,
    )
    if report_recovered:
        result["report_recovered"] = True
    if subprocess_signal is not None:
        result["subprocess_signal"] = subprocess_signal
    return result


def _binary_index(unit: UnitContext, case_id: str, catalog: Mapping[str, Any], execution: Mapping[str, Any]) -> Mapping[str, Any]:
    records_path = _case_root(unit, case_id) / "analysis" / "binary" / "records.json"
    gaps = []
    records_invalid = False
    try:
        if records_path.is_symlink() or records_path.stat().st_size > BINARY_RECORDS_MAX_BYTES:
            raise ValueError("binary record set is unsafe or over bound")
        records = json.loads(records_path.read_text(encoding="utf-8"))
        if not isinstance(records, list) or any(not isinstance(item, Mapping) for item in records):
            raise ValueError("binary record set is not a list of objects")
    except (OSError, ValueError, UnicodeDecodeError):
        from appsec_review.runtime import execution_safety as safety
        safety.fail("binary analysis output is unavailable or malformed", action="cpp.binary")
        records, gaps = [], ["binary/symbol analysis produced no valid bounded record set"]
        records_invalid = True
    exit_code = execution.get("exit_code", 0)
    if exit_code not in (0, 2):
        gaps.append(f"binary inspection exited with status {exit_code}")
    expected = {item["path"]: item for item in catalog.get("outputs", ())}
    observed = set()
    filtered_records = [
        record for record in records
        if not (
            isinstance(record.get("path"), str)
            and record["path"] not in expected
            and bookkeeping_reason(record["path"]) is not None
        )
    ]
    if len(filtered_records) > 100_000:
        gaps.append("binary record set truncated at 100000 artifacts")
    builder, path, fingerprint, shard = _new_builder(unit, "compiled", case_id, "binary",
        [execution["execution"], catalog["artifact_catalog"]], gaps,
        {"tool": "binutils-2.42", "image": execution["image_id"]}, catalog["mapping"]["case_snapshot"])
    symbols = 0
    seen_entities: set[str] = set()
    for record_index, record in enumerate(filtered_records[:100_000]):
        if (not isinstance(record.get("path"), str) or not isinstance(record.get("sha256"), str)
                or not isinstance(record.get("symbols"), list) or
                any(not isinstance(line, str) for line in record["symbols"])):
            from appsec_review.runtime import execution_safety as safety
            safety.fail("binary record has an invalid artifact or symbol shape", action="cpp.binary")
            gaps.append(f"binary record {record_index} has an invalid artifact or symbol shape")
            continue
        if expected and (record["path"] not in expected or
                         record["sha256"] != expected[record["path"]]["sha256"]):
            gaps.append(f"binary record is not an accepted artifact: {record['path']}")
            continue
        observed.add(record["path"])
        tools = record.get("tools")
        record_failed = False
        if not isinstance(record.get("metadata"), str):
            gaps.append(f"{record['path']}: metadata unavailable")
            record_failed = True
        if not isinstance(tools, Mapping):
            gaps.append(f"{record['path']}: tool receipts unavailable")
            record_failed = True
        else:
            for tool in ("nm", "readelf"):
                receipt = tools.get(tool)
                if not isinstance(receipt, Mapping):
                    gaps.append(f"{record['path']}: {tool} outcome unavailable")
                    record_failed = True
                    continue
                if type(receipt.get("exit_code")) is not int or receipt["exit_code"] != 0 or receipt.get("timeout"):
                    gaps.append(f"{record['path']}: {tool} failed with exit {receipt.get('exit_code')}: "
                                f"{str(receipt.get('stderr', ''))[:512]}")
                    record_failed = True
                if receipt.get("output_truncated") or receipt.get("stderr_truncated"):
                    gaps.append(f"{record['path']}: {tool} output truncated")
        if record_failed:
            from appsec_review.runtime import execution_safety as safety
            safety.fail(f"binary tool receipt missing or failed for {record['path']}", action="cpp.binary")
            continue
        nm_receipt = tools["nm"]
        if (len(record["symbols"]) >= BINARY_SYMBOL_LIMIT or bool(record.get("symbols_truncated"))
                or bool(nm_receipt.get("output_truncated"))):
            gaps.append(f"{record['path']}: symbols truncated at {BINARY_SYMBOL_LIMIT}")
        kind = {"object": EntityKind.OBJECT_FILE, "library": EntityKind.LIBRARY,
                "executable": EntityKind.EXECUTABLE}.get(record.get("kind"), EntityKind.EVIDENCE_ARTIFACT)
        artifact = LogicalIdentity.derive(kind, catalog["mapping"]["case_snapshot"],
                                          {"project_id": catalog["mapping"]["project_id"],
                                           "path": record.get("path"),
                                           "sha256": record.get("sha256")})
        if artifact.value in seen_entities:
            continue
        seen_entities.add(artifact.value)
        builder.add_entity(EntityRecord(artifact, str(record.get("path")),
                                        PurePosixPath(str(record.get("path"))).name,
                                        str(record.get("metadata", ""))[:131072],
                                        {**record, "project_id": catalog["mapping"]["project_id"],
                                                   "artifact_id": artifact.value, "shard_id": shard}))
        for symbol_index, line in enumerate(record.get("symbols", ())[:BINARY_SYMBOL_LIMIT]):
            name = str(line).split(" ", 1)[0]
            symbol = LogicalIdentity.derive(EntityKind.SYMBOL, catalog["mapping"]["case_snapshot"],
                                             {"artifact_id": artifact.value, "native": line,
                                              "ordinal": symbol_index})
            if symbol.value in seen_entities:
                continue
            seen_entities.add(symbol.value)
            builder.add_entity(EntityRecord(symbol, str(line), name, str(line),
                                            {"mapping": "native-symbol-table", "exact": True,
                                             "project_id": catalog["mapping"]["project_id"],
                                             "artifact_id": artifact.value, "shard_id": shard}))
            builder.add_relation(RelationRecord(RelationKind.CONTAINS, artifact.value, symbol.value, True, 1.0))
            symbols += 1
    if set(expected) - observed:
        gaps.append("binary inspection omitted accepted artifacts: " + ", ".join(sorted(set(expected) - observed)[:20]))
    if exit_code == 2 and not gaps and not records_invalid and len(filtered_records) == len(records):
        gaps.append("binary inspection exited with status 2")
    builder.add_coverage("symbols-and-hardening", "partial" if gaps else "complete", "; ".join(gaps) or None)
    result = dict(_finish_index(unit, builder, path, fingerprint, shard, "compiled", "binary", gaps))
    result.update(entity_count=len(observed), symbol_count=symbols, checkpointable=not gaps)
    return result


def _validate_config(context, _result) -> None:
    expected_steps = ("plan", "prepare", "catalog", *BRANCHES, "acceptance")
    if tuple(context.config.steps) != expected_steps:
        raise ValueError("C++ compiled-analysis topology does not match central configuration")
    if tuple(context.config.step("plan").tasks) != ("accepted_cpp_plan",):
        raise ValueError("C++ plan task configuration is invalid")
    for step in ("prepare", "catalog", *BRANCHES):
        if tuple(context.config.step(step).tasks) != PROJECT_TASKS:
            raise ValueError(f"C/C++ project task configuration mismatch: {step}")
    if tuple(context.config.step("acceptance").tasks) != ("publish_handoff",):
        raise ValueError("C++ acceptance task configuration is invalid")


def _is_skipped_upstream_receipt(receipt: Mapping[str, Any]) -> bool:
    return (
        str(receipt.get("terminal_status") or "") in _SKIPPED_UPSTREAM_STATUSES
        or str(receipt.get("disposition") or "") in _SKIPPED_UPSTREAM_STATUSES
    )


def _skipped_native_units(accepted: Mapping[str, Any]) -> list[dict[str, Any]]:
    skipped: list[dict[str, Any]] = []
    for receipt in accepted.get("receipts", ()):
        if not isinstance(receipt, Mapping) or not _is_skipped_upstream_receipt(receipt):
            continue
        if receipt.get("family") != "native" and not isinstance(receipt.get("native_compile_database"), Mapping):
            continue
        reason_code = receipt.get("reason_code") or next(
            (
                item.get("reason_code")
                for item in receipt.get("processing_decisions", ())
                if isinstance(item, Mapping) and item.get("reason_code")
            ),
            None,
        )
        skipped.append({
            "build_unit_id": str(receipt.get("build_unit_id", "")),
            "root": str(receipt.get("root", "")),
            "build_system": receipt.get("build_system"),
            "terminal_status": str(receipt.get("terminal_status") or receipt.get("disposition") or "SKIPPED_NA"),
            "disposition": str(receipt.get("disposition") or receipt.get("terminal_status") or "SKIPPED_NA"),
            **({"reason_code": str(reason_code)} if reason_code else {}),
        })
    return skipped


def native_analysis_actions(accepted: Mapping[str, Any], target_root: Path) -> list[dict[str, Any]]:
    """Select every accepted build whose C/C++ compiles the native analysis lane replays.

    Native units qualify by family. Any other family qualifies when its single execution
    capture recorded compiles of the unit's ``native_components`` (node-gyp, phpize,
    setuptools, clang --target=wasm32); those compiles are the project's compile database.
    Intentionally skipped upstream receipts (``SKIPPED_NA`` secondary authority, policy-skipped)
    are excluded rather than treated as failed builds.
    """
    actions = []
    target = target_root.resolve(strict=True)
    for receipt in accepted["receipts"]:
        if _is_skipped_upstream_receipt(receipt):
            continue
        # Native units, and any family build whose native_components compiled C/C++ under
        # its single execution capture (node-gyp, phpize, setuptools, clang wasm32).
        component_database = receipt.get("native_compile_database")
        mixed = (isinstance(component_database, Mapping) and
                 int(component_database.get("entry_count", 0)) > 0 and
                 build_succeeded(receipt))
        if receipt.get("family") != "native" and not mixed:
            continue
        if (receipt.get("family") == "native" and receipt.get("workspace")
                and not uses_windows_container(receipt) and not isinstance(component_database, Mapping)):
            raise ValueError("accepted native build lacks a capture-backed compile database")
        root = PurePosixPath(str(receipt.get("root", "")))
        if root.is_absolute() or ".." in root.parts:
            raise ValueError("accepted native build root is invalid")
        source = (target / Path(*root.parts)).resolve(strict=True)
        if (source != target and target not in source.parents) or not source.is_dir():
            raise ValueError(f"accepted C/C++ project escapes the target: {root}")
        native_sources = [path for path in source.rglob("*") if path.is_file() and not path.is_symlink()
                          and path.suffix.lower() in {".c", ".cc", ".cpp", ".cxx", ".c++", ".m", ".mm"}]
        if not native_sources:
            continue
        actions.append({"root": root.as_posix(), "build_system": receipt.get("build_system"),
                        "build_unit_id": receipt["build_unit_id"], "receipt": dict(receipt),
                        "language_build_handoff_sha256": accepted["language_build_handoff_sha256"],
                        "project_key": str(receipt["build_unit_id"]),
                        "project_id": f"cpp:{root.as_posix()}",
                        "family": str(receipt.get("family", "native")),
                        "native_components": [dict(item) for item in receipt.get("native_components", ())],
                        "compile_database_origin": ("captured-native-components" if isinstance(
                            component_database, Mapping) else "unavailable"),
                        "source_count": len(native_sources)})
    root_counts: dict[str, int] = {}
    for item in actions:
        root_counts[str(item["root"])] = root_counts.get(str(item["root"]), 0) + 1
    for item in actions:
        if root_counts[str(item["root"])] > 1:
            item["project_id"] = f"cpp:{item['root']}:{item.get('build_system') or item['build_unit_id']}"
    return actions


def unbuilt_native_gap(receipt: Mapping[str, Any], root: str) -> str:
    """Name a planned C/C++ unit that has no build: the unit, the upstream failure, the failing job."""
    if uses_windows_container(receipt) and build_succeeded(receipt):
        return (f"{receipt.get('build_unit_id')} ({root}): Windows build products are available, "
                "but Linux compiled analysis cannot replay a Windows build")
    upstream = receipt.get("upstream_failure")
    if isinstance(upstream, Mapping):
        job_id, status = upstream.get("job_id"), upstream.get("terminal_status")
        reason = upstream.get("reason")
    else:
        job_id, status = "job_language_build", receipt.get("terminal_status")
        from appsec_review.jobs.job_project_build.enforcement import gap_text
        gaps = [gap_text(value) for value in receipt.get("gaps", ()) if value]
        reason = gaps[0] if gaps else "no reason recorded"
    return (f"{receipt.get('build_unit_id')} ({root}): C/C++ analysis unavailable because the native "
            f"build failed upstream in {job_id} ({status}): {reason}")


def _unbuilt_project(unit: UnitContext, action: Mapping[str, Any]) -> dict[str, Any]:
    """A planned C/C++ project with no build workspace, kept as a blocked project with its gap."""
    receipt = action["receipt"]
    relative = PurePosixPath(str(action["root"]))
    target_source = (unit.job.target_root or Path()).resolve() / Path(*relative.parts)
    files = []
    for path in _source_files(target_source):
        if ".git" in path.relative_to(target_source).parts:
            continue
        relative_file = path.relative_to(target_source).as_posix()
        files.append({"target_path": project_prefix(str(action["root"])) + relative_file,
                      "scratch_path": None, "sha256": _observed_file_digest(unit.job.run_root, path)})
    mapping = {"schema": "appsec-review/cpp-source-mapping/3", "project_key": str(action["project_key"]),
               "project_id": action["project_id"], "display_name": relative.name,
               "build_system": action.get("build_system"), "root": action["root"],
               "case_snapshot": hashlib.sha256(canonical_json(files)).hexdigest(), "files": files,
               "language_build_fingerprint": receipt.get("fingerprint"),
               "language_build_handoff_sha256": action["language_build_handoff_sha256"],
               "family": action.get("family", "native"),
               "native_components": list(action.get("native_components", ())),
               "compile_database_origin": action.get("compile_database_origin", "build-system")}
    gap = unbuilt_native_gap(receipt, str(action["root"]))
    unit.job.events.write("CPP_BUILD_PROJECT_UNBUILT", project_key=str(action["project_key"]),
                          project_id=action["project_id"], build_system=action.get("build_system"))
    return {"mapping": mapping, "artifact": None, "project_key": str(action["project_key"]),
            "profile": action.get("build_system"), "build_receipt": dict(receipt),
            "terminal_status": "BLOCKED", "gaps": [gap]}


def _implementation_files() -> tuple[Path, ...]:
    here = Path(__file__).parent
    return (Path(__file__), here / "seeded.py", here / "llvm_ir.py", here / "clang_cfg.py",
            here / "reader_process.py",
            here.parent / "cpp_index_scopes.py", *seeding.implementation_sources())


def build_job(*, executor_factory=None) -> Job:

    def _plan_inner(unit: UnitContext) -> Mapping[str, Any]:
        accepted = load_accepted_language_build(unit.job.run_root)
        if accepted.get("source_fingerprint") != unit.job.source_fingerprint:
            raise ValueError("C++ analysis target snapshot differs from accepted language build")
        target = (unit.job.target_root or Path()).resolve(strict=True)
        actions = native_analysis_actions(accepted, target)
        skipped_units = _skipped_native_units(accepted)
        keys = [str(item["project_key"]) for item in actions]
        if len(set(keys)) != len(keys):
            raise ValueError("accepted C/C++ project identities are not unique")
        actions.sort(key=lambda item: (str(item["root"]), str(item["build_system"])))
        counts = {profile: sum(item["build_system"] == profile for item in actions)
                  for profile in ("cmake", "make", "autotools", "meson", "msbuild")}
        if not actions:
            document = {"schema": SCHEMA, "lane": "cpp", "project_count": 0,
                        "topology": {"cmake": 0, "make": 0, "autotools": 0, "meson": 0, "msbuild": 0}, "actions": [],
                        **({"not_applicable_units": skipped_units} if skipped_units else {}),
                        "source_fingerprint": unit.job.source_fingerprint}
            artifact = _json_artifact(unit, _job_output_file(unit.job, CPP_PLAN_AND_SUMMARY, "accepted-cpp-plan.json"), document)
            return {"artifact": artifact, "plan": document, "terminal_status": "NOT_APPLICABLE",
                    "gaps": []}
        document = {"schema": SCHEMA, "lane": "cpp", "project_count": len(actions),
                    "topology": counts, "actions": actions,
                    **({"not_applicable_units": skipped_units} if skipped_units else {}),
                    "source_fingerprint": unit.job.source_fingerprint}
        artifact = _json_artifact(unit, _job_output_file(unit.job, CPP_PLAN_AND_SUMMARY, "accepted-cpp-plan.json"), document)
        return {"artifact": artifact, "plan": document, "terminal_status": "SUCCEEDED"}

    def plan(unit: UnitContext) -> Mapping[str, Any]:
        with _run_validation_scope(unit.job.run_root):
            return _plan_inner(unit)

    def _prepare_inner(unit: UnitContext) -> Mapping[str, Any]:
        actions = unit.output("plan.accepted_cpp_plan")["plan"]["actions"]
        projects = {}
        staged_sysroots: dict[tuple[str, str, str | None], tuple[Path, str]] = {}
        stage_live_sysroot = (
            executor_factory is None
            and ContainerExecutor is _DEFAULT_CONTAINER_EXECUTOR
            and (unit.job.repository_root / "containers" / "catalog.toml").is_file()
        )
        for action in actions:
            project_key = str(action["project_key"])
            receipt = action["receipt"]
            case_root = _case_root(unit, project_key)
            for stale in (*(case_root / name for name in ("source", "build", "sysroot", "analysis")),
                          _checkpoint_root(unit, project_key)):
                if stale.exists():
                    shutil.rmtree(stale)
            if (uses_windows_container(receipt)
                    or (receipt.get("terminal_status") != "SUCCEEDED" and not receipt.get("workspace"))):
                # The unit was planned but never built (upstream project build or language build
                # failed before a workspace existed): keep it as a named, blocked project.
                projects[project_key] = _unbuilt_project(unit, action)
                continue
            workspace = (unit.job.run_root / str(receipt.get("workspace", ""))).resolve()
            if unit.job.run_root.resolve() not in workspace.parents or not workspace.is_dir() or workspace.is_symlink():
                raise ValueError("accepted native build workspace is unavailable or outside the run")
            manifest_identity = receipt.get("workspace_manifest")
            if not isinstance(manifest_identity, Mapping):
                raise ValueError("accepted native build does not bind its workspace manifest")
            manifest_path = (unit.job.run_root / str(manifest_identity.get("path", ""))).resolve()
            if unit.job.run_root.resolve() not in manifest_path.parents or not manifest_path.is_file() or manifest_path.is_symlink():
                raise ValueError("accepted native build workspace manifest identity changed")
            _verified_file_digest(
                unit.job.run_root,
                manifest_path,
                str(manifest_identity.get("sha256")),
                error_message="accepted native build workspace manifest identity changed",
            )
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            expected_files = manifest.get("files") if manifest.get("schema") == "appsec-review/build-workspace-manifest/1" else None
            if not isinstance(expected_files, Mapping):
                raise ValueError("accepted native build workspace manifest is invalid")
            actual_paths = {path.relative_to(workspace).as_posix() for path in workspace.rglob("*")
                            if path.is_file() and not path.is_symlink()}
            if actual_paths != set(expected_files):
                raise ValueError("accepted native build workspace file set changed")
            for relative_file, digest in expected_files.items():
                logical = PurePosixPath(str(relative_file))
                path = (workspace / Path(*logical.parts)).resolve()
                if (workspace != path and workspace not in path.parents) or not path.is_file() or path.is_symlink():
                    raise ValueError("accepted native build workspace manifest contains an invalid path")
                _verified_file_digest(
                    unit.job.run_root,
                    path,
                    str(digest),
                    error_message="accepted native build workspace content changed",
                )
            for identity in receipt.get("artifacts", ()):
                path = (unit.job.run_root / str(identity.get("path", ""))).resolve()
                if unit.job.run_root.resolve() not in path.parents or not path.is_file() or path.is_symlink():
                    raise ValueError("accepted native build artifact identity changed")
                _verified_file_digest(
                    unit.job.run_root,
                    path,
                    str(identity.get("sha256")),
                    error_message="accepted native build artifact identity changed",
                )
            relative = PurePosixPath(str(action["root"]))
            target_source = (unit.job.target_root or Path()).resolve() / Path(*relative.parts)
            source = case_root / "source"
            shutil.copytree(target_source, source, symlinks=True,
                            ignore=shutil.ignore_patterns(".git", ".hg", ".svn"))
            build_relative = PurePosixPath(str(receipt["recipe"]["build_dir"]))
            built = workspace / Path(*build_relative.parts)
            build = case_root / "build"
            if built.is_dir() and not built.is_symlink():
                shutil.copytree(built, build)
            else:
                build.mkdir(parents=True)
            for staged_path in (build, *build.rglob("*")):
                if staged_path.is_symlink():
                    continue
                try:
                    if staged_path.is_dir():
                        staged_path.chmod(0o755)
                    elif staged_path.is_file():
                        mode = staged_path.stat().st_mode
                        staged_path.chmod(0o755 if (mode & 0o100) else 0o644)
                except OSError:
                    pass
            if action.get("compile_database_origin") == "captured-native-components":
                identity = receipt["native_compile_database"]
                database = (unit.job.run_root / str(identity.get("path", ""))).resolve()
                if unit.job.run_root.resolve() not in database.parents or not database.is_file() or database.is_symlink():
                    raise ValueError("accepted native component compile database identity changed")
                _verified_file_digest(
                    unit.job.run_root,
                    database,
                    str(identity.get("sha256")),
                    error_message="accepted native component compile database identity changed",
                )
                rows = native_component_compile_commands(json.loads(database.read_text(encoding="utf-8")))
                # The family build's captured compiles are this project's compile database.
                (build / "compile_commands.json").write_text(json.dumps(rows), encoding="utf-8")
            files = []
            for path in _source_files(source):
                relative_file = path.relative_to(source).as_posix()
                original = target_source / Path(*PurePosixPath(relative_file).parts)
                if not original.is_file() or original.is_symlink():
                    raise ValueError("accepted native source mapping changed")
                original_digest = _observed_file_digest(unit.job.run_root, original)
                staged_digest = _observed_file_digest(unit.job.run_root, path)
                if staged_digest != original_digest:
                    raise ValueError("accepted native source mapping changed")
                files.append({"target_path": project_prefix(str(action["root"])) + relative_file,
                              "scratch_path": f"source/{relative_file}", "sha256": staged_digest})
            build_files = [{"scratch_path": path.relative_to(case_root).as_posix(),
                            "sha256": _observed_file_digest(unit.job.run_root, path)}
                           for path in _source_files(build)]
            context = {"source_dir": str(action["root"]), "build_dir": build_relative.as_posix()}
            mapping = {"schema": "appsec-review/cpp-source-mapping/4", "project_key": project_key,
                       "project_id": action["project_id"], "display_name": relative.name,
                       "build_system": action.get("build_system"), "root": action["root"],
                       "case_snapshot": hashlib.sha256(canonical_json({
                           "files": files, "build_files": build_files, **context})).hexdigest(),
                       "files": files, "build_files": build_files, **context,
                       "language_build_fingerprint": receipt.get("fingerprint"),
                       "language_build_handoff_sha256": action["language_build_handoff_sha256"],
                       "family": action.get("family", "native"),
                       "native_components": list(action.get("native_components", ())),
                       "compile_database_origin": action.get("compile_database_origin", "build-system")}
            sysroot_sha256 = None
            if stage_live_sysroot:
                img_info = _receipt_build_image(receipt)
                sysroot_key = (
                    (
                        str(img_info.get("family") or "native"),
                        str(img_info["image_id"]),
                        derived_base_image_id(img_info),
                    )
                    if isinstance(img_info, Mapping) and img_info.get("image_id")
                    else None
                )
                if sysroot_key is not None and sysroot_key in staged_sysroots:
                    src_sysroot, cached_sysroot_sha = staged_sysroots[sysroot_key]
                    if src_sysroot.is_dir() and not src_sysroot.is_symlink():
                        _link_or_copy_tree(src_sysroot, case_root / "sysroot")
                        sysroot_sha256 = cached_sysroot_sha
                if sysroot_sha256 is None:
                    sysroot_sha256 = stage_build_sysroot(
                        case_root,
                        receipt,
                        repository_root=unit.job.repository_root,
                        metadata_root=getattr(unit.job, "metadata_root", None),
                        run_root=unit.job.run_root,
                        language_build_handoff_sha256=action.get("language_build_handoff_sha256"),
                    )
                    if sysroot_sha256 is not None and sysroot_key is not None:
                        staged_sysroots[sysroot_key] = (case_root / "sysroot", sysroot_sha256)
            artifact = _json_artifact(unit, _case_root(unit, project_key) / "source-mapping.json", mapping,
                                      immutable=True)
            projects[project_key] = {"mapping": mapping, "artifact": artifact,
                                     "project_key": project_key, "profile": action["build_system"],
                                     **({"sysroot_sha256": sysroot_sha256} if sysroot_sha256 else {}),
                                     "build_receipt": receipt, "terminal_status": receipt.get("terminal_status"),
                                     "gaps": list(receipt.get("gaps", ()))}
            unit.job.events.write("CPP_BUILD_PROJECT_PREPARED", project_key=project_key,
                                  project_id=mapping["project_id"], source_count=len(mapping["files"]),
                                  build_system=action["build_system"])
        gaps = [gap for project in projects.values() if project.get("terminal_status") != "SUCCEEDED"
                for gap in project.get("gaps", ())]
        return {"projects": projects, "project_count": len(projects), "gaps": gaps,
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED" if projects else "NOT_APPLICABLE"}

    def prepare(unit: UnitContext) -> Mapping[str, Any]:
        with _run_validation_scope(unit.job.run_root):
            return _prepare_inner(unit)

    def _catalog_inner(unit: UnitContext) -> Mapping[str, Any]:
        projects = {}
        prepared = unit.output("prepare.projects")["projects"]
        for case_id, compiled in prepared.items():
            gap = _terminal_gap(compiled)
            mapping = prepared[case_id]["mapping"]
            if gap:
                projects[case_id] = {"project_key": case_id, "mapping": mapping, "gaps": [gap],
                                     "terminal_status": "BLOCKED_BY_COMPILE"}
                continue
            candidate_links, link_gaps = _accepted_links(unit, compiled["build_receipt"])
            candidate_links = [
                row for row in candidate_links
                if bookkeeping_reason(str(row.get("output_path", ""))) is None
                and all(bookkeeping_reason(str(src)) is None for src in row.get("input_paths", ()))
            ]
            root = _case_root(unit, case_id)
            identity = _checkpoint_identity(unit, case_id, "catalog",
                                            {"language_build": compiled["build_receipt"]["fingerprint"],
                                             "mapping": prepared[case_id]["artifact"]["sha256"],
                                             "sysroot": compiled.get("sysroot_sha256") or _sysroot_digest(root),
                                             "accepted_compile": compiled["build_receipt"].get("native_compile_database"),
                                             "accepted_links": compiled["build_receipt"].get("link_database"),
                                             "normalizer": "native-compile-link-normalizer/10"})
            reused = _load_checkpoint(unit, case_id, "catalog", identity)
            if reused is not None:
                _restore_replay_commands(unit, case_id, reused)
                projects[case_id] = reused
                continue
            try:
                dropped_options: Counter[str] = Counter()
                left_out_options: Counter[str] = Counter()
                commands, skipped_generated = _normalize_compile_db(
                    root, mapping, dropped_options=dropped_options, left_out_options=left_out_options)
                # tool-native-cpp reads this as the application uid for the AST and IR replays.
                normalized = root / "normalized-compile-commands.json"
                tool_input_json(normalized, commands)
                compile_artifact = _json_artifact(unit, root / "compile-commands.json", commands, immutable=True)
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                from appsec_review.runtime import execution_safety as safety
                safety.fail(f"produced compile database is invalid: {type(exc).__name__}", action="cpp.catalog")
                projects[case_id] = {"project_key": case_id, "mapping": mapping,
                    "gaps": [f"{case_id} compile database invalid: {type(exc).__name__}: {exc}"],
                    "terminal_status": "INVALID_COMPILE_DATABASE"}
                continue
            if skipped_generated:
                unit.job.events.write(
                    "CPP_GENERATED_COMPILE_UNITS_SKIPPED",
                    project_key=case_id,
                    skipped_count=len(skipped_generated),
                    retained_count=len(commands),
                )
            dropped_record = _dropped_options_record(dropped_options) if dropped_options else None
            if dropped_record:
                unit.job.events.write("CPP_COMPILER_OPTIONS_DROPPED", project_key=case_id,
                                      distinct_options=dropped_record["distinct_options"])
            outputs = []
            for path in sorted((root / "build").rglob("*")):
                if not path.is_file() or path.is_symlink() or path.name == "compile_commands.json":
                    continue
                if bookkeeping_reason(path.relative_to(root).as_posix()) is not None:
                    continue
                if path.suffix == ".o":
                    kind: str | None = "object"
                elif path.suffix in {".a", ".so"}:
                    kind = "library"
                else:
                    with path.open("rb") as handle:
                        magic = handle.read(4)
                    kind = "executable" if magic == b"\x7fELF" else None
                if kind:
                    outputs.append({"path": path.relative_to(root).as_posix(), "kind": kind,
                                    "sha256": _observed_file_digest(unit.job.run_root, path),
                                    "size_bytes": path.stat().st_size})
            link_commands = normalize_link_commands(candidate_links, outputs)
            if len(link_commands) != len(candidate_links):
                link_gaps.append("accepted link relationships could not all resolve to retained build artifacts")
            expected_edges = {(row["output_path"], source) for row in candidate_links for source in row["input_paths"]}
            retained_edges = {(row["output_path"], source) for row in link_commands for source in row["input_paths"]}
            missing_edges = sorted(expected_edges - retained_edges)
            if missing_edges:
                link_gaps.append(f"{len(missing_edges)} accepted link relationship(s) unavailable: " +
                                 "; ".join(f"{source} -> {output}" for output, source in missing_edges[:20]))
            output_artifact = _json_artifact(unit, root / "artifact-catalog.json", outputs, immutable=True)
            link_artifact = _json_artifact(unit, root / "normalized-link-commands.json", link_commands, immutable=True)
            result = {"project_key": case_id, "mapping": mapping, "compile_commands": commands,
                      **({"skipped_generated_sources": skipped_generated} if skipped_generated else {}),
                      **({"dropped_compiler_options": dropped_record} if dropped_record else {}),
                      **({"left_out_compiler_options": _dropped_options_record(left_out_options)}
                         if left_out_options else {}),
                      "build_compilers": dict(sorted(Counter(row["build_compiler"] for row in commands).items())),
                      "compile_database": compile_artifact, "artifact_catalog": output_artifact,
                      "link_database": link_artifact, "link_commands": link_commands,
                      "outputs": outputs, "image_id": compiled["build_receipt"]["image"]["image_id"],
                      "build_receipt": compiled["build_receipt"],
                      "gaps": [*link_gaps, *lost_context_gaps(commands)],
                      "checkpointable": not link_gaps,
                      "terminal_status": "SUCCEEDED",
                      "counts": {"compile_units": len(commands),
                                 **({"skipped_generated_units": len(skipped_generated)} if skipped_generated else {}),
                                 "objects": sum(x["kind"] == "object" for x in outputs),
                                 "libraries": sum(x["kind"] == "library" for x in outputs),
                                 "executables": sum(x["kind"] == "executable" for x in outputs)}}
            _save_checkpoint(unit, case_id, "catalog", identity, result)
            projects[case_id] = result
        gaps = [gap for result in projects.values() for gap in result.get("gaps", ())]
        return {"projects": projects, "project_count": len(projects), "gaps": gaps,
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else ("SUCCEEDED" if projects else "NOT_APPLICABLE")}

    def catalog(unit: UnitContext) -> Mapping[str, Any]:
        with _run_validation_scope(unit.job.run_root):
            return _catalog_inner(unit)

    def branch(name: str):
        def _branch_inner(unit: UnitContext) -> Mapping[str, Any]:
            projects = {}
            all_projects = unit.output("catalog.projects")["projects"]
            seeded_settings = seeded.settings_of(unit) if name in {"ir", "ast"} else None
            seed_plan = None
            if seeded_settings is not None and seeded_settings.seeded:
                buildable = {case_id: value for case_id, value in all_projects.items() if not _terminal_gap(value)}
                seed_plan = seeded.plan_for(unit, buildable, seeded_settings) if buildable else None
            ir_projects = unit.output("ir.projects")["projects"] if name == "ast" and seed_plan is not None else {}
            for case_id, cataloged in all_projects.items():
                gap = _terminal_gap(cataloged)
                if gap:
                    builder, path, fingerprint, shard = _new_builder(unit,
                        "analysis",
                        case_id, name, [], [gap], {"tool": name, "status": "blocked-by-build"},
                        cataloged["mapping"]["case_snapshot"])
                    builder.add_coverage(name, "unavailable", gap)
                    projects[case_id] = _finish_index(unit, builder, path, fingerprint, shard,
                                                      builder.name, name, [gap])
                    continue
                if name in {"ast", "ir"}:
                    _restore_replay_commands(unit, case_id, cataloged)
                identity_values = {
                    "compile_database": cataloged["compile_database"]["sha256"],
                    "branch_identity": BRANCH_IDENTITY[name],
                    "mapping": cataloged["mapping"],
                }
                if seeded_settings is not None:
                    identity_values["settings"] = asdict(seeded_settings)
                if name == "ast":
                    identity_values["node_limit"] = AST_NODE_LIMIT
                if name != "infer":
                    identity_values.update({
                        "artifact_catalog": cataloged["artifact_catalog"]["sha256"],
                        "link_database": cataloged["link_database"]["sha256"],
                    })
                if seed_plan is not None:
                    identity_values.update(seeded.identity_values(
                        seeded_settings, seed_plan.for_scope(case_id),
                        **({"ir": ir_projects.get(case_id, {}).get("handoff_sha256")} if name == "ast" else {})))
                identity = _checkpoint_identity(
                    unit, case_id, f"branch-{name}", identity_values,
                    tool_id="tool-infer" if name == "infer" else "tool-native-cpp")
                reused = _load_checkpoint(unit, case_id, f"branch-{name}", identity)
                if reused is not None:
                    projects[case_id] = reused
                    continue
                if seed_plan is not None:
                    result = (seeded.ir_result(unit, case_id, cataloged, seeded_settings, seed_plan, executor_factory)
                              if name == "ir" else
                              seeded.ast_result(unit, case_id, cataloged, seeded_settings, seed_plan,
                                                ir_projects.get(case_id), executor_factory))
                elif name == "compiled":
                    result = _build_entities(unit, case_id, cataloged)
                elif name == "infer":
                    execution = _run_infer_with_dedup(unit, case_id, cataloged, executor_factory)
                    from appsec_review.runtime import execution_safety as safety
                    safety.failed_result(execution["timed_out"] or execution["oom_killed"]
                                         or execution.get("subprocess_signal") is not None
                                         or execution["exit_code"] != 0,
                                         f"{case_id} infer execution failed", action="cpp.infer")
                    result = _infer_index(unit, case_id, cataloged, execution)
                else:
                    if name in {"ast", "ir"}:
                        seeded.clear_replay(unit, case_id, name)   # a stale seeded subset must never be replayed
                        _, execution = _run_replay_with_dedup(
                            unit, case_id, cataloged, cataloged["compile_commands"], name, executor_factory,
                            write_subset_file=False,
                        )
                    else:
                        execution = _run_binary_with_dedup(unit, case_id, cataloged, executor_factory)
                    from appsec_review.runtime import execution_safety as safety
                    safety.failed_result(execution["timed_out"] or execution["oom_killed"]
                                         or execution["exit_code"] != 0,
                                         f"{case_id} {name} execution failed", action=f"cpp.{name}")
                    tool_gap = (None if execution["exit_code"] == 0 else
                                f"{case_id} {name} failed with exit {execution['exit_code']}")
                    partial_timeout = False
                    if execution["timed_out"] or execution["oom_killed"]:
                        tool_gap = f"{case_id} {name} {'timed out' if execution['timed_out'] else 'ran out of memory'}"
                    elif name == "binary" and execution["exit_code"] == 2:
                        tool_gap = None  # The bounded per-artifact receipts describe partial inspection.
                    failures: dict[int, str] | None = None
                    if name in {"ast", "ir"}:
                        if not execution["timed_out"] and not execution["oom_killed"]:
                            failures = replay_failures(_case_root(unit, case_id), name,
                                                       cataloged["compile_commands"])
                            # The driver exits 2 when some units failed: index the others and name
                            # each failed unit, instead of discarding the whole branch.
                            if execution["exit_code"] == 2 and failures:
                                tool_gap = None
                            elif tool_gap and failures:
                                tool_gap += "; " + "; ".join(list(failures.values())[:5])
                            if failures is None:
                                tool_gap = f"{case_id} {name} replay receipt unusable"
                        else:
                            reason_word = "timed out" if execution["timed_out"] else "ran out of memory"
                            salvaged = replay_failures(_case_root(unit, case_id), name,
                                                       cataloged["compile_commands"], allow_partial=True,
                                                       interruption_reason=reason_word)
                            if salvaged is not None and len(salvaged) < len(cataloged["compile_commands"]):
                                failures = salvaged
                                partial_timeout = True
                                tool_gap = None
                    if tool_gap:
                        builder, path, fingerprint, shard = _new_builder(
                            unit, "compiled" if name == "binary" else "analysis", case_id, name,
                            [execution["execution"]], [tool_gap],
                            {"tool": name, "image": execution["image_id"]},
                            cataloged["mapping"]["case_snapshot"])
                        builder.add_coverage(name, "unavailable", tool_gap)
                        result = _finish_index(unit, builder, path, fingerprint, shard,
                                               builder.name, name, [tool_gap])
                    elif name == "ast":
                        result = dict(_ast_index(unit, case_id, cataloged, execution, failures))
                        if partial_timeout:
                            result["checkpointable"] = False
                    elif name == "ir":
                        from .llvm_ir import MAX_BLOCKS
                        flow_settings = replace(seeded_settings, block_limit=seeded_settings.block_limit or MAX_BLOCKS)
                        cfg_gaps = []
                        cfgs, _, _ = seeded._source_cfgs(unit, case_id, _case_root(unit, case_id),
                            cataloged["compile_commands"], flow_settings, executor_factory, cfg_gaps)
                        result = dict(_ir_index(unit, case_id, cataloged, execution, failures, cfgs=cfgs,
                                                cfg_gaps=cfg_gaps, block_limit=flow_settings.block_limit))
                        if partial_timeout:
                            result["checkpointable"] = False
                    else:
                        result = _binary_index(unit, case_id, cataloged, execution)
                _save_checkpoint(unit, case_id, f"branch-{name}", identity, result)
                projects[case_id] = result
            gaps = [gap for result in projects.values() for gap in result.get("gaps", ())]
            return {"projects": projects, "project_count": len(projects), "branch": name, "gaps": gaps,
                    "terminal_status": "COMPLETED_WITH_GAPS" if gaps else ("SUCCEEDED" if projects else "NOT_APPLICABLE")}

        def handler(unit: UnitContext) -> Mapping[str, Any]:
            dedup_cm = (
                compilation_dedup_scope(unit.job.run_root)
                if Path(unit.job.run_root).is_dir()
                else nullcontext()
            )
            with _run_validation_scope(unit.job.run_root), dedup_cm:
                return _branch_inner(unit)

        return handler

    def _publish_inner(unit: UnitContext) -> Mapping[str, Any]:
        manifest_path, manifest_sha = resolve_context_manifest(unit.job)
        upstream, _ = load_verified_manifest(unit.job.run_root, manifest_path, manifest_sha)
        prior_identities = [IndexIdentity(**{**value, "gaps": tuple(value.get("gaps", ()))})
                            for value in upstream["indexes"]
                            if value.get("producer", {}).get("job") != "job_cpp_compiled_analysis"]
        current_identities: list[IndexIdentity] = []
        gaps, dispositions = [], {}
        handoff_dispositions = []
        for name in BRANCHES:
            for case_id, output in unit.output(f"{name}.projects")["projects"].items():
                identity = output.get("index_identity")
                if isinstance(identity, Mapping):
                    current_identities.append(IndexIdentity(**{**identity, "gaps": tuple(identity.get("gaps", ())) }))
                gaps.extend(str(item) for item in output.get("gaps", ()))
                status = output.get("terminal_status", "UNKNOWN")
                dispositions[f"{case_id}:{name}"] = status
                disposition = {"project_key": case_id, "branch": name, "terminal_status": status}
                if status not in {"SUCCEEDED", "NOT_APPLICABLE"} and output.get("checkpointable") is not True:
                    disposition["disposition"] = "GAP"
                handoff_dispositions.append(disposition)
        current_keys = {(item.name, item.shard_id) for item in current_identities}
        identities = [item for item in prior_identities if (item.name, item.shard_id) not in current_keys]
        identities.extend(current_identities)
        destination = _job_output_file(unit.job, CPP_PLAN_AND_SUMMARY, "index-manifest.json")
        write_manifest(destination, run_id=_job_run_id(unit.job), target_snapshot=unit.job.source_fingerprint,
                       target_root=getattr(unit.job, "target_root", None) or Path(), indexes=identities,
                       upstream_manifests=({"path": manifest_path.relative_to(unit.job.run_root).as_posix(),
                                            "sha256": manifest_sha},))
        dest_sha = _observed_file_digest(unit.job.run_root, destination)
        load_verified_manifest(unit.job.run_root, destination, dest_sha)
        unique_gaps = list(dict.fromkeys(gaps))
        for gap in unique_gaps:
            _job_record_gap(unit.job, {"code": "cpp_compiled_gap", "message": str(gap)}, unit_id=unit.unit_id)
        project_count = unit.output("plan.accepted_cpp_plan")["plan"]["project_count"]
        completion_status = (
            "NOT_APPLICABLE" if project_count == 0
            else "COMPLETED_WITH_GAPS" if unique_gaps
            else "SUCCEEDED"
        )
        summary = {"schema": SCHEMA, "project_count": project_count, "branch_count": len(BRANCHES),
                   "physical_shard_count": len(identities), "gaps": unique_gaps,
                   "dispositions": dispositions, "branch_dispositions": handoff_dispositions,
                   "completion_status": completion_status}
        for name in ("dropped_compiler_options", "left_out_compiler_options", "build_compilers"):
            recorded = {case_id: project[name] for case_id, project in unit.output("catalog.projects")["projects"].items()
                        if project.get(name)}
            if recorded:
                summary[name] = recorded
        summary_artifact = _json_artifact(
            unit,
            _job_output_file(unit.job, CPP_PLAN_AND_SUMMARY, "cpp-compiled-summary.json"),
            summary,
        )
        unit.job.events.write("CPP_COMPILED_ANALYSIS_COMPLETED", project_count=project_count,
                              shard_count=len(identities), gap_count=len(unique_gaps))
        # Publication itself succeeded; job-level outcomes.json already aggregates gaps and
        # partial dispositions declared by upstream catalog/branch units without re-declaring them here.
        return {"schema": SCHEMA, "artifact": summary_artifact,
                "index_manifest": _artifact(unit.job.run_root, destination),
                "item_count": len(identities), "gaps": [],
                "branch_dispositions": handoff_dispositions,
                "terminal_status": "NOT_APPLICABLE" if project_count == 0 else "SUCCEEDED"}

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        with _run_validation_scope(unit.job.run_root):
            return _publish_inner(unit)

    units: list[Unit] = [Unit("plan.accepted_cpp_plan", plan)]
    units.append(Unit("prepare.projects", prepare, ("plan.accepted_cpp_plan",)))
    units.append(Unit("catalog.projects", catalog, ("prepare.projects",)))
    # The seeded AST replays the translation units that define the seeded IR neighborhood, so it
    # runs after the IR; the central step order (BRANCHES) is unchanged.
    for name in ("compiled", "ir", "ast", "infer", "binary"):
        dependencies_of = ("catalog.projects", "ir.projects") if name == "ast" else ("catalog.projects",)
        units.append(Unit(f"{name}.projects", branch(name), dependencies_of))
    dependencies = tuple(f"{name}.projects" for name in BRANCHES)
    units.append(Unit("acceptance.publish_handoff", publish, dependencies))
    values = tuple(units)
    implementation = None
    return Job(
        "job_cpp_compiled_analysis",
        "cpp_compiled_analysis",
        UnitExecutor(values).execute,
        input_validators=(_validate_config,),
        schema_identity=SCHEMA,
        implementation_identity=implementation,
        validation_identity=implementation,
        external_input_identity=native_driver_identity,
        units=values,
        produces=PRODUCES,
        strict_gaps=False,
        consumes=CONSUMES,
        target_access=TargetAccess.CHECKOUT,
        schedule_after=("job_language_build", "job_evidence_collection"),
        stop_on_fault=True,
    )
