from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import nullcontext
import ctypes
from dataclasses import asdict, dataclass
import errno
import gc
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import threading
from typing import Any

from appsec_review.config.first_party import job_dispositions
from appsec_review.container_runtime import ContainerExecutor, ExecutionRequest, load_catalog
from appsec_review.container_runtime.measurement import TreeSitterInvocation, record_reuse
from appsec_review.jobs.artifacts import (
    TREE_SITTER_AST,
    TREE_SITTER_SCOPE_RESULTS,
    TREE_SITTER_TOOL_IO,
)
from appsec_review.jobs.delivery_scope import source_in_scope
from appsec_review.retrieval.model import canonical_json
from appsec_review.retrieval.source_resolution import backing_reference, read_source_bytes, source_native
from appsec_review.runtime import UnitContext
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage.shared import safe_path
from appsec_review.storage.validation import (
    current_validation,
    observed_digest,
    remember_digest,
    validation_scope,
    verified_digest,
)

from .cfg import active_cfg_limits, cfg_builder_identity
from .model import GrammarLock, Scope, is_vendor_source_path, scope_fingerprint, split_scope
from .normalize import (
    NORMALIZER_SCHEMA,
    attest_reused_shard,
    neutralize_cpp_extern_c_guards,
    normalize_scope,
)
from .normalize_process import normalize_in_process, restore_source_digests


ExecutorFactory = Callable[[UnitContext], ContainerExecutor]
SCHEMA = "appsec-review/tree-sitter-ast/1"
MAX_CONCURRENT_NORMALIZATIONS = 4
_NORMALIZATION_SEMAPHORE = threading.BoundedSemaphore(MAX_CONCURRENT_NORMALIZATIONS)
# A parsed output takes several times its size in memory, so this process holds one large one at a time.
_OUTPUT_LOAD_LOCK = threading.Lock()
# Below this size, starting a process costs more than normalizing the scope here.
_SEPARATE_PROCESS_MIN_OUTPUT_BYTES = 4 * 1024 * 1024
# The parser container's memory in containers/tools/tree-sitter/tool.toml.
_PARSER_MEMORY_MB = 1024
# The parser holds a whole file; about 1.5 KiB per syntax node was measured, and deep nesting takes more.
_PARSER_BYTES_PER_NODE = 2048
# Normalizing takes some fifteen times the output's size. An output this large needs a parser with more memory
# than the default, and only one of them is normalized at a time.
_LARGE_OUTPUT_BYTES = 160 * 1024 * 1024
_LARGE_NORMALIZATION_LOCK = threading.Lock()
_DEFAULT_FILE_SHA256 = file_sha256
_HEX64_CHARS = frozenset("0123456789abcdef")


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and set(value) <= _HEX64_CHARS


def _run_validation_scope(root: Path):
    resolved = Path(root)
    return validation_scope(resolved) if resolved.is_dir() else nullcontext()


def _evict_validation_path(validation: Any, path: Path, alias: tuple[int, int, int, int, int]) -> None:
    validation.aliases.pop(alias, None)
    real_path = Path(os.path.realpath(path))
    for hkey in [k for k in validation.hashes if k[0] == real_path]:
        validation.hashes.pop(hkey, None)
    for rkey in [
        k for k in validation.records
        if isinstance(k, tuple) and k and k[0] in {"shard", "manifest"}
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
            mode_key = ("tree-sitter-mode", f"{st.st_dev}:{st.st_ino}", str(st.st_size))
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
    validation = current_validation(run_root)
    if validation is None:
        return fn(path)
    st = path.stat()
    alias = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    mode_key = ("tree-sitter-mode", f"{st.st_dev}:{st.st_ino}", str(st.st_size))
    mode_val = stat.S_IMODE(st.st_mode)
    with validation.lock:
        prev_mode = validation.records.get(mode_key)
        if prev_mode is not None and prev_mode != mode_val:
            _evict_validation_path(validation, path, alias)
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
        validation.records[mode_key] = mode_val
        return digest


def _verified_file_digest(
    run_root: Path,
    path: Path,
    expected: str,
    *,
    sha_fn: Callable[[Path], str] | None = None,
) -> str:
    if not _is_hex64(expected):
        raise ValueError("target evidence integrity mismatch")
    fn = sha_fn or file_sha256
    validation = current_validation(run_root)
    if validation is None:
        actual = fn(path)
        if actual != expected:
            raise ValueError("target evidence integrity mismatch")
        return actual
    if path.is_symlink() or not path.is_file():
        raise ValueError("target evidence integrity mismatch")
    st = path.stat()
    alias = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    mode_key = ("tree-sitter-mode", f"{st.st_dev}:{st.st_ino}", str(st.st_size))
    mode_val = stat.S_IMODE(st.st_mode)
    with validation.lock:
        prev_mode = validation.records.get(mode_key)
        if prev_mode is not None and prev_mode != mode_val:
            _evict_validation_path(validation, path, alias)
        if fn is _DEFAULT_FILE_SHA256:
            digest = verified_digest(run_root, path, expected)
        else:
            digest = _observed_file_digest(run_root, path, sha_fn=fn)
            if digest != expected:
                raise ValueError("target evidence integrity mismatch")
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
    try:
        remember_digest(run_root, path, digest)
    except (OSError, ValueError):
        return
    mode_key = ("tree-sitter-mode", f"{st.st_dev}:{st.st_ino}", str(st.st_size))
    with validation.lock:
        validation.records[mode_key] = stat.S_IMODE(st.st_mode)


def _remember_scope_result_digests(run_root: Path, result: Mapping[str, Any]) -> None:
    if current_validation(run_root) is None:
        return
    index_identity = result.get("index_identity")
    if isinstance(index_identity, Mapping):
        rel = index_identity.get("relative_path")
        sha = index_identity.get("sha256")
        if isinstance(rel, str) and isinstance(sha, str):
            try:
                _remember_file_digest(run_root, safe_path(run_root, rel), sha)
            except ValueError:
                pass
    artifact = result.get("artifact")
    if isinstance(artifact, Mapping):
        rel = artifact.get("path")
        sha = artifact.get("sha256")
        size = artifact.get("size_bytes")
        if isinstance(rel, str) and isinstance(sha, str):
            try:
                _remember_file_digest(
                    run_root,
                    safe_path(run_root, rel),
                    sha,
                    expected_size=size if type(size) is int else None,
                )
            except ValueError:
                pass
    cfg_refs = result.get("cfg_artifacts")
    if isinstance(cfg_refs, Mapping):
        for key in ("manifest", "nodes", "edges"):
            ref = cfg_refs.get(key)
            if isinstance(ref, Mapping):
                rel = ref.get("path")
                sha = ref.get("sha256")
                size = ref.get("size_bytes")
                if isinstance(rel, str) and isinstance(sha, str):
                    try:
                        _remember_file_digest(
                            run_root,
                            safe_path(run_root, rel),
                            sha,
                            expected_size=size if type(size) is int else None,
                        )
                    except ValueError:
                        pass


def _reusable_shard_scoped(
    run_root: Path,
    metadata_path: Path,
    artifact_path: Path,
    index_path: Path,
    fingerprint: str,
) -> Mapping[str, Any] | None:
    if not (metadata_path.is_file() and artifact_path.is_file() and index_path.is_file()):
        return None
    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(metadata, Mapping) or metadata.get("fingerprint") != fingerprint:
        return None
    art_sha = metadata.get("artifact", {}).get("sha256") if isinstance(metadata.get("artifact"), Mapping) else None
    idx_sha = (
        metadata.get("index_identity", {}).get("sha256")
        if isinstance(metadata.get("index_identity"), Mapping)
        else None
    )
    if not (_is_hex64(art_sha) and _is_hex64(idx_sha)):
        return None
    try:
        if _verified_file_digest(run_root, artifact_path, str(art_sha)) != art_sha:
            return None
        if _verified_file_digest(run_root, index_path, str(idx_sha)) != idx_sha:
            return None
    except (OSError, ValueError):
        return None
    cfg_refs = metadata.get("cfg_artifacts")
    if isinstance(cfg_refs, Mapping):
        for key in ("manifest", "nodes", "edges"):
            ref = cfg_refs.get(key)
            if not isinstance(ref, Mapping):
                return None
            ref_sha = ref.get("sha256")
            ref_rel = ref.get("path")
            if not (isinstance(ref_rel, str) and _is_hex64(ref_sha)):
                return None
            try:
                ref_path = safe_path(run_root, ref_rel)
                if not ref_path.is_file() or _verified_file_digest(run_root, ref_path, str(ref_sha)) != ref_sha:
                    return None
            except (OSError, ValueError):
                return None
    return metadata


@dataclass(frozen=True, slots=True)
class _CachedParserOutput:
    origin_scope_id: str
    output_path: Path
    output_sha256: str
    execution: Mapping[str, Any]
    invocation_id: str


class _ParserBatchCache:
    """In-batch singleflight + disk-backed container parser output reuse for identical file sets."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[str, _CachedParserOutput] = {}
        self._inflight: dict[str, threading.Event] = {}

    def acquire(self, key: str, scope_id: str) -> tuple[_CachedParserOutput | None, bool]:
        while True:
            with self._lock:
                cached = self._entries.get(key)
                if cached is not None:
                    if cached.origin_scope_id != scope_id:
                        return cached, False
                    return None, False
                inflight = self._inflight.get(key)
                if inflight is None:
                    self._inflight[key] = threading.Event()
                    return None, True
            inflight.wait()

    def finish(self, key: str, entry: _CachedParserOutput | None) -> None:
        with self._lock:
            if entry is not None:
                self._entries.setdefault(key, entry)
            waiter = self._inflight.pop(key, None)
        if waiter is not None:
            waiter.set()


def _resolve_malloc_trim() -> Callable[[int], int] | None:
    try:
        libc = ctypes.CDLL("libc.so.6")
        trim = getattr(libc, "malloc_trim", None)
        if trim is not None:
            trim.argtypes = [ctypes.c_size_t]
            trim.restype = ctypes.c_int
            return trim
    except Exception:
        return None
    return None


_MALLOC_TRIM = _resolve_malloc_trim()


def _release_unused_heap() -> None:
    gc.collect()
    if _MALLOC_TRIM is not None:
        try:
            _MALLOC_TRIM(0)
        except Exception:
            pass


def _write_container_request(scratch: Path, request: Mapping[str, Any]) -> Path:
    """Create a request that the unprivileged container can read."""
    scratch.mkdir(parents=True, exist_ok=True)
    scratch.chmod(0o733)
    request_path = scratch / "request.json"
    atomic_json(request_path, request)
    request_path.chmod(0o644)
    return request_path


def _validate_container_output(output: Mapping[str, Any], *, scope: Scope, grammar: GrammarLock,
                               asset_lock: Mapping[str, Any], image_id: str,
                               execution_image_id: str) -> None:
    if execution_image_id != image_id:
        raise ValueError("Tree-sitter execution image identity changed after planning")
    tool = output.get("tool")
    if not isinstance(tool, Mapping) or tool.get("id") != "tool-tree-sitter":
        raise ValueError("Tree-sitter output omitted the locked tool identity")
    expected = {
        "version": asset_lock["tool_version"],
        "tree_sitter": asset_lock["tree_sitter"]["version"],
        "language_pack": asset_lock["language_pack"]["version"],
        "normalizer_schema": asset_lock["normalizer_schema"],
        "architecture": "x86_64",
    }
    if any(tool.get(key) != value for key, value in expected.items()):
        raise ValueError("Tree-sitter output tool identity does not match the asset lock")
    for record in output.get("records", ()):
        if record.get("status") not in {"SUCCEEDED", "PARTIAL", "TRUNCATED"}:
            raise ValueError("Tree-sitter output contains an invalid file disposition")
        if record.get("status") != "TRUNCATED" and record.get("grammar") != grammar.grammar:
            raise ValueError("Tree-sitter output grammar identity does not match the scope lock")


def _target_stat_key(path: Path) -> tuple[int, int, int, int, int]:
    st = path.stat()
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _verified_generated_blob(run_root: Path, item: Mapping[str, Any], expected_size: int) -> Path | None:
    if "source_backing" not in item or item.get("source_domain") not in {None, "generated"}:
        return None
    try:
        ref = backing_reference(item["source_backing"])
        backing_doc = json.loads(safe_path(run_root, str(ref["path"])).read_text(encoding="utf-8"))
        source = backing_doc.get("source") if isinstance(backing_doc, Mapping) else None
        if not isinstance(source, Mapping) or source.get("sha256") != item.get("sha256"):
            return None
        blob = safe_path(run_root, str(source.get("path", "")))
        if blob.is_symlink() or not blob.is_file():
            return None
        st = blob.stat()
        if st.st_size != expected_size:
            return None
        if os.name != "nt" and stat.S_IMODE(st.st_mode) != 0o444:
            return None
        return blob
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _stage_readonly_input(
    run_root: Path,
    destination: Path,
    data: bytes,
    *,
    immutable_blob: Path | None = None,
) -> None:
    relative = destination.relative_to(run_root).as_posix()
    checked = safe_path(run_root, relative)
    if checked.exists() or checked.is_symlink():
        if not checked.is_file() or checked.is_symlink() or checked.read_bytes() != data:
            raise ValueError(f"immutable staged parser input conflicts: {relative}")
        if os.name != "nt" and stat.S_IMODE(checked.stat().st_mode) != 0o444:
            checked.chmod(0o444)
        return
    checked.parent.mkdir(parents=True, exist_ok=True)
    if immutable_blob is not None:
        try:
            os.link(immutable_blob, checked)
            if os.name != "nt" and stat.S_IMODE(checked.stat().st_mode) != 0o444:
                checked.chmod(0o444)
            return
        except FileExistsError:
            if not checked.is_file() or checked.is_symlink() or checked.read_bytes() != data:
                raise ValueError(f"immutable staged parser input conflicts: {relative}") from None
            return
        except OSError as exc:
            if exc.errno not in {errno.EXDEV, errno.EMLINK, errno.EPERM, errno.EACCES}:
                raise
    descriptor, temporary = tempfile.mkstemp(prefix=".stage-", dir=checked.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
        os.chmod(temporary, 0o444)
        try:
            os.link(temporary, checked)
        except FileExistsError:
            if not checked.is_file() or checked.is_symlink() or checked.read_bytes() != data:
                raise ValueError(f"immutable staged parser input conflicts: {relative}") from None
        except OSError:
            os.replace(temporary, checked)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _read_scope_sources(
    unit: UnitContext,
    files: Iterable[Mapping[str, Any]],
    limits: Mapping[str, int],
    *,
    verified_target_cache: Mapping[str, tuple[tuple[int, int, int, int, int], bytes]] | None = None,
) -> dict[str, bytes]:
    sources: dict[str, bytes] = {}
    remaining = limits["max_scope_bytes"]
    orig_target_root = unit.job.target_root or Path()
    for item in files:
        path = item["path"]
        cached = verified_target_cache.get(path) if verified_target_cache is not None else None
        if cached is not None:
            expected_stat, cached_bytes = cached
            try:
                candidate = safe_path(orig_target_root, path)
                if (
                    candidate.is_file()
                    and _target_stat_key(candidate) == expected_stat
                    and len(cached_bytes) <= min(limits["max_file_bytes"], remaining)
                ):
                    sources[path] = cached_bytes
                    remaining -= len(cached_bytes)
                    continue
            except (OSError, ValueError):
                pass
        data = read_source_bytes(
            unit.job.run_root,
            orig_target_root,
            target_snapshot=unit.job.source_fingerprint,
            path=path,
            sha256=item["sha256"],
            native=source_native(item),
            limit=min(limits["max_file_bytes"], remaining),
        )
        sources[path] = data
        remaining -= len(data)
    return sources


def _check_target_scope_bytes(target_root: Path, scope: Scope, limits: Mapping[str, int]) -> None:
    total = 0
    for item in scope.files:
        path = safe_path(target_root, item["path"])
        if not path.is_file():
            raise ValueError("indexed source is unavailable")
        # The container checks its per-file cap after reading, so even files that will
        # become TRUNCATED must fit the actual source-byte allowance before dispatch.
        total += path.stat().st_size
        if total > limits["max_scope_bytes"]:
            raise ValueError("AST source scope exceeds configured bounds")


def _parser_cache_key(
    *,
    image_id: str,
    asset_lock: Mapping[str, Any],
    cfg_builder: Mapping[str, Any],
    container_request: Mapping[str, Any],
) -> str:
    return hashlib.sha256(
        canonical_json({
            "schema": "appsec-review/tree-sitter-parser-cache/1",
            "image_id": image_id,
            "tool_version": asset_lock["tool_version"],
            "tree_sitter": asset_lock["tree_sitter"]["version"],
            "language_pack": asset_lock["language_pack"]["version"],
            "normalizer_schema": asset_lock["normalizer_schema"],
            "cfg_builder": dict(cfg_builder),
            "language": container_request["language"],
            "max_nodes": container_request["max_nodes"],
            "max_scope_nodes": container_request["max_scope_nodes"],
            "max_file_bytes": container_request["max_file_bytes"],
            "files": container_request["files"],
        })
    ).hexdigest()


def parse_scope(
    unit: UnitContext,
    raw_scope: Mapping[str, Any],
    executor_factory: ExecutorFactory | None = None,
    *,
    parser_cache: _ParserBatchCache | None = None,
    skip_vendor_ast: bool = True,
) -> Mapping[str, Any]:
    with _run_validation_scope(unit.job.run_root):
        return _parse_scope_scoped(
            unit,
            raw_scope,
            executor_factory,
            parser_cache=parser_cache,
            skip_vendor_ast=skip_vendor_ast,
        )


def _parser_memory(files: Sequence[Mapping[str, Any]], max_nodes: int) -> str | None:
    """The memory for the scope's largest file when it can need more than the parser's own limit.

    A scope whose files don't fit together is halved, so only one file has to fit.
    """
    nodes = min(max_nodes, max((int(item.get("size_bytes", 0)) for item in files), default=0))
    needed = -(-nodes * _PARSER_BYTES_PER_NODE // 2**20)
    return f"{needed}m" if needed > _PARSER_MEMORY_MB else None


def parse_scope_parts(
    unit: UnitContext,
    raw_scope: Mapping[str, Any],
    executor_factory: ExecutorFactory | None = None,
    *,
    parser_cache: _ParserBatchCache | None = None,
) -> list[Mapping[str, Any]]:
    """Parse one planned scope, halving it for as long as the parser runs out of memory.

    The parser holds every syntax node of a scope at once, so its memory use follows the source
    size. Only a file that does not fit on its own stays without a syntax tree.
    """
    results: list[Mapping[str, Any]] = []
    pending = [raw_scope]
    while pending:
        current = pending.pop()
        result = parse_scope(unit, current, executor_factory, parser_cache=parser_cache)
        execution = result.get("execution") or {}
        if (len(current["files"]) > 1 and result["terminal_status"] == "FAILED"
                and execution.get("oom_killed") and not execution.get("timed_out")):
            parts = split_scope(Scope(**{**current, "files": tuple(current["files"]),
                                         "exclusions": tuple(current.get("exclusions", ()))}))
            unit.job.events.write("TREE_SITTER_SCOPE_SPLIT", scope_id=current["scope_id"],
                language=current["language"], file_count=len(current["files"]),
                memory_limit=(execution.get("limits") or {}).get("memory"),
                part_scope_ids=[part.scope_id for part in parts])
            pending.extend(asdict(part) for part in reversed(parts))
            continue
        results.append(result if current is raw_scope
                       else {**result, "split_from": raw_scope["scope_id"]})
    return results


def _parse_scope_scoped(
    unit: UnitContext,
    raw_scope: Mapping[str, Any],
    executor_factory: ExecutorFactory | None = None,
    *,
    parser_cache: _ParserBatchCache | None = None,
    skip_vendor_ast: bool = True,
) -> Mapping[str, Any]:
    loaded = unit.output("load.accepted_inputs")
    settings = unit.job.config.settings
    scope = Scope(**{**raw_scope, "files": tuple(raw_scope["files"]),
                     "exclusions": tuple(raw_scope.get("exclusions", ()))})
    grammar = GrammarLock(**loaded["grammar_locks"][scope.language])
    limits = {"max_file_bytes": int(settings["max_file_bytes"]),
              "max_scope_bytes": int(settings["max_source_bytes_per_scope"]),
              "max_nodes": int(settings["max_nodes_per_file"]),
              "max_scope_nodes": int(settings["max_nodes_per_scope"])}
    generated = any("source_backing" in item for item in scope.files)
    if any(not source_in_scope(item) for item in scope.files):
        raise ValueError("out-of-scope source entered AST parsing")
    if generated and not all("source_backing" in item for item in scope.files):
        raise ValueError("generated and target sources must have separate parser mounts")
    sizes = [int(item.get("size_bytes", 0)) for item in scope.files]
    if (any(size < 0 for size in sizes) or len(scope.files) > int(settings["max_files_per_scope"])
            or sum(sizes) > limits["max_scope_bytes"]):
        raise ValueError("AST source scope exceeds configured bounds")
    disp = job_dispositions(settings)
    if skip_vendor_ast:
        active_files_list: list[Mapping[str, Any]] = []
        vendor_files_list: list[Mapping[str, Any]] = []
        vendor_excl_counts: dict[str, int] = {}
        for item in scope.files:
            path = str(item["path"])
            ownership_path = str(item.get("workspace_path", path)) if item.get("source_backing") else path
            raw_disp = str(item.get("disposition") or disp.classify(ownership_path))
            if is_vendor_source_path(ownership_path, disposition=raw_disp) or (
                ownership_path != path and is_vendor_source_path(path, disposition=raw_disp)
            ):
                vendor_files_list.append(item)
                eff_disp = raw_disp if raw_disp and raw_disp != "first_party" else "vendored"
                vendor_excl_counts[eff_disp] = vendor_excl_counts.get(eff_disp, 0) + 1
            else:
                active_files_list.append(item)
        active_files = tuple(active_files_list)
        vendor_files = tuple(vendor_files_list)
        vendor_excluded_by_disposition = dict(sorted(vendor_excl_counts.items()))
    else:
        active_files = scope.files
        vendor_files = ()
        vendor_excluded_by_disposition = {}
    generated_bytes = _read_scope_sources(unit, active_files, limits) if (generated and active_files) else {}
    cfg_builder = cfg_builder_identity()
    fp_limits = {**limits, "skip_vendor_ast": 1} if (skip_vendor_ast and vendor_files) else limits
    fingerprint = scope_fingerprint(target_snapshot=unit.job.source_fingerprint, scope=scope,
        grammar=grammar, image_id=loaded["image_id"], normalizer_schema=NORMALIZER_SCHEMA, limits=fp_limits,
        cfg_builder=cfg_builder)
    tool_io_dir = unit.job.output_dir(TREE_SITTER_TOOL_IO)
    artifact_path = tool_io_dir / "shards" / f"{fingerprint}.jsonl"
    artifact_path.parent.mkdir(parents=True, exist_ok=True)
    index_path = unit.job.open_sqlite_output(TREE_SITTER_AST, f"{fingerprint}.sqlite")
    metadata_path = unit.job.output_file(TREE_SITTER_SCOPE_RESULTS, f"{fingerprint}.json")
    metadata = _reusable_shard_scoped(
        unit.job.run_root,
        metadata_path,
        artifact_path,
        index_path,
        fingerprint,
    )
    if metadata is not None:
        if metadata.get("cfg_builder") != cfg_builder:
            raise ValueError("CFG checkpoint builder identity mismatch")
        attest_reused_shard(unit.job.run_root, index_path, metadata, target_snapshot=unit.job.source_fingerprint)
        _remember_scope_result_digests(unit.job.run_root, metadata)
        record_reuse(unit, scope.scope_id, fingerprint, metadata.get("tree_sitter_invocation_id"))
        return {**metadata, "index_reused": True}

    if not active_files:
        empty_output = {
            "schema": "appsec-review/tree-sitter-container-output/1",
            "tool": {
                "id": "tool-tree-sitter",
                "version": loaded["asset_lock"]["tool_version"],
                "tree_sitter": loaded["asset_lock"]["tree_sitter"]["version"],
                "language_pack": loaded["asset_lock"]["language_pack"]["version"],
                "normalizer_schema": loaded["asset_lock"]["normalizer_schema"],
                "architecture": "x86_64",
            },
            "scope_id": scope.scope_id,
            "language": scope.language,
            "records": [],
        }
        artifact, identity, counts = normalize_scope(
            run_root=unit.job.run_root,
            target_snapshot=unit.job.source_fingerprint,
            scope=scope,
            grammar=grammar,
            fingerprint=fingerprint,
            container_output=empty_output,
            producer={
                "job": "job_tree_sitter_ast",
                "scope_id": scope.scope_id,
                "language": scope.language,
                "image_id": loaded["image_id"],
                "grammar": asdict(grammar),
                "cfg_builder": cfg_builder,
            },
            artifact_path=artifact_path,
            index_path=index_path,
            source_bytes={},
            dispositions=disp,
            cfg_dir=tool_io_dir / "cfg" / fingerprint,
            consume_input=True,
            skip_vendor_ast=skip_vendor_ast,
        )
        counts_dict = dict(counts)
        cfg_artifacts = counts_dict.pop("cfg_artifacts", None)
        empty_result = {
            "schema": SCHEMA,
            "scope_id": scope.scope_id,
            "project_id": scope.project_id,
            "translation_scope_id": scope.translation_scope_id,
            "language": scope.language,
            "fingerprint": fingerprint,
            "grammar": asdict(grammar),
            "artifact": artifact,
            "cfg_builder": cfg_builder,
            "cfg_artifacts": cfg_artifacts,
            "index_identity": asdict(identity),
            "counts": counts_dict,
            "execution": None,
            "gaps": list(identity.gaps),
            "truncated": any("limit" in gap for gap in identity.gaps),
            "terminal_status": "PARTIAL" if identity.gaps else "SUCCEEDED",
            "index_reused": False,
            "tree_sitter_invocation_id": None,
        }
        if vendor_files:
            empty_result["vendor_files_skipped"] = len(vendor_files)
            empty_result["vendor_bytes_skipped"] = sum(
                max(0, int(item.get("size_bytes", 0))) for item in vendor_files
            )
            empty_result["vendor_excluded_by_disposition"] = vendor_excluded_by_disposition
        atomic_json(metadata_path, empty_result)
        _remember_scope_result_digests(unit.job.run_root, empty_result)
        return empty_result

    orig_target_root = unit.job.target_root or Path()
    active_scope = Scope(
        scope.scope_id, scope.project_id, scope.project_root,
        scope.translation_scope_id, scope.translation_root, scope.language,
        active_files, scope.exclusions,
    ) if vendor_files else scope
    if not generated:
        _check_target_scope_bytes(orig_target_root, active_scope, limits)
    scratch = unit.unit_root / "work" / hashlib.sha256(scope.scope_id.encode()).hexdigest()[:20]
    neutralized_hashes: dict[str, tuple[str, str]] = {}
    verified_target_sources: dict[str, tuple[tuple[int, int, int, int, int], bytes]] = {}
    staged_overrides: dict[str, bytes] = dict(generated_bytes) if generated else {}
    if grammar.grammar in {"c", "cpp"}:
        for item in active_files:
            path = item["path"]
            orig_sha = item["sha256"]
            if generated:
                raw_data = staged_overrides[path]
            elif int(item.get("size_bytes", 0)) <= limits["max_file_bytes"]:
                target_file = safe_path(orig_target_root, path)
                before_st = _target_stat_key(target_file)
                raw_data = read_source_bytes(
                    unit.job.run_root, orig_target_root,
                    target_snapshot=unit.job.source_fingerprint,
                    path=path, sha256=orig_sha, native=source_native(item),
                    limit=limits["max_file_bytes"],
                )
                if _target_stat_key(target_file) == before_st:
                    verified_target_sources[path] = (before_st, raw_data)
            else:
                continue
            prepared = neutralize_cpp_extern_c_guards(raw_data)
            if prepared != raw_data:
                prep_sha = hashlib.sha256(prepared).hexdigest()
                neutralized_hashes[path] = (prep_sha, orig_sha)
                staged_overrides[path] = prepared
    canonical_request = {
        "schema": "appsec-review/tree-sitter-request/1",
        "scope_id": scope.scope_id,
        "language": scope.language,
        "max_nodes": limits["max_nodes"],
        "max_scope_nodes": limits["max_scope_nodes"],
        "max_file_bytes": limits["max_file_bytes"],
        "files": [{"path": item["path"], "sha256": item["sha256"]} for item in active_files],
    }
    container_request = (
        {
            **canonical_request,
            "files": [
                {
                    "path": item["path"],
                    "sha256": (
                        neutralized_hashes[item["path"]][0]
                        if item["path"] in neutralized_hashes
                        else item["sha256"]
                    ),
                }
                for item in active_files
            ],
        }
        if neutralized_hashes
        else canonical_request
    )

    batch_key = (
        _parser_cache_key(
            image_id=loaded["image_id"],
            asset_lock=loaded["asset_lock"],
            cfg_builder=cfg_builder,
            container_request=container_request,
        )
        if parser_cache is not None
        else None
    )
    cached_parser: _CachedParserOutput | None = None
    owns_batch_slot = False
    if parser_cache is not None and batch_key is not None:
        cached_parser, owns_batch_slot = parser_cache.acquire(batch_key, scope.scope_id)
        if cached_parser is not None and (
            not cached_parser.output_path.is_file()
            or hashlib.sha256(cached_parser.output_path.read_bytes()).hexdigest() != cached_parser.output_sha256
        ):
            cached_parser = None

    output_path: Path
    execution_dict: dict[str, Any]
    execution_image_id: str
    invocation_id: str
    measurement: TreeSitterInvocation | None = None

    try:
        if cached_parser is not None:
            output_path = cached_parser.output_path
            execution_dict = dict(cached_parser.execution)
            execution_image_id = execution_dict["image_id"]
            invocation_id = cached_parser.invocation_id
            record_reuse(unit, scope.scope_id, fingerprint, invocation_id)
        else:
            _write_container_request(scratch, container_request)
            target_root = orig_target_root
            if generated or neutralized_hashes:
                # Keep the source mount outside writable /scratch, with no writable alias.
                target_root = unit.unit_root / "inputs" / fingerprint
                for item in active_files:
                    path = item["path"]
                    immutable_blob: Path | None = None
                    if path in staged_overrides:
                        data = staged_overrides.pop(path)
                        if generated and path not in neutralized_hashes:
                            immutable_blob = _verified_generated_blob(unit.job.run_root, item, len(data))
                    elif path in verified_target_sources:
                        data = verified_target_sources[path][1]
                    else:
                        data = read_source_bytes(
                            unit.job.run_root, orig_target_root,
                            target_snapshot=unit.job.source_fingerprint,
                            path=path, sha256=item["sha256"], native=source_native(item),
                            limit=limits["max_scope_bytes"],
                        )
                    _stage_readonly_input(
                        unit.job.run_root,
                        target_root / path,
                        data,
                        immutable_blob=immutable_blob,
                    )
            staged_overrides.clear()
            # The scanner runs as the application uid/gid and writes only to this run-owned boundary.
            # The target mount remains read-only.
            executor = executor_factory(unit) if executor_factory else ContainerExecutor(
                load_catalog(unit.job.repository_root), unit.job.run_root)
            measurement = TreeSitterInvocation.for_unit(unit, canonical_request)
            execution = executor.execute(ExecutionRequest("tool-tree-sitter",
                ("/opt/appsec/parser.py", "parse", "--request", "/scratch/request.json",
                 "--output", "/scratch/output.json"), target_root, scratch,
                working_directory="/scratch", measurement=measurement,
                memory=_parser_memory(active_files, limits["max_nodes"])))
            if execution.exit_code != 0 or execution.timed_out or execution.oom_killed:
                if owns_batch_slot and parser_cache is not None and batch_key is not None:
                    owns_batch_slot = False
                    parser_cache.finish(batch_key, None)
                cause = ("timeout" if execution.timed_out
                         else "out of memory" if execution.oom_killed else "parser error")
                return {"schema": SCHEMA, "scope_id": scope.scope_id, "language": scope.language,
                        "fingerprint": fingerprint, "terminal_status": "FAILED",
                        "gaps": [f"{item['path']}: no syntax tree: container parser failed with "
                                 f"exit {execution.exit_code} ({cause})" for item in active_files],
                        "execution": asdict(execution), "index_reused": False}
            output_path = scratch / "output.json"
            if not output_path.is_file():
                raise ValueError("Tree-sitter container omitted its declared output")
            execution_dict = asdict(execution)
            execution_image_id = execution.image_id
            invocation_id = measurement.invocation_id
            if owns_batch_slot and parser_cache is not None and batch_key is not None:
                raw_out_bytes = output_path.read_bytes()
                probe_doc = json.loads(raw_out_bytes)
                _validate_container_output(
                    probe_doc,
                    scope=scope,
                    grammar=grammar,
                    asset_lock=loaded["asset_lock"],
                    image_id=loaded["image_id"],
                    execution_image_id=execution_image_id,
                )
                del probe_doc
                owns_batch_slot = False
                parser_cache.finish(
                    batch_key,
                    _CachedParserOutput(
                        origin_scope_id=scope.scope_id,
                        output_path=output_path,
                        output_sha256=hashlib.sha256(raw_out_bytes).hexdigest(),
                        execution=execution_dict,
                        invocation_id=invocation_id,
                    ),
                )
                del raw_out_bytes
    finally:
        if owns_batch_slot and parser_cache is not None and batch_key is not None:
            parser_cache.finish(batch_key, None)
        staged_overrides.clear()

    large_output = output_path.stat().st_size >= _LARGE_OUTPUT_BYTES
    with _LARGE_NORMALIZATION_LOCK if large_output else nullcontext(), _NORMALIZATION_SEMAPHORE:
        container_output: Any = None
        source_bytes: dict[str, bytes] | None = None
        separate_process = output_path.stat().st_size >= _SEPARATE_PROCESS_MIN_OUTPUT_BYTES
        try:
            with _OUTPUT_LOAD_LOCK:
                with output_path.open("rb") as output_stream:
                    container_output = json.load(output_stream)
                if cached_parser is not None and isinstance(container_output, dict):
                    container_output["scope_id"] = scope.scope_id
                _validate_container_output(container_output, scope=scope, grammar=grammar,
                    asset_lock=loaded["asset_lock"], image_id=loaded["image_id"],
                    execution_image_id=execution_image_id)
                restore_source_digests(container_output, neutralized_hashes)
                parsed_paths = {
                    record.get("path")
                    for record in container_output.get("records", ())
                    if record.get("status") != "TRUNCATED"
                }
                if measurement is not None:
                    measurement.record_output(unit.job.run_root, container_output)
                if separate_process:
                    container_output = None
                    _release_unused_heap()
            parsed_files = [item for item in active_files if item["path"] in parsed_paths]
            source_bytes = (
                {item["path"]: generated_bytes[item["path"]] for item in parsed_files}
                if generated
                else _read_scope_sources(
                    unit,
                    parsed_files,
                    limits,
                    verified_target_cache=verified_target_sources or None,
                )
            )
            generated_bytes.clear()
            verified_target_sources.clear()
            arguments = {
                "run_root": unit.job.run_root,
                "target_snapshot": unit.job.source_fingerprint,
                "scope": scope,
                "grammar": grammar,
                "fingerprint": fingerprint,
                "producer": {
                    "job": "job_tree_sitter_ast",
                    "scope_id": scope.scope_id,
                    "language": scope.language,
                    "image_id": execution_image_id,
                    "grammar": asdict(grammar),
                    "cfg_builder": cfg_builder,
                },
                "artifact_path": artifact_path,
                "index_path": index_path,
                "source_bytes": source_bytes,
                "dispositions": disp,
                "cfg_dir": tool_io_dir / "cfg" / fingerprint,
                "consume_input": True,
                "skip_vendor_ast": skip_vendor_ast,
            }
            artifact, identity, counts = (
                normalize_in_process(
                    output_path=output_path,
                    neutralized=neutralized_hashes,
                    cfg_limits=active_cfg_limits(),
                    arguments=arguments,
                )
                if separate_process
                else normalize_scope(container_output=container_output, **arguments)
            )
        finally:
            container_output = None
            source_bytes = None
            arguments = {}
            generated_bytes.clear()
            verified_target_sources.clear()
            _release_unused_heap()
    counts_dict = dict(counts)
    cfg_artifacts = counts_dict.pop("cfg_artifacts", None)
    result = {"schema": SCHEMA, "scope_id": scope.scope_id, "project_id": scope.project_id,
              "translation_scope_id": scope.translation_scope_id, "language": scope.language,
              "fingerprint": fingerprint, "grammar": asdict(grammar), "artifact": artifact,
              "cfg_builder": cfg_builder,
              "cfg_artifacts": cfg_artifacts,
              "index_identity": asdict(identity), "counts": counts_dict, "execution": execution_dict,
              "gaps": list(identity.gaps), "truncated": any("limit" in gap for gap in identity.gaps),
              "terminal_status": "PARTIAL" if identity.gaps else "SUCCEEDED", "index_reused": False,
              "tree_sitter_invocation_id": invocation_id}
    if vendor_files:
        result["vendor_files_skipped"] = len(vendor_files)
        result["vendor_bytes_skipped"] = sum(
            max(0, int(item.get("size_bytes", 0))) for item in vendor_files
        )
        result["vendor_excluded_by_disposition"] = vendor_excluded_by_disposition
    atomic_json(metadata_path, result)
    _remember_scope_result_digests(unit.job.run_root, result)
    return result
