from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
import ctypes
from dataclasses import asdict
import gc
import hashlib
import json
from pathlib import Path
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
from appsec_review.runtime import UnitContext
from appsec_review.storage import atomic_json
from appsec_review.storage.shared import immutable_bytes, safe_path
from appsec_review.retrieval.source_resolution import read_source_bytes, source_native
from appsec_review.jobs.delivery_scope import source_in_scope

from .model import GrammarLock, Scope, scope_fingerprint
from .cfg import cfg_builder_identity
from .normalize import (
    NORMALIZER_SCHEMA,
    attest_reused_shard,
    neutralize_cpp_extern_c_guards,
    normalize_scope,
    reusable_shard,
)


ExecutorFactory = Callable[[UnitContext], ContainerExecutor]
SCHEMA = "appsec-review/tree-sitter-ast/1"
MAX_CONCURRENT_NORMALIZATIONS = 1
_NORMALIZATION_SEMAPHORE = threading.BoundedSemaphore(MAX_CONCURRENT_NORMALIZATIONS)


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


def _read_scope_sources(unit: UnitContext, files: Iterable[Mapping[str, Any]],
                        limits: Mapping[str, int]) -> dict[str, bytes]:
    sources = {}
    remaining = limits["max_scope_bytes"]
    for item in files:
        data = read_source_bytes(
            unit.job.run_root, unit.job.target_root or Path(), target_snapshot=unit.job.source_fingerprint,
            path=item["path"], sha256=item["sha256"], native=source_native(item),
            limit=min(limits["max_file_bytes"], remaining))
        sources[item["path"]] = data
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


def parse_scope(unit: UnitContext, raw_scope: Mapping[str, Any],
                executor_factory: ExecutorFactory | None = None) -> Mapping[str, Any]:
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
    generated_bytes = _read_scope_sources(unit, scope.files, limits) if generated else {}
    cfg_builder = cfg_builder_identity()
    fingerprint = scope_fingerprint(target_snapshot=unit.job.source_fingerprint, scope=scope,
        grammar=grammar, image_id=loaded["image_id"], normalizer_schema=NORMALIZER_SCHEMA, limits=limits,
        cfg_builder=cfg_builder)
    tool_io_dir = unit.job.output_dir(TREE_SITTER_TOOL_IO)
    artifact_path = tool_io_dir / "shards" / f"{fingerprint}.jsonl"
    artifact_path.parent.mkdir(parents=True, exist_ok=True)
    index_path = unit.job.open_sqlite_output(TREE_SITTER_AST, f"{fingerprint}.sqlite")
    metadata_path = unit.job.output_file(TREE_SITTER_SCOPE_RESULTS, f"{fingerprint}.json")
    metadata = reusable_shard(
        metadata_path,
        artifact_path,
        index_path,
        fingerprint,
        run_root=unit.job.run_root,
    )
    if metadata is not None:
        if metadata.get("cfg_builder") != cfg_builder:
            raise ValueError("CFG checkpoint builder identity mismatch")
        attest_reused_shard(unit.job.run_root, index_path, metadata, target_snapshot=unit.job.source_fingerprint)
        record_reuse(unit, scope.scope_id, fingerprint, metadata.get("tree_sitter_invocation_id"))
        return {**metadata, "index_reused": True}
    if not generated:
        _check_target_scope_bytes(unit.job.target_root or Path(), scope, limits)
    scratch = unit.unit_root / "work" / hashlib.sha256(scope.scope_id.encode()).hexdigest()[:20]
    neutralized_hashes: dict[str, tuple[str, str]] = {}
    staged_overrides: dict[str, bytes] = dict(generated_bytes) if generated else {}
    if grammar.grammar in {"c", "cpp"}:
        for item in scope.files:
            path = item["path"]
            orig_sha = item["sha256"]
            if generated:
                raw_data = staged_overrides[path]
            elif int(item.get("size_bytes", 0)) <= limits["max_file_bytes"]:
                raw_data = read_source_bytes(
                    unit.job.run_root, unit.job.target_root or Path(),
                    target_snapshot=unit.job.source_fingerprint,
                    path=path, sha256=orig_sha, native=source_native(item),
                    limit=limits["max_file_bytes"],
                )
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
        "files": [{"path": item["path"], "sha256": item["sha256"]} for item in scope.files],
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
                for item in scope.files
            ],
        }
        if neutralized_hashes
        else canonical_request
    )
    _write_container_request(scratch, container_request)
    target_root = unit.job.target_root or Path()
    if generated or neutralized_hashes:
        # Keep the source mount outside writable /scratch, with no writable alias.
        target_root = unit.unit_root / "inputs" / fingerprint
        for item in scope.files:
            path = item["path"]
            data = (
                staged_overrides.pop(path)
                if path in staged_overrides
                else read_source_bytes(
                    unit.job.run_root, unit.job.target_root or Path(),
                    target_snapshot=unit.job.source_fingerprint,
                    path=path, sha256=item["sha256"], native=source_native(item),
                    limit=limits["max_scope_bytes"],
                )
            )
            relative = (target_root / path).relative_to(unit.job.run_root).as_posix()
            reference = immutable_bytes(unit.job.run_root, relative, data)
            safe_path(unit.job.run_root, reference["path"]).chmod(0o444)
    staged_overrides.clear()
    # The scanner runs as the application uid/gid and writes only to this run-owned boundary. The
    # target mount remains read-only.
    executor = executor_factory(unit) if executor_factory else ContainerExecutor(
        load_catalog(unit.job.repository_root), unit.job.run_root)
    measurement = TreeSitterInvocation.for_unit(unit, canonical_request)
    execution = executor.execute(ExecutionRequest("tool-tree-sitter",
        ("/opt/appsec/parser.py", "parse", "--request", "/scratch/request.json",
         "--output", "/scratch/output.json"), target_root, scratch,
        working_directory="/scratch", measurement=measurement))
    if execution.exit_code != 0 or execution.timed_out or execution.oom_killed:
        return {"schema": SCHEMA, "scope_id": scope.scope_id, "language": scope.language,
                "fingerprint": fingerprint, "terminal_status": "FAILED",
                "gaps": [f"container parser failed with exit {execution.exit_code}"],
                "execution": asdict(execution), "index_reused": False}
    output_path = scratch / "output.json"
    if not output_path.is_file():
        raise ValueError("Tree-sitter container omitted its declared output")
    with _NORMALIZATION_SEMAPHORE:
        container_output: Any = None
        source_bytes: dict[str, bytes] | None = None
        try:
            with output_path.open("rb") as output_stream:
                container_output = json.load(output_stream)
            _validate_container_output(container_output, scope=scope, grammar=grammar,
                asset_lock=loaded["asset_lock"], image_id=loaded["image_id"],
                execution_image_id=execution.image_id)
            if neutralized_hashes:
                for record in container_output.get("records", ()):
                    if isinstance(record, dict) and record.get("path") in neutralized_hashes:
                        expected_prep_sha, orig_sha = neutralized_hashes[record["path"]]
                        if record.get("sha256") != expected_prep_sha:
                            raise ValueError("Tree-sitter output file digest does not match prepared input")
                        record["sha256"] = orig_sha
            parsed_paths = {
                record.get("path")
                for record in container_output.get("records", ())
                if record.get("status") != "TRUNCATED"
            }
            parsed_files = [item for item in scope.files if item["path"] in parsed_paths]
            source_bytes = (
                {item["path"]: generated_bytes[item["path"]] for item in parsed_files}
                if generated
                else _read_scope_sources(unit, parsed_files, limits)
            )
            generated_bytes.clear()
            measurement.record_output(unit.job.run_root, container_output)
            artifact, identity, counts = normalize_scope(
                run_root=unit.job.run_root,
                target_snapshot=unit.job.source_fingerprint,
                scope=scope,
                grammar=grammar,
                fingerprint=fingerprint,
                container_output=container_output,
                producer={
                    "job": "job_tree_sitter_ast",
                    "scope_id": scope.scope_id,
                    "language": scope.language,
                    "image_id": execution.image_id,
                    "grammar": asdict(grammar),
                    "cfg_builder": cfg_builder,
                },
                artifact_path=artifact_path,
                index_path=index_path,
                source_bytes=source_bytes,
                dispositions=job_dispositions(settings),
                cfg_dir=tool_io_dir / "cfg" / fingerprint,
                consume_input=True,
            )
        finally:
            container_output = None
            source_bytes = None
            generated_bytes.clear()
            _release_unused_heap()
    counts_dict = dict(counts)
    cfg_artifacts = counts_dict.pop("cfg_artifacts", None)
    result = {"schema": SCHEMA, "scope_id": scope.scope_id, "project_id": scope.project_id,
              "translation_scope_id": scope.translation_scope_id, "language": scope.language,
              "fingerprint": fingerprint, "grammar": asdict(grammar), "artifact": artifact,
              "cfg_builder": cfg_builder,
              "cfg_artifacts": cfg_artifacts,
              "index_identity": asdict(identity), "counts": counts_dict, "execution": asdict(execution),
              "gaps": list(identity.gaps), "truncated": any("limit" in gap for gap in identity.gaps),
              "terminal_status": "PARTIAL" if identity.gaps else "SUCCEEDED", "index_reused": False,
              "tree_sitter_invocation_id": measurement.invocation_id}
    atomic_json(metadata_path, result)
    return result
