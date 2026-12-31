from __future__ import annotations

from array import array
import bisect
from collections import Counter
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, nullcontext
import contextvars
from dataclasses import asdict, replace
from functools import lru_cache
import hashlib
import importlib
import inspect
import json
import os
from pathlib import Path
import posixpath
import re
import stat
import time
from typing import Any

from appsec_review.application_paths import application_root
from appsec_review.config.compiler_target import CompilerTarget
from appsec_review.config.debug_symbols import parse_debug_symbol_settings
from appsec_review.debug_symbols.contract import (
    DECISION_SCHEMA, INDEX_NAME, JOB_ID, RECORD_SCHEMA, BatchedExtraction, Extraction, RecordKind,
    SymbolIntegrityError, record_fingerprint, selected_path,
)
from appsec_review.debug_symbols.filtering import (
    DuplicateRecordKeys,
    artifact_basename,
    extraction_symbol_fingerprint,
    filter_extraction_records,
)
from appsec_review.debug_symbols.execution import (
    ContainerExporter, build_image_identity, execution_plan,
)
from appsec_review.jobs.delivery_scope import source_in_scope
from appsec_review.jobs.job_artifact_indexing import (
    canonical_artifact_identity, load_accepted_artifact_index,
)
from appsec_review.jobs.job_language_build import load_accepted_language_build
from appsec_review.jobs.build_outcome import build_succeeded
from appsec_review.indexing.store import accepted_handoff, gap_reason_text, open_shard
from appsec_review.jobs.artifacts import (
    ARCHIVE_MEMBERS,
    ARTIFACT_CATALOG,
    ARTIFACT_INDEX_SUMMARY,
    ARTIFACT_RELATIONSHIPS,
    BUILD_ACTIONS,
    BUILD_WORKSPACES,
    DEBUG_RAW_ARTIFACT_REFS,
    DEBUG_READER_EXECUTIONS,
    DEBUG_SYMBOL_SUMMARY,
    DEBUG_TARGET_DECISION,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    NORMALIZED_SYMBOLS,
    SOURCE_FILES,
    SYMBOL_COVERAGE,
)
from appsec_review.retrieval import (
    INDEX_SCHEMA, EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity,
    RelationKind, RelationRecord, write_manifest,
)
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.retrieval.model import canonical_json, normalize_relative_path
from appsec_review.retrieval.debug_symbol_index import LookupLimitError, check_lookup_rows, lookup_cost
from appsec_review.retrieval.source_resolution import generated_path
from appsec_review.runtime import Job, TargetAccess, Unit, UnitContext, UnitExecutor, host_sizing
from appsec_review.runtime.artifacts import Artifact, resolve_artifact_inputs
from appsec_review.storage import file_sha256
from appsec_review.storage.shared import safe_path
from appsec_review.storage.validation import (
    current_validation,
    observed_digest,
    remember_digest,
    validation_scope,
)

PRODUCES = (
    NORMALIZED_SYMBOLS,
    SYMBOL_COVERAGE,
    DEBUG_TARGET_DECISION,
    DEBUG_RAW_ARTIFACT_REFS,
    DEBUG_READER_EXECUTIONS,
    DEBUG_SYMBOL_SUMMARY,
)

CONSUMES = (
    SOURCE_FILES,
    ARTIFACT_CATALOG,
    ARCHIVE_MEMBERS,
    ARTIFACT_RELATIONSHIPS,
    ARTIFACT_INDEX_SUMMARY,
    LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    BUILD_ACTIONS,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    BUILD_WORKSPACES,
)


SCHEMA = "appsec-review/debug-symbol-indexing/1"
READER_IDENTITY = "appsec-review/offline-debug-symbol-readers/7"
_TOPOLOGY = {"decide": ("target",), "extract": ("clang_dwarf", "msvc_pdb"),
             "acceptance": ("publish_handoff",)}
_ARTIFACT_KINDS = {EntityKind.EXECUTABLE, EntityKind.OBJECT_FILE, EntityKind.LIBRARY,
                   EntityKind.BUILD_ARTIFACT}
_DEBUG_KINDS = {
    "native-symbols", "debug-information", "debug-metadata",
    "debug-companion", "dwp", "dsym", "pdb",
}
_DELIVERABLE_ARTIFACT_KINDS = {
    "executable", "shared-library", "dynamic-library",
    "shared_library", "dynamic_library", "native-addon",
    "native-extension", "kernel-module", "firmware",
}
_OBJECT_ARTIFACT_KINDS = {"object", "object-file", "object_file", "relocatable-object"}
_GENERATED_SOURCE_KINDS = {
    "generated-source", "generated-code", "generated-java-source",
    "generated-kotlin-source", "generated-autoload", "generated-declaration",
}
_GENERATED_ARTIFACT_ORIGINS = {"accepted-input", "build-output"}
_NON_SYMBOL_ARTIFACT_KINDS = {
    "static-library", "static_library", "archive", "compile-database", "link-map",
    "generated-source", "preprocess-output", "sanitizer-build-tree",
    "resource", "data-archive", "resource-archive",
}
_NON_SYMBOL_ARCHIVE_SUFFIXES = (
    ".zip", ".jar", ".war", ".ear", ".whl", ".egg", ".nupkg",
    ".tar", ".tgz", ".tar.gz", ".tar.bz2", ".tar.xz", ".7z",
)
_WORKSPACE_BUILD_ROOT = "/workspace"
_PREFIX_MAP_OPTIONS = ("-ffile-prefix-map=", "-fdebug-prefix-map=")
_MAX_SOURCE_PATH_MAPS = 64
_CONTAINER_SYSTEM_ROOTS = ("/usr", "/lib", "/lib64", "/install")
_RUN_OWNED_ARTIFACT_ORIGINS = {"build-output"}
_SHARD_MAX_ENTITIES = 25_000
_MAX_RAW_REF_RECORDS = 4_096
_PARALLEL_CONTAINER_WORKERS = 4
# Parsed symbols of one linked program can take several hundred MB, so only this many are read ahead.
_READ_AHEAD_ARTIFACTS = _PARALLEL_CONTAINER_WORKERS


def _effective_extraction_workers(task_count: int) -> int:
    if os.environ.get("APPSEC_REVIEW_REDUCED_CONCURRENCY") == "1":
        return 1
    return host_sizing.workers("debug-symbol-readers", host_sizing.TOOL_CONTAINERS, max(1, task_count),
                               fixed=_PARALLEL_CONTAINER_WORKERS, ceiling=_PARALLEL_CONTAINER_WORKERS)


def _configured_vendored_globs(run_root: Path) -> tuple[str, ...]:
    try:
        from appsec_review.jobs.job_review_intake.job import resolved_configuration
        resolved = resolved_configuration(run_root)
    except Exception:
        return ()
    if not isinstance(resolved, Mapping):
        return ()
    jobs_cfg = resolved.get("jobs")
    if not isinstance(jobs_cfg, Mapping):
        return ()
    isr = jobs_cfg.get("job_inference_security_review")
    settings = isr.get("settings") if isinstance(isr, Mapping) else None
    dispositions = settings.get("source_dispositions") if isinstance(settings, Mapping) else None
    vendored = dispositions.get("vendored") if isinstance(dispositions, Mapping) else None
    if isinstance(vendored, (list, tuple)):
        return tuple(str(item) for item in vendored if isinstance(item, str) and item.strip())
    return ()
_LIMIT_GAPS = {
    "max_input_bytes", "max_records", "max_records_total", "max_output_bytes",
    "input_limit", "output_limit", "record_limit", "time_limit", "depth_limit",
    "address_range_limit", "address_lookup_prefix_limit", "address_lookup_row_limit",
}
_STRIPPED_PDB_GAP = "pdb_private_symbols_stripped"
_RECORD_KINDS = {
    RecordKind.SYMBOL: EntityKind.SYMBOL,
    RecordKind.SOURCE_RANGE: EntityKind.IR_ENTITY,
    RecordKind.TYPE_LAYOUT: EntityKind.IR_ENTITY,
    RecordKind.INLINE_FRAME: EntityKind.IR_ENTITY,
    RecordKind.COMPILATION_UNIT: EntityKind.COMPILE_UNIT,
    RecordKind.GRAPH_LINK: EntityKind.IR_ENTITY,
}


_COMPACT_SORTED_ENCODER = json.JSONEncoder(
    sort_keys=True, separators=(",", ":"), ensure_ascii=False,
)
_PRIVATE_PATH_RE = re.compile(r"(?:[A-Za-z]:[\\/]|(?:^|\s)/[^/\s]|\\\\)")
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_HEX64_LOWER_RE = re.compile(r"[0-9a-f]{64}")
_HEX32_RE = re.compile(r"[0-9a-fA-F]{32}")
_HEX64_RE = re.compile(r"[0-9a-fA-F]{64}")
_LINE_BREAK_RE = re.compile(rb"\r\n|\r|\n")
_PATH_KEY_SUBSTRINGS = ("path", "directory", "comp_dir", "source")
_EXACT_FILE_KEYS = frozenset({"file", "filename", "file_name", "source", "source_file"})
_DEFAULT_FILE_SHA256 = file_sha256


class FrameworkIntegrityError(SymbolIntegrityError):
    """Accepted run-owned evidence or its resolving reference changed."""


def _run_validation_scope(root: Path):
    resolved = Path(root)
    return validation_scope(resolved) if resolved.is_dir() else nullcontext()


def _digest(value: Any) -> str:
    return hashlib.sha256(_COMPACT_SORTED_ENCODER.encode(value).encode("utf-8")).hexdigest()


def _file_digest(
    root: Path,
    path: Path,
    *,
    st: os.stat_result | None = None,
    force_rehash: bool = False,
) -> str:
    if force_rehash:
        actual = file_sha256(path)
        try:
            remember_digest(root, path, actual)
        except (OSError, ValueError):
            pass
        return actual
    validation = current_validation(root)
    if validation is None:
        return file_sha256(path)
    if st is None:
        st = path.stat()
    alias = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    mode_key = ("debug-symbol-mode", f"{st.st_dev}:{st.st_ino}", str(st.st_size))
    mode_val = stat.S_IMODE(st.st_mode)
    with validation.lock:
        prev_mode = validation.records.get(mode_key)
        if prev_mode is not None and prev_mode != mode_val:
            validation.aliases.pop(alias, None)
        if file_sha256 is _DEFAULT_FILE_SHA256:
            try:
                digest = observed_digest(root, path)
            except ValueError:
                digest = file_sha256(path)
        else:
            cached = validation.aliases.get(alias)
            if cached is not None:
                digest = cached
            else:
                digest = file_sha256(path)
                cur = path.stat()
                if (
                    cur.st_dev, cur.st_ino, cur.st_size, cur.st_mtime_ns, cur.st_ctime_ns
                ) == alias:
                    try:
                        remember_digest(root, path, digest)
                    except ValueError:
                        pass
        validation.records[mode_key] = mode_val
        return digest


def _ref(root: Path, path: Path) -> dict[str, Any]:
    st = path.stat()
    return {
        "path": path.relative_to(root).as_posix(),
        "sha256": _file_digest(root, path, st=st),
        "size_bytes": st.st_size,
    }


def _verify(
    root: Path,
    ref: Mapping[str, Any],
    label: str,
    maximum: int | None = None,
    *,
    force_rehash: bool = False,
) -> Path:
    try:
        raw_path = ref["path"]
        if not isinstance(raw_path, str):
            raise TypeError("reference path must be a string")
        path = safe_path(root, raw_path)
        st = path.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError("missing or non-regular file")
        size = st.st_size
        if maximum is not None and size > maximum:
            raise ValueError("missing or oversized file")
        expected_sha = ref["sha256"]
        if not isinstance(expected_sha, str) or size != ref["size_bytes"]:
            raise ValueError("content hash mismatch")
        if _file_digest(root, path, st=st, force_rehash=force_rehash) != expected_sha:
            raise ValueError("content hash mismatch")
        return path
    except (OSError, KeyError, TypeError, ValueError) as exc:
        raise FrameworkIntegrityError(f"{label} integrity verification failed") from exc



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


def _job_write_json(job_ctx: Any, artifact_spec: Any, filename: str, payload: Any, *, instance: str = "default") -> Path:
    if hasattr(job_ctx, "write_json"):
        return job_ctx.write_json(artifact_spec, filename, payload, instance=instance)
    from appsec_review.storage import atomic_json

    target = _job_output_file(job_ctx, artifact_spec, filename, instance=instance)
    atomic_json(target, payload)
    return target


def _job_write_bytes(job_ctx: Any, artifact_spec: Any, filename: str, payload: bytes, *, instance: str = "default") -> Path:
    if hasattr(job_ctx, "write_bytes"):
        return job_ctx.write_bytes(artifact_spec, filename, payload, instance=instance)
    from appsec_review.storage import atomic_bytes

    target = _job_output_file(job_ctx, artifact_spec, filename, instance=instance)
    atomic_bytes(target, payload)
    return target


def _job_record_gap(job_ctx: Any, gap: Mapping[str, Any], *, unit_id: str | None = None) -> None:
    if hasattr(job_ctx, "record_gap"):
        job_ctx.record_gap(gap, unit_id=unit_id)


def _artifact(unit: UnitContext, artifact_spec: Artifact, name: str, document: Mapping[str, Any]) -> dict[str, Any]:
    path = _job_write_json(unit.job, artifact_spec, name, document)
    return _ref(unit.job.run_root, path)


def _reader_identity(extractor) -> str:
    if extractor is None:
        return _digest({"contract": READER_IDENTITY})
    try:
        implementation = inspect.getsource(extractor)
    except (OSError, TypeError):
        implementation = type(extractor).__qualname__
    return _digest({"module": getattr(extractor, "__module__", ""),
                    "name": getattr(extractor, "__qualname__", ""),
                    "implementation": implementation})


def _emit(unit: UnitContext, event: str, *, target: str, lane: str, started: float,
          record_count: int = 0, artifact_count: int = 0, gap_count: int = 0) -> None:
    unit.job.events.write(event, unit_id=unit.unit_id, compiler_target=target, lane=lane,
                          record_count=record_count, artifact_count=artifact_count,
                          duration_ms=max(0, int((time.monotonic() - started) * 1000)),
                          gap_count=gap_count)


def _has_language_build(run_root: Path) -> bool:
    return (
        accepted_handoff(run_root, "job_language_build") is not None
        or bool(resolve_artifact_inputs(run_root, replace(LANGUAGE_BUILD_RECEIPTS, optional=True)))
    )


def _read_catalog(run_root: Path) -> Mapping[str, Any]:
    return load_accepted_artifact_index(run_root)


def _read_language_build(run_root: Path) -> Mapping[str, Any]:
    return load_accepted_language_build(run_root)


def _is_deliverable_artifact(artifact_kind: Any, entity_kind: str | None = None) -> bool:
    return ((isinstance(artifact_kind, str) and artifact_kind in _DELIVERABLE_ARTIFACT_KINDS)
            or (artifact_kind is None and entity_kind == EntityKind.EXECUTABLE.value))


def _is_object_artifact(artifact_kind: Any, entity_kind: str | None = None) -> bool:
    return ((isinstance(artifact_kind, str) and artifact_kind in _OBJECT_ARTIFACT_KINDS)
            or (artifact_kind is None and entity_kind == EntityKind.OBJECT_FILE.value))


def _is_non_symbol_resource_or_archive(
    payload: Mapping[str, Any] | None,
    ref: Mapping[str, Any] | None = None,
    entity_kind: str | None = None,
) -> bool:
    artifact_kind = (payload or {}).get("kind")
    if artifact_kind is None and isinstance(ref, Mapping):
        artifact_kind = ref.get("kind")
    if isinstance(artifact_kind, str) and artifact_kind in _DEBUG_KINDS:
        return False
    if isinstance(artifact_kind, str) and artifact_kind in _NON_SYMBOL_ARTIFACT_KINDS:
        return True
    if _is_deliverable_artifact(artifact_kind, entity_kind) or _is_object_artifact(artifact_kind, entity_kind):
        return False
    for doc in (payload, ref):
        if not isinstance(doc, Mapping):
            continue
        for key in ("workspace_path", "target_relative_path", "path"):
            raw = doc.get(key)
            if isinstance(raw, str) and raw.lower().endswith(_NON_SYMBOL_ARCHIVE_SUFFIXES):
                return True
    return False


_SHARED_DELIVERABLE_KINDS = {
    "shared-library", "dynamic-library", "shared_library", "dynamic_library",
    "native-addon", "native-extension",
}


def _artifact_priority(artifact_kind: Any, entity_kind: str) -> int:
    if isinstance(artifact_kind, str) and artifact_kind in _SHARED_DELIVERABLE_KINDS:
        return 0
    if _is_deliverable_artifact(artifact_kind, entity_kind):
        return 1
    if isinstance(artifact_kind, str) and artifact_kind in _DEBUG_KINDS:
        return 2
    if _is_object_artifact(artifact_kind, entity_kind):
        return 4
    return 3


def _source_path_maps(run_root: Path, receipt: Mapping[str, Any],
                      maximum: int) -> tuple[set[tuple[str, str]], list[str]]:
    """Return the (workspace prefix, recorded prefix) rewrites an accepted build gave its compilers."""
    database = receipt.get("native_compile_database")
    if not isinstance(database, Mapping):
        return set(), []
    size = safe_path(run_root, database["path"]).lstat().st_size
    if size > maximum:
        return set(), ["source_path_maps_unavailable: native compile database exceeds the input limit"]
    path = _verify(run_root, {**database, "size_bytes": size}, "native compile database")
    maps = set()
    for entry in json.loads(path.read_text(encoding="utf-8"))["entries"]:
        for argument in entry["arguments"]:
            option = next((item for item in _PREFIX_MAP_OPTIONS if argument.startswith(item)), None)
            if option is None:
                continue
            old, separator, new = argument[len(option):].partition("=")
            old, new = old.rstrip("/"), new.rstrip("/")
            if (separator and (old + "/").startswith(_WORKSPACE_BUILD_ROOT + "/")
                    and new.startswith("/") and not new.startswith("//")
                    and posixpath.normpath(old) == old and posixpath.normpath(new) == new):
                maps.add((old, new))
    return maps, []


def _accepted_inputs(unit: UnitContext, settings: Mapping[str, Any]) -> dict[str, Any]:
    accepted = _read_catalog(unit.job.run_root)
    if accepted.get("source_fingerprint") != unit.job.source_fingerprint:
        raise ValueError("accepted artifact catalog belongs to another target snapshot")
    upstream = accepted.get("index_manifest")
    if not isinstance(upstream, Mapping):
        raise ValueError("accepted artifact catalog has no index manifest")
    manifest_path = _verify(unit.job.run_root, upstream, "accepted artifact manifest")
    manifest, _ = load_verified_manifest(unit.job.run_root, manifest_path, upstream["sha256"])
    if manifest["run_id"] != unit.job.run_id or manifest["target_snapshot"] != unit.job.source_fingerprint:
        raise ValueError("accepted artifact manifest belongs to another run or target")
    refs = {item["canonical_identity"]: dict(item) for item in accepted.get("target_artifacts", ())
            if isinstance(item, Mapping) and "canonical_identity" in item}
    language_sha = None
    build_images = {}
    path_maps: set[tuple[str, str]] = set()
    map_gaps: list[str] = []
    if _has_language_build(unit.job.run_root):
        language = _read_language_build(unit.job.run_root)
        language_sha = language["language_build_handoff_sha256"]
        if (language.get("source_fingerprint") != unit.job.source_fingerprint
                or language_sha != accepted.get("language_build_handoff_sha256")):
            raise ValueError("artifact catalog and accepted language-build metadata differ")
        for receipt in language.get("receipts", ()):
            if not isinstance(receipt, Mapping) or not build_succeeded(receipt):
                continue
            if not receipt.get("artifacts"):
                continue
            image = _producer_image(receipt)
            receipt_maps, receipt_gaps = _source_path_maps(
                unit.job.run_root, receipt, settings["reader"]["max_input_bytes"])
            path_maps |= receipt_maps
            map_gaps.extend(receipt_gaps)
            for item in receipt.get("artifacts", ()):
                logical = canonical_artifact_identity(
                    unit.job.source_fingerprint, str(receipt["build_unit_id"]), item)
                if logical.value in build_images and build_images[logical.value] != image:
                    raise FrameworkIntegrityError("accepted artifact has conflicting build image identities")
                build_images[logical.value] = image
                refs[logical.value] = {**item, "canonical_identity": logical.value}
    candidates = []
    seen_artifacts = set()
    excluded_resource_paths: set[str] = set()
    for item in accepted.get("target_artifacts", ()):
        if isinstance(item, Mapping) and _is_non_symbol_resource_or_archive(item):
            for key in ("workspace_path", "target_relative_path"):
                val = item.get(key)
                if isinstance(val, str) and val:
                    excluded_resource_paths.add(val)
    raw_gaps = [*(gap_reason_text(g) for g in accepted.get("gaps", ())), *map_gaps]
    if len(path_maps) > _MAX_SOURCE_PATH_MAPS:
        raw_gaps.append("source_path_maps_unavailable: too many distinct compiler prefix maps")
        path_maps = set()
    limit = settings["max_artifacts"]
    scan_limit = max(limit * 8, 16_384) + 1
    exceeded = False
    for shard in manifest["indexes"]:
        if shard["name"] != "artifacts" or not shard.get("shard_id", "").startswith("catalog-"):
            continue
        with closing(open_shard(unit.job.run_root, shard)) as db:
            kinds = sorted(kind.value for kind in _ARTIFACT_KINDS)
            excluded_kinds = sorted(_NON_SYMBOL_ARTIFACT_KINDS)
            rows = db.execute(
                "SELECT identity, kind, payload_json FROM entities WHERE kind IN ("
                + ",".join("?" for _ in kinds)
                + ") AND COALESCE(json_extract(payload_json, '$.kind'), '') NOT IN ("
                + ",".join("?" for _ in excluded_kinds)
                + ") ORDER BY identity LIMIT ?",
                (*kinds, *excluded_kinds, scan_limit)).fetchall()
        if len(rows) >= scan_limit:
            exceeded = True
            rows = rows[:scan_limit - 1]
        for logical_id, kind, payload_json in rows:
            if logical_id in seen_artifacts:
                continue
            seen_artifacts.add(logical_id)
            payload = json.loads(payload_json)
            if _is_non_symbol_resource_or_archive(payload, refs.get(logical_id), kind):
                for doc in (payload, refs.get(logical_id)):
                    if isinstance(doc, Mapping):
                        for key in ("workspace_path", "target_relative_path"):
                            val = doc.get(key)
                            if isinstance(val, str) and val:
                                excluded_resource_paths.add(val)
                continue
            size = payload.get("size_bytes")
            candidates.append((_artifact_priority(payload.get("kind"), kind),
                               -size if type(size) is int else 0, logical_id, payload))
    excluded_delivery_gaps = {
        f"{rel}: target artifact delivery status is unknown" for rel in excluded_resource_paths
    }
    gaps = [g for g in raw_gaps if g not in excluded_delivery_gaps]
    # The largest program of a class goes first: it is the one a job-wide record limit must not drop.
    candidates.sort(key=lambda item: item[:3])
    if len(candidates) > limit or exceeded:
        gaps.append("max_artifacts: accepted artifact catalog exceeded configured limit")
        candidates = candidates[:limit]
    artifacts = []
    for _priority, _size, logical_id, payload in candidates:
        ref = refs.get(logical_id)
        if ref is None and isinstance(payload, Mapping) and payload.get("path"):
            ref = dict(payload)
        if ref is not None and (
                ref.get("sha256") != payload.get("sha256")
                or ref.get("size_bytes") != payload.get("size_bytes")):
            raise ValueError("accepted artifact reference does not match catalog identity")
        artifacts.append({"artifact_identity": logical_id, "kind": payload.get("kind"),
                          "reference": ref, "build_image": build_images.get(logical_id)})
    if not artifacts:
        gaps.append("accepted_artifacts_unavailable: no native artifact catalog entries")
    return {"artifacts": artifacts, "gaps": sorted(set(gaps)),
            "upstream_manifest": dict(upstream),
            "artifact_handoff_sha256": accepted["handoff_sha256"],
            "language_build_handoff_sha256": language_sha,
            "source_path_maps": [list(item) for item in sorted(path_maps)]}


def _producer_image(receipt):
    from appsec_review.jobs.job_language_build import windows
    from appsec_review.jobs.windows_script_receipts import is_windows_script_receipt
    if is_windows_script_receipt(receipt):
        return {key: receipt["image"][key] for key in ("image_id", "executor_kind")}
    if windows.is_windows(receipt):
        windows.validate_image(receipt)
        return {key: receipt["image"][key] for key in ("image_id", "user", "executor_kind")}
    return build_image_identity(receipt.get("image"))


def _reader_build_image(producer):
    # ContainerExporter always runs a Linux reader. Windows bytes go to the pinned catalog reader.
    return None if producer and producer.get("executor_kind") == "windows-container" else producer


def _decision(unit: UnitContext, reader_identity: str, *, production: bool) -> Mapping[str, Any]:
    started = time.monotonic()
    with _run_validation_scope(unit.job.run_root):
        settings = parse_debug_symbol_settings(unit.job.config.settings)
        inputs = _accepted_inputs(unit, settings)
        target = CompilerTarget(settings["compiler_target"])
        document = {"schema": DECISION_SCHEMA, "compiler_target": target.value,
                    "selected_lane": selected_path(target), "source_fingerprint": unit.job.source_fingerprint,
                    "reader_identity": reader_identity, "settings": settings,
                    "execution": execution_plan(unit.job.repository_root, unit.job.run_root)
                    if production else None, **inputs}
        document["input_fingerprint"] = _digest(document)
        identity = _artifact(unit, DEBUG_TARGET_DECISION, "decision.json", document)
    _emit(unit, "DEBUG_SYMBOL_TARGET_SELECTED", target=target.value, lane=selected_path(target),
          started=started, artifact_count=len(inputs["artifacts"]), gap_count=len(inputs["gaps"]))
    return {"artifact": identity, "input_fingerprint": document["input_fingerprint"],
            "compiler_target": target.value, "selected_lane": selected_path(target),
            "terminal_status": "SUCCEEDED"}


def _read_decision(unit: UnitContext, reader_identity: str) -> dict[str, Any]:
    output = unit.output("decide.target")
    path = _verify(unit.job.run_root, output["artifact"], "debug-symbol decision")
    decision = json.loads(path.read_text(encoding="utf-8"))
    body = {key: value for key, value in decision.items() if key != "input_fingerprint"}
    settings = parse_debug_symbol_settings(unit.job.config.settings)
    if (decision.get("schema") != DECISION_SCHEMA or _digest(body) != decision.get("input_fingerprint")
            or output["input_fingerprint"] != decision["input_fingerprint"]
            or decision["settings"] != settings or decision["reader_identity"] != reader_identity
            or decision["source_fingerprint"] != unit.job.source_fingerprint
            or decision["selected_lane"] != selected_path(CompilerTarget(settings["compiler_target"]))):
        raise ValueError("debug-symbol decision does not match immutable inputs")
    if (decision.get("execution") is not None
            and decision["execution"] != execution_plan(
                unit.job.repository_root, unit.job.run_root)):
        raise FrameworkIntegrityError("debug-symbol execution plan differs from frozen decision")
    return decision


def _probe(root: Path, artifact: Mapping[str, Any], maximum: int) -> dict[str, Any]:
    ref = artifact.get("reference")
    value = {"artifact_identity": artifact["artifact_identity"], "expected": ref}
    is_debug = artifact.get("kind") in _DEBUG_KINDS
    try:
        if not isinstance(ref, Mapping):
            raise ValueError("accepted object reference unavailable")
        try:
            path = safe_path(root, ref["path"])
        except (KeyError, TypeError, ValueError) as exc:
            raise FrameworkIntegrityError("binary/debug artifact reference is invalid") from exc
        st = path.stat()
        size = st.st_size
        if size > maximum:
            value["observed"] = {"size_bytes": size, "error": "max_input_bytes"}
            return {**artifact, "probe": value, "is_debug": is_debug, "gap": "max_input_bytes"}
        value["observed"] = {"sha256": _file_digest(root, path, st=st), "size_bytes": size}
        _verify(root, ref, "binary/debug artifact", maximum)
        with path.open("rb") as stream:
            header = stream.read(64)
        debug = header.startswith(b"Microsoft C/C++ MSF") or is_debug
        ref_rel = str((ref or {}).get("workspace_path") or (ref or {}).get("path") or "").lower()
        not_applicable = (
            not debug
            and (
                _is_non_symbol_resource_or_archive(artifact, ref)
                or header.startswith((b"!<arch>\n", b"!<thin>\n", b"!<baf>\n"))
                or (
                    not _is_deliverable_artifact(artifact.get("kind"))
                    and not _is_object_artifact(artifact.get("kind"))
                    and header.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"))
                )
                or (
                    artifact.get("kind") == "library"
                    and ref_rel.endswith((".a", ".rlib"))
                    and not header.startswith((b"\x7fELF", b"MZ"))
                )
            )
        )
        probed = {**artifact, "probe": value, "path": path, "is_debug": debug}
        if not_applicable:
            probed["is_not_applicable"] = True
        return probed
    except FrameworkIntegrityError:
        raise
    except (OSError, KeyError, TypeError, ValueError):
        value.setdefault("observed", {"error": "artifact_integrity_unavailable"})
        return {**artifact, "probe": value, "is_debug": is_debug, "gap": "artifact_integrity_unavailable"}


def _private_text(value: str) -> str:
    if ("/" in value or "\\" in value) and _PRIVATE_PATH_RE.search(value) is not None:
        return "source-name-sha256:" + hashlib.sha256(value.encode()).hexdigest()
    return value


@lru_cache(maxsize=2048)
def _is_path_like_key(key_str: str) -> bool:
    low = key_str.lower()
    return low in _EXACT_FILE_KEYS or any(part in low for part in _PATH_KEY_SUBSTRINGS)


def _approved_data(value: Any, *, depth: int = 0) -> Any:
    if depth > 16:
        raise ValueError("normalized debug-symbol metadata exceeds depth limit")
    if isinstance(value, Mapping):
        output = {}
        for key, child in value.items():
            key_str = key if type(key) is str else str(key)
            if _is_path_like_key(key_str):
                output[key_str + "_sha256"] = _digest(child)
            else:
                output[_private_text(key_str)] = _approved_data(child, depth=depth + 1)
        return output
    if isinstance(value, (tuple, list)):
        return [_approved_data(child, depth=depth + 1) for child in value]
    return _private_text(value) if isinstance(value, str) else value


class _Sources:
    """Resolve checksums against bounded accepted indices, never a recorded source path."""

    def __init__(self, unit: UnitContext, decision: Mapping[str, Any],
                 prior: Mapping[str, Any] | None = None):
        self.unit = unit
        self.maximum = min(decision["settings"]["reader"]["max_input_bytes"], 16 * 1024 * 1024)
        self.limit = decision["settings"]["reader"]["max_records"]
        self.path_maps = tuple((old, new) for old, new in decision.get("source_path_maps", ()))
        self.rows = []
        self.cache = {}
        self.cache_bytes = 0
        self.checksum_cache = {}
        self.by_path = {}
        self.by_sha256 = {}
        self.sqlite_misses = set()
        self.line_offsets = {}
        self.line_offset_bytes = 0
        self.gaps = []
        if prior is None:
            prior, _ = load_verified_manifest(
                unit.job.run_root, unit.job.run_root / decision["upstream_manifest"]["path"],
                decision["upstream_manifest"]["sha256"])
        if (prior["run_id"] != unit.job.run_id
                or prior["target_snapshot"] != unit.job.source_fingerprint):
            raise FrameworkIntegrityError("accepted source manifest belongs to another run or target")
        seen = set()
        for shard in prior["indexes"]:
            if shard["name"] != "source":
                continue
            with closing(open_shard(unit.job.run_root, shard)) as db:
                rows = db.execute(
                    "SELECT e.identity,l.path,l.file_sha256,e.payload_json "
                    "FROM entities e JOIN locations l ON e.identity=l.entity_id "
                    "WHERE e.kind=? ORDER BY e.identity LIMIT ?",
                    (EntityKind.SOURCE_FILE.value, self.limit + 1)).fetchall()
            for identity, source_path, digest, payload in rows:
                if identity not in seen and len(self.rows) >= self.limit:
                    self.gaps.append("source_inventory_limit")
                    break
                if identity not in seen and len(self.rows) < self.limit:
                    logical = LogicalIdentity.parse(identity)
                    expected = LogicalIdentity.derive(EntityKind.SOURCE_FILE, unit.job.source_fingerprint,
                                                       {"path": source_path, "sha256": digest})
                    if logical != expected:
                        continue
                    seen.add(identity)
                    self.rows.append({"identity": identity, "path": source_path, "sha256": digest,
                                      "payload": json.loads(payload), "shard": shard})
                    self.by_path.setdefault(source_path, []).append(self.rows[-1])
                    self.by_sha256.setdefault(digest, []).append(self.rows[-1])
            if self.gaps:
                break
        if not self.gaps:
            target_only_paths = {
                row["path"] for row in self.rows if not row["path"].startswith("@generated/")
            }
            seen_generated_canonical: set[str] = set()
            for row in self.rows:
                if not row["path"].startswith("@generated/"):
                    continue
                canonical_ref = row["payload"].get("canonical_artifact_identity")
                if isinstance(canonical_ref, str) and canonical_ref:
                    seen_generated_canonical.add(canonical_ref)
                raw_ws = row["payload"].get("workspace_path")
                if isinstance(raw_ws, str) and raw_ws:
                    try:
                        ws_alias = normalize_relative_path(raw_ws)
                    except (TypeError, ValueError):
                        ws_alias = None
                    if ws_alias and ws_alias not in target_only_paths:
                        self.by_path.setdefault(ws_alias, []).append(row)
            self._load_generated_sources(
                prior, decision, target_only_paths, set(self.by_sha256), seen_generated_canonical,
            )

    def _load_generated_sources(
        self,
        prior: Mapping[str, Any],
        decision: Mapping[str, Any],
        target_paths: set[str],
        target_digests: set[str],
        seen_canonical: set[str] | None = None,
    ) -> None:
        catalog_generated: dict[str, Mapping[str, Any]] = {}
        gen_kinds = sorted(_GENERATED_SOURCE_KINDS)
        for shard in prior["indexes"]:
            if shard["name"] != "artifacts" or not shard.get("shard_id", "").startswith("catalog-"):
                continue
            with closing(open_shard(self.unit.job.run_root, shard)) as db:
                rows = db.execute(
                    "SELECT identity, payload_json FROM entities WHERE COALESCE(json_extract(payload_json, '$.kind'), '') IN ("
                    + ",".join("?" for _ in gen_kinds)
                    + ") ORDER BY identity LIMIT ?",
                    (*gen_kinds, self.limit + 1),
                ).fetchall()
            for identity, payload_json in rows:
                parsed = json.loads(payload_json)
                if isinstance(parsed, Mapping):
                    catalog_generated[identity] = parsed
        candidates: list[tuple[str, Mapping[str, Any], str | None]] = []
        if decision.get("language_build_handoff_sha256"):
            if _has_language_build(self.unit.job.run_root):
                language = _read_language_build(self.unit.job.run_root)
                for receipt in language.get("receipts", ()):
                    if not isinstance(receipt, Mapping) or not build_succeeded(receipt):
                        continue
                    for item in receipt.get("artifacts", ()):
                        if not isinstance(item, Mapping) or item.get("kind") not in _GENERATED_SOURCE_KINDS:
                            continue
                        canonical_id = canonical_artifact_identity(
                            self.unit.job.source_fingerprint, str(receipt["build_unit_id"]), item,
                        ).value
                        rel_target = canonical_id if canonical_id in catalog_generated else None
                        candidates.append((canonical_id, item, rel_target))
        for canonical_id in sorted(catalog_generated):
            candidates.append((canonical_id, catalog_generated[canonical_id], canonical_id))
        seen_canonical = set() if seen_canonical is None else set(seen_canonical)
        for canonical_id, raw, rel_target in candidates:
            if canonical_id in seen_canonical:
                continue
            seen_canonical.add(canonical_id)
            if (raw.get("kind") not in _GENERATED_SOURCE_KINDS
                    or raw.get("artifact_origin") not in _GENERATED_ARTIFACT_ORIGINS
                    or not source_in_scope(raw)):
                continue
            digest = str(raw.get("sha256", "")).lower()
            size_bytes = raw.get("size_bytes")
            if (re.fullmatch(r"[0-9a-f]{64}", digest) is None
                    or type(size_bytes) is not int
                    or not 0 <= size_bytes <= self.maximum):
                continue
            raw_ws = raw.get("workspace_path") or raw.get("path", "")
            try:
                workspace_path = normalize_relative_path(str(raw_ws))
                logical_path = generated_path(canonical_id, workspace_path)
            except (TypeError, ValueError):
                continue
            if len(self.rows) >= self.limit:
                self.gaps.append("source_inventory_limit")
                break
            source_id = LogicalIdentity.derive(
                EntityKind.SOURCE_FILE, self.unit.job.source_fingerprint,
                {"path": logical_path, "sha256": digest},
            ).value
            backing_path = raw.get("artifact_path")
            if not backing_path and raw.get("workspace_path") and isinstance(raw.get("path"), str):
                backing_path = raw.get("path")
            entry = {
                "identity": source_id,
                "path": logical_path,
                "workspace_path": workspace_path,
                "sha256": digest,
                "size_bytes": size_bytes,
                "artifact_path": backing_path,
                "payload": {},
                "generated": True,
                "relation_target_identity": rel_target,
            }
            self.rows.append(entry)
            self.by_path.setdefault(logical_path, []).append(entry)
            if workspace_path not in target_paths:
                self.by_path.setdefault(workspace_path, []).append(entry)
            if digest not in target_digests:
                self.by_sha256.setdefault(digest, []).append(entry)

    def _bytes(self, row: Mapping[str, Any]) -> bytes:
        digest = row["sha256"]
        if digest in self.cache:
            data = self.cache.pop(digest)
            self.cache[digest] = data
            return data
        root = self.unit.job.run_root
        if row.get("generated") and isinstance(row.get("artifact_path"), str) and row["artifact_path"]:
            alt = safe_path(root, row["artifact_path"])
            if not alt.is_file() or alt.stat().st_size > self.maximum:
                raise ValueError("accepted generated source unavailable")
            data = alt.read_bytes()
        elif row.get("generated"):
            raise ValueError("accepted generated source bytes unavailable")
        elif "source_backing" in row["payload"]:
            from appsec_review.retrieval.source_resolution import read_source_bytes
            data = read_source_bytes(
                root, root, target_snapshot=self.unit.job.source_fingerprint, path=row["path"],
                sha256=digest, native={"source_domain": "generated",
                                       "source_backing": row["payload"]["source_backing"]},
                limit=self.maximum)
        else:
            # Full source text is run-owned evidence only if its reconstructed bytes match the
            # accepted file checksum. Truncated text or newline conversion cannot establish this;
            # when a target checkout is present (e.g. >128 KiB C sources whose catalog text was
            # truncated), read hash-verified bytes from target_root.
            identity_key = row["identity"]
            if identity_key in self.sqlite_misses:
                data = b""
            else:
                with closing(open_shard(root, row["shard"])) as db:
                    text = db.execute("SELECT text FROM entities WHERE identity=?", (identity_key,)).fetchone()[0]
                data = text.encode("utf-8")
                if len(data) > self.maximum or hashlib.sha256(data).hexdigest() != digest:
                    self.sqlite_misses.add(identity_key)
                    data = b""
            target_root = getattr(self.unit.job, "target_root", None)
            if not data and isinstance(target_root, Path):
                from appsec_review.retrieval.source_resolution import read_source_bytes
                data = read_source_bytes(
                    root, target_root, target_snapshot=self.unit.job.source_fingerprint,
                    path=row["path"], sha256=digest, limit=self.maximum)
        if row.get("generated") and "size_bytes" in row and len(data) != row["size_bytes"]:
            raise ValueError("accepted generated source size mismatch")
        if len(data) > self.maximum or hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("accepted source bytes unavailable or changed")
        if len(data) <= self.maximum:
            cache_bytes = getattr(self, "cache_bytes", None)
            if cache_bytes is None:
                cache_bytes = sum(len(item) for item in self.cache.values())
            while self.cache and cache_bytes + len(data) > self.maximum:
                evicted = self.cache.pop(next(iter(self.cache)))
                cache_bytes -= len(evicted)
            self.cache[digest] = data
            self.cache_bytes = cache_bytes + len(data)
        return data

    def _line_table(self, digest: str, data: bytes) -> array[int] | None:
        if digest in self.line_offsets:
            offsets = self.line_offsets.pop(digest)
            self.line_offsets[digest] = offsets
            return offsets
        offsets = array("Q", [0])
        for match in re.finditer(rb"\r\n|\r|\n", data):
            offsets.append(match.end())
            if len(offsets) * offsets.itemsize > self.maximum:
                return None
        if offsets[-1] != len(data):
            offsets.append(len(data))
        size = len(offsets) * offsets.itemsize
        if size > self.maximum:
            return None
        while self.line_offsets and self.line_offset_bytes + size > self.maximum:
            evicted = self.line_offsets.pop(next(iter(self.line_offsets)))
            self.line_offset_bytes -= len(evicted) * evicted.itemsize
        self.line_offsets[digest] = offsets
        self.line_offset_bytes += size
        return offsets

    def _bind_row(self, row: Mapping[str, Any], data: bytes, span,
                  source_mapping: str) -> tuple[Mapping[str, Any] | None, str | None]:
        offsets = self._line_table(row["sha256"], data)
        if offsets is None:
            return None, "source_line_offset_bound"
        if not 1 <= span.line < len(offsets):
            return None, "source_line_out_of_bounds"
        start, end = offsets[span.line - 1], offsets[span.line]
        if span.column > len(data[start:end].rstrip(b"\r\n")) + 1:
            return None, "source_line_out_of_bounds"
        return {**row, "start_byte": start, "end_byte": end, "source_mapping": source_mapping}, None

    def _workspace_relative_paths(self, recorded: str) -> list[str]:
        """List the workspace paths a recorded path can stand for, undoing compiler prefix maps."""
        absolute = [recorded, *(
            old + recorded[len(new):] for old, new in self.path_maps if recorded.startswith(new + "/")
        )]
        prefix = _WORKSPACE_BUILD_ROOT + "/"
        return sorted({path[len(prefix):] for path in absolute if path.startswith(prefix)})

    def _resolve_workspace_path(
        self, span, comp_dir: str | None = None,
    ) -> tuple[Mapping[str, Any] | None, str | None]:
        if (not isinstance(span.path, str) or not span.path
                or "\x00" in span.path or "\\" in span.path
                or re.match(r"^[A-Za-z]:", span.path) is not None):
            return None, "source_mapping_unverified: external source path"
        candidate = span.path
        if not candidate.startswith("/"):
            if (isinstance(comp_dir, str) and comp_dir.startswith("/")
                    and not comp_dir.startswith("//")
                    and "\x00" not in comp_dir and "\\" not in comp_dir):
                candidate = comp_dir.rstrip("/") + "/" + candidate
            else:
                return None, "source_mapping_unverified: checksum unavailable"
        elif candidate.startswith("//"):
            return None, "source_mapping_unverified: external source path"
        normalized = posixpath.normpath(candidate)
        relative_paths = self._workspace_relative_paths(normalized)
        if not relative_paths:
            if any(normalized == root or normalized.startswith(root + "/")
                   for root in _CONTAINER_SYSTEM_ROOTS):
                return None, None
            return None, "source_mapping_unverified: external source path"
        if type(span.line) is not int or span.line < 1:
            return None, "source_line_out_of_bounds"
        if type(span.column) is not int or span.column < 0:
            return None, "source_line_out_of_bounds"
        matches = {row["identity"]: row for relative in relative_paths
                   for row in self.by_path.get(relative, ())}
        if not matches:
            return None, "source_mapping_unverified: workspace source unavailable"
        if len(matches) > 1:
            return None, "source_path_ambiguous"
        row = next(iter(matches.values()))
        try:
            data = self._bytes(row)
        except (OSError, ValueError):
            return None, "source_mapping_unverified: workspace source unavailable"
        return self._bind_row(row, data, span, "workspace-verified")

    def resolve(
        self, span, *, allow_workspace_path: bool = False, comp_dir: str | None = None,
    ) -> tuple[Mapping[str, Any] | None, str | None]:
        if self.gaps:
            return None, self.gaps[0]
        if not span.checksum and not span.checksum_kind:
            if not allow_workspace_path:
                return None, "source_mapping_unverified: checksum unavailable"
            return self._resolve_workspace_path(span, comp_dir=comp_dir)
        if not span.checksum or not span.checksum_kind:
            return None, "source_mapping_unverified: checksum unavailable"
        if not isinstance(span.checksum, str) or not isinstance(span.checksum_kind, str):
            return None, "source_checksum_invalid"
        algorithm = span.checksum_kind.lower().replace("-", "")
        if algorithm not in {"sha256", "md5"}:
            return None, "source_checksum_algorithm_unsupported"
        expected_length = 64 if algorithm == "sha256" else 32
        if re.fullmatch(r"[0-9a-fA-F]{" + str(expected_length) + "}", span.checksum) is None:
            return None, "source_checksum_invalid"
        recorded = span.path.replace("\\", "/")
        candidates = {}
        if algorithm == "sha256":
            for row in self.by_sha256.get(span.checksum.lower(), ()):
                candidates[row["identity"]] = row
        search_paths = [recorded]
        if (not recorded.startswith("/") and not re.match(r"^[A-Za-z]:", recorded)
                and isinstance(comp_dir, str) and comp_dir):
            search_paths.append(comp_dir.replace("\\", "/").rstrip("/") + "/" + recorded)
        for candidate_path in search_paths:
            for variant in (candidate_path, posixpath.normpath(candidate_path)):
                parts = [seg for seg in variant.split("/") if seg and seg != "."]
                for position in range(len(parts)):
                    for row in self.by_path.get("/".join(parts[position:]), ()):
                        candidates[row["identity"]] = row
        matched = []
        for identity in sorted(candidates):
            row = candidates[identity]
            try:
                data = self._bytes(row)
            except (OSError, ValueError):
                continue
            checksum_cache = getattr(self, "checksum_cache", None)
            if checksum_cache is None:
                self.checksum_cache = checksum_cache = {}
            ck_key = (algorithm, row["sha256"])
            actual_digest = checksum_cache.get(ck_key)
            if actual_digest is None:
                actual_digest = (
                    row["sha256"] if algorithm == "sha256"
                    else hashlib.new(algorithm, data, usedforsecurity=False).hexdigest()
                )
                if len(checksum_cache) < 65536:
                    checksum_cache[ck_key] = actual_digest
            if actual_digest != span.checksum.lower():
                continue
            bound, bound_gap = self._bind_row(row, data, span, "checksum-verified")
            if bound_gap == "source_line_offset_bound":
                return None, bound_gap
            if bound is None:
                continue
            matched.append(bound)
            if len(matched) > 1:
                return None, "source_checksum_ambiguous"
        if len(matched) != 1:
            return None, "source_checksum_ambiguous" if matched else "source_checksum_unverified"
        return matched[0], None


def _allows_linux_workspace_mapping(artifact: Mapping[str, Any]) -> bool:
    ref = artifact.get("reference")
    return (isinstance(ref, Mapping) and ref.get("artifact_origin") in _RUN_OWNED_ARTIFACT_ORIGINS
            and (artifact.get("build_image") or {}).get("executor_kind") != "windows-container")


def _record_comp_dir(record) -> str | None:
    if isinstance(record.data, Mapping):
        raw = record.data.get("compilation_directory") or record.data.get("comp_dir")
        if isinstance(raw, str) and raw:
            return raw
    return None


def _cu_inferred_comp_dir(record) -> str | None:
    if record.kind is not RecordKind.COMPILATION_UNIT or record.source is None:
        return None
    path = record.source.path
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        return None
    if "/../" in path:
        return path.split("/../", 1)[0] or "/"
    if "/./" in path:
        return path.split("/./", 1)[0] or "/"
    return posixpath.dirname(path) or "/"


def _effective_comp_dir(record, records_by_key: Mapping[str, Any]) -> str | None:
    direct = _record_comp_dir(record)
    if direct is not None:
        return direct
    seen = {record.key}
    parent_key = record.parent_key
    while parent_key is not None and parent_key not in seen:
        seen.add(parent_key)
        parent = records_by_key.get(parent_key)
        if parent is None:
            break
        inherited = _record_comp_dir(parent)
        if inherited is not None:
            return inherited
        inferred = _cu_inferred_comp_dir(parent)
        if inferred is not None:
            return inferred
        parent_key = parent.parent_key
    return None


def _normalize(builder: IndexBuilder, artifact: Mapping[str, Any], debug: Mapping[str, Any] | None,
               extraction: Extraction, unit: UnitContext, target: str, sources: _Sources,
               reader_executions=(), *,
               prebound_sources: Mapping[str, Mapping[str, Any] | None] | None = None,
               precomputed_source_gaps: list[str] | tuple[str, ...] = ()) -> list[str]:
    ref = artifact["reference"]
    debug_ref = debug["reference"] if debug else ref
    allow_workspace_path = _allows_linux_workspace_mapping(artifact) and (
        debug is None or _allows_linux_workspace_mapping(debug)
    )
    records_by_key = {}
    for record in extraction.records:
        if record.key in records_by_key:
            raise ValueError("duplicate native debug-symbol record key")
        records_by_key[record.key] = record
    identities = {}
    source_bindings = {}
    gaps = [_private_text(gap) for gap in extraction.gaps]
    if precomputed_source_gaps:
        gaps.extend(precomputed_source_gaps)
    for record in extraction.records:
        if prebound_sources is not None and record.key in prebound_sources:
            binding = prebound_sources[record.key]
            gap = None
        else:
            comp_dir = _effective_comp_dir(record, records_by_key)
            binding, gap = (
                sources.resolve(record.source, allow_workspace_path=allow_workspace_path, comp_dir=comp_dir)
                if record.source is not None else (None, None)
            )
        source_bindings[record.key] = binding
        if gap:
            gaps.append(gap)
        kind = (EntityKind.SOURCE_SPAN if record.kind is RecordKind.SOURCE_RANGE and binding
                else _RECORD_KINDS[record.kind])
        identities[record.key] = LogicalIdentity.derive(
            kind, unit.job.source_fingerprint, {
                "compiler_target": target, "artifact_identity": artifact["artifact_identity"],
                "record_fingerprint": record_fingerprint(ref["sha256"], debug_ref["sha256"], record.key),
                "record_kind": record.kind.value})
    ref_copy = dict(ref)
    debug_ref_copy = dict(debug_ref)
    execution_refs = [item["execution"] for item in reader_executions if "execution" in item]
    reader_id_text = _private_text(extraction.producer or READER_IDENTITY)
    windows_image = (
        artifact["build_image"]
        if (artifact.get("build_image") or {}).get("executor_kind") == "windows-container"
        else None
    )
    for record in extraction.records:
        data = dict(_approved_data(record.data)) if record.data else {}
        # A reader's recorded path or asserted identity cannot create accepted source authority.
        for key in ("source_identity", "location", "evidence", "artifact_identity"):
            data.pop(key, None)
        is_source_range = record.kind is RecordKind.SOURCE_RANGE
        if is_source_range:
            data.pop("source_binding_sha256", None)
            data.pop("address_kind", None)
        payload = {
            **data,
            "record_kind": record.kind.value,
            "artifact_identity": artifact["artifact_identity"],
            "artifact_sha256": ref["sha256"],
            "debug_sha256": debug_ref["sha256"],
            "compiler_target": target,
            "address_ranges": [{"start": interval.start, "end": interval.end} for interval in record.ranges],
            "native_key": _private_text(record.key),
            "parent_key": _private_text(record.parent_key) if record.parent_key else None,
        }
        if not is_source_range:
            payload["reader_identity"] = reader_id_text
            payload["evidence"] = ref_copy
            payload["debug_evidence"] = debug_ref_copy
            payload["reader_executions"] = execution_refs
        if windows_image is not None:
            payload["producer_image"] = windows_image
        binding = source_bindings[record.key]
        location = None
        source_mapping = binding.get("source_mapping", "checksum-verified") if binding else "unverified"
        if record.source is not None:
            source = record.source
            payload.update({"source_name_sha256": hashlib.sha256(source.path.encode()).hexdigest(),
                            "line": source.line, "source_mapping": source_mapping})
            if not is_source_range:
                payload["column"] = source.column
                payload["end_line"] = source.line
            elif source.column:
                payload["column"] = source.column
            if binding:
                payload.update({"source_identity": binding["identity"], "source_path": binding["path"]})
                if not (binding.get("generated") and "source_backing" not in binding["payload"]):
                    from appsec_review.retrieval.model import SourceLocation
                    location = SourceLocation(
                        unit.job.source_fingerprint, binding["path"], binding["sha256"],
                        binding["start_byte"], binding["end_byte"], source.line, source.line,
                        max(1, source.column), max(1, source.column),
                        {"artifact_identity": artifact["artifact_identity"], "checksum_kind": source.checksum_kind,
                         "source_mapping": source_mapping,
                         **({"source_domain": "generated", "source_backing": binding["payload"]["source_backing"]}
                            if "source_backing" in binding["payload"] else {})},
                        f"debug-symbol-{source_mapping}", 1.0)
        identity = identities[record.key]
        name = _private_text(record.name)
        if record.kind is RecordKind.COMPILATION_UNIT:
            name = binding["path"] if binding else "compilation-unit:" + hashlib.sha256(record.name.encode()).hexdigest()
        elif record.source is not None and record.name == record.source.path:
            name = binding["path"] if binding else "source-name-sha256:" + hashlib.sha256(record.name.encode()).hexdigest()
        builder.add_entity(EntityRecord(identity, _private_text(record.key), name, name, payload, location))
        builder.add_relation(RelationRecord(RelationKind.DERIVED_FROM, identity.value,
                            artifact["artifact_identity"], True, 1.0))
        if binding:
            relation_target = (binding.get("relation_target_identity")
                               if binding.get("generated") and "source_backing" not in binding["payload"]
                               else binding["identity"])
            if relation_target:
                builder.add_relation(RelationRecord(RelationKind.OBSERVED_AT, identity.value,
                                    relation_target, True, 1.0,
                                    payload={"checksum_kind": record.source.checksum_kind,
                                             "source_mapping": source_mapping}))
        if record.parent_key in identities:
            if not is_source_range:
                builder.add_relation(RelationRecord(RelationKind.CONTAINS, identities[record.parent_key].value,
                                    identity.value, True, 1.0))
        elif record.parent_key is not None:
            gaps.append("native_parent_unavailable")
    return sorted(set(gaps))


def _record_dict(record: Any) -> dict[str, Any]:
    src = record.source
    return {
        "key": record.key,
        "kind": record.kind.value,
        "name": record.name,
        "ranges": [{"start": iv.start, "end": iv.end} for iv in record.ranges],
        "source": (
            None
            if src is None
            else {
                "path": src.path,
                "line": src.line,
                "column": src.column,
                "checksum": src.checksum,
                "checksum_kind": src.checksum_kind,
            }
        ),
        "parent_key": record.parent_key,
        "data": dict(record.data) if record.data else {},
    }


def _encoded_utf8_len(value: Any) -> int:
    encoded = _COMPACT_SORTED_ENCODER.encode(value)
    return len(encoded) if encoded.isascii() else len(encoded.encode("utf-8"))


def _extraction_exceeds_output_bytes(result: Extraction, max_output_bytes: int) -> bool:
    total = 32 + _encoded_utf8_len(list(result.gaps)) + _encoded_utf8_len(result.producer) + 2
    if total > max_output_bytes:
        return True
    for idx, record in enumerate(result.records):
        if idx:
            total += 1
        total += _encoded_utf8_len(_record_dict(record))
        if total > max_output_bytes:
            return True
    return False


def _exceeds_lookup_rows(total: int) -> bool:
    try:
        check_lookup_rows(total)
        return False
    except LookupLimitError:
        return True


def _split_oversized_cu_group(
    members: list[Any],
    max_entities: int,
    record_costs: Mapping[str, int],
    by_key: Mapping[str, Any],
) -> list[tuple[list[Any], int]]:
    cu_root = members[0] if members and members[0].kind is RecordKind.COMPILATION_UNIT else None
    body = members[1:] if cu_root is not None else list(members)
    sym_keys = [item.key for item in body if item.kind is RecordKind.SYMBOL]
    sym_set = set(sym_keys)
    uf_parent = {key: key for key in sym_keys}

    def uf_find(key: str) -> str:
        root = key
        while uf_parent[root] != root:
            root = uf_parent[root]
        cur = key
        while cur != root:
            nxt = uf_parent[cur]
            uf_parent[cur] = root
            cur = nxt
        return root

    def uf_union(left: str, right: str) -> str:
        rl, rr = uf_find(left), uf_find(right)
        if rl != rr:
            uf_parent[rr] = rl
        return rl

    sym_intervals = sorted(
        (iv.start, iv.end, item.key)
        for item in body
        if item.kind is RecordKind.SYMBOL
        for iv in item.ranges
        if iv.start < iv.end
    )
    sym_starts = [entry[0] for entry in sym_intervals]
    sym_max_ends: list[int] = []
    running_end = -1
    for _s, end, _k in sym_intervals:
        if end > running_end:
            running_end = end
        sym_max_ends.append(running_end)

    assigned_sym: dict[str, str] = {}
    for item in body:
        if item.kind is RecordKind.SYMBOL:
            assigned_sym[item.key] = item.key
            continue
        cur = item
        visited = {cur.key}
        parent_sym: str | None = None
        while cur.parent_key is not None and cur.parent_key in by_key and cur.parent_key not in visited:
            visited.add(cur.parent_key)
            cur = by_key[cur.parent_key]
            if cur.key in sym_set:
                parent_sym = cur.key
                break
        if parent_sym is not None:
            assigned_sym[item.key] = parent_sym
            continue
        if item.kind is RecordKind.SOURCE_RANGE and sym_intervals:
            matched: list[str] = []
            for iv in item.ranges:
                hi = bisect.bisect_left(sym_starts, iv.end)
                idx = hi - 1
                while idx >= 0 and sym_max_ends[idx] > iv.start:
                    if sym_intervals[idx][1] > iv.start:
                        matched.append(sym_intervals[idx][2])
                    idx -= 1
            if matched:
                head = matched[0]
                for other in matched[1:]:
                    head = uf_union(head, other)
                assigned_sym[item.key] = head

    buckets: dict[str, list[Any]] = {}
    misc_items: list[Any] = []
    for item in body:
        target = assigned_sym.get(item.key)
        if target is not None:
            buckets.setdefault(uf_find(target), []).append(item)
        else:
            misc_items.append(item)

    sub_units: list[list[Any]] = [*buckets.values(), *([item] for item in misc_items)]
    prefix = [cu_root] if cu_root is not None and max_entities > 1 else []
    prefix_cost = sum(record_costs[item.key] for item in prefix)
    out: list[tuple[list[Any], int]] = []
    current = list(prefix)
    current_cost = prefix_cost

    def flush_current() -> None:
        nonlocal current, current_cost
        if len(current) > len(prefix) or (not sub_units and current):
            check_lookup_rows(current_cost)
            out.append((current, current_cost))
            current = list(prefix)
            current_cost = prefix_cost

    for unit_items in sub_units:
        unit_cost = sum(record_costs[item.key] for item in unit_items)
        if len(prefix) + len(unit_items) <= max_entities and not _exceeds_lookup_rows(prefix_cost + unit_cost):
            if len(current) > len(prefix) and (
                len(current) + len(unit_items) > max_entities
                or _exceeds_lookup_rows(current_cost + unit_cost)
            ):
                flush_current()
            current.extend(unit_items)
            current_cost += unit_cost
            continue
        flush_current()
        fn_non_lines = [item for item in unit_items if item.kind is not RecordKind.SOURCE_RANGE]
        fn_lines = [item for item in unit_items if item.kind is RecordKind.SOURCE_RANGE]
        fn_head = [*prefix, *fn_non_lines]
        fn_head_cost = sum(record_costs[item.key] for item in fn_head)
        if fn_lines and len(fn_head) < max_entities and not _exceeds_lookup_rows(fn_head_cost):
            slice_items = list(fn_head)
            slice_cost = fn_head_cost
            for line_item in fn_lines:
                lcost = record_costs[line_item.key]
                if len(slice_items) >= max_entities or _exceeds_lookup_rows(slice_cost + lcost):
                    check_lookup_rows(slice_cost)
                    out.append((slice_items, slice_cost))
                    slice_items = list(fn_head)
                    slice_cost = fn_head_cost
                slice_items.append(line_item)
                slice_cost += lcost
            if len(slice_items) > len(fn_head):
                check_lookup_rows(slice_cost)
                out.append((slice_items, slice_cost))
        else:
            linear = [*prefix, *unit_items] if not prefix else [cu_root, *unit_items]
            slice_items = []
            slice_cost = 0
            for elem in linear:
                ecost = record_costs[elem.key]
                if slice_items and (
                    len(slice_items) >= max_entities or _exceeds_lookup_rows(slice_cost + ecost)
                ):
                    check_lookup_rows(slice_cost)
                    out.append((slice_items, slice_cost))
                    slice_items = list(prefix) if elem.key not in {x.key for x in prefix} else []
                    slice_cost = sum(record_costs[x.key] for x in slice_items)
                slice_items.append(elem)
                slice_cost += ecost
            if slice_items:
                check_lookup_rows(slice_cost)
                out.append((slice_items, slice_cost))
    flush_current()
    return out


def _partition_extraction(
    extraction: Extraction,
    max_entities: int = _SHARD_MAX_ENTITIES,
    precomputed_costs: Mapping[str, int] | None = None,
) -> list[tuple[Extraction, int]]:
    records = extraction.records
    seen_keys: set[str] = set()
    record_costs: dict[str, int] = {}
    total_cost = 0
    for record in records:
        if record.key in seen_keys:
            raise ValueError("duplicate native debug-symbol record key")
        seen_keys.add(record.key)
        if precomputed_costs is not None and record.key in precomputed_costs:
            cost = precomputed_costs[record.key]
        elif not record.ranges:
            cost = 0
        else:
            cost = lookup_cost([{"start": value.start, "end": value.end} for value in record.ranges])
        check_lookup_rows(cost)
        record_costs[record.key] = cost
        total_cost += cost
    if len(records) <= max_entities and not _exceeds_lookup_rows(total_cost):
        return [(extraction, total_cost)]
    by_key = {record.key: record for record in records}

    def root_of(record) -> str:
        cur = record
        visited = {cur.key}
        while cur.parent_key is not None and cur.parent_key in by_key and cur.parent_key not in visited:
            visited.add(cur.parent_key)
            cur = by_key[cur.parent_key]
        return cur.key

    groups: dict[str, list[Any]] = {}
    standalone_lines: list[Any] = []
    cu_intervals: list[tuple[int, int, str]] = []
    for record in records:
        if record.kind is RecordKind.SOURCE_RANGE and record.parent_key is None:
            standalone_lines.append(record)
            continue
        rkey = root_of(record)
        groups.setdefault(rkey, []).append(record)
        for iv in record.ranges:
            if iv.start < iv.end:
                cu_intervals.append((iv.start, iv.end, rkey))
    cu_intervals.sort(key=lambda item: (item[0], item[1], item[2]))
    starts = [item[0] for item in cu_intervals]
    max_ends: list[int] = []
    running = -1
    for _start, end, _rkey in cu_intervals:
        if end > running:
            running = end
        max_ends.append(running)

    def find_overlapping_root(line_record) -> str | None:
        if not cu_intervals:
            return None
        for iv in line_record.ranges:
            hi = bisect.bisect_left(starts, iv.end)
            idx = hi - 1
            while idx >= 0 and max_ends[idx] > iv.start:
                if cu_intervals[idx][1] > iv.start:
                    return cu_intervals[idx][2]
                idx -= 1
        return None

    ordered_groups: list[list[Any]] = []
    group_index: dict[str, int] = {}
    for rkey, members in groups.items():
        group_index[rkey] = len(ordered_groups)
        ordered_groups.append(members)
    for line_record in standalone_lines:
        rkey = find_overlapping_root(line_record)
        if rkey is not None and rkey in group_index:
            ordered_groups[group_index[rkey]].append(line_record)
        else:
            ordered_groups.append([line_record])

    bounded_groups: list[tuple[list[Any], int]] = []
    for members in ordered_groups:
        g_cost = sum(record_costs[item.key] for item in members)
        if len(members) <= max_entities and not _exceeds_lookup_rows(g_cost):
            check_lookup_rows(g_cost)
            bounded_groups.append((members, g_cost))
            continue
        bounded_groups.extend(_split_oversized_cu_group(members, max_entities, record_costs, by_key))

    chunks: list[tuple[Extraction, int]] = []
    chunk_records: list[Any] = []
    chunk_keys: set[str] = set()
    chunk_cost = 0
    for members, _g_cost in bounded_groups:
        new_members = [item for item in members if item.key not in chunk_keys]
        new_cost = sum(record_costs[item.key] for item in new_members)
        if chunk_records and (
            len(chunk_records) + len(new_members) > max_entities
            or _exceeds_lookup_rows(chunk_cost + new_cost)
        ):
            chunks.append((Extraction(tuple(chunk_records), extraction.gaps, extraction.producer), chunk_cost))
            chunk_records = list(members)
            chunk_keys = {item.key for item in members}
            chunk_cost = sum(record_costs[item.key] for item in members)
            continue
        chunk_records.extend(new_members)
        chunk_keys.update(item.key for item in new_members)
        chunk_cost += new_cost
    if chunk_records:
        chunks.append((Extraction(tuple(chunk_records), extraction.gaps, extraction.producer), chunk_cost))
    return chunks


def _links_into_deliverables(
    run_root: Path,
    prior: Mapping[str, Any],
    probes: list[dict[str, Any]],
) -> dict[str, set[str]]:
    deliverable_ids = {
        item["artifact_identity"]
        for item in probes
        if not item.get("is_debug")
        and not item.get("is_not_applicable")
        and not item.get("gap")
        and _is_deliverable_artifact(item.get("kind"))
    }
    object_ids = {
        item["artifact_identity"]
        for item in probes
        if not item.get("is_debug")
        and not item.get("is_not_applicable")
        and _is_object_artifact(item.get("kind"))
    }
    if not deliverable_ids or not object_ids:
        return {}
    adj: dict[str, set[str]] = {}
    for shard in prior["indexes"]:
        if shard["name"] != "artifacts":
            continue
        with closing(open_shard(run_root, shard)) as db:
            rows = db.execute(
                "SELECT source_id, target_id FROM relations WHERE kind=? AND exact=1 AND ambiguity IS NULL",
                (RelationKind.LINKS_INTO.value,),
            ).fetchall()
        for source_id, target_id in rows:
            adj.setdefault(source_id, set()).add(target_id)
    if not adj:
        return {}
    linked: dict[str, set[str]] = {}
    for obj_id in object_ids:
        seen: set[str] = set()
        stack = [obj_id]
        while stack:
            cur = stack.pop()
            for nxt in adj.get(cur, ()):
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append(nxt)
        targets = seen & deliverable_ids
        if targets:
            linked[obj_id] = targets
    return linked


def _pdb_record_budgets(
    probes: list[dict[str, Any]], candidates: list[dict[str, Any]], settings: Mapping[str, Any],
    total: int,
) -> dict[tuple[str, str], int]:
    """Share the total record limit between the image and PDB pairs whose identities match.

    A quarter is split evenly and the rest by PDB size, so one large PDB cannot leave the pairs
    after it without any record. A share may exceed ``max_records``: such a PDB is indexed in
    batches.
    """
    from appsec_review.debug_symbols.readers import pairing_identity

    def identities(items, debug: bool) -> dict[str, tuple[tuple[bytes, int], int]]:
        found = {}
        for item in items:
            if item.get("gap") or item["reference"]["sha256"] in found:
                continue
            # An unreadable file has no pair here; its own read reports the gap.
            identity = pairing_identity(item["path"], settings, debug=debug)
            if identity is not None:
                found[item["reference"]["sha256"]] = (identity, item["reference"]["size_bytes"])
        return found

    images = identities((item for item in probes
                         if not item.get("is_debug") and not item.get("is_not_applicable")), False)
    by_identity: dict[tuple[bytes, int], list[tuple[str, int]]] = {}
    for sha, (identity, size) in identities(candidates, True).items():
        by_identity.setdefault(identity, []).append((sha, size))
    pairs = {(image, sha): size for image, (identity, _) in images.items()
             for sha, size in by_identity.get(identity, ())}
    if not pairs:
        return {}
    floor = total // (4 * len(pairs))
    rest, bytes_total = total - floor * len(pairs), sum(pairs.values()) or 1
    return {pair: max(1, floor + rest * size // bytes_total) for pair, size in pairs.items()}


def _extract(unit: UnitContext, lane: str, reader_identity: str, extractor,
             executor_factory=None) -> Mapping[str, Any]:
    with _run_validation_scope(unit.job.run_root):
        return _extract_scoped(unit, lane, reader_identity, extractor, executor_factory)


def _extract_scoped(unit: UnitContext, lane: str, reader_identity: str, extractor,
                    executor_factory=None) -> Mapping[str, Any]:
    started = time.monotonic()
    decision = _read_decision(unit, reader_identity)
    target = CompilerTarget(decision["compiler_target"])
    if lane != decision["selected_lane"]:
        unit.job.events.write("DEBUG_SYMBOL_LANE_SKIPPED", unit_id=unit.unit_id,
                              compiler_target=target.value, lane=lane, record_count=0,
                              artifact_count=0, gap_count=0, duration_ms=0)
        return {"status": "SKIPPED", "terminal_status": "SKIPPED_NA", "reason": "unselected_compiler_target",
                "input_fingerprint": _digest([decision["input_fingerprint"], lane, reader_identity]),
                "indexes": [], "gaps": []}
    settings = decision["settings"]
    probes = [_probe(unit.job.run_root, artifact, settings["reader"]["max_input_bytes"])
              for artifact in decision["artifacts"]]
    base_fingerprint = _digest({"schema": RECORD_SCHEMA, "decision": decision["input_fingerprint"],
                                "lane": lane, "reader_identity": reader_identity,
                                "probes": [item["probe"] for item in probes]})
    scratch_dir = unit.unit_root / "scratch"
    scratch_dir.mkdir(parents=True, exist_ok=True)

    def _new_builder(idx: int) -> tuple[str, IndexBuilder]:
        s_id = f"symbols-{lane}" if idx == 0 else f"symbols-{lane}-{idx:04d}"
        temp_path = scratch_dir / f"pending-{idx:04d}.sqlite"
        return s_id, IndexBuilder(temp_path, name=INDEX_NAME, fingerprint=base_fingerprint,
                                  target_snapshot=unit.job.source_fingerprint, shard_id=s_id)

    shard_idx = 0
    current_shard_id, builder = _new_builder(shard_idx)
    current_shard_lookup = 0
    current_shard_executions: list[Any] = []
    sealed_shards: list[tuple[str, str, Path, str]] = []
    total_records = 0
    authoritative_coverage: list[tuple[str, str, str | None]] = []

    def _flush_shard() -> None:
        nonlocal shard_idx, current_shard_id, builder, current_shard_lookup, current_shard_executions
        shard_fp = _digest({
            "inputs": base_fingerprint,
            "shard_id": current_shard_id,
            **({"reader_executions": current_shard_executions} if extractor is None else {}),
        })
        final_path = _job_open_sqlite(unit.job, NORMALIZED_SYMBOLS, f"{shard_fp}.sqlite")
        builder.path, builder.fingerprint = final_path, shard_fp
        digest = builder.build()
        # The artifact being indexed still refers to this builder; its records are on disk now.
        builder.entities.clear()
        builder.relations.clear()
        sealed_shards.append((current_shard_id, shard_fp, final_path, digest))
        shard_idx += 1
        current_shard_id, builder = _new_builder(shard_idx)
        current_shard_lookup = 0
        current_shard_executions = []

    all_gaps = list(decision["gaps"])
    raw_refs = []
    prior, _ = load_verified_manifest(
        unit.job.run_root, unit.job.run_root / decision["upstream_manifest"]["path"],
        decision["upstream_manifest"]["sha256"],
    )
    sources = _Sources(unit, decision, prior=prior)
    all_gaps.extend(sources.gaps)
    object_links = _links_into_deliverables(unit.job.run_root, prior, probes)
    indexed_deliverables: set[str] = set()
    indexed_deliverable_sources: set[str] = set()
    indexed_content_keys: dict[tuple[str, str | None], str] = {}
    indexed_symbol_fingerprints: dict[str, str] = {}
    vendored_globs = _configured_vendored_globs(unit.job.run_root)
    total_filtered_system = 0
    total_filtered_third_party = 0
    deduplicated_artifact_count = 0
    debug_candidates = [item for item in probes if item.get("is_debug")]
    artifact_count = 0
    reader = extractor
    if reader is None:
        try:
            reader = importlib.import_module("appsec_review.debug_symbols.readers").extract_symbols
        except ImportError:
            all_gaps.append("debug_symbol_reader_unavailable")

    max_records_total = settings["reader"]["max_records_total"]

    can_parallelize = (
        extractor is None
        and executor_factory is None
        and decision.get("execution") is not None
        and settings["enabled"]
        and reader is not None
        and getattr(reader, "__module__", "") == "appsec_review.debug_symbols.readers"
    )
    companions_default = debug_candidates if target is CompilerTarget.MSVC else [None, *debug_candidates]

    def _content_key(
        artifact: Mapping[str, Any], candidate: Mapping[str, Any] | None,
    ) -> tuple[str, str | None] | None:
        if extractor is not None:
            return None
        b_ref = artifact.get("reference")
        b_sha = b_ref.get("sha256") if isinstance(b_ref, Mapping) else None
        if not isinstance(b_sha, str) or not b_sha:
            return None
        if candidate is None:
            return (b_sha, None)
        d_ref = candidate.get("reference")
        d_sha = d_ref.get("sha256") if isinstance(d_ref, Mapping) else None
        if not isinstance(d_sha, str) or not d_sha:
            return None
        return (b_sha, d_sha)

    def _can_share_extraction(result: Any, executions: list[Any], invoke_exc: Exception | None) -> bool:
        return (
            invoke_exc is None
            and isinstance(result, (Extraction, BatchedExtraction))
            and bool(executions)
            and any(att.get("outcome") == "succeeded" for att in executions if isinstance(att, Mapping))
        )

    record_budgets = (
        _pdb_record_budgets(probes, debug_candidates, settings["reader"], max_records_total)
        if target is CompilerTarget.MSVC and extractor is None and settings["enabled"]
        and reader is not None else {}
    )

    def _invoke_reader(artifact: Mapping[str, Any], candidate: Mapping[str, Any] | None):
        exporter = None
        reader_settings = settings["reader"]
        budget = record_budgets.get(_content_key(artifact, candidate))
        if budget is not None:
            reader_settings = {**reader_settings, "record_budget": budget}
        try:
            binary_path = _verify(unit.job.run_root, artifact["reference"],
                                  "binary artifact", settings["reader"]["max_input_bytes"])
            debug_path = (_verify(unit.job.run_root, candidate["reference"], "debug artifact",
                                  settings["reader"]["max_input_bytes"]) if candidate else None)
            exporter = (ContainerExporter(
                unit, decision["execution"], _reader_build_image(artifact.get("build_image")),
                _digest([artifact["artifact_identity"],
                         candidate["artifact_identity"] if candidate else None]),
                executor_factory=executor_factory) if extractor is None else None)
            result = reader(binary_path, debug_path, target=target, settings=reader_settings,
                            **({"exporter": exporter} if exporter is not None else {}))
            executions = list(exporter.attempts) if exporter is not None else []
            _verify(unit.job.run_root, artifact["reference"], "binary artifact",
                    settings["reader"]["max_input_bytes"], force_rehash=True)
            if candidate:
                _verify(unit.job.run_root, candidate["reference"], "debug artifact",
                        settings["reader"]["max_input_bytes"], force_rehash=True)
            return result, executions, None
        except Exception as exc:
            return None, list(exporter.attempts) if exporter is not None else [], exc

    prefetched: dict[tuple[str, str | None], tuple[Any, list[Any], Exception | None]] = {}
    shared_extractions: dict[
        tuple[str, str | None], tuple[Extraction | BatchedExtraction, list[dict[str, Any]]]] = {}
    partition_cache: dict[int, tuple[Extraction, list[tuple[Extraction, int]]]] = {}

    def _is_indexed_object(artifact: Mapping[str, Any]) -> bool:
        linked_targets = object_links.get(artifact["artifact_identity"])
        return bool(_is_object_artifact(artifact.get("kind"))
                    and linked_targets and linked_targets <= indexed_deliverables)

    def _content_keys(artifact: Mapping[str, Any]) -> set[tuple[str, str | None]]:
        return {ckey for cand in companions_default
                if (ckey := _content_key(artifact, cand)) is not None}

    pending_uses = Counter(
        ckey for item in probes
        if not item.get("is_debug") and not item.get("is_not_applicable")
        for ckey in _content_keys(item)
    )

    def _release_extractions(artifact: Mapping[str, Any]) -> None:
        """Drop parsed symbols once no later artifact with the same bytes can still reuse them."""
        for cand in companions_default:
            prefetched.pop((artifact["artifact_identity"], cand["artifact_identity"] if cand else None), None)
        for ckey in _content_keys(artifact):
            pending_uses[ckey] -= 1
            if pending_uses[ckey] <= 0:
                shared_extractions.pop(ckey, None)

    def _next_batch(begin: int) -> tuple[int, list[dict[str, Any]]]:
        """Pick the next few distinct artifacts to read ahead, and the position where they end."""
        batch: list[dict[str, Any]] = []
        batch_keys: set[tuple[str, str | None]] = set()
        reading_objects = _is_object_artifact(probes[begin].get("kind"))
        for position in range(begin, len(probes)):
            item = probes[position]
            if item.get("is_debug") or item.get("is_not_applicable") or _is_indexed_object(item):
                continue
            # An object is only worth reading once every deliverable it may be linked into is indexed.
            if _is_object_artifact(item.get("kind")) != reading_objects:
                return position, batch
            keys = _content_keys(item)
            repeated = bool(keys) and keys <= batch_keys | shared_extractions.keys()
            if len(batch) >= _READ_AHEAD_ARTIFACTS and not repeated:
                return position, batch
            batch.append(item)
            batch_keys |= keys
        return len(probes), batch

    def _prefetch_batch(batch: list[dict[str, Any]]) -> None:
        if not can_parallelize or len(batch) <= 1 or not companions_default:
            return
        tasks: list[tuple[dict[str, Any], dict[str, Any] | None]] = []
        seen_ckeys: set[tuple[str, str | None]] = set()
        for art in batch:
            if art.get("gap"):
                continue
            for cand in companions_default:
                if cand is not None and cand.get("gap"):
                    continue
                ckey = _content_key(art, cand)
                if ckey is not None:
                    if ckey in shared_extractions or ckey in seen_ckeys:
                        continue
                    seen_ckeys.add(ckey)
                tasks.append((art, cand))
        if len(tasks) <= 1:
            return
        workers = _effective_extraction_workers(len(tasks))
        if workers <= 1:
            with host_sizing.held(workers):
                for art, cand in tasks:
                    key = (art["artifact_identity"], cand["artifact_identity"] if cand else None)
                    outcome = _invoke_reader(art, cand)
                    prefetched[key] = outcome
                    ckey = _content_key(art, cand)
                    if ckey is not None and _can_share_extraction(*outcome):
                        shared_extractions[ckey] = (outcome[0], [dict(att) for att in outcome[1]])
            return
        with host_sizing.held(workers), ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [
                (
                    art,
                    cand,
                    (art["artifact_identity"], cand["artifact_identity"] if cand else None),
                    pool.submit(contextvars.copy_context().run, _invoke_reader, art, cand),
                )
                for art, cand in tasks
            ]
            for art, cand, key, fut in futures:
                outcome = fut.result()
                prefetched[key] = outcome
                ckey = _content_key(art, cand)
                if ckey is not None and _can_share_extraction(*outcome):
                    shared_extractions[ckey] = (outcome[0], [dict(att) for att in outcome[1]])

    def _filter_records(result: Extraction, artifact: Mapping[str, Any],
                        candidate: Mapping[str, Any] | None):
        allow_ws = _allows_linux_workspace_mapping(artifact) and (
            candidate is None or _allows_linux_workspace_mapping(candidate)
        )
        return filter_extraction_records(
            result,
            source_resolver=lambda rec, rmap: sources.resolve(
                rec.source, allow_workspace_path=allow_ws, comp_dir=_effective_comp_dir(rec, rmap)),
            extra_vendored_globs=vendored_globs,
        )

    def _write_chunks(artifact, debug, chunks, bindings, source_gaps, selected_executions,
                      reader_executions, touched: list[IndexBuilder]) -> list[str]:
        nonlocal current_shard_lookup
        found: list[str] = []
        for number, (chunk, chunk_lookup) in enumerate(chunks):
            if builder.entities and (
                len(builder.entities) + len(chunk.records) > _SHARD_MAX_ENTITIES
                or _exceeds_lookup_rows(current_shard_lookup + chunk_lookup)
            ):
                _flush_shard()
            found.extend(_normalize(
                builder, artifact, debug, chunk, unit, target.value, sources, selected_executions,
                prebound_sources=bindings, precomputed_source_gaps=() if number else source_gaps,
            ))
            current_shard_lookup += chunk_lookup
            current_shard_executions.append(reader_executions)
            if builder not in touched:
                touched.append(builder)
        return found

    read_ahead_until = 0
    for idx, artifact in enumerate(probes):
        if artifact.get("is_debug") or artifact.get("is_not_applicable"):
            continue
        if _is_indexed_object(artifact):
            _release_extractions(artifact)
            continue
        if idx >= read_ahead_until:
            read_ahead_until, batch = _next_batch(idx)
            _prefetch_batch(batch)
        artifact_started = time.monotonic()
        artifact_count += 1
        gaps = []
        extracted = None
        extracted_count = 0
        debug = None
        reader_executions = []
        touched_builders: list[IndexBuilder] = []
        art_filtered_system = 0
        art_filtered_third_party = 0
        deduplicated_of: str | None = None
        if artifact.get("gap"):
            gaps.append(artifact["gap"])
        elif not settings["enabled"]:
            gaps.append("debug_symbol_indexing_disabled")
        elif reader is None:
            gaps.append("debug_symbol_reader_unavailable")
        else:
            companions = companions_default
            if not companions:
                gaps.append("missing_debug_artifact")
            indexable_matches = []
            verified_matches = {}
            gaps_by_match: dict[str, list[str]] = {}
            for candidate in companions:
                if candidate is not None and candidate.get("gap"):
                    gaps.append(candidate["gap"])
                    continue
                cache_key = (artifact["artifact_identity"], candidate["artifact_identity"] if candidate else None)
                ckey = _content_key(artifact, candidate)
                if cache_key in prefetched:
                    result, executions, invoke_exc = prefetched.pop(cache_key)
                elif ckey is not None and ckey in shared_extractions:
                    try:
                        _verify(unit.job.run_root, artifact["reference"],
                                "binary artifact", settings["reader"]["max_input_bytes"])
                        if candidate:
                            _verify(unit.job.run_root, candidate["reference"],
                                    "debug artifact", settings["reader"]["max_input_bytes"])
                        cached_res, cached_execs = shared_extractions[ckey]
                        result, executions, invoke_exc = cached_res, [dict(att) for att in cached_execs], None
                    except Exception as exc:
                        result, executions, invoke_exc = None, [], exc
                else:
                    result, executions, invoke_exc = _invoke_reader(artifact, candidate)
                    if ckey is not None and _can_share_extraction(result, executions, invoke_exc):
                        shared_extractions[ckey] = (result, [dict(att) for att in executions])
                reader_executions.extend(executions)
                try:
                    if invoke_exc is not None:
                        raise invoke_exc
                    if not isinstance(result, (Extraction, BatchedExtraction)):
                        raise FrameworkIntegrityError("invalid extraction contract")
                    batched = isinstance(result, BatchedExtraction)
                    if batched or result.records:
                        # Pairing evidence survives a later refusal to index these records.
                        match_sha = (candidate["reference"]["sha256"] if candidate
                                     else artifact["reference"]["sha256"])
                        verified_matches[match_sha] = candidate
                        gaps_by_match.setdefault(match_sha, []).extend(
                            _private_text(gap) for gap in result.gaps)
                    if batched:
                        if (ckey not in indexed_content_keys
                                and total_records + result.record_count > max_records_total):
                            gaps.append("max_records_total")
                            continue
                        indexable_matches.append((result, candidate, executions, {}, {}, [], 0, 0, ckey))
                        continue
                    if len(result.records) > settings["reader"]["max_records"]:
                        gaps.append("max_records")
                        continue
                    filtered_res, filtered_bindings, filtered_src_gaps, f_sys, f_tp = (
                        _filter_records(result, artifact, candidate) if result.records
                        else (result, {}, [], 0, 0)
                    )
                    # Content that is already indexed adds no records.
                    if (ckey not in indexed_content_keys
                            and total_records + len(filtered_res.records) > max_records_total):
                        gaps.append("max_records_total")
                        continue
                    if _extraction_exceeds_output_bytes(filtered_res, settings["reader"]["max_output_bytes"]):
                        gaps.append("max_output_bytes")
                        continue
                    candidate_costs: dict[str, int] = {}
                    for record in filtered_res.records:
                        rcost = (
                            lookup_cost([{"start": value.start, "end": value.end} for value in record.ranges])
                            if record.ranges else 0
                        )
                        check_lookup_rows(rcost)
                        if record.key not in candidate_costs:
                            candidate_costs[record.key] = rcost
                    if result.records:
                        indexable_matches.append((
                            filtered_res, candidate, executions, candidate_costs,
                            filtered_bindings, filtered_src_gaps, f_sys, f_tp, ckey,
                        ))
                        if candidate is None:
                            break
                    else:
                        gaps.extend(_private_text(gap) for gap in result.gaps or ("debug_symbols_unavailable",))
                except SymbolIntegrityError:
                    raise
                except LookupLimitError as exc:
                    gaps.append(exc.gap)
                except DuplicateRecordKeys:
                    # A key is a position in the debug file, so a repeated one means the export or the
                    # reader is wrong. None of this extraction's records is trusted then.
                    gaps.append("duplicate_record_keys")
                except Exception as exc:
                    gaps.append(f"reader_failed: {type(exc).__name__}")
            # A linker can write a stripped copy that keeps the full PDB's GUID and age. The one full
            # PDB is then the companion; two full ones stay ambiguous.
            full_matches = [sha for sha, found in gaps_by_match.items() if _STRIPPED_PDB_GAP not in found]
            if len(verified_matches) > 1 and len(full_matches) == 1:
                verified_matches = {full_matches[0]: verified_matches[full_matches[0]]}
                gaps_by_match = {full_matches[0]: gaps_by_match[full_matches[0]]}
                indexable_matches = [match for match in indexable_matches if match[1] is not None
                                     and match[1]["reference"]["sha256"] == full_matches[0]]
            matched_gaps = [gap for found in gaps_by_match.values() for gap in found]
            gaps.extend(matched_gaps)
            if len(verified_matches) > 1:
                gaps.append("ambiguous_debug_artifact")
            elif verified_matches:
                debug = next(iter(verified_matches.values()))
                if indexable_matches:
                    (
                        candidate_result, debug, selected_executions, candidate_costs,
                        cand_bindings, cand_src_gaps, f_sys, f_tp, cand_ckey,
                    ) = indexable_matches[0]
                    art_filtered_system = f_sys
                    art_filtered_third_party = f_tp
                    total_filtered_system += f_sys
                    total_filtered_third_party += f_tp
                    # A bounded/truncated candidate is not disproved by another complete match.
                    retained_gaps = [gap for gap in gaps if gap in _LIMIT_GAPS]

                    art_class = (
                        "deliverable" if _is_deliverable_artifact(artifact.get("kind"))
                        else "object" if _is_object_artifact(artifact.get("kind"))
                        else str(artifact.get("kind") or "other")
                    )
                    bname = artifact_basename(artifact)
                    batched = isinstance(candidate_result, BatchedExtraction)
                    # A batched extraction is only recognised again by its bytes.
                    sym_fp = None if batched else extraction_symbol_fingerprint(
                        candidate_result,
                        artifact_class=art_class,
                        basename=bname,
                        bindings=cand_bindings,
                    )
                    cand_src_ids = {
                        b["identity"]
                        for b in cand_bindings.values()
                        if isinstance(b, Mapping) and isinstance(b.get("identity"), str)
                    }
                    if cand_ckey is not None and cand_ckey in indexed_content_keys:
                        deduplicated_of = indexed_content_keys[cand_ckey]
                    elif sym_fp is not None and sym_fp in indexed_symbol_fingerprints:
                        deduplicated_of = indexed_symbol_fingerprints[sym_fp]
                    elif (
                        art_class == "object"
                        and cand_src_ids
                        and cand_src_ids <= indexed_deliverable_sources
                    ):
                        deduplicated_of = "indexed_deliverable_superset"

                    if deduplicated_of is not None:
                        extracted = Extraction((), candidate_result.gaps, candidate_result.producer)
                        deduplicated_artifact_count += 1
                        gaps = sorted(set(matched_gaps + retained_gaps))
                    elif batched:
                        first_records: list[Any] = []
                        found_gaps: list[str] = []
                        try:
                            for batch_result in candidate_result.batches():
                                kept, bindings, src_gaps, f_sys, f_tp = _filter_records(
                                    batch_result, artifact, debug)
                                art_filtered_system += f_sys
                                art_filtered_third_party += f_tp
                                total_filtered_system += f_sys
                                total_filtered_third_party += f_tp
                                fitting, costs = [], {}
                                for record in kept.records:
                                    try:
                                        costs[record.key] = lookup_cost(
                                            [{"start": value.start, "end": value.end}
                                             for value in record.ranges]) if record.ranges else 0
                                        check_lookup_rows(costs[record.key])
                                        fitting.append(record)
                                    except LookupLimitError as exc:
                                        found_gaps.append(exc.gap)
                                kept = replace(kept, records=tuple(fitting))
                                if not kept.records:
                                    found_gaps.extend(src_gaps)
                                    continue
                                found_gaps.extend(_write_chunks(
                                    artifact, debug,
                                    _partition_extraction(kept, _SHARD_MAX_ENTITIES, precomputed_costs=costs),
                                    bindings, src_gaps, selected_executions, reader_executions,
                                    touched_builders))
                                found_gaps = sorted(set(found_gaps))
                                extracted_count += len(kept.records)
                                first_records.extend(
                                    kept.records[:_MAX_RAW_REF_RECORDS - len(first_records)])
                                cand_src_ids.update(
                                    value["identity"] for value in bindings.values()
                                    if isinstance(value, Mapping) and isinstance(value.get("identity"), str))
                        except (ValueError, KeyError, TypeError):
                            raise ValueError("invalid normalized debug-symbol records") from None
                        extracted = Extraction(tuple(first_records), candidate_result.gaps,
                                               candidate_result.producer)
                        total_records += extracted_count
                        gaps = sorted(set(found_gaps + matched_gaps + retained_gaps))
                        if cand_ckey is not None:
                            indexed_content_keys.setdefault(cand_ckey, artifact["artifact_identity"])
                        if art_class == "deliverable" and not (set(gaps) & _LIMIT_GAPS):
                            indexed_deliverable_sources.update(cand_src_ids)
                    else:
                        try:
                            pcached = partition_cache.get(id(candidate_result))
                            if pcached is not None and pcached[0] is candidate_result:
                                chunks = pcached[1]
                            else:
                                chunks = _partition_extraction(
                                    candidate_result, _SHARD_MAX_ENTITIES, precomputed_costs=candidate_costs,
                                )
                                partition_cache.clear()
                                partition_cache[id(candidate_result)] = (candidate_result, chunks)
                        except LookupLimitError as exc:
                            gaps.append(exc.gap)
                        except (ValueError, KeyError, TypeError):
                            raise ValueError("invalid normalized debug-symbol records") from None
                        else:
                            extracted = candidate_result
                            extracted_count = len(extracted.records)
                            try:
                                norm_gaps = _write_chunks(
                                    artifact, debug, chunks, cand_bindings, cand_src_gaps,
                                    selected_executions, reader_executions, touched_builders)
                                total_records += extracted_count
                                gaps = sorted(set(norm_gaps + matched_gaps + retained_gaps))
                                if cand_ckey is not None:
                                    indexed_content_keys.setdefault(cand_ckey, artifact["artifact_identity"])
                                if sym_fp is not None and not (set(gaps) & _LIMIT_GAPS):
                                    indexed_symbol_fingerprints.setdefault(sym_fp, artifact["artifact_identity"])
                                if art_class == "deliverable" and not (set(gaps) & _LIMIT_GAPS):
                                    indexed_deliverable_sources.update(cand_src_ids)
                            except (ValueError, KeyError, TypeError):
                                raise ValueError("invalid normalized debug-symbol records") from None
        if extracted is None and not gaps:
            gaps.append("debug_symbols_unavailable")
        if (extracted is not None
                and _is_deliverable_artifact(artifact.get("kind"))
                and not (set(gaps) & _LIMIT_GAPS)):
            indexed_deliverables.add(artifact["artifact_identity"])
        coverage = "partial" if extracted is not None and gaps else "complete" if extracted is not None else "unavailable"
        gap_str = "; ".join(sorted(set(gaps))) or None
        authoritative_coverage.append((artifact["artifact_identity"], coverage, gap_str))
        if touched_builders:
            for tb in touched_builders:
                tb.add_coverage(artifact["artifact_identity"], coverage, gap_str)
        else:
            builder.add_coverage(artifact["artifact_identity"], coverage, gap_str)
            current_shard_executions.append(reader_executions)
        all_gaps.extend(f"{artifact['artifact_identity']}: {gap}" for gap in gaps)
        capped_records = (extracted.records[:_MAX_RAW_REF_RECORDS] if extracted else ())
        raw_entry: dict[str, Any] = {
            "artifact_identity": artifact["artifact_identity"],
            "binary": artifact.get("reference"),
            **({"producer_image": artifact["build_image"]}
               if (artifact.get("build_image") or {}).get("executor_kind") == "windows-container" else {}),
            "debug": debug.get("reference") if debug else None,
            "reader_executions": reader_executions,
            "reader_records": [_record_dict(record) for record in capped_records],
            "filtered_system_records": art_filtered_system,
            "filtered_third_party_records": art_filtered_third_party,
            **({"deduplicated_of": deduplicated_of} if deduplicated_of is not None else {}),
            "status": coverage,
        }
        if extracted_count > _MAX_RAW_REF_RECORDS:
            raw_entry["reader_record_count"] = extracted_count
            raw_entry["reader_records_truncated"] = True
        raw_refs.append(raw_entry)
        _release_extractions(artifact)
        _emit(unit, "DEBUG_SYMBOL_ARTIFACT_COMPLETED" if extracted is not None else "DEBUG_SYMBOL_ARTIFACT_FAILED",
              target=target.value, lane=lane, started=artifact_started, artifact_count=1,
              record_count=extracted_count, gap_count=len(set(gaps)))
    if not artifact_count:
        all_gaps.append("native_binary_unavailable")
        authoritative_coverage.append(("native-artifacts", "unavailable", "native_binary_unavailable"))
        builder.add_coverage("native-artifacts", "unavailable", "native_binary_unavailable")
    all_gaps = sorted(set(all_gaps))
    job_fingerprint = (
        _digest({"inputs": base_fingerprint, "reader_executions": [item["reader_executions"] for item in raw_refs]})
        if extractor is None else base_fingerprint
    )
    if not sealed_shards:
        final_path = _job_open_sqlite(unit.job, NORMALIZED_SYMBOLS, f"{job_fingerprint}.sqlite")
        builder.path, builder.fingerprint = final_path, job_fingerprint
        digest = builder.build()
        sealed_shards.append((current_shard_id, job_fingerprint, final_path, digest))
    elif builder.entities or builder.coverage:
        _flush_shard()
    identities = [
        asdict(IndexIdentity(
            INDEX_NAME, INDEX_SCHEMA, s_digest, s_fp,
            s_path.relative_to(unit.job.run_root).as_posix(),
            {"job": JOB_ID, "compiler_target": target.value, "lane": lane,
             "reader_identity": reader_identity},
            tuple(all_gaps), s_id,
        ))
        for s_id, s_fp, s_path, s_digest in sealed_shards
    ]
    raw = _artifact(unit, DEBUG_RAW_ARTIFACT_REFS, "raw-refs.json", {
        "schema": "appsec-review/debug-symbol-inputs/1",
        "compiler_target": target.value,
        "artifacts": raw_refs,
    })
    coverage_ref = _artifact(unit, SYMBOL_COVERAGE, "coverage.json", {
        "schema": "appsec-review/debug-symbol-coverage/1", "compiler_target": target.value,
        "coverage": [{"artifact_identity": area, "status": status, "gap": gap}
                     for area, status, gap in authoritative_coverage]})
    return {"status": "COMPLETED", "indexes": identities, "artifact": raw,
            "coverage": coverage_ref,
            "input_fingerprint": job_fingerprint, "record_count": total_records,
            "artifact_count": artifact_count,
            "filtered_system_records": total_filtered_system,
            "filtered_third_party_records": total_filtered_third_party,
            "deduplicated_artifact_count": deduplicated_artifact_count,
            "gaps": all_gaps,
            "duration_ms": max(0, int((time.monotonic() - started) * 1000)),
            "terminal_status": "COMPLETED_WITH_GAPS" if all_gaps else "SUCCEEDED"}


def _publish(unit: UnitContext, reader_identity: str) -> Mapping[str, Any]:
    with _run_validation_scope(unit.job.run_root):
        return _publish_scoped(unit, reader_identity)


def _publish_scoped(unit: UnitContext, reader_identity: str) -> Mapping[str, Any]:
    started = time.monotonic()
    decision = _read_decision(unit, reader_identity)
    lane = decision["selected_lane"]
    selected = unit.output(f"extract.{lane}")
    other = unit.output("extract.msvc_pdb" if lane == "clang_dwarf" else "extract.clang_dwarf")
    if other.get("status") != "SKIPPED" or other.get("indexes") or not selected.get("indexes"):
        raise ValueError("debug-symbol publication requires exactly one selected lane")
    prior, _ = load_verified_manifest(unit.job.run_root,
                                      unit.job.run_root / decision["upstream_manifest"]["path"],
                                      decision["upstream_manifest"]["sha256"])
    current = [item for item in prior["indexes"] if item["name"] != INDEX_NAME] + selected["indexes"]
    indexes = [IndexIdentity(**{**item, "gaps": tuple(item.get("gaps", ()))}) for item in current]
    manifest_path = _job_output_file(unit.job, DEBUG_SYMBOL_SUMMARY, "index-manifest.json")
    write_manifest(manifest_path, run_id=_job_run_id(unit.job), target_snapshot=unit.job.source_fingerprint,
                   target_root=getattr(unit.job, "target_root", None) or getattr(unit.job, "repository_root", None) or Path(), indexes=indexes,
                   upstream_manifests=(decision["upstream_manifest"],))
    manifest_ref = _ref(unit.job.run_root, manifest_path)
    load_verified_manifest(unit.job.run_root, manifest_path, manifest_ref["sha256"])
    extra_summary = {
        k: int(selected[k])
        for k in ("filtered_system_records", "filtered_third_party_records", "deduplicated_artifact_count")
        if int(selected.get(k, 0) or 0) > 0
    }
    summary = {"schema": SCHEMA, "source_fingerprint": unit.job.source_fingerprint,
               "compiler_target": decision["compiler_target"], "selected_lane": lane,
               "decision": dict(unit.output("decide.target")["artifact"]),
               "reader_evidence": selected["artifact"],
               "input_fingerprint": selected["input_fingerprint"],
               "artifact_handoff_sha256": decision["artifact_handoff_sha256"],
               "record_count": selected["record_count"], "artifact_count": selected["artifact_count"],
               **extra_summary,
               "gaps": selected["gaps"], "index_manifest": manifest_ref}
    artifact = _artifact(unit, DEBUG_SYMBOL_SUMMARY, "accepted-index.json", summary)
    for gap in selected["gaps"]:
        _job_record_gap(unit.job, {"code": "debug_symbol_gap", "message": str(gap)}, unit_id=unit.unit_id)
    _emit(unit, "DEBUG_SYMBOL_INDEX_COMPLETED", target=decision["compiler_target"], lane=lane,
          started=started - selected.get("duration_ms", 0) / 1000,
          record_count=selected["record_count"], artifact_count=selected["artifact_count"],
          gap_count=len(selected["gaps"]))
    return {"schema": SCHEMA, "artifact": artifact, "index_manifest": manifest_ref,
            "item_count": selected["record_count"], "gaps": selected["gaps"],
            "terminal_status": "COMPLETED_WITH_GAPS" if selected["gaps"] else "SUCCEEDED"}


def _validate_config(context, _result) -> None:
    parse_debug_symbol_settings(context.config.settings)
    if tuple(context.config.steps) != tuple(_TOPOLOGY):
        raise ValueError("debug-symbol indexing topology differs from central configuration")
    if any(tuple(context.config.step(step).tasks) != tasks for step, tasks in _TOPOLOGY.items()):
        raise ValueError("debug-symbol indexing tasks differ from central configuration")


def load_accepted_debug_symbols(run_root: Path) -> Mapping[str, Any]:
    with _run_validation_scope(run_root):
        return _load_accepted_debug_symbols_scoped(run_root)


def _load_accepted_debug_symbols_scoped(run_root: Path) -> Mapping[str, Any]:
    summary_inputs = [
        item for item in resolve_artifact_inputs(run_root, replace(DEBUG_SYMBOL_SUMMARY, optional=True))
        if item.path.name != "index-manifest.json"
    ]
    if summary_inputs:
        summary_path = summary_inputs[-1].path
        handoff_sha256 = _file_digest(run_root, summary_path)
        document = json.loads(summary_path.read_text(encoding="utf-8"))
        manifest = document.get("index_manifest")
        if not isinstance(manifest, Mapping):
            raise ValueError("accepted debug-symbol summary has no index_manifest")
    else:
        pointer = accepted_handoff(run_root, JOB_ID)
        if pointer is None:
            raise ValueError("accepted debug-symbol summary is unavailable")
        handoff, handoff_sha256 = pointer.handoff, pointer.sha256
        published = handoff.get("outputs", {}).get("acceptance.publish_handoff", {})
        artifact = published.get("artifact", {})
        if not any(item.get("path") == artifact.get("path") and item.get("sha256") == artifact.get("sha256")
                   for item in handoff.get("artifacts", ())):
            raise ValueError("debug-symbol summary is not bound to accepted handoff")
        document = json.loads(_verify(run_root, artifact, "accepted debug-symbol summary").read_text())
        manifest = published["index_manifest"]
        if manifest != document["index_manifest"]:
            raise ValueError("accepted debug-symbol manifest binding differs")
    if document.get("schema") != SCHEMA:
        raise ValueError("unsupported accepted debug-symbol schema")
    if "reader_evidence" in document:
        evidence = json.loads(_verify(
            run_root, document["reader_evidence"], "debug-symbol reader evidence").read_text())
        for item in evidence["artifacts"]:
            for attempt in item.get("reader_executions", ()):
                for field in ("execution", "output", "diagnostics"):
                    if field in attempt:
                        _verify(run_root, attempt[field], "debug-symbol " + field)
    decision = json.loads(_verify(run_root, document["decision"], "accepted debug-symbol decision").read_text())
    body = {key: value for key, value in decision.items() if key != "input_fingerprint"}
    if (decision.get("schema") != DECISION_SCHEMA
            or decision.get("input_fingerprint") != _digest(body)
            or decision.get("compiler_target") != document.get("compiler_target")
            or decision.get("source_fingerprint") != document.get("source_fingerprint")
            or decision.get("selected_lane") != document.get("selected_lane")
            or document.get("selected_lane") != selected_path(CompilerTarget(document.get("compiler_target")))):
        raise ValueError("accepted debug-symbol decision binding differs")
    load_verified_manifest(run_root, _verify(run_root, manifest, "accepted debug-symbol manifest"),
                           manifest["sha256"])
    return {**document, "handoff_sha256": handoff_sha256}


def build_job(*, extractor=None, executor_factory=None) -> Job:
    """Build the four-unit decision/extraction/publication DAG.

    An injected extractor implements ``extract_symbols`` from ``debug_symbols.readers`` and
    receives the flat, validated ``settings["reader"]`` mapping. The unselected task persists a
    semantic SKIPPED result with SKIPPED_NA disposition; its successful execution receipt allows
    the shared executor to join both branches without treating deliberate routing as a failure.
    """
    reader_identity = _reader_identity(extractor)
    units = (
        Unit("decide.target", lambda unit: _decision(unit, reader_identity, production=extractor is None)),
        Unit("extract.clang_dwarf", lambda unit: _extract(
            unit, "clang_dwarf", reader_identity, extractor, executor_factory),
             ("decide.target",)),
        Unit("extract.msvc_pdb", lambda unit: _extract(
            unit, "msvc_pdb", reader_identity, extractor, executor_factory),
             ("decide.target",)),
        Unit("acceptance.publish_handoff", lambda unit: _publish(unit, reader_identity),
             ("extract.clang_dwarf", "extract.msvc_pdb")),
    )
    executor = UnitExecutor(units)

    def _execute(context):
        with _run_validation_scope(context.run_root):
            return executor.execute(context)

    return Job(JOB_ID, "debug_symbol_indexing", _execute,
               input_validators=(_validate_config,), schema_identity=SCHEMA, units=units,
               run_input_identity=(lambda _, run_root: _digest({
                   "reader": reader_identity,
                   "execution": execution_plan(application_root("containers/catalog.toml"), run_root),
               })) if extractor is None else None,
               produces=PRODUCES,
        strict_gaps=False, consumes=CONSUMES,
               target_access=TargetAccess.CHECKOUT,
               schedule_after=("job_artifact_indexing",))
