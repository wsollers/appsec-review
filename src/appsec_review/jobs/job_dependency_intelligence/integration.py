"""Accepted native evidence custody and bounded SPDX publication."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import asdict, replace
from datetime import datetime, timezone
import hashlib
import os
import json
from pathlib import Path, PurePosixPath
from typing import Any

from appsec_review.container_runtime import ContainerExecutor, ExecutionRequest, Mount, load_catalog
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.artifacts import (
    ARTIFACT_INDEX_SUMMARY,
    CATALOG_DOCUMENTS,
    DEPENDENCY_AUXILIARY_IO,
    LANGUAGE_BUILD_RECEIPTS,
    NATIVE_SBOM_METRICS,
    NATIVE_SBOM_PROVENANCE,
    NATIVE_SPDX,
    STATIC_TOOL_EVIDENCE,
    STATIC_TOOL_IO,
)
from appsec_review.jobs.job_language_build.native import tool_kind as native_tool_kind
from appsec_review.observability.spans import operation_span
from appsec_review.python_source import python_literal
from appsec_review.runtime import UnitContext
from appsec_review.runtime.artifacts import Artifact, resolve_artifact_inputs
from appsec_review.storage import atomic_bytes, atomic_json, canonical_json, file_sha256, protected_json
from appsec_review.storage.shared import put_bytes, reference, safe_path, verify_reference
from appsec_review.storage.whole_file import read_file_text, read_stream

from .archives import is_archive
from .discovery import _locality
from .native_sbom_contracts import (
    DISCOVERY_IDENTITY, GAP_KINDS, MERGE_IDENTITY, METRIC_COUNTERS, METRICS_SCHEMA,
    NativeBounds, NativeFile, NativeInputIntegrityError, SbomBounds, SpdxBaseline,
    SpdxValidationError,
)


Converter = Callable[..., SpdxBaseline]


class NativeSbomInfrastructureError(RuntimeError):
    """The conversion runtime failed before reporting a tool disposition."""


def native_bounds(settings: Mapping[str, Any]) -> NativeBounds:
    return NativeBounds(
        candidate_limit=settings["native_candidate_limit"],
        command_token_limit=settings["command_token_limit"],
        file_limit=settings["metadata_file_limit"],
        bytes_per_file=settings["metadata_bytes_per_file"],
        source_bytes_limit=settings["native_source_bytes_limit"],
        root_limit=settings["native_root_limit"],
        evidence_limit=settings["native_evidence_limit"],
        evidence_per_candidate=settings["native_evidence_per_candidate"],
        field_bytes=settings["native_field_bytes"], path_chars=settings["native_path_chars"],
    )


def sbom_bounds(settings: Mapping[str, Any]) -> SbomBounds:
    return SbomBounds(settings["sbom_input_bytes"], settings["sbom_element_limit"],
                      settings["sbom_output_bytes"], settings["native_field_bytes"])


def _parse_structured_gap(value: Any) -> Any:
    if isinstance(value, str):
        text = value.strip()
        if len(text) <= 16384 and text.startswith("{") and text.endswith("}"):
            for parser in (json.loads, python_literal):
                try:
                    parsed = parser(text)
                except (ValueError, SyntaxError, TypeError, RecursionError):
                    continue
                if isinstance(parsed, Mapping):
                    return parsed
        return text
    return value


def format_gap_reason(value: Any, *, _depth: int = 0) -> str:
    if _depth >= 8:
        return str(value).strip()[:4096] or "unspecified gap"
    parsed = _parse_structured_gap(value)
    if isinstance(parsed, str):
        return parsed or "unspecified gap"
    if isinstance(parsed, Mapping):
        if ("reason" in parsed or "detail" in parsed) and (
            "code" in parsed or "schema" in parsed or "scope_id" in parsed or "producer_job_id" in parsed
        ):
            raw_reason = (
                parsed.get("reason")
                if parsed.get("reason") not in (None, "")
                else parsed.get("detail")
            )
            reason_text = (
                format_gap_reason(raw_reason, _depth=_depth + 1)
                if raw_reason not in (None, "") else ""
            )
            scope_id = str(parsed.get("scope_id") or parsed.get("unit_id") or "").strip()
            producer_job_id = str(parsed.get("producer_job_id") or "").strip()
            code = str(parsed.get("code") or "").strip()
            if scope_id and reason_text and not reason_text.startswith(f"{scope_id}:"):
                reason_text = f"{scope_id}: {reason_text}"
            elif scope_id and not reason_text:
                reason_text = scope_id
            if producer_job_id and reason_text and not reason_text.startswith(f"{producer_job_id}:"):
                reason_text = f"{producer_job_id}: {reason_text}"
            elif producer_job_id and not reason_text:
                reason_text = producer_job_id
            if code and code != "producer_reported_gap" and code not in reason_text:
                reason_text = f"{code}: {reason_text}" if reason_text else code
            return reason_text or "unspecified gap"
        if "path" in parsed and "reason" in parsed:
            path_text = str(parsed.get("path") or "").strip()
            reason_text = format_gap_reason(parsed["reason"], _depth=_depth + 1)
            base = (
                f"{path_text}: {reason_text}"
                if path_text and not reason_text.startswith(f"{path_text}:")
                else reason_text
            )
            detail = parsed.get("detail")
            if detail not in (None, ""):
                detail_text = format_gap_reason(detail, _depth=_depth + 1)
                if detail_text and detail_text != reason_text and detail_text not in base:
                    base = f"{base} ({detail_text})"
            return base or "unspecified gap"
        if "detail" in parsed:
            raw_detail = parsed.get("detail")
            detail_text = (
                format_gap_reason(raw_detail, _depth=_depth + 1)
                if raw_detail not in (None, "") else ""
            )
            scope = str(
                parsed.get("scope")
                or parsed.get("dependency_id")
                or parsed.get("scope_id")
                or parsed.get("unit_id")
                or ""
            ).strip()
            kind = str(parsed.get("kind") or "").strip()
            text = detail_text
            if scope and text and not text.startswith(f"{scope}:"):
                text = f"{scope}: {text}"
            elif scope and not text:
                text = scope
            if kind and kind not in {"upstream_partial", "sca_reachability_gap"} and kind not in text:
                text = f"{kind}: {text}" if text else kind
            return text or kind or "unspecified gap"
        parts = [
            f"{key}={format_gap_reason(val, _depth=_depth + 1)}"
            for key, val in sorted(parsed.items())
            if key not in {"schema", "gap_id", "evidence_refs", "evidence_ids"}
            and val not in (None, "", [], (), {})
        ]
        return ", ".join(parts) or "unspecified gap"
    return str(parsed).strip() or "unspecified gap"


def normalize_upstream_producer_gaps(items: Iterable[Any], *, unit_id: str) -> list[dict[str, Any]]:
    from appsec_review.interchange import GapCode, producer_gap

    valid_codes = set(GapCode)
    records: list[dict[str, Any]] = []
    for item in items:
        parsed = _parse_structured_gap(item)
        code: str = GapCode.PRODUCER_REPORTED_GAP
        scope_id: str | None = None
        retryable = False
        if isinstance(parsed, Mapping):
            raw_code = parsed.get("code")
            if isinstance(raw_code, str) and raw_code in valid_codes:
                code = raw_code
            raw_scope = parsed.get("scope_id") or parsed.get("scope") or parsed.get("path")
            if isinstance(raw_scope, str) and raw_scope.strip():
                scope_id = raw_scope.strip()
            if isinstance(parsed.get("retryable"), bool):
                retryable = parsed["retryable"]
        records.append(producer_gap(
            code, format_gap_reason(parsed), unit_id=unit_id, scope_id=scope_id, retryable=retryable,
        ))
    return records


def gap(kind: str, scope: str, detail: str) -> dict[str, Any]:
    if kind not in GAP_KINDS:
        raise ValueError("unsupported native SBOM gap kind")
    return {"kind": kind, "scope": scope, "detail": detail[:4096], "evidence_ids": []}


def member(
    handoff: Mapping[str, Any],
    identity: Mapping[str, Any],
    *,
    run_root: Path | None = None,
) -> dict[str, Any]:
    for candidate in handoff.get("artifacts", ()):
        if (isinstance(candidate, Mapping) and candidate.get("path") == identity.get("path")
                and candidate.get("sha256") == identity.get("sha256")):
            if identity.get("size_bytes", candidate.get("size_bytes")) != candidate.get("size_bytes"):
                raise NativeInputIntegrityError("accepted publication size binding changed")
            return dict(candidate)
    rel_path = identity.get("path") if isinstance(identity, Mapping) else None
    if run_root is not None and isinstance(rel_path, str) and rel_path:
        candidate_paths = [rel_path]
        try:
            checked = safe_path(run_root, rel_path)
            if checked.exists():
                real_root = Path(os.path.realpath(run_root))
                real_checked = Path(os.path.realpath(checked))
                if real_checked.is_relative_to(real_root):
                    resolved_rel = real_checked.relative_to(real_root).as_posix()
                    if resolved_rel != rel_path:
                        candidate_paths.append(resolved_rel)
        except (ValueError, OSError):
            pass
        if len(candidate_paths) > 1:
            for candidate in handoff.get("artifacts", ()):
                if (
                    isinstance(candidate, Mapping)
                    and candidate.get("path") == candidate_paths[1]
                    and candidate.get("sha256") == identity.get("sha256")
                ):
                    try:
                        resolved = verify_reference(run_root, identity)
                    except (ValueError, KeyError, OSError) as exc:
                        raise NativeInputIntegrityError(
                            "native input artifact failed verification"
                        ) from exc
                    size = resolved.stat().st_size
                    if (
                        identity.get("size_bytes", candidate.get("size_bytes")) != candidate.get("size_bytes")
                        or candidate.get("size_bytes", size) != size
                    ):
                        raise NativeInputIntegrityError("accepted publication size binding changed")
                    return {**candidate, "path": rel_path}
        outputs = handoff.get("outputs")
        if isinstance(outputs, Mapping):
            for entry in outputs.values():
                if not isinstance(entry, Mapping):
                    continue
                dir_info = entry.get("directory")
                dir_rel = dir_info.get("path") if isinstance(dir_info, Mapping) else None
                if isinstance(dir_rel, str) and dir_rel and any(
                    cand_rel == dir_rel or cand_rel.startswith(f"{dir_rel}/")
                    for cand_rel in candidate_paths
                ):
                    try:
                        resolved = verify_reference(run_root, identity)
                    except (ValueError, KeyError, OSError) as exc:
                        raise NativeInputIntegrityError(
                            "native input directory member failed verification"
                        ) from exc
                    size = resolved.stat().st_size
                    if identity.get("size_bytes", size) != size:
                        raise NativeInputIntegrityError("accepted publication size binding changed")
                    return {
                        "path": rel_path,
                        "sha256": str(identity["sha256"]),
                        "size_bytes": size,
                    }
        if (
            isinstance(handoff, Mapping)
            and handoff.get("job_id") == "job_language_build"
            and rel_path.startswith("jobs/job_project_build/")
        ):
            resolved_root = Path(run_root).resolve()
            project_build = accepted_handoff(resolved_root, "job_project_build")
            if project_build is not None:
                return member(project_build.handoff, identity, run_root=resolved_root)
    raise NativeInputIntegrityError("native input is not bound to its accepted handoff")


def _bound_or_upstream_member(
    run_root: Path,
    framework: Mapping[str, Any],
    document: Mapping[str, Any],
    identity: Mapping[str, Any],
) -> dict[str, Any]:
    try:
        return member(framework, identity, run_root=run_root)
    except NativeInputIntegrityError:
        upstream_pins = document.get("upstream_handoffs")
        if isinstance(upstream_pins, Mapping):
            for upstream_job_id, expected_sha in upstream_pins.items():
                accepted = accepted_handoff(run_root, str(upstream_job_id))
                if accepted is not None and accepted.sha256 == expected_sha:
                    try:
                        return member(accepted.handoff, identity, run_root=run_root)
                    except NativeInputIntegrityError:
                        continue
        raise


def _resolve_handoff_json_ref(
    run_root: Path,
    handoff: Mapping[str, Any],
    unit_key: str,
    artifact_spec: Artifact,
    *,
    preferred_names: Sequence[str] = (),
    expected_schema: str | Sequence[str] | None = None,
) -> dict[str, Any]:
    published = handoff.get("outputs", {}).get(unit_key, {})
    if isinstance(published, Mapping) and isinstance(published.get("artifact"), Mapping):
        return member(handoff, published["artifact"], run_root=run_root)
    allowed_schemas = (
        (expected_schema,)
        if isinstance(expected_schema, str)
        else tuple(expected_schema) if expected_schema is not None else ()
    )
    resolved_items = resolve_artifact_inputs(run_root, artifact_spec)
    for name in preferred_names:
        for item in resolved_items:
            if item.path.name == name:
                return member(handoff, reference(run_root, item.path), run_root=run_root)
    for item in resolved_items:
        if item.path.suffix != ".json":
            continue
        if allowed_schemas:
            try:
                doc = json.loads(read_file_text(item.path))
            except (OSError, ValueError):
                continue
            if not isinstance(doc, Mapping) or doc.get("schema") not in allowed_schemas:
                continue
        return member(handoff, reference(run_root, item.path), run_root=run_root)
    raise NativeInputIntegrityError(f"native input {artifact_spec.job}.{artifact_spec.name} is unavailable")


def read_json(run_root: Path, identity: Mapping[str, Any], limit: int) -> dict[str, Any]:
    path = verify_reference(run_root, identity)
    if path.stat().st_size > limit:
        raise ValueError("native input JSON exceeds its configured byte bound")
    with path.open("rb") as stream:
        payload = read_stream(stream, limit + 1)
    if len(payload) > limit or hashlib.sha256(payload).hexdigest() != identity["sha256"]:
        raise NativeInputIntegrityError("native JSON changed while reading")
    value = json.loads(payload)
    if not isinstance(value, dict):
        raise ValueError("native input JSON must be an object")
    return value


def accepted_framework(run_root: Path, job_id: str, limit: int) -> tuple[dict[str, Any], dict[str, Any]]:
    accepted = accepted_handoff(run_root, job_id)
    if accepted is None:
        raise ValueError(f"accepted upstream output is unavailable: {job_id}")
    path = safe_path(run_root, accepted.path)
    if path.stat().st_size > limit:
        raise ValueError("accepted handoff exceeds its byte bound")
    identity = reference(run_root, path)
    return dict(accepted.handoff), identity


_CMAKE_PROBE_PARTS = frozenset({"CMakeScratch", "CMakeTmp", "meson-private"})
_CMAKE_PROBE_PREFIXES = (
    "CompilerId", "CMakeCCompilerId", "CMakeCXXCompilerId",
    "CMakeDetermineCompilerABI", "CMakeCompilerABI",
)
_CAPABILITY_PROBE_FLAGS = frozenset({
    "--help", "-help", "-Wl,--help", "--version", "-dumpversion", "-dumpmachine",
    "-print-search-dirs", "--print-search-dirs",
})
_INTERMEDIATE_OBJECT_SUFFIXES = frozenset({".o", ".obj", ".d"})
_COMMAND_TOOL_KINDS = frozenset({"compiler", "linker-driver", "linker"})


def _normalize_workspace_rel(value: Any) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    normalized = value.replace("\\", "/").strip("/")
    if not normalized or ":" in normalized:
        return None
    parts = PurePosixPath(normalized).parts
    if any(part in {"", ".", ".."} for part in parts):
        return None
    return "/".join(parts)


_INTERNAL_BUILD_DIR_PARTS = frozenset({
    "CMakeFiles", ".cmake", "meson-private", "meson-info", "meson-logs",
    ".deps", ".libs", "autom4te.cache",
})


def _is_internal_build_dir_part(part: str) -> bool:
    return (
        part in _INTERNAL_BUILD_DIR_PARTS
        or part.endswith(".p")
        or part.startswith(".appsec-review-build-scratch")
    )


def _is_internal_build_metadata(path: str) -> bool:
    pure = PurePosixPath(path)
    return (
        any(_is_internal_build_dir_part(part) for part in pure.parts)
        or pure.name in {
            "CMakeCache.txt", "compile_commands.json", "build.ninja", ".ninja_deps", ".ninja_log",
            "config.log", "config.status", "libtool",
        }
        or pure.name.startswith("stamp-h")
        or pure.suffix.lower() in {".o", ".obj", ".lo", ".la", ".d", ".plo", ".tpo"}
    )


def _is_cmake_or_capability_probe(directory: str, argv: Sequence[Any]) -> bool:
    str_args = [arg for arg in argv[1:] if isinstance(arg, str)]
    if "-E" in str_args and "-" in str_args:
        return True
    for token in (directory, *str_args):
        if token in _CAPABILITY_PROBE_FLAGS:
            return True
        normalized = token.replace("\\", "/")
        parts = [part for part in normalized.split("/") if part and part != "."]
        if any(
            part in _CMAKE_PROBE_PARTS or part.startswith(".appsec-review-build-scratch")
            for part in parts
        ):
            return True
        if "CMakeFiles" in parts and any(
            part.startswith(_CMAKE_PROBE_PREFIXES) or "TryCompile" in part for part in parts
        ):
            return True
        if parts and (parts[-1].startswith(_CMAKE_PROBE_PREFIXES) or parts[-1].startswith("conftest.")):
            return True
    return False


def _command_tool_kind(row: Mapping[str, Any], exe: str, argv: Sequence[Any]) -> str | None:
    explicit = row.get("tool_kind")
    if isinstance(explicit, str) and explicit:
        return explicit
    return native_tool_kind(exe, [str(value) for value in argv])


def _row_output_paths(row: Mapping[str, Any], *, include_objects: bool = True) -> set[str]:
    paths: set[str] = set()
    for output in row.get("outputs", ()) or ():
        if not isinstance(output, Mapping):
            continue
        rel = _normalize_workspace_rel(output.get("workspace_path"))
        if rel is None:
            continue
        if not include_objects and PurePosixPath(rel).suffix.lower() in _INTERMEDIATE_OBJECT_SUFFIXES:
            continue
        paths.add(rel)
    return paths


def _receipt_build_outputs(
    receipt: Mapping[str, Any], command_rows: Sequence[Mapping[str, Any]],
) -> set[str]:
    outputs: set[str] = set()
    for item in receipt.get("artifacts", ()) or ():
        if not isinstance(item, Mapping) or item.get("artifact_origin") != "build-output":
            continue
        if item.get("kind") in {"object", "compile-database"}:
            continue
        rel = _normalize_workspace_rel(item.get("workspace_path"))
        if rel is not None:
            outputs.add(rel)
    for row in command_rows:
        if isinstance(row, Mapping):
            outputs.update(_row_output_paths(row, include_objects=False))
    return outputs


def collect_inputs(unit: UnitContext, receipts: list[Mapping[str, Any]]) -> dict[str, Any]:
    run_root, settings = unit.job.run_root, unit.job.config.settings
    limit = int(settings["sbom_input_bytes"])
    snapshot = unit.job.source_fingerprint
    frameworks, inputs = {}, []
    for job_id in ("job_target_catalog", "job_language_build", "job_artifact_indexing",
                   "job_evidence_collection"):
        framework, identity = accepted_framework(run_root, job_id, limit)
        framework_snapshot = (
            framework.get("target_snapshot")
            if job_id == "job_artifact_indexing" and framework.get("source_fingerprint") == "none"
            else framework.get("source_fingerprint")
        )
        if framework_snapshot != snapshot:
            raise NativeInputIntegrityError(f"{job_id} native input snapshot differs")
        frameworks[job_id] = framework
        inputs.append(identity)
    catalog_handoff = frameworks["job_target_catalog"]
    catalog_ref = _resolve_handoff_json_ref(
        run_root,
        catalog_handoff,
        "publish_catalog.publish_handoff",
        CATALOG_DOCUMENTS,
        preferred_names=("target-catalog.json", "catalog.json"),
        expected_schema="appsec-review/target-catalog/1",
    )
    catalog = read_json(run_root, catalog_ref, limit)
    if catalog.get("source_fingerprint") != snapshot:
        raise NativeInputIntegrityError("native catalog snapshot differs")
    partition_ref = member(
        catalog_handoff,
        catalog["artifacts"]["repository_discovery.partition_repository"],
        run_root=run_root,
    )
    partition = read_json(run_root, partition_ref, limit)
    if (partition.get("schema") != "appsec-review/repository-partition/1"
            or partition.get("source_fingerprint") != snapshot):
        raise NativeInputIntegrityError("native source partition schema/snapshot differs")
    inputs.extend((catalog_ref, partition_ref))
    partition_files = partition.get("files", ())
    target_digests = {item["path"]: item["sha256"] for item in partition_files}
    target_root = getattr(unit.job, "target_root", None)
    target_digest_cache: dict[str, str | None] = dict(target_digests)

    def _lookup_target_digest(relative: str) -> str | None:
        if relative in target_digest_cache:
            return target_digest_cache[relative]
        resolved: str | None = None
        if isinstance(target_root, Path) and target_root.is_dir():
            try:
                candidate = safe_path(target_root, relative)
            except ValueError:
                candidate = None
            if candidate is not None and candidate.is_file():
                resolved = file_sha256(candidate)
        target_digest_cache[relative] = resolved
        return resolved

    files = [{
        "domain": "target", "root_id": "target", "path": item["path"],
        "sha256": item["sha256"], "size_bytes": item["size_bytes"],
        "upstream": partition_ref, "backing": None,
    } for item in partition_files]
    inherited = [gap("upstream_partial", "target-catalog", format_gap_reason(item))
                 for item in partition.get("gaps", ())]
    exclusions = partition.get("configured_exclusions", [])
    if exclusions:
        inherited.append(gap("upstream_partial", "target-catalog",
                             "catalog exclusions limit native source coverage"))
        folders = [item["path"] for item in exclusions
                   if isinstance(item, Mapping) and str(item.get("path")).endswith("/")]
        if folders:
            inherited.append(gap("upstream_partial", "target-catalog",
                                 f"{len(folders)} excluded folder(s) were not searched for Java archives: "
                                 f"{', '.join(folders[:20])}"))
    commands, artifacts, workspace_roots = [], [], {}
    language_handoff = frameworks["job_language_build"]
    language_ref = _resolve_handoff_json_ref(
        run_root,
        language_handoff,
        "acceptance.publish_handoff",
        LANGUAGE_BUILD_RECEIPTS,
        preferred_names=("language-build-handoff.json", "language-build-receipts.json"),
    )
    language = read_json(run_root, language_ref, limit)
    if language.get("source_fingerprint") != snapshot:
        raise NativeInputIntegrityError("native build snapshot differs")
    if canonical_json(receipts) != canonical_json(language.get("receipts", [])):
        raise NativeInputIntegrityError("native receipts differ from accepted language publication")
    inputs.append(language_ref)
    for ordinal, receipt in enumerate(receipts):
        root_id = str(receipt["build_unit_id"])
        workspace = receipt.get("workspace")
        if workspace is not None:
            workspace_roots[root_id] = str(workspace)
            safe_path(run_root, str(workspace))
        protected = receipt.get("protected_compile_commands")
        raw_rows: Sequence[Any] = ()
        protected_ref: Mapping[str, Any] | None = None
        if isinstance(protected, Mapping):
            protected_ref = member(language_handoff, protected, run_root=run_root)
            document = read_json(run_root, protected_ref, limit)
            if document.get("schema") != "appsec-review/protected-compile-commands/1":
                raise ValueError("native protected command schema is unsupported")
            inputs.append(protected_ref)
            raw_rows = document.get("rows", ())
        unit_build_outputs = _receipt_build_outputs(
            receipt, [row for row in raw_rows if isinstance(row, Mapping)],
        )
        driver_link_outputs: set[str] = set()
        for row in raw_rows:
            if not isinstance(row, Mapping):
                continue
            argv = row.get("argv")
            if not isinstance(argv, list) or not argv:
                continue
            exe = str(argv[0]).replace("\\", "/")
            if exe.startswith("/capture/"):
                continue
            raw_dir = (row.get("working_directory")
                       if row.get("working_directory") is not None else row.get("directory", "."))
            probe_dir = str(raw_dir or ".").replace("\\", "/")
            if _is_cmake_or_capability_probe(probe_dir, argv):
                continue
            if _command_tool_kind(row, exe, argv) == "linker-driver":
                driver_link_outputs.update(_row_output_paths(row))
        if protected_ref is not None:
            for index, row in enumerate(raw_rows):
                argv = row.get("argv")
                if not isinstance(argv, list) or not argv:
                    if receipt.get("family") == "native":
                        inherited.append(gap("unsupported_metadata", root_id,
                                             "accepted native command has no retained argument vector"))
                    continue
                exe = str(argv[0]).replace("\\", "/")
                if exe.startswith("/capture/"):
                    continue
                exe_name = PurePosixPath(exe).name.lower()
                if exe_name in {"cc1", "cc1plus"} or (
                    len(argv) > 1 and str(argv[1]) in {"-cc1", "-cc1as"}
                ):
                    continue
                kind = _command_tool_kind(row, exe, argv)
                if kind not in _COMMAND_TOOL_KINDS:
                    continue
                raw_dir = (row.get("working_directory")
                           if row.get("working_directory") is not None else row.get("directory", "."))
                directory = str(raw_dir or ".").replace("\\", "/")
                if directory not in {".", "/"}:
                    directory = directory.rstrip("/") or ("/" if directory.startswith("/") else ".")
                if _is_cmake_or_capability_probe(directory, argv):
                    continue
                if kind == "linker":
                    row_outputs = _row_output_paths(row)
                    if row_outputs and row_outputs <= driver_link_outputs:
                        continue
                command_domain, command_root = "workspace", root_id
                for prefix in ("/workspace", "/target"):
                    if directory == prefix or directory.startswith(prefix + "/"):
                        directory = directory[len(prefix):].lstrip("/") or "."
                        if prefix == "/target":
                            command_domain, command_root = "target", "target"
                        break
                if PurePosixPath(directory).is_absolute() or ":" in directory:
                    inherited.append(gap("unmapped_path", root_id,
                                         "protected working directory has no accepted mapping"))
                    continue
                commands.append({
                    **row, "root_id": command_root, "domain": command_domain, "directory": directory,
                    **({"build_outputs": sorted(unit_build_outputs)}
                       if command_domain == "workspace" and unit_build_outputs else {}),
                    "path_mappings": {
                        "/workspace": {"domain": "workspace", "root_id": root_id, "path": "."},
                        "/target": {"domain": "target", "root_id": "target", "path": "."},
                    },
                    "evidence_source": {"artifact": protected_ref, "json_pointer": f"/rows/{index}"},
                })
        manifest_identity = receipt.get("workspace_manifest")
        if isinstance(manifest_identity, Mapping) and workspace is not None:
            manifest_ref = member(language_handoff, manifest_identity, run_root=run_root)
            manifest = read_json(run_root, manifest_ref, limit)
            inputs.append(manifest_ref)
            workspace_root = safe_path(run_root, str(workspace))
            manifest_files = {
                relative: digest
                for relative, digest in sorted(manifest.get("files", {}).items())
                if not _is_internal_build_metadata(relative) and relative not in unit_build_outputs
            }
            modified_localities = {
                _locality(relative)
                for relative, digest in manifest_files.items()
                if _lookup_target_digest(relative) != digest
            }
            for relative, digest in sorted(manifest_files.items()):
                if _locality(relative) not in modified_localities:
                    continue
                path = safe_path(workspace_root, relative)
                files.append({
                    "domain": "workspace", "root_id": root_id, "path": relative, "sha256": digest,
                    "size_bytes": path.stat().st_size if path.is_file() else 0,
                    "upstream": manifest_ref, "backing": None,
                })
        for index, item in enumerate(receipt.get("artifacts", ())):
            if item.get("kind") in {"object", "compile-database"} or (
                item.get("scope_role") == "intermediate_evidence"
            ):
                continue
            is_build_output = item.get("artifact_origin") == "build-output"
            if is_build_output and not item.get("loader_dependencies"):
                continue
            artifacts.append({
                **item, "path": item.get("workspace_path") or item.get("path", ""),
                "root_id": root_id, "domain": "workspace",
                **({"build_output": True, "build_outputs": sorted(unit_build_outputs)}
                   if is_build_output else {}),
                "evidence_source": {
                    "artifact": language_ref, "json_pointer": f"/receipts/{ordinal}/artifacts/{index}",
                },
            })
    artifact_handoff = frameworks["job_artifact_indexing"]
    artifact_ref = _resolve_handoff_json_ref(
        run_root,
        artifact_handoff,
        "acceptance.publish_handoff",
        ARTIFACT_INDEX_SUMMARY,
        preferred_names=(
            "accepted-index.json",
            "artifact-index-handoff.json",
            "artifact-index-summary.json",
        ),
        expected_schema=("appsec-review/artifact-indexing/1", "appsec-review/artifact-index/1"),
    )
    artifact_document = read_json(run_root, artifact_ref, limit)
    if artifact_document.get("source_fingerprint") != snapshot:
        raise NativeInputIntegrityError("artifact index native snapshot differs")
    inputs.append(artifact_ref)
    for index, item in enumerate(artifact_document.get("target_artifacts", ())):
        artifacts.append({
            **item, "root_id": "target", "domain": "target",
            "evidence_source": {"artifact": artifact_ref, "json_pointer": f"/target_artifacts/{index}"},
        })
    inherited.extend(gap("upstream_partial", "language-build", format_gap_reason(item))
                     for item in language.get("gaps", ()))
    inherited.extend(gap("upstream_partial", "artifact-index", format_gap_reason(item))
                     for item in artifact_document.get("gaps", ()))
    if artifacts:
        inherited.append(gap("artifact_inventory_not_merged", "artifact-index",
                             "artifact filename/loader evidence is included; artifact scanner SBOMs are not merged"))
    syft_handoff = frameworks["job_evidence_collection"]
    scan = syft_handoff.get("outputs", {}).get("software_inventory.syft_scan", {})
    if not isinstance(scan, Mapping) or not isinstance(scan.get("artifact"), Mapping):
        for artifact_spec in (STATIC_TOOL_EVIDENCE, STATIC_TOOL_IO):
            found = False
            for resolved_item in resolve_artifact_inputs(run_root, artifact_spec):
                if resolved_item.path.suffix != ".json":
                    continue
                if resolved_item.path.name == "syft-evidence.json" or "syft" in resolved_item.path.name.lower():
                    try:
                        cand_doc = json.loads(read_file_text(resolved_item.path))
                    except (OSError, ValueError):
                        continue
                    if isinstance(cand_doc, Mapping) and (
                        "source_inventory" in cand_doc or cand_doc.get("tool_id") == "tool-syft"
                    ):
                        scan = {
                            "artifact": reference(run_root, resolved_item.path),
                            "terminal_status": syft_handoff.get("completion_status", "SUCCEEDED"),
                        }
                        found = True
                        break
            if found:
                break
    source = None
    if isinstance(scan.get("artifact"), Mapping):
        envelope_ref = member(syft_handoff, scan["artifact"], run_root=run_root)
        envelope = read_json(run_root, envelope_ref, limit)
        if envelope.get("target_fingerprint") != snapshot:
            raise NativeInputIntegrityError("source Syft evidence snapshot differs")
        inputs.append(envelope_ref)
        source_identity = envelope.get("source_inventory")
        source_path = (source_identity or {}).get("path") or scan.get("scanner_output")
        if scan.get("terminal_status") in {"SUCCEEDED", "PARTIAL", "COMPLETED_WITH_GAPS"} and source_path:
            matching = [item for item in envelope.get("raw_artifacts", ())
                        if item.get("path") == source_path]
            if len(matching) != 1:
                raise NativeInputIntegrityError("source Syft bytes are not bound to accepted evidence")
            source = member(syft_handoff, matching[0], run_root=run_root)
            if source_identity is not None and dict(source_identity) != source:
                raise NativeInputIntegrityError("source Syft publication identity differs")
            read_json(run_root, source, limit)
            inputs.append(source)
        if envelope.get("exclusions_and_gaps"):
            inherited.append(gap("upstream_partial", "source-syft",
                                 "; ".join(format_gap_reason(item) for item in envelope["exclusions_and_gaps"])[:4096]))
    if source is None:
        inherited.append(gap("input_missing", "source-syft",
                             "accepted source Syft inventory is unavailable; native-only publication"))
    normalized = {}
    for kind, rows in (("commands", commands), ("artifacts", artifacts)):
        normalized[kind] = [
            {**{key: value for key, value in row.items() if key != "evidence_source"},
             "accepted_source": row["evidence_source"]}
            for row in rows
        ]
    aux_dir = (
        unit.job.output_dir(DEPENDENCY_AUXILIARY_IO)
        if hasattr(unit.job, "output_dir")
        else unit.unit_root
    )
    normalized_path = aux_dir / "protected-native-inputs.json"
    protected_json(normalized_path, {
        "schema": "appsec-review/native-inputs/1", "source_fingerprint": snapshot, **normalized,
    })
    if hasattr(unit.job, "output_dir"):
        normalized_path.chmod(0o600)
        normalized_ref = reference(run_root, normalized_path)
    else:
        normalized_ref = put_bytes(run_root, normalized_path.read_bytes())
        safe_path(run_root, normalized_ref["path"]).chmod(0o600)
    inputs.append(normalized_ref)
    for kind, rows in (("commands", commands), ("artifacts", artifacts)):
        for index, row in enumerate(rows):
            row["evidence_source"] = {
                "artifact": normalized_ref, "json_pointer": f"/{kind}/{index}",
            }
    raw_started_at = catalog_handoff.get("started_at")
    if not raw_started_at:
        status_rel = (catalog_handoff.get("resolving_paths") or {}).get("status")
        if isinstance(status_rel, str) and status_rel:
            status_file = safe_path(run_root, status_rel)
            if status_file.is_file():
                status_doc = json.loads(status_file.read_text(encoding="utf-8"))
                raw_started_at = status_doc.get("started_at") or status_doc.get("completed_at")
    if not raw_started_at:
        raw_started_at = "1970-01-01T00:00:00Z"
    created = datetime.fromisoformat(str(raw_started_at).replace("Z", "+00:00"))
    if created.tzinfo is None:
        raise ValueError("accepted catalog timestamp lacks timezone")
    unity_inventory = collect_unity_inventory(unit, files)
    unity_path = aux_dir / "unity-inventory.json"
    atomic_json(unity_path, unity_inventory)
    unity_ref = reference(run_root, unity_path)
    inputs.append(unity_ref)
    return {
        "native_files": files, "native_invocations": commands, "native_artifacts": artifacts,
        "native_workspace_roots": workspace_roots, "native_input_identities": inputs,
        "native_gaps": inherited, "native_exclusions": exclusions,
        "native_catalog_gaps": [format_gap_reason(item) for item in partition.get("gaps", ())],
        "uncatalogued_archives": uncatalogued_archives(partition),
        "native_created": created.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "source_syft": source,
        "unity_inventory": unity_inventory, "unity_inventory_artifact": unity_ref,
    }


def uncatalogued_archives(partition: Mapping[str, Any]) -> list[dict[str, str]]:
    """Archives the catalog names without admitting them as artifacts, each with the reason."""
    named = [(item, str(item.get("reason") or item.get("kind") or "unknown"))
             for item in partition.get("gaps", ()) if isinstance(item, Mapping)]
    named += [(item, f"left out by the configured exclusion {item.get('pattern')} ({item.get('scope')})")
              for item in partition.get("configured_exclusions", ()) if isinstance(item, Mapping)]
    named += [(item, "not a binary archive (for example a storage pointer file)")
              for item in partition.get("files", ())]
    return [{"path": str(item["path"]), "reason": reason} for item, reason in named if is_archive(item.get("path"))]


def collect_unity_inventory(unit: UnitContext, files: list[Mapping[str, Any]]) -> dict[str, Any]:
    """Use only the accepted target partition, independently of catalog engine annotations."""
    from appsec_review.jobs.engine_discovery import discover_unity, unity_configuration_fingerprint

    def read_descriptor(record: Mapping[str, Any], limit: int) -> bytes:
        root = unit.job.target_root
        if root is None:
            raise ValueError("Unity target source root is unavailable")
        lexical = root
        for component in PurePosixPath(record["path"]).parts:
            lexical = lexical / component
            if lexical.is_symlink():
                raise ValueError("Unity accepted descriptor traverses a symlink")
        native_record = {**record, "domain": "target", "root_id": "target"}
        return read_native_file(unit, native_record, limit, {})

    unity = discover_unity(
        ({key: item[key] for key in ("path", "sha256", "size_bytes")}
         for item in files if item.get("domain") == "target"),
        read_text=read_descriptor,
    )
    for project in unity["projects"]:
        project["configuration_fingerprint"] = unity_configuration_fingerprint(
            project, unit.job.source_fingerprint)
    unity.update(schema="appsec-review/unity-inventory/1",
                 source_fingerprint=unit.job.source_fingerprint)
    return unity


def read_native_file(unit: UnitContext, record: NativeFile, limit: int,
                     workspace_roots: Mapping[str, str]) -> bytes:
    try:
        if record["domain"] == "target":
            if unit.job.target_root is None:
                raise ValueError("target source root is unavailable")
            root = unit.job.target_root
        else:
            root = safe_path(unit.job.run_root, workspace_roots[record["root_id"]])
        path = safe_path(root, record["path"])
        if path.stat().st_size != record["size_bytes"]:
            raise NativeInputIntegrityError("native source size changed")
        with path.open("rb") as stream:
            payload = stream.read(limit + 1)
        if (len(payload) != record["size_bytes"]
                or hashlib.sha256(payload).hexdigest() != record["sha256"]):
            raise NativeInputIntegrityError("native source bytes changed")
        if record["domain"] == "workspace":
            if hasattr(unit.job, "output_dir"):
                backing_path = (
                    unit.job.output_dir(DEPENDENCY_AUXILIARY_IO)
                    / "workspace-backing"
                    / f"{record['sha256']}.bin"
                )
                backing_path.parent.mkdir(parents=True, exist_ok=True)
                if not backing_path.is_file():
                    atomic_bytes(backing_path, payload)
                record["backing"] = reference(unit.job.run_root, backing_path)
            else:
                record["backing"] = put_bytes(unit.job.run_root, payload)
        return payload
    except ValueError as exc:
        if isinstance(exc, NativeInputIntegrityError):
            raise
        raise NativeInputIntegrityError(str(exc)) from exc


def convert_syft(source: Mapping[str, Any], *, unit: UnitContext) -> SpdxBaseline:
    from .sbom import validate_spdx
    root = unit.job.run_root
    try:
        source_path = verify_reference(root, source)
    except ValueError as exc:
        raise NativeInputIntegrityError("source Syft inventory integrity changed") from exc
    settings = unit.job.config.settings
    if source_path.stat().st_size > settings["sbom_input_bytes"]:
        raise ValueError("source Syft inventory exceeds conversion byte bound")
    scope = hashlib.sha256(canonical_json({
        "job": "job_dependency_intelligence", "attempt": unit.job.attempt_id, "unit": unit.unit_id,
    })).hexdigest()[:24]
    # Docker Desktop cannot reliably bind the deeply nested task directory on Windows.
    staging = root / "data" / "native-sbom" / scope
    scratch, empty = staging / "conversion", staging / "target"
    scratch.mkdir(parents=True, exist_ok=True)
    empty.mkdir(parents=True, exist_ok=True)
    payload = source_path.read_bytes()
    if len(payload) != source["size_bytes"] or hashlib.sha256(payload).hexdigest() != source["sha256"]:
        raise NativeInputIntegrityError("source Syft inventory changed while staging")
    staged_source = staging / "syft.json"
    atomic_bytes(staged_source, payload)
    try:
        catalog = load_catalog(unit.job.repository_root)
        tool = catalog.tool("tool-syft")
        tool = replace(tool, timeout_seconds=min(tool.timeout_seconds,
                                                settings["sbom_conversion_timeout_seconds"]))
        catalog = replace(catalog, tools={**catalog.tools, "tool-syft": tool})
        executor = ContainerExecutor(catalog, root)
        image = executor.resolve_image(tool)
        result = executor.execute(ExecutionRequest(
            "tool-syft", (tool.executable, "convert", "/inputs/syft.json",
                          "--output", "spdx-json=/scratch/baseline.spdx.json"),
            empty, scratch, extra_mounts=(Mount(staged_source, "/inputs/syft.json", True),),
            file_size_limit_bytes=settings["sbom_output_bytes"],
        ))
    except (RuntimeError, ValueError, OSError) as exc:
        raise NativeSbomInfrastructureError(f"Syft conversion runtime unavailable: {exc}") from exc
    if hasattr(unit.job, "output_dir"):
        conv_dir = unit.job.output_dir(DEPENDENCY_AUXILIARY_IO) / "syft-conversion"
        conv_dir.mkdir(parents=True, exist_ok=True)
        input_out = conv_dir / "syft-input.json"
        exec_out = conv_dir / "execution-receipt.json"
        stdout_out = conv_dir / "stdout.log"
        stderr_out = conv_dir / "stderr.log"
        atomic_bytes(input_out, payload)
        atomic_bytes(exec_out, (root / result.receipt_path).read_bytes())
        atomic_bytes(stdout_out, (root / result.stdout_path).read_bytes())
        atomic_bytes(stderr_out, (root / result.stderr_path).read_bytes())
        atomic_json(conv_dir / "conversion.json", {
            "input": reference(root, input_out),
            "execution": reference(root, exec_out),
            "stdout": reference(root, stdout_out),
            "stderr": reference(root, stderr_out),
        })
    else:
        conv_dir = unit.unit_root
        atomic_json(conv_dir / "conversion.json", {
            "input": reference(root, staged_source),
            "execution": reference(root, root / result.receipt_path),
            "stdout": reference(root, root / result.stdout_path),
            "stderr": reference(root, root / result.stderr_path),
        })
    if result.exit_code != 0 or result.timed_out or result.oom_killed or result.file_size_limit_reached:
        raise RuntimeError(f"Syft SPDX conversion failed ({result.terminal_status}, exit={result.exit_code})")
    output = scratch / "baseline.spdx.json"
    output_ref = reference(root, output)
    document = read_json(root, output_ref, settings["sbom_input_bytes"])
    validate_spdx(document, bounds=sbom_bounds(settings))
    destination = conv_dir / "baseline.spdx.json"
    atomic_bytes(destination, output.read_bytes())
    return {
        "document": document, "artifact": reference(root, destination), "source_artifact": dict(source),
        "tool_identity": {"tool_id": "tool-syft", "version": tool.version, "image_id": image},
    }


def publish_sbom(unit: UnitContext, converter: Converter | None) -> dict[str, Any]:
    from .sbom import build_spdx, schema_sha256
    loaded, detected = unit.output("inputs.load_accepted"), unit.output("resolution.investigate_components")
    discovery = detected["native_discovery_document"]
    settings = unit.job.config.settings
    counters = {name: 0 for name in METRIC_COUNTERS}
    counters.update(discovery["metrics"])
    gaps = list(discovery["gaps"])
    baselines = []
    conversion_status, validation_status = "FAILED", "SUCCEEDED"
    computation = {
        "inputs": loaded["native_input_identities"], "source_fingerprint": unit.job.source_fingerprint,
        "native_bounds": asdict(native_bounds(settings)), "sbom_bounds": asdict(sbom_bounds(settings)),
        "discovery": DISCOVERY_IDENTITY, "merge": MERGE_IDENTITY, "schema_sha256": schema_sha256(),
        "native_inference": [unit.output(unit_id)["artifact"] for unit_id in (
            "resolution.curate_components", "resolution.investigate_components")],
    }
    baseline_ref = None
    with operation_span(unit.job.events, "native-sbom.publication", unit_id=unit.unit_id) as span:
        source = loaded["source_syft"]
        if source is not None:
            with operation_span(unit.job.events, "native-sbom.conversion", unit_id=unit.unit_id) as conversion_span:
                try:
                    baseline = (converter or convert_syft)(source, unit=unit)
                    try:
                        verify_reference(unit.job.run_root, baseline["artifact"])
                    except (ValueError, KeyError) as exc:
                        raise NativeInputIntegrityError("converter artifact identity changed") from exc
                    if dict(baseline["source_artifact"]) != dict(source):
                        raise NativeInputIntegrityError("converter source identity changed")
                    document = read_json(unit.job.run_root, baseline["artifact"], settings["sbom_input_bytes"])
                    if document != baseline["document"]:
                        raise NativeInputIntegrityError("converter document differs from retained bytes")
                    baselines.append(baseline)
                    baseline_ref = baseline["artifact"]
                    conversion_status = "SUCCEEDED"
                except (NativeInputIntegrityError, NativeSbomInfrastructureError):
                    raise
                except (RuntimeError, ValueError, OSError) as exc:
                    conversion_span.status = "FAILED"
                    gaps.append(gap("sbom_conversion_failed", "source-syft",
                                    f"{type(exc).__name__}: {exc}"))
        fingerprint = hashlib.sha256(canonical_json({
            **computation, "converter": [dict(item["tool_identity"]) for item in baselines],
            "conversion_status": conversion_status,
        })).hexdigest()
        artifact = None
        try:
            result = build_spdx(
                source_fingerprint=unit.job.source_fingerprint, created=loaded["native_created"],
                baselines=baselines, discovery=discovery,
                input_identities=[*loaded["native_input_identities"], *computation["native_inference"]],
                bounds=sbom_bounds(settings),
            )
            from .unity import enrich_unity_spdx
            result = enrich_unity_spdx(
                result, loaded.get("unity_inventory", {}),
                source_fingerprint=unit.job.source_fingerprint, bounds=sbom_bounds(settings))
            gaps.extend(result["gaps"])
            counters.update(result["metrics"])
            document_path = (
                unit.job.output_file(NATIVE_SPDX, "enriched.spdx.json")
                if hasattr(unit.job, "output_file")
                else unit.unit_root / "enriched.spdx.json"
            )
            atomic_json(document_path, result["document"])
            artifact = reference(unit.job.run_root, document_path)
            counters["output_bytes"] = artifact["size_bytes"]
            provenance = dict(result["provenance"])
            fingerprint = provenance["input_fingerprint"]
        except SpdxValidationError as exc:
            validation_status = "FAILED"
            gaps.append(gap("sbom_validation_failed", "spdx-publication", str(exc)))
            provenance = {
                "schema": "appsec-review/native-sbom-provenance/1",
                "source_fingerprint": unit.job.source_fingerprint, "packages": [],
                "input_fingerprint": fingerprint,
                "input_identities": loaded["native_input_identities"], "gaps": gaps,
            }
        unique_gaps = {canonical_json(item): item for item in gaps}
        gaps = [unique_gaps[key] for key in sorted(unique_gaps)]
        status = "FAILED" if artifact is None else "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"
        span.status = status
        provenance_path = (
            unit.job.output_file(NATIVE_SBOM_PROVENANCE, "native-sbom-provenance.json")
            if hasattr(unit.job, "output_file")
            else unit.unit_root / "native-sbom-provenance.json"
        )
        atomic_json(provenance_path, provenance)
        metrics = {
            "schema": METRICS_SCHEMA, "source_fingerprint": unit.job.source_fingerprint,
            "run_id": unit.job.run_id, "job_id": "job_dependency_intelligence",
            "attempt_id": unit.job.attempt_id, "unit_id": unit.unit_id, "status": status,
            "discovery_status": "COMPLETED_WITH_GAPS" if discovery["gaps"] else "SUCCEEDED",
            "conversion_status": conversion_status, "validation_status": validation_status,
            "input_fingerprint": fingerprint, "sbom_sha256": artifact["sha256"] if artifact else None,
            "counters": counters, "gaps_by_kind": dict(sorted(Counter(item["kind"] for item in gaps).items())),
        }
        metrics_path = (
            unit.job.output_file(NATIVE_SBOM_METRICS, "native-sbom-metrics.json")
            if hasattr(unit.job, "output_file")
            else unit.unit_root / "native-sbom-metrics.json"
        )
        atomic_json(metrics_path, metrics)
        metrics_ref = reference(unit.job.run_root, metrics_path)
        conversion_path = (
            unit.job.output_dir(DEPENDENCY_AUXILIARY_IO) / "syft-conversion" / "conversion.json"
            if hasattr(unit.job, "output_dir")
            else unit.unit_root / "conversion.json"
        )
        conversion = (json.loads(conversion_path.read_bytes()) if conversion_path.is_file() else None)
        unit.job.events.write("NATIVE_SBOM_RESULT", unit_id=unit.unit_id,
                              metrics_receipt=metrics_ref, input_fingerprint=fingerprint)
        return {
            "format": "spdx-json", "spec_version": "2.3", "status": status,
            "artifact": artifact, "baseline": baseline_ref,
            "conversion": conversion,
            "provenance": reference(unit.job.run_root, provenance_path), "metrics": metrics_ref,
            "input_fingerprint": fingerprint, "schema_sha256": schema_sha256(),
            "bounds": asdict(sbom_bounds(settings)), "gaps": gaps,
            "inference_metrics": [unit.output(unit_id)["inference_metrics"] for unit_id in (
                "resolution.curate_components", "resolution.investigate_components")],
            "terminal_status": "COMPLETED_WITH_GAPS" if gaps or status == "FAILED" else "SUCCEEDED",
        }


def validate_publication(run_root: Path, framework: Mapping[str, Any],
                         document: Mapping[str, Any]) -> None:
    from .sbom import schema_sha256, validate_spdx
    sbom = document["sbom"]
    if (sbom.get("format") != "spdx-json" or sbom.get("spec_version") != "2.3"
            or sbom.get("schema_sha256") != schema_sha256()):
        raise ValueError("accepted native SPDX standard/schema identity changed")
    bounds = SbomBounds(**sbom["bounds"])
    discovery = read_json(
        run_root,
        member(framework, document["native_discovery"], run_root=run_root),
        bounds.output_bytes,
    )
    if (discovery.get("schema") != "appsec-review/native-discovery/1"
            or discovery.get("source_fingerprint") != document["source_fingerprint"]):
        raise NativeInputIntegrityError("accepted native discovery snapshot changed")
    evidence_ids = {item["evidence_id"] for item in discovery["evidence"]}
    from .native_sbom_contracts import evidence_identity
    for evidence in discovery["evidence"]:
        if (evidence["evidence_id"] != evidence_identity(evidence)
                or evidence["source_fingerprint"] != document["source_fingerprint"]):
            raise NativeInputIntegrityError("accepted native evidence identity changed")
        verify_reference(
            run_root,
            _bound_or_upstream_member(run_root, framework, document, evidence["upstream"]),
        )
        if evidence.get("backing"):
            verify_reference(
                run_root,
                _bound_or_upstream_member(run_root, framework, document, evidence["backing"]),
            )
    for candidate in discovery["candidates"]:
        if not set(candidate["evidence_ids"]) <= evidence_ids:
            raise NativeInputIntegrityError("accepted native candidate evidence is unresolved")
    provenance = read_json(
        run_root,
        member(framework, sbom["provenance"], run_root=run_root),
        bounds.output_bytes,
    )
    if provenance.get("schema") != "appsec-review/native-sbom-provenance/1":
        raise ValueError("accepted native SPDX provenance schema changed")
    if (provenance.get("source_fingerprint") != document["source_fingerprint"]
            or provenance.get("input_fingerprint") != sbom["input_fingerprint"]):
        raise NativeInputIntegrityError("accepted native SPDX provenance snapshot/input changed")
    if document.get("unity_inventory") is not None:
        unity = read_json(
            run_root,
            member(framework, document["unity_inventory"], run_root=run_root),
            bounds.output_bytes,
        )
        if (unity.get("schema") != "appsec-review/unity-inventory/1"
                or unity.get("source_fingerprint") != document["source_fingerprint"]):
            raise NativeInputIntegrityError("accepted Unity inventory schema/snapshot changed")
        engine_metadata = provenance.get("unity_metadata")
        if sbom.get("artifact") and (unity.get("projects") or unity.get("gaps")):
            if (not isinstance(engine_metadata, Mapping)
                    or engine_metadata.get("inventory_sha256")
                    != hashlib.sha256(canonical_json(unity)).hexdigest()):
                raise NativeInputIntegrityError("accepted Unity inventory provenance differs")
    for identity in (sbom.get("conversion") or {}).values():
        verify_reference(run_root, member(framework, identity, run_root=run_root))
    metrics = read_json(
        run_root,
        member(framework, sbom["metrics"], run_root=run_root),
        bounds.output_bytes,
    )
    if (metrics.get("schema") != METRICS_SCHEMA or metrics.get("status") != sbom["status"]
            or metrics.get("input_fingerprint") != sbom["input_fingerprint"]
            or metrics.get("source_fingerprint") != document["source_fingerprint"]
            or set(metrics.get("counters", {})) != set(METRIC_COUNTERS)
            or any(type(value) is not int or value < 0 for value in metrics["counters"].values())):
        raise ValueError("accepted native SPDX metrics binding changed")
    if "inference_metrics" in sbom:
        from .native_inference_integration import validate_inference_publication
        validate_inference_publication(run_root, framework, document)
    if sbom.get("baseline"):
        validate_spdx(
            read_json(run_root, member(framework, sbom["baseline"], run_root=run_root), bounds.input_bytes),
            bounds=bounds,
        )
    if sbom.get("artifact"):
        identity = member(framework, sbom["artifact"], run_root=run_root)
        spdx = read_json(run_root, identity, bounds.output_bytes)
        validate_spdx(spdx, bounds=bounds)
        package_ids = {item["SPDXID"] for item in spdx.get("packages", ())}
        if set(provenance.get("packages", {})) != package_ids:
            raise NativeInputIntegrityError("accepted SPDX package provenance is incomplete")
        candidate_ids = {item["candidate_id"] for item in discovery["candidates"]}
        for package in provenance["packages"].values():
            if (not set(package.get("evidence_ids", ())) <= evidence_ids
                    or not set(package.get("native_candidate_ids", ())) <= candidate_ids):
                raise NativeInputIntegrityError("accepted SPDX provenance evidence is unresolved")
            for baseline in package.get("baseline_packages", ()):
                verify_reference(run_root, member(framework, baseline["artifact"], run_root=run_root))
                verify_reference(
                    run_root,
                    _bound_or_upstream_member(run_root, framework, document, baseline["source_artifact"]),
                )
        if (sbom["status"] not in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}
                or metrics["sbom_sha256"] != identity["sha256"]
                or metrics["counters"]["output_bytes"] != identity["size_bytes"]):
            raise ValueError("accepted native SPDX publication status/hash changed")
    elif sbom["status"] != "FAILED" or metrics["sbom_sha256"] is not None:
        raise ValueError("accepted native SPDX publication has no standard document")
