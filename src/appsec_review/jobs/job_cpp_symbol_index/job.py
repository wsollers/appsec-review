"""Independent C/C++ semantic symbol index built with the pinned clangd-indexer.

The job consumes only the accepted ``job_cpp_compiled_analysis`` handoff. For every accepted
project scope it runs ``tool-clangd-indexer`` over the exact accepted compile commands, then
normalizes declarations, definitions, and call/reference edges between accepted symbols into an
``analysis`` retrieval shard. It does not depend on, or wait for, any other indexing job.
"""

from __future__ import annotations

from appsec_review.storage.shared import PublicationThreadPoolExecutor as ThreadPoolExecutor
from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
from typing import Any, Mapping
from urllib.parse import unquote, urlparse

from appsec_review.config.first_party import job_dispositions
from appsec_review.jobs.artifacts import (
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
    CLANG_AST,
    CLANGD_COVERAGE,
    CLANGD_SUMMARY,
    CLANGD_SYMBOLS,
    CLANGD_TOOL_IO,
    COMPONENTS,
    CPP_BINARY_SYMBOLS,
    CPP_BLOCKED_BRANCHES,
    CPP_BUILD_GRAPH,
    CPP_CASE_MATERIAL,
    CPP_PLAN_AND_SUMMARY,
    DECLARATION_SYMBOLS,
    INFER_OBSERVATIONS,
    LLVM_IR,
    SOURCE_FILES,
    STATIC_TOOL_EVIDENCE,
    STATIC_TOOL_IO,
    STATIC_TOOL_OBSERVATIONS,
    TARGET_ARTIFACT_INPUTS,
    TARGET_DOCUMENTS,
)
from appsec_review.jobs.cpp_index_scopes import (
    SOURCE_MOUNT,
    CheckpointIntegrityError,
    IndexScope,
    accepted_cpp_scopes,
    artifact,
    checkpoint_identity,
    execute_scope_tool,
    partition_compile_commands,
    save_scope_checkpoint,
    scope_checkpoint,
    tool_identity,
)
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind,
    RelationRecord,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.retrieval.core import resolve_context_manifest
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.review.dispositions import FIRST_PARTY, SourceDispositions
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.contracts import TargetAccess
from appsec_review.storage import atomic_json, file_sha256, verify_run_artifact

from .clangd_yaml import StreamState, iter_documents, iter_tagged, parse_documents
from .settings import CppSymbolIndexSettings


JOB_ID = "job_cpp_symbol_index"
PRODUCES = (
    CLANGD_SYMBOLS,
    CLANGD_COVERAGE,
    CLANGD_SUMMARY,
    CLANGD_TOOL_IO,
)
CONSUMES = (
    CPP_BUILD_GRAPH,
    CLANG_AST,
    LLVM_IR,
    INFER_OBSERVATIONS,
    CPP_BINARY_SYMBOLS,
    CPP_BLOCKED_BRANCHES,
    CPP_PLAN_AND_SUMMARY,
    CPP_CASE_MATERIAL,
    STATIC_TOOL_OBSERVATIONS,
    STATIC_TOOL_EVIDENCE,
    STATIC_TOOL_IO,
    TARGET_ARTIFACT_INPUTS,
    SOURCE_FILES,
    DECLARATION_SYMBOLS,
    COMPONENTS,
    TARGET_DOCUMENTS,
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
)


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


def _publish_scope_artifacts(
    unit: UnitContext,
    *,
    results: list[Mapping[str, Any]],
    unavailable: Mapping[str, str],
    gaps: Sequence[str],
    upstream_manifest: Mapping[str, Any] | None = None,
    empty_reason: str = "no accepted C/C++ scopes",
) -> dict[str, Any]:
    run_root = unit.job.run_root
    indexes = [
        IndexIdentity(**{**item["index_identity"], "gaps": tuple(item["index_identity"]["gaps"])})
        for item in results
    ]
    shard = f"clangd-coverage-{unit.job.attempt_id}"
    fingerprint = checkpoint_identity(
        {
            "schema": "appsec-review/cpp-index-coverage/1",
            "shard": shard,
            "scopes": sorted(item["scope_id"] for item in results),
            "unavailable": dict(sorted(unavailable.items())),
        }
    )
    coverage_path = _job_open_sqlite(
        unit.job,
        CLANGD_COVERAGE,
        f"{fingerprint}-{hashlib.sha256(shard.encode()).hexdigest()[:16]}.sqlite",
    )
    coverage = IndexBuilder(
        coverage_path,
        name="analysis",
        fingerprint=fingerprint,
        target_snapshot=unit.job.source_fingerprint,
        shard_id=shard,
    )
    for case_id, reason in sorted(unavailable.items()):
        coverage.add_coverage(f"clangd:{case_id}", "unavailable", reason)
    if not unavailable and not results:
        coverage.add_coverage("clangd", "unavailable", empty_reason)
    coverage_sha = coverage.build()
    indexes.append(
        IndexIdentity(
            "analysis",
            "appsec-review/retrieval-index/2",
            coverage_sha,
            fingerprint,
            coverage_path.relative_to(run_root).as_posix(),
            {"job": JOB_ID, "unit": unit.unit_id},
            tuple(gaps),
            shard,
        )
    )
    try:
        upstream_path, upstream_sha = resolve_context_manifest(unit.job)
    except Exception:
        if not isinstance(upstream_manifest, Mapping):
            raise
        upstream_path = (run_root / str(upstream_manifest["path"])).resolve()
        upstream_sha = str(upstream_manifest["sha256"])
    upstream, _ = load_verified_manifest(run_root, upstream_path, upstream_sha)
    base = [
        IndexIdentity(**{**item, "gaps": tuple(item.get("gaps", ()))})
        for item in upstream["indexes"]
        if item.get("producer", {}).get("job") != JOB_ID
    ]
    manifest_path = _job_output_file(unit.job, CLANGD_SUMMARY, "index-manifest.json")
    write_manifest(
        manifest_path,
        run_id=str(getattr(unit.job, "run_id", None) or run_root.name),
        target_snapshot=unit.job.source_fingerprint,
        target_root=getattr(unit.job, "target_root", None) or Path(),
        indexes=[*base, *indexes],
        upstream_manifests=(
            {"path": upstream_path.relative_to(run_root).as_posix(), "sha256": upstream_sha},
        ),
    )
    load_verified_manifest(run_root, manifest_path, file_sha256(manifest_path))
    return artifact(run_root, manifest_path)
SCHEMA = "appsec-review/cpp-symbol-index/1"
TOOL_ID = "tool-clangd-indexer"
NORMALIZER = "clangd-yaml-normalizer/4"
CALL_BIT = 16  # clangd RefKind::Call
MAX_UNITS_PER_BATCH = 40
# clangd's all-TUs executor writes these lines from parallel threads, so they interleave by line
# and may carry another thread's fragment as a prefix; none requires a leading line boundary.
_PROCESSED = re.compile(
    r"\[[0-9]+/[0-9]+\] Processing file (/[^\r\n]*?)"
    r"(?=\[[0-9]+/[0-9]+\] Processing file |\r?$)", re.MULTILINE)
_INCLUDED_FROM = re.compile(r"In file included from (/[^\r\n]+?):[0-9]+(?=[:,\r\n]|$)")
_NOT_FOUND = re.compile(r"'([^']+)' file not found")
_NOT_FOUND_AT = re.compile(r"(/[^\r\n]+?):[0-9]+:[0-9]+: fatal error: '([^']+)' file not found")
_ERROR_PROCESSING = re.compile(r"Error while processing (/[^\r\n]+?)\.(?=\r?$)", re.MULTILINE)
_GAP_HEADERS = 16
_GAP_UNITS = 8


def unresolved_system_headers(stderr: str, expected: set[str]) -> tuple[list[str], dict[str, list[str]]]:
    """Headers clangd reported as ``file not found`` and the expected translation units affected.

    Returns ``(headers, units)``: every missing include name, sorted, and for each affected
    translation unit (a path in ``expected``) the sorted headers it could not resolve. A unit is
    affected when it is the diagnosed file or any file on the ``In file included from`` chain that
    precedes the diagnostic. Interleaved chains may credit a header to a neighbouring unit that
    was itself failing on the same header; a diagnostic whose chain names no expected unit still
    contributes its header. The scan is one bounded pass over the lines.
    """
    headers: set[str] = set()
    units: dict[str, set[str]] = {}
    chain: list[str] = []
    for line in stderr.splitlines():
        included = [match.group(1) for match in _INCLUDED_FROM.finditer(line)]
        if included:
            chain.extend(included)
        found = [match.group(1) for match in _NOT_FOUND.finditer(line)]
        if not found:
            continue
        headers.update(found)
        diagnosed = [match.group(1) for match in _NOT_FOUND_AT.finditer(line)]
        for unit in chain + diagnosed:
            if unit in expected:
                units.setdefault(unit, set()).update(found)
        chain = []
    return sorted(headers), {unit: sorted(names) for unit, names in sorted(units.items())}


def _unit_label(path: str) -> str:
    return path[len(SOURCE_MOUNT) + 1:] if path.startswith(SOURCE_MOUNT + "/") else path


def _bounded(names: list[str], limit: int) -> str:
    shown = ", ".join(names[:limit])
    return shown if len(names) <= limit else f"{shown}, +{len(names) - limit} more"


def _settings(unit: UnitContext) -> Mapping[str, int]:
    return CppSymbolIndexSettings.from_mapping(unit.job.config.settings).limits()


def _container_path(uri: Any) -> str | None:
    if not isinstance(uri, str) or not uri.startswith("file://"):
        return None
    return unquote(urlparse(uri).path)


def _position(value: Any) -> tuple[int, int] | None:
    if not isinstance(value, Mapping):
        return None
    coordinates = []
    # SymbolLocation::Position saturates its packed 20-bit line / 12-bit UTF-16 column.
    for name, maximum in (("Line", (1 << 20) - 1), ("Column", (1 << 12) - 1)):
        coordinate = value.get(name)
        if isinstance(coordinate, str) and re.fullmatch(r"[0-9]+", coordinate):
            coordinate = coordinate.lstrip("0") or "0"
            bound = str(maximum)
            if (len(coordinate), coordinate) >= (len(bound), bound):
                return None
            coordinate = int(coordinate)  # the bounded YAML parser retains scalars as strings
        if type(coordinate) is not int or not 0 <= coordinate < maximum:
            return None
        coordinates.append(coordinate)
    line, column = coordinates
    return line + 1, column + 1


@dataclass(frozen=True)
class _SourceBytes:
    lines: tuple[bytes, ...]
    starts: tuple[int, ...]

    @classmethod
    def read(cls, path: Path, sha256: str, target_path: str) -> _SourceBytes:
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"clangd symbol source changed after acceptance: {target_path}")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != sha256:
            raise ValueError(f"clangd symbol source changed after acceptance: {target_path}")
        lines = tuple(data.split(b"\n"))
        starts = []
        offset = 0
        for line in lines:
            starts.append(offset)
            offset += len(line) + 1
        return cls(lines, tuple(starts))

    def offset(self, position: tuple[int, int]) -> int | None:
        line, column = position
        if line > len(self.lines):
            return None
        content = self.lines[line - 1]
        if line < len(self.lines) and content.endswith(b"\r"):
            content = content[:-1]  # the paired LF was split off; neither terminator is a column
        try:
            text = content.decode("utf-8")
        except UnicodeDecodeError as exc:
            # clangd counts columns in UTF-8, so they are exact only up to the first invalid byte.
            text = content[:exc.start].decode("utf-8")
        units, offset = 1, self.starts[line - 1]
        for char in text:
            if units == column:
                return offset
            units += 2 if ord(char) > 0xFFFF else 1
            offset += len(char.encode("utf-8"))
            if units > column:
                return None
        return offset if units == column else None


def _location_gap(gaps: list[str] | None) -> None:
    message = "clangd source locations could not be resolved against accepted bytes"
    if gaps is not None and message not in gaps:
        gaps.append(message)


def _accepted_location(unit: UnitContext, scope: IndexScope, value: Any,
                       sources: dict[str, _SourceBytes],
                       gaps: list[str] | None = None) -> tuple[SourceLocation, dict] | None:
    if not isinstance(value, Mapping):
        return None
    path = _container_path(value.get("FileURI"))
    accepted = scope.accepted_file(path) if path else None
    start, end = _position(value.get("Start")), _position(value.get("End"))
    if accepted is None:
        return None
    if "End" not in value:
        end = start
    if start is None or end is None:
        _location_gap(gaps)
        return None
    target_path = str(accepted["target_path"])
    if target_path not in sources:  # hash and map the same accepted bytes, once per scope
        target_file = (unit.job.target_root or Path()) / Path(*PurePosixPath(target_path).parts)
        sources[target_path] = _SourceBytes.read(target_file, str(accepted["sha256"]), target_path)
    start_byte, end_byte = sources[target_path].offset(start), sources[target_path].offset(end)
    if start_byte is None or end_byte is None or end_byte < start_byte:
        _location_gap(gaps)
        return None
    location = SourceLocation(
        unit.job.source_fingerprint, target_path, str(accepted["sha256"]), start_byte, end_byte,
        start[0], end[0], start[1], end[1],
        {"uri": str(value.get("FileURI"))[:4096], "line": start[0], "column": start[1]},
        "clangd-uri-utf16-verified-bytes", 1.0, False)
    return location, {"path": target_path, "line": start[0], "column": start[1],
                      "end_line": end[0], "end_column": end[1]}


def _symbol_identity(scope: IndexScope, clangd_id: str) -> LogicalIdentity:
    return LogicalIdentity.derive(EntityKind.SYMBOL, scope.case_snapshot,
                                  {"project_id": scope.project_id, "producer": "clangd",
                                   "clangd_id": clangd_id})


def _compile_context_rows(scope: IndexScope) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    contexts: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
    commands, _ = partition_compile_commands(scope.compile_commands)
    for command, row in zip(commands, scope.container_compile_database(), strict=True):
        accepted = scope.accepted_file(row["file"])
        if accepted is None:
            raise ValueError(f"clangd compile unit has no accepted source: {row['file']}")
        identity = checkpoint_identity({
            "schema": "appsec-review/clangd-compile-unit/1",
            **{key: row[key] for key in ("directory", "file", "arguments")},
            "accepted_command": {
                "directory": str(command.get("directory", "/scratch/source")),
                "target_path": str(command["target_path"]),
                "arguments": [str(value) for value in command["arguments"]]},
            "source_sha256": accepted["sha256"]})
        contexts[identity] = (
            {"compile_unit_id": identity, "file": row["file"], "source_sha256": accepted["sha256"]},
            row,
        )
    return [contexts[key] for key in sorted(contexts)]


def _compile_contexts(scope: IndexScope) -> list[dict[str, Any]]:
    return [context for context, _ in _compile_context_rows(scope)]


def _partition_batches(
    pairs: Sequence[tuple[dict[str, Any], dict[str, Any]]],
    *,
    max_units: int | None = None,
) -> list[list[tuple[dict[str, Any], dict[str, Any]]]]:
    """Partition compile contexts into bounded batches with unique file paths per batch."""
    limit = MAX_UNITS_PER_BATCH if max_units is None else max_units
    batches: list[list[tuple[dict[str, Any], dict[str, Any]]]] = []
    batch_files: list[set[str]] = []
    for context, row in pairs:
        path = str(context["file"])
        placed = False
        for idx, files in enumerate(batch_files):
            if len(batches[idx]) < limit and path not in files:
                batches[idx].append((context, row))
                files.add(path)
                placed = True
                break
        if not placed:
            batches.append([(context, row)])
            batch_files.append({path})
    return batches


def _ref_count_int(value: Any) -> int:
    raw = str(value.get("References", "0")) if isinstance(value, Mapping) else "0"
    return int(raw) if raw.isdigit() else 0


def _merge_symbol_docs(existing: Mapping[str, Any], incoming: Mapping[str, Any]) -> dict[str, Any]:
    """Merge cross-batch clangd Symbol records sharing a 64-bit USR ID."""
    if existing == incoming:
        return dict(existing)
    merged = dict(existing)
    if not merged.get("Definition") and incoming.get("Definition"):
        merged["Definition"] = incoming["Definition"]
    if not merged.get("CanonicalDeclaration") and incoming.get("CanonicalDeclaration"):
        merged["CanonicalDeclaration"] = incoming["CanonicalDeclaration"]
    existing_info = merged.get("SymInfo") if isinstance(merged.get("SymInfo"), Mapping) else {}
    incoming_info = incoming.get("SymInfo") if isinstance(incoming.get("SymInfo"), Mapping) else {}
    if incoming_info and not existing_info:
        merged["SymInfo"] = dict(incoming_info)
    elif incoming_info and existing_info:
        merged["SymInfo"] = {
            **incoming_info,
            **{k: v for k, v in existing_info.items() if v not in ("", None)},
        }
    for key in ("Name", "Scope", "Signature", "ReturnType", "Type", "TemplateSpecializationArgs"):
        if not merged.get(key) and incoming.get(key):
            merged[key] = incoming[key]
    total_refs = _ref_count_int(existing) + _ref_count_int(incoming)
    if total_refs or "References" in merged or "References" in incoming:
        merged["References"] = str(total_refs)
    return merged


def _ref_signature(reference: Mapping[str, Any]) -> tuple[Any, ...] | None:
    location = reference.get("Location")
    if not isinstance(location, Mapping):
        return None
    start = location.get("Start") if isinstance(location.get("Start"), Mapping) else {}
    end = location.get("End") if isinstance(location.get("End"), Mapping) else {}
    return (
        str(location.get("FileURI", "")),
        str(start.get("Line", "")),
        str(start.get("Column", "")),
        str(end.get("Line", "")),
        str(end.get("Column", "")),
        str(reference.get("Kind", "0")),
    )


def normalize_scope(
    unit: UnitContext,
    scope: IndexScope,
    execution: Mapping[str, Any] | Sequence[Mapping[str, Any]],
    limits: Mapping[str, int],
    builder: IndexBuilder,
    shard: str,
    dispositions: SourceDispositions | None = None,
) -> dict[str, Any]:
    """Normalize one or more clangd YAML batch runs into the builder; return counts and gaps.

    Symbols are admitted first-party first (T-5016): when ``max_symbols_per_scope`` is reached, the
    symbols left out are counted per disposition (``excluded_symbols_by_disposition``), and only a
    first-party exclusion is a gap.
    """
    from appsec_review.runtime import execution_safety as safety
    gaps: list[str] = []
    run_root = unit.job.run_root
    is_batched = not isinstance(execution, Mapping)
    batch_Specs: list[tuple[list[dict[str, Any]], Mapping[str, Any]]] = (
        [(list(item["contexts"]), item["execution"]) for item in execution]
        if is_batched
        else [(_compile_contexts(scope), execution)]
    )

    contexts: list[dict[str, Any]] = []
    all_unresolved_headers: set[str] = set()
    all_unresolved_unit_labels: list[str] = []
    processed_count = 0
    omitted_count = 0
    ambiguous_count = 0
    unresolved_count = 0
    any_nonzero_exit = False
    accepted_batches: list[tuple[Path, int, list[Mapping[str, Any]]]] = []
    merged_symbols: dict[str, Mapping[str, Any]] = {}
    symbol_order: list[str] = []
    unaccounted = 0
    remaining_docs = limits["max_documents_per_scope"]
    doc_capped = False

    for batch_contexts, batch_exec in batch_Specs:
        any_nonzero_exit = any_nonzero_exit or batch_exec["exit_code"] != 0
        diagnostics_truncated = batch_exec.get("stderr_truncated", False)
        safety.failed_result(
            batch_exec["timed_out"] or batch_exec["oom_killed"]
            or batch_exec["exit_code"] != 0 or batch_exec["stdout_truncated"]
            or diagnostics_truncated,
            "clangd diagnostics were truncated" if diagnostics_truncated
            else "clangd execution failed or truncated its index",
            action="cpp.symbols",
        )
        if batch_exec["timed_out"] and "clangd-indexer timed out" not in gaps:
            gaps.append("clangd-indexer timed out")
        elif batch_exec["oom_killed"] and "clangd-indexer was OOM-killed" not in gaps:
            gaps.append("clangd-indexer was OOM-killed")
        elif (not batch_exec["timed_out"] and not batch_exec["oom_killed"]
              and batch_exec["exit_code"] != 0):
            msg = f"clangd-indexer exited with status {batch_exec['exit_code']}"
            if msg not in gaps:
                gaps.append(msg)
        if batch_exec["stdout_truncated"]:
            msg = "clangd index output exceeded the tool output bound and was truncated"
            if msg not in gaps:
                gaps.append(msg)
        if diagnostics_truncated:
            msg = "clangd diagnostics exceeded the tool output bound and were truncated"
            if msg not in gaps:
                gaps.append(msg)

        stderr = (run_root / batch_exec["stderr_path"]).read_text(encoding="utf-8", errors="replace")
        processed = {match.group(1) for match in _PROCESSED.finditer(stderr)}
        context_counts = Counter(row["file"] for row in batch_contexts)
        expected = set(context_counts)
        ambiguous = {path for path, count in context_counts.items() if count > 1}
        batch_ambiguous = sum(context_counts[path] for path in ambiguous)
        ambiguous_count += batch_ambiguous
        missing = sorted(expected - processed)
        if missing:
            safety.fail("clangd omitted required translation units", action="cpp.symbols")
        omitted_count += sum(context_counts[path] for path in missing)
        unresolved_headers, unresolved_units = unresolved_system_headers(stderr, expected)
        all_unresolved_headers.update(unresolved_headers)
        for u_path in unresolved_units:
            label = _unit_label(u_path)
            if label not in all_unresolved_unit_labels:
                all_unresolved_unit_labels.append(label)
        errored = {match.group(1) for match in _ERROR_PROCESSING.finditer(stderr)} & expected
        not_processed = (
            expected if diagnostics_truncated
            else set(missing) | set(unresolved_units) | errored | ambiguous
        )
        processed_count += sum(row["file"] not in not_processed for row in batch_contexts)
        unresolved_count += sum(row["file"] in unresolved_units for row in batch_contexts)
        for row in batch_contexts:
            row.update(
                processing_marker_observed=row["file"] in processed,
                configuration_ambiguous=row["file"] in ambiguous,
                processed=row["file"] not in not_processed,
            )
        contexts.extend(batch_contexts)

        stdout_file = run_root / batch_exec["stdout_path"]
        if remaining_docs <= 0:
            with stdout_file.open("r", encoding="utf-8", errors="replace") as handle:
                if any(line.strip() for line in handle):
                    doc_capped = True
            continue
        state = StreamState()
        batch_symbols: list[Mapping[str, Any]] = []
        batch_unknown_tags = 0
        malformed_batch = False
        try:
            with stdout_file.open("r", encoding="utf-8", errors="replace") as handle:
                for document in iter_documents(handle, document_limit=remaining_docs, state=state):
                    if document.tag == "Symbol":
                        batch_symbols.append(document.value)
                    elif document.tag != "Refs":
                        batch_unknown_tags += 1
        except ValueError as exc:
            malformed_batch = True
            safety.fail(f"clangd output is malformed: {exc}", action="cpp.symbols")
            msg = f"clangd index output is malformed: {exc}"
            if msg not in gaps:
                gaps.append(msg)
        if malformed_batch:
            continue
        if state.truncated_tail:
            safety.fail("clangd output ended inside a document", action="cpp.symbols")
            if "clangd index output ended inside a document" not in gaps:
                gaps.append("clangd index output ended inside a document")
        if state.capped:
            doc_capped = True
        remaining_docs = max(0, remaining_docs - state.count)
        unaccounted += batch_unknown_tags
        accepted_batches.append((stdout_file, state.count, batch_symbols))

    if ambiguous_count:
        gaps.append(f"clangd processing markers cannot distinguish {ambiguous_count} selected compile contexts")
    sorted_unresolved_headers = sorted(all_unresolved_headers)
    if sorted_unresolved_headers:
        gaps.append(
            f"system_headers_unresolved: {_bounded(sorted_unresolved_headers, _GAP_HEADERS)} not found "
            f"in {unresolved_count} of {len(contexts)} translation units"
            + (f" ({_bounded(all_unresolved_unit_labels, _GAP_UNITS)})"
               if all_unresolved_unit_labels else "")
        )
    if processed_count < len(contexts):
        gaps.append(f"clangd-indexer processed {processed_count} of {len(contexts)} "
                    "translation units")
    if doc_capped:
        gaps.append("clangd index document limit reached")

    if unaccounted:
        gaps.append("clangd index contains unsupported document tags")
    symbols: dict[str, LogicalIdentity] = {}
    sources: dict[str, _SourceBytes] = {}
    external = 0
    candidates: list[tuple[bool, int, str, Mapping[str, Any], Any, Any, Any, str]] = []
    for _stdout_file, _batch_count, batch_symbols in accepted_batches:
        seen_in_batch: dict[str, Mapping[str, Any]] = {}
        for value in batch_symbols:
            clangd_id = str(value.get("ID", ""))
            if not re.fullmatch(r"[0-9A-F]{16}", clangd_id):
                unaccounted += 1
                if "clangd index contains unsupported symbol IDs" not in gaps:
                    gaps.append("clangd index contains unsupported symbol IDs")
                continue
            if clangd_id in seen_in_batch:
                if value != seen_in_batch[clangd_id]:
                    unaccounted += 1
                    if "clangd duplicate symbol IDs have unmerged records" not in gaps:
                        gaps.append("clangd duplicate symbol IDs have unmerged records")
                continue
            seen_in_batch[clangd_id] = value
            if clangd_id not in merged_symbols:
                merged_symbols[clangd_id] = value
                symbol_order.append(clangd_id)
            else:
                merged_symbols[clangd_id] = _merge_symbol_docs(merged_symbols[clangd_id], value)
        batch_symbols.clear()

    for clangd_id in symbol_order:
        value = merged_symbols[clangd_id]
        definition = _accepted_location(unit, scope, value.get("Definition"), sources, gaps)
        declaration = _accepted_location(unit, scope, value.get("CanonicalDeclaration"), sources, gaps)
        chosen = definition or declaration
        if chosen is None:
            locations = (value.get("Definition"), value.get("CanonicalDeclaration"))
            if not any(scope.accepted_file(path) for item in locations if isinstance(item, Mapping)
                       if (path := _container_path(item.get("FileURI")))):
                external += 1  # declared only outside accepted sources (system or SDK headers)
            continue
        kind = dispositions.classify(str(chosen[1]["path"])) if dispositions is not None else FIRST_PARTY
        candidates.append((kind != FIRST_PARTY, len(candidates), clangd_id, value, definition, declaration, chosen,
                           kind))
    candidates.sort(key=lambda item: item[:2])
    symbols_by_disposition: dict[str, int] = {}
    excluded_by_disposition: dict[str, int] = {}
    for _, _, clangd_id, value, definition, declaration, chosen, kind in candidates:
        if len(symbols) >= limits["max_symbols_per_scope"]:
            excluded_by_disposition[kind] = excluded_by_disposition.get(kind, 0) + 1
            continue
        symbols_by_disposition[kind] = symbols_by_disposition.get(kind, 0) + 1
        info = value.get("SymInfo") if isinstance(value.get("SymInfo"), Mapping) else {}
        name = str(value.get("Name", ""))[:1024]
        qualified = (str(value.get("Scope", "")) + name)[:4096]
        identity = _symbol_identity(scope, clangd_id)
        symbols[clangd_id] = identity
        builder.add_entity(EntityRecord(identity, clangd_id, qualified,
            f"{info.get('Kind', 'Symbol')} {qualified}{value.get('Signature', '')}"[:16384],
            {"producer": "clangd", "clangd_id": clangd_id, "kind": str(info.get("Kind", ""))[:64],
             "lang": str(info.get("Lang", ""))[:32], "scope": str(value.get("Scope", ""))[:2048],
             "signature": str(value.get("Signature", ""))[:2048],
             "return_type": str(value.get("ReturnType", ""))[:2048],
             "type": str(value.get("Type", ""))[:2048],
             "template_arguments": str(value.get("TemplateSpecializationArgs", ""))[:2048],
             "reference_count": int(value.get("References", 0) or 0)
             if str(value.get("References", "0")).isdigit() else 0,
             "definition": definition[1] if definition else None,
             "declaration": declaration[1] if declaration else None,
             "project_id": scope.project_id, "shard_id": shard},
            chosen[0]))

    if excluded_by_disposition.get(FIRST_PARTY):
        gaps.append("clangd symbol limit reached")
    edges: dict[tuple[RelationKind, str, str], dict[str, Any]] = {}
    prior_batch_refs: set[tuple[Any, ...]] = set()
    unresolved_refs = 0
    ref_tags = frozenset({"Refs"})
    for stdout_file, batch_count, _cleared_symbols in accepted_batches:
        current_batch_refs: set[tuple[Any, ...]] = set()
        ref_state = StreamState()
        with stdout_file.open("r", encoding="utf-8", errors="replace") as handle:
            ref_docs = (doc.value for doc in iter_documents(
                handle, document_limit=batch_count, state=ref_state, parse_tags=ref_tags))
            for value in ref_docs:
                if not re.fullmatch(r"[0-9A-F]{16}", str(value.get("ID", ""))) \
                        or not isinstance(value.get("References"), list):
                    unaccounted += 1
                    if "clangd index contains unsupported reference documents" not in gaps:
                        gaps.append("clangd index contains unsupported reference documents")
                    continue
                target = symbols.get(str(value.get("ID", "")))
                references = value["References"]
                for reference in references:
                    container = reference.get("Container", {}) if isinstance(reference, Mapping) else {}
                    source = symbols.get(str(container.get("ID", "")) if isinstance(container, Mapping) else "")
                    if target is None or source is None:
                        unresolved_refs += 1
                        continue
                    kind_bits = int(reference.get("Kind", 0)) if str(reference.get("Kind", "0")).isdigit() else 0
                    kind = RelationKind.CALLS if kind_bits & CALL_BIT else RelationKind.REFERENCES
                    if source == target and kind != RelationKind.CALLS:
                        continue  # declaration/definition self-references are resolved, but not edges
                    key = (kind, source.value, target.value)
                    sig = _ref_signature(reference) if is_batched and isinstance(reference, Mapping) else None
                    if sig is not None:
                        dedup_key = (*key, *sig)
                        if dedup_key in prior_batch_refs:
                            continue
                        current_batch_refs.add(dedup_key)
                    if key not in edges:
                        if len(edges) >= limits["max_relations_per_scope"]:
                            if "clangd relation limit reached" not in gaps:
                                gaps.append("clangd relation limit reached")
                            unresolved_refs += 1
                            continue
                        edges[key] = {"occurrences": 0, "locations": []}
                    edge = edges[key]
                    edge["occurrences"] += 1
                    location = _accepted_location(unit, scope, reference.get("Location"), sources, gaps)
                    if location and len(edge["locations"]) < limits["locations_per_relation"]:
                        edge["locations"].append({key: location[1][key] for key in ("path", "line", "column")}
                                                 | {"ref_kind": kind_bits})
        prior_batch_refs.update(current_batch_refs)
    for (kind, source, target), edge in sorted(edges.items(), key=lambda item: (item[0][0].value, *item[0][1:])):
        builder.add_relation(RelationRecord(kind, source, target, True, 1.0, None,
                                            {"producer": "clangd", **edge}))
    unique = list(dict.fromkeys(gaps))
    if any_nonzero_exit and not symbols:
        status = "unavailable"
    else:
        status = "partial" if unique else "complete"
    builder.add_coverage(f"clangd:{scope.project_id}"[:256], status, "; ".join(unique[:10]) or None)
    contexts_by_id = {row["compile_unit_id"]: row for row in contexts}
    ordered_contexts = [contexts_by_id[k] for k in sorted(contexts_by_id)]
    return {"symbols": len(symbols), "external_symbols": external, "relations": len(edges),
            "unresolved_references": unresolved_refs, "translation_units": len(ordered_contexts),
            "processed_translation_units": processed_count,
            "omitted_translation_units": omitted_count,
            "ambiguous_translation_units": ambiguous_count, "compile_contexts": ordered_contexts,
            "unaccounted_documents": unaccounted,
            "unresolved_system_headers": sorted_unresolved_headers,
            "translation_units_with_unresolved_headers": unresolved_count,
            "gaps": unique, "coverage": status,
            "symbols_by_disposition": dict(sorted(symbols_by_disposition.items())),
            "excluded_symbols_by_disposition": dict(sorted(excluded_by_disposition.items()))}


def _not_applicable_scope(scope: IndexScope) -> dict[str, Any]:
    """A scope whose compile units are all outside Clang support: SKIPPED_NA, never launched."""
    return {"scope_id": scope.scope_id, "case_id": scope.case_id, "project_id": scope.project_id,
            "terminal_status": "SKIPPED_NA", "gaps": [],
            "not_applicable_inputs": scope.not_applicable_inputs()}


def _skipped_scope_index(unit: UnitContext, skipped: Mapping[str, Any]) -> dict[str, Any]:
    """Retain known applicability, without asserting measured or unavailable coverage."""
    shard = f"clangd-{skipped['scope_id']}"
    fingerprint = checkpoint_identity({"schema": SCHEMA, "normalizer": NORMALIZER, **skipped})
    path = _job_open_sqlite(unit.job, CLANGD_SYMBOLS, f"{fingerprint}.sqlite")
    builder = IndexBuilder(path, name="analysis", fingerprint=fingerprint,
                           target_snapshot=unit.job.source_fingerprint, shard_id=shard)
    sha, _ = builder.build_or_reuse()
    index = IndexIdentity("analysis", "appsec-review/retrieval-index/2", sha, fingerprint,
                          path.relative_to(unit.job.run_root).as_posix(),
                          {"job": JOB_ID, "unit": unit.unit_id, **skipped}, (), shard)
    return {**skipped, "index_identity": asdict(index)}


def _execution_artifacts(run_root: Path, execution: Mapping[str, Any]) -> dict[str, Any]:
    """Verify the receipt's original raw-stream pins, not freshly measured replacements."""
    receipt = json.loads(verify_run_artifact(run_root, execution["receipt"]).read_bytes())
    if not isinstance(receipt, Mapping) or receipt.get("schema") != "appsec-review/container-execution/1":
        raise ValueError("clangd execution receipt has an unsupported shape")
    for key in ("tool_id", "exit_code", "timed_out", "oom_killed", "image_id", "image_digest",
                "argv_identity", "stdout_path", "stderr_path", "stdout_truncated", "stderr_truncated"):
        if key not in execution or receipt.get(key) != execution[key]:
            raise ValueError(f"clangd execution differs from its receipt: {key}")
    streams = {}
    for stream in ("stdout", "stderr"):
        ref = {"path": receipt.get(f"{stream}_path"), "sha256": receipt.get(f"{stream}_sha256")}
        verify_run_artifact(run_root, ref)
        streams[stream] = ref
    return streams


def _index_scope(unit: UnitContext, scope: IndexScope, executor_factory: Any) -> dict[str, Any]:
    limits = _settings(unit)
    dispositions = job_dispositions(unit.job.config.settings)
    root = _job_output_dir(unit.job, CLANGD_TOOL_IO) / scope.scope_id
    identity = checkpoint_identity({
        "schema": SCHEMA, "scope": scope.as_dict(), "normalizer": NORMALIZER,
        "tool": tool_identity(unit.job.repository_root, TOOL_ID) if executor_factory is None
        else {"tool_id": TOOL_ID, "injected_executor": True},
        "limits": {key: value for key, value in limits.items() if key != "workers"},
        "source_dispositions": dispositions.record()})
    reused = scope_checkpoint(root / "checkpoint.json", identity, unit.job.run_root, scope,
                              required=("execution.receipt", "execution.compile_database"))
    if reused is not None:
        try:
            for item in reused.get("executions", (reused["execution"],)):
                _execution_artifacts(unit.job.run_root, item)
        except (OSError, ValueError) as exc:
            raise CheckpointIntegrityError(f"{scope.scope_id}: invalid clangd execution evidence: {exc}") from exc
        return reused
    generation = 1
    while True:
        evidence_root = root / identity / f"execution-{generation:04d}"
        try:
            evidence_root.mkdir(parents=True, exist_ok=False)
            break
        except FileExistsError:
            generation += 1
    argv = ("/opt/clangd/clangd_23.1.0/bin/clangd-indexer", "--executor=all-TUs", "--format=yaml",
            "/scratch/compile_commands.json")
    pairs = _compile_context_rows(scope)
    batches = _partition_batches(pairs)
    multi_batch = len(batches) > 1
    batch_executions: list[dict[str, Any]] = []
    batch_specs: list[dict[str, Any]] = []
    artifacts: list[Mapping[str, Any]] = [dict(scope.compile_database)]
    for batch_idx, batch in enumerate(batches):
        if multi_batch:
            batch_exec = execute_scope_tool(
                unit, scope, TOOL_ID, argv, evidence_root / f"run-{batch_idx:04d}", executor_factory,
                compile_rows=[row for _, row in batch],
            )
        else:
            batch_exec = execute_scope_tool(
                unit, scope, TOOL_ID, argv, evidence_root / "run", executor_factory,
            )
        batch_exec["raw_artifacts"] = _execution_artifacts(unit.job.run_root, batch_exec)
        batch_executions.append(batch_exec)
        batch_specs.append({"contexts": [dict(ctx) for ctx, _ in batch], "execution": batch_exec})
        artifacts.extend((batch_exec["receipt"], batch_exec["compile_database"],
                          *batch_exec["raw_artifacts"].values()))
    execution = batch_executions[0]
    shard = f"clangd-{scope.scope_id}"
    tool_fp: dict[str, Any] = {
        "tool": TOOL_ID,
        "image": execution["image_id"],
        "image_digest": execution["image_digest"],
    }
    if multi_batch:
        tool_fp["batches"] = [
            {"image": item["image_id"], "image_digest": item["image_digest"]}
            for item in batch_executions
        ]
    fingerprint = index_fingerprint(
        name="analysis", target_snapshot=scope.case_snapshot, producer_artifacts=artifacts,
        tool_identity=tool_fp,
        parser_identity="clangd-yaml-parser/1", normalizer_identity=NORMALIZER,
        mapping_identity="cpp-source-mapping/3")
    path = _job_open_sqlite(
        unit.job,
        CLANGD_SYMBOLS,
        f"{fingerprint}-{hashlib.sha256(shard.encode()).hexdigest()[:16]}.sqlite",
    )
    builder = IndexBuilder(path, name="analysis", fingerprint=fingerprint,
                           target_snapshot=unit.job.source_fingerprint, shard_id=shard)
    counts = normalize_scope(
        unit, scope, batch_specs if multi_batch else execution, limits, builder, shard,
        dispositions=dispositions,
    )
    sha, _ = builder.build_or_reuse()
    index = IndexIdentity("analysis", "appsec-review/retrieval-index/2", sha, fingerprint,
                          path.relative_to(unit.job.run_root).as_posix(),
                          {"job": JOB_ID, "unit": unit.unit_id, "scope_id": scope.scope_id},
                          tuple(counts["gaps"]), shard)
    result: dict[str, Any] = {
        "scope_id": scope.scope_id, "case_id": scope.case_id, "project_id": scope.project_id,
        "execution": execution,
        "accepted_compile_database": dict(scope.compile_database),
        "index_identity": asdict(index), "counts": counts, "gaps": counts["gaps"],
        "not_applicable_inputs": scope.not_applicable_inputs(),
        "terminal_status": "COMPLETED_WITH_GAPS" if counts["gaps"] else "SUCCEEDED",
    }
    if multi_batch:
        result["executions"] = batch_executions
    save_scope_checkpoint(evidence_root / "checkpoint.json", identity, result)
    save_scope_checkpoint(root / "checkpoint.json", identity, result)
    return result


def _validate(context, _result) -> None:
    steps = context.config.steps
    if tuple(steps) != ("load", "index", "acceptance"):
        raise ValueError("C++ symbol-index topology does not match central configuration")
    for step, task in (("load", "accepted_cpp"), ("index", "scopes"), ("acceptance", "publish_handoff")):
        if tuple(context.config.step(step).tasks) != (task,):
            raise ValueError(f"C++ symbol-index task configuration mismatch: {step}")
    CppSymbolIndexSettings.from_mapping(context.config.settings)


def build_job(*, executor_factory=None) -> Job:
    def load(unit: UnitContext) -> Mapping[str, Any]:
        accepted, scopes, unavailable = accepted_cpp_scopes(unit.job.run_root)
        if accepted["handoff"].get("source_fingerprint") != unit.job.source_fingerprint:
            raise ValueError("symbol-index target snapshot differs from the accepted C++ build")
        unit.job.events.write("CPP_SYMBOL_INDEX_SCOPES_LOADED", scope_count=len(scopes),
                              unavailable_count=len(unavailable))
        return {"upstream": {"handoff_sha256": accepted["handoff_sha256"], "manifest": accepted["manifest"]},
                "scopes": [scope.as_dict() for scope in scopes], "unavailable": unavailable}

    def index(unit: UnitContext) -> Mapping[str, Any]:
        _accepted, scopes, unavailable = accepted_cpp_scopes(unit.job.run_root)
        planned = {item["scope_id"] for item in unit.output("load.accepted_cpp")["scopes"]}
        if {scope.scope_id for scope in scopes} != planned:
            raise ValueError("accepted C++ scopes changed between load and index")
        runnable = [scope for scope in scopes if scope.container_compile_database()]
        skipped = [_not_applicable_scope(scope) for scope in scopes if not scope.container_compile_database()]
        with ThreadPoolExecutor(max_workers=_settings(unit)["workers"]) as pool:
            results = list(pool.map(lambda scope: _index_scope(unit, scope, executor_factory), runnable))
        gaps = [f"{item['case_id']}: {gap}" for item in results for gap in item["gaps"]]
        gaps.extend(f"{case_id}: {reason}" for case_id, reason in unavailable.items())
        status = ("NOT_APPLICABLE" if not results and not unavailable else
                  "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED")
        return {"scopes": results, "scope_count": len(results), "gaps": gaps,
                "not_applicable_scopes": skipped, "terminal_status": status}

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        loaded, indexed = unit.output("load.accepted_cpp"), unit.output("index.scopes")
        skipped = indexed["not_applicable_scopes"]
        skipped_indexes = [_skipped_scope_index(unit, item) for item in skipped]
        manifest = _publish_scope_artifacts(
            unit,
            results=[*indexed["scopes"], *skipped_indexes],
            unavailable=loaded["unavailable"],
            gaps=indexed["gaps"],
            upstream_manifest=loaded["upstream"].get("manifest"),
        )
        for gap in indexed["gaps"]:
            _job_record_gap(unit.job, {"code": "cpp_symbol_index_gap", "message": str(gap)}, unit_id=unit.unit_id)
        counts = {key: sum(int(item["counts"][key]) for item in indexed["scopes"])
                  for key in ("symbols", "external_symbols", "relations", "translation_units",
                              "processed_translation_units")}
        counts.update(scopes=len(indexed["scopes"]) + len(skipped),
                      indexed_scopes=len(indexed["scopes"]), not_applicable_scopes=len(skipped))
        summary_path = _job_output_file(unit.job, CLANGD_SUMMARY, "cpp-symbol-index-summary.json")
        atomic_json(summary_path, {"schema": SCHEMA, "upstream": loaded["upstream"], "counts": counts,
                                   "scopes": indexed["scopes"], "unavailable": loaded["unavailable"],
                                   "not_applicable_scopes": skipped,
                                   "gaps": indexed["gaps"]})
        unit.job.events.write("CPP_SYMBOL_INDEX_COMPLETED", **counts, gap_count=len(indexed["gaps"]))
        publish_status = ("NOT_APPLICABLE" if indexed["terminal_status"] == "NOT_APPLICABLE"
                          else "SUCCEEDED")
        return {"schema": SCHEMA, "artifact": artifact(unit.job.run_root, summary_path),
                "index_manifest": manifest,
                "item_count": counts["symbols"], "counts": counts, "gaps": [],
                "terminal_status": publish_status}

    units = (
        Unit("load.accepted_cpp", load),
        Unit("index.scopes", index, ("load.accepted_cpp",)),
        Unit("acceptance.publish_handoff", publish, ("load.accepted_cpp", "index.scopes")),
    )
    implementation = None
    return Job(
        JOB_ID,
        "cpp_symbol_index",
        UnitExecutor(units).execute,
        input_validators=(_validate,),
        schema_identity=SCHEMA,
        implementation_identity=implementation,
        units=units,
        produces=PRODUCES,
        strict_gaps=False,
        consumes=CONSUMES,
        target_access=TargetAccess.CHECKOUT,
        schedule_after=("job_cpp_compiled_analysis",),
    )
