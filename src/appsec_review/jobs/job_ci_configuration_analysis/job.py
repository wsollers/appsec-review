from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Mapping
from contextlib import nullcontext
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import re
import subprocess
import threading
from types import MappingProxyType
from typing import Any

from appsec_review.container_runtime import ContainerExecutor, ExecutionRequest, load_catalog
from appsec_review.interchange import GapCode, producer_gap
from appsec_review.jobs.artifacts import (
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
    CI_DOCUMENTS,
    CI_FINDINGS,
    CI_OBSERVATIONS,
    CI_TOOL_IO,
    COMPONENTS,
    DECLARATION_SYMBOLS,
    SOURCE_FILES,
    TARGET_ARTIFACT_INPUTS,
    TARGET_DOCUMENTS,
)
from appsec_review.jobs.job_target_catalog.reader import load_accepted_catalog
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity,
    SourceLocation, index_fingerprint, write_manifest,
)
from appsec_review.retrieval.core import resolve_context_manifest
from appsec_review.retrieval.index import IndexSelection, load_verified_manifest
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.storage import canonical_json, file_sha256
from appsec_review.storage.validation import (
    current_validation,
    observed_digest,
    remember_digest,
    validation_scope,
)
from appsec_review.tool_inputs import not_applicable_summary, partition_paths

from .discovery import PROVIDERS, discover
from .static_rules import RULESET_IDENTITY, classify_ci_lead_promotion, hierarchy, scan_text

PRODUCES = (CI_OBSERVATIONS, CI_FINDINGS, CI_DOCUMENTS, CI_TOOL_IO)
CONSUMES = (
    TARGET_ARTIFACT_INPUTS,
    SOURCE_FILES,
    DECLARATION_SYMBOLS,
    COMPONENTS,
    TARGET_DOCUMENTS,
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
)


@dataclass(frozen=True, slots=True)
class ToolSpec:
    provider: str
    name: str
    tool_id: str
    mode: str
    framework: str | None = None

    @property
    def key(self) -> str:
        return f"{self.provider}_{self.name}"

    @property
    def input_support(self) -> str | None:
        """Declared input support key (appsec_review.tool_inputs) for external linters."""
        if self.mode != "external":
            return None
        return f"ci:{self.tool_id}" + (f":{self.framework}" if self.framework else "")


SPECS = (
    ToolSpec("github", "zizmor", "tool-zizmor", "external"),
    ToolSpec("github", "checkov", "tool-checkov", "external", "github_actions"),
    ToolSpec("github", "actionlint", "tool-actionlint", "external"),
    ToolSpec("github", "schema", "ci-schema", "static"),
    ToolSpec("azure", "checkov", "tool-checkov", "external", "azure_pipelines"),
    ToolSpec("azure", "schema", "ci-schema", "static"),
    ToolSpec("gitlab", "checkov", "tool-checkov", "external", "gitlab_ci"),
    ToolSpec("gitlab", "schema", "ci-schema", "static"),
    ToolSpec("circleci", "checkov", "tool-checkov", "external", "circleci_pipelines"),
    ToolSpec("circleci", "schema", "ci-schema", "static"),
    ToolSpec("bitbucket", "checkov", "tool-checkov", "external", "bitbucket_pipelines"),
    ToolSpec("bitbucket", "schema", "ci-schema", "static"),
    ToolSpec("jenkins", "structural", "ci-jenkins-structural", "static"),
    ToolSpec("teamcity", "structural", "ci-teamcity-structural", "static"),
    ToolSpec("other", "discovery", "supported_discovery_without_linter", "discovery"),
)
PROVIDER_TOOLS: Mapping[str, tuple[str, ...]] = {
    provider: tuple(spec.name for spec in SPECS if spec.provider == provider) for provider in PROVIDERS
}
TOPOLOGY: Mapping[str, tuple[str, ...]] = {
    "ci_discovery": ("discover_definitions", "classify_providers"),
    "ci_analysis": tuple(f"{spec.key}_scan" for spec in SPECS),
    "ci_normalization": tuple(f"{spec.key}_normalize" for spec in SPECS),
    "ci_enrichment": ("build_hierarchy",),
    "ci_observation_publication": tuple(f"{spec.key}_index" for spec in SPECS),
    "ci_correlation": ("correlate_findings",),
    "ci_coverage": ("join_coverage", "publish_handoff"),
}

ExecutorFactory = Callable[[UnitContext], ContainerExecutor]
JOB_ID = "job_ci_configuration_analysis"
_CI_INDEX_SELECTION = IndexSelection(
    (
        ("job_ci_configuration_analysis", "observations"),
        ("job_ci_configuration_analysis", "evidence"),
    )
)


def _run_validation_scope(root: Path):
    resolved = Path(root)
    if not resolved.is_dir() or current_validation(resolved) is not None:
        return nullcontext()
    return validation_scope(resolved)


_DEFAULT_LOAD_ACCEPTED_CATALOG = load_accepted_catalog
_CATALOG_CACHE_LOCK = threading.Lock()
_CATALOG_CACHE: dict[tuple[str, int, int], dict[str, Any]] = {}


def _load_accepted_catalog_cached(run_root: Path) -> dict[str, Any]:
    if load_accepted_catalog is not _DEFAULT_LOAD_ACCEPTED_CATALOG:
        return load_accepted_catalog(run_root)
    resolved_root = Path(run_root).resolve()
    status_file = resolved_root / "jobs" / "job_target_catalog" / "default" / "current" / "status.json"
    cache_key: tuple[str, int, int] | None = None
    if status_file.is_file():
        try:
            st = status_file.stat()
            cache_key = (str(status_file.resolve()), st.st_mtime_ns, st.st_size)
        except OSError:
            cache_key = None
    if cache_key is not None:
        with _CATALOG_CACHE_LOCK:
            cached = _CATALOG_CACHE.get(cache_key)
            if cached is not None:
                return dict(cached)
    loaded = load_accepted_catalog(run_root)
    if cache_key is not None:
        with _CATALOG_CACHE_LOCK:
            if len(_CATALOG_CACHE) >= 8:
                _CATALOG_CACHE.pop(next(iter(_CATALOG_CACHE)), None)
            _CATALOG_CACHE[cache_key] = dict(loaded)
    return loaded


def _load_ci_verified_manifest(
    run_root: Path,
    path: Path,
    expected_sha256: str,
    *,
    zero_ci: bool,
) -> tuple[Mapping[str, Any], str]:
    del zero_ci
    try:
        raw_doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raw_doc = None
    if (
        isinstance(raw_doc, Mapping)
        and raw_doc.get("run_id") == Path(run_root).resolve().name
        and isinstance(raw_doc.get("indexes"), list)
        and all(
            isinstance(item, Mapping)
            and isinstance(item.get("producer"), Mapping)
            and isinstance(item["producer"].get("job"), str)
            for item in raw_doc["indexes"]
        )
    ):
        return load_verified_manifest(
            run_root, path, expected_sha256, selection=_CI_INDEX_SELECTION
        )
    return load_verified_manifest(run_root, path, expected_sha256)


class CiConfigurationAnalysisFailed(RuntimeError):
    """The job could not read its own artifacts or build a tool command: a run-tree integrity failure
    (an artifact's identity changed since it was written) or a tool the specs name without an argv.
    Linter failures, unreadable definitions and exhausted bounds are gaps, never this."""


def _gap(code: GapCode, reason: str, unit_id: str, *, scope: str | None = None, retryable: bool = False) -> dict[str, Any]:
    return producer_gap(code, reason, unit_id=unit_id, scope_id=scope, retryable=retryable)


def _reasons(gaps: list[Mapping[str, Any]]) -> list[str]:
    """The human lines of producer-gap/1 records, for the documents and index coverage notes."""
    return list(dict.fromkeys(str(gap["reason"]) for gap in gaps))


def _rel(run_root: Path, path: Path) -> str:
    return path.resolve().relative_to(run_root.resolve()).as_posix()


def _artifact(run_root: Path, path: Path) -> dict[str, Any]:
    return {"path": _rel(run_root, path), "sha256": file_sha256(path), "size_bytes": path.stat().st_size}


def _write(unit: UnitContext, name: str, value: Mapping[str, Any]) -> dict[str, Any]:
    filename = name if name in {"handoff.json", "index-manifest.json"} else (
        f"{hashlib.sha256(unit.unit_id.encode()).hexdigest()[:12]}-{name}"
    )
    path = unit.job.write_json(CI_DOCUMENTS, filename, value)
    return _artifact(unit.job.run_root, path)


def _read(run_root: Path, identity: Mapping[str, Any]) -> Mapping[str, Any]:
    path = (run_root / str(identity["path"])).resolve()
    if run_root.resolve() not in path.parents or not path.is_file() or file_sha256(path) != identity["sha256"]:
        raise CiConfigurationAnalysisFailed(f"CI artifact identity mismatch: {identity.get('path')}")
    return json.loads(path.read_text(encoding="utf-8"))


def analysis_bounds(settings: Mapping[str, Any]) -> tuple[int, int, int]:
    """``(max_files, max_file_bytes, max_observations_per_tool)`` from the job settings, range-checked."""
    values = (settings.get("max_files", 128), settings.get("max_file_bytes", 1_048_576),
              settings.get("max_observations_per_tool", 5_000))
    if any(type(value) is not int for value in values):
        raise ValueError("CI analysis bounds must be integers")
    if values[0] < 1 or values[0] > 5_000 or values[1] < 1 or values[1] > 16 * 1024 * 1024:
        raise ValueError("CI analysis bounds are outside the supported range")
    if values[2] < 1 or values[2] > 100_000:
        raise ValueError("CI observation bound is outside the supported range")
    return values


@dataclass(frozen=True, slots=True)
class _ProviderSettings:
    tools: tuple[str, ...]
    framework: str | None


@dataclass(frozen=True, slots=True)
class _CiSettings:
    providers: Mapping[str, _ProviderSettings]
    ruleset: str
    correlation: str


def _ci_settings(settings: Mapping[str, Any]) -> _CiSettings:
    """Resolve the existing recipe without allowing settings to name unwired adapters."""
    allowed = {"enabled", "max_files", "max_file_bytes", "max_observations_per_tool",
               "providers", "ruleset", "correlation"}
    if set(settings) - allowed:
        raise ValueError("unknown CI analysis setting")
    analysis_bounds(settings)
    if "enabled" in settings and type(settings["enabled"]) is not bool:
        raise ValueError("CI enabled must be boolean")
    ruleset = settings.get("ruleset", RULESET_IDENTITY)
    correlation = settings.get("correlation", "exact-only/1")
    if ruleset != RULESET_IDENTITY or correlation != "exact-only/1":
        raise ValueError("unsupported CI ruleset or correlation identity")
    raw = settings.get("providers", {})
    if not isinstance(raw, Mapping) or set(raw) - set(PROVIDERS):
        raise ValueError("unsupported CI provider settings")
    providers = {}
    for provider in PROVIDERS:
        value = raw.get(provider, {})
        if not isinstance(value, Mapping) or set(value) - {"tools", "framework"}:
            raise ValueError(f"unsupported CI provider settings: {provider}")
        specs = [spec for spec in SPECS if spec.provider == provider]
        supported = tuple(spec.tool_id if spec.mode == "discovery" else spec.name for spec in specs)
        tools = value.get("tools", supported)
        if (not isinstance(tools, (list, tuple)) or any(not isinstance(tool, str) for tool in tools)
                or set(tools) - set(supported) or len(tools) != len(set(tools))):
            raise ValueError(f"unsupported CI tools: {provider}")
        framework = next((spec.framework for spec in specs if spec.framework), None)
        if value.get("framework", framework) != framework:
            raise ValueError(f"unsupported CI framework: {provider}")
        providers[provider] = _ProviderSettings(tuple(tools), framework)
    return _CiSettings(MappingProxyType(providers), ruleset, correlation)


def _bounds(unit: UnitContext) -> tuple[int, int, int]:
    return analysis_bounds(unit.job.config.settings)  # the claim-time validator already accepted them


def discover_ci_definitions(files: tuple[Mapping[str, Any], ...], *, max_files: int = 128):
    return discover(files, max_files=max_files)


def _selected(unit: UnitContext, provider: str) -> list[dict[str, Any]]:
    output = unit.output("ci_discovery.classify_providers")
    return [dict(item) for item in output["definitions"] if item["provider"] == provider]


def _argv(spec: ToolSpec, executable: str, path: str) -> tuple[str, ...]:
    mounted = f"/target/{path}"
    if spec.tool_id == "tool-zizmor":
        return (executable, "--offline", "--no-exit-codes", "--format", "json", mounted)
    if spec.tool_id == "tool-actionlint":
        return (executable, "-format", "{{json .}}", mounted)
    if spec.tool_id == "tool-checkov":
        return (executable, "--quiet", "--compact", "--output", "json", "--framework",
                str(spec.framework), "--file", mounted)
    raise CiConfigurationAnalysisFailed(f"no external CI argv for {spec.tool_id}")


_SOURCE_MAPPING_FIELDS = ("producer_location", "mapping_method", "confidence", "ambiguous")


class _CiOutputParseError(ValueError):
    """Native linter output cannot be represented as source-bound observations."""


class _CiReadLimitExceeded(ValueError):
    """The actual input exceeded its admitted byte bound."""


def _bounded_bytes(path: Path, limit: int, name: str) -> bytes:
    if path.stat().st_size > limit:
        raise _CiReadLimitExceeded(f"configured {name} exceeded")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise _CiReadLimitExceeded(f"configured {name} exceeded")
    return data


def _zizmor_records(spec: ToolSpec, payload: bytes, path: str) -> list[dict[str, Any]]:
    """Decode one native array atomically; malformed findings must not look like clean scans."""
    try:
        findings = json.loads(payload.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise _CiOutputParseError("Zizmor output is not a UTF-8 JSON array") from exc
    if not isinstance(findings, list):
        raise _CiOutputParseError("Zizmor output must be an array")
    records: list[dict[str, Any]] = []
    for index, item in enumerate(findings):
        try:
            if not isinstance(item, Mapping) or type(item.get("ignored")) is not bool:
                raise ValueError("expected a finding with a boolean ignored flag")
            if item["ignored"]:
                continue
            rule, message = item["ident"], item["desc"]
            severity = item["determinations"]["severity"]
            if any(not isinstance(value, str) or not value.strip() for value in (rule, message, severity)):
                raise ValueError("ident, desc and severity must be nonempty strings")
            locations = item["locations"]
            if not isinstance(locations, list) or any(
                not isinstance(location, Mapping) or not isinstance(location.get("symbolic"), Mapping)
                for location in locations
            ):
                raise ValueError("locations must contain symbolic locations")
            primary = [location for location in locations if location["symbolic"].get("kind") == "Primary"]
            if len(primary) != 1:
                raise ValueError("expected exactly one Primary location")
            location = primary[0]
            native_path = location["symbolic"]["key"]["Local"]["verbatim_path"]
            if native_path not in (path, f"/target/{path}"):
                raise ValueError("Primary location does not identify the scanned definition")
            span = location["concrete"]["location"]
            start = (span["start_point"]["row"], span["start_point"]["column"])
            end = (span["end_point"]["row"], span["end_point"]["column"])
            start_byte, end_byte = span["offset_span"]["start"], span["offset_span"]["end"]
            if any(type(value) is not int or value < 0 for value in (*start, *end, start_byte, end_byte)):
                raise ValueError("Primary coordinates must be nonnegative integers")
            if end < start or end_byte < start_byte:
                raise ValueError("Primary span is reversed")
        except (KeyError, TypeError, ValueError) as exc:
            raise _CiOutputParseError(f"Zizmor finding {index}: {exc}") from exc
        records.append({
            "provider": spec.provider, "tool_id": spec.tool_id, "native_rule_id": rule,
            "category": "dangerous-defaults-and-uncaught-static-misconfiguration",
            "message": message[:4096], "severity": severity.lower(), "path": path,
            "start_line": start[0] + 1, "end_line": end[0] + 1,
            "start_column": start[1] + 1, "end_column": end[1] + 1,
            "start_byte": start_byte, "end_byte": end_byte,
        })
    return records


def _checkov_source_records(records: list[dict[str, Any]], path: str, data: bytes) -> list[dict[str, Any]]:
    """Bind native line ranges, or the known permissions sentinel, without inventing exact spans."""
    lines = data.splitlines(keepends=True)
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line))
    bound = []
    for original in records:
        record = dict(original)
        native = record.pop("producer_location")
        for key, allowed in (("file_abs_path", (f"/target/{path}",)),
                             ("file_path", (path, f"/{path}", f"/target/{path}"))):
            if key in native and native[key] not in allowed:
                raise _CiOutputParseError(f"Checkov {key} does not identify the scanned definition")
        span = native.get("file_line_range")
        workflow_scope = (
            record["provider"] == "github" and record["native_rule_id"] == "CKV2_GHA_1"
            and span == [0, 1] and native.get("code_block", "missing") is None
            and native.get("evaluated_keys") == ["permissions"] and native.get("job") == [""]
            and isinstance(native.get("workflow_name"), str) and bool(native["workflow_name"])
            and native.get("resource") == f"on({native['workflow_name']})"
        )
        if (not isinstance(span, list) or len(span) != 2
                or any(type(value) is not int or value < (0 if workflow_scope else 1) for value in span)
                or span[1] < span[0]):
            raise _CiOutputParseError("Checkov requires a positive ordered file_line_range")
        start, end = (1, len(lines)) if workflow_scope else span
        if start > len(lines):
            raise _CiOutputParseError("Checkov file_line_range does not overlap the source")
        if workflow_scope or end > len(lines):
            last_content = lines[-1].rstrip(b"\r\n")
            record.update(
                start_line=start, end_line=len(lines), start_column=1, end_column=len(last_content) + 1,
                start_byte=offsets[start - 1], end_byte=offsets[-2] + len(last_content),
                producer_location={"tool_id": record["tool_id"], **native, "source_line_count": len(lines),
                                   "reason": ("workflow_permission_without_native_span" if workflow_scope
                                              else "native_end_line_exceeds_source")},
                mapping_method="checkov-workflow-scope" if workflow_scope else "checkov-line-range-clipped",
                confidence=0.5, ambiguous=True,
            )
        bound.append(record)
    return bound


def _external_records(spec: ToolSpec, payload: bytes, path: str) -> list[dict[str, Any]]:
    if spec.tool_id == "tool-zizmor":
        return _zizmor_records(spec, payload, path)
    return _generic_external_records(spec, payload, path)


def _generic_external_records(spec: ToolSpec, payload: bytes, path: str) -> list[dict[str, Any]]:
    try:
        text = payload.decode("utf-8", "strict").strip()
    except UnicodeError as exc:
        raise _CiOutputParseError(f"{spec.name} output is not UTF-8") from exc
    if not text:
        return []
    try:
        decoded = json.loads(text)
        if decoded == {}:
            return []
        values = decoded if isinstance(decoded, list) else [decoded]
    except json.JSONDecodeError as exc:
        if spec.tool_id != "tool-actionlint":
            raise _CiOutputParseError(f"{spec.name} output is not JSON") from exc
        try:
            values = [json.loads(line) for line in text.splitlines() if line.strip()]
        except json.JSONDecodeError as exc:
            raise _CiOutputParseError("actionlint output contains an invalid JSON line") from exc

    def reject_errors(document: Mapping[str, Any]) -> None:
        for key in ("error", "errors"):
            if key in document and document[key] is not None and document[key] != [] and document[key] != {}:
                raise _CiOutputParseError(f"{spec.name} report contains errors")
        if "parsing_errors" in document:
            parsing_errors = document["parsing_errors"]
            if not (parsing_errors == [] or (type(parsing_errors) is int and parsing_errors == 0)):
                raise _CiOutputParseError(f"{spec.name} report contains errors")

    def positive_coord(raw: Any) -> int | None:
        if raw is None:
            return None
        if type(raw) is not int or raw < 1:
            raise _CiOutputParseError(f"{spec.name} finding has invalid coordinates")
        return raw

    records: list[dict[str, Any]] = []
    for document in values:
        if not isinstance(document, Mapping) or not document:
            raise _CiOutputParseError(f"{spec.name} report contains an invalid document")
        reject_errors(document)
        if spec.tool_id == "tool-checkov":
            results = document.get("results")
            if not isinstance(results, Mapping) or not isinstance(results.get("failed_checks"), list):
                raise _CiOutputParseError("Checkov report requires results.failed_checks")
            reject_errors(results)
            if "summary" in document:
                summary = document["summary"]
                if not isinstance(summary, Mapping):
                    raise _CiOutputParseError("Checkov report has an invalid summary")
                reject_errors(summary)
                if "failed" in summary and (
                    type(summary["failed"]) is not int or summary["failed"] != len(results["failed_checks"])
                ):
                    raise _CiOutputParseError("Checkov report summary.failed disagrees with results.failed_checks")
            candidates = results["failed_checks"]
        elif "diagnostics" in document:
            if not isinstance(document["diagnostics"], list):
                raise _CiOutputParseError("actionlint diagnostics must be an array")
            candidates = document["diagnostics"]
        else:
            candidates = [document]
        for item in candidates:
            if not isinstance(item, Mapping):
                raise _CiOutputParseError(f"{spec.name} report contains an invalid finding")
            reject_errors(item)
            rule = (item.get("check_id") if spec.tool_id == "tool-checkov" else
                    item.get("rule_id") or item.get("kind") or item.get("code"))
            message = (item.get("check_name") if spec.tool_id == "tool-checkov" else
                       item.get("message") or item.get("description") or item.get("details"))
            if any(not isinstance(value, str) or not value.strip() for value in (rule, message)):
                raise _CiOutputParseError(f"{spec.name} finding requires a rule and message")
            raw_location = item.get("location")
            if raw_location is not None and not isinstance(raw_location, Mapping):
                raise _CiOutputParseError(f"{spec.name} finding has invalid location")
            location = raw_location if isinstance(raw_location, Mapping) else {}
            lines = item.get("file_line_range") if isinstance(item.get("file_line_range"), list) else []
            if spec.tool_id != "tool-checkov":
                loc_line = positive_coord(location["line"]) if "line" in location else None
                item_line = positive_coord(item["line"]) if "line" in item else None
                loc_end_line = positive_coord(location["end_line"]) if "end_line" in location else None
                item_end_line = positive_coord(item["end_line"]) if "end_line" in item else None
                loc_col = positive_coord(location["column"]) if "column" in location else None
                item_col = positive_coord(item["column"]) if "column" in item else None
                loc_end_col = positive_coord(location["end_column"]) if "end_column" in location else None
                item_end_col = positive_coord(item["end_column"]) if "end_column" in item else None
                range_start = positive_coord(lines[0]) if lines else None
                range_end = positive_coord(lines[-1]) if lines else None
                start_line = loc_line or item_line or range_start or 1
                end_line = loc_end_line or item_end_line or range_end or start_line
                start_column = loc_col or item_col or 1
                end_column = loc_end_col or item_end_col or start_column
                if end_line < start_line or (end_line == start_line and end_column < start_column):
                    raise _CiOutputParseError(f"{spec.name} finding has reversed coordinates")
            else:
                try:
                    start_line = int(location.get("line") or item.get("line") or (lines[0] if lines else 1) or 1)
                    end_line = int(location.get("end_line") or item.get("end_line") or
                                   (lines[-1] if lines else start_line) or start_line)
                    start_column = int(location.get("column") or item.get("column") or 1)
                    end_column = int(location.get("end_column") or item.get("end_column") or start_column)
                except (TypeError, ValueError, OverflowError) as exc:
                    raise _CiOutputParseError(f"{spec.name} finding has invalid coordinates") from exc
            severity = item.get("severity")
            severity = severity.strip().lower() if isinstance(severity, str) and severity.strip() else None
            record = {
                "provider": spec.provider, "tool_id": spec.tool_id,
                "native_rule_id": rule,
                "category": "dangerous-defaults-and-uncaught-static-misconfiguration",
                "message": message[:4096], "severity": severity,
                "path": path, "start_line": max(1, start_line), "end_line": max(start_line, end_line),
                "start_column": start_column, "end_column": end_column,
            }
            if severity is None:
                record["gaps"] = ["severity_missing_or_unrated"]
            if spec.tool_id == "tool-actionlint":
                coordinates = ("line", "column", "end_line", "end_column")
                record["producer_location"] = {
                    "tool_id": spec.tool_id,
                    **{key: item[key] for key in coordinates if key in item},
                }
                if location:
                    record["producer_location"]["location"] = {
                        key: location[key] for key in coordinates if key in location
                    }
            if spec.tool_id == "tool-checkov":
                record["producer_location"] = {key: item[key] for key in
                                               ("file_abs_path", "file_path", "file_line_range") if key in item}
                if record["native_rule_id"] == "CKV2_GHA_1" and lines == [0, 1]:
                    record["producer_location"].update({key: item[key] for key in
                                                        ("code_block", "resource", "workflow_name", "job") if key in item})
                    result = item.get("check_result")
                    if isinstance(result, Mapping) and "evaluated_keys" in result:
                        record["producer_location"]["evaluated_keys"] = result["evaluated_keys"]
            records.append(record)
    return records


def _scan(unit: UnitContext, spec: ToolSpec, executor_factory: ExecutorFactory,
          fail_tool: str | None) -> Mapping[str, Any]:
    """One tool over one provider's definitions.

    The unit result's ``gaps`` are ``producer-gap/1`` records: an unavailable pinned image is
    ``producer_blocked`` and retryable (the operator re-pins), a linter that fails or raises is
    ``producer_failed``, malformed native output is ``parser_error``, an unreadable or over-bound
    definition and a provider with no linter are
    ``producer_reported_gap`` scoped to the definition, a hit observation bound is ``truncated``. A
    provider with no definitions is ``NOT_APPLICABLE`` and no gap. The raw artifact keeps the reasons.
    """
    settings = _ci_settings(unit.job.config.settings)
    configured_name = spec.tool_id if spec.mode == "discovery" else spec.name
    disabled = configured_name not in settings.providers[spec.provider].tools
    classified_out = unit.output("ci_discovery.classify_providers")
    definitions = [dict(item) for item in classified_out["definitions"] if item["provider"] == spec.provider]
    _, max_bytes, max_observations = _bounds(unit)
    is_graph_classified = (
        classified_out.get("zero_ci_definitions") is True
        or ("by_provider" in classified_out and not classified_out.get("gap_records"))
    )

    def _emit_fast_skip(terminal: str, *, not_applicable: tuple[Any, ...] = ()) -> dict[str, Any]:
        na_summary = not_applicable_summary(not_applicable)
        unit.job.events.write(
            "CI_TOOL_SCANNED",
            unit_id=unit.unit_id,
            provider=spec.provider,
            tool_id=spec.tool_id,
            mode=spec.mode,
            terminal_status=terminal,
            definition_count=0,
            record_count=0,
            gap_count=0,
            execution_count=0,
        )
        fast_result: dict[str, Any] = {
            "provider": spec.provider,
            "tool_id": spec.tool_id,
            "terminal_status": terminal,
            "raw_artifact": None,
            "record_count": 0,
            "gaps": [],
            "executions": [],
            "not_applicable_inputs": na_summary,
            "disabled_by_configuration": disabled,
            "zero_ci_fast_skip": True,
        }
        if disabled:
            fast_result["coverage_disposition"] = "CONFIGURED_DISABLED"
        if terminal == "NOT_APPLICABLE" and not_applicable:
            fast_result["coverage_disposition"] = "SKIPPED_NA"
        return fast_result

    if is_graph_classified:
        if not definitions:
            return _emit_fast_skip("CONFIGURED_DISABLED" if disabled else "NOT_APPLICABLE")
        if not disabled and spec.input_support is not None:
            fast_partition = partition_paths(spec.input_support, [item["path"] for item in definitions])
            if not fast_partition.supported:
                return _emit_fast_skip("NOT_APPLICABLE", not_applicable=fast_partition.not_applicable)
    gaps: list[dict[str, Any]] = []
    records: list[dict[str, Any]] = []
    executions: list[dict[str, Any]] = []
    observations_truncated = False

    def retain(parsed: list[dict[str, Any]]) -> None:
        nonlocal observations_truncated
        remaining = max_observations - len(records)
        observations_truncated |= len(parsed) > remaining
        records.extend(parsed[:remaining])

    def finish(terminal: str, *, image_id=None, not_applicable=()) -> Mapping[str, Any]:
        raw = {"schema": "appsec-review/ci-raw-observations/1", "provider": spec.provider,
               "tool_id": spec.tool_id, "tool_name": spec.name, "framework": spec.framework,
               "definitions": definitions, "records": records, "gaps": _reasons(gaps),
               "executions": executions, "image_id": image_id if spec.mode == "external" else None,
               "ruleset_identity": settings.ruleset if spec.mode == "static" else None,
               "disabled_by_configuration": disabled,
               "not_applicable_inputs": not_applicable_summary(not_applicable),
               "terminal_status": terminal}
        artifact = _write(unit, "raw-observations.json", raw)
        unit.job.events.write("CI_TOOL_SCANNED", unit_id=unit.unit_id, provider=spec.provider, tool_id=spec.tool_id,
                              mode=spec.mode, terminal_status=terminal, definition_count=len(definitions),
                              record_count=len(records), gap_count=len(gaps), execution_count=len(executions))
        result = {"provider": spec.provider, "tool_id": spec.tool_id, "terminal_status": terminal,
                  "raw_artifact": artifact, "record_count": len(records), "gaps": gaps,
                  "executions": executions, "not_applicable_inputs": raw["not_applicable_inputs"],
                  "disabled_by_configuration": disabled}
        if disabled:
            result["coverage_disposition"] = "CONFIGURED_DISABLED"
        if terminal == "NOT_APPLICABLE" and not_applicable:
            result["coverage_disposition"] = "SKIPPED_NA"
        return result

    if disabled:
        return finish("CONFIGURED_DISABLED")
    if not definitions:
        return finish("NOT_APPLICABLE")
    not_applicable = ()
    if spec.input_support is not None:
        # Definitions outside the linter's declared input support are SKIPPED_NA and never launched.
        partition = partition_paths(spec.input_support, [item["path"] for item in definitions])
        not_applicable = partition.not_applicable
        supported = set(partition.supported)
        definitions = [item for item in definitions if item["path"] in supported]
        if not definitions:
            return finish("NOT_APPLICABLE", not_applicable=not_applicable)
    if spec.mode == "discovery":
        for definition in definitions:
            gaps.append(_gap(GapCode.PRODUCER_REPORTED_GAP,
                             f"{definition['path']}: supported_discovery_without_linter: definition cataloged but no provider linter is enabled",
                             unit.unit_id, scope=definition["path"]))
    elif spec.mode == "static":
        for definition in definitions:
            source = (unit.job.target_root or Path()) / definition["path"]
            try:
                data = _bounded_bytes(source, max_bytes, "max_file_bytes")
                text = data.decode("utf-8", "strict")
            except _CiReadLimitExceeded as exc:
                gaps.append(_gap(GapCode.PRODUCER_REPORTED_GAP, f"{definition['path']}: {exc}",
                                 unit.unit_id, scope=definition["path"]))
                continue
            except (OSError, UnicodeError) as exc:
                gaps.append(_gap(GapCode.PARSER_ERROR, f"{definition['path']}: static parse unavailable ({type(exc).__name__})",
                                 unit.unit_id, scope=definition["path"]))
                continue
            retain(scan_text(spec.provider, definition["path"], text, tool_id=spec.tool_id))
    image_id = None
    if spec.mode == "external":
        from appsec_review.runtime import execution_safety as safety
        executor = None
        for index, definition in enumerate(definitions, 1):
            source = (unit.job.target_root or Path()) / definition["path"]
            try:
                data = _bounded_bytes(source, max_bytes, "max_file_bytes")
            except _CiReadLimitExceeded as exc:
                gaps.append(_gap(GapCode.PRODUCER_REPORTED_GAP, f"{definition['path']}: {exc}",
                                 unit.unit_id, scope=definition["path"]))
                continue
            except OSError as exc:
                gaps.append(_gap(GapCode.PARSER_ERROR,
                                 f"{definition['path']}: source unavailable ({type(exc).__name__})",
                                 unit.unit_id, scope=definition["path"]))
                continue
            if executor is None:
                try:
                    executor = executor_factory(unit)
                    tool = executor.catalog.tool(spec.tool_id)
                    image_id = executor.resolve_image(tool)
                except (KeyError, RuntimeError, ValueError) as exc:
                    safety.fail(f"{spec.tool_id} image resolution failed: {exc}", action="ci.image")
                    gaps.append(_gap(GapCode.PRODUCER_BLOCKED,
                                     f"{spec.tool_id}: pinned offline image unavailable ({type(exc).__name__}: {exc})",
                                     unit.unit_id, retryable=True))
                    break
            scratch = unit.job.output_dir(CI_TOOL_IO) / spec.key / f"file_{index:04d}"
            try:
                if fail_tool in {spec.tool_id, spec.key}:
                    raise RuntimeError(f"injected bounded failure: {fail_tool}")
                result = executor.execute(ExecutionRequest(
                    tool_id=spec.tool_id, argv=_argv(spec, tool.executable, definition["path"]),
                    target_root=unit.job.target_root or Path(), scratch_root=scratch,
                    accepted_exit_codes=frozenset({0, 1}),
                ))
                executions.append(asdict(result))
                if result.timed_out or result.oom_killed or result.exit_code not in {0, 1}:
                    safety.fail(f"{spec.tool_id} execution failed", action="ci.scan")
                    gaps.append(_gap(GapCode.PRODUCER_FAILED,
                                     f"{definition['path']}: {spec.tool_id} failed with exit={result.exit_code}",
                                     unit.unit_id, scope=definition["path"]))
                    continue
                if result.stdout_truncated or result.stderr_truncated:
                    raise _CiReadLimitExceeded("scanner stdout or stderr was truncated")
                try:
                    payload = _bounded_bytes(unit.job.run_root / result.stdout_path, tool.output_bytes, "output_bytes")
                except OSError as exc:
                    raise _CiOutputParseError(f"{spec.name} report unavailable ({type(exc).__name__})") from exc
                parsed = _external_records(spec, payload, definition["path"])
                if result.exit_code == 1 and not parsed:
                    raise _CiOutputParseError(f"{spec.name} reported failure without findings")
                if spec.tool_id == "tool-checkov" and parsed:
                    parsed = _checkov_source_records(parsed, definition["path"], data)
                retain(parsed)
            except _CiReadLimitExceeded as exc:
                gaps.append(_gap(GapCode.TRUNCATED, f"{definition['path']}: {exc}",
                                 unit.unit_id, scope=definition["path"]))
            except _CiOutputParseError as exc:
                gaps.append(_gap(GapCode.PARSER_ERROR, f"{definition['path']}: {exc}",
                                 unit.unit_id, scope=definition["path"]))
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                safety.fail(f"{spec.tool_id} failed: {exc}", action="ci.scan")
                gaps.append(_gap(GapCode.PRODUCER_FAILED,
                                 f"{definition['path']}: {spec.tool_id} unavailable ({type(exc).__name__}: {exc})",
                                 unit.unit_id, scope=definition["path"]))
    if observations_truncated:
        gaps.append(_gap(GapCode.TRUNCATED, f"observation bound reached at {max_observations}", unit.unit_id))
    for record in records:
        for reason in record.get("gaps", ()):
            gaps.append(_gap(GapCode.PRODUCER_REPORTED_GAP,
                             f"{record['native_rule_id']}: {reason}", unit.unit_id, scope=record["path"]))
        message = str(record.get("message", ""))
        message = re.sub(r"\$\{\{\s*secrets\.[^}]+\}\}", "<redacted>", message, flags=re.I)
        message = re.sub(r"(?i)\b(token|secret|password|api[_-]?key)\s*[=:]\s*\S+",
                         r"\1=<redacted>", message)
        record["message"] = message
    terminal = "FAILED" if gaps and not records and spec.mode == "external" else ("PARTIAL" if gaps else "SUCCEEDED")
    return finish(terminal, image_id=image_id, not_applicable=not_applicable)


def _mapping_metadata(record: Mapping[str, Any]) -> dict[str, Any]:
    precise = all(type(record.get(key)) is int for key in ("start_byte", "end_byte"))
    provenance = record.get("producer_location", {
        key: record.get(key) for key in ("tool_id", "start_line", "end_line", "start_column", "end_column")
    })
    method = ("ci-static-source-span" if str(record.get("tool_id", "")).startswith("ci-")
              else "ci-native-byte-span") if precise else "ci-line-range"
    return {
        "producer_location": provenance,
        "mapping_method": record.get("mapping_method", method) if precise else method,
        "confidence": record.get("confidence", 1.0) if precise else min(record.get("confidence", 0.5), 0.5),
        "ambiguous": record.get("ambiguous", False) if precise else True,
    }


def _normalize(unit: UnitContext, scan_id: str) -> Mapping[str, Any]:
    output = dict(unit.output(scan_id))
    if output.get("zero_ci_fast_skip") is True and output.get("raw_artifact") is None:
        carried = {key: value for key, value in output.items() if key not in {"gaps", "terminal_status"}}
        return {
            **carried,
            "terminal_status": "NOT_APPLICABLE",
            "gaps": [],
            "scan_terminal_status": output["terminal_status"],
            "scan_gap_records": [],
            "normalized_artifact": None,
            "record_count": 0,
            "raw_record_count": 0,
            "duplicate_observation_count": 0,
        }
    raw = _read(unit.job.run_root, output["raw_artifact"])
    records = []
    for record in raw["records"]:
        value = {key: record.get(key) for key in (
            "provider", "tool_id", "native_rule_id", "category", "message", "severity", "path",
            "start_line", "end_line", "start_column", "end_column", "start_byte", "end_byte")}
        value.update({key: record[key] for key in _SOURCE_MAPPING_FIELDS if key in record})
        if record.get("gaps"):
            value["gaps"] = list(record["gaps"])
        value["provider"] = value["provider"] or raw["provider"]
        value["tool_id"] = value["tool_id"] or raw["tool_id"]
        value["start_line"] = max(1, int(value["start_line"] or 1))
        value["end_line"] = max(value["start_line"], int(value["end_line"] or value["start_line"]))
        value["start_column"] = max(1, int(value["start_column"] or 1))
        value["end_column"] = max(1, int(value["end_column"] or value["start_column"]))
        value.update(_mapping_metadata(value))
        value["observation_id"] = "cio:" + hashlib.sha256(canonical_json(value)).hexdigest()
        value.update(classify_ci_lead_promotion(record))
        records.append(value)
    unique = {record["observation_id"]: record for record in records}
    document = {"schema": "appsec-review/ci-normalized-observations/1", "provider": raw["provider"],
                "tool_id": raw["tool_id"], "records": [unique[key] for key in sorted(unique)],
                "gaps": list(raw["gaps"]), "terminal_status": raw["terminal_status"],
                "raw_artifact": output["raw_artifact"], "normalizer_identity": "ci-normalizer/1"}
    artifact = _write(unit, "normalized-observations.json", document)
    # Normalization succeeded on its own terms; the scan's status and declared gap records travel as
    # payload facts (``scan_*``) so no downstream unit re-declares another unit's gaps.
    carried = {key: value for key, value in output.items() if key not in {"gaps", "terminal_status"}}
    return {**carried, "terminal_status": "SUCCEEDED", "gaps": [],
            "scan_terminal_status": raw["terminal_status"], "scan_gap_records": list(output.get("gaps", [])),
            "normalized_artifact": artifact, "record_count": len(unique),
            "raw_record_count": len(records), "duplicate_observation_count": len(records) - len(unique)}


def _hierarchy(unit: UnitContext) -> Mapping[str, Any]:
    classified = unit.output("ci_discovery.classify_providers")
    definitions = classified["definitions"]
    _, max_bytes, _ = _bounds(unit)
    if classified.get("zero_ci_definitions") is True and not definitions:
        return {"artifact": None, "node_count": 0, "gaps": [], "terminal_status": "NOT_APPLICABLE"}
    nodes: list[dict[str, Any]] = []
    gaps: list[dict[str, Any]] = []
    for definition in definitions:
        source = (unit.job.target_root or Path()) / definition["path"]
        try:
            data = _bounded_bytes(source, max_bytes, "max_file_bytes")
            nodes.extend(hierarchy(definition["provider"], definition["path"], data.decode("utf-8", "strict")))
        except _CiReadLimitExceeded as exc:
            gaps.append(_gap(GapCode.PRODUCER_REPORTED_GAP, f"{definition['path']}: hierarchy {exc}",
                             unit.unit_id, scope=definition["path"]))
        except (OSError, UnicodeError) as exc:
            gaps.append(_gap(GapCode.PARSER_ERROR, f"{definition['path']}: hierarchy unavailable ({type(exc).__name__})",
                             unit.unit_id, scope=definition["path"]))
    document = {"schema": "appsec-review/ci-hierarchy/1", "nodes": nodes,
                "gaps": _reasons(gaps), "parser_identity": "ci-structural-hierarchy/1"}
    return {"artifact": _write(unit, "hierarchy.json", document), "node_count": len(nodes), "gaps": gaps}


def _enrich(record: dict[str, Any], nodes: list[Mapping[str, Any]]) -> dict[str, Any]:
    bounded_workflow = record.get("provider") == "github" and record["path"].startswith(".github/workflows/")
    candidates = [node for node in nodes if node["path"] == record["path"] and
                  int(node["start_line"]) <= int(record["start_line"]) and
                  (not bounded_workflow or int(record.get("end_line", record["start_line"])) <=
                   int(node["end_line"]))]
    context: dict[str, str] = {}
    for kind in ("stage", "job", "step"):
        matches = [node for node in candidates if node["kind"] == kind]
        if matches:
            context[kind] = str(max(matches, key=lambda item: int(item["start_line"]))["name"])
    return {**record, "pipeline": record["path"], "workflow": record["path"], **context}


def _source_location(unit: UnitContext, record: Mapping[str, Any]) -> SourceLocation | None:
    source = (unit.job.target_root or Path()) / str(record["path"])
    if not source.is_file():
        return None
    _, max_bytes, _ = _bounds(unit)
    data = _bounded_bytes(source, max_bytes, "max_file_bytes")
    start_line, end_line = int(record["start_line"]), int(record["end_line"])
    start_column, end_column = int(record["start_column"]), int(record["end_column"])
    metadata = _mapping_metadata(record)
    if all(type(record.get(key)) is int for key in ("start_byte", "end_byte")):
        start_byte, end_byte = record["start_byte"], record["end_byte"]
        if not 0 <= start_byte <= end_byte <= len(data):
            raise CiConfigurationAnalysisFailed(f"CI source byte span is outside {record['path']}")
    else:
        # A native column alone does not establish its encoding or an exact byte span.
        lines = data.splitlines(keepends=True)
        if not lines:
            return None
        start_line = min(start_line, len(lines))
        end_line = min(end_line, len(lines))
        start_byte = sum(map(len, lines[:start_line - 1]))
        end_byte = sum(map(len, lines[:end_line - 1])) + len(lines[end_line - 1].rstrip(b"\r\n"))
        start_column, end_column = 1, len(lines[end_line - 1].rstrip(b"\r\n")) + 1
    return SourceLocation(
        target_snapshot=unit.job.source_fingerprint, path=str(record["path"]), file_sha256=hashlib.sha256(data).hexdigest(),
        start_byte=start_byte, end_byte=end_byte,
        start_line=start_line, end_line=end_line, start_column=start_column, end_column=end_column,
        **metadata,
    )


def _index(unit: UnitContext, spec: ToolSpec, normalize_id: str) -> Mapping[str, Any]:
    settings = _ci_settings(unit.job.config.settings)
    output = dict(unit.output(normalize_id))
    if output.get("zero_ci_fast_skip") is True and output.get("normalized_artifact") is None:
        return {
            "provider": spec.provider,
            "tool_id": spec.tool_id,
            "terminal_status": "NOT_APPLICABLE",
            "scan_terminal_status": output["scan_terminal_status"],
            "scan_gap_records": [],
            "artifact": None,
            "index_identity": None,
            "normalized_artifact": None,
            "record_count": 0,
            "gaps": [],
            "records": [],
            "disabled_by_configuration": output.get("disabled_by_configuration", False),
            "not_applicable_inputs": output.get("not_applicable_inputs") or not_applicable_summary(()),
            "zero_ci_fast_skip": True,
        }
    normalized = _read(unit.job.run_root, output["normalized_artifact"])
    hierarchy_doc = _read(unit.job.run_root, unit.output("ci_enrichment.build_hierarchy")["artifact"])
    records = [_enrich(dict(record), hierarchy_doc["nodes"]) for record in normalized["records"]]
    config_identity = hashlib.sha256(canonical_json(dict(unit.job.config.settings))).hexdigest()
    fingerprint = index_fingerprint(
        name="observations", target_snapshot=unit.job.source_fingerprint,
        producer_artifacts=[output["normalized_artifact"], unit.output("ci_enrichment.build_hierarchy")["artifact"]],
        tool_identity={"tool_id": spec.tool_id, "provider": spec.provider, "framework": spec.framework,
                       "ruleset": settings.ruleset, "config": config_identity},
        parser_identity="ci-provider-parser/1", normalizer_identity="ci-normalizer/1",
        mapping_identity="ci-static-source-span/1",
    )
    shard_id = f"ci_{spec.key}"
    path = unit.job.open_sqlite_output(CI_OBSERVATIONS, f"{shard_id}-{fingerprint}.sqlite")
    builder = IndexBuilder(path, name="observations", fingerprint=fingerprint,
                           target_snapshot=unit.job.source_fingerprint, shard_id=shard_id)
    for record in records:
        identity = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, unit.job.source_fingerprint,
                                          {"ci_observation_id": record["observation_id"]})
        builder.add_entity(EntityRecord(identity, record["observation_id"], str(record["native_rule_id"]),
                                         " ".join(str(record.get(key, "")) for key in
                                                  ("provider", "category", "message", "pipeline", "job", "step")),
                                         record, _source_location(unit, record)))
    scan_status = output["scan_terminal_status"]
    status = "complete" if scan_status == "SUCCEEDED" else (
        "unavailable" if scan_status in {"FAILED", "NOT_APPLICABLE", "CONFIGURED_DISABLED"} else "partial")
    reasons = _reasons(output["scan_gap_records"])
    gap = "; ".join(reasons[:10]) or None
    builder.add_coverage(f"{spec.provider}:{spec.name}", status, gap)
    sha256 = builder.build()
    identity = IndexIdentity("observations", "appsec-review/retrieval-index/2", sha256, fingerprint,
                             _rel(unit.job.run_root, path), {"job": "job_ci_configuration_analysis",
                             "provider": spec.provider, "tool_id": spec.tool_id},
                             tuple(reasons), shard_id)
    # A unit's ``gaps`` and ``terminal_status`` describe its own work. The scan unit already declared
    # its gap records; here they are a payload fact, so the handoff counts each gap once.
    return {"provider": spec.provider, "tool_id": spec.tool_id, "terminal_status": "SUCCEEDED",
            "scan_terminal_status": scan_status, "scan_gap_records": list(output["scan_gap_records"]),
            "artifact": _artifact(unit.job.run_root, path), "index_identity": asdict(identity),
            "normalized_artifact": output["normalized_artifact"], "record_count": len(records),
            "gaps": [], "records": records,
            "disabled_by_configuration": output.get("disabled_by_configuration", False),
            "not_applicable_inputs": output.get("not_applicable_inputs") or not_applicable_summary(())}


def _correlate(unit: UnitContext, index_ids: tuple[str, ...]) -> Mapping[str, Any]:
    settings = _ci_settings(unit.job.config.settings)
    grouped: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    for unit_id in index_ids:
        for record in unit.output(unit_id)["records"]:
            key = correlation_key(record)
            grouped[key].append(record)
    findings = []
    for key, observations in sorted(grouped.items(), key=lambda item: repr(item[0])):
        finding_id = "cif:" + hashlib.sha256(canonical_json(key)).hexdigest()
        promotions = [classify_ci_lead_promotion(item) for item in observations]
        lead_promotions = [p for p in promotions if p["lead_candidate"]]
        sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        chosen_promo = (
            max(lead_promotions, key=lambda p: sev_rank.get(str(p["severity_hint"]), 0))
            if lead_promotions else promotions[0]
        )
        finding = {
            "finding_id": finding_id, "provider": key[0], "path": key[1], "start_line": key[2],
            "end_line": key[3], "start_column": key[4], "end_column": key[5], "category": key[6],
            "message": key[7], "observation_ids": sorted(item["observation_id"] for item in observations),
            "tools": sorted({item["tool_id"] for item in observations}),
            "native_rule_ids": sorted({str(item.get("native_rule_id") or "") for item in observations if item.get("native_rule_id")}),
            "exact_duplicate_count": len(observations),
            "lead_candidate": chosen_promo["lead_candidate"],
            "attack_class": chosen_promo["attack_class"],
            "severity_hint": chosen_promo["severity_hint"],
        }
        finding.update({field: observations[0][field]
                        for field in (*_SOURCE_MAPPING_FIELDS, "start_byte", "end_byte")
                        if field in observations[0]})
        findings.append(finding)
    document = {"schema": "appsec-review/canonical-ci-findings/1", "correlation": settings.correlation,
                "findings": findings, "finding_count": len(findings)}
    artifact = _write(unit, "canonical-findings.json", document)
    fingerprint = index_fingerprint(
        name="evidence", target_snapshot=unit.job.source_fingerprint,
        producer_artifacts=[artifact], tool_identity={"correlator": f"ci-{settings.correlation}"},
        parser_identity="canonical-ci-findings/1", normalizer_identity="ci-normalizer/1",
        mapping_identity="ci-static-source-span/1",
    )
    path = unit.job.open_sqlite_output(CI_FINDINGS, f"ci_findings-{fingerprint}.sqlite")
    builder = IndexBuilder(path, name="evidence", fingerprint=fingerprint,
                           target_snapshot=unit.job.source_fingerprint, shard_id="ci_findings")
    for finding in findings:
        identity = LogicalIdentity.derive(EntityKind.FINDING_PACKAGE, unit.job.source_fingerprint,
                                          {"ci_finding_id": finding["finding_id"]})
        builder.add_entity(EntityRecord(identity, finding["finding_id"], finding["category"],
                                         f"{finding['provider']} {finding['category']} {finding['message']}", finding,
                                         _source_location(unit, {**finding, "tool_id": "ci-correlator"})))
    builder.add_coverage("ci-correlation", "complete")
    sha256, _ = builder.build_or_reuse()
    identity = IndexIdentity("evidence", "appsec-review/retrieval-index/2", sha256, fingerprint,
                             _rel(unit.job.run_root, path), {"job": "job_ci_configuration_analysis",
                             "producer": "ci-exact-correlator"}, (), "ci_findings")
    return {"artifact": artifact, "index_artifact": _artifact(unit.job.run_root, path),
            "index_identity": asdict(identity), "finding_count": len(findings), "findings": findings, "gaps": []}


def correlation_key(record: Mapping[str, Any]) -> tuple[Any, ...]:
    """Only matching byte spans and mapping provenance can establish exact duplicates."""
    key = (record["provider"], record["path"], record["start_line"], record["end_line"],
           record["start_column"], record["end_column"], record["category"], record["message"])
    key += (canonical_json({field: record.get(field)
                            for field in (*_SOURCE_MAPPING_FIELDS, "start_byte", "end_byte")}).decode(),)
    return key


def _coverage(unit: UnitContext, index_ids: tuple[str, ...]) -> Mapping[str, Any]:
    classified = unit.output("ci_discovery.classify_providers")
    by_provider = {provider: len([item for item in classified["definitions"] if item["provider"] == provider])
                   for provider in PROVIDERS}
    tools = []
    gaps: list[dict[str, Any]] = list(classified["gap_records"])
    skipped: list[Mapping[str, Any]] = []
    for unit_id in index_ids:
        output = unit.output(unit_id)
        not_applicable = output.get("not_applicable_inputs") or not_applicable_summary(())
        tools.append({key: output[key] for key in ("provider", "tool_id", "record_count")}
                     | {"terminal_status": output["scan_terminal_status"],
                        "gaps": _reasons(output["scan_gap_records"]),
                        "disabled_by_configuration": output.get("disabled_by_configuration", False),
                        "not_applicable_input_count": int(not_applicable.get("count", 0))})
        skipped.extend(not_applicable.get("items", ()))
        gaps.extend(output["scan_gap_records"])
    gaps.extend(unit.output("ci_enrichment.build_hierarchy")["gaps"])
    unique = {gap["gap_id"]: gap for gap in gaps}
    gaps = [unique[key] for key in sorted(unique)]
    coverage = {"schema": "appsec-review/ci-coverage/1", "definitions_by_provider": by_provider,
                "tools": tools, "gaps": _reasons(gaps), "gap_records": gaps,
                "not_applicable_inputs": not_applicable_summary(skipped),
                "coverage_status": "complete" if not gaps else "partial"}
    # The joined gap records belong to the units that found them (they declared them); this unit
    # carries the join as payload and declares nothing of its own.
    return {"artifact": _write(unit, "coverage.json", coverage), **coverage, "gaps": []}


def build_job(*, executor_factory: ExecutorFactory | None = None, fail_tool: str | None = None) -> Job:
    def validate(context, result) -> None:
        if context.target_root is None:
            raise ValueError("CI configuration analysis requires a graph-provided target root")
        if tuple(context.config.steps) != tuple(TOPOLOGY):
            raise ValueError("CI configuration topology does not match central configuration")
        for step, tasks in TOPOLOGY.items():
            if tuple(context.config.step(step).tasks) != tasks:
                raise ValueError(f"CI configuration task order mismatch: {step}")
        _ci_settings(context.config.settings)
        catalog = _load_accepted_catalog_cached(context.run_root)
        if catalog["source_fingerprint"] != context.source_fingerprint:
            raise ValueError("CI target fingerprint does not match the accepted target catalog")

    def factory(unit: UnitContext) -> ContainerExecutor:
        return executor_factory(unit) if executor_factory is not None else ContainerExecutor(
            load_catalog(unit.job.repository_root), unit.job.run_root)

    def discover_handler(unit: UnitContext) -> Mapping[str, Any]:
        catalog = _load_accepted_catalog_cached(unit.job.run_root)
        max_files, _, _ = _bounds(unit)
        definitions, reasons = discover_ci_definitions(catalog["files"], max_files=max_files)
        gaps = [_gap(GapCode.TRUNCATED, reason, unit.unit_id) for reason in reasons]
        document = {"schema": "appsec-review/ci-definition-catalog/1", "definitions": definitions,
                    "gaps": reasons, "catalog_handoff_sha256": catalog["catalog_handoff_sha256"]}
        by_provider = {provider: sum(1 for item in definitions if item["provider"] == provider) for provider in PROVIDERS}
        unit.job.events.write("CI_DEFINITIONS_DISCOVERED", unit_id=unit.unit_id, definition_count=len(definitions),
                              by_provider=by_provider, max_files=max_files, gap_count=len(gaps))
        return {
            "artifact": _write(unit, "ci-definitions.json", document),
            **document,
            "gaps": gaps,
            "terminal_status": "NOT_APPLICABLE" if not definitions and not gaps else "SUCCEEDED",
        }

    def classify_handler(unit: UnitContext) -> Mapping[str, Any]:
        source = unit.output("ci_discovery.discover_definitions")
        by_provider = {provider: [item["path"] for item in source["definitions"] if item["provider"] == provider]
                       for provider in PROVIDERS}
        zero_ci = not source["definitions"] and not source["gaps"]
        eligible_by_spec: dict[str, int] = {}
        for candidate in SPECS:
            prov_paths = by_provider[candidate.provider]
            if not prov_paths:
                eligible_by_spec[candidate.key] = 0
            elif candidate.input_support is not None:
                eligible_by_spec[candidate.key] = len(
                    partition_paths(candidate.input_support, prov_paths).supported
                )
            else:
                eligible_by_spec[candidate.key] = len(prov_paths)
        zero_eligible_external = all(
            eligible_by_spec[candidate.key] == 0
            for candidate in SPECS
            if candidate.mode == "external"
        )
        document = {"schema": "appsec-review/ci-provider-classification/1",
                    "definitions": source["definitions"], "by_provider": by_provider, "gaps": _reasons(source["gaps"])}
        return {
            "artifact": _write(unit, "provider-classification.json", document),
            **document,
            "gap_records": list(source["gaps"]),
            "gaps": [],
            "zero_ci_definitions": zero_ci,
            "eligible_by_spec": eligible_by_spec,
            "zero_eligible_external_definitions": zero_eligible_external,
            "terminal_status": "NOT_APPLICABLE" if zero_ci else "SUCCEEDED",
        }

    units: list[Unit] = [
        Unit("ci_discovery.discover_definitions", discover_handler),
        Unit("ci_discovery.classify_providers", classify_handler, ("ci_discovery.discover_definitions",)),
    ]
    normalize_ids: list[str] = []
    index_ids: list[str] = []
    for spec in SPECS:
        scan_id = f"ci_analysis.{spec.key}_scan"
        normalize_id = f"ci_normalization.{spec.key}_normalize"
        index_id = f"ci_observation_publication.{spec.key}_index"
        units.append(Unit(scan_id, lambda unit, selected=spec: _scan(unit, selected, factory, fail_tool),
                          ("ci_discovery.classify_providers",)))
        units.append(Unit(normalize_id, lambda unit, source=scan_id: _normalize(unit, source), (scan_id,)))
        normalize_ids.append(normalize_id)
        index_ids.append(index_id)
    units.append(Unit("ci_enrichment.build_hierarchy", _hierarchy,
                      ("ci_discovery.classify_providers", *tuple(normalize_ids))))
    for spec, normalize_id, index_id in zip(SPECS, normalize_ids, index_ids, strict=True):
        units.append(Unit(index_id, lambda unit, selected=spec, source=normalize_id: _index(unit, selected, source),
                          (normalize_id, "ci_enrichment.build_hierarchy")))
    units.append(Unit("ci_correlation.correlate_findings", lambda unit: _correlate(unit, tuple(index_ids)),
                      tuple(index_ids)))
    units.append(Unit("ci_coverage.join_coverage", lambda unit: _coverage(unit, tuple(index_ids)),
                      ("ci_correlation.correlate_findings", "ci_enrichment.build_hierarchy", *tuple(index_ids))))

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        with _run_validation_scope(unit.job.run_root):
            ci_identities = [
                IndexIdentity(
                    **{
                        **unit.output(unit_id)["index_identity"],
                        "gaps": tuple(unit.output(unit_id)["index_identity"].get("gaps", ())),
                    }
                )
                for unit_id in index_ids
                if unit.output(unit_id).get("index_identity") is not None
            ]
            zero_ci = not ci_identities
            if zero_ci:
                na_shard_id = "ci_not_applicable"
                na_fingerprint = index_fingerprint(
                    name="observations",
                    target_snapshot=unit.job.source_fingerprint,
                    producer_artifacts=[unit.output("ci_discovery.classify_providers")["artifact"]],
                    tool_identity={"job": JOB_ID, "coverage_only": True},
                    parser_identity="ci-provider-parser/1",
                    normalizer_identity="ci-normalizer/1",
                    mapping_identity="ci-static-source-span/1",
                )
                na_path = unit.job.open_sqlite_output(CI_OBSERVATIONS, f"{na_shard_id}-{na_fingerprint}.sqlite")
                na_builder = IndexBuilder(
                    na_path,
                    name="observations",
                    fingerprint=na_fingerprint,
                    target_snapshot=unit.job.source_fingerprint,
                    shard_id=na_shard_id,
                )
                na_builder.add_coverage("ci:not_applicable", "unavailable", None)
                na_sha, _ = na_builder.build_or_reuse()
                remember_digest(unit.job.run_root, na_path, na_sha)
                ci_identities.append(
                    IndexIdentity(
                        "observations",
                        "appsec-review/retrieval-index/2",
                        na_sha,
                        na_fingerprint,
                        _rel(unit.job.run_root, na_path),
                        {"job": JOB_ID, "coverage_only": True},
                        (),
                        na_shard_id,
                    )
                )
            manifest_path, manifest_sha = resolve_context_manifest(unit.job)
            upstream, _ = _load_ci_verified_manifest(
                unit.job.run_root, manifest_path, manifest_sha, zero_ci=zero_ci
            )
            identities = [
                IndexIdentity(**{**item, "gaps": tuple(item.get("gaps", ()))})
                for item in upstream["indexes"]
                if item.get("producer", {}).get("job") != "job_ci_configuration_analysis"
            ]
            identities.extend(ci_identities)
            correlation = unit.output("ci_correlation.correlate_findings")
            corr_ident = IndexIdentity(
                **{
                    **correlation["index_identity"],
                    "gaps": tuple(correlation["index_identity"].get("gaps", ())),
                }
            )
            identities.append(corr_ident)
            for owned_ident in (*ci_identities, corr_ident):
                remember_digest(
                    unit.job.run_root,
                    Path(unit.job.run_root) / owned_ident.relative_path,
                    owned_ident.sha256,
                )
            combined = unit.job.output_file(CI_DOCUMENTS, "index-manifest.json")
            write_manifest(
                combined,
                run_id=unit.job.run_id,
                target_snapshot=unit.job.source_fingerprint,
                target_root=unit.job.target_root or Path(),
                indexes=identities,
                upstream_manifests=(
                    {"path": _rel(unit.job.run_root, manifest_path), "sha256": manifest_sha},
                ),
            )
            combined_sha = observed_digest(unit.job.run_root, combined)
            _load_ci_verified_manifest(
                unit.job.run_root, combined, combined_sha, zero_ci=zero_ci
            )
        coverage = unit.output("ci_coverage.join_coverage")
        document = {"schema": "appsec-review/ci-configuration-analysis-handoff/1",
                    "target_fingerprint": unit.job.source_fingerprint,
                    "coverage": coverage["artifact"], "canonical_findings": correlation["artifact"],
                    "index_manifest": {
                        "path": _rel(unit.job.run_root, combined),
                        "sha256": combined_sha,
                        "size_bytes": combined.stat().st_size,
                    },
                    "finding_count": correlation["finding_count"], "gaps": _reasons(coverage["gap_records"]),
                    "gap_count": len(coverage["gap_records"]),
                    "coverage_status": coverage["coverage_status"],
                    "security_findings": [f for f in correlation["findings"] if f.get("lead_candidate")]}
        artifact = _write(unit, "handoff.json", document)
        unit.job.events.write("CI_ANALYSIS_PUBLISHED", unit_id=unit.unit_id, finding_count=correlation["finding_count"],
                              coverage_status=coverage["coverage_status"], gap_count=len(coverage["gap_records"]),
                              definitions_by_provider=coverage["definitions_by_provider"], artifact=artifact)
        # Publication itself succeeded; the job's coverage disposition comes from the gap records the
        # scanning units declared, which the handoff joins without this unit re-declaring them.
        return {**document, "artifact": artifact, "gaps": [], "terminal_status": "SUCCEEDED"}

    units.append(Unit("ci_coverage.publish_handoff", publish,
                      ("ci_coverage.join_coverage", "ci_correlation.correlate_findings", *tuple(index_ids))))
    implementation = None
    unit_executor = UnitExecutor(tuple(units))
    fast_unit_executor = UnitExecutor(tuple(units), workers=1)

    def execute(context: Any) -> Mapping[str, Any]:
        with _run_validation_scope(context.run_root):
            try:
                catalog = _load_accepted_catalog_cached(context.run_root)
                max_files, _, _ = analysis_bounds(context.config.settings)
                defs, reasons = discover_ci_definitions(catalog["files"], max_files=max_files)
                is_zero_ci = not defs and not reasons
            except Exception:  # noqa: BLE001
                is_zero_ci = False
            if is_zero_ci:
                return fast_unit_executor.execute(context)
            return unit_executor.execute(context)

    return Job(JOB_ID, "ci_configuration_analysis", execute,
               produces=PRODUCES, consumes=CONSUMES,
               dispatch=DispatchClass.REVIEW_GRAPH, target_access=TargetAccess.CHECKOUT,
               always_execute=False, propagate_handoff=True,
               input_validators=(validate,), schema_identity="appsec-review/ci-configuration-analysis-job/1",
               implementation_identity=implementation,
               validation_identity=None,
               runtime_identity=None, units=tuple(units),
               strict_gaps=True)
