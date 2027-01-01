from __future__ import annotations

import copy
from dataclasses import dataclass
from enum import Enum
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import tomllib
from types import MappingProxyType
from typing import Any, Mapping
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from urllib.parse import unquote, urlparse

from .accepted_empty_tables import ABOUT_DATABASES
from .binary_decompilation import BinaryDecompilationSettings, parse_binary_decompilation
from .target_acquisition import TargetAcquisitionSettings, parse_target_acquisition
from .banned_functions import BannedFunctions, parse_banned_functions
from .efficacy_report import EfficacyReportSettings, parse_efficacy_report
from .telemetry_report import TelemetryReportSettings, parse_telemetry_report
from .inference_settings import INFERENCE_KEYS, InferenceSettings, parse_inference_settings
from .linked_binary_index import SETTING_NAMES as LINKED_BINARY_SETTINGS, problem as linked_binary_problem
from .timeouts import TimeoutSettings, apply_shared_timeouts, names_timeout_class, parse_timeouts
from .vetting import VettingSettings, parse_vetting
from .turn_limits import TurnLimitSettings, parse_turn_limits
from .capacity import CapacitySettings, parse_capacity
from .host_disk import HostDiskSettings, parse_host_disk
from .limits import parse_count_limit, parse_count_or_auto
from .owasp import batch_names, control_names, macro_facts_path
from .exclusions import (
    INVENTORY_FILE_BYTES_DEFAULT, PathExclusions, asset_class_rules, global_exclusions,
    inventory_max_file_bytes, job_exclusions,
)
from .build_outputs import BUILD_OUTPUT_JOBS, BuildOutputPolicy, parse_build_outputs, reject_misplaced
from .build_workspaces import BuildWorkspacePolicy, parse_build_workspaces
from .declared_entry_points import (
    DECLARED_ENTRY_POINT_GRAPH_JOB, DECLARED_ENTRY_POINT_JOB, DeclaredEntryPoints, parse_declared_entry_points,
)
from .risk_exceptions import RiskExceptions, parse_risk_exceptions
from .assurance import ResourceBudget, ReviewPolicy, parse_review_policy
from .compiler_target import CompilerTarget, compiler_target as parse_compiler_target
from .signing import SigningConfig, parse_signing
from .host_pins import HostPins, HOST_PINS_LAYER, apply_host_pins, load_host_pins
from .development import (
    DEVELOPMENT_PROFILES, JobDevelopment, parse_job_development, reject_development, split_profile_development,
)
from . import cppcheck
from .collection import publication_prefix


class ConfigError(ValueError):
    """Fail-closed runtime configuration validation error."""


class ProcessingMode(str, Enum):
    """Policy for build capture and compiler-artifact collection."""

    REQUIRED = "required"
    AUTO = "auto"
    DISABLED = "disabled"


def _processing_mode(value: object, field: str) -> ProcessingMode:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be one of: required, auto, disabled")
    try:
        return ProcessingMode(value)
    except ValueError as exc:
        raise ValueError(f"{field} must be one of: required, auto, disabled") from exc


@dataclass(frozen=True, slots=True)
class RuntimeConfig:
    repository_root: Path
    runs_dir: Path
    data_dir: Path
    metadata_dir: Path
    operation_progress_interval_seconds: float = 60.0
    operation_sample_interval_seconds: float = 1.0


def _interval_seconds(value: Any, field: str, default: float) -> float:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field} must be a number of seconds")
    if not math.isfinite(value) or value < 0:
        raise ValueError(f"{field} must be finite and non-negative")
    return float(value)


@dataclass(frozen=True, slots=True)
class TargetDocumentSettings:
    max_files: int
    max_file_bytes: int
    max_records: int
    max_chunk_lines: int = 80
    max_chunk_bytes: int = 4096
    max_parse_depth: int = 64
    max_parse_nodes: int = 200_000

    def __post_init__(self) -> None:
        if not 1 <= self.max_files <= 1_000_000:
            raise ValueError("target document max_files is invalid")
        if not 1 <= self.max_file_bytes <= 64 * 1024 * 1024:
            raise ValueError("target document max_file_bytes is invalid")
        if not 1 <= self.max_records <= 5_000_000:
            raise ValueError("target document max_records is invalid")
        for name, upper in (("max_chunk_lines", 1000), ("max_chunk_bytes", 65536),
                            ("max_parse_depth", 128), ("max_parse_nodes", 5_000_000)):
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= upper:
                raise ValueError(f"target document {name} is invalid")


@dataclass(frozen=True, slots=True)
class DocumentIssueSettings:
    max_source_files: int
    max_source_file_bytes: int
    max_comments_per_file: int = 4000
    max_comment_bytes: int = 32_768
    max_prose_records: int = 40_000
    max_prose_bytes: int = 32_768
    max_issue_records: int = 40_000

    def __post_init__(self) -> None:
        if not 1 <= self.max_source_files <= 1_000_000:
            raise ValueError("document issue max_source_files is invalid")
        if not 1 <= self.max_source_file_bytes <= 64 * 1024 * 1024:
            raise ValueError("document issue max_source_file_bytes is invalid")
        for name, upper in (
            ("max_comments_per_file", 100_000),
            ("max_comment_bytes", 1_048_576),
            ("max_prose_records", 2_000_000),
            ("max_prose_bytes", 1_048_576),
            ("max_issue_records", 2_000_000),
        ):
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= upper:
                raise ValueError(f"document issue {name} is invalid")


@dataclass(frozen=True, slots=True)
class BuildCaptureConfig:
    """Resolved limits for kernel-observed build execution evidence."""

    backend: str
    event_count_limit: int
    argv_count_limit: int
    argument_bytes_limit: int
    capture_envp: bool
    envp_count_limit: int
    envp_bytes_limit: int
    envp_redact_names: tuple[str, ...]
    path_bytes_limit: int
    tool_call_count_limit: int
    secret_finding_count_limit: int
    mode: ProcessingMode = ProcessingMode.REQUIRED
    file_inventory_count_limit: int = 1_000_000
    response_file_count_limit: int = 10_000
    response_file_bytes_limit: int = 1024 * 1024
    # Debug retention of the collector's raw per-process trace files (secret-scanned, hashed,
    # and bounded per command). Off unless central configuration enables it.
    retain_raw_traces: bool = False
    raw_trace_bytes_limit: int = 64 * 1024 * 1024

    def __post_init__(self) -> None:
        if self.backend not in {"ptrace", "ebpf"}:
            raise ValueError("build capture backend must be ptrace or ebpf")
        if not isinstance(self.mode, ProcessingMode):
            raise ValueError("build capture mode is invalid")
        if not 1 <= self.event_count_limit <= 50_000_000:
            raise ValueError("build capture event_count_limit is invalid")
        if not 1 <= self.argv_count_limit <= 16_384:
            raise ValueError("build capture argv_count_limit is invalid")
        if not 1 <= self.argument_bytes_limit <= 4 * 1024 * 1024:
            raise ValueError("build capture argument_bytes_limit is invalid")
        if not isinstance(self.capture_envp, bool):
            raise ValueError("build capture capture_envp must be a Boolean")
        if not 1 <= self.envp_count_limit <= 16_384:
            raise ValueError("build capture envp_count_limit is invalid")
        if not 1 <= self.envp_bytes_limit <= 4 * 1024 * 1024:
            raise ValueError("build capture envp_bytes_limit is invalid")
        if (len(self.envp_redact_names) > 256 or
                len(set(self.envp_redact_names)) != len(self.envp_redact_names) or
                any(not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,255}", name)
                    for name in self.envp_redact_names)):
            raise ValueError("build capture envp_redact_names is invalid")
        if not 1 <= self.path_bytes_limit <= 64 * 1024:
            raise ValueError("build capture path_bytes_limit is invalid")
        if not 1 <= self.tool_call_count_limit <= 10_000_000:
            raise ValueError("build capture tool_call_count_limit is invalid")
        if not 1 <= self.secret_finding_count_limit <= 1_000_000:
            raise ValueError("build capture secret_finding_count_limit is invalid")
        if not 1 <= self.file_inventory_count_limit <= 50_000_000:
            raise ValueError("build capture file_inventory_count_limit is invalid")
        if not 1 <= self.response_file_count_limit <= 1_000_000:
            raise ValueError("build capture response_file_count_limit is invalid")
        if not 1 <= self.response_file_bytes_limit <= 64 * 1024 * 1024:
            raise ValueError("build capture response_file_bytes_limit is invalid")
        if not isinstance(self.retain_raw_traces, bool):
            raise ValueError("build capture retain_raw_traces must be a Boolean")
        if (type(self.raw_trace_bytes_limit) is not int or
                not 1 <= self.raw_trace_bytes_limit <= 4 * 1024 * 1024 * 1024):
            raise ValueError("build capture raw_trace_bytes_limit is invalid")


def _build_capture(value: object, *, base: BuildCaptureConfig | None = None,
                   field: str = "build_capture") -> BuildCaptureConfig:
    if not isinstance(value, dict):
        raise ValueError(f"{field} must be a table")
    allowed = {"mode", "backend", "event_count_limit", "argv_count_limit",
               "argument_bytes_limit", "capture_envp", "envp_count_limit",
               "envp_bytes_limit", "envp_redact_names", "path_bytes_limit",
               "tool_call_count_limit",
               "secret_finding_count_limit", "file_inventory_count_limit",
               "response_file_count_limit", "response_file_bytes_limit",
               "retain_raw_traces", "raw_trace_bytes_limit"}
    unknown = set(value) - allowed
    if unknown:
        raise ValueError(f"{field} has unknown settings: {', '.join(sorted(unknown))}")
    if base is None and set(value) - {"mode"} != allowed - {"mode"}:
        raise ValueError(f"{field} must define every capture setting")
    redact_names = (value["envp_redact_names"] if "envp_redact_names" in value else
                    list(base.envp_redact_names) if base else [])
    if not isinstance(redact_names, list):
        raise ValueError(f"{field}.envp_redact_names must be an array")
    capture_envp = value.get("capture_envp", base.capture_envp if base else None)
    if not isinstance(capture_envp, bool):
        raise ValueError(f"{field}.capture_envp must be a Boolean")
    retain_raw_traces = value.get("retain_raw_traces", base.retain_raw_traces if base else None)
    if not isinstance(retain_raw_traces, bool):
        raise ValueError(f"{field}.retain_raw_traces must be a Boolean")
    raw_trace_bytes_limit = value.get(
        "raw_trace_bytes_limit", base.raw_trace_bytes_limit if base else None)
    if type(raw_trace_bytes_limit) is not int:
        raise ValueError(f"{field}.raw_trace_bytes_limit must be an integer")
    return BuildCaptureConfig(
        backend=str(value.get("backend", base.backend if base else "")),
        event_count_limit=int(value.get(
            "event_count_limit", base.event_count_limit if base else 0)),
        argv_count_limit=int(value.get(
            "argv_count_limit", base.argv_count_limit if base else 0)),
        argument_bytes_limit=int(value.get(
            "argument_bytes_limit", base.argument_bytes_limit if base else 0)),
        capture_envp=capture_envp,
        envp_count_limit=int(value.get(
            "envp_count_limit", base.envp_count_limit if base else 0)),
        envp_bytes_limit=int(value.get(
            "envp_bytes_limit", base.envp_bytes_limit if base else 0)),
        envp_redact_names=tuple(str(item) for item in redact_names),
        path_bytes_limit=int(value.get(
            "path_bytes_limit", base.path_bytes_limit if base else 0)),
        tool_call_count_limit=int(value.get(
            "tool_call_count_limit", base.tool_call_count_limit if base else 0)),
        secret_finding_count_limit=int(value.get(
            "secret_finding_count_limit", base.secret_finding_count_limit if base else 0)),
        mode=_processing_mode(value.get(
            "mode", base.mode.value if base else ProcessingMode.REQUIRED.value), f"{field}.mode"),
        retain_raw_traces=retain_raw_traces,
        raw_trace_bytes_limit=raw_trace_bytes_limit,
        **{name: int(value[name]) if name in value else getattr(base, name)
           for name in ("file_inventory_count_limit", "response_file_count_limit",
                        "response_file_bytes_limit")
           if name in value or base is not None},
    )


@dataclass(frozen=True, slots=True)
class ToolCapabilityConfig:
    """Global tool selection policy shared by every producer."""

    disable_grype: bool = False
    enable_swift: bool = False
    # cve-bin-tool version-string matching of produced binaries (job_artifact_security_analysis);
    # disabled coverage is a named CONFIGURED_DISABLED gap, never a clean result.
    enable_cve_bin_tool: bool = False
    # Model-free NVD CPE range lookup of corroborated native releases in the cve-bin-tool snapshot
    # (job_dependency_intelligence, publication.native_advisory_lookup); disabled is a named gap.
    enable_native_advisory_lookup: bool = False


@dataclass(frozen=True, slots=True)
class DagsterConfig:
    executor: str = "multiprocess"
    max_concurrent: int = 8
    pool_limits: Mapping[str, int] = MappingProxyType({})

    def __post_init__(self) -> None:
        if self.executor != "multiprocess":
            raise ValueError("Dagster executor must be multiprocess")
        if not 1 <= self.max_concurrent <= 64:
            raise ValueError("Dagster max_concurrent must be between 1 and 64")
        if any(not 1 <= value <= 64 for value in self.pool_limits.values()):
            raise ValueError("Dagster pool limits must be between 1 and 64")


@dataclass(frozen=True, slots=True)
class ScheduleConfig:
    enabled: bool
    cron: str
    timezone: str

    def __post_init__(self) -> None:
        if len(self.cron.split()) != 5:
            raise ValueError("schedule cron must have five fields")
        if self.timezone == "UTC":
            return
        try:
            ZoneInfo(self.timezone)
        except ZoneInfoNotFoundError as exc:
            raise ValueError(f"unknown schedule timezone: {self.timezone}") from exc


@dataclass(frozen=True, slots=True)
class TaskConfig:
    task_id: str
    workers: int
    settings: Mapping[str, Any]

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[a-z][a-z0-9_]*", self.task_id):
            raise ValueError(f"invalid task id: {self.task_id}")
        if self.workers < 1:
            raise ValueError("task workers must be positive")


@dataclass(frozen=True, slots=True)
class StepConfig:
    step_id: str
    workers: int
    settings: Mapping[str, Any]
    tasks: Mapping[str, TaskConfig]

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[a-z][a-z0-9_]*", self.step_id):
            raise ValueError(f"invalid step id: {self.step_id}")
        if self.workers < 1:
            raise ValueError("step workers must be positive")

    def task(self, task_id: str) -> TaskConfig:
        try:
            return self.tasks[task_id]
        except KeyError as exc:
            raise KeyError(f"task is not configured: {self.step_id}.{task_id}") from exc


@dataclass(frozen=True, slots=True)
class RustBuildSettings:
    toolchain: str
    target: str | None
    profile: str
    features: tuple[str, ...]
    locked: bool
    offline: bool
    capture_linker: bool
    diagnostic_tail_bytes: int

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", self.toolchain):
            raise ValueError("Rust toolchain selection is invalid")
        if self.target is not None and not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", self.target):
            raise ValueError("Rust target selection is invalid")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", self.profile):
            raise ValueError("Rust profile selection is invalid")
        if len(self.features) > 64 or len(self.features) != len(set(self.features)) or any(
            not re.fullmatch(r"[A-Za-z0-9_.+/-]{1,128}", value) for value in self.features
        ):
            raise ValueError("Rust feature selection is invalid")
        if not 0 <= self.diagnostic_tail_bytes <= 1024 * 1024:
            raise ValueError("Rust diagnostic tail bound is invalid")


@dataclass(frozen=True, slots=True)
class PhpBuildSettings:
    composer_plugins: str
    composer_scripts: str
    require_lockfile: bool
    diagnostic_tail_bytes: int

    def __post_init__(self) -> None:
        if self.composer_plugins not in {"disabled", "sandboxed"}:
            raise ValueError("Composer plugin policy is invalid")
        if self.composer_scripts not in {"disabled", "sandboxed"}:
            raise ValueError("Composer script policy is invalid")
        if not 0 <= self.diagnostic_tail_bytes <= 1024 * 1024:
            raise ValueError("PHP diagnostic tail bound is invalid")


@dataclass(frozen=True, slots=True)
class JvmBuildSettings:
    trace_bytes: int
    provenance_count_limit: int
    diagnostic_tail_bytes: int
    system_paths: Mapping[str, str]
    tool_paths: Mapping[str, str]

    def __post_init__(self) -> None:
        if min(self.trace_bytes, self.provenance_count_limit, self.diagnostic_tail_bytes) < 1:
            raise ValueError("JVM capture limits must be positive")
        if (set(self.system_paths) != {"java", "android"} or
                any(not value or "\0" in value or
                    any(not part.startswith("/") for part in value.split(":"))
                    for value in self.system_paths.values())):
            raise ValueError("JVM profile system paths are invalid")
        expected = {"javac", "kotlinc", "kapt", "ksp", "java", "jar", "javadoc", "protoc"}
        if set(self.tool_paths) != expected or any(not value.startswith("/") for value in self.tool_paths.values()):
            raise ValueError("JVM tool path selection is invalid")


@dataclass(frozen=True, slots=True)
class GoBuildSettings:
    offline: bool
    package_catalog: bool
    inspect_build_id: bool
    diagnostic_tail_bytes: int

    def __post_init__(self) -> None:
        if not 0 <= self.diagnostic_tail_bytes <= 1024 * 1024:
            raise ValueError("Go diagnostic tail bound is invalid")


@dataclass(frozen=True, slots=True)
class PythonBuildSettings:
    frontend: str
    require_locked_dependencies: bool
    offline: bool
    capture_native_tools: bool
    diagnostic_tail_bytes: int

    def __post_init__(self) -> None:
        if self.frontend not in {"build", "pip", "setuptools"}:
            raise ValueError("Python package frontend selection is invalid")
        if not 0 <= self.diagnostic_tail_bytes <= 1024 * 1024:
            raise ValueError("Python diagnostic tail bound is invalid")


@dataclass(frozen=True, slots=True)
class NodeBuildSettings:
    package_managers: tuple[str, ...]
    require_lockfile: bool
    network: str
    lifecycle_scripts: str
    capture_source_maps: bool
    diagnostic_tail_bytes: int

    def __post_init__(self) -> None:
        if self.package_managers != ("npm", "pnpm", "yarn"):
            raise ValueError("Node package-manager selection is invalid")
        if self.require_lockfile or self.network != "allowed" or self.lifecycle_scripts != "sandboxed":
            raise ValueError("Node build isolation policy is invalid")
        if not self.capture_source_maps or not 0 <= self.diagnostic_tail_bytes <= 1024 * 1024:
            raise ValueError("Node capture settings are invalid")


@dataclass(frozen=True, slots=True)
class DotnetBuildSettings:
    require_locked_restore: bool
    capture_msbuild_diagnostics: bool
    generated_sources: bool
    allow_publish: bool
    allow_pack: bool
    allow_aot: bool

    def __post_init__(self) -> None:
        if self.require_locked_restore or not self.capture_msbuild_diagnostics or not self.generated_sources:
            raise ValueError(".NET restore and capture policy is invalid")


@dataclass(frozen=True, slots=True)
class LanguageBuildSettings:
    command_timeout_seconds: int
    output_bytes: int
    artifact_count_limit: int
    dotnet: DotnetBuildSettings
    go: GoBuildSettings
    node: NodeBuildSettings
    python: PythonBuildSettings
    rust: RustBuildSettings
    php: PhpBuildSettings
    jvm: JvmBuildSettings
    wasm: WasmBuildSettings
    compiler_artifact_collection_mode: ProcessingMode
    compiler_artifact_collection_overrides: Mapping[str, ProcessingMode]

    def __post_init__(self) -> None:
        if min(self.command_timeout_seconds, self.output_bytes) < 1 or self.artifact_count_limit < 0:
            raise ValueError("language-build limits must be positive")

    def compiler_artifact_mode(self, language: str) -> ProcessingMode:
        return self.compiler_artifact_collection_overrides.get(
            language, self.compiler_artifact_collection_mode)


@dataclass(frozen=True, slots=True)
class CppCompiledAnalysisSettings:
    lane: str

    def __post_init__(self) -> None:
        if self.lane != "cpp":
            raise ValueError("C++ compiled-analysis lane must be cpp")


@dataclass(frozen=True, slots=True)
class WasmProducerSettings:
    families: tuple[str, ...]
    tools: tuple[str, ...]
    indicators: tuple[str, ...]

    def __post_init__(self) -> None:
        if not self.families or any(value not in {"native", "rust", "node", "wasm"}
                                    for value in self.families):
            raise ValueError("WebAssembly producer families are invalid")
        if not self.tools or any(not re.fullmatch(r"[A-Za-z0-9_.+\-]+", value) for value in self.tools):
            raise ValueError("WebAssembly producer tools are invalid")
        if any(not value or len(value) > 256 for value in self.indicators):
            raise ValueError("WebAssembly producer indicators are invalid")


@dataclass(frozen=True, slots=True)
class WasmBuildSettings:
    command_timeout_seconds: int
    stream_limit_bytes: int
    artifact_count_limit: int
    workspace_file_limit: int
    producers: Mapping[str, WasmProducerSettings]

    def __post_init__(self) -> None:
        if (min(self.command_timeout_seconds, self.stream_limit_bytes) < 1
                or self.artifact_count_limit < 0 or self.workspace_file_limit < 0):
            raise ValueError("WebAssembly build limits must be positive")
        if not self.producers:
            raise ValueError("WebAssembly producers are required")


@dataclass(frozen=True, slots=True)
class BuildEnvironmentSettings:
    max_scripts: int = 100_000
    max_script_bytes: int = 16_777_216
    max_assignments: int = 1_000_000
    max_depth: int = 64
    deadline_seconds: int = 600


@dataclass(frozen=True, slots=True)
class PlanningFeedbackSettings:
    max_scopes: int = 20_000
    units_per_scope: int = 2048
    max_calls: int = 32
    max_evidence_rounds: int = 10
    min_documents: int = 1
    max_documents: int = 512
    max_document_bytes: int = 16_777_216
    max_evidence_bytes: int = 67_108_864
    max_request_bytes: int = 8_388_608
    max_response_bytes: int = 4_194_304
    deadline_seconds: int = 1800


_PLANNING_FEEDBACK_LIMITS: dict[str, tuple[int, int]] = {
    "max_scopes": (1, 100_000),
    "units_per_scope": (1, 10_000),
    "max_calls": (1, 64),
    "max_evidence_rounds": (1, 32),
    "min_documents": (1, 4096),
    "max_documents": (1, 4096),
    "max_document_bytes": (1, 67_108_864),
    "max_evidence_bytes": (1, 268_435_456),
    "max_request_bytes": (1, 33_554_432),
    "max_response_bytes": (1, 16_777_216),
    "deadline_seconds": (1, 7200),
}


@dataclass(frozen=True, slots=True)
class ProposalBoundsSettings:
    max_proposals: int = 4096
    max_scope_files: int = 500_000
    max_dependencies: int = 4096
    max_reason_bytes: int = 65_536
    max_artifact_bytes: int = 268_435_456


_PROPOSAL_BOUNDS_LIMITS: dict[str, tuple[int, int]] = {
    "max_proposals": (1, 50_000),
    "max_scope_files": (1, 2_000_000),
    "max_dependencies": (1, 16_384),
    "max_reason_bytes": (64, 262_144),
    "max_artifact_bytes": (1024, 1_073_741_824),
}


def parse_proposal_bounds(value: Any) -> ProposalBoundsSettings:
    if value is None:
        return ProposalBoundsSettings()
    if not isinstance(value, Mapping):
        raise ValueError("ProposalBoundsSettings must be a mapping")
    unknown = sorted(set(value) - set(_PROPOSAL_BOUNDS_LIMITS))
    if unknown:
        raise ValueError(f"ProposalBoundsSettings has unsupported settings: {', '.join(unknown)}")
    defaults = ProposalBoundsSettings()
    parsed: dict[str, int] = {}
    for key, (low, high) in _PROPOSAL_BOUNDS_LIMITS.items():
        actual = value.get(key, getattr(defaults, key))
        if type(actual) is not int or not low <= actual <= high:
            raise ValueError(f"ProposalBoundsSettings.{key} must be between {low} and {high}")
        parsed[key] = actual
    return ProposalBoundsSettings(**parsed)


def parse_bounded_settings(value, kind):
    from dataclasses import fields
    if kind is BuildEnvironmentSettings and isinstance(value, Mapping) and "enabled" in value:
        if type(value["enabled"]) is not bool:
            raise ValueError("environment enabled must be boolean")
        value = {key: item for key, item in value.items() if key != "enabled"}
    if not isinstance(value, Mapping) or set(value) - {item.name for item in fields(kind)}:
        raise ValueError(f"{kind.__name__} must contain only supported bounded settings")
    defaults = kind()
    values = {}
    for item in fields(kind):
        default_value = getattr(defaults, item.name)
        if kind is PlanningFeedbackSettings:
            low, bound = _PLANNING_FEEDBACK_LIMITS[item.name]
        else:
            low, bound = 1, default_value
        actual = value.get(item.name, default_value)
        if type(actual) is not int or not low <= actual <= bound:
            raise ValueError(f"{kind.__name__}.{item.name} must be between {low} and {bound}")
        values[item.name] = actual
    if kind is PlanningFeedbackSettings and values["min_documents"] > values["max_documents"]:
        raise ValueError("PlanningFeedbackSettings.min_documents cannot exceed max_documents")
    return kind(**values)


THREAT_MODEL_BOUNDS = (
    "max_processes", "max_entry_points", "max_flows", "max_threats", "max_query_rows",
    "max_evidence_refs_per_element", "max_render_nodes", "max_data_stores", "max_external_entities",
    "max_boundaries", "max_assets", "max_roles", "max_assumptions", "max_pieces", "min_piece_elements",
    "max_threats_per_piece", "max_evidence_refs_per_threat", "max_mitigation_refs_per_threat",
    "max_link_depth", "max_callee_queries", "max_owasp_records", "max_declaration_records",
    "max_svg_nodes", "max_svg_edges", "svg_canvas_max_width", "svg_canvas_max_height",
    "max_tm7_threats", "max_core_bundle_kb",
)
THREAT_MODEL_SWITCHES = (
    "emit_element_stride_threats", "emit_piece_models", "emit_tm7", "emit_otm", "emit_svg",
    "emit_sarif", "require_deployment_inventory",
)
# Admission-ledger reservation of the index-reading lanes: (minimum, maximum) per key.
THREAT_MODEL_RESERVATION = {"cpu": (1, 256), "memory_mb": (1, 1024 * 1024), "io_slots": (0, 256),
                            "admission_timeout_seconds": (1, 7 * 24 * 3600)}


@dataclass(frozen=True, slots=True)
class ThreatModelReservation:
    cpu: int
    memory_mb: int
    io_slots: int
    admission_timeout_seconds: int


FROZEN_THREAT_MODEL_DEFAULTS: Mapping[str, int | bool] = MappingProxyType({
    "max_data_stores": 200,
    "max_external_entities": 200,
    "max_boundaries": 200,
    "max_assets": 500,
    "max_roles": 100,
    "max_assumptions": 300,
    "max_pieces": 32,
    "min_piece_elements": 1,
    "max_threats_per_piece": 500,
    "max_evidence_refs_per_threat": 6,
    "max_mitigation_refs_per_threat": 6,
    "max_link_depth": 16,
    "max_callee_queries": 256,
    "max_owasp_records": 4000,
    "max_declaration_records": 4000,
    "max_svg_nodes": 120,
    "max_svg_edges": 300,
    "svg_canvas_max_width": 3200,
    "svg_canvas_max_height": 2400,
    "max_tm7_threats": 4000,
    "max_core_bundle_kb": 6144,
    "emit_element_stride_threats": True,
    "emit_piece_models": True,
    "emit_tm7": True,
    "emit_otm": True,
    "emit_svg": True,
    "emit_sarif": True,
    "require_deployment_inventory": False,
})


@dataclass(frozen=True, slots=True)
class ThreatModelSettings:
    """``[jobs.job_threat_model_generation.settings]``: a closed key set, every bound range-checked."""
    enabled: bool
    max_processes: int
    max_entry_points: int
    max_flows: int
    max_threats: int
    max_query_rows: int
    max_evidence_refs_per_element: int
    max_render_nodes: int
    reservation: ThreatModelReservation
    max_data_stores: int = 400
    max_external_entities: int = 400
    max_boundaries: int = 400
    max_assets: int = 5000
    max_roles: int = 200
    max_assumptions: int = 600
    max_pieces: int = 64
    min_piece_elements: int = 1
    max_threats_per_piece: int = 2000
    max_evidence_refs_per_threat: int = 12
    max_mitigation_refs_per_threat: int = 12
    max_link_depth: int = 32
    max_callee_queries: int = 1024
    max_owasp_records: int = 16000
    max_declaration_records: int = 20000
    max_svg_nodes: int = 240
    max_svg_edges: int = 600
    svg_canvas_max_width: int = 6400
    svg_canvas_max_height: int = 4800
    max_tm7_threats: int = 16000
    max_core_bundle_kb: int = 32768
    emit_element_stride_threats: bool = True
    emit_piece_models: bool = True
    emit_tm7: bool = True
    emit_otm: bool = True
    emit_svg: bool = True
    emit_sarif: bool = True
    require_deployment_inventory: bool = False

    @property
    def limits(self):
        from appsec_review.threat_model.contract import Limits
        return Limits(**{name: getattr(self, name) for name in THREAT_MODEL_BOUNDS})

    @property
    def settings_sha256(self) -> str:
        from appsec_review.threat_model.contract import canonical
        payload = {
            **{name: getattr(self, name) for name in THREAT_MODEL_BOUNDS},
            **{name: getattr(self, name) for name in THREAT_MODEL_SWITCHES},
        }
        return hashlib.sha256(canonical(payload)).hexdigest()


def parse_threat_model_settings(value, *, frozen: bool = False) -> ThreatModelSettings:
    """Parse the threat-model job settings; an unknown, missing, mistyped or out-of-range key is refused."""
    label = "jobs.job_threat_model_generation.settings"
    expected = {"enabled", "reservation", *THREAT_MODEL_BOUNDS, *THREAT_MODEL_SWITCHES}
    if frozen and isinstance(value, Mapping):
        value = {**FROZEN_THREAT_MODEL_DEFAULTS, **value}
    if not isinstance(value, Mapping) or set(value) != expected:
        found = set(value) if isinstance(value, Mapping) else set()
        raise ValueError(f"{label} must define exactly {sorted(expected)}: "
                         f"unknown={sorted(map(str, found - expected))}, missing={sorted(expected - found)}")
    if type(value["enabled"]) is not bool:
        raise ValueError(f"{label}.enabled must be a boolean")
    switches: dict[str, bool] = {}
    for name in THREAT_MODEL_SWITCHES:
        if type(value[name]) is not bool:
            raise ValueError(f"{label}.{name} must be a boolean")
        switches[name] = value[name]
    bounds = {name: value[name] for name in THREAT_MODEL_BOUNDS}
    from appsec_review.threat_model.contract import Limits
    try:
        Limits(**bounds)
    except ValueError as error:
        raise ValueError(f"{label}: {error}") from None
    reservation = value["reservation"]
    if not isinstance(reservation, Mapping) or set(reservation) != set(THREAT_MODEL_RESERVATION):
        raise ValueError(f"{label}.reservation must define exactly {sorted(THREAT_MODEL_RESERVATION)}")
    for key, (low, high) in THREAT_MODEL_RESERVATION.items():
        if type(reservation[key]) is not int or not low <= reservation[key] <= high:
            raise ValueError(f"{label}.reservation.{key} must be an integer from {low} to {high}")
    return ThreatModelSettings(enabled=value["enabled"], **bounds, **switches,
                               reservation=ThreatModelReservation(**{key: reservation[key]
                                                                    for key in THREAT_MODEL_RESERVATION}))


@dataclass(frozen=True, slots=True)
class JobConfig:
    job_id: str
    name: str
    workers: int
    schedule: ScheduleConfig | None
    settings: Mapping[str, Any]
    steps: Mapping[str, StepConfig]
    typed_settings: object | None = None
    build_capture: BuildCaptureConfig | None = None
    # Global [exclusions] patterns followed by the job's own (config/exclusions.py).
    exclusions: PathExclusions = PathExclusions()
    # The top-level [inventory] per-file bound of the target inventory (intake and catalog).
    inventory_max_file_bytes: int = INVENTORY_FILE_BYTES_DEFAULT
    # The top-level [build_outputs] policy; set only on the three build jobs (config/build_outputs.py).
    build_outputs: BuildOutputPolicy | None = None
    # Development-profile-only input overrides (config/development.py); None in every other profile.
    development: JobDevelopment | None = None
    # The host's accepted risks (config/risk_exceptions.py); set only on RISK_EXCEPTION_JOBS.
    risk_exceptions: RiskExceptions | None = None
    # The host's list of functions that receive outside data (config/declared_entry_points.py); set only
    # on DECLARED_ENTRY_POINT_JOB and, when it has entries, on DECLARED_ENTRY_POINT_GRAPH_JOB and an enabled
    # job_library_reachability or job_program_reachability.
    declared_entry_points: DeclaredEntryPoints | None = None
    # The run's shared limits, for calls that have no setting of their own (config/timeouts.py).
    timeouts: TimeoutSettings = TimeoutSettings()
    # Which severities are vetted, the same for every stage (config/vetting.py).
    vetting: VettingSettings = VettingSettings()
    # The drive below the job's own disk, on machines that have one (config/host_disk.py).
    host_disk: HostDiskSettings = HostDiskSettings()

    def __post_init__(self) -> None:
        if not re.fullmatch(r"job_[a-z][a-z0-9_]*", self.job_id):
            raise ValueError(f"invalid job id: {self.job_id}")
        if not self.name.strip():
            raise ValueError("job name is required")
        if self.workers < 1:
            raise ValueError("workers must be positive")

    def step(self, step_id: str) -> StepConfig:
        try:
            return self.steps[step_id]
        except KeyError as exc:
            raise KeyError(f"step is not configured: {self.job_id}.{step_id}") from exc


# Jobs whose configuration is typed and validated before their runtime is registered. They are
# kept out of ``AppConfig.jobs`` and the resolved ``jobs`` table, which must match the registry,
# and are resolved under ``pending_jobs`` instead. Remove a job from here when it is registered.
PENDING_JOBS: frozenset[str] = frozenset()
OVERLAY_ENVIRONMENT = "APPSEC_REVIEW_CONFIG_OVERLAY"
EXCLUSIONS_ENVIRONMENT = "APPSEC_REVIEW_EXCLUSIONS_FILE"
CBMC_ENVIRONMENT = "APPSEC_REVIEW_CBMC"
ESBMC_ENVIRONMENT = "APPSEC_REVIEW_ESBMC"
PRODUCT_ENVIRONMENT = "APPSEC_REVIEW_PRODUCT"
PRODUCT_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
RESERVED_PRODUCT_SLUGS = frozenset({"metadata", "run-readiness"})


def resolve_product_slug(raw: str | None) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ValueError("product slug must be a string")
    stripped = raw.strip()
    if not stripped:
        return None
    if stripped in RESERVED_PRODUCT_SLUGS:
        raise ValueError(f"reserved product slug: {stripped!r}")
    if not PRODUCT_SLUG_RE.fullmatch(stripped):
        raise ValueError(
            f"invalid product slug {stripped!r}; expected [a-z0-9][a-z0-9._-]{{0,62}}"
        )
    return stripped


def _parse_switch_env(name: str) -> bool | None:
    raw = os.environ.get(name)
    if raw is None:
        return None
    normalized = raw.strip().lower()
    if not normalized:
        return None
    if normalized in {"true", "1"}:
        return True
    if normalized in {"false", "0"}:
        return False
    raise ValueError(f"{name} must be 'true' or 'false': {raw!r}")


def _checker_override(key: str, explicit: bool | None, snapshot: Any | None, environment: str | None) -> bool | None:
    """A bounded checker's launch choice: the argument, else the run's recorded choice, else the environment."""
    if explicit is not None and type(explicit) is not bool:
        raise ValueError(f"{key} must be a boolean or None")
    if explicit is not None:
        return explicit
    if snapshot is not None:
        for recorded, name in ((snapshot.manifest.get("selection", {}).get(key), f"selection.{key}"),
                               (snapshot.document.get(f"{key}_override"), f"{key}_override")):
            if recorded is not None:
                if type(recorded) is not bool:
                    raise ValueError(f"recorded {name} must be a boolean")
                return recorded
        return None
    return _parse_switch_env(environment) if environment is not None else None


def _set_job_enabled(document: Mapping[str, Any], job_id: str, enabled: bool) -> None:
    """Applies a launch choice to the job, when the configuration has it (older frozen runs may not)."""
    jobs = document.get("jobs")
    if isinstance(jobs, dict) and isinstance(jobs.get(job_id), dict):
        settings = jobs[job_id].setdefault("settings", {})
        if isinstance(settings, dict):
            settings["enabled"] = enabled


OVERLAY_LAYER = "capacity_overlay"
EXCLUSIONS_LAYER = "local_exclusions"
# Besides the capacity keys, a local overlay may declare component release ids: build images are
# host-local, so the id that names them is a per-host declaration like the capacity it sits beside.
OVERLAY_RELEASE_KEY = "review_policy.releases.*"
# The resolved configuration records, for every release id, whether it was declared (and in which
# layer) or derived (and from what), and for the three ids build dispatch requires also when
# they are absent.
RELEASE_SOURCES_KEY = "configuration_release_sources"
BASE_LAYER = "base"
DECLARED_ONLY_RELEASES: tuple[str, ...] = ("platform", "validation")
NATIVE_BUILD_PROFILE = ("jobs", "job_project_build", "settings", "profiles", "native")
# ``dev`` is the checked-in file; other profiles are explicit layers in ``profiles/``.
PROFILE_ENVIRONMENT = "APPSEC_REVIEW_PROFILE"
PROFILE_LAYER = "runtime_profile"
DEFAULT_PROFILE = "dev"
PROFILES: tuple[str, ...] = ("dev", "prod", "fast-triage", "copilot-dev", "copilot-prod", "copilot-carbon-prod",
                            "copilot-prod-astra-6.2", "copilot-prod-opus-5.5", "copilot-prod-opus-5.6", "copilot-prod-hybrid", "copilot-prod-neon",
                            "copilot-prod-neon-hydrogen", "copilot-prod-neon-no-build",
                            "copilot-fast-triage",
                            "copilot-dev-astra-6.2", "copilot-dev-gemini", "copilot-dev-opus-5.5", "wsollers1-dev")
PROFILE_DIRECTORY = "profiles"
_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
# Settings of the source-only judgment that a profile may set besides its models.
PROFILE_SOURCE_ONLY_KEYS: Mapping[str, type] = MappingProxyType({
    "enabled": bool, "parallel_findings": int, "finding_timeout_seconds": int})
PROFILE_MODEL_JOBS: tuple[str, ...] = (
    "job_target_analysis_plan", "job_project_build", "job_post_build_security_assessment",
    "job_dependency_intelligence", "job_owasp_control_assessment")
PROFILE_NAMED_MODEL_JOBS: tuple[str, ...] = (
    "job_poc_generation", "job_lean_finding_verification", "job_lean_proposition_freeze",
    "job_lean_statement_check", "job_lean_determination", "job_lean_fact_proof")
# Jobs of which a profile may set only `settings.enabled`.
PROFILE_ENABLED_ONLY_JOBS = frozenset({
    "job_cbmc_analysis", "job_esbmc_analysis", "job_lean_formalization", "job_lean_history", "job_lean_claim_intake",
    "job_lean_model_generation", "job_lean_correspondence", "job_lean_round_record",
    "job_lean_coverage_indexing"})
PROFILE_COMPLETION_MODEL_JOBS: Mapping[str, str] = MappingProxyType({
    "job_remediation_planning": "writer",
    "job_remediation_validation": "reviewer",
})
PROFILE_JOB_MODEL_KEYS: Mapping[str, type] = MappingProxyType({
    "enabled": bool, "provider": str, "model": str, "reasoning": str, "max_input_tokens": int,
    "max_output_tokens": int, "timeout_seconds": int, "retries": int})
PROFILE_OWASP_LIMIT_KEYS: Mapping[str, type] = MappingProxyType({
    "max_turns": int,
    "max_queries": int,
    "max_source_lines": int,
    "max_evidence_per_component": int,
    "max_subjects_per_control": int,
    "max_batch_size": int,
    "max_obligations_per_batch": int,
    "max_obligations_per_part": int,
})
PROFILE_REVIEW_MODEL_KEYS: Mapping[str, type] = MappingProxyType({
    "provider": str, "model": str, "reasoning": str, "max_input_tokens": int, "max_output_tokens": int,
    "max_queries": int, "max_turns": int, "timeout_seconds": int, "thinking_min_output_tokens": int})
PROFILE_BUDGET_KEYS: tuple[str, ...] = (
    "budget_team_packages", "max_model_turns", "max_input_tokens", "max_output_tokens",
    "max_retrieval_queries", "timeout_seconds", "stage_stall_seconds", "page_size")


def resolve_profile_name(profile: str | None = None) -> str:
    """The selected runtime profile: ``profile`` when given, else ``APPSEC_REVIEW_PROFILE``, else ``dev``."""
    value = profile if profile is not None else (os.environ.get(PROFILE_ENVIRONMENT) or DEFAULT_PROFILE)
    if value not in PROFILES:
        raise ValueError(f"unknown runtime profile {value!r}; expected one of: {', '.join(PROFILES)}")
    return value


@dataclass(frozen=True, slots=True)
class AppConfig:
    source_path: Path
    source_sha256: str
    resolved_json: bytes
    resolved_sha256: str
    runtime: RuntimeConfig
    build_capture: BuildCaptureConfig
    jobs: Mapping[str, JobConfig]
    dagster: DagsterConfig = DagsterConfig()
    tools: ToolCapabilityConfig = ToolCapabilityConfig()
    pending_jobs: Mapping[str, JobConfig] = MappingProxyType({})
    overlay_path: Path | None = None
    overlay_sha256: str | None = None
    exclusions_path: Path | None = None
    exclusions_sha256: str | None = None
    binary_decompilation: BinaryDecompilationSettings = BinaryDecompilationSettings()
    target_acquisition: TargetAcquisitionSettings = TargetAcquisitionSettings()
    banned_functions: BannedFunctions = BannedFunctions()
    profile: str = DEFAULT_PROFILE
    profile_path: Path | None = None
    profile_sha256: str | None = None
    review_policy: ReviewPolicy = ReviewPolicy()
    # How the profile and overlay were chosen: the process environment, or a run's launch tags
    # (``appsec_review.config.run_selection``). Recorded in a run's configuration manifest; not hashed.
    selection_source: str = "environment"
    collection_only: bool = False
    collection_graph: Mapping[str, tuple[str, ...]] | None = None
    compiler_target: CompilerTarget = CompilerTarget.CLANG
    no_build: bool = False
    cbmc_override: bool | None = None
    esbmc_override: bool | None = None
    product: str | None = None
    telemetry_report: TelemetryReportSettings = TelemetryReportSettings()
    efficacy_report: EfficacyReportSettings = EfficacyReportSettings()
    signing: SigningConfig = SigningConfig()
    build_workspaces: BuildWorkspacePolicy = BuildWorkspacePolicy()
    turn_limits: TurnLimitSettings = TurnLimitSettings()
    capacity: CapacitySettings = CapacitySettings()
    host_disk: HostDiskSettings = HostDiskSettings()
    timeouts: TimeoutSettings = TimeoutSettings()
    vetting: VettingSettings = VettingSettings()
    inference: InferenceSettings = InferenceSettings()
    host_pins: HostPins | None = None

    def job(self, job_id: str) -> JobConfig:
        try:
            return self.jobs[job_id] if job_id in self.jobs else self.pending_jobs[job_id]
        except KeyError as exc:
            raise KeyError(f"job is not configured: {job_id}") from exc

    @property
    def layers(self) -> tuple[Mapping[str, str], ...]:
        """Configuration source layers in merge order, each with its own content hash."""
        layers: list[Mapping[str, str]] = [{"path": str(self.source_path), "sha256": self.source_sha256}]
        if self.profile_path is not None and self.profile_sha256 is not None:
            layers.append({"path": str(self.profile_path), "sha256": self.profile_sha256, "layer": PROFILE_LAYER})
        if self.overlay_path is not None and self.overlay_sha256 is not None:
            layers.append({"path": str(self.overlay_path), "sha256": self.overlay_sha256, "layer": OVERLAY_LAYER})
        if self.exclusions_path is not None and self.exclusions_sha256 is not None:
            layers.append({"path": str(self.exclusions_path), "sha256": self.exclusions_sha256,
                           "layer": EXCLUSIONS_LAYER})
        if self.host_pins is not None:
            layers.append({"path": str(self.host_pins.path), "sha256": self.host_pins.sha256,
                           "layer": HOST_PINS_LAYER})
        return tuple(layers)


def profile_override_keys(document: object) -> tuple[str, ...]:
    """Validate a runtime-profile layer against its closed allowlist and return the dotted keys it sets.

    A profile may set only: the ``model`` table of the five model-calling jobs
    (``PROFILE_JOB_MODEL_KEYS``), model profiles of the inference review
    (``PROFILE_REVIEW_MODEL_KEYS``), ``model_profile`` of its roles, and its ``budgets``
    (``PROFILE_BUDGET_KEYS``), the two lane exploration settings, team capacity, active-claim cap and the values of the
    first check. Every other key, wrong type and empty table is rejected by name.
    """
    from .inference_review import BUDGET_COUNTS, JOB_ID

    def table(value: object, field: str, allowed: set[str] | None = None) -> Mapping[str, Any]:
        if not isinstance(value, Mapping) or not value:
            raise ValueError(f"configuration profile {field or 'document'} must be a non-empty table")
        unknown = set(value) - allowed if allowed is not None else set()
        if unknown:
            raise ValueError("configuration profile may set only model, limit, budget and exploration keys; rejected: " +
                             ", ".join(sorted(f"{field}.{key}" if field else str(key) for key in unknown)))
        return value

    def typed(values: Mapping[str, Any], field: str, kinds: Mapping[str, type], counts: tuple[str, ...] = (),
              auto: tuple[str, ...] = ()) -> list[str]:
        table(values, field, {*kinds, *counts, *auto})
        for key, value in values.items():
            if key in counts:
                parse_count_limit(value, f"configuration profile {field}.{key}")
                continue
            if key in auto:
                parse_count_or_auto(value, f"configuration profile {field}.{key}")
                continue
            kind = kinds[key]
            if kind is int and names_timeout_class(field.split(".")[1] if "." in field else "", key, value):
                continue
            if type(value) is not kind or (kind is str and not value.strip()) or (kind is int and value < 0):
                raise ValueError(f"configuration profile {field}.{key} must be a "
                                 f"{'non-empty string' if kind is str else 'Boolean' if kind is bool else 'non-negative integer'}")
        return [f"{field}.{key}" for key in values]

    root = table(document, "", {"jobs", "build_capture", "turn_limits", "capacity", "timeouts", "vetting", "inference"})
    keys: list[str] = []
    if "build_capture" in root:
        bc_table = table(root["build_capture"], "build_capture", {"mode"})
        _processing_mode(bc_table["mode"], "configuration profile build_capture.mode")
        keys.append("build_capture.mode")
    if "turn_limits" in root:
        tl_tbl = table(
            root["turn_limits"],
            "turn_limits",
            {"min_requests_per_turn", "max_requests_per_turn", "max_window_lines", "response_remediation_attempts"},
        )
        keys += typed(
            tl_tbl,
            "turn_limits",
            {
                "min_requests_per_turn": int,
                "max_requests_per_turn": int,
                "max_window_lines": int,
                "response_remediation_attempts": int,
            },
        )
        parse_turn_limits({**TurnLimitSettings().view(), **tl_tbl})
    if "capacity" in root:
        parse_capacity(root["capacity"])
        keys += [f"capacity.{key}" for key in root["capacity"]]
    if "timeouts" in root:
        keys += typed(root["timeouts"], "timeouts", dict.fromkeys(TimeoutSettings().view(), int))
    if "vetting" in root:
        parse_vetting(root["vetting"])
        keys += [f"vetting.{key}" for key in root["vetting"]]
    if "inference" in root:
        table(root["inference"], "inference", set(INFERENCE_KEYS))
        parse_inference_settings(root["inference"])
        keys += [f"inference.{key}" for key in root["inference"]]
    jobs = (
        table(root["jobs"], "jobs", {
            "job_source_only_judgment",
            *PROFILE_MODEL_JOBS, *PROFILE_NAMED_MODEL_JOBS, *PROFILE_COMPLETION_MODEL_JOBS,
            JOB_ID, "job_independent_review_club", "job_cbmc_analysis", "job_esbmc_analysis", "job_lean_formalization",
            "job_lean_history", "job_lean_claim_intake", "job_lean_model_generation",
            "job_lean_correspondence", "job_lean_round_record",
            "job_lean_coverage_indexing"})
        if "jobs" in root else {}
    )
    for job_id in sorted(jobs):
        field = f"jobs.{job_id}"
        job = table(jobs[job_id], field, {"settings"})
        if job_id == "job_source_only_judgment":
            settings = table(job["settings"], f"{field}.settings", {"models", *PROFILE_SOURCE_ONLY_KEYS})
            scalars = {key: value for key, value in settings.items() if key != "models"}
            if scalars:
                keys += typed(scalars, f"{field}.settings", PROFILE_SOURCE_ONLY_KEYS, auto=("parallel_findings",))
            if "models" in settings:
                for name, model in table(settings["models"], f"{field}.settings.models", {"default"}).items():
                    keys += typed(model, f"{field}.settings.models.{name}", PROFILE_REVIEW_MODEL_KEYS)
            continue
        if job_id in PROFILE_MODEL_JOBS:
            settings = table(
                job["settings"],
                f"{field}.settings",
                {"model", "models", "review_flow", "failure_verifier_profile", *PROFILE_OWASP_LIMIT_KEYS}
                if job_id == "job_owasp_control_assessment" else {"model"},
            )
            if "review_flow" in settings:
                from .owasp import ReviewFlow
                ReviewFlow(settings["review_flow"])
                keys.append(f"{field}.settings.review_flow")
            if "failure_verifier_profile" in settings:
                keys += typed({"failure_verifier_profile": settings["failure_verifier_profile"]}, f"{field}.settings",
                              {"failure_verifier_profile": str})
            if job_id == "job_owasp_control_assessment":
                owasp_limits = {key: settings[key] for key in PROFILE_OWASP_LIMIT_KEYS if key in settings}
                if owasp_limits:
                    keys += typed(owasp_limits, f"{field}.settings", PROFILE_OWASP_LIMIT_KEYS)
            if "model" in settings:
                keys += typed(settings["model"], f"{field}.settings.model", PROFILE_JOB_MODEL_KEYS)
                if settings["model"].get("enabled") is False:
                    raise ValueError(f"configuration profile {field}.settings.model.enabled may not disable a model")
            if "models" in settings:
                for name, model in table(settings["models"], f"{field}.settings.models").items():
                    if name not in {"reviewer", settings.get("failure_verifier_profile")}:
                        raise ValueError("OWASP profiles may set only the reviewer and the failure verifier model")
                    keys += typed(model, f"{field}.settings.models.{name}", PROFILE_JOB_MODEL_KEYS)
                    if model.get("enabled") is False:
                        raise ValueError(
                            f"configuration profile {field}.settings.models.{name}.enabled may not disable a model"
                        )
            continue
        if job_id in PROFILE_NAMED_MODEL_JOBS:
            allowed_named = (
                {"models", "retry", "enabled", "max_candidates", "max_excerpt_lines", "formulation_workers"}
                if job_id == "job_lean_finding_verification"
                else {"enabled", "workers", "total_seconds"}
                if job_id == "job_lean_fact_proof"
                else {"models", "retry", "enabled", "workers", "total_seconds"}
                if job_id == "job_lean_determination"
                else {"models", "retry", "enabled"}
                if job_id in {"job_lean_proposition_freeze", "job_lean_statement_check"}
                else {"models", "retry"}
            )
            settings = table(job["settings"], f"{field}.settings", allowed_named)
            if "enabled" in settings:
                keys += typed({"enabled": settings["enabled"]}, f"{field}.settings", {"enabled": bool})
            if "max_candidates" in settings:
                keys += typed({"max_candidates": settings["max_candidates"]}, f"{field}.settings", {},
                              counts=("max_candidates",))
            for int_key in ("max_excerpt_lines", "formulation_workers", "workers", "total_seconds"):
                if int_key in settings:
                    keys += typed({int_key: settings[int_key]}, f"{field}.settings", {int_key: int},
                                  auto=("formulation_workers",) if int_key == "formulation_workers" else ())
                    if settings[int_key] == 0:
                        raise ValueError(f"configuration profile {field}.settings.{int_key} must be >= 1")
            if "models" in settings:
                models = table(settings["models"], f"{field}.settings.models")
                for name in sorted(models):
                    if not _NAME.fullmatch(str(name)):
                        raise ValueError(f"configuration profile model profile name is invalid: {name}")
                    keys += typed(models[name], f"{field}.settings.models.{name}", PROFILE_REVIEW_MODEL_KEYS)
            if "retry" in settings:
                keys += typed(
                    settings["retry"],
                    f"{field}.settings.retry",
                    {
                        "max_attempts": int,
                        "retry_on_timeout": bool,
                        "retry_on_provider_error": bool,
                        "retry_on_invalid_output": bool,
                    },
                )
                if settings["retry"].get("max_attempts") == 0:
                    raise ValueError(f"configuration profile {field}.settings.retry.max_attempts must be >= 1")
            continue
        if job_id in PROFILE_COMPLETION_MODEL_JOBS:
            model_field = PROFILE_COMPLETION_MODEL_JOBS[job_id]
            settings = table(job["settings"], f"{field}.settings", {model_field})
            keys += typed(settings[model_field], f"{field}.settings.{model_field}", PROFILE_REVIEW_MODEL_KEYS)
            continue
        if job_id in PROFILE_ENABLED_ONLY_JOBS:
            settings = table(job["settings"], f"{field}.settings", {"enabled"})
            keys += typed(settings, f"{field}.settings", {"enabled": bool})
            continue
        if job_id == "job_independent_review_club":
            settings = table(
                job["settings"],
                f"{field}.settings",
                {"enabled", "teams", "deadlines", "concurrency", "coordination", "models", "roles", "budgets"},
            )
            scalars = {key: settings[key] for key in ("enabled", "teams") if key in settings}
            if scalars:
                keys += typed(scalars, f"{field}.settings", {"enabled": bool}, auto=("teams",))
            if "deadlines" in settings:
                keys += typed(
                    settings["deadlines"],
                    f"{field}.settings.deadlines",
                    {"club_deadline_seconds": int, "worker_assignment_timeout_seconds": int,
                     "stage_stall_seconds": int},
                )
            if "concurrency" in settings:
                keys += typed(
                    settings["concurrency"],
                    f"{field}.settings.concurrency",
                    {},
                    auto=("max_concurrent_inflight_calls",),
                )
            if "coordination" in settings:
                keys += typed(
                    settings["coordination"],
                    f"{field}.settings.coordination",
                    {
                        "max_peer_exchanges_per_area": int,
                        "max_cross_team_questions_per_team": int,
                        "max_autonomous_followups_per_team": int,
                        "max_followup_depth": int,
                        "max_reanalysis_bounces": int,
                        "quick_look_promoted_areas": int,
                        "remaining_claim_rounds": int,
                    },
                    counts=("max_areas_per_run",),
                )
            if "models" in settings:
                models = table(settings["models"], f"{field}.settings.models")
                for name in sorted(models):
                    if not _NAME.fullmatch(str(name)):
                        raise ValueError(f"configuration profile model profile name is invalid: {name}")
                    keys += typed(models[name], f"{field}.settings.models.{name}", PROFILE_REVIEW_MODEL_KEYS)
            if "roles" in settings:
                roles = table(settings["roles"], f"{field}.settings.roles")
                for name in sorted(roles):
                    role = table(roles[name], f"{field}.settings.roles.{name}", {"model_profile"})
                    keys += typed(role, f"{field}.settings.roles.{name}", {"model_profile": str})
            if "budgets" in settings:
                keys += typed(
                    settings["budgets"],
                    f"{field}.settings.budgets",
                    {
                        "max_model_turns": int,
                        "max_input_tokens": int,
                        "max_output_tokens": int,
                        "max_retrieval_queries": int,
                        "page_size": int,
                        "max_depth": int,
                        "max_result_bytes": int,
                    },
                )
            continue
        settings = table(
            job["settings"],
            f"{field}.settings",
            {"models", "roles", "budgets", "lanes", "teams", "rounds", "first_check", "pre_vetting", "reach_judgments",
             "red_output",
             "retry", "verification", "club_verification"},
        )
        if "club_verification" in settings:
            from appsec_review.config.inference_review import ClubVerificationSettings
            section = table(settings["club_verification"], f"{field}.settings.club_verification")
            ClubVerificationSettings.from_mapping(section, f"configuration profile {field}.settings.club_verification")
            keys += [f"{field}.settings.club_verification.{key}" for key in section]
        if "first_check" in settings:
            from appsec_review.review.lead_triage_settings import FirstCheckSettings
            section = table(settings["first_check"], f"{field}.settings.first_check")
            FirstCheckSettings.from_mapping({"enabled": True, **section}, f"configuration profile {field}.settings.first_check")
            keys += [f"{field}.settings.first_check.{key}" for key in section]
        if "pre_vetting" in settings:
            from appsec_review.review.lead_triage_settings import PreVettingSettings
            section = table(settings["pre_vetting"], f"{field}.settings.pre_vetting")
            PreVettingSettings.from_mapping(section, f"configuration profile {field}.settings.pre_vetting")
            keys += [f"{field}.settings.pre_vetting.{key}" for key in section]
        if "reach_judgments" in settings:
            from appsec_review.review.reach_judgment_settings import ReachJudgmentSettings
            section = table(settings["reach_judgments"], f"{field}.settings.reach_judgments")
            ReachJudgmentSettings.from_mapping({"enabled": True, **section},
                                               f"configuration profile {field}.settings.reach_judgments")
            keys += [f"{field}.settings.reach_judgments.{key}" for key in section]
        if "retry" in settings:
            keys += typed(
                settings["retry"],
                f"{field}.settings.retry",
                {
                    "max_attempts": int,
                    "retry_on_timeout": bool,
                    "retry_on_provider_error": bool,
                    "retry_on_invalid_output": bool,
                },
            )
            if settings["retry"].get("max_attempts") == 0:
                raise ValueError(f"configuration profile {field}.settings.retry.max_attempts must be >= 1")
        if "verification" in settings:
            verification = table(settings["verification"], f"{field}.settings.verification")
            if "independent_verifiers" in verification:
                from appsec_review.config.inference_review import independent_verifier_names
                independent_verifier_names(verification["independent_verifiers"],
                                           f"configuration profile {field}.settings.verification.independent_verifiers")
                keys.append(f"{field}.settings.verification.independent_verifiers")
            others = {key: item for key, item in verification.items() if key != "independent_verifiers"}
            if others:
                keys += typed(others, f"{field}.settings.verification",
                              {"require_distinct_model_for_ship_blocking": bool})
        if "red_output" in settings:
            from appsec_review.review.red_discovery import _CEILINGS as _RED_CEILINGS
            keys += typed(settings["red_output"], f"{field}.settings.red_output", {k: int for k in _RED_CEILINGS})
        if "teams" in settings:
            keys += typed(settings["teams"], f"{field}.settings.teams", {}, auto=("review_teams",))
        if "rounds" in settings:
            keys += typed(
                settings["rounds"],
                f"{field}.settings.rounds",
                {
                    "max_active_claims": int,
                    "selective_followup_enabled": bool,
                    "max_reanalysis_bounces": int,
                },
            )
        if "lanes" in settings:
            keys += typed(settings["lanes"], f"{field}.settings.lanes",
                          {"exploration_enabled": bool, "exploration_reserve": int})
        if "models" in settings:
            models = table(settings["models"], f"{field}.settings.models")
            for name in sorted(models):
                if not _NAME.fullmatch(str(name)):
                    raise ValueError(f"configuration profile model profile name is invalid: {name}")
                keys += typed(models[name], f"{field}.settings.models.{name}", PROFILE_REVIEW_MODEL_KEYS)
        if "roles" in settings:
            roles = table(settings["roles"], f"{field}.settings.roles")
            for name in sorted(roles):
                allowed_role_keys = (
                    {"model_profile", "when", "r3_tiebreak_enabled"}
                    if name == "adjudication_judge"
                    else {"model_profile"}
                )
                role = table(roles[name], f"{field}.settings.roles.{name}", allowed_role_keys)
                role_types = (
                    {"model_profile": str, "when": str, "r3_tiebreak_enabled": bool}
                    if name == "adjudication_judge"
                    else {"model_profile": str}
                )
                keys += typed(role, f"{field}.settings.roles.{name}", role_types)
        if "budgets" in settings:
            budget_field = f"{field}.settings.budgets"
            budgets = table(settings["budgets"], budget_field, set(PROFILE_BUDGET_KEYS))
            counts = ("budget_team_packages", *BUDGET_COUNTS)
            keys += typed(budgets, budget_field, {key: int for key in PROFILE_BUDGET_KEYS if key not in counts}, counts)
    return tuple(sorted(keys))


def _apply_profile(document: dict[str, Any], profile: Mapping[str, Any]) -> None:
    """Deep-merge a validated profile over the base; a profile may not invent jobs, job models or roles."""
    from .inference_review import JOB_ID

    def base_table(path: tuple[str, ...]) -> dict[str, Any]:
        node: Any = document
        for part in path:
            node = node.get(part) if isinstance(node, dict) else None
        if not isinstance(node, dict):
            raise ValueError(f"configuration profile sets {'.'.join(path)} but the base configuration has no such table")
        return node

    if "build_capture" in profile:
        bc_mode = _processing_mode(profile["build_capture"]["mode"], "configuration profile build_capture.mode")
        base_table(("build_capture",))["mode"] = bc_mode.value
    if "turn_limits" in profile:
        base_table(("turn_limits",)).update(profile["turn_limits"])
    if "capacity" in profile:
        base_table(("capacity",)).update(profile["capacity"])
    if "timeouts" in profile:
        base_table(("timeouts",)).update(profile["timeouts"])
    if "vetting" in profile:
        base_table(("vetting",)).update(profile["vetting"])
    if "inference" in profile:
        base_table(("inference",)).update(profile["inference"])
    for job_id, job in profile.get("jobs", {}).items():
        settings = job["settings"]
        if job_id in PROFILE_MODEL_JOBS:
            for key in ("review_flow", "failure_verifier_profile", *PROFILE_OWASP_LIMIT_KEYS):
                if key in settings:
                    base_table(("jobs", job_id, "settings"))[key] = settings[key]
            if "model" in settings:
                target = base_table(("jobs", job_id, "settings", "model"))
                if "enabled" in settings["model"] and "enabled" not in target:
                    raise ValueError(
                        f"configuration profile key is rejected: jobs.{job_id}.settings.model.enabled"
                    )
                target.update(settings["model"])
            for name, values in settings.get("models", {}).items():
                if name == settings.get("failure_verifier_profile"):
                    # Only the profile that asks for a second check has this model.
                    base_table(("jobs", job_id, "settings", "models")).setdefault(name, {}).update(values)
                    continue
                target = base_table(("jobs", job_id, "settings", "models", name))
                if "enabled" in values and "enabled" not in target:
                    raise ValueError(
                        f"configuration profile key is rejected: jobs.{job_id}.settings.models.{name}.enabled"
                    )
                target.update(values)
            continue
        if job_id == "job_source_only_judgment":
            base_table(("jobs", job_id, "settings")).update(
                {key: settings[key] for key in PROFILE_SOURCE_ONLY_KEYS if key in settings})
            for name, values in settings.get("models", {}).items():
                base_table(("jobs", job_id, "settings", "models", name)).update(values)
            continue
        if job_id in PROFILE_NAMED_MODEL_JOBS:
            for scalar_key in ("enabled", "max_candidates", "max_excerpt_lines", "formulation_workers", "workers",
                               "total_seconds"):
                if scalar_key in settings:
                    base_table(("jobs", job_id, "settings"))[scalar_key] = settings[scalar_key]
            if "models" in settings:
                named = ("jobs", job_id, "settings", "models")
                for name, values in settings["models"].items():
                    base_table((*named, name)).update(values)
            if "retry" in settings:
                base_table(("jobs", job_id, "settings", "retry")).update(settings["retry"])
            continue
        if job_id in PROFILE_COMPLETION_MODEL_JOBS:
            model_field = PROFILE_COMPLETION_MODEL_JOBS[job_id]
            base_table(("jobs", job_id, "settings", model_field)).update(settings[model_field])
            continue
        if job_id in PROFILE_ENABLED_ONLY_JOBS:
            job_settings = base_table(("jobs", job_id, "settings"))
            if "enabled" in settings:
                job_settings["enabled"] = settings["enabled"]
            continue
        if job_id == "job_independent_review_club":
            club_root = base_table(("jobs", job_id, "settings"))
            for scalar_key in ("enabled", "teams"):
                if scalar_key in settings:
                    club_root[scalar_key] = settings[scalar_key]
            for section in ("deadlines", "concurrency", "coordination", "budgets"):
                if section in settings:
                    base_table(("jobs", job_id, "settings", section)).update(settings[section])
            for name, values in settings.get("models", {}).items():
                models = base_table(("jobs", job_id, "settings", "models"))
                models.setdefault(name, {}).update(values)
            for name, values in settings.get("roles", {}).items():
                roles = club_root.setdefault("roles", {})
                if not isinstance(roles, dict):
                    raise ValueError(f"jobs.{job_id}.settings.roles must be a table")
                roles.setdefault(name, {}).update(values)
            continue
        review = ("jobs", job_id, "settings")
        for section in ("lanes", "teams", "rounds", "first_check", "pre_vetting", "reach_judgments", "red_output", "retry",
                        "verification"):
            if section in settings:
                base_table((*review, section)).update(settings[section])
        for name, values in settings.get("models", {}).items():
            models = base_table((*review, "models"))
            models.setdefault(name, {}).update(values)
        from appsec_review.review.models import Role as _ReviewRole
        _valid_review_roles = {r.value for r in _ReviewRole}
        for name, values in settings.get("roles", {}).items():
            roles_root = base_table((*review, "roles"))
            if name not in roles_root and name in _valid_review_roles:
                roles_root[name] = {"workers": 4, **values}
            else:
                base_table((*review, "roles", name)).update(values)
        if "budgets" in settings:
            base_table((*review, "budgets")).update(settings["budgets"])
    _validate_runtime_job_guards(document)


def _validate_runtime_job_guards(document: Mapping[str, Any]) -> None:
    """Fail closed when cumulative job budgets or hybrid club inflight limits starve single-turn execution."""
    jobs = document.get("jobs")
    if not isinstance(jobs, Mapping):
        return
    for job_id in sorted(jobs):
        job_doc = jobs[job_id]
        if not isinstance(job_doc, Mapping):
            continue
        settings = job_doc.get("settings")
        if not isinstance(settings, Mapping):
            continue

        job_models: list[Mapping[str, Any]] = []
        models_tbl = settings.get("models")
        if isinstance(models_tbl, Mapping):
            for entry in models_tbl.values():
                if isinstance(entry, Mapping) and entry.get("enabled") is not False:
                    job_models.append(entry)
        single_model = settings.get("model")
        if isinstance(single_model, Mapping) and single_model.get("enabled") is not False:
            job_models.append(single_model)

        budgets = settings.get("budgets")
        if isinstance(budgets, Mapping) and job_models:
            out_caps = [
                int(m["max_output_tokens"])
                for m in job_models
                if type(m.get("max_output_tokens")) is int and int(m["max_output_tokens"]) > 0
            ]
            if out_caps and type(budgets.get("max_output_tokens")) is int:
                max_call_out = max(out_caps)
                budget_out = int(budgets["max_output_tokens"])
                if budget_out < 4 * max_call_out:
                    raise ConfigError(
                        f"jobs.{job_id}: cumulative budgets.max_output_tokens={budget_out} must be >= "
                        f"4 * max_call_out ({4 * max_call_out}; max_call_out={max_call_out})"
                    )
            in_caps = [
                int(m["max_input_tokens"])
                for m in job_models
                if type(m.get("max_input_tokens")) is int and int(m["max_input_tokens"]) > 0
            ]
            if in_caps and type(budgets.get("max_input_tokens")) is int:
                max_call_in = max(in_caps)
                budget_in = int(budgets["max_input_tokens"])
                if budget_in < 4 * max_call_in:
                    raise ConfigError(
                        f"jobs.{job_id}: cumulative budgets.max_input_tokens={budget_in} must be >= "
                        f"4 * max_call_in ({4 * max_call_in}; max_call_in={max_call_in})"
                    )

        if job_id == "job_independent_review_club" and settings.get("enabled", True) is not False:
            teams = settings.get("teams")
            distinct_models = {
                (str(m.get("provider") or "").strip(), str(m.get("model") or "").strip())
                for m in (models_tbl.values() if isinstance(models_tbl, Mapping) else ())
                if isinstance(m, Mapping)
                and m.get("enabled") is not False
                and isinstance(m.get("model"), str)
                and m["model"].strip()
            }
            conc_tbl = settings.get("concurrency")
            inflight = conc_tbl.get("max_concurrent_inflight_calls") if isinstance(conc_tbl, Mapping) else None
            if (
                type(teams) is int
                and teams >= 4
                and len(distinct_models) >= 2
                and type(inflight) is int
                and inflight < 2 * teams
            ):
                raise ConfigError(
                    f"jobs.job_independent_review_club: hybrid profile with teams={teams} parallel reader pairs "
                    f"({len(distinct_models)} distinct models) requires "
                    f"concurrency.max_concurrent_inflight_calls >= {2 * teams} (2 * teams, got {inflight}) "
                    "to prevent Turn-1 reader deadlock/starvation"
                )


def overlay_capacity_keys(document: object) -> tuple[str, ...]:
    """Validate a local capacity overlay and return the dotted keys it sets.

    The overlay may set only ``CAPACITY_KEYS``: the inference review's team count and result-cache
    placement, Dagster pool limits and the host resource budget (``review_policy.resources``), the
    drive below the host's disk (``host_disk``), and the host's component release ids
    (``OVERLAY_RELEASE_KEY``, ``review_policy.releases``). Every other key, and every empty table, is
    rejected.
    """
    from .assurance import ComponentReleases
    from .inference_review import JOB_ID

    def table(value: object, field: str, allowed: set[str] | None) -> Mapping[str, Any]:
        if not isinstance(value, Mapping) or not value:
            raise ValueError(f"configuration overlay {field or 'document'} must be a non-empty table")
        unknown = set(value) - allowed if allowed is not None else set()
        if unknown:
            raise ValueError("configuration overlay may set only capacity keys; rejected: " +
                             ", ".join(sorted(f"{field}.{key}" if field else str(key) for key in unknown)))
        return value

    root = table(document, "", {"jobs", "orchestration", "review_policy", "host_disk"})
    keys: list[str] = []
    if "jobs" in root:
        jobs = table(root["jobs"], "jobs", {JOB_ID, "job_independent_review_club"})
        if JOB_ID in jobs:
            job = table(jobs[JOB_ID], f"jobs.{JOB_ID}", {"settings"})
            settings = table(job["settings"], f"jobs.{JOB_ID}.settings", {"teams", "result_cache"})
            if "teams" in settings:
                teams = table(settings["teams"], f"jobs.{JOB_ID}.settings.teams", {"review_teams"})
                parse_count_or_auto(teams["review_teams"], "configuration overlay review_teams", 1, 64)
                keys.append(f"jobs.{JOB_ID}.settings.teams.review_teams")
            if "result_cache" in settings:
                cache = table(settings["result_cache"], f"jobs.{JOB_ID}.settings.result_cache",
                              {"enabled", "roles", "endpoint", "ttl_seconds", "connect_timeout_seconds"})
                keys.extend(f"jobs.{JOB_ID}.settings.result_cache.{name}" for name in sorted(cache))
        if "job_independent_review_club" in jobs:
            cjob = table(jobs["job_independent_review_club"], "jobs.job_independent_review_club", {"settings"})
            csettings = table(cjob["settings"], "jobs.job_independent_review_club.settings", {"concurrency"})
            conc = table(csettings["concurrency"], "jobs.job_independent_review_club.settings.concurrency",
                         {"max_concurrent_inflight_calls"})
            parse_count_or_auto(conc["max_concurrent_inflight_calls"],
                                "configuration overlay max_concurrent_inflight_calls", 1, 32)
            keys.append("jobs.job_independent_review_club.settings.concurrency.max_concurrent_inflight_calls")
    if "orchestration" in root:
        orchestration = table(root["orchestration"], "orchestration", {"dagster"})
        dagster = table(orchestration["dagster"], "orchestration.dagster", {"pools"})
        pools = table(dagster["pools"], "orchestration.dagster.pools", None)
        for name, limit in sorted(pools.items()):
            if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", str(name)) or type(limit) is not int:
                raise ValueError(f"configuration overlay pool limit is invalid: {name}")
            keys.append(f"orchestration.dagster.pools.{name}")
    if "review_policy" in root:
        policy = table(root["review_policy"], "review_policy", {"resources", "releases"})
        if "releases" in policy:
            # Release names are an open set in the base file too; the same bounded-identifier rule
            # applies here, and nothing else under review_policy becomes settable.
            releases = table(policy["releases"], "review_policy.releases", None)
            for name, value in sorted(releases.items()):
                try:
                    ComponentReleases({name: value})
                except (TypeError, ValueError) as error:
                    raise ValueError(f"configuration overlay review_policy.releases.{name} must be a "
                                     "bounded opaque release identifier") from error
                keys.append(f"review_policy.releases.{name}")
        if "resources" in policy:
            resources = table(policy["resources"], "review_policy.resources", set(ResourceBudget().view()))
            for name, value in sorted(resources.items()):
                if type(value) is not int:
                    raise ValueError(f"configuration overlay review_policy.resources.{name} must be an integer")
                keys.append(f"review_policy.resources.{name}")
    if "host_disk" in root:
        parse_host_disk(table(root["host_disk"], "host_disk", None))
        keys.extend(f"host_disk.{name}" for name in sorted(root["host_disk"]))
    return tuple(keys)


def _apply_overlay(document: dict[str, Any], overlay: Mapping[str, Any]) -> None:
    from .inference_review import JOB_ID

    if "jobs" in overlay:
        if JOB_ID in overlay["jobs"]:
            settings_overlay = overlay["jobs"][JOB_ID]["settings"]
            job = document.get("jobs", {}).get(JOB_ID)
            settings = job.get("settings") if isinstance(job, dict) else None
            if "teams" in settings_overlay:
                teams = settings.get("teams") if isinstance(settings, dict) else None
                if not isinstance(teams, dict):
                    raise ValueError(f"configuration overlay sets review_teams but jobs.{JOB_ID}.settings.teams "
                                     "is not configured")
                teams["review_teams"] = settings_overlay["teams"]["review_teams"]
            if "result_cache" in settings_overlay:
                if not isinstance(settings, dict) or not isinstance(settings.setdefault("result_cache", {}), dict):
                    raise ValueError(f"configuration overlay sets result_cache but jobs.{JOB_ID}.settings "
                                     "is not configured")
                settings["result_cache"].update(settings_overlay["result_cache"])
        if "job_independent_review_club" in overlay["jobs"]:
            c_overlay = overlay["jobs"]["job_independent_review_club"]["settings"]
            cjob = document.get("jobs", {}).get("job_independent_review_club")
            csettings = cjob.get("settings") if isinstance(cjob, dict) else None
            cconc = csettings.get("concurrency") if isinstance(csettings, dict) else None
            if not isinstance(cconc, dict):
                raise ValueError("configuration overlay sets max_concurrent_inflight_calls but "
                                 "jobs.job_independent_review_club.settings.concurrency is not configured")
            cconc["max_concurrent_inflight_calls"] = c_overlay["concurrency"]["max_concurrent_inflight_calls"]
    if "orchestration" in overlay:
        orchestration = document.setdefault("orchestration", {})
        dagster = orchestration.setdefault("dagster", {}) if isinstance(orchestration, dict) else None
        pools = dagster.setdefault("pools", {}) if isinstance(dagster, dict) else None
        if not isinstance(pools, dict):
            raise ValueError("[orchestration.dagster.pools] must be a table")
        pools.update(overlay["orchestration"]["dagster"]["pools"])
    if "review_policy" in overlay:
        policy = document.setdefault("review_policy", {})
        for section in ("releases", "resources"):
            if section not in overlay["review_policy"]:
                continue
            values = policy.setdefault(section, {}) if isinstance(policy, dict) else None
            if not isinstance(values, dict):
                raise ValueError(f"[review_policy.{section}] must be a table")
            values.update(overlay["review_policy"][section])
    if "host_disk" in overlay:
        host_disk = document.setdefault("host_disk", {})
        if not isinstance(host_disk, dict):
            raise ValueError("[host_disk] must be a table")
        host_disk.update(overlay["host_disk"])


def _resolve_release_defaults(document: dict[str, Any], pins: HostPins,
                              overlay: Mapping[str, Any] | None) -> dict[str, dict[str, Any]]:
    """Fill release ids that have a load-time default and record where every id came from.

    A value declared in the base file or the overlay always wins and is never replaced.
    ``build_toolchain`` is the only id with a default: the image id the host pins bind to the
    native build profile, so it moves when that image is rebuilt and re-pinned. ``platform`` and
    ``validation`` are declared only. Nothing here reads an installed payload; the image id is the
    host's own pinned observation, already frozen into the resolved configuration.
    """
    policy = document.get("review_policy", {})
    releases = policy.get("releases", {}) if isinstance(policy, dict) else None
    if not isinstance(releases, dict):
        return {}  # parse_review_policy names the malformed table
    overlaid = set((overlay or {}).get("review_policy", {}).get("releases", {}))
    sources: dict[str, dict[str, Any]] = {
        name: {"source": "declared", "layer": OVERLAY_LAYER if name in overlaid else BASE_LAYER}
        for name in releases}
    if "build_toolchain" not in releases:
        profile: object = document
        for key in NATIVE_BUILD_PROFILE:
            profile = profile.get(key) if isinstance(profile, dict) else None
        tag = profile.get("tag") if isinstance(profile, dict) else None
        image_id = pins.document["images"].get(tag) if isinstance(tag, str) else None
        if image_id is None:
            sources["build_toolchain"] = {
                "source": "undeclared",
                "reason": "not declared, and no native build profile image is configured to derive it from"}
        else:
            document.setdefault("review_policy", {}).setdefault("releases", {})["build_toolchain"] = image_id
            sources["build_toolchain"] = {
                "source": "derived", "layer": HOST_PINS_LAYER, "host_pins_sha256": pins.sha256,
                "setting": ".".join((*NATIVE_BUILD_PROFILE, "image_id")), "image_tag": tag}
    for name in DECLARED_ONLY_RELEASES:
        sources.setdefault(name, {"source": "undeclared",
                                  "reason": "not declared; this id has no derived default"})
    return dict(sorted(sources.items()))


def _path(root: Path, value: object, field: str) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty path")
    candidate = Path(value)
    return (root / candidate).resolve() if not candidate.is_absolute() else candidate.resolve()




_DISPOSITION_KEYS = frozenset({"vendored", "sdk", "generated", "test"})
_HISTORY_FILTER_KEYS = frozenset({"generated", "lockfile", "fixture", "documentation", "vendored", "test"})
_CODEQL_EXTERNAL_DB_KEYS = frozenset({"id", "language", "path", "root", "source_prefix", "min_compiled_files"})
from .windows_build_script import WINDOWS_BUILD_SCRIPT_KEYS as _WINDOWS_BUILD_SCRIPT_KEYS
_CODEQL_TUNING_INT_KEYS = frozenset(
    {"query_timeout_seconds", "database_timeout_seconds", "threads", "ram_mb", "concurrency"}
)
_CODEQL_EXPORT_TUNING_INT_KEYS = frozenset(
    {"timeout_seconds", "row_limit", "max_bytes", "compile_timeout_seconds", "compile_threads", "compile_ram_mb"}
)
_CODE_GRAPH_TUNING_INT_KEYS = frozenset({"max_facts_per_family_per_scope", "max_export_bytes"})
# Fixed limits that a very large target reaches, settable for a run that already started.
_HOST_JOB_LIMIT_KEYS = {
    "job_tree_sitter_ast": frozenset({
        "max_file_bytes", "max_nodes_per_file", "max_nodes_per_scope", "max_source_bytes_per_scope",
        "max_cfg_functions_per_file", "max_cfg_blocks_per_function", "max_cfg_edges_per_function",
    }),
    "job_threat_model_generation": frozenset({
        "max_processes", "max_data_stores", "max_external_entities", "max_boundaries", "max_roles", "max_assumptions",
        "max_threats", "max_threats_per_piece", "max_tm7_threats", "max_declaration_records", "max_core_bundle_kb",
    }),
    "job_review_data_indexing": frozenset({"max_facts_per_product", "fts_max_records", "fts_max_input_bytes"}),
    "job_owasp_control_assessment": frozenset({
        "max_batches", "only_batches", "only_controls", "skip_controls", "macro_facts", "macro_facts_sha256", "compiled_branches",
        "compiled_branches_sha256", "handler_questions", "network_first", "max_questions", "wider_repeats",
        "whole_source_lookups",
        "max_discovery_bytes", "max_discovery_files", "max_evidence_per_component", "max_tag_records",
    }),
    "job_review_package_assembly": frozenset({
        "max_sinks_per_package", "max_guards_per_package", "max_findings_per_package", "max_dependencies_per_package",
    }),
}
# What the queries of the program store may use. A large program can need more than the default, if the host has it.
_PROGRAM_QUERY_LIMIT_KEYS = frozenset({
    "attempts", "max_memory_mb", "query_timeout_seconds", "query_total_timeout_seconds", "memory_wait_seconds",
    "build_memory_mb", "build_timeout_seconds", "free_disk_mb", "database_growth_mb",
})
_RESULTS_REPO_PUSH_KEYS = frozenset(
    {
        "enabled",
        "repository",
        "branch",
        "destination_prefix",
        "token_env",
        "max_files",
        "max_total_bytes",
        "max_single_file_bytes",
        "timeout_seconds",
        "max_rate_limit_wait_seconds",
    }
)
_RESULTS_REPO_ALLOWLIST_RE = re.compile(r"^william-sollers_xbox/[A-Za-z0-9._-]+$")
# Jobs that apply the host's accepted risks. Each is after job_code_graph_index, so a changed list
# leaves collection, scanning, indexing and prioritization accepted. The review gets no finding ids, so
# listing a finding changes only the reports (docs/operations/risk-exceptions.md).
RISK_EXCEPTION_JOBS = ("job_inference_security_review", "job_final_report_publication",
                       "job_detailed_finding_report")
_LOCAL_EXCLUSIONS_SETTINGS_JOBS = frozenset(
    {
        "job_inference_security_review",
        "job_source_history_analysis",
        "job_codeql_analysis",
        "job_code_graph_index",
        "job_project_build",
        "job_results_repository_push",
        "job_independent_review_club",
        "job_program_reachability",
        "job_linked_binary_index",
        *_HOST_JOB_LIMIT_KEYS,
    }
)


def _control_group_exclusion_keys(value: object) -> set[str]:
    """A host may sample or leave out the low and medium control groups, never the high one."""
    prefix = "jobs.job_owasp_control_assessment.settings.control_groups"
    allowed = {"low_effort", "medium_effort", "sample_share"}
    if not isinstance(value, Mapping) or not value or set(value) - allowed:
        raise ValueError(f"local exclusions [{prefix}] may set only " + ", ".join(sorted(allowed)))
    for name, item in value.items():
        if name != "sample_share" and item not in ("full", "sample", "off"):
            raise ValueError(f"{prefix}.{name} must be full, sample or off")
    return {f"{prefix}.{name}" for name in value}


def _validate_codeql_external_databases(value: object) -> None:
    if not isinstance(value, list) or not value or not all(isinstance(item, Mapping) for item in value):
        raise ValueError(
            "local exclusions [jobs.job_codeql_analysis.settings].external_databases must be a non-empty list of tables"
        )
    for index, item in enumerate(value):
        if not item:
            raise ValueError(
                f"local exclusions external_databases[{index}] must be a non-empty table"
            )
        unknown = set(item) - _CODEQL_EXTERNAL_DB_KEYS
        if unknown:
            raise ValueError(
                f"local exclusions external_databases[{index}] rejected keys: "
                + ", ".join(sorted(str(k) for k in unknown))
            )
        for req in ("language", "path"):
            val = item.get(req)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(
                    f"local exclusions external_databases[{index}].{req} must be a non-empty string"
                )
        for opt in ("id", "root", "source_prefix"):
            if opt in item:
                val = item[opt]
                if not isinstance(val, str) or (opt == "id" and not val.strip()):
                    raise ValueError(
                        f"local exclusions external_databases[{index}].{opt} must be a valid string"
                    )
        if "min_compiled_files" in item:
            mc = item["min_compiled_files"]
            if type(mc) is not int or mc < 0:
                raise ValueError(
                    f"local exclusions external_databases[{index}].min_compiled_files must be a non-negative integer"
                )


def _validate_windows_build_script(value: object) -> None:
    if not isinstance(value, Mapping) or not value:
        raise ValueError(
            "local exclusions [jobs.job_project_build.settings.windows_build_script] must be a non-empty table"
        )
    unknown = set(value) - _WINDOWS_BUILD_SCRIPT_KEYS
    if unknown:
        raise ValueError(
            "local exclusions [jobs.job_project_build.settings.windows_build_script] rejected keys: "
            + ", ".join(sorted(str(k) for k in unknown))
        )
    from .windows_build_script import parse_windows_build_script
    candidate = dict(value)
    candidate.setdefault("enabled", False)
    parse_windows_build_script(candidate, allow_host_paths=True)

def _validate_results_repository_push_settings(value: object, *, require_non_empty: bool = True) -> None:
    if not isinstance(value, Mapping) or (require_non_empty and not value):
        raise ValueError(
            "local exclusions [jobs.job_results_repository_push.settings] must be a non-empty table"
        )
    unknown = set(value) - _RESULTS_REPO_PUSH_KEYS
    if unknown:
        raise ValueError(
            "local exclusions [jobs.job_results_repository_push.settings] rejected keys: "
            + ", ".join(sorted(str(k) for k in unknown))
        )
    if "enabled" in value and type(value["enabled"]) is not bool:
        raise ValueError("job_results_repository_push.settings.enabled must be a boolean")
    if "repository" in value:
        repo = value["repository"]
        if not isinstance(repo, str):
            raise ValueError("job_results_repository_push.settings.repository must be a string")
        if repo != repo.strip() or (repo and not _RESULTS_REPO_ALLOWLIST_RE.fullmatch(repo)):
            raise ValueError(
                "job_results_repository_push.settings.repository must match "
                f"'william-sollers_xbox/<repo>': {repo!r}"
            )
    for str_key in ("branch", "destination_prefix", "token_env"):
        if str_key in value and not isinstance(value[str_key], str):
            raise ValueError(f"job_results_repository_push.settings.{str_key} must be a string")
    for int_key in (
        "max_files", "max_total_bytes", "max_single_file_bytes", "timeout_seconds", "max_rate_limit_wait_seconds",
    ):
        if int_key in value and (type(value[int_key]) is not int or value[int_key] <= 0):
            raise ValueError(f"job_results_repository_push.settings.{int_key} must be a positive integer")


def _host_club_keys(settings: object) -> set[str]:
    """The club settings of a host file: how many areas it reads, the quick look at the others with its model, and how
    often a team lead is asked for the claims that are left."""
    from .independent_club import MAX_REMAINING_CLAIM_ROUNDS

    job = "jobs.job_independent_review_club.settings"
    tables = settings if isinstance(settings, Mapping) else {}
    coordination, models = tables.get("coordination", {}), tables.get("models", {})
    if (not tables or not set(tables) <= {"coordination", "models"}
            or not isinstance(coordination, Mapping) or not isinstance(models, Mapping)
            or ("coordination" in tables and not coordination)
            or not set(coordination) <= {"max_areas_per_run", "quick_look_promoted_areas", "remaining_claim_rounds"}
            or ("models" in tables and set(models) != {"quick_look"})):
        raise ValueError(f"local exclusions [{job}] may set only max_areas_per_run, quick_look_promoted_areas and "
                         "remaining_claim_rounds in [coordination], and [models.quick_look]")
    if "max_areas_per_run" in coordination:
        parse_count_limit(coordination["max_areas_per_run"], f"{job}.coordination.max_areas_per_run")
    promoted = coordination.get("quick_look_promoted_areas", 0)
    if type(promoted) is not int or promoted < 0:
        raise ValueError(f"{job}.coordination.quick_look_promoted_areas must be a whole number, 0 or more")
    rounds = coordination.get("remaining_claim_rounds", 0)
    if type(rounds) is not int or not 0 <= rounds <= MAX_REMAINING_CLAIM_ROUNDS:
        raise ValueError(f"{job}.coordination.remaining_claim_rounds must be a whole number, 0 to {MAX_REMAINING_CLAIM_ROUNDS}")
    look = models.get("quick_look")
    if models and (not isinstance(look, Mapping) or set(look) != set(PROFILE_REVIEW_MODEL_KEYS)
                   or any(type(look[name]) is not kind for name, kind in PROFILE_REVIEW_MODEL_KEYS.items())):
        raise ValueError(f"{job}.models.quick_look must set each of {', '.join(PROFILE_REVIEW_MODEL_KEYS)}")
    return {f"{job}.coordination.{name}" for name in coordination} | {
        f"{job}.models.quick_look.{name}" for name in look or ()}


def local_exclusions_keys(document: object) -> tuple[str, ...]:
    """Validate a local-exclusions layer against its closed allowlist and return the dotted keys it sets."""
    from .exclusions import JOB_LEVEL_SUPPORT

    if not isinstance(document, Mapping) or not document:
        raise ValueError("local exclusions document must be a non-empty table")
    unknown_top = set(document) - {"declared_entry_points", "exclusions", "jobs", "risk_exceptions", "timeouts"}
    if unknown_top:
        raise ValueError(
            "local exclusions may only set [exclusions], [risk_exceptions], [declared_entry_points], [timeouts], "
            "supported [jobs.<job>.exclusions], "
            "[jobs.job_inference_security_review.settings.source_dispositions], "
            "[jobs.job_inference_security_review.settings.club_verification], and "
            "[jobs.job_source_history_analysis.settings.filters]; rejected: "
            + ", ".join(sorted(str(k) for k in unknown_top))
        )
    keys: set[str] = set()
    if "risk_exceptions" in document:
        parse_risk_exceptions(document["risk_exceptions"])
        keys.add("risk_exceptions")
    if "declared_entry_points" in document:
        parse_declared_entry_points(document["declared_entry_points"])
        keys.add("declared_entry_points")
    if "exclusions" in document:
        exc = document["exclusions"]
        if not isinstance(exc, Mapping) or not exc:
            raise ValueError("local exclusions [exclusions] must be a non-empty table")
        unknown_exc = set(exc) - {"patterns", "asset_classes"}
        if unknown_exc:
            raise ValueError("local exclusions [exclusions] rejected keys: " + ", ".join(sorted(str(k) for k in unknown_exc)))
        if "patterns" in exc:
            pats = exc["patterns"]
            if not isinstance(pats, list) or not all(isinstance(item, str) and item.strip() for item in pats):
                raise ValueError("local exclusions [exclusions].patterns must be a list of non-empty strings")
            keys.add("exclusions.patterns")
        if "asset_classes" in exc:
            classes = exc["asset_classes"]
            if not isinstance(classes, list) or not classes or not all(isinstance(item, Mapping) for item in classes):
                raise ValueError("local exclusions [[exclusions.asset_classes]] must be a non-empty list of tables")
            keys.add("exclusions.asset_classes")
    if "timeouts" in document:
        table = document["timeouts"]
        if not isinstance(table, Mapping) or not table:
            raise ValueError("local exclusions [timeouts] must be a non-empty table")
        # The values are checked with the other layers' ones, in parse_timeouts.
        unknown_timeouts = set(table) - set(TimeoutSettings.__dataclass_fields__)
        if unknown_timeouts:
            raise ValueError("local exclusions [timeouts] rejected keys: "
                             + ", ".join(sorted(str(k) for k in unknown_timeouts)))
        keys.update(f"timeouts.{key}" for key in table)
    if "jobs" in document:
        jobs = document["jobs"]
        if not isinstance(jobs, Mapping) or not jobs:
            raise ValueError("local exclusions [jobs] must be a non-empty table")
        for job_id, job_table in sorted(jobs.items()):
            if not isinstance(job_table, Mapping) or not job_table:
                raise ValueError(f"local exclusions [jobs.{job_id}] must be a non-empty table")
            allowed_job_keys = set()
            if job_id in JOB_LEVEL_SUPPORT:
                allowed_job_keys.add("exclusions")
            if job_id in _LOCAL_EXCLUSIONS_SETTINGS_JOBS:
                allowed_job_keys.add("settings")
            if not allowed_job_keys or (set(job_table) - allowed_job_keys):
                bad = sorted(set(job_table) - allowed_job_keys) or [str(job_id)]
                raise ValueError(f"local exclusions rejected keys under jobs.{job_id}: " + ", ".join(bad))
            if "exclusions" in job_table:
                jexc = job_table["exclusions"]
                if not isinstance(jexc, Mapping) or set(jexc) != {"patterns"}:
                    raise ValueError(f"local exclusions [jobs.{job_id}.exclusions] must set patterns")
                jpats = jexc["patterns"]
                if not isinstance(jpats, list) or not all(isinstance(item, str) and item.strip() for item in jpats):
                    raise ValueError(f"local exclusions [jobs.{job_id}.exclusions].patterns must be strings")
                keys.add(f"jobs.{job_id}.exclusions.patterns")
            if "settings" in job_table:
                jset = job_table["settings"]
                if job_id == "job_inference_security_review":
                    if (not isinstance(jset, Mapping) or not jset
                            or not set(jset) <= {"source_dispositions", "club_verification"}):
                        raise ValueError(
                            "local exclusions [jobs.job_inference_security_review.settings] may set only "
                            "source_dispositions and club_verification"
                        )
                    if "club_verification" in jset:
                        from .inference_review import ClubVerificationSettings
                        section = f"jobs.{job_id}.settings.club_verification"
                        ClubVerificationSettings.from_mapping(jset["club_verification"], section)
                        keys.update(f"{section}.{name}" for name in jset["club_verification"])
                    disp = jset.get("source_dispositions", {})
                    if not isinstance(disp, Mapping) or ("source_dispositions" in jset and not disp) or (
                            set(disp) - _DISPOSITION_KEYS):
                        raise ValueError(
                            "local exclusions source_dispositions may set only vendored, sdk, generated, or test"
                        )
                    for cat, globs in sorted(disp.items()):
                        if not isinstance(globs, list) or not all(isinstance(item, str) and item.strip() for item in globs):
                            raise ValueError(f"local exclusions source_dispositions.{cat} must be a list of strings")
                        keys.add(f"jobs.job_inference_security_review.settings.source_dispositions.{cat}")
                elif job_id == "job_source_history_analysis":
                    if not isinstance(jset, Mapping) or set(jset) != {"filters"}:
                        raise ValueError(
                            "local exclusions [jobs.job_source_history_analysis.settings] may set only filters"
                        )
                    flt = jset["filters"]
                    if not isinstance(flt, Mapping) or not flt or (set(flt) - _HISTORY_FILTER_KEYS):
                        raise ValueError(
                            "local exclusions source_history filters may set only generated, lockfile, fixture, documentation, vendored, or test"
                        )
                    for cat, globs in sorted(flt.items()):
                        if not isinstance(globs, list) or not all(isinstance(item, str) and item.strip() for item in globs):
                            raise ValueError(f"local exclusions filters.{cat} must be a list of strings")
                        keys.add(f"jobs.job_source_history_analysis.settings.filters.{cat}")
                elif job_id == "job_codeql_analysis":
                    allowed_cql = {"external_databases", "export_queries", "windows_analysis",
                                   "minimum_codeql_query_level", "csharp_source_fallback",
                                   "csharp_threat_models",
                                   *_CODEQL_TUNING_INT_KEYS}
                    if not isinstance(jset, Mapping) or not jset or (set(jset) - allowed_cql):
                        raise ValueError(
                            "local exclusions [jobs.job_codeql_analysis.settings] may set only external_databases, "
                            "export_queries, windows_analysis, minimum_codeql_query_level, "
                            "csharp_source_fallback, csharp_threat_models, and timeout/thread/RAM bounds"
                        )
                    if "external_databases" in jset:
                        _validate_codeql_external_databases(jset["external_databases"])
                        keys.add("jobs.job_codeql_analysis.settings.external_databases")
                    if "windows_analysis" in jset:
                        from .codeql import parse_windows_analysis
                        parse_windows_analysis(jset["windows_analysis"])
                        keys.add("jobs.job_codeql_analysis.settings.windows_analysis")
                    if "minimum_codeql_query_level" in jset:
                        from appsec_review.codeql.query_policy import parse_level
                        parse_level(jset["minimum_codeql_query_level"])
                        keys.add("jobs.job_codeql_analysis.settings.minimum_codeql_query_level")
                    if "csharp_source_fallback" in jset:
                        if type(jset["csharp_source_fallback"]) is not bool:
                            raise ValueError(
                                "jobs.job_codeql_analysis.settings.csharp_source_fallback must be a boolean")
                        keys.add("jobs.job_codeql_analysis.settings.csharp_source_fallback")
                    if "csharp_threat_models" in jset:
                        from appsec_review.codeql.query_policy import parse_threat_models
                        parse_threat_models(jset["csharp_threat_models"])
                        keys.add("jobs.job_codeql_analysis.settings.csharp_threat_models")
                    for tk in sorted(set(jset) & _CODEQL_TUNING_INT_KEYS):
                        tv = jset[tk]
                        if type(tv) is not int or tv <= 0:
                            raise ValueError(f"jobs.job_codeql_analysis.settings.{tk} must be a positive integer")
                        keys.add(f"jobs.job_codeql_analysis.settings.{tk}")
                    if "export_queries" in jset:
                        eq = jset["export_queries"]
                        if not isinstance(eq, Mapping) or not eq or (set(eq) - _CODEQL_EXPORT_TUNING_INT_KEYS):
                            raise ValueError(
                                "local exclusions [jobs.job_codeql_analysis.settings.export_queries] rejected keys"
                            )
                        for ek, ev in sorted(eq.items()):
                            if type(ev) is not int or ev <= 0:
                                raise ValueError(f"export_queries.{ek} must be a positive integer")
                            keys.add(f"jobs.job_codeql_analysis.settings.export_queries.{ek}")
                elif job_id == "job_code_graph_index":
                    graph = jset.get("graph") if isinstance(jset, Mapping) and set(jset) == {"graph"} else None
                    if not isinstance(graph, Mapping) or not graph or (set(graph) - _CODE_GRAPH_TUNING_INT_KEYS):
                        raise ValueError(
                            "local exclusions [jobs.job_code_graph_index.settings.graph] may set only "
                            + ", ".join(sorted(_CODE_GRAPH_TUNING_INT_KEYS))
                        )
                    for gk, gv in sorted(graph.items()):
                        if type(gv) is not int or gv <= 0:
                            raise ValueError(f"jobs.job_code_graph_index.settings.graph.{gk} must be a positive integer")
                        keys.add(f"jobs.job_code_graph_index.settings.graph.{gk}")
                elif job_id == "job_independent_review_club":
                    keys |= _host_club_keys(jset)
                elif job_id in _HOST_JOB_LIMIT_KEYS:
                    allowed_limits = _HOST_JOB_LIMIT_KEYS[job_id]
                    if job_id == "job_owasp_control_assessment" and isinstance(jset, Mapping) and "control_groups" in jset:
                        keys.update(_control_group_exclusion_keys(jset["control_groups"]))
                        jset = {key: value for key, value in jset.items() if key != "control_groups"}
                        if not jset:
                            continue
                    if not isinstance(jset, Mapping) or not jset or (set(jset) - allowed_limits):
                        raise ValueError(
                            f"local exclusions [jobs.{job_id}.settings] may set only " + ", ".join(sorted(allowed_limits))
                        )
                    for lk, lv in sorted(jset.items()):
                        if lk == "only_batches":
                            batch_names(lv)
                        elif lk in {"only_controls", "skip_controls"}:
                            control_names(lk, lv)
                        elif lk in {"handler_questions", "network_first", "wider_repeats", "whole_source_lookups"}:
                            if type(lv) is not bool:
                                raise ValueError(f"jobs.{job_id}.settings.{lk} must be Boolean")
                        elif lk == "max_questions":
                            if type(lv) is not int or lv < 0:
                                raise ValueError(f"jobs.{job_id}.settings.{lk} must be 0 or a positive integer")
                        elif lk in {name + end for name in ("macro_facts", "compiled_branches") for end in ("", "_sha256")}:
                            pattern = "(?:[0-9a-f]{64})?" if lk.endswith("_sha256") else "[^\n]*"
                            if not isinstance(lv, str) or not re.fullmatch(pattern, lv) or (
                                    not lk.endswith("_sha256") and not macro_facts_path(lv)):
                                raise ValueError(f"jobs.{job_id}.settings.{lk} must name a file below data/, or its sha256")
                        elif type(lv) is not int or lv <= 0:
                            raise ValueError(f"jobs.{job_id}.settings.{lk} must be a positive integer")
                        keys.add(f"jobs.{job_id}.settings.{lk}")
                elif job_id == "job_program_reachability":
                    if not isinstance(jset, Mapping) or not jset or set(jset) - set(ABOUT_DATABASES) - _PROGRAM_QUERY_LIMIT_KEYS:
                        raise ValueError(f"local exclusions [jobs.{job_id}.settings] may set only "
                                         + ", ".join([*ABOUT_DATABASES, *sorted(_PROGRAM_QUERY_LIMIT_KEYS)]))
                    for lk, lv in jset.items():
                        if lk in ABOUT_DATABASES:
                            ABOUT_DATABASES[lk](lv)
                        elif type(lv) is not int or lv <= 0:
                            raise ValueError(f"jobs.{job_id}.settings.{lk} must be a positive integer")
                        keys.add(f"jobs.{job_id}.settings.{lk}")
                elif job_id == "job_linked_binary_index":
                    if not isinstance(jset, Mapping) or not jset or set(jset) - LINKED_BINARY_SETTINGS:
                        raise ValueError(f"local exclusions [jobs.{job_id}.settings] may set only "
                                         + ", ".join(sorted(LINKED_BINARY_SETTINGS)))
                    for lk, lv in jset.items():
                        if wrong := linked_binary_problem(lk, lv):
                            raise ValueError(wrong)
                        keys.add(f"jobs.{job_id}.settings.{lk}")
                elif job_id == "job_project_build":
                    if (
                        not isinstance(jset, Mapping)
                        or not jset
                        or (set(jset) - {"windows_build_script", "windows_build_scripts"})
                    ):
                        raise ValueError(
                            "local exclusions [jobs.job_project_build.settings] may set only windows_build_script or windows_build_scripts"
                        )
                    if "windows_build_script" in jset:
                        _validate_windows_build_script(jset["windows_build_script"])
                        keys.add("jobs.job_project_build.settings.windows_build_script")
                    if "windows_build_scripts" in jset:
                        wbs_list = jset["windows_build_scripts"]
                        if not isinstance(wbs_list, list) or not wbs_list:
                            raise ValueError("windows_build_scripts must be a non-empty list of tables")
                        for entry in wbs_list:
                            _validate_windows_build_script(entry)
                        keys.add("jobs.job_project_build.settings.windows_build_scripts")
                elif job_id == "job_results_repository_push":
                    _validate_results_repository_push_settings(jset, require_non_empty=True)
                    for k in sorted(jset):
                        keys.add(f"jobs.job_results_repository_push.settings.{k}")
    if not keys:
        raise ValueError("local exclusions document sets no supported exclusion or disposition keys")
    return tuple(sorted(keys))


def _append_unique_strings(existing: list[str], additions: list[str]) -> list[str]:
    merged = list(existing)
    seen = set(merged)
    for item in additions:
        if item not in seen:
            seen.add(item)
            merged.append(item)
    return merged


def _apply_local_exclusions(document: dict[str, Any], exclusions_doc: Mapping[str, Any]) -> None:
    if "risk_exceptions" in exclusions_doc:
        document["risk_exceptions"] = copy.deepcopy(dict(exclusions_doc["risk_exceptions"]))
    if "declared_entry_points" in exclusions_doc:
        document["declared_entry_points"] = copy.deepcopy(dict(exclusions_doc["declared_entry_points"]))
    if "exclusions" in exclusions_doc:
        base_exc = document.setdefault("exclusions", {})
        if not isinstance(base_exc, dict):
            raise ValueError("[exclusions] must be a table")
        exc_in = exclusions_doc["exclusions"]
        if "patterns" in exc_in:
            cur_pats = base_exc.get("patterns", [])
            if not isinstance(cur_pats, list):
                raise ValueError("exclusions.patterns must be a list")
            base_exc["patterns"] = _append_unique_strings(list(cur_pats), list(exc_in["patterns"]))
        if "asset_classes" in exc_in:
            cur_classes = list(base_exc.get("asset_classes", []))
            by_name = {c.get("name"): idx for idx, c in enumerate(cur_classes) if isinstance(c, Mapping)}
            for entry in exc_in["asset_classes"]:
                cloned = copy.deepcopy(dict(entry))
                cname = cloned.get("name")
                if cname in by_name:
                    cur_classes[by_name[cname]] = cloned
                else:
                    by_name[cname] = len(cur_classes)
                    cur_classes.append(cloned)
            base_exc["asset_classes"] = cur_classes
    if "timeouts" in exclusions_doc:
        base_timeouts = document.setdefault("timeouts", {})
        if not isinstance(base_timeouts, dict):
            raise ValueError("[timeouts] must be a table")
        base_timeouts.update(exclusions_doc["timeouts"])
    if "jobs" in exclusions_doc:
        if "jobs" not in document and set(exclusions_doc["jobs"]) <= {"job_results_repository_push"}:
            document["jobs"] = {}
        jobs_doc = document.get("jobs")
        if not isinstance(jobs_doc, dict):
            raise ValueError("[jobs] must be a table")
        for job_id, job_in in exclusions_doc["jobs"].items():
            if job_id == "job_results_repository_push":
                target_job = jobs_doc.setdefault(
                    "job_results_repository_push",
                    {"name": "results_repository_push", "workers": 1},
                )
            else:
                target_job = jobs_doc.get(job_id)
            if not isinstance(target_job, dict):
                raise ValueError(f"local exclusions references unconfigured job: {job_id}")
            if "exclusions" in job_in:
                jexc = target_job.setdefault("exclusions", {})
                if not isinstance(jexc, dict):
                    raise ValueError(f"[jobs.{job_id}.exclusions] must be a table")
                cur_jpats = jexc.get("patterns", [])
                if not isinstance(cur_jpats, list):
                    raise ValueError(f"jobs.{job_id}.exclusions.patterns must be a list")
                jexc["patterns"] = _append_unique_strings(list(cur_jpats), list(job_in["exclusions"]["patterns"]))
            if "settings" in job_in:
                jsettings = target_job.setdefault("settings", {})
                if not isinstance(jsettings, dict):
                    raise ValueError(f"[jobs.{job_id}.settings] must be a table")
                if job_id == "job_inference_security_review":
                    disp = jsettings.setdefault("source_dispositions", {})
                    if not isinstance(disp, dict):
                        raise ValueError("jobs.job_inference_security_review.settings.source_dispositions must be a table")
                    if "club_verification" in job_in["settings"]:
                        jsettings["club_verification"] = {**jsettings.get("club_verification", {}),
                                                          **job_in["settings"]["club_verification"]}
                    for cat, globs in job_in["settings"].get("source_dispositions", {}).items():
                        cur_globs = disp.get(cat, [])
                        if not isinstance(cur_globs, list):
                            raise ValueError(f"source_dispositions.{cat} must be a list")
                        disp[cat] = _append_unique_strings(list(cur_globs), list(globs))
                elif job_id == "job_source_history_analysis":
                    flt = jsettings.setdefault("filters", {})
                    if not isinstance(flt, dict):
                        raise ValueError("jobs.job_source_history_analysis.settings.filters must be a table")
                    for cat, globs in job_in["settings"]["filters"].items():
                        cur_globs = flt.get(cat, [])
                        if not isinstance(cur_globs, list):
                            raise ValueError(f"filters.{cat} must be a list")
                        flt[cat] = _append_unique_strings(list(cur_globs), list(globs))
                elif job_id == "job_codeql_analysis":
                    if "external_databases" in job_in["settings"]:
                        jsettings["external_databases"] = [
                            copy.deepcopy(dict(item)) for item in job_in["settings"]["external_databases"]
                        ]
                    if "windows_analysis" in job_in["settings"]:
                        jsettings["windows_analysis"] = copy.deepcopy(dict(job_in["settings"]["windows_analysis"]))
                    if "minimum_codeql_query_level" in job_in["settings"]:
                        jsettings["minimum_codeql_query_level"] = job_in["settings"]["minimum_codeql_query_level"]
                    if "csharp_source_fallback" in job_in["settings"]:
                        jsettings["csharp_source_fallback"] = job_in["settings"]["csharp_source_fallback"]
                    if "csharp_threat_models" in job_in["settings"]:
                        jsettings["csharp_threat_models"] = list(job_in["settings"]["csharp_threat_models"])
                    for tk in set(job_in["settings"]) & _CODEQL_TUNING_INT_KEYS:
                        jsettings[tk] = job_in["settings"][tk]
                    if "export_queries" in job_in["settings"]:
                        cur_eq = jsettings.setdefault("export_queries", {})
                        if not isinstance(cur_eq, dict):
                            raise ValueError("jobs.job_codeql_analysis.settings.export_queries must be a table")
                        for ek, ev in job_in["settings"]["export_queries"].items():
                            cur_eq[ek] = ev
                elif job_id == "job_code_graph_index":
                    cur_graph = jsettings.setdefault("graph", {})
                    if not isinstance(cur_graph, dict):
                        raise ValueError("jobs.job_code_graph_index.settings.graph must be a table")
                    cur_graph.update(job_in["settings"]["graph"])
                elif job_id == "job_independent_review_club":
                    for part, of_host in job_in["settings"].items():
                        current = jsettings.setdefault(part, {})
                        if not isinstance(current, dict):
                            raise ValueError(f"jobs.job_independent_review_club.settings.{part} must be a table")
                        current.update(copy.deepcopy(dict(of_host)))
                elif job_id in _HOST_JOB_LIMIT_KEYS:
                    late = dict(job_in["settings"])
                    if "control_groups" in late:
                        late["control_groups"] = {**jsettings.get("control_groups", {}), **late["control_groups"]}
                    jsettings.update(late)
                elif job_id == "job_program_reachability":
                    jsettings.update({name: list(value) if name in ABOUT_DATABASES else value for name, value in job_in["settings"].items()})
                elif job_id == "job_linked_binary_index":
                    jsettings.update(copy.deepcopy(dict(job_in["settings"])))
                elif job_id == "job_project_build":
                    if "windows_build_script" in job_in["settings"]:
                        wbs_in = copy.deepcopy(dict(job_in["settings"]["windows_build_script"]))
                        cur_wbs = jsettings.get("windows_build_script")
                        if cur_wbs is None:
                            jsettings["windows_build_script"] = wbs_in
                        elif isinstance(cur_wbs, dict):
                            cur_wbs.update(wbs_in)
                        else:
                            raise ValueError("jobs.job_project_build.settings.windows_build_script must be a table")
                    if "windows_build_scripts" in job_in["settings"]:
                        jsettings["windows_build_scripts"] = [
                            copy.deepcopy(dict(item)) for item in job_in["settings"]["windows_build_scripts"]
                        ]
                elif job_id == "job_results_repository_push":
                    for k, v in job_in["settings"].items():
                        jsettings[k] = copy.deepcopy(v)


def _exclusions_source(path: str | Path, repository_root: Path) -> Path:
    raw = str(path)
    parsed = urlparse(raw)
    windows_path = bool(re.match(r"^[A-Za-z]:[\\/]", raw))
    if parsed.scheme:
        return _config_source(path)
    candidate = Path(path)
    if not candidate.is_absolute() and not windows_path:
        repo_candidate = repository_root / candidate
        if repo_candidate.exists():
            return repo_candidate.resolve(strict=True)
    return candidate.resolve(strict=True)


def _config_source(path: str | Path) -> Path:
    raw = str(path)
    parsed = urlparse(raw)
    windows_path = bool(re.match(r"^[A-Za-z]:[\\/]", raw))
    if parsed.scheme and parsed.scheme != "file" and not windows_path:
        raise ValueError(f"unsupported configuration URI scheme: {parsed.scheme}")
    if parsed.scheme == "file" and not windows_path:
        file_path = unquote(parsed.path)
        if parsed.netloc:
            file_path = f"//{parsed.netloc}{file_path}"
        if len(file_path) >= 3 and file_path[0] == "/" and file_path[2] == ":":
            file_path = file_path[1:]
        return Path(file_path).resolve(strict=True)
    return Path(path).resolve(strict=True)


def load_config(path: str | Path = "appsec-review.toml", *, overlay: str | Path | None = None,
                exclusions: str | Path | None = None,
                profile: str | None = None, compiler_target: str | None = None, collection_only: bool = False,
                no_build: bool = False, cbmc: bool | None = None, esbmc: bool | None = None,
                product: str | None = None,
                host_pins: str | Path | HostPins | None = None,
                _snapshot: Any | None = None, _use_cbmc_env: bool = True) -> AppConfig:
    """Load the explicit (or repository default) configuration, a runtime profile and an optional capacity overlay.

    The profile is ``profile`` when given, otherwise ``APPSEC_REVIEW_PROFILE``, otherwise ``dev``. ``dev``
    uses the recipe as it is; other profiles merge ``profiles/<profile>.toml`` (beside the file) over it, before
    validation, and freezes it as its own hashed layer. Every resolved configuration records
    ``configuration_profile``. Layer order: base, profile, capacity overlay, host image bindings.

    The overlay is ``overlay`` when given, otherwise the local path or file URI named by
    ``APPSEC_REVIEW_CONFIG_OVERLAY`` when that variable is set and non-empty; ``overlay=""``
    explicitly selects no overlay, whatever the variable says. It may set only capacity keys and
    component release ids (see ``overlay_capacity_keys``); it is merged before validation and
    frozen, with its own hash, into the resolved configuration.

    After the host image bindings, a ``build_toolchain`` release that no layer declared defaults to
    the native build profile's bound image id; ``configuration_release_sources`` in the resolved
    configuration records whether each release id was declared or derived and from what.

    ``_use_cbmc_env=False`` ignores both ``APPSEC_REVIEW_CBMC`` and ``APPSEC_REVIEW_ESBMC``.
    """
    source = (_config_source(path) if _snapshot is None else
              Path(_snapshot.manifest["sources"][0]["path"]))
    repository_root = source.parent
    source_bytes = (source.read_bytes() if _snapshot is None else
                    (_snapshot.directory / "appsec-review.toml").read_bytes())
    document = tomllib.loads(source_bytes.decode("utf-8"))
    reject_development(document, "the base configuration")
    if "no_build" in document:
        raise ValueError("no_build selection is determined at launch, not by a base configuration setting")
    if "cbmc_override" in document:
        raise ValueError("cbmc_override selection is determined at launch, not by a base configuration setting")
    if "esbmc_override" in document:
        raise ValueError("esbmc_override selection is determined at launch, not by a base configuration setting")
    if "product" in document:
        raise ValueError("product selection is determined at launch, not by a base configuration setting")
    if "risk_exceptions" in document:
        raise ValueError("risk_exceptions belong in the host's local exclusions file, not in the base configuration")
    if "declared_entry_points" in document:
        raise ValueError(
            "declared_entry_points belong in the host's local exclusions file, not in the base configuration")
    if _snapshot is None:
        effective_product = resolve_product_slug(
            product if product is not None else os.environ.get(PRODUCT_ENVIRONMENT)
        )
    else:
        snap_product = _snapshot.manifest.get("selection", {}).get("product")
        if snap_product is None or snap_product == "":
            snap_product = _snapshot.document.get("product")
        effective_product = resolve_product_slug(snap_product)
    profile_name = resolve_profile_name(profile if _snapshot is None else _snapshot.manifest["selection"]["profile"])
    profile_source: Path | None = None
    profile_sha256: str | None = None
    profile_record: dict[str, Any] = {"name": profile_name, "path": None, "sha256": None, "keys": []}
    if profile_name != DEFAULT_PROFILE:
        if _snapshot is None:
            profile_source = _config_source(repository_root / PROFILE_DIRECTORY / f"{profile_name}.toml")
            profile_bytes = profile_source.read_bytes()
            profile_document = tomllib.loads(profile_bytes.decode("utf-8"))
            profile_sha256 = hashlib.sha256(profile_bytes).hexdigest()
        else:
            record = _snapshot.document["configuration_profile"]
            profile_source = Path(record["path"])
            profile_sha256 = record["sha256"]
            profile_document = copy.deepcopy(record["document"])
        profile_settings, development_tables = split_profile_development(profile_document)
        if development_tables and profile_name not in DEVELOPMENT_PROFILES:
            reject_development(profile_document, f"the non-development profile {profile_name}")
        profile_keys = tuple(sorted((
            *(profile_override_keys(profile_settings) if profile_settings or not development_tables else ()),
            *(f"jobs.{job_id}.development.input_overrides" for job_id in development_tables))))
        if profile_settings:
            _apply_profile(document, profile_settings)
        for job_id, table in development_tables.items():
            if not isinstance(document.get("jobs", {}).get(job_id), dict):
                raise ValueError(f"configuration profile sets jobs.{job_id}.development for an unconfigured job")
            document["jobs"][job_id]["development"] = copy.deepcopy(table)
        profile_record = {"layer": PROFILE_LAYER, "name": profile_name, "path": str(profile_source),
                          "sha256": profile_sha256, "keys": list(profile_keys), "document": profile_document}
    overlay_value = ((overlay or None) if overlay is not None else
                     (os.environ.get(OVERLAY_ENVIRONMENT) or None)) if _snapshot is None else (
                         _snapshot.manifest["selection"].get("overlay"))
    overlay_source: Path | None = None
    overlay_sha256: str | None = None
    overlay_record: dict[str, Any] | None = None
    if overlay_value is not None:
        if _snapshot is None:
            overlay_source = _config_source(overlay_value)
            overlay_bytes = overlay_source.read_bytes()
            overlay_document = tomllib.loads(overlay_bytes.decode("utf-8"))
            overlay_sha256 = hashlib.sha256(overlay_bytes).hexdigest()
        else:
            record = _snapshot.document["configuration_overlay"]
            overlay_source = Path(record["path"])
            overlay_sha256 = record["sha256"]
            overlay_document = copy.deepcopy(record["document"])
        reject_development(overlay_document, "the capacity overlay")
        overlay_keys = overlay_capacity_keys(overlay_document)
        _apply_overlay(document, overlay_document)
        overlay_record = {"layer": OVERLAY_LAYER, "path": str(overlay_source), "sha256": overlay_sha256,
                          "keys": list(overlay_keys), "document": overlay_document}
    exclusions_value = ((exclusions or None) if exclusions is not None else
                        (os.environ.get(EXCLUSIONS_ENVIRONMENT) or None)) if _snapshot is None else (
                            _snapshot.manifest["selection"].get("exclusions")
                            or (_snapshot.document.get("configuration_exclusions") or {}).get("path"))
    exclusions_source: Path | None = None
    exclusions_sha256: str | None = None
    exclusions_record: dict[str, Any] | None = None
    if exclusions_value is not None:
        if _snapshot is None:
            exclusions_source = _exclusions_source(exclusions_value, repository_root)
            exclusions_bytes = exclusions_source.read_bytes()
            exclusions_document = tomllib.loads(exclusions_bytes.decode("utf-8"))
            exclusions_sha256 = hashlib.sha256(exclusions_bytes).hexdigest()
        else:
            record = _snapshot.document["configuration_exclusions"]
            exclusions_source = Path(record["path"])
            exclusions_sha256 = record["sha256"]
            exclusions_document = copy.deepcopy(record["document"])
        reject_development(exclusions_document, "the local exclusions layer")
        exclusions_keys = local_exclusions_keys(exclusions_document)
        _apply_local_exclusions(document, exclusions_document)
        exclusions_record = {"layer": EXCLUSIONS_LAYER, "path": str(exclusions_source),
                             "sha256": exclusions_sha256, "keys": list(exclusions_keys),
                             "document": exclusions_document}
    timeouts = parse_timeouts(document.get("timeouts"))
    vetting = parse_vetting(document.get("vetting"))
    host_disk = parse_host_disk(document.get("host_disk"))
    apply_shared_timeouts(document, timeouts)
    _validate_runtime_job_guards(document)
    if _snapshot is None:
        pins = host_pins if isinstance(host_pins, HostPins) else load_host_pins(repository_root, host_pins)
    else:
        pin_layer = next((layer for layer in _snapshot.manifest["sources"]
                          if layer.get("layer") == HOST_PINS_LAYER), None)
        pins = (HostPins(Path(pin_layer["path"]), (_snapshot.directory / "host-pins.toml").read_bytes())
                if pin_layer is not None else None)
    if _snapshot is not None:
        no_build = bool(
            _snapshot.manifest.get("selection", {}).get("no_build", False)
            or _snapshot.document.get("no_build", False)
        )
    if type(no_build) is not bool:
        raise ValueError("no_build must be a boolean")
    effective_no_build = bool(
        no_build
        or (
            isinstance(document.get("build_capture"), Mapping)
            and document["build_capture"].get("mode") == ProcessingMode.DISABLED.value
        )
    )
    if effective_no_build:
        if isinstance(document.get("build_capture"), dict):
            document["build_capture"]["mode"] = ProcessingMode.DISABLED.value
        jobs_doc = document.get("jobs")
        if isinstance(jobs_doc, dict):
            for build_job_id in ("job_project_build", "job_language_build"):
                bj = jobs_doc.get(build_job_id)
                if isinstance(bj, dict) and isinstance(bj.get("settings"), dict):
                    bjs = bj["settings"]
                    if isinstance(bjs.get("build_capture"), dict) and "mode" in bjs["build_capture"]:
                        bjs["build_capture"]["mode"] = ProcessingMode.DISABLED.value
            lb_job = jobs_doc.get("job_language_build")
            if isinstance(lb_job, dict) and isinstance(lb_job.get("settings"), dict):
                lb_settings = lb_job["settings"]
                lb_settings["compiler_artifact_collection_mode"] = ProcessingMode.DISABLED.value
                if isinstance(lb_settings.get("compiler_artifact_collection_overrides"), dict):
                    lb_settings["compiler_artifact_collection_overrides"] = {
                        str(k): ProcessingMode.DISABLED.value
                        for k in lb_settings["compiler_artifact_collection_overrides"]
                    }
    effective_cbmc_override = _checker_override(
        "cbmc", cbmc, _snapshot, CBMC_ENVIRONMENT if _use_cbmc_env else None)
    if effective_no_build and effective_cbmc_override is True:
        raise ValueError("cannot combine --no-build with --cbmc: CBMC requires captured compile commands")
    if effective_cbmc_override is not None:
        _set_job_enabled(document, "job_cbmc_analysis", effective_cbmc_override)
    # Unlike CBMC, ESBMC may be asked for without captured compile commands: it then only records that it
    # had nothing to check.
    effective_esbmc_override = _checker_override(
        "esbmc", esbmc, _snapshot, ESBMC_ENVIRONMENT if _use_cbmc_env else None)
    collecting = collection_only if _snapshot is None else _snapshot.document.get("collection_only", False)
    if collecting is True:
        # Collection gathers evidence; ESBMC's traces are analysis seeded by scanner findings.
        if esbmc is True:
            raise ValueError("cannot combine --collection-only with --esbmc: collection leaves ESBMC out")
        effective_esbmc_override = None
        _set_job_enabled(document, "job_esbmc_analysis", False)
    elif effective_esbmc_override is not None:
        _set_job_enabled(document, "job_esbmc_analysis", effective_esbmc_override)
    apply_host_pins(document, pins)
    release_sources = _resolve_release_defaults(
        document, pins, overlay_record["document"] if overlay_record is not None else None)
    resolved_document = copy.deepcopy(document)
    if effective_no_build:
        resolved_document["no_build"] = True
    if effective_cbmc_override is not None:
        resolved_document["cbmc_override"] = effective_cbmc_override
    if effective_esbmc_override is not None:
        resolved_document["esbmc_override"] = effective_esbmc_override
    resolved_document[RELEASE_SOURCES_KEY] = release_sources
    selected_compiler = parse_compiler_target(
        ("clang" if compiler_target is None else compiler_target) if _snapshot is None else
        _snapshot.manifest["selection"]["compiler_target"])
    resolved_document["compiler_target"] = selected_compiler.value
    if {"collection_only", "collection_graph"} & document.keys():
        raise ValueError("collection selection is determined at launch, not by a base configuration setting")
    if _snapshot is not None:
        collection_only = _snapshot.document.get("collection_only", False)
    if type(collection_only) is not bool:
        raise ValueError("collection_only must be a boolean")
    if collection_only:
        from .native_dagster import native_execution_requested
        if native_execution_requested() or os.environ.get("APPSEC_REVIEW_SYSTEM"):
            raise ValueError("collection requires a local checkout, not native execution or system acquisition")
        resolved_document["collection_only"] = True
    review_policy = parse_review_policy(document.get("review_policy", {}))
    resolved_document["review_policy"] = review_policy.view()
    resolved_document["configuration_profile"] = profile_record
    if overlay_record is not None:
        resolved_document["configuration_overlay"] = overlay_record
    if exclusions_record is not None:
        resolved_document["configuration_exclusions"] = exclusions_record

    tools_value = document.get("tools", {})
    if not isinstance(tools_value, dict):
        raise ValueError("[tools] must be a table")
    disable_grype = tools_value.get("disable_grype", False)
    if not isinstance(disable_grype, bool):
        raise ValueError("tools.disable_grype must be a Boolean")
    enable_swift = tools_value.get("enable_swift", False)
    if not isinstance(enable_swift, bool):
        raise ValueError("tools.enable_swift must be a Boolean")
    enable_cve_bin_tool = tools_value.get("enable_cve_bin_tool", False)
    if not isinstance(enable_cve_bin_tool, bool):
        raise ValueError("tools.enable_cve_bin_tool must be a Boolean")
    enable_native_advisory_lookup = tools_value.get("enable_native_advisory_lookup", False)
    if not isinstance(enable_native_advisory_lookup, bool):
        raise ValueError("tools.enable_native_advisory_lookup must be a Boolean")
    tool_capabilities = ToolCapabilityConfig(
        disable_grype=disable_grype, enable_swift=enable_swift, enable_cve_bin_tool=enable_cve_bin_tool,
        enable_native_advisory_lookup=enable_native_advisory_lookup)

    build_capture = _build_capture(document.get("build_capture"), field="build_capture")
    binary_decompilation = parse_binary_decompilation(document.get("binary_decompilation"), repository_root)
    if collection_only and binary_decompilation.binaries:
        raise ValueError("collection refuses external binary publications")
    target_acquisition = parse_target_acquisition(document.get("target_acquisition"), repository_root)
    banned_functions = parse_banned_functions(document.get("banned_functions"))
    reporting_value = document.get("reporting", {})
    if not isinstance(reporting_value, dict):
        raise ValueError("[reporting] must be a table")
    allowed_reporting = {"telemetry_report", "efficacy_report"}
    if set(reporting_value) - allowed_reporting:
        raise ValueError("[reporting] has unknown sections: "
                         + ", ".join(sorted(set(reporting_value) - allowed_reporting)))
    telemetry_report = parse_telemetry_report(reporting_value.get("telemetry_report"))
    efficacy_report = parse_efficacy_report(reporting_value.get("efficacy_report"))
    if "reporting" in document:
        resolved_document["reporting"]["telemetry_report"] = telemetry_report.view()
        resolved_document["reporting"]["efficacy_report"] = efficacy_report.view()
    turn_limits = parse_turn_limits(document.get("turn_limits"))
    if "turn_limits" in document:
        resolved_document["turn_limits"] = dict(turn_limits.view())
    capacity = parse_capacity(document.get("capacity"))
    if "capacity" in document:
        resolved_document["capacity"] = capacity.view()
    if "host_disk" in document:
        resolved_document["host_disk"] = host_disk.view()
    if "timeouts" in document:
        resolved_document["timeouts"] = timeouts.view()
    if "vetting" in document:
        resolved_document["vetting"] = vetting.view()
    inference = parse_inference_settings(document.get("inference"))
    if "inference" in document:
        resolved_document["inference"] = inference.view()
    signing = parse_signing(document.get("signing"), repository_root)
    resolved_document["signing"] = signing.view()
    resolved_document["build_capture"]["mode"] = build_capture.mode.value

    runtime_value = document.get("runtime")
    if not isinstance(runtime_value, dict):
        raise ValueError("[runtime] is required")
    raw_runs_dir = runtime_value.get("runs_dir")
    base_runs_dir = _path(repository_root, raw_runs_dir, "runtime.runs_dir")
    if effective_product is not None:
        resolved_document["product"] = effective_product
        if raw_runs_dir == "runs":
            effective_runs_dir = (repository_root / "runs" / effective_product).resolve()
            resolved_document["runtime"]["runs_dir"] = f"runs/{effective_product}"
        elif base_runs_dir.name == effective_product:
            effective_runs_dir = base_runs_dir
        else:
            effective_runs_dir = (base_runs_dir / effective_product).resolve()
            resolved_document["runtime"]["runs_dir"] = (
                f"{str(raw_runs_dir).rstrip('/\\')}/{effective_product}"
            )
    else:
        effective_runs_dir = base_runs_dir
    runtime = RuntimeConfig(
        repository_root=repository_root,
        runs_dir=effective_runs_dir,
        data_dir=_path(repository_root, runtime_value.get("data_dir"), "runtime.data_dir"),
        metadata_dir=_path(
            repository_root,
            runtime_value.get("metadata_dir", "runs/metadata"),
            "runtime.metadata_dir",
        ),
        operation_progress_interval_seconds=_interval_seconds(
            runtime_value.get("operation_progress_interval_seconds"),
            "runtime.operation_progress_interval_seconds", 60.0),
        operation_sample_interval_seconds=_interval_seconds(
            runtime_value.get("operation_sample_interval_seconds"),
            "runtime.operation_sample_interval_seconds", 1.0),
    )
    allowed_metadata_dirs = (
        {runtime.runs_dir / "metadata", runtime.runs_dir.parent / "metadata"}
        if effective_product is not None
        else {runtime.runs_dir / "metadata"}
    )
    if runtime.metadata_dir not in allowed_metadata_dirs:
        raise ValueError("runtime.metadata_dir must be the runs/metadata host metadata area")

    jobs_value = document.get("jobs")
    if not isinstance(jobs_value, dict) or not jobs_value:
        raise ValueError("[jobs] must contain at least one job")
    excluded_globally = global_exclusions(document)
    excluded_assets = asset_class_rules(document)
    inventory_file_bytes = inventory_max_file_bytes(document)
    build_output_policy = parse_build_outputs(document.get("build_outputs"))
    build_workspace_policy = parse_build_workspaces(document.get("build_workspaces"))
    resolved_document.pop("build_workspaces", None)
    resolved_document["build_outputs"] = build_output_policy.view()
    jobs: dict[str, JobConfig] = {}
    for job_id, value in jobs_value.items():
        if not isinstance(value, dict):
            raise ValueError(f"jobs.{job_id} must be a table")
        reject_misplaced(job_id, value)
        schedule_value = value.get("schedule")
        schedule = None
        if schedule_value is not None:
            if not isinstance(schedule_value, dict):
                raise ValueError(f"jobs.{job_id}.schedule must be a table")
            schedule = ScheduleConfig(
                enabled=bool(schedule_value.get("enabled", False)),
                cron=str(schedule_value.get("cron", "")),
                timezone=str(schedule_value.get("timezone", "")),
            )
        settings = value.get("settings", {})
        if not isinstance(settings, dict):
            raise ValueError(f"jobs.{job_id}.settings must be a table")
        settings = copy.deepcopy(settings)
        if "turn_limits" in document:
            turn_limit_defaults = turn_limits.view()
            if job_id == "job_owasp_control_assessment":
                resolved_settings = resolved_document["jobs"][job_id].setdefault("settings", {})
                for tl_key in ("min_requests_per_turn", "max_requests_per_turn"):
                    if tl_key not in settings:
                        settings[tl_key] = turn_limit_defaults[tl_key]
                        resolved_settings[tl_key] = turn_limit_defaults[tl_key]
            elif job_id == "job_inference_security_review" and isinstance(settings.get("budgets"), dict):
                resolved_budgets = (
                    resolved_document["jobs"][job_id].setdefault("settings", {}).setdefault("budgets", {})
                )
                for tl_key in ("min_requests_per_turn", "max_requests_per_turn", "max_window_lines"):
                    if tl_key not in settings["budgets"]:
                        settings["budgets"][tl_key] = turn_limit_defaults[tl_key]
                        resolved_budgets[tl_key] = turn_limit_defaults[tl_key]
            elif job_id in {
                "job_poc_generation", "job_remediation_planning", "job_remediation_validation"
            } and isinstance(settings.get("bounds"), dict):
                resolved_bounds = (
                    resolved_document["jobs"][job_id].setdefault("settings", {}).setdefault("bounds", {})
                )
                for tl_key in ("min_requests_per_turn", "max_requests_per_turn", "max_window_lines"):
                    if tl_key not in settings["bounds"]:
                        settings["bounds"][tl_key] = turn_limit_defaults[tl_key]
                        resolved_bounds[tl_key] = turn_limit_defaults[tl_key]
        if job_id == "job_project_build":
            from .build_selection import parse_build_selection
            typed_settings = parse_build_selection(settings.get("build_selection"))
            settings["build_selection"] = typed_settings.view()
            from .unity import parse_unity_build_settings
            parse_unity_build_settings(settings.get("unity"))
            from .windows_msvc import parse_windows_msvc
            parse_windows_msvc(settings.get("windows_msvc"))
            from .cmake_recipes import parse_cmake_recipe_preference
            parse_cmake_recipe_preference(settings.get("cmake_recipe_preference"))
            from appsec_review.jobs.job_project_build.repair import parse_build_repair_bounds
            parse_build_repair_bounds(settings.get("repair_bounds"))
            if "windows_build_script" in settings:
                _validate_windows_build_script(settings["windows_build_script"])
        capture_override = settings.get("build_capture")
        if capture_override is not None and job_id not in {"job_project_build", "job_language_build"}:
            raise ValueError(f"jobs.{job_id}.settings.build_capture is not a supported override target")
        resolved_capture = (_build_capture(
            capture_override, base=build_capture,
            field=f"jobs.{job_id}.settings.build_capture")
            if capture_override is not None else build_capture)
        if job_id in {"job_project_build", "job_language_build"}:
            settings["build_capture"] = {
                **(capture_override or {}), "mode": resolved_capture.mode.value}
        steps_value = value.get("steps", {})
        if not isinstance(steps_value, dict):
            raise ValueError(f"jobs.{job_id}.steps must be a table")
        steps: dict[str, StepConfig] = {}
        for step_id, step_value in steps_value.items():
            if not isinstance(step_value, dict):
                raise ValueError(f"jobs.{job_id}.steps.{step_id} must be a table")
            step_settings = step_value.get("settings", {})
            tasks_value = step_value.get("tasks", {})
            if not isinstance(step_settings, dict) or not isinstance(tasks_value, dict):
                raise ValueError(f"jobs.{job_id}.steps.{step_id} settings/tasks must be tables")
            if job_id == "job_third_party_data_sync" and step_id == "grype_db_sync":
                from .grype import GrypeSettings
                step_settings = GrypeSettings.from_mapping(repository_root, step_settings).view(repository_root)
                resolved_document["jobs"][job_id]["steps"][step_id]["settings"] = dict(step_settings)
            tasks: dict[str, TaskConfig] = {}
            for task_id, task_value in tasks_value.items():
                if not isinstance(task_value, dict):
                    raise ValueError(f"jobs.{job_id}.steps.{step_id}.tasks.{task_id} must be a table")
                task_settings = task_value.get("settings", {})
                if not isinstance(task_settings, dict):
                    raise ValueError(
                        f"jobs.{job_id}.steps.{step_id}.tasks.{task_id}.settings must be a table"
                    )
                if (job_id, step_id, task_id) == (cppcheck.JOB_ID, cppcheck.STEP_ID, cppcheck.TASK_ID):
                    # T-5018: validated at load, frozen in the resolved document the run stores.
                    task_settings = cppcheck.parse_cppcheck_profile(task_settings).view()
                    resolved_document["jobs"][job_id]["steps"][step_id]["tasks"][task_id]["settings"] = (
                        dict(task_settings))
                tasks[task_id] = TaskConfig(
                    task_id=task_id,
                    workers=int(task_value.get("workers", 1)),
                    settings=MappingProxyType(dict(task_settings)),
                )
            steps[step_id] = StepConfig(
                step_id=step_id,
                workers=int(step_value.get("workers", 1)),
                settings=MappingProxyType(dict(step_settings)),
                tasks=MappingProxyType(tasks),
            )
        typed_settings: object | None = None
        if job_id == "job_build_environment_analysis":
            typed_settings = parse_bounded_settings(settings, BuildEnvironmentSettings)
        if job_id == "job_target_analysis_plan":
            parse_bounded_settings(settings.get("feedback", {}), PlanningFeedbackSettings)
            parse_proposal_bounds(settings.get("proposal_bounds"))
        if job_id == "job_project_build":
            if settings.get("force_buildability_probe") is not False and "force_buildability_probe" in settings:
                raise ValueError("force_buildability_probe is retired; use a selected build iteration "
                                 "recipe revision instead of an extra project probe")
            if "force_probes" in settings:
                raise ValueError("force_probes is retired; use selected build iteration recipe revisions")
            variants = settings.get("variants", {})
            from appsec_review.jobs.build_topology import VARIANT_FIELDS
            if not isinstance(variants, dict):
                raise ValueError("project build variants must be a table of explicit runtime facts")
            for name, facts in variants.items():
                if (not isinstance(name, str) or not isinstance(facts, dict)
                        or set(facts) - set(VARIANT_FIELDS)
                        or any(not isinstance(value, str) or not value.strip() for value in facts.values())
                        or facts.get("execution_role", "target") not in {"host", "target"}):
                    raise ValueError("project build variants contain invalid runtime facts")
        if job_id == "job_language_build":
            allowed_language_settings = {
                "enabled", "command_timeout_seconds", "output_bytes", "artifact_count_limit", "build_capture",
                "compiler_artifact_collection_mode", "compiler_artifact_collection_overrides",
                "dotnet", "go", "node", "python", "rust", "php", "jvm", "wasm",
            }
            unknown_language_settings = set(settings) - allowed_language_settings
            if unknown_language_settings:
                raise ValueError("jobs.job_language_build.settings has unknown settings: " +
                                 ", ".join(sorted(unknown_language_settings)))
            if "enabled" in settings and type(settings["enabled"]) is not bool:
                raise ValueError("jobs.job_language_build.settings.enabled must be a boolean")
            artifact_mode = _processing_mode(
                settings.get("compiler_artifact_collection_mode", ProcessingMode.REQUIRED.value),
                "jobs.job_language_build.settings.compiler_artifact_collection_mode")
            artifact_overrides_value = settings.get("compiler_artifact_collection_overrides", {})
            if not isinstance(artifact_overrides_value, dict):
                raise ValueError(
                    "jobs.job_language_build.settings.compiler_artifact_collection_overrides must be a table")
            language_targets = {"native", "go", "dotnet", "node", "python", "rust", "php", "java", "wasm"}
            unknown_targets = set(artifact_overrides_value) - language_targets
            if unknown_targets:
                raise ValueError("unknown compiler-artifact override targets: " +
                                 ", ".join(sorted(unknown_targets)))
            artifact_overrides = MappingProxyType({
                str(language): _processing_mode(mode,
                    f"jobs.job_language_build.settings.compiler_artifact_collection_overrides.{language}")
                for language, mode in artifact_overrides_value.items()
            })
            settings["compiler_artifact_collection_mode"] = artifact_mode.value
            settings["compiler_artifact_collection_overrides"] = {
                key: mode.value for key, mode in artifact_overrides.items()}
            go_value = settings.get("go")
            if not isinstance(go_value, dict):
                raise ValueError("jobs.job_language_build.settings.go must be a table")
            python_value = settings.get("python")
            if not isinstance(python_value, dict):
                raise ValueError("jobs.job_language_build.settings.python must be a table")
            node_value = settings.get("node")
            if not isinstance(node_value, dict) or not isinstance(node_value.get("package_managers"), list):
                raise ValueError("jobs.job_language_build.settings.node/package_managers must be tables/arrays")
            rust_value = settings.get("rust")
            if not isinstance(rust_value, dict):
                raise ValueError("jobs.job_language_build.settings.rust must be a table")
            features = rust_value.get("features", [])
            if not isinstance(features, list) or any(not isinstance(value, str) for value in features):
                raise ValueError("Rust features must be a string array")
            target_value = rust_value.get("target")
            if target_value is not None and not isinstance(target_value, str):
                raise ValueError("Rust target must be a string when configured")
            php_value = settings.get("php")
            if not isinstance(php_value, dict):
                raise ValueError("jobs.job_language_build.settings.php must be a table")
            jvm_value = settings.get("jvm")
            if not isinstance(jvm_value, dict) or not isinstance(jvm_value.get("tool_paths"), dict):
                raise ValueError("jobs.job_language_build.settings.jvm/tool_paths must be tables")
            dotnet_value = settings.get("dotnet")
            if not isinstance(dotnet_value, dict):
                raise ValueError("jobs.job_language_build.settings.dotnet must be a table")
            wasm_value = settings.get("wasm")
            if not isinstance(wasm_value, dict):
                raise ValueError("jobs.job_language_build.settings.wasm must be a table")
            producer_values = wasm_value.get("producers")
            if not isinstance(producer_values, dict) or not producer_values:
                raise ValueError("jobs.job_language_build.settings.wasm.producers must be a non-empty table")
            producers: dict[str, WasmProducerSettings] = {}
            for producer_name, producer_value in producer_values.items():
                if not isinstance(producer_value, dict):
                    raise ValueError(f"WebAssembly producer must be a table: {producer_name}")
                families = producer_value.get("families")
                tools = producer_value.get("tools")
                indicators = producer_value.get("indicators")
                if (not isinstance(families, list) or not isinstance(tools, list) or
                        not isinstance(indicators, list) or
                        any(not isinstance(item, str) for item in [*families, *tools, *indicators])):
                    raise ValueError(f"WebAssembly producer arrays are invalid: {producer_name}")
                producers[str(producer_name)] = WasmProducerSettings(
                    tuple(families), tuple(tools), tuple(indicators))
            typed_settings = LanguageBuildSettings(
                command_timeout_seconds=int(settings.get("command_timeout_seconds", 0)),
                output_bytes=int(settings.get("output_bytes", 0)),
                artifact_count_limit=int(settings.get("artifact_count_limit", 0)),
                dotnet=DotnetBuildSettings(
                    require_locked_restore=dotnet_value.get("require_locked_restore") is True,
                    capture_msbuild_diagnostics=dotnet_value.get("capture_msbuild_diagnostics") is True,
                    generated_sources=dotnet_value.get("generated_sources") is True,
                    allow_publish=dotnet_value.get("allow_publish") is True,
                    allow_pack=dotnet_value.get("allow_pack") is True,
                    allow_aot=dotnet_value.get("allow_aot") is True,
                ),
                go=GoBuildSettings(
                    offline=go_value.get("offline") is True,
                    package_catalog=go_value.get("package_catalog") is True,
                    inspect_build_id=go_value.get("inspect_build_id") is True,
                    diagnostic_tail_bytes=int(go_value.get("diagnostic_tail_bytes", -1)),
                ),
                node=NodeBuildSettings(
                    package_managers=tuple(str(value) for value in node_value["package_managers"]),
                    require_lockfile=node_value.get("require_lockfile") is True,
                    network=str(node_value.get("network", "")),
                    lifecycle_scripts=str(node_value.get("lifecycle_scripts", "")),
                    capture_source_maps=node_value.get("capture_source_maps") is True,
                    diagnostic_tail_bytes=int(node_value.get("diagnostic_tail_bytes", -1)),
                ),
                python=PythonBuildSettings(
                    frontend=str(python_value.get("frontend", "")),
                    require_locked_dependencies=python_value.get("require_locked_dependencies") is True,
                    offline=python_value.get("offline") is True,
                    capture_native_tools=python_value.get("capture_native_tools") is True,
                    diagnostic_tail_bytes=int(python_value.get("diagnostic_tail_bytes", -1)),
                ),
                rust=RustBuildSettings(
                    toolchain=str(rust_value.get("toolchain", "")),
                    target=target_value,
                    profile=str(rust_value.get("profile", "")),
                    features=tuple(features),
                    locked=rust_value.get("locked") is True,
                    offline=rust_value.get("offline") is True,
                    capture_linker=rust_value.get("capture_linker") is True,
                    diagnostic_tail_bytes=int(rust_value.get("diagnostic_tail_bytes", -1)),
                ),
                php=PhpBuildSettings(
                    composer_plugins=str(php_value.get("composer_plugins", "")),
                    composer_scripts=str(php_value.get("composer_scripts", "")),
                    require_lockfile=php_value.get("require_lockfile") is True,
                    diagnostic_tail_bytes=int(php_value.get("diagnostic_tail_bytes", -1)),
                ),
                jvm=JvmBuildSettings(
                    trace_bytes=int(jvm_value.get("trace_bytes", 0)),
                    provenance_count_limit=int(jvm_value.get("provenance_count_limit", 0)),
                    diagnostic_tail_bytes=int(jvm_value.get("diagnostic_tail_bytes", 0)),
                    system_paths=MappingProxyType({str(key): str(value)
                                                   for key, value in jvm_value["system_paths"].items()}),
                    tool_paths=MappingProxyType({str(key): str(value)
                                                  for key, value in jvm_value["tool_paths"].items()}),
                ),
                wasm=WasmBuildSettings(
                    command_timeout_seconds=int(settings.get("command_timeout_seconds", 0)),
                    stream_limit_bytes=int(settings.get("output_bytes", 0)),
                    artifact_count_limit=int(settings.get("artifact_count_limit", 0)),
                    workspace_file_limit=int(wasm_value.get("workspace_file_limit", 0)),
                    producers=MappingProxyType(producers),
                ),
                compiler_artifact_collection_mode=artifact_mode,
                compiler_artifact_collection_overrides=artifact_overrides,
            )
        elif job_id == "job_target_catalog":
            required = {"max_document_files", "max_document_file_bytes", "max_document_records"}
            optional = {"max_document_chunk_lines", "max_document_chunk_bytes",
                        "max_document_parse_depth", "max_document_parse_nodes"}
            if not required <= set(settings) or set(settings) - required - optional:
                raise ValueError("jobs.job_target_catalog.settings must define document collection bounds")
            typed_settings = TargetDocumentSettings(
                max_files=int(settings["max_document_files"]),
                max_file_bytes=int(settings["max_document_file_bytes"]),
                max_records=int(settings["max_document_records"]),
                **{key.replace("max_document_", "max_", 1): settings[key]
                   for key in optional if key in settings},
            )
        elif job_id == "job_document_issue_analysis":
            required = {"max_source_files", "max_source_file_bytes"}
            optional = {
                "max_comments_per_file", "max_comment_bytes",
                "max_prose_records", "max_prose_bytes", "max_issue_records",
            }
            if not required <= set(settings) or set(settings) - required - optional:
                raise ValueError("jobs.job_document_issue_analysis.settings must define source bounds")
            typed_settings = DocumentIssueSettings(
                max_source_files=settings["max_source_files"],
                max_source_file_bytes=settings["max_source_file_bytes"],
                **{key: settings[key] for key in optional if key in settings},
            )
        elif job_id == "job_cpp_compiled_analysis":
            typed_settings = CppCompiledAnalysisSettings(lane=str(settings.get("lane", "")))
        elif job_id == "job_cpp_symbol_index":
            from appsec_review.jobs.job_cpp_symbol_index.settings import CppSymbolIndexSettings
            typed_settings = CppSymbolIndexSettings.from_mapping(settings)
        elif job_id == "job_memory_introspection":
            from appsec_review.jobs.job_memory_introspection.settings import MemoryIntrospectionSettings
            typed_settings = MemoryIntrospectionSettings.from_mapping(settings)
        elif job_id == "job_codeql_analysis":
            from .codeql import parse_codeql_settings
            if "external_databases" in settings:
                _validate_codeql_external_databases(settings["external_databases"])
            try:
                typed_settings = parse_codeql_settings(settings)
            except ValueError as exc:
                if (
                    "external_databases" in settings
                    and str(exc) == "jobs.job_codeql_analysis.settings has unknown settings: external_databases"
                ):
                    typed_settings = parse_codeql_settings(
                        {k: v for k, v in settings.items() if k != "external_databases"}
                    )
                else:
                    raise
            settings["execution_mode"] = typed_settings.execution_mode.value
            for language, language_settings in typed_settings.languages.items():
                settings["languages"][language]["mode"] = language_settings.mode.value
        elif job_id == "job_cbmc_analysis":
            from .cbmc import CbmcSettings
            typed_settings = CbmcSettings.from_mapping(settings)
        elif job_id == "job_esbmc_analysis":
            from .esbmc import EsbmcSettings
            typed_settings = EsbmcSettings.from_mapping(settings)
        elif job_id == "job_lean_formalization":
            from appsec_review.lean.contracts import LeanFormalizationSettings
            typed_settings = LeanFormalizationSettings.from_mapping(settings)
        elif job_id == "job_lean_history":
            from appsec_review.lean.history import HistorySettings
            typed_settings = HistorySettings.from_mapping(settings)
        elif job_id == "job_lean_claim_intake":
            from appsec_review.lean.claim_intake_settings import LeanClaimIntakeSettings
            typed_settings = LeanClaimIntakeSettings.from_mapping(settings)
        elif job_id == "job_lean_model_generation":
            from appsec_review.jobs.job_lean_model_generation.settings import ModelGenerationSettings
            typed_settings = ModelGenerationSettings.from_mapping(settings)
        elif job_id == "job_lean_statement_check":
            from appsec_review.jobs.job_lean_statement_check.settings import StatementCheckSettings
            typed_settings = StatementCheckSettings.from_mapping(settings)
        elif job_id == "job_lean_correspondence":
            from appsec_review.jobs.job_lean_correspondence.settings import CorrespondenceSettings
            typed_settings = CorrespondenceSettings.from_mapping(settings)
        elif job_id == "job_lean_coverage_indexing":
            from appsec_review.jobs.job_lean_coverage_indexing.settings import CoverageIndexSettings
            typed_settings = CoverageIndexSettings.from_mapping(settings)
        elif job_id == "job_lean_proposition_freeze":
            from appsec_review.jobs.job_lean_proposition_freeze.settings import PropositionFreezeSettings
            typed_settings = PropositionFreezeSettings.from_mapping(settings)
        elif job_id == "job_lean_fact_proof":
            from appsec_review.jobs.job_lean_fact_proof.settings import FactProofSettings
            typed_settings = FactProofSettings.from_mapping(settings)
        elif job_id == "job_lean_determination":
            from appsec_review.jobs.job_lean_determination.settings import DeterminationSettings
            typed_settings = DeterminationSettings.from_mapping(settings)
        elif job_id == "job_lean_round_record":
            from appsec_review.jobs.job_lean_round_record.settings import RoundRecordSettings
            typed_settings = RoundRecordSettings.from_mapping(settings)
        elif job_id == "job_lean_finding_verification":
            from appsec_review.lean.contracts import LeanFindingVerificationSettings
            typed_settings = LeanFindingVerificationSettings.from_mapping(settings)
        elif job_id == "job_source_only_judgment":
            from appsec_review.jobs.job_source_only_judgment.settings import SourceOnlyJudgmentSettings
            typed_settings = SourceOnlyJudgmentSettings.from_mapping(settings)
        elif job_id == "job_independent_review_club":
            from .independent_club import (
                parse_frozen_independent_club_settings,
                parse_independent_club_settings,
            )
            typed_settings = (
                parse_frozen_independent_club_settings(settings)
                if _snapshot is not None
                else parse_independent_club_settings(settings)
            )
        elif job_id == "job_inference_security_review":
            from .inference_review import parse_frozen_inference_review_settings, parse_inference_review_settings
            typed_settings = (parse_frozen_inference_review_settings(settings)
                              if _snapshot is not None else parse_inference_review_settings(settings))
            if (_snapshot is None and settings.get("enabled", True) and vetting.configured and vetting.filters
                    and not typed_settings.first_check.enabled):
                raise ValueError(
                    "jobs.job_inference_security_review.settings.first_check.enabled must be true while [vetting] filters "
                    "issues: without the first check, leads are vetted without a rating and without the reachability step. "
                    "To vet everything, list all five severities in [vetting] and set its reachable_only to false")
        elif job_id == "job_dossier_publication":
            from appsec_review.jobs.job_dossier_publication.settings import DossierPublicationSettings
            typed_settings = DossierPublicationSettings.from_mapping(settings)
        elif job_id == "job_results_repository_push":
            from appsec_review.jobs.job_results_repository_push.settings import ResultsRepositoryPushSettings
            typed_settings = ResultsRepositoryPushSettings.from_mapping(settings)
        elif job_id == "job_openvex_export":
            from appsec_review.jobs.job_openvex_export.settings import OpenVexExportSettings
            typed_settings = (OpenVexExportSettings.from_frozen_mapping(settings)
                              if _snapshot is not None else OpenVexExportSettings.from_mapping(settings))
        elif job_id == "job_threat_model_generation":
            typed_settings = parse_threat_model_settings(settings, frozen=_snapshot is not None)
        elif job_id == "job_threat_model_report":
            from appsec_review.jobs.job_threat_model_report.settings import ThreatModelReportSettings
            typed_settings = ThreatModelReportSettings.from_mapping(settings)
        elif job_id == "job_remediation_planning":
            from .remediation import RemediationPlanningSettings
            typed_settings = RemediationPlanningSettings.from_mapping(settings)
        elif job_id == "job_remediation_validation":
            from .remediation import RemediationValidationSettings
            typed_settings = RemediationValidationSettings.from_mapping(settings)
        elif job_id == "job_owasp_control_assessment":
            from .owasp import parse_resolved_settings, parse_settings as parse_owasp_settings
            if _snapshot is not None and "review_flow" not in _snapshot.document["jobs"][job_id]["settings"]:
                # Preserve both the run and job configuration hashes of pre-staged runs.
                typed_settings = parse_resolved_settings(settings, turn_limits=turn_limits)
            else:
                typed_settings = parse_owasp_settings(settings, turn_limits=turn_limits)
                settings["review_flow"] = typed_settings.review_flow.value
        elif job_id == "job_post_build_security_assessment":
            from appsec_review.jobs.job_post_build_security_assessment.assessment import parse_post_build_bounds
            parse_post_build_bounds(settings.get("bounds"))
        elif job_id == "job_review_package_assembly":
            from appsec_review.review_packages import parse_review_package_bounds
            parse_review_package_bounds(settings)
        elif job_id == "job_artifact_indexing":
            from appsec_review.jobs.job_artifact_indexing.job import parse_artifact_indexing_bounds
            parse_artifact_indexing_bounds(settings)
        elif job_id == "job_poc_generation" and settings:
            from appsec_review.jobs.job_poc_generation.settings import PocGenerationSettings
            PocGenerationSettings.from_mapping(settings)
        elif job_id == "job_image_pin_verification":
            from .image_pin_verification import parse_image_pin_verification_settings
            typed_settings = parse_image_pin_verification_settings(settings)
        elif job_id == "job_evidence_collection":
            from .evidence_collection import parse_evidence_collection_settings
            typed_settings = parse_evidence_collection_settings(settings)
        elif job_id == "job_debug_symbol_indexing":
            from .debug_symbols import parse_debug_symbol_settings
            if "compiler_target" in settings:
                raise ValueError("compiler_target is selected at run start, not in job settings")
            settings["compiler_target"] = selected_compiler.value
            settings = parse_debug_symbol_settings(settings)
            typed_settings = MappingProxyType(settings)
        elif job_id == "job_results_repository_push":
            if settings:
                _validate_results_repository_push_settings(settings, require_non_empty=False)
        development = None
        if "development" in value:
            if profile_name not in DEVELOPMENT_PROFILES:
                raise ValueError(f"jobs.{job_id}.development requires an explicitly selected development profile")
            development = parse_job_development(job_id, value["development"])
            resolved_document["jobs"][job_id]["development"] = development.view()
        jobs[job_id] = JobConfig(
            job_id=job_id,
            name=str(value.get("name", "")),
            workers=int(value.get("workers", 1)),
            schedule=schedule,
            settings=MappingProxyType(dict(settings)),
            steps=MappingProxyType(steps),
            typed_settings=typed_settings,
            build_capture=resolved_capture,
            exclusions=job_exclusions(job_id, value, excluded_globally, excluded_assets),
            inventory_max_file_bytes=inventory_file_bytes,
            build_outputs=build_output_policy if job_id in BUILD_OUTPUT_JOBS else None,
            development=development,
            timeouts=timeouts,
            vetting=vetting,
            host_disk=host_disk,
        )
    tagging_job = jobs.get("job_security_tagging")
    if tagging_job is not None:
        # Collation pass (T-5008): one source-disposition table. The tagging job inherits the inference
        # review's T-165 globs unless it names an identical table; the resolved table is frozen with the run.
        from dataclasses import replace as _replace
        from .collation import parse_collation_settings
        review_job = jobs.get("job_inference_security_review")
        inherited = review_job.settings.get("source_dispositions") if review_job is not None else None
        tagging_settings = dict(tagging_job.settings)
        collation_table = dict(tagging_settings.get("collation") or {})
        typed_collation = parse_collation_settings(collation_table, inherited_dispositions=inherited)
        collation_table["source_dispositions"] = {
            key: value for key, value in typed_collation.source_dispositions.record().items() if key != "rule"}
        tagging_settings["collation"] = collation_table
        jobs["job_security_tagging"] = _replace(tagging_job, settings=MappingProxyType(tagging_settings),
                                                typed_settings=typed_collation)
    # First-party scoping (T-5016): the graph producers freeze the review's T-165 disposition table.
    from dataclasses import replace as _replace_scoped
    from .first_party import FIRST_PARTY_SCOPED_JOBS, resolve_job_dispositions
    review_for_scoping = jobs.get("job_inference_security_review")
    inherited_scoping = (review_for_scoping.settings.get("source_dispositions")
                         if review_for_scoping is not None else None)
    for scoped_job_id in FIRST_PARTY_SCOPED_JOBS:
        scoped_job = jobs.get(scoped_job_id)
        if scoped_job is None:
            continue
        scoped_settings = dict(scoped_job.settings)
        scoped_settings["source_dispositions"] = resolve_job_dispositions(
            scoped_job_id, scoped_settings.get("source_dispositions"), inherited_scoping)
        scoped_typed = scoped_job.typed_settings
        if scoped_job_id == "job_codeql_analysis":
            from .codeql import parse_codeql_settings as _parse_codeql_scoped
            try:
                scoped_typed = _parse_codeql_scoped(scoped_settings)
            except ValueError as exc:
                if (
                    "external_databases" in scoped_settings
                    and str(exc) == "jobs.job_codeql_analysis.settings has unknown settings: external_databases"
                ):
                    scoped_typed = _parse_codeql_scoped(
                        {k: v for k, v in scoped_settings.items() if k != "external_databases"}
                    )
                else:
                    raise
        jobs[scoped_job_id] = _replace_scoped(scoped_job, settings=MappingProxyType(scoped_settings),
                                              typed_settings=scoped_typed)
    proj_build_job = jobs.get("job_project_build")
    if proj_build_job is not None:
        from .windows_build_script import parse_windows_build_script, parse_windows_build_scripts
        if "windows_build_script" in proj_build_job.settings:
            parse_windows_build_script(proj_build_job.settings["windows_build_script"], allow_host_paths=True)
        if "windows_build_scripts" in proj_build_job.settings:
            parse_windows_build_scripts(proj_build_job.settings["windows_build_scripts"], allow_host_paths=True)
    results_push_job = jobs.get("job_results_repository_push")
    if results_push_job is not None and results_push_job.settings.get("enabled", False) is True:
        for prerequisite in ("job_final_publication_gate", "job_final_report_publication"):
            if prerequisite not in jobs or jobs[prerequisite].settings.get("enabled", True) is not True:
                raise ValueError(f"enabled job_results_repository_push requires enabled {prerequisite}")
    if "risk_exceptions" in document:
        from dataclasses import replace as _replace_excepted
        accepted_risks = parse_risk_exceptions(document["risk_exceptions"], product=effective_product)
        for excepted_job_id in RISK_EXCEPTION_JOBS:
            if excepted_job_id in jobs:
                jobs[excepted_job_id] = _replace_excepted(
                    jobs[excepted_job_id],
                    risk_exceptions=(accepted_risks.review_part() if excepted_job_id == "job_inference_security_review"
                                     else accepted_risks))
    if "declared_entry_points" in document:
        from dataclasses import replace as _replace_declared
        declared = parse_declared_entry_points(document["declared_entry_points"])
        # An empty list changes nothing in the graph, so its job keeps the identity it has without a list.
        for declared_job_id in (DECLARED_ENTRY_POINT_JOB, *((DECLARED_ENTRY_POINT_GRAPH_JOB,) if declared.entries else ())):
            if declared_job_id in jobs:
                jobs[declared_job_id] = _replace_declared(jobs[declared_job_id], declared_entry_points=declared)
        for reader_job_id in ("job_library_reachability", "job_program_reachability"):
            reader_job = jobs.get(reader_job_id)
            if declared.entries and reader_job is not None and reader_job.settings["enabled"]:
                jobs[reader_job_id] = _replace_declared(reader_job, declared_entry_points=declared)
    openvex_job = jobs.get("job_openvex_export")
    if openvex_job is not None and openvex_job.settings["enabled"]:
        for prerequisite in ("job_final_publication_gate", "job_inference_security_review"):
            if prerequisite not in jobs or jobs[prerequisite].settings.get("enabled", True) is not True:
                raise ValueError(f"enabled job_openvex_export requires enabled {prerequisite}")
    history_job = jobs.get("job_lean_history")
    baseline = jobs.get("job_lean_formalization")
    if (history_job is not None and history_job.settings["enabled"]
            and (baseline is None or not baseline.settings.get("enabled", True))):
        raise ValueError("job_lean_history requires enabled job_lean_formalization")
    correspondence, models = jobs.get("job_lean_correspondence"), jobs.get("job_lean_model_generation")
    if (correspondence is not None and correspondence.settings["enabled"]
            and (models is None or not models.settings["enabled"])):
        raise ValueError("job_lean_correspondence requires enabled job_lean_model_generation")
    round_record = jobs.get("job_lean_round_record")
    if round_record is not None and round_record.settings["enabled"]:
        for prerequisite in ("job_lean_claim_intake", "job_lean_model_generation"):
            if prerequisite not in jobs or not jobs[prerequisite].settings["enabled"]:
                raise ValueError(f"job_lean_round_record requires enabled {prerequisite}")
    validation = jobs.get("job_remediation_validation")
    planning = jobs.get("job_remediation_planning")
    if (validation is not None and validation.settings["enabled"]
            and (planning is None or not planning.settings["enabled"])):
        raise ValueError("job_remediation_validation requires enabled job_remediation_planning")
    codeql_job = jobs.get("job_codeql_analysis")
    if codeql_job is not None:
        # One run-bound seeding definition: CodeQL's export_queries is the source, every other seeded
        # producer receives the same mode, depth and seed limit (docs/architecture/seeded-neighborhoods.md).
        from dataclasses import replace
        from .seeding import SEEDED_JOB_BOUNDS, resolve_seeded_settings
        for seeded_job_id in SEEDED_JOB_BOUNDS:
            seeded_job = jobs.get(seeded_job_id)
            if seeded_job is not None:
                jobs[seeded_job_id] = replace(seeded_job, settings=MappingProxyType(resolve_seeded_settings(
                    seeded_job_id, seeded_job.settings, codeql_job.typed_settings.export_queries)))
    orchestration = document.get("orchestration", {})
    if not isinstance(orchestration, dict):
        raise ValueError("[orchestration] must be a table")
    dagster_value = orchestration.get("dagster", {})
    if not isinstance(dagster_value, dict):
        raise ValueError("[orchestration.dagster] must be a table")
    pools = dagster_value.get("pools", {})
    if not isinstance(pools, dict):
        raise ValueError("[orchestration.dagster.pools] must be a table")
    resolved_document["runtime"]["metadata_dir"] = str(
        document["runtime"].get("metadata_dir", "runs/metadata"))
    snap_runtime = _snapshot.document.get("runtime", {}) if _snapshot is not None else None
    if snap_runtime is None or "operation_progress_interval_seconds" in snap_runtime:
        resolved_document["runtime"]["operation_progress_interval_seconds"] = (
            runtime.operation_progress_interval_seconds)
    if snap_runtime is None or "operation_sample_interval_seconds" in snap_runtime:
        resolved_document["runtime"]["operation_sample_interval_seconds"] = (
            runtime.operation_sample_interval_seconds)
    resolved_document.setdefault("tools", {})["disable_grype"] = tool_capabilities.disable_grype
    resolved_document["tools"]["enable_swift"] = tool_capabilities.enable_swift
    resolved_document["tools"]["enable_cve_bin_tool"] = tool_capabilities.enable_cve_bin_tool
    resolved_document["tools"]["enable_native_advisory_lookup"] = tool_capabilities.enable_native_advisory_lookup
    for job_id, job in jobs.items():
        resolved_document["jobs"][job_id]["settings"] = copy.deepcopy(dict(job.settings))
    pending = {job_id: jobs.pop(job_id) for job_id in sorted(PENDING_JOBS & set(jobs))}
    if pending:
        resolved_document["pending_jobs"] = {
            job_id: resolved_document["jobs"].pop(job_id) for job_id in pending}
    collection_graph = None
    if collection_only:
        from appsec_review.orchestration.topology import wave1_dependencies
        if "defensive_evidence_arm" in resolved_document:
            raise ValueError("collection and comparison are separate launch selections")
        enabled = {name for name, job in jobs.items() if job.settings.get("enabled", True)}
        collection_graph = publication_prefix(wave1_dependencies(enabled) or {}, jobs)
        resolved_document["collection_graph"] = collection_graph
    resolved_json = (json.dumps(resolved_document, sort_keys=True, separators=(",", ":"),
                                ensure_ascii=False) + "\n").encode("utf-8")
    if _snapshot is not None and hashlib.sha256(resolved_json).hexdigest() != _snapshot.sha256:
        raise ValueError("immutable configuration no longer resolves under the current parser")
    return AppConfig(
        source_path=source,
        source_sha256=hashlib.sha256(source_bytes).hexdigest(),
        resolved_json=resolved_json,
        resolved_sha256=hashlib.sha256(resolved_json).hexdigest(),
        runtime=runtime,
        build_capture=build_capture,
        build_workspaces=build_workspace_policy,
        jobs=MappingProxyType(jobs),
        dagster=DagsterConfig(executor=str(dagster_value.get("executor", "multiprocess")),
                              max_concurrent=int(dagster_value.get("max_concurrent", 8)),
                              pool_limits=MappingProxyType({str(key): int(value) for key, value in pools.items()})),
        tools=tool_capabilities,
        pending_jobs=MappingProxyType(pending),
        overlay_path=overlay_source,
        overlay_sha256=overlay_sha256,
        exclusions_path=exclusions_source,
        exclusions_sha256=exclusions_sha256,
        profile=profile_name,
        profile_path=profile_source,
        profile_sha256=profile_sha256,
        binary_decompilation=binary_decompilation,
        target_acquisition=target_acquisition,
        banned_functions=banned_functions,
        review_policy=review_policy,
        collection_only=collection_only,
        collection_graph=MappingProxyType(collection_graph) if collection_graph is not None else None,
        compiler_target=selected_compiler,
        no_build=effective_no_build,
        cbmc_override=effective_cbmc_override,
        esbmc_override=effective_esbmc_override,
        product=effective_product,
        telemetry_report=telemetry_report,
        efficacy_report=efficacy_report,
        signing=signing,
        turn_limits=turn_limits,
        capacity=capacity,
        host_disk=host_disk,
        timeouts=timeouts,
        vetting=vetting,
        inference=inference,
        host_pins=pins,
    )
