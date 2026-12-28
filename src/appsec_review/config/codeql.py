from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from pathlib import PurePosixPath
import re
from types import MappingProxyType
from typing import Any

from .assurance import ComponentReleases
from .windows_build_script import FORBIDDEN_DOCKER_NETWORKS
from appsec_review.review.dispositions import SourceDispositions


_SHA = re.compile(r"^[0-9a-f]{64}$")
_IMAGE = re.compile(r"^sha256:[0-9a-f]{64}$")
_LANGUAGES = {"cpp", "go", "java", "csharp", "javascript", "python", "ruby", "rust", "actions"}
_LEGACY_MODES = {"manual": "build", "none": "source"}


class CodeQLExecutionMode(str, Enum):
    BUILD = "build"
    SOURCE = "source"
    AUTO = "auto"
    DISABLED = "disabled"


def _execution_mode(value: object, field: str, *, legacy: bool = False) -> CodeQLExecutionMode:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be one of: build, source, auto, disabled")
    normalized = _LEGACY_MODES.get(value, value) if legacy else value
    try:
        return CodeQLExecutionMode(normalized)
    except ValueError as exc:
        raise ValueError(f"{field} must be one of: build, source, auto, disabled") from exc


def _strict_bool(value: object, field: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{field} must be a Boolean")
    return value


@dataclass(frozen=True, slots=True)
class CodeQLPackQuerySettings:
    query_id: str
    query_suite: str
    query_suite_sha256: str

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", self.query_id):
            raise ValueError("CodeQL pack query id is invalid")
        suite = PurePosixPath(self.query_suite)
        if suite.is_absolute() or ".." in suite.parts or suite.suffix != ".qls":
            raise ValueError("CodeQL pack query suite is invalid")
        if not _SHA.fullmatch(self.query_suite_sha256):
            raise ValueError("CodeQL pack query suite identity is invalid")


@dataclass(frozen=True, slots=True)
class CodeQLCustomQuerySettings:
    query_id: str
    root: str
    query_pack: str
    query_pack_version: str
    query_suite: str
    query_suite_sha256: str
    query_pack_sha256: str
    query_lock_sha256: str
    tree_sha256: str
    file_count: int

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", self.query_id):
            raise ValueError("CodeQL custom query id is invalid")
        root = PurePosixPath(self.root)
        if (not root.is_absolute() or root.parts[:4] != ("/", "opt", "codeql", "custom-queries") or
                ".." in root.parts):
            raise ValueError("CodeQL custom query root is invalid")
        if not re.fullmatch(r"codeql/[a-z0-9-]+", self.query_pack):
            raise ValueError("CodeQL custom query pack name is invalid")
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", self.query_pack_version):
            raise ValueError("CodeQL custom query pack version is invalid")
        suite = PurePosixPath(self.query_suite)
        if suite.is_absolute() or ".." in suite.parts or suite.suffix != ".qls":
            raise ValueError("CodeQL custom query suite is invalid")
        for name, value in (("suite", self.query_suite_sha256),
                            ("pack", self.query_pack_sha256),
                            ("lock", self.query_lock_sha256), ("tree", self.tree_sha256)):
            if not _SHA.fullmatch(value):
                raise ValueError(f"CodeQL custom query {name} identity is invalid")
        if self.file_count < 1:
            raise ValueError("CodeQL custom query pack must contain files")


_EXPORT_RULES_ROOT = ("rules", "codeql-graph-export")
# Languages that may carry a graph export pack (rules/codeql-graph-export/<language>/). A language is
# enabled only by its export_queries entry, whose hash pins require the pack to exist.
_PREINSTALLED_UNDECLARED = frozenset({"fail", "derive"})
_EXPORT_LANGUAGES = frozenset({"cpp", "java", "javascript", "python", "ruby", "go", "csharp", "rust", "swift"})
EXPORT_MODES = ("seeded", "whole_program")
# Hard ceiling of ``max_seed_depth``: deeper neighborhoods approach the whole program.
SEED_DEPTH_CEILING = 8


def _positive_int(value: object, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{field_name} must be a positive integer")
    return value


@dataclass(frozen=True, slots=True)
class CodeQLExportQuerySettings:
    """One repository-owned, hash-pinned graph export pack; equals ``export_query_packs.<lang>``."""

    query_id: str
    source_path: str
    query_pack: str
    query_pack_version: str
    query_suite: str
    query_suite_sha256: str
    query_pack_sha256: str
    tree_sha256: str
    file_count: int
    columns_path: str
    columns_sha256: str
    catalog_path: str
    catalog_sha256: str

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", self.query_id):
            raise ValueError("CodeQL export query id is invalid")
        for name, value in (("source", self.source_path), ("columns", self.columns_path),
                            ("catalog", self.catalog_path)):
            path = PurePosixPath(value)
            if (path.is_absolute() or ".." in path.parts or
                    path.parts[:2] != _EXPORT_RULES_ROOT or len(path.parts) < 3):
                raise ValueError(f"CodeQL export {name} path must be under rules/codeql-graph-export/")
        if not re.fullmatch(r"appsec-review/[a-z0-9-]+", self.query_pack):
            raise ValueError("CodeQL export query pack name is invalid")
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", self.query_pack_version):
            raise ValueError("CodeQL export query pack version is invalid")
        suite = PurePosixPath(self.query_suite)
        if suite.is_absolute() or ".." in suite.parts or suite.suffix != ".qls":
            raise ValueError("CodeQL export query suite is invalid")
        for name, value in (("suite", self.query_suite_sha256), ("pack", self.query_pack_sha256),
                            ("tree", self.tree_sha256), ("columns", self.columns_sha256),
                            ("catalog", self.catalog_sha256)):
            if not _SHA.fullmatch(value):
                raise ValueError(f"CodeQL export {name} identity is invalid")
        if isinstance(self.file_count, bool) or not isinstance(self.file_count, int) or self.file_count < 1:
            raise ValueError("CodeQL export query pack must contain files")


def _default_export_bounds() -> tuple[int, int, int]:
    from appsec_review.graph.contract import GraphSettings

    defaults = GraphSettings()
    return (defaults.max_facts_per_family_per_scope, defaults.max_export_bytes,
            defaults.export_timeout_seconds)


@dataclass(frozen=True, slots=True)
class CodeQLExportSettings:
    """Bounds of the ``export`` step (``jobs.job_codeql_analysis.settings.export_queries``)."""

    enabled: bool = True
    row_limit: int = field(default_factory=lambda: _default_export_bounds()[0])
    max_bytes: int = field(default_factory=lambda: _default_export_bounds()[1])
    timeout_seconds: int = field(default_factory=lambda: _default_export_bounds()[2])
    mode: str = "seeded"
    seed_depth: int = 3
    max_seed_depth: int = 8
    seed_limit: int = 200
    compile_timeout_seconds: int = 3600
    compile_threads: int = 8
    compile_ram_mb: int = 8192

    def __post_init__(self) -> None:
        _strict_bool(self.enabled, "CodeQL export_queries.enabled")
        for name in ("row_limit", "max_bytes", "timeout_seconds", "seed_limit", "compile_timeout_seconds",
                     "compile_threads", "compile_ram_mb"):
            _positive_int(getattr(self, name), f"CodeQL export_queries.{name}")
        if not isinstance(self.mode, str) or self.mode not in EXPORT_MODES:
            raise ValueError("CodeQL export_queries.mode must be one of: " + ", ".join(EXPORT_MODES))
        for name in ("seed_depth", "max_seed_depth"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"CodeQL export_queries.{name} must be a non-negative integer")
        if self.max_seed_depth > SEED_DEPTH_CEILING:
            raise ValueError(f"CodeQL export_queries.max_seed_depth must not exceed {SEED_DEPTH_CEILING}")
        if self.seed_depth > self.max_seed_depth:
            raise ValueError("CodeQL export_queries.seed_depth must not exceed max_seed_depth")


@dataclass(frozen=True, slots=True)
class CodeQLLanguageSettings:
    enabled: bool
    mode: CodeQLExecutionMode
    platform: str
    extractor_tree_sha256: str
    extractor_file_count: int
    query_pack: str
    query_pack_version: str
    query_suite: str
    query_suite_sha256: str
    query_pack_sha256: str
    query_lock_sha256: str
    source_languages: tuple[str, ...]
    prerequisites: tuple[str, ...]
    additional_queries: tuple[CodeQLPackQuerySettings, ...]
    custom_queries: tuple[CodeQLCustomQuerySettings, ...]
    export_queries: tuple[CodeQLExportQuerySettings, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.mode, CodeQLExecutionMode):
            raise ValueError("CodeQL language mode is invalid")
        if self.enabled == (self.mode is CodeQLExecutionMode.DISABLED):
            raise ValueError("CodeQL language enabled and mode settings conflict")
        if self.platform != "linux-x86_64" or self.extractor_file_count < 1:
            raise ValueError("CodeQL language platform or extractor count is invalid")
        for name, value in (("extractor", self.extractor_tree_sha256),
                            ("suite", self.query_suite_sha256),
                            ("pack", self.query_pack_sha256), ("lock", self.query_lock_sha256)):
            if not _SHA.fullmatch(value):
                raise ValueError(f"CodeQL language {name} identity is invalid")
        if not re.fullmatch(r"codeql/[a-z0-9-]+", self.query_pack):
            raise ValueError("CodeQL query pack name is invalid")
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", self.query_pack_version):
            raise ValueError("CodeQL query pack version is invalid")
        suite = PurePosixPath(self.query_suite)
        if suite.is_absolute() or ".." in suite.parts or suite.suffix != ".qls":
            raise ValueError("CodeQL query suite is invalid")
        if not self.source_languages or any(not value for value in self.source_languages):
            raise ValueError("CodeQL source language coverage is required")
        query_ids = [item.query_id for item in (*self.additional_queries, *self.custom_queries)]
        if len(query_ids) != len(set(query_ids)) or "default" in query_ids:
            raise ValueError("CodeQL custom query ids must be unique and cannot be default")
        if len(self.export_queries) > 1:
            raise ValueError("CodeQL configures at most one graph export pack per language")

    @property
    def runtime_mode(self) -> str | None:
        """Return the existing executor vocabulary when the control is immediately executable."""
        return {CodeQLExecutionMode.BUILD: "manual",
                CodeQLExecutionMode.SOURCE: "none"}.get(self.mode)


@dataclass(frozen=True, slots=True)
class CodeQLPreinstalledRuntime:
    source_image_id: str
    build_image_id: str
    runtime_image_id: str
    runtime_user: str
    codeql_release_id: str
    runner_release_id: str
    runner_source: str = "image"

    def __post_init__(self) -> None:
        for name in ("source_image_id", "build_image_id", "runtime_image_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not _IMAGE.fullmatch(value):
                raise ValueError(f"CodeQL preinstalled runtime {name} must be an immutable image ID")
        if not isinstance(self.runtime_user, str) or not re.fullmatch(
                r"[1-9][0-9]*:[1-9][0-9]*", self.runtime_user):
            raise ValueError("CodeQL preinstalled runtime user must be numeric and non-root")
        ComponentReleases({"codeql": self.codeql_release_id, "codeql_runner": self.runner_release_id})
        if self.runner_source not in ("image", "application"):
            raise ValueError("CodeQL preinstalled runner_source must be image or application")


_EXTERNAL_DB_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")


@dataclass(frozen=True, slots=True)
class ExternalCodeQLDatabase:
    id: str
    language: str
    path: str
    root: str = "."
    source_prefix: str | None = None
    min_compiled_files: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not _EXTERNAL_DB_ID.fullmatch(self.id):
            raise ValueError("CodeQL external database id is invalid")
        if not isinstance(self.language, str) or self.language not in _LANGUAGES:
            raise ValueError("CodeQL external database language is invalid")
        if not isinstance(self.path, str) or not self.path or "\\" in self.path or "\0" in self.path:
            raise ValueError("CodeQL external database path must be a relative POSIX path under data/")
        rel_path = PurePosixPath(self.path)
        raw_parts = self.path.rstrip("/").split("/")
        if (
            rel_path.is_absolute()
            or ".." in rel_path.parts
            or len(rel_path.parts) < 2
            or rel_path.parts[0] != "data"
            or any(part in {"", "."} for part in raw_parts)
        ):
            raise ValueError("CodeQL external database path must be a relative POSIX path under data/")
        if self.path != rel_path.as_posix():
            object.__setattr__(self, "path", rel_path.as_posix())
        if not isinstance(self.root, str) or not self.root or "\\" in self.root or "\0" in self.root:
            raise ValueError("CodeQL external database root is invalid")
        if self.root != ".":
            root_path = PurePosixPath(self.root)
            root_parts = self.root.rstrip("/").split("/")
            if (
                root_path.is_absolute()
                or ".." in root_path.parts
                or any(part in {"", "."} for part in root_parts)
            ):
                raise ValueError("CodeQL external database root is invalid")
            if self.root != root_path.as_posix():
                object.__setattr__(self, "root", root_path.as_posix())
        if self.source_prefix is not None:
            if (
                not isinstance(self.source_prefix, str)
                or not self.source_prefix.strip()
                or "\0" in self.source_prefix
            ):
                raise ValueError("CodeQL external database source_prefix must be a non-empty string")
        if type(self.min_compiled_files) is not int or self.min_compiled_files < 0:
            raise ValueError("CodeQL external database min_compiled_files must be a non-negative integer")


WINDOWS_ANALYSIS_KEYS = frozenset({
    "enabled", "docker_context", "docker_host", "docker_network", "docker_image", "docker_image_id",
    "isolation", "concurrency", "cpu_count", "memory_overhead_mb", "disk_gb",
})
_WINDOWS_ANALYSIS_BOUNDS = MappingProxyType({
    "concurrency": (1, 16), "cpu_count": (0, 64), "memory_overhead_mb": (1024, 65536), "disk_gb": (20, 1024),
})


@dataclass(frozen=True, slots=True)
class CodeQLWindowsAnalysisSettings:
    """Windows container that runs captured and buildless CodeQL scopes in place of the Linux image.

    ``cpu_count`` 0 follows the action's thread count. Container memory is the action's CodeQL RAM
    plus ``memory_overhead_mb``.
    """

    enabled: bool
    docker_image: str
    docker_image_id: str
    docker_network: str
    docker_context: str = ""
    docker_host: str = ""
    isolation: str = "process"
    concurrency: int = 1
    cpu_count: int = 0
    memory_overhead_mb: int = 3072
    disk_gb: int = 120

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool):
            raise ValueError("CodeQL windows_analysis.enabled must be true or false")
        for name in ("docker_image", "docker_image_id", "docker_network", "docker_context", "docker_host",
                     "isolation"):
            if not isinstance(getattr(self, name), str):
                raise ValueError(f"CodeQL windows_analysis.{name} must be a string")
        if not re.fullmatch(r"[a-z0-9][A-Za-z0-9._/:-]{0,254}", self.docker_image):
            raise ValueError("CodeQL windows_analysis.docker_image must be an image tag")
        if not _IMAGE.fullmatch(self.docker_image_id):
            raise ValueError("CodeQL windows_analysis.docker_image_id must be sha256:<64 hex>")
        if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}", self.docker_network)
                or self.docker_network.lower() in FORBIDDEN_DOCKER_NETWORKS):
            raise ValueError("CodeQL windows_analysis.docker_network must be a private network")
        if self.docker_context and self.docker_host:
            raise ValueError("CodeQL windows_analysis takes docker_context or docker_host, not both")
        if self.docker_context and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}", self.docker_context):
            raise ValueError("CodeQL windows_analysis.docker_context is invalid")
        if self.docker_host and not re.fullmatch(r"(?:tcp|npipe|ssh)://[!-~]{1,250}", self.docker_host):
            raise ValueError("CodeQL windows_analysis.docker_host is invalid")
        if self.isolation not in {"process", "hyperv"}:
            raise ValueError("CodeQL windows_analysis.isolation must be process or hyperv")
        for name, (low, high) in _WINDOWS_ANALYSIS_BOUNDS.items():
            value = getattr(self, name)
            if type(value) is not int or not low <= value <= high:
                raise ValueError(f"CodeQL windows_analysis.{name} must be from {low} to {high}")


def parse_windows_analysis(value: object) -> CodeQLWindowsAnalysisSettings | None:
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise ValueError("CodeQL windows_analysis must be a table")
    unknown = set(value) - WINDOWS_ANALYSIS_KEYS
    if unknown:
        raise ValueError("CodeQL windows_analysis has unknown settings: " + ", ".join(sorted(map(str, unknown))))
    missing = {"enabled", "docker_image", "docker_image_id", "docker_network"} - set(value)
    if missing:
        raise ValueError("CodeQL windows_analysis requires: " + ", ".join(sorted(missing)))
    return CodeQLWindowsAnalysisSettings(**dict(value))


@dataclass(frozen=True, slots=True)
class CodeQLAnalysisSettings:
    enabled: bool
    execution_mode: CodeQLExecutionMode
    source_image_tag: str
    source_image_id: str
    version: str
    commit: str
    cli_sha256: str
    license_sha256: str
    asset_lock_sha256: str
    runtime_user: str
    retention: str
    concurrency: int
    inventory_timeout_seconds: int
    database_timeout_seconds: int
    query_timeout_seconds: int
    output_bytes: int
    database_file_limit: int
    database_bytes_limit: int
    sarif_bytes_limit: int
    result_limit: int
    threads: int
    ram_mb: int
    max_paths: int
    languages: Mapping[str, CodeQLLanguageSettings]
    export_queries: CodeQLExportSettings = field(default_factory=CodeQLExportSettings)
    preinstalled_runtimes: tuple[CodeQLPreinstalledRuntime, ...] = ()
    # T-5016: the review's source dispositions, frozen with the run; query results located in a
    # non-first-party file are counted, not published (the database still compiles the whole unit).
    source_dispositions: SourceDispositions = field(default_factory=SourceDispositions)
    # "fail": an environment without a declaration is an error once any declaration exists.
    # "derive": a wholly undeclared environment uses the bounded derived-image path.
    preinstalled_undeclared: str = "fail"
    external_databases: tuple[ExternalCodeQLDatabase, ...] = ()
    windows_analysis: CodeQLWindowsAnalysisSettings | None = None
    # Rules rated below this level are not run; the same default as query_policy.DEFAULT_LEVEL.
    minimum_codeql_query_level: str = "HIGH"
    # C# files without a usable build get one explicit source-only (build-mode none) scope.
    csharp_source_fallback: bool = True
    # Local input that C# queries treat as untrusted besides remote input, by CodeQL's names.
    csharp_threat_models: tuple[str, ...] = ("file",)

    @property
    def export_timeout_seconds(self) -> int:
        """Timeout of the runner ``export`` action (read by ``codeql.runtime.action_timeout``)."""
        return self.export_queries.timeout_seconds

    @property
    def compile_timeout_seconds(self) -> int:
        """Timeout of the runner ``compile`` action, which warms the persistent compile cache."""
        return self.export_queries.compile_timeout_seconds

    @property
    def compile_threads(self) -> int:
        return self.export_queries.compile_threads

    @property
    def compile_ram_mb(self) -> int:
        return self.export_queries.compile_ram_mb

    def __post_init__(self) -> None:
        if self.enabled == (self.execution_mode is CodeQLExecutionMode.DISABLED):
            raise ValueError("CodeQL enabled and execution_mode settings conflict")
        if not self.source_image_tag or any(char.isspace() for char in self.source_image_tag):
            raise ValueError("CodeQL runtime enablement or source image tag is invalid")
        if not _IMAGE.fullmatch(self.source_image_id) or not re.fullmatch(r"[0-9a-f]{40}", self.commit):
            raise ValueError("CodeQL source image or commit identity is invalid")
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){2}", self.version):
            raise ValueError("CodeQL version is invalid")
        for name, value in (("cli", self.cli_sha256), ("license", self.license_sha256),
                            ("asset lock", self.asset_lock_sha256)):
            if not _SHA.fullmatch(value):
                raise ValueError(f"CodeQL {name} identity is invalid")
        if not re.fullmatch(r"[1-9][0-9]*:[1-9][0-9]*", self.runtime_user):
            raise ValueError("CodeQL runtime user must be numeric and non-root")
        if self.retention != "run-owned":
            raise ValueError("CodeQL database retention must remain run-owned")
        limits = (self.concurrency, self.inventory_timeout_seconds, self.database_timeout_seconds,
                  self.query_timeout_seconds, self.output_bytes, self.sarif_bytes_limit,
                  self.result_limit, self.threads, self.ram_mb, self.max_paths)
        if (min(limits) < 1 or self.database_file_limit < 0 or self.database_bytes_limit < 0
                or self.concurrency > 16 or self.threads > 32 or self.ram_mb < 2048):
            raise ValueError("CodeQL resource and output limits are invalid")
        if set(self.languages) != _LANGUAGES:
            raise ValueError("CodeQL configured language set is incomplete")
        if set(self.languages["java"].source_languages) != {"Java", "Kotlin"}:
            raise ValueError("CodeQL Java configuration must preserve Kotlin coverage")
        if self.languages["csharp"].source_languages != ("C#",):
            raise ValueError("CodeQL C# configuration must not claim VB or F# coverage")
        if "bundled-typescript" not in self.languages["javascript"].prerequisites:
            raise ValueError("CodeQL TypeScript prerequisite is missing")
        if not {"Cargo.toml", "Cargo.lock", "bundled-rust-indexer"}.issubset(
                self.languages["rust"].prerequisites):
            raise ValueError("CodeQL Rust analyzer/Cargo prerequisites are incomplete")
        if not isinstance(self.export_queries, CodeQLExportSettings):
            raise ValueError("CodeQL export_queries settings are invalid")
        exporting = {name for name, language in self.languages.items() if language.export_queries}
        if not exporting <= _EXPORT_LANGUAGES:
            raise ValueError("CodeQL graph export packs exist only for: " + ", ".join(sorted(_EXPORT_LANGUAGES)))
        for name in exporting:
            entry = self.languages[name].export_queries[0]
            if (entry.query_id != f"graph-export-{name}" or entry.query_pack != f"appsec-review/graph-export-{name}"
                    or PurePosixPath(entry.source_path).parts[:3] != (*_EXPORT_RULES_ROOT, name)):
                raise ValueError(f"CodeQL {name} graph export must use its own pack "
                                 f"rules/codeql-graph-export/{name} (graph-export-{name})")
        if (not isinstance(self.preinstalled_runtimes, tuple) or len(self.preinstalled_runtimes) > 128
                or any(not isinstance(item, CodeQLPreinstalledRuntime) for item in self.preinstalled_runtimes)):
            raise ValueError("CodeQL preinstalled_runtimes requires at most 128 typed declarations")
        bindings = set()
        for item in self.preinstalled_runtimes:
            if item.source_image_id != self.source_image_id:
                raise ValueError("CodeQL preinstalled runtime source differs from configured source image")
            binding = (item.build_image_id, item.runtime_user)
            if binding in bindings:
                raise ValueError("CodeQL preinstalled runtime has a duplicate environment/user binding")
            bindings.add(binding)
        if self.preinstalled_undeclared not in _PREINSTALLED_UNDECLARED:
            raise ValueError("CodeQL preinstalled_undeclared must be fail or derive")
        if (
            not isinstance(self.external_databases, tuple)
            or len(self.external_databases) > 64
            or any(not isinstance(item, ExternalCodeQLDatabase) for item in self.external_databases)
        ):
            raise ValueError("CodeQL external_databases requires at most 64 typed declarations")
        if (self.windows_analysis is not None
                and not isinstance(self.windows_analysis, CodeQLWindowsAnalysisSettings)):
            raise ValueError("CodeQL windows_analysis must be typed")
        from appsec_review.codeql.query_policy import parse_level, parse_threat_models
        if parse_level(self.minimum_codeql_query_level) != self.minimum_codeql_query_level:
            raise ValueError("CodeQL minimum_codeql_query_level must be upper case once parsed")
        _strict_bool(self.csharp_source_fallback, "CodeQL csharp_source_fallback")
        if parse_threat_models(self.csharp_threat_models) != self.csharp_threat_models:
            raise ValueError("CodeQL csharp_threat_models must be a sorted tuple")
        seen_external_databases: set[tuple[str, str]] = set()
        for item in self.external_databases:
            ext_key = (item.language, item.id)
            if ext_key in seen_external_databases:
                raise ValueError(
                    f"CodeQL external_databases has a duplicate (language, id) pair: {item.language}/{item.id}"
                )
            seen_external_databases.add(ext_key)


def parse_codeql_settings(value: Mapping[str, Any]) -> CodeQLAnalysisSettings:
    allowed = {
        "enabled", "execution_mode", "source_image_tag", "source_image_id", "version", "commit",
        "cli_sha256", "license_sha256", "asset_lock_sha256", "runtime_user", "retention",
        "concurrency", "inventory_timeout_seconds", "database_timeout_seconds",
        "query_timeout_seconds", "output_bytes", "database_file_limit", "database_bytes_limit",
        "sarif_bytes_limit", "result_limit", "threads", "ram_mb", "max_paths", "languages",
        "export_queries", "preinstalled_runtimes", "preinstalled_undeclared", "source_dispositions",
        "external_databases",
        "windows_analysis", "minimum_codeql_query_level", "csharp_source_fallback",
        "csharp_threat_models",
    }
    unknown = set(value) - allowed
    if unknown:
        raise ValueError("jobs.job_codeql_analysis.settings has unknown settings: " +
                         ", ".join(sorted(unknown)))
    enabled = _strict_bool(value.get("enabled"), "CodeQL enabled")
    execution_mode = _execution_mode(value.get("execution_mode", "auto"),
                                     "CodeQL execution_mode")
    languages_value = value.get("languages")
    if not isinstance(languages_value, Mapping):
        raise ValueError("jobs.job_codeql_analysis.settings.languages must be a table")
    languages: dict[str, CodeQLLanguageSettings] = {}
    for language, raw in languages_value.items():
        if language not in _LANGUAGES:
            raise ValueError(f"unknown CodeQL language override target: {language}")
        if not isinstance(raw, Mapping):
            raise ValueError(f"CodeQL language configuration must be a table: {language}")
        language_allowed = {
            "enabled", "mode", "platform", "extractor_tree_sha256", "extractor_file_count",
            "query_pack", "query_pack_version", "query_suite", "query_suite_sha256",
            "query_pack_sha256", "query_lock_sha256", "source_languages", "prerequisites",
            "additional_queries", "custom_queries", "export_queries",
        }
        language_unknown = set(raw) - language_allowed
        if language_unknown:
            raise ValueError(f"CodeQL language {language} has unknown settings: " +
                             ", ".join(sorted(language_unknown)))
        custom_value = raw.get("custom_queries", [])
        additional_value = raw.get("additional_queries", [])
        if not isinstance(additional_value, list) or any(not isinstance(item, Mapping)
                                                         for item in additional_value):
            raise ValueError(f"CodeQL additional queries must be an array of tables: {language}")
        if not isinstance(custom_value, list) or any(not isinstance(item, Mapping)
                                                     for item in custom_value):
            raise ValueError(f"CodeQL custom queries must be an array of tables: {language}")
        custom_queries = tuple(CodeQLCustomQuerySettings(
            query_id=str(item.get("query_id", "")), root=str(item.get("root", "")),
            query_pack=str(item.get("query_pack", "")),
            query_pack_version=str(item.get("query_pack_version", "")),
            query_suite=str(item.get("query_suite", "")),
            query_suite_sha256=str(item.get("query_suite_sha256", "")),
            query_pack_sha256=str(item.get("query_pack_sha256", "")),
            query_lock_sha256=str(item.get("query_lock_sha256", "")),
            tree_sha256=str(item.get("tree_sha256", "")),
            file_count=int(item.get("file_count", 0)),
        ) for item in custom_value)
        export_value = raw.get("export_queries", [])
        if not isinstance(export_value, list) or any(not isinstance(item, Mapping)
                                                     for item in export_value):
            raise ValueError(f"CodeQL export queries must be an array of tables: {language}")
        export_queries = tuple(_export_query(item, language) for item in export_value)
        additional_queries = tuple(CodeQLPackQuerySettings(
            query_id=str(item.get("query_id", "")), query_suite=str(item.get("query_suite", "")),
            query_suite_sha256=str(item.get("query_suite_sha256", "")),
        ) for item in additional_value)
        languages[str(language)] = CodeQLLanguageSettings(
            enabled=_strict_bool(raw.get("enabled"), f"CodeQL {language}.enabled"),
            mode=_execution_mode(raw.get("mode", execution_mode.value),
                                 f"CodeQL {language}.mode", legacy=True),
            platform=str(raw.get("platform", "")),
            extractor_tree_sha256=str(raw.get("extractor_tree_sha256", "")),
            extractor_file_count=int(raw.get("extractor_file_count", 0)),
            query_pack=str(raw.get("query_pack", "")),
            query_pack_version=str(raw.get("query_pack_version", "")),
            query_suite=str(raw.get("query_suite", "")),
            query_suite_sha256=str(raw.get("query_suite_sha256", "")),
            query_pack_sha256=str(raw.get("query_pack_sha256", "")),
            query_lock_sha256=str(raw.get("query_lock_sha256", "")),
            source_languages=tuple(str(item) for item in raw.get("source_languages", ())),
            prerequisites=tuple(str(item) for item in raw.get("prerequisites", ())),
            additional_queries=additional_queries,
            custom_queries=custom_queries,
            export_queries=export_queries,
        )
    return CodeQLAnalysisSettings(
        enabled=enabled,
        execution_mode=execution_mode,
        source_image_tag=str(value.get("source_image_tag", "")),
        source_image_id=str(value.get("source_image_id", "")), version=str(value.get("version", "")),
        commit=str(value.get("commit", "")), cli_sha256=str(value.get("cli_sha256", "")),
        license_sha256=str(value.get("license_sha256", "")),
        asset_lock_sha256=str(value.get("asset_lock_sha256", "")),
        source_dispositions=SourceDispositions.from_mapping(
            value.get("source_dispositions"), "jobs.job_codeql_analysis.settings.source_dispositions"),
        runtime_user=str(value.get("runtime_user", "")), retention=str(value.get("retention", "")),
        concurrency=int(value.get("concurrency", 0)),
        inventory_timeout_seconds=int(value.get("inventory_timeout_seconds", 0)),
        database_timeout_seconds=int(value.get("database_timeout_seconds", 0)),
        query_timeout_seconds=int(value.get("query_timeout_seconds", 0)),
        output_bytes=int(value.get("output_bytes", 0)),
        database_file_limit=int(value.get("database_file_limit", 0)),
        database_bytes_limit=int(value.get("database_bytes_limit", 0)),
        sarif_bytes_limit=int(value.get("sarif_bytes_limit", 0)),
        result_limit=int(value.get("result_limit", 0)), threads=int(value.get("threads", 0)),
        ram_mb=int(value.get("ram_mb", 0)), max_paths=int(value.get("max_paths", 0)),
        languages=MappingProxyType(languages),
        export_queries=_export_settings(value.get("export_queries")),
        preinstalled_runtimes=_preinstalled_runtimes(value.get("preinstalled_runtimes", [])),
        preinstalled_undeclared=_preinstalled_undeclared(value.get("preinstalled_undeclared", "fail")),
        external_databases=_external_databases(value.get("external_databases", [])),
        windows_analysis=parse_windows_analysis(value.get("windows_analysis")),
        minimum_codeql_query_level=_minimum_query_level(value.get("minimum_codeql_query_level")),
        csharp_source_fallback=_strict_bool(value.get("csharp_source_fallback", True),
                                            "CodeQL csharp_source_fallback"),
        csharp_threat_models=_threat_models(value.get("csharp_threat_models", ["file"])),
    )


def _minimum_query_level(value: object) -> str:
    from appsec_review.codeql.query_policy import DEFAULT_LEVEL, parse_level
    return DEFAULT_LEVEL if value is None else parse_level(value)


def _threat_models(value: object) -> tuple[str, ...]:
    from appsec_review.codeql.query_policy import parse_threat_models
    return parse_threat_models(value)


def _preinstalled_undeclared(value: object) -> str:
    if not isinstance(value, str) or value not in _PREINSTALLED_UNDECLARED:
        raise ValueError("CodeQL preinstalled_undeclared must be fail or derive")
    return value


def _preinstalled_runtimes(value: object) -> tuple[CodeQLPreinstalledRuntime, ...]:
    if not isinstance(value, list) or len(value) > 128:
        raise ValueError("CodeQL preinstalled_runtimes must be an array of at most 128 tables")
    fields = set(CodeQLPreinstalledRuntime.__dataclass_fields__)
    required = fields - {"runner_source"}
    if any(not isinstance(item, Mapping) or set(item) - fields or required - set(item) for item in value):
        raise ValueError("CodeQL preinstalled runtime fields differ from the closed contract")
    return tuple(CodeQLPreinstalledRuntime(**dict(item)) for item in value)


_EXPORT_QUERY_FIELDS = tuple(CodeQLExportQuerySettings.__dataclass_fields__)


def _export_query(item: Mapping[str, Any], language: str) -> CodeQLExportQuerySettings:
    unknown = set(item) - set(_EXPORT_QUERY_FIELDS)
    missing = set(_EXPORT_QUERY_FIELDS) - set(item)
    if unknown or missing:
        raise ValueError(f"CodeQL {language} export query fields differ from the contract: " +
                         ", ".join(sorted(unknown | missing)))
    values = {name: item[name] for name in _EXPORT_QUERY_FIELDS}
    for name, value in values.items():
        if name == "file_count":
            continue
        if not isinstance(value, str):
            raise ValueError(f"CodeQL {language} export query {name} must be a string")
    return CodeQLExportQuerySettings(**values)


def _export_settings(value: object) -> CodeQLExportSettings:
    if value is None:
        return CodeQLExportSettings()
    if not isinstance(value, Mapping):
        raise ValueError("jobs.job_codeql_analysis.settings.export_queries must be a table")
    unknown = set(value) - set(CodeQLExportSettings.__dataclass_fields__)
    if unknown:
        raise ValueError("jobs.job_codeql_analysis.settings.export_queries has unknown settings: " +
                         ", ".join(sorted(unknown)))
    return CodeQLExportSettings(**dict(value))

def _external_databases(value: object) -> tuple[ExternalCodeQLDatabase, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or len(value) > 64:
        raise ValueError("CodeQL external_databases must be an array of at most 64 tables")
    allowed_fields = {"id", "language", "path", "root", "source_prefix", "min_compiled_files"}
    parsed: list[ExternalCodeQLDatabase] = []
    seen: set[tuple[str, str]] = set()
    for idx, item in enumerate(value):
        if not isinstance(item, Mapping):
            raise ValueError("CodeQL external_databases entries must be tables")
        unknown = set(item) - allowed_fields
        if unknown:
            raise ValueError(
                "CodeQL external_databases entry has unknown settings: "
                + ", ".join(sorted(unknown))
            )
        language = item.get("language")
        path = item.get("path")
        if not isinstance(language, str) or not isinstance(path, str):
            raise ValueError("CodeQL external_databases entry requires string language and path")
        raw_id = item.get("id")
        if raw_id is None and "id" not in item:
            db_id = f"{language}-{idx + 1}"
        elif isinstance(raw_id, str):
            db_id = raw_id
        else:
            raise ValueError("CodeQL external_databases id must be a string")
        raw_root = item.get("root", ".")
        if not isinstance(raw_root, str):
            raise ValueError("CodeQL external_databases root must be a string")
        raw_prefix = item.get("source_prefix")
        if raw_prefix is not None and not isinstance(raw_prefix, str):
            raise ValueError("CodeQL external_databases source_prefix must be a string")
        raw_min_compiled = item.get("min_compiled_files", 0)
        if type(raw_min_compiled) is not int or raw_min_compiled < 0:
            raise ValueError("CodeQL external_databases min_compiled_files must be a non-negative integer")
        entry = ExternalCodeQLDatabase(
            id=db_id,
            language=language,
            path=path,
            root=raw_root,
            source_prefix=raw_prefix,
            min_compiled_files=raw_min_compiled,
        )
        key = (entry.language, entry.id)
        if key in seen:
            raise ValueError(
                f"CodeQL external_databases has a duplicate (language, id) pair: {entry.language}/{entry.id}"
            )
        seen.add(key)
        parsed.append(entry)
    return tuple(parsed)
