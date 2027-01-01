"""Deterministic SAST-blind dissection board and cell capability builder for ``job_independent_review_club``.

Every read goes through ``load_verified_manifest`` and read-only SQLite shards (``mode=ro&immutable=1``,
``PRAGMA query_only=ON``). All ``observations`` shards and ``SAST_PRODUCER_JOBS`` are excluded from the
``IndexSelection`` read view. Untagged first-party components remain on the board; missing dissection
sources remove only that source from ``available_sources`` and emit ``producer-gap/1`` records without
dropping any component. PII metadata stores only entity IDs, closed classification kinds, category slugs,
and resolving source IDs -- never raw personal values or literal target text.
"""
from __future__ import annotations

from collections import Counter, OrderedDict, defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass, field, replace
import hashlib
import hmac
from itertools import accumulate
import json
from pathlib import Path, PurePosixPath
import re
import sqlite3
import threading
from types import MappingProxyType
from typing import Any

from appsec_review.config.limits import ALL, CountLimit, limit_count, parse_count_limit
from appsec_review.debug_symbols.filtering import (
    is_stdlib_or_compiler_symbol,
    is_system_or_builtin_path,
    is_third_party_path,
)
from appsec_review.indexing.compile_facts import FACT_TYPE as COMPILE_FLAGS
from appsec_review.interchange import GapCode, ProducerStatus, producer_gap
from appsec_review.jobs.cataloging import manifest_ecosystem
from appsec_review.jobs.component_ownership import resolve_ownership
from appsec_review.jobs.job_independent_review_club.area_input import AreaInput, by_outside_input, order_gaps
from appsec_review.jobs.job_independent_review_club.area_slices import (
    SLICE_FILE_CHARS,
    AreaSlice,
    Construct,
    is_data_table,
    slice_area,
)
from appsec_review.jobs.job_independent_review_club.message_handlers import MessageHandlers
from appsec_review.jobs.job_independent_review_club.quick_look import LeftOut
from appsec_review.jobs.job_independent_review_club.same_source import FirstCopies, recorded_defines
from appsec_review.jobs.project_sources import ProjectListing, ProjectUnreadable, project_listing
from appsec_review.machine_faults import raise_machine_fault
from appsec_review.retrieval.index import INDEX_NAMES, IndexSelection, load_verified_manifest
from appsec_review.retrieval.source_resolution import read_source_bytes, source_lines, source_native
from appsec_review.reachability.input_routes import Routes
from appsec_review.review.capability import (
    IN_PROCESS_TOOLS,
    SCANNER_BLIND_FORBIDDEN_INDEXES,
    SCANNER_BLIND_FORBIDDEN_TOOLS,
    TOOL_OBSERVATION_PREFIX,
    CellCapability,
    tool_has_granted_index,
)
from appsec_review.review.dispositions import FIRST_PARTY, SourceDispositions
from appsec_review.review.independent_club import (
    AREAS_NOT_CHECKED,
    BOARD_SCHEMA,
    JOB_ID,
    LOGICAL_ID_RE,
    AreaState,
    ComponentBoardItem,
    PiiMetadataRef,
    SelectionProvenance,
    canonical_digest,
)
from appsec_review.review.models import IntegrityError, Role

SAST_PRODUCER_JOBS: frozenset[str] = frozenset({
    "job_evidence_collection",
    "job_codeql_analysis",
    "job_clang_static_analysis",
    "job_cbmc_analysis",
    "job_esbmc_analysis",
    "job_artifact_security_analysis",
})

DISSECTION_TOOLS: tuple[str, ...] = (
    "coverage",
    "expand",
    "find",
    "list_codeql_databases",
    "query_artifacts",
    "query_build_security",
    "query_call_paths",
    "query_cfg_function",
    "query_change_context",
    "query_ci_configuration",
    "query_code_graph",
    "query_codeql_neighborhood",
    "query_cpg_slice",
    "query_dataset_inventory",
    "query_debug_symbols",
    "query_doc_drift",
    "query_engineering_signals",
    "query_guard_dominators",
    "query_input_routes",
    "query_owasp_gaps",
    "query_precomputed",
    "query_sanitizer_readiness",
    "query_syntax",
    "query_threat_boundaries",
    "read_excerpt",
    "resolve_evidence",
    "search",
    "trace",
)

DISSECTION_INDEXES: tuple[str, ...] = (
    "source",
    "components",
    "build",
    "artifacts",
    "build_security",
    "compiled",
    "analysis",
    "evidence",
    "history",
    "tags",
    "precomputed",
    "inventory",
    "links",
    "documents",
    "graph",
    "debug_symbols",
    "binary",
)

DISSECTION_ENTITY_PREFIXES: tuple[str, ...] = (
    "asr:source_file:",
    "asr:source_span:",
    "asr:symbol:",
    "asr:binary_function:",
    "asr:artifact:",
    "asr:build_artifact:",
    "asr:executable:",
    "asr:library:",
    "asr:object_file:",
    "asr:compile_unit:",
    "asr:ir_entity:",
    "asr:build_action:",
    "asr:component:",
    "asr:document_chunk:",
    "asr:document_record:",
    "asr:precomputed_fact:",
    "asr:change_context_signal:",
    "asr:change:",
    "asr:history_signal:",
    "asr:cfg_function:",
    "asr:cpg_slice:",
    "asr:debug_symbol:",
)

EXPECTED_DISSECTION_SOURCES: tuple[str, ...] = (
    "ast_syntax",
    "code_graph",
    "build_receipts",
    "compiled_ir",
    "debug_symbols",
    "binary_decompilation",
    "artifacts",
    "test_coverage",
    "dfd_flows",
    "behavior_tags",
    "history",
)

BOARD_UNIT_ID = "board.assemble_dissection_board"
EVALUATOR_ROOTS: tuple[str, ...] = ("appsec-multi-vuln-guide", "appsec-review-smoke-guide")
TARGET_GUIDANCE_RE = re.compile(
    r"(?i)(^|/)(agents\.md|claude\.md|gemini\.md|\.cursorrules|\.windsurfrules|\.clinerules|"
    r"copilot-instructions\.md)$|(^|/)\.cursor/rules/|(^|/)\.github/instructions/"
)

_JOB_ID_RE = re.compile(r"^job_[a-z0-9_]+$")
_SCOPE_ID_RE = re.compile(r"^[!-~]{1,256}$")
_SAFE_CATEGORY_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_SAFE_TAG_RE = re.compile(r"^[a-z][a-z0-9-]*:[a-z0-9][a-z0-9.:_-]{0,127}$")
_PII_KINDS = frozenset({"classified_field", "observed_read", "evidenced_movement"})
_SAST_TAG_PREFIXES = (
    "cwe:",
    "cert-c:",
    "cert-cpp:",
    "vuln:",
    "capec:",
    "attack:",
    "gap:",
    "sast:",
    "scanner:",
)
_SAST_PRODUCER_NAMES = frozenset({
    "actionlint",
    "bandit",
    "cbmc",
    "checkov",
    "clang-static-analyzer",
    "clang-tidy",
    "codeql",
    "cppcheck",
    "esbmc",
    "flawfinder",
    "gitleaks",
    "grype",
    "hadolint",
    "infer",
    "kics",
    "osv-scanner",
    "osv_scanner",
    "semgrep",
    "tfsec",
    "trivy",
    "zizmor",
})
_DEFAULT_DISSECTION_DISPOSITIONS = SourceDispositions(
    vendored=(
        "**/third_party/**",
        "**/third-party/**",
        "**/thirdparty/**",
        "**/vendor/**",
        "**/vendors/**",
        "**/vendored/**",
        "**/node_modules/**",
        "**/bower_components/**",
        "**/external/**",
        "**/externals/**",
        "**/extern/**",
    ),
    sdk=("**/sdk/**", "**/sdks/**"),
    generated=(
        "**/generated/**",
        "**/gen/**",
        "*.pb.go",
        "*_pb2.py",
        "*_pb2_grpc.py",
        "*.pb.cc",
        "*.pb.h",
        "*.g.dart",
        "*.designer.cs",
        "*.min.js",
        "*.min.css",
    ),
    test=(
        "**/test/**",
        "**/tests/**",
        "**/spec/**",
        "**/__tests__/**",
        "**/testdata/**",
        "test_*",
        "*_test.*",
        "*.test.*",
        "*.spec.*",
        "*Test.java",
        "*Tests.cs",
    ),
)
_FORBIDDEN_BOARD_TOOLS = frozenset({
    "query_codeql",
    "query_observations",
    "query_sca_reachability",
    "query_hotspots",
    "query_owasp_workbench",
})

if (
    not set(DISSECTION_TOOLS) <= IN_PROCESS_TOOLS
    or set(DISSECTION_TOOLS) & _FORBIDDEN_BOARD_TOOLS
    or any(not tool_has_granted_index(tool, DISSECTION_INDEXES, scanner_blind=True) for tool in DISSECTION_TOOLS)
):
    raise RuntimeError("DISSECTION_TOOLS violates in-process or SAST-blind tool invariants")
if not set(DISSECTION_INDEXES) <= set(INDEX_NAMES) or "observations" in DISSECTION_INDEXES:
    raise RuntimeError("DISSECTION_INDEXES violates index catalog or SAST-blind invariants")


@dataclass(frozen=True, slots=True)
class DissectionBoardScope:
    run_id: str
    target_snapshot: str
    manifest_path: Path
    manifest_sha256: str
    index_selection: IndexSelection
    read_view_sha256: str
    board_items: tuple[ComponentBoardItem, ...]
    withheld_items: tuple[ComponentBoardItem, ...]
    behavior_tag_cloud: Mapping[str, int]
    available_sources: tuple[str, ...]
    missing_sources_by_kind: Mapping[str, int]
    producer_gaps: tuple[dict[str, Any], ...]
    binary_evidence_present: bool
    leaked_sast_fields: tuple[str, ...]
    # First-party files that no area reviews: path, line count (None when unread) and reason.
    skipped_sources: tuple[dict[str, Any], ...] = ()
    # The areas after the last one that ``max_areas_per_run`` admits, in their work order. They aren't on the board.
    omitted_areas: tuple[dict[str, Any], ...] = ()
    # What ``area_input`` knows of every area, also of the omitted ones; empty without an index. Not part of the document.
    known_input: Mapping[str, AreaInput] = field(default_factory=dict, repr=False, compare=False)
    # The areas whose source lines are all in an earlier area, each with that one. ``omitted_areas`` and ``same_source`` have it too.
    same_source_as: Mapping[str, str] = field(default_factory=dict, repr=False, compare=False)
    # What the quick look at the areas over the limit said in short (``quick_look``); None when there was none.
    quick_look: Mapping[str, Any] | None = None

    @property
    def promoted_areas(self) -> int:
        """How many areas at the end of the board are there because of the quick look."""
        return 0 if self.quick_look is None else len(self.quick_look["promoted"])

    def without_promoted_areas(self) -> DissectionBoardScope:
        """This board as it is without the quick look's choice; the same object when that chose nothing."""
        return replace(self, board_items=self.board_items[:-self.promoted_areas]) if self.promoted_areas else self

    @property
    def areas_repeated_over_limit(self) -> int:
        return sum(row.get("status") == _SAME_SOURCE for row in self.omitted_areas)

    @property
    def terminal_status(self) -> ProducerStatus:
        return ProducerStatus.COMPLETED_WITH_GAPS if self.producer_gaps else ProducerStatus.SUCCEEDED

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": BOARD_SCHEMA,
            "run_id": self.run_id,
            "target_snapshot": self.target_snapshot,
            "manifest_path": self.manifest_path.as_posix(),
            "manifest_sha256": self.manifest_sha256,
            "index_selection": {
                "producer_indexes": [list(pair) for pair in self.index_selection.producer_indexes],
                "custody_outputs": [list(pair) for pair in self.index_selection.custody_outputs],
                "sha256": self.index_selection.sha256,
            },
            "read_view_sha256": self.read_view_sha256,
            "board_items": [item.to_dict() for item in self.board_items],
            "withheld_items": [item.to_dict() for item in self.withheld_items],
            "behavior_tag_cloud": dict(sorted(self.behavior_tag_cloud.items())),
            "available_sources": list(self.available_sources),
            "missing_sources_by_kind": dict(sorted(self.missing_sources_by_kind.items())),
            "producer_gaps": [dict(gap) for gap in self.producer_gaps],
            "binary_evidence_present": self.binary_evidence_present,
            "leaked_sast_fields": list(self.leaked_sast_fields),
            "skipped_sources": [dict(row) for row in self.skipped_sources],
            "areas_before_limit": len(self.board_items) + len(self.omitted_areas),
            "omitted_areas": [dict(row) for row in self.omitted_areas],
            **({} if self.quick_look is None else {"quick_look": dict(self.quick_look)}),
        }


@dataclass(slots=True)
class _AreaAccumulator:
    component_id: str
    name: str
    ownership: str
    root: str = "."
    manifest: str | None = None
    ecosystem: str | None = None
    explicit_provenance: SelectionProvenance | None = None
    behavior_tags: set[str] | None = None
    shared_boundaries: set[str] | None = None
    pii_metadata: dict[tuple[str, str, str, str | None], PiiMetadataRef] | None = None
    entity_ids: set[str] | None = None
    graph_scopes: set[str] | None = None
    source_paths: set[str] | None = None
    local_sources: set[str] | None = None

    def __post_init__(self) -> None:
        if self.behavior_tags is None:
            self.behavior_tags = set()
        if self.shared_boundaries is None:
            self.shared_boundaries = set()
        if self.pii_metadata is None:
            self.pii_metadata = {}
        if self.entity_ids is None:
            self.entity_ids = set()
        if self.graph_scopes is None:
            self.graph_scopes = set()
        if self.source_paths is None:
            self.source_paths = set()
        if self.local_sources is None:
            self.local_sources = set()


def _normalize_rel_path(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.replace("\\", "/").strip().strip("/")
    if not cleaned or cleaned == ".":
        return None
    parts = PurePosixPath(cleaned).parts
    if any(part in {"", ".", ".."} for part in parts):
        return None
    return "/".join(parts)


def _normalize_root(value: Any) -> str:
    if not isinstance(value, str):
        return "."
    cleaned = value.replace("\\", "/").strip().strip("/")
    if not cleaned or cleaned == ".":
        return "."
    parts = PurePosixPath(cleaned).parts
    if any(part in {"", ".."} for part in parts):
        return "."
    return "/".join(part for part in parts if part != ".") or "."


def _is_excluded_target_path(path: str | None) -> bool:
    if not path:
        return False
    normalized = path.replace("\\", "/").strip("/")
    if not normalized or normalized == ".":
        return False
    if TARGET_GUIDANCE_RE.search(normalized):
        return True
    lowered_parts = {part.lower() for part in PurePosixPath(normalized).parts}
    return any(root in lowered_parts for root in EVALUATOR_ROOTS)


_TIMELINE_SAFE_AREA_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$")


def _make_area_id(component_id: str) -> str:
    normalized_cid = re.sub(r"[\/]+", ":", component_id).strip(":")
    candidate = f"area:{normalized_cid}" if normalized_cid else "area:component"
    if len(candidate) <= 256 and _TIMELINE_SAFE_AREA_ID_RE.fullmatch(candidate) and ".." not in candidate:
        return candidate
    digest = hashlib.sha256(component_id.encode("utf-8")).hexdigest()[:16]
    safe_prefix = re.sub(r"[^A-Za-z0-9_.:-]+", "-", normalized_cid).replace("..", "-")[:180].strip("-:") or "component"
    return f"area:{safe_prefix}:{digest}"


def _fallback_partition_key(rel_path: str) -> tuple[str, str, str]:
    """Return ``(component_id, display_name, root)`` for an ungrouped first-party source path."""
    parts = PurePosixPath(rel_path).parts
    if len(parts) <= 1:
        return "partition:root", "root", "."
    if len(parts) >= 3:
        sub = f"{parts[0]}/{parts[1]}"
        return f"partition:{sub}", sub, sub
    top = parts[0]
    return f"partition:{top}", top, top


# How an area names the components that could own its files. This is no exposure, so it does not rank an area.
_UNRESOLVED_OWNER = "ownership-unresolved:"
_LISTED_BY = "listed-by:"
_MAX_UNRESOLVED_OWNERS = 16


def _unresolved_partition(
    listed: Sequence[str], shared_root: str, names: Mapping[str, str],
) -> tuple[str, str, str]:
    """``(component_id, display_name, root)`` of the area for a file whose folder names no single owner.

    The one project that lists the file names the area, otherwise the folder that the candidates share does. These
    areas never take the key of another area, so the areas of all other files stay as they are.
    """
    if len(listed) == 1:
        return f"partition:listed-by:{listed[0]}", f"{names[listed[0]]} (by project list)", shared_root
    label = "root" if shared_root == "." else shared_root
    return f"partition:ownership-unresolved:{shared_root}", f"{label} (ownership unresolved)", shared_root


def _part_label(part: AreaSlice) -> str:
    """The files of one item, with their lines where it holds only a part."""
    labels: dict[str, None] = {}
    for path in part.paths:
        ranges = [rng for rng in part.ranges if rng.path == path]
        if ranges:
            labels[f"{PurePosixPath(path).name} lines {ranges[0].start_line}-{ranges[-1].end_line}"] = None
        else:
            labels[PurePosixPath(path).stem] = None
    return "+".join(list(labels)[:3])


def _sanitize_subarea_slug(raw_slug: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_./-]+", "-", raw_slug.strip("/")).strip("-")
    return cleaned or "root"


# Per page of the construct lookup in a turn. The board itself names every function, graph fact and guard.
MAX_AREA_SYMBOLS = 128
# Constants, types and fields are named as examples: the area's source is shown in full anyway. The same holds for
# compiler records, unanchored build actions and build artifacts. What is not named is counted in a producer gap.
MAX_AREA_NON_CALLABLE_SYMBOLS = 16
MAX_AREA_DEBUG_SYMBOLS = 16
MAX_AREA_SHARED_BUILD_ACTIONS = 2
MAX_AREA_ARTIFACTS = 256
_DEBUG_ARTIFACT_PREFIXES: tuple[str, ...] = (
    "asr:build_artifact:",
    "asr:executable:",
    "asr:library:",
    "asr:object_file:",
)
# Tags, graph scopes and boundaries are collected per group of this many files, and an item gets those of the groups it
# holds. How much source an item has is decided by area_slices.
_MAX_STEMS_PER_SLICE = 4
_MAX_SLICE_SOURCE_BYTES = 32_768

_SKIP_NO_CODE = "documentation or static text without code"
_SKIP_DATA_TABLE = "pure data table without a function"
_SKIP_BY_POLICY = "left out by source policy: "
_SAME_SOURCE = "same source lines as an area on the board"
_QUICK_LOOK_ONLY = "quick look only"
_SKIP_OVER_LIMIT = "not checked: all areas with it are over max_areas_per_run, omitted_areas lists them"
_NAMED_PATHS_CHARS = 1_000  # of the files that the gap about the omitted areas names
_REVIEW_GUIDANCE = "review_guidance"

_EXECUTABLE_CODE_EXTS: frozenset[str] = frozenset({
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp",
    ".py", ".pyw", ".pyx", ".go", ".rs",
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".java", ".kt", ".kts", ".scala", ".groovy",
    ".cs", ".fs", ".vb",
    ".php", ".rb", ".pl", ".pm", ".lua", ".swift", ".m", ".mm", ".dart", ".ex", ".exs", ".erl",
    ".sh", ".bash", ".zsh", ".ksh", ".ps1", ".bat", ".cmd",
    ".sql", ".graphql", ".gql", ".proto", ".sol",
})

_IGNORE_OR_FORMAT_DOTFILES: frozenset[str] = frozenset({
    ".gitignore", ".dockerignore", ".helmignore", ".npmignore", ".eslintignore", ".prettierignore",
    ".editorconfig", ".gitattributes", ".gitmodules", ".gitkeep", ".clang-format", ".clang-tidy",
    ".flake8", ".pylintrc", ".prettierrc", ".prettierrc.json", ".prettierrc.yml", ".prettierrc.yaml",
    ".eslintrc", ".browserslistrc", ".nvmrc", ".python-version", ".ruby-version", ".tool-versions",
    ".yamllint", ".markdownlint.json", ".markdownlint.yaml", ".markdownlint.yml",
})

_DEPLOYABLE_OR_BUILD_BASENAMES: frozenset[str] = frozenset({
    "cmakelists.txt", "makefile", "gnumakefile", "dockerfile", "containerfile", "vagrantfile",
    "jenkinsfile", "procfile", "gemfile", "rakefile", "justfile", "build", "build.bazel",
    "workspace", "workspace.bazel", "meson.build", "meson_options.txt", "cargo.toml",
    "pyproject.toml", "package.json", "composer.json", "pom.xml", "build.gradle",
    "build.gradle.kts", "settings.gradle", "go.mod", "requirements.txt", "pipfile",
    "nginx.conf", "caddyfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml",
    "compose.yaml", "chart.yaml", "values.yaml", "serverless.yml", "serverless.yaml",
    "app.yaml", "web.config", "appsettings.json", "host.json", "local.settings.json",
    "vercel.json", "firebase.json",
})

_DEPLOYABLE_OR_BUILD_EXTS: frozenset[str] = frozenset({
    ".tf", ".tfvars", ".hcl", ".bicep", ".dockerfile", ".cmake", ".mk", ".gradle",
    ".csproj", ".sln", ".props", ".targets", ".toml", ".ini", ".conf", ".cfg",
    ".env", ".properties", ".xml", ".plist", ".yml", ".yaml",
})

_BUILD_ACTION_MANIFEST_BASENAMES: frozenset[str] = frozenset({
    "cmakelists.txt", "makefile", "gnumakefile", "meson.build", "meson_options.txt",
    "build", "build.bazel", "workspace", "workspace.bazel", "cargo.toml",
    "pyproject.toml", "package.json", "composer.json", "pom.xml", "build.gradle",
    "build.gradle.kts", "settings.gradle", "go.mod", "justfile", "rakefile",
})

_BUILD_ACTION_MANIFEST_EXTS: frozenset[str] = frozenset({
    ".cmake", ".mk", ".gradle", ".csproj", ".sln", ".props", ".targets",
})


def _extract_build_action_candidate_paths(payload: Mapping[str, Any]) -> tuple[str, ...]:
    candidates: list[str] = []
    for top_key in ("source_file", "path", "manifest", "file"):
        raw_val = payload.get(top_key)
        if isinstance(raw_val, str) and raw_val.strip():
            candidates.append(raw_val.strip())
    raw_points = payload.get("build_points")
    if isinstance(raw_points, (list, tuple)):
        for point in raw_points:
            if not isinstance(point, Mapping):
                continue
            ev = point.get("evidence")
            if isinstance(ev, str) and ev.strip():
                ev_path = ev.strip().split(":", 1)[0].strip()
                if ev_path:
                    candidates.append(ev_path)
            for list_key in ("sources", "headers"):
                items = point.get(list_key)
                if isinstance(items, (list, tuple)):
                    for item in items:
                        if isinstance(item, str) and item.strip():
                            candidates.append(item.strip())
    return tuple(dict.fromkeys(candidates))


def _area_accepts_unanchored_build_action(source_paths: Iterable[str]) -> bool:
    norm_paths = [p for raw in source_paths for p in (_normalize_rel_path(raw),) if p is not None]
    if not norm_paths:
        return True
    for norm_p in norm_paths:
        pp = PurePosixPath(norm_p)
        suffix_lower = pp.suffix.lower()
        name_lower = pp.name.lower()
        if (
            suffix_lower in _EXECUTABLE_CODE_EXTS
            or suffix_lower in _BUILD_ACTION_MANIFEST_EXTS
            or name_lower in _BUILD_ACTION_MANIFEST_BASENAMES
        ):
            return True
    return False

_DOC_OR_STATIC_ASSET_EXTS: frozenset[str] = frozenset({
    ".md", ".markdown", ".rst", ".adoc", ".asciidoc", ".txt", ".ipynb",
    ".jsonl", ".ndjson", ".csv", ".tsv", ".pdf", ".png", ".jpg", ".jpeg",
    ".gif", ".svg", ".ico", ".webp", ".woff", ".woff2", ".ttf", ".eot", ".lock",
})

_DOC_PROSE_STEMS: frozenset[str] = frozenset({
    "license", "copying", "notice", "changelog", "changes", "history",
    "authors", "contributors", "patents", "readme", "codeowners",
    "security", "contributing", "code_of_conduct",
})

_STATIC_DATA_DIR_NAMES: frozenset[str] = frozenset({
    "postman", "records", "samples", "sample", "examples", "fixtures",
    "mocks", "docs", "doc", "notebooks", "datasets", "seed", "seeds",
})

_CALLABLE_SYMBOL_KINDS: frozenset[str] = frozenset({
    "function", "method", "cxxmethod", "constructor", "functiontemplate",
    "conversionfunction", "procedure", "closure", "lambda", "handler",
    "endpoint", "subroutine", "def", "fn", "func",
})

_DESTRUCTOR_SYMBOL_KINDS: frozenset[str] = frozenset({"destructor"})

_NON_CALLABLE_SYMBOL_KINDS: frozenset[str] = frozenset({
    "constant", "const", "variable", "var", "global", "field", "member",
    "property", "parameter", "parmvar", "typedef", "typealias", "type_alias",
    "type", "struct", "class", "interface", "enum", "enumconstant",
    "enum_constant", "union", "namespace", "module", "package", "macro",
    "import", "include",
})

_CALLABLE_AST_NODE_TYPES: tuple[str, ...] = (
    "function_definition",
    "function_declaration",
    "method_declaration",
    "method_definition",
    "constructor_declaration",
    "function_item",
    "generator_function_declaration",
    "local_function_statement",
)


def _is_deployable_or_build_config_path(rel_path: str) -> bool:
    norm = _normalize_rel_path(rel_path)
    if norm is None:
        return False
    pp = PurePosixPath(norm)
    name_lower = pp.name.lower()
    suffix_lower = pp.suffix.lower()
    if name_lower in _IGNORE_OR_FORMAT_DOTFILES:
        return False
    if name_lower in _DEPLOYABLE_OR_BUILD_BASENAMES:
        return True
    if (
        name_lower.startswith(("dockerfile.", "docker-compose.", "compose.", "requirements", "constraints", "appsettings.", "tsconfig."))
        and suffix_lower in {"", ".yml", ".yaml", ".txt", ".json"}
    ):
        return True
    if suffix_lower in _DEPLOYABLE_OR_BUILD_EXTS:
        parts_lower = {part.lower() for part in pp.parts[:-1]}
        if suffix_lower in {".yml", ".yaml"} and parts_lower & {"docs", "doc", "postman", "samples", "examples"}:
            return False
        return True
    return False


def _is_non_executable_scaffolding_path(rel_path: str) -> bool:
    norm = _normalize_rel_path(rel_path)
    if norm is None:
        return False
    pp = PurePosixPath(norm)
    name_lower = pp.name.lower()
    suffix_lower = pp.suffix.lower()
    if suffix_lower in _EXECUTABLE_CODE_EXTS or _is_deployable_or_build_config_path(norm):
        return False
    if name_lower in _IGNORE_OR_FORMAT_DOTFILES:
        return True
    stem_lower = pp.stem.lower()
    if (name_lower in _DOC_PROSE_STEMS or stem_lower in _DOC_PROSE_STEMS) and suffix_lower in {"", ".md", ".markdown", ".txt", ".rst", ".adoc"}:
        return True
    if suffix_lower in _DOC_OR_STATIC_ASSET_EXTS:
        return True
    if suffix_lower == ".json":
        parts_lower = {part.lower() for part in pp.parts}
        if parts_lower & _STATIC_DATA_DIR_NAMES or "postman" in name_lower or name_lower.endswith((".schema.json", ".sample.json")):
            return True
    return False


def _is_zero_code_scaffolding_area(source_paths: Iterable[str]) -> bool:
    paths = [p for p in (_normalize_rel_path(sp) for sp in source_paths) if p is not None]
    if not paths:
        return False
    for p in paths:
        suffix = PurePosixPath(p).suffix.lower()
        if suffix in _EXECUTABLE_CODE_EXTS or _is_deployable_or_build_config_path(p):
            return False
        if not (_is_non_executable_scaffolding_path(p) or suffix == ".json"):
            return False
    return True


def _classify_symbol_tier(name: Any, decl_text: Any, payload: Mapping[str, Any] | None) -> int:
    raw_kind = ""
    if isinstance(payload, Mapping):
        raw_kind = str(payload.get("symbol_kind") or payload.get("kind") or "").strip().lower()
    sym_name = str(name or "").strip()
    unqual = sym_name.rsplit("::", 1)[-1].rsplit(".", 1)[-1]
    if raw_kind in _NON_CALLABLE_SYMBOL_KINDS:
        return 3
    if raw_kind in _DESTRUCTOR_SYMBOL_KINDS or unqual.startswith("~"):
        return 2
    if raw_kind in _CALLABLE_SYMBOL_KINDS:
        return 0
    decl = str(decl_text or "").strip()
    if decl.startswith(("typedef ", "using ", "struct ", "class ", "enum ", "union ", "#define ", "const ", "constexpr ", "static const ", "extern const ")) and "(" not in decl:
        return 3
    if "(" in decl or decl.startswith(("def ", "async def ", "func ", "fn ", "function ", "pub fn ")):
        return 0
    if (unqual.isupper() and len(unqual) >= 3) or unqual.startswith(("g_", "k_", "s_")):
        return 3
    return 1


class _FirstInOrder:
    """The ``limit`` smallest items it was given, holding at most twice that many."""

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._items: list[Any] = []

    def add(self, item: Any) -> None:
        self._items.append(item)
        if len(self._items) > 2 * self._limit:
            self._items = self.items()

    def items(self) -> list[Any]:
        return sorted(set(self._items))[:self._limit]


def _select_area_symbols_round_robin(
    symbol_by_file: Mapping[str, Sequence[tuple[int, int, str]]],
    callable_ast_by_file: Mapping[str, Sequence[tuple[int, str]]],
    *,
    max_symbols: int = MAX_AREA_SYMBOLS,
    max_non_callable: int = MAX_AREA_NON_CALLABLE_SYMBOLS,
) -> list[str]:
    selected: list[str] = []
    seen: set[str] = set()
    covered_callable_lines: set[tuple[str, int]] = set()
    all_files = sorted(set(symbol_by_file) | set(callable_ast_by_file))
    if not all_files:
        return selected

    def _rr(buckets_by_file: Mapping[str, list[str]], cap: int) -> None:
        idx = 0
        while len(selected) < cap:
            progressed = False
            for fkey in all_files:
                flist = buckets_by_file.get(fkey, ())
                if idx < len(flist):
                    progressed = True
                    cand = flist[idx]
                    if cand not in seen:
                        seen.add(cand)
                        selected.append(cand)
                        if len(selected) >= cap:
                            return
            if not progressed:
                break
            idx += 1

    callable_by_file: dict[str, list[str]] = {}
    destructor_by_file: dict[str, list[str]] = {}
    non_callable_by_file: dict[str, list[str]] = {}
    for fkey in all_files:
        rows = sorted(symbol_by_file.get(fkey, ()), key=lambda item: (item[1], item[0], item[2]))
        c_list, d_list, n_list = [], [], []
        for tier, start_line, sid in rows:
            if tier <= 1:
                c_list.append(sid)
                if start_line > 0:
                    covered_callable_lines.add((fkey, start_line))
            elif tier == 2:
                d_list.append(sid)
                if start_line > 0:
                    covered_callable_lines.add((fkey, start_line))
            else:
                n_list.append(sid)
        callable_by_file[fkey] = c_list
        destructor_by_file[fkey] = d_list
        non_callable_by_file[fkey] = n_list

    _rr(callable_by_file, max_symbols)
    if len(selected) < max_symbols:
        _rr(destructor_by_file, max_symbols)
    if len(selected) < max_symbols and callable_ast_by_file:
        ast_by_file = {
            fkey: [
                aid
                for s_line, aid in sorted(callable_ast_by_file.get(fkey, ()), key=lambda item: (item[0], item[1]))
                if (fkey, s_line) not in covered_callable_lines
            ]
            for fkey in all_files
        }
        _rr(ast_by_file, max_symbols)
    if len(selected) < max_symbols and max_non_callable > 0:
        _rr(non_callable_by_file, min(max_symbols, len(selected) + max_non_callable))
    return selected


def is_dissection_admissible_shard(raw: Mapping[str, Any]) -> bool:
    """Return True iff ``raw`` is a non-SAST, non-scanner shard in ``DISSECTION_INDEXES``."""
    if not isinstance(raw, Mapping):
        return False
    name = str(raw.get("name") or "")
    if (
        name == "observations"
        or name in SCANNER_BLIND_FORBIDDEN_INDEXES
        or name not in INDEX_NAMES
        or name not in DISSECTION_INDEXES
    ):
        return False
    producer = raw.get("producer") if isinstance(raw.get("producer"), Mapping) else {}
    producer_job = str(producer.get("job") or "")
    if producer_job in SAST_PRODUCER_JOBS or not _JOB_ID_RE.fullmatch(producer_job):
        return False

    shard_id = str(raw.get("shard_id") or "default").strip()
    shard_id_lower = shard_id.lower()
    query_set = str(producer.get("query_set") or "").strip().lower()
    producer_label = str(producer.get("producer") or producer.get("name") or "").strip().lower()
    producer_kind = str(producer.get("kind") or "").strip().lower()
    tool_id = str(producer.get("tool_id") or producer.get("tool") or "").strip().lower()
    normalized_tool = tool_id.removeprefix("tool-")

    if name == "precomputed" and (
        query_set == "scanner_correlation" or shard_id_lower == "qs-scanner_correlation"
    ):
        return False
    if (
        shard_id_lower in {"ci_findings", "ci-exact-correlator", "ci_exact_correlator"}
        or shard_id_lower.startswith(("ci_findings", "ci-exact-correlator", "ci_exact_correlator"))
        or producer_label in {"ci-exact-correlator", "ci_exact_correlator"}
        or producer_kind in {"ci_findings", "sast", "scanner_findings"}
    ):
        return False
    if (
        producer_label in _SAST_PRODUCER_NAMES
        or producer_kind in _SAST_PRODUCER_NAMES
        or normalized_tool in _SAST_PRODUCER_NAMES
    ):
        return False
    if shard_id_lower.startswith(("ci_", "ci-")):
        shard_tokens = frozenset(tok for tok in re.split(r"[^a-z0-9]+", shard_id_lower) if tok)
        if bool(shard_tokens & _SAST_PRODUCER_NAMES) or any(
            shard_id_lower.endswith(f"_{scanner}")
            or shard_id_lower.endswith(f"-{scanner}")
            or f"_{scanner}_" in shard_id_lower
            or f"-{scanner}-" in shard_id_lower
            for scanner in _SAST_PRODUCER_NAMES
        ):
            return False
    return True


def _resolve_source_dispositions(
    resolved_run_root: Path,
    explicit: SourceDispositions | None,
) -> SourceDispositions:
    """Resolve explicit dispositions, frozen run configuration dispositions, or T-165 defaults."""
    if explicit is not None:
        return explicit
    cfg_manifest_path = resolved_run_root / "data" / "configuration" / "manifest.json"
    if cfg_manifest_path.is_file():
        try:
            cfg_manifest = json.loads(cfg_manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise IntegrityError(f"run configuration manifest is unreadable: {cfg_manifest_path}") from exc
        if isinstance(cfg_manifest, Mapping):
            resolved_ref = cfg_manifest.get("resolved")
            rel_path = resolved_ref.get("path") if isinstance(resolved_ref, Mapping) else None
            expected_sha = (
                (resolved_ref.get("sha256") if isinstance(resolved_ref, Mapping) else None)
                or cfg_manifest.get("resolved_sha256")
            )
            if isinstance(rel_path, str) and rel_path.strip():
                resolved_cfg_path = (cfg_manifest_path.parent / rel_path).resolve()
                if resolved_run_root not in resolved_cfg_path.parents or not resolved_cfg_path.is_file():
                    raise IntegrityError(f"resolved run configuration escapes run or is missing: {rel_path}")
                if isinstance(expected_sha, str) and expected_sha.strip():
                    from appsec_review.storage.validation import verified_digest
                    try:
                        actual_cfg_sha = verified_digest(resolved_run_root, resolved_cfg_path, expected_sha)
                    except ValueError as exc:
                        raise IntegrityError("resolved run configuration sha256 mismatch") from exc
                    if not hmac.compare_digest(actual_cfg_sha, expected_sha):
                        raise IntegrityError("resolved run configuration sha256 mismatch")
                try:
                    resolved_doc = json.loads(resolved_cfg_path.read_text(encoding="utf-8"))
                except (OSError, ValueError) as exc:
                    raise IntegrityError(f"resolved run configuration is invalid JSON: {rel_path}") from exc
                jobs_map = resolved_doc.get("jobs") if isinstance(resolved_doc, Mapping) else None
                if isinstance(jobs_map, Mapping):
                    for candidate_job in (JOB_ID, "job_inference_security_review"):
                        job_entry = jobs_map.get(candidate_job)
                        settings_entry = job_entry.get("settings") if isinstance(job_entry, Mapping) else None
                        raw_disp = (
                            settings_entry.get("source_dispositions")
                            if isinstance(settings_entry, Mapping)
                            else None
                        )
                        if isinstance(raw_disp, Mapping):
                            return SourceDispositions.from_mapping(raw_disp)
    return _DEFAULT_DISSECTION_DISPOSITIONS


def _open_readonly_shard(run_root: Path, shard: Mapping[str, Any]) -> sqlite3.Connection:
    from appsec_review.storage.validation import verified_digest

    rel = str(shard.get("relative_path") or "")
    resolved_root = run_root.resolve()
    resolved = (run_root / rel).resolve()
    if resolved_root not in resolved.parents or not resolved.is_file():
        raise IntegrityError(f"admitted shard is unavailable: {shard.get('name')}/{shard.get('shard_id', 'default')}")
    expected_sha = str(shard.get("sha256") or "")
    try:
        actual_sha = verified_digest(resolved_root, resolved, expected_sha or None)
    except ValueError as exc:
        raise IntegrityError(f"admitted shard hash mismatch: {shard.get('name')}/{shard.get('shard_id', 'default')}") from exc
    if not hmac.compare_digest(actual_sha, expected_sha):
        raise IntegrityError(f"admitted shard hash mismatch: {shard.get('name')}/{shard.get('shard_id', 'default')}")
    uri = f"file:{resolved.as_posix()}?mode=ro&immutable=1"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA trusted_schema=OFF")
    conn.execute("PRAGMA cell_size_check=ON")
    conn.execute("PRAGMA query_only=ON")
    return conn


def _safe_logical_id(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    if value.startswith(TOOL_OBSERVATION_PREFIX):
        return None
    return value if LOGICAL_ID_RE.fullmatch(value) else None


def _payload_is_sast_only(payload: Mapping[str, Any]) -> bool:
    if payload.get("selection_origin") == "scanner_derived" and payload.get("evidence_origin") == "scanner_derived":
        return True
    nominated = payload.get("nominated_by") or payload.get("selection_provenance")
    if nominated in {"tool_observation", "sast", "sast_tainted_withheld", "scanner_derived"}:
        return True
    producer = payload.get("producer")
    if isinstance(producer, str) and producer in SAST_PRODUCER_JOBS:
        return True
    if isinstance(producer, Mapping) and str(producer.get("job") or "") in SAST_PRODUCER_JOBS:
        return True
    refs = payload.get("evidence_refs") or payload.get("supporting_entities")
    if isinstance(refs, (list, tuple)) and refs:
        if all(isinstance(r, str) and r.startswith(TOOL_OBSERVATION_PREFIX) for r in refs):
            return True
    return False


def _is_code_or_build_file(path: str) -> bool:
    return (
        PurePosixPath(path).suffix.lower() in _EXECUTABLE_CODE_EXTS or _is_deployable_or_build_config_path(path)
    )


def _policy_skip(path: str, disposition: str) -> dict[str, Any]:
    return {
        "path": path, "lines": None, "reason": f"{_SKIP_BY_POLICY}{disposition}", "disposition": disposition,
    }


def _file_disposition(path: str, payload: Mapping[str, Any], dispositions: SourceDispositions) -> str:
    configured = dispositions.classify(path)
    if configured != FIRST_PARTY:
        return configured
    explicit = payload.get("disposition")
    if isinstance(explicit, str) and explicit in {"first_party", "vendored", "sdk", "generated", "test"}:
        return explicit
    if payload.get("vendored") is True:
        return "vendored"
    if payload.get("sdk") is True:
        return "sdk"
    if payload.get("generated") is True:
        return "generated"
    if payload.get("test") is True:
        return "test"
    return FIRST_PARTY


def _detect_shard_custody_pairs(run_root: Path, shards: Sequence[Mapping[str, Any]]) -> tuple[tuple[str, str], ...]:
    pairs: set[tuple[str, str]] = set()
    for shard in shards:
        name = str(shard.get("name") or "")
        if name not in {"binary", "analysis"}:
            continue
        with closing(_open_readonly_shard(run_root, shard)) as db:
            # source_native accepts only rows with a source backing; decoding all of them is slow on a large index.
            for (raw_loc,) in db.execute("SELECT producer_location_json FROM locations "
                                         "WHERE instr(producer_location_json, '\"source_backing\"')"):
                if not isinstance(raw_loc, str):
                    continue
                try:
                    native = source_native(json.loads(raw_loc))
                except (ValueError, TypeError, KeyError):
                    native = None
                if native:
                    if native.get("source_domain") == "binary":
                        pairs.add(("job_binary_evidence_indexing", "binary_pseudo_c"))
                    else:
                        pairs.add(("job_tree_sitter_ast", "generated_source_backing"))
    return tuple(sorted(pairs))


def _classify_shard_dissection_families(
    shard: Mapping[str, Any],
    kind_counts: Mapping[str, int],
    entity_total: int,
) -> set[str]:
    families: set[str] = set()
    name = str(shard.get("name") or "")
    shard_id = str(shard.get("shard_id", "default"))
    producer = shard.get("producer") if isinstance(shard.get("producer"), Mapping) else {}
    job = str(producer.get("job") or "")
    query_set = str(producer.get("query_set") or "")
    non_obs_total = entity_total - int(kind_counts.get("tool_observation", 0))
    if non_obs_total <= 0:
        return families

    if name == "analysis":
        if job == "job_tree_sitter_ast" or shard_id.startswith("tree-sitter"):
            if kind_counts.get("ast_node", 0) > 0 or not shard_id.startswith("tree-sitter-coverage"):
                families.add("ast_syntax")
        elif kind_counts.get("ast_node", 0) > 0 and job != "job_cpp_compiled_analysis":
            families.add("ast_syntax")

        if (
            job in {"job_code_graph_index", "job_svf_alias_analysis", "job_cpp_symbol_index"}
            or producer.get("kind") == "alternate_cpg"
            or shard_id.startswith(("alternate-cpg", "svf-", "clangd-"))
        ) and not shard_id.startswith(("svf-coverage-", "clangd-coverage-")):
            families.add("code_graph")

        if job == "job_cpp_compiled_analysis" or kind_counts.get("ir_entity", 0) > 0 or shard_id.endswith(("-ast", "-ir")):
            families.add("compiled_ir")

        if job in {"job_test_coverage", "job_profile_data"} or shard_id.startswith(("test-coverage", "profile-data")):
            families.add("test_coverage")

    elif name == "graph":
        families.add("code_graph")
    elif name in {"build", "build_security"}:
        families.add("build_receipts")
    elif name == "compiled":
        families.add("compiled_ir")
    elif name == "debug_symbols":
        families.add("debug_symbols")
    elif name == "binary":
        if producer.get("binary_id") or any(
            kind_counts.get(k, 0) > 0 for k in ("binary_function", "binary_call_site", "binary_import", "binary_string")
        ):
            families.add("binary_decompilation")
    elif name == "artifacts":
        families.add("artifacts")
    elif name == "evidence":
        if job in {"job_test_coverage", "job_profile_data"} or shard_id.startswith(("test-coverage", "profile-data")):
            families.add("test_coverage")
        if job == "job_threat_model_generation" or "threat" in shard_id or "dfd" in shard_id:
            families.add("dfd_flows")
    elif name == "precomputed":
        if query_set == "threat_boundaries" or shard_id in {"qs-threat_boundaries", "qs-threat-boundaries"} or "threat_boundaries" in shard_id:
            families.add("dfd_flows")
        if query_set == "history_context" or "history_context" in shard_id:
            families.add("history")
    elif name == "documents":
        if job == "job_threat_model_generation":
            families.add("dfd_flows")
    elif name == "history":
        families.add("history")

    return families


def _is_direct_sast_tag_record(payload: Mapping[str, Any], tag: str) -> bool:
    subject = payload.get("subject") if isinstance(payload.get("subject"), Mapping) else {}
    if subject.get("kind") == "tool_observation":
        return True
    if str(subject.get("logical_id") or "").startswith(TOOL_OBSERVATION_PREFIX):
        return True
    lowered_tag = tag.lower()
    if lowered_tag.startswith(_SAST_TAG_PREFIXES):
        return True
    family = str(payload.get("family") or "")
    basis = str(payload.get("basis") or "")
    producer_info = payload.get("producer") if isinstance(payload.get("producer"), Mapping) else {}
    producer_name = str(producer_info.get("name") or "").lower()
    producer_job = str(producer_info.get("job") or "")
    if producer_job in SAST_PRODUCER_JOBS or producer_name in _SAST_PRODUCER_NAMES:
        return True
    if basis == "reported" and family in {"weakness", "threat", "gap"}:
        return True
    if _payload_is_sast_only(payload):
        return True

    evidence_list = payload.get("evidence")
    if isinstance(evidence_list, (list, tuple)) and evidence_list:
        non_sast_ev = 0
        for ev in evidence_list:
            if not isinstance(ev, Mapping):
                continue
            ref = str(ev.get("ref") or "")
            idx = str(ev.get("index") or "")
            idx_prod = str((ev.get("index_producer") or {}).get("job") or "") if isinstance(ev.get("index_producer"), Mapping) else ""
            behavior = ev.get("behavior") if isinstance(ev.get("behavior"), Mapping) else {}
            if (
                ref.startswith(TOOL_OBSERVATION_PREFIX)
                or idx in SCANNER_BLIND_FORBIDDEN_INDEXES
                or idx_prod in SAST_PRODUCER_JOBS
                or behavior.get("evidence_origin") == "scanner_derived"
            ):
                continue
            non_sast_ev += 1
        if non_sast_ev == 0:
            return True
    elif basis == "reported":
        return True
    return False


def _extract_pii_metadata(
    row_identity: str,
    tag: str,
    payload: Mapping[str, Any],
    file_id_by_path: Mapping[str, str],
) -> PiiMetadataRef | None:
    subject = payload.get("subject") if isinstance(payload.get("subject"), Mapping) else {}
    basis = str(payload.get("basis") or "")

    classification_kind: str | None = None
    category: str | None = None

    explicit_kind = payload.get("classification_kind")
    explicit_cat = payload.get("category")
    if isinstance(explicit_kind, str) and explicit_kind in _PII_KINDS and isinstance(explicit_cat, str):
        if _SAFE_CATEGORY_RE.fullmatch(explicit_cat):
            classification_kind = explicit_kind
            category = explicit_cat

    if classification_kind is None:
        if tag.startswith(("data:personal-flow:", "data:upload-flow:")):
            cat_part = tag.split(":", 2)[2]
            if _SAFE_CATEGORY_RE.fullmatch(cat_part):
                classification_kind = "evidenced_movement"
                category = cat_part
        elif tag == "data:pii-flow":
            classification_kind = "evidenced_movement"
            category = "pii"
        elif tag.startswith(("data:personal-field:", "data:potential-upload:")):
            cat_part = tag.split(":", 2)[2]
            if _SAFE_CATEGORY_RE.fullmatch(cat_part):
                classification_kind = "observed_read" if basis == "invoked" else "classified_field"
                category = cat_part
        elif tag == "data:pii":
            classification_kind = "observed_read" if basis == "invoked" else "classified_field"
            category = "pii"

    if classification_kind is None or category is None:
        return None

    entity_id = (
        _safe_logical_id(payload.get("entity_id"))
        or _safe_logical_id(subject.get("logical_id"))
        or _safe_logical_id(row_identity)
    )
    if entity_id is None:
        return None

    resolving_source_id = _safe_logical_id(payload.get("resolving_source_id"))
    if resolving_source_id is None:
        evidence_list = payload.get("evidence")
        if isinstance(evidence_list, (list, tuple)):
            for ev in evidence_list:
                if not isinstance(ev, Mapping):
                    continue
                if str(ev.get("index") or "") in SCANNER_BLIND_FORBIDDEN_INDEXES:
                    continue
                ev_ref = _safe_logical_id(ev.get("ref"))
                if ev_ref is not None:
                    resolving_source_id = ev_ref
                    break
                ev_path = _normalize_rel_path(ev.get("path") or (ev.get("location") or {}).get("path"))
                if ev_path and ev_path in file_id_by_path:
                    resolving_source_id = file_id_by_path[ev_path]
                    break
    if resolving_source_id is None:
        subj_path = _normalize_rel_path(subject.get("path"))
        if subj_path and subj_path in file_id_by_path:
            resolving_source_id = file_id_by_path[subj_path]

    return PiiMetadataRef(
        entity_id=entity_id,
        classification_kind=classification_kind,
        category=category,
        resolving_source_id=resolving_source_id,
    )


def _withheld_board_item(
    component_id: str,
    name: str,
    ownership: str,
    provenance: SelectionProvenance,
    *,
    source_paths: Sequence[str] = (),
) -> ComponentBoardItem:
    return ComponentBoardItem(
        area_id=_make_area_id(component_id),
        component_id=component_id,
        name=name,
        ownership=ownership,
        untagged_first_party=False,
        selection_provenance=provenance,
        behavior_tags=(),
        available_sources=(),
        missing_sources=EXPECTED_DISSECTION_SOURCES,
        shared_boundaries=(),
        pii_metadata=(),
        entity_ids=(),
        graph_scopes=(),
        source_paths=tuple(sorted(set(source_paths))),
        state=AreaState.CLOSED,
        claimed_by_team=None,
    )


def audit_board_sast_leakage(
    board_items: Sequence[ComponentBoardItem],
    *,
    index_selection: IndexSelection | None = None,
    behavior_tag_cloud: Mapping[str, int] | None = None,
    available_sources: Sequence[str] = (),
    admitted_shards: Sequence[Mapping[str, Any]] = (),
) -> tuple[str, ...]:
    """Audit assembled board items and scope metadata for any SAST or ``tool_observation`` leakage."""
    leaks: set[str] = set()

    if index_selection is not None:
        for job, idx in index_selection.producer_indexes:
            if idx in SCANNER_BLIND_FORBIDDEN_INDEXES or idx not in DISSECTION_INDEXES:
                leaks.add(f"index_selection.producer_indexes.{job}.{idx}")
            if job in SAST_PRODUCER_JOBS:
                leaks.add(f"index_selection.producer_indexes.{job}")

    for idx, shard in enumerate(admitted_shards):
        if not is_dissection_admissible_shard(shard):
            sid = shard.get("shard_id", "default") if isinstance(shard, Mapping) else idx
            leaks.add(f"admitted_shards[{sid}]")

    for idx, src in enumerate(available_sources):
        if src in SCANNER_BLIND_FORBIDDEN_INDEXES or src in SAST_PRODUCER_JOBS:
            leaks.add(f"available_sources[{idx}]")

    if behavior_tag_cloud is not None:
        for key in behavior_tag_cloud:
            skey = str(key)
            if skey.startswith(TOOL_OBSERVATION_PREFIX) or skey.lower().startswith(_SAST_TAG_PREFIXES):
                leaks.add(f"behavior_tag_cloud.{skey}")

    def _walk(value: Any, path: str) -> None:
        if isinstance(value, str):
            lower = value.lower()
            if TOOL_OBSERVATION_PREFIX in value:
                leaks.add(path)
            elif value == "observations" or value in SAST_PRODUCER_JOBS:
                leaks.add(path)
            elif ".behavior_tags[" in path and lower.startswith(_SAST_TAG_PREFIXES):
                leaks.add(path)
            return
        if isinstance(value, Mapping):
            for raw_k, child in value.items():
                key = str(raw_k)
                child_path = f"{path}.{key}" if path else key
                if key in {"lead_hints", "lead_menu", "rule_predicates", "corroborating_findings"} and child:
                    leaks.add(child_path)
                if key == "selection_provenance" and child in {
                    SelectionProvenance.SAST_TAINTED_WITHHELD.value,
                    SelectionProvenance.UNKNOWN_WITHHELD.value,
                }:
                    leaks.add(child_path)
                _walk(child, child_path)
            return
        if isinstance(value, (list, tuple)):
            for i, child in enumerate(value):
                _walk(child, f"{path}[{i}]")

    for index, item in enumerate(board_items):
        _walk(item.to_dict(), f"board_items[{index}]")

    return tuple(sorted(leaks))


def _read_source_lines(
    run_root: Path, target_root: Path | None, target_snapshot: str, path: str, location: tuple[str, str] | None,
) -> list[str] | None:
    """Every line of an accepted source file, split like ``RetrievalCore.read_source_lines``; None if unreadable."""
    if target_root is None or location is None:
        return None
    sha256, native = location
    try:
        data = read_source_bytes(
            run_root, target_root, target_snapshot=target_snapshot, path=path, sha256=sha256,
            native=json.loads(native),
        )
        return source_lines(data)
    except (OSError, ValueError) as exc:
        raise_machine_fault(exc)
        return None


def _project_lists(
    run_root: Path,
    target_root: Path | None,
    target_snapshot: str,
    components: Iterable[Mapping[str, Any]],
    locations: Mapping[str, tuple[str, str]],
) -> ProjectListing:
    """The source lists of the accepted project files, read as target source.

    Tagging saves the same lists, but its documents also hold classes derived from scanner results, so the club does
    not open them.
    """
    def read(path: str, _sha256: str | None) -> bytes:
        if target_root is None or path not in locations:
            raise ProjectUnreadable(path)
        sha256, native = locations[path]
        try:
            return read_source_bytes(
                run_root, target_root, target_snapshot=target_snapshot, path=path, sha256=sha256,
                native=json.loads(native),
            )
        except (OSError, ValueError) as exc:
            raise_machine_fault(exc)
            raise ProjectUnreadable(path) from exc

    return project_listing(
        sorted({(item["component_id"], item["manifest"], locations.get(item["manifest"], ("",))[0])
                for item in components if item["manifest"]}),
        locations, read,
    )


def _paths_with_direct_facts(
    run_root: Path, shards: Iterable[Mapping[str, Any]], paths: Iterable[str],
) -> set[str]:
    """Those of ``paths`` that hold a sink, an entry point or another direct graph fact; they are never skipped."""
    wanted = sorted(set(paths))
    found: set[str] = set()
    for shard in shards:
        index = str(shard.get("name") or "")
        if index not in {"analysis", "graph"} or not wanted:
            continue
        with closing(_open_readonly_shard(run_root, shard)) as db:
            for first in range(0, len(wanted), 500):
                chunk = wanted[first:first + 500]
                rows = db.execute(
                    "SELECT l.path, e.kind, e.payload_json FROM locations l JOIN entities e ON e.identity = l.entity_id "
                    "WHERE e.kind IN ('dataflow_path', 'entry_point', 'sink_site', 'range_fact', 'guard_fact') "
                    f"AND l.path IN ({','.join('?' * len(chunk))})",
                    chunk,
                )
                for path, kind, payload in rows:
                    if index == "analysis":
                        direct = kind in {"entry_point", "sink_site"}
                    else:
                        try:
                            admissibility = json.loads(payload or "{}").get("admissibility")
                        except (AttributeError, ValueError):
                            admissibility = None
                        direct = isinstance(admissibility, Mapping) and admissibility.get("direct_eligible") is True
                    if direct:
                        found.add(path)
    return found


def _exposure(item: ComponentBoardItem, direct_facts: int) -> tuple[int, ...]:
    """Sort key of an area by what is exposed in it: one with more kinds of exposure comes first, then the one with more of each.

    It is the work order of the board without an index of input routes, and else decides among areas of one kind whose ways from
    outside input are equally good (``area_input``).

    A deadline or budget can end the club before the board is empty, so the areas left over must be the least
    exposed ones. SAST results may not decide it: the club works without them. Boundaries count last because their
    number mostly shows how finely a folder was split into areas.
    """
    boundaries = sum(not name.startswith((_UNRESOLVED_OWNER, _LISTED_BY)) for name in item.shared_boundaries)
    signals = (direct_facts, len(item.behavior_tags), len(item.pii_metadata), boundaries)
    return -sum(map(bool, signals)), *(-count for count in signals)


def _omitted_area(item: ComponentBoardItem, known: AreaInput | None, first: str | None, on_board: bool,
                  look: Mapping[str, Any] | None = None) -> dict[str, Any]:
    looked_at = look is not None and "score" in look and not on_board
    row: dict[str, Any] = {
        "area_id": item.area_id, "component_id": item.component_id, "name": item.name,
        "status": _SAME_SOURCE if on_board else _QUICK_LOOK_ONLY if looked_at else "not checked",
        **({"same_source_as": first} if first else {}),
        "source_paths": list(item.source_paths), "source_ranges": [part.to_dict() | {"path": part.path} for part in item.source_ranges],
    }
    if known is not None:
        row |= {"outside_input": known.group, "steps_from_outside_input": known.distance}
    if look is not None and not on_board:
        row["quick_look"] = {name: look[name] for name in ("score", "reason", "concerns", "cause") if name in look}
    return row


def _omitted_reason(omitted: Sequence[Mapping[str, Any]], total: int, limit: CountLimit, unchecked: Sequence[str], *,
                    routes_known: bool) -> str:
    """The final report repeats this text (``areas_not_checked`` of the publication gate): the counts come before the names."""
    with_route = sum(row.get("steps_from_outside_input") is not None for row in omitted)
    repeats = sum("same_source_as" in row for row in omitted)
    looked_at = sum(row["status"] == _QUICK_LOOK_ONLY for row in omitted)
    failed = sum("cause" in row.get("quick_look", {}) for row in omitted)
    named = [path for path, end in zip(unchecked, accumulate(len(path) + 2 for path in unchecked)) if end <= _NAMED_PATHS_CHARS]
    more = f" and {len(unchecked) - len(named)} more" if len(named) < len(unchecked) else ""
    return (f"{AREAS_NOT_CHECKED}{len(omitted)} of {total} areas were left out by max_areas_per_run = {limit} and not checked"
            + (f", {looked_at} of them got only a quick look by a small model, which can't say that an area is clean" if looked_at else "")
            + (f", the quick look at {failed} of them failed" if failed else "")
            + (f", {with_route} of them with a known route of outside input" if routes_known else "")
            + (f", {repeats} of them with the same source lines as another one of them" if repeats else "")
            + "; omitted_areas in the board artifact (board.json) lists them. "
            f"{len(unchecked)} file(s) are in none of the checked areas" + (f": {', '.join(named)}{more}" if named else ""))


def assemble_dissection_board(
    run_root: Path,
    *,
    manifest_path: Path,
    manifest_sha256: str,
    max_areas: CountLimit = ALL,
    source_dispositions: SourceDispositions | None = None,
    input_routes: Sequence[Routes] | None = None,
    quick_look: Callable[[LeftOut], Mapping[str, Any]] | None = None,
) -> DissectionBoardScope:
    """Verify ``manifest_path`` and assemble the deterministic SAST-blind dissection board.

    ``input_routes`` replaces the index of outside-input routes of the run, for a preview of a run that has none yet.
    ``quick_look`` gets the areas that ``max_areas`` leaves out and returns the document of ``quick_look.quick_look``. The areas that
    it promotes come after the others on the board.
    """
    parse_count_limit(max_areas, "max_areas")
    from appsec_review.storage.validation import current_validation, validation_scope

    resolved_run_root = Path(run_root).resolve()
    if current_validation(resolved_run_root) is None:
        with validation_scope(resolved_run_root):
            return _assemble_dissection_board_impl(
                resolved_run_root,
                manifest_path=manifest_path,
                manifest_sha256=manifest_sha256,
                max_areas=max_areas,
                source_dispositions=source_dispositions,
                input_routes=input_routes,
                quick_look=quick_look,
            )
    return _assemble_dissection_board_impl(
        resolved_run_root,
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha256,
        max_areas=max_areas,
        source_dispositions=source_dispositions,
        input_routes=input_routes,
        quick_look=quick_look,
    )


def _assemble_dissection_board_impl(
    resolved_run_root: Path,
    *,
    manifest_path: Path,
    manifest_sha256: str,
    max_areas: CountLimit = ALL,
    source_dispositions: SourceDispositions | None = None,
    input_routes: Sequence[Routes] | None = None,
    quick_look: Callable[[LeftOut], Mapping[str, Any]] | None = None,
) -> DissectionBoardScope:
    resolved_manifest_path = Path(manifest_path).resolve()
    dispositions = _resolve_source_dispositions(resolved_run_root, source_dispositions)

    manifest, verified_sha = load_verified_manifest(resolved_run_root, resolved_manifest_path, manifest_sha256)
    target_root_raw = str(manifest.get("target_root") or "")
    target_root_parts = {part.lower() for part in PurePosixPath(target_root_raw.replace("\\", "/")).parts}
    if any(root in target_root_parts for root in EVALUATOR_ROOTS):
        raise IntegrityError("accepted inputs name an evaluator root; Independent Review Club refuses access")
    run_id = str(manifest.get("run_id") or resolved_run_root.name)
    target_snapshot = str(manifest["target_snapshot"])

    pins = None
    admitted_shards: list[dict[str, Any]] = []
    selected_pairs: set[tuple[str, str]] = set()
    gaps: list[dict[str, Any]] = []

    for raw in manifest.get("indexes", ()):
        if not is_dissection_admissible_shard(raw):
            continue
        producer = raw["producer"]
        producer_job = str(producer["job"])
        if pins is not None and producer_job not in pins and producer_job != JOB_ID:
            continue
        name = str(raw["name"])
        selected_pairs.add((producer_job, name))
        admitted_shards.append(dict(raw))

    admitted_shards.sort(key=lambda s: (str(s.get("name") or ""), str(s.get("shard_id", "default")), str(s.get("sha256") or "")))
    custody_pairs = _detect_shard_custody_pairs(resolved_run_root, admitted_shards)
    if pins is not None:
        custody_pairs = tuple((job, out) for job, out in custody_pairs if job in pins or job == JOB_ID)

    index_selection = IndexSelection(
        producer_indexes=tuple(sorted(selected_pairs)),
        custody_outputs=custody_pairs,
    )
    read_view_sha256 = index_selection.view_identity(verified_sha)

    shards_by_name: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for shard in admitted_shards:
        shards_by_name[str(shard["name"])].append(shard)

    areas: dict[str, _AreaAccumulator] = {}
    withheld: dict[str, ComponentBoardItem] = {}
    catalog_components: list[dict[str, Any]] = []
    comp_meta_by_id: dict[str, dict[str, Any]] = {}
    non_fp_comp_ids: set[str] = set()

    # 1. Discover cataloged components from ``components`` shards.
    for shard in shards_by_name.get("components", ()):
        with closing(_open_readonly_shard(resolved_run_root, shard)) as db:
            rows = db.execute(
                "SELECT e.identity, e.kind, e.native_id, e.name, e.payload_json, "
                "l.path, l.target_snapshot, l.file_sha256 "
                "FROM entities e LEFT JOIN locations l ON l.entity_id = e.identity "
                "WHERE e.kind = 'component' ORDER BY e.identity"
            ).fetchall()
        for row in rows:
            raw_id = str(row["identity"] or "")
            try:
                payload = json.loads(row["payload_json"]) if row["payload_json"] else {}
            except (TypeError, ValueError):
                payload = {}
            if not isinstance(payload, Mapping):
                payload = {}

            comp_id_raw = payload.get("component_id") or row["native_id"] or row["name"]
            comp_id = str(comp_id_raw).strip() if isinstance(comp_id_raw, str) and str(comp_id_raw).strip() else f"unknown:{raw_id[-12:] or 'row'}"
            comp_name = str(payload.get("name") or row["name"] or comp_id)
            root_norm = _normalize_root(payload.get("root"))
            manifest_rel = _normalize_rel_path(payload.get("manifest"))

            if _is_excluded_target_path(root_norm) or _is_excluded_target_path(manifest_rel):
                continue

            if raw_id.startswith(TOOL_OBSERVATION_PREFIX) or _payload_is_sast_only(payload):
                withheld[f"sast:{comp_id}"] = _withheld_board_item(
                    comp_id, comp_name, str(payload.get("ownership") or "unknown"),
                    SelectionProvenance.SAST_TAINTED_WITHHELD,
                )
                continue

            logical_id = _safe_logical_id(raw_id)
            row_snap = row["target_snapshot"]
            explicit_ownership = str(payload.get("ownership") or "").strip()
            if (
                logical_id is None
                or not isinstance(payload.get("component_id"), str)
                or not str(payload.get("component_id")).strip()
                or (row_snap is not None and str(row_snap) != target_snapshot)
                or explicit_ownership in {"unknown", "ambiguous", "unverified", "unowned"}
            ):
                withheld[f"unknown:{comp_id}"] = _withheld_board_item(
                    comp_id, comp_name, explicit_ownership or "unknown",
                    SelectionProvenance.UNKNOWN_WITHHELD,
                )
                continue

            ecosystem = (
                str(payload["ecosystem"])
                if isinstance(payload.get("ecosystem"), str) and payload.get("ecosystem")
                else manifest_ecosystem(manifest_rel)
            )
            comp_disposition = dispositions.classify(manifest_rel or (None if root_norm == "." else root_norm))
            ownership = explicit_ownership if explicit_ownership else comp_disposition

            catalog_components.append({
                "component_id": comp_id,
                "logical_id": logical_id,
                "root": root_norm,
                "manifest": manifest_rel,
                "ecosystem": ecosystem,
            })
            meta_entry = comp_meta_by_id.get(comp_id)
            if meta_entry is None:
                meta_entry = {
                    "component_id": comp_id,
                    "name": comp_name,
                    "ownership": ownership,
                    "root": root_norm,
                    "manifest": manifest_rel,
                    "ecosystem": ecosystem,
                    "logical_ids": set(),
                }
                comp_meta_by_id[comp_id] = meta_entry
            meta_entry["logical_ids"].add(logical_id)
            if ownership != FIRST_PARTY:
                non_fp_comp_ids.add(comp_id)

            if root_norm != ".":
                acc = areas.get(comp_id)
                if acc is None:
                    acc = _AreaAccumulator(
                        component_id=comp_id,
                        name=comp_name,
                        ownership=ownership,
                        root=root_norm,
                        manifest=manifest_rel,
                        ecosystem=ecosystem,
                    )
                    areas[comp_id] = acc
                acc.entity_ids.add(logical_id)
                if (
                    manifest_rel
                    and not _is_excluded_target_path(manifest_rel)
                    and dispositions.classify(manifest_rel) == FIRST_PARTY
                ):
                    acc.source_paths.add(manifest_rel)

    catalog_components.sort(key=lambda item: (item["component_id"], item["logical_id"]))

    # 2. Discover source files & partition root-scoped or ungrouped first-party source files.
    file_id_by_path: dict[str, str] = {}
    file_bytes_by_path: dict[str, int] = {}
    file_location_by_path: dict[str, tuple[str, str]] = {}
    skipped_sources: dict[str, dict[str, Any]] = {}
    non_first_party_paths: set[str] = set()
    area_ids_by_path: dict[str, tuple[str, ...]] = {}
    file_dispositions_by_comp: dict[str, set[str]] = defaultdict(set)
    root_owned_fp_by_comp: dict[str, list[tuple[str, str]]] = defaultdict(list)
    root_shared_peers: dict[str, set[tuple[str, str]]] = defaultdict(set)
    ambiguous_files: dict[str, tuple[str, ...]] = {}

    for shard in shards_by_name.get("source", ()):
        with closing(_open_readonly_shard(resolved_run_root, shard)) as db:
            rows = db.execute(
                "SELECT e.identity, e.kind, e.native_id, e.name, e.payload_json, "
                "l.path, l.target_snapshot, l.file_sha256, l.end_byte, l.producer_location_json "
                "FROM entities e LEFT JOIN locations l ON l.entity_id = e.identity "
                "WHERE e.kind = 'source_file' ORDER BY e.identity"
            ).fetchall()
        for row in rows:
            raw_id = str(row["identity"] or "")
            raw_path = row["path"] if row["path"] is not None else row["native_id"]
            norm_path = _normalize_rel_path(raw_path)
            if _is_excluded_target_path(norm_path):
                if norm_path is not None and _is_code_or_build_file(norm_path):
                    skipped_sources[norm_path] = _policy_skip(norm_path, _REVIEW_GUIDANCE)
                continue
            try:
                payload = json.loads(row["payload_json"]) if row["payload_json"] else {}
            except (TypeError, ValueError):
                payload = {}
            if not isinstance(payload, Mapping):
                payload = {}

            if raw_id.startswith(TOOL_OBSERVATION_PREFIX) or _payload_is_sast_only(payload):
                label = norm_path or raw_id[-12:] or "source"
                withheld[f"sast:file:{label}"] = _withheld_board_item(
                    f"withheld:{label}", label, "unknown",
                    SelectionProvenance.SAST_TAINTED_WITHHELD,
                    source_paths=(norm_path,) if norm_path else (),
                )
                continue

            logical_id = _safe_logical_id(raw_id)
            if (
                logical_id is None
                or norm_path is None
                or row["path"] is None
                or str(row["target_snapshot"] or "") != target_snapshot
                or not str(row["file_sha256"] or "").strip()
            ):
                label = norm_path or str(row["name"] or raw_id[-12:] or "unverified")
                withheld[f"unknown:file:{label}"] = _withheld_board_item(
                    f"withheld:{label}", label, "unknown",
                    SelectionProvenance.UNKNOWN_WITHHELD,
                    source_paths=(norm_path,) if norm_path else (),
                )
                continue

            file_id_by_path[norm_path] = logical_id
            file_location_by_path[norm_path] = (str(row["file_sha256"]), str(row["producer_location_json"] or "{}"))
            raw_eb = row["end_byte"]
            file_bytes_by_path[norm_path] = (
                int(raw_eb)
                if isinstance(raw_eb, int) and raw_eb > 0
                else (int(payload["size_bytes"]) if isinstance(payload.get("size_bytes"), int) and int(payload["size_bytes"]) > 0 else 0)
            )
            disp = _file_disposition(norm_path, payload, dispositions)
            decision = resolve_ownership(norm_path, catalog_components)

            if disp != FIRST_PARTY:
                non_first_party_paths.add(norm_path)
                if _is_code_or_build_file(norm_path):
                    skipped_sources[norm_path] = _policy_skip(norm_path, disp)
                for cid in decision.component_ids:
                    file_dispositions_by_comp[cid].add(disp)
                continue

            if decision.status in {"owned", "shared"}:
                comp_ids = decision.component_ids
                all_root = bool(comp_ids) and all(
                    comp_meta_by_id.get(cid, {}).get("root") == "." for cid in comp_ids
                )
                if all_root:
                    for cid in comp_ids:
                        root_owned_fp_by_comp[cid].append((norm_path, logical_id))
                        file_dispositions_by_comp[cid].add(FIRST_PARTY)
                        if decision.status == "shared":
                            for peer in comp_ids:
                                if peer != cid:
                                    root_shared_peers[norm_path].add((cid, peer))
                else:
                    for cid in comp_ids:
                        acc = areas[cid]
                        acc.source_paths.add(norm_path)
                        acc.entity_ids.add(logical_id)
                        file_dispositions_by_comp[cid].add(FIRST_PARTY)
                        if decision.status == "shared":
                            for peer in comp_ids:
                                if peer != cid:
                                    acc.shared_boundaries.add(f"shared-ownership:{peer}")
                    area_ids_by_path[norm_path] = comp_ids
            elif (
                decision.status == "ambiguous"
                and decision.basis == "no-ecosystem-match"
                and decision.candidates
                and all(comp_meta_by_id.get(cid, {}).get("root") == "." for cid in decision.candidates)
                and any(comp_meta_by_id.get(cid, {}).get("ecosystem") is not None for cid in decision.candidates)
            ):
                part_cid, part_name, part_root = _fallback_partition_key(norm_path)
                acc = areas.get(part_cid)
                if acc is None:
                    acc = _AreaAccumulator(
                        component_id=part_cid,
                        name=part_name,
                        ownership=FIRST_PARTY,
                        root=part_root,
                    )
                    areas[part_cid] = acc
                acc.source_paths.add(norm_path)
                acc.entity_ids.add(logical_id)
                file_dispositions_by_comp[part_cid].add(FIRST_PARTY)
                area_ids_by_path[norm_path] = (part_cid,)
            elif decision.status == "ambiguous":
                ambiguous_files[norm_path] = decision.candidates
            else:
                part_cid, part_name, part_root = _fallback_partition_key(norm_path)
                acc = areas.get(part_cid)
                if acc is None:
                    acc = _AreaAccumulator(
                        component_id=part_cid,
                        name=part_name,
                        ownership=FIRST_PARTY,
                        root=part_root,
                    )
                    areas[part_cid] = acc
                acc.source_paths.add(norm_path)
                acc.entity_ids.add(logical_id)
                file_dispositions_by_comp[part_cid].add(FIRST_PARTY)
                area_ids_by_path[norm_path] = (part_cid,)

    # Materialize root-scoped components: sub-partition across subsystem directories when multi-subsystem.
    root_subareas_by_comp: dict[str, tuple[str, ...]] = {}
    root_partition_depth_by_comp: dict[str, int] = {}
    path_subareas: dict[str, list[str]] = defaultdict(list)

    def _root_subkey_for_path(rel_path: str, depth_mode: int) -> tuple[str, str]:
        parts = PurePosixPath(rel_path).parts
        if len(parts) <= 1:
            return "root", "."
        if depth_mode == 2 and len(parts) >= 3:
            sub = f"{parts[0]}/{parts[1]}"
            return _sanitize_subarea_slug(sub), sub
        top = parts[0]
        return _sanitize_subarea_slug(top), top

    for cid, meta_entry in sorted(comp_meta_by_id.items()):
        if meta_entry["root"] != ".":
            continue
        owned_fp = list(root_owned_fp_by_comp.get(cid, ()))
        manifest_rel = meta_entry["manifest"]
        if (
            manifest_rel
            and not _is_excluded_target_path(manifest_rel)
            and dispositions.classify(manifest_rel) == FIRST_PARTY
            and all(p != manifest_rel for p, _ in owned_fp)
        ):
            m_fid = file_id_by_path.get(manifest_rel)
            if m_fid is not None:
                owned_fp.append((manifest_rel, m_fid))

        comp_disps = file_dispositions_by_comp.get(cid, set())
        effective_ownership = (
            FIRST_PARTY
            if FIRST_PARTY in comp_disps
            else (sorted(comp_disps)[0] if comp_disps else meta_entry["ownership"])
        )
        if effective_ownership != FIRST_PARTY:
            non_fp_comp_ids.add(cid)
            continue

        if not owned_fp:
            if not file_id_by_path or manifest_rel is not None:
                acc = _AreaAccumulator(
                    component_id=cid,
                    name=meta_entry["name"],
                    ownership=FIRST_PARTY,
                    root=".",
                    manifest=manifest_rel,
                    ecosystem=meta_entry["ecosystem"],
                )
                acc.entity_ids.update(meta_entry["logical_ids"])
                if (
                    manifest_rel
                    and not _is_excluded_target_path(manifest_rel)
                    and dispositions.classify(manifest_rel) == FIRST_PARTY
                ):
                    acc.source_paths.add(manifest_rel)
                areas[cid] = acc
            continue

        top_dirs = {
            PurePosixPath(p).parts[0]
            for p, _ in owned_fp
            if len(PurePosixPath(p).parts) >= 2
        }
        second_dirs = {
            f"{PurePosixPath(p).parts[0]}/{PurePosixPath(p).parts[1]}"
            for p, _ in owned_fp
            if len(PurePosixPath(p).parts) >= 3
        }
        depth_mode = 1 if len(top_dirs) >= 2 else (2 if len(top_dirs) == 1 and len(second_dirs) >= 2 else 0)

        if depth_mode == 0:
            acc = _AreaAccumulator(
                component_id=cid,
                name=meta_entry["name"],
                ownership=FIRST_PARTY,
                root=".",
                manifest=manifest_rel,
                ecosystem=meta_entry["ecosystem"],
            )
            acc.entity_ids.update(meta_entry["logical_ids"])
            for norm_p, fid in owned_fp:
                acc.source_paths.add(norm_p)
                acc.entity_ids.add(fid)
                path_subareas[norm_p].append(cid)
            areas[cid] = acc
            continue

        root_partition_depth_by_comp[cid] = depth_mode
        created_sub_cids: list[str] = []
        for norm_p, fid in owned_fp:
            sub_slug, sub_root = _root_subkey_for_path(norm_p, depth_mode)
            sub_cid = f"{cid}:{sub_slug}"
            acc = areas.get(sub_cid)
            if acc is None:
                base_name = str(meta_entry["name"])
                sub_name = f"{base_name}/{sub_slug}" if base_name and base_name != cid else sub_slug
                acc = _AreaAccumulator(
                    component_id=sub_cid,
                    name=sub_name,
                    ownership=FIRST_PARTY,
                    root=sub_root,
                    manifest=manifest_rel if sub_slug == "root" else None,
                    ecosystem=meta_entry["ecosystem"],
                )
                areas[sub_cid] = acc
                created_sub_cids.append(sub_cid)
            acc.source_paths.add(norm_p)
            acc.entity_ids.add(fid)
            path_subareas[norm_p].append(sub_cid)

        created_sorted = tuple(sorted(set(created_sub_cids)))
        root_subareas_by_comp[cid] = created_sorted
        anchor_sub_cid = f"{cid}:root" if f"{cid}:root" in areas else created_sorted[0]
        areas[anchor_sub_cid].entity_ids.update(meta_entry["logical_ids"])

    for norm_p, sub_list in path_subareas.items():
        area_ids_by_path[norm_p] = tuple(dict.fromkeys(sub_list))
    for norm_p, peer_pairs in root_shared_peers.items():
        mapped = area_ids_by_path.get(norm_p, ())
        if len(mapped) > 1:
            for c_a in mapped:
                for c_b in mapped:
                    if c_a != c_b:
                        areas[c_a].shared_boundaries.add(f"shared-ownership:{c_b}")
        else:
            for cid, peer in peer_pairs:
                for c_a in root_subareas_by_comp.get(cid, (cid,)):
                    if c_a in areas:
                        areas[c_a].shared_boundaries.add(f"shared-ownership:{peer}")

    for cid, disps in file_dispositions_by_comp.items():
        if cid not in areas:
            continue
        if FIRST_PARTY in disps:
            areas[cid].ownership = FIRST_PARTY
        elif areas[cid].ownership == FIRST_PARTY and disps:
            areas[cid].ownership = sorted(disps)[0]
            non_fp_comp_ids.add(cid)

    # A file whose folder belongs to several components alike is reviewed once, in an area of its own.
    target_root = Path(target_root_raw) if target_root_raw else None
    owner_marks: dict[str, tuple[str, ...]] = {}
    if ambiguous_files:
        # A manifest is already part of the area of its component.
        held = {path for acc in areas.values() if acc.ownership == FIRST_PARTY for path in acc.source_paths}
        listing = _project_lists(
            resolved_run_root, target_root, target_snapshot, catalog_components, file_location_by_path)
        for unread in listing.unread_manifests:
            gaps.append(producer_gap(
                GapCode.INPUT_UNAVAILABLE,
                f"{unread} could not be read, so files that only it lists are reviewed by folder",
                unit_id=BOARD_UNIT_ID,
                scope_id=unread,
                retryable=False,
            ))
        roots_by_comp: dict[str, set[str]] = defaultdict(set)
        for item in catalog_components:
            roots_by_comp[item["component_id"]].add(item["root"])
        names = {cid: re.sub(r"\s+", " ", str(meta["name"]))[:80] for cid, meta in comp_meta_by_id.items()}
        for path, candidates in sorted(ambiguous_files.items()):
            if path in held:
                continue
            shared_root = max(
                (root for cid in candidates for root in roots_by_comp[cid]
                 if root == "." or path.startswith(f"{root}/")),
                key=lambda root: (root != ".", len(root)),
                default=".",
            )
            listed = listing.owners.get(path, ())
            part_cid, part_name, part_root = _unresolved_partition(listed, shared_root, names)
            acc = areas.get(part_cid)
            if acc is None:
                acc = areas[part_cid] = _AreaAccumulator(
                    component_id=part_cid, name=part_name, ownership=FIRST_PARTY, root=part_root,
                )
            acc.source_paths.add(path)
            acc.entity_ids.add(file_id_by_path[path])
            area_ids_by_path[path] = (part_cid,)
            owner_marks[path] = tuple(
                f"{_LISTED_BY if listed == (cid,) else _UNRESOLVED_OWNER}{cid} ({names[cid]})"
                for cid in sorted({*listed, *candidates})
            )

    fact_paths = _paths_with_direct_facts(resolved_run_root, admitted_shards, (
        path for acc in areas.values() if acc.ownership == FIRST_PARTY for path in acc.source_paths
        if _is_non_executable_scaffolding_path(path) or path.lower().endswith(".json")
    ))
    scaffolding_cids = [
        cid for cid, acc in sorted(areas.items())
        if acc.ownership == FIRST_PARTY and _is_zero_code_scaffolding_area(acc.source_paths)
        and fact_paths.isdisjoint(acc.source_paths)
    ]
    if scaffolding_cids:
        scaffolding_set = set(scaffolding_cids)
        for parent_root_cid, sub_tuple in list(root_subareas_by_comp.items()):
            kept_subs = tuple(sc for sc in sub_tuple if sc not in scaffolding_set)
            if kept_subs:
                if any(sc in scaffolding_set for sc in sub_tuple) and parent_root_cid in comp_meta_by_id:
                    areas[kept_subs[0]].entity_ids.update(comp_meta_by_id[parent_root_cid]["logical_ids"])
                root_subareas_by_comp[parent_root_cid] = kept_subs
            else:
                root_subareas_by_comp.pop(parent_root_cid, None)
        for drop_cid in scaffolding_cids:
            dropped_acc = areas.pop(drop_cid, None)
            if dropped_acc is not None:
                for sp in dropped_acc.source_paths:
                    rem_cids = tuple(c for c in area_ids_by_path.get(sp, ()) if c != drop_cid)
                    if rem_cids:
                        area_ids_by_path[sp] = rem_cids
                    else:
                        area_ids_by_path.pop(sp, None)
                        skipped_sources[sp] = {"path": sp, "lines": None, "reason": _SKIP_NO_CODE}

    _CODE_EXTS = _EXECUTABLE_CODE_EXTS
    split_children_by_parent: dict[str, tuple[str, ...]] = {}
    split_parent_names: dict[str, str] = {}
    for orig_cid in sorted(list(areas.keys())):
        acc = areas[orig_cid]
        if acc.ownership != FIRST_PARTY or len(acc.source_paths) <= 1:
            continue
        code_files = [p for p in sorted(acc.source_paths) if PurePosixPath(p).suffix.lower() in _CODE_EXTS]
        if len(code_files) <= 1:
            continue
        code_stems_map: dict[str, list[str]] = defaultdict(list)
        cfg_files: list[str] = []
        static_files: list[str] = []
        for sp in sorted(acc.source_paths):
            pp = PurePosixPath(sp)
            if pp.suffix.lower() in _CODE_EXTS:
                stem_key = (pp.parent / pp.stem).as_posix()
                code_stems_map[stem_key].append(sp)
            elif sp in fact_paths or not _is_non_executable_scaffolding_path(sp):
                cfg_files.append(sp)
            else:
                static_files.append(sp)
        ordered_code_stems = sorted(code_stems_map.items(), key=lambda kv: kv[0])
        if len(ordered_code_stems) <= 1:
            continue
        merged_stems: list[tuple[str, list[str]]] = []
        pending_headers: list[str] = []
        for sk, sp_list in ordered_code_stems:
            if len(sp_list) == 1 and PurePosixPath(sp_list[0]).suffix.lower() in {".h", ".hh", ".hpp", ".hxx"} and len(ordered_code_stems) > 2:
                pending_headers.extend(sp_list)
                continue
            if pending_headers:
                sp_list = sorted([*pending_headers, *sp_list])
                pending_headers = []
            merged_stems.append((sk, sp_list))
        if pending_headers:
            if merged_stems:
                last_sk, last_list = merged_stems[-1]
                merged_stems[-1] = (last_sk, sorted([*last_list, *pending_headers]))
            else:
                merged_stems.append(("headers", sorted(pending_headers)))
        if len(merged_stems) <= 1:
            continue

        stem_chunks: list[list[tuple[str, list[str]]]] = []
        cur_chunk: list[tuple[str, list[str]]] = []
        cur_bytes = 0
        for sk, sp_list in merged_stems:
            st_bytes = sum(file_bytes_by_path.get(p, 0) for p in sp_list)
            if cur_chunk and (len(cur_chunk) >= _MAX_STEMS_PER_SLICE or (cur_bytes + st_bytes > _MAX_SLICE_SOURCE_BYTES)):
                stem_chunks.append(cur_chunk)
                cur_chunk = [(sk, sp_list)]
                cur_bytes = st_bytes
            else:
                cur_chunk.append((sk, sp_list))
                cur_bytes += st_bytes
        if cur_chunk:
            stem_chunks.append(cur_chunk)
        if len(stem_chunks) <= 1:
            continue
        if cfg_files:
            first_sk, first_list = stem_chunks[0][0]
            stem_chunks[0][0] = (first_sk, sorted([*cfg_files, *first_list]))

        for sp in static_files:
            skipped_sources[sp] = {"path": sp, "lines": None, "reason": _SKIP_NO_CODE}
        del areas[orig_cid]
        child_cids: list[str] = []
        comp_non_file_ids = {
            eid for eid in acc.entity_ids
            if eid not in {file_id_by_path.get(p) for p in acc.source_paths}
        }
        for chunk_idx, chunk in enumerate(stem_chunks):
            mod_num = chunk_idx + 1
            sub_cid = f"{orig_cid}:m{mod_num:02d}"
            stem_labels = [PurePosixPath(sk).name.replace("__build_cfg__", "build") for sk, _ in chunk]
            sub_name = f"{acc.name}/{'+'.join(stem_labels[:3])}"
            sub_acc = _AreaAccumulator(
                component_id=sub_cid,
                name=sub_name[:120],
                ownership=FIRST_PARTY,
                root=acc.root,
                manifest=acc.manifest if mod_num == 1 else None,
                ecosystem=acc.ecosystem,
                explicit_provenance=acc.explicit_provenance,
            )
            sub_acc.shared_boundaries.update(acc.shared_boundaries)
            if mod_num == 1:
                sub_acc.entity_ids.update(comp_non_file_ids)
            for _sk, sp_list in chunk:
                for sp in sp_list:
                    sub_acc.source_paths.add(sp)
                    fid = file_id_by_path.get(sp)
                    if fid is not None:
                        sub_acc.entity_ids.add(fid)
                    prev_mapped = [c for c in area_ids_by_path.get(sp, ()) if c != orig_cid]
                    area_ids_by_path[sp] = tuple(dict.fromkeys([*prev_mapped, sub_cid]))
            areas[sub_cid] = sub_acc
            child_cids.append(sub_cid)
        split_children_by_parent[orig_cid] = tuple(child_cids)
        split_parent_names[orig_cid] = acc.name
        for parent_root_cid, sub_tuple in list(root_subareas_by_comp.items()):
            if orig_cid in sub_tuple:
                expanded: list[str] = []
                for sc in sub_tuple:
                    if sc == orig_cid:
                        expanded.extend(child_cids)
                    else:
                        expanded.append(sc)
                root_subareas_by_comp[parent_root_cid] = tuple(expanded)

    # The areas of files without a single owner get their evidence next to the other areas, never instead of them:
    # the content of every other area, and with it a recorded answer about it, does not depend on them.
    unresolved_by_path = {
        # Documentation of an area that was split stays with the area that there was before.
        path: cids for path in owner_marks if (cids := tuple(cid for cid in area_ids_by_path.pop(path, ()) if cid in areas))
    }
    unresolved_cids = {cid for cids in unresolved_by_path.values() for cid in cids}
    unresolved_build_cids = tuple(sorted(
        cid for cid in unresolved_cids if _area_accepts_unanchored_build_action(areas[cid].source_paths)
    ))
    unresolved_placed: dict[str, tuple[str, ...]] = {}

    def _unresolved_areas(path_hint: Any) -> tuple[str, ...]:
        if not unresolved_by_path or not isinstance(path_hint, str):
            return ()
        if path_hint not in unresolved_placed:
            unresolved_placed[path_hint] = unresolved_by_path.get(_normalize_rel_path(path_hint) or "", ())
        return unresolved_placed[path_hint]

    def _only_settled_area() -> tuple[str, ...]:
        if len(areas) - len(unresolved_cids) != 1:
            return ()
        return tuple(cid for cid in areas if cid not in unresolved_cids)

    # Millions of rows name the same few files, so each file is placed once.
    placed: dict[tuple[str | None, str | None], tuple[str, ...]] = {}

    def _resolve_target_components(comp_hint: Any, path_hint: Any) -> tuple[str, ...]:
        key = (comp_hint if isinstance(comp_hint, str) else None, path_hint if isinstance(path_hint, str) else None)
        if key not in placed:
            placed[key] = _place(*key)
        return placed[key]

    def _place(comp_hint: str | None, path_hint: str | None) -> tuple[str, ...]:
        norm_p = _normalize_rel_path(path_hint)
        if norm_p is not None:
            if _is_excluded_target_path(norm_p):
                return ()
            if norm_p in non_first_party_paths or dispositions.classify(norm_p) != FIRST_PARTY:
                return ()
            if norm_p in area_ids_by_path:
                return tuple(c for c in area_ids_by_path[norm_p] if c in areas)
            own = resolve_ownership(norm_p, catalog_components)
            if own.component_ids:
                resolved_cids: list[str] = []
                for c in own.component_ids:
                    if c in root_subareas_by_comp:
                        sub_slug, _ = _root_subkey_for_path(norm_p, root_partition_depth_by_comp.get(c, 1))
                        sub_cid = f"{c}:{sub_slug}"
                        if sub_cid in areas:
                            resolved_cids.append(sub_cid)
                    elif c in areas and areas[c].ownership == FIRST_PARTY:
                        resolved_cids.append(c)
                if resolved_cids:
                    return tuple(dict.fromkeys(resolved_cids))
            part_cid, _, _ = _fallback_partition_key(norm_p)
            if part_cid in areas:
                return (part_cid,)
            return ()

        if isinstance(comp_hint, str):
            if comp_hint in areas and areas[comp_hint].ownership == FIRST_PARTY:
                return (comp_hint,)
            if comp_hint in split_children_by_parent:
                return split_children_by_parent[comp_hint][:1]
            if comp_hint in root_subareas_by_comp:
                root_cid = f"{comp_hint}:root"
                if root_cid in areas:
                    return (root_cid,)
                return root_subareas_by_comp[comp_hint][:1]
        return ()

    # 3. Inspect all admitted dissection shards for availability, entities, graph scopes, boundaries, and binary fallback.
    run_available_families: set[str] = set()
    binary_functions_present = False
    # Every function, graph fact, guard and build fact of an area, without a limit; slicing distributes them.
    area_constructs: dict[str, dict[str, Construct]] = defaultdict(dict)
    # The analysis index repeats sinks and entry points of the graph: (kind, name, path, line) -> graph entity.
    graph_facts: set[tuple[str, str, str, int]] = set()
    repeated_facts: list[tuple[str, tuple[str, str, str, int], Construct]] = []
    # Several producers report the same function: (path, line, name) -> its entities.
    area_functions: dict[str, dict[tuple[str, int, str], list[Construct]]] = defaultdict(lambda: defaultdict(list))
    area_callable_ast: dict[str, dict[str, Construct]] = defaultdict(dict)
    area_other_symbols: dict[str, dict[str, tuple[int, Construct]]] = defaultdict(dict)
    area_shared_builds: dict[str, list[str]] = defaultdict(list)
    area_debug_symbols: dict[str, dict[str, None]] = defaultdict(dict)
    unnamed: Counter[str] = Counter()  # Records, not identities: a debug file can have millions.

    def _construct(eid: str, row: Any, *, spans: bool = True, direct_fact: bool = False) -> Construct:
        start = row["start_line"] if isinstance(row["start_line"], int) else 0
        end = row["end_line"] if isinstance(row["end_line"], int) else 0
        return Construct(
            eid, _normalize_rel_path(row["path"]) or "", start, max(start, end), spans=spans, direct_fact=direct_fact,
        )

    def _add_symbol(cid: str, tier: int, row: Any, eid: str) -> None:
        if tier >= 3:
            area_other_symbols[cid].setdefault(eid, (tier, _construct(eid, row, spans=False)))
            return
        item = _construct(eid, row)
        name = str(row["name"] or "").rsplit("::", 1)[-1]
        area_functions[cid][(item.path, item.start_line, name if item.start_line else eid)].append(item)
    cids_by_source_eid: dict[str, list[str]] = defaultdict(list)
    for _cid_k, _acc_v in sorted(areas.items()):
        if _acc_v.ownership == FIRST_PARTY and _cid_k not in unresolved_cids:
            for _eid_v in _acc_v.entity_ids:
                if _eid_v.startswith("asr:source_file:"):
                    cids_by_source_eid[_eid_v].append(_cid_k)

    unresolved_by_source_eid = {
        file_id_by_path[path]: cids for path, cids in unresolved_by_path.items() if path in file_id_by_path
    }

    compile_flags: list[Mapping[str, Any]] = []
    # A shard can hold tens of gigabytes. Its rows are read once, in the order they are stored, and never sorted;
    # only what an item can name is kept of them.
    for shard in admitted_shards:
        name = str(shard.get("name") or "")
        shard_id = str(shard.get("shard_id", "default"))
        producer = shard.get("producer") if isinstance(shard.get("producer"), Mapping) else {}
        query_set = str(producer.get("query_set") or "")

        if name == "precomputed" and (query_set == "scanner_correlation" or shard_id == "qs-scanner_correlation"):
            continue

        with closing(_open_readonly_shard(resolved_run_root, shard)) as db:
            if name == "precomputed" and query_set == "build_provenance":
                compile_flags += [json.loads(row["payload_json"])["result"] for row in db.execute(
                    "SELECT payload_json FROM entities WHERE name = ? ORDER BY identity", (f"{query_set} {COMPILE_FLAGS}",))]
            meta = dict(db.execute("SELECT key, value FROM metadata").fetchall())
            try:
                kind_counts = json.loads(meta.get("entity_kind_counts", "{}"))
            except (TypeError, ValueError):
                kind_counts = {}
            if not isinstance(kind_counts, Mapping) or not kind_counts:
                kind_counts = dict(
                    db.execute("SELECT kind, count(*) FROM entities GROUP BY kind").fetchall()
                )
            entity_total = sum(int(v) for v in kind_counts.values())

            shard_families = _classify_shard_dissection_families(shard, kind_counts, entity_total)
            run_available_families.update(shard_families)
            if name in {"binary", "build_security"} and int(kind_counts.get("binary_function", 0) or 0) > 0:
                binary_functions_present = True

            if name == "graph" and entity_total > 0:
                g_rows = db.execute(
                    "SELECT e.identity, e.kind, e.name, e.text, e.payload_json, l.path, l.start_line, l.end_line "
                    "FROM entities e LEFT JOIN locations l ON l.entity_id = e.identity "
                    "WHERE e.kind != 'tool_observation' ORDER BY e.identity"
                )
                for grow in g_rows:
                    gid = _safe_logical_id(grow["identity"])
                    if gid is None:
                        continue
                    try:
                        gpayload = json.loads(grow["payload_json"]) if grow["payload_json"] else {}
                    except (TypeError, ValueError):
                        gpayload = {}
                    if not isinstance(gpayload, Mapping):
                        continue
                    scope_obj = gpayload.get("scope") if isinstance(gpayload.get("scope"), Mapping) else {}
                    scope_id = scope_obj.get("scope_id") or gpayload.get("scope_id") or producer.get("scope_id")
                    comp_hint = scope_obj.get("component_id") or gpayload.get("component_id") or producer.get("component_id")
                    targets = _resolve_target_components(comp_hint, grow["path"])
                    targets = (*(targets or _only_settled_area()), *_unresolved_areas(grow["path"]))
                    adm_block = gpayload.get("admissibility") if isinstance(gpayload.get("admissibility"), Mapping) else {}
                    is_direct_graph = adm_block.get("direct_eligible") is True
                    gkind = str(grow["kind"] or "")
                    for cid in targets:
                        if isinstance(scope_id, str) and _SCOPE_ID_RE.fullmatch(scope_id):
                            areas[cid].graph_scopes.add(scope_id)
                        areas[cid].local_sources.add("code_graph")
                        if is_direct_graph:
                            if gkind in {"dataflow_path", "entry_point", "sink_site", "range_fact"}:
                                fact = _construct(gid, grow, direct_fact=True)
                                area_constructs[cid].setdefault(gid, fact)
                                graph_facts.add((gkind, str(grow["name"] or ""), fact.path, fact.start_line))
                            elif gkind == "guard_fact":
                                area_constructs[cid].setdefault(gid, _construct(gid, grow))
                        if gkind == "symbol":
                            _add_symbol(cid, _classify_symbol_tier(grow["name"], grow["text"], gpayload), grow, gid)
                        elif gkind == "ast_node" and str(grow["name"] or "") in _CALLABLE_AST_NODE_TYPES:
                            area_callable_ast[cid].setdefault(gid, _construct(gid, grow))

            elif name == "binary" and "binary_decompilation" in shard_families:
                b_rows = db.execute(
                    "SELECT e.identity, e.kind, e.name, e.payload_json, l.path "
                    "FROM entities e LEFT JOIN locations l ON l.entity_id = e.identity "
                    "WHERE e.kind != 'tool_observation' ORDER BY e.identity"
                )
                binary_id = str(producer.get("binary_id") or shard_id)
                for brow in b_rows:
                    bid = _safe_logical_id(brow["identity"])
                    if bid is None:
                        continue
                    try:
                        bpayload = json.loads(brow["payload_json"]) if brow["payload_json"] else {}
                    except (TypeError, ValueError):
                        bpayload = {}
                    comp_hint = bpayload.get("component_id") if isinstance(bpayload, Mapping) else None
                    targets = _resolve_target_components(comp_hint, brow["path"])
                    if not targets and not catalog_components and not file_id_by_path:
                        bin_cid = f"binary:{binary_id}"
                        acc = areas.get(bin_cid)
                        if acc is None:
                            acc = _AreaAccumulator(
                                component_id=bin_cid,
                                name=binary_id,
                                ownership=FIRST_PARTY,
                                explicit_provenance=SelectionProvenance.BLIND_INVENTORY,
                            )
                            areas[bin_cid] = acc
                            placed.clear()
                        targets = (bin_cid,)
                    else:
                        targets = (*(targets or _only_settled_area()), *_unresolved_areas(brow["path"]))
                    passed_over = False
                    for cid in targets:
                        if len(areas[cid].entity_ids) < MAX_AREA_ARTIFACTS:
                            areas[cid].entity_ids.add(bid)
                        elif bid not in areas[cid].entity_ids:
                            passed_over = True
                        areas[cid].local_sources.add("binary_decompilation")
                    unnamed["build artifact"] += passed_over

            elif name == "artifacts" and "artifacts" in shard_families:
                a_rows = db.execute(
                    "SELECT e.identity, e.kind, e.payload_json, l.path "
                    "FROM entities e LEFT JOIN locations l ON l.entity_id = e.identity "
                    "WHERE e.kind != 'tool_observation' ORDER BY e.identity"
                )
                for arow in a_rows:
                    aid = _safe_logical_id(arow["identity"])
                    if aid is None:
                        continue
                    try:
                        apayload = json.loads(arow["payload_json"]) if arow["payload_json"] else {}
                    except (TypeError, ValueError):
                        apayload = {}
                    comp_hint = (
                        apayload.get("component_id") or apayload.get("component")
                        if isinstance(apayload, Mapping) else None
                    )
                    targets = (*_resolve_target_components(comp_hint, arow["path"]), *_unresolved_areas(arow["path"]))
                    passed_over = False
                    for cid in targets:
                        if len(areas[cid].entity_ids) < MAX_AREA_ARTIFACTS:
                            areas[cid].entity_ids.add(aid)
                        elif aid not in areas[cid].entity_ids:
                            passed_over = True
                        areas[cid].local_sources.add("artifacts")
                    unnamed["build artifact"] += passed_over

            elif name == "precomputed" and "dfd_flows" in shard_families:
                p_rows = db.execute(
                    "SELECT e.identity, e.payload_json, l.path "
                    "FROM entities e LEFT JOIN locations l ON l.entity_id = e.identity "
                    "WHERE e.kind != 'tool_observation' ORDER BY e.identity"
                )
                for prow in p_rows:
                    if _safe_logical_id(prow["identity"]) is None:
                        continue
                    try:
                        ppayload = json.loads(prow["payload_json"]) if prow["payload_json"] else {}
                    except (TypeError, ValueError):
                        ppayload = {}
                    if not isinstance(ppayload, Mapping):
                        continue
                    res = ppayload.get("result") if isinstance(ppayload.get("result"), Mapping) else ppayload
                    boundary_id = res.get("boundary_id")
                    candidate_paths: list[Any] = [prow["path"], ppayload.get("subject_path")]
                    if isinstance(res.get("source_paths"), (list, tuple)):
                        candidate_paths.extend(res["source_paths"])
                    touched_cids: set[str] = set()
                    touched_unresolved: set[str] = set()
                    for cp in candidate_paths:
                        touched_cids.update(_resolve_target_components(res.get("component_id"), cp))
                        touched_unresolved.update(_unresolved_areas(cp))
                    for cid in touched_cids | touched_unresolved:
                        areas[cid].local_sources.add("dfd_flows")
                        if isinstance(boundary_id, str) and boundary_id.strip() and len(boundary_id) <= 128:
                            areas[cid].shared_boundaries.add(boundary_id.strip())
                    if len(touched_cids) > 1:
                        for cid in touched_cids:
                            for peer in touched_cids:
                                if peer != cid:
                                    areas[cid].shared_boundaries.add(f"dfd:{peer}")
                    for cid in touched_unresolved:
                        areas[cid].shared_boundaries.update(
                            f"dfd:{peer}" for peer in touched_cids | touched_unresolved if peer != cid)

            elif name == "analysis":
                if int(kind_counts.get("entry_point", 0)) + int(kind_counts.get("sink_site", 0)) > 0:
                    ac_rows = db.execute(
                        "SELECT e.identity, e.kind, e.name, l.path, l.start_line, l.end_line "
                        "FROM entities e LEFT JOIN locations l ON l.entity_id = e.identity "
                        "WHERE e.kind IN ('entry_point', 'sink_site')"
                    )
                    for acrow in ac_rows:
                        acid = _safe_logical_id(acrow["identity"])
                        if acid is None:
                            continue
                        fact = _construct(acid, acrow, direct_fact=True)
                        place = (str(acrow["kind"]), str(acrow["name"] or ""), fact.path, fact.start_line)
                        for cid in (*_resolve_target_components(None, acrow["path"]), *_unresolved_areas(acrow["path"])):
                            repeated_facts.append((cid, place, fact))
                if int(kind_counts.get("symbol", 0)) > 0:
                    s_rows = db.execute(
                        "SELECT e.identity, e.name, e.text, e.payload_json, l.path, l.start_line, l.end_line "
                        "FROM entities e LEFT JOIN locations l ON l.entity_id = e.identity "
                        "WHERE e.kind = 'symbol' ORDER BY e.identity"
                    )
                    for srow in s_rows:
                        sid = _safe_logical_id(srow["identity"])
                        if sid is None:
                            continue
                        try:
                            spayload = json.loads(srow["payload_json"]) if srow["payload_json"] else {}
                        except (TypeError, ValueError):
                            spayload = {}
                        tier = _classify_symbol_tier(srow["name"], srow["text"], spayload if isinstance(spayload, Mapping) else None)
                        comp_hint = spayload.get("component_id") if isinstance(spayload, Mapping) else None
                        for cid in (*_resolve_target_components(comp_hint, srow["path"]), *_unresolved_areas(srow["path"])):
                            _add_symbol(cid, tier, srow, sid)
                if int(kind_counts.get("ast_node", 0)) > 0:
                    ast_ph = ",".join("?" for _ in _CALLABLE_AST_NODE_TYPES)
                    ast_rows = db.execute(
                        f"SELECT e.identity, l.path, l.start_line, l.end_line FROM entities e LEFT JOIN locations l ON l.entity_id = e.identity "
                        # The unary plus makes SQLite find them by name: by kind it would read every syntax node.
                        f"WHERE +e.kind = 'ast_node' AND e.name IN ({ast_ph}) ORDER BY e.identity",
                        _CALLABLE_AST_NODE_TYPES,
                    )
                    for ast_row in ast_rows:
                        aid = _safe_logical_id(ast_row["identity"])
                        if aid is None:
                            continue
                        for cid in (*_resolve_target_components(None, ast_row["path"]), *_unresolved_areas(ast_row["path"])):
                            area_callable_ast[cid].setdefault(aid, _construct(aid, ast_row))

            elif name in {"build", "build_security"} and "build_receipts" in shard_families:
                bf_rows = db.execute(
                    "SELECT e.identity, e.kind, e.payload_json, l.path "
                    "FROM entities e LEFT JOIN locations l ON l.entity_id = e.identity "
                    "WHERE e.kind IN ('build_action', 'compile_unit') ORDER BY e.identity"
                )
                for bfrow in bf_rows:
                    bfid = _safe_logical_id(bfrow["identity"])
                    if bfid is None:
                        continue
                    try:
                        bfpayload = json.loads(bfrow["payload_json"]) if bfrow["payload_json"] else {}
                    except (TypeError, ValueError):
                        bfpayload = {}
                    comp_hint = bfpayload.get("component_id") if isinstance(bfpayload, Mapping) else None
                    fact_path = _normalize_rel_path(bfrow["path"]) or ""
                    targets = _resolve_target_components(comp_hint, bfrow["path"])
                    unresolved = dict.fromkeys(_unresolved_areas(bfrow["path"]))
                    if not targets and isinstance(bfpayload, Mapping):
                        resolved_from_payload: list[str] = []
                        for cand_bp in _extract_build_action_candidate_paths(bfpayload):
                            unresolved.update(dict.fromkeys(_unresolved_areas(cand_bp)))
                            for resolved_cid in _resolve_target_components(comp_hint, cand_bp):
                                if resolved_cid not in resolved_from_payload:
                                    resolved_from_payload.append(resolved_cid)
                        if resolved_from_payload:
                            targets = tuple(resolved_from_payload)
                    shared = not targets and bfrow["kind"] == "build_action"
                    if shared:
                        fp_all = tuple(
                            c for c, a in areas.items() if a.ownership == FIRST_PARTY and c not in unresolved_cids)
                        fp_build = tuple(
                            c for c in fp_all if _area_accepts_unanchored_build_action(areas[c].source_paths)
                        )
                        targets = fp_build if fp_build else fp_all
                        if not unresolved:
                            targets = (*targets, *unresolved_build_cids)
                    for cid in unresolved:
                        area_constructs[cid].setdefault(bfid, Construct(bfid, fact_path))
                    passed_over = False
                    for cid in targets:
                        if not shared:
                            area_constructs[cid].setdefault(bfid, Construct(bfid, fact_path))
                        elif len(area_shared_builds[cid]) < MAX_AREA_SHARED_BUILD_ACTIONS:
                            if bfid not in area_shared_builds[cid]:
                                area_shared_builds[cid].append(bfid)
                        elif bfid not in area_shared_builds[cid]:
                            passed_over = True
                    unnamed["build action without a component"] += passed_over

            elif name == "debug_symbols" and "debug_symbols" in shard_families:
                cu_cids: dict[tuple[str, str], set[str]] = defaultdict(set)
                cu_unresolved: dict[tuple[str, str], set[str]] = defaultdict(set)

                def _resolve_dbg_targets(
                    comp_hint: Any,
                    raw_path: Any,
                    src_id: str | None,
                ) -> tuple[str, ...]:
                    if isinstance(raw_path, str) and raw_path.strip():
                        if is_system_or_builtin_path(raw_path) or is_third_party_path(raw_path):
                            return ()
                        direct = _resolve_target_components(comp_hint, raw_path)
                        if direct:
                            return direct
                        norm_dp = _normalize_rel_path(raw_path)
                        if norm_dp and norm_dp.startswith("source/"):
                            stripped = _resolve_target_components(comp_hint, norm_dp.removeprefix("source/"))
                            if stripped:
                                return stripped
                        return ()
                    if src_id and src_id in cids_by_source_eid:
                        return tuple(c for c in cids_by_source_eid[src_id] if c in areas)
                    if comp_hint is not None:
                        return _resolve_target_components(comp_hint, None)
                    return ()

                def _unresolved_dbg_areas(raw_path: Any, src_id: str | None) -> tuple[str, ...]:
                    if not isinstance(raw_path, str) or not raw_path.strip():
                        return unresolved_by_source_eid.get(src_id or "", ())
                    return _unresolved_areas(raw_path) or _unresolved_areas(
                        (_normalize_rel_path(raw_path) or "").removeprefix("source/"))

                def _debug_records() -> Iterable[
                    tuple[str, str, str, str, str, str, tuple[str, ...], tuple[str, ...]]
                ]:
                    for drow in db.execute(
                        "SELECT e.identity, e.kind, e.name, e.payload_json, l.path "
                        "FROM entities e LEFT JOIN locations l ON l.entity_id = e.identity "
                        "WHERE e.kind IN ('compile_unit', 'ir_entity', 'symbol')"
                    ):
                        did = _safe_logical_id(drow["identity"])
                        if did is None:
                            continue
                        try:
                            dpayload = json.loads(drow["payload_json"]) if drow["payload_json"] else {}
                        except (TypeError, ValueError):
                            dpayload = {}
                        if not isinstance(dpayload, Mapping) or _payload_is_sast_only(dpayload):
                            continue
                        if dpayload.get("inlinee_is_system") is True or dpayload.get("inlinee_is_third_party") is True:
                            continue
                        eff_dpath = drow["path"] or dpayload.get("source_path")
                        if isinstance(eff_dpath, str) and eff_dpath.strip():
                            if is_system_or_builtin_path(eff_dpath) or is_third_party_path(eff_dpath):
                                continue
                        dname = str(drow["name"] or "")
                        src_eid = _safe_logical_id(dpayload.get("source_identity"))
                        if not eff_dpath and not src_eid and is_stdlib_or_compiler_symbol(
                            dname,
                            linkage_name=str(dpayload.get("linkage_name") or ""),
                            qualified_name=str(dpayload.get("qualified_name") or ""),
                        ):
                            continue
                        comp_hint = dpayload.get("component_id")
                        targets = _resolve_dbg_targets(comp_hint, eff_dpath, src_eid)
                        unresolved = _unresolved_dbg_areas(eff_dpath, src_eid)
                        art_id = _safe_logical_id(dpayload.get("artifact_identity")) or ""
                        dkind = str(drow["kind"] or "")
                        rkind = str(dpayload.get("record_kind") or "")
                        nkey = str(dpayload.get("native_key") or "")
                        pkey = str(dpayload.get("parent_key") or "")
                        yield did, dkind, rkind, art_id, nkey, pkey, targets, unresolved

                for _did, dkind, rkind, art_id, nkey, pkey, targets, unresolved in _debug_records():
                    for units, cids in ((cu_cids, targets), (cu_unresolved, unresolved)):
                        if not cids or not art_id:
                            continue
                        if dkind == "compile_unit" or rkind == "compilation_unit":
                            if nkey:
                                units[(art_id, nkey)].update(cids)
                        elif pkey and rkind == "symbol":
                            units[(art_id, pkey)].update(cids)

                # A record can belong to an area only through its compile unit, and that can be stored after it.
                rkind_rank = {"type_layout": 0, "inline_frame": 1, "symbol": 2, "compilation_unit": 3}
                images: dict[str, dict[str, tuple[int, str]]] = defaultdict(dict)
                records: dict[str, _FirstInOrder] = defaultdict(lambda: _FirstInOrder(MAX_AREA_DEBUG_SYMBOLS))
                for did, dkind, rkind, art_id, _nkey, pkey, targets, unresolved in _debug_records():
                    if not targets and art_id:
                        targets = tuple(sorted(cu_cids.get((art_id, pkey), ()))) if pkey else ()
                    if not unresolved and art_id and pkey:
                        unresolved = tuple(sorted(cu_unresolved.get((art_id, pkey), ())))
                    targets = (*targets, *unresolved)
                    place = (rkind_rank.get(rkind, 4), did)
                    is_record = False
                    for cid in targets:
                        areas[cid].local_sources.add("debug_symbols")
                        known = areas[cid].entity_ids
                        if art_id.startswith(_DEBUG_ARTIFACT_PREFIXES) and art_id not in known:
                            images[cid][art_id] = min(place, images[cid].get(art_id, place))
                        if (
                            dkind in {"ir_entity", "symbol"}
                            and rkind in {"type_layout", "inline_frame", "symbol", ""}
                            and did not in known
                        ):
                            records[cid].add(place)
                            is_record = True
                    unnamed["debug record"] += is_record
                named: set[str] = set()
                for cid in sorted(set(images) | set(records)):
                    in_order = sorted([
                        *((*place, 0, art_id) for art_id, place in images[cid].items()),
                        *((*place, 1, place[1]) for place in records[cid].items()),
                    ])
                    bucket = area_debug_symbols[cid]
                    for *_, identity in in_order:
                        if len(bucket) < MAX_AREA_DEBUG_SYMBOLS or identity in bucket:
                            bucket[identity] = None
                            named.add(identity)
                in_images = {art_id for of_area in images.values() for art_id in of_area}
                unnamed["debug record"] += len(in_images - named) - len(named - in_images)

    for cid, place, fact in repeated_facts:
        if not fact.start_line or place not in graph_facts:
            area_constructs[cid].setdefault(fact.entity_id, fact)

    function_spans: dict[str, set[tuple[int, int]]] = defaultdict(set)
    for cid in sorted(set(area_functions) | set(area_callable_ast)):
        named_at: set[tuple[str, int]] = set()
        for (path, line, _name), same in sorted(area_functions.get(cid, {}).items()):
            chosen = min(same, key=lambda item: (item.start_line - item.end_line, item.entity_id))
            area_constructs[cid].setdefault(chosen.entity_id, chosen)
            if line:
                named_at.add((path, line))
                function_spans[path].update((item.start_line, item.end_line) for item in same)
        for eid, item in sorted(area_callable_ast.get(cid, {}).items()):
            if item.start_line:
                function_spans[item.path].add((item.start_line, item.end_line))
            if (item.path, item.start_line) not in named_at:
                area_constructs[cid].setdefault(eid, item)

    # 4. Read ``tags`` shards for SAST-blind behavior tags, tag cloud, PII metadata, and SAST-only nominations.
    tag_cloud_counts: Counter[str] = Counter()
    raw_tag_rows: list[tuple[str, str, dict[str, Any], str | None]] = []
    sast_assignment_ids: set[str] = set()

    for shard in shards_by_name.get("tags", ()):
        with closing(_open_readonly_shard(resolved_run_root, shard)) as db:
            t_rows = db.execute(
                "SELECT e.identity, e.kind, e.native_id, e.name, e.payload_json, l.path "
                "FROM entities e LEFT JOIN locations l ON l.entity_id = e.identity "
                "ORDER BY e.identity"
            ).fetchall()
        for trow in t_rows:
            row_id = str(trow["identity"] or "")
            try:
                tpayload = json.loads(trow["payload_json"]) if trow["payload_json"] else {}
            except (TypeError, ValueError):
                tpayload = {}
            if not isinstance(tpayload, Mapping):
                continue
            tag = str(tpayload.get("tag") or trow["name"] or "").strip()
            assignment_id = str(tpayload.get("assignment_id") or trow["native_id"] or row_id)
            if row_id.startswith(TOOL_OBSERVATION_PREFIX) or _is_direct_sast_tag_record(tpayload, tag):
                sast_assignment_ids.add(assignment_id)
            raw_tag_rows.append((row_id, assignment_id, dict(tpayload), trow["path"]))

    # Propagate SAST taint across crosswalk ``derived_from`` edges.
    changed = True
    while changed:
        changed = False
        for _row_id, assignment_id, tpayload, _loc_path in raw_tag_rows:
            if assignment_id in sast_assignment_ids:
                continue
            derived = tpayload.get("derived_from")
            if isinstance(derived, (list, tuple)) and derived:
                if all(str(parent) in sast_assignment_ids for parent in derived):
                    sast_assignment_ids.add(assignment_id)
                    changed = True

    # Pre-resolve per-assignment target subareas and non-first-party exclusions across ``derived_from`` edges.
    assignment_targets: dict[str, set[str]] = defaultdict(set)
    assignment_unresolved: dict[str, set[str]] = defaultdict(set)
    non_fp_assignment_ids: set[str] = set()
    for _row_id, assignment_id, tpayload, loc_path in raw_tag_rows:
        if assignment_id in sast_assignment_ids:
            continue
        subject = tpayload.get("subject") if isinstance(tpayload.get("subject"), Mapping) else {}
        comp_hint = subject.get("component_id") or tpayload.get("component_id")
        path_hint = subject.get("path") or tpayload.get("path") or loc_path
        norm_p = _normalize_rel_path(path_hint)
        if norm_p is not None:
            if _is_excluded_target_path(norm_p) or norm_p in non_first_party_paths or dispositions.classify(norm_p) != FIRST_PARTY:
                non_fp_assignment_ids.add(assignment_id)
            else:
                assignment_targets[assignment_id].update(_resolve_target_components(comp_hint, norm_p))
                if unresolved := _unresolved_areas(norm_p):
                    assignment_unresolved[assignment_id].update(unresolved)
        else:
            ev_list = tpayload.get("evidence")
            if isinstance(ev_list, (list, tuple)) and ev_list:
                ev_fp_targets: set[str] = set()
                saw_ev_path = False
                for ev in ev_list:
                    if not isinstance(ev, Mapping):
                        continue
                    ev_p = _normalize_rel_path(ev.get("path") or (ev.get("location") or {}).get("path"))
                    if ev_p is not None:
                        saw_ev_path = True
                        if not _is_excluded_target_path(ev_p) and ev_p not in non_first_party_paths and dispositions.classify(ev_p) == FIRST_PARTY:
                            ev_fp_targets.update(_resolve_target_components(comp_hint, ev_p))
                            if unresolved := _unresolved_areas(ev_p):
                                assignment_unresolved[assignment_id].update(unresolved)
                if ev_fp_targets:
                    assignment_targets[assignment_id].update(ev_fp_targets)
                elif saw_ev_path:
                    non_fp_assignment_ids.add(assignment_id)

    prop_changed = True
    while prop_changed:
        prop_changed = False
        for _row_id, assignment_id, tpayload, _loc_path in raw_tag_rows:
            if assignment_id in sast_assignment_ids or assignment_id in non_fp_assignment_ids:
                continue
            derived = tpayload.get("derived_from")
            if not isinstance(derived, (list, tuple)) or not derived:
                continue
            parent_ids = [str(p) for p in derived]
            if not assignment_targets.get(assignment_id) and all(p in non_fp_assignment_ids for p in parent_ids):
                non_fp_assignment_ids.add(assignment_id)
                prop_changed = True
                continue
            if str(tpayload.get("crosswalk_rule") or "") == "collation:component-rollup":
                continue
            before_len = len(assignment_targets[assignment_id])
            for pid in parent_ids:
                assignment_targets[assignment_id].update(assignment_targets.get(pid, ()))
            if len(assignment_targets[assignment_id]) > before_len:
                prop_changed = True

    prop_changed = bool(assignment_unresolved)
    while prop_changed:
        prop_changed = False
        for _row_id, assignment_id, tpayload, _loc_path in raw_tag_rows:
            derived = tpayload.get("derived_from")
            if (
                assignment_id in sast_assignment_ids
                or not isinstance(derived, (list, tuple))
                or str(tpayload.get("crosswalk_rule") or "") == "collation:component-rollup"
            ):
                continue
            inherited = {cid for pid in derived for cid in assignment_unresolved.get(str(pid), ())}
            if not inherited <= assignment_unresolved.get(assignment_id, set()):
                assignment_unresolved[assignment_id].update(inherited)
                prop_changed = True

    sast_nominated_unmatched: dict[str, str] = {}
    clean_tag_seen = False

    for row_id, assignment_id, tpayload, loc_path in raw_tag_rows:
        subject = tpayload.get("subject") if isinstance(tpayload.get("subject"), Mapping) else {}
        comp_hint = subject.get("component_id") or tpayload.get("component_id")
        path_hint = subject.get("path") or tpayload.get("path") or loc_path

        if assignment_id in sast_assignment_ids:
            if (
                isinstance(comp_hint, str)
                and comp_hint.strip()
                and comp_hint not in areas
                and comp_hint not in root_subareas_by_comp
                and comp_hint not in non_fp_comp_ids
            ):
                if not _is_excluded_target_path(comp_hint):
                    sast_nominated_unmatched.setdefault(comp_hint, comp_hint)
            elif path_hint:
                norm_p = _normalize_rel_path(path_hint)
                if (
                    norm_p
                    and not _is_excluded_target_path(norm_p)
                    and norm_p not in non_first_party_paths
                    and dispositions.classify(norm_p) == FIRST_PARTY
                    and not _resolve_target_components(None, norm_p)
                    and not _unresolved_areas(norm_p)
                ):
                    part_cid, part_name, _ = _fallback_partition_key(norm_p)
                    sast_nominated_unmatched.setdefault(part_cid, part_name)
            continue

        unresolved = tuple(sorted(assignment_unresolved.get(assignment_id, ())))
        settled = assignment_id not in non_fp_assignment_ids
        if not settled and not unresolved:
            continue

        crosswalk_rule = str(tpayload.get("crosswalk_rule") or "")
        if (
            crosswalk_rule == "collation:component-rollup"
            and isinstance(comp_hint, str)
            and comp_hint in root_subareas_by_comp
        ):
            continue

        tag = str(tpayload.get("tag") or "").strip()
        if not settled:
            targets = ()
        elif assignment_targets.get(assignment_id):
            targets = tuple(sorted(c for c in assignment_targets[assignment_id] if c in areas))
        else:
            targets = _resolve_target_components(comp_hint, path_hint)
        targets = (*targets, *unresolved)

        pii_ref = _extract_pii_metadata(row_id, tag, tpayload, file_id_by_path)
        if pii_ref is not None:
            clean_tag_seen = clean_tag_seen or settled
            for cid in targets:
                key = (pii_ref.entity_id, pii_ref.classification_kind, pii_ref.category, pii_ref.resolving_source_id)
                areas[cid].pii_metadata[key] = pii_ref

        if tag and _SAFE_TAG_RE.fullmatch(tag) and not tag.lower().startswith(_SAST_TAG_PREFIXES):
            clean_tag_seen = clean_tag_seen or settled
            tag_cloud_counts[tag] += 1
            for cid in targets:
                areas[cid].behavior_tags.add(tag)

    for sast_cid, sast_name in sorted(sast_nominated_unmatched.items()):
        if sast_cid not in areas and sast_cid not in root_subareas_by_comp and sast_cid not in non_fp_comp_ids:
            withheld[f"sast:tag:{sast_cid}"] = _withheld_board_item(
                sast_cid, sast_name, "unknown",
                SelectionProvenance.SAST_TAINTED_WITHHELD,
            )

    if clean_tag_seen:
        run_available_families.add("behavior_tags")

    available_sources = tuple(src for src in EXPECTED_DISSECTION_SOURCES if src in run_available_families)
    binary_evidence_present = ("binary_decompilation" in run_available_families) or binary_functions_present

    # Emit producer-gap/1 records for every missing dissection source family without removing any component.
    for expected_src in EXPECTED_DISSECTION_SOURCES:
        if expected_src not in run_available_families:
            gaps.append(producer_gap(
                GapCode.INPUT_UNAVAILABLE,
                f"dissection source {expected_src} is unavailable in the accepted non-SAST read view",
                unit_id=BOARD_UNIT_ID,
                scope_id=expected_src,
                retryable=False,
            ))

    # 5. Materialize ComponentBoardItems, most exposed area first, by signals that are not SAST (zero SAST lead_hints!).
    # An area whose source does not fit a turn becomes several items, each with its own part of the source.
    sized_items: list[tuple[ComponentBoardItem, int]] = []
    unreadable: list[str] = []
    first_party_areas = {cid: acc for cid, acc in areas.items() if acc.ownership == FIRST_PARTY}
    has_scoped_graph = any(acc.graph_scopes for cid, acc in first_party_areas.items() if cid not in unresolved_cids)
    has_scoped_unresolved = has_scoped_graph or any(areas[cid].graph_scopes for cid in unresolved_cids)

    parent_of = {child: parent for parent, children in split_children_by_parent.items() for child in children}
    groups: dict[str, list[_AreaAccumulator]] = defaultdict(list)
    for cid, acc in first_party_areas.items():
        groups[parent_of.get(cid, cid)].append(acc)
    # Areas named in a boundary while the evidence was read -> the items that hold their files now.
    item_cids: dict[str, list[str]] = defaultdict(list)

    def source_of(path: str) -> list[str] | None:
        return _read_source_lines(resolved_run_root, target_root, target_snapshot, path, file_location_by_path.get(path))

    messages = MessageHandlers(source_of)
    for group_cid, members in groups.items():
        member_by_path: dict[str, _AreaAccumulator] = {}
        lines_by_path: dict[str, list[str]] = {}
        file_ids: dict[str, str] = {}
        kept_paths: list[str] = []
        left_out_paths: set[str] = set()
        named_paths = {item.path for acc in members for item in area_constructs.get(acc.component_id, {}).values()
                       if item.direct_fact}
        clean_paths = sorted({
            (path, index) for index, acc in enumerate(members)
            for path in acc.source_paths if not _is_excluded_target_path(path)
        })
        for path, index in clean_paths:
            if path in member_by_path:
                continue
            member_by_path[path] = members[index]
            file_id = file_id_by_path.get(path)
            if file_id in members[index].entity_ids and _safe_logical_id(file_id) is not None:
                file_ids[path] = file_id
            lines = source_of(path)
            if lines is None:
                unreadable.append(path)
                kept_paths.append(path)
                continue
            reason = None
            if path in fact_paths or path in named_paths:
                pass
            elif _is_non_executable_scaffolding_path(path):
                if sum(len(line) + 1 for line in lines) > SLICE_FILE_CHARS:
                    reason = _SKIP_NO_CODE
            else:
                # A function has a parameter list; producers also report table variables as symbols.
                has_function = any("(" in "\n".join(lines[lo - 1:hi]) for lo, hi in function_spans.get(path, ()))
                if is_data_table(lines, has_function=has_function):
                    reason = _SKIP_DATA_TABLE
            if reason is not None:
                skipped_sources[path] = {"path": path, "lines": len(lines), "reason": reason}
                left_out_paths.add(path)
                continue
            lines_by_path[path] = lines
            kept_paths.append(path)
            messages.see(path, lines)
        if clean_paths and not kept_paths:
            continue

        constructs: dict[str, Construct] = {}
        other_symbols: dict[str, dict[str, tuple[int, int, str]]] = defaultdict(dict)
        for acc in members:
            cid = acc.component_id
            constructs.update(area_constructs.get(cid, {}))
            for tier, item in area_other_symbols.get(cid, {}).values():
                if item.path not in left_out_paths:
                    other_symbols[item.path].setdefault(item.entity_id, (tier, item.start_line, item.entity_id))
            # Records about the group as a whole go where its first file goes.
            home = next((path for path in kept_paths if member_by_path[path] is acc), "")
            for eid in (*sorted(acc.entity_ids), *area_debug_symbols.get(cid, ()), *area_shared_builds.get(cid, ())):
                constructs.setdefault(eid, Construct(eid, home))
        own_file_ids = {file_id_by_path.get(path) for path, _index in clean_paths}
        parts = slice_area(
            kept_paths,
            lines_by_path,
            [item for eid, item in constructs.items()
             if eid not in own_file_ids and item.path not in left_out_paths and _safe_logical_id(eid) is not None],
            function_spans,
            file_ids,
        )

        scoped_graph = has_scoped_unresolved if members[0].component_id in unresolved_cids else has_scoped_graph
        part_cids = [group_cid] if len(parts) == 1 else [f"{group_cid}:m{n:02d}" for n in range(1, len(parts) + 1)]
        base_name = split_parent_names.get(group_cid, members[0].name)
        for index, (part_cid, part) in enumerate(zip(part_cids, parts)):
            held = list({id(member_by_path[path]): member_by_path[path] for path in part.paths}.values()) or members
            for acc in held:
                item_cids[acc.component_id].append(part_cid)
            behavior_tags = tuple(sorted({tag for acc in held for tag in acc.behavior_tags}))
            boundaries = {
                boundary for acc in held for boundary in acc.shared_boundaries
                if not boundary.startswith(TOOL_OBSERVATION_PREFIX)
            }
            explicit = next((acc.explicit_provenance for acc in held if acc.explicit_provenance is not None), None)
            untagged_first_party = not behavior_tags and explicit is None
            if behavior_tags:
                provenance = SelectionProvenance.BEHAVIOR_TAG
            else:
                provenance = explicit or SelectionProvenance.UNTAGGED_FIRST_PARTY

            graph_scopes = {scope_id for acc in held for scope_id in acc.graph_scopes}
            local_sources = {source for acc in held for source in acc.local_sources}
            item_available: list[str] = []
            item_missing: list[str] = []
            for src in EXPECTED_DISSECTION_SOURCES:
                if src not in run_available_families:
                    item_missing.append(src)
                elif src == "code_graph" and scoped_graph and not graph_scopes and "code_graph" not in local_sources:
                    item_missing.append(src)
                else:
                    item_available.append(src)
            pii_metadata = {key: value for acc in held for key, value in acc.pii_metadata.items()}

            examples: dict[str, list[tuple[int, int, str]]] = {}
            for path in part.paths:
                ranges = [rng for rng in part.ranges if rng.path == path]
                examples[path] = [
                    symbol for symbol in other_symbols.get(path, {}).values()
                    if not ranges or any(rng.touches(symbol[1]) for rng in ranges)
                ]
            named = part.entity_ids | set(_select_area_symbols_round_robin(examples, {}))
            unnamed["constant, type or field"] += sum(
                eid not in named for rows in examples.values() for _tier, _line, eid in rows
            )
            marks = sorted({mark for path in part.paths for mark in owner_marks.get(path, ())})
            boundaries.update(marks[:_MAX_UNRESOLVED_OWNERS])
            if len(marks) > _MAX_UNRESOLVED_OWNERS:
                boundaries.add(f"{_UNRESOLVED_OWNER}{len(marks) - _MAX_UNRESOLVED_OWNERS} more")
            boundaries.update(
                f"module-peer:{part_cids[n]}" for n in (index - 1, index + 1) if 0 <= n < len(part_cids)
            )
            sized_items.append((ComponentBoardItem(
                area_id=_make_area_id(part_cid),
                component_id=part_cid,
                name=base_name if len(parts) == 1 else f"{base_name}/{_part_label(part)}"[:120],
                ownership=FIRST_PARTY,
                untagged_first_party=untagged_first_party,
                selection_provenance=provenance,
                behavior_tags=behavior_tags,
                available_sources=tuple(item_available),
                missing_sources=tuple(item_missing),
                shared_boundaries=tuple(sorted(boundaries)),
                pii_metadata=tuple(pii_metadata[key] for key in sorted(
                    pii_metadata, key=lambda k: (k[0], k[1], k[2], k[3] or ""),
                )),
                entity_ids=tuple(sorted(named)),
                graph_scopes=tuple(sorted(scope_id for scope_id in graph_scopes if (
                    _SCOPE_ID_RE.fullmatch(scope_id) and not scope_id.startswith(TOOL_OBSERVATION_PREFIX)
                ))),
                source_paths=tuple(sorted(part.paths)),
                state=AreaState.AVAILABLE,
                claimed_by_team=None,
                source_ranges=tuple(part.ranges),
            ), part.direct_facts))

    for position, (item, direct_facts) in enumerate(sized_items):
        boundaries = {
            f"dfd:{peer}"
            for boundary in item.shared_boundaries if boundary.startswith("dfd:")
            for peer in item_cids.get(boundary[4:], (boundary[4:],)) if peer != item.component_id
        }
        boundaries.update(b for b in item.shared_boundaries if not b.startswith("dfd:"))
        sized_items[position] = (replace(item, shared_boundaries=tuple(sorted(boundaries))), direct_facts)

    sized_items.sort(key=lambda entry: (_exposure(*entry), entry[0].component_id, entry[0].area_id))
    in_exposure_order = [item for item, _direct_facts in sized_items]
    copies = FirstCopies(in_exposure_order, recorded_defines(compile_flags))
    assembled_items, known_input, missing_routes = by_outside_input(
        resolved_run_root, in_exposure_order,
        [_exposure(item, direct_facts) for item, direct_facts in sized_items], builds=input_routes, copies=copies, messages=messages,
    )
    assembled_items, same_source_as = copies.noted(assembled_items), copies.same_as
    for text in order_gaps(missing_routes):
        gaps.append(producer_gap(
            GapCode.INPUT_UNAVAILABLE, text, unit_id=BOARD_UNIT_ID, scope_id="board_order", retryable=False,
        ))

    covered_paths = {path for item in assembled_items for path in item.source_paths}
    skipped = tuple(row for path, row in sorted(skipped_sources.items()) if path not in covered_paths)
    by_policy = Counter(row["disposition"] for row in skipped if "disposition" in row)
    for disposition, count in sorted(by_policy.items()):
        gaps.append(producer_gap(
            GapCode.PRODUCER_REPORTED_GAP,
            f"{count} code or build file(s) are not reviewed by the club ({_SKIP_BY_POLICY}{disposition}); "
            "skipped_sources names them",
            unit_id=BOARD_UNIT_ID,
            scope_id=f"skipped_sources:{disposition}",
            retryable=False,
        ))
    for row in skipped:
        if "disposition" in row:
            continue
        size = f" ({row['lines']} lines)" if row["lines"] is not None else ""
        gaps.append(producer_gap(
            GapCode.PRODUCER_REPORTED_GAP,
            f"{row['path']}{size} is not reviewed by the club: {row['reason']}",
            unit_id=BOARD_UNIT_ID,
            scope_id=row["path"],
            retryable=False,
        ))
    for path in sorted(set(unreadable)):
        gaps.append(producer_gap(
            GapCode.INPUT_UNAVAILABLE,
            f"{path} has no readable accepted source text, so the club cannot be shown its lines",
            unit_id=BOARD_UNIT_ID,
            scope_id=path,
            retryable=False,
        ))
    for kind, count in sorted(unnamed.items()):
        if count:
            gaps.append(producer_gap(
                GapCode.TRUNCATED,
                f"{count} {kind} record(s) are not named on the board; they are reachable through retrieval",
                unit_id=BOARD_UNIT_ID,
                scope_id="board_items",
                retryable=False,
            ))

    omitted_areas: tuple[dict[str, Any], ...] = ()
    looks: dict[str, Mapping[str, Any]] = {}
    quick_look_summary: dict[str, Any] | None = None
    if len(assembled_items) > (admitted := limit_count(max_areas, len(assembled_items))):
        total, left_out = len(assembled_items), assembled_items[admitted:]
        assembled_items = assembled_items[:admitted]
        if quick_look is not None:
            looked = quick_look(LeftOut(
                resolved_run_root, tuple(item for item in left_out if item.area_id not in same_source_as), source_of,
                function_spans, input_routes, resolved_manifest_path, verified_sha, index_selection))
            looks = {str(row["area_id"]): row for row in looked["areas"]}
            by_id = {item.area_id: item for item in left_out}
            assembled_items.extend(by_id.pop(area_id) for area_id in looked["promoted"])
            left_out = list(by_id.values())
            quick_look_summary = {name: looked[name] for name in ("provider", "model", "reasoning", "counts", "promoted", "meaning")}
        on_board = {item.area_id for item in assembled_items}
        omitted_areas = tuple(
            _omitted_area(item, known_input.get(item.area_id), first := same_source_as.get(item.area_id), first in on_board,
                          looks.get(first or item.area_id))
            for item in left_out)
        not_checked = [row for row in omitted_areas if row["status"] != _SAME_SOURCE]
        checked = {path for item in assembled_items for path in item.source_paths}
        unchecked = list(dict.fromkeys(path for item in left_out for path in item.source_paths if path not in checked))
        skipped = tuple(sorted(
            (*skipped, *({"path": path, "lines": None, "reason": _SKIP_OVER_LIMIT} for path in unchecked)),
            key=lambda row: str(row["path"])))
        if not_checked:
            gaps.append(producer_gap(
                GapCode.TRUNCATED, _omitted_reason(not_checked, total, max_areas, unchecked, routes_known=bool(known_input)),
                unit_id=BOARD_UNIT_ID,
                scope_id="board_items",
                retryable=False,
            ))
        if repeated := len(omitted_areas) - len(not_checked):
            gaps.append(producer_gap(
                GapCode.TRUNCATED,
                f"{repeated} of {total} areas were left out by max_areas_per_run = {max_areas} whose source lines are all in an area on "
                "the board: same_source_as in omitted_areas of the board artifact (board.json) names it. What another project's "
                "compiler settings change in them was not looked at",
                unit_id=BOARD_UNIT_ID,
                scope_id="repeated_areas",
                retryable=False,
            ))

    board_items = tuple(assembled_items)
    withheld_items = tuple(
        sorted(withheld.values(), key=lambda item: (item.component_id, item.area_id))
    )

    missing_counts: dict[str, int] = {}
    for src in EXPECTED_DISSECTION_SOURCES:
        item_miss_count = sum(1 for item in board_items if src in item.missing_sources)
        if src not in run_available_families:
            missing_counts[src] = max(1, item_miss_count)
        elif item_miss_count > 0:
            missing_counts[src] = item_miss_count

    behavior_cloud = MappingProxyType(dict(sorted(tag_cloud_counts.items())))
    missing_by_kind = MappingProxyType(dict(sorted(missing_counts.items())))

    leaked_sast_fields = audit_board_sast_leakage(
        board_items,
        index_selection=index_selection,
        behavior_tag_cloud=behavior_cloud,
        available_sources=available_sources,
        admitted_shards=admitted_shards,
    )

    return DissectionBoardScope(
        run_id=run_id,
        target_snapshot=target_snapshot,
        manifest_path=resolved_manifest_path,
        manifest_sha256=verified_sha,
        index_selection=index_selection,
        read_view_sha256=read_view_sha256,
        board_items=board_items,
        withheld_items=withheld_items,
        behavior_tag_cloud=behavior_cloud,
        available_sources=available_sources,
        missing_sources_by_kind=missing_by_kind,
        producer_gaps=tuple(gaps),
        binary_evidence_present=binary_evidence_present,
        leaked_sast_fields=leaked_sast_fields,
        skipped_sources=skipped,
        omitted_areas=omitted_areas,
        known_input=known_input,
        same_source_as=same_source_as,
        quick_look=quick_look_summary,
    )


def issue_area_capability(
    scope: DissectionBoardScope,
    area: ComponentBoardItem,
    *,
    role: Role,
    round_num: int,
    max_queries: int,
    max_turns: int,
    page_size: int,
    max_depth: int,
    max_result_bytes: int,
    extra_entities: Sequence[str] = (),
    extra_graph_scopes: Sequence[str] = (),
    role_allowed_tools: Iterable[str] | None = None,
    admitted_indexes: Iterable[str] | None = None,
    package_id: str | None = None,
    package_sha256: str | None = None,
) -> CellCapability:
    """Issue a SAST-blind ``CellCapability`` pinned to ``scope.read_view_sha256`` for one board area."""
    if admitted_indexes is not None:
        admitted_set = set(admitted_indexes)
        granted_indexes = tuple(
            idx
            for idx in DISSECTION_INDEXES
            if idx in admitted_set and idx not in SCANNER_BLIND_FORBIDDEN_INDEXES
        )
    else:
        selected_indexes = {idx for _job, idx in scope.index_selection.producer_indexes}
        granted_indexes = (
            tuple(
                idx
                for idx in DISSECTION_INDEXES
                if idx in selected_indexes and idx not in SCANNER_BLIND_FORBIDDEN_INDEXES
            )
            if selected_indexes
            else tuple(idx for idx in DISSECTION_INDEXES if idx not in SCANNER_BLIND_FORBIDDEN_INDEXES)
        )

    candidate_tools = (
        (set(role_allowed_tools) & set(DISSECTION_TOOLS)) - set(SCANNER_BLIND_FORBIDDEN_TOOLS)
        if role_allowed_tools is not None
        else set(DISSECTION_TOOLS) - set(SCANNER_BLIND_FORBIDDEN_TOOLS)
    )
    tools = tuple(sorted(
        tool
        for tool in candidate_tools
        if tool_has_granted_index(tool, granted_indexes, scanner_blind=True)
    ))

    entities = tuple(sorted({
        eid
        for eid in (*area.entity_ids, *extra_entities)
        if _safe_logical_id(eid) is not None
    }))
    graph_scopes = (
        tuple(sorted({
            gs
            for gs in (*area.graph_scopes, *extra_graph_scopes)
            if isinstance(gs, str) and _SCOPE_ID_RE.fullmatch(gs) and not gs.startswith(TOOL_OBSERVATION_PREFIX)
        }))
        if "graph" in granted_indexes
        else ()
    )

    resolved_package_id = package_id if package_id is not None else area.area_id
    resolved_package_sha = package_sha256 if package_sha256 is not None else canonical_digest(area.definition())

    return CellCapability.issue(
        run_id=scope.run_id,
        manifest_sha256=scope.manifest_sha256,
        package_id=resolved_package_id,
        package_sha256=resolved_package_sha,
        role=Role(role),
        round=round_num,
        tools=tools,
        indexes=granted_indexes,
        entities=entities,
        entity_prefixes=DISSECTION_ENTITY_PREFIXES,
        graph_scopes=graph_scopes,
        max_queries=max_queries,
        max_turns=max_turns,
        page_size=page_size,
        max_depth=max_depth,
        max_result_bytes=max_result_bytes,
        read_view_sha256=scope.read_view_sha256,
        scanner_blind=True,
    )


@dataclass(frozen=True, slots=True)
class _ScopeAnchorIndex:
    by_area_id: Mapping[str, ComponentBoardItem]
    by_component_id: Mapping[str, ComponentBoardItem]
    by_entity_id: Mapping[str, ComponentBoardItem]
    by_source_path: Mapping[str, ComponentBoardItem]


_SCOPE_ANCHOR_INDEX_LOCK = threading.Lock()
_SCOPE_ANCHOR_INDEX_CACHE: OrderedDict[tuple[Any, ...], _ScopeAnchorIndex] = OrderedDict()
_MAX_SCOPE_ANCHOR_INDEX_CACHE = 16


def _get_scope_anchor_index(scope: DissectionBoardScope) -> _ScopeAnchorIndex:
    cache_key = (
        scope.run_id,
        scope.manifest_sha256,
        scope.read_view_sha256,
        tuple(
            (item.area_id, item.component_id, item.source_paths, item.source_ranges, item.entity_ids)
            for item in scope.board_items
        ),
    )
    with _SCOPE_ANCHOR_INDEX_LOCK:
        hit = _SCOPE_ANCHOR_INDEX_CACHE.get(cache_key)
        if hit is not None:
            _SCOPE_ANCHOR_INDEX_CACHE.move_to_end(cache_key)
            return hit

    by_area_id: dict[str, ComponentBoardItem] = {}
    by_component_id: dict[str, ComponentBoardItem] = {}
    by_entity_id: dict[str, ComponentBoardItem] = {}
    by_source_path: dict[str, ComponentBoardItem] = {}
    for item in scope.board_items:
        by_area_id.setdefault(item.area_id, item)
        by_component_id.setdefault(item.component_id, item)
        for eid in item.entity_ids:
            by_entity_id.setdefault(eid, item)
        for sp in item.source_paths:
            by_source_path.setdefault(sp, item)

    built = _ScopeAnchorIndex(
        by_area_id=MappingProxyType(by_area_id),
        by_component_id=MappingProxyType(by_component_id),
        by_entity_id=MappingProxyType(by_entity_id),
        by_source_path=MappingProxyType(by_source_path),
    )
    with _SCOPE_ANCHOR_INDEX_LOCK:
        _SCOPE_ANCHOR_INDEX_CACHE[cache_key] = built
        _SCOPE_ANCHOR_INDEX_CACHE.move_to_end(cache_key)
        while len(_SCOPE_ANCHOR_INDEX_CACHE) > _MAX_SCOPE_ANCHOR_INDEX_CACHE:
            _SCOPE_ANCHOR_INDEX_CACHE.popitem(last=False)
    return built


def resolve_followup_anchor(
    scope: DissectionBoardScope, subject_anchor: str, line: int | None = None,
) -> ComponentBoardItem | None:
    """Deterministically resolve ``subject_anchor`` against ``scope.board_items`` for depth-1 follow-up.

    ``line`` picks the right part of a source file that is spread over several areas.
    """
    if not isinstance(subject_anchor, str):
        return None
    anchor = subject_anchor.strip()
    if not anchor or anchor.startswith(TOOL_OBSERVATION_PREFIX):
        return None
    if _is_excluded_target_path(anchor):
        return None

    idx = _get_scope_anchor_index(scope)
    hit = idx.by_area_id.get(anchor)
    if hit is not None:
        return hit
    hit = idx.by_component_id.get(anchor)
    if hit is not None:
        return hit
    hit = idx.by_entity_id.get(anchor)
    if hit is not None:
        return hit
    if not anchor.startswith("asr:"):
        norm_path = _normalize_rel_path(anchor)
        if norm_path is not None and not _is_excluded_target_path(norm_path):
            hit = idx.by_source_path.get(norm_path)
            if hit is not None and line is not None and hit.ranges_for(norm_path):
                return next(
                    (item for item in scope.board_items
                     if any(part.touches(line) for part in item.ranges_for(norm_path))),
                    hit,
                )
            if hit is not None:
                return hit
        prefix = f"{anchor}:"
        for item in scope.board_items:
            if item.component_id == f"{anchor}:root" or item.area_id == f"{anchor}:root":
                return item
        for item in scope.board_items:
            if item.component_id.startswith(prefix) or item.area_id.startswith(prefix):
                return item
    return None


__all__ = [
    "BOARD_UNIT_ID",
    "DISSECTION_ENTITY_PREFIXES",
    "DISSECTION_INDEXES",
    "DISSECTION_TOOLS",
    "EVALUATOR_ROOTS",
    "EXPECTED_DISSECTION_SOURCES",
    "SAST_PRODUCER_JOBS",
    "TARGET_GUIDANCE_RE",
    "DissectionBoardScope",
    "assemble_dissection_board",
    "audit_board_sast_leakage",
    "is_dissection_admissible_shard",
    "issue_area_capability",
    "resolve_followup_anchor",
]
