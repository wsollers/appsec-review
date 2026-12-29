"""Deterministic pre-adjudication packages from verified, accepted index shards."""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import closing
from dataclasses import asdict, dataclass, fields, replace
import hashlib
import json
import os
from pathlib import Path
import re
import sysconfig
from typing import Any

from jsonschema import Draft202012Validator

from appsec_review.application_paths import application_asset
from appsec_review.indexing.compile_facts import (
    BUILD_FACT_TYPES, C_FAMILY_SOURCES, FACT_TYPE as FLAG_FACT_TYPE, commands_for, flag_facts, package_command, sources_of)
from appsec_review.indexing.component_owners import OwnerLookup, accepted_component_owners
from appsec_review.indexing.products_base import AcceptedShards, Row
from appsec_review.indexing.store import shard_key
from appsec_review.jobs.artifacts import ASSEMBLED_REVIEW_PACKAGES
from appsec_review.jobs.component_ownership import resolve_root_ownership
from appsec_review.observability.spans import count_work
from appsec_review.retrieval import RetrievalCore
from appsec_review.retrieval.boundary_members import boundary_members
from appsec_review.retrieval.model import LogicalIdentity, canonical_json
from appsec_review.retrieval.source_text import SourceEncodingError, decode_source_text
from appsec_review.storage.shared import consume_named, immutable_bytes, publish_named, safe_path


SCHEMA = "appsec-review/review-package/3"
ASSEMBLY_RULE = "appsec-review/assemble-review-packages/4"
MANIFEST_SCHEMA = "appsec-review/review-package-manifest/2"
_MENU_SEVERITIES = {"high_critical": {"critical", "high"}, "unknown": {"unknown"}}

MAX_SCOPES = 5000
MAX_UNITS_PER_SCOPE = 500
MAX_ENTRY_POINTS_PER_PACKAGE = 200
MAX_SINKS_PER_PACKAGE = 200
MAX_GUARDS_PER_PACKAGE = 500
MAX_FINDINGS_PER_PACKAGE = 200
MAX_DEPENDENCIES_PER_PACKAGE = 500

_MAX_GAP_REASON = 512
_MAX_VERBATIM_SHARD_GAPS = 3
_MAX_METRICS_PER_PACKAGE = 10_000
_MAX_ROUTE_SOURCE_BYTES = 2 * 1024 * 1024
_MAX_CODEQL_FUNCTIONS_PER_PACKAGE = 64
_MAX_CODEQL_FUNCTIONS_PER_LEAD = 8
_MAX_CODEQL_NAME = 400
_MAX_CODEQL_UNITS = 8
_MAX_BOUNDARIES_PER_PACKAGE = 8
_MAX_ORIGIN_ARCHIVES = 3
_MAX_COMPILED_REASONS = 3
_UNASSIGNED = "unassigned"
_CODEQL_FUNCTIONS_NOTE = ("; the functions listed instead come from the accepted CodeQL database of the build, which "
                          "exports only functions near a recorded call, so a missing function proves nothing")
_UNMAPPED_DOC_REASON = "route or boundary has not been mapped to a unique implementation component"
_AMBIGUOUS_ROUTE_REASON = (
    "route or boundary matches multiple implementation handlers; unique component mapping is ambiguous"
)
_AMBIGUOUS_BOUNDARY_REASON = (
    "route or boundary matches multiple implementation components; unique component mapping is ambiguous"
)
_PACKAGE_COVERAGE_INDEXES = frozenset({
    "source", "priority", "tags", "build", "artifacts", "observations", "analysis", "documents",
})
_CLANG_CALLABLE_KINDS: frozenset[str] = frozenset({
    "FunctionDecl",
    "CXXMethodDecl",
    "CXXConstructorDecl",
    "CXXDestructorDecl",
    "CXXConversionDecl",
    "FunctionTemplateDecl",
})
_NON_CLANG_ANALYSIS_JOBS: frozenset[str] = frozenset({
    "job_tree_sitter_ast",
    "job_test_coverage",
    "job_profile_data",
    "job_target_catalog",
    "job_target_analysis_plan",
    "job_cpp_symbol_index",
})
_TREE_SITTER_FUNCTION_KINDS: tuple[str, ...] = (
    "function_definition",
    "lambda_expression",
    "async_function_definition",
    "lambda",
    "function_declaration",
    "function_expression",
    "function",
    "generator_function_declaration",
    "generator_function",
    "arrow_function",
    "method_definition",
    "method_declaration",
    "constructor_declaration",
    "compact_constructor_declaration",
    "destructor_declaration",
    "operator_declaration",
    "conversion_operator_declaration",
    "local_function_statement",
    "accessor_declaration",
    "anonymous_method_expression",
    "secondary_constructor",
    "func_literal",
    "function_item",
    "closure_expression",
    "anonymous_function",
    "anonymous_function_creation_expression",
    "method",
    "singleton_method",
    "init_declaration",
    "deinit_declaration",
    "subscript_declaration",
)
_TREE_SITTER_FUNCTION_KIND_SET: frozenset[str] = frozenset(_TREE_SITTER_FUNCTION_KINDS)
_NON_FUNCTION_FILE_SUFFIXES: frozenset[str] = frozenset({
    ".sh", ".bash", ".zsh", ".ksh",
    ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env", ".properties",
    ".xml", ".html", ".htm", ".css", ".scss", ".svg",
    ".md", ".rst", ".txt",
    ".cmake", ".mk", ".dockerfile", ".sql", ".proto", ".graphql",
})
_NON_FUNCTION_FILE_NAMES: frozenset[str] = frozenset({
    "dockerfile", "makefile", "gnumakefile", "cmakelists.txt",
})
_SHARD_LOCATION_COLUMNS: tuple[str, ...] = (
    "path",
    "file_sha256",
    "start_byte",
    "end_byte",
    "start_line",
    "end_line",
    "start_column",
    "end_column",
    "mapping_method",
    "confidence",
    "ambiguous",
)

_REVIEW_PACKAGE_BOUND_CEILINGS = {
    "max_scopes": 100_000,
    "max_units_per_scope": 10_000,
    "max_entry_points_per_package": 10_000,
    "max_sinks_per_package": 10_000,
    "max_guards_per_package": 10_000,
    "max_findings_per_package": 10_000,
    "max_dependencies_per_package": 10_000,
}

_NON_IMPL_PATH_RE = re.compile(
    r"(^|/)(?:test|tests|spec|specs|docs|fixtures|__tests__|third_party|vendor|node_modules|external)(/|$)"
    r"|(?:[._]test|[._]spec)\.[^/]+$",
    re.IGNORECASE,
)
_ROUTE_EXT_LANG: dict[str, str] = {
    ".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js", ".ts": "js", ".tsx": "js",
    ".py": "python",
    ".java": "java", ".kt": "java",
    ".go": "go",
    ".cs": "csharp",
    ".rb": "ruby",
    ".rs": "rust",
    ".php": "php",
    ".c": "cpp", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".h": "cpp", ".hpp": "cpp", ".hh": "cpp",
}
_JS_ROUTE_RE = re.compile(
    r"""\b(?:app|router|server|fastify|api)\s*\.\s*(get|post|put|patch|delete|options|head|all)\s*\(\s*['"`](/[^'"`\s)]*)['"`]""",
    re.IGNORECASE,
)
_JS_CHAIN_ROUTE_RE = re.compile(
    r"""\.route\s*\(\s*['"`](/[^'"`\s)]*)['"`]\s*\)\s*\.\s*(get|post|put|patch|delete|options|head|all)\b""",
    re.IGNORECASE,
)
_PY_PREFIX_RE = re.compile(
    r"""\b([A-Za-z_]\w*)\s*=\s*(?:[A-Za-z_]\w*\.)?(?:Blueprint|APIRouter)\s*\([^)]*?(?:url_)?prefix\s*=\s*['"](/[^'"\s)]*)['"]""",
    re.DOTALL,
)
_PY_ROUTE_RE = re.compile(
    r"""@\s*([A-Za-z_][A-Za-z0-9_.]*)\s*\.\s*(route|api_route|get|post|put|patch|delete|options|head)\s*\(\s*['"](/[^'"\s)]*)['"]([^)]*)\)""",
    re.IGNORECASE | re.DOTALL,
)
_PY_METHODS_RE = re.compile(r"""methods\s*=\s*[\[\(]([^\]\)]*)[\]\)]""", re.IGNORECASE)
_PY_DJANGO_RE = re.compile(r"""\b(?:re_)?path\s*\(\s*['"]/?([A-Za-z0-9_./<>:{}-]+)['"]\s*,""")
_JAVA_CLASS_PREFIX_RE = re.compile(
    r"""@\s*RequestMapping\s*\(\s*(?:(?:value|path)\s*=\s*)?"(/[^"\s)]*)"[^)]*\)\s*(?:public\s+)?class\b""",
    re.DOTALL,
)
_JAVA_ROUTE_RE = re.compile(
    r"""@\s*(Get|Post|Put|Patch|Delete|Request)Mapping\s*(?:\(\s*(?:(?:value|path)\s*=\s*)?"([^"\s)]*)"[^)]*\))?""",
)
_GO_HANDLE_RE = re.compile(
    r"""\b(?:HandleFunc|Handle)\s*\(\s*"(?:(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\s+)?(/[^"\s)]*)"\s*,""",
)
_GO_METHOD_RE = re.compile(
    r"""\.\s*(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD|Get|Post|Put|Patch|Delete|Options|Head)\s*\(\s*"(/[^"\s)]*)"\s*,""",
)
_CSHARP_ATTR_RE = re.compile(
    r"""\[\s*Http(Get|Post|Put|Patch|Delete|Options|Head)\s*(?:\(\s*"/?([^"\s)]*)"\s*\))?\s*\]""",
    re.IGNORECASE,
)
_CSHARP_MAP_RE = re.compile(
    r"""\bMap(Get|Post|Put|Patch|Delete)\s*\(\s*"(/[^"\s)]*)"\s*,""",
    re.IGNORECASE,
)
_RUBY_ROUTE_RE = re.compile(
    r"""^\s*(get|post|put|patch|delete|options|head)\s+['"](/[^'"\s]+)['"]""",
    re.IGNORECASE | re.MULTILINE,
)
_RUST_ATTR_RE = re.compile(
    r"""#\[\s*(get|post|put|patch|delete|options|head)\s*\(\s*"(/[^"\s)]*)"\s*\)\s*\]""",
    re.IGNORECASE,
)
_RUST_AXUM_RE = re.compile(
    r"""\.\s*route\s*\(\s*"(/[^"\s)]*)"\s*,\s*(get|post|put|patch|delete|any)\b""",
    re.IGNORECASE,
)
_PHP_ROUTE_RE = re.compile(
    r"""\bRoute\s*::\s*(get|post|put|patch|delete|options|any)\s*\(\s*['"](/[^'"\s)]*)['"]""",
    re.IGNORECASE,
)
_CPP_HTTPLIB_RE = re.compile(
    r"""\b([A-Za-z_]\w*)\s*(?:\.|->)\s*(Get|Post|Put|Patch|Delete|Options)\s*\(\s*(?:R"([A-Za-z0-9_]*)\((\^?/.*?)\)\3"|"(\^?/[^"\s]*)")\s*,\s*(\[)?""",
    re.DOTALL,
)
_CPP_SERVER_RECEIVERS = frozenset({"server", "svr", "app", "router", "routes", "api", "http_server"})
_CPP_CROW_RE = re.compile(
    r"""\bCROW_(?:BP_)?ROUTE\s*\([^,]+,\s*"(/[^"\s)]*)"\s*\)(?:\s*\.\s*methods\s*\(([^)]*)\))?""",
)
_CPP_REGEX_META = frozenset("()[]+$^*?\\|")


@dataclass(frozen=True, slots=True)
class ReviewPackageBounds:
    max_scopes: int = MAX_SCOPES
    max_units_per_scope: int = MAX_UNITS_PER_SCOPE
    max_entry_points_per_package: int = MAX_ENTRY_POINTS_PER_PACKAGE
    max_sinks_per_package: int = MAX_SINKS_PER_PACKAGE
    max_guards_per_package: int = MAX_GUARDS_PER_PACKAGE
    max_findings_per_package: int = MAX_FINDINGS_PER_PACKAGE
    max_dependencies_per_package: int = MAX_DEPENDENCIES_PER_PACKAGE

    def __post_init__(self) -> None:
        for name, ceiling in _REVIEW_PACKAGE_BOUND_CEILINGS.items():
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= ceiling:
                raise ValueError(f"review package {name} must be an integer from 1 through {ceiling}")


@dataclass(frozen=True, slots=True)
class _RouteHandlerSite:
    method: str
    raw_path: str
    is_regex: bool
    source_row: Any
    line: int


def parse_review_package_bounds(settings: Mapping[str, Any]) -> ReviewPackageBounds:
    if not isinstance(settings, Mapping):
        raise ValueError("review package settings must be a mapping")
    bound_names = {item.name for item in fields(ReviewPackageBounds)}
    unknown = set(settings) - ({"max_page_size"} | bound_names)
    if unknown:
        raise ValueError(f"unknown review package settings: {sorted(unknown)}")
    return ReviewPackageBounds(**{key: settings[key] for key in bound_names if key in settings})


def _schema_path() -> Path:
    installed = (Path(sysconfig.get_path("data")) / "share" / "appsec-review" / "schemas" /
                 "review-packages.schema.json")
    try:
        source = application_asset("docs/schemas/review-packages.schema.json")
    except FileNotFoundError:
        source = None
    for candidate in (source, installed):
        if candidate is None:
            continue
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("review package schema is unavailable")


_SCHEMA_DOC = json.loads(_schema_path().read_text(encoding="utf-8"))
_CONTRACT = Draft202012Validator(_SCHEMA_DOC)
_PACKAGE_VALIDATORS: dict[tuple[str, str], Draft202012Validator] = {
    (SCHEMA, kind): Draft202012Validator({
        "$schema": _SCHEMA_DOC["$schema"],
        "$defs": _SCHEMA_DOC["$defs"],
        "$ref": f"#/$defs/{def_name}",
    })
    for kind, def_name in (
        ("finding_lead", "document_finding_lead"),
        ("hunt", "document_hunt"),
        ("document_hunt", "document_document_hunt"),
    )
}


def _validate_package_schema(package: Mapping[str, Any]) -> None:
    validator = (
        _PACKAGE_VALIDATORS.get((package.get("schema"), package.get("kind")))
        if isinstance(package, Mapping)
        else None
    )
    if validator is not None:
        validator.validate(package)
    else:
        _CONTRACT.validate(package)


def _digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _identity(package: Mapping[str, Any]) -> str:
    prefix = "d" if package["kind"] == "document_hunt" else package["kind"]
    return f"{prefix}-{_digest({key: value for key, value in package.items() if key != 'package_id'})}"


def _facts(view: AcceptedShards, query_set: str) -> list[tuple[Mapping[str, Any], Any]]:
    shards = view.select("precomputed")
    selected = [item for item in shards if item.get("producer", {}).get("query_set") == query_set]
    return [(row.payload, row) for row in view.entities(selected, ("precomputed_fact",))
            if row.payload.get("query_set") == query_set]


def _bound_reason(value: Any) -> str:
    cleaned = str(value).replace("\r", " ").replace("\n", " ").strip() or "unspecified coverage gap"
    if len(cleaned) <= _MAX_GAP_REASON:
        return cleaned
    return f"{cleaned[:_MAX_GAP_REASON - 3]}..."


def _coverage_state(status: Any) -> str:
    text = str(status)
    return text if text in {"partial", "unavailable", "stale"} else "failed"


def published_package_directories(attempt_dir: Path) -> list[Path]:
    """The package sets that an attempt of the assembly job published, each in a directory named by its content."""
    published = Path(attempt_dir) / "out" / ASSEMBLED_REVIEW_PACKAGES.name
    return sorted(path.parent for path in published.glob("*/manifest.json") if path.is_file())


def _gap(producer: str, scope: str, state: str, reason: str) -> dict[str, str]:
    return {"gap_id": _digest([producer, scope, state, reason]), "producer": producer,
            "scope": scope, "state": state, "reason": reason}


def _coverage_gaps(
    view: AcceptedShards,
    *,
    coverage_rows: Iterable[Mapping[str, Any]] | None = None,
) -> list[dict[str, str]]:
    gaps: list[dict[str, str]] = []
    for shard in view.shards:
        name = str(shard["name"])
        shard_id = str(shard.get("shard_id", "default"))
        reasons = list(dict.fromkeys(
            _bound_reason(reason) for reason in shard.get("gaps", ()) if str(reason).strip()
        ))
        if len(reasons) <= _MAX_VERBATIM_SHARD_GAPS:
            for reason in reasons:
                gaps.append(_gap(name, shard_id, "partial", reason))
        else:
            gaps.append(_gap(
                name,
                shard_id,
                "partial",
                _bound_reason(f"{len(reasons)} upstream shard gaps recorded (first: {reasons[0]})"),
            ))
    rows = view.coverage(view.shards) if coverage_rows is None else coverage_rows
    cov_by_shard_state: dict[tuple[str, str, str], list[str]] = {}
    cov_counts: Counter[tuple[str, str, str]] = Counter()
    for item in rows:
        if item["status"] != "complete":
            key = (str(item["index"]), str(item["shard_id"]), _coverage_state(item["status"]))
            cov_counts[key] += 1
            reason = _bound_reason(item.get("gap") or item["area"])
            bucket = cov_by_shard_state.setdefault(key, [])
            if len(bucket) < _MAX_VERBATIM_SHARD_GAPS + 1 and reason not in bucket:
                bucket.append(reason)
    for (index_name, shard_id, state), reasons in sorted(cov_by_shard_state.items()):
        row_count = cov_counts[(index_name, shard_id, state)]
        if row_count <= _MAX_VERBATIM_SHARD_GAPS:
            for reason in reasons:
                gaps.append(_gap(index_name, shard_id, state, reason))
        else:
            gaps.append(_gap(
                index_name,
                shard_id,
                state,
                _bound_reason(
                    f"{row_count} {state} coverage rows in {index_name}:{shard_id} (first: {reasons[0]})"
                ),
            ))
    return sorted({item["gap_id"]: item for item in gaps}.values(), key=lambda item: item["gap_id"])


def _input_gaps(
    view: AcceptedShards,
    *,
    scanner_available: bool,
    coverage_rows: Iterable[Mapping[str, Any]] | None = None,
) -> list[dict[str, str]]:
    gaps = _coverage_gaps(view, coverage_rows=coverage_rows)
    if not scanner_available:
        gaps.append(_gap("scanner_correlation", "source_sast", "unavailable",
                         "no accepted scanner-correlation facts; document hunts have no scanner lead"))
    return sorted({item["gap_id"]: item for item in gaps}.values(), key=lambda item: item["gap_id"])


def _resolve_coverage_path(area: str, known_paths: set[str]) -> str | None:
    candidate = area.strip().replace("\\", "/")
    if not candidate:
        return None
    if candidate in known_paths:
        return candidate
    if ":" in candidate:
        after_first = candidate.split(":", 1)[1]
        if after_first in known_paths:
            return after_first
        before_last = candidate.rsplit(":", 1)[0]
        if before_last in known_paths:
            return before_last
        if ":" in after_first:
            mid = after_first.split(":", 1)[0]
            if mid in known_paths:
                return mid
    return None


def _path_coverage_lookup(
    coverage_rows: Iterable[Mapping[str, Any]],
    known_paths: set[str],
) -> dict[str, list[dict[str, str]]]:
    by_path_bucket: dict[tuple[str, str, str, str], list[str]] = {}
    path_counts: Counter[tuple[str, str, str, str]] = Counter()
    for item in coverage_rows:
        if item["status"] == "complete":
            continue
        matched_path = _resolve_coverage_path(str(item["area"]), known_paths)
        if matched_path is None:
            continue
        index_name = str(item["index"])
        if index_name not in _PACKAGE_COVERAGE_INDEXES:
            continue
        shard_id = str(item["shard_id"])
        key = (matched_path, index_name, shard_id, _coverage_state(item["status"]))
        path_counts[key] += 1
        reason = _bound_reason(item.get("gap") or item["area"])
        bucket = by_path_bucket.setdefault(key, [])
        if len(bucket) < _MAX_VERBATIM_SHARD_GAPS + 1 and reason not in bucket:
            bucket.append(reason)
    result: dict[str, list[dict[str, str]]] = defaultdict(list)
    for (matched_path, index_name, shard_id, state), reasons in sorted(by_path_bucket.items()):
        scope = f"{shard_id}:{matched_path}"
        row_count = path_counts[(matched_path, index_name, shard_id, state)]
        if row_count <= _MAX_VERBATIM_SHARD_GAPS:
            for reason in reasons:
                result[matched_path].append(_gap(index_name, scope, state, reason))
        else:
            result[matched_path].append(_gap(
                index_name,
                scope,
                state,
                _bound_reason(
                    f"{row_count} {state} coverage rows for {matched_path} (first: {reasons[0]})"
                ),
            ))
    return dict(result)


def _mask_comments(text: str, lang: str) -> str:
    """Replace comments (and Python docstrings) with spaces while preserving line offsets and string literals."""
    out: list[str] = []
    n = len(text)
    i = 0
    hash_comments = lang in {"python", "ruby", "php"}
    slash_comments = lang in {"js", "java", "go", "csharp", "rust", "php", "cpp"}
    while i < n:
        ch = text[i]
        if lang == "cpp" and ch == "R" and i + 1 < n and text[i + 1] == '"':
            paren = text.find("(", i + 2)
            if paren != -1 and "\n" not in text[i + 2:paren]:
                delim = text[i + 2:paren]
                closing = f'){delim}"'
                end = text.find(closing, paren + 1)
                if end != -1:
                    end += len(closing)
                    out.append(text[i:end])
                    i = end
                    continue
        if lang == "python" and text[i:i + 3] in {'"""', "'''"}:
            quote3 = text[i:i + 3]
            end = text.find(quote3, i + 3)
            end = n if end == -1 else end + 3
            out.extend("\n" if c == "\n" else " " for c in text[i:end])
            i = end
            continue
        if slash_comments and ch == "/" and i + 1 < n and text[i + 1] == "/":
            end = text.find("\n", i + 2)
            end = n if end == -1 else end
            out.append(" " * (end - i))
            i = end
            continue
        if slash_comments and ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            end = n if end == -1 else end + 2
            out.extend("\n" if c == "\n" else " " for c in text[i:end])
            i = end
            continue
        if hash_comments and ch == "#":
            end = text.find("\n", i + 1)
            end = n if end == -1 else end
            out.append(" " * (end - i))
            i = end
            continue
        if ch in {'"', "'", "`"}:
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                i += 1
                if c == "\\" and i < n:
                    out.append(text[i])
                    i += 1
                elif c == quote:
                    break
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _join_route_prefix(prefix: str, path: str) -> str:
    clean_prefix = "/" + prefix.strip("/") if prefix.strip("/") else ""
    clean_path = "/" + path.lstrip("/") if path else ""
    if not clean_prefix or clean_path == clean_prefix or clean_path.startswith(f"{clean_prefix}/"):
        return clean_path or "/"
    return f"{clean_prefix}{clean_path}" or "/"


def _norm_route_path(path: str) -> str:
    base = path.split("?", 1)[0].strip()
    collapsed = re.sub(r"/+", "/", base)
    if len(collapsed) > 1 and collapsed.endswith("/"):
        return collapsed[:-1]
    return collapsed or "/"


def _is_param_segment(segment: str) -> bool:
    return (
        (segment.startswith("{") and segment.endswith("}") and len(segment) > 2)
        or (segment.startswith(":") and len(segment) > 1)
        or (segment.startswith("<") and segment.endswith(">") and len(segment) > 2)
        or segment in {"*", "**"}
    )


def _extract_file_routes(masked: str, lang: str, row: Any) -> list[_RouteHandlerSite]:
    sites: list[_RouteHandlerSite] = []

    def line_at(offset: int) -> int:
        return masked.count("\n", 0, offset) + 1

    def add(method: str, raw_path: str, offset: int, *, is_regex: bool = False) -> None:
        upper = method.upper()
        norm_method = "ANY" if upper in {"ALL", "ANY", "REQUEST"} else upper
        sites.append(_RouteHandlerSite(norm_method, raw_path, is_regex, row, line_at(offset)))

    if lang == "js":
        for match in _JS_ROUTE_RE.finditer(masked):
            add(match.group(1), match.group(2), match.start())
        for match in _JS_CHAIN_ROUTE_RE.finditer(masked):
            add(match.group(2), match.group(1), match.start())
    elif lang == "python":
        prefixes = {m.group(1): m.group(2) for m in _PY_PREFIX_RE.finditer(masked)}
        for match in _PY_ROUTE_RE.finditer(masked):
            owner_var = match.group(1).split(".", 1)[0]
            verb = match.group(2).lower()
            route_path = _join_route_prefix(prefixes.get(owner_var, ""), match.group(3))
            tail = match.group(4) or ""
            if verb in {"route", "api_route"}:
                m_methods = _PY_METHODS_RE.search(tail)
                methods = (
                    re.findall(r"""['"]([A-Za-z]+)['"]""", m_methods.group(1))
                    if m_methods is not None
                    else ["GET"]
                )
                for method in methods or ["GET"]:
                    add(method, route_path, match.start())
            else:
                add(verb, route_path, match.start())
        for match in _PY_DJANGO_RE.finditer(masked):
            add("ANY", "/" + match.group(1).lstrip("/"), match.start())
    elif lang == "java":
        class_m = _JAVA_CLASS_PREFIX_RE.search(masked)
        class_prefix = class_m.group(1) if class_m is not None else ""
        for match in _JAVA_ROUTE_RE.finditer(masked):
            if class_m is not None and match.start() == class_m.start():
                continue
            verb = match.group(1)
            sub_path = match.group(2) or ""
            full_path = _join_route_prefix(class_prefix, sub_path)
            if full_path.startswith("/"):
                add(verb, full_path, match.start())
    elif lang == "go":
        for match in _GO_HANDLE_RE.finditer(masked):
            add(match.group(1) or "ANY", match.group(2), match.start())
        for match in _GO_METHOD_RE.finditer(masked):
            add(match.group(1), match.group(2), match.start())
    elif lang == "csharp":
        for match in _CSHARP_ATTR_RE.finditer(masked):
            raw = match.group(2)
            if raw:
                add(match.group(1), "/" + raw.lstrip("/"), match.start())
        for match in _CSHARP_MAP_RE.finditer(masked):
            add(match.group(1), match.group(2), match.start())
    elif lang == "ruby":
        for match in _RUBY_ROUTE_RE.finditer(masked):
            add(match.group(1), match.group(2), match.start())
    elif lang == "rust":
        for match in _RUST_ATTR_RE.finditer(masked):
            add(match.group(1), match.group(2), match.start())
        for match in _RUST_AXUM_RE.finditer(masked):
            add(match.group(2), match.group(1), match.start())
    elif lang == "php":
        for match in _PHP_ROUTE_RE.finditer(masked):
            add(match.group(1), match.group(2), match.start())
    elif lang == "cpp":
        for match in _CPP_HTTPLIB_RE.finditer(masked):
            receiver = match.group(1).lower()
            if (
                match.group(6) is None
                and receiver not in _CPP_SERVER_RECEIVERS
                and not receiver.endswith(("_server", "_svr", "_router", "_app"))
            ):
                continue
            verb = match.group(2)
            raw_regex = match.group(4)
            str_path = match.group(5)
            if raw_regex is not None:
                add(verb, raw_regex, match.start(), is_regex=True)
            elif str_path is not None:
                has_regex = str_path.startswith("^") or any(ch in _CPP_REGEX_META for ch in str_path)
                add(verb, str_path, match.start(), is_regex=has_regex)
        for match in _CPP_CROW_RE.finditer(masked):
            route_path = match.group(1)
            methods_tail = match.group(2) or ""
            crow_methods = re.findall(r"\b(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\b", methods_tail, re.IGNORECASE)
            for method in crow_methods or ["GET"]:
                add(method, route_path, match.start())
    return sites


def _match_route_handlers(
    method: str,
    declared_path: str,
    handlers: list[_RouteHandlerSite],
    compiled_regexes: dict[str, re.Pattern[str] | None],
) -> list[_RouteHandlerSite]:
    upper_method = method.upper()
    norm_decl = _norm_route_path(declared_path)
    decl_segs = [seg for seg in norm_decl.strip("/").split("/") if seg]
    sample_paths: list[str] = []
    if any(_is_param_segment(seg) for seg in decl_segs):
        for token in ("a1b2c3d4e5f60718293a4b5c6d7e8f90", "sample_id", "12345"):
            built = "/" + "/".join(token if _is_param_segment(seg) else seg for seg in decl_segs)
            if built not in sample_paths:
                sample_paths.append(built)
    else:
        sample_paths.append(norm_decl)

    def get_regex(pattern: str) -> re.Pattern[str] | None:
        if pattern not in compiled_regexes:
            try:
                compiled_regexes[pattern] = re.compile(pattern)
            except re.error:
                compiled_regexes[pattern] = None
        return compiled_regexes[pattern]

    tier1: dict[tuple[str, int], _RouteHandlerSite] = {}
    for site in handlers:
        if site.method not in {upper_method, "ANY"}:
            continue
        if not site.is_regex:
            site_segs = [seg for seg in _norm_route_path(site.raw_path).strip("/").split("/") if seg]
            if len(site_segs) == len(decl_segs) and all(
                ds == ss or (_is_param_segment(ds) and _is_param_segment(ss))
                for ds, ss in zip(decl_segs, site_segs)
            ):
                tier1[(site.source_row.identity, site.line)] = site
        else:
            rx = get_regex(site.raw_path)
            if rx is not None and any(rx.fullmatch(candidate) for candidate in sample_paths):
                tier1[(site.source_row.identity, site.line)] = site
    if tier1:
        return list(tier1.values())

    # Tier 2 fallback: concrete example path in docs (e.g. GET /saves/autosave_0) matching a
    # parameterized or regex route handler when no literal handler matched in Tier 1.
    if any(_is_param_segment(seg) for seg in decl_segs):
        return []
    tier2: dict[tuple[str, int], _RouteHandlerSite] = {}
    for site in handlers:
        if site.method not in {upper_method, "ANY"}:
            continue
        if not site.is_regex:
            site_segs = [seg for seg in _norm_route_path(site.raw_path).strip("/").split("/") if seg]
            if len(site_segs) != len(decl_segs) or not any(_is_param_segment(ss) for ss in site_segs):
                continue
            ok = True
            for ds, ss in zip(decl_segs, site_segs):
                if _is_param_segment(ss):
                    if ss.startswith("<int:") and not ds.isdigit():
                        ok = False
                        break
                elif ds != ss:
                    ok = False
                    break
            if ok:
                tier2[(site.source_row.identity, site.line)] = site
        else:
            rx = get_regex(site.raw_path)
            if rx is not None and rx.fullmatch(norm_decl):
                tier2[(site.source_row.identity, site.line)] = site
    return list(tier2.values())


def _build_document_subject_resolver(
    core: RetrievalCore,
    view: AcceptedShards,
    priority_by_path: Mapping[str, list[Any]],
    component_owners: OwnerLookup | None = None,
):
    component_roots = [
        (str(row.payload.get("root") or "."), str(row.payload["component_id"]))
        for row in view.entities(view.select("components"), ("component",))
        if isinstance(row.payload.get("component_id"), str) and row.payload["component_id"]
    ]
    priority_comp: dict[str, str] = {}
    for rel_path, rows in priority_by_path.items():
        for row in rows:
            cid = row.payload.get("component_id")
            if isinstance(cid, str) and cid:
                priority_comp[rel_path] = cid
                break

    def folder_component(rel_path: str) -> str:
        if component_roots:
            owned = resolve_root_ownership(rel_path, component_roots)
            if owned is not None:
                return owned
        if rel_path in priority_comp:
            return priority_comp[rel_path]
        if len(component_roots) == 1:
            return component_roots[0][1]
        return "unassigned"

    def tagged_components(rel_path: str) -> tuple[str, ...]:
        return component_owners(rel_path)[0] if component_owners is not None else ()

    def resolve_component(rel_path: str) -> str:
        owners = tagged_components(rel_path)
        return owners[0] if owners else folder_component(rel_path)

    source_shards = view.select("source", job="job_target_catalog") or view.select("source")
    impl_source_by_path: dict[str, Any] = {}
    handlers: list[_RouteHandlerSite] = []
    compiled_regexes: dict[str, re.Pattern[str] | None] = {}
    for row in sorted(view.entities(source_shards, ("source_file",)), key=lambda item: item.identity):
        loc = row.location
        if not loc or row.payload.get("language") is None:
            continue
        rel_path = str(loc["path"])
        native = loc.get("native") if isinstance(loc.get("native"), Mapping) else {}
        if native.get("source_domain") in {"binary", "generated"} or rel_path.startswith("@binary/"):
            continue
        if _NON_IMPL_PATH_RE.search(rel_path):
            continue
        impl_source_by_path[rel_path] = row
        lang = _ROUTE_EXT_LANG.get(Path(rel_path).suffix.lower())
        if lang is None:
            continue
        snap = getattr(core, "_validation_snapshot", None)
        rec = None
        if snap is not None and rel_path in snap.target_files:
            try:
                verified = snap.verify_target_file(rel_path, expected_sha256=str(loc["file_sha256"]))
            except FileNotFoundError:
                continue
            except ValueError as exc:
                raise ValueError("accepted source bytes changed after catalog publication") from exc
            if verified is not None:
                file_path, rec = verified
                if rec.size_bytes > _MAX_ROUTE_SOURCE_BYTES:
                    continue
        if rec is None:
            file_path = (core.target_root / rel_path).resolve()
            if file_path.is_symlink() or core.target_root not in file_path.parents:
                raise ValueError("accepted source path is missing or escaped")
            if not file_path.is_file():
                continue
        with file_path.open("rb") as stream:
            before_st = os.fstat(stream.fileno()) if rec is not None else None
            raw = stream.read(_MAX_ROUTE_SOURCE_BYTES + 1)
            after_st = os.fstat(stream.fileno()) if rec is not None else None
        if rec is not None and before_st is not None and after_st is not None:
            if len(raw) > _MAX_ROUTE_SOURCE_BYTES:
                continue
            if not (len(raw) == rec.size_bytes and rec.matches_stat(before_st) and rec.matches_stat(after_st)):
                if hashlib.sha256(raw).hexdigest() != loc["file_sha256"]:
                    raise ValueError("accepted source bytes changed after catalog publication")
        else:
            full_raw = raw if len(raw) <= _MAX_ROUTE_SOURCE_BYTES else file_path.read_bytes()
            if hashlib.sha256(full_raw).hexdigest() != loc["file_sha256"]:
                raise ValueError("accepted source bytes changed after catalog publication")
            if len(full_raw) > _MAX_ROUTE_SOURCE_BYTES:
                continue
            raw = full_raw
        try:
            text = decode_source_text(raw).text
        except SourceEncodingError:
            continue
        masked = _mask_comments(text, lang)
        handlers.extend(_extract_file_routes(masked, lang, row))

    threat_boundaries_by_key: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for payload, _tb_row in _facts(view, "threat_boundaries"):
        if payload.get("fact_type") == "threat_boundary" and isinstance(payload.get("result"), Mapping):
            tb_res = payload["result"]
            bid = tb_res.get("boundary_id")
            if isinstance(bid, str) and bid:
                threat_boundaries_by_key[bid].append(tb_res)

    def resolve_subject(row: Any, result: Mapping[str, Any]) -> tuple[str, list[Any], dict[str, str] | None]:
        subject_type = str(result.get("subject_type", ""))
        key = str(result.get("key", ""))
        if subject_type == "route":
            method, _, route_path = key.partition(" ")
            matched = (
                _match_route_handlers(method, route_path, handlers, compiled_regexes)
                if method and route_path
                else []
            )
            if len(matched) == 1:
                src_row = matched[0].source_row
                return resolve_component(str(src_row.location["path"])), [src_row], None
            if len(matched) > 1:
                return "document-corpus", [], _gap("document_context", row.identity, "ambiguous",
                                                   _AMBIGUOUS_ROUTE_REASON)
            return "document-corpus", [], _gap("document_context", row.identity, "unavailable",
                                               _UNMAPPED_DOC_REASON)

        if subject_type == "boundary":
            tb_entries = threat_boundaries_by_key.get(key, ())
            impl_rows_by_id: dict[str, Any] = {}
            comp_ids: set[str] = set()
            for tb_res in tb_entries:
                same_file: set[str] = set()
                local_impl = [
                    impl_source_by_path[p]
                    for p in boundary_members(tb_res, "source_paths")
                    if p in impl_source_by_path
                ]
                for src_row in local_impl:
                    impl_rows_by_id[src_row.identity] = src_row
                    path = str(src_row.location["path"])
                    comp_ids.add(resolve_component(path))
                    # The boundary names the same file's folder or co-owners; that is not a second component.
                    same_file.update((folder_component(path), *tagged_components(path)))
                if local_impl or tb_res.get("origin") != "target_document":
                    # The files above already name their owners; only a declared component adds to them.
                    # Declared components come first, so a cut list that ends in files' owners holds all of them.
                    links = tb_res.get("component_links", ())
                    declared = {item["component_id"] for item in links if item["basis"] == "declared"}
                    by_files = any(item["basis"] == "member_files" for item in links)
                    for cid in boundary_members(tb_res, "component_ids"):
                        if by_files and cid not in declared:
                            continue
                        if cid and cid != "document-corpus" and cid not in same_file:
                            comp_ids.add(cid)
            if len(comp_ids) > 1:
                comp_ids.discard("unassigned")
            if len(comp_ids) == 1:
                ordered_sources = sorted(impl_rows_by_id.values(), key=lambda item: item.identity)[:4]
                return next(iter(comp_ids)), ordered_sources, None
            if len(comp_ids) > 1:
                return "document-corpus", [], _gap("document_context", row.identity, "ambiguous",
                                                   _AMBIGUOUS_BOUNDARY_REASON)
        return "document-corpus", [], _gap("document_context", row.identity, "unavailable",
                                           _UNMAPPED_DOC_REASON)

    return resolve_subject


def _build_file_kind(paths: Sequence[str]) -> str:
    suffixes = {Path(path).suffix.lower() for path in paths}
    if suffixes & C_FAMILY_SOURCES:
        return "c-family-source-files"
    if suffixes & {".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp", ".inc"}:
        return "header-files"
    return "other-source-files"


def _build_fact_gaps(payload: Mapping[str, Any], identity: str) -> list[dict[str, str]]:
    state = str(payload.get("coverage_status", "complete"))
    reasons = {str(reason) for reason in
               (*payload.get("gaps", ()), *payload["result"].get("gaps", ()))}
    if state == "complete" and not reasons:
        return []
    if not reasons:
        reasons.add(f"selected build-action fact has {state} coverage")
    return [_gap("build_provenance", identity, "partial" if state == "complete" else state, _bound_reason(reason))
            for reason in sorted(reasons)]


def _lead(value: Mapping[str, Any]) -> dict[str, Any]:
    location = value["location"]
    return {"observation_id": value["observation_id"], "scanner": value["scanner"],
            "rule_id": value["rule_id"], "category": value["category"],
            "native_severity": value["native_severity"],
            "reported_severity": value["normalized_reported_severity"],
            "severity_rule": value["severity_rule"], "component_id": value["component_id"],
            **({"component_ids": list(value["component_ids"])} if value.get("component_ids") else {}),
            "suppression_status": value["suppression_status"], "duplicate_of": value["duplicate_of"],
            "location_exact": bool(location["exact"]),
            "location": {key: location[key] for key in ("mapping_method", "source_path", "file_sha256",
                                                      "start_line", "end_line") if key in location},
            **({"origin": _lead_origin(value)} if isinstance(value.get("origin"), Mapping) else {}),
            "flow_ids": sorted(value["flow_ids"])}


def _lead_origin(value: Mapping[str, Any]) -> dict[str, Any]:
    """Whose code a lead without a source path is in; ``undecided`` must be visible where the lead is read."""
    origin = value["origin"]
    archives = [str(item)[:400] for item in origin.get("archives") or ()]
    return {"state": str(value.get("source_disposition") or "undecided"), "basis": str(origin["basis"]),
            **({"class_name": origin["class_name"]} if origin.get("class_name") else {}),
            "archives": archives[:_MAX_ORIGIN_ARCHIVES],
            "archives_total": int(origin.get("archives_total", len(archives)))}


def _model_check_groups(view: AcceptedShards, max_page_size: int, bounds: ReviewPackageBounds) -> tuple[
        list[tuple[str, int, list[tuple[Mapping[str, Any], Any]], bool]], list[dict[str, str]]]:
    """Checks that the threat model names, as (component, partition, facts, whether more follow), and what was cut."""
    by_component: dict[str, list[tuple[Mapping[str, Any], Any]]] = defaultdict(list)
    for payload, row in _facts(view, "threat_boundaries"):
        if payload.get("fact_type") == "model_check":
            by_component[(payload["result"].get("component_ids") or [_UNASSIGNED])[0]].append((payload, row))
    size = min(max_page_size, bounds.max_findings_per_package, bounds.max_entry_points_per_package)
    groups = []
    ordered = sorted(by_component.items())
    omitted = ordered[bounds.max_scopes:]
    gaps = [_gap("threat_boundaries", "threat-model-checks", "truncated",
                 f"{len(omitted)} of {len(ordered)} components with checks that the threat model names exceeded the "
                 f"package bound; {sum(len(checks) for _component, checks in omitted)} checks have no hunt package")
            ] if omitted else []
    for component, checks in ordered[:bounds.max_scopes]:
        checks.sort(key=lambda pair: pair[1].identity)
        for number, start in enumerate(range(0, len(checks), size)):
            groups.append((component, number, checks[start:start + size], start + size < len(checks)))
    return groups, gaps


def _package_counts(leads: Mapping[str, Any], menus: Sequence[Any], documents: Sequence[Any],
                    check_groups: Sequence[Any], expected: Mapping[str, set[str]]) -> dict[str, int]:
    return {"finding_lead": len(leads), "hunt": len(menus), "document_hunt": len(documents),
            **({"threat_model_hunt": len(check_groups)} if check_groups else {}),
            "high_critical": len(expected["high_critical"]), "unknown": len(expected["unknown"])}


@dataclass(frozen=True, slots=True)
class _CutBoundary:
    """A boundary whose file list the index cut, and the components that the dropped files can belong to."""
    boundary_id: str
    omitted: int
    total: int
    components: frozenset[str] | None

    def may_hold(self, path: str, components: Iterable[str],
                 boundary_files: Mapping[str, Mapping[str, bool]]) -> bool:
        if self.boundary_id in boundary_files.get(path, {}):
            return False
        owners = {item for item in components if item != _UNASSIGNED and not item.startswith("disposition:")}
        return self.components is None or not owners or not owners.isdisjoint(self.components)


def _boundary_files(view: AcceptedShards) -> tuple[dict[str, dict[str, bool]], list[_CutBoundary]]:
    """For each file, the trust boundaries that hold it and whether evidence about the boundary itself names it.

    The second value lists the boundaries whose own file list is not whole.
    """
    found: dict[str, dict[str, bool]] = {}
    cut: list[_CutBoundary] = []
    for payload, _row in _facts(view, "threat_boundaries"):
        result = payload.get("result")
        if payload.get("fact_type") != "threat_boundary" or not isinstance(result, Mapping):
            continue
        cited = set(boundary_members(result, "evidence_paths"))
        listed = boundary_members(result, "source_paths")
        for path in listed:
            held = found.setdefault(path, {})
            held[result["boundary_id"]] = held.get(result["boundary_id"], False) or path in cited
        total = result.get("source_path_count")
        if type(total) is int and total > len(listed):
            # The components were counted over every file, if the index knew the owners at all.
            owned = any(link.get("files") for link in result.get("component_links") or () if isinstance(link, Mapping))
            cut.append(_CutBoundary(str(result["boundary_id"]), total - len(listed), total,
                                    frozenset(boundary_members(result, "component_ids")) if owned else None))
    return found, sorted(cut, key=lambda item: item.boundary_id)


def _trust_boundaries(selected: Sequence[Mapping[str, Any]], boundary_files: Mapping[str, Mapping[str, bool]],
                      cut: Sequence[_CutBoundary] = ()) -> tuple[str | None, dict[str, Any]]:
    """The boundary of a package if all its files are in one and in no other, and every candidate otherwise.

    ``cut`` holds the boundaries that may have lost a file of the package.
    """
    located = [item["location"].get("source_path") for item in selected]
    paths = sorted({path for path in located if path})
    files: Counter[str] = Counter()
    cited: Counter[str] = Counter()
    for path in paths:
        for boundary_id, is_cited in boundary_files.get(path, {}).items():
            files[boundary_id] += 1
            cited[boundary_id] += is_cited
    if not paths:
        state = "unknown"
    elif not files:
        state = "none"
    elif len(files) > 1:
        state = "ambiguous"
    else:
        state = "unique" if files.total() == len(paths) and all(located) else "partial"
    if cut and state != "ambiguous":
        state = "unknown"
    ordered = sorted(files, key=lambda item: (-files[item], -cited[item], item))
    return (ordered[0] if state == "unique" else None), {
        "state": state, "package_files": len(paths), "total": len(ordered),
        "candidates": [{"boundary_id": item, "files": files[item], "evidence_files": cited[item]}
                       for item in ordered[:_MAX_BOUNDARIES_PER_PACKAGE]]}


def _document_hunt(
    core: RetrievalCore,
    row: Any,
    members: list[Any],
    gaps: list[dict[str, str]],
    omitted: int,
    max_page_size: int,
    inputs: list[tuple[str, str, str]],
    *,
    component_id: str = "document-corpus",
    source_rows: Iterable[Any] = (),
) -> dict[str, Any]:
    result = row.payload["result"]
    partition = f"{result['subject_type']}:{result['key']}"
    source_ids = sorted({item.identity for item in source_rows})
    context_ids = sorted({row.identity, *(item.identity for item in members)})
    entity_ids = sorted({*context_ids, *source_ids})
    evidence = [{"entity_id": row.identity, "relation": "nominates", "shard_id": row.shard_id,
                 "shard_sha256": row.shard_sha256, "resolution": "unresolved"}]
    evidence.extend({"entity_id": item.identity, "relation": "qualifies", "shard_id": item.shard_id,
                     "shard_sha256": item.shard_sha256,
                     "resolution": "source_line" if item.location else "unresolved"} for item in members)
    dedup_gaps = sorted({item["gap_id"]: item for item in gaps}.values(), key=lambda item: item["gap_id"])
    package = {"schema": SCHEMA, "kind": "document_hunt", "run_id": core.run_id,
               "manifest_sha256": core.manifest_sha256, "target_snapshot": core.manifest["target_snapshot"],
               "input_fingerprint": _digest([core.manifest_sha256, inputs, partition, entity_ids, ASSEMBLY_RULE]),
               "assembly_rule": ASSEMBLY_RULE,
               "scope": {"component_id": component_id, "trust_boundary_id":
                         result["key"] if result["subject_type"] == "boundary" else None,
                         "build_unit_id": None, "partition_key": partition,
                         "source_ids": source_ids, "artifact_ids": []},
               "lead_menu": [], "evidence": sorted(evidence, key=lambda item: item["entity_id"]),
               "context_ids": context_ids, "metrics": [],
               "build_context": {"action_ids": [], "artifact_ids": [], "command_facts": [],
                                 "environment_facts": [], "bindings": []},
               "tag_context": {"assignments": [], "cloud": []}, "compiled_context": [],
               "proof_obligations": ["resolve affected construct", "establish input control",
                                     "establish reachability", "evaluate guards and configuration", "establish impact"],
               "retrieval": {"indexes": [name for name in ("documents", "precomputed", "source")
                                         if name in core.indexes],
                             "query_sets": ["document_context"], "entity_ids": entity_ids,
                             "max_page_size": max_page_size, "max_pages": 5, "max_depth": 2,
                             "max_response_bytes": 131072},
               "coverage_gaps": dedup_gaps,
               "truncation": {"omitted_leads": 0, "omitted_context": omitted, "next_partition": None}}
    package["package_id"] = _identity(package)
    return package


def _package(core: RetrievalCore, *, kind: str, partition: str, leads: list[dict[str, Any]],
             evidence: list[dict[str, Any]], gaps: list[dict[str, str]], next_partition: str | None,
             max_page_size: int, metrics: list[dict[str, Any]], build_context: dict[str, Any],
             source_ids: list[str], context_ids: list[str], tag_context: dict[str, Any],
             compiled_context: list[dict[str, Any]], inputs: list[tuple[str, str, str]],
             omitted_context: int = 0, trust_boundaries: tuple[str | None, dict[str, Any]] | None = None,
             component_id: str | None = None, model_checks: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    component = component_id if component_id is not None else leads[0]["component_id"]
    indexes = ["observations", "precomputed", "source", "priority", "build", "artifacts", "tags", "analysis"]
    if any(item.get("source") == "codeql_database" for item in compiled_context):
        indexes.append("graph")
    query_sets = ["scanner_correlation", "history_context", "build_provenance"]
    obligations = ["resolve affected construct", "establish input control",
                   "establish reachability", "evaluate guards and configuration", "establish impact"]
    if model_checks is not None:
        query_sets.append("threat_boundaries")
        obligations.insert(0, "establish what the check proves about the caller")
    entity_ids = sorted({item["observation_id"] for item in leads} |
                        {item["entity_id"] for item in evidence} |
                        set(source_ids) | set(context_ids) | set(build_context["action_ids"]) |
                        set(build_context["artifact_ids"]) |
                        {item["entity_id"] for item in tag_context["assignments"]} |
                        {item["entity_id"] for item in compiled_context} |
                        {item["scope_id"] for item in metrics} |
                        {flow for item in leads for flow in item["flow_ids"]})
    dedup_gaps = sorted({item["gap_id"]: item for item in gaps}.values(), key=lambda item: item["gap_id"])
    package = {"schema": SCHEMA, "kind": kind, "run_id": core.run_id,
               "manifest_sha256": core.manifest_sha256,
               "target_snapshot": core.manifest["target_snapshot"],
               "input_fingerprint": _digest([core.manifest_sha256, inputs, partition, entity_ids, ASSEMBLY_RULE]),
               "assembly_rule": ASSEMBLY_RULE,
               "scope": {"component_id": component,
                         "trust_boundary_id": trust_boundaries[0] if trust_boundaries is not None else None,
                         **({"trust_boundaries": trust_boundaries[1]} if trust_boundaries is not None else {}),
                         "build_unit_id": None,
                         "partition_key": partition, "source_ids": source_ids,
                         "artifact_ids": build_context["artifact_ids"]},
               **({"model_checks": model_checks} if model_checks is not None else {}),
               "lead_menu": leads, "evidence": evidence,
               "context_ids": context_ids, "metrics": metrics, "build_context": build_context,
               "tag_context": tag_context, "compiled_context": compiled_context,
               "proof_obligations": obligations,
               "retrieval": {"indexes": [name for name in indexes if name in core.indexes],
                             "query_sets": query_sets,
                             "entity_ids": entity_ids,
                             "max_page_size": max_page_size, "max_pages": 5, "max_depth": 2,
                             "max_response_bytes": 131072},
               "coverage_gaps": dedup_gaps,
               "truncation": {"omitted_leads": 0, "omitted_context": omitted_context,
                              "next_partition": next_partition}}
    package["package_id"] = _identity(package)
    return package


class _PackageStreamValidator:
    """Incremental validator retaining only cross-package IDs and counters rather than full package dicts."""

    def __init__(
        self,
        core: RetrievalCore,
        expected: Mapping[str, set[str]],
        audit: Mapping[str, Any] | None,
        *,
        leads: Mapping[str, tuple[dict[str, Any], Any]] | None = None,
    ) -> None:
        self.core = core
        self.expected = expected
        self.audit = audit
        self.leads = leads
        self.ids: set[str] = set()
        self.finding: Counter[str] = Counter()
        self.document_hunts: list[str] = []
        self.model_checks: list[str] = []
        self.hunt: dict[str, set[str]] = {key: set() for key in _MENU_SEVERITIES}
        self.allowed_shards = {item["sha256"] for item in core.manifest["indexes"]}
        self.kind_counts: Counter[str] = Counter()
        self.actual_menus: dict[str, tuple[list[str], str | None]] = {}
        self.package_gaps: dict[str, dict[str, str]] = {}
        self.lead_mismatch = False

    def add(self, package: Mapping[str, Any]) -> None:
        _validate_package_schema(package)
        if package.get("schema") != SCHEMA or package.get("assembly_rule") != ASSEMBLY_RULE:
            raise ValueError("unsupported review package schema or rule")
        if package.get("run_id") != self.core.run_id or package.get("manifest_sha256") != self.core.manifest_sha256:
            raise ValueError("review package run or manifest mismatch")
        if package.get("target_snapshot") != self.core.manifest["target_snapshot"]:
            raise ValueError("review package target snapshot mismatch")
        if package.get("package_id") != _identity(package) or package["package_id"] in self.ids:
            raise ValueError("review package identity mismatch")
        self.ids.add(package["package_id"])
        kind = str(package["kind"])
        self.kind_counts[kind] += 1
        leads = package["lead_menu"]
        without_leads = kind in {"document_hunt", "threat_model_hunt"}
        if ((without_leads and leads) or
                (not without_leads and
                 (not leads or (kind == "finding_lead" and len(leads) != 1)))):
            raise ValueError("review package lead bounds failed")
        if kind == "document_hunt":
            nominations = [item["entity_id"] for item in package["evidence"] if item["relation"] == "nominates"]
            if (len(nominations) != 1 or nominations[0] not in self.expected["documents"] or
                    nominations[0] not in package["context_ids"]):
                raise ValueError("document hunt nomination mismatch")
            self.document_hunts.append(nominations[0])
        checks = [item["entity_id"] for item in package.get("model_checks", ())]
        if checks or kind == "threat_model_hunt":
            nominations = [item["entity_id"] for item in package["evidence"] if item["relation"] == "nominates"]
            if (kind != "threat_model_hunt" or not checks or sorted(checks) != sorted(nominations)
                    or not set(checks) <= self.expected.get("model_checks", set())
                    or not set(checks) <= set(package["context_ids"])):
                raise ValueError("threat model hunt nomination mismatch")
            self.model_checks.extend(checks)
        if any(item["component_id"] != package["scope"]["component_id"] for item in leads):
            raise ValueError("review package component mismatch")
        if [item["observation_id"] for item in leads] != sorted({item["observation_id"] for item in leads}):
            raise ValueError("review package lead order or uniqueness failed")
        grant = set(package["retrieval"]["entity_ids"])
        if (package["scope"]["artifact_ids"] != package["build_context"]["artifact_ids"]
                or not set(package["scope"]["artifact_ids"]) <= grant
                or not set(package["scope"]["source_ids"]) <= grant):
            raise ValueError("review package retrieval grant omits scoped artifact")
        for item in leads:
            LogicalIdentity.parse(item["observation_id"])
            if item["observation_id"] not in grant:
                raise ValueError("review package retrieval grant omits lead")
            if kind == "finding_lead":
                self.finding[item["observation_id"]] += 1
            elif kind == "hunt":
                for menu, severities in _MENU_SEVERITIES.items():
                    if item["reported_severity"] in severities:
                        self.hunt[menu].add(item["observation_id"])
            if self.leads is not None and not self.lead_mismatch:
                expected_lead = self.leads.get(item["observation_id"])
                if expected_lead is None or item != expected_lead[0]:
                    self.lead_mismatch = True
        for evidence in package["evidence"]:
            if evidence["shard_sha256"] not in self.allowed_shards:
                raise ValueError("review package evidence shard mismatch")
            if kind == "document_hunt" and evidence["entity_id"] not in grant:
                raise ValueError("document hunt evidence is outside its retrieval grant")
        if kind == "hunt":
            self.actual_menus[package["scope"]["partition_key"]] = (
                [lead["observation_id"] for lead in leads],
                package["truncation"]["next_partition"],
            )
        for gap in package["coverage_gaps"]:
            self.package_gaps[gap["gap_id"]] = gap

    def finish(self) -> None:
        if len(self.document_hunts) != len(set(self.document_hunts)) or set(self.document_hunts) != self.expected["documents"]:
            raise ValueError("document hunt membership mismatch")
        if (len(self.model_checks) != len(set(self.model_checks))
                or set(self.model_checks) != self.expected.get("model_checks", set())):
            raise ValueError("threat model hunt membership mismatch")
        if any(count != 1 for count in self.finding.values()) or set(self.finding) != self.expected["all"]:
            raise ValueError("finding-lead membership mismatch")
        for menu in _MENU_SEVERITIES:
            if self.hunt[menu] != self.expected[menu]:
                raise ValueError(f"{menu} hunt membership mismatch")
        if self.audit is None:
            if self.expected["all"] or not (self.expected["documents"] or self.expected.get("model_checks")):
                raise ValueError("scanner-correlation audit is unavailable")
        else:
            counts = self.audit.get("counts", {})
            if (self.audit.get("status") != "passed"
                    or counts.get("source_sast_observations") != len(self.finding)
                    or counts.get("high_critical") != len(self.expected["high_critical"])
                    or counts.get("unknown_severity") != len(self.expected["unknown"])):
                raise ValueError("scanner-correlation audit mismatch")


def validate_packages(core: RetrievalCore, packages: Iterable[Mapping[str, Any]],
                      expected: Mapping[str, set[str]], audit: Mapping[str, Any] | None) -> None:
    """Verify bytes, stable identity, provenance and complete lead/menu membership."""
    validator = _PackageStreamValidator(core, expected, audit)
    for package in packages:
        validator.add(package)
    validator.finish()


def _membership(core: RetrievalCore, max_page_size: int, *, bounds: ReviewPackageBounds | None = None):
    if not 1 <= max_page_size <= 100:
        raise ValueError("invalid package page bound")
    resolved_bounds = bounds if bounds is not None else ReviewPackageBounds()
    default_bounds = ReviewPackageBounds()
    from appsec_review.storage.validation import current_validation
    validation = current_validation(core.run_root)
    cache_key: tuple[Any, ...] = (
        ("package-membership", core.manifest_sha256, str(max_page_size))
        if resolved_bounds == default_bounds
        else ("package-membership", core.manifest_sha256, str(max_page_size),
              canonical_json(asdict(resolved_bounds)).decode("ascii"))
    )
    if validation is not None and cache_key in validation.records:
        return validation.records[cache_key]
    view = AcceptedShards(core.run_root, core.manifest["indexes"], core.manifest["target_snapshot"])
    facts = _facts(view, "scanner_correlation")
    document_facts = [(payload, row) for payload, row in _facts(view, "document_context")
                      if payload.get("fact_type") in {"route_context", "boundary_context"}]
    check_groups, _check_gaps = _model_check_groups(view, max_page_size, resolved_bounds)
    if not facts and not document_facts and not check_groups:
        raise ValueError("accepted scanner or document review facts are unavailable")
    leads: dict[str, tuple[dict[str, Any], Any]] = {}
    menus: list[Mapping[str, Any]] = []
    audits: list[Mapping[str, Any]] = []
    for payload, row in facts:
        kind, result = payload.get("fact_type"), payload.get("result")
        if kind == "lead":
            lead = _lead(result)
            if lead["observation_id"] in leads:
                raise ValueError("duplicate scanner lead")
            leads[lead["observation_id"]] = lead, row
        elif kind == "menu":
            menus.append(result)
        elif kind == "audit":
            audits.append(result)
    if facts and len(audits) != 1:
        raise ValueError("scanner-correlation membership audit missing or duplicated")
    if len({lead["component_id"] for lead, _ in leads.values()}) > resolved_bounds.max_scopes:
        raise ValueError("scanner component scopes exceed the package bound")
    expected = {"all": set(leads), **{menu: {identity for identity, (lead, _) in leads.items()
                                              if lead["reported_severity"] in severities}
                                     for menu, severities in _MENU_SEVERITIES.items()}}
    doc_bound = resolved_bounds.max_scopes
    if len(document_facts) > doc_bound:
        raise ValueError("document review subjects exceed the package bound")
    expected["documents"] = {row.identity for _payload, row in document_facts}
    expected["model_checks"] = {row.identity for _component, _number, checks, _more in check_groups
                                for _payload, row in checks}
    listed: dict[str, list[str]] = {menu: [] for menu in _MENU_SEVERITIES}
    units_by_scope: Counter[tuple[str, str]] = Counter()
    member_limit = min(max_page_size, resolved_bounds.max_findings_per_package)
    for menu in menus:
        kind = menu["menu"]
        if kind not in listed or len(menu["members"]) > member_limit:
            raise ValueError("unsupported or oversized scanner menu")
        units_by_scope[(kind, str(menu["component_id"]))] += 1
        if units_by_scope[(kind, str(menu["component_id"]))] > resolved_bounds.max_units_per_scope:
            raise ValueError("scanner menu units per scope exceed the package bound")
        members = [item["observation_id"] for item in menu["members"]]
        if any(identity not in leads or leads[identity][0]["component_id"] != menu["component_id"]
               for identity in members):
            raise ValueError("scanner menu invented or cross-component lead")
        listed[kind].extend(members)
    for kind, identities in listed.items():
        if len(identities) != len(set(identities)) or set(identities) != expected[kind]:
            raise ValueError(f"{kind} scanner menu membership mismatch")
    result = view, facts, document_facts, leads, menus, audits, expected
    if validation is not None:
        validation.records[cache_key] = result
    return result



def _is_non_function_path(path: str) -> bool:
    p = Path(path)
    name = p.name.lower()
    if name in _NON_FUNCTION_FILE_NAMES or name.startswith("dockerfile."):
        return True
    return p.suffix.lower() in _NON_FUNCTION_FILE_SUFFIXES


def _clang_callable_line_span(row: Any) -> tuple[int, int]:
    start_line = int(row.location["start_line"])
    end_line = int(row.location["end_line"])
    clang_loc = row.payload.get("clang_location")
    if not isinstance(clang_loc, Mapping):
        return start_line, end_line
    raw_loc = clang_loc.get("loc")
    base_file = raw_loc.get("file") if isinstance(raw_loc, Mapping) and isinstance(raw_loc.get("file"), str) else None
    rel_path = str(row.location["path"])

    def same_file(point_file: Any) -> bool:
        if point_file is None:
            return True
        if not isinstance(point_file, str):
            return False
        norm = point_file.replace("\\", "/")
        if base_file is not None and point_file == base_file:
            return True
        return norm == rel_path or norm.endswith("/" + rel_path)

    clang_range = clang_loc.get("range")
    if isinstance(clang_range, Mapping):
        r_begin = clang_range.get("begin")
        if (
            isinstance(r_begin, Mapping)
            and "spellingLoc" not in r_begin
            and "expansionLoc" not in r_begin
            and same_file(r_begin.get("file"))
        ):
            if base_file is None and isinstance(r_begin.get("file"), str):
                base_file = r_begin["file"]
            b_line = r_begin.get("line")
            if type(b_line) is int and 1 <= b_line <= start_line:
                start_line = b_line
        r_end = clang_range.get("end")
        if (
            isinstance(r_end, Mapping)
            and "spellingLoc" not in r_end
            and "expansionLoc" not in r_end
            and same_file(r_end.get("file"))
        ):
            e_line = r_end.get("line")
            if type(e_line) is int and e_line >= start_line:
                end_line = max(end_line, e_line)
    return start_line, end_line


def _shard_query_rows(
    view: AcceptedShards, shards: Sequence[Mapping[str, Any]], sql: str, arguments: Sequence[Any]
) -> Iterator[tuple[Mapping[str, Any], list[Any]]]:
    """The rows of one query over many shards, several read at once and returned in the given shard order."""
    from appsec_review.observability.inventory import inventory_active
    from appsec_review.retrieval._query_work import query_active
    from appsec_review.runtime import host_sizing
    from appsec_review.runtime.capacity import CapacityExecutor

    def read(shard: Mapping[str, Any]) -> list[Any]:
        with closing(view.store._open_shard(shard)) as conn:
            return conn.execute(sql, arguments).fetchall()

    # The per-query recorders belong to the calling thread.
    if len(shards) < 2 or inventory_active() or query_active():
        for shard in shards:
            yield shard, read(shard)
        return
    size = host_sizing.slots("package-syntax-shards", host_sizing.SQLITE_THREADS, fixed=4)
    with CapacityExecutor(size, thread_name_prefix="package-syntax-shards") as pool:
        futures = deque((shard, pool.submit(read, shard)) for shard in shards)
        try:
            while futures:
                shard, future = futures.popleft()
                yield shard, future.result()
        finally:
            for _, future in futures:
                future.cancel()


def _load_analysis_scopes_and_compiled(
    view: AcceptedShards,
    coverage_rows: Iterable[Mapping[str, Any]],
    priority_by_path: Mapping[str, list[Any]],
    lead_paths: set[str],
) -> tuple[
    dict[str, list[tuple[int, int, Any]]],
    dict[str, list[tuple[int, int, Any]]],
    dict[str, list[tuple[int, int, Any]]],
    set[tuple[str, str]],
]:
    """Read the functions of the files that hold a lead; every lookup is by a lead's own path.

    The other files' functions would be tens of gigabytes on a large target and are never read back.
    """
    incomplete_ast_paths = {
        str(cov["area"])
        for cov in coverage_rows
        if cov.get("index") == "analysis"
        and cov.get("status") != "complete"
        and isinstance(cov.get("area"), str)
    }
    ast_complete_files: set[tuple[str, str]] = set()
    for rel_path, rows in priority_by_path.items():
        if rel_path in incomplete_ast_paths:
            continue
        for row in rows:
            if row.payload.get("scope") == "file" and row.location:
                ast_complete_files.add((rel_path, str(row.location["file_sha256"])))

    ts_functions_by_path: dict[str, list[tuple[int, int, Any]]] = {}
    ts_seen: set[tuple[str, str, int, int, str]] = set()
    symbol_functions_by_path: dict[str, list[tuple[int, int, Any]]] = {}
    sym_seen: set[tuple[str, str, int, int, str]] = set()
    compiled_by_path: dict[str, list[tuple[int, int, Any]]] = {}

    loc_cols = ", ".join(f"l.{col}" for col in _SHARD_LOCATION_COLUMNS)
    wanted_paths = json.dumps(sorted(lead_paths))
    ts_shards = view.select("analysis", job="job_tree_sitter_ast")
    if ts_shards:
        placeholders = ",".join("?" for _ in _TREE_SITTER_FUNCTION_KINDS)
        ts_sql = (
            f"SELECT e.identity, e.kind, e.native_id, e.name, {loc_cols} "
            # CROSS JOIN keeps the few function rows first; a file's locations cover every syntax node.
            # The unary plus makes SQLite find them by name: by kind it would read every syntax node.
            f"FROM entities e CROSS JOIN locations l ON l.entity_id = e.identity "
            f"WHERE ((+e.kind = 'ast_node' AND e.name IN ({placeholders})) OR e.kind = 'source_file') "
            f"AND l.path IN (SELECT value FROM json_each(?)) "
            f"ORDER BY e.identity"
        )
        for shard, db_rows in _shard_query_rows(
            view, sorted(ts_shards, key=shard_key), ts_sql, (*_TREE_SITTER_FUNCTION_KINDS, wanted_paths)
        ):
            s_name = str(shard["name"])
            s_id = str(shard.get("shard_id", "default"))
            s_sha = view._sha[(s_name, s_id)]
            for db_row in db_rows:
                rel_path = str(db_row["path"])
                fsha = str(db_row["file_sha256"])
                if db_row["kind"] == "source_file":
                    if rel_path not in incomplete_ast_paths:
                        ast_complete_files.add((rel_path, fsha))
                    continue
                if db_row["ambiguous"]:
                    continue
                dedup_key = (
                    rel_path,
                    fsha,
                    int(db_row["start_byte"]),
                    int(db_row["end_byte"]),
                    str(db_row["name"]),
                )
                if dedup_key in ts_seen:
                    continue
                ts_seen.add(dedup_key)
                loc = {col: db_row[col] for col in _SHARD_LOCATION_COLUMNS}
                entity_row = Row(
                    s_name, s_id, s_sha, str(db_row["identity"]), "ast_node",
                    str(db_row["native_id"]), str(db_row["name"]), {}, loc,
                )
                ts_functions_by_path.setdefault(rel_path, []).append(
                    (int(loc["start_line"]), int(loc["end_line"]), entity_row)
                )

    cpg_shards = view.select("analysis", shard_prefix="alternate-cpg")
    if cpg_shards:
        cpg_sql = (
            f"SELECT e.identity, e.kind, e.native_id, e.name, e.payload_json, {loc_cols} "
            f"FROM entities e CROSS JOIN locations l ON l.entity_id = e.identity "
            f"WHERE e.kind = 'symbol' AND l.ambiguous = 0 "
            f"AND l.path IN (SELECT value FROM json_each(?)) "
            f"ORDER BY e.identity"
        )
        for shard in sorted(cpg_shards, key=shard_key):
            s_name = str(shard["name"])
            s_id = str(shard.get("shard_id", "default"))
            s_sha = view._sha[(s_name, s_id)]
            with closing(view.store._open_shard(shard)) as conn:
                for db_row in conn.execute(cpg_sql, (wanted_paths,)):
                    payload = json.loads(db_row["payload_json"])
                    if payload.get("node_kind") != "function" and payload.get("kind") != "function":
                        continue
                    rel_path = str(db_row["path"])
                    fsha = str(db_row["file_sha256"])
                    dedup_key = (
                        rel_path,
                        fsha,
                        int(db_row["start_byte"]),
                        int(db_row["end_byte"]),
                        str(db_row["name"]),
                    )
                    if dedup_key in sym_seen:
                        continue
                    sym_seen.add(dedup_key)
                    loc = {col: db_row[col] for col in _SHARD_LOCATION_COLUMNS}
                    entity_row = Row(
                        s_name, s_id, s_sha, str(db_row["identity"]), "symbol",
                        str(db_row["native_id"]), str(db_row["name"]), {}, loc,
                    )
                    symbol_functions_by_path.setdefault(rel_path, []).append(
                        (int(loc["start_line"]), int(loc["end_line"]), entity_row)
                    )

    other_analysis_shards = [
        shard for shard in view.select("analysis")
        if shard.get("shard_id") != "alternate-cpg"
        and not str(shard.get("shard_id", "")).startswith("tree-sitter-")
        and shard.get("producer", {}).get("job") not in _NON_CLANG_ANALYSIS_JOBS
    ]
    for row in view.entities(other_analysis_shards, ("ast_node", "symbol", "source_file")):
        if not row.location:
            continue
        rel_path = str(row.location["path"])
        if rel_path not in lead_paths:
            continue
        fsha = str(row.location["file_sha256"])
        if row.kind == "source_file":
            if rel_path not in incomplete_ast_paths:
                ast_complete_files.add((rel_path, fsha))
            continue
        if row.kind == "ast_node":
            node_kind = row.payload.get("kind")
            if node_kind in _CLANG_CALLABLE_KINDS:
                s_line, e_line = _clang_callable_line_span(row)
                compiled_by_path.setdefault(rel_path, []).append((s_line, e_line, row))
            elif not row.location.get("ambiguous") and (
                row.name in _TREE_SITTER_FUNCTION_KIND_SET
                or node_kind in _TREE_SITTER_FUNCTION_KIND_SET
            ):
                dedup_key = (
                    rel_path,
                    fsha,
                    int(row.location["start_byte"]),
                    int(row.location["end_byte"]),
                    str(row.name),
                )
                if dedup_key not in ts_seen:
                    ts_seen.add(dedup_key)
                    ts_functions_by_path.setdefault(rel_path, []).append(
                        (int(row.location["start_line"]), int(row.location["end_line"]), row)
                    )
        elif row.kind == "symbol" and not row.location.get("ambiguous"):
            if row.payload.get("node_kind") == "function" or row.payload.get("kind") == "function":
                dedup_key = (
                    rel_path,
                    fsha,
                    int(row.location["start_byte"]),
                    int(row.location["end_byte"]),
                    str(row.name),
                )
                if dedup_key not in sym_seen:
                    sym_seen.add(dedup_key)
                    symbol_functions_by_path.setdefault(rel_path, []).append(
                        (int(row.location["start_line"]), int(row.location["end_line"]), row)
                    )

    return ts_functions_by_path, symbol_functions_by_path, compiled_by_path, ast_complete_files


def _codeql_functions(view: AcceptedShards, lead_paths: set[str]) -> dict[str, list[tuple[int, int, Any]]]:
    """C and C++ functions that CodeQL's database of a build places exactly, by file; the span is the name's line.

    The code graph holds only functions near an exported call, so what is missing here says nothing.
    """
    found: dict[str, dict[str, tuple[int, int, Any]]] = {}
    columns = ", ".join(f"l.{col}" for col in _SHARD_LOCATION_COLUMNS)
    sql = (f"SELECT e.identity, e.native_id, e.name, e.payload_json, {columns} "
           "FROM entities e CROSS JOIN locations l ON l.entity_id = e.identity "
           "WHERE e.kind = 'symbol' AND l.ambiguous = 0 AND l.mapping_method = 'codeql-location-exact' "
           "AND l.path IN (SELECT value FROM json_each(?)) ORDER BY e.identity")
    shards = sorted(view.select("graph", job="job_code_graph_index"), key=shard_key)
    for shard, rows in _shard_query_rows(view, shards, sql, (json.dumps(sorted(lead_paths)),)):
        name, shard_id = str(shard["name"]), str(shard.get("shard_id", "default"))
        for row in rows:
            payload = json.loads(row["payload_json"])
            scope = payload.get("scope")
            if (payload.get("kind") != "function" or payload.get("producer") != "codeql-export"
                    or not isinstance(scope, Mapping) or scope.get("language") not in {"c", "cpp"}):
                continue
            location = {col: row[col] for col in _SHARD_LOCATION_COLUMNS}
            found.setdefault(str(row["path"]), {}).setdefault(str(row["identity"]), (
                int(row["start_line"]), int(row["end_line"]),
                Row(name, shard_id, view._sha[(name, shard_id)], str(row["identity"]), "symbol",
                    str(row["native_id"]), str(row["name"]), {"kind": "function", "unit_id": scope.get("scope_id")},
                    location)))
    return {path: [rows[identity] for identity in sorted(rows)] for path, rows in found.items()}


def _written_functions(rows: Iterable[Any]) -> list[Any]:
    """One row for each line of source that defines a function, with the number of records it stands for.

    CodeQL records a function once per build that compiles it and once per template instance, and the name of an
    instance can take kilobytes. The shortest name is the closest to what the source says.
    """
    by_line: dict[tuple[str, int], list[Any]] = defaultdict(list)
    for row in rows:
        by_line[str(row.location["path"]), int(row.location["start_line"])].append(row)
    written = []
    for same in by_line.values():
        kept = min(same, key=lambda row: (len(row.name), row.identity))
        units = sorted({str(row.payload["unit_id"]) for row in same if row.payload.get("unit_id")})
        written.append(replace(kept, name=kept.name[:_MAX_CODEQL_NAME], payload={
            **kept.payload, "unit_ids": units[:_MAX_CODEQL_UNITS], "records": len(same)}))
    return written


@dataclass(frozen=True, slots=True)
class _CompiledFailures:
    """The build units that the compiled analysis could not use, why, and which units compile which file."""
    units: frozenset[str]
    reasons: Mapping[str, frozenset[str]]
    units_by_path: Mapping[str, frozenset[str]]

    def reason(self, paths: Iterable[str]) -> str | None:
        """Why these files have no Clang facts, from the units that compile them and from no other unit."""
        known = [self.units_by_path.get(path, frozenset()) & self.units for path in paths]
        every_unit_failed = self.units <= self.reasons.keys()
        asked = self.units if every_unit_failed and not all(known) else frozenset().union(*known)
        reasons = sorted({reason for unit in asked for reason in self.reasons.get(unit, ())})
        text = reasons[:_MAX_COMPILED_REASONS]
        if len(reasons) > _MAX_COMPILED_REASONS:
            text.append(f"and {len(reasons) - _MAX_COMPILED_REASONS} more reason(s)")
        if self.reasons and not every_unit_failed and not all(known):
            text.append(f"no accepted fact names the build unit that compiles {'every file' if any(known) else 'the file'}"
                        f"; the compiled analysis could not use {len(self.reasons)} of {len(self.units)} build units")
        return "; ".join(text) or None


def _compiled_failures(view: AcceptedShards, coverage_rows: Iterable[Mapping[str, Any]], lead_paths: set[str],
                       build_by_path: Mapping[str, Iterable[tuple[Mapping[str, Any], Any]]]) -> _CompiledFailures:
    """What the compiled analysis says about each build unit, without the unit name in front of its reason."""
    def unit_of(shard: Mapping[str, Any]) -> str:
        shard_id = str(shard.get("shard_id", "default"))
        match = re.fullmatch(r"cpp-(.+)-(?:ast|ir|compiled|infer|binary)", shard_id)
        return match[1] if match else shard_id

    job = "job_cpp_compiled_analysis"
    analysed = {str(item.get("shard_id", "default")): unit_of(item) for item in view.select("analysis", job=job)}
    built = sorted(view.select("build", job=job), key=shard_key)
    reasons: dict[str, set[str]] = defaultdict(set)
    for row in coverage_rows:
        unit = analysed.get(str(row["shard_id"])) if row["index"] == "analysis" else None
        if (unit is not None and row["status"] in {"unavailable", "failed"} and row["gap"]
                and str(row["area"]).split(":", 1)[0] in {"ast", "clang-ast", "compiled"}):
            reasons[unit].add(re.sub(r"^\S{1,200} \([^()]*\): ", "", str(row["gap"])))
    units_by_path: dict[str, set[str]] = defaultdict(set)
    if reasons:
        sql = ("SELECT DISTINCT l.path FROM entities e CROSS JOIN locations l ON l.entity_id = e.identity "
               "WHERE e.kind = 'compile_unit' AND l.path IN (SELECT value FROM json_each(?))")
        for shard, rows in _shard_query_rows(view, built, sql, (json.dumps(sorted(lead_paths)),)):
            for row in rows:
                units_by_path[str(row["path"])].add(unit_of(shard))
        for path in lead_paths:
            for payload, _row in build_by_path.get(path, ()):
                if isinstance(payload["result"].get("build_unit_id"), str):
                    units_by_path[path].add(payload["result"]["build_unit_id"])
    return _CompiledFailures(frozenset(analysed.values()) | frozenset(map(unit_of, built)),
                             {unit: frozenset(items) for unit, items in reasons.items()},
                             {path: frozenset(units) for path, units in units_by_path.items()})


def _select_enclosing_function(
    candidates_for_path: Iterable[tuple[int, int, Any]],
    *,
    sha: str,
    line: int,
    end_line: int,
    dedup_same_span: bool = False,
) -> tuple[tuple[int, int, Any] | None, bool]:
    matching = [
        (span_start, span_end, row)
        for span_start, span_end, row in candidates_for_path
        if row.location["file_sha256"] == sha
        and span_start <= line
        and end_line <= span_end
    ]
    if not matching:
        return None, False
    if dedup_same_span:
        by_decl: dict[tuple[int, int, str], tuple[int, int, Any]] = {}
        for span_start, span_end, row in sorted(
            matching,
            key=lambda item: (item[2].payload.get("kind") == "FunctionTemplateDecl", item[2].identity),
        ):
            by_decl.setdefault((span_start, span_end, str(row.name)), (span_start, span_end, row))
        matching = list(by_decl.values())
    matching.sort(key=lambda item: (item[1] - item[0], item[2].identity))
    if len(matching) == 1 or (matching[0][1] - matching[0][0] < matching[1][1] - matching[1][0]):
        return matching[0], False
    return None, True


def _resolve_lead_scope(
    lead: Mapping[str, Any],
    *,
    priority_spans_by_path: Mapping[str, list[tuple[int, int, Any]]],
    ts_functions_by_path: Mapping[str, list[tuple[int, int, Any]]],
    symbol_functions_by_path: Mapping[str, list[tuple[int, int, Any]]],
    compiled_by_path: Mapping[str, list[tuple[int, int, Any]]],
    ast_complete_files: set[tuple[str, str]],
) -> tuple[tuple[int, int, Any] | None, dict[str, str] | None]:
    obs_id = str(lead["observation_id"])
    loc = lead["location"]
    path = loc.get("source_path")
    line = loc.get("start_line")
    end_line = loc.get("end_line", line)
    sha = loc.get("file_sha256")
    if (
        not isinstance(path, str)
        or not path
        or not isinstance(sha, str)
        or not sha
        or not isinstance(line, int)
        or not isinstance(end_line, int)
    ):
        return None, _gap("function_scope", obs_id, "unavailable",
                          "no unique accepted function span contains the lead")

    saw_ambiguous = False
    for tier_rows, dedup_decl in (
        (priority_spans_by_path.get(path, ()), False),
        (ts_functions_by_path.get(path, ()), False),
        (symbol_functions_by_path.get(path, ()), False),
        (compiled_by_path.get(path, ()), True),
    ):
        chosen, is_ambiguous = _select_enclosing_function(
            tier_rows, sha=sha, line=line, end_line=end_line, dedup_same_span=dedup_decl
        )
        if chosen is not None:
            return chosen, None
        if is_ambiguous:
            saw_ambiguous = True
            break

    if saw_ambiguous:
        return None, _gap("function_scope", obs_id, "ambiguous",
                          "no unique accepted function span contains the lead")
    if (path, sha) in ast_complete_files or _is_non_function_path(path):
        return None, None
    return None, _gap("function_scope", obs_id, "unavailable",
                      "no unique accepted function span contains the lead")


def _match_compiled_rows(
    selected: Iterable[Mapping[str, Any]],
    scopes: Mapping[str, Any],
    scope_spans: Mapping[str, tuple[int, int]],
    compiled_by_path: Mapping[str, list[tuple[int, int, Any]]],
) -> dict[str, Any]:
    compiled_rows: dict[str, Any] = {}
    for lead in selected:
        obs_id = str(lead["observation_id"])
        loc = lead["location"]
        path = loc.get("source_path")
        sha = loc.get("file_sha256")
        line = loc.get("start_line")
        end_line = loc.get("end_line", line)
        scope = scopes.get(obs_id)
        if scope is not None:
            scope_path = str(scope.location["path"])
            scope_sha = str(scope.location["file_sha256"])
            scope_start, scope_end = scope_spans[obs_id]
            matched_in_scope = False
            for _span_start, _span_end, row in compiled_by_path.get(scope_path, ()):
                if (
                    row.location["file_sha256"] == scope_sha
                    and scope_start <= row.location["start_line"] <= scope_end
                ):
                    compiled_rows[row.identity] = row
                    matched_in_scope = True
            if not matched_in_scope:
                for span_start, span_end, row in compiled_by_path.get(scope_path, ()):
                    if row.location["file_sha256"] != scope_sha:
                        continue
                    if (span_start <= scope_start and scope_end <= span_end) or (
                        isinstance(line, int)
                        and isinstance(end_line, int)
                        and span_start <= line
                        and end_line <= span_end
                    ):
                        compiled_rows[row.identity] = row
        elif (
            isinstance(path, str)
            and isinstance(sha, str)
            and isinstance(line, int)
            and isinstance(end_line, int)
        ):
            for span_start, span_end, row in compiled_by_path.get(path, ()):
                if row.location["file_sha256"] != sha:
                    continue
                if (span_start <= line and end_line <= span_end) or (
                    line <= span_end and span_start <= end_line
                ):
                    compiled_rows[row.identity] = row
    return compiled_rows

def assemble_review_packages(
    core: RetrievalCore,
    *,
    max_page_size: int = 20,
    bounds: ReviewPackageBounds | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    count_work("assembly_count")
    resolved_bounds = bounds if bounds is not None else ReviewPackageBounds()
    view, facts, document_facts, leads, menus, audits, expected = _membership(
        core, max_page_size, bounds=resolved_bounds
    )
    inputs = sorted({(item["name"], item.get("shard_id", "default"), item["sha256"])
                     for item in core.manifest["indexes"]})
    document_rows = {row.identity: row for row in view.entities(view.select("documents"), ("document_record",))}
    coverage_rows = list(view.coverage(view.shards))
    scanner_available = bool(facts)
    run_gaps = _input_gaps(view, scanner_available=scanner_available, coverage_rows=coverage_rows)
    scanner_unavailable_gap = (
        [_gap("scanner_correlation", "source_sast", "unavailable",
              "no accepted scanner-correlation facts; document hunts have no scanner lead")]
        if not scanner_available
        else []
    )
    source_by_path: dict[str, list[str]] = {}
    for row in view.entities(view.select("source"), ("source_file",)):
        if row.location:
            source_by_path.setdefault(str(row.location["path"]), []).append(row.identity)
    doc_paths = {str(row.location["path"]) for row in document_rows.values() if row.location}
    lead_paths = {
        str(lead["location"]["source_path"])
        for lead, _ in leads.values()
        if isinstance(lead["location"].get("source_path"), str)
    }
    check_groups, check_gaps = _model_check_groups(view, max_page_size, resolved_bounds)
    run_gaps.extend(check_gaps)
    lead_paths.update(str(payload["result"]["path"]) for _component, _number, checks, _more in check_groups
                      for payload, _row in checks)
    boundary_files, cut_boundaries = _boundary_files(view)
    # A component that only the scanner names is not the owner that the boundary's components were counted from.
    unowned_leads = {payload["result"]["observation_id"] for payload, _row in _facts(view, "scanner_correlation")
                     if payload.get("fact_type") == "lead" and payload["result"].get("component_basis") == "producer"
                     } if cut_boundaries else set()
    path_coverage_gaps = _path_coverage_lookup(
        coverage_rows, set(source_by_path) | doc_paths | lead_paths
    )
    metric_by_path: dict[str, list[tuple[Mapping[str, Any], Any]]] = {}
    for payload, row in _facts(view, "history_context"):
        if payload.get("fact_type") == "metric_vector" and isinstance(payload.get("subject_path"), str):
            metric_by_path.setdefault(payload["subject_path"], []).append((payload, row))
    priority_by_path: dict[str, list[Any]] = {}
    for row in view.entities(view.select("priority"), ("priority_item",)):
        if row.location:
            priority_by_path.setdefault(str(row.location["path"]), []).append(row)
    tag_by_path: dict[str, list[Any]] = {}
    tag_by_subject: dict[str, list[Any]] = {}
    for row in view.entities(view.select("tags"), ("tag_assignment",)):
        subject = row.payload.get("subject", {})
        if isinstance(subject, Mapping):
            if isinstance(subject.get("logical_id"), str):
                tag_by_subject.setdefault(subject["logical_id"], []).append(row)
            if subject.get("kind") == "source_file" and isinstance(subject.get("path"), str):
                tag_by_path.setdefault(subject["path"], []).append(row)
    priority_spans_by_path: dict[str, list[tuple[int, int, Any]]] = {}
    for rel_path, rows in priority_by_path.items():
        for row in rows:
            if row.payload.get("scope") == "function" and row.location:
                priority_spans_by_path.setdefault(rel_path, []).append(
                    (int(row.location["start_line"]), int(row.location["end_line"]), row)
                )
    ts_functions_by_path, symbol_functions_by_path, compiled_by_path, ast_complete_files = (
        _load_analysis_scopes_and_compiled(view, coverage_rows, priority_by_path, lead_paths)
    )
    codeql_by_path = _codeql_functions(view, lead_paths)

    def boundaries_for(selected: Sequence[Mapping[str, Any]],
                       gaps: list[dict[str, str]]) -> tuple[str | None, dict[str, Any]] | None:
        if not boundary_files:
            return None
        cut = [item for item in cut_boundaries if any(
            item.may_hold(lead["location"]["source_path"], () if lead["observation_id"] in unowned_leads else (
                lead.get("component_ids") or (lead.get("component_id") or _UNASSIGNED,)), boundary_files)
            for lead in selected if lead["location"].get("source_path"))]
        gaps.extend(_gap("threat_boundaries", item.boundary_id, "truncated",
                         f"{item.omitted} of {item.total} files are missing from the file list of this trust boundary, "
                         "so a file that is not listed there can still belong to it") for item in cut)
        return _trust_boundaries(selected, boundary_files, cut)

    build_by_path: dict[str, list[tuple[Mapping[str, Any], Any]]] = {}
    for payload, row in _facts(view, "build_provenance"):
        if payload.get("fact_type") in BUILD_FACT_TYPES:
            for source_path in sources_of(payload.get("result", {})):
                build_by_path.setdefault(source_path, []).append((payload, row))
    compiled_failures = _compiled_failures(view, coverage_rows, lead_paths, build_by_path)

    def build_action_id(payload: Mapping[str, Any], row: Any) -> str:
        return payload["result"].get("build_action_id") or row.identity

    def compiled_by(path: str | None) -> list[tuple[Mapping[str, Any], Any]]:
        return flag_facts(build_by_path.get(path, ()), lambda pair: str(pair[0]["fact_type"]))

    def context_for(selected: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, Any],
                                                                list[str], list[str], list[dict[str, Any]], list[dict[str, str]],
                                                                dict[str, Any], list[dict[str, Any]], int]:
        if len(selected) > resolved_bounds.max_findings_per_package:
            raise ValueError("review package findings exceed their bound")
        paths = sorted({item["location"].get("source_path") for item in selected if item["location"].get("source_path")})
        sources = sorted({identity for path in paths for identity in source_by_path.get(path, ())})
        local_gaps: list[dict[str, str]] = [
            gap for path in paths for gap in path_coverage_gaps.get(path, ())
        ]
        omitted_context = 0

        def within(kind: str, rows: list[Any], limit: int) -> list[Any]:
            """Keep the first rows; a package over its bound is reported, it never ends the review."""
            nonlocal omitted_context
            if len(rows) <= limit:
                return rows
            omitted_context += len(rows) - limit
            local_gaps.append(_gap(kind, ",".join(paths) or "unresolved-source", "truncated",
                                   f"{len(rows) - limit} of {len(rows)} context records exceeded the package bound"))
            return rows[:limit]

        scopes: dict[str, Any] = {}
        scope_spans: dict[str, tuple[int, int]] = {}
        has_function_scope_gap = False
        bindings = []
        for lead in selected:
            chosen_scope, scope_gap = _resolve_lead_scope(
                lead,
                priority_spans_by_path=priority_spans_by_path,
                ts_functions_by_path=ts_functions_by_path,
                symbol_functions_by_path=symbol_functions_by_path,
                compiled_by_path=compiled_by_path,
                ast_complete_files=ast_complete_files,
            )
            if chosen_scope is not None:
                s_start, s_end, scope_row = chosen_scope
                scopes[lead["observation_id"]] = scope_row
                scope_spans[lead["observation_id"]] = (s_start, s_end)
            elif scope_gap is not None:
                has_function_scope_gap = True
                local_gaps.append(scope_gap)
        scope_ids = {scope.identity for scope in scopes.values()}
        scope_span_keys = {
            (
                str(scopes[obs_id].location["path"]),
                str(scopes[obs_id].location["file_sha256"]),
                span[0],
                span[1],
            )
            for obs_id, span in scope_spans.items()
        }
        metric_rows = {
            row.identity: (payload, row)
            for path in paths
            for payload, row in metric_by_path.get(path, ())
            if payload.get("subject_identity") in scope_ids
            or payload.get("result", {}).get("scope") == "file"
            or (
                payload.get("result", {}).get("scope") == "function"
                and row.location is not None
                and (
                    str(row.location["path"]),
                    str(row.location["file_sha256"]),
                    int(row.location["start_line"]),
                    int(row.location["end_line"]),
                )
                in scope_span_keys
            )
        }
        build_rows = {row.identity: (payload, row) for path in paths for payload, row in build_by_path.get(path, ())}
        local_gaps.extend(gap for payload, row in build_rows.values()
                          for gap in _build_fact_gaps(payload, row.identity))
        metrics = [metric for payload, _ in sorted(metric_rows.values(), key=lambda pair: pair[1].identity)
                   for metric in payload["result"].get("metrics", ())]
        flag_rows = {row.identity: (payload, row) for path in paths for payload, row in compiled_by(path)}
        commands = [package_command(command, row.identity) if payload["fact_type"] == FLAG_FACT_TYPE else command
                    for payload, row in sorted(flag_rows.values(), key=lambda pair: pair[1].identity)
                    for command in commands_for(payload["fact_type"], payload["result"], paths)]
        environments = {item["name"]: item for payload, _ in sorted(build_rows.values(), key=lambda pair: pair[1].identity)
                        for item in payload["result"].get("environment_facts", ())}
        dep_limit = resolved_bounds.max_dependencies_per_package
        metrics = within("history_context", metrics, _MAX_METRICS_PER_PACKAGE)
        commands = within("build_provenance", commands, dep_limit)
        environment_facts = within("build_provenance", [environments[key] for key in sorted(environments)], dep_limit)
        actions = sorted({build_action_id(payload, row) for payload, row in build_rows.values()})
        artifacts = sorted({item for payload, _ in build_rows.values()
                            for item in payload["result"].get("produced_artifact_ids", ())})
        artifacts = within("build_provenance", artifacts, dep_limit)
        context = {"action_ids": actions, "artifact_ids": artifacts,
                   "command_facts": commands, "environment_facts": environment_facts,
                   "bindings": []}
        for lead in selected:
            path = lead["location"].get("source_path")
            matching_actions = sorted({build_action_id(payload, row) for payload, row in build_by_path.get(path, ())})
            bindings.append({"observation_id": lead["observation_id"],
                             "function_scope_id": scopes[lead["observation_id"]].identity if lead["observation_id"] in scopes else None,
                             "source_path": path, "action_ids": matching_actions,
                             "match": "source_file" if matching_actions else "unresolved"})
            if len(compiled_by(path)) > 1:
                local_gaps.append(_gap("build_provenance", lead["observation_id"], "ambiguous",
                                       "multiple accepted build facts compile the lead's source file"))
        context["bindings"] = sorted(bindings, key=lambda item: item["observation_id"])
        # A lead's own tags come before the tags of its file, so a cut takes the file's tags first.
        tag_rows = {row.identity: row for lead in selected
                    for row in tag_by_subject.get(lead["observation_id"], ())}
        tag_rows.update((item.identity, item) for lead in selected
                        for item in tag_by_path.get(lead["location"].get("source_path"), ())
                        if item.location is None or
                        item.location["file_sha256"] == lead["location"].get("file_sha256"))
        tag_rows = dict(within("security_tagging", list(tag_rows.items()), resolved_bounds.max_guards_per_package))
        assignments = [{"entity_id": row.identity, "tag": row.payload["tag"],
                        "basis": row.payload["basis"], "family": row.payload["family"],
                        "subject_id": row.payload["subject"]["logical_id"]}
                       for row in sorted(tag_rows.values(), key=lambda row: row.identity)]
        cloud = [{"tag": tag, "assignment_count": count} for tag, count in
                 sorted(Counter(item["tag"] for item in assignments).items())]
        tag_context = {"assignments": assignments, "cloud": cloud}
        compiled_rows = _match_compiled_rows(selected, scopes, scope_spans, compiled_by_path)
        # A build that Clang cannot replay still has the functions that CodeQL recorded while it ran.
        from_codeql = not compiled_rows
        if from_codeql:
            lead_lines: dict[str, list[int]] = defaultdict(list)
            for lead in selected:
                if type(lead["location"].get("start_line")) is int and lead["location"].get("source_path"):
                    lead_lines[lead["location"]["source_path"]].append(lead["location"]["start_line"])
            nearest = sorted(
                _written_functions(_match_compiled_rows(selected, scopes, scope_spans, codeql_by_path).values()),
                key=lambda row: (min((abs(line - row.location["start_line"])
                                      for line in lead_lines[str(row.location["path"])]), default=0), row.identity))
            compiled_rows = {row.identity: row for row in within("codeql_functions", nearest, min(
                _MAX_CODEQL_FUNCTIONS_PER_PACKAGE, _MAX_CODEQL_FUNCTIONS_PER_LEAD * len(selected),
                resolved_bounds.max_sinks_per_package))}
            from_codeql = bool(compiled_rows)
        compiled_rows = dict(within("compiled_analysis", list(compiled_rows.items()),
                                    resolved_bounds.max_sinks_per_package))
        compiled_context = [{"entity_id": row.identity, "kind": row.payload["kind"],
                             "name": row.name, "compile_unit_id": row.payload.get("compile_unit_id"),
                             "source_path": row.location["path"], "line": row.location["start_line"],
                             **({"source": "codeql_database", "unit_ids": row.payload["unit_ids"],
                                 "records": row.payload["records"]}
                                if from_codeql else {})}
                            for row in sorted(compiled_rows.values(), key=lambda row: row.identity)]
        references = sorted({*metric_rows, *build_rows, *tag_rows, *compiled_rows,
                             *(scope.identity for scope in scopes.values())})
        context_evidence = {row.identity: row for row in [*(row for _payload, row in metric_rows.values()),
                                *(row for _payload, row in build_rows.values()),
                                *tag_rows.values(), *compiled_rows.values(), *scopes.values()]}
        evidence = [{"entity_id": row.identity, "relation": "qualifies", "shard_id": row.shard_id,
                     "shard_sha256": row.shard_sha256,
                     "resolution": "source_line" if row.location else "run_artifact"}
                    for row in sorted(context_evidence.values(), key=lambda row: row.identity)]
        if not metric_rows:
            local_gaps.append(_gap("history_context", ",".join(paths) or "unresolved-source", "unavailable",
                                   "no source-matched accepted metric vector"))
        # The same gap for every package of one kind of file, so the run reports it once and not per package.
        if not commands:
            local_gaps.append(_gap("build_provenance", _build_file_kind(paths), "unavailable",
                                   "no safe compile command explicitly names the source file" if build_rows else
                                   "no accepted build fact names the source file"))
        if not tag_rows:
            local_gaps.append(_gap("security_tagging", ",".join(paths) or "unresolved-source", "unavailable",
                                   "no accepted tag assignment matches the lead or source file"))
        c_cpp_paths = [
            path for path in paths
            if Path(path).suffix.lower() in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hh"}
        ]
        compiled_unavailable = (
            compiled_failures.reason(c_cpp_paths)
            if c_cpp_paths and (from_codeql or not compiled_rows)
            and not any(compiled_by_path.get(path) for path in c_cpp_paths) else None)
        if compiled_unavailable is not None:
            # One gap for each kind of file: the cause is the build and not the file.
            local_gaps.append(_gap(
                "compiled_analysis", _build_file_kind(c_cpp_paths), "partial" if from_codeql else "unavailable",
                _bound_reason(f"no Clang facts for these files: {compiled_unavailable}"
                              + (_CODEQL_FUNCTIONS_NOTE if from_codeql else ""))))
        elif from_codeql:
            local_gaps.append(_gap("compiled_analysis", _build_file_kind(c_cpp_paths), "partial", _bound_reason(
                "no accepted Clang function declaration matches a resolved function span" + _CODEQL_FUNCTIONS_NOTE)))
        elif not compiled_rows and c_cpp_paths:
            module_only_compiled = (
                not scopes
                and not has_function_scope_gap
                and all(
                    isinstance(lead["location"].get("source_path"), str)
                    and isinstance(lead["location"].get("file_sha256"), str)
                    and any(
                        r.location["file_sha256"] == lead["location"]["file_sha256"]
                        for _s, _e, r in compiled_by_path.get(lead["location"]["source_path"], ())
                    )
                    for lead in selected
                    if isinstance(lead["location"].get("source_path"), str)
                    and Path(lead["location"]["source_path"]).suffix.lower()
                    in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hh"}
                )
            )
            if not module_only_compiled:
                local_gaps.append(_gap("compiled_analysis", ",".join(paths) or "unresolved-source", "unavailable",
                                       "no accepted Clang function declaration matches a resolved function span"))
        return metrics, context, sources, references, evidence, local_gaps, tag_context, compiled_context, omitted_context

    packages: list[dict[str, Any]] = []
    for identity, (lead, row) in sorted(leads.items()):
        evidence = [{"entity_id": row.identity, "relation": "nominates", "shard_id": row.shard_id,
                     "shard_sha256": row.shard_sha256,
                     "resolution": "source_line" if lead["location_exact"] else "unresolved"}]
        metrics, build, sources, refs, additional_evidence, local_gaps, tags, compiled, omitted = context_for([lead])
        boundaries = boundaries_for([lead], local_gaps)
        packages.append(_package(core, kind="finding_lead", partition=identity, leads=[lead],
                                 evidence=sorted([*evidence, *additional_evidence], key=lambda item: item["entity_id"]),
                                 gaps=local_gaps,
                                 next_partition=None, max_page_size=max_page_size,
                                 metrics=metrics, build_context=build, source_ids=sources,
                                 context_ids=sorted({row.identity, *refs}), tag_context=tags,
                                 compiled_context=compiled, inputs=inputs, omitted_context=omitted,
                                 trust_boundaries=boundaries))
    for menu in sorted(menus, key=lambda item: (item["menu"], item["component_id"], item["partition"])):
        chunk = sorted((leads[item["observation_id"]] for item in menu["members"]),
                       key=lambda pair: pair[0]["observation_id"])
        evidence = sorted(({"entity_id": row.identity, "relation": "nominates",
                            "shard_id": row.shard_id, "shard_sha256": row.shard_sha256,
                            "resolution": "source_line" if lead["location_exact"] else "unresolved"}
                           for lead, row in chunk), key=lambda item: item["entity_id"])
        metrics, build, sources, refs, additional_evidence, local_gaps, tags, compiled, omitted = context_for([lead for lead, _ in chunk])
        boundaries = boundaries_for([lead for lead, _ in chunk], local_gaps)
        packages.append(_package(core, kind="hunt", partition=f"{menu['menu']}:{menu['component_id']}:{menu['partition']:05d}",
                                 leads=[lead for lead, _ in chunk], evidence=sorted([*evidence, *additional_evidence],
                                 key=lambda item: item["entity_id"]),
                                 gaps=local_gaps,
                                 next_partition=menu["next_partition"], max_page_size=max_page_size,
                                 metrics=metrics, build_context=build, source_ids=sources,
                                 context_ids=sorted({*(row.identity for _, row in chunk), *refs}),
                                 tag_context=tags, compiled_context=compiled, inputs=inputs, omitted_context=omitted,
                                 trust_boundaries=boundaries))
    for component, number, checks, more in check_groups:
        sites = [{"observation_id": row.identity, "component_ids": payload["result"].get("component_ids"), "location": {
            "source_path": payload["result"]["path"], **{key: payload["result"][key] for key in (
                "file_sha256", "start_line", "end_line")}}} for payload, row in checks]
        metrics, build, sources, refs, evidence, local_gaps, tags, compiled, omitted = context_for(sites)
        boundaries = boundaries_for(sites, local_gaps)
        local_gaps.extend(_gap("threat_boundaries", row.identity, "partial", _bound_reason(reason))
                          for payload, row in checks for reason in payload.get("gaps", ()))
        evidence.extend({"entity_id": row.identity, "relation": "nominates", "shard_id": row.shard_id,
                         "shard_sha256": row.shard_sha256, "resolution": "source_line"} for _payload, row in checks)
        prefix = f"threat_model:{component}"
        packages.append(_package(
            core, kind="threat_model_hunt", partition=f"{prefix}:{number:05d}", leads=[],
            evidence=sorted(evidence, key=lambda item: item["entity_id"]), gaps=local_gaps,
            next_partition=f"{prefix}:{number + 1:05d}" if more else None, max_page_size=max_page_size,
            metrics=metrics, build_context=build, source_ids=sources,
            context_ids=sorted({*(row.identity for _payload, row in checks), *refs}), tag_context=tags,
            compiled_context=compiled, inputs=inputs, omitted_context=omitted,
            trust_boundaries=boundaries, component_id=component,
            model_checks=[{"entity_id": row.identity, "source_path": payload["result"]["path"], **(
                {"component_ids": list(payload["result"]["component_ids"])}
                if len(payload["result"].get("component_ids") or ()) > 1 else {}), **{
                key: payload["result"][key] for key in (
                    "file_sha256", "start_line", "end_line", "interactions", "proves", "flow_ids", "entry_point_ids",
                    "boundary_ids", "enclosing_symbols")}} for payload, row in checks]))
    resolve_doc_subject = (
        _build_document_subject_resolver(core, view, priority_by_path, accepted_component_owners(view).lookup)
        if document_facts
        else None
    )
    for payload, row in sorted(document_facts, key=lambda pair: pair[1].identity):
        result = payload["result"]
        named = result.get("members") or {}
        if not isinstance(named, Mapping):
            raise ValueError("document context member map is invalid")
        member_ids = sorted({identity for values in named.values() for identity in values})
        if any(identity not in document_rows for identity in member_ids):
            raise ValueError("document context references an unaccepted source record")
        anchor = payload.get("subject_identity")
        if anchor not in document_rows or anchor not in member_ids:
            raise ValueError("document context source anchor is unresolved")
        extra_entry_limit = max(0, resolved_bounds.max_entry_points_per_package - 1)
        selected_ids = sorted({anchor, *[identity for identity in member_ids if identity != anchor][:extra_entry_limit]})
        selected = [document_rows[identity] for identity in selected_ids]
        omitted = len(member_ids) - len(selected)
        local_gaps = [_gap("document_context", row.identity, "partial", _bound_reason(reason))
                      for reason in payload.get("gaps", ())]
        local_gaps.extend(scanner_unavailable_gap)
        if omitted:
            local_gaps.append(_gap("document_context", row.identity, "truncated",
                                   f"{omitted} document source record(s) exceeded the package grant bound"))
        assert resolve_doc_subject is not None
        component_id, mapped_sources, mapping_gap = resolve_doc_subject(row, result)
        if mapping_gap is not None:
            local_gaps.append(mapping_gap)
        subject_paths = sorted({
            *(str(item.location["path"]) for item in selected if item.location),
            *(str(item.location["path"]) for item in mapped_sources if item.location),
        })
        for path in subject_paths:
            local_gaps.extend(path_coverage_gaps.get(path, ()))
        packages.append(_document_hunt(
            core, row, selected, local_gaps, omitted, max_page_size, inputs,
            component_id=component_id, source_rows=mapped_sources,
        ))
    validate_packages(core, packages, expected, audits[0] if audits else None)
    manifest = {"schema": MANIFEST_SCHEMA, "run_id": core.run_id, "accepted_manifest_sha256": core.manifest_sha256,
                "assembly_rule": ASSEMBLY_RULE, "max_page_size": max_page_size,
                "packages": [{"package_id": item["package_id"],
                    "sha256": _digest(item), "kind": item["kind"]} for item in packages],
                "counts": _package_counts(leads, menus, document_facts, check_groups, expected),
                "coverage_gaps": sorted({gap["gap_id"]: gap for gap in
                                         [*run_gaps, *(gap for item in packages for gap in item["coverage_gaps"])]}.values(),
                                        key=lambda item: item["gap_id"])}
    if resolved_bounds != ReviewPackageBounds():
        manifest["bounds"] = asdict(resolved_bounds)
    manifest["content_sha256"] = _digest(manifest)
    return packages, manifest


def _projection_digest(
    core: RetrievalCore,
    max_page_size: int,
    bounds: ReviewPackageBounds | None = None,
) -> str:
    resolved_bounds = bounds if bounds is not None else ReviewPackageBounds()
    payload: list[Any] = [core.run_id, core.manifest_sha256, ASSEMBLY_RULE, max_page_size]
    if resolved_bounds != ReviewPackageBounds():
        payload.append(asdict(resolved_bounds))
    return _digest(payload)


def _projection_relative_path(
    core: RetrievalCore,
    base_dir: Path,
    max_page_size: int,
    bounds: ReviewPackageBounds | None = None,
) -> str:
    identity = _projection_digest(core, max_page_size, bounds)
    rel_base = Path(base_dir).resolve().relative_to(core.run_root.resolve()).as_posix()
    if rel_base == "data/review-packages":
        return f"data/shared/projections/review-package-admission/{core.run_id}/{identity}.json"
    return f"{rel_base}/projections/{identity}.json"


def publish_review_packages_with_manifest(
    core: RetrievalCore,
    *,
    max_page_size: int = 20,
    bounds: ReviewPackageBounds | None = None,
    output_dir: Path | None = None,
) -> tuple[Path, dict[str, Any]]:
    resolved_bounds = bounds if bounds is not None else ReviewPackageBounds()
    packages, manifest = assemble_review_packages(
        core, max_page_size=max_page_size, bounds=resolved_bounds
    )
    base_dir = (
        safe_path(core.run_root, Path(output_dir).relative_to(core.run_root).as_posix())
        if output_dir is not None
        else core.run_root / "data" / "review-packages"
    )
    projection_doc = {
        "schema": "appsec-review/package-projection/1",
        "run_id": core.run_id,
        "target_snapshot": core.manifest["target_snapshot"],
        "manifest": manifest,
    }
    immutable_bytes(
        core.run_root,
        _projection_relative_path(core, base_dir, max_page_size, resolved_bounds),
        canonical_json(projection_doc) + b"\n",
    )
    destination = base_dir / manifest["content_sha256"]
    safe_path(core.run_root, destination.relative_to(core.run_root).as_posix())
    destination.mkdir(parents=True, exist_ok=True)
    computation = {"assembly_rule": ASSEMBLY_RULE, "manifest_sha256": core.manifest_sha256}
    for item in packages:
        path = destination / f"{item['package_id']}.json"
        publish_named(core.run_root, path, canonical_json(item) + b"\n",
                      namespace="review-package", computation=computation)
    publish_named(core.run_root, destination / "manifest.json", canonical_json(manifest) + b"\n",
                  namespace="review-package", computation=computation)
    return destination, manifest


def publish_review_packages(
    core: RetrievalCore,
    *,
    max_page_size: int = 20,
    bounds: ReviewPackageBounds | None = None,
    output_dir: Path | None = None,
) -> Path:
    destination, _manifest = publish_review_packages_with_manifest(
        core, max_page_size=max_page_size, bounds=bounds, output_dir=output_dir
    )
    return destination


def verify_review_packages(
    core: RetrievalCore,
    directory: Path,
    *,
    bounds: ReviewPackageBounds | None = None,
) -> dict[str, Any]:
    run_root_abs = core.run_root.resolve()
    try:
        rel_dir = Path(directory).relative_to(core.run_root).as_posix()
    except ValueError:
        rel_dir = Path(directory).resolve().relative_to(run_root_abs).as_posix()
    directory = safe_path(core.run_root, rel_dir)
    resolved_parent = directory.resolve().parent
    legacy_parent = (core.run_root / "data" / "review-packages").resolve()
    parent_rel = resolved_parent.relative_to(run_root_abs).as_posix() if run_root_abs in (resolved_parent, *resolved_parent.parents) else ""
    valid_immutable_parent = (
        parent_rel.startswith("jobs/job_review_package_assembly/")
        and parent_rel.endswith("/out/review_packages")
    )
    if resolved_parent != legacy_parent and not valid_immutable_parent:
        raise ValueError("review package directory escapes its run")
    manifest_path = directory / "manifest.json"
    manifest_raw = manifest_path.read_bytes()
    manifest = json.loads(manifest_raw.decode("utf-8"))
    if manifest.get("schema") != MANIFEST_SCHEMA:
        raise ValueError("review package manifest schema mismatch")
    if manifest_raw != canonical_json(manifest) + b"\n":
        raise ValueError("review package manifest byte integrity mismatch")
    digest = manifest.pop("content_sha256", None)
    if (digest != _digest(manifest)
            or manifest.get("run_id") != core.run_id
            or manifest.get("accepted_manifest_sha256") != core.manifest_sha256):
        raise ValueError("review package manifest integrity mismatch")
    manifest["content_sha256"] = digest
    if directory.name != digest or manifest.get("assembly_rule") != ASSEMBLY_RULE:
        raise ValueError("review package directory or assembly rule mismatch")
    manifest_bounds = (
        parse_review_package_bounds(manifest["bounds"])
        if "bounds" in manifest
        else ReviewPackageBounds()
    )
    if bounds is not None and bounds != manifest_bounds:
        raise ValueError("review package bounds mismatch")
    resolved_bounds = bounds if bounds is not None else manifest_bounds
    projection_rel = _projection_relative_path(
        core, resolved_parent, manifest["max_page_size"], resolved_bounds
    )
    projection_file = safe_path(core.run_root, projection_rel)
    if not projection_file.is_file():
        raise ValueError("review packages lack their validated assembly projection")
    projection = json.loads(projection_file.read_text(encoding="utf-8"))
    if projection != {"schema": "appsec-review/package-projection/1", "run_id": core.run_id,
                       "target_snapshot": core.manifest["target_snapshot"], "manifest": manifest}:
        raise ValueError("review packages differ from their validated assembly projection")
    expected_files = {"manifest.json", *(f"{entry['package_id']}.json" for entry in manifest["packages"])}
    if {path.name for path in directory.iterdir()} != expected_files:
        raise ValueError("review package directory membership mismatch")
    view, facts, documents, leads, menus, audits, expected = _membership(
        core, manifest["max_page_size"], bounds=resolved_bounds
    )
    stream = _PackageStreamValidator(core, expected, audits[0] if audits else None, leads=leads)
    file_digests: dict[str, str] = {}
    for entry in manifest["packages"]:
        name = entry["package_id"]
        if Path(name).name != name:
            raise ValueError("review package path is invalid")
        path = directory / f"{name}.json"
        safe_path(core.run_root, path.relative_to(core.run_root).as_posix())
        raw = path.read_bytes()
        package = json.loads(raw.decode("utf-8"))
        if (raw != canonical_json(package) + b"\n"
                or hashlib.sha256(raw[:-1]).hexdigest() != entry["sha256"]
                or package.get("package_id") != name
                or package.get("manifest_sha256") != core.manifest_sha256):
            raise ValueError("review package byte or manifest integrity mismatch")
        if package.get("kind") != entry.get("kind"):
            raise ValueError("review package kind mismatch")
        file_digests[name] = hashlib.sha256(raw).hexdigest()
        stream.add(package)
    stream.finish()
    check_groups, check_gaps = _model_check_groups(view, manifest["max_page_size"], resolved_bounds)
    counts = _package_counts(leads, menus, documents, check_groups, expected)
    gaps = sorted({
        **{gap["gap_id"]: gap for gap in [*_input_gaps(view, scanner_available=bool(facts)), *check_gaps]},
        **stream.package_gaps,
    }.values(), key=lambda item: item["gap_id"])
    expected_menus = {
        f"{menu['menu']}:{menu['component_id']}:{menu['partition']:05d}":
            ([item["observation_id"] for item in sorted(menu["members"], key=lambda item: item["observation_id"])],
             menu["next_partition"]) for menu in menus}
    if (manifest["counts"] != counts
            or manifest["coverage_gaps"] != gaps
            or stream.kind_counts != Counter(
                {key: counts[key] for key in ("finding_lead", "hunt", "document_hunt", "threat_model_hunt")
                 if counts.get(key)})
            or stream.actual_menus != expected_menus):
        raise ValueError("review package membership or accepted input integrity mismatch")
    if stream.lead_mismatch:
        raise ValueError("review package lead differs from accepted input")
    manifest_file_digest = hashlib.sha256(manifest_raw).hexdigest()
    for entry in manifest["packages"]:
        name = entry["package_id"]
        consume_named(core.run_root, directory / f"{name}.json",
                      namespace="review-package", expected_sha256=file_digests[name])
    consume_named(core.run_root, manifest_path,
                  namespace="review-package", expected_sha256=manifest_file_digest)
    return manifest
