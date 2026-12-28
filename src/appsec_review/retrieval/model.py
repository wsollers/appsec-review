"""Versioned identities and records shared by all retrieval producers.

The values in this module are data contracts.  They deliberately do not trust a
producer's filesystem path, display name, or native identifier as an identity.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import StrEnum
from functools import lru_cache
import hashlib
import json
from pathlib import PurePosixPath
import re
from typing import Any, Mapping


IDENTITY_SCHEMA = "appsec-review/logical-identity/1"
LOCATION_SCHEMA = "appsec-review/source-location/1"
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_LOGICAL_ID = re.compile(r"^asr:([a-z][a-z0-9_]*):([0-9a-f]{64})$")


class EntityKind(StrEnum):
    SOURCE_FILE = "source_file"
    SOURCE_SPAN = "source_span"
    SYMBOL = "symbol"
    COMPONENT = "component"
    PROJECT = "project"
    BUILD_ACTION = "build_action"
    COMPILE_UNIT = "compile_unit"
    OBJECT_FILE = "object_file"
    LIBRARY = "library"
    EXECUTABLE = "executable"
    BUILD_ARTIFACT = "build_artifact"
    PACKAGE = "package"
    ARCHIVE_MEMBER = "archive_member"
    BYTECODE_MODULE = "bytecode_module"
    MANAGED_ASSEMBLY = "managed_assembly"
    WASM_MODULE = "wasm_module"
    AST_NODE = "ast_node"
    IR_ENTITY = "ir_entity"
    TOOL_OBSERVATION = "tool_observation"
    EVIDENCE_ARTIFACT = "evidence_artifact"
    FINDING_PACKAGE = "finding_package"
    CHANGE = "change"
    HISTORY_SIGNAL = "history_signal"
    HOTSPOT = "hotspot"
    CHANGE_CONTEXT_SIGNAL = "change_context_signal"
    REVIEW_UNIT = "review_unit"
    DEPLOYMENT_EVENT = "deployment_event"
    TAG_ASSIGNMENT = "tag_assignment"
    PRIORITY_ITEM = "priority_item"
    REVIEW_SIGNAL = "review_signal"
    REVIEW_FLOW_STEP = "review_flow_step"
    REVIEW_CONTEXT_FILE = "review_context_file"
    DOCUMENT_RECORD = "document_record"
    PRECOMPUTED_FACT = "precomputed_fact"
    DATASET = "dataset"
    DATASET_AUDIT = "dataset_audit"
    COVERAGE_CELL = "coverage_cell"
    DEPENDENCY_PACKAGE = "dependency_package"
    ADVISORY = "advisory"
    # Code-graph facts (docs/architecture/code-graph-precomputation.md, section 3.1).
    CALL_SITE = "call_site"
    SINK_SITE = "sink_site"
    ENTRY_POINT = "entry_point"
    FLOW_SUMMARY = "flow_summary"
    DATAFLOW_PATH = "dataflow_path"
    GUARD_FACT = "guard_fact"
    RANGE_FACT = "range_fact"
    # Seeded-CodeQL database card (docs/architecture/seeded-codeql-neighborhoods.md, section 7).
    CODEQL_DATABASE = "codeql_database"
    # SVF points-to cross-check inputs (docs/architecture/svf-alias-producer.md, section 6.2).
    POINTS_TO_SET = "points_to_set"
    INDIRECT_CALL_TARGETS = "indirect_call_targets"
    MEMORY_OBJECT = "memory_object"
    # Binary-derived facts from a verified Ghidra publication (docs/architecture/binary-decompilation.md).
    BINARY_FUNCTION = "binary_function"
    BINARY_CALL_SITE = "binary_call_site"
    BINARY_IMPORT = "binary_import"
    BINARY_STRING = "binary_string"


class RelationKind(StrEnum):
    DECLARES = "DECLARES"
    DEFINES = "DEFINES"
    REFERENCES = "REFERENCES"
    CALLS = "CALLS"
    CONTAINS = "CONTAINS"
    GENERATED_FROM = "GENERATED_FROM"
    COMPILES_TO = "COMPILES_TO"
    LINKS_INTO = "LINKS_INTO"
    DEPENDS_ON = "DEPENDS_ON"
    OBSERVED_AT = "OBSERVED_AT"
    DERIVED_FROM = "DERIVED_FROM"
    SUPPORTS = "SUPPORTS"
    CONTRADICTS = "CONTRADICTS"
    FLOWS_TO = "FLOWS_TO"
    SAME_AS = "SAME_AS"
    AFFECTED_BY = "AFFECTED_BY"
    GUARDS = "GUARDS"


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def normalize_relative_path(value: str) -> str:
    """Return a canonical target-relative POSIX path, rejecting traversal and absolutes."""
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError("relative path is required")
    return _normalized_path(value)


@lru_cache(maxsize=32768)
def _normalized_path(value: str) -> str:
    raw = value.replace("\\", "/")
    if raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
        raise ValueError("absolute paths are not allowed")
    path = PurePosixPath(raw)
    if any(part in {"", ".", ".."} for part in path.parts):
        raise ValueError("path traversal or non-canonical path is not allowed")
    return path.as_posix()


@dataclass(frozen=True, slots=True)
class LogicalIdentity:
    kind: EntityKind
    value: str
    schema: str = IDENTITY_SCHEMA

    def __post_init__(self) -> None:
        match = _LOGICAL_ID.fullmatch(self.value)
        if self.schema != IDENTITY_SCHEMA or match is None or match.group(1) != self.kind.value:
            raise ValueError("invalid canonical logical identity")

    @classmethod
    def derive(cls, kind: EntityKind, target_snapshot: str, native_identity: Mapping[str, Any]) -> "LogicalIdentity":
        if not target_snapshot.strip():
            raise ValueError("target snapshot is required")
        digest = hashlib.sha256(canonical_json({
            "schema": IDENTITY_SCHEMA,
            "kind": kind.value,
            "target_snapshot": target_snapshot,
            "native_identity": native_identity,
        })).hexdigest()
        return cls(kind, f"asr:{kind.value}:{digest}")

    @classmethod
    def parse(cls, value: str) -> "LogicalIdentity":
        match = _LOGICAL_ID.fullmatch(value or "")
        if match is None:
            raise ValueError("invalid logical identifier")
        try:
            kind = EntityKind(match.group(1))
        except ValueError as exc:
            raise ValueError("unknown logical identifier kind") from exc
        return cls(kind, value)


@dataclass(frozen=True, slots=True)
class SourceLocation:
    target_snapshot: str
    path: str
    file_sha256: str
    start_byte: int
    end_byte: int
    start_line: int
    end_line: int
    start_column: int
    end_column: int
    producer_location: Mapping[str, Any]
    mapping_method: str
    confidence: float
    ambiguous: bool = False
    schema: str = LOCATION_SCHEMA

    def __post_init__(self) -> None:
        object.__setattr__(self, "path", normalize_relative_path(self.path))
        if not self.target_snapshot.strip() or not _SHA256.fullmatch(self.file_sha256):
            raise ValueError("location requires target snapshot and file sha256")
        if self.start_byte < 0 or self.end_byte < self.start_byte:
            raise ValueError("invalid byte span")
        if self.start_line < 1 or self.end_line < self.start_line:
            raise ValueError("invalid line span")
        if self.start_column < 1 or self.end_column < 1:
            raise ValueError("invalid column span")
        if not self.mapping_method.strip() or not 0.0 <= self.confidence <= 1.0:
            raise ValueError("invalid location mapping metadata")

    @property
    def location_id(self) -> str:
        value = asdict(self)
        value.pop("producer_location")
        return "loc:" + hashlib.sha256(canonical_json(value)).hexdigest()


@dataclass(frozen=True, slots=True)
class EntityRecord:
    identity: LogicalIdentity
    native_id: str
    name: str
    text: str
    payload: Mapping[str, Any]
    location: SourceLocation | None = None


@dataclass(frozen=True, slots=True)
class RelationRecord:
    kind: RelationKind
    source_id: str
    target_id: str
    exact: bool
    confidence: float
    ambiguity: str | None = None
    payload: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        LogicalIdentity.parse(self.source_id)
        LogicalIdentity.parse(self.target_id)
        if not 0 <= self.confidence <= 1:
            raise ValueError("relation confidence must be between zero and one")
        if not self.exact and not self.ambiguity:
            raise ValueError("non-exact relationships require an ambiguity explanation")

    @property
    def relation_id(self) -> str:
        return "rel:" + hashlib.sha256(canonical_json({
            "kind": self.kind.value, "source": self.source_id, "target": self.target_id,
            "exact": self.exact, "ambiguity": self.ambiguity,
        })).hexdigest()


_SECRET_SEGMENTS = frozenset({"authorization", "password", "passwd", "secret", "secrets", "token", "credential",
                              "credentials"})
_EXACT_SECRET_KEYS = frozenset({
    "password", "passwd", "pwd", "secret", "secrets", "token",
    "api_key", "apikey", "api_token", "auth_token", "access_token",
    "refresh_token", "id_token", "session_token", "bearer_token",
    "client_secret", "signing_secret", "shared_secret", "webhook_secret",
    "private_key", "secret_key", "access_key", "access_key_id", "secret_access_key",
    "credential", "credentials", "authorization", "auth_header", "connection_string",
})
_BENIGN_SECRET_KEYS = frozenset({
    "ordered_tokens", "page_token", "next_page_token", "continuation_token", "sync_token",
    "cursor_token", "cancel_token", "cancellation_token", "token_count", "token_type", "secret_count",
})
_SECRET_KEY_SUFFIXES = (
    "_password", "_passwd", "_pwd", "_secret", "_secrets", "_token",
    "_api_key", "_apikey", "_private_key", "_secret_key", "_access_key",
    "_credential", "_credentials", "_authorization", "_auth_header", "_connection_string",
)
_CLI_SECRET_FLAG = re.compile(
    r"(?i)^--?(?:[a-z0-9]+[-_])*(?:password|passwd|pwd|secret|token|api[-_]?key|apikey|"
    r"auth[-_]?token|access[-_]?token|refresh[-_]?token|client[-_]?secret|private[-_]?key|"
    r"secret[-_]?key|access[-_]?key|credential|credentials|authorization|auth[-_]?header)$"
)
_CLI_SECRET_ASSIGN = re.compile(
    r"(?i)^(--?(?:[a-z0-9]+[-_])*(?:password|passwd|pwd|secret|token|api[-_]?key|apikey|"
    r"auth[-_]?token|access[-_]?token|refresh[-_]?token|client[-_]?secret|private[-_]?key|"
    r"secret[-_]?key|access[-_]?key|credential|credentials|authorization|auth[-_]?header)|"
    r"[A-Za-z_][A-Za-z0-9_]*?(?:PASSWORD|PASSWD|PWD|SECRET|TOKEN|API[_-]?KEY|APIKEY|"
    r"PRIVATE[_-]?KEY|ACCESS[_-]?KEY|CREDENTIAL|CREDENTIALS|AUTHORIZATION))=(.+)$",
    re.DOTALL,
)
_SECRET_VALUE_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
    r"|(?i:\bAuthorization\s*:\s*(?:Bearer|Basic|Token|Digest|AWS4-HMAC-SHA256|Negotiate)\s+\S+)"
    r"|(?i:\b(?:x-api-key|api-key)\s*:\s*\S{8,})"
    r"|(?i:\bBearer\s+[A-Za-z0-9._~+/=-]{16,})"
    r"|[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:[^/\s@]+@"
    r"|\b(?:sk_live_[0-9a-zA-Z]{12,}|sk_test_[0-9a-zA-Z]{12,}|rk_live_[0-9a-zA-Z]{12,}"
    r"|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|glpat-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{16,}"
    r"|AIza[0-9A-Za-z_-]{35}|npm_[A-Za-z0-9]{30,}|pypi-[A-Za-z0-9_-]{32,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"
    r"|(?i:(?:^|[\s,;({\[])(?:--?)?(?:[a-z0-9_.-]*?(?:password|passwd|pwd|api[_-]?key|apikey|"
    r"client[_-]?secret|signing[_-]?secret|webhook[_-]?secret|access[_-]?token|refresh[_-]?token|"
    r"auth[_-]?token|bearer[_-]?token|private[_-]?key|secret[_-]?key|access[_-]?key|connection[_-]?string)"
    r"|secret|token)\s*(?:=\s*(?:['\"][^'\"\r\n]{4,}['\"]|(?!<redacted>)[^\s,;)'\"}\]]{6,})"
    r"|:\s*['\"][^'\"\r\n]{4,}['\"]))"
)

# Every match of ``_SECRET_VALUE_RE`` in ASCII text contains one of these, or "://" with "@".
_SECRET_VALUE_MARKS = (
    "sk_live_", "sk_test_", "rk_live_", "sk-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-",
    "AKIA", "ASIA", "xox", "AIza", "npm_", "pypi-", "eyJ",
)
_SECRET_VALUE_WORDS = (
    "private key", "authorization", "bearer", "api-key", "api_key", "apikey", "password", "passwd", "pwd",
    "secret", "token", "private-key", "private_key", "privatekey", "access-key", "access_key", "accesskey",
    "connection-string", "connection_string", "connectionstring",
)


def has_secret_value(value: str) -> bool:
    """Whether ``_SECRET_VALUE_RE`` matches; text without any mark of a secret skips the slow pattern."""
    if value.isascii() and not (
        any(mark in value for mark in _SECRET_VALUE_MARKS) or ("://" in value and "@" in value)
    ):
        lowered = value.lower()
        if not any(word in lowered for word in _SECRET_VALUE_WORDS):
            return False
    return _SECRET_VALUE_RE.search(value) is not None


def _is_secret_key(name: str) -> bool:
    norm = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
    if not norm or norm in _BENIGN_SECRET_KEYS:
        return False
    return norm in _EXACT_SECRET_KEYS or norm.endswith(_SECRET_KEY_SUFFIXES)
_RUN_ARTIFACT_PATH = re.compile(
    r"(?:jobs/[a-z][a-z0-9_]*/[A-Za-z0-9_.-]+/(?:attempt_[0-9]+|current)/[A-Za-z0-9_./-]+|"
    r"data/(?:jobs/[a-z][a-z0-9_]*/attempts/attempt_[0-9]+/[A-Za-z0-9_./-]+|"
    r"(?:shared|indices)/[A-Za-z0-9_./-]+))"
)


def _is_run_artifact_descriptor(value: Any) -> bool:
    if not isinstance(value, Mapping):
        return False
    keys = set(value.keys())
    if not ({"path", "sha256"} <= keys <= {"path", "sha256", "size_bytes"}):
        return False
    path, sha = value.get("path"), value.get("sha256")
    if not (isinstance(path, str) and isinstance(sha, str)):
        return False
    if ".." in path.split("/") or not _RUN_ARTIFACT_PATH.fullmatch(path):
        return False
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        return False
    if "size_bytes" in value:
        size = value["size_bytes"]
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            return False
    return True


# What one stored payload may hold. ``IndexBuilder`` applies the same bounds when it writes a row.
PRODUCER_LIST_ITEMS = 500
PRODUCER_OBJECT_KEYS = 200
PRODUCER_TEXT_CHARACTERS = 8192
PRODUCER_DEPTH = 6


def producer_data_cuts(value: Any) -> dict[tuple[str, str], int]:
    """What ``sanitize_producer_data`` leaves out of ``value``: an amount by (field, unit).

    A field is named by its keys joined with dots; the elements of a list share the name of the list.
    """
    cuts: dict[tuple[str, str], int] = {}
    pending: list[tuple[Any, str, int]] = [(value, "", 0)]
    while pending:
        item, name, depth = pending.pop()
        if isinstance(item, Mapping):
            unit, over = "key(s)", len(item) - PRODUCER_OBJECT_KEYS
        elif isinstance(item, (list, tuple)):
            unit, over = "item(s)", len(item) - PRODUCER_LIST_ITEMS
        elif isinstance(item, str):
            unit, over = "character(s)", len(item) - PRODUCER_TEXT_CHARACTERS
        else:
            unit, over = "", 0
        if depth > PRODUCER_DEPTH:
            unit, over = "nested value(s)", 1
        if over > 0:
            cuts[name, unit] = cuts.get((name, unit), 0) + over
        if depth > PRODUCER_DEPTH:
            continue
        if isinstance(item, Mapping):
            for key, child in list(item.items())[:PRODUCER_OBJECT_KEYS]:
                # A number, boolean or null stays at any depth as a field, but not as a list element.
                if not (child is None or isinstance(child, (bool, int, float)) or (depth == 0 and key == "common")):
                    pending.append((child, f"{name}.{key}" if name else str(key), depth + 1))
        elif isinstance(item, (list, tuple)):
            pending.extend((child, name, depth + 1) for child in item[:PRODUCER_LIST_ITEMS])
    return cuts


def sanitize_producer_data(value: Any, *, depth: int = 0) -> Any:
    """Bound and redact compile/link/tool metadata before indexing or returning it."""
    if depth > PRODUCER_DEPTH:
        return "<truncated>"
    if isinstance(value, Mapping):
        result = {}
        for key, child in list(value.items())[:PRODUCER_OBJECT_KEYS]:
            name = str(key)[:128]
            if depth == 0 and name == "common":
                from appsec_review.interchange import observation_metadata_from_mapping
                result[name] = observation_metadata_from_mapping(child).as_dict()
                continue
            if name in {"artifact", "evidence_artifact", "normalized_artifact"} and _is_run_artifact_descriptor(child):
                result[name] = dict(child)
                continue
            if child is None or isinstance(child, (bool, int, float)):
                result[name] = child
            elif isinstance(child, (Mapping, list, tuple)):
                result[name] = sanitize_producer_data(child, depth=depth + 1)
            elif _is_secret_key(name):
                result[name] = "<redacted>"
            else:
                result[name] = sanitize_producer_data(child, depth=depth + 1)
        return result
    if isinstance(value, (list, tuple)):
        result = []
        redact_next = False
        for child in list(value)[:PRODUCER_LIST_ITEMS]:
            if isinstance(child, (Mapping, list, tuple)):
                # Structured children are sanitized field by field, never blanked by their repr.
                result.append("<redacted>" if redact_next else sanitize_producer_data(child, depth=depth + 1))
                redact_next = False
                continue
            if redact_next:
                result.append("<redacted>")
                redact_next = False
                continue
            if isinstance(child, str):
                if _CLI_SECRET_FLAG.match(child):
                    result.append(child[:64])
                    redact_next = True
                    continue
                assigned = _CLI_SECRET_ASSIGN.match(child)
                if assigned is not None:
                    result.append(assigned.group(1)[:128] + "=<redacted>")
                    continue
            result.append(sanitize_producer_data(child, depth=depth + 1))
        return result
    if isinstance(value, str):
        return "<redacted>" if has_secret_value(value) else value[:PRODUCER_TEXT_CHARACTERS]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:PRODUCER_TEXT_CHARACTERS]
