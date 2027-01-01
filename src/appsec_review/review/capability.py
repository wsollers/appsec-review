"""In-process review-cell capability (design R2).

A capability is a frozen record bound by SHA-256 to one run, accepted manifest, package, role,
round, closed tool and index allowlists, entity scope, and caps. `authorize` decides one
model-proposed retrieval request. A model asking for something outside the capability is
expected adversarial input: the answer is an `AuthorityDenied` value. The cell returns it to the model as
feedback (code, reason, corrected shape), counts one query and records a security event; it is a gap only
when the same denial repeats and ends the cell (review-protocol-v2.md section 5.5). Only a capability that
fails its own hash check raises, because that means the application, not the model, is wrong.

The tool catalog is `appsec_review.mcp.schema.TOOLS`, the runtime source that
`docs/schemas/retrieval-mcp-tools.json` is tested to match.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, fields
import hmac
import math
import re
from typing import Any

from appsec_review import private_index
from appsec_review.graph.contract import FAMILY_KINDS, GRAPH_INDEX, QUERY_CODE_GRAPH
from appsec_review.mcp.schema import TOOLS
from appsec_review.retrieval.core import active_caller
from appsec_review.retrieval.graph import request_error as graph_request_error
from appsec_review.debug_symbols.contract import INDEX_NAME as DEBUG_SYMBOL_INDEX, QUERY_TOOL as QUERY_DEBUG_SYMBOLS
from appsec_review.retrieval.debug_symbols import request_error as debug_symbol_request_error, row_in_scope
from appsec_review.retrieval.index import INDEX_NAMES
from appsec_review.retrieval.model import EntityKind, RelationKind as RetrievalRelationKind
from appsec_review.retrieval.neighborhood import LIST_CODEQL_DATABASES, QUERY_CODEQL_NEIGHBORHOOD
from appsec_review.retrieval.syntax import QUERY_SYNTAX, row_in_scope as syntax_row_in_scope
from appsec_review.retrieval.syntax_contract import GUARD_POLARITIES
from appsec_review.review.identity import sha256_hex
from appsec_review.review.models import IntegrityError, Role

CAPABILITY_SCHEMA = "appsec-review/cell-capability/1"
TOOL_OBSERVATION_PREFIX = "asr:tool_observation:"
SCANNER_BLIND_FORBIDDEN_TOOLS = frozenset({"query_observations", "query_codeql"})
SCANNER_BLIND_FORBIDDEN_INDEXES = frozenset({"observations"})

# Tools a cell may run in-process on `RetrievalCore`. The OWASP workbench query reads a separate
# store through the MCP adapter, so it is not grantable to a review cell.
# ``expand`` is application-only navigation over those tools (review-protocol-v2.md section 5.3): it is not
# in the published MCP catalog, so it has no registry allowlist entry and is granted to every review cell.
EXPAND_TOOL = "expand"
EXPAND_SCHEMA: Mapping[str, Any] = {
    "type": "object", "required": [],
    "properties": {
        "label": {"type": "string", "pattern": "^[A-Z][0-9]+$"},
        "ref": {"type": "string", "pattern": "^asr:[a-z][a-z0-9_]*:[0-9a-f]{64}$"},
        "files": {"type": "string", "minLength": 1, "maxLength": 64},
        "offset": {"type": "integer", "minimum": 0, "maximum": 100000}}}
# ``read_source`` is the same kind of navigation: the lines, whole function or uses of a name in the source snapshot
# (review/source_reads.py). Red, blue and the independent verifiers of the lead and hunt review have it; the club does not.
READ_SOURCE_TOOL = "read_source"
READ_SOURCE_SCHEMA: Mapping[str, Any] = {
    "type": "object", "required": [], "properties": {"name": {"type": "string", "minLength": 1, "maxLength": 512}}}
NAVIGATION_TOOLS = frozenset({EXPAND_TOOL, READ_SOURCE_TOOL})
IN_PROCESS_TOOLS = (frozenset(tool["name"] for tool in TOOLS) - {"query_owasp_workbench"}) | NAVIGATION_TOOLS
TOOL_SCHEMAS: Mapping[str, Mapping[str, Any]] = {
    **{tool["name"]: tool["inputSchema"] for tool in TOOLS if tool["name"] in IN_PROCESS_TOOLS},
    EXPAND_TOOL: EXPAND_SCHEMA, READ_SOURCE_TOOL: READ_SOURCE_SCHEMA}
# Tools that accept a ``locator`` {"path", "line"}: the application resolves it inside the package scope. Without
# ``line`` it names the whole file, except for the tools that analyse one site.
SITE_LOCATOR_TOOLS = frozenset({"query_cfg_function", "query_guard_dominators", "query_cpg_slice"})
LOCATOR_TOOLS = frozenset({"find", "query_observations", "query_codeql", "query_cfg_function", "query_guard_dominators", "query_cpg_slice", "query_threat_boundaries", "query_doc_drift", "query_engineering_signals", "query_input_routes", READ_SOURCE_TOOL})

# Indexes each tool reads when it takes no `indexes` parameter. Identity-addressed tools
# (`read_excerpt`, `trace`, `resolve_evidence`) are bounded by entity scope instead.
TOOL_INDEXES: Mapping[str, frozenset[str]] = {
    "query_artifacts": frozenset({"artifacts", "observations", "evidence"}),
    "query_build_security": frozenset({"build_security"}),
    "query_ci_configuration": frozenset({"observations", "evidence"}),
    "query_codeql": frozenset({"observations"}),
    "query_change_context": frozenset({"history"}),
    "query_hotspots": frozenset({"priority"}),
    "query_precomputed": frozenset({"precomputed"}),
    "query_observations": frozenset({"observations", "precomputed"}),
    "query_dataset_inventory": frozenset({"inventory"}),
    QUERY_CODE_GRAPH: frozenset({GRAPH_INDEX}),
    LIST_CODEQL_DATABASES: frozenset({GRAPH_INDEX}),
    QUERY_CODEQL_NEIGHBORHOOD: frozenset({GRAPH_INDEX}),
    QUERY_DEBUG_SYMBOLS: frozenset({DEBUG_SYMBOL_INDEX}),
    QUERY_SYNTAX: frozenset({"analysis"}),
    "query_cfg_function": frozenset({"analysis"}),
    "query_guard_dominators": frozenset({"analysis"}),
    "query_cpg_slice": frozenset({"analysis"}),
    "query_call_paths": frozenset({"analysis"}),
    "query_threat_boundaries": frozenset({"precomputed"}),
    "query_owasp_gaps": frozenset({"precomputed"}),
    "query_doc_drift": frozenset({"precomputed", "observations"}),
    "query_engineering_signals": frozenset({"precomputed", "history", "priority", "analysis", "observations", "evidence"}),
    "query_sca_reachability": frozenset({"precomputed", "components", "observations", "inventory"}),
    "query_sanitizer_readiness": frozenset({"build_security", "inventory"}),
}
INDEX_PARAMETER_TOOLS = frozenset({"search", "find", "coverage"})
RESOLVE_EVIDENCE = "resolve_evidence"
EVIDENCE_BEARING_PREFIXES = ("asr:evidence_artifact:", "asr:finding_package:", "asr:tool_observation:")
IDENTITY_TOOLS = frozenset({"read_excerpt", "trace", RESOLVE_EVIDENCE})
IDENTITY_PARAMETERS = frozenset({"identity", "subject", "source", "artifact", "artifact_identity",
                                 "producing_build_action", "database", "observation", "ref"})
# Parameter names that address the filesystem or a query language are never grantable.
FORBIDDEN_PARAMETERS = frozenset({"path", "paths", "glob", "regex", "pattern", "sql", "query_sql",
                                  "expression", "file", "directory", "url"})
_LOGICAL_ID = re.compile(r"^asr:[a-z][a-z0-9_]*:[0-9a-f]{64}$")
# Entity kinds a ``graph`` shard publishes: the seven fact families plus the CodeQL-export function
# symbols that contain them. Each carries ``payload.scope.scope_id`` (graph-fact/1 and the graph job's
# symbol payload), which is what a scope-bound graph grant is checked against.
GRAPH_ROW_KINDS = frozenset({*(kind.value for kind in FAMILY_KINDS.values()), "symbol", "codeql_database",
                             "ir_entity", "tool_observation"})
_SCOPE_ID = re.compile(r"^[!-~]{1,256}$")   # printable, no whitespace; compared by equality only
_PATH_LIKE = re.compile(r"(^[/~]|^[A-Za-z]:[\\/]|\.\.|\\|\x00|^file:|://)")
_REGEX_LIKE = re.compile(r"(\.\*|\.\+|\(\?|\[\^|\[[^\]]*-[^\]]*\]|\{\d+(,\d*)?\}|\||(?<!\w)\^|\$$)")
# Statement syntax only: searching for SQL *words* in target code stays possible because the core
# quotes every search term, but statement separators, comments, and set/schema operators do not.
_SQL_LIKE = re.compile(r"(?i)(;|--|/\*|\*/|\bunion\s+(all\s+)?select\b|\b(drop|attach|detach|pragma)\s+\w)")
_PARAMETER_EXEMPT_FROM_TEXT_CHECK = frozenset({"cursor"})   # HMAC-verified by the core
_ENTITY_KINDS = frozenset(item.value for item in EntityKind)
_RETRIEVAL_RELATION_KINDS = frozenset(item.value for item in RetrievalRelationKind)
_GUARD_POLARITIES = frozenset(GUARD_POLARITIES)
_DOC_DRIFT_KINDS = frozenset({
    "missing_auth_middleware",
    "undocumented_route",
    "unmapped_declared_operation",
    "parameter_constraint_drift",
    "role_or_scope_mismatch",
})
_ENGINEERING_SIGNAL_FAMILIES = frozenset({
    "history",
    "change_context",
    "test_coverage",
    "profile",
    "priority",
})
_SEARCH_WORD = re.compile(r"[\w.$:/@+-]+", re.UNICODE)


_RESOLVE_EVIDENCE_INDEXES = frozenset({"evidence", "observations"})


def tool_has_granted_index(tool: str, indexes: Iterable[str], *, scanner_blind: bool = False) -> bool:
    """Return True when ``tool`` is backed by at least one allowed index in ``indexes``."""
    if tool == RESOLVE_EVIDENCE:
        effective = _RESOLVE_EVIDENCE_INDEXES - (SCANNER_BLIND_FORBIDDEN_INDEXES if scanner_blind else frozenset())
        return bool(effective & set(indexes))
    if tool not in TOOL_INDEXES:
        return True
    effective = TOOL_INDEXES[tool] - (SCANNER_BLIND_FORBIDDEN_INDEXES if scanner_blind else frozenset())
    return bool(effective and (effective & set(indexes)))


# Spellings models use for the same request. They change the shape only: the normalized request still passes
# every check below (granted tool, schema, forbidden and path-like values, entity scope, budgets).
_REQUEST_NOTES = frozenset({"purpose", "rationale", "reason", "question", "comment", "note"})
_PARAMETER_ALIASES = ("arguments", "args")


def normalize_request(request: Any) -> Any:
    """Turn the common spellings of a retrieval request into exactly ``{tool, parameters}``.

    Accepted: ``arguments`` or ``args`` for ``parameters``; parameters written beside ``tool``; and free-text
    note keys (``purpose``, ``rationale`` ...) dropped when the tool does not declare them. Anything else is
    returned unchanged, so an extra key next to ``parameters`` stays a malformed request.
    """

    if not isinstance(request, Mapping) or not isinstance(request.get("tool"), str):
        return request
    body = {key: value for key, value in request.items() if key not in _REQUEST_NOTES}
    if "parameters" not in body:
        alias = next((name for name in _PARAMETER_ALIASES if name in body), None)
        if alias is not None:
            if not set(body) <= {"tool", alias}:
                return body
            body = {"tool": body["tool"], "parameters": body[alias]}
        else:
            body = {"tool": body["tool"], "parameters": {key: value for key, value in body.items() if key != "tool"}}
    parameters = body.get("parameters")
    schema = TOOL_SCHEMAS.get(body["tool"])
    if isinstance(parameters, Mapping) and isinstance(schema, Mapping):
        declared = schema.get("properties", {})
        body = {**body, "parameters": {key: value for key, value in parameters.items()
                                       if key in declared or key not in _REQUEST_NOTES}}
    return body


@dataclass(frozen=True, slots=True)
class Authorized:
    tool: str
    parameters: Mapping[str, Any]        # normalized: allowlisted indexes and page size applied
    filter_sha256: str
    line: int | None = None              # a resolved locator\'s line; rows are kept only where they cover it

    @property
    def allowed(self) -> bool:
        return True


@dataclass(frozen=True, slots=True)
class AuthorityDenied:
    code: str                            # closed machine code; reason is bounded commentary
    reason: str
    filter_sha256: str

    @property
    def allowed(self) -> bool:
        return False


_DENIAL_CODES = frozenset({"malformed_request", "unknown_tool", "tool_not_granted", "schema_violation",
                           "forbidden_parameter", "path_like_value", "regex_like_value", "sql_like_value",
                           "entity_out_of_scope", "index_not_granted", "query_cap_exceeded",
                           "page_cap_exceeded", "depth_cap_exceeded", "unknown_label", "invalid_locator",
                           "invalid_cursor", "invalid_request"})


@dataclass(frozen=True, slots=True)
class CellCapability:
    run_id: str
    manifest_sha256: str
    package_id: str
    package_sha256: str
    role: Role
    round: int
    tools: tuple[str, ...]
    indexes: tuple[str, ...]
    entities: tuple[str, ...]            # exact accepted logical identities
    entity_prefixes: tuple[str, ...]     # e.g. "asr:source_span:"; never the empty prefix
    # CodeQL scope ids whose accepted graph facts belong to this package's scope (its build unit or
    # paths; ``retrieval.graph_scopes``). A graph row is in scope only when its own
    # ``payload.scope.scope_id`` is listed; this is never a kind-wide grant across scopes.
    graph_scopes: tuple[str, ...]
    max_queries: int
    max_turns: int
    page_size: int
    max_depth: int
    max_result_bytes: int | None = None
    capability_sha256: str = field(default="")
    read_view_sha256: str | None = None
    scanner_blind: bool = False

    @classmethod
    def issue(cls, *, run_id: str, manifest_sha256: str, package_id: str, package_sha256: str,
              role: Role | str, round: int, tools, indexes, entities=(), entity_prefixes=(),
              graph_scopes=(), max_queries: int, max_turns: int, page_size: int, max_depth: int,
              max_result_bytes: int | None = None, read_view_sha256: str | None = None,
              scanner_blind: bool = False) -> "CellCapability":
        """Issue a capability; an unknown tool, index, or cap is an application error.

        A grant of the private index is dropped and logged instead, so the cell runs as if it was never made.
        """
        tools, indexes = private_index.drop_grants(
            str(run_id), tools, indexes, job_id=active_caller().get("job_id"), role=role,
            package_id=str(package_id))
        if read_view_sha256 is not None and not re.fullmatch(r"[0-9a-f]{64}", read_view_sha256):
            raise ValueError("invalid accepted read-view pin")
        if isinstance(max_result_bytes, bool):
            raise ValueError("capability caps must be positive")
        if not isinstance(scanner_blind, bool):
            raise ValueError("scanner_blind must be a boolean")
        ordered = tuple(sorted(set(entities)))
        values = {
            "read_view_sha256": read_view_sha256,
            "scanner_blind": scanner_blind,
            "run_id": str(run_id), "manifest_sha256": str(manifest_sha256),
            "package_id": str(package_id), "package_sha256": str(package_sha256),
            "role": Role(role), "round": int(round),
            "tools": tuple(sorted(set(tools))), "indexes": tuple(sorted(set(indexes))),
            # A long scope the caller shares between cells stays one object.
            "entities": entities if isinstance(entities, tuple) and entities == ordered else ordered,
            "entity_prefixes": tuple(sorted(set(entity_prefixes))),
            "graph_scopes": tuple(sorted(set(graph_scopes))),
            "max_queries": int(max_queries), "max_turns": int(max_turns),
            "page_size": int(page_size), "max_depth": int(max_depth),
            "max_result_bytes": None if max_result_bytes is None else int(max_result_bytes),
        }
        if unknown := set(values["tools"]) - IN_PROCESS_TOOLS:
            raise ValueError(f"capability names tools outside the in-process catalog: {sorted(unknown)}")
        if unknown := set(values["indexes"]) - set(INDEX_NAMES):
            raise ValueError(f"capability names unknown indexes: {sorted(unknown)}")
        if any(not _LOGICAL_ID.fullmatch(item) for item in values["entities"]):
            raise ValueError("capability entity scope holds a non-logical identity")
        if any(not re.fullmatch(r"asr:([a-z][a-z0-9_]*:([0-9a-f]{0,64})?)?", item) or item == ""
               for item in values["entity_prefixes"]):
            raise ValueError("capability entity prefix is not a logical-identity prefix")
        if scanner_blind:
            if set(values["indexes"]) & SCANNER_BLIND_FORBIDDEN_INDEXES:
                raise ValueError("scanner-blind capability cannot grant the observations index")
            if forbidden_tools := sorted(set(values["tools"]) & SCANNER_BLIND_FORBIDDEN_TOOLS):
                raise ValueError(f"scanner-blind capability cannot grant scanner tools: {forbidden_tools}")
            if any(item.startswith(TOOL_OBSERVATION_PREFIX) for item in values["entities"]):
                raise ValueError("scanner-blind capability cannot grant tool_observation entities")
            if any(item.startswith("asr:tool_observation") or TOOL_OBSERVATION_PREFIX.startswith(item)
                   for item in values["entity_prefixes"]):
                raise ValueError("scanner-blind capability cannot grant tool_observation entity prefixes")
        if any(not isinstance(item, str) or not _SCOPE_ID.fullmatch(item) for item in values["graph_scopes"]):
            raise ValueError("capability graph scope is not a CodeQL scope id")
        if values["graph_scopes"] and GRAPH_INDEX not in values["indexes"]:
            raise ValueError("a graph scope grant requires the graph index")
        if values["round"] < 0 or values["max_queries"] < 0:
            raise ValueError("capability round and query cap must be non-negative")
        if (min(values["max_turns"], values["page_size"], values["max_depth"]) < 1
                or (values["max_result_bytes"] is not None and values["max_result_bytes"] < 1)):
            raise ValueError("capability caps must be positive")
        if values["page_size"] > 100 or values["max_depth"] > 8:
            raise ValueError("capability caps exceed the retrieval tool bounds")
        unsigned = cls(**values)
        return cls(**values, capability_sha256=unsigned.compute_sha256())

    @classmethod
    def from_json(cls, value: Mapping[str, Any]) -> "CellCapability":
        """Reconstruct and verify a capability from its serialized JSON record."""
        if not isinstance(value, Mapping):
            raise ValueError("cell capability JSON must be an object")
        schema = value.get("schema")
        if schema is not None and schema != CAPABILITY_SCHEMA:
            raise ValueError(f"unsupported cell capability schema: {schema!r}")
        if "scanner_blind" in value and not isinstance(value["scanner_blind"], bool):
            raise ValueError("scanner_blind must be a boolean")
        issued = cls.issue(
            run_id=value["run_id"],
            manifest_sha256=value["manifest_sha256"],
            package_id=value["package_id"],
            package_sha256=value["package_sha256"],
            role=value["role"],
            round=value["round"],
            tools=value["tools"],
            indexes=value["indexes"],
            entities=value.get("entities", ()),
            entity_prefixes=value.get("entity_prefixes", ()),
            graph_scopes=value.get("graph_scopes", ()),
            max_queries=value["max_queries"],
            max_turns=value["max_turns"],
            page_size=value["page_size"],
            max_depth=value["max_depth"],
            max_result_bytes=value.get("max_result_bytes"),
            read_view_sha256=value.get("read_view_sha256"),
            scanner_blind=bool(value.get("scanner_blind", False)),
        )
        expected_sha = value.get("capability_sha256")
        if expected_sha is not None:
            if not isinstance(expected_sha, str) or not hmac.compare_digest(expected_sha, issued.capability_sha256):
                raise IntegrityError("cell capability failed its hash check")
        return issued

    def to_json(self) -> dict[str, Any]:
        self.verify()
        return {**self.body(), "capability_sha256": self.capability_sha256}

    def body(self) -> dict[str, Any]:
        return {"schema": CAPABILITY_SCHEMA, **{
            item.name: (getattr(self, item.name).value if item.name == "role" else
                        list(getattr(self, item.name)) if isinstance(getattr(self, item.name), tuple)
                        else getattr(self, item.name))
            for item in fields(self) if item.name != "capability_sha256"
            and not (item.name == "read_view_sha256" and self.read_view_sha256 is None)
            and not (item.name == "scanner_blind" and not self.scanner_blind)}}

    def compute_sha256(self) -> str:
        return sha256_hex(self.body())

    def semantic_body(self) -> dict[str, Any]:
        """The capability inputs to a cell fingerprint: tools, indexes, scope, and caps."""
        body = self.body()
        return {key: body[key] for key in ("tools", "indexes", "entities", "entity_prefixes", "graph_scopes",
                                            "max_queries", "max_turns", "page_size", "max_depth",
                                            "max_result_bytes", "read_view_sha256", "scanner_blind") if key in body}

    def public_view(self) -> dict[str, Any]:
        """The trusted capability/budget receipt shown to the worker."""
        return {"capability_sha256": self.capability_sha256, **self.semantic_body()}

    def verify(self) -> None:
        if not self.capability_sha256 or not hmac.compare_digest(self.capability_sha256,
                                                                   self.compute_sha256()):
            raise IntegrityError("cell capability failed its hash check")

    def entity_in_scope(self, entity_id: str) -> bool:
        if not isinstance(entity_id, str):
            return False
        if self.scanner_blind and entity_id.startswith(TOOL_OBSERVATION_PREFIX):
            return False
        return bool(_LOGICAL_ID.fullmatch(entity_id)) and (
            entity_id in self.entities or any(entity_id.startswith(prefix) for prefix in self.entity_prefixes))

    def graph_row_in_scope(self, row: Mapping[str, Any]) -> bool:
        """Whether one returned graph entity row belongs to a granted CodeQL scope.

        The row must be a ``graph``-index entity of a graph kind whose own identity is a logical
        identity of that kind, and its accepted payload must name a ``scope.scope_id`` this capability
        lists. The payload comes from the retrieval core's accepted shard, never from the model.
        """
        if not isinstance(row, Mapping):
            return False
        if self.scanner_blind and (
            row.get("kind") == "tool_observation"
            or any(str(row.get(key) or "").startswith(TOOL_OBSERVATION_PREFIX)
                   for key in ("id", "entity_id", "identity"))
        ):
            return False
        if not self.graph_scopes or row.get("index") != GRAPH_INDEX:
            return False
        identity, kind = row.get("identity"), row.get("kind")
        if kind not in GRAPH_ROW_KINDS or not isinstance(identity, str) or not _LOGICAL_ID.fullmatch(identity) \
                or not identity.startswith(f"asr:{kind}:"):
            return False
        payload = row.get("payload")
        scope = payload.get("scope") if isinstance(payload, Mapping) else None
        return isinstance(scope, Mapping) and scope.get("scope_id") in self.graph_scopes

    def debug_symbol_row_in_scope(self, row: Mapping[str, Any], granted=()) -> bool:
        if row.get("graph_links") and GRAPH_INDEX not in self.indexes:
            return False
        return DEBUG_SYMBOL_INDEX in self.indexes and row_in_scope(
            row, lambda identity: self.entity_in_scope(identity) or identity in granted, self.graph_scopes)

    def syntax_row_in_scope(self, row: Mapping[str, Any]) -> bool:
        return "analysis" in self.indexes and syntax_row_in_scope(row, self.entities)

    def authorize(self, request: Any, arguments: Mapping[str, Any] | None = None, *, queries_used: int = 0,
                  granted: frozenset[str] | set[str] = frozenset(),
                  labels: Mapping[str, str] | None = None,
                  locator_paths: frozenset[str] | set[str] = frozenset()) -> Authorized | AuthorityDenied:
        """Authorize one `{"tool", "parameters"}` request; never raises for model input.

        ``granted`` holds identities this cell already received in scope-checked graph rows (see
        :meth:`graph_row_in_scope`); they may be addressed like package entities. ``labels`` is the cell\'s
        label table (``expand`` takes a label), and ``locator_paths`` the paths a ``locator`` may name (the
        package scope); both come from the application, never from the model.
        """
        self.verify()
        if arguments is not None:
            request = {"tool": request, "parameters": arguments} if isinstance(request, str) else request
        try:
            filter_sha = sha256_hex(request)
        except (TypeError, ValueError):
            filter_sha = sha256_hex(repr(request)[:4096])

        def deny(code: str, reason: str) -> AuthorityDenied:
            assert code in _DENIAL_CODES
            return AuthorityDenied(code, reason[:256], filter_sha)

        request = normalize_request(request)
        if not isinstance(request, Mapping) or set(request) - {"tool", "parameters"} or \
                not isinstance(request.get("tool"), str):
            return deny("malformed_request",
                        'a request is exactly {"tool": <name>, "parameters": {...}} with the parameter names in '
                        "turn_protocol.tool_catalog")
        tool = request["tool"]
        parameters = request.get("parameters", {})
        if not isinstance(parameters, Mapping) or any(not isinstance(key, str) for key in parameters):
            return deny("malformed_request", "parameters must be an object")
        if tool not in TOOL_SCHEMAS:
            return deny("unknown_tool", "tool is not in the retrieval catalog")
        if self.scanner_blind and tool in SCANNER_BLIND_FORBIDDEN_TOOLS:
            return deny("tool_not_granted", f"{tool} is forbidden in scanner-blind cells")
        if tool not in self.tools:
            return deny("tool_not_granted", f"{tool} is not granted to this cell")
        if forbidden := sorted(set(parameters) & FORBIDDEN_PARAMETERS):
            return deny("forbidden_parameter", f"parameter is never grantable: {forbidden[0]}")
        schema = TOOL_SCHEMAS[tool]
        locator = None
        if "locator" in parameters:
            if tool not in LOCATOR_TOOLS:
                return deny("schema_violation", "locator is accepted only by find, query_observations and query_codeql")
            locator = parameters["locator"]
            fields = {"path", "line"}
            if isinstance(locator, Mapping) and "line" not in locator and tool not in SITE_LOCATOR_TOOLS:
                fields = {"path"}
            elif tool == READ_SOURCE_TOOL and isinstance(locator, Mapping):
                fields |= {"end_line", "character"} & set(locator)
            if (not isinstance(locator, Mapping) or set(locator) != fields or not isinstance(locator["path"], str)
                    or not 1 <= len(locator["path"]) <= 1024
                    or "line" in fields and (isinstance(locator["line"], bool) or not isinstance(locator["line"], int)
                                             or not 1 <= locator["line"] <= 10_000_000)
                    or "end_line" in fields and (type(locator["end_line"]) is not int
                                                 or not locator["line"] <= locator["end_line"] <= 10_000_000)
                    or "character" in fields and (type(locator["character"]) is not int
                                                  or not 1 <= locator["character"] <= 1_000_000_000)):
                return deny("invalid_locator", 'a locator is {"path": <relative file path>, "line": <positive integer>}'
                            + ("" if tool in SITE_LOCATOR_TOOLS else "; without line it names the whole file")
                            + ("; with end_line it names the lines from line to end_line, with character a long line "
                               "from that character on"
                               if tool == READ_SOURCE_TOOL else ""))
            if _PATH_LIKE.search(locator["path"]) or _REGEX_LIKE.search(locator["path"]) or _SQL_LIKE.search(locator["path"]):
                return deny("path_like_value", "locator path must be a plain relative path named by the package")
            if self.read_view_sha256 is None and locator["path"] not in locator_paths:
                return deny("entity_out_of_scope", "locator path is outside the package scope")
            parameters = {key: value for key, value in parameters.items() if key != "locator"}
        label = None
        if tool == EXPAND_TOOL and "label" in parameters:
            label = parameters["label"]
            ref = (labels or {}).get(label) if isinstance(label, str) else None
            if ref is None:
                return deny("unknown_label", "label is not in this cell\'s label table; use a label from the package or a Q label")
            parameters = {**{key: value for key, value in parameters.items() if key != "label"}, "ref": ref}
        if self.scanner_blind:
            if any(text.startswith(TOOL_OBSERVATION_PREFIX) for text in _strings(parameters)):
                return deny("entity_out_of_scope", "tool_observation entities are forbidden in scanner-blind cells")
            if parameters.get("kind") == "tool_observation" or (
                isinstance(parameters.get("kinds"), (list, tuple)) and "tool_observation" in parameters["kinds"]
            ):
                return deny("entity_out_of_scope", "tool_observation entities are forbidden in scanner-blind cells")
            if (isinstance(parameters.get("indexes"), (list, tuple))
                    and set(parameters["indexes"]) & SCANNER_BLIND_FORBIDDEN_INDEXES):
                return deny("index_not_granted", "observations index is forbidden in scanner-blind cells")
            if tool in TOOL_INDEXES:
                effective_tool_indexes = TOOL_INDEXES[tool] - SCANNER_BLIND_FORBIDDEN_INDEXES
                if not effective_tool_indexes:
                    return deny("index_not_granted", f"{tool} reads the observations index, which is forbidden in scanner-blind cells")
                if not (effective_tool_indexes & set(self.indexes)):
                    return deny("index_not_granted", f"{tool} reads indexes not granted to this cell")
        if (
            tool == RESOLVE_EVIDENCE
            and isinstance(parameters.get("identity"), str)
            and _LOGICAL_ID.fullmatch(parameters["identity"])
            and not parameters["identity"].startswith(EVIDENCE_BEARING_PREFIXES)
        ):
            return deny(
                "schema_violation",
                "resolve_evidence requires an evidence_artifact, finding_package or tool_observation identity; "
                "use find or trace for other entity kinds",
            )
        error = _schema_error(parameters, schema)
        if error:
            return deny("schema_violation", error)
        if tool == EXPAND_TOOL and len({"ref", "files"} & set(parameters)) != 1:
            return deny("schema_violation", "expand takes exactly one of label, ref or files")
        if tool == READ_SOURCE_TOOL and locator is None and "name" not in parameters:
            return deny("schema_violation", "read_source takes a locator, a name, or a name and the locator of a file")
        if tool == QUERY_CODE_GRAPH and (error := graph_request_error(parameters)):
            return deny("schema_violation", error)
        if tool == QUERY_DEBUG_SYMBOLS and (error := debug_symbol_request_error(parameters)):
            return deny("schema_violation", error)
        if tool == RESOLVE_EVIDENCE and not str(parameters.get("identity") or "").startswith(EVIDENCE_BEARING_PREFIXES):
            return deny(
                "schema_violation",
                "resolve_evidence requires an evidence_artifact, finding_package or tool_observation identity; "
                "use find or trace for other entity kinds",
            )
        for key, value in parameters.items():
            for text in _strings(value):
                if key in _PARAMETER_EXEMPT_FROM_TEXT_CHECK or (key in IDENTITY_PARAMETERS and
                                                                 _LOGICAL_ID.fullmatch(text)):
                    continue
                if _PATH_LIKE.search(text):
                    return deny("path_like_value", f"{key} looks like a filesystem path")
                if _REGEX_LIKE.search(text):
                    return deny("regex_like_value", f"{key} looks like a regular expression")
                if _SQL_LIKE.search(text):
                    return deny("sql_like_value", f"{key} looks like a query language")
        for key in sorted(set(parameters) & IDENTITY_PARAMETERS):
            if tool == "query_call_paths" and key == "source" and not _LOGICAL_ID.fullmatch(str(parameters[key])):
                continue
            # A run-view identity is an address, not yet evidence. Only a verified returned
            # record makes it into the cell's citation table.
            if (self.read_view_sha256 is not None and isinstance(parameters[key], str)
                    and _LOGICAL_ID.fullmatch(parameters[key])):
                continue
            if not (self.entity_in_scope(parameters[key]) or parameters[key] in granted):
                return deny("entity_out_of_scope", f"{key} is outside the package entity scope")
        if tool == QUERY_SYNTAX and self.read_view_sha256 is None and parameters["subject"] not in {*self.entities, *granted}:
            return deny("entity_out_of_scope", "syntax navigation requires an exact source or returned AST grant")
        if tool in IDENTITY_TOOLS and "identity" not in parameters:
            return deny("schema_violation", f"{tool} requires an identity")
        normalized = dict(parameters)
        line = None
        if locator is not None:
            normalized["path"] = locator["path"]
            loc_line = int(locator["line"]) if "line" in locator else None
            if loc_line is None:
                pass
            elif tool == READ_SOURCE_TOOL:
                normalized.update({key: locator[key] for key in ("line", "end_line", "character") if key in locator})
            elif tool == "query_observations":
                normalized.update(start_line=loc_line, end_line=loc_line)
                line = loc_line
            elif tool in {"query_guard_dominators", "query_cpg_slice", "query_input_routes"}:
                normalized["line"] = loc_line
            elif tool in {"find", "query_codeql"}:
                # The index filters by line, so the rows of one line come on the first page, whatever the file holds.
                normalized["line"] = line = loc_line
            elif tool in {"query_threat_boundaries", "query_doc_drift", "query_engineering_signals"}:
                line = None
            else:
                line = loc_line
        if error := _precondition_error(tool, normalized):
            return deny("schema_violation", error)
        if tool in INDEX_PARAMETER_TOOLS:
            requested = parameters.get("indexes")
            if requested is None:
                granted_indexes = (
                    [item for item in self.indexes if item not in SCANNER_BLIND_FORBIDDEN_INDEXES]
                    if self.scanner_blind
                    else list(self.indexes)
                )
                if not granted_indexes:
                    return deny("index_not_granted", "no index is granted to this cell")
                normalized["indexes"] = granted_indexes
            elif not requested or set(requested) - set(self.indexes):
                return deny("index_not_granted", "requested index is not granted")
        elif tool in TOOL_INDEXES:
            if not tool_has_granted_index(tool, self.indexes, scanner_blind=self.scanner_blind):
                return deny("index_not_granted", f"{tool} reads indexes not granted to this cell")
        if tool == QUERY_DEBUG_SYMBOLS and parameters.get("mode") == "graph_links" and GRAPH_INDEX not in self.indexes:
            return deny("index_not_granted", "debug-symbol graph_links also requires the graph index")
        if "limit" in schema["properties"]:
            normalized.setdefault("limit", self.page_size)
        if tool == "trace":
            if int(parameters.get("depth", 2)) > self.max_depth:
                return deny("depth_cap_exceeded", "trace depth exceeds the cell depth cap")
            normalized.setdefault("depth", min(2, self.max_depth))
        if tool == QUERY_CODE_GRAPH and int(parameters.get("depth", 1)) > self.max_depth:
            return deny("depth_cap_exceeded", "graph closure depth exceeds the cell depth cap")
        if tool == QUERY_CODEQL_NEIGHBORHOOD and int(parameters.get("depth", 0)) > self.max_depth:
            return deny("depth_cap_exceeded", "neighborhood depth exceeds the cell depth cap")
        if tool in {LIST_CODEQL_DATABASES, QUERY_CODEQL_NEIGHBORHOOD} and self.read_view_sha256 is None:
            normalized["graph_scopes"] = list(self.graph_scopes)
        if queries_used >= self.max_queries:
            return deny("query_cap_exceeded", "the cell query budget is exhausted")
        return Authorized(tool, normalized, sha256_hex({"tool": tool, "parameters": normalized}), line)


def _strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _strings(item)


def _schema_error(value: Mapping[str, Any], schema: Mapping[str, Any]) -> str | None:
    """The closed JSON-schema subset the retrieval catalog uses."""
    properties = schema.get("properties", {})
    if unknown := sorted(set(value) - set(properties)):
        return f"unknown parameter: {unknown[0][:64]}"
    if missing := sorted(set(schema.get("required", ())) - set(value)):
        return f"missing parameter: {missing[0]}"
    for key, child in value.items():
        if error := _value_error(child, properties[key]):
            return f"{key}: {error}"
    return None


def _value_error(value: Any, schema: Mapping[str, Any]) -> str | None:
    kind = schema.get("type")
    if kind == "string" or (kind is None and "enum" in schema):
        if not isinstance(value, str):
            return "must be a string"
        if len(value) < schema.get("minLength", 0) or len(value) > schema.get("maxLength", 4096):
            return "string length out of bounds"
        if "pattern" in schema and not re.fullmatch(schema["pattern"].strip("^$"), value):
            return "does not match the declared format"
    elif kind == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            return "must be an integer"
    elif kind == "number":
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            return "must be a finite number"
    elif kind == "boolean":
        if not isinstance(value, bool):
            return "must be a boolean"
    elif kind == "array":
        if not isinstance(value, list) or len(value) > 64:
            return "must be a bounded array"
        if schema.get("uniqueItems") and len({repr(item) for item in value}) != len(value):
            return "items must be unique"
        for item in value:
            if error := _value_error(item, schema.get("items", {})):
                return error
        return None
    else:
        return "unsupported parameter type"
    if "enum" in schema and value not in schema["enum"]:
        return "value is not in the closed set"
    if "minimum" in schema and value < schema["minimum"]:
        return "below minimum"
    if "maximum" in schema and value > schema["maximum"]:
        return "above maximum"
    return None


def _precondition_error(tool: str, normalized: Mapping[str, Any]) -> str | None:
    for key, val in normalized.items():
        if val == "" or (isinstance(val, list) and "" in val):
            return f"{key}: string length out of bounds"
    if tool == "find":
        if all(normalized.get(key) is None for key in ("identity", "kind", "name", "path")):
            return "find requires at least one of identity, kind, name, path or locator"
        if normalized.get("kind") is not None and normalized["kind"] not in _ENTITY_KINDS:
            return "kind: value is not in the closed set"
    elif tool == "search":
        if not _SEARCH_WORD.search(normalized["query"]):
            return "search query requires searchable terms"
        if any(item not in _ENTITY_KINDS for item in normalized.get("kinds", ())):
            return "kinds: value is not in the closed set"
    elif tool == "trace":
        if any(item not in _RETRIEVAL_RELATION_KINDS for item in normalized.get("relations", ())):
            return "relations: value is not in the closed set"
    elif tool == "query_cfg_function":
        if all(normalized.get(key) is None for key in ("subject", "function_name", "path")):
            return "query_cfg_function requires at least one of subject, function_name or locator"
    elif tool == "query_guard_dominators":
        if all(normalized.get(key) is None for key in ("subject", "path", "node_id")):
            return "query_guard_dominators requires at least one of subject, node_id or locator"
        if normalized.get("polarity") is not None and normalized["polarity"] not in _GUARD_POLARITIES:
            return "polarity: value is not in the closed set"
    elif tool == "query_input_routes":
        from appsec_review.retrieval.input_routes import request_error
        return request_error(normalized)
    elif tool == "query_cpg_slice":
        if all(normalized.get(key) is None for key in ("criterion_node_id", "path", "line", "function_name")):
            return "query_cpg_slice requires at least one of criterion_node_id, function_name, line or locator"
    elif tool == QUERY_CODEQL_NEIGHBORHOOD:
        given = [key for key in ("seed", "symbol", "observation") if normalized.get(key) is not None]
        if len(given) != 1:
            return "query_codeql_neighborhood requires exactly one of seed, symbol or observation"
        symbol = normalized.get("symbol")
        if isinstance(symbol, str) and symbol.startswith("asr:") and not (
            _LOGICAL_ID.fullmatch(symbol) and symbol.startswith("asr:symbol:")
        ):
            return "symbol identity must be an asr:symbol:... identity"
    elif tool == "query_owasp_gaps":
        if normalized.get("status") not in {None, "not_satisfied"}:
            return "status must be not_satisfied"
    elif tool == "query_doc_drift":
        if normalized.get("drift_kind") is not None and normalized["drift_kind"] not in _DOC_DRIFT_KINDS:
            return "drift_kind: value is not in the closed set"
    elif tool == "query_engineering_signals":
        if (
            normalized.get("signal_family") is not None
            and normalized["signal_family"] not in _ENGINEERING_SIGNAL_FAMILIES
        ):
            return "signal_family: value is not in the closed set"
    elif tool == "query_observations":
        if normalized.get("source") is not None and not str(normalized["source"]).startswith("asr:source_file:"):
            return "source filter requires a source_file identity"
        if (normalized.get("start_line") is not None or normalized.get("end_line") is not None) and normalized.get("path") is None:
            return "start_line and end_line require a locator"
    elif tool == "query_artifacts":
        if normalized.get("kind") is not None and normalized["kind"] not in _ENTITY_KINDS:
            return "kind: value is not in the closed set"
        if (
            normalized.get("producing_build_action") is not None
            and not str(normalized["producing_build_action"]).startswith("asr:build_action:")
        ):
            return "producing_build_action requires a build_action identity"
    return None


__all__ = ["AuthorityDenied", "Authorized", "CAPABILITY_SCHEMA", "CellCapability", "EXPAND_SCHEMA", "EXPAND_TOOL",
           "GRAPH_ROW_KINDS", "IN_PROCESS_TOOLS", "LOCATOR_TOOLS", "NAVIGATION_TOOLS", "READ_SOURCE_SCHEMA",
           "READ_SOURCE_TOOL", "SCANNER_BLIND_FORBIDDEN_INDEXES", "SCANNER_BLIND_FORBIDDEN_TOOLS", "TOOL_INDEXES", "TOOL_OBSERVATION_PREFIX", "TOOL_SCHEMAS",
           "normalize_request", "tool_has_granted_index"]


def share_entity_sets(rows: Iterable[Mapping[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    """Capability records with ``entities_sha256`` in place of ``entities``, and each different set once.

    The cells of one package have the same grant, and a grant can hold thousands of IDs.
    ``with_entities`` restores a record.
    """
    digests: dict[tuple[str, ...], str] = {}
    shared = []
    for row in rows:
        if "entities" not in row:
            shared.append(dict(row))
            continue
        entities = tuple(row["entities"])
        if entities not in digests:
            digests[entities] = sha256_hex(list(entities))
        shared.append({**{key: value for key, value in row.items() if key != "entities"},
                       "entities_sha256": digests[entities]})
    return shared, {digest: list(entities) for entities, digest in digests.items()}


def with_entities(row: Mapping[str, Any], entity_sets: Mapping[str, Iterable[str]]) -> dict[str, Any]:
    """The capability record as it was before ``share_entity_sets``; a record with its own IDs is unchanged."""
    record = dict(row)
    digest = record.pop("entities_sha256", None)
    if digest is not None:
        if digest not in entity_sets:
            raise IntegrityError("capability record names an entity set that its document does not hold")
        record["entities"] = list(entity_sets[digest])
    return record
