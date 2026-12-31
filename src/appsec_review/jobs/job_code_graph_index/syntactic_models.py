"""Deterministic C/C++ and Python syntactic/AST model supplement for ``job_code_graph_index``.

Synthesizes schema-valid ``appsec-review/graph-fact/1`` ``entry_point``, ``sink_site``, and
``dataflow_path`` facts (plus enclosing ``symbol`` entities and ``CONTAINS`` / ``FLOWS_TO``
relations) over SHA-256-verified accepted source bytes when CodeQL's built-in library models omit
header-only C++ HTTP servers/clients (``httplib``, Crow, Boost.Beast, Pistache, Drogon), raw UDP
socket dispatchers (``recvfrom`` / ``recvmsg`` / ``recv`` / ``receive_from``), weak crypto/PRNG/MAC
primitives, narrowing 32-bit integer multiplications feeding allocation/copy sizes, or Python
stdlib ``BaseHTTPRequestHandler`` ``do_*`` methods.
"""
from __future__ import annotations

import ast
from bisect import bisect_right
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import PurePosixPath
import hashlib
import re
from typing import Any

from appsec_review.graph.contract import (
    AUTHORITY,
    CROSS_CHECK_RULE,
    GRAPH_FACT_SCHEMA,
    Coverage,
    CrossCheckState,
    Family,
    GraphFact,
    GraphSettings,
    Producer,
    SinkClass,
    SourceClass,
    admissibility,
    fact_identity,
    validate_payload,
)
from appsec_review.graph.catalog import LANGUAGE_ALIASES
from appsec_review.graph.crosscheck import SourceFile
from appsec_review.graph.normalize import CoverageRow
from appsec_review.jobs.job_code_graph_index.build_membership import (
    COMPILED,
    NOT_COMPILED,
    NOT_COMPILED_GAP,
    file_membership,
    membership_gaps,
)
from appsec_review.process_launch import PROCESS_LAUNCHES, launch_family
from appsec_review.python_source import parse_python
from appsec_review.retrieval.model import (
    EntityKind,
    EntityRecord,
    LogicalIdentity,
    RelationKind,
    RelationRecord,
    SourceLocation,
    canonical_json,
)
from appsec_review.review.dispositions import FIRST_PARTY, SourceDispositions
from appsec_review.sql_execution import SQL_TEXT, is_sql_execution, query_position

SYNTACTIC_MODELS_RULE = "graph-syntactic-models/1"
METHOD_SYNTACTIC_MODEL = "tree-sitter-model-exact"

_CPP_SUFFIXES = frozenset({".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".ipp", ".inl"})
_PY_SUFFIXES = frozenset({".py", ".pyw"})

_HTTP_ROUTE_METHODS = frozenset({"Get", "Post", "Put", "Delete", "Patch", "Options", "get", "post", "put", "del", "patch"})
_HTTP_CLIENT_METHODS = frozenset({"Get", "Post", "Put", "Delete", "Patch", "Head", "Options"})
_CROW_MACROS = frozenset({"CROW_ROUTE", "CROW_BP_ROUTE", "CROW_WEBSOCKET_ROUTE"})
_UDP_FREE_FUNCS = frozenset({"recvfrom", "recvmsg", "recvmmsg", "recv"})
_UDP_MEMBER_FUNCS = frozenset({"receive_from", "async_receive_from", "receive", "async_receive"})

_CLIENT_TYPE_RE = re.compile(
    r"(?:^|::|\b)(?:httplib::)?(?:SSLClient|HttpsClient|HttpClient|Client)\b"
)
# A target may define any of these names itself: an unqualified one counts only in a file that names its framework.
_HTTP_FRAMEWORK_RE = re.compile(rb"\b(?:httplib|crow|uWS|drogon|restinio|[Pp]istache|beast)\b")
_SERVER_TYPE = (
    r"(?<![\w:])(?:::)?(?:(?P<qualified>(?:httplib|crow|uWS|drogon|restinio|Pistache)::(?:\w+::)*"
    r"(?:SSLServer|Server|SimpleApp|SSLApp|App|Router|HttpAppFramework)|(?:\w+::)*Https?Server)"
    r"|SSLServer|Server|SimpleApp|SSLApp|App|Router|HttpAppFramework)\b"
)
_SERVER_TYPE_RE = re.compile(_SERVER_TYPE)
_SERVER_DECL_RE = re.compile(_SERVER_TYPE + r"[\s>*&]+(?P<name>[A-Za-z_]\w*)\s*[;=({,)]")
_SERVER_CONSTRUCTION_RE = re.compile(
    r"(?P<name>[A-Za-z_]\w*)\s*=\s*(?:new\s+|(?:std::)?make_(?:unique|shared)\s*<\s*)?" + _SERVER_TYPE + r"\s*[>({]")
_ROUTE_REQUEST_PARAM_RE = re.compile(
    r"(?<![\w:])(?:::)?(?P<qualified>httplib::Request|crow::request|uWS::HttpRequest)\b|(?<![\w:])Request\b")
_CLIENT_VAR_RE = re.compile(
    r"^(?:http_?cli(?:ent)?|https_?cli(?:ent)?|ssl_?cli(?:ent)?|cli|client)_?$",
    re.IGNORECASE,
)
_STANDALONE_HTTP_PARAM_RE = re.compile(
    r"(?<![\w:])(?:::)?(?:(?P<qualified>(?:boost::)?beast::http::request|Pistache::(?:Rest|Http)::Request"
    r"|drogon::HttpRequestPtr)|(?P<beast>http::request)|(?P<pistache>(?:Rest|Http)::Request)"
    r"|(?P<drogon>HttpRequestPtr))\b"
)
_RESPONSE_PARAM_RE = re.compile(
    r"\b(?:Response|ResponseWriter|response|res|resp|writer)\b"
)

# Any program can have a ``Client``. These are HTTP clients also in a file that names no HTTP library.
_HTTP_CLIENT_TYPE_RE = re.compile(r"\b(?:httplib::(?:SSL)?Client|SSLClient|Https?Client)\b")
_HTTP_CLIENT_VAR_RE = re.compile(r"^(?:https?|ssl)_?cli(?:ent)?_?$", re.IGNORECASE)

_MAC_IDENT_RE = re.compile(
    r"(?:^|_)(?:hmac|mac|sig|signature|digest|auth_tag|expected_mac|computed_mac|"
    r"expected_sig|computed_sig|expected_digest|computed_digest|pkt_mac|token_mac)(?:$|_)",
    re.IGNORECASE,
)
_SAFE_MEMCMP_FUNCS = frozenset({
    "CRYPTO_memcmp",
    "sodium_memcmp",
    "timingsafe_bcmp",
    "timingsafe_memcmp",
    "ConstantTimeCompare",
})

_CPP_WEAK_CRYPTO_FUNCS: Mapping[str, tuple[str, str]] = {
    "EVP_md5": ("CWE-328", "cpp.sink.crypto.evp_md5"),
    "EVP_md4": ("CWE-328", "cpp.sink.crypto.evp_md4"),
    "EVP_mdc2": ("CWE-328", "cpp.sink.crypto.evp_mdc2"),
    "EVP_sha1": ("CWE-328", "cpp.sink.crypto.evp_sha1"),
    "EVP_rc4": ("CWE-327", "cpp.sink.crypto.evp_rc4"),
    "EVP_rc2_cbc": ("CWE-327", "cpp.sink.crypto.evp_rc2"),
    "EVP_des_ecb": ("CWE-327", "cpp.sink.crypto.evp_des"),
    "EVP_des_cbc": ("CWE-327", "cpp.sink.crypto.evp_des"),
    "EVP_des_ede": ("CWE-327", "cpp.sink.crypto.evp_des"),
    "EVP_des_ede3": ("CWE-327", "cpp.sink.crypto.evp_des"),
    "EVP_des_ede3_cbc": ("CWE-327", "cpp.sink.crypto.evp_des"),
    "EVP_bf_cbc": ("CWE-327", "cpp.sink.crypto.evp_bf"),
    "MD5": ("CWE-328", "cpp.sink.crypto.md5"),
    "MD5_Init": ("CWE-328", "cpp.sink.crypto.md5"),
    "MD5_Update": ("CWE-328", "cpp.sink.crypto.md5"),
    "MD5_Final": ("CWE-328", "cpp.sink.crypto.md5"),
    "SHA1": ("CWE-328", "cpp.sink.crypto.sha1"),
    "SHA1_Init": ("CWE-328", "cpp.sink.crypto.sha1"),
    "SHA1_Update": ("CWE-328", "cpp.sink.crypto.sha1"),
    "SHA1_Final": ("CWE-328", "cpp.sink.crypto.sha1"),
    "RC4": ("CWE-327", "cpp.sink.crypto.rc4"),
    "RC4_set_key": ("CWE-327", "cpp.sink.crypto.rc4"),
    "DES_set_key": ("CWE-327", "cpp.sink.crypto.des"),
    "DES_set_key_checked": ("CWE-327", "cpp.sink.crypto.des"),
    "DES_set_key_unchecked": ("CWE-327", "cpp.sink.crypto.des"),
    "DES_ecb_encrypt": ("CWE-327", "cpp.sink.crypto.des"),
    "DES_ncbc_encrypt": ("CWE-327", "cpp.sink.crypto.des"),
    "DES_cbc_encrypt": ("CWE-327", "cpp.sink.crypto.des"),
    "DES_ede3_cbc_encrypt": ("CWE-327", "cpp.sink.crypto.des"),
    "rand": ("CWE-338", "cpp.sink.prng.rand"),
    "rand_r": ("CWE-338", "cpp.sink.prng.rand_r"),
    "srand": ("CWE-338", "cpp.sink.prng.srand"),
    "random": ("CWE-338", "cpp.sink.prng.random"),
    "srandom": ("CWE-338", "cpp.sink.prng.srandom"),
    "mt19937": ("CWE-338", "cpp.sink.prng.mt19937"),
    "mt19937_64": ("CWE-338", "cpp.sink.prng.mt19937_64"),
    "default_random_engine": ("CWE-338", "cpp.sink.prng.default_random_engine"),
    "minstd_rand": ("CWE-338", "cpp.sink.prng.minstd_rand"),
}

_CPP_PRNG_TYPES = frozenset({"mt19937", "mt19937_64", "default_random_engine", "minstd_rand"})

_CPP_MEMORY_SINKS: Mapping[str, tuple[int, str, str, tuple[int, ...]]] = {
    "strcpy": (1, "CWE-120", "cpp.sink.api.strcpy", (1,)),
    "wcscpy": (1, "CWE-120", "cpp.sink.api.wcscpy", (1,)),
    "strcat": (1, "CWE-120", "cpp.sink.api.strcat", (1,)),
    "wcscat": (1, "CWE-120", "cpp.sink.api.wcscat", (1,)),
    "gets": (0, "CWE-120", "cpp.sink.api.gets", (0,)),
    "sprintf": (1, "CWE-120", "cpp.sink.api.sprintf", (1, 2, 3, 4)),
    "vsprintf": (1, "CWE-120", "cpp.sink.api.vsprintf", (1, 2)),
    "memcpy": (2, "CWE-805", "cpp.sink.api.memcpy", (1, 2)),
    "wmemcpy": (2, "CWE-805", "cpp.sink.api.wmemcpy", (1, 2)),
    "memmove": (2, "CWE-805", "cpp.sink.api.memmove", (1, 2)),
    "wmemmove": (2, "CWE-805", "cpp.sink.api.wmemmove", (1, 2)),
    "strncpy": (2, "CWE-805", "cpp.sink.api.strncpy", (1, 2)),
    "strncat": (2, "CWE-805", "cpp.sink.api.strncat", (1, 2)),
    "bcopy": (2, "CWE-805", "cpp.sink.api.bcopy", (0, 2)),
}

_CPP_EXEC_SINKS: Mapping[str, tuple[int, str]] = {
    name: (position, f"cpp.sink.api.{launch_family(name)}") for name, position in PROCESS_LAUNCHES.items()
}

_CPP_32BIT_TYPE_RE = re.compile(
    r"^(?:const\s+|volatile\s+)*(?:u?int32_t|u?int16_t|u?int8_t|unsigned(?:\s+int|\s+short|\s+char)?|"
    r"signed(?:\s+int|\s+short|\s+char)?|int|short)$"
)
_CPP_64BIT_CAST_RE = re.compile(r"\b(?:size_t|ssize_t|uint64_t|int64_t|uintptr_t|ptrdiff_t|sizeof)\b")
_ALLOC_OR_SIZE_SINKS: Mapping[str, int] = {
    "malloc": 0,
    "realloc": 1,
    "alloca": 0,
    "calloc": 0,
    "memcpy": 2,
    "memmove": 2,
    "strncpy": 2,
    "strncat": 2,
    "snprintf": 1,
    "resize": 0,
    "reserve": 0,
}

_CPP_CONTROL_KEYWORDS = frozenset({
    "if", "else", "for", "while", "do", "switch", "case", "default", "catch", "try",
    "return", "co_return", "co_yield", "co_await", "throw", "sizeof", "alignof",
    "decltype", "static_assert", "typeid", "noexcept", "new", "delete",
})
_CPP_TYPE_KEYWORDS = frozenset({
    "void", "bool", "char", "short", "int", "long", "float", "double",
    "signed", "unsigned", "wchar_t", "char8_t", "char16_t", "char32_t",
})
_CPP_QUAL_ONLY = frozenset({"const", "volatile", "struct", "class", "enum", "typename", "constexpr", "register"})

_CPP_TOKEN_RE = re.compile(
    rb"""
    (?P<WS>\s+)
    |(?P<LINE_COMMENT>//[^\n]*)
    |(?P<BLOCK_COMMENT>/\*[\s\S]*?\*/)
    |(?P<PREPROC>^[ \t]*\#(?:\\[\r\n]+|[^\n])*)
    |(?P<RAW_STR>(?:u8|u|U|L)?R"(?P<RDELIM>[^()\\\s]{0,16})\([\s\S]*?\)(?P=RDELIM)")
    |(?P<STR>(?:u8|u|U|L)?"(?:\\[\s\S]|[^"\\\n])*")
    |(?P<CHR>(?:u8|u|U|L)?'(?:\\[\s\S]|[^'\\\n])*')
    |(?P<NUM>(?:0[xX][0-9a-fA-F']+|0[bB][01']+|[0-9][0-9']*(?:\.[0-9']+)?(?:[eE][+-]?[0-9']+)?)[uUlLfFzZ]*)
    |(?P<IDENT>[A-Za-z_][A-Za-z0-9_]*)
    |(?P<OP>::|->\*|->|==|!=|<=|>=|&&|\|\||<<=|>>=|<<|>>|\+=|-=|\*=|/=|%=|&=|\|=|\^=|\+\+|--)
    |(?P<PUNCT>[{}()\[\];,.*&=<>\+\-/%!~\^|?:])
    """,
    re.VERBOSE | re.MULTILINE,
)

_PY_HTTP_METHODS = frozenset({"do_GET", "do_POST", "do_PUT", "do_DELETE", "do_PATCH", "do_HEAD", "do_OPTIONS"})
_PY_WEAK_HASHES = frozenset({"md5", "sha1", "md4", "ripemd160"})
_PY_HTTP_VERBS = frozenset({"get", "post", "put", "delete", "patch", "head", "options", "request"})


@dataclass(frozen=True, slots=True)
class SyntacticModelResult:
    facts: tuple[GraphFact, ...]
    symbols: tuple[EntityRecord, ...]
    relations: tuple[RelationRecord, ...]
    coverage: tuple[CoverageRow, ...] = ()
    summary: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class _Tok:
    kind: str
    text: str
    start_byte: int
    end_byte: int


@dataclass(frozen=True, slots=True)
class _StepSpec:
    location: SourceLocation
    role: str
    symbol: str | None
    display: str


@dataclass(frozen=True, slots=True)
class _TaintFlow:
    entry: GraphFact
    steps: tuple[_StepSpec, ...]
    call_depth: int = 0


def _canonical_language(scope_language: str | None, path: str) -> str:
    suffix = PurePosixPath(path).suffix.lower()
    if suffix in _CPP_SUFFIXES:
        return "cpp"
    if suffix in _PY_SUFFIXES:
        return "python"
    lang = str(scope_language or "").strip().lower()
    if lang in {"c", "c++", "cpp", "c/c++", "cxx"}:
        return "cpp"
    if lang in {"python", "py"}:
        return "python"
    return ""


def _byte_to_line_col(source: SourceFile, offset: int) -> tuple[int, int]:
    clamped = max(0, min(offset, source.size))
    line_idx = max(0, bisect_right(source.line_starts, clamped) - 1)
    line_start = source.line_starts[line_idx]
    prefix = source.data[line_start:clamped].decode("utf-8", errors="surrogateescape")
    col = 1 + sum(2 if ord(ch) > 0xFFFF else 1 for ch in prefix)
    return line_idx + 1, col


def _span_location(
    source: SourceFile,
    path: str,
    target_snapshot: str,
    start_byte: int,
    end_byte: int,
) -> SourceLocation:
    s_byte = max(0, min(int(start_byte), source.size))
    e_byte = max(s_byte, min(int(end_byte), source.size))
    while e_byte > s_byte and source.data[e_byte - 1] in (10, 13):
        e_byte -= 1
    if e_byte == s_byte and s_byte < source.size and source.data[s_byte] not in (10, 13):
        e_byte = s_byte + 1
    s_line, s_col = _byte_to_line_col(source, s_byte)
    e_line, e_col = _byte_to_line_col(source, e_byte)
    return SourceLocation(
        target_snapshot=target_snapshot,
        path=path,
        file_sha256=source.sha256,
        start_byte=s_byte,
        end_byte=e_byte,
        start_line=s_line,
        end_line=max(s_line, e_line),
        start_column=s_col,
        end_column=max(1, e_col),
        producer_location={},
        mapping_method=METHOD_SYNTACTIC_MODEL,
        confidence=1.0,
        ambiguous=False,
    )


def _slice_text(source: SourceFile, start_byte: int, end_byte: int, limit: int = 200) -> str:
    raw = source.data[max(0, start_byte):max(0, end_byte)].decode("utf-8", errors="replace")
    collapsed = " ".join(raw.split())
    return collapsed[:limit]


class _FactCollector:
    """Collect deduplicated symbols, graph-fact/1 facts, and relations for one scope."""

    def __init__(
        self,
        *,
        scope: Mapping[str, Any],
        target_snapshot: str,
        settings: GraphSettings,
        catalog_version: str | None,
        tool_version: str,
        upstream: Sequence[Mapping[str, str]],
        existing_facts: Sequence[GraphFact] = (),
        existing_symbols: Sequence[EntityRecord] = (),
        existing_relations: Sequence[RelationRecord] = (),
    ) -> None:
        self.scope_id = str(scope["scope_id"])
        self.scope_block = {
            "scope_id": self.scope_id,
            "language": scope.get("language"),
            "build_unit_id": scope.get("build_unit_id"),
            "component_id": scope.get("component_id"),
        }
        # Set per file in a native scope; None keeps the scope's own block and state.
        self.membership: str | None = None
        self.compiled_unit: str | None = None
        self.snapshot = target_snapshot
        self.settings = settings
        self.producer_block = {
            "name": Producer.TREE_SITTER.value,
            "tool_version": str(tool_version or "builtin"),
            "export_pack_sha256": None,
            "catalog_version": catalog_version,
            "rule_version": SYNTACTIC_MODELS_RULE,
        }
        dedup_up = {
            canonical_json({"index": str(u["index"]), "shard_id": str(u["shard_id"]), "sha256": str(u["sha256"])}): {
                "index": str(u["index"]),
                "shard_id": str(u["shard_id"]),
                "sha256": str(u["sha256"]),
            }
            for u in upstream
        }
        self.base_upstream = [dedup_up[k] for k in sorted(dedup_up)]

        self.facts_by_id: dict[str, GraphFact] = {f.identity.value: f for f in existing_facts}
        self.symbols_by_id: dict[str, EntityRecord] = {s.identity.value: s for s in existing_symbols}
        self.relations_by_id: dict[str, RelationRecord] = {r.relation_id: r for r in existing_relations}
        self.added_counts: dict[str, int] = defaultdict(int)

        self._existing_sinks: dict[tuple[str, str], list[GraphFact]] = defaultdict(list)
        self._existing_entries: dict[tuple[str, str], list[GraphFact]] = defaultdict(list)
        self._existing_paths: set[tuple[str, str]] = set()
        self._guards_by_sink: dict[str, list[str]] = defaultdict(list)
        self._symbols_by_path: dict[str, list[EntityRecord]] = defaultdict(list)

        for sym in existing_symbols:
            if sym.location is not None:
                self._symbols_by_path[sym.location.path].append(sym)
        for rel in existing_relations:
            if rel.kind is RelationKind.GUARDS:
                self._guards_by_sink[rel.target_id].append(rel.source_id)
        for fact in existing_facts:
            loc = fact.location
            res = fact.payload.get("result") or {}
            if fact.family is Family.SINK_SITE and loc is not None:
                self._existing_sinks[(loc.path, str(res.get("sink_class") or ""))].append(fact)
            elif fact.family is Family.ENTRY_POINT and loc is not None:
                self._existing_entries[(loc.path, str(res.get("source_class") or ""))].append(fact)
            elif fact.family is Family.DATAFLOW_PATH:
                ep = str((res.get("source") or {}).get("entry_point") or "")
                sk = str((res.get("sink") or {}).get("sink_site") or "")
                if ep and sk:
                    self._existing_paths.add((ep, sk))

    def _upstream_for(self, source: SourceFile, path: str) -> list[dict[str, str]]:
        if self.base_upstream:
            return list(self.base_upstream)
        return [{"index": "source", "shard_id": f"{self.scope_id}:{path}"[:128], "sha256": source.sha256}]

    def _scope_for_file(self) -> dict[str, Any]:
        block = dict(self.scope_block)
        if self.membership == COMPILED:
            block["build_unit_id"] = self.compiled_unit or block["build_unit_id"]
        elif self.membership == NOT_COMPILED:
            block["build_unit_id"] = None
        return block

    def _make_payload(
        self,
        family: Family,
        result: Mapping[str, Any],
        upstream: list[dict[str, str]],
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema": GRAPH_FACT_SCHEMA,
            "family": family.value,
            "producer": dict(self.producer_block),
            "scope": self._scope_for_file(),
            "exact": True,
            "coverage_status": Coverage.COMPLETE.value,
            "gaps": [],
            "cross_check": {
                "rule": CROSS_CHECK_RULE,
                "state": CrossCheckState.AGREE.value,
                "producers": [
                    {
                        "name": Producer.TREE_SITTER.value,
                        "state": CrossCheckState.AGREE.value,
                        "method": METHOD_SYNTACTIC_MODEL,
                    }
                ],
            },
            "result": dict(result),
            "upstream": upstream,
            "authority": AUTHORITY,
        }
        if self.membership is not None:
            payload["cross_check"].update(state=CrossCheckState.NOT_COVERED.value, producers=[])
            payload["result"]["build_membership"] = self.membership
        if self.membership == NOT_COMPILED:
            payload.update(coverage_status=Coverage.PARTIAL.value, gaps=[NOT_COMPILED_GAP])
        payload["admissibility"] = admissibility(payload)
        validate_payload(payload)
        return payload

    def add_relation(self, kind: RelationKind, source_id: str, target_id: str, **payload: Any) -> None:
        rel = RelationRecord(
            kind=kind,
            source_id=source_id,
            target_id=target_id,
            exact=True,
            confidence=1.0,
            ambiguity=None,
            payload={"rule": SYNTACTIC_MODELS_RULE, **payload},
        )
        self.relations_by_id.setdefault(rel.relation_id, rel)

    def ensure_symbol(
        self,
        *,
        source: SourceFile,
        path: str,
        name: str,
        qualified_name: str,
        name_start_byte: int,
        name_end_byte: int,
    ) -> str:
        loc = _span_location(source, path, self.snapshot, name_start_byte, name_end_byte)
        for existing in self._symbols_by_path.get(path, ()):
            eloc = existing.location
            if eloc is None:
                continue
            if eloc.start_byte == loc.start_byte and eloc.end_byte == loc.end_byte:
                return existing.identity.value
            if eloc.start_line == loc.start_line and existing.name.rsplit("::", 1)[-1] == name.rsplit("::", 1)[-1]:
                return existing.identity.value
        identity = LogicalIdentity.derive(
            EntityKind.SYMBOL,
            self.snapshot,
            {
                "producer": Producer.TREE_SITTER.value,
                "scope_id": self.scope_id,
                "qualified_name": qualified_name,
                "export_path": path,
                "line": loc.start_line,
                "column": loc.start_column,
            },
        )
        if identity.value not in self.symbols_by_id:
            record = EntityRecord(
                identity=identity,
                native_id=qualified_name[:256],
                name=name[:256],
                text=f"function {qualified_name}"[:512],
                payload={
                    "producer": Producer.TREE_SITTER.value,
                    "rule_version": SYNTACTIC_MODELS_RULE,
                    "scope": self._scope_for_file(),
                    "kind": "function",
                    "qualified_name": qualified_name[:256],
                    "exact": True,
                    "mapping_method": METHOD_SYNTACTIC_MODEL,
                    "gaps": [],
                },
                location=loc,
            )
            self.symbols_by_id[identity.value] = record
            self._symbols_by_path[path].append(record)
            self.added_counts["symbol"] += 1
        return identity.value

    def ensure_entry_point(
        self,
        *,
        source: SourceFile,
        path: str,
        start_byte: int,
        end_byte: int,
        source_class: SourceClass,
        display: str,
        node_kind: str,
        api_name: str | None,
        index: int,
        fn_symbol: str,
        fn_display: str,
        catalog_rule: str,
        model_name: str,
        source_type: str = "remote",
    ) -> GraphFact:
        loc = _span_location(source, path, self.snapshot, start_byte, end_byte)
        for existing in self._existing_entries.get((path, source_class.value), ()):
            eloc = existing.location
            if eloc is None:
                continue
            if max(eloc.start_byte, loc.start_byte) <= min(eloc.end_byte, loc.end_byte) or (
                eloc.start_line <= loc.end_line and loc.start_line <= eloc.end_line
            ):
                return existing
        native = {
            "scope_id": self.scope_id,
            "path": path,
            "start_byte": loc.start_byte,
            "end_byte": loc.end_byte,
            "source_class": source_class.value,
        }
        identity = fact_identity(Family.ENTRY_POINT, self.snapshot, native)
        if identity.value in self.facts_by_id:
            return self.facts_by_id[identity.value]
        result = {
            "source_class": source_class.value,
            "api_or_parameter": {
                "display": display[:200],
                "node_kind": node_kind,
                "api": api_name,
                "index": index,
            },
            "enclosing_function": {"symbol": fn_symbol, "display": fn_display[:200]},
            "exposure": {"basis": "catalog-api", "contract_id": None},
            "catalog_rule": catalog_rule,
            "model": model_name,
            "source_type": source_type,
        }
        payload = self._make_payload(Family.ENTRY_POINT, result, self._upstream_for(source, path))
        fact = GraphFact(identity, f"{display[:200]} [{source_class.value}]"[:256], payload, loc)
        self.facts_by_id[identity.value] = fact
        self._existing_entries[(path, source_class.value)].append(fact)
        self.added_counts[Family.ENTRY_POINT.value] += 1
        self.add_relation(RelationKind.CONTAINS, fn_symbol, identity.value)
        return fact

    def ensure_sink_site(
        self,
        *,
        source: SourceFile,
        path: str,
        start_byte: int,
        end_byte: int,
        operand_start_byte: int,
        operand_end_byte: int,
        sink_class: SinkClass,
        cwe_family: str,
        api_display: str,
        sink_display: str,
        argument_index: int | None,
        fn_symbol: str,
        fn_display: str,
        catalog_rule: str,
        model_name: str,
        declared_in: str | None = None,
    ) -> GraphFact:
        loc = _span_location(source, path, self.snapshot, start_byte, end_byte)
        for existing in self._existing_sinks.get((path, sink_class.value), ()):
            eloc = existing.location
            if eloc is None:
                continue
            if max(eloc.start_byte, loc.start_byte) <= min(eloc.end_byte, loc.end_byte) or (
                eloc.start_line <= loc.end_line and loc.start_line <= eloc.end_line
            ):
                return existing
        native_arg = -1 if argument_index is None else int(argument_index)
        native = {
            "scope_id": self.scope_id,
            "path": path,
            "start_byte": loc.start_byte,
            "end_byte": loc.end_byte,
            "sink_class": sink_class.value,
            "argument_index": native_arg,
        }
        identity = fact_identity(Family.SINK_SITE, self.snapshot, native)
        if identity.value in self.facts_by_id:
            return self.facts_by_id[identity.value]
        op_loc = _span_location(source, path, self.snapshot, operand_start_byte, operand_end_byte)
        result = {
            "sink_class": sink_class.value,
            "cwe_family": cwe_family,
            "api": {"display": api_display[:200], "declared_in": declared_in},
            "argument_index": argument_index,
            "display": sink_display[:200],
            "operand": {"location": asdict(op_loc), "exact": True},
            "enclosing_function": {"symbol": fn_symbol, "display": fn_display[:200]},
            "dominating_sanitizer_count": 0,
            "catalog_rule": catalog_rule,
            "model": model_name,
            "models": [model_name],
        }
        payload = self._make_payload(Family.SINK_SITE, result, self._upstream_for(source, path))
        fact = GraphFact(identity, f"{api_display[:200]} [{sink_class.value}]"[:256], payload, loc)
        self.facts_by_id[identity.value] = fact
        self._existing_sinks[(path, sink_class.value)].append(fact)
        self.added_counts[Family.SINK_SITE.value] += 1
        self.add_relation(RelationKind.CONTAINS, fn_symbol, identity.value)
        return fact

    def ensure_dataflow_path(
        self,
        *,
        source: SourceFile,
        path: str,
        flow: _TaintFlow,
        sink_fact: GraphFact,
        sink_step: _StepSpec,
    ) -> GraphFact | None:
        entry_fact = flow.entry
        pair = (entry_fact.identity.value, sink_fact.identity.value)
        if pair in self._existing_paths:
            return None
        raw_steps = [*flow.steps, sink_step]
        if len(raw_steps) < 2:
            return None
        limit = self.settings.max_path_steps
        if len(raw_steps) > limit:
            raw_steps = [*raw_steps[: limit - 1], raw_steps[-1]] if limit > 1 else [raw_steps[-1]]
        rendered = [
            {
                "n": idx,
                "location": asdict(st.location),
                "role": "source" if idx == 0 else ("sink" if idx == len(raw_steps) - 1 else st.role),
                "symbol": st.symbol,
                "display": st.display[:200],
            }
            for idx, st in enumerate(raw_steps)
        ]
        step_hash = hashlib.sha256(
            canonical_json(
                [
                    [item["location"]["path"], item["location"]["start_byte"], item["location"]["end_byte"]]
                    for item in rendered
                ]
            )
        ).hexdigest()
        native = {
            "scope_id": self.scope_id,
            "source_identity": entry_fact.identity.value,
            "sink_identity": sink_fact.identity.value,
            "step_locations_sha256": step_hash,
        }
        identity = fact_identity(Family.DATAFLOW_PATH, self.snapshot, native)
        if identity.value in self.facts_by_id:
            return self.facts_by_id[identity.value]
        entry_res = entry_fact.payload["result"]
        sink_res = sink_fact.payload["result"]
        result = {
            "source": {
                "entry_point": entry_fact.identity.value,
                "source_class": entry_res["source_class"],
            },
            "sink": {
                "sink_site": sink_fact.identity.value,
                "sink_class": sink_res["sink_class"],
                "cwe_family": sink_res.get("cwe_family"),
            },
            "steps": rendered,
            "hop_count": len(rendered) - 1,
            "call_depth": flow.call_depth,
            "guards": sorted(set(self._guards_by_sink.get(sink_fact.identity.value, ()))),
            "sanitizers": [],
            "truncated_steps": False,
            "selection": "shortest-k",
            "rank": 0,
        }
        payload = self._make_payload(Family.DATAFLOW_PATH, result, self._upstream_for(source, path))
        source_display = rendered[0]["display"] or entry_fact.name
        fact = GraphFact(
            identity,
            f"{source_display} -> {sink_fact.name}"[:256],
            payload,
            sink_fact.location,
        )
        self.facts_by_id[identity.value] = fact
        self._existing_paths.add(pair)
        self.added_counts[Family.DATAFLOW_PATH.value] += 1
        self.add_relation(
            RelationKind.FLOWS_TO,
            entry_fact.identity.value,
            sink_fact.identity.value,
            path_id=identity.value,
            path_ids=[identity.value],
        )
        return fact


# ---------------------------------------------------------------------------
# C / C++ structural lexer, callable / lambda extractor, and taint analyzer
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _CppParam:
    type_text: str
    name: str
    start_byte: int
    end_byte: int


@dataclass(slots=True)
class _CppUnit:
    unit_id: str
    name: str
    qualified_name: str
    name_start_byte: int
    name_end_byte: int
    params: list[_CppParam]
    body_start_idx: int
    body_end_idx: int
    lbrace_idx: int
    rbrace_idx: int
    is_lambda: bool = False
    capture_start_idx: int | None = None
    enclosing_unit_id: str | None = None
    nested_lambda_ranges: list[tuple[int, int]] = field(default_factory=list)
    symbol_id: str = ""


@dataclass(slots=True)
class _CppCall:
    idx: int
    lparen_idx: int
    rparen_idx: int
    receiver_text: str
    receiver_root: str
    method_or_func: str
    qualified_callee: str
    is_member: bool
    start_byte: int
    end_byte: int
    args: list[tuple[int, int]]


def _tokenize_cpp(data: bytes) -> tuple[list[_Tok], dict[int, int], dict[int, int]]:
    tokens: list[_Tok] = []
    for match in _CPP_TOKEN_RE.finditer(data):
        kind = match.lastgroup
        if kind in {"WS", "LINE_COMMENT", "BLOCK_COMMENT", "PREPROC", None}:
            continue
        raw = match.group(0).decode("utf-8", errors="replace")
        tokens.append(_Tok(kind, raw, match.start(), match.end()))
    match_open: dict[int, int] = {}
    match_close: dict[int, int] = {}
    stacks: dict[str, list[int]] = {"(": [], "[": [], "{": []}
    pairs = {")": "(", "]": "[", "}": "{"}
    for idx, tok in enumerate(tokens):
        if tok.text in stacks:
            stacks[tok.text].append(idx)
        elif tok.text in pairs:
            opener = pairs[tok.text]
            if stacks[opener]:
                open_idx = stacks[opener].pop()
                match_open[open_idx] = idx
                match_close[idx] = open_idx
    return tokens, match_open, match_close


def _split_top_level_commas(
    tokens: Sequence[_Tok],
    start_idx: int,
    end_idx: int,
    match_open: Mapping[int, int],
    *,
    track_angles: bool = False,
) -> list[tuple[int, int]]:
    if start_idx >= end_idx:
        return []
    parts: list[tuple[int, int]] = []
    seg_start = start_idx
    angle_depth = 0
    idx = start_idx
    while idx < end_idx:
        tok = tokens[idx]
        if idx in match_open and match_open[idx] < end_idx:
            idx = match_open[idx] + 1
            continue
        if track_angles:
            if tok.text == "<" and idx > start_idx and tokens[idx - 1].kind == "IDENT":
                angle_depth += 1
            elif tok.text == ">" and angle_depth > 0:
                angle_depth -= 1
            elif tok.text == ">>" and angle_depth >= 2:
                angle_depth -= 2
            elif tok.text in {";", "&&", "||"}:
                angle_depth = 0
        if tok.text == "," and angle_depth == 0:
            if seg_start < idx:
                parts.append((seg_start, idx))
            else:
                parts.append((idx, idx))
            seg_start = idx + 1
        idx += 1
    if seg_start < end_idx:
        parts.append((seg_start, end_idx))
    return parts


def _parse_cpp_params(
    tokens: Sequence[_Tok],
    lparen_idx: int,
    rparen_idx: int,
    match_open: Mapping[int, int],
    match_close: Mapping[int, int],
) -> list[_CppParam]:
    params: list[_CppParam] = []
    for p_start, p_end in _split_top_level_commas(tokens, lparen_idx + 1, rparen_idx, match_open, track_angles=True):
        if p_start >= p_end:
            continue
        eq_idx = p_end
        k = p_start
        while k < p_end:
            if k in match_open and match_open[k] < p_end:
                k = match_open[k] + 1
                continue
            if tokens[k].text == "=":
                eq_idx = k
                break
            k += 1
        sub_end = eq_idx
        while sub_end > p_start and tokens[sub_end - 1].text == "]" and (sub_end - 1) in match_close:
            open_b = match_close[sub_end - 1]
            if open_b <= p_start:
                break
            sub_end = open_b
        if sub_end <= p_start:
            continue
        last = tokens[sub_end - 1]
        if last.kind != "IDENT" or last.text in _CPP_TYPE_KEYWORDS or last.text in _CPP_QUAL_ONLY:
            continue
        prefix_toks = tokens[p_start : sub_end - 1]
        if not prefix_toks or all(t.text in _CPP_QUAL_ONLY for t in prefix_toks):
            continue
        type_text = re.sub(r"\s*::\s*", "::", " ".join(t.text for t in prefix_toks))
        params.append(
            _CppParam(
                type_text=type_text,
                name=last.text,
                start_byte=tokens[p_start].start_byte,
                end_byte=tokens[p_end - 1].end_byte,
            )
        )
    return params


def _try_parse_lambda(
    tokens: Sequence[_Tok],
    idx: int,
    bound_end: int,
    match_open: Mapping[int, int],
    match_close: Mapping[int, int],
) -> tuple[list[_CppParam], int, int] | None:
    if tokens[idx].text != "[" or idx not in match_open:
        return None
    rbracket = match_open[idx]
    if rbracket >= bound_end:
        return None
    if idx + 1 < rbracket and tokens[idx + 1].text == "[":
        return None
    if idx > 0:
        prev = tokens[idx - 1]
        if prev.kind in {"IDENT", "STR", "RAW_STR", "CHR", "NUM"} and prev.text not in {
            "return", "co_return", "co_await", "throw",
        }:
            return None
        if prev.text in {")", "]"}:
            return None
    cur = rbracket + 1
    params: list[_CppParam] = []
    if cur < bound_end and tokens[cur].text == "(" and cur in match_open:
        rparen = match_open[cur]
        if rparen >= bound_end:
            return None
        params = _parse_cpp_params(tokens, cur, rparen, match_open, match_close)
        cur = rparen + 1
    while cur < bound_end and tokens[cur].text != "{":
        tok = tokens[cur]
        if tok.text in {";", ",", ")", "=", "]"}:
            return None
        if cur in match_open and tokens[cur].text in {"(", "["}:
            cur = match_open[cur] + 1
            continue
        cur += 1
    if cur >= bound_end or tokens[cur].text != "{" or cur not in match_open:
        return None
    rbrace = match_open[cur]
    if rbrace > bound_end:
        return None
    return params, cur, rbrace


def _record_simple_decl_type(
    tokens: Sequence[_Tok],
    start_idx: int,
    end_idx: int,
    match_open: Mapping[int, int],
    out_types: dict[str, str],
) -> tuple[str, str] | None:
    if end_idx - start_idx < 2:
        return None
    rhs_split = end_idx
    k = start_idx
    while k < end_idx:
        if tokens[k].text in {"return", "throw", "delete", "new", "if", "for", "while", "switch", "case"}:
            return None
        if tokens[k].text == "=":
            rhs_split = k
            break
        if tokens[k].text in {"(", "{"} and k in match_open and k >= start_idx + 2:
            if tokens[k - 1].kind == "IDENT" and (tokens[k - 2].kind == "IDENT" or tokens[k - 2].text in {">", "*", "&"}):
                rhs_split = k
                break
        if k in match_open and match_open[k] < end_idx:
            k = match_open[k] + 1
            continue
        k += 1
    lhs = tokens[start_idx:rhs_split]
    while lhs and lhs[-1].text == "]":
        b_idx = len(lhs) - 1
        while b_idx >= 0 and lhs[b_idx].text != "[":
            b_idx -= 1
        if b_idx <= 0:
            return None
        lhs = lhs[:b_idx]
    if len(lhs) < 2 or lhs[-1].kind != "IDENT":
        return None
    var_name = lhs[-1].text
    if var_name in _CPP_TYPE_KEYWORDS or var_name in _CPP_QUAL_ONLY or var_name in _CPP_CONTROL_KEYWORDS:
        return None
    type_toks = lhs[:-1]
    if any(t.text in {".", "->", "==", "!=", "<=", ">=", "+", "-", "/", "%", "&&", "||", "<<", ">>"} for t in type_toks):
        return None
    if not any(t.kind == "IDENT" for t in type_toks):
        return None
    type_str = re.sub(r"\s*::\s*", "::", " ".join(t.text for t in type_toks))
    out_types[var_name] = type_str
    return var_name, type_str


def _extract_cpp_units_and_fields(
    source: SourceFile,
    tokens: Sequence[_Tok],
    match_open: Mapping[int, int],
    match_close: Mapping[int, int],
) -> tuple[list[_CppUnit], dict[str, str]]:
    units: list[_CppUnit] = []
    class_field_types: dict[str, str] = {}

    def _scan_lambdas_in_body(parent: _CppUnit) -> None:
        idx = parent.body_start_idx
        while idx < parent.body_end_idx:
            parsed = _try_parse_lambda(tokens, idx, parent.body_end_idx, match_open, match_close)
            if parsed is not None:
                params, lbrace, rbrace = parsed
                line_no, _ = _byte_to_line_col(source, tokens[idx].start_byte)
                lam_name = f"<lambda@{line_no}>"
                qname = f"{parent.qualified_name}::{lam_name}" if parent.qualified_name else lam_name
                lam_unit = _CppUnit(
                    unit_id=f"lam:{idx}",
                    name=lam_name,
                    qualified_name=qname,
                    name_start_byte=tokens[idx].start_byte,
                    name_end_byte=tokens[match_open[idx]].end_byte,
                    params=params,
                    body_start_idx=lbrace + 1,
                    body_end_idx=rbrace,
                    lbrace_idx=lbrace,
                    rbrace_idx=rbrace,
                    is_lambda=True,
                    capture_start_idx=idx,
                    enclosing_unit_id=parent.unit_id,
                )
                parent.nested_lambda_ranges.append((lbrace, rbrace))
                units.append(lam_unit)
                _scan_lambdas_in_body(lam_unit)
                idx = rbrace + 1
                continue
            idx += 1

    def _scan_decl_scope(start_idx: int, end_idx: int, scope_prefix: tuple[str, ...], in_class: bool) -> None:
        idx = start_idx
        stmt_start = start_idx
        while idx < end_idx:
            tok = tokens[idx]
            if tok.text == ";":
                if in_class and stmt_start < idx:
                    _record_simple_decl_type(tokens, stmt_start, idx, match_open, class_field_types)
                stmt_start = idx + 1
                idx += 1
                continue
            if tok.text in {"public", "private", "protected"} and idx + 1 < end_idx and tokens[idx + 1].text == ":":
                stmt_start = idx + 2
                idx += 2
                continue
            if tok.text == "extern" and idx + 2 < end_idx and tokens[idx + 1].kind == "STR" and tokens[idx + 2].text == "{":
                lbrace = idx + 2
                if lbrace in match_open:
                    rbrace = match_open[lbrace]
                    _scan_decl_scope(lbrace + 1, rbrace, scope_prefix, in_class)
                    idx = rbrace + 1
                    stmt_start = idx
                    continue
            if tok.text in {"namespace", "class", "struct"}:
                kw = tok.text
                k = idx + 1
                ns_name = ""
                while k < end_idx and tokens[k].text not in {"{", ";", ":"}:
                    if tokens[k].kind == "IDENT":
                        ns_name = tokens[k].text if not ns_name else f"{ns_name}::{tokens[k].text}"
                    k += 1
                while k < end_idx and tokens[k].text not in {"{", ";"}:
                    if k in match_open and tokens[k].text in {"(", "["}:
                        k = match_open[k] + 1
                        continue
                    k += 1
                if k < end_idx and tokens[k].text == "{" and k in match_open:
                    rbrace = match_open[k]
                    next_prefix = (*scope_prefix, ns_name) if ns_name else scope_prefix
                    _scan_decl_scope(k + 1, rbrace, next_prefix, in_class=(kw in {"class", "struct"}))
                    idx = rbrace + 1
                    if idx < end_idx and tokens[idx].text == ";":
                        idx += 1
                    stmt_start = idx
                    continue
            if tok.text == "enum":
                k = idx + 1
                while k < end_idx and tokens[k].text not in {"{", ";"}:
                    k += 1
                if k < end_idx and tokens[k].text == "{" and k in match_open:
                    idx = match_open[k] + 1
                    stmt_start = idx
                    continue
            if tok.text == "(" and idx in match_open and idx > stmt_start:
                rparen = match_open[idx]
                name_tok_idx = idx - 1
                if tokens[name_tok_idx].kind == "IDENT" and tokens[name_tok_idx].text not in _CPP_CONTROL_KEYWORDS:
                    after = rparen + 1
                    is_fn = True
                    saw_colon_init = False
                    while after < end_idx and tokens[after].text != "{":
                        atok = tokens[after]
                        if atok.text == ";":
                            is_fn = False
                            break
                        if atok.text == "=" and not saw_colon_init:
                            is_fn = False
                            break
                        if atok.text == ":":
                            saw_colon_init = True
                            after += 1
                            continue
                        if after in match_open and tokens[after].text in {"(", "["}:
                            after = match_open[after] + 1
                            continue
                        after += 1
                    if is_fn and after < end_idx and tokens[after].text == "{" and after in match_open:
                        rbrace = match_open[after]
                        fn_name = tokens[name_tok_idx].text
                        q_parts = [fn_name]
                        q_idx = name_tok_idx - 1
                        if q_idx >= stmt_start and tokens[q_idx].text == "~":
                            q_parts[0] = f"~{fn_name}"
                            q_idx -= 1
                        while q_idx - 1 >= stmt_start and tokens[q_idx].text == "::" and tokens[q_idx - 1].kind == "IDENT":
                            q_parts.append(tokens[q_idx - 1].text)
                            q_idx -= 2
                        explicit_q = "::".join(reversed(q_parts))
                        full_q = "::".join((*scope_prefix, explicit_q)) if scope_prefix else explicit_q
                        params = _parse_cpp_params(tokens, idx, rparen, match_open, match_close)
                        fn_unit = _CppUnit(
                            unit_id=f"fn:{name_tok_idx}",
                            name=q_parts[0],
                            qualified_name=full_q,
                            name_start_byte=tokens[name_tok_idx].start_byte,
                            name_end_byte=tokens[name_tok_idx].end_byte,
                            params=params,
                            body_start_idx=after + 1,
                            body_end_idx=rbrace,
                            lbrace_idx=after,
                            rbrace_idx=rbrace,
                        )
                        units.append(fn_unit)
                        _scan_lambdas_in_body(fn_unit)
                        idx = rbrace + 1
                        stmt_start = idx
                        continue
            if tok.text == "{" and idx in match_open:
                idx = match_open[idx] + 1
                stmt_start = idx
                continue
            idx += 1

    _scan_decl_scope(0, len(tokens), (), in_class=False)
    return units, class_field_types


def _extract_cpp_calls_in_unit(
    unit: _CppUnit,
    tokens: Sequence[_Tok],
    match_open: Mapping[int, int],
    match_close: Mapping[int, int],
) -> list[_CppCall]:
    calls: list[_CppCall] = []
    skip_ranges = sorted(unit.nested_lambda_ranges)
    skip_ptr = 0
    idx = unit.body_start_idx
    while idx < unit.body_end_idx:
        while skip_ptr < len(skip_ranges) and idx > skip_ranges[skip_ptr][1]:
            skip_ptr += 1
        if skip_ptr < len(skip_ranges) and skip_ranges[skip_ptr][0] <= idx <= skip_ranges[skip_ptr][1]:
            idx = skip_ranges[skip_ptr][1] + 1
            continue
        tok = tokens[idx]
        if tok.text == "(" and idx in match_open and idx > unit.body_start_idx:
            rparen = match_open[idx]
            prev = tokens[idx - 1]
            if prev.kind == "IDENT" and prev.text not in _CPP_CONTROL_KEYWORDS:
                method_or_func = prev.text
                if idx - 2 >= unit.body_start_idx and tokens[idx - 2].text in {".", "->"}:
                    r_end = idx - 2
                    r_start = r_end
                    while r_start > unit.body_start_idx:
                        cur = r_start - 1
                        if cur in match_close and tokens[cur].text in {")", "]"}:
                            open_pos = match_close[cur]
                            if open_pos < unit.body_start_idx:
                                break
                            r_start = open_pos
                            continue
                        if tokens[cur].kind == "IDENT" or tokens[cur].text in {".", "->", "::"}:
                            r_start = cur
                            continue
                        break
                    recv_toks = tokens[r_start:r_end]
                    if recv_toks:
                        recv_text = "".join(t.text for t in recv_toks)
                        recv_root = next((t.text for t in recv_toks if t.kind == "IDENT"), "")
                        args = _split_top_level_commas(tokens, idx + 1, rparen, match_open)
                        calls.append(
                            _CppCall(
                                idx=idx - 1,
                                lparen_idx=idx,
                                rparen_idx=rparen,
                                receiver_text=recv_text,
                                receiver_root=recv_root,
                                method_or_func=method_or_func,
                                qualified_callee=f"{recv_text}.{method_or_func}",
                                is_member=True,
                                start_byte=recv_toks[0].start_byte,
                                end_byte=tokens[rparen].end_byte,
                                args=args,
                            )
                        )
                else:
                    q_start = idx - 1
                    while q_start - 1 >= unit.body_start_idx and tokens[q_start - 1].text == "::":
                        q_start -= 1
                        if q_start - 1 >= unit.body_start_idx and tokens[q_start - 1].kind == "IDENT":
                            q_start -= 1
                    qual_toks = tokens[q_start:idx]
                    qual_name = "".join(t.text for t in qual_toks).lstrip(":")
                    args = _split_top_level_commas(tokens, idx + 1, rparen, match_open)
                    calls.append(
                        _CppCall(
                            idx=idx - 1,
                            lparen_idx=idx,
                            rparen_idx=rparen,
                            receiver_text="",
                            receiver_root="",
                            method_or_func=method_or_func,
                            qualified_callee=qual_name or method_or_func,
                            is_member=False,
                            start_byte=qual_toks[0].start_byte,
                            end_byte=tokens[rparen].end_byte,
                            args=args,
                        )
                    )
        idx += 1
    return calls


def _idents_in_range(tokens: Sequence[_Tok], start_idx: int, end_idx: int) -> list[str]:
    out: list[str] = []
    for idx in range(start_idx, end_idx):
        tok = tokens[idx]
        if tok.kind != "IDENT":
            continue
        if idx > start_idx and tokens[idx - 1].text in {".", "->"}:
            continue
        if tok.text in _CPP_TYPE_KEYWORDS or tok.text in _CPP_QUAL_ONLY or tok.text in _CPP_CONTROL_KEYWORDS:
            continue
        out.append(tok.text)
    return out


def _primary_buffer_ident(tokens: Sequence[_Tok], start_idx: int, end_idx: int) -> str | None:
    idents = [
        name
        for name in _idents_in_range(tokens, start_idx, end_idx)
        if name not in {
            "asio", "boost", "buffer", "mutable_buffer", "const_buffer", "std",
            "reinterpret_cast", "static_cast", "const_cast", "char", "uint8_t", "void", "size_t",
        }
    ]
    return idents[0] if idents else None


def _receiver_name(call: _CppCall, tokens: Sequence[_Tok], match_close: Mapping[int, int], first: int) -> str | None:
    """The object a member call is made on: ``svr`` for ``this->svr``, ``(*svr)``, ``svr[0]`` and ``svr.Get(...)``."""
    k = call.idx - 2
    while k >= first:
        if tokens[k].kind == "IDENT":
            return tokens[k].text
        if tokens[k].text not in {")", "]"} or k not in match_close:
            return None
        opening = match_close[k]
        if tokens[k].text == "]":
            k = opening - 1
        elif opening - 2 > first and tokens[opening - 1].text in _HTTP_ROUTE_METHODS and tokens[opening - 2].text in {".", "->"}:
            k = opening - 3
        elif opening > first and tokens[opening - 1].kind == "IDENT":
            return None
        else:
            k -= 1
    return None


def _is_cpp_32bit_type(type_text: str | None) -> bool:
    if not type_text or "*" in type_text:
        return False
    cleaned = type_text.replace("&", "").strip()
    return bool(_CPP_32BIT_TYPE_RE.match(cleaned))


def _extract_cpp_file(
    *,
    source: SourceFile,
    path: str,
    collector: _FactCollector,
    max_depth: int,
) -> None:
    tokens, match_open, match_close = _tokenize_cpp(source.data)
    if not tokens:
        return
    units, class_field_types = _extract_cpp_units_and_fields(source, tokens, match_open, match_close)
    if not units:
        return

    frameworks = {name.decode().lower() for name in _HTTP_FRAMEWORK_RE.findall(source.data)}
    # Servers the file declares or constructs, for receivers the calling function does not declare.
    file_servers = {
        match["name"]
        for pattern in (_SERVER_DECL_RE, _SERVER_CONSTRUCTION_RE)
        for match in pattern.finditer(source.data.decode("utf-8", errors="replace"))
        if match["qualified"] or frameworks
    }
    units_by_id = {u.unit_id: u for u in units}
    lambdas_by_capture_idx = {u.capture_start_idx: u for u in units if u.is_lambda and u.capture_start_idx is not None}
    fns_by_simple: dict[str, list[_CppUnit]] = defaultdict(list)
    fns_by_qual: dict[str, list[_CppUnit]] = defaultdict(list)
    calls_by_unit: dict[str, list[_CppCall]] = {}
    var_types_by_unit: dict[str, dict[str, str]] = {}
    lambda_vars_by_unit: dict[str, dict[str, _CppUnit]] = {}

    for unit in units:
        if not unit.is_lambda:
            fns_by_simple[unit.name].append(unit)
            fns_by_qual[unit.qualified_name].append(unit)
        calls_by_unit[unit.unit_id] = _extract_cpp_calls_in_unit(unit, tokens, match_open, match_close)
        vtypes = dict(class_field_types)
        for p in unit.params:
            vtypes[p.name] = p.type_text
        lvars: dict[str, _CppUnit] = {}
        skip_ranges = sorted(unit.nested_lambda_ranges)
        skip_ptr = 0
        stmt_s = unit.body_start_idx
        idx = unit.body_start_idx
        while idx < unit.body_end_idx:
            while skip_ptr < len(skip_ranges) and idx > skip_ranges[skip_ptr][1]:
                skip_ptr += 1
            if skip_ptr < len(skip_ranges) and skip_ranges[skip_ptr][0] <= idx <= skip_ranges[skip_ptr][1]:
                idx = skip_ranges[skip_ptr][1] + 1
                continue
            if tokens[idx].text == ";":
                _record_simple_decl_type(tokens, stmt_s, idx, match_open, vtypes)
                eq_pos = next((k for k in range(stmt_s, idx) if tokens[k].text == "="), None)
                if eq_pos is not None and eq_pos > stmt_s and tokens[eq_pos - 1].kind == "IDENT":
                    rhs_first = eq_pos + 1
                    if rhs_first in lambdas_by_capture_idx:
                        lvars[tokens[eq_pos - 1].text] = lambdas_by_capture_idx[rhs_first]
                stmt_s = idx + 1
            elif tokens[idx].text in {"{", "}"}:
                stmt_s = idx + 1
            idx += 1
        var_types_by_unit[unit.unit_id] = vtypes
        lambda_vars_by_unit[unit.unit_id] = lvars

    def _unit_symbol(unit: _CppUnit) -> str:
        if not unit.symbol_id:
            unit.symbol_id = collector.ensure_symbol(
                source=source,
                path=path,
                name=unit.name,
                qualified_name=unit.qualified_name,
                name_start_byte=unit.name_start_byte,
                name_end_byte=unit.name_end_byte,
            )
        return unit.symbol_id

    def _resolve_handler_arg(caller_unit: _CppUnit, arg_start: int, arg_end: int) -> _CppUnit | None:
        for k in range(arg_start, arg_end):
            if k in lambdas_by_capture_idx:
                return lambdas_by_capture_idx[k]
        # ``make()`` passes a call's result, not the function ``make``.
        arg_idents = [tokens[k].text for k in range(arg_start, arg_end)
                      if tokens[k].kind == "IDENT" and tokens[k + 1].text != "("]
        lvars = lambda_vars_by_unit.get(caller_unit.unit_id, {})
        for ident in reversed(arg_idents):
            if ident in lvars:
                return lvars[ident]
            if ident in {"bind", "std", "Routes", "placeholders", "this"}:
                continue
            cands = fns_by_simple.get(ident, ())
            if len(cands) == 1:
                return cands[0]
        return None

    unit_initial_taint: dict[str, dict[str, list[_TaintFlow]]] = defaultdict(lambda: defaultdict(list))
    route_bound_units: set[str] = set()

    def _bind_route_handler(handler: _CppUnit, call: _CppCall, api_label: str, rule_id: str) -> None:
        route_bound_units.add(handler.unit_id)
        sym = _unit_symbol(handler)
        req_params = [p for p in handler.params if not _RESPONSE_PARAM_RE.search(f"{p.type_text} {p.name}")]
        if req_params:
            for p_idx, param in enumerate(req_params):
                ep = collector.ensure_entry_point(
                    source=source,
                    path=path,
                    start_byte=param.start_byte,
                    end_byte=param.end_byte,
                    source_class=SourceClass.REMOTE,
                    display=_slice_text(source, param.start_byte, param.end_byte),
                    node_kind="parameter",
                    api_name=api_label,
                    index=p_idx,
                    fn_symbol=sym,
                    fn_display=handler.qualified_name,
                    catalog_rule=rule_id,
                    model_name=api_label,
                )
                assert ep.location is not None
                step = _StepSpec(ep.location, "source", sym, _slice_text(source, param.start_byte, param.end_byte))
                unit_initial_taint[handler.unit_id][param.name].append(_TaintFlow(ep, (step,), 0))
        else:
            ep = collector.ensure_entry_point(
                source=source,
                path=path,
                start_byte=call.start_byte,
                end_byte=call.end_byte,
                source_class=SourceClass.REMOTE,
                display=_slice_text(source, call.start_byte, call.end_byte),
                node_kind="call",
                api_name=api_label,
                index=0,
                fn_symbol=sym,
                fn_display=handler.qualified_name,
                catalog_rule=rule_id,
                model_name=api_label,
            )
            assert ep.location is not None
            unit_initial_taint[handler.unit_id]["<route>"].append(
                _TaintFlow(ep, (_StepSpec(ep.location, "source", sym, api_label),), 0)
            )

    def _names_server(match: re.Match[str] | None) -> bool:
        return match is not None and bool(match["qualified"] or frameworks)

    def _is_http_server(unit: _CppUnit, call: _CppCall) -> bool:
        if _names_server(_SERVER_TYPE_RE.match(call.receiver_text)):  # ``uWS::App().get(...)``
            return True
        name = _receiver_name(call, tokens, match_close, unit.body_start_idx)
        scope: _CppUnit | None = unit
        while name is not None and scope is not None:
            declared = var_types_by_unit[scope.unit_id].get(name)
            if declared is not None and "auto" not in declared.split():
                return _names_server(_SERVER_TYPE_RE.search(declared))
            scope = units_by_id.get(scope.enclosing_unit_id or "")
        return name in file_servers

    def _takes_http_request(handler: _CppUnit) -> bool:
        matches = (_ROUTE_REQUEST_PARAM_RE.search(param.type_text) for param in handler.params)
        return any(match["qualified"] or "httplib" in frameworks for match in matches if match)

    for unit in units:
        vtypes = var_types_by_unit[unit.unit_id]
        for call in calls_by_unit[unit.unit_id]:
            if not call.is_member and call.method_or_func in _CROW_MACROS:
                cur = call.rparen_idx + 1
                while cur + 2 < unit.body_end_idx and tokens[cur].text == "." and tokens[cur + 1].kind == "IDENT":
                    if cur + 2 in match_open and tokens[cur + 2].text == "(":
                        cur = match_open[cur + 2] + 1
                    else:
                        break
                if cur < unit.body_end_idx and tokens[cur].text == "(" and cur in match_open:
                    cb_rparen = match_open[cur]
                    handler = _resolve_handler_arg(unit, cur + 1, cb_rparen)
                    if handler is not None:
                        _bind_route_handler(handler, call, call.method_or_func, "cpp.source.http.crow_route")
                continue

            if not call.is_member and "pistache" in frameworks and call.qualified_callee.split("::")[-2:] in (
                ["Routes", method] for method in ("Get", "Post", "Put", "Delete", "Patch", "Head")
            ) and len(call.args) >= 3:
                handler = _resolve_handler_arg(unit, call.args[2][0], call.args[2][1])
                if handler is not None:
                    _bind_route_handler(handler, call, call.qualified_callee, "cpp.source.http.pistache_route")
                continue

            if call.method_or_func == "registerHandler" and "drogon" in frameworks and len(call.args) >= 2:
                handler = _resolve_handler_arg(unit, call.args[1][0], call.args[1][1])
                if handler is not None:
                    _bind_route_handler(handler, call, "drogon::registerHandler", "cpp.source.http.drogon_route")
                continue

            if call.is_member and call.method_or_func in _HTTP_ROUTE_METHODS and len(call.args) >= 2:
                recv_type = vtypes.get(call.receiver_root, "")
                is_client = bool(
                    _CLIENT_TYPE_RE.search(recv_type)
                    or _CLIENT_TYPE_RE.search(call.receiver_text)
                    or _CLIENT_VAR_RE.match(call.receiver_root)
                )
                if not is_client:
                    handler = _resolve_handler_arg(unit, call.args[-1][0], call.args[-1][1])
                    if handler is not None and (_is_http_server(unit, call) or _takes_http_request(handler)):
                        _bind_route_handler(
                            handler,
                            call,
                            f"httplib::Server::{call.method_or_func}",
                            f"cpp.source.http.route_{call.method_or_func.lower()}",
                        )
                        continue

    for unit in units:
        if unit.unit_id in route_bound_units or unit.is_lambda:
            continue
        for p_idx, param in enumerate(unit.params):
            request = _STANDALONE_HTTP_PARAM_RE.search(param.type_text)
            if request is not None and (request["qualified"] or request.lastgroup in frameworks):
                sym = _unit_symbol(unit)
                ep = collector.ensure_entry_point(
                    source=source,
                    path=path,
                    start_byte=param.start_byte,
                    end_byte=param.end_byte,
                    source_class=SourceClass.REMOTE,
                    display=_slice_text(source, param.start_byte, param.end_byte),
                    node_kind="parameter",
                    api_name="http::request",
                    index=p_idx,
                    fn_symbol=sym,
                    fn_display=unit.qualified_name,
                    catalog_rule="cpp.source.http.request_handler",
                    model_name="http-request-parameter",
                )
                assert ep.location is not None
                step = _StepSpec(ep.location, "source", sym, _slice_text(source, param.start_byte, param.end_byte))
                unit_initial_taint[unit.unit_id][param.name].append(_TaintFlow(ep, (step,), 0))

    def _classify_cpp_call_sink(
        unit: _CppUnit,
        call: _CppCall,
    ) -> tuple[SinkClass, str, str, str, int | None, int, int, tuple[str, ...]] | None:
        vtypes = var_types_by_unit[unit.unit_id]
        fn = call.method_or_func

        if call.is_member and fn in _HTTP_CLIENT_METHODS and len(call.args) >= 1:
            recv_type = vtypes.get(call.receiver_root, "")
            has_lambda_arg = any(
                _resolve_handler_arg(unit, a_s, a_e) is not None
                and any(tokens[k].text == "[" for k in range(a_s, a_e))
                for a_s, a_e in call.args
            )
            is_client = not has_lambda_arg and bool(
                _HTTP_CLIENT_TYPE_RE.search(recv_type)
                or _HTTP_CLIENT_TYPE_RE.search(call.receiver_text)
                or recv_type in {"", "auto"} and _HTTP_CLIENT_VAR_RE.match(call.receiver_root)
                or "httplib" in frameworks and (
                    _CLIENT_TYPE_RE.search(recv_type)
                    or _CLIENT_TYPE_RE.search(call.receiver_text)
                    or recv_type in {"", "auto"} and _CLIENT_VAR_RE.match(call.receiver_root))
            )
            if is_client:
                a0_s, a0_e = call.args[0]
                op_s, op_e = (tokens[a0_s].start_byte, tokens[a0_e - 1].end_byte) if a0_s < a0_e else (call.start_byte, call.end_byte)
                recv_idents = [
                    t.text
                    for t in tokens
                    if call.start_byte <= t.start_byte < tokens[call.idx].start_byte
                    and t.kind == "IDENT"
                    and t.text not in {"httplib", "Client", "SSLClient", "HttpClient", "HttpsClient", "cpr"}
                ]
                tvars = tuple(dict.fromkeys([
                    *recv_idents,
                    *(v for a_s, a_e in call.args for v in _idents_in_range(tokens, a_s, a_e)),
                ]))
                return (
                    SinkClass.SERVER_SIDE_REQUEST,
                    "CWE-918",
                    f"Client::{fn}",
                    f"cpp.sink.http.client_{fn.lower()}",
                    0,
                    op_s,
                    op_e,
                    tvars,
                )

        if not call.is_member and call.qualified_callee.startswith("cpr::") and fn in _HTTP_CLIENT_METHODS and call.args:
            a0_s, a0_e = call.args[0]
            op_s, op_e = (tokens[a0_s].start_byte, tokens[a0_e - 1].end_byte) if a0_s < a0_e else (call.start_byte, call.end_byte)
            tvars = tuple(dict.fromkeys(v for a_s, a_e in call.args for v in _idents_in_range(tokens, a_s, a_e)))
            return (
                SinkClass.SERVER_SIDE_REQUEST,
                "CWE-918",
                call.qualified_callee,
                f"cpp.sink.http.cpr_{fn.lower()}",
                0,
                op_s,
                op_e,
                tvars,
            )

        if not call.is_member and fn == "curl_easy_setopt" and len(call.args) >= 3:
            opt_text = "".join(tokens[k].text for k in range(call.args[1][0], call.args[1][1]))
            if "URL" in opt_text or "PROXY" in opt_text or "HOST" in opt_text:
                a2_s, a2_e = call.args[2]
                op_s, op_e = (tokens[a2_s].start_byte, tokens[a2_e - 1].end_byte) if a2_s < a2_e else (call.start_byte, call.end_byte)
                tvars = tuple(dict.fromkeys(_idents_in_range(tokens, a2_s, a2_e)))
                return (
                    SinkClass.SERVER_SIDE_REQUEST,
                    "CWE-918",
                    "curl_easy_setopt",
                    "cpp.sink.http.curl_easy_setopt",
                    2,
                    op_s,
                    op_e,
                    tvars,
                )
        if not call.is_member and fn == "curl_easy_perform" and len(call.args) >= 1:
            a0_s, a0_e = call.args[0]
            op_s, op_e = (tokens[a0_s].start_byte, tokens[a0_e - 1].end_byte) if a0_s < a0_e else (call.start_byte, call.end_byte)
            tvars = tuple(dict.fromkeys(_idents_in_range(tokens, a0_s, a0_e)))
            return (
                SinkClass.SERVER_SIDE_REQUEST,
                "CWE-918",
                "curl_easy_perform",
                "cpp.sink.http.curl_easy_perform",
                0,
                op_s,
                op_e,
                tvars,
            )

        if not call.is_member and fn in _CPP_WEAK_CRYPTO_FUNCS:
            cwe, rule_id = _CPP_WEAK_CRYPTO_FUNCS[fn]
            if call.args and call.args[0][0] < call.args[0][1]:
                a0_s, a0_e = call.args[0]
                op_s, op_e = tokens[a0_s].start_byte, tokens[a0_e - 1].end_byte
                arg_idx: int | None = 0
            else:
                op_s, op_e = call.start_byte, call.end_byte
                arg_idx = None
            tvars = tuple(dict.fromkeys(v for a_s, a_e in call.args for v in _idents_in_range(tokens, a_s, a_e)))
            return (SinkClass.CRYPTO_MISUSE, cwe, fn, rule_id, arg_idx, op_s, op_e, tvars)

        if not call.is_member and fn in {"memcmp", "strncmp", "strcmp", "bcmp"} and fn not in _SAFE_MEMCMP_FUNCS and len(call.args) >= 2:
            arg_idents = [v for a_s, a_e in call.args[:2] for v in _idents_in_range(tokens, a_s, a_e)]
            if any(_MAC_IDENT_RE.search(ident) for ident in arg_idents):
                a0_s, a0_e = call.args[0]
                op_s, op_e = tokens[a0_s].start_byte, tokens[a0_e - 1].end_byte
                return (
                    SinkClass.CRYPTO_MISUSE,
                    "CWE-208",
                    fn,
                    f"cpp.sink.crypto.timing_{fn}",
                    0,
                    op_s,
                    op_e,
                    tuple(dict.fromkeys(arg_idents)),
                )

        if not call.is_member and fn in _CPP_MEMORY_SINKS and call.args:
            default_idx, cwe, rule_id, cand_indices = _CPP_MEMORY_SINKS[fn]
            chosen_idx = min(default_idx, len(call.args) - 1)
            a_s, a_e = call.args[chosen_idx]
            op_s, op_e = (tokens[a_s].start_byte, tokens[a_e - 1].end_byte) if a_s < a_e else (call.start_byte, call.end_byte)
            tvars = tuple(
                dict.fromkeys(
                    v
                    for ci in cand_indices
                    if ci < len(call.args)
                    for v in _idents_in_range(tokens, call.args[ci][0], call.args[ci][1])
                )
            )
            return (SinkClass.MEMORY_WRITE, cwe, fn, rule_id, chosen_idx, op_s, op_e, tvars)

        if not call.is_member and fn in _CPP_EXEC_SINKS and call.args:
            default_idx, rule_id = _CPP_EXEC_SINKS[fn]
            chosen_idx = min(default_idx, len(call.args) - 1)
            a_s, a_e = call.args[chosen_idx]
            op_s, op_e = (tokens[a_s].start_byte, tokens[a_e - 1].end_byte) if a_s < a_e else (call.start_byte, call.end_byte)
            tvars = tuple(dict.fromkeys(v for s_i, e_i in call.args for v in _idents_in_range(tokens, s_i, e_i)))
            return (SinkClass.COMMAND_EXECUTION, "CWE-78", fn, rule_id, chosen_idx, op_s, op_e, tvars)

        if is_sql_execution(call.qualified_callee):
            sql_idx = query_position(call.qualified_callee)
            if sql_idx is None:  # A helper shows its query only if the call contains the text.
                sql_idx = next((index for index, (a_s, a_e) in enumerate(call.args)
                                if a_s < a_e and SQL_TEXT.match(tokens[a_s].text)), None)
            elif call.args:
                sql_idx = min(sql_idx, len(call.args) - 1)
            else:  # A prepared statement was given its text before.
                sql_idx = None
            chosen = call.args if sql_idx is None else call.args[sql_idx:sql_idx + 1]
            op_s, op_e = ((tokens[chosen[0][0]].start_byte, tokens[chosen[-1][1] - 1].end_byte)
                          if chosen and chosen[0][0] < chosen[-1][1] else (call.start_byte, call.end_byte))
            tvars = tuple(dict.fromkeys(v for a_s, a_e in chosen for v in _idents_in_range(tokens, a_s, a_e)))
            return (SinkClass.SQL_QUERY, "CWE-89", fn, f"cpp.sink.sql.{fn}", sql_idx, op_s, op_e, tvars)

        if not call.is_member and fn in {"malloc", "realloc", "alloca", "calloc"} and call.args:
            sz_idx = 1 if fn == "realloc" and len(call.args) >= 2 else 0
            a_s, a_e = call.args[sz_idx]
            sz_idents = [
                v for v in _idents_in_range(tokens, a_s, a_e)
                if v in vtypes
            ]
            if sz_idents:
                op_s, op_e = tokens[a_s].start_byte, tokens[a_e - 1].end_byte
                return (SinkClass.ALLOCATION_SIZE, "CWE-789", fn, f"cpp.sink.alloc.{fn}", sz_idx, op_s, op_e, tuple(sz_idents))

        return None

    unit_extra_sinks: dict[str, list[tuple[int, GraphFact, tuple[str, ...], _StepSpec]]] = defaultdict(list)
    for unit in units:
        vtypes = var_types_by_unit[unit.unit_id]
        unit_calls = calls_by_unit[unit.unit_id]
        size_vars: set[str] = set()
        for call in unit_calls:
            size_arg_idx = _ALLOC_OR_SIZE_SINKS.get(call.method_or_func)
            if size_arg_idx is not None and size_arg_idx < len(call.args):
                s_i, e_i = call.args[size_arg_idx]
                size_vars.update(_idents_in_range(tokens, s_i, e_i))
                for k in range(s_i + 1, e_i - 1):
                    if tokens[k].text == "*" and tokens[k - 1].kind in {"IDENT", "NUM"} and tokens[k + 1].kind in {"IDENT", "NUM"}:
                        arg_txt = " ".join(t.text for t in tokens[s_i:e_i])
                        if _CPP_64BIT_CAST_RE.search(arg_txt):
                            continue
                        lhs_n, rhs_n = tokens[k - 1].text, tokens[k + 1].text
                        if _is_cpp_32bit_type(vtypes.get(lhs_n)) or _is_cpp_32bit_type(vtypes.get(rhs_n)):
                            sym = _unit_symbol(unit)
                            ms, me = tokens[k - 1].start_byte, tokens[k + 1].end_byte
                            disp = _slice_text(source, ms, me)
                            sf = collector.ensure_sink_site(
                                source=source,
                                path=path,
                                start_byte=ms,
                                end_byte=me,
                                operand_start_byte=ms,
                                operand_end_byte=me,
                                sink_class=SinkClass.INTEGER_CONVERSION,
                                cwe_family="CWE-190",
                                api_display="operator*",
                                sink_display=disp,
                                argument_index=0,
                                fn_symbol=sym,
                                fn_display=unit.qualified_name,
                                catalog_rule="cpp.sink.int.narrowing_mul",
                                model_name="narrowing-int-mul",
                            )
                            assert sf.location is not None
                            unit_extra_sinks[unit.unit_id].append(
                                (k, sf, tuple(v for v in (lhs_n, rhs_n) if v in vtypes), _StepSpec(sf.location, "sink", sym, disp))
                            )
        for idx in range(unit.body_start_idx, unit.body_end_idx - 2):
            if tokens[idx].text == "new":
                b = idx + 1
                while b < unit.body_end_idx and tokens[b].text not in {"[", ";", "("}:
                    b += 1
                if b < unit.body_end_idx and tokens[b].text == "[" and b in match_open:
                    size_vars.update(_idents_in_range(tokens, b + 1, match_open[b]))

        skip_ranges = sorted(unit.nested_lambda_ranges)
        skip_ptr = 0
        stmt_s = unit.body_start_idx
        idx = unit.body_start_idx
        while idx < unit.body_end_idx:
            while skip_ptr < len(skip_ranges) and idx > skip_ranges[skip_ptr][1]:
                skip_ptr += 1
            if skip_ptr < len(skip_ranges) and skip_ranges[skip_ptr][0] <= idx <= skip_ranges[skip_ptr][1]:
                idx = skip_ranges[skip_ptr][1] + 1
                continue
            if tokens[idx].text == ";":
                stmt_toks = tokens[stmt_s:idx]
                if len(stmt_toks) >= 2 and not any(t.text == "(" for t in stmt_toks):
                    for t in stmt_toks[:-1]:
                        if t.kind == "IDENT" and t.text in _CPP_PRNG_TYPES:
                            sym = _unit_symbol(unit)
                            ms, me = stmt_toks[0].start_byte, stmt_toks[-1].end_byte
                            disp = _slice_text(source, ms, me)
                            sf = collector.ensure_sink_site(
                                source=source,
                                path=path,
                                start_byte=ms,
                                end_byte=me,
                                operand_start_byte=ms,
                                operand_end_byte=me,
                                sink_class=SinkClass.CRYPTO_MISUSE,
                                cwe_family="CWE-338",
                                api_display=t.text,
                                sink_display=disp,
                                argument_index=None,
                                fn_symbol=sym,
                                fn_display=unit.qualified_name,
                                catalog_rule=f"cpp.sink.prng.{t.text}",
                                model_name=t.text,
                            )
                            assert sf.location is not None
                            unit_extra_sinks[unit.unit_id].append((stmt_s, sf, (), _StepSpec(sf.location, "sink", sym, disp)))
                            break
                eq_idx = next((k for k in range(stmt_s, idx) if tokens[k].text == "="), None)
                if eq_idx is not None and eq_idx > stmt_s and tokens[eq_idx - 1].kind == "IDENT":
                    lhs_var = tokens[eq_idx - 1].text
                    if lhs_var in size_vars:
                        rhs_txt = " ".join(t.text for t in tokens[eq_idx + 1 : idx])
                        for k in range(eq_idx + 2, idx - 1):
                            if tokens[k].text == "*" and tokens[k - 1].kind in {"IDENT", "NUM"} and tokens[k + 1].kind in {"IDENT", "NUM"}:
                                lhs_op, rhs_op = tokens[k - 1].text, tokens[k + 1].text
                                narrowed = _is_cpp_32bit_type(vtypes.get(lhs_var)) or (
                                    not _CPP_64BIT_CAST_RE.search(rhs_txt)
                                    and (_is_cpp_32bit_type(vtypes.get(lhs_op)) and _is_cpp_32bit_type(vtypes.get(rhs_op)))
                                )
                                if narrowed:
                                    sym = _unit_symbol(unit)
                                    ms, me = tokens[k - 1].start_byte, tokens[k + 1].end_byte
                                    disp = _slice_text(source, ms, me)
                                    sf = collector.ensure_sink_site(
                                        source=source,
                                        path=path,
                                        start_byte=ms,
                                        end_byte=me,
                                        operand_start_byte=ms,
                                        operand_end_byte=me,
                                        sink_class=SinkClass.INTEGER_CONVERSION,
                                        cwe_family="CWE-190",
                                        api_display="operator*",
                                        sink_display=disp,
                                        argument_index=0,
                                        fn_symbol=sym,
                                        fn_display=unit.qualified_name,
                                        catalog_rule="cpp.sink.int.narrowing_mul",
                                        model_name="narrowing-int-mul",
                                    )
                                    assert sf.location is not None
                                    tvars = tuple(v for v in (lhs_op, rhs_op) if v in vtypes)
                                    unit_extra_sinks[unit.unit_id].append((k, sf, tvars, _StepSpec(sf.location, "sink", sym, disp)))
                stmt_s = idx + 1
            elif tokens[idx].text in {"==", "!="} and idx > unit.body_start_idx and idx + 1 < unit.body_end_idx:
                l_tok, r_tok = tokens[idx - 1], tokens[idx + 1]
                if l_tok.kind == "IDENT" and r_tok.kind == "IDENT" and (
                    _MAC_IDENT_RE.search(l_tok.text) or _MAC_IDENT_RE.search(r_tok.text)
                ):
                    sym = _unit_symbol(unit)
                    ms, me = l_tok.start_byte, r_tok.end_byte
                    disp = _slice_text(source, ms, me)
                    sf = collector.ensure_sink_site(
                        source=source,
                        path=path,
                        start_byte=ms,
                        end_byte=me,
                        operand_start_byte=ms,
                        operand_end_byte=me,
                        sink_class=SinkClass.CRYPTO_MISUSE,
                        cwe_family="CWE-208",
                        api_display=f"operator{tokens[idx].text}",
                        sink_display=disp,
                        argument_index=0,
                        fn_symbol=sym,
                        fn_display=unit.qualified_name,
                        catalog_rule="cpp.sink.crypto.timing_eq",
                        model_name="non-constant-time-mac-compare",
                    )
                    assert sf.location is not None
                    unit_extra_sinks[unit.unit_id].append((idx, sf, (l_tok.text, r_tok.text), _StepSpec(sf.location, "sink", sym, disp)))
            elif tokens[idx].text in {"{", "}"}:
                stmt_s = idx + 1
            idx += 1

    call_sink_map: dict[tuple[str, int], tuple[GraphFact, tuple[str, ...], _StepSpec]] = {}
    for unit in units:
        for call in calls_by_unit[unit.unit_id]:
            classified = _classify_cpp_call_sink(unit, call)
            if classified is None:
                continue
            s_class, cwe, api_disp, rule_id, arg_idx, op_s, op_e, tvars = classified
            sym = _unit_symbol(unit)
            disp = _slice_text(source, call.start_byte, call.end_byte)
            sf = collector.ensure_sink_site(
                source=source,
                path=path,
                start_byte=call.start_byte,
                end_byte=call.end_byte,
                operand_start_byte=op_s,
                operand_end_byte=op_e,
                sink_class=s_class,
                cwe_family=cwe,
                api_display=api_disp,
                sink_display=disp,
                argument_index=arg_idx,
                fn_symbol=sym,
                fn_display=unit.qualified_name,
                catalog_rule=rule_id,
                model_name=api_disp,
            )
            op_loc = _span_location(source, path, collector.snapshot, op_s, op_e)
            call_sink_map[(unit.unit_id, call.lparen_idx)] = (sf, tvars, _StepSpec(op_loc, "sink", sym, disp))

    def _trace_unit(
        unit: _CppUnit,
        incoming_env: Mapping[str, list[_TaintFlow]],
        call_stack: frozenset[str],
        depth: int,
    ) -> list[_TaintFlow]:
        env: dict[str, list[_TaintFlow]] = defaultdict(list)
        for var, flows in unit_initial_taint.get(unit.unit_id, {}).items():
            env[var].extend(flows)
        for var, flows in incoming_env.items():
            env[var].extend(flows)

        calls_at_lparen = {c.lparen_idx: c for c in calls_by_unit[unit.unit_id]}
        extra_by_tok = defaultdict(list)
        for tok_i, sf, tvars, sstep in unit_extra_sinks.get(unit.unit_id, ()):
            extra_by_tok[tok_i].append((sf, tvars, sstep))

        return_flows: list[_TaintFlow] = []
        skip_ranges = sorted(unit.nested_lambda_ranges)
        skip_ptr = 0
        stmt_s = unit.body_start_idx
        idx = unit.body_start_idx

        def _flows_for_idents(idents: Sequence[str]) -> list[_TaintFlow]:
            seen_ep: set[str] = set()
            out_f: list[_TaintFlow] = []
            for ident in idents:
                for fl in env.get(ident, ()):
                    if fl.entry.identity.value not in seen_ep:
                        seen_ep.add(fl.entry.identity.value)
                        out_f.append(fl)
            return out_f

        while idx < unit.body_end_idx:
            while skip_ptr < len(skip_ranges) and idx > skip_ranges[skip_ptr][1]:
                skip_ptr += 1
            if skip_ptr < len(skip_ranges) and skip_ranges[skip_ptr][0] <= idx <= skip_ranges[skip_ptr][1]:
                idx = skip_ranges[skip_ptr][1] + 1
                continue

            for sf, tvars, sstep in extra_by_tok.get(idx, ()):
                for fl in _flows_for_idents(tvars):
                    collector.ensure_dataflow_path(source=source, path=path, flow=fl, sink_fact=sf, sink_step=sstep)

            call = calls_at_lparen.get(idx)
            if call is not None:
                is_udp_free = not call.is_member and call.method_or_func in _UDP_FREE_FUNCS
                is_udp_mem = call.is_member and call.method_or_func in _UDP_MEMBER_FUNCS
                is_beast_read = (not call.is_member and "beast" in frameworks and
                                 call.qualified_callee.split("::")[-2:] in (["http", "read"], ["http", "async_read"]))
                if is_udp_free or is_udp_mem or is_beast_read:
                    sym = _unit_symbol(unit)
                    api_name = call.qualified_callee if is_beast_read else call.method_or_func
                    ep = collector.ensure_entry_point(
                        source=source,
                        path=path,
                        start_byte=call.start_byte,
                        end_byte=call.end_byte,
                        source_class=SourceClass.REMOTE,
                        display=_slice_text(source, call.start_byte, call.end_byte),
                        node_kind="call",
                        api_name=api_name,
                        index=1 if is_udp_free else (2 if is_beast_read else 0),
                        fn_symbol=sym,
                        fn_display=unit.qualified_name,
                        catalog_rule=f"cpp.source.socket.{call.method_or_func}",
                        model_name=api_name,
                    )
                    assert ep.location is not None
                    ep_flow = _TaintFlow(
                        ep,
                        (_StepSpec(ep.location, "source", sym, _slice_text(source, call.start_byte, call.end_byte)),),
                        depth,
                    )
                    buf_arg_idx = 1 if is_udp_free else (2 if is_beast_read else 0)
                    if buf_arg_idx < len(call.args):
                        buf_var = _primary_buffer_ident(tokens, call.args[buf_arg_idx][0], call.args[buf_arg_idx][1])
                        if buf_var:
                            env[buf_var].append(ep_flow)
                    if is_beast_read and len(call.args) >= 2:
                        bvar = _primary_buffer_ident(tokens, call.args[1][0], call.args[1][1])
                        if bvar:
                            env[bvar].append(ep_flow)
                    for back in range(call.idx - 1, max(stmt_s - 1, unit.body_start_idx - 1), -1):
                        if tokens[back].text == "=" and back > stmt_s and tokens[back - 1].kind == "IDENT":
                            env[tokens[back - 1].text].append(ep_flow)
                            break

                if not call.is_member and call.method_or_func == "curl_easy_setopt" and len(call.args) >= 3:
                    handle_vars = _idents_in_range(tokens, call.args[0][0], call.args[0][1])
                    val_flows = _flows_for_idents(_idents_in_range(tokens, call.args[2][0], call.args[2][1]))
                    for hvar in handle_vars:
                        env[hvar].extend(val_flows)

                if not call.is_member and call.method_or_func in {"strcpy", "strncpy", "strcat", "strncat", "memcpy", "memmove", "sprintf", "snprintf"} and len(call.args) >= 2:
                    dst_var = _primary_buffer_ident(tokens, call.args[0][0], call.args[0][1])
                    src_flows = _flows_for_idents(
                        [v for s_i, e_i in call.args[1:] for v in _idents_in_range(tokens, s_i, e_i)]
                    )
                    if dst_var and src_flows:
                        dst_loc = _span_location(
                            source, path, collector.snapshot, tokens[call.args[0][0]].start_byte, tokens[call.args[0][1] - 1].end_byte
                        )
                        sym = _unit_symbol(unit)
                        for fl in src_flows:
                            env[dst_var].append(
                                _TaintFlow(fl.entry, (*fl.steps, _StepSpec(dst_loc, "step", sym, dst_var)), fl.call_depth)
                            )

                sink_entry = call_sink_map.get((unit.unit_id, call.lparen_idx))
                if sink_entry is not None:
                    sf, tvars, sstep = sink_entry
                    for fl in _flows_for_idents(tvars):
                        collector.ensure_dataflow_path(source=source, path=path, flow=fl, sink_fact=sf, sink_step=sstep)

                if depth < max_depth:
                    targets: list[_CppUnit] = []
                    if not call.is_member:
                        targets = list(fns_by_qual.get(call.qualified_callee) or fns_by_simple.get(call.method_or_func) or ())
                        if not targets and call.method_or_func in lambda_vars_by_unit.get(unit.unit_id, {}):
                            targets = [lambda_vars_by_unit[unit.unit_id][call.method_or_func]]
                    else:
                        if call.method_or_func in fns_by_simple and call.method_or_func not in _HTTP_ROUTE_METHODS and call.method_or_func not in _HTTP_CLIENT_METHODS:
                            targets = list(fns_by_simple.get(call.method_or_func, ()))
                        for a_s, a_e in call.args:
                            lam = _resolve_handler_arg(unit, a_s, a_e)
                            if lam is not None and lam.is_lambda and lam.unit_id not in route_bound_units and lam.unit_id not in call_stack:
                                _trace_unit(lam, env, call_stack | {lam.unit_id}, depth + 1)
                    for tgt in targets[:4]:
                        if tgt.unit_id in call_stack:
                            continue
                        callee_env: dict[str, list[_TaintFlow]] = defaultdict(list)
                        caller_sym = _unit_symbol(unit)
                        callee_sym = _unit_symbol(tgt)
                        for arg_i, (a_s, a_e) in enumerate(call.args):
                            if arg_i >= len(tgt.params) or a_s >= a_e:
                                continue
                            arg_flows = _flows_for_idents(_idents_in_range(tokens, a_s, a_e))
                            if not arg_flows:
                                continue
                            arg_loc = _span_location(
                                source, path, collector.snapshot, tokens[a_s].start_byte, tokens[a_e - 1].end_byte
                            )
                            arg_disp = _slice_text(source, tokens[a_s].start_byte, tokens[a_e - 1].end_byte)
                            param = tgt.params[arg_i]
                            param_loc = _span_location(source, path, collector.snapshot, param.start_byte, param.end_byte)
                            for fl in arg_flows:
                                callee_env[param.name].append(
                                    _TaintFlow(
                                        entry=fl.entry,
                                        steps=(
                                            *fl.steps,
                                            _StepSpec(arg_loc, "call", caller_sym, arg_disp),
                                            _StepSpec(param_loc, "step", callee_sym, param.name),
                                        ),
                                        call_depth=fl.call_depth + 1,
                                    )
                                )
                        if callee_env:
                            ret_flows = _trace_unit(tgt, callee_env, call_stack | {tgt.unit_id}, depth + 1)
                            if ret_flows:
                                for back in range(call.idx - 1, max(stmt_s - 1, unit.body_start_idx - 1), -1):
                                    if tokens[back].text == "=" and back > stmt_s and tokens[back - 1].kind == "IDENT":
                                        env[tokens[back - 1].text].extend(ret_flows)
                                        break

            if tokens[idx].text == ";":
                if stmt_s < idx:
                    if tokens[stmt_s].text == "return":
                        return_flows.extend(_flows_for_idents(_idents_in_range(tokens, stmt_s + 1, idx)))
                    else:
                        eq_pos = next((k for k in range(stmt_s, idx) if tokens[k].text in {"=", "+="}), None)
                        if eq_pos is not None and eq_pos > stmt_s and tokens[eq_pos - 1].kind == "IDENT":
                            lhs_tok = tokens[eq_pos - 1]
                            rhs_flows = _flows_for_idents(_idents_in_range(tokens, eq_pos + 1, idx))
                            if rhs_flows:
                                lhs_loc = _span_location(source, path, collector.snapshot, lhs_tok.start_byte, lhs_tok.end_byte)
                                sym = _unit_symbol(unit)
                                for fl in rhs_flows:
                                    env[lhs_tok.text].append(
                                        _TaintFlow(fl.entry, (*fl.steps, _StepSpec(lhs_loc, "step", sym, lhs_tok.text)), fl.call_depth)
                                    )
                        else:
                            shr_pos = next((k for k in range(stmt_s + 1, idx - 1) if tokens[k].text == ">>"), None)
                            if shr_pos is not None and tokens[shr_pos + 1].kind == "IDENT":
                                src_flows = _flows_for_idents(_idents_in_range(tokens, stmt_s, shr_pos))
                                dst_tok = tokens[shr_pos + 1]
                                if src_flows:
                                    dst_loc = _span_location(source, path, collector.snapshot, dst_tok.start_byte, dst_tok.end_byte)
                                    sym = _unit_symbol(unit)
                                    for fl in src_flows:
                                        env[dst_tok.text].append(
                                            _TaintFlow(fl.entry, (*fl.steps, _StepSpec(dst_loc, "step", sym, dst_tok.text)), fl.call_depth)
                                        )
                            else:
                                for k in range(stmt_s + 2, idx):
                                    if tokens[k].text in {"(", "{"} and k in match_open and tokens[k - 1].kind == "IDENT":
                                        lhs_tok = tokens[k - 1]
                                        if lhs_tok.text not in fns_by_simple and tokens[k - 2].kind == "IDENT":
                                            rhs_flows = _flows_for_idents(_idents_in_range(tokens, k + 1, match_open[k]))
                                            if rhs_flows:
                                                lhs_loc = _span_location(source, path, collector.snapshot, lhs_tok.start_byte, lhs_tok.end_byte)
                                                sym = _unit_symbol(unit)
                                                for fl in rhs_flows:
                                                    env[lhs_tok.text].append(
                                                        _TaintFlow(fl.entry, (*fl.steps, _StepSpec(lhs_loc, "step", sym, lhs_tok.text)), fl.call_depth)
                                                    )
                                        break
                stmt_s = idx + 1
            elif tokens[idx].text in {"{", "}"}:
                stmt_s = idx + 1
            idx += 1

        return return_flows

    for unit in units:
        _trace_unit(unit, {}, frozenset({unit.unit_id}), 0)


# ---------------------------------------------------------------------------
# Python AST model & taint extractor
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _PyUnit:
    qual_name: str
    name: str
    class_name: str | None
    is_http_handler_class: bool
    node: ast.FunctionDef | ast.AsyncFunctionDef
    params: list[tuple[str, int, int]]
    name_start_byte: int
    name_end_byte: int
    symbol_id: str = ""


def _py_node_bytes(source: SourceFile, node: ast.AST) -> tuple[int, int]:
    lineno = getattr(node, "lineno", 1)
    col = getattr(node, "col_offset", 0)
    end_lineno = getattr(node, "end_lineno", lineno)
    end_col = getattr(node, "end_col_offset", col + 1)
    s_byte = source.line_starts[max(0, min(lineno - 1, len(source.line_starts) - 1))] + col
    e_byte = source.line_starts[max(0, min(end_lineno - 1, len(source.line_starts) - 1))] + end_col
    return s_byte, max(s_byte, e_byte)


def _py_dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _py_dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    if isinstance(node, ast.Call):
        prefix = _py_dotted_name(node.func)
        return f"{prefix}()" if prefix else ""
    return ""


def _py_expr_idents(node: ast.AST) -> list[str]:
    out: list[str] = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load):
            out.append(sub.id)
        elif isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name) and sub.value.id == "self":
            out.append(f"self.{sub.attr}")
    return list(dict.fromkeys(out))


def _py_target_names(target: ast.AST) -> list[tuple[str, ast.AST]]:
    if isinstance(target, ast.Name):
        return [(target.id, target)]
    if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == "self":
        return [(f"self.{target.attr}", target)]
    if isinstance(target, (ast.Tuple, ast.List)):
        items: list[tuple[str, ast.AST]] = []
        for elt in target.elts:
            items.extend(_py_target_names(elt))
        return items
    return []


def _extract_python_file(
    *,
    source: SourceFile,
    path: str,
    collector: _FactCollector,
    max_depth: int,
) -> None:
    try:
        text = source.data.decode("utf-8")
        tree = parse_python(text, path=path)
    except (UnicodeDecodeError, SyntaxError):
        return

    py_units: list[_PyUnit] = []
    fns_by_qual: dict[str, _PyUnit] = {}
    fns_by_name: dict[str, list[_PyUnit]] = defaultdict(list)

    def _register_py_fn(
        fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
        cls_name: str | None,
        is_http_cls: bool,
    ) -> None:
        qname = f"{cls_name}.{fn_node.name}" if cls_name else fn_node.name
        line_start = source.line_starts[fn_node.lineno - 1]
        line_end = source.line_starts[fn_node.lineno] if fn_node.lineno < len(source.line_starts) else source.size
        line_bytes = source.data[line_start:line_end]
        idx_in_line = line_bytes.find(fn_node.name.encode("utf-8"), fn_node.col_offset)
        if idx_in_line >= 0:
            ns = line_start + idx_in_line
            ne = ns + len(fn_node.name.encode("utf-8"))
        else:
            ns, ne = _py_node_bytes(source, fn_node)
        params: list[tuple[str, int, int]] = []
        for arg in fn_node.args.args:
            ps, pe = _py_node_bytes(source, arg)
            params.append((arg.arg, ps, pe))
        unit = _PyUnit(
            qual_name=qname,
            name=fn_node.name,
            class_name=cls_name,
            is_http_handler_class=is_http_cls,
            node=fn_node,
            params=params,
            name_start_byte=ns,
            name_end_byte=ne,
        )
        py_units.append(unit)
        fns_by_qual[qname] = unit
        fns_by_name[fn_node.name].append(unit)

    for top in tree.body:
        if isinstance(top, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _register_py_fn(top, None, False)
        elif isinstance(top, ast.ClassDef):
            bases = {_py_dotted_name(b).rsplit(".", 1)[-1] for b in top.bases}
            has_do_verb = any(
                isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and m.name in _PY_HTTP_METHODS
                for m in top.body
            )
            is_http_cls = has_do_verb or bool(
                bases & {
                    "BaseHTTPRequestHandler",
                    "SimpleHTTPRequestHandler",
                    "CGIHTTPRequestHandler",
                    "StreamRequestHandler",
                    "DatagramRequestHandler",
                }
            )
            for member in top.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    _register_py_fn(member, top.name, is_http_cls)

    if not py_units:
        return

    def _py_symbol(unit: _PyUnit) -> str:
        if not unit.symbol_id:
            unit.symbol_id = collector.ensure_symbol(
                source=source,
                path=path,
                name=unit.name,
                qualified_name=unit.qual_name,
                name_start_byte=unit.name_start_byte,
                name_end_byte=unit.name_end_byte,
            )
        return unit.symbol_id

    def _classify_py_sink(
        call_node: ast.Call,
        client_vars: Mapping[str, str],
    ) -> tuple[SinkClass, str, str, str, int | None, ast.AST, list[str]] | None:
        dotted = _py_dotted_name(call_node.func)
        simple = dotted.rsplit(".", 1)[-1]
        recv = dotted.rsplit(".", 1)[0] if "." in dotted else ""

        if dotted in {"urllib.request.urlopen", "urlopen", "urllib.request.urlretrieve", "urlretrieve"}:
            op = call_node.args[0] if call_node.args else call_node
            return (SinkClass.SERVER_SIDE_REQUEST, "CWE-918", dotted, "py.sink.http.urlopen", 0 if call_node.args else None, op, _py_expr_idents(call_node))
        if recv in {"requests", "httpx"} and simple in _PY_HTTP_VERBS:
            arg_idx = 1 if simple == "request" and len(call_node.args) >= 2 else 0
            op = call_node.args[arg_idx] if arg_idx < len(call_node.args) else call_node
            return (SinkClass.SERVER_SIDE_REQUEST, "CWE-918", dotted, f"py.sink.http.{recv}_{simple}", arg_idx if call_node.args else None, op, _py_expr_idents(call_node))
        if recv in client_vars and client_vars[recv] in {"requests", "httpx"} and simple in _PY_HTTP_VERBS:
            arg_idx = 1 if simple == "request" and len(call_node.args) >= 2 else 0
            op = call_node.args[arg_idx] if arg_idx < len(call_node.args) else call_node
            return (SinkClass.SERVER_SIDE_REQUEST, "CWE-918", dotted, f"py.sink.http.client_{simple}", arg_idx if call_node.args else None, op, [recv, *_py_expr_idents(call_node)])
        if simple == "request" and (
            recv in {"HTTPConnection()", "HTTPSConnection()", "http.client.HTTPConnection()", "http.client.HTTPSConnection()"}
            or client_vars.get(recv) == "http_connection"
        ):
            arg_idx = 1 if len(call_node.args) >= 2 else 0
            op = call_node.args[arg_idx] if arg_idx < len(call_node.args) else call_node
            tvars = ([recv] if recv in client_vars else []) + _py_expr_idents(call_node)
            return (SinkClass.SERVER_SIDE_REQUEST, "CWE-918", "HTTPConnection.request", "py.sink.http.http_connection_request", arg_idx if call_node.args else None, op, tvars)

        if simple in {"execute", "executemany", "executescript"} and recv:
            op = call_node.args[0] if call_node.args else call_node
            return (SinkClass.SQL_QUERY, "CWE-89", dotted, f"py.sink.sql.{simple}", 0 if call_node.args else None, op, _py_expr_idents(op))

        if dotted in {"hashlib.md5", "hashlib.sha1", "md5", "sha1"}:
            op = call_node.args[0] if call_node.args else call_node
            return (SinkClass.CRYPTO_MISUSE, "CWE-328", dotted, f"py.sink.crypto.{simple}", 0 if call_node.args else None, op, _py_expr_idents(call_node))
        if dotted == "hashlib.new" and call_node.args and isinstance(call_node.args[0], ast.Constant) and str(call_node.args[0].value).lower() in _PY_WEAK_HASHES:
            return (SinkClass.CRYPTO_MISUSE, "CWE-328", "hashlib.new", "py.sink.crypto.hashlib_new_weak", 0, call_node.args[0], _py_expr_idents(call_node))
        if dotted in {"hmac.new", "hmac.HMAC", "hmac.digest"}:
            digest_arg: ast.AST | None = call_node.args[2] if len(call_node.args) >= 3 else None
            for kw in call_node.keywords:
                if kw.arg == "digestmod":
                    digest_arg = kw.value
            weak = digest_arg is None and dotted != "hmac.digest"
            if digest_arg is not None:
                d_txt = str(digest_arg.value).lower() if isinstance(digest_arg, ast.Constant) else _py_dotted_name(digest_arg).lower()
                if any(w in d_txt for w in _PY_WEAK_HASHES):
                    weak = True
            if weak:
                op = digest_arg if digest_arg is not None else call_node
                return (SinkClass.CRYPTO_MISUSE, "CWE-328", dotted, "py.sink.crypto.hmac_weak_digest", 2 if digest_arg is not None else None, op, _py_expr_idents(call_node))
        if recv == "random" and simple in {"random", "randint", "randrange", "choice", "choices", "getrandbits", "seed", "randbytes"}:
            op = call_node.args[0] if call_node.args else call_node
            return (SinkClass.CRYPTO_MISUSE, "CWE-338", dotted, f"py.sink.prng.random_{simple}", 0 if call_node.args else None, op, _py_expr_idents(call_node))
        if ".".join(dotted.split(".")[-2:]) in {"ARC4.new", "DES.new", "DES3.new", "hashes.MD5", "hashes.SHA1", "algorithms.ARC4", "algorithms.TripleDES"}:
            op = call_node.args[0] if call_node.args else call_node
            return (SinkClass.CRYPTO_MISUSE, "CWE-327", dotted, "py.sink.crypto.weak_cipher", 0 if call_node.args else None, op, _py_expr_idents(call_node))

        if dotted in {
            "os.system", "os.popen", "os.execl", "os.execle", "os.execlp", "os.execlpe",
            "os.execv", "os.execve", "os.execvp", "os.execvpe",
            "subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen",
            "asyncio.create_subprocess_shell",
        }:
            op = call_node.args[0] if call_node.args else call_node
            return (SinkClass.COMMAND_EXECUTION, "CWE-78", dotted, f"py.sink.cmd.{simple}", 0 if call_node.args else None, op, _py_expr_idents(call_node))

        if dotted in {"eval", "exec"}:
            op = call_node.args[0] if call_node.args else call_node
            return (SinkClass.CODE_INJECTION, "CWE-94", dotted, f"py.sink.code.{dotted}", 0 if call_node.args else None, op, _py_expr_idents(call_node))
        if dotted in {"pickle.loads", "pickle.load", "yaml.load", "yaml.unsafe_load", "marshal.loads"}:
            op = call_node.args[0] if call_node.args else call_node
            return (SinkClass.DESERIALIZATION, "CWE-502", dotted, f"py.sink.deser.{simple}", 0 if call_node.args else None, op, _py_expr_idents(call_node))
        if dotted in {"open", "os.open", "send_file"}:
            op = call_node.args[0] if call_node.args else call_node
            return (SinkClass.PATH_ACCESS, "CWE-22", dotted, f"py.sink.path.{simple}", 0 if call_node.args else None, op, _py_expr_idents(op))
        if dotted == "render_template_string":
            op = call_node.args[0] if call_node.args else call_node
            return (SinkClass.TEMPLATE_INJECTION, "CWE-1336", dotted, "py.sink.template.render_template_string", 0 if call_node.args else None, op, _py_expr_idents(call_node))

        return None

    def _find_py_http_sources_in_expr(unit: _PyUnit, expr: ast.AST) -> list[_TaintFlow]:
        flows: list[_TaintFlow] = []
        sym = _py_symbol(unit)
        visited_subtrees: set[int] = set()

        def _visit(node: ast.AST) -> None:
            if id(node) in visited_subtrees:
                return
            if isinstance(node, ast.Call):
                dotted = _py_dotted_name(node.func)
                if unit.is_http_handler_class and "()" not in dotted and dotted.startswith(("self.rfile.", "self.headers.")):
                    s_b, e_b = _py_node_bytes(source, node)
                    disp = _slice_text(source, s_b, e_b)
                    ep = collector.ensure_entry_point(
                        source=source,
                        path=path,
                        start_byte=s_b,
                        end_byte=e_b,
                        source_class=SourceClass.REMOTE,
                        display=disp,
                        node_kind="call",
                        api_name=dotted,
                        index=0,
                        fn_symbol=sym,
                        fn_display=unit.qual_name,
                        catalog_rule="py.source.http.base_http_request_handler",
                        model_name=dotted,
                    )
                    assert ep.location is not None
                    flows.append(_TaintFlow(ep, (_StepSpec(ep.location, "source", sym, disp),), 0))
                    for sub in ast.walk(node.func):
                        visited_subtrees.add(id(sub))
                elif dotted.endswith((".recvfrom", ".recv", ".recvmsg")):
                    s_b, e_b = _py_node_bytes(source, node)
                    disp = _slice_text(source, s_b, e_b)
                    ep = collector.ensure_entry_point(
                        source=source,
                        path=path,
                        start_byte=s_b,
                        end_byte=e_b,
                        source_class=SourceClass.REMOTE,
                        display=disp,
                        node_kind="call",
                        api_name=dotted.rsplit(".", 1)[-1],
                        index=0,
                        fn_symbol=sym,
                        fn_display=unit.qual_name,
                        catalog_rule="py.source.socket.recv",
                        model_name=dotted,
                    )
                    assert ep.location is not None
                    flows.append(_TaintFlow(ep, (_StepSpec(ep.location, "source", sym, disp),), 0))
            elif isinstance(node, ast.Subscript) and unit.is_http_handler_class:
                base_d = _py_dotted_name(node.value)
                if base_d == "self.headers":
                    s_b, e_b = _py_node_bytes(source, node)
                    disp = _slice_text(source, s_b, e_b)
                    ep = collector.ensure_entry_point(
                        source=source,
                        path=path,
                        start_byte=s_b,
                        end_byte=e_b,
                        source_class=SourceClass.REMOTE,
                        display=disp,
                        node_kind="attribute",
                        api_name="self.headers",
                        index=0,
                        fn_symbol=sym,
                        fn_display=unit.qual_name,
                        catalog_rule="py.source.http.base_http_request_handler",
                        model_name="self.headers",
                    )
                    assert ep.location is not None
                    flows.append(_TaintFlow(ep, (_StepSpec(ep.location, "source", sym, disp),), 0))
                    for sub in ast.walk(node):
                        visited_subtrees.add(id(sub))
                    return
            elif isinstance(node, ast.Attribute) and unit.is_http_handler_class:
                dotted = _py_dotted_name(node)
                if dotted in {"self.path", "self.headers", "self.rfile", "self.requestline", "self.raw_requestline"}:
                    s_b, e_b = _py_node_bytes(source, node)
                    disp = _slice_text(source, s_b, e_b)
                    ep = collector.ensure_entry_point(
                        source=source,
                        path=path,
                        start_byte=s_b,
                        end_byte=e_b,
                        source_class=SourceClass.REMOTE,
                        display=disp,
                        node_kind="attribute",
                        api_name=dotted,
                        index=0,
                        fn_symbol=sym,
                        fn_display=unit.qual_name,
                        catalog_rule="py.source.http.base_http_request_handler",
                        model_name=dotted,
                    )
                    assert ep.location is not None
                    flows.append(_TaintFlow(ep, (_StepSpec(ep.location, "source", sym, disp),), 0))
                    visited_subtrees.add(id(node))
                    return
            for child in ast.iter_child_nodes(node):
                _visit(child)

        _visit(expr)
        return flows

    def _trace_py_unit(
        unit: _PyUnit,
        incoming_env: Mapping[str, list[_TaintFlow]],
        call_stack: frozenset[str],
        depth: int,
    ) -> list[_TaintFlow]:
        env: dict[str, list[_TaintFlow]] = defaultdict(list)
        for k, v in incoming_env.items():
            env[k].extend(v)
        client_vars: dict[str, str] = {}
        return_flows: list[_TaintFlow] = []
        saw_explicit_http_source = False

        is_decorated_route = any(
            any(tok in _py_dotted_name(dec) for tok in ("route", "get", "post", "put", "delete", "patch"))
            for dec in unit.node.decorator_list
        )
        if is_decorated_route and depth == 0:
            sym = _py_symbol(unit)
            for p_idx, (pname, ps, pe) in enumerate(unit.params):
                if pname == "self":
                    continue
                ep = collector.ensure_entry_point(
                    source=source,
                    path=path,
                    start_byte=ps,
                    end_byte=pe,
                    source_class=SourceClass.REMOTE,
                    display=pname,
                    node_kind="parameter",
                    api_name="route_parameter",
                    index=p_idx,
                    fn_symbol=sym,
                    fn_display=unit.qual_name,
                    catalog_rule="py.source.http.route_parameter",
                    model_name="route-parameter",
                )
                assert ep.location is not None
                env[pname].append(_TaintFlow(ep, (_StepSpec(ep.location, "source", sym, pname),), 0))

        def _flows_for_expr(expr: ast.AST) -> list[_TaintFlow]:
            nonlocal saw_explicit_http_source
            direct_src = _find_py_http_sources_in_expr(unit, expr)
            if direct_src:
                saw_explicit_http_source = True
            seen_ep: set[str] = set()
            combined: list[_TaintFlow] = []
            for fl in direct_src:
                if fl.entry.identity.value not in seen_ep:
                    seen_ep.add(fl.entry.identity.value)
                    combined.append(fl)
            for ident in _py_expr_idents(expr):
                for fl in env.get(ident, ()):
                    if fl.entry.identity.value not in seen_ep:
                        seen_ep.add(fl.entry.identity.value)
                        combined.append(fl)
            return combined

        def _eval_calls_in_expr(expr: ast.AST) -> list[_TaintFlow]:
            helper_ret_flows: list[_TaintFlow] = []
            for sub in ast.walk(expr):
                if isinstance(sub, ast.Compare):
                    if any(isinstance(op, (ast.Eq, ast.NotEq)) for op in sub.ops):
                        cmp_idents = _py_expr_idents(sub)
                        if any(_MAC_IDENT_RE.search(i.rsplit(".", 1)[-1]) for i in cmp_idents):
                            sym = _py_symbol(unit)
                            cs, ce = _py_node_bytes(source, sub)
                            disp = _slice_text(source, cs, ce)
                            sf = collector.ensure_sink_site(
                                source=source,
                                path=path,
                                start_byte=cs,
                                end_byte=ce,
                                operand_start_byte=cs,
                                operand_end_byte=ce,
                                sink_class=SinkClass.CRYPTO_MISUSE,
                                cwe_family="CWE-208",
                                api_display="operator==",
                                sink_display=disp,
                                argument_index=0,
                                fn_symbol=sym,
                                fn_display=unit.qual_name,
                                catalog_rule="py.sink.crypto.timing_eq",
                                model_name="non-constant-time-mac-compare",
                            )
                            assert sf.location is not None
                            for fl in _flows_for_expr(sub):
                                collector.ensure_dataflow_path(
                                    source=source, path=path, flow=fl, sink_fact=sf,
                                    sink_step=_StepSpec(sf.location, "sink", sym, disp),
                                )
                if not isinstance(sub, ast.Call):
                    continue
                classified = _classify_py_sink(sub, client_vars)
                if classified is not None:
                    s_class, cwe, api_disp, rule_id, arg_idx, op_node, tvars = classified
                    sym = _py_symbol(unit)
                    cs, ce = _py_node_bytes(source, sub)
                    os_b, oe_b = _py_node_bytes(source, op_node)
                    disp = _slice_text(source, cs, ce)
                    sf = collector.ensure_sink_site(
                        source=source,
                        path=path,
                        start_byte=cs,
                        end_byte=ce,
                        operand_start_byte=os_b,
                        operand_end_byte=oe_b,
                        sink_class=s_class,
                        cwe_family=cwe,
                        api_display=api_disp,
                        sink_display=disp,
                        argument_index=arg_idx,
                        fn_symbol=sym,
                        fn_display=unit.qual_name,
                        catalog_rule=rule_id,
                        model_name=api_disp,
                    )
                    op_loc = _span_location(source, path, collector.snapshot, os_b, oe_b)
                    sstep = _StepSpec(op_loc, "sink", sym, disp)
                    expr_flows = _flows_for_expr(sub)
                    for tvar in tvars:
                        for fl in env.get(tvar, ()):
                            if all(x.entry.identity.value != fl.entry.identity.value for x in expr_flows):
                                expr_flows.append(fl)
                    for fl in expr_flows:
                        collector.ensure_dataflow_path(source=source, path=path, flow=fl, sink_fact=sf, sink_step=sstep)

                if depth < max_depth:
                    dotted = _py_dotted_name(sub.func)
                    targets: list[_PyUnit] = []
                    if dotted.startswith("self.") and unit.class_name:
                        mname = dotted.split(".", 1)[1]
                        cand = fns_by_qual.get(f"{unit.class_name}.{mname}")
                        if cand is not None:
                            targets = [cand]
                    elif "." not in dotted and dotted in fns_by_name:
                        targets = list(fns_by_name[dotted])
                    for tgt in targets[:4]:
                        if tgt.qual_name in call_stack:
                            continue
                        callee_env: dict[str, list[_TaintFlow]] = defaultdict(list)
                        caller_sym = _py_symbol(unit)
                        callee_sym = _py_symbol(tgt)
                        param_offset = 1 if (tgt.params and tgt.params[0][0] == "self") else 0
                        for arg_i, arg_node in enumerate(sub.args):
                            p_idx = arg_i + param_offset
                            if p_idx >= len(tgt.params):
                                continue
                            aflows = _flows_for_expr(arg_node)
                            if not aflows:
                                continue
                            as_b, ae_b = _py_node_bytes(source, arg_node)
                            arg_loc = _span_location(source, path, collector.snapshot, as_b, ae_b)
                            arg_disp = _slice_text(source, as_b, ae_b)
                            pname, ps_b, pe_b = tgt.params[p_idx]
                            ploc = _span_location(source, path, collector.snapshot, ps_b, pe_b)
                            for fl in aflows:
                                callee_env[pname].append(
                                    _TaintFlow(
                                        entry=fl.entry,
                                        steps=(
                                            *fl.steps,
                                            _StepSpec(arg_loc, "call", caller_sym, arg_disp),
                                            _StepSpec(ploc, "step", callee_sym, pname),
                                        ),
                                        call_depth=fl.call_depth + 1,
                                    )
                                )
                        if callee_env or (dotted.startswith("self.") and not sub.args):
                            rflows = _trace_py_unit(tgt, callee_env, call_stack | {tgt.qual_name}, depth + 1)
                            helper_ret_flows.extend(rflows)
            return helper_ret_flows

        def _walk_stmts(stmts: Sequence[ast.stmt]) -> None:
            for stmt in stmts:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                if isinstance(stmt, ast.Assign):
                    if isinstance(stmt.value, ast.Call):
                        cdotted = _py_dotted_name(stmt.value.func)
                        kind_tag = ""
                        if cdotted in {"HTTPConnection", "HTTPSConnection", "http.client.HTTPConnection", "http.client.HTTPSConnection"}:
                            kind_tag = "http_connection"
                        elif cdotted in {"httpx.Client", "httpx.AsyncClient"}:
                            kind_tag = "httpx"
                        elif cdotted == "requests.Session":
                            kind_tag = "requests"
                        if kind_tag:
                            for t in stmt.targets:
                                for tname, _ in _py_target_names(t):
                                    client_vars[tname] = kind_tag
                    rflows = _flows_for_expr(stmt.value)
                    hflows = _eval_calls_in_expr(stmt.value)
                    all_rhs = [*rflows, *(f for f in hflows if all(x.entry.identity.value != f.entry.identity.value for x in rflows))]
                    if all_rhs:
                        sym = _py_symbol(unit)
                        for tgt in stmt.targets:
                            for tname, tnode in _py_target_names(tgt):
                                ts_b, te_b = _py_node_bytes(source, tnode)
                                tloc = _span_location(source, path, collector.snapshot, ts_b, te_b)
                                for fl in all_rhs:
                                    env[tname].append(
                                        _TaintFlow(fl.entry, (*fl.steps, _StepSpec(tloc, "step", sym, tname)), fl.call_depth)
                                    )
                elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                    rflows = _flows_for_expr(stmt.value)
                    hflows = _eval_calls_in_expr(stmt.value)
                    all_rhs = [*rflows, *hflows]
                    if all_rhs:
                        sym = _py_symbol(unit)
                        for tname, tnode in _py_target_names(stmt.target):
                            ts_b, te_b = _py_node_bytes(source, tnode)
                            tloc = _span_location(source, path, collector.snapshot, ts_b, te_b)
                            for fl in all_rhs:
                                env[tname].append(
                                    _TaintFlow(fl.entry, (*fl.steps, _StepSpec(tloc, "step", sym, tname)), fl.call_depth)
                                )
                elif isinstance(stmt, ast.AugAssign):
                    rflows = _flows_for_expr(stmt.value)
                    hflows = _eval_calls_in_expr(stmt.value)
                    all_rhs = [*rflows, *hflows]
                    if all_rhs:
                        sym = _py_symbol(unit)
                        for tname, tnode in _py_target_names(stmt.target):
                            ts_b, te_b = _py_node_bytes(source, tnode)
                            tloc = _span_location(source, path, collector.snapshot, ts_b, te_b)
                            for fl in all_rhs:
                                env[tname].append(
                                    _TaintFlow(fl.entry, (*fl.steps, _StepSpec(tloc, "step", sym, tname)), fl.call_depth)
                                )
                elif isinstance(stmt, ast.Return) and stmt.value is not None:
                    rflows = _flows_for_expr(stmt.value)
                    hflows = _eval_calls_in_expr(stmt.value)
                    return_flows.extend([*rflows, *hflows])
                elif isinstance(stmt, ast.Expr):
                    _flows_for_expr(stmt.value)
                    _eval_calls_in_expr(stmt.value)
                elif isinstance(stmt, ast.If):
                    _flows_for_expr(stmt.test)
                    _eval_calls_in_expr(stmt.test)
                    _walk_stmts(stmt.body)
                    _walk_stmts(stmt.orelse)
                elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                    iflows = _flows_for_expr(stmt.iter)
                    _eval_calls_in_expr(stmt.iter)
                    if iflows:
                        sym = _py_symbol(unit)
                        for tname, tnode in _py_target_names(stmt.target):
                            ts_b, te_b = _py_node_bytes(source, tnode)
                            tloc = _span_location(source, path, collector.snapshot, ts_b, te_b)
                            for fl in iflows:
                                env[tname].append(
                                    _TaintFlow(fl.entry, (*fl.steps, _StepSpec(tloc, "step", sym, tname)), fl.call_depth)
                                )
                    _walk_stmts(stmt.body)
                    _walk_stmts(stmt.orelse)
                elif isinstance(stmt, ast.While):
                    _flows_for_expr(stmt.test)
                    _eval_calls_in_expr(stmt.test)
                    _walk_stmts(stmt.body)
                    _walk_stmts(stmt.orelse)
                elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                    for item in stmt.items:
                        cflows = _flows_for_expr(item.context_expr)
                        _eval_calls_in_expr(item.context_expr)
                        if item.optional_vars is not None and cflows:
                            sym = _py_symbol(unit)
                            for tname, tnode in _py_target_names(item.optional_vars):
                                ts_b, te_b = _py_node_bytes(source, tnode)
                                tloc = _span_location(source, path, collector.snapshot, ts_b, te_b)
                                for fl in cflows:
                                    env[tname].append(
                                        _TaintFlow(fl.entry, (*fl.steps, _StepSpec(tloc, "step", sym, tname)), fl.call_depth)
                                    )
                    _walk_stmts(stmt.body)
                elif isinstance(stmt, ast.Try):
                    _walk_stmts(stmt.body)
                    for handler in stmt.handlers:
                        _walk_stmts(handler.body)
                    _walk_stmts(stmt.orelse)
                    _walk_stmts(stmt.finalbody)

        _walk_stmts(unit.node.body)

        if depth == 0 and unit.is_http_handler_class and unit.name in _PY_HTTP_METHODS and not saw_explicit_http_source:
            sym = _py_symbol(unit)
            collector.ensure_entry_point(
                source=source,
                path=path,
                start_byte=unit.name_start_byte,
                end_byte=unit.name_end_byte,
                source_class=SourceClass.REMOTE,
                display=unit.qual_name,
                node_kind="parameter",
                api_name=f"BaseHTTPRequestHandler.{unit.name}",
                index=0,
                fn_symbol=sym,
                fn_display=unit.qual_name,
                catalog_rule="py.source.http.base_http_request_handler",
                model_name=f"BaseHTTPRequestHandler.{unit.name}",
            )

        return return_flows

    for unit in py_units:
        _trace_py_unit(unit, {}, frozenset({unit.qual_name}), 0)


# ---------------------------------------------------------------------------
# Public entrypoints
# ---------------------------------------------------------------------------


def extract_file_model_facts(
    *,
    path: str,
    source: SourceFile | bytes | str,
    scope: Mapping[str, Any] | None = None,
    target_snapshot: str = "target-sha256:" + "0" * 64,
    settings: GraphSettings | None = None,
    catalog_version: str | None = None,
    tool_version: str = "builtin",
    upstream: Sequence[Mapping[str, str]] = (),
) -> SyntacticModelResult:
    """Extract schema-valid ``graph-fact/1`` facts, symbols, and relations from one C/C++ or Python file."""
    if isinstance(source, str):
        src_obj = SourceFile.from_bytes(source.encode("utf-8"))
    elif isinstance(source, bytes):
        src_obj = SourceFile.from_bytes(source)
    else:
        src_obj = source
    norm_path = PurePosixPath(path).as_posix()
    lang = _canonical_language((scope or {}).get("language"), norm_path)
    scope_block = dict(
        scope
        or {
            "scope_id": f"syntactic-{lang or 'unknown'}",
            "language": lang or "unknown",
            "build_unit_id": None,
            "component_id": None,
        }
    )
    return supplement_scope_graph_facts(
        facts=(),
        symbols=(),
        relations=(),
        coverage=(),
        sources={norm_path: src_obj},
        scope=scope_block,
        target_snapshot=target_snapshot,
        settings=settings,
        catalog_version=catalog_version,
        tool_version=tool_version,
        upstream=upstream,
    )


def supplement_scope_graph_facts(
    *,
    facts: Sequence[GraphFact],
    symbols: Sequence[EntityRecord],
    relations: Sequence[RelationRecord],
    coverage: Sequence[CoverageRow] = (),
    sources: Mapping[str, SourceFile],
    scope: Mapping[str, Any],
    target_snapshot: str,
    settings: GraphSettings | None = None,
    catalog_version: str | None = None,
    tool_version: str = "builtin",
    upstream: Sequence[Mapping[str, str]] = (),
    dispositions: SourceDispositions | None = None,
    build_membership: Mapping[str, Any] | None = None,
) -> SyntacticModelResult:
    """Supplement one CodeQL scope's graph facts with missing C/C++ and Python HTTP/UDP/crypto/sink/path facts.

    A native scope is one build. ``build_membership`` (``build_membership.build_memberships``) lists the
    files that build read; facts of other files are kept but not direct-eligible. Without a list, the
    facts are kept as they are and marked as unknown.
    """
    cfg = settings or GraphSettings()
    collector = _FactCollector(
        scope=scope,
        target_snapshot=target_snapshot,
        settings=cfg,
        catalog_version=catalog_version,
        tool_version=tool_version,
        upstream=upstream,
        existing_facts=facts,
        existing_symbols=symbols,
        existing_relations=relations,
    )
    classify_disp = dispositions.classify if dispositions is not None else None
    scope_lang = str(scope.get("language") or "")
    max_depth = max(1, min(cfg.max_call_depth, 4))
    native = LANGUAGE_ALIASES.get(scope_lang.strip().lower()) == "cpp"
    if build_membership is not None and build_membership.get("compiled") is not None:
        build_membership = {**build_membership, "compiled": frozenset(build_membership["compiled"])}
    collector.compiled_unit = (build_membership or {}).get("build_unit_id")

    unread_gaps: list[str] = []
    for path in sorted(sources):
        if classify_disp is not None and classify_disp(path) != FIRST_PARTY:
            continue
        lang = _canonical_language(scope_lang, path)
        if sources[path].utf_16 and lang in {"cpp", "python"}:
            unread_gaps.append(f"syntactic_models: {path}: utf_16_source_not_parsed")
            continue
        collector.membership = file_membership(build_membership, path) if native and lang == "cpp" else None
        if lang == "cpp":
            _extract_cpp_file(source=sources[path], path=path, collector=collector, max_depth=max_depth)
        elif lang == "python":
            _extract_python_file(source=sources[path], path=path, collector=collector, max_depth=max_depth)

    total_added = sum(collector.added_counts.values())
    if total_added == 0:
        return SyntacticModelResult(
            facts=tuple(facts),
            symbols=tuple(symbols),
            relations=tuple(relations),
            coverage=tuple(coverage),
            summary={"rule": SYNTACTIC_MODELS_RULE, "added": {},
                     **({"gaps": unread_gaps} if unread_gaps else {})},
        )

    cap = cfg.max_facts_per_family_per_scope
    by_family: dict[Family, list[GraphFact]] = defaultdict(list)
    for fact in collector.facts_by_id.values():
        by_family[fact.family].append(fact)
    kept_facts: list[GraphFact] = []
    for fam in Family:
        # Files the build did not compile come last, so the cap never drops a compiled fact for one of them.
        ordered = sorted(by_family.get(fam, ()), key=lambda item: (
            item.payload["result"].get("build_membership") == NOT_COMPILED, item.identity.value))
        kept_facts.extend(ordered[:cap])
    kept_facts.sort(key=lambda item: item.identity.value)
    kept_symbols = sorted(collector.symbols_by_id.values(), key=lambda item: item.identity.value)

    existing_rel_ids = {r.relation_id for r in relations}
    local_ids = {f.identity.value for f in kept_facts} | {s.identity.value for s in kept_symbols}
    kept_relations: list[RelationRecord] = []
    for rel in sorted(
        collector.relations_by_id.values(),
        key=lambda item: (item.relation_id, canonical_json(item.payload or {})),
    ):
        if rel.relation_id in existing_rel_ids or (rel.source_id in local_ids and rel.target_id in local_ids):
            kept_relations.append(rel)

    member_counts: dict[str, Counter[str]] = defaultdict(Counter)
    for fact in kept_facts:
        if (state := fact.payload["result"].get("build_membership")) is not None:
            member_counts[fact.family.value][state] += 1
    member_gaps = {family: membership_gaps(build_membership, family, counts)
                   for family, counts in sorted(member_counts.items())}

    out_coverage: list[CoverageRow] = []
    for row in coverage:
        added_fam = int(collector.added_counts.get(row.family.value, 0))
        if added_fam <= 0:
            out_coverage.append(row)
            continue
        fam_count = sum(1 for f in kept_facts if f.family is row.family)
        new_counts = {**dict(row.counts), "syntactic_models": int(row.counts.get("syntactic_models", 0)) + added_fam}
        row_gaps = member_gaps.get(row.family.value, [])
        if not_compiled := member_counts[row.family.value][NOT_COMPILED]:
            new_counts["syntactic_not_compiled"] = not_compiled
        if row.status is Coverage.UNAVAILABLE:
            gap = f"syntactic_models_supplement: {added_fam} {row.family.value} fact(s) synthesized from accepted source"
            out_coverage.append(
                CoverageRow(
                    scope_id=row.scope_id,
                    family=row.family,
                    status=Coverage.PARTIAL,
                    gaps=tuple(dict.fromkeys([*row.gaps, gap, *row_gaps])),
                    facts=fam_count,
                    counts=new_counts,
                )
            )
        else:
            out_coverage.append(
                CoverageRow(
                    scope_id=row.scope_id,
                    family=row.family,
                    status=Coverage.PARTIAL if row_gaps else row.status,
                    gaps=tuple(dict.fromkeys([*row.gaps, *row_gaps])),
                    facts=fam_count,
                    counts=new_counts,
                )
            )

    return SyntacticModelResult(
        facts=tuple(kept_facts),
        symbols=tuple(kept_symbols),
        relations=tuple(kept_relations),
        coverage=tuple(out_coverage),
        summary={
            "rule": SYNTACTIC_MODELS_RULE,
            "added": {k: v for k, v in sorted(collector.added_counts.items()) if v},
            **({"gaps": gaps} if (gaps := [
                *unread_gaps, *(gap for values in member_gaps.values() for gap in values)]) else {}),
        },
    )


__all__ = [
    "METHOD_SYNTACTIC_MODEL",
    "SYNTACTIC_MODELS_RULE",
    "SyntacticModelResult",
    "extract_file_model_facts",
    "supplement_scope_graph_facts",
]
