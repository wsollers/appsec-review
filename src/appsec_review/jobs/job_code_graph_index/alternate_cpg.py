"""Universal multi-language Alternate CPG & inter-procedural CFG synthesis (T-169).

Synthesizes a deterministic Code Property Graph (``appsec-review/alternate-cpg/1``)
across all 9 target languages (``cpp``, ``java``, ``javascript``, ``python``,
``ruby``, ``go``, ``csharp``, ``rust``, ``php``) without Joern or SVF:

1. **Dual-seeded fusion**: merges Tree-sitter AST declarations, calls, and
   intra-procedural CFGs/guard dominators with CodeQL semantic graph facts
   (``call_site``, ``dataflow_path``, ``entry_point``, ``sink_site``, ``guard_fact``),
   CodeQL SARIF ``codeFlows``, C/C++ ``clangd`` symbol/call indices, target catalog
   declarations/symbol references, and framework/prioritization entrypoints.
2. **Syntactic fallback**: when CodeQL or ``clangd`` is absent or partial for a
   language, scope, or file, synthesizes inter-procedural ``CALLS``,
   ``ARG_TO_PARAM``, intra-procedural ``DEF_USE``, entrypoint links, and sink sites
   directly from Tree-sitter CFGs and symbol declarations, tagging every edge and
   path with ``resolution_tier``.
3. **Inter-procedural reachability & slicing**: provides deterministic cycle-safe
   path search (default ``max_hops = 14`` for the stored paths, configurable 1..16) preserving
   intermediate ``guard_dominators`` along every hop, plus bounded backward and
   forward CPG program slicing.
"""

from __future__ import annotations

from array import array
from bisect import bisect_right
from collections import Counter, defaultdict, deque
from collections.abc import Callable, Collection, Generator, Iterable, Iterator, Mapping, MutableMapping, Sequence
from contextlib import closing
from dataclasses import asdict, dataclass
from functools import lru_cache, partial
import gc
import hashlib
import heapq
import io
from itertools import groupby
import itertools
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
from typing import Any, BinaryIO, NamedTuple
import uuid
import zlib

from appsec_review.indexing.store import ShardSet, accepted_handoff, gap_reason_text, open_shard
from appsec_review.graph.correlate import (
    _flow_groups,
    _sarif_start_line,
    is_external_sarif_location,
    normalize_sarif_path,
)
from appsec_review.graph.contract import SourceClass
from appsec_review.config.declared_entry_points import DeclaredEntryPoint
from appsec_review.jobs.artifacts import TREE_SITTER_ACCEPTANCE
from appsec_review.jobs.job_code_graph_index.build_membership import NOT_COMPILED
from appsec_review.jobs.job_code_graph_index.call_targets import (
    COMPILER, FREE_FUNCTION, MAX_TARGETS, NAME_ONLY, QUALIFIED, CallTargets, Candidate, name_behind_call, plain_name,
)
from appsec_review.jobs.job_code_graph_index.cpg_spill import (
    BucketSpill,
    DigestTable,
    LoggedList,
    RecordStore,
    SortedRecords,
    SpillArea,
    SpillFile,
    ValueLog,
    decode_record,
    encode_record,
    framed_records,
    no_reader_processes,
    read_in_processes,
)
from appsec_review.jobs.job_code_graph_index.declared_entries import (
    DECLARED_LOCAL_SOURCE,
    DECLARED_SOURCE,
    DECLARED_SOURCES,
    MAX_ENTRIES_PER_NODE,
    DeclaredResolver,
    declared_record,
    declared_strength,
)
from appsec_review.jobs.job_code_graph_index.flow_direction import (
    CLOSURE_KIND,
    FLOW_KIND,
    STEP_CALL,
    STEP_KEEP,
    STEP_RETURN,
    STEP_UNKNOWN,
    UNKNOWN,
    FlowCalls,
    closure_step,
    name_only_call,
    path_kind,
    reported_direction,
    step_class,
)
from appsec_review.jobs.job_code_graph_index.function_identity import (
    all_definitions, between_functions, definition_key, same_definitions,
)
from appsec_review.jobs.job_code_graph_index.graph_sinks import NamedSink
from appsec_review.jobs.job_code_graph_index.path_selection import (
    FIRST_SUPPORT_RANK,
    MAX_CALLS,
    MAX_FOLDERS,
    NO_ROOM,
    NO_SINK,
    NO_START,
    TOO_FAR,
    WEAK_ONLY,
    ClassGap,
    GroupedEdges,
    PathGraph,
    SinkClass,
    StartFunction,
    class_gaps,
    edge_mark,
    is_weak_mark,
    is_support_code,
    select_paths,
    sink_distances,
)
from appsec_review.jobs.job_code_graph_index.sink_names import sink_by_name
from appsec_review.observability.spans import PhaseSequence, operation_phase
from appsec_review.review.dispositions import FIRST_PARTY, SourceDispositions
from appsec_review.review.models import IntegrityError
from appsec_review.runtime import host_sizing
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from appsec_review.storage.atomic import timed_fsync
from appsec_review.storage.shared import safe_path
from appsec_review.storage.validation import observed_digest, remember_digest, validation_scope
from appsec_review.retrieval import INDEX_SCHEMA, IndexBuilder, IndexIdentity
from appsec_review.retrieval._query_work import read_packed
from appsec_review.retrieval.cpg_index import ALTERNATE_CPG_SHARD_ID
from appsec_review.retrieval.model import (
    EntityKind,
    EntityRecord,
    LogicalIdentity,
    RelationKind,
    RelationRecord,
    SourceLocation,
    canonical_json,
    normalize_relative_path,
    sanitize_producer_data,
)
from appsec_review.retrieval.source_resolution import read_source_bytes, source_native
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage.whole_file import read_file_bytes

ALTERNATE_CPG_SCHEMA = "appsec-review/alternate-cpg/1"
# Calls on a stored path. A server's way from a message to its database can take a dozen.
DEFAULT_MAX_HOPS = 14
MAX_PATH_STATES = 1024
MAX_PATH_FRONTIER = 1024
MAX_NAMED_WITHOUT_PATH_BYTES = 900   # All gaps of the graph together have room for 3,800.
MAX_NAMED_SINK_CLASSES_BYTES = 1_000   # For all reasons why classes of sinks have no stored path, together.
MAX_TRAVERSAL_EDGES = 16384
# In total, for the further sinks of all start functions when a build has to choose its stored paths.
MAX_WIDE_PATH_STATES = 1_048_576
MAX_WIDE_TRAVERSAL_EDGES = 4_194_304
DEFAULT_STORED_PATHS = 2000
MAX_STORED_PATHS = 5000

SUPPORTED_LANGUAGES: tuple[str, ...] = (
    "cpp",
    "java",
    "javascript",
    "python",
    "ruby",
    "go",
    "csharp",
    "rust",
    "php",
)

RESOLUTION_TIERS: tuple[str, ...] = (
    "codeql_semantic",
    "clangd_semantic",
    "hybrid_fused",
    "syntactic_fallback",
)
_TIER_RANK: dict[str, int] = {
    "hybrid_fused": 0,
    "codeql_semantic": 1,
    "clangd_semantic": 2,
    "syntactic_fallback": 3,
}

CPG_NODE_KINDS: tuple[str, ...] = (
    "function",
    "symbol",
    "cfg_block",
    "call_site",
    "entrypoint",
    "sink",
)

CPG_EDGE_KINDS: tuple[str, ...] = (
    "CALLS",
    "REFERENCES",
    "FLOWS_TO",
    "GUARDS",
    "DEF_USE",
    "ARG_TO_PARAM",
    "TAINT_STEP",
    "ENTRYPOINT_TO_FN",
    "FN_TO_SINK",
)

CALL_SITE_GAP_REASONS: frozenset[str] = frozenset({
    "ambiguous_call_target",
    "unresolved_call_context",
    "disputed_call_target",
    "ambiguous_syntactic_call",
    "syntactic_call_candidates_omitted",
    "clangd_noncallable_target",
    "clangd_occurrences_unavailable",
    "call_occurrence_unavailable",
    "alternate_cpg_projection_limited",
    "source_span_unavailable",
    "source_identity_unavailable",
    "ambiguous_guard_context",
    "dataflow_unmapped_step",
})

OVERFLOW_BUCKET_GAP_REASONS: frozenset[str] = frozenset({
    "tree_sitter_cfg_partial",
    "ambiguous_enclosing_function",
    "sarif_unmapped_step",
    "sarif_unindexed_steps",
    "cfg_unmodeled_construct",
    "cfg_missing_condition",
})

_SEMICOLON_GAP_SPLIT_RE = re.compile(r"; (?=[a-z][a-z0-9_]*:)")
_BUCKETED_GAP_RE = re.compile(
    r"^([a-z][a-z0-9_]*): component=([^\s]+) count=([0-9]+) samples=\[(.*)\]$"
)
_REASON_GAP_RE = re.compile(r"^([a-z][a-z0-9_]*):\s*(.+)$")
_UNIQUE_SITE_SUFFIX_RE = re.compile(
    r"\s+\((?:asr:[a-z0-9_]+:[0-9a-f]{16,64}|rel:[0-9a-f]{16,64}|cpg:[^)]+)\)$"
)
_LONG_ASR_RE = re.compile(r"\b(asr:[a-z0-9_]+:[0-9a-f]{12})[0-9a-f]{20,52}\b")
_LONG_REL_RE = re.compile(r"\b(rel:[0-9a-f]{12})[0-9a-f]{20,52}\b")
_OPAQUE_SCHEMES: frozenset[str] = frozenset({
    "asr", "rel", "cpg", "cfgfn", "graph", "truncated", "component",
})
_SOURCE_EXTS: frozenset[str] = frozenset({
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx",
    ".py", ".pyi", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".java", ".kt", ".kts", ".go", ".rs", ".cs", ".rb", ".php", ".swift", ".m", ".mm",
})


def _compact_sample_site(site: str, *, max_chars: int = 42) -> str:
    cleaned = _UNIQUE_SITE_SUFFIX_RE.sub("", site.strip())
    if cleaned.endswith("; full record retained in JSONL"):
        cleaned = cleaned[: -len("; full record retained in JSONL")].strip()
    cleaned = (
        cleaned.replace("; ", " | ")
        .replace(";", "|")
        .replace(",", "|")
        .replace("[", "(")
        .replace("]", ")")
    )
    cleaned = _LONG_ASR_RE.sub(r"\1..", cleaned)
    cleaned = _LONG_REL_RE.sub(r"\1..", cleaned)
    if len(cleaned) > max_chars:
        cleaned = cleaned[: max_chars - 3] + "..."
    return cleaned


def _extract_component_and_sample(detail: str) -> tuple[str, str]:
    base = _UNIQUE_SITE_SUFFIX_RE.sub("", detail.strip())
    if base.endswith("; full record retained in JSONL"):
        base = base[: -len("; full record retained in JSONL")].strip()
    head = base.split(":", 1)[0].split(" ", 1)[0].strip().lstrip("./")
    scheme = head.split(":", 1)[0]
    if head and scheme not in _OPAQUE_SCHEMES:
        if "/" in head:
            comp = head.split("/", 1)[0] or "."
            return comp, _compact_sample_site(base)
        dot_idx = head.rfind(".")
        if dot_idx > 0 and head[dot_idx:].lower() in _SOURCE_EXTS:
            return ".", _compact_sample_site(base)
    return "unscoped", _compact_sample_site(base)


def bucket_call_site_coverage_gaps(
    gaps: Iterable[str],
    *,
    max_samples: int = 3,
    overflow_threshold: int = 3,
    max_total_bytes: int = 3_800,
) -> list[str]:
    """Deterministically bucket call-site coverage gaps by ``(component_or_dir, reason_code)``."""
    bucket_counts: dict[tuple[str, str], int] = defaultdict(int)
    bucket_samples: dict[tuple[str, str], set[str]] = defaultdict(set)
    raw_expanded: list[str] = []

    for raw_item in gaps:
        if raw_item is None:
            continue
        text = str(raw_item).strip()
        if not text:
            continue
        parts = _SEMICOLON_GAP_SPLIT_RE.split(text) if "; " in text else [text]
        for part in parts:
            part_str = part.strip()
            if not part_str:
                continue
            m_bucket = _BUCKETED_GAP_RE.match(part_str)
            if m_bucket is not None:
                r_code, comp, cnt_s, samp_s = m_bucket.groups()
                bkey = (comp, r_code)
                bucket_counts[bkey] += int(cnt_s)
                for s_tok in samp_s.split(","):
                    st = s_tok.strip()
                    if st:
                        bucket_samples[bkey].add(st)
            else:
                raw_expanded.append(part_str)

    unique_raw = list(dict.fromkeys(raw_expanded))
    overflow_groups: dict[tuple[str, str], list[str]] = defaultdict(list)
    passthrough: list[str] = []

    for item in unique_raw:
        m_reason = _REASON_GAP_RE.match(item)
        if m_reason is None:
            passthrough.append(item.replace("; ", ", "))
            continue
        reason_code, detail = m_reason.groups()
        if reason_code in CALL_SITE_GAP_REASONS:
            comp, sample = _extract_component_and_sample(detail)
            bkey = (comp, reason_code)
            bucket_counts[bkey] += 1
            if sample:
                bucket_samples[bkey].add(sample)
        elif reason_code in OVERFLOW_BUCKET_GAP_REASONS:
            comp, _ = _extract_component_and_sample(detail)
            overflow_groups[(comp, reason_code)].append(item)
        else:
            passthrough.append(item.replace("; ", ", "))

    eff_threshold = 0 if len(unique_raw) > 50 else overflow_threshold
    verbatim_overflow: list[str] = []
    for okey, oitems in overflow_groups.items():
        if len(oitems) <= eff_threshold and okey not in bucket_counts:
            verbatim_overflow.extend(oitems)
        else:
            bucket_counts[okey] += len(oitems)
            for oitem in oitems:
                m_r = _REASON_GAP_RE.match(oitem)
                det = m_r.group(2) if m_r is not None else oitem
                _, sample = _extract_component_and_sample(det)
                if sample:
                    bucket_samples[okey].add(sample)

    ordered_entries: list[tuple[str, int, str]] = []
    for item in passthrough:
        ordered_entries.append((item, 1, "passthrough"))
    for item in verbatim_overflow:
        ordered_entries.append((item.replace("; ", ", "), 1, "overflow_verbatim"))
    sample_cap = 22 if len(bucket_counts) > 18 else 42
    for comp, reason_code in sorted(
        bucket_counts,
        key=lambda k: (k[1] == "alternate_cpg_gap_buckets_omitted", k[0], k[1]),
    ):
        total = bucket_counts[(comp, reason_code)]
        samples_sorted = list(
            dict.fromkeys(
                _compact_sample_site(s, max_chars=sample_cap)
                for s in sorted(bucket_samples.get((comp, reason_code), ()))
            )
        )[:max_samples]
        formatted = (
            f"{reason_code}: component={comp} count={total} "
            f"samples=[{', '.join(samples_sorted)}]"
        )
        ordered_entries.append((formatted, total, f"{comp}/{reason_code}"))

    if not ordered_entries:
        return []

    total_json_bytes = len(json.dumps([e[0] for e in ordered_entries]).encode("utf-8"))
    if total_json_bytes <= max_total_bytes:
        return [e[0] for e in ordered_entries]

    budget = max(512, max_total_bytes - 180)
    kept: list[str] = []
    used_bytes = 2
    omitted_count = 0
    omitted_labels: list[str] = []
    for idx, (entry_text, entry_count, label) in enumerate(ordered_entries):
        encoded_len = len(json.dumps(entry_text).encode("utf-8")) + (2 if kept else 0)
        if used_bytes + encoded_len <= budget:
            kept.append(entry_text)
            used_bytes += encoded_len
        else:
            for _rt, rem_count, rem_label in ordered_entries[idx:]:
                omitted_count += rem_count
                if len(omitted_labels) < max_samples:
                    omitted_labels.append(_compact_sample_site(rem_label, max_chars=sample_cap))
            break
    if omitted_count > 0:
        kept.append(
            f"alternate_cpg_gap_buckets_omitted: component=* count={omitted_count} "
            f"samples=[{', '.join(omitted_labels)}]"
        )
    return kept


_LANG_ALIASES: dict[str, str] = {
    "c": "cpp",
    "c++": "cpp",
    "cpp": "cpp",
    "cxx": "cpp",
    "cc": "cpp",
    "c/c++": "cpp",
    "objective-c": "cpp",
    "java": "java",
    "kotlin": "java",
    "java/kotlin": "java",
    "javascript": "javascript",
    "typescript": "javascript",
    "tsx": "javascript",
    "jsx": "javascript",
    "js": "javascript",
    "ts": "javascript",
    "javascript/typescript": "javascript",
    "python": "python",
    "py": "python",
    "ruby": "ruby",
    "rb": "ruby",
    "go": "go",
    "golang": "go",
    "csharp": "csharp",
    "c#": "csharp",
    "cs": "csharp",
    "rust": "rust",
    "rs": "rust",
    "php": "php",
}

_EXT_LANG: dict[str, str] = {
    ".c": "cpp",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".h": "cpp",
    ".hh": "cpp",
    ".hpp": "cpp",
    ".java": "java",
    ".kt": "java",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "javascript",
    ".tsx": "javascript",
    ".py": "python",
    ".rb": "ruby",
    ".go": "go",
    ".cs": "csharp",
    ".rs": "rust",
    ".php": "php",
}

_ENTRYPOINT_NAME_RE = re.compile(
    r"(?:^main$|^ServeHTTP$|^do(?:Get|Post|Put|Delete|Patch)$|"
    r"^do_(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)$|"
    r"^(?:handle|on|serve|dispatch|process|route|api_|endpoint_)[A-Za-z0-9_]*|"
    r"[A-Za-z0-9_]*(?:Handler|Endpoint|Action|Controller|Route|View|Webhook)$)"
)
# Names a C or C++ runtime or operating system calls by itself.
_CPP_PROGRAM_ENTRY_NAMES = frozenset({
    "main", "wmain", "_tmain", "WinMain", "wWinMain", "_tWinMain", "DllMain", "DriverEntry",
})
_ENTRYPOINT_PATH_RE = re.compile(
    r"(?:^|/)(?:routes?|controllers?|handlers?|views?|endpoints?|api|cmd|web|http|rpc|server)(?:/|_|\.|$)",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class AlternateCpgSettings:
    enabled: bool = True
    max_hops: int = DEFAULT_MAX_HOPS
    max_precomputed_paths: int = DEFAULT_STORED_PATHS
    max_slice_depth: int = 8

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any] | None) -> "AlternateCpgSettings":
        if raw is None:
            return cls()
        if not isinstance(raw, Mapping):
            raise ValueError("jobs.job_code_graph_index.settings.alternate_cpg must be a table")
        allowed = {"enabled", "max_hops", "max_precomputed_paths", "max_slice_depth"}
        unknown = sorted(set(raw) - allowed)
        if unknown:
            raise ValueError(
                "jobs.job_code_graph_index.settings.alternate_cpg has unknown keys: "
                + ", ".join(unknown)
            )
        enabled = raw.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ValueError("alternate_cpg.enabled must be a boolean")
        max_hops = raw.get("max_hops", DEFAULT_MAX_HOPS)
        if isinstance(max_hops, bool) or not isinstance(max_hops, int) or not 1 <= max_hops <= 16:
            raise ValueError("alternate_cpg.max_hops must be an integer between 1 and 16")
        max_paths = raw.get("max_precomputed_paths", DEFAULT_STORED_PATHS)
        if isinstance(max_paths, bool) or not isinstance(max_paths, int) or not 1 <= max_paths <= MAX_STORED_PATHS:
            raise ValueError("alternate_cpg.max_precomputed_paths must be an integer between 1 and "
                             f"{MAX_STORED_PATHS}")
        max_slice = raw.get("max_slice_depth", 8)
        if isinstance(max_slice, bool) or not isinstance(max_slice, int) or not 1 <= max_slice <= 16:
            raise ValueError("alternate_cpg.max_slice_depth must be an integer between 1 and 16")
        return cls(
            enabled=enabled,
            max_hops=max_hops,
            max_precomputed_paths=max_paths,
            max_slice_depth=max_slice,
        )


_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_CALLABLE_SYMBOL_KINDS: frozenset[str] = frozenset({
    "function",
    "method",
    "staticmethod",
    "instancemethod",
    "classmethod",
    "constructor",
    "destructor",
    "conversionfunction",
    "procedure",
    "func",
    "def",
    "fn",
    "lambda",
    "closure",
    "operator",
})
_NON_CALLABLE_SYMBOL_KINDS: frozenset[str] = frozenset({
    "variable",
    "var",
    "localvariable",
    "globalvariable",
    "parameter",
    "parmvar",
    "field",
    "member",
    "property",
    "staticproperty",
    "instanceproperty",
    "struct",
    "class",
    "union",
    "interface",
    "enum",
    "enumconstant",
    "type",
    "typealias",
    "typedef",
    "using",
    "namespace",
    "namespacealias",
    "macro",
    "concept",
    "templatetypeparm",
    "templatetemplateparm",
    "nontypetemplateparm",
    "constant",
    "module",
    "file",
    "header",
})
_TYPE_DECL_LINE_RE = re.compile(
    r"^\s*(?:class|struct|interface|enum|union|typedef|namespace)\b"
)
_NON_CALL_REF_KINDS: frozenset[str] = frozenset({
    "reference",
    "references",
    "read",
    "write",
    "addr",
    "address_of",
    "type_ref",
    "field_ref",
    "var_ref",
    "declaration",
    "definition",
})


def _cpg_digest(prefix: str, payload: Mapping[str, Any]) -> str:
    return f"{prefix}:" + hashlib.sha256(canonical_json(payload)).hexdigest()[:24]


@lru_cache(maxsize=32768)
def _path_digests(path: str, snapshot: str) -> frozenset[str]:
    candidates: set[str] = set()
    for p in (path, _safe_rel_path(path) if path else ""):
        if p and p != "unknown":
            candidates.add(hashlib.sha256(p.encode("utf-8")).hexdigest())
            if snapshot:
                candidates.add(hashlib.sha256(f"{snapshot}:{p}".encode("utf-8")).hexdigest())
    return frozenset(candidates)


def _is_fabricated_path_digest(digest: str, *, path: str = "", snapshot: str = "") -> bool:
    return digest in _path_digests(path, snapshot)


def _verified_file_sha256(value: Any, *, path: str = "", snapshot: str = "") -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not _SHA256_RE.fullmatch(cleaned) or cleaned == ("0" * 64):
        return None
    if _is_fabricated_path_digest(cleaned, path=path, snapshot=snapshot):
        return None
    return cleaned


def _node_location_or_none(
    loc: Any,
    *,
    path: str = "",
    snapshot: str = "",
    allow_zero_test_sha: bool = False,
) -> dict[str, Any] | None:
    if not isinstance(loc, Mapping):
        return None
    raw_sha = loc.get("file_sha256")
    if not isinstance(raw_sha, str) or not _SHA256_RE.fullmatch(raw_sha.strip()):
        return None
    sha = raw_sha.strip()
    if not allow_zero_test_sha and sha == ("0" * 64):
        return None
    if _is_fabricated_path_digest(sha, path=path, snapshot=snapshot):
        return None
    out = dict(loc)
    out["file_sha256"] = sha
    return out


def _evidence(row: Mapping[str, Any]) -> dict[str, Any]:
    payload = row.get("payload") if isinstance(row.get("payload"), Mapping) else row
    evidence: dict[str, Any] = {"identity": row.get("identity") or row.get("relation_id"), **{
        key: payload[key] for key in (
            "producer", "exact", "coverage_status", "cross_check", "admissibility", "scope",
            "kind", "symbol_kind", "signature", "template_arguments", "qualified_name",
            "linkage", "translation_unit", "translation_unit_id",
            "source_identity", "build_unit_id", "project_id", "gaps",
            "query_identity", "rule_id", "scope_id", "translation_scope_id",
            "upstream", "authority", "disputed", "confidence", "ambiguity",
            "contradictions", "conflicting_targets", "conflicting_source_classes",
        ) if key in payload}}
    for top_key in ("disputed", "confidence", "ambiguity"):
        if top_key not in evidence and row.get(top_key) is not None:
            evidence[top_key] = row[top_key]
    if row.get("accepted_shard"):
        evidence["accepted_shard"] = dict(row["accepted_shard"])
    if isinstance(payload.get("result"), Mapping):
        evidence["result"] = {key: value for key, value in payload["result"].items()
                              if key in {"caller", "callee", "source", "sink", "source_class", "sink_class",
                                         "argument_count", "in_loop"}}
    return evidence


def _producer(row: Mapping[str, Any]) -> str:
    payload = row.get("payload") if isinstance(row.get("payload"), Mapping) else row
    value = payload.get("producer", {})
    name = value.get("name", "") if isinstance(value, Mapping) else str(value)
    return "codeql" if name == "codeql-export" else name or "unattributed"


def _is_disputed_evidence(evidence: Mapping[str, Any]) -> bool:
    if evidence.get("disputed") is True:
        return True
    cc = evidence.get("cross_check")
    if isinstance(cc, Mapping):
        if str(cc.get("state") or "").lower() in {"disagree", "disputed"}:
            return True
        for item in cc.get("producers") or ():
            if isinstance(item, Mapping) and str(item.get("state") or "").lower() in {"disagree", "disputed"}:
                return True
    elif isinstance(cc, str) and cc.lower() in {"disagree", "disputed"}:
        return True
    admission = evidence.get("admissibility")
    if isinstance(admission, Mapping):
        reasons = admission.get("ineligibility_reasons") or ()
        if any(str(r) in {"cross_check_disagree", "cross_check_disputed"} for r in reasons):
            return True
    if any(
        evidence.get(k)
        for k in ("contradictions", "conflicting_targets", "conflicting_source_classes")
    ):
        return True
    amb = evidence.get("ambiguity")
    if isinstance(amb, str) and any(tok in amb.lower() for tok in ("disagree", "disputed", "contradict")):
        return True
    return False


def _edge_is_disputed(edge: Mapping[str, Any]) -> bool:
    if edge.get("disputed") is True:
        return True
    return any(
        isinstance(ev, Mapping) and _is_disputed_evidence(ev)
        for ev in (edge.get("evidence") or ())
    )


def _exact_evidence(evidence: Mapping[str, Any]) -> bool:
    if _is_disputed_evidence(evidence):
        return False
    if evidence.get("ambiguity"):
        return False
    conf = evidence.get("confidence")
    if isinstance(conf, (int, float)) and not isinstance(conf, bool) and float(conf) < 1.0:
        return False
    cc = evidence.get("cross_check")
    if isinstance(cc, Mapping):
        if cc.get("state", "not_covered") not in {"agree", "not_covered"}:
            return False
        for item in cc.get("producers") or ():
            if isinstance(item, Mapping) and item.get("state", "not_covered") not in {"agree", "not_covered"}:
                return False
    elif cc is not None and cc not in {"agree", "not_covered"}:
        return False
    admission = evidence.get("admissibility") if isinstance(evidence.get("admissibility"), Mapping) else {}
    return (evidence.get("exact") is True
            and evidence.get("coverage_status", "complete") == "complete"
            and admission.get("direct_eligible", True) is True)


def _source_location(location: Mapping[str, Any]) -> dict[str, Any]:
    result = dict(location)
    if "producer_location_json" in result:
        result["producer_location"] = json.loads(result.pop("producer_location_json") or "{}")
    result["ambiguous"] = bool(result.get("ambiguous", False))
    return result


def _located_entities(
    shards: ShardSet,
    *,
    kinds: Sequence[str] = (),
    where_sql: str = "",
    where_params: Sequence[Any] = (),
    most_rows: bool = False,
) -> Iterable[dict[str, Any]]:
    """Stream entities with full location provenance in a single SQLite pass per shard.

    ``most_rows`` says that the kinds are most of the shard. The table is then read from start to end: finding
    each row through the index on kinds reads the pages of the table several times. The rows are the same.
    """
    clauses: list[str] = []
    params: list[Any] = []
    if kinds:
        # The plus sign keeps SQLite from using the index on this column.
        clauses.append(("+" if most_rows else "") + "e.kind IN (" + ",".join("?" for _ in kinds) + ")")
        params.extend(kinds)
    if where_sql:
        clauses.append(f"({where_sql})")
        params.extend(where_params)
    where_clause = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = (
        "SELECT e.identity, e.kind, e.native_id, e.name, e.text, e.payload_json, "
        "l.path, l.file_sha256, l.start_byte, l.end_byte, l.start_line, l.end_line, "
        "l.start_column, l.end_column, l.mapping_method, l.confidence, l.ambiguous, "
        "l.target_snapshot, l.producer_location_json "
        "FROM entities e LEFT JOIN locations l ON l.entity_id = e.identity"
        + where_clause
        + " ORDER BY e.identity"
    )
    param_tuple = tuple(params)
    for shard in shards.shards:
        accepted_shard = {
            "name": shard["name"],
            "shard_id": shard.get("shard_id", "default"),
            "sha256": shard["sha256"],
        }
        with open_shard(shards.run_root, shard) as database:
            for record in database.execute(sql, param_tuple):
                location = None
                if record["path"] is not None:
                    location = {
                        "path": record["path"],
                        "file_sha256": record["file_sha256"],
                        "start_byte": record["start_byte"],
                        "end_byte": record["end_byte"],
                        "start_line": record["start_line"],
                        "end_line": record["end_line"],
                        "start_column": record["start_column"],
                        "end_column": record["end_column"],
                        "mapping_method": record["mapping_method"],
                        "confidence": record["confidence"],
                        "ambiguous": bool(record["ambiguous"]),
                        "target_snapshot": record["target_snapshot"],
                        "producer_location": json.loads(record["producer_location_json"]),
                    }
                yield {
                    "identity": record["identity"],
                    "kind": record["kind"],
                    "native_id": record["native_id"],
                    "name": record["name"],
                    "text": record["text"],
                    "payload": json.loads(record["payload_json"]),
                    "location": location,
                    "index": shard["name"],
                    "shard_id": shard.get("shard_id", "default"),
                    "accepted_shard": accepted_shard,
                }


def _relations_with_provenance(shards: ShardSet) -> Iterable[dict[str, Any]]:
    for shard in shards.shards:
        with open_shard(shards.run_root, shard) as database:
            for record in database.execute(
                "SELECT relation_id, kind, source_id, target_id, exact, confidence, ambiguity, payload_json "
                "FROM relations ORDER BY relation_id"
            ):
                row = dict(record)
                row["payload"] = json.loads(row.pop("payload_json"))
                row["exact"] = bool(row["exact"])
                row["accepted_shard"] = {"name": shard["name"], "shard_id": shard.get("shard_id", "default"),
                                         "sha256": shard["sha256"]}
                yield row


def _cfg_location(record: Mapping[str, Any], snapshot: str) -> dict[str, Any] | None:
    fsha = _verified_file_sha256(
        record.get("file_sha256"),
        path=str(record.get("path") or ""),
        snapshot=snapshot,
    )
    if fsha is None:
        return None
    return {
        "target_snapshot": snapshot, "path": record["path"], "file_sha256": fsha,
        "start_byte": int(record.get("start_byte") or 0), "end_byte": int(record.get("end_byte") or 0),
        "start_line": int(record.get("start_line") or 1), "end_line": int(record.get("end_line") or 1),
        "start_column": 1, "end_column": 1, "confidence": 0.75, "ambiguous": True,
        "mapping_method": "tree-sitter-cfg-byte-span-columns-unavailable",
        "producer_location": {**dict(record.get("producer_location") or {}),
                              "source_identity": record.get("source_identity"),
                              "function_id": record.get("function_id"), "ast_identity": record.get("ast_identity")},
    }


def _safe_rel_path(raw: Any) -> str:
    if not isinstance(raw, str) or not raw.strip():
        return "unknown"
    text = raw.strip()
    if text.startswith(("file:", "/workspace/", "workspace/", "/scratch/workspace/", "scratch/workspace/",
                        "/opt/app/target/", "/target/source/", "/scratch/source/", "./")):
        norm_uri = normalize_sarif_path(text)
        if norm_uri is not None:
            return norm_uri
        if text.startswith("file:"):
            return "unknown"
    cleaned = text.replace("\\", "/").lstrip("/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    try:
        return normalize_relative_path(cleaned)
    except ValueError:
        parts = [p for p in cleaned.split("/") if p not in {"", ".", ".."}]
        return "/".join(parts) if parts else "unknown"


def canonical_cpg_language(language: Any, path: str = "") -> str:
    text = str(language or "").strip().lower()
    if text in _LANG_ALIASES:
        return _LANG_ALIASES[text]
    if path and path != "unknown":
        suffix = Path(path).suffix.lower()
        if suffix in _EXT_LANG:
            return _EXT_LANG[suffix]
    return "unknown"


def _simple_symbol(name: Any) -> str:
    raw = str(name or "").strip()
    if not raw:
        return ""
    for anon_tok in ("(anonymous namespace)::", "(unnamed namespace)::", "<unnamed>::"):
        if anon_tok in raw:
            raw = raw.replace(anon_tok, "")
    if "(" in raw:
        raw = raw.split("(", 1)[0].strip()
    for sep in ("::", "->", ".", "/", "\\"):
        if sep in raw:
            raw = raw.rsplit(sep, 1)[-1].strip()
    return raw.lstrip("*&!")


# What the graph hands to the job for the facts of its sinks, not a part of the published graph.
_NOT_PUBLISHED = frozenset({"sinks_without_fact", "fact_sink_spans"})


def classify_syntactic_sink(callee_name: str, language: str = "",
                            source: Callable[[], str | None] | None = None) -> str | None:
    text = str(callee_name or "").strip()
    if not text:
        return None
    sink_class, _named = sink_by_name(text, language, source)
    if sink_class:
        return sink_class
    simple = _simple_symbol(text)
    if language == "php" and simple in {"eval", "include", "require", "include_once", "require_once"}:
        return "command_injection" if simple == "eval" else "path_traversal"
    return None


def _is_entrypoint_route_signal(row: Mapping[str, Any], language: str = "") -> bool:
    """Whether a prioritization row or an explicit route makes the function it lies in an entry point.

    In C and C++ the ``ingress`` signals are calls such as ``fgets`` or ``getenv``, and the ``public_api``
    signals are header declarations. Neither says that input from outside arrives at this function, so
    there only a route counts. The signals themselves stay in the priority index.
    """
    kind = row.get("kind")
    payload = row.get("payload") if isinstance(row.get("payload"), Mapping) else row
    if any(
        payload.get(k)
        for k in (
            "route",
            "route_pattern",
            "uri",
            "http_method",
            "handler",
            "handler_name",
            "handler_symbol",
            "framework",
        )
    ):
        return True
    if kind in {"review_signal", "priority_item"}:
        loc = row.get("location") if isinstance(row.get("location"), Mapping) else payload
        if (language or canonical_cpg_language(payload.get("language") or row.get("language"),
                                               str(loc.get("path") or row.get("path") or ""))) == "cpp":
            return (payload.get("category") in {"route", "entrypoint"}
                    or payload.get("surface") in {"route", "route_handler", "request_binding"})
    if kind == "review_signal":
        return (
            payload.get("category") in {"ingress", "public_api", "route", "entrypoint"}
            or payload.get("surface") == "untrusted_input"
        )
    if kind == "priority_item":
        feats = payload.get("features") if isinstance(payload.get("features"), Mapping) else {}
        return (feats.get("ingress") or 0) > 0 or (feats.get("public_api") or 0) > 0
    return True


def is_syntactic_entrypoint(
    name: str,
    qualified_name: str = "",
    path: str = "",
    decorators_or_text: str = "",
    language: str = "",
) -> bool:
    """Whether the declaration alone makes this function an entry point.

    A C or C++ function name says nothing about its callers: ``OpenAction`` or ``MapView`` is as often
    editor or UI code. There only a program entry name counts. Server handlers get the mark from the
    entry point facts of ``syntactic_models``, which require server evidence in the source.
    """
    simple = _simple_symbol(name)
    if not simple:
        return False
    if canonical_cpg_language(language) == "cpp":
        return simple in _CPP_PROGRAM_ENTRY_NAMES and "::" not in qualified_name.removeprefix("::")
    if _ENTRYPOINT_NAME_RE.search(simple):
        return True
    if qualified_name and _ENTRYPOINT_NAME_RE.search(qualified_name):
        return True
    if decorators_or_text and re.search(
        r"(?:@(?:app|router|bp|blueprint|GetMapping|PostMapping|PutMapping|DeleteMapping|"
        r"RequestMapping|RestController|Controller|api_view)|"
        r"\[(?:HttpGet|HttpPost|HttpPut|HttpDelete|Route|ApiController)\]|"
        r"#\[(?:get|post|put|delete|route)\b|Route::(?:get|post|put|delete|any)|"
        r"CROW_(?:BP_|WEBSOCKET_)?ROUTE|Routes::(?:Get|Post|Put|Delete|Patch|Head)|"
        r"registerHandler|BaseHTTPRequestHandler)",
        decorators_or_text,
    ):
        return True
    if path and _ENTRYPOINT_PATH_RE.search(path) and not simple.startswith("_"):
        if re.search(
            r"(?:^(?:get|post|put|delete|patch|index|show|create|update|destroy|list|search|login|logout|register|upload|download|webhook|callback|dispatch|process|serve)(?:_|$|[A-Z]))",
            simple,
        ):
            return True
    return False


def _merge_tier(producers: Iterable[str]) -> str:
    pset = set(producers)
    has_codeql = "codeql" in pset
    has_clangd = "clangd" in pset
    has_ts = "tree_sitter" in pset or "tree-sitter" in pset or "syntactic" in pset
    if (has_codeql or has_clangd) and (has_ts or (has_codeql and has_clangd)):
        return "hybrid_fused"
    if has_codeql:
        return "codeql_semantic"
    if has_clangd:
        return "clangd_semantic"
    return "syntactic_fallback"


def _qualify_symbol_name(
    name: Any,
    *,
    qualified_name: Any = "",
    scope: Any = "",
    enclosing: Any = "",
    template_args: Any = "",
) -> str:
    raw_name = str(name or "").strip()
    simple = _simple_symbol(raw_name) or raw_name or "anonymous"
    qname = str(qualified_name or "").strip()
    if not qname:
        qname = raw_name if any(sep in raw_name for sep in ("::", ".")) else simple
    scope_str = str(scope or enclosing or "").strip()
    if scope_str and qname == simple:
        if scope_str.endswith(("::", ".")):
            qname = f"{scope_str}{simple}"
        else:
            qname = f"{scope_str}::{simple}"
    targs = str(template_args or "").strip()
    if targs and targs not in qname:
        qname = f"{qname}{targs}"
    return qname


def _loc_coords(loc: Any) -> tuple[int | None, int | None, int | None, int | None]:
    if not isinstance(loc, Mapping):
        return None, None, None, None
    sb = loc.get("start_byte")
    eb = loc.get("end_byte")
    has_bytes = (
        isinstance(sb, int) and not isinstance(sb, bool)
        and isinstance(eb, int) and not isinstance(eb, bool)
        and 0 <= sb <= eb
        and (eb > sb or sb > 0)
    )
    sc = loc.get("start_column") if isinstance(loc.get("start_column"), int) else loc.get("column")
    ec = loc.get("end_column") if isinstance(loc.get("end_column"), int) else sc
    s_col = int(sc) if isinstance(sc, int) and not isinstance(sc, bool) and sc >= 1 else None
    e_col = int(ec) if isinstance(ec, int) and not isinstance(ec, bool) and ec >= 1 else s_col
    return (int(sb) if has_bytes else None, int(eb) if has_bytes else None, s_col, e_col)


def _written_callee(call_rec: Mapping[str, Any], callee: str) -> dict[str, Any]:
    """The function that a tree-sitter call names. The recorded ``callee`` ends at the first bracket."""
    written = str(call_rec.get("name") or call_rec.get("callee") or "")
    last = name_behind_call(written)
    if last is None or last[0] == _simple_symbol(written):
        return {"callee_name": callee}
    return {"callee_name": f".{last[0]}", "name_at": last[1]}


def _qualify_nested_ts_functions(functions: list[dict[str, Any]]) -> None:
    """Name nested functions after the one around them. A ``closure`` also gets the ID of that one as ``enclosing``."""
    if len(functions) <= 1:
        return
    spans: list[tuple[int | None, int | None, int, int, int]] = []
    for idx, fn in enumerate(functions):
        sb, eb, _, _ = _loc_coords(fn.get("location"))
        sl = int(fn.get("start_line") or 1)
        el = max(sl, int(fn.get("end_line") or sl))
        spans.append((sb, eb, sl, el, idx))
    # Qualify outer-to-inner so nested closures/local functions inherit full lexical chain.
    order = sorted(
        range(len(functions)),
        key=lambda i: (
            spans[i][2],
            -(spans[i][3] - spans[i][2]),
            -((spans[i][1] - spans[i][0]) if spans[i][0] is not None and spans[i][1] is not None else 0),
            i,
        ),
    )
    for idx in order:
        fn = functions[idx]
        fname = str(fn.get("name") or "anonymous")
        qname = str(fn.get("qualified_name") or fname)
        if qname != fname and not fn.get("closure"):
            continue
        sb, eb, sl, el, _ = spans[idx]
        best_parent: int | None = None
        best_size: tuple[int, int] | None = None
        for pidx in range(len(functions)):
            if pidx == idx:
                continue
            psb, peb, psl, pel, _ = spans[pidx]
            if sb is not None and eb is not None and psb is not None and peb is not None and peb > psb and eb > sb:
                if not (psb <= sb and eb <= peb and (psb < sb or eb < peb)):
                    continue
                cand_size = (peb - psb, pel - psl)
            else:
                if not (psl <= sl and el <= pel and (psl < sl or el < pel)):
                    continue
                cand_size = (10**9, pel - psl)
            if best_size is None or cand_size < best_size:
                best_size = cand_size
                best_parent = pidx
        if best_parent is not None:
            if fn.get("closure"):
                fn["enclosing"] = functions[best_parent].get("function_id")
            if qname != fname:
                continue
            parent_q = str(functions[best_parent].get("qualified_name") or functions[best_parent].get("name") or "")
            if parent_q:
                fn["qualified_name"] = f"{parent_q}::{fname}"


def _combine_path_tiers(tiers: Iterable[str]) -> str:
    """A path is worth no more than its weakest step."""
    return max((tier for tier in tiers if tier in _TIER_RANK), key=_TIER_RANK.__getitem__, default="syntactic_fallback")


def _clean_guard_dom(dom: Mapping[str, Any], default_path: str = "", fn_name: str = "") -> dict[str, Any]:
    branch = str(dom.get("branch") or dom.get("branch_arm") or "true_branch")
    if branch == "true":
        branch = "true_branch"
    elif branch == "false":
        branch = "false_branch"
    elif branch not in {"true_branch", "false_branch", "guards"}:
        branch = "guards"
    polarity = str(dom.get("guard_polarity") or "general_condition")
    if polarity not in {
        "null_check",
        "bounds_check",
        "auth_or_role_check",
        "error_return_guard",
        "sanitization_guard",
        "general_condition",
    }:
        polarity = "general_condition"
    out: dict[str, Any] = {
        "node_id": str(dom.get("node_id") or dom.get("branch_node_id") or "guard"),
        "branch": branch,
        "guard_expression": str(dom.get("guard_expression") or "")[:240],
        "guard_polarity": polarity,
    }
    path_val = dom.get("path") or dom.get("file_path") or default_path
    if isinstance(path_val, str) and path_val and path_val != "unknown":
        out["path"] = _safe_rel_path(path_val)
    line_val = dom.get("line") if isinstance(dom.get("line"), int) else dom.get("start_line")
    if isinstance(line_val, int) and line_val >= 1:
        out["line"] = line_val
    fn_val = dom.get("function_name") or fn_name
    if isinstance(fn_val, str) and fn_val:
        out["function_name"] = fn_val
    return out


def _build_intra_def_use_edges(
    fn_node: Mapping[str, Any],
    blocks: Sequence[Mapping[str, Any]],
    cfg_edges: Sequence[Mapping[str, Any]],
    tier: str,
    producers: Sequence[str],
) -> list[dict[str, Any]]:
    """Synthesize intra-procedural DEF_USE edges along forward CFG reachability."""
    if not blocks:
        return []
    by_id = {str(b["node_id"]): b for b in blocks}
    adj: dict[str, list[str]] = defaultdict(list)
    for edge in cfg_edges:
        src = str(edge.get("source_id") or "")
        dst = str(edge.get("target_id") or "")
        if src in by_id and dst in by_id:
            adj[src].append(dst)
    for src in adj:
        adj[src] = sorted(set(adj[src]))

    entry_blocks = [str(b["node_id"]) for b in blocks if b.get("block_kind") == "entry"]
    entry_id = entry_blocks[0] if entry_blocks else str(blocks[0]["node_id"])
    params = [str(p) for p in fn_node.get("parameters", ()) if str(p)]

    def_sources: list[tuple[str, str]] = []
    seen_defs: set[tuple[str, str]] = set()
    for param in params:
        if (entry_id, param) not in seen_defs:
            seen_defs.add((entry_id, param))
            def_sources.append((entry_id, param))
    for blk in blocks:
        bid = str(blk["node_id"])
        for var in blk.get("defs", ()):
            vname = str(var)
            if vname and (bid, vname) not in seen_defs:
                seen_defs.add((bid, vname))
                def_sources.append((bid, vname))

    out: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str, str]] = set()
    for def_bid, var in def_sources:
        queue: deque[str] = deque(adj.get(def_bid, ()))
        visited: set[str] = set()
        while queue:
            curr = queue.popleft()
            if curr in visited:
                continue
            visited.add(curr)
            cblk = by_id[curr]
            uses = {str(u) for u in cblk.get("uses", ())}
            defs = {str(d) for d in cblk.get("defs", ())}
            if var in uses and (def_bid, curr, var) not in seen_edges:
                seen_edges.add((def_bid, curr, var))
                edge_id = _cpg_digest(
                    "cpg:edge",
                    {"kind": "DEF_USE", "src": def_bid, "dst": curr, "var": var},
                )
                out.append(
                    {
                        "schema": ALTERNATE_CPG_SCHEMA,
                        "record_type": "cpg_edge",
                        "edge_id": edge_id,
                        "edge_kind": "DEF_USE",
                        "edge_subtype": "intra_def_use",
                        "source_id": def_bid,
                        "target_id": curr,
                        "language": fn_node["language"],
                        "path": fn_node["path"],
                        "line": int(cblk.get("start_line") or fn_node["start_line"]),
                        "variable": var,
                        "callee_name": None,
                        "resolution_tier": tier,
                        "guard_dominators": list(cblk.get("guard_dominators", ())),
                        "producers": list(producers),
                    }
                )
            if var in defs and curr != def_bid:
                continue
            for nxt in adj.get(curr, ()):
                if nxt not in visited:
                    queue.append(nxt)
    return out


def _ast_identity(node: Mapping[str, Any]) -> Any:
    native = (node.get("location") or {}).get("producer_location") or {}
    return native.get("ast_identity")


class _BoundaryDecl(NamedTuple):
    """What lookups need of a non-first-party declaration; ``spec`` is the handle of the rest."""

    start_line: int
    end_line: int
    path: str
    qualified_name: str
    spec: Any


class _UniqueGaps:
    """Gap texts in first-seen order; every consumer counts distinct texts only."""

    def __init__(self) -> None:
        self._texts: dict[str, None] = {}

    def append(self, text: str) -> None:
        self._texts.setdefault(text)

    def clear(self) -> None:
        self._texts.clear()

    def __contains__(self, text: object) -> bool:
        return text in self._texts

    def __iter__(self) -> Iterator[str]:
        return iter(self._texts)


# Fields of one block in the flat per-function tuple of block spans: start line, end line, whether it is neither
# the entry nor the exit block, its byte and column spans, its node ID and the handle of its guards, if any.
_BLOCK_FIELDS = 9


class _InlineValues:
    """In-memory stand-in for :class:`ValueLog`: a value is its own handle."""

    @staticmethod
    def append(value: Any) -> Any:
        return value

    @staticmethod
    def get(handle: Any) -> Any:
        return handle


def synthesize_alternate_cpg(
    *,
    tree_sitter_files: Sequence[Mapping[str, Any]] = (),
    codeql_facts: Sequence[Mapping[str, Any]] = (),
    codeql_relations: Sequence[Mapping[str, Any]] = (),
    sarif_observations: Sequence[Mapping[str, Any]] = (),
    clangd_symbols: Sequence[Mapping[str, Any]] = (),
    clangd_relations: Sequence[Mapping[str, Any]] = (),
    symbol_declarations: Sequence[Mapping[str, Any]] = (),
    symbol_references: Sequence[Mapping[str, Any]] = (),
    route_entrypoints: Sequence[Mapping[str, Any]] = (),
    run_id: str = "offline",
    target_snapshot: str = "0" * 64,
    settings: AlternateCpgSettings | None = None,
    consume_inputs: bool = False,
    dispositions: SourceDispositions | None = None,
    spill: SpillArea | None = None,
    uncompiled_files: Collection[str] = frozenset(),
    declared_entries: Sequence[DeclaredEntryPoint] = (),
    read_declared_source: Callable[[str], bytes] | None = None,
    source_files: Collection[str] = (),
    builds_of_file: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    """Build the universal Alternate CPG across all 9 target languages.

    A C or C++ function in one of ``uncompiled_files`` (see ``build_membership.uncompiled_files``) is kept,
    but neither its name nor a route signal makes it an entry point, and neither does an entry of the
    operator's list. ``declared_entries`` is that list; ``read_declared_source`` returns the bytes of a source file.

    ``source_files`` are the files it can return. Those in C and C++ are read to find the target of a call
    that no compiler-based tool resolved. ``builds_of_file`` is explained at ``build_membership.builds_of_files``.

    With ``spill`` the graph is kept in scratch files and ``nodes``/``edges`` of the result are
    read-only sequences over them, valid while the scratch directory exists. Each source file must
    then appear once in ``tree_sitter_files``.
    """
    cfg = settings or AlternateCpgSettings()
    if not cfg.enabled:
        return {
            "schema": ALTERNATE_CPG_SCHEMA, "run_id": run_id, "target_snapshot": target_snapshot,
            "max_hops": cfg.max_hops, "max_slice_depth": cfg.max_slice_depth,
            "settings": asdict(cfg),
            "nodes": [], "edges": [], "paths": [], "languages": [], "resolution_breakdown": {},
            "counts": {key: 0 for key in ("alternate_cpg_nodes", "alternate_cpg_edges", "semantic_edges_count",
                                        "syntactic_fallback_edges_count", "entrypoints_linked",
                                        "reachable_sink_paths_precomputed")},
            "gaps": ["alternate_cpg_disabled: disabled by configuration"],
        }
    gaps = _UniqueGaps()
    phases = PhaseSequence()
    phases.start("graph.syntax")
    nodes_by_id: Any = {}
    edges_by_id: Any = {}
    values: Any = _InlineValues()
    pending_batches: Any = []
    if spill is not None:
        if symbol_references:
            raise ValueError("symbol references are not supported by the disk-backed alternate CPG build")
        nodes_by_id = RecordStore(spill.file())
        edges_by_id = RecordStore(spill.file())
        values = ValueLog(spill.file(), cached=1024)
        pending_batches = LoggedList(spill.file())
        node_file, edge_file = spill.file(), spill.file()
        final_nodes, final_edges = BucketSpill(node_file), BucketSpill(edge_file)

    def _release() -> None:
        """Let settled records leave memory; no caller may hold one across this."""
        if spill is not None:
            nodes_by_id.checkpoint()
            edges_by_id.checkpoint()

    # The data-flow steps between two functions: both, what their producer says of the direction, and two lines.
    flow_steps: dict[str, tuple[str, str, set[str], int, int]] = {}
    flow_calls = FlowCalls((), lambda _node_id: ())

    def _finish(nodes: Mapping[str, Any], edges: Mapping[str, Any]) -> None:
        """Move records that nothing changes any more out of a per-file dict."""
        if spill is not None:
            for record_id, record in nodes.items():
                final_nodes.add(record_id, record)
            for record_id, record in edges.items():
                final_edges.add(record_id, record)
                if flow_calls and record["edge_kind"] == "CALLS":
                    flow_calls.add(record)

    def _first_party(path: str | None) -> bool:
        return _is_first_party_source(path, dispositions)

    def _consume_seq(seq: Sequence[Any], *, force: bool = False) -> Iterable[Any]:
        if (consume_inputs or force) and isinstance(seq, list):
            for idx in range(len(seq)):
                item = seq[idx]
                seq[idx] = None
                yield item
                _release()
            seq.clear()
        else:
            for item in seq:
                yield item
                _release()

    fns_by_path_name: dict[tuple[str, str], list[str]] = defaultdict(list)
    fns_by_lang_qname: dict[tuple[str, str], list[str]] = defaultdict(list)
    fns_by_lang_name: dict[tuple[str, str], list[str]] = defaultdict(list)
    fns_by_name: dict[str, list[str]] = defaultdict(list)
    fns_by_path: dict[str, list[str]] = defaultdict(list)
    other_by_key: dict[tuple[str, str, str], list[str]] = defaultdict(list)
    calls_edge_index: dict[tuple[str, str, str | None], list[str]] = defaultdict(list)
    edge_block_id: dict[str, str | None] = {}
    fact_to_call_edges: dict[str, list[str]] = defaultdict(list)
    external_id_to_fn: dict[str, str] = {}
    fn_blocks: dict[str, Any] = {}
    fn_entry_block: dict[str, str] = {}
    # Line spans of the functions in fns_by_path, kept equal to their records.
    fn_lines: dict[str, tuple[int, int]] = {}
    # Functions of a path by start line, with the greatest end line up to each; built when first needed.
    fn_line_index: dict[str, tuple[list[int], list[int], list[str]]] = {}
    # What never changes in a registered node: kind, name, path, language, start byte and end byte.
    node_facts: dict[str, tuple[str, str, str, str, int | None, int | None]] = {}
    linked_ep_fns: set[str] = set()
    boundary_by_ext: dict[str, _BoundaryDecl] = {}
    boundary_by_path_name: dict[tuple[str, str], list[_BoundaryDecl]] = defaultdict(list)
    boundary_by_path: dict[str, list[_BoundaryDecl]] = defaultdict(list)
    boundary_by_lang_qname: dict[tuple[str, str], list[_BoundaryDecl]] = defaultdict(list)
    # Only declarations whose qualified name is the name itself can be called unqualified.
    boundary_by_lang_name: dict[tuple[str, str], list[_BoundaryDecl]] = defaultdict(list)

    def _record_boundary_decl(
        *,
        name: str,
        qualified_name: str,
        path: str,
        start_line: int,
        end_line: int,
        language: str,
        producer: str,
        parameters: Sequence[str] = (),
        external_id: str | None = None,
        location: Mapping[str, Any] | None = None,
        evidence: Mapping[str, Any] | None = None,
        node_kind: str = "function",
    ) -> None:
        norm_path = sys.intern(_safe_rel_path(path))
        lang = canonical_cpg_language(language, norm_path)
        simple = sys.intern(_simple_symbol(name) or str(name or "anonymous"))
        qname = str(qualified_name or simple)
        s_line = max(1, int(start_line or 1))
        e_line = max(s_line, int(end_line or s_line))
        spec: dict[str, Any] = {
            "name": name,
            "qualified_name": qname,
            "path": norm_path,
            "start_line": s_line,
            "end_line": e_line,
            "language": lang,
            "producer": producer,
            "parameters": tuple(parameters),
            "external_id": external_id or None,
            "location": dict(location) if location else None,
            "evidence": dict(evidence) if evidence else None,
            "node_kind": node_kind,
        }
        entry = _BoundaryDecl(s_line, e_line, norm_path, sys.intern(qname), values.append(spec))
        if external_id:
            boundary_by_ext[external_id] = entry
        boundary_by_path_name[(norm_path, simple)].append(entry)
        boundary_by_path[norm_path].append(entry)
        if node_kind == "function":
            if qname and qname != simple:
                boundary_by_lang_qname[(lang, qname)].append(entry)
            if qname == name:
                boundary_by_lang_name[(lang, simple)].append(entry)

    uncompiled_entries: set[str] = set()

    def _facts_of(node_id: str) -> tuple[str, str, str, str, int | None, int | None]:
        """The fixed fields of a node, without reading its record back when it is a registered one."""
        known = node_facts.get(node_id)
        if known is None:
            node = nodes_by_id[node_id]
            known = (node["node_kind"], node["name"], node["path"], node["language"],
                     *_loc_coords(node.get("location"))[:2])
        return known

    def _lines_of(node_id: str) -> tuple[int, int]:
        if node_id in fn_lines and _facts_of(node_id)[0] == "function":
            return fn_lines[node_id]
        node = nodes_by_id[node_id]
        return node["start_line"], node["end_line"]

    def _set_lines(node_id: str, start_line: int, end_line: int) -> None:
        if fn_lines.get(node_id) != (start_line, end_line):
            fn_lines[node_id] = (start_line, end_line)
            fn_line_index.pop(_facts_of(node_id)[2], None)

    def _functions_at(path: str, line: int) -> list[str]:
        index = fn_line_index.get(path)
        if index is None:
            if path not in fns_by_path:
                return []
            ordered = sorted(fns_by_path[path], key=lambda fid: fn_lines[fid][0])
            index = fn_line_index[path] = (
                [fn_lines[fid][0] for fid in ordered],
                list(itertools.accumulate((fn_lines[fid][1] for fid in ordered), max)),
                ordered,
            )
        starts, last_ends, ordered = index
        position = bisect_right(starts, line)
        found = []
        while position and last_ends[position - 1] >= line:
            position -= 1
            if fn_lines[ordered[position]][1] >= line:
                found.append(ordered[position])
        return found

    def _register_function(
        *,
        name: str,
        qualified_name: str,
        path: str,
        start_line: int,
        end_line: int,
        language: str,
        producer: str,
        parameters: Sequence[str] = (),
        external_id: str | None = None,
        decorators_text: str = "",
        location: Mapping[str, Any] | None = None,
        evidence: Mapping[str, Any] | None = None,
        node_kind: str = "function",
        boundary: bool = False,
    ) -> str:
        norm_path = sys.intern(_safe_rel_path(path))
        lang = canonical_cpg_language(language, norm_path)
        simple = sys.intern(_simple_symbol(name) or str(name or "anonymous"))
        ev_scope = evidence.get("scope") if isinstance(evidence, Mapping) and isinstance(evidence.get("scope"), str) else ""
        ev_targs = evidence.get("template_arguments") if isinstance(evidence, Mapping) else ""
        qname = _qualify_symbol_name(
            name,
            qualified_name=qualified_name,
            scope=ev_scope,
            template_args=ev_targs,
        )
        s_line = max(1, int(start_line or 1))
        e_line = max(s_line, int(end_line or s_line))
        param_list = [str(p) for p in parameters if str(p)]
        qualifier_keys = (
            "signature",
            "template_arguments",
            "linkage",
            "translation_unit",
            "translation_unit_id",
            "scope",
            "build_unit_id",
        )

        candidates_for_merge = (
            fns_by_path_name.get((norm_path, simple), ())
            if node_kind == "function"
            else other_by_key.get((node_kind, norm_path, simple), ())
        )
        for existing_id in candidates_for_merge:
            same_external = external_id and external_id_to_fn.get(external_id) == existing_id
            if not same_external and node_kind == "function" and fn_lines[existing_id] != (s_line, e_line):
                continue
            existing = nodes_by_id[existing_id]
            ex_s, ex_e = int(existing["start_line"]), int(existing["end_line"])
            same_span = (location and existing.get("location") and
                         all(location.get(key) == existing["location"].get(key)
                             for key in ("file_sha256", "start_byte", "end_byte", "start_column", "end_column")))
            same_qualifiers = not evidence or not existing.get("evidence") or all(
                evidence.get(key) == existing["evidence"][0].get(key)
                for key in qualifier_keys)
            same_params = (
                not param_list
                or not existing["parameters"]
                or param_list == existing["parameters"]
            )
            if same_external or (
                node_kind == existing["node_kind"] and qname == existing["qualified_name"]
                and ex_s == s_line and ex_e == e_line and same_qualifiers and same_params
                and (same_span or (not location and not existing.get("location")))
                and (not external_id or not existing.get("evidence") or
                     existing["evidence"][0].get("identity") in (None, external_id))
            ):
                if producer not in existing["producers"]:
                    existing["producers"] = sorted({*existing["producers"], producer})
                existing["resolution_tier"] = _merge_tier(existing["producers"])
                existing["start_line"] = min(ex_s, s_line)
                existing["end_line"] = max(ex_e, e_line)
                if node_kind == "function":
                    _set_lines(existing_id, existing["start_line"], existing["end_line"])
                if param_list and not existing["parameters"]:
                    existing["parameters"] = list(param_list)
                if qname and existing["qualified_name"] == existing["name"] and qname != simple:
                    existing["qualified_name"] = qname
                    if not boundary and existing_id not in fns_by_lang_qname[(lang, qname)]:
                        fns_by_lang_qname[(lang, qname)].append(existing_id)
                if not boundary and node_kind == "function" and is_syntactic_entrypoint(simple, qname, norm_path, decorators_text, lang):
                    if lang == "cpp" and norm_path in uncompiled_files:
                        uncompiled_entries.add(existing_id)
                    else:
                        existing["is_entrypoint"] = True
                        existing["entrypoint_sources"] = sorted(
                            {*existing["entrypoint_sources"], "syntactic_entrypoint"}
                        )
                if external_id:
                    external_id_to_fn[external_id] = existing_id
                if evidence and dict(evidence) not in existing["evidence"]:
                    existing["evidence"].append(dict(evidence))
                return existing_id

        base_fn_key: dict[str, Any] = {
            "path": norm_path, "qualified_name": qname, "start_line": s_line, "end_line": e_line,
            "lang": lang, "location": location, "evidence": evidence, "kind": node_kind,
        }
        fn_id = _cpg_digest("cpg:fn", base_fn_key)
        if fn_id in nodes_by_id:
            # Disambiguate non-equivalent functions (e.g. same-line overloads/closures with distinct params/ids).
            disambig_key = {**base_fn_key, "parameters": param_list, "external_id": external_id}
            alt_fn_id = _cpg_digest("cpg:fn", disambig_key)
            if alt_fn_id != fn_id and (param_list != nodes_by_id[fn_id].get("parameters") or external_id):
                fn_id = alt_fn_id
        if fn_id in nodes_by_id:
            existing = nodes_by_id[fn_id]
            existing["producers"] = sorted({*existing["producers"], producer})
            existing["resolution_tier"] = _merge_tier(existing["producers"])
            if external_id:
                external_id_to_fn[external_id] = fn_id
            return fn_id

        ep_flag = (
            not boundary
            and node_kind == "function"
            and is_syntactic_entrypoint(simple, qname, norm_path, decorators_text, lang)
        )
        if ep_flag and lang == "cpp" and norm_path in uncompiled_files:
            uncompiled_entries.add(fn_id)
            ep_flag = False
        node = {
            "schema": ALTERNATE_CPG_SCHEMA,
            "record_type": "cpg_node",
            "node_id": fn_id,
            "node_kind": node_kind,
            "name": simple,
            "qualified_name": qname,
            "language": lang,
            "path": norm_path,
            "start_line": s_line,
            "end_line": e_line,
            "function_id": fn_id if node_kind == "function" else None,
            "block_kind": None,
            "guard_expression": None,
            "guard_polarity": None,
            "guard_dominators": [],
            "parameters": param_list,
            "calls": [],
            "defs": list(param_list),
            "uses": [],
            "is_entrypoint": ep_flag,
            "entrypoint_sources": ["syntactic_entrypoint"] if ep_flag else [],
            "sink_class": None,
            "resolution_tier": _merge_tier([producer]),
            "producers": [producer],
            "location": dict(location) if location else None,
            "evidence": [dict(evidence)] if evidence else [],
        }
        nodes_by_id[fn_id] = node
        node_facts[fn_id] = (node_kind, simple, norm_path, lang, *_loc_coords(node["location"])[:2])
        if node_kind == "function":
            _set_lines(fn_id, s_line, e_line)
            fns_by_path[norm_path].append(fn_id)
            fns_by_path_name[(norm_path, simple)].append(fn_id)
            if not boundary:
                fns_by_lang_qname[(lang, qname)].append(fn_id)
                fns_by_lang_name[(lang, simple)].append(fn_id)
                fns_by_name[simple].append(fn_id)
        else:
            other_by_key[(node_kind, norm_path, simple)].append(fn_id)
        if external_id:
            external_id_to_fn[external_id] = fn_id
        return fn_id

    def _materialize_boundary(
        *,
        external_id: str | None = None,
        path: str | None = None,
        name: str | None = None,
        line: int | None = None,
    ) -> str | None:
        if external_id:
            if external_id in external_id_to_fn:
                return external_id_to_fn[external_id]
            known = boundary_by_ext.get(external_id)
            if known is not None:
                return _register_function(**values.get(known.spec), boundary=True)
        if path:
            norm_p = _safe_rel_path(path)
            if name:
                simple = _simple_symbol(name)
                for decl in boundary_by_path_name.get((norm_p, simple), ()):
                    if line is None or decl.start_line == line or (decl.start_line <= line <= decl.end_line):
                        _register_function(**values.get(decl.spec), boundary=True)
                existing = fns_by_path_name.get((norm_p, simple), ())
                if line is not None:
                    exact = [fid for fid in existing if fn_lines[fid][0] == line]
                    if len(exact) == 1:
                        return exact[0]
                if len(existing) == 1:
                    return existing[0]
            if line is not None and line >= 1:
                for decl in boundary_by_path.get(norm_p, ()):
                    if decl.start_line <= line <= decl.end_line:
                        _register_function(**values.get(decl.spec), boundary=True)
        return None

    def _add_edge(
        *,
        edge_kind: str,
        source_id: str,
        target_id: str,
        language: str,
        producer: str,
        edge_subtype: str | None = None,
        path: str | None = None,
        line: int | None = None,
        variable: str | None = None,
        callee_name: str | None = None,
        guard_dominators: Sequence[Mapping[str, Any]] = (),
        location: Mapping[str, Any] | None = None,
        occurrence: str | None = None,
        evidence: Mapping[str, Any] | None = None,
        store: Any = None,
        also: Sequence[str] = (),
    ) -> str:
        key_payload: dict[str, Any] = {
            "kind": edge_kind,
            "subtype": edge_subtype or "",
            "src": source_id,
            "dst": target_id,
            "var": variable or "",
            "line": int(line or 0),
            "path": path, "location": location, "occurrence": occurrence,
        }
        edge_id = _cpg_digest("cpg:edge", key_payload)
        if store is None or edge_id in edges_by_id:
            store = edges_by_id
        if edge_kind == "ENTRYPOINT_TO_FN":
            linked_ep_fns.add(target_id)
        cleaned_doms = [
            _clean_guard_dom(d, default_path=path or "")
            for d in guard_dominators
            if isinstance(d, Mapping)
        ]
        if edge_id in store:
            existing = store[edge_id]
            existing["producers"] = sorted({*existing["producers"], producer, *also})
            existing["resolution_tier"] = _merge_tier(existing["producers"])
            if evidence and dict(evidence) not in existing["evidence"]:
                existing["evidence"].append(dict(evidence))
            existing["exact"] = edge_kind in {"CALLS", "REFERENCES"} and bool(existing["evidence"]) and all(
                _exact_evidence(e) for e in existing["evidence"])
            if cleaned_doms:
                seen_g = {(g["node_id"], g["branch"]) for g in existing["guard_dominators"]}
                for dom in cleaned_doms:
                    if (dom["node_id"], dom["branch"]) not in seen_g:
                        seen_g.add((dom["node_id"], dom["branch"]))
                        existing["guard_dominators"].append(dom)
            return edge_id
        norm_p = _safe_rel_path(path) if path else None
        norm_p = None if norm_p is None or norm_p == "unknown" else sys.intern(norm_p)
        edge_line = int(line) if isinstance(line, int) and line >= 1 else None
        edge_obj = {
            "schema": ALTERNATE_CPG_SCHEMA,
            "record_type": "cpg_edge",
            "edge_id": edge_id,
            "edge_kind": edge_kind,
            "edge_subtype": edge_subtype,
            "source_id": source_id,
            "target_id": target_id,
            "language": canonical_cpg_language(language, norm_p or ""),
            "path": norm_p,
            "line": edge_line,
            "variable": variable,
            "callee_name": callee_name,
            "resolution_tier": _merge_tier([producer, *also]),
            "guard_dominators": cleaned_doms,
            "producers": sorted({producer, *also}),
            "location": dict(location) if location else None,
            "occurrence": occurrence,
            "evidence": [dict(evidence)] if evidence else [],
            "exact": edge_kind in {"CALLS", "REFERENCES"} and bool(evidence) and _exact_evidence(evidence),
        }
        store[edge_id] = edge_obj
        if edge_kind == "CALLS" and store is edges_by_id:
            calls_edge_index[(source_id, target_id, norm_p)].append(edge_id)
        return edge_id

    def _add_flow_step(step: Mapping[str, Any], from_line: int, **edge: Any) -> None:
        edge_id = _add_edge(edge_kind=FLOW_KIND, **edge)
        source_id, target_id, line = edge["source_id"], edge["target_id"], edge["line"] or 0
        _source, _target, reported, _line, _from_line = flow_steps.setdefault(
            edge_id, (source_id, target_id, set(), line, from_line))
        target = nodes_by_id[target_id]
        direction = reported_direction(step, source_name=_facts_of(source_id)[1], parameters=target["parameters"],
                                       start_line=target["start_line"], line=line)
        if direction:
            reported.add(direction)

    def _same_function(node_id: str) -> tuple[str, ...]:
        kind, name, path, _language, _start, _end = _facts_of(node_id)
        others = fns_by_path_name.get((path, name), ())
        if kind != "function" or len(others) < 2:
            return ()
        own = definition_key(nodes_by_id[node_id])
        nodes = [node for node in map(nodes_by_id.__getitem__, others) if definition_key(node) == own]
        return next((found.nodes for found in same_definitions(nodes) if node_id in found.nodes), ())

    call_targets = CallTargets(nodes_by_id, fns_by_lang_name, fns_by_path, read_declared_source, builds_of_file)
    ts_cfg_node_map: dict[str, str] = {}
    route_lines_by_path: dict[str, set[int]] = defaultdict(set)
    for ts_file in _consume_seq(tree_sitter_files):
        if hasattr(ts_file, "functions") and hasattr(ts_file, "path") and not isinstance(ts_file, Mapping):
            ts_file = {
                "path": getattr(ts_file, "path", "unknown"),
                "language": getattr(ts_file, "language", "unknown"),
                "functions": [
                    {
                        "function_id": fn.function_id,
                        "name": fn.function_name,
                        "qualified_name": fn.qualified_name,
                        "start_line": fn.start_line,
                        "end_line": fn.end_line,
                        "parameters": list(fn.parameters),
                        "location": _cfg_location(fn.to_summary(), target_snapshot),
                        "evidence": {"producer": "tree_sitter", "identity": fn.function_id,
                                     "source_identity": fn.source_identity},
                    }
                    for fn in getattr(ts_file, "functions", ())
                ],
                "cfg_nodes": [n.to_jsonl_record() for fn in getattr(ts_file, "functions", ()) for n in getattr(fn, "nodes", ())],
                "cfg_edges": [e.to_jsonl_record() for fn in getattr(ts_file, "functions", ()) for e in getattr(fn, "edges", ())],
            }
        raw_fns = [dict(fn) for fn in ts_file.get("functions", ()) if isinstance(fn, Mapping)]
        _qualify_nested_ts_functions(raw_fns)
        fpath = _safe_rel_path(ts_file.get("path"))
        flang = canonical_cpg_language(ts_file.get("language"), fpath)
        if not _first_party(fpath):
            for fn in raw_fns:
                s_line = int(fn.get("start_line") or 1)
                e_line = int(fn.get("end_line") or s_line)
                _record_boundary_decl(
                    name=str(fn.get("name") or "anonymous"),
                    qualified_name=str(fn.get("qualified_name") or fn.get("name") or "anonymous"),
                    path=fpath,
                    start_line=s_line,
                    end_line=e_line,
                    language=flang,
                    producer="tree_sitter",
                    parameters=[str(p) for p in fn.get("parameters", ()) if str(p)],
                    external_id=str(fn.get("function_id")) if fn.get("function_id") else None,
                    location=_node_location_or_none(fn.get("location"), path=fpath, snapshot=target_snapshot),
                    evidence=fn.get("evidence"),
                )
            continue
        ts_fn_to_cpg: dict[str, str] = {}
        pending_ts_calls: list[dict[str, Any]] = []
        # CFG blocks and the edges between them belong to one file and are final once it is done.
        file_nodes: Any = {} if spill is not None else nodes_by_id
        file_edges: Any = {} if spill is not None else edges_by_id
        route_lines = {
            int(rc["start_line"])
            for rc in ts_file.get("route_candidates", ())
            if isinstance(rc, Mapping) and isinstance(rc.get("start_line"), int)
        }
        if route_lines:
            route_lines_by_path[fpath].update(route_lines)
        for fn in raw_fns:
            s_line = int(fn.get("start_line") or 1)
            e_line = int(fn.get("end_line") or s_line)
            dec_text = str(fn.get("decorators") or fn.get("signature") or "")
            if any(s_line - 3 <= rl <= e_line for rl in route_lines):
                dec_text = dec_text + " @app.route"
            cpg_fn_id = _register_function(
                name=str(fn.get("name") or "anonymous"),
                qualified_name=str(fn.get("qualified_name") or fn.get("name") or "anonymous"),
                path=fpath,
                start_line=s_line,
                end_line=e_line,
                language=flang,
                producer="tree_sitter",
                parameters=[str(p) for p in fn.get("parameters", ()) if str(p)],
                external_id=str(fn.get("function_id")) if fn.get("function_id") else None,
                decorators_text=dec_text,
                location=_node_location_or_none(fn.get("location"), path=fpath, snapshot=target_snapshot),
                evidence=fn.get("evidence"),
            )
            if fn.get("function_id"):
                ts_fn_to_cpg[str(fn["function_id"])] = cpg_fn_id
        for fn in raw_fns:
            # Not a call: the function around a closure may run it, keep it for later or drop it.
            outer, closure = (ts_fn_to_cpg.get(str(fn.get(key) or "")) for key in ("enclosing", "function_id"))
            if outer and closure and outer != closure:
                _add_edge(edge_kind="REFERENCES", edge_subtype="lambda_defined_in", source_id=outer, target_id=closure,
                          language=flang, producer="tree_sitter", path=fpath, line=int(fn.get("start_line") or 1),
                          location=_node_location_or_none(fn.get("location"), path=fpath, snapshot=target_snapshot),
                          store=file_edges)

        raw_nodes = [n for n in ts_file.get("cfg_nodes", ()) if isinstance(n, Mapping)]
        raw_edges = [e for e in ts_file.get("cfg_edges", ()) if isinstance(e, Mapping)]
        blocks_by_fn: dict[str, list[dict[str, Any]]] = defaultdict(list)
        edges_by_fn: dict[str, list[dict[str, Any]]] = defaultdict(list)
        symbols_by_fn: dict[str, dict[str, set[str]]] = {}
        ast_calls: dict[str, list[tuple[int | None, int | None, int, Mapping[str, Any]]]] = defaultdict(list)
        for call_rec in ts_file.get("calls", ()) if raw_nodes else ():
            if not isinstance(call_rec, Mapping):
                continue
            cname_rec = str(call_rec.get("name") or call_rec.get("callee") or "")
            if not cname_rec:
                continue
            csb, ceb, _, _ = _loc_coords(
                call_rec.get("location") if isinstance(call_rec.get("location"), Mapping) else None
            )
            ast_calls[_simple_symbol(cname_rec)].append(
                (csb, ceb, int(call_rec.get("start_line") or call_rec.get("line") or 0), call_rec)
            )

        placed: set[int] = set()
        for raw_n in raw_nodes:
            orig_fn_id = str(raw_n.get("function_id") or "")
            cpg_fn_id = ts_fn_to_cpg.get(orig_fn_id) or _register_function(
                name=str(raw_n.get("function_name") or "anonymous"),
                qualified_name=str(raw_n.get("function_name") or "anonymous"),
                path=fpath,
                start_line=int(raw_n.get("start_line") or 1),
                end_line=int(raw_n.get("end_line") or raw_n.get("start_line") or 1),
                language=flang,
                producer="tree_sitter",
            )
            if orig_fn_id:
                ts_fn_to_cpg[orig_fn_id] = cpg_fn_id
            orig_nid = str(raw_n.get("node_id") or "")
            cpg_nid = _cpg_digest(
                "cpg:blk",
                {"fn": cpg_fn_id, "orig": orig_nid, "line": int(raw_n.get("start_line") or 1)},
            )
            ts_cfg_node_map[orig_nid] = cpg_nid
            fn_obj = nodes_by_id[cpg_fn_id]
            doms = [
                _clean_guard_dom(
                    {
                        **d,
                        "node_id": ts_cfg_node_map.get(
                            str(d.get("node_id") or d.get("branch_node_id") or ""),
                            str(d.get("node_id") or d.get("branch_node_id") or "guard"),
                        ),
                    },
                    default_path=fpath,
                    fn_name=fn_obj["name"],
                )
                for d in raw_n.get("guard_dominators", ())
                if isinstance(d, Mapping)
            ]
            calls_list = [str(c) for c in raw_n.get("calls", ()) if str(c)]
            defs_list = [str(d) for d in raw_n.get("defs", ()) if str(d)]
            uses_list = [str(u) for u in raw_n.get("uses", ()) if str(u)]
            raw_bkind = str(raw_n.get("block_kind") or raw_n.get("kind") or "statement")
            sline_b = max(1, int(raw_n.get("start_line") or fn_obj["start_line"]))
            eline_b = max(sline_b, int(raw_n.get("end_line") or sline_b))
            fn_obj["end_line"] = max(int(fn_obj["end_line"]), eline_b)
            _set_lines(cpg_fn_id, fn_obj["start_line"], fn_obj["end_line"])
            if raw_bkind == "entry" and defs_list and not fn_obj["parameters"]:
                fn_obj["parameters"] = list(defs_list)
            blk_node = {
                "schema": ALTERNATE_CPG_SCHEMA,
                "record_type": "cpg_node",
                "node_id": cpg_nid,
                "node_kind": "cfg_block",
                "name": str(raw_n.get("statement_type") or raw_n.get("ast_type") or raw_bkind or "block"),
                "qualified_name": f"{fn_obj['qualified_name']}::{raw_bkind or 'stmt'}@{sline_b}",
                "language": flang,
                "path": fpath,
                "start_line": sline_b,
                "end_line": eline_b,
                "function_id": cpg_fn_id,
                "block_kind": raw_bkind,
                "guard_expression": raw_n.get("guard_expression"),
                "guard_polarity": raw_n.get("guard_polarity"),
                "guard_dominators": doms,
                "parameters": [],
                "calls": calls_list,
                "defs": defs_list,
                "uses": uses_list,
                "is_entrypoint": False,
                "entrypoint_sources": [],
                "sink_class": None,
                "resolution_tier": "syntactic_fallback",
                "producers": ["tree_sitter"],
                "location": _cfg_location(raw_n, target_snapshot),
                "evidence": [
                    {
                        "producer": "tree_sitter",
                        "identity": orig_nid or None,
                        **(
                            {"source_identity": raw_n["source_identity"]}
                            if raw_n.get("source_identity")
                            else {}
                        ),
                    }
                ]
                if (orig_nid or raw_n.get("source_identity"))
                else [],
            }
            file_nodes[cpg_nid] = blk_node
            blocks_by_fn[cpg_fn_id].append(blk_node)
            if blk_node["block_kind"] == "entry" and cpg_fn_id not in fn_entry_block:
                fn_entry_block[cpg_fn_id] = cpg_nid
            symbols = symbols_by_fn.get(cpg_fn_id)
            if symbols is None:
                symbols = symbols_by_fn[cpg_fn_id] = {key: set(fn_obj[key]) for key in ("calls", "uses", "defs")}
            symbols["calls"].update(calls_list)
            symbols["uses"].update(uses_list)
            symbols["defs"].update(defs_list)
            blk_loc = blk_node["location"]
            blk_sb, blk_eb, _, _ = _loc_coords(blk_loc)

            def _in_block(csb: int | None, ceb: int | None, cline: int) -> bool:
                if raw_bkind in {"entry", "exit"}:
                    return False
                if blk_sb is not None and blk_eb is not None and csb is not None and ceb is not None and blk_eb > blk_sb:
                    return blk_sb <= csb and ceb <= blk_eb
                return sline_b <= cline <= eline_b

            for callee in calls_list:
                matched_ast_calls = [
                    call_rec for csb, ceb, cline, call_rec in ast_calls.get(_simple_symbol(callee), ())
                    if _in_block(csb, ceb, cline)
                ]
                if matched_ast_calls:
                    for matched_rec in matched_ast_calls:
                        mloc = _node_location_or_none(
                            matched_rec.get("location"), path=fpath, snapshot=target_snapshot
                        ) or blk_loc
                        placed.add(id(matched_rec))
                        pending_ts_calls.append(
                            {
                                "caller_fn_id": cpg_fn_id,
                                "block_id": cpg_nid,
                                **_written_callee(matched_rec, callee),
                                "path": fpath,
                                "line": int(matched_rec.get("start_line") or matched_rec.get("line") or sline_b),
                                "language": flang,
                                "guard_dominators": doms,
                                "uses": uses_list,
                                "location": mloc,
                                "occurrence": matched_rec.get("identity") or cpg_nid,
                            }
                        )
                else:
                    pending_ts_calls.append(
                        {
                            "caller_fn_id": cpg_fn_id,
                            "block_id": cpg_nid,
                            "callee_name": callee,
                            "path": fpath,
                            "line": sline_b,
                            "language": flang,
                            "guard_dominators": doms,
                            "uses": uses_list,
                            "location": blk_loc,
                        }
                    )

        for same_name in ast_calls.values():
            for _csb, _ceb, cline, call_rec in same_name:
                # The block does not name a call such as ``(*a).f()``, but the call names its block.
                blk = file_nodes.get(ts_cfg_node_map.get(str(call_rec.get("block") or ""), ""))
                if blk is None or id(call_rec) in placed or "name_at" not in (named := _written_callee(call_rec, "")):
                    continue
                pending_ts_calls.append({
                    "caller_fn_id": blk["function_id"], "block_id": blk["node_id"], **named, "path": fpath,
                    "line": cline or blk["start_line"], "language": flang, "guard_dominators": blk["guard_dominators"],
                    "uses": blk["uses"], "occurrence": call_rec.get("identity") or blk["node_id"],
                    "location": _node_location_or_none(
                        call_rec.get("location"), path=fpath, snapshot=target_snapshot) or blk["location"],
                })

        for cpg_fn_id, symbols in symbols_by_fn.items():
            fn_obj = nodes_by_id[cpg_fn_id]
            for symbol_key, names in symbols.items():
                fn_obj[symbol_key] = sorted(names)

        for cpg_fn_id, blks in blocks_by_fn.items():
            for blk in blks:
                for dom in blk["guard_dominators"]:
                    if dom["node_id"] in ts_cfg_node_map:
                        dom["node_id"] = ts_cfg_node_map[dom["node_id"]]
                    if ((dom["node_id"] in file_nodes or dom["node_id"] in nodes_by_id)
                            and dom["node_id"] != blk["node_id"]):
                        _add_edge(
                            edge_kind="GUARDS",
                            source_id=dom["node_id"],
                            target_id=blk["node_id"],
                            language=flang,
                            producer="tree_sitter",
                            edge_subtype=dom["branch"],
                            path=fpath,
                            line=dom.get("line") or blk["start_line"],
                            guard_dominators=[dom],
                            store=file_edges,
                        )

        for raw_e in raw_edges:
            src_cpg = ts_cfg_node_map.get(str(raw_e.get("source_id") or raw_e.get("source_node_id") or ""))
            dst_cpg = ts_cfg_node_map.get(str(raw_e.get("target_id") or raw_e.get("target_node_id") or ""))
            if not src_cpg or not dst_cpg:
                continue
            ekind = str(raw_e.get("edge_kind") or "unconditional")
            _add_edge(
                edge_kind="FLOWS_TO",
                source_id=src_cpg,
                target_id=dst_cpg,
                language=flang,
                producer="tree_sitter",
                edge_subtype=ekind,
                path=fpath,
                line=file_nodes[src_cpg]["start_line"],
                store=file_edges,
            )
            cpg_fn_id = file_nodes[src_cpg]["function_id"]
            if cpg_fn_id:
                edges_by_fn[cpg_fn_id].append(
                    {"source_id": src_cpg, "target_id": dst_cpg, "edge_kind": ekind}
                )

        for cpg_fn_id, blks in blocks_by_fn.items():
            fn_obj = nodes_by_id[cpg_fn_id]
            for du_edge in _build_intra_def_use_edges(
                fn_obj, blks, edges_by_fn.get(cpg_fn_id, ()), "syntactic_fallback", ("tree_sitter",)
            ):
                file_edges[du_edge["edge_id"]] = du_edge

        for cpg_fn_id, blks in blocks_by_fn.items():
            earlier = values.get(fn_blocks[cpg_fn_id]) if cpg_fn_id in fn_blocks else ()
            # Every fact placed in the function reads its spans, but the guards of one block at most.
            fn_blocks[cpg_fn_id] = values.append((*earlier, *(
                field for blk in blks for field in (
                    blk["start_line"], blk["end_line"], blk["block_kind"] not in {"entry", "exit"},
                    *_loc_coords(blk["location"]), blk["node_id"],
                    values.append(blk["guard_dominators"]) if blk["guard_dominators"] else None,
                )
            )))

        if not raw_nodes:
            for call_rec in ts_file.get("calls", ()):
                if not isinstance(call_rec, Mapping):
                    continue
                cline = int(call_rec.get("start_line") or call_rec.get("line") or 1)
                cname = str(call_rec.get("name") or call_rec.get("callee") or "")
                if not cname:
                    continue
                for fid in fns_by_path.get(fpath, ()):
                    fn_n = nodes_by_id[fid]
                    if fn_n["start_line"] <= cline <= fn_n["end_line"]:
                        pending_ts_calls.append(
                            {
                                "caller_fn_id": fid,
                                "block_id": None,
                                **_written_callee(call_rec, cname),
                                "path": fpath,
                                "line": cline,
                                "language": flang,
                                "guard_dominators": [],
                                "uses": [],
                                "location": call_rec.get("location"),
                                "occurrence": call_rec.get("identity"),
                            }
                        )
                        break
        if pending_ts_calls:
            pending_batches.append((pending_ts_calls, {
                blk["node_id"]: (blk["start_line"], blk["end_line"], _ast_identity(blk))
                for blks in blocks_by_fn.values() for blk in blks
            }))
        if spill is not None:
            _finish(file_nodes, file_edges)
            ts_cfg_node_map.clear()

    ts_cfg_node_map.clear()

    phases.start("graph.semantic")
    for sym in _consume_seq(symbol_declarations):
        if not isinstance(sym, Mapping):
            continue
        payload = sym.get("payload") if isinstance(sym.get("payload"), Mapping) else sym
        raw_skind = str(
            payload.get("symbol_kind")
            or payload.get("kind")
            or (sym.get("kind") if sym.get("kind") != "symbol" else "")
            or ""
        ).strip().lower()
        sym_text = str(sym.get("text") or "")
        if raw_skind in _NON_CALLABLE_SYMBOL_KINDS or (
            raw_skind in {"", "symbol", "declaration"} and bool(_TYPE_DECL_LINE_RE.match(sym_text))
        ):
            sym_node_kind = "symbol"
        elif raw_skind in _CALLABLE_SYMBOL_KINDS or raw_skind in {"", "symbol", "declaration"}:
            sym_node_kind = "function"
        else:
            continue
        loc = sym.get("location") if isinstance(sym.get("location"), Mapping) else payload
        spath = _safe_rel_path(loc.get("path") or sym.get("path"))
        sname = str(sym.get("name") or payload.get("name") or "")
        if spath == "unknown" or not sname:
            continue
        sline = int(loc.get("start_line") or sym.get("start_line") or 1)
        eline = int(loc.get("end_line") or sym.get("end_line") or sline)
        sqname = _qualify_symbol_name(
            sname,
            qualified_name=payload.get("qualified_name"),
            scope=payload.get("scope") if isinstance(payload.get("scope"), str) else "",
            enclosing=payload.get("enclosing_scope") or payload.get("container"),
            template_args=payload.get("template_arguments"),
        )
        sparams = [str(p) for p in (payload.get("parameters") or sym.get("parameters") or ()) if str(p)]
        sym_loc = _node_location_or_none(loc, path=spath, snapshot=target_snapshot, allow_zero_test_sha=True)
        if not _first_party(spath):
            _record_boundary_decl(
                name=sname,
                qualified_name=sqname,
                path=spath,
                start_line=sline,
                end_line=eline,
                language=str(payload.get("language") or sym.get("language") or ""),
                producer="syntactic",
                parameters=sparams,
                external_id=str(sym.get("identity")) if sym.get("identity") else None,
                location=sym_loc,
                evidence=_evidence(sym),
                node_kind=sym_node_kind,
            )
            continue
        _register_function(
            name=sname,
            qualified_name=sqname,
            path=spath,
            start_line=sline,
            end_line=eline,
            language=str(payload.get("language") or sym.get("language") or ""),
            producer="syntactic",
            parameters=sparams,
            external_id=str(sym.get("identity")) if sym.get("identity") else None,
            location=sym_loc,
            evidence=_evidence(sym),
            node_kind=sym_node_kind,
        )

    def _strip_anon_ns(qname: str) -> str:
        cleaned = qname.strip()
        for token in ("(unnamed namespace)::", "<unnamed>::", "(anonymous namespace)::"):
            cleaned = cleaned.replace(token, "")
        return cleaned

    def _has_anon_ns(qname: str) -> bool:
        return any(tok in qname for tok in ("(unnamed namespace)::", "<unnamed>::", "(anonymous namespace)::"))

    def _same_function_projections(fids: Sequence[str]) -> bool:
        if len(fids) <= 1:
            return True
        nodes = [nodes_by_id[fid] for fid in fids]
        if any(n.get("node_kind") != "function" for n in nodes):
            return False
        names = {str(n["name"]) for n in nodes}
        if len(names) != 1:
            return False
        simple = next(iter(names))
        qualifiers = {
            q for n in nodes
            if (q := _strip_anon_ns(str(n.get("qualified_name") or ""))) and q != simple
        }
        if len(qualifiers) > 1:
            return False
        if any(_has_anon_ns(str(n.get("qualified_name") or "")) for n in nodes):
            explicit_linkages = {
                str(ev.get("linkage")).lower()
                for n in nodes
                for ev in (n.get("evidence") or ())
                if isinstance(ev, Mapping) and ev.get("linkage") is not None
            }
            if "external" in explicit_linkages:
                return False
        shas = {
            str(n["location"]["file_sha256"])
            for n in nodes
            if isinstance(n.get("location"), Mapping) and n["location"].get("file_sha256")
        }
        if len(shas) > 1:
            return False
        nonempty_params = {
            tuple(n["parameters"])
            for n in nodes
            if n.get("parameters")
        }
        if len(nonempty_params) > 1:
            return False
        byte_spans = [
            (sb, eb)
            for n in nodes
            for sb, eb, _, _ in (_loc_coords(n.get("location")),)
            if sb is not None and eb is not None and eb > sb
        ]
        for i in range(len(byte_spans)):
            for j in range(i + 1, len(byte_spans)):
                if max(byte_spans[i][0], byte_spans[j][0]) >= min(byte_spans[i][1], byte_spans[j][1]):
                    return False
        for key in (
            "translation_unit",
            "translation_unit_id",
            "signature",
            "template_arguments",
            "linkage",
            "scope",
            "build_unit_id",
        ):
            vals = {
                canonical_json(ev[key])
                for n in nodes
                for ev in (n.get("evidence") or ())
                if isinstance(ev, Mapping) and ev.get(key) is not None
            }
            if len(vals) > 1:
                return False
        return True

    def _enclosing_fn_and_guards(
        path: str,
        line: int,
        *,
        start_byte: int | None = None,
        end_byte: int | None = None,
        column: int | None = None,
    ) -> tuple[str | None, list[dict[str, Any]], str | None]:
        norm_p = _safe_rel_path(path)
        containing = _functions_at(norm_p, line)
        if not containing and line in route_lines_by_path.get(norm_p, ()):
            containing = [
                fid for fid in fns_by_path.get(norm_p, ())
                if fn_lines[fid][0] - 3 <= line < fn_lines[fid][0]
            ]
        if not containing:
            return None, [], None
        if len(containing) > 1 and start_byte is not None:
            eb_probe = max(start_byte, end_byte if end_byte is not None else start_byte)
            byte_containing = [
                fid
                for fid in containing
                for fsb, feb in (node_facts[fid][4:],)
                if fsb is not None and feb is not None and feb > fsb and fsb <= start_byte and eb_probe <= feb
            ]
            if byte_containing:
                containing = byte_containing
        if len(containing) > 1:
            body_starts = {
                (fn_lines[fid][0], node_facts[fid][1]) for fid in containing if fn_lines[fid][1] > fn_lines[fid][0]
            }
            anon_body_starts = {start for start, name in body_starts if name.startswith("<anonymous")}
            containing = [
                fid for fid in containing
                if not (
                    fn_lines[fid][0] == fn_lines[fid][1]
                    and ((fn_lines[fid][0], node_facts[fid][1]) in body_starts or fn_lines[fid][0] in anon_body_starts)
                )
            ] or containing
        min_span = min(fn_lines[fid][1] - fn_lines[fid][0] for fid in containing)
        min_fids = [fid for fid in containing if fn_lines[fid][1] - fn_lines[fid][0] == min_span]
        if len(min_fids) > 1:
            if not _same_function_projections(min_fids):
                gaps.append(f"ambiguous_enclosing_function: {norm_p}:{line}")
                return None, [], None
            best_fn = min(
                min_fids,
                key=lambda fid: (
                    fid not in fn_blocks,
                    _TIER_RANK.get(nodes_by_id[fid]["resolution_tier"], 99),
                    -len(str(nodes_by_id[fid].get("qualified_name") or "")),
                    fid,
                ),
            )
        else:
            best_fn = min_fids[0]
        blocks = values.get(fn_blocks[best_fn]) if best_fn in fn_blocks else ()

        def _chosen(at: int) -> tuple[str | None, list[dict[str, Any]], str | None]:
            block_id, guards = blocks[at + 7:at + _BLOCK_FIELDS]
            return best_fn, [] if guards is None else list(values.get(guards)), block_id

        candidate_blks = [
            at for at in range(0, len(blocks), _BLOCK_FIELDS) if blocks[at] <= line <= blocks[at + 1]
        ]
        active_blks = [at for at in candidate_blks if blocks[at + 2]] or candidate_blks
        if not active_blks:
            return best_fn, [], None
        if start_byte is not None:
            eb_probe = max(start_byte, end_byte if end_byte is not None else start_byte)
            byte_matched: list[tuple[int, int]] = []
            for at in active_blks:
                bsb, beb = blocks[at + 3:at + 5]
                if bsb is not None and beb is not None and beb > bsb and bsb <= start_byte and eb_probe <= beb:
                    byte_matched.append((beb - bsb, at))
            if byte_matched:
                min_bspan = min(item[0] for item in byte_matched)
                winners = [item[1] for item in byte_matched if item[0] == min_bspan]
                if len(winners) == 1:
                    return _chosen(winners[0])
        if column is not None and column >= 1:
            col_matched: list[tuple[int, int]] = []
            for at in active_blks:
                bsc, bec = blocks[at + 5:at + 7]
                if (
                    bsc is not None and bec is not None and bec > bsc
                    and blocks[at] == blocks[at + 1] == line
                    and bsc <= column <= bec
                ):
                    col_matched.append((bec - bsc, at))
            if col_matched:
                min_cspan = min(item[0] for item in col_matched)
                winners = [item[1] for item in col_matched if item[0] == min_cspan]
                if len(winners) == 1:
                    return _chosen(winners[0])
        min_lspan = min(blocks[at + 1] - blocks[at] for at in active_blks)
        winners = [at for at in active_blks if blocks[at + 1] - blocks[at] == min_lspan]
        if len(winners) == 1:
            return _chosen(winners[0])
        gaps.append(f"ambiguous_guard_context: {norm_p}:{line}")
        return best_fn, [], None

    for csym in _consume_seq(clangd_symbols):
        if not isinstance(csym, Mapping):
            continue
        payload = csym.get("payload") if isinstance(csym.get("payload"), Mapping) else csym
        loc = csym.get("location") if isinstance(csym.get("location"), Mapping) else payload
        cpath = _safe_rel_path(loc.get("path") or csym.get("path"))
        cname = str(csym.get("name") or payload.get("name") or "")
        if cpath == "unknown" or not cname:
            continue
        sline = int(loc.get("start_line") or csym.get("start_line") or 1)
        eline = int(loc.get("end_line") or csym.get("end_line") or sline)
        sym_info = payload.get("sym_info") or csym.get("SymInfo")
        raw_ckind = str(
            payload.get("kind")
            or payload.get("symbol_kind")
            or (sym_info.get("Kind") if isinstance(sym_info, Mapping) else "")
            or (csym.get("kind") if csym.get("kind") != "symbol" else "")
            or ""
        ).strip().lower()
        ckind = "function" if raw_ckind in _CALLABLE_SYMBOL_KINDS else "symbol"
        cqname = _qualify_symbol_name(
            cname,
            qualified_name=payload.get("qualified_name"),
            scope=payload.get("scope") if isinstance(payload.get("scope"), str) else "",
            template_args=payload.get("template_arguments"),
        )
        cloc_clean = _node_location_or_none(loc, path=cpath, snapshot=target_snapshot)
        if not _first_party(cpath):
            _record_boundary_decl(
                name=cname,
                qualified_name=cqname,
                path=cpath,
                start_line=sline,
                end_line=eline,
                language="cpp",
                producer="clangd",
                external_id=str(csym.get("identity") or csym.get("symbol_id") or ""),
                location=cloc_clean,
                evidence=_evidence(csym),
                node_kind=ckind,
            )
            continue
        _register_function(
            name=cname,
            qualified_name=cqname,
            path=cpath,
            start_line=sline,
            end_line=eline,
            language="cpp",
            producer="clangd",
            external_id=str(csym.get("identity") or csym.get("symbol_id") or ""),
            location=cloc_clean,
            evidence=_evidence(csym),
            node_kind=ckind,
        )

    semantic_call_pairs: set[tuple[str, str]] = set()
    for crel in _consume_seq(clangd_relations):
        if not isinstance(crel, Mapping) or str(crel.get("kind") or "") not in {"CALLS", "REFERENCES"}:
            continue
        src_ext = str(crel.get("source_id") or "")
        dst_ext = str(crel.get("target_id") or "")
        src_fn = external_id_to_fn.get(src_ext)
        if not src_fn or not _first_party(_facts_of(src_fn)[2]):
            continue
        dst_fn = external_id_to_fn.get(dst_ext) or _materialize_boundary(external_id=dst_ext)
        if src_fn and dst_fn:
            rpayload = crel.get("payload") if isinstance(crel.get("payload"), Mapping) else {}
            base_kind = str(crel["kind"])
            src_fn_path = str(_facts_of(src_fn)[2] or "")
            src_fn_line = int(rpayload.get("line") or _lines_of(src_fn)[0] or 1)
            crel_id_str = str(crel.get("relation_id") or "")
            clangd_site = (
                f"{src_fn_path}:{src_fn_line}" + (f" ({crel_id_str})" if crel_id_str else "")
                if src_fn_path and src_fn_path != "unknown"
                else crel_id_str
            )
            if base_kind == "CALLS" and any(_facts_of(n)[0] != "function" for n in (src_fn, dst_fn)):
                gaps.append(f"clangd_noncallable_target: {clangd_site}")
                base_kind = "REFERENCES"
            if base_kind == "CALLS" and isinstance(rpayload.get("ref_kind"), int) and (int(rpayload["ref_kind"]) & 16) == 0:
                base_kind = "REFERENCES"
            locations = list(rpayload.get("locations") or ())
            if not locations and rpayload.get("line"):
                locations = [{"path": _facts_of(src_fn)[2], "line": rpayload["line"]}]
            if int(rpayload.get("occurrences") or len(locations)) > len(locations) or not locations:
                gaps.append(f"clangd_occurrences_unavailable: {clangd_site}")
            emitted_call = False
            for index, occurrence_loc in enumerate(locations or [None]):
                occ_kind = base_kind
                if (
                    occ_kind == "CALLS"
                    and isinstance(occurrence_loc, Mapping)
                    and isinstance(occurrence_loc.get("ref_kind"), int)
                    and (int(occurrence_loc["ref_kind"]) & 16) == 0
                ):
                    occ_kind = "REFERENCES"
                cline = int(occurrence_loc.get("line") or 0) if occurrence_loc else None
                cpath = str(occurrence_loc.get("path") or _facts_of(src_fn)[2]) if occurrence_loc else None
                osb, oeb, osc, _ = _loc_coords(occurrence_loc)
                occ_doms: list[dict[str, Any]] = []
                occ_blk_id: str | None = None
                if occ_kind == "CALLS" and cpath and cline and cline >= 1:
                    _, occ_doms, occ_blk_id = _enclosing_fn_and_guards(
                        cpath, cline, start_byte=osb, end_byte=oeb, column=osc
                    )
                eid = _add_edge(
                    edge_kind=occ_kind, source_id=src_fn, target_id=dst_fn, language="cpp", producer="clangd",
                    edge_subtype="clangd_call" if occ_kind == "CALLS" else "clangd_reference",
                    path=cpath, line=cline, callee_name=_facts_of(dst_fn)[1],
                    guard_dominators=occ_doms,
                    location=occurrence_loc, occurrence=f"{crel.get('relation_id')}:{index}",
                    evidence={**_evidence(crel), "exact": bool(crel.get("exact")) and bool(occurrence_loc),
                              "ambiguity": crel.get("ambiguity")},
                )
                if occ_kind == "CALLS":
                    edge_block_id[eid] = sys.intern(occ_blk_id) if occ_blk_id else occ_blk_id
                    emitted_call = True
            if emitted_call:
                semantic_call_pairs.add((src_fn, dst_fn))

    codeql_entity_by_id: dict[str, Any] = {}

    def _codeql_entity(identity: str) -> Mapping[str, Any]:
        return values.get(codeql_entity_by_id[identity]) if identity in codeql_entity_by_id else {}

    boundary_sink_ids: set[str] = set()
    for fact in codeql_facts:
        _release()
        if not isinstance(fact, Mapping):
            continue
        fid = str(fact.get("identity") or fact.get("fact_id") or "")
        if fid:
            codeql_entity_by_id[fid] = values.append(fact)
        fkind = str(fact.get("kind") or fact.get("family") or "")
        if fkind == "dataflow_path":
            payload = fact.get("payload") if isinstance(fact.get("payload"), Mapping) else fact
            result_blk = payload.get("result") if isinstance(payload.get("result"), Mapping) else payload
            steps = result_blk.get("steps") or payload.get("steps") or ()
            step_paths = [
                _safe_rel_path((s.get("location") if isinstance(s.get("location"), Mapping) else s).get("path"))
                for s in steps if isinstance(s, Mapping)
            ]
            mapped_steps = [p for p in step_paths if p != "unknown"]
            if not mapped_steps or any(_first_party(p) for p in mapped_steps):
                sink_blk = result_blk.get("sink") if isinstance(result_blk.get("sink"), Mapping) else {}
                sink_ref = str(sink_blk.get("sink_site") or payload.get("sink_identity") or "")
                if sink_ref:
                    boundary_sink_ids.add(sink_ref)
            continue
        if fkind != "symbol":
            continue
        payload = fact.get("payload") if isinstance(fact.get("payload"), Mapping) else fact
        loc = fact.get("location") if isinstance(fact.get("location"), Mapping) else (
            payload.get("location") if isinstance(payload.get("location"), Mapping) else payload
        )
        fpath = _safe_rel_path(loc.get("path") or fact.get("path"))
        sname = str(fact.get("name") or payload.get("name") or "")
        if sname and fpath != "unknown":
            sline = int(loc.get("start_line") or fact.get("start_line") or 1)
            eline = int(loc.get("end_line") or fact.get("end_line") or sline)
            scope_blk = payload.get("scope") if isinstance(payload.get("scope"), Mapping) else {}
            flang = canonical_cpg_language(
                scope_blk.get("language") or payload.get("language") or fact.get("language"), fpath
            )
            skind = "function" if str(payload.get("kind", "function")).lower() in _CALLABLE_SYMBOL_KINDS else "symbol"
            sqname = _qualify_symbol_name(
                sname,
                qualified_name=payload.get("qualified_name"),
                scope=payload.get("scope") if isinstance(payload.get("scope"), str) else "",
                template_args=payload.get("template_arguments"),
            )
            floc_clean = _node_location_or_none(loc, path=fpath, snapshot=target_snapshot)
            if not _first_party(fpath):
                _record_boundary_decl(
                    name=sname,
                    qualified_name=sqname,
                    path=fpath,
                    start_line=sline,
                    end_line=eline,
                    language=flang,
                    producer=_producer(fact),
                    external_id=fid or None,
                    location=floc_clean,
                    evidence=_evidence(fact),
                    node_kind=skind,
                )
                continue
            _register_function(
                name=sname,
                qualified_name=sqname,
                path=fpath,
                start_line=sline,
                end_line=eline,
                language=flang,
                producer=_producer(fact),
                external_id=fid or None,
                location=floc_clean,
                evidence=_evidence(fact),
                node_kind=skind,
            )

    # Widen point-span semantic function symbols from proven same-file CodeQL member facts
    # (call_site caller.symbol, entry_point/sink_site enclosing_function.symbol) when AST body spans are absent.
    for fact in codeql_facts:
        _release()
        if not isinstance(fact, Mapping):
            continue
        fkind = str(fact.get("kind") or fact.get("family") or "")
        if fkind == "dataflow_path":
            dp_payload = fact.get("payload") if isinstance(fact.get("payload"), Mapping) else fact
            dp_res = dp_payload.get("result") if isinstance(dp_payload.get("result"), Mapping) else dp_payload
            for dp_step in dp_res.get("steps") or ():
                if not isinstance(dp_step, Mapping):
                    continue
                st_sym = str(dp_step.get("symbol") or "")
                st_fn = external_id_to_fn.get(st_sym) if st_sym else None
                st_loc = dp_step.get("location") if isinstance(dp_step.get("location"), Mapping) else {}
                st_path = _safe_rel_path(st_loc.get("path"))
                st_end = int(st_loc.get("end_line") or st_loc.get("start_line") or 0)
                if st_fn and st_fn in nodes_by_id and _facts_of(st_fn)[2] == st_path:
                    st_first, st_last = _lines_of(st_fn)
                    if st_end > st_last and st_end >= st_first:
                        nodes_by_id[st_fn]["end_line"] = st_end
                        _set_lines(st_fn, st_first, st_end)
            continue
        if fkind not in {"call_site", "entry_point", "sink_site"}:
            continue
        payload = fact.get("payload") if isinstance(fact.get("payload"), Mapping) else fact
        result_blk = payload.get("result") if isinstance(payload.get("result"), Mapping) else payload
        loc = fact.get("location") if isinstance(fact.get("location"), Mapping) else (
            payload.get("location") if isinstance(payload.get("location"), Mapping) else payload
        )
        fpath = _safe_rel_path(loc.get("path") or fact.get("path"))
        if fpath == "unknown":
            continue
        owner_blk = (
            result_blk.get("caller")
            if fkind == "call_site"
            else result_blk.get("enclosing_function")
        )
        owner_sym = str(owner_blk.get("symbol") or "") if isinstance(owner_blk, Mapping) else ""
        owner_fn = external_id_to_fn.get(owner_sym) if owner_sym else None
        if owner_fn and owner_fn in nodes_by_id:
            owner_kind, _, owner_path, *_ = _facts_of(owner_fn)
            if owner_kind == "function" and owner_path == fpath:
                end_ln = int(loc.get("end_line") or loc.get("start_line") or fact.get("start_line") or 0)
                owner_first, owner_last = _lines_of(owner_fn)
                if end_ln > owner_last and end_ln >= owner_first:
                    nodes_by_id[owner_fn]["end_line"] = end_ln
                    _set_lines(owner_fn, owner_first, end_ln)

    semantic_sink_locs: dict[tuple[str, str], set[int]] = defaultdict(set)
    fact_sink_spans: dict[str, set[tuple[str, int, int]]] = defaultdict(set)
    handled_calls: set[str] = set()
    not_compiled_entries: set[str] = set()
    for fact in codeql_facts:
        _release()
        if not isinstance(fact, Mapping):
            continue
        fid = str(fact.get("identity") or fact.get("fact_id") or "")
        kind = str(fact.get("kind") or fact.get("family") or "")
        if kind == "symbol":
            continue
        payload = fact.get("payload") if isinstance(fact.get("payload"), Mapping) else fact
        result_blk = payload.get("result") if isinstance(payload.get("result"), Mapping) else payload
        loc = fact.get("location") if isinstance(fact.get("location"), Mapping) else (
            payload.get("location") if isinstance(payload.get("location"), Mapping) else payload
        )
        fpath = _safe_rel_path(loc.get("path") or fact.get("path"))
        sline = int(loc.get("start_line") or fact.get("start_line") or 1)
        scope_blk = payload.get("scope") if isinstance(payload.get("scope"), Mapping) else {}
        flang = canonical_cpg_language(
            scope_blk.get("language") or payload.get("language") or fact.get("language"), fpath
        )

        fact_producer = _producer(fact)
        fact_evidence = _evidence(fact)
        fact_loc_clean = _node_location_or_none(loc, path=fpath, snapshot=target_snapshot)
        loc_sb, loc_eb, loc_sc, _ = _loc_coords(loc)
        if kind == "entry_point" and fpath != "unknown":
            if not _first_party(fpath):
                continue
            ep_id = _cpg_digest("cpg:ep", {"path": fpath, "line": sline, "name": str(fact.get("name") or "entry")})
            if result_blk.get("build_membership") == NOT_COMPILED:
                not_compiled_entries.add(ep_id)
                continue
            ep_source = "codeql_entry_point" if fact_producer == "codeql" else "syntactic_model_entry_point"
            ep_owner = result_blk.get("enclosing_function") if isinstance(result_blk.get("enclosing_function"), Mapping) else {}
            enc_fn = external_id_to_fn.get(str(ep_owner.get("symbol") or ""))
            if enc_fn is None:
                enc_fn, _, _ = _enclosing_fn_and_guards(
                    fpath, sline, start_byte=loc_sb, end_byte=loc_eb, column=loc_sc
                )
            if enc_fn is None and (fact.get("name") or result_blk.get("handler")):
                enc_fn = _register_function(
                    name=str(result_blk.get("handler") or fact.get("name") or "entrypoint"),
                    qualified_name=str(result_blk.get("handler") or fact.get("name") or "entrypoint"),
                    path=fpath,
                    start_line=sline,
                    end_line=sline,
                    language=flang,
                    producer=fact_producer,
                    location=fact_loc_clean,
                    evidence=fact_evidence,
                )
            sclass_ep = str(result_blk.get("source_class") or payload.get("source_class") or "")
            if ep_id in nodes_by_id:
                ex_ep = nodes_by_id[ep_id]
                ex_ep["producers"] = sorted({*ex_ep["producers"], fact_producer})
                ex_ep["entrypoint_sources"] = sorted({*ex_ep["entrypoint_sources"], ep_source})
                ex_ep["resolution_tier"] = _merge_tier(ex_ep["producers"])
                if not ex_ep.get("location") and fact_loc_clean:
                    ex_ep["location"] = fact_loc_clean
                prior_classes = {
                    str((ev.get("result") or {}).get("source_class") or "")
                    for ev in ex_ep.get("evidence", ())
                    if isinstance(ev, Mapping) and (ev.get("result") or {}).get("source_class")
                }
                if sclass_ep and prior_classes and sclass_ep not in prior_classes:
                    conflict_classes = sorted({*prior_classes, sclass_ep})
                    fact_evidence = {
                        **fact_evidence,
                        "disputed": True,
                        "exact": False,
                        "conflicting_source_classes": conflict_classes,
                    }
                    for prev_ev in ex_ep["evidence"]:
                        if isinstance(prev_ev, dict):
                            prev_ev["disputed"] = True
                            prev_ev["exact"] = False
                            prev_ev["conflicting_source_classes"] = conflict_classes
                    gaps.append(f"disputed_entry_point_source: {fpath}:{sline}")
                if dict(fact_evidence) not in ex_ep["evidence"]:
                    ex_ep["evidence"].append(dict(fact_evidence))
            else:
                nodes_by_id[ep_id] = {
                    "schema": ALTERNATE_CPG_SCHEMA,
                    "record_type": "cpg_node",
                    "node_id": ep_id,
                    "node_kind": "entrypoint",
                    "name": str(fact.get("name") or sclass_ep or "entry_point"),
                    "qualified_name": f"{fpath}:{sline}",
                    "language": flang,
                    "path": fpath,
                    "start_line": sline,
                    "end_line": sline,
                    "function_id": enc_fn,
                    "block_kind": None,
                    "guard_expression": None,
                    "guard_polarity": None,
                    "guard_dominators": [],
                    "parameters": [],
                    "calls": [],
                    "defs": [],
                    "uses": [],
                    "is_entrypoint": True,
                    "entrypoint_sources": [ep_source],
                    "sink_class": None,
                    "resolution_tier": _merge_tier([fact_producer]),
                    "producers": [fact_producer],
                    "location": fact_loc_clean,
                    "evidence": [fact_evidence],
                }
            if enc_fn:
                fn_n = nodes_by_id[enc_fn]
                fn_n["is_entrypoint"] = True
                fn_n["entrypoint_sources"] = sorted({*fn_n["entrypoint_sources"], ep_source})
                _add_edge(
                    edge_kind="ENTRYPOINT_TO_FN",
                    source_id=ep_id,
                    target_id=enc_fn,
                    language=flang,
                    producer=fact_producer,
                    path=fpath,
                    line=sline,
                    location=fact_loc_clean,
                    occurrence=fid or None,
                    evidence=fact_evidence,
                )
        elif kind == "sink_site" and fpath != "unknown":
            if not _first_party(fpath):
                if fid not in boundary_sink_ids:
                    continue
                _materialize_boundary(path=fpath, line=sline)
            enc_fn, doms, blk_id = _enclosing_fn_and_guards(
                fpath, sline, start_byte=loc_sb, end_byte=loc_eb, column=loc_sc
            )
            if enc_fn is None:
                sk_owner = result_blk.get("enclosing_function") if isinstance(result_blk.get("enclosing_function"), Mapping) else {}
                enc_fn = external_id_to_fn.get(str(sk_owner.get("symbol") or ""))
            sclass = str(result_blk.get("sink_class") or payload.get("sink_class") or "generic_sink")
            if loc_sb is not None and loc_eb is not None:
                fact_sink_spans[fpath].add((sclass, loc_sb, loc_eb))
            sname = str(fact.get("name") or result_blk.get("callee") or sclass)
            sink_key: dict[str, Any] = {"path": fpath, "line": sline, "class": sclass, "name": sname}
            if loc_sb is not None and loc_eb is not None and loc_eb > loc_sb:
                sink_key["start_byte"] = loc_sb
                sink_key["end_byte"] = loc_eb
            sink_id = _cpg_digest("cpg:sink", sink_key)
            prods = [fact_producer, "tree_sitter"] if blk_id else [fact_producer]
            if sink_id in nodes_by_id:
                ex_sk = nodes_by_id[sink_id]
                ex_sk["producers"] = sorted({*ex_sk["producers"], *prods})
                ex_sk["resolution_tier"] = _merge_tier(ex_sk["producers"])
                if not ex_sk.get("location") and fact_loc_clean:
                    ex_sk["location"] = fact_loc_clean
                if dict(fact_evidence) not in ex_sk["evidence"]:
                    ex_sk["evidence"].append(dict(fact_evidence))
            else:
                nodes_by_id[sink_id] = {
                    "schema": ALTERNATE_CPG_SCHEMA,
                    "record_type": "cpg_node",
                    "node_id": sink_id,
                    "node_kind": "sink",
                    "name": sname,
                    "qualified_name": f"{fpath}:{sline}:{sname}",
                    "language": flang,
                    "path": fpath,
                    "start_line": sline,
                    "end_line": sline,
                    "function_id": enc_fn,
                    "block_kind": None,
                    "guard_expression": None,
                    "guard_polarity": None,
                    "guard_dominators": doms,
                    "parameters": [],
                    "calls": [],
                    "defs": [],
                    "uses": [],
                    "is_entrypoint": False,
                    "entrypoint_sources": [],
                    "sink_class": sclass,
                    "resolution_tier": _merge_tier(prods),
                    "producers": prods,
                    "location": fact_loc_clean,
                    "evidence": [fact_evidence],
                }
            if fid:
                external_id_to_fn[fid] = sink_id
            raw_sink_callee = (
                result_blk.get("callee", {}).get("display")
                if isinstance(result_blk.get("callee"), Mapping)
                else result_blk.get("callee")
            )
            sink_sym = _simple_symbol(raw_sink_callee or sname.split(" [", 1)[0])
            if sink_sym:
                semantic_sink_locs[(fpath, sink_sym)].add(sline)
            if enc_fn:
                for p in prods:
                    _add_edge(
                        edge_kind="FN_TO_SINK",
                        source_id=enc_fn,
                        target_id=sink_id,
                        language=flang,
                        producer=p,
                        path=fpath,
                        line=sline,
                        callee_name=sname,
                        guard_dominators=doms,
                        evidence=fact_evidence,
                        occurrence=fid or None,
                        location=fact_loc_clean,
                    )
            if blk_id:
                _add_edge(
                    edge_kind="FLOWS_TO",
                    source_id=blk_id,
                    target_id=sink_id,
                    language=flang,
                    producer=fact_producer,
                    edge_subtype="sink_invocation",
                    path=fpath,
                    line=sline,
                    guard_dominators=doms,
                    evidence=fact_evidence,
                )
        elif kind == "call_site" and fpath != "unknown":
            if not _first_party(fpath):
                if fid:
                    handled_calls.add(fid)
                continue
            caller = result_blk.get("caller") if isinstance(result_blk.get("caller"), Mapping) else {}
            callee = result_blk.get("callee") if isinstance(result_blk.get("callee"), Mapping) else {}
            caller_fn = external_id_to_fn.get(str(caller.get("symbol") or result_blk.get("caller_id")
                                                   or payload.get("caller_id") or ""))
            if caller_fn is None:
                caller_fn, doms, call_blk_id = _enclosing_fn_and_guards(
                    fpath, sline, start_byte=loc_sb, end_byte=loc_eb, column=loc_sc
                )
            else:
                _, doms, call_blk_id = _enclosing_fn_and_guards(
                    fpath, sline, start_byte=loc_sb, end_byte=loc_eb, column=loc_sc
                )
            callee_ext = str(callee.get("symbol") or result_blk.get("callee_id")
                             or payload.get("callee_id") or "")
            callee_fn = external_id_to_fn.get(callee_ext) or _materialize_boundary(external_id=callee_ext)
            callee_name = str(callee.get("display") or (result_blk.get("callee") if not callee else "")
                              or payload.get("callee_name") or fact.get("name") or "")
            if callee_fn is None and callee_name:
                tpath = _safe_rel_path(result_blk.get("target_path") or payload.get("target_path") or "")
                tline = int(result_blk.get("target_line") or payload.get("target_line") or 0)
                if tpath != "unknown" and tline >= 1:
                    if not _first_party(tpath):
                        _materialize_boundary(path=tpath, name=callee_name, line=tline)
                    existing = [n for n in fns_by_path_name.get((tpath, _simple_symbol(callee_name)), ())
                                if fn_lines[n][0] == tline]
                    callee_fn = existing[0] if len(existing) == 1 else _register_function(
                        name=callee_name,
                        qualified_name=callee_name,
                        path=tpath,
                        start_line=tline,
                        end_line=tline,
                        language=flang,
                        producer=_producer(fact),
                        boundary=not _first_party(tpath),
                    )
                else:
                    cands = fns_by_path_name.get((fpath, _simple_symbol(callee_name))) or fns_by_lang_name.get(
                        (flang, _simple_symbol(callee_name)), []
                    )
                    if len(cands) == 1 and not callee:
                        callee_fn = cands[0]
                    elif len(cands) > 1:
                        amb_site = (
                            f"{fpath}:{sline}" + (f" ({fid})" if fid else "")
                            if fpath and fpath != "unknown"
                            else str(fid or f"{fpath}:{sline}")
                        )
                        gaps.append(f"ambiguous_call_target: {amb_site}")
            if caller_fn and callee_fn and all(
                _facts_of(n)[0] == "function" for n in (caller_fn, callee_fn)
            ):
                call_eid = _add_edge(
                    edge_kind="CALLS",
                    source_id=caller_fn,
                    target_id=callee_fn,
                    language=flang,
                    producer=fact_producer,
                    edge_subtype="codeql_call",
                    path=fpath,
                    line=sline,
                    callee_name=_facts_of(callee_fn)[1],
                    guard_dominators=doms,
                    location=fact_loc_clean or (dict(loc) if isinstance(loc, Mapping) and loc else None),
                    occurrence=fid or None,
                    evidence=fact_evidence,
                )
                edge_block_id[call_eid] = sys.intern(call_blk_id) if call_blk_id else call_blk_id
                if fid:
                    fact_to_call_edges[fid].append(call_eid)
                semantic_call_pairs.add((caller_fn, callee_fn))
            else:
                unresolved_id = _cpg_digest("cpg:call", {"identity": fid, "location": loc,
                                                         "path": fpath, "line": sline})
                nodes_by_id[unresolved_id] = {
                    "schema": ALTERNATE_CPG_SCHEMA, "record_type": "cpg_node",
                    "node_id": unresolved_id, "node_kind": "call_site", "name": callee_name,
                    "qualified_name": callee_name, "language": flang, "path": fpath,
                    "start_line": sline, "end_line": int(loc.get("end_line") or sline),
                    "function_id": caller_fn, "resolution_tier": _merge_tier([fact_producer]),
                    "producers": [fact_producer], "evidence": [fact_evidence],
                    "location": fact_loc_clean,
                    "guard_dominators": doms, "is_entrypoint": False,
                }
                dispatch = callee.get("dispatch")
                if fact_producer in {"codeql", "clangd"} and callee_name and (
                        dispatch == "external_undefined" or (callee.get("symbol") and dispatch != "unresolved_indirect")):
                    call_targets.settle(fpath, sline, loc_sc, _simple_symbol(plain_name(callee_name)), fact_producer,
                                        display=callee_name)
                unres_site = (
                    f"{fpath}:{sline}" + (f" ({fid})" if fid else "")
                    if fpath and fpath != "unknown"
                    else str(fid or f"{fpath}:{sline}")
                )
                gaps.append(f"unresolved_call_context: {unres_site}")
                if caller_fn:
                    _add_edge(
                        edge_kind="REFERENCES", edge_subtype="unresolved_call_context",
                        source_id=caller_fn, target_id=unresolved_id, language=flang,
                        producer=fact_producer, path=fpath, line=sline,
                        location=fact_loc_clean,
                        occurrence=fid or None, evidence={**fact_evidence, "exact": False},
                    )
            if fid:
                handled_calls.add(fid)
        elif kind == "dataflow_path":
            steps = result_blk.get("steps") or payload.get("steps") or ()
            mapped_step_paths = [
                _safe_rel_path((s.get("location") if isinstance(s.get("location"), Mapping) else s).get("path"))
                for s in steps if isinstance(s, Mapping)
            ]
            mapped_step_paths = [p for p in mapped_step_paths if p != "unknown"]
            if mapped_step_paths and not any(_first_party(p) for p in mapped_step_paths):
                continue
            prev_fn: str | None = None
            prev_line = 0
            for step in steps:
                if not isinstance(step, Mapping):
                    continue
                sloc = step.get("location") if isinstance(step.get("location"), Mapping) else step
                spath = _safe_rel_path(sloc.get("path"))
                s_ln = int(sloc.get("start_line") or sloc.get("line") or 0)
                if spath == "unknown" or s_ln < 1:
                    gaps.append(f"dataflow_unmapped_step: {fid}:{step.get('n')}")
                    prev_fn = None
                    continue
                if not _first_party(spath):
                    _materialize_boundary(path=spath, line=s_ln)
                st_sb, st_eb, st_sc, _ = _loc_coords(sloc)
                step_fn, doms, _ = _enclosing_fn_and_guards(
                    spath, s_ln, start_byte=st_sb, end_byte=st_eb, column=st_sc
                )
                if step_fn is None and step.get("symbol"):
                    step_fn = external_id_to_fn.get(str(step.get("symbol") or ""))
                if prev_fn and step_fn and prev_fn != step_fn:
                    _add_flow_step(
                        step, prev_line,
                        source_id=prev_fn,
                        target_id=step_fn,
                        language=flang,
                        producer=fact_producer,
                        edge_subtype="codeql_dataflow",
                        path=spath,
                        line=s_ln,
                        guard_dominators=doms,
                        location=_node_location_or_none(sloc, path=spath, snapshot=target_snapshot)
                        or (dict(sloc) if isinstance(sloc, Mapping) and sloc else None),
                        occurrence=f"{fid}:{step.get('n')}",
                        evidence=fact_evidence,
                    )
                prev_line = s_ln
                if step_fn:
                    prev_fn = step_fn
                else:
                    gaps.append(f"dataflow_unmapped_step: {fid}:{step.get('n')}")
                    prev_fn = None

    not_compiled = sum(1 for ep_id in not_compiled_entries if ep_id not in nodes_by_id)
    if not_compiled:
        gaps.append(f"alternate_cpg_entry_points_not_compiled: {not_compiled} tree-sitter entry point(s) in files "
                    "no scope's build compiled are not entry points of this graph")
    if consume_inputs and isinstance(codeql_facts, list):
        codeql_facts.clear()

    callsite_callers: dict[str, list[str]] = defaultdict(list)
    callsite_targets: dict[str, list[str]] = defaultdict(list)
    contradict_rels: Any = [] if spill is None else LoggedList(spill.file())
    # Call sites named by the contradictions of each external target; None when one names no site.
    contradicted_sites: dict[str, set[tuple[str, int]] | None] = {}

    def _reference_sites(relation: Mapping[str, Any]) -> set[tuple[str, int]]:
        payload = relation.get("payload") if isinstance(relation.get("payload"), Mapping) else {}
        refs = payload.get("references") if isinstance(payload.get("references"), Sequence) else ()
        return {(sys.intern(_safe_rel_path(r.get("path"))), int(r.get("line") or 0))
                for r in refs if isinstance(r, Mapping)}

    for rel in _consume_seq(codeql_relations):
        if not isinstance(rel, Mapping):
            continue
        rkind, src_id, dst_id = str(rel.get("kind") or ""), str(rel.get("source_id") or ""), str(rel.get("target_id") or "")
        if rkind == "CONTRADICTS":
            contradict_rels.append(rel)
            known_sites = contradicted_sites.setdefault(dst_id, set())
            if known_sites is not None:
                named_sites = _reference_sites(rel)
                if named_sites:
                    known_sites |= named_sites
                else:
                    contradicted_sites[dst_id] = None
            continue
        if src_id in handled_calls or dst_id in handled_calls:
            continue
        if rkind == "CONTAINS" and src_id in external_id_to_fn:
            caller_cpg = external_id_to_fn[src_id]
            if _first_party(_facts_of(caller_cpg)[2]):
                callsite_callers[dst_id].append(caller_cpg)
        elif rkind == "CALLS":
            if src_id in external_id_to_fn:
                s_fn = external_id_to_fn[src_id]
                if not _first_party(_facts_of(s_fn)[2]):
                    continue
                d_fn = external_id_to_fn.get(dst_id) or _materialize_boundary(external_id=dst_id)
                if (
                    d_fn
                    and s_fn != d_fn
                    and _facts_of(s_fn)[0] == "function"
                    and _facts_of(d_fn)[0] == "function"
                ):
                    s_fn_path = str(_facts_of(s_fn)[2] or "")
                    s_fn_line = int(_lines_of(s_fn)[0] or 1)
                    rel_id_val = str(rel.get("relation_id") or "")
                    occ_site = (
                        f"{s_fn_path}:{s_fn_line}" + (f" ({rel_id_val})" if rel_id_val else "")
                        if s_fn_path and s_fn_path != "unknown"
                        else rel_id_val
                    )
                    gaps.append(f"call_occurrence_unavailable: {occ_site}")
                    _add_edge(
                        edge_kind="CALLS",
                        source_id=s_fn,
                        target_id=d_fn,
                        language=_facts_of(s_fn)[3],
                        producer=_producer(rel),
                        edge_subtype="codeql_call",
                        callee_name=_facts_of(d_fn)[1],
                        evidence={**_evidence(rel), "exact": False},
                    )
                    semantic_call_pairs.add((s_fn, d_fn))
            elif src_id not in boundary_by_ext:
                cs_fact = _codeql_entity(src_id)
                cs_loc = cs_fact.get("location") if isinstance(cs_fact.get("location"), Mapping) else {}
                cs_path = _safe_rel_path(cs_loc.get("path"))
                if cs_path != "unknown" and not _first_party(cs_path):
                    continue
                d_fn = external_id_to_fn.get(dst_id) or _materialize_boundary(external_id=dst_id)
                if d_fn:
                    callsite_targets[src_id].append(d_fn)

    for cs_id, targets in callsite_targets.items():
        _release()
        cs_fact = _codeql_entity(cs_id)
        cs_loc = cs_fact.get("location") if isinstance(cs_fact.get("location"), Mapping) else {}
        cs_path = _safe_rel_path(cs_loc.get("path"))
        if cs_path != "unknown" and not _first_party(cs_path):
            continue
        cs_line = int(cs_loc.get("start_line") or 1)
        cs_sb, cs_eb, cs_sc, _ = _loc_coords(cs_loc)
        callers = [c for c in (callsite_callers.get(cs_id) or ()) if _first_party(_facts_of(c)[2])]
        if not callers and cs_path != "unknown":
            enc, _, _ = _enclosing_fn_and_guards(
                cs_path, cs_line, start_byte=cs_sb, end_byte=cs_eb, column=cs_sc
            )
            if enc and _first_party(_facts_of(enc)[2]):
                callers = [enc]
        _, doms, cs_blk_id = (
            _enclosing_fn_and_guards(cs_path, cs_line, start_byte=cs_sb, end_byte=cs_eb, column=cs_sc)
            if cs_path != "unknown"
            else (None, [], None)
        )
        cs_loc_clean = _node_location_or_none(cs_loc, path=cs_path, snapshot=target_snapshot)
        for c_fn in callers:
            for t_fn in targets:
                if c_fn != t_fn and _facts_of(t_fn)[0] == "function":
                    cs_eid = _add_edge(
                        edge_kind="CALLS",
                        source_id=c_fn,
                        target_id=t_fn,
                        language=_facts_of(c_fn)[3],
                        producer=_producer(cs_fact),
                        edge_subtype="codeql_call",
                        path=cs_path if cs_path != "unknown" else _facts_of(c_fn)[2],
                        line=cs_line,
                        callee_name=_facts_of(t_fn)[1],
                        guard_dominators=doms,
                        location=cs_loc_clean,
                        occurrence=cs_id,
                        evidence=_evidence(cs_fact),
                    )
                    edge_block_id[cs_eid] = sys.intern(cs_blk_id) if cs_blk_id else cs_blk_id
                    fact_to_call_edges[cs_id].append(cs_eid)
                    semantic_call_pairs.add((c_fn, t_fn))

    def _mark_edge_disputed(
        edge_obj: dict[str, Any],
        *,
        reason: str,
        contradiction: Mapping[str, Any] | None = None,
        conflicting_targets: Sequence[str] = (),
    ) -> None:
        edge_obj["exact"] = False
        if not edge_obj["evidence"]:
            edge_obj["evidence"].append({"disputed": True, "exact": False, "ambiguity": reason, "confidence": 0.5})
        else:
            for ev_entry in edge_obj["evidence"]:
                if isinstance(ev_entry, dict):
                    ev_entry["disputed"] = True
                    ev_entry["exact"] = False
                    ev_entry.setdefault("ambiguity", reason)
                    prev_conf = ev_entry.get("confidence")
                    ev_entry["confidence"] = (
                        min(float(prev_conf), 0.5)
                        if isinstance(prev_conf, (int, float)) and not isinstance(prev_conf, bool)
                        else 0.5
                    )
                    if contradiction is not None:
                        existing_c = list(ev_entry.get("contradictions") or ())
                        c_copy = dict(contradiction)
                        if c_copy not in existing_c:
                            existing_c.append(c_copy)
                        ev_entry["contradictions"] = existing_c
                    if conflicting_targets:
                        ev_entry["conflicting_targets"] = sorted(
                            {*(ev_entry.get("conflicting_targets") or ()), *conflicting_targets}
                        )

    phases.start("graph.contradictions")
    # A contradiction disputes the calls of its target at the sites it names. One pass over the edges finds
    # them; reading every call of the target for every contradiction would grow with the product of both.
    disputed_sites: dict[str, set[tuple[str, int]]] = defaultdict(set)
    unlocated_targets: set[str] = set()
    for external_id, named in contradicted_sites.items():
        disputed_fn = external_id_to_fn.get(external_id)
        if disputed_fn and named is None:
            unlocated_targets.add(disputed_fn)
        elif disputed_fn:
            disputed_sites[disputed_fn] |= named
    contradicted_sites.clear()
    calls_at_site: dict[tuple[str, str, int], list[tuple[str, str]]] = defaultdict(list)
    calls_by_target: dict[str, list[tuple[str, str]]] = defaultdict(list)
    sem_calls_by_path_line: dict[tuple[str | None, int], list[str]] = defaultdict(list)
    for call_id, call_edge in edges_by_id.items():
        if call_edge["edge_kind"] != "CALLS":
            continue
        call_target = call_edge["target_id"]
        if call_target in unlocated_targets:
            calls_by_target[call_target].append((call_id, call_edge["source_id"]))
        if call_target in disputed_sites:
            call_loc = call_edge.get("location") if isinstance(call_edge.get("location"), Mapping) else {}
            call_site = (
                _safe_rel_path(call_edge.get("path") or call_loc.get("path")),
                int(call_edge.get("line") or call_loc.get("line") or call_loc.get("start_line") or 0),
            )
            if call_site in disputed_sites[call_target]:
                calls_at_site[(call_target, *call_site)].append((call_id, call_edge["source_id"]))
        if call_edge.get("line") and any(p in {"codeql", "clangd"} for p in call_edge["producers"]):
            sem_calls_by_path_line[(call_edge.get("path"), int(call_edge["line"]))].append(call_id)
            if call_edge.get("path"):
                call_targets.settle(
                    call_edge["path"], int(call_edge["line"]), _loc_coords(call_edge.get("location"))[2],
                    _simple_symbol(plain_name(call_edge["callee_name"] or _facts_of(call_target)[1])),
                    "codeql" if "codeql" in call_edge["producers"] else "clangd", target=call_target)
    disputed_sites.clear()
    unlocated_targets.clear()
    for crel_item in contradict_rels:
        _release()
        c_src = str(crel_item.get("source_id") or "")
        c_dst = str(crel_item.get("target_id") or "")
        c_payload = crel_item.get("payload") if isinstance(crel_item.get("payload"), Mapping) else {}
        c_amb = str(crel_item.get("ambiguity") or "contradicted by cross-check")
        contradiction_rec = {
            "relation_id": crel_item.get("relation_id"),
            "source_id": c_src,
            "target_id": c_dst,
            "ambiguity": c_amb,
            "producer": c_payload.get("producer"),
        }
        primary_edge_ids = fact_to_call_edges.get(c_src, ())
        for peid in primary_edge_ids:
            if peid in edges_by_id:
                _mark_edge_disputed(edges_by_id[peid], reason=c_amb, contradiction=contradiction_rec)
        contra_fn = external_id_to_fn.get(c_dst)
        if contra_fn:
            primary_srcs = [
                edges_by_id[peid]["source_id"] for peid in primary_edge_ids if peid in edges_by_id
            ]
            named_sites = _reference_sites(crel_item)
            candidates = (
                [call for site in sorted(named_sites) for call in calls_at_site.get((contra_fn, *site), ())]
                if named_sites
                else calls_by_target.get(contra_fn, ())
            )
            same_source: dict[str, bool] = {}
            for call_id, call_source in candidates:
                if call_source not in same_source:
                    same_source[call_source] = not primary_srcs or any(
                        call_source == psrc or _same_function_projections([call_source, psrc])
                        for psrc in primary_srcs
                    )
                if same_source[call_source]:
                    _mark_edge_disputed(edges_by_id[call_id], reason=c_amb, contradiction=contradiction_rec)
        disp_path, disp_line = "", 0
        for peid in primary_edge_ids:
            if peid in edges_by_id:
                disp_path = str(edges_by_id[peid].get("path") or "")
                disp_line = int(edges_by_id[peid].get("line") or 0)
                if disp_path and disp_path != "unknown":
                    break
        if (not disp_path or disp_path == "unknown") and c_src in codeql_entity_by_id:
            c_loc_obj = _codeql_entity(c_src).get("location")
            if isinstance(c_loc_obj, Mapping):
                disp_path = str(c_loc_obj.get("path") or "")
                disp_line = int(c_loc_obj.get("start_line") or 0)
        disp_id = str(c_src or crel_item.get("relation_id") or "")
        disp_site = (
            f"{disp_path}:{disp_line or 1}" + (f" ({disp_id})" if disp_id else "")
            if disp_path and disp_path != "unknown"
            else disp_id
        )
        gaps.append(f"disputed_call_target: {disp_site}")

    # Detect cross-producer call-site target disagreements at identical located call occurrences.
    for (path_k, line_k), call_ids in sem_calls_by_path_line.items():
        if len(call_ids) < 2:
            continue
        _release()
        group = [edges_by_id[eid] for eid in call_ids]
        for i in range(len(group)):
            for j in range(i + 1, len(group)):
                e1, e2 = group[i], group[j]
                if e1["target_id"] == e2["target_id"] or set(e1["producers"]) == set(e2["producers"]):
                    continue
                if e1["source_id"] != e2["source_id"] and not _same_function_projections([e1["source_id"], e2["source_id"]]):
                    continue
                if _same_function_projections([e1["target_id"], e2["target_id"]]):
                    continue
                sb1, eb1, sc1, ec1 = _loc_coords(e1.get("location"))
                sb2, eb2, sc2, ec2 = _loc_coords(e2.get("location"))
                same_site = False
                if sb1 is not None and eb1 is not None and sb2 is not None and eb2 is not None and eb1 > sb1 and eb2 > sb2:
                    same_site = max(sb1, sb2) < min(eb1, eb2)
                elif sc1 is not None and sc2 is not None:
                    end1 = ec1 if ec1 is not None and ec1 > sc1 else sc1 + 1
                    end2 = ec2 if ec2 is not None and ec2 > sc2 else sc2 + 1
                    same_site = max(sc1, sc2) < min(end1, end2)
                elif e1.get("location") is None or e2.get("location") is None:
                    same_site = True
                if not same_site:
                    continue
                # Multi-candidate dynamic dispatch is expected; flag conflict when at least one claims exact/direct.
                def _claims_unique_direct(edge_rec: Mapping[str, Any]) -> bool:
                    if edge_rec.get("exact") is True:
                        return True
                    for ev in edge_rec.get("evidence") or ():
                        if isinstance(ev, Mapping):
                            callee_res = (ev.get("result") or {}).get("callee")
                            if isinstance(callee_res, Mapping) and callee_res.get("dispatch") == "direct":
                                return True
                    return False

                if _claims_unique_direct(e1) or _claims_unique_direct(e2):
                    caller_k = e1["source_id"]
                    conflict_names = sorted({
                        str(nodes_by_id[e1["target_id"]].get("qualified_name") or e1["callee_name"] or e1["target_id"]),
                        str(nodes_by_id[e2["target_id"]].get("qualified_name") or e2["callee_name"] or e2["target_id"]),
                    })
                    reason_str = (
                        f"conflicting call targets at {path_k or caller_k}:{line_k}: "
                        + " vs ".join(conflict_names)
                    )
                    _mark_edge_disputed(e1, reason=reason_str, conflicting_targets=conflict_names)
                    _mark_edge_disputed(e2, reason=reason_str, conflicting_targets=conflict_names)
                    gap_msg = f"disputed_call_target: {path_k or caller_k}:{line_k}"
                    if gap_msg not in gaps:
                        gaps.append(gap_msg)

    sem_calls_by_path_line.clear()
    calls_by_target.clear()
    calls_at_site.clear()
    del contradict_rels
    fact_to_call_edges.clear()
    codeql_entity_by_id.clear()
    boundary_sink_ids.clear()
    callsite_callers.clear()
    callsite_targets.clear()
    handled_calls.clear()
    semantic_call_pairs.clear()

    phases.start("graph.call_links")
    known_cpg_paths = set(fns_by_path) | set(boundary_by_path)
    seen_sarif_obs_ids: set[str] = set()
    for obs in _consume_seq(sarif_observations):
        if not isinstance(obs, Mapping):
            continue
        obs_id = obs.get("identity")
        if isinstance(obs_id, str) and obs_id:
            if obs_id in seen_sarif_obs_ids:
                continue
            seen_sarif_obs_ids.add(obs_id)
        payload = obs.get("payload") if isinstance(obs.get("payload"), Mapping) else obs
        groups, unindexed = _flow_groups(payload)
        if unindexed:
            gaps.append(f"sarif_unindexed_steps: {obs_id}: {unindexed}")
        flows = [{"steps": steps} for _, steps in sorted(groups.items())]
        for flow_index, flow in enumerate(flows):
            steps = (
                flow.get("steps")
                if isinstance(flow, Mapping)
                else (flow if isinstance(flow, Sequence) and not isinstance(flow, (str, bytes)) else ())
            )
            step_records: list[tuple[Mapping[str, Any], str, int, bool]] = []
            for s_item in steps or ():
                if not isinstance(s_item, Mapping):
                    continue
                sloc = s_item.get("location") if isinstance(s_item.get("location"), Mapping) else s_item
                norm_p = normalize_sarif_path(sloc, known_cpg_paths)
                spath = _safe_rel_path(norm_p if norm_p is not None else sloc.get("path"))
                sline = _sarif_start_line(sloc) or int(sloc.get("start_line") or sloc.get("line") or 0)
                ext = spath == "unknown" and is_external_sarif_location(sloc)
                step_records.append((s_item, spath, sline, ext))
            mapped_step_paths = [spath for _, spath, _, _ in step_records if spath != "unknown"]
            if mapped_step_paths and not any(_first_party(p) for p in mapped_step_paths):
                continue
            has_first_party_step = any(_first_party(p) for p in mapped_step_paths)
            prev_fn: str | None = None
            prev_line = 0
            mapped_any_fn = False
            deferred_external_unmapped = False
            for step, spath, sline, is_ext in step_records:
                sloc = step.get("location") if isinstance(step.get("location"), Mapping) else step
                if spath == "unknown" or sline < 1:
                    if is_ext and has_first_party_step:
                        deferred_external_unmapped = True
                        continue
                    gaps.append(f"sarif_unmapped_step: {obs_id}:{flow_index}")
                    prev_fn = None
                    continue
                if not _first_party(spath):
                    _materialize_boundary(path=spath, line=sline)
                step_fn, doms, _ = _enclosing_fn_and_guards(spath, sline)
                if step_fn is None and not _first_party(spath) and has_first_party_step:
                    deferred_external_unmapped = True
                    continue
                edge_loc = dict(sloc) if isinstance(sloc, Mapping) else {}
                if edge_loc.get("path") != spath:
                    edge_loc["path"] = spath
                if not edge_loc.get("start_line"):
                    edge_loc["start_line"] = sline
                if prev_fn and step_fn and prev_fn != step_fn:
                    _add_flow_step(
                        step, prev_line,
                        source_id=prev_fn,
                        target_id=step_fn,
                        language=nodes_by_id[step_fn]["language"],
                        producer="codeql",
                        edge_subtype="sarif_code_flow",
                        path=spath,
                        line=sline,
                        guard_dominators=doms,
                        location=edge_loc,
                        occurrence=f"{obs_id}:{flow_index}:{step.get('ordinal')}",
                        evidence={"identity": obs_id, "producer": "codeql-sarif",
                                  "exact": False},
                    )
                prev_line = sline
                if step_fn:
                    mapped_any_fn = True
                    prev_fn = step_fn
                else:
                    gaps.append(f"sarif_unmapped_step: {obs_id}:{flow_index}:{sline}")
                    prev_fn = None
            if deferred_external_unmapped and not mapped_any_fn:
                gaps.append(f"sarif_unmapped_step: {obs_id}:{flow_index}")

    for route in _consume_seq(route_entrypoints):
        if not isinstance(route, Mapping) or not _is_entrypoint_route_signal(route):
            continue
        payload = route.get("payload") if isinstance(route.get("payload"), Mapping) else route
        loc = route.get("location") if isinstance(route.get("location"), Mapping) else payload
        rpath = _safe_rel_path(loc.get("path") or route.get("path"))
        if rpath != "unknown" and not _first_party(rpath):
            continue
        rline = int(loc.get("start_line") or route.get("line") or route.get("start_line") or 1)
        hname = str(
            payload.get("handler_name")
            or payload.get("handler")
            or payload.get("symbol")
            or route.get("name")
            or "route_handler"
        )
        rlabel = str(payload.get("route") or payload.get("uri") or route.get("name") or hname)
        rlang = canonical_cpg_language(payload.get("language") or route.get("language"), rpath)
        target_fn: str | None = None
        if rpath != "unknown":
            target_fn, _, _ = _enclosing_fn_and_guards(rpath, rline)
            if target_fn is None:
                cands = fns_by_path_name.get((rpath, _simple_symbol(hname)), [])
                if cands:
                    target_fn = cands[0]
        if target_fn is None and _simple_symbol(hname):
            cands = fns_by_lang_name.get((rlang, _simple_symbol(hname))) or fns_by_name.get(
                _simple_symbol(hname), []
            )
            if len({_facts_of(fid)[2] for fid in cands}) == 1:
                target_fn = cands[0]
            elif cands:
                gaps.append(f"ambiguous_route_handler: {rpath}:{rline}: {len(cands)} functions have the handler's name")
        if target_fn is not None:
            fn_n = nodes_by_id[target_fn]
            if fn_n["language"] == "cpp":
                if not _is_entrypoint_route_signal(route, "cpp"):
                    continue
                if rpath in uncompiled_files or fn_n["path"] in uncompiled_files:
                    uncompiled_entries.add(target_fn)
                    continue
            fn_n["is_entrypoint"] = True
            fn_n["entrypoint_sources"] = sorted({*fn_n["entrypoint_sources"], "framework_route"})
            ep_id = _cpg_digest(
                "cpg:ep", {"route": rlabel, "target": target_fn, "path": fn_n["path"], "line": rline}
            )
            route_loc = (
                _node_location_or_none(loc, path=rpath if rpath != "unknown" else fn_n["path"], snapshot=target_snapshot)
                or _node_location_or_none(fn_n.get("location"), path=fn_n["path"], snapshot=target_snapshot)
            )
            route_ev = _evidence(route)
            nodes_by_id[ep_id] = {
                "schema": ALTERNATE_CPG_SCHEMA,
                "record_type": "cpg_node",
                "node_id": ep_id,
                "node_kind": "entrypoint",
                "name": rlabel,
                "qualified_name": f"{rlabel}->{fn_n['qualified_name']}",
                "language": fn_n["language"],
                "path": fn_n["path"],
                "start_line": fn_n["start_line"],
                "end_line": fn_n["start_line"],
                "function_id": target_fn,
                "block_kind": None,
                "guard_expression": None,
                "guard_polarity": None,
                "guard_dominators": [],
                "parameters": [],
                "calls": [],
                "defs": [],
                "uses": [],
                "is_entrypoint": True,
                "entrypoint_sources": ["framework_route"],
                "sink_class": None,
                "resolution_tier": fn_n["resolution_tier"],
                "producers": list(fn_n["producers"]),
                "location": route_loc,
                "evidence": [route_ev] if route_ev.get("identity") or len(route_ev) > 1 else list(fn_n.get("evidence", ())),
            }
            _add_edge(
                edge_kind="ENTRYPOINT_TO_FN",
                source_id=ep_id,
                target_id=target_fn,
                language=fn_n["language"],
                producer=fn_n["producers"][0],
                path=fn_n["path"],
                line=fn_n["start_line"],
                location=route_loc,
            )

    declared_functions: dict[tuple[str, int], str] = {}
    if declared_entries:
        assert read_declared_source is not None
        resolver = DeclaredResolver(declared_entries, read_declared_source)
        named: dict[str, dict[str, list[str]]] = {
            path: {} for path in resolver.choose_files({path for path, _name in fns_by_path_name if _first_party(path)})}
        for (path, name), ids in fns_by_path_name.items():
            if path in named and (functions := [fid for fid in ids if fid in fn_lines]):
                named[path][name] = functions
        for found in resolver.definitions(named, fn_lines, lambda fid: str(nodes_by_id[fid]["qualified_name"])):
            _release()
            if found.path in uncompiled_files and nodes_by_id[found.node_ids[0]]["language"] == "cpp":
                if uncompiled_entries.isdisjoint(found.node_ids):
                    uncompiled_entries.add(found.node_ids[0])
                continue
            declared_functions[found.path, found.line] = str(nodes_by_id[found.node_ids[0]]["name"])
            record = declared_record(declared_entries[found.entry], found.path, found.line)
            for fid in found.node_ids:
                fn_n = nodes_by_id[fid]
                records = sorted([*fn_n.get("declared_entry_points", ()), record], key=declared_strength)
                fn_n["is_entrypoint"] = True
                fn_n["declared_entry_points"] = records[:MAX_ENTRIES_PER_NODE]
                fn_n["entrypoint_sources"] = sorted(
                    {*fn_n["entrypoint_sources"]}.difference(DECLARED_SOURCES) | {records[0]["source"]})
        for gap in resolver.gaps():
            gaps.append(gap)
        del named, resolver

    uncompiled_count = sum(not nodes_by_id[fid]["is_entrypoint"] for fid in uncompiled_entries)
    if uncompiled_count:
        gaps.append(f"alternate_cpg_entry_functions_not_compiled: {uncompiled_count} function(s) with a program entry "
                    "name, a route signal or a declared entry point in files no scope's build compiled are not entry "
                    "points of this graph")

    for fid in list(nodes_by_id):
        _release()
        fn_n = nodes_by_id[fid]
        if fn_n["node_kind"] == "function" and fn_n["is_entrypoint"] and fid not in linked_ep_fns:
            ep_id = _cpg_digest(
                "cpg:ep", {"fn": fid, "path": fn_n["path"], "line": fn_n["start_line"]}
            )
            fn_ep_loc = _node_location_or_none(fn_n.get("location"), path=fn_n["path"], snapshot=target_snapshot)
            nodes_by_id[ep_id] = {
                "schema": ALTERNATE_CPG_SCHEMA,
                "record_type": "cpg_node",
                "node_id": ep_id,
                "node_kind": "entrypoint",
                "name": fn_n["name"],
                "qualified_name": fn_n["qualified_name"],
                "language": fn_n["language"],
                "path": fn_n["path"],
                "start_line": fn_n["start_line"],
                "end_line": fn_n["start_line"],
                "function_id": fid,
                "block_kind": None,
                "guard_expression": None,
                "guard_polarity": None,
                "guard_dominators": [],
                "parameters": [],
                "calls": [],
                "defs": [],
                "uses": [],
                "is_entrypoint": True,
                "entrypoint_sources": list(fn_n["entrypoint_sources"]) or ["syntactic_entrypoint"],
                "sink_class": None,
                "resolution_tier": fn_n["resolution_tier"],
                "producers": list(fn_n["producers"]),
                "location": fn_ep_loc,
                "evidence": list(fn_n.get("evidence", ())),
                **({"declared_entry_points": fn_n["declared_entry_points"]} if "declared_entry_points" in fn_n else {}),
            }
            _add_edge(
                edge_kind="ENTRYPOINT_TO_FN",
                source_id=ep_id,
                target_id=fid,
                language=fn_n["language"],
                producer=fn_n["producers"][0],
                path=fn_n["path"],
                line=fn_n["start_line"],
                location=fn_ep_loc,
            )

    symref_targets: dict[tuple[str, int, str], list[str]] = defaultdict(list)
    for sref in _consume_seq(symbol_references):
        if not isinstance(sref, Mapping):
            continue
        cpath = _safe_rel_path(sref.get("caller_path") or sref.get("path"))
        if cpath != "unknown" and not _first_party(cpath):
            continue
        cline = int(sref.get("caller_line") or sref.get("line") or 0)
        cname = _simple_symbol(sref.get("callee_name") or sref.get("name"))
        tpath = _safe_rel_path(sref.get("target_path"))
        tline = int(sref.get("target_line") or 0)
        raw_ref_kind = str(sref.get("kind") or sref.get("reference_kind") or "").strip().lower()
        raw_tgt_kind = str(
            sref.get("target_kind") or sref.get("symbol_kind") or sref.get("callee_kind") or ""
        ).strip().lower()
        ref_bits = sref.get("ref_kind")
        non_call_ref = (
            raw_ref_kind in _NON_CALL_REF_KINDS
            or raw_tgt_kind in _NON_CALLABLE_SYMBOL_KINDS
            or (isinstance(ref_bits, int) and not isinstance(ref_bits, bool) and (ref_bits & 16) == 0)
        )
        if non_call_ref:
            if cpath != "unknown" and cline >= 1 and tpath != "unknown":
                caller_ref_fn, _, _ = _enclosing_fn_and_guards(cpath, cline)
                target_sym_ids = [
                    nid for nid, n in nodes_by_id.items()
                    if n["path"] == tpath and n["name"] == cname
                    and (tline < 1 or n["start_line"] <= tline <= n["end_line"])
                ]
                if caller_ref_fn and target_sym_ids:
                    _add_edge(
                        edge_kind="REFERENCES",
                        edge_subtype="symbol_reference",
                        source_id=caller_ref_fn,
                        target_id=target_sym_ids[0],
                        language=nodes_by_id[caller_ref_fn]["language"],
                        producer="syntactic",
                        path=cpath,
                        line=cline,
                        callee_name=cname or None,
                        occurrence=str(sref.get("identity") or f"{cpath}:{cline}:{cname}"),
                    )
            continue
        if cpath != "unknown" and cline >= 1 and cname and tpath != "unknown":
            if not _first_party(tpath):
                _materialize_boundary(path=tpath, name=cname, line=tline if tline >= 1 else None)
            cands = fns_by_path_name.get((tpath, cname), [])
            if tline >= 1:
                cands = [fid for fid in cands if fn_lines[fid][0] <= tline <= fn_lines[fid][1]] or cands
            if not cands and tline >= 1:
                enc, _, _ = _enclosing_fn_and_guards(tpath, tline)
                if enc and nodes_by_id[enc].get("node_kind") == "function" and _simple_symbol(nodes_by_id[enc]["name"]) == cname:
                    cands = [enc]
            for cid in cands:
                if nodes_by_id[cid].get("node_kind") == "function" and cid not in symref_targets[(cpath, cline, cname)]:
                    symref_targets[(cpath, cline, cname)].append(cid)

    def source_guards(
        dominators: Sequence[Mapping[str, Any]], file_blocks: Mapping[str, tuple[int, int, Any]]
    ) -> dict[bytes, dict[str, Any]]:
        result = {}
        for dominator in dominators:
            guard = dict(dominator)
            guard_id = str(guard["node_id"])
            identity = file_blocks[guard_id][2] if guard_id in file_blocks else _ast_identity(
                nodes_by_id.get(guard_id, {})
            )
            if identity:
                guard["node_id"] = identity
            result[canonical_json(guard)] = guard
        return result

    if flow_steps:
        flow_calls = FlowCalls((step[:2] for step in flow_steps.values()), _same_function)
        for (source_id, target_id, _path), edge_ids in calls_edge_index.items():
            if flow_calls.between(source_id, target_id):
                for edge_id in edge_ids:
                    flow_calls.add(edges_by_id[edge_id])
                _release()

    # What one file's calls add is final once that file is done, like its CFG blocks above.
    file_blocks: dict[str, tuple[int, int, Any]] = {}
    file_nodes, file_edges = nodes_by_id, edges_by_id

    only_named_sinks: Counter[str] = Counter()
    sinks_without_fact: list[tuple[Any, ...]] = []
    text_of_file: tuple[str, str | None] = ("", None)

    def _file_text(path: str) -> str | None:
        """The text of the file whose calls are being read. They come file by file, so one is enough."""
        nonlocal text_of_file
        if text_of_file[0] != path:
            text = None
            if read_declared_source is not None:
                try:
                    text = read_declared_source(path).decode("utf-8", errors="replace")
                except (KeyError, OSError, ValueError):
                    pass
            text_of_file = (path, text)
        return text_of_file[1]

    def _pending_calls() -> Iterator[dict[str, Any]]:
        nonlocal file_blocks, file_nodes, file_edges
        for calls, file_blocks in _consume_seq(pending_batches, force=True):
            if spill is not None:
                file_nodes, file_edges = {}, {}
            for call in calls:
                _release()
                yield call
            _finish(file_nodes, file_edges)

    if read_declared_source is not None:
        unread = call_targets.read_declarations(sorted(
            path for path in source_files if canonical_cpg_language("", path) == "cpp" and _first_party(path)))
        if unread:
            gaps.append(f"call_target_source_unavailable: {unread} C or C++ file(s) could not be read to find call targets")
    name_only_calls = omitted_calls = 0
    omitted_by_caller: dict[str, list[int]] = {}   # First line, calls, most candidates
    for call_item in _pending_calls():
        caller_fn = call_item["caller_fn_id"]
        blk_id = call_item["block_id"]
        raw_callee = call_item["callee_name"]
        simple_callee = _simple_symbol(raw_callee)
        cpath = call_item["path"]
        cline = int(call_item["line"])
        clang = call_item["language"]
        doms = call_item["guard_dominators"]
        if not simple_callee:
            continue

        found: list[Candidate] = []
        bodies: dict[str, str] = {}
        also: tuple[str, ...] = ()
        if (cpath, cline, simple_callee) in symref_targets:
            how, omitted = COMPILER, 0
            found = [one for one in call_targets.one_each(clang, simple_callee, symref_targets[(cpath, cline, simple_callee)])
                     if caller_fn not in one.ids][:MAX_TARGETS]
        else:
            links = call_targets.resolve(
                call_item, _simple_symbol(plain_name(raw_callee)) if clang == "cpp" else simple_callee)
            how, omitted, also = links.how, links.omitted, links.producers
            found = [one for one in links.targets if caller_fn not in one.ids]
            if len(found) > 1 and how != COMPILER:
                gaps.append(f"ambiguous_syntactic_call: {cpath}:{cline}: {len(found)} candidates")
            if omitted:
                lost = omitted_by_caller.setdefault(caller_fn, [cline, 0, 0])
                lost[1:] = lost[1] + 1, max(lost[2], omitted)
            if not links.targets and not omitted:
                # A tool named a function that has no node, or nothing is known but the name.
                written = links.display if how == COMPILER else raw_callee
                decls = boundary_by_lang_qname.get((clang, written), ())
                how = COMPILER if how == COMPILER else (
                    NAME_ONLY if not decls else QUALIFIED if "::" in written else FREE_FUNCTION)
                if not decls and how != COMPILER and "." not in raw_callee and "->" not in raw_callee and (
                        "::" not in raw_callee or clang != "cpp"):
                    decls = boundary_by_lang_name.get((clang, simple_callee), ())
                if decls and all(
                    (decl.path, decl.start_line, decl.qualified_name)
                    == (decls[0].path, decls[0].start_line, decls[0].qualified_name)
                    for decl in decls
                ):
                    bfn_id: str | None = None
                    for decl in decls:
                        bfn_id = _register_function(**values.get(decl.spec), boundary=True)
                    if bfn_id and bfn_id != caller_fn:
                        bodies[bfn_id] = bfn_id
        for one in found:
            # One link for each definition. Its parameters are where its body is.
            bodies[one.ids[0]] = next((fid for fid in one.ids if fid in fn_entry_block), one.ids[0])

        if bodies:
            how_known: dict[str, Any] = {"call_resolution": how}
            if how == NAME_ONLY:
                name_only_calls += 1
                how_known["name_only"] = True
            occ_key = call_item.get("occurrence") or blk_id
            blk_start, blk_end = file_blocks[blk_id][:2] if blk_id else (cline, cline)
            call_loc_item = call_item.get("location")
            c_sb, c_eb, c_sc, c_ec = _loc_coords(call_loc_item)
            for tgt_fn, body_fn in sorted(bodies.items()):
                upgraded = False
                for ex_id in calls_edge_index.get((caller_fn, tgt_fn, cpath), ()):
                    ex_edge = edges_by_id[ex_id]
                    if ex_edge["producers"] == ["tree_sitter"]:
                        continue
                    ex_blk = edge_block_id.get(ex_edge["edge_id"])
                    if blk_id is not None and ex_blk is not None:
                        if ex_blk != blk_id:
                            continue
                    else:
                        ex_line = int(ex_edge.get("line") or 0)
                        if ex_line != cline and not (blk_id is not None and blk_start <= ex_line <= blk_end):
                            continue
                    e_sb, e_eb, e_sc, e_ec = _loc_coords(ex_edge.get("location"))
                    if c_sb is not None and c_eb is not None and e_sb is not None and e_eb is not None and c_eb > c_sb and e_eb > e_sb:
                        if max(c_sb, e_sb) >= min(c_eb, e_eb):
                            continue
                    elif (
                        int(ex_edge.get("line") or 0) == cline
                        and c_sc is not None and e_sc is not None
                    ):
                        c_end = c_ec if c_ec is not None and c_ec > c_sc else c_sc + 1
                        e_end = e_ec if e_ec is not None and e_ec > e_sc else e_sc + 1
                        if max(c_sc, e_sc) >= min(c_end, e_end):
                            continue
                    ex_edge["producers"] = sorted({*ex_edge["producers"], "tree_sitter"})
                    ex_edge["resolution_tier"] = _merge_tier(ex_edge["producers"])
                    if doms:
                        seen_g = {(g["node_id"], g["branch"]) for g in ex_edge["guard_dominators"]}
                        for d in doms:
                            cd = _clean_guard_dom(d, default_path=cpath)
                            if (cd["node_id"], cd["branch"]) not in seen_g:
                                seen_g.add((cd["node_id"], cd["branch"]))
                                ex_edge["guard_dominators"].append(cd)
                    upgraded = True
                if not upgraded:
                    _add_edge(
                        store=file_edges,
                        edge_kind="CALLS",
                        source_id=caller_fn,
                        target_id=tgt_fn,
                        language=clang,
                        producer="tree_sitter",
                        edge_subtype="syntactic_call",
                        path=cpath,
                        line=cline,
                        callee_name=_facts_of(tgt_fn)[1],
                        guard_dominators=doms,
                        location=call_loc_item,
                        occurrence=occ_key,
                        evidence=how_known,
                        also=also,
                    )
                callee_params = nodes_by_id[body_fn].get("parameters", ())
                if callee_params and (call_item["uses"] or nodes_by_id[caller_fn].get("parameters")):
                    src_data_node = blk_id or caller_fn
                    dst_data_node = fn_entry_block.get(body_fn, body_fn)
                    prod = "tree_sitter"
                    _add_edge(
                        store=file_edges,
                        edge_kind="ARG_TO_PARAM",
                        source_id=src_data_node,
                        target_id=dst_data_node,
                        language=clang,
                        producer=prod,
                        edge_subtype="arg_to_param",
                        path=cpath,
                        line=cline,
                        variable=str(callee_params[0]),
                        callee_name=_facts_of(tgt_fn)[1],
                        guard_dominators=doms,
                        location=call_loc_item,
                        occurrence=occ_key,
                        evidence=how_known,
                        also=also,
                    )

        # What a function behind a call does depends on the object, which the name does not tell.
        sink_class = None if "name_at" in call_item else classify_syntactic_sink(
            raw_callee, clang, partial(_file_text, cpath))
        s_blk_start, s_blk_end = file_blocks[blk_id][:2] if blk_id else (cline, cline)
        has_sem_sink = any(
            ln == cline or (s_blk_start <= ln <= s_blk_end)
            for ln in semantic_sink_locs.get((cpath, simple_callee), ())
        )
        if not sink_class and not has_sem_sink and sink_by_name(
                raw_callee, clang, partial(_file_text, cpath))[1]:
            only_named_sinks[simple_callee[:80]] += 1
        if sink_class and not has_sem_sink:
            sink_id = _cpg_digest(
                "cpg:sink", {"path": cpath, "line": cline, "class": sink_class, "name": raw_callee,
                             "location": call_item.get("location")}
            )
            common_guards = source_guards(doms, file_blocks)
            if sink_id not in file_nodes:
                sinks_without_fact.append((cpath, cline, call_item.get("location"), clang, sink_class, raw_callee,
                                           caller_fn, _facts_of(caller_fn)[1]))
                file_nodes[sink_id] = {
                    "schema": ALTERNATE_CPG_SCHEMA,
                    "record_type": "cpg_node",
                    "node_id": sink_id,
                    "node_kind": "sink",
                    "name": raw_callee,
                    "qualified_name": f"{cpath}:{cline}:{raw_callee}",
                    "language": clang,
                    "path": cpath,
                    "start_line": cline,
                    "end_line": cline,
                    "function_id": caller_fn,
                    "block_kind": None,
                    "guard_expression": None,
                    "guard_polarity": None,
                    "guard_dominators": [common_guards[key] for key in sorted(common_guards)],
                    "parameters": [],
                    "calls": [],
                    "defs": [],
                    "uses": list(call_item["uses"]),
                    "is_entrypoint": False,
                    "entrypoint_sources": [],
                    "sink_class": sink_class,
                    "resolution_tier": "syntactic_fallback",
                    "producers": ["tree_sitter"],
                    "location": call_item.get("location"),
                }
            else:
                # One source occurrence can execute in several finally contexts. Its
                # aggregate guards must hold in every context, not merely one of them.
                prior = {canonical_json(guard): guard for guard in file_nodes[sink_id]["guard_dominators"]}
                file_nodes[sink_id]["guard_dominators"] = [
                    prior[key] for key in sorted(prior.keys() & common_guards.keys())]
            _add_edge(
                store=file_edges,
                edge_kind="FN_TO_SINK",
                source_id=caller_fn,
                target_id=sink_id,
                language=clang,
                producer="tree_sitter",
                path=cpath,
                line=cline,
                callee_name=raw_callee,
                guard_dominators=doms,
                occurrence=call_item.get("occurrence") or blk_id,
                location=call_item.get("location"),
            )
            if blk_id:
                _add_edge(
                    store=file_edges,
                    edge_kind="FLOWS_TO",
                    source_id=blk_id,
                    target_id=sink_id,
                    language=clang,
                    producer="tree_sitter",
                    edge_subtype="sink_invocation",
                    path=cpath,
                    line=cline,
                    guard_dominators=doms,
                    occurrence=call_item.get("occurrence") or blk_id,
                    location=call_item.get("location"),
                )

    if only_named_sinks:
        gaps.append(f"alternate_cpg_sink_name_without_evidence: {only_named_sinks.total()} call(s) have the name of a "
                    "database, process, HTTP or similar function, but nothing shows that they call one, so they are not "
                    "stored as sinks and were not assessed: " + ", ".join(
                        f"{name} ({count})" for name, count in sorted(
                            only_named_sinks.items(), key=lambda item: (-item[1], item[0]))[:12]))
    text_of_file = ("", None)
    sink_callers = {record[6] for record in sinks_without_fact}
    symbols_of: dict[str, set[str]] = defaultdict(set)
    for external_id, function_id in external_id_to_fn.items():
        if function_id in sink_callers and external_id.startswith("asr:symbol:"):
            symbols_of[function_id].add(external_id)
    named_sinks = [NamedSink(*record[:6], record[7], next(iter(symbols_of[record[6]]))
                             if len(symbols_of.get(record[6], ())) == 1 else None) for record in sinks_without_fact]
    del sinks_without_fact, sink_callers, symbols_of

    if flow_steps and spill is None:
        # Without a spill the calls of the syntax trees are only now all there, next to every other edge.
        for (source_id, target_id, _path), edge_ids in calls_edge_index.items():
            if flow_calls.between(source_id, target_id):
                for edge_id in edge_ids:
                    flow_calls.add(edges_by_id[edge_id])
    unknown_directions = 0
    for edge_id, (source_id, target_id, reported, line, from_line) in flow_steps.items():
        direction = ("both" if len(reported) > 1 else next(iter(reported), None)
                     or flow_calls.direction(source_id, target_id, line=line, from_line=from_line))
        unknown_directions += direction == UNKNOWN
        edges_by_id[edge_id]["flow_direction"] = direction
        _release()
    if unknown_directions:
        gaps.append(f"alternate_cpg_flow_direction_unknown: {unknown_directions} of {len(flow_steps)} data-flow "
                    "step(s) between functions have no call that explains them in either direction; paths over them "
                    "are marked unproven_flow")
    flow_steps.clear()

    for lost_fn, (first_line, lost_calls, most) in omitted_by_caller.items():
        omitted_calls += lost_calls
        gaps.append(f"syntactic_call_candidates_omitted: {_facts_of(lost_fn)[2]}:{first_line}: {lost_calls} call(s) to "
                    f"up to {most}")
    if omitted_calls:
        gaps.append(f"alternate_cpg_unlinked_calls: {omitted_calls} call(s) in {len(omitted_by_caller)} function(s) are not "
                    f"linked, as more than {MAX_TARGETS} functions can be meant")
    if name_only_calls:
        gaps.append(f"alternate_cpg_name_only_calls: {name_only_calls} call(s) are linked to functions by name only; "
                    "their edges carry name_only")
    sorted_nodes: Sequence[dict[str, Any]]
    sorted_edges: Sequence[dict[str, Any]]
    if spill is None:
        sorted_nodes = [nodes_by_id[nid] for nid in sorted(nodes_by_id)]
        sorted_edges = [edges_by_id[eid] for eid in sorted(edges_by_id)]
    else:
        for store, finished in ((nodes_by_id, final_nodes), (edges_by_id, final_edges)):
            for record_id, raw in store.raw_items():
                finished.add_raw(record_id, raw)
        sorted_nodes = SortedRecords(node_file, final_nodes)
        sorted_edges = SortedRecords(edge_file, final_edges)
        del store
    nodes_by_id = edges_by_id = file_nodes = file_edges = {}
    calls_edge_index.clear()
    edge_block_id.clear()
    fns_by_path_name.clear()
    fns_by_lang_qname.clear()
    fns_by_lang_name.clear()
    fns_by_name.clear()
    fns_by_path.clear()
    external_id_to_fn.clear()
    fn_blocks.clear()
    fn_entry_block.clear()
    fn_lines.clear()
    fn_line_index.clear()
    node_facts.clear()
    other_by_key.clear()
    boundary_by_lang_qname.clear()
    boundary_by_lang_name.clear()
    boundary_by_ext.clear()
    boundary_by_path_name.clear()
    boundary_by_path.clear()
    symref_targets.clear()
    del call_targets
    semantic_sink_locs.clear()
    if consume_inputs:
        _reclaim_heap()
    cpg_base: dict[str, Any] = {
        "schema": ALTERNATE_CPG_SCHEMA,
        "run_id": run_id,
        "target_snapshot": target_snapshot,
        "max_hops": cfg.max_hops,
        "max_slice_depth": cfg.max_slice_depth,
        "settings": asdict(cfg),
        "nodes": sorted_nodes,
        "edges": sorted_edges,
        # Only for the job (_NOT_PUBLISHED).
        "sinks_without_fact": named_sinks,
        "fact_sink_spans": fact_sink_spans,
    }
    phases.start("graph.path_search")
    path_view: _SpilledCpgView | None = None
    resolution_breakdown: dict[str, int] = {tier: 0 for tier in RESOLUTION_TIERS}
    if spill is None:
        entrypoints_linked = sum(
            1 for n in sorted_nodes if n["node_kind"] == "function" and n["is_entrypoint"]
        )
        languages = sorted({n["language"] for n in sorted_nodes if n["language"] != "unknown"})
        for edge in sorted_edges:
            resolution_breakdown[edge["resolution_tier"]] = (
                resolution_breakdown.get(edge["resolution_tier"], 0) + 1
            )
    else:
        path_view = _SpilledCpgView(sorted_nodes, sorted_edges, resolution_breakdown)
        entrypoints_linked = sum(
            1 for n in path_view.nodes.values() if n.node_kind == "function" and n.is_entrypoint
        )
        languages = sorted({n.language for n in path_view.nodes.values() if n.language != "unknown"})
    traversal: dict[str, Any] = {}
    precomputed_paths = find_interprocedural_paths(
        cpg_base,
        entrypoint_only=entrypoints_linked > 0,
        max_hops=cfg.max_hops,
        max_paths=cfg.max_precomputed_paths,
        diagnostics=traversal,
        dispositions=dispositions,
        view=path_view,
        wide=True,
    )
    phases.stop()
    cpg_base["paths"] = precomputed_paths
    with_path = {(path["declared_entry"]["path"], path["declared_entry"]["line"])
                 for path in precomputed_paths if "declared_entry" in path}
    cpg_base["gaps"] = bucket_call_site_coverage_gaps(
        [*gaps, *traversal.get("gaps", ()), *_declared_without_path(declared_functions, with_path)])
    cpg_base["traversal"] = traversal

    semantic_edges = sum(
        count for tier, count in resolution_breakdown.items() if tier != "syntactic_fallback"
    )
    syntactic_edges = resolution_breakdown.get("syntactic_fallback", 0)
    cpg_base["languages"] = languages
    cpg_base["counts"] = {
        "alternate_cpg_nodes": len(sorted_nodes),
        "alternate_cpg_edges": len(sorted_edges),
        "semantic_edges_count": semantic_edges,
        "syntactic_fallback_edges_count": syntactic_edges,
        "entrypoints_linked": entrypoints_linked,
        "reachable_sink_paths_precomputed": len(precomputed_paths),
        **({"declared_entry_functions": len(declared_functions),
            "declared_entry_functions_with_path": len(with_path)} if declared_entries else {}),
    }
    cpg_base["resolution_breakdown"] = resolution_breakdown
    return cpg_base


def _declared_without_path(functions: Mapping[tuple[str, int], str], with_path: Collection[tuple[str, int]]) -> list[str]:
    """One gap for the functions the operator listed that have no stored path. It names as many as there is room for."""
    missing = [(place, name) for place, name in sorted(functions.items()) if place not in with_path]
    if not missing:
        return []
    named: list[str] = []
    room = MAX_NAMED_WITHOUT_PATH_BYTES
    for (path, line), name in missing:
        text = f"{name} ({path}:{line})"
        room -= len(text.encode()) + 2
        if room < 0:
            break
        named.append(text)
    more = len(missing) - len(named)
    return [f"alternate_cpg_declared_entry_without_path: {len(missing)} of {len(functions)} listed entry point "
            "function(s) have no stored path to a sink: no path found, not assessed: " + ", ".join(named)
            + (f"{', ' if named else ''}and {more} more, all with declared_entry_points in the graph" if more else "")]


def _match_node_query(node: Mapping[str, Any], query: str) -> bool:
    if (
        node["node_id"] == query
        or node.get("logical_id") == query
        or node["name"] == query
        or node.get("qualified_name") == query
    ):
        return True
    if any(
        isinstance(ev, Mapping) and ev.get("identity") == query
        for ev in node.get("evidence", ())
    ):
        return True
    if not query.startswith("asr:"):
        q_sym = _simple_symbol(query)
        if q_sym:
            node_name = str(node["name"])
            if _simple_symbol(node_name) == q_sym:
                return True
            if node.get("node_kind") == "sink" and " [" in node_name:
                if _simple_symbol(node_name.split(" [", 1)[0]) == q_sym:
                    return True
    return False


INTERPROCEDURAL_EDGE_KINDS = frozenset({"CALLS", "TAINT_STEP", "FN_TO_SINK", "ENTRYPOINT_TO_FN"})
_PATH_EDGE_KINDS = INTERPROCEDURAL_EDGE_KINDS | {CLOSURE_KIND}
_UNCOUNTED_HOP_KINDS = frozenset({"ENTRYPOINT_TO_FN", "FN_TO_SINK"})


def is_path_edge(edge: Mapping[str, Any]) -> bool:
    """If paths follow this edge: calls, data flows, and the reference to a closure, which is marked as no call."""
    return edge["edge_kind"] in INTERPROCEDURAL_EDGE_KINDS or closure_step(edge)


# In a path, the nodes an edge connects, where other nodes stand for their functions.
MOVED_ENDS = ("edge_source_id", "edge_target_id")


def _location_order(node_id: str, node: Mapping[str, Any]) -> tuple[str, int, str]:
    return str(node.get("path") or ""), int(node.get("start_line") or 0), node_id


def function_entry_bridge(function_id: str, node_id: str, tier: Any) -> dict[str, Any]:
    """The implied step from a function to its entry block. It is walked but never returned."""
    return {
        "edge_id": f"bridge:{function_id}:{node_id}",
        "edge_kind": "FLOWS_TO",
        "edge_subtype": "function_entry_bridge",
        "source_id": function_id,
        "target_id": node_id,
        "resolution_tier": str(tier or "syntactic_fallback"),
        "guard_dominators": [],
    }


def slice_edge_order(edge: Mapping[str, Any]) -> tuple[str, str, str]:
    return str(edge.get("edge_kind") or ""), str(edge.get("source_id") or ""), str(edge.get("target_id") or "")


class Candidates(dict[str, str]):
    """Where a path search may start or end: node ID to language, in location order."""

    def languages(self) -> Counter[str]:
        return Counter(self.values())

    def first(self, count: int) -> list[str]:
        return list(itertools.islice(self, count))


def _remote_function(node: Mapping[str, Any]) -> str | None:
    """The function that an entry point fact with the source class ``remote`` belongs to."""
    if node["node_kind"] == "entrypoint" and any(
            isinstance(ev, Mapping) and (ev.get("result") or {}).get("source_class") == SourceClass.REMOTE
            for ev in node.get("evidence") or ()):
        return node.get("function_id")
    return None


def _entry_evidence_rank(node: Mapping[str, Any], remote: bool = False) -> int:
    """The order in which the starts of stored paths count.

    0 and 1 are functions the operator listed, 2 receives remote input as a tool reports, 3 is another entry point
    of CodeQL, 4 has other source evidence, 5 only a name match. From ``FIRST_SUPPORT_RANK`` on come those of tools,
    scripts and tests that are not listed.
    """
    sources = {*(node.get("entrypoint_sources") or ())} - {"syntactic_entrypoint"}
    if DECLARED_SOURCE in sources:
        return 0
    if DECLARED_LOCAL_SOURCE in sources:
        return 1
    rank = 2 if remote else 3 if "codeql_entry_point" in sources else 4 if sources else 5
    return rank + is_support_code(str(node.get("path") or "")) * (FIRST_SUPPORT_RANK - 2)


class _MappingCpgView:
    """What the traversals below read, over an in-memory CPG document.

    ``appsec_review.retrieval.cpg_index`` provides the same members over a published shard without
    loading the graph. Edges are handed out in ``edge_id`` order (the document's own order), because
    every later sort is stable and leaves ties in that order.
    """

    # The build's path search takes entry points with source evidence before those known by name only.
    evidence_first = False

    def __init__(self, cpg: Mapping[str, Any], check_deadline: Callable[[], None] | None = None) -> None:
        self.nodes: Mapping[str, Mapping[str, Any]] = {
            str(n["node_id"]): n for n in cpg.get("nodes", ()) if isinstance(n, Mapping)}
        remote = {_remote_function(n) for n in self.nodes.values()}
        self._entry_ranks = {nid: _entry_evidence_rank(n, nid in remote) for nid, n in self.nodes.items()
                             if n.get("is_entrypoint")}
        self._order = sorted(self.nodes, key=lambda nid: _location_order(nid, self.nodes[nid]))
        self._rank = {nid: rank for rank, nid in enumerate(self._order)}
        self._cpg_edges = cpg.get("edges", ())
        self._merged = False
        self._function_of: dict[str, str] = {}
        self._definition_of: dict[str, str] = {}
        self._instances: dict[str, list[str]] = {}
        self._check_deadline = check_deadline
        self._interprocedural: dict[str, dict[str, list[Mapping[str, Any]]]] | None = None
        self._cross_language = False
        self.max_slice_depth = int(cpg.get("max_slice_depth", 16))

    def _merge_functions(self, read: Callable[[str], Mapping[str, Any]]) -> None:
        """Find the nodes of each definition. A function counts as the best entry point that one of them is."""
        self._function_of, self._definition_of, self._instances = {}, {}, {}
        functions = ((nid, node) for nid, node in self.nodes.items() if node["node_kind"] == "function")
        for found in all_definitions(functions, read):
            first = found.nodes[0]
            for node_id, function in found.functions().items():
                if node_id != first:
                    self._definition_of[node_id] = first
                if node_id != function:
                    self._function_of[node_id] = function
                if node_id in self._entry_ranks:
                    for other in {function, first} & self._entry_ranks.keys():
                        self._entry_ranks[other] = min(self._entry_ranks[other], self._entry_ranks[node_id])
            if found.instances:
                self._instances[first] = [instance[0] for instance in found.instances]
        self._merged = True

    def function_of(self, node_id: str, upcoming: Iterable[str] = ()) -> str:
        """The node that stands for this node's function; paths go from one such node to the next.

        Each instance of a template is a function of its own (``function_identity``).
        """
        if not self._merged:
            self._merge_functions(self.nodes.__getitem__)
        return self._function_of.get(node_id, node_id)

    def definition_of(self, node_id: str) -> str:
        """The node that stands for this node's definition. All instances of a template have the same one."""
        self.function_of(node_id)
        return self._definition_of.get(node_id, node_id)

    def _path_edges(self) -> Iterator[tuple[str, str, Mapping[str, Any]]]:
        """The edges of paths, between functions.

        A data-flow step of an older graph gets the direction that the calls say it has. An edge of a template
        leaves each of its instances too, and one of an instance leaves the template too, whose callers do not say
        which instance they mean. Data returned to the callers of the one is not returned to those of the other.
        """
        edges = [(self.function_of(source), self.function_of(target), edge)
                 for source, target, edge in self._directed_edges()]
        called = {target for _source, target, _edge in edges} if self._instances else set()
        for source, target, edge in edges:
            yield source, target, between_functions(edge, source, target)
            if step_class(edge) != STEP_RETURN:
                for other in self._sharing(source, called):
                    yield other, target, between_functions(edge, other, target)

    def _sharing(self, function: str, called: Collection[str]) -> list[str]:
        """The functions that make the calls of this one too. No path has an instance that nothing calls or starts."""
        first = self._definition_of.get(function)
        if first is not None:
            return [first]
        return [instance for instance in self._instances.get(function, ())
                if instance in called or instance in self._entry_ranks]

    def _directed_edges(self) -> Iterator[tuple[str, str, Mapping[str, Any]]]:
        unmarked = [(source, target) for source, target, edge in self._edges({FLOW_KIND}) if "flow_direction" not in edge]
        if not unmarked:
            yield from (step for step in self._edges(_PATH_EDGE_KINDS) if is_path_edge(step[2]))
            return
        whole = self.definition_of
        calls = FlowCalls(((whole(source), whole(target)) for source, target in unmarked), lambda _node_id: ())
        for source, target, edge in self._edges({"CALLS"}):
            calls.add({**edge, "source_id": whole(source), "target_id": whole(target)})
        for source, target, edge in self._edges(_PATH_EDGE_KINDS):
            if not is_path_edge(edge):
                continue
            if edge["edge_kind"] == FLOW_KIND and "flow_direction" not in edge:
                edge = {**edge, "flow_direction": calls.direction(whole(source), whole(target),
                                                                  line=int(edge.get("line") or 0))}
            yield source, target, edge

    def path_graph(self) -> tuple[PathGraph, Sequence[str], Callable[[int], Mapping[str, Any]]]:
        """The edges of paths as arrays, the node ID of each position, and the record of each edge."""
        ids = list(self.nodes)
        positions = {nid: position for position, nid in enumerate(ids)}
        records = []
        sources, targets, marks = array("I"), array("I"), array("B")
        for source, target, edge in self._path_edges():
            records.append(edge)
            sources.append(positions[source])
            targets.append(positions[target])
            marks.append(_edge_mark(edge, self.nodes[target]))
        return (PathGraph(len(ids), sources, targets, marks, GroupedEdges(sources, len(ids)),
                          GroupedEdges(targets, len(ids))), ids, records.__getitem__)

    def rank(self, node_id: str) -> int:
        return self._rank[node_id]

    def load_nodes(self, node_ids: Iterable[str]) -> None:
        """Announce nodes the walk is about to read. They are all in memory here."""

    def guard_dominators(self, node_ids: Sequence[str]) -> Iterator[tuple[str, Sequence[Any]]]:
        return ((nid, self.nodes[nid].get("guard_dominators", ())) for nid in node_ids)

    def _edges(self, kinds: Collection[str]) -> Iterator[tuple[str, str, Mapping[str, Any]]]:
        for edge in self._cpg_edges:
            if self._check_deadline:
                self._check_deadline()
            if not isinstance(edge, Mapping) or edge.get("edge_kind") not in kinds:
                continue
            source, target = str(edge.get("source_id") or ""), str(edge.get("target_id") or "")
            if source in self.nodes and target in self.nodes:
                yield source, target, edge

    def entry_rank(self, node_id: str) -> int:
        rank = self._entry_ranks.get(node_id)
        return _entry_evidence_rank(self.nodes[node_id]) if rank is None else rank

    def candidates(self, query: str | None, kinds: Collection[str], *, entrypoint_only: bool = False,
                   sink_class: str | None = None, language: str | None = None) -> Candidates:
        found = Candidates()
        for nid in self._order:
            node = self.nodes[nid]
            if (node["node_kind"] in kinds
                    and (not entrypoint_only or node.get("is_entrypoint"))
                    and (sink_class is None or node.get("sink_class") == sink_class)
                    and (query is None or _match_node_query(node, query))):
                node_language = str(node.get("language") or "unknown")
                if language is None or node_language == language:
                    found[nid] = node_language
        if query is not None:   # Then it may match another node of a function than the one that stands for it.
            found.update({self.function_of(nid): node_language for nid, node_language in found.items()})
            return Candidates(sorted(found.items(), key=lambda item: self._rank[item[0]]))
        if entrypoint_only and self.evidence_first:
            return Candidates(sorted(found.items(), key=lambda item: self._entry_ranks[item[0]]))
        return found

    def slice_seeds(self, *, criterion_node_id: str | None, path: str | None, line: int | None,
                    function_name: str | None, most: int | None = None
                    ) -> tuple[list[tuple[str, str, str | None]], int]:
        """``(node_id, node_kind, enclosing function ID if it exists)`` in location order, and how many match.

        Only the first ``most`` may be returned.
        """
        found = []
        for nid in self._order:
            node = self.nodes[nid]
            enclosing = str(node.get("function_id") or "")
            if criterion_node_id is not None:
                if not _match_node_query(node, criterion_node_id):
                    continue
            elif (not (path or function_name or line is not None)
                    or (path and path != "unknown" and node.get("path") != path)
                    or (function_name and not (
                        _match_node_query(node, function_name)
                        or (enclosing in self.nodes and _match_node_query(self.nodes[enclosing], function_name))))
                    or (line is not None and not (
                        int(node.get("start_line") or 0) <= line <= int(node.get("end_line") or 0)))):
                continue
            found.append((nid, str(node["node_kind"]), enclosing if enclosing in self.nodes else None))
        return found[:most], len(found)

    def slice_edges(self, direction: str, kinds: Collection[str]) -> Callable[
            [Sequence[str]], Iterator[tuple[str, Sequence[Mapping[str, Any]]]]]:
        """A function that yields ``(node ID, its edges)`` for each node of one breadth layer in turn."""
        adjacent: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
        for source, target, edge in self._edges(kinds):
            adjacent[source if direction == "forward" else target].append(edge)
        if "CALLS" in kinds:
            for nid, node in self.nodes.items():
                function_id = str(node.get("function_id") or "")
                if (node["node_kind"] == "cfg_block" and node.get("block_kind") == "entry"
                        and function_id in self.nodes and function_id != nid):
                    adjacent[function_id if direction == "forward" else nid].append(
                        function_entry_bridge(function_id, nid, self.nodes[function_id].get("resolution_tier")))
        return lambda node_ids: (
            (nid, sorted(adjacent.get(nid, ()), key=slice_edge_order)) for nid in node_ids)

    def _interprocedural_edges(self) -> dict[str, dict[str, list[Mapping[str, Any]]]]:
        if self._interprocedural is None:
            forward: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
            backward: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
            for source, target, edge in self._path_edges():
                forward[source].append(edge)
                backward[target].append(edge)
                if (str(self.nodes[source].get("language") or "unknown")
                        != str(self.nodes[target].get("language") or "unknown")):
                    self._cross_language = True
            self._interprocedural = {"forward": dict(forward), "backward": dict(backward)}
        return self._interprocedural

    @property
    def cross_language_edge(self) -> bool:
        self._interprocedural_edges()
        return self._cross_language

    def interprocedural_edges(self, node_id: str, direction: str,
                              upcoming: Iterable[str] = ()) -> Sequence[Mapping[str, Any]]:
        """This node's edges. ``upcoming`` are nodes the search asks for next, to be read with it."""
        return self._interprocedural_edges()[direction].get(node_id, ())

    def has_interprocedural(self, node_id: str, direction: str) -> bool:
        return node_id in self._interprocedural_edges()[direction]


class _PathNode:
    """The few fields path search reads of a node, readable like the node record itself."""

    __slots__ = (
        "declared_entry_points", "is_entrypoint", "language", "name", "node_kind", "path", "position", "sink_class",
        "start_line",
    )

    def __init__(self, node: Mapping[str, Any], position: int) -> None:
        self.position = position
        self.node_kind = sys.intern(node["node_kind"])
        self.language = sys.intern(node["language"])
        self.path = sys.intern(node["path"])
        self.name = sys.intern(node["name"])
        self.start_line = node["start_line"]
        self.is_entrypoint = node["is_entrypoint"]
        self.sink_class = node.get("sink_class")
        if "declared_entry_points" in node:
            self.declared_entry_points = node["declared_entry_points"]

    def __getitem__(self, key: str) -> Any:
        return getattr(self, key)

    def get(self, key: str, default: Any = None) -> Any:
        return getattr(self, key, default)


def _edge_mark(edge: Mapping[str, Any], target: Any) -> int:
    return edge_mark(_TIER_RANK.get(str(edge.get("resolution_tier")), 9),
                     free=edge["edge_kind"] == "FN_TO_SINK" and target["node_kind"] == "sink", step=step_class(edge),
                     name_only=name_only_call(edge))


class _SpilledAdjacency:
    """``node id -> interprocedural edges`` in edge order; edge records are read when asked for."""

    def __init__(self, nodes: Mapping[str, _PathNode], grouped: GroupedEdges, read: Callable[[int], Mapping[str, Any]]
                 ) -> None:
        self._nodes, self._grouped, self._read = nodes, grouped, read

    def _numbers(self, node_id: str) -> Sequence[int]:
        node = self._nodes.get(node_id)
        return () if node is None else self._grouped.at(node.position)

    def __contains__(self, node_id: str) -> bool:
        return len(self._numbers(node_id)) > 0

    def get(self, node_id: str, default: Any = None) -> Any:
        return [self._read(number) for number in self._numbers(node_id)] or default


class _SpilledCpgView(_MappingCpgView):
    """What path search reads, over the disk-backed graph of a build.

    CFG blocks and their edges take no part in interprocedural paths and are left out. The one pass
    over the edges also counts them by resolution tier.
    """

    def __init__(self, nodes: SortedRecords, edges: SortedRecords, tiers: dict[str, int]) -> None:
        self.nodes: dict[str, _PathNode] = {}
        self._entry_ranks = {}
        remote = set()
        places = array("Q")
        for node_id, handle, raw in nodes.raw_items():
            if not node_id.startswith("cpg:blk:"):
                node = decode_record(raw)
                self.nodes[node_id] = _PathNode(node, len(self.nodes))
                places.append(handle)
                if node["is_entrypoint"]:
                    self._entry_ranks[node_id] = _entry_evidence_rank(node)
                    remote.add(_remote_function(node))
        for node_id in remote & self._entry_ranks.keys():
            rank = self._entry_ranks[node_id]
            self._entry_ranks[node_id] = (2 if 2 < rank < FIRST_SUPPORT_RANK
                                          else min(rank, FIRST_SUPPORT_RANK))
        self._order = sorted(self.nodes, key=lambda nid: _location_order(nid, self.nodes[nid]))
        self._merge_functions(lambda node_id: nodes.read(places[self.nodes[node_id].position]))
        self._ids = ids = list(self.nodes)
        whole = array("I", range(len(ids)))
        for node_id, function in self._function_of.items():
            whole[self.nodes[node_id].position] = self.nodes[function].position
        sources, targets, marks, handles = array("I"), array("I"), array("B"), array("Q")
        self._cross_language = False
        for _edge_id, handle, raw in edges.raw_items():
            edge = decode_record(raw)
            tiers[edge["resolution_tier"]] = tiers.get(edge["resolution_tier"], 0) + 1
            if not is_path_edge(edge):
                continue
            source, target = self.nodes.get(edge["source_id"]), self.nodes.get(edge["target_id"])
            if source is not None and target is not None:
                sources.append(whole[source.position])
                targets.append(whole[target.position])
                marks.append(_edge_mark(edge, target))
                handles.append(handle)
                self._cross_language |= source.language != target.language
        called = {ids[position] for position in set(targets)} if self._instances else set()
        shared = {self.nodes[function].position: [self.nodes[other].position for other in self._sharing(function, called)]
                  for first, instances in self._instances.items() for function in (first, *instances)}
        for number in range(len(sources) if shared else 0):
            if marks[number] >> 1 & 3 != STEP_RETURN:
                for other in shared.get(sources[number], ()):
                    sources.append(other)
                    targets.append(targets[number])
                    marks.append(marks[number])
                    handles.append(handles[number])
        self._read_edge = lambda number: between_functions(
            edges.read(handles[number]), ids[sources[number]], ids[targets[number]])
        count = len(ids)
        self._path_graph = PathGraph(count, sources, targets, marks, GroupedEdges(sources, count),
                                     GroupedEdges(targets, count))
        self._adjacent = {"forward": _SpilledAdjacency(self.nodes, self._path_graph.forward, self._read_edge),
                          "backward": _SpilledAdjacency(self.nodes, self._path_graph.backward, self._read_edge)}

    def path_graph(self) -> tuple[PathGraph, Sequence[str], Callable[[int], Mapping[str, Any]]]:
        return self._path_graph, self._ids, self._read_edge

    @property
    def cross_language_edge(self) -> bool:
        return self._cross_language

    def interprocedural_edges(self, node_id: str, direction: str,
                              upcoming: Iterable[str] = ()) -> Sequence[Mapping[str, Any]]:
        return self._adjacent[direction].get(node_id, ())

    def has_interprocedural(self, node_id: str, direction: str) -> bool:
        return node_id in self._adjacent[direction]


PathChain = tuple[tuple[str, ...], tuple[Mapping[str, Any], ...], tuple[str, ...]]


def _guard_signature(edge: Mapping[str, Any]) -> tuple[tuple[str, str], ...]:
    return tuple((str(d.get("node_id") or ""), str(d.get("branch") or ""))
                 for d in edge.get("guard_dominators", ()) if isinstance(d, Mapping))


def _path_steps(view: Any, node_id: str, direction: str, *, starts: Collection[str], targets: Collection[str],
                dispositions: SourceDispositions | None, upcoming: Iterable[str]) -> list[Mapping[str, Any]]:
    """One node's interprocedural edges in search order, without steps that add no new path."""
    forward = direction == "forward"
    end, goals = ("target_id", targets) if forward else ("source_id", starts)
    prefer_first_party = not forward and dispositions is not None and dispositions.configured
    certainty = {STEP_CALL: 0, STEP_KEEP: 0, STEP_RETURN: 1, STEP_UNKNOWN: 2}

    def order(edge: Mapping[str, Any]) -> tuple[Any, ...]:
        nid = str(edge["target_id" if forward else "source_id"])
        node = view.nodes[nid]
        path = str(node.get("path") or "")
        return (
            certainty[step_class(edge)],
            _TIER_RANK.get(str(edge.get("resolution_tier")), 9),
            int(prefer_first_party and not _is_first_party_source(path, dispositions)),
            0 if nid in goals else (1 if view.has_interprocedural(nid, direction) else 2),
            path,
            int(edge.get("line") or node.get("start_line") or 0),
            nid,
            str(edge.get("edge_kind") or ""),
        )

    steps: list[Mapping[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    for edge in sorted(view.interprocedural_edges(node_id, direction, upcoming), key=order):
        nid = str(edge[end])
        if (nid if forward else node_id) in targets:
            # Two nodes of one function can report the same call.
            step: tuple[Any, ...] = ("goal", nid, str(edge.get("edge_kind") or ""), edge.get("line"),
                                     _guard_signature(edge), step_class(edge))
        else:
            if view.has_interprocedural(nid, direction) or (not forward and nid in starts):
                follows = step_class(edge)
                step = "mid", nid, _guard_signature(edge), STEP_CALL if follows == STEP_UNKNOWN else follows
            else:
                step = "end", nid
        if step in seen:
            continue
        seen.add(step)
        steps.append(edge)
    return steps


def _search_paths(
    view: Any,
    seeds: Iterable[str],
    direction: str,
    *,
    starts: Candidates,
    targets: Candidates,
    max_hops: int,
    max_paths: int,
    steps: dict[str, list[Mapping[str, Any]]],
    seen_signatures: set[tuple[str, ...]],
    stats: dict[str, Any],
    cuts: dict[str, int],
    check_deadline: Callable[[], None] | None,
    dispositions: SourceDispositions | None,
) -> list[PathChain]:
    """One breadth-first search from ``seeds`` with its own state and edge budget.

    A path may return to callers only before its first call. ``bound`` is set once the search has passed the point
    where that limits it: forward after a call, and backward, where the last steps come first, after a return.
    ``steps`` and ``seen_signatures`` may be shared by the searches of one graph and direction.
    """
    forward = direction == "forward"
    goals = targets if forward else starts
    nodes = view.nodes
    results: list[PathChain] = []
    state_limit = stats["visited_states"] + MAX_PATH_STATES
    edge_limit = stats["inspected_edges"] + MAX_TRAVERSAL_EDGES
    queue: deque[tuple[str, frozenset[str], tuple[str, ...], tuple[Mapping[str, Any], ...], int, bool]] = deque()
    for nid in seeds:
        queue.append((nid, frozenset({nid}), (nid,), (), 0, False))
    calling = (STEP_CALL, STEP_UNKNOWN)
    binding, excluded = (calling, (STEP_RETURN,)) if forward else ((STEP_RETURN,), calling)

    while queue and len(results) < max_paths:
        if check_deadline:
            check_deadline()
        if stats["visited_states"] >= state_limit:
            cuts["work_limit"] += len(queue)
            break
        curr_id, visited, node_chain, edge_chain, call_hops, bound = queue.popleft()
        if not edge_chain and (view.function_of(curr_id, (entry[0] for entry in queue)) != curr_id
                               or forward and not _is_start(view, curr_id, starts)):
            continue
        stats["visited_states"] += 1
        if edge_chain and curr_id in goals and (forward or _is_start(view, curr_id, starts)):
            signature = tuple(str(e.get("edge_id")) for e in edge_chain)
            if signature not in seen_signatures:
                seen_signatures.add(signature)
                results.append((node_chain, edge_chain, signature))
                if not forward and len(results) >= max_paths:
                    break
            if forward and nodes[curr_id]["node_kind"] == "sink":
                continue

        if curr_id not in steps:
            steps[curr_id] = _path_steps(view, curr_id, direction, starts=starts, targets=targets,
                                         dispositions=dispositions, upcoming=(entry[0] for entry in queue))
        for edge in steps[curr_id]:
            if check_deadline:
                check_deadline()
            if stats["inspected_edges"] >= edge_limit:
                cuts["edge_work_limit"] += 1
                break
            stats["inspected_edges"] += 1
            next_id = str(edge["target_id" if forward else "source_id"])
            step = step_class(edge)
            if (bound and step in excluded) or next_id in visited or (not forward and nodes[next_id].get("node_kind") == "sink"):
                continue
            if (
                dispositions is not None
                and dispositions.configured
                and next_id not in goals
                and not view.has_interprocedural(next_id, direction)
                and not _is_first_party_source(str(nodes[next_id].get("path") or ""), dispositions)
            ):
                continue
            next_call_hops = call_hops + (0 if str(edge.get("edge_kind") or "CALLS") in _UNCOUNTED_HOP_KINDS else 1)
            if next_call_hops > max_hops or len(edge_chain) + 1 > 16:
                cuts["hop_limit"] += 1
                continue
            if len(queue) >= MAX_PATH_FRONTIER:
                cuts["frontier_limit"] += 1
                continue
            queue.append((
                next_id,
                visited | {next_id},
                (*node_chain, next_id) if forward else (next_id, *node_chain),
                (*edge_chain, edge) if forward else (edge, *edge_chain),
                next_call_hops,
                bound or step in binding,
            ))

    if queue and len(results) >= max_paths:
        cuts["path_limit"] += len(queue)
    return results


def _path_gaps(cuts: Mapping[str, int]) -> list[str]:
    return [f"alternate_cpg_{kind}: {count} unexamined traversal branches" for kind, count in sorted(cuts.items())]


def interprocedural_path_chains(
    view: Any,
    *,
    source: str | None,
    sink: str | None,
    sink_class: str | None,
    entrypoint_only: bool,
    language: str | None,
    max_hops: int,
    max_paths: int,
    stats: dict[str, Any],
    check_deadline: Callable[[], None] | None = None,
    dispositions: SourceDispositions | None = None,
) -> list[PathChain]:
    """Search over ``view``; each result is ``(node IDs, edges, edge IDs)`` from start to sink."""
    if isinstance(max_hops, bool) or not isinstance(max_hops, int) or not 1 <= max_hops <= 16:
        raise ValueError("max_hops must be an integer between 1 and 16")
    if isinstance(max_paths, bool) or not isinstance(max_paths, int) or max_paths < 1:
        raise ValueError("max_paths must be >= 1")
    cuts: dict[str, int] = defaultdict(int)
    stats.update(visited_states=0, inspected_edges=0, cuts={}, gaps=[], truncated=False)
    if check_deadline:
        check_deadline()

    def finish(found: list[PathChain]) -> list[PathChain]:
        stats.update(
            cuts=dict(cuts),
            truncated=bool(cuts),
            gaps=_path_gaps(cuts),
        )
        return found

    lang_filter = canonical_cpg_language(language) if language else None
    starts = view.candidates(source, {"function"} if source is None else {"function", "entrypoint"},
                             entrypoint_only=entrypoint_only and source is None, language=lang_filter)
    targets = view.candidates(sink, {"sink"} if sink is None else {"sink", "function"}, sink_class=sink_class,
                              language=lang_filter)
    if not starts or not targets:
        return []

    if lang_filter is None and not view.cross_language_edge:
        starts_by_lang = starts.languages()
        active_langs = sorted((starts_by_lang.keys() & targets.languages().keys()) - {"unknown"})
        if len(active_langs) > 1 and "unknown" not in starts_by_lang:
            merged: list[PathChain] = []
            totals: Counter[str] = Counter()
            for lang in active_langs:
                if len(merged) >= max_paths:
                    cuts["path_limit"] += starts_by_lang[lang]
                    continue
                lang_stats: dict[str, Any] = {}
                merged.extend(interprocedural_path_chains(
                    view, source=source, sink=sink, sink_class=sink_class, entrypoint_only=entrypoint_only,
                    language=lang, max_hops=max_hops, max_paths=max_paths - len(merged), stats=lang_stats,
                    check_deadline=check_deadline, dispositions=dispositions))
                for name in ("visited_states", "inspected_edges"):
                    totals[name] += int(lang_stats[name])
                for kind, count in lang_stats["cuts"].items():
                    cuts[kind] += int(count)
            stats.update(visited_states=totals["visited_states"], inspected_edges=totals["inspected_edges"])
            return finish(merged)

    # A named sink without a source is searched from the sink up, so the callers next to it come first.
    direction = "backward" if source is None and sink is not None else "forward"
    origins = starts if direction == "forward" else targets
    seeds = origins.first(MAX_PATH_FRONTIER)
    if len(origins) > len(seeds):
        cuts["frontier_limit"] += len(origins) - len(seeds)
    results = _search_paths(view, seeds, direction, starts=starts, targets=targets, max_hops=max_hops,
                            max_paths=max_paths, steps={}, seen_signatures=set(), stats=stats, cuts=cuts,
                            check_deadline=check_deadline, dispositions=dispositions)
    return finish(results)


def _is_start(view: Any, node_id: str, starts: Collection[str]) -> bool:
    """If paths start at this node, and not at another one of its definition, which has all paths of this one."""
    first = view.definition_of(node_id)
    return first == node_id or (first not in starts and view.function_of(node_id) == node_id)


def _start_functions(view: Any, starts: Candidates, distance: bytearray, positions: Mapping[str, int]
                     ) -> list[StartFunction]:
    """The starts that reach a sink, one per definition: tools can report one function as several nodes."""
    nodes_of: dict[tuple[Any, ...], list[str]] = defaultdict(list)
    for nid, language in starts.items():
        if distance[positions[nid]] == NO_SINK:
            continue
        node = view.nodes[nid]
        declared = node.get("declared_entry_points")
        nodes_of[(node["path"], declared[0]["line"]) if declared else
                 (node["path"], node["start_line"], _simple_symbol(node["name"]) or node["name"], language)].append(nid)
    found = []
    for (path, *_rest), node_ids in nodes_of.items():
        best = min(node_ids, key=lambda nid: view.entry_rank(nid))
        declared = view.nodes[best].get("declared_entry_points")
        found.append(StartFunction(
            tuple(positions[nid] for nid in node_ids), view.entry_rank(best),
            (declared[0]["sender"] if declared else "", starts[best], *str(path).split("/")[:MAX_FOLDERS])))
    return found


def _class_gap_texts(found: Mapping[SinkClass, ClassGap], sinks: Mapping[SinkClass, int], *, start: str, limit: int,
                     max_paths: int) -> list[str]:
    """One gap for each reason why classes of sinks have no stored path or only weak ones.

    It names as many classes as there is room for, those with the shortest way first, each language in turn.
    """
    without = "alternate_cpg_sink_class_without_path: {} class(es) of sinks have no stored path, because "
    texts = {
        NO_START: without + f"no {start} leads to them in this graph. Not assessed: ",
        TOO_FAR: without + f"each {start} that leads to them needs more than the limit of {limit} calls. "
                           "Not assessed: ",
        NO_ROOM: without + f"at most {max_paths} paths are stored. Not assessed: ",
        WEAK_ONLY: "alternate_cpg_sink_class_weak_paths_only: {} class(es) of sinks have only stored paths with a weak "
                   "step, which is a call linked by name only, a return or a flow of unknown direction. "
                   "Not proven routes: ",
    }
    groups = {reason: [key for key, gap in found.items() if gap.reason == reason] for reason in texts}
    groups = {reason: keys for reason, keys in groups.items() if keys}
    gaps = []
    for reason, keys in groups.items():
        turn: Counter[str] = Counter()
        order = []
        for key in sorted(keys, key=lambda key: (found[key].calls or 0, -sinks[key], key)):
            order.append((turn[key[0]], key[0], len(order), key))
            turn[key[0]] += 1
        named: list[str] = []
        room = MAX_NAMED_SINK_CLASSES_BYTES // len(groups)
        for *_order, key in sorted(order):
            calls, sure = found[key].calls, found[key].sure_calls
            text = f"{key[0]} {key[1]} ({sinks[key]} sink{'s' if sinks[key] > 1 else ''}"
            if calls is not None:
                text += f", shortest way {calls} call{'s' if calls != 1 else ''}"
                if sure is None:
                    text += ", none without a weak step"
                elif sure != calls or reason == WEAK_ONLY:
                    text += f", {sure} without a weak step"
            room -= len(text.encode()) + 3
            if room < 0:
                break
            named.append(text + ")")
        more = len(order) - len(named)
        gaps.append(texts[reason].format(len(order)) + ", ".join(named)
                    + (f"{', ' if named else ''}and {more} more" if more else ""))
    return gaps


def choose_path_chains(view: Any, chains: list[PathChain], *, entrypoint_only: bool, max_hops: int, max_paths: int,
                       stats: dict[str, Any]) -> list[PathChain]:
    """The stored paths of a program that one search does not cover (``path_selection``).

    ``chains`` is what that search found. If it found everything it is returned as it is; otherwise it only fills
    room that is left when each start function has a path to each sink it reaches.
    """
    targets = view.candidates(None, {"sink"})
    classes: dict[str, SinkClass] = {
        nid: (language, str(view.nodes[nid].get("sink_class") or "unclassified")) for nid, language in targets.items()}

    def stored(found: list[PathChain]) -> dict[str, bool]:
        """The sinks with a path, and if one of these has no weak step."""
        sure: dict[str, bool] = {}
        for nodes, edges, _signature in found:
            sure[nodes[-1]] = sure.get(nodes[-1], False) or not any(
                is_weak_mark(_edge_mark(edge, view.nodes[target]))
                for edge, target in zip(edges, nodes[1:], strict=True))
        return sure

    complete = not stats["cuts"].keys() - {"hop_limit"}
    if complete and {classes[nid] for nid, sure in stored(chains).items() if sure} == set(classes.values()):
        return chains
    starts = view.candidates(None, {"function"}, entrypoint_only=entrypoint_only)
    starts = Candidates((nid, language) for nid, language in starts.items() if _is_start(view, nid, starts))
    graph, ids, edge_at = view.path_graph()
    positions = dict(zip(ids, range(len(ids)), strict=True))
    class_of = {positions[nid]: key for nid, key in classes.items()}
    limit = min(max_hops, MAX_CALLS)

    def gaps_of(found: list[PathChain]) -> dict[SinkClass, ClassGap]:
        return class_gaps(graph, [positions[nid] for nid in starts], class_of,
                          {positions[nid]: sure for nid, sure in stored(found).items()}, limit)

    gap_texts = partial(_class_gap_texts, sinks=Counter(classes.values()), limit=limit, max_paths=max_paths,
                        start="entry point" if entrypoint_only else "function")
    if complete:
        lacking = gaps_of(chains)
        # A class whose only path is weak is searched again if there is a better way within the limit.
        if not any(gap.reason == NO_ROOM or gap.reason == WEAK_ONLY and gap.sure_calls is not None
                   and gap.sure_calls <= limit for gap in lacking.values()):
            stats["gaps"] = [*stats["gaps"], *gap_texts(lacking)]
            return chains
    sinks = [positions[nid] for nid in targets]
    distance = sink_distances(graph, sinks)
    chosen = select_paths(graph, _start_functions(view, starts, distance, positions), sinks, distance,
                          max_hops=max_hops, max_paths=max_paths, states=MAX_WIDE_PATH_STATES,
                          states_each=MAX_PATH_STATES, edges=MAX_WIDE_TRAVERSAL_EDGES,
                          file_of=lambda position: view.nodes[ids[position]]["path"], class_of=class_of)
    results: list[PathChain] = []
    for path in chosen.paths:
        edges = tuple(edge_at(number) for number in path.edges)
        results.append((tuple(ids[position] for position in path.positions), edges,
                        tuple(str(edge["edge_id"]) for edge in edges)))
    seen = {signature for _nodes, _edges, signature in results}
    results += [chain for chain in chains if chain[2] not in seen][:max_paths - len(results)]

    languages = starts.languages()
    reaching = {starts[nid] for nid in starts if view.has_interprocedural(nid, "forward")}
    if view.cross_language_edge:
        silent = [] if reaching else [("all languages", len(starts))]
    else:
        silent = [(language, languages[language])
                  for language in sorted((languages.keys() & targets.languages().keys()) - reaching)]
    texts = {
        "start_path_limit": (chosen.unstored, "reach a sink but have no stored path, because at most "
                                              f"{max_paths} paths are stored"),
        "path_limit": (chosen.partly_stored, "reach further sinks without a stored path to them, because at most "
                                             f"{max_paths} paths are stored"),
        "work_limit": (chosen.stopped, "may reach further sinks, but the search for those stopped at its work limit"),
        "hop_limit": (chosen.too_far, f"reach a sink only through more than {limit} calls"),
    }
    cuts = {kind: count for kind, (count, _text) in texts.items() if count}
    gaps = [f"alternate_cpg_{kind}: {count} start function(s) {texts[kind][1]}" for kind, count in sorted(cuts.items())]
    gaps += [f"alternate_cpg_paths_not_followed: {language}: no call or flow edge leaves any of {count} start functions"
             for language, count in silent]
    stats.update(visited_states=stats["visited_states"] + chosen.visited,
                 inspected_edges=stats["inspected_edges"] + chosen.inspected,
                 cuts=cuts, truncated=bool(gaps), gaps=[*gaps, *gap_texts(gaps_of(results))])
    return results


def interprocedural_path_record(nodes: Mapping[str, Mapping[str, Any]], node_chain: tuple[str, ...],
                                edge_chain: Sequence[Mapping[str, Any]],
                                signature: tuple[str, ...]) -> dict[str, Any]:
    """The published ``cpg_path`` record of one chain. ``edge_chain`` holds full edge records."""
    start_node = nodes[node_chain[0]]
    end_node = nodes[node_chain[-1]]
    hops_out: list[dict[str, Any]] = []
    doms_out: list[dict[str, Any]] = []
    seen_doms: set[tuple[str, str]] = set()
    tiers: list[str] = []
    for idx, edge in enumerate(edge_chain):
        s_n = nodes[str(edge["source_id"])]
        t_n = nodes[str(edge["target_id"])]
        etier = str(edge.get("resolution_tier") or "syntactic_fallback")
        tiers.append(etier)
        hops_out.append(
            {
                "step_index": idx,
                "source_id": str(edge["source_id"]),
                "source_name": str(s_n.get("name") or ""),
                "target_id": str(edge["target_id"]),
                "target_name": str(t_n.get("name") or ""),
                **{key: str(edge[key]) for key in MOVED_ENDS if key in edge},
                "edge_kind": str(edge.get("edge_kind") or "CALLS"),
                **({"edge_subtype": edge["edge_subtype"]} if closure_step(edge) else {}),
                **({"flow_direction": str(edge.get("flow_direction") or UNKNOWN)}
                   if edge.get("edge_kind") == FLOW_KIND else {}),
                "resolution_tier": etier,
                "path": edge.get("path") or s_n.get("path"),
                "line": edge.get("line") or s_n.get("start_line"),
                "edge_id": edge.get("edge_id"),
                "exact": bool(edge.get("exact")),
                "evidence": list(edge.get("evidence", ())),
                "guard_dominators": list(edge.get("guard_dominators", ())),
            }
        )
        for dom in edge.get("guard_dominators", ()):
            if isinstance(dom, Mapping):
                cd = _clean_guard_dom(
                    dom,
                    default_path=str(s_n.get("path") or ""),
                    fn_name=str(s_n.get("name") or ""),
                )
                key = (cd["node_id"], cd["branch"])
                if key not in seen_doms:
                    seen_doms.add(key)
                    doms_out.append(cd)
    return {
        "schema": ALTERNATE_CPG_SCHEMA,
        "record_type": "cpg_path",
        "path_id": _cpg_digest("cpg:path", {"chain": list(node_chain), "edges": list(signature)}),
        "source_id": node_chain[0],
        "source_name": str(start_node.get("name") or ""),
        "sink_id": node_chain[-1],
        "sink_name": str(end_node.get("name") or ""),
        "sink_class": end_node.get("sink_class"),
        "language": str(start_node.get("language") or end_node.get("language") or "unknown"),
        "hop_count": len(hops_out),
        "path_kind": path_kind(edge_chain),
        "entrypoint_linked": bool(
            start_node.get("is_entrypoint") or start_node.get("node_kind") == "entrypoint"),
        "resolution_tier": _combine_path_tiers(tiers),
        "guard_polarities": sorted({d["guard_polarity"] for d in doms_out}),
        "guard_dominators": doms_out,
        "hops": hops_out,
        "exact": all(bool(edge.get("exact")) for edge in edge_chain),
        **({"declared_entry": start_node["declared_entry_points"][0]} if start_node.get("declared_entry_points") else {}),
    }


def find_interprocedural_paths(
    cpg: Mapping[str, Any],
    *,
    source: str | None = None,
    sink: str | None = None,
    sink_class: str | None = None,
    entrypoint_only: bool = False,
    language: str | None = None,
    max_hops: int = 10,
    max_paths: int = 50,
    diagnostics: dict[str, Any] | None = None,
    check_deadline: Callable[[], None] | None = None,
    dispositions: SourceDispositions | None = None,
    view: _MappingCpgView | None = None,
    wide: bool = False,
) -> list[dict[str, Any]]:
    """Deterministic, cycle-safe bounded inter-procedural call+dataflow path finder.

    ``wide`` is the search for the stored paths of a build, without a source or sink. When it does not
    find everything within its budget, :func:`choose_path_chains` gives each start function its part.
    Interactive lookups keep the single budget and location order.
    """
    if view is None:
        view = _MappingCpgView(cpg, check_deadline)
    if wide and (source, sink, sink_class, language, check_deadline) != (None,) * 5:
        raise ValueError("a wide path search covers the whole program")
    view.evidence_first = wide
    stats = diagnostics if diagnostics is not None else {}
    chains = interprocedural_path_chains(
        view, source=source, sink=sink, sink_class=sink_class, entrypoint_only=entrypoint_only,
        language=language, max_hops=max_hops, max_paths=max_paths, stats=stats,
        check_deadline=check_deadline, dispositions=dispositions)
    if wide:
        chains = choose_path_chains(view, chains, entrypoint_only=entrypoint_only, max_hops=max_hops,
                                    max_paths=max_paths, stats=stats)
    return [interprocedural_path_record(view.nodes, *chain) for chain in chains]


def walk_cpg_slice(
    view: Any,
    *,
    criterion_node_id: str | None = None,
    path: str | None = None,
    line: int | None = None,
    function_name: str | None = None,
    direction: str = "backward",
    max_depth: int = 8,
    edge_kinds: Sequence[str] | None = None,
    max_nodes: int = 100,
    check_deadline: Callable[[], None] | None = None,
) -> dict[str, Any] | None:
    """Walk a program slice over ``view``; ``None`` when no node matches the criterion.

    ``nodes`` lists ``(node_id, slice fields)`` in output order. Edges are the view's own records.
    """
    if direction not in {"backward", "forward"}:
        raise ValueError("direction must be 'backward' or 'forward'")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or not 1 <= max_depth <= 16:
        raise ValueError("max_depth must be an integer between 1 and 16")
    if isinstance(max_nodes, bool) or not isinstance(max_nodes, int) or max_nodes < 1:
        raise ValueError("max_nodes must be >= 1")
    max_depth = min(max_depth, view.max_slice_depth)

    allowed_kinds = frozenset(edge_kinds or CPG_EDGE_KINDS)
    unknown_kinds = sorted(allowed_kinds - set(CPG_EDGE_KINDS))
    if unknown_kinds:
        raise ValueError("unknown edge_kinds: " + ", ".join(unknown_kinds))

    if check_deadline:
        check_deadline()
    nodes = view.nodes
    matched, matches = view.slice_seeds(
        criterion_node_id=criterion_node_id, path=_safe_rel_path(path) if path else None, line=line,
        function_name=function_name, most=max_nodes if line is None else None)
    seeds, seed_count = [nid for nid, _kind, _enclosing in matched], matches
    if line is not None:
        fine = [(nid, enclosing) for nid, kind, enclosing in matched if kind in {"sink", "cfg_block"}]
        if fine:
            seeds = sorted({nid for nid, _ in fine} | {enclosing for _, enclosing in fine if enclosing},
                           key=view.rank)
            seed_count = len(seeds)
    if not seeds:
        return None

    edges_of = view.slice_edges(direction, allowed_kinds)
    distances: dict[str, int] = {}
    via_edge_kind: dict[str, str] = {}
    via_tier: dict[str, str] = {}
    observed_edges: dict[str, Mapping[str, Any]] = {}
    cuts: dict[str, int] = defaultdict(int)
    if seed_count > max_nodes:
        cuts["seed_limit"] = seed_count - max_nodes
    seeds = seeds[:max_nodes]
    view.load_nodes(seeds)
    for sid in seeds:
        distances[sid] = 0
        via_edge_kind[sid] = "criterion"
        via_tier[sid] = str(nodes[sid].get("resolution_tier") or "syntactic_fallback")

    inspected_edges = 0
    frontier = list(seeds)
    dist = 0
    while frontier:
        remaining = max_nodes - len(distances)
        candidates: dict[str, Mapping[str, Any]] = {}
        candidate_heap: list[tuple[int, str]] = []
        # Complete a breadth layer before admitting its location-ordered prefix.
        # The bounded heap keeps later pages from inserting earlier results.
        for _curr, edges in edges_of(frontier):
            if check_deadline:
                check_deadline()
            for edge in edges:
                if check_deadline:
                    check_deadline()
                if inspected_edges >= MAX_TRAVERSAL_EDGES:
                    cuts["edge_work_limit"] += 1
                    break
                inspected_edges += 1
                neighbor = str(edge["target_id"] if direction == "forward" else edge["source_id"])
                if dist >= max_depth:
                    if neighbor not in distances:
                        cuts["depth_limit"] += 1
                    continue
                eid = str(edge.get("edge_id") or "")
                if not eid.startswith("bridge:"):
                    observed_edges.setdefault(eid, edge)
                if neighbor in distances or neighbor in candidates:
                    continue
                if not remaining:
                    cuts["node_limit"] += 1
                elif len(candidates) < remaining:
                    candidates[neighbor] = edge
                    heapq.heappush(candidate_heap, (-view.rank(neighbor), neighbor))
                else:
                    if view.rank(neighbor) < -candidate_heap[0][0]:
                        _, omitted = heapq.heapreplace(candidate_heap, (-view.rank(neighbor), neighbor))
                        del candidates[omitted]
                        candidates[neighbor] = edge
                    cuts["node_limit"] += 1
            if cuts.get("edge_work_limit"):
                break
        frontier = sorted(candidates, key=view.rank)
        for nid in frontier:
            edge = candidates[nid]
            distances[nid] = dist + 1
            via_edge_kind[nid] = str(edge.get("edge_kind") or "FLOWS_TO")
            via_tier[nid] = str(edge.get("resolution_tier") or "syntactic_fallback")
        if cuts.get("edge_work_limit"):
            break
        dist += 1

    ordered_ids = sorted(distances, key=lambda nid: (distances[nid], *_location_order(nid, nodes[nid])))
    doms_out: list[dict[str, Any]] = []
    seen_doms: set[tuple[str, str]] = set()
    for nid, dominators in view.guard_dominators(ordered_ids):
        for dom in dominators:
            if isinstance(dom, Mapping):
                cd = _clean_guard_dom(dom, default_path=str(nodes[nid].get("path") or ""))
                if (cd["node_id"], cd["branch"]) not in seen_doms:
                    seen_doms.add((cd["node_id"], cd["branch"]))
                    doms_out.append(cd)

    return {
        "criterion_ids": seeds,
        "nodes": [(nid, {"distance": distances[nid], "via_edge_kind": via_edge_kind[nid],
                         "slice_resolution_tier": via_tier[nid]}) for nid in ordered_ids],
        "edges": [edge for edge in observed_edges.values()
                  if str(edge["source_id"]) in distances and str(edge["target_id"]) in distances],
        "guard_dominators": doms_out,
        "resolution_tiers": sorted({via_tier[nid] for nid in ordered_ids}),
        "truncated": any(cuts.values()),
        "cuts": {kind: count for kind, count in cuts.items() if count},
        "gaps": [f"alternate_cpg_{kind}: {count} unexamined slice branches"
                 for kind, count in sorted(cuts.items()) if count],
    }


def compute_cpg_slice(
    cpg: Mapping[str, Any],
    *,
    criterion_node_id: str | None = None,
    path: str | None = None,
    line: int | None = None,
    function_name: str | None = None,
    direction: str = "backward",
    max_depth: int = 8,
    edge_kinds: Sequence[str] | None = None,
    max_nodes: int = 100,
    check_deadline: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Compute a deterministic backward or forward program slice over Alternate CPG."""
    view = _MappingCpgView(cpg, check_deadline)
    walk = walk_cpg_slice(
        view, criterion_node_id=criterion_node_id, path=path, line=line, function_name=function_name,
        direction=direction, max_depth=max_depth, edge_kinds=edge_kinds, max_nodes=max_nodes,
        check_deadline=check_deadline)
    if walk is None:
        return {
            "direction": direction,
            "criterion_ids": [],
            "nodes": [],
            "edges": [],
            "guard_dominators": [],
            "resolution_tiers": [],
            "truncated": False,
        }
    return {
        "direction": direction,
        **walk,
        "nodes": [{**view.nodes[nid], **fields} for nid, fields in walk["nodes"]],
        "edges": [dict(edge) for edge in walk["edges"]],
    }


_NODE_ENTITY_KIND: dict[str, EntityKind] = {
    "function": EntityKind.SYMBOL,
    "symbol": EntityKind.SYMBOL,
    "cfg_block": EntityKind.AST_NODE,
    "call_site": EntityKind.CALL_SITE,
    "entrypoint": EntityKind.ENTRY_POINT,
    "sink": EntityKind.SINK_SITE,
}

_EDGE_RELATION_KIND: dict[str, RelationKind] = {
    "CALLS": RelationKind.CALLS,
    "REFERENCES": RelationKind.REFERENCES,
    "FLOWS_TO": RelationKind.FLOWS_TO,
    "GUARDS": RelationKind.GUARDS,
    "DEF_USE": RelationKind.FLOWS_TO,
    "ARG_TO_PARAM": RelationKind.FLOWS_TO,
    "TAINT_STEP": RelationKind.FLOWS_TO,
    "ENTRYPOINT_TO_FN": RelationKind.FLOWS_TO,
    "FN_TO_SINK": RelationKind.FLOWS_TO,
}


def _cfg_bytes(run_root: Path, identity: Mapping[str, Any]) -> bytes:
    path = safe_path(run_root, identity["path"])
    data = read_file_bytes(path)
    if (hashlib.sha256(data).hexdigest() != identity.get("sha256")
            or len(data) != identity.get("size_bytes", len(data))):
        raise IntegrityError("accepted Tree-sitter CFG artifact identity mismatch")
    return data


class _CfgArtifact:
    """An accepted CFG file, verified without holding its bytes."""

    def __init__(self, run_root: Path, identity: Mapping[str, Any]):
        self.path = safe_path(run_root, identity["path"])
        size = self.path.stat().st_size
        if file_sha256(self.path) != identity.get("sha256") or size != identity.get("size_bytes", size):
            raise IntegrityError("accepted Tree-sitter CFG artifact identity mismatch")


def _open_cfg(source: _CfgArtifact | bytes) -> BinaryIO:
    return io.BytesIO(source) if isinstance(source, bytes) else source.path.open("rb")


def _is_first_party_source(path: str | None, dispositions: SourceDispositions | None) -> bool:
    if dispositions is None or not dispositions.configured or not path:
        return True
    norm = _safe_rel_path(path)
    if norm == "unknown":
        return True
    return dispositions.classify(norm) == FIRST_PARTY


def _include_tree_sitter_gap(gap: Any, dispositions: SourceDispositions | None) -> bool:
    if dispositions is None or not dispositions.configured or not isinstance(gap, str):
        return True
    prefix, sep, _ = gap.partition(": ")
    if not sep or not prefix or prefix.startswith(("@", ".")) or " " in prefix:
        return True
    return _is_first_party_source(prefix, dispositions)


def _accepted_cfg(
    run_root: Path, ts_shards: Sequence[Mapping[str, Any]], target_snapshot: str,
    gaps: list[str],
    dispositions: SourceDispositions | None = None,
) -> list[tuple[_CfgArtifact | bytes, _CfgArtifact | bytes]]:
    """Resolve CFG references from the admitted producer, never from a directory layout."""
    accepted = accepted_handoff(run_root, "job_tree_sitter_ast")
    if accepted is None:
        if ts_shards:
            raise IntegrityError("Tree-sitter shards have no admitted producer")
        gaps.append("tree_sitter_cfg_unavailable: no admitted Tree-sitter producer")
        return []
    if (accepted.handoff.get("target_snapshot") or accepted.handoff.get("source_fingerprint")) != target_snapshot:
        raise IntegrityError("Tree-sitter CFG producer target snapshot mismatch")
    gaps.extend(
        f"tree_sitter_cfg_partial: {text}"
        for output in accepted.handoff["outputs"].values() if isinstance(output, Mapping)
        for raw_gap in output.get("gaps", ())
        for text in (gap_reason_text(raw_gap),)
        if _include_tree_sitter_gap(text, dispositions)
    )
    output = accepted.handoff["outputs"].get("acceptance.publish_handoff")
    reference = output.get("artifact") if isinstance(output, Mapping) else None
    if not isinstance(reference, Mapping):
        acc_inputs = resolve_artifact_inputs(run_root, TREE_SITTER_ACCEPTANCE)
        for entry in (acc_inputs.values() if isinstance(acc_inputs, Mapping) else acc_inputs):
            item_path = entry.path if hasattr(entry, "path") else entry
            candidate = (
                item_path
                if item_path.name == "accepted-tree-sitter-ast.json"
                else item_path / "accepted-tree-sitter-ast.json"
            )
            if candidate.is_file():
                resolved_cand = candidate.resolve()
                rel = resolved_cand.relative_to(run_root.resolve()).as_posix()
                if not any(
                    isinstance(it, Mapping) and it.get("path") == rel
                    for it in accepted.handoff.get("artifacts", ())
                ):
                    rel = candidate.relative_to(run_root).as_posix()
                reference = {"path": rel, "sha256": file_sha256(resolved_cand)}
                break
    if not isinstance(reference, Mapping):
        raise IntegrityError("accepted Tree-sitter summary reference is missing")
    if not any(
        isinstance(item, Mapping)
        and item.get("path") == reference.get("path")
        and item.get("sha256") == reference.get("sha256")
        for item in accepted.handoff.get("artifacts", ())
    ):
        raise IntegrityError("accepted Tree-sitter summary is not bound to the producer attempt")
    summary = json.loads(_cfg_bytes(run_root, reference))
    if (not isinstance(summary, Mapping) or summary.get("schema") != "appsec-review/tree-sitter-ast/1"
            or summary.get("target_snapshot") != target_snapshot):
        raise IntegrityError("accepted Tree-sitter summary schema or target snapshot mismatch")
    scope_dispositions = summary.get("dispositions")
    if (not isinstance(scope_dispositions, list)
            or any(not isinstance(item, Mapping) or not isinstance(item.get("scope_id"), str)
                   or not item["scope_id"]
                   or ("index_identity" in item and not isinstance(item["index_identity"], Mapping))
                   for item in scope_dispositions)):
        raise IntegrityError("accepted Tree-sitter summary dispositions are malformed or missing")
    scope_dispositions = [item for item in scope_dispositions if "index_identity" in item]
    result = []
    selected = [s for s in ts_shards if not str(s.get("shard_id", "")).startswith("tree-sitter-coverage-")]
    if not selected:
        gaps.append("tree_sitter_cfg_unavailable: no admitted Tree-sitter scope shards")
    rr = run_root.resolve()

    def _matches_disposition_shard(idx: Mapping[str, Any], sh: Mapping[str, Any]) -> bool:
        if idx == sh:
            return True
        for k in ("name", "schema", "shard_id", "sha256", "fingerprint"):
            if idx.get(k) != sh.get(k):
                return False
        idx_rel = idx.get("relative_path")
        sh_rel = sh.get("relative_path")
        if not isinstance(idx_rel, str) or not isinstance(sh_rel, str):
            return False
        return (rr / idx_rel).resolve() == (rr / sh_rel).resolve()

    for shard in selected:
        matches = [item for item in scope_dispositions if _matches_disposition_shard(item["index_identity"], shard)]
        if not matches:
            raise IntegrityError("Tree-sitter CFG shard is not in the admitted producer")
        record = matches[0]
        if any(item != record for item in matches):
            raise IntegrityError("conflicting Tree-sitter CFG scope records")
        shard_path = safe_path(run_root, shard["relative_path"])
        if observed_digest(run_root, shard_path) != shard["sha256"]:
            raise IntegrityError("accepted Tree-sitter shard identity mismatch")
        refs = record.get("cfg_artifacts")
        if not isinstance(refs, Mapping):
            gaps.append(f"tree_sitter_cfg_unavailable: {record['scope_id']} has no accepted CFG artifacts")
            continue
        if set(refs) != {"manifest", "nodes", "edges"}:
            raise IntegrityError("accepted Tree-sitter CFG artifacts are incomplete")
        manifest = json.loads(_cfg_bytes(run_root, refs["manifest"]))
        if (manifest.get("schema") != "appsec-review/tree-sitter-cfg/1"
                or manifest.get("scope_id") != record["scope_id"]
                or manifest.get("target_snapshot") != target_snapshot
                or manifest.get("nodes_artifact") != refs["nodes"]
                or manifest.get("edges_artifact") != refs["edges"]):
            raise IntegrityError("accepted Tree-sitter CFG scope or artifact binding mismatch")
        result.append((_CfgArtifact(run_root, refs["nodes"]), _CfgArtifact(run_root, refs["edges"])))
    return result


_RELEVANT_AST_NTYPES: tuple[str, ...] = (
    "function",
    "function_definition",
    "function_declaration",
    "method_declaration",
    "call",
    "call_expression",
    "method_invocation",
    "invocation_expression",
    "route_candidate",
)


def _new_ts_file_entry(fpath: str, flang: str) -> dict[str, Any]:
    return {
        "path": fpath,
        "language": flang,
        "functions": [],
        "cfg_nodes": [],
        "cfg_edges": [],
        "calls": [],
        "route_candidates": [],
        "_fn_by_id": {},
        "_cfg_node_seen": set(),
        "_cfg_edge_seen": set(),
    }


def _add_cfg_node(entry: dict[str, Any], rec: dict[str, Any], *, first_party: bool, target_snapshot: str) -> None:
    if first_party:
        entry["cfg_nodes"].append(rec)
        nid_val = rec.get("node_id")
        if nid_val is not None:
            entry["_cfg_node_seen"].add(str(nid_val))
    fn_id = str(rec.get("function_id") or "")
    fn_by_id: dict[str, dict[str, Any]] = entry["_fn_by_id"]
    rec_bkind = str(rec.get("block_kind") or rec.get("kind") or "")
    entry_qname = str(rec.get("qualified_name") or "")
    if not entry_qname and rec_bkind == "entry":
        st_txt = str(rec.get("statement_text") or "")
        if st_txt.startswith("ENTRY ") and st_txt[6:].strip():
            entry_qname = st_txt[6:].strip()
    if fn_id and fn_id not in fn_by_id:
        base_fn_name = str(rec.get("function_name") or "anonymous")
        fn_obj = {
            "function_id": fn_id,
            "name": base_fn_name,
            "qualified_name": entry_qname or base_fn_name,
            "start_line": int(rec.get("start_line") or 1),
            "end_line": int(rec.get("end_line") or rec.get("start_line") or 1),
            "parameters": list(rec.get("defs", ())) if rec_bkind == "entry" else [],
            "location": _cfg_location(rec, target_snapshot),
            "evidence": {"producer": "tree_sitter", "identity": fn_id,
                         "source_identity": rec.get("source_identity")},
        }
        fn_by_id[fn_id] = fn_obj
        entry["functions"].append(fn_obj)
    fn_item = fn_by_id.get(fn_id)
    if fn_item is None:
        return
    if entry_qname and fn_item.get("qualified_name") == fn_item.get("name"):
        fn_item["qualified_name"] = entry_qname
    fn_item["start_line"] = min(fn_item["start_line"], int(rec.get("start_line") or 1))
    fn_item["end_line"] = max(fn_item["end_line"], int(rec.get("end_line") or 1))
    loc = fn_item.get("location")
    if loc:
        loc.update(start_line=fn_item["start_line"], end_line=fn_item["end_line"],
                   start_byte=min(loc["start_byte"], int(rec.get("start_byte") or 0)),
                   end_byte=max(loc["end_byte"], int(rec.get("end_byte") or 0)))
    if rec_bkind == "entry" and rec.get("defs") and not fn_item["parameters"]:
        fn_item["parameters"] = list(rec.get("defs", ()))


def _add_ast_function(entry: dict[str, Any], row: Mapping[str, Any], fpath: str, flang: str) -> None:
    fn_id = row["function_id"]
    fn_by_id = entry["_fn_by_id"]
    fn_item = fn_by_id.get(fn_id)
    if fn_item is None:
        fn_obj = {
            "function_id": fn_id,
            "name": row["name"],
            "qualified_name": row["qualified_name"],
            "start_line": row["start_line"],
            "end_line": row["end_line"],
            "parameters": list(row["cfg_parameters"] or row["parameters"] or ()),
            "signature": row["signature"],
            "location": row["location"],
            "evidence": row["evidence"],
        }
        if row.get("closure"):
            fn_obj["closure"] = True
        fn_by_id[fn_id] = fn_obj
        entry["functions"].append(fn_obj)
    else:
        fn_item["start_line"] = min(int(fn_item["start_line"]), row["start_line"])
        fn_item["end_line"] = max(int(fn_item["end_line"]), row["end_line"])
        if row["qualified_name"] and (
            fn_item.get("qualified_name") == fn_item.get("name")
            or not fn_item.get("qualified_name")
        ):
            fn_item["qualified_name"] = row["qualified_name"]
        if row["signature"] and not fn_item.get("signature"):
            fn_item["signature"] = row["signature"]
        if row["cfg_parameters"] and not fn_item["parameters"]:
            fn_item["parameters"] = list(row["cfg_parameters"])
        if row["location"] is not None:
            fn_item["location"] = row["location"]
        fn_item["evidence"] = row["evidence"]
        if row.get("closure"):
            fn_item["closure"] = True
    for list_key, id_key, seen_key in (
        ("cfg_nodes", "node_id", "_cfg_node_seen"), ("cfg_edges", "edge_id", "_cfg_edge_seen"),
    ):
        seen: set[str] = entry[seen_key]
        for item in row[list_key]:
            item_id = str(item.get(id_key))
            if item_id in seen:
                continue
            seen.add(item_id)
            entry[list_key].append({**item, "function_id": fn_id, "path": fpath, "language": flang})


# Processes that read analysis shards at the same time, and the shard size that is worth starting them for:
# a new process first imports this package, which takes seconds; one process reads this much in about that time.
_SHARD_READERS = 4
_PARALLEL_READ_BYTES = 512 * 1024 * 1024
# The same for the records of the finished graph: how many one process writes before others have started, and
# how many of them one batch holds, which is about a quarter of a second of work. A batch also ends at
# ``_BATCH_BYTES``, so that large records do not make a large batch.
_PARALLEL_NODES = 20_000
_PARALLEL_EDGES = 200_000
_PARALLEL_GROUPED_EDGES = 60_000
_NODE_BATCH = 1024
_EDGE_BATCH = 8192
_BATCH_BYTES = 8 * 1024 * 1024


class _TreeSitterFiles(Sequence[dict[str, Any]]):
    """Per-file Tree-sitter records in path order, each assembled only when asked for.

    Holds one index entry per file: where its lines are in the accepted CFG artifacts, and which
    AST-derived rows belong to it. The records themselves stay on disk.
    """

    def __init__(
        self,
        cfg_records: Sequence[tuple[_CfgArtifact | bytes, _CfgArtifact | bytes]],
        *,
        target_snapshot: str,
        dispositions: SourceDispositions | None,
        ast_rows: LoggedList | list[Any],
    ):
        self._sources = [source for pair in cfg_records for source in pair]
        self._target_snapshot = target_snapshot
        self._dispositions = dispositions
        self._ast_rows = ast_rows
        # Flat (source, offset, length) triples per path, in the order the lines are applied.
        self._cfg_runs: dict[str, array[int]] = {}
        self._ast_positions: dict[str, array[int]] = {}
        self._paths: list[str] | None = None
        for index, source in enumerate(self._sources):
            self._index_cfg(index, source, edges=bool(index % 2))

    def _index_cfg(self, index: int, source: _CfgArtifact | bytes, *, edges: bool) -> None:
        paths: dict[str, tuple[str, bool]] = {}
        offset = 0
        with _open_cfg(source) as handle:
            for line in handle:
                start, offset = offset, offset + len(line)
                if not line.strip():
                    continue
                raw_path = json.loads(line).get("path")
                known = paths.get(raw_path) if isinstance(raw_path, str) else None
                if known is None:
                    fpath = _safe_rel_path(raw_path)
                    known = (fpath, _is_first_party_source(fpath, self._dispositions))
                    if isinstance(raw_path, str):
                        paths[raw_path] = known
                fpath, first_party = known
                runs = self._cfg_runs.get(fpath)
                if edges and (runs is None or not first_party):
                    continue
                if runs is None:
                    runs = self._cfg_runs[fpath] = array("Q")
                if runs and runs[-3] == index and runs[-2] + runs[-1] == start:
                    runs[-1] += len(line)
                else:
                    runs.extend((index, start, len(line)))

    def add_ast_row(self, fpath: str, bare: bool, row: Any) -> None:
        """Add ``(language, native, kind, value)``, encoded when the rows are on disk; bare without the last three."""
        if bare and (fpath in self._cfg_runs or fpath in self._ast_positions):
            return
        self._ast_positions.setdefault(fpath, array("Q")).append(len(self._ast_rows))
        if isinstance(self._ast_rows, LoggedList):
            self._ast_rows.append_raw(row)
        else:
            self._ast_rows.append(row)

    def _build(self, fpath: str) -> dict[str, Any]:
        entry: dict[str, Any] | None = None
        runs = self._cfg_runs.get(fpath, ())
        first_party = _is_first_party_source(fpath, self._dispositions)
        position = 0
        while position < len(runs):
            source = runs[position]
            with _open_cfg(self._sources[source]) as handle:
                while position < len(runs) and runs[position] == source:
                    handle.seek(runs[position + 1])
                    data = handle.read(runs[position + 2])
                    position += 3
                    for line in data.split(b"\n"):
                        if not line.strip():
                            continue
                        rec = json.loads(line)
                        if entry is None:
                            entry = _new_ts_file_entry(fpath, canonical_cpg_language(rec.get("language"), fpath))
                        if source % 2:
                            entry["cfg_edges"].append(rec)
                            eid_val = rec.get("edge_id")
                            if eid_val is not None:
                                entry["_cfg_edge_seen"].add(str(eid_val))
                        else:
                            _add_cfg_node(entry, rec, first_party=first_party, target_snapshot=self._target_snapshot)
        native: dict[str, Any] = {}
        for row in self._ast_positions.get(fpath, ()):
            flang, row_native, kind, value = self._ast_rows[row]
            if entry is None:
                entry = _new_ts_file_entry(fpath, flang)
            if row_native is not None:
                native = row_native
            if kind == "function":
                _add_ast_function(entry, value, fpath, flang)
            elif kind is not None:
                entry[kind].append(value)
        assert entry is not None
        _qualify_nested_ts_functions(entry["functions"])
        for key in ("_fn_by_id", "_cfg_node_seen", "_cfg_edge_seen"):
            entry.pop(key)
        if native:
            for block in entry["cfg_nodes"]:
                block["producer_location"] = {**dict(block.get("producer_location") or {}), **native}
        return entry

    def _ordered(self) -> list[str]:
        if self._paths is None:
            self._paths = sorted({*self._cfg_runs, *self._ast_positions})
        return self._paths

    def __len__(self) -> int:
        return len(self._ordered())

    def __getitem__(self, index: Any) -> Any:
        if isinstance(index, slice):
            return [self._build(path) for path in self._ordered()[index]]
        return self._build(self._ordered()[index])

    def __iter__(self) -> Iterator[dict[str, Any]]:
        for path in self._ordered():
            yield self._build(path)


def _tree_sitter_ast_rows(
    run_root: Path,
    shard: Mapping[str, Any],
    *,
    target_snapshot: str,
    dispositions: SourceDispositions | None,
    encoded: bool,
) -> Iterator[str | tuple[str, bool, Any]]:
    """The gaps, as text, and the ``add_ast_row`` arguments of one analysis shard, in shard order."""
    from appsec_review.jobs.job_tree_sitter_ast.cfg import FUNCTION_NODE_TYPES

    native_types = sorted({t for vals in FUNCTION_NODE_TYPES.values() for t in vals} | set(_RELEVANT_AST_NTYPES))
    nt_placeholders = ",".join("?" for _ in native_types)
    cat_placeholders = ",".join("?" for _ in _RELEVANT_AST_NTYPES)
    ast_where = (
        "json_extract(e.payload_json, '$.cfg.function_id') IS NOT NULL "
        f"OR json_extract(e.payload_json, '$.grammar_native_type') IN ({nt_placeholders}) "
        f"OR json_extract(e.payload_json, '$.syntax.category') IN ({cat_placeholders})"
    )
    ast_params = (*native_types, *_RELEVANT_AST_NTYPES)
    seen: set[str] = set()
    for ent in _located_entities(
        ShardSet(run_root, [shard]), kinds=("ast_node",), where_sql=ast_where, where_params=ast_params, most_rows=True
    ):
        payload = ent.get("payload") if isinstance(ent.get("payload"), Mapping) else {}
        loc = ent.get("location") if isinstance(ent.get("location"), Mapping) else {}
        fpath = _safe_rel_path(loc.get("path") or payload.get("path"))
        if fpath == "unknown":
            continue
        first_party = _is_first_party_source(fpath, dispositions)
        flang = canonical_cpg_language(payload.get("language"), fpath)
        syntax = payload.get("syntax") if isinstance(payload.get("syntax"), Mapping) else {}
        cfg_blk = payload.get("cfg") if isinstance(payload.get("cfg"), Mapping) else {}
        native_type = str(payload.get("grammar_native_type") or "")
        ntype = ("function" if cfg_blk.get("function_id") or native_type in FUNCTION_NODE_TYPES.get(flang, ())
                 else str(syntax.get("category") or ""))
        if not ntype:
            ntype = native_type
        written_name = str(cfg_blk.get("function_name") or syntax.get("written_name")
                           or payload.get("name") or "")
        native = loc.get("producer_location") or {}
        source_native = (
            {key: native[key] for key in ("source_domain", "source_backing") if key in native}
            if "source_domain" in native or "source_backing" in native else None
        )
        sline = int(loc.get("start_line") or payload.get("start_line") or 1)
        eline = int(loc.get("end_line") or payload.get("end_line") or sline)
        kind: str | None = None
        value: dict[str, Any] | None = None
        if ntype in {"function", "function_definition", "function_declaration", "method_declaration"}:
            has_cfg = bool(first_party and payload.get("cfg_nodes"))
            kind = "function"
            value = {
                "function_id": str(cfg_blk.get("function_id") or ent.get("identity") or f"{fpath}:{sline}"),
                "name": written_name or "anonymous",
                "qualified_name": _qualify_symbol_name(
                    written_name or "anonymous",
                    qualified_name=cfg_blk.get("qualified_name") or payload.get("qualified_name") or syntax.get("qualified_name"),
                    scope=payload.get("scope") if isinstance(payload.get("scope"), str) else syntax.get("enclosing_scope"),
                    template_args=payload.get("template_arguments"),
                ),
                "start_line": sline,
                "end_line": eline,
                "cfg_parameters": cfg_blk.get("parameters"),
                "parameters": payload.get("parameters"),
                "signature": str(payload.get("signature") or ""),
                "location": _node_location_or_none(_source_location(loc), path=fpath, snapshot=target_snapshot),
                "evidence": _evidence(ent),
                "cfg_nodes": [cn for cn in payload.get("cfg_nodes", ()) if isinstance(cn, Mapping)] if has_cfg else [],
                "cfg_edges": [ce for ce in payload.get("cfg_edges", ()) if isinstance(ce, Mapping)] if has_cfg else [],
            }
            # In C++ a definition without a name is a declaration that the parser did not understand.
            if written_name.startswith("<anonymous@") and native_type != "function_definition":
                value["closure"] = True
            if first_party:
                yield from (str(gap) for gap in cfg_blk.get("gaps", ()))
                if cfg_blk.get("truncated"):
                    yield f"tree_sitter_cfg_partial: {fpath}:{sline}: truncated"
        elif first_party and ntype in {"call", "call_expression", "method_invocation", "invocation_expression"}:
            kind = "calls"
            value = {
                "name": written_name, "start_line": sline, "identity": ent["identity"],
                "location": _node_location_or_none(_source_location(loc), path=fpath, snapshot=target_snapshot),
            }
            if payload.get("cfg_block_id") and name_behind_call(written_name):
                value["block"] = payload["cfg_block_id"]
        elif first_party and ntype == "route_candidate":
            kind = "route_candidates"
            value = {"name": str(ent.get("name") or ""), "start_line": sline}
        bare = kind is None and source_native is None
        if bare and fpath in seen:
            continue
        seen.add(fpath)
        row = (flang, source_native, kind, value)
        yield fpath, bare, encode_record(row) if encoded else row


def _shard_bytes(run_root: Path, shard: Mapping[str, Any]) -> int:
    try:
        return os.stat(run_root / str(shard["relative_path"])).st_size
    except OSError:
        return 0


def _shard_readers(run_root: Path, shards: Sequence[Mapping[str, Any]], spill: SpillArea | None) -> int:
    """How many processes read the analysis shards; the pipeline log gets the count and the reason."""
    total = sum(_shard_bytes(run_root, shard) for shard in shards)
    if spill is None:
        reason: str | None = "there is no scratch space for several readers"
    elif len(shards) < 2:
        reason = "there are fewer than two shards"
    elif total < _PARALLEL_READ_BYTES:
        reason = f"{total >> 20} MiB of shards are read before more processes would have started"
    else:
        reason = no_reader_processes()
    if reason is not None:
        return host_sizing.one_worker("shard-readers", host_sizing.READER_PROCESSES, len(shards), reason)
    return host_sizing.workers("shard-readers", host_sizing.READER_PROCESSES, len(shards),
                               fixed=min(_SHARD_READERS, os.cpu_count() or 1))


def _extract_tree_sitter_files(
    run_root: Path,
    ts_shards: Sequence[Mapping[str, Any]],
    *,
    target_snapshot: str,
    gaps: list[str],
    dispositions: SourceDispositions | None = None,
    spill: SpillArea | None = None,
) -> Sequence[dict[str, Any]]:
    """Load only the admitted scope CFG artifacts and verified analysis shards.

    Every accepted byte is verified before this returns. With ``spill`` the result assembles one
    file at a time; without it the files are built into a list.
    """
    cfg_records = (
        _accepted_cfg(run_root, ts_shards, target_snapshot, gaps)
        if dispositions is None
        else _accepted_cfg(run_root, ts_shards, target_snapshot, gaps, dispositions)
    )
    files = _TreeSitterFiles(
        cfg_records or (), target_snapshot=target_snapshot, dispositions=dispositions,
        ast_rows=LoggedList(spill.file()) if spill is not None else [],
    )

    # 2. Enrich / fallback from accepted job_tree_sitter_ast SQLite analysis shards.
    if ts_shards:
        shard_set = ShardSet(run_root, [s for s in ts_shards if not str(s.get("shard_id", "")).startswith("tree-sitter-coverage-")])
        read = partial(_tree_sitter_ast_rows, run_root, target_snapshot=target_snapshot,
                       dispositions=dispositions, encoded=spill is not None)
        rows: Generator[str | tuple[str, bool, Any], None, None]
        workers = _shard_readers(run_root, shard_set.shards, spill)
        if spill is not None and workers > 1:
            rows = read_in_processes(read, shard_set.shards, spill, workers=workers, pool="shard-readers")
        else:
            rows = (row for shard in shard_set.shards for row in read(shard))
        with host_sizing.held(workers), closing(rows):
            for row in rows:
                if isinstance(row, str):
                    gaps.append(row)
                else:
                    files.add_ast_row(*row)

    return files if spill is not None else list(files)


def build_run_alternate_cpg(
    run_root: Path,
    *,
    run_id: str,
    target_snapshot: str,
    upstream_shards: Sequence[Mapping[str, Any]],
    graph_shards: Sequence[Mapping[str, Any]],
    settings: AlternateCpgSettings | None = None,
    dispositions: SourceDispositions | None = None,
    spill: SpillArea | None = None,
    uncompiled_files: Collection[str] = frozenset(),
    declared_entries: Sequence[DeclaredEntryPoint] = (),
    target_root: Path | None = None,
    builds_of_file: Mapping[str, int] | None = None,
) -> tuple[dict[str, Any], dict[str, str]]:
    """Harvest accepted shards from a run and synthesize the universal Alternate CPG.

    With ``spill`` the graph's nodes and edges stay in its files, so the area must outlive the use of
    the returned graph. Without it the whole graph is held in memory.
    """
    if settings is not None and not settings.enabled:
        return synthesize_alternate_cpg(
            run_id=run_id, target_snapshot=target_snapshot, settings=settings, dispositions=dispositions
        ), {}
    ts_shards = [s for s in upstream_shards if (s.get("producer") or {}).get("job") == "job_tree_sitter_ast"]
    cat_shards = [
        s
        for s in upstream_shards
        if (s.get("producer") or {}).get("job") == "job_target_catalog" and s.get("name") == "source"
    ]
    clangd_shards = [
        s for s in upstream_shards if (s.get("producer") or {}).get("job") == "job_cpp_symbol_index"
    ]
    obs_shards = [
        s
        for s in upstream_shards
        if (s.get("producer") or {}).get("job") == "job_codeql_analysis" and s.get("name") == "observations"
    ]
    prio_shards = [
        s for s in upstream_shards if (s.get("producer") or {}).get("job") == "job_review_prioritization"
    ]
    gaps: list[str] = []
    file_shas: dict[str, str] = {}
    sources: dict[str, Mapping[str, Any]] = {}
    input_file = None if spill is None else spill.file()
    symbol_decls, clangd_syms, clangd_rels, sarif_obs, routes, cql_facts, cql_rels = (
        [] if input_file is None else LoggedList(input_file) for _ in range(7)
    )
    fact_shards = [
        s
        for s in graph_shards
        if (s.get("producer") or {}).get("kind") not in {"codeql_database", "producer_neighborhood"}
    ]

    def _record_verified_sha(raw_path: Any, raw_sha: Any) -> None:
        norm_p = _safe_rel_path(raw_path)
        if norm_p == "unknown":
            return
        vsha = _verified_file_sha256(raw_sha, path=norm_p, snapshot=target_snapshot)
        if vsha is None:
            return
        if norm_p in file_shas and file_shas[norm_p] != vsha:
            raise IntegrityError(f"alternate CPG conflicting accepted source identity: {norm_p}")
        file_shas[norm_p] = vsha

    aux_graph_shards = [
        s
        for s in graph_shards
        if (s.get("producer") or {}).get("kind") in {"codeql_database", "producer_neighborhood"}
    ]
    with operation_phase("graph.read_shards"), validation_scope(run_root):
        ts_files = _extract_tree_sitter_files(
            run_root, ts_shards, target_snapshot=target_snapshot, gaps=gaps, dispositions=dispositions,
            spill=spill,
        )
        if cat_shards:
            cat_set = ShardSet(run_root, cat_shards)
            for sf in _located_entities(cat_set, kinds=("source_file",)):
                loc = sf.get("location") if isinstance(sf.get("location"), Mapping) else {}
                _record_verified_sha(
                    loc.get("path") or sf.get("name"),
                    loc.get("file_sha256") or (sf.get("payload") or {}).get("sha256"),
                )
                if loc.get("path") and loc.get("file_sha256"):
                    sources[_safe_rel_path(loc["path"])] = loc
            symbol_decls.extend(_located_entities(cat_set, kinds=("symbol",)))

        if clangd_shards:
            cl_set = ShardSet(run_root, clangd_shards)
            clangd_syms.extend(_located_entities(cl_set, kinds=("symbol",)))
            clangd_rels.extend(_relations_with_provenance(cl_set))

        if obs_shards:
            ob_set = ShardSet(run_root, obs_shards)
            seen_obs: set[str] = set()
            for obs_row in _located_entities(ob_set, kinds=("tool_observation",)):
                oid = str(obs_row.get("identity") or "")
                if oid and oid in seen_obs:
                    continue
                if oid:
                    seen_obs.add(oid)
                sarif_obs.append(obs_row)

        if prio_shards:
            pr_set = ShardSet(run_root, prio_shards)
            routes.extend(
                r
                for r in _located_entities(pr_set, kinds=("review_signal", "priority_item"))
                if _is_entrypoint_route_signal(r)
            )

        if fact_shards:
            g_set = ShardSet(run_root, fact_shards)
            cql_facts.extend(_located_entities(g_set))
            cql_rels.extend(_relations_with_provenance(g_set))

        for aux_shard in aux_graph_shards:
            with open_shard(run_root, aux_shard) as aux_db:
                for p_val, sha_val in aux_db.execute(
                    "SELECT DISTINCT path, file_sha256 FROM locations WHERE path IS NOT NULL AND file_sha256 IS NOT NULL"
                ):
                    _record_verified_sha(p_val, sha_val)

    for rows in (clangd_syms, cql_facts, symbol_decls, routes, sarif_obs):
        for row in rows:
            loc = row.get("location") or {}
            _record_verified_sha(loc.get("path"), loc.get("file_sha256"))
            if loc.get("path") and loc.get("file_sha256"):
                sources.setdefault(_safe_rel_path(loc["path"]), loc)

    def _read_source(path: str) -> bytes:
        if target_root is None:
            raise ValueError("the job has no target root")
        loc = sources[path]
        return read_source_bytes(run_root, target_root, target_snapshot=target_snapshot, path=loc["path"],
                                 sha256=loc["file_sha256"], native=source_native(loc.get("producer_location") or {}))

    def _recorded_files(files: Iterable[dict[str, Any]]) -> Iterator[dict[str, Any]]:
        # Each pass over the files parses them again, so identities are recorded on the way to synthesis.
        for file in files:
            for fn in file.get("functions", ()):
                loc = fn.get("location") or {}
                _record_verified_sha(loc.get("path") or file.get("path"), loc.get("file_sha256"))
            for call_rec in file.get("calls", ()):
                loc = call_rec.get("location") or {}
                _record_verified_sha(loc.get("path") or file.get("path"), loc.get("file_sha256"))
            for blk_rec in file.get("cfg_nodes", ()):
                if isinstance(blk_rec, Mapping):
                    _record_verified_sha(blk_rec.get("path") or file.get("path"), blk_rec.get("file_sha256"))
            yield file

    with operation_phase("graph.synthesize"):
        cpg = synthesize_alternate_cpg(
            tree_sitter_files=_recorded_files(ts_files),
            codeql_facts=cql_facts,
            codeql_relations=cql_rels,
            sarif_observations=sarif_obs,
            clangd_symbols=clangd_syms,
            clangd_relations=clangd_rels,
            symbol_declarations=symbol_decls,
            route_entrypoints=routes,
            run_id=run_id,
            target_snapshot=target_snapshot,
            settings=settings,
            consume_inputs=True,
            dispositions=dispositions,
            spill=spill,
            uncompiled_files=uncompiled_files,
            declared_entries=declared_entries,
            read_declared_source=_read_source,
            source_files=sources,
            builds_of_file=builds_of_file,
        )
    if input_file is not None:
        input_file.close()
    del ts_files, cql_facts, cql_rels, sarif_obs, clangd_syms, clangd_rels, symbol_decls, routes
    _reclaim_heap()
    cpg["gaps"] = bucket_call_site_coverage_gaps([*gaps, *cpg.get("gaps", ())])
    return cpg, file_shas


_SAFE_SEGMENT = re.compile(r"^[A-Za-z0-9_.-]+$")


def _attempt_segment(run_root: Path, unit_root: Path, attempt_id: str | None) -> str:
    candidate = attempt_id
    if not candidate:
        try:
            parts = unit_root.relative_to(run_root).parts
        except ValueError:
            parts = ()
        for idx, part in enumerate(parts[:-1]):
            if part == "attempts" and parts[idx + 1]:
                candidate = parts[idx + 1]
                break
    segment = candidate or "legacy"
    if not _SAFE_SEGMENT.fullmatch(segment):
        raise IntegrityError(f"invalid alternate CPG attempt segment: {segment!r}")
    return segment


_RETRIEVAL_CANONICAL_ENCODER = json.JSONEncoder(
    sort_keys=True, separators=(",", ":"), ensure_ascii=False,
)
# What :func:`sanitize_producer_data` keeps of a string, of a list and of an object.
_INDEXED_TEXT = 8192
_INDEXED_ITEMS = 500
_INDEXED_KEYS = 200
# JSON text escapes control characters, so these two occur in it only as separators.
_MARKED_JSON_ENCODER = json.JSONEncoder(sort_keys=True, separators=("\0", "\1"))
_MALLOC_TRIM_FN: Callable[[int], Any] | None = None
_MALLOC_TRIM_RESOLVED = False


def _reclaim_heap() -> None:
    """Run Python GC and trim glibc ptmalloc2 free pages when available."""
    global _MALLOC_TRIM_FN, _MALLOC_TRIM_RESOLVED
    gc.collect()
    if not _MALLOC_TRIM_RESOLVED:
        _MALLOC_TRIM_RESOLVED = True
        if os.name == "posix":
            try:
                import ctypes

                libc = ctypes.CDLL("libc.so.6")
                fn = libc.malloc_trim
                fn.argtypes = [ctypes.c_size_t]
                fn.restype = ctypes.c_int
                _MALLOC_TRIM_FN = fn
            except Exception:
                _MALLOC_TRIM_FN = None
    if _MALLOC_TRIM_FN is not None:
        try:
            _MALLOC_TRIM_FN(0)
        except Exception:
            pass


class _CompressedOneShotMapping(Mapping[str, Any]):
    """Zlib-backed Mapping for IndexBuilder payloads; drops compressed bytes once items() runs."""

    __slots__ = ("_z",)

    def __init__(self, data: Mapping[str, Any]) -> None:
        if data:
            raw = json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            self._z: bytes | None = zlib.compress(raw, level=1)
        else:
            self._z = b""

    def _decode(self, *, consume: bool = False) -> dict[str, Any]:
        buf = self._z
        if not buf:
            if consume:
                self._z = None
            return {}
        decoded: dict[str, Any] = json.loads(zlib.decompress(buf).decode("utf-8"))
        if consume:
            self._z = None
        return decoded

    def __bool__(self) -> bool:
        return bool(self._z)

    def __getitem__(self, key: str) -> Any:
        return self._decode()[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._decode())

    def __len__(self) -> int:
        return len(self._decode())

    def items(self):  # type: ignore[override]
        return self._decode(consume=True).items()


def _canonical_json_chunks(value: Any) -> Iterator[str]:
    """``canonical_json(value)`` in pieces; disk-backed record lists are encoded one record at a time."""

    def has_records(item: Any) -> bool:
        return isinstance(item, SortedRecords) or (type(item) is dict and any(map(has_records, item.values())))

    if isinstance(value, SortedRecords):
        separator = "["
        for record in value:
            yield separator
            yield _RETRIEVAL_CANONICAL_ENCODER.encode(record)
            separator = ","
        yield "]" if separator == "," else "[]"
    elif has_records(value):
        separator = "{"
        for key in sorted(value):
            yield f"{separator}{_RETRIEVAL_CANONICAL_ENCODER.encode(key)}:"
            yield from _canonical_json_chunks(value[key])
            separator = ","
        yield "}"
    else:
        yield from _RETRIEVAL_CANONICAL_ENCODER.iterencode(value)


def _canonical_json_sha256(value: Any) -> str:
    """Compute hashlib.sha256(canonical_json(value)).hexdigest() without materializing full bytes."""
    digest = hashlib.sha256()
    for chunk in _canonical_json_chunks(value):
        digest.update(chunk.encode("utf-8"))
    return digest.hexdigest()


def _atomic_jsonl(path: Path, lines: Iterable[bytes]) -> str:
    """Stream encoded JSONL lines atomically without overwriting conflicting existing bytes."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    descriptor, temporary = tempfile.mkstemp(prefix=f".tmp-{uuid.uuid4().hex}-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            for encoded in lines:
                digest.update(encoded)
                stream.write(encoded)
            stream.flush()
            timed_fsync(stream.fileno())
        digest_hex = digest.hexdigest()
        try:
            os.link(temporary, path)
        except FileExistsError:
            if path.is_symlink() or not path.is_file() or file_sha256(path) != digest_hex:
                raise IntegrityError(
                    f"immutable alternate CPG artifact conflicts with existing bytes: {path}"
                ) from None
        return digest_hex
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def _drain(records: Any, consume: bool) -> Iterator[Any]:
    """Iterate ``records``; a list the caller gave up is released item by item."""
    if consume and isinstance(records, list):
        for position in range(len(records)):
            item, records[position] = records[position], None
            yield item
        records.clear()
    else:
        yield from records


def _relation_group_bucket(key: str) -> str:
    """Bucket of a ``relation kind, source, target`` key: up to two digits into the source digest."""
    source = key.index("\0") + 1
    return key[:key.rindex(":", source, key.index("\0", source)) + 3]


def _first_per_key(spill: BucketSpill, file: SpillFile) -> Iterator[Any]:
    """The first record added under each key, in key order; then frees the scratch file."""
    previous: str | None = None
    for key, _handle, raw in spill.items():
        if key != previous:
            previous = key
            yield decode_record(raw)
    file.close()


def _kept_whole(encoded: str) -> bool:
    """Whether the index stores this text without cutting or redacting it."""
    return len(encoded) <= _INDEXED_TEXT and sanitize_producer_data(encoded) == encoded


def _record_payload(
    name: str, record: Any, encoded: str, label: str, gaps: _UniqueGaps | list[str], *, path_hint: str | None = None,
) -> dict[str, Any]:
    """The payload entry for ``record``, whose compact JSON with sorted keys is ``encoded``."""
    if _kept_whole(encoded):
        return {name + "_json": encoded}
    return _bounded_payload(name, record, label, gaps, path_hint=path_hint)[0]


def _bounded_payload(
    name: str, record: Any, label: str, gaps: _UniqueGaps | list[str], *, path_hint: str | None = None,
) -> tuple[dict[str, Any], bool]:
    """The payload entry for a record that does not fit as one string, and whether it lost anything."""
    # An opaque JSON string is subject to the index's string limit/redaction. Use
    # structured producer data rather than storing truncated, unparseable JSON.
    bounded = sanitize_producer_data({name: record})[name]
    limited = bounded != record
    if limited:
        site_txt = (
            f"{path_hint} ({label})"
            if path_hint and path_hint != "unknown"
            else label
        )
        gaps.append(f"alternate_cpg_projection_limited: {site_txt}")
        for item in bounded if isinstance(bounded, list) else [bounded]:
            if isinstance(item, dict) and "exact" in item:
                item["exact"] = False
    return {name: bounded}, limited


def _json_forms(record: Any) -> tuple[str, bytes]:
    """``record`` with sorted keys, encoded once: as compact JSON, and as a line of a JSONL file."""
    marked = _MARKED_JSON_ENCODER.encode(record)
    line = marked.replace("\0", ", ").replace("\1", ": ") + "\n"
    return marked.replace("\0", ",").replace("\1", ":"), line.encode("utf-8")


_ENTITY_KINDS = tuple(EntityKind)


def _node_key(node_id: str) -> bytes:
    return hashlib.blake2b(node_id.encode("utf-8"), digest_size=16).digest()


def _own_record(item: Any) -> dict[str, Any]:
    """A record to change: from the scratch file of the build, or a copy of the caller's."""
    return decode_record(item) if isinstance(item, bytes) else dict(item)


def _enriched_node(
    n: dict[str, Any], snapshot: str, shas: Mapping[str, str], cpg_settings: Mapping[str, Any], gaps: list[str],
) -> tuple[bytes, EntityKind, str, bytes]:
    """The JSONL line of a node, its kind, and the key and encoded record of its entity."""
    ekind = _NODE_ENTITY_KIND.get(str(n["node_kind"]), EntityKind.AST_NODE)
    lid = LogicalIdentity.derive(ekind, snapshot, {"cpg_node_id": str(n["node_id"])})
    n["logical_id"] = lid.value

    npath = str(n.get("path") or "unknown")
    loc_obj: SourceLocation | None = None
    if npath != "unknown":
        try:
            rel_p = normalize_relative_path(npath)
            original = n.get("location") if isinstance(n.get("location"), Mapping) else {}
            orig_sha = _verified_file_sha256(
                original.get("file_sha256"), path=rel_p, snapshot=snapshot
            )
            cat_sha = _verified_file_sha256(
                shas.get(rel_p), path=rel_p, snapshot=snapshot
            )
            if orig_sha and cat_sha and orig_sha != cat_sha:
                raise IntegrityError(f"alternate CPG conflicting source identity: {rel_p}")
            fsha = orig_sha or cat_sha
            if not fsha:
                raise ValueError("source_identity_unavailable")
            sline = max(1, int(n.get("start_line") or 1))
            eline = max(sline, int(n.get("end_line") or sline))
            location_data: dict[str, Any] = dict(
                target_snapshot=snapshot,
                path=rel_p,
                file_sha256=fsha,
                start_byte=0,
                end_byte=0,
                start_line=sline,
                end_line=eline,
                start_column=1,
                end_column=1,
                producer_location={"node_id": str(n["node_id"])},
                mapping_method="alternate-cpg-line-only",
                confidence=0.5,
                ambiguous=True,
            )
            has_byte_span = False
            if original:
                norm_orig = _source_location(original)
                osb = norm_orig.get("start_byte")
                oeb = norm_orig.get("end_byte")
                if (
                    isinstance(osb, int) and not isinstance(osb, bool)
                    and isinstance(oeb, int) and not isinstance(oeb, bool)
                    and 0 <= osb <= oeb
                ):
                    has_byte_span = oeb > osb or "start_byte" in original
                    location_data["start_byte"] = osb
                    location_data["end_byte"] = oeb
                for k in ("start_line", "end_line", "start_column", "end_column"):
                    val = norm_orig.get(k)
                    if isinstance(val, int) and not isinstance(val, bool) and val >= 1:
                        location_data[k] = val
                if isinstance(norm_orig.get("producer_location"), Mapping):
                    location_data["producer_location"] = dict(norm_orig["producer_location"])
                if isinstance(norm_orig.get("mapping_method"), str) and norm_orig["mapping_method"]:
                    location_data["mapping_method"] = norm_orig["mapping_method"]
                conf_v = norm_orig.get("confidence")
                if isinstance(conf_v, (int, float)) and not isinstance(conf_v, bool):
                    location_data["confidence"] = float(conf_v)
                if "ambiguous" in norm_orig:
                    location_data["ambiguous"] = bool(norm_orig["ambiguous"])
            loc_obj = SourceLocation(**location_data)
            if not has_byte_span:
                gaps.append(f"source_span_unavailable: {npath}:{sline}: line-only alternate projection")
        except ValueError as exc:
            loc_obj = None
            gaps.append(f"source_identity_unavailable: {npath}:{n.get('start_line')}: {exc}")

    encoded, line = _json_forms(n)
    node_payload = _record_payload("cpg_node", n, encoded, str(n["node_id"]), gaps, path_hint=npath)
    payload = {
        "schema": ALTERNATE_CPG_SCHEMA,
        "cpg_record": "cpg_node",
        "node_id": n["node_id"],
        "node_kind": n["node_kind"],
        "language": n["language"],
        "path": npath,
        "file_path": npath,
        "start_line": n["start_line"],
        "end_line": n["end_line"],
        "function_id": n.get("function_id"),
        "block_kind": n.get("block_kind"),
        "guard_polarity": n.get("guard_polarity"),
        "sink_class": n.get("sink_class"),
        "is_entrypoint": n.get("is_entrypoint", False),
        "resolution_tier": n["resolution_tier"],
        **node_payload,
        "cpg_settings": cpg_settings,
    }
    search_text = f"{n['node_kind']} {n['name']} {n.get('qualified_name', '')} {n['language']} {npath}"
    record = EntityRecord(
        identity=lid,
        native_id=str(n["node_id"]),
        name=str(n["name"]),
        text=search_text[:512],
        payload=_CompressedOneShotMapping(payload),
        location=loc_obj,
    )
    return line, ekind, lid.value, encode_record(record)


def _node_batch(
    snapshot: str, shas: Mapping[str, str], cpg_settings: Mapping[str, Any], batch: Sequence[Any],
) -> Iterator[tuple[bytes, list[tuple[bytes, int]], list[tuple[str, bytes]], list[str]]]:
    """The lines, kinds, entities and gaps of some nodes. Uses nothing else, so any process can do it."""
    lines, kinds, entities = [], [], []
    gaps: list[str] = []
    for item in batch:
        n = _own_record(item)
        line, kind, key, record = _enriched_node(n, snapshot, shas, cpg_settings, gaps)
        lines.append(line)
        kinds.append((_node_key(str(n["node_id"])), _ENTITY_KINDS.index(kind)))
        entities.append((key, record))
    yield b"".join(lines), kinds, entities, gaps


@lru_cache(maxsize=65536)
def _node_identity(kind: int, snapshot: str, node_id: str) -> str:
    return LogicalIdentity.derive(_ENTITY_KINDS[kind], snapshot, {"cpg_node_id": node_id}).value


def _edge_batch(
    snapshot: str, node_kinds: DigestTable | Mapping[bytes, int], batch: Sequence[Any],
) -> Iterator[tuple[bytes, int, dict[str, bytes]]]:
    """The lines of some edges, and the number and records of those between two known nodes, by group."""
    lines, grouped = [], []
    for item in batch:
        edge = _own_record(item)
        encoded, line = _json_forms(edge)
        lines.append(line)
        source_kind = node_kinds.get(_node_key(str(edge["source_id"])))
        target_kind = node_kinds.get(_node_key(str(edge["target_id"])))
        if source_kind is not None and target_kind is not None:
            source = _node_identity(source_kind, snapshot, str(edge["source_id"]))
            target = _node_identity(target_kind, snapshot, str(edge["target_id"]))
            rkind = _EDGE_RELATION_KIND.get(str(edge["edge_kind"]), RelationKind.FLOWS_TO)
            grouped.append((f"{rkind.value}\0{source}\0{target}", encode_record(tuple(_grouped_edge(edge, encoded)))))
    yield b"".join(lines), len(grouped), framed_records(grouped, _relation_group_bucket)


class _GroupedEdge(NamedTuple):
    """What the relation of a group needs to know of one edge, so that its JSON is seldom decoded."""

    edge_id: str
    edge_kind: Any
    tier: str
    disputed: bool
    exact: bool
    confidence: float
    path: str | None
    encoded: str
    # The same with its keys in their first order, for an edge that may lose keys to the index's limit.
    many_keys: str | None


def _grouped_edge(edge: Mapping[str, Any], encoded: str) -> _GroupedEdge:
    confidence = 1.0
    for evidence in edge.get("evidence") or ():
        if isinstance(evidence, Mapping):
            value = evidence.get("confidence")
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                confidence = min(confidence, max(0.0, float(value)))
    path = edge.get("path")
    return _GroupedEdge(
        str(edge["edge_id"]), edge["edge_kind"], str(edge["resolution_tier"]), _edge_is_disputed(edge),
        bool(edge.get("exact")), confidence, str(path) if path and path != "unknown" else None, encoded,
        json.dumps(edge, separators=(",", ":")) if encoded.count('":') > _INDEXED_KEYS else None,
    )


def _group_relation(group_key: str, records: Sequence[bytes], gaps: list[str]) -> RelationRecord:
    """The relation for all edges of one kind between two nodes."""
    kind, source, target = group_key.split("\0")
    edges = sorted((_GroupedEdge(*decode_record(raw)) for raw in records), key=lambda edge: edge.edge_id)
    disputed = any(edge.disputed for edge in edges)
    confidence = min(1.0, *(edge.confidence for edge in edges))
    limited = False
    encoded = ""
    if sum(len(edge.encoded) + 1 for edge in edges) + 1 <= _INDEXED_TEXT:
        encoded = "[" + ",".join(edge.encoded for edge in edges) + "]"
    if encoded and _kept_whole(encoded):
        edge_payload: dict[str, Any] = {"cpg_edges_json": encoded}
    else:
        # The index keeps the first items of a list; one more is enough to see that some are left out.
        shown = [json.loads(edge.many_keys or edge.encoded) for edge in edges[:_INDEXED_ITEMS + 1]]
        edge_payload, limited = _bounded_payload(
            "cpg_edges", shown, f"{source}->{target}", gaps,
            path_hint=next((edge.path for edge in edges if edge.path is not None), None))
    exact = not limited and not disputed and all(edge.exact for edge in edges)
    payload: dict[str, Any] = {
        "schema": ALTERNATE_CPG_SCHEMA,
        "cpg_edge_kind": edges[0].edge_kind,
        "resolution_tier": min((edge.tier for edge in edges), key=lambda tier: _TIER_RANK.get(tier, 9)),
        **edge_payload,
    }
    if disputed:
        payload["disputed"] = True
    if exact:
        most, ambiguity = 0.95, None
    elif disputed:
        most = 0.50
        ambiguity = "disputed_call_evidence: conflicting producer targets or cross-check disagreement; context only"
    else:
        most, ambiguity = 0.70, "alternate_context_only: inexact, disputed, or unverified projection"
    return RelationRecord(
        kind=RelationKind(kind),
        source_id=source,
        target_id=target,
        exact=exact,
        confidence=min(most, confidence),
        ambiguity=ambiguity,
        payload=_CompressedOneShotMapping(payload),
    )


def _group_batch(batch: Sequence[tuple[str, Sequence[bytes]]]) -> Iterator[tuple[list[tuple[str, bytes]], list[str]]]:
    """The identities, encoded relations and gaps of some groups of edges."""
    relations = []
    gaps: list[str] = []
    for group_key, records in batch:
        relation = _group_relation(group_key, records, gaps)
        relations.append((relation.relation_id, encode_record(relation)))
    yield relations, gaps


def _group_batches(entries: Iterable[tuple[str, int, bytes]]) -> Iterator[list[tuple[str, list[bytes]]]]:
    """Whole groups, in lists that end by the number and size of their edges: groups are very uneven."""
    batch: list[tuple[str, list[bytes]]] = []
    count = held = 0
    for group_key, group in groupby(entries, key=lambda entry: entry[0]):
        records = [raw for _key, _handle, raw in group]
        batch.append((group_key, records))
        count += len(records)
        held += sum(map(len, records))
        if count >= _EDGE_BATCH or held >= _BATCH_BYTES:
            yield batch
            batch, count, held = [], 0, 0
    if batch:
        yield batch


def _raw_records(records: Any, consume: bool) -> Iterator[Any]:
    """Like :func:`_drain`, but records of the scratch file stay encoded."""
    if isinstance(records, SortedRecords):
        return (raw for _key, _handle, raw in records.raw_items())
    return _drain(records, consume)


def _record_writers(pool: str, count: int, on_disk: bool, enough: int, batch: int) -> int:
    """How many processes prepare the records; the pipeline log gets the count and the reason."""
    batches = -(-count // batch)
    if not on_disk:
        reason: str | None = "the graph is held in memory"
    elif count < enough:
        reason = f"{count} records are written before more processes would have started"
    else:
        reason = no_reader_processes()
    if reason is not None:
        return host_sizing.one_worker(pool, host_sizing.READER_PROCESSES, batches, reason)
    return host_sizing.workers(pool, host_sizing.READER_PROCESSES, batches,
                               fixed=min(_SHARD_READERS, os.cpu_count() or 1))


def _batches(items: Iterable[Any], most: int) -> Iterator[list[Any]]:
    """The items in lists of ``most``, or fewer when their encoded records are large."""
    batch: list[Any] = []
    held = 0
    for item in items:
        batch.append(item)
        held += len(item) if isinstance(item, bytes) else 0
        if len(batch) >= most or held >= _BATCH_BYTES:
            yield batch
            batch, held = [], 0
    if batch:
        yield batch


def _in_batches(
    pool: str, work: Callable[[Any], Iterable[Any]], batches: Iterable[Any], area: SpillArea, workers: int,
    inherited: Iterable[SpillFile] = (),
) -> Generator[Any, None, None]:
    """The results of ``work`` for each batch, in the order of the batches."""
    with host_sizing.held(workers):
        if workers > 1:
            yield from read_in_processes(work, batches, area, workers=workers, pool=pool, inherited=inherited)
        else:
            yield from itertools.chain.from_iterable(map(work, batches))


def publish_alternate_cpg(
    run_root: Path,
    unit_root: Path,
    cpg: Mapping[str, Any],
    *,
    job_id: str,
    unit_id: str,
    file_shas: Mapping[str, str] | None = None,
    attempt_id: str | None = None,
    consume_cpg: bool = False,
    cpg_dir: Path | None = None,
    shard_dir: Path | None = None,
    summary_path: Path | None = None,
) -> tuple[dict[str, Any], IndexIdentity]:
    """Write portable Alternate CPG JSONL/JSON artifacts and the indexed SQLite shard."""
    if not _SAFE_SEGMENT.fullmatch(job_id):
        raise IntegrityError(f"invalid alternate CPG job segment: {job_id!r}")
    attempt_seg = _attempt_segment(run_root, unit_root, attempt_id)
    snapshot = str(cpg.get("target_snapshot") or "").strip() or ("0" * 64)
    shas: Mapping[str, str] = file_shas if file_shas is not None else {}
    synthesis_gaps = list(cpg.get("gaps", ()))
    gaps = _UniqueGaps()
    with operation_phase("graph.fingerprint"):
        fingerprint = _canonical_json_sha256({
            "schema": INDEX_SCHEMA, "index": "analysis", "shard_id": ALTERNATE_CPG_SHARD_ID,
            "graph": {key: value for key, value in cpg.items() if key not in _NOT_PUBLISHED},
            "file_shas": shas if type(shas) is dict else dict(shas),
        })

    run_id_val = str(cpg.get("run_id") or "offline")
    languages_val = list(cpg.get("languages", ()))
    max_hops_val = int(cpg.get("max_hops") or 10)
    counts_val = dict(cpg.get("counts", {}))
    resolution_breakdown_val = dict(cpg.get("resolution_breakdown", {}))
    max_slice_depth_val = int(cpg.get("max_slice_depth", 8))
    traversal_val = dict(cpg.get("traversal", {}))
    cpg_settings = {
        "max_slice_depth": max_slice_depth_val,
        "max_hops": max_hops_val,
    }

    out_dir = (cpg_dir / fingerprint) if cpg_dir is not None else (unit_root / "alternate-cpg" / fingerprint)
    out_dir.mkdir(parents=True, exist_ok=True)
    nodes_path = out_dir / "cpg-nodes.jsonl"
    edges_path = out_dir / "cpg-edges.jsonl"
    paths_path = out_dir / "cpg-paths.jsonl"
    resolved_shard_dir = shard_dir if shard_dir is not None else (
        run_root / "jobs" / job_id / "default" / attempt_seg / "out" / "alternate_cpg_index")
    resolved_shard_dir.mkdir(parents=True, exist_ok=True)
    shard_path = resolved_shard_dir / f"{fingerprint}.sqlite"
    can_consume = consume_cpg and isinstance(cpg, MutableMapping)
    # Entities, grouped edges and relations are sorted on disk: a large target has more of them than
    # fit in memory, and handing them to the shard writer in key order keeps its inserts sequential.
    scratch = SpillArea(resolved_shard_dir)
    entity_file, group_file, relation_file, kind_file = (scratch.file() for _ in range(4))
    entities = BucketSpill(entity_file)
    edge_groups = BucketSpill(group_file, _relation_group_bucket)
    relations = BucketSpill(relation_file)

    node_kinds: dict[bytes, int] = {}

    nodes_list: Any = cpg.pop("nodes", []) if can_consume else cpg.get("nodes", ())

    def _node_lines() -> Generator[bytes, None, None]:
        work = partial(_node_batch, snapshot, dict(shas), cpg_settings)
        workers = _record_writers(
            "node-records", len(nodes_list), isinstance(nodes_list, SortedRecords), _PARALLEL_NODES, _NODE_BATCH)
        batches = _batches(_raw_records(nodes_list, can_consume), _NODE_BATCH)
        for lines, kinds, records, found in _in_batches("node-records", work, batches, scratch, workers):
            node_kinds.update(kinds)
            for key, record in records:
                entities.add_raw(key, record)
            for gap in found:
                gaps.append(gap)
            yield lines

    def _publish_lines(path: Path, lines: Generator[bytes, None, None]) -> None:
        with closing(lines):  # Ends the processes behind it, also after an error.
            remember_digest(run_root, path, _atomic_jsonl(path, lines))

    with operation_phase("graph.node_records"):
        _publish_lines(nodes_path, _node_lines())
    nodes_list = None
    if consume_cpg and isinstance(file_shas, MutableMapping):
        file_shas.clear()
    shas = {}
    if can_consume:
        _reclaim_heap()

    # Group edges by (RelationKind, src_logical, dst_logical) so RelationRecord.relation_id never collides.
    edges_list: Any = cpg.pop("edges", []) if can_consume else cpg.get("edges", ())

    edges_on_disk = isinstance(edges_list, SortedRecords)
    grouped_edges = 0

    def _edge_lines() -> Generator[bytes, None, None]:
        nonlocal grouped_edges
        workers = _record_writers("edge-records", len(edges_list), edges_on_disk, _PARALLEL_EDGES, _EDGE_BATCH)
        batches = _batches(_raw_records(edges_list, can_consume), _EDGE_BATCH)
        # This process only passes the edges on: decoding them here would keep the others waiting.
        kinds: Any = node_kinds
        if workers > 1:
            kinds = DigestTable(kind_file, node_kinds)
            node_kinds.clear()
        for lines, count, grouped in _in_batches(
                "edge-records", partial(_edge_batch, snapshot, kinds), batches, scratch, workers, (kind_file,)):
            edge_groups.add_framed(grouped)
            grouped_edges += count
            yield lines

    with operation_phase("graph.edge_records"):
        _publish_lines(edges_path, _edge_lines())
    edges_list = None
    _node_identity.cache_clear()
    node_kinds.clear()
    kind_file.close()
    if can_consume:
        _reclaim_heap()

    with operation_phase("graph.edge_groups"):
        workers = _record_writers("edge-groups", grouped_edges, edges_on_disk, _PARALLEL_GROUPED_EDGES, _EDGE_BATCH)
        batches = _group_batches(edge_groups.items())
        with closing(_in_batches("edge-groups", _group_batch, batches, scratch, workers)) as results:
            for prepared, found in results:
                for key, record in prepared:
                    relations.add_raw(key, record)
                for gap in found:
                    gaps.append(gap)
        group_file.close()

    paths_list: Any = cpg.pop("paths", []) if can_consume else cpg.get("paths", ())

    def _path_lines() -> Generator[bytes, None, None]:
        for raw_p in _drain(paths_list, can_consume):
            prec = raw_p if (can_consume and type(raw_p) is dict) else dict(raw_p)
            plid = LogicalIdentity.derive(
                EntityKind.DATAFLOW_PATH, snapshot, {"cpg_path_id": str(prec["path_id"])}
            )
            path_ph = str(prec.get("source_path") or ((prec.get("hops") or [{}])[0].get("path") if prec.get("hops") else "") or "") or None
            encoded, line = _json_forms(prec)
            path_payload = _record_payload("cpg_path", prec, encoded, str(prec["path_id"]), gaps, path_hint=path_ph)
            full_path_payload: Mapping[str, Any] = {
                "schema": ALTERNATE_CPG_SCHEMA,
                "cpg_record": "cpg_path",
                "path_id": prec["path_id"],
                "hop_count": prec["hop_count"],
                "resolution_tier": prec["resolution_tier"],
                "entrypoint_linked": prec["entrypoint_linked"],
                "sink_class": prec.get("sink_class"),
                **path_payload,
            }
            entities.add(plid.value, EntityRecord(
                identity=plid,
                native_id=str(prec["path_id"]),
                name=f"{prec.get('source_name', '')}->{prec.get('sink_name', '')}",
                text=f"cpg_path {prec.get('source_name', '')} {prec.get('sink_name', '')} {prec.get('sink_class') or ''}",
                payload=_CompressedOneShotMapping(full_path_payload),
                location=None,
            ))
            yield line

    with operation_phase("graph.path_records"):
        _publish_lines(paths_path, _path_lines())
    paths_list = None
    if can_consume:
        cpg.clear()
        _reclaim_heap()

    gaps_tuple = tuple(bucket_call_site_coverage_gaps([*synthesis_gaps, *gaps]))
    gaps.clear()
    builder = IndexBuilder(
        shard_path,
        name="analysis",
        fingerprint=fingerprint,
        target_snapshot=snapshot,
        shard_id=ALTERNATE_CPG_SHARD_ID,
    )
    builder.add_sorted_records(_first_per_key(entities, entity_file), _first_per_key(relations, relation_file))
    builder.add_coverage("alternate_cpg", "partial" if gaps_tuple else "complete", "; ".join(gaps_tuple) or None)
    shard_sha = builder.build()
    scratch.close()
    if can_consume:
        _reclaim_heap()
    remember_digest(run_root, shard_path, shard_sha)

    shard_identity = IndexIdentity(
        "analysis",
        INDEX_SCHEMA,
        shard_sha,
        fingerprint,
        shard_path.relative_to(run_root).as_posix(),
        {
            "job": job_id,
            "unit": unit_id,
            "kind": "alternate_cpg",
            "schema": ALTERNATE_CPG_SCHEMA,
        },
        gaps_tuple,
        ALTERNATE_CPG_SHARD_ID,
    )

    summary_doc = {
        "schema": ALTERNATE_CPG_SCHEMA,
        "record_type": "alternate_cpg_summary",
        "run_id": run_id_val,
        "target_snapshot": snapshot,
        "languages": languages_val,
        "max_hops": max_hops_val,
        "counts": counts_val,
        "resolution_breakdown": resolution_breakdown_val,
        "gaps": list(gaps_tuple),
        "max_slice_depth": max_slice_depth_val,
        "traversal": traversal_val,
        "artifacts": {
            "nodes": nodes_path.relative_to(run_root).as_posix(),
            "edges": edges_path.relative_to(run_root).as_posix(),
            "paths": paths_path.relative_to(run_root).as_posix(),
            "shard": shard_path.relative_to(run_root).as_posix(),
        },
    }
    resolved_summary = summary_path if summary_path is not None else (unit_root / "alternate-cpg-summary.json")
    resolved_summary.parent.mkdir(parents=True, exist_ok=True)
    atomic_json(resolved_summary, summary_doc)
    return summary_doc, shard_identity


def read_cpg_settings(database: sqlite3.Connection) -> dict[str, int]:
    """The graph settings stored with the first record that carries them."""
    row = database.execute(
        "SELECT json_extract(payload_json, '$.cpg_settings') FROM entities "
        "WHERE json_type(payload_json, '$.cpg_settings')='object' LIMIT 1"
    ).fetchone()
    return {key: int(value) for key, value in json.loads(row[0]).items()} if row and row[0] else {}


def _cpg_rows(database: sqlite3.Connection, table: str, key: str, select: str, only: Iterable[str] | None,
              check_deadline: Callable[[], None] | None) -> Iterator[Any]:
    if only is None:
        page = f"(SELECT {key}, payload_json FROM {table} WHERE {key} > ? ORDER BY {key} LIMIT 500)"
        after = ""
        while rows := read_packed(database, f"{key}, {select}", page, (after,)):
            if check_deadline:
                check_deadline()
            yield from rows
            after = max(row[0] for row in rows)
        return
    chosen = sorted(set(only))
    for at in range(0, len(chosen), 500):
        if check_deadline:
            check_deadline()
        yield from read_packed(database, f"{key}, {select}", f"{table} WHERE {key} IN (SELECT value FROM json_each(?))",
                               (json.dumps(chosen[at:at + 500]),))


def iter_cpg_records(database: sqlite3.Connection, settings: dict[str, int], *,
                     only: Iterable[str] | None = None,
                     check_deadline: Callable[[], None] | None = None) -> Iterator[tuple[str, str, dict[str, Any]]]:
    """``(entity ID, "cpg_node" or "cpg_path", record)`` from a published shard, one at a time."""
    select = (
        "json_extract(payload_json, '$.cpg_node_json') || '', "
        "json_extract(payload_json, '$.cpg_path_json') || '', "
        "CASE WHEN json_type(payload_json, '$.cpg_node')='object' "
        "OR json_type(payload_json, '$.cpg_path')='object' "
        "THEN payload_json ELSE NULL END"
    )
    for row in _cpg_rows(database, "entities", "identity", select, only, check_deadline):
        ident, node_j, path_j, fallback_p = row[0], row[1], row[2], row[3]
        if isinstance(node_j, str):
            node = json.loads(node_j)
            node.setdefault("logical_id", ident)
            yield ident, "cpg_node", node
        elif isinstance(path_j, str):
            yield ident, "cpg_path", json.loads(path_j)
        elif fallback_p is not None:
            pl = json.loads(fallback_p)
            rec_t = pl.get("cpg_record")
            if rec_t == "cpg_node" and isinstance(pl.get("cpg_node"), Mapping):
                node = dict(pl["cpg_node"])
                node.setdefault("logical_id", ident)
                for key, value in (pl.get("cpg_settings") or {}).items():
                    settings[key] = min(settings.get(key, int(value)), int(value))
                yield ident, "cpg_node", node
            elif rec_t == "cpg_path" and isinstance(pl.get("cpg_path"), Mapping):
                yield ident, "cpg_path", dict(pl["cpg_path"])


def iter_cpg_edges(database: sqlite3.Connection, *, only: Iterable[str] | None = None,
                   check_deadline: Callable[[], None] | None = None) -> Iterator[tuple[str, int, dict[str, Any]]]:
    """``(relation ID, position in that relation, edge)`` from a published shard, one at a time."""
    select = (
        "COALESCE("
        "json_extract(payload_json, '$.cpg_edges_json'), "
        "json_extract(payload_json, '$.cpg_edges')) || ''"
    )
    for row in _cpg_rows(database, "relations", "relation_id", select, only, check_deadline):
        records = json.loads(row[1]) if row[1] else None
        if not isinstance(records, list):
            continue
        for position, edge in enumerate(records):
            edge.setdefault("exact", False)
            edge.setdefault("evidence", [])
            yield row[0], position, edge


def load_cpg_from_sqlite(database: sqlite3.Connection, *,
                         check_deadline: Callable[[], None] | None = None) -> dict[str, Any]:
    """Reconstruct the whole Alternate CPG graph from an opened ``alternate-cpg`` SQLite shard.

    A C++ graph takes minutes and gigabytes this way. Lookups read ``appsec_review.retrieval.cpg_index``.
    """
    settings = read_cpg_settings(database)
    records: dict[str, list[dict[str, Any]]] = {"cpg_node": [], "cpg_path": []}
    for _identity, record_type, record in iter_cpg_records(database, settings, check_deadline=check_deadline):
        records[record_type].append(record)
    edges = [edge for _relation, _position, edge in iter_cpg_edges(database, check_deadline=check_deadline)]
    return {
        "schema": ALTERNATE_CPG_SCHEMA,
        "nodes": sorted(records["cpg_node"], key=lambda n: n["node_id"]),
        "edges": sorted(edges, key=lambda e: e["edge_id"]),
        "paths": sorted(records["cpg_path"], key=lambda p: p["path_id"]),
        **settings,
    }

from .syntactic_models import (  # noqa: E402
    METHOD_SYNTACTIC_MODEL,
    SYNTACTIC_MODELS_RULE,
    SyntacticModelResult,
    extract_file_model_facts,
    supplement_scope_graph_facts,
)
