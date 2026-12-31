"""Transport-independent, run-pinned retrieval semantics."""

from __future__ import annotations

from collections import Counter, OrderedDict
from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass, field, replace
import base64
from contextvars import ContextVar, Token
import hashlib
import hmac
from itertools import count
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import stat as stat_mod
import sys
import threading
from threading import RLock
from types import MappingProxyType
import time
import uuid
import weakref
from typing import TYPE_CHECKING, Any, Callable, Iterable, Iterator, Mapping, Sequence

from appsec_review.interchange import decode_handoff
from appsec_review.identifiable_data import privacy_tag
from appsec_review.machine_faults import raise_machine_fault
from appsec_review.observability import PipelineLog
from appsec_review.fault_context import activity, fault_scope, inventory_sample
from appsec_review.observability.inventory import inventory_call, phase, shard_done
from appsec_review.observability.spans import count_work
from appsec_review.retrieval import dfd_controls
from appsec_review.retrieval.boundary_members import BOUNDARY_SCHEMA, boundary_members, member_sql
from appsec_review.retrieval._query_work import (
    _QUERY, CursorError, RequestError, _QueryWork, connect_shard, read_packed,
)
from appsec_review.retrieval.index import (
    INDEX_NAMES, MANIFEST_SCHEMA, IndexIdentity, IndexSelection, SelectedShardFacts, load_verified_manifest, write_manifest,
)
from appsec_review.retrieval.interfaces import ArtifactQueryRequest
from appsec_review.retrieval.model import (
    EntityKind, LogicalIdentity, RelationKind, canonical_json, normalize_relative_path,
    sanitize_producer_data,
)
from appsec_review.retrieval.precomputed import FACT_SCHEMA, QUERY_SETS
from appsec_review.retrieval.privacy import assignment_metadata
from appsec_review.retrieval.router import (
    BoundedQueryCache,
    BuildSecurityShardIndex,
    CachedBatchResolveEntry,
    CachedQueryEntry,
    ShardRouter,
    bound_envelope_coverage_gaps,
    deep_clone_json,
    identity_kind,
    make_cached_batch_entry,
    make_cached_query_entry,
    summarize_shard_coverage_gaps,
)
from appsec_review.retrieval.shard_counts import shard_counts
from appsec_review.retrieval.source_text import SourceEncodingError, decode_source_text
from appsec_review.review.context_rows import OwnLines, distance
from appsec_review.stall import work_finished
from appsec_review.storage import RunStore, file_sha256
from appsec_review.storage.whole_file import read_file_text

if TYPE_CHECKING:  # pragma: no cover - graph.contract imports retrieval.model, so it is loaded lazily
    from appsec_review.graph.contract import GraphSettings


RESPONSE_SCHEMA = "appsec-review/retrieval-response/1"
_RUN_ID = re.compile(r"^\d{4}-\d{2}-\d{2}-\d{4}$")
_WORD = re.compile(r"[\w.$:/@+-]+", re.UNICODE)
_LOGICAL_IDENTITY_RE = re.compile(r"^asr:([a-z][a-z0-9_]*):([0-9a-f]{64})$")
MAX_POOLED_SHARDS_PER_THREAD = 16
OPEN_LIMIT_S = 24 * 3600.0  # For reading or hashing whole shards of tens of GB on a busy disk.
_MAPPED_SHARD_BYTES = 0x7FFF0000  # The most SQLite maps of one file.
_EAGER_ROUTE_CACHE_MAX_ROWS = 4_096
_ACTIVE_MCP: ContextVar[Mapping[str, str] | None] = ContextVar("active_appsec_mcp", default=None)
_CALLER: ContextVar[Mapping[str, Any]] = ContextVar("appsec_retrieval_caller", default=MappingProxyType({}))
# How long the request a worker process is answering waited for that worker.
_WORKER_WAIT_MS: ContextVar[int | None] = ContextVar("appsec_retrieval_worker_wait_ms", default=None)
_DEFAULT_SQLITE_CONNECT = sqlite3.connect
_ACTIVE_THREAD_CORES = threading.local()


def _register_thread_active_core(core: "RetrievalCore") -> None:
    refs: set[weakref.ReferenceType["RetrievalCore"]] | None = getattr(
        _ACTIVE_THREAD_CORES, "cores", None
    )
    if refs is None:
        refs = set()
        _ACTIVE_THREAD_CORES.cores = refs
    elif len(refs) > 64:
        refs.difference_update({ref for ref in list(refs) if ref() is None})
    refs.add(weakref.ref(core))


def close_current_thread_retrieval_pools() -> None:
    """Close all thread-local SQLite shard pools opened by the current thread across active cores."""
    refs: set[weakref.ReferenceType["RetrievalCore"]] | None = getattr(
        _ACTIVE_THREAD_CORES, "cores", None
    )
    if not refs:
        return
    pending = list(refs)
    refs.clear()
    for ref in pending:
        core = ref()
        if core is not None:
            core._close_current_thread_pool()

_KIND_PREFERRED_INDEXES: Mapping[str, tuple[str, ...]] = MappingProxyType({
    "source_file": ("source", "build_security", "analysis", "inventory"),
    **dict.fromkeys(
        (
            "symbol",
            "sink_site",
            "entry_point",
            "dataflow_path",
            "call_site",
            "guard_fact",
            "range_fact",
            "flow_summary",
        ),
        ("graph", "compiled", "source", "analysis"),
    ),
    "ast_node": ("analysis", "graph"),
    "ir_entity": ("compiled", "analysis", "graph"),
    **dict.fromkeys(
        ("component", "build_unit", "dependency"),
        ("source", "inventory", "artifacts"),
    ),
    **dict.fromkeys(
        ("build_action", "compile_unit"),
        ("build_security", "compiled", "artifacts"),
    ),
    **dict.fromkeys(
        ("executable", "library", "object_file", "build_artifact", "evidence_artifact"),
        ("build_security", "artifacts", "compiled"),
    ),
    **dict.fromkeys(
        ("binary_function", "binary_call_site", "binary_import", "binary_string"),
        ("binary", "build_security"),
    ),
    "precomputed_fact": ("precomputed",),
    "tag_assignment": ("precomputed", "observations", "analysis"),
    "tool_observation": ("observations", "build_security", "evidence"),
    **dict.fromkeys(("document", "document_section"), ("documents", "source")),
})


def _preferred_indexes_for_kind(kind: str) -> tuple[str, ...]:
    if not isinstance(kind, str):
        return ()
    return _KIND_PREFERRED_INDEXES.get(kind, ())


def preferred_indexes_for_identity(identity: str) -> tuple[str, ...]:
    """Return preferred index families for a canonical ``asr:<kind>:<64hex>`` identity."""
    if not isinstance(identity, str):
        return ()
    match = _LOGICAL_IDENTITY_RE.fullmatch(identity)
    if match is None:
        return ()
    return _preferred_indexes_for_kind(match.group(1))


_EXCERPT_INDEX_HINTS: Mapping[str, tuple[str, ...]] = MappingProxyType({
    "source_file": ("source",),
    "source_span": ("source", "tags", "analysis"),
    "ast_node": ("analysis",),
    "symbol": ("graph", "analysis", "compiled"),
    **dict.fromkeys(
        ("call_site", "sink_site", "entry_point", "dataflow_path", "guard_fact", "range_fact", "flow_summary", "codeql_database"),
        ("graph",),
    ),
    "ir_entity": ("compiled", "analysis", "graph"),
    "tool_observation": ("observations", "build_security", "evidence"),
    **dict.fromkeys(("document", "document_section", "document_record"), ("documents", "source")),
    **dict.fromkeys(("change_context_signal", "change", "history_signal"), ("history", "precomputed")),
    "precomputed_fact": ("precomputed",),
    "tag_assignment": ("tags", "precomputed"),
    **dict.fromkeys(("compile_unit", "build_action"), ("build_security", "build", "compiled")),
    **dict.fromkeys(("executable", "library", "object_file", "build_artifact"), ("artifacts", "build_security", "build")),
    **dict.fromkeys(("binary_function", "binary_call_site", "binary_import", "binary_string"), ("build_security", "binary")),
    "evidence_artifact": ("observations", "artifacts", "evidence"),
    **dict.fromkeys(("priority_item", "hotspot"), ("priority",)),
    **dict.fromkeys(("component", "project"), ("components", "source", "inventory")),
})

_THIRD_PARTY_PATH_SEGMENTS: frozenset[str] = frozenset({
    "third_party", "third-party", "thirdparty", "3rdparty",
    "vendor", "vendors", "vendored", "external", "externals", "extern",
    "node_modules", "bower_components",
})

_SEARCH_PATH_TIER_SQL = (
    "CASE WHEN json_extract(e.payload_json, '$.disposition') = 'THIRD_PARTY' THEN 1 "
    "WHEN l.path IS NOT NULL AND ("
    + " OR ".join(f"lower(l.path) LIKE '{segment}/%' OR lower(l.path) LIKE '%/{segment}/%'" for segment in (
        "third_party", "third-party", "thirdparty", "3rdparty", "vendor", "vendors", "vendored", "external",
        "externals", "extern", "node_modules", "bower_components"))
    + ") THEN 1 ELSE 0 END"
)
_SEARCH_RANKED_BATCH = 200


def _is_third_party_search_entity(entity: Mapping[str, Any]) -> bool:
    payload = entity.get("payload")
    if isinstance(payload, Mapping) and str(payload.get("disposition") or "").upper() == "THIRD_PARTY":
        return True
    loc = entity.get("location")
    path_str = loc.get("path") if isinstance(loc, Mapping) else None
    if not isinstance(path_str, str) or not path_str:
        name_str = entity.get("name")
        path_str = name_str if isinstance(name_str, str) and "/" in name_str else ""
    if not path_str:
        return False
    parts = [seg.lower() for seg in path_str.replace("\\", "/").split("/") if seg]
    return any(seg in _THIRD_PARTY_PATH_SEGMENTS for seg in (parts[:-1] or parts))


@contextmanager
def retrieval_caller(*, job_id: str, caller_kind: str, cell_id: str | None = None,
                     role: str | None = None, turn: int | None = None, if_unset: bool = False) -> Iterator[None]:
    """Application-only audit context; omitted cell coordinates inherit the enclosing coordinates."""
    current = _CALLER.get()
    if if_unset and (current or _ACTIVE_MCP.get() is not None):
        yield
        return
    coordinates = {key: value for key, value in (("cell_id", cell_id), ("role", role), ("turn", turn))
                   if value is not None}
    token = _CALLER.set({**current, **coordinates, "job_id": job_id, "caller_kind": caller_kind})
    try:
        yield
    finally:
        _CALLER.reset(token)


def active_caller() -> Mapping[str, Any]:
    """The caller set by ``retrieval_caller``, or an empty mapping."""
    return _CALLER.get()


@dataclass(frozen=True, slots=True)
class RetrievalLimits:
    max_results: int = 100
    max_response_bytes: int | None = None
    max_depth: int = 8
    timeout_ms: int = 2_000
    max_excerpt_bytes: int | None = None
    debug_lookup_seconds: int | None = None  # debug symbol layouts of one package (debug_symbols/inlining.py)


class RetrievalGap(RuntimeError):
    """A truthful unavailability result, not evidence of an empty target."""


class RetrievalIntegrityError(ValueError):
    """An accepted pointer, manifest, or shard failed an integrity or isolation check.

    It subclasses ``ValueError`` for existing callers; review code treats it as a framework-integrity
    failure, never as a tool gap.
    """


class ShardGroup(tuple):
    """Tuple of accepted shards with mapping compatibility for a single legacy shard."""

    def __getitem__(self, key):
        if isinstance(key, str):
            if len(self) != 1:
                raise TypeError("a logical index with multiple shards has no single mapping value")
            return tuple.__getitem__(self, 0)[key]
        return tuple.__getitem__(self, key)


class _IndexGroups(dict[str, ShardGroup]):
    """Observe the full candidate group at selection, before routing, producer filters or paging."""

    def __getitem__(self, name):
        group = super().__getitem__(name)
        work = _QUERY.get()
        if work is not None and work.indexes == self:
            work.consider(name)
        return group

    def get(self, name, default=None):
        return self[name] if name in self else default


def _artifact_in_handoff(handoff: Mapping[str, Any], path: str, sha256: str) -> bool:
    return any(item.get("path") == path and item.get("sha256") == sha256 for item in handoff.get("artifacts", []))


def _resolve_immutable_accepted_manifest(
    run_root: Path,
    *,
    include_document_navigation: bool = True,
) -> tuple[Path, str] | None:
    from appsec_review.jobs.artifacts import REVIEW_INDEX_MANIFEST
    from appsec_review.runtime.artifacts import completed_instances, resolve_artifact_inputs
    from appsec_review.storage.validation import observed_digest

    if include_document_navigation:
        for _inst, cur_dir, _st in completed_instances(run_root, "job_document_issue_analysis"):
            doc_nav_manifest = (
                cur_dir / "out" / "document_navigation" / "retrieval-manifest.json"
            ).resolve()
            if not doc_nav_manifest.is_file():
                continue
            if run_root not in doc_nav_manifest.parents:
                raise RetrievalIntegrityError("accepted index manifest escapes run")
            try:
                doc = json.loads(doc_nav_manifest.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise_machine_fault(exc)
                continue
            if isinstance(doc, Mapping) and doc.get("schema") == MANIFEST_SCHEMA:
                return doc_nav_manifest, observed_digest(run_root, doc_nav_manifest)

    resolved = (
        resolve_artifact_inputs(run_root, REVIEW_INDEX_MANIFEST)
        if completed_instances(run_root, REVIEW_INDEX_MANIFEST.job)
        else []
    )
    for item in resolved:
        if item.path.is_file() and item.path.suffix == ".json":
            manifest_path = item.path.resolve()
            if run_root not in manifest_path.parents:
                raise RetrievalIntegrityError("accepted index manifest escapes run")
            return manifest_path, observed_digest(run_root, manifest_path)
    return None


def resolve_accepted_manifest(run_root: Path) -> tuple[Path, str]:
    from appsec_review.storage.validation import verified_digest

    run_root = Path(run_root).resolve()
    immutable = _resolve_immutable_accepted_manifest(run_root, include_document_navigation=True)
    if immutable is not None:
        return immutable

    pointer_path = run_root / "data" / "indices" / "accepted.json"
    if not pointer_path.is_file():
        raise RetrievalGap("accepted index manifest is unavailable")
    pointer = json.loads(pointer_path.read_text(encoding="utf-8"))
    if pointer.get("schema") != "appsec-review/accepted-index-set/1":
        raise RetrievalGap("accepted index pointer schema is unsupported")
    if pointer.get("run_id") != run_root.name:
        raise RetrievalIntegrityError("accepted index pointer run isolation mismatch")
    manifest_path = (run_root / str(pointer.get("manifest_path", ""))).resolve()
    if run_root not in manifest_path.parents or not manifest_path.is_file():
        raise RetrievalIntegrityError("accepted index pointer escapes run")
    manifest_sha = str(pointer.get("manifest_sha256", ""))
    try:
        if verified_digest(run_root, manifest_path, manifest_sha) != manifest_sha:
            raise RetrievalIntegrityError("accepted manifest integrity mismatch")
    except ValueError as exc:
        raise RetrievalIntegrityError("accepted manifest integrity mismatch") from exc
    return manifest_path, manifest_sha


def _instance_manifest_roots(
    run_root: Path,
    upstream_jobs: Iterable[str],
    seen: frozenset[str] = frozenset(),
    resolved_cache: dict[str, dict[tuple[str, str], Path]] | None = None,
) -> dict[tuple[str, str], Path]:
    from appsec_review.runtime.artifacts import completed_instances
    from appsec_review.runtime.registry import builtin_registry

    resolved_cache = {} if resolved_cache is None else resolved_cache
    registry = builtin_registry()
    known = set(registry.job_ids())
    roots: dict[tuple[str, str], Path] = {}
    for job_id in sorted(set(upstream_jobs)):
        if job_id in seen:
            continue
        if job_id in resolved_cache:
            roots.update(resolved_cache[job_id])
            continue
        manifests: dict[tuple[str, str], Path] = {}
        for _inst, current_dir, _status in completed_instances(run_root, job_id):
            out_dir = current_dir / "out"
            if not out_dir.is_dir():
                continue
            for json_file in sorted(out_dir.glob("*/*.json")):
                if not json_file.is_file():
                    continue
                try:
                    doc = json.loads(read_file_text(json_file))
                except (OSError, ValueError) as exc:
                    raise_machine_fault(exc)
                    continue
                if isinstance(doc, Mapping) and doc.get("schema") == MANIFEST_SCHEMA:
                    from appsec_review.storage.validation import observed_digest

                    resolved = json_file.resolve()
                    rel = resolved.relative_to(run_root).as_posix()
                    manifests[(rel, observed_digest(run_root, resolved))] = resolved
        if manifests:
            branch_roots = manifests
        elif job_id in known:
            parents = registry.build(job_id).upstream_jobs
            branch_roots = _instance_manifest_roots(
                run_root, parents, seen | {job_id}, resolved_cache,
            )
        else:
            branch_roots = {}
        resolved_cache[job_id] = dict(branch_roots)
        roots.update(branch_roots)
    return roots


def resolve_context_manifest(context: Any) -> tuple[Path, str]:
    """Resolve the immutable retrieval input manifest for ``context``."""
    from appsec_review.storage.validation import verified_digest

    run_root = Path(context.run_root).resolve()
    path = getattr(context, "input_manifest_path", None)
    sha256 = getattr(context, "input_manifest_sha256", None)
    if path is not None and sha256 is not None:
        resolved = Path(path).resolve()
        if run_root not in resolved.parents or not resolved.is_file():
            raise RetrievalIntegrityError("job input manifest escapes the application run or is unavailable")
        try:
            if verified_digest(run_root, resolved, str(sha256)) != str(sha256):
                raise RetrievalIntegrityError("job input manifest changed after the attempt was claimed")
        except ValueError as exc:
            raise RetrievalIntegrityError("job input manifest changed after the attempt was claimed") from exc
        return resolved, str(sha256)

    from appsec_review.jobs.artifacts import DOCUMENT_NAVIGATION, REVIEW_INDEX_MANIFEST

    consumes = tuple(getattr(context, "consumes", ()) or ())
    if DOCUMENT_NAVIGATION in consumes:
        return resolve_accepted_manifest(run_root)
    if REVIEW_INDEX_MANIFEST in consumes:
        base_manifest = _resolve_immutable_accepted_manifest(
            run_root, include_document_navigation=False
        )
        if base_manifest is not None:
            return base_manifest
        return resolve_accepted_manifest(run_root)

    attempt_root = getattr(context, "attempt_root", None)
    if attempt_root is not None:
        cached_manifest = Path(attempt_root) / "inputs" / "retrieval-manifest.json"
        if cached_manifest.is_file():
            from appsec_review.storage.validation import observed_digest

            resolved = cached_manifest.resolve()
            return resolved, observed_digest(run_root, resolved)

    upstream_jobs = tuple(sorted({a.job for a in consumes}))
    if upstream_jobs and attempt_root is not None:
        roots = _instance_manifest_roots(run_root, upstream_jobs)
        if roots:
            merged_path, merged_sha = _merge_manifest_roots(
                run_root=run_root,
                attempt_root=Path(attempt_root),
                run_id=str(getattr(context, "run_id", run_root.name)),
                target_snapshot=str(getattr(context, "source_fingerprint", "none") or "none"),
                target_root=getattr(context, "repository_root", None),
                roots=roots,
            )
            if merged_path is not None and merged_sha is not None:
                return merged_path, merged_sha

    return resolve_accepted_manifest(run_root)


def _accepted_handoff(run_root: Path, job_id: str, expected_sha256: str) -> tuple[Mapping[str, Any], Path]:
    from appsec_review.storage.shared import safe_path
    if not re.fullmatch(r"[a-z][a-z0-9_]*", job_id):
        raise RetrievalIntegrityError("invalid claimed upstream job identity")
    attempts = safe_path(run_root, f"data/jobs/{job_id}/attempts")
    matches = []
    for path in sorted(attempts.glob("attempt_*/handoff.json")):
        path = safe_path(run_root, path.relative_to(run_root).as_posix())
        if file_sha256(path) == expected_sha256:
            matches.append(path)
    if len(matches) != 1:
        raise RetrievalIntegrityError(f"expected exactly one accepted handoff for {job_id}")
    path = matches[0]
    count_work("handoff_validations")
    try:
        handoff = decode_handoff(json.loads(read_file_text(path)),
                                 run_id=run_root.name, job_id=job_id)
    except ValueError as exc:
        raise RetrievalIntegrityError(f"invalid accepted handoff for {job_id}") from exc
    return handoff, path


def _handoff_manifest_roots(
    run_root: Path,
    handoffs: Mapping[str, str],
    seen: frozenset[tuple[str, str]] = frozenset(),
    resolved: dict[tuple[str, str], dict[tuple[str, str], Path]] | None = None,
    manifest_schemas: dict[tuple[str, str], bool] | None = None,
) -> dict[tuple[str, str], Path]:
    resolved = {} if resolved is None else resolved
    manifest_schemas = {} if manifest_schemas is None else manifest_schemas
    roots: dict[tuple[str, str], Path] = {}
    for job_id, handoff_sha in sorted(handoffs.items()):
        key = (job_id, handoff_sha)
        if key in seen:
            raise RetrievalIntegrityError("accepted handoff dependency cycle")
        cached = resolved.get(key)
        if cached is not None:
            roots.update(cached)
            continue
        handoff, _ = _accepted_handoff(run_root, job_id, handoff_sha)
        manifests: dict[tuple[str, str], Path] = {}
        for output in handoff.get("outputs", {}).values():
            raw = output.get("index_manifest") if isinstance(output, Mapping) else None
            if not isinstance(raw, Mapping):
                continue
            relative, sha256 = raw.get("path"), raw.get("sha256")
            if not isinstance(relative, str) or not isinstance(sha256, str):
                raise RetrievalIntegrityError(f"invalid index manifest identity in {job_id} handoff")
            path = (run_root / relative).resolve()
            if run_root not in path.parents or not _artifact_in_handoff(handoff, relative, sha256):
                raise RetrievalIntegrityError(f"index manifest is not bound to {job_id} handoff")
            manifest_id = (relative, sha256)
            is_index_manifest = manifest_schemas.get(manifest_id)
            if is_index_manifest is None:
                document = json.loads(read_file_text(path))
                is_index_manifest = document.get("schema") == MANIFEST_SCHEMA
                manifest_schemas[manifest_id] = is_index_manifest
            if not is_index_manifest:
                continue
            manifests[manifest_id] = path
        if manifests:
            branch_roots = manifests
        else:
            upstream = handoff.get("upstream_handoff_sha256", {})
            if not isinstance(upstream, Mapping):
                raise RetrievalIntegrityError(f"invalid upstream handoff set for {job_id}")
            branch_roots = _handoff_manifest_roots(
                run_root,
                {str(name): str(value) for name, value in upstream.items()},
                seen | {key},
                resolved,
                manifest_schemas,
            )
        resolved[key] = dict(branch_roots)
        roots.update(branch_roots)
    return roots


def _flatten_manifest(
    run_root: Path, path: Path, sha256: str,
    seen: frozenset[tuple[str, str]] = frozenset(),
    verified: dict[tuple[Path, str], Mapping[str, Any]] | None = None,
    flattened: dict[tuple[str, str], tuple[dict[tuple[str, str], Mapping[str, Any]],
                                           frozenset[tuple[str, str]]]] | None = None,
) -> tuple[dict[tuple[str, str], Mapping[str, Any]], frozenset[tuple[str, str]]]:
    """Flatten one manifest lineage; ``verified`` and ``flattened`` memoize shared ancestors."""
    verified = {} if verified is None else verified
    flattened = {} if flattened is None else flattened
    relative = path.relative_to(run_root).as_posix()
    identity = (relative, sha256)
    if identity in seen:
        raise RetrievalIntegrityError("index manifest dependency cycle")
    if identity in flattened:
        values, lineage = flattened[identity]
        return dict(values), lineage
    document, _ = load_verified_manifest(run_root, path, sha256, verified=verified)
    values: dict[tuple[str, str], Mapping[str, Any]] = {}
    lineage: set[tuple[str, str]] = {identity}
    for upstream in document.get("upstream_manifests", ()):
        upstream_path = (run_root / str(upstream.get("path", ""))).resolve()
        upstream_sha = str(upstream.get("sha256", ""))
        inherited, ancestors = _flatten_manifest(run_root, upstream_path, upstream_sha, seen | {identity},
                                                 verified, flattened)
        values.update(inherited)
        lineage.update(ancestors)
    for raw in document.get("indexes", ()):
        key = (str(raw.get("name")), str(raw.get("shard_id", "default")))
        values[key] = dict(raw)
    flattened[identity] = (values, frozenset(lineage))
    return dict(values), frozenset(lineage)


def _merge_manifest_roots(
    *, run_root: Path, attempt_root: Path, run_id: str, target_snapshot: str,
    target_root: Path | None, roots: Mapping[tuple[str, str], Path],
    evidence_target_snapshot: str | None = None,
) -> tuple[Path | None, str | None]:
    if not roots:
        return None, None
    verified: dict[tuple[Path, str], Mapping[str, Any]] = {}
    if evidence_target_snapshot is not None:
        for (_relative, digest), path in roots.items():
            document, _ = load_verified_manifest(run_root, path, digest, verified=verified)
            if (document.get("run_id") != run_id
                    or document.get("target_snapshot") != evidence_target_snapshot):
                raise RetrievalIntegrityError("upstream manifest differs from authenticated evidence binding")
        target_snapshot = evidence_target_snapshot
    if len(roots) == 1:
        (_relative, sha256), path = next(iter(roots.items()))
        load_verified_manifest(run_root, path, sha256, verified=verified)
        return path, sha256
    flattened: dict[tuple[str, str], Any] = {}
    if target_snapshot == "none":
        snapshots = {str(load_verified_manifest(run_root, path, identity[1], verified=verified)[0]
                         .get("target_snapshot")) for identity, path in roots.items()}
        if len(snapshots) != 1:
            raise RetrievalIntegrityError(
                "upstream manifests disagree on the target snapshot: " + ", ".join(sorted(snapshots)))
        target_snapshot = snapshots.pop()
    expanded = []
    for identity, path in roots.items():
        values, lineage = _flatten_manifest(run_root, path, identity[1], verified=verified, flattened=flattened)
        expanded.append((identity, values, lineage))
    maximal = [item for item in expanded if not any(
        item[0] in other[2] for other in expanded if other[0] != item[0])]
    if len(maximal) == 1:
        identity = maximal[0][0]
        document, _ = load_verified_manifest(run_root, roots[identity], identity[1], verified=verified)
        direct = {(str(item["name"]), str(item.get("shard_id", "default"))): item
                  for item in document["indexes"]}
        if direct == maximal[0][1]:
            return roots[identity], identity[1]
    merged: dict[tuple[str, str], tuple[Mapping[str, Any], tuple[str, str]]] = {}
    for root_identity, values, lineage in sorted(expanded, key=lambda item: (len(item[2]), item[0])):
        for key, value in values.items():
            prior = merged.get(key)
            if prior is None or prior[0] == value:
                merged[key] = (value, root_identity)
                continue
            prior_root = prior[1]
            prior_lineage = next(item[2] for item in expanded if item[0] == prior_root)
            if prior_root in lineage:
                merged[key] = (value, root_identity)
            elif root_identity not in prior_lineage:
                raise RetrievalIntegrityError(
                    f"parallel upstream manifests conflict for index shard {key[0]}/{key[1]}")
    destination = attempt_root / "inputs" / "retrieval-manifest.json"
    identities = [IndexIdentity(**{**value, "gaps": tuple(value.get("gaps", ()))})
                  for value, _root in merged.values()]
    write_manifest(
        destination, run_id=run_id, target_snapshot=target_snapshot,
        target_root=target_root or run_root, indexes=identities,
        upstream_manifests=tuple({"path": identity[0], "sha256": identity[1]} for identity in sorted(roots)),
    )
    sha256 = file_sha256(destination)
    load_verified_manifest(run_root, destination, sha256, verified=verified)
    return destination, sha256


def materialize_attempt_input_manifest(
    *, run_root: Path, attempt_root: Path, run_id: str, target_snapshot: str,
    target_root: Path | None, upstream_handoffs: Mapping[str, str] | None = None,
    upstream_jobs: Iterable[str] = (),
    evidence_target_snapshot: str | None = None,
) -> tuple[Path | None, str | None]:
    """Pin and merge the exact retrieval manifests reachable from this attempt's upstream jobs."""

    run_root = Path(run_root).resolve()
    jobs_to_check = tuple(sorted(set(upstream_jobs) | set(upstream_handoffs or ())))
    roots = _instance_manifest_roots(run_root, jobs_to_check) if jobs_to_check else {}
    if not roots and upstream_handoffs:
        roots = _handoff_manifest_roots(run_root, upstream_handoffs)
    return _merge_manifest_roots(
        run_root=run_root,
        attempt_root=attempt_root,
        run_id=run_id,
        target_snapshot=target_snapshot,
        target_root=target_root,
        roots=roots,
        evidence_target_snapshot=evidence_target_snapshot,
    )


# A RETRIEVAL_QUERY audit record samples this many coverage gaps, each cut to this many characters.
AUDIT_GAP_SAMPLE = 5
AUDIT_GAP_CHARS = 160


@dataclass(frozen=True, slots=True)
class _ShardSnapshot:
    # No authority, response dictionaries, or open handles are retained.
    stamp: tuple[int, ...]
    metadata: tuple[tuple[str, str], ...]
    coverage: tuple[tuple[str, str, str | None], ...]
    selected: Mapping[bytes, SelectedShardFacts] | None = None
    kind_counts: tuple[tuple[str, int], ...] | None = None
    projection_counts: tuple[tuple[str, int], ...] = ()

    def gaps(self, shard: Mapping[str, Any], *, incomplete_only: bool = False) -> list[str]:
        return list(summarize_shard_coverage_gaps([
            *(gap for _, status, gap in self.coverage
              if gap is not None and (not incomplete_only or status != "complete")),
            *shard.get("gaps", ()),
        ]))


_DENIED_PAYLOAD_FIELD = re.compile(
    r"(?i)^(argv|command(?:_line|_text)?|credentials?|environment|model(?:_output|_text)?|"
    r"raw_artifacts?|source_text|stderr|stdout|protected(?:_artifacts?|_data)?)$"
)


_SHOWN_BOUNDARY_MEMBERS = 16


def _shown_boundary(result: Mapping[str, Any], asked_path: str | None = None) -> dict[str, Any]:
    """The boundary record as a reader sees it: a few of its files and components, and how many are left out.

    The index holds every file so that each one finds its boundary. The file that was asked about comes first,
    then the files named by the boundary's own evidence.
    """
    shown = {key: value for key, value in result.items() if not key.startswith("more_")}
    if not isinstance(result.get("source_paths"), list):
        return shown
    paths, evidence = boundary_members(result, "source_paths"), boundary_members(result, "evidence_paths")
    asked = [asked_path] if asked_path is not None and asked_path in paths else []
    for name, values, first in (
        ("source_paths", paths, (*asked, *evidence)),
        ("evidence_paths", evidence, asked if asked_path in evidence else ()),
        ("component_ids", boundary_members(result, "component_ids"), ()),
    ):
        total = len(values)
        if name == "source_paths" and isinstance(result.get("source_path_count"), int):
            total = max(total, result["source_path_count"])
        if total > _SHOWN_BOUNDARY_MEMBERS:
            shown[name] = list(dict.fromkeys((*first, *values)))[:_SHOWN_BOUNDARY_MEMBERS]
            shown[f"{name}_omitted"] = total - len(shown[name])
    return shown


@dataclass(slots=True)
class _ShardCache:
    lock: RLock = field(default_factory=RLock)
    snapshot: _ShardSnapshot | None = None
    verified_stamp: tuple[int, ...] | None = None
    selected_facts_key: bytes | None = None
    selected_record_key: tuple[str, str, str] | None = None
    selected_facts: SelectedShardFacts | None = None
    safe_producer_json: str | None = None
    raw_path_str: str | None = None
    real_path_str: str | None = None
    snapshot_prevalidated: bool = False


@dataclass(slots=True)
class _IndexRoutes:
    lock: RLock = field(default_factory=RLock)
    by_identity: Mapping[str, tuple[tuple[str, str, str], ...]] | None = None


def _shard_key(shard: Mapping[str, Any]) -> tuple[str, str, str]:
    return shard["name"], shard.get("shard_id", "default"), shard["sha256"]


def _shard_entity_count(facts: _ShardSnapshot) -> int | None:
    if facts.kind_counts is not None:
        return sum(count for _, count in facts.kind_counts)
    for key, value in facts.metadata:
        if key == "entity_kind_counts":
            try:
                counts = json.loads(value)
            except ValueError:
                return None
            if isinstance(counts, Mapping) and all(
                isinstance(v, int) and not isinstance(v, bool) and v >= 0
                for v in counts.values()
            ):
                return sum(counts.values())
            return None
    return None


def _open_file_limit() -> int:
    """How many files this process may have open."""
    try:
        import resource
    except ImportError:  # Windows
        return 512
    soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    return sys.maxsize if soft == resource.RLIM_INFINITY else soft


def _file_stamp(path: Path) -> tuple[int, ...]:
    with phase("file_checks"):
        stat = path.stat()
    return stat.st_dev, stat.st_ino, stat.st_mode, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


@dataclass(slots=True)
class _PooledShardEntry:
    stamp: tuple[int, ...]
    conn: sqlite3.Connection
    in_use: bool = False

    @property
    def connection(self) -> sqlite3.Connection:
        return self.conn


class _ThreadLocalPoolGuard:
    """Sentinel stored on ``threading.local`` so thread exit immediately reclaims SQLite FDs."""


def _close_pooled_entry(entry: _PooledShardEntry) -> None:
    entry.in_use = False
    conn = entry.conn
    try:
        conn.set_progress_handler(None, 0)
        conn.set_trace_callback(None)
        conn.set_authorizer(None)
    except sqlite3.ProgrammingError:
        pass
    try:
        conn.close()
    except sqlite3.ProgrammingError:
        pass
    del conn


def _drain_pooled_map(
    pool_map: OrderedDict[tuple[str, str, str], _PooledShardEntry],
) -> None:
    while pool_map:
        try:
            _, entry = pool_map.popitem(last=False)
        except KeyError:
            break
        _close_pooled_entry(entry)
        del entry


def _reclaim_thread_pool(
    lock: RLock,
    maps: list[tuple[threading.Thread, OrderedDict[tuple[str, str, str], _PooledShardEntry]]],
    pool_map: OrderedDict[tuple[str, str, str], _PooledShardEntry],
) -> None:
    with lock:
        maps[:] = [
            (owner_thread, tracked)
            for owner_thread, tracked in maps
            if tracked is not pool_map
        ]
    _drain_pooled_map(pool_map)


def _close_pooled_connection_maps(
    lock: RLock,
    maps: list[tuple[threading.Thread, OrderedDict[tuple[str, str, str], _PooledShardEntry]]],
) -> None:
    with lock:
        tracked = [pool_map for _owner_thread, pool_map in maps]
        maps.clear()
    for pool_map in tracked:
        _drain_pooled_map(pool_map)


class _PooledConnectionProxy:
    """Lease wrapper over a thread-local pooled read-only ``sqlite3.Connection``."""

    __slots__ = ("_entry", "_closed", "_has_trace", "_has_authorizer")

    def __init__(self, entry: _PooledShardEntry) -> None:
        object.__setattr__(self, "_entry", entry)
        object.__setattr__(self, "_closed", False)
        object.__setattr__(self, "_has_trace", False)
        object.__setattr__(self, "_has_authorizer", False)

    def _require_open(self) -> sqlite3.Connection:
        if object.__getattribute__(self, "_closed"):
            raise sqlite3.ProgrammingError("Cannot operate on a closed database.")
        return object.__getattribute__(self, "_entry").conn

    def execute(self, sql: str, parameters: Any = (), /) -> sqlite3.Cursor:
        return self._require_open().execute(sql, parameters)

    def executemany(self, sql: str, parameters: Any, /) -> sqlite3.Cursor:
        return self._require_open().executemany(sql, parameters)

    def executescript(self, sql_script: str, /) -> sqlite3.Cursor:
        return self._require_open().executescript(sql_script)

    def cursor(self, *args: Any, **kwargs: Any) -> sqlite3.Cursor:
        return self._require_open().cursor(*args, **kwargs)

    def set_progress_handler(
        self, progress_handler: Callable[[], int | None] | None, n: int
    ) -> None:
        self._require_open().set_progress_handler(progress_handler, n)

    def set_trace_callback(self, trace_callback: Callable[[str], object] | None) -> None:
        conn = self._require_open()
        conn.set_trace_callback(trace_callback)
        object.__setattr__(self, "_has_trace", trace_callback is not None)

    def set_authorizer(self, authorizer_callback: Callable[..., int] | None) -> None:
        conn = self._require_open()
        conn.set_authorizer(authorizer_callback)
        object.__setattr__(self, "_has_authorizer", authorizer_callback is not None)

    def interrupt(self) -> None:
        self._require_open().interrupt()

    def close(self) -> None:
        if object.__getattribute__(self, "_closed"):
            return
        object.__setattr__(self, "_closed", True)
        entry: _PooledShardEntry = object.__getattribute__(self, "_entry")
        conn = entry.conn
        try:
            conn.set_progress_handler(None, 0)
            if object.__getattribute__(self, "_has_trace"):
                conn.set_trace_callback(None)
                object.__setattr__(self, "_has_trace", False)
            if object.__getattribute__(self, "_has_authorizer"):
                conn.set_authorizer(None)
                object.__setattr__(self, "_has_authorizer", False)
        except sqlite3.ProgrammingError:
            pass
        finally:
            entry.in_use = False

    def __enter__(self) -> "_PooledConnectionProxy":
        self._require_open().__enter__()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
        return bool(self._require_open().__exit__(exc_type, exc_val, exc_tb))

    def __getattr__(self, name: str) -> Any:
        return getattr(self._require_open(), name)

    def __setattr__(self, name: str, value: Any) -> None:
        setattr(self._require_open(), name, value)


_BUILT_AT_ONCE = 100        # full rows read in one statement while a page is filled


def _order_of(own_lines: OwnLines | None) -> dict[str, str]:
    """What the order of a list depends on besides the request, so that a cursor belongs to one order."""
    return {} if not own_lines else {"own_lines_sha256": hashlib.sha256(canonical_json(
        {path: [list(item) for item in ranges] for path, ranges in own_lines.items()})).hexdigest()}


def _nearness(own_lines: OwnLines | None, path: str | None, start: int | None, end: int | None) -> tuple[int, int]:
    """``(0, lines to the nearest own line)`` in a file of the package, ``(1, 0)`` elsewhere."""
    ranges = (own_lines or {}).get(path) if path is not None else None
    if ranges is None:
        return 1, 0
    if start is None or not ranges:
        return 0, sys.maxsize
    end = start if end is None else end
    return 0, distance(ranges, start, end)


class _ObservationTotals:
    """How many tool results a list has, by tool and by the severity the tool reports."""

    def __init__(self) -> None:
        self.rows, self.by_tool, self.by_severity = 0, Counter(), Counter()

    def add(self, scanner: str, severity: str) -> None:
        self.rows += 1
        self.by_tool[scanner] += 1
        self.by_severity[severity] += 1

    def record(self) -> dict[str, Any]:
        from appsec_review.retrieval.observations import REPORTED_SEVERITIES
        return {"rows": self.rows, "by_tool": dict(self.by_tool.most_common()),
                "by_reported_severity": {name: self.by_severity[name] for name in REPORTED_SEVERITIES
                                         if self.by_severity[name]}}


def search_expression(query: str) -> str:
    """The full-text expression for the terms of a query; empty when it has none."""
    return " AND ".join('"' + token.replace('"', '""') + '"' for token in _WORD.findall(query or "")[:32])


def _filled_page(keys: Sequence[tuple], offset: int, build: Callable[[list[tuple]], list[dict[str, Any]]],
                 page_bytes: int | None, page_rows: int | None) -> tuple[list[dict[str, Any]], bool]:
    """The tool results from ``offset`` on that fit, always one, and whether they are to be shown as one line each.

    A list that fits in its first page is given in full rows.
    """
    from appsec_review.retrieval.short_rows import OBSERVATIONS, full_bytes, line_bytes
    if page_rows is not None:
        return build(list(keys[offset:offset + max(1, page_rows)])), True
    assert page_bytes is not None
    if offset == 0 and len(keys) <= _BUILT_AT_ONCE:
        rows = build(list(keys))
        if sum(map(full_bytes, rows)) <= page_bytes:
            return rows, False
    page: list[dict[str, Any]] = []
    used = 0
    for start in range(offset, len(keys), _BUILT_AT_ONCE):
        for row in build(list(keys[start:start + _BUILT_AT_ONCE])):
            used += line_bytes(row, OBSERVATIONS)
            if page and used > page_bytes:
                return page, True
            page.append(row)
    return page, True

class RetrievalCore:
    """Read immutable shards for exactly one accepted run and manifest set."""

    # ``query_code_graph`` can fill a review cell's page by bytes (``_cell_bytes``).
    fills_cell_pages = True

    def __init__(self, runs_dir: Path, run_id: str, *, manifest_sha256: str | None = None,
                 manifest_path: Path | None = None,
                 limits: RetrievalLimits | None = None, clock: Callable[[], float] = time.monotonic,
                 graph_settings: GraphSettings | None = None, log: PipelineLog | None = None,
                 shard_filter: Callable[[Mapping[str, Any]], bool] | None = None,
                 selection: IndexSelection | None = None,
                 snapshot: Any = None):
        if not _RUN_ID.fullmatch(run_id):
            raise ValueError("invalid run id")
        if selection is not None and (manifest_path is None or manifest_sha256 is None):
            raise RetrievalIntegrityError("selected source views require an explicit manifest path and pin")
        self.run_root = RunStore(Path(runs_dir)).resolve(run_id)
        from appsec_review.storage.shared import safe_path
        from appsec_review.storage.validation import current_validation, observed_digest, validation_scope
        from appsec_review.storage.validation_snapshot import resolve_run_validation_snapshot_copy

        outer_validation = current_validation(self.run_root)
        if snapshot is not None:
            self._validation_snapshot = snapshot.copy()
        elif outer_validation is not None and outer_validation.snapshot is not None:
            self._validation_snapshot = outer_validation.snapshot.copy()
        else:
            resolved_snap = resolve_run_validation_snapshot_copy(self.run_root)
            self._validation_snapshot = resolved_snap[0] if resolved_snap is not None else None

        selected_capture: dict[bytes, SelectedShardFacts] = {}
        with validation_scope(self.run_root, snapshot=self._validation_snapshot):
            if graph_settings is None:
                # The run-bound jobs.job_code_graph_index.settings.graph bounds, so review cells and MCP
                # sessions use the caps the run was configured with; contract defaults when unconfigured.
                # This verifies the run-bound configuration before manifest loading consults it (for
                # the Swift policy), so a tampered configuration is a retrieval integrity failure.
                from appsec_review.graph.settings import RunConfigurationError, run_graph_settings
                try:
                    graph_settings = run_graph_settings(self.run_root)
                except RunConfigurationError as exc:
                    raise RetrievalIntegrityError(str(exc)) from exc
            self.graph_settings = graph_settings
            if manifest_path is None:
                manifest_path, accepted_sha = resolve_accepted_manifest(self.run_root)
            else:
                manifest_path = (Path(manifest_path).absolute() if selection is not None
                                 else Path(manifest_path).resolve())
                if self.run_root not in manifest_path.parents or not manifest_path.is_file():
                    raise RetrievalIntegrityError("explicit retrieval manifest is unavailable or escapes the run")
                try:
                    accepted_sha = observed_digest(self.run_root, manifest_path)
                except (FileNotFoundError, ValueError) as exc:
                    raise RetrievalIntegrityError("explicit retrieval manifest failed verification") from exc
            if manifest_sha256 is not None and not hmac.compare_digest(accepted_sha, manifest_sha256):
                raise RetrievalIntegrityError("MCP session manifest pin does not match accepted index set")
            try:
                self.manifest, self.manifest_sha256 = load_verified_manifest(
                    self.run_root, manifest_path, accepted_sha, selection=selection,
                    selected_capture=selected_capture if selection is not None else None)
            except RetrievalIntegrityError:
                raise
            except ValueError as exc:
                # Invalid evidence and configuration remain framework-integrity failures, never tool gaps.
                raise RetrievalIntegrityError(str(exc)) from exc
        if self.manifest.get("run_id") != run_id:
            raise RetrievalIntegrityError("manifest run isolation mismatch")
        self.run_id = run_id
        self.target_root = Path(str(self.manifest["target_root"])).resolve()
        self.limits = limits or RetrievalLimits()
        self.clock = clock
        self.selection = selection
        self.view_identity = (selection.view_identity(self.manifest_sha256)
                              if selection is not None else self.manifest_sha256)
        grouped: dict[str, list[Mapping[str, Any]]] = {}
        self._legacy_dfd_withheld = False
        for item in self.manifest["indexes"]:
            if selection is not None and not selection.includes(item):
                continue
            if shard_filter is not None and not shard_filter(item):
                continue
            if (item["name"] == "observations" and item.get("shard_id") == dfd_controls.SHARD
                    and item.get("producer", {}).get("dfd_controls_schema") == dfd_controls.LEGACY_SCHEMA):
                # The pre-release projection mixed operator-only records into generic entities/FTS.
                self._legacy_dfd_withheld = True
                continue
            grouped.setdefault(str(item["name"]), []).append(item)
        self.indexes = _IndexGroups({name: ShardGroup(sorted(items, key=lambda item: str(item.get("shard_id", "default"))))
                        for name, items in grouped.items()})
        self._routes = {name: _IndexRoutes() for name in self.indexes}
        from .index import _facts_key, _selection_identity
        sel_identity = _selection_identity(selection, self.manifest) if selection is not None else None
        self._run_root_str = str(self.run_root)
        self._shard_by_key: dict[tuple[str, str, str], Mapping[str, Any]] = {}
        shard_cache: dict[tuple[str, str, str], _ShardCache] = {}
        for group in self.indexes.values():
            for shard in group:
                key = _shard_key(shard)
                self._shard_by_key[key] = shard
                shard_path = safe_path(self.run_root, shard["relative_path"])
                raw_path_str = os.path.join(self._run_root_str, str(shard["relative_path"]))
                real_path_str = os.path.realpath(shard_path)
                verified_stamp = _file_stamp(shard_path)
                fk: bytes | None = None
                rec_key: tuple[str, str, str] | None = None
                sel_facts: SelectedShardFacts | None = None
                if selection is not None:
                    fk = _facts_key(shard, selection, self.manifest, selection_identity=sel_identity)
                    rec_key = ("selected-shard", fk.hex(), str(shard["sha256"]))
                    sel_facts = selected_capture.get(fk)
                    if outer_validation is not None:
                        outer_validation.remember(shard_path, str(shard["sha256"]))
                        if sel_facts is not None:
                            with outer_validation.lock:
                                outer_validation.records[rec_key] = sel_facts
                raw_producer = shard.get("producer", {})
                safe_prod_json = (
                    json.dumps(self._safe_payload(raw_producer))
                    if isinstance(raw_producer, Mapping) and "common" not in raw_producer
                    else None
                )
                pre_snapshot: _ShardSnapshot | None = None
                if self._validation_snapshot is not None:
                    pre_shard = self._validation_snapshot.shards.get(
                        (str(shard["relative_path"]), str(shard["sha256"]))
                    )
                    if pre_shard is None:
                        resolved_rel = self._validation_snapshot.run_relative(shard_path)
                        if resolved_rel is not None:
                            pre_shard = self._validation_snapshot.shards.get(
                                (resolved_rel, str(shard["sha256"]))
                            )
                    if pre_shard is not None and pre_shard.counts_agree and (
                        selection is None or (fk is not None and sel_facts is not None)
                    ):
                        pre_snapshot = _ShardSnapshot(
                            stamp=verified_stamp,
                            metadata=pre_shard.metadata,
                            coverage=pre_shard.coverage,
                            selected=MappingProxyType({fk: sel_facts}) if (selection is not None and fk is not None and sel_facts is not None) else None,
                            kind_counts=pre_shard.kind_counts,
                            projection_counts=pre_shard.projection_counts,
                        )
                shard_cache[key] = _ShardCache(
                    snapshot=pre_snapshot,
                    verified_stamp=verified_stamp,
                    selected_facts_key=fk,
                    selected_record_key=rec_key,
                    selected_facts=sel_facts,
                    safe_producer_json=safe_prod_json,
                    raw_path_str=raw_path_str,
                    real_path_str=real_path_str,
                    snapshot_prevalidated=(pre_snapshot is not None and selection is None),
                )
        self._shard_cache = shard_cache
        # Graph shard sha256 -> how far its call sites were searched for unresolved indirect calls.
        self.unresolved_call_sites: dict[str, tuple[str, tuple[str, ...], bool]] = {}
        # SHA-256 of each shard ``prepare_graph_lookup`` verified, and the file's stamp at that time.
        self.lookup_shard_stamps: dict[str, tuple[int, ...]] = {}
        self._router = ShardRouter()
        self._query_cache = BoundedQueryCache()
        self._thread_local = threading.local()
        self._pooled_shards = MAX_POOLED_SHARDS_PER_THREAD
        self._map_shards = False
        self._pooled_connections_lock = RLock()
        self._pool_generation = 0
        self._pooled_connection_maps: list[
            tuple[threading.Thread, OrderedDict[tuple[str, str, str], _PooledShardEntry]]
        ] = []
        self._finalizer = weakref.finalize(
            self,
            _close_pooled_connection_maps,
            self._pooled_connections_lock,
            self._pooled_connection_maps,
        )
        self._inventory_cursor = count()
        view_identity = f"{run_id}:{self.view_identity}"
        if shard_filter is not None:
            view_identity += ":" + hashlib.sha256(canonical_json([
                (name, row.get("shard_id", "default"), row["sha256"])
                for name, rows in sorted(self.indexes.items()) for row in rows])).hexdigest()
        self._cursor_key = hashlib.sha256(view_identity.encode()).digest()
        # Public receipt for this exact run, manifest and shard selection; never expose the cursor MAC key.
        self.read_view_sha256 = hashlib.sha256(("review-read-view\0" + view_identity).encode()).hexdigest()
        self.log = log if log is not None else PipelineLog(self.run_root)
        self.mcp_session_id = hashlib.sha256(
            view_identity.encode()).hexdigest()

    def _thread_connection_pool(self) -> OrderedDict[tuple[str, str, str], _PooledShardEntry]:
        _register_thread_active_core(self)
        pool = getattr(self._thread_local, "connections", None)
        pool_gen = getattr(self._thread_local, "generation", None)
        if pool is None or pool_gen != self._pool_generation:
            old_finalizer = getattr(self._thread_local, "guard_finalizer", None)
            if old_finalizer is not None:
                old_finalizer.detach()
            pool = OrderedDict()
            guard = _ThreadLocalPoolGuard()
            current_thread = threading.current_thread()
            dead_pools: list[OrderedDict[tuple[str, str, str], _PooledShardEntry]] = []
            with self._pooled_connections_lock:
                gen = self._pool_generation
                alive_entries: list[
                    tuple[threading.Thread, OrderedDict[tuple[str, str, str], _PooledShardEntry]]
                ] = []
                for owner_thread, tracked_pool in self._pooled_connection_maps:
                    if owner_thread is current_thread or owner_thread.is_alive():
                        alive_entries.append((owner_thread, tracked_pool))
                    else:
                        dead_pools.append(tracked_pool)
                alive_entries.append((current_thread, pool))
                self._pooled_connection_maps[:] = alive_entries
            self._thread_local.connections = pool
            self._thread_local.generation = gen
            self._thread_local.guard = guard
            self._thread_local.guard_finalizer = weakref.finalize(
                guard,
                _reclaim_thread_pool,
                self._pooled_connections_lock,
                self._pooled_connection_maps,
                pool,
            )
            for dead_pool in dead_pools:
                _drain_pooled_map(dead_pool)
        return pool

    def _close_current_thread_pool(self) -> None:
        pool = getattr(self._thread_local, "connections", None)
        guard_finalizer = getattr(self._thread_local, "guard_finalizer", None)
        if guard_finalizer is not None:
            guard_finalizer.detach()
        self._thread_local.guard_finalizer = None
        self._thread_local.guard = None
        self._thread_local.connections = None
        self._thread_local.generation = None
        if pool is None:
            return
        _reclaim_thread_pool(
            self._pooled_connections_lock,
            self._pooled_connection_maps,
            pool,
        )

    @property
    def router(self) -> ShardRouter:
        return self._router

    @property
    def query_cache(self) -> BoundedQueryCache:
        return self._query_cache

    @staticmethod
    def _default_sqlite_connect() -> Any:
        return _DEFAULT_SQLITE_CONNECT

    def _can_use_router_cache(self) -> bool:
        return sqlite3.connect is _DEFAULT_SQLITE_CONNECT and "_database" not in self.__dict__

    def _evict_pooled_shard(self, key: tuple[str, str, str]) -> None:
        self._router.invalidate_shard(key)
        self._query_cache.clear()
        pool = getattr(self._thread_local, "connections", None)
        if pool is not None:
            entry = pool.pop(key, None)
            if entry is not None:
                _close_pooled_entry(entry)
                del entry
        with self._pooled_connections_lock:
            maps = [tracked_pool for _owner_thread, tracked_pool in self._pooled_connection_maps]
        for other_pool in maps:
            if other_pool is pool:
                continue
            entry = other_pool.pop(key, None)
            if entry is not None:
                _close_pooled_entry(entry)
                del entry

    def close(self) -> None:
        """Close all pooled thread-local read-only SQLite shard connections."""
        with self._pooled_connections_lock:
            self._pool_generation += 1
        _close_pooled_connection_maps(
            self._pooled_connections_lock,
            self._pooled_connection_maps,
        )

    def run_read(self, name: str, /, *args: Any, limit_s: float | None = None, **kwargs: Any) -> Any:
        """Call the function ``module:name``, which takes a core first and reads its index connections.

        A lookup worker's core runs it in a worker, for at most ``limit_s`` (default: the lookup time limit),
        and raises ``RetrievalGap`` if no worker answers.
        """
        from appsec_review.retrieval.worker_process import resolve
        return resolve(name)(self, *args, **kwargs)

    def keep_every_shard_open(self) -> None:
        """Pool a connection to every shard, as far as half of the open-file limit goes.

        For one thread that goes through all shards again and again; every reuse still checks its file.
        """
        self._pooled_shards = max(self._pooled_shards, min(len(self._shard_cache), _open_file_limit() // 2))

    def renew_connection_state(self) -> None:
        """Start without connections in a process split off from the one that opened this core.

        The process answers one lookup at a time. It keeps a connection to every shard, as far as its open-file
        limit goes, and reads them through the file cache it shares with the other processes.
        """
        self._pooled_shards = min(len(self._shard_cache), _open_file_limit() // 2)
        self._map_shards = True
        self._finalizer.detach()
        self._thread_local = threading.local()
        self._pooled_connections_lock = RLock()
        self._pooled_connection_maps = []
        self._pool_generation += 1

    def __enter__(self) -> "RetrievalCore":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def prepare_graph_lookup(self) -> None:
        """Build the run's graph and CFG lookup indexes if they are missing, outside every query deadline."""
        from appsec_review.retrieval.cfg_index import prepare_cfg_lookup
        from appsec_review.retrieval.cpg_index import prepare_graph_lookup

        prepare_graph_lookup(self)
        prepare_cfg_lookup(self)

    def prepare_routes(self) -> None:
        """Read which shards can answer what, so that the processes split off from this one share it."""
        from appsec_review.graph.contract import GRAPH_INDEX
        from appsec_review.retrieval.graph import prepare_unresolved_sites

        deadline = self.clock() + OPEN_LIMIT_S
        for name in self.indexes:
            for shard in dict.__getitem__(self.indexes, name):
                with self._routed_read(shard, deadline) as (facts, _):
                    profile = self._router.ensure_file_paths(shard, facts, lambda: self._database(shard, deadline))
                    if name == GRAPH_INDEX and EntityKind.CALL_SITE.value in profile.entity_kinds:
                        with closing(self._database(shard, deadline)) as database:
                            prepare_unresolved_sites(self, shard, database)

    def warm_shard_digests(self, *, max_workers: int = 4, counts: bool = True) -> None:
        """Pre-verify shard digests and snapshot counts in an active ``validation_scope`` outside per-query deadlines.

        Only the dataset inventory needs the counts. A caller that never asks for it passes ``counts=False``.
        """
        from appsec_review.storage.shared import PublicationThreadPoolExecutor, safe_path
        from appsec_review.storage.validation import current_validation

        if current_validation(self.run_root) is None and self._validation_snapshot is None:
            return
        shards = [shard for group in self.indexes.values() for shard in group]
        if not shards:
            return
        if all(
            (c := self._shard_cache.get(_shard_key(shard))) is not None
            and c.snapshot is not None
            and (not counts or c.snapshot.kind_counts is not None)
            for shard in shards
        ):
            for shard in shards:
                key = _shard_key(shard)
                cache = self._shard_cache[key]
                path = safe_path(self.run_root, shard["relative_path"])
                if path.is_file() and cache.snapshot is not None:
                    if _file_stamp(path) != cache.snapshot.stamp:
                        self._evict_pooled_shard(key)
                        raise RetrievalIntegrityError(f"index integrity mismatch: {shard['name']}")
            return

        workers = max(1, min(int(max_workers), len(shards)))

        def _warm_one(shard: Mapping[str, Any]) -> None:
            path = safe_path(self.run_root, shard["relative_path"])
            if not path.is_file():
                return
            try:
                with self._routed_read(shard, self.clock() + OPEN_LIMIT_S, counts=counts):
                    pass
            finally:
                if workers > 1:
                    self._close_current_thread_pool()

        if workers == 1:
            for shard in shards:
                _warm_one(shard)
            return
        with PublicationThreadPoolExecutor(max_workers=workers, thread_name_prefix="retrieval-warm") as pool:
            list(pool.map(_warm_one, shards))

    def begin_mcp_invocation(self, tool: str, parameters: Mapping[str, Any]) -> tuple[tuple[Token, Token], Mapping[str, str]]:
        invocation = {"mcp_session_id": self.mcp_session_id,
                      "mcp_invocation_id": uuid.uuid4().hex,
                      "mcp_tool": tool,
                      "request_sha256": self._query_hash(tool, parameters)}
        self.log.write("MCP_TOOL_STARTED", run_id=self.run_id, job_id="retrieval", trigger="mcp",
                       orchestrator="retrieval", details={**invocation,
                       "manifest_sha256": self.manifest_sha256})
        work = _QueryWork(tool, invocation["request_sha256"], self.clock(), self.indexes)
        return (_ACTIVE_MCP.set(invocation), _QUERY.set(work)), invocation

    def complete_mcp_invocation(self, token: tuple[Token, Token], invocation: Mapping[str, str], *,
                                response: Mapping[str, Any] | None = None,
                                error: BaseException | None = None, duration_ms: int = 0) -> None:
        invocation_token, work_token = token
        work = _QUERY.get()
        assert work is not None
        details = {**invocation, **work.metrics(), "manifest_sha256": self.manifest_sha256,
                   "terminal_status": "FAILED" if error else "SUCCEEDED",
                   "error_class": type(error).__name__ if error else None,
                   "result_count": len(response.get("results", ())) if response else 0,
                   "gap_count": len(response.get("coverage_gaps", ())) if response else 0,
                   "truncated": bool(response.get("truncated")) if response else False,
                   "gaps_truncated": bool(response and response.get("gaps_truncated")),
                   "duration_ms": duration_ms}
        try:
            self.log.write("MCP_TOOL_COMPLETED", run_id=self.run_id, job_id="retrieval", trigger="mcp",
                           orchestrator="retrieval", details=details)
        finally:
            _QUERY.reset(work_token)
            _ACTIVE_MCP.reset(invocation_token)
            if enclosing := _QUERY.get():
                enclosing.include(work)

    def _database(self, identity: Mapping[str, Any], deadline: float, *, capture=None) -> sqlite3.Connection:
        work = _QUERY.get()
        if work is not None and work.indexes == self.indexes:
            # A caller may already have a descriptor (e.g. a verified citation).
            work.consider(identity["name"])
        key = _shard_key(identity)
        cache = self._shard_cache.get(key)
        if cache is not None:
            from appsec_review.storage.shared import safe_path
            try:
                with phase("file_checks"):
                    db_path = safe_path(self.run_root, identity["relative_path"])
                    before_stamp = _file_stamp(db_path)
            except OSError as exc:
                self._evict_pooled_shard(key)
                raise RetrievalIntegrityError(f"index is unavailable: {identity['name']}") from exc
            expected_stamp = cache.snapshot.stamp if cache.snapshot is not None else cache.verified_stamp
            if expected_stamp is not None and before_stamp != expected_stamp:
                self._evict_pooled_shard(key)
                raise RetrievalIntegrityError(f"index integrity mismatch: {identity['name']}")
        if self.selection is not None:
            from appsec_review.retrieval.index import open_selected_shard
            pool = None
            if (cache is not None and capture is None and sqlite3.connect is _DEFAULT_SQLITE_CONNECT
                    and self._verified_in_scope(cache)):
                pool = self._thread_connection_pool()
                leased = self._lease_pooled(pool, key, before_stamp, deadline)
                if leased is not None:
                    return leased
            try:
                with phase("selected_validation"):
                    database = open_selected_shard(
                        self.run_root, identity, selection=self.selection,
                        manifest=self.manifest, capture=capture,
                        precomputed_facts_key=cache.selected_facts_key if cache is not None else None,
                    )
            except ValueError as exc:
                raise RetrievalIntegrityError(str(exc)) from exc
            try:
                database.set_progress_handler(lambda: 1 if self.clock() > deadline else 0, 10000)
            except BaseException:
                database.close()
                raise
            return database if pool is None else self._keep_pooled(pool, key, before_stamp, database)
        with phase("sqlite"):
            return self._verified_database(identity, deadline)

    def _lease_pooled(self, pool: OrderedDict[tuple[str, str, str], _PooledShardEntry], key: tuple[str, str, str],
                      stamp: tuple[int, ...], deadline: float) -> sqlite3.Connection | None:
        existing = pool.get(key)
        if existing is None:
            return None
        if existing.stamp != stamp:
            self._evict_pooled_shard(key)
            raise RetrievalIntegrityError(f"index integrity mismatch: {key[0]}")
        if existing.in_use:
            return None
        try:
            existing.conn.set_progress_handler(lambda: 1 if self.clock() > deadline else 0, 10000)
        except BaseException:
            self._evict_pooled_shard(key)
            raise
        work = _QUERY.get()
        if work is not None:
            work.shards_opened += 1
        pool.move_to_end(key)
        existing.in_use = True
        return _PooledConnectionProxy(existing)  # type: ignore[return-value]

    def _keep_pooled(self, pool: OrderedDict[tuple[str, str, str], _PooledShardEntry], key: tuple[str, str, str],
                     stamp: tuple[int, ...], database: sqlite3.Connection) -> sqlite3.Connection:
        if key in pool:
            return database
        while len(pool) >= self._pooled_shards:
            evict_key = next((k for k, v in pool.items() if not v.in_use), None)
            if evict_key is None:
                return database
            _close_pooled_entry(pool.pop(evict_key))
        if self._map_shards:
            database.execute(f"PRAGMA mmap_size={_MAPPED_SHARD_BYTES}")
        entry = _PooledShardEntry(stamp=stamp, conn=database, in_use=True)
        pool[key] = entry
        return _PooledConnectionProxy(entry)  # type: ignore[return-value]

    def _verified_path(self, identity: Mapping[str, Any]) -> Path:
        from appsec_review.storage.shared import safe_path
        from appsec_review.storage.validation import verified_digest

        name = str(identity["name"])
        if name not in INDEX_NAMES:
            raise RequestError("invalid index name")
        key = _shard_key(identity)
        path = safe_path(self.run_root, identity["relative_path"])
        if not path.is_file():
            self._evict_pooled_shard(key)
            raise RequestError(f"index is unavailable: {name}")
        cache = self._shard_cache.get(key)
        if cache is not None:
            expected_stamp = cache.snapshot.stamp if cache.snapshot is not None else cache.verified_stamp
            if expected_stamp is not None and _file_stamp(path) != expected_stamp:
                self._evict_pooled_shard(key)
                raise RetrievalIntegrityError(f"index integrity mismatch: {name}")
        try:
            verified_digest(self.run_root, path, str(identity["sha256"]))
        except ValueError as exc:
            self._evict_pooled_shard(key)
            raise RetrievalIntegrityError(f"index integrity mismatch: {name}") from exc
        return path

    def _verified_database(self, identity: Mapping[str, Any], deadline: float) -> sqlite3.Connection:
        key = _shard_key(identity)
        try:
            with phase("file_checks"):
                path = self._verified_path(identity)
                current_stamp = _file_stamp(path)
        except BaseException:
            self._evict_pooled_shard(key)
            raise
        can_pool = (
            self.selection is None
            and sqlite3.connect is _DEFAULT_SQLITE_CONNECT
            and key in self._shard_cache
        )
        pool = self._thread_connection_pool() if can_pool else None
        if pool is not None:
            leased = self._lease_pooled(pool, key, current_stamp, deadline)
            if leased is not None:
                return leased
        name = identity["name"]
        uri = f"{path.as_uri()}?mode=ro&immutable=1"
        with activity("sqlite.open", path=path):
            database = connect_shard(uri, timeout=0.1)
        try:
            database.row_factory = sqlite3.Row
            database.execute("PRAGMA query_only=ON")
            cache = self._shard_cache.get(key)
            snapshot = cache.snapshot if cache is not None else None
            metadata = dict(snapshot.metadata if snapshot is not None and snapshot.stamp == _file_stamp(path)
                            else database.execute("SELECT key, value FROM metadata"))
            if (metadata.get("schema"), metadata.get("name"), metadata.get("fingerprint"),
                    metadata.get("shard_id", "default")) != (
                    identity["schema"], name, identity["fingerprint"], identity.get("shard_id", "default")):
                raise RetrievalIntegrityError(f"index metadata mismatch: {name}/{identity.get('shard_id', 'default')}")
            database.set_progress_handler(lambda: 1 if self.clock() > deadline else 0, 10000)
        except BaseException:
            database.close()
            raise
        return database if pool is None else self._keep_pooled(pool, key, current_stamp, database)

    def _verified_in_scope(self, cache: _ShardCache) -> bool:
        """Whether this shard's content, sources and policy are already verified for the current lookup.

        What is left to check on each use is that the file is still the same one.
        """
        if self.selection is None:
            return cache.snapshot_prevalidated
        from appsec_review.storage.validation import current_validation
        validation = current_validation(self.run_root)
        facts = validation.records.get(cache.selected_record_key) if validation is not None else None
        if facts is None:
            return False
        work = _QUERY.get()
        swift_enabled = work.swift_enabled if work is not None else None
        if swift_enabled is None:
            from appsec_review.swift_policy import swift_enabled_from_run
            swift_enabled = swift_enabled_from_run(self.run_root)
            if work is not None:
                work.swift_enabled = swift_enabled
        return facts.swift_enabled == swift_enabled

    @contextmanager
    def _routed_read(self, shard: Mapping[str, Any], deadline: float, *,
                     read_rows: bool = False, counts: bool = False
                     ) -> Iterator[tuple[_ShardSnapshot, sqlite3.Connection | None]]:
        """Consult this shard's facts under *this* caller's grants, including for negatives."""
        from appsec_review.storage.shared import safe_path

        key = _shard_key(shard)
        cache = self._shard_cache[key]
        fast_snapshot = cache.snapshot
        fast_build_counts = counts and (fast_snapshot is None or fast_snapshot.kind_counts is None)
        if (
            fast_snapshot is not None
            and not fast_build_counts
            and not read_rows
            and self._verified_in_scope(cache)
            and cache.raw_path_str is not None
            and cache.real_path_str is not None
        ):
            self._check_deadline(deadline, shard=shard)
            work = _QUERY.get()
            if work is not None:
                work.snapshot_cache_hits += 1
            with phase("file_checks"), activity("file.metadata", path=shard["relative_path"], digest=shard["sha256"]):
                try:
                    st = os.stat(cache.raw_path_str)
                except OSError as exc:
                    self._evict_pooled_shard(key)
                    raise RetrievalIntegrityError(f"index is unavailable: {key[0]}/{key[1]}") from exc
                if not stat_mod.S_ISREG(st.st_mode):
                    self._evict_pooled_shard(key)
                    raise RetrievalIntegrityError(f"index integrity mismatch: {key[0]}/{key[1]}")
                before_fast = (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
                if before_fast != fast_snapshot.stamp:
                    self._evict_pooled_shard(key)
                    raise RetrievalIntegrityError(f"index integrity mismatch: {key[0]}/{key[1]}")
            yield fast_snapshot, None
            return

        if fast_snapshot is not None and not fast_build_counts:
            # Lock-free warm read: _ShardSnapshot is immutable; read-only SQLite handles are per-caller.
            self._check_deadline(deadline, shard=shard)
            work = _QUERY.get()
            if work is not None:
                work.snapshot_cache_hits += 1
            with ExitStack() as stack:
                with phase("file_checks"), activity("file.metadata", path=shard["relative_path"], digest=shard["sha256"]):
                    path = safe_path(self.run_root, shard["relative_path"])
                    try:
                        before = _file_stamp(path)
                    except OSError as exc:
                        self._evict_pooled_shard(key)
                        raise RetrievalIntegrityError(f"index is unavailable: {key[0]}/{key[1]}") from exc
                    if before != fast_snapshot.stamp:
                        self._evict_pooled_shard(key)
                        raise RetrievalIntegrityError(f"index integrity mismatch: {key[0]}/{key[1]}")
                database = None
                if self.selection is not None:
                    if read_rows:
                        database = stack.enter_context(closing(self._database(shard, deadline)))
                    else:
                        from .index import _preflight_selected_shard
                        assert fast_snapshot.selected is not None
                        try:
                            with phase("selected_validation"):
                                _preflight_selected_shard(
                                    self.run_root, shard, selection=self.selection,
                                    manifest=self.manifest, facts=fast_snapshot.selected,
                                    precomputed_facts_key=cache.selected_facts_key,
                                )
                        except ValueError as exc:
                            raise RetrievalIntegrityError(str(exc)) from exc
                else:
                    if read_rows:
                        database = stack.enter_context(closing(self._database(shard, deadline)))
                    else:
                        from appsec_review.storage.validation import verified_digest
                        name = str(shard["name"])
                        if name not in INDEX_NAMES:
                            raise RequestError("invalid index name")
                        with phase("file_checks"):
                            if not path.is_file():
                                raise RequestError(f"index is unavailable: {name}")
                            try:
                                verified_digest(self.run_root, path, str(shard["sha256"]))
                            except ValueError as exc:
                                raise RetrievalIntegrityError(f"index integrity mismatch: {name}") from exc
                self._check_deadline(deadline, shard=shard)
                with activity("file.metadata", path=path):
                    if before != _file_stamp(path):
                        raise RetrievalIntegrityError(f"index changed during read: {key[0]}/{key[1]}")
                yield fast_snapshot, database
                self._check_deadline(deadline, shard=shard)
                with activity("file.metadata", path=path):
                    if before != _file_stamp(path):
                        raise RetrievalIntegrityError(f"index changed during read: {key[0]}/{key[1]}")
            return

        with ExitStack() as stack:
            with phase("shard_lock"), activity("inventory.shard_lock", path=shard["relative_path"]):
                if not cache.lock.acquire(timeout=max(0, deadline - self.clock())):
                    raise sqlite3.OperationalError("interrupted")
            try:
                self._check_deadline(deadline, shard=shard)
                database = None
                snapshot = cache.snapshot
                build_counts = counts and (snapshot is None or snapshot.kind_counts is None)
                work = _QUERY.get()
                if work is not None:
                    if snapshot is None or build_counts:
                        work.snapshot_cache_misses += 1
                    else:
                        work.snapshot_cache_hits += 1
                needs_database = snapshot is None or build_counts or read_rows
                with phase("file_checks"), activity("file.metadata", path=shard["relative_path"], digest=shard["sha256"]):
                    path = safe_path(self.run_root, shard["relative_path"])
                    try:
                        before = _file_stamp(path)
                    except OSError as exc:
                        self._evict_pooled_shard(key)
                        raise RetrievalIntegrityError(f"index is unavailable: {key[0]}/{key[1]}") from exc
                    # verified_digest can reuse a digest/admission in an ambient validation scope.
                    # Don't let that attest an in-place rewrite, even with size and mtime restored.
                    expected_stamp = snapshot.stamp if snapshot is not None else cache.verified_stamp
                    if expected_stamp is not None and before != expected_stamp:
                        self._evict_pooled_shard(key)
                        raise RetrievalIntegrityError(f"index integrity mismatch: {key[0]}/{key[1]}")
                captured = {}
                if self.selection is not None:
                    if snapshot is None:
                        database = stack.enter_context(closing(self._database(shard, deadline, capture=captured)))
                    elif needs_database:
                        database = stack.enter_context(closing(self._database(shard, deadline)))
                    else:
                        from .index import _preflight_selected_shard
                        assert snapshot.selected is not None
                        try:
                            with phase("selected_validation"):
                                _preflight_selected_shard(
                                    self.run_root, shard, selection=self.selection,
                                    manifest=self.manifest, facts=snapshot.selected,
                                    precomputed_facts_key=cache.selected_facts_key,
                                )
                        except ValueError as exc:
                            raise RetrievalIntegrityError(str(exc)) from exc
                if self.selection is None:
                    if needs_database:
                        database = stack.enter_context(closing(self._database(shard, deadline)))
                    else:
                        from appsec_review.storage.validation import verified_digest
                        name = str(shard["name"])
                        if name not in INDEX_NAMES:
                            raise RequestError("invalid index name")
                        with phase("file_checks"):
                            if not path.is_file():
                                raise RequestError(f"index is unavailable: {name}")
                            try:
                                verified_digest(self.run_root, path, str(shard["sha256"]))
                            except ValueError as exc:
                                raise RetrievalIntegrityError(f"index integrity mismatch: {name}") from exc
                if snapshot is None:
                    assert database is not None
                    with phase("sqlite"), activity("sqlite.read", path=path):
                        metadata = tuple((k, v) for k, v in database.execute("SELECT key, value FROM metadata"))
                        coverage = tuple((a, s, g) for a, s, g in database.execute(
                            "SELECT area, status, gap FROM coverage ORDER BY area, status, gap"))
                    snapshot = _ShardSnapshot(before, metadata, coverage,
                                              MappingProxyType(captured) if self.selection is not None else None)
                if build_counts:
                    assert database is not None
                    with phase("sqlite"), activity("sqlite.read", path=path):
                        kinds, projections = shard_counts(self.run_root, path, shard, database, wait=work is None)
                        snapshot = replace(snapshot, kind_counts=kinds, projection_counts=projections)
                self._check_deadline(deadline, shard=shard)
                with activity("file.metadata", path=path):
                    if before != _file_stamp(path):
                        raise RetrievalIntegrityError(f"index changed during read: {key[0]}/{key[1]}")
                cache.snapshot = snapshot
            finally:
                cache.lock.release()
            yield snapshot, database
            self._check_deadline(deadline, shard=shard)
            with activity("file.metadata", path=path):
                if before != _file_stamp(path):
                    raise RetrievalIntegrityError(f"index changed during read: {key[0]}/{key[1]}")

    def _verified_shard_stamps(
        self, names: Iterable[str],
    ) -> tuple[tuple[tuple[str, str, str], tuple[int, ...]], ...]:
        stamps: list[tuple[tuple[str, str, str], tuple[int, ...]]] = []
        for name in names:
            if name not in dict.keys(self.indexes):
                continue
            for shard in dict.__getitem__(self.indexes, name):
                skey = _shard_key(shard)
                sc = self._shard_cache.get(skey)
                if sc is not None:
                    st = sc.snapshot.stamp if sc.snapshot is not None else sc.verified_stamp
                    if st is not None:
                        stamps.append((skey, st))
        return tuple(stamps)

    def _all_shards_prevalidated(
        self,
        verified_shards: Sequence[tuple[tuple[str, str, str], tuple[int, ...]]],
    ) -> bool:
        return self.selection is None and all(
            (sc := self._shard_cache.get(skey)) is not None and sc.snapshot_prevalidated
            for skey, _st in verified_shards
        )

    def _preflight_cached_shards(
        self,
        verified_shards: Sequence[tuple[tuple[str, str, str], tuple[int, ...]]],
        deadline: float,
    ) -> None:
        for skey, expected_stamp in verified_shards:
            shard = self._shard_by_key.get(skey)
            if shard is None:
                raise RetrievalIntegrityError(f"index shard is unavailable: {skey[0]}/{skey[1]}")
            with self._routed_read(shard, deadline, read_rows=False) as (facts, _):
                if facts.stamp != expected_stamp:
                    self._evict_pooled_shard(skey)
                    raise RetrievalIntegrityError(f"index integrity mismatch: {skey[0]}/{skey[1]}")

    @staticmethod
    def _work_counts_for_rows(rows: Iterable[Mapping[str, Any]]) -> tuple[tuple[str, int], ...]:
        prov_gaps = 0
        obs_refs = 0
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            if row.get("kind") == EntityKind.TOOL_OBSERVATION.value:
                payload = row.get("payload")
                if isinstance(payload, Mapping):
                    if payload.get("provenance_gaps"):
                        prov_gaps += 1
                    common = payload.get("common")
                    if isinstance(common, Mapping) and isinstance(common.get("evidence_refs"), Sequence):
                        obs_refs += len(common["evidence_refs"])
        counts: list[tuple[str, int]] = []
        if prov_gaps:
            counts.append(("provenance_gaps", prov_gaps))
        if obs_refs:
            counts.append(("observation_references", obs_refs))
        return tuple(counts)

    def _check_deadline(self, deadline: float, *, shard: Mapping[str, Any] | None = None) -> None:
        if self.clock() > deadline:
            with activity("retrieval.deadline", path=shard["relative_path"] if shard else None,
                          digest=shard["sha256"] if shard else None):
                raise sqlite3.OperationalError("interrupted")

    def _cursor(self, offset: int, request_hash: str, *, position: Any = None) -> str:
        value = {"offset": offset, "request": request_hash}
        if position is not None:
            value["position"] = position
        payload = canonical_json(value)
        signature = hmac.new(self._cursor_key, payload, hashlib.sha256).digest()
        return base64.urlsafe_b64encode(payload + signature).decode().rstrip("=")

    @staticmethod
    def _request_hash(tool: str, parameters: Mapping[str, Any]) -> str:
        """The list a request reads. A cursor is a position in that list, so it holds for any page size."""
        stable = {key: value for key, value in parameters.items() if key not in ("cursor", "limit")}
        return hashlib.sha256(canonical_json({"tool": tool, **stable})).hexdigest()

    @staticmethod
    def _query_hash(tool: str, parameters: Mapping[str, Any]) -> str:
        """The query as it was asked, page size included."""
        stable = {key: value for key, value in parameters.items() if key != "cursor"}
        return hashlib.sha256(canonical_json({"tool": tool, **stable})).hexdigest()

    def _offset(self, cursor: str | None, request_hash: str) -> int:
        return self._cursor_state(cursor, request_hash)["offset"]

    def _cursor_state(self, cursor: str | None, request_hash: str) -> dict[str, Any]:
        if cursor is None:
            return {"offset": 0}
        try:
            raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
            payload, signature = raw[:-32], raw[-32:]
            if not hmac.compare_digest(signature, hmac.new(self._cursor_key, payload, hashlib.sha256).digest()):
                raise ValueError
            value = json.loads(payload)
            if value.get("request") != request_hash or not isinstance(value.get("offset"), int) or value["offset"] < 0:
                raise ValueError
            return value
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            raise CursorError("invalid or tampered cursor") from exc

    def _names(self, requested: Iterable[str] | None, *, empty_is_all: bool = True) -> tuple[str, ...]:
        names = tuple(self.indexes if requested is None or (empty_is_all and not requested) else requested)
        if len(names) != len(set(names)):
            raise RequestError("index selection is duplicated")
        if any(name not in INDEX_NAMES for name in names):
            raise RequestError("invalid index selection")
        return tuple(sorted(names))

    @staticmethod
    def _entity(row: sqlite3.Row, index: str) -> dict[str, Any]:
        raw = json.loads(row["payload_json"])
        if index == "tags" and (raw.get("privacy_metadata_only") is True
                                or privacy_tag(row["name"]) or privacy_tag(raw.get("tag"))):
            raw = assignment_metadata(raw, subject_only=row["kind"] != EntityKind.TAG_ASSIGNMENT.value)
        if index == "precomputed" and isinstance(raw.get("result"), Mapping) \
                and raw["result"].get("schema") == BOUNDARY_SCHEMA:
            raw["result"] = _shown_boundary(raw["result"])
        payload = RetrievalCore._safe_payload(raw)
        if row["kind"] == EntityKind.TOOL_OBSERVATION.value:
            from .observations import observation_projection
            if "common" not in raw:
                payload["common"] = RetrievalCore._safe_common(observation_projection(raw).as_dict())
                payload["provenance_gaps"] = ["provenance_unavailable"]
                count_work("provenance_gaps")
        value = {
            "identity": row["identity"], "kind": row["kind"], "native_id": row["native_id"],
            "name": row["name"], "payload": payload, "index": index,
        }
        if index == "tags" and raw.get("privacy_metadata_only") is True:
            if row["kind"] != EntityKind.TAG_ASSIGNMENT.value:
                name = row["path"] if "path" in row.keys() and row["path"] else row["kind"]
                value.update(native_id=row["identity"], name=name)
            else:
                assignment_id = raw.get("assignment_id")
                value.update(name=raw["tag"] if privacy_tag(raw.get("tag")) else row["kind"],
                             native_id=assignment_id if isinstance(assignment_id, str)
                             and re.fullmatch(r"tag:[0-9a-f]{64}", assignment_id) else row["identity"])
        if "path" in row.keys() and row["path"] is not None:
            value["location"] = {key: row[key] for key in (
                "path", "file_sha256", "start_byte", "end_byte", "start_line", "end_line",
                "start_column", "end_column", "mapping_method", "confidence", "ambiguous",
            )}
            if "producer_location_json" in row.keys() and row["producer_location_json"]:
                from .source_resolution import source_native
                native = json.loads(row["producer_location_json"])
                if isinstance(native, Mapping) and ("source_backing" in native or "source_domain" in native):
                    value["location"]["producer_location"] = source_native(native)
        else:
            value["artifact_reference"] = {"index": index, "identity": row["identity"]}
        return value

    def _focus_boundary(self, item: dict[str, Any], result: Any, path: str | None) -> None:
        """Make a boundary found through ``path`` show that file among the few it lists."""
        if path is not None and isinstance(result, Mapping) and result.get("schema") == BOUNDARY_SCHEMA:
            item["payload"]["result"] = self._safe_payload(_shown_boundary(result, path), depth=1)

    @staticmethod
    def _safe_common(value: Any) -> dict[str, Any]:
        from appsec_review.interchange import observation_metadata_from_mapping
        common = observation_metadata_from_mapping(value).as_dict()
        # Only safe run-relative paths under jobs/... or data/... are allowed in observation references.
        references = common["evidence_refs"]
        for reference in references:
            for field in ("artifact", "execution_reference", "retention_receipt"):
                artifact = reference[field]
                if artifact is None:
                    continue
                path = str(artifact.get("path", ""))
                if not path or path.startswith("/") or ".." in Path(path).parts:
                    raise RetrievalIntegrityError("common observation artifact path is outside its allowed namespace")
                if not (path.startswith("jobs/") or path.startswith("data/")):
                    raise RetrievalIntegrityError("common observation artifact path is outside its allowed namespace")
                if field == "artifact" and path.startswith("data/shared/objects/") and path != f"data/shared/objects/{artifact['sha256']}":
                    raise RetrievalIntegrityError("common native artifact identity mismatch")
        count_work("observation_references", len(references))
        return common

    @staticmethod
    def _safe_payload(value: Any, *, depth: int = 0) -> Any:
        """Defense in depth: never serialize protected command or raw-content fields."""
        if depth > 6:
            return "<truncated>"
        if isinstance(value, Mapping):
            return {str(key)[:128]: (RetrievalCore._safe_common(child) if key == "common" and depth == 0
                                   else RetrievalCore._safe_payload(child, depth=depth + 1))
                    for key, child in list(value.items())[:200]
                    if not _DENIED_PAYLOAD_FIELD.fullmatch(str(key)) and str(key) != "path"}
        if isinstance(value, (list, tuple)):
            return [RetrievalCore._safe_payload(child, depth=depth + 1) for child in list(value)[:500]]
        return sanitize_producer_data(value, depth=depth)

    def _envelope(self, *, tool: str, results: list[dict[str, Any]], gaps: Iterable[str],
                  started: float, request_hash: str, offset: int = 0, has_more: bool = False,
                  truncated: bool = False, page_cursors: list[str] | None = None,
                  status: str = "ok") -> dict[str, Any]:
        unique_gaps, gaps_truncated = bound_envelope_coverage_gaps(
            gaps,
            legacy_dfd_withheld=self._legacy_dfd_withheld,
        )
        response = {
            "schema": RESPONSE_SCHEMA, "tool": tool, "run_id": self.run_id,
            "gaps_truncated": gaps_truncated, "status": status,
            "index_manifest": {"schema": self.manifest["schema"], "sha256": self.manifest_sha256,
                               "content_sha256": self.manifest["content_sha256"]},
            "indexes": [{key: value[key] for key in ("name", "schema", "sha256", "fingerprint", "shard_id")}
                        for value in self.manifest["indexes"]],
            "results": results, "pagination": {"next_cursor": None}, "coverage_gaps": unique_gaps,
            "truncated": truncated, "duration_ms": max(0, int((self.clock() - started) * 1000)),
        }

        def continuation() -> str:
            return (page_cursors[len(response["results"])] if page_cursors is not None
                    else self._cursor(offset + len(response["results"]), request_hash))

        if has_more:
            response["pagination"]["next_cursor"] = continuation()
        if self.limits.max_response_bytes is not None:
            byte_gap = "response byte budget reached; trailing results were withheld (continue with the cursor)"
            while len(canonical_json(response)) > self.limits.max_response_bytes and response["results"]:
                response["results"].pop()
                response["truncated"] = True
                if byte_gap not in response["coverage_gaps"]:
                    response["coverage_gaps"].append(byte_gap)
                response["pagination"]["next_cursor"] = continuation()
            if len(canonical_json(response)) > self.limits.max_response_bytes:
                response["gaps_truncated"] = bool(response["coverage_gaps"])
                response["coverage_gaps"] = ["response metadata exceeded byte budget"]
                response["indexes"] = []
        return response

    @contextmanager
    def _query_scope(self, tool: str, parameters: Mapping[str, Any], *, query_sha256: str | None = None,
                     filters: Mapping[str, Any] | None = None, indexes: Iterable[str] = ()) -> Iterator[_QueryWork]:
        parent = _QUERY.get()
        started = self.clock()
        work = _QueryWork(tool, query_sha256 or self._query_hash(tool, parameters), started, self.indexes,
                          list_hash=self._request_hash(tool, parameters))
        if (waited_ms := _WORKER_WAIT_MS.get()) is not None:
            work.worker_wait_ms = waited_ms
            _WORKER_WAIT_MS.set(None)
        # A bounded query can time out before it reaches the first shard in its declared index set.
        for name in indexes:
            work.consider(name)
        if filters is None:
            filters = {key: value for key, value in parameters.items() if key not in {"query", "cursor"}}
        token = _QUERY.set(work)
        try:
            yield work
            if work.response is None:
                raise RuntimeError("retrieval query missing completion")
        except Exception as exc:
            timed_out = (isinstance(exc, RetrievalGap) and isinstance(exc.__cause__, sqlite3.OperationalError)
                         and "interrupted" in str(exc.__cause__).lower())
            self._audit(work, parent, filters, {"status": "timeout" if timed_out else "error",
                        "truncated": timed_out, "coverage_gaps": [str(exc)] if timed_out else [],
                        "error_class": type(exc).__name__, "error": str(exc)[:AUDIT_GAP_CHARS]})
            raise
        else:
            if work.response.get("status") != "timeout":
                work_finished()
            self._audit(work, parent, filters, work.response, duration_ms=work.duration_ms,
                        result_count=work.result_count)
        finally:
            _QUERY.reset(token)
            if parent is not None:
                parent.include(work)

    @contextmanager
    def application_query(self, tool: str, parameters: Mapping[str, Any], *, query_sha256: str | None = None
                          ) -> Iterator[Callable[[Mapping[str, Any]], None]]:
        """Enclose an application fan-out. Complete it once with its final (possibly bounded) response."""
        with self._query_scope(tool, parameters, query_sha256=query_sha256) as work:
            yield work.complete

    def _audit(self, work: _QueryWork, parent: _QueryWork | None, filters: Mapping[str, Any],
               response: Mapping[str, Any], *, duration_ms: int | None = None, result_count: int | None = None) -> None:
        invocation = _ACTIVE_MCP.get()
        event = "RETRIEVAL_SUBOP_COMPLETED" if parent or invocation else "RETRIEVAL_QUERY"
        if duration_ms is None:
            duration_ms = max(0, int((self.clock() - work.started) * 1000))
        # The run-wide pipeline log is read by later jobs and by reporting; an audit record stays small.
        # The full gap list is in the response the caller received; here it is counted, hashed and sampled.
        gaps = [str(item) for item in response.get("coverage_gaps", ())]
        caller = _CALLER.get()
        self.log.write(event, run_id=self.run_id, job_id=caller.get("job_id", "retrieval"), trigger="mcp",
                       orchestrator="retrieval", details={
                            **caller, **work.metrics(), **(work.diagnostics or {}), "status": response.get("status", "ok"),
                            **({} if work.worker_wait_ms is None else {"worker_wait_ms": work.worker_wait_ms}),
                            **{key: response[key] for key in ("error_class", "error") if response.get(key)},
                            "mcp_tool": work.tool, "manifest_sha256": self.manifest_sha256,
                            "query_sha256": work.request_hash, "filters": filters,
                            "result_count": len(response.get("results", ())) if result_count is None else result_count,
                            "gap_count": len(gaps),
                            "gaps_sha256": hashlib.sha256(canonical_json(gaps)).hexdigest(),
                            "gaps": [gap[:AUDIT_GAP_CHARS] for gap in gaps[:AUDIT_GAP_SAMPLE]],
                            "truncated": bool(response.get("truncated")), "duration_ms": duration_ms,
                            "gaps_truncated": bool(response.get("gaps_truncated")),
                            "parent_tool": parent.tool if parent else None,
                            "parent_query_sha256": parent.request_hash if parent else None,
                            "parent_invocation_id": invocation.get("mcp_invocation_id") if invocation else None,
                            "mcp_session_id": invocation.get("mcp_session_id") if invocation else self.mcp_session_id,
                       })

    _TOOL_INDEXES: dict[str, tuple[str, ...]] = {
        "query_artifacts": ("artifacts", "observations", "evidence"),
        "query_ci_configuration": ("observations", "evidence"),
        "query_codeql": ("observations",),
        "query_change_context": ("history",),
        "query_hotspots": ("priority",),
        "query_precomputed": ("precomputed",),
        "query_observations": ("observations", "precomputed"),
        dfd_controls.QUERY: ("observations",),
        "query_dataset_inventory": ("inventory",),
        "query_build_security": ("build_security",),
        "query_threat_boundaries": ("precomputed",),
        "query_owasp_gaps": ("precomputed",),
        "query_doc_drift": ("precomputed", "observations"),
        "query_engineering_signals": ("precomputed", "history", "priority", "analysis", "observations", "evidence"),
        "query_sca_reachability": ("precomputed", "components", "observations", "inventory"),
        "query_sanitizer_readiness": ("build_security", "inventory"),
        "query_code_graph": ("graph",),
        "query_cpg_slice": ("analysis",),
        "query_call_paths": ("analysis",),
        "cited_cpg_nodes": ("analysis",),
        "query_syntax": ("analysis",),
        "query_cfg_function": ("analysis",),
        "query_guard_dominators": ("analysis",),
        "query_debug_symbols": ("debug_symbols",),
        "list_codeql_databases": ("graph",),
        "query_codeql_neighborhood": ("graph",),
    }

    def _declared_indexes(self, tool: str, parameters: Mapping[str, Any]) -> Iterable[str]:
        if tool == "trace":
            return self.indexes
        if tool in {"read_excerpt", "resolve_evidence", "expand"}:
            return ()
        if "indexes" in parameters:
            selected = parameters["indexes"]
            return selected if selected else self.indexes
        if tool == "query_debug_symbols" and parameters.get("mode") == "graph_links":
            return ("debug_symbols", "graph")
        if tool == "query_engineering_signals":
            fam = parameters.get("signal_family")
            names: list[str] = []
            if fam in {None, "history", "change_context"}:
                names.extend(("precomputed", "history"))
            if fam in {None, "priority"}:
                names.append("priority")
            if fam in {None, "test_coverage", "profile"}:
                names.extend(("analysis", "observations", "evidence"))
            return names
        return self._TOOL_INDEXES.get(tool, ())

    def _execute(self, tool: str, parameters: Mapping[str, Any], operation: Callable[[float], tuple], *,
                 cache: bool = True) -> dict[str, Any]:
        indexes = self._declared_indexes(tool, parameters)
        with self._query_scope(tool, parameters, indexes=indexes) as work:
            cacheable = cache and tool in {"find", "trace"} and self._can_use_router_cache()
            cache_key = (
                (tool, work.request_hash, parameters.get("cursor"), self.limits)
                if cacheable
                else None
            )
            if cache_key is not None:
                cached = self._query_cache.get(cache_key)
                if isinstance(cached, CachedQueryEntry):
                    from appsec_review.storage.validation import validation_scope
                    started = work.started
                    deadline = started + self.limits.timeout_ms / 1000
                    try:
                        if self._all_shards_prevalidated(cached.verified_shards):
                            self._check_deadline(deadline)
                            self._preflight_cached_shards(cached.verified_shards, deadline)
                        else:
                            with validation_scope(self.run_root, snapshot=self._validation_snapshot):
                                self._check_deadline(deadline)
                                self._preflight_cached_shards(cached.verified_shards, deadline)
                        if cached.route_cache_hit is not None:
                            work.route(cached.route_cache_hit)
                        for wk, wn in cached.work_counts:
                            count_work(wk, wn)
                        response = self._envelope(
                            tool=work.tool,
                            results=deep_clone_json(list(cached.results)),
                            gaps=list(cached.gaps),
                            started=started,
                            request_hash=work.list_hash,
                            offset=cached.offset,
                            has_more=cached.has_more,
                            truncated=cached.operation_truncated,
                            page_cursors=list(cached.page_cursors) if cached.page_cursors is not None else None,
                            status="ok",
                        )
                    except sqlite3.OperationalError as exc:
                        if "interrupted" not in str(exc).lower():
                            raise
                        response = self._envelope(
                            tool=work.tool,
                            results=[],
                            gaps=["query execution-time budget exceeded"],
                            started=started,
                            request_hash=work.list_hash,
                            offset=0,
                            has_more=False,
                            truncated=True,
                            status="timeout",
                        )
                    work.complete(response, duration_ms=response["duration_ms"])
                    return response

            captured_outcome: list[tuple[Any, ...]] = []
            if cache_key is not None:
                orig_op = operation

                def capturing_op(dl: float) -> tuple[Any, ...]:
                    out = orig_op(dl)
                    captured_outcome.append(out)
                    return out

                response = self._execute_response(work, capturing_op)
            else:
                response = self._execute_response(work, operation)

            if cache_key is not None and response.get("status") == "ok" and captured_outcome:
                out = captured_outcome[0]
                if len(out) == 6:
                    c_res, c_gaps, c_more, c_off, c_trunc, c_cursors = out
                elif len(out) == 5:
                    c_res, c_gaps, c_more, c_off, c_trunc = out
                    c_cursors = None
                else:
                    c_res, c_gaps, c_more, c_off = out
                    c_trunc, c_cursors = False, None
                verified_names = (
                    parameters["indexes"]
                    if "indexes" in parameters and parameters["indexes"]
                    else tuple(dict.keys(self.indexes))
                )
                entry = make_cached_query_entry(
                    results=c_res,
                    gaps=c_gaps,
                    has_more=c_more,
                    offset=c_off,
                    operation_truncated=c_trunc,
                    page_cursors=c_cursors,
                    verified_shards=self._verified_shard_stamps(verified_names),
                    snapshot_hits=work.snapshot_cache_hits,
                    route_cache_hit=work.route_cache_hit,
                    work_counts=self._work_counts_for_rows(c_res),
                )
                self._query_cache.put(cache_key, entry)
            work.complete(response, duration_ms=response["duration_ms"])
            return response

    def _execute_response(self, work: _QueryWork, operation: Callable[[float], tuple]) -> dict[str, Any]:
        started = work.started
        deadline = started + self.limits.timeout_ms / 1000
        page_cursors = None
        from appsec_review.storage.validation import validation_scope

        try:
            with validation_scope(self.run_root, snapshot=self._validation_snapshot):
                outcome = operation(deadline)
            if len(outcome) == 6:
                # Keyset pages supply a cursor at each result boundary, including the empty
                # prefix, so byte-budget withholding cannot skip unreturned results.
                results, gaps, has_more, offset, operation_truncated, page_cursors = outcome
            elif len(outcome) == 5:
                results, gaps, has_more, offset, operation_truncated = outcome
            else:
                results, gaps, has_more, offset = outcome
                operation_truncated = False
            timed_out = False
        except sqlite3.OperationalError as exc:
            if "interrupted" not in str(exc).lower():
                raise
            results, gaps, has_more, offset, timed_out, operation_truncated = (
                [], ["query execution-time budget exceeded"], False, 0, True, False)
        return self._envelope(tool=work.tool, results=results, gaps=gaps, started=started,
                              request_hash=work.list_hash, offset=offset, has_more=has_more,
                              truncated=timed_out or operation_truncated, page_cursors=page_cursors,
                              status="timeout" if timed_out else "ok")

    def search(self, *, query: str, indexes: Iterable[str] | None = None, kinds: Iterable[str] = (),
               limit: int = 20, cursor: str | None = None) -> dict[str, Any]:
        expression = search_expression(query)
        if not expression:
            raise RequestError("search query requires searchable terms")
        if not 1 <= limit <= self.limits.max_results:
            raise RequestError("result limit exceeds bound")
        names, kind_values = self._names(indexes), tuple(kinds)
        for kind in kind_values:
            EntityKind(kind)
        parameters = {"query": query, "indexes": names, "kinds": kind_values, "limit": limit, "cursor": cursor}
        request_hash = self._request_hash("search", parameters)
        offset = self._offset(cursor, request_hash)

        def operation(deadline: float):
            found: list[tuple[int, float, str, str, str, sqlite3.Row]] = []
            gaps: list[str] = ["accepted index set is empty"] if not names else []
            for name in names:
                self._check_deadline(deadline)
                if name not in self.indexes:
                    gaps.append(f"{name} index is unavailable")
                    continue
                use_router = self._can_use_router_cache()
                for shard in self.indexes[name]:
                    shard_id_val = str(shard.get("shard_id", "default"))
                    if use_router:
                        with self._routed_read(shard, deadline, read_rows=False) as (facts, _):
                            prof = self._router.get_profile(
                                shard, facts, open_db=lambda s=shard: self._database(s, deadline)
                            )
                            gaps.extend(
                                f"{name}/{shard_id_val}: {g}"
                                for g in self._router.shard_gaps(shard, facts, incomplete_only=True)
                            )
                            if not prof.entity_kinds or (
                                kind_values and prof.entity_kinds.isdisjoint(kind_values)
                            ):
                                continue
                    with closing(self._database(shard, deadline)) as database:
                        found.extend(
                            (tier, rank, row["identity"], shard_id_val, name, row) for tier, rank, row in
                            self._search_rows(database, expression, kind_values, offset + limit + 1)
                        )
                        if not use_router:
                            gaps.extend(f"{name}/{shard_id_val}: {item['gap']}"
                                        for item in database.execute(
                                "SELECT gap FROM coverage WHERE gap IS NOT NULL AND status != 'complete'"))
                    if not use_router:
                        gaps.extend(f"{name}/{shard_id_val}: {gap}"
                                    for gap in shard.get("gaps", ()))
            found.sort(key=lambda item: item[:4])
            ordered: list[dict[str, Any]] = []
            third_party: list[tuple[float, str, str, Any]] = []
            # An entity can turn out to be third-party code by its name as well. Only entities up to the end of
            # the page are built.
            for tier, rank, identity, shard_id, index_name, row in found:
                if len(ordered) >= offset + limit:
                    break
                if tier:
                    third_party.append((rank, identity, shard_id, (row, index_name)))
                    continue
                value = {**self._entity(row, index_name), "shard_id": shard_id}
                if _is_third_party_search_entity(value):
                    third_party.append((rank, identity, shard_id, value))
                else:
                    ordered.append(value)
            third_party.sort(key=lambda item: item[:3])
            for _rank, _identity, shard_id, value in third_party[:max(0, offset + limit - len(ordered))]:
                ordered.append(value if isinstance(value, dict)
                               else {**self._entity(*value), "shard_id": shard_id})
            return ordered[offset:], gaps, len(found) > offset + limit, offset
        return self._execute("search", parameters, operation)

    @staticmethod
    def _search_rows(database: sqlite3.Connection, expression: str, kinds: Sequence[str],
                     wanted: int) -> list[tuple[int, float, sqlite3.Row]]:
        """The first ``wanted`` matches of one shard by third-party path, rank and identity."""
        # The rank needs the full-text index alone. The matches are then looked at from the best one on, until
        # enough of them are outside third-party code: a common word has over a million matches.
        ranked = database.execute(
            "SELECT identity, bm25(search_fts) AS rank FROM search_fts WHERE search_fts MATCH ? "
            "ORDER BY rank, identity", (expression,))
        kind_filter = f" AND e.kind IN ({','.join('?' for _ in kinds)})" if kinds else ""
        tiers: tuple[list[tuple[str, float]], list[tuple[str, float]]] = ([], [])
        while len(tiers[0]) < wanted and (batch := ranked.fetchmany(_SEARCH_RANKED_BATCH)):
            tier_of = {identity: tier for identity, tier in database.execute(
                f"SELECT e.identity, {_SEARCH_PATH_TIER_SQL} FROM entities e "
                "LEFT JOIN locations l ON l.entity_id=e.identity "
                f"WHERE e.identity IN ({','.join('?' for _ in batch)}){kind_filter}",
                [*(identity for identity, _rank in batch), *kinds])}
            for identity, rank in batch:
                if identity in tier_of:
                    tiers[tier_of[identity]].append((identity, rank))
        chosen = [(tier, rank, identity) for tier in (0, 1) for identity, rank in tiers[tier]][:wanted]
        rows: dict[str, sqlite3.Row] = {}
        for start in range(0, len(chosen), _SEARCH_RANKED_BATCH):
            batch = [identity for _tier, _rank, identity in chosen[start:start + _SEARCH_RANKED_BATCH]]
            rows.update((row["identity"], row) for row in database.execute(
                "SELECT e.*, l.* FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity "
                f"WHERE e.identity IN ({','.join('?' for _ in batch)})", batch))
        return [(tier, float(rank), rows[identity]) for tier, rank, identity in chosen]

    def _exact_rows(self, identities: frozenset[str], names: tuple[str, ...], deadline: float, *,
                    kind=None, name=None, path=None, auto_scope: bool = False, offset: int = 0):
        matches: dict[str, list[dict[str, Any]]] = {eid: [] for eid in identities}
        if not names:
            self._check_deadline(deadline)
            return matches, ["accepted index set is empty"]
        conditions, filters = [], []
        for column, value in (("e.kind", kind), ("e.name", name), ("l.path", path)):
            if value is not None:
                conditions.append(f" AND {column}=?")
                filters.append(value)
        if not auto_scope or not identities:
            gaps: list[str] = []
            for index in names:  # names and shards are sorted: first match agrees with find's tie-break.
                self._check_deadline(deadline)
                if index not in self.indexes:
                    gaps.append(f"{index} index is unavailable")
                    continue
                self._index_exact_rows(index, identities, deadline, matches, gaps, conditions, filters)
            self._check_deadline(deadline)
            return matches, gaps

        gaps_by_index: dict[str, list[str]] = {index: [] for index in names}
        available = {index for index in names if index in self.indexes}
        probed: set[str] = set()
        while True:
            unresolved = frozenset(eid for eid in identities if len(matches[eid]) <= offset)
            if not unresolved:
                break
            next_index = next(
                (
                    idx
                    for eid in sorted(unresolved)
                    for idx in preferred_indexes_for_identity(eid)
                    if idx in available and idx not in probed
                ),
                None,
            )
            if next_index is None:
                break
            probed.add(next_index)
            self._check_deadline(deadline)
            self._index_exact_rows(
                next_index, unresolved, deadline, matches, gaps_by_index[next_index], conditions, filters
            )

        if self._can_use_router_cache():
            while True:
                unresolved = frozenset(eid for eid in identities if len(matches[eid]) <= offset)
                if not unresolved:
                    break
                unresolved_kinds = {ik for eid in unresolved if (ik := identity_kind(eid)) is not None}
                if not unresolved_kinds:
                    break
                routed_idx = next(
                    (
                        idx
                        for idx in names
                        if idx in available
                        and idx not in probed
                        and any(
                            (sc := self._shard_cache.get(_shard_key(s))) is None
                            or sc.snapshot is None
                            or not self._router.get_profile(s, sc.snapshot).entity_kinds.isdisjoint(unresolved_kinds)
                            for s in dict.__getitem__(self.indexes, idx)
                        )
                    ),
                    None,
                )
                if routed_idx is None:
                    break
                probed.add(routed_idx)
                self._check_deadline(deadline)
                self._index_exact_rows(
                    routed_idx, unresolved, deadline, matches, gaps_by_index[routed_idx], conditions, filters
                )

        for index in names:
            if index in probed:
                continue
            self._check_deadline(deadline)
            if index not in self.indexes:
                gaps_by_index[index].append(f"{index} index is unavailable")
                continue
            unresolved = frozenset(eid for eid in identities if len(matches[eid]) <= offset)
            if unresolved:
                if self._can_use_router_cache():
                    unresolved_kinds = {ik for eid in unresolved if (ik := identity_kind(eid)) is not None}
                    all_shards = self.indexes[index]
                    if len(unresolved_kinds) == len(unresolved) and all(
                        (sc := self._shard_cache.get(_shard_key(s))) is not None
                        and sc.snapshot is not None
                        and self._router.get_profile(s, sc.snapshot).entity_kinds.isdisjoint(unresolved_kinds)
                        for s in all_shards
                    ):
                        self._collect_index_gaps(index, deadline, gaps_by_index[index])
                        continue
                self._index_exact_rows(
                    index, unresolved, deadline, matches, gaps_by_index[index], conditions, filters
                )
            else:
                self._collect_index_gaps(index, deadline, gaps_by_index[index])

        self._check_deadline(deadline)
        return matches, [gap for index in names for gap in gaps_by_index[index]]

    def _collect_index_gaps(self, index: str, deadline: float, gaps: list[str]) -> None:
        for shard in self.indexes[index]:
            key = _shard_key(shard)
            with self._routed_read(shard, deadline, read_rows=False) as (facts, _):
                gaps.extend(f"{index}/{key[1]}: {gap}" for gap in self._router.shard_gaps(shard, facts, incomplete_only=True))

    def _can_skip_route_build_unlocked(self, index: str, identity_count: int) -> bool:
        total = 0
        for shard in self.indexes[index]:
            cache = self._shard_cache.get(_shard_key(shard))
            if cache is None or cache.snapshot is None:
                return False
            count = _shard_entity_count(cache.snapshot)
            if count is None:
                return False
            total += count
        return total > _EAGER_ROUTE_CACHE_MAX_ROWS and identity_count * 4 < total

    def _index_exact_rows(self, index, identities, deadline, matches, gaps, conditions, filters):
        cache = self._routes[index]
        work = _QUERY.get()
        routes = cache.by_identity
        if routes is None and self._can_skip_route_build_unlocked(index, len(identities)):
            if work is not None:
                work.route(False)
            sorted_ids = sorted(identities)
            use_router = self._can_use_router_cache()
            id_kinds = [(eid, identity_kind(eid)) for eid in sorted_ids]
            for shard in self.indexes[index]:
                key = _shard_key(shard)
                if use_router:
                    with self._routed_read(shard, deadline, read_rows=False) as (facts, _):
                        prof = self._router.get_profile(shard, facts)
                        gaps.extend(
                            f"{index}/{key[1]}: {gap}"
                            for gap in self._router.shard_gaps(shard, facts, incomplete_only=True)
                        )
                        shard_ids = [
                            eid for eid, ik in id_kinds
                            if ik is None or ik in prof.entity_kinds
                        ]
                        if not shard_ids:
                            continue
                    with closing(self._database(shard, deadline)) as db:
                        for start in range(0, len(shard_ids), 500):
                            self._check_deadline(deadline)
                            batch = shard_ids[start:start + 500]
                            slots = ",".join("?" for _ in batch)
                            sql = ("SELECT e.*, l.* FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity "
                                   f"WHERE e.identity IN ({slots})" + "".join(conditions) + " ORDER BY e.identity")
                            for row in db.execute(sql, [*batch, *filters]):
                                item = self._entity(row, index)
                                item["shard_id"] = key[1]
                                matches[item["identity"]].append(item)
                else:
                    with self._routed_read(shard, deadline, read_rows=bool(sorted_ids)) as (facts, db):
                        gaps.extend(f"{index}/{key[1]}: {gap}" for gap in self._router.shard_gaps(shard, facts, incomplete_only=True))
                        for start in range(0, len(sorted_ids), 500):
                            self._check_deadline(deadline)
                            batch = sorted_ids[start:start + 500]
                            slots = ",".join("?" for _ in batch)
                            sql = ("SELECT e.*, l.* FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity "
                                   f"WHERE e.identity IN ({slots})" + "".join(conditions) + " ORDER BY e.identity")
                            assert db is not None
                            for row in db.execute(sql, [*batch, *filters]):
                                item = self._entity(row, index)
                                item["shard_id"] = key[1]
                                matches[item["identity"]].append(item)
            return

        with ExitStack() as stack:
            if routes is None:
                if not cache.lock.acquire(timeout=max(0, deadline - self.clock())):
                    raise sqlite3.OperationalError("interrupted")
                stack.callback(cache.lock.release)
                routes = cache.by_identity
            if work is not None:
                work.route(routes is not None)
            building: dict[str, list[tuple[str, str, str]]] | None = {} if routes is None else None
            total_entities = 0
            sorted_ids = sorted(identities)
            routed: dict[tuple[str, str, str], list[str]] = {}
            if routes is not None:
                for eid in identities:
                    for key in routes.get(eid, ()):
                        routed.setdefault(key, []).append(eid)
            for shard in self.indexes[index]:
                key = _shard_key(shard)
                candidates = routed.get(key, [])
                # Gaps, integrity and grants depend even on nonmatching shards. Payload
                # queries do not: in a warm index only direct reverse-route hits open SQLite.
                with self._routed_read(shard, deadline, read_rows=routes is None or bool(candidates)) as (facts, db):
                    gaps.extend(f"{index}/{key[1]}: {gap}" for gap in self._router.shard_gaps(shard, facts, incomplete_only=True))
                    if routes is None:
                        assert db is not None
                        if building is not None:
                            shard_entities = _shard_entity_count(facts)
                            if shard_entities is None:
                                probe_cap = max(1, _EAGER_ROUTE_CACHE_MAX_ROWS - total_entities + 1)
                                shard_entities = int(db.execute(
                                    "SELECT count(*) FROM (SELECT 1 FROM entities LIMIT ?)", (probe_cap,)
                                ).fetchone()[0])
                            total_entities += shard_entities
                            if total_entities > _EAGER_ROUTE_CACHE_MAX_ROWS and len(identities) * 4 < total_entities:
                                building = None
                        if building is not None:
                            for eid, in db.execute("SELECT identity FROM entities"):
                                building.setdefault(eid, []).append(key)
                                if eid in identities:
                                    candidates.append(eid)
                            candidates.sort()
                        else:
                            candidates = sorted_ids
                    else:
                        candidates.sort()
                    for start in range(0, len(candidates), 500):
                        self._check_deadline(deadline)
                        batch = candidates[start:start + 500]
                        slots = ",".join("?" for _ in batch)
                        sql = ("SELECT e.*, l.* FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity "
                               f"WHERE e.identity IN ({slots})" + "".join(conditions) + " ORDER BY e.identity")
                        assert db is not None
                        for row in db.execute(sql, [*batch, *filters]):
                            item = self._entity(row, index)
                            item["shard_id"] = key[1]
                            matches[item["identity"]].append(item)
            if routes is None and building is not None:
                complete = MappingProxyType({eid: tuple(keys) for eid, keys in building.items()})
                self._check_deadline(deadline)
                cache.by_identity = complete

    def resolve_identities(self, identities: Iterable[str], *, indexes: Iterable[str] | None = None
                           ) -> dict[str, dict[str, Any]]:
        """Run one batched lookup, retaining a normal, independently auditable find(limit=1) per ID.

        The answers share one ``index_manifest``, ``indexes`` and ``coverage_gaps``: copy before changing them.
        """
        ids = tuple(dict.fromkeys(identities))
        names = self._names(indexes, empty_is_all=False)
        for eid in ids:
            LogicalIdentity.parse(eid)
        filters = {"identity_count": len(ids), "indexes": names}
        with self._query_scope("resolve_identities", {"identities": ids, "indexes": names}, filters=filters,
                               indexes=names if ids else ()) as batch:
            responses = self._batch_responses(batch, ids, names, auto_scope=indexes is None) if ids else {}
            # Count physical work only on the batch. Per-ID finds are logical views of that one read.
            batch.complete({
                "status": "timeout" if any(r["status"] == "timeout" for r in responses.values()) else "ok",
                "coverage_gaps": dict.fromkeys(g for r in responses.values() for g in r["coverage_gaps"]),
                "truncated": any(r["truncated"] for r in responses.values()),
                "gaps_truncated": any(r["gaps_truncated"] for r in responses.values()),
            }, result_count=sum(len(r["results"]) for r in responses.values()))
            return responses

    def _batch_responses(self, batch: _QueryWork, ids: tuple[str, ...], names: tuple[str, ...], *,
                         auto_scope: bool = False) -> dict[str, dict[str, Any]]:
        from appsec_review.storage.validation import validation_scope

        deadline = batch.started + self.limits.timeout_ms / 1000
        use_cache = self._can_use_router_cache()
        batch_key = ("resolve_identities", ids, names, auto_scope, self.limits) if use_cache else None
        cached_hit = False
        if batch_key is not None:
            cached = self._query_cache.get(batch_key)
            if isinstance(cached, CachedBatchResolveEntry):
                try:
                    if self._all_shards_prevalidated(cached.verified_shards):
                        self._check_deadline(deadline)
                        self._preflight_cached_shards(cached.verified_shards, deadline)
                    else:
                        with validation_scope(self.run_root, snapshot=self._validation_snapshot):
                            self._check_deadline(deadline)
                            self._preflight_cached_shards(cached.verified_shards, deadline)
                    if cached.route_cache_hit is not None:
                        batch.route(cached.route_cache_hit)
                    for wk, wn in cached.work_counts:
                        count_work(wk, wn)
                    matches = {eid: deep_clone_json(list(rows)) for eid, rows in cached.matches.items()}
                    gaps = list(cached.gaps)
                    timed_out = False
                    cached_hit = True
                except sqlite3.OperationalError as exc:
                    if "interrupted" not in str(exc).lower():
                        raise
                    matches, gaps, timed_out = {}, ["query execution-time budget exceeded"], True
                    cached_hit = True

        if not cached_hit:
            try:
                with validation_scope(self.run_root, snapshot=self._validation_snapshot):
                    matches, gaps = self._exact_rows(
                        frozenset(ids), names, deadline,
                        auto_scope=auto_scope,
                    )
                timed_out = False
            except sqlite3.OperationalError as exc:
                if "interrupted" not in str(exc).lower():
                    raise
                matches, gaps, timed_out = {}, ["query execution-time budget exceeded"], True
            if not timed_out and batch_key is not None:
                all_first_rows = [r[0] for r in matches.values() if r]
                entry = make_cached_batch_entry(
                    matches=matches,
                    gaps=gaps,
                    verified_shards=self._verified_shard_stamps(names),
                    snapshot_hits=batch.snapshot_cache_hits,
                    route_cache_hit=batch.route_cache_hit,
                    work_counts=self._work_counts_for_rows(all_first_rows),
                )
                self._query_cache.put(batch_key, entry)

        bounded_gaps_list, bounded_gaps_trunc = bound_envelope_coverage_gaps(
            gaps,
            legacy_dfd_withheld=self._legacy_dfd_withheld,
        )
        # All answers of the batch hold these same objects. With a copy each, 16,341 answers took 753 MB.
        index_refs = [
            {key: value[key] for key in ("name", "schema", "sha256", "fingerprint", "shard_id")}
            for value in self.manifest["indexes"]
        ]
        manifest_ref = {
            "schema": self.manifest["schema"],
            "sha256": self.manifest_sha256,
            "content_sha256": self.manifest["content_sha256"],
        }
        responses: dict[str, dict[str, Any]] = {}
        duration_ms = max(0, int((self.clock() - batch.started) * 1000))
        for eid in ids:
            parameters = {"identity": eid, "kind": None, "name": None, "path": None, "indexes": names, "limit": 1}
            req_hash = self._request_hash("find", parameters)
            rows = matches.get(eid, [])
            row_slice = deep_clone_json(rows[:1])
            if self.limits.max_response_bytes is not None:
                response = self._envelope(
                    tool="find", results=row_slice, gaps=gaps, started=batch.started,
                    request_hash=req_hash, has_more=len(rows) > 1,
                    truncated=timed_out, status="timeout" if timed_out else "ok",
                )
            else:
                has_more = len(rows) > 1
                response = {
                    "schema": RESPONSE_SCHEMA,
                    "tool": "find",
                    "run_id": self.run_id,
                    "gaps_truncated": bounded_gaps_trunc,
                    "status": "timeout" if timed_out else "ok",
                    "index_manifest": manifest_ref,
                    "indexes": index_refs,
                    "results": row_slice,
                    "pagination": {
                        "next_cursor": self._cursor(len(row_slice), req_hash) if has_more else None
                    },
                    "coverage_gaps": bounded_gaps_list,
                    "truncated": timed_out,
                    "duration_ms": duration_ms,
                }
            responses[eid] = response

        if len(ids) == 1:
            only_id = ids[0]
            only_params = {"identity": only_id, "kind": None, "name": None, "path": None, "indexes": names, "limit": 1}
            with self._query_scope("find", only_params) as synthetic:
                synthetic.complete(responses[only_id], duration_ms=duration_ms)
        elif len(ids) > 1:
            hit_count = sum(1 for r in responses.values() if r["results"])
            batch_subop_params = {"identities": ids, "kind": None, "name": None, "path": None, "indexes": names, "limit": 1}
            batch_subop_filters = {
                "identity": ids[0],
                "identity_count": len(ids),
                "identities_sample": list(ids[:8]),
                "hit_count": hit_count,
                "miss_count": len(ids) - hit_count,
                "kind": None,
                "name": None,
                "path": None,
                "indexes": names,
                "limit": 1,
            }
            with self._query_scope("find", batch_subop_params, filters=batch_subop_filters) as synthetic:
                synthetic.complete(
                    {
                        "status": "timeout" if timed_out else "ok",
                        "coverage_gaps": list(bounded_gaps_list),
                        "truncated": timed_out or any(r["truncated"] for r in responses.values()),
                        "gaps_truncated": bounded_gaps_trunc or any(r["gaps_truncated"] for r in responses.values()),
                    },
                    duration_ms=duration_ms,
                    result_count=sum(len(r["results"]) for r in responses.values()),
                )
        return responses

    def dataset_inventory(self, indexes: Iterable[str]) -> dict[str, list[dict[str, Any]]]:
        """Verified, view-local actual row counts; timeout never masquerades as an empty dataset."""
        names = self._names(indexes, empty_is_all=False)
        filters = {"indexes": names}
        with self._query_scope("dataset_inventory", filters, indexes=names) as work:
            job_id = _CALLER.get().get("job_id", "retrieval")

            def threshold(details: dict[str, Any]) -> None:
                details["activity_sample"] = inventory_sample(self.run_root, self.run_id, details["inventory_request_id"])
                self.log.write("RETRIEVAL_INVENTORY_SLOW", run_id=self.run_id, job_id=job_id,
                               orchestrator="retrieval", details=details)

            with (
                inventory_call(work.shards_candidate, threshold) as work.diagnostics,
                fault_scope(self.run_root, self.run_id, job_id=_CALLER.get().get("job_id"),
                            inventory_id=work.diagnostics["inventory_request_id"]),
                activity("inventory.request"),
            ):
                inventory = self._dataset_inventory(names, work.started + self.limits.timeout_ms / 1000)
                with phase("assembly"):
                    work.complete({
                        "coverage_gaps": dict.fromkeys(gap for rows in inventory.values() for row in rows
                                                       for gap in row["coverage_gaps"]),
                    }, result_count=sum(map(len, inventory.values())))
                return inventory

    def _dataset_inventory(self, names: tuple[str, ...], deadline: float) -> dict[str, list[dict[str, Any]]]:
        from appsec_review.storage.validation import validation_scope

        inventory = {index: [] for index in names}
        ordered_shards = [shard for index in names for shard in self.indexes.get(index, ())]
        has_cold = any(
            (c := self._shard_cache.get(_shard_key(s))) is None
            or c.snapshot is None
            or c.snapshot.kind_counts is None
            for s in ordered_shards
        )
        offset = 0
        if has_cold and len(ordered_shards) > 1:
            slot = next(self._inventory_cursor)
            if slot > 0:
                offset = (slot * max(1, len(ordered_shards) // 8)) % len(ordered_shards)
        read_order = ordered_shards[offset:] + ordered_shards[:offset] if offset else ordered_shards
        facts_by_key: dict[tuple[str, str, str], _ShardSnapshot] = {}
        try:
            with validation_scope(self.run_root, snapshot=self._validation_snapshot):
                for shard in read_order:
                    with (
                        activity("inventory.shard", path=shard["relative_path"], digest=shard["sha256"]),
                        self._routed_read(shard, deadline, counts=True) as (facts, _),
                    ):
                        facts_by_key[_shard_key(shard)] = facts
                    shard_done()
                with phase("assembly"):
                    for index, records in inventory.items():
                        for shard in self.indexes.get(index, ()):
                            skey = _shard_key(shard)
                            facts = facts_by_key[skey]
                            cache = self._shard_cache.get(skey)
                            assert facts.kind_counts is not None
                            counts = dict(facts.kind_counts)
                            producer = (
                                json.loads(cache.safe_producer_json)
                                if cache is not None and cache.safe_producer_json is not None
                                else self._safe_payload(shard.get("producer", {}))
                            )
                            records.append({"shard_id": shard.get("shard_id", "default"), "sha256": shard["sha256"],
                                            "producer": producer,
                                            "entity_count": sum(counts.values()), "kind_counts": counts,
                                            "projection_counts": dict(facts.projection_counts),
                                            "coverage_gaps": facts.gaps(shard)})
                self._check_deadline(deadline)
        except sqlite3.OperationalError as exc:
            if "interrupted" not in str(exc).lower():
                raise
            raise RetrievalGap("dataset inventory execution-time budget exceeded") from exc
        return inventory

    def find(self, *, identity: str | None = None, kind: str | None = None, name: str | None = None,
             path: str | None = None, indexes: Iterable[str] | None = None, limit: int = 20,
             cursor: str | None = None, line: int | None = None, _cell_bytes: int | None = None,
             _cell_rows: int | None = None, _own_lines: OwnLines | None = None) -> dict[str, Any]:
        """Entities that meet every filter; ``line`` keeps those whose lines in the file include it.

        A review cell reads the tool results of a file, which can be thousands, as ``query_observations`` gives them:
        see there for ``_cell_bytes``, ``_cell_rows`` and ``_own_lines``. Other lists take no notice of them.
        """
        if identity is None and kind is None and name is None and path is None:
            raise RequestError("find requires at least one structured filter")
        if identity is not None:
            LogicalIdentity.parse(identity)
        if kind is not None:
            EntityKind(kind)
        if path is not None:
            path = normalize_relative_path(path)
        if name is not None and (not name or len(name) > 4096):
            raise RequestError("invalid exact name")
        if line is not None and line < 1:
            raise RequestError("invalid line")
        if not 1 <= limit <= self.limits.max_results:
            raise RequestError("result limit exceeds bound")
        names = self._names(indexes, empty_is_all=identity is None)
        by_cell = (kind == EntityKind.TOOL_OBSERVATION.value and identity is None
                   and (_cell_bytes is not None or _cell_rows is not None))
        parameters = {"identity": identity, "kind": kind, "name": name, "path": path,
                      "indexes": names, "limit": limit, "cursor": cursor,
                      **({"line": line} if line is not None else {}),
                      **(_order_of(_own_lines) if by_cell else {})}
        request_hash = self._request_hash("find", parameters)
        state = self._cursor_state(cursor, request_hash)
        offset, position = state["offset"], None if by_cell else state.get("position")
        if identity is None and offset and position is None and not by_cell:
            raise CursorError("invalid find cursor; restart pagination")
        extra: dict[str, Any] = {}

        def operation(deadline: float):
            if identity is not None:
                matches, gaps = self._exact_rows(
                    frozenset((identity,)), names, deadline,
                    kind=kind, name=name, path=path,
                    auto_scope=indexes is None,
                    offset=offset,
                )
                rows = [row for row in matches[identity] if line is None or (
                    row.get("location") and row["location"]["start_line"] <= line <= row["location"]["end_line"])]
                return rows[offset:offset + limit], gaps, len(rows) > offset + limit, offset
            found, gaps = [], ["accepted index set is empty"] if not names else []
            totals = _ObservationTotals()
            for index_name in names:
                self._check_deadline(deadline)
                if index_name not in self.indexes:
                    gaps.append(f"{index_name} index is unavailable")
                    continue
                clauses, values = [], []
                for column, value in (("e.kind", kind), ("e.name", name), ("l.path", path)):
                    if value is not None:
                        clauses.append(column + "=?")
                        values.append(value)
                if line is not None:
                    clauses.append("l.start_line<=? AND l.end_line>=?")
                    values.extend((line, line))
                located = path is not None or line is not None
                join_kind = "INNER JOIN" if located else "LEFT JOIN"
                order_col = "l.entity_id" if located else "e.identity"
                if located and kind is not None:
                    # An identity starts with its kind, so this skips the file's rows of other kinds.
                    clauses.append("l.entity_id>=? AND l.entity_id<?")
                    values.extend((f"asr:{kind}:", f"asr:{kind};"))
                if position is not None:
                    # Continue after the last returned row: an offset would read every earlier row again.
                    clauses.append(order_col + ">=?")
                    values.append(position[0])
                selected = (f"FROM entities e {join_kind} locations l "
                            f"ON l.entity_id=e.identity WHERE {' AND '.join(clauses)}")
                matching = f"(SELECT e.identity {selected} ORDER BY {order_col} LIMIT ?)"
                if not by_cell:
                    values.append(limit + 2)  # the last returned identity may be read again
                use_router = self._can_use_router_cache()
                for number, shard in enumerate(self.indexes[index_name]):
                    shard_id_val = str(shard.get("shard_id", "default"))
                    if use_router:
                        with self._routed_read(shard, deadline, read_rows=False) as (facts, _):
                            prof = self._router.get_profile(
                                shard, facts, open_db=lambda s=shard: self._database(s, deadline)
                            )
                            gaps.extend(
                                f"{index_name}/{shard_id_val}: {g}"
                                for g in self._router.shard_gaps(shard, facts, incomplete_only=True)
                            )
                            if not prof.entity_kinds:
                                continue
                            if kind is not None and kind not in prof.entity_kinds:
                                continue
                            if path is not None:
                                prof = self._router.ensure_file_paths(
                                    shard, facts, lambda s=shard: self._database(s, deadline)
                                )
                                if prof.file_paths is not None and path not in prof.file_paths:
                                    continue
                    with closing(self._database(shard, deadline)) as database:
                        if by_cell:
                            from appsec_review.retrieval.observations import normalize_reported_severity, scanner_of
                            for row in database.execute(
                                    "SELECT e.identity, e.payload_json, l.path, l.start_line, l.end_line " + selected,
                                    values):
                                self._check_deadline(deadline)
                                payload = json.loads(row["payload_json"])
                                totals.add(scanner_of(payload), normalize_reported_severity(payload)["value"])
                                found.append((*_nearness(_own_lines, row["path"], row["start_line"], row["end_line"]),
                                              row["path"] or "", row["start_line"] or 0, row["identity"], index_name,
                                              shard_id_val, number))
                        else:
                            found.extend((entity, index_name, shard_id_val, number)
                                         for (entity,) in read_packed(database, "identity", matching, values))
                        if not use_router:
                            gaps.extend(f"{index_name}/{shard_id_val}: {item['gap']}"
                                        for item in database.execute(
                                "SELECT gap FROM coverage WHERE gap IS NOT NULL AND status != 'complete'"))
                    if not use_router:
                        gaps.extend(f"{index_name}/{shard_id_val}: {gap}"
                                    for gap in shard.get("gaps", ()))
            if position is not None:
                found = [item for item in found if list(item[:3]) > position]
            found.sort()
            if by_cell:
                def build(keys: list[tuple]) -> list[dict[str, Any]]:
                    return self._observation_rows([key[-4:] for key in keys], deadline)

                rows, one_line = _filled_page(found, offset, build, _cell_bytes, _cell_rows)
                extra.update(list_totals=totals.record(), one_line=one_line)
                return rows, gaps, len(found) > offset + len(rows), offset
            page = found[:limit]
            # Only the rows of this page are read in full: a file can have thousands of them.
            of_shard: dict[tuple[str, str, int], list[str]] = {}
            for entity, *shard_key in page:
                of_shard.setdefault(tuple(shard_key), []).append(entity)
            items = {}
            for (index_name, shard_id, number), entities in of_shard.items():
                with closing(self._database(self.indexes[index_name][number], deadline)) as database:
                    for row in database.execute(
                            "SELECT e.*, l.* FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity "
                            f"WHERE e.identity IN ({','.join('?' for _ in entities)})", entities):
                        items[row["identity"], index_name, shard_id, number] = {
                            **self._entity(row, index_name), "shard_id": shard_id}
            page_cursors = [self._cursor(offset, request_hash, position=position)]
            page_cursors.extend(self._cursor(offset + ordinal, request_hash, position=list(item[:3]))
                                for ordinal, item in enumerate(page, 1))
            return [items[key] for key in page], gaps, len(found) > limit, offset, False, page_cursors
        response = self._execute("find", parameters, operation, cache=not by_cell)
        return {**response, **extra}

    def _observation_rows(self, keys: Sequence[tuple[str, str, str, int]], deadline: float,
                          ) -> list[dict[str, Any]]:
        """The full rows of tool results named by ``(identity, index, shard id, number of the shard)``, in order."""
        from appsec_review.retrieval.observations import normalize_reported_severity, rule_of, scanner_of
        of_shard: dict[tuple[str, str, int], list[str]] = {}
        for entity, *shard_key in keys:
            of_shard.setdefault(tuple(shard_key), []).append(entity)
        rows = {}
        for (index_name, shard_id, number), entities in of_shard.items():
            with closing(self._database(self.indexes[index_name][number], deadline)) as database:
                for row in database.execute(
                        "SELECT e.*, l.* FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity "
                        f"WHERE e.identity IN ({','.join('?' for _ in entities)})", entities):
                    self._check_deadline(deadline)
                    payload = json.loads(row["payload_json"])
                    rows[row["identity"], index_name, shard_id, number] = {
                        **self._entity(row, index_name), "shard_id": shard_id, "scanner": scanner_of(payload),
                        "rule_id": rule_of(payload), "reported_severity": normalize_reported_severity(payload)}
        return [rows[key] for key in keys]

    @staticmethod
    def _privacy_metadata_only(row: Mapping[str, Any]) -> bool:
        payload = row.get("payload") or {}
        if row.get("index") == "tags":
            return (payload.get("privacy_metadata_only") is True or privacy_tag(row.get("name"))
                    or privacy_tag(payload.get("tag")))
        result = payload.get("result")
        return (row.get("index") == "precomputed" and payload.get("query_set") == "threat_boundaries"
                and isinstance(result, Mapping) and privacy_tag(result.get("tag")))

    def _tags_may_hold_kind(self, kind_val: str) -> bool:
        if kind_val not in {"source_span", "tag_assignment"} or "tags" not in self.indexes:
            return False
        if not self._can_use_router_cache():
            return True
        for shard in self.indexes["tags"]:
            cached = self._shard_cache.get(_shard_key(shard))
            if cached is None or cached.snapshot is None:
                return True
            prof = self._router.get_profile(shard, cached.snapshot)
            if kind_val in prof.entity_kinds:
                return True
        return False

    def _find_for_excerpt(self, identity: str, parsed: LogicalIdentity) -> dict[str, Any]:
        kind_val = parsed.kind.value
        hinted = [
            idx
            for idx in _EXCERPT_INDEX_HINTS.get(kind_val, _preferred_indexes_for_kind(kind_val))
            if idx in self.indexes
        ]
        if not hinted:
            return self.find(identity=identity, limit=2)
        first_scope = [hinted[0]]
        if "tags" != hinted[0] and self._tags_may_hold_kind(kind_val):
            first_scope.append("tags")
        found = self.find(identity=identity, indexes=first_scope, limit=2)
        if found["status"] == "timeout" or found["results"]:
            return found
        tried = set(first_scope)
        rest_hinted = [idx for idx in hinted[1:] if idx not in tried]
        if rest_hinted:
            found = self.find(identity=identity, indexes=rest_hinted, limit=2)
            if found["status"] == "timeout" or found["results"]:
                return found
            tried.update(rest_hinted)
        remaining = [idx for idx in self.indexes if idx not in tried]
        if not remaining:
            return found
        return self.find(identity=identity, indexes=remaining, limit=2)

    def read_excerpt(self, *, identity: str, context_lines: int = 2) -> dict[str, Any]:
        parsed = LogicalIdentity.parse(identity)
        if not 0 <= context_lines <= 20:
            raise RequestError("context line bound exceeded")
        parameters = {"identity": identity, "context_lines": context_lines}

        def operation(deadline: float):
            self._check_deadline(deadline)
            found = self._find_for_excerpt(identity, parsed)
            if found["status"] == "timeout":
                raise sqlite3.OperationalError("interrupted")
            matches = found["results"]
            if not matches:
                return [], ["source identity was not found in accepted indexes"], False, 0
            if any(self._privacy_metadata_only(item) for item in matches):
                return [], ["identifiable-data routing records expose metadata, not source text"], False, 0
            match = matches[0]
            location = match.get("location")
            if location is None:
                return [], ["entity has no resolving source location"], False, 0
            try:
                data = self._source_data(location)
            except (OSError, ValueError) as exc:
                raise_machine_fault(exc)
                return [], [str(exc)], False, 0
            try:
                lines = decode_source_text(data).text.splitlines()
            except SourceEncodingError:
                return [], ["source excerpt is not decodable text"], False, 0
            raw_start = int(location["start_line"])
            raw_end = int(location["end_line"])
            if (
                raw_end <= 1 < len(lines)
                and raw_start <= 1
                and (
                    match.get("kind") == EntityKind.SOURCE_FILE.value
                    or location.get("mapping_method") == "inventory-exact"
                    or (int(location.get("start_byte", 0)) == 0 and int(location.get("end_byte", 0)) >= len(data))
                    or (int(location.get("start_byte", 0)) == 0 and int(location.get("end_byte", 0)) == 0)
                )
            ):
                raw_end = len(lines)
            start = max(1, raw_start - context_lines)
            end = min(len(lines), raw_end + context_lines)
            excerpt = "\n".join(lines[start - 1:end])
            encoded = excerpt.encode()
            truncated = self.limits.max_excerpt_bytes is not None and len(encoded) > self.limits.max_excerpt_bytes
            if truncated:
                excerpt = encoded[:self.limits.max_excerpt_bytes].decode("utf-8", errors="ignore")
            result = {**match, "excerpt": excerpt, "excerpt_start_line": start,
                      "excerpt_end_line": end, "excerpt_truncated": truncated}
            return [result], [], False, 0
        return self._execute("read_excerpt", parameters, operation)

    def read_source_lines(self, *, identity: str) -> tuple[dict[str, Any] | None, str | None]:
        """Every line of the verified source file that holds ``identity``'s accepted location.

        Returns ``({"location": ..., "lines": [...]}, None)`` or ``(None, reason)``. Like
        ``read_excerpt``, this resolves an accepted entity to target bytes or explicit,
        run-bound generated-source custody. Both paths verify the source digest, text encoding
        (``source_text``), and byte bound. Generated paths never fall back to the target tree. Review-package
        spans are therefore always read through an accepted, resolving entity.
        """
        from .source_resolution import source_lines
        parsed = LogicalIdentity.parse(identity)
        found = self._find_for_excerpt(identity, parsed)
        if found["status"] == "timeout":
            return None, "query execution-time budget exceeded"
        matches = found["results"]
        if not matches:
            return None, "source identity was not found in accepted indexes"
        if any(self._privacy_metadata_only(item) for item in matches):
            return None, "identifiable-data routing records expose metadata, not source text"
        location = matches[0].get("location")
        if location is None:
            return None, "entity has no resolving source location"
        try:
            data = self._source_data(location)
        except (OSError, ValueError) as exc:
            raise_machine_fault(exc)
            return None, str(exc)
        try:
            lines = source_lines(data)
        except SourceEncodingError:
            return None, "source excerpt is not decodable text"
        return {"location": dict(location), "lines": lines}, None

    def _source_data(self, location: Mapping[str, Any]) -> bytes:
        from .source_resolution import read_source_bytes
        return read_source_bytes(
            self.run_root, self.target_root, target_snapshot=str(self.manifest["target_snapshot"]),
            path=location["path"], sha256=location["file_sha256"],
            native=location.get("producer_location"))

    def trace(self, *, identity: str, relations: Iterable[str] = (), depth: int = 2,
              limit: int = 50) -> dict[str, Any]:
        LogicalIdentity.parse(identity)
        if not 1 <= depth <= self.limits.max_depth or not 1 <= limit <= self.limits.max_results:
            raise RequestError("trace bound exceeded")
        kinds = tuple(relations)
        for kind in kinds:
            RelationKind(kind)
        parameters = {"identity": identity, "relations": kinds, "depth": depth, "limit": limit}

        def operation(deadline: float):
            frontier, seen, results, gaps = {identity}, {identity}, [], []
            use_router = self._can_use_router_cache()
            preflighted_facts: dict[tuple[str, str, str], _ShardSnapshot] = {}
            for level in range(1, depth + 1):
                self._check_deadline(deadline)
                next_frontier = set()
                frontier_kinds = {identity_kind(eid) for eid in frontier}
                has_unknown_kind = None in frontier_kinds
                known_f_kinds = {k for k in frontier_kinds if k is not None}
                for index_name in sorted(self.indexes):
                    self._check_deadline(deadline)
                    for shard in self.indexes[index_name]:
                        if use_router:
                            skey = _shard_key(shard)
                            facts = preflighted_facts.get(skey)
                            if facts is None:
                                with self._routed_read(shard, deadline, read_rows=False) as (rfacts, _):
                                    facts = rfacts
                                preflighted_facts[skey] = facts
                            prof = self._router.get_profile(
                                shard, facts, open_db=lambda s=shard: self._database(s, deadline)
                            )
                            if not prof.edge_relations:
                                continue
                            if kinds and prof.edge_relations.isdisjoint(kinds):
                                continue
                            if not has_unknown_kind:
                                prof = self._router.ensure_relation_endpoint_kinds(
                                    shard, facts, lambda s=shard: self._database(s, deadline)
                                )
                                if (
                                    prof.relation_endpoint_kinds is not None
                                    and "*" not in prof.relation_endpoint_kinds
                                    and prof.relation_endpoint_kinds.isdisjoint(known_f_kinds)
                                ):
                                    continue
                        with closing(self._database(shard, deadline)) as database:
                            for current in sorted(frontier):
                                sql = "SELECT * FROM relations WHERE (source_id=? OR target_id=?)"
                                values: list[Any] = [current, current]
                                if kinds:
                                    sql += " AND kind IN (" + ",".join("?" for _ in kinds) + ")"
                                    values.extend(kinds)
                                sql += " ORDER BY relation_id LIMIT ?"
                                values.append(limit + 1)
                                for row in database.execute(sql, values):
                                    value = dict(row)
                                    value["index"] = index_name
                                    value["shard_id"] = shard.get("shard_id", "default")
                                    value["payload"] = self._safe_payload(json.loads(value.pop("payload_json")))
                                    value["depth"] = level
                                    results.append(value)
                                    other = row["target_id"] if row["source_id"] == current else row["source_id"]
                                    if other not in seen:
                                        seen.add(other)
                                        next_frontier.add(other)
                                    if not row["exact"]:
                                        gaps.append("trace includes an explicitly ambiguous relationship")
                                    if len(results) > limit:
                                        return results[:limit], gaps + ["trace result bound reached"], False, 0, True
                frontier = next_frontier
                if not frontier:
                    break
            return results, gaps, False, 0, False
        return self._execute("trace", parameters, operation)

    def expand(self, *, ref: str, max_depth: int | None = None) -> dict[str, Any]:
        """Bounded multi-tool neighborhood expansion for ``ref``, routed and LRU-memoized."""
        parsed = LogicalIdentity.parse(ref)
        kind_val = parsed.kind.value
        raw_depth = 2 if max_depth is None else int(max_depth)
        if isinstance(max_depth, bool) or raw_depth < 1:
            raise RequestError("expand depth bound exceeded")
        depth = max(1, min(raw_depth, self.limits.max_depth, self.graph_settings.max_call_depth))
        parameters = {"ref": ref, "max_depth": depth}
        request_hash = self._request_hash("expand", parameters)
        use_cache = self._can_use_router_cache()
        cache_key = ("expand", request_hash, self.limits, self.graph_settings) if use_cache else None

        with self._query_scope("expand", parameters) as work:
            started = work.started
            deadline = started + self.limits.timeout_ms / 1000
            if cache_key is not None:
                cached = self._query_cache.get(cache_key)
                if isinstance(cached, CachedQueryEntry):
                    from appsec_review.storage.validation import validation_scope
                    try:
                        if self._all_shards_prevalidated(cached.verified_shards):
                            self._check_deadline(deadline)
                            self._preflight_cached_shards(cached.verified_shards, deadline)
                        else:
                            with validation_scope(self.run_root, snapshot=self._validation_snapshot):
                                self._check_deadline(deadline)
                                self._preflight_cached_shards(cached.verified_shards, deadline)
                        response = self._envelope(
                            tool="expand",
                            results=deep_clone_json(list(cached.results)),
                            gaps=list(cached.gaps),
                            started=started,
                            request_hash=request_hash,
                            truncated=cached.operation_truncated,
                            status="ok",
                        )
                    except sqlite3.OperationalError as exc:
                        if "interrupted" not in str(exc).lower():
                            raise
                        response = self._envelope(
                            tool="expand",
                            results=[],
                            gaps=["query execution-time budget exceeded"],
                            started=started,
                            request_hash=request_hash,
                            truncated=True,
                            status="timeout",
                        )
                    work.complete(response, duration_ms=response["duration_ms"])
                    return response

            def run_expand(_dl: float) -> tuple[list[dict[str, Any]], list[str], bool, int, bool]:
                first = self.find(identity=ref, limit=20)
                if first["status"] == "timeout":
                    raise sqlite3.OperationalError("interrupted")
                all_rows: list[dict[str, Any]] = list(first["results"])
                all_gaps: list[str] = list(first["coverage_gaps"])
                trunc = bool(first["truncated"])

                steps: list[tuple[str, dict[str, Any]]] = []
                if kind_val == "sink_site":
                    steps.extend(("query_code_graph", {"mode": m, "subject": ref}) for m in ("guards", "ranges", "paths"))
                elif kind_val == "entry_point":
                    steps.append(("query_code_graph", {"mode": "paths", "subject": ref}))
                elif kind_val == "symbol":
                    steps.extend((
                        ("query_code_graph", {"mode": "callers", "subject": ref, "depth": depth}),
                        ("query_code_graph", {"mode": "callees", "subject": ref, "depth": depth}),
                        ("query_code_graph", {"mode": "sinks", "subject": ref}),
                    ))
                elif kind_val in {"tool_observation", "source_file", "component", "build_unit"}:
                    steps.append(("trace", {"identity": ref, "depth": 1}))

                for step_tool, step_params in steps:
                    sub = getattr(self, step_tool)(**step_params)
                    if sub["status"] == "timeout":
                        raise sqlite3.OperationalError("interrupted")
                    all_rows.extend(sub["results"])
                    all_gaps.extend(sub["coverage_gaps"])
                    trunc = trunc or bool(sub["truncated"])

                related: list[str] = []
                for root_row in first["results"][:1]:
                    res_payload = ((root_row.get("payload") or {}).get("result") or {})
                    if isinstance(res_payload, Mapping):
                        for holder_key in ("sink", "entry_point", "caller", "callee", "function", "enclosing_function"):
                            holder = res_payload.get(holder_key)
                            if isinstance(holder, Mapping):
                                cand = holder.get("identity") or holder.get("symbol")
                                if isinstance(cand, str) and _LOGICAL_IDENTITY_RE.fullmatch(cand) and cand != ref:
                                    related.append(cand)
                        sym_direct = res_payload.get("symbol")
                        if isinstance(sym_direct, str) and _LOGICAL_IDENTITY_RE.fullmatch(sym_direct) and sym_direct != ref:
                            related.append(sym_direct)
                if related:
                    resolved_rel = self.resolve_identities(dict.fromkeys(related))
                    for rel_resp in resolved_rel.values():
                        if rel_resp["status"] == "timeout":
                            raise sqlite3.OperationalError("interrupted")
                        all_rows.extend(rel_resp["results"])
                        all_gaps.extend(rel_resp["coverage_gaps"])
                        trunc = trunc or bool(rel_resp["truncated"])

                deduped: dict[str, dict[str, Any]] = {}
                anon_idx = 0
                for r in all_rows:
                    if isinstance(r, Mapping):
                        rk = str(r.get("identity") or r.get("relation_id") or f"_row_{anon_idx}")
                        anon_idx += 1
                        deduped.setdefault(rk, dict(r))
                bounded_g = list(dict.fromkeys(all_gaps))[:20]
                return list(deduped.values()), bounded_g, False, 0, trunc

            response = self._execute_response(work, run_expand)
            if cache_key is not None and response.get("status") == "ok":
                entry = make_cached_query_entry(
                    results=response["results"],
                    gaps=response["coverage_gaps"],
                    has_more=False,
                    offset=0,
                    operation_truncated=bool(response["truncated"]),
                    page_cursors=None,
                    verified_shards=self._verified_shard_stamps(tuple(dict.keys(self.indexes))),
                    snapshot_hits=work.snapshot_cache_hits,
                    route_cache_hit=work.route_cache_hit,
                )
                self._query_cache.put(cache_key, entry)
            work.complete(response, duration_ms=response["duration_ms"])
            return response

    def resolve_evidence(self, *, identity: str, limit: int = 50) -> dict[str, Any]:
        parsed = LogicalIdentity.parse(identity)
        if parsed.kind not in {EntityKind.TOOL_OBSERVATION, EntityKind.EVIDENCE_ARTIFACT, EntityKind.FINDING_PACKAGE}:
            raise RequestError("resolve_evidence requires an evidence-bearing identity")

        def operation(deadline: float):
            found = self.find(identity=identity, limit=1)
            if found["status"] == "timeout":
                raise sqlite3.OperationalError("interrupted")
            self._check_deadline(deadline)
            trace = self.trace(identity=identity, relations=(RelationKind.OBSERVED_AT, RelationKind.DERIVED_FROM,
                               RelationKind.SUPPORTS, RelationKind.CONTRADICTS), depth=2, limit=limit)
            if trace["status"] == "timeout":
                raise sqlite3.OperationalError("interrupted")
            self._check_deadline(deadline)
            entity = found["results"]
            return ([{"entity": entity[0] if entity else None, "relationships": trace["results"]}],
                    ([] if entity else ["evidence identity was not found"]) + trace["coverage_gaps"], False, 0)

        return self._execute("resolve_evidence", {"identity": identity, "limit": limit}, operation)

    def coverage(self, *, indexes: Iterable[str] | None = None, limit: int = 50,
                 cursor: str | None = None) -> dict[str, Any]:
        names = self._names(indexes)
        if not 1 <= limit <= self.limits.max_results:
            raise RequestError("result limit exceeds bound")
        parameters = {"indexes": names, "limit": limit, "cursor": cursor}
        request_hash = self._request_hash("coverage", parameters)
        offset = self._offset(cursor, request_hash)

        def operation(deadline: float):
            results, gaps = [], ["accepted index set is empty"] if not names else []
            selected = []
            for name in names:
                self._check_deadline(deadline)
                if name not in self.indexes:
                    gaps.append(f"{name} index is unavailable")
                    continue
                selected.extend((name, shard) for shard in self.indexes[name])
            for name, shard in selected[offset:offset + limit]:
                self._check_deadline(deadline)
                with self._routed_read(shard, deadline) as (facts, _):
                    rows = [{"area": area, "status": status, "gap": gap} for area, status, gap in facts.coverage]
                    metadata = dict(facts.metadata)
                    entity_kinds = (json.loads(metadata["entity_kind_counts"])
                                    if "entity_kind_counts" in metadata else None)
                    relation_kinds = (json.loads(metadata["relation_kind_counts"])
                                      if "relation_kind_counts" in metadata else None)
                shard_id = str(shard.get("shard_id", "default"))
                results.append({"identity": f"coverage:{name}:{shard_id}:{shard['sha256']}",
                                "artifact_reference": {"index": name, "shard_id": shard_id,
                                                       "sha256": shard["sha256"]},
                                "index": name, "shard_id": shard_id,
                                "producer": self._safe_payload(shard.get("producer", {})),
                                "entity_kinds": entity_kinds, "relation_kinds": relation_kinds,
                                "entity_count": sum(entity_kinds.values()) if entity_kinds is not None else None,
                                "relation_count": sum(relation_kinds.values()) if relation_kinds is not None else None,
                                "coverage": rows})
                if entity_kinds is None or relation_kinds is None:
                    gaps.append(f"{name}/{shard_id}: index kind counts unavailable")
                gaps.extend(f"{name}/{shard_id}: {row['gap']}" for row in rows if row["gap"])
                gaps.extend(f"{name}/{shard_id}: {gap}" for gap in shard.get("gaps", ()))
            return results, gaps, len(selected) > offset + limit, offset
        return self._execute("coverage", parameters, operation)

    def query_artifacts(
        self, request: ArtifactQueryRequest | None = None, *,
        artifact_identity: str | None = None, sha256: str | None = None,
        kind: str | None = None, format: str | None = None,
        language: str | None = None, runtime: str | None = None,
        platform: str | None = None, architecture: str | None = None,
        build_unit: str | None = None, project: str | None = None,
        component: str | None = None, producing_build_action: str | None = None,
        package: str | None = None, purl: str | None = None,
        scanner: str | None = None, tool: str | None = None,
        coverage_status: str | None = None, shard: str | None = None,
        limit: int = 20, cursor: str | None = None,
    ) -> dict[str, Any]:
        """Query accepted produced artifacts and their bounded indexed evidence by exact facets."""
        if request is not None:
            supplied = any(value is not None for value in (
                artifact_identity, sha256, kind, format, language, runtime, platform, architecture,
                build_unit, project, component, producing_build_action, package, purl, scanner,
                tool, coverage_status, shard, cursor)) or limit != 20
            if supplied:
                raise RequestError("artifact request object cannot be combined with keyword filters")
            return self.query_artifacts(**request.filters, limit=request.limit, cursor=request.cursor)
        request = ArtifactQueryRequest(
            artifact_identity=artifact_identity, sha256=sha256, kind=kind, format=format,
            language=language, runtime=runtime, platform=platform, architecture=architecture,
            build_unit=build_unit, project=project, component=component,
            producing_build_action=producing_build_action, package=package, purl=purl,
            scanner=scanner, tool=tool, coverage_status=coverage_status, shard=shard,
            limit=limit, cursor=cursor,
        )
        if artifact_identity is not None:
            LogicalIdentity.parse(artifact_identity)
        if sha256 is not None and not re.fullmatch(r"[0-9a-f]{64}", sha256):
            raise RequestError("artifact sha256 must be lowercase hexadecimal")
        if kind is not None:
            EntityKind(kind)
        if producing_build_action is not None:
            parsed_action = LogicalIdentity.parse(producing_build_action)
            if parsed_action.kind is not EntityKind.BUILD_ACTION:
                raise RequestError("producing build action requires a build_action identity")
        if coverage_status is not None and coverage_status not in {
                "complete", "partial", "unavailable", "stale"}:
            raise RequestError("invalid artifact coverage status")
        if shard is not None and not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", shard):
            raise RequestError("invalid artifact shard")

        parameters = {**request.filters, "limit": limit, "cursor": cursor}
        request_hash = self._request_hash("query_artifacts", parameters)
        offset = self._offset(cursor, request_hash)
        json_paths: dict[str, tuple[str, ...]] = {
            "sha256": ("$.sha256", "$.artifact.sha256"),
            "format": ("$.format", "$.kind", "$.classification.format"),
            "language": ("$.language", "$.producer_family", "$.classification.language"),
            "runtime": ("$.runtime", "$.classification.runtime"),
            "platform": ("$.platform", "$.classification.platform"),
            "architecture": ("$.architecture", "$.arch", "$.classification.architecture"),
            "build_unit": ("$.build_unit_id", "$.artifact.build_unit_id"),
            "project": ("$.project", "$.project_id", "$.artifact.project"),
            "component": ("$.component", "$.component_id", "$.artifact.component"),
            "package": ("$.package", "$.package_id", "$.parent_artifact", "$.artifact.package"),
            "purl": ("$.purl", "$.package_purl", "$.artifact.purl"),
            "scanner": ("$.scanner_identity", "$.tool_identity.scanner", "$.tool_identity.id"),
            "tool": ("$.tool", "$.tool_identity.tool", "$.tool_identity.name", "$.tool_identity.id"),
        }

        def operation(deadline: float):
            found: list[dict[str, Any]] = []
            gaps: list[str] = []
            produced_ids: set[str] | None = None
            if producing_build_action is not None:
                produced_ids = set()
                use_router = self._can_use_router_cache()
                for relation_index in sorted(self.indexes):
                    for relation_shard in self.indexes[relation_index]:
                        self._check_deadline(deadline)
                        if use_router:
                            with self._routed_read(relation_shard, deadline, read_rows=False) as (rfacts, _):
                                rprof = self._router.get_profile(
                                    relation_shard, rfacts, open_db=lambda s=relation_shard: self._database(s, deadline)
                                )
                                if RelationKind.GENERATED_FROM.value not in rprof.edge_relations:
                                    continue
                        with closing(self._database(relation_shard, deadline)) as database:
                            produced_ids.update(str(row[0]) for row in database.execute(
                                "SELECT source_id FROM relations WHERE kind=? AND target_id=? "
                                "ORDER BY source_id",
                                (RelationKind.GENERATED_FROM.value, producing_build_action)))
            candidates = [
                (index_name, identity) for index_name in ("artifacts", "observations", "evidence")
                for identity in self.indexes.get(index_name, ())
                if shard is None or str(identity.get("shard_id", "default")) == shard
            ]
            if "artifacts" not in self.indexes:
                gaps.append("artifacts index is unavailable")
            if (scanner is not None or tool is not None) and "observations" not in self.indexes:
                gaps.append("artifact scanner observation indexes are unavailable")
            if shard is not None and not candidates:
                gaps.append(f"artifact shard is unavailable: {shard}")
            for index_name, identity in candidates:
                self._check_deadline(deadline)
                clauses: list[str] = []
                values: list[Any] = []
                if artifact_identity is not None:
                    clauses.append("e.identity=?")
                    values.append(artifact_identity)
                if kind is not None:
                    clauses.append("e.kind=?")
                    values.append(kind)
                for filter_name, paths in json_paths.items():
                    expected = request.filters.get(filter_name)
                    if expected is None:
                        continue
                    clauses.append("(" + " OR ".join(
                        "json_extract(e.payload_json, ?) = ?" for _ in paths) + ")")
                    for path in paths:
                        values.extend((path, expected))
                if produced_ids is not None:
                    if not produced_ids:
                        continue
                    clauses.append("e.identity IN (" + ",".join("?" for _ in produced_ids) + ")")
                    values.extend(sorted(produced_ids))
                if coverage_status is not None:
                    clauses.append("EXISTS (SELECT 1 FROM coverage c WHERE c.status=?)")
                    values.append(coverage_status)
                sql = "SELECT e.*, l.* FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity"
                if clauses:
                    sql += " WHERE " + " AND ".join(clauses)
                sql += " ORDER BY e.identity LIMIT ?"
                values.append(offset + limit + 1)
                with closing(self._database(identity, deadline)) as database:
                    for row in database.execute(sql, values):
                        item = self._entity(row, index_name)
                        item["shard_id"] = str(identity.get("shard_id", "default"))
                        item["index_identity"] = {key: identity[key] for key in
                            ("name", "schema", "sha256", "fingerprint", "shard_id")}
                        found.append(item)
                    gaps.extend(f"{index_name}/{identity.get('shard_id', 'default')}: {row['gap']}"
                                for row in database.execute(
                                    "SELECT gap FROM coverage WHERE gap IS NOT NULL AND status != 'complete'"))
                gaps.extend(f"{index_name}/{identity.get('shard_id', 'default')}: {gap}"
                            for gap in identity.get("gaps", ()))
            found.sort(key=lambda item: (item["identity"], item["index"], item["shard_id"]))
            return found[offset:offset + limit], gaps, len(found) > offset + limit, offset

        return self._execute("query_artifacts", parameters, operation)

    def query_ci_configuration(
        self, *, provider: str | None = None, pipeline: str | None = None,
        workflow: str | None = None, stage: str | None = None, job: str | None = None,
        step: str | None = None, tool: str | None = None, rule: str | None = None,
        category: str | None = None, canonical_finding: str | None = None,
        shard: str | None = None, limit: int = 20, cursor: str | None = None,
    ) -> dict[str, Any]:
        """Query accepted CI observation/finding shards by exact normalized facets."""
        filters = {key: value for key, value in {
            "provider": provider, "pipeline": pipeline, "workflow": workflow, "stage": stage,
            "job": job, "step": step, "tool_id": tool, "native_rule_id": rule,
            "category": category, "finding_id": canonical_finding,
        }.items() if value is not None}
        if any(not value or len(value) > 4096 for value in filters.values()):
            raise RequestError("invalid CI query facet")
        if shard is not None and (not shard or len(shard) > 128):
            raise RequestError("invalid CI shard")
        if not 1 <= limit <= self.limits.max_results:
            raise RequestError("result limit exceeds bound")
        parameters = {"provider": provider, "pipeline": pipeline, "workflow": workflow,
                      "stage": stage, "job": job, "step": step, "tool": tool, "rule": rule,
                      "category": category, "canonical_finding": canonical_finding,
                      "shard": shard, "limit": limit, "cursor": cursor}
        request_hash = self._request_hash("query_ci_configuration", parameters)
        offset = self._offset(cursor, request_hash)

        def operation(deadline: float):
            found: list[dict[str, Any]] = []
            gaps: list[str] = []
            candidates = [
                (name, item) for name in ("observations", "evidence")
                for item in self.indexes.get(name, ())
                if str(item.get("shard_id", "")).startswith("ci_")
                and (shard is None or str(item.get("shard_id")) == shard)
            ]
            if not candidates:
                gaps.append("accepted CI configuration indexes are unavailable")
            for index_name, identity in candidates:
                self._check_deadline(deadline)
                clauses = []
                values: list[Any] = []
                for key, value in filters.items():
                    clauses.append("json_extract(e.payload_json, ?) = ?")
                    values.extend((f"$.{key}", value))
                sql = "SELECT e.*, l.* FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity"
                if clauses:
                    sql += " WHERE " + " AND ".join(clauses)
                sql += " ORDER BY e.identity LIMIT ?"
                values.append(offset + limit + 1)
                with closing(self._database(identity, deadline)) as database:
                    for row in database.execute(sql, values):
                        item = self._entity(row, index_name)
                        item["shard_id"] = identity.get("shard_id", "default")
                        found.append(item)
                    gaps.extend(f"{index_name}/{identity.get('shard_id')}: {row['gap']}"
                                for row in database.execute(
                                    "SELECT gap FROM coverage WHERE gap IS NOT NULL AND status != 'complete'"))
                gaps.extend(f"{index_name}/{identity.get('shard_id')}: {gap}"
                            for gap in identity.get("gaps", ()))
            found.sort(key=lambda item: (item["identity"], item["index"], item["shard_id"]))
            return found[offset:offset + limit], gaps, len(found) > offset + limit, offset
        return self._execute("query_ci_configuration", parameters, operation)

    def query_codeql(
        self, *, language: str | None = None, source_language: str | None = None,
        scope: str | None = None, build_unit: str | None = None,
        rule: str | None = None, level: str | None = None, path: str | None = None,
        shard: str | None = None, limit: int = 20, cursor: str | None = None, line: int | None = None,
    ) -> dict[str, Any]:
        """Query accepted CodeQL observations by exact bounded facets."""
        filters = {key: value for key, value in {
            "language": language, "scope_id": scope, "build_unit_id": build_unit,
            "rule_id": rule, "producer_level": level,
        }.items() if value is not None}
        if any(not value or len(value) > 4096 for value in (*filters.values(), *(
                [source_language] if source_language is not None else []),
                *([path] if path is not None else []))):
            raise RequestError("invalid CodeQL query facet")
        if shard is not None and not re.fullmatch(r"codeql-[A-Za-z0-9_.-]{1,120}", shard):
            raise RequestError("invalid CodeQL shard")
        if line is not None and line < 1:
            raise RequestError("invalid line")
        if not 1 <= limit <= self.limits.max_results:
            raise RequestError("result limit exceeds bound")
        parameters = {"language": language, "source_language": source_language, "scope": scope,
                      "build_unit": build_unit, "rule": rule, "level": level, "path": path,
                      "shard": shard, "limit": limit, "cursor": cursor,
                      **({"line": line} if line is not None else {})}
        request_hash = self._request_hash("query_codeql", parameters)
        offset = self._offset(cursor, request_hash)

        def operation(deadline: float):
            found: list[dict[str, Any]] = []
            gaps: list[str] = []
            candidates = [item for item in self.indexes.get("observations", ())
                          if str(item.get("shard_id", "")).startswith("codeql-")
                          and (shard is None or str(item.get("shard_id")) == shard)]
            if not candidates:
                gaps.append("accepted CodeQL observation indexes are unavailable")
            for identity in candidates:
                self._check_deadline(deadline)
                clauses, values = ["e.kind = 'tool_observation'",
                                   "json_extract(e.payload_json, '$.producer') = 'codeql'"], []
                for key, value in filters.items():
                    clauses.append("json_extract(e.payload_json, ?) = ?")
                    values.extend((f"$.{key}", value))
                if source_language is not None:
                    clauses.append("EXISTS (SELECT 1 FROM json_each(e.payload_json, '$.source_languages') "
                                   "WHERE json_each.value = ?)")
                    values.append(source_language)
                if path is not None:
                    clauses.append("l.path = ?")
                    values.append(path)
                if line is not None:
                    clauses.append("l.start_line <= ? AND l.end_line >= ?")
                    values.extend((line, line))
                sql = ("SELECT e.*, l.* FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity "
                       "WHERE " + " AND ".join(clauses) + " ORDER BY e.identity LIMIT ?")
                values.append(offset + limit + 1)
                shard_id = str(identity.get("shard_id", "default"))
                if self._can_use_router_cache():
                    with self._routed_read(identity, deadline, read_rows=False) as (facts, _):
                        prof = self._router.get_profile(
                            identity, facts, open_db=lambda s=identity: self._database(s, deadline)
                        )
                        gaps.extend(
                            f"observations/{shard_id}: {g}"
                            for g in self._router.shard_gaps(identity, facts, incomplete_only=True)
                        )
                        if "tool_observation" not in prof.entity_kinds:
                            continue
                        if path is not None:
                            prof = self._router.ensure_file_paths(
                                identity, facts, lambda s=identity: self._database(s, deadline)
                            )
                            if prof.file_paths is not None and path not in prof.file_paths:
                                continue
                    with closing(self._database(identity, deadline)) as database:
                        for row in database.execute(sql, values):
                            item = self._entity(row, "observations")
                            item["shard_id"] = shard_id
                            found.append(item)
                else:
                    with closing(self._database(identity, deadline)) as database:
                        for row in database.execute(sql, values):
                            item = self._entity(row, "observations")
                            item["shard_id"] = shard_id
                            found.append(item)
                        gaps.extend(f"observations/{shard_id}: {row['gap']}" for row in database.execute(
                            "SELECT gap FROM coverage WHERE gap IS NOT NULL AND status != 'complete'"))
                    gaps.extend(f"observations/{shard_id}: {gap}" for gap in identity.get("gaps", ()))
            found.sort(key=lambda item: (item["shard_id"], item["identity"]))
            return found[offset:offset + limit], gaps, len(found) > offset + limit, offset
        return self._execute("query_codeql", parameters, operation)

    def query_change_context(
        self, *, scope: str | None = None, path: str | None = None, component: str | None = None,
        signal: str | None = None, limit: int = 20, cursor: str | None = None,
    ) -> dict[str, Any]:
        """Return accepted change-context priority records in rank order by exact facets.

        Records order review work and are never findings; unavailable coverage is returned as gaps.
        """
        signals = ("fast_review_change_count", "stale_approval_change_count", "unapproved_mainline_change_count",
                   "off_hours_change_count", "pre_deployment_change_count", "sprawling_change_count",
                   "repeated_repair_peak", "fix_on_fix_event_count", "untested_production_change_count",
                   "lifetime_principal_author_share", "departed_dominant_owner")
        if scope is not None and scope not in {"file", "function", "component"}:
            raise RequestError("invalid change context scope")
        if signal is not None and signal not in signals:
            raise RequestError("invalid change context signal")
        if any(value is not None and (not value or len(value) > 4096) for value in (path, component)):
            raise RequestError("invalid change context facet")
        if not 1 <= limit <= self.limits.max_results:
            raise RequestError("result limit exceeds bound")
        parameters = {"scope": scope, "path": path, "component": component, "signal": signal,
                      "limit": limit, "cursor": cursor}
        request_hash = self._request_hash("query_change_context", parameters)
        offset = self._offset(cursor, request_hash)

        def operation(deadline: float):
            found: list[dict[str, Any]] = []
            gaps: list[str] = []
            candidates = [item for item in self.indexes.get("history", ())
                          if str(item.get("shard_id", "")) == "change-context" or
                          str(item.get("shard_id", "")).startswith("change-context-")]
            if not candidates:
                gaps.append("accepted change-context index is unavailable")
            for identity in candidates:
                self._check_deadline(deadline)
                clauses, values = ["e.kind = 'change_context_signal'"], []
                for key, value in (("scope", scope), ("path", path), ("component_id", component)):
                    if value is not None:
                        clauses.append("json_extract(e.payload_json, ?) = ?")
                        values.extend((f"$.{key}", value))
                if signal is not None:
                    clauses.append("CAST(json_extract(e.payload_json, ?) AS REAL) > 0")
                    values.append(f"$.metrics.{signal}")
                sql = ("SELECT e.*, l.* FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity WHERE " +
                       " AND ".join(clauses) + " ORDER BY json_extract(e.payload_json, '$.scope'), "
                       "CAST(json_extract(e.payload_json, '$.rank') AS INTEGER), e.identity LIMIT ?")
                values.append(offset + limit + 1)
                with closing(self._database(identity, deadline)) as database:
                    for row in database.execute(sql, values):
                        item = self._entity(row, "history")
                        item["shard_id"] = identity["shard_id"]
                        found.append(item)
                    gaps.extend(f"history/{identity['shard_id']}: {row['area']}: {row['status']}: {row['gap']}"
                                for row in database.execute(
                                    "SELECT area, status, gap FROM coverage WHERE status != 'complete' ORDER BY area"))
                gaps.extend(f"history/{identity['shard_id']}: {gap}" for gap in identity.get("gaps", ()))
            found.sort(key=lambda item: (item["payload"].get("scope", ""), int(item["payload"].get("rank", 0)),
                                         item["shard_id"], item["identity"]))
            return found[offset:offset + limit], gaps, len(found) > offset + limit, offset
        return self._execute("query_change_context", parameters, operation)

    def query_hotspots(
        self, *, scope: str | None = None, path: str | None = None,
        min_score: float = 0.0, limit: int = 20, cursor: str | None = None,
    ) -> dict[str, Any]:
        """Return bounded ranked priority items, with their metric and evidence payloads."""
        if scope is not None and scope not in {"file", "function"}:
            raise RequestError("invalid hotspot scope")
        if path is not None:
            path = normalize_relative_path(path)
        if isinstance(min_score, bool) or not isinstance(min_score, (int, float)) or not math.isfinite(min_score) \
                or not 0 <= min_score <= 100:
            raise RequestError("invalid hotspot minimum score")
        if not 1 <= limit <= self.limits.max_results:
            raise RequestError("result limit exceeds bound")
        parameters = {"scope": scope, "path": path, "min_score": min_score, "limit": limit, "cursor": cursor}
        request_hash = self._request_hash("query_hotspots", parameters)
        offset = self._offset(cursor, request_hash)

        def operation(deadline: float):
            found: list[dict[str, Any]] = []
            gaps: list[str] = []
            candidates = self.indexes.get("priority", ())
            if not candidates:
                gaps.append("accepted priority index is unavailable")
            for shard in candidates:
                self._check_deadline(deadline)
                clauses = ["e.kind = 'priority_item'",
                           "CAST(json_extract(e.payload_json, '$.score') AS REAL) >= ?"]
                values: list[Any] = [min_score]
                for key, value in (("scope", scope), ("path", path)):
                    if value is not None:
                        clauses.append("json_extract(e.payload_json, ?) = ?")
                        values.extend((f"$.{key}", value))
                sql = ("SELECT e.*, l.* FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity WHERE " +
                       " AND ".join(clauses) + " ORDER BY CAST(json_extract(e.payload_json, '$.rank') AS INTEGER), "
                       "e.identity LIMIT ?")
                values.append(offset + limit + 1)
                with closing(self._database(shard, deadline)) as database:
                    for row in database.execute(sql, values):
                        item = self._entity(row, "priority")
                        item["shard_id"] = shard.get("shard_id", "default")
                        found.append(item)
                    gaps.extend(f"priority/{shard['shard_id']}: {row['area']}: {row['status']}: {row['gap']}"
                                for row in database.execute(
                                    "SELECT area, status, gap FROM coverage WHERE status != 'complete' ORDER BY area"))
                gaps.extend(f"priority/{shard['shard_id']}: {gap}" for gap in shard.get("gaps", ()))
            found.sort(key=lambda item: (int(item["payload"].get("rank", 0)), item["identity"]))
            return found[offset:offset + limit], gaps, len(found) > offset + limit, offset
        return self._execute("query_hotspots", parameters, operation)

    def query_precomputed(
        self, *, query_set: str, subject: str | None = None, path: str | None = None,
        limit: int = 20, cursor: str | None = None,
    ) -> dict[str, Any]:
        """Read a named run-owned fact set; never compute a graph or execute a query at inference time."""
        if query_set not in QUERY_SETS:
            raise RequestError("invalid precomputed query set")
        if subject is not None:
            LogicalIdentity.parse(subject)
        if path is not None:
            path = normalize_relative_path(path)
        if not 1 <= limit <= self.limits.max_results:
            raise RequestError("result limit exceeds bound")
        parameters = {"query_set": query_set, "subject": subject, "path": path,
                      "limit": limit, "cursor": cursor}
        request_hash = self._request_hash("query_precomputed", parameters)
        offset = self._offset(cursor, request_hash)

        def operation(deadline: float):
            found: list[dict[str, Any]] = []
            gaps: list[str] = []
            candidates = [shard for shard in self.indexes.get("precomputed", ())
                          if shard.get("producer", {}).get("query_set") == query_set]
            if not candidates:
                gaps.append(f"accepted precomputed {query_set} index is unavailable")
            for shard in candidates:
                self._check_deadline(deadline)
                clauses = ["e.kind = 'precomputed_fact'", "json_extract(e.payload_json, '$.query_set') = ?"]
                values: list[Any] = [query_set]
                if subject is not None:
                    clauses.append("json_extract(e.payload_json, '$.subject_identity') = ?")
                    values.append(subject)
                if path is not None:
                    matches = "l.path = ? OR json_extract(e.payload_json, '$.subject_path') = ?"
                    values.extend((path, path))
                    if query_set == "threat_boundaries":
                        matches += f" OR {member_sql('source_paths')}"
                        values.append(path)
                    clauses.append(f"({matches})")
                sql = ("SELECT e.*, l.* FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity WHERE " +
                       " AND ".join(clauses) + " ORDER BY e.identity LIMIT ?")
                values.append(offset + limit + 1)
                with closing(self._database(shard, deadline)) as database:
                    for row in database.execute(sql, values):
                        item = self._entity(row, "precomputed")
                        if item["payload"].get("schema") != FACT_SCHEMA:
                            gaps.append(f"precomputed/{shard['shard_id']}: unsupported fact schema")
                            continue
                        if path is not None and query_set == "threat_boundaries":
                            self._focus_boundary(item, json.loads(row["payload_json"]).get("result"), path)
                        item["shard_id"] = shard.get("shard_id", "default")
                        found.append(item)
                    areas = list(database.execute("SELECT area, status, gap FROM coverage ORDER BY area"))
                    if not any(row["area"] == query_set for row in areas):
                        gaps.append(f"precomputed/{shard['shard_id']}: query-set coverage is unavailable")
                    gaps.extend(f"precomputed/{shard['shard_id']}: {row['area']}: {row['status']}: {row['gap']}"
                                for row in areas if row["status"] != "complete")
                gaps.extend(f"precomputed/{shard['shard_id']}: {gap}" for gap in shard.get("gaps", ()))
            found.sort(key=lambda item: item["identity"])
            return found[offset:offset + limit], gaps, len(found) > offset + limit, offset
        return self._execute("query_precomputed", parameters, operation)

    def query_debug_symbols(self, *, mode: str, artifact_identity: str | None = None,
                            subject: str | None = None, address: int | None = None,
                            limit: int = 20, cursor: str | None = None) -> dict[str, Any]:
        from appsec_review.retrieval.debug_symbols import query_debug_symbols
        return query_debug_symbols(self, mode=mode, artifact_identity=artifact_identity, subject=subject,
                                   address=address, limit=limit, cursor=cursor)

    def query_input_routes(self, *, mode: str, function_name: str | None = None, path: str | None = None,
                           line: int | None = None, folder: str | None = None, input_kind: str | None = None,
                           include_passed_on: bool = False, limit: int = 20, cursor: str | None = None) -> dict[str, Any]:
        """Where outside input enters and what it is known to reach; see ``retrieval/input_routes.py``."""
        from appsec_review.retrieval.input_routes import query_input_routes
        return query_input_routes(self, mode=mode, function_name=function_name, path=path, line=line, folder=folder,
                                  input_kind=input_kind, include_passed_on=include_passed_on, limit=limit, cursor=cursor)

    def query_syntax(self, *, mode: str, subject: str, name: str | None = None,
                     limit: int = 20, cursor: str | None = None) -> dict[str, Any]:
        from .syntax import query_syntax
        return query_syntax(self, mode=mode, subject=subject, name=name, limit=limit, cursor=cursor)

    def query_code_graph(
        self, *, mode: str, subject: str, depth: int | None = None, sink_class: str | None = None,
        source_class: str | None = None, limit: int = 20, cursor: str | None = None,
        _cell_bytes: int | None = None, _cell_rows: int | None = None,
    ) -> dict[str, Any]:
        """Read accepted code-graph facts by mode and exact subject; see ``retrieval/graph.py``."""
        from appsec_review.retrieval.graph import query_code_graph
        return query_code_graph(self, self.graph_settings, mode=mode, subject=subject, depth=depth,
                                sink_class=sink_class, source_class=source_class, limit=limit, cursor=cursor,
                                _cell_bytes=_cell_bytes, _cell_rows=_cell_rows)

    def list_codeql_databases(
        self, *, language: str | None = None, limit: int = 20, cursor: str | None = None,
        graph_scopes: Iterable[str] | None = None,
    ) -> dict[str, Any]:
        """List the accepted CodeQL database cards; see ``retrieval/neighborhood.py``."""
        from appsec_review.retrieval.neighborhood import list_codeql_databases
        return list_codeql_databases(self, language=language, limit=limit, cursor=cursor, graph_scopes=graph_scopes)

    def query_codeql_neighborhood(
        self, *, database: str, seed: str | None = None, symbol: str | None = None,
        observation: str | None = None, direction: str = "both", depth: int | None = None, limit: int = 20,
        include: Sequence[str] | None = None, cursor: str | None = None,
        graph_scopes: Iterable[str] | None = None,
    ) -> dict[str, Any]:
        """Read the precomputed call closure around one subject of one database; no CodeQL runs."""
        from appsec_review.retrieval.neighborhood import query_codeql_neighborhood
        return query_codeql_neighborhood(
            self, self.graph_settings, database=database, seed=seed, symbol=symbol, observation=observation,
            direction=direction, depth=depth, limit=limit, include=include, cursor=cursor, graph_scopes=graph_scopes)

    def _lead_state_shards(self) -> list[Mapping[str, Any]]:
        return [shard for shard in self.indexes.get("precomputed", ())
                if shard.get("producer", {}).get("query_set") == "scanner_correlation"]

    def _lead_states(self, shards: Sequence[Mapping[str, Any]], observations: Sequence[str],
                     deadline: float) -> dict[str, dict[str, Any]]:
        """Suppression and duplicate state of these observations, from their scanner_correlation lead facts.

        A lead fact's identity is derived from its observation, so each one is read by primary key.
        """
        snapshot = self.manifest["target_snapshot"]
        leads = {LogicalIdentity.derive(EntityKind.PRECOMPUTED_FACT, snapshot, {
            "query_set": "scanner_correlation", "key": {"fact_type": "lead", "key": observation}}).value: observation
            for observation in dict.fromkeys(observations)}
        states: dict[str, dict[str, Any]] = {}
        wanted = list(leads)
        for shard in shards if wanted else ():
            with closing(self._database(shard, deadline)) as database:
                for start in range(0, len(wanted), 500):
                    self._check_deadline(deadline)
                    batch = wanted[start:start + 500]
                    for row in database.execute(
                            "SELECT identity, payload_json FROM entities WHERE identity IN "
                            f"({','.join('?' * len(batch))})", batch):
                        result = json.loads(row["payload_json"]).get("result") or {}
                        if result.get("observation_id") == leads[row["identity"]]:
                            states[leads[row["identity"]]] = {key: result.get(key) for key in (
                                "suppressed", "suppression_status", "suppression_ids", "duplicate_of",
                                "duplicate_method", "component_id", "flow_ids")}
        return states

    def query_dfd_controls(self, *, subject: str, view: str = "assessment", limit: int = 20,
                           cursor: str | None = None) -> dict[str, Any]:
        """Read generated assessment metadata or separate flow-only context for one exact DFD ID."""
        dfd_controls.validate_lookup(subject, view)
        if type(limit) is not int or not 1 <= limit <= min(100, self.limits.max_results):
            raise RequestError("result limit exceeds bound")
        if cursor is not None and (not isinstance(cursor, str) or not 1 <= len(cursor) <= 4096):
            raise CursorError("invalid DFD control cursor")
        params = {"subject": subject, "view": view, "limit": limit, "cursor": cursor}
        offset = self._offset(cursor, self._request_hash(dfd_controls.QUERY, params))

        def operation(deadline: float):
            shard = next((s for s in self.indexes.get("observations", ())
                          if s["shard_id"] == dfd_controls.SHARD
                          and s["producer"].get("job") == dfd_controls.PRODUCER), None)
            if not shard or shard["producer"].get("dfd_controls_schema") != dfd_controls.SCHEMA:
                return [], ["accepted DFD control lookup projection is unavailable"], False, offset
            with closing(self._database(shard, deadline)) as db:
                try:
                    rows = dfd_controls.read_lookup(db, subject, view, limit + 1, offset)
                except sqlite3.OperationalError as error:
                    if str(error).startswith(("no such table", "no such column")):
                        raise RetrievalIntegrityError("declared DFD control lookup table is unavailable") from error
                    raise
            gaps = list(shard.get("gaps", ()))
            if not rows:
                gaps.append("no indexed DFD control records for this subject and view; not proof of absence")
            for row in rows[:limit]:
                gaps.extend(row["payload"].get("guidance_gaps", ()))
            return rows[:limit], gaps, len(rows) > limit, offset

        return self._execute(dfd_controls.QUERY, params, operation)

    def query_observations(
        self, *, scanner: str | None = None, rule: str | None = None, severity: str | None = None,
        observation_class: str | None = None, suppressed: bool | None = None, duplicate: bool | None = None,
        source: str | None = None, artifact: str | None = None, path: str | None = None,
        start_line: int | None = None, end_line: int | None = None, shard: str | None = None,
        seed: str | None = None, function: str | None = None, fix_it: bool | None = None,
        min_trace_length: int | None = None, limit: int = 20, cursor: str | None = None,
        _cell_bytes: int | None = None, _cell_rows: int | None = None, _own_lines: OwnLines | None = None,
    ) -> dict[str, Any]:
        """Filter accepted observation shards by exact scanner, rule, reported severity, suppression and scope.

        ``seed`` (``path:line``), ``function``, ``fix_it`` and ``min_trace_length`` select the seeded
        Clang-Tidy / Clang Static Analyzer diagnostics (docs/architecture/seeded-neighborhoods.md section 9):
        the seed is a ledger location the diagnostic was labelled against, the function is the IR function
        that holds it, ``fix_it`` is whether the check proposes a fix-it, and the trace length is the number
        of analyzer path steps. An observation that carries none of those fields never matches them.

        Severity is normalized from the indexed payload by a versioned rule; raw scanner output is never
        read. Results are tool observations ordered by reported severity; they are never confirmed findings.
        Every accepted observation is looked at, one at a time, and only the rows of the page are kept.

        A review cell asks for a page of ``_cell_bytes`` bytes, or of ``_cell_rows`` rows, instead of ``limit`` rows,
        and gives the lines its package shows (``_own_lines``), whose results then come first. Only the application
        sets these. The answer then also has ``list_totals`` and ``one_line``: whether the page was filled with one
        line per row, because the list is longer than its first page has room for in full.
        """
        from appsec_review.retrieval.observations import (
            OBSERVATION_CLASSES, REPORTED_SEVERITIES, SEVERITY_ORDER, classify, normalize_reported_severity,
            rule_of, scanner_of,
        )
        for name, value in (("scanner", scanner), ("rule", rule)):
            if value is not None and (not isinstance(value, str) or not value or len(value) > 4096):
                raise RequestError(f"invalid observation filter: {name}")
        if severity is not None and severity not in REPORTED_SEVERITIES:
            raise RequestError("invalid normalized reported severity")
        if observation_class is not None and observation_class not in OBSERVATION_CLASSES:
            raise RequestError("invalid observation class")
        for name, value in (("suppressed", suppressed), ("duplicate", duplicate)):
            if value is not None and not isinstance(value, bool):
                raise RequestError(f"invalid observation filter: {name}")
        if source is not None and LogicalIdentity.parse(source).kind is not EntityKind.SOURCE_FILE:
            raise RequestError("source filter requires a source_file identity")
        if artifact is not None:
            LogicalIdentity.parse(artifact)
        if path is not None:
            path = normalize_relative_path(path)
        for name, value in (("start_line", start_line), ("end_line", end_line)):
            if value is not None and (isinstance(value, bool) or not isinstance(value, int) or value < 1):
                raise RequestError(f"invalid observation filter: {name}")
        if (start_line is not None or end_line is not None) and path is None:
            raise RequestError("a line filter requires an exact path")
        if shard is not None and not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", shard):
            raise RequestError("invalid observation shard")
        seed_path, seed_line = None, None
        if seed is not None:
            if not isinstance(seed, str) or not re.fullmatch(r"^.{1,4096}:[0-9]{1,9}$", seed):
                raise RequestError("invalid observation filter: seed")
            seed_path, _, text = seed.rpartition(":")
            seed_path, seed_line = normalize_relative_path(seed_path), int(text)
        if function is not None and (not isinstance(function, str) or not 1 <= len(function) <= 4096):
            raise RequestError("invalid observation filter: function")
        if fix_it is not None and not isinstance(fix_it, bool):
            raise RequestError("invalid observation filter: fix_it")
        if min_trace_length is not None and (isinstance(min_trace_length, bool) or not isinstance(min_trace_length, int)
                                             or not 0 <= min_trace_length <= 100_000):
            raise RequestError("invalid observation filter: min_trace_length")
        if not 1 <= limit <= self.limits.max_results:
            raise RequestError("result limit exceeds bound")
        parameters = {"scanner": scanner, "rule": rule, "severity": severity, "observation_class": observation_class,
                      "suppressed": suppressed, "duplicate": duplicate, "source": source, "artifact": artifact,
                      "path": path, "start_line": start_line, "end_line": end_line, "shard": shard,
                      "seed": seed, "function": function, "fix_it": fix_it, "min_trace_length": min_trace_length,
                      "limit": limit, "cursor": cursor, **_order_of(_own_lines)}
        request_hash = self._request_hash("query_observations", parameters)
        offset = self._offset(cursor, request_hash)
        extra: dict[str, Any] = {}

        def operation(deadline: float):
            # Only sort keys are held for the matches; the records themselves are read for the page.
            found: list[tuple[int, int, int, str, str, str, int]] = []
            gaps: list[str] = []
            totals = _ObservationTotals()
            other_scanners: Counter[str] = Counter()
            candidates = [(number, item) for number, item in enumerate(self.indexes.get("observations", ()))
                          if shard is None or str(item.get("shard_id")) == shard]
            if not candidates:
                gaps.append("accepted observation indexes are unavailable" if shard is None
                            else f"observation shard is unavailable: {shard}")
            lead_shards = self._lead_state_shards()
            by_state = suppressed is not None or duplicate is not None
            counted: dict[tuple[str, int], tuple[str, str]] = {}
            if not lead_shards:
                gaps.append("accepted scanner_correlation lead facts are unavailable: suppression and duplicate "
                            "state is unknown")
                if by_state:
                    return [], gaps + ["suppression/duplicate filters cannot be evaluated; no result is a clean "
                                       "answer"], False, offset
            for number, identity in candidates:
                self._check_deadline(deadline)
                shard_id = str(identity.get("shard_id", "default"))
                clauses, values = ["e.kind = 'tool_observation'"], []
                if path is not None:
                    clauses.append("l.path = ?")
                    values.append(path)
                if start_line is not None:
                    clauses.append("l.end_line >= ?")
                    values.append(start_line)
                if end_line is not None:
                    clauses.append("l.start_line <= ?")
                    values.append(end_line)
                for relation, target in ((RelationKind.OBSERVED_AT.value, source), (RelationKind.DERIVED_FROM.value, artifact)):
                    if target is not None:
                        clauses.append("EXISTS (SELECT 1 FROM relations r WHERE r.source_id = e.identity "
                                       "AND r.kind = ? AND r.target_id = ?)")
                        values.extend((relation, target))
                sql = ("SELECT e.identity, e.payload_json, l.path, l.start_line, l.end_line FROM entities e "
                       "LEFT JOIN locations l ON l.entity_id=e.identity WHERE " + " AND ".join(clauses))
                if self._can_use_router_cache():
                    with self._routed_read(identity, deadline, read_rows=False) as (facts, _):
                        prof = self._router.get_profile(
                            identity, facts, open_db=lambda s=identity: self._database(s, deadline)
                        )
                        skip_obs_shard = "tool_observation" not in prof.entity_kinds
                        if not skip_obs_shard and path is not None:
                            prof = self._router.ensure_file_paths(
                                identity, facts, lambda s=identity: self._database(s, deadline)
                            )
                            if prof.file_paths is not None and path not in prof.file_paths:
                                skip_obs_shard = True
                        if skip_obs_shard:
                            for c_area, c_status, c_gap in sorted(facts.coverage, key=lambda r: r[0]):
                                if c_status != "complete":
                                    gaps.append(f"observations/{shard_id}: {c_area}: {c_status}: {c_gap}")
                            gaps.extend(f"observations/{shard_id}: {gap}" for gap in summarize_shard_coverage_gaps(list(identity.get("gaps", ()))))
                            continue
                with closing(self._database(identity, deadline)) as database:
                    for row in database.execute(sql, values):
                        self._check_deadline(deadline)
                        payload = json.loads(row["payload_json"])
                        if scanner is not None and scanner_of(payload) != scanner:
                            other_scanners[scanner_of(payload)] += 1
                            continue
                        if rule is not None and rule_of(payload) != rule:
                            continue
                        if not self._analyzer_filters(payload, row["path"], seed_path, seed_line, function, fix_it,
                                                      min_trace_length):
                            continue
                        reported = normalize_reported_severity(payload)
                        if severity is not None and reported["value"] != severity:
                            continue
                        if observation_class is not None and classify(payload) != observation_class:
                            continue
                        kind_of = scanner_of(payload), reported["value"]
                        if by_state:             # counted when its state is known
                            counted[row["identity"], number] = kind_of
                        else:
                            totals.add(*kind_of)
                        found.append((*_nearness(_own_lines, row["path"], row["start_line"], row["end_line"]),
                                      SEVERITY_ORDER[reported["value"]], row["identity"], "observations", shard_id,
                                      number))
                    gaps.extend(f"observations/{shard_id}: {row['area']}: {row['status']}: {row['gap']}"
                                for row in database.execute(
                                    "SELECT area, status, gap FROM coverage WHERE status != 'complete' ORDER BY area"))
                gaps.extend(f"observations/{shard_id}: {gap}" for gap in identity.get("gaps", ()))
            states: dict[str, dict[str, Any]] = {}
            if by_state:
                states = self._lead_states(lead_shards, [match[3] for match in found], deadline)
                unknown = sum(match[3] not in states for match in found)
                if unknown:
                    gaps.append(f"{unknown} matching observation(s) have no scanner_correlation lead; their "
                                "suppression and duplicate state is unknown and they are not listed")
                found = [match for match in found if (state := states.get(match[3])) is not None
                         and (suppressed is None or bool(state.get("suppressed")) == suppressed)
                         and (duplicate is None or bool(state.get("duplicate_of")) == duplicate)]
                for match in found:
                    totals.add(*counted[match[3], match[6]])
            found.sort()
            if candidates and not found:
                # First, because an answer has room for only some of the gaps of a large run.
                gaps.insert(0, "no accepted tool observation meets these filters; not proof of absence")

            def build(keys: list[tuple]) -> list[dict[str, Any]]:
                rows = self._observation_rows([key[-4:] for key in keys], deadline)
                known = states if by_state else self._lead_states(lead_shards, [key[3] for key in keys], deadline)
                for row in rows:
                    row.update(observation_class=classify(row["payload"]), lead_state=known.get(row["identity"]),
                               authority="tool observation; scanner severity orders review and is not an "
                                         "adjudicated finding severity")
                return rows

            if _cell_bytes is None and _cell_rows is None:
                page = build(found[offset:offset + limit])
            else:
                page, one_line = _filled_page(found, offset, build, _cell_bytes, _cell_rows)
                extra.update(list_totals=totals.record(), one_line=one_line)
                if other_scanners and not found:
                    # A scanner has the name its results carry (``tool-cppcheck``), which a caller may not know.
                    extra["list_totals"]["other_scanners"] = dict(other_scanners.most_common())
            return page, gaps, len(found) > offset + len(page), offset
        response = self._execute("query_observations", parameters, operation)
        return {**response, **extra}

    @staticmethod
    def _analyzer_filters(payload: Mapping[str, Any], location_path: str | None, seed_path: str | None,
                          seed_line: int | None, function: str | None, fix_it: bool | None,
                          min_trace_length: int | None) -> bool:
        """The seeded-analyzer filters of ``query_observations``; an observation without the field never matches."""
        label = payload.get("seeded") if isinstance(payload.get("seeded"), Mapping) else None
        if seed_path is not None:
            seeds = (label or {}).get("seeds") or ()
            hit = any(isinstance(entry, (list, tuple)) and len(entry) == 3 and isinstance(entry[1], int)
                      and isinstance(entry[2], int) and entry[1] <= seed_line <= entry[2]
                      and (entry[0] == seed_path or str(location_path or "").endswith("/" + seed_path)
                           or location_path == seed_path) for entry in seeds)
            if not hit:
                return False
        if function is not None and (label or {}).get("function") != function:
            return False
        if fix_it is not None and ("fix_it" not in payload or bool(payload["fix_it"]) is not fix_it):
            return False
        if min_trace_length is not None and int(payload.get("trace_length", -1) if isinstance(
                payload.get("trace_length"), int) else -1) < min_trace_length:
            return False
        return True

    def query_dataset_inventory(
        self, *, record_type: str | None = None, job: str | None = None, family: str | None = None,
        disposition: str | None = None, coverage_state: str | None = None, sensitivity: str | None = None,
        cell_type: str | None = None, limit: int = 20, cursor: str | None = None,
    ) -> dict[str, Any]:
        """Bounded catalog of accepted datasets, the publication audit and coverage matrices."""
        allowed = {"record_type": {"dataset", "audit", "coverage_cell"},
                   "disposition": {"indexed", "artifact_only", "protected", "unavailable"},
                   "coverage_state": {"complete", "partial", "stale", "unavailable"},
                   "sensitivity": {"public", "internal", "sensitive", "secret"},
                   "cell_type": {"language", "build_unit", "producer_consumer", "input_source", "query_set",
                                 "graph_follow_up", "fts_validation"}}
        filters = {"record_type": record_type, "job_id": job, "family": family, "disposition": disposition,
                   "coverage_state": coverage_state, "sensitivity": sensitivity, "cell_type": cell_type}
        for key, value in filters.items():
            if value is None:
                continue
            name = {"job_id": "job"}.get(key, key)
            if not isinstance(value, str) or not value or len(value) > 256 or (
                    name in allowed and value not in allowed[name]):
                raise RequestError(f"invalid dataset inventory filter: {name}")
        if not 1 <= limit <= self.limits.max_results:
            raise RequestError("result limit exceeds bound")
        parameters = {**{("job" if key == "job_id" else key): value for key, value in filters.items()},
                      "limit": limit, "cursor": cursor}
        request_hash = self._request_hash("query_dataset_inventory", parameters)
        offset = self._offset(cursor, request_hash)

        def operation(deadline: float):
            found: list[dict[str, Any]] = []
            gaps: list[str] = []
            candidates = self.indexes.get("inventory", ())
            if not candidates:
                gaps.append("accepted dataset inventory is unavailable")
            for identity in candidates:
                self._check_deadline(deadline)
                clauses, values = [], []
                for key, value in filters.items():
                    if value is not None:
                        clauses.append("json_extract(e.payload_json, ?) = ?")
                        values.extend((f"$.{key}", value))
                sql = "SELECT e.*, l.* FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity"
                if clauses:
                    sql += " WHERE " + " AND ".join(clauses)
                sql += " ORDER BY e.identity LIMIT ?"
                values.append(offset + limit + 1)
                shard_id = str(identity.get("shard_id", "default"))
                with closing(self._database(identity, deadline)) as database:
                    for row in database.execute(sql, values):
                        item = self._entity(row, "inventory")
                        item["shard_id"] = shard_id
                        found.append(item)
                    gaps.extend(f"inventory/{shard_id}: {row['area']}: {row['status']}: {row['gap']}"
                                for row in database.execute(
                                    "SELECT area, status, gap FROM coverage WHERE status != 'complete' ORDER BY area"))
                gaps.extend(f"inventory/{shard_id}: {gap}" for gap in identity.get("gaps", ()))
            found.sort(key=lambda item: (item["identity"], item["shard_id"]))
            return found[offset:offset + limit], gaps, len(found) > offset + limit, offset
        return self._execute("query_dataset_inventory", parameters, operation)
    def query_build_security(
        self, *, project: str | None = None, build_root: str | None = None,
        build_action: str | None = None, configuration: str | None = None,
        compile_unit: str | None = None, linked_artifact: str | None = None,
        producer: str | None = None, shard: str | None = None,
        limit: int = 20, cursor: str | None = None,
    ) -> dict[str, Any]:
        """Query the immutable build-security family without scanning target or run trees."""
        filters = {key: value for key, value in {
            "project": project, "build_root": build_root, "build_action": build_action,
            "configuration": configuration, "compile_unit": compile_unit,
            "linked_artifact": linked_artifact, "producer": producer, "shard": shard,
        }.items() if value is not None}
        if any(not isinstance(value, str) or not value or len(value) > 4096 for value in filters.values()):
            raise RequestError("build-security scope values must be bounded non-empty strings")
        if not 1 <= limit <= self.limits.max_results:
            raise RequestError("result limit exceeds bound")
        parameters = {**filters, "limit": limit, "cursor": cursor}
        request_hash = self._request_hash("query_build_security", parameters)
        offset = self._offset(cursor, request_hash)

        def matches(payload: Mapping[str, Any], shard_id: str) -> bool:
            aliases = {
                "project": payload.get("project"), "build_root": payload.get("build_root"),
                "build_action": payload.get("build_action_id"),
                "configuration": payload.get("configuration"),
                "compile_unit": payload.get("compile_unit_id") or payload.get("compile_unit"),
                "linked_artifact": (payload.get("linked_artifact") or payload.get("artifact_id") or
                                    payload.get("linked_artifact_ids")),
                "shard": shard_id,
            }
            raw_producer = payload.get("producer")
            if isinstance(raw_producer, Mapping):
                aliases["producer"] = raw_producer.get("job") or raw_producer.get("tool")
            else:
                aliases["producer"] = raw_producer
            for key, expected in filters.items():
                actual = aliases.get(key)
                if isinstance(actual, (list, tuple, set)):
                    if expected not in {str(item) for item in actual}:
                        return False
                elif str(actual) != expected:
                    return False
            return True

        def operation(deadline: float):
            found: list[dict[str, Any]] = []
            gaps: list[str] = []
            if "build_security" not in self.indexes:
                return [], ["build_security index is unavailable"], False, offset
            if self._can_use_router_cache():
                matched_refs: list[tuple[str, Mapping[str, Any], str]] = []
                for identity in self.indexes["build_security"]:
                    self._check_deadline(deadline)
                    shard_id = str(identity.get("shard_id", "default"))
                    if shard is not None and shard_id != shard:
                        continue
                    skey = _shard_key(identity)
                    with self._routed_read(identity, deadline, read_rows=False) as (facts, _):
                        gaps.extend(
                            f"build_security/{shard_id}: {g}"
                            for g in self._router.shard_gaps(identity, facts, incomplete_only=True)
                        )
                        prof = self._router.get_profile(
                            identity, facts, open_db=lambda s=identity: self._database(s, deadline)
                        )
                        if not prof.entity_kinds:
                            continue
                        bs_idx = self._router.get_build_security_index(skey, facts.stamp)
                        if bs_idx is None:
                            all_ids: list[str] = []
                            facet_lists: dict[tuple[str, str], set[str]] = {}
                            with closing(self._database(identity, deadline)) as database:
                                for idx_r, r_meta in enumerate(
                                    database.execute("SELECT identity, payload_json FROM entities ORDER BY identity")
                                ):
                                    if (idx_r & 127) == 0:
                                        self._check_deadline(deadline)
                                    eid_val = str(r_meta["identity"])
                                    all_ids.append(eid_val)
                                    pl = json.loads(r_meta["payload_json"])
                                    raw_prod = pl.get("producer")
                                    prod_val = (
                                        (raw_prod.get("job") or raw_prod.get("tool"))
                                        if isinstance(raw_prod, Mapping)
                                        else raw_prod
                                    )
                                    facet_map = {
                                        "project": pl.get("project"),
                                        "build_root": pl.get("build_root"),
                                        "build_action": pl.get("build_action_id"),
                                        "configuration": pl.get("configuration"),
                                        "compile_unit": pl.get("compile_unit_id") or pl.get("compile_unit"),
                                        "linked_artifact": (
                                            pl.get("linked_artifact")
                                            or pl.get("artifact_id")
                                            or pl.get("linked_artifact_ids")
                                        ),
                                        "producer": prod_val,
                                        "shard": shard_id,
                                    }
                                    for fk_name, fk_actual in facet_map.items():
                                        if isinstance(fk_actual, (list, tuple, set)):
                                            for sub_v in fk_actual:
                                                facet_lists.setdefault((fk_name, str(sub_v)), set()).add(eid_val)
                                        else:
                                            facet_lists.setdefault((fk_name, str(fk_actual)), set()).add(eid_val)
                            bs_idx = self._router.put_build_security_index(
                                skey,
                                facts.stamp,
                                BuildSecurityShardIndex(
                                    all_identities=tuple(all_ids),
                                    by_facet={k: frozenset(v) for k, v in facet_lists.items()},
                                ),
                            )
                        if not filters:
                            cand_ids = bs_idx.all_identities
                        else:
                            sets = [
                                bs_idx.by_facet.get((fk_n, expected_v), frozenset())
                                for fk_n, expected_v in filters.items()
                            ]
                            if not all(sets):
                                continue
                            intersected = set(min(sets, key=len))
                            for other_s in sets:
                                intersected &= other_s
                                if not intersected:
                                    break
                            if not intersected:
                                continue
                            cand_ids = tuple(eid_v for eid_v in bs_idx.all_identities if eid_v in intersected)
                        matched_refs.extend((shard_id, identity, eid_v) for eid_v in cand_ids)
                matched_refs.sort(key=lambda r: (r[0], r[2]))
                has_more = len(matched_refs) > offset + limit
                page_refs = matched_refs[offset : offset + limit]
                by_shard_page: dict[tuple[str, str, str], tuple[str, Mapping[str, Any], list[str]]] = {}
                for sh_id, sh_desc, eid_v in page_refs:
                    sk = _shard_key(sh_desc)
                    if sk not in by_shard_page:
                        by_shard_page[sk] = (sh_id, sh_desc, [])
                    by_shard_page[sk][2].append(eid_v)
                for sh_id, sh_desc, eids_for_sh in by_shard_page.values():
                    with closing(self._database(sh_desc, deadline)) as database:
                        for start in range(0, len(eids_for_sh), 500):
                            self._check_deadline(deadline)
                            batch_ids = eids_for_sh[start:start + 500]
                            slots = ",".join("?" for _ in batch_ids)
                            for row in database.execute(
                                f"SELECT e.*, l.* FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity "
                                f"WHERE e.identity IN ({slots}) ORDER BY e.identity",
                                batch_ids,
                            ):
                                item = self._entity(row, "build_security")
                                item["shard_id"] = sh_id
                                found.append(item)
                found.sort(key=lambda item: (item["shard_id"], item["identity"]))
                return found, gaps, has_more, offset

            for identity in self.indexes["build_security"]:
                self._check_deadline(deadline)
                shard_id = str(identity.get("shard_id", "default"))
                if shard is not None and shard_id != shard:
                    continue
                with closing(self._database(identity, deadline)) as database:
                    rows = database.execute(
                        "SELECT e.*, l.* FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity "
                        "ORDER BY e.identity"
                    )
                    for idx_r, row in enumerate(rows):
                        if (idx_r & 127) == 0:
                            self._check_deadline(deadline)
                        payload = json.loads(row["payload_json"])
                        if matches(payload, shard_id):
                            item = self._entity(row, "build_security")
                            item["shard_id"] = shard_id
                            found.append(item)
                    gaps.extend(f"build_security/{shard_id}: {row['gap']}" for row in database.execute(
                        "SELECT gap FROM coverage WHERE gap IS NOT NULL AND status != 'complete'"))
                gaps.extend(f"build_security/{shard_id}: {gap}" for gap in identity.get("gaps", ()))
            found.sort(key=lambda item: (item["shard_id"], item["identity"]))
            return found[offset:offset + limit], gaps, len(found) > offset + limit, offset

        return self._execute("query_build_security", parameters, operation)


    def query_cfg_function(
        self, *, subject: str | None = None, function_name: str | None = None,
        path: str | None = None, limit: int = 20, cursor: str | None = None,
        block_limit: int | None = None, edge_limit: int | None = None,
        _cell_bytes: int | None = None, _cell_line: int | None = None,
    ) -> dict[str, Any]:
        """Read accepted CFGs; either item limit selects compact pages of one function at a time."""
        from appsec_review.retrieval.syntax import query_cfg_function
        return query_cfg_function(
            self, subject=subject, function_name=function_name, path=path, limit=limit, cursor=cursor,
            block_limit=block_limit, edge_limit=edge_limit, _cell_bytes=_cell_bytes, _cell_line=_cell_line,
        )

    def query_guard_dominators(
        self, *, subject: str | None = None, path: str | None = None,
        line: int | None = None, node_id: str | None = None, polarity: str | None = None,
        limit: int = 20, cursor: str | None = None,
    ) -> dict[str, Any]:
        """Read precomputed branch guard polarity and dominating checks from Tree-sitter CFG shards."""
        from appsec_review.retrieval.syntax import query_guard_dominators
        return query_guard_dominators(
            self, subject=subject, path=path, line=line, node_id=node_id,
            polarity=polarity, limit=limit, cursor=cursor,
        )

    def query_cpg_slice(
        self, *, criterion_node_id: str | None = None, path: str | None = None,
        line: int | None = None, function_name: str | None = None,
        direction: str = "backward", max_depth: int = 8,
        edge_kinds: Sequence[str] | None = None, limit: int = 50, cursor: str | None = None,
    ) -> dict[str, Any]:
        """Read precomputed backward/forward program slices from alternate CPG shards."""
        from appsec_review.retrieval.graph import query_cpg_slice
        return query_cpg_slice(
            self, criterion_node_id=criterion_node_id, path=path, line=line,
            function_name=function_name, direction=direction, max_depth=max_depth,
            edge_kinds=edge_kinds, limit=limit, cursor=cursor,
        )

    def query_call_paths(
        self, *, source: str | None = None, sink: str | None = None,
        sink_class: str | None = None, entrypoint_only: bool = False,
        language: str | None = None, max_hops: int = 10,
        limit: int = 20, cursor: str | None = None,
    ) -> dict[str, Any]:
        """Read precomputed multi-hop call/reachability paths from alternate CPG shards."""
        from appsec_review.retrieval.graph import query_call_paths
        return query_call_paths(
            self, source=source, sink=sink, sink_class=sink_class,
            entrypoint_only=entrypoint_only, language=language,
            max_hops=max_hops, limit=limit, cursor=cursor,
        )

    def _query_precomputed_filtered(
        self, tool_name: str, query_set: str, parameters: Mapping[str, Any],
        predicate: Callable[[Mapping[str, Any], Mapping[str, Any]], bool],
        *, subject: str | None = None, path: str | None = None,
        limit: int = 20, cursor: str | None = None,
        artifact_fallback: Callable[[float], tuple[list[tuple[str, dict[str, Any], set[str]]], list[str]] | None] | None = None,
    ) -> dict[str, Any]:
        from contextlib import ExitStack, closing
        import heapq

        if subject is not None:
            LogicalIdentity.parse(subject)
        if path is not None:
            path = normalize_relative_path(path)
        if not 1 <= limit <= self.limits.max_results:
            raise RequestError("result limit exceeds bound")
        full_params = {**parameters, "limit": limit, "cursor": cursor}
        request_hash = self._request_hash(tool_name, full_params)
        state = self._cursor_state(cursor, request_hash)
        offset = state["offset"]
        position = state.get("position", ["", ""])
        if (not isinstance(position, list) or len(position) != 2
                or any(not isinstance(part, str) for part in position)
                or (offset and "position" not in state)):
            raise CursorError("invalid filtered-query cursor; restart pagination")

        def operation(deadline: float):
            found: list[dict[str, Any]] = []
            gaps: list[str] = []
            page_cursors = [self._cursor(offset, request_hash, position=position)]
            shards = [
                shard for shard in self.indexes.get("precomputed", ())
                if shard.get("producer", {}).get("query_set") == query_set
            ]
            # Merge ordered shard cursors, retaining one lookahead per shard. The existing
            # configured result ceiling also bounds Python predicate work in each scan page.
            pending = []
            scanned = 0
            with ExitStack() as stack:
                opened_shards: list[tuple[str, Mapping[str, Any], sqlite3.Connection]] = []
                has_precomputed_rows = False
                for shard in shards:
                    self._check_deadline(deadline)
                    shard_id = str(shard.get("shard_id", "default"))
                    database = stack.enter_context(closing(self._database(shard, deadline)))
                    if artifact_fallback is not None and not has_precomputed_rows:
                        if database.execute(
                            "SELECT 1 FROM entities WHERE kind='precomputed_fact' LIMIT 1"
                        ).fetchone() is not None:
                            has_precomputed_rows = True
                    opened_shards.append((shard_id, shard, database))

                if artifact_fallback is not None and not has_precomputed_rows:
                    fallback_data = artifact_fallback(deadline)
                    if fallback_data is not None:
                        fallback_rows, fallback_gaps = fallback_data
                        gaps.extend(fallback_gaps)
                        remaining = [
                            entry for entry in fallback_rows
                            if (entry[1]["identity"], entry[0]) > (position[0], position[1])
                            and (subject is None or subject in entry[2])
                            and (path is None or entry[1]["payload"].get("subject_path") == path)
                        ]
                        idx = 0
                        while idx < len(remaining) and scanned < self.limits.max_results and len(found) < limit:
                            self._check_deadline(deadline)
                            shard_id, item, _subjects = remaining[idx]
                            idx += 1
                            scanned += 1
                            payload = item["payload"]
                            result_obj = payload.get("result") if isinstance(payload.get("result"), Mapping) else {}
                            matches = predicate(payload, result_obj)
                            self._check_deadline(deadline)
                            identity = item["identity"]
                            if matches:
                                found.append(item)
                                page_cursors.append(self._cursor(offset + len(found), request_hash,
                                                                 position=[identity, shard_id]))
                            else:
                                page_cursors[-1] = self._cursor(offset + len(found), request_hash,
                                                               position=[identity, shard_id])
                        has_more = idx < len(remaining)
                        scan_truncated = has_more and scanned == self.limits.max_results and len(found) < limit
                        if scan_truncated:
                            gaps.append(f"precomputed candidate scan bound of {self.limits.max_results} reached; "
                                        "more candidates remain, continue with the cursor")
                        return found, gaps, has_more, offset, scan_truncated, page_cursors

                if not shards:
                    gaps.append(f"precomputed query set {query_set} is unavailable")
                for shard_id, shard, database in opened_shards:
                    sort_key, sort_values = "e.identity", []
                    if tool_name == "query_threat_boundaries" and parameters.get("path") is not None:
                        # Most specific first: boundaries whose own evidence is in the file, then the ones that
                        # cover the fewest files. A record made before evidence_paths existed ranks as "not".
                        sort_key = (
                            f"printf('%d:%010d:%s', NOT ({member_sql('evidence_paths')}), "
                            "COALESCE(json_extract(e.payload_json, '$.result.source_path_count'), "
                            "json_array_length(e.payload_json, '$.result.source_paths'), 0), e.identity)")
                        sort_values = [parameters["path"]]
                    clauses = ["e.kind='precomputed_fact'"]
                    values: list[Any] = []
                    if subject is not None:
                        matches = "json_extract(e.payload_json, '$.subject_identity') = ? OR e.identity = ?"
                        values.extend((subject, subject))
                        if tool_name == "query_threat_boundaries":
                            # A boundary names one subject but is linked to each component and file it covers.
                            matches += (" OR EXISTS (SELECT 1 FROM relations r WHERE r.source_id = e.identity "
                                        "AND r.kind = ? AND r.target_id = ?)")
                            values.extend((RelationKind.DERIVED_FROM.value, subject))
                        clauses.append(f"({matches})")
                    if path is not None:
                        clauses.append("COALESCE(l.path, json_extract(e.payload_json, '$.subject_path')) = ?")
                        values.append(path)
                    if tool_name == "query_threat_boundaries":
                        # Other routing facts share this product, not this boundary-specific tool.
                        clauses.append("json_type(e.payload_json, '$.result.boundary_id') = 'text'")
                        for key in ("boundary_id", "trust_level"):
                            if parameters.get(key) is not None:
                                clauses.append(f"json_extract(e.payload_json, '$.result.{key}') = ?")
                                values.append(parameters[key])
                        if parameters.get("path") is not None:
                            clauses.append(
                                f"(json_extract(e.payload_json, '$.subject_path') = ? OR {member_sql('source_paths')})")
                            values.extend((parameters["path"], parameters["path"]))
                    if position != ["", ""]:
                        clauses.append("(sort_key > ? OR (sort_key = ? AND ? > ?))")
                        values.extend((position[0], position[0], shard_id, position[1]))
                    rows = iter(database.execute(
                        f"SELECT e.*, l.*, {sort_key} AS sort_key FROM entities e "
                        "LEFT JOIN locations l ON l.entity_id=e.identity WHERE "
                        + " AND ".join(clauses) + " ORDER BY sort_key LIMIT ?",
                        [*sort_values, *values, self.limits.max_results + 1]))
                    row = next(rows, None)
                    if row is not None:
                        heapq.heappush(pending, (row["sort_key"], shard_id, row, rows))
                    gaps.extend(
                        f"precomputed/{shard_id}: {r['area']}: {r['status']}: {r['gap']}"
                        for r in database.execute(
                            "SELECT area, status, gap FROM coverage WHERE status != 'complete' ORDER BY area"
                        )
                    )
                    gaps.extend(f"precomputed/{shard_id}: {g}" for g in shard.get("gaps", ()))
                while pending and scanned < self.limits.max_results and len(found) < limit:
                    self._check_deadline(deadline)
                    row_key, shard_id, row, rows = heapq.heappop(pending)
                    scanned += 1
                    payload = json.loads(row["payload_json"])
                    result_obj = payload.get("result") if isinstance(payload.get("result"), Mapping) else {}
                    matches = predicate(payload, result_obj)
                    self._check_deadline(deadline)
                    if matches:
                        item = self._entity(row, "precomputed")
                        if tool_name == "query_threat_boundaries":
                            self._focus_boundary(item, result_obj, parameters.get("path"))
                        item["shard_id"] = shard_id
                        found.append(item)
                        page_cursors.append(self._cursor(offset + len(found), request_hash,
                                                         position=[row_key, shard_id]))
                    else:
                        page_cursors[-1] = self._cursor(offset + len(found), request_hash,
                                                       position=[row_key, shard_id])
                    following = next(rows, None)
                    if following is not None:
                        heapq.heappush(pending, (following["sort_key"], shard_id, following, rows))
            scan_truncated = bool(pending) and scanned == self.limits.max_results and len(found) < limit
            if scan_truncated:
                gaps.append(f"precomputed candidate scan bound of {self.limits.max_results} reached; "
                            "more candidates remain, continue with the cursor")
            return found, gaps, bool(pending), offset, scan_truncated, page_cursors

        return self._execute(tool_name, full_params, operation)

    def query_threat_boundaries(
        self, *, subject: str | None = None, path: str | None = None,
        boundary_id: str | None = None, trust_level: str | None = None,
        limit: int = 20, cursor: str | None = None,
    ) -> dict[str, Any]:
        """Query indexed threat-model trust boundaries, cross-boundary flows, entry points, and STRIDE threats."""
        for label, val in (("boundary_id", boundary_id), ("trust_level", trust_level)):
            if val is not None and (not isinstance(val, str) or not val or len(val) > 512):
                raise RequestError(f"invalid threat boundary filter: {label}")

        def pred(_payload: Mapping[str, Any], res: Mapping[str, Any]) -> bool:
            if boundary_id is not None and res.get("boundary_id") != boundary_id:
                return False
            if trust_level is not None and res.get("trust_level") != trust_level:
                return False
            return True

        norm_path = normalize_relative_path(path) if path is not None else None
        params = {"subject": subject, "path": norm_path, "boundary_id": boundary_id, "trust_level": trust_level}
        if norm_path is not None:
            def path_pred(payload: Mapping[str, Any], res: Mapping[str, Any]) -> bool:
                if not pred(payload, res):
                    return False
                return payload.get("subject_path") == norm_path or norm_path in boundary_members(res, "source_paths")

            return self._query_precomputed_filtered(
                "query_threat_boundaries", "threat_boundaries", params, path_pred,
                subject=subject, path=None, limit=limit, cursor=cursor,
            )
        return self._query_precomputed_filtered(
            "query_threat_boundaries", "threat_boundaries", params, pred,
            subject=subject, path=None, limit=limit, cursor=cursor,
        )

    def _load_sealed_owasp_control_gaps(
        self, deadline: float,
    ) -> tuple[list[tuple[str, dict[str, Any], set[str]]], list[str]] | None:
        from appsec_review.jobs.artifacts import OWASP_CONTROL_GAPS
        from appsec_review.owasp_workbench.engine import OWASP_GAP_SCHEMA, REACH_NOT_SHOWN
        from appsec_review.runtime.artifacts import resolve_artifact_inputs

        self._check_deadline(deadline)
        resolved_inputs = resolve_artifact_inputs(self.run_root, OWASP_CONTROL_GAPS)
        if not resolved_inputs:
            return None

        run_root_resolved = self.run_root.resolve()
        docs: list[tuple[str, str, Mapping[str, Any]]] = []
        has_gap_rows = False
        for resolved in resolved_inputs:
            self._check_deadline(deadline)
            art_path = resolved.path.resolve()
            if run_root_resolved not in art_path.parents or not art_path.is_file():
                raise RetrievalIntegrityError("OWASP control-gap artifact escapes run root or is missing")
            doc_sha = file_sha256(art_path)
            try:
                doc = json.loads(art_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise RetrievalIntegrityError("OWASP control-gap artifact is unreadable or malformed JSON") from exc
            if not isinstance(doc, Mapping) or doc.get("schema") != OWASP_GAP_SCHEMA:
                raise RetrievalIntegrityError("unsupported OWASP control-gap artifact schema")
            if doc.get("run_id") != self.run_id:
                raise RetrievalIntegrityError("OWASP control-gap artifact belongs to another run")
            if doc.get("control_gaps"):
                has_gap_rows = True
            docs.append((resolved.instance, doc_sha, doc))

        component_identities: dict[str, str] = {}
        if has_gap_rows:
            for comp_shard in self.indexes.get("components", ()):
                self._check_deadline(deadline)
                with closing(self._database(comp_shard, deadline)) as comp_db:
                    for comp_row in comp_db.execute(
                        "SELECT native_id, identity FROM entities WHERE kind='component' ORDER BY identity"
                    ):
                        if comp_row["native_id"] and comp_row["identity"]:
                            component_identities.setdefault(str(comp_row["native_id"]), str(comp_row["identity"]))

        allow_observations = (
            self.selection is None
            or any(idx == "observations" for _job, idx in self.selection.producer_indexes)
        )
        snapshot = str(self.manifest["target_snapshot"])
        by_key: dict[tuple[str, str], tuple[str, dict[str, Any], set[str]]] = {}
        fallback_gaps: list[str] = []

        for instance_name, doc_sha, doc in docs:
            self._check_deadline(deadline)
            assessment_mode = str(doc.get("assessment_mode") or "")
            if assessment_mode != "assessment":
                fallback_gaps.append(
                    f"owasp_control_gaps/{instance_name}: assessment_unavailable: "
                    "accepted OWASP publication is qualification-only, not target assessment"
                )
            doc_cov_gaps: list[str] = []
            for cg in doc.get("coverage_gaps") or ():
                if isinstance(cg, Mapping):
                    msg = f"{cg.get('row_id', 'unknown')}: {cg.get('code', 'gap')}: {cg.get('summary', '')}"
                    doc_cov_gaps.append(msg)
                    fallback_gaps.append(f"owasp_control_gaps/{instance_name}: {msg}")

            shard_id = f"owasp-control-gaps-{instance_name}"
            for gap_row in doc.get("control_gaps") or ():
                self._check_deadline(deadline)
                if not isinstance(gap_row, Mapping):
                    continue
                row_id = str(gap_row.get("row_id") or "")
                control_identity = str(gap_row.get("control_identity") or "")
                component_id_val = str(gap_row.get("component_id") or "")
                if not (row_id and control_identity and component_id_val):
                    continue

                evidence_items: list[dict[str, Any]] = []
                primary_path: str | None = None
                span_source_ids: set[str] = set()
                for span in gap_row.get("subject_spans") or ():
                    if not isinstance(span, Mapping):
                        continue
                    ev_ref = span.get("evidence_reference")
                    if not isinstance(ev_ref, Mapping) or ev_ref.get("schema") != "appsec-review/owasp-evidence-reference/1":
                        continue
                    src_id = ev_ref.get("source_identity") or span.get("ref")
                    if not isinstance(src_id, str):
                        continue
                    try:
                        parsed_src = LogicalIdentity.parse(src_id)
                    except (ValueError, TypeError):
                        continue
                    pub = ev_ref.get("publication") if isinstance(ev_ref.get("publication"), Mapping) else {}
                    if not allow_observations and (
                        parsed_src.kind is EntityKind.TOOL_OBSERVATION or pub.get("index") == "observations"
                    ):
                        continue
                    raw_span_path = span.get("path")
                    if raw_span_path is None and isinstance(ev_ref.get("locator"), Mapping):
                        raw_span_path = ev_ref["locator"].get("path")
                    norm_span_path: str | None = None
                    if isinstance(raw_span_path, str) and raw_span_path.strip():
                        try:
                            norm_span_path = normalize_relative_path(raw_span_path)
                        except ValueError:
                            norm_span_path = None
                    if primary_path is None and norm_span_path is not None:
                        primary_path = norm_span_path
                    span_source_ids.add(parsed_src.value)
                    ev_entry: dict[str, Any] = {
                        "source_identity": parsed_src.value,
                        "resolved": True,
                        "resolution_gap": None,
                    }
                    if span.get("citation_type"):
                        ev_entry["citation_type"] = str(span["citation_type"])
                    if norm_span_path is not None:
                        ev_entry["source_path"] = norm_span_path
                    if type(span.get("start_line")) is int and span["start_line"] >= 1:
                        ev_entry["start_line"] = span["start_line"]
                    if type(span.get("end_line")) is int and span["end_line"] >= 1:
                        ev_entry["end_line"] = span["end_line"]
                    evidence_items.append(ev_entry)

                fact_key = {"row": row_id, "control": control_identity, "component": component_id_val}
                entity_id = LogicalIdentity.derive(
                    EntityKind.PRECOMPUTED_FACT,
                    snapshot,
                    {"query_set": "control_evidence", "key": fact_key},
                ).value
                native_id = hashlib.sha256(canonical_json(fact_key)).hexdigest()[:32]
                asvs_id = str(gap_row.get("asvs_id") or control_identity.split(":")[-1])
                cwe_ids = [str(c) for c in (gap_row.get("cwe_ids") or ()) if isinstance(c, str) and c]
                mechanisms = [str(m) for m in (gap_row.get("mechanisms") or ()) if isinstance(m, str) and m]
                verdict = str(gap_row.get("control_status") or gap_row.get("verdict") or "")
                verification_status = str(gap_row.get("verification_status") or "")
                lead_eligible = bool(gap_row.get("lead_eligible", False))
                subj_identity = component_identities.get(component_id_val)

                result_body = {
                    "gap_id": str(gap_row.get("gap_id") or f"owasp-gap:{row_id[:24]}"),
                    "row_id": row_id,
                    "control_identity": control_identity,
                    "asvs_id": asvs_id,
                    "component_id": component_id_val,
                    "applicability": "applicable",
                    "control_status": verdict,
                    "verification_status": verification_status,
                    "assessment_mode": assessment_mode,
                    "lead_eligible": lead_eligible,
                    "production_eligible": lead_eligible,
                    "provisional": True,
                    **(
                        {"verified_gap": True}
                        if (
                            assessment_mode == "assessment"
                            and verdict == "not_satisfied"
                            and verification_status == "independently_assessed"
                            and evidence_items
                            and gap_row.get("untrusted_input") != REACH_NOT_SHOWN
                        )
                        else {}
                    ),
                    **({"untrusted_input": gap_row["untrusted_input"]} if gap_row.get("untrusted_input") else {}),
                    "cwe_ids": cwe_ids,
                    "rule_cwe": cwe_ids,
                    "mechanisms": mechanisms,
                    "message": "; ".join(mechanisms)[:1024],
                    **({"limitations": list(gap_row["limitations"])} if gap_row.get("limitations") else {}),
                    "interpretation": "analyst-assessed context, never direct vulnerability or component-safety proof",
                    "evidence_truncated": 0,
                    "unresolved_evidence": 0,
                    "evidence": evidence_items,
                }
                raw_payload = {
                    "schema": FACT_SCHEMA,
                    "query_set": "control_evidence",
                    "fact_type": "fact",
                    "rule_version": "owasp-control-gap/1",
                    "subject_identity": subj_identity,
                    "subject_path": primary_path,
                    "result": result_body,
                    "basis": "sealed job_owasp_control_assessment owasp_control_gaps artifact",
                    "upstream": [{
                        "name": "owasp/owasp_control_gaps",
                        "shard_id": instance_name,
                        "sha256": doc_sha,
                    }],
                    "coverage_status": "partial" if doc_cov_gaps else "complete",
                    "gaps": doc_cov_gaps[:20],
                    "authority": "computed from accepted run-owned evidence; a fact or link is not a tool finding",
                }
                safe_payload = self._safe_payload(raw_payload)
                item: dict[str, Any] = {
                    "identity": entity_id,
                    "kind": EntityKind.PRECOMPUTED_FACT.value,
                    "native_id": native_id,
                    "name": f"{control_identity} {component_id_val}"[:512],
                    "payload": safe_payload,
                    "index": "precomputed",
                    "artifact_reference": {"index": "precomputed", "identity": entity_id},
                    "shard_id": shard_id,
                }
                row_subjects = {entity_id, *span_source_ids}
                if subj_identity is not None:
                    row_subjects.add(subj_identity)
                by_key.setdefault((entity_id, shard_id), (shard_id, item, row_subjects))

        ordered_rows = [by_key[k] for k in sorted(by_key)]
        return ordered_rows, fallback_gaps

    def query_owasp_gaps(
        self, *, subject: str | None = None, component_id: str | None = None,
        control_id: str | None = None, status: str | None = None,
        limit: int = 20, cursor: str | None = None,
    ) -> dict[str, Any]:
        """Query independently assessed not_satisfied controls with resolving evidence, one record per function.

        A function that several components build is one record, found under each of them.
        """
        from appsec_review.owasp_workbench.engine import REACH_NOT_SHOWN, verified_control_gap_candidate

        for label, val in (("component_id", component_id), ("control_id", control_id), ("status", status)):
            if val is not None and (not isinstance(val, str) or not val or len(val) > 512):
                raise RequestError(f"invalid OWASP gap filter: {label}")
        if status is not None and status != "not_satisfied":
            raise RequestError("status must be not_satisfied")

        def pred(_payload: Mapping[str, Any], res: Mapping[str, Any]) -> bool:
            evidence = res.get("evidence") or ()
            confirmed = res.get("verified_gap") is True
            # A row that lists its failures is marked as confirmed although a dispute about another function gave it its
            # status. A record of one function has no such excuse: its own status counts.
            is_verified = (
                verified_control_gap_candidate(
                    {**res, "verification_status": "independently_assessed"}
                    if confirmed and res.get("failures") else res)
                and res.get("unresolved_evidence") == 0
                and bool(evidence)
                and all(isinstance(item, Mapping) and item.get("resolved") is True
                        and item.get("source_identity") for item in evidence)
            )
            if not is_verified or res.get("untrusted_input") == REACH_NOT_SHOWN:
                return False
            failure = res.get("failure") or {}
            if failure:
                if not confirmed:
                    return False
            elif res.get("failures") and not (res.get("failures_without_lead") or res.get("failures_beyond_fact_bound")):
                return False  # Each failure of this row is a record of its own, with its own standing.
            if component_id is not None and component_id not in (
                    res.get("component_id"), *(failure.get("components") or ())):
                return False
            if control_id is not None:
                cid = str(res.get("control_identity") or "")
                asvs = str(res.get("asvs_id") or "")
                if cid != control_id and not cid.endswith(":" + control_id) and asvs != control_id:
                    return False
            if status is not None and res.get("control_status") != status:
                return False
            return True

        params = {"subject": subject, "component_id": component_id, "control_id": control_id, "status": status}
        return self._query_precomputed_filtered(
            "query_owasp_gaps", "control_evidence", params, pred,
            subject=subject, limit=limit, cursor=cursor,
            artifact_fallback=self._load_sealed_owasp_control_gaps,
        )

    def query_doc_drift(
        self, *, subject: str | None = None, path: str | None = None,
        drift_kind: str | None = None, severity: str | None = None,
        limit: int = 20, cursor: str | None = None,
    ) -> dict[str, Any]:
        """Query recognized drift kinds, keeping missing coverage separate from drift evidence."""
        kinds = {"missing_auth_middleware", "undocumented_route", "unmapped_declared_operation",
                 "parameter_constraint_drift", "role_or_scope_mismatch"}
        for label, val in (("drift_kind", drift_kind), ("severity", severity)):
            if val is not None and (not isinstance(val, str) or not val or len(val) > 256):
                raise RequestError(f"invalid doc drift filter: {label}")
        if drift_kind is not None and drift_kind not in kinds:
            raise RequestError(f"drift_kind must be one of {sorted(kinds)}")
        if subject is not None:
            LogicalIdentity.parse(subject)
        norm_path = normalize_relative_path(path) if path is not None else None
        if not 1 <= limit <= self.limits.max_results:
            raise RequestError("result limit exceeds bound")
        params = {"subject": subject, "path": norm_path, "drift_kind": drift_kind,
                  "severity": severity, "limit": limit, "cursor": cursor}
        request_hash = self._request_hash("query_doc_drift", params)
        offset = self._offset(cursor, request_hash)

        def shard_gaps(database: sqlite3.Connection, shard: Mapping[str, Any]) -> set[str]:
            return {*(str(gap) for gap in shard.get("gaps", ())), *(row["gap"] for row in database.execute(
                "SELECT gap FROM coverage WHERE gap IS NOT NULL AND status != 'complete'"))}

        def local_gaps(payload: Mapping[str, Any], shared: set[str]) -> list[str]:
            return list(dict.fromkeys(str(gap) for gap in payload.get("gaps") or () if str(gap) not in shared))

        def projected(row: sqlite3.Row, index: str, shared: set[str]) -> dict[str, Any]:
            item = self._entity(row, index)
            if "gaps" in item["payload"]:
                item["payload"]["gaps"] = local_gaps(item["payload"], shared)
            return item

        def operation(deadline: float):
            found: list[dict[str, Any]] = []
            gaps: list[str] = []
            doc_shards = [
                s for s in self.indexes.get("precomputed", ())
                if s.get("producer", {}).get("query_set") == "document_context"
            ]
            obs_shards = [
                s for s in self.indexes.get("observations", ())
                if str(s.get("producer", {}).get("job", "")) == "job_document_issue_analysis"
                or str(s.get("shard_id", "")).startswith("document")
            ]
            if not any(s.get("producer", {}).get("job") == "job_document_issue_analysis"
                       for s in doc_shards) and not obs_shards:
                gaps.append("accepted document drift projection is unavailable; document_context alone is not drift coverage")
            for shard in doc_shards:
                self._check_deadline(deadline)
                shard_id = str(shard.get("shard_id", "default"))
                with closing(self._database(shard, deadline)) as database:
                    shared = shard_gaps(database, shard)
                    gaps.extend(f"precomputed/{shard_id}: {gap}" for gap in sorted(shared))
                    for row in database.execute(
                        "SELECT e.*, l.* FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity "
                        "WHERE e.kind='precomputed_fact' ORDER BY e.identity"
                    ):
                        payload = json.loads(row["payload_json"])
                        res = payload.get("result") if isinstance(payload.get("result"), Mapping) else {}
                        subjects = {row["identity"], payload.get("subject_identity"),
                                    res.get("handler_source_id"), res.get("spec_source_id")}
                        if subject is not None and subject not in subjects:
                            continue
                        row_path = row["path"] or payload.get("subject_path")
                        if norm_path is not None and row_path != norm_path:
                            continue
                        gaps.extend(f"{row['identity']}: {gap}" for gap in local_gaps(payload, shared))
                        dk = res.get("drift_kind")
                        if not isinstance(dk, str) or dk not in kinds:
                            if dk is not None:
                                gaps.append(f"{row['identity']}: unsupported drift kind {dk}")
                            continue
                        if drift_kind is not None and dk != drift_kind:
                            continue
                        sev = str(res.get("severity") or "medium")
                        if severity is not None and sev != severity:
                            continue
                        item = projected(row, "precomputed", shared)
                        item["shard_id"] = shard_id
                        item["drift_kind"] = dk
                        found.append(item)
            for shard in obs_shards:
                self._check_deadline(deadline)
                shard_id = str(shard.get("shard_id", "default"))
                with closing(self._database(shard, deadline)) as database:
                    shared = shard_gaps(database, shard)
                    gaps.extend(f"observations/{shard_id}: {gap}" for gap in sorted(shared))
                    for row in database.execute(
                        "SELECT e.*, l.* FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity "
                        "ORDER BY e.identity"
                    ):
                        payload = json.loads(row["payload_json"])
                        if subject is not None and row["identity"] != subject:
                            continue
                        if norm_path is not None and row["path"] != norm_path:
                            continue
                        gaps.extend(f"{row['identity']}: {gap}" for gap in local_gaps(payload, shared))
                        dk = payload.get("drift_kind")
                        if not isinstance(dk, str) or dk not in kinds:
                            gaps.append(f"{row['identity']}: no recognized document drift kind")
                            continue
                        if drift_kind is not None and dk != drift_kind:
                            continue
                        sev = str(payload.get("severity") or "medium")
                        if severity is not None and sev != severity:
                            continue
                        item = projected(row, "observations", shared)
                        item["shard_id"] = shard_id
                        item["drift_kind"] = dk
                        found.append(item)
            found.sort(key=lambda item: (item["identity"], item["shard_id"]))
            return found[offset:offset + limit], gaps, len(found) > offset + limit, offset

        return self._execute("query_doc_drift", params, operation)

    def query_engineering_signals(
        self, *, path: str | None = None, subject: str | None = None,
        signal_family: str | None = None, limit: int = 20, cursor: str | None = None,
    ) -> dict[str, Any]:
        """Query indexed git history, change-context, test-coverage, execution-profile, and priority signals."""
        allowed_families = {"history", "change_context", "test_coverage", "profile", "priority"}
        if signal_family is not None and signal_family not in allowed_families:
            raise RequestError(f"signal_family must be one of {sorted(allowed_families)}")
        if subject is not None:
            LogicalIdentity.parse(subject)
        norm_path = normalize_relative_path(path) if path is not None else None
        if not 1 <= limit <= self.limits.max_results:
            raise RequestError("result limit exceeds bound")
        params = {"path": norm_path, "subject": subject, "signal_family": signal_family,
                  "limit": limit, "cursor": cursor}
        request_hash = self._request_hash("query_engineering_signals", params)
        offset = self._offset(cursor, request_hash)

        def operation(deadline: float):
            found: list[dict[str, Any]] = []
            gaps: list[str] = []
            sources: list[tuple[str, str, Mapping[str, Any]]] = []
            if signal_family in {None, "history", "change_context"}:
                for s in self.indexes.get("precomputed", ()):
                    if s.get("producer", {}).get("query_set") == "history_context":
                        sources.append(("history", "precomputed", s))
                for s in self.indexes.get("history", ()):
                    fam = "change_context" if str(s.get("shard_id", "")).startswith("change") else "history"
                    if signal_family in {None, fam}:
                        sources.append((fam, "history", s))
            if signal_family in {None, "priority"}:
                for s in self.indexes.get("priority", ()):
                    sources.append(("priority", "priority", s))
            if signal_family in {None, "test_coverage", "profile"}:
                for idx_name in ("analysis", "observations", "evidence"):
                    for s in self.indexes.get(idx_name, ()):
                        job_name = str(s.get("producer", {}).get("job", ""))
                        if job_name == "job_test_coverage" and signal_family in {None, "test_coverage"}:
                            sources.append(("test_coverage", idx_name, s))
                        elif job_name == "job_profile_data" and signal_family in {None, "profile"}:
                            sources.append(("profile", idx_name, s))
            if not sources:
                gaps.append("engineering signal shards are unavailable for the requested scope")
            for fam, idx_name, shard in sources:
                self._check_deadline(deadline)
                shard_id = str(shard.get("shard_id", "default"))
                with closing(self._database(shard, deadline)) as database:
                    query = "SELECT e.*, l.* FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity "
                    arguments: list[Any] = []
                    if fam == "profile":
                        filters = []
                        if norm_path is not None:
                            filters.append(
                                "COALESCE(NULLIF(l.path, ''), NULLIF(json_extract(e.payload_json, '$.subject_path'), ''), "
                                "NULLIF(json_extract(e.payload_json, '$.path'), ''), "
                                "json_extract(e.payload_json, '$.source')) = ?")
                            arguments.append(norm_path)
                        if subject is not None:
                            filters.append("(e.identity = ? OR json_extract(e.payload_json, '$.subject_identity') = ?)")
                            arguments.extend((subject, subject))
                        if filters:
                            query += "WHERE " + " AND ".join(filters) + " "
                        # Filter before bounding: reported profile paths are not verified locations.
                        query += "ORDER BY e.identity LIMIT ?"
                        arguments.append(offset + limit + 1)
                    else:
                        query += "ORDER BY e.identity"
                    for row in database.execute(query, arguments):
                        self._check_deadline(deadline)
                        payload = json.loads(row["payload_json"])
                        row_path = row["path"] or payload.get("subject_path") or payload.get("path")
                        if fam == "profile":
                            row_path = row_path or payload.get("source")
                        if norm_path is not None and row_path != norm_path:
                            continue
                        if subject is not None and row["identity"] != subject and payload.get("subject_identity") != subject:
                            continue
                        item = self._entity(row, idx_name)
                        item["shard_id"] = shard_id
                        item["signal_family"] = fam
                        found.append(item)
                    if fam == "profile":
                        gaps.extend(
                            f"{idx_name}/{shard_id}: {row['gap'] or row['area'] + ' coverage is ' + row['status']}"
                            for row in database.execute(
                                "SELECT area, status, gap FROM coverage WHERE status != 'complete' "
                                "ORDER BY area, status, gap"))
                if fam == "profile":
                    gaps.extend(f"{idx_name}/{shard_id}: {gap}" for gap in shard.get("gaps", ()))
            found.sort(key=lambda item: (item["signal_family"], item["identity"], item["shard_id"]))
            return found[offset:offset + limit], gaps, len(found) > offset + limit, offset

        return self._execute("query_engineering_signals", params, operation)

    def query_sca_reachability(
        self, *, subject: str | None = None, package: str | None = None,
        advisory_id: str | None = None, reachability_class: str | None = None,
        limit: int = 20, cursor: str | None = None,
    ) -> dict[str, Any]:
        """Query indexed dependency advisories and SCA/FFI symbol reachability records."""
        for label, val in (("package", package), ("advisory_id", advisory_id), ("reachability_class", reachability_class)):
            if val is not None and (not isinstance(val, str) or not val or len(val) > 512):
                raise RequestError(f"invalid SCA reachability filter: {label}")
        if subject is not None:
            LogicalIdentity.parse(subject)
        if not 1 <= limit <= self.limits.max_results:
            raise RequestError("result limit exceeds bound")
        params = {"subject": subject, "package": package, "advisory_id": advisory_id,
                  "reachability_class": reachability_class, "limit": limit, "cursor": cursor}
        request_hash = self._request_hash("query_sca_reachability", params)
        offset = self._offset(cursor, request_hash)

        def operation(deadline: float):
            found: list[dict[str, Any]] = []
            gaps: list[str] = []
            adv_shards = [
                ("precomputed", s) for s in self.indexes.get("precomputed", ())
                if s.get("producer", {}).get("query_set") == "dependency_advisories"
            ]
            dep_shards = [
                (idx_name, s)
                for idx_name in ("components", "observations", "inventory")
                for s in self.indexes.get(idx_name, ())
                if s.get("producer", {}).get("job") == "job_dependency_intelligence"
            ]
            if not adv_shards and not dep_shards:
                gaps.append("dependency advisory and SCA reachability shards are unavailable")
            for idx_name, shard in (*adv_shards, *dep_shards):
                self._check_deadline(deadline)
                shard_id = str(shard.get("shard_id", "default"))
                with closing(self._database(shard, deadline)) as database:
                    for row in database.execute(
                        "SELECT e.*, l.* FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity "
                        "ORDER BY e.identity"
                    ):
                        payload = json.loads(row["payload_json"])
                        res = payload.get("result") if isinstance(payload.get("result"), Mapping) else payload
                        if subject is not None and row["identity"] != subject and payload.get("subject_identity") != subject:
                            continue
                        pkg = str(res.get("package_name") or res.get("package") or res.get("name") or payload.get("name") or "")
                        adv = str(res.get("advisory") or res.get("advisory_id") or payload.get("advisory_id") or "")
                        rc = str(res.get("reachability") or res.get("reachability_class")
                                 or payload.get("reachability") or payload.get("reachability_class") or "")
                        if package is not None and package not in {pkg, str(res.get("purl") or "")}:
                            continue
                        if advisory_id is not None and advisory_id not in {
                                adv, *(res.get("cve_ids") or ()), *(res.get("aliases") or ())}:
                            continue
                        if reachability_class is not None and rc != reachability_class:
                            continue
                        item = self._entity(row, idx_name)
                        item["shard_id"] = shard_id
                        found.append(item)
            found.sort(key=lambda item: (item["identity"], item["shard_id"]))
            return found[offset:offset + limit], gaps, len(found) > offset + limit, offset

        return self._execute("query_sca_reachability", params, operation)

    def query_sanitizer_readiness(
        self, *, build_unit: str | None = None, sanitizer: str | None = None,
        status: str | None = None, limit: int = 20, cursor: str | None = None,
    ) -> dict[str, Any]:
        """Query indexed build evidence, not runtime verification; never open protected workspaces."""
        for label, val in (("build_unit", build_unit), ("sanitizer", sanitizer), ("status", status)):
            if val is not None and (not isinstance(val, str) or not val or len(val) > 512):
                raise RequestError(f"invalid sanitizer readiness filter: {label}")
        if not 1 <= limit <= self.limits.max_results:
            raise RequestError("result limit exceeds bound")
        params = {"build_unit": build_unit, "sanitizer": sanitizer, "status": status,
                  "limit": limit, "cursor": cursor}
        request_hash = self._request_hash("query_sanitizer_readiness", params)
        state = self._cursor_state(cursor, request_hash)
        offset = state["offset"]
        position = state.get("position", ["", "", ""])
        if (not isinstance(position, list) or len(position) != 3
                or any(not isinstance(part, str) for part in position)
                or (offset and "position" not in state)):
            raise CursorError("invalid sanitizer-query cursor; restart pagination")
        aliases = {"asan": "address", "ubsan": "undefined"}
        selected_sanitizer = aliases.get(sanitizer.lower(), sanitizer.lower()) if sanitizer else None

        def operation(deadline: float):
            found: list[dict[str, Any]] = []
            gaps: list[str] = []
            readiness_coverage = False
            shards = [(index, shard) for index in ("build_security", "inventory")
                      for shard in self.indexes.get(index, ())]
            for index, shard in shards:
                self._check_deadline(deadline)
                shard_id = str(shard.get("shard_id", "default"))
                with closing(self._database(shard, deadline)) as database:
                    coverage = list(database.execute(
                        "SELECT area, status, gap FROM coverage WHERE area='sanitizer-readiness'"
                        if index == "inventory" else "SELECT area, status, gap FROM coverage"))
                    if index == "inventory" and coverage:
                        readiness_coverage = True
                    gaps.extend(f"{index}/{shard_id}: {row['status']}: {row['gap']}"
                                for row in coverage if row["status"] != "complete")
                    if [index, shard_id] < position[:2]:
                        continue
                    clauses, values = [], []
                    if index == "inventory":
                        clauses += ["json_extract(e.payload_json, '$.job_id')='job_sanitizer_build'",
                                    "json_extract(e.payload_json, '$.record_type')='sanitizer_readiness'"]
                    if [index, shard_id] == position[:2]:
                        clauses.append("e.identity > ?")
                        values.append(position[2])
                    if build_unit is not None:
                        clauses.append("COALESCE(json_extract(e.payload_json, '$.build_unit_id'), "
                                       "json_extract(e.payload_json, '$.build_action_id'), "
                                       "json_extract(e.payload_json, '$.project')) = ?")
                        values.append(build_unit)
                    if selected_sanitizer is not None:
                        clauses.append("LOWER(json_extract(e.payload_json, '$.sanitizer')) IN (?, ?)")
                        short = {"address": "asan", "undefined": "ubsan"}.get(selected_sanitizer, selected_sanitizer)
                        values.extend((selected_sanitizer, short))
                    if status is not None:
                        clauses.append("COALESCE(json_extract(e.payload_json, '$.status'), "
                                       "json_extract(e.payload_json, '$.readiness')) = ?")
                        values.append(status)
                    for row in database.execute(
                        "SELECT e.*, l.* FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity "
                        + ("WHERE " + " AND ".join(clauses) if clauses else "")
                        + " ORDER BY e.identity LIMIT ?", [*values, limit + 1]):
                        self._check_deadline(deadline)
                        item = self._entity(row, index)
                        item["shard_id"] = shard_id
                        found.append(item)
            if not readiness_coverage:
                gaps.append("per-unit sanitizer readiness is unavailable")
            found.sort(key=lambda item: (item["index"], item["shard_id"], item["identity"]))
            page = found[:limit]
            for item in page:
                gaps.extend(str(gap) for gap in item["payload"].get("gaps", ()))
            page_cursors = [self._cursor(offset, request_hash, position=position)]
            page_cursors.extend(self._cursor(
                offset + ordinal, request_hash, position=[item["index"], item["shard_id"], item["identity"]])
                for ordinal, item in enumerate(page, 1))
            return page, gaps, len(found) > limit, offset, False, page_cursors

        return self._execute("query_sanitizer_readiness", params, operation)
