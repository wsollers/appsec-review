"""Thread-safe lazy in-memory shard routing directory and bounded LRU query cache."""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, replace
import json
import re
import sqlite3
from threading import RLock
from typing import TYPE_CHECKING, Any, Callable, Iterable, Mapping, Sequence

if TYPE_CHECKING:  # pragma: no cover
    from appsec_review.jobs.job_code_graph_index.alternate_cpg import CpgRuntimeIndex

DEFAULT_QUERY_CACHE_MAX_ENTRIES = 2_048
DEFAULT_QUERY_CACHE_MAX_BYTES = 32 * 1024 * 1024
MAX_ENVELOPE_COVERAGE_GAPS = 200
MAX_ENVELOPE_COVERAGE_GAPS_BYTES = 3_800
_SHARD_GAP_PASSTHROUGH_MAX_ITEMS = 16
_SHARD_GAP_PASSTHROUGH_MAX_BYTES = 1_024

_LOGICAL_ID_KIND_RE = re.compile(r"^asr:([a-z][a-z0-9_]*):[0-9a-f]{64}$")


def identity_kind(identity: str | None) -> str | None:
    """Extract ``<kind>`` from a canonical ``asr:<kind>:<64hex>`` logical identity."""
    if not isinstance(identity, str):
        return None
    match = _LOGICAL_ID_KIND_RE.fullmatch(identity)
    return match.group(1) if match is not None else None


def deep_clone_json(value: Any) -> Any:
    """Fast defensive deep-clone for JSON-compatible structures (dicts, lists, tuples, scalars)."""
    t = type(value)
    if t is str or t is int or t is float or t is bool or value is None:
        return value
    if t is dict:
        return {k: deep_clone_json(v) for k, v in value.items()}
    if t is list:
        return [deep_clone_json(item) for item in value]
    if t is tuple:
        return tuple(deep_clone_json(item) for item in value)
    if isinstance(value, Mapping):
        return {k: deep_clone_json(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [deep_clone_json(item) for item in value]
    return value


def _estimate_json_bytes(value: Any) -> int:
    t = type(value)
    if value is None or t is bool:
        return 8
    if t is int or t is float:
        return 16
    if t is str:
        return len(value.encode("utf-8")) + 16
    if t is dict or isinstance(value, Mapping):
        return 48 + sum(
            _estimate_json_bytes(k) + _estimate_json_bytes(v)
            for k, v in value.items()
        )
    if t is list or t is tuple or isinstance(value, Sequence):
        return 32 + sum(_estimate_json_bytes(item) for item in value)
    return 64


def summarize_shard_coverage_gaps(raw_gaps: Sequence[str]) -> tuple[str, ...]:
    """Deduplicate and bucket unbucketed high-cardinality shard coverage gaps into ``<2 KB``."""
    unique = list(dict.fromkeys(str(g) for g in raw_gaps if g is not None and str(g)))
    if not unique:
        return ()
    total_chars = sum(len(g) for g in unique)
    has_semicolon_mega = any("; " in g and len(g) > 256 for g in unique)
    if (
        len(unique) <= _SHARD_GAP_PASSTHROUGH_MAX_ITEMS
        and total_chars <= _SHARD_GAP_PASSTHROUGH_MAX_BYTES
        and not has_semicolon_mega
    ):
        return tuple(unique)
    from appsec_review.jobs.job_code_graph_index.alternate_cpg import (
        bucket_call_site_coverage_gaps,
    )

    bucketed = bucket_call_site_coverage_gaps(
        unique,
        max_samples=3,
        max_total_bytes=2_048,
    )
    return tuple(bucketed)


def bound_envelope_coverage_gaps(
    gaps: Iterable[str],
    *,
    legacy_dfd_withheld: bool = False,
    max_items: int = MAX_ENVELOPE_COVERAGE_GAPS,
    max_bytes: int = MAX_ENVELOPE_COVERAGE_GAPS_BYTES,
) -> tuple[list[str], bool]:
    """Deduplicate and bound ``coverage_gaps`` by both item count (``<=200``) and bytes (``<4 KB``)."""
    unique_gaps = list(dict.fromkeys(str(item) for item in gaps if item is not None))
    if legacy_dfd_withheld:
        dfd_msg = "legacy DFD observation shard withheld; republish with isolated control lookup"
        if dfd_msg not in unique_gaps:
            unique_gaps.append(dfd_msg)

    total_count = len(unique_gaps)
    if total_count == 0:
        return [], False

    gaps_truncated = total_count > max_items
    candidates = unique_gaps[: max_items - 1] if gaps_truncated else unique_gaps

    # Fast check when well within byte budget (preserves exact behavior for all short gap lists).
    approx_bytes = 4 + sum(len(s.encode("utf-8")) + 6 for s in candidates) + (80 if gaps_truncated else 0)
    if approx_bytes <= max_bytes:
        if gaps_truncated:
            omitted = total_count - len(candidates)
            return [*candidates, f"truncated: {omitted} additional coverage gap(s) omitted"], True
        return list(candidates), False

    exact_initial = (
        [*candidates, f"truncated: {total_count - len(candidates)} additional coverage gap(s) omitted"]
        if gaps_truncated
        else candidates
    )
    if len(json.dumps(exact_initial).encode("utf-8")) <= max_bytes:
        return list(exact_initial), gaps_truncated

    budget = max(512, max_bytes - 96)
    kept: list[str] = []
    used = 2
    for item in candidates:
        clipped = item if len(item) <= 240 else (item[:237] + "...")
        item_bytes = len(json.dumps(clipped).encode("utf-8")) + (2 if kept else 0)
        if used + item_bytes > budget:
            break
        kept.append(clipped)
        used += item_bytes

    omitted_total = max(1, total_count - len(kept))
    kept.append(f"truncated: {omitted_total} additional coverage gap(s) omitted")
    return kept, True


@dataclass(frozen=True, slots=True)
class ShardRouteProfile:
    """Immutable routing directory entry for a single verified ``(shard_path, sha256, stamp)``."""

    shard_key: tuple[str, str, str]
    shard_path: str
    sha256: str
    stamp: tuple[int, ...]
    entity_kinds: frozenset[str]
    edge_relations: frozenset[str]
    query_sets: frozenset[str]
    file_paths: frozenset[str] | None = None
    path_prefixes: frozenset[str] | None = None
    relation_endpoint_kinds: frozenset[str] | None = None
    debug_artifacts: frozenset[str] | None = None


@dataclass(frozen=True, slots=True)
class BuildSecurityShardIndex:
    """In-memory facet directory for one immutable ``build_security`` shard."""

    all_identities: tuple[str, ...]
    by_facet: Mapping[tuple[str, str], frozenset[str]]


@dataclass(frozen=True, slots=True)
class CachedQueryEntry:
    """Immutable cached query outcome with verified shard stamps and work counters."""

    results: tuple[Any, ...]
    gaps: tuple[str, ...]
    has_more: bool
    offset: int
    operation_truncated: bool
    page_cursors: tuple[str, ...] | None
    verified_shards: tuple[tuple[tuple[str, str, str], tuple[int, ...]], ...]
    snapshot_hits: int
    route_cache_hit: bool | None
    work_counts: tuple[tuple[str, int], ...]
    size_bytes: int


@dataclass(frozen=True, slots=True)
class CachedBatchResolveEntry:
    """Immutable cached ``resolve_identities`` outcome with verified shard stamps."""

    matches: Mapping[str, tuple[dict[str, Any], ...]]
    gaps: tuple[str, ...]
    verified_shards: tuple[tuple[tuple[str, str, str], tuple[int, ...]], ...]
    snapshot_hits: int
    route_cache_hit: bool | None
    work_counts: tuple[tuple[str, int], ...]
    size_bytes: int


class BoundedQueryCache:
    """Thread-safe LRU cache bounded by both entry count (``2,048``) and total bytes (``<=32 MiB``)."""

    def __init__(
        self,
        *,
        max_entries: int = DEFAULT_QUERY_CACHE_MAX_ENTRIES,
        max_bytes: int = DEFAULT_QUERY_CACHE_MAX_BYTES,
    ) -> None:
        if max_entries < 0 or max_bytes < 0:
            raise ValueError("cache bounds must be non-negative")
        self._lock = RLock()
        self._entries: OrderedDict[tuple[Any, ...], CachedQueryEntry | CachedBatchResolveEntry] = OrderedDict()
        self._max_entries = max_entries
        self._max_bytes = max_bytes
        self._total_bytes = 0
        self.hits = 0
        self.misses = 0
        self.evictions = 0

    @property
    def max_entries(self) -> int:
        return self._max_entries

    @property
    def max_bytes(self) -> int:
        return self._max_bytes

    @property
    def total_bytes(self) -> int:
        with self._lock:
            return self._total_bytes

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._total_bytes = 0

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "entries": len(self._entries),
                "total_bytes": self._total_bytes,
                "max_entries": self._max_entries,
                "max_bytes": self._max_bytes,
                "hits": self.hits,
                "misses": self.misses,
                "evictions": self.evictions,
            }

    def get(self, key: tuple[Any, ...]) -> CachedQueryEntry | CachedBatchResolveEntry | None:
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                self.misses += 1
                return None
            self._entries.move_to_end(key)
            self.hits += 1
            return entry

    def put(self, key: tuple[Any, ...], entry: CachedQueryEntry | CachedBatchResolveEntry) -> None:
        size = max(64, int(entry.size_bytes))
        if self._max_entries <= 0 or size > self._max_bytes:
            return
        with self._lock:
            prior = self._entries.pop(key, None)
            if prior is not None:
                self._total_bytes -= prior.size_bytes
            while self._entries and (
                len(self._entries) >= self._max_entries
                or self._total_bytes + size > self._max_bytes
            ):
                _, evicted = self._entries.popitem(last=False)
                self._total_bytes -= evicted.size_bytes
                self.evictions += 1
            self._entries[key] = entry
            self._total_bytes += size


def make_cached_query_entry(
    *,
    results: Sequence[Any],
    gaps: Sequence[str],
    has_more: bool,
    offset: int,
    operation_truncated: bool,
    page_cursors: Sequence[str] | None,
    verified_shards: Sequence[tuple[tuple[str, str, str], tuple[int, ...]]],
    snapshot_hits: int,
    route_cache_hit: bool | None,
    work_counts: Sequence[tuple[str, int]] = (),
) -> CachedQueryEntry:
    cloned_results = tuple(deep_clone_json(r) for r in results)
    cloned_gaps = tuple(str(g) for g in gaps)
    cloned_cursors = tuple(str(c) for c in page_cursors) if page_cursors is not None else None
    est_bytes = (
        _estimate_json_bytes(cloned_results)
        + _estimate_json_bytes(cloned_gaps)
        + (_estimate_json_bytes(cloned_cursors) if cloned_cursors is not None else 0)
        + len(verified_shards) * 64
        + 192
    )
    return CachedQueryEntry(
        results=cloned_results,
        gaps=cloned_gaps,
        has_more=bool(has_more),
        offset=int(offset),
        operation_truncated=bool(operation_truncated),
        page_cursors=cloned_cursors,
        verified_shards=tuple(verified_shards),
        snapshot_hits=int(snapshot_hits),
        route_cache_hit=route_cache_hit,
        work_counts=tuple(work_counts),
        size_bytes=est_bytes,
    )


def make_cached_batch_entry(
    *,
    matches: Mapping[str, Sequence[dict[str, Any]]],
    gaps: Sequence[str],
    verified_shards: Sequence[tuple[tuple[tuple[str, str, str], tuple[int, ...]]]] | Sequence[tuple[tuple[str, str, str], tuple[int, ...]]],
    snapshot_hits: int,
    route_cache_hit: bool | None,
    work_counts: Sequence[tuple[str, int]] = (),
) -> CachedBatchResolveEntry:
    cloned_matches = {
        str(eid): tuple(deep_clone_json(row) for row in rows)
        for eid, rows in matches.items()
    }
    cloned_gaps = tuple(str(g) for g in gaps)
    est_bytes = (
        _estimate_json_bytes(cloned_matches)
        + _estimate_json_bytes(cloned_gaps)
        + len(verified_shards) * 64
        + 192
    )
    return CachedBatchResolveEntry(
        matches=cloned_matches,
        gaps=cloned_gaps,
        verified_shards=tuple(verified_shards),  # type: ignore[arg-type]
        snapshot_hits=int(snapshot_hits),
        route_cache_hit=route_cache_hit,
        work_counts=tuple(work_counts),
        size_bytes=est_bytes,
    )


def _path_prefixes_for(paths: Iterable[str]) -> frozenset[str]:
    prefixes: set[str] = set()
    for p in paths:
        parts = p.split("/")
        for idx in range(1, len(parts)):
            prefixes.add("/".join(parts[:idx]))
    return frozenset(prefixes)


class ShardRouter:
    """Thread-safe lazy in-memory shard routing directory attached to ``RetrievalCore``."""

    def __init__(self) -> None:
        self._lock = RLock()
        self._profiles: dict[tuple[tuple[str, str, str], tuple[int, ...]], ShardRouteProfile] = {}
        self._shard_gaps: dict[tuple[tuple[str, str, str], tuple[int, ...], bool], tuple[str, ...]] = {}
        self._cpg_cache: dict[
            tuple[tuple[str, str, str], tuple[int, ...]],
            tuple[dict[str, Any], CpgRuntimeIndex, tuple[str, ...]],
        ] = {}
        self._build_security_cache: dict[
            tuple[tuple[str, str, str], tuple[int, ...]],
            BuildSecurityShardIndex,
        ] = {}
        self._lead_states_cache: dict[
            tuple[tuple[tuple[tuple[str, str, str], tuple[int, ...]], ...], int],
            tuple[dict[str, dict[str, Any]], tuple[str, ...]],
        ] = {}
        self._graph_subject_scopes: OrderedDict[
            tuple[tuple[tuple[tuple[str, str, str], tuple[int, ...]], ...], str],
            tuple[str, ...],
        ] = OrderedDict()

    def invalidate_shard(self, shard_key: tuple[str, str, str]) -> None:
        with self._lock:
            for k in [k for k in self._profiles if k[0] == shard_key]:
                self._profiles.pop(k, None)
            for k in [k for k in self._shard_gaps if k[0] == shard_key]:
                self._shard_gaps.pop(k, None)
            for k in [k for k in self._cpg_cache if k[0] == shard_key]:
                self._cpg_cache.pop(k, None)
            for k in [k for k in self._build_security_cache if k[0] == shard_key]:
                self._build_security_cache.pop(k, None)
            if shard_key[0] == "precomputed":
                self._lead_states_cache.clear()
            if shard_key[0] == "graph":
                self._graph_subject_scopes.clear()

    def profile_count(self) -> int:
        with self._lock:
            return len(self._profiles)

    def get_profile(
        self,
        shard: Mapping[str, Any],
        snapshot: Any,
        *,
        open_db: Callable[[], sqlite3.Connection] | None = None,
    ) -> ShardRouteProfile:
        skey = (str(shard["name"]), str(shard.get("shard_id", "default")), str(shard["sha256"]))
        pkey = (skey, snapshot.stamp)
        existing = self._profiles.get(pkey)
        if existing is not None:
            return existing

        metadata = dict(snapshot.metadata)
        entity_kinds: frozenset[str] | None = None
        if "entity_kind_counts" in metadata:
            try:
                parsed_ek = json.loads(metadata["entity_kind_counts"])
                if isinstance(parsed_ek, Mapping):
                    entity_kinds = frozenset(
                        str(k) for k, v in parsed_ek.items()
                        if isinstance(v, int) and not isinstance(v, bool) and v > 0
                    )
            except ValueError:
                entity_kinds = None
        if entity_kinds is None and snapshot.kind_counts is not None:
            entity_kinds = frozenset(str(k) for k, v in snapshot.kind_counts if int(v) > 0)

        edge_relations: frozenset[str] | None = None
        if "relation_kind_counts" in metadata:
            try:
                parsed_rk = json.loads(metadata["relation_kind_counts"])
                if isinstance(parsed_rk, Mapping):
                    edge_relations = frozenset(
                        str(k) for k, v in parsed_rk.items()
                        if isinstance(v, int) and not isinstance(v, bool) and v > 0
                    )
            except ValueError:
                edge_relations = None

        if (entity_kinds is None or edge_relations is None) and open_db is not None:
            conn = open_db()
            try:
                if entity_kinds is None:
                    entity_kinds = frozenset(
                        str(r[0]) for r in conn.execute("SELECT DISTINCT kind FROM entities")
                    )
                if edge_relations is None:
                    edge_relations = frozenset(
                        str(r[0]) for r in conn.execute("SELECT DISTINCT kind FROM relations")
                    )
            finally:
                conn.close()

        final_ek = entity_kinds if entity_kinds is not None else frozenset()
        final_rk = edge_relations if edge_relations is not None else frozenset()
        producer = shard.get("producer") or {}
        qs = producer.get("query_set") if isinstance(producer, Mapping) else None
        query_sets = frozenset((str(qs),)) if isinstance(qs, str) and qs else frozenset()

        entry = ShardRouteProfile(
            shard_key=skey,
            shard_path=str(shard["relative_path"]),
            sha256=skey[2],
            stamp=snapshot.stamp,
            entity_kinds=final_ek,
            edge_relations=final_rk,
            query_sets=query_sets,
            file_paths=frozenset() if not final_ek else None,
            path_prefixes=frozenset() if not final_ek else None,
            relation_endpoint_kinds=frozenset() if not final_rk else None,
        )
        with self._lock:
            return self._profiles.setdefault(pkey, entry)

    def ensure_file_paths(
        self,
        shard: Mapping[str, Any],
        snapshot: Any,
        open_db: Callable[[], sqlite3.Connection],
    ) -> ShardRouteProfile:
        prof = self.get_profile(shard, snapshot, open_db=open_db)
        if prof.file_paths is not None:
            return prof
        pkey = (prof.shard_key, snapshot.stamp)
        conn = open_db()
        try:
            # O(distinct_paths * log N) B-tree skip-scan over covering index locations_path_entity
            found_paths: set[str] = set()
            row = conn.execute("SELECT path FROM locations ORDER BY path LIMIT 1").fetchone()
            while row is not None and row[0] is not None:
                p_val = str(row[0])
                found_paths.add(p_val)
                row = conn.execute(
                    "SELECT path FROM locations WHERE path > ? ORDER BY path LIMIT 1",
                    (p_val,),
                ).fetchone()
            paths = frozenset(found_paths)
        finally:
            conn.close()
        prefixes = _path_prefixes_for(paths)
        with self._lock:
            cur = self._profiles.get(pkey, prof)
            if cur.file_paths is None:
                cur = replace(cur, file_paths=paths, path_prefixes=prefixes)
                self._profiles[pkey] = cur
            return cur

    def ensure_relation_endpoint_kinds(
        self,
        shard: Mapping[str, Any],
        snapshot: Any,
        open_db: Callable[[], sqlite3.Connection],
    ) -> ShardRouteProfile:
        prof = self.get_profile(shard, snapshot, open_db=open_db)
        if prof.relation_endpoint_kinds is not None:
            return prof
        pkey = (prof.shard_key, snapshot.stamp)
        conn = open_db()
        try:
            # O(distinct_kinds * log N) B-tree skip-scan over relations_source & relations_target
            found_ep: set[str] = set()
            for col in ("source_id", "target_id"):
                q_first = f"SELECT {col} FROM relations ORDER BY {col} LIMIT 1"
                q_next = f"SELECT {col} FROM relations WHERE {col} > ? ORDER BY {col} LIMIT 1"
                row = conn.execute(q_first).fetchone()
                while row is not None and row[0] is not None:
                    val = str(row[0])
                    k = identity_kind(val)
                    if k is not None:
                        found_ep.add(k)
                        # ';' is ASCII 59 = ord(':') + 1, jumping past all 'asr:<k>:*' in 1 seek!
                        cursor = f"asr:{k};"
                    else:
                        found_ep.add("*")
                        break
                    row = conn.execute(q_next, (cursor,)).fetchone()
            ep_kinds = frozenset(found_ep)
        finally:
            conn.close()
        with self._lock:
            cur = self._profiles.get(pkey, prof)
            if cur.relation_endpoint_kinds is None:
                cur = replace(cur, relation_endpoint_kinds=ep_kinds)
                self._profiles[pkey] = cur
            return cur

    def ensure_debug_artifacts(
        self,
        shard: Mapping[str, Any],
        snapshot: Any,
        open_db: Callable[[], sqlite3.Connection],
    ) -> ShardRouteProfile:
        prof = self.get_profile(shard, snapshot, open_db=open_db)
        if prof.debug_artifacts is not None:
            return prof
        pkey = (prof.shard_key, snapshot.stamp)
        conn = open_db()
        try:
            arts = {
                str(a) for a, _s, _g in snapshot.coverage if isinstance(a, str) and a
            }
            for r in conn.execute("SELECT DISTINCT artifact_identity FROM debug_symbol_records"):
                if r[0]:
                    arts.add(str(r[0]))
        finally:
            conn.close()
        frozen_arts = frozenset(arts)
        with self._lock:
            cur = self._profiles.get(pkey, prof)
            if cur.debug_artifacts is None:
                cur = replace(cur, debug_artifacts=frozen_arts)
                self._profiles[pkey] = cur
            return cur

    def shard_gaps(
        self,
        shard: Mapping[str, Any],
        snapshot: Any,
        *,
        incomplete_only: bool = True,
    ) -> tuple[str, ...]:
        skey = (str(shard["name"]), str(shard.get("shard_id", "default")), str(shard["sha256"]))
        gkey = (skey, snapshot.stamp, bool(incomplete_only))
        cached = self._shard_gaps.get(gkey)
        if cached is not None:
            return cached
        raw = [
            *(
                gap
                for _area, status, gap in snapshot.coverage
                if gap is not None and (not incomplete_only or status != "complete")
            ),
            *(str(g) for g in shard.get("gaps", ()) if g is not None),
        ]
        summarized = summarize_shard_coverage_gaps(raw)
        with self._lock:
            return self._shard_gaps.setdefault(gkey, summarized)

    def get_cpg(
        self,
        shard_key: tuple[str, str, str],
        stamp: tuple[int, ...],
    ) -> tuple[dict[str, Any], CpgRuntimeIndex, tuple[str, ...]] | None:
        return self._cpg_cache.get((shard_key, stamp))

    def put_cpg(
        self,
        shard_key: tuple[str, str, str],
        stamp: tuple[int, ...],
        cpg: dict[str, Any],
        runtime_index: CpgRuntimeIndex,
        gaps: Sequence[str],
    ) -> tuple[dict[str, Any], CpgRuntimeIndex, tuple[str, ...]]:
        val = (cpg, runtime_index, tuple(gaps))
        with self._lock:
            return self._cpg_cache.setdefault((shard_key, stamp), val)

    def get_build_security_index(
        self,
        shard_key: tuple[str, str, str],
        stamp: tuple[int, ...],
    ) -> BuildSecurityShardIndex | None:
        return self._build_security_cache.get((shard_key, stamp))

    def put_build_security_index(
        self,
        shard_key: tuple[str, str, str],
        stamp: tuple[int, ...],
        idx: BuildSecurityShardIndex,
    ) -> BuildSecurityShardIndex:
        with self._lock:
            return self._build_security_cache.setdefault((shard_key, stamp), idx)

    def get_lead_states(
        self,
        stamps_key: tuple[tuple[tuple[str, str, str], tuple[int, ...]], ...],
        candidate_bound: int,
    ) -> tuple[dict[str, dict[str, Any]], tuple[str, ...]] | None:
        with self._lock:
            cached = self._lead_states_cache.get((stamps_key, candidate_bound))
            if cached is None:
                return None
            return ({k: dict(v) for k, v in cached[0].items()}, cached[1])

    def put_lead_states(
        self,
        stamps_key: tuple[tuple[tuple[str, str, str], tuple[int, ...]], ...],
        candidate_bound: int,
        states: Mapping[str, Mapping[str, Any]],
        gaps: Sequence[str],
    ) -> None:
        stored = ({k: dict(v) for k, v in states.items()}, tuple(gaps))
        with self._lock:
            if len(self._lead_states_cache) >= 8:
                self._lead_states_cache.clear()
            self._lead_states_cache[(stamps_key, candidate_bound)] = stored

    def get_graph_subject_scopes(
        self,
        stamps_key: tuple[tuple[tuple[str, str, str], tuple[int, ...]], ...],
        subject: str,
    ) -> tuple[str, ...] | None:
        key = (stamps_key, subject)
        with self._lock:
            val = self._graph_subject_scopes.get(key)
            if val is not None:
                self._graph_subject_scopes.move_to_end(key)
            return val

    def put_graph_subject_scopes(
        self,
        stamps_key: tuple[tuple[tuple[str, str, str], tuple[int, ...]], ...],
        subject: str,
        scopes: Sequence[str],
    ) -> None:
        key = (stamps_key, subject)
        val = tuple(scopes)
        with self._lock:
            self._graph_subject_scopes.pop(key, None)
            while len(self._graph_subject_scopes) >= 4_096:
                self._graph_subject_scopes.popitem(last=False)
            self._graph_subject_scopes[key] = val


__all__ = [
    "BoundedQueryCache",
    "BuildSecurityShardIndex",
    "CachedBatchResolveEntry",
    "CachedQueryEntry",
    "DEFAULT_QUERY_CACHE_MAX_BYTES",
    "DEFAULT_QUERY_CACHE_MAX_ENTRIES",
    "MAX_ENVELOPE_COVERAGE_GAPS",
    "MAX_ENVELOPE_COVERAGE_GAPS_BYTES",
    "ShardRouteProfile",
    "ShardRouter",
    "bound_envelope_coverage_gaps",
    "deep_clone_json",
    "identity_kind",
    "make_cached_batch_entry",
    "make_cached_query_entry",
    "summarize_shard_coverage_gaps",
]
