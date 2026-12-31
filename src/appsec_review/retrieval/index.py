"""Immutable SQLite/FTS index construction and accepted-manifest verification."""

from __future__ import annotations

from appsec_review.retrieval._query_work import connect_shard
from appsec_review.fault_context import activity
from appsec_review.observability.inventory import phase
from appsec_review.storage.validation import validation_operation

from collections import Counter
from collections.abc import Mapping as ABCMapping
from contextlib import closing, contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass, field
from functools import cached_property, lru_cache
import hashlib
from io import BufferedRandom
from itertools import islice
import json
import os
from pathlib import Path
import pickle
import re
import sqlite3
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING, Any, Iterable, Iterator, Mapping, Sequence

from appsec_review.retrieval import model as _model
from appsec_review.retrieval.model import (
    EntityRecord, RelationRecord, SourceLocation, canonical_json, sanitize_producer_data,
)
from appsec_review.retrieval import dfd_controls
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.swift_policy import (
    is_swift_path, reject_swift_derived, swift_coverage_cell_is_gap, swift_enabled_from_run,
)

if TYPE_CHECKING:
    from appsec_review.retrieval.shard_checkers import ShardCheckers


INDEX_SCHEMA = "appsec-review/retrieval-index/2"
MANIFEST_SCHEMA = "appsec-review/index-manifest/1"
INDEX_NAMES = (
    "source", "observations", "components", "build", "artifacts", "build_security", "compiled", "analysis", "evidence",
    "history",
    "tags",
    "priority",
    "precomputed",
    "inventory",
    "links", "documents",
    "graph",
    "debug_symbols",
    "binary",
)


@dataclass(frozen=True, slots=True)
class IndexSelection:
    """Trusted application selection, never an input permission or a worker-supplied filter."""

    producer_indexes: tuple[tuple[str, str], ...]
    custody_outputs: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        for field in ("producer_indexes", "custody_outputs"):
            values = getattr(self, field)
            if not isinstance(values, tuple) or any(
                    not isinstance(pair, tuple) or len(pair) != 2
                    or not all(isinstance(value, str) for value in pair)
                    or not re.fullmatch(r"job_[a-z0-9_]+", pair[0])
                    or not re.fullmatch(r"[a-z][a-z0-9_]*", pair[1]) for pair in values):
                raise ValueError("index selection requires explicit producer/index or custody identities")
            object.__setattr__(self, field, tuple(sorted(set(values))))
        if any(index not in INDEX_NAMES for _, index in self.producer_indexes):
            raise ValueError("index selection names an unknown index")

    @property
    def sha256(self) -> str:
        return hashlib.sha256(canonical_json(asdict(self))).hexdigest()

    def includes(self, shard: Mapping[str, Any]) -> bool:
        return (shard.get("producer", {}).get("job"), shard["name"]) in self.producer_indexes

    def view_identity(self, manifest_sha256: str) -> str:
        return hashlib.sha256(canonical_json({
            "manifest_sha256": manifest_sha256, "selection_sha256": self.sha256})).hexdigest()


@dataclass(frozen=True, slots=True)
class SelectedShardFacts:
    """SQL-derived facts only; never a retained publication check or input grant."""
    swift_enabled: bool
    custody: tuple[tuple[str, str, bytes], ...]


@dataclass(frozen=True, slots=True)
class IndexIdentity:
    name: str
    schema: str
    sha256: str
    fingerprint: str
    relative_path: str
    producer: Mapping[str, Any]
    gaps: tuple[str, ...] = ()
    shard_id: str = "default"

    def __post_init__(self) -> None:
        if self.name not in INDEX_NAMES:
            raise ValueError(f"unknown physical index name: {self.name}")
        if self.schema != INDEX_SCHEMA:
            raise ValueError("unsupported index schema")
        if len(self.sha256) != 64 or len(self.fingerprint) != 64:
            raise ValueError("index identity requires sha256 fingerprints")
        if not self.shard_id or len(self.shard_id) > 128 or any(
            character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-"
            for character in self.shard_id
        ):
            raise ValueError("index shard id is invalid")
        path = Path(self.relative_path)
        if path.is_absolute() or ".." in path.parts:
            raise ValueError("index path must be run-relative")


def index_fingerprint(
    *, name: str, target_snapshot: str, producer_artifacts: Iterable[Mapping[str, Any]],
    tool_identity: Mapping[str, Any], parser_identity: str, normalizer_identity: str,
    mapping_identity: str, upstream_manifests: Iterable[str] = (),
) -> str:
    """Fingerprint only the inputs on which one physical shard depends."""
    return hashlib.sha256(canonical_json({
        "schema": INDEX_SCHEMA, "name": name, "target_snapshot": target_snapshot,
        "producer_artifacts": list(producer_artifacts), "tool_identity": tool_identity,
        "parser_identity": parser_identity, "normalizer_identity": normalizer_identity,
        "mapping_identity": mapping_identity, "upstream_manifests": sorted(upstream_manifests),
    })).hexdigest()


DEFAULT_WRITE_BATCH_SIZE = 1_000
MAX_INDEXED_TEXT_CHARS = 131_072

_SORTED_JSON_ENCODER = json.JSONEncoder(sort_keys=True)
_COMPACT_SORTED_JSON_ENCODER = json.JSONEncoder(
    sort_keys=True, separators=(",", ":"), ensure_ascii=False,
)
_ARTIFACT_DESCRIPTOR_KEYS = frozenset({"artifact", "evidence_artifact", "normalized_artifact"})
_SQLITE_WRITE_PRAGMAS = (
    "PRAGMA page_size=4096",
    "PRAGMA journal_mode=OFF",
    "PRAGMA synchronous=OFF",
    "PRAGMA locking_mode=EXCLUSIVE",
    "PRAGMA temp_store=MEMORY",
    "PRAGMA cache_size=-65536",
)


@lru_cache(maxsize=4096)
def _cached_is_secret_key(name: str) -> bool:
    return _model._is_secret_key(name)


def _fast_str_has_no_secret(value: str) -> bool:
    if len(value) < 8:
        return True
    if not value.isascii():
        return False
    return (
        ":" not in value
        and "=" not in value
        and "_" not in value
        and "-" not in value
        and " " not in value
        and "\t" not in value
        and "\n" not in value
        and "\r" not in value
        and "\v" not in value
        and "\f" not in value
        and "\x1c" not in value
        and "\x1d" not in value
        and "\x1e" not in value
        and "\x1f" not in value
        and "AKIA" not in value
        and "ASIA" not in value
        and "AIza" not in value
        and "eyJ" not in value
    )


def _make_fast_sanitizer(*, cache_containers: bool = False):
    str_memo: dict[str, str] = {}
    obj_memo: dict[tuple[int, int], tuple[Any, Any]] = {}
    has_secret = _model.has_secret_value
    match_flag = _model._CLI_SECRET_FLAG.match
    match_assign = _model._CLI_SECRET_ASSIGN.match
    is_desc = _model._is_run_artifact_descriptor

    def _clean_str(value: str) -> str:
        cached = str_memo.get(value)
        if cached is not None:
            return cached
        if _fast_str_has_no_secret(value):
            out = value if len(value) <= 8192 else value[:8192]
        else:
            out = (
                "<redacted>"
                if has_secret(value)
                else (value if len(value) <= 8192 else value[:8192])
            )
        if len(str_memo) < 16384:
            str_memo[value] = out
        return out

    def _sanitize(value: Any, depth: int = 0) -> Any:
        if depth > 6:
            return "<truncated>"
        vt = type(value)
        if vt is str:
            return _clean_str(value)
        if value is None or vt is int or vt is bool or vt is float:
            return value
        if vt is dict or isinstance(value, ABCMapping):
            if cache_containers and vt is dict and depth > 0:
                mkey = (depth, id(value))
                mcached = obj_memo.get(mkey)
                if mcached is not None and mcached[0] is value:
                    return mcached[1]
            result: dict[str, Any] = {}
            items = value.items() if len(value) <= 200 else islice(value.items(), 200)
            for key, child in items:
                name = key if (type(key) is str and len(key) <= 128) else str(key)[:128]
                if depth == 0 and name == "common":
                    from appsec_review.interchange import observation_metadata_from_mapping
                    result[name] = observation_metadata_from_mapping(child).as_dict()
                    continue
                if name in _ARTIFACT_DESCRIPTOR_KEYS and is_desc(child):
                    result[name] = dict(child)
                    continue
                ct = type(child)
                if child is None or ct is int or ct is bool or ct is float:
                    result[name] = child
                elif ct is str:
                    if _cached_is_secret_key(name):
                        result[name] = "<redacted>"
                    elif depth + 1 > 6:
                        result[name] = "<truncated>"
                    else:
                        result[name] = _clean_str(child)
                elif ct is dict or ct is list or ct is tuple or isinstance(child, (ABCMapping, list, tuple)):
                    result[name] = _sanitize(child, depth + 1)
                elif isinstance(child, (bool, int, float)):
                    result[name] = child
                elif _cached_is_secret_key(name):
                    result[name] = "<redacted>"
                else:
                    result[name] = _sanitize(child, depth + 1)
            if cache_containers and vt is dict and depth > 0 and len(obj_memo) < 4096:
                obj_memo[(depth, id(value))] = (value, result)
            return result
        if vt is list or vt is tuple or isinstance(value, (list, tuple)):
            if cache_containers and (vt is list or vt is tuple) and depth > 0:
                lkey = (depth, id(value))
                lcached = obj_memo.get(lkey)
                if lcached is not None and lcached[0] is value:
                    return lcached[1]
            result_list: list[Any] = []
            redact_next = False
            seq = value if len(value) <= 500 else value[:500]
            for child in seq:
                ct = type(child)
                if ct is dict or ct is list or ct is tuple or isinstance(child, (ABCMapping, list, tuple)):
                    result_list.append("<redacted>" if redact_next else _sanitize(child, depth + 1))
                    redact_next = False
                    continue
                if redact_next:
                    result_list.append("<redacted>")
                    redact_next = False
                    continue
                if ct is str or isinstance(child, str):
                    if match_flag(child) is not None:
                        result_list.append(child[:64])
                        redact_next = True
                        continue
                    assigned = match_assign(child)
                    if assigned is not None:
                        result_list.append(assigned.group(1)[:128] + "=<redacted>")
                        continue
                    if ct is str and depth + 1 <= 6:
                        result_list.append(_clean_str(child))
                        continue
                if (child is None or ct is int or ct is bool or ct is float) and depth + 1 <= 6:
                    result_list.append(child)
                    continue
                result_list.append(_sanitize(child, depth + 1))
            if cache_containers and (vt is list or vt is tuple) and depth > 0 and len(obj_memo) < 4096:
                obj_memo[(depth, id(value))] = (value, result_list)
            return result_list
        if isinstance(value, str):
            return "<redacted>" if has_secret(value) else value[:8192]
        if isinstance(value, (bool, int, float)):
            return value
        return str(value)[:8192]

    return _sanitize


def _fast_relation_id(rel: RelationRecord) -> str:
    amb_json = "null" if rel.ambiguity is None else _COMPACT_SORTED_JSON_ENCODER.encode(rel.ambiguity)
    exact_json = "true" if rel.exact else "false"
    raw = (
        f'{{"ambiguity":{amb_json},"exact":{exact_json},"kind":"{rel.kind.value}",'
        f'"source":"{rel.source_id}","target":"{rel.target_id}"}}'
    ).encode("utf-8")
    return "rel:" + hashlib.sha256(raw).hexdigest()


def _fast_location_id(
    loc: SourceLocation,
    header_memo: dict[tuple[Any, ...], tuple[str, str, str]] | None = None,
) -> str:
    hkey = (
        loc.ambiguous, loc.confidence, loc.file_sha256,
        loc.mapping_method, loc.path, loc.schema, loc.target_snapshot,
    )
    parts = header_memo.get(hkey) if header_memo is not None else None
    if parts is None:
        amb = "true" if loc.ambiguous else "false"
        conf = _COMPACT_SORTED_JSON_ENCODER.encode(loc.confidence)
        fsha = _COMPACT_SORTED_JSON_ENCODER.encode(loc.file_sha256)
        mm = _COMPACT_SORTED_JSON_ENCODER.encode(loc.mapping_method)
        pth = _COMPACT_SORTED_JSON_ENCODER.encode(loc.path)
        sch = _COMPACT_SORTED_JSON_ENCODER.encode(loc.schema)
        tsnap = _COMPACT_SORTED_JSON_ENCODER.encode(loc.target_snapshot)
        parts = (
            f'{{"ambiguous":{amb},"confidence":{conf},',
            f',"file_sha256":{fsha},"mapping_method":{mm},"path":{pth},"schema":{sch},',
            f',"target_snapshot":{tsnap}}}',
        )
        if header_memo is not None and len(header_memo) < 4096:
            header_memo[hkey] = parts
    raw = (
        f'{parts[0]}"end_byte":{loc.end_byte},"end_column":{loc.end_column},"end_line":{loc.end_line}'
        f'{parts[1]}"start_byte":{loc.start_byte},"start_column":{loc.start_column},"start_line":{loc.start_line}'
        f'{parts[2]}'
    ).encode("utf-8")
    return "loc:" + hashlib.sha256(raw).hexdigest()


def _remember_built_shard_digest(path: Path, digest: str) -> None:
    from appsec_review.storage.validation import _ACTIVE
    context = _ACTIVE.get()
    if context is not None:
        try:
            context.remember(path, digest)
        except (OSError, ValueError):
            pass


def _observed_shard_digest(path: Path) -> str:
    from appsec_review.storage.validation import _ACTIVE
    context = _ACTIVE.get()
    if context is not None:
        try:
            if (path.stat().st_mode & 0o222) == 0:
                return context.observe(path)
        except (OSError, ValueError):
            pass
    return file_sha256(path)


def _entity_equality_digest(record: EntityRecord, raw_payload: Mapping[str, Any]) -> str:
    loc_data: Mapping[str, Any] | None = None
    if record.location is not None:
        loc = record.location
        if not isinstance(loc.producer_location, ABCMapping):
            raise ValueError("producer_location must be a mapping")
        loc_data = {
            "target_snapshot": loc.target_snapshot, "path": loc.path, "file_sha256": loc.file_sha256,
            "start_byte": loc.start_byte, "end_byte": loc.end_byte,
            "start_line": loc.start_line, "end_line": loc.end_line,
            "start_column": loc.start_column, "end_column": loc.end_column,
            "producer_location": dict(loc.producer_location), "mapping_method": loc.mapping_method,
            "confidence": loc.confidence, "ambiguous": loc.ambiguous, "schema": loc.schema,
        }
    encoded = _COMPACT_SORTED_JSON_ENCODER.encode({
        "identity": record.identity.value, "identity_kind": record.identity.kind.value,
        "identity_schema": record.identity.schema, "native_id": record.native_id,
        "name": record.name, "text": record.text, "payload": dict(raw_payload), "location": loc_data,
    }).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class IndexBuilder:
    """Build one deterministic read-only shard and atomically place it in the run."""

    #: The index names this class may write. A subclass has its own when no shared schema may list them.
    names: tuple[str, ...] = INDEX_NAMES

    def __init__(self, path: Path, *, name: str, fingerprint: str, target_snapshot: str,
                 shard_id: str = "default", batch_size: int = DEFAULT_WRITE_BATCH_SIZE,
                 control_rows: Iterable[dfd_controls.ControlRow] | None = None):
        if name not in self.names:
            raise ValueError(f"unknown physical index name: {name}")
        if isinstance(batch_size, bool) or not isinstance(batch_size, int) or batch_size < 1:
            raise ValueError("index batch size must be a positive integer")
        self.path = Path(path)
        self.name = name
        self.fingerprint = fingerprint
        self.target_snapshot = target_snapshot
        self.shard_id = shard_id
        if control_rows is not None and (name, shard_id) != ("observations", dfd_controls.SHARD):
            raise ValueError("DFD controls require the generated threat observation shard")
        self._control_rows = control_rows
        self.batch_size = batch_size
        self.entities: list[EntityRecord] = []
        self.relations: list[RelationRecord] = []
        self._entity_streams: list[Iterable[EntityRecord]] = []
        self._relation_streams: list[Iterable[RelationRecord]] = []
        self._sorted_records: tuple[Iterable[EntityRecord], Iterable[RelationRecord]] | None = None
        self.coverage: list[tuple[str, str, str | None]] = []
        # Set by build(): identical records a producer emitted more than once, and the entities written.
        self.collapsed_identical_records = 0
        self.entity_count = 0
        self.max_live_entity_batch = 0
        self.max_live_relation_batch = 0
        self._prepared_relations: dict[int, tuple[RelationRecord, str, str]] = {}

    def add_entity(self, value: EntityRecord) -> None:
        self.entities.append(value)

    def add_entities(self, values: Iterable[EntityRecord]) -> None:
        self._entity_streams.append(values)

    def add_relation(self, value: RelationRecord) -> None:
        self.relations.append(value)

    def add_relations(self, values: Iterable[RelationRecord]) -> None:
        self._relation_streams.append(values)

    def add_sorted_records(self, entities: Iterable[EntityRecord], relations: Iterable[RelationRecord]) -> None:
        """Every record of a shard, each stream in strictly rising identity or relation id order.

        Such records need no staging copy to sort and deduplicate them. ``build`` refuses any other order.
        """
        if self._sorted_records is not None or self._control_rows is not None or self.name == "debug_symbols":
            raise ValueError(f"index shard {self.name}/{self.shard_id} cannot be written from sorted streams")
        self._sorted_records = entities, relations

    def add_coverage(self, area: str, status: str, gap: str | None = None) -> None:
        if status not in {"complete", "partial", "unavailable", "stale"}:
            raise ValueError("invalid coverage status")
        self.coverage.append((area, status, gap))

    def _unique_entities(self) -> list[EntityRecord]:
        """Collapse repeated entities; one identity carrying different content is a producer bug."""

        unique: dict[str, EntityRecord] = {}
        for record in self.entities:
            key = record.identity.value
            previous = unique.get(key)
            if previous is None:
                unique[key] = record
            elif previous is not record and previous != record:
                raise ValueError(f"index shard {self.name}/{self.shard_id} has conflicting entities "
                                 f"for identity {key}")
        self.collapsed_identical_records = len(self.entities) - len(unique)
        self.entity_count = len(unique)
        return [unique[key] for key in sorted(unique)]

    def _unique_relations(self) -> tuple[list[RelationRecord], int]:
        """Merge relations sharing a relation_id, keeping the strongest observation.

        A relation_id covers kind, endpoints, exactness and ambiguity, so repeats differ at most in
        confidence and payload (several tool invocations reporting one output, for example). The
        kept record is chosen by confidence, then by canonical payload, so the shard is identical
        whatever order the producer emitted them in.
        """

        unique: dict[str, RelationRecord] = {}
        payload_by_rid: dict[str, str] = {}
        sanitize = _make_fast_sanitizer(cache_containers=True)
        encode_sorted = _SORTED_JSON_ENCODER.encode
        for relation in self.relations:
            rid = _fast_relation_id(relation)
            p_json = encode_sorted(sanitize(relation.payload)) if relation.payload else "{}"
            previous = unique.get(rid)
            if previous is None or (relation.confidence, p_json) > (previous.confidence, payload_by_rid[rid]):
                unique[rid] = relation
                payload_by_rid[rid] = p_json
        ordered_keys = sorted(unique)
        self._prepared_relations = {
            id(unique[key]): (unique[key], key, payload_by_rid[key]) for key in ordered_keys
        }
        return [unique[key] for key in ordered_keys], len(self.relations) - len(unique)

    def build(self) -> str:
        """Build, make durable, hash once and publish one complete immutable shard."""
        from appsec_review.observability.spans import count_work, operation_phase
        from appsec_review.storage.atomic import timed_fsync
        self.max_live_entity_batch = 0
        self.max_live_relation_batch = 0
        self._prepared_relations = {}
        has_streams = bool(self._entity_streams or self._relation_streams)
        if self._sorted_records is not None and (has_streams or self.entities or self.relations):
            raise ValueError(f"index shard {self.name}/{self.shard_id} mixes sorted streams with other records")
        entities: list[EntityRecord] = []
        relations: list[RelationRecord] = []
        merged_relations = 0
        try:
            if not has_streams and self._sorted_records is None:
                with operation_phase("index.prepare"):
                    entities = self._unique_entities()
                    relations, merged_relations = self._unique_relations()
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with TemporaryDirectory(prefix=".building-", dir=self.path.parent) as directory:
                temporary = Path(directory) / "shard.sqlite"
                if self._sorted_records is not None:
                    entities_written, relations_written = self._write_sorted_database(
                        Path(directory) / "rows.spool", temporary
                    )
                elif has_streams:
                    entities_written, relations_written = self._write_streaming_database(
                        Path(directory) / "stage.sqlite", temporary
                    )
                else:
                    self._write_database(temporary, entities, relations, merged_relations)
                    entities_written = len(entities)
                    relations_written = len(relations)
                count_work("shards_built")
                count_work("entities_written", entities_written)
                count_work("relations_written", relations_written)
                os.chmod(temporary, 0o444)
                descriptor = os.open(temporary, os.O_RDONLY)
                try:
                    timed_fsync(descriptor)
                finally:
                    os.close(descriptor)
                with operation_phase("index.digest"):
                    digest = file_sha256(temporary)
                self._place(temporary, digest, None)
                _remember_built_shard_digest(self.path, digest)
                return digest
        finally:
            self._prepared_relations = {}

    def attest_existing(self, expected_sha256: str | None = None) -> str:
        """Verify the already-built immutable shard at ``self.path``."""
        if self.path.is_symlink() or not self.path.is_file():
            raise ValueError(f"index shard to reuse is unavailable: {self.name}/{self.shard_id}")
        digest = _observed_shard_digest(self.path)
        if expected_sha256 is not None and digest != expected_sha256:
            raise ValueError(f"reused index shard bytes differ from the recorded identity: {self.name}/{self.shard_id}")
        return digest

    def build_or_reuse(self) -> tuple[str, bool]:
        """Reuse the shard at ``self.path`` when it exists (attesting custody), else build it.

        Returns the shard digest and whether it was reused.
        """
        if self.path.is_file():
            return self.attest_existing(), True
        return self.build(), False

    def _place(self, source: Path, digest: str, verify: Any) -> None:
        from appsec_review.observability.spans import operation_phase
        try:
            # A same-filesystem link publishes complete bytes without replacing another writer.
            with operation_phase("index.link"):
                os.link(source, self.path)
        except FileExistsError:
            matches = False
            if not self.path.is_symlink() and self.path.is_file():
                try:
                    matches = (verify() if verify is not None else file_sha256(self.path)) == digest
                except ValueError:
                    matches = False
            if not matches:
                raise ValueError(
                    f"immutable index shard conflicts with existing bytes: "
                    f"{self.name}/{self.shard_id}"
                ) from None

    def _write_database(self, temporary: Path, entities: list[EntityRecord],
                        relations: list[RelationRecord], merged_relations: int) -> None:
        # The private file is unpublished until build() fsyncs and hashes it, so it needs no
        # rollback journal, per-statement sync or VACUUM. Rows are inserted in sorted order in
        # bounded batches and secondary indexes are created after the bulk inserts, so equal inputs
        # give equal bytes without holding multiple full-shard tuple buffers simultaneously.
        from appsec_review.observability.spans import operation_phase
        step = self.batch_size
        sanitize = _make_fast_sanitizer(cache_containers=True)
        encode_sorted = _SORTED_JSON_ENCODER.encode
        loc_header_memo: dict[tuple[Any, ...], tuple[str, str, str]] = {}
        prepared_rels = getattr(self, "_prepared_relations", None) or {}
        writing = operation_phase("index.sqlite_write").__enter__()
        database = sqlite3.connect(temporary)
        try:
            database.isolation_level = None
            for pragma in _SQLITE_WRITE_PRAGMAS:
                database.execute(pragma)
            database.execute("BEGIN")
            for statement in _SHARD_TABLES:
                database.execute(statement)
            metadata = {
                "schema": INDEX_SCHEMA, "name": self.name, "fingerprint": self.fingerprint,
                "target_snapshot": self.target_snapshot, "shard_id": self.shard_id,
                "entity_kind_counts": encode_sorted(dict(Counter(
                    item.identity.kind.value for item in entities))),
                "relation_kind_counts": encode_sorted(dict(Counter(
                    item.kind.value for item in relations))),
                "relation_duplicates_merged": str(merged_relations),
            }
            database.executemany("INSERT INTO metadata VALUES (?, ?)", sorted(metadata.items()))
            for offset in range(0, len(entities), step):
                chunk = entities[offset:offset + step]
                self.max_live_entity_batch = max(self.max_live_entity_batch, len(chunk))
                database.executemany(
                    "INSERT INTO entities VALUES (?, ?, ?, ?, ?, ?)",
                    [(
                        record.identity.value, record.identity.kind.value,
                        record.native_id[:4096], record.name[:4096], record.text[:MAX_INDEXED_TEXT_CHARS],
                        encode_sorted(sanitize(record.payload)) if record.payload else "{}",
                    ) for record in chunk],
                )
            loc_batch: list[tuple[Any, ...]] = []
            for record in entities:
                if record.location is None:
                    continue
                loc = record.location
                if type(loc.producer_location) is not dict and not isinstance(loc.producer_location, ABCMapping):
                    raise ValueError("producer_location must be a mapping")
                loc_batch.append((
                    _fast_location_id(loc, loc_header_memo), record.identity.value, loc.target_snapshot, loc.path,
                    loc.file_sha256, loc.start_byte, loc.end_byte,
                    loc.start_line, loc.end_line, loc.start_column, loc.end_column,
                    encode_sorted(sanitize(loc.producer_location)) if loc.producer_location else "{}",
                    loc.mapping_method, loc.confidence, int(loc.ambiguous),
                ))
                if len(loc_batch) >= step:
                    database.executemany(
                        "INSERT INTO locations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        loc_batch,
                    )
                    loc_batch.clear()
            if loc_batch:
                database.executemany(
                    "INSERT INTO locations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    loc_batch,
                )
                loc_batch.clear()
            for offset in range(0, len(entities), step):
                chunk = entities[offset:offset + step]
                database.executemany(
                    "INSERT INTO search_fts(identity, name, path, text) VALUES (?, ?, ?, ?)",
                    [(
                        record.identity.value, record.name,
                        record.location.path if record.location is not None else "",
                        record.text,
                    ) for record in chunk],
                )
            for offset in range(0, len(relations), step):
                rel_chunk = relations[offset:offset + step]
                self.max_live_relation_batch = max(self.max_live_relation_batch, len(rel_chunk))
                rel_rows: list[tuple[Any, ...]] = []
                for rel in rel_chunk:
                    prep = prepared_rels.get(id(rel))
                    if prep is not None and prep[0] is rel:
                        rid, p_json = prep[1], prep[2]
                    else:
                        rid = _fast_relation_id(rel)
                        p_json = encode_sorted(sanitize(rel.payload)) if rel.payload else "{}"
                    rel_rows.append((
                        rid, rel.kind.value, rel.source_id, rel.target_id,
                        int(rel.exact), rel.confidence, rel.ambiguity, p_json,
                    ))
                database.executemany(
                    "INSERT INTO relations VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    rel_rows,
                )
            database.executemany("INSERT INTO coverage VALUES (?, ?, ?)", sorted(set(self.coverage)))
            if self._control_rows is not None:
                dfd_controls.write_lookup(database, self._control_rows)
            if self.name == "debug_symbols":
                from appsec_review.retrieval.debug_symbol_index import build_lookup
                build_lookup(database, entities)
            self._write_lookup(database)
            for statement in _SHARD_INDEXES:
                database.execute(statement)
            if self.name == "analysis":
                database.execute(_SYNTAX_LOOKUP)
            database.execute("COMMIT")
        finally:
            writing.__exit__(None, None, None)
            database.close()

    def _write_sorted_database(self, spool_path: Path, temporary: Path) -> tuple[int, int]:
        """Write ``add_sorted_records`` streams in one pass, giving the bytes the staged writer gives.

        Tables are filled one after another, so location and search rows wait in a private spool while
        the entities are written. The counts are known last; their page was allocated with its table.
        """
        from appsec_review.observability.spans import operation_phase

        assert self._sorted_records is not None
        entity_stream, relation_stream = self._sorted_records
        self._sorted_records = None
        step = self.batch_size
        encode_sorted = _SORTED_JSON_ENCODER.encode
        loc_header_memo: dict[tuple[Any, ...], tuple[str, str, str]] = {}
        entity_kind_counts: Counter[str] = Counter()
        relation_kind_counts: Counter[str] = Counter()

        def in_order(previous: str, key: str) -> str:
            if key <= previous:
                raise ValueError(f"index shard {self.name}/{self.shard_id} records are not in unique key order: {key}")
            return key

        def spooled(spool: BufferedRandom) -> Iterable[tuple[list[tuple[Any, ...]], list[tuple[Any, ...]]]]:
            spool.seek(0)
            while spool.peek(1):
                yield pickle.load(spool)

        with (operation_phase("index.sqlite_write"), closing(sqlite3.connect(temporary)) as database,
              open(spool_path, "w+b") as spool):
            database.isolation_level = None
            for pragma in _SQLITE_WRITE_PRAGMAS:
                database.execute(pragma)
            # See _write_streaming_database: index sorts go to disk.
            database.execute("PRAGMA temp_store=FILE")
            database.execute("BEGIN")
            for statement in _SHARD_TABLES:
                database.execute(statement)

            last = ""
            entities = iter(entity_stream)
            while batch := list(islice(entities, step)):
                self.max_live_entity_batch = max(self.max_live_entity_batch, len(batch))
                sanitize = _make_fast_sanitizer(cache_containers=True)
                rows: list[tuple[Any, ...]] = []
                location_rows: list[tuple[Any, ...]] = []
                search_rows: list[tuple[Any, ...]] = []
                for record in batch:
                    last = in_order(last, record.identity.value)
                    kind = record.identity.kind.value
                    entity_kind_counts[kind] += 1
                    # ``items`` once: a compressed payload is decoded again for every single key.
                    payload = record.payload if type(record.payload) is dict else dict(record.payload.items())
                    rows.append((last, kind, record.native_id[:4096], record.name[:4096],
                                 record.text[:MAX_INDEXED_TEXT_CHARS],
                                 encode_sorted(sanitize(payload)) if payload else "{}"))
                    location = record.location
                    if location is not None:
                        if not isinstance(location.producer_location, ABCMapping):
                            raise ValueError("producer_location must be a mapping")
                        location_rows.append((
                            _fast_location_id(location, loc_header_memo), last, location.target_snapshot,
                            location.path, location.file_sha256, location.start_byte, location.end_byte,
                            location.start_line, location.end_line, location.start_column, location.end_column,
                            encode_sorted(sanitize(location.producer_location))
                            if location.producer_location else "{}",
                            location.mapping_method, location.confidence, int(location.ambiguous)))
                    search_rows.append((last, record.name, "" if location is None else location.path, record.text))
                database.executemany("INSERT INTO entities VALUES (?, ?, ?, ?, ?, ?)", rows)
                pickle.dump((location_rows, search_rows), spool, pickle.HIGHEST_PROTOCOL)
            for location_rows, _search_rows in spooled(spool):
                database.executemany(
                    "INSERT INTO locations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", location_rows)
            for _location_rows, search_rows in spooled(spool):
                database.executemany(
                    "INSERT INTO search_fts(identity, name, path, text) VALUES (?, ?, ?, ?)", search_rows)

            last = ""
            relations = iter(relation_stream)
            while rel_batch := list(islice(relations, step)):
                self.max_live_relation_batch = max(self.max_live_relation_batch, len(rel_batch))
                sanitize = _make_fast_sanitizer(cache_containers=True)
                rows = []
                for rel in rel_batch:
                    last = in_order(last, _fast_relation_id(rel))
                    relation_kind_counts[rel.kind.value] += 1
                    payload = rel.payload if type(rel.payload) is dict else dict(rel.payload.items())
                    rows.append((last, rel.kind.value, rel.source_id, rel.target_id, int(rel.exact), rel.confidence,
                                 rel.ambiguity, encode_sorted(sanitize(payload)) if payload else "{}"))
                database.executemany("INSERT INTO relations VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows)

            metadata = {
                "schema": INDEX_SCHEMA, "name": self.name, "fingerprint": self.fingerprint,
                "target_snapshot": self.target_snapshot, "shard_id": self.shard_id,
                "entity_kind_counts": json.dumps(dict(sorted(entity_kind_counts.items()))),
                "relation_kind_counts": json.dumps(dict(sorted(relation_kind_counts.items()))),
                "relation_duplicates_merged": "0",
            }
            database.executemany("INSERT INTO metadata VALUES (?, ?)", sorted(metadata.items()))
            database.executemany("INSERT INTO coverage VALUES (?, ?, ?)", sorted(set(self.coverage)))
            for statement in _SHARD_INDEXES:
                database.execute(statement)
            if self.name == "analysis":
                database.execute(_SYNTAX_LOOKUP)
            database.execute("COMMIT")
        self.collapsed_identical_records = 0
        self.entity_count = sum(entity_kind_counts.values())
        return self.entity_count, sum(relation_kind_counts.values())

    def _write_lookup(self, database: sqlite3.Connection) -> None:
        """Add the tables a subclass keeps besides the standard ones."""

    def _write_streaming_database(self, stage_path: Path, temporary: Path) -> tuple[int, int]:
        from appsec_review.observability.spans import operation_phase
        from appsec_review.retrieval.model import LogicalIdentity

        step = self.batch_size
        keep_raw_payload = self.name == "debug_symbols"
        entity_streams: list[Iterable[EntityRecord]] = []
        if self.entities:
            entity_streams.append(tuple(self.entities))
        entity_streams.extend(self._entity_streams)
        self._entity_streams.clear()

        relation_streams: list[Iterable[RelationRecord]] = []
        if self.relations:
            relation_streams.append(tuple(self.relations))
        relation_streams.extend(self._relation_streams)
        self._relation_streams.clear()

        entity_kind_counts: Counter[str] = Counter()
        relation_kind_counts: Counter[str] = Counter()
        collapsed = 0
        entity_total = 0
        merged_relations = 0
        relation_total = 0

        encode_sorted = _SORTED_JSON_ENCODER.encode
        loc_header_memo: dict[tuple[Any, ...], tuple[str, str, str]] = {}
        stage = sqlite3.connect(stage_path)
        try:
            stage.isolation_level = None
            for pragma in _SQLITE_WRITE_PRAGMAS:
                stage.execute(pragma)
            with operation_phase("index.prepare"):
                stage.execute("""CREATE TABLE staged_entities(
                    identity TEXT PRIMARY KEY, kind TEXT NOT NULL, native_id TEXT NOT NULL,
                    name TEXT NOT NULL, text TEXT NOT NULL, payload_json TEXT NOT NULL,
                    raw_payload_json TEXT, location_path TEXT NOT NULL, record_digest TEXT NOT NULL
                ) WITHOUT ROWID""")
                stage.execute("""CREATE TABLE staged_locations(
                    location_id TEXT NOT NULL, entity_id TEXT PRIMARY KEY,
                    target_snapshot TEXT NOT NULL, path TEXT NOT NULL, file_sha256 TEXT NOT NULL,
                    start_byte INTEGER NOT NULL, end_byte INTEGER NOT NULL,
                    start_line INTEGER NOT NULL, end_line INTEGER NOT NULL,
                    start_column INTEGER NOT NULL, end_column INTEGER NOT NULL,
                    producer_location_json TEXT NOT NULL, mapping_method TEXT NOT NULL,
                    confidence REAL NOT NULL, ambiguous INTEGER NOT NULL
                ) WITHOUT ROWID""")
                stage.execute("""CREATE TABLE staged_relations(
                    relation_id TEXT PRIMARY KEY, kind TEXT NOT NULL, source_id TEXT NOT NULL,
                    target_id TEXT NOT NULL, exact INTEGER NOT NULL, confidence REAL NOT NULL,
                    ambiguity TEXT, payload_json TEXT NOT NULL
                ) WITHOUT ROWID""")

                for stream in entity_streams:
                    iterator = iter(stream)
                    while True:
                        batch = list(islice(iterator, step))
                        if not batch:
                            break
                        self.max_live_entity_batch = max(self.max_live_entity_batch, len(batch))
                        sanitize = _make_fast_sanitizer(cache_containers=True)
                        batch_by_id: dict[str, tuple[tuple[Any, ...], tuple[Any, ...] | None, str]] = {}
                        for record in batch:
                            identity = record.identity.value
                            raw_payload = record.payload if type(record.payload) is dict else dict(record.payload)
                            eq_digest = _entity_equality_digest(record, raw_payload)
                            prev = batch_by_id.get(identity)
                            if prev is not None:
                                if prev[2] != eq_digest:
                                    raise ValueError(
                                        f"index shard {self.name}/{self.shard_id} has conflicting entities "
                                        f"for identity {identity}"
                                    )
                                collapsed += 1
                                continue
                            payload_json = encode_sorted(sanitize(raw_payload)) if raw_payload else "{}"
                            raw_json = encode_sorted(raw_payload) if keep_raw_payload else None
                            loc_path = ""
                            loc_row: tuple[Any, ...] | None = None
                            if record.location is not None:
                                loc = record.location
                                if type(loc.producer_location) is not dict and not isinstance(loc.producer_location, ABCMapping):
                                    raise ValueError("producer_location must be a mapping")
                                loc_path = loc.path
                                loc_row = (
                                    _fast_location_id(loc, loc_header_memo), identity, loc.target_snapshot, loc.path,
                                    loc.file_sha256, loc.start_byte, loc.end_byte,
                                    loc.start_line, loc.end_line, loc.start_column, loc.end_column,
                                    encode_sorted(sanitize(loc.producer_location)) if loc.producer_location else "{}",
                                    loc.mapping_method, loc.confidence, int(loc.ambiguous),
                                )
                            ent_row = (
                                identity, record.identity.kind.value, record.native_id[:4096],
                                record.name, record.text, payload_json, raw_json, loc_path, eq_digest,
                            )
                            batch_by_id[identity] = (ent_row, loc_row, eq_digest)

                        keys = list(batch_by_id)
                        ph = ",".join("?" for _ in keys)
                        existing = dict(stage.execute(
                            f"SELECT identity, record_digest FROM staged_entities WHERE identity IN ({ph})",
                            keys,
                        ).fetchall())
                        new_entities: list[tuple[Any, ...]] = []
                        new_locations: list[tuple[Any, ...]] = []
                        for identity, (ent_row, loc_row, eq_digest) in batch_by_id.items():
                            prev_digest = existing.get(identity)
                            if prev_digest is not None:
                                if prev_digest != eq_digest:
                                    raise ValueError(
                                        f"index shard {self.name}/{self.shard_id} has conflicting entities "
                                        f"for identity {identity}"
                                    )
                                collapsed += 1
                                continue
                            new_entities.append(ent_row)
                            entity_kind_counts[ent_row[1]] += 1
                            entity_total += 1
                            if loc_row is not None:
                                new_locations.append(loc_row)
                        if new_entities:
                            stage.execute("SAVEPOINT stage_ent")
                            stage.executemany(
                                "INSERT INTO staged_entities VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                new_entities,
                            )
                            if new_locations:
                                stage.executemany(
                                    "INSERT INTO staged_locations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                    new_locations,
                                )
                            stage.execute("RELEASE SAVEPOINT stage_ent")

                for stream in relation_streams:
                    iterator = iter(stream)
                    while True:
                        rel_batch = list(islice(iterator, step))
                        if not rel_batch:
                            break
                        self.max_live_relation_batch = max(self.max_live_relation_batch, len(rel_batch))
                        sanitize_rel = _make_fast_sanitizer(cache_containers=True)
                        rel_by_id: dict[str, tuple[Any, ...]] = {}
                        for rel in rel_batch:
                            rid = _fast_relation_id(rel)
                            p_json = encode_sorted(sanitize_rel(rel.payload)) if rel.payload else "{}"
                            row = (
                                rid, rel.kind.value, rel.source_id, rel.target_id,
                                int(rel.exact), rel.confidence, rel.ambiguity, p_json,
                            )
                            prev_r = rel_by_id.get(rid)
                            if prev_r is not None:
                                merged_relations += 1
                                if (row[5], row[7]) > (prev_r[5], prev_r[7]):
                                    rel_by_id[rid] = row
                            else:
                                rel_by_id[rid] = row
                        rkeys = list(rel_by_id)
                        rph = ",".join("?" for _ in rkeys)
                        existing_rels = {
                            r[0]: (r[1], r[2], r[3])
                            for r in stage.execute(
                                f"SELECT relation_id, kind, confidence, payload_json "
                                f"FROM staged_relations WHERE relation_id IN ({rph})",
                                rkeys,
                            ).fetchall()
                        }
                        upserts: list[tuple[Any, ...]] = []
                        for rid, row in rel_by_id.items():
                            prev_rel = existing_rels.get(rid)
                            if prev_rel is not None:
                                merged_relations += 1
                                if (row[5], row[7]) > (prev_rel[1], prev_rel[2]):
                                    upserts.append(row)
                            else:
                                relation_kind_counts[row[1]] += 1
                                relation_total += 1
                                upserts.append(row)
                        if upserts:
                            stage.execute("SAVEPOINT stage_rel")
                            stage.executemany(
                                "INSERT OR REPLACE INTO staged_relations VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                                upserts,
                            )
                            stage.execute("RELEASE SAVEPOINT stage_rel")

                self.collapsed_identical_records = collapsed
                self.entity_count = entity_total

            writing = operation_phase("index.sqlite_write").__enter__()
            database = sqlite3.connect(temporary)
            try:
                database.isolation_level = None
                for pragma in _SQLITE_WRITE_PRAGMAS:
                    database.execute(pragma)
                # An index sort needs memory in proportion to the shard; sort on disk instead. Do not
                # set temp_store_directory: it is process-wide and other threads may be building.
                database.execute("PRAGMA temp_store=FILE")
                database.execute("BEGIN")
                for statement in _SHARD_TABLES:
                    database.execute(statement)
                metadata = {
                    "schema": INDEX_SCHEMA, "name": self.name, "fingerprint": self.fingerprint,
                    "target_snapshot": self.target_snapshot, "shard_id": self.shard_id,
                    "entity_kind_counts": json.dumps(dict(sorted(entity_kind_counts.items()))),
                    "relation_kind_counts": json.dumps(dict(sorted(relation_kind_counts.items()))),
                    "relation_duplicates_merged": str(merged_relations),
                }
                database.executemany("INSERT INTO metadata VALUES (?, ?)", sorted(metadata.items()))

                cur = stage.execute(
                    "SELECT identity, kind, native_id, name, text, payload_json "
                    "FROM staged_entities ORDER BY identity"
                )
                while True:
                    rows = cur.fetchmany(step)
                    if not rows:
                        break
                    database.executemany(
                        "INSERT INTO entities VALUES (?, ?, ?, ?, ?, ?)",
                        [(r[0], r[1], r[2], r[3][:4096], r[4][:MAX_INDEXED_TEXT_CHARS], r[5]) for r in rows],
                    )

                cur = stage.execute(
                    "SELECT location_id, entity_id, target_snapshot, path, file_sha256, "
                    "start_byte, end_byte, start_line, end_line, start_column, end_column, "
                    "producer_location_json, mapping_method, confidence, ambiguous "
                    "FROM staged_locations ORDER BY entity_id"
                )
                while True:
                    rows = cur.fetchmany(step)
                    if not rows:
                        break
                    database.executemany(
                        "INSERT INTO locations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        rows,
                    )

                cur = stage.execute(
                    "SELECT identity, name, location_path, text FROM staged_entities ORDER BY identity"
                )
                while True:
                    rows = cur.fetchmany(step)
                    if not rows:
                        break
                    database.executemany(
                        "INSERT INTO search_fts(identity, name, path, text) VALUES (?, ?, ?, ?)",
                        rows,
                    )

                cur = stage.execute(
                    "SELECT relation_id, kind, source_id, target_id, exact, confidence, "
                    "ambiguity, payload_json FROM staged_relations ORDER BY relation_id"
                )
                while True:
                    rows = cur.fetchmany(step)
                    if not rows:
                        break
                    database.executemany(
                        "INSERT INTO relations VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        rows,
                    )

                database.executemany("INSERT INTO coverage VALUES (?, ?, ?)", sorted(set(self.coverage)))
                if self._control_rows is not None:
                    dfd_controls.write_lookup(database, self._control_rows)
                if self.name == "debug_symbols":
                    from appsec_review.retrieval.debug_symbol_index import build_lookup

                    def _iter_debug_entities() -> Iterable[EntityRecord]:
                        dcur = stage.execute(
                            "SELECT identity, native_id, name, text, raw_payload_json "
                            "FROM staged_entities ORDER BY identity"
                        )
                        while True:
                            drows = dcur.fetchmany(step)
                            if not drows:
                                break
                            for ident, nid, nm, txt, raw_p in drows:
                                yield EntityRecord(
                                    identity=LogicalIdentity.parse(ident),
                                    native_id=nid, name=nm, text=txt,
                                    payload=json.loads(raw_p or "{}"),
                                )

                    build_lookup(database, _iter_debug_entities())
                for statement in _SHARD_INDEXES:
                    database.execute(statement)
                if self.name == "analysis":
                    database.execute(_SYNTAX_LOOKUP)
                database.execute("COMMIT")
            finally:
                writing.__exit__(None, None, None)
                database.close()
        finally:
            stage.close()
            stage_path.unlink(missing_ok=True)
        return entity_total, relation_total

_SHARD_TABLES = (
    "CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID",
    """CREATE TABLE entities(
        identity TEXT PRIMARY KEY, kind TEXT NOT NULL, native_id TEXT NOT NULL,
        name TEXT NOT NULL, text TEXT NOT NULL, payload_json TEXT NOT NULL
    ) WITHOUT ROWID""",
    """CREATE TABLE locations(
        location_id TEXT NOT NULL, entity_id TEXT PRIMARY KEY,
        target_snapshot TEXT NOT NULL, path TEXT NOT NULL, file_sha256 TEXT NOT NULL,
        start_byte INTEGER NOT NULL, end_byte INTEGER NOT NULL,
        start_line INTEGER NOT NULL, end_line INTEGER NOT NULL,
        start_column INTEGER NOT NULL, end_column INTEGER NOT NULL,
        producer_location_json TEXT NOT NULL, mapping_method TEXT NOT NULL,
        confidence REAL NOT NULL, ambiguous INTEGER NOT NULL,
        FOREIGN KEY(entity_id) REFERENCES entities(identity)
    ) WITHOUT ROWID""",
    """CREATE TABLE relations(
        relation_id TEXT PRIMARY KEY, kind TEXT NOT NULL, source_id TEXT NOT NULL,
        target_id TEXT NOT NULL, exact INTEGER NOT NULL, confidence REAL NOT NULL,
        ambiguity TEXT, payload_json TEXT NOT NULL
    ) WITHOUT ROWID""",
    """CREATE TABLE coverage(
        area TEXT NOT NULL, status TEXT NOT NULL, gap TEXT,
        PRIMARY KEY(area, status, gap)
    )""",
    """CREATE VIRTUAL TABLE search_fts USING fts5(
        identity UNINDEXED, name, path, text, tokenize='unicode61'
    )""",
)
ENTITIES_IDENTITY_INDEX_SQL = (
    "CREATE INDEX IF NOT EXISTS entities_identity ON entities(identity)"
)
_RELATION_ENDPOINT_INDEXES = {
    "relations_source": "CREATE INDEX IF NOT EXISTS relations_source ON relations(source_id, kind)",
    "relations_target": "CREATE INDEX IF NOT EXISTS relations_target ON relations(target_id, kind)",
}
_SHARD_INDEXES = (
    ENTITIES_IDENTITY_INDEX_SQL,
    "CREATE INDEX IF NOT EXISTS entities_kind_identity ON entities(kind, identity)",
    "CREATE INDEX IF NOT EXISTS entities_name_identity ON entities(name, identity)",
    "CREATE INDEX IF NOT EXISTS locations_path_entity ON locations(path, entity_id)",
    *_RELATION_ENDPOINT_INDEXES.values(),
)
_SYNTAX_LOOKUP = """CREATE INDEX syntax_lookup ON entities(
    json_extract(payload_json, '$.syntax.source_identity'),
    json_extract(payload_json, '$.syntax.category'),
    json_extract(payload_json, '$.syntax.written_name')
) WHERE kind='ast_node'"""


def _relation_rank(relation: RelationRecord) -> tuple[float, str]:
    if not relation.payload:
        return relation.confidence, "{}"
    return relation.confidence, _SORTED_JSON_ENCODER.encode(_make_fast_sanitizer()(relation.payload))


def write_manifest(
    path: Path, *, run_id: str, target_snapshot: str, target_root: Path,
    indexes: Iterable[IndexIdentity], upstream_manifests: Iterable[Mapping[str, str]] = (),
) -> Mapping[str, Any]:
    values = sorted(indexes, key=lambda item: (item.name, item.shard_id))
    if len(values) != len({(item.name, item.shard_id) for item in values}):
        raise ValueError("manifest contains duplicate index shard identities")
    document = {
        "schema": MANIFEST_SCHEMA, "run_id": run_id, "target_snapshot": target_snapshot,
        "target_root": str(Path(target_root).resolve()), "indexes": [asdict(item) for item in values],
        "upstream_manifests": sorted(upstream_manifests, key=lambda item: (item.get("sha256", ""), item.get("path", ""))),
    }
    document["content_sha256"] = hashlib.sha256(canonical_json(document)).hexdigest()
    atomic_json(path, document)
    return document


@validation_operation
def load_verified_manifest(run_root: Path, path: Path, expected_sha256: str | None = None,
                           _seen: frozenset[Path] = frozenset(),
                           verified: dict[tuple[Path, str], Mapping[str, Any]] | None = None,
                           *, selection: IndexSelection | None = None,
                           selected_capture: dict[bytes, SelectedShardFacts] | None = None,
                           ) -> tuple[Mapping[str, Any], str]:
    """Authenticate the manifest, optionally reading only a trusted root payload view."""
    if selection is None:
        from appsec_review.storage.validation import current_validation, validation_scope
        if current_validation(Path(run_root)) is None:
            with validation_scope(Path(run_root)):
                return _load_verified_manifest(run_root, path, expected_sha256, _seen, verified)
        return _load_verified_manifest(run_root, path, expected_sha256, _seen, verified)
    if not isinstance(selection, IndexSelection):
        raise ValueError("manifest selection must be a trusted IndexSelection")
    if expected_sha256 is None:
        raise ValueError("selected source views require an explicit manifest path and pin")
    from appsec_review.storage.validation import current_validation, isolated_validation_scope
    outer = current_validation(Path(run_root))
    outer_snap = outer.snapshot.copy() if (outer is not None and outer.snapshot is not None) else None
    with isolated_validation_scope(
        Path(run_root),
        policy_identity="index-selection:" + selection.sha256,
        snapshot=outer_snap,
    ) as isolated:
        if outer is not None and outer_snap is None:
            with outer.lock:
                isolated.aliases.update(outer.aliases)
                for rkey, rval in outer.records.items():
                    if isinstance(rkey, tuple) and rkey and rkey[0] in {"selected-shard", "swift-enabled"}:
                        isolated.records[rkey] = rval
        elif outer is not None:
            for rkey, rval in list(outer.records.items()):
                if isinstance(rkey, tuple) and rkey and rkey[0] in {"selected-shard", "swift-enabled"}:
                    isolated.records[rkey] = rval
        result = _load_verified_manifest(
            run_root, path, expected_sha256, _seen, {},
            selection=selection, selected_capture=selected_capture,
        )
        if outer is not None and outer_snap is None:
            with outer.lock:
                outer.aliases.update(isolated.aliases)
                for rkey, rval in isolated.records.items():
                    if isinstance(rkey, tuple) and rkey and rkey[0] in {"selected-shard", "swift-enabled"}:
                        outer.records[rkey] = rval
        elif outer is not None:
            for rkey, rval in isolated.records.items():
                if isinstance(rkey, tuple) and rkey and rkey[0] in {"selected-shard", "swift-enabled"}:
                    outer.records[rkey] = rval
        return result


def _collect_ancestor_shard_paths(
    run_root: Path,
    document: Mapping[str, Any],
    verified: dict[tuple[Path, str], Mapping[str, Any]],
    out: dict[tuple[str, str], Path],
    _seen: frozenset[Path] = frozenset(),
) -> None:
    from appsec_review.storage.shared import safe_path
    for raw in document.get("indexes", ()):
        if isinstance(raw, Mapping) and isinstance(raw.get("relative_path"), str) and isinstance(raw.get("sha256"), str):
            key = (raw["relative_path"], raw["sha256"])
            if key not in out:
                out[key] = safe_path(run_root, raw["relative_path"])
    for upstream in document.get("upstream_manifests", ()):
        upstream_path = (run_root / str(upstream.get("path", ""))).resolve()
        if upstream_path in _seen:
            raise ValueError("index manifest dependency cycle")
        upstream_sha = str(upstream.get("sha256", ""))
        parent = verified.get((upstream_path, upstream_sha))
        if parent is None:
            parent, _ = _load_verified_manifest(
                run_root, upstream_path, upstream_sha, _seen, verified
            )
        _collect_ancestor_shard_paths(
            run_root, parent, verified, out, _seen | {upstream_path}
        )


def _load_verified_manifest(run_root: Path, path: Path, expected_sha256: str | None = None,
                            _seen: frozenset[Path] = frozenset(),
                            verified: dict[tuple[Path, str], Mapping[str, Any]] | None = None,
                            *, selection: IndexSelection | None = None,
                            _payloads: bool = True,
                            selected_capture: dict[bytes, SelectedShardFacts] | None = None,
                            ) -> tuple[Mapping[str, Any], str]:
    """Verify full manifests, or selected root payloads with authenticated ancestry envelopes."""
    from appsec_review.storage.shared import safe_path
    run_root = Path(run_root).resolve()
    if selection is not None:
        relative = Path(path).absolute().relative_to(run_root).as_posix()
        resolved = safe_path(run_root, relative)
    else:
        resolved = Path(path).resolve()
    if resolved in _seen:
        raise ValueError("index manifest dependency cycle")
    seen_manifests = _seen | {resolved}
    if run_root not in resolved.parents:
        raise ValueError("index manifest path escapes run")
    from appsec_review.storage.validation import verified_digest, current_validation
    validation = current_validation(run_root)
    if selection is None and validation is not None and validation.snapshot is not None:
        try:
            rel_manifest = Path(path).absolute().relative_to(Path(run_root).absolute()).as_posix()
        except ValueError:
            rel_manifest = resolved.relative_to(run_root).as_posix()
        try:
            fast = validation.snapshot.verify_manifest(rel_manifest, expected_sha256)
        except (FileNotFoundError, ValueError) as exc:
            raise ValueError("index manifest integrity mismatch") from exc
        if fast is not None:
            fast_doc, fast_sha = fast
            if verified is None:
                verified = {}
            fast_cache_id = fast_sha if _payloads else fast_sha + ":envelope"
            fast_key = ("manifest", str(resolved), fast_cache_id)
            verified[(resolved, fast_cache_id)] = fast_doc
            validation.records[fast_key] = fast_doc
            return fast_doc, fast_sha
    actual = (verified_digest(run_root, resolved, expected_sha256)
              if expected_sha256 is not None else file_sha256(resolved))
    if expected_sha256 is not None and actual != expected_sha256:
        raise ValueError("index manifest integrity mismatch")
    if verified is None:
        verified = {}
    cache_identity = actual if selection is None else actual + ":" + selection.sha256
    if not _payloads:
        cache_identity += ":envelope"
    manifest_key = ("manifest", str(resolved), cache_identity)
    if validation is not None and manifest_key in validation.records:
        cached_doc = validation.records[manifest_key]
        verified[(resolved, cache_identity)] = cached_doc
        return cached_doc, actual
    from appsec_review.observability.spans import count_work
    count_work("manifest_validations")
    if (resolved, cache_identity) in verified:
        return verified[(resolved, cache_identity)], actual
    document = json.loads(resolved.read_text(encoding="utf-8"))
    if document.get("schema") != MANIFEST_SCHEMA:
        raise ValueError("unsupported index manifest schema")
    content_hash = document.pop("content_sha256", None)
    if content_hash != hashlib.sha256(canonical_json(document)).hexdigest():
        raise ValueError("index manifest content hash mismatch")
    document["content_sha256"] = content_hash
    if selection is not None:
        if document.get("run_id") != run_root.name or not isinstance(document.get("target_snapshot"), str):
            raise ValueError("selected manifest run or target identity is invalid")
        if not isinstance(document.get("indexes"), list) or not isinstance(document.get("upstream_manifests", []), list):
            raise ValueError("selected manifest descriptors are invalid")
    if validation is not None and selection is None:
        admitted = validation.admitted_manifests.get(resolved.relative_to(run_root).as_posix())
        if admitted is not None and admitted["sha256"] == actual:
            if admitted["document"] != document:
                raise ValueError("admitted manifest differs from its validated projection")
            for raw in document["indexes"]:
                candidate = safe_path(run_root, raw["relative_path"])
                if not candidate.is_file():
                    raise ValueError("admitted index output is unavailable")
            verified[(resolved, cache_identity)] = document
            validation.records[manifest_key] = document
            return document, actual
    swift_enabled = swift_enabled_from_run(run_root)
    ancestor_shard_paths: dict[tuple[str, str], Path] = {}
    for upstream in document.get("upstream_manifests", []):
        upstream_path = run_root / str(upstream.get("path", ""))
        if selection is None:
            upstream_path = upstream_path.resolve()
        if upstream_path == resolved:
            raise ValueError("index manifest references itself")
        parent, _ = _load_verified_manifest(run_root, upstream_path, str(upstream.get("sha256", "")), seen_manifests,
                                           verified, selection=selection, _payloads=selection is None)
        if selection is not None and (parent["run_id"], parent["target_snapshot"]) != (
                document["run_id"], document["target_snapshot"]):
            raise ValueError("selected manifest ancestry run/target mismatch")
        if selection is None:
            _collect_ancestor_shard_paths(
                run_root, parent, verified, ancestor_shard_paths, seen_manifests | {upstream_path}
            )
    seen: set[tuple[str, str]] = set()
    selected: list[Mapping[str, Any]] = []
    admitted_shard_paths: dict[tuple[str, str], Path] = dict(ancestor_shard_paths)
    external_relations: list[tuple[str, tuple[str, ...], str]] = []
    pending: list[Mapping[str, Any]] = []
    for raw in document.get("indexes", []):
        count_work("shard_references")
        if selection is not None and (not isinstance(raw, Mapping)
                                      or not isinstance(raw.get("producer"), Mapping)):
            raise ValueError("selected manifest shard descriptor is invalid")
        identity = IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))})
        shard_key = (identity.name, identity.shard_id)
        if shard_key in seen:
            raise ValueError("duplicate index shard identity")
        seen.add(shard_key)
        safe_path(run_root, identity.relative_path)
        if selection is not None:
            if not isinstance(identity.producer.get("job"), str):
                raise ValueError("selected manifest descriptor has no producer identity")
            if not _payloads or not selection.includes(raw):
                continue
            selected.append(raw)
            continue
        pending.append(raw)
    if selection is not None and selected:
        # The validation snapshot already holds the outcome of these checks.
        if validation is not None and validation.snapshot is None:
            for _ in _verified_shard_payloads(run_root, selected, document, swift_enabled=swift_enabled,
                                              selected=True):
                pass
        selection_identity = _selection_identity(selection, document)
        for raw in selected:
            open_selected_shard(run_root, raw, selection=selection, manifest=document, capture=selected_capture,
                                selection_identity=selection_identity).close()
    for shard_path_key, candidate, shard_relations in _verified_shard_payloads(
            run_root, pending, document, swift_enabled=swift_enabled):
        admitted_shard_paths[shard_path_key] = candidate
        external_relations.extend(shard_relations)
    if selection is None and external_relations:
        unresolved_endpoints = _resolve_external_endpoints(admitted_shard_paths.values(), external_relations)
        if unresolved_endpoints:
            for relation_id, missing_endpoints, shard_id in external_relations:
                if any(endpoint in unresolved_endpoints for endpoint in missing_endpoints):
                    raise ValueError(f"relation closure mismatch: {shard_id}/{relation_id}")
    verified[(resolved, cache_identity)] = document
    if validation is not None:
        validation.records[manifest_key] = document
    return document, actual


def _selection_identity(selection: IndexSelection, manifest: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json({
        "selection": selection.sha256,
        "manifest": manifest,
    })).hexdigest()


def _facts_key(
    raw: Mapping[str, Any],
    selection: IndexSelection,
    manifest: Mapping[str, Any],
    *,
    selection_identity: str | None = None,
) -> bytes:
    sel_id = selection_identity if selection_identity is not None else _selection_identity(selection, manifest)
    return hashlib.sha256(canonical_json([sel_id, raw])).digest()


def _check_selected_shard(run_root: Path, shard: Mapping[str, Any], selection: IndexSelection,
                          manifest: Mapping[str, Any]) -> IndexIdentity:
    if not selection.includes(shard):
        raise ValueError("index is outside the selected source view")
    if manifest.get("run_id") != Path(run_root).name:
        raise ValueError("selected shard manifest belongs to another run")
    return IndexIdentity(**{**shard, "gaps": tuple(shard.get("gaps", ()))})


def open_selected_shard(run_root: Path, shard: Mapping[str, Any], *, selection: IndexSelection,
                        manifest: Mapping[str, Any], capture: dict[bytes, SelectedShardFacts] | None = None,
                        selection_identity: str | None = None,
                        precomputed_facts_key: bytes | None = None,
                        ) -> sqlite3.Connection:
    """Open selected shard in read-only immutable SQLite mode after verifying publication and source custody."""
    from appsec_review.storage.validation import current_validation
    identity = _check_selected_shard(run_root, shard, selection, manifest)
    path = _verify_payload_publication(run_root, identity)
    swift_enabled = swift_enabled_from_run(run_root)
    validation = current_validation(Path(run_root))
    facts_key = (
        precomputed_facts_key
        if precomputed_facts_key is not None
        else _facts_key(shard, selection, manifest, selection_identity=selection_identity)
    )
    record_key = ("selected-shard", facts_key.hex(), identity.sha256)
    cached_facts = validation.records.get(record_key) if validation is not None else None
    if not isinstance(cached_facts, SelectedShardFacts) or cached_facts.swift_enabled != swift_enabled:
        cached_facts = None
    if cached_facts is None and validation is not None and validation.snapshot is not None:
        pre_verified = validation.snapshot.verify_shard(identity.relative_path, identity.sha256)
        if pre_verified is not None:
            _, pre, _ = pre_verified
            pre_meta = dict(pre.metadata)
            if (
                pre_meta.get("schema"),
                pre_meta.get("name"),
                pre_meta.get("fingerprint"),
                pre_meta.get("shard_id", "default"),
            ) != (identity.schema, identity.name, identity.fingerprint, identity.shard_id):
                raise ValueError(f"index metadata mismatch: {identity.name}/{identity.shard_id}")
            if pre.target_snapshot != manifest.get("target_snapshot"):
                raise ValueError(f"index target snapshot mismatch: {identity.name}/{identity.shard_id}")
            if not pre.counts_agree:
                raise ValueError(f"selected index row counts contradict metadata: {identity.name}/{identity.shard_id}")
            if swift_enabled or pre.swift_clean or identity.producer.get("job") == "job_target_catalog":
                _verify_selected_custody(run_root, manifest, pre.custody_rows, selection)
                cached_facts = SelectedShardFacts(swift_enabled, pre.custody_rows)
                validation.records[record_key] = cached_facts
    facts = cached_facts
    if facts is None:
        (_, _, custody), _ = _verified_shard_payload(run_root, shard, manifest, swift_enabled=swift_enabled,
                                                     selected=True)
        facts = SelectedShardFacts(swift_enabled, custody)
    with activity("sqlite.open", path=path):
        database = connect_shard(f"{path.as_uri()}?mode=ro&immutable=1", timeout=0.1)
    try:
        database.row_factory = sqlite3.Row
        database.execute("PRAGMA query_only=ON")
        _verify_shard_metadata(database, identity, manifest)
        # What the shard check returned holds for every selection. Which custody a selection allows, and
        # the source bytes behind it, are checked for each one.
        _verify_selected_custody(run_root, manifest, facts.custody, selection)
        if validation is not None:
            validation.records[record_key] = facts
        if capture is not None:
            capture[facts_key] = facts
        return database
    except BaseException:
        database.close()
        raise


def _preflight_selected_shard(run_root: Path, shard: Mapping[str, Any], *, selection: IndexSelection,
                             manifest: Mapping[str, Any], facts: Mapping[bytes, SelectedShardFacts],
                             precomputed_facts_key: bytes | None = None) -> None:
    """Repeat the selected publication and source checks without re-reading SQLite rows."""
    identity = _check_selected_shard(run_root, shard, selection, manifest)
    _verify_payload_publication(run_root, identity)
    fk = precomputed_facts_key if precomputed_facts_key is not None else _facts_key(shard, selection, manifest)
    recorded = facts.get(fk)
    if recorded is None or recorded.swift_enabled != swift_enabled_from_run(run_root):
        raise ValueError("selected shard has no verified SQL facts for the current view and policy")
    _verify_selected_custody(run_root, manifest, recorded.custody, selection)


def _verify_payload_publication(run_root: Path, identity: IndexIdentity) -> Path:
    from appsec_review.storage.shared import safe_path
    from appsec_review.storage.validation import verified_digest
    with phase("file_checks"), activity("file.metadata_validation", path=identity.relative_path):
        candidate = safe_path(run_root, identity.relative_path)
        if not candidate.is_file():
            raise ValueError(f"index is unavailable: {identity.name}")
        if verified_digest(run_root, candidate, identity.sha256) != identity.sha256:
            raise ValueError(f"index integrity mismatch: {identity.name}")
    return candidate


_SHARD_VALIDATION_WORKERS = 4
_SHARD_MMAP_BYTES = 2 * 1024 ** 3

_ExternalRelations = tuple[tuple[str, tuple[str, ...], str], ...]
_CustodyRows = tuple[tuple[str, str, bytes], ...]
# A whole shard yields its external relations; a shard of a selected view yields its custody rows.
_ShardPayload = tuple[tuple[str, str], Path, Any]
_ShardVerification = tuple[_ShardPayload, "ValidationContext | None"]


# Raise it when the payload check accepts, refuses or returns anything else than before: every receipt of the
# earlier version then asks for a new check. test_payload_check_version.py fails when the code of the check changed.
PAYLOAD_CHECK_VERSION = 2
# Receipts of the same check from before it had a version; they name its three files by their hashes. They
# count for exactly this version and these policy values, so a new version or value drops them.
_EARLIER_PAYLOAD_VALIDATORS = {
    "payload/2/f5f9d60b689677a71e042fbd81690cf8cb22efcdcd6533a762f7e54c87cbc6c0": (
        "payload/1/f81ac52c45cf3a0dda437aedbde03f73fa69f6abd8a914fd8356c835018c3f2a"
        "/6ff2eea137b9b3491317ac3decac31a7d46123f657ff9c58264ccf6d678506b1"
        "/7df1cdad6ea8d66d0ecd1dc7bac3d95dbafe9a37300ac4ef06f3dc57269439ab",),
}


def _payload_validator() -> str:
    """What decides the payload check besides its parameters: its version and the policy values it uses."""
    from appsec_review import swift_policy
    from appsec_review.retrieval import source_resolution
    values = hashlib.sha256(canonical_json({
        "index_schema": INDEX_SCHEMA,
        "swift_language_keys": sorted(swift_policy._SWIFT_LANGUAGE_KEYS),
        "swift_path_keys": sorted(swift_policy._SWIFT_PATH_KEYS),
        "source_backing": [source_resolution.PREFIX, source_resolution.BINARY_PREFIX,
                           source_resolution._HASH.pattern, source_resolution.MAX_MANIFEST_BYTES],
    })).hexdigest()
    return f"payload/{PAYLOAD_CHECK_VERSION}/{values}"


def _described_custody(rows: _CustodyRows) -> list[tuple[str, str, str]]:
    return [(path, sha256, native.decode("utf-8")) for path, sha256, native in rows]


def _restored_relations(_sha256: str, result: Any) -> _ExternalRelations:
    relations = tuple((relation_id, tuple(missing), shard_id) for relation_id, missing, shard_id in result)
    if not all(isinstance(text, str) for relation_id, missing, shard_id in relations
               for text in (relation_id, *missing, shard_id)):
        raise ValueError("shard validation result is malformed")
    return relations


def _restored_custody(_sha256: str, result: Any) -> _CustodyRows:
    rows = tuple((path, sha256, native) for path, sha256, native in result)
    if not all(isinstance(text, str) for row in rows for text in row):
        raise ValueError("shard validation result is malformed")
    return tuple((path, sha256, native.encode("utf-8")) for path, sha256, native in rows)


def _checked_payload(run_root: Path, path: Path, relative_path: str, sha256: str,
                     question: Mapping[str, Any]) -> _ExternalRelations | _CustodyRows:
    """Check one shard, knowing only what its receipt is filed under."""
    identity = IndexIdentity(
        question["name"], question["schema"], sha256, question["fingerprint"], relative_path,
        {"job": question["producer_job"]}, shard_id=question["shard_id"])
    selected = question.get("view") == "selected"
    with closing(connect_shard(f"file:{path.as_posix()}?mode=ro&immutable=1")) as database:
        found = _validate_payload_database(
            run_root, database, identity, {"target_snapshot": question["target_snapshot"]},
            swift_enabled=question["swift_enabled"], selected=selected)
        return tuple(dict.fromkeys(_selected_custody_rows(database))) if selected else found


def _verified_shard_payload(run_root: Path, raw: Mapping[str, Any], manifest: Mapping[str, Any], *,
                            swift_enabled: bool, selected: bool = False,
                            checkers: ShardCheckers | None = None) -> _ShardVerification:
    from appsec_review.observability.spans import count_work
    from appsec_review.retrieval.shard_checkers import PROCESS_MIN_BYTES
    from appsec_review.storage.shard_receipts import PAYLOAD, ShardCheck, checked_once
    from appsec_review.storage.validation import current_validation
    identity = IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))})
    candidate = _verify_payload_publication(run_root, identity)
    path_key = (identity.relative_path, identity.sha256)
    # Keyed on what the check reads: merged manifests describe the same bytes with other producer
    # details and gaps, and that must not repeat a whole-shard check.
    question = {
        "schema": identity.schema, "name": identity.name, "fingerprint": identity.fingerprint,
        "shard_id": identity.shard_id, "producer_job": identity.producer.get("job"),
        "target_snapshot": manifest.get("target_snapshot"), "swift_enabled": swift_enabled,
        **({"view": "selected"} if selected else {}),
    }
    summary_key = ("shard", canonical_json(question).decode("utf-8"), identity.sha256)
    validation = current_validation(run_root)
    if validation is not None and summary_key in validation.records:
        return (path_key, candidate, validation.records[summary_key]), validation

    def validate() -> Any:
        count_work("shard_validations")
        request = run_root, candidate, identity.relative_path, identity.sha256, question
        if checkers is not None and candidate.stat().st_size >= PROCESS_MIN_BYTES:
            return checkers.check(request)
        return _checked_payload(*request)

    def describe(found: Any) -> tuple[str, Any]:
        return identity.sha256, _described_custody(found) if selected else found

    validator = _payload_validator()
    found = checked_once(
        ShardCheck(run_root, candidate, PAYLOAD, validator, identity.sha256, {
            "sha256": identity.sha256, "check": summary_key[1]},
            None if validation is None else validation.verified_stamp(candidate, identity.sha256),
            _EARLIER_PAYLOAD_VALIDATORS.get(validator, ())),
        validate, describe=describe, restore=_restored_custody if selected else _restored_relations)
    if validation is not None:
        validation.records[summary_key] = found
    return (path_key, candidate, found), validation


def _verified_shard_payloads(run_root: Path, shards: Sequence[Mapping[str, Any]], manifest: Mapping[str, Any], *,
                             swift_enabled: bool, selected: bool = False) -> Iterable[_ShardPayload]:
    """Verify whole shards, several at once, and yield the results in manifest order.

    Threads hash the files and handle the receipts. Large shards without a receipt are checked in processes,
    at most one per thread.
    """
    from appsec_review.observability.inventory import inventory_active
    from appsec_review.retrieval import shard_checkers
    from appsec_review.retrieval._query_work import query_active
    from appsec_review.runtime import host_sizing
    from appsec_review.runtime.capacity import CapacityExecutor
    from appsec_review.storage.validation import current_validation
    # The per-query recorders belong to the calling thread.
    if len(shards) < 2 or inventory_active() or query_active():
        for raw in shards:
            yield _verified_shard_payload(run_root, raw, manifest, swift_enabled=swift_enabled, selected=selected)[0]
        return
    validation = current_validation(run_root)
    pool_name, kind = "shard-validation", host_sizing.SQLITE_THREADS
    checkers = shard_checkers.ShardCheckers(pool_name, kind) if shard_checkers.supported() else None
    size = host_sizing.slots(pool_name, kind, fixed=_SHARD_VALIDATION_WORKERS)
    with CapacityExecutor(size, thread_name_prefix=pool_name) as pool:
        futures = [pool.submit(_verified_shard_payload, run_root, raw, manifest, swift_enabled=swift_enabled,
                               selected=selected, checkers=checkers) for raw in shards]
        try:
            for future in futures:
                payload, worker_validation = future.result()
                if validation is not None and worker_validation is not None:
                    validation.adopt(worker_validation)
                yield payload
        finally:
            for future in futures:
                future.cancel()
            if checkers is not None:
                checkers.close()


def _entity_lookup(database: sqlite3.Connection) -> str:
    """The FROM term for looking entities up by identity, through the narrow index where the shard has it.

    ``entities`` is keyed by identity and holds whole rows, so SQLite's own choice, the primary key, reads
    row pages. ``INDEXED BY`` fails without its index, and older shards have none.
    """
    if _has_index(database, "entities_identity", ENTITIES_IDENTITY_INDEX_SQL):
        return "entities INDEXED BY entities_identity"
    return "entities"


def _has_index(database: sqlite3.Connection, name: str, statement: str) -> bool:
    row = database.execute("SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ?", (name,)).fetchone()
    return row is not None and str(row[0]) == statement.replace("IF NOT EXISTS ", "")


def _open_relations(database: sqlite3.Connection) -> Iterator[tuple[Any, ...]]:
    """Every relation with an endpoint outside this shard, by relation id, and which endpoints are inside.

    ``relations`` holds whole rows too. The two endpoint indexes hold each endpoint with its relation id, in
    the order of the identity index, so the payloads of a large shard aren't read for this.
    """
    entities = _entity_lookup(database)
    rows = "relations"
    if all(_has_index(database, name, sql) for name, sql in _RELATION_ENDPOINT_INDEXES.items()):
        absent = " UNION ".join(
            f"SELECT relation_id FROM relations INDEXED BY {index} "
            f"WHERE NOT EXISTS (SELECT 1 FROM {entities} WHERE identity = {endpoint})"
            for index, endpoint in (("relations_source", "source_id"), ("relations_target", "target_id")))
        rows = f"({absent}) CROSS JOIN relations USING (relation_id)"
    yield from database.execute(
        "SELECT relation_id, source_id, target_id, "
        f"EXISTS (SELECT 1 FROM {entities} WHERE identity = relations.source_id) AS source_known, "
        f"EXISTS (SELECT 1 FROM {entities} WHERE identity = relations.target_id) AS target_known "
        f"FROM {rows} WHERE NOT (source_known AND target_known) ORDER BY relation_id")


def _verify_shard_metadata(database: sqlite3.Connection, identity: IndexIdentity,
                           manifest: Mapping[str, Any]) -> dict[str, Any]:
    metadata = dict(database.execute("SELECT key, value FROM metadata"))
    if (metadata.get("schema"), metadata.get("name"), metadata.get("fingerprint"),
            metadata.get("shard_id", "default")) != (
            identity.schema, identity.name, identity.fingerprint, identity.shard_id):
        raise ValueError(f"index metadata mismatch: {identity.name}/{identity.shard_id}")
    if metadata.get("target_snapshot") != manifest.get("target_snapshot"):
        raise ValueError(f"index target snapshot mismatch: {identity.name}/{identity.shard_id}")
    return metadata


def _validate_payload_database(run_root: Path, database: sqlite3.Connection, identity: IndexIdentity,
                               manifest: Mapping[str, Any], *, swift_enabled: bool,
                               selected: bool = False) -> _ExternalRelations:
    # Mapped pages stay in the reclaimable file cache; the default page cache rereads large shards.
    database.execute(f"PRAGMA mmap_size={_SHARD_MMAP_BYTES}")
    metadata = _verify_shard_metadata(database, identity, manifest)
    if not swift_enabled and identity.producer.get("job") != "job_target_catalog":
        if any(is_swift_path(str(row[0])) for row in database.execute(
                "SELECT path FROM locations WHERE typeof(path) != 'text' OR instr(lower(path), '.swift') > 0")):
            raise ValueError(f"index contains Swift-derived locations while tools.enable_swift=false: "
                             f"{identity.name}/{identity.shard_id}")
        for kind, payload_json in database.execute(
                "SELECT kind, payload_json FROM entities "
                "WHERE typeof(payload_json) != 'text' OR NOT json_valid(payload_json) "
                "OR instr(lower(payload_json), 'swift') > 0 OR instr(payload_json, '\\u') > 0"):
            payload = json.loads(str(payload_json))
            if kind == "coverage_cell" and swift_coverage_cell_is_gap(payload):
                continue
            reject_swift_derived(payload, enabled=False, context=f"index {identity.name}/{identity.shard_id}")
        for (payload_json,) in database.execute(
                "SELECT payload_json FROM relations "
                "WHERE typeof(payload_json) != 'text' OR NOT json_valid(payload_json) "
                "OR instr(lower(payload_json), 'swift') > 0 OR instr(payload_json, '\\u') > 0"):
            reject_swift_derived(json.loads(str(payload_json)), enabled=False,
                                 context=f"index {identity.name}/{identity.shard_id}")
    if selected:
        # A selected view doesn't close relations over other shards, so it needs no list of open ones.
        if (
                database.execute("SELECT COUNT(DISTINCT identity) FROM entities").fetchone()[0],
                database.execute("SELECT COUNT(*) FROM relations").fetchone()[0]) != (
                sum(json.loads(metadata.get("entity_kind_counts", "{}")).values()),
                sum(json.loads(metadata.get("relation_kind_counts", "{}")).values())):
            raise ValueError(f"selected index row counts contradict metadata: {identity.name}/{identity.shard_id}")
        return ()
    # The database resolves the endpoints; a set of every identity grows with the shard.
    # One relation per set of missing endpoints is enough: every debug record points at its artifact.
    external_relations: dict[tuple[str, ...], str] = {}
    for relation_id, source_id, target_id, source_known, target_known in _open_relations(database):
        missing = tuple(dict.fromkeys(
            str(endpoint) for endpoint, known in ((source_id, source_known), (target_id, target_known)) if not known))
        external_relations.setdefault(missing, str(relation_id))
    return tuple((relation_id, missing, identity.shard_id) for missing, relation_id in external_relations.items())


_SQLITE_IN_CHUNK = 900


def _resolve_external_endpoints(
    admitted_paths: Iterable[Path],
    external_relations: Sequence[tuple[str, tuple[str, ...], str]],
) -> set[str]:
    unresolved = {endpoint for _, missing_endpoints, _ in external_relations for endpoint in missing_endpoints}
    if not unresolved:
        return unresolved
    for candidate in admitted_paths:
        if not unresolved:
            break
        if not candidate.is_file():
            continue
        ordered = sorted(unresolved)
        uri = f"{candidate.as_uri()}?mode=ro&immutable=1"
        with closing(sqlite3.connect(uri, uri=True, timeout=5.0)) as database:
            database.execute("PRAGMA trusted_schema=OFF")
            database.execute("PRAGMA cell_size_check=ON")
            database.execute("PRAGMA query_only=ON")
            entities = _entity_lookup(database)
            for start in range(0, len(ordered), _SQLITE_IN_CHUNK):
                chunk = ordered[start:start + _SQLITE_IN_CHUNK]
                placeholders = ",".join("?" * len(chunk))
                rows = database.execute(
                    f"SELECT identity FROM {entities} WHERE identity IN ({placeholders})",
                    chunk,
                )
                unresolved.difference_update(str(row[0]) for row in rows)
                if not unresolved:
                    break
    return unresolved


def _selected_custody_rows(database: sqlite3.Connection):
    from appsec_review.retrieval.source_resolution import source_native
    sql = (
        "SELECT DISTINCT path, file_sha256, producer_location_json FROM locations "
        "WHERE producer_location_json NOT IN ('{}', '{\"source_domain\":\"target\"}')"
    )
    for path, sha256, raw in database.execute(sql):
        native = source_native(json.loads(raw))
        if native:
            yield path, sha256, canonical_json(native)


def _verify_selected_custody(run_root: Path, manifest: Mapping[str, Any],
                             rows: Iterable[tuple[str, str, bytes]], selection: IndexSelection) -> None:
    from appsec_review.retrieval.source_resolution import verify_source_custody_fast
    from appsec_review.storage.validation import current_validation
    validation = current_validation(run_root)
    for path, sha256, raw in rows:
        native = json.loads(raw)
        producer, output = (("job_binary_evidence_indexing", "binary_pseudo_c")
                            if native["source_domain"] == "binary"
                            else ("job_tree_sitter_ast", "generated_source_backing"))
        if (producer, output) not in selection.custody_outputs:
            raise ValueError(f"selected source custody dependency is not selected: {producer}/{output}")
        key = ("source-custody", selection.sha256, hashlib.sha256(canonical_json({
            "native": native, "path": path, "sha256": sha256,
            "target_snapshot": manifest["target_snapshot"]})).hexdigest())
        if validation is not None and key in validation.records:
            continue
        verify_source_custody_fast(
            run_root,
            Path(manifest["target_root"]),
            target_snapshot=manifest["target_snapshot"],
            path=path,
            sha256=sha256,
            native=native,
        )
        if validation is not None:
            validation.records[key] = True
