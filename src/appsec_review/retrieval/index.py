"""Immutable SQLite/FTS index construction and accepted-manifest verification."""

from __future__ import annotations

from appsec_review.retrieval._query_work import connect_shard
from appsec_review.storage.validation import validation_operation

from collections import Counter
from contextlib import closing, contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass, field
from functools import cached_property
import hashlib
from itertools import islice
import json
import os
from pathlib import Path
import re
import sqlite3
from tempfile import TemporaryDirectory
from typing import Any, Iterable, Mapping, Sequence

from appsec_review.retrieval.model import EntityRecord, RelationRecord, canonical_json, sanitize_producer_data
from appsec_review.retrieval import dfd_controls
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.swift_policy import (
    is_swift_path, reject_swift_derived, swift_coverage_cell_is_gap, swift_enabled_from_run,
)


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


@dataclass
class _SelectedReceiptPolicy:
    selection: IndexSelection
    manifest: Mapping[str, Any]
    requested: Mapping[str, Any]
    capture: dict[bytes, SelectedShardFacts] | None = None
    replay: Mapping[bytes, SelectedShardFacts] | None = None
    _stack: ContextVar[tuple[Mapping[str, Any], ...]] = field(
        default_factory=lambda: ContextVar("selected_receipt_payloads", default=()))
    _summaries: ContextVar[Mapping[tuple[str, str], Any]] = field(
        default_factory=lambda: ContextVar("selected_receipt_summaries", default={}))

    @property
    def stack(self) -> tuple[Mapping[str, Any], ...]:
        return self._stack.get()

    @property
    def active(self) -> set[tuple[str, str]]:
        return {(raw["relative_path"], raw["sha256"]) for raw in self.stack}

    @cached_property
    def identity(self) -> str:
        return hashlib.sha256(canonical_json({
            "selection": self.selection.sha256, "manifest": self.manifest})).hexdigest()

    def _plan(self, root: Path, ref: Mapping[str, Any]):
        from appsec_review.runtime.consume import accepted_upstream, current_pins
        from appsec_review.runtime.inputs import producer_contract
        from appsec_review.runtime.datasets import shard_owner
        from appsec_review.indexing.inventory import compile_glob
        matches = [raw for raw in self.manifest["indexes"] if raw["relative_path"] == ref["path"]]
        for raw in matches:
            if ref.get("sha256") not in (None, raw["sha256"]):
                continue
            if self.selection.includes(raw):
                return "shard", raw
            producer = raw["producer"]["job"]
            if not any(job == producer for job, _ in self.selection.custody_outputs):
                continue
            accepted = accepted_upstream(root, producer)
            owned = shard_owner(producer_contract(root, accepted.handoff), raw["name"], raw["shard_id"])
            if (producer, owned.output_kind) in self.selection.custody_outputs:
                return "shard", raw
        if not matches:
            pins = current_pins(root)
            for producer, output in self.selection.custody_outputs:
                if pins is not None and producer not in pins:
                    continue
                accepted = accepted_upstream(root, producer, required=False)
                if accepted is None:
                    continue
                declarations = producer_contract(root, accepted.handoff)
                owned = next((item for item in declarations if item.output_kind == output), None)
                if owned is None or not any(compile_glob(pattern).fullmatch(ref["path"]) for pattern in owned.artifacts):
                    continue
                bound = next((item for item in accepted.handoff["artifacts"]
                              if item["path"] == ref["path"] and ref.get("sha256") in (None, item["sha256"])), None)
                if bound is not None:
                    return "output", (producer, output, bound)
        raise ValueError(f"receipt dependency is not selected or declared as custody: {ref['path']}")

    def _execute(self, root: Path, plan) -> None:
        from appsec_review.runtime.inputs import observe_output, observe_shard
        kind, value = plan
        if kind == "output":
            observe_output(root, *value)
            return
        observe_shard(root, value)
        if (value["relative_path"], value["sha256"]) not in self.active:
            if self.replay is not None:
                _preflight_payload(root, value, self)
            else:
                database, _ = _selected_payload(root, value, self)
                database.close()

    def admit_reference(self, root: Path, ref: Mapping[str, Any]) -> None:
        self._execute(root, self._plan(root, ref))

    def admit_metadata(self, root: Path, ref: Mapping[str, Any]) -> None:
        if any(raw["relative_path"] == ref["path"] or raw["sha256"] == ref.get("sha256")
               for raw in self.manifest["indexes"]):
            raise ValueError("indexed payload cannot be consumed as receipt control metadata")

    def metadata_reference(self, root: Path, relative: str) -> Mapping[str, Any] | None:
        from appsec_review.runtime.consume import accepted_upstream
        from appsec_review.storage.shared import REQUEST_SCHEMA, canonical_json as control_json
        source = self.stack[-1] if self.stack else self.requested
        accepted = accepted_upstream(root, source["producer"]["job"], required=False)
        if accepted is None:
            return None
        refs = accepted.handoff["artifacts"]
        exact = [ref for ref in refs if ref["path"] == relative]
        if len(exact) == 1:
            return exact[0]
        request = re.fullmatch(
            r"data/shared/requests/([a-zA-Z0-9_-]+)/([0-9a-f]{64})/([0-9a-f]{64})\.json", relative)
        if request is None:
            return None
        namespace, fingerprint, receipt_sha = request.groups()
        receipts = [ref for ref in refs if ref["sha256"] == receipt_sha and re.fullmatch(
            rf"data/jobs/[^/]+/attempts/[^/]+/shared/{re.escape(namespace)}/{fingerprint}\.json", ref["path"])]
        if len(receipts) != 1:
            return None
        payload = control_json({"schema": REQUEST_SCHEMA, "receipt": receipts[0]})
        return {"path": relative, "sha256": hashlib.sha256(payload).hexdigest(), "size_bytes": len(payload)}

    def admit_receipt(self, root: Path, value: Mapping[str, Any], *,
                      origin: Mapping[str, Any], origin_claim: Mapping[str, Any],
                      origin_ref: Mapping[str, Any]) -> None:
        from appsec_review.runtime.datasets import read_dataset_contract
        from appsec_review.indexing.inventory import compile_glob
        from appsec_review.indexing.derive import DERIVED_SCHEMA
        from appsec_review.storage.shared import _read
        declarations = (read_dataset_contract(origin_claim["dataset_contract"], origin["actor"]["job_id"])[1]
                        if origin["namespace"] == "derived-index" else ())
        metadata_object = (
            origin["namespace"] == "derived-index"
            and any(item.schema == DERIVED_SCHEMA and any(
                compile_glob(pattern).fullmatch(origin_ref["path"]) for pattern in item.artifacts)
                for item in declarations)
        )
        if metadata_object:
            self.admit_metadata(root, value["object"])
        plans = []
        for position, ref in enumerate((value["object"], *value["dependencies"])):
            if position == 0 and metadata_object:
                continue
            if (origin.get("layout") == "named-immutable"
                    and ref["path"] == f"data/shared/objects/{origin['object']['sha256']}"
                    and ref["sha256"] == origin["object"]["sha256"]):
                plans.append(self._plan(root, origin["object"]))
            else:
                plans.append(self._plan(root, ref))
        # Resolve all dependency permissions before any dependency payload is opened.
        for plan in plans:
            self._execute(root, plan)
        if metadata_object:
            document = _read(root, value["object"])
            expected = self.stack[-1] if self.stack else self.requested

            def identity(raw):
                if not isinstance(raw, Mapping) or not isinstance(raw.get("producer"), Mapping):
                    return None
                result = dict(raw)
                result["producer"] = {key: item for key, item in result["producer"].items()
                                      if key != "shared_receipt"}
                return canonical_json(result)

            if (document.get("schema") != DERIVED_SCHEMA
                    or document.get("fingerprint") != expected["fingerprint"]
                    or identity(document.get("index_identity", {})) != identity(expected)):
                raise ValueError("derived publication metadata does not bind the selected shard")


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


def _entity_equality_digest(record: EntityRecord, raw_payload: Mapping[str, Any]) -> str:
    loc_data: Mapping[str, Any] | None = None
    if record.location is not None:
        loc = record.location
        loc_data = {
            "target_snapshot": loc.target_snapshot, "path": loc.path, "file_sha256": loc.file_sha256,
            "start_byte": loc.start_byte, "end_byte": loc.end_byte,
            "start_line": loc.start_line, "end_line": loc.end_line,
            "start_column": loc.start_column, "end_column": loc.end_column,
            "producer_location": dict(loc.producer_location), "mapping_method": loc.mapping_method,
            "confidence": loc.confidence, "ambiguous": loc.ambiguous, "schema": loc.schema,
        }
    return hashlib.sha256(canonical_json({
        "identity": record.identity.value, "identity_kind": record.identity.kind.value,
        "identity_schema": record.identity.schema, "native_id": record.native_id,
        "name": record.name, "text": record.text, "payload": dict(raw_payload), "location": loc_data,
    })).hexdigest()


class IndexBuilder:
    """Build one deterministic read-only shard and atomically place it in the run."""

    def __init__(self, path: Path, *, name: str, fingerprint: str, target_snapshot: str,
                 shard_id: str = "default", batch_size: int = DEFAULT_WRITE_BATCH_SIZE,
                 control_rows: Iterable[dfd_controls.ControlRow] | None = None):
        if name not in INDEX_NAMES:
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
        self.coverage: list[tuple[str, str, str | None]] = []
        # Set by build(): identical records a producer emitted more than once, and the entities written.
        self.collapsed_identical_records = 0
        self.entity_count = 0
        self.max_live_entity_batch = 0
        self.max_live_relation_batch = 0

    def add_entity(self, value: EntityRecord) -> None:
        self.entities.append(value)

    def add_entities(self, values: Iterable[EntityRecord]) -> None:
        self._entity_streams.append(values)

    def add_relation(self, value: RelationRecord) -> None:
        self.relations.append(value)

    def add_relations(self, values: Iterable[RelationRecord]) -> None:
        self._relation_streams.append(values)

    def add_coverage(self, area: str, status: str, gap: str | None = None) -> None:
        if status not in {"complete", "partial", "unavailable", "stale"}:
            raise ValueError("invalid coverage status")
        self.coverage.append((area, status, gap))

    def _unique_entities(self) -> list[EntityRecord]:
        """Collapse repeated entities; one identity carrying different content is a producer bug."""

        unique: dict[str, EntityRecord] = {}
        for record in self.entities:
            previous = unique.setdefault(record.identity.value, record)
            if previous != record:
                raise ValueError(f"index shard {self.name}/{self.shard_id} has conflicting entities "
                                 f"for identity {record.identity.value}")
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
        for relation in self.relations:
            previous = unique.get(relation.relation_id)
            if previous is None or _relation_rank(relation) > _relation_rank(previous):
                unique[relation.relation_id] = relation
        return [unique[key] for key in sorted(unique)], len(self.relations) - len(unique)

    def build(self) -> str:
        """Build, make durable, hash once and publish one complete immutable shard.

        Phases, in order: write (private temp file, no journal/sync) -> fsync (the single
        durability point) -> hash -> adopt (hard-link into the content store) -> link (named
        path) -> custody (binding/receipt/request records). Returns only after custody.
        """
        from appsec_review.observability.spans import count_work, operation_phase
        from appsec_review.storage.atomic import timed_fsync
        from appsec_review.storage.shared import adopt_private_file, current, safe_path
        from appsec_review.storage.validation import remember_digest, validation_scope, verified_digest
        owner = current()
        if owner is not None:
            safe_path(owner.run_root, self.path.relative_to(owner.run_root).as_posix())
        self.max_live_entity_batch = 0
        self.max_live_relation_batch = 0
        has_streams = bool(self._entity_streams or self._relation_streams)
        entities: list[EntityRecord] = []
        relations: list[RelationRecord] = []
        merged_relations = 0
        if not has_streams:
            with operation_phase("index.prepare"):
                entities = self._unique_entities()
                relations, merged_relations = self._unique_relations()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        custody = owner is not None and self.path.is_relative_to(owner.run_root / "data" / "indices")
        with TemporaryDirectory(prefix=".building-", dir=self.path.parent) as directory:
            temporary = Path(directory) / "shard.sqlite"
            if has_streams:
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
            if custody:
                # Same private mode as the copying content-store path it replaces.
                os.chmod(temporary, 0o600)
            descriptor = os.open(temporary, os.O_RDONLY)
            try:
                timed_fsync(descriptor)
            finally:
                os.close(descriptor)
            with operation_phase("index.digest"):
                digest = file_sha256(temporary)
            if not custody:
                self._place(temporary, digest, None)
                return digest
            root = owner.run_root
            with validation_scope(root):
                remember_digest(root, temporary, digest)
                with operation_phase("index.publish"):
                    content = adopt_private_file(root, temporary, digest)
                self._place(safe_path(root, content["path"]), digest,
                            lambda: verified_digest(root, self.path, digest))
                with operation_phase("index.custody_bind"):
                    owner.named("index-shard", self.path, computed=True, expected_sha256=digest,
                                computation={
                                    "fingerprint": self.fingerprint, "name": self.name,
                                    "shard_id": self.shard_id, "target_snapshot": self.target_snapshot,
                                    "schema": INDEX_SCHEMA})
            return digest

    def attest_existing(self, expected_sha256: str | None = None) -> str:
        """Record custody of the already-built shard at ``self.path`` for the current attempt.

        A shard reused by its content-fingerprinted path was written by an earlier attempt (or a
        sibling unit of this dispatch). The reusing attempt verifies the bytes and records the same
        computed receipt ``build()`` records, so the shard has a producer receipt that is
        compatible with the current implementation. Without it, a repair admitted after an
        implementation change finds only the original attempt's receipt, which it holds
        incompatible, and consuming the shard through a manifest refuses. Outside an attempt (no
        shared-store owner) or outside ``data/indices`` this only verifies the digest.
        """
        from appsec_review.storage.shared import current
        if self.path.is_symlink() or not self.path.is_file():
            raise ValueError(f"index shard to reuse is unavailable: {self.name}/{self.shard_id}")
        digest = file_sha256(self.path)
        if expected_sha256 is not None and digest != expected_sha256:
            raise ValueError(f"reused index shard bytes differ from the recorded identity: {self.name}/{self.shard_id}")
        owner = current()
        if owner is None or not self.path.is_relative_to(owner.run_root / "data" / "indices"):
            return digest
        from appsec_review.observability.spans import operation_phase
        with operation_phase("index.custody_bind"):
            owner.named("index-shard", self.path, computed=True, expected_sha256=digest,
                        computation={
                            "fingerprint": self.fingerprint, "name": self.name,
                            "shard_id": self.shard_id, "target_snapshot": self.target_snapshot,
                            "schema": INDEX_SCHEMA})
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
        writing = operation_phase("index.sqlite_write").__enter__()
        database = sqlite3.connect(temporary)
        try:
            database.isolation_level = None
            for pragma in ("PRAGMA page_size=4096", "PRAGMA journal_mode=OFF", "PRAGMA synchronous=OFF",
                           "PRAGMA locking_mode=EXCLUSIVE"):
                database.execute(pragma)
            database.execute("BEGIN")
            for statement in _SHARD_TABLES:
                database.execute(statement)
            metadata = {
                "schema": INDEX_SCHEMA, "name": self.name, "fingerprint": self.fingerprint,
                "target_snapshot": self.target_snapshot, "shard_id": self.shard_id,
                "entity_kind_counts": json.dumps(dict(sorted(Counter(
                    item.identity.kind.value for item in entities).items()))),
                "relation_kind_counts": json.dumps(dict(sorted(Counter(
                    item.kind.value for item in relations).items()))),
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
                        record.native_id[:4096], record.name[:4096], record.text[:131072],
                        json.dumps(sanitize_producer_data(record.payload), sort_keys=True),
                    ) for record in chunk],
                )
            loc_batch: list[tuple[Any, ...]] = []
            for record in entities:
                if record.location is None:
                    continue
                loc = record.location
                loc_batch.append((
                    loc.location_id, record.identity.value, loc.target_snapshot, loc.path,
                    loc.file_sha256, loc.start_byte, loc.end_byte,
                    loc.start_line, loc.end_line, loc.start_column, loc.end_column,
                    json.dumps(sanitize_producer_data(loc.producer_location), sort_keys=True),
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
                database.executemany(
                    "INSERT INTO relations VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    [(
                        rel.relation_id, rel.kind.value, rel.source_id, rel.target_id,
                        int(rel.exact), rel.confidence, rel.ambiguity,
                        json.dumps(sanitize_producer_data(rel.payload or {}), sort_keys=True),
                    ) for rel in rel_chunk],
                )
            database.executemany("INSERT INTO coverage VALUES (?, ?, ?)", sorted(set(self.coverage)))
            if self._control_rows is not None:
                dfd_controls.write_lookup(database, self._control_rows)
            if self.name == "debug_symbols":
                from appsec_review.retrieval.debug_symbol_index import build_lookup
                build_lookup(database, entities)
            for statement in _SHARD_INDEXES:
                database.execute(statement)
            if self.name == "analysis":
                database.execute(_SYNTAX_LOOKUP)
            database.execute("COMMIT")
        finally:
            writing.__exit__(None, None, None)
            database.close()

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

        stage = sqlite3.connect(stage_path)
        try:
            stage.isolation_level = None
            for pragma in ("PRAGMA page_size=4096", "PRAGMA journal_mode=OFF", "PRAGMA synchronous=OFF",
                           "PRAGMA locking_mode=EXCLUSIVE"):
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
                        batch_by_id: dict[str, tuple[tuple[Any, ...], tuple[Any, ...] | None, str]] = {}
                        for record in batch:
                            identity = record.identity.value
                            raw_payload = dict(record.payload)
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
                            payload_json = json.dumps(sanitize_producer_data(raw_payload), sort_keys=True)
                            raw_json = json.dumps(raw_payload, sort_keys=True) if keep_raw_payload else None
                            loc_path = ""
                            loc_row: tuple[Any, ...] | None = None
                            if record.location is not None:
                                loc = record.location
                                loc_path = loc.path
                                loc_row = (
                                    loc.location_id, identity, loc.target_snapshot, loc.path,
                                    loc.file_sha256, loc.start_byte, loc.end_byte,
                                    loc.start_line, loc.end_line, loc.start_column, loc.end_column,
                                    json.dumps(sanitize_producer_data(loc.producer_location), sort_keys=True),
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
                        rel_by_id: dict[str, tuple[Any, ...]] = {}
                        for rel in rel_batch:
                            rid = rel.relation_id
                            p_json = json.dumps(sanitize_producer_data(rel.payload or {}), sort_keys=True)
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
                for pragma in ("PRAGMA page_size=4096", "PRAGMA journal_mode=OFF", "PRAGMA synchronous=OFF",
                               "PRAGMA locking_mode=EXCLUSIVE"):
                    database.execute(pragma)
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
                        [(r[0], r[1], r[2], r[3][:4096], r[4][:131072], r[5]) for r in rows],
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
_SHARD_INDEXES = (
    "CREATE INDEX relations_source ON relations(source_id, kind)",
    "CREATE INDEX relations_target ON relations(target_id, kind)",
)
_SYNTAX_LOOKUP = """CREATE INDEX syntax_lookup ON entities(
    json_extract(payload_json, '$.syntax.source_identity'),
    json_extract(payload_json, '$.syntax.category'),
    json_extract(payload_json, '$.syntax.written_name')
) WHERE kind='ast_node'"""


def _relation_rank(relation: RelationRecord) -> tuple[float, str]:
    return relation.confidence, json.dumps(sanitize_producer_data(relation.payload or {}), sort_keys=True)


def write_manifest(
    path: Path, *, run_id: str, target_snapshot: str, target_root: Path,
    indexes: Iterable[IndexIdentity], upstream_manifests: Iterable[Mapping[str, str]] = (),
) -> Mapping[str, Any]:
    values = sorted(indexes, key=lambda item: (item.name, item.shard_id))
    if len(values) != len({(item.name, item.shard_id) for item in values}):
        raise ValueError("manifest contains duplicate index shard identities")
    from appsec_review.storage.shared import current, consume_named
    owner = current()
    if owner is not None:
        for item in values:
            if item.relative_path.startswith("data/indices/"):
                consume_named(owner.run_root, owner.run_root / item.relative_path, namespace="index-shard",
                              expected_sha256=item.sha256)
            elif item.producer.get("shared_receipt") is not None:
                owner.consume_receipt(item.producer["shared_receipt"])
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
                           ) -> tuple[Mapping[str, Any], str]:
    """Authenticate the original manifest, optionally reading only a trusted root payload view.

    Ancestry envelopes and descriptors remain authenticated in selected views, but superseded
    ancestor payloads are availability, not this view's reads. Default verification is unchanged.
    """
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
    # Full/admitted contexts attest a different read surface. Selected verification starts with
    # fresh digests and admission checks; only its own recursive ancestry shares validation state.
    from appsec_review.storage.validation import isolated_validation_scope
    with isolated_validation_scope(Path(run_root), policy_identity="index-selection:" + selection.sha256):
        return _load_verified_manifest(run_root, path, expected_sha256, _seen, {}, selection=selection)


def _load_verified_manifest(run_root: Path, path: Path, expected_sha256: str | None = None,
                            _seen: frozenset[Path] = frozenset(),
                            verified: dict[tuple[Path, str], Mapping[str, Any]] | None = None,
                            *, selection: IndexSelection | None = None,
                            _payloads: bool = True,
                            ) -> tuple[Mapping[str, Any], str]:
    """Verify full manifests, or selected root payloads with authenticated ancestry envelopes.

    ``verified`` memoizes manifests already verified in full, keyed by path and content hash, so
    an ancestor shared by several upstream lineages is verified once per call. Selected views use
    an isolated operation and local memo; they never inherit external full/admitted attestations.
    """
    run_root = Path(run_root).resolve()
    if selection is not None:
        from appsec_review.storage.shared import safe_path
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
        return validation.records[manifest_key], actual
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
            from appsec_review.storage.shared import safe_path
            for raw in document["indexes"]:
                candidate = safe_path(run_root, raw["relative_path"])
                if not candidate.is_file():
                    raise ValueError("admitted index output is unavailable")
            validation.records[manifest_key] = document
            return document, actual
    swift_enabled = swift_enabled_from_run(run_root)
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
    seen: set[tuple[str, str]] = set()
    admitted_shard_paths: dict[tuple[str, str], Path] = {}
    external_relations: list[tuple[str, tuple[str, ...], str]] = []
    from contextlib import nullcontext
    from appsec_review.storage.validation import isolated_validation_scope
    shared_policy_ctx = (
        isolated_validation_scope(
            run_root,
            policy_identity="receipt-read:" + _SelectedReceiptPolicy(selection, document, {}).identity,
        )
        if selection is not None and _payloads
        else nullcontext()
    )
    with shared_policy_ctx:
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
            from appsec_review.storage.shared import safe_path
            candidate = safe_path(run_root, identity.relative_path)
            if selection is not None:
                if not isinstance(identity.producer.get("job"), str):
                    raise ValueError("selected manifest descriptor has no producer identity")
                if not _payloads or not selection.includes(raw):
                    continue
                from appsec_review.storage.shared import receipt_read_scope
                policy = _SelectedReceiptPolicy(selection, document, raw)
                with receipt_read_scope(run_root, policy):
                    database, _ = _selected_payload(run_root, raw, policy)
                    database.close()
                for summary_shard_key, (admitted_path, shard_relations) in policy._summaries.get().items():
                    if summary_shard_key not in admitted_shard_paths:
                        admitted_shard_paths[summary_shard_key] = admitted_path
                        external_relations.extend(shard_relations)
                continue
            candidate = _verify_payload_publication(run_root, identity)
            summary_shard_key = (identity.relative_path, identity.sha256)
            summary_key = ("shard", canonical_json({
                "identity": raw, "target_snapshot": document.get("target_snapshot"),
                "swift_enabled": swift_enabled,
                **({"selection_sha256": selection.sha256} if selection is not None else {}),
            }).decode("utf-8"), identity.sha256)
            if validation is not None and summary_key in validation.records:
                cached_relations = validation.records[summary_key]
                admitted_shard_paths[summary_shard_key] = candidate
                external_relations.extend(cached_relations)
                continue
            count_work("shard_validations")
            uri = f"file:{candidate.as_posix()}?mode=ro&immutable=1"
            with closing(connect_shard(uri)) as database:
                shard_relations = _validate_payload_database(
                    run_root, database, identity, document, swift_enabled=swift_enabled)
                admitted_shard_paths[summary_shard_key] = candidate
                external_relations.extend(shard_relations)
                if validation is not None:
                    validation.records[summary_key] = shard_relations
    if external_relations:
        unresolved_endpoints = _resolve_external_endpoints(admitted_shard_paths.values(), external_relations)
        if unresolved_endpoints:
            for relation_id, missing_endpoints, shard_id in external_relations:
                if any(endpoint in unresolved_endpoints for endpoint in missing_endpoints):
                    label = (
                        "selected relation endpoint unavailable or unadmitted"
                        if selection is not None
                        else "relation closure mismatch"
                    )
                    raise ValueError(f"{label}: {shard_id}/{relation_id}")
    verified[(resolved, cache_identity)] = document
    if validation is not None:
        validation.records[manifest_key] = document
    return document, actual


def _selected_policy(run_root, shard, selection, manifest, **kwargs):
    if not selection.includes(shard):
        raise ValueError("index is outside the selected source view")
    if manifest.get("run_id") != Path(run_root).name:
        raise ValueError("selected shard manifest belongs to another run")
    return _SelectedReceiptPolicy(selection, manifest, shard, **kwargs)


def open_selected_shard(run_root: Path, shard: Mapping[str, Any], *, selection: IndexSelection,
                        manifest: Mapping[str, Any], capture: dict[bytes, SelectedShardFacts] | None = None
                        ) -> sqlite3.Connection:
    """Open selected data under the current read scope, never a retained admission context."""
    from appsec_review.storage.shared import receipt_read_scope
    policy = _selected_policy(run_root, shard, selection, manifest, capture=capture)
    with receipt_read_scope(run_root, policy):
        database, _ = _selected_payload(run_root, shard, policy)
        return database


def _preflight_selected_shard(run_root: Path, shard: Mapping[str, Any], *, selection: IndexSelection,
                             manifest: Mapping[str, Any], facts: Mapping[bytes, SelectedShardFacts]) -> None:
    """Repeat the selected publication, dependency, source and grant checks without reading SQLite rows."""
    from appsec_review.storage.shared import receipt_read_scope
    policy = _selected_policy(run_root, shard, selection, manifest, replay=facts)
    with receipt_read_scope(run_root, policy):
        _preflight_payload(run_root, shard, policy)


def _verify_payload_publication(run_root: Path, identity: IndexIdentity) -> Path:
    from appsec_review.storage.shared import safe_path, verify_receipt, consume_named, current
    from appsec_review.storage.validation import verified_digest
    candidate = safe_path(run_root, identity.relative_path)
    if identity.relative_path.startswith("data/shared/"):
        receipt = verify_receipt(run_root, identity.producer["shared_receipt"])
        owner = current()
        if owner is not None:
            owner.consume_receipt(identity.producer["shared_receipt"])
        if not any(item["path"] == identity.relative_path and item["sha256"] == identity.sha256
                   for item in receipt["dependencies"]):
            raise ValueError("shared index is not bound to its producing receipt")
    if not candidate.is_file():
        raise ValueError(f"index is unavailable: {identity.name}")
    if verified_digest(run_root, candidate, identity.sha256) != identity.sha256:
        raise ValueError(f"index integrity mismatch: {identity.name}")
    if identity.relative_path.startswith("data/indices/"):
        consume_named(run_root, candidate, namespace="index-shard", expected_sha256=identity.sha256)
    return candidate


def _validate_payload_database(run_root: Path, database: sqlite3.Connection, identity: IndexIdentity,
                               manifest: Mapping[str, Any], *, swift_enabled: bool,
                               selection: IndexSelection | None = None, custody_rows=None):
    metadata = dict(database.execute("SELECT key, value FROM metadata"))
    if (metadata.get("schema"), metadata.get("name"), metadata.get("fingerprint"),
            metadata.get("shard_id", "default")) != (
            identity.schema, identity.name, identity.fingerprint, identity.shard_id):
        raise ValueError(f"index metadata mismatch: {identity.name}/{identity.shard_id}")
    if metadata.get("target_snapshot") != manifest.get("target_snapshot"):
        raise ValueError(f"index target snapshot mismatch: {identity.name}/{identity.shard_id}")
    if selection is not None:
        _verify_selected_custody(run_root, manifest,
                                 _selected_custody_rows(database) if custody_rows is None else custody_rows, selection)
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
    local_entities = {str(row[0]) for row in database.execute("SELECT identity FROM entities")}
    entity_count = len(local_entities)
    relation_count = 0
    external_relations: list[tuple[str, tuple[str, ...], str]] = []
    for row in database.execute("SELECT relation_id, source_id, target_id FROM relations"):
        relation_count += 1
        source_id = str(row[1])
        target_id = str(row[2])
        source_missing = source_id not in local_entities
        target_missing = target_id not in local_entities
        if source_missing or target_missing:
            if source_missing and target_missing and source_id != target_id:
                missing: tuple[str, ...] = (source_id, target_id)
            elif source_missing:
                missing = (source_id,)
            else:
                missing = (target_id,)
            external_relations.append((str(row[0]), missing, identity.shard_id))
    local_entities.clear()
    del local_entities
    if selection is not None and (entity_count, relation_count) != (
            sum(json.loads(metadata.get("entity_kind_counts", "{}")).values()),
            sum(json.loads(metadata.get("relation_kind_counts", "{}")).values())):
        raise ValueError(f"selected index row counts contradict metadata: {identity.name}/{identity.shard_id}")
    return tuple(external_relations)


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
        ordered = sorted(unresolved)
        uri = f"{candidate.as_uri()}?mode=ro&immutable=1"
        with closing(sqlite3.connect(uri, uri=True, timeout=5.0)) as database:
            database.execute("PRAGMA trusted_schema=OFF")
            database.execute("PRAGMA cell_size_check=ON")
            database.execute("PRAGMA query_only=ON")
            for start in range(0, len(ordered), _SQLITE_IN_CHUNK):
                chunk = ordered[start:start + _SQLITE_IN_CHUNK]
                placeholders = ",".join("?" * len(chunk))
                rows = database.execute(
                    f"SELECT identity FROM entities WHERE identity IN ({placeholders})",
                    chunk,
                )
                unresolved.difference_update(str(row[0]) for row in rows)
                if not unresolved:
                    break
    return unresolved


@contextmanager
def _selected_publication(run_root: Path, raw: Mapping[str, Any], policy: _SelectedReceiptPolicy):
    from appsec_review.runtime.inputs import observe_shard
    identity = IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))})
    observe_shard(run_root, raw)
    token = policy._stack.set((*policy.stack, raw))
    try:
        yield identity, _verify_payload_publication(run_root, identity)
    finally:
        policy._stack.reset(token)


def _facts_key(raw, policy):
    # Bind facts to the exact selection, manifest and entire descriptor, not a shared blob alone.
    return hashlib.sha256(canonical_json([policy.identity, raw])).digest()


def _preflight_payload(run_root: Path, raw: Mapping[str, Any], policy: _SelectedReceiptPolicy) -> None:
    with _selected_publication(run_root, raw, policy):
        facts = policy.replay.get(_facts_key(raw, policy))
        if facts is None or facts.swift_enabled != swift_enabled_from_run(run_root):
            raise ValueError("selected shard has no verified SQL facts for the current view and policy")
        _verify_selected_custody(run_root, policy.manifest, facts.custody, policy.selection)


def _selected_payload(run_root: Path, raw: Mapping[str, Any], policy: _SelectedReceiptPolicy):
    from appsec_review.observability.spans import count_work
    with _selected_publication(run_root, raw, policy) as (identity, path):
        database = connect_shard(f"{path.as_uri()}?mode=ro&immutable=1", timeout=0.1)
        try:
            database.row_factory = sqlite3.Row
            database.execute("PRAGMA query_only=ON")
            count_work("shard_validations")
            swift_enabled = swift_enabled_from_run(run_root)
            rows = _selected_custody_rows(database)
            if policy.capture is not None:
                rows = tuple(dict.fromkeys(rows))
            relations = _validate_payload_database(
                run_root, database, identity, policy.manifest, swift_enabled=swift_enabled,
                selection=policy.selection, custody_rows=rows)
            if policy.capture is not None:
                policy.capture[_facts_key(raw, policy)] = SelectedShardFacts(swift_enabled, rows)
            policy._summaries.set({**policy._summaries.get(), (identity.relative_path, identity.sha256):
                                   (path, relations)})
            return database, relations
        except BaseException:
            database.close()
            raise


def _selected_custody_rows(database: sqlite3.Connection):
    from appsec_review.retrieval.source_resolution import source_native
    for path, sha256, raw in database.execute("SELECT path, file_sha256, producer_location_json FROM locations"):
        native = source_native(json.loads(raw))
        if native:
            yield path, sha256, canonical_json(native)


def _verify_selected_custody(run_root: Path, manifest: Mapping[str, Any],
                             rows: Iterable[tuple[str, str, bytes]], selection: IndexSelection) -> None:
    from appsec_review.retrieval.source_resolution import read_source_bytes
    from appsec_review.runtime.consume import accepted_upstream
    from appsec_review.runtime.inputs import observe_output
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
        reference = native["source_backing"]
        accepted = accepted_upstream(run_root, producer)
        if not any(item["path"] == reference["path"] and item["sha256"] == reference["sha256"]
                   for item in accepted.handoff["artifacts"]):
            raise ValueError("selected source backing is not bound to its admitted producer")
        observe_output(run_root, producer, output, reference)
        read_source_bytes(run_root, Path(manifest["target_root"]), target_snapshot=manifest["target_snapshot"],
                          path=path, sha256=sha256, native=native)
        if validation is not None:
            validation.records[key] = True
