from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from contextlib import ExitStack
from dataclasses import asdict
import hashlib
import heapq
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile
from typing import Any, Mapping

from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationKind,
    RelationRecord, SourceLocation,
)
from appsec_review.retrieval.index import (
    INDEX_SCHEMA,
    _SHARD_INDEXES,
    _SHARD_TABLES,
    _SORTED_JSON_ENCODER,
    _SYNTAX_LOOKUP,
    _make_fast_sanitizer,
    _relation_rank,
)
from appsec_review.storage import file_sha256
from appsec_review.storage.atomic import timed_fsync

from .cfg import CFG_SCHEMA, FileCfgResult, GuardDominator, synthesize_file_cfg, write_scope_cfg_artifacts
from .model import GrammarLock, Scope, is_vendor_source_path
from .projection import DEFINITIONS, project
from appsec_review.review.dispositions import FIRST_PARTY, SourceDispositions
from appsec_review.retrieval.syntax_contract import SCHEMA as PROJECTION_SCHEMA

# Per-file records of non-first-party files the node budget did not cover (``counts.excluded_files``), so a
# consumer can name the exclusion instead of reporting the file as ``ast_unavailable``. The disposition
# counts stay authoritative; the record list is bounded.
MAX_EXCLUDED_FILE_RECORDS = 10000
DEFAULT_SORT_CHUNK_LINES = 16_384


NORMALIZER_SCHEMA = "appsec-review/tree-sitter-normalizer/1"

_SPACE_KEEPING_LINE_ENDINGS = bytes(b if b in (0x0A, 0x0D) else 0x20 for b in range(256))
_HWS_COMMENT = rb"(?:[ \t]|/\*[^*\r\n]*\*+(?:[^/*\r\n][^*\r\n]*\*+)*/)*"
_LINE_TRAIL = _HWS_COMMENT + rb"(?://[^\r\n]*)?"
_WS_COMMENT = rb"(?:[ \t\r\n]|/\*[\s\S]*?\*/|//[^\r\n]*(?:\r?\n|\Z))*"
_CPP_COND = (
    rb"(?:ifdef[ \t]+__cplusplus"
    rb"|if[ \t]+\(?[ \t]*(?:defined(?:[ \t]*\([ \t]*__cplusplus[ \t]*\)|[ \t]+__cplusplus)|__cplusplus)[ \t]*\)?)"
)
_GUARD_IF = rb"^[ \t]*#[ \t]*" + _CPP_COND + _LINE_TRAIL + rb"\r?\n"
_GUARD_ENDIF = rb"[ \t]*#[ \t]*endif\b" + _LINE_TRAIL + rb"(?=\r?\n|\Z)"
_OPEN_EXTERN_C_GUARD = (
    _GUARD_IF
    + _WS_COMMENT
    + rb"extern"
    + _WS_COMMENT
    + rb'"C"'
    + _WS_COMMENT
    + rb"\{"
    + _WS_COMMENT
    + rb"(?<=\n)"
    + _GUARD_ENDIF
)
_CLOSE_EXTERN_C_GUARD = (
    _GUARD_IF
    + _WS_COMMENT
    + rb"\}"
    + _HWS_COMMENT
    + rb";?"
    + _WS_COMMENT
    + rb"(?<=\n)"
    + _GUARD_ENDIF
)
_LEX_OR_EXTERN_C_GUARD_RE = re.compile(
    rb"/\*[\s\S]*?\*/"
    rb"|//[^\r\n]*"
    rb'|R"([^()\\\s]{0,16})\([\s\S]*?\)\1"'
    rb'|"(?:\\[\s\S]|[^"\\\r\n])*"'
    rb"|'(?:\\[\s\S]|[^'\\\r\n])*'"
    rb"|(?P<open>" + _OPEN_EXTERN_C_GUARD + rb")"
    rb"|(?P<close>" + _CLOSE_EXTERN_C_GUARD + rb")",
    re.MULTILINE,
)


def neutralize_cpp_extern_c_guards(data: bytes) -> bytes:
    """Blank matched ``#ifdef __cplusplus`` ``extern "C" {`` / ``}`` guards with equal-byte spaces.

    Preserves exact file byte length and all ``\r``/``\n`` byte positions so every AST node's
    byte offsets, line numbers, column numbers, and underlying file SHA-256 provenance remain intact.
    """
    if b"__cplusplus" not in data:
        return data
    open_stack: list[tuple[int, int]] = []
    matched_spans: list[tuple[int, int]] = []
    for match in _LEX_OR_EXTERN_C_GUARD_RE.finditer(data):
        kind = match.lastgroup
        if kind == "open":
            open_stack.append(match.span("open"))
        elif kind == "close" and open_stack:
            matched_spans.append(open_stack.pop())
            matched_spans.append(match.span("close"))
    if not matched_spans:
        return data
    buf = bytearray(data)
    for start, end in matched_spans:
        buf[start:end] = data[start:end].translate(_SPACE_KEEPING_LINE_ENDINGS)
    return bytes(buf)


class _StreamingAnalysisIndexBuilder(IndexBuilder):
    """Stream sorted analysis shard rows into SQLite without materializing full-scope row lists."""

    def _unique_entities(self) -> list[EntityRecord]:
        unique: dict[str, EntityRecord] = {}
        raw: list[Any] = self.entities
        total = len(raw)
        for idx in range(total):
            record: EntityRecord = raw[idx]
            raw[idx] = None
            previous = unique.setdefault(record.identity.value, record)
            if previous != record:
                raise ValueError(
                    f"index shard {self.name}/{self.shard_id} has conflicting entities "
                    f"for identity {record.identity.value}"
                )
        raw.clear()
        self.collapsed_identical_records = total - len(unique)
        self.entity_count = len(unique)
        return [unique.pop(key) for key in sorted(unique)]

    def _unique_relations(self) -> tuple[list[RelationRecord], int]:
        unique: dict[str, RelationRecord] = {}
        raw: list[Any] = self.relations
        total = len(raw)
        for idx in range(total):
            relation: RelationRecord = raw[idx]
            raw[idx] = None
            previous = unique.get(relation.relation_id)
            if previous is None or _relation_rank(relation) > _relation_rank(previous):
                unique[relation.relation_id] = relation
        raw.clear()
        merged = total - len(unique)
        return [unique.pop(key) for key in sorted(unique)], merged

    def _write_database(
        self,
        temporary: Path,
        entities: list[EntityRecord],
        relations: list[RelationRecord],
        merged_relations: int,
    ) -> None:
        from appsec_review.observability.spans import operation_phase

        sanitize = _make_fast_sanitizer()
        encode = _SORTED_JSON_ENCODER.encode

        def _cached_payload_json(
            payload: Mapping[str, Any] | None,
            cache: dict[int, tuple[Mapping[str, Any], str]],
        ) -> str:
            actual: Mapping[str, Any] = payload if payload is not None else {}
            key = id(actual)
            cached = cache.get(key)
            if cached is not None and cached[0] is actual:
                return cached[1]
            encoded = encode(sanitize(actual))
            if len(cache) < 16_384:
                cache[key] = (actual, encoded)
            return encoded

        writing = operation_phase("index.sqlite_write").__enter__()
        database = sqlite3.connect(temporary)
        try:
            database.isolation_level = None
            for pragma in (
                # Entity rows run past the quarter-page limit a 4 KiB page keeps inline, so each one
                # took a whole overflow page and the shard doubled in size.
                "PRAGMA page_size=16384",
                "PRAGMA journal_mode=OFF",
                "PRAGMA synchronous=OFF",
                "PRAGMA locking_mode=EXCLUSIVE",
                "PRAGMA temp_store=MEMORY",
                "PRAGMA cache_size=-65536",
            ):
                database.execute(pragma)
            database.execute("BEGIN")
            for statement in _SHARD_TABLES:
                database.execute(statement)
            metadata = {
                "schema": INDEX_SCHEMA,
                "name": self.name,
                "fingerprint": self.fingerprint,
                "target_snapshot": self.target_snapshot,
                "shard_id": self.shard_id,
                "entity_kind_counts": json.dumps(
                    dict(sorted(Counter(item.identity.kind.value for item in entities).items()))
                ),
                "relation_kind_counts": json.dumps(
                    dict(sorted(Counter(item.kind.value for item in relations).items()))
                ),
                "relation_duplicates_merged": str(merged_relations),
            }
            database.executemany("INSERT INTO metadata VALUES (?, ?)", sorted(metadata.items()))

            entity_payload_cache: dict[int, tuple[Mapping[str, Any], str]] = {}
            database.executemany(
                "INSERT INTO entities VALUES (?, ?, ?, ?, ?, ?)",
                (
                    (
                        record.identity.value,
                        record.identity.kind.value,
                        record.native_id[:4096],
                        record.name[:4096],
                        record.text[:131072],
                        _cached_payload_json(record.payload, entity_payload_cache),
                    )
                    for record in entities
                ),
            )
            entity_payload_cache.clear()

            database.executemany(
                "INSERT INTO locations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    (
                        record.location.location_id,
                        record.identity.value,
                        record.location.target_snapshot,
                        record.location.path,
                        record.location.file_sha256,
                        record.location.start_byte,
                        record.location.end_byte,
                        record.location.start_line,
                        record.location.end_line,
                        record.location.start_column,
                        record.location.end_column,
                        encode(sanitize(record.location.producer_location)),
                        record.location.mapping_method,
                        record.location.confidence,
                        int(record.location.ambiguous),
                    )
                    for record in entities
                    if record.location is not None
                ),
            )

            raw_entities: list[Any] = entities

            def _iter_search_rows() -> Iterator[tuple[str, str, str, str]]:
                for idx in range(len(raw_entities)):
                    record: EntityRecord = raw_entities[idx]
                    raw_entities[idx] = None
                    location_path = record.location.path if record.location is not None else ""
                    yield (record.identity.value, record.name, location_path, record.text)

            database.executemany(
                "INSERT INTO search_fts(identity, name, path, text) VALUES (?, ?, ?, ?)",
                _iter_search_rows(),
            )

            relation_payload_cache: dict[int, tuple[Mapping[str, Any], str]] = {}
            raw_relations: list[Any] = relations

            def _iter_relation_rows() -> Iterator[tuple[str, str, str, str, int, float, str | None, str]]:
                for idx in range(len(raw_relations)):
                    relation: RelationRecord = raw_relations[idx]
                    raw_relations[idx] = None
                    yield (
                        relation.relation_id,
                        relation.kind.value,
                        relation.source_id,
                        relation.target_id,
                        int(relation.exact),
                        relation.confidence,
                        relation.ambiguity,
                        _cached_payload_json(relation.payload, relation_payload_cache),
                    )

            database.executemany(
                "INSERT INTO relations VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                _iter_relation_rows(),
            )
            relation_payload_cache.clear()

            database.executemany("INSERT INTO coverage VALUES (?, ?, ?)", sorted(set(self.coverage)))
            self.coverage.clear()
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


class _SortedJsonlWriter:
    """Stream normalized JSONL rows in sorted byte order without retaining full scopes in RAM."""

    _MAX_MERGE_FAN_IN = 64

    def __init__(self, *, spill_parent: Path, chunk_lines: int = DEFAULT_SORT_CHUNK_LINES) -> None:
        if chunk_lines < 1:
            raise ValueError("sort chunk line bound must be positive")
        self._spill_parent = Path(spill_parent)
        self._chunk_lines = chunk_lines
        self._buffer: list[bytes] = []
        self._spill_dir: tempfile.TemporaryDirectory[str] | None = None
        self._spill_paths: list[Path] = []
        self._spill_seq = 0

    def __enter__(self) -> _SortedJsonlWriter:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def append(self, line: bytes) -> None:
        self._buffer.append(line)
        if len(self._buffer) >= self._chunk_lines:
            self._flush_spill()

    def _ensure_spill_dir(self) -> Path:
        if self._spill_dir is None:
            self._spill_parent.mkdir(parents=True, exist_ok=True)
            self._spill_dir = tempfile.TemporaryDirectory(prefix=".tmp-spills-", dir=self._spill_parent)
        return Path(self._spill_dir.name)

    def _next_spill_path(self) -> Path:
        root = self._ensure_spill_dir()
        path = root / f"chunk-{self._spill_seq:06d}.jsonl"
        self._spill_seq += 1
        return path

    def _flush_spill(self) -> None:
        if not self._buffer:
            return
        self._buffer.sort()
        spill_path = self._next_spill_path()
        with spill_path.open("wb") as handle:
            handle.writelines(self._buffer)
        self._spill_paths.append(spill_path)
        self._buffer.clear()

    def _compact_spills(self) -> None:
        while len(self._spill_paths) > self._MAX_MERGE_FAN_IN:
            compacted: list[Path] = []
            for offset in range(0, len(self._spill_paths), self._MAX_MERGE_FAN_IN):
                batch = self._spill_paths[offset : offset + self._MAX_MERGE_FAN_IN]
                if len(batch) == 1:
                    compacted.append(batch[0])
                    continue
                merged_path = self._next_spill_path()
                with ExitStack() as stack, merged_path.open("wb") as out_handle:
                    streams = [stack.enter_context(item.open("rb")) for item in batch]
                    for line in heapq.merge(*streams):
                        out_handle.write(line)
                for item in batch:
                    item.unlink(missing_ok=True)
                compacted.append(merged_path)
            self._spill_paths = compacted

    def write_sorted(self, path: Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        if self._buffer:
            self._buffer.sort()
        self._compact_spills()
        descriptor, temporary = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
        try:
            with os.fdopen(descriptor, "wb") as stream, ExitStack() as stack:
                if not self._spill_paths:
                    stream.writelines(self._buffer)
                else:
                    iterators: list[Any] = [
                        stack.enter_context(spill_path.open("rb")) for spill_path in self._spill_paths
                    ]
                    if self._buffer:
                        iterators.append(iter(self._buffer))
                    for line in heapq.merge(*iterators):
                        stream.write(line)
                stream.flush()
                timed_fsync(stream.fileno())
            os.replace(temporary, path)
        except BaseException:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
            raise
        finally:
            self.close()

    def close(self) -> None:
        self._buffer.clear()
        self._spill_paths.clear()
        if self._spill_dir is not None:
            try:
                self._spill_dir.cleanup()
            except OSError:
                pass
            self._spill_dir = None


def _iter_records(container_output: Mapping[str, Any], *, consume_input: bool) -> Iterator[Mapping[str, Any]]:
    raw_records = container_output.get("records", ())
    if consume_input and isinstance(raw_records, list):
        pending = list(reversed(raw_records))
        raw_records.clear()
        while pending:
            yield pending.pop()
    else:
        yield from raw_records


def reusable_shard(
    metadata_path: Path,
    artifact_path: Path,
    index_path: Path,
    fingerprint: str,
    *,
    run_root: Path | None = None,
) -> Mapping[str, Any] | None:
    if not (metadata_path.is_file() and artifact_path.is_file() and index_path.is_file()):
        return None
    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if (metadata.get("fingerprint") != fingerprint or
        file_sha256(artifact_path) != metadata.get("artifact", {}).get("sha256") or
        file_sha256(index_path) != metadata.get("index_identity", {}).get("sha256")):
        return None
    cfg_refs = metadata.get("cfg_artifacts")
    if isinstance(cfg_refs, Mapping):
        resolved_root = run_root
        if resolved_root is None:
            resolved_root = next(
                (parent.parent for parent in metadata_path.parents if parent.name == "jobs"),
                metadata_path.parents[3] if len(metadata_path.parents) >= 4 else metadata_path.parent,
            )
        for key in ("manifest", "nodes", "edges"):
            ref = cfg_refs.get(key)
            if not isinstance(ref, Mapping):
                return None
            ref_path = resolved_root / str(ref.get("path", ""))
            if not ref_path.is_file() or file_sha256(ref_path) != ref.get("sha256"):
                return None
    return metadata


def attest_reused_shard(run_root: Path, index_path: Path, metadata: Mapping[str, Any], *,
                        target_snapshot: str) -> None:
    """Register custody of a reused scope shard under the current attempt.

    ``reusable_shard`` verified the shard's bytes against its metadata, so the reusing attempt stands
    behind the same computation and records it exactly as ``IndexBuilder.build`` does for a shard it
    writes. Without this, only the original attempt's receipt exists; under a repair admission after
    an implementation change that receipt is incompatible, and consuming the shard through a manifest
    refuses ("repair cannot relabel an unresolved or incompatible named computation as legacy").
    """
    identity = metadata["index_identity"]
    IndexBuilder(index_path, name=str(identity["name"]), fingerprint=str(metadata["fingerprint"]),
                 target_snapshot=target_snapshot, shard_id=str(identity["shard_id"])).attest_existing(str(identity["sha256"]))


def node_identity(target_snapshot: str, scope: Scope, grammar: GrammarLock,
                  path: str, file_sha256: str, node: Mapping[str, Any]) -> LogicalIdentity:
    return LogicalIdentity.derive(EntityKind.AST_NODE, target_snapshot, {
        "scope_id": scope.scope_id, "grammar_sha256": grammar.sha256, "path": path,
        "file_sha256": file_sha256, "ordinal_path": list(node["ordinal_path"]),
        "type": node["type"], "start_byte": node["start_byte"], "end_byte": node["end_byte"],
    })


def normalize_scope(*, run_root: Path, target_snapshot: str, scope: Scope, grammar: GrammarLock,
                    fingerprint: str, container_output: Mapping[str, Any], producer: Mapping[str, Any],
                    artifact_path: Path, index_path: Path,
                    source_bytes: Mapping[str, bytes] | None = None,
                    dispositions: SourceDispositions | None = None,
                    cfg_dir: Path | None = None,
                    consume_input: bool = False,
                    sort_chunk_lines: int = DEFAULT_SORT_CHUNK_LINES,
                    skip_vendor_ast: bool = False,
                    ) -> tuple[Mapping[str, Any], IndexIdentity, Mapping[str, Any]]:
    """Normalize one scope's container output into its ``analysis`` shard.

    A file's disposition comes from the planned scope file (``plan_scopes``) or, failing that, from
    ``dispositions``. A non-first-party file the node budget did not cover is a per-disposition count
    (``excluded_files_by_disposition``), never a gap; its coverage row says why it is partial (T-5016).
    """
    if container_output.get("schema") != "appsec-review/tree-sitter-container-output/1":
        raise ValueError("unsupported Tree-sitter container output schema")
    if container_output.get("scope_id") != scope.scope_id or container_output.get("language") != scope.language:
        raise ValueError("Tree-sitter output scope identity mismatch")
    from appsec_review.jobs.delivery_scope import scope_fields, source_in_scope
    from appsec_review.retrieval.source_resolution import source_native
    sources = {str(item["path"]): item for item in scope.files}
    if any(not source_in_scope(item) for item in sources.values()):
        raise ValueError("out-of-scope source entered AST normalization")
    accepted = {path: str(item["sha256"]) for path, item in sources.items()}

    def disposition_of(path: str) -> str:
        item = sources[path]
        value = item.get("disposition")
        if value:
            return str(value)
        ownership_path = str(item.get("workspace_path", path)) if item.get("source_backing") else path
        return dispositions.classify(ownership_path) if dispositions is not None else FIRST_PARTY

    vendor_paths: dict[str, str] = {}
    if skip_vendor_ast:
        for cand_path, cand_item in sources.items():
            ownership_path = (
                str(cand_item.get("workspace_path", cand_path))
                if cand_item.get("source_backing")
                else cand_path
            )
            raw_kind = disposition_of(cand_path)
            if is_vendor_source_path(ownership_path, disposition=raw_kind) or (
                ownership_path != cand_path and is_vendor_source_path(cand_path, disposition=raw_kind)
            ):
                vendor_paths[cand_path] = raw_kind if raw_kind != FIRST_PARTY else "vendored"

    files_by_disposition: dict[str, int] = {}
    nodes_by_disposition: dict[str, int] = {}
    excluded_by_disposition: dict[str, int] = {}
    excluded_files: list[dict[str, str]] = []
    gaps = [f"{item.get('path')}: {item.get('reason')}" for item in scope.exclusions]
    diagnostics = files_parsed = bytes_parsed = nodes_parsed = 0
    cfg_functions_built = cfg_nodes_emitted = cfg_edges_emitted = cfg_guards_classified = 0
    cfg_functions_with_parameters = 0
    cfg_partial_functions = cfg_truncated_functions = cfg_unmodeled_constructs = 0
    cfg_languages_set: set[str] = set()
    cfg_file_results: list[FileCfgResult] = []
    builder: IndexBuilder = (
        _StreamingAnalysisIndexBuilder(
            index_path,
            name="analysis",
            fingerprint=fingerprint,
            target_snapshot=target_snapshot,
            shard_id=scope.scope_id,
        )
        if consume_input
        else IndexBuilder(
            index_path,
            name="analysis",
            fingerprint=fingerprint,
            target_snapshot=target_snapshot,
            shard_id=scope.scope_id,
        )
    )
    has_source_bytes = source_bytes is not None
    mutable_sources = source_bytes if (consume_input and isinstance(source_bytes, dict)) else None
    producer = {**producer, "tree_sitter_cfg": CFG_SCHEMA}
    if has_source_bytes:
        producer = {**producer, "syntax_projection": PROJECTION_SCHEMA}
    seen_files: set[str] = set()
    contains_payload_cache: dict[tuple[Any, int], dict[str, Any]] = {}
    flows_payload_cache: dict[tuple[str, str | None], dict[str, Any]] = {}
    guards_payload_cache: dict[tuple[str, str], dict[str, Any]] = {}
    root_contains_payload: dict[str, Any] = {"syntax_relation": True}

    with _SortedJsonlWriter(spill_parent=artifact_path.parent, chunk_lines=sort_chunk_lines) as jsonl_writer:
        for record in _iter_records(container_output, consume_input=consume_input):
            path = str(record.get("path", ""))
            if path not in accepted or path in seen_files:
                raise ValueError("container returned an unaccepted or duplicate source path")
            seen_files.add(path)
            status = str(record.get("status"))
            if record.get("sha256") != accepted[path]:
                raise ValueError("container output source hash mismatch")
            if path in vendor_paths:
                if mutable_sources is not None:
                    mutable_sources.pop(path, None)
                if consume_input and isinstance(record, dict):
                    record.pop("nodes", None)
                eff_kind = vendor_paths[path]
                excluded_by_disposition[eff_kind] = excluded_by_disposition.get(eff_kind, 0) + 1
                excluded_files.append({"path": path, "disposition": eff_kind, "reason": "vendor_ast_skipped"})
                builder.add_coverage(
                    path,
                    "partial",
                    f"{path}: vendor_ast_skipped; {eff_kind} file skipped from full AST and CFG shard emission "
                    "(counted, not a gap)",
                )
                continue
            kind = disposition_of(path)
            files_by_disposition[kind] = files_by_disposition.get(kind, 0) + 1
            if status == "TRUNCATED":
                if mutable_sources is not None:
                    mutable_sources.pop(path, None)
                reason = str(record.get("reason", "truncated"))
                if kind == FIRST_PARTY:
                    gaps.append(f"{path}: {reason}")
                    builder.add_coverage(path, "partial", gaps[-1])
                else:
                    excluded_by_disposition[kind] = excluded_by_disposition.get(kind, 0) + 1
                    excluded_files.append({"path": path, "disposition": kind, "reason": reason})
                    builder.add_coverage(path, "partial", f"{path}: {reason}; {kind} file, the budget is spent on "
                                                          "first-party files first (counted, not a gap)")
                continue
            file_source = sources[path]
            file_sha = accepted[path]
            if file_source.get("source_backing") and int(record.get("bytes", -1)) != file_source["size_bytes"]:
                raise ValueError("generated AST byte count differs from accepted source")
            files_parsed += 1
            bytes_parsed += int(record.get("bytes", 0))
            nodes = (record.pop("nodes", ()) if (consume_input and isinstance(record, dict))
                     else tuple(record.get("nodes", ())))
            nodes_parsed += len(nodes)
            nodes_by_disposition[kind] = nodes_by_disposition.get(kind, 0) + len(nodes)
            source_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, target_snapshot,
                                               {"path": path, "sha256": file_sha})
            ordinals = [tuple(int(value) for value in node["ordinal_path"]) for node in nodes]
            ids = {ordinal: node_identity(target_snapshot, scope, grammar, path, file_sha, node)
                   for ordinal, node in zip(ordinals, nodes)}
            id_values = {key: value.value for key, value in ids.items()}
            projection = {}
            projection_limitations: set[str] = set()
            raw_file_bytes: bytes | None = None
            if has_source_bytes and source_bytes is not None:
                data = source_bytes[path]
                if hashlib.sha256(data).hexdigest() != file_sha or len(data) != int(record["bytes"]):
                    raise ValueError("syntax projection source identity differs from accepted parser input")
                for node in nodes:
                    if not 0 <= int(node["start_byte"]) <= int(node["end_byte"]) <= len(data):
                        raise ValueError("AST span exceeds accepted source bytes")
                projection = project(nodes, data, grammar=grammar.grammar, source_identity=source_id.value,
                                     identities=id_values,
                                     limitations=projection_limitations)
                raw_file_bytes = data
                del data
            file_cfg = synthesize_file_cfg(
                nodes,
                raw_file_bytes,
                language=grammar.grammar,
                path=path,
                file_sha256=file_sha,
                source_identity=source_id.value,
                ast_identities=id_values,
            )
            del id_values, raw_file_bytes
            if mutable_sources is not None:
                mutable_sources.pop(path, None)
            if file_cfg.functions:
                cfg_languages_set.add(file_cfg.language)
            cfg_functions_built += len(file_cfg.functions)
            cfg_functions_with_parameters += sum(bool(fn.parameters) for fn in file_cfg.functions)
            cfg_nodes_emitted += file_cfg.total_nodes
            cfg_edges_emitted += file_cfg.total_edges
            cfg_guards_classified += file_cfg.total_guards
            for fn in file_cfg.functions:
                if fn.gaps:
                    cfg_partial_functions += 1
                if fn.truncated:
                    cfg_truncated_functions += 1
                cfg_unmodeled_constructs += len(fn.unmodeled_constructs)
            if cfg_dir is not None:
                cfg_file_results.append(file_cfg)
            file_cfg_gaps = [
                f"{path}: {fn.function_id}: {gap}" for fn in file_cfg.functions for gap in fn.gaps
            ]
            if file_cfg.omitted_functions:
                file_cfg_gaps.append(f"{path}: cfg_function_limit: {file_cfg.omitted_functions} further functions "
                                     "have no control-flow graph (max_cfg_functions_per_file)")
            gaps.extend(file_cfg_gaps)
            if file_cfg.functions:
                builder.add_coverage("cfg:" + source_id.value, "partial" if file_cfg_gaps else "complete",
                                     "; ".join(file_cfg_gaps) or None)
            fn_by_ord = {fn.ordinal_path: fn for fn in file_cfg.functions}
            branch_by_ord = {
                cnode.ordinal_path: cnode
                for fn in file_cfg.functions
                for cnode in fn.nodes
                if cnode.guard_polarity is not None and cnode.ordinal_path in fn.ordinal_to_node_id
            }
            ord_to_block: dict[tuple[int, ...], str] = {}
            ord_to_guards: dict[tuple[int, ...], tuple[GuardDominator, ...]] = {}
            for fn in sorted(file_cfg.functions, key=lambda f: len(f.ordinal_path)):
                ord_to_block.update(fn.ordinal_to_node_id)
                ord_to_guards.update(fn.ordinal_guard_dominators)

            has_backing = bool(file_source.get("source_backing"))
            backing_size = int(file_source["size_bytes"]) if has_backing else 0
            file_native: dict[str, Any] | None = None
            file_scope_fields: dict[str, Any] | None = None
            file_payload_tail: dict[str, Any] | None = None
            base_payload_cache: dict[tuple[Any, Any, tuple[bool, bool, bool, bool, bool]], dict[str, Any]] = {}
            entity_payload_cache: dict[
                tuple[Any, Any, tuple[bool, bool, bool, bool, bool], str | None, tuple[GuardDominator, ...]],
                dict[str, Any],
            ] = {}
            serialized_guards_cache: dict[tuple[GuardDominator, ...], list[dict[str, Any]]] = {}

            for ordinal, node in zip(ordinals, nodes):
                if has_backing and not (0 <= int(node["start_byte"]) <= int(node["end_byte"]) <= backing_size):
                    raise ValueError("generated AST span exceeds accepted source bytes")
                if file_native is None or file_payload_tail is None:
                    file_native = source_native(file_source)
                    file_scope_fields = scope_fields(file_source)
                    file_payload_tail = {
                        "scope_id": scope.scope_id,
                        "project_id": scope.project_id,
                        "translation_scope_id": scope.translation_scope_id,
                        "language": scope.language,
                        "syntax_only": True,
                        **file_scope_fields,
                        **file_native,
                        "canonical_artifact_identity": file_source.get("canonical_artifact_identity"),
                        "build_unit_id": file_source.get("build_unit_id"),
                        "workspace_path": file_source.get("workspace_path"),
                    }
                identity = ids[ordinal]
                start = tuple(int(value) for value in node["start_point"])
                end = tuple(int(value) for value in node["end_point"])
                location = SourceLocation(
                    target_snapshot, path, file_sha, int(node["start_byte"]), int(node["end_byte"]),
                    start[0] + 1, end[0] + 1, start[1] + 1, end[1] + 1,
                    {"grammar": grammar.grammar, "ordinal_path": list(ordinal), **file_native},
                    "tree-sitter-byte-and-point-exact", 1.0,
                )
                flag_tuple = (
                    bool(node.get("named")),
                    bool(node.get("error")),
                    bool(node.get("missing")),
                    bool(node.get("extra")),
                    bool(node.get("has_error")),
                )
                if flag_tuple[1] or flag_tuple[2]:
                    diagnostics += 1
                node_type = node["type"]
                field_val = node.get("field")
                base_key = (node_type, field_val, flag_tuple)
                base_payload = base_payload_cache.get(base_key)
                if base_payload is None:
                    base_payload = {
                        "schema": NORMALIZER_SCHEMA,
                        "grammar_native_type": node_type,
                        "field": field_val,
                        "named": flag_tuple[0],
                        "error": flag_tuple[1],
                        "missing": flag_tuple[2],
                        "extra": flag_tuple[3],
                        "has_error": flag_tuple[4],
                        **file_payload_tail,
                    }
                    base_payload_cache[base_key] = base_payload

                has_proj = ordinal in projection
                payload = {**base_payload, "syntax": projection[ordinal]} if has_proj else base_payload
                searchable = str(node_type) + (
                    " " + str(projection[ordinal]["written_name"]) if has_proj else "")
                has_fn = ordinal in fn_by_ord
                has_branch = ordinal in branch_by_ord
                block_id = ord_to_block.get(ordinal)
                dom_guards = ord_to_guards.get(ordinal, ()) if block_id is not None else ()

                if has_proj or has_fn or has_branch:
                    entity_payload = dict(payload)
                    if has_fn:
                        fn_cfg = fn_by_ord[ordinal]
                        entity_payload["cfg"] = {"schema": CFG_SCHEMA, **fn_cfg.to_summary()}
                        entity_payload["cfg_nodes"] = [n.to_jsonl_record() for n in fn_cfg.nodes]
                        entity_payload["cfg_edges"] = [e.to_jsonl_record() for e in fn_cfg.edges]
                        if fn_cfg.function_name not in searchable:
                            searchable = f"{searchable} {fn_cfg.function_name}"
                    if has_branch:
                        bnode = branch_by_ord[ordinal]
                        entity_payload["cfg_guard"] = {
                            "node_id": bnode.node_id,
                            "guard_expression": bnode.guard_expression,
                            "guard_polarity": bnode.guard_polarity,
                            "early_exit": bnode.early_exit,
                        }
                    if block_id is not None:
                        entity_payload["cfg_block_id"] = block_id
                        if dom_guards:
                            ser_guards = serialized_guards_cache.get(dom_guards)
                            if ser_guards is None:
                                ser_guards = [g.to_dict() for g in dom_guards]
                                serialized_guards_cache[dom_guards] = ser_guards
                            entity_payload["cfg_guard_dominators"] = ser_guards
                else:
                    ent_key = (node_type, field_val, flag_tuple, block_id, dom_guards)
                    cached_ent = entity_payload_cache.get(ent_key)
                    if cached_ent is None:
                        if block_id is None:
                            cached_ent = base_payload
                        else:
                            cached_ent = dict(base_payload)
                            cached_ent["cfg_block_id"] = block_id
                            if dom_guards:
                                ser_guards = serialized_guards_cache.get(dom_guards)
                                if ser_guards is None:
                                    ser_guards = [g.to_dict() for g in dom_guards]
                                    serialized_guards_cache[dom_guards] = ser_guards
                                cached_ent["cfg_guard_dominators"] = ser_guards
                        entity_payload_cache[ent_key] = cached_ent
                    entity_payload = cached_ent

                builder.add_entity(EntityRecord(identity, "/".join(map(str, ordinal)) or "root",
                                                 str(node_type), searchable, entity_payload, location))
                normalized = {"identity": identity.value, "path": path, "file_sha256": file_sha,
                              "location": asdict(location), **payload}
                jsonl_writer.append(json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode() + b"\n")

            for ordinal, node in zip(ordinals, nodes):
                if ordinal:
                    rel_key = (node.get("field"), ordinal[-1])
                    rel_payload = contains_payload_cache.get(rel_key)
                    if rel_payload is None:
                        rel_payload = {"field": rel_key[0], "child_index": rel_key[1], "syntax_relation": True}
                        contains_payload_cache[rel_key] = rel_payload
                    builder.add_relation(RelationRecord(RelationKind.CONTAINS, ids[ordinal[:-1]].value,
                        ids[ordinal].value, True, 1.0, payload=rel_payload))
                else:
                    assert file_native is not None and file_scope_fields is not None
                    # Duplicate the source entity in this shard so relation closure is independent.
                    builder.add_entity(EntityRecord(source_id, path, path, path,
                                                     {"language": scope.language, "sha256": file_sha,
                                                      **file_scope_fields, **file_native,
                                                      "canonical_artifact_identity": file_source.get("canonical_artifact_identity"),
                                                      "build_unit_id": file_source.get("build_unit_id")},
                                                     SourceLocation(
                                                         target_snapshot, path, file_sha, 0,
                                                         int(file_source.get("size_bytes", record.get("bytes", 0))),
                                                         1, int(node["end_point"][0]) + 1, 1,
                                                         int(node["end_point"][1]) + 1,
                                                         {"grammar": grammar.grammar, **file_native},
                                                         "tree-sitter-file-span", 1.0)))
                    builder.add_relation(RelationRecord(RelationKind.CONTAINS, source_id.value,
                                                         ids[ordinal].value, True, 1.0,
                                                         payload=root_contains_payload))
            for fn_cfg in file_cfg.functions:
                node_ast_by_id = {n.node_id: n.ast_identity for n in fn_cfg.nodes if n.ast_identity}
                ast_counts = Counter(n.ast_identity for n in fn_cfg.nodes
                                     if n.ast_identity and n.kind not in {"entry", "exit"})
                contextual = {identity for identity, count in ast_counts.items() if count > 1}
                if contextual:
                    detail = f"{path}: {fn_cfg.function_id}: cfg_ast_context_projection; use context-specific CFG edges"
                    gaps.append(detail)
                    builder.add_coverage("cfg-ast-projection:" + fn_cfg.function_id, "partial", detail)
                for cedge in fn_cfg.edges:
                    s_ast = node_ast_by_id.get(cedge.source_node_id)
                    t_ast = node_ast_by_id.get(cedge.target_node_id)
                    if s_ast and t_ast and s_ast != t_ast and not ({s_ast, t_ast} & contextual):
                        flow_key = (cedge.edge_kind, cedge.guard_polarity)
                        flow_payload = flows_payload_cache.get(flow_key)
                        if flow_payload is None:
                            flow_payload = {
                                "edge_kind": cedge.edge_kind,
                                "guard_polarity": cedge.guard_polarity,
                                "syntax_relation": True,
                            }
                            flows_payload_cache[flow_key] = flow_payload
                        builder.add_relation(RelationRecord(
                            RelationKind.FLOWS_TO, s_ast, t_ast, True, 1.0,
                            payload=flow_payload,
                        ))
                for cnode in fn_cfg.nodes:
                    if not cnode.ast_identity:
                        continue
                    for gdom in fn_cfg.ordinal_guard_dominators.get(cnode.ordinal_path, ()):
                        if gdom.branch_ast_identity and gdom.branch_ast_identity != cnode.ast_identity:
                            guard_key = (gdom.guard_polarity, gdom.branch_arm)
                            guard_payload = guards_payload_cache.get(guard_key)
                            if guard_payload is None:
                                guard_payload = {
                                    "guard_polarity": gdom.guard_polarity,
                                    "branch_arm": gdom.branch_arm,
                                    "syntax_relation": True,
                                }
                                guards_payload_cache[guard_key] = guard_payload
                            builder.add_relation(RelationRecord(
                                RelationKind.GUARDS, gdom.branch_ast_identity, cnode.ast_identity, True, 1.0,
                                payload=guard_payload,
                            ))
                fn_cfg.release_ast_maps()
            if record.get("root_has_error"):
                gaps.append(f"{path}: parse diagnostics present")
            file_gaps = [f"{path}: parse diagnostics present"] if record.get("root_has_error") else []
            if record.get("truncated"):
                if kind == FIRST_PARTY:
                    gaps.append(f"{path}: node limit reached")
                    file_gaps.append(f"{path}: node limit reached")
                else:
                    excluded_by_disposition[kind] = excluded_by_disposition.get(kind, 0) + 1
                    excluded_files.append({"path": path, "disposition": kind, "reason": "node limit reached"})
                    file_gaps.append(f"{path}: node limit reached; {kind} file, the budget is spent on first-party "
                                     "files first (counted, not a gap)")
            builder.add_coverage(path, "partial" if file_gaps else "complete", "; ".join(file_gaps) or None)
            if has_source_bytes:
                builder.add_coverage("syntax-projection:" + source_id.value,
                    "partial" if grammar.grammar in DEFINITIONS else "unavailable",
                    "; ".join(["bounded syntax subset; names, imports and call targets are unresolved",
                               *sorted(projection_limitations)])
                    if grammar.grammar in DEFINITIONS else "no syntax projection mapping for this locked grammar")
            del (nodes, ordinals, ids, projection, fn_by_ord, branch_by_ord, ord_to_block,
                 ord_to_guards, base_payload_cache, entity_payload_cache, serialized_guards_cache, file_cfg)

        for path in sorted(set(vendor_paths) - seen_files):
            seen_files.add(path)
            if mutable_sources is not None:
                mutable_sources.pop(path, None)
            eff_kind = vendor_paths[path]
            excluded_by_disposition[eff_kind] = excluded_by_disposition.get(eff_kind, 0) + 1
            excluded_files.append({"path": path, "disposition": eff_kind, "reason": "vendor_ast_skipped"})
            builder.add_coverage(
                path,
                "partial",
                f"{path}: vendor_ast_skipped; {eff_kind} file skipped from full AST and CFG shard emission "
                "(counted, not a gap)",
            )
        missing = sorted(set(accepted) - seen_files)
        gaps.extend(f"{path}: container omitted accepted file" for path in missing)
        for path in missing:
            builder.add_coverage(path, "unavailable", f"{path}: container omitted accepted file")
        if grammar.grammar in {"c", "cpp"} and cfg_functions_built and not cfg_functions_with_parameters:
            gaps.append(f"cfg_no_parameters: none of the {cfg_functions_built} {scope.language} functions in this "
                        "scope has a named parameter; it has no argument-to-parameter links")
        jsonl_writer.write_sorted(artifact_path)

    sha256 = builder.build()
    identity = IndexIdentity("analysis", "appsec-review/retrieval-index/2", sha256, fingerprint,
        index_path.relative_to(run_root).as_posix(), producer, tuple(gaps), scope.scope_id)
    del builder, contains_payload_cache, flows_payload_cache, guards_payload_cache
    artifact = {"path": artifact_path.relative_to(run_root).as_posix(),
                "sha256": file_sha256(artifact_path), "size_bytes": artifact_path.stat().st_size}
    cfg_languages = sorted(cfg_languages_set)
    cfg_artifacts: dict[str, Any] | None = None
    if cfg_dir is not None:
        cfg_artifacts, _ = write_scope_cfg_artifacts(
            run_root=run_root,
            cfg_dir=cfg_dir,
            scope_id=scope.scope_id,
            language=scope.language,
            grammar=grammar.grammar,
            target_snapshot=target_snapshot,
            file_results=cfg_file_results,
            consume_results=True,
        )
        cfg_file_results.clear()
    counts: dict[str, Any] = {
        "files_parsed": files_parsed, "bytes_parsed": bytes_parsed,
        "nodes_parsed": nodes_parsed, "diagnostic_count": diagnostics,
        "gap_count": len(gaps),
        "cfg_functions_built": cfg_functions_built,
        "cfg_nodes_emitted": cfg_nodes_emitted,
        "cfg_edges_emitted": cfg_edges_emitted,
        "cfg_guards_classified": cfg_guards_classified,
        "cfg_partial_functions": cfg_partial_functions,
        "cfg_truncated_functions": cfg_truncated_functions,
        "cfg_unmodeled_constructs": cfg_unmodeled_constructs,
        "cfg_languages": cfg_languages,
        "dispositions": {"files": dict(sorted(files_by_disposition.items())),
                         "nodes": dict(sorted(nodes_by_disposition.items())),
                         "excluded_files": dict(sorted(excluded_by_disposition.items()))},
        "excluded_files": sorted(excluded_files, key=lambda item: item["path"])[:MAX_EXCLUDED_FILE_RECORDS],
    }
    if cfg_artifacts is not None:
        counts["cfg_artifacts"] = cfg_artifacts
    return artifact, identity, counts
