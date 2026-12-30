"""The run's graph lookup index: what ``query_cpg_slice`` and ``query_call_paths`` walk.

The ``alternate-cpg`` shard stores the graph as JSON records. A large C++ graph takes minutes and
gigabytes to read, far more than one lookup may use. A job that answers lookups therefore calls
``prepare_graph_lookup`` once, outside every query deadline. It writes one compact SQLite file per
shard below ``data/indexing/graph-lookup``, shared read-only by every process of the run.

The file only says how nodes and edges connect. It is named after, and checked against, the shard's
SHA-256 and this format's version. A lookup reaches it through ``RetrievalCore._routed_read`` of that
shard, so the caller's shard filter, index selection and digest checks still decide, and it reads every
node and edge record it returns from the shard itself. A lookup never builds the file: a missing or
different file is a named gap.

``LookupKind`` and the functions that take one are shared with ``cfg_index``, whose files are made,
named, checked and opened in the same way.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass, field
import hashlib
import heapq
from itertools import chain, islice
import json
import os
from pathlib import Path
import sqlite3
import time
from typing import TYPE_CHECKING, Any, Callable, Collection, Iterable, Iterator, Mapping, Sequence

from appsec_review.machine_faults import raise_machine_fault

from ._query_work import connect_shard, read_packed

if TYPE_CHECKING:  # pragma: no cover
    from appsec_review.jobs.job_code_graph_index.alternate_cpg import Candidates
    from appsec_review.jobs.job_code_graph_index.function_identity import Definition
    from .core import RetrievalCore

FORMAT = "appsec-review/graph-lookup/1"
ALTERNATE_CPG_SHARD_ID = "alternate-cpg"
# Only ends a build that hangs. The time a build needs grows with the graph and must never refuse one.
PREPARE_SECONDS = 7 * 24 * 3600
# Rows per statement, and the most parameters SQLite accepts in one.
_BATCH = 2000
_MAX_PARAMETERS = 32_766
# Nodes whose edges a walk reads together, and SQLite instructions between two deadline checks.
_WALK_BATCH = 128
_DEADLINE_STEPS = 1_000_000
# What ``WaySearch`` may do in one lookup: functions and edges in its outline, functions whose real edges it
# reads, and calls whose record it reads to see if only their name leads to the target.
MAX_OUTLINE_WORK = 32_768
MAX_WAY_FUNCTIONS = 1024
MAX_CHECKED_CALLS = 4096
MAX_NAMED_SINKS_BYTES = 400
_NO_LIMIT = 1 << 30

_META_SCHEMA = "CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;"
_SCHEMA = """
CREATE TABLE guard_sets(id INTEGER PRIMARY KEY, guards TEXT NOT NULL);
CREATE TABLE nodes(rank INTEGER PRIMARY KEY, node_id TEXT NOT NULL, shard INTEGER NOT NULL,
  identity TEXT NOT NULL, node_kind TEXT, block_kind TEXT, language TEXT, path TEXT, start_line INTEGER,
  end_line INTEGER, function_id TEXT, function_rank INTEGER, name TEXT, is_entrypoint INTEGER NOT NULL,
  sink_class TEXT, resolution_tier TEXT, has_out INTEGER NOT NULL, has_in INTEGER NOT NULL);
CREATE TABLE node_keys(key BLOB NOT NULL, rank INTEGER NOT NULL, PRIMARY KEY(key, rank)) WITHOUT ROWID;
CREATE TABLE relations(id INTEGER PRIMARY KEY, shard INTEGER NOT NULL, relation_id TEXT NOT NULL);
CREATE TABLE edges(seq INTEGER PRIMARY KEY, edge_id TEXT NOT NULL, edge_kind TEXT NOT NULL,
  source INTEGER NOT NULL, target INTEGER NOT NULL, resolution_tier TEXT, line INTEGER, guard_set INTEGER,
  relation INTEGER NOT NULL, position INTEGER NOT NULL);
CREATE TABLE kind_counts(node_kind TEXT, is_entrypoint INTEGER, sink_class TEXT, language TEXT, nodes INTEGER);
"""
# Nodes are staged as they are read. ``ids`` then holds them in location order: its key is the rank.
_STAGING_SCHEMA = """
CREATE TABLE staging.nodes(ordinal INTEGER PRIMARY KEY, node_id TEXT NOT NULL, shard INTEGER, identity TEXT,
  node_kind TEXT, block_kind TEXT, language TEXT, path TEXT, start_line INTEGER, end_line INTEGER,
  function_id TEXT, name TEXT, is_entrypoint INTEGER, sink_class TEXT, resolution_tier TEXT);
CREATE TABLE staging.node_keys(key BLOB, ordinal INTEGER);
CREATE TABLE staging.ids(rank INTEGER PRIMARY KEY, ordinal INTEGER, node_id TEXT, language TEXT);
CREATE TABLE staging.flags(rank INTEGER PRIMARY KEY, has_out INTEGER, has_in INTEGER);
CREATE TABLE staging.guard_keys(key BLOB PRIMARY KEY, id INTEGER) WITHOUT ROWID;
CREATE TABLE staging.edges(ordinal INTEGER PRIMARY KEY, edge_id TEXT, edge_kind TEXT, source INTEGER,
  target INTEGER, resolution_tier TEXT, line INTEGER, guard_set INTEGER, relation INTEGER, position INTEGER);
"""
_INDEXES = """
CREATE UNIQUE INDEX nodes_id ON nodes(node_id);
CREATE INDEX nodes_path ON nodes(path, rank);
CREATE INDEX nodes_kind ON nodes(node_kind, rank);
CREATE INDEX nodes_entrypoint ON nodes(node_kind, rank) WHERE is_entrypoint;
CREATE INDEX nodes_lines ON nodes(start_line, end_line);
CREATE INDEX nodes_function ON nodes(function_rank, rank) WHERE function_rank IS NOT NULL;
CREATE INDEX edges_source ON edges(source, seq);
CREATE INDEX edges_target ON edges(target, seq);
"""
_NODE_FIELDS = ("rank", "node_id", "node_kind", "block_kind", "language", "path", "start_line", "end_line",
                "function_id", "name", "is_entrypoint", "sink_class", "resolution_tier", "has_out", "has_in")
_NODE_COLUMNS = ", ".join(f"n.{name}" for name in _NODE_FIELDS)
_EDGE_COLUMNS = "e.edge_id, e.edge_kind, e.resolution_tier, e.line, e.guard_set, e.relation, e.position"
# How the index stores a reference to a closure: paths follow it, but no other reference. Lookups show the real kind.
_CLOSURE = "REFERENCES:closure"
_LISTED = "IN (SELECT value FROM json_each(?))"
_LANGUAGE = "COALESCE(NULLIF(n.language, ''), 'unknown')"


class GraphLookupUnavailable(RuntimeError):
    """The run has no usable lookup index for the accepted graph."""


class GraphLookupBuildError(RuntimeError):
    """The lookup index could not be built. ``runtime.oom_guard`` never turns this into a stand-in."""


@dataclass(frozen=True, slots=True)
class LookupKind:
    """One kind of lookup index: where its files are, which shards they repeat and what fills them.

    ``fill`` gets the core, the shards, the open draft with ``schema`` in it and ``staging_schema`` in an
    attached scratch file, and the deadline. It returns further ``meta`` entries; those named ``*_count``
    are also logged.
    """

    name: str
    source: str
    format: str
    directory: str
    event: str
    schema: str
    staging_schema: str
    fill: Callable[["RetrievalCore", Sequence[Mapping[str, Any]], sqlite3.Connection, float], dict[str, Any]]


def alternate_cpg_shards(core: "RetrievalCore") -> list[Mapping[str, Any]]:
    return [shard for shard in core.indexes.get("analysis", ())
            if str(shard.get("shard_id", "")) == ALTERNATE_CPG_SHARD_ID
            or (shard.get("producer") or {}).get("kind") == "alternate_cpg"]


def lookup_path(run_root: Path, shards: Sequence[Mapping[str, Any]], kind: LookupKind | None = None) -> Path:
    from appsec_review.storage.shared import safe_path

    kind = kind or GRAPH_LOOKUP
    hashes = [str(shard["sha256"]) for shard in shards]
    name = hashes[0] if len(hashes) == 1 else hashlib.sha256("\n".join(hashes).encode()).hexdigest()
    return safe_path(run_root, f"{kind.directory}/{name}.v{kind.format.rsplit('/', 1)[1]}.sqlite")


def _key(kind: str, text: str) -> bytes:
    return hashlib.blake2b((kind + text).encode("utf-8", "surrogatepass"), digest_size=16).digest()


def _connect(path: Path) -> sqlite3.Connection:
    # The file is complete before it gets its name and is never changed afterwards.
    database = sqlite3.connect(f"{path.as_uri()}?mode=ro&immutable=1", uri=True, timeout=0.1,
                               check_same_thread=False)
    database.execute("PRAGMA query_only=ON")
    return database


def _read_meta(database: sqlite3.Connection, shards: Sequence[Mapping[str, Any]],
               kind: LookupKind) -> dict[str, Any]:
    meta = {key: json.loads(value) for key, value in read_packed(database, "key, value", "meta")}
    if meta.get("format") != kind.format or meta.get("shards") != [str(shard["sha256"]) for shard in shards]:
        raise GraphLookupUnavailable(f"{kind.name} does not match the accepted {kind.source}")
    return meta


def _is_ready(path: Path, shards: Sequence[Mapping[str, Any]], kind: LookupKind) -> bool:
    if not path.is_file():
        return False
    try:
        with closing(_connect(path)) as database:
            _read_meta(database, shards, kind)
    except (GraphLookupUnavailable, sqlite3.DatabaseError, ValueError):
        return False
    return True


def prepare_graph_lookup(core: "RetrievalCore") -> None:
    """Make the lookup index of this run's graph available, building it if no process has yet."""
    shards = alternate_cpg_shards(core)
    if shards:
        # Importing it takes seconds. Done here, lookup workers forked from this process share it.
        from appsec_review.jobs.job_code_graph_index import alternate_cpg  # noqa: F401

        prepare_lookup(core, shards, GRAPH_LOOKUP)


def prepare_lookup(core: "RetrievalCore", shards: Sequence[Mapping[str, Any]], kind: LookupKind) -> None:
    """Make the index file of ``shards`` available, building it if no process has yet."""
    from appsec_review.storage.lock import bounded_file_lock

    deadline = core.clock() + PREPARE_SECONDS
    for shard in shards:
        # Reading the shard's digest takes longer than a lookup may. See ``reuse_verified_digest``.
        with core._routed_read(shard, deadline) as (facts, _database):
            core.lookup_shard_stamps[str(shard["sha256"])] = facts.stamp
    try:
        path = lookup_path(core.run_root, shards, kind)
        if _is_ready(path, shards, kind):
            return
        with bounded_file_lock(path.with_name(path.name + ".lock"), PREPARE_SECONDS):
            if not _is_ready(path, shards, kind):
                started = time.monotonic()
                counts = _build(core, shards, path, core.clock() + PREPARE_SECONDS, kind)
                core.log.write(kind.event, run_id=core.run_id, job_id="retrieval", details={
                    **counts, "size_bytes": path.stat().st_size,
                    "duration_ms": int((time.monotonic() - started) * 1000)})
    except Exception as exc:
        raise GraphLookupBuildError(f"{kind.name} could not be built: {type(exc).__name__}: {exc}") from exc


def reuse_verified_digest(core: "RetrievalCore", shard: Mapping[str, Any]) -> None:
    """Let the active validation scope accept the shard ``prepare_lookup`` verified, if it is unchanged.

    A lookup often runs without the scope that hashed the shard and would hash all of it again.
    ``core._routed_read`` still compares the file's stamp with the verified one before and after the read.
    """
    from appsec_review.storage.shared import safe_path
    from appsec_review.storage.validation import remember_digest
    from .core import _file_stamp

    digest = str(shard["sha256"])
    path = safe_path(core.run_root, shard["relative_path"])
    stamp = core.lookup_shard_stamps.get(digest)
    if stamp is not None and path.is_file() and _file_stamp(path) == stamp:
        remember_digest(core.run_root, path, digest)


@contextmanager
def _open_shard(core: "RetrievalCore", shard: Mapping[str, Any], deadline: float) -> Iterator[sqlite3.Connection]:
    """A direct handle on a shard. Only valid inside ``core._routed_read`` of it, which verifies it.

    ``core._database`` would validate every custody row again on each open of a selected shard.
    """
    from appsec_review.storage.shared import safe_path

    path = safe_path(core.run_root, shard["relative_path"])
    with closing(connect_shard(f"{path.as_uri()}?mode=ro&immutable=1", timeout=0.1)) as database:
        database.execute("PRAGMA query_only=ON")
        database.set_progress_handler(lambda: 1 if core.clock() > deadline else 0, _DEADLINE_STEPS)
        yield database


def _batches(rows: Iterable[Any], size: int) -> Iterator[list[Any]]:
    rows = iter(rows)
    while batch := list(islice(rows, size)):
        yield batch


def _insert(database: sqlite3.Connection, table: str, columns: int, rows: Iterable[tuple[Any, ...]]) -> None:
    """Insert many rows with each statement. See ``read_packed`` for what one statement per row costs."""
    values = f"({','.join('?' * columns)})"
    for batch in _batches(rows, min(_BATCH, _MAX_PARAMETERS // columns)):
        database.execute(f"INSERT INTO {table} VALUES{','.join([values] * len(batch))}",
                         list(chain.from_iterable(batch)))


def _build(core: "RetrievalCore", shards: Sequence[Mapping[str, Any]], path: Path,
           deadline: float, kind: LookupKind) -> dict[str, int]:
    """Write the index beside its final name and rename it when it is complete. Hold the lock."""
    drafts = f".tmp-{path.stem}-"
    for leftover in path.parent.glob(f"{drafts}*"):
        leftover.unlink(missing_ok=True)
    draft, staging = (path.with_name(f"{drafts}{os.getpid()}.{part}") for part in ("index", "staging"))
    try:
        with closing(sqlite3.connect(draft)) as database:
            # Sorting in memory would need memory in proportion to the graph; see ``IndexBuilder.build``.
            database.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA temp_store=FILE;"
                                   "PRAGMA cache_size=-65536;" + _META_SCHEMA + kind.schema)
            database.execute("ATTACH DATABASE ? AS staging", (str(staging),))
            database.executescript("PRAGMA staging.journal_mode=OFF; PRAGMA staging.synchronous=OFF;"
                                   "PRAGMA staging.cache_size=-262144;"
                                   + kind.staging_schema)
            database.set_progress_handler(lambda: 1 if core.clock() > deadline else 0, _DEADLINE_STEPS)
            meta = kind.fill(core, shards, database, deadline)
            _insert(database, "meta", 2, ((key, json.dumps(value)) for key, value in {
                "format": kind.format, "shards": [str(shard["sha256"]) for shard in shards], **meta}.items()))
            database.commit()
            database.execute("DETACH DATABASE staging")
        with draft.open("rb") as stream:
            os.fsync(stream.fileno())
        draft.chmod(0o444)
        os.replace(draft, path)
        if os.name != "nt":
            folder = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(folder)
            finally:
                os.close(folder)
        return {key: value for key, value in meta.items() if key.endswith("_count")}
    finally:
        draft.unlink(missing_ok=True)
        staging.unlink(missing_ok=True)


def _node_keys(node: Mapping[str, Any]) -> set[bytes]:
    """What ``alternate_cpg._match_node_query`` compares a query with: exact texts and simple symbols."""
    from appsec_review.jobs.job_code_graph_index.alternate_cpg import _simple_symbol

    exact = [node["node_id"], node.get("logical_id"), node["name"], node.get("qualified_name")]
    exact.extend(ev.get("identity") for ev in node.get("evidence", ()) if isinstance(ev, Mapping))
    name = str(node["name"])
    symbols = [_simple_symbol(name)]
    if node.get("node_kind") == "sink" and " [" in name:
        symbols.append(_simple_symbol(name.split(" [", 1)[0]))
    return {_key("x", text) for text in exact if isinstance(text, str)} | {_key("s", text) for text in symbols if text}


def _query_keys(query: str) -> list[bytes]:
    from appsec_review.jobs.job_code_graph_index.alternate_cpg import _simple_symbol

    symbol = "" if query.startswith("asr:") else _simple_symbol(query)
    return [_key("x", query), *([_key("s", symbol)] if symbol else [])]


def _fill(core: "RetrievalCore", shards: Sequence[Mapping[str, Any]], database: sqlite3.Connection,
          deadline: float) -> dict[str, Any]:
    """Fill the index. The graph is staged and sorted on disk: a target may have millions of edges."""
    from appsec_review.jobs.job_code_graph_index.alternate_cpg import (
        CPG_EDGE_KINDS, is_path_edge, iter_cpg_edges, iter_cpg_records, read_cpg_settings,
    )
    from appsec_review.jobs.job_code_graph_index.flow_direction import closure_step

    def check_deadline() -> None:
        core._check_deadline(deadline)

    slice_depths: list[int] = []
    with ExitStack() as stack:
        sources = []
        for shard in shards:
            stack.enter_context(core._routed_read(shard, deadline))
            sources.append(stack.enter_context(_open_shard(core, shard, deadline)))

        def shard_nodes() -> Iterator[tuple[int, str, dict[str, Any]]]:
            for number, source in enumerate(sources):
                settings = read_cpg_settings(source)
                for identity, record_type, node in iter_cpg_records(source, settings, check_deadline=check_deadline):
                    if record_type == "cpg_node":
                        yield number, identity, node
                if "max_slice_depth" in settings:
                    slice_depths.append(int(settings["max_slice_depth"]))

        for batch in _batches(enumerate(shard_nodes(), 1), _BATCH):
            _insert(database, "staging.nodes", 15, (
                (ordinal, str(node["node_id"]), number, identity, node["node_kind"], node.get("block_kind"),
                 node.get("language"), node.get("path"), node.get("start_line"), node.get("end_line"),
                 node.get("function_id"), node["name"], int(bool(node.get("is_entrypoint"))),
                 node.get("sink_class"), node.get("resolution_tier"))
                for ordinal, (number, identity, node) in batch))
            _insert(database, "staging.node_keys", 2, (
                (key, ordinal) for ordinal, (_number, _identity, node) in batch for key in _node_keys(node)))
        # The first of repeated records counts. Only another shard can repeat an edge.
        first = "WHERE ordinal IN (SELECT min(ordinal) FROM {0} GROUP BY {1})"
        # ``alternate_cpg._location_order``
        database.execute("INSERT INTO staging.ids(ordinal, node_id, language) SELECT ordinal, node_id, language "
                         f"FROM staging.nodes {first.format('staging.nodes', 'node_id')} "
                         "ORDER BY COALESCE(path, ''), COALESCE(start_line, 0), node_id")
        database.execute("CREATE UNIQUE INDEX staging.ids_node ON ids(node_id, language)")
        database.execute("CREATE UNIQUE INDEX staging.ids_ordinal ON ids(ordinal)")
        node_count = database.execute("SELECT count(*) FROM staging.ids").fetchone()[0]

        has_out, has_in = bytearray(node_count + 1), bytearray(node_count + 1)
        cross_language = False
        relations = guard_sets = 0

        def shard_edges() -> Iterator[tuple[int, int, dict[str, Any]]]:
            nonlocal relations
            for number, source in enumerate(sources):
                relation = None
                for relation_id, position, edge in iter_cpg_edges(source, check_deadline=check_deadline):
                    if relation_id != relation:
                        relation = relation_id
                        relations += 1
                        new_relations.append((relations, number, relation_id))
                    if edge.get("edge_kind") in CPG_EDGE_KINDS:
                        yield relations, position, edge

        def number_guard_sets(texts: Mapping[bytes, str]) -> dict[bytes, int]:
            """The number of each guard set of a batch. There may be one for every call in the graph."""
            nonlocal guard_sets
            keys = list(texts)
            numbers = dict(database.execute("SELECT key, id FROM staging.guard_keys WHERE key IN "
                                            f"({','.join('?' * len(keys))})", keys).fetchall())
            new = [key for key in keys if key not in numbers]
            numbers.update(zip(new, range(guard_sets + 1, guard_sets + len(new) + 1)))
            guard_sets += len(new)
            _insert(database, "staging.guard_keys", 2, ((key, numbers[key]) for key in new))
            _insert(database, "guard_sets", 2, ((numbers[key], texts[key]) for key in new))
            return numbers

        new_relations: list[tuple[Any, ...]] = []
        for batch in _batches(enumerate(shard_edges(), 1), _BATCH):
            wanted = {str(edge.get(end) or "") for _ordinal, (_relation, _position, edge) in batch
                      for end in ("source_id", "target_id")}
            known = {node_id: (rank, language or "unknown") for node_id, rank, language in read_packed(
                database, "node_id, rank, language", f"staging.ids WHERE node_id {_LISTED}",
                (json.dumps(list(wanted)),))}
            rows: list[list[Any]] = []
            guard_texts: dict[bytes, str] = {}
            for ordinal, (relation, position, edge) in batch:
                start, end = (known.get(str(edge.get(side) or "")) for side in ("source_id", "target_id"))
                if start is None or end is None:
                    continue
                guards = None
                if is_path_edge(edge):
                    has_out[start[0]] = has_in[end[0]] = 1
                    cross_language = cross_language or start[1] != end[1]
                    dominators = [{"node_id": item.get("node_id"), "branch": item.get("branch")}
                                  for item in edge.get("guard_dominators", ()) if isinstance(item, Mapping)]
                    if dominators:
                        text = json.dumps(dominators)
                        guards = _key("g", text)
                        guard_texts[guards] = text
                rows.append([ordinal, str(edge["edge_id"]), _CLOSURE if closure_step(edge) else edge["edge_kind"],
                             start[0], end[0],
                             edge.get("resolution_tier"), edge.get("line"), guards, relation, position])
            numbers = number_guard_sets(guard_texts)
            for row in rows:
                row[7] = None if row[7] is None else numbers[row[7]]
            _insert(database, "staging.edges", 10, rows)
            _insert(database, "relations", 3, new_relations)
            new_relations.clear()

    _insert(database, "staging.flags", 3, (
        (rank, has_out[rank], has_in[rank]) for rank in range(node_count + 1) if has_out[rank] or has_in[rank]))
    database.execute(
        "INSERT INTO nodes SELECT i.rank, n.node_id, n.shard, n.identity, n.node_kind, n.block_kind, n.language, "
        "n.path, n.start_line, n.end_line, n.function_id, f.rank, n.name, n.is_entrypoint, n.sink_class, "
        "n.resolution_tier, COALESCE(g.has_out, 0), COALESCE(g.has_in, 0) "
        "FROM staging.ids i CROSS JOIN staging.nodes n ON n.ordinal = i.ordinal "
        "LEFT JOIN staging.ids f ON f.node_id = n.function_id LEFT JOIN staging.flags g ON g.rank = i.rank "
        "ORDER BY i.rank")
    database.execute("INSERT INTO kind_counts SELECT node_kind, is_entrypoint, sink_class, "
                     f"{_LANGUAGE}, count(*) FROM nodes n GROUP BY 1, 2, 3, 4")
    database.execute("INSERT INTO node_keys SELECT k.key, i.rank FROM staging.node_keys k "
                     "CROSS JOIN staging.ids i ON i.ordinal = k.ordinal ORDER BY k.key, i.rank")
    database.execute(
        "INSERT INTO edges(edge_id, edge_kind, source, target, resolution_tier, line, guard_set, relation, position) "
        "SELECT edge_id, edge_kind, source, target, resolution_tier, line, guard_set, relation, position "
        f"FROM staging.edges {first.format('staging.edges', 'edge_id') if len(shards) > 1 else ''} ORDER BY edge_id, ordinal")
    for statement in _INDEXES.split(";"):
        check_deadline()
        database.execute(statement)
    return {"max_slice_depth": min(slice_depths, default=16), "cross_language_edge": cross_language,
            "node_count": node_count, "edge_count": database.execute("SELECT count(*) FROM edges").fetchone()[0]}


GRAPH_LOOKUP = LookupKind(
    name="graph lookup index", source="analysis/alternate-cpg shard", format=FORMAT,
    directory="data/indexing/graph-lookup", event="GRAPH_LOOKUP_INDEX_BUILT", schema=_SCHEMA,
    staging_schema=_STAGING_SCHEMA, fill=_fill)


@contextmanager
def open_lookup(core: "RetrievalCore", shards: Sequence[Mapping[str, Any]], kind: LookupKind,
                deadline: float) -> Iterator[tuple[sqlite3.Connection, dict[str, Any]]]:
    """The checked index file of ``shards``, open for one lookup inside ``core._routed_read`` of each."""
    path = lookup_path(core.run_root, shards, kind)
    if not path.is_file():
        raise GraphLookupUnavailable(
            f"{kind.name} is missing; the first review stage that opens this run builds it")
    with ExitStack() as stack:
        try:
            database = stack.enter_context(closing(_connect(path)))
            meta = _read_meta(database, shards, kind)
        except (sqlite3.DatabaseError, ValueError) as exc:
            raise_machine_fault(exc)
            raise GraphLookupUnavailable(f"{kind.name} is unreadable: {type(exc).__name__}") from exc
        database.set_progress_handler(lambda: 1 if core.clock() > deadline else 0, _DEADLINE_STEPS)
        yield database, meta


@contextmanager
def open_graph_lookup(core: "RetrievalCore", shards: Sequence[Mapping[str, Any]],
                      deadline: float) -> Iterator["DiskCpgView"]:
    """The graph of ``shards`` for one lookup. Call it inside ``core._routed_read`` of each shard."""
    with ExitStack() as stack:
        database, meta = stack.enter_context(open_lookup(core, shards, GRAPH_LOOKUP, deadline))
        yield DiskCpgView(database, meta,
                          lambda number: stack.enter_context(_open_shard(core, shards[number], deadline)))


class _Nodes(Mapping[str, Mapping[str, Any]]):
    """Compact node records, read in batches as a walk reaches them and kept for one lookup."""

    def __init__(self, database: sqlite3.Connection) -> None:
        self._database = database
        self._known: dict[str, dict[str, Any]] = {}
        self._by_rank: dict[int, dict[str, Any]] = {}

    def _read(self, condition: str, wanted: Collection[Any]) -> None:
        if wanted:
            for row in read_packed(self._database, _NODE_COLUMNS, f"nodes n WHERE {condition} {_LISTED}",
                                   (json.dumps(list(wanted)),)):
                self._known[row[1]] = self._by_rank[row[0]] = dict(zip(_NODE_FIELDS, row))

    def load(self, node_ids: Iterable[str]) -> None:
        self._read("n.node_id", {node_id for node_id in node_ids if node_id not in self._known})

    def load_ranks(self, ranks: Iterable[int]) -> None:
        self._read("n.rank", {rank for rank in ranks if rank not in self._by_rank})

    def at(self, rank: int) -> Mapping[str, Any]:
        return self._by_rank[rank]

    def __getitem__(self, node_id: str) -> Mapping[str, Any]:
        if node_id not in self._known:
            self.load((node_id,))
        return self._known[node_id]

    def __iter__(self) -> Iterator[str]:
        return iter(sorted(row[0] for row in read_packed(self._database, "node_id", "nodes")))

    def __len__(self) -> int:
        return int(self._database.execute("SELECT count(*) FROM nodes").fetchone()[0])


class _KindCandidates:
    """Every node of these kinds, as ``alternate_cpg.Candidates``. A large graph has too many to list per lookup."""

    def __init__(self, view: "DiskCpgView", kinds: Collection[str], entrypoint_only: bool, sink_class: str | None,
                 language: str | None) -> None:
        self._view = view
        self._kinds = frozenset(kinds)
        self._entrypoint_only = entrypoint_only
        self._sink_class = sink_class
        self._language = language
        self._languages = Counter({found: count for found, count in view._database.execute(
            f"SELECT language, sum(nodes) FROM kind_counts n WHERE {self._where('n.language')} GROUP BY language",
            self._values()).fetchall()})

    def _where(self, language: str) -> str:
        return " AND ".join([
            f"n.node_kind IN ({','.join('?' * len(self._kinds))})", *(["n.is_entrypoint"] if self._entrypoint_only else []),
            *(["n.sink_class=?"] if self._sink_class is not None else []),
            *([f"{language}=?"] if self._language is not None else [])])

    def _values(self) -> list[Any]:
        return [*sorted(self._kinds), *(value for value in (self._sink_class, self._language) if value is not None)]

    def __contains__(self, node_id: str) -> bool:
        node = self._view.nodes[node_id]
        return (node["node_kind"] in self._kinds and (not self._entrypoint_only or bool(node["is_entrypoint"]))
                and (self._sink_class is None or node["sink_class"] == self._sink_class)
                and (self._language is None or str(node["language"] or "unknown") == self._language))

    def __len__(self) -> int:
        return self._languages.total()

    def languages(self) -> Counter[str]:
        return self._languages

    def first(self, count: int) -> list[str]:
        rows = read_packed(
            self._view._database, "rank, node_id",
            f"(SELECT n.rank, n.node_id FROM nodes n WHERE {self._where(_LANGUAGE)} ORDER BY n.rank LIMIT ?)",
            [*self._values(), count])
        return [node_id for _rank, node_id in sorted(rows)]


class DiskCpgView:
    """``alternate_cpg._MappingCpgView`` over the lookup index, plus the shard's full records.

    Every read is one ``read_packed`` query for a whole batch of nodes or edges, never one per node.
    """

    def __init__(self, database: sqlite3.Connection, meta: Mapping[str, Any],
                 open_shard: Callable[[int], sqlite3.Connection]) -> None:
        self._database = database
        self._open_shard = open_shard
        self._shards: dict[int, sqlite3.Connection] = {}
        self._full: dict[str, dict[str, Any]] = {}
        self._guards: dict[int, list[Any]] = {}
        self._seed_ranks: dict[str, int] = {}
        # Each node with its definition, if that has several nodes, and the function it is of on a path.
        self._definitions: dict[str, Definition | None] = {}
        self._functions: dict[str, str] = {}
        self._interprocedural: dict[str, dict[str, list[Mapping[str, Any]]]] = {"forward": {}, "backward": {}}
        self.nodes = _Nodes(database)
        self.max_slice_depth = int(meta["max_slice_depth"])
        self.cross_language_edge = bool(meta["cross_language_edge"])

    def _shard(self, number: int) -> sqlite3.Connection:
        if number not in self._shards:
            self._shards[number] = self._open_shard(number)
        return self._shards[number]

    def rank(self, node_id: str) -> int:
        rank = self._seed_ranks.get(node_id)
        return self.nodes[node_id]["rank"] if rank is None else rank

    def load_nodes(self, node_ids: Iterable[str]) -> None:
        self.nodes.load(node_ids)

    def candidates(self, query: str | None, kinds: Collection[str], *, entrypoint_only: bool = False,
                   sink_class: str | None = None, language: str | None = None) -> "Candidates | _KindCandidates":
        from appsec_review.jobs.job_code_graph_index.alternate_cpg import Candidates

        if query is None:
            return _KindCandidates(self, kinds, entrypoint_only, sink_class, language)
        keys = _query_keys(query)
        # The matching ranks decide which rows are read; "+" keeps the kind index out of it.
        where = [f"+n.node_kind IN ({','.join('?' * len(kinds))})",
                 f"n.rank IN (SELECT rank FROM node_keys WHERE key IN ({','.join('?' * len(keys))}))"]
        values: list[Any] = [*sorted(kinds), *keys]
        if entrypoint_only:
            where.append("n.is_entrypoint")
        if sink_class is not None:
            where.append("n.sink_class=?")
            values.append(sink_class)
        rows = read_packed(self._database, "n.rank, n.node_id, n.language", f"nodes n WHERE {' AND '.join(where)}", values)
        found = {node_id: str(known or "unknown") for _rank, node_id, known in rows}
        found = {node_id: known for node_id, known in found.items() if language is None or known == language}
        self._load_definitions(found)
        found.update({self.function_of(node_id): known for node_id, known in found.items()})
        self.nodes.load(found)
        return Candidates(sorted(found.items(), key=lambda item: self.nodes[item[0]]["rank"]))

    def function_of(self, node_id: str, upcoming: Iterable[str] = ()) -> str:
        if node_id not in self._definitions:
            self._load_definitions(self._batch(node_id, upcoming, self._definitions))
        return self._functions.get(node_id, node_id)

    def definition_of(self, node_id: str) -> str:
        self.function_of(node_id)
        definition = self._definitions[node_id]
        return definition.nodes[0] if definition else node_id

    def _nodes_of(self, function: str, *, edges_out: bool) -> Sequence[str]:
        """The nodes whose edges are those of this function (see ``_MappingCpgView._path_edges``)."""
        definition = self._definitions[function]
        if definition is None:
            return (function,)
        if edges_out and function == definition.nodes[0]:
            return definition.nodes
        wanted = {function, definition.nodes[0]} if edges_out else {function}
        return [node_id for node_id in definition.nodes if self._functions[node_id] in wanted]

    def _leaving(self, edge: Mapping[str, Any]) -> list[str]:
        """The functions that this edge leaves."""
        from appsec_review.jobs.job_code_graph_index.flow_direction import STEP_RETURN, step_class

        source = self.function_of(edge["source_id"])
        definition = self._definitions[edge["source_id"]]
        if definition is None or not definition.instances or step_class(edge) == STEP_RETURN:
            return [source]
        if source != definition.nodes[0]:
            return [source, definition.nodes[0]]
        return [source, *(instance[0] for instance in definition.instances
                          if any(self.nodes[node_id]["has_in"] or self.nodes[node_id]["is_entrypoint"]
                                 for node_id in instance))]

    @staticmethod
    def _batch(node_id: str, upcoming: Iterable[str], known: Collection[str]) -> list[str]:
        batch = {node_id: None}
        for other in upcoming:
            if len(batch) >= _WALK_BATCH:
                break
            if other not in known:
                batch[other] = None
        return list(batch)

    def slice_seeds(self, *, criterion_node_id: str | None, path: str | None, line: int | None,
                    function_name: str | None, most: int | None = None
                    ) -> tuple[list[tuple[str, str, str | None]], int]:
        where: list[str] = []
        values: list[Any] = []

        def matching(query: str) -> str:
            keys = _query_keys(query)
            values.extend(keys)
            return f"SELECT rank FROM node_keys WHERE key IN ({','.join('?' * len(keys))})"

        if criterion_node_id is not None:
            where.append(f"n.rank IN ({matching(criterion_node_id)})")
        elif not (path or function_name or line is not None):
            return [], 0
        else:
            if path and path != "unknown":
                where.append("n.path=?")
                values.append(path)
            if line is not None:
                # A line alone is looked for in the whole graph; the narrow line index is enough to do so.
                where.append("n.rank IN (SELECT l.rank FROM nodes l WHERE COALESCE(l.start_line, 0) <= ? "
                             "AND ? <= COALESCE(l.end_line, 0))" if len(where) == 0 and not function_name else
                             "COALESCE(n.start_line, 0) <= ? AND ? <= COALESCE(n.end_line, 0)")
                values.extend((line, line))
            if function_name:
                where.append(f"n.rank IN ({matching(function_name)} UNION SELECT m.rank FROM nodes m "
                             f"WHERE m.function_rank IN ({matching(function_name)}))")
        source = f"nodes n WHERE {' AND '.join(where) or '1'}"
        total = None
        if most is not None:
            total = self._database.execute(f"SELECT count(*) FROM {source}", values).fetchone()[0]
            source += " ORDER BY n.rank LIMIT ?"
            values.append(most)
        rows = read_packed(self._database, "n.rank, n.node_id, n.node_kind, f.rank, f.node_id",
                           f"(SELECT n.rank, n.node_id, n.node_kind, n.function_rank FROM {source}) n "
                           "LEFT JOIN nodes f ON f.rank = n.function_rank", values)
        rows.sort()
        for rank, node_id, _kind, function_rank, function_id in rows:
            self._seed_ranks[node_id] = rank
            if function_id is not None:
                self._seed_ranks[function_id] = function_rank
        found = [(node_id, str(kind), function_id) for _rank, node_id, kind, _function_rank, function_id in rows]
        return found, len(found) if total is None else total

    def _edges(self, node_ids: Sequence[str], direction: str, kinds: Sequence[str]) -> dict[str, list[dict[str, Any]]]:
        """Each node's edges in ``edge_id`` order. The nodes they lead to are kept for the walk."""
        from appsec_review.jobs.job_code_graph_index.flow_direction import CLOSURE_KIND, CLOSURE_SUBTYPE

        near, far = ("source", "target") if direction == "forward" else ("target", "source")
        kinds = [*kinds, _CLOSURE] if CLOSURE_KIND in kinds else kinds
        self.nodes.load(node_ids)
        rows = read_packed(
            self._database, f"e.seq, e.source, e.target, {_EDGE_COLUMNS}",
            f"edges e WHERE e.{near} {_LISTED} AND e.edge_kind IN ({','.join('?' * len(kinds))})",
            (json.dumps([self.nodes[node_id]["rank"] for node_id in node_ids]), *kinds))
        rows.sort()
        self.nodes.load_ranks(rank for row in rows for rank in row[1:3])
        found: dict[str, list[dict[str, Any]]] = {node_id: [] for node_id in node_ids}
        for _seq, source, target, edge_id, kind, tier, line, guard_set, relation, position in rows:
            edge = {"edge_id": edge_id, "edge_kind": kind, "source_id": self.nodes.at(source)["node_id"],
                    "target_id": self.nodes.at(target)["node_id"], "resolution_tier": tier, "line": line,
                    "guard_set": guard_set, "relation": relation, "position": position}
            if kind == _CLOSURE:
                edge.update(edge_kind=CLOSURE_KIND, edge_subtype=CLOSURE_SUBTYPE)
            found[edge[f"{near}_id"]].append(edge)
        return found

    def _entry_bridges(self, node_ids: Sequence[str], direction: str) -> dict[str, list[dict[str, Any]]]:
        """The implied steps between these nodes' functions and entry blocks. Call it after ``_edges``."""
        from appsec_review.jobs.job_code_graph_index.alternate_cpg import function_entry_bridge

        near = "n.function_rank" if direction == "forward" else "n.rank"
        rows = read_packed(
            self._database, "n.rank, n.function_rank",
            f"nodes n WHERE {near} {_LISTED} AND +n.node_kind='cfg_block' AND n.block_kind='entry' "
            "AND n.function_rank <> n.rank", (json.dumps([self.nodes[node_id]["rank"] for node_id in node_ids]),))
        self.nodes.load_ranks(rank for row in rows for rank in row)
        found: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for block_id, function_rank in sorted((self.nodes.at(block)["node_id"], function) for block, function in rows):
            function = self.nodes.at(function_rank)
            found[function["node_id"] if direction == "forward" else block_id].append(
                function_entry_bridge(function["node_id"], block_id, function["resolution_tier"]))
        return found

    def slice_edges(self, direction: str, kinds: Collection[str]) -> Callable[
            [Sequence[str]], Iterator[tuple[str, Sequence[Mapping[str, Any]]]]]:
        from appsec_review.jobs.job_code_graph_index.alternate_cpg import CPG_EDGE_KINDS, slice_edge_order

        chosen = sorted(kinds)
        bridges_first = set(chosen) == set(CPG_EDGE_KINDS)

        def edges_of(node_ids: Sequence[str]) -> Iterator[tuple[str, Sequence[Mapping[str, Any]]]]:
            for at in range(0, len(node_ids), _WALK_BATCH):
                batch = node_ids[at:at + _WALK_BATCH]
                edges = self._edges(batch, direction, chosen)
                bridges = self._entry_bridges(batch, direction) if "CALLS" in kinds else {}
                for node_id in batch:
                    parts = (bridges.get(node_id, []), edges[node_id])
                    first, second = parts if bridges_first else parts[::-1]
                    yield node_id, sorted([*first, *second], key=slice_edge_order)

        return edges_of

    def interprocedural_edges(self, node_id: str, direction: str,
                              upcoming: Iterable[str] = ()) -> Sequence[Mapping[str, Any]]:
        from appsec_review.jobs.job_code_graph_index.alternate_cpg import INTERPROCEDURAL_EDGE_KINDS
        from appsec_review.jobs.job_code_graph_index.function_identity import between_functions

        known = self._interprocedural[direction]
        if node_id not in known:
            batch = self._batch(node_id, upcoming, known)
            self._load_definitions(batch)
            forward = direction == "forward"
            nodes = {function: self._nodes_of(function, edges_out=forward)
                     for function in dict.fromkeys(map(self.function_of, batch))}
            found = self._edges(list(dict.fromkeys(chain.from_iterable(nodes.values()))), direction,
                                sorted({*INTERPROCEDURAL_EDGE_KINDS, _CLOSURE}))
            edges = [edge for part in found.values() for edge in part]
            self._load_guard_sets(edge["guard_set"] for edge in edges)
            for edge in edges:
                edge["guard_dominators"] = [] if edge["guard_set"] is None else self._guards[edge["guard_set"]]
            self._mark_flow_directions([edge for edge in edges if edge["edge_kind"] == "TAINT_STEP"])
            self._load_definitions(edge[end] for edge in edges for end in ("source_id", "target_id"))
            for function, own in nodes.items():
                merged: list[Mapping[str, Any]] = []
                for edge in chain.from_iterable(map(found.__getitem__, own)):
                    leaving = self._leaving(edge)
                    if not forward:
                        merged += [between_functions(edge, source, function) for source in leaving]
                    elif function in leaving:
                        merged.append(between_functions(edge, function, self.function_of(edge["target_id"])))
                known[function] = sorted(merged, key=lambda edge: str(edge["edge_id"]))
        return known[node_id]

    def _mark_flow_directions(self, steps: Sequence[dict[str, Any]]) -> None:
        """Which way each data-flow step goes: as published, or for an older graph as the calls say."""
        from appsec_review.jobs.job_code_graph_index.flow_direction import FlowCalls

        unmarked = []
        for step, record in zip(steps, self.full_edges(steps), strict=True):
            if "flow_direction" in record:
                step["flow_direction"] = record["flow_direction"]
            else:
                unmarked.append(step)
        if not unmarked:
            return
        ends = [(step["source_id"], step["target_id"]) for step in unmarked]
        self._load_definitions(end for step in ends for end in step)
        calls = FlowCalls(ends, lambda node_id: found.nodes if (found := self._definitions[node_id]) else ())
        self.nodes.load(calls.nodes())
        ranks = json.dumps([self.nodes[node_id]["rank"] for node_id in calls.nodes()])
        for source, target, tier, line in read_packed(
                self._database, "e.source, e.target, e.resolution_tier, e.line",
                f"edges e WHERE e.source {_LISTED} AND +e.target {_LISTED} AND e.edge_kind='CALLS'", (ranks, ranks)):
            calls.add({"source_id": self.nodes.at(source)["node_id"], "target_id": self.nodes.at(target)["node_id"],
                       "resolution_tier": tier, "line": line})
        for step in unmarked:
            step["flow_direction"] = calls.direction(step["source_id"], step["target_id"], line=int(step["line"] or 0))

    def _load_definitions(self, node_ids: Iterable[str]) -> None:
        """Find the other nodes of these nodes' functions, all of one file and name at once."""
        from appsec_review.jobs.job_code_graph_index.function_identity import (
            definition_key, same_definitions, shared_keys,
        )

        missing = [node_id for node_id in dict.fromkeys(node_ids) if node_id not in self._definitions]
        self.nodes.load(missing)
        self._definitions.update(dict.fromkeys(missing))
        wanted = {definition_key(self.nodes[node_id]) for node_id in missing
                  if self.nodes[node_id]["node_kind"] == "function"}
        if not wanted:
            return
        # A graph can have one name in thousands of files, so the files are part of the question.
        rows = read_packed(
            self._database, "n.rank", "node_keys k CROSS JOIN nodes n ON n.rank = k.rank "
            f"WHERE k.key IN ({','.join('?' * len({name for _path, name, _language in wanted}))}) "
            f"AND n.node_kind='function' AND n.path {_LISTED}",
            [*sorted({_key("x", name) for _path, name, _language in wanted}),
             json.dumps(sorted({path for path, _name, _language in wanted}))])
        self.nodes.load_ranks(row[0] for row in rows)
        shared = shared_keys((node["node_id"], node) for node in map(self.nodes.at, sorted({row[0] for row in rows}))
                             if definition_key(node) in wanted)
        full = self.full_nodes(node_id for node_ids in shared for node_id in node_ids)
        for ids in shared:
            for definition in same_definitions(full[node_id] for node_id in ids):
                self._definitions.update(dict.fromkeys(definition.nodes, definition))
                self._functions.update(definition.functions())

    def _load_guard_sets(self, numbers: Iterable[int | None]) -> None:
        missing = {number for number in numbers if number is not None and number not in self._guards}
        if missing:
            for number, guards in read_packed(self._database, "g.id, g.guards", f"guard_sets g WHERE g.id {_LISTED}",
                                              (json.dumps(list(missing)),)):
                self._guards[number] = json.loads(guards)

    def has_interprocedural(self, node_id: str, direction: str) -> bool:
        flag = "has_out" if direction == "forward" else "has_in"
        nodes = self._nodes_of(node_id, edges_out=direction == "forward") if node_id in self._definitions else (node_id,)
        return any(self.nodes[node][flag] for node in nodes)

    def guard_dominators(self, node_ids: Sequence[str]) -> Iterator[tuple[str, Sequence[Any]]]:
        full = self.full_nodes(node_ids)
        return ((node_id, full[node_id].get("guard_dominators", ())) for node_id in node_ids)

    def full_nodes(self, node_ids: Iterable[str]) -> Mapping[str, Mapping[str, Any]]:
        """The published records of these nodes, from the shard."""
        from appsec_review.jobs.job_code_graph_index.alternate_cpg import iter_cpg_records

        missing = {node_id for node_id in node_ids if node_id not in self._full}
        if not missing:
            return self._full
        wanted: dict[int, dict[str, str]] = defaultdict(dict)
        for shard, identity, node_id in read_packed(
                self._database, "n.shard, n.identity, n.node_id", f"nodes n WHERE n.node_id {_LISTED}",
                (json.dumps(list(missing)),)):
            wanted[shard][identity] = node_id
        for shard, identities in wanted.items():
            for identity, record_type, record in iter_cpg_records(self._shard(shard), {}, only=identities):
                if record_type == "cpg_node":
                    self._full[identities[identity]] = record
        return self._full

    def full_edges(self, edges: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        """The published records of these edges, in the same order, from the shard."""
        from appsec_review.jobs.job_code_graph_index.alternate_cpg import iter_cpg_edges

        if not edges:
            return []
        wanted: dict[int, dict[str, int]] = defaultdict(dict)
        for number, shard, relation_id in read_packed(
                self._database, "r.id, r.shard, r.relation_id", f"relations r WHERE r.id {_LISTED}",
                (json.dumps(sorted({edge["relation"] for edge in edges})),)):
            wanted[shard][relation_id] = number
        found = {(relations[relation_id], position): edge
                 for shard, relations in wanted.items()
                 for relation_id, position, edge in iter_cpg_edges(self._shard(shard), only=relations)}
        return [found[edge["relation"], edge["position"]] for edge in edges]


SinkClass = tuple[str, str | None]
Way = tuple[tuple[str, ...], tuple[Mapping[str, Any], ...], tuple[str, ...]]
# What the search for a way to some sinks came to.
FOUND, NO_WAY, TOO_FAR, STOPPED = "found", "no_way", "too_far", "stopped"


@dataclass(slots=True)
class _Side:
    """How far the outline has grown from one end. ``partial`` if that end has more nodes than are looked at."""

    waiting: set[int]
    partial: bool = False
    later: set[int] = field(default_factory=set)
    done: set[int] = field(default_factory=set)
    depth: int = 0
    started: bool = False

    @property
    def exhausted(self) -> bool:
        return self.started and not self.waiting and not self.partial


@dataclass(slots=True)
class SinkGroup:
    """Sinks for which one way is wanted: those of one language and class, or the ones that a lookup names."""

    key: SinkClass | None
    count: int
    named: Collection[str] | None = None
    side: _Side | None = None


@dataclass(frozen=True, slots=True)
class WayResult:
    """``calls`` is the length of the shortest way, if known. ``settled`` is false if a way without a weak step
    may exist although only one with such a step was found."""

    status: str
    ways: tuple[Way, ...] = ()
    calls: int | None = None
    settled: bool = True


class _Outline:
    """The functions around the ends of a search, and the edges between them.

    It takes all nodes with one ``definition_key`` for one function and ignores the direction of data flows, which
    needs no record from the shard. So it can have ways that do not exist but it misses none, and the number of
    calls that it says a function is away from a sink is never too high.
    """

    def __init__(self, view: DiskCpgView, starts: "Candidates | _KindCandidates") -> None:
        self._view, self._starts = view, starts
        self._start_ranks = (None if isinstance(starts, _KindCandidates) else {view.rank(node_id) for node_id in starts})
        self.function: dict[int, int] = {}   # Each node's rank with the one that stands for its function here.
        self.nodes: dict[int, list[int]] = {}
        self.starts: set[int] = set()
        self.sinks: dict[SinkClass, set[int]] = defaultdict(set)
        # Target -> (source, calls, 0 no weak step or not known here, 1 may be linked by name only, 2 weak, record)
        self.into: dict[int, list[tuple[int, int, int, int, int]]] = defaultdict(list)
        self._out_known: set[int] = set()
        self._in_known: set[int] = set()
        self.work = 0
        # If something calls an entry point fact, whose step into its function is no call.
        self.enters_facts = False

    def _is_start(self, rank: int, kind: str, entry: int, language: str | None) -> bool:
        if self._start_ranks is not None:
            return rank in self._start_ranks
        starts = self._starts
        return (kind in starts._kinds and bool(entry or not starts._entrypoint_only)
                and (starts._language is None or (language or "unknown") == starts._language))

    def admit(self, ranks: Iterable[int]) -> None:
        missing = [rank for rank in dict.fromkeys(ranks) if rank not in self.function]
        for at in range(0, len(missing), _BATCH):
            self._admit(missing[at:at + _BATCH])

    def _admit(self, ranks: list[int]) -> None:
        columns = ("n.rank, n.node_kind, n.is_entrypoint, n.language, n.sink_class, COALESCE(n.path, ''), "
                   f"COALESCE(n.name, ''), {_LANGUAGE}, n.has_in")
        rows = read_packed(self._view._database, columns, f"nodes n WHERE n.rank {_LISTED}", (json.dumps(ranks),))
        wanted = {tuple(row[5:8]) for row in rows if row[1] == "function"}
        if wanted:
            names = sorted({_key("x", name) for _path, name, _language in wanted})
            rows += [row for row in read_packed(
                self._view._database, columns, "node_keys k CROSS JOIN nodes n ON n.rank = k.rank "
                f"WHERE k.key IN ({','.join('?' * len(names))}) AND n.node_kind='function' AND n.path {_LISTED}",
                [*names, json.dumps(sorted({path for path, _name, _language in wanted}))])
                if tuple(row[5:8]) in wanted]
        first: dict[tuple[str, ...], int] = {}
        for rank, kind, entry, language, sink_class, *key, has_in in sorted(rows, key=lambda row: row[0]):
            if rank in self.function:
                continue
            function = first.setdefault(tuple(key), rank) if kind == "function" else rank
            self.function[rank] = function
            self.nodes.setdefault(function, []).append(rank)
            self.work += 1
            self.enters_facts |= kind == "entrypoint" and bool(has_in)
            if self._is_start(rank, kind, entry, language):
                self.starts.add(function)
            if kind == "sink":
                self.sinks[key[2], sink_class].add(function)

    def neighbours(self, functions: Collection[int], *, forward: bool, room: int) -> tuple[set[int], set[int]] | None:
        """What is one step from these functions, without and with a call. None if that is more than ``room``."""
        from appsec_review.jobs.job_code_graph_index.alternate_cpg import INTERPROCEDURAL_EDGE_KINDS

        near, far = ("source", "target") if forward else ("target", "source")
        known, other = (self._out_known, self._in_known) if forward else (self._in_known, self._out_known)
        kinds = sorted({*INTERPROCEDURAL_EDGE_KINDS, _CLOSURE})
        ranks = [rank for function in functions for rank in self.nodes[function]]
        rows = read_packed(
            self._view._database, f"seq, {near}, {far}, edge_kind, tier, relation, position",
            f"(SELECT e.seq, e.{near}, e.{far}, e.edge_kind, e.resolution_tier='syntactic_fallback' AS tier, e.relation, "
            f"e.position FROM edges e WHERE e.{near} {_LISTED} AND e.edge_kind IN ({','.join('?' * len(kinds))}) LIMIT ?)",
            (json.dumps(ranks), *kinds, max(0, room) + 1))
        if len(rows) > room:
            return None
        rows.sort()
        self.work += len(rows)
        self.admit(row[2] for row in rows)
        steps: tuple[set[int], set[int]] = set(), set()
        for _seq, here, there, kind, fallback, relation, position in rows:
            one, two = self.function[here], self.function[there]
            calls = int(kind not in ("FN_TO_SINK", "ENTRYPOINT_TO_FN"))
            steps[calls].add(two)
            if two not in other:
                source, target = (one, two) if forward else (two, one)
                doubt = 2 if kind == _CLOSURE else int(kind == "CALLS" and bool(fallback))
                self.into[target].append((source, calls, doubt, relation, position))
        known.update(functions)
        return steps


class WaySearch:
    """Goes straight to sinks that a search over all paths from an entry point has no room to reach.

    The search over paths looks at each path on its own, so common sinks and helpers use up its limit long before a
    rare sink comes. This search asks for one kind of sink at a time, and for the way to it and not for all paths. An
    ``_Outline`` grows from the sinks and from the starts, a call at a time and where it is smaller, until it must
    contain every way within the limit. Its distances then lead a search over the real edges, with the rules of
    ``alternate_cpg._search_paths``, from start to sink with few steps aside.

    All its limits are numbers of functions and edges, so an answer does not depend on the host. ``out_of_time`` only
    ends a search that would lose the whole lookup's answer.
    """

    def __init__(self, view: DiskCpgView, starts: "Candidates | _KindCandidates", *, max_hops: int,
                 check_deadline: Callable[[], None], out_of_time: Callable[[], bool]) -> None:
        self._view, self._starts, self._max_hops = view, starts, max_hops
        self._check_deadline, self._out_of_time = check_deadline, out_of_time
        self._outline = _Outline(view, starts)
        self._forward: _Side | None = None
        self._from_facts = not isinstance(starts, _KindCandidates)
        self._functions_left = MAX_WAY_FUNCTIONS
        self._calls_left = MAX_CHECKED_CALLS
        self._name_only: dict[tuple[int, int], bool] = {}
        self._unread = False   # If the limit left calls whose record was not read.

    def run(self, groups: Sequence[SinkGroup], *, want: int = 1) -> list[WayResult]:
        """The result for each group. ``want`` is how many sinks of a group to find a way to, if that is cheap."""
        found: dict[int, WayResult] = {}
        languages = self._starts.languages()
        if not self._view.cross_language_edge and "unknown" not in languages:
            found = {number: WayResult(NO_WAY) for number, group in enumerate(groups)
                     if group.key is not None and group.key[0] not in languages}
        order = sorted(set(range(len(groups))) - found.keys(), key=lambda number: (groups[number].count, number))
        self._load_sinks([groups[number] for number in order if groups[number].named is None])
        for done, number in enumerate(order):
            left = len(order) - done
            found[number] = self._find(groups[number], want, (MAX_OUTLINE_WORK - self._outline.work) // left,
                                       self._functions_left // left)
        return [found[number] for number in range(len(groups))]

    def _load_sinks(self, groups: Sequence[SinkGroup]) -> None:
        """Where the outline of each group begins."""
        if not groups:
            return
        most = min(MAX_OUTLINE_WORK // 4, 2 * MAX_OUTLINE_WORK // len(groups))
        classes = sorted({group.key[1] for group in groups if group.key[1] is not None})
        named = f"n.sink_class IN ({','.join('?' * len(classes))})"
        if any(group.key[1] is None for group in groups):
            named += " OR n.sink_class IS NULL"
        rows = read_packed(
            self._view._database, "rank, language, sink_class",
            f"(SELECT n.rank, {_LANGUAGE} AS language, n.sink_class, row_number() OVER (PARTITION BY {_LANGUAGE}, "
            f"n.sink_class ORDER BY n.rank) AS place, count(*) OVER (PARTITION BY {_LANGUAGE}, n.sink_class) AS total "
            f"FROM nodes n WHERE n.node_kind='sink' AND ({named})) WHERE place % (1 + (total - 1) / ?) = 0",
            (*classes, most))
        found: dict[SinkClass, set[int]] = defaultdict(set)
        for rank, language, sink_class in rows:
            found[language, sink_class].add(rank)
        for group in groups:
            group.side = _Side(found[group.key], partial=group.count > most)

    # The outline

    def _goals(self, group: SinkGroup) -> set[int]:
        if group.named is None:
            return self._outline.sinks.get(group.key, set())
        ranks = map(self._view.rank, group.named)
        return {self._outline.function[rank] for rank in ranks if rank in self._outline.function}

    def _horizon(self, group: SinkGroup) -> int:
        """Every way with at most this many calls is in the outline."""
        starts, sinks = self._forward, group.side
        if starts is not None and starts.exhausted or sinks.exhausted:
            return _NO_LIMIT
        before, after = 0 if starts is None else starts.depth, 0 if sinks.partial else sinks.depth
        # Steps from an entry point fact or to a sink are no calls. The side at that end knows them once it has grown.
        unknown = self._outline.enters_facts or not after or not before and self._from_facts
        return max(0, before + after - unknown)

    def _grow(self, group: SinkGroup, most: int) -> bool:
        """Take the outline one call further, on the side with fewer functions if there is room for that and else on
        the other one. False if there is no room."""
        if self._forward is None and len(self._starts) <= MAX_OUTLINE_WORK // 4 and (
                not group.side.waiting or len(self._starts) < len(group.side.waiting)):
            seeds = self._starts.first(len(self._starts))
            self._view.load_nodes(seeds)
            self._forward = _Side({self._view.rank(node_id) for node_id in seeds})
        sides = [side for side in (group.side, self._forward) if side is not None and side.waiting]
        return any(self._extend(side, group, most) for side in sorted(sides, key=lambda side: len(side.waiting)))

    def _extend(self, side: _Side, group: SinkGroup, most: int) -> bool:
        outline = self._outline
        if most <= outline.work:
            return False
        if not side.started:
            room = max(1, (most - outline.work) // 8)
            if side is group.side and len(side.waiting) > room:
                # Too many to look at all of them, but some from all parts of the program are likely to do.
                ranks = sorted(side.waiting)
                side.waiting, side.partial = set(ranks[::-(-len(ranks) // room)]), True
            if len(side.waiting) > most - outline.work:
                return False
            outline.admit(side.waiting)
            side.waiting, side.started = {outline.function[rank] for rank in side.waiting}, True
        batch = 4 * _WALK_BATCH
        while side.waiting:
            self._check_deadline()
            now = set(heapq.nsmallest(batch, side.waiting))
            steps = None if self._out_of_time() else outline.neighbours(
                now, forward=side is self._forward, room=most - outline.work)
            if steps is None:
                if batch == 1 or self._out_of_time():
                    return False
                batch //= 8 if batch > 8 else batch
                continue
            side.done |= now
            side.waiting = (side.waiting | steps[0]) - side.done
            side.later |= steps[1]
        side.waiting, side.later = side.later - side.done, set()
        side.depth += 1
        return True

    def _distances(self, goals: Iterable[int], limit: int, *, sure: bool) -> dict[int, int]:
        """The fewest calls, up to ``limit``, from each function of the outline to a goal. ``sure`` leaves weak
        steps out."""
        into = self._outline.into
        distance: dict[int, int] = {}
        now, calls = set(goals), 0
        while now and calls <= limit:
            steps: tuple[set[int], set[int]] = set(), set()
            while now:
                distance.update(dict.fromkeys(now, calls))
                near: set[int] = set()
                doubtful: dict[tuple[int, int], tuple[int, int]] = {}
                for function in now:
                    for source, step, doubt, relation, position in into.get(function, ()):
                        if source in distance or sure and doubt == 2:
                            continue
                        if sure and doubt:
                            doubtful[relation, position] = source, step
                        else:
                            (steps[1] if step else near).add(source)
                unknown = sorted(record for record, (source, step) in doubtful.items()
                                 if source not in (steps[1] if step else near))
                weak = self._only_named(unknown)
                for record in unknown:
                    if record not in weak:
                        source, step = doubtful[record]
                        (steps[1] if step else near).add(source)
                now = near - distance.keys()
            now = steps[1] - distance.keys()
            calls += 1
        return distance

    def _only_named(self, records: Sequence[tuple[int, int]]) -> set[tuple[int, int]]:
        """Which of these calls only a name links to its target, as far as the lookup may read their records."""
        from appsec_review.jobs.job_code_graph_index.flow_direction import name_only_call

        unread = [record for record in records if record not in self._name_only]
        self._unread |= len(unread) > self._calls_left
        unread = unread[:self._calls_left]
        self._calls_left -= len(unread)
        for at in range(0, len(unread), _BATCH):
            self._check_deadline()
            part = unread[at:at + _BATCH]
            edges = self._view.full_edges([{"relation": relation, "position": position} for relation, position in part])
            self._name_only.update(zip(part, map(name_only_call, edges), strict=True))
        return {record for record in records if self._name_only.get(record)}

    def weak_steps(self, edges: Sequence[Mapping[str, Any]]) -> list[bool]:
        """For each edge if it is a weak step: linked by name only, a return, or a flow of unknown direction."""
        from appsec_review.jobs.job_code_graph_index.flow_direction import STEP_RETURN, STEP_UNKNOWN, step_class

        doubtful = {(edge["relation"], edge["position"]) for edge in edges
                    if edge["edge_kind"] == "CALLS" and edge["resolution_tier"] == "syntactic_fallback"}
        self._only_named(sorted(doubtful))
        # A call that could not be read is not known to be sure.
        return [step_class(edge) in (STEP_RETURN, STEP_UNKNOWN)
                or (record := (edge["relation"], edge["position"])) in doubtful and self._name_only.get(record, True)
                for edge in edges]

    # The search over the real edges

    def _find(self, group: SinkGroup, want: int, work: int, functions: int) -> WayResult:
        if group.named is not None:
            group.side = _Side({self._view.rank(node_id) for node_id in group.named})
        most, last = self._outline.work + work, self._functions_left - functions
        limit = self._max_hops
        settled, horizon = True, self._horizon(group)
        while True:
            grown = horizon < limit and self._grow(group, most)
            horizon = self._horizon(group)
            # As long as the outline can grow, only a way that is surely the shortest counts.
            reach = min(limit, horizon) if grown and not group.side.partial else limit
            settled = True
            if self._nearest(group, reach) <= reach:
                sure = self._distances(self._goals(group), reach, sure=True)
                found, settled = self._ways(group, sure, reach, want, last + functions // 2, sure=True)
                ways = _short(found)
                if ways:
                    return WayResult(FOUND, ways, _calls(ways[0]))
            if not grown or horizon >= limit:
                break
        settled = settled and horizon >= limit and not self._unread
        # No way without a weak step. Any way will do, and if there is none within the limit, how long one is.
        most, beyond = min(most, self._outline.work + work // 4), False
        while True:
            reach = max(limit, horizon)
            found, complete = [], True
            if self._nearest(group, reach) <= reach:
                distance = self._distances(self._goals(group), reach, sure=False)
                found, complete = self._ways(group, distance, reach, want, last, sure=False)
            if found:
                calls, ways = _calls(found[0]), _short(way for way in found if _calls(way) <= limit)
                if ways:
                    return WayResult(FOUND, ways, _calls(ways[0]), settled)
                return WayResult(TOO_FAR, calls=calls if calls > limit else None)
            beyond = beyond or horizon >= limit and (complete or self._nearest(group, limit) > limit)
            if horizon == _NO_LIMIT and complete:
                return WayResult(NO_WAY)
            if not complete or not beyond or not self._grow(group, most):
                return WayResult(TOO_FAR if beyond else STOPPED)
            horizon = self._horizon(group)

    def _nearest(self, group: SinkGroup, limit: int) -> int:
        """The fewest calls from a start to a goal in the outline, or more than ``limit``."""
        starts, into = self._outline.starts, self._outline.into
        now = set(self._goals(group)) if starts else set()
        seen: set[int] = set()
        calls = 0
        while now and calls <= limit:
            steps: tuple[set[int], set[int]] = set(), set()
            while now:
                if not now.isdisjoint(starts):
                    return calls
                seen |= now
                steps[0].clear()
                for function in now:
                    for source, step, *_record in into.get(function, ()):
                        if source not in seen:
                            steps[step].add(source)
                now = set(steps[0])
            now = steps[1] - seen
            calls += 1
        return _NO_LIMIT + 1

    def _ways(self, group: SinkGroup, distance: Mapping[int, int], limit: int, want: int, last: int, *,
              sure: bool) -> tuple[list[Way], bool]:
        """The shortest ways of at most ``limit`` calls to up to ``want`` sinks, and if the search was complete.

        Functions are taken in the order of the calls to them and the fewest that the outline says must follow. A
        function can be reached before and after the first call, which decides if data may still return to a caller.
        """
        from appsec_review.jobs.job_code_graph_index.alternate_cpg import _TIER_RANK, _UNCOUNTED_HOP_KINDS, _is_start
        from appsec_review.jobs.job_code_graph_index.flow_direction import (
            STEP_CALL, STEP_RETURN, STEP_UNKNOWN, step_class,
        )

        view, outline = self._view, self._outline
        ways: list[Way] = []
        waiting: list[tuple[int, int, int, bool, str]] = [
            (distance[start], distance[start], start, False, "") for start in outline.starts
            if distance.get(start, limit + 1) <= limit]
        heapq.heapify(waiting)
        calls_to: dict[tuple[str, bool], int] = {}
        came: dict[tuple[str, bool], tuple[Mapping[str, Any], tuple[str, bool]] | None] = {}
        first: dict[tuple[str, bool], str] = {}   # Where the way to it starts.
        done: set[tuple[str, bool]] = set()
        reached: set[str] = set()
        extra = None   # How far the search may still go for more than one way.
        while waiting:
            if self._functions_left <= (last if extra is None else max(last, extra)) or self._out_of_time():
                return ways, bool(ways)
            self._check_deadline()
            _estimate, left, rank, bound, node_id = heapq.heappop(waiting)
            if not node_id:
                view.nodes.load_ranks(outline.nodes[rank])
                for own in outline.nodes[rank]:
                    start = view.nodes.at(own)["node_id"]
                    if start in self._starts and view.function_of(start) == start and _is_start(view, start, self._starts):
                        calls_to[start, False], came[start, False], first[start, False] = 0, None, start
                        heapq.heappush(waiting, (left, left, own, False, start))
                continue
            state = node_id, bound
            if state in done:
                continue
            done.add(state)
            if came[state] is not None and node_id not in reached and self._is_goal(group, node_id):
                reached.add(node_id)
                ways.append(_way_to(state, came))
                if len(ways) >= want:
                    return ways, True
                extra = self._functions_left - 64 if extra is None else extra
            if view.nodes[node_id]["node_kind"] == "sink":
                continue
            read = len(view._interprocedural["forward"])
            upcoming = [entry[4] for entry in waiting[:4] if entry[4]]
            edges = sorted(view.interprocedural_edges(node_id, "forward", upcoming), key=lambda edge: (
                step_class(edge), _TIER_RANK.get(str(edge["resolution_tier"]), 9)))
            self._functions_left -= len(view._interprocedural["forward"]) - read
            follow = []
            for edge in edges:
                step = step_class(edge)
                left_there = distance.get(outline.function.get(view.rank(edge["target_id"]), -1))
                if left_there is None or bound and step == STEP_RETURN or edge["target_id"] == first[state]:
                    continue
                after = edge["target_id"], bound or step in (STEP_CALL, STEP_UNKNOWN)
                calls = calls_to[state] + (edge["edge_kind"] not in _UNCOUNTED_HOP_KINDS)
                if calls + left_there <= limit and calls < calls_to.get(after, _NO_LIMIT):
                    follow.append((edge, after, calls, left_there))
            weak = self.weak_steps([edge for edge, *_rest in follow]) if sure else [False] * len(follow)
            for (edge, after, calls, left_there), is_weak in zip(follow, weak, strict=True):
                if not is_weak and calls < calls_to.get(after, _NO_LIMIT):
                    calls_to[after], came[after], first[after] = calls, (edge, state), first[state]
                    first_of_all = -1 if self._is_goal(group, after[0]) else left_there
                    heapq.heappush(waiting, (calls + left_there, first_of_all, view.rank(after[0]), *after[::-1]))
        return ways, True

    def _is_goal(self, group: SinkGroup, node_id: str) -> bool:
        if group.named is not None:
            return node_id in group.named
        node = self._view.nodes[node_id]
        return node["node_kind"] == "sink" and (str(node["language"] or "unknown"), node["sink_class"]) == group.key


def _calls(way: Way) -> int:
    from appsec_review.jobs.job_code_graph_index.alternate_cpg import _UNCOUNTED_HOP_KINDS

    return sum(edge["edge_kind"] not in _UNCOUNTED_HOP_KINDS for edge in way[1])


def _short(ways: Iterable[Way]) -> tuple[Way, ...]:
    """Without ways that have more steps than a path may have, calls or not."""
    return tuple(way for way in ways if len(way[1]) <= 16)


def _way_to(state: tuple[str, bool],
            came: Mapping[tuple[str, bool], tuple[Mapping[str, Any], tuple[str, bool]] | None]) -> Way:
    nodes, edges = [state[0]], []
    while (step := came[state]) is not None:
        edge, state = step
        nodes.append(state[0])
        edges.append(edge)
    return tuple(nodes[::-1]), tuple(edges[::-1]), tuple(str(edge["edge_id"]) for edge in reversed(edges))


def sink_groups(view: DiskCpgView, sink_class: str | None, language: str | None) -> list[SinkGroup]:
    """Each language and class of sinks in the graph that a lookup asks for."""
    rows = view._database.execute(
        "SELECT language, sink_class, sum(nodes) FROM kind_counts WHERE node_kind='sink' "
        "AND (?1 IS NULL OR sink_class=?1) AND (?2 IS NULL OR language=?2) GROUP BY language, sink_class",
        (sink_class, language)).fetchall()
    return [SinkGroup((found, kind), count) for found, kind, count in sorted(rows, key=lambda row: (row[0], row[1] or ""))]


def _sinks_text(groups: Sequence[SinkGroup], found: Mapping[int, WayResult]) -> str:
    """The kinds of sinks by name, those with the shortest way first and each language in turn, as far as short."""
    named: list[str] = []
    room = MAX_NAMED_SINKS_BYTES
    for number in _in_turn(found, lambda number: (found[number].calls or 0, -groups[number].count, number),
                           lambda number: groups[number].key[0]):
        group, calls = groups[number], found[number].calls
        text = (f"{group.key[0]} {group.key[1] or 'unclassified'} ({group.count} sink{'s' if group.count > 1 else ''}"
                + (f", {calls} calls)" if calls else ")"))
        room -= len(text.encode()) + 2
        if room < 0:
            return ", ".join([*named, f"and {len(found) - len(named)} more"])
        named.append(text)
    return ", ".join(named)


def _in_turn(numbers: Iterable[int], order: Callable[[int], Any], language: Callable[[int], str]) -> list[int]:
    turn: Counter[str] = Counter()
    places = []
    for number in sorted(numbers, key=order):
        name = language(number)
        places.append((turn[name], name, number))
        turn[name] += 1
    return [number for _turn, _name, number in sorted(places)]


def _way_gaps(groups: Sequence[SinkGroup], results: Mapping[int, WayResult], *, nothing: bool, asked: bool,
              max_hops: int) -> list[str]:
    """What an answer says about the sinks that it has no path to. The part that must not be cut off comes first."""
    known = {
        STOPPED: "the search stopped at its limit, so it is not known if there is one",
        TOO_FAR: f"there is none of at most {max_hops} calls",
        NO_WAY: "this graph has no way from these starts to these sinks",
    }
    gaps = []
    for status, reason in known.items():
        found = {number: result for number, result in results.items() if result.status == status}
        if not found or status == NO_WAY and not (nothing or asked):
            continue
        text = f"no Alternate CPG inter-procedural path matched within max_hops={max_hops}"
        if not nothing:
            text += f" for {len(found)} kind(s) of sinks"
        text += f": {reason}"
        if status == TOO_FAR:
            calls = min((result.calls for result in found.values() if result.calls), default=None)
            text += f"; the shortest way needs {calls} calls" if calls else "; if there is a longer one is not known"
        if len(groups) > 1:
            text += f": {_sinks_text(groups, found)}"
        gaps.append(text + ". Calls that the graph lacks, such as unresolved dynamic dispatch, are not excluded")
    return gaps


def cover_sinks(
    view: DiskCpgView,
    chains: Sequence[Way],
    cuts: Collection[str],
    *,
    source: str | None,
    sink: str | None,
    sink_class: str | None,
    entrypoint_only: bool,
    language: str | None,
    max_hops: int,
    limit: int,
    check_deadline: Callable[[], None],
    out_of_time: Callable[[], bool],
) -> tuple[list[Way], list[str]]:
    """The paths of a lookup with one to each kind of sink first, and what to say about kinds without one.

    ``chains`` and ``cuts`` are what the search over all paths found and why it stopped. Only for kinds that it has no
    path without a weak step to, and only if it stopped early or found nothing, ``WaySearch`` looks for a way. The
    order is the same for each page: it depends on the first paths, which do not change when more are asked for.
    """
    from appsec_review.jobs.job_code_graph_index.alternate_cpg import canonical_cpg_language

    language = canonical_cpg_language(language) if language else None
    starts = view.candidates(source, {"function"} if source is None else {"function", "entrypoint"},
                             entrypoint_only=entrypoint_only and source is None, language=language)
    if sink is None:
        groups = sink_groups(view, sink_class, language)
    else:
        named = view.candidates(sink, {"sink", "function"}, sink_class=sink_class, language=language)
        groups = [SinkGroup(None, len(named), named)] if named else []
    if not starts or not groups:
        return list(chains), [
            f"no Alternate CPG inter-procedural path matched within max_hops={max_hops}: the graph has no such "
            f"{'sink' if starts else 'start'}, so there was nothing to search. Code that the graph lacks is not excluded"]
    first = chains[:max(limit + 1, 50)]
    complete = len(chains) < max(limit + 1, 50) and not set(cuts) - {"hop_limit"}
    if complete and 0 < len(chains) <= limit:
        return list(chains), []

    search = WaySearch(view, starts, max_hops=max_hops, check_deadline=check_deadline, out_of_time=out_of_time)
    number_of = {group.key: number for number, group in enumerate(groups)}
    lead: dict[int, Way] = {}
    sure: set[int] = set()
    for way in first:
        node = view.nodes[way[0][-1]]
        number = 0 if sink is not None else number_of[str(node["language"] or "unknown"), node["sink_class"]]
        if number not in sure and not any(search.weak_steps(way[1])):
            lead[number] = way
            sure.add(number)
        lead.setdefault(number, way)
    results: dict[int, WayResult] = {}
    more: list[Way] = []
    if not chains or not complete:
        missing = [number for number in range(len(groups)) if number not in sure]
        want = min(limit, 8) if len(groups) == 1 or sink_class is not None else 1
        results = dict(zip(missing, search.run([groups[number] for number in missing], want=want), strict=True))
    for number, result in results.items():
        if result.ways and (number not in lead or not any(search.weak_steps(result.ways[0][1]))):
            lead[number] = result.ways[0]
        more.extend(result.ways)
        if complete and result.status == STOPPED:
            # The search over all paths did not stop early, so it knows more.
            results[number] = WayResult(TOO_FAR if cuts else NO_WAY)
    order = _in_turn(lead, lambda number: (_calls(lead[number]), number),
                     lambda number: str(view.nodes[lead[number][0][-1]]["language"] or "unknown"))
    shown = {way[2]: way for way in (*(lead[number] for number in order), *more, *chains)}
    gaps = _way_gaps(groups, {number: result for number, result in results.items() if number not in lead},
                     nothing=not shown, asked=sink_class is not None, max_hops=max_hops)
    unsure = {number: result for number, result in results.items()
              if number in lead and (result.status == STOPPED or not result.settled)}
    if unsure:
        gaps.append("the paths shown have a weak step, and the search stopped before it was known if there is one "
                    "without" + (f": {_sinks_text(groups, unsure)}" if len(groups) > 1 else ""))
    return list(shown.values()), gaps
