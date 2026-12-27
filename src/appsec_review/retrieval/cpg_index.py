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

from collections import defaultdict
from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import time
from typing import TYPE_CHECKING, Any, Callable, Collection, Iterable, Iterator, Mapping, Sequence

from ._query_work import connect_shard, read_packed

if TYPE_CHECKING:  # pragma: no cover
    from .core import RetrievalCore

FORMAT = "appsec-review/graph-lookup/1"
ALTERNATE_CPG_SHARD_ID = "alternate-cpg"
PREPARE_SECONDS = 3600
_BATCH = 2000
# Nodes whose edges a walk reads together, and SQLite instructions between two deadline checks.
_WALK_BATCH = 128
_DEADLINE_STEPS = 1_000_000

_META_SCHEMA = "CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;"
_SCHEMA = """
CREATE TABLE guard_sets(id INTEGER PRIMARY KEY, guards TEXT NOT NULL);
CREATE TABLE nodes(rank INTEGER PRIMARY KEY, node_id TEXT NOT NULL UNIQUE, shard INTEGER NOT NULL,
  identity TEXT NOT NULL, node_kind TEXT, block_kind TEXT, language TEXT, path TEXT, start_line INTEGER,
  end_line INTEGER, function_id TEXT, function_rank INTEGER, name TEXT, is_entrypoint INTEGER NOT NULL,
  sink_class TEXT, resolution_tier TEXT, has_out INTEGER NOT NULL, has_in INTEGER NOT NULL);
CREATE TABLE node_keys(key BLOB NOT NULL, rank INTEGER NOT NULL, PRIMARY KEY(key, rank)) WITHOUT ROWID;
CREATE TABLE relations(id INTEGER PRIMARY KEY, shard INTEGER NOT NULL, relation_id TEXT NOT NULL);
CREATE TABLE edges(seq INTEGER PRIMARY KEY, edge_id TEXT NOT NULL, edge_kind TEXT NOT NULL,
  source INTEGER NOT NULL, target INTEGER NOT NULL, resolution_tier TEXT, line INTEGER, guard_set INTEGER,
  relation INTEGER NOT NULL, position INTEGER NOT NULL);
"""
_STAGING_SCHEMA = """
CREATE TABLE staging.node_keys(key BLOB, ordinal INTEGER);
CREATE TABLE staging.ranks(ordinal INTEGER PRIMARY KEY, rank INTEGER);
CREATE TABLE staging.edges(ordinal INTEGER PRIMARY KEY, edge_id TEXT, edge_kind TEXT, source INTEGER,
  target INTEGER, resolution_tier TEXT, line INTEGER, guard_set INTEGER, relation INTEGER, position INTEGER);
"""
_INDEXES = """
CREATE INDEX nodes_path ON nodes(path, rank);
CREATE INDEX nodes_kind ON nodes(node_kind, rank);
CREATE INDEX nodes_function ON nodes(function_rank, rank) WHERE function_rank IS NOT NULL;
CREATE INDEX edges_source ON edges(source, seq);
CREATE INDEX edges_target ON edges(target, seq);
"""
_NODE_FIELDS = ("rank", "node_id", "node_kind", "block_kind", "language", "path", "start_line", "end_line",
                "function_id", "name", "is_entrypoint", "sink_class", "resolution_tier", "has_out", "has_in")
_NODE_COLUMNS = ", ".join(f"n.{name}" for name in _NODE_FIELDS)
_EDGE_COLUMNS = "e.edge_id, e.edge_kind, e.resolution_tier, e.line, e.guard_set, e.relation, e.position"
_LISTED = "IN (SELECT value FROM json_each(?))"


class GraphLookupUnavailable(RuntimeError):
    """The run has no usable lookup index for the accepted graph."""


class GraphLookupBuildError(RuntimeError):
    """The lookup index could not be built. ``runtime.oom_guard`` never turns this into a stand-in."""


@dataclass(frozen=True, slots=True)
class LookupKind:
    """One kind of lookup index: where its files are, which shards they repeat and what fills them.

    ``fill`` gets the core, the shards, the open draft with ``schema`` in it (and ``staging_schema`` in
    an attached scratch file) and the deadline. It returns further ``meta`` entries; those named
    ``*_count`` are also logged.
    """

    name: str
    source: str
    format: str
    directory: str
    event: str
    schema: str
    fill: Callable[["RetrievalCore", Sequence[Mapping[str, Any]], sqlite3.Connection, float], dict[str, Any]]
    staging_schema: str = ""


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

        prepare_lookup(core, shards, GRAPH_LOOKUP, core.clock() + PREPARE_SECONDS)


def prepare_lookup(core: "RetrievalCore", shards: Sequence[Mapping[str, Any]], kind: LookupKind,
                   deadline: float) -> None:
    """Make the index file of ``shards`` available, building it if no process has yet."""
    from appsec_review.storage.lock import bounded_file_lock

    for shard in shards:
        # The first read of a shard verifies it, which a lookup's deadline may not allow either.
        with core._routed_read(shard, deadline):
            pass
    try:
        path = lookup_path(core.run_root, shards, kind)
        if _is_ready(path, shards, kind):
            return
        with bounded_file_lock(path.with_name(path.name + ".lock"), PREPARE_SECONDS):
            if not _is_ready(path, shards, kind):
                started = time.monotonic()
                counts = _build(core, shards, path, deadline, kind)
                core.log.write(kind.event, run_id=core.run_id, job_id="retrieval", details={
                    **counts, "size_bytes": path.stat().st_size,
                    "duration_ms": int((time.monotonic() - started) * 1000)})
    except Exception as exc:
        raise GraphLookupBuildError(f"{kind.name} could not be built: {type(exc).__name__}: {exc}") from exc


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


def _insert(database: sqlite3.Connection, sql: str, rows: Iterable[tuple[Any, ...]]) -> None:
    batch: list[tuple[Any, ...]] = []
    for row in rows:
        batch.append(row)
        if len(batch) >= _BATCH:
            database.executemany(sql, batch)
            batch.clear()
    database.executemany(sql, batch)


def _build(core: "RetrievalCore", shards: Sequence[Mapping[str, Any]], path: Path,
           deadline: float, kind: LookupKind) -> dict[str, int]:
    """Write the index beside its final name and rename it when it is complete. Hold the lock."""
    drafts = f".tmp-{path.stem}-"
    for leftover in path.parent.glob(f"{drafts}*"):
        leftover.unlink(missing_ok=True)
    draft, staging = (path.with_name(f"{drafts}{os.getpid()}.{part}") for part in ("index", "staging"))
    try:
        with closing(sqlite3.connect(draft)) as database:
            database.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA temp_store=MEMORY;"
                                   "PRAGMA cache_size=-65536;" + _META_SCHEMA + kind.schema)
            if kind.staging_schema:
                database.execute("ATTACH DATABASE ? AS staging", (str(staging),))
                database.executescript("PRAGMA staging.journal_mode=OFF; PRAGMA staging.synchronous=OFF;"
                                       + kind.staging_schema)
            meta = kind.fill(core, shards, database, deadline)
            _insert(database, "INSERT INTO meta VALUES(?,?)", ((key, json.dumps(value)) for key, value in {
                "format": kind.format, "shards": [str(shard["sha256"]) for shard in shards], **meta}.items()))
            database.commit()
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
    from appsec_review.jobs.job_code_graph_index.alternate_cpg import (
        CPG_EDGE_KINDS, INTERPROCEDURAL_EDGE_KINDS, _location_order, iter_cpg_edges, iter_cpg_records,
        read_cpg_settings,
    )

    def check_deadline() -> None:
        core._check_deadline(deadline)

    several = len(shards) > 1
    slice_depths: list[int] = []
    # Per node: ordinal, shard, entity ID, then the columns from node_kind to resolution_tier.
    nodes: dict[str, tuple[Any, ...]] = {}
    shared: dict[Any, Any] = {}
    guard_sets: dict[str, int] = {}
    ordinal = 0
    with ExitStack() as stack:
        sources = []
        for shard in shards:
            stack.enter_context(core._routed_read(shard, deadline))
            sources.append(stack.enter_context(_open_shard(core, shard, deadline)))

        def shard_nodes() -> Iterator[tuple[bytes, int]]:
            nonlocal ordinal
            for number, source in enumerate(sources):
                settings = read_cpg_settings(source)
                for identity, record_type, node in iter_cpg_records(source, settings, check_deadline=check_deadline):
                    if record_type != "cpg_node":
                        continue
                    node_id = str(node["node_id"])
                    if several and node_id in nodes:
                        continue
                    ordinal += 1
                    nodes[node_id] = (ordinal, number, identity, *(
                        shared.setdefault(value, value) for value in (
                            node["node_kind"], node.get("block_kind"), node.get("language"), node.get("path"),
                            node.get("start_line"), node.get("end_line"), node.get("function_id"), node["name"],
                            int(bool(node.get("is_entrypoint"))), node.get("sink_class"),
                            node.get("resolution_tier"))))
                    for key in _node_keys(node):
                        yield key, ordinal
                if "max_slice_depth" in settings:
                    slice_depths.append(int(settings["max_slice_depth"]))

        _insert(database, "INSERT INTO staging.node_keys VALUES(?,?)", shard_nodes())
        order = sorted(nodes, key=lambda node_id: _location_order(
            node_id, {"path": nodes[node_id][6], "start_line": nodes[node_id][7]}))
        ranks = {node_id: rank for rank, node_id in enumerate(order)}
        languages = [str(nodes[node_id][5] or "unknown") for node_id in order]
        has_out, has_in = bytearray(len(order)), bytearray(len(order))
        cross_language = False
        relations = 0

        def shard_edges() -> Iterator[tuple[Any, ...]]:
            nonlocal cross_language, relations
            seen: set[str] = set()
            number_of_edge = 0
            for number, source in enumerate(sources):
                relation = None
                for relation_id, position, edge in iter_cpg_edges(source, check_deadline=check_deadline):
                    if relation_id != relation:
                        relation = relation_id
                        relations += 1
                        database.execute("INSERT INTO relations VALUES(?,?,?)", (relations, number, relation_id))
                    kind, edge_id = edge.get("edge_kind"), str(edge["edge_id"])
                    start = ranks.get(str(edge.get("source_id") or ""))
                    end = ranks.get(str(edge.get("target_id") or ""))
                    if kind not in CPG_EDGE_KINDS or start is None or end is None or (several and edge_id in seen):
                        continue
                    if several:
                        seen.add(edge_id)
                    guards = None
                    if kind in INTERPROCEDURAL_EDGE_KINDS:
                        has_out[start] = has_in[end] = 1
                        cross_language = cross_language or languages[start] != languages[end]
                        text = json.dumps([{"node_id": item.get("node_id"), "branch": item.get("branch")}
                                           for item in edge.get("guard_dominators", ()) if isinstance(item, Mapping)])
                        if text != "[]":
                            guards = guard_sets.setdefault(text, len(guard_sets) + 1)
                    number_of_edge += 1
                    yield (number_of_edge, edge_id, kind, start, end, edge.get("resolution_tier"), edge.get("line"),
                           guards, relations, position)

        _insert(database, "INSERT INTO staging.edges VALUES(?,?,?,?,?,?,?,?,?,?)", shard_edges())

    _insert(database, f"INSERT INTO nodes VALUES({','.join('?' * 18)})", (
        (rank, node_id, record[1], record[2], *record[3:9], record[9], ranks.get(str(record[9] or "")),
         *record[10:14], has_out[rank], has_in[rank])
        for rank, node_id in enumerate(order) for record in (nodes[node_id],)))
    _insert(database, "INSERT INTO staging.ranks VALUES(?,?)",
            ((nodes[node_id][0], rank) for rank, node_id in enumerate(order)))
    node_count = len(order)
    del nodes, order, ranks, languages, shared
    _insert(database, "INSERT INTO guard_sets VALUES(?,?)", ((number, text) for text, number in guard_sets.items()))
    database.execute("INSERT INTO node_keys SELECT DISTINCT k.key, r.rank FROM staging.node_keys k "
                     "JOIN staging.ranks r ON r.ordinal = k.ordinal ORDER BY k.key, r.rank")
    database.execute(
        "INSERT INTO edges(edge_id, edge_kind, source, target, resolution_tier, line, guard_set, relation, position) "
        "SELECT edge_id, edge_kind, source, target, resolution_tier, line, guard_set, relation, position "
        "FROM staging.edges ORDER BY edge_id, ordinal")
    for statement in _INDEXES.split(";"):
        check_deadline()
        database.execute(statement)
    return {"max_slice_depth": min(slice_depths, default=16), "cross_language_edge": cross_language,
            "node_count": node_count, "edge_count": database.execute("SELECT count(*) FROM edges").fetchone()[0]}


GRAPH_LOOKUP = LookupKind(
    name="graph lookup index", source="analysis/alternate-cpg shard", format=FORMAT,
    directory="data/indexing/graph-lookup", event="GRAPH_LOOKUP_INDEX_BUILT", schema=_SCHEMA, fill=_fill,
    staging_schema=_STAGING_SCHEMA)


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
        self._interprocedural: dict[str, dict[str, list[dict[str, Any]]]] = {"forward": {}, "backward": {}}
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
                   sink_class: str | None = None) -> list[tuple[str, str]]:
        # With a query the matching ranks decide which rows are read; "+" keeps the kind index out of it.
        where = [f"{'' if query is None else '+'}n.node_kind IN ({','.join('?' * len(kinds))})"]
        values: list[Any] = sorted(kinds)
        if entrypoint_only:
            where.append("n.is_entrypoint")
        if sink_class is not None:
            where.append("n.sink_class=?")
            values.append(sink_class)
        if query is not None:
            keys = _query_keys(query)
            where.append(f"n.rank IN (SELECT rank FROM node_keys WHERE key IN ({','.join('?' * len(keys))}))")
            values.extend(keys)
        rows = read_packed(self._database, "n.rank, n.node_id, n.language", f"nodes n WHERE {' AND '.join(where)}", values)
        return [(node_id, str(language or "unknown")) for _rank, node_id, language in sorted(rows)]

    def slice_seeds(self, *, criterion_node_id: str | None, path: str | None, line: int | None,
                    function_name: str | None) -> list[tuple[str, str, str | None]]:
        where: list[str] = []
        values: list[Any] = []

        def matching(query: str) -> str:
            keys = _query_keys(query)
            values.extend(keys)
            return f"SELECT rank FROM node_keys WHERE key IN ({','.join('?' * len(keys))})"

        if criterion_node_id is not None:
            where.append(f"n.rank IN ({matching(criterion_node_id)})")
        elif not (path or function_name or line is not None):
            return []
        else:
            if path and path != "unknown":
                where.append("n.path=?")
                values.append(path)
            if line is not None:
                where.append("COALESCE(n.start_line, 0) <= ? AND ? <= COALESCE(n.end_line, 0)")
                values.extend((line, line))
            if function_name:
                where.append(f"n.rank IN ({matching(function_name)} UNION SELECT m.rank FROM nodes m "
                             f"WHERE m.function_rank IN ({matching(function_name)}))")
        rows = read_packed(self._database, "n.rank, n.node_id, n.node_kind, f.rank, f.node_id",
                           "nodes n LEFT JOIN nodes f ON f.rank = n.function_rank "
                           f"WHERE {' AND '.join(where) or '1'}", values)
        rows.sort()
        for rank, node_id, _kind, function_rank, function_id in rows:
            self._seed_ranks[node_id] = rank
            if function_id is not None:
                self._seed_ranks[function_id] = function_rank
        return [(node_id, str(kind), function_id) for _rank, node_id, kind, _function_rank, function_id in rows]

    def _edges(self, node_ids: Sequence[str], direction: str, kinds: Sequence[str]) -> dict[str, list[dict[str, Any]]]:
        """Each node's edges in ``edge_id`` order. The nodes they lead to are kept for the walk."""
        near, far = ("source", "target") if direction == "forward" else ("target", "source")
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

        known = self._interprocedural[direction]
        if node_id not in known:
            batch = {node_id: None}
            for other in upcoming:
                if len(batch) >= _WALK_BATCH:
                    break
                if other not in known:
                    batch[other] = None
            found = self._edges(list(batch), direction, sorted(INTERPROCEDURAL_EDGE_KINDS))
            edges = [edge for part in found.values() for edge in part]
            self._load_guard_sets(edge["guard_set"] for edge in edges)
            for edge in edges:
                edge["guard_dominators"] = [] if edge["guard_set"] is None else self._guards[edge["guard_set"]]
            known.update(found)
        return known[node_id]

    def _load_guard_sets(self, numbers: Iterable[int | None]) -> None:
        missing = {number for number in numbers if number is not None and number not in self._guards}
        if missing:
            for number, guards in read_packed(self._database, "g.id, g.guards", f"guard_sets g WHERE g.id {_LISTED}",
                                              (json.dumps(list(missing)),)):
                self._guards[number] = json.loads(guards)

    def has_interprocedural(self, node_id: str, direction: str) -> bool:
        return bool(self.nodes[node_id]["has_out" if direction == "forward" else "has_in"])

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
