"""The run's CFG lookup index: how ``query_cfg_function`` and ``query_guard_dominators`` find functions.

A syntax shard keeps each function's CFG inside the JSON payload of one ``ast_node`` row, among millions
of rows without one. Finding a function there means parsing every payload, which takes longer than one
lookup may on a large C++ target. ``RetrievalCore.prepare_graph_lookup`` therefore writes one small SQLite
file per syntax shard below ``data/indexing/cfg-lookup``, once per run and outside every query deadline.

A file holds only the values a lookup selects and orders functions by. The CFG itself is still read from
the shard. Files are named, checked, built and opened as described in ``cpg_index``: a lookup reaches one
through ``RetrievalCore._routed_read`` of its shard and never builds it, so a missing or different file is
a named gap. A shard without a CFG has a file too. That tells "no function" from "not indexed".
"""
from __future__ import annotations

import json
import sqlite3
from typing import TYPE_CHECKING, Any, Mapping, Sequence

from ._query_work import read_packed
from .cpg_index import (
    PREPARE_SECONDS, GraphLookupUnavailable, LookupKind, _insert, _open_shard, open_lookup, prepare_lookup,
)
from .syntax_contract import CFG_SCHEMA

if TYPE_CHECKING:  # pragma: no cover
    from .core import RetrievalCore

SYNTAX_JOB = "job_tree_sitter_ast"
# What functions are ordered by, in lookups and in their cursors.
ORDER = "f.path, f.start_line, f.end_line, f.function_id"

# Columns have no type, so that values compare exactly as ``json_extract`` returned them.
_SCHEMA = """
CREATE TABLE functions(id INTEGER PRIMARY KEY, identity, path, location_start, location_end,
  start_line, end_line, function_id, function_name, qualified_name, source_identity);
CREATE TABLE nodes(node_id, function INTEGER, PRIMARY KEY(node_id, function)) WITHOUT ROWID;
"""
_INDEXES = """
CREATE UNIQUE INDEX functions_identity ON functions(identity);
CREATE INDEX functions_path ON functions(path, start_line, end_line, function_id);
CREATE INDEX functions_function_id ON functions(function_id);
CREATE INDEX functions_name ON functions(function_name);
CREATE INDEX functions_qualified_name ON functions(qualified_name);
CREATE INDEX functions_source ON functions(source_identity);
"""
_CFG_FIELDS = ("start_line", "end_line", "function_id", "function_name", "qualified_name", "source_identity")
_FUNCTIONS = (
    "SELECT e.identity, l.path, l.start_line, l.end_line, "
    + ", ".join(f"json_extract(e.payload_json, '$.cfg.{field}')" for field in _CFG_FIELDS)
    + ", (SELECT json_group_array(DISTINCT json_extract(n.value, '$.node_id') || '') "
      "FROM json_each(e.payload_json, '$.cfg_nodes') n WHERE json_type(n.value, '$.node_id') = 'text') "
      "FROM entities e JOIN locations l ON l.entity_id = e.identity "
      "WHERE e.kind = 'ast_node' AND json_extract(e.payload_json, '$.cfg.schema') = ? ORDER BY e.identity")


def syntax_shards(core: "RetrievalCore") -> list[Mapping[str, Any]]:
    return [shard for shard in core.indexes.get("analysis", ())
            if shard.get("producer", {}).get("job") == SYNTAX_JOB]


def _fill(core: "RetrievalCore", shards: Sequence[Mapping[str, Any]], database: sqlite3.Connection,
          deadline: float) -> dict[str, Any]:
    functions: list[tuple[Any, ...]] = []
    nodes: list[tuple[str, int]] = []
    for shard in shards:
        with core._routed_read(shard, deadline), _open_shard(core, shard, deadline) as source:
            for *values, node_ids in source.execute(_FUNCTIONS, (CFG_SCHEMA,)):
                functions.append((len(functions) + 1, *values))
                nodes.extend((node_id, len(functions)) for node_id in json.loads(node_ids))
    _insert(database, f"INSERT INTO functions VALUES({','.join('?' * 11)})", functions)
    _insert(database, "INSERT INTO nodes VALUES(?,?)", sorted(nodes))
    for statement in _INDEXES.split(";"):
        database.execute(statement)
    return {"function_count": len(functions), "node_count": len(nodes)}


CFG_LOOKUP = LookupKind(
    name="CFG lookup index", source="analysis shard of job_tree_sitter_ast", format="appsec-review/cfg-lookup/1",
    directory="data/indexing/cfg-lookup", event="CFG_LOOKUP_INDEX_BUILT", schema=_SCHEMA, fill=_fill)


def prepare_cfg_lookup(core: "RetrievalCore") -> None:
    """Make the CFG lookup index of every accepted syntax shard available."""
    for shard in syntax_shards(core):
        prepare_lookup(core, [shard], CFG_LOOKUP, core.clock() + PREPARE_SECONDS)


def find_functions(core: "RetrievalCore", shard: Mapping[str, Any], deadline: float, clauses: Sequence[str],
                   values: Sequence[Any], limit: int) -> list[tuple[tuple[Any, ...], str]]:
    """The first ``limit`` ``(order key, identity)`` of a shard's functions ``f`` that match ``clauses``.

    Call it inside ``core._routed_read`` of the shard. Of several records with one key, the lowest
    identity counts.
    """
    with open_lookup(core, [shard], CFG_LOOKUP, deadline) as (database, _):
        try:
            rows = read_packed(
                database, "identity, path, start_line, end_line, function_id",
                f"(SELECT min(f.identity) AS identity, {ORDER} FROM functions f WHERE {' AND '.join(clauses) or '1'} "
                f"GROUP BY {ORDER} ORDER BY {ORDER} LIMIT ?)", [*values, limit])
        except sqlite3.DatabaseError as exc:
            if "interrupted" in str(exc).lower():
                raise
            raise GraphLookupUnavailable(f"{CFG_LOOKUP.name} is unreadable: {type(exc).__name__}") from exc
    return [(tuple(key), identity) for identity, *key in rows]
