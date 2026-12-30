"""The functions at one place of the merged code graph, the calls that lead to them and the calls they make.

Compiler facts of a large build cover only the neighbourhood of its findings. All other functions and calls were read
from the source text and are only in the ``alternate-cpg`` shard. That shard can be many gigabytes: these lookups
reach it through its own indexes, never by a scan, and need no file built beforehand.

The caller opens the shard and sets its deadline.
"""
from __future__ import annotations

from collections.abc import Collection
import json
import sqlite3
from typing import NamedTuple

from appsec_review.graph.contract import Dispatch

from ._query_work import read_packed

_LISTED = "IN (SELECT value FROM json_each(?))"
_SYMBOLS = ("asr:symbol:", "asr:symbol;")  # Every function identity sorts between these two.
_INDIRECT = frozenset({Dispatch.VIRTUAL_RESOLVED.value, Dispatch.FUNCTION_POINTER_RESOLVED.value})
_INDIRECT_CALL = "an indirect call"
_TEXT = "the call was read from the source text, not confirmed by a compiler, and matched by "
# What decided where a call from the source text leads (``call_targets``), strongest first.
_MATCHED_BY = {
    "compiler": (1, "the name a compiler gave its target"),
    "qualified": (2, "its qualified name"),
    "own_class": (2, "name within the caller's class or its base classes"),
    "receiver_type": (2, "name and the type of the object it is called on"),
    "constructor": (2, "the name of the constructed class"),
    "same_file": (2, "name within the same file"),
    "free_function": (2, "name among the functions outside classes"),
}
_NAME_ONLY = (3, "name only")
_FEW_TARGETS = 4  # An indirect call that can reach more functions than this says little about any one of them.


class GraphFunction(NamedTuple):
    identity: str
    name: str
    start: int
    end: int


class GraphCall(NamedTuple):
    """One call. ``reason`` says why it is only possible; ``rank`` is 0 if it is established, higher if weaker."""

    caller: str
    path: str | None
    sha256: str | None
    line: int | None
    sited: bool   # The place is that of the call, not of the calling function.
    rank: int
    reason: str | None


class GraphCallee(NamedTuple):
    """One called function with its own place; ``rank`` and ``reason`` as for a call."""

    name: str
    path: str | None
    sha256: str | None
    line: int | None
    rank: int
    reason: str | None


def functions_at(database: sqlite3.Connection, path: str, file_sha256: str, first: int, last: int
                 ) -> list[GraphFunction]:
    """The functions of the graph that start on these lines of this version of a file."""
    # Both bounds on the identity keep the lookup to the functions: a file has far more syntax and flow nodes.
    return [GraphFunction(*row) for row in read_packed(
        database, "e.identity, e.name, l.start_line, l.end_line",
        "locations l INDEXED BY locations_path_entity CROSS JOIN entities e ON e.identity=l.entity_id "
        "WHERE l.path=? AND l.entity_id>=? AND l.entity_id<? AND l.file_sha256=? AND l.start_line BETWEEN ? AND ?",
        (path, *_SYMBOLS, file_sha256, first, last))]


def incoming_calls(database: sqlite3.Connection, identities: Collection[str], limit: int
                   ) -> tuple[list[GraphCall], bool]:
    """At most ``limit`` calls that lead to these functions, established ones first, and if that is all of them."""
    from appsec_review.jobs.job_code_graph_index.alternate_cpg import iter_cpg_edges

    relations = {row[0]: row[1:] for row in read_packed(
        database, "relation_id, source_id, exact",
        f"(SELECT relation_id, source_id, exact FROM relations WHERE kind='CALLS' AND target_id {_LISTED} "
        "ORDER BY exact DESC, relation_id LIMIT ?)", (json.dumps(sorted(identities)), limit + 1))}
    complete = len(relations) <= limit
    callers = {identity: row for identity, *row in read_packed(
        database, "e.identity, e.name, l.path, l.file_sha256, l.start_line",
        f"entities e LEFT JOIN locations l ON l.entity_id=e.identity WHERE e.identity {_LISTED}",
        (json.dumps(sorted({row[0] for row in relations.values()})),))}
    calls = []
    for relation, _, edge in iter_cpg_edges(database, only=sorted(relations)):
        source, exact = relations[relation]
        name, *place = callers.get(source, ("", None, None, None))
        location = edge.get("location") or {}
        sited = bool(location.get("path") and location.get("file_sha256") and edge.get("line"))
        if sited:
            place = [location["path"], location["file_sha256"], edge["line"]]
        rank, reason = _strength(edge, bool(exact))
        if not reason and location.get("ambiguous"):
            rank, reason = 1, "the code graph knows the place of this call only approximately"
        calls.append(GraphCall(name, *place, sited, rank, reason))
    calls.sort(key=lambda call: (call.rank, call.path or "", call.line or 0, call.caller))
    return calls[:limit], complete and len(calls) <= limit


def outgoing_calls(database: sqlite3.Connection, identities: Collection[str], limit: int
                   ) -> tuple[list[GraphCallee], bool]:
    """At most ``limit`` functions with a known place that these functions call, and if that is all of them."""
    from appsec_review.jobs.job_code_graph_index.alternate_cpg import iter_cpg_edges

    relations = {row[0]: row[1:] for row in read_packed(
        database, "relation_id, target_id, exact",
        f"(SELECT relation_id, target_id, exact FROM relations WHERE kind='CALLS' AND source_id {_LISTED} "
        "ORDER BY exact DESC, relation_id LIMIT ?)", (json.dumps(sorted(identities)), limit + 1))}
    places = {identity: row for identity, *row in read_packed(
        database, "e.identity, e.name, l.path, l.file_sha256, l.start_line",
        f"entities e JOIN locations l ON l.entity_id=e.identity WHERE e.identity {_LISTED}",
        (json.dumps(sorted({row[0] for row in relations.values()})),))}
    best: dict[str, GraphCallee] = {}
    for relation, _, edge in iter_cpg_edges(database, only=sorted(relations)):
        target, exact = relations[relation]
        if target not in places:
            continue
        rank, reason = _strength(edge, bool(exact))
        if target not in best or rank < best[target].rank:
            best[target] = GraphCallee(*places[target], rank, reason)
    return (sorted(best.values(), key=lambda item: (item.rank, item.path or "", item.line or 0, item.name))[:limit],
            len(relations) <= limit)


def indirect_call(targets: int) -> tuple[int, str]:
    """``(rank, reason)`` of a call through a base class or a pointer: other functions than the known ones can run."""
    return 1 if targets <= _FEW_TARGETS else 3, (
        f"{_INDIRECT_CALL} with {targets} possible targets" if targets > 1 else
        f"{_INDIRECT_CALL}; one function is known that it can run, and there can be others")


def says_indirect(reason: str | None) -> bool:
    """If this is a reason that ``indirect_call`` gave."""
    return (reason or "").startswith(_INDIRECT_CALL)


def _strength(edge: dict, exact: bool) -> tuple[int, str | None]:
    evidence = [item for item in edge["evidence"] if isinstance(item, dict)]
    if edge.get("edge_subtype") == "syntactic_call":
        how = next((item["call_resolution"] for item in evidence if item.get("call_resolution")), "")
        rank, text = _MATCHED_BY.get(how, _NAME_ONLY)
        return rank, _TEXT + text
    callees = [(item.get("result") or {}).get("callee") or {} for item in evidence]
    several = [item.get("candidate_count") or 0 for item in callees if item.get("dispatch") in _INDIRECT]
    if several and (max(several) > 1 or all(item.get("dispatch") != Dispatch.DIRECT.value for item in callees)):
        return indirect_call(max(several))
    if not (exact and edge.get("exact")):
        return 1, "the code graph does not establish this call"
    return 0, None
