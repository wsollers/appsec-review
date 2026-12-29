from __future__ import annotations

from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
import sqlite3
import sys

import pytest

from appsec_review.graph.contract import admissibility, fact_identity
from appsec_review.jobs.job_security_tagging.operations import collect_behavior_facts, graph_selection_origins
from appsec_review.jobs.job_security_tagging.producers import AcceptedIndexes, Row
from appsec_review.jobs.job_security_tagging.taxonomy import (
    CAPABILITY_RULES_SCHEMA, TaxonomyError, parse_capability_rules, validate_assignment,
)
from appsec_review.jobs.job_tree_sitter_ast import GrammarLock, Scope as AstScope
from appsec_review.jobs.job_tree_sitter_ast.normalize import normalize_scope
from appsec_review.retrieval import (
    INDEX_SCHEMA, EntityKind, EntityRecord, IndexBuilder, LogicalIdentity, SourceLocation,
)
from appsec_review.retrieval.index import _SHARD_TABLES, _SYNTAX_LOOKUP

from .helpers import CannedIndexes, SNAPSHOT, fact, scope, shard, taxonomy


def collect(indexes, limit=32):
    vocabulary, pinned, _ = taxonomy()
    records, gaps = collect_behavior_facts(indexes, scope(), vocabulary, pinned, limit)
    for record in records:
        validate_assignment(vocabulary, record)
    return records, gaps


def call(name, owner, *, language="C++", **callee_changes):
    data = f"{name}(p)".encode()
    base = fact(language=language, path="src/example.cpp", data=data)
    caller = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"fixture": "caller"}).value
    result = {"caller": {"display": "example", "symbol": caller},
              "callee": {"display": name, "declared_in": owner, "symbol": None, "dispatch": "external_undefined",
                         "candidate_count": 1, **callee_changes}, "argument_count": 1, "in_loop": False}
    payload = {**base.payload, "family": "call_site", "result": result}
    payload["admissibility"] = admissibility(payload)
    identity = fact_identity("call_site", SNAPSHOT, {"scope_id": "scope", "caller_symbol": caller,
                             "path": base.location["path"], "start_byte": 0, "end_byte": len(data),
                             "callee_name": name}).value
    return Row(identity, "call_site", identity, f"example -> {name}", payload, base.location), data


def database(ledger):
    native = {"scope_id": "scope", "database_identity": "d" * 64, "export_identity": "e" * 64,
              "export_status": "SUCCEEDED"}
    identity = LogicalIdentity.derive(EntityKind.CODEQL_DATABASE, SNAPSHOT, native).value
    meta = shard(shard_id="graph-scope-database", digest="c")
    meta["producer"]["kind"] = "codeql_database"
    payload = {**native, "schema": "appsec-review/codeql-database/1", "scope": {"scope_id": "scope"},
               "mode": ledger.get("mode", "whole_program"), "seeded": ledger}
    return meta, [Row(identity, "codeql_database", "scope", "C++ database scope", payload, None)]


def seeded(*sources):
    seeds = [{"status": "resolved", "sources": [source]} for source in sources]
    return {"mode": "seeded", "seeds": seeds, "seed_count": len(seeds), "resolved_seed_count": len(seeds)}


OBSERVATION = {"origin": "upstream_observation", "tier": "observation", "entity_kind": "tool_observation"}
STRUCTURAL = {"origin": "structural", "tier": "cfg_function", "entity_kind": "ast_node"}


@pytest.mark.parametrize("name,owner,language,operation,tag", [
    ("calloc", "stdlib.h", "C", "allocate", "func:memory:allocate"),
    ("free", "cstdlib,stdlib.h", "cpp", "release", "func:memory:release"),
    ("pthread_mutex_lock", "pthread.h", "C++", "acquire", "func:thread:synchronize"),
    ("RWMutex::RUnlock", "sync", "go", "unlock", "func:thread:synchronize"),
    ("await", "java.util.concurrent.locks.Condition", "java", "wait", "func:thread:synchronize"),
    ("pthread_cond_broadcast", "pthread.h", "C/C++", "signal", "func:thread:synchronize"),
])
def test_one_resolved_library_operation_not_ownership_or_thread_safety(name, owner, language, operation, tag):
    row, data = call(name, owner, language=language)
    card = database(seeded(OBSERVATION))
    records, gaps = collect(CannedIndexes(groups=[(shard(), [row]), card], data=data))
    assert not gaps
    record, = records
    assert (record["tag"], record["basis"]) == (tag, "invoked")
    primary, = record["evidence"]
    assert primary["ref"] == row.identity and primary["graph_result"]["callee"] == row.payload["result"]["callee"]
    assert primary["selection_card"]["ref"] == card[1][0].identity
    assert primary["behavior"] == {"operation": operation, "evidence_origin": "scanner_independent",
                                   "selection_origin": "scanner_derived",
                                   "function_id": row.payload["result"]["caller"]["symbol"]}


@pytest.mark.parametrize("name,owner,changes", [
    ("free", "project.h", {}), ("local::free", "stdlib.h", {}), ("pthread_cond_wait", "pthread.h.bak", {}),
    ("lock", None, {}), ("free", "stdlib.h", {"dispatch": "unresolved_indirect"}),
    ("free", "stdlib.h", {"dispatch": "secondary_only"}), ("free", "stdlib.h", {"candidate_count": 2}),
    ("free", "stdlib.h", {"dispatch": "direct"}),  # a source implementation, not the library declaration
])
def test_name_or_nonunique_target_is_not_a_resolved_library_operation(name, owner, changes):
    row, data = call(name, owner, **changes)
    indexes = CannedIndexes([row], data=data)
    assert collect(indexes) == ([], [])
    assert not indexes.source_reads


@pytest.mark.parametrize("ledger,origin", [
    ({}, "unknown"),
    ({"mode": "whole_program", "seeds": [], "seed_count": 0, "resolved_seed_count": 0}, "scanner_independent"),
    (seeded(STRUCTURAL), "scanner_independent"), (seeded(OBSERVATION, STRUCTURAL), "unknown"),
    ({**seeded(STRUCTURAL), "seeds": [{"status": "resolved", "sources": [STRUCTURAL] * 8}]}, "unknown"),
    ({**seeded(STRUCTURAL), "seed_count": 2000}, "unknown"), (seeded({}), "unknown"),
    (seeded({"origin": "structural", "tier": "priority_hotspot", "entity_kind": "hotspot"}), "unknown"),
])
def test_selection_from_the_accepted_scope_card_not_the_graph_tool_name(ledger, origin):
    assert graph_selection_origins(CannedIndexes(groups=[database(ledger)]), 10) == {"scope": origin}
    assert graph_selection_origins(CannedIndexes(), 10).get("scope", "unknown") == "unknown"


def test_allocation_size_is_a_distinct_native_operation_not_a_memory_read_write_or_release():
    data = b"calloc(n, size)"
    allocation = fact("allocation_size", language="C/C++", path="src/a.c", data=data)
    rows = [allocation, fact("memory_write", language="cpp", path="src/a.c", data=data),
            fact("allocation_size", language="go", path="src/a.go", data=data, scope_id="other")]
    records, gaps = collect(CannedIndexes(rows, data=data))
    assert not gaps
    record, = records
    assert (record["tag"], record["basis"]) == ("func:memory:allocate", "invoked")
    assert record["evidence"][0]["behavior"]["selection_origin"] == "unknown"
    assert record["evidence"][0]["ref"] == allocation.identity


def test_changed_graph_native_id_or_source_is_not_resolving_evidence():
    row, data = call("free", "stdlib.h")
    for indexes in (CannedIndexes([replace(row, native_id="free")], data=data),
                    CannedIndexes([row], data=b"a different call")):
        records, gaps = collect(indexes)
        assert not records and gaps


@pytest.mark.parametrize("changes", [
    {"names": ["*free"]}, {"declared_in": []}, {"operation": "allocate"}, {"language": "java", "written_calls": True},
])
def test_operation_rule_rejects_wildcards_missing_owners_and_promoting_labels(changes):
    vocabulary, _, _ = taxonomy()
    rule = {"id": "test", "language": "cpp", "names": ["free"], "declared_in": ["stdlib.h"],
            "operation": "release", "emit": ["func:memory:release"], **changes}
    with pytest.raises(TaxonomyError):
        parse_capability_rules({"schema": CAPABILITY_RULES_SCHEMA, "operation_rules": [rule]}, "f" * 64, vocabulary)


def test_no_compile_candidates_use_the_projected_callable_not_declarations_comments_or_member_tails(tmp_path):
    # Real syntax projection, normalizer, accepted SQLite lookup, native identities and byte/point
    # validation; only the parser's output is supplied. The UTF-8 prefix distinguishes bytes from characters.
    data = "/* π: free(p) */ void free(void*); void f(){ x.free(p); free(p); }".encode()
    path = "src/example.cpp"
    digest = hashlib.sha256(data).hexdigest()
    language = "C++"
    grammar = GrammarLock(language, "cpp", "fixture", "a" * 40, "MIT", "grammar.so", "b" * 64)
    ast_scope = AstScope("scope", "component:app", ".", "src:app", ".", language,
                         ({"path": path, "sha256": digest, "size_bytes": len(data), "language": language},))

    def node(ordinal, kind, start, end, field=None):
        return {"ordinal_path": ordinal, "type": kind, "field": field, "named": True,
                "start_byte": start, "end_byte": end, "start_point": [0, start], "end_point": [0, end]}

    proto, member, direct = data.index(b"free(void*"), data.index(b"x.free"), data.rindex(b"free(p)")
    nodes = [node([], "translation_unit", 0, len(data)), node([0], "comment", 0, data.index(b"*/") + 2),
             node([1], "function_declarator", proto, proto + 11),
             node([1, 0], "identifier", proto, proto + 4, "declarator"),
             node([2], "call_expression", member, member + 9),
             node([2, 0], "field_expression", member, member + 6, "function"),
             node([3], "call_expression", direct, direct + 7),
             node([3, 0], "identifier", direct, direct + 4, "function")]
    output = {"schema": "appsec-review/tree-sitter-container-output/1", "scope_id": "scope", "language": language,
              "records": [{"kind": "file", "status": "SUCCEEDED", "path": path, "sha256": digest,
                           "bytes": len(data), "nodes": nodes}]}
    _, meta, _ = normalize_scope(run_root=tmp_path, target_snapshot=SNAPSHOT, scope=ast_scope, grammar=grammar,
                                 fingerprint="f" * 64, container_output=output, source_bytes={path: data},
                                 producer={"job": "job_tree_sitter_ast", "grammar": asdict(grammar),
                                           "language": language, "scope_id": "scope"},
                                 artifact_path=tmp_path / "ast.jsonl", index_path=tmp_path / "ast.sqlite")
    indexes = object.__new__(AcceptedIndexes)
    indexes.run_root, indexes.target_snapshot, indexes.identities = tmp_path, SNAPSHOT, [asdict(meta)]
    indexes.manifest = {"target_root": str(tmp_path / "target")}
    target_file = tmp_path / "target" / path
    target_file.parent.mkdir(parents=True)
    target_file.write_bytes(data)
    records, gaps = collect(indexes, limit=1)
    assert not gaps
    record, = records
    primary, = record["evidence"]
    assert (record["tag"], record["basis"], record["confidence"]) == ("func:memory:release", "declared", "medium")
    assert primary["native_id"] == "3" and primary["location"]["start_byte"] == direct
    assert primary["location"]["producer_location"]["ordinal_path"] == [3]
    assert primary["syntax"]["written_name"] == "free"
    assert primary["behavior"] == {"operation": "release", "function_id": None,
                                   "evidence_origin": "scanner_independent", "selection_origin": "scanner_independent"}
    target_file.write_bytes(data.replace(b"free(p)", b"fork(p)"))
    changed, gaps = collect(indexes, limit=1)
    assert not changed and any("unresolved_site" in gap for gap in gaps)

@pytest.mark.parametrize("limit", [100, 4])
def test_written_calls_found_through_the_index_match_a_read_of_every_node(limit):
    def lookup(indexed):
        database = sqlite3.connect(":memory:")
        database.row_factory = sqlite3.Row
        for table in _SHARD_TABLES[1:3]:
            database.execute(table)
        for number in range(240):
            syntax = {"category": ("call_expression", "identifier")[number % 2],
                      "written_name": ("free", "malloc", "other")[number % 3]}
            if number % 5:
                syntax["source_identity"] = f"source-{number % 5}"
            identity = hashlib.sha256(str(number).encode()).hexdigest()
            database.execute("INSERT INTO entities VALUES(?, ?, ?, 'n', '', ?)",
                             (identity, "symbol" if number % 7 == 0 else "ast_node", str(number),
                              json.dumps({"syntax": syntax})))
        if indexed:
            database.execute(_SYNTAX_LOOKUP)
        statements = []
        database.set_trace_callback(statements.append)
        indexes = object.__new__(AcceptedIndexes)
        indexes._open = lambda identity: database
        found = list(indexes.each_written_call({"name": "tree_sitter_ast"}, ("free", "malloc"), limit))
        plan = [row["detail"] for row in database.execute(f"EXPLAIN QUERY PLAN {statements[-1]}")]
        return found, plan

    found, plan = lookup(indexed=True)
    assert found == lookup(indexed=False)[0]
    assert len(found) == min(limit, 68) + (limit < 68) and (found[-1] is None) == (limit < 68)
    assert limit < 68 or any("source_identity" not in row.payload["syntax"] for row in found)
    assert not any(step.startswith("SCAN e") for step in plan)


def _graph_shards(root: Path) -> AcceptedIndexes:
    """Three written graph shards. The last call of each is also the first one of the next, with other facts."""
    line, path = b"free(p);\n", "src/example.cpp"
    data = line * 25
    target = root / "target" / path
    target.parent.mkdir(parents=True)
    target.write_bytes(data)
    base, _ = call("free", "stdlib.h")
    caller = base.payload["result"]["caller"]["symbol"]
    identities = []
    for number in range(3):
        name = f"scope-{number}"
        file = root / f"{name}.sqlite"
        builder = IndexBuilder(file, name="graph", fingerprint="d" * 64, target_snapshot=SNAPSHOT, shard_id=name)
        for position in range(number * 8, number * 8 + 9):
            start = position * len(line)
            payload = {**base.payload, "result": {**base.payload["result"], "argument_count": 1 + number}}
            if position % 8 == 3:  # This site is not in the shard's own scope: a gap.
                payload["scope"] = {**payload["scope"], "scope_id": "other"}
            payload["admissibility"] = admissibility(payload)
            identity = fact_identity("call_site", SNAPSHOT, {
                "scope_id": payload["scope"]["scope_id"], "caller_symbol": caller, "path": path,
                "start_byte": start, "end_byte": start + 7, "callee_name": "free"})
            builder.add_entity(EntityRecord(identity, identity.value, "example -> free", "call", payload, SourceLocation(
                SNAPSHOT, path, hashlib.sha256(data).hexdigest(), start, start + 7, position + 1, position + 1, 1, 8,
                {}, "codeql-exact", 1.0)))
        identities.append({**shard(shard_id=name), "schema": INDEX_SCHEMA, "sha256": builder.build(),
                           "fingerprint": "d" * 64, "relative_path": file.name, "gaps": []})
    indexes = object.__new__(AcceptedIndexes)
    indexes.run_root, indexes.target_snapshot, indexes.identities = root, SNAPSHOT, identities
    indexes.manifest = {"target_root": str(root / "target")}
    return indexes


@pytest.fixture
def shard_readers(monkeypatch) -> set[int]:
    """The process ids of the readers; two of them start for any size of shards."""
    from appsec_review.jobs.job_code_graph_index import cpg_spill
    from appsec_review.jobs.job_security_tagging import operations

    started: set[int] = set()
    start = cpg_spill._Reader.start

    def recorded(reader, item, file):
        started.add(reader._process.pid)
        start(reader, item, file)

    monkeypatch.setattr(cpg_spill._Reader, "start", recorded)
    monkeypatch.setattr(operations.host_sizing, "workers", lambda pool, kind, count, *, fixed: 2)
    monkeypatch.setattr(operations, "_PARALLEL_READ_BYTES", 0)
    return started


def _collected(indexes: AcceptedIndexes, limit: int, scratch: Path | None):
    vocabulary, pinned, _ = taxonomy()
    return collect_behavior_facts(indexes, scope(), vocabulary, pinned, limit, scratch=scratch)


@pytest.mark.skipif(sys.platform == "win32", reason="Windows cannot hand an open file to another process")
@pytest.mark.parametrize("limit", [100, 5])
def test_shards_read_by_several_processes_give_the_serial_result(tmp_path, shard_readers, limit):
    indexes = _graph_shards(tmp_path)
    serial = _collected(indexes, limit, None)
    assert not shard_readers
    records, gaps = serial
    assert records and sum(gap.startswith("behavior:invalid_site") for gap in gaps)
    if limit == 100:
        assert sum(gap.startswith("behavior:conflicting_site") for gap in gaps) == 2
    else:
        assert [gap for gap in gaps if "entity_bound" in gap] == [
            f"behavior:entity_bound: graph/scope-{number}: 5" for number in range(3)]
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    assert json.dumps(_collected(indexes, limit, scratch)) == json.dumps(serial)
    assert len(shard_readers) == 2 and not list(scratch.iterdir())


@pytest.mark.skipif(sys.platform == "win32", reason="Windows cannot hand an open file to another process")
def test_a_changed_shard_fails_the_step_from_a_reader_process(tmp_path, shard_readers):
    indexes = _graph_shards(tmp_path)
    changed = tmp_path / indexes.identities[1]["relative_path"]
    changed.chmod(0o600)
    changed.write_bytes(changed.read_bytes() + b"x")
    for scratch in (None, tmp_path):
        with pytest.raises(ValueError, match="index integrity mismatch: graph/scope-1"):
            _collected(indexes, 100, scratch)
    assert shard_readers


def test_small_shards_are_read_without_starting_processes(tmp_path, monkeypatch, shard_readers):
    from appsec_review.jobs.job_security_tagging import operations

    monkeypatch.setattr(operations, "_PARALLEL_READ_BYTES", 1 << 30)
    indexes = _graph_shards(tmp_path)
    assert _collected(indexes, 100, tmp_path) == _collected(indexes, 100, None)
    assert not shard_readers
