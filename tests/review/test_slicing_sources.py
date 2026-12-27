"""``AcceptedSliceSources``: the read-only facade over accepted shards that the slice strategies use.

The shards are real sqlite indices built with ``IndexBuilder`` and held by a real ``AcceptedScope``; only the
source-text reader is injected. ``test_slicing_end_to_end.py`` covers the same facade over real producer output;
this file covers its bounds, joins, selection and failure answers.
"""
from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from contextlib import closing
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest

from appsec_review.graph.contract import GRAPH_INDEX
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationKind, RelationRecord,
    SourceLocation, index_fingerprint,
)
from appsec_review.review.memory_context import SVF_JOB
from appsec_review.review.scope import AcceptedScope, SourceFile
from appsec_review.review.slicing import sources as facade
from appsec_review.review.slicing.contract import GAP_TRUNCATED
from appsec_review.review.slicing.sources import AcceptedSliceSources, UnavailableSliceSources
from appsec_review.review.slicing.syntax_table import SyntaxTable

SNAPSHOT = "e" * 64
SHA = "a" * 64
C, PY = "native/a.c", "app/b.py"


def _location(path: str, line: int, *, ambiguous: bool = False) -> SourceLocation:
    return SourceLocation(SNAPSHOT, path, SHA, 0, 1, line, line, 1, 2, {}, "fixture", 0.5 if ambiguous else 1.0,
                          ambiguous)


def _entity(kind: EntityKind, key: str, payload: dict[str, Any], location: SourceLocation | None) -> EntityRecord:
    return EntityRecord(LogicalIdentity.derive(kind, SNAPSHOT, {"fixture": key}), key, key, key, payload, location)


def _id(kind: EntityKind, key: str) -> str:
    return LogicalIdentity.derive(kind, SNAPSHOT, {"fixture": key}).value


def _shard(run_root: Path, name: str, shard_id: str, producer: dict[str, Any], entities: Sequence[EntityRecord],
           relations: Sequence[RelationRecord] = ()) -> dict[str, Any]:
    fingerprint = index_fingerprint(name=name, target_snapshot=SNAPSHOT, producer_artifacts=[{"shard": shard_id}],
                                    tool_identity=producer, parser_identity="fixture/1",
                                    normalizer_identity="fixture/1", mapping_identity="fixture/1")
    path = run_root / "data" / "indices" / name / shard_id / f"{fingerprint}.sqlite"
    builder = IndexBuilder(path, name=name, fingerprint=fingerprint, target_snapshot=SNAPSHOT, shard_id=shard_id)
    for entity in entities:
        builder.add_entity(entity)
    for relation in relations:
        builder.add_relation(relation)
    return asdict(IndexIdentity(name, "appsec-review/retrieval-index/2", builder.build(), fingerprint,
                                path.relative_to(run_root).as_posix(), producer, (), shard_id))


def _scope(run_root: Path, shards: Sequence[dict[str, Any]], paths: Sequence[str] = (C, PY)) -> AcceptedScope:
    files = tuple(SourceFile(path, _id(EntityKind.SOURCE_FILE, path), None) for path in paths)
    return AcceptedScope("fixture", run_root, run_root / "manifest.json", "0" * 64, SNAPSHOT, tuple(shards),
                         (), (), files, (), {}, ())


def _flow(key: str, path: str, *, fact: str = "flow") -> EntityRecord:
    return _entity(EntityKind.IR_ENTITY, key, {"fact": fact, "flow": {"def_use": []}}, _location(path, 3))


def _producers(run_root: Path, entities: Sequence[EntityRecord], *, kind: str = facade.PRODUCERS_KIND):
    return _shard(run_root, GRAPH_INDEX, f"producers-{kind}", {"kind": kind}, entities)


# --- selection and absence ----------------------------------------------------------------------------------


def test_no_accepted_producer_shard_answers_none_for_every_question(tmp_path) -> None:
    other = _shard(tmp_path, "analysis", "other", {"job": "job_other"}, [_flow("x", C)])
    sources = AcceptedSliceSources(_scope(tmp_path, [other]), read_source=lambda _i: (None, "unused"))
    assert sources.ir_flows(C) is None
    assert sources.svf_records(C, 3) is None
    assert sources.syntax_rows(C) is None
    assert sources.gaps() == ()


def test_shards_are_selected_by_index_name_and_producer_identity(tmp_path) -> None:
    wrong_kind = _producers(tmp_path, [_flow("a", C)], kind="codeql_database")
    wrong_name = _shard(tmp_path, "analysis", "p", {"kind": facade.PRODUCERS_KIND}, [_flow("b", C)])
    svf_wrong_id = _shard(tmp_path, "analysis", "not-svf", {"job": SVF_JOB},
                          [_entity(EntityKind.POINTS_TO_SET, "s", {}, _location(C, 3))])
    sources = AcceptedSliceSources(_scope(tmp_path, [wrong_kind, wrong_name, svf_wrong_id]))
    assert sources.ir_flows(C) is None and sources.svf_records(C, 3) is None


def test_unavailable_sources_answer_none_with_the_reason() -> None:
    sources = UnavailableSliceSources("no accepted scope")
    assert sources.source_lines(C, SHA) == (None, "no accepted scope")
    assert (sources.ir_flows(C), sources.svf_records(C, 1), sources.syntax_rows(C), sources.gaps()) == (
        None, None, None, ())


# --- LLVM IR flow rows --------------------------------------------------------------------------------------


def test_ir_flows_keep_only_flow_facts_located_in_the_path_sorted_and_unique(tmp_path) -> None:
    rows = [_flow("f2", C), _flow("f1", "build/out/" + C), _flow("diag", C, fact="diagnostics"),
            _flow("other", "native/ab.c"), _flow("py", PY)]
    first = _producers(tmp_path, rows)
    second = _shard(tmp_path, GRAPH_INDEX, "producers-2", {"kind": facade.PRODUCERS_KIND}, [_flow("f2", C)])
    sources = AcceptedSliceSources(_scope(tmp_path, [first, second]))
    flows = sources.ir_flows(C)
    assert [row["identity"] for row in flows] == sorted([_id(EntityKind.IR_ENTITY, "f1"),
                                                         _id(EntityKind.IR_ENTITY, "f2")])
    assert sources.ir_flows(C) is flows
    assert sources.ir_flows("native/none.c") == []
    assert sources.gaps() == ()


def test_ir_flows_over_the_cap_are_truncated_with_a_named_gap(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(facade, "MAX_IR_FLOWS", 2)
    sources = AcceptedSliceSources(_scope(tmp_path, [_producers(tmp_path, [_flow(f"f{n}", C) for n in range(3)])]))
    assert len(sources.ir_flows(C)) == 2
    assert sources.gaps([C]) == (f"{GAP_TRUNCATED}: llvm_ir flow rows for {C} exceed 2; 1 omitted",)
    assert sources.gaps([PY]) == () and sources.gaps() == sources.gaps([C, PY])


# --- SVF records ---------------------------------------------------------------------------------------------


@pytest.fixture
def svf_sources(tmp_path) -> AcceptedSliceSources:
    """A store on line 5 references a heap object allocated on 2; an ambiguous record sits on line 7."""
    heap = _entity(EntityKind.MEMORY_OBJECT, "heap", {"kind": "heap"}, _location(C, 2))
    global_object = _entity(EntityKind.MEMORY_OBJECT, "global", {"kind": "global"}, None)
    store = _entity(EntityKind.POINTS_TO_SET, "store", {}, _location(C, 5))
    call = _entity(EntityKind.INDIRECT_CALL_TARGETS, "call", {}, _location(C, 5))
    vague = _entity(EntityKind.POINTS_TO_SET, "vague", {}, _location(C, 7, ambiguous=True))
    relations = [RelationRecord(RelationKind.REFERENCES, store.identity.value, heap.identity.value, True, 1.0),
                 RelationRecord(RelationKind.REFERENCES, store.identity.value, global_object.identity.value, True, 1.0),
                 RelationRecord(RelationKind.REFERENCES, call.identity.value, _id(EntityKind.MEMORY_OBJECT, "gone"),
                                True, 1.0)]
    shard = _shard(tmp_path, "analysis", "svf-native", {"job": SVF_JOB},
                   [heap, global_object, store, call, vague], relations)
    return AcceptedSliceSources(_scope(tmp_path, [shard]))


def test_svf_records_join_references_and_allocations_on_the_line(svf_sources) -> None:
    found = svf_sources.svf_records(C, 5)
    assert [row["identity"] for row in found] == sorted(_id(kind, key) for kind, key in (
        (EntityKind.POINTS_TO_SET, "store"), (EntityKind.INDIRECT_CALL_TARGETS, "call"),
        (EntityKind.MEMORY_OBJECT, "heap"), (EntityKind.MEMORY_OBJECT, "global")))
    assert [row["identity"] for row in svf_sources.svf_records(C, 2)] == [_id(EntityKind.MEMORY_OBJECT, "heap")]
    assert svf_sources.svf_records(C, 9) == []


def test_svf_records_drop_ambiguous_records_and_answer_none_off_the_analyzed_c_files(svf_sources) -> None:
    assert svf_sources.svf_records(C, 7) == []
    assert svf_sources.svf_records(PY, 5) is None
    assert svf_sources.svf_records("native/other.c", 5) is None
    assert svf_sources.gaps() == ()


# --- tree-sitter rows ----------------------------------------------------------------------------------------


def _ast_nodes(count: int, path: str = C) -> list[EntityRecord]:
    """``count`` children of one root, each on its own line and with its number as written name."""
    return [EntityRecord(LogicalIdentity.derive(EntityKind.AST_NODE, SNAPSHOT, {"fixture": f"{path}:{n}"}), str(n),
                         "identifier", "identifier",
                         {"grammar_native_type": "identifier", "syntax": {"written_name": f"n{n}"}},
                         _location(path, n + 1)) for n in range(count)]


def _ast_shard(run_root: Path, count: int, path: str = C, shard_id: str | None = None) -> dict[str, Any]:
    return _shard(run_root, "analysis", shard_id or f"ts-{path.replace('/', '-')}", {"job": facade.TREE_SITTER_JOB},
                  _ast_nodes(count, path))


def _written(table: SyntaxTable, path: str = C) -> list[tuple[int, str | None]]:
    """``(line, written name)`` of every node, by line."""
    nodes = table.file(SHA, path)
    return sorted((nodes.first[node], nodes.written(node)) for node in range(len(nodes.first))) if nodes else []


def test_syntax_rows_hold_every_node_of_the_path_once_over_all_shards(tmp_path) -> None:
    sources = AcceptedSliceSources(_scope(tmp_path, [
        _ast_shard(tmp_path, 2, shard_id="ts-1"), _ast_shard(tmp_path, 3, shard_id="ts-2"),
        _ast_shard(tmp_path, 2, PY)]))
    table = sources.syntax_rows(C)
    assert len(table) == 3 and _written(table) == [(1, "n0"), (2, "n1"), (3, "n2")]
    assert sources.syntax_rows(C) is table and _written(sources.syntax_rows(PY), PY) == [(1, "n0"), (2, "n1")]
    assert table.file("b" * 64, C) is None and table.file(SHA, PY) is None
    assert len(sources.syntax_rows("native/none.c")) == 0 and sources.gaps() == ()


def test_no_number_of_rows_keeps_a_file_out(tmp_path) -> None:
    sources = AcceptedSliceSources(_scope(tmp_path, [_ast_shard(tmp_path, 20_500)]))
    table = sources.syntax_rows(C)
    assert len(table) == 20_500 and _written(table)[-1] == (20_500, "n20499")
    assert table.size < 200 * 20_500 and sources.gaps() == ()


def test_a_payload_that_cannot_be_read_loses_that_row_only(tmp_path) -> None:
    shard = _ast_shard(tmp_path, 3)
    path = tmp_path / shard["relative_path"]
    path.chmod(0o600)
    with closing(sqlite3.connect(path)) as database, database:
        database.execute("UPDATE entities SET payload_json = '[]' WHERE native_id = '1'")
    table = AcceptedSliceSources(_scope(tmp_path, [shard])).syntax_rows(C)
    assert _written(table) == [(1, "n0"), (3, "n2")]
    nodes = table.file(SHA, C)
    assert nodes.unreadable == [(2, 2)] and nodes.unreadable_in(1, 2) and not nodes.unreadable_in(3, 9)


def test_syntax_rows_that_had_to_go_from_the_cache_are_read_again_unchanged(tmp_path) -> None:
    scope = _scope(tmp_path, [_ast_shard(tmp_path, 3), _ast_shard(tmp_path, 2, PY)])
    roomy = AcceptedSliceSources(scope)
    larger = roomy.syntax_rows(C).size
    # Room for the larger file only, then for none: the file in use stays, whatever its size.
    for budget in (larger, 0):
        tight = AcceptedSliceSources(scope, syntax_cache_bytes=budget)
        for path in (C, PY, C, "native/none.c", PY):
            assert _written(tight.syntax_rows(path), path) == _written(roomy.syntax_rows(path), path)
            assert tight._syntax_used <= max(budget, larger) and path in tight._syntax
        assert tight.gaps() == () and C not in tight._syntax


def test_reading_one_file_does_not_walk_the_other_files_of_its_shard(tmp_path, monkeypatch) -> None:
    nodes = [_entity(EntityKind.AST_NODE, f"{path}:{n}", {"n": n}, _location(path, n + 1))
             for path, count in ((C, 3), (PY, 2000)) for n in range(count)]
    shard = _shard(tmp_path, "analysis", "ts", {"job": facade.TREE_SITTER_JOB}, nodes)
    steps, open_shard = [], facade.open_shard

    def counted(*args):
        database = open_shard(*args)
        database.set_progress_handler(lambda: steps.append(1), 100)
        return database

    monkeypatch.setattr(facade, "open_shard", counted)
    sources = AcceptedSliceSources(_scope(tmp_path, [shard]))
    assert len(sources.syntax_rows(C)) == 3
    assert len(steps) < 10
    assert len(sources.syntax_rows(PY)) == 2000 and len(steps) > 100


# --- source text ---------------------------------------------------------------------------------------------


class Reader:
    def __init__(self, answer) -> None:
        self.answer, self.calls = answer, []

    def __call__(self, identity: str):
        self.calls.append(identity)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def test_source_lines_are_read_once_through_the_accepted_source_identity(tmp_path) -> None:
    reader = Reader(({"location": {"file_sha256": SHA}, "lines": ["int x;", 7]}, None))
    sources = AcceptedSliceSources(_scope(tmp_path, []), read_source=reader)
    assert sources.source_lines(C, SHA) == (("int x;", "7"), None)
    assert sources.source_lines(C, SHA) == (("int x;", "7"), None)
    assert reader.calls == [_id(EntityKind.SOURCE_FILE, C)]


@pytest.mark.parametrize(("answer", "path", "reason"), [
    (({"location": {"file_sha256": "b" * 64}, "lines": ["x"]}, None), C,
     "the verified file hash differs from the path fact's file hash"),
    ((None, "custody check failed"), C, "custody check failed"),
    ((None, None), C, "source is unavailable"),
    (OSError("gone"), C, "source read failed: OSError"),
    (({"location": {"file_sha256": SHA}, "lines": []}, None), "native/unknown.c",
     "no accepted source_file entity for the path"),
])
def test_unreadable_or_mismatched_source_is_a_reason_never_text(tmp_path, answer, path, reason) -> None:
    sources = AcceptedSliceSources(_scope(tmp_path, []), read_source=Reader(answer))
    assert sources.source_lines(path, SHA) == (None, reason)
