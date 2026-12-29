"""CFG paging bounds apply to materialized payloads, not just returned rows (T-5212)."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
import hashlib
import json
import shutil
import sqlite3

import pytest

from appsec_review.jobs.job_tree_sitter_ast.cfg import flatten_syntax_tree
from appsec_review.jobs.job_tree_sitter_ast.model import GrammarLock, Scope
from appsec_review.jobs.job_tree_sitter_ast.normalize import normalize_scope
from appsec_review.retrieval import RetrievalCore, cfg_index, cpg_index
from appsec_review.retrieval.index import write_manifest
from appsec_review.storage import validation


def _core(tmp_path, *, count=12, paths=("page.js",), unguarded=0, statements=1):
    run_id = "2026-11-19-0001"
    run_root = tmp_path / run_id
    indexes = []
    for shard, path in enumerate(paths):
        source = ""
        functions = []
        for index in range(count):
            name = f"f{index:02}"
            calls = " ".join(f"sink{i}();" for i in range(statements))
            body = "" if index < unguarded else f"  if (allowed) {{ {calls} }}\n"
            text = f"function {name}() {{\n{body}}}\n"
            start = len(source)
            source += text

            def node(kind, text, *children, field=None):
                begin = source.index(text, start)
                end = begin + len(text)
                return {"type": kind, "field": field, "children": list(children),
                        "start_byte": begin, "end_byte": end,
                        "start_line": source.count("\n", 0, begin) + 1,
                        "end_line": source.count("\n", 0, end) + 1}

            branch = []
            if body:
                branch = [node("if_statement", f"if (allowed) {{ {calls} }}",
                               node("identifier", "allowed", field="condition"),
                               node("statement_block", f"{{ {calls} }}",
                                    *(node("expression_statement", f"sink{i}();") for i in range(statements)),
                                    field="consequence"))]
            functions.append(node("function_declaration", text.rstrip(),
                                  node("identifier", name, field="name"),
                                  node("statement_block", text[text.index("{"):].rstrip(),
                                       *branch, field="body")))
        data = source.encode()
        nodes, _ = flatten_syntax_tree(
            {"type": "program", "start_byte": 0, "end_byte": len(data), "start_line": 1,
             "end_line": source.count("\n") + 1, "children": functions}, data)
        digest = hashlib.sha256(data).hexdigest()
        scope = Scope(f"scope-{shard}", "component", ".", "source:component", ".", "JavaScript",
                      ({"path": path, "sha256": digest, "size_bytes": len(data), "language": "JavaScript"},))
        grammar = GrammarLock("JavaScript", "javascript", "https://example.invalid/grammar",
                              "a" * 40, "MIT", "grammar.so", "b" * 64)
        _, identity, _ = normalize_scope(
            run_root=run_root, target_snapshot="a" * 64, scope=scope, grammar=grammar,
            fingerprint=f"{shard:064x}",
            container_output={"schema": "appsec-review/tree-sitter-container-output/1",
                              "scope_id": scope.scope_id, "language": scope.language, "records": [
                                  {"path": path, "sha256": digest, "status": "SUCCEEDED",
                                   "bytes": len(data), "nodes": nodes}]},
            producer={"job": "job_tree_sitter_ast"},
            artifact_path=run_root / f"ast-{shard}.jsonl",
            index_path=run_root / f"ast-{shard}.sqlite", source_bytes={path: data})
        indexes.append(identity)
    manifest = run_root / "manifest.json"
    write_manifest(manifest, run_id=run_id, target_snapshot="a" * 64, target_root=run_root, indexes=indexes)
    core = RetrievalCore(tmp_path, run_id, manifest_path=manifest)
    core.prepare_graph_lookup()
    return core


def _observe_payload_reads(monkeypatch, core):
    reads = []
    original = core._database

    def database(*args):
        connection = original(*args)

        def row_factory(cursor, values):
            row = sqlite3.Row(cursor, values)
            if "payload_json" in row.keys():
                reads.append(row["identity"])
            return row

        connection.row_factory = row_factory
        return connection

    monkeypatch.setattr(core, "_database", database)
    return reads


def test_cfg_pages_materialize_only_the_requested_function_and_resume(monkeypatch, tmp_path):
    core = _core(tmp_path)
    reads = _observe_payload_reads(monkeypatch, core)
    cursor, names = None, []
    for index in range(12):
        reads.clear()
        page = core.query_cfg_function(path="page.js", limit=1, cursor=cursor)
        assert len(reads) == 1
        names.append(page["results"][0]["function_name"])
        cursor = page["pagination"]["next_cursor"]
        assert bool(cursor) == (index < 11)
    assert names == [f"f{index:02}" for index in range(12)]


def test_cfg_pages_merge_shards_deduplicate_and_bind_the_cursor(monkeypatch, tmp_path):
    core = _core(tmp_path, count=2, paths=("z.js", "a.js", "a.js"))
    reads = _observe_payload_reads(monkeypatch, core)
    cursor, rows = None, []
    for _ in range(4):
        reads.clear()
        page = core.query_cfg_function(function_name="f00", limit=1, cursor=cursor)
        assert len(reads) == 1
        rows.extend(page["results"])
        next_cursor = page["pagination"]["next_cursor"]
        if not next_cursor:
            break
        with pytest.raises(ValueError, match="cursor"):
            core.query_cfg_function(function_name="f01", limit=1, cursor=next_cursor)
        cursor = next_cursor
    assert [row["path"] for row in rows] == ["a.js", "z.js"]
    assert not next_cursor


def test_node_lookup_does_not_materialize_unrelated_functions(monkeypatch, tmp_path):
    core = _core(tmp_path)
    function = core.query_cfg_function(function_name="f11")["results"][0]
    guarded = next(node for node in function["nodes"] if node["guard_dominators"])
    reads = _observe_payload_reads(monkeypatch, core)
    page = core.query_guard_dominators(node_id=guarded["node_id"], limit=1)
    assert len(reads) == 1
    assert page["results"][0]["guard_dominators"] == guarded["guard_dominators"]
    assert not page["pagination"]["next_cursor"]


def test_guard_candidate_budget_advances_even_through_empty_pages(monkeypatch, tmp_path):
    core = _core(tmp_path, count=7, unguarded=5)
    core.limits = replace(core.limits, max_results=2)
    reads = _observe_payload_reads(monkeypatch, core)
    cursor, pages, rows = None, [], []
    for _ in range(12):
        reads.clear()
        page = core.query_guard_dominators(path="page.js", limit=1, cursor=cursor)
        assert len(reads) <= 2
        pages.append(page)
        rows.extend(page["results"])
        next_cursor = page["pagination"]["next_cursor"]
        if not next_cursor:
            break
        assert next_cursor != cursor
        assert page["coverage_gaps"]
        cursor = next_cursor
    assert not next_cursor
    assert not pages[0]["results"] and not pages[1]["results"]
    assert {row["function_name"] for row in rows} == {"f05", "f06"}
    assert len({row["node_id"] for row in rows}) == len(rows)


def test_a_page_opens_its_shard_once_however_many_functions_it_reads(monkeypatch, tmp_path):
    core = _core(tmp_path, count=12, unguarded=9)
    reads = _observe_payload_reads(monkeypatch, core)
    opened, database = [], core._database
    monkeypatch.setattr(core, "_database", lambda *arguments: opened.append(arguments[0]) or database(*arguments))
    assert core.query_guard_dominators(path="page.js", limit=1)["results"]
    assert len(reads) > 9 and len(opened) == 1


def test_cfg_byte_withholding_resumes_at_the_last_returned_function(tmp_path):
    core = _core(tmp_path, count=3)
    first = core.query_cfg_function(path="page.js", limit=2)
    first_size = len(json.dumps(first["results"][0]).encode())
    core.limits = replace(core.limits, max_response_bytes=first_size + 1800)
    bounded = core.query_cfg_function(path="page.js", limit=2)
    assert bounded["truncated"] and len(bounded["results"]) == 1
    resumed = core.query_cfg_function(path="page.js", limit=2, cursor=bounded["pagination"]["next_cursor"])
    assert resumed["results"][0]["function_name"] == "f01"


@pytest.mark.parametrize("statements", [1, 3])
def test_guard_pages_preserve_all_occurrences_and_replay_deterministically(monkeypatch, tmp_path, statements):
    core = _core(tmp_path, count=3, statements=statements)
    expected = core.query_guard_dominators(path="page.js")["results"]
    assert len(expected) == 3 * statements
    reads = _observe_payload_reads(monkeypatch, core)
    cursor, rows = None, []
    for _ in range(len(expected) + 1):
        reads.clear()
        page = core.query_guard_dominators(path="page.js", limit=1, cursor=cursor)
        assert len(reads) == 1
        replay = core.query_guard_dominators(path="page.js", limit=1, cursor=cursor)
        assert replay["results"] == page["results"]
        assert replay["pagination"] == page["pagination"]
        rows.extend(page["results"])
        cursor = page["pagination"]["next_cursor"]
        if cursor is None:
            break
    assert rows == expected
    reads.clear()
    absent = core.query_guard_dominators(node_id="cfg:absent", limit=1)
    assert not reads and not absent["results"] and absent["coverage_gaps"]


def _index_files(core):
    return sorted((core.run_root / "data/indexing/cfg-lookup").glob("*.sqlite"))


def _scan(core):
    """Every shard's CFG functions as the JSON payloads hold them, the first shard's record of a key first."""
    functions = {}
    for shard in core.indexes["analysis"]:
        with closing(sqlite3.connect(core.run_root / shard["relative_path"])) as database:
            for identity, path, first, last, payload in database.execute(
                    "SELECT e.identity, l.path, l.start_line, l.end_line, e.payload_json FROM entities e "
                    "JOIN locations l ON l.entity_id=e.identity WHERE e.kind='ast_node' ORDER BY e.identity"):
                record = json.loads(payload)
                cfg = record.get("cfg")
                if cfg:
                    key = (path, cfg["start_line"], cfg["end_line"], cfg["function_id"])
                    functions.setdefault(key, {
                        "identity": identity, "lines": (first, last), "cfg": cfg,
                        "nodes": {node["node_id"] for node in record["cfg_nodes"]}})
    return dict(sorted(functions.items()))


def test_lookups_select_the_functions_a_scan_of_all_payloads_selects(tmp_path):
    core = _core(tmp_path, count=3, paths=("z.js", "a.js", "a.js"))
    functions = _scan(core)
    assert len(functions) == 6 and len(_index_files(core)) == 3

    def ids(tool, **arguments):
        found, cursor = [], None
        while True:
            page = getattr(core, tool)(limit=1, cursor=cursor, **arguments)
            assert page["status"] == "ok" and not page["truncated"]
            found += [row["function_id"] for row in page["results"]]
            cursor = page["pagination"]["next_cursor"]
            if not cursor:
                return found

    def expected(matches):
        return [key[3] for key, function in functions.items() if matches(key, function)]

    for (path, _, _, function_id), function in functions.items():
        cfg = function["cfg"]
        assert ids("query_cfg_function", path=path) == expected(lambda key, _: key[0] == path)
        assert ids("query_cfg_function", function_name=cfg["function_name"]) == expected(
            lambda _, f: cfg["function_name"] in (f["cfg"]["function_name"], f["cfg"]["qualified_name"]))
        assert ids("query_cfg_function", subject=cfg["source_identity"]) == expected(
            lambda _, f: f["cfg"]["source_identity"] == cfg["source_identity"])
        assert ids("query_cfg_function", subject=function["identity"]) == [function_id]
        assert ids("query_cfg_function", subject=function_id) == expected(lambda key, _: key[3] == function_id)
        guarded = next(node for node in core.query_cfg_function(subject=function_id)["results"][0]["nodes"]
                       if node["guard_dominators"])
        line = guarded["start_line"]
        assert guarded["node_id"] in function["nodes"]
        assert ids("query_guard_dominators", node_id=guarded["node_id"]) == expected(
            lambda _, f: guarded["node_id"] in f["nodes"]) == [function_id]
        assert set(ids("query_guard_dominators", path=path, line=line)) == set(expected(
            lambda key, f: key[0] == path and f["lines"][0] <= line <= f["lines"][1])) == {function_id}


@pytest.mark.parametrize("fault", ["missing", "damaged", "other shard"])
def test_a_lookup_names_an_unusable_index_at_once_and_a_preparation_replaces_it(monkeypatch, tmp_path, fault):
    core = _core(tmp_path, count=2, paths=("a.js", "z.js"))
    lookups = [("query_cfg_function", {"path": "z.js"}), ("query_guard_dominators", {"path": "z.js"})]
    answers = [getattr(core, tool)(**arguments) for tool, arguments in lookups]
    broken, other = _index_files(core)
    broken.unlink()
    if fault == "damaged":
        broken.write_bytes(b"not a database" * 100)
    elif fault == "other shard":
        shutil.copy(other, broken)
    with monkeypatch.context() as patched:
        patched.setattr(cpg_index, "_build", lambda *_: pytest.fail("a lookup built an index"))
        for tool, arguments in lookups:
            page = getattr(core, tool)(**arguments)
            assert page["status"] == "ok" and page["results"] == [] and page["truncated"]
            assert page["pagination"]["next_cursor"] is None
            assert any("CFG lookup index" in gap for gap in page["coverage_gaps"])
    core.prepare_graph_lookup()
    for (tool, arguments), answer in zip(lookups, answers):
        page = getattr(core, tool)(**arguments)
        assert page["results"] == answer["results"] and not page["truncated"]


def test_concurrent_preparations_build_each_index_once_and_a_failed_build_is_an_error(monkeypatch, tmp_path):
    core = _core(tmp_path, count=2, paths=("a.js", "z.js"))
    for path in _index_files(core):
        path.unlink()
    build, built = cpg_index._build, []

    def counted(*arguments):
        built.append(arguments[2])
        return build(*arguments)

    monkeypatch.setattr(cpg_index, "_build", counted)
    cores = [RetrievalCore(tmp_path, core.run_id, manifest_path=core.run_root / "manifest.json") for _ in range(4)]
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda item: item.prepare_graph_lookup(), cores))
    assert sorted(built) == _index_files(core)

    broken = _index_files(core)[0]
    broken.unlink()
    monkeypatch.setattr(cpg_index, "_insert", lambda *_: (_ for _ in ()).throw(OSError("no space left")))
    with pytest.raises(cpg_index.GraphLookupBuildError, match="CFG lookup index could not be built"):
        core.prepare_graph_lookup()
    assert not broken.exists() and not list(broken.parent.glob(".tmp-*"))


def test_a_syntax_shard_without_a_cfg_is_indexed_as_empty(tmp_path):
    core = _core(tmp_path, count=0, paths=("empty.js",))
    assert len(_index_files(core)) == 1
    page = core.query_cfg_function(path="empty.js")
    assert page["status"] == "ok" and page["results"] == [] and not page["truncated"]
    assert not any("lookup index" in gap for gap in page["coverage_gaps"])


def test_the_cfg_index_is_filled_in_batches_and_lookups_never_scan_or_sort_its_node_table(monkeypatch, tmp_path):
    whole = _core(tmp_path / "whole", count=7, statements=2)
    monkeypatch.setattr(cfg_index, "_FUNCTION_BATCH", 2)
    batched = _core(tmp_path / "batched", count=7, statements=2)
    contents = []
    for core in (whole, batched):
        with closing(sqlite3.connect(_index_files(core)[0])) as database:
            contents.append([database.execute(f"SELECT * FROM {table} ORDER BY 1, 2").fetchall()
                             for table in ("functions", "nodes")])
            node_plan = [row[3] for row in database.execute(
                "EXPLAIN QUERY PLAN SELECT f.identity FROM functions f "
                "WHERE f.id IN (SELECT n.function FROM nodes n WHERE n.node_id=?)", ("x",))]
            path_plan = [row[3] for row in database.execute(
                f"EXPLAIN QUERY PLAN SELECT min(f.identity), {cfg_index.ORDER} FROM functions f WHERE f.path=? "
                f"GROUP BY {cfg_index.ORDER} ORDER BY {cfg_index.ORDER} LIMIT 2", ("x",))]
        assert not [step for step in node_plan + path_plan if "SCAN" in step or "TEMP B-TREE" in step]
    assert contents[0] == contents[1] and len(contents[0][0]) == 7 and contents[0][1]
    with closing(sqlite3.connect(whole.run_root / whole.indexes["analysis"][0]["relative_path"])) as database:
        fill_plan = [row[3] for row in database.execute("EXPLAIN QUERY PLAN " + cfg_index._FUNCTIONS, ("x",))]
    assert any("SEARCH e USING INDEX entities_kind_identity" in step for step in fill_plan), fill_plan
    assert not any("ORDER BY" in step for step in fill_plan)


def test_a_lookup_does_not_hash_the_syntax_shard_again(monkeypatch, tmp_path):
    core = _core(tmp_path)
    core.close()
    core = RetrievalCore(tmp_path, core.run_id, manifest_path=core.run_root / "manifest.json")
    core.prepare_graph_lookup()
    shard = core.run_root / core.indexes["analysis"][0]["relative_path"]
    hashed, original = [], validation.file_sha256
    monkeypatch.setattr(validation, "file_sha256", lambda path: hashed.append(path) or original(path))
    assert core.query_cfg_function(path="page.js")["results"]
    assert core.query_guard_dominators(path="page.js")["results"]
    assert shard not in hashed
    core.lookup_shard_stamps.clear()
    assert core.query_cfg_function(path="page.js")["results"]
    assert shard in hashed
