"""Every sink of the graph becomes a ``sink_site`` fact that tagging can use, or is counted in a named gap."""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest

from appsec_review.indexing.store import ShardSet
from appsec_review.jobs.job_code_graph_index import alternate_cpg as alt
from appsec_review.jobs.job_code_graph_index.graph_sinks import NamedSink, derive_sink_facts
from appsec_review.jobs.job_security_tagging.producers import Row
from appsec_review.jobs.job_tree_sitter_ast.cfg import synthesize_file_cfg
from appsec_review.review.dispositions import SourceDispositions
from tests.fixtures.graph.job.builder import SYNTHETIC, stage_run
from tests.unit.job_code_graph_index.test_alternate_cpg import _make_two_fn_ast
from tests.unit.job_code_graph_index.test_handlers import _execute_units, _publish_unit_handoff
from tests.unit.job_security_tagging.helpers import SNAPSHOT, CannedIndexes, shard
from tests.unit.job_security_tagging.test_behavioral_tags import collect


def _sink(path: str, text: str, language: str, sink_class: str, callee: str, call: str) -> NamedSink:
    start = text.index(call)
    return NamedSink(path, text[:start].count("\n") + 1, {"start_byte": start, "end_byte": start + len(call)},
                     language, sink_class, callee, "run", None)


def _derive(tmp_path: Path, files: dict[str, str], sinks: list[NamedSink], *, facts: Any = None,
            scopes: Any = (), **options: Any) -> tuple[list[Any], list[str]]:
    for path, text in files.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_bytes(text.encode())
    results, gaps = derive_sink_facts(
        sinks, fact_spans=facts or {}, scopes=scopes,
        file_shas={path: hashlib.sha256(text.encode()).hexdigest() for path, text in files.items()},
        target_root=tmp_path, snapshot=SNAPSHOT, catalog_version="fixture/1", attempt_id="attempt_0001",
        **{"limit": 100, **options})
    return [fact for result in results for fact in result.facts], gaps


def _tags(facts: list[Any], files: dict[str, str]) -> tuple[list[tuple[str, str, str]], list[str]]:
    rows = [Row(fact.identity.value, "sink_site", fact.identity.value, fact.name, json.loads(json.dumps(fact.payload)),
                asdict(fact.location)) for fact in facts]
    records, gaps = collect(indexes=CannedIndexes(groups=[(shard(), rows)], data={
        path: text.encode() for path, text in files.items()}))
    return sorted((item["subject"]["path"], item["tag"], item["confidence"]) for item in records), gaps


CALLS = [
    ("cpp", "sql_injection", "arStatement.execute", "arStatement.execute(arQuery)", "func:data:sql-query"),
    ("cpp", "sql_injection", "sqlstore::ExecuteUpdate", "sqlstore::ExecuteUpdate(conn, text)", "func:data:sql-query"),
    ("cpp", "path_traversal", "fopen", 'fopen(name, "rb")', "func:fs:path-access"),
    ("cpp", "ssrf", "cpr::GetWithSessionCallback", "cpr::GetWithSessionCallback(done, url)", "func:net:http-client"),
    ("csharp", "deserialization", "JsonConvert.DeserializeObject", "JsonConvert.DeserializeObject(stream)",
     "func:data:deserialize-native"),
    ("csharp", "path_traversal", "File.ReadAllText", "File.ReadAllText(name)", "func:fs:path-access"),
    ("csharp", "command_injection", "Process.Start", "Process.Start(name)", "func:exec:process-spawn"),
    ("csharp", "sql_injection", "connection.Execute", "connection.Execute(text)", "func:data:sql-query"),
    ("csharp", "ssrf", "httpClient.GetAsync", "httpClient.GetAsync(url)", "func:net:http-client"),
    ("java", "sql_injection", "stmt.executeQuery", "stmt.executeQuery(text)", "func:data:sql-query"),
]


@pytest.mark.parametrize("language, sink_class, callee, call, tag", CALLS,
                         ids=[f"{item[0]}-{item[2]}" for item in CALLS])
def test_a_sink_of_the_graph_gets_a_fact_with_its_place_and_a_tag(tmp_path, language, sink_class, callee, call, tag):
    path, text = "src/a.txt", f"void run() {{\n    {call};\n}}\n"
    assert alt.classify_syntactic_sink(callee, language) == sink_class
    facts, gaps = _derive(tmp_path, {path: text}, [_sink(path, text, language, sink_class, callee, call)])

    (fact,), start = facts, text.index(call)
    assert not gaps
    assert (fact.location.path, fact.location.start_line, fact.location.start_byte, fact.location.end_byte) == (
        path, 2, start, start + len(call))
    assert fact.location.file_sha256 == hashlib.sha256(text.encode()).hexdigest()
    assert (fact.payload["result"]["basis"], fact.payload["result"]["resolution_tier"]) == (
        "written_name", "syntactic_fallback")
    # A name alone is never presented as certain.
    assert _tags(facts, {path: text}) == ([(path, tag, "medium")], [])


def test_a_call_that_has_a_fact_gets_no_second_one(tmp_path):
    first, second = "conn.make(1).execute(text)", "stmt.execute(text)"
    text = f"void run(Statement& stmt) {{\n    {first};\n    {second};\n}}\n"
    start = text.index(first)
    sinks = [_sink("a.cpp", text, "cpp", "sql_injection", "conn.make(1).execute", first),
             # The graph only knows the line of this one, and a fact already covers the whole call.
             NamedSink("a.cpp", 2, None, "cpp", "sql_injection", "execute", "run", None),
             _sink("a.cpp", text, "cpp", "sql_injection", "stmt.execute", second),
             _sink("a.cpp", text, "cpp", "sql_injection", "stmt.execute", second)]
    facts, gaps = _derive(tmp_path, {"a.cpp": text}, sinks,
                          facts={"a.cpp": {("sql_query", start, start + len(first))}})
    assert [fact.location.start_line for fact in facts] == [3]
    assert not gaps


def test_a_sink_the_build_did_not_compile_gets_no_tag(tmp_path):
    text = 'void run() { fopen(name, "rb"); }\n'
    files = {"src/in.cpp": text, "src/out.cpp": text}
    plan = [{"path": path, "sha256": hashlib.sha256(text.encode()).hexdigest()} for path in files]
    scopes = [{"scope_id": f"scope-{name}", "language": "cpp", "build_unit_id": f"unit-{name}", "files": plan,
               "attempt_id": "attempt_0001",
               "build_membership": {"compiled": compiled, "build_unit_id": f"unit-{name}", "reason": None}}
              for name, compiled in (("first", []), ("second", ["src/in.cpp"]))]
    facts, _ = _derive(tmp_path, files, [
        _sink(path, text, "cpp", "path_traversal", "fopen", 'fopen(name, "rb")') for path in files], scopes=scopes)
    found = {fact.location.path: fact.payload for fact in facts}
    assert {path: (item["scope"]["build_unit_id"], item["result"]["build_membership"],
                   item["admissibility"]["direct_eligible"]) for path, item in found.items()} == {
        "src/in.cpp": ("unit-second", "compiled", True), "src/out.cpp": (None, "not_compiled", False)}
    assert found["src/out.cpp"]["gaps"][0].startswith("not_compiled_by_build")
    assert _tags(facts, files)[0] == [("src/in.cpp", "func:fs:path-access", "medium")]


def test_a_sink_without_a_fact_is_counted_with_its_language_and_reason(tmp_path):
    text = "run eval(text); system(text)\n"
    files = {"a.php": text, "b.swift": text, "vendor/c.py": text, "d.cs": text}
    sinks = [_sink("a.php", text, "php", "command_injection", "eval", "eval(text)"),
             _sink("a.php", text, "php", "command_injection", "system", "system(text)"),
             _sink("b.swift", text, "swift", "command_injection", "system", "system(text)"),
             _sink("vendor/c.py", text, "python", "deserialization", "eval", "eval(text)"),
             _sink("d.cs", text, "csharp", "memory_safety", "system", "system(text)"),
             _sink("d.cs", text, "csharp", "command_injection", "missing", "system(text)"),
             _sink("d.cs", text, "csharp", "command_injection", "system", "system(text)"),
             _sink("d.cs", text, "csharp", "deserialization", "eval", "eval(text)")]
    facts, gaps = _derive(tmp_path, files, sinks, limit=1,
                          dispositions=SourceDispositions(vendored=("vendor/**",)))
    assert len(facts) == 1
    told = " of the graph have no sink_site fact, so they are not tagged: "
    assert gaps == ["graph_sink_without_fact: " + language + " sink(s)" + told + reason for language, reason in [
        ("csharp: 1", "its scope has more than 1 of them"),
        ("csharp: 1", "no fact class fits its sink class memory_safety"),
        ("csharp: 1", "the call has no exact place in its file"),
        ("php: 2", "no later step supports this language"),
        ("python: 1", "the file is not first-party source"),
        ("swift: 1", "Swift is not enabled for this run")]]


@pytest.mark.parametrize("callee, declared, found", [
    ("command.Execute", "ICommand command", 0), ("connection.Execute", "IDbConnection connection", 1),
    ("store.Query", "SQLiteConnection store", 1), ("store.Query", "ItemList store", 0)])
def test_only_a_database_call_of_csharp_reaches_the_facts(callee, declared, found):
    ast = _make_two_fn_ast(fn_type="method_declaration", body_type="block", if_type="if_statement",
                           ret_type="return_statement", call_type="invocation_expression", entry_name="Run",
                           helper_name="Apply", guard_expr="ready", sink_call=callee)
    cpg = alt.synthesize_alternate_cpg(
        tree_sitter_files=[synthesize_file_cfg(ast, language="csharp", path="a.cs")], run_id="2026-11-19-0001",
        target_snapshot="a" * 64, read_declared_source=lambda path: f"class A {{ {declared}; }}".encode())
    assert [(sink.callee, sink.sink_class) for sink in cpg["sinks_without_fact"]] == [
        (callee, "sql_injection")] * found
    gaps = [gap for gap in cpg["gaps"] if gap.startswith("alternate_cpg_sink_name_without_evidence")]
    assert len(gaps) == 1 - found


def test_the_job_publishes_the_facts_in_the_graph_index(tmp_path, monkeypatch):
    lines = [""] * 11 + ["    arStatement.execute(arQuery);", ""]
    extra = {"src/store.cpp": "\n".join(lines), "src/other.cpp": "\n".join(lines),
             "src/Load.cs": "\n".join([*lines[:11], "    JsonConvert.DeserializeObject(text);", ""])}
    staged = stage_run(tmp_path, extra_sources=extra, archives={SYNTHETIC: ["scratch/workspace/src/store.cpp"]})

    syntax = []
    for path, text in extra.items():
        native = path.endswith(".cpp")
        ast = _make_two_fn_ast(
            fn_type="function_definition" if native else "method_declaration",
            body_type="compound_statement" if native else "block", if_type="if_statement",
            ret_type="return_statement", call_type="call_expression" if native else "invocation_expression",
            entry_name="run", helper_name="apply", guard_expr="ready", sink_call=text.strip().partition("(")[0])
        syntax.append(synthesize_file_cfg(ast, language="cpp" if native else "csharp", path=path,
                                          file_sha256=hashlib.sha256(text.encode()).hexdigest()))
    real = alt.synthesize_alternate_cpg

    def synthesize(**given: Any) -> dict[str, Any]:
        assert len(list(given["tree_sitter_files"])) == len(syntax)  # Reading them records the file hashes.
        return real(**{**given, "tree_sitter_files": syntax})

    # Only the parser is replaced: it isn't installed where these tests run.
    monkeypatch.setattr(alt, "_extract_tree_sitter_files", lambda *_args, **_given: [
        {"path": item.path, "cfg_nodes": [{"path": item.path, "file_sha256": item.file_sha256}]} for item in syntax])
    monkeypatch.setattr(alt, "synthesize_alternate_cpg", synthesize)
    result = _execute_units(staged)
    document = _publish_unit_handoff(staged, result)

    shards = [item for item in document["indexes"] if item["shard_id"].endswith("-sink_site-graph")]
    assert {item["name"] for item in shards} == {"graph"}
    rows = [row for item in shards for row in ShardSet(staged.run_root, [item]).entities([item])]
    found = {row["location"]["path"]: (row["payload"]["scope"]["scope_id"], row["payload"]["result"]["sink_class"],
                                       row["payload"]["admissibility"]["direct_eligible"], row["location"]["start_line"])
             for row in rows if row["kind"] == "sink_site"}
    assert found == {"src/store.cpp": (SYNTHETIC, "sql_query", True, 12),
                     "src/other.cpp": (SYNTHETIC, "sql_query", False, 12),
                     "src/Load.cs": ("syntactic-csharp", "deserialization", True, 12)}
    assert result["outputs"]["acceptance.publish_handoff"]["counts"]["sink_facts_from_graph"] == 3
