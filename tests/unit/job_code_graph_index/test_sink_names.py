"""A name that every kind of class uses makes a call a sink only with evidence."""
from __future__ import annotations

import pytest

from appsec_review.jobs.job_code_graph_index import alternate_cpg as alt
from appsec_review.jobs.job_code_graph_index.sink_names import sink_by_name
from appsec_review.jobs.job_code_graph_index.syntactic_models import extract_file_model_facts
from appsec_review.jobs.job_code_graph_index.syntactic_models import extract_file_model_facts
from appsec_review.jobs.job_tree_sitter_ast.cfg import synthesize_file_cfg
from tests.unit.job_code_graph_index.test_alternate_cpg import _make_two_fn_ast


@pytest.mark.parametrize("language, callee", [
    ("cpp", "command->Execute"), ("cpp", "Execute"), ("cpp", "Command::Execute"), ("csharp", "job.Execute"),
    ("python", "executor.execute"), ("cpp", "timer.Start"), ("csharp", "thread.Start"), ("java", "thread.start"),
    ("cpp", ".Start"), ("cpp", ".Execute"), ("cpp", "client->Get"), ("cpp", "gameClient->Get"), ("cpp", "engine.System"),
    ("cpp", "random.rand"), ("cpp", "curve.eval"), ("php", "$rows->fetch"),
    ("cpp", "statement->Execute"), ("cpp", "ExecuteQuery"), ("cpp", "SoundComponent::ExecuteQuery"),
    ("csharp", "gameClient.PostAsJsonAsync"),
])
def test_a_common_name_on_an_unknown_receiver_is_no_sink_but_counted(language, callee):
    assert sink_by_name(callee, language) == (None, True)


@pytest.mark.parametrize("language, callee, sink", [
    ("cpp", "m_db->Execute", "sql_injection"), ("cpp", "sql::Statement::execute", "sql_injection"),
    ("csharp", "conn.Execute", "sql_injection"), ("python", "conn.cursor().execute", "sql_injection"),
    ("java", "stmt.executeQuery", "sql_injection"), ("javascript", "db.query", "sql_injection"),
    ("csharp", "Process.Start", "command_injection"), ("java", "new ProcessBuilder(cmd).start", "command_injection"),
    ("cpp", "std::system", "command_injection"), ("rust", "std::process::Command::new", "command_injection"),
    ("cpp", "httplib::Client::Get", "ssrf"), ("cpp", "httpClient->Get", "ssrf"), ("csharp", "_httpClient.GetAsync", "ssrf"),
    ("javascript", "fetch", "ssrf"), ("cpp", "rand", "crypto_misuse"), ("java", "in.readObject", "deserialization"),
    ("cpp", "statement.executeQuery", "sql_injection"), ("cpp", "m_statement->execute", "sql_injection"),
    ("cpp", "transaction.GetConnection().prepareStatement", "sql_injection"),
    ("cpp", "sqlstore::ExecuteUpdate", "sql_injection"), ("cpp", "db->Execute<Row>", "sql_injection"),
    ("csharp", "s_httpClient.PostAsJsonAsync", "ssrf"),
])
def test_the_same_name_with_evidence_is_a_sink(language, callee, sink):
    assert sink_by_name(callee, language) == (sink, False)


@pytest.mark.parametrize("callee, sinks", [("command->Execute", []), ("db->Execute", ["sql_injection"])])
def test_a_graph_counts_the_calls_that_only_have_the_name_of_a_sink(callee, sinks):
    ast = _make_two_fn_ast(fn_type="function_definition", body_type="compound_statement", if_type="if_statement",
                           ret_type="return_statement", call_type="call_expression", entry_name="run",
                           helper_name="apply", guard_expr="ready", sink_call=callee)
    cpg = alt.synthesize_alternate_cpg(tree_sitter_files=[synthesize_file_cfg(ast, language="cpp", path="a.cpp")],
                                       run_id="2026-11-19-0001", target_snapshot="a" * 64)

    assert [node["sink_class"] for node in cpg["nodes"] if node["node_kind"] == "sink"] == sinks
    gaps = [gap for gap in cpg["gaps"] if gap.startswith("alternate_cpg_sink_name_without_evidence")]
    assert len(gaps) == (not sinks)
    assert all(": 1 call(s) " in gap and gap.endswith("not assessed: Execute (1)") for gap in gaps)


@pytest.mark.parametrize("declaration, sinks", [
    ("Client& client", 0), ("httplib::Client& client", 1), ("HttpClient& client", 1)])
def test_a_client_of_the_target_itself_is_no_http_client(declaration, sinks):
    facts = extract_file_model_facts(path="src/a.cpp", source=f"void ask({declaration}, const char* key) {{\n"
                                     "    client.Get(key);\n}\n")
    assert len([fact for fact in facts.facts if fact.payload.get("family") == "sink_site"]) == sinks


@pytest.mark.parametrize("call, position", [
    ("mysql_query(db, text)", 1), ("mysql_real_query(db, text, size)", 1), ("SQLExecDirectW(handle, text, SQL_NTS)", 1),
    ("statement.executeQuery(text)", 0), ("connection->prepareStatement(text, 1)", 0),
    ("statement->execute(text)", 0), ("connection->statement(1)->execute(text)", 0),
    ("statement->executeUpdate()", None), ("sqlstore::ExecuteUpdate(transaction, text)", None),
    ('sqlstore::ExecuteUpdate(transaction, "DELETE FROM t WHERE k = " + text, size)', 1),
])
def test_a_c_database_call_is_a_modelled_query(call, position):
    assert [(sink["sink_class"], sink["argument_index"]) for sink in _modelled(call)] == [("sql_query", position)]


@pytest.mark.parametrize("call, tainted", [
    ("statement->execute(text)", True), ("sqlstore::ExecuteUpdate(transaction, text)", True),
    ('sqlstore::ExecuteUpdate(transaction, "DELETE FROM t WHERE k = " + text)', True),
    ('sqlstore::ExecuteUpdate(transaction, "DELETE FROM t WHERE k = ?", text)', False),
    ("statement->executeUpdate()", False),
])
def test_only_input_in_the_query_text_makes_a_path_to_the_query(call, tainted):
    source = ("void serve(httplib::Server& server) {\n"
              "  server.Post(\"/items\", [](const httplib::Request& request, httplib::Response& response) {\n"
              f"    std::string text = request.body;\n    {call};\n  }});\n}}\n")
    facts = extract_file_model_facts(path="src/a.cpp", source=source).facts
    paths = [fact for fact in facts if fact.payload.get("family") == "dataflow_path"]
    assert bool(paths) == tainted
    assert all(fact.payload["result"]["sink"]["sink_class"] == "sql_query" for fact in paths)


@pytest.mark.parametrize("call", [
    "executeQuery(text)", "ability->Execute(text)", "threadPool.execute(text)", "messageHandler->Execute(text)",
    "Execute(text)", "randomEngine.execute(text)", "scriptEngine->execute(text)", "script::Execute(text)",
])
def test_a_call_without_database_evidence_is_not_modelled(call):
    assert _modelled(call) == []


def _modelled(call):
    source = f"void store(char* text) {{\n    {call};\n}}\n"
    facts = extract_file_model_facts(path="src/a.cpp", source=source).facts
    return [fact.payload["result"] for fact in facts if fact.payload.get("family") == "sink_site"]
