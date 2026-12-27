"""Windows programs name the launch functions without the A or W that the headers add."""
from __future__ import annotations

import pytest

from appsec_review.jobs.job_code_graph_index.sink_names import sink_by_name
from appsec_review.jobs.job_code_graph_index.syntactic_models import extract_file_model_facts
from appsec_review.owasp_workbench import c_subjects as c
from appsec_review.review.lead_families import infer_dangerous_sink_cwes

CALLS = [
    ("CreateProcess", "NULL, line, NULL, NULL, FALSE, 0, NULL, NULL, &start, &info", 1),
    ("CreateProcessA", "NULL, line, NULL, NULL, FALSE, 0, NULL, NULL, &start, &info", 1),
    ("::CreateProcessW", "NULL, line, NULL, NULL, FALSE, 0, NULL, NULL, &start, &info", 1),
    ("CreateProcessAsUser", "token, NULL, line, NULL, NULL, FALSE, 0, NULL, NULL, &start, &info", 2),
    ("ShellExecute", "NULL, verb, line, NULL, NULL, 1", 2),
    ("ShellExecuteEx", "&line", 0),
    ("WinExec", "line, 1", 0),
    ("_wsystem", "line", 0),
    ("_spawnl", "0, line, line, NULL", 1),
]


def _sinks(call: str) -> list[dict]:
    source = f"void launch(char* line) {{\n    {call};\n}}\n"
    facts = extract_file_model_facts(path="src/a.cpp", source=source).facts
    return [fact.payload for fact in facts if fact.payload.get("family") == "sink_site"]


@pytest.mark.parametrize("name, arguments, position", CALLS, ids=[call[0].strip(":") for call in CALLS])
def test_every_consumer_sees_a_windows_launch(name, arguments, position):
    call = f"{name}({arguments})"
    plain = name.strip(":")
    found = _sinks(call)
    assert [sink["result"]["cwe_family"] for sink in found] == ["CWE-78"], found
    assert found[0]["result"]["argument_index"] == position
    assert sink_by_name(name, "cpp") == ("command_injection", False)
    [function] = c.scan(f"void launch(char* line) {{\n    {call};\n}}\n").functions
    assert function.families[c.COMMAND_SINK] == (2,)
    assert infer_dangerous_sink_cwes("semgrep", f"cpp-banned-function-{plain.lower()}", f"Call to {plain}") == ("CWE-78",)


@pytest.mark.parametrize("call", ["CreateProcessor(line)", "factory->CreateProcess(line)", "OnCreateProcess(line)"])
def test_another_function_with_a_similar_name_is_no_launch(call):
    assert _sinks(call) == []
    assert sink_by_name(call.split("(")[0], "cpp")[0] is None
