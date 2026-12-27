"""Which functions the alternate CPG calls entry points, and in what order its path search starts at them."""
from __future__ import annotations

from typing import Any

import pytest

from appsec_review.jobs.job_code_graph_index import AlternateCpgSettings, cpg_spill, synthesize_alternate_cpg


def _symbols(*names: str, path: str, language: str) -> list[dict[str, Any]]:
    """One three-line function per name, in order."""
    return [{"identity": f"{path}#{name}", "name": name.rsplit("::", 1)[-1], "language": language,
             "location": {"path": path, "start_line": index * 3 + 1, "end_line": index * 3 + 3},
             "payload": {"kind": "function", "qualified_name": name, "language": language}}
            for index, name in enumerate(names)]


def _entry(path: str, line: int, *, producer: str = "tree-sitter", membership: str | None = "compiled") -> dict[str, Any]:
    result = {"source_class": "network"} | ({"build_membership": membership} if membership else {})
    return {"identity": f"entry:{producer}:{path}:{line}:{membership}", "kind": "entry_point", "name": "recv",
            "location": {"path": path, "start_line": line, "end_line": line},
            "payload": {"producer": {"name": producer}, "scope": {"language": "cpp"}, "result": result}}


def _call(path: str, line: int, callee: str, target_line: int) -> dict[str, Any]:
    return {"kind": "call_site", "language": "cpp", "path": path, "start_line": line, "callee": callee,
            "target_path": path, "target_line": target_line}


def _sources(cpg: dict[str, Any]) -> dict[str, list[str]]:
    return {node["qualified_name"]: node["entrypoint_sources"] for node in cpg["nodes"]
            if node["node_kind"] == "function" and node["is_entrypoint"]}


@pytest.mark.parametrize("language", ["cpp", "c"])
def test_a_native_function_is_no_entry_point_for_its_name_unless_the_program_starts_there(language: str) -> None:
    names = ("AssetView", "OpenAction", "PaintHandler", "on_resize", "process_mesh", "Editor::main", "Tool::MapView",
             "main", "WinMain", "wWinMain", "DllMain")
    cpg = synthesize_alternate_cpg(symbol_declarations=_symbols(*names, path="server/api/editor.cpp", language=language))

    assert set(_sources(cpg)) == {"main", "WinMain", "wWinMain", "DllMain"}
    assert cpg["counts"]["entrypoints_linked"] == 4
    assert sum(node["node_kind"] == "entrypoint" for node in cpg["nodes"]) == 4


@pytest.mark.parametrize(("language", "path"), [("python", "app/shop.py"), ("java", "src/Shop.java"),
                                                 ("csharp", "Shop.cs"), ("javascript", "src/shop.js")])
def test_framework_name_conventions_of_other_languages_still_count(language: str, path: str) -> None:
    cpg = synthesize_alternate_cpg(symbol_declarations=_symbols("OrderView", "handle_order", "total", path=path,
                                                                language=language))
    assert _sources(cpg) == {"OrderView": ["syntactic_entrypoint"], "handle_order": ["syntactic_entrypoint"]}


def test_entry_point_facts_mark_their_function_unless_no_build_compiled_the_file() -> None:
    path = "src/net.cpp"
    names = ("read_packet", "serve_file", "read_pipe", "read_console", "read_shared")
    cpg = synthesize_alternate_cpg(
        symbol_declarations=_symbols(*names, path=path, language="cpp"),
        codeql_facts=[_entry(path, 2, producer="codeql-export", membership=None),
                      _entry(path, 5), _entry(path, 8, membership="unknown"), _entry(path, 11, membership="not_compiled"),
                      # Two builds report the same place; one of them compiled it.
                      _entry(path, 14, membership="not_compiled"), _entry(path, 14)])

    assert _sources(cpg) == {"read_packet": ["codeql_entry_point"], "serve_file": ["syntactic_model_entry_point"],
                             "read_pipe": ["syntactic_model_entry_point"], "read_shared": ["syntactic_model_entry_point"]}
    assert {node["start_line"] for node in cpg["nodes"] if node["node_kind"] == "entrypoint"} == {2, 5, 8, 14}
    assert [gap for gap in cpg["gaps"] if "not_compiled" in gap] == [
        "alternate_cpg_entry_points_not_compiled: 1 tree-sitter entry point(s) in files no scope's build compiled "
        "are not entry points of this graph"]


@pytest.mark.parametrize("spilled", [False, True])
def test_stored_paths_start_at_codeql_entry_points_before_other_evidence_and_names(tmp_path, monkeypatch, spilled) -> None:
    """In location order, a path limit would keep the name match and drop the function that reads a socket."""
    path = "src/tool.cpp"
    names = ("main", "read_form", "read_packet", "run_a", "run_b", "run_c")
    inputs: dict[str, Any] = {
        "symbol_declarations": _symbols(*names, path=path, language="cpp"),
        "codeql_facts": [
            _entry(path, 5), _entry(path, 8, producer="codeql-export", membership=None),
            *(_call(path, index * 3 + 3, f"run_{callee}", index * 3 + 10) for index, callee in enumerate("abc")),
            *({"kind": "sink_site", "language": "cpp", "path": path, "start_line": line, "name": "system",
               "sink_class": "command_injection"} for line in (11, 14, 17))],
    }

    def starts(limit: int) -> list[str]:
        settings = AlternateCpgSettings(max_precomputed_paths=limit)
        if not spilled:
            cpg = synthesize_alternate_cpg(**inputs, settings=settings)
        else:
            monkeypatch.setattr(cpg_spill, "_LIVE_RECORD_LIMIT", 0)
            with cpg_spill.SpillArea(tmp_path) as area:
                cpg = synthesize_alternate_cpg(**inputs, settings=settings, spill=area)
        return sorted({row["source_name"] for row in cpg["paths"]} & set(names))

    assert starts(50) == ["main", "read_form", "read_packet"]
    assert starts(1) == ["read_packet"]
