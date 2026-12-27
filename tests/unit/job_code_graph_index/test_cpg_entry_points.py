"""Which functions the alternate CPG calls entry points, and in what order its path search starts at them."""
from __future__ import annotations

from typing import Any

import pytest

from appsec_review.config.declared_entry_points import parse_declared_entry_points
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


def test_a_program_entry_name_counts_only_in_a_file_some_build_may_have_compiled() -> None:
    old, new = "old/tool.cpp", "src/tool.cpp"
    names = ("main", "WinMain", "DllMain", "draw")
    # The second declaration of each function reaches the branch that merges it into the existing node.
    symbols = [{**row, "producer": producer} for producer in ("clangd", "codeql-export") for path in (old, new)
               for row in _symbols(*names, path=path, language="cpp")]
    cpg = synthesize_alternate_cpg(symbol_declarations=symbols, uncompiled_files={old})

    functions = [node for node in cpg["nodes"] if node["node_kind"] == "function"]
    assert {(node["path"], node["name"]) for node in functions} == {(path, name) for path in (old, new) for name in names}
    assert {(node["path"], node["name"]) for node in functions if node["is_entrypoint"]} == {
        (new, name) for name in names[:3]}
    assert {node["path"] for node in cpg["nodes"] if node["node_kind"] == "entrypoint"} == {new}
    assert [gap for gap in cpg["gaps"] if "not_compiled" in gap] == [
        "alternate_cpg_entry_functions_not_compiled: 3 function(s) with a program entry name, a route signal or a "
        "declared entry point in files no scope's build compiled are not entry points of this graph"]


def _signal(path: str, line: int, language: str, kind: str = "review_signal", **payload: Any) -> dict[str, Any]:
    return {"identity": f"{kind}:{path}:{line}", "kind": kind, "name": "signal",
            "location": {"path": path, "start_line": line, "end_line": line},
            "payload": {"language": language, **payload}}


def _signals(path: str, language: str) -> list[dict[str, Any]]:
    return [_signal(path, 2, language, category="ingress", surface="untrusted_input"),
            _signal(path, 5, language, category="public_api", surface="exported_api"),
            _signal(path, 8, language, "priority_item", features={"ingress": 1, "public_api": 1})]


@pytest.mark.parametrize(("path", "language", "signal_language"), [
    ("src/store.cpp", "cpp", "cpp"), ("src/store.c", "c", "c"),
    # The row names neither a language nor a known extension; the function it lies in does.
    ("src/store.inl", "cpp", "")])
def test_reading_a_file_or_being_declared_in_a_header_is_no_native_route(path, language, signal_language) -> None:
    names = ("load_settings", "store_version", "read_line", "answer")
    route = _signal(path, 11, signal_language, "entrypoint_inventory", route="/answer")
    inputs = {"symbol_declarations": _symbols(*names, path=path, language=language),
              "route_entrypoints": [*_signals(path, signal_language), route]}

    assert _sources(synthesize_alternate_cpg(**inputs)) == {"answer": ["framework_route"]}
    cpg = synthesize_alternate_cpg(**inputs, uncompiled_files={path})
    assert _sources(cpg) == {}
    assert sum("alternate_cpg_entry_functions_not_compiled: 1 " in gap for gap in cpg["gaps"]) == 1


@pytest.mark.parametrize(("path", "language"), [
    ("app/shop.py", "python"), ("src/shop.js", "javascript"), ("shop.go", "go"), ("Shop.cs", "csharp"),
    ("src/Shop.java", "java"), ("shop.php", "php")])
def test_the_same_signals_still_make_entry_points_in_other_languages(path: str, language: str) -> None:
    names = ("load", "version", "read")
    cpg = synthesize_alternate_cpg(symbol_declarations=_symbols(*names, path=path, language=language),
                                   route_entrypoints=_signals(path, language), uncompiled_files={path})
    assert _sources(cpg) == {name: ["framework_route"] for name in names}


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


INBOX = """\
void Inbox::Deliver(const Letter& letter) {
    store(letter);
}
void Inbox::Discard(const Letter& letter) {
    drop(letter);
}
void ReadSettings(const char* name) {
    parse(name);
}
struct Outbox : Box {
    void Accept(const Letter& letter) { store(letter); }
    void Serialize(Archive& archive);
};
void Outbox::Serialize(Archive& archive) {
    archive.read();
}
"""


def _declared(*entries: dict[str, Any], files: dict[str, str], **options: Any) -> dict[str, Any]:
    """The graph for ``INBOX`` in each file, whose functions are at the lines that the text has them."""
    # As in most C++ graphs only the function in the class body has a full name.
    functions = (("Deliver", 1, 3), ("Discard", 4, 6), ("ReadSettings", 7, 9), ("Outbox::Accept", 11, 11),
                 ("Serialize", 14, 16))
    symbols = [{**row, "location": {"path": path, "start_line": start, "end_line": end}}
               for path in files for name, start, end in functions
               for row in _symbols(name, path=path, language="cpp")]
    return synthesize_alternate_cpg(
        symbol_declarations=symbols, declared_entries=parse_declared_entry_points({"entries": list(entries)}).entries,
        read_declared_source=lambda path: files[path].encode(), **options)


def _marked(cpg: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {f"{node['path']}:{node['start_line']}": {key: node[key] for key in ("entrypoint_sources", "declared_entry_points")}
            for node in cpg["nodes"] if node["node_kind"] == "function" and node["is_entrypoint"]}


NO_PATH = "alternate_cpg_declared_entry_without_path"
NOT_ASSESSED = "listed entry point function(s) have no stored path to a sink: no path found, not assessed"


def test_a_listed_function_is_an_entry_point_that_says_who_sends_its_data_and_how_sure_that_is() -> None:
    path = "src/box/inbox.cpp"
    cpg = _declared(
        {"function": "Inbox::Deliver", "path": path, "parameter": "letter", "sender": "logged_in_user"},
        {"function": "ReadSettings", "path": path, "sender": "local_user"},
        {"function": "Outbox::Accept", "path": path, "parameter_type": "const Letter&", "sender": "server_only"},
        {"function": "Outbox::Serialize", "path": path, "parameter": -1, "certain": False}, files={path: INBOX})

    def record(position: int, line: int, sender: str, source: str, certain: bool = True, **more: Any) -> dict[str, Any]:
        return {"entrypoint_sources": [source], "declared_entry_points": [
            {"position": position, "path": path, "line": line, "sender": sender, "certain": certain, "source": source, **more}]}

    assert _marked(cpg) == {
        f"{path}:1": record(0, 1, "logged_in_user", "declared_entry_point", parameter="letter"),
        f"{path}:7": record(1, 7, "local_user", "declared_local_entry_point"),
        f"{path}:11": record(2, 11, "server_only", "declared_entry_point", parameter_type="const Letter&"),
        f"{path}:14": record(3, 14, "unknown", "declared_possible_entry_point", False, parameter=-1)}
    assert cpg["counts"]["declared_entry_functions"] == cpg["counts"]["entrypoints_linked"] == 4
    assert [gap for gap in cpg["gaps"] if "declared" in gap] == [
        f"{NO_PATH}: 4 of 4 {NOT_ASSESSED}: Deliver ({path}:1), ReadSettings ({path}:7), Accept ({path}:11), "
        f"Serialize ({path}:14)"]


def test_wildcards_mark_a_family_but_not_in_files_no_build_compiled() -> None:
    files = {path: INBOX for path in ("src/box/inbox.cpp", "src/box/old/inbox.cpp", "lib/inbox.cpp")}
    cpg = _declared({"function": "Inbox::D*", "path": "src/**/*.cpp"}, {"function": "Inbox::Deliver", "path": "src/box/old/inbox.cpp"},
                    files=files, uncompiled_files={"src/box/old/inbox.cpp"})

    assert set(_marked(cpg)) == {"src/box/inbox.cpp:1", "src/box/inbox.cpp:4"}
    assert [gap for gap in cpg["gaps"] if "not_compiled" in gap or "declared" in gap] == [
        "alternate_cpg_entry_functions_not_compiled: 2 function(s) with a program entry name, a route signal or a "
        "declared entry point in files no scope's build compiled are not entry points of this graph",
        f"{NO_PATH}: 2 of 2 {NOT_ASSESSED}: Deliver (src/box/inbox.cpp:1), Discard (src/box/inbox.cpp:4)"]


def test_each_entry_without_a_function_is_a_gap_that_names_its_place_in_the_list() -> None:
    path = "src/box/inbox.cpp"
    cpg = _declared({"function": "Inbox::Deliver", "path": path}, {"function": "Inbox::Deliver", "path": "src/gone.cpp"},
                    {"function": "Outbox::Deliver", "path": path},
                    {"function": "Inbox::Deliver", "path": path, "parameter_type": "const Parcel&"}, files={path: INBOX})

    assert set(_marked(cpg)) == {f"{path}:1"}
    prefix = "alternate_cpg_declared_entry_point_unresolved: declared_entry_points.entries"
    assert [gap for gap in cpg["gaps"] if "declared" in gap] == [
        f"{prefix}[1]: no file with functions in the graph has such a path",
        f"{prefix}[2]: the matching files have no such function definition",
        f"{prefix}[3]: the matching files have no such function definition",
        f"{NO_PATH}: 1 of 1 {NOT_ASSESSED}: Deliver ({path}:1)"]
