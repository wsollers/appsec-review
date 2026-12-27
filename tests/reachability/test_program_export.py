"""From the result tables of the CodeQL pack to a store, on small programs that are written out in each test."""
from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from appsec_review.config.declared_entry_points import parse_declared_entry_points
from appsec_review.reachability import Program
from appsec_review.reachability.export import load_export
from appsec_review.reachability.query import query
from appsec_review.reachability.outside import definition_file, export, mentions, pragma_exports, read_compile_list
from appsec_review.reachability.tables import build_export

HEADERS = {
    "functions.functions": "function_key,name,path,start_line,end_line,has_body,is_virtual,kind,in_source",
    "calls.calls": "caller_key,callee_key,kind,candidates,path,line,column,text",
    "pointer_calls.pointer_calls": "caller_key,callee_key,kind,candidates,path,line,column,text",
    "roots.roots": "function_key,kind,path,line",
    "gaps.gaps": "kind,path,line,detail",
    "gaps.files": "path,compiled,in_source",
    "inputs.inputs": "function_key,kind,api,output,path,line",
    "input_returned.input_returned": "function_key,output,kind,certain,path,line",
    "input_parameters.input_parameters": "function_key,parameter,kind,path,line",
    "shapes.shapes": "function_key,parameters,variadic,linkage",
    "shapes.unresolved": "caller_key,path,line,column,arguments,absent",
    "shapes.callbacks": "caller_key,callee_key,path,line",
    "shapes.exports": "path,line,text,function_key",
}
MAIN, RUN, PARSE, PLUGIN = "src/main.cpp:1:5:int main()", "src/main.cpp:9:6:void Server::Run()", \
    "src/parse.cpp:3:6:void parse(char*)", "src/parse.cpp:20:16:void plugin_init()"
SOURCE = {"src/main.cpp": "int main() {}\n", "src/parse.cpp": "void parse(char*) {}\n"}


def function(key, *, body=True, virtual=False):
    path, line, _, signature = key.split(":", 3)
    return [key, signature.split("(")[0].split()[-1], path, line, int(line) + 5, str(body).lower(), str(virtual).lower(), "function", "true"]


class Case:
    """A source tree and the result tables of a database of it. ``tables`` replaces what every case has."""

    def __init__(self, folder: Path, source=None, *, unfinished=(), missing=(), **tables):
        self.folder, self.root, self.results = folder, folder / "source", folder / "results"
        source = SOURCE | (source or {})
        for path, text in source.items():
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_bytes(text if isinstance(text, bytes) else text.encode())
        rows = {"functions.functions": [function(key) for key in (MAIN, RUN, PARSE, PLUGIN)],
                "roots.roots": [[MAIN, "main", "src/main.cpp", 1]],
                "gaps.files": [[path, "true", "true"] for path in SOURCE],
                **{name.replace("__", "."): table for name, table in tables.items()}}
        self.results.mkdir()
        for name, header in HEADERS.items():
            query = name.partition(".")[0]
            if query in missing:
                continue
            with (self.results / f"{name}.csv").open("w", encoding="utf-8", newline="") as stream:
                csv.writer(stream).writerows([header.split(","), *rows.get(name, ())])
            (self.results / f"{query}.json").write_text(json.dumps({"exit_code": int(query in unfinished)}))

    def export(self, **options):
        self.output = self.folder / "export"
        return build_export(self.results, self.output, database_sha256="d" * 64, source_root=self.root, **options)

    def rows(self, table):
        return [json.loads(line) for line in (self.output / f"{table}.jsonl").read_text(encoding="utf-8").splitlines()]

    def gaps(self):
        """Kind, path, and what the gap is about: a name, or the signature of a function."""
        names = {row[0]: row[9] for row in self.rows("functions")}
        return {(kind, path, name or names.get(key, "")) for kind, path, _, name, key, _ in self.rows("gaps")}

    def load(self, **options):
        metrics = load_export(self.output, self.folder / "store", build="b", **options)
        with Program(self.folder / "store") as program:
            tables = {table: program.store.execute(f"SELECT * FROM {table}").fetchall() for table in ("unresolved", "roots", "gaps")}
        return metrics, tables


def call(caller, callee, kind="direct", line=2, column=3, text=""):
    return [caller, callee, kind, 1, "src/main.cpp", line, column, text]


def compile_commands(folder, *files):
    path = folder / "compile_commands.json"
    path.write_text(json.dumps([{"directory": "/workspace/build", "file": file, "command": "c++"} for file in files]))
    return path


def test_calls_without_a_target_keep_their_kind_and_argument_count(tmp_path):
    case = Case(tmp_path, calls__calls=[call(MAIN, RUN), call(MAIN, "", "unresolved_virtual", 7, text="run"),
                                        *(call(RUN, "", "unresolved_pointer", line, text="hook") for line in (10, 11, 12, 13, 14))],
                shapes__shapes=[[PARSE, 1, "false", ""], [PLUGIN, 2, "true", "extern_c"]],
                shapes__unresolved=[[RUN, "src/main.cpp", 10, 3, 2, ""], [RUN, "src/main.cpp", 11, 3, 1, "library_pointer"],
                                    [RUN, "src/main.cpp", 12, 3, 1, "template_without_instance"],
                                    # Two calls of one macro: neither count is sure, and one of them does exist.
                                    [RUN, "src/main.cpp", 13, 3, 1, ""], [RUN, "src/main.cpp", 13, 3, 2, "library_pointer"]])
    manifest = case.export()
    assert manifest["left_out"] == {"unresolved_calls_in_templates_without_instance": 1, "unresolved_calls_to_library_pointers": 1}
    assert [(row[2], row[4], row[6]) for row in case.rows("calls") if not row[1]] == [
        ("unresolved_virtual", 7, -1), ("unresolved_pointer", 10, 2), ("unresolved_pointer", 13, -1), ("unresolved_pointer", 14, -1)]
    assert [row[7:9] for row in case.rows("functions")] == [[-1, False], [-1, False], [1, False], [2, True]]
    metrics, tables = case.load()
    assert metrics["edges"] == {"direct_call": 1}
    assert sorted(row[-2:] for row in tables["unresolved"]) == [("pointer", -1), ("pointer", -1), ("pointer", 2), ("virtual", -1)]


def test_a_file_outside_the_build_blocks_nothing(tmp_path):
    source = {"src/tests/parse_test.cpp": "void t() { parse(0); }\n", "src/android/run.cpp": "Run();\n", "src/old.h": "parse(0);\n"}
    case = Case(tmp_path, source)
    commands = compile_commands(tmp_path, "/workspace/src/main.cpp", "../src/parse.cpp", "/workspace/build/CMakeFiles/pch/cmake_pch.hxx.cxx")
    manifest = case.export(compile_lists=[commands])
    assert manifest["compile_list"] == {"files": 2, "missing": (), "unlisted": ()}
    assert case.gaps() == {("source_file_not_compiled", path, "") for path in source}
    assert manifest["source_files"]["files_not_in_this_build"] == 3
    assert manifest["warnings"] == []


@pytest.mark.parametrize("windows", [False, True])
def test_a_text_list_names_files_as_the_database_does(tmp_path, windows):
    listed = tmp_path / "files.txt"
    listed.write_text("SRC\\Main.cpp\nsrc/parse.cpp\n" if windows else "src/main.cpp\nsrc/parse.cpp\n", encoding="utf-16")
    manifest = Case(tmp_path).export(compile_lists=[listed], windows_paths=windows)
    assert manifest["compile_list"] == {"files": 2, "missing": (), "unlisted": ()}


def test_a_listed_file_that_the_database_lacks_keeps_what_it_and_the_headers_name(tmp_path):
    case = Case(tmp_path, {"src/net.cpp": "\nvoid f() { parse(0); }\n", "src/inline.h": "inline void g() { s->Run(); }\n",
                           "src/tests/t.cpp": "plugin_init();\n"})
    commands = compile_commands(tmp_path, *(f"/workspace/src/{name}.cpp" for name in ("main", "parse", "net", "generated")))
    manifest = case.export(compile_lists=[commands])
    assert manifest["compile_list"] == {"files": 4, "missing": ("src/generated.cpp", "src/net.cpp"), "unlisted": ()}
    assert [warning.split()[0] for warning in manifest["warnings"]] == ["2"]
    assert case.gaps() == {
        ("callers_not_recorded", "src/net.cpp", ""), ("callers_not_recorded", "src/net.cpp", "parse"),
        ("callers_not_recorded", "src/inline.h", ""), ("callers_not_recorded", "src/inline.h", "Run"),
        ("caller_files_missing", "src/generated.cpp", ""), ("source_file_not_compiled", "src/tests/t.cpp", "")}
    assert next(row[5] for row in case.rows("gaps") if row[3] == "parse") == 2


def test_a_compile_list_that_is_not_the_whole_build_rules_no_file_out(tmp_path):
    case = Case(tmp_path, {"src/tests/t.cpp": "plugin_init();\n", "src/Service.java": "parse();\n"})
    manifest = case.export(compile_lists=[compile_commands(tmp_path, "/workspace/src/main.cpp")])
    assert manifest["compile_list"] == {"files": 1, "missing": (), "unlisted": ("src/parse.cpp",)}
    assert [warning.split()[0] for warning in manifest["warnings"]] == ["1"]
    assert case.gaps() == {("callers_not_recorded", "src/tests/t.cpp", ""), ("callers_not_recorded", "src/tests/t.cpp", "plugin_init"),
                           ("source_file_not_compiled", "src/Service.java", "")}


def test_without_a_compile_list_every_missing_file_may_be_part_of_the_build(tmp_path):
    case = Case(tmp_path, {"src/net.cpp": "// Run\nvoid f() { main(); parse(0); }\n"})
    assert "no compile list" in case.export()["warnings"][0]
    assert case.gaps() == {("callers_not_recorded", "src/net.cpp", ""), ("callers_not_recorded", "src/net.cpp", "parse")}


def test_a_compile_list_of_another_program_is_refused(tmp_path):
    with pytest.raises(ValueError, match="no file of the compile list"):
        Case(tmp_path).export(compile_lists=[compile_commands(tmp_path, "/workspace/other/app.cpp")])
    assert not (tmp_path / "export").exists()


def test_other_languages_reach_only_c_names_and_linker_names(tmp_path):
    # "Run" and "parse" are C++ names: the word alone can't be a call to them.
    case = Case(tmp_path, {"src/lib.rs": "fn Run() { plugin_init(); parse(); }\n", "src/fast.asm": "call ?Run@Server@@QEAAXXZ\n",
                           "src/Service.java": "native void parse(); main(); plugin_init();\n"},
                shapes__shapes=[[PLUGIN, 0, "false", "extern_c"]])
    commands = compile_commands(tmp_path, "/workspace/src/main.cpp", "/workspace/src/parse.cpp")
    manifest = case.export(compile_lists=[commands])
    assert case.gaps() == {
        ("callers_not_recorded", "src/lib.rs", ""), ("callers_not_recorded", "src/lib.rs", "void plugin_init()"),
        ("callers_not_recorded", "src/fast.asm", ""), ("callers_not_recorded", "src/fast.asm", "Run"),
        ("callers_not_recorded", "", "void plugin_init()"), ("source_file_not_compiled", "src/Service.java", "")}
    assert manifest["source_files"]["functions_with_c_linkage"] == 1


def test_linked_code_may_call_a_c_function_that_only_unused_code_calls(tmp_path):
    case = Case(tmp_path, calls__calls=[call(RUN, PLUGIN), call(RUN, PARSE)],
                shapes__shapes=[[MAIN, 0, "false", "c"], [PLUGIN, 0, "false", "extern_c"]])
    case.export(compile_lists=[compile_commands(tmp_path, "/workspace/src/main.cpp", "/workspace/src/parse.cpp")])
    assert case.gaps() == {("callers_not_recorded", "", "void plugin_init()")}
    case.load()
    query([tmp_path / "store"], [{"item": "c", "path": "src/parse.cpp", "line": 20}, {"item": "c++", "path": "src/parse.cpp", "line": 3}],
          tmp_path / "answers")
    assert {row["item"]: row["result"] for row in map(json.loads, (tmp_path / "answers").read_text().splitlines())} == {
        "c": "unknown", "c++": "not_reachable"}


def test_a_compile_error_names_the_file_and_what_its_text_names(tmp_path):
    case = Case(tmp_path, {"src/main.cpp": "int main() {\n  parse(0); }\n"}, gaps__gaps=[
        ["compile_error", "src/main.cpp", 4, "unknown type"], ["compile_error", "/usr/include/x.h", 4, "bad"],
        ["compile_time_call", "src/parse.cpp", 4, "f"]])
    manifest = case.export()
    assert case.gaps() == {("callers_not_recorded", "src/main.cpp", ""), ("callers_not_recorded", "src/main.cpp", "parse")}
    assert manifest["left_out"] == {"compile_error_outside_the_source": 1, "compile_time_calls": 1}
    _, tables = case.load()
    assert len(tables["gaps"]) == 2


@pytest.mark.parametrize(("entry", "pragma"), [("plugin_init @3 NONAME", ""), ("start = plugin_init", ""), ("", "/EXPORT:plugin_init"),
                                               ("", '"/EXPORT:start=plugin_init,PRIVATE"')])
def test_exports_that_only_the_linker_knows_are_roots(tmp_path, entry, pragma):
    case = Case(tmp_path, {"src/plugin.def": f"LIBRARY plugin\nEXPORTS\n  {entry} ; why\n  table DATA\nSECTIONS\n  parse\n"},
                shapes__shapes=[[PLUGIN, 0, "false", "extern_c"]],
                shapes__exports=[["src/parse.cpp", 19, f"comment(linker, {pragma})", ""]] if pragma else [])
    manifest = case.export(windows_paths=True)
    assert [row[1:] for row in case.rows("roots")] == [
        ["main", "src/main.cpp", 1], ["export", "src/parse.cpp", 19] if pragma else ["export", "src/plugin.def", 3]]
    assert manifest["left_out"] == {"exports_of_data_or_operators": 1}
    assert ("callers_not_recorded", "", "void plugin_init()") not in case.gaps()
    assert manifest["compile_list"] is None
    _, tables = case.load()
    assert "export" in {row[1] for row in tables["roots"]}


def test_a_definition_file_means_nothing_on_other_platforms(tmp_path):
    case = Case(tmp_path, {"src/plugin.def": "EXPORTS\nplugin_init\n"})
    assert case.export()["left_out"] == {"definition_files_of_other_platforms": 1}
    assert [row[1] for row in case.rows("roots")] == ["main"]


def test_a_pragma_inside_the_function_exports_that_function(tmp_path):
    case = Case(tmp_path, shapes__exports=[["src/parse.cpp", 21, "comment(linker, \"/EXPORT:\" __FUNCTION__)", PLUGIN]])
    case.export()
    assert case.rows("roots")[1][1:] == ["export", "src/parse.cpp", 21]


def test_a_library_may_call_an_override_through_its_base_class(tmp_path):
    made, unmade = "src/w.h:4:8:void Window::paint()", "src/w.h:9:8:void Plugin::load()"
    case = Case(tmp_path, functions__functions=[function(MAIN), *(function(key, virtual=True) for key in (made, unmade))],
                shapes__callbacks=[[MAIN, made, "src/w.h", 4], ["", unmade, "src/w.h", 9]])
    case.export(compile_lists=[compile_commands(tmp_path, "/workspace/src/main.cpp")])
    assert [row[2:5] for row in case.rows("calls")] == [["callback", "src/w.h", 4]]
    assert case.gaps() == {("callers_not_recorded", "", "void Plugin::load()")}
    assert case.load()[0]["edges"] == {"callback": 1}


def test_results_without_the_newer_query_still_load_and_say_what_that_means(tmp_path):
    case = Case(tmp_path, {"src/fast.asm": "call _plugin_init\ncall _ZN6Server3RunEv\n"}, missing=["shapes"],
                unfinished=["input_returned"], calls__calls=[call(MAIN, "", "unresolved", 7, text="run")])
    manifest = case.export(compile_lists=[compile_commands(tmp_path, "/workspace/src/main.cpp", "/workspace/src/parse.cpp")])
    assert [warning.split(":")[0] for warning in manifest["warnings"]] == ["input_returned is partial", "shapes is missing"]
    assert manifest["complete"] is False        # it would have named the functions that only a library calls
    assert {name for _, _, name in case.gaps()} == {"", "Run", "plugin_init"}      # linkage isn't known, so every word counts
    _, tables = case.load()
    assert [row[-2:] for row in tables["unresolved"]] == [(None, -1)]


def test_a_partial_answer_about_linkage_and_callbacks_rules_nothing_out(tmp_path):
    case = Case(tmp_path, shapes__shapes=[[PLUGIN, 0, "false", "extern_c"]], unfinished=["shapes"])
    assert case.export()["complete"] is False
    assert Case(tmp_path / "finished").export()["complete"] is True


def test_the_operators_list_becomes_roots_and_reports_what_it_did_not_find(tmp_path):
    case = Case(tmp_path)
    case.export()
    entries = parse_declared_entry_points({"entries": [
        {"path": "src/parse.cpp", "function": "parse", "parameter_type": "char*"},
        {"path": "src/gone.cpp", "function": "handle"}]}).entries
    metrics, tables = case.load(declared=entries)
    assert sorted(row[1] for row in tables["roots"]) == ["main", "untrusted_input"]
    assert [(row["path"], row["reason"]) for row in metrics["declared_problems"]] == [("src/gone.cpp", "file_not_in_build")]


def test_only_real_code_mentions_a_function(tmp_path):
    path = tmp_path / "x.cpp"
    path.write_text("// parse\n/* run\n stop */ call(); u = \"http://host\"; open();\nR\"(// not a comment)\"; send(1'000'000); // tail\n")
    words, linker_names = mentions(path)
    assert {"parse", "run", "stop", "tail"}.isdisjoint(words)
    assert (words["call"], words["open"], words["send"]) == (3, 3, 4)
    assert linker_names == {}


@pytest.mark.parametrize(("entry", "names", "scope"), [
    ("?Run@Server@net@@QEAAXXZ", ("Run",), ("net", "Server")), ("??1Server@net@@QEAA@XZ", ("~Server",), ("net", "Server")),
    ("_Handler@8", ("_Handler", "Handler"), None), ("_ZN3net6Server3RunEv", ("Run", "~Run"), None), ("start=other.start", None, None),
    ("table DATA", None, None)])
def test_an_export_entry_names_a_function(entry, names, scope):
    found = export(entry, "x.def", 1)
    assert (found and (found.names, found.scope)) == (names and (names, scope))


def test_reading_lists(tmp_path):
    definition = tmp_path / "x.def"
    definition.write_text("EXPORTS first\n second = inner @2 ; note\nSTACKSIZE 10\n third\n")
    assert definition_file(definition) == [("first", 1), ("second=inner @2", 2)]
    assert pragma_exports('comment(linker, "/EXPORT:a=b,@1 /export:c")') == ["a=b @1", "c"]
    commands = tmp_path / "c.json"
    commands.write_text(json.dumps([{"directory": "C:/b", "file": "x.cpp"}, {"directory": "C:/b", "file": "D:\\s\\y.cpp"}]))
    assert read_compile_list(commands) == ["C:/b/x.cpp", "D:\\s\\y.cpp"]
