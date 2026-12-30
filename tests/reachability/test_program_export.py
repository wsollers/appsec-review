"""From the result tables of the CodeQL pack to a store, on small programs that are written out in each test."""
from __future__ import annotations

from contextlib import closing
import csv
import json
from pathlib import Path
import re
import sqlite3
import zipfile

import pytest

from appsec_review.config.declared_entry_points import parse_declared_entry_points
from appsec_review.reachability import Program, StoreError
from appsec_review.reachability.__main__ import main
from appsec_review.reachability.evidence import SCHEMA
from appsec_review.reachability.export import COLUMNS, load_export
from appsec_review.reachability.query import query, view_of
from appsec_review.reachability.outside import definition_file, export, mentions, pragma_exports, read_compile_list
from appsec_review.reachability.sweep import sweep
from appsec_review.reachability.tables import build_export
from appsec_review.reachability.totals import unknown_by_reason
from appsec_review.reachability.unknowns import unknowns

HEADERS = {
    "functions.functions": "function_key,name,path,start_line,end_line,has_body,is_virtual,kind,in_source,signature",
    "functions.same_function": "declaration_key,function_key",
    "calls.calls": "caller_key,callee_key,kind,candidates,path,line,column,text",
    "pointer_calls.pointer_calls": "caller_key,callee_key,kind,candidates,path,line,column,text",
    "roots.roots": "function_key,kind,path,line",
    "gaps.gaps": "kind,path,line,detail",
    "gaps.files": "path,compiled,in_source",
    "gaps.faulty_classes": "function_key,path,line",
    "inputs.inputs": "function_key,kind,api,output,path,line",
    "input_returned.input_returned": "function_key,output,kind,certain,path,line",
    "input_parameters.input_parameters": "function_key,parameter,kind,path,line",
    "shapes.shapes": "function_key,parameters,variadic,linkage",
    "shapes.unresolved": "caller_key,path,line,column,arguments,absent",
    "shapes.callbacks": "caller_key,callee_key,path,line",
    "shapes.exports": "path,line,text,function_key",
}
DAMAGE = {        # what compile errors can have cost
    "gaps.damage": "kind,path,region,first,column,last,lost_first,lost_last,detail,compiled",
    "gaps.named_types": "name,class_name,path,line,scope,needs",
    "gaps.class_parts": "class_name,part,kind",
    "gaps.class_functions": "class_name,function_key,token",
    "gaps.default_calls": "name,function_key,called_key",
    "gaps.command_macros": "text",
    "gaps.place_classes": "path,first,column,class_name,kind",
    "gaps.result_types": "function_key,class_name",
    "gaps.parameter_types": "function_key,class_name",
    "gaps.template_heads": "class_name,path,line",
    "gaps.namespaces": "path,name,kind",
}
HEADER_SETS = {   # which headers belong to the program
    "gaps.includes": "path,included",
    "gaps.declared_in": "function_key,path",
    "gaps.linkages": "function_key,kind",
    "gaps.class_declarations": "class_name,path",
    "gaps.member_definitions": "path,source",
    "gaps.undefined": "path,signature",
}
MAIN, RUN, PARSE, PLUGIN = "k2|src/main.cpp:1:5:main()", "k2|src/main.cpp:9:6:Server::Run()", \
    "k2|src/parse.cpp:3:6:parse(char*)", "k2|src/parse.cpp:20:16:plugin_init()"
SOURCE = {"src/main.cpp": "int main() {}\n", "src/parse.cpp": "void parse(char*) {}\n"}


def function(key, *, body=True, virtual=False, lines=6, kind="function"):
    path, line, _, signature = key.removeprefix("k2|").split(":", 3)
    return [key, signature.split("(")[0], path, line, int(line) + lines - 1, str(body).lower(), str(virtual).lower(), kind, "true",
            signature]


class Case:
    """A source tree and the result tables of a database of it. ``tables`` replaces what every case has."""

    def __init__(self, folder: Path, source=None, *, unfinished=(), missing=(), **tables):
        self.folder, self.root, self.results = folder, folder / "source", folder / "results"
        folder.mkdir(exist_ok=True)
        source = SOURCE | (source or {})
        for path, text in source.items():
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_bytes(text if isinstance(text, bytes) else text.encode())
        rows = {"functions.functions": [function(key) for key in (MAIN, RUN, PARSE, PLUGIN)],
                "calls.calls": [call(MAIN, MAIN)],      # every real program has calls
                "roots.roots": [[MAIN, "main", "src/main.cpp", 1]],
                "gaps.files": [[path, "true", "true"] for path in SOURCE],
                **{name.replace("__", "."): table for name, table in tables.items()}}
        self.results.mkdir()
        for name, header in (HEADERS | DAMAGE | HEADER_SETS).items():
            query = name.partition(".")[0]
            if query in missing or name in missing:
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

    def missing_facts(self):
        with Program(self.folder / "store") as program:
            return {row["fact"]: row["functions"] for row in unknowns(program, sweep(program)).summary()["missing_facts"]}

    def states(self, *places, evidence=dict, listed=(), **options):
        """Export, load and ask: result and reasons for each "file:line"."""
        sources = listed or [f"/workspace/{path}" for path in SOURCE]
        self.export(compile_lists=[compile_commands(self.folder, *sources)], **options)
        self.load(**evidence())
        query([self.folder / "store"], ({"item": place, "path": place.rpartition(":")[0], "line": int(place.rpartition(":")[2])}
                                        for place in places), self.folder / "answers")
        answers = map(json.loads, (self.folder / "answers").read_text(encoding="utf-8").splitlines())
        return {row["item"]: (row["result"], *row["reasons"]) for row in answers}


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


def test_a_virtual_call_with_one_target_is_certain_beside_another_call_on_its_line(tmp_path):
    case = Case(tmp_path, calls__calls=[call(MAIN, RUN, "virtual"), call(MAIN, PARSE, "virtual", column=20),
                                        *([*call(MAIN, callee, "virtual", line=9)[:3], 2, "src/main.cpp", 9, 3, ""] for callee in (PLUGIN, PARSE))])
    case.export()
    assert sorted(row[2] for row in case.rows("calls")) == ["virtual", "virtual", "virtual_single", "virtual_single"]
    metrics, _ = case.load()
    assert metrics["edges"] == {"virtual_call": 2, "virtual_call_single": 2}


SET, SET_BODY = "k2|Item::set(Mode)", "k2|src/item.cpp:4:12:Item::set(Mode const)"


def test_what_the_database_says_about_a_declaration_is_said_about_the_function_with_the_body(tmp_path):
    declared = [SET, "Item::set", "src/item.h", 2, 2, "false", "false", "function", "true", "Item::set(Mode)"]
    overload = [SET.replace("Mode", "int"), "Item::set", "src/item.h", 3, 3, "false", "false", "function", "true", "Item::set(int)"]
    case = Case(tmp_path, functions__functions=[function(MAIN), function(RUN), function(SET_BODY), declared, overload],
                functions__same_function=[[SET, SET_BODY]],
                shapes__shapes=[[SET_BODY, 1, "false", ""], [SET, 1, "false", ""]],
                shapes__exports=[["src/item.h", 2, "", SET]],
                calls__calls=[call(MAIN, SET), call(MAIN, overload[0], line=3)],
                pointer_calls__pointer_calls=[call(RUN, SET, "address_taken", 10)],
                gaps__gaps=[["code_without_function", "src/main.cpp", 5, SET]])
    manifest = case.export()
    assert manifest["left_out"]["declarations_of_functions_with_a_body"] == 1 and manifest["complete"]
    keys = {row[9]: row[0] for row in case.rows("functions")}
    assert set(keys) == {"main()", "Server::Run()", "Item::set(Mode const)", "Item::set(int)"}
    body = keys["Item::set(Mode const)"]
    assert {(row[2], row[4]) for row in case.rows("calls") if row[1] == body} == {("direct", 2), ("address_taken", 10)}
    assert [row[4] for row in case.rows("calls") if row[1] == keys["Item::set(int)"]] == [3]
    assert [row[:2] for row in case.rows("roots") if row[1] == "export"] == [[body, "export"]]
    assert ("callers_not_recorded", "src/main.cpp", "Item::set(Mode const)") in case.gaps()


def test_a_body_may_be_the_one_of_a_declaration_with_callers_that_was_not_joined(tmp_path):
    names = {"Box<int>::put(int)": 1, "Box<Mode>::put(Mode)": 1, "Box<int>::put(int, int)": 2, "Box<int>::take(int)": 1, "Bag::put(int)": 1,
             "Item::operator<<(int)": 1, "Item::operator()<int>(int)": 1, "Item::operator<(int)": 1, "lone(int)": 1, "handler(int)": 1}
    keys = {name: f"k2|src/box.cpp:{10 * at}:3:{name}" for at, name in enumerate(names, 1)}
    declared = {"Box<Kind>::put(Kind)": 1, "Item::operator<<(Kind)": 1, "Item::operator()<Kind>(Kind)": 1, "lone(Kind)": 1, "handler(Kind)": 1,
                "Bag::put(Kind, int)": 2}
    rows = [[f"k2|{name}", name.rpartition("(")[0], "src/box.h", 1, 1, "false", "false", "function", "true", name] for name in declared]
    called = [name for name in declared if not name.startswith(("lone", "handler"))]
    case = Case(tmp_path,
                functions__functions=[function(MAIN), *([key, name.rpartition("(")[0], *function(key)[2:]] for name, key in keys.items()), *rows],
                shapes__shapes=[[key, names[name], "false", ""] for name, key in keys.items()]
                + [[f"k2|{name}", number, "false", ""] for name, number in declared.items()],
                roots__roots=[[MAIN, "main", "src/main.cpp", 1], ["k2|handler(Kind)", "address_in_global_data", "src/main.cpp", 2]],
                calls__calls=[call(MAIN, f"k2|{name}") for name in called] + [call(MAIN, keys["Box<int>::put(int)"], line=8)],
                gaps__files=[[path, "true", "true"] for path in (*SOURCE, "src/box.cpp")])
    assert case.export()["source_files"]["functions_with_a_declaration_not_joined"] == 5
    assert case.gaps() == {("callers_not_recorded", "", name) for name in (
        "Box<int>::put(int)", "Box<Mode>::put(Mode)", "Item::operator<<(int)", "Item::operator()<int>(int)", "handler(int)")}
    case.load()
    assert case.missing_facts() == {"declaration_not_joined": 4}


# Two prebuilt libraries, headers of the program, and what the program has compiled.
LIB = "deps/net/include"
LIBRARY_CODE = {f"k2|{LIB}/{place}": kind for place, kind in {
    "conn.h:10:6:net::Conn::flush()": "function", "conn.h:20:6:net::hash(int)": "function",
    "conn.h:30:6:net::grow<int>(int)": "template_instance", "conn.h:40:6:net::fill<game::Item>(game::Item)": "template_instance",
    "detail/ring.h:10:6:net::Ring::push()": "function"}.items()}
OPEN = "k2|net::Conn::open()"


def declaration(key, path, *, virtual=False, line=1):
    name = key.removeprefix("k2|")
    return [key, name.rpartition("(")[0], path, line, line, "false", str(virtual).lower(), "function", "true", name]


def test_a_finished_query_without_a_row_that_every_program_has_rules_nothing_out(tmp_path):
    def answer(name, **tables):
        case = Case(tmp_path / name, **tables)
        states = case.states("src/parse.cpp:22")
        manifest = json.loads((case.output / "manifest.json").read_text())
        return states["src/parse.cpp:22"][0], manifest["complete"], [warning.split(" is empty")[0] for warning in manifest["warnings"]]

    assert answer("whole") == ("not_reachable", True, [])
    assert answer("calls", calls__calls=[]) == ("unknown", False, ["calls.calls"])
    with pytest.raises(ValueError, match="the database has no file of the compile list"):
        answer("files", gaps__files=[])
    assert answer("bodies", functions__functions=[function(key, body=False) for key in (MAIN, RUN, PARSE, PLUGIN)])[1:] == (
        False, ["functions.functions"])
    # Whether there is a place to start at is only known once the declared entry points are read as well.
    assert answer("roots", roots__roots=[])[0] == "unknown"


def test_a_store_without_a_place_to_start_at_says_so(tmp_path):
    case = Case(tmp_path, roots__roots=[])
    case.export(compile_lists=[compile_commands(tmp_path, *(f"/workspace/{path}" for path in SOURCE))])
    metrics = case.load()[0]
    assert "no function is known where the program starts" in metrics["warnings"][0]


def named(key, kind="function", **options):
    """A row whose name has the template arguments of its classes, as those of the queries do."""
    row = function(key, kind=kind, **options)
    return [row[0], re.sub(r"(?<!operator)<.*>$", "", row[9].partition(" in ")[0].partition("(")[0]), *row[2:]]


def library_case(tmp_path, *rows, calls=(), source=None, **tables):
    files = {path for key in LIBRARY_CODE for path in [key.removeprefix("k2|").split(":")[0]]} | {row[2] for row in rows}
    return Case(tmp_path, {path: "" for path in files - set(SOURCE) if not path.startswith("/")} | (source or {}), functions__functions=[
        function(MAIN), function(PARSE), named("k2|src/parse.cpp:40:3:game::Item::use()"),
        *(named(key, kind) for key, kind in LIBRARY_CODE.items()), *rows],
        gaps__files=[[path, "true", "true"] for path in SOURCE] + [[path, "false", "true"] for path in sorted(files - set(SOURCE))],
        **{"calls__calls": [call(MAIN, MAIN), *calls], "gaps__class_declarations": CLASSES, **tables})


CLASSES = [["game::Item", "src/parse.cpp"], ["net::Conn", f"{LIB}/conn.h"], ["Both", "src/parse.cpp"], ["Both", "src/shared/a.h"]]
PLACES = [f"{LIB}/conn.h:{line}" for line in (12, 22, 32, 42)] + [f"{LIB}/detail/ring.h:12"]
LIBRARY_GAP = ("unknown", "callers_not_recorded")


def test_a_library_may_call_what_has_its_body_in_a_header_of_the_library(tmp_path):
    case = library_case(tmp_path, declaration(OPEN, f"{LIB}/conn.h"), calls=[call(MAIN, OPEN)])
    # The library can't have the instance for a class of the program. It can have another one of the same lines.
    assert case.states(*PLACES, "src/parse.cpp:3") == {**dict.fromkeys(PLACES, LIBRARY_GAP), "src/parse.cpp:3": ("not_reachable",)}
    assert {name for kind, _, name in case.gaps() if kind == "callers_not_recorded"} == {
        "net::Conn::flush()", "net::hash(int)", "net::grow<int>(int)", "net::Ring::push()", "net::grow", "net::fill"}
    assert case.missing_facts() == {"library_calls_its_inline_function": 4}
    counts = json.loads((case.output / "manifest.json").read_text())["source_files"]
    assert [counts[name] for name in ("functions_of_libraries_without_code", "headers_of_these_libraries", "functions_that_these_libraries_may_call",
                                      "templates_that_these_libraries_may_use")] == [1, 2, 4, 2]


@pytest.mark.parametrize(("callee", "virtual", "kind", "candidates"), [
    (None, False, "direct", 1),                                             # only declared
    ("net::Conn::open()", True, "virtual", 2),                              # may be another function
    ("net::Conn::open()", True, "address_taken", 1),                        # of an interface
    ("net::Conn::~Conn()", False, "destructor", 1),                         # these may be defaulted
    ("net::Conn::Conn(const net::Conn &)", False, "constructor", 1), ("net::Conn::Conn()", False, "constructor", 1),
    ("net::Conn::operator=(net::Conn &&)", False, "direct", 1), ("net::Conn::operator==(const net::Conn &)", False, "direct", 1)])
def test_a_declaration_that_needs_no_code_shows_no_library(tmp_path, callee, virtual, kind, candidates):
    key = f"k2|{callee or 'net::Conn::open()'}"
    calls = [[*call(MAIN, key, kind)[:3], candidates, "src/main.cpp", 2, 3, ""]] if callee else []
    case = library_case(tmp_path, declaration(key, f"{LIB}/conn.h", virtual=virtual), calls=calls)
    assert set(case.states(*PLACES).values()) == {("not_reachable",)}


@pytest.mark.parametrize(("callee", "virtual", "kind"), [
    ("net::Conn::open()", False, "address_taken"), ("net::Conn::open()", True, "virtual"), ("net::Conn::Conn(int)", False, "constructor"),
    ("net::Conn::operator std::string()", False, "direct"), ("net::start()", False, "direct")])
def test_a_function_that_the_program_needs_the_code_of_shows_a_library(tmp_path, callee, virtual, kind):
    key = f"k2|{callee}"
    case = library_case(tmp_path, declaration(key, f"{LIB}/conn.h", virtual=virtual), calls=[call(MAIN, key, kind)])
    assert set(case.states(*PLACES).values()) == {LIBRARY_GAP}


@pytest.mark.parametrize("use", ["at the place of an error", "without its name", "in a file with errors", "in a missing file", "in a linked file"])
def test_code_that_the_database_does_not_have_can_be_what_uses_the_library(tmp_path, use):
    """Such code only shows that the library is there. A name that it doesn't have shows nothing."""
    text = "void main() {\n  shared.open(bad); }\n"
    lost = {"gaps__damage": [["expression", "src/main.cpp", "function", 1, 5, 2, 2, 2, "", "src/main.cpp"]]}
    cases = {"at the place of an error": ({"src/main.cpp": text}, lost),
             "without its name": ({"src/main.cpp": text.replace(".open", "")}, {
                 **lost, "gaps__named_types": [["shared", "net::Conn", "", 0, "", ""]], "gaps__class_functions": [["net::Conn", OPEN, ""]]}),
             "in a file with errors": ({"src/main.cpp": text}, {"gaps__gaps": [["compile_error", "src/main.cpp", 2, "bad"]]}),
             "in a missing file": ({"src/more.cpp": text}, {}), "in a linked file": ({"src/fast.asm": "call ?open@Conn@net@@QEAAXXZ\n"}, {})}

    def states(folder, change=lambda text: text):
        source, tables = cases[use]
        key = OPEN if use != "without its name" else "k2|net::Conn::Conn(int)"
        tables = {name: [[key if value == OPEN else value for value in row] for row in rows] for name, rows in tables.items()}
        case = library_case(folder, declaration(key, f"{LIB}/conn.h"), source={path: change(text) for path, text in source.items()}, **tables)
        listed = [f"/workspace/{path}" for path in {**SOURCE, **source} if path.endswith(".cpp")]
        return case.states(*PLACES, listed=listed)

    assert set(states(tmp_path / "used").values()) == {LIBRARY_GAP}
    other = states(tmp_path / "unused", lambda text: text.replace("open", "close").replace("shared", "other"))
    assert set(other.values()) == {("not_reachable",)}


def test_a_declaration_whose_body_the_program_has_shows_no_library(tmp_path):
    joined, unjoined, other = OPEN, "k2|net::Conn::send(int)", "k2|net::Conn::send(int, int)"
    bodies = [named("k2|src/parse.cpp:50:3:net::Conn::open()"), named("k2|src/parse.cpp:60:3:net::Conn::send(int)")]
    case = library_case(tmp_path, *(declaration(key, f"{LIB}/conn.h") for key in (joined, unjoined, other)), *bodies,
                        functions__same_function=[[joined, bodies[0][0]]],
                        shapes__shapes=[[unjoined, 1, "false", ""], [bodies[1][0], 1, "false", ""], [other, 2, "false", ""]],
                        calls=[call(MAIN, joined), call(MAIN, unjoined)])
    assert set(case.states(*PLACES).values()) == {("not_reachable",)}


def test_a_library_does_not_reach_a_header_with_a_class_that_the_program_has_the_code_of(tmp_path):
    """A header that needs a library makes compiled files beside it no proof for the other headers there."""
    lent = declaration("k2|Pad::poll()", "src/pad.h")
    inside, member, other = "k2|src/pad.h:10:3:Pad::clear()", "k2|src/pad_impl.h:10:3:Pad::sum()", "k2|src/other.h:10:3:Other::run()"
    space, neighbour = declaration("k2|util::poll()", "src/util.h"), "k2|src/more.h:10:3:util::more()"
    made = [named("k2|src/pad.h:5:3:Pad::Pad(int)"), *map(named, (inside, member, other, neighbour))]
    case = library_case(tmp_path, lent, space, *made, calls=[call(MAIN, lent[0]), call(MAIN, space[0])],
                        gaps__member_definitions=[["src/other.h", "src/parse.cpp"], ["src/pad_impl.h", "src/parse.cpp"], ["src/more.h", "src/x.h"]])
    assert case.states("src/pad.h:12", "src/pad_impl.h:12", "src/other.h:12", "src/more.h:12", PLACES[0]) == {
        "src/pad.h:12": LIBRARY_GAP, "src/pad_impl.h:12": LIBRARY_GAP, "src/other.h:12": ("not_reachable",), "src/more.h:12": LIBRARY_GAP,
        PLACES[0]: LIBRARY_GAP}


def test_a_header_that_compiled_code_outside_the_source_lies_beside_belongs_to_the_program(tmp_path):
    outside, beside = "k2|/sdk/kit/a/x.h:10:3:kit::x()", "k2|/sdk/kit/b/y.h:10:3:kit::y()"
    lent = declaration("k2|kit::go()", "/sdk/kit/b/go.h")
    case = library_case(tmp_path, lent, named(outside), named(beside), calls=[call(MAIN, lent[0])])
    with (case.results / "gaps.files.csv").open("a") as stream:
        stream.write("/sdk/kit/a/x.cc,true,false\n")
    assert case.states("/sdk/kit/a/x.h:12", "/sdk/kit/b/y.h:12") == {
        "/sdk/kit/a/x.h:12": ("not_reachable",), "/sdk/kit/b/y.h:12": LIBRARY_GAP}


def test_a_library_can_have_every_header_that_nothing_shows_to_be_the_programs(tmp_path):
    """The library was compiled with a header that only it uses, or that the program uses too."""
    only, compiled, own, defined, unproved = (f"k2|{path}:10:3:{name}::run()" for path, name in (
        ("deps/json/json.h", "json"), ("deps/zlib/inflate.h", "zlib"), ("src/own.h", "own"), ("include/app/item.h", "Item"),
        ("include/app/pure.h", "pure")))
    rows = [*map(named, (only, compiled, own, defined, unproved))]
    tables = {"gaps__member_definitions": [["include/app/item.h", "src/parse.cpp"], ["include/app/pure.h", "src/not_compiled.cpp"]]}
    places = [f"{key[3:].split(':')[0]}:12" for key in (only, compiled, own, defined, unproved)]
    for library in (True, False):
        case = library_case(tmp_path / str(library), declaration(OPEN, f"{LIB}/conn.h"), *rows, calls=[call(MAIN, OPEN)] * library, **tables)
        with (case.results / "gaps.files.csv").open("a") as stream:
            stream.write("deps/zlib/inflate.c,true,true\n")
        assert case.states(*places) == {place: LIBRARY_GAP if library and place in (places[0], places[4]) else ("not_reachable",) for place in places}


@pytest.mark.parametrize("how", ["joined", "listed", "not joined", "virtual"])
def test_a_library_may_call_what_the_program_writes_for_it(tmp_path, how):
    kit, own = "deps/kit/kit.h", "src/own.h"
    names = ("kit::App::on_data(char *)", "kit::filter(char *)", "own::run(char *)", "kit::App::other(char *, int)", "kit::hidden(char *)")
    keys = [f"k2|src/parse.cpp:{line}:3:{name}" for line, name in zip(range(50, 100, 10), names, strict=True)]
    # The program has the last one in a file of its own, and the library's is another function.
    declared = [declaration(f"k2|{name}", path, virtual=how == "virtual") for name, path in zip(names, (kit, kit, own, own, kit), strict=True)]
    tables = {"gaps__linkages": [[keys[4], "internal"]], "gaps__undefined": [[kit, name] for name in (*names[:2], names[4])] * (how == "not joined")}
    if how in ("joined", "listed"):
        tables |= {"functions__same_function": [[f"k2|{name}", key] for name, key in list(zip(names, keys, strict=True))[:4]]}
    if how == "listed":         # as declarations of the function with the body
        declared = [declared[4]]
        tables |= {"functions__same_function": [], "gaps__declared_in": [[keys[0], kit], [keys[1], own], [keys[1], kit], [keys[2], own]]}
    for library in (True, False):
        start = declaration("k2|kit::start()", kit)
        case = library_case(tmp_path / str(library), start, *map(named, keys), *declared, calls=[call(MAIN, start[0])] * library, **tables)
        places = [f"src/parse.cpp:{line}" for line in range(52, 100, 10)]
        found = case.states(*places)
        assert found == {place: LIBRARY_GAP if library and place in places[:2] else ("not_reachable",) for place in places}
        counts = json.loads((case.output / "manifest.json").read_text())["source_files"]
        assert counts["functions_written_for_these_libraries"] == 2 * library
        assert case.missing_facts().get("library_calls_a_function_of_the_program", 0) == 2 * library


def test_a_template_whose_body_the_database_has_is_not_written_for_a_library(tmp_path):
    """No code uses this member of the instance, so the instance has no body. The program has a namesake."""
    kit, own = "deps/kit/kit.h", "k2|src/parse.cpp:50:3:kit::Keep<char>::hold(int)"
    start, lone = declaration("k2|kit::start()", kit), declaration("k2|kit::Keep<long>::hold(int)", kit)
    lone[1], lone[7] = "kit::Keep<long>::hold", "template_instance"
    for undefined in (False, True):
        case = library_case(tmp_path / str(undefined), start, named(own, "template_instance"), lone, calls=[call(MAIN, start[0])],
                            gaps__undefined=[[kit, lone[9]]] * undefined)
        assert case.states("src/parse.cpp:52") == {"src/parse.cpp:52": LIBRARY_GAP if undefined else ("not_reachable",)}


@pytest.mark.parametrize(("declared", "written", "expected"), [
    ("kit::convert<T>(T)", "kit::convert<int>(int)", True), ("kit::Keep<T>::name()", "kit::Keep<int>::name()", True),
    ("kit::Keep<T>::operator()(T) const", "kit::Keep<int>::operator()(int) const", True),
    ("kit::Keep<T>::operator T()", "kit::Keep<int>::operator int()", True), ("kit::App::operator()<T>(T)", "kit::App::operator()<int>(int)", True),
    ("kit::App::operator()<T>(T)", "kit::App::operator()(int)", True), ("kit::App::operator T()", "kit::App::operator int()", True),
    ("kit::App::fill<T>(T)", "kit::App::fill(int)", False), ("kit::Keep<T>::operator<(T)", "kit::Keep<int>::operator<(int)", True),
    ("kit::Keep<T>::operator<(T)", "kit::Keep<int>::operator<<(int)", False), ("kit::convert<T>(T)", "kit::convert<game::Item>(game::Item)", False),
    ("kit::convert<T>(T)", "kit::other<int>(int)", False), ("kit::convert<T>(T)", "kit::convert(char *)", False)])
def test_a_library_may_call_the_body_that_the_program_writes_for_arguments_of_a_template(tmp_path, declared, written, expected):
    """The library's header only declares the template. ``functions`` has no row for a template with an instance."""
    kit, key = "deps/kit/kit.h", f"k2|src/parse.cpp:50:3:{written}"
    row = named(key, "template_instance" if written.startswith("kit::App::operator()(") or "<" in written.replace("()", "").partition("(")[0] else "function")
    row[1] = re.sub(r"(convert|other)<.*", r"\1", written[:written.rindex("(")])
    start = declaration("k2|kit::start()", kit)
    for library in (True, False):
        case = library_case(tmp_path / str(library), start, row, calls=[call(MAIN, start[0])] * library, gaps__undefined=[[kit, declared]])
        assert case.states("src/parse.cpp:52") == {"src/parse.cpp:52": LIBRARY_GAP if library and expected else ("not_reachable",)}


@pytest.mark.parametrize("proof", ["beside", "member"])
def test_a_header_with_a_function_that_nothing_has_the_body_of_is_not_provably_the_programs(tmp_path, proof):
    """No code uses that function. Another library is what shows that there is one."""
    path = "src/kit.h" if proof == "beside" else "include/kit.h"
    row, callback = named(f"k2|{path}:10:3:kit::helper()"), named("k2|src/parse.cpp:50:3:kit::on_error(char *)")
    for undefined in (True, False):
        case = library_case(tmp_path / str(undefined), declaration(OPEN, f"{LIB}/conn.h"), row, callback, calls=[call(MAIN, OPEN)],
                            gaps__member_definitions=[[path, "src/parse.cpp"]] * (proof == "member"), gaps__declared_in=[[callback[0], path]],
                            gaps__undefined=[[path, "kit::start()"]] * undefined)
        assert case.states(f"{path}:12", "src/parse.cpp:52") == dict.fromkeys(
            (f"{path}:12", "src/parse.cpp:52"), LIBRARY_GAP if undefined else ("not_reachable",))


@pytest.mark.parametrize("through", ["include", "source", "folder"])
def test_a_library_has_what_its_headers_include_also_beside_compiled_files(tmp_path, through):
    ring, conn, impl = f"{LIB}/detail/ring.h", f"{LIB}/conn.h", f"{LIB}/detail/conn_impl.cpp"
    includes = {"include": [[conn, f"{LIB}/mid.h"], [f"{LIB}/mid.h", ring]], "source": [[conn, impl], [impl, ring]],
                "folder": [["other/kit/deep/a.h", ring]]}[through]
    header = conn if through != "folder" else "other/kit/go.h"
    inside, part = named(f"k2|{impl}:10:3:net::Impl::go()"), named("k2|src/part.cpp:10:3:game::part()")
    case = library_case(tmp_path, declaration(OPEN, header), inside, part, calls=[call(MAIN, OPEN)],
                        gaps__includes=[*includes, ["src/main.cpp", "src/part.cpp"], ["src/part.cpp", "src/more.cpp"]],
                        gaps__member_definitions=[[ring, "src/parse.cpp"]])
    with (case.results / "gaps.files.csv").open("a") as stream:
        stream.write(f"{LIB}/detail/sample.cpp,true,true\n{LIB}/sample.cc,true,true\nother/kit/deep/a.h,false,true\n")
    # A source file that only headers include is a header. One that a source file includes is compiled as a part of that.
    assert case.states(f"{ring}:12", f"{impl}:12", "src/part.cpp:12") == {
        f"{ring}:12": LIBRARY_GAP, f"{impl}:12": LIBRARY_GAP if through == "source" else ("not_reachable",), "src/part.cpp:12": ("not_reachable",)}


def test_a_function_shows_its_library_although_another_one_looks_like_its_body(tmp_path):
    header, parse, other = f"{LIB}/conn.h", "k2|net::parse<int>(int)", f"k2|{LIB}/conn.h:50:3:net::parse<char>(char)"
    init, static, plain, own = "k2|init()", "k2|src/parse.cpp:50:3:init()", "k2|stop()", "k2|src/parse.cpp:60:3:stop()"
    hidden = "k2|net::hidden()"
    explicit = [*declaration(parse, header)[:7], "template_instance", "true", parse[3:]]
    cases = {
        "instance": ([explicit, named(other, "template_instance")], parse, {}, True),
        "static": ([declaration(init, header), named(static)], init, {"gaps__linkages": [[static, "internal"]]}, True),
        "of C": ([declaration(plain, header), named(own)], plain, {"gaps__linkages": [[plain, "c"]]}, True),
        "in several files": ([declaration(hidden, "src/a.cpp")], hidden, {"gaps__declared_in": [[hidden, "src/a.cpp"], [hidden, header]]}, True),
        "in a source file": ([declaration(hidden, "src/main.cpp")], hidden, {}, True),
        "other types": ([declaration("k2|init(net::Ctx *)", header), named("k2|src/parse.cpp:50:3:init(int)")], "k2|init(net::Ctx *)", {}, True),
        "same function": ([declaration(plain, header), named(own)], plain, {}, False),
        "same C function": ([declaration(plain, header), named(own)], plain,
                            {"gaps__linkages": [[plain, "c"]], "shapes__shapes": [[plain, 0, "false", ""], [own, 0, "false", "extern_c"]]}, False)}
    for name, (rows, used, tables, library) in cases.items():
        case = library_case(tmp_path / name, *rows, calls=[call(MAIN, used)], **tables)
        assert set(case.states(*PLACES).values()) == {LIBRARY_GAP if library else ("not_reachable",)}, name


@pytest.mark.parametrize(("text", "listed", "in_c", "defined"), [
    ("fast_sum PROC\n  ret\nfast_sum ENDP\n", True, True, True), (".globl fast_sum\nfast_sum:\n  ret\n", True, True, True),
    ("fast_sum PROC\n  ret\n", False, True, False), ("fast_sum PROC\n  ret\n", True, False, False),
    ("IFDEF AVX\nfast_sum PROC\n  ret\nENDIF\n", True, True, False), ("fast_sum PROC PRIVATE\n  ret\n", True, True, False),
    ("END_MARK EQU 1\nfast_sum PROC\n  ret\nfast_sum ENDP\nEND\n", True, True, True), ("END\nfast_sum PROC\n  ret\n", True, True, False),
    ("  .end\n.globl fast_sum\nfast_sum:\n  ret\n", True, True, False),
    (".weak fast_sum\n.globl fast_sum\nfast_sum:\n  ret\n", True, True, False),
    (".globl fast_sum\nfast_sum:\n  ret\n.weak other, fast_sum\n", True, True, False),
    ("global fast_sum:function weak\nfast_sum:\n  ret\n", True, True, False),
    (".weak other\n.globl fast_sum\nfast_sum:\n  ret\n", True, True, True),
    ("fast_sum:\n  ret\n", True, True, False), ("EXTERN fast_sum:PROC\n", True, True, False),
    ("/*\nfast_sum PROC\n*/\n", True, True, False), ("sum MACRO\nfast_sum PROC\n  ret\nENDM\n", True, True, False)])
def test_the_assembly_code_that_the_build_lists_is_no_library(tmp_path, text, listed, in_c, defined):
    key = "k2|fast_sum(int)"
    case = library_case(tmp_path, declaration(key, "include/app/fast.h"), calls=[call(MAIN, key)], source={"src/fast.asm": text},
                        gaps__linkages=[[key, "c"]] * in_c)
    files = [f"/workspace/{path}" for path in (*SOURCE, *["src/fast.asm"] * listed)]
    assert set(case.states(*PLACES, listed=files).values()) == {("not_reachable",) if defined else LIBRARY_GAP}


@pytest.mark.parametrize("name", HEADER_SETS)
def test_nothing_is_ruled_out_if_the_results_do_not_say_whose_headers_these_are(tmp_path, name):
    manifest = Case(tmp_path, missing=[name]).export()
    assert not manifest["complete"] and any(name in text and "gaps.ql" in text for text in manifest["warnings"])


@pytest.mark.parametrize(("argument", "of_program"), [
    ("game::Item", True), ("std::vector<game::Item *>", True), ("Local@src/parse.cpp:7:3:", True), ("Local@src/shared/a.h:7:3:", False),
    ("int game::Item::*", False), ("game::Unknown", False), ("net::Conn", False), ("Both", False), ("game::Item" + ", int" * 300, False)])
def test_an_instance_is_only_of_the_program_if_a_type_in_it_provably_is(tmp_path, argument, of_program):
    instance = f"k2|{LIB}/conn.h:60:6:net::keep<{argument}>()"
    case = library_case(tmp_path, declaration(OPEN, f"{LIB}/conn.h"), named(instance, "template_instance"), calls=[call(MAIN, OPEN)])
    assert case.states(f"{LIB}/conn.h:62") == {f"{LIB}/conn.h:62": LIBRARY_GAP}
    gaps = {row[4] for row in case.rows("gaps")}
    key = next(row[0] for row in case.rows("functions") if row[2] == f"{LIB}/conn.h" and row[3] == 60 and row[5])
    assert (key not in gaps) == of_program


@pytest.mark.parametrize(("name", "identity", "of_program"), [
    # CodeQL's names have no namespaces in template arguments. ``Item`` is another class, of the program.
    ("net::Keep<Item>::run", "net::Keep<Item>::run() in <net::Item>", False),
    ("net::Keep<Item>::run", "net::Keep<Item>::run() in <game::Item>", True),
    ("net::Keep<Item>::run", "net::Keep<Item>::run(game::Item) in <net::Item>", True),
    ("net::Keep<Item>::run::Local::go", "net::Keep<Item>::run::Local::go() in net::Keep<Item>::run<net::Item>()", False),
    ("net::Keep<Item>::run::Local::go", "net::Keep<Item>::run::Local::go() in net::Keep<Item>::run<game::Item>()", True),
    ("net::Keep<Item>::run", "Keep<Item>::run() in Item::other()", False)])
def test_only_the_spelled_out_arguments_say_whose_type_an_instance_has(tmp_path, name, identity, of_program):
    key = f"k2|{LIB}/conn.h:60:6:{identity}"
    row = [key, name, f"{LIB}/conn.h", 60, 65, "true", "false", "template_instance", "true", identity]
    case = library_case(tmp_path, declaration(OPEN, f"{LIB}/conn.h"), row, calls=[call(MAIN, OPEN)],
                        gaps__class_declarations=[*CLASSES, ["Item", "src/parse.cpp"], ["net::Item", f"{LIB}/conn.h"]])
    case.export()
    gaps = {row[4] for row in case.rows("gaps")}
    assert (next(row[0] for row in case.rows("functions") if row[3] == 60 and row[5]) not in gaps) == of_program


def test_a_start_of_the_program_needs_no_library_to_call_it_and_a_reachable_instance_stays_reachable(tmp_path):
    grow = next(key for key in LIBRARY_CODE if "grow" in key)
    flush = next(key for key in LIBRARY_CODE if "flush" in key)
    case = library_case(tmp_path, declaration(OPEN, f"{LIB}/conn.h"), calls=[call(MAIN, OPEN), call(MAIN, grow)],
                        roots__roots=[[MAIN, "main", "src/main.cpp", 1], [flush, "export", f"{LIB}/conn.h", 10]],
                        inputs__inputs=[[MAIN, "network", "recv", "", "src/main.cpp", 1]])
    assert case.states(PLACES[0], PLACES[2]) == {PLACES[0]: ("unknown", "input_path_not_shown"), PLACES[2]: ("reachable",)}
    assert ("callers_not_recorded", "", "net::Conn::flush()") not in case.gaps()


def test_only_complete_evidence_about_a_function_rules_out_that_its_library_calls_it(tmp_path):
    """The binary has all of ``flush`` and ``grow<int>``. It may have copies of ``hash`` that it doesn't tell."""
    def states(folder, **header):
        case = library_case(folder, declaration(OPEN, f"{LIB}/conn.h"), calls=[call(MAIN, OPEN)])

        def evidence():
            keys, sha, path = {row[9]: row[0] for row in case.rows("functions")}, "1" * 64, folder / "evidence.jsonl"
            rows = [{"schema": SCHEMA, "build": "b", "key_version": "k2", "database_sha256": "d" * 64, "tool": "reader", "tool_version": "1",
                     "binary": "bin/a", "binary_sha256": sha, "symbols_sha256": None, "open_calls_listed": True, **header},
                    *({"kind": "no_other_callers", "function": keys[name], "references": [], "inlined_at": copies, "without_key": 0,
                       "image_gaps": 0, "basis": "every reference"}
                      for name, copies in (("net::Conn::flush()", []), ("net::grow<int>(int)", []), ("net::hash(int)", None))),
                    {"kind": "end", "rows": 3}]
            path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
            return {"evidence": [path], "binaries": [sha]}

        found = case.states(*PLACES[:3], evidence=evidence)
        with Program(folder / "store") as program:
            return found, program.meta["evidence"]["gaps_kept"]

    # The library can still have an instance of ``grow`` that the program doesn't have.
    assert states(tmp_path / "all", shared_libraries=["lib/A"]) == ({
        PLACES[0]: ("not_reachable",), PLACES[1]: ("unknown", "caller_not_named_in_binary", "callers_not_recorded"),
        PLACES[2]: LIBRARY_GAP}, {"inlined_copies_unknown": 1})
    # A shared library without evidence can have calls and copies of its own.
    for number, header in enumerate(({}, {"shared_libraries": ["net.dll"]}, {"shared_libraries": ["a", "net.dll"]})):
        found, kept = states(tmp_path / str(number), **header)
        assert found[PLACES[0]] == LIBRARY_GAP and kept == {"shared_libraries_not_listed": 2, "inlined_copies_unknown": 1}


def test_an_ordinary_declaration_on_the_line_of_a_body_does_not_change_the_answer(tmp_path):
    one = "k2|src/parse.cpp:30:3:make<int>()"
    template = ["k2|make<T>()", "make", "src/parse.cpp", 30, 30, "false", "false", "template", "true", "make<T>()"]
    case = library_case(tmp_path, named(one, "template_instance", lines=1), template)
    assert case.states("src/parse.cpp:30") == {"src/parse.cpp:30": ("not_reachable",)}


def test_a_member_of_a_class_that_errors_may_have_cut_from_its_base_can_override_something(tmp_path):
    draw, size = "k2|src/shape.cpp:4:6:Shape::draw()", "k2|src/shape.cpp:14:6:Plain::size()"
    case = Case(tmp_path, {"src/shape.h": "struct Shape;"}, functions__functions=[function(MAIN), function(draw), function(size)],
                gaps__faulty_classes=[[draw, "src/shape.h", 2]], gaps__damage=[["error", "src/shape.h", "", 0, 0, 0, 2, 2, "", "src/main.cpp"]])
    assert case.states("src/shape.cpp:4", "src/shape.cpp:14") == {
        "src/shape.cpp:4": ("unknown", "callers_not_recorded"), "src/shape.cpp:14": ("not_reachable",)}
    assert case.missing_facts() == {"class_with_compile_errors": 1}
    (case.results / "gaps.faulty_classes.csv").unlink()
    case.output.rename(tmp_path / "first")
    manifest = case.export()
    assert not manifest["complete"] and any("faulty_classes is missing" in text for text in manifest["warnings"])


def test_nothing_is_ruled_out_if_the_results_do_not_say_which_functions_the_database_has_twice(tmp_path):
    case = Case(tmp_path)
    (case.results / "functions.same_function.csv").unlink()
    manifest = case.export()
    assert not manifest["complete"] and any("same_function is missing" in text for text in manifest["warnings"])


def test_a_function_with_a_body_has_its_column_and_its_name_with_all_template_arguments(tmp_path):
    get = "k2|src/a.h:4:12:get<std::pair<int, char>>(int) in Shop<long>"
    probe = function("k2|src/a.h:9:3:Probe::run()")
    probe[3] = 12                                       # the row is about another definition than the key
    case = Case(tmp_path, functions__functions=[
        function(MAIN), [get, "get", "src/a.h", 4, 5, "true", "false", "template_instance", "true", "Shop<...>::get<...>(int)"], probe,
        ["k2|get<std::pair<int, char>>(char)", "get", "src/a.h", 8, 8, "false", "false", "function", "true", "get<...>(char)"]])
    case.export()
    columns = [dict(zip(COLUMNS["functions"], row, strict=False)) for row in case.rows("functions")]
    assert [(row["signature"], row.get("column"), row.get("full_name")) for row in columns] == [
        ("main()", 5, "main()"), ("Shop<...>::get<...>(int)", 12, "get<std::pair<int, char>>(int) in Shop<long>"),
        ("Probe::run()", None, "Probe::run()"), ("get<...>(char)", None, None)]
    with_columns, _ = case.load()
    table = case.output / "functions.jsonl"             # an export from before these columns
    table.write_text("".join(json.dumps(row[:COLUMNS["functions"].index("column")]) + "\n" for row in case.rows("functions")))
    (tmp_path / "store").unlink()
    assert case.load()[0]["functions"] == with_columns["functions"]


def test_the_manifest_counts_the_calls_of_the_compiler_by_what_they_are_part_of(tmp_path):
    (tmp_path / "old").mkdir()
    assert Case(tmp_path / "old").export()["compile_time"] == {"left_out": None, "kept": None, "outside_functions": None}
    case = Case(tmp_path)
    (case.results / "calls.compile_time.csv").write_text(
        "context,kind,left_out,rows\nnoexcept_operator,direct,true,1237\nnoexcept_operator,constructor,true,6\n"
        "decltype,direct,true,143\nif_constexpr,direct,false,681\n")
    (case.results / "gaps.compile_time.csv").write_text("context,calls\nrequires,1502\n")
    assert case.export()["compile_time"] == {
        "left_out": {"noexcept_operator": {"direct": 1237, "constructor": 6}, "decltype": {"direct": 143}},
        "kept": {"if_constexpr": {"direct": 681}}, "outside_functions": {"requires": 1502}}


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
        ("callers_not_recorded", "src/lib.rs", ""), ("callers_not_recorded", "src/lib.rs", "plugin_init()"),
        ("callers_not_recorded", "src/fast.asm", ""), ("callers_not_recorded", "src/fast.asm", "Run"),
        ("callers_not_recorded", "", "plugin_init()"), ("source_file_not_compiled", "src/Service.java", "")}
    assert manifest["source_files"]["functions_with_c_linkage"] == 1


def test_linked_code_may_call_a_c_function_that_only_unused_code_calls(tmp_path):
    case = Case(tmp_path, calls__calls=[call(RUN, PLUGIN), call(RUN, PARSE)],
                shapes__shapes=[[MAIN, 0, "false", "c"], [PLUGIN, 0, "false", "extern_c"]])
    case.export(compile_lists=[compile_commands(tmp_path, "/workspace/src/main.cpp", "/workspace/src/parse.cpp")])
    assert case.gaps() == {("callers_not_recorded", "", "plugin_init()")}
    case.load()
    query([tmp_path / "store"], [{"item": "c", "path": "src/parse.cpp", "line": 20}, {"item": "c++", "path": "src/parse.cpp", "line": 3}],
          tmp_path / "answers")
    assert {row["item"]: row["result"] for row in map(json.loads, (tmp_path / "answers").read_text().splitlines())} == {
        "c": "unknown", "c++": "not_reachable"}


@pytest.mark.parametrize("kind", ["compile_error", "size_not_recorded"])
def test_a_file_that_the_database_has_only_in_part_is_a_gap_with_what_its_text_names(tmp_path, kind):
    case = Case(tmp_path, {"src/main.cpp": "int main() {\n  parse(0); }\n"}, gaps__gaps=[
        [kind, "src/main.cpp", 4, "sizeof(int[])"], ["compile_time_call", "src/parse.cpp", 4, "f"]])
    manifest = case.export()
    assert case.gaps() == {("callers_not_recorded", "src/main.cpp", ""), ("callers_not_recorded", "src/main.cpp", "parse"),
                           ("callers_not_recorded", "src/main.cpp", "parse(char*)")}
    assert manifest["left_out"] == {"compile_time_calls": 1}
    _, tables = case.load()
    assert len(tables["gaps"]) == 3


@pytest.mark.parametrize("errors", [
    [[0, "There was an error during this compilation"]],
    [[0, "There was an error during this compilation"], [1, "static assertion failed"]],
    [[0, "There was an error during this compilation"], [1, "static assertion failed"], [2, "unknown type"]],
], ids=["only the marker", "a failed assertion", "a failed assertion and lost code"])
def test_every_compile_error_keeps_what_the_file_names(tmp_path, errors):
    source = {"src/main.cpp": "static_assert(ok());\nint main() { parse(0); }\n"}
    case = Case(tmp_path, source, gaps__gaps=[["compile_error", "src/main.cpp", *error] for error in errors],
                gaps__damage=[["error", "src/main.cpp", "", 0, 0, 0, 2, 2, "", "src/main.cpp"]])
    assert case.states("src/parse.cpp:3", "src/parse.cpp:20") == {
        "src/parse.cpp:3": ("unknown", "callers_not_recorded"), "src/parse.cpp:20": ("not_reachable",)}


def test_lost_code_with_a_place_keeps_only_what_the_code_around_it_can_call(tmp_path):
    source = {"src/main.cpp": "int main() {\n  parse(shared); }\nint other() { plugin_init(); }\n"}
    box = "k2|src/parse.cpp:40:3:Box::Box()"
    options = {"functions__functions": [function(key) for key in (MAIN, RUN, PARSE, PLUGIN, box)],
               "gaps__damage": [["expression", "src/main.cpp", "function", 1, 5, 2, 2, 2, "", "src/main.cpp"]],
               "gaps__named_types": [["shared", "Box", "", 0, "", ""]], "gaps__class_functions": [["Box", box, ""]],
               "gaps__faulty_classes": [[RUN, "src/main.cpp", 1]]}
    # No message is in the file: the class with the error is in another one.
    case = Case(tmp_path / "narrow", source, **options)
    places = ("src/parse.cpp:3", "src/parse.cpp:20", "src/parse.cpp:40", "src/main.cpp:9")
    assert [result for result, *_ in case.states(*places).values()] == ["unknown", "not_reachable", "unknown", "not_reachable"]
    assert {row[2:] for row in case.gaps() if row[0] == "callers_not_recorded"} == {("parse(char*)",), ("Box::Box()",)}
    assert case.missing_facts() == {"source_with_compile_errors": 2}
    # Another message has no place, so the whole file counts, and with it the class and every name in the text.
    options["gaps__gaps"] = [["compile_error", "src/main.cpp", 3, "bad"]]
    case = Case(tmp_path / "wide", source, **options)
    assert [result for result, *_ in case.states(*places).values()] == ["unknown"] * 4


@pytest.mark.parametrize("lost", [{"gaps__gaps": [["compile_error", "src/main.cpp", 2, "bad"]]},
                                  {"gaps__damage": [["expression", "src/main.cpp", "function", 1, 5, 2, 2, 2, "", "src/main.cpp"]]}],
                         ids=["a message", "only a place"])
def test_nothing_is_ruled_out_if_the_results_do_not_say_all_that_errors_can_have_cost(tmp_path, lost):
    case = Case(tmp_path, missing=["gaps.parameter_types"], **lost)
    assert case.states("src/parse.cpp:3")["src/parse.cpp:3"][0] == "unknown"
    manifest = json.loads((case.output / "manifest.json").read_text())
    assert not manifest["complete"] and any("gaps.parameter_types missing" in text for text in manifest["warnings"])
    clean = Case(tmp_path / "clean", missing=["gaps.parameter_types"])
    assert clean.states("src/parse.cpp:3") == {"src/parse.cpp:3": ("not_reachable",)}


@pytest.mark.parametrize(("text", "ruled_out"), [
    (b"#define OTHER 1\n", True), (b"#define KEY(c) parse(c)\n", False), (None, False), (b"#define KEY(c) parse(c)\n\0", False),
    ("#define KEY(c) parse(c)\n".encode("utf-16-le"), False), (b"#define KEY(c) parse(c)\n#define OTHER gr\xfc\n", False),
    (b"int a; // \xfc\\\n#define KEY(c) parse(c)\n", False), (b"int \xfc;\r#define KEY(c) parse(c)\r", False)],
    ids=["other", "calls it", "no text", "nul", "utf-16", "macro with a letter", "letter and backslash", "carriage return"])
def test_a_macro_in_a_file_that_nobody_can_read_may_call_anything_after_an_error(tmp_path, text, ruled_out):
    source = {"src/main.cpp": "int main() {\n  KEY(shared); }\n", **({} if text is None else {"src/k.h": text})}
    options = {"gaps__files": [*([name, "true", "true"] for name in SOURCE), ["src/k.h", "false", "true"]]}
    lost = {"gaps__damage": [["expression", "src/main.cpp", "function", 1, 5, 2, 2, 2, "", "src/main.cpp"]]}
    case = Case(tmp_path / "lost", source, **options, **lost)
    assert (case.states("src/parse.cpp:3")["src/parse.cpp:3"][0] == "not_reachable") == ruled_out
    known = ruled_out or text == b"#define KEY(c) parse(c)\n"
    assert [row[:2] for row in case.gaps() if row[0] == "caller_files_missing"] == [("caller_files_missing", "src/k.h")] * (not known)
    # Without an error, the database has every call.
    options["gaps__command_macros"] = [["@@-"]]
    assert Case(tmp_path / "clean", source, **options).states("src/parse.cpp:3") == {"src/parse.cpp:3": ("not_reachable",)}


def test_the_gap_says_which_argument_of_the_build_nobody_knows(tmp_path):
    case = Case(tmp_path, gaps__command_macros=[["@@C:/work/a.rsp"]],
                gaps__damage=[["expression", "src/main.cpp", "function", 1, 1, 1, 1, 1, "", "src/main.cpp"]])
    assert case.states("src/parse.cpp:3") == {"src/parse.cpp:3": ("unknown", "caller_files_missing")}
    details = [json.loads(line) for line in (case.output / "gaps.jsonl").read_text().splitlines()]
    assert any("@C:/work/a.rsp" in str(row) for row in details)


@pytest.mark.parametrize("in_source", ["true", "false"])
@pytest.mark.parametrize("archive", ["with the text", "without the file", ""])
def test_a_file_with_errors_outside_the_reviewed_source_is_a_gap(tmp_path, archive, in_source):
    # A library can call the reviewed source. The database counts it as source if it is below the folder that was built.
    path = "C:/libraries/net/session.h"
    case = Case(tmp_path, gaps__gaps=[["compile_error", path, 4, "unknown type"]],
                gaps__files=[*([name, "true", "true"] for name in SOURCE), [path, "false", in_source]])
    if archive:
        with zipfile.ZipFile(tmp_path / "src.zip", "w") as stream:
            stream.writestr("C_/libraries/net/session.h" if archive == "with the text" else "C_/other/session.h", "\nparse(0);\n")
    states = case.states("src/parse.cpp:3", "src/parse.cpp:20", source_archive=tmp_path / "src.zip" if archive else None)
    known = {("callers_not_recorded", path, "")}
    if archive == "with the text":
        assert case.gaps() == known | {("callers_not_recorded", path, "parse"), ("callers_not_recorded", path, "parse(char*)")}
        assert states == {"src/parse.cpp:3": ("unknown", "callers_not_recorded"), "src/parse.cpp:20": ("not_reachable",)}
    else:
        assert case.gaps() == known | {("caller_files_missing", path, "")}
        assert states == dict.fromkeys(("src/parse.cpp:3", "src/parse.cpp:20"), ("unknown", "caller_files_missing"))


@pytest.mark.parametrize("old", ["src/parse.cpp:3:6:void parse(char*)", "k1|src/parse.cpp:3:6:parse(char*)", "parse(char*)"])
@pytest.mark.parametrize("table", ["functions", "calls", "roots", "inputs", "shapes"])
def test_keys_of_two_versions_are_not_mixed(tmp_path, old, table):
    row = {"functions": [old, *function(PARSE)[1:]], "calls": call(MAIN, old), "roots": [old, "main", "src/parse.cpp", 3],
           "inputs": [old, "remote", "recv", "1", "src/parse.cpp", 4], "shapes": [old, 1, "false", ""]}[table]
    with pytest.raises(ValueError, match=rf"{table}\.{table}\.csv has a function key of another version than k2.*run all queries"):
        Case(tmp_path, **{f"{table}__{table}": [row]}).export()
    assert not (tmp_path / "export").exists()


def test_an_export_with_other_keys_is_not_loaded(tmp_path):
    case = Case(tmp_path)
    case.export()
    manifest = json.loads((case.output / "manifest.json").read_text())
    assert manifest.pop("key_version") == "k2"
    (case.output / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="function keys of version None and this version reads k2"):
        case.load()


LAMBDA = "k2|src/main.cpp:3:9:lambda_3(int) const in main()"


@pytest.mark.parametrize("table", [{"calls__calls": [call(MAIN, LAMBDA, "lambda")]}, {"calls__calls": [call(LAMBDA, PARSE)]},
                                   {"pointer_calls__pointer_calls": [call(MAIN, LAMBDA, "function_pointer")]},
                                   {"inputs__inputs": [[LAMBDA, "remote", "recv", "1", "src/main.cpp", 4]]},
                                   {"shapes__shapes": [[LAMBDA, 1, "false", ""]]}])
def test_a_function_with_a_body_that_has_no_row_is_a_gap(tmp_path, table):
    case = Case(tmp_path, **table)
    assert "calls_incomplete" in case.states("src/parse.cpp:20")["src/parse.cpp:20"]
    manifest = json.loads((case.output / "manifest.json").read_text())
    assert manifest["complete"] is False
    assert manifest["warnings"] == ["1 functions with a body have no row in functions.functions.csv, so nothing can be ruled out"]
    assert [row[:3] + row[5:] for row in case.rows("gaps")] == [
        ["producer_gap", "src/main.cpp", "1 function(s) with a body have no row, such as lambda_3(int) const in main()", 3]]


@pytest.mark.parametrize("declared", ["printf(char const*)", "std::declval<Item@src/main.cpp:4:9: in main<>>()",
                                      "keep((unnamed class/struct/union)@src/main.cpp:4:9:&&)"])
def test_a_declaration_and_a_build_probe_need_no_row(tmp_path, declared):
    """The place of a type in the name of a function isn't the place of the function."""
    probe = "k2|build/CMakeFiles/CMakeScratch/TryCompile-x/src.cxx:1:5:main()"
    case = Case(tmp_path, calls__calls=[call(MAIN, "k2|" + declared), call(probe, probe)])
    assert case.export()["complete"] is True
    assert [row[1] for row in case.rows("calls")][0].startswith("#")


@pytest.mark.parametrize("path", ["src/kit@2/a.h", "C:/Program Files (x86)/kit@2/a.h", "src/a(1)@2.h"])
def test_a_path_may_look_like_the_place_of_a_type(tmp_path, path):
    case = Case(tmp_path, calls__calls=[call(MAIN, f"k2|{path}:3:6:keep(Item@src/main.cpp:4:9:)")])
    assert case.export()["complete"] is False
    assert [row[1] for row in case.rows("calls")][0].startswith(f"{path}:3:6#")


@pytest.mark.parametrize(("table", "row"), [
    ("functions__functions", function(PARSE, kind="odd")), ("calls__calls", call(MAIN, PARSE, "odd")),
    ("calls__calls", call(MAIN, "", "direct")), ("calls__calls", call(MAIN, "", "unresolved_odd")),
    ("pointer_calls__pointer_calls", call(MAIN, PARSE, "unresolved")), ("roots__roots", [MAIN, "odd", "src/main.cpp", 1]),
    ("gaps__gaps", ["odd", "src/main.cpp", 1, ""])])
def test_a_kind_that_this_version_does_not_know_stops_the_export(tmp_path, table, row):
    with pytest.raises(ValueError, match="a kind that this version doesn't know"):
        Case(tmp_path, **{"functions__functions": [function(MAIN), function(PARSE)], table: [row]}).export()


FIRST, SECOND = "k2|src/main.cpp:20:6:pump<First>()", "k2|src/main.cpp:20:6:pump<Second>()"
SHARED, AFTER = "k2|src/main.cpp:22:5:pump::shared_code()", "k2|src/parse.cpp:30:6:after(char*)"


def shared_case(folder, **tables):
    """Two functions of one template, and a loop in it that only one of them has, but nobody knows which."""
    rows = {"calls__calls": [call(FIRST, SHARED, "shared_code"), call(SECOND, SHARED, "shared_code"), call(SHARED, PARSE),
                             call(FIRST, AFTER, line=28)],
            "functions__functions": [*map(function, (MAIN, PARSE, PLUGIN, AFTER)), function(FIRST, lines=10),
                                     function(SECOND, lines=10), function(SHARED, body=False, lines=3, kind="shared_code")]}
    return Case(folder, **rows | tables)


def test_input_that_shared_code_reads_is_input_of_the_functions_that_share_it(tmp_path):
    case = shared_case(tmp_path, inputs__inputs=[[SHARED, "remote", "recv", "1", "src/main.cpp", line] for line in (23, 24)])
    states = case.states("src/main.cpp:21", "src/main.cpp:23", "src/parse.cpp:30", "src/parse.cpp:3", "src/parse.cpp:20")
    assert [row[4:] for row in case.rows("inputs")] == [["src/main.cpp", 23]] * 3 + [["src/main.cpp", 24]]
    assert states == {
        "src/main.cpp:21": ("reachable",), "src/main.cpp:23": ("reachable",), "src/parse.cpp:30": ("reachable",),
        "src/parse.cpp:3": ("unknown", "only_through_possible_calls"),      # what it calls is a call of only one of them
        "src/parse.cpp:20": ("not_reachable",)}


def test_a_call_from_shared_code_is_only_a_possible_call_of_the_functions_that_share_it(tmp_path):
    case = shared_case(tmp_path, inputs__inputs=[[FIRST, "remote", "recv", "1", "src/main.cpp", 21]])
    assert case.states("src/parse.cpp:30", "src/parse.cpp:3") == {
        "src/parse.cpp:30": ("reachable",), "src/parse.cpp:3": ("unknown", "only_through_possible_calls")}


def test_input_that_shared_code_gets_from_a_call_may_reach_the_functions_that_share_it(tmp_path):
    case = shared_case(tmp_path, inputs__inputs=[[PARSE, "remote", "recv", "1", "src/parse.cpp", 4]],
                       input_returned__input_returned=[[PARSE, "return", "remote", "true", "src/parse.cpp", 5]])
    assert case.states("src/parse.cpp:30") == {"src/parse.cpp:30": ("unknown", "input_return_not_proved")}


def test_a_place_in_shared_code_is_found_without_the_functions_around_it(tmp_path):
    case = shared_case(tmp_path, functions__functions=[function(MAIN), function(PARSE), function(PLUGIN), function(
        SHARED, body=False, lines=3, kind="shared_code")], calls__calls=[call(MAIN, SHARED, "shared_code"), call(SHARED, PARSE)])
    assert case.states("src/main.cpp:23", "src/parse.cpp:3") == dict.fromkeys(
        ("src/main.cpp:23", "src/parse.cpp:3"), ("unknown", "input_path_not_shown", "no_untrusted_input_roots"))


@pytest.mark.parametrize(("tables", "parse", "plugin"), [
    ({}, ("not_reachable",), ("not_reachable",)),
    # An open call may go anywhere, and input that is read there may be handed to anything.
    ({"gaps__gaps": [["code_without_function", "src/main.cpp", 12, ""]]}, ("unknown", "producer_gap"), ("unknown", "producer_gap")),
    ({"inputs__inputs": [["", "remote", "recv", "1", "src/main.cpp", 12]]}, ("unknown", "producer_gap"), ("unknown", "producer_gap")),
    ({"gaps__gaps": [["code_without_function", "", 0, PARSE]]}, ("unknown", "callers_not_recorded"), ("not_reachable",))])
def test_code_without_a_function_hides_no_caller(tmp_path, tables, parse, plugin):
    case = Case(tmp_path, **tables)
    assert case.states("src/parse.cpp:3", "src/parse.cpp:20") == {"src/parse.cpp:3": parse, "src/parse.cpp:20": plugin}
    warnings = json.loads((case.output / "manifest.json").read_text())["warnings"]
    assert warnings == (["1 places have code whose function isn't known and that may call anything or reads outside data, so nothing "
                         "can be ruled out"] if parse == ("unknown", "producer_gap") else [])


def test_the_first_and_last_line_of_a_lambda_are_also_in_the_function_around_it(tmp_path):
    outer, inner, nested = "k2|src/main.cpp:10:6:setup()", "k2|src/main.cpp:12:9:setup::lambda_12()", \
        "k2|src/main.cpp:14:9:setup::lambda_12::lambda_14()"
    case = Case(tmp_path, functions__functions=[
        function(MAIN), function(PARSE), function(PLUGIN), function(outer, lines=20), function(inner, lines=6), function(nested, lines=1),
        # Two functions of one macro line: nobody knows which of them a place on that line means.
        function("k2|src/main.cpp:40:1:left()", lines=1), function("k2|src/main.cpp:40:1:right()", lines=1)],
        inputs__inputs=[[key, "remote", "recv", "1", "src/main.cpp", 11] for key in (outer, "k2|src/main.cpp:40:1:left()")])
    states = case.states(*(f"src/main.cpp:{line}" for line in (11, 12, 13, 14, 15, 17, 18, 40)))
    assert {place.partition(":")[2]: state for place, state in states.items()} == {
        "11": ("reachable",), "12": ("reachable",), "13": ("not_reachable",), "14": ("not_reachable",), "15": ("not_reachable",),
        "17": ("reachable",), "18": ("reachable",), "40": ("unknown", "several_functions_match")}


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
    assert ("callers_not_recorded", "", "plugin_init()") not in case.gaps()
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


def test_a_constructor_that_calls_nothing_may_run_without_a_recorded_call(tmp_path):
    # "Item items[4];" with "Item() = default" leaves no call in the database.
    quiet = ["Item::Item", "Item::~Item", "Item::operator=", "List<int>::List", "(lambda [] type at line 3, col. 5)::(unnamed constructor)",
             "Less::operator()::Local::Local", "Wrap<&Less::operator()>::~Wrap"]
    busy, plain = ["Pool::Pool", "Hook::Hook", "Window::Window"], ["Item::reset", "item", "Item::operator==", "Less::operator()::Local::size"]
    keys = {name: f"k2|src/w.h:{10 * at}:3:{name}()" for at, name in enumerate([*quiet, *busy, *plain], 1)}
    rows = {name: [key, name, *function(key)[2:]] for name, key in keys.items()}
    case = Case(tmp_path, functions__functions=[function(MAIN), *rows.values()],
                calls__calls=[call(keys["Pool::Pool"], keys["Item::reset"]), call(keys["Hook::Hook"], "", "unresolved_pointer")],
                shapes__callbacks=[[keys["Window::Window"], keys["item"], "src/w.h", 4]])
    states = case.states(*(f"src/w.h:{10 * at}" for at in range(1, len(keys) + 1)))
    assert dict(zip(keys, states.values())) == {
        **dict.fromkeys(quiet, ("unknown", "callers_not_recorded")), **dict.fromkeys([*busy, *plain], ("not_reachable",))}
    assert case.gaps() == {("callers_not_recorded", "", f"{name}()") for name in quiet}


def test_a_deallocation_function_may_run_without_a_recorded_call(tmp_path):
    # A virtual destructor and a "new" whose constructor throws call it, and the database has neither call.
    replaced = ["operator new", "operator new[]", "operator delete", "operator delete[]"]
    freeing = ["Item::operator delete", "Item::operator delete[]", "List<int>::operator delete", *replaced]
    others = ["Item::operator new", "Item::operator deleter", "Item::operator_delete", "Item::unused"]
    keys = {name: f"k2|src/w.h:{10 * at}:3:{name}()" for at, name in enumerate([*freeing, *others], 1)}
    case = Case(tmp_path, functions__functions=[function(MAIN), *([key, name, *function(key)[2:]] for name, key in keys.items())],
                # A recorded caller that never runs says nothing about the calls that aren't recorded.
                calls__calls=[call(keys["Item::unused"], keys["Item::operator delete"])])
    states = case.states(*(f"src/w.h:{10 * at}" for at in range(1, len(keys) + 1)))
    assert dict(zip(keys, states.values())) == {
        **dict.fromkeys(freeing, ("unknown", "callers_not_recorded")), **dict.fromkeys(others, ("not_reachable",))}
    counts = json.loads((case.output / "manifest.json").read_text())["source_files"]
    assert (counts["deallocation_functions"], counts["functions_written_for_these_libraries"]) == (3, 4)
    # Every library uses those of the whole program.
    assert case.missing_facts()["library_calls_a_function_of_the_program"] == 4


def test_a_constructor_that_calls_only_constructors_that_call_nothing_counts_as_one(tmp_path):
    calls = {"Item::Item": [], "Pair::Pair": ["Item::Item"], "Grid::Grid": ["Pair::Pair", "Item::Item"],
             "Pool::Pool": ["reset"], "Page::Page": ["Item::Item", "Pool::Pool"], "Book::Book": ["Page::Page"], "reset": []}
    keys = {name: f"k2|src/w.h:{10 * at}:3:{name}()" for at, name in enumerate(calls, 1)}
    case = Case(tmp_path, functions__functions=[function(MAIN), *([key, name, *function(key)[2:]] for name, key in keys.items())],
                calls__calls=[call(keys[caller], keys[callee], "constructor") for caller in calls for callee in calls[caller]])
    counts = case.export()["source_files"]
    assert case.gaps() == {("callers_not_recorded", "", f"{name}()") for name in ("Item::Item", "Pair::Pair", "Grid::Grid")}
    assert (counts["special_members_that_call_nothing"], counts["special_members_that_call_only_such"]) == (3, 2)


def test_a_library_may_call_an_override_through_its_base_class(tmp_path):
    made, unmade = "k2|src/w.h:4:8:Window::paint()", "k2|src/w.h:9:8:Plugin::load()"
    case = Case(tmp_path, functions__functions=[function(MAIN), *(function(key, virtual=True) for key in (made, unmade))],
                shapes__callbacks=[[MAIN, made, "src/w.h", 4], ["", unmade, "src/w.h", 9]])
    case.export(compile_lists=[compile_commands(tmp_path, "/workspace/src/main.cpp")])
    assert [row[2:5] for row in case.rows("calls")] == [["direct", "src/main.cpp", 2], ["callback", "src/w.h", 4]]
    assert case.gaps() == {("callers_not_recorded", "", "Plugin::load()")}
    assert case.load()[0]["edges"] == {"callback": 1, "direct_call": 1}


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


def test_the_command_line_takes_the_operators_list(tmp_path, capsys):
    Case(tmp_path).export()
    listed = tmp_path / "list.toml"
    arguments = ["load", "--export", str(tmp_path / "export"), "--build", "b", "--declared", str(listed), "--output", str(tmp_path / "store")]
    listed.write_text("[other]\n")
    assert main(arguments) == 1
    assert "has no table [declared_entry_points]" in capsys.readouterr().err
    listed.write_text('[[declared_entry_points.entries]]\npath = "src/parse.cpp"\nfunction = "parse"\nparameter_type = "char*"\n')
    assert main(arguments) == 0
    assert json.loads(capsys.readouterr().out)["roots"] == {"main": 1, "untrusted_input": 1}


def test_the_summary_counts_the_reasons_of_every_function(tmp_path, capsys):
    keys = [f"k2|src/main.cpp:{line}:1:f{line}()" for line in range(100, 180, 10)]
    recv, handler, back, unused, program, named, below, twice = keys
    case = Case(tmp_path, functions__functions=[*(function(key, virtual=key in (back, twice)) for key in (MAIN, PARSE, PLUGIN, *keys))],
                calls__calls=[call(MAIN, program), call(recv, handler, "address_taken"), call(handler, PARSE), call(back, recv),
                              call(back, "", "unresolved_virtual", text="f170"), call(named, below)],
                gaps__gaps=[["code_without_function", "src/main.cpp", 9, named]],
                inputs__inputs=[[recv, "remote", "recv", "1", "src/main.cpp", 101]])
    case.export(compile_lists=[compile_commands(tmp_path, "/workspace/src/main.cpp", "/workspace/src/parse.cpp")])
    case.load()
    with Program(tmp_path / "store") as program_store:
        found = sweep(program_store)
        view = view_of(program_store, found)
        expected = {}
        for number in range(program_store.count):
            for reason in view.judge(number)["reasons"]:
                expected[reason] = expected.get(reason, 0) + 1
        assert unknown_by_reason(program_store, found) == dict(sorted(expected.items()))
    assert {"only_through_possible_calls", "input_return_not_proved", "input_path_not_shown", "callers_not_recorded",
            "caller_not_covered"} <= expected.keys()
    assert main(["summary", "--store", str(tmp_path / "store")]) == 0
    assert json.loads(capsys.readouterr().out)[0]["functions_by_reason"] == expected


def test_only_real_code_mentions_a_function(tmp_path):
    path = tmp_path / "x.cpp"
    path.write_text("// parse\n/* run\n stop */ call(); u = \"http://host\"; open();\nR\"(// not a comment)\"; send(1'000'000); // tail\n")
    words, linker_names = mentions(path)
    assert {"parse", "run", "stop", "tail"}.isdisjoint(words)
    assert (words["call"], words["open"], words["send"]) == (3, 3, 4)
    assert linker_names == {}


def test_a_literal_that_goes_on_in_the_next_line_hides_no_call(tmp_path):
    path = tmp_path / "x.cpp"
    path.write_bytes(b'use("one\\\r\n // two"); call(); par\\\r\nse();\r\n')
    assert mentions(path)[0].keys() == {"use", "one", "two", "call", "parse"}


@pytest.mark.parametrize(("text", "ruled_out"), [(b"int other();\n", True), (b"int other();\0", False),
                                                 (b"int \xf6ther();\n", False), ("int other();".encode("utf-16"), True)])
def test_a_missing_file_that_nobody_can_read_may_call_anything(tmp_path, text, ruled_out):
    case = Case(tmp_path, {"src/new.cpp": text})
    manifest = case.export()
    assert (("caller_files_missing", "src/new.cpp", "") in case.gaps()) is not ruled_out
    assert manifest["source_files"].get("files_that_nobody_can_read", 0) == (not ruled_out)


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


BUILD_FILES = [*([path, "true", "true"] for path in SOURCE), ["src/macros.h", "false", "true"], ["C:\\sdk\\limits.h", "false", "false"]]


@pytest.mark.parametrize(("windows", "spelled"), [(False, "path_unknown_to_every_build"), (True, "compiled_file_without_function")])
def test_a_file_without_a_function_is_told_apart_from_an_unknown_path(tmp_path, windows, spelled):
    case = Case(tmp_path, {"src/macros.h": "#define A 1\n"}, gaps__files=BUILD_FILES)
    states = case.states("src/macros.h:1", "src/Macros.h:1", "src/gone.cpp:1", "src/main.cpp:90", windows_paths=windows,
                         evidence=lambda: {"windows_paths": windows})
    assert states == {"src/macros.h:1": ("unknown", "compiled_file_without_function"), "src/Macros.h:1": ("unknown", spelled),
                      "src/gone.cpp:1": ("unknown", "path_unknown_to_every_build"),
                      "src/main.cpp:90": ("unknown", "line_not_in_a_function")}
    with Program(tmp_path / "store") as program:
        program.verify()
    with closing(sqlite3.connect(tmp_path / "store")) as store, store:
        store.execute("DELETE FROM build_files WHERE path='src/macros.h'")
    with Program(tmp_path / "store") as program, pytest.raises(StoreError):
        program.verify()


@pytest.mark.parametrize("older", [False, True])
def test_without_a_whole_list_of_files_the_answers_stay_as_they_were(tmp_path, older):
    case = Case(tmp_path, {"src/macros.h": "#define A 1\n"}, gaps__files=BUILD_FILES, unfinished=() if older else ("gaps",))
    case.export()
    if older:
        (case.output / "build_files.jsonl").unlink()
    assert not (case.output / "build_files.jsonl").exists()
    case.load()
    query([tmp_path / "store"], [{"path": "src/macros.h", "line": 1}, {"path": "src/gone.cpp", "line": 1}], tmp_path / "answers")
    answers = [json.loads(line) for line in (tmp_path / "answers").read_text().splitlines()]
    reasons = ["file_not_in_program"] if older else ["calls_incomplete", "file_not_in_program"]
    assert [answer["reasons"] for answer in answers] == [reasons, reasons]
    assert {answer["in_no_build"] for answer in answers} == {older}
    with Program(tmp_path / "store") as program:
        program.verify()
        assert "build_files" not in program.meta
