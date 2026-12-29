"""One row for each asked macro use, from the decoded tables of the macro query and the source archive of the database."""
from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path
from typing import Any
import zipfile

import pytest

from appsec_review.codeql.macro_facts import Asked, Build, TABLES, entry, main, read_asked, row

COLUMNS = {
    "expansions": "expansion,path,line,column,name,definition,told,statements,expressions,records",
    "nested_expansions": "expansion,definition,depth",
    "definitions": "definition,name,origin,path,line,head,body",
    "calls": "expansion,target,kind",
    "lookups": "path,line,name",
    "plain_uses": "path,line,name",
    "unexpanded_arguments": "path,line,name",
    "files": "path,compiled,finished,units",
    "errors": "path,line,severity",
    "switched_off": "path,line,directive,compiled",
}
SOURCE = 'int a;\r\n\tLOG(x); LOG(y);\r\n  f("\u00e4\u00f6"); LOG(z);\r\n'.encode()


def _build(folder: Path, name: str = "app", source: bytes = SOURCE, **tables: list[tuple[Any, ...]]) -> Build:
    database, results = folder / name / "db", folder / name / "results"
    database.mkdir(parents=True)
    results.mkdir()
    (database / "codeql-database.yml").write_text("---\nsourceLocationPrefix: D:\\work\\tree\ncolumnKind: utf8\n", encoding="utf-8")
    with zipfile.ZipFile(database / "src.zip", "w") as archive:
        archive.writestr("D_/work/tree/src/a.cpp", source)
    for table in TABLES:
        with (results / f"{table}.csv").open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(COLUMNS[table].split(","))
            writer.writerows(tables.get(table, []))
    return Build(name, database, results)


def _use(number: int, definition: str, *, line: int = 2, column: int = 2, told: str = "yes") -> tuple[Any, ...]:
    return (number, "src/a.cpp", line, column, definition.rpartition(":")[2].partition("#")[0], definition, told, 1, 4, 1)


def _define(line: int, name: str, body: str, origin: str = "file") -> tuple[Any, ...]:
    path = "src/log.h" if origin == "file" else ""
    return (f"{path}:{line}:1:{name}", name, origin, path, line, "" if origin == "outside_source" else f"{name}(x)", body)


CALLS, EMPTY = _define(3, "LOG", "write(x)"), _define(5, "LOG", "((void)0)")
FILES = [("src/a.cpp", 1, 1, 1)]


def _ask(line: int = 2, column: int = 2, macro: str = "LOG", path: str = "src/a.cpp", builds: tuple[str, ...] = ("app",)) -> Asked:
    return Asked(path, line, column, macro, builds)


def test_the_row_of_one_proven_expansion(tmp_path: Path) -> None:
    sink, inner = _define(0, "SINK", "1", "command_line"), _define(0, "INNER", "", "outside_source")
    build = _build(tmp_path, files=FILES, definitions=[CALLS, sink, inner], expansions=[_use(1, CALLS[0])],
                   nested_expansions=[(1, inner[0], 2), (1, sink[0], 1)],
                   calls=[(1, "ns::write", "macro"), (1, "name", "argument"), (1, "trace", "never_runs"), (1, "", "macro")])
    nothing = {"path": None, "line": None, "head": None, "body": None}
    assert row(_ask(), {"app": build}) == {
        "schema": "appsec-review/macro-expansion/1", "path": "src/a.cpp", "line": 2, "column": 2, "macro": "LOG",
        "builds": [{
            "build": "app", "state": "expanded", "source_sha256": hashlib.sha256(SOURCE).hexdigest(), "extraction_errors": 0,
            "units": {"compiled": 1, "expanded": 1}, "reasons": [],
            "expansions": [{
                "definition": {"origin": "file", "path": "src/log.h", "line": 3, "head": "LOG(x)", "body": "write(x)"},
                "nested": [{"macro": "SINK", "definition": nothing | {"origin": "command_line", "head": "SINK(x)", "body": "1"}},
                           {"macro": "INNER", "definition": nothing | {"origin": "outside_source"}}],
                "generated": {"statements": 1, "expressions": 4, "calls": ["ns::write"], "argument_calls": ["name"],
                              "never_run_calls": ["trace"], "calls_through_pointer": True},
            }],
        }],
    }


def test_each_different_expansion_of_a_place_is_listed(tmp_path: Path) -> None:
    outside = [(f"/sdk/{name}.h:1:1:LOG", "LOG", "outside_source", "", 0, "", "") for name in ("one", "two")]
    build = _build(tmp_path, files=[("src/a.cpp", 0, 0, 2)], definitions=[CALLS, EMPTY, *outside],
                   expansions=[_use(number, each[0]) for number, each in enumerate((CALLS, EMPTY, *outside), 1)])
    found = entry(_ask(), build)
    assert [use["definition"]["body"] for use in found["expansions"]] == ["write(x)", "((void)0)", None, None]
    assert found["units"] is None


@pytest.mark.parametrize("recorded", [12, 14])
def test_a_column_picks_one_of_two_uses_in_a_line_and_counts_characters_or_bytes(tmp_path: Path, recorded: int) -> None:
    build = _build(tmp_path, files=FILES, definitions=[CALLS, EMPTY],
                   expansions=[_use(1, CALLS[0]), _use(2, EMPTY[0], column=10), _use(3, CALLS[0], line=3, column=recorded)])
    bodies = [[use["definition"]["body"] for use in entry(_ask(*place), build)["expansions"]] for place in ((2, 2), (2, 10), (3, 12))]
    assert bodies == [["write(x)"], ["((void)0)"], ["write(x)"]]


@pytest.mark.parametrize(("asked", "tables", "state", "reason"), [
    (_ask(path="src/other.cpp"), {}, "not_in_database", None),
    (_ask(), {"files": [("src/a.cpp", 1, 1, 1), ("src/A.cpp", 1, 1, 1)]}, "incomplete", "ambiguous_file"),
    (_ask(path="src/b.cpp"), {"files": [("src/b.cpp", 1, 1, 1)]}, "incomplete", "no_archived_source"),
    (_ask(column=3), {}, "incomplete", "other_source_text"),
    (_ask(line=9), {}, "incomplete", "other_source_text"),
    (_ask(macro="LO"), {}, "incomplete", "other_source_text"),
    (_ask(), {"errors": [("src/a.cpp", 4, 4)]}, "incomplete", "compile_errors"),
    (_ask(), {"files": [("src/a.cpp", 2, 1, 2)]}, "incomplete", "compilation_failed"),
    (_ask(), {}, "no_invocation", "unexplained"),
    (_ask(), {"definitions": []}, "no_invocation", "macro_not_defined"),
    (_ask(column=3, macro="OG"), {"definitions": [_define(3, "OG", "")]}, "no_invocation", "part_of_another_word"),
    (_ask(), {"definitions": [("x", "LOG", "file", "src/a.cpp", 2, "LOG(x)", "")]}, "no_invocation", "definition"),
    (_ask(), {"lookups": [("src/a.cpp", 2, "LOG")]}, "no_invocation", "only_tested_by_directive"),
    (_ask(), {"plain_uses": [("src/a.cpp", 2, "LOG")]}, "no_invocation", "function_or_variable"),
    (_ask(), {"unexpanded_arguments": [("src/a.cpp", 2, "LOG")]}, "no_invocation", "not_expanded_in_argument"),
    (_ask(), {"switched_off": [("src/a.cpp", 2, 1, "never")]}, "no_invocation", "switched_off"),
])
def test_each_place_without_an_expansion_has_a_reason(
    tmp_path: Path, asked: Asked, tables: dict[str, Any], state: str, reason: str | None,
) -> None:
    found = entry(asked, _build(tmp_path, **{"files": FILES, "definitions": [CALLS]} | tables))
    assert (found["state"], found["reasons"], found["expansions"]) == (state, [reason] if reason else [], [])


def test_errors_and_other_limits_keep_the_expansions(tmp_path: Path) -> None:
    build = _build(tmp_path, files=FILES, definitions=[CALLS], errors=[("src/a.cpp", 4, 4), ("src/a.cpp", 9, 4)],
                   switched_off=[("src/a.cpp", 2, 1, "sometimes")], expansions=[_use(1, CALLS[0], told="uninstantiated_template")])
    found = entry(_ask(), build)
    assert (found["state"], found["extraction_errors"], found["units"]) == ("incomplete", 2, None)
    assert found["reasons"] == ["compile_errors", "switched_off_in_some_units", "uninstantiated_template"]
    assert [use["generated"] for use in found["expansions"]] == [None]


def test_the_commands_write_the_places_and_an_entry_for_each_named_build(tmp_path: Path) -> None:
    _build(tmp_path, files=FILES, definitions=[CALLS], expansions=[_use(1, CALLS[0])])
    _build(tmp_path, "tool", files=FILES)
    asked, output = tmp_path / "asked.jsonl", tmp_path / "out"
    asked.write_text("".join(json.dumps({"path": "src/a.cpp", "line": 2, "column": column, "macro": "LOG", "builds": builds}) + "\n"
                             for column, builds in ((2, ["app", "tool"]), (10, ["tool"]))), encoding="utf-8")
    assert main(["places", "--asked", str(asked), "--output", str(output)]) == 0
    assert output.read_bytes() == b"src/a.cpp,2,LOG\n"
    builds = [["--build", name, str(tmp_path / name / "db"), str(tmp_path / name / "results")] for name in ("app", "tool")]
    assert main(["join", "--asked", str(asked), "--output", str(output), *builds[0], *builds[1]]) == 0
    rows = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
    assert [[(each["build"], each["state"]) for each in found["builds"]] for found in rows] == [
        [("app", "expanded"), ("tool", "no_invocation")], [("tool", "no_invocation")]]
    with pytest.raises(SystemExit):
        main(["join", "--asked", str(asked), "--output", str(output), *builds[0]])


def test_a_missing_table_or_a_wrong_place_is_an_error(tmp_path: Path) -> None:
    _build(tmp_path)
    (tmp_path / "app/results/errors.csv").unlink()
    with pytest.raises(FileNotFoundError):
        Build("app", tmp_path / "app/db", tmp_path / "app/results")
    asked = tmp_path / "asked.jsonl"
    asked.write_text('{"path": "a.cpp", "line": 1, "column": 1, "macro": "LOG(.*", "builds": ["app"]}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="asked.jsonl:1"):
        read_asked(asked)
