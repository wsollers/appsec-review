"""One row for each asked macro use, from the sealed tables of the macro query and the source archive of the database."""
from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path
from typing import Any
import zipfile

import pytest

from appsec_review.codeql.macro_facts import (
    Asked, Build, TABLES, branches_row, entry, left_out, main, places_csv, read_asked, read_files, row, seal)

SOURCE = 'int a;\r\n\tLOG(x); LOG(y);\r\n  f("\u00e4\u00f6"); LOG(z);\r\n'.encode()
HEADER = b"\n\n#define LOG(x) write(x)\n"
FILES = [("src/a.cpp", 1, 1, 0, 0)]


def _write(folder: Path, name: str = "app", source: bytes = SOURCE, asked: tuple[Asked, ...] = (),
           others: dict[str, bytes] | None = None, **tables: list[tuple[Any, ...]]) -> tuple[str, Path, Path]:
    """A database with one source file and its header, and the sealed results of the query."""
    database, results = folder / name / "db", folder / name / "results"
    database.mkdir(parents=True)
    results.mkdir()
    (database / "codeql-database.yml").write_text("---\nsourceLocationPrefix: D:\\work\\tree\ncolumnKind: utf8\n", encoding="utf-8")
    with zipfile.ZipFile(database / "src.zip", "w") as archive:
        for path, text in ({"src/a.cpp": source, "src/log.h": HEADER} | (others or {})).items():
            archive.writestr(f"D_/work/tree/{path}", text)
    places = folder / name / "places.csv"
    places.write_bytes(places_csv(asked))
    tables = {
        "files": FILES, "compilations": [(1, 0, 0)], "compiled_files": [("src/a.cpp",)],
        "starts": [("src/a.cpp", "src/a.cpp")], "includes": [("src/a.cpp", "src/log.h")],
        "asked_places": sorted({(each.path.lower(), each.line, each.macro) for each in asked}),
    } | tables
    tables["row_counts"] = [(table, len(tables.get(table, []))) for table in TABLES if table != "row_counts"]
    for table, header in TABLES.items():
        with (results / f"{table}.csv").open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(header.split(","))
            writer.writerows(tables.get(table, []))
    seal(places, database, results)
    return name, database, results


def _review(folder: Path, files: dict[str, bytes]) -> Path:
    """The reviewed source."""
    for path, text in files.items():
        (folder / "tree" / path).parent.mkdir(parents=True, exist_ok=True)
        (folder / "tree" / path).write_bytes(text)
    return folder / "tree"


def _build(folder: Path, **options: Any) -> Build:
    """The build, with a reviewed source that has the same files."""
    return Build(*_write(folder, **options), _review(folder, {"src/a.cpp": options.get("source", SOURCE), "src/log.h": HEADER}))


def _use(number: int, definition: str, *, line: int = 2, column: int = 2, told: str = "yes") -> tuple[Any, ...]:
    return (number, "src/a.cpp", line, column, definition.rpartition(":")[2].partition("#")[0], definition, told, 1, 4, 1)


def _define(line: int, name: str, body: str, origin: str = "file") -> tuple[Any, ...]:
    path = "src/log.h" if origin == "file" else ""
    return (f"{path}:{line}:1:{name}", name, origin, path, line, "" if origin == "outside_source" else f"{name}(x)", body)


CALLS, EMPTY = _define(3, "LOG", "write(x)"), _define(5, "LOG", "((void)0)")


def _ask(line: int = 2, column: int = 2, macro: str = "LOG", path: str = "src/a.cpp", builds: tuple[str, ...] = ("app",)) -> Asked:
    return Asked(path, line, column, macro, builds)


def _bodies(found: dict[str, Any]) -> list[str | None]:
    return [use["definition"]["body"] for use in found["expansions"]]


def test_the_row_of_one_proven_expansion(tmp_path: Path) -> None:
    sink, inner = _define(0, "SINK", "1", "command_line"), _define(0, "INNER", "", "outside_source")
    build = _build(tmp_path, definitions=[CALLS, sink, inner], expansions=[_use(1, CALLS[0])],
                   nested_expansions=[(1, inner[0], 2), (1, sink[0], 1)],
                   calls=[(1, "ns::write", "macro", 1), (1, "name", "argument", 0), (1, "trace", "never_runs", 0),
                          (1, "", "macro", 0)])
    nothing = {"path": None, "line": None, "head": None, "body": None}
    assert row(_ask(), {"app": build}) == {
        "schema": "appsec-review/macro-expansion/2", "path": "src/a.cpp", "line": 2, "column": 2, "macro": "LOG",
        "builds": [{
            "build": "app", "state": "expanded", "source_sha256": hashlib.sha256(SOURCE).hexdigest(), "source_matches": True,
            "extraction_errors": 0, "errors": {"in_file": 0, "in_units": 0, "elsewhere": 0, "other_files": []},
            "units": {"compiled": 1, "expanded": 1}, "reasons": [], "settled": True, "not_settled_because": [], "not_compiled": None,
            "expansions": [{
                "definition": {"origin": "file", "path": "src/log.h", "line": 3, "head": "LOG(x)", "body": "write(x)"},
                "nested": [{"macro": "SINK", "definition": nothing | {"origin": "command_line", "head": "SINK(x)", "body": "1"}},
                           {"macro": "INNER", "definition": nothing | {"origin": "outside_source"}}],
                "generated": {"statements": 1, "expressions": 4, "calls": ["ns::write"], "argument_calls": ["name"],
                              "never_run_calls": ["trace"], "calls_virtual": ["ns::write"], "calls_through_pointer": True},
            }],
        }],
    }


def test_each_different_expansion_of_a_place_is_listed(tmp_path: Path) -> None:
    outside = [(f"/sdk/{name}.h:1:1:LOG", "LOG", "outside_source", "", 0, "", "") for name in ("one", "two")]
    build = _build(tmp_path, files=[("src/a.cpp", 0, 2, 0, 0)], definitions=[CALLS, EMPTY, *outside],
                   expansions=[_use(number, each[0]) for number, each in enumerate((CALLS, EMPTY, *outside), 1)])
    found = entry(_ask(), build)
    assert _bodies(found) == ["write(x)", "((void)0)", None, None]
    assert found["not_settled_because"] == ["several_expansions", "header", "units_unknown"]


@pytest.mark.parametrize("recorded", [12, 14])
def test_a_column_picks_one_of_two_uses_in_a_line_and_counts_characters_or_bytes(tmp_path: Path, recorded: int) -> None:
    build = _build(tmp_path, definitions=[CALLS, EMPTY],
                   expansions=[_use(1, CALLS[0]), _use(2, EMPTY[0], column=10), _use(3, CALLS[0], line=3, column=recorded)])
    assert [_bodies(entry(_ask(*place), build)) for place in ((2, 2), (2, 10), (3, 12))] == [
        ["write(x)"], ["((void)0)"], ["write(x)"]]


# In characters LOG(a) is at 15 and LOG(b) at 22; in bytes LOG(a) is at 22.
TWO = 'f("\u00e4\u00e4\u00e4\u00e4\u00e4\u00e4\u00e4"); LOG(a);LOG(b);\nLOG(c); "\u00e4"; LOG(d);\n'.encode()


@pytest.mark.parametrize(("recorded", "first", "second", "reason"), [
    # Only the first use has a record. Another line shows what the front end counts.
    ([(1, 15), (2, 14)], ["write(x)"], [], "unexplained"),
    ([(1, 22), (2, 15)], ["write(x)"], [], "unexplained"),
    # Only the second one: in characters its column is that of the first one in bytes.
    ([(1, 22), (2, 14)], [], ["write(x)"], "unexplained"),
    # Nothing shows it.
    ([(1, 22)], [], [], "ambiguous_column"),
])
def test_the_column_of_another_use_isnt_taken(
    tmp_path: Path, recorded: list[tuple[int, int]], first: list[str], second: list[str], reason: str,
) -> None:
    build = _build(tmp_path, source=TWO, definitions=[CALLS], expansions=[
        _use(number, CALLS[0], line=line, column=column) for number, (line, column) in enumerate(recorded, 1)])
    found = [entry(_ask(1, column), build) for column in (15, 22)]
    assert [_bodies(each) for each in found] == [first, second]
    for each in found:
        assert each["reasons"] == ([] if each["expansions"] else [reason])
        without = "incomplete" if reason == "ambiguous_column" else "no_invocation"
        assert each["state"] == ("expanded" if each["expansions"] else without)


@pytest.mark.parametrize(("asked", "tables", "state", "reason"), [
    (_ask(path="src/other.cpp"), {}, "not_in_database", None),
    (_ask(), {"files": []}, "incomplete", "only_in_archive"),
    (_ask(), {"files": [("src/a.cpp", 1, 1, 0, 0), ("src/A.cpp", 1, 1, 0, 0)]}, "incomplete", "ambiguous_file"),
    (_ask(path="src/b.cpp"), {"files": [("src/b.cpp", 1, 1, 0, 0)]}, "incomplete", "no_archived_source"),
    (_ask(column=3), {}, "incomplete", "other_source_text"),
    (_ask(line=9), {}, "incomplete", "other_source_text"),
    (_ask(macro="LO"), {}, "incomplete", "other_source_text"),
    (_ask(), {}, "no_invocation", "unexplained"),
    (_ask(), {"definitions": []}, "no_invocation", "macro_not_defined"),
    (_ask(column=3, macro="OG"), {"definitions": [_define(3, "OG", "")]}, "no_invocation", "part_of_another_word"),
    (_ask(), {"definitions": [("x", "LOG", "file", "src/a.cpp", 2, "LOG(x)", "")]}, "no_invocation", "definition"),
    (_ask(), {"lookups": [("src/a.cpp", 2, "LOG")]}, "no_invocation", "only_tested_by_directive"),
    (_ask(), {"plain_uses": [("src/a.cpp", 2, "LOG")]}, "no_invocation", "function_or_variable"),
    (_ask(column=10), {"unexpanded_arguments": [("src/a.cpp", 2, "LOG", 2, 2, 2, 20, "")]}, "no_invocation", "not_expanded_in_argument"),
    (_ask(), {"switched_off": [("src/a.cpp", 2, 1, "never")]}, "no_invocation", "switched_off"),
])
def test_each_place_without_an_expansion_has_a_reason(
    tmp_path: Path, asked: Asked, tables: dict[str, Any], state: str, reason: str | None,
) -> None:
    found = entry(asked, _build(tmp_path, **{"definitions": [CALLS]} | tables))
    assert (found["state"], found["reasons"], found["expansions"]) == (state, [reason] if reason else [], [])
    assert not found["settled"] and found["not_settled_because"][0] == state


# The same line 2, below an #if.
SKIPPED = SOURCE.replace(b"int a;", b"#if A")
NEVER, SOMETIMES = ("src/a.cpp", 2, 1, "never"), ("src/a.cpp", 2, 1, "sometimes")


@pytest.mark.parametrize(("tables", "directive"), [
    ({"switched_off": [NEVER]}, 1),
    ({"switched_off": [NEVER], "definitions": []}, 1),
    # A branch that some unit has, inside or around one that none has.
    ({"switched_off": [("src/a.cpp", 2, 0, "sometimes"), NEVER]}, 1),
    ({"switched_off": [("src/a.cpp", 2, 0, "never"), NEVER]}, 1),  # the innermost one
    # A record of another line or file.
    ({"switched_off": [NEVER], "expansions": [_use(1, CALLS[0], line=3, column=12)]}, 1),
    ({"switched_off": [NEVER], "plain_uses": [("src/log.h", 2, "OTHER")]}, 1),
    ({"switched_off": [NEVER], "files": [("src/a.cpp", 2, 2, 0, 0)]}, 1),
    ({"switched_off": [SOMETIMES]}, None),  # both
    ({}, None),  # nothing is recorded
    ({"switched_off": [NEVER], "files": []}, None),  # no compilation
    ({"switched_off": [NEVER], "files": [("src/a.cpp", 1, 1, 1, 0)]}, None),  # an error in an included file
    ({"switched_off": [NEVER], "errors": [("src/a.cpp", "src/a.cpp", 1, 1)]}, None),
    ({"switched_off": [NEVER], "compilations": [(2, 1, 0)]}, None),
    ({"switched_off": [NEVER], "files": [("src/a.cpp", 0, 1, 0, 0)]}, None),  # a header
    # Records that contradict it.
    ({"switched_off": [NEVER], "plain_uses": [("src/a.cpp", 2, "LOG")]}, None),
    ({"switched_off": [NEVER], "expansions": [_use(1, CALLS[0])]}, None),
])
def test_a_line_is_only_not_compiled_if_a_record_says_so_and_none_disagrees(
    tmp_path: Path, tables: dict[str, Any], directive: int | None,
) -> None:
    found = entry(_ask(), _build(tmp_path, source=SKIPPED, **{"definitions": [CALLS]} | tables))
    assert found["not_compiled"] == (directive and {"directive": directive})


def test_a_line_isnt_called_not_compiled_for_another_source(tmp_path: Path) -> None:
    tree = _review(tmp_path, {"src/log.h": HEADER, "src/a.cpp": SKIPPED + b"\n"})
    build = Build(*_write(tmp_path, source=SKIPPED, definitions=[CALLS], switched_off=[NEVER]), tree)
    assert entry(_ask(), build)["not_compiled"] is None


OTHER = ("src/a.cpp:3:1:OTHER", "OTHER", "file", "src/a.cpp", 3, "OTHER", "")


@pytest.mark.parametrize("tables", [
    {"plain_uses": [("src/a.cpp", 2, "OTHER")]},
    {"lookups": [("src/a.cpp", 2, "OTHER")]},
    {"definitions": [CALLS, (*OTHER[:4], 2, *OTHER[5:])]},
    {"expansions": [_use(1, OTHER[0], column=10)], "definitions": [CALLS, OTHER]},
    # In another line of the same branch.
    {"plain_uses": [("src/a.cpp", 3, "OTHER")], "branches": [("src/a.cpp", 1, 2, 3, "no")]},
])
def test_a_line_isnt_called_not_compiled_if_any_other_name_has_a_record_there(tmp_path: Path, tables: dict[str, Any]) -> None:
    found = entry(_ask(), _build(tmp_path, source=SKIPPED, switched_off=[NEVER], **{"definitions": [CALLS]} | tables))
    assert (found["not_compiled"], found["not_settled_because"][-1]) == (None, "switched_off_contradicted")


@pytest.mark.parametrize(("first", "found"), [
    *((text, True) for text in (b"#if A", b"#ifdef A", b"#ifndef A", b"#elif A", b"#elifdef A", b"#elifndef A", b"#else",
                                b" \t# \tif(A)", b"\xef\xbb\xbf#if A")),
    *((text, False) for text in (b"", b"int a;", b"#endif", b"#define A", b"#iffy", b"// #if A")),
])
def test_the_directive_must_be_in_the_archived_line(tmp_path: Path, first: bytes, found: bool) -> None:
    source = SOURCE.replace(b"int a;", first)
    place = entry(_ask(), _build(tmp_path, source=source, definitions=[CALLS], switched_off=[NEVER]))
    assert (place["not_compiled"] is not None, "directive_not_found" in place["not_settled_because"]) == (found, not found)


def test_a_front_end_that_counts_the_lines_in_another_way_proves_nothing(tmp_path: Path) -> None:
    # It doesn't end a line at the lone CR.
    source = b"int a;\rint b;\n#if A\n\tLOG(x);\n\tLOG(y);\n#endif\n"
    build = _build(tmp_path, source=source, definitions=[CALLS], switched_off=[("src/a.cpp", 4, 2, "never")],
                   branches=[("src/a.cpp", 2, 3, 4, "no")])
    assert entry(_ask(4), build)["not_compiled"] is None
    found = branches_row("src/a.cpp", build)
    assert (found["not_compiled"], found["reasons"]) == (None, ["directive_not_found"])


@pytest.mark.parametrize(("argument", "dropped"), [
    ((2, 1, 2, 20, ""), True),  # one unit drops the argument with the place
    ((2, 1, 2, 20, "10"), True),  # it expands only the other use in the line
    ((2, 1, 2, 20, "2 10"), False),
    ((2, 9, 2, 20, ""), False),  # the place isn't in this argument
    ((1, 5, 3, 1, ""), True),
])
def test_an_argument_that_only_some_units_expand(tmp_path: Path, argument: tuple[Any, ...], dropped: bool) -> None:
    build = _build(tmp_path, definitions=[CALLS], expansions=[_use(1, CALLS[0])],
                   unexpanded_arguments=[("src/a.cpp", 2, "LOG", *argument)])
    found = entry(_ask(), build)
    assert (found["reasons"], found["settled"]) == (["not_expanded_in_some_units"] if dropped else [], not dropped)


@pytest.mark.parametrize(("files", "errors", "counts", "reasons"), [
    ((1, 1, 0, 3), [], (0, 0, 3, []), []),
    ((1, 1, 0, 0), [("src/a.cpp", 4, 1), ("src/a.cpp", 9, 1)], (2, 0, 0, []), ["compile_errors"]),
    ((1, 1, 1, 0), [("inc/bad.h", 4, 1)], (0, 1, 0, ["inc/bad.h"]), ["errors_in_unit"]),
    ((0, 5, 2, 1), [("inc/bad.h", 4, 2), ("src/a.cpp", 7, 2), ("", 0, 2)], (1, 2, 1, ["inc/bad.h"]),
     ["compile_errors", "errors_in_unit"]),
])
def test_errors_are_told_apart_and_keep_the_expansions(
    tmp_path: Path, files: tuple[int, ...], errors: list[tuple[Any, ...]], counts: tuple[Any, ...], reasons: list[str],
) -> None:
    build = _build(tmp_path, files=[("src/a.cpp", *files)], definitions=[CALLS], expansions=[_use(1, CALLS[0])],
                   errors=[("src/a.cpp", *error) for error in errors])
    found = entry(_ask(), build)
    assert found["errors"] == dict(zip(("in_file", "in_units", "elsewhere", "other_files"), counts))
    assert (_bodies(found), found["reasons"], found["extraction_errors"]) == (["write(x)"], reasons, counts[0])
    assert (found["state"], found["settled"]) == (("incomplete", False) if reasons else ("expanded", True))


@pytest.mark.parametrize(("files", "hidden", "because"), [
    ((1, 1, 0, 0), 1, []),
    # One known reader, but another unit can have read a header without a trace of it: some have errors.
    ((0, 1, 0, 0), 0, ["header", "units_unknown"]),
    ((0, 1, 0, 3), 0, ["header", "units_unknown"]),
    ((0, 1, 0, 0), 1, ["header", "units_unknown"]),
    ((2, 2, 0, 0), 0, ["units_unknown"]),
    # Compiled once, and included by another unit.
    ((1, 2, 0, 0), 0, ["units_unknown"]),
])
def test_units_are_only_told_if_one_can_have_read_the_file(
    tmp_path: Path, files: tuple[int, ...], hidden: int, because: list[str],
) -> None:
    build = _build(tmp_path, files=[("src/a.cpp", *files)], compilations=[(3, 0, hidden)], definitions=[CALLS],
                   expansions=[_use(1, CALLS[0])])
    found = entry(_ask(), build)
    assert (found["units"], found["settled"]) == (None if because else {"compiled": 1, "expanded": 1}, not because)
    assert found["not_settled_because"] == because


def test_other_limits_keep_the_expansions(tmp_path: Path) -> None:
    build = _build(tmp_path, compilations=[(2, 1, 0)], definitions=[CALLS], switched_off=[("src/a.cpp", 2, 1, "sometimes")],
                   plain_uses=[("src/a.cpp", 2, "LOG")], expansions=[_use(1, CALLS[0], told="partly_recorded")])
    found = entry(_ask(), build)
    assert found["not_settled_because"] == found["reasons"] == [
        "some_compilation_stopped", "switched_off_in_some_units", "function_or_variable", "partly_recorded"]
    assert [use["generated"] for use in found["expansions"]] == [None]


@pytest.mark.parametrize(("reviewed", "matches", "because"), [
    (SOURCE, True, []), (SOURCE + b"\n", False, ["source_differs"]), (None, None, ["source_not_compared"])])
def test_a_place_is_only_settled_for_the_reviewed_source(
    tmp_path: Path, reviewed: bytes | None, matches: bool | None, because: list[str],
) -> None:
    tree = _review(tmp_path, {"src/log.h": HEADER} | ({} if reviewed is None else {"src/a.cpp": reviewed}))
    found = entry(_ask(), Build(*_write(tmp_path, definitions=[CALLS], expansions=[_use(1, CALLS[0])]), tree))
    assert (found["source_matches"], found["not_settled_because"], found["settled"]) == (matches, because, not because)


# What the source archive has besides the two files. The unit reads config.h by an option and deep.h through it.
OTHERS = {"src/config.h": b"#define LEVEL 1\n", "inc/Deep.h": b"#define SINK 1\n", "src/b.cpp": b"int b;\n"}


@pytest.mark.parametrize(("changed", "because"), [
    ({}, []),
    ({"src/log.h": b"\n\n#define LOG(x) ((void)0)\n"}, ["definition_source_differs"]),
    ({"src/log.h": None}, ["definition_source_not_compared"]),
    ({"inc/Deep.h": b"#define SINK 2\n"}, ["definition_source_differs"]),  # of the nested macro
    ({"inc/Deep.h": None}, ["definition_source_not_compared"]),
    ({"src/config.h": b"#define LEVEL 0\n"}, ["included_source_differs"]),
    ({"src/config.h": None}, ["included_source_missing"]),
    ({"src/b.cpp": b"int c;\n"}, ["source_differs_elsewhere"]),
    ({"src/b.cpp": None}, []),  # another unit reads it, and this one doesn't
    ({"inc/Deep.h": None, "inc/deep.h": OTHERS["inc/Deep.h"]}, []),
])
def test_a_place_is_only_settled_if_the_other_files_are_the_reviewed_ones(
    tmp_path: Path, changed: dict[str, bytes | None], because: list[str],
) -> None:
    sink = ("inc/deep.h:1:1:SINK", "SINK", "file", "inc/deep.h", 1, "SINK", "1")
    results = _write(tmp_path, others=OTHERS, definitions=[CALLS, sink], expansions=[_use(1, CALLS[0])],
                     nested_expansions=[(1, sink[0], 1)],
                     starts=[("src/a.cpp", "src/a.cpp"), ("src/a.cpp", "src/config.h"), ("src/b.cpp", "src/b.cpp")],
                     includes=[("src/a.cpp", "src/log.h"), ("src/config.h", "inc/deep.h"), ("inc/deep.h", "src/config.h"),
                               ("inc/deep.h", "D:/sdk/stdio.h")])
    reviewed = {"src/a.cpp": SOURCE, "src/log.h": HEADER} | OTHERS | changed
    build = Build(*results, _review(tmp_path, {path: text for path, text in reviewed.items() if text is not None}))
    found = entry(_ask(), build)
    assert (found["not_settled_because"], found["settled"], found["reasons"]) == (because, not because, [])
    assert build.compared is not None and len(build.compared) == 5
    assert sum(state != "same" for state in build.compared.values()) == (0 if "inc/deep.h" in changed else len(changed))


@pytest.mark.parametrize("tables", [
    {"includes": []},  # nothing tells how the unit read the definition
    {"others": {"src/hidden.h": b""}},  # nothing tells which unit read this file, and the reviewed source doesn't have it
])
def test_a_file_that_no_include_explains_is_a_reason(tmp_path: Path, tables: dict[str, Any]) -> None:
    found = entry(_ask(), _build(tmp_path, definitions=[CALLS], expansions=[_use(1, CALLS[0])], **tables))
    assert (found["not_settled_because"], found["settled"]) == (["unknown_includes"], False)


@pytest.mark.parametrize("starts", [[], [("src/a.cpp", "src/log.h")]])
def test_a_compiled_file_without_its_start_isnt_settled(tmp_path: Path, starts: list[tuple[str, str]]) -> None:
    inside = ("src/a.cpp:1:1:LOG", "LOG", "file", "src/a.cpp", 1, "LOG(x)", "")
    found = entry(_ask(), _build(tmp_path, definitions=[inside], expansions=[_use(1, inside[0])], starts=starts))
    assert (found["not_settled_because"], found["settled"]) == (["unknown_includes"], False)


LEFT_OUT = {"exclusions": {"patterns": ["packages/", "local.h"]}, "jobs": {"job_inference_security_review": {"settings": {
    "source_dispositions": {"vendored": ["Zip/**", "src/zip/**"], "sdk": ["**/sdk/**"], "test": ["Checks/**"]}}}}}
NOT_REVIEWED, MISSING = ["included_source_not_reviewed"], ["included_source_missing"]


@pytest.mark.parametrize(("configuration", "missing", "kept", "because", "unexplained"), [
    # Each by its own table; the archive has the file as the build wrote its path.
    (LEFT_OUT, ["packages/one/a.h", "Zip/zip.h", "Tools/sdk/b.h"], [], NOT_REVIEWED, []),
    (LEFT_OUT, ["Zip/zip.h", "config.h"], [], MISSING, ["config.h"]),
    (LEFT_OUT, ["Zip/zip.h", "Game/config.h"], [], MISSING, ["Game/config.h"]),
    # A file in the root folder has no folder that the review could leave out.
    (LEFT_OUT, ["Zip/zip.h", "local.h"], [], MISSING, ["local.h"]),
    (LEFT_OUT, ["Zip/zip.h", "src/config.h"], [], MISSING, ["src/config.h"]),
    # The patterns name them, but the reviewed source has a part of the folder, also with other capitals.
    (LEFT_OUT, ["src/zip/zip.h"], [], MISSING, ["src/zip/zip.h"]),
    (LEFT_OUT, ["Zip/zip.h", "packages/a.h"], ["zip/readme.txt"], MISSING, ["Zip/zip.h"]),
    # Only the first two classes explain a file, and nothing does without a configuration.
    (LEFT_OUT, ["Checks/a.h"], [], MISSING, ["Checks/a.h"]),
    ({}, ["Zip/zip.h"], [], MISSING, ["Zip/zip.h"]),
])
def test_missing_files_are_only_not_reviewed_if_the_configuration_explains_all(
    tmp_path: Path, configuration: dict[str, Any], missing: list[str], kept: list[str], because: list[str], unexplained: list[str],
) -> None:
    results = _write(tmp_path, others=dict.fromkeys(missing, b""), definitions=[CALLS], expansions=[_use(1, CALLS[0])],
                     includes=[("src/a.cpp", "src/log.h"), *(("src/log.h", path.lower()) for path in missing)])
    tree = _review(tmp_path, {"src/a.cpp": SOURCE, "src/log.h": HEADER} | dict.fromkeys(kept, b""))
    build = Build(*results, tree, left_out(configuration))
    found = entry(_ask(), build)
    # A consumer may accept the row only if this is the whole list.
    assert (found["not_settled_because"], found["settled"], build.unexplained) == (because, False, unexplained)


def test_an_unexplained_file_of_another_unit_counts_for_the_whole_build(tmp_path: Path) -> None:
    results = _write(tmp_path, others={"Zip/zip.h": b"", "src/config.h": b""}, definitions=[CALLS], expansions=[_use(1, CALLS[0])],
                     starts=[("src/a.cpp", "src/a.cpp"), ("src/b.cpp", "src/config.h")],
                     includes=[("src/a.cpp", "src/log.h"), ("src/log.h", "zip/zip.h")])
    tree = _review(tmp_path, {"src/a.cpp": SOURCE, "src/log.h": HEADER})
    assert entry(_ask(), Build(*results, tree, left_out(LEFT_OUT)))["not_settled_because"] == MISSING


def test_the_definition_in_a_file_that_isnt_reviewed_is_another_reason(tmp_path: Path) -> None:
    inside = ("zip/zip.h:1:1:LOG", "LOG", "file", "zip/zip.h", 1, "LOG(x)", "")
    results = _write(tmp_path, others={"Zip/zip.h": b"", "Zip/other.h": b""}, definitions=[inside], expansions=[_use(1, inside[0])],
                     includes=[("src/a.cpp", "zip/zip.h"), ("zip/zip.h", "zip/other.h"), ("src/a.cpp", "src/log.h")])
    tree = _review(tmp_path, {"src/a.cpp": SOURCE, "src/log.h": HEADER})
    assert entry(_ask(), Build(*results, tree, left_out(LEFT_OUT)))["not_settled_because"] == [
        "definition_source_not_reviewed", *NOT_REVIEWED]
    assert entry(_ask(), Build(*results, tree))["not_settled_because"] == ["definition_source_not_compared", *MISSING]


@pytest.mark.parametrize(("texts", "told", "known"), [
    (["__noop"], "nothing_recorded", True),
    (["TRACE_2", "TRACE_3", "__noop"], "nothing_recorded", True),
    (["TRACE_2(x)", "__noop"], "nothing_recorded", False),
    (["static __noop"], "nothing_recorded", False),
    (["__noop"], "part_of_code", False),
    (["int"], "nothing_recorded", False),
])
def test_a_use_that_leaves_only_noop_is_known_to_have_no_code(tmp_path: Path, texts: list[str], told: str, known: bool) -> None:
    names = ["LOG", *(f"TRACE_{number}" for number in range(2, len(texts) + 1))]
    definitions = [_define(3 + number, name, text) for number, (name, text) in enumerate(zip(names, texts))]
    build = _build(tmp_path, definitions=definitions, expansions=[(*_use(1, definitions[0][0], told=told)[:7], 0, 0, 1)],
                   nested_expansions=[(1, inner[0], depth) for depth, inner in enumerate(definitions[1:], 1)])
    found = entry(_ask(), build)
    (use,) = found["expansions"]
    assert (found["settled"], found["reasons"], use["generated"] is not None) == (known, [] if known else [told], known)


def test_the_summary_counts_and_lists_the_missing_files(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    others = {f"Game/{number:02}.h": b"" for number in range(25)} | {"Zip/zip.h": b""}
    _, database, results = _write(tmp_path, others=others, asked=(_ask(),))
    asked, configuration = tmp_path / "asked.jsonl", tmp_path / "resolved.json"
    asked.write_text(json.dumps({"path": "src/a.cpp", "line": 2, "column": 2, "macro": "LOG", "builds": ["app"]}), encoding="utf-8")
    configuration.write_text(json.dumps(LEFT_OUT), encoding="utf-8")
    tree = _review(tmp_path, {"src/a.cpp": SOURCE, "src/log.h": HEADER + b"\n"})
    assert main(["join", "--asked", str(asked), "--output", str(tmp_path / "out"), "--source-root", str(tree),
                 "--configuration", str(configuration), "--build", "app", str(database), str(results)]) == 0
    assert json.loads(capsys.readouterr().out)["archived files in the reviewed source"] == {"app": {
        "same": 1, "differs": 1, "missing": 26, "missing_explained": 1, "missing_unexplained": 25,
        "unexplained_paths": [f"Game/{number:02}.h" for number in range(20)]}}


def _change(path: Path, old: str, new: str) -> None:
    text = path.read_bytes().decode()
    assert old in text
    path.write_bytes(text.replace(old, new, 1).encode())


@pytest.mark.parametrize(("table", "old", "new", "message"), [
    ("errors", TABLES["errors"], "", "header"),
    ("errors", "path,error_path", "error_path,path", "header"),
    ("expansions", ",1,4,1\r\n", ",1", "row 1 has 8 columns"),
    ("expansions", "1,src", '1,"src', "expansions"),
    ("plain_uses", "src/a.cpp,2,LOG\r\n", "", "another number of rows for plain_uses"),
    ("row_counts", "calls,1\r\n", "", "another number of rows for calls"),
    ("plain_uses", "LOG\r\n", "LOG", "the last row has no end"),
    ("switched_off", "sometimes", "some", "compiled can't be 'some'"),
    ("expansions", "yes", "ye", "told can't be 'ye'"),
    ("calls", "macro", "", "kind can't be ''"),
    ("calls", ",1\r\n", ",2\r\n", "virtual can't be '2'"),
    ("definitions", ",file,", ",disk,", "origin can't be 'disk'"),
])
def test_a_cut_table_is_an_error(tmp_path: Path, table: str, old: str, new: str, message: str) -> None:
    _, database, results = _write(tmp_path, definitions=[CALLS], expansions=[_use(1, CALLS[0])],
                                  plain_uses=[("src/a.cpp", 2, "LOG")],
                                  calls=[(1, "write", "macro", 1)], switched_off=[("src/a.cpp", 2, 1, "sometimes")])
    _change(results / f"{table}.csv", old, new)
    with pytest.raises(ValueError, match=message):
        seal(tmp_path / "app/places.csv", database, results)
    with pytest.raises(ValueError, match=message):
        Build("app", database, results)


def test_a_table_or_a_database_that_isnt_the_sealed_one_is_an_error(tmp_path: Path) -> None:
    _, database, results = _write(tmp_path, definitions=[CALLS], expansions=[_use(1, CALLS[0])])
    _, other, _ = _write(tmp_path, "other", source=b"int b;\n")
    with pytest.raises(ValueError, match="src.zip"):
        Build("app", other, results)
    _change(results / "definitions.csv", "write(x)", "erase(x)")
    with pytest.raises(ValueError, match="definitions.csv"):
        Build("app", database, results)
    (results / "calls.csv").unlink()
    with pytest.raises(FileNotFoundError):
        Build("app", database, results)
    with pytest.raises(ValueError, match="another database"):
        Build(*_write(tmp_path, "strange", compiled_files=[("src/missing.cpp",)]))


def test_the_commands_write_the_places_and_an_entry_for_each_named_build(tmp_path: Path) -> None:
    asked = (_ask(builds=("app", "tool")), _ask(column=10, builds=("tool",)))
    _write(tmp_path, asked=asked, definitions=[CALLS], expansions=[_use(1, CALLS[0])])
    _write(tmp_path, "tool", asked=asked)
    _write(tmp_path, "older", asked=(_ask(3, 12),))
    listed, output = tmp_path / "asked.jsonl", tmp_path / "out"
    listed.write_text("".join(json.dumps({"path": each.path, "line": each.line, "column": each.column, "macro": each.macro,
                                          "builds": each.builds}) + "\n" for each in asked), encoding="utf-8")
    assert main(["places", "--asked", str(listed), "--output", str(output)]) == 0
    assert output.read_bytes() == b"src/a.cpp,2,LOG\n"

    def join(*builds: tuple[str, str]) -> list[dict[str, Any]]:
        named = [["--build", name, str(tmp_path / folder / "db"), str(tmp_path / folder / "results")] for name, folder in builds]
        assert main(["join", "--asked", str(listed), "--output", str(output), *(word for each in named for word in each)]) == 0
        return [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]

    assert [[(each["build"], each["state"]) for each in found["builds"]] for found in join(("app", "app"), ("tool", "tool"))] == [
        [("app", "expanded"), ("tool", "no_invocation")], [("tool", "no_invocation")]]
    with pytest.raises(SystemExit):
        join(("app", "app"))
    with pytest.raises(SystemExit):
        join(("app", "app"), ("tool", "tool"), ("tool", "app"))
    with pytest.raises(ValueError, match="another list"):
        join(("app", "app"), ("tool", "older"))


def test_a_wrong_place_is_an_error(tmp_path: Path) -> None:
    asked = tmp_path / "asked.jsonl"
    asked.write_text('{"path": "a.cpp", "line": 1, "column": 1, "macro": "LOG(.*", "builds": ["app"]}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="asked.jsonl:1"):
        read_asked(asked)


BRANCHES = [("src/a.cpp", 9, 10, 12, "both"), ("src/a.cpp", 1, 2, 3, "no"), ("src/a.cpp", 4, 5, 8, "yes"),
            ("src/a.cpp", 13, 14, 20, "unknown")]
BRANCHED = b"\n".join({1: b"#if A", 4: b"#else", 9: b"# elif B", 13: b"#elifdef C", 21: b"#endif"}.get(line, b"") for line in range(1, 22))


def test_the_branches_of_a_file_and_the_lines_that_are_left_out(tmp_path: Path) -> None:
    assert branches_row("src/a.cpp", _build(tmp_path, source=BRANCHED, branches=BRANCHES)) == {
        "schema": "appsec-review/compiled-branches/1", "path": "src/a.cpp", "build": "app",
        "source_sha256": hashlib.sha256(BRANCHED).hexdigest(), "source_matches": True, "compiled": 1, "reasons": [],
        "not_compiled": [{"first": 2, "last": 3, "directive": 1}], "contradicted": [],
        "branches": [{"directive": 1, "first": 2, "last": 3, "taken": "no"}, {"directive": 4, "first": 5, "last": 8, "taken": "yes"},
                     {"directive": 9, "first": 10, "last": 12, "taken": "both"},
                     {"directive": 13, "first": 14, "last": 20, "taken": "unknown"}],
    }


@pytest.mark.parametrize(("tables", "contradicted"), [
    ({"plain_uses": [("src/a.cpp", 2, "LOG")]}, True),
    ({"lookups": [("src/a.cpp", 3, "LOG")]}, True),
    ({"definitions": [OTHER]}, True),
    ({"definitions": [CALLS], "expansions": [_use(1, CALLS[0])]}, True),
    ({"definitions": [CALLS]}, False),  # in line 3 of another file
    ({"plain_uses": [("src/a.cpp", 1, "LOG"), ("src/a.cpp", 4, "LOG")]}, False),
])
def test_a_range_with_a_record_inside_is_left_out_and_listed(tmp_path: Path, tables: dict[str, Any], contradicted: bool) -> None:
    branches = [*BRANCHES, ("src/a.cpp", 13, 14, 20, "no")]
    found = branches_row("src/a.cpp", _build(tmp_path, source=BRANCHED, branches=branches, **tables))
    first, second = {"first": 2, "last": 3, "directive": 1}, {"first": 14, "last": 20, "directive": 13}
    assert (found["not_compiled"], found["contradicted"], found["reasons"]) == (
        ([second], [first], []) if contradicted else ([first, second], [], []))


@pytest.mark.parametrize("line", [1, 4, 13, 21])
def test_every_directive_of_a_file_must_be_in_the_archived_source(tmp_path: Path, line: int) -> None:
    lines = BRANCHED.split(b"\n")
    lines[line - 1] = b"int a;"
    found = branches_row("src/a.cpp", _build(tmp_path, source=b"\n".join(lines), branches=BRANCHES))
    assert (found["not_compiled"], found["reasons"], len(found["branches"])) == (None, ["directive_not_found"], 4)


ERROR = [("src/a.cpp", "src/a.cpp", 1, 1)]


@pytest.mark.parametrize(("path", "tables", "reasons", "recorded"), [
    # A header, an error in the file or in another one of its unit, or a compilation of the build that stopped.
    ("src/a.cpp", {"files": [("src/a.cpp", 0, 1, 0, 0)]}, ["header"], 1),
    ("src/a.cpp", {"errors": ERROR}, ["compile_errors"], 1),
    ("src/a.cpp", {"files": [("src/a.cpp", 1, 1, 1, 0)]}, ["errors_in_unit"], 1),
    ("src/a.cpp", {"compilations": [(2, 1, 0)]}, ["some_compilation_stopped"], 1),
    ("src/a.cpp", {"starts": []}, ["unknown_includes"], 1),
    ("src/a.cpp", {"files": [("src/a.cpp", 1, 1, 0, 0), ("src/A.cpp", 1, 1, 0, 0)]}, ["ambiguous_file"], 0),
    ("src/a.cpp", {"files": []}, ["only_in_archive"], 0),
    ("src/other.cpp", {}, ["not_in_database"], 0),
])
def test_what_a_file_leaves_out_is_unknown_with_a_reason(
    tmp_path: Path, path: str, tables: dict[str, Any], reasons: list[str], recorded: int,
) -> None:
    found = branches_row(path, _build(tmp_path, source=BRANCHED, branches=BRANCHES[1:2], **tables))
    assert (found["not_compiled"], found["reasons"], len(found["branches"])) == (None, reasons, recorded)


@pytest.mark.parametrize(("reviewed", "configuration", "reasons", "known"), [
    ({"src/a.cpp": b"other"}, LEFT_OUT, ["source_differs", *NOT_REVIEWED], False),
    ({"src/log.h": b"other"}, LEFT_OUT, ["included_source_differs", *NOT_REVIEWED], False),
    ({}, LEFT_OUT, NOT_REVIEWED, True),
    ({}, {}, MISSING, False),
    (None, LEFT_OUT, ["source_not_compared"], False),
])
def test_other_source_can_change_which_lines_are_left_out(
    tmp_path: Path, reviewed: dict[str, bytes] | None, configuration: dict[str, Any], reasons: list[str], known: bool,
) -> None:
    results = _write(tmp_path, source=BRANCHED, others={"Zip/zip.h": b""}, branches=BRANCHES,
                     includes=[("src/a.cpp", "src/log.h"), ("src/log.h", "zip/zip.h")])
    tree = None if reviewed is None else _review(tmp_path, {"src/a.cpp": BRANCHED, "src/log.h": HEADER} | reviewed)
    found = branches_row("src/a.cpp", Build(*results, tree, left_out(configuration)))
    assert (found["reasons"], found["not_compiled"] is not None) == (reasons, known)


def test_the_commands_ask_for_files_and_write_a_row_for_each_file_and_build(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    asked, files, output = tmp_path / "asked.jsonl", tmp_path / "files.jsonl", tmp_path / "branches.jsonl"
    asked.write_text(json.dumps(vars(_ask()) | {"builds": ["app"]}) + "\n", encoding="utf-8")
    files.write_text("".join(json.dumps({"path": path, "line": 3, "builds": builds}) + "\n" for path, builds in (
        ("src/a.cpp", ["app"]), ("src/a.cpp", ["app", "tool"]), ("src/B.cpp", ["tool"]))), encoding="utf-8")
    assert read_files(files) == [("src/a.cpp", "app"), ("src/a.cpp", "tool"), ("src/B.cpp", "tool")]
    main(["places", "--asked", str(asked), "--files", str(files), "--output", str(tmp_path / "places.csv")])
    places = (tmp_path / "places.csv").read_bytes()
    assert places == b"src/a.cpp,0,#\nsrc/a.cpp,2,LOG\nsrc/b.cpp,0,#\n"
    builds: list[str] = []
    for name in ("app", "tool"):
        _, database, results = _write(
            tmp_path, name, branches=BRANCHES, switched_off=[NEVER], plain_uses=[("src/a.cpp", 2, "OTHER")] if name == "tool" else [],
            source=BRANCHED.replace(b"#if A\n", b"#if A\n LOG(x);", 1),
            asked_places=[tuple(line.split(",")) for line in places.decode().splitlines()])
        (tmp_path / name / "places.csv").write_bytes(places)
        seal(tmp_path / name / "places.csv", database, results)
        builds += ["--build", name, str(database), str(results)]
    join = ["join", "--asked", str(asked), "--output", str(tmp_path / "facts.jsonl"), *builds]
    main([*join, "--files", str(files), "--files-output", str(output)])
    rows = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
    assert [(each["path"], each["build"], len(each["branches"])) for each in rows] == [
        ("src/a.cpp", "app", 4), ("src/a.cpp", "tool", 4), ("src/B.cpp", "tool", 0)]
    assert json.loads(capsys.readouterr().out)["not compiled, but another record is there"] == {
        "app": {"places": 0, "ranges": 0}, "tool": {"places": 0, "ranges": 1}}
    with pytest.raises(ValueError, match="another list"):
        main(join)


@pytest.mark.parametrize("text", ['{"path": "a.cpp"}', '{"path": "", "builds": ["app"]}', '{"path": "a.cpp", "builds": []}', "[]", "{"])
def test_a_wrong_line_in_the_asked_files_is_an_error(tmp_path: Path, text: str) -> None:
    (tmp_path / "files.jsonl").write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match="files.jsonl:1: not an asked file"):
        read_files(tmp_path / "files.jsonl")
