"""The rows that the producer of the macro facts writes, and what is read from them."""
from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path
import zipfile

import pytest

from appsec_review.codeql import macro_facts as producer
from appsec_review.owasp_workbench import recorded_expansions as facts

from .test_macros import MAIN, USE
from .test_recorded_expansions import FILES, LOUD, QUIET, tabled

# Written by the producer's row(); test_the_stored_rows_are_the_ones_the_producer_writes makes them again.
ROWS = json.loads((Path(__file__).parents[2] / "fixtures/codeql/macro_expansion_rows.json").read_text(encoding="utf-8"))
ONCE, TWICE, HERE = [(MAIN, 1, 1, 0, 0)], [(MAIN, 2, 2, 0, 0)], [(MAIN, 3, "REPORT_ERROR")]
LIBRARY = "lib/far.h"
# What the client's compiler run says in each case. The server's is always the plain one.
CASES = {
    "one unit": {},
    "included file not explained": {"includes": [(MAIN, "app/report.h"), (MAIN, LIBRARY)]},
    "included file left out": {"includes": [(MAIN, "app/report.h"), (MAIN, LIBRARY)], "left_out": True},
    "included file left out, several units": {
        "includes": [(MAIN, "app/report.h"), (MAIN, LIBRARY)], "left_out": True, "files": TWICE},
    "several units": {"files": TWICE},
    "left out in some units": {"files": TWICE, "switched_off": [(MAIN, 3, 2, "sometimes")]},
    "another name in some units": {"files": TWICE, "plain_uses": HERE},
    "error": {"files": [(MAIN, 1, 1, 1, 0)], "errors": [(MAIN, MAIN, 4, 1)]},
    "not used": {"switched_off": [(MAIN, 3, 2, "never")], "expansions": []},
}

# The producer only believes a branch whose directive is in the source.
SOURCES = {"not used": '#include "report.h"\n#ifdef UNSET\n    REPORT_ERROR("failed", 1);\n#endif\n'}


def database(folder, asked, name, text, line, calls, tables, source):
    """A decoded query result with one use of the macro, as the producer reads it."""
    archive, results, places = folder / name / "db", folder / name / "results", folder / name / "places.csv"
    archive.mkdir(parents=True)
    results.mkdir()
    (archive / "codeql-database.yml").write_text("---\nsourceLocationPrefix: /work/tree\ncolumnKind: utf8\n", encoding="utf-8")
    with zipfile.ZipFile(archive / "src.zip", "w") as sources:
        for path, content in (FILES | {MAIN: source}).items():
            sources.writestr(f"work/tree/{path}", content)
            reviewed = folder / "tree" / path
            reviewed.parent.mkdir(parents=True, exist_ok=True)
            reviewed.write_bytes(content.encode())
        if (MAIN, LIBRARY) in tables.get("includes", ()):
            sources.writestr(f"work/tree/{LIBRARY}", "int far(int);\n")
    places.write_bytes(producer.places_csv([asked]))
    known = f"app/report.h:{line}:1:REPORT_ERROR"
    tables = {"files": ONCE, "starts": [(path, MAIN) for path in FILES], "includes": [(MAIN, "app/report.h")], "compilations": [(1, 0, 0)], "compiled_files": [(MAIN,)], "asked_places": HERE,
              "definitions": [(known, "REPORT_ERROR", "file", "app/report.h", line, *text)], "calls": calls,
              "expansions": [(1, MAIN, 3, 5, "REPORT_ERROR", known, "yes", 1, len(calls), 1)]} | tables
    tables["row_counts"] = [(table, len(tables.get(table, []))) for table in producer.TABLES if table != "row_counts"]
    for table, header in producer.TABLES.items():
        with (results / f"{table}.csv").open("w", encoding="utf-8", newline="") as stream:
            csv.writer(stream).writerows([header.split(","), *tables.get(table, [])])
    producer.seal(places, archive, results)
    return producer.Build(name, archive, results, folder / "tree", lambda path: "left_out" in tables and path == LIBRARY)


def test_the_stored_rows_are_the_ones_the_producer_writes(tmp_path):
    asked = producer.Asked(MAIN, 3, 5, "REPORT_ERROR", ("client", "server"))
    made = {case: producer.row(asked, {
        "client": database(tmp_path / str(number), asked, "client", QUIET, 3, [(1, "note", "argument", 0)], tables, SOURCES.get(case, USE)),
        "server": database(tmp_path / str(number), asked, "server", LOUD, 5, [(1, "ops::write", "macro", 1)], {}, SOURCES.get(case, USE)),
    }) for number, (case, tables) in enumerate(CASES.items())}
    assert facts.SCHEMA == producer.SCHEMA and json.loads(json.dumps(made)) == ROWS


def read(tmp_path, name):
    entries, _summary = tabled(tmp_path, ROWS[name], sha256=hashlib.sha256(SOURCES.get(name, USE).encode()).hexdigest())
    return entries


def test_a_row_of_the_producer_that_is_settled_gives_the_definitions(tmp_path):
    entry, = read(tmp_path, "one unit")
    assert [(item["builds"], item["line"], item["calls"], item.get("argument_calls"), item.get("calls_virtual"))
            for item in entry["definitions"]] == [
        (["client"], 3, [], ["note"], None), (["server"], 5, ["ops::write"], None, ["ops::write"])]
    assert "not_established" not in entry


def test_a_row_of_the_producer_whose_unreviewed_files_are_all_explained_is_accepted_and_marked(tmp_path):
    client = ROWS["included file left out"]["builds"][0]
    assert (client["settled"], client["not_settled_because"]) == (False, ["included_source_not_reviewed"])
    entry, = read(tmp_path, "included file left out")
    assert [item.get("included_files") for item in entry["definitions"]] == [facts.INCLUDED_FILES, None]
    assert "not_established" not in entry


@pytest.mark.parametrize(("case", "reasons"), [
    ("included file left out, several units", ["units unknown", "included source not reviewed"]),
    ("included file not explained", ["included source missing"]),
    ("several units", ["units unknown"]), ("left out in some units", ["units unknown", "switched off in some units"]),
    ("another name in some units", ["units unknown", "function or variable"])], ids=["left-out-and-units", "included", "units", "left-out", "name"])
def test_a_row_of_the_producer_that_is_not_settled_is_shown_with_its_reason(tmp_path, case, reasons):
    settled, possible = read(tmp_path, case)
    client, _server = settled["definitions"]
    assert client["limit"] == f"{facts.NOT_SETTLED}: {'; '.join(reasons)}" and "calls" not in client
    assert settled["not_established"] == [{"builds": ["client"], "lines": [3], "reason": client["limit"]}]
    assert possible["kind"] == "macro"


def test_a_row_of_the_producer_without_a_definition_names_the_reason(tmp_path):
    settled, possible = read(tmp_path, "error")
    assert [item["builds"] for item in settled["definitions"]] == [["server"]] and possible["kind"] == "macro"
    assert settled["not_established"] == [
        {"builds": ["client"], "lines": [3], "reason": f"{facts.INCOMPLETE} (units unknown; compile errors; errors in unit)"}]


def test_a_row_of_the_producer_for_a_line_that_a_build_leaves_out_says_so_for_that_build_only(tmp_path):
    entry, = read(tmp_path, "not used")
    assert [item["builds"] for item in entry["definitions"]] == [["server"]] and "not_established" not in entry
    assert entry["not_compiled"] == [{"builds": ["client"], "lines": [3], "directive": 2}]
