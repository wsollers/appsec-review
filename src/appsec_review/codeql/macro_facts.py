"""Joins a list of asked macro uses with the results of ``rules/codeql-macro-facts/cpp/macros.ql``.

``places`` writes the asked list in the form that the query reads, ``join`` writes one JSON row for each asked place.
See ``docs/architecture/macro-facts.md``.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any, Iterable
import zipfile

import yaml

SCHEMA = "appsec-review/macro-expansion/1"
TABLES = ("expansions", "nested_expansions", "definitions", "calls", "lookups", "plain_uses", "unexpanded_arguments", "files",
          "errors", "switched_off")
NAME = re.compile(r"[A-Za-z_]\w*", re.ASCII)
Row = dict[str, str]


@dataclass(frozen=True)
class Asked:
    """One asked macro use. ``line`` and ``column`` start at 1, and ``column`` counts characters."""

    path: str
    line: int
    column: int
    macro: str
    builds: tuple[str, ...]


def read_asked(path: Path) -> list[Asked]:
    asked = []
    for number, text in enumerate(path.read_text(encoding="utf-8").split("\n"), 1):
        if not text.strip():
            continue
        try:
            row = json.loads(text)
            place = Asked(row["path"], int(row["line"]), int(row["column"]), row["macro"], tuple(row["builds"]))
            if min(place.line, place.column) < 1 or not place.path or not place.builds or not NAME.fullmatch(place.macro):
                raise ValueError("needs a path, a line, a column, the name of a macro and builds")
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError(f"{path}:{number}: not an asked place: {error!r}") from error
        asked.append(place)
    return asked


def write_places(asked: Iterable[Asked], path: Path) -> int:
    """The CSV for ``--external=askedPlaces=?``: without a header, each line and name once."""
    places = sorted({(place.path.lower(), place.line, place.macro) for place in asked})
    with path.open("w", encoding="utf-8", newline="") as stream:
        csv.writer(stream, lineterminator="\n").writerows(places)
    return len(places)


class Archive:
    """The source files as the database keeps them."""

    def __init__(self, database: Path) -> None:
        prefix = yaml.safe_load((database / "codeql-database.yml").read_text(encoding="utf-8"))["sourceLocationPrefix"]
        self.prefix = prefix.replace("\\", "/").replace(":", "_").strip("/") + "/"
        self.zip = zipfile.ZipFile(database / "src.zip")
        self.names = {name.lower(): name for name in self.zip.namelist()}

    def read(self, path: str) -> bytes | None:
        name = self.names.get((self.prefix + path).lower())
        return None if name is None else self.zip.read(name)


@dataclass(frozen=True)
class Source:
    """A file of the archive."""

    sha256: str
    lines: list[bytes]

    @classmethod
    def of(cls, content: bytes) -> Source:
        return cls(hashlib.sha256(content).hexdigest(), re.split(rb"\r\n|\r|\n", content.removeprefix(b"\xef\xbb\xbf")))

    def columns(self, asked: Asked) -> list[int]:
        """The columns that the database may have for the asked place: none if the name isn't there in this file.

        The front end counts characters. If it can't decode the file, it counts bytes.
        """
        if asked.line > len(self.lines):
            return []
        text = self.lines[asked.line - 1].decode("utf-8", "surrogateescape")
        name = re.compile(rf"{asked.macro}(?!\w)")
        if not name.match(text, asked.column - 1):
            return []
        in_bytes = len(text[:asked.column - 1].encode("utf-8", "surrogateescape"))
        return [asked.column] + ([] if name.match(text, in_bytes) else [in_bytes + 1])

    def in_word(self, asked: Asked) -> bool:
        """The asked text isn't a whole name: the suffix of ``1.0F``."""
        text = self.lines[asked.line - 1].decode("utf-8", "surrogateescape")
        return asked.column > 1 and re.match(r"\w", text[asked.column - 2]) is not None


class Build:
    """One database, and the folder with the decoded result tables of the query."""

    def __init__(self, name: str, database: Path, results: Path) -> None:
        self.name = name
        self.archive = Archive(database)
        self.sources: dict[str, Source | None] = {}
        csv.field_size_limit(2**31 - 1)
        tables: dict[str, list[Row]] = {}
        for table in TABLES:
            with (results / f"{table}.csv").open(encoding="utf-8", newline="") as stream:
                tables[table] = list(csv.DictReader(stream))
        self.files: dict[str, list[Row]] = defaultdict(list)
        for row in tables["files"]:
            self.files[row["path"].lower()].append(row)
        self.definitions = {row["definition"]: row for row in tables["definitions"]}
        self.defined = {row["name"] for row in tables["definitions"]}
        self.defined_at = {(row["path"], int(row["line"]), row["name"]) for row in tables["definitions"]}
        self.expansions: dict[tuple[str, int, int, str], list[Row]] = defaultdict(list)
        for row in tables["expansions"]:
            self.expansions[row["path"], int(row["line"]), int(row["column"]), row["name"]].append(row)
        self.nested: dict[str, list[Row]] = defaultdict(list)
        for row in sorted(tables["nested_expansions"], key=lambda row: (int(row["depth"]), row["definition"])):
            self.nested[row["expansion"]].append(row)
        self.calls: dict[tuple[str, str], set[str]] = defaultdict(set)
        for row in tables["calls"]:
            self.calls[row["expansion"], row["kind"]].add(row["target"])
        self.lines = {table: {(row["path"], int(row["line"]), row["name"]) for row in tables[table]}
                      for table in ("lookups", "plain_uses", "unexpanded_arguments")}
        self.errors: Counter[str] = Counter(row["path"] for row in tables["errors"])
        self.switched_off = {(row["path"], int(row["line"]), row["compiled"]) for row in tables["switched_off"]}

    def source(self, path: str) -> Source | None:
        if path not in self.sources:
            content = self.archive.read(path)
            self.sources[path] = None if content is None else Source.of(content)
        return self.sources[path]


def _definition(row: Row) -> dict[str, Any]:
    known, in_file = row["origin"] != "outside_source", row["origin"] == "file"
    return {"origin": row["origin"], "path": row["path"] if in_file else None, "line": int(row["line"]) if in_file else None,
            "head": row["head"] if known else None, "body": row["body"] if known else None}


def _expansion(build: Build, use: Row) -> dict[str, Any]:
    number = use["expansion"]
    calls = {kind: build.calls.get((number, kind), set()) for kind in ("macro", "argument", "never_runs")}
    return {
        "definition": _definition(build.definitions[use["definition"]]),
        "nested": [{"macro": inner["name"], "definition": _definition(inner)}
                   for inner in (build.definitions[row["definition"]] for row in build.nested.get(number, ()))],
        "generated": None if use["told"] != "yes" else {
            "statements": int(use["statements"]), "expressions": int(use["expressions"]),
            "calls": sorted(calls["macro"] - {""}), "argument_calls": sorted(calls["argument"] - {""}),
            "never_run_calls": sorted(calls["never_runs"] - {""}), "calls_through_pointer": any("" in found for found in calls.values()),
        },
    }


def entry(asked: Asked, build: Build) -> dict[str, Any]:
    """What one database says about the place. ``reasons`` names each known limit; it is empty if there is none."""
    found: dict[str, Any] = {"build": build.name, "state": "not_in_database", "source_sha256": None, "extraction_errors": None,
                             "units": None, "reasons": [], "expansions": []}
    files, source = build.files.get(asked.path.lower(), []), build.source(asked.path)
    if not files:
        return found
    if len(files) > 1:
        return found | {"state": "incomplete", "reasons": ["ambiguous_file"]}
    file, path = files[0], files[0]["path"]
    found["extraction_errors"] = build.errors[path]
    if source is None:
        return found | {"state": "incomplete", "reasons": ["no_archived_source"]}
    found["source_sha256"] = source.sha256
    columns = source.columns(asked)
    if not columns:
        return found | {"state": "incomplete", "reasons": ["other_source_text"]}
    uses = sorted(next(filter(None, (build.expansions.get((path, asked.line, column, asked.macro)) for column in columns)), []),
                  key=lambda use: int(use["expansion"]))
    place = (path, asked.line, asked.macro)
    limits = {
        "compile_errors": build.errors[path] > 0,
        "compilation_failed": int(file["finished"]) < int(file["compiled"]),
        "switched_off": (path, asked.line, "never") in build.switched_off,
        # At least one unit has the line without the macro.
        "switched_off_in_some_units": (path, asked.line, "sometimes") in build.switched_off,
        "function_or_variable": place in build.lines["plain_uses"],
    }
    if uses:
        limits |= {told: any(use["told"] == told for use in uses)
                   for told in ("in_text_of_another_macro", "uninstantiated_template", "part_of_code", "nothing_recorded")}
    else:
        limits |= {
            "definition": place in build.defined_at,
            "only_tested_by_directive": place in build.lines["lookups"],
            "not_expanded_in_argument": place in build.lines["unexpanded_arguments"],
            "macro_not_defined": asked.macro not in build.defined,
            "part_of_another_word": source.in_word(asked),
        }
        if not any(limits.values()):
            limits["unexplained"] = True
    if limits["compile_errors"] or limits["compilation_failed"]:
        state = "incomplete"
    else:
        state = "expanded" if uses else "no_invocation"
    # The database doesn't tell which unit a record is from, so only a file that one unit reads has known numbers.
    single = int(file["units"]) == 1 and state != "incomplete"
    return found | {
        "state": state, "units": {"compiled": 1, "expanded": int(bool(uses))} if single else None,
        "reasons": [reason for reason, holds in limits.items() if holds],
        "expansions": [_expansion(build, use) for use in uses],
    }


def row(asked: Asked, builds: dict[str, Build]) -> dict[str, Any]:
    """The row of one asked place, with one entry for each build that the list names."""
    return {"schema": SCHEMA, "path": asked.path, "line": asked.line, "column": asked.column, "macro": asked.macro,
            "builds": [entry(asked, builds[name]) for name in asked.builds]}


def _summary(found: dict[str, Any]) -> str:
    several = "several " if len(found["expansions"]) > 1 else ""
    return f"{found['build']}: {several}{found['state']} ({', '.join(found['reasons'])})"


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m appsec_review.codeql.macro_facts", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    places = commands.add_parser("places", help="write the asked places as the CSV that the query reads")
    join = commands.add_parser("join", help="write one JSON row for each asked place")
    for command in (places, join):
        command.add_argument("--asked", type=Path, required=True, help="JSON lines with path, line, column, macro and builds")
        command.add_argument("--output", type=Path, required=True)
    join.add_argument("--build", action="append", required=True, nargs=3, metavar=("NAME", "DATABASE", "RESULTS"),
                      help="a build, its CodeQL database, and the folder with its decoded result sets, <result set>.csv")
    options = parser.parse_args(arguments)
    asked = read_asked(options.asked)
    if options.command == "places":
        print(f"{write_places(asked, options.output)} places")
        return 0
    if missing := {name for place in asked for name in place.builds} - {name for name, _, _ in options.build}:
        parser.error(f"--build is missing for {', '.join(sorted(missing))}")
    builds = {name: Build(name, Path(database), Path(results)) for name, database, results in options.build}
    counts: Counter[str] = Counter()
    with options.output.open("w", encoding="utf-8", newline="\n") as stream:
        for place in asked:
            found = row(place, builds)
            counts.update(_summary(each) for each in found["builds"])
            stream.write(json.dumps(found, ensure_ascii=False) + "\n")
    print(json.dumps(dict(sorted(counts.items())), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
