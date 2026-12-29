"""Joins a list of asked macro uses with the results of ``rules/codeql-macro-facts/cpp/macros.ql``.

``places`` writes the asked list in the form that the query reads, ``seal`` records which list, database and tables belong
together, and ``join`` writes one JSON row for each asked place, and one for each asked file and build with the lines that ``#if``
leaves out.
See ``docs/architecture/macro-facts.md``.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
from dataclasses import dataclass
import hashlib
import io
import json
from pathlib import Path
import re
import sys
from typing import Any, Callable, Iterable, Mapping
import zipfile

import yaml

from appsec_review.config.exclusions import asset_class_rules, global_exclusions, job_exclusions
from appsec_review.review.dispositions import SourceDispositions

SCHEMA = "appsec-review/macro-expansion/2"
BRANCHES_SCHEMA = "appsec-review/compiled-branches/1"
TABLES = {
    "asked_places": "path,line,name",
    "branches": "path,directive,first,last,taken",
    "calls": "expansion,target,kind,virtual",
    "compilations": "compilations,stopped,hidden",
    "compiled_files": "path",
    "definitions": "definition,name,origin,path,line,head,body",
    "errors": "path,error_path,line,compilations",
    "expansions": "expansion,path,line,column,name,definition,told,statements,expressions,records",
    "files": "path,compiled,units,failed,elsewhere",
    "includes": "path,included",
    "lookups": "path,line,name",
    "nested_expansions": "expansion,definition,depth",
    "plain_uses": "path,line,name",
    "row_counts": "result_set,rows",
    "starts": "path,start",
    "switched_off": "path,line,directive,compiled",
    "unexpanded_arguments": "path,line,name,start_line,start_column,end_line,end_column,expanded",
}
MANIFEST = "manifest.json"
# The reasons why `generated` is null, from the column `told`.
UNTOLD = ("in_text_of_another_macro", "uninstantiated_template", "part_of_code", "nothing_recorded", "partly_recorded",
          "calls_differ", "label_in_dead_code", "part_of_call")
VALUES = {
    ("branches", "taken"): {"yes", "no", "both", "unknown"},
    ("calls", "kind"): {"macro", "argument", "never_runs", "unsure"},
    ("calls", "virtual"): {"0", "1"},
    ("definitions", "origin"): {"file", "command_line", "compiler", "outside_source"},
    ("expansions", "told"): {"yes", *UNTOLD},
    ("switched_off", "compiled"): {"never", "sometimes"},
}
NAME = re.compile(r"[A-Za-z_]\w*", re.ASCII)
OPENS = re.compile(rb"\s*#\s*(?:if|ifdef|ifndef|elif|elifdef|elifndef|else)\b")
CLOSES = re.compile(rb"\s*#\s*(?:elif|elifdef|elifndef|else|endif)\b")
# How many paths the summary lists.
LISTED = 20
# What an entry can have besides ``switched_off`` if a line isn't compiled: nothing here can hide a unit that has the line.
# ``switched_off_in_some_units`` is about another branch around it.
WITH_NOT_COMPILED = frozenset({
    "switched_off", "switched_off_in_some_units", "no_invocation", "units_unknown", "units_differ", "macro_not_defined",
    "included_source_not_reviewed"})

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


def read_files(path: Path) -> list[tuple[str, str]]:
    """Each asked file and build once."""
    files = []
    for number, text in enumerate(path.read_text(encoding="utf-8").split("\n"), 1):
        if not text.strip():
            continue
        try:
            row = json.loads(text)
            if not isinstance(row["path"], str) or not row["path"] or not isinstance(row["builds"], list) or not row["builds"]:
                raise ValueError("needs a path and builds")
            files += [(row["path"], str(build)) for build in row["builds"]]
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError(f"{path}:{number}: not an asked file: {error!r}") from error
    return list(dict.fromkeys(files))


def places_csv(asked: Iterable[Asked], files: Iterable[tuple[str, str]] = ()) -> bytes:
    """The CSV for ``--external=askedPlaces=?``: without a header, each line and name once, and line 0 for each asked file."""
    places = sorted({(place.path.lower(), place.line, place.macro) for place in asked} | {(path.lower(), 0, "#") for path, _ in files})
    stream = io.StringIO()
    csv.writer(stream, lineterminator="\n").writerows(places)
    return stream.getvalue().encode("utf-8")


def _sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def seal(places: Path, database: Path, results: Path) -> None:
    """Writes which list, database and tables belong together. Only the run of the query knows it, so call this right after it."""
    read_tables(results)
    (results / MANIFEST).write_text(json.dumps({
        "places": _sha256(places),
        "database": {name: _sha256(database / name) for name in ("codeql-database.yml", "src.zip")},
        "tables": {table: _sha256(results / f"{table}.csv") for table in TABLES},
    }, indent=1) + "\n", encoding="utf-8")


def read_tables(results: Path) -> dict[str, list[Row]]:
    """All result tables. A table without its header, with a cut row, an unknown value or without some of its rows is an error."""
    csv.field_size_limit(2**31 - 1)
    tables: dict[str, list[Row]] = {}
    for table, header in TABLES.items():
        path, names = results / f"{table}.csv", header.split(",")
        with path.open(encoding="utf-8", newline="") as stream:
            try:
                first, *rows = list(csv.reader(stream, strict=True)) or [[]]
            except csv.Error as error:
                raise ValueError(f"{path}: {error}") from error
        if first != names:
            raise ValueError(f"{path}: the header isn't {header}")
        if short := next((number for number, row in enumerate(rows, 1) if len(row) != len(names)), None):
            raise ValueError(f"{path}: row {short} has {len(rows[short - 1])} columns, not {len(names)}")
        if not path.read_bytes().endswith(b"\n"):
            raise ValueError(f"{path}: the last row has no end")
        tables[table] = [dict(zip(names, row)) for row in rows]
    for (table, column), values in VALUES.items():
        if strange := {row[column] for row in tables[table]} - values:
            raise ValueError(f"{results / table}.csv: {column} can't be {min(strange)!r}")
    counts = {row["result_set"]: int(row["rows"]) for row in tables["row_counts"]}
    if counts != {table: len(rows) for table, rows in tables.items() if table != "row_counts"}:
        wrong = [table for table in TABLES if table != "row_counts" and counts.get(table) != len(tables[table])]
        raise ValueError(f"{results}: the query wrote another number of rows for {', '.join(wrong) or 'a table'}")
    return tables


class Archive:
    """The source files as the database keeps them."""

    def __init__(self, database: Path) -> None:
        prefix = yaml.safe_load((database / "codeql-database.yml").read_text(encoding="utf-8"))["sourceLocationPrefix"]
        self.prefix = prefix.replace("\\", "/").replace(":", "_").strip("/") + "/"
        self.zip = zipfile.ZipFile(database / "src.zip")
        self.names = {name.lower(): name for name in self.zip.namelist()}
        self.in_source = {name[len(self.prefix):]: name for name in self.zip.namelist()
                          if name.lower().startswith(self.prefix.lower()) and not name.endswith("/")}

    def name(self, path: str) -> str | None:
        """The entry of a file that is given relative to the source root, or with its absolute path."""
        return self.names.get((path.replace(":", "_").strip("/") if _absolute(path) else self.prefix + path).lower())

    def read(self, path: str) -> bytes | None:
        name = self.name(path)
        return None if name is None else self.zip.read(name)


@dataclass(frozen=True)
class Source:
    """A file of the archive."""

    sha256: str
    lines: list[bytes]

    @classmethod
    def of(cls, content: bytes) -> Source:
        return cls(hashlib.sha256(content).hexdigest(), re.split(rb"\r\n|\r|\n", content.removeprefix(b"\xef\xbb\xbf")))

    def line(self, number: int) -> str:
        return self.lines[number - 1].decode("utf-8", "surrogateescape") if number <= len(self.lines) else ""

    def in_bytes(self, line: int, column: int) -> int:
        """The column of the same character if bytes are counted."""
        return len(self.line(line)[:column - 1].encode("utf-8", "surrogateescape")) + 1

    def has(self, line: int, column: int, macro: str) -> bool:
        """The name is at this column, counted in characters."""
        return re.compile(rf"{macro}(?!\w)").match(self.line(line), column - 1) is not None

    def has_in_bytes(self, line: int, column: int, macro: str) -> bool:
        content = self.lines[line - 1][column - 1:] if line <= len(self.lines) else b""
        return re.match(rf"{macro}(?!\w)", content.decode("utf-8", "surrogateescape")) is not None

    def opens_branch(self, line: int) -> bool:
        """The line is an ``#if``, ``#elif`` or ``#else``. If not, the front end counts the lines of this file in another way."""
        return 0 < line <= len(self.lines) and OPENS.match(self.lines[line - 1]) is not None

    def closes_branch(self, line: int) -> bool:
        return 0 < line <= len(self.lines) and CLOSES.match(self.lines[line - 1]) is not None

    def in_word(self, asked: Asked) -> bool:
        """The asked text isn't a whole name: the suffix of ``1.0F``."""
        text = self.line(asked.line)
        return asked.column > 1 and re.match(r"\w", text[asked.column - 2]) is not None


def _absolute(path: str) -> bool:
    return path.startswith("/") or path[1:2] == ":"


def left_out(configuration: Mapping[str, Any]) -> Callable[[str], bool]:
    """Whether this resolved configuration of a run says that the review doesn't cover a file: by ``[exclusions]``, or as
    ``vendored`` or ``sdk`` in the ``source_dispositions``."""
    exclusions = job_exclusions("", {}, global_exclusions(configuration), asset_class_rules(configuration))
    settings = configuration.get("jobs", {}).get("job_inference_security_review", {}).get("settings", {})
    dispositions = SourceDispositions.from_mapping(settings.get("source_dispositions"))
    return lambda path: exclusions.match(path) is not None or dispositions.classify(path) in ("vendored", "sdk")


def _reviewed(source_root: Path) -> dict[str, list[Path]]:
    reviewed: dict[str, list[Path]] = defaultdict(list)
    for file in source_root.rglob("*"):
        if file.is_symlink() or not file.is_dir():
            reviewed[file.relative_to(source_root).as_posix().lower()].append(file)
    return reviewed


def _compare(archive: Archive, reviewed: dict[str, list[Path]]) -> dict[str, str]:
    """For each archived file under the source root: ``same`` as in the reviewed source, ``differs``, or ``missing`` there."""
    states: dict[str, str] = {}
    for path, name in archive.in_source.items():
        # The case of a path can be another one: the compiler of Windows doesn't look at it.
        files = [file for file in reviewed.get(path.lower(), []) if file.is_file()]
        content = archive.zip.read(name)
        state = "missing" if not files else "same" if all(file.read_bytes() == content for file in files) else "differs"
        states[path.lower()] = min(state, states.get(path.lower(), state))
    return states


class Build:
    """One database, and the folder with the decoded result tables of the query."""

    def __init__(self, name: str, database: Path, results: Path, source_root: Path | None = None,
                 is_left_out: Callable[[str], bool] = lambda path: False) -> None:
        self.name = name
        self.archive = Archive(database)
        self.sources: dict[str, Source | None] = {}
        tables = read_tables(results)
        manifest = json.loads((results / MANIFEST).read_text(encoding="utf-8"))
        for file, sha256 in [(database / file, sha256) for file, sha256 in manifest["database"].items()] + [
                (results / f"{table}.csv", manifest["tables"].get(table)) for table in TABLES]:
            if _sha256(file) != sha256:
                raise ValueError(f"{file}: not the file that {results / MANIFEST} names")
        if strange := [row["path"] for row in tables["compiled_files"] if self.archive.name(row["path"]) is None]:
            raise ValueError(f"{results}: from another database, as this one doesn't have {strange[0]}")
        reviewed = _reviewed(source_root) if source_root else {}
        self.compared = _compare(self.archive, reviewed) if source_root else None
        folders = {path.partition("/")[0] for path in reviewed}
        # The configuration only explains a missing file if the review has nothing at all of its top-level folder.
        missing = [path for path in self.archive.in_source if self.compared and self.compared_as(path) == "missing"]
        self.unexplained = sorted(path for path in missing if not (
            "/" in path and path.partition("/")[0].lower() not in folders and is_left_out(path)))
        self.starts: dict[str, set[str]] = defaultdict(set)
        for row in tables["starts"]:
            self.starts[row["path"].lower()].add(row["start"].lower())
        self.includes: dict[str, set[str]] = defaultdict(set)
        for row in tables["includes"]:
            self.includes[row["path"].lower()].add(row["included"].lower())
        self.known_files = self._included(start for starts in self.starts.values() for start in starts)
        self.used: dict[str, set[str]] = {}
        self.places_sha256: str = manifest["places"]
        self.asked = {(row["path"], int(row["line"]), row["name"]) for row in tables["asked_places"]}
        (self.compilations,) = [{key: int(value) for key, value in row.items()} for row in tables["compilations"]]
        self.files: dict[str, list[Row]] = defaultdict(list)
        for row in tables["files"]:
            self.files[row["path"].lower()].append(row)
        self.definitions = {row["definition"]: row for row in tables["definitions"]}
        self.defined = {row["name"] for row in tables["definitions"]}
        self.defined_at = {(row["path"], int(row["line"]), row["name"]) for row in tables["definitions"]}
        self.expansions: dict[tuple[str, int, int, str], list[Row]] = defaultdict(list)
        self.recorded: dict[str, set[tuple[int, int, str]]] = defaultdict(set)
        for row in tables["expansions"]:
            self.expansions[row["path"], int(row["line"]), int(row["column"]), row["name"]].append(row)
            self.recorded[row["path"]].add((int(row["line"]), int(row["column"]), row["name"]))
        self.units: dict[str, str | None] = {}
        self.nested: dict[str, list[Row]] = defaultdict(list)
        for row in sorted(tables["nested_expansions"], key=lambda row: (int(row["depth"]), row["definition"])):
            self.nested[row["expansion"]].append(row)
        self.calls: dict[tuple[str, str], set[str]] = defaultdict(set)
        for row in tables["calls"]:
            self.calls[row["expansion"], row["kind"]].add(row["target"])
            if row["virtual"] == "1":
                self.calls[row["expansion"], "virtual"].add(row["target"])
        self.lines = {table: {(row["path"], int(row["line"]), row["name"]) for row in tables[table]}
                      for table in ("lookups", "plain_uses")}
        # The lines with a record that only a unit that compiled them can give, for any name.
        self.compiled_lines: dict[str, set[int]] = defaultdict(set)
        for table in ("definitions", "expansions", "lookups", "plain_uses"):
            for row in tables[table]:
                self.compiled_lines[row["path"]].add(int(row["line"]))
        self.arguments: dict[tuple[str, int, str], list[Row]] = defaultdict(list)
        for row in tables["unexpanded_arguments"]:
            self.arguments[row["path"], int(row["line"]), row["name"]].append(row)
        self.errors: dict[str, list[Row]] = defaultdict(list)
        for row in tables["errors"]:
            self.errors[row["path"]].append(row)
        self.branches: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in sorted(tables["branches"], key=lambda row: int(row["directive"])):
            lines = {key: int(row[key]) for key in ("directive", "first", "last")}
            self.branches[row["path"]].append(lines | {"taken": row["taken"]})
        self.switched_off: dict[tuple[str, int, str], int] = {}
        for row in tables["switched_off"]:
            skipped = row["path"], int(row["line"]), row["compiled"]
            self.switched_off[skipped] = max(int(row["directive"]), self.switched_off.get(skipped, 0))

    def check(self, asked: list[Asked], files: Iterable[tuple[str, str]] = ()) -> None:
        """The results must be those of these lists."""
        content = places_csv(asked, files)
        rows = {(path, int(line), name) for path, line, name in csv.reader(io.StringIO(content.decode("utf-8")))}
        if hashlib.sha256(content).hexdigest() != self.places_sha256 or rows != self.asked:
            raise ValueError(f"{self.name}: these are the results of another list of places")

    def compared_as(self, path: str) -> str:
        """``same``, ``differs`` or ``missing``: the file in the reviewed source."""
        return (self.compared or {}).get(path.lower(), "missing")

    def _included(self, starts: Iterable[str]) -> set[str]:
        """These files and all that they include."""
        found, todo = set(), list(starts)
        while todo:
            if (path := todo.pop()) not in found:
                found.add(path)
                todo += self.includes.get(path, ())
        return found

    def used_files(self, path: str) -> set[str]:
        """The files that the compilations of this file can have read."""
        if path not in self.used:
            self.used[path] = self._included(self.starts.get(path, ()))
        return self.used[path]

    def other_source(self, path: str, expansions: list[dict[str, Any]]) -> list[str]:
        """How the reviewed source isn't known to have the other files that the expansions in this one rest on."""
        path = path.lower()
        definitions = [each["definition"] for use in expansions for each in (use, *use["nested"])]
        defined = {each["path"].lower() for each in definitions if each["origin"] == "file"} - {path}
        if self.compared is None:
            return ["definition_source_not_compared"] if defined else []
        used = self.used_files(path)
        defining = {self.compared_as(each) for each in defined}
        included = {self.compared_as(each) for each in used - defined - {path, ""} if not _absolute(each)}
        others = self.compared.keys() - used - defined - {path}
        limits = {
            "definition_source_differs": "differs" in defining,
            "definition_source_not_compared": "missing" in defining and bool(self.unexplained),
            "definition_source_not_reviewed": "missing" in defining and not self.unexplained,
            "included_source_differs": "differs" in included,
            "included_source_missing": "missing" in included and bool(self.unexplained),
            "included_source_not_reviewed": "missing" in included and not self.unexplained,
            # An option that isn't known can include any file.
            "source_differs_elsewhere": any(self.compared[each] == "differs" for each in others),
            # Such an option is the only explanation for these files.
            # Without a start, nothing is known of what a compiled file reads.
            "unknown_includes": bool(used and defined - used) or (
                path not in self.starts.get(path, ()) and any(int(file["compiled"]) for file in self.files.get(path, ()))) or any(
                self.compared[each] == "missing" for each in others - self.known_files),
        }
        return [name for name, holds in limits.items() if holds]

    def compiled_within(self, path: str, first: int, last: int) -> bool:
        """Something is recorded in these lines, so that at least one unit has them."""
        return any(first <= line <= last for line in self.compiled_lines.get(path, ()))

    def column_unit(self, path: str, source: Source) -> str | None:
        """What the front end counts in this file, as its records show: ``characters``, or ``bytes`` if it can't decode the file."""
        if path not in self.units:
            fits = {(source.has(*use), source.has_in_bytes(*use)) for use in self.recorded[path]}
            only = [unit for unit, fit in (("characters", (True, False)), ("bytes", (False, True))) if fit in fits]
            self.units[path] = only[0] if len(only) == 1 else None
        return self.units[path]

    def columns(self, path: str, source: Source, asked: Asked) -> list[int]:
        """The columns that the asked place can have in this database: two if it isn't known what they count."""
        both = {"characters": asked.column, "bytes": source.in_bytes(asked.line, asked.column)}
        unit = self.column_unit(path, source)
        return [both[unit]] if unit else sorted(set(both.values()))

    def source(self, path: str) -> Source | None:
        if path not in self.sources:
            content = self.archive.read(path)
            self.sources[path] = None if content is None else Source.of(content)
        return self.sources[path]


def _definition(row: Row) -> dict[str, Any]:
    known, in_file = row["origin"] != "outside_source", row["origin"] == "file"
    return {"origin": row["origin"], "path": row["path"] if in_file else None, "line": int(row["line"]) if in_file else None,
            "head": row["head"] if known else None, "body": row["body"] if known else None}


def _generated(build: Build, use: Row) -> dict[str, Any]:
    calls = {kind: build.calls.get((use["expansion"], kind), set()) for kind in ("macro", "argument", "never_runs", "virtual")}
    return {
        "statements": int(use["statements"]), "expressions": int(use["expressions"]),
        "calls": sorted(calls["macro"] - {""}), "argument_calls": sorted(calls["argument"] - {""}),
        "never_run_calls": sorted(calls["never_runs"] - {""}), "calls_virtual": sorted(calls["virtual"]),
        "calls_through_pointer": any("" in found for found in calls.values()),
    }


def _nested(build: Build, use: Row) -> list[Row]:
    return [build.definitions[row["definition"]] for row in build.nested.get(use["expansion"], ())]


def _told(build: Build, use: Row) -> str:
    """Whether the counts and calls tell what the use generated. The compiler drops ``__noop`` with its arguments, and the
    extractor records nothing for it, so that a use that leaves only this word has no code."""
    text = build.definitions[use["definition"]]["body"]
    for inner in _nested(build, use):
        if text != inner["name"]:
            return use["told"]
        text = inner["body"]
    return "yes" if use["told"] == "nothing_recorded" and text == "__noop" else use["told"]


def _expansion(build: Build, use: Row) -> dict[str, Any]:
    return {
        "definition": _definition(build.definitions[use["definition"]]),
        "nested": [{"macro": inner["name"], "definition": _definition(inner)} for inner in _nested(build, use)],
        "generated": _generated(build, use) if _told(build, use) == "yes" else None,
    }


def _dropped(arguments: list[Row], line: int, columns: list[int]) -> bool:
    """In some unit, the asked place is in the argument of another macro that didn't expand it."""
    for row in arguments:
        start, end = (int(row["start_line"]), int(row["start_column"])), (int(row["end_line"]), int(row["end_column"]))
        inside = [column for column in columns if start < (line, column) <= end]
        if inside and not set(inside) & {int(column) for column in row["expanded"].split()}:
            return True
    return False


def _not_settled(path: str, found: dict[str, Any], build: Build) -> list[str]:
    """Why the entry doesn't prove one definition for all units of the reviewed source."""
    units, compiled = found["units"], {int(file["compiled"]) for file in build.files.get(path.lower(), [])}
    limits = {
        found["state"]: found["state"] != "expanded",
        "several_expansions": len(found["expansions"]) > 1,
        "header": compiled == {0},
        "units_unknown": units is None,
        "units_differ": units is not None and units["expanded"] < units["compiled"],
        "source_not_compared": found["source_matches"] is None,
        "source_differs": found["source_matches"] is False,
    }
    return [name for name, holds in limits.items() if holds] + build.other_source(path, found["expansions"]) + found["reasons"]


def entry(asked: Asked, build: Build) -> dict[str, Any]:
    """What one database says about the place. ``reasons`` names each known limit; it is empty if there is none."""
    found = _facts(asked, build)
    because = _not_settled(asked.path, found, build)
    left_out_by = None
    source = build.source(asked.path)
    if source and "switched_off" in because and not found["expansions"] and WITH_NOT_COMPILED.issuperset(because):
        path = build.files[asked.path.lower()][0]["path"]
        directive = build.switched_off[path, asked.line, "never"]
        lines = [(each["first"], each["last"]) for each in build.branches.get(path, []) if each["directive"] == directive]
        doubts = {
            "directive_not_found": not source.opens_branch(directive),
            "switched_off_contradicted": any(build.compiled_within(path, *each) for each in [(asked.line, asked.line), *lines]),
        }
        because = because + [name for name, holds in doubts.items() if holds]
        left_out_by = None if any(doubts.values()) else {"directive": directive}
    return found | {"settled": not because, "not_settled_because": because, "not_compiled": left_out_by}


def branches_row(path: str, build: Build) -> dict[str, Any]:
    """The lines of a file that this build leaves out by ``#if``, and all that is recorded of its branches. ``not_compiled`` is null
    if it isn't known for the file, and ``contradicted`` has the lines with another record that shows a unit that has them."""
    found, file = _file(path, build)
    source = build.source(path)
    branches = build.branches.get(file["path"], []) if file else []
    limits = {
        found["state"]: file is None and found["state"] != "incomplete",
        "header": file is not None and file["compiled"] == "0",
        "compile_errors": bool(file and found["errors"]["in_file"]),
        "errors_in_unit": bool(file and found["errors"]["in_units"]),
        "source_not_compared": found["source_sha256"] is not None and found["source_matches"] is None,
        "source_differs": found["source_matches"] is False,
        "directive_not_found": source is not None and not all(
            source.opens_branch(each["directive"]) and source.closes_branch(each["last"] + 1) for each in branches),
    }
    reasons = [name for name, holds in limits.items() if holds] + found["reasons"] + (build.other_source(path, []) if file else [])
    skipped: dict[bool, list[dict[str, int]]] = {False: [], True: []}
    for each in branches:
        if file and each["taken"] == "no":
            lines = {key: each[key] for key in ("first", "last", "directive")}
            skipped[build.compiled_within(file["path"], each["first"], each["last"])].append(lines)
    known = {"included_source_not_reviewed"}.issuperset(reasons)
    return {
        "schema": BRANCHES_SCHEMA, "path": path, "build": build.name, "source_sha256": found["source_sha256"],
        "source_matches": found["source_matches"], "compiled": int(file["compiled"]) if file else None, "reasons": reasons,
        "not_compiled": skipped[False] if known else None, "contradicted": skipped[True], "branches": branches,
    }


def _file(path: str, build: Build) -> tuple[dict[str, Any], Row | None]:
    """What the database has of a file as the start of an entry, and its row if the entry isn't complete with that."""
    stopped = ["some_compilation_stopped"] if build.compilations["stopped"] else []
    found: dict[str, Any] = {"build": build.name, "state": "not_in_database", "source_sha256": None, "source_matches": None,
                             "extraction_errors": None, "errors": None, "units": None, "reasons": stopped, "expansions": []}
    files, source = build.files.get(path.lower(), []), build.source(path)
    if source:
        matches = {"same": True, "differs": False}.get(build.compared_as(path))
        found |= {"source_sha256": source.sha256, "source_matches": matches}
    if not files:
        return found | ({"state": "incomplete", "reasons": ["only_in_archive", *stopped]} if source else {}), None
    if len(files) > 1:
        return found | {"state": "incomplete", "reasons": ["ambiguous_file", *stopped]}, None
    file, path = files[0], files[0]["path"]
    errors = build.errors[path]
    in_file = len({error["line"] for error in errors if error["error_path"] == path})
    found |= {"extraction_errors": in_file, "errors": {
        "in_file": in_file, "in_units": int(file["failed"]), "elsewhere": int(file["elsewhere"]),
        "other_files": sorted({error["error_path"] for error in errors} - {path, ""})}}
    if source is None:
        return found | {"state": "incomplete", "reasons": ["no_archived_source", *stopped]}, None
    return found, file


def _facts(asked: Asked, build: Build) -> dict[str, Any]:
    found, file = _file(asked.path, build)
    source = build.source(asked.path)
    if file is None or source is None:
        return found
    path, stopped, in_file, in_units = file["path"], found["reasons"], found["errors"]["in_file"], found["errors"]["in_units"]
    if not source.has(asked.line, asked.column, asked.macro):
        return found | {"state": "incomplete", "reasons": ["other_source_text", *stopped]}
    columns = build.columns(path, source, asked)
    place = (path, asked.line, asked.macro)
    ambiguous = len(columns) > 1 and any((line, name) == place[1:] for line, _, name in build.recorded[path])
    # Two columns are only left if there is no record of the name, or if it isn't known which one is the asked place.
    uses = [] if ambiguous else sorted(build.expansions.get((path, asked.line, columns[0], asked.macro), ()),
                                       key=lambda use: int(use["expansion"]))
    dropped = _dropped(build.arguments.get(place, []), asked.line, columns)
    limits = {
        "compile_errors": in_file > 0,
        "errors_in_unit": in_units > 0,
        "ambiguous_column": ambiguous,
        "some_compilation_stopped": bool(stopped),
        "switched_off": (path, asked.line, "never") in build.switched_off,
        # At least one unit has the line without the macro.
        "switched_off_in_some_units": (path, asked.line, "sometimes") in build.switched_off,
        "function_or_variable": place in build.lines["plain_uses"],
        "not_expanded_in_some_units": bool(uses) and dropped,
    }
    if uses:
        limits |= {told: any(_told(build, use) == told for use in uses) for told in UNTOLD}
    else:
        explained = {
            "definition": place in build.defined_at,
            "only_tested_by_directive": place in build.lines["lookups"],
            "not_expanded_in_argument": dropped,
            "macro_not_defined": asked.macro not in build.defined,
            "part_of_another_word": source.in_word(asked),
        }
        explained["unexplained"] = not any((*limits.values(), *explained.values()))
        limits |= explained
    if in_file or in_units or ambiguous:
        state = "incomplete"
    else:
        state = "expanded" if uses else "no_invocation"
    # The database doesn't tell which unit a record is from, so only a file that one unit reads has known numbers. More units than
    # those that are known can read a header, but not a file that is compiled itself.
    known = int(file["units"]) == int(file["compiled"]) == 1 and state != "incomplete"
    return found | {
        "state": state, "units": {"compiled": 1, "expanded": int(bool(uses))} if known else None,
        "reasons": [reason for reason, holds in limits.items() if holds],
        "expansions": [_expansion(build, use) for use in uses],
    }


def row(asked: Asked, builds: dict[str, Build]) -> dict[str, Any]:
    """The row of one asked place, with one entry for each build that the list names."""
    return {"schema": SCHEMA, "path": asked.path, "line": asked.line, "column": asked.column, "macro": asked.macro,
            "builds": [entry(asked, builds[name]) for name in asked.builds]}


def _comparison(build: Build) -> dict[str, Any]:
    counts = Counter((build.compared or {}).values())
    unexplained = len({path.lower() for path in build.unexplained})
    return {state: counts[state] for state in ("same", "differs", "missing")} | {
        "missing_explained": counts["missing"] - unexplained, "missing_unexplained": unexplained,
        "unexplained_paths": build.unexplained[:LISTED]}


def _summary(found: dict[str, Any]) -> str:
    several = "several " if len(found["expansions"]) > 1 else ""
    settled = "settled" if found["settled"] else ", ".join(found["not_settled_because"])
    return f"{found['build']}: {several}{found['state']} ({settled})"


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m appsec_review.codeql.macro_facts", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    places = commands.add_parser("places", help="write the asked places as the CSV that the query reads")
    sealing = commands.add_parser("seal", help="right after the query: check its tables, and record what they belong to")
    sealing.add_argument("--places", type=Path, required=True, help="the CSV that the query read")
    sealing.add_argument("--database", type=Path, required=True)
    sealing.add_argument("--results", type=Path, required=True, help="the folder with the decoded result sets, <result set>.csv")
    join = commands.add_parser("join", help="write one JSON row for each asked place")
    for command in (places, join):
        command.add_argument("--asked", type=Path, required=True, help="JSON lines with path, line, column, macro and builds")
        command.add_argument("--output", type=Path, required=True)
    for command in (places, join):
        command.add_argument("--files", type=Path, help="JSON lines with path and builds: the files whose branches are asked")
    join.add_argument("--files-output", type=Path, help="for the rows of --files")
    join.add_argument("--build", action="append", required=True, nargs=3, metavar=("NAME", "DATABASE", "RESULTS"),
                      help="a build, its CodeQL database, and the folder with its sealed result sets")
    join.add_argument("--source-root", type=Path, help="the reviewed source, to compare with the source in the databases")
    join.add_argument("--configuration", type=Path,
                      help="the resolved.json of the run, which tells which files the review leaves out; without it, no missing file is "
                           "explained")
    options = parser.parse_args(arguments)
    if options.command == "seal":
        seal(options.places, options.database, options.results)
        return 0
    asked, files = read_asked(options.asked), read_files(options.files) if options.files else []
    if options.command == "places":
        options.output.write_bytes(places_csv(asked, files))
        return 0
    if bool(options.files) != bool(options.files_output):
        parser.error("--files and --files-output belong together")
    names = [name for name, _, _ in options.build]
    if repeated := {name for name in names if names.count(name) > 1}:
        parser.error(f"--build is given twice for {', '.join(sorted(repeated))}")
    if missing := {name for place in asked for name in place.builds}.union(name for _, name in files) - set(names):
        parser.error(f"--build is missing for {', '.join(sorted(missing))}")
    if options.source_root and not options.source_root.is_dir():
        parser.error("--source-root isn't a folder")
    is_left_out = left_out(json.loads(options.configuration.read_text(encoding="utf-8")) if options.configuration else {})
    builds = {name: Build(name, Path(database), Path(results), options.source_root, is_left_out)
              for name, database, results in options.build}
    for build in builds.values():
        build.check(asked, files)
    counts: Counter[str] = Counter()
    contradicted = {name: {"places": 0, "ranges": 0} for name in builds}
    with options.output.open("w", encoding="utf-8", newline="\n") as stream:
        for place in asked:
            found = row(place, builds)
            counts.update(_summary(each) for each in found["builds"])
            for each in found["builds"]:
                contradicted[each["build"]]["places"] += "switched_off_contradicted" in each["not_settled_because"]
            stream.write(json.dumps(found, ensure_ascii=False) + "\n")
    summary: dict[str, Any] = {"places": dict(sorted(counts.items()))}
    if files:
        rows = [branches_row(path, builds[name]) for path, name in files]
        text = "".join(json.dumps(each, ensure_ascii=False) + "\n" for each in rows)
        options.files_output.write_text(text, encoding="utf-8", newline="\n")
        known = Counter(f"{each['build']}: {'unknown' if each['not_compiled'] is None else 'known'} ({', '.join(each['reasons'])})"
                        for each in rows)
        summary["files"] = dict(sorted(known.items()))
        for each in rows:
            contradicted[each["build"]]["ranges"] += len(each["contradicted"])
    summary["not compiled, but another record is there"] = contradicted
    compared = {name: _comparison(build) for name, build in builds.items() if build.compared}
    print(json.dumps(summary | {"archived files in the reviewed source": compared}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
