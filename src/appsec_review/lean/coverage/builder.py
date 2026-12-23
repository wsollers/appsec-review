"""The tables of the Lean coverage index, written as an ordinary index shard."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
from typing import Any

from appsec_review.private_index import INDEX
from appsec_review.retrieval.index import IndexBuilder

from .records import Row

FUNCTIONS, FINDINGS = "functions", "findings"


@dataclass(frozen=True)
class Table:
    """Columns to search by. Everything else a row has is in ``record_json``, never shortened.

    ``record_json`` names the row's sources by their number in ``SOURCE_LISTS``, because thousands of rows share
    one list. ``restore`` gives the whole row back.
    """

    name: str
    columns: tuple[str, ...]
    key: tuple[str, ...]
    lookups: tuple[tuple[str, ...], ...] = ()


SOURCE_LISTS, SOURCE_LIST = "lean_source_lists", "source_list"
SOURCES = Table("lean_sources", ("path", "job", "artifact", "status"), ("path",))
COMPONENTS = Table("lean_components", ("component", "status"), ("component",))
FUNCTION_ROWS = Table(
    "lean_functions",
    ("function_key", "build_profile", "linkage_name", "qualified_name", "path", "start_line", "end_line", "kind",
     "target_lean", "level", "binary_status", "in_inventory"),
    ("function_key",),
    (("path", "start_line"), ("linkage_name",), ("qualified_name",), ("kind",), ("binary_status",), ("level",)))
MODELS = Table("lean_models", ("component", "function_id", "function_key", "status", "level"),
               ("component", "function_id"), (("function_key",),))
SHIPPED = Table("lean_shipped", ("path", "start_line", "end_line", "symbol"), ("path", "start_line", "end_line", "symbol"))
ASSUMPTIONS = Table("lean_assumptions", ("component", "assumption_id", "kind"), ("component", "assumption_id"),
                    (("assumption_id",),))
ASSUMPTION_USES = Table("lean_assumption_uses", ("component", "assumption_id", "user_kind", "user_id"),
                        ("component", "assumption_id", "user_kind", "user_id"),
                        (("assumption_id",), ("user_kind", "user_id")))
BINARIES = Table("lean_binaries", ("sha256", "name", "role", "build_id"), ("sha256",), (("build_id",), ("name",)))
PLACEMENTS = Table("lean_placements", ("function_key", "binary_sha256", "status"), ("function_key", "binary_sha256"),
                   (("binary_sha256",),))
FLAGS = Table("lean_flags", ("flags", "compiler"), ("flags",))
TOTALS = Table("lean_totals", ("scope", "name"), ("scope", "name"))
GAPS = Table("lean_gaps", ("code", "subject", "detail"), ("code", "subject", "detail"))
FINDING_ROWS = Table("lean_findings", ("claim_id", "source_kind", "source_finding_id", "status", "outcome"), ("claim_id",),
                     (("source_finding_id",), ("status",)))
FINDING_PLACES = Table("lean_finding_places", ("claim_id", "position", "path", "start_line", "end_line"),
                       ("claim_id", "position"), (("path", "start_line"),))
FINDING_FUNCTIONS = Table("lean_finding_functions", ("claim_id", "function_key", "how"),
                          ("claim_id", "function_key", "how"), (("function_key",),))
#: Checks of an assumption or an input limit. Findings share them, so they name no claim.
SHARED_CHECKS = Table("lean_shared_checks", ("check_id", "about", "subject_id", "answer"), ("check_id",),
                      (("subject_id",),))
#: What had to be proved so that a decision may rely on an assumption about the target's own objects.
FACTS = Table("lean_facts", ("component", "statement_id", "fact", "function_key", "state"), ("component", "statement_id"),
              (("fact",), ("function_key",)))
EARLIER_JOBS = Table("lean_earlier_jobs", ("position", "kind", "name", "state"), ("position",), (("name",),))

#: What each shard holds. Both have their own sources and gaps, so either can be read alone.
SHARDS: Mapping[str, tuple[Table, ...]] = {
    FUNCTIONS: (SOURCES, COMPONENTS, FUNCTION_ROWS, MODELS, SHIPPED, ASSUMPTIONS, ASSUMPTION_USES, BINARIES,
                PLACEMENTS, FLAGS, TOTALS, GAPS),
    FINDINGS: (SOURCES, FINDING_ROWS, FINDING_PLACES, FINDING_FUNCTIONS, ASSUMPTION_USES, SHARED_CHECKS,
               FACTS, EARLIER_JOBS, GAPS),
}


def _cell(value: Any) -> Any:
    return int(value) if isinstance(value, bool) else value


class CoverageBuilder(IndexBuilder):
    """An index shard with the tables above. No shared list of index names has it."""

    names = (INDEX,)

    def __init__(self, path: Path, *, shard: str, fingerprint: str, target_snapshot: str,
                 rows: Mapping[str, Sequence[Row]]) -> None:
        super().__init__(path, name=INDEX, fingerprint=fingerprint, target_snapshot=target_snapshot, shard_id=shard)
        self._tables = SHARDS[shard]
        unknown = set(rows) - {table.name for table in self._tables}
        if unknown:
            raise ValueError(f"the {shard} shard has no table {', '.join(sorted(unknown))}")
        self._rows = rows

    def _write_lookup(self, database: sqlite3.Connection) -> None:
        lists = {text: number for number, text in enumerate(sorted({
            encode(row["sources"]) for rows in self._rows.values() for row in rows if "sources" in row}))}
        database.execute(f"CREATE TABLE {SOURCE_LISTS}({SOURCE_LIST} INTEGER PRIMARY KEY, record_json)")
        database.executemany(f"INSERT INTO {SOURCE_LISTS} VALUES (?, ?)", ((number, text) for text, number in lists.items()))
        for table in self._tables:
            columns = ", ".join((*table.columns, "record_json"))
            database.execute(f"CREATE TABLE {table.name}({columns}, PRIMARY KEY({', '.join(table.key)})) WITHOUT ROWID")
            database.executemany(
                f"INSERT INTO {table.name} VALUES ({', '.join('?' * (len(table.columns) + 1))})",
                _ordered(table, self._rows.get(table.name, ()), lists))
            for number, lookup in enumerate(table.lookups):
                database.execute(f"CREATE INDEX {table.name}_{number} ON {table.name}({', '.join(lookup)})")


def _ordered(table: Table, rows: Iterable[Row], lists: Mapping[str, int]) -> list[tuple[Any, ...]]:
    """One tuple per row in key order. A repeated row is kept once; two different rows with one key are an error."""
    encoded = {(*(_cell(row[name]) for name in table.columns), _record(table, row, lists)) for row in rows}
    key = [table.columns.index(name) for name in table.key]
    return sorted(encoded, key=lambda row: [str(row[index]) for index in key])


def _record(table: Table, row: Row, lists: Mapping[str, int]) -> str:
    """What the columns do not say. A column holds a boolean as a number, so the record keeps it too."""
    record = {name: value for name, value in row.items() if name not in table.columns or isinstance(value, bool)}
    if "sources" in record:
        record[SOURCE_LIST] = lists[encode(record.pop("sources"))]
    return encode(record)


def restore(table: Table, values: Sequence[Any], sources: Callable[[int], str]) -> dict[str, Any]:
    """The row that was written, from its columns and ``record_json``."""
    row = {**dict(zip(table.columns, values)), **json.loads(values[-1])}
    if SOURCE_LIST in row:
        row["sources"] = json.loads(sources(row.pop(SOURCE_LIST)))
    return dict(sorted(row.items()))


def encode(row: Any) -> str:
    return json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
