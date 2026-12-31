"""Read the Lean coverage index. It finds records; the original artifacts remain the evidence."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import closing
from functools import cache
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any

from appsec_review import private_index
from appsec_review.runtime.artifacts import Artifact, ResolvedInput, resolve_artifact_inputs

from . import builder
from .binaries import ARCHIVE, IMAGE, OBJECT
from .built import NOT_A_MATCH, differing_options
from .builder import FINDINGS, FUNCTIONS, Table
from .functions import CONTRACT_ONLY, MODEL, NONE, TARGET_LEAN, UNKNOWN
from .placement import IN_BINARY, IN_NONE, INLINED, NOT_CHECKED, UNCLEAR
from .records import Row

MANIFEST_SCHEMA = "appsec-review/lean-coverage-index/1"
LOOKUP_ONLY = ("This is a lookup. Check a statement or a decision against the artifacts under sources, and cite those.")

#: Every question the index answers, with the filters it takes.
MODES: Mapping[str, tuple[str, ...]] = {
    "summary": ("scope", "path", "component"),
    "functions": ("path", "start_line", "end_line", "function", "component", "kind", "level", "binary_status",
                  "assumption_id", "binary"),
    "function": ("function",),
    "assumptions": ("component", "assumption_id"),
    "assumption_users": ("assumption_id", "component"),
    "findings": ("path", "start_line", "end_line", "function", "finding", "assumption_id"),
    "earlier_jobs": ("finding",),
    "binaries": ("binary", "role"),
    "gaps": ("code",),
}
SCOPES = ("all", "component", "file")
KINDS = (MODEL, CONTRACT_ONLY, TARGET_LEAN, NONE, UNKNOWN)
ROLES = (IMAGE, ARCHIVE, OBJECT)
BINARY_STATUSES = (IN_BINARY, INLINED, UNCLEAR, IN_NONE, NOT_CHECKED)
#: What a list of functions leaves out. ``function`` returns all of it.
_DETAIL = ("assumption_ids", "compiled", "debug_symbols", "declared_symbols", "target_lean_lines")
Where = list[tuple[str, tuple[Any, ...]]]


class CoverageIndexError(RuntimeError):
    """The index does not match its manifest."""


def _any(columns: Sequence[str], value: Any) -> tuple[str, tuple[Any, ...]]:
    return "(" + " OR ".join(f"{name} = ?" for name in columns) + ")", (value,) * len(columns)


def _lines(filters: Mapping[str, Any]) -> Where:
    """Rows that overlap the asked lines."""
    first = filters.get("start_line")
    last = filters.get("end_line", first)
    return [*([("end_line >= ?", (first,))] if first is not None else []),
            *([("start_line <= ?", (last,))] if last is not None else [])]


class LeanCoverage:
    """The index of one run."""

    def __init__(self, manifest: Row, shards: Mapping[str, ResolvedInput]) -> None:
        self.manifest = manifest
        self._shards = shards

    @classmethod
    def open(cls, read: Callable[[Artifact], Sequence[ResolvedInput]]) -> LeanCoverage | None:
        """The index, or ``None`` when the run has none or ``read`` belongs to a job that may not have it."""
        from appsec_review.jobs.artifacts import LEAN_COVERAGE_INDEX, LEAN_COVERAGE_MANIFEST

        manifests = read(LEAN_COVERAGE_MANIFEST)
        if not manifests:
            return None
        manifest = manifests[0].read_json()
        if not isinstance(manifest, dict) or manifest.get("schema") != MANIFEST_SCHEMA:
            raise CoverageIndexError("the manifest of the Lean coverage index has an unknown format")
        files = {item.relative_path: item for item in read(LEAN_COVERAGE_INDEX) if item.instance == manifests[0].instance}
        shards = {}
        for row in manifest["shards"]:
            item = files.get(row["path"])
            if item is None or hashlib.sha256(item.read_bytes()).hexdigest() != row["sha256"]:
                raise CoverageIndexError(f"shard {row['path']} is not the one the manifest names")
            shards[row["shard"]] = item
        return cls(manifest, shards)

    @classmethod
    def of_run(cls, run_root: Path, *, reader: str) -> LeanCoverage | None:
        return cls.open(lambda artifact: resolve_artifact_inputs(run_root, artifact, reader=reader))

    def query(self, mode: str, *, limit: int, offset: int = 0, **filters: Any) -> tuple[list[Row], bool]:
        """One page of answers, and whether there are more."""
        unknown = set(filters) - set(MODES[mode])
        if unknown:
            raise ValueError(f"{mode} does not take {', '.join(sorted(unknown))}")
        rows, more = getattr(self, f"_{mode}")(filters, limit, offset)
        return rows, more

    def gap_notes(self, mode: str) -> tuple[str, ...]:
        """What a reader has to know before taking an empty or partial answer as a fact."""
        needed = {FINDINGS} if mode in ("findings", "earlier_jobs") else {FUNCTIONS} if mode in ("functions", "function", "binaries") \
            else {FUNCTIONS, FINDINGS}
        counts: dict[str, int] = {}
        for shard in self.manifest["shards"]:
            if shard["shard"] in needed:
                for code, count in shard["gaps"].items():
                    counts[code] = counts.get(code, 0) + count
        return (*(f"no_{name}_shard" for name in sorted(needed - self._shards.keys())),
                *(f"{code}:{count}" for code, count in sorted(counts.items())))

    def functions_of(self, path: str, start: int, end: int | None = None) -> list[Row]:
        return list(self._all(FUNCTIONS, builder.FUNCTION_ROWS, [("path = ?", (path,)), *_lines(
            {"start_line": start, "end_line": end or start})]))

    # The questions.

    def _summary(self, filters: Row, limit: int, offset: int) -> tuple[list[Row], bool]:
        path, component = filters.get("path"), filters.get("component")
        scope = filters.get("scope") or ("file" if path else "component" if component else "all")
        where: Where = [("scope = ?", (scope,)), *([("name = ?", (path or component,))] if path or component else [])]
        rows, more = self._page(FUNCTIONS, builder.TOTALS, where, limit, offset)
        for row in rows:
            if row["scope"] == "component":
                row["details"] = next(self._all(FUNCTIONS, builder.COMPONENTS, [("component = ?", (row["name"],))]), None)
        return rows, more

    def _functions(self, filters: Row, limit: int, offset: int) -> tuple[list[Row], bool]:
        where = [(f"{name} = ?", (filters[name],)) for name in ("path", "kind", "level", "binary_status") if name in filters]
        where += _lines(filters)
        if "function" in filters:
            where.append(_any(("function_key", "linkage_name", "qualified_name"), filters["function"]))
        if "component" in filters:
            where.append(("function_key IN (SELECT function_key FROM lean_models WHERE component = ?)",
                          (filters["component"],)))
        if "assumption_id" in filters:
            where.append(("function_key IN (SELECT m.function_key FROM lean_models m JOIN lean_assumption_uses u ON "
                          "u.component = m.component AND u.user_kind = 'function' AND u.user_id = m.function_id "
                          "WHERE u.assumption_id = ?)", (filters["assumption_id"],)))
        if "binary" in filters:
            condition, values = _any(("b.sha256", "b.build_id", "b.name"), filters["binary"])
            where.append(("function_key IN (SELECT p.function_key FROM lean_placements p JOIN lean_binaries b ON "
                          f"b.sha256 = p.binary_sha256 WHERE {condition})", values))
        rows, more = self._page(FUNCTIONS, builder.FUNCTION_ROWS, where, limit, offset)
        return [{key: value for key, value in row.items() if key not in _DETAIL} for row in rows], more

    def _function(self, filters: Row, limit: int, offset: int) -> tuple[list[Row], bool]:
        rows, more = self._page(FUNCTIONS, builder.FUNCTION_ROWS, [
            _any(("function_key", "linkage_name", "qualified_name"), filters["function"])], limit, offset)
        for row in rows:
            key = ("function_key = ?", (row["function_key"],))
            row["models"] = list(self._all(FUNCTIONS, builder.MODELS, [key]))
            placements = list(self._all(FUNCTIONS, builder.PLACEMENTS, [key]))
            used = {name for item in (*row["models"], *placements) for name in item.get("model_flags", item.get("flags", ()))}
            options = {name: self._flags(name) for name in sorted(used)}
            for item in placements:
                item["built_with"] = [options[name] for name in item.pop("flags")]
            for item in row["models"]:
                item["model_built_with"] = [options[name] for name in item.pop("model_flags")]
                item["difference_to_shipped"] = [{
                    "binary": place["binary"], **differing_options(model["options"], built["options"])}
                    for model in item["model_built_with"] for place in placements for built in place["built_with"]]
            row["in_binaries"], row["note"] = placements, NOT_A_MATCH
            row["target_lean_records"] = self._shipped(row)
            row["findings"] = list(self._all(FINDINGS, builder.FINDING_FUNCTIONS, [key]))
            row["facts"] = list(self._all(FINDINGS, builder.FACTS, [key]))
        return rows, more

    def _shipped(self, row: Row) -> list[Row]:
        """What the target's own Lean says about these lines, or about a function of this plain name."""
        if row["target_lean_lines"]:
            return [item for start, end in row["target_lean_lines"] for item in self._all(FUNCTIONS, builder.SHIPPED, [
                ("path = ? AND start_line = ? AND end_line = ?", (row["path"], start, end))])]
        if row["target_lean"] != "name_only":
            return []
        name = str(row["qualified_name"]).split("(")[0].rsplit("::", 1)[-1]
        return list(self._all(FUNCTIONS, builder.SHIPPED, [("symbol = ?", (name,))]))

    def _assumptions(self, filters: Row, limit: int, offset: int) -> tuple[list[Row], bool]:
        where = [(f"{name} = ?", (value,)) for name, value in filters.items()]
        rows, more = self._page(FUNCTIONS, builder.ASSUMPTIONS, where, limit, offset)
        for row in rows:
            row["checks"] = list(self._all(FINDINGS, builder.SHARED_CHECKS, [("subject_id = ?", (row["assumption_id"],))]))
            row["proved_for"] = list(self._all(FINDINGS, builder.FACTS, [
                ("component = ? AND fact = ?", (row["component"], row["assumption_id"]))]))
        return rows, more

    def _assumption_users(self, filters: Row, limit: int, offset: int) -> tuple[list[Row], bool]:
        """Findings and facts first, then functions."""
        where = [(f"{name} = ?", (value,)) for name, value in filters.items()]
        findings = list(self._all(FINDINGS, builder.ASSUMPTION_USES, where))
        rows = findings[offset:offset + limit]
        functions, more = self._page(FUNCTIONS, builder.ASSUMPTION_USES, where, limit - len(rows),
                                     max(0, offset - len(findings)))
        return [*rows, *functions], more

    def _findings(self, filters: Row, limit: int, offset: int) -> tuple[list[Row], bool]:
        where: Where = []
        if "finding" in filters:
            where.append(_any(("claim_id", "source_finding_id"), filters["finding"]))
        if "function" in filters:
            names = [row["function_key"] for row in self._all(FUNCTIONS, builder.FUNCTION_ROWS, [
                _any(("function_key", "linkage_name", "qualified_name"), filters["function"])])] or [filters["function"]]
            where.append(("claim_id IN (SELECT claim_id FROM lean_finding_functions WHERE function_key IN "
                          "(SELECT value FROM json_each(?)))", (json.dumps(names),)))
        if "assumption_id" in filters:
            where.append(("claim_id IN (SELECT user_id FROM lean_assumption_uses WHERE user_kind = 'finding' "
                          "AND assumption_id = ?)", (filters["assumption_id"],)))
        place = [*([("path = ?", (filters["path"],))] if "path" in filters else []), *_lines(filters)]
        if place:
            where.append((f"claim_id IN (SELECT claim_id FROM lean_finding_places WHERE {' AND '.join(x for x, _ in place)})",
                          tuple(value for _text, values in place for value in values)))
        rows, more = self._page(FINDINGS, builder.FINDING_ROWS, where, limit, offset)
        for row in rows:
            row["places"] = list(self._all(FINDINGS, builder.FINDING_PLACES, [("claim_id = ?", (row["claim_id"],))]))
            row["earlier_jobs"] = list(self._all(FINDINGS, builder.EARLIER_JOBS, [
                ("kind = 'finding_result'", ()), ("name IN (?, ?)", (row["claim_id"], row["source_finding_id"]))]))
        return rows, more

    def _earlier_jobs(self, filters: Row, limit: int, offset: int) -> tuple[list[Row], bool]:
        """Results of the older verification job, and the target's own proofs and assumptions."""
        where: Where = [("kind = 'finding_result'", ()), ("name = ?", (filters["finding"],))] if "finding" in filters else []
        return self._page(FINDINGS, builder.EARLIER_JOBS, where, limit, offset)

    def _binaries(self, filters: Row, limit: int, offset: int) -> tuple[list[Row], bool]:
        where = [_any(("sha256", "build_id", "name"), filters["binary"])] if "binary" in filters else []
        where += [("role = ?", (filters["role"],))] if "role" in filters else []
        rows, more = self._page(FUNCTIONS, builder.BINARIES, where, limit, offset)
        for row in rows:
            row["built_with"] = self._flags(row["flags"]) if row["flags"] else None
        return rows, more

    def _gaps(self, filters: Row, limit: int, offset: int) -> tuple[list[Row], bool]:
        where = [("code = ?", (filters["code"],))] if "code" in filters else []
        rows = [{"part": shard, **row} for shard in (FUNCTIONS, FINDINGS) for row in self._all(shard, builder.GAPS, where)]
        return rows[offset:offset + limit], len(rows) > offset + limit

    # Reading.

    def _flags(self, name: str) -> Row:
        return next(self._all(FUNCTIONS, builder.FLAGS, [("flags = ?", (name,))]))

    def _all(self, shard: str, table: Table, where: Where) -> Iterator[Row]:
        yield from self._read(shard, table, where, "")

    def _page(self, shard: str, table: Table, where: Where, limit: int, offset: int) -> tuple[list[Row], bool]:
        rows = self._read(shard, table, where, f" LIMIT {int(limit) + 1} OFFSET {int(offset)}")
        return rows[:limit], len(rows) > limit

    def _read(self, shard: str, table: Table, where: Where, page: str) -> list[Row]:
        item = self._shards.get(shard)
        if item is None:
            return []
        condition = " AND ".join(text for text, _values in where) or "1"
        values = [value for _text, row in where for value in row]
        with closing(item.connect_sqlite()) as database:
            @cache
            def sources(number: int) -> str:
                return database.execute(f"SELECT record_json FROM {builder.SOURCE_LISTS} "
                                        f"WHERE {builder.SOURCE_LIST} = ?", (number,)).fetchone()[0]

            try:
                found = database.execute(f"SELECT {', '.join(table.columns)}, record_json FROM {table.name} "
                                         f"WHERE {condition} ORDER BY {', '.join(table.key)}{page}", values).fetchall()
                return [builder.restore(table, row, sources) for row in found]
            except sqlite3.DatabaseError as error:
                raise CoverageIndexError(f"shard {shard} cannot be read") from error


def access_issues(run_root: Path) -> tuple[list[Row], tuple[str, ...]]:
    """Jobs that asked for the index without being allowed to. For the operator only."""
    rows, gaps = private_index.read_issues(run_root)
    return rows, tuple(gaps)


def totals(rows: Iterable[Row]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["code"]] = counts.get(row["code"], 0) + 1
    return dict(sorted(counts.items()))
