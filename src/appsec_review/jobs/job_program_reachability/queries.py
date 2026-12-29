"""Runs the program pack on one database, keeps the result of every finished query, and runs only what is missing.

A result belongs to the database, to the files of the pack that the query uses, and to the CodeQL release. A restarted job,
or a new run with the same database, takes it over after checking its hashes.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from appsec_review.reachability.pack import ORDER, Pack, Query
from appsec_review.storage import file_sha256

FOLDER = "program-results"
# A container runs one group, and its results are kept before the next one starts. The queries of the second group share
# the slow part of CodeQL's data flow, so they stay together.
_GROUPS = (ORDER[:5], ORDER[5:])


@dataclass(frozen=True, slots=True)
class Limits:
    ram_mb: int
    max_ram_mb: int
    attempts: int


@dataclass(frozen=True, slots=True)
class Outcome:
    query: Query
    folder: Path | None     # None: the query did not finish
    reused: bool
    seconds: float = 0.0
    attempts: int = 0
    reason: str = ""


# Runs these queries with this much memory and writes their results into the folder. Returns why the container failed, or "".
Execute = Callable[[Sequence[Query], int, Path], str]


class ResultCache:
    def __init__(self, metadata_root: Path, database_identity: str, release: str) -> None:
        self.folder = metadata_root / FOLDER / database_identity
        self.release = release

    def path(self, query: Query) -> Path:
        key = hashlib.sha256(f"{query.sha256}\n{self.release}\n".encode()).hexdigest()
        return self.folder / f"{query.name}-{key[:16]}"

    def find(self, query: Query) -> Path | None:
        path = self.path(query)
        return path if not problem(query, path) else None

    def keep(self, query: Query, output: Path) -> Path:
        final = self.path(query)
        partial = final.with_name(f".{final.name}.partial")
        for stale in (partial, final):
            shutil.rmtree(stale, ignore_errors=True)
        partial.mkdir(parents=True)
        for name in (*(f"{query.name}.{result_set}.csv" for result_set in query.result_sets), f"{query.name}.json"):
            shutil.move(output / name, partial / name)
        partial.rename(final)
        return final

    def remove_superseded(self, pack: Pack) -> None:
        current = {self.path(query).name for query in pack.queries}
        for path in self.folder.iterdir() if self.folder.is_dir() else ():
            if path.name not in current:
                shutil.rmtree(path, ignore_errors=True)


def _record(query: Query, folder: Path) -> dict[str, Any] | None:
    try:
        record = json.loads((folder / f"{query.name}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return record if isinstance(record, dict) else None


def problem(query: Query, folder: Path) -> str:
    """Why the folder has no complete result of this version of the query, or ""."""
    record = _record(query, folder)
    if record is None:
        return "it has no result"
    if record.get("exit_code") != 0:
        return str(record.get("reason") or f"exit code {record.get('exit_code')}")
    if record.get("query_sha256") != query.sha256:
        return "its result is of another version of the query"
    sets = record.get("result_sets") or {}
    for name in query.result_sets:
        path = folder / f"{query.name}.{name}.csv"
        if not path.is_file() or file_sha256(path) != (sets.get(name) or {}).get("sha256"):
            return f"its result set {name} is missing or damaged"
    return ""


def run_pack(pack: Pack, cache: ResultCache, execute: Execute, limits: Limits, scratch: Path,
             event: Callable[..., object]) -> dict[str, Outcome]:
    done: dict[str, Outcome] = {}
    for query in pack.queries:
        if (found := cache.find(query)) is not None:
            done[query.name] = Outcome(query, found, True)
    for group in _GROUPS:
        waiting = [query for query in pack.queries if query.name in group and query.name not in done]
        tries, ram, alone = dict.fromkeys(group, 0), dict.fromkeys(group, limits.ram_mb), False
        while waiting:
            first = waiting[0]
            batch = [first] if alone else [query for query in waiting if ram[query.name] == ram[first.name]]
            output = scratch / "results"
            shutil.rmtree(output, ignore_errors=True)
            output.mkdir(parents=True)
            failure = execute(batch, ram[first.name], output)
            unanswered = [query for query in batch if _record(query, output) is None]
            for query in batch:
                record = _record(query, output) or {}
                if record:
                    reason = problem(query, output)
                elif query is unanswered[0]:
                    # The container ended while it worked on this query, for example out of memory.
                    reason, alone = failure or "the container ended without a result", True
                else:
                    continue
                tries[query.name] += 1
                seconds = float(record.get("seconds") or 0)
                event("PROGRAM_QUERY_FINISHED", query=query.name, exit_code=record.get("exit_code"), seconds=seconds,
                      ram_mb=ram[query.name], attempt=tries[query.name], reason=reason)
                if not reason:
                    done[query.name] = Outcome(query, cache.keep(query, output), False, seconds, tries[query.name])
                elif tries[query.name] >= limits.attempts:
                    done[query.name] = Outcome(query, None, False, seconds, tries[query.name], reason)
                else:
                    ram[query.name] = limits.max_ram_mb
            waiting = [query for query in waiting if query.name not in done]
            if any(outcome.folder is None and outcome.query.required for outcome in done.values()):
                return done     # Nothing can be made of the rest.
    return done