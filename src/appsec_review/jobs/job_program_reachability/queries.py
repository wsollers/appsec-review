"""Runs the program pack on one database, keeps the result of every finished query, and runs only what is missing.

A result belongs to the database, to the files of the pack that the query uses, and to the CodeQL release. A restarted job,
or a new run with the same database, takes it over after checking its hashes.

A query that follows data through the program can need more memory or time than the host has. It is then run in parts, each
for the places in some of the source lines, and the parts are put together. Finished parts are kept as well.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
import shutil
import sqlite3
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from appsec_review.reachability.pack import ORDER, Pack, Query
from appsec_review.storage import file_sha256

from .pack_runner import HOST_MEMORY, MEMORY, TIME

FOLDER = "program-results"
# These share the slow stages that CodeQL keeps in its working copy, so one container runs them all. Each of the others gets
# containers of its own: what one of them costs is never lost with another one.
_TOGETHER = ORDER[:5]

# What ``Execute`` returns when the container, not a query in it, used up its time.
CONTAINER_TIME = "the container reached its time limit"

# (number, count): the places whose source line leaves the remainder ``number`` when divided by ``count``.
Page = tuple[int, int]
WHOLE: Page = (0, 1)
_SPLIT, _MOST_PAGES = 8, 64


@dataclass(frozen=True, slots=True)
class Limits:
    ram_mb: int
    max_ram_mb: int
    attempts: int
    seconds: int
    total_seconds: int = 86400      # after this, no further part of a query starts


@dataclass(frozen=True, slots=True)
class Outcome:
    query: Query
    folder: Path | None     # None: the query did not finish
    reused: bool
    seconds: float = 0.0
    attempts: int = 0
    reason: str = ""
    parts: int = 1
    partial: Path | None = None     # what the finished parts of an unfinished query found
    limit: str = ""                 # what it ran out of, if that ended all tries


# Runs these queries for one part of the program, with this much memory and time for each, and writes their results into the
# folder. Returns why the container failed, or "".
Execute = Callable[[Sequence[Query], Page, int, int, Path], str]
Event = Callable[..., object]


_PART = re.compile(r"\.part-(\d+)-of-(\d+)$")


class ResultCache:
    def __init__(self, metadata_root: Path, database_identity: str, release: str) -> None:
        self.folder = metadata_root / FOLDER / database_identity
        self.release = release
        self._origin = {"database_identity": database_identity, "codeql_release": release}

    def path(self, query: Query, page: Page = WHOLE) -> Path:
        key = hashlib.sha256(f"{query.sha256}\n{self.release}\n".encode()).hexdigest()
        part = "" if page == WHOLE else f".part-{page[0]}-of-{page[1]}"
        return self.folder / f"{query.name}-{key[:16]}{part}"

    def find(self, query: Query) -> Path | None:
        path = self.path(query)
        return path if not self._problem(query, path) else None

    def _problem(self, query: Query, folder: Path, page: Page = WHOLE) -> str:
        # Results that were kept before the record had these fields are known only by the name of their folder.
        record = _record(query, folder) or {}
        if other := [name for name, value in self._origin.items() if record.get(name, value) != value]:
            return f"its result has another {' and another '.join(other)}"
        return problem(query, folder, page)

    def pages(self, query: Query) -> dict[Page, Path]:
        """The finished parts of a query that isn't finished."""
        found = {}
        for path in sorted(self.folder.glob(f"{self.path(query).name}.part-*")):
            if (match := _PART.search(path.name)) and not self._problem(query, path, page := (int(match[1]), int(match[2]))):
                found[page] = path
        return found

    def keep(self, query: Query, output: Path, page: Page = WHOLE) -> Path:
        final = self.path(query, page)
        partial = final.with_name(f".{final.name}.partial")
        for stale in (partial, final):
            shutil.rmtree(stale, ignore_errors=True)
        partial.mkdir(parents=True)
        for name in (*(f"{query.name}.{result_set}.csv" for result_set in query.result_sets), f"{query.name}.json"):
            shutil.move(output / name, partial / name)
        record = partial / f"{query.name}.json"
        text = json.dumps({**json.loads(record.read_text(encoding="utf-8")), **self._origin})
        record.unlink()
        record.write_text(text, encoding="utf-8")
        partial.rename(final)
        return final

    def remove(self, query: Query) -> None:
        shutil.rmtree(self.path(query), ignore_errors=True)

    def remove_pages(self, query: Query) -> None:
        for path in self.folder.glob(f"{self.path(query).name}.part-*"):
            shutil.rmtree(path, ignore_errors=True)

    def remove_superseded(self, pack: Pack) -> None:
        current = {self.path(query).name for query in pack.queries}
        for path in self.folder.iterdir() if self.folder.is_dir() else ():
            if path.name.partition(".")[0] not in current:
                shutil.rmtree(path, ignore_errors=True)


def _record(query: Query, folder: Path) -> dict[str, Any] | None:
    try:
        record = json.loads((folder / f"{query.name}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return record if isinstance(record, dict) else None


def problem(query: Query, folder: Path, page: Page = WHOLE) -> str:
    """Why the folder has no complete result of this version of the query for this part of the program, or ""."""
    record = _record(query, folder)
    if record is None:
        return "it has no result"
    if record.get("exit_code") != 0:
        return str(record.get("reason") or f"exit code {record.get('exit_code')}")
    if record.get("query_sha256") != query.sha256:
        return "its result is of another version of the query"
    if tuple(record.get("page") or ()) != page:
        return "its result is of another part of the program"
    sets = record.get("result_sets") or {}
    for name in query.result_sets:
        path = folder / f"{query.name}.{name}.csv"
        if not path.is_file() or file_sha256(path) != (sets.get(name) or {}).get("sha256"):
            return f"its result set {name} is missing or damaged"
    return ""


def _merge_tables(parts: Sequence[Path], output: Path) -> None:
    """Writes the different rows of these tables, sorted. There can be more of them than fit into memory."""
    header: list[str] | None = None
    scratch = output.with_suffix(".sqlite")
    rows = sqlite3.connect(scratch, isolation_level=None)
    try:
        rows.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA cache_size=-131072;")
        for part in parts:
            with part.open(encoding="utf-8", newline="") as stream:
                reader = csv.reader(stream)
                found = next(reader)
                if header is None:
                    header = found
                    columns = ",".join(f"c{number} TEXT" for number in range(len(header)))
                    key = ",".join(f"c{number}" for number in range(len(header)))
                    rows.execute(f"CREATE TABLE rows({columns}, PRIMARY KEY({key})) WITHOUT ROWID")
                    rows.execute("BEGIN")
                if found != header:
                    raise ValueError(f"the parts of {output.name} have different columns")
                rows.executemany(f"INSERT OR IGNORE INTO rows VALUES({','.join('?' * len(header))})", reader)  # noqa: S608
        with output.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream, lineterminator="\n")
            writer.writerow(header or ())
            writer.writerows(rows.execute(f"SELECT * FROM rows ORDER BY {key}"))  # noqa: S608
    finally:
        rows.close()
        scratch.unlink(missing_ok=True)


def _merge(query: Query, pages: Mapping[Page, Path], output: Path, reason: str = "") -> None:
    """Writes the results of these parts as one. Without a reason they have to be the whole program."""
    if not reason and any(sum(line % count == number for number, count in pages) != 1 for line in range(_MOST_PAGES)):
        raise ValueError(f"the parts of the query {query.name} aren't the whole program")
    csv.field_size_limit(2**31 - 1)
    output.mkdir(parents=True)
    sets = {}
    for name in query.result_sets:
        path = output / f"{query.name}.{name}.csv"
        _merge_tables([folder / path.name for folder in pages.values()], path)
        sets[name] = {"sha256": file_sha256(path), "bytes": path.stat().st_size}
    seconds = sum(float((_record(query, folder) or {}).get("seconds") or 0) for folder in pages.values())
    (output / f"{query.name}.json").write_text(json.dumps({
        "query": query.name, "query_sha256": query.sha256, "page": WHOLE, "exit_code": 1 if reason else 0, "reason": reason,
        "result_sets": sets, "seconds": round(seconds, 1), "parts": sorted(pages)}, indent=2, sort_keys=True) + "\n", encoding="utf-8")


@dataclass(frozen=True, slots=True)
class _Try:
    query: Query
    answered: bool      # False: the container ended before the query did
    reason: str         # "": it finished
    limit: str          # what it ran out of, if that is known
    seconds: float
    fixed: bool = False     # another try gets no more memory, because nobody knows how much the host has


def _try(queries: Sequence[Query], page: Page, ram_mb: int, seconds: int, execute: Execute, output: Path, event: Event,
         tries: Counter[Any]) -> list[_Try]:
    """Runs one container. Queries that it didn't come to are left out."""
    shutil.rmtree(output, ignore_errors=True)
    output.mkdir(parents=True)
    failure, found = execute(queries, page, ram_mb, seconds, output), []
    for query in queries:
        record = _record(query, output)
        if record is None:
            # The container ended while it worked on this query. Nothing says why, but too little memory is the usual cause.
            tried = _Try(query, False, failure or "the container ended without a result",
                         TIME if failure == CONTAINER_TIME else MEMORY, 0)
        else:
            tried = _Try(query, True, problem(query, output, page), record.get("limit") or "", float(record.get("seconds") or 0),
                         bool((record.get("host_memory") or {}).get("unknown")))
        found.append(tried)
        tries[query.name, page] += 1
        event("PROGRAM_QUERY_FINISHED", query=query.name, part=None if page == WHOLE else f"{page[0]} of {page[1]}",
              exit_code=(record or {}).get("exit_code"), seconds=tried.seconds, ram_mb=ram_mb, limit_seconds=seconds,
              attempt=tries[query.name, page], reason=tried.reason, host_memory=(record or {}).get("host_memory"))
        if record is None:
            break
    return found


def _run_together(waiting: list[Query], cache: ResultCache, execute: Execute, limits: Limits, output: Path,
                  event: Event) -> dict[str, Outcome]:
    done: dict[str, Outcome] = {}
    tries: Counter[Any] = Counter()
    grants, alone = {query.name: (limits.ram_mb, limits.seconds) for query in waiting}, False
    while waiting:
        grant = grants[waiting[0].name]
        batch = waiting[:1] if alone else [query for query in waiting if grants[query.name] == grant]
        for tried in _try(batch, WHOLE, *grant, execute, output, event, tries):
            query, count = tried.query, tries[tried.query.name, WHOLE]
            alone = alone or not tried.answered
            if not tried.reason:
                done[query.name] = Outcome(query, cache.keep(query, output), False, tried.seconds, count)
            elif count >= limits.attempts or tried.limit == HOST_MEMORY or (tried.limit == MEMORY and tried.fixed):
                done[query.name] = Outcome(query, None, False, tried.seconds, count, tried.reason, limit=tried.limit)
            else:
                ram, seconds = grants[query.name]
                grants[query.name] = (ram, 2 * seconds) if tried.limit == TIME else (limits.max_ram_mb, seconds)
        if any(outcome.folder is None and outcome.query.required for outcome in done.values()):
            return done     # What this container did finish is kept.
        waiting = [query for query in waiting if query.name not in done]
    return done


def _run_alone(query: Query, cache: ResultCache, execute: Execute, limits: Limits, scratch: Path, event: Event) -> Outcome:
    """Runs one query, in parts if the whole program is too much for it. A part without a result doesn't stop the others, unless
    no part has one or the container itself keeps failing."""
    finished, tries = cache.pages(query), Counter[Any]()
    timeouts: Counter[Page] = Counter()
    lost: dict[Page, str] = {}
    count = max((page[1] for page in finished), default=1)
    waiting = [(number, count) for number in range(count) if not any(number % many == one for one, many in finished)]
    output, seconds, start = scratch / "results", 0.0, time.monotonic()
    crashes, stopped, limit = 0, "", ""
    while waiting:
        # One part that was split can lose its container _SPLIT times without anything being wrong with the others.
        if len(lost) >= limits.attempts and (not finished or crashes > _SPLIT):
            break
        if time.monotonic() - start >= limits.total_seconds:
            stopped = f"the {limits.total_seconds} s for all of its tries passed (query_total_timeout_seconds)"
            break
        page = waiting[0]
        ram = limits.ram_mb if page == WHOLE and not tries[query.name, page] else limits.max_ram_mb
        [tried] = _try([query], page, ram, limits.seconds * 2 ** timeouts[page], execute, output, event, tries)
        seconds += tried.seconds
        if tried.limit == HOST_MEMORY:
            stopped, limit = tried.reason, HOST_MEMORY
            break
        last = tries[query.name, page] >= limits.attempts or (tried.limit == MEMORY and tried.fixed)
        if not tried.reason and page == WHOLE:
            return Outcome(query, cache.keep(query, output), False, seconds, sum(tries.values()))
        if not tried.reason:
            finished[page], crashes = cache.keep(query, output, page), 0
            waiting.remove(page)
        elif query.paged and tried.limit and page[1] < _MOST_PAGES and (
                tried.limit != MEMORY or ram >= limits.max_ram_mb or last):
            # What was too much for one part is too much for the others as well.
            waiting = [(number + step * many, many * _SPLIT) for number, many in waiting for step in range(_SPLIT)]
            event("PROGRAM_QUERY_SPLIT", query=query.name, parts=len(waiting), of=waiting[0][1], reason=tried.reason)
        elif last:
            lost[page], crashes = tried.reason, 0 if tried.answered else crashes + 1
            waiting.remove(page)
        elif tried.limit == TIME:
            timeouts[page] += 1
    attempts, merged = sum(tries.values()), scratch / "parts" / query.name
    shutil.rmtree(merged, ignore_errors=True)
    if not lost and not waiting:
        _merge(query, finished, merged)
        folder = cache.keep(query, merged)
        cache.remove_pages(query)
        return Outcome(query, folder, False, seconds, attempts, parts=len(finished))
    reason = "; ".join(filter(None, (stopped, next(iter(lost.values()), ""))))
    if not finished:
        return Outcome(query, None, False, seconds, attempts, reason, limit=limit)
    parts = len(finished) + len(waiting) + len(lost)
    reason = f"{parts - len(finished)} of {parts} parts have no result: {reason}"
    _merge(query, finished, merged, reason)
    return Outcome(query, None, False, seconds, attempts, reason, parts, merged, limit)


def run_pack(pack: Pack, cache: ResultCache, execute: Execute, limits: Limits, scratch: Path, event: Event) -> dict[str, Outcome]:
    done = {query.name: Outcome(query, found, True) for query in pack.queries if (found := cache.find(query)) is not None}
    waiting = [query for query in pack.queries if query.name not in done]
    done |= _run_together([query for query in waiting if query.name in _TOGETHER], cache, execute, limits, scratch / "results", event)
    if any(outcome.folder is None and outcome.query.required for outcome in done.values()):
        return done     # Nothing can be made of the rest.
    for query in waiting:
        if query.name in _TOGETHER:
            continue
        # The others would wait as long for the same memory.
        short = next((outcome for outcome in done.values() if outcome.limit == HOST_MEMORY), None)
        done[query.name] = Outcome(query, None, False, reason=f"it wasn't started: {short.reason}", limit=HOST_MEMORY) if short else (
            _run_alone(query, cache, execute, limits, scratch, event))
    return done
