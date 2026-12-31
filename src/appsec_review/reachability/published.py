"""The program stores of a run's C++ databases: publishing them, and finding the ones that belong to a run.

The stores of one CodeQL database are in ``<metadata root>/program-stores/<database identity>/``. The identity is the one
that the CodeQL job records for the database, and each store carries it as its origin, so a store never answers for
another database. A store also depends on more than the database, such as the entry points that a run declares. So a run whose
``job_program_reachability`` has finished reads exactly the files that this job's summary names, by their hash. Only without
that does it read ``manifest.json``, which describes the stores that were published by hand. A database without a usable
store is a named gap: nothing can be ruled out for it. The same goes for a store that lacks the result of a query, or of a part of
one: the caller or the input that nobody found may be there. Compile errors are different: the store has them as gaps of its own, and
says for each function what they can have cost.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path
from typing import Any

from appsec_review.machine_faults import raise_machine_fault
from appsec_review.reachability.export import OPTIONAL
from appsec_review.reachability.identity import difference, manifest_name
from appsec_review.reachability.store import Program, StoreError, publish, settled_state
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage.lock import FileLock, LockUnavailable

FOLDER = "program-stores"
MANIFEST = "manifest.json"
SCHEMA = "appsec-review/program-stores/1"
SUMMARY_FILENAME = "program-reachability.json"     # of job_program_reachability
LANGUAGE = "cpp"
NO_CODEQL_RESULT = "reachability: the run has no CodeQL result, so no C++ database"
#: ``cpp_databases`` can't name this one: only the target's files say that a C++ database is missing.
NO_CPP_DATABASE = "reachability: the run's CodeQL result has no C++ database for the target's C and C++ files"
_IDENTITY = re.compile(r"[0-9a-f]{64}")
#: The files that this process has hashed, with the state that they had and their hash. A review asks for its stores several times.
_HASHED: dict[Path, tuple[tuple[int, ...], str]] = {}


@dataclass(frozen=True, slots=True)
class PublishedStores:
    """The stores of a run's C++ databases, in a fixed order, and what is missing. ``warnings`` name the stores that can be used
    but can't decide everything."""

    paths: tuple[Path, ...] = ()
    rows: tuple[Mapping[str, Any], ...] = ()
    gaps: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()

    def identity(self) -> dict[str, Any]:
        """What an answer depends on: the content of every store, which also decides the warnings, and the databases without one."""
        return {"stores": [dict(row) for row in self.rows], "gaps": list(self.gaps)}


def cpp_databases(run_root: Path) -> tuple[dict[str, str], tuple[str, ...]]:
    """Database identity -> scope of the run's finished C++ databases, and a gap for each one that didn't finish."""
    from appsec_review.jobs.artifacts import CODEQL_PLAN_AND_SUMMARY
    from appsec_review.runtime.artifacts import resolve_artifact_inputs

    try:
        inputs = resolve_artifact_inputs(run_root, CODEQL_PLAN_AND_SUMMARY)
    except FileNotFoundError:
        return {}, (NO_CODEQL_RESULT,)
    scopes: dict[str, str | None] = {}
    for item in inputs:
        if item.path.name != "summary.json":
            continue
        for row in json.loads(item.path.read_text(encoding="utf-8")).get("scopes") or ():
            if row.get("language") != LANGUAGE:
                continue
            scope, identity = str(row.get("scope_id")), row.get("database_identity")
            finished = row.get("terminal_status") == "SUCCEEDED" and isinstance(identity, str)
            scopes[scope] = identity if finished else scopes.get(scope)
    databases = {identity: scope for scope, identity in sorted(scopes.items()) if identity is not None}
    return databases, tuple(f"reachability: the C++ database of {scope} did not finish"
                            for scope, identity in sorted(scopes.items()) if identity is None)


@contextmanager
def database_lock(metadata_root: Path, database_identity: str, *, timeout_seconds: float = 0,
                  waiting: Callable[[float], None] = lambda _seconds: None) -> Iterator[None]:
    """Only one process makes the store of a database. ``waiting`` is called every second with the time waited, and may raise."""
    path = Path(metadata_root) / FOLDER / f"{database_identity}.lock"
    path.parent.mkdir(parents=True, exist_ok=True)
    lock, start = FileLock(path), time.monotonic()
    while True:
        try:
            lock.__enter__()
            break
        except LockUnavailable:
            waited = time.monotonic() - start
            if waited >= timeout_seconds:
                raise TimeoutError(f"another process is making the store of the database {database_identity[:12]}, and hasn't "
                                   f"finished after {round(waited)} s of waiting") from None
            waiting(waited)
            time.sleep(min(1, max(0, timeout_seconds - waited)))
    try:
        yield
    finally:
        lock.__exit__(None, None, None)


def publish_stores(stores: Iterable[Path], *, database_identity: str, metadata_root: Path,
                   producer: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Checks the stores of one database, puts them into its folder and returns the manifest.

    ``producer`` says what they were made from (``identity.producer``); then only a run that would make the same ones takes them.
    Without it, every run that uses the database reads them, unless its own job made a store. No other store is deleted or
    changed: another run may name it.
    """
    if _IDENTITY.fullmatch(database_identity) is None:
        raise StoreError("the database identity must be the 64 hexadecimal digits from the CodeQL job's summary.json")
    folder = Path(metadata_root) / FOLDER / database_identity
    folder.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    for path in map(Path, stores):
        with Program(path) as program:
            checked = file_sha256(path)
            program.verify()
            origin, build, content = program.meta["origin"], program.build, program.sha256
        if origin != database_identity:
            raise StoreError(f"{path} was exported from database {origin or 'without an identity'}, "
                             f"not from {database_identity}")
        if build in {row["build"] for row in rows}:
            raise StoreError(f"two stores have the build name {build!r}")
        name = f"{content}.sqlite"
        if not _has_content(folder / name, content):    # A run may name the file by its hash, so a good one stays as it is.
            partial = folder / f".{name}.partial"
            shutil.copyfile(path, partial)
            publish(partial, folder / name)
            # Whoever finds this hash again doesn't verify the content, so it has to be the hash of what was verified.
            if file_sha256(folder / name) != checked:
                raise StoreError(f"{path} was changed while it was published")
        else:
            checked = file_sha256(folder / name)
        rows.append({"build": build, "file": name, "sha256": checked, "program_sha256": content})
    if not rows:
        raise StoreError("no store to publish")
    document = {"schema": SCHEMA, "database_identity": database_identity,
                "stores": sorted(rows, key=lambda row: row["build"])}
    if producer is not None:
        document["producer"] = dict(producer)
    atomic_json(folder / (MANIFEST if producer is None else manifest_name(producer)), document)
    return document


def published_stores(run_root: Path, metadata_root: Path) -> PublishedStores:
    """The stores that belong to the run's C++ databases, each checked against its recorded hash."""
    databases, missing = cpp_databases(run_root)
    named = named_stores(run_root)
    paths: list[Path] = []
    rows: list[dict[str, Any]] = []
    gaps, warnings = list(missing), []
    builds: dict[str, str] = {}
    for identity, scope in databases.items():
        folder = Path(metadata_root) / FOLDER / identity
        try:
            if named is not None and identity not in named:
                raise ValueError("the run's job_program_reachability made none")
            source = _manifest(folder / MANIFEST, identity) if named is None else named[identity]
            found = _files(folder, identity, source["stores"])
            unusable = _unusable([path for path, _row in found], (source.get("producer") or {}).get("missing") or ())
            limited = {} if unusable else {path: _shortcomings(path) for path, _row in found}
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
            raise_machine_fault(exc)
            reason = "no program store" if isinstance(exc, FileNotFoundError) else f"no usable program store ({exc})"
            gaps.append(f"reachability: {reason} for the C++ database {identity[:12]} of {scope}")
            continue
        if unusable:
            gaps.append(f"reachability: the program store of the C++ database {identity[:12]} of {scope} lacks facts, so it can't hold "
                        "a finding back: " + "; ".join(f"{query}: {reason}" for query, reason in unusable.items()))
        for path, row in found:
            if builds.setdefault(row["build"], identity) != identity:
                gaps.append(f"reachability: the C++ databases {builds[row['build']][:12]} and {identity[:12]} both have "
                            f"a build named {row['build']}; the one of {scope} is not used")
                continue
            paths.append(path)
            rows.append({"database_identity": identity, **row})
            warnings += [f"reachability: the program store {row['build']} of the C++ database {identity[:12]} of {scope} {text}"
                         for text in limited.get(path, ())]
    return PublishedStores(tuple(paths), tuple(rows), tuple(gaps), tuple(warnings))


def named_stores(run_root: Path) -> dict[str, dict[str, Any]] | None:
    """Database identity -> ``stores`` and ``producer`` as the run's finished ``job_program_reachability`` recorded them. None: it
    hasn't run, or it is switched off. The vetting of a run must not depend on what another run published."""
    from appsec_review.jobs.artifacts import PROGRAM_REACHABILITY_SUMMARY
    from appsec_review.runtime.artifacts import completed_instances, resolve_artifact_inputs

    if not completed_instances(run_root, PROGRAM_REACHABILITY_SUMMARY.job):
        return None
    named: dict[str, dict[str, Any]] = {}
    for item in resolve_artifact_inputs(run_root, PROGRAM_REACHABILITY_SUMMARY):
        if item.path.name != SUMMARY_FILENAME:
            continue
        try:
            summary = json.loads(item.path.read_text(encoding="utf-8"))
            if summary["enabled"] is False:
                return None
            named |= {database["database_identity"]: {"stores": list(database["stores"]), "producer": dict(database["producer"])}
                      for database in summary["databases"]}
        except (ValueError, KeyError, TypeError):
            continue        # Every database that it doesn't name is a gap.
    return named


def matching_stores(folder: Path, database_identity: str, producer: Mapping[str, Any]) -> tuple[dict[str, Any], list[Path]]:
    """The manifest and the unchanged stores of a folder that were made from exactly this. Otherwise ``ValueError`` says why not."""
    try:
        names = os.listdir(folder)      # ``Path.glob`` would hide a fault of the machine
    except OSError as exc:
        raise_machine_fault(exc)
        names = []
    if not (manifests := sorted(folder / name for name in names if fnmatch(name, "manifest*.json"))):
        raise FileNotFoundError(f"no published store in {folder}")
    reasons: list[str] = []
    for path in manifests:
        try:
            document = _manifest(path, database_identity)
            if reason := difference(document.get("producer"), producer):
                raise ValueError(reason)
            return document, [store for store, _row in _files(folder, database_identity, document["stores"])]
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
            raise_machine_fault(exc)
            reasons.append(f"its manifest is damaged: {exc}" if isinstance(exc, (KeyError, TypeError)) else str(exc))
    raise ValueError("; or: ".join(dict.fromkeys(reasons)))


def _has_content(path: Path, content: str) -> bool:
    try:
        with Program(path) as program:
            program.verify()
            return program.sha256 == content
    except (OSError, ValueError, KeyError, sqlite3.Error) as exc:
        raise_machine_fault(exc)
        return False


def _unusable(paths: Iterable[Path], missing: Iterable[str]) -> dict[str, str]:
    """The queries without a complete result, and why. Stores from before ``unusable`` have only the gaps that ``export.py`` writes
    for the queries it can do without."""
    found = {str(query): "it has no complete result" for query in missing}
    for path in paths:
        with Program(path) as program:
            if (recorded := program.meta.get("unusable")) is not None:
                found |= recorded
                continue
            for (detail,) in program.store.execute(
                    "SELECT DISTINCT detail FROM gaps WHERE kind IN ('input_facts_missing','pointer_targets_missing') ORDER BY detail"):
                part, _, state = detail.partition(": ")
                if part in OPTIONAL:
                    found.setdefault("pointer_calls" if part == "pointer_targets" else part, f"its result is {state}")
    return found


def _shortcomings(path: Path) -> list[str]:
    """What a store can't decide although each of its queries has a usable result."""
    found = []
    with Program(path) as program:
        if not program.meta["complete"]:
            found.append("is incomplete: calls can be missing in it, so it can't show that nothing leads to a function")
        if program.store.execute("SELECT 1 FROM roots WHERE kind='untrusted_input' LIMIT 1").fetchone() is None:
            found.append("knows no function that gets untrusted input, so it can't show that a finding is reachable")
    return found


def _manifest(path: Path, identity: str) -> dict[str, Any]:
    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or (document.get("schema"), document.get("database_identity")) != (SCHEMA, identity):
        raise ValueError("its manifest is for something else")
    return document


def _files(folder: Path, identity: str, rows: Iterable[Mapping[str, Any]]) -> list[tuple[Path, dict[str, Any]]]:
    found = []
    for row in rows:
        path = folder / Path(row["file"]).name
        state = settled_state(path)
        if state is None or _HASHED.get(path) != (state, row["sha256"]):
            if file_sha256(path) != row["sha256"]:
                raise ValueError(f"{path.name} was changed")
            if state is not None:
                _HASHED[path] = state, row["sha256"]
        with Program(path) as program:
            if program.sha256 != row["program_sha256"] or program.meta["origin"] != identity:
                raise ValueError(f"{path.name} belongs to another database")
            if state is not None and program.file == state:
                program.verified()      # ``publish_stores`` had verified it before it recorded the hash.
        found.append((path, {key: str(row[key]) for key in ("build", "sha256", "program_sha256")}))
    if not found:
        raise ValueError("no store is listed")
    return found


__all__ = ["FOLDER", "MANIFEST", "SCHEMA", "SUMMARY_FILENAME", "PublishedStores", "cpp_databases", "database_lock", "matching_stores",
           "named_stores", "publish_stores", "published_stores"]
