"""The program stores of a run's C++ databases: publishing them, and finding the ones that belong to a run.

The stores of one CodeQL database are in ``<metadata root>/program-stores/<database identity>/``, described by
``manifest.json``. The identity is the one that the CodeQL job records for the database, and each store carries it as
its origin, so a store never answers for another database. A database without a usable store is a named gap: nothing
can be ruled out for it.
"""

from __future__ import annotations

import json
import re
import shutil
import sqlite3
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from appsec_review.reachability.identity import difference
from appsec_review.reachability.store import Program, StoreError, publish
from appsec_review.storage import atomic_json, file_sha256

FOLDER = "program-stores"
MANIFEST = "manifest.json"
SCHEMA = "appsec-review/program-stores/1"
LANGUAGE = "cpp"
_IDENTITY = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True, slots=True)
class PublishedStores:
    """The stores of a run's C++ databases, in a fixed order, and what is missing."""

    paths: tuple[Path, ...] = ()
    rows: tuple[Mapping[str, Any], ...] = ()
    gaps: tuple[str, ...] = ()

    def identity(self) -> dict[str, Any]:
        """What an answer depends on: the content of every store, and the databases without one."""
        return {"stores": [dict(row) for row in self.rows], "gaps": list(self.gaps)}


def cpp_databases(run_root: Path) -> tuple[dict[str, str], tuple[str, ...]]:
    """Database identity -> scope of the run's finished C++ databases, and a gap for each one that didn't finish."""
    from appsec_review.jobs.artifacts import CODEQL_PLAN_AND_SUMMARY
    from appsec_review.runtime.artifacts import resolve_artifact_inputs

    try:
        inputs = resolve_artifact_inputs(run_root, CODEQL_PLAN_AND_SUMMARY)
    except FileNotFoundError:
        return {}, ("reachability: the run has no CodeQL result, so no C++ database",)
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


def publish_stores(stores: Iterable[Path], *, database_identity: str, metadata_root: Path,
                   producer: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Checks the stores of one database and makes them available to every run that uses this database.

    ``producer`` says what they were made from (``identity.producer``). Without it the job builds its own store.
    """
    if _IDENTITY.fullmatch(database_identity) is None:
        raise StoreError("the database identity must be the 64 hexadecimal digits from the CodeQL job's summary.json")
    folder = Path(metadata_root) / FOLDER / database_identity
    folder.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    for path in map(Path, stores):
        with Program(path) as program:
            program.verify()
            origin, build, content = program.meta["origin"], program.build, program.sha256
        if origin != database_identity:
            raise StoreError(f"{path} was exported from database {origin or 'without an identity'}, "
                             f"not from {database_identity}")
        if build in {row["build"] for row in rows}:
            raise StoreError(f"two stores have the build name {build!r}")
        name = f"{content}.sqlite"
        partial = folder / f".{name}.partial"
        shutil.copyfile(path, partial)
        publish(partial, folder / name)
        rows.append({"build": build, "file": name, "sha256": file_sha256(folder / name), "program_sha256": content})
    if not rows:
        raise StoreError("no store to publish")
    document = {"schema": SCHEMA, "database_identity": database_identity,
                "stores": sorted(rows, key=lambda row: row["build"])}
    if producer is not None:
        document["producer"] = dict(producer)
    atomic_json(folder / MANIFEST, document)
    return document


def published_stores(run_root: Path, metadata_root: Path) -> PublishedStores:
    """The stores that belong to the run's C++ databases, each checked against its recorded hash."""
    databases, missing = cpp_databases(run_root)
    paths: list[Path] = []
    rows: list[dict[str, Any]] = []
    gaps = list(missing)
    builds: dict[str, str] = {}
    for identity, scope in databases.items():
        folder = Path(metadata_root) / FOLDER / identity
        try:
            found = _read(folder, identity)
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
            reason = "no program store" if isinstance(exc, FileNotFoundError) else f"no usable program store ({exc})"
            gaps.append(f"reachability: {reason} for the C++ database {identity[:12]} of {scope}")
            continue
        for path, row in found:
            if builds.setdefault(row["build"], identity) != identity:
                gaps.append(f"reachability: the C++ databases {builds[row['build']][:12]} and {identity[:12]} both have "
                            f"a build named {row['build']}; the one of {scope} is not used")
                continue
            paths.append(path)
            rows.append({"database_identity": identity, **row})
    return PublishedStores(tuple(paths), tuple(rows), tuple(gaps))


def matching_stores(folder: Path, database_identity: str, producer: Mapping[str, Any]) -> list[Path]:
    """The unchanged stores of a published folder, if they were made from exactly this. Otherwise ``ValueError`` says why not."""
    found = _read(folder, database_identity)
    document = json.loads((folder / MANIFEST).read_text(encoding="utf-8"))
    if reason := difference(document.get("producer"), producer):
        raise ValueError(reason)
    return [path for path, _row in found]


def _read(folder: Path, identity: str) -> list[tuple[Path, dict[str, Any]]]:
    document = json.loads((folder / MANIFEST).read_text(encoding="utf-8"))
    if not isinstance(document, dict) or (document.get("schema"), document.get("database_identity")) != (SCHEMA, identity):
        raise ValueError("its manifest is for something else")
    found = []
    for row in document["stores"]:
        path = folder / Path(row["file"]).name
        if file_sha256(path) != row["sha256"]:
            raise ValueError(f"{path.name} was changed")
        with Program(path) as program:
            if program.sha256 != row["program_sha256"] or program.meta["origin"] != identity:
                raise ValueError(f"{path.name} belongs to another database")
        found.append((path, {key: str(row[key]) for key in ("build", "sha256", "program_sha256")}))
    if not found:
        raise ValueError("its manifest lists no store")
    return found


__all__ = ["FOLDER", "MANIFEST", "SCHEMA", "PublishedStores", "cpp_databases", "matching_stores", "publish_stores", "published_stores"]
