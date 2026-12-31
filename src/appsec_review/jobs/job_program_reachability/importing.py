"""Takes over a published store from another metadata folder, if this run would build the same one."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from appsec_review.config.declared_entry_points import parse_declared_entry_points
from appsec_review.graph.settings import run_configuration
from appsec_review.jobs.artifacts import CODEQL_PLAN_AND_SUMMARY
from appsec_review.reachability.identity import binary_evidence, producer
from appsec_review.reachability.pack import FOLDER as PACK_FOLDER, read_pack
from appsec_review.reachability.published import FOLDER, cpp_databases, database_lock, matching_stores, named_stores, publish_stores
from appsec_review.runtime.artifacts import resolve_artifact_inputs

from .container import captured_database, codeql_settings
from .linked_binaries import linked_binaries

JOB = "job_program_reachability"


def _source_fingerprint(run_root: Path) -> str:
    for item in resolve_artifact_inputs(run_root, CODEQL_PLAN_AND_SUMMARY):
        if item.path.name == "plan.json":
            return str(json.loads(item.path.read_text(encoding="utf-8"))["source_fingerprint"])
    raise ValueError("the run has no plan of its CodeQL job")


def import_stores(source: Path, *, run_root: Path, metadata_root: Path, repository_root: Path) -> dict[str, Any]:
    """``source`` is the folder ``program-stores/<database identity>`` that the store was published in."""
    identity = source.resolve().name
    databases, _gaps = cpp_databases(run_root)
    if identity not in databases:
        raise ValueError(f"the run has no finished C++ CodeQL database with the identity {identity[:80]}, the name of the store's folder")
    configuration = run_configuration(run_root) or {}
    declared = configuration.get("declared_entry_points")
    settings = ((configuration.get("jobs") or {}).get(JOB) or {}).get("settings", {})
    accepted = settings.get("accepted_empty_tables", ())
    codeql, _raw = codeql_settings(run_root)
    evidence = binary_evidence(metadata_root, identity)
    expected = producer(
        pack_sha256=read_pack(repository_root / PACK_FOLDER).sha256, release=f"{codeql.version} {codeql.commit}",
        source_fingerprint=_source_fingerprint(run_root),
        declared=parse_declared_entry_points(declared).entries if declared else (),
        evidence=evidence, linked=linked_binaries(run_root, captured_database(run_root, databases[identity]), evidence).identity(),
        accepted_empty=[entry.partition(":")[2] for entry in accepted if entry.partition(":")[0] == identity],
        clean_full_build=identity in settings.get("clean_full_builds", ()))
    if source.resolve() == (metadata_root / FOLDER / identity).resolve():
        raise ValueError("the store is already published there")
    with database_lock(metadata_root, identity):
        try:
            manifest, stores = matching_stores(source, identity, expected)
        except FileNotFoundError:
            raise
        except ValueError as exc:
            raise ValueError(f"the store can't be used for this run: {exc}") from exc
        builds = [row["build"] for row in manifest["stores"]]
        if builds != [databases[identity]]:
            raise ValueError(f"the store can't be used for this run: it is of {', '.join(builds)}, not of {databases[identity]}")
        # What it says about its content goes with it.
        document = publish_stores(stores, database_identity=identity, metadata_root=metadata_root, producer={
            **expected, "warnings": list(manifest["producer"].get("warnings") or ()), "rows": manifest["producer"].get("rows"),
            "accepted_empty": manifest["producer"].get("accepted_empty") or [], "whole_build": manifest["producer"].get("whole_build")})
    named = named_stores(run_root)
    if named is None:
        return {**document, "next": f"{JOB} of this run takes this store when it runs"}
    if [row["sha256"] for row in named.get(identity, {}).get("stores", ())] == [row["sha256"] for row in document["stores"]]:
        return {**document, "next": "nothing: it is the store that this run already names"}
    return {**document, "next": f"{JOB} of this run has already finished without this store. The run uses it only after that job "
            "has run again; until then the database has the store that the job named, or none"}
