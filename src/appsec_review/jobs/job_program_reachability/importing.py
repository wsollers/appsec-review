"""Takes over a published store from another metadata folder, if this run would build the same one."""

from __future__ import annotations

from collections.abc import Mapping
import json
from pathlib import Path
from typing import Any

from appsec_review.config.declared_entry_points import parse_declared_entry_points
from appsec_review.graph.settings import run_configuration
from appsec_review.jobs.artifacts import CODEQL_PLAN_AND_SUMMARY
from appsec_review.reachability.identity import binary_evidence, producer
from appsec_review.reachability.pack import FOLDER as PACK_FOLDER, read_pack
from appsec_review.reachability.published import MANIFEST, cpp_databases, matching_stores, publish_stores
from appsec_review.reachability.store import Program
from appsec_review.runtime.artifacts import resolve_artifact_inputs

from .container import codeql_settings


def _source_fingerprint(run_root: Path) -> str:
    for item in resolve_artifact_inputs(run_root, CODEQL_PLAN_AND_SUMMARY):
        if item.path.name == "plan.json":
            return str(json.loads(item.path.read_text(encoding="utf-8"))["source_fingerprint"])
    raise ValueError("the run has no plan of its CodeQL job")


def import_stores(source: Path, *, run_root: Path, metadata_root: Path, repository_root: Path) -> dict[str, Any]:
    """``source`` is the folder ``program-stores/<database identity>`` that the store was published in."""
    manifest = json.loads((source / MANIFEST).read_text(encoding="utf-8"))
    identity = manifest.get("database_identity") if isinstance(manifest, Mapping) else None
    databases, _gaps = cpp_databases(run_root)
    if identity not in databases:
        raise ValueError("the run has no finished C++ CodeQL database with the identity of this store")
    configuration = run_configuration(run_root) or {}
    declared = configuration.get("declared_entry_points")
    codeql, _raw = codeql_settings(run_root)
    expected = producer(
        pack_sha256=read_pack(repository_root / PACK_FOLDER).sha256, release=f"{codeql.version} {codeql.commit}",
        source_fingerprint=_source_fingerprint(run_root),
        declared=parse_declared_entry_points(declared).entries if declared else (),
        evidence=binary_evidence(metadata_root, identity))
    try:
        stores = matching_stores(source, identity, expected)
    except (KeyError, TypeError) as exc:
        raise ValueError(f"the store's manifest is damaged: {exc}") from exc
    except ValueError as exc:
        raise ValueError(f"the store can't be used for this run: {exc}") from exc
    builds = []
    for store in stores:
        with Program(store) as program:
            builds.append(program.build)
    if builds != [databases[identity]]:
        raise ValueError(f"the store can't be used for this run: it is of {', '.join(builds)}, not of {databases[identity]}")
    if source.resolve() == (metadata_root / source.parent.name / identity).resolve():
        raise ValueError("the store is already published there")
    # Its warnings go with it: they are about the same database.
    return publish_stores(stores, database_identity=identity, metadata_root=metadata_root,
                          producer={**expected, "warnings": list(manifest["producer"].get("warnings") or ())})