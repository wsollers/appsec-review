"""Catalog reads shared by environment analysis, planning, and downstream analyzers."""
from __future__ import annotations

from collections.abc import Callable, Mapping
import hashlib
import json
from pathlib import Path
from typing import Any

from appsec_review.storage.whole_file import read_file_bytes, read_file_text


def read_artifact(run_root: Path, identity: Mapping[str, Any], *,
                  byte_limit: int = 512 * 1024 * 1024,
                  before_read: Callable[[], None] | None = None) -> Mapping[str, Any]:
    """Read a hash-bound catalog or planning document within its supported byte ceiling."""
    from appsec_review.storage.shared import safe_path
    path = safe_path(run_root, str(identity.get("path", "")))
    if run_root.resolve() not in path.parents:
        raise ValueError("accepted upstream artifact is unavailable or outside the run")
    return read_bounded(path, identity, byte_limit=byte_limit, before_read=before_read)


def read_bounded(path: Path, identity: Mapping[str, Any], *, byte_limit: int = 512 * 1024 * 1024,
                 before_read: Callable[[], None] | None = None) -> Mapping[str, Any]:
    """Read the resolved file of a hash-bound document; ``identity`` describes those exact bytes."""
    if type(byte_limit) is not int or byte_limit < 1:
        raise ValueError("unsupported accepted-artifact byte limit")
    if not path.is_file():
        raise ValueError("accepted upstream artifact is unavailable or outside the run")
    size = path.stat().st_size
    if size > byte_limit:
        raise ValueError("accepted upstream artifact exceeds its byte bound")
    if before_read is not None:
        before_read()
    data = read_file_bytes(path)
    if (len(data) != size or len(data) > byte_limit or identity.get("size_bytes", size) != size
            or ("sha256" in identity and hashlib.sha256(data).hexdigest() != identity.get("sha256"))):
        raise ValueError("accepted upstream artifact identity changed")
    value = json.loads(data)
    if not isinstance(value, Mapping):
        raise ValueError("accepted upstream artifact must be a JSON object")
    return value


def _artifact_inputs(run_root: Path, partition: Mapping[str, Any],
                     handoff: Mapping[str, Any]) -> tuple[dict[str, Any], ...]:
    from appsec_review.retrieval.model import normalize_relative_path
    from appsec_review.storage.shared import safe_path

    references = {(item["path"], item["sha256"], item["size_bytes"]) for item in handoff.get("artifacts", ())}
    projected = {}
    for item in partition.get("target_artifacts", ()):
        if not isinstance(item, Mapping):
            raise ValueError("accepted target artifact intake must be an object")
        path = normalize_relative_path(item.get("target_relative_path"))
        item_path = item.get("path")
        valid_prefix = isinstance(item_path, str) and (
            item_path.startswith("jobs/job_target_catalog/")
            or item_path.startswith("data/shared/objects/")
        )
        if (path != item["target_relative_path"]
                or item.get("schema") != "appsec-review/target-artifact-intake/1"
                or item.get("source_fingerprint") != partition["source_fingerprint"]
                or not valid_prefix
                or not isinstance(item.get("sha256"), str)
                or type(item.get("size_bytes")) is not int
                or (references and (item["path"], item["sha256"], item["size_bytes"]) not in references)):
            raise ValueError("accepted target artifact intake identity differs from its catalog")
        safe_path(run_root, item["path"])
        if path in projected:
            raise ValueError("accepted target artifact intake repeats a target path")
        projected[path] = {"path": path, "sha256": item["sha256"], "size_bytes": item["size_bytes"],
                           "intake": dict(item)}
    return tuple(projected[path] for path in sorted(projected))


def load_accepted_catalog(run_root: Path) -> dict[str, Any]:
    """Resolve the completed ``job_target_catalog`` outputs from ``jobs/job_target_catalog/*/current/``."""
    from appsec_review.indexing.store import accepted_handoff
    from appsec_review.jobs.artifacts import CATALOG_DOCUMENTS
    from appsec_review.runtime.artifacts import resolve_artifact_inputs
    from appsec_review.storage.shared import safe_path

    accepted = accepted_handoff(run_root, "job_target_catalog")
    if accepted is None:
        raise ValueError("accepted job_target_catalog output is unavailable")
    handoff = accepted.handoff

    def read_document(identity: Mapping[str, Any], *, byte_limit: int = 512 * 1024 * 1024) -> Mapping[str, Any]:
        rel = str(identity.get("path", ""))
        if not rel:
            raise ValueError("accepted catalog artifact identity is missing path")
        path = safe_path(run_root, rel)
        return read_bounded(path, identity, byte_limit=byte_limit)

    published = handoff.get("outputs", {}).get("publish_catalog.publish_handoff", {})
    if isinstance(published, Mapping) and isinstance(published.get("artifact"), Mapping):
        catalog = read_document(published["artifact"])
    else:
        resolved_docs = resolve_artifact_inputs(run_root, CATALOG_DOCUMENTS)
        catalog_entry = next(
            (item for item in resolved_docs if item.path.name in {"target-catalog.json", "catalog.json"}),
            None,
        )
        if catalog_entry is None:
            for item in resolved_docs:
                if item.path.suffix == ".json":
                    candidate = json.loads(read_file_text(item.path))
                    if isinstance(candidate, Mapping) and candidate.get("schema") == "appsec-review/target-catalog/1":
                        catalog_entry = item
                        break
        if catalog_entry is None:
            raise ValueError("accepted target catalog document is unavailable")
        catalog = json.loads(read_file_text(catalog_entry.path))

    if catalog.get("schema") != "appsec-review/target-catalog/1":
        raise ValueError("target catalog schema is unsupported")
    if handoff.get("source_fingerprint") not in {None, "", "none", catalog.get("source_fingerprint")}:
        raise ValueError("accepted catalog and handoff source identities differ")
    artifacts = catalog.get("artifacts", {})
    partition = read_document(artifacts["repository_discovery.partition_repository"])
    projects = read_document(artifacts["repository_discovery.discover_projects"])
    components = read_document(artifacts["component_discovery.catalog_components"])
    builds = read_document(artifacts["build_discovery.discover_build_systems"])
    compile_databases = read_document(artifacts["build_discovery.discover_compile_commands"])
    targets = read_document(artifacts["build_discovery.catalog_build_targets"])
    expected_schemas = (
        (partition, "repository-partition/1"), (projects, "project-catalog/1"),
        (components, "component-catalog/1"), (builds, "build-systems/4"),
        (compile_databases, "compile-commands/1"), (targets, "build-targets/2"),
    )
    if any(value.get("schema") != "appsec-review/" + schema for value, schema in expected_schemas):
        raise ValueError("accepted catalog child artifact schema is unsupported")
    if partition.get("source_fingerprint") != catalog["source_fingerprint"]:
        raise ValueError("accepted catalog partition source identity differs")
    recognized_names = {
        "CMakeLists.txt", "Makefile", "configure.ac", "configure.in", "Makefile.am", "meson.build",
        "BUILD", "WORKSPACE", "MODULE.bazel", "pom.xml", "build.gradle", "build.gradle.kts",
        "package.json", "tsconfig.json", "Cargo.toml", "go.mod", "pyproject.toml", "Dockerfile",
    }
    files = tuple(partition.get("files", ()))
    extra_builds = [item for item in files if Path(str(item["path"])).name in recognized_names or
                    Path(str(item["path"])).suffix.lower() in {".csproj", ".sln", ".vcxproj"}]
    by_path = {str(item["path"]): item for item in (*builds.get("systems", ()), *extra_builds)}
    gaps = [*partition.get("gaps", ()), *projects.get("gaps", ()), *components.get("gaps", ()),
            *builds.get("gaps", ()), *compile_databases.get("gaps", ()), *targets.get("gaps", ())]
    return {
        "source_fingerprint": catalog["source_fingerprint"],
        "catalog_handoff_sha256": accepted.sha256,
        "files": files, "projects": tuple(projects.get("projects", ())),
        "components": tuple(components.get("components", ())),
        "build_files": tuple(by_path[key] for key in sorted(by_path)),
        "build_units": tuple(targets.get("targets", ())),
        "source_only_scopes": tuple(builds.get("source_only_scopes", ())),
        "compile_databases": tuple(compile_databases.get("files", ())),
        "accepted_artifacts": _artifact_inputs(run_root, partition, handoff),
        "gaps": tuple(gaps),
    }
