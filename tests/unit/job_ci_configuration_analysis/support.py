"""Lightweight unit-test fixtures for job_ci_configuration_analysis."""
from __future__ import annotations

from contextlib import contextmanager
import functools
import hashlib
from pathlib import Path
import shutil
from types import SimpleNamespace
from typing import Any, Mapping

from appsec_review.config import load_config
from appsec_review.config.host_pins import HostPins, host_pins_path, serialize_host_pins
from tests.host_pins_support import fixture_bindings, fixture_preinstalled
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.job_ci_configuration_analysis.job import CONSUMES, PRODUCES, TOPOLOGY
from appsec_review.retrieval import EntityKind, EntityRecord, IndexIdentity, LogicalIdentity, write_manifest
from appsec_review.retrieval.index import IndexBuilder
from appsec_review.runtime.artifacts import (
    GapStreamWriter,
    flip_current_symlink,
    unit_step_dir,
    write_instance_status,
)
from appsec_review.runtime.job import JobContext
from appsec_review.runtime.units import UnitContext
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage.shared import SharedArtifacts, publication_scope_for_owner
from tests.ci_support import DIGEST, FakeExecutor, checkov_workflow_permissions, zizmor_finding
from tests.container_fixture import copy_containers


ROOT = Path(__file__).resolve().parents[3]
SOURCE_FP = "a" * 64
def _fallback_host_pins(repo_root: Path) -> HostPins | None:
    pins_file = host_pins_path(repo_root)
    if pins_file.exists():
        return None
    return HostPins(pins_file, serialize_host_pins(fixture_bindings(), fixture_preinstalled()))


@functools.lru_cache(maxsize=1)
def _base_config():
    return load_config(ROOT / "appsec-review.toml", host_pins=_fallback_host_pins(ROOT))

__all__ = [
    "DIGEST",
    "FakeExecutor",
    "ROOT",
    "SOURCE_FP",
    "attempt_scope",
    "checkov_workflow_permissions",
    "isolated_config",
    "make_unit_context",
    "seed_accepted_catalog",
    "zizmor_finding",
]


class _MutableJobContext(JobContext):
    def __setattr__(self, name: str, value: Any) -> None:
        object.__setattr__(self, name, value)


class _MutableUnitContext(UnitContext):
    def __setattr__(self, name: str, value: Any) -> None:
        object.__setattr__(self, name, value)


def isolated_config(tmp_path: Path):
    shutil.copy2(ROOT / "appsec-review.toml", tmp_path / "appsec-review.toml")
    copy_containers(ROOT, tmp_path)
    return load_config(tmp_path / "appsec-review.toml", host_pins=_fallback_host_pins(tmp_path))


def seed_accepted_catalog(
    run_root: Path,
    target_root: Path,
    *,
    files: list[dict[str, Any]],
    source_fingerprint: str = SOURCE_FP,
    include_context_manifest: bool = True,
    include_stale_ci_index: bool = False,
) -> dict[str, Any]:
    """Stage a completed immutable job_target_catalog instance (plus retrieval manifest when requested)."""

    def _art(path: Path, payload: Mapping[str, Any]) -> dict[str, Any]:
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_json(path, dict(payload))
        return {
            "path": path.relative_to(run_root).as_posix(),
            "sha256": file_sha256(path),
            "size_bytes": path.stat().st_size,
        }

    run_root = run_root.resolve()
    target_root = target_root.resolve()
    cat_attempt = run_root / "jobs" / "job_target_catalog" / "default" / "attempt_0001"
    docs_dir = cat_attempt / "out" / "catalog_documents"
    part_ref = _art(
        docs_dir / "partition.json",
        {
            "schema": "appsec-review/repository-partition/1",
            "source_fingerprint": source_fingerprint,
            "files": files,
            "target_artifacts": [],
            "gaps": [],
        },
    )
    proj_ref = _art(
        docs_dir / "projects.json",
        {"schema": "appsec-review/project-catalog/1", "projects": []},
    )
    comp_ref = _art(
        docs_dir / "components.json",
        {"schema": "appsec-review/component-catalog/1", "components": []},
    )
    sys_ref = _art(
        docs_dir / "build_systems.json",
        {"schema": "appsec-review/build-systems/4", "systems": [], "source_only_scopes": []},
    )
    cc_ref = _art(
        docs_dir / "compile_commands.json",
        {"schema": "appsec-review/compile-commands/1", "files": []},
    )
    build_ref = _art(
        docs_dir / "builds.json",
        {"schema": "appsec-review/build-targets/2", "targets": []},
    )
    cat_doc = _art(
        docs_dir / "target-catalog.json",
        {
            "schema": "appsec-review/target-catalog/1",
            "source_fingerprint": source_fingerprint,
            "artifacts": {
                "repository_discovery.partition_repository": part_ref,
                "repository_discovery.discover_projects": proj_ref,
                "component_discovery.catalog_components": comp_ref,
                "build_discovery.discover_build_systems": sys_ref,
                "build_discovery.discover_compile_commands": cc_ref,
                "build_discovery.catalog_build_targets": build_ref,
            },
        },
    )

    outputs_payload: dict[str, Any] = {"artifact": cat_doc}
    manifest_path: Path | None = None
    manifest_sha: str | None = None
    if include_context_manifest:
        cat_manifest = docs_dir / "index-manifest.json"
        shard_fp = "f" * 64
        shard_file = cat_attempt / "out" / "source_files" / f"{shard_fp}.sqlite"
        builder = IndexBuilder(
            shard_file,
            name="source",
            fingerprint=shard_fp,
            target_snapshot=source_fingerprint,
            shard_id="source_files",
        )
        for item in files:
            fid = LogicalIdentity.derive(
                EntityKind.SOURCE_FILE,
                source_fingerprint,
                {"path": item["path"], "sha256": item["sha256"]},
            )
            builder.add_entity(EntityRecord(fid, item["sha256"], item["path"], item["path"], dict(item)))
        builder.add_coverage("catalog", "complete", None)
        shard_sha = builder.build()
        indexes = [
            IndexIdentity(
                "source",
                "appsec-review/retrieval-index/2",
                shard_sha,
                shard_fp,
                shard_file.relative_to(run_root).as_posix(),
                {"job": "job_target_catalog", "producer": "catalog"},
                (),
                "source_files",
            ),
        ]
        if include_stale_ci_index:
            stale_fp = "e" * 64
            stale_file = (
                run_root
                / "jobs"
                / "job_ci_configuration_analysis"
                / "stale"
                / "attempt_0001"
                / "out"
                / "ci_observations"
                / f"{stale_fp}.sqlite"
            )
            stale_builder = IndexBuilder(
                stale_file,
                name="observations",
                fingerprint=stale_fp,
                target_snapshot=source_fingerprint,
                shard_id="ci_stale",
            )
            stale_builder.add_coverage("stale", "complete", None)
            stale_sha = stale_builder.build()
            indexes.append(
                IndexIdentity(
                    "observations",
                    "appsec-review/retrieval-index/2",
                    stale_sha,
                    stale_fp,
                    stale_file.relative_to(run_root).as_posix(),
                    {"job": "job_ci_configuration_analysis", "producer": "stale"},
                    (),
                    "ci_stale",
                )
            )
        write_manifest(
            cat_manifest,
            run_id=run_root.name,
            target_snapshot=source_fingerprint,
            target_root=target_root,
            indexes=indexes,
        )
        manifest_path = cat_manifest
        manifest_sha = file_sha256(cat_manifest)
        outputs_payload["index_manifest"] = {
            "path": cat_manifest.relative_to(run_root).as_posix(),
            "sha256": manifest_sha,
        }

    gaps_path = cat_attempt / "gaps.jsonl"
    if gaps_path.exists():
        gaps_path.unlink()
    writer = GapStreamWriter(gaps_path, job_id="job_target_catalog")
    writer.close()
    atomic_json(
        cat_attempt / "result.json",
        {
            "status": "SUCCEEDED",
            "outputs": {"publish_catalog.publish_handoff": outputs_payload},
        },
    )
    write_instance_status(
        cat_attempt,
        run_id=run_root.name,
        job_id="job_target_catalog",
        instance="default",
        attempt_id="attempt_0001",
        terminal_status="SUCCEEDED",
        source_fingerprint=source_fingerprint,
        started_at="2026-10-28T00:00:00Z",
        completed_at="2026-10-28T00:00:01Z",
        duration_ms=0,
        gap_count=0,
        retryable_gap_count=0,
        retry_required=False,
    )
    flip_current_symlink(cat_attempt.parent, "attempt_0001")
    accepted = accepted_handoff(run_root, "job_target_catalog")
    assert accepted is not None
    return {
        "job_target_catalog": accepted.sha256,
        "manifest_path": manifest_path,
        "manifest_sha256": manifest_sha,
    }


def make_unit_context(
    tmp_path: Path,
    *,
    unit_id: str = "ci_discovery.discover_definitions",
    repository_root: Path = ROOT,
    target_files: Mapping[str, bytes | str] | None = None,
    settings_override: Mapping[str, Any] | None = None,
    source_fingerprint: str = SOURCE_FP,
    catalog_fingerprint: str | None = None,
    outputs: Mapping[str, Any] | None = None,
    seed_catalog: bool = True,
    include_context_manifest: bool = True,
    include_stale_ci_index: bool = False,
    run_id: str = "run_0001",
) -> tuple[UnitContext, list[dict[str, Any]], list[tuple[str, dict[str, Any]]]]:
    """Construct a fast, engine-free UnitContext for direct code-level unit calls."""
    tmp_path = tmp_path.resolve()
    run_root = tmp_path / "runs" / run_id
    attempt_root = run_root / "jobs" / "job_ci_configuration_analysis" / "default" / "attempt_0001"
    step_id, task_id = unit_id.split(".", 1)
    unit_root = unit_step_dir(attempt_root, unit_id)

    target_root = tmp_path / "target"
    target_root.mkdir(parents=True, exist_ok=True)
    files_spec = (
        {".github/workflows/ci.yml": "name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n"}
        if target_files is None
        else dict(target_files)
    )
    catalog_files: list[dict[str, Any]] = []
    for rel, raw in sorted(files_spec.items()):
        data = raw.encode("utf-8") if isinstance(raw, str) else raw
        dest = target_root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        catalog_files.append(
            {
                "path": rel,
                "sha256": hashlib.sha256(data).hexdigest(),
                "size_bytes": len(data),
            }
        )

    settings: dict[str, Any] = {
        "enabled": True,
        "max_files": 128,
        "max_file_bytes": 1_048_576,
        "max_observations_per_tool": 5_000,
        **(dict(settings_override) if settings_override else {}),
    }

    steps_map: dict[str, Any] = {}
    for s_name, tasks in TOPOLOGY.items():
        task_objs = {t_name: SimpleNamespace(settings={}) for t_name in tasks}
        steps_map[s_name] = SimpleNamespace(tasks=task_objs, task=task_objs.__getitem__)

    job_cfg = SimpleNamespace(
        job_id="job_ci_configuration_analysis",
        settings=settings,
        steps=steps_map,
        step=steps_map.__getitem__,
    )

    config_dir = run_root / "data" / "configuration"
    config_dir.mkdir(parents=True, exist_ok=True)
    resolved_path = config_dir / "resolved.json"
    if not resolved_path.is_file():
        resolved_path.write_bytes(_base_config().resolved_json)
        atomic_json(
            config_dir / "manifest.json",
            {"schema": "appsec-review/run-configuration/3", "resolved_sha256": _base_config().resolved_sha256},
        )

    manifest_path: Path | None = None
    manifest_sha: str | None = None
    if seed_catalog:
        seeded = seed_accepted_catalog(
            run_root,
            target_root,
            files=catalog_files,
            source_fingerprint=catalog_fingerprint or source_fingerprint,
            include_context_manifest=include_context_manifest,
            include_stale_ci_index=include_stale_ci_index,
        )
        manifest_path = seeded["manifest_path"]
        manifest_sha = seeded["manifest_sha256"]

    events: list[tuple[str, dict[str, Any]]] = []
    out_map = dict(outputs or {})
    job_ctx = _MutableJobContext(
        run_id=run_root.name,
        attempt_id="attempt_0001",
        trigger="unit",
        repository_root=repository_root,
        run_root=run_root,
        attempt_root=attempt_root,
        metadata_root=run_root / "metadata",
        orchestration={"system": "cli"},
        config=job_cfg,  # type: ignore[arg-type]
        events=SimpleNamespace(write=lambda event_type, **details: events.append((event_type, details))),  # type: ignore[arg-type]
        target_root=target_root,
        source_fingerprint=source_fingerprint,
        resolved_config_sha256=_base_config().resolved_sha256,
        input_manifest_path=manifest_path,
        input_manifest_sha256=manifest_sha,
        produces=PRODUCES,
        consumes=CONSUMES,
    )
    unit = _MutableUnitContext(
        job=job_ctx,
        unit_id=unit_id,
        step_id=step_id,
        task_id=task_id,
        unit_root=unit_root,
        outputs=out_map,
    )
    return unit, catalog_files, events


@contextmanager
def attempt_scope(unit: Any):
    """Activate SharedArtifacts provenance owner for direct unit-handler calls."""
    with publication_scope_for_owner(SharedArtifacts.for_job(unit.job)):
        yield
