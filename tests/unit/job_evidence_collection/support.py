"""Shared code-level test fixtures and fake container executor for job_evidence_collection."""

from __future__ import annotations

from contextlib import contextmanager
import functools
import hashlib
import json
from pathlib import Path
import shutil
from types import SimpleNamespace
from typing import Any, Mapping
import zipfile

from appsec_review.config import load_config
from appsec_review.config.host_pins import HostPins, host_pins_path, serialize_host_pins
from tests.host_pins_support import fixture_bindings, fixture_preinstalled
from appsec_review.config.assurance import ComponentReleases, ReviewPolicy
from appsec_review.config.evidence_collection import EvidenceCollectionSettings
from appsec_review.container_runtime import load_catalog
from appsec_review.container_runtime.executor import ExecutionResult
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.job_evidence_collection.adapters import ADAPTERS, ScanCatalog, adapter_registry
from appsec_review.jobs.job_evidence_collection.job import CONSUMES, PRODUCES, TOPOLOGY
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
from tests.container_fixture import copy_containers
from tests.release_support import declare_releases


ROOT = Path(__file__).resolve().parents[3]
DIGEST = "sha256:" + "a" * 64
SOURCE_FP = "f" * 64
def _fallback_host_pins(repo_root: Path) -> HostPins | None:
    pins_file = host_pins_path(repo_root)
    if pins_file.exists():
        return None
    return HostPins(pins_file, serialize_host_pins(fixture_bindings(), fixture_preinstalled()))


@functools.lru_cache(maxsize=1)
def _base_config():
    return load_config(ROOT / "appsec-review.toml", host_pins=_fallback_host_pins(ROOT))


EMPTY_REPORTS = {
    "tool-gitleaks": [], "tool-semgrep": {"results": []}, "tool-opengrep": {"results": []},
    "tool-gosec": {"Issues": []}, "tool-mobsfscan": {"results": {}},
    "tool-shellcheck": {"comments": []}, "tool-phpcs": {"files": {}},
    "tool-phpstan": {"files": {}, "errors": []}, "tool-psalm": [],
    "tool-pmd": {"files": []}, "tool-syft": {"artifacts": []},
    "tool-osv-scanner": {"results": []}, "tool-grype": {"matches": []},
    "tool-hadolint": [], "tool-checkov": {"results": {"failed_checks": [], "passed_checks": []}},
    "tool-trivy": {"Results": []}, "tool-zizmor": [],
    "tool-blint": {"findings": [], "analyzed": ["app"]},
}


class _MutableJobContext(JobContext):
    def __setattr__(self, name: str, value: Any) -> None:
        object.__setattr__(self, name, value)


class _MutableUnitContext(UnitContext):
    def __setattr__(self, name: str, value: Any) -> None:
        object.__setattr__(self, name, value)


class FakeExecutor:
    """Deterministic fake ContainerExecutor that never invokes Docker."""

    def __init__(self, repository: Path, run_root: Path, calls: list[str]):
        self.catalog = load_catalog(repository)
        self.run_root = run_root
        self.calls = calls

    def resolve_image(self, tool: Any) -> str:
        return DIGEST

    def execute(self, request: Any) -> ExecutionResult:
        self.calls.append(request.tool_id)
        for mount in request.extra_mounts:
            if mount.source.is_file():
                assert mount.source.stat().st_mode & 0o004, f"{mount.source} is unreadable by the tool user"
        request.scratch_root.mkdir(parents=True, exist_ok=True)
        stdout = request.scratch_root / "raw" / "stdout.bin"
        stderr = request.scratch_root / "raw" / "stderr.bin"
        stdout.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(EMPTY_REPORTS.get(request.tool_id, {})).encode()
        stdout.write_bytes(payload)
        stderr.write_bytes(b"")
        output_names = {
            "tool-gitleaks": "output.json",
            "tool-semgrep": "output.json",
            "tool-opengrep": "output.json",
            "tool-gosec": "output.json",
            "tool-mobsfscan": "output.json",
            "tool-syft": "output.json",
            "tool-osv-scanner": "output.json",
            "tool-grype": "output.json",
            "tool-trivy": "output.json",
            "tool-blint": "blint-report.json",
        }
        if request.tool_id in output_names:
            if request.tool_id == "tool-blint":
                (request.scratch_root / "reviews.json").write_text('[{"exe_name": "app"}]', encoding="utf-8")
                (request.scratch_root / "findings.json").write_text('{"findings": []}', encoding="utf-8")
            (request.scratch_root / output_names[request.tool_id]).write_bytes(payload)
        if request.tool_id == "tool-semgrep" or request.tool_id == "tool-opengrep":
            scanned = [arg for arg in request.argv if arg.startswith("/target/")]
            (request.scratch_root / "output.json").write_text(
                json.dumps({"results": [], "errors": [], "paths": {"scanned": scanned}}),
                encoding="utf-8",
            )
        if request.tool_id == "tool-spotbugs":
            (request.scratch_root / "output.xml").write_text("<BugCollection/>", encoding="utf-8")
        if request.tool_id == "tool-cppcheck":
            (request.scratch_root / "output.xml").write_text("<results><errors/></results>", encoding="utf-8")
        if request.tool_id == "tool-pmd":
            (request.scratch_root / "output.json").write_text('{"files":[]}', encoding="utf-8")
        receipt = request.scratch_root / "execution.json"
        receipt.write_text("{}", encoding="utf-8")
        rel = lambda path: path.relative_to(self.run_root).as_posix()
        return ExecutionResult(
            "appsec-review/container-execution/1",
            request.tool_id,
            "fixture:1",
            DIGEST,
            DIGEST,
            "argv",
            (),
            {},
            "start",
            "end",
            0,
            False,
            False,
            False,
            False,
            rel(stdout),
            rel(stderr),
            rel(receipt),
        )


def fixture(tmp_path: Path):
    """Build a hermetic repository/config/target fixture without copying host feed archives."""
    shutil.copy2(ROOT / "appsec-review.toml", tmp_path / "appsec-review.toml")
    config_path = tmp_path / "appsec-review.toml"
    releases = [
        "platform",
        "validation",
        *adapter_registry(),
        *(f"rules_{tool}" for tool in adapter_registry()),
    ]
    text = config_path.read_text(encoding="utf-8")
    config_path.write_text(declare_releases(text, **{key: "fixture-1" for key in releases}), encoding="utf-8")
    copy_containers(ROOT, tmp_path)
    shutil.copytree(ROOT / "rules", tmp_path / "rules")
    target = tmp_path / "target"
    (target / ".github" / "workflows").mkdir(parents=True)
    (target / "main.py").write_text("print('fixture')\n", encoding="utf-8")
    (target / "main.go").write_text("package main\nfunc main(){}\n", encoding="utf-8")
    (target / "main.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")
    (target / "app.php").write_text("<?php echo 'fixture';\n", encoding="utf-8")
    (target / "run.sh").write_text("#!/bin/sh\necho fixture\n", encoding="utf-8")
    (target / "MainActivity.java").write_text("class MainActivity {}\n", encoding="utf-8")
    (target / "Dockerfile").write_text("FROM busybox\n", encoding="utf-8")
    (target / "main.tf").write_text('resource "x" "y" {}\n', encoding="utf-8")
    (target / ".github" / "workflows" / "ci.yml").write_text("on: push\njobs: {}\n", encoding="utf-8")
    (target / "package-lock.json").write_text('{"lockfileVersion":3,"packages":{}}', encoding="utf-8")
    return load_config(config_path, host_pins=_fallback_host_pins(tmp_path)), target


def write_osv_feed(repository_root: Path, ecosystems: tuple[str, ...] = ("npm",)) -> Path:
    """Publish a tiny synthetic OSV snapshot under ``repository_root/data/feeds/osv``."""
    from appsec_review.jobs.job_third_party_data_sync.steps.osv_sync import feed as osv

    staging = repository_root / ".osv-staging"
    staging.mkdir(parents=True, exist_ok=True)
    files: dict[str, Path] = {}
    for ecosystem in ecosystems:
        archive = staging / f"{ecosystem}.zip"
        with zipfile.ZipFile(archive, "w") as handle:
            handle.writestr(f"OSV-{ecosystem}.json", json.dumps({"id": f"OSV-{ecosystem}"}))
        files[f"sources/{ecosystem}.zip"] = archive
    settings = osv.OsvSettings.from_mapping(
        repository_root, {"feed_root": "data/feeds/osv", "ecosystems": list(ecosystems)}
    )
    fetched = {"archives": {ecosystem: {"path": str(files[f"sources/{ecosystem}.zip"])} for ecosystem in ecosystems}}
    osv.publish(settings, fetched, osv.index(settings, fetched, staging))
    shutil.rmtree(staging, ignore_errors=True)
    return repository_root / "data" / "feeds" / "osv"


def make_unit_context(
    tmp_path: Path,
    *,
    unit_id: str = "source_sast.shellcheck_scan",
    repository_root: Path = ROOT,
    target_files: Mapping[str, bytes | str] | None = None,
    settings_override: Mapping[str, Any] | None = None,
    task_settings: Mapping[str, Any] | None = None,
    declared_releases: bool = True,
    strict_platform_verification: bool = False,
    disable_grype: bool = False,
    enable_swift: bool = False,
    source_fingerprint: str = SOURCE_FP,
    outputs: Mapping[str, Any] | None = None,
) -> tuple[UnitContext, ScanCatalog, list[tuple[str, dict[str, Any]]]]:
    """Construct a fast, engine-free UnitContext + ScanCatalog for direct code-level calls."""
    del strict_platform_verification
    tmp_path = tmp_path.resolve()
    run_root = tmp_path / "runs" / "run_0001"
    attempt_root = run_root / "jobs" / "job_evidence_collection" / "default" / "attempt_0001"
    step_id, task_id = unit_id.split(".", 1)
    unit_root = unit_step_dir(attempt_root, unit_id)

    target_root = tmp_path / "target"
    target_root.mkdir(parents=True, exist_ok=True)
    files_spec = {"run.sh": "#!/bin/sh\necho hi\n"} if target_files is None else dict(target_files)
    catalog_files: list[dict[str, Any]] = []
    lang_by_suffix = {
        ".py": "Python",
        ".go": "Go",
        ".cpp": "C++",
        ".c": "C",
        ".h": "C",
        ".java": "Java",
        ".kt": "Kotlin",
        ".swift": "Swift",
        ".scala": "Scala",
        ".php": "PHP",
        ".sh": "Shell",
        ".tf": "HCL",
    }
    for rel, raw in sorted(files_spec.items()):
        data = raw.encode("utf-8") if isinstance(raw, str) else raw
        dest = target_root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        catalog_files.append({
            "path": rel,
            "sha256": hashlib.sha256(data).hexdigest(),
            "size_bytes": len(data),
            "language": lang_by_suffix.get(Path(rel).suffix.lower()),
        })

    settings = {
        "enabled": True,
        "tool_retries": 1,
        "osv_memory": "3g",
        "osv_max_lockfiles_per_invocation": 50,
        **(dict(settings_override) if settings_override else {}),
    }
    typed_settings = EvidenceCollectionSettings(
        tool_retries=int(settings["tool_retries"]),
        osv_memory=str(settings["osv_memory"]),
        osv_max_lockfiles_per_invocation=int(settings["osv_max_lockfiles_per_invocation"]),
        cppcheck_max_files_per_invocation=int(settings.get("cppcheck_max_files_per_invocation", 160)),
        cppcheck_memory=str(settings.get("cppcheck_memory", "2g")),
        sast_memory=str(settings.get("sast_memory", "3g")),
        max_findings_per_scope=int(settings.get("max_findings_per_scope", 5000)),
    )
    releases = (
        {
            "platform": "fixture-1",
            "validation": "fixture-1",
            **{tool: "fixture-1" for tool in ADAPTERS},
            **{f"rules_{tool}": "fixture-1" for tool in ADAPTERS},
        }
        if declared_releases
        else {}
    )
    policy = ReviewPolicy(
        releases=ComponentReleases(values=releases),
    )

    events: list[tuple[str, dict[str, Any]]] = []
    task_cfg = SimpleNamespace(settings=dict(task_settings or {}))
    steps_map = {
        s: SimpleNamespace(
            tasks={t: (task_cfg if (s, t) == (step_id, task_id) else SimpleNamespace(settings={})) for t in tasks},
            task=lambda t, s_name=s, t_list=tasks: (
                task_cfg if (s_name, t) == (step_id, task_id) else SimpleNamespace(settings={})
            ),
        )
        for s, tasks in TOPOLOGY.items()
    }
    job_cfg = SimpleNamespace(
        job_id="job_evidence_collection",
        settings=settings,
        typed_settings=typed_settings,
        steps=steps_map,
        step=steps_map.__getitem__,
    )
    out_map = dict(outputs or {})
    config_dir = run_root / "data" / "configuration"
    config_dir.mkdir(parents=True, exist_ok=True)
    resolved_path = config_dir / "resolved.json"
    if not resolved_path.is_file():
        resolved_path.write_bytes(_base_config().resolved_json)
        atomic_json(
            config_dir / "manifest.json",
            {"schema": "appsec-review/run-configuration/3", "resolved_sha256": _base_config().resolved_sha256},
        )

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
        input_manifest_path=None,
        input_manifest_sha256=None,
        tools=SimpleNamespace(disable_grype=disable_grype, enable_swift=enable_swift),  # type: ignore[arg-type]
        review_policy=policy,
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
    catalog = ScanCatalog(
        source_fingerprint=source_fingerprint,
        handoff_sha256="c" * 64,
        files=tuple(catalog_files),
        projects=({"root": ".", "ecosystem": "generic"},),
        artifacts=(),
        target_root=target_root,
        compile_commands=(),
    )
    return unit, catalog, events


@contextmanager
def attempt_scope(unit: Any):
    """Activate SharedArtifacts provenance owner for direct unit-handler calls."""
    with publication_scope_for_owner(SharedArtifacts.for_job(unit.job)):
        yield


def _finalize_instance(
    run_root: Path,
    job_id: str,
    attempt_dir: Path,
    *,
    source_fingerprint: str,
    outputs: Mapping[str, Any],
    artifacts: list[dict[str, Any]] | None = None,
) -> str:
    gaps_path = attempt_dir / "gaps.jsonl"
    if gaps_path.exists():
        gaps_path.unlink()
    writer = GapStreamWriter(gaps_path, job_id=job_id)
    writer.close()
    result_doc: dict[str, Any] = {"status": "SUCCEEDED", "outputs": dict(outputs)}
    if artifacts is not None:
        result_doc["artifacts"] = artifacts
    atomic_json(attempt_dir / "result.json", result_doc)
    write_instance_status(
        attempt_dir,
        run_id=run_root.name,
        job_id=job_id,
        instance=attempt_dir.parent.name,
        attempt_id=attempt_dir.name,
        terminal_status="SUCCEEDED",
        source_fingerprint=source_fingerprint,
        started_at="2026-10-28T00:00:00Z",
        completed_at="2026-10-28T00:00:01Z",
        duration_ms=0,
        gap_count=0,
        retryable_gap_count=0,
        retry_required=False,
    )
    flip_current_symlink(attempt_dir.parent, attempt_dir.name)
    accepted = accepted_handoff(run_root, job_id)
    assert accepted is not None
    return accepted.sha256


def seed_accepted_catalog_and_plan(
    run_root: Path,
    target_root: Path,
    *,
    files: list[dict[str, Any]],
    projects: list[dict[str, Any]] | None = None,
    build_targets: list[dict[str, Any]] | None = None,
    compile_commands: list[dict[str, Any]] | None = None,
    scanner_selections: list[dict[str, Any]] | None = None,
    source_fingerprint: str = SOURCE_FP,
    plan_fingerprint: str | None = None,
    include_intake: bool = True,
) -> dict[str, str]:
    """Stage completed immutable instances for intake, target catalog, and target analysis plan."""
    run_root = run_root.resolve()
    target_root = target_root.resolve()
    shas: dict[str, str] = {}

    def _art(path: Path, payload: Mapping[str, Any]) -> dict[str, Any]:
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_json(path, dict(payload))
        return {
            "path": path.relative_to(run_root).as_posix(),
            "sha256": file_sha256(path),
            "size_bytes": path.stat().st_size,
        }

    if include_intake:
        intake_attempt = run_root / "jobs" / "job_review_intake" / "default" / "attempt_0001"
        intake_doc = _art(
            intake_attempt / "out" / "review_intake" / "review-intake.json",
            {
                "schema": "appsec-review/review-intake/1",
                "source_fingerprint": source_fingerprint,
                "target": {"path": str(target_root)},
            },
        )
        shas["job_review_intake"] = _finalize_instance(
            run_root,
            "job_review_intake",
            intake_attempt,
            source_fingerprint=source_fingerprint,
            outputs={"publish_intake.publish_handoff": {"artifact": intake_doc}},
        )

    cat_attempt = run_root / "jobs" / "job_target_catalog" / "default" / "attempt_0001"
    docs_dir = cat_attempt / "out" / "catalog_documents"
    bin_file = cat_attempt / "out" / "target_artifact_inputs" / "bin" / "app.bin"
    bin_file.parent.mkdir(parents=True, exist_ok=True)
    bin_file.write_bytes(b"\x7fELF")
    bin_ref = {
        "path": bin_file.relative_to(run_root).as_posix(),
        "sha256": file_sha256(bin_file),
        "size_bytes": bin_file.stat().st_size,
    }
    intake_item = {
        "schema": "appsec-review/target-artifact-intake/1",
        "source_fingerprint": source_fingerprint,
        "target_relative_path": "bin/app.bin",
        **bin_ref,
    }
    part_ref = _art(
        docs_dir / "partition.json",
        {
            "schema": "appsec-review/repository-partition/1",
            "source_fingerprint": source_fingerprint,
            "files": files,
            "target_artifacts": [intake_item],
            "gaps": [
                {"path": "vendor/skip", "reason": "excluded_directory"},
                {"path": "broken/link", "reason": "symlink_outside_target"},
            ],
        },
    )
    proj_ref = _art(
        docs_dir / "projects.json",
        {"schema": "appsec-review/project-catalog/1", "projects": projects or []},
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
        {"schema": "appsec-review/compile-commands/1", "files": compile_commands or []},
    )
    build_ref = _art(
        docs_dir / "builds.json",
        {"schema": "appsec-review/build-targets/2", "targets": build_targets or []},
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
    index_entries = [
        IndexIdentity(
            "source",
            "appsec-review/retrieval-index/2",
            shard_sha,
            shard_fp,
            shard_file.relative_to(run_root).as_posix(),
            {"job": "job_target_catalog", "producer": "catalog"},
            (),
            "source_files",
        )
    ]
    cat_manifest = docs_dir / "index-manifest.json"
    write_manifest(
        cat_manifest,
        run_id=run_root.name,
        target_snapshot=source_fingerprint,
        target_root=target_root,
        indexes=index_entries,
    )
    legacy_manifest = run_root / "data" / "indices" / "manifests" / "catalog-attempt_0001.json"
    write_manifest(
        legacy_manifest,
        run_id=run_root.name,
        target_snapshot=source_fingerprint,
        target_root=target_root,
        indexes=index_entries,
    )
    shas["job_target_catalog"] = _finalize_instance(
        run_root,
        "job_target_catalog",
        cat_attempt,
        source_fingerprint=source_fingerprint,
        outputs={
            "publish_catalog.publish_handoff": {
                "artifact": cat_doc,
                "index_manifest": {
                    "path": cat_manifest.relative_to(run_root).as_posix(),
                    "sha256": file_sha256(cat_manifest),
                },
            }
        },
        artifacts=[bin_ref, part_ref, proj_ref, comp_ref, sys_ref, cc_ref, build_ref, cat_doc],
    )

    if scanner_selections is not None:
        from appsec_review.jobs.build_topology import _identity_graph1
        from appsec_review.jobs.job_target_analysis_plan.planning import PLAN_SCHEMA

        plan_fp = plan_fingerprint or source_fingerprint
        exec_graph: dict[str, Any] = {
            "schema": "appsec-review/build-topology/1",
            "source_fingerprint": plan_fp,
            "nodes": [],
            "edges": [],
            "external_requirements": [],
            "coverage_gaps": [],
        }
        exec_graph["topology_id"] = _identity_graph1(exec_graph)
        plan_attempt = run_root / "jobs" / "job_target_analysis_plan" / "default" / "attempt_0001"
        plan_payload = {
            "schema": PLAN_SCHEMA,
            "source_fingerprint": plan_fp,
            "catalog_handoff_sha256": shas["job_target_catalog"],
            "components": [],
            "scanner_selections": scanner_selections,
            "build_actions": [],
            "build_topology": {"executable_graph": exec_graph},
            "coverage_gaps": [],
        }
        plan_ref = _art(
            plan_attempt / "out" / "analysis_plan_documents" / "accepted-analysis-plan.json",
            plan_payload,
        )
        shas["job_target_analysis_plan"] = _finalize_instance(
            run_root,
            "job_target_analysis_plan",
            plan_attempt,
            source_fingerprint=plan_fp,
            outputs={
                "plan_acceptance.publish_handoff": {
                    "schema": "appsec-review/target-analysis-plan-handoff/1",
                    "artifact": plan_ref,
                }
            },
        )

    return shas
