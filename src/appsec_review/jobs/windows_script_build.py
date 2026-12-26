"""Execute operator-declared Windows container build scripts and publish build + CodeQL receipts."""
from __future__ import annotations

from collections.abc import Callable
import hashlib
from pathlib import Path
import subprocess
from typing import Any

from appsec_review.config.windows_build_script import WindowsBuildScriptSettings, build_windows_script_argv
from appsec_review.container_runtime import codeql_extractor_logs as extractor_logs
from appsec_review.container_runtime.windows_codeql_build import (
    WindowsCodeQLBuildResult,
    execute_windows_codeql_container_build,
)
from appsec_review.jobs.artifact_kinds import binary_role
from appsec_review.jobs.artifacts import PROBE_WORKSPACES
from appsec_review.runtime import UnitContext, execution_safety as safety
from appsec_review.runtime.artifacts import sanitize_instance_slug
from appsec_review.storage import atomic_json, canonical_json, file_sha256

RECEIPT_SCHEMA = "appsec-review/language-build-receipt/1"
EXECUTOR_IDENTITY = "appsec-review/windows-codeql-container-executor/1"


def execute_windows_script_build(
    unit: UnitContext,
    settings: WindowsBuildScriptSettings,
    *,
    executor_factory: Callable[[WindowsBuildScriptSettings, Path], WindowsCodeQLBuildResult] | None = None,
) -> dict[str, Any]:
    """Run one configured Windows build script inside the Windows CodeQL container."""
    safety.check_running()
    identifier = settings.build_unit_id
    relative = settings.target_root.replace("\\", "/")
    family = settings.family
    fingerprint = hashlib.sha256(
        canonical_json(
            {
                "schema": "appsec-review/windows-script-build-fingerprint/1",
                "source_fingerprint": unit.job.source_fingerprint,
                "build_unit_id": identifier,
                "root": relative,
                "settings_sha256": settings.identity,
            }
        )
    ).hexdigest()

    image_meta = {
        "executor_kind": "windows-container",
        "image_tag": settings.docker_image,
        "image_id": settings.docker_image_id or None,
    }
    receipt: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "executor_identity": EXECUTOR_IDENTITY,
        "source_fingerprint": unit.job.source_fingerprint,
        "build_unit_id": identifier,
        "family": family,
        "build_system": "windows_script",
        "root": relative,
        "fingerprint": fingerprint,
        "settings_fingerprint": settings.identity,
        "probe_disposition": "COMPUTED",
        "terminal_status": "FAILED",
        "workspace": None,
        "image": image_meta,
        "image_id": settings.docker_image_id or None,
        "commands": [
            {
                "argv": build_windows_script_argv(settings),
                "working_directory": settings.working_directory,
                "provenance": "operator-windows-build-script",
            }
        ],
        "artifacts": [],
        "gaps": [],
        "checkpoint_reused": False,
        "capture_provenance": {"complete": False, "compiler_execution_observed": False},
    }

    slug = sanitize_instance_slug(identifier)
    base = (
        unit.job.output_dir(PROBE_WORKSPACES, instance=slug)
        if PROBE_WORKSPACES in unit.job.produces
        else unit.job.run_root / "jobs" / "job_project_build" / slug / unit.job.attempt_id / "out" / PROBE_WORKSPACES.name
    )
    out_root = base / "windows_script"

    run_executor = executor_factory or execute_windows_codeql_container_build
    try:
        result = run_executor(settings, out_root)
    except (RuntimeError, OSError, ValueError, TimeoutError, subprocess.TimeoutExpired) as exc:
        receipt["terminal_status"] = "FAILED"
        receipt["gaps"] = [f"Windows CodeQL container build {settings.id!r} failed: {type(exc).__name__}: {exc}"]
        return receipt

    workspace_rel = result.workspace_dir.relative_to(unit.job.run_root).as_posix()
    db_rel = result.database_dir.relative_to(unit.job.run_root).as_posix()
    published_artifacts: list[dict[str, Any]] = []
    for item in sorted(result.artifacts, key=lambda x: x["relative_path"]):
        rel_path = item["relative_path"]
        full_path = result.workspace_dir / rel_path
        kind, container_fmt = binary_role(full_path)
        if full_path.suffix.lower() == ".pdb" and not kind:
            kind, container_fmt = "debug-symbols", "pdb"
        published_artifacts.append(
            {
                "path": full_path.relative_to(unit.job.run_root).as_posix(),
                "sha256": file_sha256(full_path),
                "size_bytes": full_path.stat().st_size,
                "kind": kind or "binary",
                "format": container_fmt or full_path.suffix.lower().lstrip("."),
                "workspace_path": rel_path,
                "mapping": "exact-workspace-path",
                "mapping_confidence": 1.0,
            }
        )

    receipt["image"] = {
        "executor_kind": "windows-container",
        "image_tag": result.image_tag,
        "image_id": result.image_id,
    }
    receipt["image_id"] = result.image_id
    receipt["workspace"] = workspace_rel
    receipt["artifacts"] = published_artifacts
    receipt["terminal_status"] = "SUCCEEDED"
    receipt["capture_provenance"] = {
        "complete": True,
        "compiler_execution_observed": result.archived_source_file_count > 0,
        "archived_source_file_count": result.archived_source_file_count,
        "codeql_version": result.codeql_version,
    }
    receipt["captured_codeql_database"] = {
        "id": settings.id,
        "language": result.language,
        "run_database_path": db_rel,
        "root": relative,
        "source_prefix": settings.source_root,
        "min_compiled_files": settings.min_compiled_files,
        "archived_source_file_count": result.archived_source_file_count,
        "codeql_version": result.codeql_version,
    }
    if result.language == "cpp":
        # Files the extractor gave up on are a coverage gap in a build that still succeeded.
        extraction = extractor_logs.scan_extractor_logs(result.database_dir, settings.source_root)
        report_path = out_root / extractor_logs.REPORT_NAME
        atomic_json(report_path, extraction)
        receipt["codeql_extraction"] = {
            **extractor_logs.extraction_summary(extraction),
            "report": {
                "path": report_path.relative_to(unit.job.run_root).as_posix(),
                "sha256": file_sha256(report_path),
            },
        }
        receipt["gaps"].extend(extractor_logs.extraction_gaps(extraction))
    return receipt
