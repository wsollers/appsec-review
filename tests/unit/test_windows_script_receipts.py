"""A Windows script build must reach its consumers without a Linux enforcement record."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config.windows_build_script import WindowsBuildScriptSettings
from appsec_review.container_runtime.windows_codeql_build import WindowsCodeQLBuildResult
from appsec_review.jobs.job_artifact_indexing import job as indexing
from appsec_review.jobs.job_debug_symbol_indexing.job import _producer_image
from appsec_review.jobs.job_language_build import job as language
from appsec_review.jobs.job_project_build import job as project
from appsec_review.jobs.windows_script_build import execute_windows_script_build
from appsec_review.jobs.windows_script_receipts import is_windows_script_receipt

UNIT = "windows_script_engine"
SOURCE = "c" * 64
FILES = {
    "bin/client.exe": b"MZ" + b"\0" * 126,
    "bin/client.pdb": b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0" + b"\0" * 64,
    "bin/client.ilk": b"incremental",
    "bin/readme.png": b"picture",
}


def _built(run_root: Path) -> dict:
    settings = WindowsBuildScriptSettings(
        enabled=True, id="engine", language="cpp", target_root=".", shell="cmd",
        script=r"D:\Builds\src\build.bat", source_root=r"D:\Builds\src",
        working_directory=r"D:\Builds\src", min_compiled_files=1, allow_host_paths=True)

    def executor(ws, out_root):
        for name in ("codeql-db", "logs"):
            (out_root / name).mkdir(parents=True)
        for name, payload in FILES.items():
            path = out_root / "workspace" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
        return WindowsCodeQLBuildResult(
            build_id=ws.id, language="cpp", image_tag=ws.docker_image, image_id="sha256:" + "b" * 64,
            codeql_version="2.27.0", archived_source_file_count=1, database_dir=out_root / "codeql-db",
            workspace_dir=out_root / "workspace", logs_dir=out_root / "logs",
            artifacts=tuple({"relative_path": name, "size_bytes": len(payload),
                             "sha256": hashlib.sha256(payload).hexdigest()}
                            for name, payload in sorted(FILES.items())),
            elapsed_seconds=1.0, raw_result={"status": "SUCCEEDED"})

    run_root.mkdir()
    job = SimpleNamespace(run_root=run_root, attempt_id="attempt_0001", source_fingerprint=SOURCE, produces=())
    return execute_windows_script_build(SimpleNamespace(job=job), settings, executor_factory=executor)


def _sealed_before_manifests(receipt: dict) -> dict:
    """The receipt an earlier release sealed: no manifest, no origin, untyped kinds."""
    old = deepcopy(receipt)
    del old["workspace_manifest"]
    for item in old["artifacts"]:
        del item["build_unit_id"], item["artifact_origin"]
        item["kind"] = "debug-symbols" if item["workspace_path"].endswith(".pdb") else "binary"
    return old


def _load(monkeypatch, run_root: Path, receipt: dict) -> dict:
    document = run_root / "accepted-project-build-dispatch.json"
    document.write_text(json.dumps({"schema": project.SCHEMA, "probe_receipts": [receipt],
                                    "build_dispatches": [], "execution_mode": "iterative"}))
    monkeypatch.setattr(project, "accepted_handoff", lambda *_: {"attempt_id": "attempt_0001"})
    monkeypatch.setattr(project, "resolve_artifact_inputs", lambda *_: (document,))
    return dict(project.load_accepted_builds(run_root))


def _execute(run_root: Path, receipt: dict, mode: str) -> dict:
    units = {unit.unit_id: unit for unit in language.build_job().units}
    outputs = {
        "load.native": {"accepted": {"execution_mode": mode, "probe_receipts": [receipt]},
                        "dispatches": [], "engine_receipts": [receipt]},
        "iterations.dispatch": {"receipts": []},
    }
    job = SimpleNamespace(run_root=run_root, output_dir=lambda artifact, instance: (
        run_root / "jobs/job_language_build" / instance / "attempt_0001/out" / artifact.name))
    unit = SimpleNamespace(unit_id="execute.native", job=job, output=outputs.__getitem__)
    return units["execute.native"].handler(unit)


@pytest.mark.parametrize("mode", ["iterative", "single"])
def test_sealed_receipt_reaches_artifact_and_debug_symbol_indexing(tmp_path, monkeypatch, mode) -> None:
    run_root = tmp_path / "run"
    sealed = _sealed_before_manifests(_built(run_root))
    before = {path: path.stat().st_mtime_ns for path in (run_root / "jobs/job_project_build").rglob("*")}

    accepted = _load(monkeypatch, run_root, sealed)
    result = _execute(run_root, accepted["probe_receipts"][0], mode)

    assert result["receipt_count"] == 1
    receipt = result["receipts"][0]
    assert receipt["workspace_manifest"]["path"].startswith("jobs/job_language_build/")
    assert {path: path.stat().st_mtime_ns
            for path in (run_root / "jobs/job_project_build").rglob("*")} == before
    validated, gaps = indexing._validate_receipts(run_root, SOURCE, [receipt])
    assert {item["workspace_path"]: item["kind"] for item in validated[0]["validated_artifacts"]} == {
        "bin/client.exe": "native-output", "bin/client.pdb": "debug-information",
        "bin/client.ilk": "build-intermediate", "bin/readme.png": "resource"}
    assert len(gaps) == len(receipt["gaps"])
    assert _producer_image(receipt) == {"image_id": "sha256:" + "b" * 64, "executor_kind": "windows-container"}


def test_new_build_is_indexable_as_written(tmp_path) -> None:
    run_root = tmp_path / "run"
    validated, _ = indexing._validate_receipts(run_root, SOURCE, [_built(run_root)])
    assert len(validated[0]["validated_artifacts"]) == len(FILES)


@pytest.mark.parametrize("change", [
    {"executor_identity": "other/1"},
    {"build_system": "cmake"},
    {"image": {"executor_kind": "container", "image_id": "sha256:" + "b" * 64}},
    {"image": {"executor_kind": "windows-container", "image_id": None}},
    {"commands": [{"argv": ["build"], "provenance": "recipe"}]},
    {"commands": []},
    {"enforcement": [{"status": "proven"}]},
], ids=["executor", "build-system", "linux-image", "no-image-id", "provenance", "no-command", "enforcement"])
def test_partly_matching_receipt_is_refused_by_every_consumer(tmp_path, monkeypatch, change) -> None:
    run_root = tmp_path / "run"
    forged = {**_built(run_root), **change}
    with pytest.raises(ValueError, match="executor contract"):
        _load(monkeypatch, run_root, forged)
    with pytest.raises(indexing.ArtifactIndexIntegrityError, match="executor contract"):
        indexing._validate_receipts(run_root, SOURCE, [forged])
    with pytest.raises(ValueError, match="executor contract"):
        _producer_image(forged)


def test_linux_native_receipt_still_needs_its_enforcement_record(tmp_path, monkeypatch) -> None:
    run_root = tmp_path / "run"
    run_root.mkdir()
    linux = {"family": "native", "build_system": "cmake", "commands": [{"argv": ["make"]}],
             "executor_identity": "appsec-review/generic-language-build-executor/5"}
    assert not is_windows_script_receipt(linux)
    with pytest.raises(ValueError, match="exactly one captured enforcement record"):
        _load(monkeypatch, run_root, linux)


@pytest.mark.parametrize("damage", ["changed", "missing", "symlink"])
def test_product_changed_after_its_build_is_refused(tmp_path, damage) -> None:
    run_root = tmp_path / "run"
    sealed = _sealed_before_manifests(_built(run_root))
    product = run_root / sealed["workspace"] / "bin/client.exe"
    payload = product.read_bytes()
    product.unlink()
    if damage == "changed":
        product.write_bytes(payload[:-1] + b"x")
    elif damage == "symlink":
        (run_root / "copy").write_bytes(payload)
        product.symlink_to(run_root / "copy")
    with pytest.raises(ValueError, match="Windows build product"):
        _execute(run_root, sealed, "iterative")


def test_failed_windows_build_is_reported_once(tmp_path) -> None:
    run_root = tmp_path / "run"
    failed = {**_built(run_root), "terminal_status": "FAILED", "artifacts": [], "gaps": ["build failed"],
              "image": {"executor_kind": "windows-container", "image_id": None}}
    result = _execute(run_root, failed, "iterative")
    assert [item["terminal_status"] for item in result["receipts"]] == ["FAILED"]
    assert not (run_root / "jobs/job_language_build").exists()
