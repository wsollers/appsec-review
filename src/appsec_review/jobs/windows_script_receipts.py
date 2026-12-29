"""Shared contract of the receipts written by operator-declared Windows build scripts.

A Windows script build runs in the Windows CodeQL container, outside the Linux sandbox and the
MSBuild lane. Its receipt therefore carries neither a Linux enforcement record nor an MSVC product
attestation, and must never claim one. Consumers admit it only through
:func:`is_windows_script_receipt`, which refuses a receipt that matches the contract only in part.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
import re
from typing import Any

from appsec_review.jobs.artifact_kinds import ArtifactKind, binary_role
from appsec_review.storage import atomic_json, file_sha256

BUILD_SYSTEM = "windows_script"
EXECUTOR_IDENTITY = "appsec-review/windows-codeql-container-executor/1"
COMMAND_PROVENANCE = "operator-windows-build-script"
MANIFEST_NAME = "workspace-manifest.json"
MANIFEST_SCHEMA = "appsec-review/build-workspace-manifest/1"

_IMAGE_ID = re.compile(r"sha256:[a-f0-9]{64}")
_PDB_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"
_INTERMEDIATE_SUFFIXES = frozenset({".exp", ".ilk", ".iobj", ".ipdb", ".pch", ".res"})
# Records that only another build lane can produce.
_FOREIGN_FIELDS = ("enforcement", "windows_msvc", "request_binding", "capture_identity")


def is_windows_script_receipt(receipt: Mapping[str, Any]) -> bool:
    """Whether ``receipt`` is a Windows script build; raise when it matches only in part."""
    declared = receipt.get("build_system") == BUILD_SYSTEM
    executed = receipt.get("executor_identity") == EXECUTOR_IDENTITY
    if not declared and not executed:
        return False
    image, commands = receipt.get("image"), receipt.get("commands")
    if (not declared or not executed
            or any(receipt.get(field) for field in _FOREIGN_FIELDS)
            or not isinstance(image, Mapping) or image.get("executor_kind") != "windows-container"
            or not isinstance(commands, Sequence) or isinstance(commands, (str, bytes)) or not commands
            or any(not isinstance(item, Mapping) or item.get("provenance") != COMMAND_PROVENANCE
                   for item in commands)
            or (receipt.get("terminal_status") == "SUCCEEDED"
                and not _IMAGE_ID.fullmatch(str(image.get("image_id") or "")))):
        raise ValueError("Windows script build receipt does not match its executor contract")
    return True


def product_kind(path: Path) -> tuple[str, str]:
    """The typed ``(kind, format)`` of one file a Windows build script produced."""
    suffix = path.suffix.lower()
    kind, container = binary_role(path)
    if kind is not None:
        return kind, container or suffix.lstrip(".")
    if container == "pe":
        return ArtifactKind.NATIVE_OUTPUT.value, container
    if suffix == ".pdb":
        with path.open("rb") as stream:
            if stream.read(len(_PDB_MAGIC)) == _PDB_MAGIC:
                return ArtifactKind.DEBUG_INFORMATION.value, "pdb"
    if suffix == ".obj":
        return ArtifactKind.OBJECT.value, "coff"
    if suffix in _INTERMEDIATE_SUFFIXES:
        return ArtifactKind.BUILD_INTERMEDIATE.value, suffix.lstrip(".")
    return ArtifactKind.RESOURCE.value, container or suffix.lstrip(".")


def bind_workspace(run_root: Path, receipt: Mapping[str, Any], destination: Path) -> dict[str, Any]:
    """Return a successful receipt whose re-hashed products are bound to a new workspace manifest.

    ``destination`` belongs to the calling job, so a receipt sealed by another job is never changed.
    """
    run_root = run_root.resolve()
    unit_id = str(receipt["build_unit_id"])
    relative = PurePosixPath(str(receipt.get("workspace") or ""))
    workspace = (run_root / relative).resolve()
    if relative.is_absolute() or run_root not in workspace.parents or (
            receipt.get("artifacts") and not workspace.is_dir()):
        raise ValueError(f"{unit_id}: Windows build workspace is unavailable")
    artifacts, files = [], {}
    for item in receipt.get("artifacts", ()):
        name = PurePosixPath(str(item["workspace_path"]))
        path = workspace.joinpath(*name.parts)
        if (name.is_absolute() or ".." in name.parts or name.as_posix() in files
                or path.is_symlink() or not path.is_file() or path.resolve() != path
                or (run_root / str(item["path"])).resolve() != path):
            raise ValueError(f"{unit_id}: Windows build product is outside its workspace: {name}")
        if path.stat().st_size != item["size_bytes"] or file_sha256(path) != item["sha256"]:
            raise ValueError(f"{unit_id}: Windows build product changed after its build: {name}")
        kind, container = product_kind(path)
        files[name.as_posix()] = item["sha256"]
        artifacts.append({**item, "kind": kind, "format": container, "build_unit_id": unit_id,
                          "artifact_origin": "build-output"})
    destination.mkdir(parents=True, exist_ok=True)
    manifest = destination / MANIFEST_NAME
    atomic_json(manifest, {"schema": MANIFEST_SCHEMA, "build_unit_id": unit_id, "files": files})
    return {**receipt, "artifacts": artifacts, "workspace_manifest": {
        "path": manifest.resolve().relative_to(run_root).as_posix(),
        "sha256": file_sha256(manifest), "size_bytes": manifest.stat().st_size}}
