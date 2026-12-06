"""Compiler-only Windows evidence. It is not a replayable native build workspace."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import struct
from tempfile import TemporaryDirectory
import xml.etree.ElementTree as ET

from appsec_review.config.windows_msvc import parse_windows_msvc
from appsec_review.debug_symbols._reader_binary import ReaderFailure, pdb_identity, pe
from appsec_review.interchange import GapCode, producer_gap
from appsec_review.jobs.artifact_kinds import binary_role
from appsec_review.jobs.build_iterations import LANGUAGE_RECEIPT_SCHEMA, digest
from appsec_review.jobs.build_workspace import WorkspaceError, native_product_axes
from appsec_review.jobs.cataloging import source_fingerprint
from appsec_review.jobs.delivery_scope import apply_scope
from appsec_review.runtime.configuration import configuration_snapshot
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage.shared import put_file, reference, safe_path, verify_reference


EXECUTOR = "appsec-review/windows-msvc-compile-only/1"
CAPTURE = "appsec-review/protected-msbuild-binlog/1"
CAPTURE_GAP = "windows_msvc_compile_command_capture_incomplete"
_PE, _PDB, _LOG = ("result/product.exe", "result/product.pdb", "result/msbuild.binlog")
_HASH = re.compile(r"[a-f0-9]{64}")
_NOT_RUN = {"windows_msvc_toolchain_pin_mismatch", "windows_msvc_unsupported_or_changed_project"}


def is_windows(action: Mapping) -> bool:
    image = action.get("image")
    return ("windows_msvc" in action or
            isinstance(image, Mapping) and image.get("executor_kind") == "windows-container")


def validate_image(dispatch):
    from appsec_review.jobs.windows_msvc_admission import windows_image, windows_recipe
    binding = dispatch.get("windows_msvc")
    if (dispatch.get("family") != "native" or dispatch.get("build_system") != "msbuild"
            or not isinstance(binding, Mapping) or binding.get("configuration") != "Release"
            or binding.get("platform") != "x64" or
            PurePosixPath(binding["project"]).parent.as_posix() != dispatch.get("root") or
            dispatch.get("recipe") != windows_recipe(dispatch, binding)):
        raise ValueError("invalid Windows MSVC build binding")
    expected = windows_image(binding, dispatch["recipe"])
    if dispatch.get("image") != expected or dispatch.get("recipe_identity") != expected["recipe_identity"]:
        raise ValueError("Windows MSVC prepared toolchain or recipe identity changed")


def frozen_profile(unit, dispatch):
    validate_image(dispatch)
    snapshot = configuration_snapshot(unit.job.run_root, unit.job.resolved_config_sha256)
    settings = snapshot.document["jobs"]["job_project_build"]["settings"]
    profile = parse_windows_msvc(settings.get("windows_msvc"))
    if profile is None or asdict(profile) != dispatch["windows_msvc"]["profile"]:
        raise ValueError("Windows MSVC profile is not enabled or differs from the frozen configuration")
    return profile


def _stage_input(run_root, generation, snapshot, workspace):
    """Use only the original CAS input, never another iteration's installed or generated files."""
    manifest = safe_path(run_root, f"artifacts/build/workspace/generations/{generation}.json")
    reference(run_root, manifest, expected_sha256=generation)
    input_path = safe_path(run_root, "artifacts/build/workspace/input.json")
    reference(run_root, input_path, expected_sha256=json.loads(manifest.read_bytes())["input_identity"])
    original = json.loads(input_path.read_bytes())
    if original["source_identity"] != snapshot:
        raise ValueError("Windows build workspace belongs to a different target snapshot")
    existing = set()
    count = total = 0
    for path, entry in original["entries"].items():
        if not path.startswith("target/"):
            continue
        rel = path.removeprefix("target/")
        if {".git", ".hg", ".svn"}.intersection(PurePosixPath(rel).parts):
            continue
        count += 1
        total += entry.get("size_bytes", 0)
        if count > 8192 or total > 256 * 1024**2 or entry.get("size_bytes", 0) > 64 * 1024**2:
            raise ValueError("Windows build source exceeds the bounded transfer contract")
        destination = safe_path(workspace, rel)
        if entry["kind"] == "directory":
            destination.mkdir(parents=True, exist_ok=True)
        elif entry["kind"] == "file":
            sha = entry["sha256"]
            src = verify_reference(run_root, {
                "path": f"data/shared/objects/{sha}", "sha256": sha, "size_bytes": entry["size_bytes"]})
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, destination)
            existing.add(sha)
        else:
            raise ValueError("linked or special Windows build input")
    if source_fingerprint(workspace) != snapshot:
        raise ValueError("Windows build staged source differs from the accepted target snapshot")
    return existing


def _declared_units(workspace, project):
    # Admission and the worker separately validate this descriptor's strict literal grammar.
    # Retain hashes of declared inputs; never turn a source declaration into a compiler observation.
    document = ET.parse(safe_path(workspace, project))
    sources = {}
    for item in document.findall("./{*}ItemGroup/{*}ClCompile[@Include]"):
        rel = (PurePosixPath(project).parent / item.attrib["Include"].replace("\\", "/")).as_posix()
        path = safe_path(workspace, rel)
        sources[rel] = {"path": rel, "sha256": file_sha256(path), "size_bytes": path.stat().st_size}
    if not sources:
        raise ValueError("accepted Windows project has no literal translation units")
    return [sources[key] for key in sorted(sources)]


def _checked_file(run_root, destination, record, name):
    if (not isinstance(record, Mapping) or record.get("path") != name
            or type(record.get("size_bytes")) is not int or not 0 < record["size_bytes"] <= 64 * 1024**2):
        raise ValueError("invalid MSVC export record")
    relative = (destination / name).relative_to(run_root).as_posix()
    return verify_reference(run_root, {**record, "path": relative})


def _product_pair(exe, symbols):
    """Verify the output, not the compiler invocations: those are different claims."""
    if (binary_role(exe) != ("executable", "pe")
            or native_product_axes(exe) != {"isa": "x86_64", "bits": 64, "import_library": False}):
        raise ReaderFailure("windows_msvc_expected_x64_executable")
    data = exe.read_bytes()
    offset, = struct.unpack_from("<I", data, 60)
    characteristics, = struct.unpack_from("<H", data, offset + 22)
    optional_size, = struct.unpack_from("<H", data, offset + 20)
    optional = data[offset + 24:offset + 24 + optional_size]
    directory_count, = struct.unpack_from("<I", optional, 108)
    if (not characteristics & 2 or directory_count > (len(optional) - 112) // 8
            or directory_count > 14 and any(struct.unpack_from("<II", optional, 112 + 14 * 8))):
        raise ReaderFailure("windows_msvc_expected_x64_executable")
    image = pe(data, 100_000)
    if pdb_identity(symbols.read_bytes(), 100_000) != (image.guid, image.age):
        raise ReaderFailure("pdb_identity_mismatch")
    return {"os": "windows", "isa": "x86_64", "bits": 64,
            "codeview_guid_hex": image.guid.hex(), "age": image.age}


def execute(unit, dispatch, accepted, request, bound, fingerprint, *, build=None):
    profile = frozen_profile(unit, dispatch)
    selection = bound["selection"]
    axes = {k: v for k, v in selection["required_axes"].items() if v is not None}
    product_axes = {"os": "windows", "isa": "x86_64"}
    if (selection["status"] != "selected" or bound.get("windows_msvc") != dispatch["windows_msvc"]
            or axes not in (product_axes, {**product_axes, "sdk": profile.sdk_version})
            or request["interfaces"] or request.get("products") is not None
            or dispatch.get("build_dependencies") or dispatch.get("recipe_promotion")
            or dispatch.get("project_build_handoff_sha256") != accepted["project_build_handoff_sha256"]
            or not request.get("language_build_attempt_id")
            or request["run_id"] != unit.job.run_id or request["attempt_id"] != unit.job.attempt_id
            or request["binding"]["source_identity"] != unit.job.source_fingerprint):
        raise ValueError("Windows build lacks independent Release|x64 target admission")
    if build is None:
        from appsec_review.container_runtime.windows_msvc import build_msvc as build
    run_root = unit.job.run_root
    uid, attempt = dispatch["build_unit_id"], unit.job.attempt_id
    binding = dispatch["windows_msvc"]
    request_binding = {
        "schema": EXECUTOR, "run_id": unit.job.run_id, "attempt_id": attempt,
        "language_build_attempt_id": request["language_build_attempt_id"],
        "build_unit_id": uid, "source_fingerprint": unit.job.source_fingerprint,
        "fingerprint": fingerprint, "iteration_request_sha256": digest(request),
        "resolved_config_sha256": unit.job.resolved_config_sha256,
        "selection_id": selection["selection_id"], "required_axes": axes,
        "upstream_handoff_sha256": accepted["project_build_handoff_sha256"],
        "recipe_identity": dispatch["recipe_identity"], "windows_msvc": binding,
    }
    from appsec_review.jobs.artifacts import BUILD_WORKSPACES
    from appsec_review.runtime.artifacts import sanitize_instance_slug
    slug = sanitize_instance_slug(str(uid))
    root = safe_path(
        run_root,
        f"jobs/job_language_build/{slug}/{request['language_build_attempt_id']}/out/{BUILD_WORKSPACES.name}/{attempt}",
    )
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    export = root / "export"
    export.mkdir(mode=0o700)
    with TemporaryDirectory(dir=root, prefix="source-") as directory:
        workspace = Path(directory)
        existing = _stage_input(run_root, request["generation"], unit.job.source_fingerprint, workspace)
        if file_sha256(safe_path(workspace, binding["project"])) != binding["project_sha256"]:
            raise ValueError("Windows project descriptor differs from the accepted project")
        request_binding["declared_translation_units"] = _declared_units(workspace, binding["project"])
        request_identity = digest(request_binding)
        result = build(profile, workspace=workspace, destination=export, project=binding["project"],
                       project_sha256=binding["project_sha256"], request_identity=request_identity,
                       timeout_seconds=int(unit.job.config.settings["command_timeout_seconds"]))
    status = result["status"]
    if status not in {"SUCCEEDED", "FAILED"} or not isinstance(result["gaps"], list) or not all(
            isinstance(reason, str) for reason in result["gaps"]):
        raise ValueError("invalid MSVC executor result")
    rows = result["outputs"]
    if (not isinstance(rows, list) or
            sorted(item["path"] for item in rows) != (sorted((_PE, _PDB)) if status == "SUCCEEDED" else [])):
        raise ValueError("unexpected MSVC build exports")
    artifacts, gaps, pair, log = [], list(result["gaps"]), None, None
    if result["binlog"] is not None:
        path = _checked_file(run_root, export, result["binlog"], _LOG)
        log = reference(run_root, path, expected_sha256=result["binlog"]["sha256"])
    published = root / "products"
    (published / "result").mkdir(mode=0o700, parents=True)
    if status == "SUCCEEDED":
        if log is None:
            raise ValueError("successful MSVC export is missing its protected binlog")
        gaps.append(CAPTURE_GAP)
        identities = {item["path"]: item for item in rows}
        paths = {name: _checked_file(run_root, export, item, name) for name, item in identities.items()}
        if any(item["sha256"] in existing for item in rows):
            gaps.append("windows_msvc_product_matches_preexisting_input")
        else:
            try:
                pair = _product_pair(paths[_PE], paths[_PDB])
            except (ReaderFailure, WorkspaceError, struct.error) as error:
                gaps.append(getattr(error, "gap", "windows_msvc_product_identity_unresolved"))
        if pair is not None:
            for name, kind in ((_PE, "executable"), (_PDB, "debug-information")):
                ref = put_file(run_root, paths[name])
                if ref["sha256"] != identities[name]["sha256"] or ref["size_bytes"] != identities[name]["size_bytes"]:
                    raise ValueError("MSVC product bytes changed during publication")
                (published / name).hardlink_to(paths[name])
                artifacts.append({**ref, "workspace_path": name, "build_unit_id": uid, "kind": kind,
                                  "artifact_origin": "build-output", "mapping": "exact-workspace-path",
                                  "mapping_confidence": 1.0})
    elif not gaps:
        gaps.append("windows_msvc_build_failed")
    blocked = status == "FAILED" and bool(_NOT_RUN.intersection(gaps))
    delivery = apply_scope(artifacts)
    files = {item["workspace_path"]: item["sha256"] for item in artifacts}
    manifest = root / "workspace-manifest.json"
    atomic_json(manifest, {"schema": "appsec-review/build-workspace-manifest/1",
                           "build_unit_id": uid, "files": files})
    return {**{k: dispatch[k] for k in ("build_unit_id", "family", "build_system", "root", "image",
                                         "recipe", "recipe_identity", "preparation_identity",
                                         "windows_msvc", "topology_refinement")},
            "schema": LANGUAGE_RECEIPT_SCHEMA, "run_id": unit.job.run_id, "attempt_id": attempt,
            "source_fingerprint": unit.job.source_fingerprint, "fingerprint": fingerprint,
            "upstream_handoff_sha256": accepted["project_build_handoff_sha256"],
            "request_binding": request_binding, "request_identity": request_identity,
            "executor_identity": EXECUTOR, "capture_identity": CAPTURE, "checkpoint_reused": False,
            "workspace": published.relative_to(run_root).as_posix(),
            "workspace_manifest": reference(run_root, manifest),
            "commands": [], "tool_invocations": [], "capture_provenance": {
                "schema": CAPTURE, "complete": False, "observed_translation_units": [], "binlog": log},
            "product_identity": ({**pair, "products": files} if pair else None),
            "artifacts": artifacts, "delivery_gaps": delivery,
            "gaps": [producer_gap(GapCode.PROVENANCE_UNAVAILABLE if g == CAPTURE_GAP else
                                  GapCode.PRODUCER_REPORTED_GAP, g, scope_id=uid) for g in dict.fromkeys(gaps)],
            "executor_status": status,
            "build_outcome": "built" if status == "SUCCEEDED" else "not_run" if blocked else "failed",
            "terminal_status": "COMPLETED_WITH_GAPS" if status == "SUCCEEDED" else "BLOCKED" if blocked else "FAILED"}


def validate_products(run_root, receipt, source):
    """Only these two byte-verified exports are evidence; no TU or replay authority is granted."""
    from appsec_review.jobs.artifacts import BUILD_WORKSPACES
    from appsec_review.runtime.artifacts import sanitize_instance_slug
    validate_image(receipt)
    request = receipt["request_binding"]
    axes = {"os": "windows", "isa": "x86_64"}
    if (receipt.get("executor_identity") != EXECUTOR or receipt["run_id"] != run_root.name
            or receipt["source_fingerprint"] != source or receipt["executor_status"] != "SUCCEEDED"
            or request["schema"] != EXECUTOR or digest(request) != receipt["request_identity"]
            or any(request[k] != receipt[k] for k in ("run_id", "attempt_id", "build_unit_id",
                   "source_fingerprint", "fingerprint", "upstream_handoff_sha256", "recipe_identity", "windows_msvc"))
            or not request.get("language_build_attempt_id")
            or not _HASH.fullmatch(request["iteration_request_sha256"])
            or request["required_axes"] not in (axes, {**axes, "sdk": receipt["windows_msvc"]["profile"]["sdk_version"]})
            or receipt["terminal_status"] != "COMPLETED_WITH_GAPS" or receipt["build_outcome"] != "built"
            or receipt["capture_identity"] != CAPTURE or receipt["commands"] or receipt["tool_invocations"]
            or any(receipt.get(k) for k in ("enforcement", "protected_compile_commands", "native_compile_database",
                                            "link_database", "checkpoint_reused"))):
        raise ValueError("invalid Windows compile-only evidence binding")
    capture = receipt["capture_provenance"]
    slug = sanitize_instance_slug(str(receipt["build_unit_id"]))
    expected_log = (
        f"jobs/job_language_build/{slug}/{request['language_build_attempt_id']}"
        f"/out/{BUILD_WORKSPACES.name}/{receipt['attempt_id']}/export/{_LOG}"
    )
    if (capture["schema"] != CAPTURE or capture["complete"] is not False or capture["observed_translation_units"]
            or capture["binlog"]["path"] != expected_log):
        raise ValueError("Windows receipt lacks protected capture provenance")
    verify_reference(run_root, capture["binlog"])
    rows = {item["workspace_path"]: item for item in receipt["artifacts"]}
    if len(receipt["artifacts"]) != 2 or set(rows) != {_PE, _PDB} or any(
            rows[name]["kind"] != kind or rows[name]["build_unit_id"] != receipt["build_unit_id"]
            or rows[name]["artifact_origin"] != "build-output" for name, kind in
            ((_PE, "executable"), (_PDB, "debug-information"))):
        raise ValueError("Windows artifact publication is not the selected native output pair")
    paths = {}
    for name, item in rows.items():
        if item["path"] != "data/shared/objects/" + item["sha256"] or not 0 < item["size_bytes"] <= 64 * 1024**2:
            raise ValueError("invalid Windows compile-only output reference")
        paths[name] = verify_reference(run_root, item)
    try:
        pair = _product_pair(paths[_PE], paths[_PDB])
    except (ReaderFailure, WorkspaceError, struct.error) as error:
        raise ValueError("Windows artifact publication does not match the admitted format") from error
    if receipt["product_identity"] != {**pair, "products": {name: row["sha256"] for name, row in rows.items()}}:
        raise ValueError("Windows native output pair differs from its accepted identity")
