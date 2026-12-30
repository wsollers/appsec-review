from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from appsec_review.storage.shared import PublicationThreadPoolExecutor as ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
from dataclasses import asdict, replace
import json
import posixpath
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import struct
import time
from typing import Any

import appsec_review.applicability as applicability_contract
from appsec_review.applicability import (
    ApplicabilityAction, ProcessingFeature, decision_from_mapping,
    evaluate_applicability, facts_from_build_unit, finalize_processing,
    resolved_configuration_identity,
)
from appsec_review.config import LanguageBuildSettings
from appsec_review.config.assurance import ComponentReleases
from appsec_review.container_runtime import (
    BuildContainerExecutor, BuildProfile, CaptureIntegrityError, CaptureScope, VerifiedCapture,
    verify_capture_record,
)
from appsec_review.container_runtime.build_capture import REQUIRED_EVENT_KINDS
from appsec_review.container_runtime.project_images import (
    derived_base_image_id, node_dependency_root, project_recipe_identity,
)
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.artifacts import (
    ANALYSIS_PLAN,
    ANALYSIS_PLAN_DOCUMENTS,
    BINARY_EVIDENCE,
    BUILD_ACTIONS,
    BUILD_ENVIRONMENT,
    BUILD_UNITS,
    BUILD_WORKSPACES,
    CATALOG_DOCUMENTS,
    COMPONENTS,
    DECLARATION_SYMBOLS,
    IMAGE_BUILD_STREAMS,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    MODEL_PREFLIGHT,
    PLANNING_FEEDBACK_CACHE,
    PROBE_WORKSPACES,
    PROJECT_BUILD_DISPATCH,
    PROJECT_TOPOLOGY_REFINEMENT_INPUTS,
    REVIEW_INTAKE,
    SOURCE_FILES,
    TARGET_ARTIFACT_INPUTS,
    TARGET_DOCUMENTS,
)
from appsec_review.jobs.build_discovery import (
    copied_source_symlink, ensure_declared_build_dir, recipe_execution_cwd, validate_build_recipe,
)
from appsec_review.jobs.build_recipe_commands import BuildUnitRefused
from appsec_review.jobs.cataloging import source_fingerprint, write_json
from appsec_review.jobs.delivery_scope import POLICY_IDENTITY, SCOPE_FIELDS, apply_scope
from appsec_review.jobs.job_project_build import load_accepted_builds
from appsec_review.jobs.windows_script_receipts import (
    BUILD_SYSTEM as WINDOWS_SCRIPT, bind_workspace, is_windows_script_receipt,
)
from appsec_review.jobs.build_outcome import (
    build_outcome_from_status, build_succeeded, validate_build_outcome, with_build_outcome,
)
from appsec_review.jobs.job_project_build.enforcement import gap_text, scoped_gaps, unique_gaps
from appsec_review.interchange import validate_unit_output
from appsec_review.jobs.job_project_build.job import (
    _node_recipe_restores_dependencies, _normalized_argv, _probe_environment, _safe_root,
)
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationKind, RelationRecord,
    index_fingerprint, write_manifest,
)
from appsec_review.retrieval.core import resolve_context_manifest
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import Artifact, resolve_artifact_inputs, sanitize_instance_slug
from appsec_review.storage import FileLock, atomic_json, canonical_json, file_sha256, protected_json
from appsec_review.swift_policy import reject_swift_derived, swift_enabled_from_run

from . import capture as captured_build, dotnet, elf, go, gradle_provenance, jvm, native, native_components, native_outputs, node, php, python, rust
from .capture import CapturedBuildDescriptor, link_rows as captured_link_rows, reconcile_captured_build
from .native_layout import write_cmake_file_api_query
from . import windows
from appsec_review.jobs.artifact_kinds import binary_role, require_artifact_kind
from appsec_review.jobs.build_bookkeeping import BookkeepingExclusions
from appsec_review.jobs.build_output_scope import BuildOutputDispositions
from appsec_review.jobs.build_iterations import (
    LANGUAGE_RECEIPT_SCHEMA, BuildIterations, IterationOutcome, diagnostic_tail_bytes,
    durable_artifacts, install_inventory, product_specs, read_reference,
)
from appsec_review.jobs.build_workspace import BuildWorkspace, ProductSpec, WorkspacePaths
from appsec_review.observability.spans import operation_phase
from appsec_review.config.build_outputs import BuildOutputPolicy


PRODUCES = (
    LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    BUILD_ACTIONS,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    BUILD_WORKSPACES,
)

CONSUMES = (
    BUILD_ENVIRONMENT,
    PROJECT_TOPOLOGY_REFINEMENT_INPUTS,
    PROJECT_BUILD_DISPATCH,
    PROBE_WORKSPACES,
    IMAGE_BUILD_STREAMS,
    MODEL_PREFLIGHT,
    BINARY_EVIDENCE,
    REVIEW_INTAKE,
    PLANNING_FEEDBACK_CACHE,
    ANALYSIS_PLAN,
    ANALYSIS_PLAN_DOCUMENTS,
    TARGET_ARTIFACT_INPUTS,
    SOURCE_FILES,
    DECLARATION_SYMBOLS,
    COMPONENTS,
    TARGET_DOCUMENTS,
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
)

_ATTEMPT_DIR_RE = re.compile(r"^attempt_\d{4,}$")


def _active_language_attempt_id(unit: UnitContext) -> str:
    name = unit.job.attempt_root.name
    if _ATTEMPT_DIR_RE.fullmatch(name):
        return name
    return unit.job.attempt_id


def _unit_workspace_root(unit: UnitContext, build_unit_id: str, lane: str) -> Path:
    slug = sanitize_instance_slug(str(build_unit_id))
    if unit.job.config.job_id == "job_project_build":
        root = unit.job.output_dir(PROBE_WORKSPACES, instance=slug) / f"{lane}-{unit.job.attempt_id}"
        root.mkdir(parents=True, exist_ok=True)
        return root
    lang_attempt = _active_language_attempt_id(unit)
    root = (
        unit.job.run_root
        / "jobs"
        / "job_language_build"
        / slug
        / lang_attempt
        / "out"
        / BUILD_WORKSPACES.name
        / f"{lane}-{unit.job.attempt_id}"
    )
    root.mkdir(parents=True, exist_ok=True)
    return root


SCHEMA = "appsec-review/language-build-handoff/2"
RECEIPT_SCHEMA = LANGUAGE_RECEIPT_SCHEMA
EXECUTOR_IDENTITY = "appsec-review/generic-language-build-executor/5+" + POLICY_IDENTITY
CAPTURE_DESCRIPTORS: dict[str, CapturedBuildDescriptor] = {
    descriptor.family: descriptor for descriptor in (
        dotnet.CAPTURE_DESCRIPTOR, native.CAPTURE_DESCRIPTOR, rust.CAPTURE_DESCRIPTOR,
    )
}
CAPTURE_IDENTITIES = {"native": native.CAPTURE_DESCRIPTOR.capture_identity,
                      "go": go.CAPTURE_IDENTITY,
                      "dotnet": dotnet.CAPTURE_DESCRIPTOR.capture_identity,
                      "java": jvm.JVM_CAPTURE_IDENTITY,
                      "node": node.CAPTURE_IDENTITY,
                      "php": php.CAPTURE_IDENTITY,
                      "python": python.CAPTURE_IDENTITY,
                      "rust": rust.CAPTURE_DESCRIPTOR.capture_identity,
                      "wasm": "appsec-review/protected-build-capture/3"}
_SECRET_KEY = re.compile(r"(SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|CREDENTIAL)", re.I)
_SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".c++", ".m", ".mm", ".h", ".hh", ".hpp", ".hxx", ".go", ".s"}
_OBJECT_SUFFIXES = {".o", ".obj"}
_STATIC_SUFFIXES = {".a", ".lib"}
_SHARED_SUFFIXES = {".so", ".dll", ".dylib"}
_DEBUG_SUFFIXES = {".pdb", ".dwarf", ".dwo", ".debug"}
_MAP_SUFFIXES = {".map"}
_BITCODE_SUFFIXES = {".bc", ".ll"}
_TOOL_KINDS = {
    "cc": "compiler-driver", "c++": "compiler-driver", "gcc": "compiler-driver",
    "g++": "compiler-driver", "clang": "compiler-driver", "clang++": "compiler-driver",
    "as": "assembler", "ar": "archiver", "llvm-ar": "archiver", "ld": "linker",
    "ld.lld": "linker", "lld": "linker", "ranlib": "post-link", "strip": "post-link",
    "objcopy": "post-link", "protoc": "code-generator", "bison": "code-generator",
    "flex": "code-generator",
    "compile": "compiler", "asm": "assembler", "link": "linker", "cgo": "cgo",
    "pack": "package-builder", "go": "build-driver",
}
# Every family whose build can compile native code runs under the single execution capture.
_CAPTURED_FAMILIES = frozenset({*CAPTURE_DESCRIPTORS, "go", "python", "php", "node"})
_CAPTURE_GAP = "execution capture command"


class FrameworkIntegrityError(ValueError):
    """A changed accepted identity or run-owned artifact; publication must stop."""


def _artifact(unit: UnitContext, name: str, value: Mapping[str, Any],
              *, spec: Artifact = LANGUAGE_BUILD_RECEIPTS) -> dict[str, Any]:
    path = unit.job.output_file(spec, name)
    identity = write_json(path, value)
    identity["path"] = path.relative_to(unit.job.run_root).as_posix()
    return identity


def _safe_artifact(run_root: Path, identity: Mapping[str, Any]) -> Mapping[str, Any]:
    path = (run_root / str(identity.get("path", ""))).resolve()
    if run_root.resolve() not in path.parents or not path.is_file() or path.is_symlink():
        raise ValueError("accepted language-build artifact path is invalid")
    if file_sha256(path) != identity.get("sha256"):
        raise ValueError("accepted language-build artifact identity changed")
    return json.loads(path.read_text(encoding="utf-8"))


def load_accepted_language_build(run_root: Path, *, for_execution: bool = False,
                                 required: bool = True) -> Mapping[str, Any]:
    """The accepted language-build receipt set.

    ``required=False`` is for a consumer whose contract declares ``job_language_build`` as an optional
    input (the attack-chain derivation): an unsupplied build is then an ordinary ``ValueError`` the caller
    treats as "no accepted build", not a recorded input-contract violation of the reading unit.
    """
    del required
    accepted = accepted_handoff(run_root, "job_language_build")
    if accepted is None:
        raise ValueError("accepted job_language_build handoff is required")
    handoff = accepted.handoff
    published = handoff.get("outputs", {}).get("acceptance.publish_handoff", {})
    identity = published.get("artifact") if isinstance(published, Mapping) else None
    if isinstance(identity, Mapping):
        document = _safe_artifact(run_root, identity)
    else:
        resolved = resolve_artifact_inputs(run_root, LANGUAGE_BUILD_RECEIPTS)
        entry = next(
            (item for item in resolved if item.path.name == "accepted-language-builds.json"),
            resolved[0] if resolved else None,
        )
        if entry is None:
            raise ValueError("language-build handoff does not publish its receipt set")
        path = entry.path.resolve()
        if run_root.resolve() not in path.parents or not path.is_file() or path.is_symlink():
            raise ValueError("accepted language-build artifact path is invalid")
        document = json.loads(path.read_text(encoding="utf-8"))
    if document.get("schema") != SCHEMA:
        raise ValueError("language-build handoff schema is unsupported")
    if type(for_execution) is not bool:
        raise ValueError("language-build execution reader mode must be explicit")
    receipts = [item for item in document.get("receipts", ()) if isinstance(item, Mapping)]
    for receipt in receipts:
        if "build_outcome" in receipt:
            validate_build_outcome(receipt["build_outcome"],
                                   context=f"language-build receipt {receipt.get('build_unit_id')}")
    if for_execution:
        from appsec_review.jobs.build_topology_artifacts import guard_cache_action
        for receipt in receipts:
            # The cache action is guarded for every build that ran, clean receipt or not.
            if build_succeeded(receipt):
                if windows.is_windows(receipt):
                    raise ValueError("Windows compile-only evidence is not an execution receipt")
                guard_cache_action(run_root, receipt)
    reject_swift_derived(
        document, enabled=swift_enabled_from_run(run_root),
        context="accepted language-build handoff")
    return {**document, "language_build_handoff_sha256": accepted.sha256}


def _dispatches(
        unit: UnitContext, *, families: frozenset[str] | None = None,
) -> tuple[list[dict[str, Any]], Mapping[str, Any]]:
    """Load accepted dispatches and validate only the families consumed by this lane.

    The accepted handoff, target snapshot, workflow envelope, and build-unit identities are shared
    integrity boundaries. Probe, image, recipe, and dependency validation is family-owned so one
    producer cannot fail unrelated language lanes.
    """
    accepted = load_accepted_builds(unit.job.run_root, for_execution=True, families=families)
    iterative = accepted.get("execution_mode") == "iterative"
    reject_swift_derived(
        accepted, enabled=swift_enabled_from_run(unit.job.run_root),
        context="accepted project-build dispatch")
    if accepted.get("source_fingerprint") != unit.job.source_fingerprint:
        raise ValueError("target snapshot differs from accepted project-build dispatch")
    if source_fingerprint(unit.job.target_root or Path()) != unit.job.source_fingerprint:
        raise ValueError("target changed after the accepted review snapshot")
    probes = {str(item.get("build_unit_id")): item for item in accepted.get("probe_receipts", ())}
    if len(probes) != len(accepted.get("probe_receipts", ())):
        raise ValueError("project-build handoff contains duplicate build units")
    values: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in accepted.get("build_dispatches", ()):
        if not isinstance(raw, Mapping) or raw.get("workflow") != "lang_jobflow_build":
            raise ValueError("project-build handoff contains an unknown build workflow")
        build_unit_id = str(raw.get("build_unit_id", ""))
        if not re.fullmatch(r"build-unit-[0-9a-f]{20}", build_unit_id) or build_unit_id in seen:
            raise ValueError("project-build handoff contains an unknown or duplicate build unit")
        seen.add(build_unit_id)
        family = raw.get("family")
        if not isinstance(family, str) or not family:
            raise ValueError("project-build handoff contains an invalid build family")
        if families is not None and family not in families:
            continue
        probe = probes.get(build_unit_id)
        image, recipe = raw.get("image"), raw.get("recipe")
        if iterative:
            entries = accepted.get("images", {}).get(family, {}).get("entries", ())
            preparation = next((item for item in entries
                                if item["action"]["build_unit_id"] == build_unit_id), None)
            if (not isinstance(preparation, Mapping) or preparation["terminal_status"] != "SUCCEEDED"
                    or hashlib.sha256(canonical_json(preparation)).hexdigest() != raw.get("preparation_identity")
                    or preparation["image"] != image or preparation["action"]["recipe"] != recipe):
                raise ValueError("iterative dispatch has no matching immutable image preparation")
            if raw.get("execution_owner") == "job_project_build":
                if (family != "native" or not isinstance(probe, Mapping)
                        or hashlib.sha256(canonical_json(probe)).hexdigest() != raw.get("build_receipt_sha256")
                        or raw.get("enforcement") != probe.get("enforcement", [])):
                    raise ValueError("native dispatch has no matching captured project-build receipt")
                _validate_checkpoint_artifacts(unit.job.run_root, probe)
        else:
            if not isinstance(probe, Mapping) or probe.get("terminal_status") != "SUCCEEDED":
                raise ValueError("accepted build dispatch is not backed by a successful probe")
            if hashlib.sha256(canonical_json(probe)).hexdigest() != raw.get("probe_identity"):
                raise ValueError("accepted build dispatch probe identity mismatch")
        if not isinstance(image, Mapping) or not isinstance(recipe, Mapping):
            raise ValueError("accepted build dispatch recipe or image is unavailable")
        if windows.is_windows(raw):
            if (not iterative or probe is not None or raw.get("execution_owner") != "job_language_build"
                    or raw.get("execution_mode") != "iterative" or raw.get("build_dependencies") != []
                    or raw.get("source_fingerprint") != unit.job.source_fingerprint
                    or raw.get("windows_msvc") != preparation["action"].get("windows_msvc")
                    or raw.get("root") != preparation["action"]["root"]):
                raise ValueError("Windows build requires a single independent prepared language iteration")
            windows.frozen_profile(unit, raw)
            _safe_root(unit.job.target_root or Path(), str(raw["root"]))
            values.append(dict(raw))
            continue
        if not iterative and (raw.get("source_fingerprint") != unit.job.source_fingerprint or raw.get("family") != probe.get("family") or
                raw.get("root") != probe.get("root") or raw.get("recipe_identity") != probe.get("recipe_identity") or
                image.get("image_id") != probe.get("image_id")):
            raise ValueError("accepted build dispatch recipe, image, or probe identity mismatch")
        dependencies = image.get("dependency_hashes")
        if not isinstance(dependencies, Mapping):
            raise ValueError("accepted build dispatch dependency identities are unavailable")
        profile = BuildProfile(str(raw["family"]), str(image.get("image_tag", "")),
                               str(image.get("base_image_id", "")), str(image.get("user", "")))
        expected_recipe = project_recipe_identity({**recipe, "build_system": raw.get("build_system")}, profile,
                                                   {str(k): str(v) for k, v in dependencies.items()},
                                                   releases=unit.job.review_policy.releases)
        if expected_recipe != raw.get("recipe_identity"):
            raise ValueError("accepted build dispatch operational recipe identity mismatch")
        pseudo_unit = {"build_unit_id": build_unit_id, "family": family, "root": raw["root"],
                       "build_system": raw.get("build_system"),
                       "required_image_profile": raw.get("required_image_profile"),
                       "markers": [{"path": path} for path in dependencies],
                       "descriptor_package": {"documents": [{"path": path} for path in dependencies]},
                       "descriptor_facts": raw.get("descriptor_facts", {})}
        errors = validate_build_recipe(recipe, pseudo_unit)
        if errors:
            raise ValueError("accepted build dispatch recipe is invalid: " + "; ".join(errors))
        build_dependencies = raw.get("build_dependencies")
        if (not isinstance(build_dependencies, list) or len(build_dependencies) != len(set(build_dependencies)) or
                any(not isinstance(value, str) or value == build_unit_id for value in build_dependencies)):
            raise ValueError("accepted build dispatch dependencies are invalid")
        _safe_root(unit.job.target_root or Path(), str(raw["root"]))
        values.append(dict(raw))
    return values, accepted


def _copy_source(unit: UnitContext, dispatch: Mapping[str, Any], workspace: Path) -> None:
    target = (unit.job.target_root or Path()).resolve(strict=True)
    source = _safe_root(target, str(dispatch["root"]))
    if workspace.exists():
        shutil.rmtree(workspace)
    destination = workspace if dispatch["root"] == "." else workspace / Path(*PurePosixPath(str(dispatch["root"])).parts)
    destination.parent.mkdir(parents=True, exist_ok=True)
    ignored = frozenset({".git", ".hg", ".svn"})
    if copied_source_symlink(source, ignored) is not None:
        raise BuildUnitRefused("build source contains an unsupported symlink")
    shutil.copytree(source, destination, ignore=shutil.ignore_patterns(*sorted(ignored)))
    root = str(dispatch["root"])
    recipe = dispatch.get("recipe")
    for relative in recipe.get("dependency_files", ()) if isinstance(recipe, Mapping) else ():
        logical = PurePosixPath(str(relative))
        if root == "." or logical.as_posix() == root or root in logical.parents:
            continue
        dependency = (target / Path(*logical.parts)).resolve(strict=True)
        if target not in dependency.parents or not dependency.is_file() or dependency.is_symlink():
            raise BuildUnitRefused("build dependency escaped the accepted target")
        retained = workspace / Path(*logical.parts)
        retained.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(dependency, retained)
    ensure_declared_build_dir(workspace, recipe)


def _snapshot(root: Path, limit: int | None = None) -> dict[str, str]:
    values: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        try:
            if path.is_symlink() or not path.is_file():
                continue
        except OSError:
            continue
        values[path.relative_to(root).as_posix()] = file_sha256(path)
        if limit is not None and len(values) > limit:
            raise ValueError("language-build workspace file-count bound exceeded")
    return values


def _kind(path: Path, family: str = "native", *, relative: str = "",
          before: Mapping[str, str] | None = None) -> str | None:
    # Coverage is a generic exchange artifact, not language-family-specific. Preserve only
    # well-known filenames so the bounded coverage ingestion job can inspect the bytes.
    if node.is_coverage_exchange_path(relative or path):
        return "test-coverage"
    if node.is_profile_exchange_path(relative or path):
        return "execution-profile"
    if family == "dotnet":
        return dotnet.artifact_kind(path)
    if family == "rust":
        return rust.artifact_kind(path, relative, before or {})
    if family == "node":
        return node.artifact_kind(path)
    if family == "python":
        return python.artifact_kind(path, relative, before or {})
    suffix = path.suffix.lower()
    if path.name == "compile_commands.json": return "compile-database"
    if suffix in _SOURCE_SUFFIXES: return "generated-source"
    if suffix in _BITCODE_SUFFIXES: return "llvm-bitcode"
    if suffix == ".ast": return "clang-ast"
    if suffix in _DEBUG_SUFFIXES: return "debug-information"
    if suffix in _MAP_SUFFIXES: return "link-map"
    # The role of a machine-code file comes from its header: `libx.so.1` and a PIE executable
    # are both ET_DYN, and an LTO `.o` holds bitcode rather than an ELF relocatable.
    role, _format = binary_role(path)
    if role in {"object", "executable", "shared-library", "static-library"}:
        return role
    if suffix in _OBJECT_SUFFIXES: return "object"
    if suffix in _STATIC_SUFFIXES: return "static-library"
    if suffix in _SHARED_SUFFIXES: return "shared-library"
    return None


def _catalog(run_root: Path, workspace: Path, before: Mapping[str, str], limit: int | None,
             build_unit_id: str, family: str = "native",
             exclusions: BookkeepingExclusions | None = None, *,
             dispositions: BuildOutputDispositions | None = None,
             tagged_outputs: Collection[str] | None = None) -> tuple[list[dict[str, Any]], list[str]]:
    """Catalog changed build outputs from the disposition walk.

    Build bookkeeping is counted in ``exclusions``, configured ``[build_outputs]`` exclusions and
    classified trees in ``dispositions``; neither is listed per file. ``tagged_outputs`` names
    dependency-sourced outputs in mixed directories when native classification ran.
    """
    if family == "node":
        return node.catalog(run_root, workspace, before, limit, build_unit_id, dispositions=dispositions)
    if dispositions is None:
        dispositions = BuildOutputDispositions(family=family, bookkeeping=exclusions)
    # A recipe-run `go mod vendor` leaves an installer record; its verified modules are registered
    # before the walk and become one supply-chain row each instead of per-file rows.
    vendored = go.VendoredCatalog(workspace, before, dispositions) if family == "go" else None
    artifacts: list[dict[str, Any]] = []
    gaps: list[str] = list(vendored.gaps) if vendored is not None else []
    for relative, decision in dispositions.walk(workspace):
        path = workspace / relative
        installed = vendored.visit(relative, decision) if vendored is not None else None
        kind = installed or _kind(path, family, relative=relative, before=before)
        if kind is None:
            continue
        digest = file_sha256(path)
        unchanged = before.get(relative) == digest
        if unchanged and installed is None and kind not in {
                "test-coverage", "execution-profile", "executable", "shared-library", "static-library",
                "native-output", "package", "jvm-archive"}:
            continue
        if decision.bookkeeping is not None:
            dispositions.record_bookkeeping(decision.bookkeeping, relative)
            continue
        artifact = {"path": path.relative_to(run_root).as_posix(), "workspace_path": relative,
                          "sha256": digest, "size_bytes": path.stat().st_size,
                          "kind": require_artifact_kind(kind),
                          "build_unit_id": build_unit_id, "mapping": "exact-workspace-path",
                          "mapping_confidence": 1.0,
                          "artifact_origin": "accepted-input" if unchanged else "build-output"}
        if decision.scope_role is not None:
            artifact.update(scope_role=decision.scope_role, build_output_root=decision.root)
        if vendored is not None:
            vendored.describe(artifact, decision)
        if kind in {"executable", "shared-library", "native-output"}:
            try:
                facts = elf.loader_facts(path)
            except (OSError, ValueError, struct.error) as exc:
                artifact.update(loader_dependencies=[], loader_dependency_status="unparsed")
                gaps.append(f"{relative}: loader dependencies were not parseable: {exc}")
            else:
                artifact.update(loader_dependencies=facts["needed"], loader_dependency_status="resolved",
                                loader_linkage=facts["linkage"], loader_interpreter=facts["interpreter"],
                                loader_soname=facts["soname"], loader_run_paths=facts["run_paths"],
                                loader_parser=elf.PARSER_IDENTITY)
        artifacts.append(artifact)
        if limit is not None and len(artifacts) >= limit:
            gaps.append("artifact catalog truncated at configured count bound")
            break
    if vendored is not None:
        gaps.extend(vendored.summary(dispositions))
    gaps.extend(dispositions.named_gaps())
    if tagged_outputs is not None:
        native_outputs.tag_and_promote(artifacts, tagged_outputs)
    gaps.extend(apply_scope(artifacts))
    return artifacts, gaps


_CAPTURE_ORIGIN = re.compile(r"execution-capture:command-(\d+)(?::|$)")


def _attribute_captured_rows(rows: Sequence[dict[str, Any]], commands: Sequence[Mapping[str, Any]]) -> None:
    """Name the protected command whose execution capture observed each tool invocation.

    A captured row's origin names the capture of command ``N``; that command is the producing
    action of every output the row names. A row whose capture matches no command keeps no
    parent, and its outputs stay unattributed.
    """
    by_ordinal = {int(command["ordinal"]): str(command["command_id"]) for command in commands
                  if isinstance(command, Mapping) and command.get("command_id") and
                  type(command.get("ordinal")) is int}
    for row in rows:
        match = _CAPTURE_ORIGIN.match(str(row.get("origin", "")))
        if match and not row.get("parent_command_id") and int(match.group(1)) in by_ordinal:
            row["parent_command_id"] = by_ordinal[int(match.group(1))]


def _compile_rows(workspace: Path, source_dir: str, build_dir: str) -> tuple[list[dict[str, Any]], list[str]]:
    paths = [workspace / Path(*PurePosixPath(build_dir).parts) / "compile_commands.json",
             workspace / Path(*PurePosixPath(source_dir).parts) / "compile_commands.json"]
    path = next((item for item in paths if item.is_file() and not item.is_symlink()), None)
    if path is None:
        return [], ["compile database was not emitted; compiler-to-artifact mappings are unavailable"]
    if path.stat().st_size > 256 * 1024 * 1024:
        return [], ["compile database exceeded the 256 MiB provenance bound"]
    try:
        raw = json.loads(path.read_bytes().decode("utf-8"))
        if not isinstance(raw, list) or len(raw) > 200_000:
            raise ValueError("top-level value is not a bounded row list")
        rows = []
        for index, item in enumerate(raw):
            if not isinstance(item, Mapping):
                raise ValueError(f"row {index + 1} is not an object")
            argv = item.get("arguments")
            if argv is None and isinstance(item.get("command"), str):
                argv = shlex.split(item["command"])
            if (not isinstance(argv, list) or not argv or len(argv) > 16384 or
                    any(not isinstance(value, str) or "\0" in value for value in argv)):
                raise ValueError(f"row {index + 1} argv is invalid")
            directory, source, declared_output = item.get("directory"), item.get("file"), item.get("output")
            if (not isinstance(directory, str) or "\0" in directory or
                    not isinstance(source, str) or not source or "\0" in source or
                    declared_output is not None and
                    (not isinstance(declared_output, str) or "\0" in declared_output)):
                raise ValueError(f"row {index + 1} paths are invalid")
            if not declared_output and "-o" in argv and argv.index("-o") + 1 < len(argv):
                declared_output = argv[argv.index("-o") + 1]
            inputs = _mapped_files(workspace, directory, [source])
            outputs = _mapped_files(workspace, directory, [declared_output])
            rows.append({"ordinal": index + 1,
                         "tool_kind": _TOOL_KINDS.get(Path(argv[0]).name, "compiler-driver"),
                         "tool": Path(argv[0]).name, "argv": argv, "directory": directory,
                         "input": source, "output": declared_output,
                         "inputs": inputs, "outputs": outputs,
                         "mapping": "compile-database", "mapping_confidence": 1.0})
        return rows, []
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        return [], [f"compile database was not parseable: {exc}"]


def _workspace_path(workspace: Path, directory: str, value: Any) -> Path | None:
    if not isinstance(value, str) or not value or "\0" in value:
        return None
    normalized = value.replace("\\", "/")
    base = directory.replace("\\", "/")
    host_candidate = Path(value).resolve()
    workspace_text = workspace.resolve().as_posix()
    if re.match(r"^[A-Za-z]:/", normalized) or normalized == workspace_text or normalized.startswith(workspace_text + "/"):
        if workspace.resolve() == host_candidate or workspace.resolve() in host_candidate.parents:
            return host_candidate
        return None
    if normalized == "/workspace":
        logical = PurePosixPath(".")
    elif normalized.startswith("/workspace/"):
        logical = PurePosixPath(normalized[len("/workspace/"):])
    elif normalized.startswith("/"):
        return None
    else:
        if base == "/workspace":
            base = ""
        elif base.startswith("/workspace/"):
            base = base[len("/workspace/"):]
        elif base.startswith("/"):
            return None
        logical = PurePosixPath(base) / PurePosixPath(normalized)
    if any(part == ".." for part in logical.parts):
        return None
    candidate = (workspace / Path(*logical.parts)).resolve()
    if workspace.resolve() != candidate and workspace.resolve() not in candidate.parents:
        return None
    return candidate


def _mapped_files(workspace: Path, directory: str, values: list[Any]) -> list[dict[str, Any]]:
    mapped = []
    for value in values:
        path = _workspace_path(workspace, directory, value)
        if path is None:
            continue
        row: dict[str, Any] = {"workspace_path": path.relative_to(workspace).as_posix()}
        if path.is_file() and not path.is_symlink():
            row.update(sha256=file_sha256(path), size_bytes=path.stat().st_size,
                       mapping="exact-workspace-path", mapping_confidence=1.0)
        else:
            row.update(mapping="declared-path-unresolved", mapping_confidence=0.5)
        mapped.append(row)
    return mapped


def _apply_native_link_metadata(rows: Sequence[dict[str, Any]], workspace: Path, source_dir: str,
                                build_dir: str) -> list[str]:
    """Replace captured rows' inputs and outputs with exactly matching build-system metadata."""
    _compile_metadata, compile_gaps = _compile_rows(workspace, source_dir, build_dir)
    link_metadata, link_gaps = _link_rows(workspace, build_dir)
    link_metadata_by_argv = {
        (Path(str(row["argv"][0])).name, tuple(str(value) for value in row["argv"][1:])): row
        for row in link_metadata
    }
    for row in rows:
        argv = row.get("argv", ())
        if not argv:
            continue
        metadata = link_metadata_by_argv.get((Path(str(argv[0])).name, tuple(str(value) for value in argv[1:])))
        if (metadata is not None
                and row.get("working_directory", metadata["directory"]) == metadata["directory"]):
            row["inputs"] = list(metadata["inputs"])
            row["outputs"] = list(metadata["outputs"])
            row["metadata_origin"] = metadata["origin"]
    # Optional build-system declarations enrich captured execution, never determine coverage.
    # In particular Ninja has no link.txt and direct compiler recipes have no CMake database.
    return [gap for gap in [*compile_gaps, *link_gaps]
            if "not parseable" in gap or "exceeded" in gap]


def _link_rows(workspace: Path, build_dir: str) -> tuple[list[dict[str, Any]], list[str]]:
    root = workspace / Path(*PurePosixPath(build_dir).parts)
    rows: list[dict[str, Any]] = []
    paths = sorted(root.rglob("link.txt")) if root.is_dir() else []
    if len(paths) > 4096:
        return [], ["build-system link metadata exceeded its file-count bound"]
    try:
        for path in paths:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024 * 1024:
                raise ValueError(f"{path.relative_to(workspace).as_posix()}: invalid link metadata file")
            lines = path.read_bytes().decode("utf-8").splitlines()
            if len(lines) > 100:
                raise ValueError(f"{path.relative_to(workspace).as_posix()}: link row count exceeds its bound")
            for line in lines:
                if "\0" in line:
                    raise ValueError(f"{path.relative_to(workspace).as_posix()}: link row contains NUL")
                if not line.strip():
                    continue
                argv = shlex.split(line)
                if not argv or len(argv) > 16384:
                    raise ValueError(f"{path.relative_to(workspace).as_posix()}: link argv is invalid")
                tool = Path(argv[0]).name
                kind = _TOOL_KINDS.get(tool, "compiler-driver-link")
                output_values: list[str] = []
                for index, value in enumerate(argv[:-1]):
                    if value == "-o":
                        output_values.append(argv[index + 1])
                if kind == "archiver":
                    candidates = [value for value in argv[1:] if value.endswith(tuple(_STATIC_SUFFIXES))]
                    output_values.extend(candidates[:1])
                input_values = [value for value in argv[1:] if value.endswith(
                    tuple(_OBJECT_SUFFIXES | _STATIC_SUFFIXES | _SHARED_SUFFIXES | _BITCODE_SUFFIXES)) and
                    value not in output_values]
                # CMake stores link.txt below CMakeFiles/<target>.dir but executes its row from
                # the configured build directory, which is the root being scanned here.
                directory = root.relative_to(workspace).as_posix()
                rows.append({"tool_kind": "compiler-driver-link" if kind == "compiler-driver" else kind,
                             "tool": tool, "argv": argv, "directory": directory,
                             "origin": path.relative_to(workspace).as_posix(),
                             "inputs": _mapped_files(workspace, directory, input_values),
                             "outputs": _mapped_files(workspace, directory, output_values),
                             "mapping": "build-system-link-receipt", "mapping_confidence": 1.0})
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return [], [f"build-system link metadata was not parseable: {exc}"]
    return rows, ([] if rows else
                  ["exact linker/archiver provenance was not emitted; link relationships remain ambiguous"])


def _normalized_links(rows: list[Mapping[str, Any]], build_dir: str) -> list[dict[str, Any]]:
    build_prefix = PurePosixPath(build_dir).as_posix().strip("./")

    def copied_path(value: Mapping[str, Any]) -> str | None:
        workspace_path = PurePosixPath(str(value.get("workspace_path", ""))).as_posix()
        if workspace_path == build_prefix:
            return "build"
        if build_prefix and workspace_path.startswith(build_prefix + "/"):
            return "build/" + workspace_path[len(build_prefix) + 1:]
        return None

    result = []
    for row in rows:
        outputs = [value for value in (copied_path(item) for item in row.get("outputs", ())) if value]
        inputs = [value for value in (copied_path(item) for item in row.get("inputs", ())) if value]
        if len(outputs) != 1 or not inputs:
            continue
        result.append({"output_path": outputs[0], "input_paths": sorted(set(inputs)),
                       "receipt": str(row.get("origin", "")),
                       "command_sha256": hashlib.sha256(canonical_json(row["argv"])).hexdigest()})
    return result


def _stream_artifact(run_root: Path, path: Path, *, result, stream: str, limit: int) -> dict[str, Any]:
    data = getattr(result, stream)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    raw_count = getattr(result, f"{stream}_bytes", None)
    count = len(data) if raw_count is None else int(raw_count)
    truncated = bool(getattr(result, f"{stream}_truncated", count > len(data)))
    value = {"path": path.relative_to(run_root).as_posix(), "sha256": file_sha256(path),
             "byte_count": count, "retained_byte_count": len(data), "capture_limit": limit,
             "truncated": truncated}
    tail = bytes(getattr(result, f"{stream}_tail", b""))
    if truncated and tail:
        tail_path = path.with_name(path.name + ".tail")
        tail_path.write_bytes(tail)
        value["diagnostic_tail"] = {"path": tail_path.relative_to(run_root).as_posix(),
                                    "sha256": file_sha256(tail_path), "byte_count": len(tail)}
    return value


def _dotnet_argv(argv: tuple[str, ...]) -> tuple[str, ...]:
    values = list(argv)
    executable = Path(values[0]).name.lower() if values else ""
    lowered = [value.lower() for value in values[1:]]
    if executable == "dotnet":
        verb = next((value for value in lowered if not value.startswith("-")), "")
        has_verbosity = any(value in {"-v", "--verbosity"} or value.startswith(
            ("-v:", "--verbosity:", "/v:")) for value in lowered)
        if verb in {"build", "publish", "pack", "msbuild"} and not has_verbosity:
            values.extend(("--verbosity", "diagnostic"))
    elif executable == "msbuild" and not any(value in {"-v:diag", "/v:diag"} for value in lowered):
        values.append("/v:diag")
    return tuple(values)


def _build_output_policy(unit: UnitContext) -> BuildOutputPolicy:
    return getattr(unit.job.config, "build_outputs", None) or BuildOutputPolicy()


def _fingerprint(dispatch: Mapping[str, Any], accepted: Mapping[str, Any],
                 settings: Mapping[str, Any] | None = None, *,
                 releases: ComponentReleases | None = None,
                 build_outputs: BuildOutputPolicy | None = None,
                 input_handoff_sha256: str | None = None) -> str:
    image = dispatch["image"]
    family = str(dispatch["family"])
    artifact_overrides = settings.get("compiler_artifact_collection_overrides", {}) if settings else {}
    artifact_mode = (artifact_overrides.get(
        family, settings.get("compiler_artifact_collection_mode", "required"))
        if isinstance(artifact_overrides, Mapping) and settings else "required")
    capture = settings.get("build_capture", {}) if settings else {}
    return hashlib.sha256(canonical_json({"schema": RECEIPT_SCHEMA, "target": dispatch["source_fingerprint"],
        "component_releases": {key: releases.values.get(key) if releases is not None else None
                               for key in ("platform", "build_toolchain", "validation")},
        "recipe": dispatch["recipe_identity"], "dependencies": image["dependency_hashes"],
        "image": image["image_id"], "executor": EXECUTOR_IDENTITY,
        "capture": windows.CAPTURE if windows.is_windows(dispatch) else CAPTURE_IDENTITIES[family],
        **({"windows_msvc": dispatch["windows_msvc"], "windows_executor": windows.EXECUTOR}
           if windows.is_windows(dispatch) else {}),
        "toolchain": {"family": dispatch["family"], "image_id": image["image_id"]},
        "preparation": dispatch.get("preparation_identity", dispatch.get("probe_identity")),
        "upstream_handoff": input_handoff_sha256 or accepted["project_build_handoff_sha256"],
        "limits": ({key: settings[key] for key in
                    ("command_timeout_seconds", "output_bytes") if key in settings}
                   if settings is not None else {}),
        "processing_modes": {
            "build_execution_capture": capture.get("mode", "required")
            if isinstance(capture, Mapping) else "required",
            "compiler_artifact_collection": artifact_mode,
        },
        "applicability": {
            "facts": dispatch.get("processing_facts"),
            "decisions": dispatch.get("processing_decisions"),
            "build_capture_decision": dispatch.get("build_capture_decision"),
        },
        "family_options": (settings.get(str(dispatch["family"]), {}) if settings is not None else {}),
        "build_outputs": (build_outputs or BuildOutputPolicy()).identity})).hexdigest()


def _stream_identity(run_root: Path, path: Path, result: Any, name: str, limit: int, *,
                     tail_limit: int = 32768) -> dict[str, Any]:
    data = bytes(getattr(result, name))
    complete_file = getattr(result, f"{name}_file", None)
    if isinstance(complete_file, Path):
        if complete_file.resolve() != path.resolve():
            shutil.copyfile(complete_file, path)
        total = path.stat().st_size
        try: path.chmod(0o600)
        except OSError: pass
        preview_truncated = bool(getattr(result, f"{name}_truncated", False))
        identity = {"path": path.relative_to(run_root).as_posix(), "sha256": file_sha256(path),
                "captured_bytes": total, "total_bytes": total,
                "capture_limit_bytes": None, "truncated": False,
                "storage": "complete-file",
                "preview_limit_bytes": len(data) if preview_truncated else limit,
                "preview_truncated": preview_truncated}
        with path.open("rb") as stream:
            stream.seek(max(0, total - tail_limit))
            tail = stream.read(tail_limit)
        retain_tail = preview_truncated or total > tail_limit
    else:
        total = getattr(result, f"{name}_bytes", None)
        total = len(data) if total is None else int(total)
        truncated = bool(getattr(result, f"{name}_truncated", False) or total > len(data))
        available_tail = bytes(getattr(result, f"{name}_tail", b"")) if truncated else data
        tail = available_tail[-tail_limit:] if tail_limit else b""
        retain_tail = truncated or total > tail_limit
        identity = {"path": path.relative_to(run_root).as_posix(), "sha256": file_sha256(path),
                    "captured_bytes": len(data), "total_bytes": total,
                    "capture_limit_bytes": limit, "truncated": truncated}
    try: path.chmod(0o600)
    except OSError: pass
    if retain_tail and tail:
        tail_path = path.with_name(path.name + ".tail")
        tail_path.write_bytes(tail)
        try: tail_path.chmod(0o600)
        except OSError: pass
        identity["diagnostic_tail"] = {"path": tail_path.relative_to(run_root).as_posix(),
                                       "sha256": file_sha256(tail_path),
                                       "size_bytes": len(tail)}
    return identity


def _platform_receipt(unit: UnitContext, dispatch: Mapping[str, Any], accepted: Mapping[str, Any],
                      gaps: list[str], projects: list[dict[str, Any]]) -> dict[str, Any]:
    return {"schema": RECEIPT_SCHEMA, "fingerprint": _fingerprint(
                dispatch, accepted, unit.job.config.settings, releases=unit.job.review_policy.releases, build_outputs=_build_output_policy(unit)),
            "source_fingerprint": unit.job.source_fingerprint,
            "upstream_handoff_sha256": accepted["project_build_handoff_sha256"],
            "build_unit_id": dispatch["build_unit_id"], "family": "dotnet", "root": dispatch["root"],
            "build_system": dispatch.get("build_system"), "recipe": dispatch["recipe"],
            "recipe_identity": dispatch["recipe_identity"],
            "preparation_identity": dispatch.get("preparation_identity", dispatch.get("probe_identity")),
            "image": dispatch["image"], "workspace": None, "commands": [], "tool_invocations": [],
            "project_topology": projects, "artifacts": [], "gaps": gaps,
            "terminal_status": "NOT_APPLICABLE", "checkpoint_reused": False,
            "executor_identity": EXECUTOR_IDENTITY, "capture_identity": dotnet.CAPTURE_IDENTITY}


def _receipt_gaps(*groups: Any) -> list[Any]:
    """Validate each JSON wire cause group before merging, retaining legacy text diagnostics."""
    merged = []
    for values in groups:
        gaps = json.loads(canonical_json(values))
        validate_unit_output({"gaps": gaps}, unit_id="job_language_build")
        validate_unit_output(
            {"gaps": [gap for gap in gaps if isinstance(gap, Mapping)]},
            unit_id="job_language_build", strict_gaps=True)
        merged.extend(gaps)
    return unique_gaps(merged)


def _unavailable_dotnet_receipt(unit: UnitContext, probe: Mapping[str, Any],
                                accepted: Mapping[str, Any]) -> dict[str, Any]:
    root = str(probe.get("root", "."))
    projects, topology_gaps, platform_gaps = dotnet.selected_project_topology(
        unit.job.run_root, probe)
    gaps = _receipt_gaps(topology_gaps, platform_gaps, probe.get("gaps", ()))
    status = "NOT_APPLICABLE" if platform_gaps else "BLOCKED"
    fingerprint = hashlib.sha256(canonical_json({
        "schema": RECEIPT_SCHEMA, "target": unit.job.source_fingerprint,
        "family": "dotnet", "build_unit_id": probe.get("build_unit_id"),
        "probe": hashlib.sha256(canonical_json(probe)).hexdigest(),
        "upstream_handoff": accepted["project_build_handoff_sha256"],
        "executor": EXECUTOR_IDENTITY, "capture": dotnet.CAPTURE_IDENTITY,
    })).hexdigest()
    return {"schema": RECEIPT_SCHEMA, "fingerprint": fingerprint,
            "source_fingerprint": unit.job.source_fingerprint,
            "upstream_handoff_sha256": accepted["project_build_handoff_sha256"],
            "build_unit_id": probe.get("build_unit_id"), "family": "dotnet", "root": root,
            "build_system": probe.get("build_system"), "probe_identity": hashlib.sha256(
                canonical_json(probe)).hexdigest(), "commands": [], "tool_invocations": [],
            "project_topology": projects, "artifacts": [], "gaps": gaps,
            "terminal_status": status, "checkpoint_reused": False,
            "executor_identity": EXECUTOR_IDENTITY, "capture_identity": dotnet.CAPTURE_IDENTITY}


# Probe dispositions that mean the unit positively needs no build, as opposed to a build that failed.
_PROBE_NOT_NEEDED = frozenset({"SUCCEEDED", "NOT_APPLICABLE", "SKIPPED_NA", "SKIPPED_POLICY"})


def upstream_build_failure_receipt(probe: Mapping[str, Any], accepted: Mapping[str, Any]) -> dict[str, Any]:
    """A receipt for a planned build unit that job_project_build could not build.

    The unit was planned but never dispatched, so nothing downstream can analyze it; the receipt
    keeps it visible as a named gap (unit, upstream failure and failing job) instead of letting
    the lane read as not applicable. Canonical causes retain their identities; every legacy text
    diagnostic keeps the contextual failure wording, with only the first reason used for display.
    """
    build_unit_id = str(probe.get("build_unit_id"))
    status = str(probe.get("terminal_status") or "UNKNOWN")
    causes = _receipt_gaps(probe.get("gaps", ()))
    prefix = f"{build_unit_id}: "

    def display(value):
        reason = gap_text(value)
        while reason.startswith(prefix):
            reason = reason[len(prefix):]
        return reason

    reason = display(causes[0]) if causes else "no reason recorded"
    gaps = unique_gaps(
        value if isinstance(value, Mapping) else
        f"{probe.get('family')} build unit at {probe.get('root', '.')} was not built: "
        f"job_project_build reported {status}: {display(value)}"
        for value in causes or ["no reason recorded"])
    return {"schema": RECEIPT_SCHEMA, "build_unit_id": build_unit_id, "family": probe.get("family"),
            "root": probe.get("root", "."), "build_system": probe.get("build_system"),
            "upstream_handoff_sha256": accepted.get("project_build_handoff_sha256"),
            "workspace": None, "artifacts": [], "commands": [], "processing_decisions": [],
            "upstream_failure": {"job_id": "job_project_build", "terminal_status": status, "reason": reason},
            "terminal_status": "BLOCKED",
            "gaps": gaps}


def _node_gap_receipt(unit: UnitContext, dispatch: Mapping[str, Any], accepted: Mapping[str, Any],
                      dependency: Mapping[str, Any], gaps: list[str]) -> dict[str, Any]:
    return {"schema": RECEIPT_SCHEMA,
            "fingerprint": _fingerprint(dispatch, accepted, unit.job.config.settings,
                                        releases=unit.job.review_policy.releases, build_outputs=_build_output_policy(unit)),
            "source_fingerprint": unit.job.source_fingerprint,
            "upstream_handoff_sha256": accepted["project_build_handoff_sha256"],
            "build_unit_id": dispatch["build_unit_id"], "family": "node", "root": dispatch["root"],
            "build_system": dispatch.get("build_system"), "recipe": dispatch["recipe"],
            "recipe_identity": dispatch["recipe_identity"],
            "preparation_identity": dispatch.get("preparation_identity", dispatch.get("probe_identity")),
            "image": dispatch["image"], "workspace": None, "commands": [], "tool_invocations": [],
            "dependency_identity": dict(dependency), "artifacts": [], "gaps": gaps,
            "terminal_status": "BLOCKED", "checkpoint_reused": False,
            "executor_identity": EXECUTOR_IDENTITY, "capture_identity": node.CAPTURE_IDENTITY}


def _captured_command(unit: UnitContext, executor: Any, argv: Sequence[str], *, workspace: Path,
                      working_directory: str, environment: Mapping[str, str],
                      capture_directory: Path, build_unit_id: str,
                      family: str, install_dir: Path | None = None) -> tuple[Any, VerifiedCapture, dict[str, Any]]:
    """Run one accepted command under standardized capture and hash-verify what it recorded."""
    captured = getattr(executor, "execute_captured", None)
    if not callable(captured) or unit.job.config.build_capture is None:
        raise FrameworkIntegrityError(f"{family} language builds require execution capture")
    scope = CaptureScope(unit.job.run_id, unit.job.config.job_id, unit.job.attempt_id,
                         build_unit_id, family)
    result = captured(argv, workspace=workspace, working_directory=working_directory,
                      environment=environment, capture_directory=capture_directory,
                      capture_config=unit.job.config.build_capture, scope=scope,
                      **({"install_dir": install_dir} if install_dir is not None else {}))
    record = getattr(result, "capture_record", None)
    if not isinstance(record, Path):
        raise FrameworkIntegrityError("build execution capture record is required")
    if record.parent.resolve() != capture_directory.resolve():
        raise FrameworkIntegrityError("build execution capture record left its command directory")
    try:
        verified = verify_capture_record(record, run_root=unit.job.run_root, scope=scope)
    except CaptureIntegrityError as exc:
        raise FrameworkIntegrityError(str(exc)) from exc
    return result, verified, _capture_receipt(unit.job.run_root, verified)


def _capture_receipt(run_root: Path, verified: VerifiedCapture) -> dict[str, Any]:
    """Hashes and bounded facts for a verified capture; exact argv, envp, and streams stay run-owned."""
    document = verified.document
    collector, limits = document.get("collector"), document.get("limits")
    events, tool_calls = document["events"], document["tool_calls"]
    secret_scan = document["secret_scan"]
    if (not isinstance(collector, Mapping) or not isinstance(collector.get("event_kinds"), list) or
            not REQUIRED_EVENT_KINDS <= set(collector["event_kinds"]) or
            not isinstance(limits, Mapping) or type(limits.get("capture_envp")) is not bool or
            not isinstance(events.get("counts"), Mapping) or
            any(type(events.get(key)) is not int for key in ("observed", "retained")) or
            any(type(tool_calls.get(key)) is not int for key in ("observed", "retained")) or
            type(events.get("capped")) is not bool or type(tool_calls.get("capped")) is not bool):
        raise FrameworkIntegrityError("build execution capture record is not a standardized record")
    capture_root = verified.record_path.parent
    resolved_run = run_root.resolve()

    def member(value: Mapping[str, Any]) -> dict[str, Any]:
        path = (capture_root / Path(*PurePosixPath(str(value["uri"])).parts)).resolve()
        return {"path": path.relative_to(resolved_run).as_posix(), "sha256": value["sha256"]}

    execution_member = member(secret_scan["execution"])
    execution_root = (resolved_run / execution_member["path"]).parent
    report = verified.execution.get("report")
    return {**verified.identity, "scope": dict(document["scope"]),
            "collector": {"backend": collector.get("backend"),
                          "event_kinds": sorted(str(kind) for kind in collector["event_kinds"])},
            "envp_captured": limits["capture_envp"],
            "events": {**member(events), "observed": events["observed"], "retained": events["retained"],
                       "capped": events["capped"],
                       "counts": {str(key): int(value) for key, value in events["counts"].items()}},
            "tool_calls": {"observed": tool_calls["observed"], "retained": tool_calls["retained"],
                           "capped": tool_calls["capped"]},
            "secret_scan": {"scanner": secret_scan["scanner"], "execution": execution_member,
                            "exit_code": verified.execution.get("exit_code"),
                            "report": ({"path": (execution_root / str(report["uri"])).relative_to(
                                            resolved_run).as_posix(), "sha256": report["sha256"]}
                                       if isinstance(report, Mapping) else None),
                            "coverage_gap": bool(secret_scan.get("coverage_gap"))}}


def _verify_retained_capture(run_root: Path, identity: Mapping[str, Any]) -> None:
    """Re-verify a checkpointed capture against the scope and hashes its receipt recorded."""
    try:
        scope = identity.get("scope")
        if not isinstance(scope, Mapping):
            raise CaptureIntegrityError("build execution capture scope is unavailable")
        verified = verify_capture_record(
            run_root / str(identity.get("path", "")), run_root=run_root,
            scope=CaptureScope(**{key: str(scope.get(key, "")) for key in
                                  ("run_id", "job_id", "attempt_id", "build_unit_id", "family")}))
        if _capture_receipt(run_root, verified) != identity:
            raise CaptureIntegrityError("build execution capture identity changed")
    except FrameworkIntegrityError:
        raise
    except (CaptureIntegrityError, ValueError, TypeError) as exc:
        raise FrameworkIntegrityError(f"language-build checkpoint capture is invalid: {exc}") from exc


def _validate_checkpoint_artifacts(run_root: Path, receipt: Mapping[str, Any]) -> None:
    from appsec_review.jobs.build_topology_artifacts import guard_cache_action
    guard_cache_action(run_root, receipt)
    identities: list[Mapping[str, Any]] = []
    identities.extend(item for item in receipt.get("artifacts", ()) if isinstance(item, Mapping))
    for key in ("workspace_manifest", "protected_compile_commands", "link_database",
                "native_compile_database", "declared_compile_database"):
        value = receipt.get(key)
        if isinstance(value, Mapping): identities.append(value)
    for command in receipt.get("commands", ()):
        if not isinstance(command, Mapping): continue
        for key in ("stdout", "stderr", "protected_argv"):
            value = command.get(key)
            if isinstance(value, Mapping):
                identities.append(value)
                tail = value.get("diagnostic_tail")
                if isinstance(tail, Mapping): identities.append(tail)
        capture = command.get("execution_capture")
        if capture is not None or receipt.get("family") in _CAPTURED_FAMILIES:
            if not isinstance(capture, Mapping):
                raise FrameworkIntegrityError("language-build checkpoint capture identity is missing")
            _verify_retained_capture(run_root, capture)
    for identity in identities:
        path = (run_root / str(identity.get("path", ""))).resolve()
        if run_root.resolve() not in path.parents or not path.is_file() or path.is_symlink():
            raise FrameworkIntegrityError("language-build checkpoint artifact path is invalid")
        if file_sha256(path) != identity.get("sha256"):
            raise FrameworkIntegrityError("language-build checkpoint artifact identity changed")
    manifest_identity = receipt.get("workspace_manifest")
    workspace_relative = receipt.get("workspace")
    if isinstance(manifest_identity, Mapping) and isinstance(workspace_relative, str):
        manifest_path = run_root / str(manifest_identity["path"])
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        files = manifest.get("files") if isinstance(manifest, Mapping) else None
        workspace = (run_root / workspace_relative).resolve()
        if (manifest.get("schema") != "appsec-review/build-workspace-manifest/1" or
                not isinstance(files, Mapping) or run_root.resolve() not in workspace.parents):
            raise FrameworkIntegrityError("language-build checkpoint workspace manifest is invalid")
        for relative, digest in files.items():
            logical = PurePosixPath(str(relative))
            path = (workspace / Path(*logical.parts)).resolve()
            if (".." in logical.parts or workspace != path and workspace not in path.parents or
                    not path.is_file() or path.is_symlink() or file_sha256(path) != digest):
                raise FrameworkIntegrityError("language-build checkpoint workspace identity changed")


def _has_build_output(receipt: Mapping[str, Any]) -> bool:
    """Compiler-artifact validation needs produced output, not retained accepted inputs."""
    return any(isinstance(item, Mapping) and item.get("artifact_origin") != "accepted-input"
               for item in receipt.get("artifacts", ()))


def _interface_environment(interfaces: Sequence[Mapping[str, Any]],
                           environment: Mapping[str, str]) -> dict[str, str]:
    values: dict[str, set[str]] = {}
    for product in interfaces:
        path, kind = PurePosixPath(str(product["path"])), product["kind"]
        key = {"library": "LIBRARY_PATH", "headers": "CPATH", "executable": "PATH",
               "package_metadata": "PKG_CONFIG_PATH"}.get(kind)
        if key:
            directory = path if kind == "headers" and path.suffix not in {".h", ".hpp", ".hh"} else path.parent
            values.setdefault(key, set()).add(str(directory))
        if str(path).startswith("/install/"):
            values.setdefault("CMAKE_PREFIX_PATH", set()).add("/install")
    result = {}
    for key, paths in values.items():
        existing = environment.get(key, "")
        if key == "PATH" and not existing:
            existing = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        result[key] = ":".join([*sorted(paths), *([existing] if existing else [])])
    return result


def _recipe_command(workspace: Path, recipe: Mapping[str, Any], phase: str,
                    raw: Sequence[str], validation_unit: Mapping[str, Any]) -> tuple[tuple[str, ...], str]:
    from appsec_review.jobs.build_iterations import prepare_recipe_command
    try:
        return prepare_recipe_command(workspace, validation_unit, recipe, phase, raw)
    except ValueError as error:
        raise BuildUnitRefused(str(error)) from error


def _production_iteration(unit: UnitContext, request: Mapping[str, Any], dagster_run_id: str,
                          accepted: Mapping[str, Any], executor_factory=None) -> IterationOutcome:
    from appsec_review.jobs.build_topology_artifacts import guard_action
    bound = guard_action(unit.job.run_root, request["dispatch"],
                         releases=unit.job.review_policy.releases.view())
    msvc = windows.is_windows(request["dispatch"])
    workspace = BuildWorkspace(unit.job.run_root)
    install_before = {} if msvc else install_inventory(workspace.paths.install)
    graph = read_reference(unit.job.run_root, request["graph"])
    node = next(item for item in graph["nodes"] if item["build_unit_id"] == request["node_id"])
    context = replace(unit.job, attempt_id=request["attempt_id"],
                      orchestration={"system": "dagster", "run_id": dagster_run_id,
                                     "node": request["display_label"]})
    selected = replace(unit, job=context)
    results: list[Any] = []
    attempted = []

    class CapturedExecutor:
        def __init__(self, executor):
            self.executor = executor

        def __getattr__(self, key):
            return getattr(self.executor, key)

        def execute(self, argv, **kwargs):
            attempted.append(tuple(argv))
            kwargs["install_dir"] = workspace.paths.install
            result = self.executor.execute(argv, **kwargs)
            results.append(result)
            return result

        def execute_captured(self, argv, **kwargs):
            attempted.append(tuple(argv))
            kwargs["install_dir"] = workspace.paths.install
            result = self.executor.execute_captured(argv, **kwargs)
            results.append(result)
            return result

    def factory(child, profile):
        if request["dispatch"].get("promoted_profile") is not None:
            profile = BuildProfile(**request["dispatch"]["promoted_profile"])
        executor = executor_factory(child, profile) if executor_factory else BuildContainerExecutor(
            profile, timeout_seconds=int(child.job.config.settings["command_timeout_seconds"]),
            output_bytes=int(child.job.config.settings["output_bytes"]),
            network="bridge" if (
                request["dispatch"]["family"] != "native"
                or bool((request["dispatch"].get("recipe") or {}).get("network_required"))
            ) else "none",
            lease_directory=unit.unit_root / "leases" / str(request["attempt_id"]))
        return CapturedExecutor(executor)

    dispatch = {**request["dispatch"], "validation_unit": next(
        action for action in accepted["execution_actions"] if action["build_unit_id"] == request["node_id"])}
    from . import wasm
    wasm_producer = None if msvc else wasm._select_producer(
        dispatch, wasm._producer_rules(unit.job.config.settings["wasm"]))
    if msvc:
        from appsec_review.runtime.resources import reserve_execution
        fingerprint = _fingerprint(dispatch, accepted, unit.job.config.settings,
            releases=unit.job.review_policy.releases, build_outputs=_build_output_policy(unit))
        # Include Linux-side source materialization and product validation in the adapter's envelope.
        with reserve_execution(cpu="2", memory="4g", action="build.windows_msvc_publication",
                               timeout_seconds=int(unit.job.config.settings["command_timeout_seconds"])):
            receipt = windows.execute(selected, dispatch, accepted, request, bound, fingerprint)
    elif dispatch["family"] == "java":
        receipt = jvm.execute_jvm_one(selected, dispatch, accepted, factory,
                                      shared_paths=workspace.paths, interfaces=request["interfaces"])
    elif wasm_producer is not None:
        receipt = wasm._execute_one(selected, dispatch, accepted, wasm_producer,
                                    {item["producer_build_unit_id"]: item["sha256"]
                                     for item in request["interfaces"]}, factory,
                                    shared_paths=workspace.paths, interfaces=request["interfaces"])
    else:
        receipt = _execute_one(selected, dispatch, accepted, factory,
                               shared_paths=workspace.paths, interfaces=request["interfaces"])
    specs = ((tuple(ProductSpec(**value) for value in request["products"])
              if request.get("products") is not None else product_specs(
                  node, receipt, workspace, install_before=install_before,
                  bound={**guard_action(unit.job.run_root, dispatch,
                                        releases=unit.job.review_policy.releases.view()),
                         **({"enforcement": receipt["enforcement"]} if receipt.get("enforcement") else {})},
                  declarations=graph["declarations"]))
             if not msvc and receipt.get("terminal_status") == "SUCCEEDED" else ())
    if not msvc:
        receipt = durable_artifacts(unit.job.run_root, receipt)
    decisions = [finalize_processing(
        decision_from_mapping(value), succeeded=build_succeeded(receipt),
        evidence_complete=((msvc and value["feature"] == ProcessingFeature.COMPILER_ARTIFACTS.value)
                           or not receipt.get("gaps")),
        artifacts_valid=(_has_build_output(receipt) if value["feature"] ==
                         ProcessingFeature.COMPILER_ARTIFACTS.value else True),
        toolchain_available=receipt.get("terminal_status") != "BLOCKED",
    ).as_dict() for value in dispatch.get("processing_decisions", ())]
    receipt["processing_decisions"] = decisions
    receipt["gaps"] = unique_gaps([*receipt.get("gaps", ()), *(
        f"{value['feature']}: {value['reason_code']}" for value in decisions
        if value.get("disposition") == "GAP")])
    # build_msvc returns its validated result only after confirming Windows container removal.
    cleanup_complete = msvc or not attempted or bool(results) and all(
        getattr(result, "cleanup_complete", False) is True for result in results)
    return IterationOutcome(receipt, specs, cleanup_complete)


def _execute_one(unit: UnitContext, dispatch: Mapping[str, Any], accepted: Mapping[str, Any], executor_factory=None,
                 *, shared_paths: WorkspacePaths | None = None,
                 interfaces: Sequence[Mapping[str, Any]] = (),
                 input_handoff_sha256: str | None = None) -> dict[str, Any]:
    if windows.is_windows(dispatch):
        raise ValueError("Windows compile-only builds require the admitted Windows iteration")
    if interfaces and shared_paths is None:
        raise ValueError("product-dependent execution requires an admitted shared workspace")
    from appsec_review.jobs.build_topology_artifacts import guard_cache_action
    selected_target = guard_cache_action(unit.job.run_root, dispatch,
                                   releases=unit.job.review_policy.releases.view(), interfaces=interfaces)
    build_unit_id, recipe, image = str(dispatch["build_unit_id"]), dispatch["recipe"], dispatch["image"]
    family = str(dispatch["family"])
    fingerprint = _fingerprint(dispatch, accepted, unit.job.config.settings,
                               releases=unit.job.review_policy.releases, build_outputs=_build_output_policy(unit),
                               input_handoff_sha256=input_handoff_sha256)
    fingerprint = hashlib.sha256(canonical_json({"build": fingerprint, "interfaces": list(interfaces)})).hexdigest()
    owner = "probes" if unit.job.config.job_id == "job_project_build" else family
    root = _unit_workspace_root(unit, build_unit_id, owner)
    workspace = shared_paths.target if shared_paths is not None else root / "workspace"
    namespace = hashlib.sha256(str(unit.job.run_root.resolve()).encode()).hexdigest()
    cache = unit.job.metadata_root / "language-builds" / namespace / fingerprint / "accepted.json"
    reusable, reuse_reason = unit.job.review_policy.releases.require(
        "platform", "build_toolchain", "validation")
    if unit.job.config.job_id == "job_project_build":
        reusable = False  # The job checkpoint owns reuse of the complete captured receipt.
    if not reusable:
        unit.job.events.write("CHECKPOINT_MISSED", scope_id=build_unit_id,
                              action="language_build", reason=reuse_reason)
    with FileLock(cache.parent / "build.lock"):
        if shared_paths is None and reusable and cache.is_file():
            prior = json.loads(cache.read_text(encoding="utf-8"))
            prior_workspace = Path(str(prior.get("workspace", "")))
            if (prior.get("fingerprint") == fingerprint and prior.get("terminal_status") == "SUCCEEDED" and
                    prior_workspace.is_dir() and not prior_workspace.is_symlink()):
                _validate_checkpoint_artifacts(unit.job.run_root, prior["receipt"])
                if prior_workspace.resolve() != (unit.job.run_root / prior["receipt"]["workspace"]).resolve():
                    raise FrameworkIntegrityError("language-build checkpoint workspace identity differs")
                artifacts = [dict(identity) for identity in prior["receipt"].get("artifacts", ())]
                # Reuse is not new coverage: a capture-backed receipt keeps the gaps it named.
                gaps: list[str] = (list(prior["receipt"].get("gaps", ()))
                                   if family in _CAPTURED_FAMILIES else [])
                receipt = with_build_outcome({
                    **prior["receipt"], "artifacts": artifacts, "gaps": gaps, "checkpoint_reused": True,
                    "completed_at": datetime.now(timezone.utc).isoformat()})
                unit.job.events.write("LANGUAGE_BUILD_REUSED", unit_id=unit.unit_id,
                                      build_unit_id=build_unit_id, fingerprint=fingerprint,
                                      result_count=len(artifacts), gap_count=len(gaps), duration_ms=0)
                return receipt
    if shared_paths is None:
        _copy_source(unit, dispatch, workspace)
    else:
        ensure_declared_build_dir(workspace, recipe)
    projects: list[dict[str, Any]] = []
    go_settings = None
    if family == "go":
        typed = unit.job.config.typed_settings
        if not isinstance(typed, LanguageBuildSettings):
            raise ValueError("typed language-build settings are unavailable")
        go_settings = typed.go
        go_errors = go.validate_dispatch(dispatch, go_settings)
        if go_errors:
            raise ValueError("accepted Go dispatch is invalid: " + "; ".join(go_errors))
    rust_settings = None
    if family == "rust":
        typed = unit.job.config.typed_settings
        if not isinstance(typed, LanguageBuildSettings):
            raise ValueError("typed language-build settings are unavailable")
        rust_settings = typed.rust
        rust_errors = rust.validate_dispatch(dispatch, rust_settings)
        if rust_errors:
            raise ValueError("accepted Rust dispatch is invalid: " + "; ".join(rust_errors))
    node_dependency: dict[str, Any] = {}
    node_manager: str | None = None
    if family == "node":
        node_manager, node_dependency, node_gaps = node.dependency_identity(dispatch)
        node_gaps.extend(node.validate_lifecycle_scripts(
            workspace, str(recipe["source_dir"]),
            [*recipe["configure_commands"], *recipe["build_commands"]]))
        if node_gaps:
            return _node_gap_receipt(unit, dispatch, accepted, node_dependency, node_gaps)
    php_policy: dict[str, Any] = {}
    php_metadata: dict[str, Any] | None = None
    php_metadata_gaps: list[str] = []
    if family == "php":
        php_policy = php.composer_policy(unit.job.config.settings)
        php_errors = php.validate_php_dispatch(dispatch, policy=php_policy, workspace=workspace)
        if php_errors:
            raise ValueError("accepted PHP dispatch is invalid: " + "; ".join(php_errors))
        if dispatch.get("build_system") == "composer":
            php_metadata, php_metadata_gaps = php.composer_metadata(workspace, str(recipe["source_dir"]))
    if family == "dotnet":
        projects, topology_gaps, platform_gaps = dotnet.selected_project_topology(
            unit.job.run_root, dispatch)
        typed = unit.job.config.typed_settings
        if not isinstance(typed, LanguageBuildSettings):
            raise ValueError("typed language-build settings are unavailable")
        recipe_gaps = list(dotnet.validate_recipe(
            recipe, workspace, settings=typed.dotnet, operations=selected_target.get("operations", ())))
        if platform_gaps:
            return _platform_receipt(unit, dispatch, accepted,
                                     [*topology_gaps, *platform_gaps], projects)
        if recipe_gaps:
            return {**_platform_receipt(unit, dispatch, accepted,
                                        [*topology_gaps, *recipe_gaps], projects),
                    "terminal_status": "BLOCKED"}
    python_relationships: list[dict[str, Any]] = []
    python_metadata_gaps: list[str] = []
    if family == "python":
        projects, python_relationships, python_metadata_gaps = python.project_metadata(
            workspace, str(recipe["source_dir"]))
        recipe_gaps = python.validate_dispatch(dispatch, workspace)
        if recipe_gaps:
            return {"schema": RECEIPT_SCHEMA,
                    "fingerprint": _fingerprint(dispatch, accepted, unit.job.config.settings,
                                                releases=unit.job.review_policy.releases, build_outputs=_build_output_policy(unit)),
                    "source_fingerprint": unit.job.source_fingerprint,
                    "upstream_handoff_sha256": accepted["project_build_handoff_sha256"],
                    "build_unit_id": build_unit_id, "family": family, "root": dispatch["root"],
                    "build_system": dispatch.get("build_system"), "recipe_identity": dispatch["recipe_identity"],
                    "preparation_identity": dispatch.get("preparation_identity", dispatch.get("probe_identity")),
                    "image": image, "workspace": None,
                    "commands": [], "tool_invocations": [], "project_topology": projects,
                    "package_relationships": python_relationships, "artifacts": [],
                    "gaps": [*python_metadata_gaps, *recipe_gaps], "terminal_status": "BLOCKED",
                    "checkpoint_reused": False, "executor_identity": EXECUTOR_IDENTITY,
                    "capture_identity": python.CAPTURE_IDENTITY}
    file_api_query: str | None = None
    if (family == "native" and dispatch.get("build_system") == "cmake"
            and _build_output_policy(unit).discovery.cmake_file_api):
        # A stateless client query CMake answers on configure; it is a job-prepared input.
        file_api_query = write_cmake_file_api_query(workspace, str(recipe["build_dir"]))
    before = _snapshot(workspace, None)
    profile = BuildProfile(family, str(image["image_tag"]), str(image["image_id"]), str(image["user"]),
                           derived_from_image_id=derived_base_image_id(image))
    executor = executor_factory(unit, profile) if executor_factory else BuildContainerExecutor(
        profile, timeout_seconds=int(unit.job.config.settings["command_timeout_seconds"]),
        output_bytes=int(unit.job.config.settings["output_bytes"]),
        network="bridge" if family != "native" or bool(recipe.get("network_required")) else "none")
    executor.resolve()
    if (family == "node" and recipe.get("network_required")
            and not _node_recipe_restores_dependencies(recipe)):
        # A recipe that runs its own installer owns the workspace node_modules; linking the
        # read-only image tree there would make that installer fail with EROFS.
        prepare = getattr(executor, "prepare_node_dependencies", None)
        if not callable(prepare):
            raise RuntimeError("Node dependency-bearing builds require a dependency-view executor")
        prepare(workspace=workspace, source_dir=str(recipe["source_dir"]),
                dependency_root=node_dependency_root(recipe))
    protected = root / "protected-commands"
    protected.mkdir(parents=True, exist_ok=True)
    commands, gaps, node_rows = [], [], []
    package_relationships: list[dict[str, Any]] = []
    go_package_directories: dict[str, str] = {}
    cargo_metadata: dict[str, Any] | None = None
    provenance_gaps: list[str] = []
    captures: list[tuple[int, VerifiedCapture]] = []
    capture_root = root / "execution-capture"
    if capture_root.exists():
        shutil.rmtree(capture_root)
    operational_recipe = {**recipe, "build_system": dispatch.get("build_system")}
    started_at = datetime.now(timezone.utc).isoformat()
    started = time.monotonic()
    command_plan: list[tuple[str, Sequence[str]]] = []
    if family == "rust" and rust_settings is not None:
        command_plan.append(("metadata", rust.metadata_argv(recipe, rust_settings)))
    command_plan.extend(("configure", raw) for raw in recipe["configure_commands"])
    command_plan.extend(("build", raw) for raw in recipe["build_commands"])
    if family == "go":
        # The bounded package catalog runs under the same capture as every other go command.
        command_plan.append(("catalog", go.list_argv(
            [_normalized_argv(recipe, list(raw)) for raw in recipe["build_commands"]])))
    unit.job.events.write("LANGUAGE_BUILD_STARTED", unit_id=unit.unit_id, build_unit_id=build_unit_id,
                          family=family, recipe_identity=dispatch["recipe_identity"],
                          image_id=image["image_id"], command_count=len(command_plan))
    for ordinal, (role, raw) in enumerate(command_plan, 1):
        if role in {"metadata", "catalog"}:
            argv, cwd = tuple(raw), str(recipe["source_dir"])
        else:
            argv, cwd = _recipe_command(workspace, recipe, role, raw, dispatch.get("validation_unit", dispatch))
        if family == "go" and go_settings is not None:
            argv = go.build_argv(argv, go_settings)
        elif family == "dotnet":
            argv = _dotnet_argv(argv)
        elif family == "rust" and rust_settings is not None:
            argv = rust.build_argv(argv, rust_settings)
        elif family == "php":
            argv = php.policy_argv(argv, php_policy)
        environment = _probe_environment(operational_recipe)
        if shared_paths is not None:
            environment.update(_interface_environment(interfaces, environment))
        if family == "go":
            environment = go.environment(environment, workspace, str(recipe["source_dir"]))
        if family == "node":
            environment.update({"NPM_CONFIG_AUDIT": "false",
                                "NPM_CONFIG_FUND": "false",
                                "YARN_ENABLE_IMMUTABLE_INSTALLS": "false",
                                "COREPACK_ENABLE_DOWNLOAD_PROMPT": "0", "V": "1",
                                "MAKEFLAGS": "V=1", "npm_config_loglevel": "verbose"})
        elif family == "python":
            environment.update(python.environment(operational_recipe))
        elif family == "php":
            environment.update({"COMPOSER_NO_INTERACTION": "1",
                                "COMPOSER_PROCESS_TIMEOUT": str(unit.job.config.settings["command_timeout_seconds"])})
        command_before = (_snapshot(workspace, None)
                          if family == "node" else {})
        command_started = time.monotonic()
        capture_identity: dict[str, Any] | None = None
        capture_gaps: list[str] = []
        protected_argv, protected_environment = None, dict(environment)
        if family in _CAPTURED_FAMILIES:
            result, verified, capture_identity = _captured_command(
                unit, executor, argv, workspace=workspace, working_directory=cwd,
                environment=environment, capture_directory=capture_root / f"command-{ordinal:03d}",
                build_unit_id=build_unit_id, family=family,
                install_dir=shared_paths.install if shared_paths else None)
            captures.append((ordinal, verified))
            capture_gaps = [f"{_CAPTURE_GAP} {ordinal}: {gap}" for gap in verified.gaps]
            if not capture_identity["envp_captured"]:
                capture_gaps.append(f"{_CAPTURE_GAP} {ordinal}: envp capture is disabled")
            gaps.extend(capture_gaps)
            recorded_argv = [str(value) for value in verified.document.get("command", {}).get("argv", ())]
            if recorded_argv[:1] and recorded_argv[0].startswith("<redacted"):
                # The scan found a secret in the invocation (or failed closed); the protected
                # command artifact must not reintroduce what the capture removed.
                protected_argv = recorded_argv
                protected_environment = {key: "<redacted: secret scan disposition>" for key in environment}
        else:
            result = executor.execute(argv, workspace=workspace, working_directory=cwd,
                                      environment=environment,
                                      **({"install_dir": shared_paths.install} if shared_paths else {}))
        command_id = hashlib.sha256(canonical_json({"attempt": unit.job.attempt_id,
                                                    "unit": build_unit_id, "ordinal": ordinal,
                                                    "argv": list(argv)})).hexdigest()
        stdout, stderr = root / "logs" / f"{ordinal:03d}.stdout", root / "logs" / f"{ordinal:03d}.stderr"
        stdout.parent.mkdir(parents=True, exist_ok=True)
        stdout.write_bytes(result.stdout); stderr.write_bytes(result.stderr)
        exact = protected / f"{command_id[:24]}.json"
        protected_json(exact, {"schema": "appsec-review/protected-build-command/2",
            "argv": protected_argv if protected_argv is not None else list(result.argv),
            "working_directory": cwd, "environment": protected_environment,
            "access": "run-owned-protected"})
        try: exact.chmod(0o600)
        except OSError: pass
        failed = result.timed_out or result.exit_code != 0
        limit = int(unit.job.config.settings["output_bytes"])
        tail_limit = diagnostic_tail_bytes(unit.job.config.settings, family)
        stdout_identity = _stream_identity(unit.job.run_root, stdout, result, "stdout", limit,
                                           tail_limit=tail_limit)
        stderr_identity = _stream_identity(unit.job.run_root, stderr, result, "stderr", limit,
                                           tail_limit=tail_limit)
        commands.append({"command_id": command_id, "attempt_identity": unit.job.attempt_id,
            "ordinal": ordinal, "tool": Path(argv[0]).name,
            "tool_kind": (php.invocation_kind(Path(argv[0]).name, argv) if family == "php" else
                          "package-catalog" if role == "catalog" else
                          _TOOL_KINDS.get(Path(argv[0]).name, "build-driver")),
            "argv_sha256": hashlib.sha256(canonical_json(list(result.argv))).hexdigest(),
            "working_directory": cwd,
            "environment_facts": {key: "set" for key in sorted(environment)
                                  if not _SECRET_KEY.search(key)},
            "started_at": datetime.now(timezone.utc).isoformat(), "duration_ms": int((time.monotonic()-command_started)*1000),
            "exit_code": result.exit_code, "timed_out": result.timed_out,
            "stdout": stdout_identity, "stderr": stderr_identity,
            "protected_argv": {"path": exact.relative_to(unit.job.run_root).as_posix(), "sha256": file_sha256(exact)},
            "image_id": image["image_id"], "build_unit_id": build_unit_id,
            "role": role,
            "cleanup_complete": getattr(result, "cleanup_complete", False),
            "module": (argv[2] if len(argv) > 2 and argv[1] == "-m" else None)})
        if capture_identity is not None:
            commands[-1]["execution_capture"] = capture_identity
        if role == "catalog":
            if failed:
                gaps.append("go package relationship catalog was unavailable")
            else:
                try:
                    if stdout_identity["truncated"]:
                        raise ValueError("truncated")
                    package_relationships, go_package_directories = go.parse_package_catalog(result.stdout)
                except (ValueError, UnicodeDecodeError):
                    gaps.append("go package relationship catalog was truncated, redacted, or not parseable")
        elif family == "node":
            command_after = _snapshot(workspace, None)
            observed, observed_gaps = node.invocation_rows(
                workspace, str(recipe["source_dir"]), result.argv, success=not failed,
                before=command_before, after=command_after,
                diagnostic_streams=(result.stdout, result.stderr))
            node_rows.extend(observed)
            gaps.extend(observed_gaps)
        elif family == "rust":
            if role == "metadata" and not failed:
                try:
                    cargo_metadata = rust.parse_metadata(result.stdout)
                except (ValueError, UnicodeDecodeError):
                    gaps.append("Cargo metadata output was truncated, redacted, or not parseable")
        unit.job.events.write("BUILD_COMMAND_COMPLETED", unit_id=unit.unit_id, build_unit_id=build_unit_id,
            command_id=command_id, tool=Path(argv[0]).name, disposition="FAILED" if failed else "SUCCEEDED",
            result_count=0, gap_count=(1 if failed else 0) + len(capture_gaps),
            truncated=stdout_identity["truncated"] or stderr_identity["truncated"],
            duration_ms=commands[-1]["duration_ms"])
        if failed:
            if role != "catalog":
                gaps.append(f"build command {ordinal} {'timed out' if result.timed_out else f'exited {result.exit_code}'}")
            break
    if source_fingerprint(unit.job.target_root or Path()) != unit.job.source_fingerprint:
        raise FrameworkIntegrityError("target changed during generic language-build execution")
    bookkeeping = BookkeepingExclusions()
    dispositions = BuildOutputDispositions(_build_output_policy(unit), family=family, bookkeeping=bookkeeping)
    classify_started = time.monotonic()
    descriptor = CAPTURE_DESCRIPTORS.get(family)
    reconciled = None
    native_metadata_gaps: list[str] = []
    native_classification: native_outputs.NativeClassification | None = None
    with operation_phase("build.output_classify"):
        if family == "native" and descriptor is not None:
            reconciled = reconcile_captured_build(captures, workspace, str(recipe["source_dir"]), descriptor)
            native_metadata_gaps = _apply_native_link_metadata(
                reconciled.rows, workspace, str(recipe["source_dir"]), str(recipe["build_dir"]))
            native_classification = native_outputs.register(
                dispositions, workspace, build_dir=str(recipe["build_dir"]), source_dir=str(recipe["source_dir"]),
                build_system=dispatch.get("build_system"), preexisting_files=before,
                captures=(list(capture.events()) for _ordinal, capture in captures), rows=reconciled.rows,
                capture_complete=not any(gap.startswith(_CAPTURE_GAP) for gap in gaps) and not reconciled.gaps,
                file_api_query=file_api_query)
        if family == "php":
            artifacts, catalog_gaps = php.catalog(unit.job.run_root, workspace, before,
                None, build_unit_id,
                str(dispatch.get("build_system", "composer")), dispositions=dispositions)
        elif family == "node":
            artifacts, catalog_gaps = node.catalog(
                unit.job.run_root, workspace, before,
                None, build_unit_id,
                package_facts=[fact for row in node_rows if row.get("origin") == "accepted-recipe"
                               for fact in row.get("package_integrity", ())],
                dispositions=dispositions)
        else:
            artifacts, catalog_gaps = _catalog(unit.job.run_root, workspace, before,
                                               None, build_unit_id,
                                               family, bookkeeping, dispositions=dispositions,
                                               tagged_outputs=(native_classification.tagged_outputs
                                                               if native_classification is not None else None))
        delivery_gaps = [gap for gap in catalog_gaps if "delivery_fact_unavailable" in gap]
        if unit.job.config.job_id == "job_project_build":
            # Project build proves execution. Delivery classification is consumed by the
            # language/artifact catalog, not a refusal to accept a captured compiler result.
            catalog_gaps = [gap for gap in catalog_gaps if gap not in delivery_gaps]
        gaps.extend([*python_metadata_gaps, *php_metadata_gaps, *catalog_gaps])
        if native_classification is not None:
            gaps.extend([*native_outputs.gaps(dispositions), *native_classification.gaps])
    output_counts = {**dispositions.summary(),
                     "target_rows": sum(1 for item in artifacts if item.get("analysis_lane") == "target")}
    unit.job.events.write("BUILD_OUTPUT_CLASSIFIED", unit_id=unit.unit_id, build_unit_id=build_unit_id,
                          **output_counts, duration_ms=int((time.monotonic() - classify_started) * 1000))
    # The unit's own build compiled its native_components under this same capture.
    native_database, native_gaps = native_components.publish(
        root, unit.job.run_root, dispatch=dispatch, workspace=workspace, captures=captures)
    gaps.extend(native_gaps)
    native_rows = native_components.invocation_rows(
        captures, family=family, source_dir=str(recipe["source_dir"])) if native_database else []
    build_metadata: list[dict[str, Any]] = []
    go_target_failure = False
    if family == "go":
        # Build facts are read by the bounded in-repository parser; no produced file is executed
        # or handed to a toolchain command.
        admission = go.admit_build_outputs(unit.job.run_root, artifacts, selected_target, recipe)
        go_target_failure = admission["terminal_status"] == "FAILED"
        artifacts, build_metadata = admission["artifacts"], admission["build_metadata"]
        gaps.extend(admission["gaps"])
    package_members: list[dict[str, Any]] = []
    if family == "python":
        for artifact in artifacts:
            if artifact["kind"] not in {"wheel", "source-distribution"}:
                continue
            rows, archive_gaps = python.package_contents(unit.job.run_root / artifact["path"], workspace)
            package_members.extend(rows)
            gaps.extend(archive_gaps)
    if descriptor is not None:
        if reconciled is None:
            reconciled = reconcile_captured_build(
                captures, workspace, str(recipe["source_dir"]), descriptor)
        compile_rows = list(reconciled.rows)
        capture_facts = dict(reconciled.facts)
        provenance_gaps = list(reconciled.gaps)
        gaps.extend(provenance_gaps)
        link_rows = []
        normalized_links = _normalized_links(
            captured_link_rows(compile_rows, descriptor), str(recipe["build_dir"]))
        kinds = {str(row.get("tool_kind")) for row in compile_rows}
        capture_facts["observed_tool_kinds"] = sorted(kinds)
        required_execution = descriptor.required_execution or (lambda row: True)
        if descriptor.required_tool_kind and not any(
                row.get("tool_kind") == descriptor.required_tool_kind and required_execution(row)
                for row in compile_rows):
            gap = str(descriptor.missing_tool_gap)
            gaps.append(gap)
            provenance_gaps.append(gap)

        if family == "native":
            # Build-system metadata is exact-match enrichment, never execution authority; it was
            # applied to these rows before output classification.
            gaps.extend(native_metadata_gaps)
            normalized_links = _normalized_links(
                captured_link_rows(compile_rows, descriptor), str(recipe["build_dir"]))
        elif family == "rust":
            # When evidence was lost, expected optional link stages remain explicitly unknown.
            if (any(gap.startswith(_CAPTURE_GAP) for gap in gaps) or provenance_gaps) and \
                    rust_settings is not None and rust_settings.capture_linker:
                gaps.extend(
                    f"Rust {expected} execution could not be established from an incomplete capture"
                    for expected in ("linker-driver", "archiver") if expected not in kinds)
            if cargo_metadata is None:
                gaps.append("Cargo metadata was unavailable")
    elif family == "go":
        compile_rows, capture_facts, provenance_gaps = go.capture_invocations(
            captures, workspace, go_package_directories)
        link_rows, normalized_links = [], []
        capture_facts["observed_tool_kinds"] = sorted({str(row.get("tool_kind")) for row in compile_rows})
        # cmd/go also starts each tool with `-V=full` to fingerprint it; only an invocation
        # that names a package or an output is a compilation or a link.
        if not any(row["tool"] == "compile" and "-p" in row["argv"] for row in compile_rows):
            provenance_gaps.append("Go compiler execution was not observed in the standardized capture")
        # A cataloged executable was linked by something; a capture that saw no linker cannot
        # account for it.
        if (not any(row["tool"] == "link" and "-o" in row["argv"] for row in compile_rows) and
                 any(item.get("kind") == "executable" for item in artifacts)):
            provenance_gaps.append("Go linker execution was not observed for a cataloged executable")
        gaps.extend(provenance_gaps)
    elif family == "node":
        compile_rows, link_rows, normalized_links = node_rows, [], []
        if not compile_rows:
            gaps.append("Node build did not expose compiler, transpiler, generator, bundler, or package invocations")
    elif family == "python":
        streams = [stream for command in commands for stream in (
            (unit.job.run_root / command["stdout"]["path"]).read_bytes(),
            (unit.job.run_root / command["stderr"]["path"]).read_bytes())]
        compile_rows = [*python.tool_invocations(commands, streams, workspace, projects), *native_rows]
        link_rows, normalized_links = [], []
        if not compile_rows:
            gaps.append("Python package build did not expose a package-builder or compiler invocation")
    elif family == "php":
        autoload_retained = any(item.get("kind") == "generated-autoload" for item in artifacts)
        compile_rows = []
        for command in commands:
            executed = php.policy_argv(_normalized_argv(recipe, list(command_plan[command["ordinal"] - 1][1])),
                                       php_policy)
            kind = command["tool_kind"]
            if (kind == "dependency-installer" and command["exit_code"] == 0 and autoload_retained and
                    php.generates_autoloader(executed)):
                # Composer install/update dump the autoloader; the retained vendor/composer
                # autoload files are the evidence that this invocation generated it.
                kind = "autoload-generator"
            compile_rows.append({"ordinal": command["ordinal"], "tool": command["tool"],
                                 "tool_kind": kind, "directory": command["working_directory"],
                                 "argv_sha256": command["argv_sha256"], "inputs": [], "outputs": [],
                                 "mapping": "top-level-protected-command", "mapping_confidence": 1.0})
        compile_rows.extend(native_rows)
        link_rows, normalized_links = [], []
        if not any(row["tool_kind"] in {"autoload-generator", "package-builder", "code-generator",
                                        "compiler-driver", "linker", "archiver"} for row in compile_rows):
            gaps.append("PHP build exposed no autoload, package, code-generation, or native-tool invocation")
    _attribute_captured_rows(compile_rows, commands)
    # Every build tree is container-owned, including output directories created after the host
    # prepared the workspace. Keep orchestrator metadata beside the workspace so the host UID
    # never needs write access to a directory owned by the isolated build UID.
    link_database = root / "link-commands.json"
    atomic_json(link_database, normalized_links)
    compile_protected = root / "protected-commands" / f"compile-database-{unit.job.attempt_id}.json"
    protected_json(compile_protected, {"schema": "appsec-review/protected-compile-commands/1",
                                   "rows": [*compile_rows, *link_rows]})
    try: compile_protected.chmod(0o600)
    except OSError: pass
    sanitized_compile = [{key: value for key, value in row.items() if key != "argv"} |
                         {"argv_sha256": (hashlib.sha256(canonical_json(row["argv"])).hexdigest()
                                          if "argv" in row else row["argv_sha256"])}
                         for row in [*compile_rows, *link_rows]]
    workspace_manifest_path = root / "workspace-manifest.json"
    workspace_files = _snapshot(workspace, None)
    atomic_json(workspace_manifest_path, {"schema": "appsec-review/build-workspace-manifest/1",
                "build_unit_id": build_unit_id, "files": workspace_files})
    output_gaps = []
    if unit.job.config.job_id == "job_project_build":
        from appsec_review.jobs.job_project_build.job import _validate_expected_outputs
        output_gaps = _validate_expected_outputs(workspace, recipe)
        gaps.extend(output_gaps)
    status = "FAILED" if go_target_failure or output_gaps or any("build command" in gap for gap in gaps) else "SUCCEEDED"
    if status == "FAILED":
        # A failed command may leave plausible-looking partial outputs behind. Preserve the
        # command, capture, and workspace evidence for diagnosis, but do not publish those files
        # as accepted build artifacts for downstream analysis.
        artifacts = []
        build_metadata = []
        package_members = []
    for item in artifacts:
        require_artifact_kind(str(item.get("kind")))
    capture_complete = not any(gap.startswith(_CAPTURE_GAP) for gap in gaps) and not (
        family in _CAPTURED_FAMILIES and provenance_gaps)
    receipt = {"schema": RECEIPT_SCHEMA, "fingerprint": fingerprint, "source_fingerprint": unit.job.source_fingerprint,
        "topology_refinement": dispatch["topology_refinement"],
        "upstream_handoff_sha256": input_handoff_sha256 or accepted["project_build_handoff_sha256"],
        "build_unit_id": build_unit_id,
        "family": family, "root": dispatch["root"], "build_system": dispatch.get("recipe", {}).get("build_system", dispatch.get("build_system")),
        "recipe": recipe, "recipe_identity": dispatch["recipe_identity"],
        "preparation_identity": dispatch.get("preparation_identity"),
        "image": image, "workspace": workspace.relative_to(unit.job.run_root).as_posix(),
        "commands": commands, "tool_invocations": sanitized_compile,
        "project_topology": projects,
        "dependency_identity": node_dependency if family == "node" else None,
        "protected_compile_commands": {"path": compile_protected.relative_to(unit.job.run_root).as_posix(),
                                       "sha256": file_sha256(compile_protected)},
        "link_database": {"path": link_database.relative_to(unit.job.run_root).as_posix(),
                          "sha256": file_sha256(link_database), "relationship_count": len(normalized_links)},
        "workspace_manifest": {"path": workspace_manifest_path.relative_to(unit.job.run_root).as_posix(),
                               "sha256": file_sha256(workspace_manifest_path)},
        "artifacts": artifacts,
        "excluded_bookkeeping": bookkeeping.document(),
        "build_output_dispositions": dispositions.document(),
        "delivery_gaps": delivery_gaps,
        "gaps": list(dict.fromkeys(gaps)), "terminal_status": status,
        # The build's own result; the compile database and workspace manifest above are bound.
        # Provenance and enforcement gaps appended below never change it (jobs/build_outcome.py).
        "build_outcome": build_outcome_from_status(status),
        "checkpoint_reused": False, "started_at": started_at,
        "completed_at": datetime.now(timezone.utc).isoformat(), "duration_ms": int((time.monotonic()-started)*1000),
        "executor_identity": EXECUTOR_IDENTITY, "capture_identity": CAPTURE_IDENTITIES[family]}
    if file_api_query is not None:
        receipt["prepared_inputs"] = [{"path": file_api_query, "sha256": before.get(file_api_query),
                                       "purpose": "cmake-file-api-query"}]
    if family == "go":
        receipt["module_metadata"] = go.module_metadata(workspace, str(recipe["source_dir"]))
        receipt["package_relationships"] = package_relationships
        receipt["build_metadata"] = build_metadata
        receipt["capture_provenance"] = {
            "schema": "appsec-review/go-capture-provenance/1", "complete": capture_complete,
            "command_count": len(captures), **capture_facts}
    if family == "rust":
        receipt["cargo_metadata"] = cargo_metadata or {
            "schema": "appsec-review/rust-cargo-metadata/1", "packages": [], "relationships": []}
        receipt["package_relationships"] = list(receipt["cargo_metadata"].get("relationships", ()))
    if descriptor is not None:
        receipt["capture_provenance"] = {
            "schema": descriptor.provenance_schema, "complete": capture_complete,
            "command_count": len(captures), **capture_facts}
    if family == "dotnet":
        receipt["capture_provenance"] = {
            "schema": "appsec-review/dotnet-capture-provenance/1", "complete": capture_complete,
            "command_count": len(captures), **capture_facts}
    if family == "python":
        receipt["package_relationships"] = python_relationships
        receipt["package_members"] = package_members
    if native_database is not None:
        receipt["native_components"] = list(native_database["native_components"])
        receipt["native_compile_database"] = {
            key: native_database[key] for key in ("path", "sha256", "entry_count", "family")}
        receipt["declared_compile_database"] = native_database.get("declared_compile_database")
    if family == "native":
        from appsec_review.container_runtime.compiler_profiles import (
            CompilerProfileError, CompilerProfileCleanupError, SET_SCHEMA,
        )
        from appsec_review.jobs.job_project_build.enforcement import captured_enforcement
        from appsec_review.jobs.build_topology_artifacts import load_refinement
        try:
            profiles = executor.compiler_profiles(scratch=root)
        except CompilerProfileCleanupError:
            raise
        except CompilerProfileError as error:
            profiles = {"schema": SET_SCHEMA, "images": {}}
            receipt["compiler_profile_gap"] = str(error)
        refinement = load_refinement(unit.job.run_root, dispatch["topology_refinement"])
        proof, target_gaps = captured_enforcement(
            captures=captures, dispatch=dispatch, bound=selected_target,
            profiles=profiles, policy=refinement["policy"], run_root=unit.job.run_root,
            artifacts=receipt["artifacts"])
        status = apply_target_enforcement(receipt, unit_id=unit.unit_id, proof=proof, target_gaps=target_gaps)
        capture_complete = capture_complete and proof["status"] == "proven"
    if family == "php":
        receipt["composer"] = php_metadata
        receipt["composer_policy"] = php_policy
        receipt["package_relationships"] = list((php_metadata or {}).get("relationships", ()))
    # A capture that lost evidence, or tool provenance it could not establish, is never
    # checkpointed: the next run must capture again.
    if shared_paths is None and status == "SUCCEEDED" and capture_complete and reusable:
        cache.parent.mkdir(parents=True, exist_ok=True)
        with FileLock(cache.parent / "build.lock"):
            atomic_json(cache, {"schema": "appsec-review/language-build-checkpoint/1", "fingerprint": fingerprint,
                                "terminal_status": status, "workspace": str(workspace), "receipt": receipt})
    unit.job.events.write("LANGUAGE_BUILD_COMPLETED", unit_id=unit.unit_id, build_unit_id=build_unit_id,
                          disposition=status, result_count=len(artifacts), gap_count=len(receipt["gaps"]),
                          command_count=len(commands), link_relationship_count=len(normalized_links),
                          checkpoint_reused=False, **output_counts, duration_ms=receipt["duration_ms"])
    return receipt


def apply_target_enforcement(receipt: dict[str, Any], *, unit_id: str, proof: Mapping[str, Any],
                             target_gaps: Sequence[Mapping[str, Any]]) -> str:
    """Record the native target proof on an executed receipt; the receipt's status after it.

    Text gaps become ``producer-gap/1`` records classified by their producer (provenance gaps are
    ``provenance_unavailable``). An unproven target flips a ``SUCCEEDED`` receipt to
    ``COMPLETED_WITH_GAPS`` and moves its artifacts to ``rejected_artifacts``; ``build_outcome``
    is untouched, because the build completed and only its provenance is incomplete.
    """
    receipt["enforcement"] = [proof]
    receipt["gaps"] = [*scoped_gaps(receipt["gaps"], unit_id, str(receipt["build_unit_id"])), *target_gaps]
    if target_gaps and receipt["terminal_status"] == "SUCCEEDED":
        receipt["terminal_status"] = "COMPLETED_WITH_GAPS"
    if target_gaps:
        receipt["rejected_artifacts"], receipt["artifacts"] = receipt["artifacts"], []
    return str(receipt["terminal_status"])


def _validate_config(context, _result) -> None:
    if tuple(context.config.steps) != ("iterations", "load", "execute", "acceptance"):
        raise ValueError("language-build topology does not match central configuration")
    expected = {"iterations": ("dispatch",),
                "load": ("native", "go", "dotnet", "node", "python", "rust", "php", "java", "wasm"),
                "execute": ("native", "go", "dotnet", "node", "python", "rust", "php", "java", "wasm"),
                "acceptance": ("publish_handoff",)}
    for step, tasks in expected.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"language-build task order mismatch: {step}")
    for key in ("command_timeout_seconds", "output_bytes"):
        if type(context.config.settings.get(key)) is not int or context.config.settings[key] < 1:
            raise ValueError(f"language-build bound is invalid: {key}")
    if context.config.build_capture is None:
        raise ValueError("language-build execution capture configuration is unavailable")
    dotnet_settings = context.config.settings.get("dotnet")
    expected_dotnet = {"require_locked_restore", "capture_msbuild_diagnostics", "generated_sources",
                       "allow_publish", "allow_pack", "allow_aot"}
    if (not isinstance(dotnet_settings, Mapping) or set(dotnet_settings) != expected_dotnet or
            any(type(dotnet_settings[key]) is not bool for key in expected_dotnet)):
        raise ValueError("language-build dotnet settings are invalid")
    go_settings = context.config.settings.get("go")
    typed = context.config.typed_settings
    if (not isinstance(typed, LanguageBuildSettings) or not isinstance(go_settings, Mapping) or set(go_settings) != {
            "offline", "package_catalog", "inspect_build_id", "diagnostic_tail_bytes"} or
            any(type(go_settings.get(key)) is not bool for key in
                ("offline", "package_catalog", "inspect_build_id")) or
            go_settings.get("offline") is not False or
            any(go_settings.get(key) is not True for key in ("package_catalog", "inspect_build_id")) or
            type(go_settings.get("diagnostic_tail_bytes")) is not int or
            not 1 <= go_settings["diagnostic_tail_bytes"] <= 1024 * 1024):
        raise ValueError("language-build Go settings are invalid")
    rust_value = context.config.settings.get("rust")
    if (not isinstance(typed, LanguageBuildSettings) or not isinstance(rust_value, Mapping) or
            set(rust_value) - {"toolchain", "target", "profile", "features", "locked", "offline",
                               "capture_linker", "diagnostic_tail_bytes"} or
            any(type(rust_value.get(key)) is not bool for key in ("locked", "offline", "capture_linker"))):
        raise ValueError("language-build Rust settings are invalid")
    node_settings = context.config.settings.get("node")
    if (not isinstance(typed, LanguageBuildSettings) or not isinstance(node_settings, Mapping) or set(node_settings) != {
            "package_managers", "require_lockfile", "network", "lifecycle_scripts",
            "capture_source_maps", "diagnostic_tail_bytes"} or
            node_settings.get("package_managers") != ["npm", "pnpm", "yarn"] or
            node_settings.get("require_lockfile") is not False or
            node_settings.get("network") != "allowed" or
            node_settings.get("lifecycle_scripts") != "sandboxed" or
            node_settings.get("capture_source_maps") is not True or
            type(node_settings.get("diagnostic_tail_bytes")) is not int or
            node_settings["diagnostic_tail_bytes"] < 1):
        raise ValueError("language-build Node settings are invalid")
    python_settings = context.config.settings.get("python")
    if (not isinstance(python_settings, Mapping) or set(python_settings) != {
            "frontend", "require_locked_dependencies", "offline", "capture_native_tools",
            "diagnostic_tail_bytes"} or python_settings.get("frontend") not in {"build", "pip", "setuptools"} or
            python_settings.get("require_locked_dependencies") is not False or
            python_settings.get("offline") is not False or python_settings.get("capture_native_tools") is not True or
            type(python_settings.get("diagnostic_tail_bytes")) is not int or
            python_settings["diagnostic_tail_bytes"] < 1):
        raise ValueError("language-build Python settings are invalid")
    jvm.validate_jvm_settings(context.config.settings)
    from . import wasm
    wasm_settings = context.config.settings.get("wasm")
    if not isinstance(wasm_settings, Mapping) or set(wasm_settings) != {"producers"}:
        raise ValueError("language-build WASM settings are invalid")
    wasm._producer_rules(wasm_settings)


def _finalize_jvm_receipts(unit: UnitContext, receipts: list[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    observed: dict[tuple[str, str], IndexIdentity] = {}
    stale = set()
    for receipt in receipts:
        raw = receipt.get("retrieval_index")
        if raw is None:
            continue
        identity = IndexIdentity(**{**raw["identity"], "gaps": tuple(raw["identity"].get("gaps", ()))})
        if (receipt.get("family") != "java" or identity.name != "build"
                or identity.shard_id != "jvm-" + str(receipt["build_unit_id"])
                or identity.producer.get("job") != "job_language_build"
                or identity.producer.get("family") != "java"):
            raise ValueError("JVM build index identity does not match its receipt")
        key = (identity.name, identity.shard_id)
        if key in observed and observed[key] != identity:
            raise ValueError("conflicting JVM build index identities")
        observed[key] = identity
        if identity.fingerprint != jvm._index_fingerprint(unit, receipt):
            stale.add(str(receipt["build_unit_id"]))
    if not stale:
        return receipts
    # Validate execution evidence before replacing its index projection. This diagnostic
    # manifest is never linked as an accepted ancestor of the final manifest.
    digest = hashlib.sha256(canonical_json([asdict(value) for _, value in sorted(observed.items())])).hexdigest()
    path = unit.unit_root / f"language-build-jvm-observed-{unit.job.attempt_id}-{digest}.json"
    write_manifest(path, run_id=unit.job.run_id, target_snapshot=unit.job.source_fingerprint,
                   target_root=unit.job.target_root or Path(), indexes=observed.values())
    load_verified_manifest(unit.job.run_root, path, file_sha256(path))
    return [{**receipt, "retrieval_index": jvm._index(unit, receipt)}
            if str(receipt["build_unit_id"]) in stale else receipt for receipt in receipts]


def _engine_receipt(unit: UnitContext, receipt: Mapping[str, Any]) -> dict[str, Any]:
    """An engine receipt from project build, with a Windows script's products bound to a manifest here."""
    if not is_windows_script_receipt(receipt) or receipt.get("terminal_status") != "SUCCEEDED":
        return dict(receipt)
    destination = unit.job.output_dir(
        BUILD_WORKSPACES, instance=sanitize_instance_slug(str(receipt["build_unit_id"])))
    return bind_workspace(unit.job.run_root, receipt, destination / WINDOWS_SCRIPT)


def _publish_build_index(unit: UnitContext, receipts: list[Mapping[str, Any]]) -> dict[str, Any]:
    receipts = _finalize_jvm_receipts(unit, receipts)
    prior_path, prior_sha = resolve_context_manifest(unit.job)
    verified = {}
    prior, _ = load_verified_manifest(unit.job.run_root, prior_path, prior_sha, verified=verified)
    specialized = {
        ("build", raw["identity"]["shard_id"]): IndexIdentity(
            **{**raw["identity"], "gaps": tuple(raw["identity"].get("gaps", ()))})
        for receipt in receipts if (raw := receipt.get("retrieval_index")) is not None}
    producer = [{"build_unit_id": receipt.get("build_unit_id"), "fingerprint": receipt.get("fingerprint"),
                 "status": receipt.get("terminal_status")} for receipt in receipts]
    fingerprint = index_fingerprint(name="build", target_snapshot=unit.job.source_fingerprint,
        producer_artifacts=producer, tool_identity={"executor": EXECUTOR_IDENTITY},
        parser_identity="language-build-command-artifact/1", normalizer_identity="sanitized-build-evidence/1",
        mapping_identity="workspace-artifact/1", upstream_manifests=(prior_sha,))
    path = unit.job.open_sqlite_output(
        BUILD_ACTIONS,
        f"language-build-{unit.job.attempt_id}-{fingerprint}.sqlite",
    )
    builder = IndexBuilder(path, name="build", fingerprint=fingerprint,
                           target_snapshot=unit.job.source_fingerprint, shard_id="language-build")
    for receipt in receipts:
        build_unit_id = str(receipt.get("build_unit_id"))
        package_ids: dict[str, str] = {}
        metadata = receipt.get("cargo_metadata")
        if isinstance(metadata, Mapping):
            for package in metadata.get("packages", ()):
                if not isinstance(package, Mapping) or not isinstance(package.get("id"), str):
                    continue
                package_identity = LogicalIdentity.derive(EntityKind.PROJECT, unit.job.source_fingerprint,
                    {"build_unit_id": build_unit_id, "cargo_package_id": package["id"]})
                package_ids[package["id"]] = package_identity.value
                builder.add_entity(EntityRecord(package_identity, package["id"], str(package.get("name", "")),
                    f"Cargo package {package.get('name', '')} {package.get('version', '')}",
                    {key: package.get(key) for key in ("name", "version", "features", "targets")}))
            for relation in metadata.get("relationships", ()):
                if not isinstance(relation, Mapping):
                    continue
                source_id, target_id = package_ids.get(str(relation.get("from"))), package_ids.get(str(relation.get("to")))
                if source_id and target_id:
                    builder.add_relation(RelationRecord(RelationKind.DEPENDS_ON, source_id, target_id,
                                                        True, 1.0, payload={"source": "cargo-resolve"}))
        for command in receipt.get("commands", ()):
            identity = LogicalIdentity.derive(EntityKind.BUILD_ACTION, unit.job.source_fingerprint,
                {"build_unit_id": build_unit_id, "command_id": command.get("command_id")})
            streams = {name: {key: stream.get(key) for key in
                       ("sha256", "captured_bytes", "total_bytes", "capture_limit_bytes", "truncated")}
                       for name in ("stdout", "stderr") if isinstance((stream := command.get(name)), Mapping)}
            payload = {key: command.get(key) for key in
                       ("command_id", "ordinal", "tool", "tool_kind", "argv_sha256", "working_directory",
                        "environment_facts", "exit_code", "timed_out", "duration_ms", "image_id")}
            payload["streams"] = streams
            capture = command.get("execution_capture")
            if isinstance(capture, Mapping):
                payload["execution_capture"] = {
                    "sha256": capture.get("sha256"), "complete": capture.get("complete"),
                    "events_sha256": capture.get("events", {}).get("sha256"),
                    "secret_findings_sha256": capture.get("secret_findings", {}).get("sha256"),
                    "secret_finding_count": capture.get("secret_findings", {}).get("count")}
            builder.add_entity(EntityRecord(identity, str(command.get("command_id")),
                f"{command.get('tool', 'build')} command", f"{command.get('tool_kind', 'build-driver')} "
                f"{command.get('exit_code')} {command.get('argv_sha256')}", payload))
        for artifact in receipt.get("artifacts", ()):
            kind = EntityKind.LIBRARY if "library" in str(artifact.get("kind")) else (
                EntityKind.EXECUTABLE if artifact.get("kind") in {"executable", "managed-assembly", "native-output"}
                else EntityKind.EVIDENCE_ARTIFACT)
            identity = LogicalIdentity.derive(kind, unit.job.source_fingerprint,
                {"build_unit_id": build_unit_id, "path": artifact.get("workspace_path"),
                 "sha256": artifact.get("sha256")})
            builder.add_entity(EntityRecord(identity, str(artifact.get("workspace_path")),
                str(artifact.get("workspace_path")), f"{artifact.get('kind')} {artifact.get('workspace_path')}",
                {key: artifact.get(key) for key in ("workspace_path", "sha256", "size_bytes", "kind",
                                                     "mapping", "mapping_confidence", "build_unit_id",
                                                     *SCOPE_FIELDS)}))
    gaps = [gap_text(gap) for receipt in receipts for gap in receipt.get("gaps", ())]
    builder.add_coverage("language-build", "partial" if gaps else "complete", gaps[0] if gaps else None)
    sha = builder.build()
    identity = IndexIdentity("build", "appsec-review/retrieval-index/2", sha, fingerprint,
                             path.relative_to(unit.job.run_root).as_posix(),
                             {"job": "job_language_build", "unit": unit.unit_id}, tuple(gaps), "language-build")
    indexes = [IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))}) for raw in prior["indexes"]]
    indexes = [value for value in indexes if (value.name, value.shard_id) not in specialized
               and not (value.name == "build" and value.shard_id == "language-build")]
    indexes.extend(specialized.values())
    indexes.append(identity)
    manifest = unit.unit_root / f"language-build-{unit.job.attempt_id}.json"
    write_manifest(manifest, run_id=unit.job.run_id, target_snapshot=unit.job.source_fingerprint,
                   target_root=unit.job.target_root or Path(), indexes=indexes,
                   upstream_manifests=({"path": prior_path.relative_to(unit.job.run_root).as_posix(),
                                        "sha256": prior_sha},))
    manifest_sha = file_sha256(manifest)
    load_verified_manifest(unit.job.run_root, manifest, manifest_sha, verified=verified)
    return {"path": manifest.relative_to(unit.job.run_root).as_posix(), "sha256": manifest_sha}


def _control_dispositions(
    decisions: Sequence[Mapping[str, Any]],
    receipts_by_unit: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Map applicability decisions to schema-valid control-layer ``ProducerStatus`` dispositions."""
    partial_reasons = {
        "EVIDENCE_INCOMPLETE",
        "ARTIFACT_VALIDATION_FAILED",
        "INVENTORY_UNAVAILABLE",
        "CAPABILITY_UNSUPPORTED",
    }
    failure_statuses = {
        "FAILED", "BLOCKED", "TIMED_OUT", "TIMEOUT", "OOM_KILLED", "UNAVAILABLE",
        "COMPLETED_WITH_GAPS", "PARTIAL", "DEGRADED",
    }
    mapped: list[dict[str, Any]] = []
    for decision in decisions:
        if not isinstance(decision, Mapping):
            continue
        raw = decision.get("disposition")
        scope_id = decision.get("project_id") or decision.get("scope_id")
        reason_code = decision.get("reason_code")
        feature = decision.get("feature")
        if raw in {"SUCCEEDED", "SKIPPED_NA", "SKIPPED_POLICY", "NOT_APPLICABLE"}:
            status = str(raw)
        elif raw == "GAP":
            receipt = receipts_by_unit.get(str(scope_id)) if isinstance(scope_id, str) else None
            receipt_status = receipt.get("terminal_status") if isinstance(receipt, Mapping) else None
            if reason_code in partial_reasons:
                status = "COMPLETED_WITH_GAPS"
            elif isinstance(receipt_status, str) and receipt_status in failure_statuses:
                status = receipt_status
            else:
                status = "COMPLETED_WITH_GAPS" if reason_code is not None else "FAILED"
        elif isinstance(raw, str) and raw:
            status = raw
        else:
            continue
        entry: dict[str, Any] = {"terminal_status": status}
        if isinstance(scope_id, str) and scope_id.strip():
            entry["scope_id"] = scope_id
        if isinstance(feature, str) and feature and isinstance(reason_code, str) and reason_code:
            entry["reason"] = f"{feature}: {reason_code}"
        mapped.append(entry)
    return mapped


def iteration_controller(unit: UnitContext):
    dispatches, accepted = _dispatches(unit)
    if accepted.get("execution_mode") != "iterative":
        raise ValueError("legacy probe/rebuild dispatches require replanning")
    from appsec_review.jobs.build_iterations import selected_revisions
    graph, dispatches, overrides = selected_revisions(unit.job.run_root, accepted, dispatches)
    selected, skipped = [], []
    failed_probes = {item["build_unit_id"]: item for item in accepted.get("probe_receipts", ())
                     if item.get("terminal_status") not in _PROBE_NOT_NEEDED}
    for family in accepted.get("images", {}).values():
        for preparation in family.get("entries", ()):
            if preparation.get("terminal_status") != "SUCCEEDED":
                probe = failed_probes.get(preparation["action"]["build_unit_id"], {})
                skipped.append(upstream_build_failure_receipt({
                    **preparation["action"], "terminal_status": preparation["terminal_status"],
                    "gaps": _receipt_gaps(preparation.get("gaps", ()), probe.get("gaps", ()))}, accepted))
    typed = unit.job.config.typed_settings
    configuration_sha256 = (
        getattr(unit.job, "resolved_config_sha256", None)
        or resolved_configuration_identity(unit.job.run_root)
    )
    for dispatch in dispatches:
        if dispatch.get("execution_owner") == "job_project_build":
            receipt = next(item for item in accepted["probe_receipts"]
                           if item["build_unit_id"] == dispatch["build_unit_id"])
            skipped.append(dict(receipt))
            continue
        facts = facts_from_build_unit(dispatch)
        build = evaluate_applicability(
            feature=ProcessingFeature.BUILD_CAPTURE,
            policy=unit.job.config.build_capture.mode.value, facts=facts,
            configuration_sha256=configuration_sha256)
        artifacts = evaluate_applicability(
            feature=ProcessingFeature.COMPILER_ARTIFACTS,
            policy=typed.compiler_artifact_mode(dispatch["family"]).value, facts=facts,
            configuration_sha256=configuration_sha256)
        pair = [build.as_dict(), artifacts.as_dict()]
        if build.action is ApplicabilityAction.RUN:
            if dispatch["family"] == "dotnet":
                projects, topology_gaps, platform_gaps = dotnet.selected_project_topology(
                    unit.job.run_root, dispatch)
                if platform_gaps:
                    skipped.append(_platform_receipt(
                        unit, dispatch, accepted, [*topology_gaps, *platform_gaps], projects))
                    continue
            selected.append({**dispatch, "processing_facts": facts.as_dict(), "processing_decisions": pair,
                **({"project_build_handoff_sha256": accepted["project_build_handoff_sha256"]}
                   if windows.is_windows(dispatch) else {})})
        else:
            terminal = build.disposition.value if build.disposition else "GAP"
            skipped.append({
                "schema": RECEIPT_SCHEMA, "build_unit_id": dispatch["build_unit_id"],
                "family": dispatch["family"], "root": dispatch["root"], "artifacts": [],
                **({"image": dispatch["image"], "windows_msvc": dispatch["windows_msvc"],
                    "build_system": dispatch["build_system"]} if windows.is_windows(dispatch) else {}),
                "commands": [], "processing_decisions": pair, "terminal_status": terminal,
                "gaps": [] if terminal in {"SKIPPED_NA", "SKIPPED_POLICY"} else [build.reason_code.value],
            })
    handled_ids = {str(item["build_unit_id"]) for item in (*selected, *skipped)}
    upstream_decisions: dict[str, list[dict[str, Any]]] = {}
    for raw_decision in accepted.get("processing_decisions", ()):
        if isinstance(raw_decision, Mapping) and isinstance(raw_decision.get("project_id"), str):
            upstream_decisions.setdefault(raw_decision["project_id"], []).append(dict(raw_decision))
    for node in (graph.get("nodes", ()) if isinstance(graph, Mapping) else ()):
        if not isinstance(node, Mapping) or node.get("disposition") == "contained":
            continue
        uid = str(node.get("build_unit_id", ""))
        if not uid or uid in handled_ids or uid not in upstream_decisions:
            continue
        unit_decisions = upstream_decisions[uid]
        primary = next(
            (item for item in unit_decisions if item.get("feature") == ProcessingFeature.BUILD_CAPTURE.value),
            unit_decisions[0],
        )
        if primary.get("action") == "RUN":
            continue
        disposition = primary.get("disposition")
        if disposition in {"SKIPPED_NA", "SKIPPED_POLICY"} or primary.get("action") == "SKIP":
            terminal = str(disposition) if disposition in {"SKIPPED_NA", "SKIPPED_POLICY"} else "SKIPPED_NA"
            node_gaps: list[str] = []
        else:
            terminal = "GAP"
            node_gaps = [str(primary.get("reason_code") or "GAP")]
        skipped.append({
            "schema": RECEIPT_SCHEMA,
            "build_unit_id": uid,
            "family": node["family"],
            "root": node["root"],
            **({"build_system": node["build_system"]} if "build_system" in node else {}),
            "artifacts": [],
            "commands": [],
            "processing_decisions": unit_decisions,
            "terminal_status": terminal,
            "gaps": node_gaps,
        })
    configuration = {
        "settings": dict(unit.job.config.settings),
        "capture": asdict(unit.job.config.build_capture),
        "releases": unit.job.review_policy.releases.view(),
    }
    controller = BuildIterations(
        unit.job.run_root, unit.job.target_root or Path(), graph, selected,
        configuration=configuration, releases=unit.job.review_policy.releases.view(),
        execution_identity=EXECUTOR_IDENTITY, output_policy_identity=_build_output_policy(unit).identity,
        validate_receipt=lambda receipt: _validate_checkpoint_artifacts(unit.job.run_root, receipt),
        product_overrides=overrides, attempt_id=unit.job.attempt_id,
        omitted_receipts={item["build_unit_id"]: item for item in skipped})
    return controller, accepted, skipped


def build_job(*, executor_factory=None) -> Job:
    from . import wasm

    def iterations(unit: UnitContext) -> Mapping[str, Any]:
        controller, accepted, skipped = iteration_controller(unit)
        invoke = None
        if executor_factory is None:
            from appsec_review.jobs.job_build_iteration.job import invoke_registered_iteration
            invoke = lambda request, label, _execute: invoke_registered_iteration(
                unit.job.run_root, request, label, unit.job.resolved_config_sha256)
        result = controller.run(lambda request, run_id: _production_iteration(
            unit, request, run_id, accepted, executor_factory), invoke=invoke)
        return result

    def load_family(family: str):
      def load(unit: UnitContext) -> Mapping[str, Any]:
        typed = unit.job.config.typed_settings
        if not isinstance(typed, LanguageBuildSettings):
            raise ValueError("typed language-build settings are unavailable")
        configuration_sha256 = (
            getattr(unit.job, "resolved_config_sha256", None)
            or resolved_configuration_identity(unit.job.run_root)
        )
        wasm_rules = wasm._producer_rules(unit.job.config.settings["wasm"])
        consumed_families = (frozenset(value for rule in wasm_rules.values()
                                       for value in rule["families"])
                             if family == "wasm" else frozenset({family}))
        dispatches, accepted = _dispatches(unit, families=consumed_families)
        wasm_selected = [(item, None if windows.is_windows(item) else wasm._select_producer(item, wasm_rules))
                         for item in dispatches]
        if family == "wasm":
            selected = [{**item, "wasm_producer": producer} for item, producer in wasm_selected if producer]
        else:
            selected = [item for item, producer in wasm_selected
                        if item["family"] == family and producer is None]
        selected_ids = {str(item["build_unit_id"]) for item in selected}
        unavailable = ([item for item in accepted.get("probe_receipts", ())
                        if item.get("family") == "dotnet"
                        and item.get("build_system") not in {"unity", WINDOWS_SCRIPT}
                        and str(item.get("build_unit_id")) not in selected_ids]
                       if family == "dotnet" else [])
        # A planned unit of this family that project build could not build is a named gap here,
        # never an absent lane. (.NET keeps its topology-aware receipt above; the WebAssembly lane
        # consumes other families' units, which their own lanes already report.)
        upstream_failed = ([] if family in {"dotnet", "wasm"} else
                           [upstream_build_failure_receipt(item, accepted)
                            for item in accepted.get("probe_receipts", ())
                            if item.get("family") == family
                            and str(item.get("build_unit_id")) not in selected_ids
                            # Engine receipts already carry these builds, failed ones included.
                            and item.get("build_system") != WINDOWS_SCRIPT
                            and item.get("terminal_status") not in _PROBE_NOT_NEEDED])
        if family == "rust":
            for dispatch in selected:
                errors = rust.validate_dispatch(dispatch, typed.rust)
                if errors:
                    raise ValueError("accepted Rust dispatch is invalid: " + "; ".join(errors))
        if family == "go":
            for dispatch in selected:
                errors = go.validate_dispatch(dispatch, typed.go)
                if errors:
                    raise ValueError("accepted Go dispatch is invalid: " + "; ".join(errors))
        decisions = []
        runnable = []
        non_run_receipts = []
        for dispatch in selected:
            facts = facts_from_build_unit(dispatch)
            build_decision = evaluate_applicability(
                feature=ProcessingFeature.BUILD_CAPTURE,
                policy=unit.job.config.build_capture.mode.value,
                facts=facts, configuration_sha256=configuration_sha256)
            artifact_decision = evaluate_applicability(
                feature=ProcessingFeature.COMPILER_ARTIFACTS,
                policy=typed.compiler_artifact_mode(family).value,
                facts=facts, configuration_sha256=configuration_sha256)
            pair = [build_decision.as_dict(), artifact_decision.as_dict()]
            decisions.extend(pair)
            if build_decision.action is ApplicabilityAction.RUN:
                runnable.append({**dispatch, "processing_facts": facts.as_dict(),
                                 "processing_decisions": pair})
            else:
                terminal = build_decision.disposition.value if build_decision.disposition else "GAP"
                non_run_receipts.append({
                    "schema": RECEIPT_SCHEMA, "build_unit_id": dispatch["build_unit_id"],
                    "family": family, "root": dispatch["root"], "artifacts": [], "commands": [],
                    "processing_decisions": pair, "terminal_status": terminal,
                    "gaps": ([] if terminal in {"SKIPPED_NA", "SKIPPED_POLICY"} else
                             [f"{build_decision.reason_code.value}: build execution was not available"]),
                })
        selected = runnable
        gaps = [gap if isinstance(gap, Mapping) else f"{item.get('build_unit_id')}: {gap}"
                for item in unavailable
                for gap in _receipt_gaps(item.get("gaps", ())) or ["no reason recorded"]]
        if family == "wasm":
            gaps.extend(f"{item['build_unit_id']}: no configured WebAssembly producer matched accepted recipe"
                        for item, producer in wasm_selected if producer is None and
                        (item["family"] == "wasm" or any(str(value).lower().endswith(".wasm")
                         for value in item["recipe"].get("expected_outputs", ()))))
        gaps.extend(gap if isinstance(gap, Mapping) else f"{item['build_unit_id']}: {gap}"
                    for item in [*non_run_receipts, *upstream_failed]
                    for gap in _receipt_gaps(item.get("gaps", ())))
        gaps = unique_gaps(gaps)
        return {"dispatches": selected, "unavailable": unavailable, "accepted": accepted,
                "non_run_receipts": [*non_run_receipts, *upstream_failed],
                "engine_receipts": [
                    dict(item) for item in accepted.get("probe_receipts", ())
                    if (
                        (item.get("build_system") == "unity" and family == "dotnet" and item.get("family") == family)
                        or (item.get("build_system") == WINDOWS_SCRIPT and item.get("family") == family)
                    )
                ],
                "processing_decisions": decisions, "gaps": gaps,
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else
                                   "SUCCEEDED"}
      return load

    def execute_family(family: str):
      def execute(unit: UnitContext) -> Mapping[str, Any]:
        loaded = unit.output(f"load.{family}")
        engine_receipts = [_engine_receipt(unit, item) for item in loaded.get("engine_receipts", ())]
        if loaded["accepted"].get("execution_mode") == "iterative":
            receipts = [with_build_outcome(item) for item in unit.output("iterations.dispatch")["receipts"]
                        if item.get("family") == family]
            receipts.extend(with_build_outcome(item) for item in engine_receipts)
            # Delivery facts are provenance: their records say so (provenance_unavailable), scoped to
            # the build unit, instead of the unit-prefixed text the runtime would type as reported gaps.
            gaps = unique_gaps([
                *(gap if isinstance(gap, Mapping) else f"{item['build_unit_id']}: {gap}"
                  for item in receipts for gap in _receipt_gaps(item.get("gaps", ()))),
                *(gap for item in receipts
                  for gap in scoped_gaps(_receipt_gaps(item.get("delivery_gaps", ())),
                                         unit.unit_id, str(item["build_unit_id"])))])
            return {"receipts": receipts, "receipt_count": len(receipts), "gaps": gaps,
                    "terminal_status": "COMPLETED_WITH_GAPS" if gaps else
                                       "SUCCEEDED" if receipts else "NOT_APPLICABLE"}
        dispatches = {str(item["build_unit_id"]): item for item in loaded["dispatches"]}
        known_units = {str(item.get("build_unit_id")) for item in loaded["accepted"].get("probe_receipts", ())}
        if any(dependency not in known_units for item in dispatches.values()
               for dependency in item.get("build_dependencies", ())):
            raise ValueError("accepted build dispatch references an unknown dependency")
        pending = set(dispatches)
        completed = {str(item.get("build_unit_id")): dict(item)
                     for item in (*loaded.get("non_run_receipts", ()), *engine_receipts)}
        completed.update({str(item.get("build_unit_id")): _unavailable_dotnet_receipt(
                         unit, item, loaded["accepted"])
                     for item in loaded.get("unavailable", ())})

        def run(dispatch, upstream):
            try:
                if family == "java":
                    return jvm.execute_jvm_one(unit, dispatch, loaded["accepted"], executor_factory)
                if family == "wasm":
                    return wasm._execute_one(unit, dispatch, loaded["accepted"],
                                             dispatch["wasm_producer"], upstream, executor_factory)
                return _execute_one(unit, dispatch, loaded["accepted"], executor_factory)
            except jvm.JvmIntegrityError:
                raise
            except wasm.WasmIntegrityError:
                raise
            except FrameworkIntegrityError:
                raise
            except wasm.ProducerUnavailable as exc:
                return {"schema": RECEIPT_SCHEMA, "build_unit_id": dispatch["build_unit_id"],
                    "family": family, "source_family": dispatch["family"],
                    "producer": dispatch["wasm_producer"], "root": dispatch["root"],
                    "artifacts": [], "commands": [], "relationships": [],
                    "terminal_status": "FAILED",
                    "gaps": [f"bounded WebAssembly producer failed: {exc}"]}
            except (RuntimeError, OSError, ValueError, json.JSONDecodeError) as exc:
                return {"schema": RECEIPT_SCHEMA, "build_unit_id": dispatch["build_unit_id"],
                    "family": family, "root": dispatch["root"], "artifacts": [], "commands": [],
                    "terminal_status": "FAILED",
                    "gaps": [f"bounded {family} build failed: {type(exc).__name__}: {exc}"]}

        while pending:
            ready = sorted(key for key in pending if not (set(dispatches[key].get("build_dependencies", ())) & pending))
            if not ready:
                raise ValueError("accepted build dispatch dependencies contain a cycle")
            runnable = []
            for key in ready:
                failed = [dependency for dependency in dispatches[key].get("build_dependencies", ())
                          if dependency in dispatches and (dependency not in completed or
                          completed[dependency].get("terminal_status") != "SUCCEEDED")]
                if failed:
                    completed[key] = {"schema": RECEIPT_SCHEMA, "build_unit_id": key, "family": family,
                        "root": dispatches[key]["root"], "artifacts": [], "commands": [],
                        "terminal_status": "BLOCKED", "gaps": ["dependency build unavailable: " + ", ".join(failed)]}
                else:
                    relevant = [dependency for dependency in dispatches[key].get("build_dependencies", ())
                                if dependency in dispatches]
                    runnable.append((key, {dependency: str(completed[dependency].get("fingerprint", ""))
                                           for dependency in relevant}))
            # Parallel diagnostic MSBuild runs can leave Docker Desktop clients waiting on
            # concurrent `--rm` cleanup after the actual containers have exited. Keep .NET
            # deterministic and bounded while retaining family-level pipeline parallelism.
            worker_limit = 1 if family == "dotnet" else int(unit.job.config.step("execute").workers)
            with ThreadPoolExecutor(max_workers=min(len(runnable) or 1, worker_limit)) as pool:
                futures = {key: pool.submit(run, dispatches[key], upstream) for key, upstream in runnable}
                for key, _upstream in runnable:
                    receipt = futures[key].result()
                    planned = [decision_from_mapping(value) for value in
                               dispatches[key].get("processing_decisions", ())]
                    terminal_decisions = []
                    for decision in planned:
                        artifacts_required = decision.feature is ProcessingFeature.COMPILER_ARTIFACTS
                        terminal_decisions.append(finalize_processing(
                            decision, succeeded=build_succeeded(receipt),
                            evidence_complete=not bool(receipt.get("gaps")),
                            artifacts_valid=(_has_build_output(receipt) if artifacts_required else True),
                            toolchain_available=receipt.get("terminal_status") not in {"BLOCKED"},
                        ).as_dict())
                    processing_gaps = [f"{value['feature']}: {value['reason_code']}"
                                       for value in terminal_decisions
                                       if value.get("disposition") == "GAP"]
                    completed[key] = {**receipt,
                        "gaps": _receipt_gaps(receipt.get("gaps", ()), processing_gaps),
                        "processing_decisions": terminal_decisions}
            pending.difference_update(ready)
        receipts = [with_build_outcome(completed[key]) for key in sorted(completed)]
        gaps = unique_gaps(
            gap if isinstance(gap, Mapping) else f"{value['build_unit_id']}: {gap}"
            for value in receipts for gap in _receipt_gaps(value.get("gaps", ())))
        return {"receipts": receipts, "receipt_count": len(receipts), "gaps": gaps,
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED" if receipts else "NOT_APPLICABLE"}
      return execute

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        loaded = unit.output("load.native")
        executions = [unit.output("execute.native"), unit.output("execute.go"), unit.output("execute.dotnet"),
                      unit.output("execute.node"), unit.output("execute.python"),
                      unit.output("execute.rust"), unit.output("execute.php"), unit.output("execute.java"),
                      unit.output("execute.wasm")]
        supported = {"native", "go", "dotnet", "node", "python", "rust", "php", "java", "wasm"}
        unsupported = [item for item in loaded["accepted"].get("build_dispatches", ())
                       if isinstance(item, Mapping) and item.get("family") not in supported]
        unsupported_gaps = [f"{item['build_unit_id']}: accepted {item['family']} execution is not implemented"
                            for item in unsupported]
        document = {"schema": SCHEMA, "source_fingerprint": unit.job.source_fingerprint,
                    "upstream_project_build_handoff_sha256": loaded["accepted"]["project_build_handoff_sha256"],
                    "receipts": [receipt for result in executions for receipt in result["receipts"]],
                    "processing_decisions": [decision for result in executions
                                             for receipt in result["receipts"]
                                             for decision in receipt.get("processing_decisions", ())],
                    "execution_graph": unit.output("iterations.dispatch").get("graph"),
                    "gaps": unique_gaps([*unit.output("iterations.dispatch").get("gaps", ()), *unsupported_gaps,
                        *(gap for result in executions for gap in result["gaps"])])}
        document["receipts"] = _finalize_jvm_receipts(unit, document["receipts"])
        unit.job.write_json(
            LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
            "topology-refinement-inputs.json",
            {
                "schema": "appsec-review/language-topology-refinement/1",
                "source_fingerprint": unit.job.source_fingerprint,
                "execution_graph": document["execution_graph"],
            },
        )
        artifact = _artifact(unit, "accepted-language-builds.json", document)
        unit.job.events.write("LANGUAGE_BUILDS_RECORDED", unit_id=unit.unit_id,
            receipt=artifact, build_count=len(document["receipts"]),
            gap_count=len(document["gaps"]),
            metrics_semantics="appsec-review/review-metrics-semantics/1")
        index_manifest = _publish_build_index(unit, document["receipts"])
        receipts_by_unit = {
            str(item.get("build_unit_id")): item
            for item in document["receipts"]
            if isinstance(item, Mapping) and isinstance(item.get("build_unit_id"), str)
        }
        return {"artifact": artifact, "build_count": len(document["receipts"]), "gaps": document["gaps"],
                "index_manifest": index_manifest,
                "processing_decisions": document["processing_decisions"],
                "dispositions": _control_dispositions(document["processing_decisions"], receipts_by_unit),
                "terminal_status": "COMPLETED_WITH_GAPS" if document["gaps"] else "SUCCEEDED"}

    units = (Unit("iterations.dispatch", iterations),
             Unit("load.native", load_family("native"), ("iterations.dispatch",)),
             Unit("load.go", load_family("go"), ("iterations.dispatch",)),
             Unit("load.dotnet", load_family("dotnet"), ("iterations.dispatch",)),
             Unit("load.node", load_family("node"), ("iterations.dispatch",)),
             Unit("load.python", load_family("python"), ("iterations.dispatch",)),
             Unit("load.rust", load_family("rust"), ("iterations.dispatch",)),
             Unit("load.php", load_family("php"), ("iterations.dispatch",)),
             Unit("load.java", load_family("java"), ("iterations.dispatch",)),
             Unit("load.wasm", load_family("wasm"), ("iterations.dispatch",)),
             Unit("execute.native", execute_family("native"), ("load.native",)),
             Unit("execute.go", execute_family("go"), ("load.go",)),
             Unit("execute.dotnet", execute_family("dotnet"), ("load.dotnet",)),
             Unit("execute.node", execute_family("node"), ("load.node",)),
             Unit("execute.python", execute_family("python"), ("load.python",)),
             Unit("execute.rust", execute_family("rust"), ("load.rust",)),
             Unit("execute.php", execute_family("php"), ("load.php",)),
             Unit("execute.java", execute_family("java"), ("load.java",)),
             Unit("execute.wasm", execute_family("wasm"), ("load.wasm",)),
             Unit("acceptance.publish_handoff", publish,
                  ("execute.native", "execute.go", "execute.dotnet", "execute.node", "execute.python",
                   "execute.rust", "execute.php", "execute.java", "execute.wasm")))
    implementation = None
    return Job("job_language_build", "language_build", UnitExecutor(units).execute,
               input_validators=(_validate_config,), schema_identity=SCHEMA,
               implementation_identity=implementation, validation_identity=implementation, units=units,
               produces=PRODUCES, consumes=CONSUMES,
               stop_on_fault=True)
