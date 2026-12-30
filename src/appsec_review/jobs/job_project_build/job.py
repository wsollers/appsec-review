from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
import zipfile
from typing import Any

import appsec_review.applicability as applicability_contract
from appsec_review.application_paths import application_root
from appsec_review.applicability import (
    ApplicabilityAction, ProcessingFeature, decision_from_mapping,
    evaluate_applicability, facts_from_build_unit, finalize_processing, source_only_facts,
    resolved_configuration_identity,
)
from appsec_review.container_runtime import (
    BuildContainerExecutor,
    CaptureScope,
    BuildProfile,
    ProjectImageBuildError,
    ProjectImageResolver,
    project_dependency_environment,
    profiles_from_settings,
    verify_capture_record,
)
from appsec_review.container_runtime.project_images import (
    dependency_hashes,
    derived_base_image_id,
    node_dependency_root,
    project_recipe_identity,
)
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.archives import ARCHIVE_ERRORS, blame_archive
from appsec_review.jobs.artifact_kinds import binary_role, require_artifact_kind
from appsec_review.jobs.artifacts import (
    ANALYSIS_PLAN,
    ANALYSIS_PLAN_DOCUMENTS,
    BINARY_EVIDENCE,
    BUILD_ENVIRONMENT,
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
    COMPONENTS,
    DECLARATION_SYMBOLS,
    IMAGE_BUILD_STREAMS,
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
from appsec_review.jobs.build_bookkeeping import (
    BookkeepingExclusions, bookkeeping_reason, cargo_profile_directories,
)
from appsec_review.config.build_outputs import BuildOutputPolicy
from appsec_review.config.windows_build_script import (
    WindowsBuildScriptSettings,
    build_windows_script_argv,
    configured_windows_build_scripts,
    parse_windows_build_script,
    parse_windows_build_scripts,
)
from appsec_review.config.cmake_recipes import parse_cmake_recipe_preference
from appsec_review.config.windows_msvc import parse_windows_msvc
from appsec_review.jobs.build_discovery import (
    copied_source_symlink, ensure_declared_build_dir, native_build_capability_gap, validate_build_recipe,
)
from appsec_review.jobs.build_output_scope import BuildOutputDispositions
from appsec_review.jobs.build_iterations import selected_graph
from appsec_review.jobs.build_outcome import build_succeeded
from appsec_review.jobs.build_recipe_commands import BuildUnitRefused
from appsec_review.jobs.cataloging import source_fingerprint, write_json
from appsec_review.inference import Infer, ModelRequest
from appsec_review.jobs.job_target_analysis_plan import load_accepted_plan
from appsec_review.jobs.windows_msvc_admission import supported_variant, windows_image, windows_recipe, windows_selections
from appsec_review.jobs.windows_script_receipts import is_windows_script_receipt
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import Artifact, resolve_artifact_inputs, sanitize_instance_slug
from appsec_review.runtime.resources import ImagePreparationUnavailable
from appsec_review.storage import FileLock, atomic_bytes, atomic_json, canonical_json, file_sha256, protected_json

from .repair import (
    REPAIR_SCHEMA, BuildRepairBounds, RepairStopped, apply_repair, image_repair_errors,
    parse_build_repair_bounds, repair_options, validate_repair_proposal, validated_system_packages,
)
from appsec_review.guidance.skills import load_runtime_skill
from .enforcement import scoped_gaps, validate_enforcement
from appsec_review.interchange import producer_gap


PRODUCES = (
    PROJECT_TOPOLOGY_REFINEMENT_INPUTS,
    PROJECT_BUILD_DISPATCH,
    PROBE_WORKSPACES,
    IMAGE_BUILD_STREAMS,
)

CONSUMES = (
    BUILD_ENVIRONMENT,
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

SCHEMA = "appsec-review/project-build-dispatch/3"
EXECUTOR_IDENTITY = "appsec-review/build-container-executor/4"
REPAIR_CACHE_SCHEMA = "appsec-review/build-image-repair-cache/1"
BUILD_FAMILIES = ("native", "rust", "go", "java", "node", "dotnet", "python", "php", "wasm")
STATIC_LANES = ("global", *BUILD_FAMILIES)
_IGNORED = {".git", ".hg", ".svn", "build", "target", "node_modules", "bin", "obj", ".gradle"}
_SECRET_KEY = re.compile(r"(SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|CREDENTIAL)", re.I)
_BUILD_CAPABILITIES = {
    "native": ("build", "ast", "ir", "infer", "codeql", "joern", "binary"),
    "rust": ("build", "ast", "ir", "codeql", "binary"), "go": ("build", "codeql", "binary"),
    "java": ("build", "bytecode", "codeql", "binary"), "node": ("build", "codeql"),
    "dotnet": ("build", "bytecode", "codeql", "binary"), "python": ("package", "codeql"),
    "php": ("package",), "wasm": ("build", "ir", "binary"),
}


class ProjectBuildFailed(RuntimeError):
    """Native execution or its required capture could not be accepted."""


def _artifact(unit: UnitContext, name: str, value: Mapping[str, Any],
              *, spec: Artifact = PROJECT_BUILD_DISPATCH) -> dict[str, Any]:
    path = unit.job.output_file(spec, name)
    identity = write_json(path, value)
    identity["path"] = path.relative_to(unit.job.run_root).as_posix()
    return identity


def _safe_root(target: Path, relative: str) -> Path:
    logical = PurePosixPath(relative)
    if relative != "." and (not logical.parts or logical.is_absolute() or ".." in logical.parts):
        raise ValueError("accepted build-unit root is invalid")
    path = target.resolve(strict=True) if relative == "." else (target / Path(*logical.parts)).resolve(strict=True)
    if path != target.resolve() and target.resolve() not in path.parents:
        raise ValueError("accepted build-unit root escapes the target")
    if not path.is_dir() or path.is_symlink():
        raise ValueError("accepted build-unit root is not a regular directory")
    return path


def _copy_source(unit: UnitContext, action: Mapping[str, Any], workspace: Path) -> list[str]:
    target = (unit.job.target_root or Path()).resolve(strict=True)
    source = _safe_root(target, str(action["root"]))
    destination = workspace if str(action["root"]) == "." else workspace / Path(*PurePosixPath(str(action["root"])).parts)
    if workspace.exists():
        resolved = workspace.resolve()
        allowed_roots = (
            (unit.job.run_root / "jobs" / "job_project_build").resolve(),
            (unit.job.run_root / "data" / "build" / "probes").resolve(),
        )
        if not any(resolved == root or root in resolved.parents for root in allowed_roots):
            raise ValueError("probe workspace deletion escaped the run-owned build root")
        shutil.rmtree(workspace)
    workspace.mkdir(parents=True, exist_ok=True)
    link = copied_source_symlink(source, _IGNORED)
    if link is not None:
        raise ValueError(f"build source contains an unsupported symlink: {link.relative_to(target)}")
    shutil.copytree(source, destination, dirs_exist_ok=True, ignore=shutil.ignore_patterns(*sorted(_IGNORED)))
    root = str(action["root"])
    recipe = action.get("recipe")
    for relative in recipe.get("dependency_files", ()) if isinstance(recipe, Mapping) else ():
        logical = PurePosixPath(str(relative))
        if root == "." or logical.as_posix() == root or root in logical.parents:
            continue
        dependency = (target / Path(*logical.parts)).resolve(strict=True)
        if target not in dependency.parents or not dependency.is_file() or dependency.is_symlink():
            raise ValueError("build dependency escaped the accepted target")
        retained = workspace / Path(*logical.parts)
        retained.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(dependency, retained)
    return _materialize_build_layout(action, workspace)


def _materialize_build_layout(action: Mapping[str, Any], workspace: Path) -> list[str]:
    """Apply bounded, run-owned layout adaptations without changing target source."""
    if action.get("family") != "java" or action.get("build_system") != "maven":
        return []
    recipe = action.get("recipe")
    if not isinstance(recipe, Mapping):
        return []
    source_root = workspace / Path(*PurePosixPath(str(recipe["source_dir"])).parts)
    legacy_root = source_root / "src"
    conventional_root = legacy_root / "main" / "java"
    if conventional_root.exists() or not legacy_root.is_dir() or _declares_source_directory(source_root):
        return []
    sources = sorted(path for path in legacy_root.rglob("*.java")
                     if path.is_file() and not path.is_symlink()
                     and not ({"main", "test"} & set(path.relative_to(legacy_root).parts[:-1])))
    if not sources or len(sources) > 60:
        return []
    for source in sources:
        destination = conventional_root / source.relative_to(legacy_root)
        if destination.exists():
            raise ValueError("legacy Maven source adaptation would overwrite a workspace file")
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
    return ["materialized legacy Maven src/*.java under src/main/java in the run-owned workspace"]


def _declares_source_directory(source_root: Path) -> bool:
    """True when the project's pom sets build/sourceDirectory, so Maven already finds its sources.

    Copying them under src/main/java as well would make Maven compile each class twice.
    """
    pom = source_root / "pom.xml"
    if not pom.is_file() or pom.is_symlink() or pom.stat().st_size > 1024 * 1024:
        return False
    try:
        project = ET.fromstring(pom.read_bytes())
    except ET.ParseError:
        return False
    build = next((child for child in project if child.tag.rsplit("}", 1)[-1] == "build"), None)
    return build is not None and any(
        child.tag.rsplit("}", 1)[-1] == "sourceDirectory" and (child.text or "").strip() for child in build)


def _snapshot(root: Path, limit: int | None = None) -> dict[str, str]:
    result: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if ".appsec-cache" in path.parts:
            continue
        try:
            if path.is_symlink() or not path.is_file():
                continue
        except OSError:
            continue
        result[path.relative_to(root).as_posix()] = file_sha256(path)
        if limit is not None and len(result) > limit:
            raise ValueError("probe workspace file-count bound exceeded")
    return result


_SUFFIX_KINDS = {
    ".o": "object", ".obj": "object", ".a": "static-library", ".lib": "static-library",
    ".so": "shared-library", ".dll": "shared-library", ".dylib": "shared-library",
    ".exe": "executable", ".wasm": "wasm-module", ".class": "jvm-class", ".jar": "jar",
    ".war": "war", ".ear": "ear", ".rlib": "rust-library", ".rmeta": "rust-metadata",
    ".pdb": "debug-information", ".apk": "android-apk", ".dex": "dex",
}
_NATIVE_ROLES = frozenset({"object", "executable", "shared-library", "static-library"})


def _kind(path: Path) -> tuple[str, str] | None:
    """Return ``(kind, format)``: a role from the typed vocabulary and the container format."""
    suffix = path.suffix.lower()
    if suffix == ".apk":
        return "android-apk", "zip"
    if "build" in path.parts and "intermediates" in path.parts and suffix in {
            ".xml", ".flat", ".pb", ".prof", ".map", ".json"}:
        return "android-intermediate", suffix.removeprefix(".")
    if "outputs" in path.parts and path.name == "output-metadata.json":
        return "android-metadata", "json"
    role, container = binary_role(path)
    if suffix == ".rlib":
        return "rust-library", container or "ar"
    if role in _NATIVE_ROLES or role == "wasm-module":
        return str(role), str(container)
    if suffix in _SUFFIX_KINDS:
        return _SUFFIX_KINDS[suffix], container or suffix.removeprefix(".")
    return None


def _outputs(run_root: Path, workspace: Path, before: Mapping[str, str], limit: int | None = None,
             exclusions: BookkeepingExclusions | None = None, *,
             dispositions: BuildOutputDispositions | None = None) -> list[dict[str, Any]]:
    """Changed probe outputs with a role ``kind`` from the disposition walk.

    Build bookkeeping is counted in ``exclusions``; configured ``[build_outputs]`` exclusions and
    classified dependency trees are recorded in ``dispositions``. Neither is listed per file.
    """
    if dispositions is None:
        dispositions = BuildOutputDispositions(bookkeeping=exclusions)
    profiles = cargo_profile_directories(workspace)
    values = []
    for relative, decision in dispositions.walk(workspace):
        path = workspace / relative
        if ".appsec-cache" in PurePosixPath(relative).parts:
            continue
        classified = _kind(path)
        if classified is None:
            continue
        digest = file_sha256(path)
        if before.get(relative) == digest:
            continue
        reason = bookkeeping_reason(relative, cargo=bool(profiles), cargo_profile_directories=profiles)
        if reason is not None:
            dispositions.record_bookkeeping(reason, relative)
            continue
        kind, container = classified
        value = {"path": path.relative_to(run_root).as_posix(), "workspace_path": relative,
                 "sha256": digest, "size_bytes": path.stat().st_size,
                 "kind": require_artifact_kind(kind), "format": container}
        if decision.scope_role is not None:
            value.update(scope_role=decision.scope_role, build_output_root=decision.root)
        values.append(value)
        if limit is not None and len(values) >= limit:
            break
    return values


def _classify_probe_outputs(unit: UnitContext, workspace: Path, before: Mapping[str, str],
                            recipe: Mapping[str, Any], family: str, build_system: str,
                            bookkeeping: BookkeepingExclusions) -> tuple[BuildOutputDispositions, list[str]]:
    """Register the probe workspace's configured exclusions and native dependency trees.

    The probe has no reconciled build rows, so native classification uses layout facts and
    heuristics only. Its gaps are returned separately: the language build re-classifies its own
    workspace and owns the unit's coverage gaps, so they never change the probe's status.
    """
    policy = getattr(unit.job.config, "build_outputs", None) or BuildOutputPolicy()
    dispositions = BuildOutputDispositions(policy, family=family, bookkeeping=bookkeeping)
    if family != "native":
        return dispositions, []
    # Imported here: job_language_build imports this module at load time.
    from appsec_review.jobs.job_language_build import native_outputs
    classification = native_outputs.register(
        dispositions, workspace, build_dir=str(recipe.get("build_dir") or "."),
        source_dir=str(recipe.get("source_dir") or "."), build_system=build_system,
        preexisting_files=before, captures=(), rows=(), capture_complete=True)
    return dispositions, [*classification.gaps, *native_outputs.gaps(dispositions)]


def _normalized_argv(recipe: Mapping[str, Any], argv: list[str]) -> tuple[str, ...]:
    source_dir = str(recipe["source_dir"])
    executable = {"mvnw": "mvn", "gradlew": "gradle"}.get(str(argv[0]), str(argv[0]))
    result = [executable]
    for argument in argv[1:]:
        value = str(argument)
        if value == source_dir:
            value = "."
        elif source_dir != "." and value.startswith(source_dir + "/"):
            value = value[len(source_dir) + 1:]
        result.append(value)
    return tuple(result)


def _validate_expected_outputs(workspace: Path, recipe: Mapping[str, Any],
                               created_build_dir: str | None = None) -> list[str]:
    gaps = []
    root = workspace.resolve()
    for relative in recipe.get("expected_outputs", ()):
        path = (root / Path(*PurePosixPath(str(relative)).parts)).resolve()
        if path != root and root not in path.parents:
            raise ValueError("expected build output escaped the run-owned workspace")
        if not path.exists() or path.is_symlink():
            gaps.append(f"required build output is missing: {relative}")
            continue
        if (created_build_dir is not None and PurePosixPath(str(relative)) == PurePosixPath(created_build_dir)
                and path.is_dir() and not any(path.iterdir())):
            # The probe created this directory; only build output inside it proves the build ran.
            gaps.append(f"required build output is missing: {relative}")
            continue
        if path.suffix.lower() != ".apk":
            continue
        try:
            with zipfile.ZipFile(path) as archive:
                names = set(archive.namelist())
                corrupt = archive.testzip()
        except ARCHIVE_ERRORS as exc:
            blame_archive(exc)
            gaps.append(f"required APK is not a valid ZIP archive: {relative}")
            continue
        if path.stat().st_size <= 0 or corrupt is not None or not {
                "AndroidManifest.xml", "resources.arsc"} <= names:
            gaps.append(f"required APK has invalid Android structure: {relative}")
    return gaps


def _probe_environment(recipe: Mapping[str, Any]) -> dict[str, str]:
    environment = {str(key): str(value) for key, value in recipe["environment"].items()}
    if str(recipe.get("build_system", "")) == "maven":
        # The derived image cache is immutable at probe time. Maven's go-offline goal is not
        # complete for every historical plugin (notably resources-plugin 2.6), so keep the
        # actual build repository writable and let the networked build container fill any gaps.
        # The image-restored repository stays visible as Maven 3.9's read-only tail instead of
        # being downloaded again into the writable head.
        options = environment.get("MAVEN_OPTS", "").strip()
        environment["MAVEN_OPTS"] = (
            "-Dmaven.repo.local=/tmp/appsec-review-maven "
            "-Dmaven.repo.local.tail=/opt/project-deps/maven" + (f" {options}" if options else ""))
    if str(recipe.get("build_system", "")) == "gradle":
        # Gradle locks and writes beneath its user home, which the read-only image root cannot
        # hold. Use writable scratch and expose the image-restored cache read-only.
        environment["GRADLE_USER_HOME"] = "/tmp/appsec-review-gradle"
        environment["GRADLE_RO_DEP_CACHE"] = "/opt/project-deps/gradle/caches"
    if str(recipe.get("build_system", "")) == "cargo":
        # rustc creates incremental session locks owner-only (0700) as the container user, so
        # the orchestrating user could not hash the workspace it must catalog. A run-owned
        # workspace is built once; incremental state has no reader.
        environment["CARGO_INCREMENTAL"] = "0"
    build_system = str(recipe.get("build_system", ""))
    if build_system in {"cmake", "make", "autotools"} or str(recipe.get("image_profile", "")) == "native":
        if build_system == "cmake" and "CMAKE_BUILD_TYPE" not in environment:
            environment["CMAKE_BUILD_TYPE"] = "RelWithDebInfo"
        for flag_var in ("CFLAGS", "CXXFLAGS"):
            current = environment.get(flag_var, "").strip()
            if not current:
                continue
            tokens = current.split()
            if not any(tok == "-g" or (tok.startswith("-g") and len(tok) > 2) for tok in tokens):
                environment[flag_var] = f"{current} -g"
    for key, protected in project_dependency_environment(recipe).items():
        if key in {"MAVEN_OPTS", "GRADLE_USER_HOME"}:
            continue
        if key not in environment:
            continue  # The derived image already carries the protected value.
        if key == "PATH":
            environment[key] = protected.replace("$PATH", environment[key])
        else:
            environment[key] = protected
    if str(recipe.get("build_system", "")) == "node" and recipe.get("network_required"):
        # Dependency-bearing images are immutable during the probe. A package-manager restore
        # therefore needs scratch caches rather than the image-owned cache paths.
        environment.update({
            "NPM_CONFIG_CACHE": "/tmp/appsec-npm-cache",
            "PNPM_STORE_DIR": "/tmp/appsec-pnpm-store",
            "YARN_CACHE_FOLDER": "/tmp/appsec-yarn-cache",
        })
    if str(recipe.get("build_system", "")) == "go" and not recipe.get("network_required"):
        # Only a dependency-bearing project image carries a populated module cache. Otherwise
        # the cache would be the read-only image root, so declared modules resolve into the
        # build container's writable scratch instead.
        environment["GOMODCACHE"] = "/tmp/appsec-go-mod"
    if (str(recipe.get("build_system", "")) == "go" and recipe.get("network_required")
            and "-mod=mod" in environment.get("GOFLAGS", "").split()):
        # -mod=mod may add requirements and download modules, but the image-restored module
        # cache is on the read-only root. Download into writable scratch and serve the image
        # cache as the first proxy, so cached modules are reused before the network is used.
        environment["GOMODCACHE"] = "/tmp/appsec-go-mod"
        upstream = environment.get("GOPROXY") or "https://proxy.golang.org,direct"
        image_proxy = "file:///opt/project-deps/go/cache/download"
        if upstream.split(",", 1)[0] != image_proxy:
            environment["GOPROXY"] = f"{image_proxy},{upstream}"
    return environment


_NODE_INSTALLERS = {"npm": {"ci", "install", "i"}, "pnpm": {"install", "i"}, "yarn": {"install"}}
_NODE_VALUED_OPTIONS = {"--prefix", "--dir", "--cwd", "-C"}


def node_installer_command(argv: Sequence[Any]) -> bool:
    """Return whether argv is a package-manager dependency restore (e.g. `npm --prefix x ci`)."""
    if not argv:
        return False
    values = [str(value) for value in argv[1:]]
    index = 0
    while index < len(values):
        if values[index] in _NODE_VALUED_OPTIONS:
            index += 2
            continue
        if not values[index].startswith("-"):
            return values[index] in _NODE_INSTALLERS.get(str(argv[0]), set())
        index += 1
    return False


def _node_recipe_restores_dependencies(recipe: Mapping[str, Any]) -> bool:
    return any(isinstance(argv, list) and node_installer_command(argv)
               for argv in recipe.get("configure_commands", ()))


def _probe_stream(run_root: Path, path: Path, result: Any, name: str, limit: int) -> dict[str, Any]:
    data = bytes(getattr(result, name))
    complete_file = getattr(result, f"{name}_file", None)
    if isinstance(complete_file, Path):
        if complete_file.resolve() != path.resolve():
            shutil.copyfile(complete_file, path)
    else:
        path.write_bytes(data)
    try: path.chmod(0o600)
    except OSError: pass
    try: path.chmod(0o600)
    except OSError: pass
    raw_count = getattr(result, f"{name}_bytes", None)
    count = path.stat().st_size if isinstance(complete_file, Path) else (
        len(data) if raw_count is None else int(raw_count))
    truncated = False if isinstance(complete_file, Path) else bool(
        getattr(result, f"{name}_truncated", count > len(data)))
    identity: dict[str, Any] = {
        "path": path.relative_to(run_root).as_posix(), "sha256": file_sha256(path),
        "byte_count": count, "retained_byte_count": path.stat().st_size,
        "capture_limit": None if isinstance(complete_file, Path) else limit,
        "truncated": truncated,
    }
    if isinstance(complete_file, Path):
        preview_truncated = bool(getattr(result, f"{name}_truncated", False))
        identity.update({"storage": "complete-file",
                         "preview_limit_bytes": len(data) if preview_truncated else limit,
                         "preview_truncated": preview_truncated})
    tail = bytes(getattr(result, f"{name}_tail", b""))
    if truncated and tail:
        tail_path = path.with_name(path.name + ".tail")
        tail_path.write_bytes(tail)
        try: tail_path.chmod(0o600)
        except OSError: pass
        try: tail_path.chmod(0o600)
        except OSError: pass
        identity["diagnostic_tail"] = {
            "path": tail_path.relative_to(run_root).as_posix(), "sha256": file_sha256(tail_path),
            "byte_count": len(tail),
        }
    return identity


def _retained_stream(run_root: Path, path: Path, data: bytes, limit: int) -> dict[str, Any]:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    try: path.chmod(0o600)
    except OSError: pass
    truncated = len(data) >= limit
    value: dict[str, Any] = {"path": path.relative_to(run_root).as_posix(),
        "sha256": file_sha256(path), "byte_count": len(data), "retained_byte_count": len(data),
        "capture_limit": limit, "truncated": truncated}
    if truncated and data:
        tail = path.with_name(path.name + ".tail")
        tail.write_bytes(data[-min(32768, len(data)):])
        try: tail.chmod(0o600)
        except OSError: pass
        value["diagnostic_tail"] = {"path": tail.relative_to(run_root).as_posix(),
            "sha256": file_sha256(tail), "byte_count": tail.stat().st_size}
    return value


def _capture_identity(unit: UnitContext, result: Any, *, build_unit_id: str,
                      family: str) -> tuple[dict[str, Any], list[str]]:
    value = getattr(result, "capture_record", None)
    if not isinstance(value, Path):
        raise RuntimeError("build execution capture record is required")
    verified = verify_capture_record(
        value, run_root=unit.job.run_root,
        scope=CaptureScope(unit.job.run_id, "job_project_build", unit.job.attempt_id,
                           build_unit_id, family))
    return dict(verified.identity), list(verified.gaps)


def _probe_cache(unit: UnitContext, recipe_identity: str,
                 applicability: Mapping[str, Any] | None = None) -> Path:
    capture_mode = (unit.job.config.build_capture.mode.value
                    if unit.job.config.build_capture is not None else "required")
    identity = hashlib.sha256(canonical_json({
        "run_scope": str(unit.job.run_root.resolve()),
        "attempt_id": unit.job.attempt_id,
        "target_snapshot": unit.job.source_fingerprint,
        "assurance_mode": unit.job.review_policy.mode.value,
        "component_releases": {key: unit.job.review_policy.releases.values.get(key)
                               for key in ("platform", "build_toolchain", "validation")},
        "recipe_identity": recipe_identity,
        "build_execution_capture": capture_mode,
        "limits": {key: unit.job.config.settings[key] for key in
                   ("command_timeout_seconds", "output_bytes")},
        "applicability": dict(applicability or {}),
        "build_outputs": (getattr(unit.job.config, "build_outputs", None) or BuildOutputPolicy()).identity,
    })).hexdigest()
    return unit.job.metadata_root / "project-probes" / identity / "accepted.json"


def _probe_one(unit: UnitContext, entry: Mapping[str, Any], executor_factory=None,
               *, attempt_number: int = 1) -> dict[str, Any]:
    action, image = entry["action"], entry.get("image")
    recipe, build_unit_id = action.get("recipe"), str(action["build_unit_id"])
    base = {"build_unit_id": build_unit_id, "family": action.get("family"), "root": action.get("root"),
            "build_system": action.get("build_system"), "artifacts": []}
    if not isinstance(recipe, Mapping):
        return {**base, "terminal_status": "BLOCKED", "probe_disposition": "BLOCKED",
                "gaps": ["validated inference build recipe is unavailable"]}
    if not isinstance(image, Mapping) or image.get("terminal_status") != "SUCCEEDED":
        return {**base, "terminal_status": "BLOCKED", "probe_disposition": "BLOCKED",
                "gaps": list(entry.get("gaps", ())) or ["project build image is unavailable"]}
    from appsec_review.jobs.build_topology_artifacts import guard_cache_action
    guard_cache_action(unit.job.run_root, {**action, "image": image},
                       releases=unit.job.review_policy.releases.view())
    if source_fingerprint(unit.job.target_root or Path()) != unit.job.source_fingerprint:
        raise ValueError("target changed after the accepted review snapshot")
    recipe_identity = str(image["recipe_identity"])
    cache = _probe_cache(unit, recipe_identity, {
        "facts": action.get("processing_facts"),
        "decision": action.get("build_capture_decision"),
    })
    reusable, reuse_reason = unit.job.review_policy.releases.require(
        "platform", "build_toolchain", "validation")
    if not reusable:
        unit.job.events.write("CHECKPOINT_MISSED", scope_id=build_unit_id,
                              action="build_probe", reason=reuse_reason)
    with FileLock(cache.parent / "probe.lock"):
        if reusable and cache.is_file() and not bool(unit.job.config.settings["force_buildability_probe"]):
            prior = json.loads(cache.read_text(encoding="utf-8"))
            if (prior.get("recipe_identity") == recipe_identity and prior.get("image_id") == image["image_id"] and
                    prior.get("terminal_status") == "SUCCEEDED"):
                unit.job.events.write("BUILD_PROBE_REUSED", unit_id=unit.unit_id, build_unit_id=build_unit_id,
                    recipe_identity=recipe_identity, image_id=image["image_id"], disposition="REUSED", duration_ms=0)
                return {**base, "schema": SCHEMA, "executor_identity": EXECUTOR_IDENTITY,
                        "recipe_identity": recipe_identity, "image_id": image["image_id"],
                        "terminal_status": "SUCCEEDED", "probe_disposition": "REUSED",
                        "checkpoint_reused": True, "commands": [], "gaps": [],
                        "attempt_number": 0}
    root = (
        unit.job.output_dir(PROBE_WORKSPACES, instance=sanitize_instance_slug(build_unit_id))
        / f"probe-{attempt_number:03d}"
    )
    workspace = root / "workspace"
    workspace_adaptations = _copy_source(unit, action, workspace)
    created_build_dir = ensure_declared_build_dir(workspace, recipe)
    if created_build_dir is not None:
        workspace_adaptations.append(
            f"created the recipe's declared build_dir {created_build_dir} in the run-owned workspace")
    base["workspace_adaptations"] = workspace_adaptations
    before = _snapshot(workspace)
    # The pre-build hashes double as the capture's snapshot: unchanged files are never rehashed.
    snapshot_files = {}
    for relative, digest in before.items():
        stat = (workspace / relative).stat()
        snapshot_files[relative] = {"sha256": digest, "size_bytes": stat.st_size, "mtime_ns": stat.st_mtime_ns}
    profile = BuildProfile(str(image.get("family", action["family"])), str(image["image_tag"]), str(image["image_id"]), str(image["user"]),
                           derived_from_image_id=derived_base_image_id(image))
    executor = executor_factory(unit, profile) if executor_factory else BuildContainerExecutor(
        profile, timeout_seconds=int(unit.job.config.settings["command_timeout_seconds"]),
        output_bytes=int(unit.job.config.settings["output_bytes"]),
        network="bridge" if action["family"] != "native" or bool(recipe.get("network_required")) else "none")
    executor.resolve()
    if (action["family"] == "node" and recipe.get("network_required")
            and not _node_recipe_restores_dependencies(recipe)):
        prepare = getattr(executor, "prepare_node_dependencies", None)
        if not callable(prepare):
            raise RuntimeError("Node dependency-bearing builds require a dependency-view executor")
        prepare(workspace=workspace, source_dir=str(recipe["source_dir"]),
                dependency_root=node_dependency_root(recipe))
    from appsec_review.runtime import execution_safety as safety
    command_receipts, gaps = [], []
    build_failed = False
    for ordinal, argv in enumerate([*recipe["configure_commands"], *recipe["build_commands"]], 1):
        command = _normalized_argv(recipe, argv)
        invocation = hashlib.sha256(
            f"{unit.job.run_id}:{unit.job.attempt_id}:{build_unit_id}:{attempt_number}:{ordinal}".encode()).hexdigest()
        started = time.monotonic()
        unit.job.events.write("TOOL_INVOCATION_STARTED", unit_id=unit.unit_id, tool_invocation_id=invocation,
            tool_id="build-probe", retry_count=attempt_number - 1,
            tool_identity={"family": action["family"], "image_id": image["image_id"]},
            input_identities={"recipe_identity": recipe_identity,
                              "argv_sha256": hashlib.sha256(canonical_json(list(command))).hexdigest()})
        captured = getattr(executor, "execute_captured", None)
        if not callable(captured) or unit.job.config.build_capture is None:
            raise RuntimeError("project builds require execution capture")
        result = captured(
            command, workspace=workspace, working_directory=str(recipe["source_dir"]),
            environment=_probe_environment({**recipe, "build_system": action["build_system"]}),
            capture_directory=root / "execution-capture" / f"command-{ordinal:03d}",
            capture_config=unit.job.config.build_capture,
            scope=CaptureScope(unit.job.run_id, "job_project_build", unit.job.attempt_id,
                               build_unit_id, str(action["family"])),
            snapshot_files=snapshot_files)
        capture_identity, capture_gaps = _capture_identity(
            unit, result, build_unit_id=build_unit_id, family=str(action["family"]))
        gaps.extend(f"build command {ordinal} capture: {gap}" for gap in capture_gaps)
        logs = root / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        stdout, stderr = logs / f"command-{ordinal:03d}.stdout", logs / f"command-{ordinal:03d}.stderr"
        limit = int(unit.job.config.settings["output_bytes"])
        stdout_identity = _probe_stream(unit.job.run_root, stdout, result, "stdout", limit)
        stderr_identity = _probe_stream(unit.job.run_root, stderr, result, "stderr", limit)
        protected = root / "protected-commands" / f"{invocation[:24]}.json"
        protected.parent.mkdir(parents=True, exist_ok=True)
        protected_json(protected, {"schema": "appsec-review/protected-build-command/2",
            "argv": list(result.argv), "working_directory": str(recipe["source_dir"]),
            "environment": _probe_environment({**recipe, "build_system": action["build_system"]}),
            "access": "run-owned-protected"})
        try: protected.chmod(0o600)
        except OSError: pass
        command_receipts.append({"ordinal": ordinal,
            "attempt_identity": f"{unit.job.attempt_id}:{build_unit_id}:{attempt_number}",
            "command_identity": invocation,
            "argv_sha256": hashlib.sha256(canonical_json(list(result.argv))).hexdigest(),
            "exit_code": result.exit_code, "timed_out": result.timed_out,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "image_id": image["image_id"], "capture_limit": limit,
            "working_directory": str(recipe["source_dir"]),
            "environment_facts": {key: "set" for key in sorted(recipe.get("environment", {}))
                                  if not _SECRET_KEY.search(str(key))},
            "stdout": stdout_identity, "stderr": stderr_identity,
            "protected_argv": {"path": protected.relative_to(unit.job.run_root).as_posix(),
                               "sha256": file_sha256(protected), "size_bytes": protected.stat().st_size},
            "execution_capture": capture_identity})
        failed = result.timed_out or result.exit_code != 0
        unit.job.events.write("TOOL_INVOCATION_COMPLETED", unit_id=unit.unit_id, tool_invocation_id=invocation,
            tool_id="build-probe", retry_count=attempt_number - 1,
            tool_identity={"family": action["family"], "image_id": image["image_id"]},
            disposition="FAILED" if failed else "SUCCEEDED", result_count=0,
            gap_count=len(capture_gaps) + (1 if failed else 0),
            truncated=stdout_identity["truncated"] or stderr_identity["truncated"],
            duration_ms=int((time.monotonic() - started) * 1000))
        if safety.active() and (failed or capture_gaps or stdout_identity["truncated"]
                                or stderr_identity["truncated"]):
            atomic_json(root / "stopped-command.json", {
                "commands": command_receipts, "capture_gaps": capture_gaps,
                "failed": failed})
            safety.fail("build command or required execution capture failed", action="project_build")
        if failed:
            build_failed = True
            if result.timed_out or result.exit_code != 0:
                gaps.append(
                    f"build command {ordinal} {'timed out' if result.timed_out else f'exited {result.exit_code}'}")
            break
    if source_fingerprint(unit.job.target_root or Path()) != unit.job.source_fingerprint:
        raise ValueError("target changed during isolated probe execution")
    bookkeeping = BookkeepingExclusions()
    dispositions, build_output_gaps = _classify_probe_outputs(
        unit, workspace, before, recipe, str(action["family"]), str(action.get("build_system") or ""),
        bookkeeping)
    artifacts = _outputs(unit.job.run_root, workspace, before, None,
                         bookkeeping, dispositions=dispositions)
    output_gaps = _validate_expected_outputs(workspace, recipe, created_build_dir)
    gaps.extend(output_gaps)
    status = ("FAILED" if build_failed or output_gaps else
              "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED")
    receipt = {**base, "schema": SCHEMA, "executor_identity": EXECUTOR_IDENTITY,
               "recipe_identity": recipe_identity, "image_id": image["image_id"], "commands": command_receipts,
               "artifacts": artifacts, "excluded_bookkeeping": bookkeeping.document(),
               "build_output_dispositions": dispositions.document(),
               "build_output_gaps": build_output_gaps,
               "terminal_status": status,
               "probe_disposition": "FAILED" if status == "FAILED" else "PROBED", "gaps": gaps,
               "checkpoint_reused": False, "attempt_number": attempt_number}
    if safety.active() and output_gaps:
        atomic_json(root / "stopped-probe.json", receipt)
        safety.fail("build did not produce its required outputs", action="project_build")
    if status == "SUCCEEDED" and reusable:
        cache.parent.mkdir(parents=True, exist_ok=True)
        with FileLock(cache.parent / "probe.lock"):
            atomic_json(cache, {"schema": "appsec-review/build-probe-cache/1", "recipe_identity": recipe_identity,
                                "image_id": image["image_id"], "terminal_status": "SUCCEEDED"})
    return receipt


def _repair_cache(unit: UnitContext, base_recipe_identity: str) -> Path:
    identity = _probe_cache(unit, base_recipe_identity).parent.name
    return unit.job.metadata_root / "project-build-repairs" / identity / "accepted.json"


def _write_repair_cache(unit: UnitContext, base_identity: str, *,
                        candidate: Mapping[str, Any], repaired_image: Any,
                        provenance: Mapping[str, Any]) -> None:
    cache = _repair_cache(unit, base_identity)
    cache.parent.mkdir(parents=True, exist_ok=True)
    with FileLock(cache.parent / "repair.lock"):
        atomic_json(cache, {
            "schema": REPAIR_CACHE_SCHEMA,
            "base_recipe_identity": base_identity,
            "recipe": dict(candidate),
            "recipe_identity": repaired_image.recipe_identity,
            "image_id": repaired_image.image_id,
            "dockerfile_sha256": repaired_image.dockerfile_sha256,
            "dockerfile_path": repaired_image.dockerfile_path,
            **provenance,
        })


def _repair_author(unit: UnitContext, base_identity: str) -> dict[str, Any]:
    # The `refusal_fallback` record of an accepted repair that another model wrote, or nothing.
    value = json.loads(_repair_cache(unit, base_identity).read_text(encoding="utf-8"))
    return {"refusal_fallback": value["refusal_fallback"]} if "refusal_fallback" in value else {}


def _prospective_base_recipe_identity(unit: UnitContext, action: Mapping[str, Any],
                                      recipe: Mapping[str, Any], resolver: Any,
                                      profile: BuildProfile) -> str | None:
    recipe_with_system = {**recipe, "build_system": action["build_system"]}
    if hasattr(resolver, "definition"):
        identity, _dockerfile = resolver.definition(recipe_with_system, profile)
        return str(identity)
    if unit.job.target_root is not None and unit.job.target_root.is_dir():
        try:
            hashes = dependency_hashes(unit.job.target_root, recipe)
        except (OSError, ValueError):
            return None
        return project_recipe_identity(
            recipe_with_system, profile, hashes, releases=unit.job.review_policy.releases)
    return None


def _repair_validation_unit(action: Mapping[str, Any], recipe: Mapping[str, Any]) -> dict[str, Any]:
    documents = [{"path": str(path)} for path in recipe.get("dependency_files", ())]
    return {"build_unit_id": action["build_unit_id"], "family": action["family"],
            "root": action["root"], "build_system": action["build_system"],
            "markers": documents, "descriptor_package": {"documents": documents}}


def _probe_diagnostics(unit: UnitContext, receipt: Mapping[str, Any]) -> dict[str, Any]:
    command = receipt.get("commands", ())[-1] if receipt.get("commands") else {}
    result: dict[str, Any] = {
        "terminal_status": receipt.get("terminal_status"),
        "gaps": list(receipt.get("gaps", ()))[:20],
        "command": {key: command.get(key) for key in ("ordinal", "argv_sha256", "exit_code", "timed_out")},
    }
    for key in ("stdout", "stderr"):
        stream = command.get(key)
        relative = stream.get("path") if isinstance(stream, Mapping) else stream
        if not isinstance(relative, str):
            result[f"{key}_tail"] = ""
            continue
        path = (unit.job.run_root / relative).resolve()
        if unit.job.run_root.resolve() not in path.parents or not path.is_file() or path.is_symlink():
            raise ValueError("probe diagnostic path is invalid")
        result[f"{key}_tail"] = path.read_bytes()[-32768:].decode("utf-8", "replace")
    return result


def _repair_guidance(unit: UnitContext, family: str, model: Mapping[str, Any]) -> tuple[str, str, str, str]:
    repository = unit.job.repository_root
    prompt_root = repository / "pipeline" / "prompt-fragments"
    if not prompt_root.is_dir():
        prompt_root = (application_root("pipeline/prompt-fragments/personas/devops-engineer.md") /
                       "pipeline" / "prompt-fragments")
    persona = (prompt_root / "personas" / "devops-engineer.md").read_text(encoding="utf-8")
    role = (prompt_root / "roles" / f"build-engineer-{family}.md").read_text(encoding="utf-8")
    guidance = load_runtime_skill(repository, "build-image-repair", job_id="job_project_build").text
    from appsec_review.guidance.workers import publish_worker_guidance
    guidance, identity = publish_worker_guidance(
        repository, unit.job.run_root, "build_repair", family=family, model=model,
        texts={"persona": persona, "role": role, "procedure": guidance})
    return persona, role, guidance, identity


def _fit_repair_request_budget(request: ModelRequest) -> ModelRequest:
    from dataclasses import asdict, replace
    from appsec_review.inference.response_remediation import _bound_previous_response

    byte_cap = int(request.max_input_tokens) * 4
    if request.prior_response is None or len(canonical_json(asdict(request))) <= byte_cap:
        return request
    without_prev = replace(request, prior_response=None)
    if len(canonical_json(asdict(without_prev))) > byte_cap:
        return without_prev
    raw_prev = request.prior_response
    low, high = 64, len(raw_prev)
    best = without_prev
    while low <= high:
        mid = (low + high) // 2
        candidate = replace(request, prior_response=_bound_previous_response(raw_prev, max_chars=mid))
        if len(canonical_json(asdict(candidate))) <= byte_cap:
            best = candidate
            low = mid + 1
        else:
            high = mid - 1
    return best


# Where and how long an attempt ran says nothing about the repair, and differs each time the job runs.
_NOT_FOR_REPAIR_MODEL = frozenset({"refusal_fallback", "attempt_identity", "duration_ms", "streams"})


def _infer_repair(unit: UnitContext, *, action: Mapping[str, Any], recipe: Mapping[str, Any],
                  dockerfile: bytes, diagnostics: Mapping[str, Any], attempts: list[Mapping[str, Any]],
                  repair_number: int, infer: Infer,
                  bounds: BuildRepairBounds | None = None,
                  response_remediation_attempts: int | None = None,
                  provenance: dict[str, Any] | None = None) -> Mapping[str, Any]:
    """The next repair proposal. `provenance` receives `refusal_fallback` when another model wrote it."""
    model = unit.job.config.settings["model"]
    repair_bounds = (
        bounds if bounds is not None
        else parse_build_repair_bounds(unit.job.config.settings.get("repair_bounds"))
    )
    from dataclasses import replace
    from appsec_review.inference.cyber_filter import is_json_embedded_cyber_refusal
    from appsec_review.inference.errors import (
        CopilotRoutingError, ExecutionLimit, ModelOutputError, ProviderError, failure_category,
    )
    from appsec_review.inference.response_remediation import (
        emit_remediation_exhausted,
        emit_remediation_started,
        emit_remediation_succeeded,
        extract_output_fault_diagnostics,
        is_remediable_output_failure,
        resolve_response_remediation_attempts,
    )
    from appsec_review.runtime import execution_safety as safety
    from appsec_review.inference.execution import CallContext, Execution, RetryPolicy
    persona, role, guidance, guidance_sha = _repair_guidance(unit, str(action["family"]), model)
    summary = {
        "schema": "appsec-review/build-image-repair-request/1",
        "build_unit": {key: action.get(key) for key in
                       ("build_unit_id", "family", "root", "build_system")},
        "planning_package_hints": list(action.get("package_hints", ())),
        "accepted_recipe": {key: recipe.get(key) for key in
                            ("source_dir", "build_dir", "dependency_files", "configure_commands",
                             "build_commands", "expected_outputs", "network_required", "system_packages",
                             "environment", "image_repairs")},
        "repair_options": repair_options(recipe, str(action["build_system"]), bounds=repair_bounds),
        "repair_limits": repair_bounds.view(),
        "capability_limits": {
            "max_list_items": repair_bounds.max_system_packages,
            "max_text_chars": repair_bounds.max_reason_bytes,
        },
        "dockerfile": dockerfile.decode("utf-8", "replace"),
        "failure": diagnostics,
        "prior_attempts": [{key: value for key, value in item.items() if key not in _NOT_FOR_REPAIR_MODEL}
                           for item in attempts[-10:]],
        "guidance_bundle_sha256": guidance_sha,
    }
    base_request = ModelRequest(
        schema=REPAIR_SCHEMA, persona=persona, role=role, guidance=guidance, summary=summary,
        allowed_scanners=(), allowed_build_systems=(str(action["build_system"]),),
        allowed_components=(), allowed_paths=tuple(str(value) for value in recipe.get("dependency_files", ())),
        allowed_build_units=(str(action["build_unit_id"]),), provider=str(model["provider"]),
        model=str(model["model"]), reasoning=str(model["reasoning"]),
        max_input_tokens=int(model["max_input_tokens"]), max_output_tokens=int(model["max_output_tokens"]),
    )
    retries = int(model.get("retries", 0))
    timeout_seconds = int(model["timeout_seconds"])
    explicit_rem = (
        response_remediation_attempts
        if response_remediation_attempts is not None
        else model.get("response_remediation_attempts")
        if isinstance(model, Mapping) and "response_remediation_attempts" in model
        else unit.job.config.settings.get("response_remediation_attempts")
        if isinstance(unit.job.config.settings, Mapping) and "response_remediation_attempts" in unit.job.config.settings
        else None
    )
    has_resolved_cfg = any(
        (Path(unit.job.run_root) / rel).is_file()
        for rel in (
            Path("data") / "configuration" / "resolved-configuration.json",
            Path("data") / "configuration" / "resolved.json",
        )
    )
    if explicit_rem is not None or retries > 0 or ("retries" not in model and has_resolved_cfg):
        eff_remediation = resolve_response_remediation_attempts(
            explicit_rem,
            settings=unit.job.config.settings,
            run_root=unit.job.run_root,
        )
    else:
        eff_remediation = 0
    policy = RetryPolicy(retries + 1, True, True, True)
    call_ctx = CallContext(
        unit.job.run_root, unit.job.run_id, "job_project_build",
        unit.job.attempt_id, "repair", str(action["build_unit_id"]),
        build_unit_id=str(action["build_unit_id"]),
    )
    engine = Execution(timeout_seconds=max(1, policy.attempts) * timeout_seconds,
                       max_calls=policy.attempts,
                       guidance_sha256=guidance_sha,
                       context=call_ctx)
    request = base_request
    retry_reason: str | None = None
    last_error: BaseException | None = None
    attempt = 1
    rem_used = 0
    last_fault_cause: str | None = None
    while True:
        validation_errors: tuple[str, ...] = ()
        raw_out: str | None = None
        parsed_prop: Any = None
        try:
            result = engine.call(infer, request, timeout_seconds=timeout_seconds,
                                 retry_count=attempt - 1, retry_reason=retry_reason)
            raw_out = result.raw_response
            parsed_prop = result.proposal
            if result.raw_response is not None:
                atomic_bytes(unit.unit_root / str(action["build_unit_id"]) /
                             f"repair-{repair_number:03d}" / "model-response.txt",
                             result.raw_response.encode("utf-8")[:2 * 1024 * 1024])
            if is_json_embedded_cyber_refusal(result.proposal):
                raise ProviderError(
                    "Model emitted JSON-embedded cyber policy refusal",
                    retryable=True,
                    code="content_filter_json",
                )
            errors = validate_repair_proposal(result.proposal, recipe=recipe,
                                              build_system=str(action["build_system"]),
                                              bounds=repair_bounds)
            if errors:
                validation_errors = tuple(errors[:20])
                raise ModelOutputError("; ".join(errors), raw_response=result.raw_response)
            if rem_used > 0:
                emit_remediation_succeeded(
                    attempt=rem_used,
                    max_attempts=eff_remediation,
                    fault_cause_resolved=last_fault_cause or "schema_validation_error",
                    schema=REPAIR_SCHEMA,
                    role=role,
                    cell_id=str(action["build_unit_id"]),
                    provider=base_request.provider,
                    model=(engine.last_request or base_request).model,
                    context=call_ctx,
                    run_root=unit.job.run_root,
                    job_id="job_project_build",
                )
            if provenance is not None and engine.last_call_fallback is not None:
                provenance["refusal_fallback"] = engine.last_call_fallback
            return result.proposal
        except (ModelOutputError, CopilotRoutingError, ProviderError, TimeoutError, subprocess.TimeoutExpired, ExecutionLimit) as exc:
            if isinstance(exc, CopilotRoutingError) and (safety.active() or exc.__cause__ is not None):
                raise
            last_error = exc
            if (
                isinstance(exc, ModelOutputError)
                and is_remediable_output_failure(exc)
                and "byte bound" not in str(exc)
            ):
                diag = extract_output_fault_diagnostics(
                    validation_errors if validation_errors else exc,
                    raw_output=raw_out,
                    parsed_proposal=parsed_prop,
                    expected_schema=REPAIR_SCHEMA,
                )
                if not safety.active() and rem_used < eff_remediation:
                    engine.deadline.wait(policy.delay(attempt), sleep=engine.sleep)
                    if engine.calls >= engine.max_calls:
                        engine.extend_for_remediation(extra_calls=1, extra_timeout_seconds=timeout_seconds)
                    rem_used += 1
                    last_fault_cause = diag.fault_cause
                    emit_remediation_started(
                        attempt=rem_used,
                        max_attempts=eff_remediation,
                        fault_cause=diag.fault_cause,
                        error_count=len(diag.fault_reasons),
                        schema=REPAIR_SCHEMA,
                        role=role,
                        cell_id=str(action["build_unit_id"]),
                        provider=base_request.provider,
                        model=(engine.last_request or base_request).model,
                        context=call_ctx,
                        run_root=unit.job.run_root,
                        job_id="job_project_build",
                    )
                    retry_reason = failure_category(exc).value
                    request = _fit_repair_request_budget(
                        replace(
                            base_request,
                            repair_errors=diag.fault_reasons,
                            prior_response=diag.previous_response,
                            remediation_attempt=rem_used,
                        )
                    )
                    attempt += 1
                    continue
                if rem_used > 0:
                    emit_remediation_exhausted(
                        attempts_tried=rem_used,
                        last_fault_cause=last_fault_cause or diag.fault_cause,
                        schema=REPAIR_SCHEMA,
                        role=role,
                        cell_id=str(action["build_unit_id"]),
                        provider=base_request.provider,
                        model=(engine.last_request or base_request).model,
                        context=call_ctx,
                        run_root=unit.job.run_root,
                        job_id="job_project_build",
                    )
                raise
            if not engine.retry(attempt, exc, policy):
                if rem_used > 0:
                    emit_remediation_exhausted(
                        attempts_tried=rem_used,
                        last_fault_cause=last_fault_cause or "schema_validation_error",
                        schema=REPAIR_SCHEMA,
                        role=role,
                        cell_id=str(action["build_unit_id"]),
                        provider=base_request.provider,
                        model=(engine.last_request or base_request).model,
                        context=call_ctx,
                        run_root=unit.job.run_root,
                        job_id="job_project_build",
                    )
                raise
            retry_reason = failure_category(exc).value
            if rem_used == 0:
                request = base_request
            attempt += 1


def _probe_with_repairs(unit: UnitContext, entry: Mapping[str, Any], *, profile: BuildProfile,
                        resolver: Any, infer: Infer | None, executor_factory=None) -> dict[str, Any]:
    from appsec_review.runtime import execution_safety as safety
    safety.check_running()
    action, image = dict(entry["action"]), entry.get("image")
    first = _probe_one(unit, entry, executor_factory, attempt_number=1)
    safety.failed_result(first["terminal_status"] == "FAILED",
                         "initial project build failed; repair is disabled for this run", action="build.probe")
    accepted_recipe = action.get("recipe")
    attempts: list[dict[str, Any]] = [{
        "attempt_number": 1,
        "kind": ("reused-repair" if action.get("recipe_provenance") == "reused-image-repair"
                 else "default"),
        "recipe_identity": first.get("recipe_identity"),
        "image_id": first.get("image_id"), "terminal_status": first["terminal_status"],
        "gaps": list(first.get("gaps", ())),
        **({"refusal_fallback": entry["refusal_fallback"]} if "refusal_fallback" in entry else {}),
    }]
    if first["terminal_status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}:
        return {**first, "accepted_recipe": accepted_recipe, "accepted_image": image,
                "recipe_provenance": action.get("recipe_provenance", "accepted-inference"),
                "base_recipe_identity": entry.get("base_recipe_identity", first.get("recipe_identity")),
                "attempts": attempts, "repair_attempt_count": 0}
    model = unit.job.config.settings["model"]
    repair_limit = int(unit.job.config.settings["repair_attempts"])
    repair_bounds = parse_build_repair_bounds(unit.job.config.settings.get("repair_bounds"))
    if not bool(model["enabled"]) or infer is None:
        gap = ("build image repair model is disabled" if not bool(model["enabled"])
               else "build image repair model is unavailable")
        return {**first, "gaps": [*first["gaps"], gap], "attempts": attempts,
                "repair_attempt_count": 0, "accepted_recipe": accepted_recipe,
                "accepted_image": image, "recipe_provenance": action.get("recipe_provenance", "accepted-inference")}
    current_recipe = dict(accepted_recipe)
    diagnostics = _probe_diagnostics(unit, first)
    last_probe = first
    for repair_number in range(1, repair_limit + 1):
        repair_root = unit.unit_root / str(action["build_unit_id"]) / f"repair-{repair_number:03d}"
        attempt_started = time.monotonic()
        inference_pending = False
        fallback: dict[str, Any] = {}
        try:
            _identity, dockerfile = resolver.definition(
                {**current_recipe, "build_system": action["build_system"]}, profile)
            atomic_bytes(repair_root / "Dockerfile", dockerfile)
            inference_pending = True
            proposal = _infer_repair(unit, action=action, recipe=current_recipe, dockerfile=dockerfile,
                                     diagnostics=diagnostics, attempts=attempts,
                                     repair_number=repair_number, infer=infer,
                                     bounds=repair_bounds, provenance=fallback)
            inference_pending = False
            candidate = apply_repair(current_recipe, proposal, build_system=str(action["build_system"]),
                                     bounds=repair_bounds)
            errors = validate_build_recipe(candidate, _repair_validation_unit(action, candidate))
            if errors:
                raise ValueError("repaired build recipe is invalid: " + "; ".join(errors))
            current_recipe = candidate
            from appsec_review.jobs.build_topology_artifacts import bind_actions, guard_action
            candidate_action = bind_actions(
                unit.job.run_root, [{**action, "recipe": candidate,
                                      "recipe_provenance": "inference-image-repair"}],
                policy=unit.job.config.settings["build_selection"],
                releases=unit.job.review_policy.releases.view())[0]
            guard_action(unit.job.run_root, candidate_action,
                         releases=unit.job.review_policy.releases.view(), image_identity=profile.image_id)
            image_started = time.monotonic()
            repaired_image, stdout, stderr = resolver.resolve(
                {**candidate, "build_system": action["build_system"]}, profile)
            stream_limit = int(unit.job.config.settings["output_bytes"])
            image_streams = {
                "stdout": _retained_stream(unit.job.run_root, repair_root / "image-build.stdout", stdout, stream_limit),
                "stderr": _retained_stream(unit.job.run_root, repair_root / "image-build.stderr", stderr, stream_limit),
            }
            image_value = _image_dict(repaired_image, profile.user)
            guard_action(unit.job.run_root, {**candidate_action, "image": image_value},
                         releases=unit.job.review_policy.releases.view())
            candidate_entry = {"action": candidate_action, "image": image_value,
                               "terminal_status": "SUCCEEDED", "gaps": []}
            last_probe = _probe_one(unit, candidate_entry, executor_factory,
                                    attempt_number=repair_number + 1)
            attempts.append({"attempt_number": repair_number + 1, "kind": "inference-repair",
                             "repair_number": repair_number,
                             "recipe_identity": repaired_image.recipe_identity,
                             "image_id": repaired_image.image_id,
                             "dockerfile_sha256": repaired_image.dockerfile_sha256,
                             "dockerfile_path": repaired_image.dockerfile_path,
                             "system_packages": list(candidate["system_packages"]),
                             "image_repairs": dict(candidate.get("image_repairs", {})),
                             "attempt_identity": f"{unit.job.attempt_id}:{action['build_unit_id']}:repair:{repair_number}",
                             "command_identity": hashlib.sha256(canonical_json({"kind": "project-image-build",
                                 "recipe_identity": repaired_image.recipe_identity})).hexdigest(),
                             "duration_ms": int((time.monotonic() - image_started) * 1000),
                             "streams": image_streams,
                             "terminal_status": last_probe["terminal_status"],
                             "gaps": list(last_probe.get("gaps", ())), **fallback})
            if last_probe["terminal_status"] == "SUCCEEDED":
                base_identity = str(entry.get("base_recipe_identity") or first["recipe_identity"])
                cache = _repair_cache(unit, base_identity)
                cache.parent.mkdir(parents=True, exist_ok=True)
                with FileLock(cache.parent / "repair.lock"):
                    atomic_json(cache, {"schema": REPAIR_CACHE_SCHEMA,
                        "base_recipe_identity": base_identity, "recipe": candidate,
                        "recipe_identity": repaired_image.recipe_identity,
                        "image_id": repaired_image.image_id,
                        "dockerfile_sha256": repaired_image.dockerfile_sha256,
                        "dockerfile_path": repaired_image.dockerfile_path, **fallback})
                unit.job.events.write("PROJECT_IMAGE_REPAIR_ACCEPTED", unit_id=unit.unit_id,
                    build_unit_id=action["build_unit_id"], family=action["family"],
                    repair_attempt=repair_number, recipe_identity=repaired_image.recipe_identity,
                    image_id=repaired_image.image_id)
                return {**last_probe, "accepted_recipe": candidate, "accepted_image": image_value,
                        "recipe_provenance": "inference-image-repair",
                        "base_recipe_identity": base_identity, "attempts": attempts,
                        "repair_attempt_count": repair_number}
            diagnostics = _probe_diagnostics(unit, last_probe)
        except Exception as exc:
            from appsec_review.inference.errors import CopilotRoutingError, ExecutionLimit, ModelOutputError, ProviderError
            if inference_pending and not isinstance(
                    exc, (ExecutionLimit, ModelOutputError, CopilotRoutingError, ProviderError, TimeoutError, subprocess.TimeoutExpired)):
                raise
            stdout = exc.stdout if isinstance(exc, ProjectImageBuildError) else b""
            stderr = exc.stderr if isinstance(exc, ProjectImageBuildError) else str(exc).encode("utf-8")
            stream_limit = int(unit.job.config.settings["output_bytes"])
            image_streams = {
                "stdout": _retained_stream(unit.job.run_root, repair_root / "image-build.stdout", stdout, stream_limit),
                "stderr": _retained_stream(unit.job.run_root, repair_root / "image-build.stderr", stderr, stream_limit),
            }
            if isinstance(exc, ProjectImageBuildError):
                diagnostics = {"terminal_status": "FAILED", "error_class": type(exc).__name__,
                               "stdout_tail": stdout[-32768:].decode("utf-8", "replace"),
                               "stderr_tail": stderr[-32768:].decode("utf-8", "replace")}
            else:
                # A rejected proposal changed nothing: keep the probe failure the next repair must fix.
                diagnostics = {**_probe_diagnostics(unit, last_probe), "repair_error": {
                    "error_class": type(exc).__name__, "message": str(exc)[:4096]}}
            unavailable = isinstance(exc, ImagePreparationUnavailable)
            attempts.append({"attempt_number": repair_number + 1, "kind": "inference-repair",
                             "repair_number": repair_number,
                             "terminal_status": "BLOCKED" if unavailable else "FAILED",
                             "error_class": type(exc).__name__, "gaps": [str(exc)[:4096]],
                             "attempt_identity": f"{unit.job.attempt_id}:{action['build_unit_id']}:repair:{repair_number}",
                             "command_identity": hashlib.sha256(canonical_json({"kind": "project-image-build",
                                 "repair_number": repair_number, "family": action["family"]})).hexdigest(),
                             "duration_ms": int((time.monotonic() - attempt_started) * 1000),
                             "streams": image_streams,
                             "system_packages": list(current_recipe.get("system_packages", ())),
                             "image_repairs": dict(current_recipe.get("image_repairs", {})), **fallback})
            unit.job.events.write("PROJECT_IMAGE_REPAIR_BLOCKED" if unavailable else "PROJECT_IMAGE_REPAIR_FAILED",
                unit_id=unit.unit_id,
                build_unit_id=action["build_unit_id"], family=action["family"],
                repair_attempt=repair_number, error_class=type(exc).__name__)
            if unavailable:
                return {**last_probe, "terminal_status": "BLOCKED", "probe_disposition": "BLOCKED",
                        "gaps": [*last_probe.get("gaps", ()), str(exc)],
                        "accepted_recipe": accepted_recipe, "accepted_image": image,
                        "recipe_provenance": action.get("recipe_provenance", "accepted-inference"),
                        "attempts": attempts, "repair_attempt_count": repair_number}
    return {**last_probe, "terminal_status": "FAILED", "probe_disposition": "FAILED",
            "gaps": [*last_probe.get("gaps", ()),
                     f"build remained unavailable after {repair_limit} image repair attempts"],
            "accepted_recipe": current_recipe, "accepted_image": image,
            "recipe_provenance": action.get("recipe_provenance", "accepted-inference"),
            "attempts": attempts, "repair_attempt_count": repair_limit}


def _blocked_receipt(unit: UnitContext, action: Mapping[str, Any], gaps: Sequence[Any]) -> dict[str, Any]:
    """Return the receipt of a unit that could not be built; its siblings go on."""
    return {
        "build_unit_id": action["build_unit_id"], "family": action["family"],
        "root": action["root"], "build_system": action["build_system"],
        "terminal_status": "BLOCKED", "probe_disposition": "BLOCKED",
        "artifacts": [], "commands": [],
        "gaps": scoped_gaps(gaps, unit.unit_id, str(action["build_unit_id"]))}


def _execute_native_probe_with_repairs(
    unit: UnitContext,
    entry: Mapping[str, Any],
    *,
    executor_factory=None,
    image_resolver_factory=None,
    infer: Infer | None = None,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    from appsec_review.jobs.build_topology_artifacts import bind_actions, guard_action
    from appsec_review.jobs.job_language_build.job import _execute_one
    from appsec_review.runtime import execution_safety as safety

    safety.check_running()
    action = dict(entry["action"])
    build_unit_id = str(action["build_unit_id"])
    dispatch = _prepared_dispatch(unit, entry)
    plan_handoff = accepted_handoff(unit.job.run_root, "job_target_analysis_plan")
    if plan_handoff is None:
        raise ValueError("accepted job_target_analysis_plan handoff is required")
    plan_handoff_sha = plan_handoff.sha256
    try:
        first_receipt = _execute_one(
            unit, dispatch, {}, executor_factory,
            input_handoff_sha256=plan_handoff_sha)
    except BuildUnitRefused as error:
        unit.job.events.write("PROJECT_NATIVE_BUILD_REFUSED", unit_id=unit.unit_id,
                              build_unit_id=build_unit_id, reason=str(error))
        return _blocked_receipt(unit, action, [f"native build refused: {error}"]), None
    except (OSError, ValueError, RuntimeError) as error:
        atomic_json(unit.unit_root / build_unit_id / "failure.json", {
            "gaps": [producer_gap("producer_failed", str(error), scope_id=build_unit_id)],
            "terminal_status": "FAILED"})
        unit.job.events.write("PROJECT_NATIVE_BUILD_FAILED", unit_id=unit.unit_id,
                              build_unit_id=build_unit_id, error_type=type(error).__name__)
        raise ProjectBuildFailed(str(error)) from error

    initial_image_error = entry.get("initial_image_error")
    base_identity = str(entry.get("base_recipe_identity") or entry["image"]["recipe_identity"])
    if first_receipt.get("terminal_status") != "FAILED" and initial_image_error is None:
        return ({
            **first_receipt,
            "probe_disposition": "CAPTURED",
            "accepted_recipe": action["recipe"],
            "accepted_image": entry["image"],
            "recipe_provenance": action.get("recipe_provenance", "accepted-inference"),
            "base_recipe_identity": base_identity,
            "repair_attempt_count": 0,
            "repair_proposals_path": None,
        }, None)

    safety.failed_result(
        first_receipt.get("terminal_status") == "FAILED",
        "initial project build failed; repair is disabled for this run",
        action="build.probe",
    )
    model = unit.job.config.settings.get("model", {})
    model_enabled = bool(model.get("enabled", False)) if isinstance(model, Mapping) else False
    repair_limit = int(unit.job.config.settings.get("repair_attempts", 0))
    repair_bounds = parse_build_repair_bounds(unit.job.config.settings.get("repair_bounds"))
    if infer is None or not model_enabled or repair_limit <= 0:
        extra_gaps = list(first_receipt.get("gaps", ()))
        if initial_image_error is not None:
            extra_gaps.append(
                f"initial project image customization failed "
                f"({initial_image_error['error_class']}: {initial_image_error['message']})"
            )
        if not model_enabled and infer is not None:
            extra_gaps.append("build image repair model is disabled")
        status = str(first_receipt.get("terminal_status", "FAILED"))
        if status == "SUCCEEDED" and extra_gaps:
            status = "COMPLETED_WITH_GAPS"
        return ({
            **first_receipt,
            "terminal_status": status,
            "gaps": extra_gaps,
            "probe_disposition": "CAPTURED",
            "accepted_recipe": action["recipe"],
            "accepted_image": entry["image"],
            "recipe_provenance": action.get("recipe_provenance", "accepted-inference"),
            "base_recipe_identity": base_identity,
            "repair_attempt_count": 0,
            "repair_proposals_path": None,
        }, None)

    profiles = profiles_from_settings(unit.job.config.settings["profiles"])
    profile = profiles[str(action["recipe"].get("image_profile", "native"))]
    resolver = (
        image_resolver_factory(unit) if image_resolver_factory
        else ProjectImageResolver(
            metadata_root=unit.job.metadata_root,
            target_root=unit.job.target_root or Path(),
            releases=unit.job.review_policy.releases,
            run_root=unit.job.run_root,
            timeout_seconds=int(unit.job.config.settings["image_build_timeout_seconds"]),
            output_bytes=int(unit.job.config.settings["output_bytes"]),
        )
    )
    planning_action = dict(entry.get("initial_action") or action)
    probe_diag = _probe_diagnostics(unit, first_receipt)
    initial_failure_summary: dict[str, Any] | None = None
    if initial_image_error is not None:
        current_recipe = dict(planning_action["recipe"])
        initial_failure_summary = {
            "error_class": initial_image_error["error_class"],
            "message": initial_image_error["message"],
            "system_packages": list(initial_image_error.get("system_packages", ())),
            "stdout_tail": initial_image_error.get("stdout_tail", ""),
            "stderr_tail": initial_image_error.get("stderr_tail", ""),
        }
        attempts: list[dict[str, Any]] = [
            {
                "attempt_number": 0,
                "kind": "initial-image-build",
                "terminal_status": "FAILED",
                "error_class": initial_image_error["error_class"],
                "gaps": [initial_image_error["message"]],
                "system_packages": list(initial_image_error.get("system_packages", ())),
                "streams": dict(initial_image_error.get("streams", {})),
            },
            {
                "attempt_number": 1,
                "kind": "fallback-default-image",
                "recipe_identity": entry["image"]["recipe_identity"],
                "image_id": entry["image"]["image_id"],
                "terminal_status": first_receipt["terminal_status"],
                "gaps": list(first_receipt.get("gaps", ())),
            },
        ]
        diagnostics: dict[str, Any] = {
            **probe_diag,
            "initial_image_build_failure": initial_failure_summary,
        }
    else:
        current_recipe = dict(action["recipe"])
        attempts = [{
            "attempt_number": 1,
            "kind": ("reused-repair" if action.get("recipe_provenance") == "reused-image-repair"
                     else "default"),
            "recipe_identity": entry["image"]["recipe_identity"],
            "image_id": entry["image"]["image_id"],
            "terminal_status": first_receipt["terminal_status"],
            "gaps": list(first_receipt.get("gaps", ())),
            **({"refusal_fallback": entry["refusal_fallback"]} if "refusal_fallback" in entry else {}),
        }]
        diagnostics = probe_diag

    last_receipt = first_receipt
    executed_entry: dict[str, Any] | None = None
    proposals_log: list[dict[str, Any]] = []
    proposals_file = unit.unit_root / build_unit_id / "repair-proposals.json"
    proposals_rel: str | None = None
    stopped_reason: str | None = None
    repairs_run = 0
    stream_limit = int(unit.job.config.settings["output_bytes"])

    def write_proposals() -> str:
        atomic_json(proposals_file, {
            "schema": "appsec-review/build-image-repair-proposals/1",
            "build_unit_id": build_unit_id,
            "base_recipe_identity": base_identity,
            "proposals": proposals_log,
        })
        return proposals_file.relative_to(unit.job.run_root).as_posix()

    for repair_number in range(1, repair_limit + 1):
        repairs_run = repair_number
        repair_root = unit.unit_root / build_unit_id / f"repair-{repair_number:03d}"
        attempt_started = time.monotonic()
        inference_pending = False
        probe_executing = False
        proposal_record: dict[str, Any] = {"repair_number": repair_number}
        fallback: dict[str, Any] = {}
        try:
            if hasattr(resolver, "definition"):
                _identity, dockerfile = resolver.definition(
                    {**current_recipe, "build_system": action["build_system"]}, profile)
            else:
                dockerfile = f"FROM {profile.tag}\n".encode("utf-8")
            atomic_bytes(repair_root / "Dockerfile", dockerfile)
            inference_pending = True
            proposal = _infer_repair(
                unit, action=planning_action, recipe=current_recipe, dockerfile=dockerfile,
                diagnostics=diagnostics, attempts=attempts, repair_number=repair_number,
                infer=infer, bounds=repair_bounds, provenance=fallback)
            inference_pending = False
            proposal_record.update(proposal=dict(proposal), **fallback)
            atomic_json(repair_root / "proposal.json", dict(proposal))
            candidate = apply_repair(
                current_recipe, proposal, build_system=str(action["build_system"]),
                bounds=repair_bounds)
            errors = validate_build_recipe(
                candidate, _repair_validation_unit(planning_action, candidate))
            if errors:
                raise ValueError("repaired build recipe is invalid: " + "; ".join(errors))
            current_recipe = candidate
            candidate_action = bind_actions(
                unit.job.run_root,
                [{**planning_action, "recipe": candidate,
                  "recipe_provenance": "inference-image-repair"}],
                policy=unit.job.config.settings["build_selection"],
                releases=unit.job.review_policy.releases.view(),
            )[0]
            guard_action(unit.job.run_root, candidate_action,
                         releases=unit.job.review_policy.releases.view(),
                         image_identity=profile.image_id)
            image_started = time.monotonic()
            repaired_image, stdout, stderr = resolver.resolve(
                {**candidate, "build_system": action["build_system"]}, profile)
            image_streams = {
                "stdout": _retained_stream(
                    unit.job.run_root, repair_root / "image-build.stdout", stdout, stream_limit),
                "stderr": _retained_stream(
                    unit.job.run_root, repair_root / "image-build.stderr", stderr, stream_limit),
            }
            image_value = _image_dict(repaired_image, profile.user)
            guard_action(unit.job.run_root, {**candidate_action, "image": image_value},
                         releases=unit.job.review_policy.releases.view())
            candidate_entry = {
                "action": candidate_action,
                "image": image_value,
                "base_recipe_identity": base_identity,
                "attempt_identity": f"{unit.job.attempt_id}:{build_unit_id}:repair:{repair_number}",
                "command_identity": hashlib.sha256(canonical_json({
                    "kind": "project-image-build",
                    "recipe_identity": repaired_image.recipe_identity,
                })).hexdigest(),
                "duration_ms": int((time.monotonic() - image_started) * 1000),
                "streams": image_streams,
                "terminal_status": "SUCCEEDED",
                "gaps": [],
            }
            candidate_dispatch = _prepared_dispatch(unit, candidate_entry)
            probe_attempt_root = (
                unit.job.output_dir(PROBE_WORKSPACES, instance=sanitize_instance_slug(build_unit_id))
                / f"probes-{unit.job.attempt_id}"
            )
            if probe_attempt_root.exists():
                shutil.rmtree(probe_attempt_root)
            probe_executing = True
            last_receipt = _execute_one(
                unit, candidate_dispatch, {}, executor_factory,
                input_handoff_sha256=plan_handoff_sha)
            probe_executing = False
            executed_entry = candidate_entry
            proposal_record["terminal_status"] = last_receipt["terminal_status"]
            proposals_log.append(proposal_record)
            proposals_rel = write_proposals()
            attempts.append({
                "attempt_number": len(attempts) + 1,
                "kind": "inference-repair",
                "repair_number": repair_number,
                "recipe_identity": repaired_image.recipe_identity,
                "image_id": repaired_image.image_id,
                "dockerfile_sha256": repaired_image.dockerfile_sha256,
                "dockerfile_path": repaired_image.dockerfile_path,
                "system_packages": list(candidate["system_packages"]),
                "image_repairs": dict(candidate.get("image_repairs", {})),
                "attempt_identity": candidate_entry["attempt_identity"],
                "command_identity": candidate_entry["command_identity"],
                "duration_ms": candidate_entry["duration_ms"],
                "streams": image_streams,
                "terminal_status": last_receipt["terminal_status"],
                "gaps": list(last_receipt.get("gaps", ())),
                **fallback,
            })
            if last_receipt["terminal_status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}:
                if last_receipt["terminal_status"] == "SUCCEEDED":
                    _write_repair_cache(
                        unit, base_identity, candidate=candidate, repaired_image=repaired_image,
                        provenance=fallback)
                unit.job.events.write(
                    "PROJECT_IMAGE_REPAIR_ACCEPTED", unit_id=unit.unit_id,
                    build_unit_id=build_unit_id, family=action["family"],
                    repair_attempt=repair_number,
                    recipe_identity=repaired_image.recipe_identity,
                    image_id=repaired_image.image_id)
                return ({
                    **last_receipt,
                    "probe_disposition": "CAPTURED",
                    "accepted_recipe": candidate,
                    "accepted_image": image_value,
                    "recipe_provenance": "inference-image-repair",
                    "base_recipe_identity": base_identity,
                    "attempts": attempts,
                    "repair_attempt_count": repair_number,
                    "repair_proposals_path": proposals_rel,
                }, candidate_entry)
            diagnostics = _probe_diagnostics(unit, last_receipt)
        except Exception as exc:
            from appsec_review.inference.errors import CopilotRoutingError, ExecutionLimit, ModelOutputError, ProviderError
            if inference_pending and not isinstance(
                    exc, (ExecutionLimit, ModelOutputError, CopilotRoutingError, ProviderError, TimeoutError, subprocess.TimeoutExpired)):
                raise
            if (probe_executing and isinstance(exc, (OSError, ValueError, RuntimeError))
                    and not isinstance(exc, BuildUnitRefused)):
                atomic_json(unit.unit_root / build_unit_id / "failure.json", {
                    "gaps": [producer_gap("producer_failed", str(exc), scope_id=build_unit_id)],
                    "terminal_status": "FAILED"})
                unit.job.events.write("PROJECT_NATIVE_BUILD_FAILED", unit_id=unit.unit_id,
                                      build_unit_id=build_unit_id, error_type=type(exc).__name__)
                raise ProjectBuildFailed(str(exc)) from exc
            stdout = exc.stdout if isinstance(exc, ProjectImageBuildError) else b""
            stderr = exc.stderr if isinstance(exc, ProjectImageBuildError) else str(exc).encode("utf-8")
            image_streams = {
                "stdout": _retained_stream(
                    unit.job.run_root, repair_root / "image-build.stdout", stdout, stream_limit),
                "stderr": _retained_stream(
                    unit.job.run_root, repair_root / "image-build.stderr", stderr, stream_limit),
            }
            proposal_record["error"] = {
                "error_class": type(exc).__name__,
                "message": str(exc)[:4096],
            }
            proposals_log.append(proposal_record)
            proposals_rel = write_proposals()
            if isinstance(exc, ProjectImageBuildError):
                diagnostics = {
                    "terminal_status": "FAILED",
                    "error_class": type(exc).__name__,
                    "stdout_tail": stdout[-32768:].decode("utf-8", "replace"),
                    "stderr_tail": stderr[-32768:].decode("utf-8", "replace"),
                }
            else:
                base_diag = _probe_diagnostics(unit, last_receipt)
                if executed_entry is None and initial_failure_summary is not None:
                    base_diag = {**base_diag, "initial_image_build_failure": initial_failure_summary}
                diagnostics = {
                    **base_diag,
                    "repair_error": {"error_class": type(exc).__name__, "message": str(exc)[:4096]},
                }
            unavailable = isinstance(exc, ImagePreparationUnavailable)
            attempts.append({
                "attempt_number": len(attempts) + 1,
                "kind": "inference-repair",
                "repair_number": repair_number,
                "terminal_status": "BLOCKED" if unavailable else "FAILED",
                "error_class": type(exc).__name__,
                "gaps": [str(exc)[:4096]],
                "attempt_identity": f"{unit.job.attempt_id}:{build_unit_id}:repair:{repair_number}",
                "command_identity": hashlib.sha256(canonical_json({
                    "kind": "project-image-build",
                    "repair_number": repair_number,
                    "family": action["family"],
                })).hexdigest(),
                "duration_ms": int((time.monotonic() - attempt_started) * 1000),
                "streams": image_streams,
                "system_packages": list(current_recipe.get("system_packages", ())),
                "image_repairs": dict(current_recipe.get("image_repairs", {})),
                **fallback,
            })
            unit.job.events.write(
                "PROJECT_IMAGE_REPAIR_BLOCKED" if unavailable else "PROJECT_IMAGE_REPAIR_FAILED",
                unit_id=unit.unit_id, build_unit_id=build_unit_id, family=action["family"],
                repair_attempt=repair_number, error_class=type(exc).__name__)
            if unavailable:
                final_entry = executed_entry or entry
                return ({
                    **last_receipt,
                    "terminal_status": "BLOCKED",
                    "probe_disposition": "BLOCKED",
                    "gaps": [*last_receipt.get("gaps", ()), str(exc)],
                    "accepted_recipe": final_entry["action"]["recipe"],
                    "accepted_image": final_entry["image"],
                    "recipe_provenance": final_entry["action"].get("recipe_provenance", "accepted-inference"),
                    "base_recipe_identity": base_identity,
                    "attempts": attempts,
                    "repair_attempt_count": repairs_run,
                    "repair_proposals_path": proposals_rel,
                }, executed_entry)
            if isinstance(exc, RepairStopped) and exc.reason_code == "not_image_repairable":
                stopped_reason = f"build image repair stopped after attempt {repair_number}: {exc}"
                break

    final_entry = executed_entry or entry
    final_gaps = list(last_receipt.get("gaps", ()))
    if executed_entry is None and initial_image_error is not None:
        final_gaps.append(
            f"initial project image customization failed "
            f"({initial_image_error['error_class']}: {initial_image_error['message']})"
        )
    final_gaps.append(
        stopped_reason or f"build remained unavailable after {repairs_run} image repair attempts"
    )
    final_status = (
        "COMPLETED_WITH_GAPS"
        if last_receipt.get("terminal_status") in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}
        else "FAILED"
    )
    return ({
        **last_receipt,
        "terminal_status": final_status,
        "probe_disposition": "CAPTURED",
        "gaps": final_gaps,
        "accepted_recipe": final_entry["action"]["recipe"],
        "accepted_image": final_entry["image"],
        "recipe_provenance": final_entry["action"].get("recipe_provenance", "accepted-inference"),
        "base_recipe_identity": base_identity,
        "attempts": attempts,
        "repair_attempt_count": repairs_run,
        "repair_proposals_path": proposals_rel,
    }, executed_entry)


def load_accepted_builds(run_root: Path, *, for_execution: bool = False,
                         families: Collection[str] | None = None) -> Mapping[str, Any]:
    """Load the accepted dispatches; ``for_execution`` also guards them against the accepted plan.

    ``families`` limits that guard to the dispatches the caller will execute. The returned document
    is always complete, so a caller that passes it must not execute any other family.
    """
    accepted = accepted_handoff(run_root, "job_project_build")
    if accepted is None:
        raise ValueError("job_project_build has no accepted handoff")
    resolved = resolve_artifact_inputs(run_root, PROJECT_BUILD_DISPATCH)
    path: Path | None = None
    artifact_sha: str | None = None
    if resolved:
        entries = resolved.values() if isinstance(resolved, Mapping) else resolved
        candidates = sorted(
            candidate.resolve()
            for entry in entries
            for item_path in ((entry.path if hasattr(entry, "path") else entry),)
            for candidate in (
                [item_path] if item_path.is_file() else list(item_path.glob("*.json"))
            )
            if candidate.is_file() and not candidate.resolve().is_symlink()
        )
        preferred = [c for c in candidates if c.name == "accepted-project-build-dispatch.json"]
        if preferred or candidates:
            path = (preferred or candidates)[0].resolve()
            artifact_sha = file_sha256(path)
    if path is None:
        artifact = accepted.get("outputs", {}).get("acceptance.publish_handoff", {}).get("artifact")
        if not isinstance(artifact, Mapping):
            raise ValueError("project-build artifact path is invalid")
        path = (run_root / str(artifact.get("path", ""))).resolve()
        if run_root.resolve() not in path.parents or not path.is_file() or path.is_symlink():
            raise ValueError("project-build artifact path is invalid")
        artifact_sha = file_sha256(path)
        if artifact_sha != artifact.get("sha256"):
            raise ValueError("project-build artifact identity changed")
    assert artifact_sha is not None
    document = json.loads(path.read_text(encoding="utf-8"))
    if document.get("schema") != SCHEMA:
        raise ValueError("project-build dispatch schema is unsupported")
    for receipt in document["probe_receipts"]:
        # A Windows script build runs outside the Linux sandbox and has no enforcement record.
        if (not is_windows_script_receipt(receipt) and receipt.get("family") == "native"
                and receipt.get("commands")):
            proofs = receipt.get("enforcement", ())
            if len(proofs) != 1:
                raise ValueError("native build must retain exactly one captured enforcement record")
            validate_enforcement(proofs[0], dispatch=receipt)
    if type(for_execution) is not bool:
        raise ValueError("project-build execution reader mode must be explicit")
    if for_execution:
        from appsec_review.jobs.build_topology_artifacts import AcceptedPlanReader, guard_cache_action
        reader = AcceptedPlanReader(run_root)
        for dispatch in document.get("build_dispatches", ()):
            if families is None or dispatch.get("family") in families:
                guard_cache_action(run_root, dispatch, graph=document["execution_graph"], reader=reader)
    handoff_sha = str(accepted.get("attempt_id") or accepted.get("handoff_sha256") or artifact_sha)
    return {**document, "project_build_handoff_sha256": handoff_sha,
            "project_build_artifact_sha256": artifact_sha}


def configured_windows_build_script_recipe(unit_config_settings: Mapping[str, Any]) -> dict[str, Any] | None:
    if not isinstance(unit_config_settings, Mapping):
        raise ValueError("unit_config_settings must be a mapping")
    ws = parse_windows_build_script(unit_config_settings.get("windows_build_script"), allow_host_paths=True)
    if ws is None:
        multi = parse_windows_build_scripts(unit_config_settings.get("windows_build_scripts"), allow_host_paths=True)
        ws = multi[0] if multi else None
    if ws is None:
        return None
    return {
        "id": ws.id,
        "configure_commands": [list(ws.clean_command)] if ws.clean_command else [],
        "build_commands": [build_windows_script_argv(ws)],
        "source_root": ws.source_root,
        "working_directory": ws.working_directory,
        "environment": dict(ws.environment),
        "timeout_seconds": ws.timeout_seconds,
        "provenance": "operator-windows-build-script",
    }


def _validate_config(context, _result) -> None:
    from appsec_review.config.unity import parse_unity_build_settings
    parse_unity_build_settings(context.config.settings.get("unity"))
    parse_windows_msvc(context.config.settings.get("windows_msvc"))
    parse_windows_build_script(context.config.settings.get("windows_build_script"), allow_host_paths=True)
    parse_windows_build_scripts(context.config.settings.get("windows_build_scripts"), allow_host_paths=True)
    parse_cmake_recipe_preference(context.config.settings.get("cmake_recipe_preference"))
    parse_build_repair_bounds(context.config.settings.get("repair_bounds"))
    expected = ("plan", "image", "static_dispatch", "probe", "build_dispatch", "acceptance")
    if tuple(context.config.steps) != expected:
        raise ValueError("project-build topology does not match central configuration")
    task_sets = {"plan": ("load_recipes",), "image": BUILD_FAMILIES, "static_dispatch": STATIC_LANES,
                 "probe": BUILD_FAMILIES, "build_dispatch": BUILD_FAMILIES, "acceptance": ("publish_handoff",)}
    for step, tasks in task_sets.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"project-build task order mismatch: {step}")
    profiles = set(profiles_from_settings(context.config.settings.get("profiles")))
    if profiles != {*BUILD_FAMILIES, "android"}:
        raise ValueError("project-build profiles must cover every build family")
    if type(context.config.settings.get("force_buildability_probe")) is not bool:
        raise ValueError("force_buildability_probe must be boolean")
    repair_attempts = context.config.settings.get("repair_attempts")
    if type(repair_attempts) is not int or not 3 <= repair_attempts <= 10:
        raise ValueError("repair_attempts must be an integer between 3 and 10")
    model = context.config.settings.get("model")
    required_model = {"enabled", "provider", "model", "reasoning", "max_input_tokens",
                      "max_output_tokens", "timeout_seconds"}
    optional_model = {"retries", "response_remediation_attempts"}
    if (not isinstance(model, Mapping)
            or not required_model <= set(model)
            or not set(model) <= (required_model | optional_model)):
        raise ValueError("project-build repair model settings are invalid")
    if any(not isinstance(model[key], str) or not model[key].strip()
           for key in ("provider", "model", "reasoning")):
        raise ValueError("project-build repair model identity fields must be non-empty strings")
    if type(model["enabled"]) is not bool:
        raise ValueError("project-build repair model enabled must be boolean")
    if any(type(model[key]) is not int or model[key] <= 0 for key in
           ("max_input_tokens", "max_output_tokens", "timeout_seconds")):
        raise ValueError("project-build repair model limits must be positive integers")
    if "retries" in model and (type(model["retries"]) is not int or not 0 <= model["retries"] <= 10):
        raise ValueError("project-build repair model retries must be an integer between 0 and 10")
    if "response_remediation_attempts" in model and (
        type(model["response_remediation_attempts"]) is not int
        or not 0 <= model["response_remediation_attempts"] <= 16
    ):
        raise ValueError("project-build repair response_remediation_attempts must be an integer between 0 and 16")


def _image_dict(image: Any, user: str) -> dict[str, Any]:
    return {key: getattr(image, key) for key in image.__slots__} | {"user": user,
            "terminal_status": "SUCCEEDED", "gaps": []}


def _reuse_accepted_repair(unit: UnitContext, action: Mapping[str, Any], base_identity: str,
                           resolver: Any, profile: BuildProfile) -> tuple[dict[str, Any], dict[str, Any]] | None:
    from appsec_review.jobs.build_topology_artifacts import bind_actions, guard_action
    guard_action(unit.job.run_root, action, releases=unit.job.review_policy.releases.view(),
                 image_identity=profile.image_id)
    reusable, reason = unit.job.review_policy.releases.require("platform", "build_toolchain", "validation")
    if not reusable:
        unit.job.events.write("CHECKPOINT_MISSED", scope_id=action["build_unit_id"],
                              action="image_repair", reason=reason)
        return None
    cache = _repair_cache(unit, base_identity)
    if not cache.is_file():
        return None
    with FileLock(cache.parent / "repair.lock"):
        value = json.loads(cache.read_text(encoding="utf-8"))
    recipe = value.get("recipe")
    if (value.get("schema") != REPAIR_CACHE_SCHEMA or value.get("base_recipe_identity") != base_identity or
            not isinstance(recipe, Mapping)):
        raise ValueError("accepted build image repair cache is invalid")
    repair_bounds = parse_build_repair_bounds(unit.job.config.settings.get("repair_bounds"))
    recorded_repair_errors = (
        image_repair_errors(recipe, str(action["build_system"]), bounds=repair_bounds)
        if "image_repairs" in recipe
        else list(validate_repair_proposal(
            {
                "schema": REPAIR_SCHEMA,
                "system_packages": list(recipe.get("system_packages", ())),
                "environment": {},
                "package_manager": None,
                "dependency_restores": [],
                "reason": "recorded image repair",
            },
            recipe=recipe,
            build_system=str(action["build_system"]),
            bounds=repair_bounds,
        ))
    )
    errors = list(dict.fromkeys([
        *validate_build_recipe(recipe, _repair_validation_unit(action, recipe)),
        *recorded_repair_errors,
    ]))
    if errors:
        raise ValueError("accepted build image repair recipe is invalid: " + "; ".join(errors))
    replaced = bind_actions(
        unit.job.run_root, [{**dict(action), "recipe": dict(recipe)}],
        policy=unit.job.config.settings["build_selection"],
        releases=unit.job.review_policy.releases.view())[0]
    guard_action(unit.job.run_root, replaced, releases=unit.job.review_policy.releases.view(),
                 image_identity=profile.image_id)
    try:
        image, _stdout, _stderr = resolver.resolve({**recipe, "build_system": action["build_system"]}, profile)
    except ImagePreparationUnavailable as error:
        unit.job.events.write("CHECKPOINT_MISSED", scope_id=str(action["build_unit_id"]),
                              action="image_repair", reason=str(error))
        return None
    if (image.recipe_identity != value.get("recipe_identity") or
            image.dockerfile_sha256 != value.get("dockerfile_sha256") or
            image.dockerfile_path != value.get("dockerfile_path")):
        raise ValueError("accepted build image repair identity changed")
    if image.image_id != value.get("image_id"):
        return None  # A rebuilt image must pass the default/repair probe sequence before acceptance.
    guard_action(unit.job.run_root, {**replaced, "image": _image_dict(image, profile.user)},
                 releases=unit.job.review_policy.releases.view())
    return ({**replaced, "recipe_provenance": "reused-image-repair"},
            _image_dict(image, profile.user))


def _deterministic_native_recipe(unit: UnitContext, action: Mapping[str, Any]) -> Mapping[str, Any] | None:
    # A selected recipe's directory, target/options and output requirements are one
    # contract. The marker-derived default is only a fallback, not a rewrite.
    return None if action.get("recipe") is not None else _full_cmake_recipe(unit, action)


def _full_cmake_recipe(unit: UnitContext, action: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """The offline build of every default target, derived from the accepted CMake marker alone."""
    if action.get("family") != "native" or action.get("build_system") != "cmake":
        return None
    root = str(action["root"])
    source = _safe_root(unit.job.target_root or Path(), root)
    marker = source / "CMakeLists.txt"
    if not marker.is_file() or marker.is_symlink():
        return None
    build_dir = "build" if root == "." else f"{root}/build"
    marker_path = "CMakeLists.txt" if root == "." else f"{root}/CMakeLists.txt"
    recipe = {"schema": "appsec-review/build-recipe/1", "build_unit_id": action["build_unit_id"],
              "image_profile": "native", "source_dir": root, "build_dir": build_dir,
              "system_packages": [], "environment": {}, "dependency_files": [marker_path],
              "configure_commands": [["cmake", "-G", "Ninja", "-S", root, "-B", build_dir,
                                        "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
                                        "-DCMAKE_BUILD_TYPE=RelWithDebInfo"]],
              "build_commands": [["cmake", "--build", build_dir, "--parallel", "2"]],
              "expected_outputs": [build_dir],
              "network_required": False,
              "reason": "Deterministic offline CMake recipe derived from the accepted CMake build marker."}
    pseudo_unit = {"build_unit_id": action["build_unit_id"], "family": "native", "root": root,
                   "build_system": "cmake", "markers": [{"path": marker_path}],
                   "descriptor_package": {"documents": [{"path": marker_path}]}}
    errors = validate_build_recipe(recipe, pseudo_unit)
    if errors:
        raise ValueError("deterministic native recipe is invalid: " + "; ".join(errors))
    return recipe


def _replace_planner_cmake_recipes(
    unit: UnitContext, actions: Sequence[Mapping[str, Any]], bound: list[dict[str, Any]], *,
    planned: set[str], preference: str, bind,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Use the offline full build where the planner's CMake recipe is refused or not preferred.

    The accepted refinement judges both recipes, so a replacement never trades a build the
    rules admit for one they refuse. An admitted recipe stays exactly as planned unless the
    operator prefers the full build.
    """
    from appsec_review.jobs.build_topology_artifacts import load_refinement

    def blockers(values: Sequence[Mapping[str, Any]]) -> dict[str, list[str]]:
        refinement = load_refinement(unit.job.run_root, values[0]["topology_refinement"])
        return {item["build_unit_id"]: list(item["blockers"]) for item in refinement["units"]}

    if not planned:
        return bound, []
    refused = blockers(bound)
    full_builds = {
        action["build_unit_id"]: recipe for action in actions
        if action["build_unit_id"] in planned
        and (refused[action["build_unit_id"]] or preference == "full_build")
        and (recipe := _full_cmake_recipe(unit, action)) is not None
    }
    if not full_builds:
        return bound, []

    def replace(uids: set[str]) -> list[dict[str, Any]]:
        return bind([
            {**action, "recipe": dict(full_builds[action["build_unit_id"]]),
             "recipe_provenance": "deterministic-cmake-marker"}
            if action["build_unit_id"] in uids else action
            for action in actions
        ])

    result = replace(set(full_builds))
    unusable = blockers(result)
    accepted = {uid for uid in full_builds if not unusable[uid]}
    if accepted != set(full_builds):
        result = replace(accepted) if accepted else bound
    planner_recipes = {action["build_unit_id"]: action["recipe"] for action in actions}
    records = []
    for uid in sorted(full_builds):
        record = {
            "build_unit_id": uid,
            "outcome": "replaced" if uid in accepted else "kept",
            "reason": "planner_recipe_refused" if refused[uid] else "full_build_preferred",
            "planner_recipe_blockers": refused[uid],
            "full_build_blockers": unusable[uid],
            "planner_recipe": dict(planner_recipes[uid]),
            "planner_recipe_sha256": hashlib.sha256(canonical_json(planner_recipes[uid])).hexdigest(),
        }
        records.append(record)
        unit.job.events.write(
            "CMAKE_RECIPE_SELECTED", unit_id=unit.unit_id,
            **{key: value for key, value in record.items() if key != "planner_recipe"})
    return result, records


_PHP_EXTENSION = re.compile(r"PHP_NEW_EXTENSION\(\s*\[?([A-Za-z_][A-Za-z0-9_]{0,63})\]?")
_PHP_ARGUMENT = re.compile(r"PHP_ARG_(ENABLE|WITH)\(\s*\[?([A-Za-z_][A-Za-z0-9_-]{0,63})\]?")


def _deterministic_phpize_recipe(unit: UnitContext, action: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """The phpize extension lifecycle (phpize, configure, make) from the accepted config.m4."""
    if action.get("family") != "php" or action.get("build_system") != "phpize":
        return None
    root = str(action["root"])
    source = _safe_root(unit.job.target_root or Path(), root)
    marker = source / "config.m4"
    if not marker.is_file() or marker.is_symlink() or marker.stat().st_size > 64 * 1024:
        return None
    text = marker.read_text(encoding="utf-8", errors="replace")
    extension, argument = _PHP_EXTENSION.search(text), _PHP_ARGUMENT.search(text)
    if extension is None:
        return None
    marker_path = "config.m4" if root == "." else f"{root}/config.m4"
    configure = ["./configure"]
    if argument is not None:
        configure.append(f"--{'enable' if argument.group(1) == 'ENABLE' else 'with'}-{argument.group(2)}")
    module = f"modules/{extension.group(1)}.so"
    recipe = {"schema": "appsec-review/build-recipe/1", "build_unit_id": action["build_unit_id"],
              "image_profile": "php", "source_dir": root, "build_dir": root,
              "system_packages": [], "environment": {}, "dependency_files": [marker_path],
              "configure_commands": [["phpize"], configure],
              "build_commands": [["make", "-j1"]],
              "expected_outputs": [module if root == "." else f"{root}/{module}"],
              "network_required": False,
              "reason": "Deterministic offline phpize extension recipe derived from the accepted config.m4."}
    pseudo_unit = {"build_unit_id": action["build_unit_id"], "family": "php", "root": root,
                   "build_system": "phpize", "markers": [{"path": marker_path}],
                   "descriptor_package": {"documents": [{"path": marker_path}]}}
    errors = validate_build_recipe(recipe, pseudo_unit)
    if errors:
        raise ValueError("deterministic phpize recipe is invalid: " + "; ".join(errors))
    return recipe


def _deterministic_jvm_recipe(unit: UnitContext, action: Mapping[str, Any]) -> Mapping[str, Any] | None:
    if action.get("family") != "java" or action.get("build_system") != "javac":
        return None
    root = str(action["root"])
    source = _safe_root(unit.job.target_root or Path(), root)
    target = (unit.job.target_root or Path()).resolve(strict=True)
    sources = sorted(path for path in source.rglob("*")
                     if path.is_file() and not path.is_symlink() and path.suffix.lower() in {".java", ".kt"})
    if not sources or len(sources) > 60:
        return None

    target_paths = [path.relative_to(target).as_posix() for path in sources]
    local_paths = [path.relative_to(source).as_posix() for path in sources]
    java_sources = [path for path in local_paths if path.endswith(".java")]
    kotlin_sources = [path for path in local_paths if path.endswith(".kt")]
    build_dir = "build" if root == "." else f"{root}/build"
    classes_dir = "build/classes" if root == "." else f"{root}/build/classes"
    jar_path = "build/appsec-review.jar" if root == "." else f"{root}/build/appsec-review.jar"

    commands: list[list[str]] = []
    if kotlin_sources:
        commands.append(["kotlinc", *kotlin_sources, *java_sources, "-d", "build/classes"])
    if java_sources:
        javac = ["javac"]
        if kotlin_sources:
            javac.extend(["-classpath", "build/classes"])
        commands.append([*javac, "-d", "build/classes", *java_sources])
    commands.append(["jar", "--create", "--file", "build/appsec-review.jar", "-C", "build/classes", "."])
    # The pinned Java profile image owns the JDK and the Kotlin compiler. A deterministic recipe
    # must not name apt packages (planning strips them, leaving the first probe without the
    # toolchain they implied) or a JAVA_HOME that only exists after such a repair.
    recipe = {
        "schema": "appsec-review/build-recipe/1", "build_unit_id": action["build_unit_id"],
        "image_profile": "java", "source_dir": root, "build_dir": build_dir,
        "system_packages": [],
        "environment": {}, "dependency_files": target_paths,
        "configure_commands": [], "build_commands": commands,
        "expected_outputs": [classes_dir, jar_path], "network_required": False,
        "reason": "Deterministic offline JVM compilation derived from bounded Java/Kotlin source markers.",
    }
    pseudo_unit = {
        "build_unit_id": action["build_unit_id"], "family": "java", "root": root,
        "build_system": "javac", "markers": [{"path": path} for path in target_paths],
        "descriptor_package": {"documents": [{"path": path} for path in target_paths]},
    }
    errors = validate_build_recipe(recipe, pseudo_unit)
    if errors:
        raise ValueError("deterministic JVM recipe is invalid: " + "; ".join(errors))
    return recipe

def _prepared_dispatch(unit: UnitContext, entry: Mapping[str, Any]) -> dict[str, Any]:
    action, image = entry["action"], entry["image"]
    from appsec_review.jobs.build_topology_artifacts import guard_action
    bound = guard_action(unit.job.run_root, {**action, "image": image},
                         releases=unit.job.review_policy.releases.view())
    return {
        **action, "workflow": "lang_jobflow_build", "image": image,
        "recipe_identity": image["recipe_identity"], "source_fingerprint": unit.job.source_fingerprint,
        "preparation_identity": hashlib.sha256(canonical_json(entry)).hexdigest(),
        "execution_mode": "iterative", "build_dependencies": list(action.get("build_dependencies", ())),
        "execution_owner": "job_language_build",
        "capabilities": ["build", "binary"] if "windows_msvc" in bound else list(_BUILD_CAPABILITIES[action["family"]]),
        "target_annotation": [{key: proof[key] for key in ("proof_kind", "status", "unresolved_inputs")}
                              for proof in bound["enforcement"]],
    }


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


def _matching_windows_script(
    action: Mapping[str, Any], win_scripts: Sequence[WindowsBuildScriptSettings]
) -> WindowsBuildScriptSettings | None:
    if action.get('family') not in {'native', 'dotnet'}:
        return None
    if action.get('build_system') in {'unity', 'windows_script'} or 'windows_msvc' in action:
        return None
    act_root = str(action.get('root') or '.').replace('\\', '/').strip('/') or '.'
    for ws in win_scripts:
        if ws.family != action.get('family'):
            continue
        ws_root = ws.target_root.replace('\\', '/').strip('/') or '.'
        if ws_root == '.' or act_root == ws_root or act_root.startswith(ws_root + '/'):
            return ws
    return None


def build_job(*, executor_factory=None, image_resolver_factory=None, unity_executor_factory=None,
              windows_script_executor_factory=None, infer: Infer | None = None) -> Job:
    def plan(unit: UnitContext) -> Mapping[str, Any]:
        accepted = load_accepted_plan(unit.job.run_root)
        actions = list(accepted["build_topology"]["build_actions"])
        configuration_sha256 = unit.job.resolved_config_sha256
        dependencies: dict[str, set[str]] = {str(item["build_unit_id"]): set() for item in actions}
        accepted_graph = accepted.get("build_topology", {}).get("executable_graph")
        if not isinstance(accepted_graph, Mapping):
            raise ValueError("graphless target plans require replanning before iterative builds")
        for edge in accepted_graph["edges"]:
            dependencies[edge["consumer_build_unit_id"]].add(edge["producer_build_unit_id"])
        resolved_actions = []
        profile = parse_windows_msvc(unit.job.config.settings.get("windows_msvc"))
        planned_profile = parse_windows_msvc((accepted.get("build_environment") or {}).get("windows_msvc"))
        windows, refusals = windows_selections(actions, profile)
        if profile != planned_profile:
            windows = {}
            refusals = {item["build_unit_id"]: "windows_msvc_profile_changed: replan against the current profile"
                        for item in actions if (item["family"], item["build_system"]) == ("native", "msbuild")}
        variants = unit.job.config.settings.get("variants", {})
        repair_bounds = parse_build_repair_bounds(unit.job.config.settings.get("repair_bounds"))
        from appsec_review.jobs.build_topology_artifacts import selected_cache_actions
        selected_promotions = selected_cache_actions(unit.job.run_root)
        for item in actions:
            uid = item["build_unit_id"]
            binding = windows.get(uid)
            if binding and not all(supported_variant(variants.get(key, {})) for key in ("native", uid)):
                refusals[uid] = "windows_msvc_variant_override_not_supported"
            deterministic = (windows_recipe(item, binding) if binding else
                             _deterministic_native_recipe(unit, item) or
                             _deterministic_jvm_recipe(unit, item) or
                             _deterministic_phpize_recipe(unit, item))
            selected = deterministic if deterministic is not None else item.get("recipe")
            recipe_fields: dict[str, Any] = {}
            if isinstance(selected, Mapping):
                raw_packages = selected.get("system_packages", ())
                package_hints = (
                    list(raw_packages)
                    if isinstance(raw_packages, Sequence) and not isinstance(raw_packages, (str, bytes))
                    else []
                )
                planned_packages = (
                    []
                    if (deterministic is not None or binding)
                    else validated_system_packages(raw_packages, bounds=repair_bounds)
                )
                recipe_fields = {
                    "recipe": {**dict(selected), "system_packages": planned_packages},
                    "package_hints": package_hints,
                    "requires_inference": False,
                    "recipe_provenance": (
                        "deterministic-windows-msvc" if binding else
                        "deterministic-cmake-marker" if deterministic is not None and item.get("family") == "native"
                        else "deterministic-phpize-marker" if deterministic is not None and item.get("family") == "php"
                        else "deterministic-jvm-source-set" if deterministic is not None
                        else "accepted-inference" if planned_packages
                        else "accepted-inference-default-image"),
                }
            resolved_actions.append({**dict(item), **recipe_fields, **({"windows_msvc": binding} if binding else {}),
                "build_dependencies": sorted(dependencies[str(item["build_unit_id"])])})
            if not binding and uid not in refusals and uid in selected_promotions:
                resolved_actions[-1]["recipe"] = selected_promotions[item["build_unit_id"]]["recipe"]
        from appsec_review.jobs.build_topology_artifacts import bind_actions

        def bind(values: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
            return bind_actions(
                unit.job.run_root, values, policy=unit.job.config.settings["build_selection"],
                releases=unit.job.review_policy.releases.view())

        resolved_actions, recipe_replacements = _replace_planner_cmake_recipes(
            unit, resolved_actions, bind(resolved_actions),
            planned={str(item["build_unit_id"]) for item in resolved_actions
                     if item.get("build_system") == "cmake" and item["build_unit_id"] not in selected_promotions
                     and str(item.get("recipe_provenance", "")).startswith("accepted-inference")},
            preference=parse_cmake_recipe_preference(
                unit.job.config.settings.get("cmake_recipe_preference")),
            bind=bind)
        from appsec_review.applicability import secondary_capture_authority_decision
        primary_units = {
            (str(item.get("root")), str(item.get("family"))): str(item["build_unit_id"])
            for item in resolved_actions
            if item.get("capture_authority") == "primary" and isinstance(item.get("recipe"), Mapping)
        }
        win_scripts = configured_windows_build_scripts(unit.job.config.settings, allow_host_paths=True)
        decisions = []
        actions = []
        gaps = []
        policy = unit.job.config.build_capture.mode.value
        for action in resolved_actions:
            facts = facts_from_build_unit(action)
            superseding_ws = _matching_windows_script(action, win_scripts)
            if superseding_ws is not None and facts.inventory_complete:
                decision = secondary_capture_authority_decision(
                    feature=ProcessingFeature.BUILD_CAPTURE, policy=policy, facts=facts,
                    configuration_sha256=configuration_sha256,
                    primary_build_unit_id=superseding_ws.build_unit_id)
                decisions.append(decision.as_dict())
                continue
            primary_id = primary_units.get((str(action.get("root")), str(action.get("family"))))
            if (action.get("capture_authority") == "secondary" and primary_id is not None and
                    primary_id != str(action.get("build_unit_id")) and facts.inventory_complete):
                decision = secondary_capture_authority_decision(
                    feature=ProcessingFeature.BUILD_CAPTURE, policy=policy, facts=facts,
                    configuration_sha256=configuration_sha256, primary_build_unit_id=primary_id)
            else:
                decision = evaluate_applicability(
                    feature=ProcessingFeature.BUILD_CAPTURE, policy=policy, facts=facts,
                    configuration_sha256=configuration_sha256)
            decisions.append(decision.as_dict())
            if decision.action is ApplicabilityAction.RUN:
                actions.append({**action, "processing_facts": facts.as_dict(),
                                "build_capture_decision": decision.as_dict()})
                capability_gap = refusals.get(action["build_unit_id"])
                if capability_gap is None and "windows_msvc" not in action:
                    capability_gap = native_build_capability_gap(action)
                if capability_gap is not None:
                    gaps.append(f"{action['build_unit_id']}: {capability_gap}")
                elif action.get("build_system") != "unity" and not isinstance(action.get("recipe"), Mapping):
                    gaps.append(f"{action['build_unit_id']}: validated inference build recipe is unavailable")
            elif decision.action is ApplicabilityAction.GAP:
                gaps.append(f"{decision.project_id}: {decision.reason_code.value}")
        artifact_policy = (unit.job.config.settings.get("compiler_artifact_collection_mode", "required")
                           if isinstance(unit.job.config.settings, Mapping) else "required")
        for scope in accepted["build_topology"].get("source_only_scopes", ()):
            # Interpreted code no build unit owns: recorded as not applicable, never omitted.
            facts = source_only_facts(
                project_id=str(scope["scope_id"]), language=str(scope["language"]),
                root=str(scope["root"]), sources=scope.get("sources", ()),
                inventory_complete=not scope.get("sources_truncated", False))
            for feature, feature_policy in ((ProcessingFeature.BUILD_CAPTURE, policy),
                                            (ProcessingFeature.COMPILER_ARTIFACTS, artifact_policy)):
                decision = evaluate_applicability(
                    feature=feature, policy=str(feature_policy), facts=facts,
                    configuration_sha256=configuration_sha256)
                decisions.append(decision.as_dict())
                if decision.action is ApplicabilityAction.GAP:
                    gaps.append(f"{decision.project_id}: {decision.reason_code.value}")
        graph = selected_graph(
            actions, source_fingerprint=unit.job.source_fingerprint,
            relationships=accepted["build_topology"].get("relationships", ()),
            variants=unit.job.config.settings.get("variants", {}), accepted_graph=accepted_graph)
        return {"actions": actions, "execution_graph": graph, **({"windows_refusals": refusals} if refusals else {}),
                **({"recipe_replacements": recipe_replacements} if recipe_replacements else {}),
                "scanner_selections": accepted["scanner_selections"],
                "action_count": len(actions), "processing_decisions": decisions,
                "terminal_status": "GAP" if gaps else "SUCCEEDED", "gaps": gaps}

    def image_handler(family: str):
        def execute(unit: UnitContext) -> Mapping[str, Any]:
            plan = unit.output("plan.load_recipes")
            actions = [value for value in plan["actions"] if value.get("family") == family]
            profiles = profiles_from_settings(unit.job.config.settings["profiles"])
            resolver = None
            entries, gaps = [], []
            for action in actions:
                if action.get("build_system") == "unity":
                    continue
                binding = action.get("windows_msvc")
                capability_gap = plan.get("windows_refusals", {}).get(action["build_unit_id"])
                if capability_gap is None and binding is None:
                    capability_gap = native_build_capability_gap(action)
                if capability_gap is not None:
                    gap = f"{action['build_unit_id']}: {capability_gap}"
                    entries.append({"action": action, "image": None, "terminal_status": "BLOCKED", "gaps": [gap]})
                    gaps.append(gap)
                    continue
                recipe = action.get("recipe")
                if not isinstance(recipe, Mapping):
                    gap = f"{action['build_unit_id']}: validated inference build recipe is unavailable"
                    entries.append({"action": action, "image": None, "terminal_status": "BLOCKED", "gaps": [gap]})
                    gaps.append(gap)
                    continue
                from appsec_review.jobs.build_topology_artifacts import guard_action
                if binding is not None:
                    image = windows_image(binding, recipe)
                    try:
                        guard_action(unit.job.run_root, {**action, "image": image},
                                     configuration=unit.job.config.settings,
                                     releases=unit.job.review_policy.releases.view())
                    except ValueError as error:
                        gap = f"{action['build_unit_id']}: {error}"
                        entries.append({"action": action, "image": None, "terminal_status": "BLOCKED", "gaps": [gap]})
                        gaps.append(gap)
                    else:
                        entries.append({"action": action, "image": image, "preparation": "operator-pin-only",
                                        "terminal_status": "SUCCEEDED", "gaps": []})
                    continue
                profile = profiles[str(recipe.get("image_profile", family))]
                try:
                    guard_action(unit.job.run_root, action,
                                 releases=unit.job.review_policy.releases.view(),
                                 image_identity=profile.image_id)
                except ValueError as error:
                    gap = f"{action['build_unit_id']}: {error}"
                    entries.append({"action": action, "image": None, "terminal_status": "BLOCKED", "gaps": [gap]})
                    gaps.append(gap)
                    continue
                try:
                    if resolver is None:
                        resolver = image_resolver_factory(unit) if image_resolver_factory else ProjectImageResolver(
                            metadata_root=unit.job.metadata_root, target_root=unit.job.target_root or Path(),
                            releases=unit.job.review_policy.releases, run_root=unit.job.run_root,
                            timeout_seconds=int(unit.job.config.settings["image_build_timeout_seconds"]),
                            output_bytes=int(unit.job.config.settings["output_bytes"]))
                    image_started = time.monotonic()
                    unit.job.events.write("PROJECT_IMAGE_BUILD_STARTED", unit_id=unit.unit_id,
                                          build_unit_id=action["build_unit_id"], family=family)
                    logs = unit.job.output_dir(
                        IMAGE_BUILD_STREAMS,
                        instance=sanitize_instance_slug(str(action["build_unit_id"])),
                    )
                    stream_limit = int(unit.job.config.settings["output_bytes"])
                    prospective_identity = _prospective_base_recipe_identity(
                        unit, action, recipe, resolver, profile)
                    cached = (
                        _reuse_accepted_repair(unit, action, prospective_identity, resolver, profile)
                        if prospective_identity is not None
                        and _repair_cache(unit, prospective_identity).is_file()
                        else None
                    )
                    initial_action: Mapping[str, Any] | None = None
                    initial_image_error: dict[str, Any] | None = None
                    if cached is not None:
                        base_recipe_identity = prospective_identity
                        action, value = cached
                        image = None
                        stdout = stderr = b""
                        unit.job.events.write("PROJECT_IMAGE_REPAIR_REUSED", unit_id=unit.unit_id,
                            build_unit_id=action["build_unit_id"], family=family,
                            recipe_identity=value["recipe_identity"], image_id=value["image_id"])
                    else:
                        try:
                            image, stdout, stderr = resolver.resolve(
                                {**recipe, "build_system": action["build_system"]}, profile)
                        except ProjectImageBuildError as initial_exc:
                            if not (action.get("recipe_provenance") == "accepted-inference"
                                    and bool(recipe.get("system_packages"))):
                                raise
                            from appsec_review.jobs.build_topology_artifacts import bind_actions
                            initial_streams = {
                                "stdout": _retained_stream(
                                    unit.job.run_root, logs / "initial-image-build.stdout",
                                    initial_exc.stdout, stream_limit),
                                "stderr": _retained_stream(
                                    unit.job.run_root, logs / "initial-image-build.stderr",
                                    initial_exc.stderr, stream_limit),
                            }
                            fallback_recipe = {**dict(recipe), "system_packages": []}
                            fallback_action = bind_actions(
                                unit.job.run_root,
                                [{**dict(action), "recipe": fallback_recipe,
                                  "recipe_provenance": "accepted-inference-default-image"}],
                                policy=unit.job.config.settings["build_selection"],
                                releases=unit.job.review_policy.releases.view(),
                            )[0]
                            guard_action(unit.job.run_root, fallback_action,
                                         releases=unit.job.review_policy.releases.view(),
                                         image_identity=profile.image_id)
                            image, _fb_stdout, _fb_stderr = resolver.resolve(
                                {**fallback_recipe, "build_system": action["build_system"]}, profile)
                            stdout, stderr = initial_exc.stdout, initial_exc.stderr
                            value = _image_dict(image, profile.user)
                            guard_action(unit.job.run_root, {**fallback_action, "image": value},
                                         releases=unit.job.review_policy.releases.view())
                            base_recipe_identity = prospective_identity or image.recipe_identity
                            initial_action = action
                            initial_image_error = {
                                "error_class": type(initial_exc).__name__,
                                "message": str(initial_exc)[:4096],
                                "system_packages": list(recipe.get("system_packages", ())),
                                "streams": initial_streams,
                                "stdout_tail": initial_exc.stdout[-32768:].decode("utf-8", "replace"),
                                "stderr_tail": initial_exc.stderr[-32768:].decode("utf-8", "replace"),
                            }
                            action = fallback_action
                        else:
                            guard_action(unit.job.run_root, {**action, "image": {"image_id": image.image_id}},
                                         releases=unit.job.review_policy.releases.view())
                            base_recipe_identity = image.recipe_identity
                            cached = (
                                _reuse_accepted_repair(
                                    unit, action, base_recipe_identity, resolver, profile)
                                if prospective_identity != base_recipe_identity
                                else None
                            )
                            if cached is not None:
                                action, value = cached
                                image = None
                                unit.job.events.write("PROJECT_IMAGE_REPAIR_REUSED", unit_id=unit.unit_id,
                                    build_unit_id=action["build_unit_id"], family=family,
                                    recipe_identity=value["recipe_identity"], image_id=value["image_id"])
                            else:
                                value = _image_dict(image, profile.user)
                    streams = {
                        "stdout": _retained_stream(unit.job.run_root, logs / "image-build.stdout", stdout, stream_limit),
                        "stderr": _retained_stream(unit.job.run_root, logs / "image-build.stderr", stderr, stream_limit),
                    }
                    if image is not None:
                        unit.job.events.write("PROJECT_IMAGE_REUSED" if image.reused else "PROJECT_IMAGE_BUILT",
                            unit_id=unit.unit_id, build_unit_id=action["build_unit_id"], family=family,
                            recipe_identity=image.recipe_identity, image_id=image.image_id,
                            disposition="REUSED" if image.reused else "BUILT",
                            reuse_disposition=image.cache_disposition,
                            reuse_rejection_reason=image.cache_rejection_reason,
                            saved_count=image.saved_build_count)
                    entry_record: dict[str, Any] = {
                        "action": action, "image": value,
                        "base_recipe_identity": base_recipe_identity,
                        "attempt_identity": f"{unit.job.attempt_id}:{action['build_unit_id']}:image",
                        "command_identity": hashlib.sha256(canonical_json({
                            "kind": "project-image-build",
                            "recipe_identity": base_recipe_identity,
                        })).hexdigest(),
                        "duration_ms": int((time.monotonic() - image_started) * 1000),
                        "streams": streams,
                        "terminal_status": "SUCCEEDED", "gaps": [],
                    }
                    if cached is not None:
                        entry_record.update(_repair_author(unit, base_recipe_identity))
                    if initial_action is not None and initial_image_error is not None:
                        entry_record["initial_action"] = initial_action
                        entry_record["initial_image_error"] = initial_image_error
                    entries.append(entry_record)
                except (RuntimeError, ValueError, OSError) as exc:
                    logs = unit.job.output_dir(
                        IMAGE_BUILD_STREAMS,
                        instance=sanitize_instance_slug(str(action["build_unit_id"])),
                    )
                    stdout = exc.stdout if isinstance(exc, ProjectImageBuildError) else b""
                    stderr = exc.stderr if isinstance(exc, ProjectImageBuildError) else str(exc).encode("utf-8")
                    stream_limit = int(unit.job.config.settings["output_bytes"])
                    streams = {
                        "stdout": _retained_stream(unit.job.run_root, logs / "image-build.stdout", stdout, stream_limit),
                        "stderr": _retained_stream(unit.job.run_root, logs / "image-build.stderr", stderr, stream_limit),
                    }
                    gap = f"{action['build_unit_id']}: project image resolution failed ({type(exc).__name__}: {exc})"
                    unavailable = isinstance(exc, ImagePreparationUnavailable)
                    unit.job.events.write("PROJECT_IMAGE_BUILD_BLOCKED" if unavailable else "PROJECT_IMAGE_BUILD_FAILED",
                        unit_id=unit.unit_id,
                        build_unit_id=action["build_unit_id"], family=family, error_class=type(exc).__name__)
                    entries.append({"action": action, "image": None,
                        "attempt_identity": f"{unit.job.attempt_id}:{action['build_unit_id']}:image",
                        "command_identity": hashlib.sha256(canonical_json({"kind": "project-image-build",
                            "family": family, "build_unit_id": action["build_unit_id"]})).hexdigest(),
                        "duration_ms": int((time.monotonic() - image_started) * 1000), "streams": streams,
                        "terminal_status": "BLOCKED" if unavailable else "FAILED", "gaps": [gap]})
                    gaps.append(gap)
            return {"family": family, "entries": entries, "image_count": sum(value["image"] is not None for value in entries),
                    "terminal_status": "NOT_APPLICABLE" if not entries else "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED",
                    "gaps": gaps}
        return execute

    def static_handler(lane: str):
        def _path_roots(path: str) -> list[str]:
            candidates = [path]
            idx = path.rfind("/")
            while idx != -1:
                candidates.append(path[:idx])
                idx = path.rfind("/", 0, idx)
            if path != "." and not path.startswith("./"):
                candidates.append(".")
            return candidates

        def execute(unit: UnitContext) -> Mapping[str, Any]:
            planned = unit.output("plan.load_recipes")
            actions, selections = list(planned["actions"]), list(planned["scanner_selections"])
            dispatches = []
            if lane == "global":
                root_set = {str(value["root"]) for value in actions}
                if "." not in root_set:
                    for selection in selections:
                        scope = [
                            item for item in selection["scope"]
                            if not root_set or not any(cand in root_set for cand in _path_roots(str(item["path"])))
                        ]
                        if scope:
                            dispatches.append({"workflow": "global_jobflow_static", "tool_id": selection["scanner_id"],
                                               "scope": scope, "reason": selection["reason"]})
            else:
                lane_actions = [(action, str(action["root"])) for action in actions if action.get("family") == lane]
                if lane_actions:
                    lane_roots = {root for _, root in lane_actions}
                    tools_by_root: dict[str, list[dict[str, Any]]] = {}
                    for selection in selections:
                        scoped_by_root: dict[str, list[Any]] = {}
                        for item in selection["scope"]:
                            for cand in _path_roots(str(item["path"])):
                                if cand in lane_roots:
                                    scoped_by_root.setdefault(cand, []).append(item)
                        for root, scope in scoped_by_root.items():
                            tools_by_root.setdefault(root, []).append(
                                {"tool_id": selection["scanner_id"], "scope": scope, "reason": selection["reason"]}
                            )
                    for action, root in lane_actions:
                        tools = [
                            {"tool_id": tool["tool_id"], "scope": list(tool["scope"]), "reason": tool["reason"]}
                            for tool in tools_by_root.get(root, ())
                        ]
                        dispatches.append({"workflow": "lang_jobflow_static", "family": lane,
                                           "build_unit_id": action["build_unit_id"], "root": root, "tools": tools})
            for value in dispatches:
                unit.job.events.write("LANGUAGE_STATIC_WORKFLOW_DISPATCHED", unit_id=unit.unit_id,
                    family=lane, workflow=value["workflow"], build_unit_id=value.get("build_unit_id"),
                    tool_count=len(value.get("tools", ())) or int("tool_id" in value))
            return {"lane": lane, "dispatches": dispatches, "dispatch_count": len(dispatches),
                    "terminal_status": "SUCCEEDED" if dispatches else "NOT_APPLICABLE", "gaps": []}
        return execute

    def probe_handler(family: str):
        def execute(unit: UnitContext) -> Mapping[str, Any]:
            receipts = []
            preparations: dict[str, dict[str, Any]] = {}
            if family == "native":
                graph = unit.output("plan.load_recipes")["execution_graph"]
                connected = {edge[key] for edge in graph["edges"]
                             for key in ("producer_build_unit_id", "consumer_build_unit_id")}
                for entry in unit.output("image.native")["entries"]:
                    action = entry["action"]
                    if action["build_unit_id"] in connected:
                        continue  # Product-connected units retain the shared-workspace iteration owner.
                    if entry["terminal_status"] != "SUCCEEDED":
                        receipts.append(_blocked_receipt(unit, action, entry["gaps"]))
                        continue
                    if entry["image"].get("executor_kind") == "windows-container":
                        continue  # Only job_language_build executes this admitted project.
                    receipt, updated_entry = _execute_native_probe_with_repairs(
                        unit, entry, executor_factory=executor_factory,
                        image_resolver_factory=image_resolver_factory, infer=infer)
                    if updated_entry is not None:
                        preparations[str(action["build_unit_id"])] = updated_entry
                    receipts.append(receipt)
            if family in {"native", "dotnet"}:
                win_scripts = [
                    ws for ws in configured_windows_build_scripts(unit.job.config.settings, allow_host_paths=True)
                    if ws.family == family
                ]
                if win_scripts:
                    from appsec_review.jobs.windows_script_build import execute_windows_script_build
                    for ws in win_scripts:
                        receipt = execute_windows_script_build(
                            unit, ws, executor_factory=windows_script_executor_factory
                        )
                        receipts.append({**receipt, "probe_disposition": receipt.get("probe_disposition", "COMPUTED")})
            if family == "dotnet":
                from appsec_review.config.unity import parse_unity_build_settings
                from appsec_review.jobs.unity_build import execute_unity_build
                settings = parse_unity_build_settings(unit.job.config.settings.get("unity"))
                for action in unit.output("plan.load_recipes")["actions"]:
                    if action.get("build_system") == "unity":
                        receipt = execute_unity_build(
                            unit, action, settings, executor_factory=unity_executor_factory)
                        receipts.append({**receipt, "probe_disposition": receipt.get(
                            "probe_disposition", "COMPUTED")})
            gaps = [record for value in receipts for record in
                    scoped_gaps(value["gaps"], unit.unit_id, value["build_unit_id"])]
            return {"family": family, "receipts": receipts, "probe_count": len(receipts),
                    **({"preparations": preparations} if preparations else {}),
                    "reused_count": sum(value.get("probe_disposition") == "REUSED" for value in receipts),
                    "terminal_status": "NOT_APPLICABLE" if not receipts else "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED",
                    "gaps": gaps}
        return execute

    def build_dispatch_handler(family: str):
        def execute(unit: UnitContext) -> Mapping[str, Any]:
            probe_output = unit.output(f"probe.{family}")
            receipts = probe_output["receipts"]
            probe_preparations = probe_output.get("preparations", {})
            images = {value["action"]["build_unit_id"]: value for value in unit.output(f"image.{family}")["entries"]}
            dispatches, gaps = [], []
            for entry in images.values():
                uid = str(entry["action"]["build_unit_id"])
                effective_entry = probe_preparations.get(uid, entry)
                action = effective_entry["action"]
                if effective_entry["terminal_status"] != "SUCCEEDED":
                    gaps.extend(effective_entry["gaps"])
                    continue
                accepted_recipe = action["recipe"]
                accepted_image = effective_entry["image"]
                value = _prepared_dispatch(unit, effective_entry)
                if family == "native":
                    receipt = next((item for item in receipts
                                    if item["build_unit_id"] == action["build_unit_id"]), None)
                    if receipt is not None:
                        value.update(
                            accepted_recipe=accepted_recipe,
                            accepted_image=accepted_image,
                            repair_attempt_count=receipt.get("repair_attempt_count", 0),
                            repair_proposals_path=receipt.get("repair_proposals_path"),
                            execution_owner="job_project_build",
                            build_receipt_sha256=hashlib.sha256(canonical_json(receipt)).hexdigest(),
                            enforcement=receipt.get("enforcement", []),
                        )
                from appsec_review.jobs.build_topology_artifacts import guard_action
                guard_action(unit.job.run_root, value, releases=unit.job.review_policy.releases.view())
                dispatches.append(value)
                unit.job.events.write("LANGUAGE_BUILD_WORKFLOW_DISPATCHED", unit_id=unit.unit_id, family=family,
                    workflow="lang_jobflow_build", build_unit_id=action["build_unit_id"],
                    recipe_identity=accepted_image["recipe_identity"], image_id=accepted_image["image_id"])
            return {"family": family, "dispatches": dispatches, "dispatch_count": len(dispatches),
                    "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED" if dispatches else "NOT_APPLICABLE",
                    "gaps": gaps}
        return execute

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        images = {family: dict(unit.output(f"image.{family}")) for family in BUILD_FAMILIES}
        probes = {family: unit.output(f"probe.{family}") for family in BUILD_FAMILIES}
        static = {lane: unit.output(f"static_dispatch.{lane}") for lane in STATIC_LANES}
        builds = {family: unit.output(f"build_dispatch.{family}") for family in BUILD_FAMILIES}
        native_preparations = probes["native"].get("preparations", {})
        if native_preparations:
            images["native"] = {
                **images["native"],
                "entries": [
                    native_preparations.get(str(item["action"]["build_unit_id"]), item)
                    for item in images["native"]["entries"]
                ],
            }
        execution_actions = [
            native_preparations[str(item["build_unit_id"])]["action"]
            if str(item["build_unit_id"]) in native_preparations
            else item
            for item in unit.output("plan.load_recipes")["actions"]
        ]
        receipts = [value for family in BUILD_FAMILIES for value in probes[family]["receipts"]]
        gaps = [gap for collection in (images, probes, builds) for value in collection.values() for gap in value["gaps"]]
        planned_decisions = [decision_from_mapping(item) for item in
                             unit.output("plan.load_recipes")["processing_decisions"]]
        receipts_by_unit = {str(item.get("build_unit_id")): item for item in receipts}
        processing_decisions = []
        for decision in planned_decisions:
            receipt = receipts_by_unit.get(decision.project_id)
            if decision.action is ApplicabilityAction.RUN and receipt is not None:
                # Products-exist question; receipt cleanliness remains the separate evidence check.
                successful = build_succeeded(receipt) and receipt.get("terminal_status") in {
                    "SUCCEEDED", "COMPLETED_WITH_GAPS"}
                decision = finalize_processing(
                    decision, succeeded=successful,
                    evidence_complete=receipt.get("terminal_status") == "SUCCEEDED" and not receipt.get("gaps"),
                    toolchain_available=bool(receipt and receipt.get("terminal_status") != "BLOCKED"))
            processing_decisions.append(decision.as_dict())
        processing_gaps = [f"{item['project_id']}: {item['reason_code']}"
                           for item in processing_decisions if item.get("disposition") == "GAP"]
        recipe_replacements = unit.output("plan.load_recipes").get("recipe_replacements", [])
        gaps.extend(
            f"{item['build_unit_id']}: full CMake build preferred but refused: "
            + "; ".join(item["full_build_blockers"])
            for item in recipe_replacements
            if item["outcome"] == "kept" and item["reason"] == "full_build_preferred")
        document = {"schema": SCHEMA, "source_fingerprint": unit.job.source_fingerprint, "images": images,
                    "execution_mode": "iterative",
                    "execution_graph": unit.output("plan.load_recipes")["execution_graph"],
                    "execution_actions": execution_actions,
                    **({"recipe_replacements": recipe_replacements} if recipe_replacements else {}),
                    "probes": probes, "probe_receipts": receipts,
                    "static_dispatches": [item for value in static.values() for item in value["dispatches"]],
                    "build_dispatches": [item for value in builds.values() for item in value["dispatches"]],
                    "probe_artifact_count": sum(len(item["artifacts"]) for item in receipts),
                    "processing_decisions": processing_decisions,
                    "gaps": scoped_gaps([*gaps, *processing_gaps], unit.unit_id)}
        unit.job.write_json(
            PROJECT_TOPOLOGY_REFINEMENT_INPUTS,
            "topology-refinement-inputs.json",
            {
                "schema": "appsec-review/build-topology-refinement/1",
                "source_fingerprint": unit.job.source_fingerprint,
                "execution_actions": execution_actions,
            },
        )
        artifact = _artifact(unit, "accepted-project-build-dispatch.json", document)
        return {"artifact": artifact, "probe_count": len(receipts),
                "probe_reused_count": sum(item.get("probe_disposition") == "REUSED" for item in receipts),
                "static_dispatch_count": len(document["static_dispatches"]),
                "build_dispatch_count": len(document["build_dispatches"]), "gaps": document["gaps"],
                "processing_decisions": processing_decisions,
                "dispositions": _control_dispositions(processing_decisions, receipts_by_unit),
                "terminal_status": "COMPLETED_WITH_GAPS" if document["gaps"] else "SUCCEEDED"}

    def typed(handler):
        def execute(unit):
            output = dict(handler(unit))
            output["gaps"] = scoped_gaps(output.get("gaps", ()), unit.unit_id)
            return output
        return execute

    units: list[Unit] = [Unit("plan.load_recipes", typed(plan))]
    units.extend(Unit(f"image.{family}", typed(image_handler(family)), ("plan.load_recipes",)) for family in BUILD_FAMILIES)
    units.extend(Unit(f"static_dispatch.{lane}", typed(static_handler(lane)), ("plan.load_recipes",)) for lane in STATIC_LANES)
    units.extend(Unit(f"probe.{family}", typed(probe_handler(family)), (f"image.{family}",)) for family in BUILD_FAMILIES)
    units.extend(Unit(f"build_dispatch.{family}", typed(build_dispatch_handler(family)),
                      (f"image.{family}", f"probe.{family}")) for family in BUILD_FAMILIES)
    terminal = tuple([*(f"static_dispatch.{lane}" for lane in STATIC_LANES),
                      *(f"build_dispatch.{family}" for family in BUILD_FAMILIES)])
    units.append(Unit("acceptance.publish_handoff", typed(publish), terminal))
    implementation = None
    return Job("job_project_build", "project_build", UnitExecutor(tuple(units)).execute,
               input_validators=(_validate_config,), schema_identity=SCHEMA, implementation_identity=implementation,
               validation_identity=None, units=tuple(units),
               produces=PRODUCES, consumes=CONSUMES, strict_gaps=True,
               stop_on_fault=True)
