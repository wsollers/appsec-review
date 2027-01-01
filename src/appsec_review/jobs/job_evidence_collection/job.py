from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
import copy
from dataclasses import dataclass, field, replace
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import time
from types import MappingProxyType
from typing import Any
import uuid
import xml.etree.ElementTree as ET

from appsec_review.container_runtime import ContainerExecutor, ExecutionRequest, Mount, load_catalog
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.artifacts import (
    ANALYSIS_PLAN,
    ANALYSIS_PLAN_DOCUMENTS,
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
    COMPONENTS,
    CORROBORATED_SAST_EVIDENCE,
    DECLARATION_SYMBOLS,
    REVIEW_INTAKE,
    SOURCE_FILES,
    STATIC_TOOL_EVIDENCE,
    STATIC_TOOL_IO,
    STATIC_TOOL_OBSERVATIONS,
    TARGET_ARTIFACT_INPUTS,
    TARGET_DOCUMENTS,
)
from appsec_review.provenance import (
    consume_native_references, retain_native_output, select_native, validate_observation_provenance,
    verify_native_reference,
)
from appsec_review.jobs.job_evidence_collection.adapters import (
    Applicability,
    ScanCatalog,
    GITLEAKS_RULES_MOUNT,
    SEI_CERT_MOUNT,
    ToolAdapter,
    adapter_registry,
    checkov_unreported_inputs,
    partition_cppcheck_sources,
    semgrep_language_gaps,
    semgrep_rule_languages,
    semgrep_scanned_inputs,
    semgrep_unscanned_inputs,
)
from appsec_review.jobs.job_evidence_collection.evidence import (
    NORMALIZER_IDENTITY,
    build_envelope,
    corroborate_sast_records,
    is_vendor_source_path,
)
from appsec_review.jobs.job_target_analysis_plan import load_accepted_plan
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationKind,
    RelationRecord, SourceLocation, index_fingerprint, write_manifest,
)
from appsec_review.retrieval.core import RetrievalGap, resolve_context_manifest
from appsec_review.retrieval.index import _resolve_external_endpoints, load_verified_manifest
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import completed_instances, resolve_artifact_inputs
from appsec_review.storage import atomic_bytes, atomic_json, canonical_json, file_sha256, tool_input_json
from appsec_review.jobs.job_third_party_data_sync.steps.osv_sync import feed as osv_feed
from appsec_review.jobs.job_third_party_data_sync.steps.grype_db_sync import feed as grype_feed
from appsec_review.rulepacks.sei_cert.pack import PackError, PackIdentity, verify_pack
from appsec_review.applicability import ReasonCode
from appsec_review.config.evidence_collection import (
    EvidenceCollectionSettings, parse_evidence_collection_settings,
)
from appsec_review.container_runtime.executor import ExecutionResult
from appsec_review.osv_offline import (
    DATABASE_ROOT as OSV_DATABASE_ROOT, ENVIRONMENT as OSV_DB_ENVIRONMENT, database_mount_target,
    no_packages_declared, offline_database_mounts, snapshot_ecosystems,
)
from appsec_review.tool_inputs import (
    TOOL_INPUT_SUPPORT, InputDecision, bounded_diagnostic, not_applicable_summary, merge_not_applicable_summaries,
    osv_ecosystem, osv_missing_ecosystem_gap, osv_missing_ecosystems, partition_paths,
)
from appsec_review.swift_policy import (
    SWIFT_KNOWN_GAP, filter_swift_files, is_swift_path, reject_swift_derived,
    swift_inventory_count,
)


PRODUCES = (
    STATIC_TOOL_OBSERVATIONS,
    STATIC_TOOL_EVIDENCE,
    CORROBORATED_SAST_EVIDENCE,
    STATIC_TOOL_IO,
)
CONSUMES = (
    REVIEW_INTAKE,
    TARGET_ARTIFACT_INPUTS,
    SOURCE_FILES,
    DECLARATION_SYMBOLS,
    COMPONENTS,
    TARGET_DOCUMENTS,
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
    ANALYSIS_PLAN,
    ANALYSIS_PLAN_DOCUMENTS,
)
SCHEDULE_AFTER = (
    "job_review_intake",
    "job_target_catalog",
    "job_target_analysis_plan",
)
DEFAULT_SCANNER_BATCH_SIZE = 500
# Extra launches one tool scan may spend halving OOM-killed file batches.
MAX_OOM_SPLITS = 64
# Cppcheck source-mode timeouts tolerated with the whole tree visible before every remaining chunk
# is scanned header-isolated from the start.
MAX_HEADER_CONTEXT_TIMEOUTS = 3
# Header-isolated Cppcheck timeouts tolerated before the unscanned remainder becomes a named gap.
MAX_ISOLATED_TIMEOUTS = 12
_ARGV_BATCHED_TOOLS = frozenset({
    "tool-semgrep",
    "tool-opengrep",
    "tool-mobsfscan",
    "tool-shellcheck",
    "tool-phpcs",
    "tool-phpstan",
    "tool-psalm",
    "tool-spotbugs",
    "tool-hadolint",
    "tool-checkov",
    "tool-zizmor",
    "tool-blint",
})

CAPABILITIES: Mapping[str, tuple[str, ...]] = {
    "secrets": ("tool-gitleaks",),
    "source_sast": ("tool-semgrep", "tool-opengrep", "tool-gosec", "tool-mobsfscan", "tool-shellcheck",
                    "tool-phpcs", "tool-phpstan", "tool-psalm", "tool-spotbugs",
                    "tool-cppcheck", "tool-pmd"),
    "software_inventory": ("tool-syft",),
    "vulnerability_matching": ("tool-osv-scanner", "tool-grype"),
    "configuration": ("tool-hadolint", "tool-checkov", "tool-trivy", "tool-zizmor"),
    "binary_hardening": ("tool-blint",),
}


def _apply_swift_policy(selection: Applicability, *, enabled: bool) -> Applicability:
    if enabled:
        return selection
    files = tuple(path for path in selection.files if not is_swift_path(path))
    if files == selection.files:
        return selection
    gaps = tuple(dict.fromkeys((*selection.gaps, SWIFT_KNOWN_GAP)))
    reason = (f"{selection.reason}; Swift inputs excluded by tools.enable_swift=false" if files else
              "only Swift inputs matched and Swift execution is disabled by tools.enable_swift=false")
    return Applicability(bool(files), reason, files, selection.coverage_kind, gaps, selection.families)


_HEAD_BYTES = 256


def _bounded_head(target_root: Path | None) -> Callable[[str], bytes | None]:
    """Read a bounded prefix of one cataloged file for declared-dialect checks (e.g. shebangs)."""
    def read(relative: str) -> bytes | None:
        pure = PurePosixPath(relative)
        if target_root is None or pure.is_absolute() or ".." in pure.parts:
            return None
        candidate = target_root / pure
        try:
            if candidate.is_symlink() or not candidate.is_file():
                return None
            with candidate.open("rb") as stream:
                return stream.read(_HEAD_BYTES)
        except OSError:
            return None
    return read


def _filter_vendor_sast_inputs(
    selection: Applicability,
    adapter: ToolAdapter,
    catalog: ScanCatalog,
) -> tuple[Applicability, tuple[InputDecision, ...]]:
    """Exclude third-party/vendor/extern paths for Semgrep and OpenGrep (matching job_tree_sitter_ast)."""
    if not selection.files or adapter.tool_id not in SEI_CERT_TOOLS:
        return selection, ()
    dispositions = {
        str(item["path"]): item.get("disposition")
        for item in catalog.files
        if isinstance(item, Mapping) and "path" in item
    }
    kept: list[str] = []
    skipped: list[InputDecision] = []
    for path in selection.files:
        if is_vendor_source_path(path, disposition=dispositions.get(path)):
            skipped.append(
                InputDecision(
                    path,
                    adapter.tool_id,
                    ReasonCode.TOOL_REPORTED_UNSUPPORTED_INPUT,
                    "excluded third-party/vendor source directory",
                )
            )
        else:
            kept.append(path)
    if not skipped:
        return selection, ()
    count = len(skipped)
    if kept:
        reason = f"{selection.reason}; {count} third-party/vendor input(s) excluded"
        return (
            Applicability(True, reason, tuple(kept), selection.coverage_kind, selection.gaps, selection.families),
            tuple(skipped),
        )
    reason = f"all {count} planned input(s) are under excluded third-party/vendor directories"
    policy_gaps = tuple(gap for gap in selection.gaps if gap == SWIFT_KNOWN_GAP)
    return (
        Applicability(False, reason, (), selection.coverage_kind, policy_gaps, selection.families),
        tuple(skipped),
    )


def _filter_supported_inputs(selection: Applicability, adapter: ToolAdapter,
                             target_root: Path | None) -> tuple[Applicability, tuple[InputDecision, ...]]:
    """Drop planned inputs outside the tool's declared support before launch (SKIPPED_NA)."""
    if not selection.files or adapter.tool_id not in TOOL_INPUT_SUPPORT:
        return selection, ()
    partition = partition_paths(adapter.tool_id, selection.files, read_head=_bounded_head(target_root))
    if not partition.not_applicable:
        return selection, ()
    files = partition.supported
    count = len(partition.not_applicable)
    if files:
        reason = f"{selection.reason}; {count} planned input(s) outside declared tool support were not launched"
        return (Applicability(True, reason, files, selection.coverage_kind, selection.gaps, selection.families),
                partition.not_applicable)
    reason = f"all {count} planned input(s) are outside {adapter.tool_id} declared input support"
    # Policy gaps (the Swift execution policy) stay named; scope limitations of a tool that does
    # not run are not gaps.
    policy_gaps = tuple(gap for gap in selection.gaps if gap == SWIFT_KNOWN_GAP)
    return (Applicability(False, reason, (), selection.coverage_kind, policy_gaps, selection.families),
            partition.not_applicable)


def _container_relative(path: str) -> str:
    value = str(path)
    for prefix in ("/target/", "/scratch/inputs/"):
        if value.startswith(prefix):
            return value[len(prefix):]
    return value


TOPOLOGY: Mapping[str, tuple[str, ...]] = {
    capability: tuple(
        f"{tool.removeprefix('tool-').replace('-', '_')}_{phase}"
        for tool in tools for phase in ("scan", "normalize", "index")
    )
    for capability, tools in CAPABILITIES.items()
}
TOPOLOGY = {**TOPOLOGY, "evidence_publication": ("assemble_manifest", "publish_handoff")}


ExecutorFactory = Callable[[UnitContext], ContainerExecutor]


def _rel(run_root: Path, path: Path) -> str:
    return path.resolve().relative_to(run_root.resolve()).as_posix()


def _artifact(run_root: Path, path: Path) -> dict[str, Any]:
    return {"path": _rel(run_root, path), "sha256": file_sha256(path), "size_bytes": path.stat().st_size}


def _read_artifact(run_root: Path, identity: Mapping[str, Any]) -> Mapping[str, Any]:
    path = (run_root / str(identity["path"])).resolve()
    if run_root.resolve() not in path.parents or not path.is_file():
        raise ValueError("upstream artifact is missing or outside the run")
    if file_sha256(path) != identity["sha256"]:
        raise ValueError("upstream artifact hash changed")
    return json.loads(path.read_text(encoding="utf-8"))


def load_target_catalog(run_root: Path, *, intake_target_root: bool = True) -> ScanCatalog:
    """Read the accepted target catalog into a ``ScanCatalog``.

    ``intake_target_root`` also reads the accepted intake handoff for the target path; a consumer
    that does not declare ``job_review_intake`` inputs must pass ``False``, because every runtime
    read is checked against the consumer's declared contract.
    """
    accepted = accepted_handoff(run_root, "job_target_catalog")
    if accepted is None:
        raise ValueError("accepted job_target_catalog output is unavailable")
    handoff = accepted.handoff
    latest = {"handoff_sha256": accepted.sha256}
    published = handoff.get("outputs", {}).get("publish_catalog.publish_handoff", {})
    if isinstance(published, Mapping) and isinstance(published.get("artifact"), Mapping):
        catalog_doc = _read_artifact(run_root, published["artifact"])
    else:
        resolved_docs = (
            resolve_artifact_inputs(run_root, CATALOG_DOCUMENTS)
            if completed_instances(run_root, "job_target_catalog")
            else []
        )
        catalog_doc = None
        for entry in resolved_docs:
            if entry.path.suffix == ".json":
                candidate = entry.read_json()
                if isinstance(candidate, Mapping) and candidate.get("schema") == "appsec-review/target-catalog/1":
                    catalog_doc = candidate
                    break
        if catalog_doc is None:
            raise ValueError("accepted target catalog document is unavailable")
    if catalog_doc.get("schema") != "appsec-review/target-catalog/1":
        raise ValueError("target catalog schema mismatch")
    partition = _read_artifact(run_root, catalog_doc["artifacts"]["repository_discovery.partition_repository"])
    projects = _read_artifact(run_root, catalog_doc["artifacts"]["repository_discovery.discover_projects"])
    builds = _read_artifact(run_root, catalog_doc["artifacts"]["build_discovery.catalog_build_targets"])
    compile_commands = _read_artifact(
        run_root, catalog_doc["artifacts"]["build_discovery.discover_compile_commands"])
    artifacts = tuple(item for item in builds.get("targets", []) if item.get("artifact_kind") == "built")
    target_root = None
    intake_accepted = accepted_handoff(run_root, "job_review_intake") if intake_target_root else None
    if intake_accepted is not None:
        intake_handoff = intake_accepted.handoff
        intake_artifact = intake_handoff.get("outputs", {}).get("publish_intake.publish_handoff", {}).get("artifact")
        intake: Mapping[str, Any] | None = None
        if isinstance(intake_artifact, Mapping):
            intake = _read_artifact(run_root, intake_artifact)
        elif completed_instances(run_root, "job_review_intake"):
            for entry in resolve_artifact_inputs(run_root, REVIEW_INTAKE):
                if entry.path.suffix == ".json":
                    candidate = entry.read_json()
                    if isinstance(candidate, Mapping) and isinstance(candidate.get("target"), Mapping):
                        intake = candidate
                        break
        if isinstance(intake, Mapping):
            raw_target = str(intake.get("target", {}).get("path", "")).strip()
            if raw_target:
                target_root = Path(raw_target).resolve()
    if intake_target_root and target_root is None and (run_root / "run.json").is_file():
        run_meta = json.loads((run_root / "run.json").read_text(encoding="utf-8"))
        if isinstance(run_meta, Mapping) and isinstance(run_meta.get("target_root"), str) and run_meta["target_root"]:
            target_root = Path(run_meta["target_root"]).resolve()
    return ScanCatalog(
        source_fingerprint=str(catalog_doc["source_fingerprint"]),
        handoff_sha256=str(latest["handoff_sha256"]), files=tuple(partition.get("files", [])),
        projects=tuple(projects.get("projects", [])), artifacts=artifacts, target_root=target_root,
        compile_commands=tuple(compile_commands.get("files", [])),
        target_artifacts=tuple(partition.get("target_artifacts", [])),
        target_artifact_inventory_available="target_artifacts" in partition,
        target_artifact_gaps=tuple(f"{item['path']}: {item['reason']}" for item in partition.get("gaps", [])
                                  if item["reason"] not in {"excluded_directory"}),
    )


def plan_applicability(run_root: Path) -> list[dict[str, Any]]:
    catalog = load_target_catalog(run_root)
    try:
        accepted = load_accepted_plan(run_root)
    except ValueError:
        accepted = None
    selections = {item["scanner_id"]: item for item in accepted.get("scanner_selections", [])} if accepted else {}
    values = []
    for tool_id, adapter in adapter_registry().items():
        applicability = adapter.applicability(catalog)
        if accepted is not None and tool_id not in selections:
            applicability = Applicability(False, "not selected by accepted target analysis plan", (),
                                          applicability.coverage_kind)
        elif accepted is not None:
            planned = tuple(item["path"] for item in selections[tool_id]["scope"])
            applicability = Applicability(bool(planned), selections[tool_id]["reason"], planned,
                                          applicability.coverage_kind, applicability.gaps,
                                          applicability.families)
            applicability, _ = _filter_vendor_sast_inputs(applicability, adapter, catalog)
        values.append({"tool_id": tool_id, "capability": adapter.capability, **applicability.as_dict()})
    return values


SEI_CERT_TOOLS = frozenset({"tool-semgrep", "tool-opengrep"})


def _sei_cert_pack(repository: Path) -> Path | None:
    root = repository / "rules" / "sei-cert" / "rules"
    return root if root.is_dir() else None


def _banned_function_drift(repository: Path) -> str | None:
    """Why the generated banned-function rules no longer match [banned_functions] (None when they do)."""

    from appsec_review.rulepacks.banned_functions import check

    try:
        problems = check(repository)
    except (OSError, ValueError, KeyError):
        return "banned-function rules cannot be checked against the configured [banned_functions] table"
    return problems[0] if problems else None


def _semgrep_rule_files(*, repository_root: Path, tool_id: str) -> list[Path]:
    """The rule files mounted for a Semgrep-family tool (mirrors _prerequisites and the argv)."""
    files: list[Path] = []
    if tool_id == "tool-semgrep":
        files += [repository_root / "rules" / "semgrep" / name
                  for name in ("security.yml", "review-signals.yml", "banned-functions.yml")]
    elif tool_id == "tool-opengrep":
        files += [repository_root / "rules" / "semgrep" / name
                  for name in ("review-signals.yml", "banned-functions.yml")]
    pack = _sei_cert_pack(repository_root)
    if pack is not None:
        files += sorted(path for path in pack.rglob("*") if path.suffix in {".yml", ".yaml"})
    return files


def _rule_pack_identity(unit: UnitContext, adapter: ToolAdapter) -> dict[str, Any]:
    from appsec_review.config.assurance import ReviewPolicy
    policy = getattr(unit.job, "review_policy", ReviewPolicy())
    return {"rule_packs": {adapter.tool_id: {
        "release_id": policy.releases.values.get(f"rules_{adapter.tool_id}"),
        "assurance": "supplied_platform_excluded"}}}


def _write_tool_text(destination: Path, content: str) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = destination.parent / f".tmp-{uuid.uuid4().hex}"
    try:
        tmp_path.write_text(content, encoding="utf-8")
        tmp_path.chmod(0o644)
        os.replace(tmp_path, destination)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def _stage_tool_file(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = destination.parent / f".tmp-{uuid.uuid4().hex}"
    try:
        shutil.copyfile(source, tmp_path)
        tmp_path.chmod(0o644)
        os.replace(tmp_path, destination)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def _prerequisites(unit: UnitContext, adapter: ToolAdapter, selection: Applicability) -> tuple[Applicability, tuple[Mount, ...], dict[str, str], str | None]:
    if not selection.applicable:
        return selection, (), {}, None
    mounts: list[Mount] = []
    environment: dict[str, str] = {}
    repository = unit.job.repository_root
    if adapter.tool_id in ("tool-semgrep", "tool-opengrep"):
        rules = repository / "rules" / "semgrep"
        names = (("security.yml", "review-signals.yml", "banned-functions.yml") if adapter.tool_id == "tool-semgrep"
                 else ("review-signals.yml", "banned-functions.yml"))
        if not all((rules / name).is_file() for name in names):
            return selection, (), {}, "supplied Semgrep rule bundle is unavailable"
        mounts.append(Mount(rules, "/rules", True, supplied_platform=True))
    if adapter.tool_id == "tool-gitleaks":
        rules = repository / "rules" / "gitleaks"
        if not (rules / "generic-secrets.toml").is_file():
            return selection, (), {}, "supplied gitleaks rule bundle is unavailable"
        mounts.append(Mount(rules, GITLEAKS_RULES_MOUNT, True, supplied_platform=True))
    if adapter.tool_id in SEI_CERT_TOOLS:
        verified_pack = _sei_cert_pack(repository)
        if verified_pack is None:
            return selection, (), {}, "supplied SEI CERT rule pack is unavailable"
        mounts.append(Mount(verified_pack, SEI_CERT_MOUNT, True, supplied_platform=True))
    if adapter.tool_id == "tool-pmd":
        rules = repository / "rules" / "pmd"
        ruleset = rules / "java-security.xml"
        if not ruleset.is_file():
            return selection, (), {}, "supplied PMD security rules are unavailable"
        mounts.append(Mount(rules, "/rules", True, supplied_platform=True))
        file_list = unit.unit_root / "inputs" / "pmd-files.txt"
        _write_tool_text(file_list, "".join(f"/target/{path}\n" for path in selection.files))
        mounts.append(Mount(file_list, "/inputs/pmd-files.txt", True))
    if adapter.tool_id == "tool-cppcheck" and selection.families.get("compile_database"):
        if unit.job.target_root is None:
            return selection, (), {}, "target root is unavailable for the compile database"
        source = unit.job.target_root / selection.families["compile_database"][0]
        try:
            original = json.loads(source.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            return selection, (), {}, "accepted compile database could not be read"
        cataloged = set(selection.files)
        sanitized = []
        for entry in original:
            if not isinstance(entry, Mapping) or not entry.get("file"):
                continue
            raw_file = Path(str(entry["file"]))
            directory = Path(str(entry.get("directory", unit.job.target_root)))
            resolved = raw_file if raw_file.is_absolute() else directory / raw_file
            try:
                relative = resolved.resolve().relative_to(unit.job.target_root.resolve()).as_posix()
            except ValueError:
                continue
            if relative not in cataloged:
                continue
            sanitized.append({"directory": "/target", "file": f"/target/{relative}",
                              "arguments": ["c++", f"/target/{relative}"]})
        if not sanitized:
            return selection, (), {}, "compile database contained no cataloged C/C++ translation units"
        compile_database = unit.unit_root / "inputs" / "compile_commands.json"
        compile_database.parent.mkdir(parents=True, exist_ok=True)
        tool_input_json(compile_database, sanitized)
        mounts.append(Mount(compile_database, "/inputs/compile_commands.json", True))
        submitted = tuple(sorted({entry["file"].removeprefix("/target/") for entry in sanitized}))
        missing = sorted(cataloged - set(submitted))
        gaps = [*selection.gaps, "compile database flags, include paths, macros and driver were sanitized; "
                "original build context was not submitted"]
        if missing:
            sample = ", ".join(missing[:20])
            gaps.append(f"{len(missing)} selected C/C++ input(s) absent from the compile database "
                        f"were not submitted: {sample}" + (f" (+{len(missing) - 20} more)" if len(missing) > 20 else ""))
        selection = Applicability(True, selection.reason, submitted, selection.coverage_kind,
                                  tuple(gaps), selection.families)
    if adapter.tool_id == "tool-osv-scanner":
        try:
            settings = osv_feed.consumer_settings(unit.job.repository_root, unit.job.run_root)
            identity = osv_feed.verify(settings)
            ecosystems = snapshot_ecosystems(Path(identity["directory"]))
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
            if str(exc).startswith("OSV_SCANNER_REVISION_CONFLICT"):
                return selection, (), {}, "OSV_SCANNER_REVISION_CONFLICT: verified OSV scanner inputs are unavailable"
            return selection, (), {}, f"verified immutable OSV database snapshot is unavailable ({type(exc).__name__})"
        selection, missing_gap = _osv_split_by_snapshot(selection, ecosystems)
        if not selection.files:
            return selection, (), {}, missing_gap
        # Offline mode loads every mounted database whole; never mount one no lockfile needs.
        mounts.extend(offline_database_mounts(ecosystems, {osv_ecosystem(path) for path in selection.files}))
        environment[OSV_DB_ENVIRONMENT] = OSV_DATABASE_ROOT
    if adapter.tool_id == "tool-grype":
        try:
            settings = grype_feed.consumer_settings(unit.job.repository_root, unit.job.run_root)
            identity = grype_feed.verify(settings)
            mounts.append(Mount(Path(identity["directory"]), "/database", True))
            environment["GRYPE_DB_CACHE_DIR"] = "/database"
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
            return selection, (), {}, f"verified immutable Grype database snapshot is unavailable ({type(exc).__name__})"
        syft = unit.output("software_inventory.syft_scan")
        if syft.get("terminal_status") not in {"SUCCEEDED", "PARTIAL"} or not syft.get("scanner_output"):
            return selection, (), {}, "a successful Syft SBOM is required"
        mounts.append(Mount(unit.job.run_root / syft["scanner_output"], "/inputs/syft.json", True))
    return selection, tuple(mounts), environment, None


def _osv_split_by_snapshot(selection: Applicability,
                           ecosystems: Mapping[str, Any]) -> tuple[Applicability, str | None]:
    """Keep lockfiles whose OSV ecosystem the snapshot holds; name the rest as a coverage gap.

    osv-scanner 1.9.2 aborts the whole offline run (exit 127) when any scanned lockfile needs an
    ecosystem with no local database, so uncovered inputs are withheld and recorded, never hidden.
    """
    missing: dict[str, list[str]] = {}
    kept: list[str] = []
    for path in selection.files:
        ecosystem = osv_ecosystem(path)
        if ecosystem is not None and ecosystem not in ecosystems:
            missing.setdefault(ecosystem, []).append(path)
        else:
            kept.append(path)
    if not missing:
        return selection, None
    count = sum(len(paths) for paths in missing.values())
    sample = ", ".join(sorted(path for paths in missing.values() for path in paths)[:10])
    gap = osv_missing_ecosystem_gap(missing, f"{count} lockfile(s): {sample}")
    if not kept:
        # Supported inputs exist but none can be matched: the caller records this as BLOCKED.
        return (Applicability(True, gap, (), selection.coverage_kind, selection.gaps,
                              selection.families), gap)
    reason = f"{selection.reason}; {count} lockfile(s) need an ecosystem absent from the OSV snapshot"
    return (Applicability(True, reason, tuple(kept), selection.coverage_kind,
                          (*selection.gaps, gap), selection.families), gap)


def _scope_identity(catalog: ScanCatalog, selection: Applicability) -> str:
    hashes = {str(item["path"]): item.get("sha256") for item in catalog.files}
    value = [{"path": path, "sha256": hashes.get(path)} for path in selection.files]
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _extra_identity(mounts: tuple[Mount, ...]) -> dict[str, str]:
    identity: dict[str, str] = {}
    for mount in mounts:
        if mount.supplied_platform:
            continue
        source = mount.source.resolve()
        if source.is_file():
            identity[mount.target] = file_sha256(source)
        elif source.is_dir():
            digest = hashlib.sha256()
            for path in sorted((item for item in source.rglob("*") if item.is_file()),
                               key=lambda item: item.relative_to(source).as_posix()):
                digest.update(path.relative_to(source).as_posix().encode())
                digest.update(file_sha256(path).encode())
            identity[mount.target] = digest.hexdigest()
    return identity


def _checkpoint_identity(unit: UnitContext, adapter: ToolAdapter, catalog: ScanCatalog,
                         selection: Applicability, image_id: str, mounts: tuple[Mount, ...]) -> str:
    from appsec_review.config.assurance import ReviewPolicy
    policy = getattr(unit.job, "review_policy", ReviewPolicy())
    value = {
        "publication_contract": "explicit-raw-artifacts/1",
        "tool_id": adapter.tool_id, "target_fingerprint": catalog.source_fingerprint,
        "catalog_handoff": catalog.handoff_sha256, "scope": _scope_identity(catalog, selection),
        "image_id": image_id, "adapter": adapter.adapter_identity, "parser": adapter.parser_identity,
        "normalizer": NORMALIZER_IDENTITY, "validator": "static-tool-evidence/2",
        "inputs": _extra_identity(mounts),
        "releases": {key: policy.releases.values.get(key) for key in
                     ("platform", "validation", adapter.tool_id, f"rules_{adapter.tool_id}")},
        **_rule_pack_identity(unit, adapter),
        **({"language_rule_coverage": 3} if adapter.tool_id in SEI_CERT_TOOLS else {}),
        "job_settings": dict(unit.job.config.settings),
        "task_settings": dict(unit.job.config.step(unit.step_id).task(unit.task_id).settings),
    }
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _separate_parser_diagnostics(
    records: list[dict[str, Any]], tool_id: str = "",
) -> tuple[list[dict[str, Any]], list[str], list[InputDecision]]:
    """Keep scanner diagnostics out of observations while preserving them as coverage gaps.

    A tool's own recognized "unsupported input" report (``not_applicable_input``) is SKIPPED_NA for
    that input, counted separately, and never a gap or an observation.
    """
    observations: list[dict[str, Any]] = []
    gaps: list[str] = []
    skipped: dict[str, InputDecision] = {}
    for record in records:
        if record.get("not_applicable_input"):
            path = _container_relative(str(record["not_applicable_input"]))
            skipped.setdefault(path, InputDecision(
                path, tool_id, ReasonCode.TOOL_REPORTED_UNSUPPORTED_INPUT,
                str(record.get("not_applicable_reason") or "tool reported an unsupported input")))
            continue
        gap = record.get("coverage_gap")
        if gap:
            gaps.append(str(gap))
        if not record.get("gap_only"):
            observations.append(record)
    return observations, list(dict.fromkeys(gaps)), list(skipped.values())


def _write_evidence(unit: UnitContext, adapter: ToolAdapter, catalog: ScanCatalog,
                    selection: Applicability, *, tool_identity: Mapping[str, Any],
                    raw_artifacts: tuple[Path, ...], observations: list[dict[str, Any]],
                    terminal_status: str, gaps: tuple[str, ...],
                    not_applicable: tuple[InputDecision, ...] = (),
                    include_limitations: bool = True,
                    source_inventory: Path | None = None,
                    native_observation_sources: tuple[Mapping[str, Any], ...] = ()) -> tuple[dict[str, Any], Path]:
    stem = adapter.tool_id.removeprefix("tool-").replace("-", "_")
    destination = unit.job.output_file(STATIC_TOOL_EVIDENCE, f"{stem}-evidence.json")
    envelope = build_envelope(
        tool={**tool_identity, **_rule_pack_identity(unit, adapter)}, target_fingerprint=catalog.source_fingerprint,
        applicability=selection.as_dict(), coverage_scope={
            "kind": selection.coverage_kind, "paths": list(selection.files),
            "path_count": len(selection.files),
        }, gaps=(*selection.gaps, *(adapter.limitations if include_limitations else ()), *gaps),
        raw_artifacts=raw_artifacts,
        parser_identity=adapter.parser_identity, observations=observations,
        cataloged_paths=catalog.paths, terminal_status=terminal_status, run_root=unit.job.run_root,
        source_hashes={str(item["path"]): str(item["sha256"]) for item in catalog.files if item.get("sha256")},
    )
    envelope["not_applicable_inputs"] = not_applicable_summary(not_applicable)
    if adapter.capability == "source_sast":
        envelope["native_observation_sources"] = list(native_observation_sources)
    if source_inventory is not None:
        envelope["source_inventory"] = _artifact(unit.job.run_root, source_inventory)
        if envelope["source_inventory"] not in envelope["raw_artifacts"]:
            raise ValueError("source inventory is not an exact raw artifact")
    if envelope["records"]:
        provenance_receipt = validate_observation_provenance(
            unit.job.run_root, envelope["records"], parser_identity=adapter.parser_identity,
            events=unit.job.events, unit_id=unit.unit_id)
        envelope["provenance_receipt"] = provenance_receipt
    atomic_json(destination, envelope)
    return envelope, destination


def _settings(unit: UnitContext) -> EvidenceCollectionSettings:
    typed = unit.job.config.typed_settings
    if isinstance(typed, EvidenceCollectionSettings):
        return typed
    return parse_evidence_collection_settings(unit.job.config.settings)


@dataclass(frozen=True, slots=True)
class _Invocation:
    """One container launch: a tool's whole selection, an OSV project chunk, or a Cppcheck source chunk."""

    selection: Applicability
    mounts: tuple[Mount, ...]
    project_root: str | None = None
    chunk_index: int | None = None
    # Names the launch in gaps, e.g. "project web (2 lockfile(s))"; empty for whole-selection runs.
    subject: str = ""
    # Mount only the selected files, so includes that reach outside the selection stay unresolved.
    isolated: bool = False

    @property
    def partitioned(self) -> bool:
        return self.project_root is not None or self.chunk_index is not None


@dataclass(slots=True)
class _InvocationOutcome:
    raw_paths: tuple[Path, ...] = ()
    output: Path | None = None
    result: ExecutionResult | None = None
    observations: list[dict[str, Any]] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    not_applicable: list[InputDecision] = field(default_factory=list)
    error_class: str | None = None
    oom_killed: bool = False
    timed_out: bool = False
    # Replaced by one header-isolated launch over the same files.
    rescanned: bool = False
    # Replaced by two smaller launches after an OOM kill; its files are accounted for by those.
    split: bool = False
    attempt: int = 0
    native_outputs: list[dict[str, Any]] = field(default_factory=list)
    observation_source: dict[str, Any] | None = None
    # Inputs the engine reported as read (Semgrep/OpenGrep only).
    read_files: frozenset[str] = frozenset()


def osv_project_groups(paths: Iterable[str],
                       projects: Iterable[Mapping[str, Any]]) -> dict[str, tuple[str, ...]]:
    """Assign each lockfile to its deepest containing cataloged project root.

    A lockfile under no project root groups by its parent directory. Roots are target-relative
    POSIX paths; ``.`` is the target root and contains every path.
    """
    roots = {PurePosixPath(str(item["root"])).as_posix() for item in projects if item.get("root") is not None}
    groups: dict[str, list[str]] = {}
    for path in sorted(set(paths)):
        pure = PurePosixPath(path)
        containing = [root for root in roots
                      if root == "." or pure.parts[:len(PurePosixPath(root).parts)] == PurePosixPath(root).parts]
        root = (max(containing, key=lambda item: 0 if item == "." else len(PurePosixPath(item).parts))
                if containing else pure.parent.as_posix())
        groups.setdefault(root, []).append(path)
    return {root: tuple(groups[root]) for root in sorted(groups)}


def _plan_invocations(adapter: ToolAdapter, catalog: ScanCatalog, selection: Applicability,
                      mounts: tuple[Mount, ...], max_lockfiles: int,
                      max_cppcheck_files: int = 160,
                      *, target_root: Path | None = None,
                      batch_size: int = DEFAULT_SCANNER_BATCH_SIZE) -> list[_Invocation]:
    """One launch for most tools; bounded chunks for osv-scanner projects and Cppcheck source trees.

    osv-scanner's offline mode loads each mounted ecosystem database whole, so each launch mounts
    only the databases its own lockfiles need, and one project's failure loses only that project.
    Cppcheck source-mode invocations without a compile database separate C inputs from C++ inputs
    whenever C++ ``.h`` headers require ``--language=c++``, and split large file sets into bounded
    chunks so each container finishes well within the uniform 600s scanner timeout.
    """
    if adapter.tool_id == "tool-cppcheck" and not selection.families.get("compile_database") and selection.files:
        c_files, cpp_files, cpp_headers = partition_cppcheck_sources(
            selection.files,
            target_root if target_root is not None else catalog.target_root,
            known_cpp_headers=selection.families.get("cpp_headers", ()),
        )
        base_families = {key: value for key, value in selection.families.items() if key != "language"}
        if not cpp_headers:
            language_passes: list[tuple[tuple[str, ...], Mapping[str, tuple[str, ...]]]] = [
                (selection.files, MappingProxyType(base_families)),
            ]
        elif not c_files:
            language_passes = [
                (cpp_files, MappingProxyType({**base_families, "cpp_headers": cpp_headers, "language": ("c++",)})),
            ]
        else:
            c_families = {key: value for key, value in base_families.items() if key != "cpp_headers"}
            cpp_families = {**base_families, "cpp_headers": cpp_headers, "language": ("c++",)}
            language_passes = [
                (c_files, MappingProxyType(c_families)),
                (cpp_files, MappingProxyType(cpp_families)),
            ]
        chunk_specs = [
            (group[index:index + max_cppcheck_files], families)
            for group, families in language_passes
            if group
            for index in range(0, len(group), max_cppcheck_files)
        ]
        if len(chunk_specs) == 1:
            chunk, families = chunk_specs[0]
            return [_Invocation(
                Applicability(selection.applicable, selection.reason, chunk,
                              selection.coverage_kind, selection.gaps, families),
                mounts,
            )]
        return [
            _Invocation(
                Applicability(True, selection.reason, chunk, selection.coverage_kind,
                              selection.gaps, families),
                mounts,
                chunk_index=number,
                subject=f" for source chunk {number}/{len(chunk_specs)} ({len(chunk)} file(s))",
            )
            for number, (chunk, families) in enumerate(chunk_specs, start=1)
        ]
    if adapter.tool_id == "tool-gosec" and selection.files:
        by_dir: dict[str, list[str]] = {}
        for path in selection.files:
            by_dir.setdefault(PurePosixPath(path).parent.as_posix(), []).append(path)
        pkg_dirs = sorted(by_dir)
        if batch_size > 0 and len(pkg_dirs) > batch_size:
            dir_batches = [pkg_dirs[idx:idx + batch_size] for idx in range(0, len(pkg_dirs), batch_size)]
            return [
                _Invocation(
                    Applicability(
                        True,
                        selection.reason,
                        tuple(path for pkg in dir_batch for path in by_dir[pkg]),
                        selection.coverage_kind,
                        selection.gaps,
                        selection.families,
                    ),
                    mounts,
                    chunk_index=number,
                    subject=f" for package batch {number}/{len(dir_batches)} ({len(dir_batch)} package(s))",
                )
                for number, dir_batch in enumerate(dir_batches, start=1)
            ]
        return [_Invocation(selection, mounts)]
    if adapter.tool_id in _ARGV_BATCHED_TOOLS and batch_size > 0 and len(selection.files) > batch_size:
        chunks = [selection.files[idx:idx + batch_size] for idx in range(0, len(selection.files), batch_size)]
        return [
            _Invocation(
                Applicability(
                    True,
                    selection.reason,
                    chunk,
                    selection.coverage_kind,
                    selection.gaps,
                    selection.families,
                ),
                mounts,
                chunk_index=number,
                subject=f" for source batch {number}/{len(chunks)} ({len(chunk)} file(s))",
            )
            for number, chunk in enumerate(chunks, start=1)
        ]
    if adapter.tool_id != "tool-osv-scanner":
        return [_Invocation(selection, mounts)]
    database_targets = {mount.target for mount in mounts
                        if mount.target.startswith(f"{OSV_DATABASE_ROOT}/osv-scanner/")}
    shared = tuple(mount for mount in mounts if mount.target not in database_targets)
    invocations: list[_Invocation] = []
    for root, paths in osv_project_groups(selection.files, catalog.projects).items():
        chunks = [paths[index:index + max_lockfiles] for index in range(0, len(paths), max_lockfiles)]
        name = "at the target root" if root == "." else root
        for number, chunk in enumerate(chunks, start=1):
            needed = {database_mount_target(str(osv_ecosystem(path))) for path in chunk}
            part = f"chunk {number}/{len(chunks)}, " if len(chunks) > 1 else ""
            invocations.append(_Invocation(
                Applicability(True, selection.reason, chunk, selection.coverage_kind, selection.gaps,
                              selection.families),
                (*shared, *(mount for mount in mounts if mount.target in needed & database_targets)),
                root, f" for project {name} ({part}{len(chunk)} lockfile(s))"))
    return invocations


def _oom_splittable(adapter: ToolAdapter, invocation: _Invocation) -> bool:
    """Whether the launch takes a plain file list that can be halved without changing its meaning."""
    selection = invocation.selection
    return len(selection.files) > 1 and (
        adapter.tool_id in _ARGV_BATCHED_TOOLS
        or (adapter.tool_id == "tool-cppcheck" and not selection.families.get("compile_database")))


def _isolatable(adapter: ToolAdapter, invocation: _Invocation) -> bool:
    """Whether a Cppcheck source-mode launch can be repeated without the rest of the tree.

    Cppcheck follows relative includes even without include paths, so one precompiled header can
    pull a large header tree into every file and configuration.
    """
    return (adapter.tool_id == "tool-cppcheck" and bool(invocation.selection.files)
            and not invocation.selection.families.get("compile_database"))


def _isolated_invocation(invocation: _Invocation, next_index: int) -> _Invocation:
    origin = f"chunk {invocation.chunk_index}" if invocation.chunk_index is not None else "the full input"
    count = len(invocation.selection.files)
    contents = invocation.selection.files[0] if count == 1 else f"{count} file(s)"
    return replace(invocation, chunk_index=next_index, isolated=True,
                   subject=f" for source batch {next_index} ({contents}; {origin} without repository headers)")


def _split_invocation(invocation: _Invocation, next_index: int) -> tuple[_Invocation, _Invocation]:
    files = invocation.selection.files
    middle = (len(files) + 1) // 2
    origin = f"split from {invocation.chunk_index}" if invocation.chunk_index is not None else "split from the full input"

    def part(chunk: tuple[str, ...], index: int) -> _Invocation:
        contents = chunk[0] if len(chunk) == 1 else f"{len(chunk)} file(s)"
        return replace(invocation, selection=replace(invocation.selection, files=chunk),
                       chunk_index=index, subject=f" for source batch {index} ({contents}; {origin})")

    return part(files[:middle], next_index), part(files[middle:], next_index + 1)


def _run_invocation(unit: UnitContext, adapter: ToolAdapter, catalog: ScanCatalog,
                    invocation: _Invocation, index: int, *, executor: ContainerExecutor, tool: Any,
                    image_id: str, fail_tool: str | None, retries: int, swift_present: bool,
                    environment: Mapping[str, str], memory: str | None,
                    input_identities: Mapping[str, str],
                    split_on_oom: bool = False, retry_timeouts: bool = True) -> _InvocationOutcome:
    """Launch one invocation with bounded retries; failures become gaps naming the invocation.

    With ``split_on_oom`` an OOM kill is not retried: the same files would need the same memory,
    so the caller splits them instead. Without ``retry_timeouts`` a timeout is not retried either.
    """
    selection, mounts, subject = invocation.selection, invocation.mounts, invocation.subject
    outcome = _InvocationOutcome()
    if invocation.project_root is not None:
        project_fields: dict[str, Any] = {"project_root": invocation.project_root,
                                          "lockfile_count": len(selection.files)}
    elif invocation.chunk_index is not None:
        project_fields = {"chunk_index": invocation.chunk_index,
                          "file_count": len(selection.files)}
    else:
        project_fields = {}
    tool_identity = {"name": tool.name, "version": tool.version, "image_id": image_id}
    from appsec_review.runtime import execution_safety as safety
    for attempt in range(1 if safety.active() else retries + 1):
        safety.check_running()
        outcome.attempt = attempt
        outcome.observations = []
        outcome.observation_source = None
        outcome.oom_killed = outcome.timed_out = False
        io_root = unit.job.output_dir(STATIC_TOOL_IO) / adapter.tool_id
        if not invocation.partitioned:
            scratch = io_root / "scratch" / f"attempt_{attempt + 1:02d}"
            invocation_key = f"{attempt + 1}"
        else:
            scratch = io_root / "scratch" / f"invocation_{index + 1:03d}" / f"attempt_{attempt + 1:02d}"
            invocation_key = f"invocation-{index + 1}:{attempt + 1}"
        invocation_id = hashlib.sha256(
            f"{unit.job.run_id}:{unit.job.attempt_id}:{unit.unit_id}:{invocation_key}".encode()).hexdigest()
        invoked = time.monotonic()
        unit.job.events.write("TOOL_INVOCATION_STARTED", unit_id=unit.unit_id,
                              tool_invocation_id=invocation_id, tool_id=adapter.tool_id,
                              tool_identity=tool_identity, input_identities=dict(input_identities),
                              retry_count=attempt, **project_fields)
        if adapter.tool_id == "tool-trivy":
            staged = scratch / "inputs"
            for relative in selection.files:
                source = (unit.job.target_root or Path()) / relative
                destination = staged / relative
                _stage_tool_file(source, destination)
        execution_target = unit.job.target_root or Path()
        if invocation.isolated or adapter.tool_id in {"tool-gitleaks", "tool-syft"} or (
                swift_present and not unit.job.tools.enable_swift and adapter.tool_id not in {
                    "tool-spotbugs", "tool-blint", "tool-grype"}):
            stage_id = hashlib.sha256(canonical_json({
                "tool": adapter.tool_id, "files": list(selection.files),
                "catalog": catalog.handoff_sha256,
            })).hexdigest()[:16]
            staged_target = unit.job.run_root / ".scratch" / "scanner-inputs" / stage_id
            staged_target.mkdir(parents=True, exist_ok=True)
            if staged_target.is_symlink() or any(path.is_symlink() for path in staged_target.rglob("*")):
                raise ValueError("staged scanner inputs contain a symlink")
            hashes = {str(item["path"]): str(item.get("sha256", "")) for item in catalog.files}
            for relative in selection.files:
                if relative not in hashes:
                    raise ValueError(f"scanner input is not in the accepted catalog: {relative}")
                source = execution_target / relative
                if (execution_target.resolve() not in source.resolve().parents
                        or any(path.is_symlink() for path in (source, *source.parents))
                        or not source.is_file() or file_sha256(source) != hashes[relative]):
                    raise ValueError(f"accepted scanner input changed or escapes the target: {relative}")
                destination = staged_target / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                if destination.is_symlink():
                    raise ValueError(f"staged scanner input identity changed: {relative}")
                if destination.exists():
                    destination_digest = file_sha256(destination)
                else:
                    _stage_tool_file(source, destination)
                    destination_digest = file_sha256(destination)
                if destination_digest != hashes[relative]:
                    raise ValueError(f"staged scanner input identity changed: {relative}")
            staged_files = {
                path.relative_to(staged_target).as_posix()
                for path in staged_target.rglob("*")
                if (path.is_file() or path.is_symlink()) and not path.name.startswith(".tmp-")
            }
            if staged_files != set(selection.files):
                raise ValueError("staged scanner inputs differ from the accepted selection")
            execution_target = staged_target
        gaps: list[str] = []
        native_start = len(outcome.native_outputs)
        result = None

        def retain_available_report(*, complete: bool) -> None:
            output = (scratch / adapter.output_file.removeprefix("/scratch/")
                      if adapter.output_file else attempt_paths[0])
            if output.is_file() and output.stat().st_size > tool.output_bytes:
                gaps.append(f"native_output_unavailable: expected report exceeded its byte bound{subject}")
                output = attempt_paths[0]
            if not output.is_file():
                output = attempt_paths[0]
            if output.is_file() and output.stat().st_size <= tool.output_bytes:
                outcome.native_outputs.append(retain_native_output(
                    unit.job.run_root, output, parser_identity=adapter.parser_identity,
                    complete=complete and not (
                        result.stdout_truncated if output == attempt_paths[0] else False),
                    native_result_count=0,
                    execution_reference=_artifact(unit.job.run_root, attempt_paths[2]),
                    events=unit.job.events, unit_id=unit.unit_id).as_dict())
            else:
                gaps.append(f"native_output_unavailable: no report within its byte bound{subject}")

        try:
            if fail_tool == adapter.tool_id:
                raise RuntimeError(f"injected bounded failure: {adapter.tool_id}{subject}")
            result = executor.execute(ExecutionRequest(
                tool_id=adapter.tool_id,
                argv=adapter.argv(tool.executable, selection,
                                  unit.job.config.step(unit.step_id).task(unit.task_id).settings),
                target_root=execution_target, scratch_root=scratch,
                extra_mounts=mounts, environment=environment, memory=memory,
                accepted_exit_codes=frozenset(adapter.accepted_exit_codes),
                expected_nonzero=lambda code, _stdout, stderr: (
                    adapter.tool_id == "tool-osv-scanner"
                    and no_packages_declared(code, stderr, selection.files)),
            ))
            outcome.result = result
            attempt_paths = (unit.job.run_root / result.stdout_path,
                             unit.job.run_root / result.stderr_path,
                             unit.job.run_root / result.receipt_path)
            outcome.raw_paths = (*outcome.raw_paths, *attempt_paths)
            if result.stdout_truncated:
                gaps.append(f"stdout was truncated at the configured byte bound{subject}")
            if result.stderr_truncated:
                gaps.append(f"stderr was truncated at the configured byte bound{subject}")
            outcome.oom_killed, outcome.timed_out = result.oom_killed, result.timed_out
            if result.timed_out:
                raise RuntimeError(f"{adapter.tool_id} timed out{subject}")
            if result.oom_killed:
                raise RuntimeError(f"{adapter.tool_id} was OOM-killed{subject}")
            if (adapter.tool_id == "tool-osv-scanner" and attempt_paths[1].is_file() and
                    no_packages_declared(result.exit_code, attempt_paths[1].read_bytes(), selection.files)):
                # Every lockfile was scanned and declares no packages: nothing can match an advisory.
                retain_available_report(complete=True)
                outcome.not_applicable = [InputDecision(
                    path, adapter.tool_id, ReasonCode.TOOL_REPORTED_UNSUPPORTED_INPUT,
                    "osv-scanner scanned the lockfile and found 0 packages") for path in selection.files]
                outcome.error_class = None
                unit.job.events.write("TOOL_INVOCATION_COMPLETED", unit_id=unit.unit_id,
                                      tool_invocation_id=invocation_id, tool_id=adapter.tool_id,
                                      tool_identity=tool_identity, disposition="SUCCEEDED", retry_count=attempt,
                                      result_count=0, gap_count=len(gaps), gaps=gaps[:50],
                                      checkpoint_reused=False, truncated=False,
                                      duration_ms=max(0, int((time.monotonic() - invoked) * 1000)),
                                      **project_fields)
                outcome.gaps.extend(gaps)
                return outcome
            if result.exit_code not in adapter.accepted_exit_codes:
                stderr = attempt_paths[1].read_bytes() if attempt_paths[1].is_file() else b""
                missing = (osv_missing_ecosystems(stderr)
                           if adapter.tool_id == "tool-osv-scanner" else ())
                if missing:
                    raise RuntimeError(osv_missing_ecosystem_gap(
                        missing, f"the lockfiles{subject}" if subject else "the selected lockfiles"))
                detail = bounded_diagnostic(stderr)
                raise RuntimeError(f"{adapter.tool_id} exited with {result.exit_code}{subject}" +
                                   (f": {detail}" if detail else ""))
            if adapter.collector is not None:
                try:
                    adapter.collector(scratch)
                except (OSError, ValueError, UnicodeError) as exc:
                    raise RuntimeError(f"{adapter.tool_id} report could not be assembled{subject} "
                                       f"({type(exc).__name__}: {exc})") from exc
            if adapter.stderr_gaps is not None and attempt_paths[1].is_file():
                gaps.extend(adapter.stderr_gaps(attempt_paths[1].read_bytes()))
            output = scratch / adapter.output_file.removeprefix("/scratch/") if adapter.output_file else attempt_paths[0]
            if not output.is_file():
                raise RuntimeError(f"{adapter.tool_id} did not produce its expected output{subject}")
            if output.stat().st_size > tool.output_bytes:
                raise RuntimeError(f"{adapter.tool_id} output artifact exceeded its byte bound{subject}")
            if output not in outcome.raw_paths:
                outcome.raw_paths = (*outcome.raw_paths, output)
            payload = output.read_bytes()
            pinned_output = {"path": output.relative_to(unit.job.run_root).as_posix(),
                             "sha256": hashlib.sha256(payload).hexdigest(), "size_bytes": len(payload)}
            try:
                parsed = adapter.parse(payload)
            except ValueError:
                retained = retain_native_output(
                    unit.job.run_root, output, parser_identity=adapter.parser_identity,
                    complete=not (result.stdout_truncated if output == attempt_paths[0] else False),
                    native_result_count=0, expected=pinned_output,
                    execution_reference=_artifact(unit.job.run_root, attempt_paths[2]),
                    events=unit.job.events, unit_id=unit.unit_id)
                outcome.native_outputs.append(retained.as_dict())
                raise RuntimeError(f"{adapter.tool_id} parser incompatibility{subject}") from None
            assembled = json.loads(payload) if adapter.tool_id == "tool-blint" else {}
            assembled_truncated = bool(assembled.get("truncated") or assembled.get("skipped_metadata"))
            retained = retain_native_output(
                unit.job.run_root, output, parser_identity=adapter.parser_identity,
                complete=not assembled_truncated and not (
                    result.stdout_truncated if output == attempt_paths[0] else False),
                native_result_count=len(parsed), expected=pinned_output,
                execution_reference=_artifact(unit.job.run_root, attempt_paths[2]),
                events=unit.job.events, unit_id=unit.unit_id)
            outcome.native_outputs.append(retained.as_dict())
            try:
                report_refs = {}
                for record in parsed:
                    native = retained
                    if record.get("_native_report"):
                        report = str(record["_native_report"])
                        if report != "findings.json" or adapter.tool_id != "tool-blint":
                            raise ValueError("unexpected native report source")
                        if report not in report_refs:
                            native_path = scratch / report
                            report_refs[report] = retain_native_output(
                                unit.job.run_root, native_path, parser_identity=adapter.parser_identity,
                                complete=True,
                                native_result_count=len(json.loads(native_path.read_bytes()).get("findings", [])),
                                execution_reference=_artifact(unit.job.run_root, attempt_paths[2]),
                                events=unit.job.events, unit_id=unit.unit_id)
                            outcome.native_outputs.append(report_refs[report].as_dict())
                        native = report_refs[report]
                    selector = record.get("_native_selector")
                    if selector is not None:
                        record["_native_refs"] = [select_native(native, selector).as_dict()]
                    elif not record.get("gap_only"):
                        raise ValueError("parser omitted the exact native result selector")
                observations, parser_gaps, reported_not_applicable = _separate_parser_diagnostics(
                    parsed, adapter.tool_id)
                reject_swift_derived(
                    observations, enabled=unit.job.tools.enable_swift,
                    context=f"{adapter.tool_id} observations")
                gaps.extend(parser_gaps)
                if adapter.tool_id == "tool-cppcheck" and selection.files and not observations:
                    unopened = {_container_relative(record["path"]) for record in parsed
                                if record.get("rule_id") == "missingFile" and record.get("path")}
                    if unopened.issuperset(selection.files):
                        raise RuntimeError(f"Cppcheck could not open any of its {len(selection.files)} submitted inputs")
                if adapter.tool_id == "tool-checkov":
                    known = {item.path for item in reported_not_applicable}
                    reported_not_applicable.extend(
                        InputDecision(path, adapter.tool_id, ReasonCode.TOOL_REPORTED_UNSUPPORTED_INPUT,
                                      "Checkov accepted the input and reported no check, skip, or parse error")
                        for path in checkov_unreported_inputs(output.read_bytes(), selection.files)
                        if path not in known)
                if adapter.tool_id in SEI_CERT_TOOLS:
                    dropped_gaps, dropped_na = semgrep_unscanned_inputs(
                        output.read_bytes(), selection.files,
                        semgrep_rule_languages(_semgrep_rule_files(repository_root=unit.job.repository_root,
                                                                   tool_id=adapter.tool_id)),
                        _container_relative)
                    gaps.extend(dropped_gaps)
                    outcome.read_files = semgrep_scanned_inputs(output.read_bytes(), _container_relative)
                    known = {item.path for item in reported_not_applicable}
                    reported_not_applicable.extend(
                        InputDecision(path, adapter.tool_id, ReasonCode.TOOL_REPORTED_UNSUPPORTED_INPUT, reason)
                        for path, reason in dropped_na if path not in known)
            except (ValueError, KeyError, TypeError, UnicodeError, json.JSONDecodeError) as exc:
                raise RuntimeError(f"{adapter.tool_id} parser incompatibility{subject} "
                                   f"({type(exc).__name__})") from exc
            outcome.output = output
            outcome.observations = observations
            outcome.observation_source = retained.as_dict()
            outcome.not_applicable = reported_not_applicable
            outcome.gaps.extend(gaps)
            outcome.error_class = None
            effective_gaps = list(dict.fromkeys((*selection.gaps, *adapter.limitations, *outcome.gaps)))
            unit.job.events.write("TOOL_INVOCATION_COMPLETED", unit_id=unit.unit_id,
                                  tool_invocation_id=invocation_id, tool_id=adapter.tool_id,
                                  tool_identity=tool_identity, disposition="SUCCEEDED", retry_count=attempt,
                                  result_count=len(observations), gap_count=len(effective_gaps),
                                  gaps=effective_gaps[:50], checkpoint_reused=False,
                                  truncated=result.stdout_truncated or result.stderr_truncated,
                                  duration_ms=max(0, int((time.monotonic() - invoked) * 1000)),
                                  **project_fields)
            return outcome
        except (RuntimeError, subprocess.SubprocessError) as exc:
            if result is not None and len(outcome.native_outputs) == native_start:
                retain_available_report(complete=False)
            outcome.error_class = type(exc).__name__
            outcome.observations = []
            outcome.gaps.extend((*gaps, str(exc)))
            unit.job.events.write("TOOL_INVOCATION_COMPLETED", unit_id=unit.unit_id,
                                  tool_invocation_id=invocation_id, tool_id=adapter.tool_id,
                                  tool_identity=tool_identity, disposition="FAILED", retry_count=attempt,
                                  error_class=outcome.error_class, result_count=0,
                                  gap_count=len(outcome.gaps), gaps=outcome.gaps[-50:],
                                  checkpoint_reused=False, truncated=False,
                                  duration_ms=max(0, int((time.monotonic() - invoked) * 1000)),
                                  **project_fields)
            safety.fail(f"{adapter.tool_id} failed: {exc}", action=f"scanner.{adapter.tool_id}")
            if (outcome.oom_killed and split_on_oom) or (outcome.timed_out and not retry_timeouts):
                break
    return outcome


def _merge_osv_outputs(unit: UnitContext, invocations: list[_Invocation],
                       outcomes: list[_InvocationOutcome]) -> Path:
    """One osv-scanner-shaped document holding every successful project's ``results``.

    Each per-project output stays a raw artifact under its own byte bound; this merged view is
    the task's ``scanner_output`` and records which bounded output each result came from.
    """
    results: list[Any] = []
    sources: list[dict[str, Any]] = []
    for invocation, outcome in zip(invocations, outcomes):
        if outcome.output is None:
            continue
        document = json.loads(outcome.output.read_bytes())
        results.extend(document.get("results", []) if isinstance(document, Mapping) else [])
        sources.append({"project_root": invocation.project_root,
                        "lockfiles": list(invocation.selection.files),
                        "output": _artifact(unit.job.run_root, outcome.output)})
    destination = unit.job.output_dir(STATIC_TOOL_IO) / "tool-osv-scanner" / "osv-scanner-merged.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    atomic_json(destination, {"schema": "appsec-review/osv-scanner-merged-output/1",
                              "results": results, "invocations": sources})
    return destination


def _merge_cppcheck_outputs(unit: UnitContext, outcomes: list[_InvocationOutcome]) -> Path:
    """Assemble one valid XML v2 document holding every successful Cppcheck chunk's ``<error>`` entries."""
    merged_root = ET.Element("results", {"version": "2"})
    cppcheck_elem: ET.Element | None = None
    errors_elem = ET.SubElement(merged_root, "errors")
    for outcome in outcomes:
        if outcome.output is None:
            continue
        chunk_root = ET.fromstring(outcome.output.read_bytes().decode("utf-8"))
        if cppcheck_elem is None:
            found_cpp = chunk_root.find("cppcheck")
            if found_cpp is not None:
                cppcheck_elem = copy.deepcopy(found_cpp)
        found_errors = chunk_root.find("errors")
        if found_errors is not None:
            for err in found_errors:
                errors_elem.append(copy.deepcopy(err))
    if cppcheck_elem is not None:
        merged_root.insert(0, cppcheck_elem)
    destination = unit.job.output_dir(STATIC_TOOL_IO) / "tool-cppcheck" / "cppcheck-merged.xml"
    destination.parent.mkdir(parents=True, exist_ok=True)
    payload = b'<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(merged_root, encoding="utf-8") + b"\n"
    atomic_bytes(destination, payload)
    return destination


def _merge_chunk_outputs(unit: UnitContext, adapter: ToolAdapter, invocations: list[_Invocation],
                         outcomes: list[_InvocationOutcome]) -> Path:
    """Record per-batch raw outputs for chunked positional-argv scanner runs."""
    sources = [
        {
            "chunk_index": invocation.chunk_index,
            "file_count": len(invocation.selection.files),
            "output": _artifact(unit.job.run_root, outcome.output),
        }
        for invocation, outcome in zip(invocations, outcomes)
        if outcome.output is not None
    ]
    stem = adapter.tool_id.removeprefix("tool-").replace("-", "_")
    destination = unit.job.output_dir(STATIC_TOOL_IO) / adapter.tool_id / f"{stem}-merged.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    atomic_json(destination, {
        "schema": "appsec-review/scanner-chunked-output/1",
        "tool_id": adapter.tool_id,
        "invocations": sources,
    })
    return destination


def _execute_tool(unit: UnitContext, adapter: ToolAdapter, catalog: ScanCatalog,
                  executor_factory: ExecutorFactory, fail_tool: str | None,
                  planned: Applicability | None = None, *, swift_present: bool = False) -> Mapping[str, Any]:
    selection = _apply_swift_policy(
        planned if planned is not None else adapter.applicability(catalog),
        enabled=unit.job.tools.enable_swift)
    if swift_present and not unit.job.tools.enable_swift and SWIFT_KNOWN_GAP not in selection.gaps:
        selection = Applicability(
            selection.applicable, selection.reason, selection.files, selection.coverage_kind,
            (*selection.gaps, SWIFT_KNOWN_GAP), selection.families)
    selection, vendor_not_applicable = _filter_vendor_sast_inputs(selection, adapter, catalog)
    selection, format_not_applicable = _filter_supported_inputs(selection, adapter, unit.job.target_root)
    not_applicable = (*vendor_not_applicable, *format_not_applicable)
    if adapter.tool_id == "tool-grype" and unit.job.tools.disable_grype:
        gap = "Grype coverage was configured disabled by tools.disable_grype"
        envelope, path = _write_evidence(
            unit, adapter, catalog, selection,
            tool_identity={"id": adapter.tool_id, "disposition": "configured_disabled"},
            raw_artifacts=(), observations=[], terminal_status="NOT_APPLICABLE", gaps=(gap,),
        )
        unit.job.events.write("TOOL_CONFIGURED_DISABLED", unit_id=unit.unit_id,
                              tool_id=adapter.tool_id, disposition="CONFIGURED_DISABLED",
                              gap_count=1, gaps=[gap], checkpoint_reused=False)
        return {"tool_id": adapter.tool_id, "capability": adapter.capability,
                "terminal_status": "NOT_APPLICABLE", "coverage_disposition": "CONFIGURED_DISABLED",
                "checkpoint_reused": False, "artifact": _artifact(unit.job.run_root, path),
                "scanner_output": None, "execution": None, "record_count": 0,
                "gaps": envelope["exclusions_and_gaps"], "retry_count": 0}
    selection, mounts, environment, blocked = _prerequisites(unit, adapter, selection)
    if not selection.applicable:
        # Every planned input was outside the tool's declared support: SKIPPED_NA, not a gap.
        unsupported_only = bool(not_applicable)
        envelope, path = _write_evidence(
            unit, adapter, catalog, selection,
            tool_identity={"id": adapter.tool_id, "disposition": "not_executed"},
            raw_artifacts=(), observations=[], terminal_status="NOT_APPLICABLE",
            gaps=() if unsupported_only else (selection.reason,), not_applicable=not_applicable,
            include_limitations=not unsupported_only,
        )
        return {"tool_id": adapter.tool_id, "capability": adapter.capability,
                "terminal_status": "NOT_APPLICABLE",
                **({"coverage_disposition": "SKIPPED_NA", "reason": selection.reason}
                   if unsupported_only else {}),
                "checkpoint_reused": False,
                "artifact": _artifact(unit.job.run_root, path), "record_count": 0,
                "gaps": envelope["exclusions_and_gaps"],
                "not_applicable_inputs": envelope["not_applicable_inputs"]}
    if blocked is not None:
        envelope, path = _write_evidence(
            unit, adapter, catalog, selection,
            tool_identity={"id": adapter.tool_id, "disposition": "blocked"},
            raw_artifacts=(), observations=[], terminal_status="BLOCKED", gaps=(blocked,),
        )
        return {"tool_id": adapter.tool_id, "capability": adapter.capability,
                "terminal_status": "BLOCKED", "checkpoint_reused": False,
                "artifact": _artifact(unit.job.run_root, path), "record_count": 0,
                "gaps": envelope["exclusions_and_gaps"]}

    executor = executor_factory(unit)
    tool = executor.catalog.tool(adapter.tool_id)
    try:
        image_id = executor.resolve_image(tool)
        if adapter.tool_id == "tool-grype":
            database = next(mount.source for mount in mounts if mount.target == "/database")
            grype_settings = grype_feed.consumer_settings(unit.job.repository_root, unit.job.run_root)
            grype_feed.require_consumer_tool(grype_settings, database, tool.version, image_id)
    except RuntimeError as exc:
        invocation_id = hashlib.sha256(
            f"{unit.job.run_id}:{unit.job.attempt_id}:{unit.unit_id}:resolve".encode()).hexdigest()
        unit.job.events.write("TOOL_INVOCATION_STARTED", unit_id=unit.unit_id,
                              tool_invocation_id=invocation_id, tool_id=adapter.tool_id,
                              tool_identity={"name": tool.name, "version": tool.version}, retry_count=0)
        unit.job.events.write("TOOL_INVOCATION_COMPLETED", unit_id=unit.unit_id,
                              tool_invocation_id=invocation_id, tool_id=adapter.tool_id,
                              tool_identity={"name": tool.name, "version": tool.version},
                              disposition="FAILED", retry_count=0, error_class=type(exc).__name__,
                              result_count=0, gap_count=1, gaps=[str(exc)],
                              checkpoint_reused=False, truncated=False, duration_ms=0)
        envelope, evidence_path = _write_evidence(
            unit, adapter, catalog, selection,
            tool_identity={"id": adapter.tool_id, "name": tool.name, "version": tool.version,
                           "image_tag": tool.tag, "disposition": "unavailable"},
            raw_artifacts=(), observations=[], terminal_status="FAILED", gaps=(str(exc),))
        return {"tool_id": adapter.tool_id, "capability": adapter.capability,
                "terminal_status": "FAILED", "checkpoint_reused": False,
                "artifact": _artifact(unit.job.run_root, evidence_path), "scanner_output": None,
                "execution": None, "record_count": 0, "gaps": envelope["exclusions_and_gaps"],
                "retry_count": 0}
    identity = _checkpoint_identity(unit, adapter, catalog, selection, image_id, mounts)
    checkpoint_root = unit.unit_root
    checkpoint_path = checkpoint_root / "checkpoint.json"
    settings = _settings(unit)
    configured_retries = settings.tool_retries
    invocations = _plan_invocations(
        adapter, catalog, selection, mounts,
        settings.osv_max_lockfiles_per_invocation,
        settings.cppcheck_max_files_per_invocation,
        target_root=catalog.target_root or unit.job.target_root,
        batch_size=int(getattr(settings, "batch_size", DEFAULT_SCANNER_BATCH_SIZE)),
    )
    input_identities = _extra_identity(mounts)
    memory = {"tool-osv-scanner": settings.osv_memory,
              "tool-cppcheck": settings.cppcheck_memory,
              "tool-semgrep": settings.sast_memory,
              "tool-opengrep": settings.sast_memory}.get(adapter.tool_id)
    outcomes: list[_InvocationOutcome] = []
    oom_splits = header_timeouts = isolated_timeouts = 0
    # Replacements for a killed or timed-out batch are appended, so the list grows while it is walked.
    for index, invocation in enumerate(invocations):
        isolatable = _isolatable(adapter, invocation)
        if isolatable and not invocation.isolated and header_timeouts >= MAX_HEADER_CONTEXT_TIMEOUTS:
            invocation = invocations[index] = replace(invocation, isolated=True)
        if invocation.isolated and isolated_timeouts >= MAX_ISOLATED_TIMEOUTS:
            outcomes.append(_InvocationOutcome(error_class="RuntimeError", gaps=[
                f"{adapter.tool_id} was not run{invocation.subject}: "
                f"{isolated_timeouts} header-isolated launches had already timed out"]))
            continue
        splittable = oom_splits < MAX_OOM_SPLITS and _oom_splittable(adapter, invocation)
        outcome = _run_invocation(
            unit, adapter, catalog, invocation, index, executor=executor, tool=tool,
            image_id=image_id, fail_tool=fail_tool, retries=configured_retries,
            swift_present=swift_present, environment=environment, memory=memory,
            input_identities={target: value for target, value in input_identities.items()
                              if target in {mount.target for mount in invocation.mounts}},
            split_on_oom=splittable or (isolatable and not invocation.isolated), retry_timeouts=not isolatable)
        timed_out = isolatable and outcome.timed_out
        if timed_out and invocation.isolated:
            isolated_timeouts += 1
        elif timed_out:
            header_timeouts += 1
        if isolatable and not invocation.isolated and (timed_out or (outcome.oom_killed and not splittable)):
            outcome.rescanned, outcome.error_class, outcome.gaps = True, None, []
            invocations.append(_isolated_invocation(invocation, len(invocations) + 1))
        elif (splittable and outcome.oom_killed) or (timed_out and _oom_splittable(adapter, invocation)):
            oom_splits += outcome.oom_killed
            outcome.split, outcome.error_class, outcome.gaps = True, None, []
            invocations.extend(_split_invocation(invocation, len(invocations) + 1))
        outcomes.append(outcome)
    raw_paths = tuple(path for outcome in outcomes for path in outcome.raw_paths)
    observations = [record for outcome in outcomes for record in outcome.observations]
    gaps = [gap for outcome in outcomes for gap in outcome.gaps]
    isolated_files = sum(len(invocation.selection.files) for invocation, outcome in zip(invocations, outcomes)
                         if invocation.isolated and outcome.output is not None)
    if isolated_files:
        gaps.append(f"{adapter.tool_id} scanned {isolated_files} file(s) without repository headers because the "
                    "full header context exceeded its time or memory bound; findings that depend on "
                    "macros, types or functions declared in other files may be missing")
    if adapter.tool_id in SEI_CERT_TOOLS and any(outcome.output is not None for outcome in outcomes):
        languages = {str(item["path"]): item.get("language") for item in catalog.files}
        gaps.extend(semgrep_language_gaps(
            adapter.tool_id, {path: languages.get(path) for path in selection.files},
            {path for outcome in outcomes for path in outcome.read_files},
            _semgrep_rule_files(repository_root=unit.job.repository_root, tool_id=adapter.tool_id)))
    reported_not_applicable = [item for outcome in outcomes for item in outcome.not_applicable]
    failed = [outcome for outcome in outcomes if outcome.error_class is not None]
    # One failed project is a named gap beside the others' evidence; FAILED only when none ran.
    split_count = sum(outcome.split for outcome in outcomes)
    rescan_count = sum(outcome.rescanned for outcome in outcomes)
    error_class = (failed[-1].error_class
                   if failed and len(failed) == len(outcomes) - split_count - rescan_count else None)
    terminal = "FAILED" if error_class is not None else (
        "PARTIAL" if failed or gaps or (
            adapter.tool_id == "tool-cppcheck" and selection.families.get("compile_database") and selection.gaps)
        else "SUCCEEDED")
    results = [outcome.result for outcome in outcomes if outcome.result is not None]
    result = results[-1] if results else None
    outputs = [outcome.output for outcome in outcomes if outcome.output is not None]
    osv_partitioned = any(invocation.project_root is not None for invocation in invocations)
    chunk_partitioned = any(invocation.chunk_index is not None for invocation in invocations)
    partitioned = osv_partitioned or chunk_partitioned
    if osv_partitioned and outputs:
        output = _merge_osv_outputs(unit, invocations, outcomes)
    elif adapter.tool_id == "tool-cppcheck" and chunk_partitioned and outputs:
        output = _merge_cppcheck_outputs(unit, outcomes)
    elif partitioned and outputs:
        output = _merge_chunk_outputs(unit, adapter, invocations, outcomes)
    else:
        output = outputs[-1] if outputs else None
    tool_identity: dict[str, Any] = {
        "id": adapter.tool_id, "name": tool.name, "version": tool.version,
        "image_tag": tool.tag, "image_id": image_id,
        "attempt_count": sum(outcome.attempt + 1 for outcome in outcomes),
        "error_class": error_class}
    if partitioned:
        tool_identity.update({"invocation_count": len(outcomes), "failed_invocation_count": len(failed),
                              "split_count": split_count, "isolated_rescan_count": rescan_count})
        if memory is not None:
            tool_identity["memory"] = memory
    envelope, evidence_path = _write_evidence(
        unit, adapter, catalog, selection, tool_identity=tool_identity,
        raw_artifacts=raw_paths, observations=observations, terminal_status=terminal, gaps=tuple(gaps),
        not_applicable=(*not_applicable, *reported_not_applicable),
        source_inventory=output if adapter.tool_id == "tool-syft" else None,
        native_observation_sources=tuple(
            outcome.observation_source for outcome in outcomes if outcome.observation_source is not None),
    )
    output_value = {
        "tool_id": adapter.tool_id, "capability": adapter.capability,
        "terminal_status": terminal, "checkpoint_reused": False,
        "artifact": _artifact(unit.job.run_root, evidence_path),
        "scanner_output": _rel(unit.job.run_root, output) if output is not None else None,
        "execution": (_artifact(unit.job.run_root, unit.job.run_root / result.receipt_path)
                      if result is not None else None),
        "record_count": envelope["record_count"], "gaps": envelope["exclusions_and_gaps"],
        "not_applicable_inputs": envelope["not_applicable_inputs"],
        "checkpoint_identity": identity,
        "retry_count": max(outcome.attempt for outcome in outcomes),
        "native_outputs": [ref for outcome in outcomes for ref in outcome.native_outputs],
        "raw_artifacts": envelope["raw_artifacts"],
        "provenance_receipt": envelope.get("provenance_receipt"),
    }
    if partitioned:
        output_value["invocations"] = [
            {**({"project_root": invocation.project_root,
                 "lockfile_count": len(invocation.selection.files)}
                if invocation.project_root is not None else
                {"chunk_index": invocation.chunk_index,
                 "file_count": len(invocation.selection.files)}),
             "terminal_status": ("SPLIT" if outcome.split else
                                 "RESCANNED" if outcome.rescanned else
                                 "FAILED" if outcome.error_class else "SUCCEEDED"),
             "retry_count": outcome.attempt,
             "scanner_output": (_rel(unit.job.run_root, outcome.output)
                                if outcome.output is not None else None),
             "execution": (_artifact(unit.job.run_root, unit.job.run_root / outcome.result.receipt_path)
                           if outcome.result is not None else None)}
            for invocation, outcome in zip(invocations, outcomes)]
    if terminal in {"SUCCEEDED", "PARTIAL"}:
        checkpoint_root.mkdir(parents=True, exist_ok=True)
        checkpoint_artifacts = [output_value["artifact"]]
        for item in results:
            checkpoint_artifacts.append(_artifact(unit.job.run_root, unit.job.run_root / item.receipt_path))
        for path in (*outputs, *((output,) if output is not None and output not in outputs else ())):
            checkpoint_artifacts.append(_artifact(unit.job.run_root, path))
        atomic_json(checkpoint_path, {
            "schema": "appsec-review/tool-task-checkpoint/1", "identity": identity,
            "output": output_value, "artifacts": checkpoint_artifacts,
        })
        return {**output_value, "checkpoint": _artifact(unit.job.run_root, checkpoint_path)}
    return output_value


def _normalize_tool(unit: UnitContext, scan_unit: str) -> Mapping[str, Any]:
    output = dict(unit.output(scan_unit))
    evidence = _read_artifact(unit.job.run_root, output["artifact"])
    if evidence.get("schema") != "appsec-review/static-tool-evidence/2":
        raise ValueError("scanner evidence envelope schema mismatch")
    if evidence.get("terminal_status") != output.get("terminal_status"):
        raise ValueError("scanner disposition changed before normalization")
    return {**output, "normalizer_identity": NORMALIZER_IDENTITY,
            "normalized_artifact": output["artifact"],
            "normalization_reused": bool(output.get("checkpoint_reused"))}


@dataclass(frozen=True, slots=True)
class _SourceLineTable:
    sha256: str
    line_offsets: tuple[int, ...]
    byte_length: int


def _load_verified_source_line_table(
    target_root: Path | None,
    relative_path: str,
    source_sha: Any,
) -> _SourceLineTable:
    from appsec_review.storage.shared import safe_path

    if target_root is None:
        raise ValueError("static evidence accepted source root is unavailable")
    target_path = safe_path(target_root, relative_path)
    if not target_path.is_file():
        raise ValueError("static evidence accepted source is unavailable")
    data = target_path.read_bytes()
    if not isinstance(source_sha, str) or hashlib.sha256(data).hexdigest() != source_sha:
        raise ValueError("static evidence source hash differs from accepted catalog")
    return _SourceLineTable(
        sha256=source_sha,
        line_offsets=(0, *(match.end() for match in re.finditer(b"\n", data))),
        byte_length=len(data),
    )


def _build_producer_shard(unit: UnitContext, normalize_unit: str) -> Mapping[str, Any]:
    output = dict(unit.output(normalize_unit))
    evidence = _read_artifact(unit.job.run_root, output["normalized_artifact"])
    producer = str(output["tool_id"])
    sources: dict[str, _SourceLineTable] = {}
    for record in evidence.get("records", ()):
        location_value = record.get("location")
        if not location_value:
            continue
        path = location_value["path"]
        if path in sources:
            if location_value.get("source_sha256") != sources[path].sha256:
                raise ValueError("static evidence source hash differs from accepted catalog")
            continue
        sources[path] = _load_verified_source_line_table(
            unit.job.target_root, path, location_value.get("source_sha256"),
        )
    shard_id = producer.removeprefix("tool-").replace("-", "_")
    source_sast = producer in SOURCE_ANALYZERS
    fingerprint = index_fingerprint(
        name="observations", target_snapshot=unit.job.source_fingerprint,
        producer_artifacts=[{"sha256": output["normalized_artifact"]["sha256"]}],
        tool_identity={"tool_id": producer}, parser_identity="static-adapters/1",
        normalizer_identity=NORMALIZER_IDENTITY,
        mapping_identity="source-sast-location-and-coverage/2" if source_sast else "native-location/1",
    )
    index_path = unit.job.output_file(STATIC_TOOL_OBSERVATIONS, f"{shard_id}-{fingerprint}.sqlite")
    builder = IndexBuilder(index_path, name="observations", fingerprint=fingerprint,
                           target_snapshot=unit.job.source_fingerprint, shard_id=shard_id)
    indexed_artifact = output["normalized_artifact"]
    artifact_id = LogicalIdentity.derive(EntityKind.EVIDENCE_ARTIFACT, unit.job.source_fingerprint,
                                         {"path": indexed_artifact["path"],
                                          "sha256": indexed_artifact["sha256"]})
    builder.add_entity(EntityRecord(artifact_id, indexed_artifact["sha256"],
                                    producer + " evidence", producer,
                                    {"artifact": indexed_artifact, "tool_id": producer}))
    missing_source_ids: set[str] = set()
    if sources:
        candidate_source_ids = tuple(sorted({
            LogicalIdentity.derive(
                EntityKind.SOURCE_FILE, unit.job.source_fingerprint,
                {"path": src_path, "sha256": src_table.sha256},
            ).value
            for src_path, src_table in sources.items()
        }))
        try:
            manifest_path, manifest_sha = resolve_context_manifest(unit.job)
            upstream_doc, _ = load_verified_manifest(unit.job.run_root, manifest_path, manifest_sha)
            upstream_paths = [
                (Path(unit.job.run_root).resolve() / str(item["relative_path"])).resolve()
                for item in upstream_doc.get("indexes", ())
                if isinstance(item, Mapping) and item.get("relative_path")
            ]
            if upstream_paths:
                missing_source_ids = _resolve_external_endpoints(
                    upstream_paths, (("observations", candidate_source_ids, shard_id),),
                )
        except RetrievalGap:
            # Without an accepted index no source file is known, so no link to one could be resolved.
            missing_source_ids = set(candidate_source_ids)
        except (ValueError, KeyError, OSError):
            missing_source_ids = set()
    for record in evidence.get("records", []):
        observation_id = LogicalIdentity.derive(
            EntityKind.TOOL_OBSERVATION, unit.job.source_fingerprint,
            {"tool_id": producer, "evidence_id": record["evidence_id"]})
        location_value = record.get("location")
        location = None
        source_id = None
        if location_value:
            source_table = sources[location_value["path"]]
            line_offsets = source_table.line_offsets
            start_line, end_line = int(location_value["start_line"]), int(location_value["end_line"])
            start_byte = line_offsets[min(start_line - 1, len(line_offsets) - 1)]
            end_byte = (
                line_offsets[min(end_line, len(line_offsets) - 1)]
                if end_line < len(line_offsets)
                else source_table.byte_length
            )
            location = SourceLocation(
                target_snapshot=unit.job.source_fingerprint, path=location_value["path"],
                file_sha256=source_table.sha256, start_byte=start_byte, end_byte=end_byte,
                start_line=start_line, end_line=end_line, start_column=1, end_column=1,
                producer_location={"tool": producer, **location_value},
                mapping_method="producer-line-location", confidence=1.0)
            candidate_sid = LogicalIdentity.derive(EntityKind.SOURCE_FILE, unit.job.source_fingerprint,
                                                   {"path": location_value["path"], "sha256": source_table.sha256})
            if candidate_sid.value not in missing_source_ids:
                source_id = candidate_sid
        builder.add_entity(EntityRecord(
            observation_id, record["evidence_id"], str(record.get("native_rule_id", "observation")),
            " ".join(str(record.get(key) or "") for key in (
                "native_rule_id", "message", "category", "component", "package", "advisory", "language")),
            {"tool_id": producer, **record}, location))
        builder.add_relation(RelationRecord(RelationKind.DERIVED_FROM, observation_id.value,
                                            artifact_id.value, True, 1.0))
        if source_id is not None:
            builder.add_relation(RelationRecord(RelationKind.OBSERVED_AT, observation_id.value,
                                                source_id.value, True, 1.0))
    terminal = output["terminal_status"]
    status = "complete" if terminal == "SUCCEEDED" else "partial"
    gap = "; ".join(output.get("gaps", [])[:10])
    if source_sast and terminal in {"NOT_APPLICABLE", "BLOCKED", "FAILED"}:
        status = "unavailable"
        detail = evidence["applicability"]["reason"] if terminal == "NOT_APPLICABLE" else gap
        gap = f"{terminal}: {detail}" if detail else terminal
    builder.add_coverage(producer, status, None if status == "complete" else gap)
    sha256 = builder.build()
    identity = IndexIdentity("observations", "appsec-review/retrieval-index/2", sha256, fingerprint,
                             index_path.relative_to(unit.job.run_root).as_posix(),
                             {"job": "job_evidence_collection", "producer": producer},
                             tuple(dict.fromkeys(output.get("gaps", ()))), shard_id)
    value = {"artifact": _artifact(unit.job.run_root, index_path),
             "evidence_artifact": output["normalized_artifact"],
             "index_identity": __import__("dataclasses").asdict(identity), "index_reused": False,
             "tool_id": producer, "terminal_status": output["terminal_status"],
             "checkpoint_reused": output.get("checkpoint_reused", False),
             # Identical records collapse to one observation entity; the count is the entity count.
             "record_count": max(0, int(output.get("record_count", 0)) - builder.collapsed_identical_records),
             "collapsed_identical_records": builder.collapsed_identical_records,
             "gaps": output.get("gaps", []),
             "not_applicable_inputs": output.get("not_applicable_inputs") or not_applicable_summary(())}
    unit.job.events.write(
        "PRODUCER_SHARD_COMPLETED", unit_id=unit.unit_id, producer=producer,
        shard_identity=value["index_identity"], disposition=value["terminal_status"],
        result_count=value.get("record_count", 0), gap_count=len(value.get("gaps", ())),
        gaps=list(value.get("gaps", ()))[:50],
        checkpoint_reused=bool(value.get("checkpoint_reused")), index_reused=False,
    )
    return value


SOURCE_ANALYZERS = CAPABILITIES["source_sast"]


def unsupported_source_coverage(catalog: ScanCatalog) -> dict[str, Any]:
    """Cataloged source files that no declared source analyzer supports (unsupported-language coverage)."""
    paths = sorted(str(item["path"]) for item in catalog.files
                   if item.get("language") is not None and not any(
                       TOOL_INPUT_SUPPORT[tool].supports_path(str(item["path"])) for tool in SOURCE_ANALYZERS))
    languages: dict[str, int] = {}
    selected = set(paths)
    for item in catalog.files:
        if str(item["path"]) in selected:
            key = str(item.get("language"))
            languages[key] = languages.get(key, 0) + 1
    gap = (f"unsupported-language coverage: {len(paths)} cataloged source file(s) have no declared source "
           f"analyzer ({', '.join(f'{key}={value}' for key, value in sorted(languages.items()))})") if paths else None
    return {"kind": "unsupported-language", "count": len(paths), "languages": dict(sorted(languages.items())),
            "paths": paths[:200], "truncated": len(paths) > 200, "gap": gap}


def _corroboration_envelope(unit: UnitContext, adapter: ToolAdapter, catalog: ScanCatalog,
                            evidence: Mapping[str, Any]) -> Mapping[str, Any]:
    """Rehydrate only successfully parsed, retained reports before lossy publication caps."""
    sources = evidence.get("native_observation_sources")
    if sources is None:
        # Older envelopes remain bounded evidence; their omission gaps are not erased.
        return evidence
    if (evidence["target_fingerprint"] != catalog.source_fingerprint
            or evidence["tool"].get("id") != adapter.tool_id):
        raise ValueError("corroboration source identity differs from the accepted scanner evidence")
    observations = []
    for source in sources:
        consume_native_references(unit.job.run_root, (source,))
        path = verify_native_reference(unit.job.run_root, source)
        if source["parser_identity"] != adapter.parser_identity:
            raise ValueError("corroboration native parser identity changed")
        for record in adapter.parse(path.read_bytes()):
            if record.get("gap_only"):
                continue
            record["_native_refs"] = [select_native(source, record["_native_selector"]).as_dict()]
            observations.append(record)
    reject_swift_derived(observations, enabled=unit.job.tools.enable_swift,
                         context=f"{adapter.tool_id} corroboration")
    files = filter_swift_files(catalog.files, enabled=unit.job.tools.enable_swift)
    records: list[dict[str, Any]] = []
    normalized = build_envelope(
        tool=evidence["tool"], target_fingerprint=catalog.source_fingerprint,
        applicability=evidence["applicability"], coverage_scope=evidence["coverage_scope"],
        gaps=(), raw_artifacts=(), parser_identity=adapter.parser_identity,
        observations=observations, cataloged_paths=(str(item["path"]) for item in files),
        terminal_status=evidence["terminal_status"], run_root=unit.job.run_root,
        source_hashes={str(item["path"]): str(item["sha256"]) for item in files if item.get("sha256")},
        pre_cap_sink=records.append)
    validate_observation_provenance(unit.job.run_root, records, parser_identity=adapter.parser_identity,
                                    events=unit.job.events, unit_id=unit.unit_id)
    return {**normalized, "records": records, "record_count": len(records)}


def _assemble_manifest(unit: UnitContext, index_units: tuple[str, ...]) -> Mapping[str, Any]:
    gaps: list[str] = []
    try:
        manifest_path, manifest_sha = resolve_context_manifest(unit.job)
        upstream, _ = load_verified_manifest(unit.job.run_root, manifest_path, manifest_sha)
        upstream_manifests: tuple[dict[str, str], ...] = (
            {"path": manifest_path.relative_to(unit.job.run_root).as_posix(), "sha256": manifest_sha},
        )
    except RetrievalGap as missing:
        upstream = {"indexes": []}
        upstream_manifests = ()
        gaps.append(f"accepted_index_unavailable: {missing}; "
                    "scanner findings keep their path and lines but have no link to an indexed source file")
    dispositions: list[dict[str, Any]] = []
    shards: list[IndexIdentity] = []
    not_applicable: list[Mapping[str, Any]] = []
    sast_envelopes: dict[str, Mapping[str, Any]] = {}
    catalog = load_target_catalog(unit.job.run_root)
    for unit_id in index_units:
        output = unit.output(unit_id)
        tool_id = str(output["tool_id"])
        skipped = output.get("not_applicable_inputs") or not_applicable_summary(())
        dispositions.append({"tool_id": tool_id, "terminal_status": output["terminal_status"],
                             "checkpoint_reused": output["checkpoint_reused"], "record_count": output["record_count"],
                             "index_reused": output.get("index_reused", False),
                             "shard_id": output["index_identity"]["shard_id"],
                             "gaps": output.get("gaps", []),
                             "not_applicable_input_count": int(skipped.get("count", 0))})
        not_applicable.append(skipped)
        gaps.extend(str(item) for item in output.get("gaps", []))
        shards.append(IndexIdentity(**{**output["index_identity"],
                                       "gaps": tuple(output["index_identity"].get("gaps", ()))}))
        ev_ref = output.get("evidence_artifact")
        if tool_id in SOURCE_ANALYZERS and isinstance(ev_ref, Mapping) and ev_ref.get("path"):
            ev_path = unit.job.run_root / str(ev_ref["path"])
            if ev_path.is_file():
                sast_envelopes[tool_id] = _corroboration_envelope(
                    unit, adapter_registry()[tool_id], catalog, _read_artifact(unit.job.run_root, ev_ref))
    max_per_scope = _settings(unit).max_findings_per_scope
    corroborated = corroborate_sast_records(
        sast_envelopes, target_fingerprint=unit.job.source_fingerprint, max_findings_per_scope=max_per_scope
    )
    corroborated_path = unit.job.output_file(
        CORROBORATED_SAST_EVIDENCE, "corroborated-sast-evidence.json",
    )
    atomic_json(corroborated_path, corroborated)
    corroborated_artifact = _artifact(unit.job.run_root, corroborated_path)
    telemetry = dict(corroborated["telemetry"])
    if telemetry["omitted_cluster_count"]:
        gaps.append(f"corroborated SAST scope cap omitted {telemetry['omitted_cluster_count']} "
                    f"of {telemetry['pre_cap_cluster_count']} clusters after cross-scanner ranking")
    unit.job.events.write("SAST_CORROBORATION_COMPLETED", unit_id=unit.unit_id, **telemetry)
    unsupported = unsupported_source_coverage(catalog)
    if unsupported["count"]:
        # No declared source analyzer supports these files: a named coverage gap, never clean.
        gaps.append(unsupported["gap"])
    existing = [IndexIdentity(**{**item, "gaps": tuple(item.get("gaps", ()))})
                for item in upstream["indexes"]
                if item.get("producer", {}).get("job") != "job_evidence_collection"]
    combined = existing + shards
    combined_manifest = unit.job.output_file(
        STATIC_TOOL_EVIDENCE, f"evidence-{unit.job.attempt_id}.json",
    )
    write_manifest(combined_manifest, run_id=unit.job.run_id, target_snapshot=unit.job.source_fingerprint,
                   target_root=unit.job.target_root or Path(), indexes=combined,
                   upstream_manifests=upstream_manifests)
    load_verified_manifest(unit.job.run_root, combined_manifest, file_sha256(combined_manifest))
    return {"index_manifest": _artifact(unit.job.run_root, combined_manifest),
            "corroborated_sast_evidence": corroborated_artifact,
            "telemetry": telemetry,
            "shards": [__import__("dataclasses").asdict(item) for item in shards],
            "item_count": sum(item["record_count"] for item in dispositions),
            "dispositions": dispositions, "gaps": list(dict.fromkeys(gaps)),
            "not_applicable_inputs": merge_not_applicable_summaries(not_applicable),
            "unsupported_coverage": unsupported}


def build_job(*, executor_factory: ExecutorFactory | None = None, fail_tool: str | None = None) -> Job:
    adapters = adapter_registry()
    if set(adapters) != {tool for tools in CAPABILITIES.values() for tool in tools}:
        raise ValueError("enabled static tool disposition is incomplete")

    def validate(context, result) -> None:
        if context.target_root is None:
            raise ValueError("evidence collection requires the graph-provided target root")
        if tuple(context.config.steps) != tuple(TOPOLOGY):
            raise ValueError("evidence collection topology does not match configuration")
        for step, tasks in TOPOLOGY.items():
            if tuple(context.config.step(step).tasks) != tasks:
                raise ValueError(f"evidence collection task order mismatch: {step}")
        catalog = load_catalog(context.repository_root)
        static_tools = {tool_id for tool_id, tool in catalog.tools.items()
                        if tool.metadata.get("static_adapter", True) is not False}
        if static_tools != set(adapters):
            missing = sorted(static_tools - set(adapters))
            extra = sorted(set(adapters) - static_tools)
            raise ValueError(f"enabled tool/adapter mismatch: missing={missing}, extra={extra}")
        target_catalog = load_target_catalog(context.run_root)
        if context.source_fingerprint != target_catalog.source_fingerprint:
            raise ValueError("graph target fingerprint does not match the accepted target catalog")
        accepted_plan = load_accepted_plan(context.run_root)
        if accepted_plan.get("source_fingerprint") != context.source_fingerprint:
            raise ValueError("graph target fingerprint does not match the accepted analysis plan")

    def factory(unit: UnitContext) -> ContainerExecutor:
        if executor_factory is not None:
            return executor_factory(unit)
        return ContainerExecutor(load_catalog(unit.job.repository_root), unit.job.run_root)

    units: list[Unit] = []
    index_units: list[str] = []
    for capability, tool_ids in CAPABILITIES.items():
        for tool_id in tool_ids:
            adapter = adapters[tool_id]
            stem = tool_id.removeprefix("tool-").replace("-", "_")
            scan_id = f"{capability}.{stem}_scan"
            normalize_id = f"{capability}.{stem}_normalize"
            index_id = f"{capability}.{stem}_index"
            dependencies = ("software_inventory.syft_scan",) if tool_id == "tool-grype" else ()
            def handler(unit: UnitContext, selected: ToolAdapter = adapter) -> Mapping[str, Any]:
                catalog = load_target_catalog(unit.job.run_root)
                swift_present = bool(swift_inventory_count(catalog.files))
                if not unit.job.tools.enable_swift:
                    catalog = ScanCatalog(
                        catalog.source_fingerprint, catalog.handoff_sha256,
                        filter_swift_files(catalog.files, enabled=False), catalog.projects,
                        catalog.artifacts, catalog.target_root, catalog.compile_commands)
                plan = load_accepted_plan(unit.job.run_root)
                by_tool = {item["scanner_id"]: item for item in plan["scanner_selections"]}
                natural = selected.applicability(catalog)
                decision = by_tool.get(selected.tool_id)
                planned = (Applicability(False, "not selected by accepted target analysis plan", (),
                                         natural.coverage_kind) if decision is None else
                           Applicability(True, str(decision["reason"]),
                                         tuple(item["path"] for item in decision["scope"]),
                                         natural.coverage_kind, natural.gaps, natural.families))
                return _execute_tool(
                    unit, selected, catalog, factory, fail_tool, planned,
                    swift_present=swift_present)
            units.append(Unit(scan_id, handler, dependencies))
            units.append(Unit(normalize_id,
                              lambda unit, scan=scan_id: _normalize_tool(unit, scan), (scan_id,)))
            units.append(Unit(index_id,
                              lambda unit, normalized=normalize_id: _build_producer_shard(unit, normalized),
                              (normalize_id,)))
            index_units.append(index_id)

    index_dependencies = tuple(index_units)
    units.append(Unit("evidence_publication.assemble_manifest",
                      lambda unit: _assemble_manifest(unit, index_dependencies), index_dependencies))

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        index = unit.output("evidence_publication.assemble_manifest")
        telemetry = index.get("telemetry") or {
            "raw_scanner_findings": 0, "corroborated_clusters": 0,
            "taint_traces_preserved": 0, "post_dedupe_capped_count": 0,
        }
        document = {
            "schema": "appsec-review/evidence-collection-handoff/1",
            "target_fingerprint": unit.job.source_fingerprint,
            "shards": index["shards"], "dispositions": index["dispositions"],
            "gaps": index["gaps"], "security_findings": [],
            "not_applicable_inputs": index.get("not_applicable_inputs"),
            "unsupported_coverage": index.get("unsupported_coverage"),
            "corroborated_sast_evidence": index.get("corroborated_sast_evidence"),
            "telemetry": telemetry,
        }
        path = unit.job.output_file(STATIC_TOOL_EVIDENCE, "handoff.json")
        atomic_json(path, document)
        return {"schema": document["schema"], "artifact": _artifact(unit.job.run_root, path),
                "index_manifest": index["index_manifest"],
                "corroborated_sast_evidence": index.get("corroborated_sast_evidence"),
                "telemetry": telemetry,
                "item_count": index["item_count"], "gaps": document["gaps"],
                "dispositions": document["dispositions"],
                "not_applicable_inputs": document["not_applicable_inputs"],
                "unsupported_coverage": document["unsupported_coverage"]}

    units.append(Unit("evidence_publication.publish_handoff", publish,
                      ("evidence_publication.assemble_manifest",)))
    return Job(
        "job_evidence_collection",
        "evidence_collection",
        UnitExecutor(tuple(units)).execute,
        produces=PRODUCES,
        consumes=CONSUMES,
        schedule_after=SCHEDULE_AFTER,
        input_validators=(validate,),
        schema_identity="appsec-review/evidence-collection-job/1",
        implementation_identity=None,
        validation_identity=None,
        runtime_identity=None,
        units=tuple(units),
        stop_on_fault=True,
    )
