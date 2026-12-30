"""Generic dependency intelligence producer for declarations, SBOMs, and native links."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any

from appsec_review import osv_matching
from appsec_review.indexing.store import accepted_handoff
from appsec_review.inference import Infer
from appsec_review.jobs.artifacts import (
    ARCHIVE_MEMBERS,
    ARTIFACT_CATALOG,
    ARTIFACT_INDEX_SUMMARY,
    ARTIFACT_RELATIONSHIPS,
    BUILD_ACTIONS,
    BUILD_UNITS,
    BUILD_WORKSPACES,
    CATALOG_DOCUMENTS,
    CLANG_AST,
    COMPONENTS,
    CORROBORATED_SAST_EVIDENCE,
    CPP_BINARY_SYMBOLS,
    CPP_BLOCKED_BRANCHES,
    CPP_BUILD_GRAPH,
    CPP_CASE_MATERIAL,
    CPP_PLAN_AND_SUMMARY,
    DECLARATION_SYMBOLS,
    DEPENDENCY_AUXILIARY_IO,
    DEPENDENCY_CONTEXT,
    DEPENDENCY_HANDOFF,
    INFER_OBSERVATIONS,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    LLVM_IR,
    NATIVE_ADVISORY_LOOKUP,
    NATIVE_ADVISORY_OBSERVATIONS,
    NATIVE_COMPONENT_CURATION,
    NATIVE_DISCOVERY,
    NATIVE_INFERENCE_METRICS,
    NATIVE_METADATA_INVESTIGATION,
    NATIVE_SBOM_METRICS,
    NATIVE_SBOM_PROVENANCE,
    NATIVE_SPDX,
    SCA_REACHABILITY,
    SCORECARD_RESPONSES,
    SOURCE_FILES,
    STATIC_TOOL_EVIDENCE,
    STATIC_TOOL_IO,
    STATIC_TOOL_OBSERVATIONS,
    TARGET_ARTIFACT_INPUTS,
    TARGET_DOCUMENTS,
)
from appsec_review.jobs.engineering_contracts import DEPENDENCY_INTELLIGENCE_HANDOFF_SCHEMA
from appsec_review.jobs.job_artifact_indexing import load_accepted_artifact_index
from appsec_review.jobs.job_language_build import load_accepted_language_build
from appsec_review.observability.spans import operation_span
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind,
    RelationRecord,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.retrieval.index import INDEX_SCHEMA, load_verified_manifest
from appsec_review.retrieval.model import producer_data_cuts
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from appsec_review.storage import atomic_bytes, atomic_json, canonical_json, file_sha256
from appsec_review.storage.shared import safe_path, verify_reference
from appsec_review.storage.whole_file import read_file_text

from .archives import ArchiveInventory, identity_is_candidate, is_archive, published_names, read_archives
from .inference import ResolutionBudget, resolve_with_inference
from .integration import (
    Converter,
    collect_inputs,
    format_gap_reason,
    member,
    native_bounds,
    normalize_upstream_producer_gaps,
    publish_sbom,
    read_native_file,
    sbom_bounds,
    validate_publication,
)
from .native_advisories import (
    MAPPING_IDENTITY as ADVISORY_MAPPING_IDENTITY,
    MATCH_BASIS as ADVISORY_MATCH_BASIS,
    NORMALIZER_IDENTITY as ADVISORY_NORMALIZER_IDENTITY,
    PARSER_IDENTITY as ADVISORY_PARSER_IDENTITY,
    RESULT_SCHEMA as ADVISORY_RESULT_SCHEMA,
    SCANNER_IDENTITY as ADVISORY_SCANNER_IDENTITY,
    TOOL_ID as ADVISORY_TOOL_ID,
    LookupBounds,
    SnapshotResolver,
    lookup as advisory_lookup,
    observation_records,
    open_database,
    result_fingerprint,
    select_components,
    snapshot_provenance,
    verified_snapshot,
)
from .native_inference_integration import inference_bounds, run_native_inference
from .package_versions import PACKAGE_VERSION_RULE
from .reachability import (
    DependencyIntelligenceSettings,
    OsvSnapshotSource,
    _normalize_declared_ecosystem,
    _resolve_osv_source,
    evaluate_sca_reachability,
)
from .resolution import deduplicate_repositories, normalize_dependencies
from .scorecard import ScorecardClient, ScorecardError, Transport, https_get


JOB_ID = "job_dependency_intelligence"
DEPENDENCY_INTELLIGENCE_HANDOFF = DEPENDENCY_HANDOFF

PRODUCES = (
    NATIVE_DISCOVERY,
    NATIVE_COMPONENT_CURATION,
    NATIVE_METADATA_INVESTIGATION,
    NATIVE_INFERENCE_METRICS,
    NATIVE_SPDX,
    NATIVE_SBOM_PROVENANCE,
    NATIVE_SBOM_METRICS,
    NATIVE_ADVISORY_OBSERVATIONS,
    NATIVE_ADVISORY_LOOKUP,
    SCA_REACHABILITY,
    DEPENDENCY_CONTEXT,
    SCORECARD_RESPONSES,
    DEPENDENCY_HANDOFF,
    DEPENDENCY_AUXILIARY_IO,
)

CONSUMES = (
    TARGET_ARTIFACT_INPUTS,
    SOURCE_FILES,
    DECLARATION_SYMBOLS,
    COMPONENTS,
    TARGET_DOCUMENTS,
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
    LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    BUILD_ACTIONS,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    BUILD_WORKSPACES,
    ARTIFACT_CATALOG,
    ARCHIVE_MEMBERS,
    ARTIFACT_RELATIONSHIPS,
    ARTIFACT_INDEX_SUMMARY,
    STATIC_TOOL_OBSERVATIONS,
    STATIC_TOOL_EVIDENCE,
    CORROBORATED_SAST_EVIDENCE,
    STATIC_TOOL_IO,
    CPP_BUILD_GRAPH,
    CLANG_AST,
    LLVM_IR,
    INFER_OBSERVATIONS,
    CPP_BINARY_SYMBOLS,
    CPP_BLOCKED_BRANCHES,
    CPP_PLAN_AND_SUMMARY,
    CPP_CASE_MATERIAL,
)

TOPOLOGY = {
    "inputs": ("load_accepted",),
    "resolution": ("detect_dependencies", "curate_components", "investigate_components",
                   "infer_repositories"),
    "repositories": ("deduplicate",),
    "scorecards": ("fetch",),
    "publication": ("publish_sbom", "native_advisory_lookup", "publish_context"),
    "acceptance": ("publish_handoff",),
}
PARSER_IDENTITY = "dependency-intelligence-parser/2"
NORMALIZER_IDENTITY = "dependency-intelligence-normalizer/2"
MAPPING_IDENTITY = "dependency-intelligence-evidence-map/2"
ADVISORY_SHARD_ID = "native-advisory"


def _dependency_identity(snapshot: str, dependency: Mapping[str, Any]) -> LogicalIdentity:
    """The inventory entity identity of one normalized dependency row (shared by every shard that cites it)."""
    return LogicalIdentity.derive(EntityKind.DEPENDENCY_PACKAGE, snapshot,
        {key: dependency.get(key) for key in ("dependency_id", "name", "version", "purl", "repository")})


class _CountingIndexBuilder(IndexBuilder):
    """Counts what the row store leaves out of long payloads; the JSON documents of this job keep everything."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._cuts: dict[tuple[str, str], list[int]] = {}

    def add_entity(self, value: EntityRecord) -> None:
        for key, amount in producer_data_cuts(value.payload).items():
            total = self._cuts.setdefault(key, [0, 0])
            total[0] += amount
            total[1] += 1
        super().add_entity(value)

    def cut_gaps(self) -> list[str]:
        return [f"index_rows_truncated: {amount} {unit} of {name} omitted on {rows} row(s); "
                "the job's JSON documents keep them"
                for (name, unit), (amount, rows) in sorted(self._cuts.items())]


def _index_native_evidence(unit: UnitContext, builder: IndexBuilder, identities: Mapping[str, str],
                           dependencies: list[Mapping[str, Any]], sbom: Mapping[str, Any]) -> None:
    discovery = unit.output("resolution.investigate_components")["native_discovery_document"]
    snapshot = unit.job.source_fingerprint
    evidence_entities: dict[str, str] = {}
    seen_artifacts: set[str] = set()
    seen_sources: set[str] = set()

    def artifact_entity(artifact: Mapping[str, Any], name: str) -> str:
        verify_reference(unit.job.run_root, artifact)
        identity = LogicalIdentity.derive(EntityKind.EVIDENCE_ARTIFACT, snapshot, dict(artifact))
        if identity.value not in seen_artifacts:
            builder.add_entity(EntityRecord(identity, artifact["sha256"], name, name,
                                            {"artifact": dict(artifact), "tool_id": "native-sbom"}))
            seen_artifacts.add(identity.value)
        return identity.value

    for evidence in discovery["evidence"]:
        identity = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, snapshot,
                                          {"native_evidence_id": evidence["evidence_id"]})
        selector, location, source_id = evidence["selector"], None, None
        if evidence["domain"] == "target" and "start_byte" in selector:
            location = SourceLocation(
                target_snapshot=snapshot, path=evidence["path"], file_sha256=evidence["sha256"],
                start_byte=selector["start_byte"], end_byte=selector["end_byte"],
                start_line=selector["start_line"], end_line=selector["end_line"],
                start_column=1, end_column=1, producer_location=selector,
                mapping_method="native-literal-exact", confidence=1.0,
            )
            source_id = LogicalIdentity.derive(EntityKind.SOURCE_SPAN, snapshot, {
                "native_evidence_id": evidence["evidence_id"],
                "path": evidence["path"], "sha256": evidence["sha256"],
            })
            if source_id.value not in seen_sources:
                builder.add_entity(EntityRecord(
                    source_id, evidence["path"], evidence["path"], evidence["path"],
                    {"path": evidence["path"], "sha256": evidence["sha256"],
                     "source_fingerprint": snapshot, "coverage": "supporting-native-evidence-span"}, location,
                ))
                seen_sources.add(source_id.value)
        builder.add_entity(EntityRecord(identity, evidence["evidence_id"], evidence["kind"],
                                       f"{evidence['kind']} {evidence['value']}", evidence, location))
        evidence_entities[evidence["evidence_id"]] = identity.value
        backing = evidence.get("backing") or evidence["upstream"]
        artifact_id = artifact_entity(backing, "Native dependency evidence")
        builder.add_relation(RelationRecord(RelationKind.DERIVED_FROM, identity.value, artifact_id, True, 1.0))
        if source_id is not None:
            builder.add_relation(RelationRecord(RelationKind.OBSERVED_AT, identity.value, source_id.value, True, 1.0))
    for dependency in dependencies:
        candidates = dependency.get("native_candidates") or [dependency.get("native_candidate")]
        evidence_ids = {evidence_id for candidate in candidates if isinstance(candidate, Mapping)
                        for evidence_id in candidate.get("evidence_ids", ())}
        for evidence_id in sorted(evidence_ids):
            if evidence_id in evidence_entities:
                builder.add_relation(RelationRecord(RelationKind.DERIVED_FROM,
                    identities[dependency["dependency_id"]], evidence_entities[evidence_id], True, 1.0))
    provenance_id = artifact_entity(sbom["provenance"], "Native SPDX provenance")
    if sbom.get("artifact"):
        spdx_id = artifact_entity(sbom["artifact"], "Enriched SPDX 2.3 inventory")
        builder.add_relation(RelationRecord(RelationKind.DERIVED_FROM, spdx_id, provenance_id, True, 1.0))
    for area, complete in (
        ("native-source-discovery", not discovery["gaps"]),
        ("source-syft-baseline", sbom.get("baseline") is not None),
        ("native-spdx-publication", sbom["status"] == "SUCCEEDED"),
    ):
        builder.add_coverage(area, "complete" if complete else "partial",
                             None if complete else "inspect native discovery and SPDX publication gaps")


def _safe_read(run_root: Path, identity: Mapping[str, Any], *, max_bytes: int | None = None) -> bytes:
    path = safe_path(run_root, str(identity.get("path", "")))
    if not path.is_file():
        raise ValueError("accepted dependency input is missing or outside the run")
    if file_sha256(path) != identity.get("sha256"):
        raise ValueError("accepted dependency input hash changed")
    if max_bytes is not None and path.stat().st_size > max_bytes:
        raise ValueError("accepted dependency input exceeds its byte bound")
    if identity.get("size_bytes", path.stat().st_size) != path.stat().st_size:
        raise ValueError("accepted dependency input size changed")
    return path.read_bytes()


def _accepted_job(run_root: Path, job_id: str) -> tuple[dict[str, Any], str]:
    accepted = accepted_handoff(run_root, job_id)
    if accepted is None:
        raise ValueError(f"accepted upstream output is unavailable: {job_id}")
    return dict(accepted.handoff), accepted.sha256


def _optional_accepted_sha(
    run_root: Path, admitted_pins: Mapping[str, str], job_id: str,
) -> str | None:
    if admitted_pins and job_id not in admitted_pins:
        return None
    accepted = accepted_handoff(run_root, job_id)
    return accepted.sha256 if accepted is not None else None


def _target_dependencies(run_root: Path) -> tuple[list[dict[str, Any]], str]:
    handoff, sha = _accepted_job(run_root, "job_target_catalog")
    published = handoff.get("outputs", {}).get("publish_catalog.publish_handoff", {})
    if isinstance(published, Mapping) and isinstance(published.get("artifact"), Mapping):
        catalog = json.loads(_safe_read(run_root, published["artifact"]).decode("utf-8"))
    else:
        catalog = None
        for item in resolve_artifact_inputs(run_root, CATALOG_DOCUMENTS):
            if item.path.suffix != ".json":
                continue
            cand = json.loads(read_file_text(item.path))
            if isinstance(cand, Mapping) and cand.get("schema") == "appsec-review/target-catalog/1":
                catalog = cand
                break
        if catalog is None:
            raise ValueError("accepted target catalog document is unavailable")
    identity = catalog.get("artifacts", {}).get("component_discovery.catalog_dependencies", {})
    document = json.loads(_safe_read(run_root, identity).decode("utf-8"))
    if document.get("schema") != "appsec-review/dependency-catalog/1":
        raise ValueError("accepted dependency catalog schema is unsupported")
    return [dict(item) for item in document.get("dependencies", ()) if isinstance(item, Mapping)], sha


def _evidence_manifest_identity(handoff: Mapping[str, Any]) -> Mapping[str, Any] | None:
    outputs = handoff.get("outputs", {})
    if not isinstance(outputs, Mapping):
        return None
    for key in ("evidence_publication.publish_handoff", "acceptance.publish_handoff"):
        entry = outputs.get(key)
        if isinstance(entry, Mapping) and isinstance(entry.get("index_manifest"), Mapping):
            return entry["index_manifest"]
    return None


def _evidence_packages(run_root: Path) -> tuple[list[dict[str, Any]], str]:
    handoff, sha = _accepted_job(run_root, "job_evidence_collection")
    manifest_identity = _evidence_manifest_identity(handoff)
    records: list[dict[str, Any]] = []
    if isinstance(manifest_identity, Mapping):
        path = (run_root / str(manifest_identity.get("path", ""))).resolve()
        manifest, _ = load_verified_manifest(run_root, path, str(manifest_identity.get("sha256", "")))
        shard_paths = [
            (run_root / str(shard["relative_path"])).resolve()
            for shard in manifest.get("indexes", ())
            if shard.get("name") == "observations"
            and shard.get("producer", {}).get("producer") == "tool-syft"
        ]
        manifest_filtered = True
    else:
        shard_paths = [item.path.resolve() for item in resolve_artifact_inputs(run_root, STATIC_TOOL_OBSERVATIONS)]
        manifest_filtered = False
    for database_path in shard_paths:
        uri = f"file:{database_path.as_posix()}?mode=ro&immutable=1"
        with sqlite3.connect(uri, uri=True) as database:
            for identity, payload_json in database.execute(
                "SELECT identity, payload_json FROM entities WHERE kind = ?",
                (EntityKind.TOOL_OBSERVATION.value,),
            ):
                payload = json.loads(payload_json)
                if not manifest_filtered and payload.get("tool_id") not in {None, "tool-syft", "syft"}:
                    continue
                if payload.get("advisory") and payload.get("category") != "software_inventory":
                    continue
                package = payload.get("package")
                if package:
                    records.append({
                        "observation_id": identity,
                        "name": str(package),
                        "version": payload.get("version"),
                        "purl": payload.get("purl"),
                        "repository_url": payload.get("repository_url"),
                        "path": (payload.get("location") or {}).get("path")
                        if isinstance(payload.get("location"), Mapping)
                        else None,
                    })
    return records, sha


def _evidence_advisories(run_root: Path) -> list[dict[str, Any]]:
    handoff, _ = _accepted_job(run_root, "job_evidence_collection")
    manifest_identity = _evidence_manifest_identity(handoff)
    if isinstance(manifest_identity, Mapping):
        path = (run_root / str(manifest_identity.get("path", ""))).resolve()
        manifest, _ = load_verified_manifest(run_root, path, str(manifest_identity.get("sha256", "")))
        shard_paths = [
            (run_root / str(shard["relative_path"])).resolve()
            for shard in manifest.get("indexes", ())
            if shard.get("name") == "observations"
        ]
    else:
        shard_paths = [item.path.resolve() for item in resolve_artifact_inputs(run_root, STATIC_TOOL_OBSERVATIONS)]
    advisories: list[dict[str, Any]] = []
    for database_path in shard_paths:
        uri = f"file:{database_path.as_posix()}?mode=ro&immutable=1"
        with sqlite3.connect(uri, uri=True) as database:
            for (_identity, payload_json) in database.execute(
                "SELECT identity, payload_json FROM entities WHERE kind = ?",
                (EntityKind.TOOL_OBSERVATION.value,),
            ):
                payload = json.loads(payload_json)
                obs = payload.get("observation")
                matches = obs.get("matches") if isinstance(obs, Mapping) else None
                emitted_from_matches = False
                if isinstance(matches, list):
                    for match in matches:
                        if not isinstance(match, Mapping):
                            continue
                        vuln, art = match.get("vulnerability"), match.get("artifact")
                        if isinstance(vuln, Mapping) and isinstance(art, Mapping) and art.get("name") and vuln.get("id"):
                            art_purl = art.get("purl")
                            raw_eco = art.get("ecosystem")
                            if raw_eco is None and not art_purl:
                                cand_eco = _normalize_declared_ecosystem(art.get("type") or art.get("language"))
                                raw_eco = cand_eco
                            fix_obj = vuln.get("fix") if isinstance(vuln.get("fix"), Mapping) else None
                            entry: dict[str, Any] = {
                                "package": str(art["name"]),
                                "version": art.get("version"),
                                "purl": art_purl,
                                "advisory": str(vuln["id"]),
                                "severity": vuln.get("severity"),
                                "aliases": [item for item in vuln["aliases"] if isinstance(item, str)]
                                if isinstance(vuln.get("aliases"), list) else [],
                                "scanner": payload.get("scanner_identity") or payload.get("tool_id") or "scanner",
                            }
                            if raw_eco is not None:
                                entry["ecosystem"] = raw_eco
                            if fix_obj is not None and isinstance(fix_obj.get("versions"), list):
                                entry["fixed_versions"] = [str(v) for v in fix_obj["versions"] if isinstance(v, str) and v.strip()]
                            elif isinstance(vuln.get("fixed_version"), str) and vuln["fixed_version"].strip():
                                entry["fixed_version"] = vuln["fixed_version"].strip()
                            if isinstance(vuln.get("ranges"), list):
                                entry["ranges"] = vuln["ranges"]
                            advisories.append(entry)
                            emitted_from_matches = True
                if not emitted_from_matches and payload.get("package") and payload.get("advisory"):
                    top_purl = payload.get("purl")
                    top_eco = payload.get("ecosystem")
                    if top_eco is None and not top_purl:
                        top_eco = _normalize_declared_ecosystem(payload.get("language"))
                    top_entry: dict[str, Any] = {
                        "package": str(payload["package"]),
                        "version": payload.get("version"),
                        "purl": top_purl,
                        "advisory": str(payload["advisory"]),
                        "severity": payload.get("severity"),
                        "scanner": payload.get("tool_id") or "scanner",
                    }
                    if top_eco is not None:
                        top_entry["ecosystem"] = top_eco
                    if isinstance(payload.get("fixed_version"), str) and payload["fixed_version"].strip():
                        top_entry["fixed_version"] = payload["fixed_version"].strip()
                    if isinstance(payload.get("fixed_versions"), list):
                        top_entry["fixed_versions"] = [
                            str(v) for v in payload["fixed_versions"] if isinstance(v, str) and v.strip()
                        ]
                    if isinstance(payload.get("ranges"), list):
                        top_entry["ranges"] = payload["ranges"]
                    advisories.append(top_entry)
    return advisories


def _artifact(run_root: Path, path: Path) -> dict[str, Any]:
    return {"path": path.relative_to(run_root).as_posix(), "sha256": file_sha256(path),
            "size_bytes": path.stat().st_size}


def _gap(dependency_id: str, kind: str, detail: str) -> dict[str, Any]:
    return {"dependency_id": dependency_id, "kind": kind, "detail": detail[:4096]}


def _validate_config(context, _result) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY):
        raise ValueError("dependency-intelligence topology does not match central configuration")
    for step, tasks in TOPOLOGY.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"dependency-intelligence task order mismatch: {step}")
    settings = context.config.settings
    integers = ("dependency_limit", "repository_limit", "native_candidate_limit", "command_token_limit",
                "metadata_file_limit", "metadata_bytes_per_file", "inference_candidate_bytes",
                "inference_failure_limit")
    if any(type(settings.get(key)) is not int or int(settings[key]) < 1 for key in integers):
        raise ValueError("dependency-intelligence deterministic bounds are invalid")
    native_bounds(settings)
    sbom_bounds(settings)
    inference_bounds(settings)
    LookupBounds.from_settings(settings.get("native_advisory_lookup"))
    DependencyIntelligenceSettings.from_settings(settings)
    if (type(settings.get("sbom_conversion_timeout_seconds")) is not int
            or settings["sbom_conversion_timeout_seconds"] < 1):
        raise ValueError("SPDX conversion timeout must be a positive integer")
    hosts = settings.get("repository_hosts")
    if not isinstance(hosts, list) or not hosts or len(hosts) != len(set(hosts)):
        raise ValueError("dependency-intelligence repository host allowlist is invalid")
    model, scorecard = settings.get("model"), settings.get("scorecard")
    if not isinstance(model, Mapping) or not isinstance(scorecard, Mapping):
        raise ValueError("dependency-intelligence model and Scorecard settings are required")
    required_model = {"enabled", "provider", "model", "reasoning", "max_input_tokens", "max_output_tokens",
                      "timeout_seconds", "retries"}
    required_scorecard = {"base_url", "allowed_hosts", "max_requests", "max_response_bytes",
                          "timeout_seconds", "retries", "cache_root", "cache_max_age_seconds",
                          "cache_lock_timeout_seconds"}
    if not required_model <= set(model) or not required_scorecard <= set(scorecard):
        raise ValueError("dependency-intelligence model or Scorecard settings are incomplete")
    if type(model["enabled"]) is not bool:
        raise ValueError("dependency-intelligence model enabled setting must be boolean")
    for key in ("provider", "model", "reasoning"):
        if not isinstance(model[key], str) or not model[key]:
            raise ValueError(f"dependency-intelligence model {key} is invalid")
    for table, keys in ((model, ("max_input_tokens", "max_output_tokens", "timeout_seconds")),
                        (scorecard, ("max_requests", "max_response_bytes", "timeout_seconds",
                                     "cache_max_age_seconds", "cache_lock_timeout_seconds"))):
        if any(type(table[key]) is not int or table[key] < 1 for key in keys):
            raise ValueError("dependency-intelligence configured bounds are invalid")
    if type(model["retries"]) is not int or not 0 <= model["retries"] <= 5 or \
       type(scorecard["retries"]) is not int or not 0 <= scorecard["retries"] <= 5:
        raise ValueError("dependency-intelligence retry bounds are invalid")
    cache_root = scorecard["cache_root"]
    if (not isinstance(cache_root, str) or not cache_root or Path(cache_root).is_absolute() or
            ".." in Path(cache_root).parts):
        raise ValueError("dependency-intelligence Scorecard cache root must be repository-relative")


def build_job(*, infer: Infer | None = None, scorecard_transport: Transport = https_get,
              syft_converter: Converter | None = None,
              advisory_snapshot: SnapshotResolver | None = None,
              osv_snapshot: OsvSnapshotSource = None) -> Job:
    """``advisory_snapshot`` resolves the verified cve-bin-tool snapshot; tests inject a fixture, production
    uses :func:`native_advisories.verified_snapshot` (pointer, manifest, file hashes, build record)."""
    def _archive_inventory(unit: UnitContext, native_inputs: Mapping[str, Any]) -> ArchiveInventory:
        rows = [item for item in native_inputs["native_artifacts"]
                if item.get("domain") == "target" and is_archive(item.get("target_relative_path"))]
        database = None
        if rows:
            database, _, _ = _resolve_osv_source(
                unit.job.repository_root, unit.job.run_root, osv_snapshot,
                getattr(unit.job, "external_input_selection", None))
        inventory = read_archives(unit.job.run_root, rows,
                                  published=published_names(database) if database is not None else None,
                                  uncatalogued=native_inputs.get("uncatalogued_archives", ()))
        if inventory.archives:
            path = (unit.job.output_file(DEPENDENCY_AUXILIARY_IO, "archive-inventory.json")
                    if hasattr(unit.job, "output_file") else unit.unit_root / "archive-inventory.json")
            atomic_json(path, inventory.document(unit.job.source_fingerprint))
        return inventory

    def load(unit: UnitContext) -> Mapping[str, Any]:
        declared, catalog_sha = _target_dependencies(unit.job.run_root)
        language = load_accepted_language_build(unit.job.run_root)
        packages, evidence_sha = _evidence_packages(unit.job.run_root)
        artifact_index = load_accepted_artifact_index(unit.job.run_root)
        artifact_sha = str(
            artifact_index.get("handoff_sha256")
            or _accepted_job(unit.job.run_root, "job_artifact_indexing")[1]
        )
        language_sha = str(
            language.get("language_build_handoff_sha256")
            or language.get("handoff_sha256")
            or _accepted_job(unit.job.run_root, "job_language_build")[1]
        )
        if language.get("source_fingerprint") != unit.job.source_fingerprint:
            raise ValueError("dependency-intelligence target differs from accepted language builds")
        receipts = [dict(item) for item in language.get("receipts", ())]
        native_inputs = collect_inputs(unit, receipts)
        archives = _archive_inventory(unit, native_inputs)
        upstream_handoffs = {
            "job_target_catalog": catalog_sha,
            "job_language_build": language_sha,
            "job_artifact_indexing": artifact_sha,
            "job_evidence_collection": evidence_sha,
        }
        admitted_pins = getattr(unit.job, "upstream_handoffs", None)
        cpp_compiled_sha = _optional_accepted_sha(
            unit.job.run_root,
            admitted_pins if isinstance(admitted_pins, Mapping) else {},
            "job_cpp_compiled_analysis",
        )
        if cpp_compiled_sha is not None:
            upstream_handoffs["job_cpp_compiled_analysis"] = cpp_compiled_sha
        return {**native_inputs, "declared": declared, "packages": [*packages, *archives.packages],
                "archive_gaps": archives.gaps,
                "receipts": receipts,
                "upstream_handoffs": upstream_handoffs,
                "gaps": normalize_upstream_producer_gaps(language.get("gaps", ()), unit_id=unit.unit_id),
                "terminal_status": "SUCCEEDED"}

    def detect(unit: UnitContext) -> Mapping[str, Any]:
        from .discovery import discover_native_dependencies
        loaded = unit.output("inputs.load_accepted")
        with operation_span(unit.job.events, "native-sbom.discovery", unit_id=unit.unit_id) as span:
            discovery = discover_native_dependencies(
                source_fingerprint=unit.job.source_fingerprint, files=loaded["native_files"],
                invocations=loaded["native_invocations"], artifacts=loaded["native_artifacts"],
                read_file=lambda record, limit: read_native_file(
                    unit, record, limit, loaded["native_workspace_roots"]),
                bounds=native_bounds(unit.job.config.settings),
            )
            discovery["gaps"].extend(loaded["native_gaps"])
            discovery["coverage"]["configured_exclusions"] = loaded["native_exclusions"]
            discovery["coverage"]["inherited_catalog_gaps"] = loaded["native_catalog_gaps"]
            discovery["source_fingerprint"] = unit.job.source_fingerprint
            if discovery["gaps"]:
                span.status = "COMPLETED_WITH_GAPS"
        path = (
            unit.job.output_file(NATIVE_DISCOVERY, "native-discovery.json")
            if hasattr(unit.job, "output_file")
            else unit.unit_root / "native-discovery.json"
        )
        if len(canonical_json(discovery)) > unit.job.config.settings["sbom_output_bytes"]:
            raise ValueError("native discovery exceeds its configured publication byte bound")
        atomic_json(path, discovery)
        dependencies, normalization_gaps = normalize_dependencies(
            loaded["declared"], loaded["packages"], discovery["candidates"],
            supported_hosts=tuple(unit.job.config.settings["repository_hosts"]),
            max_dependencies=int(unit.job.config.settings["dependency_limit"]))
        gaps = [*discovery["gaps"], *normalization_gaps,
                *(_gap("", item["kind"], item["detail"]) for item in loaded["archive_gaps"]),
                *(_gap(item["dependency_id"], "archive_identity_candidate",
                       f"{item['name']} {item['version']} rests on an archive manifest and one matching published "
                       "package name, not on a stated coordinate; its advisories are leads")
                  for item in dependencies if identity_is_candidate(item))]
        return {"dependencies": dependencies, "gaps": gaps,
                "native_discovery": _artifact(unit.job.run_root, path),
                "native_discovery_document": discovery,
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}

    def infer_repositories(unit: UnitContext) -> Mapping[str, Any]:
        investigated = unit.output("resolution.investigate_components")
        dependencies, gaps = [], []
        settings = unit.job.config.settings
        loaded = unit.output("inputs.load_accepted")
        normalized, normalization_gaps = normalize_dependencies(
            loaded["declared"], loaded["packages"],
            investigated["native_discovery_document"]["candidates"],
            supported_hosts=tuple(settings["repository_hosts"]),
            max_dependencies=int(settings["dependency_limit"]))
        gaps.extend(normalization_gaps)
        budget = ResolutionBudget(int(settings["inference_failure_limit"]))
        for dependency in normalized:
            resolved, gap = resolve_with_inference(
                dependency, repository_root=unit.job.repository_root, run_root=unit.job.run_root,
                model=settings["model"], supported_hosts=tuple(settings["repository_hosts"]), infer=infer,
                max_candidate_bytes=int(settings["inference_candidate_bytes"]), budget=budget)
            dependencies.append(resolved)
            if gap:
                gaps.append(gap)
            if resolved.get("repository") is None:
                raw = resolved.get("repository_url_observed")
                kind = "unsupported_host" if raw else "unresolved_repository"
                gaps.append(_gap(resolved["dependency_id"], kind,
                                 "repository metadata names an unsupported public host" if raw else
                                 "no supported public repository identity was resolved"))
        return {"dependencies": dependencies, "gaps": gaps,
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}

    def repositories(unit: UnitContext) -> Mapping[str, Any]:
        resolved = unit.output("resolution.infer_repositories")
        values, gaps = deduplicate_repositories(
            resolved["dependencies"], max_repositories=int(unit.job.config.settings["repository_limit"]))
        return {"repositories": values, "dependency_count": len(resolved["dependencies"]),
                "repository_count": len(values), "gaps": gaps,
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}

    def scorecards(unit: UnitContext) -> Mapping[str, Any]:
        deduplicated = unit.output("repositories.deduplicate")
        settings = unit.job.config.settings["scorecard"]
        client = ScorecardClient(base_url=str(settings["base_url"]), allowed_hosts=settings["allowed_hosts"],
                                 max_requests=int(settings["max_requests"]),
                                 max_response_bytes=int(settings["max_response_bytes"]),
                                 timeout_seconds=int(settings["timeout_seconds"]), retries=int(settings["retries"]),
                                 transport=scorecard_transport)
        records, gaps = [], []
        root = (
            unit.job.output_dir(SCORECARD_RESPONSES)
            if hasattr(unit.job, "output_dir")
            else unit.unit_root / "artifacts" / "scorecards"
        )
        for group in deduplicated["repositories"]:
            repository = group["repository"]
            try:
                record, raw = client.fetch(repository)
                path = root / f"{group['repository_id']}.json"
                atomic_bytes(path, raw)
                artifact = _artifact(unit.job.run_root, path)
                records.extend({**record, "dependency_id": dependency_id,
                                "repository_id": group["repository_id"],
                                "cache": {"status": "disabled"},
                                "response_artifact": artifact}
                               for dependency_id in group["dependency_ids"])
            except ScorecardError as exc:
                mapping = {"not_found": "scorecard_not_found", "rate_limit": "scorecard_rate_limit",
                           "request_failure": "scorecard_request_failure",
                           "malformed_response": "scorecard_malformed_response", "bounds": "bounds",
                           "unsupported_host": "unsupported_host"}
                scoped_gaps = [_gap(dependency_id, mapping.get(exc.kind, exc.kind), str(exc))
                               for dependency_id in group["dependency_ids"]]
                if exc.response is not None:
                    path = root / f"{group['repository_id']}.error.json"
                    atomic_bytes(path, exc.response.body)
                    artifact = _artifact(unit.job.run_root, path)
                    for gap in scoped_gaps:
                        gap["response_artifact"] = artifact
                        gap["http_status"] = exc.response.status
                        gap["request_url"] = exc.url
                gaps.extend(scoped_gaps)
        return {"records": records, "gaps": gaps, "request_count": client.requests,
                "repository_count": len(deduplicated["repositories"]), "cache_hit_count": 0,
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}

    def native_advisory_lookup(unit: UnitContext) -> Mapping[str, Any]:
        """Decide every corroborated native release against the NVD CPE ranges of the verified cve-bin-tool snapshot.

        Model-free and offline. Each match is a dependency lead (``observation.matches``) with its vendor confidence;
        a disabled tool, an unverifiable snapshot, a version-less component and an uncomparable bound are named
        gaps, never silence and never a clean result. The matches are indexed as an ``observations`` shard
        (``native-advisory``) that ``publish_context`` binds into this job's manifest.
        """
        from contextlib import closing
        loaded, resolved = unit.output("inputs.load_accepted"), unit.output("resolution.infer_repositories")
        bounds = LookupBounds.from_settings(unit.job.config.settings.get("native_advisory_lookup"))
        path = (
            unit.job.output_file(NATIVE_ADVISORY_LOOKUP, "native-advisory-lookup.json")
            if hasattr(unit.job, "output_file")
            else unit.unit_root / "native-advisory-lookup.json"
        )
        tool_identity = {"scanner": ADVISORY_TOOL_ID, "identity": ADVISORY_SCANNER_IDENTITY,
                         "match_basis": ADVISORY_MATCH_BASIS}

        def finish(document: Mapping[str, Any], gaps: list[Any], status: str, *, disposition: str,
                   index_identity: Mapping[str, Any] | None = None, **counts: int) -> dict[str, Any]:
            if index_identity is None and hasattr(unit.job, "open_sqlite_output"):
                empty_fp = index_fingerprint(
                    name="observations",
                    target_snapshot=unit.job.source_fingerprint,
                    producer_artifacts=[{"disposition": disposition}],
                    tool_identity=tool_identity,
                    parser_identity=ADVISORY_PARSER_IDENTITY,
                    normalizer_identity=ADVISORY_NORMALIZER_IDENTITY,
                    mapping_identity=ADVISORY_MAPPING_IDENTITY,
                )
                empty_path = unit.job.open_sqlite_output(
                    NATIVE_ADVISORY_OBSERVATIONS,
                    f"{ADVISORY_SHARD_ID}-{empty_fp}.sqlite",
                )
                empty_builder = IndexBuilder(
                    empty_path,
                    name="observations",
                    fingerprint=empty_fp,
                    target_snapshot=unit.job.source_fingerprint,
                    shard_id=ADVISORY_SHARD_ID,
                )
                empty_builder.add_coverage(
                    "native-advisory-lookup",
                    "partial",
                    format_gap_reason(gaps[0])[:4096] if gaps else disposition,
                )
                empty_builder.build_or_reuse()
            atomic_json(path, {"schema": ADVISORY_RESULT_SCHEMA, "tool_identity": tool_identity,
                               "bounds": bounds.as_dict(), **document, "coverage_disposition": disposition,
                               "gaps": gaps})
            return {"artifact": _artifact(unit.job.run_root, path), "index_identity": index_identity,
                    "coverage_disposition": disposition, "gaps": gaps,
                    **{key: counts.get(key, 0) for key in ("component_count", "match_count", "observation_count")},
                    "terminal_status": status}

        if not unit.job.tools.enable_native_advisory_lookup:
            gap = "native advisory lookup was configured disabled by tools.enable_native_advisory_lookup"
            unit.job.events.write("TOOL_CONFIGURED_DISABLED", unit_id=unit.unit_id, tool_id=ADVISORY_TOOL_ID,
                                  disposition="CONFIGURED_DISABLED", gap_count=1, gaps=[gap], checkpoint_reused=False)
            return finish({}, [gap], "NOT_APPLICABLE", disposition="CONFIGURED_DISABLED")
        components, component_gaps, gaps = select_components(resolved["dependencies"], bounds)
        component_view = [{"name": item.name, "version": item.version, "purl": item.purl,
                           "dependency_ids": list(item.dependency_ids)} for item in components]
        try:
            snapshot = (advisory_snapshot or verified_snapshot)(unit.job.repository_root, unit.job.run_root)
            provenance = snapshot_provenance(snapshot)
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
            # A missing or unverifiable snapshot is a named coverage gap for every component, never a failure.
            gap = f"verified immutable cve-bin-tool database unavailable: {type(exc).__name__}: {str(exc)[:200]}"
            return finish({"components": component_view}, [gap, *gaps, *component_gaps], "COMPLETED_WITH_GAPS",
                          disposition="unavailable", component_count=len(components))
        with closing(open_database(snapshot)) as connection:
            result = advisory_lookup(connection, components, bounds)
        records = observation_records(result, provenance)
        producer_artifacts = [{"job": key, "sha256": value} for key, value in sorted(loaded["upstream_handoffs"].items())]
        producer_artifacts.append({"native_advisory_lookup_sha256": result_fingerprint(components, provenance, bounds)})
        fingerprint = index_fingerprint(name="observations", target_snapshot=unit.job.source_fingerprint,
            producer_artifacts=producer_artifacts, tool_identity={**tool_identity, **provenance},
            parser_identity=ADVISORY_PARSER_IDENTITY, normalizer_identity=ADVISORY_NORMALIZER_IDENTITY,
            mapping_identity=ADVISORY_MAPPING_IDENTITY)
        shard_path = (
            unit.job.open_sqlite_output(
                NATIVE_ADVISORY_OBSERVATIONS,
                f"{ADVISORY_SHARD_ID}-{fingerprint}.sqlite",
            )
            if hasattr(unit.job, "open_sqlite_output")
            else (
                unit.job.run_root
                / "data"
                / "indices"
                / "observations"
                / "attempts"
                / JOB_ID
                / unit.job.attempt_id
                / f"{ADVISORY_SHARD_ID}-{fingerprint}.sqlite"
            )
        )
        builder = _CountingIndexBuilder(shard_path, name="observations", fingerprint=fingerprint,
                                        target_snapshot=unit.job.source_fingerprint, shard_id=ADVISORY_SHARD_ID)
        identities = {str(row.get("dependency_id")): _dependency_identity(unit.job.source_fingerprint, row).value
                      for row in resolved["dependencies"] if isinstance(row, Mapping) and row.get("dependency_id")}
        for record in records:
            identity = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, unit.job.source_fingerprint,
                                              record["identity_key"])
            builder.add_entity(EntityRecord(identity, record["native_id"], record["name"], record["text"],
                                            record["payload"]))
            for dependency_id in record["dependency_ids"]:
                target = identities.get(dependency_id)
                if target is not None:
                    builder.add_relation(RelationRecord(RelationKind.DERIVED_FROM, identity.value, target, True, 1.0,
                                                        payload={"match_basis": ADVISORY_MATCH_BASIS}))
        all_gaps: list[Any] = [*gaps, *result["gaps"], *component_gaps, *builder.cut_gaps()]
        gap_texts = [format_gap_reason(gap)[:4096] for gap in all_gaps]
        builder.add_coverage("native-advisory-lookup", "partial" if gap_texts else "complete",
                             gap_texts[0] if gap_texts else None)
        sha, _reused = builder.build_or_reuse()
        identity = IndexIdentity("observations", INDEX_SCHEMA, sha, fingerprint,
                                 shard_path.relative_to(unit.job.run_root).as_posix(),
                                 {"job": JOB_ID, "unit": unit.unit_id}, tuple(gap_texts[:1000]), ADVISORY_SHARD_ID)
        document = {**result, "provenance": provenance, "index_identity": asdict(identity),
                    "component_gaps": component_gaps, "observation_count": len(records)}
        return finish(document, all_gaps, "COMPLETED_WITH_GAPS" if all_gaps else "SUCCEEDED",
                      disposition="partial" if all_gaps else "complete", index_identity=asdict(identity),
                      component_count=len(components),
                      match_count=int(result["match_count"]), observation_count=len(records))

    def publish_context(unit: UnitContext) -> Mapping[str, Any]:
        loaded = unit.output("inputs.load_accepted")
        resolved = unit.output("resolution.infer_repositories")
        repositories = unit.output("repositories.deduplicate")
        scorecard = unit.output("scorecards.fetch")
        sbom = unit.output("publication.publish_sbom")
        advisory = unit.output("publication.native_advisory_lookup")
        gaps = [*unit.output("resolution.detect_dependencies")["gaps"], *resolved["gaps"],
                *unit.output("resolution.curate_components")["gaps"],
                *unit.output("resolution.investigate_components")["gaps"],
                *repositories["gaps"], *scorecard["gaps"], *sbom["gaps"], *advisory["gaps"]]
        native_matches: list[dict[str, Any]] = []
        if advisory.get("match_count", 0) and isinstance(advisory.get("artifact"), Mapping):
            adv_doc = json.loads(_safe_read(unit.job.run_root, advisory["artifact"]).decode("utf-8"))
            if isinstance(adv_doc.get("matches"), list):
                native_matches = [dict(m) for m in adv_doc["matches"] if isinstance(m, Mapping)]
        sca_settings = DependencyIntelligenceSettings.from_settings(unit.job.config.settings)
        reachability_doc = evaluate_sca_reachability(
            source_fingerprint=unit.job.source_fingerprint,
            repository_root=unit.job.repository_root,
            run_root=unit.job.run_root,
            target_root=unit.job.target_root,
            dependencies=resolved["dependencies"],
            scanner_advisories=_evidence_advisories(unit.job.run_root),
            native_advisory_matches=native_matches,
            partition_files=loaded.get("native_files", ()),
            partition_gaps=[format_gap_reason(gap) for gap in loaded.get("native_gaps", ())],
            settings=sca_settings,
            osv_snapshot=osv_snapshot,
            external_input_selection=getattr(unit.job, "external_input_selection", None),
        )
        gaps.extend(_gap("", "sca_reachability_gap", detail) for detail in reachability_doc["gaps"])
        reachability_path = (
            unit.job.output_file(SCA_REACHABILITY, "sca-reachability.json")
            if hasattr(unit.job, "output_file")
            else unit.unit_root / "sca-reachability.json"
        )
        atomic_json(reachability_path, reachability_doc)
        reachability_artifact = _artifact(unit.job.run_root, reachability_path)
        unit.job.events.write(
            "SCA_REACHABILITY_COMPLETED",
            unit_id=unit.unit_id,
            **reachability_doc["telemetry"],
        )
        unique_gaps = {canonical_json(item): item for item in gaps}
        gaps = [unique_gaps[key] for key in sorted(unique_gaps)]
        producer_artifacts = [{"job": key, "sha256": value} for key, value in sorted(loaded["upstream_handoffs"].items())]
        producer_artifacts.append({"dependency_context_sha256": hashlib.sha256(canonical_json({
            "dependencies": resolved["dependencies"], "scorecards": scorecard["records"], "gaps": gaps,
        })).hexdigest()})
        producer_artifacts.append({"native_advisory_lookup_sha256": advisory["artifact"]["sha256"]})
        # The document binds the verified OSV snapshot, source-use evidence and coverage gaps,
        # including snapshot changes that leave the indexed advisory rows unchanged.
        producer_artifacts.append({"sca_reachability_sha256": reachability_artifact["sha256"]})
        fingerprint = index_fingerprint(name="inventory", target_snapshot=unit.job.source_fingerprint,
            producer_artifacts=producer_artifacts,
            tool_identity={"scorecard_api": unit.job.config.settings["scorecard"]["base_url"],
                           "native_sbom": sbom["input_fingerprint"],
                           "spdx_sha256": (sbom.get("artifact") or {}).get("sha256"),
                           "sca_reachability": {
                               "settings": asdict(sca_settings), "matcher": osv_matching.SCHEMA,
                               "semver": osv_matching.SEMVER,
                               "ecosystem_orderings": dict(osv_matching.ECOSYSTEM_ORDERINGS),
                               "package_version_order": PACKAGE_VERSION_RULE,
                           }},
            parser_identity=PARSER_IDENTITY, normalizer_identity=NORMALIZER_IDENTITY,
            mapping_identity=MAPPING_IDENTITY)
        path = (
            unit.job.open_sqlite_output(DEPENDENCY_CONTEXT, f"{fingerprint}.sqlite")
            if hasattr(unit.job, "open_sqlite_output")
            else (
                unit.job.run_root
                / "data"
                / "indices"
                / "inventory"
                / "attempts"
                / unit.job.config.job_id
                / unit.job.attempt_id
                / f"{fingerprint}.sqlite"
            )
        )
        builder = _CountingIndexBuilder(path, name="inventory", fingerprint=fingerprint,
                                        target_snapshot=unit.job.source_fingerprint,
                                        shard_id="dependency-intelligence")
        identities: dict[str, str] = {}
        gaps_by_dependency: dict[str, list[dict[str, str]]] = {}
        for gap in gaps:
            if isinstance(gap, Mapping) and gap.get("dependency_id"):
                gaps_by_dependency.setdefault(str(gap["dependency_id"]), []).append(dict(gap))
        for dependency in resolved["dependencies"]:
            identity = _dependency_identity(unit.job.source_fingerprint, dependency)
            identities[dependency["dependency_id"]] = identity.value
            scoped = gaps_by_dependency.get(dependency["dependency_id"], [])
            builder.add_entity(EntityRecord(identity, dependency["dependency_id"], dependency["name"],
                f"dependency {dependency['name']} {dependency.get('version') or ''}",
                {**dependency, "gaps": scoped, "scorecard_context_only": True}))
            builder.add_coverage(dependency["dependency_id"], "partial" if scoped else "complete",
                                 scoped[0]["detail"] if scoped else None)
        _index_native_evidence(unit, builder, identities, resolved["dependencies"], sbom)
        for record in scorecard["records"]:
            dependency_identity = identities[record["dependency_id"]]
            identity = LogicalIdentity.derive(EntityKind.REVIEW_SIGNAL, unit.job.source_fingerprint,
                {"dependency_id": record["dependency_id"], "response_sha256": record["response_artifact"]["sha256"]})
            builder.add_entity(EntityRecord(identity, record["response_artifact"]["sha256"],
                "OpenSSF Scorecard context", f"OpenSSF Scorecard score {record['score']}", record))
            builder.add_relation(RelationRecord(RelationKind.DERIVED_FROM, identity.value,
                                                dependency_identity, True, 1.0,
                                                payload={"context_only": True, "security_finding": False}))

        for adv_rec in reachability_doc["advisories"]:
            sig_id = LogicalIdentity.derive(
                EntityKind.REVIEW_SIGNAL,
                unit.job.source_fingerprint,
                {
                    "signal_kind": "sca_reachability",
                    "advisory_id": adv_rec["advisory_id"],
                    "package_name": adv_rec["package_name"],
                    "package_version": adv_rec["package_version"],
                    "ecosystem": adv_rec["ecosystem"],
                    "purl": adv_rec["purl"],
                    "dependency_ids": sorted(adv_rec["dependency_ids"]),
                },
            )
            builder.add_entity(
                EntityRecord(
                    sig_id,
                    f"sca:{adv_rec['advisory_id']}:{adv_rec['package_name']}",
                    f"SCA reachability {adv_rec['advisory_id']}",
                    f"SCA reachability {adv_rec['package_name']} {adv_rec['advisory_id']} {adv_rec['reachability']}",
                    {"signal_kind": "sca_reachability", **adv_rec},
                )
            )
            for dep_id in adv_rec.get("dependency_ids") or ():
                dep_entity_id = identities.get(dep_id)
                if dep_entity_id:
                    builder.add_relation(
                        RelationRecord(
                            RelationKind.DERIVED_FROM,
                            sig_id.value,
                            dep_entity_id,
                            True,
                            1.0,
                            payload={"reachability": adv_rec["reachability"]},
                        )
                    )

        gaps = [*gaps, *(_gap("", "index_rows_truncated", text) for text in builder.cut_gaps())]
        builder.add_coverage("dependency-intelligence", "partial" if gaps else "complete",
                             format_gap_reason(gaps[0])[:4096] if gaps else None)
        sha = builder.build()
        identity = IndexIdentity("inventory", "appsec-review/retrieval-index/2", sha, fingerprint,
                                 path.relative_to(unit.job.run_root).as_posix(),
                                 {"job": JOB_ID, "unit": unit.unit_id},
                                 tuple(format_gap_reason(gap)[:4096] for gap in gaps), "dependency-intelligence")
        manifest_path = (
            unit.job.output_dir(DEPENDENCY_AUXILIARY_IO)
            / f"dependency-intelligence-{unit.job.attempt_id}.json"
            if hasattr(unit.job, "output_dir")
            else (
                unit.job.run_root
                / "data"
                / "indices"
                / "manifests"
                / f"dependency-intelligence-{unit.job.attempt_id}.json"
            )
        )
        indexes = [identity]
        if advisory.get("index_identity"):
            raw = dict(advisory["index_identity"])
            indexes.append(IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))}))
        write_manifest(manifest_path, run_id=unit.job.run_id, target_snapshot=unit.job.source_fingerprint,
                       target_root=unit.job.target_root or unit.job.repository_root, indexes=tuple(indexes))
        load_verified_manifest(unit.job.run_root, manifest_path, file_sha256(manifest_path))
        return {"index_identity": asdict(identity), "index_manifest": _artifact(unit.job.run_root, manifest_path),
                "advisory_index_identity": advisory.get("index_identity"),
                "sca_reachability": reachability_artifact,
                "telemetry": reachability_doc["telemetry"],
                "gaps": gaps, "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}

    def publish_handoff(unit: UnitContext) -> Mapping[str, Any]:
        loaded, resolved = unit.output("inputs.load_accepted"), unit.output("resolution.infer_repositories")
        repositories = unit.output("repositories.deduplicate")
        scorecard, context = unit.output("scorecards.fetch"), unit.output("publication.publish_context")
        sbom = unit.output("publication.publish_sbom")
        document = {"schema": DEPENDENCY_INTELLIGENCE_HANDOFF_SCHEMA,
                    "source_fingerprint": unit.job.source_fingerprint,
                    "upstream_handoffs": loaded["upstream_handoffs"],
                    "dependencies": resolved["dependencies"], "repositories": repositories["repositories"],
                    "scorecards": scorecard["records"], "scorecard_metrics": {
                        "request_count": scorecard["request_count"],
                        "repository_count": scorecard["repository_count"],
                        "cache_hit_count": scorecard["cache_hit_count"]},
                    "gaps": context["gaps"], "index_identity": context["index_identity"],
                    "index_manifest": context["index_manifest"],
                    "native_discovery": unit.output("resolution.investigate_components")["native_discovery"],
                    "raw_native_discovery": unit.output("resolution.detect_dependencies")["native_discovery"],
                    "native_curation": unit.output("resolution.curate_components")["artifact"],
                    "native_metadata": unit.output("resolution.investigate_components")["artifact"],
                    "unity_inventory": loaded["unity_inventory_artifact"],
                    "sbom": sbom,
                    "native_advisory_lookup": {key: unit.output("publication.native_advisory_lookup").get(key)
                                               for key in ("artifact", "index_identity", "coverage_disposition",
                                                           "component_count", "match_count", "observation_count")},
                    "sca_reachability": context.get("sca_reachability"),
                    "telemetry": context.get("telemetry"),
                    "security_findings": [], "scorecard_semantics": "review-context-and-red-team-seed-only"}
        path = (
            unit.job.output_file(DEPENDENCY_HANDOFF, "dependency-intelligence-handoff.json")
            if hasattr(unit.job, "output_file")
            else unit.unit_root / "dependency-intelligence-handoff.json"
        )
        atomic_json(path, document)
        return {"schema": document["schema"], "artifact": _artifact(unit.job.run_root, path),
                "index_manifest": context["index_manifest"],
                "sca_reachability": context.get("sca_reachability"),
                "telemetry": context.get("telemetry"),
                "item_count": len(document["dependencies"]),
                "scorecard_count": len(document["scorecards"]), "gaps": document["gaps"],
                "terminal_status": "COMPLETED_WITH_GAPS" if document["gaps"] else "SUCCEEDED"}

    units = (
        Unit("inputs.load_accepted", load),
        Unit("resolution.detect_dependencies", detect, ("inputs.load_accepted",)),
        Unit("resolution.curate_components", lambda unit: run_native_inference(
            unit, infer, investigate=False), ("inputs.load_accepted", "resolution.detect_dependencies")),
        Unit("resolution.investigate_components", lambda unit: run_native_inference(
            unit, infer, investigate=True), ("inputs.load_accepted", "resolution.curate_components")),
        Unit("resolution.infer_repositories", infer_repositories,
             ("inputs.load_accepted", "resolution.investigate_components")),
        Unit("repositories.deduplicate", repositories, ("resolution.infer_repositories",)),
        Unit("scorecards.fetch", scorecards, ("repositories.deduplicate",)),
        Unit("publication.publish_sbom", lambda unit: publish_sbom(unit, syft_converter),
             ("inputs.load_accepted", "resolution.investigate_components",
              "resolution.curate_components")),
        Unit("publication.native_advisory_lookup", native_advisory_lookup,
             ("inputs.load_accepted", "resolution.infer_repositories")),
        Unit("publication.publish_context", publish_context,
             ("inputs.load_accepted", "resolution.detect_dependencies", "resolution.curate_components",
              "resolution.investigate_components", "resolution.infer_repositories",
              "repositories.deduplicate", "scorecards.fetch", "publication.publish_sbom",
              "publication.native_advisory_lookup")),
        Unit("acceptance.publish_handoff", publish_handoff,
             ("inputs.load_accepted", "resolution.infer_repositories", "repositories.deduplicate", "scorecards.fetch",
              "publication.publish_context", "publication.publish_sbom", "publication.native_advisory_lookup",
              "resolution.detect_dependencies", "resolution.curate_components",
              "resolution.investigate_components")),
    )
    implementation = None
    return Job(
        JOB_ID,
        "dependency_intelligence",
        UnitExecutor(units).execute,
        produces=PRODUCES,
        consumes=CONSUMES,
        input_validators=(_validate_config,),
        schema_identity=DEPENDENCY_INTELLIGENCE_HANDOFF_SCHEMA,
        implementation_identity=implementation,
        validation_identity=implementation,
        units=units,
    )


def load_accepted_dependency_intelligence(run_root: Path) -> Mapping[str, Any]:
    resolved_run = Path(run_root)
    handoff, sha = _accepted_job(resolved_run, JOB_ID)
    output = handoff.get("outputs", {}).get("acceptance.publish_handoff", {})
    artifact = output.get("artifact") if isinstance(output, Mapping) else None
    if not isinstance(artifact, Mapping) or not artifact.get("path"):
        resolved_docs = resolve_artifact_inputs(resolved_run, DEPENDENCY_HANDOFF)
        if not resolved_docs:
            raise ValueError("dependency-intelligence publication is unavailable")
        artifact = _artifact(resolved_run, resolved_docs[0].path)
    try:
        member(handoff, artifact, run_root=resolved_run)
    except ValueError as exc:
        raise ValueError("dependency-intelligence publication is not bound to its accepted handoff") from exc
    document = json.loads(_safe_read(resolved_run, artifact).decode("utf-8"))
    if document.get("schema") != DEPENDENCY_INTELLIGENCE_HANDOFF_SCHEMA:
        raise ValueError("dependency-intelligence publication schema is unsupported")
    manifest_identity = document.get("index_manifest")
    if isinstance(manifest_identity, Mapping) and manifest_identity.get("path"):
        try:
            member(handoff, manifest_identity, run_root=resolved_run)
        except ValueError as exc:
            raise ValueError("dependency-intelligence index manifest is not bound to its accepted handoff") from exc
        load_verified_manifest(
            resolved_run,
            resolved_run / str(manifest_identity["path"]),
            str(manifest_identity["sha256"]),
        )
    if "sbom" in document:
        validate_publication(resolved_run, handoff, document)
    return {**document, "handoff_sha256": sha}


__all__ = [
    "CONSUMES",
    "DEPENDENCY_INTELLIGENCE_HANDOFF",
    "JOB_ID",
    "PRODUCES",
    "TOPOLOGY",
    "build_job",
    "load_accepted_dependency_intelligence",
]
