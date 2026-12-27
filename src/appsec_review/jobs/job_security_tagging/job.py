from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
from typing import Any

from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationKind,
    RelationRecord, SourceLocation, index_fingerprint, write_manifest,
)
from appsec_review.retrieval.core import resolve_context_manifest
from appsec_review.retrieval.index import INDEX_SCHEMA, load_verified_manifest
from appsec_review.config.collation import CollationSettings, parse_collation_settings
from appsec_review.jobs.project_sources import ProjectListing
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.storage import atomic_json, canonical_json, file_sha256

from .cloud import build_cloud
from .collation import collect_facets
from .model_pass import run_model_pass
from .operations import collect_behavior_facts, graph_selection_cards
from .pii import collect_pii_flows
from .privacy_declarations import collect_privacy_declarations
from appsec_review.identifiable_data import CATEGORY_PREFIXES, SCHEMA as PRIVACY_SCHEMA, privacy_tag
from .crosswalk import Crosswalk, evaluate, load_crosswalk
from .producers import (
    TAG_INDEX, AcceptedIndexes, Scope, collect_coverage_gaps, collect_graph_facts, collect_observation_facts,
    collect_source_facts, component_topology_sha256, ownership_rules, read_project_sources, resolve_scope,
)
from .taxonomy import (
    COLLATION_NAMESPACES, CapabilityRules, TaxonomyError, Vocabulary, assignment, load_capability_rules,
    load_vocabulary, merge_assignments, validate_assignment,
)
from appsec_review.jobs.artifacts import (
    ALTERNATE_CPG_INDEX,
    ANALYSIS_PLAN,
    ANALYSIS_PLAN_DOCUMENTS,
    ARCHIVE_MEMBERS,
    ARTIFACT_CATALOG,
    ARTIFACT_INDEX_SUMMARY,
    ARTIFACT_RELATIONSHIPS,
    ARTIFACT_SCANNER_IO,
    ARTIFACT_SECURITY_ACCEPTANCE,
    ARTIFACT_SECURITY_OBSERVATIONS,
    ARTIFACT_SECURITY_RESULTS,
    BINARY_EVIDENCE_SUMMARY,
    BINARY_FUNCTIONS,
    BINARY_PSEUDO_C,
    BUILD_ACTIONS,
    BUILD_SECURITY,
    BUILD_SECURITY_DOCUMENTS,
    BUILD_UNITS,
    BUILD_WORKSPACES,
    CATALOG_DOCUMENTS,
    CHANGE_CONTEXT,
    CHANGE_CONTEXT_DOCUMENTS,
    CHANGE_CONTEXT_TOOL_IO,
    CHANGE_OPERATOR_EXPORTS,
    CI_DOCUMENTS,
    CI_FINDINGS,
    CI_OBSERVATIONS,
    CI_TOOL_IO,
    CLANG_AST,
    CLANG_STATIC_OBSERVATIONS,
    CLANG_STATIC_RAW,
    CLANG_STATIC_SCOPE_COVERAGE,
    CLANG_STATIC_SUMMARY,
    CLANGD_COVERAGE,
    CLANGD_SUMMARY,
    CLANGD_SYMBOLS,
    CLANGD_TOOL_IO,
    CODE_GRAPH_CHECKPOINTS,
    CODE_GRAPH_FACTS,
    CODE_GRAPH_STAGES,
    CODE_GRAPH_SUMMARY,
    CODEQL_DATABASE,
    CODEQL_GRAPH_EXPORT,
    CODEQL_OBSERVATIONS,
    CODEQL_PLAN_AND_SUMMARY,
    CODEQL_PREDECESSOR_IMPORT,
    COMPONENTS,
    CPG_BINARY,
    CPG_GRAPH_COVERAGE,
    CPG_SCOPE_COVERAGE,
    CPG_SUMMARY,
    CPP_BINARY_SYMBOLS,
    CPP_BLOCKED_BRANCHES,
    CPP_BUILD_GRAPH,
    CPP_CASE_MATERIAL,
    CPP_PLAN_AND_SUMMARY,
    DEBUG_RAW_ARTIFACT_REFS,
    DEBUG_READER_EXECUTIONS,
    DEBUG_SYMBOL_SUMMARY,
    DEBUG_TARGET_DECISION,
    DECLARATION_SYMBOLS,
    DEPENDENCY_CONTEXT,
    DEPENDENCY_HANDOFF,
    GENERATED_SOURCE_BACKING,
    HISTORY_DOCUMENTS,
    HISTORY_SIGNALS,
    HISTORY_TOOL_IO,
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
    NORMALIZED_SYMBOLS,
    PLANNING_FEEDBACK_CACHE,
    PRIORITIZATION_DOCUMENTS,
    PRIORITY_ITEMS,
    PROFILE_DATA,
    PROFILE_DATA_HANDOFF,
    RAW_GIT_HISTORY,
    SCORECARD_RESPONSES,
    SOURCE_FILES,
    STATIC_TOOL_EVIDENCE,
    STATIC_TOOL_IO,
    STATIC_TOOL_OBSERVATIONS,
    SVF_ALIAS_RAW,
    SVF_ALIAS_SCOPE_COVERAGE,
    SVF_ALIAS_SETS,
    SVF_ALIAS_SUMMARY,
    SYMBOL_COVERAGE,
    TAG_ASSIGNMENTS,
    TAGGING_DOCUMENTS,
    TARGET_ARTIFACT_INPUTS,
    TARGET_DOCUMENTS,
    TEST_COVERAGE,
    TEST_COVERAGE_HANDOFF,
    TREE_SITTER_AST,
    TREE_SITTER_COVERAGE,
    TREE_SITTER_NODE_SHARDS,
    TREE_SITTER_TOOL_IO,
)
from appsec_review.runtime.contracts import DispatchClass, TargetAccess

PRODUCES = (
    TAG_ASSIGNMENTS,
    TAGGING_DOCUMENTS,
)
CONSUMES = (
    ARTIFACT_CATALOG,
    ARCHIVE_MEMBERS,
    ARTIFACT_RELATIONSHIPS,
    ARTIFACT_INDEX_SUMMARY,
    ARTIFACT_SECURITY_OBSERVATIONS,
    ARTIFACT_SECURITY_RESULTS,
    ARTIFACT_SECURITY_ACCEPTANCE,
    ARTIFACT_SCANNER_IO,
    BINARY_FUNCTIONS,
    BINARY_PSEUDO_C,
    BINARY_EVIDENCE_SUMMARY,
    CHANGE_CONTEXT,
    CHANGE_CONTEXT_DOCUMENTS,
    CHANGE_OPERATOR_EXPORTS,
    CHANGE_CONTEXT_TOOL_IO,
    CI_OBSERVATIONS,
    CI_FINDINGS,
    CI_DOCUMENTS,
    CI_TOOL_IO,
    CLANG_STATIC_OBSERVATIONS,
    CLANG_STATIC_SCOPE_COVERAGE,
    CLANG_STATIC_SUMMARY,
    CLANG_STATIC_RAW,
    CODE_GRAPH_FACTS,
    CODE_GRAPH_STAGES,
    CODE_GRAPH_CHECKPOINTS,
    CODE_GRAPH_SUMMARY,
    ALTERNATE_CPG_INDEX,
    CODEQL_DATABASE,
    CODEQL_PREDECESSOR_IMPORT,
    CODEQL_GRAPH_EXPORT,
    CODEQL_OBSERVATIONS,
    CODEQL_PLAN_AND_SUMMARY,
    CPG_GRAPH_COVERAGE,
    CPG_SCOPE_COVERAGE,
    CPG_SUMMARY,
    CPG_BINARY,
    CPP_BUILD_GRAPH,
    CLANG_AST,
    LLVM_IR,
    INFER_OBSERVATIONS,
    CPP_BINARY_SYMBOLS,
    CPP_BLOCKED_BRANCHES,
    CPP_PLAN_AND_SUMMARY,
    CPP_CASE_MATERIAL,
    CLANGD_SYMBOLS,
    CLANGD_COVERAGE,
    CLANGD_SUMMARY,
    CLANGD_TOOL_IO,
    NORMALIZED_SYMBOLS,
    SYMBOL_COVERAGE,
    DEBUG_TARGET_DECISION,
    DEBUG_RAW_ARTIFACT_REFS,
    DEBUG_READER_EXECUTIONS,
    DEBUG_SYMBOL_SUMMARY,
    NATIVE_DISCOVERY,
    NATIVE_COMPONENT_CURATION,
    NATIVE_METADATA_INVESTIGATION,
    NATIVE_INFERENCE_METRICS,
    NATIVE_SPDX,
    NATIVE_SBOM_PROVENANCE,
    NATIVE_SBOM_METRICS,
    NATIVE_ADVISORY_OBSERVATIONS,
    NATIVE_ADVISORY_LOOKUP,
    DEPENDENCY_CONTEXT,
    SCORECARD_RESPONSES,
    DEPENDENCY_HANDOFF,
    STATIC_TOOL_OBSERVATIONS,
    STATIC_TOOL_EVIDENCE,
    STATIC_TOOL_IO,
    LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    BUILD_ACTIONS,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    BUILD_WORKSPACES,
    BUILD_SECURITY,
    BUILD_SECURITY_DOCUMENTS,
    PROFILE_DATA,
    PROFILE_DATA_HANDOFF,
    PRIORITY_ITEMS,
    PRIORITIZATION_DOCUMENTS,
    HISTORY_SIGNALS,
    HISTORY_DOCUMENTS,
    RAW_GIT_HISTORY,
    HISTORY_TOOL_IO,
    SVF_ALIAS_SETS,
    SVF_ALIAS_SCOPE_COVERAGE,
    SVF_ALIAS_SUMMARY,
    SVF_ALIAS_RAW,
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
    TEST_COVERAGE,
    TEST_COVERAGE_HANDOFF,
    TREE_SITTER_AST,
    TREE_SITTER_COVERAGE,
    TREE_SITTER_NODE_SHARDS,
    GENERATED_SOURCE_BACKING,
    TREE_SITTER_TOOL_IO,
)
SCHEDULE_AFTER = (
    "job_codeql_analysis",
    "job_review_prioritization",
    "job_code_graph_index",
)


SCHEMA = "appsec-review/security-tagging-handoff/1"
SCOPE_SCHEMA = "appsec-review/tag-scope/3"
TOPOLOGY = {
    "taxonomy": ("load_taxonomy",),
    "scope": ("resolve_inputs",),
    "collection": ("source_facts", "observation_facts", "coverage_gaps"),
    # Collation pass (T-5008, docs/architecture/collation-pass.md): facets per first-party file and component.
    "collation": ("collate_facets", "model_pass"),
    "crosswalk": ("apply_crosswalk",),
    "integrity": ("validate_assignments",),
    "publication": ("publish_index", "publish_tag_cloud", "publish_handoff"),
}
COLLECTORS = tuple(f"collection.{task}" for task in TOPOLOGY["collection"])
COLLATION = "collation.collate_facets"
MODEL_PASS = "collation.model_pass"
COLLATION_UNITS = (COLLATION, MODEL_PASS)
FACET_SHARD = "facets"
STANDING_GAPS = (
    "behavior coverage is limited to supported operations in admitted syntax and graph data; "
    "identifiable-data categories cover pinned selectors only; a declaration is not a read and a read "
    "without a complete value binding cannot establish category transit",
    "upstream CWE->CAPEC->ATT&CK crosswalk is deferred until the MITRE feed is pinned into the run",
    "taint_path, iac_resource, k8s_object, and container_stage crosswalk scopes are not implemented",
)
_TAXONOMY_KEYS = ("vocabulary_path", "vocabulary_sha256", "capability_rules_path",
                  "capability_rules_sha256", "crosswalk_path", "crosswalk_sha256")


def _settings(settings: Mapping[str, Any]) -> tuple[Mapping[str, Any], int, int]:
    taxonomy = settings.get("taxonomy")
    if not isinstance(taxonomy, Mapping) or set(taxonomy) != set(_TAXONOMY_KEYS):
        raise ValueError("security tagging taxonomy settings must name exactly the pinned files and hashes")
    limits = []
    for key, maximum in (("max_entities_per_shard", 2_000_000), ("max_assignments", 10_000_000)):
        value = settings.get(key)
        if type(value) is not int or not 1 <= value <= maximum:
            raise ValueError(f"security tagging configured bound is invalid: {key}")
        limits.append(value)
    if set(settings) - {"taxonomy", "max_entities_per_shard", "max_assignments", "configuration_sha256",
                        "collation"}:
        raise ValueError("security tagging settings contain unknown keys")
    return taxonomy, limits[0], limits[1]


def _collation_settings(settings: Mapping[str, Any]) -> CollationSettings:
    """The typed collation settings; the loader has already resolved ``source_dispositions``."""
    return parse_collation_settings(settings.get("collation"))


def _taxonomy(root: Path, settings: Mapping[str, Any]) -> tuple[Vocabulary, CapabilityRules, Crosswalk]:
    taxonomy, _, _ = _settings(settings)
    vocabulary = load_vocabulary(root / taxonomy["vocabulary_path"], taxonomy["vocabulary_sha256"])
    rules = load_capability_rules(root / taxonomy["capability_rules_path"],
                                  taxonomy["capability_rules_sha256"], vocabulary)
    if "personal-field" in vocabulary.namespaces["data"].parameterized and rules.privacy is None:
        raise TaxonomyError("the pinned vocabulary requires an identifiable-data selector catalog")
    crosswalk = load_crosswalk(root / taxonomy["crosswalk_path"], taxonomy["crosswalk_sha256"], vocabulary)
    return vocabulary, rules, crosswalk


def _unit_taxonomy(unit: UnitContext) -> tuple[Vocabulary, CapabilityRules, Crosswalk]:
    values = _taxonomy(unit.job.repository_root, unit.job.config.settings)
    pinned = unit.output("taxonomy.load_taxonomy")["identities"]
    if (values[0].sha256, values[1].sha256, values[2].sha256) != (
            pinned["vocabulary_sha256"], pinned["capability_rules_sha256"], pinned["crosswalk_sha256"]):
        raise ValueError("taxonomy identity changed during the attempt")
    return values


def _rel(run_root: Path, path: Path) -> str:
    return path.resolve().relative_to(run_root.resolve()).as_posix()


def _artifact(run_root: Path, path: Path) -> dict[str, Any]:
    return {"path": _rel(run_root, path), "sha256": file_sha256(path), "size_bytes": path.stat().st_size}


def handoff_gaps(collector_gaps: Iterable[str], rollup_gaps: Iterable[str]) -> tuple[list[str], list[str]]:
    """Split the publish unit's own gaps from the job-wide aggregate.

    Collector and collation units declared their gaps when they ran; repeating them under this unit's
    ``gaps`` mints a second producer-gap record per reason. The publish unit declares the standing
    limitations and the tag-cloud rollup gaps as its own and carries the merged list separately.
    """
    own = list(dict.fromkeys([*STANDING_GAPS, *rollup_gaps]))
    aggregated = list(dict.fromkeys([*own, *collector_gaps]))
    return own, aggregated


def _write(unit: UnitContext, name: str, value: Mapping[str, Any]) -> dict[str, Any]:
    path = unit.job.output_file(TAGGING_DOCUMENTS, name)
    atomic_json(path, dict(value))
    return _artifact(unit.job.run_root, path)


def _read(unit: UnitContext, artifact: Mapping[str, Any]) -> dict[str, Any]:
    path = (unit.job.run_root / str(artifact["path"])).resolve()
    if unit.job.run_root.resolve() not in path.parents or file_sha256(path) != artifact["sha256"]:
        raise ValueError(f"security tagging artifact failed integrity verification: {artifact['path']}")
    return json.loads(path.read_text(encoding="utf-8"))


def _indexes(unit: UnitContext) -> AcceptedIndexes:
    manifest_path, manifest_sha = resolve_context_manifest(unit.job)
    indexes = AcceptedIndexes(unit.job.run_root, manifest_path=manifest_path,
                              manifest_sha256=manifest_sha)
    resolved = unit.output("scope.resolve_inputs")
    if indexes.manifest_sha256 != resolved["accepted_manifest"]["sha256"]:
        raise ValueError("accepted index manifest changed during the security tagging attempt")
    return indexes


def _scope(unit: UnitContext) -> Scope:
    value = _read(unit, unit.output("scope.resolve_inputs")["artifact"])
    if value.get("schema") != SCOPE_SCHEMA:
        raise ValueError("security tagging scope schema is unsupported")
    if value.get("ownership_rules") != ownership_rules():
        raise ValueError("component ownership rules changed during the security tagging attempt")
    if value.get("component_topology_sha256") != component_topology_sha256(
            value["components"], value["ownership_rules"], value.get("project_sources")):
        raise ValueError("security tagging component topology does not match its recorded identity")
    dispositions = _collation_settings(unit.job.config.settings).source_dispositions
    return Scope(value["target_snapshot"], value["project"], tuple(value["components"]),
                 dispositions=dispositions, listing=ProjectListing.from_record(value["project_sources"]))


def _assignment_set(unit: UnitContext, name: str, records: list[dict[str, Any]], gaps: list[str]) -> dict[str, Any]:
    _, _, maximum = _settings(unit.job.config.settings)
    if len(records) > maximum:
        raise ValueError(f"security tagging assignment bound {maximum} exceeded by {name}")
    records = merge_assignments(records)
    artifact = _write(unit, f"{name}.json", {"schema": "appsec-review/tag-assignment-set/1",
                                             "collector": name, "assignments": records, "gaps": gaps})
    return {"artifact": artifact, "item_count": len(records), "gaps": gaps,
            "tag_counts": dict(sorted(Counter(record["tag"] for record in records).items())),
            "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}


def _validate_config(context, _result) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY):
        raise ValueError("security tagging topology does not match central configuration")
    for step, tasks in TOPOLOGY.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"security tagging task order mismatch: {step}")
    _taxonomy(context.repository_root, context.config.settings)
    _collation_settings(context.config.settings)
    resolve_context_manifest(context)


def _subject_location(record: Mapping[str, Any]) -> SourceLocation | None:
    for evidence in record["evidence"]:
        location = evidence.get("location")
        if isinstance(location, Mapping):
            return SourceLocation(
                target_snapshot=location["target_snapshot"], path=location["path"],
                file_sha256=location["file_sha256"], start_byte=location["start_byte"],
                end_byte=location["end_byte"], start_line=location["start_line"], end_line=location["end_line"],
                start_column=location["start_column"], end_column=location["end_column"],
                producer_location={**location.get("producer_location", {}), "assignment_evidence": evidence["ref"]},
                mapping_method="tag-subject-evidence", confidence=float(location["confidence"]))
    return None


def _publish_shards(unit: UnitContext, records: list[dict[str, Any]], indexes: AcceptedIndexes,
                    identities: Mapping[str, str], component_topology: str) -> list[IndexIdentity]:
    snapshot = indexes.target_snapshot
    by_id = {record["assignment_id"]: record for record in records}
    # Facet and target assignments (collation) publish under their own shard id so a consumer can
    # open only the facets; they remain code_facts records.
    def shard_of(record: Mapping[str, Any]) -> str:
        if record["namespace"] in COLLATION_NAMESPACES:
            return FACET_SHARD
        return str(record["family"]).replace("_", "-")

    shards = []
    for shard_id in sorted({shard_of(record) for record in records}):
        members = [record for record in records if shard_of(record) == shard_id]
        family = members[0]["family"]
        fingerprint = index_fingerprint(
            name=TAG_INDEX, target_snapshot=snapshot,
            producer_artifacts=[{"assignments_sha256": hashlib.sha256(canonical_json(members)).hexdigest()}],
            tool_identity={"vocabulary": identities["vocabulary_sha256"],
                           "capability_rules": identities["capability_rules_sha256"],
                           "crosswalk": identities["crosswalk_sha256"],
                           "component_topology": component_topology},
            parser_identity="tag-assignment/1", normalizer_identity="tag-vocabulary/1",
            mapping_identity="tag-crosswalk/1", upstream_manifests=[indexes.manifest_sha256])
        path = unit.job.output_file(TAG_ASSIGNMENTS, f"{shard_id}-{fingerprint}.sqlite")
        if path.is_file():
            sha256 = IndexBuilder(path, name=TAG_INDEX, fingerprint=fingerprint, target_snapshot=snapshot,
                                  shard_id=shard_id).attest_existing()
        else:
            builder = IndexBuilder(path, name=TAG_INDEX, fingerprint=fingerprint, target_snapshot=snapshot,
                                   shard_id=shard_id)
            local_subjects: dict[str, Mapping[str, Any]] = {}
            local_locations: dict[str, SourceLocation | None] = {}
            privacy_subjects: set[str] = set()
            for record in members:
                identity = LogicalIdentity.derive(EntityKind.TAG_ASSIGNMENT, snapshot,
                                                  {"assignment_id": record["assignment_id"]})
                subject = record["subject"]
                behavior = (record["evidence"][0].get("behavior") or {}) if record["evidence"] else {}
                text = " ".join(str(value) for value in (
                    record["tag"], record["basis"], record["producer"].get("name"),
                    record["producer"].get("rule_id"), subject.get("path"), subject.get("component_id"),
                    behavior.get("operation"), behavior.get("evidence_origin"), behavior.get("selection_origin"))
                                if value)
                builder.add_entity(EntityRecord(identity, record["assignment_id"], record["tag"], text, record,
                                                _subject_location(record)))
                if subject["kind"] == "project" or subject.get("native_address"):
                    local_subjects[subject["logical_id"]] = subject
                    if subject["kind"] == "source_span":
                        local_locations[subject["logical_id"]] = _subject_location(record)
                        if privacy_tag(record["tag"]):
                            privacy_subjects.add(subject["logical_id"])
                builder.add_relation(RelationRecord(RelationKind.OBSERVED_AT, identity.value,
                                                    subject["logical_id"], True, 1.0))
                for source in record["derived_from"]:
                    target = LogicalIdentity.derive(EntityKind.TAG_ASSIGNMENT, snapshot, {"assignment_id": source})
                    builder.add_relation(RelationRecord(
                        RelationKind.DERIVED_FROM, identity.value, target.value, True, 1.0,
                        payload={"crosswalk_rule": record["crosswalk_rule"],
                                 "input_tag": by_id[source]["tag"]}))
            for logical_id, subject in sorted(local_subjects.items()):
                # Subjects without an upstream entity are duplicated here so relation closure holds.
                builder.add_entity(EntityRecord(LogicalIdentity.parse(logical_id),
                                                subject.get("native_address") or logical_id,
                                                subject.get("path") or subject["kind"],
                                                f"{subject['kind']} {subject.get('path', '')}".strip(),
                                                {"subject": dict(subject), **({"privacy_metadata_only": True}
                                                 if logical_id in privacy_subjects else {})},
                                                local_locations.get(logical_id)))
            builder.add_coverage(f"tags:{shard_id}", "complete")
            sha256 = builder.build()
        shards.append(IndexIdentity(TAG_INDEX, INDEX_SCHEMA, sha256, fingerprint, _rel(unit.job.run_root, path),
                                    {"job": "job_security_tagging", "family": family}, (), shard_id))
    return shards


class SecurityTaggingError(RuntimeError):
    """There is no complete tag index, so the run stops instead of reviewing a target without tags."""


def _required(handler: Callable[[UnitContext], Mapping[str, Any]]) -> Callable[[UnitContext], Mapping[str, Any]]:
    """Fail the job when this unit's retry fails too; a degraded receipt would publish an empty tag index."""
    def fail(unit: UnitContext, *, reason: str = "", gap_record: Mapping[str, Any] | None = None) -> Mapping[str, Any]:
        del gap_record
        raise SecurityTaggingError(f"{unit.unit_id} failed twice and the later jobs need its tags: {reason}")

    handler.salvage_degraded = fail  # type: ignore[attr-defined]
    return handler


def build_job(*, infer=None) -> Job:
    """``infer`` is the application's recorded model transport; the model pass uses it only when enabled."""
    def load_taxonomy(unit: UnitContext) -> Mapping[str, Any]:
        vocabulary, rules, crosswalk = _taxonomy(unit.job.repository_root, unit.job.config.settings)
        proposed = sorted(name for name, value in vocabulary.namespaces.items() if value.status != "active")
        identities = {"vocabulary_sha256": vocabulary.sha256, "capability_rules_sha256": rules.sha256,
                      "crosswalk_sha256": crosswalk.sha256}
        document = {"schema": "appsec-review/tag-taxonomy-identity/1", **identities,
                    "vocabulary_version": vocabulary.version, "namespaces": sorted(vocabulary.namespaces),
                    "proposed_namespaces": proposed, "crosswalk_rule_count": len(crosswalk.rules),
                    "identifiable_data_schema": PRIVACY_SCHEMA if rules.privacy else None}
        return {"identities": identities, "artifact": _write(unit, "taxonomy-identity.json", document),
                "proposed_namespaces": proposed}

    def resolve_inputs(unit: UnitContext) -> Mapping[str, Any]:
        _, limit, _ = _settings(unit.job.config.settings)
        manifest_path, manifest_sha = resolve_context_manifest(unit.job)
        indexes = AcceptedIndexes(unit.job.run_root, manifest_path=manifest_path,
                                  manifest_sha256=manifest_sha)
        if unit.job.source_fingerprint not in {"none", indexes.target_snapshot}:
            raise ValueError("security tagging target fingerprint does not match the accepted index manifest")
        scope, gaps = resolve_scope(indexes, limit)
        listing, listing_gaps = read_project_sources(indexes, scope, limit)
        gaps = [*gaps, *listing_gaps]
        project_sources = listing.record()
        manifest = {"path": _rel(unit.job.run_root, indexes.manifest_path), "sha256": indexes.manifest_sha256}
        components = [dict(item) for item in scope.components]
        rules = ownership_rules()
        topology = component_topology_sha256(components, rules, project_sources)
        document = {"schema": SCOPE_SCHEMA, "target_snapshot": scope.target_snapshot,
                    "project": dict(scope.project), "components": components, "ownership_rules": rules,
                    "project_sources": project_sources,
                    "component_topology_sha256": topology, "accepted_manifest": manifest, "gaps": gaps}
        return {"artifact": _write(unit, "scope.json", document), "accepted_manifest": manifest,
                "component_count": len(scope.components), "project_listed_files": len(listing.owners),
                "component_topology_sha256": topology,
                "ownership_rules": rules, "gaps": gaps,
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}

    def source_facts(unit: UnitContext) -> Mapping[str, Any]:
        vocabulary, rules, _ = _unit_taxonomy(unit)
        _, limit, _ = _settings(unit.job.config.settings)
        indexes, scope = _indexes(unit), _scope(unit)
        records, gaps = collect_source_facts(
            indexes, scope, vocabulary, rules, limit,
            enable_swift=unit.job.tools.enable_swift)
        cards = graph_selection_cards(indexes, limit)
        graph_records, graph_gaps = collect_graph_facts(
            indexes, scope, vocabulary, rules, limit, enable_swift=unit.job.tools.enable_swift, selection_cards=cards)
        behavior_records, behavior_gaps = collect_behavior_facts(
            indexes, scope, vocabulary, rules, limit, enable_swift=unit.job.tools.enable_swift, selection_cards=cards,
            scratch=unit.unit_root)
        flow_records, flow_gaps = collect_pii_flows(indexes, scope, vocabulary, rules, graph_records, limit)
        declarations, declaration_gaps = collect_privacy_declarations(
            indexes, scope, vocabulary, rules, limit,
            max_source_bytes=_collation_settings(unit.job.config.settings).max_source_bytes_per_file)
        return _assignment_set(unit, "source-facts",
                               [*records, *graph_records, *behavior_records, *flow_records, *declarations],
                               sorted(set(gaps + graph_gaps + behavior_gaps + flow_gaps + declaration_gaps)))

    def observation_facts(unit: UnitContext) -> Mapping[str, Any]:
        vocabulary, rules, _ = _unit_taxonomy(unit)
        _, limit, _ = _settings(unit.job.config.settings)
        records, gaps = collect_observation_facts(_indexes(unit), _scope(unit), vocabulary, rules, limit)
        return _assignment_set(unit, "observation-facts", records, gaps)

    def coverage_gaps(unit: UnitContext) -> Mapping[str, Any]:
        vocabulary, rules, _ = _unit_taxonomy(unit)
        records, notes = collect_coverage_gaps(_indexes(unit), _scope(unit), vocabulary, rules)
        return _assignment_set(unit, "coverage-gaps", records, notes)

    def collate_facets(unit: UnitContext) -> Mapping[str, Any]:
        """T-5008: facet and target-class assignments for first-party files and components."""
        vocabulary, rules, _ = _unit_taxonomy(unit)
        _, limit, _ = _settings(unit.job.config.settings)
        settings = _collation_settings(unit.job.config.settings)
        indexes, scope = _indexes(unit), _scope(unit)
        inputs = [record for unit_id in COLLECTORS
                  for record in _read(unit, unit.output(unit_id)["artifact"])["assignments"]]
        declared = unit.job.config.declared_entry_points
        records, gaps, document = collect_facets(indexes, scope, vocabulary, rules, settings, inputs, limit,
                                                 () if declared is None else declared.entries)
        result = _assignment_set(unit, "facet-facts", records, gaps)
        result["collation"] = _write(unit, "collation.json", document)
        result["first_party_files"] = len(document["files"])
        result["skipped_dispositions"] = document["skipped_dispositions"]
        result["target_classes"] = {item["component_id"]: item["target_classes"]
                                    for item in document["components"]}
        return result

    def model_pass(unit: UnitContext) -> Mapping[str, Any]:
        """Optional enrichment, not a facet-computation prerequisite or an exemption from global stops."""
        vocabulary, rules, _ = _unit_taxonomy(unit)
        _, limit, _ = _settings(unit.job.config.settings)
        settings = _collation_settings(unit.job.config.settings)
        collated = unit.output(COLLATION)
        facet_records = _read(unit, collated["artifact"])["assignments"]
        collation = _read(unit, collated["collation"])
        indexes, scope = (_indexes(unit), _scope(unit)) if settings.model_pass.enabled else (None, None)
        if not settings.model_pass.enabled:
            from .model_pass import PURPOSES_SCHEMA, WORKER_ID
            document = {"schema": PURPOSES_SCHEMA, "target_snapshot": collation["target_snapshot"],
                        "mode": "disabled", "worker": WORKER_ID, "components": []}
            records, gaps = [], []
        else:
            records, gaps, document = run_model_pass(
                repository_root=unit.job.repository_root, run_root=unit.job.run_root, indexes=indexes, scope=scope,
                vocabulary=vocabulary, rules_sha256=rules.sha256, settings=settings, collation=collation,
                facet_records=facet_records, infer=infer, limit=limit, unit_id=unit.unit_id)
        result = _assignment_set(unit, "model-pass", records, gaps)
        result["purposes"] = _write(unit, "unit-purposes.json", document)
        result["mode"] = document["mode"]
        result["component_status"] = {item["component_id"]: item["status"] for item in document["components"]}
        return result

    def apply_crosswalk(unit: UnitContext) -> Mapping[str, Any]:
        vocabulary, _, crosswalk = _unit_taxonomy(unit)
        scope = _scope(unit)
        observed = [record for unit_id in (*COLLECTORS, *COLLATION_UNITS)
                    for record in _read(unit, unit.output(unit_id)["artifact"])["assignments"]]

        def scope_subject(kind: str, key: str, group: list[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
            if kind == "same_subject":
                # Groups are keyed by the complete subject, so every member carries the same one.
                return [group[0]["subject"]]
            if kind == "component":
                subject = scope.component_subject(key)
                return [subject] if subject is not None else []
            if kind == "project":
                return [scope.project]
            for record in group:
                for evidence in record["evidence"]:
                    if evidence.get("path") and evidence.get("file_sha256"):
                        source = LogicalIdentity.derive(EntityKind.SOURCE_FILE, scope.target_snapshot,
                                                        {"path": evidence["path"], "sha256": evidence["file_sha256"]})
                        return scope.subjects("source_file", source.value, evidence["path"],
                                              native_address=f"ci_job:{key}")
            return []

        derived = evaluate(crosswalk, vocabulary, observed, scope_subject=scope_subject)
        fixture_namespaces = sorted({record["namespace"] for record in derived
                                     if vocabulary.namespaces[record["namespace"]].catalog_fixture})
        if fixture_namespaces:
            derived.append(assignment(
                vocabulary=vocabulary, tag="gap:catalog-fixture", basis="reported", subject=dict(scope.project),
                producer={"name": "tag-crosswalk", "rule_id": "catalog-fixture", "version": crosswalk.sha256},
                evidence=[{"ref": f"vocabulary:{vocabulary.sha256}", "namespaces": fixture_namespaces}]))
        return _assignment_set(unit, "derived", derived, [])

    def validate_assignments(unit: UnitContext) -> Mapping[str, Any]:
        vocabulary, rules, _ = _unit_taxonomy(unit)
        categories = ({category.tag(flow=flow) for category in rules.privacy.selectors.values()
                       for flow in (False, True)} if rules.privacy else set())
        records = [record for unit_id in (*COLLECTORS, *COLLATION_UNITS, "crosswalk.apply_crosswalk")
                   for record in _read(unit, unit.output(unit_id)["artifact"])["assignments"]]
        merged = merge_assignments(records)
        known = {record["assignment_id"] for record in merged}
        for record in merged:
            validate_assignment(vocabulary, record)
            if record["tag"].startswith(CATEGORY_PREFIXES) and (
                    record["tag"] not in categories or record["producer"].get("version") != rules.sha256):
                raise TaxonomyError("identifiable-data assignment is not bound to the pinned selector catalog")
            if record["basis"] == "derived":
                for source in record["derived_from"]:
                    if source not in known:
                        raise TaxonomyError(f"derived tag cites an unknown input: {source}")
            elif not record["evidence"]:
                raise TaxonomyError(f"observed tag lacks resolving evidence: {record['assignment_id']}")
        result = _assignment_set(unit, "assignments", merged, [])
        result["basis_counts"] = dict(sorted(Counter(record["basis"] for record in merged).items()))
        result["family_counts"] = dict(sorted(Counter(record["family"] for record in merged).items()))
        return result

    def publish_index(unit: UnitContext) -> Mapping[str, Any]:
        validated = unit.output("integrity.validate_assignments")
        records = _read(unit, validated["artifact"])["assignments"]
        indexes = _indexes(unit)
        identities = unit.output("taxonomy.load_taxonomy")["identities"]
        topology = unit.output("scope.resolve_inputs")["component_topology_sha256"]
        shards = _publish_shards(unit, records, indexes, identities, topology)
        upstream = [IndexIdentity(**{**item, "gaps": tuple(item.get("gaps", ()))}) for item in indexes.identities]
        combined = unit.job.output_file(TAGGING_DOCUMENTS, f"tags-{unit.job.attempt_id}.json")
        write_manifest(combined, run_id=unit.job.run_id, target_snapshot=indexes.target_snapshot,
                       target_root=Path(str(indexes.manifest["target_root"])), indexes=[*upstream, *shards],
                       upstream_manifests=({"path": _rel(unit.job.run_root, indexes.manifest_path),
                                            "sha256": indexes.manifest_sha256},))
        load_verified_manifest(unit.job.run_root, combined, file_sha256(combined))
        return {"index_manifest": _artifact(unit.job.run_root, combined),
                "shards": [asdict(item) for item in shards], "shard_count": len(shards)}

    def publish_tag_cloud(unit: UnitContext) -> Mapping[str, Any]:
        vocabulary, rules, _ = _unit_taxonomy(unit)
        records = _read(unit, unit.output("integrity.validate_assignments")["artifact"])["assignments"]
        cloud = build_cloud(vocabulary, records)
        if rules.privacy:
            cloud["identifiable_data_catalog"] = {"schema": PRIVACY_SCHEMA, "capability_rules_sha256": rules.sha256}
        return {"artifact": _write(unit, "tag-cloud.json", cloud), "node_count": len(cloud["nodes"]),
                "rollup_gaps": cloud["rollup_gaps"]}

    def publish_handoff(unit: UnitContext) -> Mapping[str, Any]:
        validated = unit.output("integrity.validate_assignments")
        records = _read(unit, validated["artifact"])["assignments"]
        gap_tags = sorted({record["tag"] for record in records if record["family"] == "gap"})
        collector_gaps = [gap for unit_id in ("scope.resolve_inputs", *COLLECTORS, *COLLATION_UNITS)
                          for gap in unit.output(unit_id)["gaps"]]
        gaps, aggregated = handoff_gaps(collector_gaps, unit.output("publication.publish_tag_cloud")["rollup_gaps"])
        document = {"schema": SCHEMA, "target_snapshot": _scope(unit).target_snapshot,
                    "taxonomy": unit.output("taxonomy.load_taxonomy")["identities"],
                    "accepted_upstream_manifest": unit.output("scope.resolve_inputs")["accepted_manifest"],
                    "component_topology_sha256": unit.output("scope.resolve_inputs")["component_topology_sha256"],
                    "ownership_rules": unit.output("scope.resolve_inputs")["ownership_rules"],
                    "assignments": validated["artifact"], "assignment_count": validated["item_count"],
                    "basis_counts": validated["basis_counts"], "family_counts": validated["family_counts"],
                    "tag_cloud": unit.output("publication.publish_tag_cloud")["artifact"],
                    "index_manifest": unit.output("publication.publish_index")["index_manifest"],
                    "gap_tags": gap_tags, "gaps": gaps, "aggregated_gaps": aggregated,
                    "claim_policy": "Tags are review routing facts. A derived tag means applicable, never present "
                                    "or satisfied; only reported or confirmed weakness tags cite findings.",
                    "security_findings": []}
        return {**document, "artifact": _write(unit, "handoff.json", document),
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}

    u = Unit
    units = (
        u("taxonomy.load_taxonomy", _required(load_taxonomy)),
        u("scope.resolve_inputs", _required(resolve_inputs), ("taxonomy.load_taxonomy",)),
        *(u(unit_id, handler, ("taxonomy.load_taxonomy", "scope.resolve_inputs"))
          for unit_id, handler in zip(COLLECTORS, (source_facts, observation_facts, coverage_gaps), strict=True)),
        u(COLLATION, _required(collate_facets), ("taxonomy.load_taxonomy", "scope.resolve_inputs", *COLLECTORS)),
        u(MODEL_PASS, model_pass, ("taxonomy.load_taxonomy", "scope.resolve_inputs", COLLATION)),
        u("crosswalk.apply_crosswalk", _required(apply_crosswalk),
          ("taxonomy.load_taxonomy", "scope.resolve_inputs", *COLLECTORS, *COLLATION_UNITS)),
        u("integrity.validate_assignments", _required(validate_assignments),
          ("taxonomy.load_taxonomy", *COLLECTORS, *COLLATION_UNITS, "crosswalk.apply_crosswalk")),
        u("publication.publish_index", _required(publish_index),
          ("taxonomy.load_taxonomy", "scope.resolve_inputs", "integrity.validate_assignments")),
        u("publication.publish_tag_cloud", _required(publish_tag_cloud),
          ("taxonomy.load_taxonomy", "integrity.validate_assignments")),
        u("publication.publish_handoff", _required(publish_handoff),
          ("taxonomy.load_taxonomy", "scope.resolve_inputs", *COLLECTORS, *COLLATION_UNITS,
           "integrity.validate_assignments",
           "publication.publish_index", "publication.publish_tag_cloud")),
    )
    return Job(
        "job_security_tagging",
        "security_tagging",
        UnitExecutor(units).execute,
        produces=PRODUCES,
        consumes=CONSUMES,
        schedule_after=SCHEDULE_AFTER,
        dispatch=DispatchClass.REVIEW_GRAPH,
        target_access=TargetAccess.CHECKOUT,
        always_execute=False,
        propagate_handoff=True,
        input_validators=(_validate_config,),
        schema_identity=SCHEMA,
        units=units,
    )
