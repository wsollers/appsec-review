"""``job_inference_security_review``: the slice 1 visible units of design R1.

Units, in dependency order: ``scope.accept_manifest``, ``scope.assemble_scope``,
``triage.lead_severity`` (audited severity for leads the scanner left unknown; see
``review/lead_triage.py``), ``packages.plan_hunt_campaign`` (the hunting campaign plan; ``review/hunt_plan.py``),
``packages.assemble_lead_packages``, ``packages.assemble_hunt_packages``, ``lead_review.teams``,
``hunt_review.teams``, ``club_verification.verify_propositions``, ``merge.claims``, ``adjudicate.apply_policy``,
``scoring.score_claims``,
``attack_chains.compose_candidates``, ``attack_chains.refute_edges``, ``attack_chains.verify_weakest_links``,
``completeness.audit``, ``publication.publish_claim_ledger``, ``publication.compare_approved_questions``,
``publication.publish_handoff``.
The two lane units depend only on their own package unit, so Dagster runs them in parallel; actual
model concurrency is the run-wide review-team semaphore. Ordinary failures become typed gaps and a
``DEGRADED`` handoff; only :class:`IntegrityError` fails a unit and blocks publication.
"""
from __future__ import annotations

from appsec_review.config.limits import AUTO, CountOrAuto
from appsec_review.config.timeouts import retrieval_limits
from appsec_review.interchange import GapCode, ProducerStatus, bounded_gap_messages, producer_gap

from collections import defaultdict
from dataclasses import dataclass
import json
import math
from pathlib import Path, PurePosixPath
import re
import shutil
import threading
import time
from typing import Any, Callable, Iterable, Mapping, Sequence

from appsec_review.config.inference_review import (
    JOB_ID, InferenceSecurityReviewSettings, semantic_settings_sha256,
)
from appsec_review.graph.contract import ADMISSIBILITY_RULE as GRAPH_FACT_ADMISSIBILITY_RULE, FACT_PREDICATES_RULE
from appsec_review.graph.settings import run_configuration
from appsec_review.guidance import load_persona_covers, load_registry
from appsec_review.guidance.coverage import crosswalk_tags
from appsec_review.guidance.compose import pin_bundle
from appsec_review.guidance.routing import unit_sources
from appsec_review.indexing.store import open_shard
from appsec_review.jobs import verifier_results_view
from appsec_review.jobs.accepted_review import (
    SOURCE_CONTEXT_ARTIFACTS,
    accepted_handoff_binding,
    dedup_artifacts,
)
from appsec_review.jobs.artifacts import (
    ASSEMBLED_REVIEW_PACKAGES,
    ATTACK_CHAINS,
    AUTONOMOUS_FOLLOWUP_LEDGER,
    BOUNDED_CLUB_RECORDS,
    BOUNDED_CLUB_REPORT,
    CLAIM_LEDGER,
    CLUB_ACCOUNTING_AND_METRICS,
    CLUB_BOARD_AND_COVERAGE,
    DOCUMENT_DRIFT_ISSUES,
    DOCUMENT_ISSUE_LEDGER,
    DOCUMENT_NAVIGATION,
    DOCUMENT_VALIDATION_SNAPSHOT,
    INDEPENDENT_CLUB_VERIFICATION,
    INFERENCE_REVIEW_PACKAGES,
    ISSUE_GATE,
    LEAD_TRIAGE,
    OWASP_CONTROL_GAPS,
    OWASP_DOCUMENTS,
    OWASP_WORKBENCH,
    PROGRAM_REACHABILITY_SUMMARY,
    REVIEW_ACCEPTED_SCOPE,
    REVIEW_AUDIT_CONTINUATIONS,
    REVIEW_AUDIT_METADATA,
    REVIEW_CELLS,
    REVIEW_DECISION_AUDIT,
    REVIEW_DECISION_BASES,
    REVIEW_DECISIONS,
    REVIEW_VERIFICATION_COVERAGE,
    SCORES_AND_FINDINGS,
    TAGGING_DOCUMENTS,
    VERIFIER_HANDOFFS,
)
from appsec_review.jobs.job_security_tagging.crosswalk import load_crosswalk
from appsec_review.jobs.job_security_tagging.taxonomy import load_vocabulary
from appsec_review.retrieval.cfg_index import SYNTAX_JOB
from appsec_review.retrieval.core import (
    RetrievalCore, RetrievalGap, RetrievalLimits, resolve_context_manifest, retrieval_caller,
)

_REVIEW_RETRIEVAL_LIMITS = retrieval_limits(None)
from appsec_review.retrieval.observations import SEVERITY_ORDER
from appsec_review.reachability.published import published_stores
from appsec_review.retrieval.workers import open_worker_core
from appsec_review.review import hunt_plan, obligations, ship_block, tool_rules
from appsec_review.review.adjudication import summarize_blue_adjudication
from appsec_review.review.package_view import audit_scanner_blind_leakage
from appsec_review.review.accounting import describe_incomplete
from appsec_review.review.sast_accounting import build_sast_alert_accounting
from appsec_review.review.budget import JobBudget
from appsec_review.review.claim_gate import check_lanes
from appsec_review.review.claims import normalize_cwe
from appsec_review.review.finding_links import AcceptedLinks
from appsec_review.review.identity import sha256_hex
from appsec_review.review.issue_gate import IssueGate, ReachStep, require_configured, store_job, stores_of_target
from appsec_review.review.issue_stream import (
    LANES as ISSUE_LANES, RECORDS_FILE, gate_decisions, merge_records, read_records,
)
from appsec_review.review.lead_families import collect_leads
from appsec_review.review.lead_first_check import (
    VettingStoppedError, first_check_gaps, first_check_states, load_first_check_guidance, run_first_check,
)
from appsec_review.review.lead_first_check_sources import AcceptedLookSources, secret_paths
from appsec_review.review.lead_gate import gate_leads
from appsec_review.storage.shared import PublicationThreadPoolExecutor, SharedArtifacts
from appsec_review.review.lead_triage import (
    assessments_from_document, disabled_document, handoff_summary, load_triage_guidance,
    run_triage,
)
from appsec_review.review.ledger import LedgerWriter, project
from appsec_review.review.models import CellStatus, ChainStatus, ClaimState, IntegrityError, Lane, Predicate
from appsec_review.review.packages import (
    ASSEMBLY_RULE, Assembly, Package, PackageSettings, UnitContext as PackageUnitContext,
    assemble_packages, largest_part, load_unit_context, publish_packages, resolve_package_document,
    resolve_sca_review_lens, verify_package_manifest,
)
from appsec_review.review.packages import (
    GraphContext, admission_reasons, admitted_leads, first_check_first, rank_hunt_candidates, reviewable_leads,
    sorted_collection,
)
from appsec_review.review.reach_judgment_sources import AcceptedFunctionSources
from appsec_review.review.references import load_cwe_reference
from appsec_review.review.result_cache import cache_from_settings
from appsec_review.review.risk_exceptions import (
    RECORD_NAME, TrackerExceptions, job_policy, review_exceptions_record, review_tracker_exceptions,
)
from appsec_review.review.scoring.cwe_impact import ImpactCatalog
from appsec_review.review.scope import AcceptedScope, ScopeGap, accept_manifest
from appsec_review.review.slicing.sources import AcceptedSliceSources
from appsec_review.review.teams import ReviewTeamSemaphore
from appsec_review.review.scoring.evidence_source import AcceptedEvidenceSource
from appsec_review.review.warrants import PredicateWarrant, WARRANT_RULE_VERSION, warrant_from_json
from appsec_review.runtime import Artifact, DispatchClass, Job, TargetAccess, Unit, UnitExecutor
from appsec_review.runtime.artifacts import completed_instances, unit_step_dir
from appsec_review.runtime.capacity import Slots, model_slots
from appsec_review.runtime.oom_guard import in_isolated_worker, limit_malloc_arenas
from appsec_review.runtime.units import UnitContext
from appsec_review.runtime.work_accounting import WorkAccountingError, account, unfinished_gap
from appsec_review.storage import atomic_json, bounded_file_lock, file_sha256
from appsec_review.storage.atomic import atomic_chunks
from appsec_review.storage.rows import document_chunks, read_document

from . import audit, bounded_publication, chain_check, chains, stages
from .file_owners import with_file_owners
from .schemas import SchemaSet, SCHEMA_DIRECTORY
from .teams import (
    WARRANTS_SCHEMA,
    CrossLaneTeamSemaphore,
    OpenTeamSemaphore,
    team_semaphore_for_run,
    PackageWork,
    ReviewContext,
    lane_failure,
    run_lane,
    validated_lead_severity,
)

PRODUCES: tuple[Artifact, ...] = (
    REVIEW_ACCEPTED_SCOPE,
    LEAD_TRIAGE,
    INFERENCE_REVIEW_PACKAGES,
    REVIEW_CELLS,
    CLAIM_LEDGER,
    ATTACK_CHAINS,
    REVIEW_AUDIT_METADATA,
    BOUNDED_CLUB_REPORT,
    BOUNDED_CLUB_RECORDS,
    INDEPENDENT_CLUB_VERIFICATION,
    REVIEW_DECISION_AUDIT,
    REVIEW_DECISIONS,
    REVIEW_VERIFICATION_COVERAGE,
    REVIEW_DECISION_BASES,
    REVIEW_AUDIT_CONTINUATIONS,
    SCORES_AND_FINDINGS,
    ISSUE_GATE,
)

CONSUMES: tuple[Artifact, ...] = dedup_artifacts(
    *SOURCE_CONTEXT_ARTIFACTS,
    ASSEMBLED_REVIEW_PACKAGES,
    DOCUMENT_ISSUE_LEDGER,
    DOCUMENT_DRIFT_ISSUES,
    DOCUMENT_NAVIGATION,
    DOCUMENT_VALIDATION_SNAPSHOT,
    CLUB_BOARD_AND_COVERAGE,
    AUTONOMOUS_FOLLOWUP_LEDGER,
    VERIFIER_HANDOFFS,
    CLUB_ACCOUNTING_AND_METRICS,
    OWASP_WORKBENCH,
    OWASP_DOCUMENTS,
    OWASP_CONTROL_GAPS,
    PROGRAM_REACHABILITY_SUMMARY,
)

SCHEMA = "appsec-review/inference-security-review/1"
TOPOLOGY = {"scope": ("accept_manifest", "assemble_scope"), "triage": ("lead_severity",),
            "packages": ("plan_hunt_campaign", "assemble_lead_packages", "assemble_hunt_packages"),
            "lead_review": ("teams",), "hunt_review": ("teams",),
            "club_verification": ("verify_propositions",),
            "merge": ("claims",),
            "adjudicate": ("apply_policy",), "scoring": ("score_claims",),
            "attack_chains": ("compose_candidates", "refute_edges", "verify_weakest_links"),
            "completeness": ("audit",),
            "publication": ("publish_claim_ledger", "compare_approved_questions", "publish_handoff")}
LEDGER_UNITS = ("lead_review.teams", "hunt_review.teams", "adjudicate.apply_policy", "scoring.score_claims",
                "attack_chains.compose_candidates", "attack_chains.refute_edges",
                "attack_chains.verify_weakest_links", "completeness.audit")
TAXONOMY = Path("data") / "reference" / "taxonomy"
# A tool observation is direct evidence only for the predicates its producing rule names (design R3):
# the lookup is keyed by lead family, producer, native rule identity and result kind, with the
# narrowest default (review/tool_rules.py, ``tool-rule-predicates/2``).
RULE_PREDICATES_VERSION = tool_rules.VERSION
# Ground truth and target-owned agent guidance are never readable: a manifest naming an evaluator
# root fails startup, and target guidance files are removed from every capability's entity scope.
EVALUATOR_ROOTS = ("appsec-multi-vuln-guide",)
TARGET_GUIDANCE = re.compile(
    r"(?i)(^|/)(agents\.md|claude\.md|gemini\.md|\.cursorrules|\.windsurfrules|\.clinerules|"
    r"copilot-instructions\.md)$|(^|/)\.cursor/rules/|(^|/)\.github/instructions/")

InferFactory = Callable[[], Callable[..., Any]]


def _default_infer():
    from appsec_review.inference import infer
    return infer


def _artifact(run_root: Path, path: Path) -> dict[str, Any]:
    return {"path": Path(path).resolve().relative_to(run_root.resolve()).as_posix(), "sha256": file_sha256(path),
            "size_bytes": Path(path).stat().st_size}


def _read(run_root: Path, reference: Mapping[str, Any], *, rows: Sequence[str] = ()) -> Any:
    """A run-owned document. The arrays named in ``rows`` stay on disk and are read row by row."""
    path = (run_root / str(reference["path"])).resolve()
    if run_root.resolve() not in path.parents or not path.is_file() or file_sha256(path) != reference["sha256"]:
        raise IntegrityError(f"run-owned artifact changed after acceptance: {reference['path']}")
    return read_document(path, rows) if rows else json.loads(path.read_text(encoding="utf-8"))


def _write(unit: UnitContext, name: str, document: Any, *, artifact: Artifact | None = None) -> dict[str, Any]:
    path = (unit.job.output_dir(artifact) if artifact is not None else unit.unit_root) / name
    if isinstance(document, Mapping):
        atomic_chunks(path, document_chunks(document))
    else:
        atomic_json(path, document)
    return _artifact(unit.job.run_root, path)


def _mirror_decision_audit_outputs(unit: UnitContext) -> None:
    audit_src = unit.job.attempt_root / "artifacts" / "decision-audit"
    pub_file = audit_src / "publication.json"
    if pub_file.is_file():
        shutil.copyfile(pub_file, unit.job.output_dir(REVIEW_AUDIT_METADATA) / "publication.json")
    manifest_file = audit_src / "manifest.json"
    if manifest_file.is_file():
        shutil.copyfile(manifest_file, unit.job.output_dir(REVIEW_DECISION_AUDIT) / "manifest.json")
    subdir_targets = (
        ("decision", REVIEW_DECISIONS),
        ("verification_coverage", REVIEW_VERIFICATION_COVERAGE),
        ("decision_basis", REVIEW_DECISION_BASES),
        ("continuations", REVIEW_AUDIT_CONTINUATIONS),
    )
    for subdir_name, target_artifact in subdir_targets:
        src_dir = audit_src / subdir_name
        if not src_dir.is_dir():
            continue
        dst_dir = unit.job.output_dir(target_artifact)
        for shard_file in sorted(src_dir.glob("*.jsonl")):
            if shard_file.is_file():
                shutil.copyfile(shard_file, dst_dir / shard_file.name)


def _settings(unit: UnitContext) -> InferenceSecurityReviewSettings:
    settings = unit.job.config.typed_settings
    if not isinstance(settings, InferenceSecurityReviewSettings):
        raise ValueError("job_inference_security_review settings are not typed")
    return settings


def _status(gaps: Sequence[Any]) -> str:
    return "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"


def _check_isolation(scope: AcceptedScope) -> None:
    """Startup validator: no accepted input may name an evaluator root (design rule 4)."""
    manifest = json.loads(scope.manifest_path.read_text(encoding="utf-8"))
    texts = [str(manifest.get("target_root", "")), *(str(shard.get("relative_path", "")) for shard in scope.shards),
             *(item.path for item in scope.source_files)]
    for text in texts:
        parts = {part.lower() for part in PurePosixPath(text.replace("\\", "/")).parts}
        if any(root in parts for root in EVALUATOR_ROOTS):
            raise IntegrityError("accepted inputs name an evaluator root; review inputs must never reach it")


def _scope(unit: UnitContext) -> AcceptedScope:
    manifest_path, manifest_sha = resolve_context_manifest(unit.job)
    scope = accept_manifest(unit.job.run_root, manifest_path=manifest_path,
                            manifest_sha256=manifest_sha, dispositions=_settings(unit).source_dispositions)
    pinned = unit.output("scope.accept_manifest")["manifest_sha256"] if unit.unit_id != "scope.accept_manifest" else None
    if pinned is not None and scope.manifest_sha256 != pinned:
        raise IntegrityError("accepted manifest changed during the review attempt")
    _check_isolation(scope)
    if not completed_instances(unit.job.run_root, TAGGING_DOCUMENTS.job):
        return scope  # The scope already names security tagging as a missing producer.
    return with_file_owners(scope, [item.path for item in unit.job.inputs(TAGGING_DOCUMENTS)])


def _excluded(scope: AcceptedScope) -> set[str]:
    return {item.identity for item in scope.source_files if TARGET_GUIDANCE.search(item.path)
            or any(root in item.path.lower().split("/") for root in EVALUATOR_ROOTS)}


_HUNT_ASSEMBLY_GAP_PRODUCERS = frozenset({
    "lane_b_hunt",
    "hunting_campaign",
    "behavior",
    "behavior_model",
})
_PACKAGE_ASSEMBLY_LOCK_TIMEOUT_SECONDS = 1800


@dataclass(frozen=True, slots=True)
class _SharedPackageAssembly:
    scope: AcceptedScope
    collection: Any
    plan_doc: Mapping[str, Any]
    assembly: Assembly
    manifest_path: Path
    manifest_file_sha256: str
    reference: Any
    cwe_ids: frozenset[str]
    rule_predicates: Mapping[str, list[str]]
    positions: Mapping[str, int]
    entities_by_package: Mapping[str, tuple[str, ...]]
    membership: Mapping[str, set[str]]


def _lane_assembly_gaps(
    lane: Lane,
    assembly_gaps: Sequence[ScopeGap],
    reference: Any,
    accepted_cwe_count: int,
) -> list[str]:
    """Partition assembly gaps across lanes so each gap is recorded once without loss."""
    if lane is Lane.HUNT:
        # First and with the reason, so that the bound on recorded gap messages never cuts a missing model.
        selected = [
            f"{gap.producer}:{gap.scope}: {gap.state}: {gap.reason}"
            for gap in assembly_gaps
            if gap.producer == "behavior_model" and gap.scope == "run"
        ]
        selected.extend(
            f"{gap.producer}:{gap.scope}: {gap.state}"
            for gap in assembly_gaps
            if gap.producer in _HUNT_ASSEMBLY_GAP_PRODUCERS
            and not (gap.producer == "behavior_model" and gap.scope == "run")
        )
        return list(dict.fromkeys(selected))
    # First, so that the bound on recorded gap messages never cuts the count of sites nobody reviewed.
    selected = [
        f"{gap.producer}:{gap.scope}: {gap.state}: {gap.reason}"
        for gap in assembly_gaps
        if gap.producer == "repeated_patterns"
    ]
    selected.extend(
        f"{gap.producer}:{gap.scope}: {gap.state}"
        for gap in assembly_gaps
        if gap.producer not in {*_HUNT_ASSEMBLY_GAP_PRODUCERS, "repeated_patterns"}
    )
    if reference.gap:
        selected.insert(
            0,
            f"cwe_reference: {reference.gap}; claim CWEs validate against the "
            f"{accepted_cwe_count} rule/crosswalk CWE ids only",
        )
    return list(dict.fromkeys(selected))


def _load_published_assembly(manifest_path: Path, *, run_root: Path) -> Assembly:
    """Reload a verified unified package assembly published by a sibling unit subprocess."""
    manifest_doc = verify_package_manifest(manifest_path, run_root=run_root)
    assembly_dir = manifest_path.parent
    unit_contexts_list: list[PackageUnitContext] = []
    uc_by_sha: dict[str, PackageUnitContext] = {}
    for entry in manifest_doc["unit_contexts"]:
        uc_bytes = (assembly_dir / str(entry["path"])).read_bytes()
        uc = PackageUnitContext(
            unit_key=str(entry["unit_key"]),
            document=json.loads(uc_bytes.decode("utf-8")),
            body=uc_bytes,
        )
        unit_contexts_list.append(uc)
        uc_by_sha[str(entry["sha256"])] = uc
    packages_list: list[Package] = []
    for entry in manifest_doc["packages"]:
        pkg_path = assembly_dir / "packages" / f"{entry['package_id']}.json"
        pkg_bytes = pkg_path.read_bytes()
        pkg_doc = json.loads(pkg_bytes.decode("utf-8"))
        uc_sha = entry.get("unit_context_sha256")
        packages_list.append(
            Package(
                package_id=str(entry["package_id"]),
                kind=str(entry["kind"]),
                lane=str(entry["lane"]),
                lead_family=entry.get("lead_family"),
                partition_key=str(entry["partition_key"]),
                lead_ids=tuple(sorted(str(item["observation_id"]) for item in pkg_doc.get("lead_menu", ()))),
                unit_key=entry.get("unit_key"),
                body=pkg_bytes,
                unit_context=uc_by_sha[str(uc_sha)] if uc_sha is not None else None,
            )
        )
    gaps_tuple = tuple(
        ScopeGap(str(item["producer"]), str(item["scope"]), str(item["state"]), str(item["reason"]))
        for item in manifest_doc.get("gaps", ())
    )
    hunt_gaps = {
        str(row["unit_key"]): str(row["hunt_gap"])
        for row in manifest_doc.get("units", ())
        if row.get("hunt_gap") is not None
    }
    hunt_areas = {
        str(row["unit_key"]): str(row["hunt_area"])
        for row in manifest_doc.get("units", ())
        if row.get("hunt_area") is not None
    }
    return Assembly(
        packages=tuple(packages_list),
        manifest=manifest_doc,
        gaps=gaps_tuple,
        unit_contexts=tuple(unit_contexts_list),
        hunt_gaps=dict(sorted(hunt_gaps.items())),
        hunt_areas=dict(sorted(hunt_areas.items())),
    )


def _membership(scope: AcceptedScope, entities: set[str]) -> dict[str, set[str]]:
    """Accepted shards (name/shard@sha256) holding each entity as a row or a relation endpoint."""
    found: dict[str, set[str]] = defaultdict(set)
    ordered = sorted(entities)
    if not ordered:
        return found
    for shard in scope.shards:
        label = f"{shard['name']}/{shard.get('shard_id', 'default')}@{shard['sha256']}"
        with open_shard(scope.run_root, shard) as database:
            for offset in range(0, len(ordered), 400):
                chunk = ordered[offset:offset + 400]
                marks = ",".join("?" for _ in chunk)
                for (identity,) in database.execute(f"SELECT identity FROM entities WHERE identity IN ({marks})", chunk):
                    found[identity].add(label)
                for row in database.execute(f"SELECT source_id, target_id FROM relations WHERE source_id IN ({marks}) "
                                            f"OR target_id IN ({marks})", [*chunk, *chunk]):
                    for identity in row:
                        if identity in entities:
                            found[identity].add(label)
    return found


def _taxonomy(repository_root: Path):
    root = repository_root / TAXONOMY
    vocabulary = load_vocabulary(root / "vocabulary.json", file_sha256(root / "vocabulary.json"))
    crosswalk = load_crosswalk(root / "crosswalk.json", file_sha256(root / "crosswalk.json"), vocabulary)
    return vocabulary, crosswalk


def run_sources(query_sets: Iterable[str]) -> tuple[str, ...]:
    """Hunt-strategy data sources available to every unit of the run.

    Only ``control_evidence`` is run-wide (``owasp_workbench``). Sink facts and the entry-point
    catalog are per unit: :func:`available_sources` adds them from the package's accepted graph
    families. Symbol links unlock no strategy.
    """
    return ("owasp_workbench",) if "control_evidence" in set(query_sets) else ()


def available_sources(query_sets: Iterable[str], graph_families: Iterable[str]) -> tuple[str, ...]:
    """``source_sink_facts`` when the unit's scope has an accepted ``sink_site`` family and
    ``entry_point_catalog`` when it has an accepted ``entry_point`` family, plus the run sources."""
    return unit_sources(run_sources(query_sets), graph_families)


# Rule versions that decide which evidence a cell's citations may satisfy; part of every package's
# reuse basis so a change to graph admissibility invalidates reuse of the cells it affects.
EVIDENCE_RULES = {"rule_predicates": RULE_PREDICATES_VERSION,
                  "admissibility": obligations.ADMISSIBILITY_RULES_VERSION,
                  "predicate_admission": obligations.PREDICATE_ADMISSION_VERSION,
                  "graph_fact_predicates": FACT_PREDICATES_RULE,
                  "graph_fact_admissibility": GRAPH_FACT_ADMISSIBILITY_RULE,
                  "obligation_policy_sha256": obligations.POLICY_SHA256}


def lead_package_rank(document: Mapping[str, Any]) -> tuple[int, str]:
    """Order lead attention by effective severity, then immutable package identity."""
    if not isinstance(document, Mapping):
        raise IntegrityError("lead package document is not a mapping")
    package_id = document.get("package_id")
    if not isinstance(package_id, str) or not package_id:
        raise IntegrityError("lead package missing package_id")
    menu = document.get("lead_menu")
    if not isinstance(menu, (list, tuple)) or not menu:
        raise IntegrityError(f"lead package has empty or invalid lead_menu: {package_id}")
    severities = [validated_lead_severity(entry, package_id) for entry in menu]
    return (min(SEVERITY_ORDER[item] for item in severities), package_id)


def _granted_entities(record: Mapping[str, Any], packages_doc: Mapping[str, Any],
                      unit: Mapping[str, Any] | None) -> tuple[str, ...]:
    """A package's own identities, for a hunt package together with those of the unit context it names."""
    if unit is None:
        return tuple(record["entities"])
    left_out = set(packages_doc["entities_left_out"])
    return tuple(sorted({*record["entities"], *unit["entity_ids"]} - left_out))


def package_entities(run_root: Path, packages_doc: Mapping[str, Any]) -> dict[str, tuple[str, ...]]:
    """The identities every package of a lane document may cite. Each unit context is read once."""
    units: dict[str, Mapping[str, Any]] = {}
    entities = {}
    for record in packages_doc["packages"]:
        reference = record.get("unit_context")
        if reference is not None and reference["sha256"] not in units:
            assembly_dir = (Path(run_root) / record["path"]).parent.parent
            units[reference["sha256"]] = load_unit_context(assembly_dir, reference)
        entities[record["package_id"]] = _granted_entities(
            record, packages_doc, units[reference["sha256"]] if reference is not None else None)
    return entities


def package_works(run_root: Path, packages_doc: Mapping[str, Any]) -> list[PackageWork]:
    """The lane's verified packages as team work items."""
    works = []
    units: dict[str, dict[str, Any]] = {}
    for record in packages_doc["packages"]:
        path = Path(run_root) / record["path"]
        if not path.is_file() or file_sha256(path) != record["sha256"]:
            raise IntegrityError(f"review package changed after assembly: {record['package_id']}")
        # A hunt body references its unit context; the work item carries the verified, merged document.
        document = resolve_package_document(path, unit_contexts=units)
        reference = record.get("unit_context")
        works.append(PackageWork(record["package_id"], Lane(record["lane"]), record["sha256"],
                                 document, tuple(record["rank"]), record["basis"],
                                 _granted_entities(record, packages_doc,
                                                   units[reference["sha256"]] if reference is not None else None),
                                 record["unit_key"]))
    return works


def review_index_names(indexes: Iterable[Mapping[str, Any]]) -> tuple[str, ...]:
    """Accepted index names a cell may query; ``binary`` only when a shard holds a configured binary.

    A coverage-only ``binary`` shard (no binary configured) grants nothing and attaches no procedure.
    """
    names = set()
    for shard in indexes:
        name = str(shard["name"])
        if name != "binary" or (shard.get("producer") or {}).get("binary_id"):
            names.add(name)
    return tuple(sorted(names))


def review_context(*, run_root: Path, run_id: str, attempt_root: Path, repository_root: Path,
                   settings: InferenceSecurityReviewSettings, infer: Callable[..., Any], manifest_sha256: str,
                   packages_doc: Mapping[str, Any], scope_out: Mapping[str, Any],
                   manifest_path: Path | None = None,
                   semaphore: ReviewTeamSemaphore | None = None,
                   lane_events: Mapping[Lane, threading.Event] | None = None,
                   lookup_workers: Mapping[str, Any] | None = None,
                   limits: RetrievalLimits | None = None,
                   issue_gate: IssueGate | None = None) -> ReviewContext:
    """Everything a lane needs: pinned retrieval core, guidance inputs, budget, semaphore, policy.

    ``lookup_workers``: ``workers_allowed``, ``on_lookup`` and ``stopping`` for ``open_worker_core``.
    """
    root = Path(repository_root)
    vocabulary, crosswalk = _taxonomy(root)
    registry = load_registry(root)
    core = open_worker_core(Path(run_root), manifest_sha256=manifest_sha256, manifest_path=manifest_path,
                            limits=limits or _REVIEW_RETRIEVAL_LIMITS, **(lookup_workers or {}))
    index_names = review_index_names(core.manifest["indexes"])
    query_sets = set(_read(Path(run_root), scope_out["artifact"])["query_sets"])
    resolved_semaphore = (
        semaphore
        if semaphore is not None
        else team_semaphore_for_run(
            Path(run_root),
            settings.teams.review_teams,
            attempt_root=Path(attempt_root),
            lane_events=lane_events,
        )
    )
    ctx = ReviewContext(
        run_root=Path(run_root), run_id=run_id, repository_root=root, settings=settings, core=core, infer=infer,
        attempt_id=Path(attempt_root).name,
        attempt_root=Path(attempt_root),
        result_cache=cache_from_settings(settings.result_cache, sha256_hex({"run_id": run_id, "attempt_id": Path(attempt_root).name})),
        receipts_root=Path(attempt_root) / "cells",
        budget=JobBudget(Path(attempt_root) / "budget", settings.budgets, _new_timing_mode="active_v2"),
        semaphore=resolved_semaphore,
        vocabulary=vocabulary, crosswalk=crosswalk, covers=load_persona_covers(root, registry),
        role_tools={name: tuple(value.get("tools", ())) for name, value in registry["roles"].items()},
        schemas=SchemaSet(root / SCHEMA_DIRECTORY),
        accepted_cwe_ids=frozenset(packages_doc["accepted_cwe_ids"]),
        rule_predicates={key: tuple(Predicate(item) for item in values)
                         for key, values in packages_doc["rule_predicates"].items()},
        source_languages=dict(scope_out["source_languages"]),
        build_unit_languages={key: tuple(value) for key, value in scope_out["build_unit_languages"].items()},
        index_names=index_names,
        available_sources=run_sources(query_sets),
        max_page_size=settings.packages.max_page_size, max_depth=settings.packages.max_depth,
        issue_gate=issue_gate)
    if index_names:
        try:
            ctx._population(index_names)
        except RetrievalGap:
            pass
    return ctx


class PackageAssemblyError(RuntimeError):
    """The reviews have no reliable packages to read, so the job ends before it pays for them."""


def _required(handler: Callable[[UnitContext], Mapping[str, Any]]) -> Callable[[UnitContext], Mapping[str, Any]]:
    """Fail the job when this unit's retry fails too; a degraded receipt would let the reviews run on an empty lane."""
    def fail(unit: UnitContext, *, reason: str = "", gap_record: Mapping[str, Any] | None = None) -> Mapping[str, Any]:
        del gap_record
        raise PackageAssemblyError(f"{unit.unit_id} failed twice and the reviews need it: {reason}")

    handler.salvage_degraded = fail  # type: ignore[attr-defined]
    return handler


def build_job(*, infer: Callable[..., Any] | None = None, repository_root: Path | None = None,
              lead_slots: Slots = model_slots, slots: Slots = model_slots) -> Job:
    """Build the job; ``infer`` and ``repository_root`` are injectable for acceptance tests.

    ``slots(live, waiting)`` says how many batches of the hunt planner or of the attack-chain stages may run at the
    moment, ``lead_slots`` the same for the first check and the second look.
    """

    def repo(unit: UnitContext) -> Path:
        return Path(repository_root or unit.job.repository_root).resolve()

    def job_data(unit: UnitContext) -> Path:
        return unit.job.attempt_root

    club_preverify_lock = threading.Lock()
    club_preverify_futures: dict[Path, tuple[PublicationThreadPoolExecutor, Any]] = {}
    cross_lane_sem_lock = threading.Lock()
    cross_lane_semaphores: dict[Path, CrossLaneTeamSemaphore] = {}

    def _attempt_cross_lane_semaphore(
        run_root: Path, attempt_root: Path, review_teams: CountOrAuto
    ) -> CrossLaneTeamSemaphore:
        attempt_key = Path(attempt_root).resolve()
        with cross_lane_sem_lock:
            sem = cross_lane_semaphores.get(attempt_key)
            matches = (isinstance(sem, OpenTeamSemaphore) if review_teams == AUTO
                       else sem is not None and sem.base_slots == review_teams)
            if not matches:
                sem = team_semaphore_for_run(
                    Path(run_root), review_teams, attempt_root=Path(attempt_root)
                )
                cross_lane_semaphores[attempt_key] = sem
            return sem

    def _cleanup_cross_lane_semaphore(attempt_root: Path) -> None:
        with cross_lane_sem_lock:
            cross_lane_semaphores.pop(Path(attempt_root).resolve(), None)

    issue_gates_lock = threading.Lock()
    issue_gates: dict[Path, IssueGate] = {}

    def _attempt_issue_gate(unit: UnitContext) -> IssueGate | None:
        """The gate every issue passes before vetting. One per attempt: the leads, both lanes and the club share it.
        ``None`` when the run's ``[vetting]`` table filters nothing. Without the table, or when reachability can't be
        decided, the job stops here: every step that pays for something asks for the gate first."""
        vetting = unit.job.config.vetting
        require_configured(vetting)
        if not vetting.filters:
            return None
        attempt_key = Path(unit.job.attempt_root).resolve()
        with issue_gates_lock:
            if attempt_key not in issue_gates:
                issue_gates[attempt_key] = _open_issue_gate(unit, vetting)
            gate = issue_gates[attempt_key]
        gate.require_reachability()
        return gate

    def _open_issue_gate(unit: UnitContext, vetting: Any) -> IssueGate:
        settings, scope = _settings(unit), _scope(unit)
        if settings.rounds.max_rounds != 1:
            raise IntegrityError("rounds.max_rounds must be 1 while [vetting] filters issues: only the streaming review "
                                 "rates claims before it vets them")
        stores = published_stores(unit.job.run_root, unit.job.metadata_root)
        stores = stores_of_target(stores, (item.path for item in scope.source_files))

        step = ReachStep(
            settings=settings, infer=infer or _default_infer(), repository_root=repo(unit),
            schemas=SchemaSet(repo(unit) / SCHEMA_DIRECTORY), shared=SharedArtifacts.for_job(unit.job), slots=slots,
            cache=Path(unit.job.attempt_root) / "issue-gate" / "sweeps", open_sources=_open_function_sources(unit, scope),
            pin=lambda guidance: pin_bundle(unit.job.run_root, guidance.bundle, files={"prompt.md": guidance.text}),
            calls_settle=not stores.gaps, not_reachable_is_proof=vetting.not_reachable_is_proof,
            allow_files_not_built=vetting.allow_files_not_built)
        parsed = bool(scope.select(lambda shard: shard.get("producer", {}).get("job") == SYNTAX_JOB))
        configured = run_configuration(unit.job.run_root, unit.job.resolved_config_sha256) if stores.gaps else None
        return IssueGate(unit.job.attempt_root, vetting=vetting, stores=stores, judge=step, parsed=parsed,
                         record=unit.job.events.write, close=step.close, store_job=store_job(configured))

    def _open_function_sources(
            unit: UnitContext, scope: AcceptedScope) -> Callable[[], tuple[AcceptedFunctionSources, Callable[[], None]]]:
        settings = _settings(unit)

        def open_sources():
            core = open_worker_core(unit.job.run_root, manifest_sha256=scope.manifest_sha256,
                                    manifest_path=scope.manifest_path, limits=retrieval_limits(unit.job))
            return _function_sources(core, collect_leads(scope, filters=settings.lead_filters)), core.close

        return open_sources

    def _function_sources(core: RetrievalCore, collection) -> AcceptedFunctionSources:
        return AcceptedFunctionSources(core, job_id=JOB_ID, secret_paths=secret_paths(
            (*collection.leads, *(item.lead for item in collection.excluded))))

    def _cleanup_issue_gate(attempt_root: Path) -> None:
        with issue_gates_lock:
            gate = issue_gates.pop(Path(attempt_root).resolve(), None)
        if gate is not None:
            gate.close()

    def _cleanup_club_preverify(attempt_root: Path) -> None:
        with club_preverify_lock:
            entry = club_preverify_futures.pop(Path(attempt_root).resolve(), None)
        if entry is not None:
            bg_pool, bg_fut = entry
            bg_fut.cancel()
            bg_pool.shutdown(wait=True, cancel_futures=True)

    # scope --------------------------------------------------------------------------------------
    def accept(unit: UnitContext) -> Mapping[str, Any]:
        scope = _scope(unit)
        register = _settings(unit).bounded_club
        if register is not None and register.target_snapshot != scope.target_snapshot:
            raise IntegrityError("bounded club approval belongs to a different target snapshot")
        # Asked for here and not only where it is used: the leads and the club's propositions are paid for side by side.
        issue_gate = _attempt_issue_gate(unit)
        document = {"schema": "appsec-review/inference-review-accepted-scope/1", "run_id": scope.run_id,
                    "manifest_sha256": scope.manifest_sha256, "target_snapshot": scope.target_snapshot,
                    "manifest_path": scope.manifest_path.relative_to(unit.job.run_root.resolve()).as_posix(),
                    "shards": [{"name": str(shard["name"]), "shard_id": str(shard.get("shard_id", "default")),
                                "sha256": str(shard["sha256"])} for shard in scope.shards]}
        unit.job.events.write("INFERENCE_REVIEW_SCOPE_ACCEPTED", manifest_sha256=scope.manifest_sha256,
                              shard_count=len(scope.shards))
        out = {"artifact": _write(unit, "accepted-scope.json", document, artifact=REVIEW_ACCEPTED_SCOPE),
               "manifest_path": document["manifest_path"], "manifest_sha256": scope.manifest_sha256,
               "shard_count": len(scope.shards), "gaps": [], "terminal_status": "SUCCEEDED"}
        if (
            not unit.job.orchestration.get("node")
            and accepted_handoff_binding(unit.job.run_root, "job_independent_review_club") is not None
        ):
            from . import independent_club_bridge

            attempt_key = Path(unit.job.attempt_root).resolve()
            club_unit_root = unit_step_dir(unit.job.attempt_root, "club_verification.verify_propositions")
            club_unit_root.mkdir(parents=True, exist_ok=True)
            bg_unit = UnitContext(
                job=unit.job,
                unit_id="club_verification.verify_propositions",
                step_id="club_verification",
                task_id="verify_propositions",
                unit_root=club_unit_root,
                outputs=unit.outputs,
            )
            bg_settings = _settings(unit)
            bg_repo = repo(unit)
            bg_schemas = SchemaSet(bg_repo / SCHEMA_DIRECTORY)
            bg_infer = infer or _default_infer()
            bg_pool = PublicationThreadPoolExecutor(max_workers=1, thread_name_prefix="club-bridge-bg")
            bg_fut = bg_pool.submit(
                independent_club_bridge.preverify_independent_club_propositions,
                unit=bg_unit,
                scope=scope,
                settings=bg_settings,
                repository_root=bg_repo,
                infer=bg_infer,
                schemas=bg_schemas,
                issue_gate=issue_gate,
                open_sources=_open_function_sources(unit, scope),
            )
            with club_preverify_lock:
                prior = club_preverify_futures.pop(attempt_key, None)
                club_preverify_futures[attempt_key] = (bg_pool, bg_fut)
            if prior is not None:
                prior[1].cancel()
                prior[0].shutdown(wait=True, cancel_futures=True)
        return out

    def assemble_scope(unit: UnitContext) -> Mapping[str, Any]:
        scope = _scope(unit)
        evidence_map = scope.evidence_map()
        gaps = [f"{gap.producer}:{gap.scope}: {gap.state}" for gap in scope.gaps]
        return {"artifact": _write(unit, "evidence-map.json", evidence_map, artifact=REVIEW_ACCEPTED_SCOPE),
                "evidence_map_sha256": sha256_hex(evidence_map),
                "components": sorted(item.identity for item in scope.components),
                "source_languages": {item.identity: item.language for item in scope.source_files if item.language},
                "build_unit_languages": {item.build_unit_id: list(item.languages) for item in scope.build_units},
                "scope_gaps": [gap.record() for gap in scope.gaps], "gaps": bounded_gap_messages(gaps, 200),
                "terminal_status": _status(gaps)}

    # triage -------------------------------------------------------------------------------------
    def triage_leads(unit: UnitContext) -> Mapping[str, Any]:
        """Audited severity for leads the scanner left unknown (``review/lead_triage.py``), then the first check and
        rating of every lead before it can get a package (``review/lead_first_check.py``). A lead rated severe enough
        also has to pass reachability (``review/lead_gate.py``). The configuration refuses to switch the first check off
        while ``[vetting]`` filters anything. For the leads that ``check_admitted`` names the answers decide although
        admission would take them.

        An undecided lead stays unknown, a lead without an answer is recorded as such and held as not scored, each with a
        named gap. Before anything is asked, the job stops when the configuration has no ``[vetting]`` table
        (``VettingNotConfiguredError``) or when reachability can't be decided (``ReachabilityMissingError``). Before the
        reviews are paid for, it stops when no model can be reached (``LeadCheckOutageError``) or when too many answers
        can't be used (``UnusableAnswersError``). ``lead_slots`` says how many reads and model calls either part may have
        in flight.
        """
        settings, gate = _settings(unit), _attempt_issue_gate(unit)
        gaps = list(gate.limits) if gate is not None else []

        if not settings.triage.enabled and not settings.first_check.enabled:
            document = disabled_document(settings.triage)
            return {"artifact": _write(unit, "lead-triage.json", document, artifact=LEAD_TRIAGE), "enabled": False,
                    "counts": document["counts"], "gaps": gaps, "terminal_status": _status(gaps)}
        scope = _scope(unit)
        collection = collect_leads(scope, filters=settings.lead_filters, exceptions=job_policy(unit))
        turn = {
            "infer": infer or _default_infer(), "reference": load_cwe_reference(unit.job.run_root),
            "schemas": SchemaSet(repo(unit) / SCHEMA_DIRECTORY), "shared": SharedArtifacts.for_job(unit.job),
            "slots": lead_slots, "max_attempts": settings.retry.max_attempts,
            "backoff_seconds": settings.retry.backoff_seconds,
            "retry_on_timeout": settings.retry.retry_on_timeout,
            "retry_on_provider_error": settings.retry.retry_on_provider_error}
        core = open_worker_core(unit.job.run_root,
                                manifest_sha256=unit.output("scope.accept_manifest")["manifest_sha256"],
                                manifest_path=unit.job.run_root / unit.output("scope.accept_manifest")["manifest_path"],
                                limits=retrieval_limits(unit.job))
        document: dict[str, Any] = disabled_document(settings.triage)
        try:
            def read_excerpt(lead):
                with retrieval_caller(job_id=JOB_ID, caller_kind="lead_triage", if_unset=True):
                    located, reason = core.read_source_lines(identity=lead.observation_id)
                return (located["lines"] if located is not None else None), reason

            if settings.triage.enabled:
                guidance = load_triage_guidance(repo(unit))
                pin_bundle(unit.job.run_root, guidance.bundle, files={"prompt.md": guidance.text})
                document = dict(run_triage(
                    collection.leads, settings=settings.triage,
                    profile=settings.models[settings.triage.model_profile], read_excerpt=read_excerpt,
                    guidance=guidance, cache_dir=job_data(unit) / "triage-cache", **turn).document)
                counts = document["counts"]
                unit.job.events.write("INFERENCE_REVIEW_LEADS_TRIAGED", **{
                    key: value for key, value in counts.items() if isinstance(value, int)})
                if counts["unresolved"]:
                    gaps.append(f"lead_triage: {counts['unresolved']} of {counts['unknown_leads']} unknown-severity "
                                "leads stay unknown")
            if settings.first_check.enabled:
                checked = first_check(unit, collection, document, core, turn)
                document["first_check"] = checked.document
                if gate is not None:
                    gate_leads(gate, collection.leads, checked.document, facts=_function_sources(core, collection).facts)
                gaps.extend(first_check_gaps(checked.document))
                unit.job.events.write(
                    "INFERENCE_REVIEW_LEADS_FIRST_CHECKED", **checked.document["counts"],
                    critical_types_set_aside=checked.document["critical_types_set_aside"])
        finally:
            core.close()
        document.update(run_id=unit.job.run_id, manifest_sha256=unit.output("scope.accept_manifest")["manifest_sha256"])
        artifact = _write(unit, "lead-triage.json", document, artifact=LEAD_TRIAGE)
        return {"artifact": artifact, "enabled": settings.triage.enabled, "counts": document["counts"],
                **({"first_check": document["first_check"]["counts"]} if "first_check" in document else {}),
                "gaps": gaps, "terminal_status": _status(gaps)}

    def first_check(unit: UnitContext, collection, document: Mapping[str, Any], core: RetrievalCore,
                    turn: Mapping[str, Any]):
        """The first check over all leads, with what the package step's own admission makes of them. The leads that
        ``check_admitted`` wants checked before their review are named apart: their answers decide for them."""
        settings = _settings(unit)
        if document["enabled"]:         # an assessed severity can move a lead into or out of a repeated pattern
            collection = collect_leads(_scope(unit), assessments_from_document(document),
                                       filters=settings.lead_filters, exceptions=job_policy(unit))
        policy = PackageSettings.from_review_settings(settings)
        admitted: dict[str, list[str]] = {}
        would_admit: dict[str, list[str]] = {}
        for lead in admitted_leads(collection, policy):
            check = first_check_first(lead, policy, settings.first_check.check_admitted)
            (would_admit if check else admitted)[lead.observation_id] = admission_reasons(lead, policy)
        guidance = load_first_check_guidance(repo(unit))
        pin_bundle(unit.job.run_root, guidance.bundle, files={"prompt.md": guidance.text})
        sources = AcceptedLookSources(
            core, settings=settings.first_check, job_id=JOB_ID,
            secret_paths=secret_paths((*collection.leads, *(item.lead for item in collection.excluded))))
        return run_first_check(reviewable_leads(collection), admitted, would_admit=would_admit,
                               settings=settings.first_check,
                               profile=settings.models[settings.first_check.model_profile], sources=sources,
                               guidance=guidance, vetting=unit.job.config.vetting,
                               on_estimate=lambda estimate: unit.job.events.write(
                                   "INFERENCE_REVIEW_FIRST_CHECK_ESTIMATED", **estimate), **turn)

    def triaged_collection(unit: UnitContext, scope: AcceptedScope):
        """The lead collection with the triage step's assessed severities (the scanner's own when triage is off) and
        first-check outcomes; admission reads both."""
        document = _read(unit.job.run_root, unit.output("triage.lead_severity")["artifact"])
        return collect_leads(scope, assessments_from_document(document) if document.get("enabled") else None,
                             filters=_settings(unit).lead_filters, first_check=first_check_states(document),
                             exceptions=job_policy(unit))

    # hunting campaign plan ----------------------------------------------------------------------
    def plan_hunt_campaign(unit: UnitContext) -> Mapping[str, Any]:
        """The hunting campaign plan (``review/hunt_plan.py``; review protocol v3 section 4, T-5030).

        Bounded, tool-free planner turns over the attack-surface briefs the application builds from accepted
        data, as many as it takes to show the whole surface; the validated, merged plan orders the hunts. A model
        problem, an empty plan or a plan that fails validation twice falls back to the rank with the named gap
        ``hunt_plan_unavailable:<code>`` (for one of several briefs: ``hunt_plan_incomplete``); it never fails the
        run and never leaves a unit out.
        """
        settings = _settings(unit)
        if not settings.hunting.enabled:
            document = hunt_plan.disabled_document(settings.hunting)
            return {"artifact": _write(unit, "hunt-plan.json", document, artifact=INFERENCE_REVIEW_PACKAGES),
                    "enabled": False,
                    "status": document["status"], "plan_id": None, "summary": document["summary"],
                    "gaps": [], "terminal_status": "SUCCEEDED"}
        scope = _scope(unit)
        core = open_worker_core(unit.job.run_root,
                                manifest_sha256=unit.output("scope.accept_manifest")["manifest_sha256"],
                                manifest_path=unit.job.run_root / unit.output("scope.accept_manifest")["manifest_path"],
                                limits=retrieval_limits(unit.job))
        try:
            collection = sorted_collection(triaged_collection(unit, scope))
            package_settings = PackageSettings.from_review_settings(settings)
            blind_hunt = bool(settings.lanes.hunt_scanner_blind)
            with retrieval_caller(job_id=JOB_ID, caller_kind="hunt_planning", if_unset=True):
                candidates = rank_hunt_candidates(
                    scope, package_settings, None if blind_hunt else collection, behavior_core=core
                )
                admitted = (
                    set()
                    if blind_hunt
                    else {lead.observation_id for lead in admitted_leads(collection, package_settings)}
                )
                inputs = hunt_plan.gather_inputs(
                    scope,
                    None if blind_hunt else collection,
                    candidates.ranked,
                    GraphContext(scope),
                    admitted_ids=admitted,
                    rank_weights=package_settings.rank_weights,
                    scanner_blind=blind_hunt,
                )
        finally:
            core.close()
        briefs = hunt_plan.build_briefs(inputs, settings.hunting.brief_bounds, agents=settings.hunting.agents,
                                        max_areas=settings.hunting.max_areas,
                                        hunt_max_units=settings.lanes.hunt_max_units)
        brief_artifacts = [
            _write(unit, "hunt-brief.json" if number == 1 else f"hunt-brief-{number:03d}.json", dict(brief.document),
                   artifact=INFERENCE_REVIEW_PACKAGES)
            for number, brief in enumerate(briefs, 1)]
        brief_artifact = brief_artifacts[0]
        guidance = hunt_plan.load_planner_guidance(repo(unit))
        pin_bundle(unit.job.run_root, guidance.bundle, files={"prompt.md": guidance.text})
        outcome = hunt_plan.run_planner_batches(
            briefs, settings=settings.hunting, slots=slots,
            profile=settings.models[settings.hunting.planner_profile],
            infer=infer or _default_infer(), guidance=guidance, schemas=SchemaSet(repo(unit) / SCHEMA_DIRECTORY),
            cell_id=f"hunt-planner-{unit.job.run_id}",
            max_attempts=settings.retry.max_attempts)
        document = {**outcome.document, "run_id": unit.job.run_id, "manifest_sha256": scope.manifest_sha256,
                    "brief_artifact": brief_artifact, "brief_artifacts": brief_artifacts}
        gaps = [document["gap"]] if document["gap"] else []
        unit.job.events.write("INFERENCE_REVIEW_HUNT_PLANNED", status=document["status"],
                              model_calls=outcome.model_calls, gap=document["gap"], **document["summary"])
        return {"artifact": _write(unit, "hunt-plan.json", document, artifact=INFERENCE_REVIEW_PACKAGES),
                "enabled": True,
                "status": document["status"], "plan_id": document["plan_id"], "summary": document["summary"],
                "brief_artifact": brief_artifact, "gaps": gaps, "terminal_status": _status(gaps)}

    # packages -----------------------------------------------------------------------------------
    assembly_lock = threading.Lock()
    assembly_cache: dict[tuple[str, ...], _SharedPackageAssembly] = {}

    def _materialize_shared_assembly(
        unit: UnitContext,
        *,
        scope: AcceptedScope,
        base_reference: Any,
        plan_doc: Mapping[str, Any],
        assembly: Assembly,
        manifest_path: Path,
        manifest_sha: str,
        collection: Any,
    ) -> _SharedPackageAssembly:
        excluded = _excluded(scope)
        # The grant is the resolved package's identities: a hunt body's own plus its unit context's (T-5000).
        entities_by_package = {
            package.package_id: tuple(sorted(set(package.resolved()["retrieval"]["entity_ids"]) - excluded))
            for package in assembly.packages
        }
        membership = _membership(
            scope, {item for values in entities_by_package.values() for item in values}
        )
        positions = {unit_row["unit_key"]: unit_row["position"] for unit_row in assembly.manifest["units"]}
        leads = [lead for package in assembly.packages for lead in package.document()["lead_menu"]]
        # The leads a hunt package lists without a menu entry can be cited as well.
        citable = [*leads, *(lead for context in assembly.unit_contexts
                             for lead in context.document.get("scanner_leads", ()))]
        fallback = {normalize_cwe(cwe) for lead in citable for cwe in lead.get("rule_cwe", ())}
        if any(lead.get("lead_family") == "dependency_advisory" for lead in citable):
            fallback.add("CWE-1395")
        _vocabulary, crosswalk = _taxonomy(repo(unit))
        fallback |= {
            normalize_cwe(tag.split(":", 1)[1])
            for tag in crosswalk_tags(crosswalk)
            if tag.startswith("cwe:")
        }
        reference = base_reference.with_fallback(frozenset(item for item in fallback if item))
        cwe_ids = frozenset(item for item in reference.accepted_ids if item)
        rule_predicates = {
            lead["observation_id"]: [item.value for item in tool_rules.lead_predicates(lead)]
            for lead in sorted(leads, key=lambda item: item["observation_id"])
        }
        return _SharedPackageAssembly(
            scope=scope,
            collection=collection,
            plan_doc=plan_doc,
            assembly=assembly,
            manifest_path=manifest_path,
            manifest_file_sha256=manifest_sha,
            reference=reference,
            cwe_ids=cwe_ids,
            rule_predicates=rule_predicates,
            positions=positions,
            entities_by_package=entities_by_package,
            membership=membership,
        )

    def shared_package_assembly(unit: UnitContext) -> _SharedPackageAssembly:
        # Both lanes need the same set and run in separate processes. The first one builds it; the other waits here and
        # then finds the stamp. The kernel drops the lock when the builder dies, and the waiting lane builds the set.
        with bounded_file_lock(job_data(unit) / "package-assembly" / "build.lock", math.inf):
            return build_or_load_package_assembly(unit)

    def build_or_load_package_assembly(unit: UnitContext) -> _SharedPackageAssembly:
        settings = _settings(unit)
        accept_out = unit.output("scope.accept_manifest")
        triage_ref = unit.output("triage.lead_severity")["artifact"]
        plan_ref = unit.output("packages.plan_hunt_campaign")["artifact"]
        _, live_manifest_sha = resolve_context_manifest(unit.job)
        if live_manifest_sha != accept_out["manifest_sha256"]:
            raise IntegrityError("accepted manifest changed during the review attempt")
        _read(unit.job.run_root, triage_ref)
        plan_doc = _read(unit.job.run_root, plan_ref)
        out_dir = unit.job.output_dir(INFERENCE_REVIEW_PACKAGES) / "assembly"
        cache_key = (
            str(out_dir.resolve()),
            str(accept_out["manifest_sha256"]),
            str(accept_out["manifest_path"]),
            str(triage_ref["sha256"]),
            str(plan_ref["sha256"]),
            semantic_settings_sha256(settings),
        )
        def _try_load_stamped_assembly(stamp_file: Path) -> tuple[Assembly, Path, str] | None:
            if not stamp_file.is_file():
                return None
            try:
                stamp = json.loads(stamp_file.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return None
            rel_manifest = stamp.get("manifest_path") if isinstance(stamp, Mapping) else None
            if (
                not isinstance(stamp, Mapping)
                or stamp.get("cache_key") != list(cache_key)
                or not isinstance(rel_manifest, str)
            ):
                return None
            candidate = (unit.job.run_root / rel_manifest).resolve()
            if unit.job.run_root.resolve() not in candidate.parents or not candidate.is_file():
                return None
            candidate_sha = file_sha256(candidate)
            if candidate_sha != stamp.get("manifest_sha256"):
                return None
            loaded = _load_published_assembly(candidate, run_root=unit.job.run_root)
            return loaded, candidate, candidate_sha

        with assembly_lock:
            cached = assembly_cache.get(cache_key)
            if cached is not None:
                if (
                    not cached.manifest_path.is_file()
                    or file_sha256(cached.manifest_path) != cached.manifest_file_sha256
                ):
                    raise IntegrityError("published package manifest changed after assembly")
                return cached

        coord_dir = job_data(unit) / "package-assembly"
        lock_path = coord_dir / "assembly.lock"
        stamp_path = coord_dir / "stamp.json"

        with bounded_file_lock(lock_path, _PACKAGE_ASSEMBLY_LOCK_TIMEOUT_SECONDS):
            stamped = _try_load_stamped_assembly(stamp_path)

        scope = _scope(unit)
        base_reference = load_cwe_reference(unit.job.run_root)
        collection: Any = None

        if stamped is not None:
            assembly, manifest_path, manifest_sha = stamped
        else:
            # build.lock is held here (one build for both lanes); assembly.lock guards only the stamp and the disk commit.
            core = open_worker_core(
                unit.job.run_root,
                manifest_sha256=accept_out["manifest_sha256"],
                manifest_path=unit.job.run_root / accept_out["manifest_path"],
                limits=retrieval_limits(unit.job),
            )
            try:
                collection = triaged_collection(unit, scope)
                with retrieval_caller(job_id=JOB_ID, caller_kind="package_assembly", if_unset=True):
                    computed_assembly = assemble_packages(
                        scope,
                        PackageSettings.from_review_settings(settings),
                        collection=collection,
                        cwe_reference=base_reference,
                        slice_sources=AcceptedSliceSources(scope, core=core),
                        behavior_core=core,
                        hunt_selection=hunt_plan.selection_from_document(plan_doc),
                        document_navigation=True,
                    )
            finally:
                core.close()

            with bounded_file_lock(lock_path, _PACKAGE_ASSEMBLY_LOCK_TIMEOUT_SECONDS):
                stamped_after = _try_load_stamped_assembly(stamp_path)
                if stamped_after is not None:
                    assembly, manifest_path, manifest_sha = stamped_after
                else:
                    manifest_path = publish_packages(
                        computed_assembly,
                        out_dir,
                        run_root=unit.job.run_root,
                    )
                    manifest_sha = file_sha256(manifest_path)
                    atomic_json(
                        stamp_path,
                        {
                            "cache_key": list(cache_key),
                            "manifest_path": manifest_path.resolve()
                            .relative_to(unit.job.run_root.resolve())
                            .as_posix(),
                            "manifest_sha256": manifest_sha,
                        },
                    )
                    assembly = computed_assembly

        shared = _materialize_shared_assembly(
            unit,
            scope=scope,
            base_reference=base_reference,
            plan_doc=plan_doc,
            assembly=assembly,
            manifest_path=manifest_path,
            manifest_sha=manifest_sha,
            collection=collection,
        )
        with assembly_lock:
            existing = assembly_cache.get(cache_key)
            if existing is not None:
                if (
                    not existing.manifest_path.is_file()
                    or file_sha256(existing.manifest_path) != existing.manifest_file_sha256
                ):
                    raise IntegrityError("published package manifest changed after assembly")
                return existing
            if len(assembly_cache) >= 2:
                assembly_cache.clear()
            assembly_cache[cache_key] = shared
            return shared

    def assemble(lane: Lane) -> Callable[[UnitContext], Mapping[str, Any]]:
        def handler(unit: UnitContext) -> Mapping[str, Any]:
            settings = _settings(unit)
            shared = shared_package_assembly(unit)
            assembly = shared.assembly
            manifest_path = shared.manifest_path
            mine = [package for package in assembly.packages if package.lane == lane.value]
            evidence_rules = (
                {**EVIDENCE_RULES, "warrant_rule": WARRANT_RULE_VERSION}
                if settings.warrant_policy.enabled
                else EVIDENCE_RULES
            )
            records = []
            left_out = _excluded(shared.scope)
            per_pkg_gaps: list[str] = []
            malformed: dict[str, str] = {}
            max_bytes = settings.packages.max_package_bytes
            too_big = [package for package in mine if len(package.body) > max_bytes]
            for package in too_big:
                part, part_bytes = largest_part(package.body)
                unit.job.events.write("INFERENCE_REVIEW_PACKAGE_ABOVE_MAX_BYTES", lane=lane.value,
                                      package_id=package.package_id, partition_key=package.partition_key,
                                      bytes=len(package.body), max_package_bytes=max_bytes,
                                      largest_part=part, largest_part_bytes=part_bytes)
            for package in mine:
                try:
                    document = package.document()
                    if lane is Lane.LEAD:
                        # lane A order uses the effective severity (reported if known, else assessed by triage)
                        rank = lead_package_rank(document)
                    else:
                        base_unit_key = str(package.unit_key or "").split("@area:", 1)[0]
                        pos = shared.positions.get(package.unit_key)
                        if pos is None:
                            pos = shared.positions.get(base_unit_key)
                        if pos is None:
                            pos = len(shared.positions)
                            per_pkg_gaps.append(
                                f"{lane.value}: fallback rank for unmapped unit_key {package.unit_key}"
                            )
                        # A unit about files becomes many packages, those with the most severe leads first. Its later
                        # ones follow after every unit's first, so a ceiling leaves out the lowest risk.
                        scope = document["scope"]
                        part = int(str(scope["partition_key"]).rpartition("#")[2] or 0)
                        round_index = 0 if scope.get("operation") else part
                        rank = (round_index * (len(shared.positions) + 1) + int(pos),
                                f"{part:05d}:{package.package_id}")
                    sanitized = {key: value for key, value in document.items()
                                 if key not in {"package_id", "manifest_sha256", "input_fingerprint", "run_id"}}
                    pkg_entities = shared.entities_by_package.get(package.package_id, ())
                    shards = sorted({label for identity in pkg_entities
                                     for label in shared.membership.get(identity, ())})
                    basis = sha256_hex({"package": sanitized, "shards": shards, "assembly": ASSEMBLY_RULE,
                                        **evidence_rules})
                    sca_lens = resolve_sca_review_lens(document.get("lead_family"))
                    pkg_record: dict[str, Any] = {
                        "package_id": package.package_id, "kind": package.kind, "lane": lane.value,
                        "sha256": package.sha256, "unit_key": package.unit_key, "rank": list(rank),
                        "basis": basis, "dependency_shards": shards,
                        "entities": sorted(set(document["retrieval"]["entity_ids"]) - left_out),
                        "path": (manifest_path.parent / "packages" / f"{package.package_id}.json")
                        .resolve().relative_to(unit.job.run_root.resolve()).as_posix(),
                    }
                    if package.unit_context is not None:
                        # The unit's identities stay in its context file: written out per package they repeat
                        # thousands of identities for every part of the unit.
                        pkg_record["unit_context"] = package.unit_context.reference()
                    if sca_lens is not None:
                        pkg_record["review_lens"] = sca_lens
                    records.append(pkg_record)
                except Exception as exc:  # noqa: BLE001
                    malformed[package.package_id] = f"{type(exc).__name__}: {str(exc)[:140]}"
                    per_pkg_gaps.append(
                        f"{lane.value}: skipped malformed package {package.package_id}: "
                        f"{malformed[package.package_id]}"
                    )
            accounting = {"packages": account(f"{lane.value}_package_assembly", [item.package_id for item in mine],
                                              done=[item["package_id"] for item in records], failed=malformed)}
            if lane is Lane.HUNT:
                rows = assembly.manifest["units"]
                accounting["units"] = account(
                    "hunt_units", [row["unit_key"] for row in rows],
                    done=[row["unit_key"] for row in rows if row["hunted"]],
                    waiting={row["unit_key"]: str(row.get("hunt_gap") or "below hunt_max_units")
                             for row in rows if not row["hunted"]})
            document = {
                "schema": "appsec-review/inference-review-lane-packages/1", "lane": lane.value,
                "accounting": accounting,
                "package_manifest": _artifact(unit.job.run_root, manifest_path),
                "package_manifest_content_sha256": assembly.manifest["content_sha256"],
                "lane_counts": {item.value: sum(1 for package in assembly.packages if package.lane == item.value)
                                for item in Lane},
                "packages": sorted(records, key=lambda item: (item["rank"], item["package_id"])),
                "entities_left_out": sorted(left_out),
                "admission": assembly.manifest["admission"],
                "accepted_cwe_ids": sorted(shared.cwe_ids),
                "cwe_reference": shared.reference.record(),
                "rule_predicates": dict(shared.rule_predicates),
                "units": [{"unit_key": row["unit_key"], "position": row["position"], "hunted": row["hunted"],
                           "source_ids": row["source_ids"], "coverage_scope": row["coverage_scope"],
                           "hunt_area": row.get("hunt_area"), "hunt_gap": row.get("hunt_gap")}
                          for row in assembly.manifest["units"]],
                # The campaign plan this lane's hunt selection followed: id, status, counts and the gap (T-5030).
                "hunt_plan": hunt_plan.handoff_summary(shared.plan_doc),
            }
            gaps = [*(text for text in map(unfinished_gap, accounting.values()) if text),
                    *_lane_assembly_gaps(lane, assembly.gaps, shared.reference, len(shared.cwe_ids)), *per_pkg_gaps]
            unit.job.events.write("INFERENCE_REVIEW_PACKAGES_ASSEMBLED", lane=lane.value, package_count=len(records),
                                  packages_above_max_bytes=len(too_big))
            result = {"artifact": _write(unit, f"{lane.value}-packages.json", document,
                                         artifact=INFERENCE_REVIEW_PACKAGES),
                      "package_count": len(records), "packages_above_max_bytes": len(too_big),
                      "gaps": bounded_gap_messages(gaps, 200), "terminal_status": _status(gaps)}
            if lane is Lane.LEAD:
                # Every lead lane A leaves out, with its reason, in one readable artifact (T-5029).
                from appsec_review.review.excluded_leads import excluded_leads_document
                collection = (
                    shared.collection
                    if shared.collection is not None
                    else triaged_collection(unit, shared.scope)
                )
                excluded_doc = excluded_leads_document(
                    collection, assembly, run_id=unit.job.run_id,
                    manifest_sha256=unit.output("scope.accept_manifest")["manifest_sha256"],
                    policy={"lead_admission": list(settings.lanes.lead_admission),
                            "lead_admission_basis": settings.lanes.lead_admission_basis,
                            "lead_admission_kev": settings.lanes.lead_admission_kev,
                            "exploration_enabled": settings.lanes.exploration_enabled,
                            "exploration_reserve": settings.lanes.exploration_reserve,
                            "first_check": {"enabled": settings.first_check.enabled,
                                            "check_admitted": settings.first_check.check_admitted}},
                    triage=_read(unit.job.run_root, unit.output("triage.lead_severity")["artifact"]))
                result["excluded_leads"] = _write(
                    unit, "excluded-leads.json", excluded_doc, artifact=INFERENCE_REVIEW_PACKAGES
                )
                manifest_doc = _read(unit.job.run_root, document["package_manifest"])
                sast_initial_doc = build_sast_alert_accounting(
                    manifest=manifest_doc,
                    collection=collection,
                    lead_packages_doc=document,
                    excluded_leads_doc=excluded_doc,
                )
                result["sast_alert_accounting"] = _write(
                    unit, "sast-alert-accounting-initial.json", sast_initial_doc,
                    artifact=INFERENCE_REVIEW_PACKAGES,
                )
                from appsec_review.reporting.live_issue_trackers import safe_refresh_run_issue_trackers

                safe_refresh_run_issue_trackers(
                    unit.job.run_root,
                    repository_root=repo(unit),
                    stage_hint="isr.assemble_lead_packages",
                    risk_exceptions=TrackerExceptions.during_review(job_policy(unit), excluded_doc),
                )
            return result

        return handler

    # lanes --------------------------------------------------------------------------------------
    def _publish_lane_document(
        unit: UnitContext,
        *,
        lane: Lane,
        settings: InferenceSecurityReviewSettings,
        packages_doc: Mapping[str, Any],
        works: Sequence[PackageWork],
        ledger_path: Path,
        document: dict[str, Any],
        salvage_reason: str | None = None,
    ) -> dict[str, Any]:
        run_root = unit.job.run_root
        document["ledger_shard"]["path"] = _artifact(run_root, ledger_path)["path"]
        document["chain_seeds"]["path"] = _artifact(run_root, Path(document["chain_seeds"]["path"]))["path"]
        if document.get("poc_basis"):
            document["poc_basis"]["path"] = _artifact(run_root, Path(document["poc_basis"]["path"]))["path"]
        if document.get("evidence_obligations"):
            document["evidence_obligations"]["path"] = _artifact(
                run_root, Path(document["evidence_obligations"]["path"])
            )["path"]
        if document.get("warrants"):
            document["warrants"]["path"] = _artifact(run_root, Path(document["warrants"]["path"]))["path"]
        if salvage_reason is not None:
            for unrev_pkg in document.get("unreviewed_packages", ()):
                unit.job.record_gap(
                    producer_gap(
                        GapCode.PRODUCER_REPORTED_GAP,
                        f"unreviewed {lane.value} package {unrev_pkg} after lane fault: {salvage_reason}"[:500],
                        unit_id=unit.unit_id,
                        scope_id=str(unrev_pkg),
                        retryable=False,
                    ),
                    unit_id=unit.unit_id,
                    code=GapCode.PRODUCER_REPORTED_GAP.value,
                    retryable=False,
                )
        gaps = [f"{lane.value}: {document['counts'].get('gaps', 0)} gaps"] if document["counts"].get("gaps") else []
        if salvage_reason is not None and not gaps:
            gaps = [f"{lane.value}: degraded lane salvage ({salvage_reason[:160]})"]
        gaps.extend(text for text in map(unfinished_gap, document["accounting"].values()) if text)
        unit.job.events.write("INFERENCE_REVIEW_LANE_COMPLETED", lane=lane.value, **{
            key: value for key, value in document["counts"].items()})
        lane_out: dict[str, Any] = {
            "artifact": _write(unit, f"{lane.value}-lane.json", document, artifact=REVIEW_CELLS),
            "ledger_shard": _artifact(run_root, ledger_path),
            "counts": document["counts"],
            "gaps": gaps,
            "terminal_status": _status(gaps),
        }
        if salvage_reason is not None:
            lane_out["salvaged_claims"] = int(document.get("salvaged_claims", 0))
            lane_out["unreviewed_packages"] = list(document.get("unreviewed_packages", ()))
        if lane is Lane.HUNT:
            assigned_keys = tuple(dict.fromkeys(work.unit_key for work in works))
            incomplete_pairs: list[tuple[str, str]] = []
            for sgap in packages_doc.get("scope_gaps", ()):
                if isinstance(sgap, Mapping) and sgap.get("unit_key"):
                    incomplete_pairs.append((str(sgap["unit_key"]), str(sgap.get("reason") or "scope_gap")))
            cov_by_unit: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
            for row in document.get("coverage", ()):
                if isinstance(row, Mapping) and row.get("unit_key"):
                    cov_by_unit[str(row["unit_key"])].append(row)
            completed_keys: list[str] = []
            lane_failed = document.get("status") == "FAILED"
            for ukey in assigned_keys:
                if lane_failed:
                    incomplete_pairs.append((ukey, "lane_failed"))
                    continue
                urows = cov_by_unit.get(ukey, [])
                gap_rows = [r for r in urows if r.get("status") == "gap"]
                if gap_rows:
                    for gr in gap_rows:
                        incomplete_pairs.append((ukey, str(gr.get("reason") or "cell_gap")))
                elif any(r.get("status") == "completed" for r in urows):
                    completed_keys.append(ukey)
                else:
                    incomplete_pairs.append((ukey, "no_completed_cells"))
            leaked_fields: list[str] = []
            if settings.lanes.hunt_scanner_blind:
                for work in works:
                    leaked_fields.extend(audit_scanner_blind_leakage(work.document))
            hunt_acct = hunt_plan.build_hunt_scope_accounting(
                scanner_blind=settings.lanes.hunt_scanner_blind,
                configured_unit_keys=settings.lanes.hunt_unit_keys,
                assigned_unit_keys=assigned_keys,
                completed_unit_keys=completed_keys,
                incomplete_units=incomplete_pairs,
                leaked_scanner_fields=leaked_fields,
            )
            lane_out["hunt_scope_accounting"] = _write(
                unit, "hunt-scope-accounting.json", hunt_acct.to_json(), artifact=CLAIM_LEDGER
            )
        from appsec_review.reporting.live_issue_trackers import safe_refresh_run_issue_trackers

        safe_refresh_run_issue_trackers(
            run_root,
            repository_root=repo(unit),
            stage_hint=f"isr.{lane.value}_review",
            risk_exceptions=review_tracker_exceptions(unit),
        )
        return lane_out

    def review(lane: Lane) -> Callable[[UnitContext], Mapping[str, Any]]:
        def salvage_degraded(
            unit: UnitContext,
            *,
            reason: str = "retry_fault_exhausted",
            gap_record: Mapping[str, Any] | None = None,
        ) -> Mapping[str, Any]:
            del gap_record
            run_root = unit.job.run_root
            settings = _settings(unit)
            packages_doc = _read(run_root, unit.output(f"packages.assemble_{lane.value}_packages")["artifact"])
            scope_out = unit.output("scope.assemble_scope")
            works = package_works(run_root, packages_doc)
            ledger_path = unit.unit_root / "ledger.jsonl"
            if ledger_path.exists():
                ledger_path.unlink(missing_ok=True)
            shared_sem = _attempt_cross_lane_semaphore(
                run_root, unit.job.attempt_root, settings.teams.review_teams
            )
            shared_sem.mark_lane_completed(lane, status="DEGRADED")
            salvage_ctx: ReviewContext | None = None
            try:
                try:
                    salvage_ctx = review_context(
                        limits=retrieval_limits(unit.job),
                        run_root=run_root,
                        run_id=unit.job.run_id,
                        attempt_root=unit.job.attempt_root,
                        repository_root=repo(unit),
                        settings=settings,
                        infer=infer or _default_infer(),
                        manifest_sha256=unit.output("scope.accept_manifest")["manifest_sha256"],
                        manifest_path=(run_root / unit.output("scope.accept_manifest")["manifest_path"]),
                        packages_doc=packages_doc,
                        scope_out=scope_out,
                        semaphore=shared_sem,
                    )
                except IntegrityError:
                    raise
                except Exception:  # noqa: BLE001
                    salvage_ctx = None
                document = lane_failure(
                    lane,
                    works,
                    reason[:240],
                    ledger_path,
                    unit.unit_id,
                    warrants_enabled=settings.warrant_policy.enabled,
                    spool_root=unit.unit_root / f"{lane.value}-handoff-spool",
                    receipts_root=job_data(unit) / "cells",
                    ctx=salvage_ctx,
                )
            finally:
                if salvage_ctx is not None and hasattr(salvage_ctx.core, "close"):
                    salvage_ctx.core.close()
            unit.job.events.write(
                "INFERENCE_REVIEW_LANE_FAILED",
                lane=lane.value,
                error_type="RetryFaultSalvaged",
                salvaged_claims=document.get("salvaged_claims", 0),
                unreviewed_packages=len(document.get("unreviewed_packages", ())),
            )
            return _publish_lane_document(
                unit,
                lane=lane,
                settings=settings,
                packages_doc=packages_doc,
                works=works,
                ledger_path=ledger_path,
                document=document,
                salvage_reason=reason,
            )

        def handler(unit: UnitContext) -> Mapping[str, Any]:
            if in_isolated_worker():
                # A lane runs dozens of threads that each spend most of their time waiting for an answer.
                limit_malloc_arenas(2)
            run_root = unit.job.run_root
            settings = _settings(unit)
            packages_doc = _read(run_root, unit.output(f"packages.assemble_{lane.value}_packages")["artifact"])
            scope_out = unit.output("scope.assemble_scope")
            works = package_works(run_root, packages_doc)
            ledger_path = unit.unit_root / "ledger.jsonl"
            other = Lane.HUNT if lane is Lane.LEAD else Lane.LEAD
            shared_sem = _attempt_cross_lane_semaphore(
                run_root, unit.job.attempt_root, settings.teams.review_teams
            )
            ctx: ReviewContext | None = None
            salvage_reason: str | None = None
            try:
                ctx = review_context(
                    limits=retrieval_limits(unit.job),
                    run_root=run_root, run_id=unit.job.run_id, attempt_root=unit.job.attempt_root,
                    repository_root=repo(unit), settings=settings, infer=infer or _default_infer(),
                    manifest_sha256=unit.output("scope.accept_manifest")["manifest_sha256"],
                    manifest_path=(run_root / unit.output("scope.accept_manifest")["manifest_path"]),
                    packages_doc=packages_doc, scope_out=scope_out,
                    semaphore=shared_sem, issue_gate=_attempt_issue_gate(unit))
                # The lanes run in parallel (review protocol v3; run 0006 paid lead plus hunt serially), so lane A's
                # sealed claims are not supplied to lane B here: same-defect proposals fold at merge through claim/3.
                # ``teams.lead_seeds`` stays for a consumer that runs after both lanes.
                document = run_lane(ctx, lane, works, other_lane_count=int(packages_doc["lane_counts"][other.value]),
                                    ledger_path=ledger_path, stream=unit.unit_id,
                                    signal_dir=unit.job.attempt_root / "lanes")
            except (IntegrityError, WorkAccountingError, VettingStoppedError):
                if ctx is not None and hasattr(ctx.core, "close"):
                    ctx.core.close()
                shared_sem.mark_lane_completed(lane, status="FAILED")
                raise
            except Exception as exc:  # an entire lane failing is an ordinary, accounted gap
                # First, or a lane that ran out of open files has none left to read its spool and write its record.
                if ctx is not None and hasattr(ctx.core, "close"):
                    ctx.core.close()
                shared_sem.mark_lane_completed(lane, status="FAILED")
                from appsec_review.runtime import execution_safety as safety
                safety.retain_failure(f"review.lane.{lane.value}", exc, ledger_path=str(ledger_path))
                safety.fail(f"review lane failed: {type(exc).__name__}", action=f"review.lane.{lane.value}")
                if ledger_path.exists():
                    ledger_path.unlink()
                salvage_reason = f"{type(exc).__name__}"
                document = lane_failure(
                    lane,
                    works,
                    salvage_reason,
                    ledger_path,
                    unit.unit_id,
                    warrants_enabled=settings.warrant_policy.enabled,
                    spool_root=unit.unit_root / f"{lane.value}-handoff-spool",
                    receipts_root=job_data(unit) / "cells",
                    ctx=ctx,
                    reopen_core=lambda: open_worker_core(
                        run_root, manifest_sha256=unit.output("scope.accept_manifest")["manifest_sha256"],
                        manifest_path=run_root / unit.output("scope.accept_manifest")["manifest_path"],
                        limits=retrieval_limits(unit.job) or _REVIEW_RETRIEVAL_LIMITS),
                )
                unit.job.events.write("INFERENCE_REVIEW_LANE_FAILED", lane=lane.value, error_type=type(exc).__name__)
            else:
                if not shared_sem.is_lane_completed(lane):
                    shared_sem.mark_lane_completed(lane, status="COMPLETED")
            finally:
                if ctx is not None and hasattr(ctx.core, "close"):
                    ctx.core.close()
            for package_id, reason in ctx.lookup_gaps() if ctx is not None else ():
                unit.job.record_gap(
                    producer_gap(GapCode.INPUT_UNAVAILABLE, reason[:500], unit_id=unit.unit_id,
                                 scope_id=package_id, retryable=False),
                    unit_id=unit.unit_id, code=GapCode.INPUT_UNAVAILABLE.value, retryable=False,
                )
            return _publish_lane_document(
                unit,
                lane=lane,
                settings=settings,
                packages_doc=packages_doc,
                works=works,
                ledger_path=ledger_path,
                document=document,
                salvage_reason=salvage_reason,
            )

        handler.salvage_degraded = salvage_degraded  # type: ignore[attr-defined]
        return handler

    def lane_documents(unit: UnitContext) -> list[Mapping[str, Any]]:
        return [_read(unit.job.run_root, unit.output(f"{lane}_review.teams")["artifact"]) for lane in ("lead", "hunt")]

    def lane_warrants(unit: UnitContext) -> tuple[PredicateWarrant, ...] | None:
        if not _settings(unit).warrant_policy.enabled:
            return None
        by_relation: dict[str, PredicateWarrant] = {}
        for lane in lane_documents(unit):
            ref = lane.get("warrants")
            if not isinstance(ref, Mapping) or "path" not in ref or "sha256" not in ref:
                raise IntegrityError("warrant_policy.enabled requires verified warrants artifact on every lane")
            artifact = _read(unit.job.run_root, ref)
            if (artifact.get("schema") != WARRANTS_SCHEMA
                    or not isinstance(artifact.get("items"), list)
                    or artifact.get("count") != len(artifact["items"])):
                raise IntegrityError("malformed lane predicate warrants artifact")
            for raw in artifact["items"]:
                warrant = warrant_from_json(raw)
                existing = by_relation.get(warrant.relation_id)
                if existing is not None and existing != warrant:
                    raise IntegrityError(f"conflicting predicate warrants for relation {warrant.relation_id}")
                by_relation[warrant.relation_id] = warrant
        return tuple(by_relation[key] for key in sorted(by_relation, key=lambda rel_id: by_relation[rel_id].warrant_id))

    def shard_paths(unit: UnitContext, units: Sequence[str]) -> list[Path]:
        paths = []
        for unit_id in units:
            reference = unit.output(unit_id)["ledger_shard"]
            path = (unit.job.run_root / reference["path"]).resolve()
            if file_sha256(path) != reference["sha256"]:
                raise IntegrityError(f"ledger shard changed after its unit sealed it: {unit_id}")
            paths.append(path)
        return paths

    def merge(unit: UnitContext) -> Mapping[str, Any]:
        # Before anything more is paid for.
        scoring = check_lanes(unit.job.attempt_root, _settings(unit), unit.job.config.vetting)
        lanes = lane_documents(unit)
        entities = {}
        for lane in ("lead", "hunt"):
            document = _read(unit.job.run_root, unit.output(f"packages.assemble_{lane}_packages")["artifact"])
            entities.update(package_entities(unit.job.run_root, document))
        # Claim scope resolution (claim-scope-resolution/1): a package's source files locate affected entities
        # the package does not list (a claim folded to its enclosing symbol), and an entity another package's
        # file holds re-homes the claim there instead of discarding it as out of scope.
        scope = _scope(unit)
        source_paths = {item.identity: item.path for item in scope.source_files}
        package_paths = {package_id: sorted({source_paths[entity] for entity in listed if entity in source_paths})
                         for package_id, listed in entities.items()}
        shards = shard_paths(unit, LEDGER_UNITS[:2])
        projection = project(stages.merge_verified(shards).events)
        affected = sorted({entity for view in projection.claims.values() for entity in view.claim.affected_entities})
        entity_paths: dict[str, str | None] = {}
        unanswered: list[str] = []
        if affected:
            with RetrievalCore(Path(unit.job.run_root).parent, unit.job.run_id,
                               manifest_sha256=unit.output("scope.accept_manifest")["manifest_sha256"],
                               manifest_path=unit.job.run_root / unit.output("scope.accept_manifest")["manifest_path"],
                               limits=retrieval_limits(unit.job)) as core:
                with retrieval_caller(job_id=JOB_ID, caller_kind="claim_merge", if_unset=True):
                    for entity in affected:
                        try:
                            entity_paths[entity] = stages.locate_entity_path(core, entity)
                        except stages.EntityLookupUnanswered:
                            unanswered.append(entity)
        merged = stages.merge_claims(lanes, shards, entities, unit.output("scope.assemble_scope")["components"],
                                     entity_paths=entity_paths, package_paths=package_paths)
        gaps = [f"claim scope: the index did not answer where {len(unanswered)} affected entities are, so their "
                f"claims may be judged in too small a scope: {', '.join(unanswered)}"] if unanswered else []
        if scoring is not None:
            merged["accounting"] = {scoring["stage"]: scoring}
            gaps.append(unfinished_gap(scoring))
        return {"artifact": _write(unit, "merge.json", merged, artifact=CLAIM_LEDGER),
                "claim_count": len(merged["claims"]),
                "duplicate_proposal_count": sum(sum(item.values()) for item in merged["duplicate_proposals"].values()),
                "rehomed_claim_count": len(merged["rehoming"]),
                "gaps": gaps, "terminal_status": _status(gaps)}

    def adjudicate_unit(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit)
        merged = _read(unit.job.run_root, unit.output("merge.claims")["artifact"])
        projection = project(stages.merge_verified(shard_paths(unit, LEDGER_UNITS[:2])).events)
        if projection.head != merged["ledger_head_sha256"]:
            raise IntegrityError("lane ledger changed between merge and adjudication")
        ledger_path = unit.unit_root / "ledger.jsonl"
        warrants = lane_warrants(unit)
        document = stages.apply_policy(merged, projection, ledger_path, unit.unit_id,
                                       warrants=warrants, warrant_policy_enabled=warrants is not None,
                                       r3_tiebreak_enabled=settings.r3_tiebreak_enabled,
                                       package_documents=package_documents(unit),
                                       verifier_slots=settings.verifier_slots())
        blue_summary = summarize_blue_adjudication(projection, document["adjudications"])
        blue_summary_ref = _write(unit, "blue-adjudication-summary.json", blue_summary, artifact=REVIEW_DECISIONS)
        return {"artifact": _write(unit, "adjudications.json", document, artifact=REVIEW_DECISIONS),
                "blue_adjudication_summary": blue_summary_ref,
                "ledger_shard": _artifact(unit.job.run_root, ledger_path), "states": document["states"],
                "gaps": [], "terminal_status": "SUCCEEDED"}

    def package_documents(unit: UnitContext) -> dict[str, Mapping[str, Any]]:
        documents: dict[str, Mapping[str, Any]] = {}
        for lane in ("lead", "hunt"):
            packages_doc = _read(unit.job.run_root, unit.output(f"packages.assemble_{lane}_packages")["artifact"])
            documents.update({work.package_id: work.document for work in package_works(unit.job.run_root,
                                                                                     packages_doc)})
        return documents

    def score(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit)
        adjudications = _read(unit.job.run_root, unit.output("adjudicate.apply_policy")["artifact"])
        projection = project(stages.merge_verified(shard_paths(unit, LEDGER_UNITS[:3])).events)
        ledger_path = unit.unit_root / "ledger.jsonl"
        merged = _read(unit.job.run_root, unit.output("merge.claims")["artifact"])
        documents = package_documents(unit)
        scope = _scope(unit)
        catalog = ImpactCatalog.from_reference(load_cwe_reference(unit.job.run_root))
        scores_dir = unit.job.output_dir(SCORES_AND_FINDINGS) / "scores"
        with RetrievalCore(Path(unit.job.run_root).parent, scope.run_id,
                           manifest_sha256=scope.manifest_sha256,
                           manifest_path=scope.manifest_path,
                           limits=retrieval_limits(unit.job)) as score_core:
            evidence = AcceptedEvidenceSource(score_core, scope)
            with retrieval_caller(job_id=JOB_ID, caller_kind="claim_scoring", if_unset=True):
                document = stages.score_claims(adjudications["adjudications"], projection,
                                               settings.scoring.cwe_impact_overrides, scores_dir, ledger_path,
                                               unit.unit_id, SchemaSet(repo(unit) / SCHEMA_DIRECTORY),
                                               references=stages.claim_references(merged, documents),
                                               scoring=settings.scoring, evidence=evidence, cwe_catalog=catalog,
                                               warrants=lane_warrants(unit))
        gaps: list[str] = []
        return {"artifact": _write(unit, "scores.json", document, artifact=SCORES_AND_FINDINGS),
                "ledger_shard": _artifact(unit.job.run_root, ledger_path), "score_count": len(document["scores"]),
                "gaps": gaps, "terminal_status": "SUCCEEDED"}

    def chain_context(unit: UnitContext) -> ReviewContext:
        scope = _scope(unit)
        packages = _read(unit.job.run_root, unit.output("packages.assemble_hunt_packages")["artifact"])
        return review_context(
            limits=retrieval_limits(unit.job),
            run_root=unit.job.run_root, run_id=unit.job.run_id, attempt_root=unit.job.attempt_root,
            repository_root=repo(unit), settings=_settings(unit), infer=infer or _default_infer(),
            manifest_sha256=scope.manifest_sha256, packages_doc=packages,
            scope_out=unit.output("scope.assemble_scope"), manifest_path=scope.manifest_path)

    def chain_compose(unit: UnitContext) -> Mapping[str, Any]:
        started = time.monotonic()
        vetting = unit.job.config.vetting
        require_configured(vetting)
        decisions = gate_decisions(unit.job.attempt_root) if vetting.filters else None
        ctx = chain_context(unit)
        try:
            stores = published_stores(unit.job.run_root, unit.job.metadata_root)
            projection = project(stages.merge_verified(shard_paths(unit, LEDGER_UNITS[:4])).events)
            adjudications = _read(unit.job.run_root, unit.output("adjudicate.apply_policy")["artifact"])["adjudications"]
            seeds = [seed for lane in lane_documents(unit) if lane.get("chain_seeds")
                     for seed in _read(unit.job.run_root, lane["chain_seeds"])["seeds"]]
            ledger_path = unit.unit_root / "ledger.jsonl"
            document = chains.compose(ctx, projection, adjudications, seeds=seeds,
                                      out_dir=unit.unit_root / "proposals", ledger_path=ledger_path, stream=unit.unit_id,
                                      links=AcceptedLinks(_scope(unit), core=ctx.core, stores=stores.paths,
                                                          missing=stores.gaps, folder=unit.unit_root),
                                      vetting=vetting, gate_decisions=decisions, slots=slots)
        finally:
            ctx.core.close()
        unit.job.events.write("INFERENCE_REVIEW_ATTACK_CHAIN_COMPOSITION_COMPLETED",
                              **document["accounting"], findings=document["links"]["findings"],
                              pairs=document["links"]["pairs"], expanded=document["exploration"]["expanded"],
                              frontier_truncated=document["exploration"]["frontier_truncated"],
                              gaps=len(document["gaps"]), duration_ms=max(0, int((time.monotonic() - started) * 1000)))
        return {"artifact": _write(unit, "composition.json", document, artifact=ATTACK_CHAINS),
                "ledger_shard": _artifact(unit.job.run_root, ledger_path), "gaps": document["gaps"],
                "terminal_status": _status(document["gaps"])}

    def chain_challenge(kind: str) -> Callable[[UnitContext], Mapping[str, Any]]:
        def handler(unit: UnitContext) -> Mapping[str, Any]:
            started = time.monotonic()
            composition = _read(unit.job.run_root, unit.output("attack_chains.compose_candidates")["artifact"],
                                rows=("candidates",))
            previous = (_read(unit.job.run_root, unit.output("attack_chains.refute_edges")["artifact"],
                              rows=("challenges",))
                        if kind == "weakest_link_verifier" else None)
            ledger_path = unit.unit_root / "ledger.jsonl"
            ctx = chain_context(unit)
            try:
                document = chains.challenge(ctx, composition, previous, kind=kind,
                                            out_dir=unit.job.output_dir(ATTACK_CHAINS),
                                            ledger_path=ledger_path, stream=unit.unit_id, slots=slots)
            finally:
                ctx.core.close()
            result = {"artifact": _write(unit, f"{kind}-challenges.json", document, artifact=ATTACK_CHAINS),
                      "ledger_shard": _artifact(unit.job.run_root, ledger_path), "gaps": document.get("gaps", []),
                      "terminal_status": _status(document.get("gaps", []))}
            status_counts, independent, gap_count = {status.value: 0 for status in CellStatus}, 0, 0
            for item in document["challenges"]:
                status_counts[item["status"]] += 1
                independent += item["independent"]
                gap_count += item["gap_count"]
            unit.job.events.write(
                "INFERENCE_REVIEW_ATTACK_CHAIN_CHALLENGE_COMPLETED", kind=kind,
                challenges=len(document["challenges"]), outcomes=status_counts,
                independent=independent, gaps=gap_count,
                duration_ms=max(0, int((time.monotonic() - started) * 1000)))
            if "attack_chain_manifest" in document:
                result["attack_chain_manifest"] = document["attack_chain_manifest"]
                manifest = chains.read_artifact(unit.job.run_root, document["attack_chain_manifest"], rows=("items",))
                outcomes = {status.value: 0 for status in ChainStatus}
                for item in manifest["items"]:
                    outcomes[item["status"]] += 1
                unit.job.events.write(
                    "INFERENCE_REVIEW_ATTACK_CHAINS_PUBLISHED", **manifest["accounting"], outcomes=outcomes,
                    gaps=len(manifest["gaps"]), duration_ms=max(0, int((time.monotonic() - started) * 1000)))
            return result
        return handler

    def chain_cells(unit: UnitContext) -> dict[str, str]:
        cells: dict[str, str] = {}
        for unit_id in LEDGER_UNITS[4:7]:
            document = _read(unit.job.run_root, unit.output(unit_id)["artifact"], rows=("candidates", "challenges"))
            for identity, lane in document["expected_cells"].items():
                if identity in cells:
                    raise IntegrityError("chain work produced duplicate cell identities")
                cells[identity] = lane
        return cells

    def completeness(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit)
        lanes = lane_documents(unit)
        packages = _read(unit.job.run_root, unit.output("packages.assemble_hunt_packages")["artifact"])
        ledger_path = unit.unit_root / "ledger.jsonl"
        writer = LedgerWriter(ledger_path, unit.unit_id)
        for gap in stages.completeness_gaps(packages["units"], unit.output("scope.assemble_scope")["scope_gaps"],
                                            packages.get("cwe_reference"), packages.get("admission", ())):
            writer.record_gap(gap)
        writer.seal()
        paths = shard_paths(unit, LEDGER_UNITS[:-1]) + [ledger_path]
        accounting, projection, merged = stages.audit(lanes, paths, settings.lanes.incomplete_gap_ratio,
                                                     additional_cells=chain_cells(unit))
        projection_sha256 = projection.sha256()
        _manifest, chain_record = chain_check.perform(
            unit.job.run_root, projection, unit.output("attack_chains.verify_weakest_links")["attack_chain_manifest"],
            SchemaSet(repo(unit) / SCHEMA_DIRECTORY), unit.job.run_id, projection_sha256=projection_sha256,
            out_dir=unit.job.output_dir(CLAIM_LEDGER))
        matrix = stages.coverage_matrix(lanes[1], packages["units"])
        matrix_ref = _write(unit, "coverage-matrix.json", matrix, artifact=CLAIM_LEDGER)
        document = {"schema": "appsec-review/inference-review-completeness/1", "ledger_head_sha256": merged.head,
                    "projection_sha256": projection_sha256, "attack_chain_check": chain_record,
                    "accounting": accounting.to_json(),
                    "status": stages.handoff_status(accounting), "coverage_matrix": matrix_ref,
                    "actor": "deterministic_completeness_auditor",
                    "admission": packages.get("admission", ()),
                    "expected_specialists": {package_id: routing.get("expected_personas", [])
                                             for lane in lanes for package_id, routing in lane.get("routing", {}).items()},
                    "exploration": {package_id: record for lane in lanes
                                    for package_id, record in lane.get("exploration", {}).items()}}
        gaps = ([f"review_incomplete: {describe_incomplete(accounting.to_json())}"] if accounting.review_incomplete else []) + (
            [f"accounting violation: {gap.reason}" for gap in accounting.violations])
        return {"artifact": _write(unit, "completeness.json", document, artifact=CLAIM_LEDGER),
                "ledger_shard": _artifact(unit.job.run_root, ledger_path), "status": document["status"],
                "review_incomplete": accounting.review_incomplete, "gaps": bounded_gap_messages(gaps, 50),
                "terminal_status": "SUCCEEDED" if document["status"] == "COMPLETE" else "COMPLETED_WITH_GAPS"}

    # publication --------------------------------------------------------------------------------
    def publish_ledger(unit: UnitContext) -> Mapping[str, Any]:
        _scope(unit)                                     # re-verifies every accepted shard from bytes
        for lane in ("lead", "hunt"):
            document = _read(unit.job.run_root, unit.output(f"packages.assemble_{lane}_packages")["artifact"])
            reference = document["package_manifest"]
            verify_package_manifest(unit.job.run_root / reference["path"], run_root=unit.job.run_root)
            _read(unit.job.run_root, reference)
        completeness_doc = _read(unit.job.run_root, unit.output("completeness.audit")["artifact"])
        merged = stages.merge_verified(shard_paths(unit, LEDGER_UNITS))
        projection = project(merged.events)
        if merged.head != completeness_doc["ledger_head_sha256"] or projection.sha256() != completeness_doc[
                "projection_sha256"]:
            raise IntegrityError("claim ledger changed between completeness audit and publication")
        checked = stages.verify_receipts(projection, job_data(unit) / "cells")
        chain_record = completeness_doc.get("attack_chain_check")
        chain_check.confirm(
            unit.job.run_root, projection, unit.output("attack_chains.verify_weakest_links")["attack_chain_manifest"],
            SchemaSet(repo(unit) / SCHEMA_DIRECTORY), unit.job.run_id, chain_record,
            projection_sha256=completeness_doc["projection_sha256"])
        claim_ledger_dir = unit.job.output_dir(CLAIM_LEDGER)
        head = stages.write_ledger(merged, projection, claim_ledger_dir)
        ledger_out = {
            "artifact": _write(unit, "ledger-head-receipt.json",
                               {**head, "receipts_verified": checked, "attack_chain_check": chain_record},
                               artifact=CLAIM_LEDGER),
            "ledger": _artifact(unit.job.run_root, claim_ledger_dir / "claim-ledger.jsonl"),
            "projection": _artifact(unit.job.run_root, claim_ledger_dir / "projection.json"),
            "ledger_head_sha256": merged.head, "gaps": [], "terminal_status": "SUCCEEDED",
        }
        from appsec_review.reporting.live_issue_trackers import safe_refresh_run_issue_trackers

        safe_refresh_run_issue_trackers(
            unit.job.run_root,
            repository_root=repo(unit),
            stage_hint="isr.publish_claim_ledger",
            risk_exceptions=review_tracker_exceptions(unit),
        )
        return ledger_out

    def compare_approved_questions(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit)
        register = settings.bounded_club
        if register is None:
            return {"enabled": False, "gaps": [], "terminal_status": "SKIPPED_POLICY"}
        from .bounded_comparison import compare_question
        scope = _scope(unit)
        sets = {lane: _read(unit.job.run_root, unit.output(f"packages.assemble_{lane}_packages")["artifact"])
                for lane in ("lead", "hunt")}
        partitions = {q.partition_key for q in register.questions if q.approved}
        works = [work for package_set in sets.values() for work in package_works(unit.job.run_root, {
            **package_set, "packages": bounded_publication.selected_records(unit.job.run_root, package_set, partitions)})]
        ledger = unit.output("publication.publish_claim_ledger")
        projection = _read(unit.job.run_root, ledger["projection"])
        if projection["ledger_head_sha256"] != ledger["ledger_head_sha256"]:
            raise IntegrityError("bounded club claim projection disagrees with the sealed ledger head")
        ctx = review_context(
            limits=retrieval_limits(unit.job),
            run_root=unit.job.run_root, run_id=unit.job.run_id, attempt_root=unit.job.attempt_root,
            repository_root=repo(unit), settings=settings, infer=infer or _default_infer(),
            manifest_sha256=scope.manifest_sha256, manifest_path=scope.manifest_path,
            packages_doc=sets["lead"], scope_out=unit.output("scope.assemble_scope"))
        try:
            report, counts, members = bounded_publication.publish_club(
                scope=scope, ctx=ctx, works=works, register=register,
                root=unit.job.output_dir(BOUNDED_CLUB_RECORDS),
                report_dir=unit.job.output_dir(BOUNDED_CLUB_REPORT),
                ledger_head=ledger["ledger_head_sha256"],
                claim_states={row["claim_id"]: row["state"] for row in projection["claims"]}, compare=compare_question)
        finally:
            ctx.core.close()
        gaps = (["bounded_club: unsettled questions or unmapped nominations; see the protected report"]
                if counts["decided"] != counts["questions"] or counts["intake_statuses"].get("unmapped", 0) else [])
        unit.job.events.write("INFERENCE_BOUNDED_CLUB_REVIEWED", questions=counts["questions"],
                              nominations=counts["nominations"], decided=counts["decided"],
                              referrals=counts["pending_human_referrals"])
        return {"enabled": True, "artifact": report, "bounded_club_artifacts": members,
                "gaps": gaps, "terminal_status": _status(gaps)}

    def publish_handoff(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit)
        schemas = SchemaSet(repo(unit) / SCHEMA_DIRECTORY)
        ledger_out = unit.output("publication.publish_claim_ledger")
        ledger_file = unit.job.run_root / ledger_out["ledger"]["path"]
        if file_sha256(ledger_file) != ledger_out["ledger"]["sha256"]:
            raise IntegrityError("published claim ledger changed before the handoff")
        paths = shard_paths(unit, LEDGER_UNITS)
        review_chain_cells = chain_cells(unit)
        accounting, projection, merged = stages.audit(lane_documents(unit), paths, settings.lanes.incomplete_gap_ratio,
                                                     additional_cells=review_chain_cells)
        with ledger_file.open("rb") as published:
            same = all(published.readline() == line for line in merged.events.raws())
            if not same or published.read(1):
                raise IntegrityError("published claim ledger does not revalidate from its shards")
        completeness_doc = _read(unit.job.run_root, unit.output("completeness.audit")["artifact"])
        if accounting.to_json() != completeness_doc["accounting"]:
            raise IntegrityError("claim accounting is not deterministic between audit and publication")
        adjudications = _read(unit.job.run_root, unit.output("adjudicate.apply_policy")["artifact"])["adjudications"]
        merged_doc = _read(unit.job.run_root, unit.output("merge.claims")["artifact"])
        scores = _read(unit.job.run_root, unit.output("scoring.score_claims")["artifact"])["scores"]
        accepted = _read(unit.job.run_root, unit.output("scope.accept_manifest")["artifact"])
        documents = package_documents(unit)
        chain_manifest = unit.output("attack_chains.verify_weakest_links")["attack_chain_manifest"]
        if projection.sha256() != completeness_doc["projection_sha256"]:
            raise IntegrityError("claim projection changed between completeness audit and publication")
        verified_chain_manifest = chain_check.confirm(
            unit.job.run_root, projection, chain_manifest, schemas, unit.job.run_id,
            completeness_doc.get("attack_chain_check"), projection_sha256=completeness_doc["projection_sha256"])
        require_distinct = settings.verification.require_distinct_model_for_ship_blocking
        findings = stages.finding_packages(projection, adjudications, merged_doc, scores,
                                           manifest_sha256=accepted["manifest_sha256"],
                                           out_dir=unit.job.output_dir(SCORES_AND_FINDINGS) / "findings",
                                           schemas=schemas,
                                           references=stages.claim_references(merged_doc, documents),
                                           lead_families=stages.claim_lead_families(merged_doc, documents),
                                           lead_severities=stages.claim_lead_severities(merged_doc, documents),
                                           ship_block_settings=settings.ship_block,
                                           require_distinct_model=require_distinct,
                                           chain_records=verified_chain_manifest["items"])
        verification = settings.verifier_distinctness()
        if verification["warning"]:
            unit.job.events.write("INFERENCE_REVIEW_VERIFIER_NOT_DISTINCT", warning=verification["warning"])
        hunt_packages = _read(unit.job.run_root, unit.output("packages.assemble_hunt_packages")["artifact"])
        lead_packages = _read(unit.job.run_root, unit.output("packages.assemble_lead_packages")["artifact"])
        matrix_ref = completeness_doc["coverage_matrix"]
        matrix = _read(unit.job.run_root, matrix_ref)
        triage_out = unit.output("triage.lead_severity")
        triage_doc = _read(unit.job.run_root, triage_out["artifact"])
        triage_summary = handoff_summary(triage_doc, triage_out["artifact"]) if triage_doc.get("enabled") else None
        lanes_docs = lane_documents(unit)
        briefs = [entry for document in lanes_docs if document.get("poc_basis")
                  for entry in _read(unit.job.run_root, document["poc_basis"])["briefs"]]
        handoff_input_gaps: list[str] = []

        def _record_handoff_input_gap(reason: str) -> None:
            bounded_reason = str(reason).strip()[:240]
            handoff_input_gaps.append(bounded_reason)
            unit.job.record_gap(
                producer_gap(
                    GapCode.PRODUCER_REPORTED_GAP,
                    bounded_reason,
                    unit_id=unit.unit_id,
                    retryable=False,
                ),
                unit_id=unit.unit_id,
                code=GapCode.PRODUCER_REPORTED_GAP.value,
                retryable=False,
            )

        candidates = stages.poc_candidates(
            findings,
            briefs,
            settings.poc_candidates,
            projection=projection,
            on_input_gap=_record_handoff_input_gap,
            run_root=unit.job.run_root,
            attempt_id=unit.job.attempt_root.name,
        )
        scope = _scope(unit)
        lead_unit_out = unit.output("packages.assemble_lead_packages")
        excluded_doc = (
            _read(unit.job.run_root, lead_unit_out["excluded_leads"])
            if lead_unit_out.get("excluded_leads") is not None
            else None
        )
        hunt_scope_ref = unit.output("hunt_review.teams").get("hunt_scope_accounting")
        blue_summary_ref = unit.output("adjudicate.apply_policy").get("blue_adjudication_summary")
        club_ref = None
        club_gap = False
        if settings.bounded_club is not None:
            comparison = unit.output("publication.compare_approved_questions")
            club_ref = comparison["artifact"]
            report = _read(unit.job.run_root, club_ref)
            if (report["schema"] != bounded_publication.REPORT_SCHEMA or report["ledger_head_sha256"] != projection.head
                    or report["manifest_sha256"] != scope.manifest_sha256 or report["attempt_id"] != unit.job.attempt_root.name):
                raise IntegrityError("bounded club report does not belong to the publishing review")
            club_gap = bool(comparison["gaps"])
        from . import independent_club_bridge
        if "club_verification.verify_propositions" in unit.outputs:
            club_verif_out = unit.output("club_verification.verify_propositions")
            if club_verif_out.get("enabled"):
                preverified_doc = _read(unit.job.run_root, club_verif_out["preverified"])
                irc_verification = independent_club_bridge.finalize_independent_club_verification(
                    unit=unit, scope=scope, settings=settings, repository_root=repo(unit),
                    schemas=schemas, projection=projection, preverified_doc=preverified_doc)
            else:
                irc_verification = None
        else:
            irc_verification = independent_club_bridge.verify_independent_club_propositions(
                unit=unit, scope=scope, settings=settings, repository_root=repo(unit),
                infer=infer or _default_infer(), schemas=schemas, projection=projection,
                issue_gate=_attempt_issue_gate(unit), open_sources=_open_function_sources(unit, scope))
        # The club verification is the last step that decides about an issue.
        vetting = unit.job.config.vetting
        propositions = (_read(unit.job.run_root, irc_verification.report_ref)["propositions"]
                        if irc_verification is not None else ())
        issue_gate = merge_records(
            unit.job.attempt_root, unit.job.output_dir(ISSUE_GATE), vetting=vetting,
            vetted=(row["claim_id"] for row in (*adjudications, *propositions)
                    if row["state"] in (ClaimState.SUPPORTED.value, ClaimState.CONFIRMED.value)),
            weakness_titles={entry.cwe_id: entry.name for entry in load_cwe_reference(unit.job.run_root).entries.values()
                             if entry.name})
        if issue_gate is None and vetting.filters:
            raise IntegrityError("the issue gate has no records in this attempt: nothing says which issues were set aside")
        if issue_gate is not None:
            without_record = len(issue_gate["vetted_without_record"])
            if without_record:
                _record_handoff_input_gap(
                    f"issue_gate_record_missing: {without_record} supported or confirmed findings have no severity and "
                    "reachability record; they go on, and issue_gate/summary.json lists them as vetted_without_record")
            unit.job.events.write("INFERENCE_REVIEW_ISSUES_FILTERED", total=issue_gate["total"],
                                  reachability_limits=issue_gate["reachability_limits"],
                                  vetted_without_record=without_record,
                                  **{lane: issue_gate["lanes"][lane] for lane in ISSUE_LANES})
        collection = triaged_collection(unit, scope)
        sast_terminal_doc = build_sast_alert_accounting(
            manifest=_read(unit.job.run_root, lead_packages["package_manifest"]),
            collection=collection,
            lead_packages_doc=lead_packages,
            lane_doc=lanes_docs[0],
            projection_doc={**projection.to_json(("claims",)), "cell_packages": {
                cell_id: [record.package_id for record in records] for cell_id, records in projection.cells.items()
                if cell_id not in review_chain_cells}},
            excluded_leads_doc=excluded_doc,
            gate=read_records(unit.job.output_dir(ISSUE_GATE) / RECORDS_FILE) if issue_gate is not None else (),
        )
        sast_terminal_ref = _write(
            unit, "sast-alert-accounting.json", sast_terminal_doc, artifact=SCORES_AND_FINDINGS
        )
        exceptions_record = review_exceptions_record(unit, scope, collection)
        if exceptions_record is not None:
            _write(unit, RECORD_NAME, exceptions_record, artifact=SCORES_AND_FINDINGS)
        handoff = stages.build_handoff(
            run_id=unit.job.run_id, manifest_sha256=accepted["manifest_sha256"],
            configuration_sha256=semantic_settings_sha256(settings), projection=projection, accounting=accounting,
            shards=stages.shard_records(unit.job.run_root, paths), findings=findings, scores=scores,
            package_manifest_sha256=hunt_packages["package_manifest_content_sha256"],
            lead_package_manifest_sha256=lead_packages["package_manifest_content_sha256"],
            coverage={"path": matrix_ref["path"], "sha256": matrix_ref["sha256"], "rows": len(matrix["rows"])},
            possible=merged_doc["possible_duplicates"], schemas=schemas,
            ship_block_policy_sha256=ship_block.policy_sha256(settings.ship_block, require_distinct),
            verification=verification, lead_severity_triage=triage_summary, poc_candidate_list=candidates,
            attack_chain_manifest=chain_manifest,
            sast_alert_accounting=sast_terminal_ref,
            hunt_scope_accounting=hunt_scope_ref,
            bounded_club_report=club_ref,
            blue_adjudication_summary=blue_summary_ref,
            on_input_gap=_record_handoff_input_gap,
            run_root=unit.job.run_root,
            attempt_id=unit.job.attempt_root.name)
        irc_gap = False
        if irc_verification is not None:
            handoff["independent_club_verification"] = {
                "path": irc_verification.report_ref["path"],
                "sha256": irc_verification.report_ref["sha256"],
            }
            schemas.validate("handoff", handoff)
            irc_gap = bool(irc_verification.gaps)
            unit.job.events.write("INFERENCE_INDEPENDENT_CLUB_VERIFIED", **irc_verification.counts,
                                  gaps=len(irc_verification.gaps))
        if len(settings.verifier_slots()) > 1:
            club_report = None if irc_verification is None else _read(unit.job.run_root, irc_verification.report_ref)
            results_ref = _write(unit, verifier_results_view.FILE_NAME, verifier_results_view.build(
                run_id=unit.job.run_id, ledger_head_sha256=projection.head, slots=settings.verifier_slots(),
                adjudications=adjudications,
                titles={claim_id: view.claim.statement for claim_id, view in projection.claims.items()},
                club=() if club_report is None else club_report["propositions"],
                chains=verified_chain_manifest["items"]), artifact=SCORES_AND_FINDINGS)
            handoff["verifier_results"] = {"path": results_ref["path"], "sha256": results_ref["sha256"]}
            schemas.validate("handoff", handoff)
        artifact = _write(unit, "inference-review-handoff.json", handoff, artifact=SCORES_AND_FINDINGS)
        if projection.cells:
            _write(
                unit,
                "cells-index.json",
                {
                    "schema": "appsec-review/review-cells-index/1",
                    "run_id": unit.job.run_id,
                    "cell_count": len(projection.cells),
                    "cell_ids": sorted(projection.cells),
                },
                artifact=REVIEW_CELLS,
            )
        gaps = [f"status {handoff['status']}"] if handoff["status"] != "COMPLETE" else []
        if accounting.review_incomplete:
            gaps.append("review_incomplete: no consumer may present this review as complete")
        if club_gap:
            gaps.append("bounded_club: unsettled questions or unmapped nominations; see the protected report")
        if irc_gap:
            gaps.append("independent_review_club: blind verification or upstream club reported coverage gaps")
        if handoff_input_gaps:
            gaps.extend(bounded_gap_messages(handoff_input_gaps, 16))
        unfinished = [text for document in (hunt_packages, lead_packages, *lanes_docs, merged_doc)
                      for text in map(unfinished_gap, document.get("accounting", {}).values()) if text]
        gaps.extend(unfinished)
        origin, config_ref = audit.trusted_origin(unit, scope, artifact, settings.decision_audit)
        inputs = audit.AuditInputs(
            handoff=artifact, ledger=ledger_out["ledger"], projection=ledger_out["projection"],
            lanes=tuple(unit.output(f"{lane}_review.teams")["artifact"] for lane in ("lead", "hunt")),
            package_sets=tuple(unit.output(f"packages.assemble_{lane}_packages")["artifact"]
                               for lane in ("lead", "hunt")),
            adjudications=unit.output("adjudicate.apply_policy")["artifact"],
            scores=unit.output("scoring.score_claims")["artifact"], triage=triage_out["artifact"],
            additional_expected_cells=chain_cells(unit),
            verification_inputs=(config_ref, unit.output("scope.accept_manifest")["artifact"]))
        # The audit reads the published files itself: none of these documents is held next to its copy.
        del (merged, completeness_doc, adjudications, merged_doc, scores, documents, verified_chain_manifest,
             hunt_packages, lead_packages, matrix, triage_doc, lanes_docs, briefs, candidates, excluded_doc,
             sast_terminal_doc)
        audit_gap = False
        try:
            published_audit = audit.publish_decision_audit(
                run_root=unit.job.run_root, attempt_root=unit.job.attempt_root, origin=origin, scope=scope,
                collection=triaged_collection(unit, scope) if settings.decision_audit.enabled else None,
                inputs=inputs, settings=settings.decision_audit)
        except audit.AuditUnavailable as exc:
            published_audit = audit.publish_descriptor(
                run_root=unit.job.run_root, attempt_root=unit.job.attempt_root, origin=origin,
                settings=settings.decision_audit, unavailable_reason=exc.reason)
            audit_gap = exc.reason != "disabled"
            if audit_gap:
                gaps.append(f"decision_audit_{exc.reason}: protected audit unavailable ({str(exc)[:200]})")
            unit.job.events.write("INFERENCE_REVIEW_DECISION_AUDIT_UNAVAILABLE",
                                  reason=exc.reason, detail=str(exc)[:200])
        _mirror_decision_audit_outputs(unit)
        unit.job.events.write("INFERENCE_REVIEW_PUBLISHED", status=handoff["status"],
                              review_incomplete=accounting.review_incomplete, claim_count=accounting.claims_total,
                              finding_count=len(findings), ledger_head_sha256=projection.head)
        from appsec_review.reporting.live_issue_trackers import safe_refresh_run_issue_trackers

        safe_refresh_run_issue_trackers(
            unit.job.run_root,
            repository_root=repo(unit),
            stage_hint="isr.publish_handoff",
            risk_exceptions=TrackerExceptions.of(job_policy(unit), exceptions_record, findings_decided=False),
        )
        return {"schema": SCHEMA, "artifact": artifact, "status": handoff["status"],
                "review_incomplete": accounting.review_incomplete, "ledger_head_sha256": projection.head,
                "item_count": accounting.claims_total, "gaps": gaps,
                "terminal_status": "SUCCEEDED"
                if handoff["status"] == "COMPLETE" and not audit_gap and not club_gap and not irc_gap and not handoff_input_gaps
                and not unfinished
                else "COMPLETED_WITH_GAPS",
                **({"independent_club_verification": irc_verification.report_ref}
                   if irc_verification is not None else {}),
                **published_audit.unit_output()}

    def verify_club_propositions(unit: UnitContext) -> Mapping[str, Any]:
        from . import independent_club_bridge

        attempt_key = Path(unit.job.attempt_root).resolve()
        with club_preverify_lock:
            bg_entry = club_preverify_futures.pop(attempt_key, None)
        if bg_entry is not None:
            bg_pool, bg_fut = bg_entry
            try:
                preverify_out = bg_fut.result()
            finally:
                bg_pool.shutdown(wait=True)
        else:
            scope = _scope(unit)
            settings = _settings(unit)
            repo_root = repo(unit)
            preverify_out = independent_club_bridge.preverify_independent_club_propositions(
                unit=unit,
                scope=scope,
                settings=settings,
                repository_root=repo_root,
                infer=infer or _default_infer(),
                schemas=SchemaSet(repo_root / SCHEMA_DIRECTORY),
                issue_gate=_attempt_issue_gate(unit),
                open_sources=_open_function_sources(unit, scope),
            )
        if preverify_out is None:
            return {"enabled": False, "propositions_total": 0, "gaps": [], "terminal_status": "SUCCEEDED"}
        from appsec_review.reporting.live_issue_trackers import safe_refresh_run_issue_trackers

        safe_refresh_run_issue_trackers(
            unit.job.run_root,
            repository_root=repo(unit),
            stage_hint="isr.club_verification",
            risk_exceptions=review_tracker_exceptions(unit),
        )
        return preverify_out

    # Neither review starts paying before both lanes have their packages.
    assembled = ("packages.assemble_lead_packages", "packages.assemble_hunt_packages")
    units = (
        Unit("scope.accept_manifest", _required(accept)),
        Unit("scope.assemble_scope", _required(assemble_scope), ("scope.accept_manifest",)),
        Unit("triage.lead_severity", _required(triage_leads), ("scope.assemble_scope",)),
        Unit("packages.plan_hunt_campaign", _required(plan_hunt_campaign), ("triage.lead_severity",)),
        Unit("packages.assemble_lead_packages", _required(assemble(Lane.LEAD)), ("packages.plan_hunt_campaign",)),
        Unit("packages.assemble_hunt_packages", _required(assemble(Lane.HUNT)), ("packages.plan_hunt_campaign",)),
        Unit("lead_review.teams", review(Lane.LEAD), assembled),
        Unit("hunt_review.teams", review(Lane.HUNT), assembled),
        Unit("club_verification.verify_propositions", verify_club_propositions, ("scope.accept_manifest",)),
        Unit("merge.claims", merge, ("lead_review.teams", "hunt_review.teams")),
        Unit("adjudicate.apply_policy", adjudicate_unit, ("merge.claims",)),
        Unit("scoring.score_claims", score, ("adjudicate.apply_policy",)),
        Unit("attack_chains.compose_candidates", chain_compose, ("scoring.score_claims",)),
        Unit("attack_chains.refute_edges", chain_challenge("refuter"), ("attack_chains.compose_candidates",)),
        Unit("attack_chains.verify_weakest_links", chain_challenge("weakest_link_verifier"), ("attack_chains.refute_edges",)),
        Unit("completeness.audit", completeness, ("attack_chains.verify_weakest_links",)),
        Unit("publication.publish_claim_ledger", publish_ledger, ("completeness.audit",)),
        Unit("publication.compare_approved_questions", compare_approved_questions, ("publication.publish_claim_ledger",)),
        Unit(
            "publication.publish_handoff",
            publish_handoff,
            ("publication.compare_approved_questions", "club_verification.verify_propositions"),
        ),
    )

    def validate(context, _result) -> None:
        if tuple(context.config.steps) != tuple(TOPOLOGY):
            raise ValueError("inference security review topology does not match configuration")
        for step, tasks in TOPOLOGY.items():
            if tuple(context.config.step(step).tasks) != tasks:
                raise ValueError(f"inference security review task order mismatch: {step}")
        if not isinstance(context.config.typed_settings, InferenceSecurityReviewSettings):
            raise ValueError("job_inference_security_review settings are not typed")

    unit_executor = UnitExecutor(units)

    def execute_units(context) -> dict[str, Any]:
        try:
            return unit_executor.execute(context)
        finally:
            _cleanup_club_preverify(context.attempt_root)
            _cleanup_cross_lane_semaphore(context.attempt_root)
            _cleanup_issue_gate(context.attempt_root)

    return Job(
        JOB_ID,
        "inference_security_review",
        execute_units,
        input_validators=(validate,),
        schema_identity=SCHEMA,
        units=units,
        produces=PRODUCES,
        consumes=CONSUMES,
        schedule_after=("job_document_issue_analysis",),
        dispatch=DispatchClass.REVIEW_GRAPH,
        target_access=TargetAccess.ACCEPTED_EVIDENCE,
        always_execute=False,
        propagate_handoff=True,
    )
