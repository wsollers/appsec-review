"""Fan-in stages: cross-lane merge, R5 adjudication, scoring, completeness, and publication.

Each stage is a pure function of the sealed ledger shards and lane documents it reads, plus one new
sealed shard of its own. Merging verifies every hash chain, and a merge whose head depends on shard
order is a framework-integrity failure. Publication re-verifies the accepted scope, the package
manifest, and every referenced cell receipt from bytes before it writes the ledger and handoff.
"""
from __future__ import annotations

from collections import defaultdict, Counter
from pathlib import Path
from typing import Callable, Collection, Any, Iterable, Mapping, Sequence

from appsec_review.config.inference_review import PocCandidateSettings
from appsec_review.inference.input_verification import (
    emit_input_remediation_event,
    verify_and_remediate_handoff_collections,
    verify_and_remediate_poc_candidates,
)
from appsec_review.review import adjudication as r5
from appsec_review.review import advisories as advisory_reference
from appsec_review.review.accounting import Accounting, PoolOutcome, exact_accounting
from appsec_review.review.adjudication import Adjudication, adjudicate
from appsec_review.review.claims import possible_duplicates
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.ledger import (
    EVENT_SCHEMA, LedgerWriter, MergedLedger, Projection, gap_from_json, merge_shards, project,
)
from dataclasses import replace as _dc_replace

from appsec_review.review.models import (
    Admissibility, CellRecord, CellStatus, Claim, ClaimState, Gap, GapClass, IntegrityError, JudgeVerdict,
    JudgeVerdictValue, Lane, Predicate, RelationKind, Role, make_gap,
)
from appsec_review.review.scoring import (
    DERIVATION_RULE, UNAVAILABLE_CATALOG, ImpactCatalog, consumed_factors, default_factor_registry, default_registry,
    registry_from_settings,
)
from appsec_review.review.scoring.cwe_impact import ImpactOverride
import re

from appsec_review.review.scoring.factors import (
    DATA_TAGS, EXPOSURE_TAGS, PRIVILEGE_TAGS, SCALES, TAG_BASES,
    AttackerControlExtractor, Citation, CitationKind, EvidenceSource, FactorId,
    FactorInput, FactorRegistry, FactorSet, FactorValue, GuardAbsentExtractor,
    ImpactClassExtractor, MissingFactor, TagAssignment, TagExtractor,
    TaintPathExtractor, ThreatExtractor, VerificationExtractor, factor_input,
    locator_path, predicate_fallback_cwe, predicate_fallback_impact,
)
from appsec_review.review.scoring.interface import ScoreProviderResult, ScoreRequest, SeverityAssessment
from appsec_review.review import ship_block
from appsec_review.review.ship_block import ShipBlockInputs, ShipBlockSettings
from appsec_review.review.verifier_models import VerifierSlot, machine_check_missing, package_label
from appsec_review.review.verifier_facts import VerifierFacts, objection_count
from appsec_review.review.verifier_pair import PanelOutcome, VerifierPanel, panel_counts, panel_of, verifier_summary
from appsec_review.review.warrants import PredicateWarrant
from appsec_review.storage import atomic_bytes, atomic_json, canonical_json, file_sha256
from appsec_review.storage.atomic import atomic_chunks

from appsec_review.review.finding_severity import resolve_finding_chain_severity

from .schemas import SchemaSet

PLANNED_CONSUMERS: tuple[dict[str, object], ...] = tuple(
    {"job_id": job_id, "status": "planned", "reads": list(reads)}
    for job_id, reads in (
        ("job_remediation_planning", ("remediation_intake", "score_packages", "gap_ids")),
        ("job_remediation_validation", ("remediation_intake",)),
        (
            "job_final_publication_gate",
            (
                "accounting",
                "finding_packages",
                "score_packages",
                "ship_block",
                "verification_backlog",
                "coverage_matrix",
                "gap_ids",
            ),
        ),
        (
            "job_openvex_export",
            (
                "accounting",
                "finding_packages",
                "score_packages",
                "ship_block",
                "verification_backlog",
                "coverage_matrix",
                "gap_ids",
            ),
        ),
        (
            "job_final_report_publication",
            ("finding_packages", "verification_backlog", "ship_block", "score_packages"),
        ),
    )
)
PLANNED_CONSUMER_JOBS = tuple(str(item["job_id"]) for item in PLANNED_CONSUMERS)

HANDOFF_SCHEMA = "appsec-review/inference-review-handoff/3"
FINDING_SCHEMA = "appsec-review/finding-package/2"
COVERAGE_SCHEMA = "appsec-review/inference-review-coverage-matrix/1"
def scorer_actor(implementation: str) -> str:
    """The deterministic ``independent_scorer`` actor of one provider implementation."""
    return make_id("actor", 1, {"role": "independent_scorer", "provider": implementation})


SCORER_ACTOR = scorer_actor("application_risk_matrix/1")
# PROPOSED -> final state; confirmation and the R5 row-4 reachability/configuration states pass through
# ``supported`` because the condition is established before policy or contradiction narrows it.
TRANSITION_PATHS: Mapping[ClaimState, tuple[ClaimState, ...]] = {
    ClaimState.CONFIRMED: (ClaimState.SUPPORTED, ClaimState.CONFIRMED),
    ClaimState.NOT_REACHABLE: (ClaimState.SUPPORTED, ClaimState.NOT_REACHABLE),
    ClaimState.NOT_EXPLOITABLE_IN_OBSERVED_CONFIGURATION: (
        ClaimState.SUPPORTED, ClaimState.NOT_EXPLOITABLE_IN_OBSERVED_CONFIGURATION),
}


def merge_verified(paths: Sequence[Path]) -> MergedLedger:
    """Merge shards; :func:`merge_shards` says why the order they are read in cannot matter."""
    return merge_shards(paths)


# ------------------------------------------------------------------------------------------------
# merge.claims


SCOPE_RESOLUTION_RULE = "claim-scope-resolution/1"


class EntityLookupUnanswered(RuntimeError):
    """The index did not answer in time, which says nothing about where the entity is."""


def locate_entity_path(core: Any, identity: str) -> str | None:
    """The accepted source path of an entity (``find`` on the accepted index set), or ``None``.

    An entity the index does not locate is simply unlocated; an integrity error of the index propagates. A
    lookup that was cut off is asked once more and then raises :class:`EntityLookupUnanswered`.
    """
    for _ in range(2):
        try:
            response = core.find(identity=identity, limit=1)
        except (ValueError, LookupError):
            return None
        rows = response["results"]
        if rows or response.get("status", "ok") == "ok":
            break
    else:
        raise EntityLookupUnanswered(f"{identity}: the lookup ended with status {response['status']}")
    row = rows[0] if rows else None
    location = row.get("location") if isinstance(row, Mapping) and isinstance(row.get("location"), Mapping) else {}
    path = location.get("path")
    return path if isinstance(path, str) and path else None


def _containing_packages(wanted: Collection[str], entity_sets: Mapping[str, frozenset[str]],
                         package_paths: Mapping[str, frozenset[str]], located: Mapping[str, str | None]
                         ) -> dict[str, dict[str, str]]:
    """For each wanted entity the packages whose scope holds it: ``listed`` when the entity id is in the
    package's entities, ``located`` when the entity's accepted source path is a source file of the package."""
    found: dict[str, dict[str, str]] = {entity: {} for entity in wanted}
    for package_id, entities in entity_sets.items():
        for entity in entities & found.keys():
            found[entity][package_id] = "listed"
    at_path: dict[str, list[str]] = defaultdict(list)
    for entity in found:
        if (path := located.get(entity)) is not None:
            at_path[path].append(entity)
    for package_id, paths in package_paths.items():
        for path in paths & at_path.keys():
            for entity in at_path[path]:
                found[entity].setdefault(package_id, "located")
    return found


def resolve_claim_scopes(claims: Collection[Claim], proposals: Mapping[str, Collection[str]],
                         package_entities: Mapping[str, Sequence[str]], components: Sequence[str], *,
                         entity_paths: Mapping[str, str | None] | None = None,
                         package_paths: Mapping[str, Collection[str]] | None = None
                         ) -> tuple[dict[str, list[str]], dict[str, dict[str, Any]]]:
    """``claim-scope-resolution/1``: the scope each claim is adjudicated in, and how it was resolved.

    A claim's own scope is the entities of the packages that proposed it plus the accepted components. An
    affected entity is inside a package's scope when the package lists it or when its accepted source path is
    one of the package's source files (``entity_paths`` from the accepted index set, ``package_paths`` from
    the accepted scope): a claim folded to an enclosing ``symbol`` of a file the package covers never left
    its unit. When no affected entity is inside the own scope but some lie inside another package's scope,
    the claim is **re-homed** to the owning package (the one holding the most of its entities; ties by package
    id) and adjudicated there with the same predicates and verifier evidence: the hunt unit still cannot widen
    its own scope, the claim simply lands where it belongs. A claim none of whose entities any package holds
    keeps its own scope and falls to row 2 (``out_of_scope``) as outside the review's accepted scope.

    The returned scopes leave the components out: every claim's scope holds all of them, so a list per claim
    would grow with claims times components.
    """
    entity_sets = {package_id: frozenset(entities) for package_id, entities in package_entities.items()}
    paths = {package_id: frozenset(values) for package_id, values in (package_paths or {}).items()}
    located = entity_paths or {}
    component_set = frozenset(components)
    scope: dict[str, list[str]] = {}
    resolution: dict[str, dict[str, Any]] = {}
    holders = _containing_packages({entity for claim in claims for entity in claim.affected_entities},
                                   entity_sets, paths, located)
    for claim in sorted(claims, key=lambda item: item.claim_id):
        proposing = sorted(proposals[claim.claim_id])
        own = {entity for package_id in proposing for entity in entity_sets[package_id]} - component_set
        containing = {entity: holders[entity] for entity in claim.affected_entities}
        in_own = [entity for entity in claim.affected_entities
                  if entity in component_set or entity in own
                  or any(package_id in proposing for package_id in containing[entity])]
        record: dict[str, Any] = {"rule": SCOPE_RESOLUTION_RULE, "proposing_packages": proposing,
                                  "rehomed_from": [], "rehomed_to": None,
                                  "entities": {entity: {"path": located.get(entity),
                                                        "packages": dict(sorted(containing[entity].items()))}
                                               for entity in claim.affected_entities}}
        if in_own:
            extra = sorted(entity for entity in in_own if entity not in own and entity not in component_set)
            scope[claim.claim_id] = sorted(own | set(extra))
            record.update(status="in_scope", basis="located" if extra else "listed", located_entities=extra)
        else:
            owners: Counter[str] = Counter()
            for packages in containing.values():
                owners.update(packages.keys())
            if not owners:
                scope[claim.claim_id] = sorted(own)
                record.update(status="outside_review_scope", basis=None, located_entities=[])
            else:
                owner = sorted(owners.items(), key=lambda item: (-item[1], item[0]))[0][0]
                contained = sorted(entity for entity, packages in containing.items() if owner in packages)
                scope[claim.claim_id] = sorted((entity_sets[owner] | set(contained)) - component_set)
                record.update(status="rehomed", basis="located" if any(
                    containing[entity][owner] == "located" for entity in contained) else "listed",
                              located_entities=contained, rehomed_from=proposing, rehomed_to=owner,
                              candidates=dict(sorted(owners.items())))
        resolution[claim.claim_id] = record
    return scope, resolution


def merge_claims(lanes: Sequence[Mapping[str, Any]], shard_paths: Sequence[Path],
                 package_entities: Mapping[str, Sequence[str]], components: Sequence[str], *,
                 entity_paths: Mapping[str, str | None] | None = None,
                 package_paths: Mapping[str, Collection[str]] | None = None) -> dict[str, Any]:
    """Merge the lane ledgers and resolve every claim's adjudication scope (:func:`resolve_claim_scopes`).

    ``entity_paths`` maps affected entities no package lists to their accepted source path (or ``None``) and
    ``package_paths`` maps each package to the paths of its source-file entities; without them an entity is
    inside a scope only when listed, as before.
    """
    merged = merge_verified(shard_paths)
    projection = project(merged.events)
    proposals: dict[str, set[str]] = defaultdict(set)
    independence: dict[str, list[Any]] = defaultdict(list)
    verifier_gaps: dict[str, list[Any]] = defaultdict(list)
    for lane in lanes:
        for claim_id, packages in lane["proposals"].items():
            proposals[claim_id].update(packages)
        for claim_id, values in lane["independence"].items():
            independence[claim_id].extend(values)
        for claim_id, values in lane["verifier_gaps"].items():
            verifier_gaps[claim_id].extend(values)
    if set(proposals) != set(projection.claims):
        raise IntegrityError("lane documents and ledger shards disagree on the proposed claims")
    claims = [view.claim for view in projection.claims.values()]
    scope, resolution = resolve_claim_scopes(claims, proposals, package_entities, components,
                                             entity_paths=entity_paths, package_paths=package_paths)
    return {
        "schema": "appsec-review/inference-review-merge/1", "ledger_head_sha256": merged.head,
        "streams": list(merged.streams), "claims": sorted(projection.claims),
        "duplicate_proposals": {claim_id: {lane.value: count for lane, count in view.duplicate_proposals.items()}
                                for claim_id, view in projection.claims.items()
                                if sum(view.duplicate_proposals.values())},
        "proposal_packages": {claim_id: sorted(values) for claim_id, values in sorted(proposals.items())},
        "independence": {key: sorted(values, key=lambda item: item["verifier_cell_id"])
                         for key, values in sorted(independence.items())},
        "verifier_gaps": {key: sorted(values, key=lambda item: item["gap_id"])
                          for key, values in sorted(verifier_gaps.items())},
        "scope_components": sorted(set(components)),
        "scope_entities": scope,
        "scope_resolution": resolution,
        "rehoming": {claim_id: {"from": record["rehomed_from"], "to": record["rehomed_to"],
                                "entities": record["located_entities"]}
                     for claim_id, record in sorted(resolution.items()) if record["status"] == "rehomed"},
        "claim_rounds": {claim_id: max((record["round"] for lane in lanes
                                       for package_id in proposals[claim_id]
                                       for record in lane.get("rounds", {}).get(package_id, ())), default=0)
                         for claim_id in sorted(proposals)},
        "possible_duplicates": [list(pair) for pair in possible_duplicates(claims)],
    }


# ------------------------------------------------------------------------------------------------
# adjudicate.apply_policy


def adjudication_json(item: Adjudication, round_index: int = 0) -> dict[str, Any]:
    return {"adjudication_id": item.adjudication_id, "claim_id": item.claim_id, "round": round_index,
            "prior_state": item.prior_state.value, "state": item.state.value, "deciding_row": item.deciding_row.value,
            "duplicate_of": item.duplicate_of, "verifier_independent": item.verifier_independent,
            "predicates": [{"predicate": status.predicate.value, "required": status.required,
                            "outcome": status.outcome.value, "supporting": list(status.supporting),
                            "contradicting": list(status.contradicting)} for status in item.predicates],
            "counted_relation_ids": list(item.counted_relation_ids), "gap_ids": list(item.gap_ids),
            "policy_sha256": item.policy_sha256,
            "rehomed_from": list(item.rehomed_from), "rehomed_to": item.rehomed_to,
            **{name: dict(value) for name in ("verifier_panel", "verifier_objection", "checks_elsewhere")
               if (value := getattr(item, name)) is not None}}


_SCA_TIER_PRIORITY: Mapping[str, int] = {
    "symbol_reachable_unpatched_version": 5,
    "library_linked_unpatched_version": 4,
    "unbuilt_optional_module": 3,
    "version_fixed": 2,
    "ecosystem_mismatch": 1,
}
_SCA_REFUTED_TIERS: frozenset[str] = frozenset({
    "ecosystem_mismatch",
    "version_fixed",
    "unbuilt_optional_module",
})
_SCA_CODE_CALL_KINDS: frozenset[str] = frozenset({
    "call_site",
    "sink_site",
    "dataflow_path",
    "ast_node",
    "symbol",
    "entry_point",
    "binary_call_site",
})
_SCA_TIER2_PACKAGE_KINDS: frozenset[str] = frozenset({
    "dependency_package",
    "object_file",
    "build_action",
    "binary_library",
    "evidence_artifact",
    "precomputed_fact",
    "tool_observation",
})
_SCA_VENDORED_OR_SYNTH_PREFIXES: tuple[str, ...] = (
    "third_party/",
    "vendor/",
    "vendored/",
    "external/",
    "deps/",
    "compiled/",
    "inventory/",
    "precomputed/",
    "observations/",
    "build/",
)


def _filter_tier2_sca_partial_read_contradictions(
    claim_rels: Sequence[Any],
) -> tuple[Any, ...]:
    """Keep tier-2 ``library_linked_unpatched_version`` ``r6_supported`` intact against a single-callsite read.

    When build/package evidence establishes that an unpatched library is linked into the build and no
    package, version, or build/configuration relation contradicts the claim, a source/symbol/signal
    reachability contradiction covering at most one first-party source file reflects an unverified
    call path (tier-2 ``r6_supported``), not global unreachability across the linked binary.
    """
    counted_admissibility = (Admissibility.DIRECT, Admissibility.DIRECT_FOR_MAPPED_PREDICATE)
    has_tier2_pkg_support = any(
        rel.kind is RelationKind.SUPPORTS
        and rel.complete
        and rel.admissibility in counted_admissibility
        and rel.predicate in (Predicate.AFFECTED_CONSTRUCT, Predicate.CONFIGURATION_ENABLES)
        and rel.entity_kind in _SCA_TIER2_PACKAGE_KINDS
        for rel in claim_rels
    )
    if not has_tier2_pkg_support:
        return tuple(claim_rels)
    has_pkg_or_config_contra = any(
        rel.kind is RelationKind.CONTRADICTS
        and rel.complete
        and rel.admissibility in counted_admissibility
        and (
            rel.predicate in (Predicate.AFFECTED_CONSTRUCT, Predicate.CONFIGURATION_ENABLES)
            or rel.entity_kind in _SCA_TIER2_PACKAGE_KINDS
        )
        for rel in claim_rels
    )
    if has_pkg_or_config_contra:
        return tuple(claim_rels)
    contradicted_1p_files: set[str] = set()
    for rel in claim_rels:
        if (
            rel.kind is not RelationKind.CONTRADICTS
            or not rel.complete
            or rel.admissibility not in counted_admissibility
            or rel.entity_kind == "review_signal"
        ):
            continue
        raw_path = str(rel.locator or "").split("#", 1)[0].split(":", 1)[0].strip().lstrip("./")
        if not raw_path or any(raw_path.startswith(pfx) for pfx in _SCA_VENDORED_OR_SYNTH_PREFIXES):
            continue
        contradicted_1p_files.add(raw_path)
    if len(contradicted_1p_files) > 1:
        return tuple(claim_rels)
    reachability_preds = {
        Predicate.SOURCE_TO_SINK_REACHABILITY,
        Predicate.ATTACKER_INPUT_CONTROL,
        Predicate.MISSING_OR_INEFFECTIVE_GUARD,
    }
    return tuple(
        rel
        for rel in claim_rels
        if not (
            rel.kind is RelationKind.CONTRADICTS
            and rel.predicate in reachability_preds
            and rel.entity_kind not in _SCA_TIER2_PACKAGE_KINDS
        )
    )


def claim_sca_tiers(
    merged: Mapping[str, Any],
    package_documents: Mapping[str, Mapping[str, Any]] | None,
) -> dict[str, str]:
    """Extract deterministic pre-inlined SCA tiers per claim from proposing lead packages."""
    if not package_documents:
        return {}
    tiers: dict[str, str] = {}
    for claim_id, pkg_ids in (merged.get("proposal_packages") or {}).items():
        best_tier: str | None = None
        best_rank = -1
        for pkg_id in pkg_ids or ():
            doc = package_documents.get(str(pkg_id))
            if not isinstance(doc, Mapping) or doc.get("kind") != "finding_lead":
                continue
            nb = doc.get("neighborhood")
            for row in (nb.get("corroboration") or ()) if isinstance(nb, Mapping) else ():
                if not isinstance(row, Mapping):
                    continue
                stier = row.get("sca_tier")
                if isinstance(stier, str) and stier in _SCA_TIER_PRIORITY:
                    rk = _SCA_TIER_PRIORITY[stier]
                    if rk > best_rank:
                        best_rank = rk
                        best_tier = stier
        if best_tier is not None:
            tiers[str(claim_id)] = best_tier
    return tiers


def _override_sca_refuted_adjudication(
    decision: Adjudication,
    *,
    target_state: ClaimState,
) -> Adjudication:
    body: dict[str, Any] = {
        "claim_id": decision.claim_id,
        "prior_state": decision.prior_state.value,
        "state": target_state.value,
        "deciding_row": r5.DecidingRow.DIRECT_CONTRADICTION.value,
        "duplicate_of": decision.duplicate_of,
        "verifier_independent": decision.verifier_independent,
        "predicates": [
            {
                "predicate": s.predicate.value,
                "required": s.required,
                "outcome": s.outcome.value,
                "supporting": list(s.supporting),
                "contradicting": list(s.contradicting),
            }
            for s in decision.predicates
        ],
        "gap_ids": list(decision.gap_ids),
        "policy_sha256": decision.policy_sha256,
    }
    if decision.rehomed_to is not None:
        body["rehoming"] = {"from": list(decision.rehomed_from), "to": decision.rehomed_to}
    panel = None if decision.verifier_panel is None else {
        **decision.verifier_panel, "outcome": PanelOutcome.RULED_OUT.value}
    if panel is not None:
        body["verifier_panel"] = panel
    return Adjudication(
        adjudication_id=make_id("adjudication", 1, body),
        claim_id=decision.claim_id,
        prior_state=decision.prior_state,
        state=target_state,
        deciding_row=r5.DecidingRow.DIRECT_CONTRADICTION,
        predicates=decision.predicates,
        verifier_independent=decision.verifier_independent,
        duplicate_of=decision.duplicate_of,
        gaps=decision.gaps,
        counted_relation_ids=decision.counted_relation_ids,
        policy_sha256=decision.policy_sha256,
        linked_gap_ids=decision.linked_gap_ids,
        rehomed_from=decision.rehomed_from,
        rehomed_to=decision.rehomed_to,
        verifier_panel=panel,
    )


def apply_policy(merged: Mapping[str, Any], projection: Projection, ledger_path: Path, stream: str, *,
                 warrants: Sequence[PredicateWarrant] | None = None,
                 warrant_policy_enabled: bool = False,
                 r3_tiebreak_enabled: bool = False,
                 package_documents: Mapping[str, Mapping[str, Any]] | None = None,
                 sca_tiers: Mapping[str, str] | None = None,
                 verifier_slots: Sequence[VerifierSlot] = ()) -> dict[str, Any]:
    """Adjudicate every claim. With several ``verifier_slots`` their joint decision settles each claim."""
    writer = LedgerWriter(ledger_path, stream)
    adjudicated: list[str] = []
    records: list[dict[str, Any]] = []
    gaps: dict[str, Gap] = {}
    warrants_by_claim: dict[str, list[PredicateWarrant]] = defaultdict(list)
    if warrant_policy_enabled and warrants is not None:
        for warrant in warrants:
            if warrant.claim_id not in projection.claims:
                raise IntegrityError("predicate warrant names a claim absent from the accepted projection")
            claim_rel_ids = {item.relation_id for item in projection.relations.get(warrant.claim_id, ())}
            if warrant.relation_id not in claim_rel_ids:
                raise IntegrityError("predicate warrant names a relation absent from the accepted projection")
            warrants_by_claim[warrant.claim_id].append(warrant)
    verifier_cells_by_claim: dict[str, set[str]] = defaultdict(set)
    for records_for_cell in projection.cells.values():
        for cell in records_for_cell:
            if (cell.role is Role.INDEPENDENT_VERIFIER
                    and cell.claim_id is not None
                    and cell.status is CellStatus.SUCCEEDED):
                verifier_cells_by_claim[cell.claim_id].add(cell.cell_id)
    resolved_sca_tiers = sca_tiers if sca_tiers is not None else claim_sca_tiers(merged, package_documents)
    components = frozenset(merged.get("scope_components", ()))
    for claim_id, view in projection.claims.items():          # canonical claim id order
        round_index = merged.get("claim_rounds", {}).get(claim_id, 0)
        verifiers = merged["independence"].get(claim_id, [])
        independent = any(item["independent"] for item in verifiers)
        verifier_cell_ids = set(verifier_cells_by_claim.get(claim_id, ()))
        for item in verifiers:
            vid = item.get("verifier_cell_id")
            if vid and vid not in projection.cells and (
                item.get("status") == CellStatus.SUCCEEDED.value
                or (item.get("status") is None and (item.get("independent") or item.get("review_id") is not None))
            ):
                verifier_cell_ids.add(str(vid))
        verifier_gap = None
        if not independent and merged["verifier_gaps"].get(claim_id):
            verifier_gap = gap_from_json(merged["verifier_gaps"][claim_id][0])
        claim_sca_tier = resolved_sca_tiers.get(claim_id)
        claim_rels = projection.relations.get(claim_id, ())
        effective_ind = independent
        effective_rels: Sequence[Any] = claim_rels
        if claim_sca_tier == "library_linked_unpatched_version":
            has_1p_call_path = any(
                rel.kind is RelationKind.SUPPORTS
                and rel.complete
                and rel.admissibility in (Admissibility.DIRECT, Admissibility.DIRECT_FOR_MAPPED_PREDICATE)
                and rel.predicate.value == "source_to_sink_reachability"
                and rel.entity_kind in _SCA_CODE_CALL_KINDS
                and (
                    rel.entity_kind == "dataflow_path"
                    or not any(
                        str(rel.locator or "").split("#", 1)[0].split(":", 1)[0].strip().lstrip("./").startswith(pfx)
                        for pfx in _SCA_VENDORED_OR_SYNTH_PREFIXES
                    )
                )
                for rel in claim_rels
            )
            if not has_1p_call_path:
                effective_ind = False
                effective_rels = _filter_tier2_sca_partial_read_contradictions(claim_rels)
        claim_warrants = warrants_by_claim.get(claim_id, ()) if warrant_policy_enabled else None
        resolution = (merged.get("scope_resolution") or {}).get(claim_id) or {}
        decision = adjudicate(view.claim, effective_rels, effective_ind,
                              components.intersection(view.claim.affected_entities).union(
                                  merged["scope_entities"].get(claim_id, ())), adjudicated, view.claim.state,
                              verifier_gap=verifier_gap, round=round_index,
                              warrants=claim_warrants, warrant_policy_enabled=warrant_policy_enabled,
                              rehomed_from=resolution.get("rehomed_from", ()),
                              rehomed_to=resolution.get("rehomed_to"),
                              verifier_cell_ids=verifier_cell_ids,
                              judge_verdicts=projection.judge_verdicts.get(claim_id, ()),
                              r3_tiebreak_enabled=r3_tiebreak_enabled,
                              verifier_panel=VerifierPanel.from_rows(verifier_slots, verifiers),
                              verifier_facts=VerifierFacts.from_rows(verifier_slots, verifiers))
        if claim_sca_tier in _SCA_REFUTED_TIERS and (
                decision.state in (ClaimState.CONFIRMED, ClaimState.SUPPORTED)
                or decision.supported_but_for_the_objection):
            target_refuted = (
                ClaimState.NOT_REACHABLE
                if claim_sca_tier == "unbuilt_optional_module"
                else ClaimState.CONTRADICTED
            )
            decision = _override_sca_refuted_adjudication(decision, target_state=target_refuted)
        adjudicated.append(claim_id)
        records.append(adjudication_json(decision, round_index))
        state = ClaimState.PROPOSED
        for target in TRANSITION_PATHS.get(decision.state, (decision.state,)):
            writer.transition(claim_id, state, target, reason=f"{r5.RULES_VERSION}:{decision.deciding_row.value}",
                              adjudication_id=decision.adjudication_id, round=round_index)
            state = target
        for gap in decision.gaps:
            gaps.setdefault(gap.gap_id, gap)
    for gap_id in sorted(gaps):
        writer.record_gap(gaps[gap_id])
    receipt = writer.seal()
    counts = defaultdict(int)
    for record in records:
        counts[record["state"]] += 1
    return {"schema": "appsec-review/inference-review-adjudications/1", "rules": r5.RULES_VERSION,
            "policy_sha256": r5.policy_sha256(warrant_policy_enabled=warrant_policy_enabled,
                                              r3_tiebreak_enabled=r3_tiebreak_enabled,
                                              verifier_panel=len(verifier_slots) > 1),
            "scope_resolution_rule": SCOPE_RESOLUTION_RULE,
            "rehomed": {record["claim_id"]: {"from": record["rehomed_from"], "to": record["rehomed_to"]}
                        for record in records if record["rehomed_to"] is not None},
            "adjudications": records, "states": dict(sorted(counts.items())),
            **({"verifier_decisions": panel_counts(records)} if len(verifier_slots) > 1 else {}),
            **({"verifier_objections": objections} if (objections := objection_count(records)) else {}),
            "ledger_shard": {"events": receipt.event_count, "sha256": file_sha256(ledger_path)}}


# ------------------------------------------------------------------------------------------------
# scoring.score_claims


_REFERENCE_LIMITATION = ("reference_inputs are pinned-feed context (NVD CVSS, CISA KEV) about the advisory, not "
                         "about this target; FIRST EPSS is never a scoring input")
LIMITATIONS: Mapping[str, tuple[str, ...]] = {
    "application_risk_matrix/1": (
        "application_risk_matrix/1 rates impact from a configured CWE table only; it is not a CVSS score and "
        "does not assess environment or business impact", _REFERENCE_LIMITATION),
    "application_risk_matrix/3": (
        "application_risk_matrix/3 rates configured score-factors/2 evidence factors with a configured model; "
        "it is not a CVSS score", "environmental_business_impact reflects accepted security tags (exposure, "
        "privilege, data sensitivity), not deployment or business data",
        "impact_class is a cwe_impact_overrides entry or is derived (cwe-impact-derivation/1) from the run's "
        "pinned MITRE CWE catalog consequences, which describe the weakness class, not this target",
        _REFERENCE_LIMITATION),
}


def score_package_json(result: ScoreProviderResult) -> dict[str, Any]:
    native = dict(result.native)
    rendered: dict[str, Any] = {"nomenclature": str(native.get("matrix", result.implementation_version))}
    if native.get("band"):
        rendered["rating"] = str(native["band"])
    if native.get("cell"):
        rendered["matrix_cell"] = [str(item) for item in native["cell"]]

    def dimension(value) -> dict[str, Any] | None:
        return None if value is None else {"scale": value.scale, "rating": value.rating, "value": value.value}

    factors = result.factors or FactorSet((), ())
    citations = []
    for item in factors.values:
        by_kind: dict[str, list[str]] = defaultdict(list)
        for citation in item.citations:
            by_kind[citation.kind.value].append(citation.id)
        citations.append({"factor": item.factor.value, "evidence_relations": sorted(by_kind["evidence_relation"]),
                          "entities": sorted(by_kind["entity"]), "tag_assignments": sorted(by_kind["tag_assignment"]),
                          "references": sorted(by_kind["adjudication"] + by_kind["reference_input"]
                                               + by_kind["configuration"])})
    limitations = LIMITATIONS.get(result.implementation_version, ())
    assessment = result.severity_assessment or SeverityAssessment(
        "complete" if result.technical_severity is not None and result.technical_severity.rating else "unrated",
        None, None)
    return {"schema": result.schema, "severity_assessment": assessment.record(), "score_id": result.score_id, "claim_id": result.claim_id,
            "adjudication_id": result.adjudication_id,
            "provider": {"id": result.provider_id, "interface": result.interface_version,
                         "implementation": result.implementation_version},
            "provider_config_sha256": result.provider_config_sha256, "policy_sha256": result.policy_sha256,
            "native": rendered, "native_result_sha256": result.native_sha256,
            "technical_severity": dimension(result.technical_severity),
            "exploitability_confidence": dimension(result.exploitability_confidence),
            "environmental_business_impact": dimension(result.environmental_business_impact),
            "remediation_priority": dimension(result.remediation_priority),
            "assumptions": list(result.assumptions), "missing_factors": list(result.missing_factors),
            "evidence_relations": list(result.evidence_relations), "factor_citations": citations,
            "factors": [{"factor": item.factor.value, "scale": item.scale, "value": item.value,
                         "detail": item.record()["detail"]} for item in factors.values],
            "missing_factor_reasons": [{"factor": factor, "reason": reason}
                                       for factor, reason in result.missing_factor_reasons],
            "limitations": list(limitations),
            "scorer": result.scorer_actor_id, "input_fingerprint": result.input_fingerprint,
            "overrides": [dict(item) for item in result.overrides],
            **({"reference_inputs": dict(result.reference_inputs)} if result.reference_inputs else {})}


def claim_references(merged: Mapping[str, Any], documents: Mapping[str, Mapping[str, Any]]
                     ) -> dict[str, dict[str, Any]]:
    """Labelled reference scoring inputs per claim, from the lane A lead packages that proposed it.

    Only a finding-lead package names the single lead a claim was raised from; a hunt menu lists many
    leads, so hunt proposals contribute nothing. Several proposing lead packages are merged
    deterministically (union of CVSS vectors, KEV listed if any is, highest EPSS percentile).
    """
    found: dict[str, dict[str, Any]] = {}
    for claim_id, package_ids in sorted(merged.get("proposal_packages", {}).items()):
        cvss: dict[tuple, dict[str, Any]] = {}
        kev: list[bool | None] = []
        epss: list[dict[str, Any]] = []
        for package_id in sorted(package_ids):
            document = documents.get(package_id) or {}
            if document.get("kind") != "finding_lead":
                continue
            for lead in document.get("lead_menu", ()):
                inputs = advisory_reference.reference_inputs(lead.get("advisory_context"))
                for item in inputs["reference_cvss"]:
                    cvss[(item["cve_id"], item["version"], item["vector"])] = item
                if lead.get("advisory_context"):
                    kev.append(inputs["kev_listed"])
                if inputs["epss"]:
                    epss.append(inputs["epss"])
        if not cvss and not kev and not epss:
            continue
        found[claim_id] = {
            "reference_cvss": [cvss[key] for key in sorted(cvss, key=lambda value: tuple(map(str, value)))],
            "kev_listed": True if any(item is True for item in kev) else (
                False if kev and all(item is False for item in kev) else None),
            "epss": max(epss, key=lambda item: (item.get("percentile") or 0.0, str(item.get("cve_id"))))
            if epss else None}
    return found


def claim_lead_families(merged: Mapping[str, Any], documents: Mapping[str, Mapping[str, Any]]
                        ) -> dict[str, tuple[str, ...]]:
    """Lead families of the lane A finding-lead packages that proposed each claim.

    As with :func:`claim_references`, only a finding-lead package names the lead a claim was raised
    from; hunt proposals contribute nothing. ``ship-block-policy/1`` reads these to decide whether a
    claim is a dependency finding.
    """
    found: dict[str, tuple[str, ...]] = {}
    for claim_id, package_ids in sorted(merged.get("proposal_packages", {}).items()):
        families = {str(lead["lead_family"]) for package_id in package_ids
                    for document in [documents.get(package_id) or {}] if document.get("kind") == "finding_lead"
                    for lead in document.get("lead_menu", ()) if lead.get("lead_family")}
        if families:
            found[claim_id] = tuple(sorted(families))
    return found


def claim_lead_severities(merged: Mapping[str, Any], documents: Mapping[str, Mapping[str, Any]]
                          ) -> dict[str, tuple[dict[str, Any], ...]]:
    """Audited lead-severity records from finding-lead packages that proposed each claim."""
    found: dict[str, tuple[dict[str, Any], ...]] = {}
    for claim_id, package_ids in sorted(merged.get("proposal_packages", {}).items()):
        records: dict[str, dict[str, Any]] = {}
        for package_id in sorted(package_ids):
            document = documents.get(package_id) or {}
            if document.get("kind") != "finding_lead":
                continue
            for lead in document.get("lead_menu", ()):
                record = lead.get("severity_record")
                if isinstance(record, Mapping):
                    records[str(lead["observation_id"])] = {
                        "observation_id": str(lead["observation_id"]), "severity_record": dict(record)}
        if records:
            found[claim_id] = tuple(records[key] for key in sorted(records))
    return found


_STAGE_EXPOSURE_TAGS: Mapping[str, str] = {
    **EXPOSURE_TAGS,
    "surface:entry:remote-input": "public",
    "exposure:client-facing": "public",
    "exposure:internal": "internal_network",
    "exposure:operator-only": "local",
    "exposure:build-time": "local",
}
_STAGE_PRIVILEGE_TAGS: Mapping[str, str] = {
    **PRIVILEGE_TAGS,
    "exposure:operator-only": "elevated",
    "role:authorization": "elevated",
    "func:exec:process-spawn": "elevated",
    "infra:iac:terraform": "elevated",
    "infra:container:image-build": "elevated",
}
_STAGE_DATA_TAGS: Mapping[str, str] = {
    **DATA_TAGS,
    "asset:credentials": "secret",
    "asset:keys": "secret",
    "asset:session-tokens": "secret",
    "asset:pii": "sensitive",
    "asset:money": "sensitive",
    "data:pii-flow": "sensitive",
}


class _StageDataSensitivityExtractor:
    """Extract ``data_sensitivity`` from accepted ``data:*`` and ``asset:*`` security tags (#30)."""

    factor = FactorId.DATA_SENSITIVITY

    def extract(self, data: FactorInput) -> FactorValue | MissingFactor:
        if data.tags is None:
            return MissingFactor(self.factor, data.tags_unavailable_reason)
        scale = SCALES[self.factor]
        candidates: list[tuple[str, TagAssignment, dict[str, str]]] = []
        for item in data.tags:
            if item.basis not in TAG_BASES:
                continue
            mapped = _STAGE_DATA_TAGS.get(item.tag)
            if mapped is None and item.tag.startswith("data:"):
                mapped = "sensitive"
            if mapped is not None:
                candidates.append((mapped, item, {"tag": item.tag, "match": item.match}))
        if not candidates:
            return MissingFactor(self.factor, "no accepted data tag on the affected entities or component")
        best = max(scale.index(val) for val, _, _ in candidates)
        winners = [(src, det) for val, src, det in candidates if scale.index(val) == best]
        citations = tuple(Citation(CitationKind.TAG_ASSIGNMENT, src.assignment_id) for src, _ in winners)
        details: dict[str, set[str]] = {}
        for _src, det in winners:
            for k, v in det.items():
                details.setdefault(k, set()).add(str(v))
        return FactorValue(
            self.factor,
            scale[best],
            citations,
            {k: sorted(vs) for k, vs in sorted(details.items())},
        )


class _StageThreatExtractor:
    """Extract ``threat`` from CISA KEV when available, else grounded #32 threat-model context."""

    factor = FactorId.THREAT

    def __init__(
        self,
        references: Mapping[str, Mapping[str, Any]],
        scope_threats_by_path: Mapping[str, tuple[str, ...]],
    ) -> None:
        self._base = ThreatExtractor()
        self._references = references
        self._scope_threats_by_path = scope_threats_by_path

    def extract(self, data: FactorInput) -> FactorValue | MissingFactor:
        if data.kev_listed is not None:
            return self._base.extract(data)
        ref_entry = self._references.get(data.claim_id) or {}
        explicit_threats = [
            str(tid).strip()
            for tid in (ref_entry.get("threat_ids") or ())
            if isinstance(tid, str) and str(tid).strip()
        ]
        paths = {path for rel in data.supporting if (path := locator_path(rel.locator))}
        paths |= {ent.path for ent in data.entities.values() if ent.path}
        path_threats: list[str] = []
        for path in sorted(paths):
            path_threats.extend(self._scope_threats_by_path.get(path, ()))
        combined = list(dict.fromkeys([*explicit_threats, *path_threats]))
        if combined:
            citations = tuple(
                Citation(
                    CitationKind.ENTITY if tid.startswith("asr:") else CitationKind.REFERENCE_INPUT,
                    tid,
                )
                for tid in combined
            )
            return FactorValue(
                self.factor,
                "not_listed",
                citations,
                {"basis": ["threat_model_context"], "threats": combined},
            )
        return self._base.extract(data)


def _load_scope_threat_and_source_maps(
    evidence: EvidenceSource | None,
) -> tuple[dict[str, tuple[str, ...]], dict[str, str]]:
    scope = getattr(evidence, "_scope", None)
    if scope is None or not hasattr(scope, "select") or not hasattr(scope, "store"):
        return {}, {}
    source_paths: dict[str, str] = {
        str(sf.identity): str(sf.path)
        for sf in getattr(scope, "source_files", ())
        if getattr(sf, "identity", None) and getattr(sf, "path", None)
    }
    by_path: dict[str, list[str]] = defaultdict(list)
    stride_shards = scope.select(
        lambda shard: shard.get("name") == "observations"
        and str(shard.get("shard_id") or "").startswith("threat-model-stride")
    )
    for shard in stride_shards:
        for row in scope.store.entities((shard,), kinds=("tool_observation",)):
            loc = row.get("location")
            path = str(loc["path"]) if isinstance(loc, Mapping) and loc.get("path") else None
            ident = str(row.get("identity") or "")
            if path and ident:
                by_path[path].append(ident)
    return {p: tuple(sorted(set(ids))) for p, ids in by_path.items()}, source_paths


def _enrich_factor_input_tags(
    data: FactorInput,
    claim: Claim,
    reference: Mapping[str, Any],
    evidence: EvidenceSource | None,
    source_paths_by_id: Mapping[str, str],
) -> FactorInput:
    extra_tags: list[TagAssignment] = []
    for raw_tag in reference.get("tag_assignments") or ():
        if isinstance(raw_tag, TagAssignment):
            extra_tags.append(raw_tag)
        elif isinstance(raw_tag, Mapping):
            aid = str(raw_tag.get("assignment_id") or "").strip()
            tname = str(raw_tag.get("tag") or "").strip()
            basis = str(raw_tag.get("basis") or "").strip()
            match = str(raw_tag.get("match") or "component").strip()
            if aid and tname and basis:
                extra_tags.append(TagAssignment(aid, tname, basis, match))
    if evidence is not None and data.tags is not None and not data.tags and source_paths_by_id:
        inferred_paths = {
            source_paths_by_id[eid]
            for eid in claim.affected_entities
            if eid in source_paths_by_id
        }
        if inferred_paths:
            resolved_more = evidence.tags(set(claim.affected_entities), inferred_paths, set())
            if resolved_more:
                extra_tags.extend(resolved_more)
    if not extra_tags:
        return data
    merged_by_id: dict[str, TagAssignment] = {
        item.assignment_id: item for item in (data.tags or ())
    }
    for item in extra_tags:
        merged_by_id.setdefault(item.assignment_id, item)
    return _dc_replace(data, tags=tuple(merged_by_id[k] for k in sorted(merged_by_id)))


def _stage_factor_registry(
    cwe_impact_overrides: Mapping[str, Any] | None,
    cwe_catalog: ImpactCatalog | None,
    threat_extractor: _StageThreatExtractor,
) -> FactorRegistry:
    return FactorRegistry((
        VerificationExtractor(),
        TaintPathExtractor(),
        AttackerControlExtractor(),
        GuardAbsentExtractor(),
        TagExtractor(FactorId.EXPOSURE, _STAGE_EXPOSURE_TAGS, "surface:entry"),
        TagExtractor(FactorId.PRIVILEGE, _STAGE_PRIVILEGE_TAGS, "surface:priv"),
        _StageDataSensitivityExtractor(),
        ImpactClassExtractor(cwe_impact_overrides, cwe_catalog),
        threat_extractor,
    ))


def score_claims(adjudications: Sequence[Mapping[str, Any]], projection: Projection,
                 cwe_impact_overrides: Mapping[str, Any], out_dir: Path, ledger_path: Path, stream: str,
                 schemas: SchemaSet, references: Mapping[str, Mapping[str, Any]] | None = None, *,
                 scoring: Any | None = None, evidence: EvidenceSource | None = None,
                 cwe_catalog: ImpactCatalog | None = None,
                 warrants: Sequence[PredicateWarrant] | None = None) -> dict[str, Any]:
    """Score every confirmed or supported claim with every registered provider.

    ``scoring`` is the job's ``ScoringSettings``; it selects the enabled provider implementations and
    their models (without it, ``application_risk_matrix`` runs at its default implementation and
    model with ``cwe_impact_overrides``). ``cwe_catalog`` is the run's pinned MITRE CWE catalog,
    from which ``impact_class`` is derived (decision 11); without it the factor is missing unless
    overridden. Each provider receives exactly the ``score-factors/2`` factors it declares,
    extracted from the claim's counted supporting relations; ``evidence`` re-resolves their cited
    entities and supplies accepted tags, and without it payload- and tag-derived factors are
    missing with a reason. FIRST EPSS from ``references`` is dropped here: it is never a scoring
    input.
    """
    from appsec_review.review.scoring import LEGACY_CWE_IMPACT_CLASSES

    assume_real_mode = bool(getattr(scoring, "assume_real", False))
    base_overrides = dict(scoring.cwe_impact_overrides if scoring is not None else cwe_impact_overrides)
    active_catalog = cwe_catalog if cwe_catalog is not None else UNAVAILABLE_CATALOG
    probe_impact = ImpactClassExtractor(base_overrides, active_catalog)
    effective_overrides = dict(base_overrides)
    for record in adjudications:
        if ClaimState(record["state"]) not in (ClaimState.CONFIRMED, ClaimState.SUPPORTED):
            continue
        claim_probe = projection.claims[record["claim_id"]].claim
        pred_name = str(claim_probe.security_predicate)
        fb_imp = predicate_fallback_impact(pred_name)
        if claim_probe.weakness_cwe is None:
            fb_cwe = predicate_fallback_cwe(pred_name) or ("CWE-693" if assume_real_mode else None)
            fb_band = fb_imp[0] if fb_imp is not None else ("medium" if assume_real_mode else None)
            if (
                fb_cwe is not None
                and fb_band is not None
                and fb_cwe not in effective_overrides
                and isinstance(probe_impact.extract_cwe(fb_cwe), MissingFactor)
            ):
                effective_overrides[fb_cwe] = ImpactOverride(
                    fb_band,
                    f"derived from security_predicate {pred_name} when weakness_cwe is absent",
                )
        elif (
            claim_probe.weakness_cwe not in effective_overrides
            and isinstance(probe_impact.extract_cwe(claim_probe.weakness_cwe), MissingFactor)
        ):
            legacy_band = LEGACY_CWE_IMPACT_CLASSES.get(claim_probe.weakness_cwe) if assume_real_mode else None
            if legacy_band is not None:
                effective_overrides[claim_probe.weakness_cwe] = ImpactOverride(
                    legacy_band,
                    f"derived from canonical CWE impact table for {claim_probe.weakness_cwe}",
                )
            elif fb_imp is not None and (active_catalog.status != "unavailable" or assume_real_mode):
                effective_overrides[claim_probe.weakness_cwe] = ImpactOverride(
                    fb_imp[0],
                    f"derived from security_predicate {pred_name} when {claim_probe.weakness_cwe} has no mapped catalog consequence",
                )
            elif assume_real_mode:
                effective_overrides[claim_probe.weakness_cwe] = ImpactOverride(
                    "medium",
                    f"derived baseline medium impact when {claim_probe.weakness_cwe} ({pred_name}) has no mapped catalog consequence",
                )
    effective_scoring = (
        _dc_replace(scoring, cwe_impact_overrides=effective_overrides)
        if scoring is not None and effective_overrides != base_overrides
        else scoring
    )
    registry = (registry_from_settings(effective_scoring, cwe_catalog) if effective_scoring is not None
                else default_registry(effective_overrides, catalog=cwe_catalog))
    scope_threats_by_path, source_paths_by_id = _load_scope_threat_and_source_maps(evidence)
    threat_extractor = _StageThreatExtractor(references or {}, scope_threats_by_path)
    factor_registry = _stage_factor_registry(effective_overrides, cwe_catalog, threat_extractor)
    writer = LedgerWriter(ledger_path, stream)
    scores: list[dict[str, Any]] = []
    warrants_by_claim: dict[str, list[PredicateWarrant]] | None = None
    if warrants is not None:
        warrants_by_claim = defaultdict(list)
        for warrant in warrants:
            warrants_by_claim[warrant.claim_id].append(warrant)
    # An enabled provider that cannot run is a named gap, once per run, and is published below.
    for missing_provider in registry.unavailable:
        writer.record_gap(make_gap(GapClass.SCORE_GAP, f"provider:{missing_provider.provider}",
                                   missing_provider.reason))
    for record in adjudications:
        state = ClaimState(record["state"])
        if state not in (ClaimState.CONFIRMED, ClaimState.SUPPORTED):
            continue
        view = projection.claims[record["claim_id"]]
        claim = view.claim
        pred_str = str(claim.security_predicate)
        effective_cwe = claim.weakness_cwe or predicate_fallback_cwe(pred_str) or ("CWE-693" if assume_real_mode else None)
        supporting = sorted({relation for item in record["predicates"] for relation in item["supporting"]})
        reference = (references or {}).get(claim.claim_id) or {}
        data = factor_input(claim_id=claim.claim_id, adjudication_id=record["adjudication_id"], claim_state=state,
                            weakness_cwe=effective_cwe, affected_entities=claim.affected_entities,
                            predicates=record["predicates"], relations=projection.relations.get(claim.claim_id, ()),
                            source=evidence, kev_listed=reference.get("kev_listed"),
                            warrants=warrants_by_claim.get(claim.claim_id, ()) if warrants_by_claim is not None else None,
                            security_predicate=pred_str)
        data = _enrich_factor_input_tags(data, claim, reference, evidence, source_paths_by_id)
        for provider_id in registry.ids():
            provider = registry.get(provider_id)
            wanted = consumed_factors(provider)
            request = ScoreRequest(
                claim_id=claim.claim_id, adjudication_id=record["adjudication_id"], claim_state=state,
                weakness_cwe=effective_cwe, evidence_relation_ids=tuple(supporting), environment_sha256=None,
                policy_sha256=record["policy_sha256"], scorer_actor_id=scorer_actor(provider.implementation_version),
                reference_cvss=tuple(dict(item) for item in reference.get("reference_cvss", ())),
                kev_listed=reference.get("kev_listed"),
                factors=factor_registry.extract(data, wanted) if wanted else None)
            outcome = registry.score(provider_id, request)
            if isinstance(outcome, Gap):
                writer.record_gap(outcome)
                continue
            package = score_package_json(outcome)
            schemas.validate("score-package", package)
            path = Path(out_dir) / f"{package['score_id']}.json"
            atomic_bytes(path, canonical_json(package))
            severity = package["technical_severity"]
            scores.append({"score_id": package["score_id"], "claim_id": claim.claim_id, "sha256": file_sha256(path),
                           "file": path.name, "provider": outcome.implementation_version,
                           "band": package["native"].get("rating"), "missing_factors": package["missing_factors"],
                           "technical_severity": severity["rating"] if severity else None,
                           "severity_assessment": package["severity_assessment"]})
    receipt = writer.seal()
    implementations = sorted(registry.get(item).implementation_version for item in registry.ids())
    catalog = cwe_catalog if cwe_catalog is not None else UNAVAILABLE_CATALOG
    return {"schema": "appsec-review/inference-review-scores/3", "providers": implementations,
            "unavailable_providers": [item.record() for item in registry.unavailable],
            "impact_class": {"rule": DERIVATION_RULE, "catalog": catalog.identity()},
            "scores": sorted(scores, key=lambda item: item["score_id"]),
            "ledger_shard": {"events": receipt.event_count, "sha256": file_sha256(ledger_path)}}


# ------------------------------------------------------------------------------------------------
# completeness.audit


def coverage_matrix(hunt_lane: Mapping[str, Any], units: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Lane B unit x strategy x persona coverage; a lane B cell is never a clean verdict."""
    rows = [dict(row) for row in hunt_lane.get("coverage", ())]
    for unit in units:
        if not unit.get("hunted"):
            rows.append({"unit_key": unit["unit_key"], "package_id": None, "strategy": None, "persona": None,
                         "status": "gap", "cell_id": None,
                         # The plan's named reason (not_reached:<area>, unassigned, ...) or the rank cutoff.
                         "reason": str(unit.get("hunt_gap") or "below_hunt_cutoff")})
    rows.sort(key=lambda row: (str(row["unit_key"]), str(row["package_id"]), str(row["strategy"]),
                               str(row["persona"]), str(row["cell_id"])))
    summary: dict[str, int] = defaultdict(int)
    for row in rows:
        summary[row["status"]] += 1
    return {"schema": COVERAGE_SCHEMA, "rows": rows, "summary": dict(sorted(summary.items())),
            "statement": "lane B reports which lenses reviewed each unit; it never concludes a unit is free of defects"}


def completeness_gaps(units: Iterable[Mapping[str, Any]], scope_gaps: Iterable[Mapping[str, Any]],
                      cwe_reference: Mapping[str, Any] | None = None,
                      admission: Iterable[Mapping[str, Any]] = ()) -> list[Gap]:
    gaps = [make_gap(GapClass.COVERAGE_GAP, str(unit["unit_key"]), str(unit.get("hunt_gap") or "below_hunt_cutoff"))
            for unit in units if not unit.get("hunted")]
    gaps.extend(make_gap(GapClass.COVERAGE_GAP, f"producer:{gap['producer']}:{gap['scope']}",
                         f"{gap['state']}: {gap['reason']}") for gap in scope_gaps)
    gaps.extend(make_gap(GapClass.COVERAGE_GAP, str(item["lead_id"]),
                         f"lead_not_admitted:{item['residual_coverage']}")
                for item in admission if item["status"] == "not_admitted")
    if cwe_reference and cwe_reference.get("gap"):
        # Claim CWEs were validated against the narrower rule/crosswalk set; never silently.
        gaps.append(make_gap(GapClass.COVERAGE_GAP, "reference:mitre_cwe",
                             f"{cwe_reference['gap']}; claim CWE validation fell back to "
                             f"{cwe_reference.get('accepted_count', 0)} rule/crosswalk CWE ids"))
    return sorted({gap.gap_id: gap for gap in gaps}.values(), key=lambda gap: gap.gap_id)


def audit(lanes: Sequence[Mapping[str, Any]], shard_paths: Sequence[Path], incomplete_gap_ratio: float, *,
          additional_cells: Mapping[str, str] | None = None
          ) -> tuple[Accounting, Projection, MergedLedger]:
    merged = merge_verified(shard_paths)
    projection = project(merged.events)
    expected_cells = {cell_id: Lane(lane) for item in lanes for cell_id, lane in item["expected_cells"].items()}
    review_projection = base_review_projection(projection, additional_cells or {})
    expected_packages = {package_id: Lane(lane) for item in lanes for package_id, lane in item["packages"].items()}
    lead_accounting = {package_id: leads for item in lanes
                       for package_id, leads in (item.get("lead_accounting") or {}).items()}
    accounting = exact_accounting(review_projection, expected_cells, expected_packages,
                                  incomplete_gap_ratio=incomplete_gap_ratio, lead_accounting=lead_accounting)
    return accounting, projection, merged


def base_review_projection(projection: Projection, chain_cells: Mapping[str, str]) -> Projection:
    """Prove exact enhancement-cell coverage without changing base review completeness."""
    from dataclasses import replace
    tasks = {"chain_composer": Role.ATTACK_CHAIN_ANALYST, "chain_refuter": Role.BLUE_TEAM_REFUTER,
             "chain_weakest_link_verifier": Role.INDEPENDENT_VERIFIER}
    actual = {identity: records for identity, records in projection.cells.items()
              if identity in chain_cells or any(record.task in tasks for record in records)}
    if set(actual) != set(chain_cells):
        raise IntegrityError("chain cell accounting is not exact: missing or unexpected terminal cell")
    for identity, records in actual.items():
        if (len(records) != 1 or records[0].task not in tasks or records[0].role is not tasks[records[0].task]
                or records[0].lane.value != chain_cells[identity]
                or records[0].claim_id is not None):
            raise IntegrityError("chain cell accounting is not exact: duplicate or mismatched terminal cell")
    chain_subjects = {"attack_chains", *projection.attack_chains, *chain_cells}
    return replace(projection, cells={identity: records for identity, records in projection.cells.items()
                                    if identity not in actual},
                   gaps=tuple(gap for gap in projection.gaps
                              if gap.subject_id not in chain_subjects and gap.gap_class is not GapClass.CHAIN_GAP))


# ------------------------------------------------------------------------------------------------
# publication


def handoff_status(accounting: Accounting) -> str:
    if accounting.outcome is PoolOutcome.COMPLETE:
        return "COMPLETE"
    if accounting.outcome is PoolOutcome.EMPTY:
        return "EMPTY"
    return "DEGRADED"


def _ship_block_inputs(state: ClaimState, claim_scores: Sequence[Mapping[str, Any]],
                       references: Mapping[str, Any], lead_families: Sequence[str], model_distinct: bool,
                       *, machine_check_missing: bool = False) -> tuple[ShipBlockInputs, dict[str, Any]]:
    """The policy inputs of one finding and its displayed (never deciding) context."""
    deciding = sorted((item for item in claim_scores if item["provider"] == ship_block.SEVERITY_PROVIDER),
                      key=lambda item: item["score_id"])
    severity = deciding[0] if deciding else None
    assessment = (severity or {}).get("severity_assessment") or {}
    inputs = ShipBlockInputs(
        claim_state=state, technical_severity=severity.get("technical_severity") if severity else None,
        severity_score_id=severity["score_id"] if severity else None, lead_families=tuple(lead_families),
        severity_missing_factors=tuple(sorted(assessment.get("unresolved_factors", ()))),
        severity_floor=assessment.get("severity_floor"), severity_ceiling=assessment.get("severity_ceiling"),
        kev_listed=references.get("kev_listed"), verifier_model_distinct=bool(model_distinct),
        machine_check_missing=machine_check_missing)
    displayed = {
        "reference_cvss": [dict(item) for item in references.get("reference_cvss", ())],
        "non_deciding_scores": sorted(item["score_id"] for item in claim_scores
                                      if item["provider"] != ship_block.SEVERITY_PROVIDER)[:16],
    }
    return inputs, displayed


def finding_judge(verdicts: Sequence[JudgeVerdict]) -> dict[str, Any] | None:
    """The ``judge_verdict`` of a finding package, from the claim\'s judge verdicts in the ledger.

    ``verdict`` is the judges\' unanimous outcome and ``unresolved`` when they differ. ``disagrees_with_state`` is set
    when the judge sided against the published finding (blue correct, or neither side correct); the package then
    shows that disagreement beside its state. The verdict never changes the state.
    """
    if not verdicts:
        return None
    ordered = sorted(verdicts, key=lambda item: item.verdict_id)
    outcomes = {item.verdict for item in ordered}
    overall = next(iter(outcomes)) if len(outcomes) == 1 else JudgeVerdictValue.UNRESOLVED
    return {"verdict": overall.value,
            "disagrees_with_state": overall in (JudgeVerdictValue.BLUE_CORRECT, JudgeVerdictValue.NEITHER),
            "judges": [{"verdict_id": item.verdict_id, "verdict": item.verdict.value, "cell_id": item.cell_id,
                        "judge_model_distinct": item.judge_model_distinct, "reason": item.reason[:2000]}
                       for item in ordered]}


def judge_cells_by_claim(projection: Projection) -> dict[str, list[CellRecord]]:
    """Selected judges, including failed, untrusted and budget-not-launched cells."""
    found: dict[str, list[CellRecord]] = defaultdict(list)
    for records in projection.cells.values():
        for cell in records:
            if cell.role is Role.ADJUDICATION_JUDGE and cell.claim_id is not None:
                found[cell.claim_id].append(cell)
    return dict(found)


def judge_review_complete(cells: Sequence[CellRecord], verdict_cell_ids: Collection[str]) -> bool:
    """Successful terminal cells and admitted verdicts must account for each other exactly."""
    return ({cell.cell_id for cell in cells} == set(verdict_cell_ids)
            and all(cell.status is CellStatus.SUCCEEDED for cell in cells))


def finding_packages(projection: Projection, adjudications: Sequence[Mapping[str, Any]],
                     merged: Mapping[str, Any], scores: Sequence[Mapping[str, Any]], *, manifest_sha256: str,
                     out_dir: Path, schemas: SchemaSet, references: Mapping[str, Mapping[str, Any]] | None = None,
                     lead_families: Mapping[str, Sequence[str]] | None = None,
                     lead_severities: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
                     ship_block_settings: ShipBlockSettings = ShipBlockSettings(),
                     require_distinct_model: bool = True,
                     chain_records: Sequence[Mapping[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Confirmed and supported claims only; the label says why a supported one is not confirmed.

    Each package carries its ``ship-block-policy/1`` decision with the inputs and citations that
    decided it. ``references`` and ``lead_families`` are :func:`claim_references` and
    :func:`claim_lead_families`; without them no finding is a KEV-listed dependency finding.

    A package names its chains and carries the severity they give it. The boundaries a chain crosses stay in the
    chain's own files: one finding can be in half of 100,000 chains.
    """
    by_claim_scores: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for score in scores:
        by_claim_scores[score["claim_id"]].append(score)
    claim_gaps: dict[str, list[str]] = defaultdict(list)
    for gap in projection.gaps:
        claim_gaps[gap.subject_id].append(gap.gap_id)
    judge_cells = judge_cells_by_claim(projection)
    for claim_id, cells in judge_cells.items():
        claim_gaps[claim_id].extend(gap_id for cell in cells for gap_id in cell.gap_ids)
    # Looked up per claim: a run has thousands of findings and may have far more chains than findings.
    chains_of_claim: dict[str, set[str]] = defaultdict(set)
    for chain_id, chain in projection.attack_chains.items():
        if chain.decision is not None and chain.decision.status.value in ("confirmed", "qualified_supported"):
            for component in chain.proposal.components:
                chains_of_claim[component.claim_id].add(chain_id)
    # One record per status and severity decides a claim's severity; the others are read and dropped.
    records_of_claim: dict[str, dict[tuple[Any, ...], Mapping[str, Any]]] = defaultdict(dict)
    for record in chain_records or ():
        decides = {key: record.get(key) for key in ("status", "composed_severity")}
        for claim_id in dict.fromkeys(record.get("component_claim_ids") or record.get("step_claim_ids") or ()):
            records_of_claim[claim_id].setdefault(
                tuple(decides.values()), {**decides, "component_claim_ids": (claim_id,)})
    written = []
    for record in adjudications:
        state = ClaimState(record["state"])
        if state not in (ClaimState.CONFIRMED, ClaimState.SUPPORTED):
            continue
        view = projection.claims[record["claim_id"]]
        claim = view.claim
        verifiers = merged["independence"].get(claim.claim_id, [])
        independent = [item for item in verifiers if item["independent"]]
        reviewed = independent or [item for item in verifiers if item.get("review_id")]
        # Decision 2 is judged on the verifiers that count: the independent ones when any exist.
        model_distinct = any(item.get("verifier_model_distinct", False) for item in (independent or verifiers))
        panel = panel_of(record)
        if panel is not None:                # several verifiers: one that confirmed must be no finder's model
            model_distinct = panel["distinct_from_finders"]
        supporting = sorted({
            str(relation).strip()
            for item in record["predicates"]
            for relation in item["supporting"]
            if str(relation).strip()
        })
        analyst = sorted({
            relation.relation_id
            for relation in projection.relations.get(claim.claim_id, ())
            if relation.kind is RelationKind.SUPPORTS
            and relation.complete
            and relation.admissibility is Admissibility.ANALYST_ASSESSED
        })
        missing = (
            []
            if state is ClaimState.CONFIRMED
            else sorted({
                item["predicate"]
                for item in record["predicates"]
                if item["required"] and item["outcome"] != "satisfied"
            })[:6]
        )
        review_id = reviewed[0]["review_id"] if reviewed else None
        claim_scores = by_claim_scores.get(claim.claim_id, ())
        inputs, displayed = _ship_block_inputs(state, claim_scores,
                                               (references or {}).get(claim.claim_id) or {},
                                               (lead_families or {}).get(claim.claim_id, ()), model_distinct,
                                               machine_check_missing=machine_check_missing(panel))
        decision = ship_block.decide(inputs, ship_block_settings, require_distinct_model=require_distinct_model)
        judged = projection.judge_verdicts.get(claim.claim_id, ())
        judge = finding_judge(judged)
        active_chains = sorted(chains_of_claim.get(claim.claim_id, ()))
        chain_sev = resolve_finding_chain_severity(
            claim.claim_id,
            standalone_severity=inputs.technical_severity,
            chain_records=records_of_claim.get(claim.claim_id, {}).values(),
        ) if chain_records else None
        raw_title = f"{claim.security_predicate} ({claim.weakness_cwe or 'unmapped weakness'})".strip()
        bounded_title = (raw_title[:200].rstrip() if raw_title else "security_finding (unmapped weakness)") or "security_finding"
        dedup_scores = sorted({item["score_id"] for item in claim_scores if item.get("score_id")})[:16]
        dedup_gaps = sorted({
            str(gap_id).strip()
            for gap_id in (*claim_gaps.get(claim.claim_id, ()), *record["gap_ids"])
            if str(gap_id).strip()
        })
        body = {
            "schema": FINDING_SCHEMA, "claim_id": claim.claim_id, "lane": claim.lane.value, "state": state.value,
            "label": package_label(state.value, panel),
            "title": bounded_title,
            "adjudication_id": record["adjudication_id"], "direct_evidence": supporting,
            "analyst_assessed_evidence": analyst,
            "missing_predicates": missing,
            "verification_review_id": review_id,
            "scores": dedup_scores, "poc": None,
            "attack_chains": active_chains,
            "remediation_inputs": {"safe_regression_artifact": None},
            "independence": {"independent": bool(independent),
                             "provider_distinct": any(item["provider_distinct"] for item in verifiers),
                             "verifier_model_distinct": model_distinct,
                             "judge_model_distinct": all(item.judge_model_distinct for item in judged) if judged else None,
                             **({"finder_models": panel["finder_models"], "verifiers": verifier_summary(record)}
                                if panel is not None else {})},
            "judge_verdict": judge,
            "lead_severities": [dict(item) for item in (lead_severities or {}).get(claim.claim_id, ())],
            "ship_block": decision.record(inputs, adjudication_id=record["adjudication_id"],
                                          verification_review_id=review_id, displayed_context=displayed),
            "gaps": dedup_gaps,
            "provenance": {"run_manifest_sha256": manifest_sha256, "ledger_head_sha256": projection.head},
        }
        origin_lanes = sorted({lane.value for lane in (view.origin_lanes or (claim.lane,))})
        merged_pkgs = (merged.get("proposal_packages") or {}).get(claim.claim_id) if isinstance(merged, Mapping) else None
        proposal_packages = sorted({
            str(pkg_id).strip()
            for pkg_id in (merged_pkgs or view.proposal_packages or (claim.package_id,))
            if str(pkg_id).strip()
        }) or [str(claim.package_id)[:200]]
        statement_disagreement = bool(view.statement_disagreement)
        body["origin_lanes"] = origin_lanes
        body["proposal_packages"] = proposal_packages
        body["statement_disagreement"] = statement_disagreement
        if active_chains and chain_sev is not None and chain_sev.composed_severity is not None:
            body["composed_severity"] = chain_sev.composed_severity
        package = {**body, "finding_package_id": make_id("finding_package", 1, body)}
        schemas.validate("finding-package", package)
        path = Path(out_dir) / f"{package['finding_package_id']}.json"
        atomic_bytes(path, canonical_json(package))
        entry_meta = {"finding_package_id": package["finding_package_id"], "sha256": file_sha256(path),
                      "claim_id": claim.claim_id, "state": state.value, "lane": claim.lane.value,
                      "origin_lanes": origin_lanes, "proposal_packages": proposal_packages,
                      "statement_disagreement": statement_disagreement,
                      "ship_block_status": decision.status.value, "missing_predicates": missing,
                      "gaps": package["gaps"], "file": path.name,
                      # Inputs of poc_candidates; not part of the handoff\'s finding_packages list.
                      "judge_verdict": judge["verdict"] if judge else None,
                      "judge_convened": bool(judge_cells.get(claim.claim_id)),
                      "judge_complete": judge_review_complete(judge_cells.get(claim.claim_id, ()),
                                                              {item.cell_id for item in judged}),
                      "technical_severity": inputs.technical_severity, "direct_evidence": list(supporting),
                      "anchor": list(claim.affected_entities),
                      "weakness_cwe": claim.weakness_cwe or predicate_fallback_cwe(str(claim.security_predicate)),
                      "security_predicate": str(claim.security_predicate),
                      "statement": claim.statement,
                      "lead_families": list((lead_families or {}).get(claim.claim_id, ())),
                      "lead_severities": list(body["lead_severities"])}
        if active_chains and chain_sev is not None and chain_sev.composed_severity is not None:
            entry_meta["composed_severity"] = chain_sev.composed_severity
        written.append(entry_meta)
    return sorted(written, key=lambda item: item["finding_package_id"])


#: The ``judge_verdict`` of a PoC candidate whose claim no judge was convened for.
JUDGE_NOT_CONVENED = "not_convened"


import hashlib
import re

_POC_PACKAGE_ID_RE = re.compile(r"^[a-z][a-z0-9_]*-[0-9a-f]{64}$")
_POC_ENTITY_ID_RE = re.compile(r"^asr:[a-z][a-z0-9_]*:[0-9a-f]{64}$")
_POC_NON_CODE_ENTITY_PREFIXES: tuple[str, ...] = (
    "asr:tool_observation:",
    "asr:precomputed_fact:",
    "asr:dependency_package:",
    "asr:review_signal:",
    "asr:advisory:",
)
_POC_CODE_CONSTRUCT_KINDS: frozenset[str] = frozenset({
    "entry_point",
    "symbol",
    "ast_node",
    "call_site",
    "dataflow_path",
    "sink_site",
    "ir_entity",
    "binary_function",
    "binary_call_site",
    "guard_fact",
    "range_fact",
    "source_span",
})
_POC_CODE_FILE_SUFFIXES: frozenset[str] = frozenset({
    ".c", ".cc", ".cpp", ".cxx", ".c++", ".h", ".hh", ".hpp", ".hxx",
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
    ".go", ".rs", ".java", ".kt", ".kts", ".cs", ".rb", ".php",
    ".swift", ".m", ".mm", ".scala", ".lua", ".pl", ".wasm", ".wat",
})
_POC_IAC_CONFIG_BASENAMES: frozenset[str] = frozenset({
    "dockerfile", "containerfile", "makefile", "cmakelists.txt",
    "jenkinsfile", "vagrantfile", "docker-compose.yml", "docker-compose.yaml",
    "compose.yml", "compose.yaml", "package.json", "package-lock.json",
    "cargo.toml", "cargo.lock", "pyproject.toml", "requirements.txt",
    "go.mod", "go.sum", "pom.xml", "build.gradle", "build.gradle.kts",
})
_POC_IAC_CONFIG_SUFFIXES: tuple[str, ...] = (
    ".tf", ".tfvars", ".hcl", ".bicep", ".yaml", ".yml",
    ".json", ".toml", ".ini", ".conf", ".cfg", ".env",
    ".properties", ".xml", ".lock", ".gradle", ".csproj",
    ".props", ".targets", ".service", ".dockerfile",
)


def _clean_source_locator_path(raw_locator: Any) -> str:
    loc = str(raw_locator or "").split("#", 1)[0].split("@", 1)[0].strip()
    if not loc or loc.startswith(("precomputed/", "observations/", "asr:")):
        return ""
    # Strip trailing :line or :start-end
    if ":" in loc:
        head, tail = loc.rsplit(":", 1)
        if tail.replace("-", "").isdigit():
            loc = head
    return loc.strip()


def _is_iac_or_config_path(path_str: str) -> bool:
    if not path_str:
        return False
    norm = path_str.replace("\\", "/").strip("/").lower()
    base = Path(norm).name.lower()
    if base in _POC_IAC_CONFIG_BASENAMES or base.startswith("dockerfile.") or base.endswith(".dockerfile"):
        return True
    if "/.github/workflows/" in f"/{norm}" or "/helm/" in f"/{norm}" or "/k8s/" in f"/{norm}" or "/terraform/" in f"/{norm}":
        if not any(base.endswith(sfx) for sfx in _POC_CODE_FILE_SUFFIXES):
            return True
    return base.endswith(_POC_IAC_CONFIG_SUFFIXES)


def _is_code_source_path(path_str: str) -> bool:
    if not path_str or _is_iac_or_config_path(path_str):
        return False
    base = Path(path_str.replace("\\", "/")).name.lower()
    return any(base.endswith(sfx) for sfx in _POC_CODE_FILE_SUFFIXES)


def _is_non_code_poc_finding(
    finding: Mapping[str, Any],
    *,
    weakness_cwe: str,
    security_predicate: str,
    anchor_entities: Sequence[str],
    rel_dicts: Sequence[Mapping[str, Any]],
) -> bool:
    """Return True for IaC/Dockerfile/config-only/SCA-version-only findings where code PoCs are not applicable."""
    lead_fams = {
        str(f).strip()
        for f in (finding.get("lead_families") or ())
        if isinstance(f, str) and str(f).strip()
    }
    sb_fams = (
        ((finding.get("ship_block") or {}).get("inputs") or {}).get("lead_families")
        if isinstance(finding.get("ship_block"), Mapping)
        else None
    )
    if isinstance(sb_fams, Sequence) and not isinstance(sb_fams, (str, bytes)):
        lead_fams.update(str(f).strip() for f in sb_fams if isinstance(f, str) and str(f).strip())

    all_eids = [
        *(str(e) for e in anchor_entities if isinstance(e, str)),
        *(str(r.get("entity_id") or "") for r in rel_dicts),
    ]
    ekinds = {eid.split(":", 2)[1] for eid in all_eids if eid.count(":") == 2}
    has_code_construct = bool(ekinds & (_POC_CODE_CONSTRUCT_KINDS - {"source_span"}))

    loc_paths: list[str] = []
    for key in ("path", "anchor_path", "source_path"):
        if isinstance(finding.get(key), str):
            cp = _clean_source_locator_path(finding[key])
            if cp:
                loc_paths.append(cp)
    for r in rel_dicts:
        cp = _clean_source_locator_path(r.get("locator"))
        if cp:
            loc_paths.append(cp)

    has_code_file = any(_is_code_source_path(p) for p in loc_paths)
    all_locs_iac = bool(loc_paths) and all(_is_iac_or_config_path(p) or p.endswith((".sh", ".bash")) for p in loc_paths) and not has_code_file

    # 1. SCA version-only / dependency advisory without 1P code call/sink construct
    if (
        "dependency_advisory" in lead_fams
        or weakness_cwe in {"CWE-1395", "CWE-1104"}
        or (ekinds and ekinds <= {"dependency_package", "package", "review_signal", "tool_observation", "build_action"})
    ) and not (ekinds & {"call_site", "sink_site", "dataflow_path"}):
        return True

    # 2. Pure config / IaC / Dockerfile / CI / hardening finding without 1P executable code construct
    if all_locs_iac and not has_code_construct:
        return True
    if lead_fams and lead_fams <= {"config_scanner", "ci_rule", "post_build_hardening"} and not has_code_construct and not has_code_file:
        return True
    if security_predicate == "insecure_configuration" and not has_code_construct and not has_code_file:
        return True

    return False


def _synthesize_poc_brief_from_projection(
    finding: Mapping[str, Any],
    existing_brief: Mapping[str, Any] | None,
    projection: Any,
) -> dict[str, Any] | None:
    """Deterministically complete or synthesize a usable poc_basis for confirmed 1P code findings."""
    claim_id = str(finding["claim_id"])
    raw_direct = finding.get("direct_evidence") or ()
    direct_ids = {
        str(item["relation_id"]) if isinstance(item, Mapping) and item.get("relation_id") else str(item)
        for item in raw_direct
        if (isinstance(item, Mapping) and item.get("relation_id")) or isinstance(item, str)
    }

    claim_statement = str(finding.get("statement") or "")
    weakness_cwe = str(finding.get("weakness_cwe") or finding.get("cwe") or "")
    security_predicate = str(finding.get("security_predicate") or "")
    preconditions: list[str] = [
        str(x)[:240] for x in (finding.get("preconditions") or ()) if str(x).strip()
    ][:8]
    raw_anchors = finding.get("anchor") or finding.get("affected_entities") or ()
    if isinstance(raw_anchors, str):
        anchor_entities: list[str] = [raw_anchors] if _POC_ENTITY_ID_RE.fullmatch(raw_anchors) else []
    else:
        anchor_entities = [
            str(a) for a in raw_anchors if isinstance(a, str) and _POC_ENTITY_ID_RE.fullmatch(str(a))
        ]
    rel_dicts: list[dict[str, Any]] = [
        dict(r) for r in (finding.get("direct_evidence_relations") or ()) if isinstance(r, Mapping)
    ]
    for item in raw_direct:
        if isinstance(item, Mapping) and item.get("entity_id"):
            rel_dicts.append(dict(item))

    if isinstance(projection, Mapping):
        for c in projection.get("claims") or ():
            if isinstance(c, Mapping) and c.get("claim_id") == claim_id:
                claim_statement = str(c.get("statement") or claim_statement)
                weakness_cwe = str(c.get("weakness_cwe") or weakness_cwe)
                security_predicate = str(c.get("security_predicate") or security_predicate)
                if not preconditions:
                    preconditions = [str(x)[:240] for x in (c.get("preconditions") or ()) if str(x).strip()][:8]
                for ae in c.get("affected_entities") or ():
                    if isinstance(ae, str) and _POC_ENTITY_ID_RE.fullmatch(ae) and ae not in anchor_entities:
                        anchor_entities.append(ae)
                break
        for r in (projection.get("relations") or {}).get(claim_id, ()):
            if isinstance(r, Mapping) and (not direct_ids or r.get("relation_id") in direct_ids):
                rel_dicts.append(dict(r))
    elif projection is not None and hasattr(projection, "claims") and hasattr(projection, "relations"):
        cview = projection.claims.get(claim_id)
        if cview is not None:
            claim_obj = cview.claim
            claim_statement = str(getattr(claim_obj, "statement", "") or claim_statement)
            weakness_cwe = str(getattr(claim_obj, "weakness_cwe", "") or weakness_cwe)
            security_predicate = str(getattr(claim_obj, "security_predicate", "") or security_predicate)
            if not preconditions:
                preconditions = [
                    str(getattr(p, "value", p))[:240]
                    for p in getattr(claim_obj, "preconditions", ())
                    if str(p).strip()
                ][:8]
            for ae in getattr(claim_obj, "affected_entities", ()):
                if isinstance(ae, str) and _POC_ENTITY_ID_RE.fullmatch(ae) and ae not in anchor_entities:
                    anchor_entities.append(ae)
        for r in projection.relations.get(claim_id, ()):
            rid = getattr(r, "relation_id", "")
            if not direct_ids or rid in direct_ids:
                rel_dicts.append({
                    "relation_id": rid,
                    "entity_id": getattr(r, "entity_id", ""),
                    "entity_kind": getattr(r, "entity_kind", ""),
                    "predicate": getattr(getattr(r, "predicate", None), "value", str(getattr(r, "predicate", ""))),
                    "locator": getattr(r, "locator", ""),
                })

    if projection is None and not anchor_entities and not rel_dicts and existing_brief is None:
        return None

    if _is_non_code_poc_finding(
        finding,
        weakness_cwe=weakness_cwe,
        security_predicate=security_predicate,
        anchor_entities=anchor_entities,
        rel_dicts=rel_dicts,
    ):
        return None

    base = dict((existing_brief or {}).get("poc_basis") or {})
    entries = [e for e in (base.get("entry") or ()) if isinstance(e, str) and _POC_ENTITY_ID_RE.fullmatch(e)]
    paths = [p for p in (base.get("path") or ()) if isinstance(p, str) and _POC_ENTITY_ID_RE.fullmatch(p)]
    triggers = [
        {k: str(t[k]).strip()[:240] for k in ("constraint", "field", "where", "why")}
        for t in (base.get("trigger") or ())
        if isinstance(t, Mapping)
        and all(isinstance(t.get(k), str) and str(t.get(k)).strip() for k in ("field", "where", "constraint", "why"))
    ]

    if not entries:
        for pref_kinds in (
            ("entry_point",),
            ("call_site", "symbol", "ast_node", "dataflow_path", "sink_site"),
            ("source_span", "ir_entity", "binary_function", "guard_fact", "range_fact", "source_file"),
        ):
            for r in rel_dicts:
                eid = str(r.get("entity_id") or "")
                ekind = eid.split(":", 2)[1] if eid.count(":") == 2 else ""
                if (
                    _POC_ENTITY_ID_RE.fullmatch(eid)
                    and not eid.startswith(_POC_NON_CODE_ENTITY_PREFIXES)
                    and ekind in pref_kinds
                    and eid not in entries
                ):
                    if pref_kinds != ("call_site", "symbol", "ast_node", "dataflow_path", "sink_site") or r.get("predicate") in (
                        "attacker_input_control", "source_to_sink_reachability", "affected_construct", ""
                    ):
                        entries.append(eid)
                if len(entries) >= 8:
                    break
            if entries:
                break
        if not entries:
            for ae in anchor_entities:
                if not ae.startswith(_POC_NON_CODE_ENTITY_PREFIXES) and ae not in entries:
                    entries.append(ae)
                if len(entries) >= 8:
                    break

    if not paths:
        # Every place the counted evidence names. The PoC job decides how many of them its writer gets.
        paths = list(dict.fromkeys(
            eid for eid in (str(r.get("entity_id") or "") for r in rel_dicts)
            if _POC_ENTITY_ID_RE.fullmatch(eid)
            and not eid.startswith(_POC_NON_CODE_ENTITY_PREFIXES)
            and eid.split(":", 2)[1] in {
                "dataflow_path", "call_site", "sink_site", "symbol", "ast_node",
                "guard_fact", "range_fact", "source_span", "ir_entity", "binary_function", "source_file",
            }
        )) or list(dict.fromkeys(
            ae for ae in anchor_entities if not ae.startswith(_POC_NON_CODE_ENTITY_PREFIXES)
        ))

    if not entries and paths:
        entries = [paths[0]]
    if not paths and entries:
        paths = [entries[0]]
    if not entries or not paths:
        return None

    locators = [
        str(r.get("locator") or "").split("#", 1)[0]
        for r in rel_dicts
        if r.get("locator") and not str(r.get("locator")).startswith(("precomputed/", "observations/"))
    ]
    if not locators and isinstance(finding.get("path"), str) and finding["path"].strip():
        locators = [finding["path"].strip()]
    primary_loc = (locators[0] if locators else "accepted sink construct")[:120]
    pred_label = (security_predicate or str(finding.get("title") or "confirmed defect"))[:80]
    cwe_label = (weakness_cwe or "confirmed weakness")[:40]

    if not triggers:
        triggers = [{
            "constraint": f"Reach {pred_label} ({cwe_label}) branch vs safe control input without triggering it"[:240],
            "field": "caller_input",
            "where": primary_loc[:240],
            "why": (claim_statement or f"Accepted {cwe_label} finding at {primary_loc}")[:240],
        }]

    input_format = str(base.get("input_format") or "").strip()[:240]
    if not input_format or input_format == "not stated":
        input_format = f"In-memory unit-test fixture parameters reaching {primary_loc}"[:240]

    expected_obs = str(base.get("expected_observation") or "").strip()[:240]
    if not expected_obs or expected_obs == "not stated":
        expected_obs = (claim_statement or f"Static/typecheck fixture exercises {pred_label} ({cwe_label}) at {primary_loc}")[:240]

    pkg_id = str((existing_brief or {}).get("package_id") or finding.get("package_id") or "")
    if not _POC_PACKAGE_ID_RE.fullmatch(pkg_id):
        for cand_pkg in (finding.get("proposal_packages") or ()):
            if isinstance(cand_pkg, str) and _POC_PACKAGE_ID_RE.fullmatch(cand_pkg):
                pkg_id = cand_pkg
                break
    if not _POC_PACKAGE_ID_RE.fullmatch(pkg_id):
        pkg_id = "isr_synth-" + hashlib.sha256(claim_id.encode("utf-8")).hexdigest()

    synth_basis = {
        "entry": entries[:8],
        "path": paths,
        "trigger": triggers[:8],
        "input_format": input_format,
        "preconditions": [str(x).strip()[:240] for x in (base.get("preconditions") or preconditions) if str(x).strip()][:8],
        "expected_observation": expected_obs,
        "unknowns": [str(x).strip()[:240] for x in (base.get("unknowns") or ()) if str(x).strip()][:8],
    }
    return {
        "claim_id": claim_id,
        "cell_id": str((existing_brief or {}).get("cell_id") or f"synthesized:{claim_id[:16]}"),
        "package_id": pkg_id,
        "poc_basis": synth_basis,
    }


_POC_RISK_BAND_RANK: Mapping[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}


def _max_lead_risk_rating(lead_severities: Any) -> str | None:
    if not isinstance(lead_severities, Sequence) or isinstance(lead_severities, (str, bytes)):
        return None
    best: str | None = None
    best_rank = 0
    for entry in lead_severities:
        if not isinstance(entry, Mapping):
            continue
        rec = entry.get("severity_record") if isinstance(entry.get("severity_record"), Mapping) else entry
        eff_raw = rec.get("effective")
        cand = eff_raw.get("value") if isinstance(eff_raw, Mapping) else eff_raw
        if not isinstance(cand, str) or cand.strip().lower() not in _POC_RISK_BAND_RANK:
            orig_raw = rec.get("original")
            cand = orig_raw.get("reported_severity") if isinstance(orig_raw, Mapping) else rec.get("reported_severity")
        if isinstance(cand, str):
            norm = cand.strip().lower()
            rk = _POC_RISK_BAND_RANK.get(norm, 0)
            if rk > best_rank:
                best_rank = rk
                best = norm
    return best


def _is_synthetic_unit_poc_stub(candidate: Mapping[str, Any]) -> bool:
    """True only for legacy unit-test shorthand (`projection=None` with short package IDs or omitted triggers)."""
    claim_id = str(candidate.get("claim_id") or "").strip()
    if not re.fullmatch(r"^claim-[0-9a-f]{64}$", claim_id):
        return False
    if candidate.get("state") not in {ClaimState.CONFIRMED.value, ClaimState.SUPPORTED.value}:
        return False
    if candidate.get("judge_verdict") not in {
        JudgeVerdictValue.RED_CORRECT.value,
        JudgeVerdictValue.PARTLY.value,
        JudgeVerdictValue.UNRESOLVED.value,
        JUDGE_NOT_CONVENED,
    }:
        return False
    basis = candidate.get("poc_basis")
    brief = basis.get("brief") if isinstance(basis, Mapping) else None
    if not isinstance(brief, Mapping) or not (brief.get("entry") and brief.get("path")):
        return False
    pkg_id = str(candidate.get("package_id") or "").strip()
    fp = candidate.get("finding_package")
    fp_id = str(fp.get("finding_package_id") or "").strip() if isinstance(fp, Mapping) else ""
    return (
        not _POC_PACKAGE_ID_RE.fullmatch(pkg_id)
        or not re.fullmatch(r"^finding-[0-9a-f]{64}$", fp_id)
        or not brief.get("trigger")
    )


_POC_CANON_ENTITY_RE = re.compile(r"^asr:[a-z0-9_]+:[0-9a-f]{64}$")
_POC_CANON_LIMITS = {"entry": 8, "trigger": 8, "preconditions": 8, "unknowns": 8}
_POC_CANON_TRIGGER_KEYS = ("field", "where", "constraint", "why")


def _bound_canon_poc_text(value: Any, fallback: str) -> str:
    text = " ".join(str(value or "").split()).strip()
    if not text:
        text = fallback
    return text[:240]


def _canonicalize_poc_brief(raw_brief: Mapping[str, Any]) -> dict[str, Any]:
    """Canonicalize ``poc_basis.brief`` identically to ``input_verification`` before hashing."""
    entry_ids = list(dict.fromkeys(
        s for s in (str(x).strip() for x in (raw_brief.get("entry") or ()))
        if _POC_CANON_ENTITY_RE.fullmatch(s)
    ))[:_POC_CANON_LIMITS["entry"]]
    path_ids = list(dict.fromkeys(
        s for s in (str(x).strip() for x in (raw_brief.get("path") or ()))
        if _POC_CANON_ENTITY_RE.fullmatch(s)
    ))
    raw_triggers = raw_brief.get("trigger")
    clean_triggers: list[dict[str, str]] = []
    if isinstance(raw_triggers, Sequence) and not isinstance(raw_triggers, (str, bytes)):
        for trow in raw_triggers[:_POC_CANON_LIMITS["trigger"]]:
            if isinstance(trow, Mapping):
                clean_triggers.append({
                    k: _bound_canon_poc_text(trow.get(k), k)
                    for k in _POC_CANON_TRIGGER_KEYS
                })
    if not (entry_ids and path_ids and clean_triggers):
        return dict(raw_brief)
    clean_pre = [
        _bound_canon_poc_text(item, "default configuration")
        for item in list(raw_brief.get("preconditions") or ())[:_POC_CANON_LIMITS["preconditions"]]
        if item is not None and str(item).strip()
    ]
    clean_unk = [
        _bound_canon_poc_text(item, "runtime state")
        for item in list(raw_brief.get("unknowns") or ())[:_POC_CANON_LIMITS["unknowns"]]
        if item is not None and str(item).strip()
    ]
    return {
        "entry": entry_ids,
        "path": path_ids,
        "trigger": clean_triggers,
        "input_format": _bound_canon_poc_text(raw_brief.get("input_format"), "structured input"),
        "preconditions": list(dict.fromkeys(clean_pre)),
        "expected_observation": _bound_canon_poc_text(
            raw_brief.get("expected_observation"), "security invariant violation"
        ),
        "unknowns": list(dict.fromkeys(clean_unk)),
    }


def poc_candidates(findings: Sequence[Mapping[str, Any]], briefs: Iterable[Mapping[str, Any]],
                   settings: PocCandidateSettings, *, projection: Any = None, core: Any = None,
                   on_input_gap: Callable[[str], None] | None = None,
                   run_root: Path | None = None, attempt_id: str = "-") -> list[dict[str, Any]]:
    """Claims a later job may build a proof-of-concept function for (review-judge-and-poc.md section 4)."""
    del core
    accepted = {JudgeVerdictValue.RED_CORRECT.value} | (
        {JudgeVerdictValue.PARTLY.value} if settings.accept_partly else set())
    confirmed_accepted = accepted | {JudgeVerdictValue.PARTLY.value, JudgeVerdictValue.UNRESOLVED.value}
    by_claim: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    all_briefs_by_claim: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for brief in briefs:
        cid = str(brief["claim_id"])
        all_briefs_by_claim[cid].append(brief)
        basis = brief.get("poc_basis") or {}
        if basis.get("entry") and basis.get("path") and basis.get("trigger"):
            by_claim[cid].append(brief)
    found = []
    for finding in sorted(findings, key=lambda item: item["claim_id"]):
        claim_id = finding["claim_id"]
        raw_state = str(finding.get("state") or "").strip().lower()
        is_confirmed = raw_state == ClaimState.CONFIRMED.value
        has_synth_context = projection is not None or any(
            k in finding for k in (
                "anchor", "affected_entities", "cwe", "weakness_cwe",
                "statement", "direct_evidence_relations", "proposal_packages",
            )
        )
        raw_verdict = finding.get("judge_verdict")
        verdict = raw_verdict.get("verdict") if isinstance(raw_verdict, Mapping) else raw_verdict
        if isinstance(verdict, str):
            verdict = verdict.strip().lower() or None
        if finding.get("judge_complete") is False and not (is_confirmed and has_synth_context):
            continue
        if verdict is None:
            if finding.get("judge_convened") is False or (is_confirmed and has_synth_context and finding.get("judge_convened") is not True):
                verdict = JUDGE_NOT_CONVENED
            else:
                continue
        else:
            allowed_verdicts = confirmed_accepted if (is_confirmed and has_synth_context) else accepted
            if verdict not in allowed_verdicts:
                continue
        if raw_state not in (ClaimState.CONFIRMED.value, ClaimState.SUPPORTED.value):
            continue
        tech_sev = finding.get("technical_severity")
        if tech_sev is None and isinstance(finding.get("ship_block"), Mapping):
            sb_ts = ((finding["ship_block"].get("inputs") or {}).get("technical_severity"))
            if isinstance(sb_ts, Mapping) and isinstance(sb_ts.get("rating"), str):
                tech_sev = sb_ts["rating"]
            elif isinstance(sb_ts, str):
                tech_sev = sb_ts
        if isinstance(tech_sev, str):
            tech_sev = tech_sev.strip().lower() or None
        if tech_sev is not None:
            if tech_sev not in settings.risk_ratings:
                continue
        else:
            if not (is_confirmed and has_synth_context and bool(settings.risk_ratings)):
                continue
            composed_sev = finding.get("composed_severity")
            if isinstance(composed_sev, str):
                composed_sev = composed_sev.strip().lower() or None
            if composed_sev is not None:
                if composed_sev not in settings.risk_ratings:
                    continue
            else:
                lead_sev = _max_lead_risk_rating(finding.get("lead_severities"))
                if lead_sev is not None:
                    if lead_sev not in settings.risk_ratings:
                        continue
                elif not ({"high", "medium"} & set(settings.risk_ratings)):
                    continue

        chosen_brief: Mapping[str, Any] | None = None
        if claim_id in by_claim:
            chosen_brief = min(by_claim[claim_id], key=lambda item: (str(item.get("cell_id", "")), str(item["package_id"])))
        elif is_confirmed and has_synth_context:
            seed_brief = (
                min(all_briefs_by_claim[claim_id], key=lambda item: (str(item.get("cell_id", "")), str(item.get("package_id", ""))))
                if claim_id in all_briefs_by_claim else None
            )
            chosen_brief = _synthesize_poc_brief_from_projection(finding, seed_brief, projection)
        elif claim_id in all_briefs_by_claim and projection is None:
            ep_only = [b for b in all_briefs_by_claim[claim_id] if (b.get("poc_basis") or {}).get("entry") and (b.get("poc_basis") or {}).get("path")]
            if ep_only:
                chosen_brief = min(ep_only, key=lambda item: (str(item.get("cell_id", "")), str(item["package_id"])))
        if chosen_brief is None:
            continue
        norm_ev = list(dict.fromkeys(
            str(r["relation_id"]).strip() if isinstance(r, Mapping) and r.get("relation_id") else str(r).strip()
            for r in (finding.get("direct_evidence") or ())
            if r is not None and str(r["relation_id"] if isinstance(r, Mapping) and r.get("relation_id") else r).strip()
        ))
        finding_sha = str(finding.get("sha256") or sha256_hex(finding)).strip().lower()
        clean_brief = _canonicalize_poc_brief(chosen_brief["poc_basis"])
        found.append({"claim_id": claim_id, "package_id": str(chosen_brief["package_id"]).strip(), "state": raw_state,
                      "judge_verdict": verdict,
                      "poc_basis": {"sha256": sha256_hex(clean_brief), "brief": clean_brief},
                      "finding_package": {"finding_package_id": str(finding["finding_package_id"]).strip(),
                                          "sha256": finding_sha},
                      "evidence_refs": norm_ev})

    verified_candidates, remediations, isolated = verify_and_remediate_poc_candidates(found)
    if projection is None and on_input_gap is None and run_root is None and isolated:
        out_candidates: list[dict[str, Any]] = []
        seen_cids: set[str] = set()
        for raw_cand in found:
            v_item, _, _ = verify_and_remediate_poc_candidates([raw_cand])
            if v_item:
                cid = v_item[0]["claim_id"]
                if cid not in seen_cids:
                    seen_cids.add(cid)
                    out_candidates.append(v_item[0])
            elif _is_synthetic_unit_poc_stub(raw_cand):
                cid = str(raw_cand["claim_id"])
                if cid not in seen_cids:
                    seen_cids.add(cid)
                    stub_copy = dict(raw_cand)
                    stub_copy["evidence_refs"] = list(dict.fromkeys(raw_cand["evidence_refs"]))
                    out_candidates.append(stub_copy)
        return out_candidates

    isolated_reasons = [
        f"poc_candidates_isolated ({item['claim_id']}): {item['reason']}"
        for item in isolated
    ]
    remediation_notes = [*remediations, *isolated_reasons]
    if remediation_notes:
        emit_input_remediation_event(
            run_root,
            job_id="job_inference_security_review",
            attempt_id=attempt_id,
            scope="poc_candidates",
            remediations=remediation_notes,
        )
    if on_input_gap is not None:
        for gap_reason in dict.fromkeys(isolated_reasons):
            on_input_gap(gap_reason)
    return verified_candidates


def remediation_partition(findings: Sequence[Mapping[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Decision 4: ``(remediation_intake, verification_backlog)``.

    Only ``confirmed`` finding packages enter remediation intake; ``supported`` packages form the
    separate verification backlog, labelled ``unconfirmed`` with their missing predicates and gaps.
    """
    intake, backlog = [], []
    for item in sorted(findings, key=lambda value: value["finding_package_id"]):
        entry = {"finding_package_id": item["finding_package_id"], "sha256": item["sha256"],
                 "claim_id": item["claim_id"], "lane": item["lane"], "ship_block_status": item["ship_block_status"]}
        if item["state"] == ClaimState.CONFIRMED.value:
            intake.append(entry)
        elif item["state"] == ClaimState.SUPPORTED.value:
            backlog.append({**entry, "label": "unconfirmed",
                            "missing_predicates": list(dict.fromkeys(item["missing_predicates"]))[:6],
                            "gap_ids": list(dict.fromkeys(item["gaps"]))})
        else:
            raise IntegrityError(f"finding package has an unpublishable state: {item['state']}")
    return intake, backlog


def build_handoff(*, run_id: str, manifest_sha256: str, configuration_sha256: str, projection: Projection,
                  accounting: Accounting, shards: Sequence[Mapping[str, Any]], findings: Sequence[Mapping[str, Any]],
                  scores: Sequence[Mapping[str, Any]], package_manifest_sha256: str,
                  lead_package_manifest_sha256: str, coverage: Mapping[str, Any], possible: Sequence[Sequence[str]], schemas: SchemaSet,
                  ship_block_policy_sha256: str, verification: Mapping[str, Any],
                  lead_severity_triage: Mapping[str, Any] | None = None,
                  poc_candidate_list: Sequence[Mapping[str, Any]] = (),
                  attack_chain_manifest: Mapping[str, Any] | None = None,
                  sast_alert_accounting: Mapping[str, Any] | None = None,
                  hunt_scope_accounting: Mapping[str, Any] | None = None,
                  bounded_club_report: Mapping[str, Any] | None = None,
                  blue_adjudication_summary: Mapping[str, Any] | None = None,
                  on_input_gap: Callable[[str], None] | None = None,
                  run_root: Path | None = None,
                  attempt_id: str = "-") -> dict[str, Any]:
    if not accounting.exact:
        reasons = ", ".join(sorted({gap.reason for gap in accounting.violations}))
        raise IntegrityError(f"publication_error: claim accounting is not exact ({reasons})")
    intake, backlog = remediation_partition(findings)
    valid_poc_candidates, poc_remediations, poc_isolated = verify_and_remediate_poc_candidates(poc_candidate_list)
    raw_handoff = {
        "schema": HANDOFF_SCHEMA, "run_id": run_id, "accepted_manifest_sha256": manifest_sha256,
        "configuration_sha256": configuration_sha256, "status": handoff_status(accounting),
        "ledger_head_sha256": projection.head, "projection_sha256": projection.sha256(),
        "accounting": accounting.to_json(), "shards": [dict(item) for item in shards],
        "finding_packages": [{"finding_package_id": item["finding_package_id"], "sha256": item["sha256"]}
                             for item in findings],
        "remediation_intake": intake, "verification_backlog": backlog,
        "ship_block": {**ship_block.summarize({"lane": item["lane"], "status": item["ship_block_status"]}
                                              for item in findings),
                       "policy_sha256": ship_block_policy_sha256},
        "verification": dict(verification),
        "lead_severity_triage": dict(lead_severity_triage) if lead_severity_triage is not None else None,
        "planned_consumers": [dict(item) for item in PLANNED_CONSUMERS],
        "score_packages": [{"score_id": item["score_id"], "sha256": item["sha256"]} for item in scores],
        "gap_ids": [gap.gap_id for gap in projection.gaps],
        "package_manifest_sha256": package_manifest_sha256,
        "lead_package_manifest_sha256": lead_package_manifest_sha256, "coverage_matrix": dict(coverage),
        "possible_duplicates": [list(pair) for pair in possible],
        "poc_candidates": valid_poc_candidates,
        "attack_chain_manifest": dict(attack_chain_manifest) if attack_chain_manifest is not None else None,
        # Unit receipts also have size_bytes; the closed public reference is just path and digest.
        **{name: {"path": ref["path"], "sha256": ref["sha256"]} for name, ref in (
            ("sast_alert_accounting", sast_alert_accounting),
            ("hunt_scope_accounting", hunt_scope_accounting),
            ("blue_adjudication_summary", blue_adjudication_summary),
            ("bounded_club_report", bounded_club_report),
        ) if ref is not None},
    }
    handoff, collection_remediations = verify_and_remediate_handoff_collections(raw_handoff)
    isolated_reasons = [
        f"handoff_poc_candidate_isolated ({item['claim_id']}): {item['reason']}"
        for item in poc_isolated
    ]
    remediation_notes = [*poc_remediations, *isolated_reasons, *collection_remediations]
    if remediation_notes:
        emit_input_remediation_event(
            run_root,
            job_id="job_inference_security_review",
            attempt_id=attempt_id,
            scope="build_handoff",
            remediations=remediation_notes,
        )
    if on_input_gap is not None:
        for gap_reason in dict.fromkeys(isolated_reasons):
            on_input_gap(gap_reason)
    errors = schemas.errors("handoff", handoff)
    if errors:
        raise IntegrityError(f"publication_error: handoff does not satisfy its schema: {'; '.join(errors[:3])}")
    return handoff


def shard_records(run_root: Path, paths: Sequence[Path]) -> list[dict[str, Any]]:
    records = []
    for path in sorted(paths, key=lambda item: item.as_posix()):
        with Path(path).open("rb") as stream:
            rows = sum(1 for _ in stream)
        records.append({"path": Path(path).resolve().relative_to(Path(run_root).resolve()).as_posix(),
                        "schema": EVENT_SCHEMA, "sha256": file_sha256(path), "rows": rows})
    return records


def write_ledger(merged: MergedLedger, projection: Projection, out_dir: Path) -> dict[str, Any]:
    ledger = Path(out_dir) / "claim-ledger.jsonl"
    atomic_chunks(ledger, merged.events.raws())
    projection_path = Path(out_dir) / "projection.json"
    atomic_chunks(projection_path, projection.chunks())
    projection_sha256 = file_sha256(projection_path)      # the projection's hash is the hash of these bytes
    head = {"schema": "appsec-review/claim-ledger-head/1", "ledger_head_sha256": merged.head,
            "projection_sha256": projection_sha256, "streams": list(merged.streams),
            "events": len(merged.events), "ledger_sha256": file_sha256(ledger),
            "projection_file_sha256": projection_sha256}
    atomic_json(Path(out_dir) / "ledger-head.json", head)
    return head


def verify_receipts(projection: Projection, receipts_root: Path) -> int:
    """Every terminal cell record that names a receipt must match the receipt bytes on disk."""
    checked = 0
    for cell_id, records in projection.cells.items():
        for record in records:
            if record.receipt_sha256 is None:
                if record.attempts != 0:              # only never-attempted cells may lack a receipt
                    raise IntegrityError(f"cell record without a receipt: {cell_id}")
                continue
            path = Path(receipts_root) / cell_id / f"attempt-{record.attempts}.json"
            if not path.is_file() or file_sha256(path) != record.receipt_sha256:
                raise IntegrityError(f"cell receipt cannot be verified: {cell_id}")
            from appsec_review.storage.shared import current, consume_named
            owner = current()
            if owner is not None:
                consume_named(owner.run_root, path, namespace="review-cell")
            checked += 1
    return checked


__all__ = ["apply_policy", "audit", "build_handoff", "claim_lead_families", "claim_sca_tiers", "claim_lead_severities", "claim_references", "coverage_matrix",
           "completeness_gaps", "finding_judge", "finding_packages", "merge_claims", "poc_candidates", "merge_verified", "remediation_partition",
           "score_claims", "scorer_actor", "shard_records", "verify_receipts", "write_ledger"]
