"""Shared closed vocabularies and immutable records for job_independent_review_club.

Independent Review Club is an autonomous, SAST-blind, code-dissection review cohort. Teams select
areas from a neutral component board (including untagged first-party components), record sealed
outside-in and inside-out readings before peer exchange, evaluate embedded Blue challenges without
granting Blue a veto, execute at most depth-1 bounded cross-scope follow-up reads against admitted
non-SAST evidence (recording absent evidence as producer-gap/1), and emit neutral predicate
propositions to the downstream independent verifier and deterministic adjudicator.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from enum import StrEnum
import hashlib
import json
import re
from typing import Any

from appsec_review.review.identity import sha256_hex
from appsec_review.review.models import Predicate, Role, SecurityPredicate

JOB_ID = "job_independent_review_club"
JOB_NAME = "independent_review_club"
GUIDANCE_JOB = "independent-review-club"
COHORT_ID = "independent_review_club"

JOB_SCHEMA = "appsec-review/independent-review-club/1"
HANDOFF_SCHEMA = "appsec-review/independent-review-club-handoff/1"
BOARD_SCHEMA = "appsec-review/independent-club-board/1"
OBSERVATION_SCHEMA = "appsec-review/independent-club-observation/1"
RECONCILIATION_SCHEMA = "appsec-review/independent-club-reconciliation/1"
CHALLENGE_SCHEMA = "appsec-review/independent-club-challenge/1"
PROPOSITION_HANDOFF_SCHEMA = "appsec-review/independent-club-verifier-handoff/1"
FOLLOWUP_LEDGER_SCHEMA = "appsec-review/independent-club-followup-ledger/1"
TIMELINE_SCHEMA = "appsec-review/independent-club-timeline/1"
METRICS_SCHEMA = "appsec-review/independent-club-metrics/1"
COHORT_ACCOUNTING_SCHEMA = "appsec-review/independent-club-accounting/1"

LEAD_SELECTION_OUTPUT_SCHEMA = "appsec-review/club-lead-selection/1"
REVIEWER_OBSERVATION_OUTPUT_SCHEMA = "appsec-review/club-reviewer-observation/1"
LEAD_RECONCILIATION_OUTPUT_SCHEMA = "appsec-review/club-lead-reconciliation/1"
BLUE_CHALLENGE_OUTPUT_SCHEMA = "appsec-review/club-blue-challenge/1"

CLUB_ROLES: tuple[Role, ...] = (
    Role.CLUB_TEAM_LEAD,
    Role.CLUB_OUTSIDE_IN_REVIEWER,
    Role.CLUB_INSIDE_OUT_REVIEWER,
    Role.CLUB_BLUE_CHALLENGER,
)

OPAQUE_PARTICIPANT_RE = re.compile(r"^ptc_[0-9a-f]{24}$")
OPAQUE_TEAM_RE = re.compile(r"^tm_[0-9a-f]{16}$")
OPAQUE_ASSIGNMENT_RE = re.compile(r"^asg_[0-9a-f]{24}$")
OPAQUE_ATTEMPT_RE = re.compile(r"^att_[0-9a-f]{24}$")
OPAQUE_MESSAGE_RE = re.compile(r"^msg_[0-9a-f]{24}$")
LOGICAL_ID_RE = re.compile(r"^asr:[a-z][a-z0-9_]*:[0-9a-f]{64}$")


class AreaState(StrEnum):
    AVAILABLE = "available"
    ASSIGNED = "assigned"
    CLOSED = "closed"


class SelectionProvenance(StrEnum):
    BLIND_INVENTORY = "blind_inventory"
    BEHAVIOR_TAG = "behavior_tag"
    UNTAGGED_FIRST_PARTY = "untagged_first_party"
    SHARED_BOUNDARY = "shared_boundary"
    SAST_TAINTED_WITHHELD = "sast_tainted_withheld"
    UNKNOWN_WITHHELD = "unknown_withheld"


class ReadingDirection(StrEnum):
    OUTSIDE_IN = "outside_in"
    INSIDE_OUT = "inside_out"


class FactOrigin(StrEnum):
    INDEPENDENT = "independent"
    COLLABORATIVE = "collaborative"


class AssignmentLifecycle(StrEnum):
    UNSTARTED = "unstarted"
    DISPATCHED_NO_RESULT = "dispatched_no_result"
    RETURNED_NOT_INCLUDED = "returned_not_included"
    INCLUDED_IN_DISPATCHED_TURN = "included_in_dispatched_turn"
    SIGNED_OFF_FINAL = "signed_off_final"
    NO_CLAIM = "no_claim"
    WRAPPER_FAILED = "wrapper_failed"
    CLI_FAILED = "cli_failed"
    MODEL_FAILED = "model_failed"
    SCHEMA_FAILED = "schema_failed"
    EXPIRED_NO_DISPATCH = "expired_no_dispatch"


class FailureLayer(StrEnum):
    NONE = "none"
    WRAPPER = "wrapper"
    CLI = "cli"
    MODEL = "model"
    SCHEMA = "schema"
    DEADLINE = "deadline"


class InboxKind(StrEnum):
    TEAM = "team_inbox"
    CROSS_TEAM = "cross_team_inbox"


class InboxDeliveryState(StrEnum):
    QUEUED = "queued"
    INCLUDED_IN_DISPATCHED_TURN = "included_in_dispatched_turn"
    ANSWERED = "answered"
    UNANSWERED_AT_CUTOFF = "unanswered_at_cutoff"
    DENIED_ACCESS = "denied_access"


class BlueChallengeDisposition(StrEnum):
    CONTRADICTS = "contradicts"
    NARROWS = "narrows"
    UNRESOLVED = "unresolved"


class FollowupResolution(StrEnum):
    DISPATCHED_DEPTH1 = "dispatched_depth1"
    SETTLED = "settled"
    UNRESOLVED_MISSING_EVIDENCE = "unresolved_missing_evidence"
    DENIED_DEPTH_LIMIT = "denied_depth_limit"
    DENIED_EXPIRED = "denied_expired"
    DENIED_OUT_OF_SCOPE = "denied_out_of_scope"


class TimelinePhase(StrEnum):
    ASSIGNED = "assigned"
    EVIDENCE_SHOWN = "evidence_shown"
    REQUEST_ALLOWED = "request_allowed"
    REQUEST_DENIED = "request_denied"
    RESULTS_RETURNED = "results_returned"
    INCLUDED_IN_NEXT_DISPATCH = "included_in_next_dispatch"
    CITED_OR_FINISHED = "cited_or_finished"


def canonical_digest(body: Mapping[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


@dataclass(frozen=True, slots=True)
class PiiMetadataRef:
    """Metadata-only PII classification/read/movement anchor; never holds personal values."""

    entity_id: str
    classification_kind: str
    category: str
    resolving_source_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class ComponentBoardItem:
    area_id: str
    component_id: str
    name: str
    ownership: str
    untagged_first_party: bool
    selection_provenance: SelectionProvenance
    behavior_tags: tuple[str, ...]
    available_sources: tuple[str, ...]
    missing_sources: tuple[str, ...]
    shared_boundaries: tuple[str, ...]
    pii_metadata: tuple[PiiMetadataRef, ...]
    entity_ids: tuple[str, ...]
    graph_scopes: tuple[str, ...]
    source_paths: tuple[str, ...]
    state: AreaState = AreaState.AVAILABLE
    claimed_by_team: str | None = None

    def to_dict(self) -> dict[str, Any]:
        body = asdict(self)
        body["selection_provenance"] = self.selection_provenance.value
        body["state"] = self.state.value
        for key in ("behavior_tags", "available_sources", "missing_sources", "shared_boundaries",
                    "entity_ids", "graph_scopes", "source_paths"):
            body[key] = list(getattr(self, key))
        body["pii_metadata"] = [item.to_dict() for item in self.pii_metadata]
        return body


@dataclass(frozen=True, slots=True)
class SealedObservation:
    observation_id: str
    team_id: str
    area_id: str
    participant_id: str
    assignment_id: str
    attempt_id: str
    direction: ReadingDirection
    persona: str
    prediction: str
    observation_summary: str
    citations: tuple[str, ...]
    strongest_counterevidence: str
    counterevidence_citations: tuple[str, ...]
    uncertainty_and_limits: str
    missing_fact: str | None
    missing_supplier: str | None
    fact_origin: FactOrigin = FactOrigin.INDEPENDENT
    sealed_at_ns: int = 0
    seal_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        body = {
            "schema": OBSERVATION_SCHEMA,
            "observation_id": self.observation_id,
            "team_id": self.team_id,
            "area_id": self.area_id,
            "participant_id": self.participant_id,
            "assignment_id": self.assignment_id,
            "attempt_id": self.attempt_id,
            "direction": self.direction.value,
            "persona": self.persona,
            "prediction": self.prediction,
            "observation_summary": self.observation_summary,
            "citations": list(self.citations),
            "strongest_counterevidence": self.strongest_counterevidence,
            "counterevidence_citations": list(self.counterevidence_citations),
            "uncertainty_and_limits": self.uncertainty_and_limits,
            "missing_fact": self.missing_fact,
            "missing_supplier": self.missing_supplier,
            "fact_origin": self.fact_origin.value,
            "sealed_at_ns": self.sealed_at_ns,
        }
        digest = self.seal_sha256 or canonical_digest(body)
        return {**body, "seal_sha256": digest}


@dataclass(frozen=True, slots=True)
class BlueChallengeRecord:
    challenge_id: str
    proposition_id: str
    team_id: str
    area_id: str
    participant_id: str
    assignment_id: str
    attempt_id: str
    disposition: BlueChallengeDisposition
    scope_critique: str
    alternative_explanation: str
    citations: tuple[str, ...]
    lead_response_position: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": CHALLENGE_SCHEMA,
            "challenge_id": self.challenge_id,
            "proposition_id": self.proposition_id,
            "team_id": self.team_id,
            "area_id": self.area_id,
            "participant_id": self.participant_id,
            "assignment_id": self.assignment_id,
            "attempt_id": self.attempt_id,
            "disposition": self.disposition.value,
            "scope_critique": self.scope_critique,
            "alternative_explanation": self.alternative_explanation,
            "citations": list(self.citations),
            "lead_response_position": self.lead_response_position,
        }


@dataclass(frozen=True, slots=True)
class AutonomousFollowupRecord:
    """Bounded depth-1 cross-scope follow-up or deterministic missing-evidence gap record."""

    followup_id: str
    team_id: str
    origin_area_id: str
    origin_participant_id: str
    subject_anchor: str
    deciding_question: str
    evidence_already_examined: tuple[str, ...]
    missing_evidence_description: str
    appropriate_supplier: str
    depth: int
    resolution: FollowupResolution
    resolved_citations: tuple[str, ...] = ()
    gap_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "followup_id": self.followup_id,
            "team_id": self.team_id,
            "origin_area_id": self.origin_area_id,
            "origin_participant_id": self.origin_participant_id,
            "subject_anchor": self.subject_anchor,
            "deciding_question": self.deciding_question,
            "evidence_already_examined": list(self.evidence_already_examined),
            "missing_evidence_description": self.missing_evidence_description,
            "appropriate_supplier": self.appropriate_supplier,
            "depth": self.depth,
            "resolution": self.resolution.value,
            "resolved_citations": list(self.resolved_citations),
            "gap_id": self.gap_id,
        }


@dataclass(frozen=True, slots=True)
class NeutralVerifierProposition:
    """Blinded neutral predicate handoff to independent_verifier; carries zero votes or narratives."""

    proposition_id: str
    claim_id: str
    area_id: str
    component_id: str
    neutral_predicate: str
    security_predicate: SecurityPredicate
    cwe_id: str | None
    required_predicates: tuple[Predicate, ...]
    affected_entities: tuple[str, ...]
    admitted_evidence_ids: tuple[str, ...]
    graph_scopes: tuple[str, ...]
    disputed_by_embedded_blue: bool
    blue_disposition: BlueChallengeDisposition | None
    forbidden_markers: tuple[str, ...] = ()
    origin_actor_records: tuple[dict[str, Any], ...] = ()

    def verifier_view(self) -> dict[str, Any]:
        return {
            "proposition_id": self.proposition_id,
            "claim_id": self.claim_id,
            "area_id": self.area_id,
            "component_id": self.component_id,
            "neutral_predicate": self.neutral_predicate,
            "security_predicate": self.security_predicate.value,
            "cwe_id": self.cwe_id,
            "required_predicates": [item.value for item in self.required_predicates],
            "affected_entities": list(self.affected_entities),
            "admitted_evidence_ids": list(self.admitted_evidence_ids),
            "graph_scopes": list(self.graph_scopes),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.verifier_view(),
            "disputed_by_embedded_blue": self.disputed_by_embedded_blue,
            "blue_disposition": None if self.blue_disposition is None else self.blue_disposition.value,
            "forbidden_markers_sha256": [sha256_hex(marker) for marker in self.forbidden_markers],
            "forbidden_markers": list(self.forbidden_markers),
            "origin_actor_records": [dict(item) for item in self.origin_actor_records],
        }


@dataclass(frozen=True, slots=True)
class TimelineEvent:
    """Sanitized read-only operator timeline event; never holds source bodies, secrets or raw searches."""

    sequence: int
    phase: TimelinePhase
    timestamp_ns: int
    team_id: str | None
    participant_id: str | None
    role: str | None
    assignment_id: str | None
    attempt_id: str | None
    area_id: str | None
    detail_code: str
    evidence_refs: tuple[str, ...] = ()
    limits: Mapping[str, int | None] = field(default_factory=dict)
    receipt_sha256: str | None = None
    historical_available: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "sequence": self.sequence,
            "phase": self.phase.value,
            "timestamp_ns": self.timestamp_ns,
            "team_id": self.team_id,
            "participant_id": self.participant_id,
            "role": self.role,
            "assignment_id": self.assignment_id,
            "attempt_id": self.attempt_id,
            "area_id": self.area_id,
            "detail_code": self.detail_code,
            "evidence_refs": list(self.evidence_refs[:128]),
            "evidence_refs_omitted": max(0, len(self.evidence_refs) - 128),
            "limits": dict(sorted(self.limits.items())),
            "receipt_sha256": self.receipt_sha256,
            "historical_available": self.historical_available,
        }


@dataclass(frozen=True, slots=True)
class ClubCohortAccounting:
    """Published accounting record consumed by smoke_score, scorecard, and telemetry reports."""

    run_id: str
    attempt_id: str
    target_snapshot: str
    manifest_sha256: str
    read_view_sha256: str
    cohort: str
    sast_blind: bool
    leaked_sast_fields: tuple[str, ...]
    teams_configured: int
    logical_participants_total: int
    max_concurrent_inflight_observed: int
    club_deadline_seconds: int
    club_elapsed_ms: int
    deadline_expired: bool
    eligible_components_total: int
    untagged_first_party_components_total: int
    withheld_non_blind_components: int
    areas_available: int
    areas_claimed: int
    areas_closed: int
    areas_uncovered: int
    area_claim_collisions: int
    assignments_by_lifecycle: Mapping[str, int]
    failures_by_layer: Mapping[str, int]
    deduplicated_resubmissions: int
    expired_post_deadline_skips: int
    no_claim_teams: int
    sealed_outside_in_count: int
    sealed_inside_out_count: int
    independent_facts_count: int
    collaborative_facts_count: int
    team_inbox_counts: Mapping[str, int]
    cross_team_inbox_counts: Mapping[str, int]
    recipient_access_denials: int
    propositions_emitted: int
    propositions_disputed_by_blue: int
    blue_dispositions: Mapping[str, int]
    zero_proposition_blue_skips: int
    lead_blue_disagreements_preserved: int
    autonomous_followups_by_resolution: Mapping[str, int]
    verifier_handoffs_emitted: int
    missing_sources_by_kind: Mapping[str, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": COHORT_ACCOUNTING_SCHEMA,
            "run_id": self.run_id,
            "attempt_id": self.attempt_id,
            "target_snapshot": self.target_snapshot,
            "manifest_sha256": self.manifest_sha256,
            "read_view_sha256": self.read_view_sha256,
            "cohort": self.cohort,
            "sast_blind": self.sast_blind,
            "leaked_sast_fields": list(self.leaked_sast_fields),
            "teams_configured": self.teams_configured,
            "logical_participants_total": self.logical_participants_total,
            "max_concurrent_inflight_observed": self.max_concurrent_inflight_observed,
            "club_deadline_seconds": self.club_deadline_seconds,
            "club_elapsed_ms": self.club_elapsed_ms,
            "deadline_expired": self.deadline_expired,
            "eligible_components_total": self.eligible_components_total,
            "untagged_first_party_components_total": self.untagged_first_party_components_total,
            "withheld_non_blind_components": self.withheld_non_blind_components,
            "areas_available": self.areas_available,
            "areas_claimed": self.areas_claimed,
            "areas_closed": self.areas_closed,
            "areas_uncovered": self.areas_uncovered,
            "area_claim_collisions": self.area_claim_collisions,
            "assignments_by_lifecycle": dict(sorted(self.assignments_by_lifecycle.items())),
            "failures_by_layer": dict(sorted(self.failures_by_layer.items())),
            "deduplicated_resubmissions": self.deduplicated_resubmissions,
            "expired_post_deadline_skips": self.expired_post_deadline_skips,
            "no_claim_teams": self.no_claim_teams,
            "sealed_outside_in_count": self.sealed_outside_in_count,
            "sealed_inside_out_count": self.sealed_inside_out_count,
            "independent_facts_count": self.independent_facts_count,
            "collaborative_facts_count": self.collaborative_facts_count,
            "team_inbox_counts": dict(sorted(self.team_inbox_counts.items())),
            "cross_team_inbox_counts": dict(sorted(self.cross_team_inbox_counts.items())),
            "recipient_access_denials": self.recipient_access_denials,
            "propositions_emitted": self.propositions_emitted,
            "propositions_disputed_by_blue": self.propositions_disputed_by_blue,
            "blue_dispositions": dict(sorted(self.blue_dispositions.items())),
            "zero_proposition_blue_skips": self.zero_proposition_blue_skips,
            "lead_blue_disagreements_preserved": self.lead_blue_disagreements_preserved,
            "autonomous_followups_by_resolution": dict(sorted(self.autonomous_followups_by_resolution.items())),
            "verifier_handoffs_emitted": self.verifier_handoffs_emitted,
            "missing_sources_by_kind": dict(sorted(self.missing_sources_by_kind.items())),
        }
