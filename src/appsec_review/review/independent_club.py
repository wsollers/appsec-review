"""Shared closed vocabularies and immutable records for job_independent_review_club.

Independent Review Club is an autonomous, SAST-blind, code-dissection review cohort. Teams select
areas from a neutral component board (including untagged first-party components), record sealed
outside-in and inside-out readings before peer exchange, evaluate embedded Blue challenges without
granting Blue a veto, execute at most depth-1 bounded cross-scope follow-up reads against admitted
non-SAST evidence (recording absent evidence as producer-gap/1), and emit neutral predicate
propositions to the downstream independent verifier and deterministic adjudicator.
"""
from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field, replace
from enum import StrEnum
import hashlib
import json
import re
from typing import Any

from appsec_review.review import obligations
from appsec_review.review.claims import (
    claim_identity,
    normalize_cwe,
    normalize_security_predicate,
)
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.models import (
    SECURITY_PREDICATE_CWE_ROLLUP,
    Predicate,
    Role,
    SecurityPredicate,
)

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
LEAD_REMAINING_CLAIMS_OUTPUT_SCHEMA = "appsec-review/club-lead-remaining-claims/1"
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


@dataclass(frozen=True, slots=True, order=True)
class SourceRange:
    """The 1-based, inclusive lines of one file that a board area is assigned.

    ``start_char``/``end_char`` are set only when a single line is longer than a slice: the range is
    then that one line's characters ``[start_char:end_char]``.
    """

    path: str
    start_line: int
    end_line: int
    start_char: int = 0
    end_char: int = 0

    def __post_init__(self) -> None:
        if not self.path or not 1 <= self.start_line <= self.end_line:
            raise ValueError("invalid source range")
        if self.end_char and (self.start_line != self.end_line or not 0 <= self.start_char < self.end_char):
            raise ValueError("a character range needs exactly one line")

    def touches(self, start_line: int, end_line: int | None = None) -> bool:
        return start_line <= self.end_line and (end_line or start_line) >= self.start_line

    def to_dict(self) -> dict[str, Any]:
        body: dict[str, Any] = {"path": self.path, "start_line": self.start_line, "end_line": self.end_line}
        if self.end_char:
            body.update(start_char=self.start_char, end_char=self.end_char)
        return body


def source_ranges_from(rows: Any) -> tuple[SourceRange, ...]:
    """Read ``source_ranges`` of a serialized board item; boards written before slicing have none."""
    return tuple(SourceRange(**row) for row in rows or ())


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
    # Files of ``source_paths`` this area reviews only in part. A path without a range is assigned whole.
    source_ranges: tuple[SourceRange, ...] = ()
    # What is known about outside input getting to this area, in sentences for the reviewers.
    outside_input: tuple[str, ...] = ()
    # Whether other areas have the same source lines, in sentences for the reviewers.
    same_source: tuple[str, ...] = ()

    def ranges_for(self, path: str) -> tuple[SourceRange, ...]:
        return tuple(item for item in self.source_ranges if item.path == path)

    @property
    def whole_paths(self) -> tuple[str, ...]:
        """The files of the area that are not split."""
        return tuple(sorted(set(self.source_paths) - {item.path for item in self.source_ranges}))

    def to_dict(self) -> dict[str, Any]:
        body = asdict(self)
        if self.source_ranges:
            body["source_ranges"] = [item.to_dict() for item in self.source_ranges]
        else:
            del body["source_ranges"]
        for key in ("outside_input", "same_source"):
            if value := body.pop(key):
                body[key] = list(value)
        body["selection_provenance"] = self.selection_provenance.value
        body["state"] = self.state.value
        for key in ("behavior_tags", "available_sources", "missing_sources", "shared_boundaries",
                    "entity_ids", "graph_scopes", "source_paths"):
            body[key] = list(getattr(self, key))
        body["pii_metadata"] = [item.to_dict() for item in self.pii_metadata]
        return body

    def definition(self) -> dict[str, Any]:
        """The area itself, without how far its review is and which team has it."""
        return {key: value for key, value in self.to_dict().items() if key not in {"state", "claimed_by_team"}}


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


#: The alternative explanation in the record of a proposition that Embedded Blue's answer says nothing about.
NO_BLUE_ANSWER = "No decisive dominating mitigation established in Embedded Blue batch turn."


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
    # Other statements about the same place, weakness type and predicate, by proposition id. No verifier is told.
    same_place_as: tuple[str, ...] = ()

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
            **({"same_place_as": list(self.same_place_as)} if self.same_place_as else {}),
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


#: Starts the gap about the areas that ``max_areas_per_run`` left out. The final report finds it by this.
AREAS_NOT_CHECKED = "club_areas_not_checked: "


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
    propositions_deduplicated: int = 0
    areas_unfinished: int = 0
    areas_over_limit: int = 0               # left out by ``max_areas_per_run``; not in ``areas_available``
    areas_repeated_over_limit: int = 0      # left out too, but an area on the board has all their source lines
    work_complete: bool = True
    stage_stall_seconds: int = 0
    propositions_set_aside: Mapping[str, int] = field(default_factory=dict)
    verifier_handoff_places: int = 0        # ``verifier_handoffs_emitted`` counts statements, also several about one place
    propositions_withdrawn: int = 0         # not in ``propositions_emitted``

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
            "stage_stall_seconds": self.stage_stall_seconds,
            "club_elapsed_ms": self.club_elapsed_ms,
            "deadline_expired": self.deadline_expired,
            "eligible_components_total": self.eligible_components_total,
            "untagged_first_party_components_total": self.untagged_first_party_components_total,
            "withheld_non_blind_components": self.withheld_non_blind_components,
            "areas_available": self.areas_available,
            "areas_claimed": self.areas_claimed,
            "areas_closed": self.areas_closed,
            "areas_uncovered": self.areas_uncovered,
            "areas_unfinished": self.areas_unfinished,
            "areas_over_limit": self.areas_over_limit,
            "areas_repeated_over_limit": self.areas_repeated_over_limit,
            "work_complete": self.work_complete,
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
            "propositions_deduplicated": self.propositions_deduplicated,
            "propositions_set_aside": dict(sorted(self.propositions_set_aside.items())),
            "propositions_withdrawn": self.propositions_withdrawn,
            "propositions_disputed_by_blue": self.propositions_disputed_by_blue,
            "blue_dispositions": dict(sorted(self.blue_dispositions.items())),
            "zero_proposition_blue_skips": self.zero_proposition_blue_skips,
            "lead_blue_disagreements_preserved": self.lead_blue_disagreements_preserved,
            "autonomous_followups_by_resolution": dict(sorted(self.autonomous_followups_by_resolution.items())),
            "verifier_handoffs_emitted": self.verifier_handoffs_emitted,
            "verifier_handoff_places": self.verifier_handoff_places,
            "missing_sources_by_kind": dict(sorted(self.missing_sources_by_kind.items())),
        }
BROAD_UMBRELLA_CWE_IDS: frozenset[str] = frozenset({
    "CWE-20",
    "CWE-74",
    "CWE-119",
    "CWE-284",
    "CWE-362",
    "CWE-664",
    "CWE-682",
    "CWE-691",
    "CWE-707",
})

_DOUBLE_FREE_RE = re.compile(r"\b(?:double[- ]free|freed\s+twice|multiple\s+releases?)\b")
_INFINITE_LOOP_RE = re.compile(r"\b(?:infinite\s+loop|unbounded\s+(?:loop|recursion))\b")
_ALLOC_RESOURCE_RE = re.compile(
    r"\b(?:alloc\w*|malloc|calloc|realloc|heap|buffer|size|capacity|throttl\w*|memory|fd|descriptor)\b"
)
_TYPE_CONFUSION_RE = re.compile(
    r"\b(?:union|type\s+confusion|incompatible\s+type|(?:mode|type|tag|variant)\s+selector"
    r"|discriminant|reinterpret_cast)\b"
)
_SIGNED_NEG_RE = re.compile(r"\b(?:signed|negative|int(?:8|16|32|64)?_t)\b")
_UNSIGNED_COPY_RE = re.compile(
    r"\b(?:unsigned|size_t|uint(?:8|16|32|64)?_t|sign[- ]?exten\w*|sign[- ]?conver\w*"
    r"|memcpy|memmove|memset|strncpy|bcopy|copy)\b"
)
_FORMAT_STRING_RE = re.compile(r"\bformat[- ]string\b")
_OOB_WRITE_RE = re.compile(
    r"\b(?:out[- ]of[- ]bounds\s+write|oob\s+write|buffer\s+(?:overflow|overrun|copy|write)"
    r"|(?:heap|stack)[ -](?:buffer[ -])?overflow|underwrite|writes?\s+(?:past|beyond|outside)"
    r"|memcpy|memmove|strcpy|strcat|sprintf|vsprintf|gets|overflow\w*)\b"
)
_OOB_READ_ONLY_RE = re.compile(
    r"\b(?:out[- ]of[- ]bounds\s+read|oob\s+read|(?:buffer|heap|stack)[ -]over[- ]?read"
    r"|reads?\s+(?:past|beyond|outside))\b"
)
_WRITE_MUTATE_RE = re.compile(
    r"\b(?:writes?|writing|written|overwrite\w*|underwrite\w*|memcpy|memmove|memset"
    r"|strcpy|strncpy|strcat|strncat|sprintf|vsprintf|snprintf|gets|corrupt\w*|store[ds]?|mutat\w*)\b"
)
_UAF_DIRECT_RE = re.compile(
    r"\b(?:use[- ]after[- ]free|dangling\s+(?:pointer|ptr|reference|ref|view|iterator|span|handle)s?"
    r"|(?:unrefreshed|invalidated|stale)\s+(?:\w+\s+){0,2}(?:pointer|ptr|reference|ref|view|iterator)s?)\b"
)
_PTR_ACROSS_REALLOC_OR_FREE_RE = re.compile(
    r"\b(?:pointer|ptr|reference|view|iterator)s?\b.{0,80}\b(?:across|after)\s+(?:\w+\s+){0,2}"
    r"(?:realloc\w*|resize\w*|resizing|free|freed|freeing|dealloc\w*|release[ds]?)\b"
    r"|\b(?:realloc\w*|resize\w*|free|freed|dealloc\w*)\b.{0,80}\b(?:invalidat\w*|stale|unrefreshed|dangling)\b"
)
_SUBTRACTION_UNDERFLOW_RE = re.compile(
    r"\bunderflow\w*\b"
    r"|\bsubtract\w*\b.{0,80}\b(?:len(?:gth)?|size|size_t|unsigned|uint\d*_t|count|bytes?|offset|padding"
    r"|trailer|header|remaining|payload|bounds?|capacity)\b"
    r"|\b(?:len(?:gth)?|size|size_t|unsigned|uint\d*_t|count|bytes?|offset|padding|trailer|header|remaining"
    r"|payload)\b.{0,60}\bsubtract\w*\b"
)
_CRLF_HEADER_INJECTION_RE = re.compile(
    r"\bcrlf\b"
    r"|\\[rn]"
    r"|\b(?:carriage[- ]return|line[- ]feed)\b"
    r"|\b(?:http|response|request|header)\s+splitting\b"
    r"|\b(?:wire|http|request|response|mime|smtp)\s+headers?\b"
    r"|\bheaders?\b.{0,60}\b(?:newline|line[- ]break)s?\b"
    r"|\b(?:newline|line[- ]break)\s+injection\b"
)
_ARG_OPTION_MARKER_RE = re.compile(
    r"\bleading\s+(?:['\"`]?[-=]['\"`]?|(?:hyphen|dash)\b)"
    r"|\b(?:option|argument|flag)\s+(?:terminator|delimiter|injection|smuggling|flag)s?\b"
    r"|\bend[- ]of[- ]options\b"
    r"|(?:without|missing|lacks?|omits?)\s+(?:an?\s+)?['\"`]?--['\"`]?"
)
_CMD_INVOKE_MARKER_RE = re.compile(
    r"\b(?:gpgv?|exec\w*|spawn\w*|tar|git|ssh|scp|sftp|rsync|curl|wget|find|xargs"
    r"|sendmail|openssl|unzip|zip|7z|subproces\w*|argv|command|cli)\b"
)
_SHELL_INVOKE_MARKER_RE = re.compile(
    r"\b(?:sh\s+-c|/bin/(?:ba)?sh|cmd\.exe|powershell|system\s*\(|popen\s*\("
    r"|shell\s+(?:command|metacharacter|execution))\b"
)
_TOCTOU_DIRECT_RE = re.compile(r"\b(?:toctou|time[- ]of[- ]check)\b")
_FS_CHECK_RE = re.compile(
    r"\b(?:f?l?stat(?:64)?|access|faccessat|exists|is_symlink|is_file|is_dir"
    r"|readlink|realpath|symlink\s+check|path\s+check)\b"
)
_FS_USE_RE = re.compile(
    r"\b(?:f?open\w*|openat|creat\w*|unlink\w*|remove|removing|rename\w*"
    r"|chmod|fchmod\w*|chown|lchown|mkdir|rmdir|truncat\w*|symlink)\b"
)

_PRIMARY_CONSTRUCT_ENTITY_KINDS: frozenset[str] = frozenset({
    "symbol",
    "binary_function",
    "sink_site",
    "call_site",
    "ast_node",
    "source_span",
    "ir_entity",
    "binary_call_site",
    "custom",
})
_SECONDARY_CONSTRUCT_ENTITY_KINDS: frozenset[str] = frozenset({
    "build_action",
    "compile_unit",
    "executable",
    "library",
    "object_file",
    "build_artifact",
    "package",
    "archive_member",
    "bytecode_module",
    "managed_assembly",
    "wasm_module",
    "evidence_artifact",
})
_COARSE_CONTAINER_KINDS: frozenset[str] = frozenset({
    "component",
    "project",
})
_COARSE_FILE_OR_FACT_KINDS: frozenset[str] = frozenset({
    "source_file",
    "document_record",
    "precomputed_fact",
    "tag_assignment",
    "history_signal",
    "change_context_signal",
    "hotspot",
    "change",
    "flow_summary",
    "entry_point",
    "dataflow_path",
    "guard_fact",
    "range_fact",
})
BLUE_DISPOSITION_RANK: Mapping[BlueChallengeDisposition, int] = {
    BlueChallengeDisposition.UNRESOLVED: 1,
    BlueChallengeDisposition.NARROWS: 2,
    BlueChallengeDisposition.CONTRADICTS: 3,
}
_IDENTITY_MARKER_RE = re.compile(
    r"^(?:tm_[0-9a-f]{16}|ptc_[0-9a-f]{24}|asg_[0-9a-f]{24}|att_[0-9a-f]{24}|msg_[0-9a-f]{24}"
    r"|actor-[0-9a-f]+|cell-[0-9a-f]+|club_(?:team_lead|outside_in_reviewer|inside_out_reviewer|blue_challenger)"
    r"|disagrees_proceed|agrees_narrowed|unresolved_preserved|disputed_by_embedded_blue)$"
)


_NULL_DEREF_RE = re.compile(
    r"\b(?:null|nullptr|unchecked\s+(?:alloc\w*|malloc|calloc|realloc|new))\b"
)
_CWE476_UNBOUNDED_OVERFLOW_RE = re.compile(
    r"\b(?:buffer\s+(?:overflow|overrun)|(?:heap|stack)[ -](?:buffer[ -])?overflow"
    r"|out[- ]of[- ]bounds\s+write|oob\s+write|writes?\s+(?:past|beyond|outside)"
    r"|unbounded\s+(?:memcpy|memmove|strcpy|strcat|sprintf|copy)"
    r"|(?:memcpy|memmove|strcpy|strcat)\b.{0,80}\b(?:fixed[- ](?:size|length)|overflow\w*|overrun\w*"
    r"|without\s+(?:length|size|bounds?)\s+check))\b"
)
_INT_ERROR_TEXT_RE = re.compile(
    r"\b(?:integer\s+(?:overflow|underflow|wrap\w*|truncat\w*)|(?:divide|division|modulo)[- ]by[- ]zero)\b"
)
_RACE_TEXT_RE = re.compile(r"\b(?:race\s+condition|data\s+race)\b")
_CMD_INJECTION_TEXT_RE = re.compile(r"\b(?:command\s+injection|argument\s+injection|option\s+injection)\b")
_PATH_TRAVERSAL_TEXT_RE = re.compile(r"\b(?:path\s+traversal|directory\s+traversal|symlink\s+traversal)\b")
_INJECTION_TEXT_RE = re.compile(r"\b(?:sql|ldap|xpath|header|crlf|xss|template)\s+injection\b")
_AUTHN_BYPASS_TEXT_RE = re.compile(
    r"\b(?:authentication\s+bypass|unauthenticated\s+access|hard[- ]?coded\s+(?:secret|credential|password|key))\b"
)
_AUTHZ_BYPASS_TEXT_RE = re.compile(
    r"\b(?:authorization\s+bypass|missing\s+authorization|privilege\s+escalation|idor"
    r"|insecure\s+direct\s+object)\b"
)
_CRYPTO_WEAKNESS_TEXT_RE = re.compile(
    r"\b(?:weak\s+(?:cipher|hash|crypto\w*|prng|random\w*)|md5|sha[- ]?1|3des|rc4|ecb\s+mode"
    r"|broken\s+crypto\w*|unverified\s+signature)\b"
)
_RESOURCE_EXHAUSTION_TEXT_RE = re.compile(
    r"\b(?:denial[- ]of[- ]service|resource\s+exhaustion|memory\s+exhaustion|unbounded\s+allocation)\b"
)
_INSECURE_CONFIG_TEXT_RE = re.compile(
    r"\b(?:cleartext\s+transmission|world[- ]writable|insecure\s+(?:permission|configuration|default)s?"
    r"|overly\s+permissive)\b"
)

_OTHER_SECURITY_PREDICATE_BY_CWE: Mapping[str, SecurityPredicate] = {
    **SECURITY_PREDICATE_CWE_ROLLUP,
    **dict.fromkeys(
        ("CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-476", "CWE-787", "CWE-843", "CWE-415", "CWE-131"),
        SecurityPredicate.MEMORY_CORRUPTION,
    ),
    "CWE-416": SecurityPredicate.USE_AFTER_FREE,
    **dict.fromkeys(("CWE-125", "CWE-170", "CWE-126", "CWE-127"), SecurityPredicate.OUT_OF_BOUNDS_READ),
    **dict.fromkeys(
        ("CWE-190", "CWE-191", "CWE-195", "CWE-681", "CWE-682", "CWE-369"),
        SecurityPredicate.INTEGER_ERROR,
    ),
    **dict.fromkeys(("CWE-22", "CWE-23", "CWE-59", "CWE-36", "CWE-73"), SecurityPredicate.PATH_TRAVERSAL),
    **dict.fromkeys(("CWE-78", "CWE-88", "CWE-77"), SecurityPredicate.COMMAND_INJECTION),
    **dict.fromkeys(
        ("CWE-74", "CWE-79", "CWE-89", "CWE-93", "CWE-113", "CWE-134"),
        SecurityPredicate.INJECTION,
    ),
    **dict.fromkeys(("CWE-287", "CWE-290", "CWE-306", "CWE-798", "CWE-384"), SecurityPredicate.AUTHN_BYPASS),
    **dict.fromkeys(
        ("CWE-284", "CWE-285", "CWE-639", "CWE-862", "CWE-863", "CWE-269", "CWE-352"),
        SecurityPredicate.AUTHZ_BYPASS,
    ),
    **dict.fromkeys(
        ("CWE-326", "CWE-327", "CWE-328", "CWE-330", "CWE-347", "CWE-311", "CWE-338", "CWE-295", "CWE-321"),
        SecurityPredicate.CRYPTO_WEAKNESS,
    ),
    **dict.fromkeys(("CWE-362", "CWE-367", "CWE-366"), SecurityPredicate.RACE_CONDITION),
    **dict.fromkeys(
        ("CWE-400", "CWE-770", "CWE-789", "CWE-835", "CWE-674", "CWE-1333", "CWE-401", "CWE-772"),
        SecurityPredicate.RESOURCE_EXHAUSTION,
    ),
    **dict.fromkeys(
        ("CWE-319", "CWE-732", "CWE-16", "CWE-250", "CWE-276", "CWE-778"),
        SecurityPredicate.INSECURE_CONFIGURATION,
    ),
}


def _infer_other_security_predicate(norm_cwe: str | None, text: str) -> SecurityPredicate:
    """Resolve ``SecurityPredicate.OTHER`` to a domain-specific predicate from CWE or unambiguous text."""
    if norm_cwe is not None and norm_cwe in _OTHER_SECURITY_PREDICATE_BY_CWE:
        return _OTHER_SECURITY_PREDICATE_BY_CWE[norm_cwe]
    if _UAF_DIRECT_RE.search(text) or _PTR_ACROSS_REALLOC_OR_FREE_RE.search(text):
        return SecurityPredicate.USE_AFTER_FREE
    if _DOUBLE_FREE_RE.search(text):
        return SecurityPredicate.MEMORY_CORRUPTION
    if _OOB_READ_ONLY_RE.search(text) and not _WRITE_MUTATE_RE.search(text):
        return SecurityPredicate.OUT_OF_BOUNDS_READ
    if _OOB_WRITE_RE.search(text) or _TYPE_CONFUSION_RE.search(text) or _NULL_DEREF_RE.search(text):
        return SecurityPredicate.MEMORY_CORRUPTION
    if (
        (_SIGNED_NEG_RE.search(text) and _UNSIGNED_COPY_RE.search(text))
        or _SUBTRACTION_UNDERFLOW_RE.search(text)
        or _INT_ERROR_TEXT_RE.search(text)
    ):
        return SecurityPredicate.INTEGER_ERROR
    if (
        _TOCTOU_DIRECT_RE.search(text)
        or (_FS_CHECK_RE.search(text) and _FS_USE_RE.search(text))
        or _RACE_TEXT_RE.search(text)
    ):
        return SecurityPredicate.RACE_CONDITION
    if (
        _SHELL_INVOKE_MARKER_RE.search(text)
        or (_ARG_OPTION_MARKER_RE.search(text) and _CMD_INVOKE_MARKER_RE.search(text))
        or _CMD_INJECTION_TEXT_RE.search(text)
    ):
        return SecurityPredicate.COMMAND_INJECTION
    if _PATH_TRAVERSAL_TEXT_RE.search(text):
        return SecurityPredicate.PATH_TRAVERSAL
    if _CRLF_HEADER_INJECTION_RE.search(text) or _FORMAT_STRING_RE.search(text) or _INJECTION_TEXT_RE.search(text):
        return SecurityPredicate.INJECTION
    if _AUTHN_BYPASS_TEXT_RE.search(text):
        return SecurityPredicate.AUTHN_BYPASS
    if _AUTHZ_BYPASS_TEXT_RE.search(text):
        return SecurityPredicate.AUTHZ_BYPASS
    if _CRYPTO_WEAKNESS_TEXT_RE.search(text):
        return SecurityPredicate.CRYPTO_WEAKNESS
    if _INFINITE_LOOP_RE.search(text) or _RESOURCE_EXHAUSTION_TEXT_RE.search(text):
        return SecurityPredicate.RESOURCE_EXHAUSTION
    if _INSECURE_CONFIG_TEXT_RE.search(text):
        return SecurityPredicate.INSECURE_CONFIGURATION
    return SecurityPredicate.OTHER


def refine_club_proposition_cwe(
    cwe_id: str | None,
    security_predicate: SecurityPredicate | str,
    neutral_predicate: str,
    *,
    accepted_cwe_ids: Collection[str] | None = None,
) -> tuple[str | None, SecurityPredicate]:
    """Deterministically refine broad MITRE Pillar/umbrella Class CWEs and ``other`` predicates.

    Already-specific CWEs (anything outside ``BROAD_UMBRELLA_CWE_IDS``) are preserved unless a
    ``security_predicate == "other"`` ``CWE-476`` proposition explicitly describes an unbounded
    buffer copy/overflow rather than a NULL dereference; when ``accepted_cwe_ids`` is supplied,
    only accepted CWE IDs are returned.
    """
    sec_pred, _ = normalize_security_predicate(security_predicate)
    orig_was_other = sec_pred is SecurityPredicate.OTHER
    norm_cwe = normalize_cwe(str(cwe_id)) if cwe_id is not None and str(cwe_id).strip() else None
    text = " ".join(str(neutral_predicate or "").lower().split())
    accepted: frozenset[str] | None = None
    if accepted_cwe_ids is not None:
        accepted = frozenset(
            c for c in (normalize_cwe(str(item)) for item in accepted_cwe_ids) if c is not None
        )

    def _pick(*candidates: str) -> str | None:
        for candidate in candidates:
            if accepted is None or candidate in accepted:
                return candidate
        return None

    if orig_was_other:
        sec_pred = _infer_other_security_predicate(norm_cwe, text)
        if (
            norm_cwe == "CWE-476"
            and _CWE476_UNBOUNDED_OVERFLOW_RE.search(text)
            and not _NULL_DEREF_RE.search(text)
        ):
            chosen = _pick("CWE-787", "CWE-120")
            if chosen is not None:
                return chosen, SecurityPredicate.MEMORY_CORRUPTION

    if norm_cwe is None or norm_cwe not in BROAD_UMBRELLA_CWE_IDS:
        if norm_cwe is not None and accepted is not None and norm_cwe not in accepted:
            return None, sec_pred
        return norm_cwe, sec_pred

    if sec_pred is SecurityPredicate.USE_AFTER_FREE and norm_cwe in {"CWE-119", "CWE-664", "CWE-20", "CWE-691"}:
        chosen = _pick("CWE-415", "CWE-416") if _DOUBLE_FREE_RE.search(text) else _pick("CWE-416")
        if chosen is not None:
            return chosen, sec_pred

    if sec_pred is SecurityPredicate.RESOURCE_EXHAUSTION and norm_cwe in {
        "CWE-119",
        "CWE-664",
        "CWE-20",
        "CWE-691",
        "CWE-682",
    }:
        if _INFINITE_LOOP_RE.search(text) and not _ALLOC_RESOURCE_RE.search(text):
            chosen = _pick("CWE-835", "CWE-400", "CWE-770")
        else:
            chosen = _pick("CWE-770", "CWE-789", "CWE-400")
        if chosen is not None:
            return chosen, sec_pred

    if sec_pred is SecurityPredicate.MEMORY_CORRUPTION and norm_cwe in {
        "CWE-119",
        "CWE-20",
        "CWE-664",
        "CWE-682",
        "CWE-691",
        "CWE-707",
    }:
        if norm_cwe in {"CWE-119", "CWE-664", "CWE-20", "CWE-691"}:
            if _DOUBLE_FREE_RE.search(text):
                chosen = _pick("CWE-415", "CWE-416")
                if chosen is not None:
                    return chosen, SecurityPredicate.USE_AFTER_FREE
            if _UAF_DIRECT_RE.search(text) or _PTR_ACROSS_REALLOC_OR_FREE_RE.search(text):
                chosen = _pick("CWE-416")
                if chosen is not None:
                    return chosen, SecurityPredicate.USE_AFTER_FREE
        if norm_cwe in {"CWE-119", "CWE-20", "CWE-664", "CWE-682", "CWE-707"}:
            if _TYPE_CONFUSION_RE.search(text):
                chosen = _pick("CWE-843")
                if chosen is not None:
                    return chosen, sec_pred
            if _SIGNED_NEG_RE.search(text) and _UNSIGNED_COPY_RE.search(text):
                chosen = _pick("CWE-195", "CWE-787")
                if chosen is not None:
                    return chosen, sec_pred
            if _SUBTRACTION_UNDERFLOW_RE.search(text):
                chosen = _pick("CWE-191", "CWE-787")
                if chosen is not None:
                    return chosen, sec_pred
            if _FORMAT_STRING_RE.search(text):
                chosen = _pick("CWE-134")
                if chosen is not None:
                    return chosen, sec_pred
            if _OOB_READ_ONLY_RE.search(text) and not _WRITE_MUTATE_RE.search(text):
                chosen = _pick("CWE-125")
                if chosen is not None:
                    return chosen, SecurityPredicate.OUT_OF_BOUNDS_READ
            if _OOB_WRITE_RE.search(text) or norm_cwe == "CWE-119":
                chosen = _pick("CWE-787", "CWE-120")
                if chosen is not None:
                    return chosen, sec_pred

    if sec_pred is SecurityPredicate.OUT_OF_BOUNDS_READ and norm_cwe in {
        "CWE-119",
        "CWE-20",
        "CWE-664",
        "CWE-682",
        "CWE-707",
    }:
        chosen = _pick("CWE-125")
        if chosen is not None:
            return chosen, sec_pred

    if norm_cwe in {"CWE-74", "CWE-707"} and sec_pred in {
        SecurityPredicate.COMMAND_INJECTION,
        SecurityPredicate.INJECTION,
    }:
        if _ARG_OPTION_MARKER_RE.search(text) and (
            sec_pred is SecurityPredicate.COMMAND_INJECTION or _CMD_INVOKE_MARKER_RE.search(text)
        ):
            chosen = _pick("CWE-88", "CWE-78")
            if chosen is not None:
                return chosen, SecurityPredicate.COMMAND_INJECTION
        if norm_cwe == "CWE-74" and sec_pred is SecurityPredicate.COMMAND_INJECTION:
            chosen = _pick("CWE-78", "CWE-88") if _SHELL_INVOKE_MARKER_RE.search(text) else _pick("CWE-88", "CWE-78")
            if chosen is not None:
                return chosen, SecurityPredicate.COMMAND_INJECTION
        if sec_pred is SecurityPredicate.COMMAND_INJECTION:
            chosen = _pick("CWE-78", "CWE-88")
            if chosen is not None:
                return chosen, SecurityPredicate.COMMAND_INJECTION

    if norm_cwe in {"CWE-20", "CWE-74", "CWE-707"} and sec_pred is SecurityPredicate.INJECTION:
        if _CRLF_HEADER_INJECTION_RE.search(text):
            chosen = _pick("CWE-93", "CWE-113")
            if chosen is not None:
                return chosen, sec_pred

    if norm_cwe in {"CWE-362", "CWE-691"} and (
        sec_pred is SecurityPredicate.RACE_CONDITION or norm_cwe == "CWE-362"
    ):
        if _TOCTOU_DIRECT_RE.search(text) or (_FS_CHECK_RE.search(text) and _FS_USE_RE.search(text)):
            chosen = _pick("CWE-367")
            if chosen is not None:
                out_pred = SecurityPredicate.RACE_CONDITION if sec_pred is SecurityPredicate.OTHER else sec_pred
                return chosen, out_pred

    if norm_cwe in {"CWE-20", "CWE-707"} and sec_pred is SecurityPredicate.PATH_TRAVERSAL:
        chosen = _pick("CWE-22")
        if chosen is not None:
            return chosen, sec_pred

    if norm_cwe in {"CWE-20", "CWE-74", "CWE-707"} and sec_pred is SecurityPredicate.SQL_INJECTION:
        chosen = _pick("CWE-89")
        if chosen is not None:
            return chosen, sec_pred

    if norm_cwe in {"CWE-20", "CWE-74", "CWE-707"} and sec_pred is SecurityPredicate.CODE_INJECTION:
        chosen = _pick("CWE-94")
        if chosen is not None:
            return chosen, sec_pred

    if norm_cwe == "CWE-20" and sec_pred is SecurityPredicate.SSRF:
        chosen = _pick("CWE-918")
        if chosen is not None:
            return chosen, sec_pred

    if norm_cwe == "CWE-20" and sec_pred is SecurityPredicate.DESERIALIZATION:
        chosen = _pick("CWE-502")
        if chosen is not None:
            return chosen, sec_pred

    if norm_cwe in {"CWE-682", "CWE-20", "CWE-119"} and sec_pred is SecurityPredicate.INTEGER_ERROR:
        if _SIGNED_NEG_RE.search(text) and _UNSIGNED_COPY_RE.search(text):
            chosen = _pick("CWE-195", "CWE-681")
        elif _SUBTRACTION_UNDERFLOW_RE.search(text):
            chosen = _pick("CWE-191", "CWE-787", "CWE-190")
        elif re.search(r"\b(?:divide|division|modulo)[- ]by[- ]zero\b", text):
            chosen = _pick("CWE-369")
        elif re.search(r"\b(?:overflow\w*|wrap\w*)\b", text):
            chosen = _pick("CWE-190")
        else:
            chosen = None
        if chosen is not None:
            return chosen, sec_pred

    if norm_cwe == "CWE-284":
        if sec_pred is SecurityPredicate.AUTHN_BYPASS:
            chosen = _pick("CWE-287")
            if chosen is not None:
                return chosen, sec_pred
        if sec_pred is SecurityPredicate.AUTHZ_BYPASS and re.search(r"\bmissing\b", text):
            chosen = _pick("CWE-862")
            if chosen is not None:
                return chosen, sec_pred

    if accepted is not None and norm_cwe not in accepted:
        return None, sec_pred
    return norm_cwe, sec_pred


def _entity_kind_token(entity_id: str) -> str:
    if entity_id.startswith("asr:") and entity_id.count(":") >= 2:
        return entity_id.split(":", 2)[1]
    return "custom"


def primary_construct_entities(affected_entities: Sequence[str]) -> frozenset[str]:
    """Extract construct-level identities from ``affected_entities`` for cross-team overlap matching.

    Coarse ``asr:component:`` and ``asr:source_file:`` identities are excluded whenever symbol,
    sink, call-site, AST, span, IR, or build/artifact constructs are present.
    """
    cleaned = [str(eid).strip() for eid in affected_entities if str(eid).strip()]
    if not cleaned:
        return frozenset()
    tier1 = frozenset(eid for eid in cleaned if _entity_kind_token(eid) in _PRIMARY_CONSTRUCT_ENTITY_KINDS)
    if tier1:
        return tier1
    tier2 = frozenset(eid for eid in cleaned if _entity_kind_token(eid) in _SECONDARY_CONSTRUCT_ENTITY_KINDS)
    if tier2:
        return tier2
    tier3 = frozenset(
        eid
        for eid in cleaned
        if _entity_kind_token(eid) not in _COARSE_CONTAINER_KINDS
        and _entity_kind_token(eid) in _COARSE_FILE_OR_FACT_KINDS
    )
    if tier3:
        return tier3
    non_coarse = frozenset(eid for eid in cleaned if _entity_kind_token(eid) not in _COARSE_CONTAINER_KINDS)
    return non_coarse if non_coarse else frozenset(cleaned)


def statement_text(statement: str) -> str:
    """The words of a claim without their spacing. Two claims make the same statement only if these are equal."""
    return " ".join(statement.split())


def stated_claim(prop: NeutralVerifierProposition) -> tuple[str, str]:
    """What tells the club's claims apart. ``claim_identity`` alone has no statement: two faults of a function share it."""
    return prop.claim_id, statement_text(prop.neutral_predicate)


def _id_of_statement(claim_id: str, statement: str) -> str:
    """The id of a statement whose claim id belongs to another one."""
    return make_id("claim", 1, {"same_place_as": claim_id, "statement": statement})


def claim_ids_by_statement(claims: Iterable[tuple[str, str]]) -> dict[tuple[str, str], str]:
    """An id for each ``stated_claim``: its claim id, if no other statement has that one too.

    Of several statements the one with the lowest hash keeps the claim id, the others get one of their own. So neither the
    order of the answers nor what became of a statement decides, and a restart comes to the same ids.
    """
    statements: dict[str, set[str]] = {}
    for claim_id, statement in claims:
        statements.setdefault(claim_id, set()).add(statement)
    found: dict[tuple[str, str], str] = {}
    for claim_id, several in statements.items():
        first, *others = sorted(several, key=lambda statement: (sha256_hex(statement), statement))
        found[claim_id, first] = claim_id
        for statement in others:
            found[claim_id, statement] = _id_of_statement(claim_id, statement)
    return found


def ids_beside_lanes(lane_statements: Mapping[str, str]) -> Callable[[str, str], str]:
    """The id of a club claim, given its own id and statement, once the claims of the lanes are known.

    The club can't see the lanes, so its claim can have the id of a lane's claim that says something else. A lane's claim
    keeps its id. The club's gets one of its own if it says something else, and the lane's if it says the same, whichever of
    its statements the club gave the plain claim id. ``lane_statements`` has the words of each lane claim by its id.
    """
    said = {claim_id: statement_text(statement) for claim_id, statement in lane_statements.items()}
    lane_ids = {_id_of_statement(claim_id, statement): claim_id for claim_id, statement in said.items()}

    def own_id(claim_id: str, statement: str) -> str:
        words = statement_text(statement)
        if said.get(claim_id, words) != words:
            return _id_of_statement(claim_id, words)
        return lane_ids.get(claim_id, claim_id)

    return own_id


def count_places(linked: Iterable[tuple[str, Sequence[str]]]) -> int:
    """How many places the statements are about, each given as its proposition id and ``same_place_as``."""
    return len({min((proposition_id, *others)) for proposition_id, others in linked})


def _joined(size: int, pairs: Iterable[tuple[int, int]]) -> list[list[int]]:
    """The groups that the pairs make of the numbers below ``size``, by their lowest number."""
    lowest = list(range(size))

    def find(idx: int) -> int:
        while lowest[idx] != idx:
            lowest[idx] = lowest[lowest[idx]]
            idx = lowest[idx]
        return idx

    for left, right in pairs:
        one, other = sorted((find(left), find(right)))
        lowest[other] = one
    groups: dict[int, list[int]] = {}
    for idx in range(size):
        groups.setdefault(find(idx), []).append(idx)
    return list(groups.values())


@dataclass(frozen=True, slots=True)
class _CanonicalizedPropositionItem:
    prop: NeutralVerifierProposition
    constructs: frozenset[str]
    was_refined: bool
    has_symbol: bool
    order: int = 0

    def rank_key(self) -> tuple[Any, ...]:
        return (
            self.order,
            1 if self.was_refined else 0,
            0 if self.has_symbol else 1,
            -len(self.prop.admitted_evidence_ids),
            -len(self.constructs),
            self.prop.area_id,
            self.prop.claim_id,
            self.prop.proposition_id,
        )


def _merge_proposition_cluster(cluster: Sequence[_CanonicalizedPropositionItem]) -> NeutralVerifierProposition:
    ordered = sorted(cluster, key=lambda item: item.rank_key())
    winner = ordered[0].prop
    if len(ordered) == 1:
        return winner

    admitted_ev = tuple(
        sorted(
            {
                *(
                    str(eid)
                    for item in ordered
                    for eid in item.prop.admitted_evidence_ids
                    if str(eid) and not str(eid).startswith("asr:tool_observation:")
                ),
                *(
                    str(eid)
                    for item in ordered
                    for eid in item.prop.affected_entities
                    if LOGICAL_ID_RE.fullmatch(str(eid)) and not str(eid).startswith("asr:tool_observation:")
                ),
            }
        )
    )
    graph_scopes = tuple(sorted({str(gs) for item in ordered for gs in item.prop.graph_scopes if str(gs)}))
    disputed = any(item.prop.disputed_by_embedded_blue for item in ordered)
    dispositions = [item.prop.blue_disposition for item in ordered if item.prop.blue_disposition is not None]
    blue_disp = max(dispositions, key=lambda d: BLUE_DISPOSITION_RANK[d]) if dispositions else None
    req_preds = tuple(
        sorted(
            {pred for item in ordered for pred in item.prop.required_predicates},
            key=lambda pred: pred.value,
        )
    )

    actors_by_digest: dict[str, dict[str, Any]] = {}
    for item in ordered:
        for raw_rec in item.prop.origin_actor_records:
            rec_copy = dict(raw_rec)
            actors_by_digest.setdefault(canonical_digest(rec_copy), rec_copy)
    merged_actors = tuple(
        actors_by_digest[dg]
        for dg in sorted(
            actors_by_digest,
            key=lambda d: (
                str(actors_by_digest[d].get("actor_id") or ""),
                str(actors_by_digest[d].get("conversation_id") or ""),
                d,
            ),
        )
    )

    all_raw_markers = {
        str(marker)
        for item in ordered
        for marker in item.prop.forbidden_markers
        if str(marker)
    }
    neutral_text = winner.neutral_predicate
    for marker in sorted(all_raw_markers):
        if _IDENTITY_MARKER_RE.fullmatch(marker) and marker in neutral_text:
            neutral_text = neutral_text.replace(marker, "[redacted]")

    candidate_winner = replace(
        winner,
        neutral_predicate=neutral_text,
        required_predicates=req_preds,
        admitted_evidence_ids=admitted_ev,
        graph_scopes=graph_scopes,
    )
    winner_view_json = json.dumps(candidate_winner.verifier_view(), sort_keys=True)
    merged_markers = tuple(
        sorted(
            marker
            for marker in all_raw_markers
            if _IDENTITY_MARKER_RE.fullmatch(marker) or marker not in winner_view_json
        )
    )

    return replace(
        candidate_winner,
        disputed_by_embedded_blue=disputed,
        blue_disposition=blue_disp,
        forbidden_markers=merged_markers,
        origin_actor_records=merged_actors,
    )


def deduplicate_verifier_propositions(
    propositions: Sequence[NeutralVerifierProposition],
    *,
    accepted_cwe_ids: Collection[str] | None = None,
    order: Mapping[str, int] | None = None,
) -> tuple[NeutralVerifierProposition, ...]:
    """Refine umbrella CWEs and merge what several teams or areas stated in the same words.

    Propositions with the same weakness type and predicate about the same construct are one place. Only equal statements
    are merged there, since one function can have several such faults. The others stay apart, each with its own evidence
    and readers, name each other in ``same_place_as``, and get claim ids of their own (``claim_ids_by_statement``).

    Among copies the one whose proposition id has the lowest number in ``order`` stays (``issue_stream.COPY_ORDER``),
    so that a copy that the issue gate rated low never replaces one that goes on or still waits.
    """
    if not propositions:
        return ()

    items: list[_CanonicalizedPropositionItem] = []
    for prop in propositions:
        canon_cwe, canon_pred = refine_club_proposition_cwe(
            prop.cwe_id,
            prop.security_predicate,
            prop.neutral_predicate,
            accepted_cwe_ids=accepted_cwe_ids,
        )
        was_refined = (canon_cwe != prop.cwe_id) or (canon_pred != prop.security_predicate)
        if was_refined:
            recomputed_cid = claim_identity(prop.affected_entities, canon_cwe, canon_pred)
            recomputed_reqs = tuple(
                sorted(
                    obligations.required_predicates(
                        (),
                        security_predicate=canon_pred,
                        weakness_cwe=canon_cwe,
                        affected_entities=prop.affected_entities,
                    ),
                    key=lambda p: p.value,
                )
            )
            prop = replace(
                prop,
                claim_id=recomputed_cid,
                security_predicate=canon_pred,
                cwe_id=canon_cwe,
                required_predicates=recomputed_reqs,
            )
        constructs = primary_construct_entities(prop.affected_entities)
        has_sym = any(_entity_kind_token(eid) == "symbol" for eid in prop.affected_entities)
        items.append(
            _CanonicalizedPropositionItem(
                prop=prop,
                constructs=constructs,
                was_refined=was_refined,
                has_symbol=has_sym,
                order=(order or {}).get(prop.proposition_id, 0),
            )
        )

    buckets: dict[tuple[str, str], list[_CanonicalizedPropositionItem]] = {}
    for item in items:
        bkey = (item.prop.security_predicate.value, item.prop.cwe_id or "")
        buckets.setdefault(bkey, []).append(item)

    merged_all: list[NeutralVerifierProposition] = []
    for bkey in sorted(buckets):
        bucket = sorted(buckets[bkey], key=lambda it: it.rank_key())
        near = [
            (i, j)
            for i in range(len(bucket))
            for j in range(i + 1, len(bucket))
            if bucket[i].prop.claim_id == bucket[j].prop.claim_id
            or (bucket[i].constructs and bool(bucket[i].constructs & bucket[j].constructs))
        ]
        said = [statement_text(item.prop.neutral_predicate) for item in bucket]
        copies = _joined(len(bucket), ((i, j) for i, j in near if said[i] == said[j]))
        merged = {group[0]: _merge_proposition_cluster([bucket[idx] for idx in group]) for group in copies}
        for place in _joined(len(bucket), near):
            here = [merged[idx] for idx in place if idx in merged]
            ids = sorted(prop.proposition_id for prop in here)
            merged_all.extend(
                replace(prop, same_place_as=tuple(other for other in ids if other != prop.proposition_id)) for prop in here)

    claim_ids = claim_ids_by_statement(map(stated_claim, merged_all))
    return tuple(sorted(
        (replace(prop, claim_id=claim_ids[stated_claim(prop)]) for prop in merged_all),
        key=lambda p: (p.claim_id, p.area_id, p.proposition_id)))


def derive_club_model_inflight_caps(
    *,
    max_concurrent_inflight_calls: int,
    models: Mapping[str, Any],
    explicit_caps: Mapping[str, int] | None = None,
) -> dict[str, int]:
    """Derive deterministic per-model inflight caps bounded by ``max_concurrent_inflight_calls``.

    When multiple distinct models share the club (for example ``gemini-4-carbon`` discovery/lead
    calls alongside fast ``gpt-6.3-astra`` framing, outside-in, embedded-blue, and rescue calls)
    and ``max_concurrent_inflight_calls >= 4``, slow primary models are capped below the global
    limit so reserved fast-lane capacity remains permanently unstarved.
    """
    if type(max_concurrent_inflight_calls) is not int or max_concurrent_inflight_calls < 1:
        raise ValueError("max_concurrent_inflight_calls must be a positive integer")
    total = max_concurrent_inflight_calls

    profile_to_model: dict[str, str] = {}
    for prof_name, prof_cfg in sorted(models.items()):
        model_name = (
            prof_cfg["model"]
            if isinstance(prof_cfg, Mapping)
            else getattr(prof_cfg, "model", None)
        )
        if not isinstance(model_name, str) or not model_name:
            raise ValueError(f"club model profile {prof_name!r} is missing a valid model identifier")
        profile_to_model[str(prof_name)] = model_name

    distinct_models = tuple(sorted(set(profile_to_model.values())))
    if not distinct_models:
        raise ValueError("models must define at least one model profile")

    caps: dict[str, int] = {}
    if len(distinct_models) <= 1 or total <= 3:
        for model_name in distinct_models:
            caps[model_name] = total
    else:
        default_model = profile_to_model.get("default", distinct_models[0])
        gemini_models = tuple(m for m in distinct_models if m.startswith("gemini-"))
        heavy_set = set(gemini_models) if gemini_models else {default_model}
        if len(heavy_set) == len(distinct_models):
            heavy_set = {default_model}
        heavy_models = tuple(m for m in distinct_models if m in heavy_set)
        fast_models = tuple(m for m in distinct_models if m not in heavy_set)

        if total <= 16:
            heavy_budget = min(8 * len(heavy_models), max(len(heavy_models), (total + 2) // 2))
            heavy_budget = min(heavy_budget, total - len(fast_models))
        else:
            fast_reserve = max(6, total - (total + 1) // 2)
            heavy_budget = max(len(heavy_models), total - min(total - len(heavy_models), fast_reserve))
        fast_budget = max(len(fast_models), total - heavy_budget)

        for idx, m in enumerate(heavy_models):
            base, rem = divmod(heavy_budget, len(heavy_models))
            caps[m] = max(1, base + (1 if idx < rem else 0))
        for idx, m in enumerate(fast_models):
            base, rem = divmod(fast_budget, len(fast_models))
            caps[m] = max(1, base + (1 if idx < rem else 0))

    if explicit_caps is not None:
        if not isinstance(explicit_caps, Mapping):
            raise ValueError("explicit_caps must be a mapping when provided")
        for raw_key, raw_cap in sorted(explicit_caps.items(), key=lambda item: str(item[0])):
            if type(raw_cap) is not int or not 1 <= raw_cap <= total:
                raise ValueError(
                    f"model inflight cap for {raw_key!r} must be an integer between 1 and {total}"
                )
            key_str = str(raw_key)
            resolved_model = profile_to_model.get(key_str, key_str)
            caps[resolved_model] = raw_cap

    return dict(sorted(caps.items()))
