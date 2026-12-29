"""Shared closed contracts for Plan 2: SAST triage, independent review, and blue adjudication.

Every chunk in the separated team-responsibility architecture imports these vocabularies and
frozen records rather than inventing ad hoc string states:

1. **SAST alert accounting** (``SAST_ALERT_ACCOUNTING_SCHEMA``): every eligible existing SAST
   alert is frozen before admission/packaging and ends the run in exactly one explicit state:
   ``claim``, ``linked_duplicate``, ``reviewed_no_claim``, ``set_aside:<outcome>`` when the issue gate
   set it aside, or ``incomplete:<reason>``. Out-of-scope observations (vendored, generated, test, sdk,
   stylistic, non-lead) are recorded separately.
2. **Independent source review** (``HUNT_SCOPE_ACCOUNTING_SCHEMA``): tags each hunt run as
   ``independent_scanner_blind`` or ``scanner_assisted_diagnostic`` and tracks configured,
   assigned, completed, and incomplete review units plus zero-leakage verification.
3. **Multi-origin claims & Blue adjudication** (``BLUE_ADJUDICATION_SUMMARY_SCHEMA``): preserves
   every originating lane, package, cell set, and statement on merged claims (flagging statement
   disagreements explicitly) and classifies each distinct claim's blue exposure, direct challenge,
   decisive refutation, unresolved challenge, retention, or non-referral.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from appsec_review.review.issue_stream import Outcome

SAST_ALERT_ACCOUNTING_SCHEMA = "appsec-review/sast-alert-accounting/1"
HUNT_SCOPE_ACCOUNTING_SCHEMA = "appsec-review/hunt-scope-accounting/1"
BLUE_ADJUDICATION_SUMMARY_SCHEMA = "appsec-review/blue-adjudication-summary/1"

SAST_INCOMPLETE_PREFIX = "incomplete:"
SAST_SET_ASIDE_PREFIX = "set_aside:"


class SastTerminalDisposition(StrEnum):
    """Completed SAST alert dispositions (non-incomplete)."""

    CLAIM = "claim"
    LINKED_DUPLICATE = "linked_duplicate"
    REVIEWED_NO_CLAIM = "reviewed_no_claim"


class SastIncompleteReason(StrEnum):
    """Closed reason codes for ``incomplete:<reason>`` on an eligible SAST alert."""

    SEVERITY_POLICY = "severity_policy"
    UNASSESSED_UNKNOWN = "unassessed_unknown"
    EXPLORATION_CUTOFF = "exploration_cutoff"
    REPEATED_PATTERN = "repeated_pattern"
    FIRST_CHECK_HARMLESS = "first_check_true_but_harmless"      # a cheap model's look, not a review
    FIRST_CHECK_NOT_REAL = "first_check_does_not_look_real"
    FIRST_CHECK_UNDECIDED = "first_check_undecided"
    FIRST_CHECK_RATED_BELOW = "first_check_rated_below_vetting"
    FIRST_CHECK_NOT_SCORED = "first_check_not_scored"           # no answer about the alert: nobody could rate it
    FIRST_CHECK_NOT_REACHABLE = "first_check_not_reachable"
    FIRST_CHECK_NO_INPUT_PATH = "first_check_no_input_path"
    FIRST_CHECK_NO_ROUTE_FOUND = "first_check_no_route_found"   # no answer about the alert: input may get there
    FIRST_CHECK_MISSING_FACT = "first_check_missing_fact"       # the same
    FIRST_CHECK_FILE_NOT_BUILT = "first_check_file_not_built"       # the same
    FIRST_CHECK_FILE_NOT_PARSED = "first_check_file_not_parsed"     # the same
    BUDGET_DEFERRED = "budget_deferred"
    PACKAGE_UNLINKED = "package_unlinked"
    CELL_BLOCKED = "cell_blocked"
    CLAIM_UNRESOLVED = "claim_unresolved"
    UNACCOUNTED = "unaccounted"


VALID_SAST_DISPOSITIONS: frozenset[str] = frozenset(
    {item.value for item in SastTerminalDisposition}
    | {f"{SAST_INCOMPLETE_PREFIX}{reason.value}" for reason in SastIncompleteReason}
    | {f"{SAST_SET_ASIDE_PREFIX}{outcome.value}" for outcome in Outcome if outcome is not Outcome.PASSED}
)


def sast_incomplete_disposition(reason: SastIncompleteReason | str) -> str:
    checked = SastIncompleteReason(reason)
    return f"{SAST_INCOMPLETE_PREFIX}{checked.value}"


def is_valid_sast_disposition(value: str) -> bool:
    return isinstance(value, str) and value in VALID_SAST_DISPOSITIONS


@dataclass(frozen=True, slots=True)
class ExcludedObservationRecord:
    """An observation excluded before the eligible SAST alert denominator is frozen."""

    observation_id: str
    scanner: str
    rule_id: str
    exclusion_reason: str
    exclusion_detail: str | None = None
    path: str | None = None
    start_line: int | None = None

    def __post_init__(self) -> None:
        if not self.observation_id or not self.scanner or not self.rule_id or not self.exclusion_reason:
            raise ValueError("excluded observation requires observation_id, scanner, rule_id, and exclusion_reason")

    def to_json(self) -> dict[str, Any]:
        return {
            "observation_id": self.observation_id,
            "scanner": self.scanner,
            "rule_id": self.rule_id,
            "exclusion_reason": self.exclusion_reason,
            "exclusion_detail": self.exclusion_detail,
            "path": self.path,
            "start_line": self.start_line,
        }

    @classmethod
    def from_json(cls, value: Mapping[str, Any]) -> ExcludedObservationRecord:
        return cls(
            observation_id=str(value["observation_id"]),
            scanner=str(value["scanner"]),
            rule_id=str(value["rule_id"]),
            exclusion_reason=str(value["exclusion_reason"]),
            exclusion_detail=str(value["exclusion_detail"]) if value.get("exclusion_detail") is not None else None,
            path=str(value["path"]) if value.get("path") is not None else None,
            start_line=int(value["start_line"]) if value.get("start_line") is not None else None,
        )


@dataclass(frozen=True, slots=True)
class SastAlertRecord:
    """Complete accounting record for one eligible existing SAST alert."""

    observation_id: str
    lead_family: str
    scanner: str
    rule_id: str
    path: str | None
    start_line: int | None
    reported_severity: str
    effective_severity: str
    assessed_severity: str | None
    admitted: bool
    disposition: str
    package_id: str | None = None
    canonical_observation_id: str | None = None
    claim_ids: tuple[str, ...] = ()
    final_claim_states: tuple[str, ...] = ()
    suppression_or_rationale: str | None = None

    def __post_init__(self) -> None:
        if not self.observation_id or not self.scanner or not self.rule_id:
            raise ValueError("eligible SAST alert requires observation_id, scanner, and rule_id")
        if not is_valid_sast_disposition(self.disposition):
            raise ValueError(f"invalid SAST alert disposition: {self.disposition!r}")
        if self.disposition == SastTerminalDisposition.CLAIM.value and not self.claim_ids:
            raise ValueError("claim disposition requires at least one linked claim_id")
        if self.disposition == SastTerminalDisposition.LINKED_DUPLICATE.value and not (
            self.canonical_observation_id or self.package_id or self.claim_ids
        ):
            raise ValueError("linked_duplicate disposition requires canonical_observation_id, package_id, or claim_ids")

    @property
    def is_set_aside(self) -> bool:
        return self.disposition.startswith(SAST_SET_ASIDE_PREFIX)

    @property
    def is_complete(self) -> bool:
        return not self.disposition.startswith((SAST_INCOMPLETE_PREFIX, SAST_SET_ASIDE_PREFIX))

    def to_json(self) -> dict[str, Any]:
        return {
            "observation_id": self.observation_id,
            "lead_family": self.lead_family,
            "scanner": self.scanner,
            "rule_id": self.rule_id,
            "path": self.path,
            "start_line": self.start_line,
            "reported_severity": self.reported_severity,
            "effective_severity": self.effective_severity,
            "assessed_severity": self.assessed_severity,
            "admitted": self.admitted,
            "disposition": self.disposition,
            "package_id": self.package_id,
            "canonical_observation_id": self.canonical_observation_id,
            "claim_ids": list(self.claim_ids),
            "final_claim_states": list(self.final_claim_states),
            "suppression_or_rationale": self.suppression_or_rationale,
        }

    @classmethod
    def from_json(cls, value: Mapping[str, Any]) -> SastAlertRecord:
        return cls(
            observation_id=str(value["observation_id"]),
            lead_family=str(value["lead_family"]),
            scanner=str(value["scanner"]),
            rule_id=str(value["rule_id"]),
            path=str(value["path"]) if value.get("path") is not None else None,
            start_line=int(value["start_line"]) if value.get("start_line") is not None else None,
            reported_severity=str(value["reported_severity"]),
            effective_severity=str(value["effective_severity"]),
            assessed_severity=str(value["assessed_severity"]) if value.get("assessed_severity") is not None else None,
            admitted=bool(value["admitted"]),
            disposition=str(value["disposition"]),
            package_id=str(value["package_id"]) if value.get("package_id") is not None else None,
            canonical_observation_id=(
                str(value["canonical_observation_id"])
                if value.get("canonical_observation_id") is not None
                else None
            ),
            claim_ids=tuple(str(item) for item in value.get("claim_ids", ())),
            final_claim_states=tuple(str(item) for item in value.get("final_claim_states", ())),
            suppression_or_rationale=(
                str(value["suppression_or_rationale"])
                if value.get("suppression_or_rationale") is not None
                else None
            ),
        )


class HuntCohort(StrEnum):
    """Explicit separation between scanner-blind independent review and scanner-assisted hunt."""

    INDEPENDENT_SCANNER_BLIND = "independent_scanner_blind"
    SCANNER_ASSISTED_DIAGNOSTIC = "scanner_assisted_diagnostic"


@dataclass(frozen=True, slots=True)
class HuntScopeAccounting:
    """Unit-level scope accounting and blindness attestation for Lane B."""

    cohort: HuntCohort
    scanner_blind: bool
    configured_unit_keys: tuple[str, ...]
    assigned_unit_keys: tuple[str, ...]
    completed_unit_keys: tuple[str, ...]
    incomplete_units: tuple[tuple[str, str], ...] = ()
    leaked_scanner_fields: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        expected = (
            HuntCohort.INDEPENDENT_SCANNER_BLIND
            if self.scanner_blind
            else HuntCohort.SCANNER_ASSISTED_DIAGNOSTIC
        )
        if self.cohort is not expected:
            raise ValueError(f"cohort {self.cohort.value} disagrees with scanner_blind={self.scanner_blind}")
        if self.scanner_blind and self.leaked_scanner_fields:
            raise ValueError(f"scanner_blind hunt leaked scanner fields: {self.leaked_scanner_fields}")

    @property
    def scope_complete(self) -> bool:
        return (
            not self.incomplete_units
            and set(self.assigned_unit_keys) <= set(self.completed_unit_keys)
            and (not self.configured_unit_keys or set(self.configured_unit_keys) <= (set(self.completed_unit_keys) | {k.split('@area:', 1)[0] for k in self.completed_unit_keys}))
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "schema": HUNT_SCOPE_ACCOUNTING_SCHEMA,
            "cohort": self.cohort.value,
            "scanner_blind": self.scanner_blind,
            "configured_unit_keys": list(self.configured_unit_keys),
            "assigned_unit_keys": list(self.assigned_unit_keys),
            "completed_unit_keys": list(self.completed_unit_keys),
            "incomplete_units": [
                {"unit_key": unit_key, "reason": reason} for unit_key, reason in self.incomplete_units
            ],
            "leaked_scanner_fields": list(self.leaked_scanner_fields),
            "scope_complete": self.scope_complete,
        }

    @classmethod
    def from_json(cls, value: Mapping[str, Any]) -> HuntScopeAccounting:
        return cls(
            cohort=HuntCohort(str(value["cohort"])),
            scanner_blind=bool(value["scanner_blind"]),
            configured_unit_keys=tuple(str(item) for item in value.get("configured_unit_keys", ())),
            assigned_unit_keys=tuple(str(item) for item in value.get("assigned_unit_keys", ())),
            completed_unit_keys=tuple(str(item) for item in value.get("completed_unit_keys", ())),
            incomplete_units=tuple(
                (str(item["unit_key"]), str(item["reason"])) for item in value.get("incomplete_units", ())
            ),
            leaked_scanner_fields=tuple(str(item) for item in value.get("leaked_scanner_fields", ())),
        )


@dataclass(frozen=True, slots=True)
class OriginSubmission:
    """One originating proposal preserved when duplicate ``claim_id`` proposals merge."""

    lane: str
    package_id: str
    origin_cell_ids: tuple[str, ...]
    statement: str
    preconditions: tuple[str, ...]
    proposal_event_sha256: str

    def __post_init__(self) -> None:
        if self.lane not in {"lead", "hunt"}:
            raise ValueError(f"origin submission lane must be 'lead' or 'hunt', got {self.lane!r}")
        if not self.package_id or not self.origin_cell_ids or not self.statement or not self.proposal_event_sha256:
            raise ValueError("origin submission requires package_id, origin_cell_ids, statement, and event sha256")

    def to_json(self) -> dict[str, Any]:
        return {
            "lane": self.lane,
            "package_id": self.package_id,
            "origin_cell_ids": list(self.origin_cell_ids),
            "statement": self.statement,
            "preconditions": list(self.preconditions),
            "proposal_event_sha256": self.proposal_event_sha256,
        }

    @classmethod
    def from_json(cls, value: Mapping[str, Any]) -> OriginSubmission:
        return cls(
            lane=str(value["lane"]),
            package_id=str(value["package_id"]),
            origin_cell_ids=tuple(str(item) for item in value["origin_cell_ids"]),
            statement=str(value["statement"]),
            preconditions=tuple(str(item) for item in value.get("preconditions", ())),
            proposal_event_sha256=str(value["proposal_event_sha256"]),
        )


class BlueClaimClassification(StrEnum):
    """Mutually exclusive per-claim blue adjudication classification."""

    NOT_REFERRED = "not_referred"
    DECISIVE_REFUTATION = "decisive_refutation"
    UNRESOLVED_CHALLENGE = "unresolved_challenge"
    OVERRIDDEN_CHALLENGE = "overridden_challenge"
    RETAINED_UNCHALLENGED = "retained_unchallenged"
    DISMISSED_NON_BLUE = "dismissed_non_blue"


@dataclass(frozen=True, slots=True)
class BlueClaimSummary:
    """Distinct-claim blue adjudication record derived from cells, evidence relations, and adjudication."""

    claim_id: str
    origin_lanes: tuple[str, ...]
    proposal_packages: tuple[str, ...]
    exposed_to_blue: bool
    blue_cell_ids: tuple[str, ...]
    blue_completed_cell_ids: tuple[str, ...]
    blue_contradicting_relation_ids: tuple[str, ...]
    direct_challenge: bool
    decisive_refutation: bool
    unresolved_challenge: bool
    retained: bool
    not_referred: bool
    final_state: str
    deciding_row: str | None
    classification: BlueClaimClassification

    def __post_init__(self) -> None:
        if not self.claim_id:
            raise ValueError("claim_id is required")
        if self.exposed_to_blue == self.not_referred:
            raise ValueError("exposed_to_blue and not_referred must be exact complements")
        if self.decisive_refutation and not (self.exposed_to_blue and self.direct_challenge):
            raise ValueError("decisive_refutation requires exposed_to_blue and direct_challenge")
        if self.decisive_refutation and self.retained:
            raise ValueError("a claim cannot be both decisively refuted and retained")

    def to_json(self) -> dict[str, Any]:
        return {
            "claim_id": self.claim_id,
            "origin_lanes": list(self.origin_lanes),
            "proposal_packages": list(self.proposal_packages),
            "exposed_to_blue": self.exposed_to_blue,
            "blue_cell_ids": list(self.blue_cell_ids),
            "blue_completed_cell_ids": list(self.blue_completed_cell_ids),
            "blue_contradicting_relation_ids": list(self.blue_contradicting_relation_ids),
            "direct_challenge": self.direct_challenge,
            "decisive_refutation": self.decisive_refutation,
            "unresolved_challenge": self.unresolved_challenge,
            "retained": self.retained,
            "not_referred": self.not_referred,
            "final_state": self.final_state,
            "deciding_row": self.deciding_row,
            "classification": self.classification.value,
        }

    @classmethod
    def from_json(cls, value: Mapping[str, Any]) -> BlueClaimSummary:
        return cls(
            claim_id=str(value["claim_id"]),
            origin_lanes=tuple(str(item) for item in value.get("origin_lanes", ())),
            proposal_packages=tuple(str(item) for item in value.get("proposal_packages", ())),
            exposed_to_blue=bool(value["exposed_to_blue"]),
            blue_cell_ids=tuple(str(item) for item in value.get("blue_cell_ids", ())),
            blue_completed_cell_ids=tuple(str(item) for item in value.get("blue_completed_cell_ids", ())),
            blue_contradicting_relation_ids=tuple(
                str(item) for item in value.get("blue_contradicting_relation_ids", ())
            ),
            direct_challenge=bool(value["direct_challenge"]),
            decisive_refutation=bool(value["decisive_refutation"]),
            unresolved_challenge=bool(value["unresolved_challenge"]),
            retained=bool(value["retained"]),
            not_referred=bool(value["not_referred"]),
            final_state=str(value["final_state"]),
            deciding_row=str(value["deciding_row"]) if value.get("deciding_row") is not None else None,
            classification=BlueClaimClassification(str(value["classification"])),
        )
