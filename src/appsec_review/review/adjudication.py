"""Deterministic evidence-qualified adjudication (design R5).

``adjudicate`` is a pure function. It counts only complete direct (or direct-for-mapped-predicate)
evidence relations and asks only whether each predicate has such support or contradiction; it never
counts opinions, so repeating a relation or adding indirect relations cannot change the outcome.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Collection, Iterable, Mapping, Sequence

from appsec_review.review.evidence import satisfies
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.independence import blindness_receipt_passed
from appsec_review.review.models import (
    CellRecord, CellStatus, Claim, ClaimState, EvidenceRelation, Gap, GapClass, JudgeVerdict,
    JudgeVerdictValue, Lane, Predicate, RelationKind, Role, make_gap,
)

_UNSET_BLINDNESS = object()
from appsec_review.review import obligations
from appsec_review.review.team_contracts import (
    BLUE_ADJUDICATION_SUMMARY_SCHEMA,
    BlueClaimClassification,
    BlueClaimSummary,
)
from appsec_review.review.verifier_facts import LIMIT_RULE_VERSIONS, VerifierFacts
from appsec_review.review.verifier_models import DISAGREES
from appsec_review.review.verifier_pair import (
    CONFIRMED_OUTCOMES, DECISION_RULE_VERSION, PanelDecision, PanelOutcome, VerifierPanel, decide,
)
from appsec_review.review.warrants import (
    WARRANT_RULE_VERSION, PredicateWarrant, warrant_satisfies_contradiction, warrant_satisfies_support,
)

if TYPE_CHECKING:
    from appsec_review.review.ledger import Projection

RULES_VERSION = "adjudication-rules/1"


class DecidingRow(StrEnum):
    DUPLICATE = "r1_duplicate"
    OUT_OF_SCOPE = "r2_out_of_scope"
    UNRESOLVED_CONTRADICTION = "r3_unresolved_contradiction"
    DIRECT_CONTRADICTION = "r4_direct_contradiction"
    CONFIRMED = "r5_confirmed"
    SUPPORTED = "r6_supported"
    INSUFFICIENT_EVIDENCE = "r7_insufficient_evidence"


class PredicateOutcome(StrEnum):
    SATISFIED = "satisfied"          # direct support, no direct contradiction
    CONTRADICTED = "contradicted"    # direct contradiction, no direct support
    CONFLICTED = "conflicted"        # both; unresolved in slice 1
    UNRESOLVED = "unresolved"        # neither


# Row 4 precedence when several required predicates are contradicted: the table's listed order.
_CONTRADICTION_STATES: tuple[tuple[Predicate, ClaimState], ...] = (
    (Predicate.SOURCE_TO_SINK_REACHABILITY, ClaimState.NOT_REACHABLE),
    (Predicate.CONFIGURATION_ENABLES, ClaimState.NOT_EXPLOITABLE_IN_OBSERVED_CONFIGURATION),
)

R3_TIEBREAK_RULE_VERSION = "r3-verifier-judge-tiebreak/1"

_BASE_POLICY_DOCUMENT: dict[str, Any] = {
    "rules": RULES_VERSION, "obligations": obligations.POLICY_SHA256,
    "rows": [row.value for row in DecidingRow],
    "contradiction_states": [[p.value, s.value] for p, s in _CONTRADICTION_STATES],
    "counted_admissibility": ["direct", "direct_for_mapped_predicate"], "requires_complete": True,
    "limits": list(LIMIT_RULE_VERSIONS),
}

POLICY_SHA256 = sha256_hex(_BASE_POLICY_DOCUMENT)

WARRANT_POLICY_SHA256 = sha256_hex({
    **_BASE_POLICY_DOCUMENT,
    "warrant_rule": WARRANT_RULE_VERSION,
})


def policy_sha256(*, warrant_policy_enabled: bool = False, r3_tiebreak_enabled: bool = False,
                  verifier_panel: bool = False) -> str:
    """Return the active R5 policy hash for the configured warrant, R3 tie-break and verifier regime."""
    if verifier_panel:
        return sha256_hex({**_BASE_POLICY_DOCUMENT, "verifier_rule": DECISION_RULE_VERSION,
                           **({"warrant_rule": WARRANT_RULE_VERSION} if warrant_policy_enabled else {}),
                           **({"r3_tiebreak_rule": R3_TIEBREAK_RULE_VERSION} if r3_tiebreak_enabled else {})})
    if not r3_tiebreak_enabled:
        return WARRANT_POLICY_SHA256 if warrant_policy_enabled else POLICY_SHA256
    document = dict(_BASE_POLICY_DOCUMENT)
    if warrant_policy_enabled:
        document["warrant_rule"] = WARRANT_RULE_VERSION
    document["r3_tiebreak_rule"] = R3_TIEBREAK_RULE_VERSION
    return sha256_hex(document)


@dataclass(frozen=True, slots=True)
class PredicateStatus:
    predicate: Predicate
    required: bool
    outcome: PredicateOutcome
    supporting: tuple[str, ...]      # counted relation ids, sorted
    contradicting: tuple[str, ...]   # counted relation ids, sorted


@dataclass(frozen=True, slots=True)
class Adjudication:
    adjudication_id: str
    claim_id: str
    prior_state: ClaimState
    state: ClaimState
    deciding_row: DecidingRow
    predicates: tuple[PredicateStatus, ...]
    verifier_independent: bool
    duplicate_of: str | None
    gaps: tuple[Gap, ...]
    counted_relation_ids: tuple[str, ...]
    policy_sha256: str = POLICY_SHA256
    linked_gap_ids: tuple[str, ...] = field(default_factory=tuple)
    # Claim scope resolution (``claim-scope-resolution/1``): the proposing packages a claim was re-homed from
    # and the owning package it was adjudicated in, when its entities lay outside its own package scope but
    # inside the review's accepted scope. Empty / None for a claim adjudicated in its own package.
    rehomed_from: tuple[str, ...] = field(default_factory=tuple)
    rehomed_to: str | None = None
    # ``independent-verifiers/3``: what each configured verifier answered and how they were joined. ``None`` for a
    # review with one verifier, whose record is unchanged.
    verifier_panel: Mapping[str, Any] | None = None
    # ``verifier-objection/1``: the only verifier rejects the claim and its citations do not prove that.
    verifier_objection: Mapping[str, Any] | None = None
    # Checks outside the claimed code that limited the outcome (``verifier_facts``).
    checks_elsewhere: Mapping[str, Any] | None = None

    @property
    def supported_but_for_the_objection(self) -> bool:
        """Whether the claim would be confirmed or supported if its only verifier did not disagree."""
        outcomes = {status.outcome for status in self.predicates if status.required}
        return (self.verifier_objection is not None and PredicateOutcome.SATISFIED in outcomes
                and not outcomes & {PredicateOutcome.CONFLICTED, PredicateOutcome.CONTRADICTED})

    @property
    def gap_ids(self) -> tuple[str, ...]:
        return tuple(sorted({gap.gap_id for gap in self.gaps} | set(self.linked_gap_ids)))


def _warrant_index(claim: Claim, warrants: Iterable[PredicateWarrant]) -> dict[str, PredicateWarrant]:
    by_relation: dict[str, PredicateWarrant] = {}
    for warrant in warrants:
        if warrant.claim_id != claim.claim_id:
            raise ValueError("predicate warrant belongs to a different claim")
        existing = by_relation.get(warrant.relation_id)
        if existing is not None and existing != warrant:
            raise ValueError("conflicting predicate warrants for the same evidence relation")
        by_relation[warrant.relation_id] = warrant
    return by_relation


def _warrant_matches_relation(warrant: PredicateWarrant, relation: EvidenceRelation) -> bool:
    return (
        warrant.predicate is relation.predicate
        and any(ref.entity_id == relation.entity_id and ref.content_sha256 == relation.content_sha256
                for ref in warrant.evidence_refs)
    )


def _judge_supports_side(verdict: JudgeVerdict, predicate: Predicate, target: JudgeVerdictValue) -> bool:
    entries = {item.verdict for item in verdict.per_predicate if item.predicate is predicate}
    if len(entries) > 1:
        return False
    pred_verdict = next(iter(entries), None)
    if verdict.verdict is target:
        return pred_verdict in (None, target)
    if verdict.verdict is JudgeVerdictValue.PARTLY:
        return pred_verdict is target
    return False


def _predicate_statuses(claim: Claim, relations: Iterable[EvidenceRelation],
                        required: frozenset[Predicate], *,
                        warrants: Mapping[str, PredicateWarrant] | None = None,
                        verifier_independent: bool = False,
                        verifier_cell_ids: Collection[str] = (),
                        judge_verdicts: Sequence[JudgeVerdict] = (),
                        r3_tiebreak_enabled: bool = False,
                        ) -> tuple[tuple[PredicateStatus, ...], tuple[str, ...]]:
    support: dict[Predicate, set[str]] = {item: set() for item in Predicate}
    contra: dict[Predicate, set[str]] = {item: set() for item in Predicate}
    verifier_ids = frozenset(verifier_cell_ids)
    independent_ok = verifier_independent is True
    verifier_support: set[Predicate] = set()
    verifier_contra: set[Predicate] = set()
    for relation in relations:
        if relation.claim_id != claim.claim_id:
            raise ValueError("evidence relation belongs to a different claim")
        if relation.provenance is not None or not satisfies(relation):
            # A relation derived from a judge's citations is recorded and published but never counted: the judge
            # proposes, the table decides (review-judge-and-poc.md section 3.4). Provenance is application-set.
            continue
        has_verifier_receipt = (
            relation.producing_cell_id in verifier_ids
            and relation.retrieval_receipt_sha256 is not None
            and bool(relation.retrieval_receipt_sha256)
        )
        if warrants is not None:
            warrant = warrants.get(relation.relation_id)
            if warrant is None:
                continue
            if not _warrant_matches_relation(warrant, relation):
                raise ValueError("predicate warrant does not match evidence relation")
            if relation.kind is RelationKind.SUPPORTS and warrant_satisfies_support(warrant):
                support[relation.predicate].add(relation.relation_id)
                if has_verifier_receipt:
                    verifier_support.add(relation.predicate)
            elif relation.kind is RelationKind.CONTRADICTS and warrant_satisfies_contradiction(warrant):
                contra[relation.predicate].add(relation.relation_id)
                if has_verifier_receipt:
                    verifier_contra.add(relation.predicate)
            continue
        if relation.kind is RelationKind.SUPPORTS:
            support[relation.predicate].add(relation.relation_id)
            if has_verifier_receipt:
                verifier_support.add(relation.predicate)
        elif relation.kind is RelationKind.CONTRADICTS:
            contra[relation.predicate].add(relation.relation_id)
            if has_verifier_receipt:
                verifier_contra.add(relation.predicate)
    claim_verdicts = tuple(item for item in judge_verdicts if item.claim_id == claim.claim_id)
    statuses = []
    for predicate in sorted(Predicate, key=lambda item: item.value):
        if r3_tiebreak_enabled and support[predicate] and contra[predicate] and claim_verdicts:
            if (independent_ok
                    and predicate in verifier_support
                    and predicate not in verifier_contra
                    and all(_judge_supports_side(jv, predicate, JudgeVerdictValue.RED_CORRECT)
                            for jv in claim_verdicts)):
                contra[predicate].clear()
            elif (verifier_ids
                  and predicate in verifier_contra
                  and predicate not in verifier_support
                  and all(_judge_supports_side(jv, predicate, JudgeVerdictValue.BLUE_CORRECT)
                          for jv in claim_verdicts)):
                support[predicate].clear()
        has_support, has_contra = bool(support[predicate]), bool(contra[predicate])
        outcome = (PredicateOutcome.CONFLICTED if has_support and has_contra
                   else PredicateOutcome.SATISFIED if has_support
                   else PredicateOutcome.CONTRADICTED if has_contra
                   else PredicateOutcome.UNRESOLVED)
        statuses.append(PredicateStatus(predicate, predicate in required, outcome,
                                        tuple(sorted(support[predicate])), tuple(sorted(contra[predicate]))))
    counted = sorted(set().union(*support.values(), *contra.values()))
    return tuple(statuses), tuple(counted)


def _counted_by_warrant(relations: Iterable[EvidenceRelation],
                        warrants: Mapping[str, PredicateWarrant] | None) -> list[EvidenceRelation]:
    if warrants is None:
        return list(relations)
    return [item for item in relations if (warrant := warrants.get(item.relation_id)) is not None
            and (warrant_satisfies_support(warrant) if item.kind is RelationKind.SUPPORTS
                 else warrant_satisfies_contradiction(warrant) if item.kind is RelationKind.CONTRADICTS else False)]


def _joined_statuses(statuses: tuple[PredicateStatus, ...],
                     panel: PanelDecision) -> tuple[tuple[PredicateStatus, ...], list[str]]:
    """The predicate table after the verifiers' joint decision, and the relations it overruled."""
    joined, overruled = [], []
    for status in statuses:
        if panel.outcome in CONFIRMED_OUTCOMES and status.required and status.contradicting:
            overruled.extend(status.contradicting)
            status = replace(status, contradicting=(), outcome=(
                PredicateOutcome.SATISFIED if status.supporting else PredicateOutcome.UNRESOLVED))
        elif panel.outcome is PanelOutcome.REFUTED and status.predicate in panel.rejected_predicates:
            overruled.extend(status.supporting)
            status = replace(status, outcome=PredicateOutcome.CONTRADICTED, supporting=())
        joined.append(status)
    return tuple(joined), sorted(overruled)


def adjudicate(claim: Claim, relations: Iterable[EvidenceRelation], verifier_independent: bool = False,
               scope_entities: Collection[str] = (), existing_claim_ids: Collection[str] = (),
               prior_state: ClaimState = ClaimState.PROPOSED, *, verifier_gap: Gap | None = None,
               round: int = 0, warrants: Iterable[PredicateWarrant] | None = None,
               warrant_policy_enabled: bool = False, rehomed_from: Iterable[str] = (),
               rehomed_to: str | None = None, verifier_cell_ids: Collection[str] = (),
               judge_verdicts: Sequence[JudgeVerdict] = (),
               r3_tiebreak_enabled: bool = False,
               blindness_receipt: object = _UNSET_BLINDNESS,
               verifier_panel: VerifierPanel | None = None,
               verifier_facts: VerifierFacts | None = None) -> Adjudication:
    """Apply the R5 table to ``claim``; the first matching row wins.

    ``existing_claim_ids`` are canonical claims adjudicated earlier in canonical order.
    ``scope_entities`` is the claim's resolved scope (``stages.resolve_claim_scopes``): its proposing packages'
    entities plus accepted components, or, for a re-homed claim, the owning package's entities; row 2 fires only
    when every affected entity lies outside it, which after resolution means outside the review's accepted scope.
    ``rehomed_from`` / ``rehomed_to`` record a re-homing and enter the adjudication identity. ``verifier_gap``
    is the failed verifier cell's ``worker_gap``; it is linked whenever given. When ``warrant_policy_enabled``
    is ``True`` or ``warrants`` is supplied, only relations carrying a matching established
    ``PredicateWarrant`` count, and ``WARRANT_POLICY_SHA256`` versions the adjudication identity.

    ``verifier_panel`` is given when the review has several independent verifiers. Their joint decision then
    replaces rows 3 to 7: every verifier confirms the same fault -> row 5, every one rejects -> row 4, anything
    else -> row 7 with a named gap. When all confirm but no machine check could judge the missing bound they cite,
    the claim is row 6, supported, and its gap names that check. A judge verdict cannot change it.

    ``verifier_facts`` only ever keep a claim open. When the only verifier of the review rejects the claim and its
    citations do not prove that, rows 5 and 6 become row 7. A confirmed claim with an unread check where its value
    comes in, or whose value is filled by code that no index has, is row 6; its missing guard then counts as
    unresolved, since nobody saw whether that code has one. A contradiction that rests on a check elsewhere, not shown to cover every path, is not counted.
    """
    rehomed_from = tuple(sorted(set(rehomed_from)))
    if (rehomed_to is None) != (not rehomed_from):
        raise ValueError("a re-homed claim names both the proposing packages and the owning package")
    use_warrants = bool(warrant_policy_enabled or warrants is not None)
    use_tiebreak = bool(r3_tiebreak_enabled)
    effective_independent = (
        (verifier_independent is True)
        and (blindness_receipt is _UNSET_BLINDNESS or blindness_receipt_passed(blindness_receipt))
    )
    effective_verifier_cells = (
        ()
        if (blindness_receipt is not _UNSET_BLINDNESS and not blindness_receipt_passed(blindness_receipt))
        else verifier_cell_ids
    )
    warrant_map = _warrant_index(claim, warrants or ()) if use_warrants else None
    active_policy = policy_sha256(warrant_policy_enabled=use_warrants, r3_tiebreak_enabled=use_tiebreak,
                                  verifier_panel=verifier_panel is not None)
    required = obligations.required_predicates_for(claim)
    relations = list(relations)
    recorded, not_covering = relations, {}
    if verifier_facts is not None and (doubtful := verifier_facts.not_covering(relations)):
        not_covering = {item.relation_id: doubtful[item.relation_id]
                        for item in _counted_by_warrant(relations, warrant_map)
                        if item.relation_id in doubtful and item.provenance is None and satisfies(item)}
        relations = [item for item in relations if item.relation_id not in not_covering]
    panel: PanelDecision | None = None
    if verifier_panel is not None:
        relations = list(relations)
        panel = decide(claim, verifier_panel.slots, verifier_panel.answers, _counted_by_warrant(relations, warrant_map),
                       required, finder_models=verifier_panel.finder_models)
        effective_independent = effective_independent and panel.outcome in CONFIRMED_OUTCOMES
        use_tiebreak = False
    statuses, counted = _predicate_statuses(
        claim, relations, required, warrants=warrant_map,
        verifier_independent=effective_independent,
        verifier_cell_ids=effective_verifier_cells,
        judge_verdicts=judge_verdicts,
        r3_tiebreak_enabled=use_tiebreak,
    )
    overruled: list[str] = []
    if panel is not None:
        statuses, overruled = _joined_statuses(statuses, panel)
    by_predicate = {status.predicate: status for status in statuses}
    gaps: list[Gap] = []
    duplicate_of: str | None = None

    def gap(reason: str, predicate: Predicate | None = None) -> Gap:
        return make_gap(GapClass.EVIDENCE_GAP, claim.claim_id, reason, predicate=predicate, round=round)

    def required_with(outcome: PredicateOutcome) -> list[Predicate]:
        return [s.predicate for s in statuses if s.required and s.outcome is outcome]

    existing = set(existing_claim_ids)
    scope = set(scope_entities)
    if claim.claim_id in existing or (claim.duplicate_of is not None and claim.duplicate_of in existing):
        row, state = DecidingRow.DUPLICATE, ClaimState.DUPLICATE
        duplicate_of = claim.duplicate_of if claim.duplicate_of in existing else claim.claim_id
    elif all(entity not in scope for entity in claim.affected_entities):
        row, state = DecidingRow.OUT_OF_SCOPE, ClaimState.OUT_OF_SCOPE
    elif panel is not None and panel.gap_reason is not None:
        row, state = DecidingRow.INSUFFICIENT_EVIDENCE, ClaimState.INSUFFICIENT_EVIDENCE
        gaps.append(gap(panel.gap_reason))
    elif panel is not None and panel.machine_check_gap is not None:
        row, state = DecidingRow.SUPPORTED, ClaimState.SUPPORTED
        gaps.append(gap(panel.machine_check_gap, Predicate.MISSING_OR_INEFFECTIVE_GUARD))
    elif conflicted := required_with(PredicateOutcome.CONFLICTED):
        row, state = DecidingRow.UNRESOLVED_CONTRADICTION, ClaimState.INSUFFICIENT_EVIDENCE
        gaps.extend(gap("unresolved_contradiction", predicate) for predicate in conflicted)
    elif contradicted := required_with(PredicateOutcome.CONTRADICTED):
        row, state = DecidingRow.DIRECT_CONTRADICTION, ClaimState.CONTRADICTED
        for predicate, mapped in _CONTRADICTION_STATES:
            if predicate in contradicted:
                state = mapped
                break
    elif all(by_predicate[p].outcome is PredicateOutcome.SATISFIED for p in required) and effective_independent:
        row, state = DecidingRow.CONFIRMED, ClaimState.CONFIRMED
    elif required_with(PredicateOutcome.SATISFIED):
        row, state = DecidingRow.SUPPORTED, ClaimState.SUPPORTED
    else:
        row, state = DecidingRow.INSUFFICIENT_EVIDENCE, ClaimState.INSUFFICIENT_EVIDENCE
    if row in {DecidingRow.SUPPORTED, DecidingRow.INSUFFICIENT_EVIDENCE} and (
            panel is None or panel.machine_check_gap is None):
        gaps.extend(gap("missing_direct_evidence", predicate)
                    for predicate in required_with(PredicateOutcome.UNRESOLVED))
    objection = elsewhere = None
    if verifier_facts is not None and row not in {
            DecidingRow.DUPLICATE, DecidingRow.OUT_OF_SCOPE, DecidingRow.DIRECT_CONTRADICTION}:
        found = {}
        if not_covering:
            gaps.append(gap(verifier_facts.not_covering_gap(not_covering.values())))
            found = {"not_counted": sorted(not_covering), "not_covered": list(verifier_facts.not_covered)}
        if verifier_facts.unread and row in {DecidingRow.CONFIRMED, DecidingRow.SUPPORTED}:
            if row is DecidingRow.CONFIRMED or panel is not None and panel.machine_check_gap:
                found["unread"] = list(verifier_facts.unread)
                if verifier_facts.in_no_index:
                    found["in_no_index"] = list(verifier_facts.in_no_index)
            statuses = tuple(replace(status, outcome=PredicateOutcome.UNRESOLVED) if (
                status.predicate is Predicate.MISSING_OR_INEFFECTIVE_GUARD and status.outcome is PredicateOutcome.SATISFIED)
                else status for status in statuses)
            row, state = ((DecidingRow.SUPPORTED, ClaimState.SUPPORTED) if required_with(PredicateOutcome.SATISFIED) else
                          (DecidingRow.INSUFFICIENT_EVIDENCE, ClaimState.INSUFFICIENT_EVIDENCE))
            gaps.append(gap(verifier_facts.unread_gap))
        if verifier_facts.gaps:
            found["not_read"] = list(verifier_facts.gaps)
            gaps.append(gap(verifier_facts.not_read_gap))
        elsewhere = found or None
        if (objection := verifier_facts.objection_record(recorded)) is not None:
            if row in {DecidingRow.CONFIRMED, DecidingRow.SUPPORTED}:
                row, state = DecidingRow.INSUFFICIENT_EVIDENCE, ClaimState.INSUFFICIENT_EVIDENCE
            gaps.append(gap(DISAGREES))
    gaps.sort(key=lambda item: item.gap_id)
    linked = (verifier_gap.gap_id,) if verifier_gap is not None else ()
    body = {
        "claim_id": claim.claim_id, "prior_state": ClaimState(prior_state).value, "state": state.value,
        "deciding_row": row.value, "duplicate_of": duplicate_of, "verifier_independent": effective_independent,
        "predicates": [{"predicate": s.predicate.value, "required": s.required, "outcome": s.outcome.value,
                        "supporting": list(s.supporting), "contradicting": list(s.contradicting)}
                       for s in statuses],
        "gap_ids": sorted({item.gap_id for item in gaps} | set(linked)),
        "policy_sha256": active_policy,
    }
    if rehomed_to is not None:          # absent for a claim adjudicated in place: its identity is unchanged
        body["rehoming"] = {"from": list(rehomed_from), "to": rehomed_to}
    panel_record = None
    if panel is not None:
        panel_record = {**panel.to_json(), "overruled_relation_ids": overruled}
        if elsewhere is not None and "unread" in elsewhere:
            panel_record["outcome"] = PanelOutcome.CHECK_UNREAD.value
        body["verifier_panel"] = panel_record
    if objection is not None:
        body["verifier_objection"] = objection
    if elsewhere is not None:
        body["checks_elsewhere"] = elsewhere
    return Adjudication(
        adjudication_id=make_id("adjudication", 1, body), claim_id=claim.claim_id,
        prior_state=ClaimState(prior_state), state=state, deciding_row=row, predicates=statuses,
        verifier_independent=effective_independent, duplicate_of=duplicate_of, gaps=tuple(gaps),
        counted_relation_ids=counted, policy_sha256=active_policy, linked_gap_ids=linked,
        rehomed_from=rehomed_from, rehomed_to=rehomed_to, verifier_panel=panel_record,
        verifier_objection=objection, checks_elsewhere=elsewhere,
    )


_REFUTED_CLAIM_STATES: frozenset[str] = frozenset({
    ClaimState.CONTRADICTED.value,
    ClaimState.NOT_REACHABLE.value,
    ClaimState.NOT_EXPLOITABLE_IN_OBSERVED_CONFIGURATION.value,
})
_RETAINED_CLAIM_STATES: frozenset[str] = frozenset({
    ClaimState.CONFIRMED.value,
    ClaimState.SUPPORTED.value,
})
_UNRESOLVED_CLAIM_STATES: frozenset[str] = frozenset({
    ClaimState.PROPOSED.value,
    ClaimState.INSUFFICIENT_EVIDENCE.value,
    ClaimState.COVERAGE_GAP.value,
})
_NEGATIVE_SUPPORT_PREDICATES: frozenset[str] = frozenset({
    "non_reachability",
    "non_exploitability",
})


def is_blue_challenging_relation(
    relation: EvidenceRelation,
    blue_cell_ids: set[str] | frozenset[str],
) -> bool:
    """Return ``True`` when ``relation`` is an explicit refutation challenge produced by a Blue cell."""
    if getattr(relation, "provenance", None) is not None:
        return False
    cell_id = getattr(relation, "producing_cell_id", None) or getattr(relation, "origin_cell_id", None)
    if not cell_id or cell_id not in blue_cell_ids:
        return False
    kind = relation.kind if isinstance(relation.kind, RelationKind) else RelationKind(str(relation.kind))
    if kind is RelationKind.CONTRADICTS:
        return True
    predicate_val = relation.predicate.value if isinstance(relation.predicate, Predicate) else str(relation.predicate)
    return kind is RelationKind.SUPPORTS and predicate_val in _NEGATIVE_SUPPORT_PREDICATES


def classify_blue_claim(
    *,
    claim_id: str,
    final_state: ClaimState | str,
    deciding_row: DecidingRow | str | None = None,
    origin_lanes: Sequence[Lane | str] = (),
    proposal_packages: Sequence[str] = (),
    blue_cells: Sequence[CellRecord] = (),
    relations: Sequence[EvidenceRelation] = (),
) -> BlueClaimSummary:
    """Classify one distinct claim's Blue review exposure, challenge, and adjudication outcome."""
    matching_cells = [
        cell for cell in blue_cells if cell.role is Role.BLUE_TEAM_REFUTER and cell.claim_id == claim_id
    ]
    blue_cell_ids = tuple(sorted({cell.cell_id for cell in matching_cells}))
    blue_completed_cell_ids = tuple(
        sorted({cell.cell_id for cell in matching_cells if cell.status is CellStatus.SUCCEEDED})
    )
    exposed_to_blue = bool(blue_cell_ids)
    not_referred = not exposed_to_blue
    blue_id_set = frozenset(blue_cell_ids)
    blue_contradicting_relation_ids = tuple(
        sorted(
            {
                rel.relation_id
                for rel in relations
                if rel.claim_id == claim_id and is_blue_challenging_relation(rel, blue_id_set)
            }
        )
    )
    direct_challenge = exposed_to_blue and bool(blue_contradicting_relation_ids)
    state_str = final_state.value if isinstance(final_state, ClaimState) else str(final_state)
    row_str = (
        deciding_row.value
        if isinstance(deciding_row, DecidingRow)
        else (str(deciding_row) if deciding_row is not None else None)
    )
    lanes_tuple = tuple(lane.value if isinstance(lane, Lane) else str(lane) for lane in origin_lanes)
    packages_tuple = tuple(str(pkg) for pkg in proposal_packages)

    if not exposed_to_blue:
        classification = BlueClaimClassification.NOT_REFERRED
        decisive_refutation = False
        unresolved_challenge = False
        retained = state_str in _RETAINED_CLAIM_STATES
    elif direct_challenge and state_str in _REFUTED_CLAIM_STATES:
        classification = BlueClaimClassification.DECISIVE_REFUTATION
        decisive_refutation = True
        unresolved_challenge = False
        retained = False
    elif state_str in _UNRESOLVED_CLAIM_STATES and (
        direct_challenge or len(blue_completed_cell_ids) < len(blue_cell_ids)
    ):
        classification = BlueClaimClassification.UNRESOLVED_CHALLENGE
        decisive_refutation = False
        unresolved_challenge = True
        retained = False
    elif direct_challenge and state_str in _RETAINED_CLAIM_STATES:
        classification = BlueClaimClassification.OVERRIDDEN_CHALLENGE
        decisive_refutation = False
        unresolved_challenge = False
        retained = True
    elif state_str in _RETAINED_CLAIM_STATES or (state_str in _UNRESOLVED_CLAIM_STATES and not direct_challenge):
        classification = BlueClaimClassification.RETAINED_UNCHALLENGED
        decisive_refutation = False
        unresolved_challenge = False
        retained = state_str in _RETAINED_CLAIM_STATES
    else:
        classification = BlueClaimClassification.DISMISSED_NON_BLUE
        decisive_refutation = False
        unresolved_challenge = False
        retained = False

    return BlueClaimSummary(
        claim_id=claim_id,
        origin_lanes=lanes_tuple,
        proposal_packages=packages_tuple,
        exposed_to_blue=exposed_to_blue,
        blue_cell_ids=blue_cell_ids,
        blue_completed_cell_ids=blue_completed_cell_ids,
        blue_contradicting_relation_ids=blue_contradicting_relation_ids,
        direct_challenge=direct_challenge,
        decisive_refutation=decisive_refutation,
        unresolved_challenge=unresolved_challenge,
        retained=retained,
        not_referred=not_referred,
        final_state=state_str,
        deciding_row=row_str,
        classification=classification,
    )


def summarize_blue_adjudication(
    projection: Projection,
    adjudications: Sequence[Adjudication | Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Summarize distinct-claim Blue adjudication outcomes across ``projection``."""
    adj_by_claim: dict[str, tuple[ClaimState | str, DecidingRow | str | None]] = {}
    for item in adjudications:
        if isinstance(item, Mapping):
            cid = str(item["claim_id"])
            adj_by_claim[cid] = (item["state"], item.get("deciding_row"))
        else:
            adj_by_claim[item.claim_id] = (item.state, item.deciding_row)

    all_blue_cells = tuple(
        cell
        for records in projection.cells.values()
        for cell in records
        if cell.role is Role.BLUE_TEAM_REFUTER
    )

    duplicate_ids: list[str] = []
    summaries: list[BlueClaimSummary] = []
    for claim_id, view in sorted(projection.claims.items()):
        if claim_id in adj_by_claim:
            final_state, deciding_row = adj_by_claim[claim_id]
        else:
            final_state, deciding_row = view.claim.state, None
        state_str = final_state.value if isinstance(final_state, ClaimState) else str(final_state)
        if state_str == ClaimState.DUPLICATE.value or view.claim.state is ClaimState.DUPLICATE:
            duplicate_ids.append(claim_id)
            continue
        origin_lanes = tuple(lane.value for lane in (view.origin_lanes or (view.claim.lane,)))
        proposal_packages = view.proposal_packages or (view.claim.package_id,)
        summaries.append(
            classify_blue_claim(
                claim_id=claim_id,
                final_state=final_state,
                deciding_row=deciding_row,
                origin_lanes=origin_lanes,
                proposal_packages=proposal_packages,
                blue_cells=all_blue_cells,
                relations=projection.relations.get(claim_id, ()),
            )
        )

    return {
        "schema": BLUE_ADJUDICATION_SUMMARY_SCHEMA,
        "distinct_claims_total": len(summaries),
        "duplicate_claim_ids": duplicate_ids,
        "counts": {
            "exposed_to_blue": sum(1 for s in summaries if s.exposed_to_blue),
            "not_referred": sum(1 for s in summaries if s.not_referred),
            "direct_challenges": sum(1 for s in summaries if s.direct_challenge),
            "decisive_refutations": sum(1 for s in summaries if s.decisive_refutation),
            "unresolved_challenges": sum(1 for s in summaries if s.unresolved_challenge),
            "overridden_challenges": sum(
                1 for s in summaries if s.classification is BlueClaimClassification.OVERRIDDEN_CHALLENGE
            ),
            "retained_unchallenged": sum(
                1 for s in summaries if s.classification is BlueClaimClassification.RETAINED_UNCHALLENGED
            ),
            "dismissed_non_blue": sum(
                1 for s in summaries if s.classification is BlueClaimClassification.DISMISSED_NON_BLUE
            ),
            "retained_total": sum(1 for s in summaries if s.retained),
        },
        "claims": [s.to_json() for s in summaries],
    }


def select_unreviewed_claim_ids(
    candidate_claim_ids: Sequence[str],
    already_reviewed_claim_ids: Iterable[str] = (),
) -> tuple[str, ...]:
    """Return distinct candidate claim IDs in deterministic first-seen order excluding already-reviewed IDs."""
    seen: set[str] = set(already_reviewed_claim_ids)
    selected: list[str] = []
    for claim_id in candidate_claim_ids:
        if not claim_id or claim_id in seen:
            continue
        seen.add(claim_id)
        selected.append(claim_id)
    return tuple(selected)
