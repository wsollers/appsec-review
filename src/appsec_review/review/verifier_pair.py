"""Decision over the blind answers of several independent verifiers (``independent-verifiers/1``).

``decide`` is a pure function. Every configured verifier checks a claim on its own; this module reads what each
one proved with its own re-resolved citations and says whether they agree. A claim is confirmed only when every
verifier confirms it and all of them mean the same fault. A split is kept as a named result: no judge, finder or
refuter can turn it into a confirmation. The module never reads a verifier's prose to decide anything.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import StrEnum
from itertools import combinations
from typing import Any, Collection, Iterable, Mapping, Sequence

from appsec_review.review.evidence import satisfies
from appsec_review.review.independence import BLINDNESS_FAILURE_REASONS, blindness_receipt_passed
from appsec_review.review.models import Claim, EvidenceRelation, Gap, Predicate, RelationKind
from appsec_review.review.verifier_models import VerifierSlot, normalized_model, same_model, stand_in_allowed

DECISION_RULE_VERSION = "independent-verifiers/1"
MAX_RATIONALE_CHARS = 1000

# The predicates that say how the fault happens; ``affected_construct`` says where. Attacker control names the
# input and is the same for many different faults, so it proves neither.
MECHANISM_PREDICATES = (
    Predicate.SOURCE_TO_SINK_REACHABILITY,
    Predicate.MISSING_OR_INEFFECTIVE_GUARD,
    Predicate.CONFIGURATION_ENABLES,
)
_WHOLE_FILE_KINDS = frozenset({"source_file", "review_context_file"})
_FUNCTION_KINDS = frozenset({"symbol", "binary_function"})
_LOCATED = re.compile(r"^(?P<path>.+):(?P<start>\d+)-(?P<end>\d+)#b\d+-\d+@(?P<sha>[0-9a-f]{64})$")


class VerifierResult(StrEnum):
    CONFIRM = "confirm"
    REJECT = "reject"
    UNDECIDED = "undecided"
    MISSING = "missing"


class PanelOutcome(StrEnum):
    CONFIRMED = "confirmed"
    REFUTED = "refuted"
    DISAGREE = "verifiers_disagree"
    DIFFERENT_FAULTS = "verifiers_confirm_different_faults"
    UNDECIDED = "verifiers_undecided"
    MISSING = "verifier_missing"
    NONE_ANSWERED = "no_verifier_answered"


CONFIRMING_DISPOSITIONS = frozenset({"confirmed", "supported"})
REJECTING_DISPOSITIONS = frozenset({"contradicted", "not_reachable", "not_exploitable_in_observed_configuration"})
# Outcomes shown together as "verifiers disagree".
SPLIT_OUTCOMES = frozenset({PanelOutcome.DISAGREE, PanelOutcome.DIFFERENT_FAULTS})
NUMBER_WORDS = {1: "one", 2: "two", 3: "three", 4: "four", 5: "five", 6: "six"}


@dataclass(frozen=True, slots=True)
class VerifierAnswer:
    """What the application recorded about one verifier cell on one claim."""

    slot: str
    cell_id: str
    answered: bool                           # the cell succeeded with a valid answer
    blind: bool                              # own conversation, and the request held nothing of the other cells
    provider: str | None = None              # what really answered
    model: str | None = None
    position: int = 0                        # the later look at the claim replaces the earlier one
    rationale: str = ""
    reason: str | None = None                # why there is no answer
    disposition: str | None = None           # the closed conclusion the verifier itself gave


def cell_answer(slot: str, cell_id: str, *, result: Mapping[str, Any] | None, status: str, gaps: Iterable[Gap],
                provider: str, model: str, position: int) -> VerifierAnswer:
    """The answer of one verifier cell; ``result`` is ``None`` when it gave no valid one.

    ``gaps`` are those of the failed cell, or those of the independence check of its answer.
    """
    reasons = [gap.reason for gap in gaps if result is None or gap.reason in BLINDNESS_FAILURE_REASONS]
    return VerifierAnswer(
        slot, cell_id, answered=result is not None, blind=result is not None and not reasons,
        provider=provider, model=model, position=position, rationale=str((result or {}).get("rationale") or ""),
        reason=reasons[0] if reasons else None if result is not None else status,
        disposition=(result or {}).get("proposed_disposition"))


def record_answer(answer: VerifierAnswer) -> dict[str, Any]:
    """The ``verifier`` member of an independence row; ``answer_from_row`` reads it back."""
    return {"name": answer.slot, "provider": answer.provider, "model": answer.model, "answered": answer.answered,
            "blind": answer.blind, "position": answer.position,
            "rationale": answer.rationale[:MAX_RATIONALE_CHARS], "reason": answer.reason,
            "disposition": answer.disposition}


def answer_from_row(row: Mapping[str, Any]) -> VerifierAnswer | None:
    """The answer an independence row carries, or ``None`` for a row of a review with one verifier."""
    value = row.get("verifier")
    if not isinstance(value, Mapping):
        return None
    blind = value["blind"] is True and ("audit" not in row or blindness_receipt_passed(row["audit"]))
    return VerifierAnswer(str(value["name"]), str(row["verifier_cell_id"]), value["answered"] is True, blind, value.get("provider"), value.get("model"), int(value["position"]),
                          str(value.get("rationale") or ""), value.get("reason"), value.get("disposition"))


@dataclass(frozen=True, slots=True)
class VerifierPanel:
    """The configured verifiers and what they answered about one claim: the input of the adjudication."""

    slots: tuple[VerifierSlot, ...]
    answers: tuple[VerifierAnswer, ...] = ()
    finder_models: tuple[str, ...] = ()

    @classmethod
    def from_rows(cls, slots: Sequence[VerifierSlot], rows: Iterable[Mapping[str, Any]]) -> "VerifierPanel | None":
        """Build the input from independence rows; ``None`` when the review has a single verifier."""
        if len(slots) < 2:
            return None
        rows = list(rows)
        answers = tuple(answer for row in rows if (answer := answer_from_row(row)) is not None)
        finders = {str(item) for row in rows for item in row.get("finder_models") or ()}
        return cls(tuple(slots), answers, tuple(sorted(finders)))


@dataclass(frozen=True, slots=True)
class VerifierVerdict:
    slot: VerifierSlot
    result: VerifierResult
    cell_ids: tuple[str, ...] = ()
    provider: str | None = None
    model: str | None = None
    reason: str | None = None
    rationale: str = ""
    supports: tuple[EvidenceRelation, ...] = ()
    contradicts: tuple[EvidenceRelation, ...] = ()

    @property
    def stand_in(self) -> bool:
        return self.model is not None and not (
            self.provider == self.slot.provider and same_model(self.model, self.slot.model))

    def to_json(self) -> dict[str, Any]:
        return {
            "verifier": self.slot.name, "configured": {"provider": self.slot.provider, "model": self.slot.model},
            "answered_by": None if self.model is None else {"provider": self.provider, "model": self.model},
            "stand_in": self.stand_in, "result": self.result.value, "reason": self.reason,
            "cell_ids": list(self.cell_ids), "rationale": self.rationale,
            "supports": [_citation(item) for item in self.supports],
            "contradicts": [_citation(item) for item in self.contradicts],
        }


@dataclass(frozen=True, slots=True)
class PanelDecision:
    outcome: PanelOutcome
    verdicts: tuple[VerifierVerdict, ...]
    finder_models: tuple[str, ...] = ()                 # "provider/model", sorted
    same_fault: Mapping[str, str] | None = None         # how the confirmations met, only when all confirm
    rejected_predicates: tuple[Predicate, ...] = field(default_factory=tuple)

    @property
    def answered(self) -> int:
        return sum(item.result is not VerifierResult.MISSING for item in self.verdicts)

    @property
    def distinct_from_finders(self) -> bool:
        """At least one confirming verifier is a different model than every finder of the claim."""
        finders = {normalized_model(item) for item in self.finder_models}
        return any(item.result is VerifierResult.CONFIRM and item.model is not None
                   and normalized_model(f"{item.provider}/{item.model}") not in finders for item in self.verdicts)

    @property
    def gap_reason(self) -> str | None:
        """The named gap an unconfirmed, unrefuted claim carries."""
        if self.outcome in {PanelOutcome.CONFIRMED, PanelOutcome.REFUTED}:
            return None
        if self.outcome is PanelOutcome.MISSING:
            count, total = self.answered, len(self.verdicts)
            return (f"only {NUMBER_WORDS.get(count, count)} of {NUMBER_WORDS.get(total, total)} verifiers answered")
        return {PanelOutcome.DISAGREE: "verifiers disagree",
                PanelOutcome.DIFFERENT_FAULTS: "verifiers confirm different faults",
                PanelOutcome.UNDECIDED: "no verifier could decide",
                PanelOutcome.NONE_ANSWERED: "no verifier answered"}[self.outcome]

    def to_json(self) -> dict[str, Any]:
        return {"rule": DECISION_RULE_VERSION, "outcome": self.outcome.value, "verifiers_required": len(self.verdicts),
                "verifiers_answered": self.answered, "finder_models": list(self.finder_models),
                "distinct_from_finders": self.distinct_from_finders,
                "same_fault": None if self.same_fault is None else dict(self.same_fault),
                "verifiers": [item.to_json() for item in self.verdicts]}


def _citation(relation: EvidenceRelation) -> dict[str, str]:
    return {"predicate": relation.predicate.value, "relation_id": relation.relation_id,
            "entity_id": relation.entity_id, "locator": relation.locator}


def _location(relation: EvidenceRelation) -> tuple[str, str, int, int] | None:
    if relation.entity_kind in _WHOLE_FILE_KINDS:
        return None                          # a whole file would overlap every fault in it
    match = _LOCATED.match(relation.locator)
    if match is None:
        return None
    return match["path"], match["sha"], int(match["start"]), int(match["end"])


def _cited_together(first: Sequence[EvidenceRelation], second: Sequence[EvidenceRelation]) -> str | None:
    if {item.entity_id for item in first} & {item.entity_id for item in second}:
        return "same_entity"
    # A whole function holds many faults: a line inside it does not meet a citation of the function.
    first, second = ([item for item in side if item.entity_kind not in _FUNCTION_KINDS] for side in (first, second))
    for left in filter(None, map(_location, first)):
        for right in filter(None, map(_location, second)):
            if left[:2] == right[:2] and left[2] <= right[3] and right[2] <= left[3]:
                return "overlapping_lines"
    return None


def _functions_of(items: Iterable[EvidenceRelation], functions: Collection[EvidenceRelation]) -> set[str]:
    """The cited functions around ``items``, among the functions the claim's evidence names."""
    found = set()
    for item in items:
        if item.entity_kind in _FUNCTION_KINDS:
            found.add(item.entity_id)
        place = _location(item)
        for function in functions:
            span = _location(function)
            if place is not None and span is not None and place[:2] == span[:2] \
                    and span[2] <= place[2] and place[3] <= span[3]:
                found.add(function.entity_id)
    return found


def _same_fault(claim: Claim, first: VerifierVerdict, second: VerifierVerdict,
                functions: Collection[EvidenceRelation]) -> dict[str, str] | None:
    """How two confirmations of ``claim`` meet, or ``None`` when they are about different faults.

    Place and mechanism must both meet. One of them must be the very code both cite; the other may be weaker,
    namely the same function, or two places the claim itself names.
    """
    def cited(verdict: VerifierVerdict, predicates: Collection[Predicate]) -> list[EvidenceRelation]:
        return [item for item in verdict.supports if item.predicate in predicates]

    place = [cited(item, (Predicate.AFFECTED_CONSTRUCT,)) for item in (first, second)]
    mechanism = [cited(item, MECHANISM_PREDICATES) for item in (first, second)]
    exact_place = _cited_together(*([item for item in side if item.entity_kind not in _FUNCTION_KINDS]
                                    for side in place))
    exact_mechanism = _cited_together(*mechanism)
    loose_place = loose_mechanism = None
    if exact_place is None:
        named = set(claim.affected_entities)
        if _functions_of(place[0], functions) & _functions_of(place[1], functions):
            loose_place = "same_function"
        elif all(any(item.entity_id in named for item in side) for side in place):
            loose_place = "named_by_claim"
    if exact_mechanism is None and _functions_of(mechanism[0], functions) & _functions_of(mechanism[1], functions):
        loose_mechanism = "same_function"
    if exact_place is None and exact_mechanism is None:
        return None
    where, how = exact_place or loose_place, exact_mechanism or loose_mechanism
    return None if where is None or how is None else {"place": where, "mechanism": how}


def _stance(own: Sequence[EvidenceRelation], required: Collection[Predicate],
            disposition: str | None) -> VerifierResult:
    """What the verifier proved, provided its own conclusion says the same."""
    supported = {item.predicate for item in own if item.kind is RelationKind.SUPPORTS}
    contradicted = {item.predicate for item in own if item.kind is RelationKind.CONTRADICTS} & set(required)
    if contradicted - supported and disposition in REJECTING_DISPOSITIONS:
        return VerifierResult.REJECT
    if not contradicted and required and set(required) <= supported and disposition in CONFIRMING_DISPOSITIONS:
        return VerifierResult.CONFIRM
    return VerifierResult.UNDECIDED


def _verdict(slot: VerifierSlot, answers: Sequence[VerifierAnswer], relations: Sequence[EvidenceRelation],
             required: Collection[Predicate], other_models: Collection[str]) -> VerifierVerdict:
    last = max((item.position for item in answers), default=0)
    current = sorted((item for item in answers if item.position == last), key=lambda item: item.cell_id)
    usable, refused = [], None
    for item in current:
        if not item.answered:
            refused = refused or item.reason or "the verifier gave no valid answer"
        elif not item.blind:
            refused = refused or item.reason or "the verifier's request was not proven blind"
        elif item.model is None:
            refused = refused or "the model that answered is not recorded"
        elif not (item.provider == slot.provider and same_model(item.model, slot.model)) and not stand_in_allowed(
                item.model, other_models):
            refused = refused or f"the stand-in model {item.model} is not independent of the other verifier"
        else:
            usable.append(item)
    if not usable:
        shown = current[0] if current else None
        return VerifierVerdict(slot, VerifierResult.MISSING, tuple(item.cell_id for item in current),
                               shown.provider if shown else None, shown.model if shown else None,
                               refused or "the verifier was not asked")
    stances: dict[str, VerifierResult] = {}
    own: dict[str, list[EvidenceRelation]] = {}
    for item in usable:
        own[item.cell_id] = [relation for relation in relations if relation.producing_cell_id == item.cell_id
                             and relation.predicate in required]
        stances[item.cell_id] = _stance(own[item.cell_id], required, item.disposition)
    found = set(stances.values())
    result = (VerifierResult.UNDECIDED if {VerifierResult.CONFIRM, VerifierResult.REJECT} <= found
              else VerifierResult.CONFIRM if VerifierResult.CONFIRM in found
              else VerifierResult.REJECT if VerifierResult.REJECT in found else VerifierResult.UNDECIDED)
    used = [item for item in usable if stances[item.cell_id] is result] or usable
    rows = sorted((relation for item in used for relation in own[item.cell_id]), key=lambda row: row.relation_id)
    reason = None
    if result is VerifierResult.UNDECIDED:
        proven = {row.predicate for row in rows}
        open_items = sorted(item.value for item in set(required) - proven)
        reason = ("no usable citation of its own for " + ", ".join(open_items) if open_items
                  else "its conclusion does not follow from its own citations")
    return VerifierVerdict(
        slot, result, tuple(item.cell_id for item in used), used[0].provider, used[0].model, reason,
        next((item.rationale for item in used if item.rationale), "")[:MAX_RATIONALE_CHARS],
        tuple(row for row in rows if row.kind is RelationKind.SUPPORTS),
        tuple(row for row in rows if row.kind is RelationKind.CONTRADICTS))


def decide(claim: Claim, slots: Sequence[VerifierSlot], answers: Iterable[VerifierAnswer],
           relations: Iterable[EvidenceRelation], required: Collection[Predicate], *,
           finder_models: Iterable[str] = ()) -> PanelDecision:
    """Return what the configured verifiers together say about ``claim``.

    ``relations`` are the claim's evidence relations; only complete direct ones a verifier's own cell produced
    with its own receipt count, so a wrong citation leaves that verifier undecided.
    """
    if len({slot.name for slot in slots}) != len(slots) or not slots:
        raise ValueError("the configured verifiers must be non-empty and unique")
    by_slot: dict[str, list[VerifierAnswer]] = {slot.name: [] for slot in slots}
    for answer in answers:
        if answer.slot not in by_slot:
            raise ValueError(f"a verifier answer names an unconfigured verifier: {answer.slot}")
        by_slot[answer.slot].append(answer)
    relations = [item for item in relations if item.claim_id == claim.claim_id]
    functions = [item for item in relations if item.entity_kind in _FUNCTION_KINDS]
    counted = [item for item in relations if item.provenance is None
               and item.retrieval_receipt_sha256 and satisfies(item)]
    verdicts = []
    for slot in slots:
        others = {other.model for other in slots if other is not slot}
        others |= {item.model for other in slots if other is not slot for item in by_slot[other.name]
                   if item.answered and item.model is not None}
        verdicts.append(_verdict(slot, by_slot[slot.name], counted, required, others))
    results = [item.result for item in verdicts]
    same_fault: dict[str, str] | None = None
    if VerifierResult.MISSING in results:
        outcome = (PanelOutcome.NONE_ANSWERED if set(results) == {VerifierResult.MISSING} else PanelOutcome.MISSING)
    elif set(results) == {VerifierResult.CONFIRM}:
        met = [_same_fault(claim, left, right, functions) for left, right in combinations(verdicts, 2)]
        outcome = PanelOutcome.CONFIRMED if all(met) else PanelOutcome.DIFFERENT_FAULTS
        same_fault = met[0] if met and outcome is PanelOutcome.CONFIRMED else None
    elif set(results) == {VerifierResult.REJECT}:
        outcome = PanelOutcome.REFUTED
    elif set(results) == {VerifierResult.UNDECIDED}:
        outcome = PanelOutcome.UNDECIDED
    else:
        outcome = PanelOutcome.DISAGREE
    # A point a verifier both supports and contradicts is not one it rejected.
    rejected = {predicate for item in verdicts if outcome is PanelOutcome.REFUTED
                for predicate in ({row.predicate for row in item.contradicts} - {row.predicate for row in item.supports})}
    return PanelDecision(outcome, tuple(verdicts), tuple(sorted(set(finder_models))), same_fault,
                         tuple(sorted(rejected, key=lambda item: item.value)))


def panel_of(adjudication: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """The verifier record of a published adjudication; ``None`` for a review with one verifier."""
    value = adjudication.get("verifier_panel")
    return value if isinstance(value, Mapping) else None


def verifier_summary(adjudication: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Per verifier: its name, the model that answered and its result; empty for a review with one verifier."""
    panel = panel_of(adjudication)
    return [] if panel is None else [
        {"verifier": item["verifier"], "provider": (item["answered_by"] or {}).get("provider"),
         "model": (item["answered_by"] or {}).get("model"), "stand_in": item["stand_in"], "result": item["result"]}
        for item in panel["verifiers"]]


def panel_counts(adjudications: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    """How many claims ended with each joint result, for reports; empty for a review with one verifier."""
    counts: dict[str, int] = {}
    for item in adjudications:
        panel = panel_of(item)
        if panel is not None:
            counts[str(panel["outcome"])] = counts.get(str(panel["outcome"]), 0) + 1
    return dict(sorted(counts.items()))
