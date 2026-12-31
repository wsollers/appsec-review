"""Decision over the blind answers of several independent verifiers (``independent-verifiers/3``).

``decide`` is a pure function. Every configured verifier checks a claim on its own; this module reads what each
one proved with its own re-resolved citations and says whether they agree. A claim is confirmed only when every
verifier confirms it, all of them mean the same fault, and at least one of them is a model that did not find it.
A split is kept as a named result: no judge, finder or refuter can turn it into a confirmation. The module never
reads a verifier's prose to decide anything.

A missing bound counts as shown only when a machine check finds the cited code unguarded. Where that check has no
data, or none that settles it, the verifiers' joint confirmation is kept under its own name: it is neither a full
confirmation nor an open question.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from enum import StrEnum
from itertools import combinations
from typing import Any, Collection, Iterable, Mapping, Sequence

from appsec_review.graph.contract import FAMILY_KINDS, GRAPH_FACT_PREDICATES
from appsec_review.review.evidence import BoundCheck, satisfies
from appsec_review.review.independence import BLINDNESS_FAILURE_REASONS, blindness_receipt_passed
from appsec_review.review.models import Claim, EvidenceRelation, Gap, Predicate, RelationKind
from appsec_review.review.verifier_models import UNCHECKED, VerifierSlot, normalized_model, same_model, stand_in_allowed

DECISION_RULE_VERSION = "independent-verifiers/3"
MAX_RATIONALE_CHARS = 1000
MAX_REASON_CHARS = 1000                      # of a verifier's reason in the summary that packages and reports hold
MAX_MISSING, MAX_MISSING_CHARS = 3, 200      # what an answer keeps of the things the verifier named as missing

# The predicates that say how the fault happens; ``affected_construct`` says where. Attacker control names the
# input and is the same for many different faults, so it proves neither.
MECHANISM_PREDICATES = (
    Predicate.SOURCE_TO_SINK_REACHABILITY,
    Predicate.MISSING_OR_INEFFECTIVE_GUARD,
    Predicate.CONFIGURATION_ENABLES,
)
_WHOLE_FILE_KINDS = frozenset({"source_file", "review_context_file"})
_FUNCTION_KINDS = frozenset({"symbol", "binary_function"})
# What each kind of recorded program fact can say something about.
_FACT_PREDICATES = {FAMILY_KINDS[family].value: predicates for family, predicates in GRAPH_FACT_PREDICATES.items()}
_NO_MACHINE_ANSWER = frozenset({BoundCheck.NOT_ANALYSED, BoundCheck.INCONCLUSIVE})
ADJACENT_LINES = 1                           # verifiers end the same statement one line apart
_LOCATED = re.compile(r"^(?P<path>.+):(?P<start>\d+)-(?P<end>\d+)#b\d+-\d+@(?P<sha>[0-9a-f]{64})$")


class VerifierResult(StrEnum):
    CONFIRM = "confirm"
    REJECT = "reject"
    UNDECIDED = "undecided"
    MISSING = "missing"


class PanelOutcome(StrEnum):
    CONFIRMED = "confirmed"
    CONFIRMED_UNCHECKED = UNCHECKED
    REFUTED = "refuted"
    DISAGREE = "verifiers_disagree"
    DIFFERENT_FAULTS = "verifiers_confirm_different_faults"
    UNDECIDED = "verifiers_undecided"
    MISSING = "verifier_missing"
    NONE_ANSWERED = "no_verifier_answered"
    ONLY_FINDERS = "verifiers_are_finders"
    RULED_OUT = "confirmed_then_ruled_out"       # set after the decision: the dependency's version is not affected
    CHECK_UNREAD = "confirmed_with_a_check_elsewhere_unread"      # set after the decision too


CONFIRMING_DISPOSITIONS = frozenset({"confirmed", "supported"})
REJECTING_DISPOSITIONS = frozenset({"contradicted", "not_reachable", "not_exploitable_in_observed_configuration"})
# The verifiers decided the claim together; every other outcome leaves it open.
JOINT_OUTCOMES = frozenset({PanelOutcome.CONFIRMED, PanelOutcome.CONFIRMED_UNCHECKED, PanelOutcome.REFUTED,
                            PanelOutcome.RULED_OUT})
_SAID = {VerifierResult.CONFIRM: "confirmed the claim", VerifierResult.REJECT: "rejected the claim",
         VerifierResult.UNDECIDED: "could not tell"}
CONFIRMED_OUTCOMES = frozenset({PanelOutcome.CONFIRMED, PanelOutcome.CONFIRMED_UNCHECKED})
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
    position: int = 0                        # its look at the claim, from 0; see _standing_look for the one that counts
    rationale: str = ""
    reason: str | None = None                # why there is no answer
    disposition: str | None = None           # the closed conclusion the verifier itself gave
    missing: tuple[str, ...] = ()            # what it said it had not seen, shortened


def cell_answer(slot: str, cell_id: str, *, result: Mapping[str, Any] | None, status: str, gaps: Iterable[Gap],
                provider: str, model: str, position: int, missing: Sequence[str] = ()) -> VerifierAnswer:
    """The answer of one verifier cell; ``result`` is ``None`` when it gave no valid one.

    ``gaps`` are those of the failed cell, or those of the independence check of its answer.
    """
    reasons = [gap.reason for gap in gaps if result is None or gap.reason in BLINDNESS_FAILURE_REASONS]
    return VerifierAnswer(
        slot, cell_id, answered=result is not None, blind=result is not None and not reasons,
        provider=provider, model=model, position=position, rationale=str((result or {}).get("rationale") or ""),
        reason=reasons[0] if reasons else None if result is not None else status,
        disposition=(result or {}).get("proposed_disposition"),
        missing=tuple(" ".join(text.split())[:MAX_MISSING_CHARS] for text in missing[:MAX_MISSING]) if result else ())


def record_answer(answer: VerifierAnswer) -> dict[str, Any]:
    """The ``verifier`` member of an independence row; ``answer_from_row`` reads it back."""
    return {"name": answer.slot, "provider": answer.provider, "model": answer.model, "answered": answer.answered,
            "blind": answer.blind, "position": answer.position,
            "rationale": answer.rationale[:MAX_RATIONALE_CHARS], "reason": answer.reason,
            "disposition": answer.disposition, **({"missing": list(answer.missing)} if answer.missing else {})}


def answer_from_row(row: Mapping[str, Any], key: str = "verifier") -> VerifierAnswer | None:
    """The answer an independence row carries, or ``None`` for a row of a review with one verifier."""
    value = row.get(key)
    if not isinstance(value, Mapping):
        return None
    blind = value["blind"] is True and ("audit" not in row or blindness_receipt_passed(row["audit"]))
    return VerifierAnswer(str(value["name"]), str(row["verifier_cell_id"]), value["answered"] is True, blind, value.get("provider"), value.get("model"), int(value["position"]),
                          str(value.get("rationale") or ""), value.get("reason"), value.get("disposition"),
                          tuple(map(str, value.get("missing") or ())))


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
    machine_check: BoundCheck | None = None  # why no machine check backs its confirmation of a missing bound
    looks: tuple[tuple[int, "VerifierVerdict"], ...] = ()    # what it said at each look, when it looked more than once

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
            **({} if self.machine_check is None else {"machine_check": self.machine_check.value}),
            **({} if not self.looks else {
                "changed": self.changed,
                "looks": [{"look": position + 1, **{key: value for key, value in look.to_json().items()
                                                    if key not in {"verifier", "configured"}}}
                          for position, look in self.looks]}),
        }

    @property
    def changed(self) -> bool:
        """Whether two of its answers to this claim differ."""
        return len({look.result for _position, look in self.looks} - {VerifierResult.MISSING}) > 1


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
        if self.outcome in JOINT_OUTCOMES:
            return None
        if self.outcome is PanelOutcome.MISSING:
            count, total = self.answered, len(self.verdicts)
            return (f"only {NUMBER_WORDS.get(count, count)} of {NUMBER_WORDS.get(total, total)} verifiers answered")
        return {PanelOutcome.DISAGREE: "verifiers disagree",
                PanelOutcome.DIFFERENT_FAULTS: "verifiers confirm different faults",
                PanelOutcome.UNDECIDED: "no verifier could decide",
                PanelOutcome.NONE_ANSWERED: "no verifier answered",
                PanelOutcome.ONLY_FINDERS: "every confirming verifier also found the claim"}[self.outcome]

    @property
    def machine_check_gap(self) -> str | None:
        """The named gap of a claim that all verifiers confirmed and no machine check could judge."""
        if self.outcome is not PanelOutcome.CONFIRMED_UNCHECKED:
            return None
        return machine_check_words(item.machine_check for item in self.verdicts)

    def to_json(self) -> dict[str, Any]:
        return {"rule": DECISION_RULE_VERSION, "outcome": self.outcome.value, "verifiers_required": len(self.verdicts),
                "verifiers_answered": self.answered, "finder_models": list(self.finder_models),
                "distinct_from_finders": self.distinct_from_finders,
                "same_fault": None if self.same_fault is None else dict(self.same_fault),
                "verifiers": [item.to_json() for item in self.verdicts]}


def machine_check_words(checks: Iterable[Any]) -> str:
    """Why no machine check judged a bound, from the ``machine_check`` of each verdict or of its published row."""
    if BoundCheck.INCONCLUSIVE in checks:
        return "machine check missing: the recorded guard data does not settle whether a check bounds the access"
    return "machine check missing: no recorded guard or range fact is tied to the access itself"


def _citation(relation: EvidenceRelation) -> dict[str, str]:
    return {"predicate": relation.predicate.value, "relation_id": relation.relation_id,
            "entity_id": relation.entity_id, "locator": relation.locator}


def located(relation: EvidenceRelation) -> tuple[str, int, int] | None:
    """The path and lines of a citation."""
    match = _LOCATED.match(relation.locator)
    return None if match is None else (match["path"], int(match["start"]), int(match["end"]))


def _location(relation: EvidenceRelation) -> tuple[str, str, int, int] | None:
    if relation.entity_kind in _WHOLE_FILE_KINDS:
        return None                          # a whole file would overlap every fault in it
    match = _LOCATED.match(relation.locator)
    if match is None:
        return None
    return match["path"], match["sha"], int(match["start"]), int(match["end"])


def _file(relation: EvidenceRelation) -> tuple[str, str] | None:
    match = _LOCATED.match(relation.locator)
    return None if match is None else (match["path"], match["sha"])


def _meet_in_the_named_file(claim: Claim, places: Sequence[Sequence[EvidenceRelation]],
                            mechanisms: Sequence[Sequence[EvidenceRelation]], evidence: Sequence[EvidenceRelation],
                            functions: Collection[EvidenceRelation]) -> str | None:
    """How two confirmations meet when one of them cites its place only as a whole file.

    The other's place must be in that file and be what the claim is about (``_is_claimed``). Lines the first one cites
    for the mechanism must be the other's; when it cites the whole file for that too, it names no other fault, and the
    other's mechanism must be in the file.
    """
    for whole, lined in ((0, 1), (1, 0)):
        if any(map(_location, places[whole])):
            continue
        exact = any(map(_location, mechanisms[whole]))
        files = {_file(item) for item in places[whole] if item.entity_kind in _WHOLE_FILE_KINDS} - {None}
        files = {file for file in files if _is_claimed(claim, file, places[lined], evidence, functions, exact)}
        if not files:
            continue
        if not exact:
            in_file = all(files & {_file(item) for item in mechanisms[side]} for side in (whole, lined))
            return "in_named_file" if in_file else None
        met = _lines_met(*([item for item in side if item.entity_kind not in _WHOLE_FILE_KINDS] for side in mechanisms))
        return met if met in {"same_entity", "overlapping_lines"} else None
    return None


def _is_claimed(claim: Claim, file: tuple[str, str], places: Sequence[EvidenceRelation],
                evidence: Sequence[EvidenceRelation], functions: Collection[EvidenceRelation], exact: bool) -> bool:
    """Whether the claim names something in ``file`` and one of ``places`` there is it, as its own ``evidence`` says.

    Where that evidence has lines in the file, these must be met, or the function it names if the mechanism is cited
    ``exact``. Without any, the claim names the file itself, and every line in it will do.
    """
    here = [item for item in places if _location(item) is not None and _file(item) == file]
    stated = [item for item in evidence if _file(item) == file]
    lined = [item for item in stated if _location(item) is not None]
    if not here or not any(item.entity_id in claim.affected_entities for item in stated):
        return False
    if not lined:
        return True
    lined = [item for item in lined if item.entity_id in claim.affected_entities
             or item.predicate is Predicate.AFFECTED_CONSTRUCT] or lined
    if _lines_met(here, lined) in {"same_entity", "overlapping_lines"}:
        return True
    named = {item.entity_id for item in lined if item.entity_kind in _FUNCTION_KINDS}
    return exact and bool(named & _functions_of(here, functions))


def _lines_met(first: Sequence[EvidenceRelation], second: Sequence[EvidenceRelation]) -> str | None:
    """How closely the code both sides cite meets. A whole function holds many faults, so naming it is no line."""
    first, second = ([item for item in side if item.entity_kind not in _FUNCTION_KINDS] for side in (first, second))
    if {item.entity_id for item in first} & {item.entity_id for item in second}:
        return "same_entity"
    apart = [max(left[2] - right[3], right[2] - left[3])
             for left in filter(None, map(_location, first)) for right in filter(None, map(_location, second))
             if left[:2] == right[:2]]
    if not apart or min(apart) > ADJACENT_LINES:
        return None
    return "overlapping_lines" if min(apart) <= 0 else "adjacent_lines"


def _shared_functions(first: Iterable[EvidenceRelation], second: Iterable[EvidenceRelation]) -> set[str]:
    named = [{item.entity_id for item in side if item.entity_kind in _FUNCTION_KINDS} for side in (first, second)]
    return named[0] & named[1]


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
                functions: Collection[EvidenceRelation],
                evidence: Sequence[EvidenceRelation]) -> dict[str, str] | None:
    """How two confirmations of ``claim`` meet, or ``None`` when they are about different faults.

    Place and mechanism must both meet, and at least one of them at the lines both cite. Verifiers file the same line
    under different points, so one's place may be the other's mechanism. The same function alone proves a place,
    never a fault: then the mechanism must be the very code both cite. One of them may cite only a whole file, if
    the other's lines in it are the place that the claim's own ``evidence`` states.
    """
    def cited(verdict: VerifierVerdict, predicates: Collection[Predicate]) -> list[EvidenceRelation]:
        return [item for item in verdict.supports if item.predicate in predicates]

    def same_function(left: Iterable[EvidenceRelation], right: Iterable[EvidenceRelation]) -> bool:
        return bool(_functions_of(left, functions) & _functions_of(right, functions))

    all_places = [cited(item, (Predicate.AFFECTED_CONSTRUCT,)) for item in (first, second)]
    places = [[item for item in side if item.entity_kind not in _WHOLE_FILE_KINDS] for side in all_places]
    mechanisms = all_mechanisms = [cited(item, MECHANISM_PREDICATES) for item in (first, second)]
    crossed = _lines_met(places[0], mechanisms[1]) or _lines_met(mechanisms[0], places[1])
    if place := _lines_met(*places):
        mechanism = _lines_met(*mechanisms) or ("same_entity" if _shared_functions(*mechanisms) else None) or (
            "same_function" if same_function(*mechanisms) else "at_the_shared_place" if crossed else None)
        return None if mechanism is None else {"place": place, "mechanism": mechanism}

    # Without a shared place, a shared way in proves little when both name the missing check and mean different ones.
    guards = [[item for item in side if item.predicate is not Predicate.SOURCE_TO_SINK_REACHABILITY]
              for side in mechanisms]
    if all(any(item.entity_kind not in _FUNCTION_KINDS for item in side) for side in guards):
        mechanisms = guards
    met = _lines_met(*mechanisms)
    shared = _shared_functions(*mechanisms)
    if crossed:
        mechanism = met or ("same_entity" if shared else "same_function" if same_function(*mechanisms) else None)
        if mechanism is not None:
            return {"place": "cited_as_mechanism", "mechanism": mechanism}
    named = set(claim.affected_entities)
    if same_function(*places):
        place = "same_function"
    elif all(any(item.entity_id in named for item in side) for side in all_places):
        place = "named_by_claim"
    elif {item.entity_id for item in all_places[0]} & {item.entity_id for item in all_places[1]}:
        place = "same_file"
    else:
        place = None
    if place is not None:
        if met in {"same_entity", "overlapping_lines"}:
            return {"place": place, "mechanism": met}
        around = _functions_of(places[0], functions) | _functions_of(places[1], functions)
        if shared - around:
            return {"place": place, "mechanism": "same_entity"}
    met = _meet_in_the_named_file(claim, all_places, all_mechanisms, evidence, functions)
    return None if met is None else {"place": "line_in_named_file", "mechanism": met}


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


def _standing_look(answers: Sequence[VerifierAnswer]) -> int:
    """The look whose answer counts: the last one.

    When a verifier gave no answer at its last look, its conclusion of the look before stands: "confirmed" or a
    rejection, but not an answer that left a point open. A conclusion it took back in between does not stand, and
    neither does one that a later answer without proof of its blindness followed.
    """
    positions = sorted({item.position for item in answers}, reverse=True)
    for position in positions:
        given = [item for item in answers if item.position == position and item.answered]
        if given:
            concluded = any(item.disposition in {"confirmed"} | REJECTING_DISPOSITIONS for item in given)
            return position if concluded else positions[0]
    return positions[0] if positions else 0


def standing_answer(answers: Sequence[VerifierAnswer]) -> VerifierAnswer | None:
    """The answer of one verifier that counts."""
    return next((item for item in answers if item.position == _standing_look(answers)), None)


def standing_answers(panel: VerifierPanel) -> list[VerifierAnswer]:
    """One answer per configured verifier: the one that counts."""
    by_slot = [[item for item in panel.answers if item.slot == slot.name] for slot in panel.slots]
    return [answer for answers in by_slot if (answer := standing_answer(answers)) is not None]


def _verdict(slot: VerifierSlot, answers: Sequence[VerifierAnswer], relations: Sequence[EvidenceRelation],
             required: Collection[Predicate], other_models: Collection[str],
             unchecked: Sequence[EvidenceRelation] = (), facts_against: Collection[Predicate] = ()) -> VerifierVerdict:
    """What one verifier says about the claim, and what it said at each look when it looked more than once."""
    looks = tuple((position, _look(slot, [item for item in answers if item.position == position], relations, required,
                                   other_models, unchecked, facts_against))
                  for position in sorted({item.position for item in answers}))
    if len(looks) < 2:
        return looks[0][1] if looks else _look(slot, (), relations, required, other_models)
    standing = _standing_look(answers)
    verdict = dict(looks)[standing]
    said = [(position, look) for position, look in looks if look.result is not VerifierResult.MISSING]
    before = next((item for item in reversed(said) if item[0] < standing and item[1].result is not verdict.result), None)
    note = None
    if standing != looks[-1][0]:
        note = f"its answer at look {standing + 1} stands; look {looks[-1][0] + 1} gave none ({looks[-1][1].reason})"
    elif verdict.result is not VerifierResult.MISSING and before is not None:
        note = f"it {_SAID[before[1].result]} at look {before[0] + 1} and {_SAID[verdict.result]} at look {standing + 1}"
    return replace(verdict, looks=looks, reason="; ".join(filter(None, (note, verdict.reason))) or None)


def _look(slot: VerifierSlot, answers: Sequence[VerifierAnswer], relations: Sequence[EvidenceRelation],
          required: Collection[Predicate], other_models: Collection[str],
          unchecked: Sequence[EvidenceRelation] = (), facts_against: Collection[Predicate] = ()) -> VerifierVerdict:
    """What one verifier said at one look at the claim.

    ``unchecked`` are citations of a missing bound that no machine check confirmed. They complete a confirmation only
    while no recorded fact speaks against a required point (``facts_against``).
    """
    current = sorted(answers, key=lambda item: item.cell_id)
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
    checks: dict[str, BoundCheck] = {}
    limited: str | None = None
    for item in usable:
        own[item.cell_id] = [relation for relation in relations if relation.producing_cell_id == item.cell_id
                             and relation.predicate in required]
        stances[item.cell_id] = _stance(own[item.cell_id], required, item.disposition)
        cited = [relation for relation in unchecked if relation.producing_cell_id == item.cell_id
                 and relation.predicate in required]
        if (cited and stances[item.cell_id] is VerifierResult.UNDECIDED
                and _stance([*own[item.cell_id], *cited], required, item.disposition) is VerifierResult.CONFIRM):
            found = {BoundCheck(str(relation.reason)) for relation in cited}
            if not found <= _NO_MACHINE_ANSWER or Predicate.MISSING_OR_INEFFECTIVE_GUARD in facts_against:
                limited = "a recorded fact shows a bound for the code it cites"
                continue
            if facts_against:
                limited = "a recorded fact speaks against " + ", ".join(sorted(point.value for point in facts_against))
                continue
            stances[item.cell_id] = VerifierResult.CONFIRM
            own[item.cell_id] += cited
            checks[item.cell_id] = (BoundCheck.INCONCLUSIVE if BoundCheck.INCONCLUSIVE in found
                                    else BoundCheck.NOT_ANALYSED)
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
        reason = (limited if limited
                  else "no usable citation of its own for " + ", ".join(open_items) if open_items
                  else "its conclusion does not follow from its own citations")
        if missing := list(dict.fromkeys(text for item in used for text in item.missing)):
            reason += "; it said that this was missing: " + " / ".join(missing)
    return VerifierVerdict(
        slot, result, tuple(item.cell_id for item in used), used[0].provider, used[0].model, reason,
        next((item.rationale for item in used if item.rationale), "")[:MAX_RATIONALE_CHARS],
        tuple(row for row in rows if row.kind is RelationKind.SUPPORTS),
        tuple(row for row in rows if row.kind is RelationKind.CONTRADICTS),
        None if result is not VerifierResult.CONFIRM or any(item.cell_id not in checks for item in used)
        else checks[used[0].cell_id])


def decide(claim: Claim, slots: Sequence[VerifierSlot], answers: Iterable[VerifierAnswer],
           relations: Iterable[EvidenceRelation], required: Collection[Predicate], *,
           finder_models: Iterable[str] = ()) -> PanelDecision:
    """Return what the configured verifiers together say about ``claim``.

    ``relations`` are the claim's evidence relations; only complete direct ones a verifier's own cell produced
    with its own receipt count, so a wrong citation leaves that verifier undecided. A complete citation of a
    missing bound that only lacks the machine check (``BoundCheck``) counts too, and the outcome then says so. It
    does not count when a recorded program fact, whoever cited it, speaks against a point the claim needs.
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
    asked = {item.cell_id for items in by_slot.values() for item in items}
    evidence = [item for item in relations if item.entity_id in claim.affected_entities
                or (item.producing_cell_id not in asked and item.complete and item.kind is RelationKind.SUPPORTS)]
    receipted = [item for item in relations if item.provenance is None and item.retrieval_receipt_sha256]
    counted = [item for item in receipted if satisfies(item)]
    unchecked = [item for item in receipted if item.complete and not satisfies(item)
                 and item.kind is RelationKind.SUPPORTS and item.reason in set(BoundCheck)]
    facts_against = {item.predicate for item in relations
                     if item.kind is RelationKind.CONTRADICTS and satisfies(item) and item.predicate in required
                     and item.predicate in _FACT_PREDICATES.get(item.entity_kind, ())}
    verdicts = []
    for slot in slots:
        others = {other.model for other in slots if other is not slot}
        others |= {item.model for other in slots if other is not slot for item in by_slot[other.name]
                   if item.answered and item.model is not None}
        verdicts.append(_verdict(slot, by_slot[slot.name], counted, required, others, unchecked, facts_against))
    results = [item.result for item in verdicts]
    same_fault: dict[str, str] | None = None
    if VerifierResult.MISSING in results:
        outcome = (PanelOutcome.NONE_ANSWERED if set(results) == {VerifierResult.MISSING} else PanelOutcome.MISSING)
    elif set(results) == {VerifierResult.CONFIRM}:
        met = [_same_fault(claim, left, right, functions, evidence) for left, right in combinations(verdicts, 2)]
        outcome = (PanelOutcome.DIFFERENT_FAULTS if not all(met)
                   else PanelOutcome.CONFIRMED if all(item.machine_check is None for item in verdicts)
                   else PanelOutcome.CONFIRMED_UNCHECKED)
        same_fault = met[0] if met and all(met) else None
    elif set(results) == {VerifierResult.REJECT}:
        outcome = PanelOutcome.REFUTED
    elif set(results) == {VerifierResult.UNDECIDED}:
        outcome = PanelOutcome.UNDECIDED
    else:
        outcome = PanelOutcome.DISAGREE
    # A point a verifier both supports and contradicts is not one it rejected.
    rejected = {predicate for item in verdicts if outcome is PanelOutcome.REFUTED
                for predicate in ({row.predicate for row in item.contradicts} - {row.predicate for row in item.supports})}
    decision = PanelDecision(outcome, tuple(verdicts), tuple(sorted(set(finder_models))), same_fault,
                             tuple(sorted(rejected, key=lambda item: item.value)))
    if outcome in CONFIRMED_OUTCOMES and not decision.distinct_from_finders:
        return replace(decision, outcome=PanelOutcome.ONLY_FINDERS)
    return decision


def panel_of(adjudication: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """The verifier record of a published adjudication; ``None`` for a review with one verifier."""
    value = adjudication.get("verifier_panel")
    return value if isinstance(value, Mapping) else None


def every_verifier_answered(slots: Sequence[VerifierSlot], rows: Iterable[Mapping[str, Any]]) -> bool:
    """Whether each configured verifier gave a blind answer that stands for a claim; true for a single verifier."""
    panel = VerifierPanel.from_rows(slots, rows)
    if panel is None:
        return True
    last = {slot.name: _standing_look([item for item in panel.answers if item.slot == slot.name])
            for slot in panel.slots}
    return all(any(item.answered and item.blind for item in panel.answers if (item.slot, item.position) == look)
               for look in last.items())


def verifier_summary(adjudication: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Per verifier: its name, the model that answered and its result; empty for a review with one verifier.

    A verifier that looked more than once also has the reason, which says whether an earlier answer still stands.
    """
    panel = panel_of(adjudication)
    return [] if panel is None else [
        {"verifier": item["verifier"], "provider": (item["answered_by"] or {}).get("provider"),
         "model": (item["answered_by"] or {}).get("model"), "stand_in": item["stand_in"], "result": item["result"],
         **({"reason": item["reason"][:MAX_REASON_CHARS]} if item.get("looks") and item["reason"] else {})}
        for item in panel["verifiers"]]


def panel_counts(adjudications: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    """How many claims ended with each joint result, for reports; empty for a review with one verifier."""
    counts: dict[str, int] = {}
    for item in adjudications:
        panel = panel_of(item)
        if panel is not None:
            counts[str(panel["outcome"])] = counts.get(str(panel["outcome"]), 0) + 1
    return dict(sorted(counts.items()))
