"""What limits the outcome of a claim beside its evidence: the rejection of a single verifier, checks elsewhere that
nobody read, and checks elsewhere that are not shown to cover every way to the claimed code.

A review with one verifier has no joint decision. A rejection whose citations prove nothing would then leave no trace,
and the claim would look like one that the verifier supports. Such a claim is not confirmed, and it is not refuted.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from appsec_review.review.asked_source import Lines
from appsec_review.review.models import EvidenceRelation, RelationKind
from appsec_review.review.evidence import satisfies
from appsec_review.review.value_checks import ValueChecks
from appsec_review.review.verifier_models import DISAGREES, VerifierSlot
from appsec_review.review.verifier_pair import (
    MAX_RATIONALE_CHARS,
    REJECTING_DISPOSITIONS,
    VerifierAnswer,
    answer_from_row,
    located,
    record_answer,
    standing_answer,
)

OBJECTION_RULE_VERSION = "verifier-objection/1"
LIMIT_RULE_VERSIONS = (OBJECTION_RULE_VERSION, "checks-elsewhere/1")       # part of the adjudication policy's hash
SOLE_VERIFIER = "sole_verifier"             # the row's answer of the only verifier; "verifier" is one of several
CHECKS_ELSEWHERE = "checks_elsewhere"
_MAX_NAMED = 5
_MAX_WHY = 3
_MAX_WHY_CHARS = 300
_MAX_CITED = 24


def _named(items: Sequence[str]) -> str:
    more = len(items) - _MAX_NAMED
    return ", ".join(items[:_MAX_NAMED]) + (f" and {more} more" if more > 0 else "")


def sole_answer(answer: VerifierAnswer) -> dict[str, Any]:
    """What the row of a review with one verifier also records."""
    return {SOLE_VERIFIER: record_answer(answer)}


def checks_row(checks: ValueChecks, read: Lines) -> dict[str, Any]:
    """What a verifier's row records about the checks outside the claimed code; empty when there is nothing to say.

    ``unread`` keeps the claim from being confirmed; what of it no index has is in ``in_no_index``. ``gaps`` are only named.
    """
    unread, gaps = checks.unread(read), checks.gaps(read)
    doubts = checks.doubts()
    places = checks.places() if doubts else checks.weak_places()
    if not unread and not gaps and not places:
        return {}
    why = [text[:_MAX_WHY_CHARS] for text in doubts[:_MAX_WHY]] or ["an assertion or debug check may not be in a release build"]
    if len(doubts) > _MAX_WHY:
        why.append(f"{len(doubts) - _MAX_WHY} more reasons")
    return {CHECKS_ELSEWHERE: {"unread": list(unread), **({"in_no_index": list(checks.hidden)} if checks.hidden else {}),
                               **({"gaps": list(gaps)} if gaps else {}), "places": [list(place) for place in places],
                               "not_covered": why if places else []}}


@dataclass(frozen=True, slots=True)
class VerifierFacts:
    objection: VerifierAnswer | None = None
    unread: tuple[str, ...] = ()
    places: frozenset[tuple[str, int, int]] = frozenset()   # functions with a check that may not cover every path
    not_covered: tuple[str, ...] = ()                       # why it may not
    in_no_index: tuple[str, ...] = ()                       # of ``unread``, what no further round can show
    gaps: tuple[str, ...] = ()                              # not read either, and named only

    @classmethod
    def from_rows(cls, slots: Sequence[VerifierSlot], rows: Iterable[Mapping[str, Any]]) -> VerifierFacts | None:
        """Read the independence rows of a claim; ``None`` when nothing in them limits its outcome."""
        rows = list(rows)
        answer = None
        if len(slots) < 2:
            answer = standing_answer([item for row in rows if (item := answer_from_row(row, SOLE_VERIFIER)) is not None])
        objection = answer if answer is not None and answer.answered and answer.disposition in REJECTING_DISPOSITIONS else None
        looked = [row.get(CHECKS_ELSEWHERE) or {} for row in rows if row.get("status", row.get("verifier_status")) == "succeeded"]
        # A check that one of the answers had before it is known to the claim.
        unread = [item for item in (looked[0].get("unread") or () if looked else ())
                  if all(item in (other.get("unread") or ()) for other in looked[1:])]
        absent = {item for row in looked for item in row.get("in_no_index") or ()}
        # A place that a later round got and did not read is a gap there, and was unread before.
        open_ = [{*(row.get("unread") or ()), *(row.get("gaps") or ())} for row in looked]
        gaps = tuple(dict.fromkeys(item for row in looked for item in row.get("gaps") or () if all(item in row for row in open_)))
        places = frozenset((str(path), int(first), int(last)) for row in looked for path, first, last in row.get("places") or ())
        why = tuple(dict.fromkeys(str(item) for row in looked for item in row.get("not_covered") or ()))
        if objection is None and not unread and not places and not gaps:
            return None
        return cls(objection, tuple(unread), places, why, tuple(item for item in unread if item in absent), gaps)

    @property
    def unread_gap(self) -> str:
        return f"not confirmed: code where the value comes in, with its checks, was neither shown nor read: {_named(self.unread)}"

    @property
    def not_read_gap(self) -> str:
        return f"nobody could read this code, whether it checks the claimed value is not known: {_named(self.gaps)}"

    def not_covering(self, relations: Iterable[EvidenceRelation]) -> dict[str, str]:
        """The place of each contradiction that rests on a check elsewhere which may not cover every path, by relation."""
        found = {}
        for relation in relations:
            place = located(relation) if relation.kind is RelationKind.CONTRADICTS else None
            if place is not None and any(path == place[0] and place[1] <= last and place[2] >= first
                                         for path, first, last in self.places):
                found[relation.relation_id] = f"{place[0]}:{place[1]}-{place[2]}"
        return found

    def not_covering_gap(self, cited: Iterable[str]) -> str:
        return (f"not refuted: the check at {_named(list(dict.fromkeys(cited)))} is not shown to cover every path to the "
                f"claimed code: {'; '.join(self.not_covered)}")

    def objection_record(self, relations: Iterable[EvidenceRelation]) -> dict[str, Any] | None:
        """Who disagrees, why, and the lines given for it, whatever their weight as evidence."""
        answer = self.objection
        if answer is None:
            return None
        cited = sorted((item for item in relations if item.producing_cell_id == answer.cell_id
                        and item.kind in (RelationKind.CONTRADICTS, RelationKind.QUALIFIES)),
                       key=lambda item: (item.kind is not RelationKind.CONTRADICTS, item.predicate.value, item.locator,
                                         item.relation_id))
        return {
            "rule": OBJECTION_RULE_VERSION, "outcome": DISAGREES, "verifier_cell_id": answer.cell_id,
            "provider": answer.provider, "model": answer.model, "disposition": answer.disposition,
            "blind": answer.blind, "reason": answer.rationale[:MAX_RATIONALE_CHARS],
            "cited": [{"predicate": item.predicate.value, "locator": item.locator, "entity_id": item.entity_id,
                       "relation_id": item.relation_id, "kind": item.kind.value, "weight": item.admissibility.value,
                       "proves_it": item.kind is RelationKind.CONTRADICTS and satisfies(item)}
                      for item in cited[:_MAX_CITED]],
            **({"cited_and_not_listed": len(cited) - _MAX_CITED} if len(cited) > _MAX_CITED else {}),
        }


def objection_of(adjudication: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """The rejection by a review's only verifier in a published adjudication of a claim that stays open."""
    value = adjudication.get("verifier_objection")
    return value if isinstance(value, Mapping) else None


def unread_of(adjudication: Mapping[str, Any]) -> tuple[str, ...]:
    """The code not read that keeps a published claim from being confirmed; empty for every other claim."""
    value = adjudication.get("checks_elsewhere")
    return tuple(map(str, value.get("unread") or ())) if isinstance(value, Mapping) else ()


def unread_places(checks_elsewhere: Mapping[str, Any] | None) -> tuple[str, ...]:
    """Of the code that keeps a claim from being confirmed, what a further round can show."""
    found = checks_elsewhere or {}
    return tuple(item for item in found.get("unread") or () if item not in (found.get("in_no_index") or ()))


def objection_count(adjudications: Iterable[Mapping[str, Any]]) -> int:
    """How many claims stay open because their only verifier disagrees."""
    return sum(objection_of(item) is not None for item in adjudications)


def objection_words(adjudication: Mapping[str, Any]) -> str | None:
    """One line for reports: that the verifier disagrees, its reason and the lines it cites."""
    if (value := objection_of(adjudication)) is None:
        return None
    lines = dict.fromkeys(str(item["locator"]).partition("#")[0] for item in value.get("cited") or ())
    reason = " ".join(str(value.get("reason") or "").split())
    return "".join((DISAGREES, f" ({value['model']})" if value.get("model") else "", f": {reason}" if reason else "",
                    f" [cites {_named(list(lines))}]" if lines else ""))
