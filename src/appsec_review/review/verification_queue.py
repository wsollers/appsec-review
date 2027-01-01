"""Which of the club's propositions that passed the issue gate the paid verifiers get.

Each claim costs several model calls there, so one that only says again what another says isn't checked a second time. It
is neither dismissed nor checked: its row names the proposition that stands for it, and that one's result has to be read
for both. ``docs/architecture/filtered-issue-stream.md`` describes the rule.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from appsec_review.config.vetting import SEVERITY_LEVELS

from .claim_repeats import PlacedClaim, join_repeats, named_lines
from .club_gate import not_vetted
from .independent_club import NeutralVerifierProposition
from .issue_stream import LABELS, IssueRecord

#: The outcome of a proposition that passed the issue gate and that no verifier saw all the same.
SAME_CLAIM = "same_claim_as_another"
QUEUE_LABELS: Mapping[str, str] = {
    SAME_CLAIM: "not verified by itself, it says the same as another claim",
}
#: What the reports call a proposition that no verifier saw, by its outcome.
SET_ASIDE_LABELS: Mapping[str, str] = {**{outcome.value: label for outcome, label in LABELS.items()}, **QUEUE_LABELS}


@dataclass(slots=True)
class QueuedClaim:
    """A proposition with its place among the club's, and those that it stands for."""

    index: int
    prop: NeutralVerifierProposition
    record: IssueRecord
    repeats: list[QueuedClaim] = field(default_factory=list)

    @property
    def has_route(self) -> bool:
        """Whether a route from untrusted input is known. Otherwise it is open whether there is one."""
        return self.record.reachability is not None and self.record.reachability.state in ("reachable", "model_judged")

    @property
    def order(self) -> tuple[Any, ...]:
        """Best first: the rating, a known route, a challenge by the club, then how much there is to check it with."""
        rating = self.record.rating
        return (_level(rating.floor), _level(rating.ceiling), not self.has_route, self.prop.blue_disposition is None,
                -len(self.prop.affected_entities), -len(self.prop.admitted_evidence_ids), self.prop.proposition_id)

    @property
    def placed(self) -> PlacedClaim:
        return PlacedClaim(
            (self.prop.claim_id, self.prop.neutral_predicate), self.prop.security_predicate.value,
            frozenset(self.prop.affected_entities), named_lines(self.record.rating.lines))

    def repeat_rows(self) -> list[dict[str, Any]]:
        """The rows of the propositions that this one stands for."""
        return [{**not_vetted(other.index, other.prop, other.record), "outcome": SAME_CLAIM,
                 "label": QUEUE_LABELS[SAME_CLAIM], "represented_by": self.prop.proposition_id,
                 "affected_entities": list(other.prop.affected_entities)} for other in self.repeats]


def _level(severity: str | None) -> int:
    return SEVERITY_LEVELS.index(severity) if severity else len(SEVERITY_LEVELS)


def join_same_claims(claims: Iterable[QueuedClaim]) -> list[QueuedClaim]:
    """The claims to check, in the order they came in, each with the ones that say the same."""
    ranked = sorted(claims, key=lambda claim: claim.order)
    joined = join_repeats([claim.placed for claim in ranked])
    for place, other in joined.items():
        ranked[other].repeats.append(ranked[place])
    return sorted((claim for place, claim in enumerate(ranked) if place not in joined), key=lambda claim: claim.index)


def claims_it_stands_for(rows: Iterable[Mapping[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """For each checked proposition the ones that say the same, from the rows of those that weren't checked."""
    found: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        if row["outcome"] == SAME_CLAIM:
            found.setdefault(str(row["represented_by"]), []).append({
                "proposition_id": row["proposition_id"], "claim_id": row["claim_id"], "area_id": row["area_id"],
                "statement": row["statement"], "affected_entities": row["affected_entities"],
                "lines": list(row["rating"]["lines"])})
    return found
