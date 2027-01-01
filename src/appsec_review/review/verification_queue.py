"""Which of the club's propositions that passed the issue gate the paid verifiers get.

Each claim costs several model calls there, so one that only says again what another says isn't checked a second time. It
is neither dismissed nor checked: its row names the proposition that stands for it, and that one's result has to be read
for both. ``settings.club_verification`` can also leave claims out, by rating, by route and by number. Those aren't
dismissed either. ``docs/architecture/filtered-issue-stream.md`` describes both rules.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from appsec_review.config.inference_review import ClubVerificationSettings
from appsec_review.config.vetting import SEVERITY_LEVELS
from appsec_review.inference.cyber_filter import only_declines

from .claim_repeats import PlacedClaim, join_repeats, named_lines
from .club_gate import not_vetted
from .independent_club import NO_BLUE_ANSWER, NeutralVerifierProposition
from .issue_stream import LABELS, IssueRecord

#: The outcomes of a proposition that passed the issue gate and that no verifier saw all the same.
SAME_CLAIM = "same_claim_as_another"
NOT_CHOSEN = "not_verified_by_choice"
QUEUE_LABELS: Mapping[str, str] = {
    SAME_CLAIM: "not verified by itself, it says the same as another claim",
    NOT_CHOSEN: "not verified, left out by the settings of this review",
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

    @property
    def group(self) -> tuple[bool, int, int]:
        """Of this claim and those it stands for: whether one has a known route, and the best floor and ceiling."""
        members = (self, *self.repeats)
        return (any(claim.has_route for claim in members), min(_level(claim.record.rating.floor) for claim in members),
                min(_level(claim.record.rating.ceiling) for claim in members))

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


def choose(
    claims: Sequence[QueuedClaim], settings: ClubVerificationSettings,
) -> tuple[list[QueuedClaim], list[dict[str, Any]], str | None]:
    """The claims to verify, in the order they came in, the rows of the others, and the gap that counts those.

    Claims that say the same are one here. A claim without a rating reaches no severity.
    """
    chosen: list[QueuedClaim] = []
    left: list[tuple[QueuedClaim, str]] = []
    for claim in sorted(claims, key=lambda claim: (not claim.group[0], *claim.group[1:], claim.prop.proposition_id)):
        route, floor, ceiling = claim.group
        if settings.known_route_only and not route:
            left.append((claim, "known_route_only"))
        elif settings.min_floor and floor > _level(settings.min_floor):
            left.append((claim, "min_floor"))
        elif settings.min_ceiling and ceiling > _level(settings.min_ceiling):
            left.append((claim, "min_ceiling"))
        elif settings.max_claims and len(chosen) >= settings.max_claims:
            left.append((claim, "max_claims"))
        else:
            chosen.append(claim)
    rows = [{**not_vetted(claim.index, claim.prop, claim.record), "outcome": NOT_CHOSEN,
             "label": QUEUE_LABELS[NOT_CHOSEN], "left_out_by": name} for claim, name in left]
    return sorted(chosen, key=lambda claim: claim.index), rows, _left_out_gap(left, settings) if left else None


def _left_out_gap(left: Sequence[tuple[QueuedClaim, str]], settings: ClubVerificationSettings) -> str:
    names = dict.fromkeys(name for _claim, name in left)
    limits = ", ".join(f"{name} = {str(getattr(settings, name)).lower()}" for name in names)
    found = Counter(claim.group for claim, _name in left)
    counts = ", ".join(
        f"{number} rated {_name(floor)} to {_name(ceiling)} {'with a known route' if route else 'with an open route'}"
        for (route, floor, ceiling), number in sorted(found.items(), key=lambda item: (not item[0][0], *item[0][1:])))
    return (f"independent_club_verification: {len(left)} claims of the club passed the issue gate and were not verified, "
            f"because club_verification leaves them out ({limits}): {counts}")


def not_challenged_gap(
    claims: Sequence[NeutralVerifierProposition], challenges: Iterable[Mapping[str, Any]],
) -> str | None:
    """The gap for the claims that go to the verifiers although the club's own challenge never looked at them.

    A record that stands in for a missing answer is no challenge, and neither is an answer that only refuses the work.
    """
    answered = {row.get("proposition_id") for row in challenges if row.get("alternative_explanation") != NO_BLUE_ANSWER
                and not only_declines({key: row.get(key) for key in ("disposition", "scope_critique", "alternative_explanation")})}
    found = sorted(claim.proposition_id for claim in claims if claim.proposition_id not in answered)
    if not found:
        return None
    return (f"independent_club_verification: {len(found)} of {len(claims)} claims of the club went to the verifiers without "
            f"a real challenge by the club, which gave no answer about them or refused: {', '.join(found)}")


def _name(level: int) -> str:
    return SEVERITY_LEVELS[level] if level < len(SEVERITY_LEVELS) else "unknown"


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
