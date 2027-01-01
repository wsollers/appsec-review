"""The claims that a team lead's answer on an area leaves out.

The lead is asked for at most ``CLAIMS_PER_ANSWER`` claims, so an answer that has so many may be cut short. Its answer to a
follow-up takes the place of its first one, without being shown that one's claims, so some may go missing. Here is what
decides whether the lead is asked again, and what becomes of its answer.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from appsec_review.review.independent_club import LEAD_RECONCILIATION_OUTPUT_SCHEMA, LEAD_REMAINING_CLAIMS_OUTPUT_SCHEMA

# The number that reconcile_readings.md and reconcile_remaining_claims.md give the lead.
CLAIMS_PER_ANSWER = 12
# Two wordings of one claim share from 30 % of their words; two claims about one place share up to 39 %.
# Below this the lead says which it is.
_SAME_WORDING = 0.4
_WORD_RE = re.compile(r"[a-z0-9_]+")


@dataclass(frozen=True, slots=True)
class PlacedClaim:
    """What identifies a claim of the lead: its identity and statement, the kind of fault, and the functions or sinks."""

    key: tuple[str, str]
    predicate: str
    places: frozenset[str]

    def likeness(self, other: PlacedClaim) -> float:
        """1 for the same claim, 0 for another place or kind of fault, otherwise the share of common words."""
        if self.key == other.key:
            return 1.0
        if self.predicate != other.predicate or not self.places & other.places:
            return 0.0
        mine, theirs = (set(_WORD_RE.findall(claim.key[1].lower())) for claim in (self, other))
        return len(mine & theirs) / max(1, len(mine | theirs))


def missing_claims(earlier: Sequence[PlacedClaim], latest: Sequence[PlacedClaim]) -> list[int]:
    """The places in ``earlier`` of the claims without a clear counterpart in ``latest``. Another wording counts for one claim only."""
    same = {claim.key for claim in latest}
    pairs = sorted(
        ((-old.likeness(new), i, j) for i, old in enumerate(earlier) for j, new in enumerate(latest)
         if old.likeness(new) >= _SAME_WORDING))
    found: dict[int, int] = {}
    for _likeness, i, j in pairs:
        if i not in found and j not in found.values():
            found[i] = j
    return [i for i, claim in enumerate(earlier) if i not in found and claim.key not in same]


def without_successor(gone: Sequence[PlacedClaim], new: Sequence[PlacedClaim]) -> list[int]:
    """The places in ``gone`` of the claims that no claim in ``new`` can have taken the place of: none is about their place.

    Each new claim takes the place of one, of the same kind of fault if there is one.
    """
    pairs = sorted(
        ((old.predicate != claim.predicate, -old.likeness(claim), i, j)
         for i, old in enumerate(gone) for j, claim in enumerate(new) if old.places & claim.places))
    found: dict[int, int] = {}
    for *_order, i, j in pairs:
        if i not in found and j not in found.values():
            found[i] = j
    return [i for i in range(len(gone)) if i not in found]


def is_repeated(claim: PlacedClaim, known: Sequence[PlacedClaim]) -> bool:
    return any(claim.likeness(other) >= _SAME_WORDING for other in known)


@dataclass(slots=True)
class RemainingClaims:
    """What the lead's further answers on an area came to."""

    rounds: int = 0
    added: list[dict[str, Any]] = field(default_factory=list)
    kept: list[dict[str, Any]] = field(default_factory=list)
    merged: list[dict[str, Any]] = field(default_factory=list)
    withdrawn: list[tuple[dict[str, Any], str]] = field(default_factory=list)
    repeated: list[dict[str, Any]] = field(default_factory=list)
    summaries: list[str] = field(default_factory=list)
    outcomes: list[Any] = field(default_factory=list)

    @property
    def propositions(self) -> list[dict[str, Any]]:
        return [*self.kept, *self.added]

    def settle(
        self, unsettled: Sequence[dict[str, Any]], decisions: Sequence[Mapping[str, Any]], made: Sequence[Mapping[str, Any]],
    ) -> None:
        """Take the lead's word on each claim that its latest answer didn't mention. Without a usable one the claim stays."""
        by_index: dict[int, Mapping[str, Any]] = {}
        for decision in decisions:
            by_index.setdefault(int(decision["index"]), decision)
        for index, claim in enumerate(unsettled):
            decision = by_index.get(index, {})
            reason, into = str(decision.get("reason") or "").strip(), decision.get("merged_into")
            if decision.get("decision") == "withdrawn" and reason:
                self.withdrawn.append((claim, reason))
            elif decision.get("decision") == "merged" and into is not None and into < len(made):
                self.merged.append({
                    "neutral_predicate": claim["neutral_predicate"],
                    "merged_into": made[into]["neutral_predicate"], "reason": reason})
            else:
                self.kept.append(claim)

    def record(self) -> dict[str, Any]:
        """For the area's published reconciliation."""
        return {
            "rounds": self.rounds,
            "added": len(self.added),
            "kept": len(self.kept),
            "withdrawn": len(self.withdrawn),
            "merged": self.merged,
            "repeated": [claim["neutral_predicate"] for claim in self.repeated],
        }


def claims_shown(claims: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Claims as the lead sees them again, with the number by which it refers to them."""
    return [{"index": index, **{key: claim[key] for key in (
        "neutral_predicate", "security_predicate", "cwe_id", "affected_entities")}} for index, claim in enumerate(claims)]


def remaining_claims_expander(schemas: Any, reconciliation: Callable[[Mapping[str, Any], Any], Any]) -> Callable[..., Any]:
    """Check an answer with the remaining claims. Its claims get the same checks as those of ``reconciliation``."""

    def _expand(raw: Mapping[str, Any], labels: Any) -> Any:
        answer = dict(raw) if isinstance(raw, Mapping) else {}
        claims = answer.get("propositions")
        summary = answer.get("summary")
        if isinstance(summary, str):
            answer["summary"] = summary = summary[:4000].rstrip()
        exp = reconciliation({
            "schema": LEAD_RECONCILIATION_OUTPUT_SCHEMA,
            "outcome": "propositions_emitted" if claims else "no_claim",
            "reconciliation_summary": summary,
            "propositions": claims,
            "cross_team_questions": [],
            "followup_requests": [],
        }, labels)
        exp.errors.extend(schemas.errors("lead-remaining-claims", {**answer, "propositions": []}))
        if exp.errors:
            exp.result = None
            return exp
        exp.result = {
            "schema": LEAD_REMAINING_CLAIMS_OUTPUT_SCHEMA,
            "summary": exp.result["reconciliation_summary"],
            "propositions": exp.result["propositions"],
            "earlier_claims": [dict(item) for item in answer["earlier_claims"]],
        }
        return exp

    return _expand
