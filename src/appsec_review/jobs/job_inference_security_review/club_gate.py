"""The gate for the club's propositions: rated, then checked for reachability, before the blind verifiers see them."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from ...review.independent_club import NeutralVerifierProposition
from ...review.issue_gate import IssueGate, ScoredIssue
from ...review.issue_stream import NOT_RATED, IssueRecord, Rating
from ...review.lead_triage import run_queue
from ...review.pre_vetting import IssueLocation, ScoringIssue, SourceExcerpt, score_issues

LANE = "club"
SCORING_STAGE = "club_claim_scoring"      # names the gap when the call budget ends before every claim has a score


@dataclass(frozen=True, slots=True)
class RatingContext:
    """What ``score_issues`` reads of a review."""

    run_root: Path
    run_id: str
    attempt_id: str
    attempt_root: Path
    repository_root: Path
    budget: Any
    infer: Any
    schemas: Any


@dataclass(frozen=True, slots=True)
class ClaimPlaces:
    """The source ranges of a proposition."""

    affected: tuple[IssueLocation, ...] = ()        # what it is about; its reachability is checked here
    evidence: tuple[IssueLocation, ...] = ()        # the rest of the evidence that the club admitted for it


@dataclass(slots=True)
class _Claim:
    prop: NeutralVerifierProposition
    affected: set[IssueLocation] = field(default_factory=set)
    evidence: set[IssueLocation] = field(default_factory=set)


def gate_propositions(
    gate: IssueGate, propositions: Sequence[NeutralVerifierProposition], *,
    places: Sequence[ClaimPlaces], context: RatingContext, settings: Any,
    open_sources: Callable[[], tuple[Any, Callable[[], None]]] | None, slots: Any,
) -> tuple[IssueRecord, ...]:
    """One record per proposition, in their order, which is also that of ``places``.

    An area is settled in one call, as a package of a lane is. A claim that the club raised in several areas goes on
    if one of them does.
    """
    areas: dict[str, dict[str, _Claim]] = {}
    for prop, found in zip(propositions, places, strict=True):
        claim = areas.setdefault(prop.area_id, {}).setdefault(prop.claim_id, _Claim(prop))
        claim.affected.update(found.affected)
        claim.evidence.update(found.evidence)
    sources, close = open_sources() if open_sources is not None and gate.vetting.rates else (None, None)

    def settle(area_id: str) -> Mapping[str, IssueRecord]:
        claims = areas[area_id]
        scores = score_issues(
            context, settings, scope_id=area_id, lane=LANE, vetting=gate.vetting,
            issues=[_issue(claim, sources, settings.reach_judgments.max_function_lines) for claim in claims.values()]
        ) if gate.vetting.rates else {}
        return gate.settle(LANE, area_id, [
            ScoredIssue(
                issue_id=claim_id, weaknesses=(claim.prop.cwe_id,) if claim.prop.cwe_id else (),
                statement=claim.prop.neutral_predicate,
                locations=tuple({"path": place.path, "start_line": place.start_line, "end_line": place.end_line}
                                for place in sorted(claim.affected)),
                rating=Rating.from_score(scores[claim_id]) if claim_id in scores else NOT_RATED)
            for claim_id, claim in claims.items()])

    try:
        settled = run_queue(settle, tuple(areas), slots=slots, name="club-gate")
    finally:
        if close is not None:
            close()
    records: dict[str, IssueRecord] = {}
    for by_claim in settled:
        for claim_id, record in by_claim.items():
            if claim_id not in records or record.goes_on and not records[claim_id].goes_on:
                records[claim_id] = record
    return tuple(records[prop.claim_id] for prop in propositions)


def not_vetted(index: int, prop: NeutralVerifierProposition, record: IssueRecord) -> dict[str, Any]:
    """The row of a proposition that no verifier saw."""
    return {
        "idx": index, "proposition_id": prop.proposition_id, "claim_id": prop.claim_id, "area_id": prop.area_id,
        "cwe_id": prop.cwe_id, "security_predicate": prop.security_predicate.value,
        "outcome": record.outcome.value, "label": record.label, "rating": record.rating.view(),
        "reachability": record.reachability.view() if record.reachability is not None else None}


def _issue(claim: _Claim, sources: Any, part_lines: int) -> ScoringIssue:
    """The claim with the whole functions that it is about and those that hold its evidence, in parts if they are long.

    When the request has no room for all of it, the scorer keeps the parts that show one of the issue's locations. A
    place that only names a long function by its first line therefore stands for the whole function, or gives way to the
    places inside it. If the whole function doesn't fit then, the claim gets no source: a rating below the setting doesn't
    count for it, and it is held as not scored.
    """
    whole = {place: _function(place, sources) for place in (*claim.affected, *claim.evidence)}
    shown = {place for place in whole.values()
             if not any(place != other and _holds(other, place) for other in whole.values())}
    locations = set()
    for place, function in whole.items():
        if _length(function) <= part_lines or place.start_line > function.start_line:
            locations.add(place)
        elif not any(other.start_line > function.start_line and _holds(function, other) for other in whole):
            locations.add(function)
    prop = claim.prop
    return ScoringIssue(
        issue_id=prop.claim_id, weakness=prop.cwe_id, statement=prop.neutral_predicate,
        locations=tuple(sorted(locations)), predicate=prop.security_predicate.value,
        excerpts=tuple(part for place in sorted(shown) for part in _parts(place, sources, part_lines)))


def _function(place: IssueLocation, sources: Any) -> IssueLocation:
    """The function around the place. The index often has only its first line."""
    found = sources.function_range(place.path, place.start_line) if sources is not None else None
    if found is None or found[1] < place.end_line:
        return place
    return replace(place, start_line=found[0], end_line=found[1])


def _parts(place: IssueLocation, sources: Any, part_lines: int) -> list[SourceExcerpt]:
    block = sources.block(place.path, place.start_line, place.end_line, name="",
                          limit=_length(place)) if sources is not None else None
    if block is None:
        return []
    starts = range(0, len(block.lines), part_lines)
    return [SourceExcerpt(
        block.path, block.first_line + start, block.first_line + start + len(lines) - 1, lines,
        role=f"part {number} of {len(starts)}" if len(starts) > 1 else "", partial=len(starts) > 1)
        for number, start in enumerate(starts, 1) for lines in (block.lines[start:start + part_lines],)]


def _length(place: IssueLocation) -> int:
    return place.end_line - place.start_line + 1


def _holds(outer: IssueLocation, inner: IssueLocation) -> bool:
    return (outer.path == inner.path and outer.start_line <= inner.start_line
            and inner.end_line <= outer.end_line)
