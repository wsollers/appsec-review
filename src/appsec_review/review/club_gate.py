"""The gate for the club's propositions: rated, then checked for reachability, before anyone is paid to challenge them.

``job_independent_review_club`` asks here before an area goes to its Blue challenger, ``job_inference_security_review``
before the blind verifiers see a proposition. The club publishes its ratings and how they came about (``scored_with``), so
the review doesn't pay for them twice, and doesn't take over one that it would have asked for in another way.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from .credential_context import names_credential
from .independent_club import NeutralVerifierProposition, claim_ids_by_statement, stated_claim
from .issue_gate import IssueGate, ScoredIssue, place_rows
from .issue_stream import COPY_ORDER, NOT_RATED, IssueRecord, Rating
from .lead_triage import run_queue
from .models import SecurityPredicate
from .pre_vetting import JOB, IssueLocation, ScoringIssue, SourceExcerpt, check_scored, score_issues
from .without_input import SECRET_FAMILY

LANE = "club"
SCORING_STAGE = "club_claim_scoring"      # names the gap when the call budget ends before every claim has a score
SECRET_PREDICATES = frozenset({
    SecurityPredicate.INFO_DISCLOSURE, SecurityPredicate.CRYPTO_WEAKNESS, SecurityPredicate.INSECURE_CONFIGURATION})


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
    job_id: str = JOB           # the job that asks and pays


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
    rating: Rating | None = None        # from an earlier gate


def gate_propositions(
    gate: IssueGate, propositions: Sequence[NeutralVerifierProposition], *,
    places: Sequence[ClaimPlaces], context: RatingContext, settings: Any,
    open_sources: Callable[[], tuple[Any, Callable[[], None]]] | None, slots: Any,
    stop: Callable[[], bool] | None = None, ratings: Mapping[str, Rating] | None = None,
) -> tuple[IssueRecord, ...]:
    """One record per proposition, in their order, which is also that of ``places``.

    An area is settled in one call, as a package of a lane is. Every statement is an issue of its own there, also where
    several are about the same place and weakness type and so have the same claim id. A statement that the club made in
    several areas goes on if one of them does, and is only below the setting if all of them are. ``ratings`` has earlier
    ratings by proposition id: a valid one is kept, any other claim is asked about. After ``stop`` no new question is
    asked: a claim without a rating stays without one, and one whose reachability wasn't asked about goes on as
    ``unknown``.
    """
    areas: dict[str, dict[tuple[str, str], _Claim]] = {}
    for prop, found in zip(propositions, places, strict=True):
        claim = areas.setdefault(prop.area_id, {}).setdefault(stated_claim(prop), _Claim(prop))
        claim.affected.update(found.affected)
        claim.evidence.update(found.evidence)
        rating = (ratings or {}).get(prop.proposition_id)
        if claim.rating is None and rating is not None and rating.rated:
            claim.rating = rating
    sources, close = open_sources() if open_sources is not None and gate.vetting.rates else (None, None)

    def settle(area_id: str) -> Mapping[tuple[str, str], IssueRecord]:
        claims = areas[area_id]
        ids = claim_ids_by_statement(claims)
        scores = score_issues(
            context, settings, scope_id=area_id, lane=LANE, vetting=gate.vetting, stop=stop,
            issues=[_issue(ids[stated], claim, sources, settings.reach_judgments.max_function_lines)
                    for stated, claim in claims.items() if claim.rating is None]
        ) if gate.vetting.rates else {}
        settled = gate.settle(LANE, area_id, [
            _scored(ids[stated], claim, claim.rating or (
                Rating.from_score(scores[ids[stated]]) if ids[stated] in scores else NOT_RATED))
            for stated, claim in claims.items()], stop=stop)
        return {stated: settled[ids[stated]] for stated in claims}

    try:
        settled = run_queue(settle, tuple(areas), slots=slots, name="club-gate")
    finally:
        if close is not None:
            close()
    records: dict[tuple[str, str], IssueRecord] = {}
    for by_claim in settled:
        for stated, record in by_claim.items():
            if stated not in records or COPY_ORDER[record.outcome] < COPY_ORDER[records[stated].outcome]:
                records[stated] = record
    return tuple(records[stated_claim(prop)] for prop in propositions)


def check_ratings(ratings: Iterable[tuple[str, Rating]], settings: Any, *, ends: Collection[str] = ("budget",)) -> str | None:
    """The gate's last look at the claims of the club, each with its area. A stop costs less than a result without ratings.

    ``score_issues`` looks after every area, and waits for claims of several areas before it stops. Here no area comes any
    more, so a club with one or two of them stops too, with ``UnusableAnswersError``. So does a club without a single
    rating, unless a restart would change nothing about that. Otherwise the text of the gap for the claims without a rating is
    returned, None if there are none (``check_scored``). ``ends`` are the causes that the gap of ``budget_end`` names.
    """
    ratings = tuple(ratings)
    areas: dict[str, Counter[str | None]] = {}
    for area_id, rating in ratings:
        areas.setdefault(area_id, Counter())[rating.missing_because] += 1
    return next(iter(check_scored({LANE: areas.values()}, settings, stage=SCORING_STAGE, ends=ends, reasons=(
        (rating.missing_because, rating.reason) for _area, rating in ratings))), None)


def decision(record: IssueRecord) -> dict[str, Any]:
    """What the gate said about a proposition, for the published result."""
    return {"outcome": record.outcome.value, "label": record.label, "rating": record.rating.view(),
            "reachability": record.reachability.view() if record.reachability is not None else None,
            **({"places": [dict(item) for item in record.places]} if record.places else {}),
            **({"places_note": record.places_note} if record.places_note else {})}


def ratings_to_keep(
    decisions: Mapping[str, Mapping[str, Any]], origin: Mapping[str, Any],
) -> tuple[dict[str, Rating], Counter[str]]:
    """The ratings of an earlier gate that came about as ``origin`` says, and why the others don't count.

    ``decisions`` are ``decision`` rows by proposition id, each with its ``scored_with``. A reason names the settings that
    differ, or is ``"not recorded"`` for the result of a club that didn't write down yet how it had rated.
    """
    kept: dict[str, Rating] = {}
    others: Counter[str] = Counter()
    for found, said in decisions.items():
        rating, scored = said.get("rating") or {}, said.get("scored_with")
        if not (rating.get("floor") or rating.get("ceiling")):
            continue
        if scored == origin:
            kept[str(found)] = Rating(**rating)
        elif not isinstance(scored, Mapping):
            others["not recorded"] += 1
        else:
            others[", ".join(sorted(
                key for key in {*scored, *origin} if scored.get(key) != origin.get(key)))] += 1
    return kept, others


def not_vetted(index: int, prop: NeutralVerifierProposition, record: IssueRecord) -> dict[str, Any]:
    """The row of a proposition that no verifier saw."""
    return {
        "idx": index, "proposition_id": prop.proposition_id, "claim_id": prop.claim_id, "area_id": prop.area_id,
        "cwe_id": prop.cwe_id, "security_predicate": prop.security_predicate.value, "statement": prop.neutral_predicate,
        **({"same_place_as": list(prop.same_place_as)} if prop.same_place_as else {}), **decision(record)}


def _scored(issue_id: str, claim: _Claim, rating: Rating) -> ScoredIssue:
    prop = claim.prop
    return ScoredIssue(
        issue_id=issue_id, weaknesses=(prop.cwe_id,) if prop.cwe_id else (), statement=prop.neutral_predicate,
        locations=place_rows(claim.affected), evidence=place_rows(claim.evidence),
        rating=rating, facts={"family": SECRET_FAMILY} if not rating.rated and _names_secret(prop) else {})


def _names_secret(prop: NeutralVerifierProposition) -> bool:
    """Whether an unrated claim is about a secret, which is never held for having no score.

    The lanes know it from the secret scanner's lead. The club sees no scanner, so beside the weakness type only the
    words of its own claim say it. For a rated claim this is not asked: there it would also skip the reachability check.
    The club can't know which weaknesses are on the list of known exploited ones, so it has no such exception.
    """
    return prop.security_predicate in SECRET_PREDICATES and names_credential(prop.neutral_predicate)


def _issue(issue_id: str, claim: _Claim, sources: Any, part_lines: int) -> ScoringIssue:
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
        issue_id=issue_id, weakness=prop.cwe_id, statement=prop.neutral_predicate,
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
