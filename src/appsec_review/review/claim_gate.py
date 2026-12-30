"""The gate for claims of the hunt and lead lanes: rated, then checked for reachability, before anything judges them."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from appsec_review.config.vetting import VettingSettings

from .capability import TOOL_OBSERVATION_PREFIX
from .issue_gate import IssueGate, ScoredIssue, place_rows
from .issue_stream import NOT_RATED, IssueRecord, Rating, claim_ratings
from .pre_vetting import IssueLocation, budget_end, check_scored, issues_from_package, leads_of_claim, score_issues
from .red_discovery import source_lines
from .without_input import SECRET_FAMILY

SCORING_STAGE = "claim_scoring"


def gate_claims(gate: IssueGate, context: Any, work: Any, candidates: Sequence[tuple[Any, Sequence[tuple[Any, Any]]]],
                *, leads: Mapping[str, Sequence[str]] | None = None, stop: Callable[[], bool] | None = None
                ) -> dict[str, IssueRecord]:
    """Whether each candidate claim of a package goes on, by claim id.

    ``candidates`` pairs a claim with its proposals and their red results. Pass all claims of a package in one call:
    the records of an earlier call for the same package are replaced.
    """
    issues = issues_from_package(context, work, candidates)
    scores = score_issues(context, context.settings, scope_id=work.package_id, lane=work.lane, issues=issues,
                          stop=stop, vetting=gate.vetting) if gate.vetting.rates else {}
    claims = {claim.claim_id: claim for claim, _proposals in candidates}
    cited = {claim.claim_id: {IssueLocation(*lines) for proposal, result in proposals for lines in source_lines(result, proposal)}
             for claim, proposals in candidates}
    view = context.package_view(work).document
    # A hunter may give a secret scanner's finding another weakness type. It stays a secret, and no question is about it.
    secrets = {claim.claim_id for claim, proposals in candidates if any(
        lead.get("family") == SECRET_FAMILY for lead in leads_of_claim(view, claim, proposals))}
    exploited = {issue.issue_id for issue in issues if issue.known_exploited}
    return gate.settle(work.lane.value, work.package_id, [ScoredIssue(
        issue_id=issue.issue_id, weaknesses=(issue.weakness,) if issue.weakness else (), statement=issue.statement,
        locations=place_rows(issue.locations), evidence=place_rows(cited[issue.issue_id]),
        rating=Rating.from_score(scores[issue.issue_id]) if issue.issue_id in scores else NOT_RATED,
        leads=tuple((leads or {}).get(issue.issue_id) or sorted(
            entity for entity in claims[issue.issue_id].affected_entities
            if entity.startswith(TOOL_OBSERVATION_PREFIX))),
        facts={"family": SECRET_FAMILY} if issue.issue_id in secrets else {},
        known_exploited=issue.issue_id in exploited,
    ) for issue in issues])


def check_lanes(attempt_root: Path, settings: Any, vetting: VettingSettings
                ) -> tuple[dict[str, Any] | None, list[str]]:
    """Stop when too large a share of the claims of both lanes together has no usable answer, or when a lane has no rating at all.

    ``score_issues`` checks the same share, but each lane runs in a process of its own and knows only its own claims.
    Returns the accounting of their scoring if the review's call budget ended before all of them had a score, and a gap
    text for each lane that goes on with claims that have no rating (``check_scored``).
    """
    if not vetting.rates:
        return None, []
    ratings = claim_ratings(attempt_root)
    causes = {key: rating.missing_because for key, rating in ratings.items()}
    lanes: dict[str, dict[str, Counter[str | None]]] = {}
    for (lane, package_id, _claim_id), cause in causes.items():
        lanes.setdefault(lane, {}).setdefault(package_id, Counter())[cause] += 1
    unrated = check_scored({lane: packages.values() for lane, packages in lanes.items()}, settings, stage=SCORING_STAGE,
                           reasons=((rating.missing_because, rating.reason) for rating in ratings.values()))
    return budget_end(SCORING_STAGE, {":".join(key): cause for key, cause in causes.items()}), unrated
