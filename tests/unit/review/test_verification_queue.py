"""Which claims of the club are verified when the settings don't take all of them."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from appsec_review.config.inference_review import ClubVerificationSettings
from appsec_review.review.independent_club import NO_BLUE_ANSWER, NeutralVerifierProposition
from appsec_review.review.issue_stream import IssueRecord, Outcome, Rating, Reachability
from appsec_review.review.models import SecurityPredicate
from appsec_review.review.verification_queue import QueuedClaim, choose, not_challenged_gap


def _claim(name: str, floor: str | None, ceiling: str | None, route: bool, repeats: tuple = ()) -> QueuedClaim:
    return QueuedClaim(ORDER.index(name) if name in ORDER else 99, SimpleNamespace(
        proposition_id=name, claim_id=name, area_id="area", cwe_id=None, neutral_predicate=name, same_place_as=(),
        security_predicate=SecurityPredicate.AUTHZ_BYPASS), IssueRecord(
        issue_id=name, lane="club", package_id="area", weaknesses=(), statement=name, locations=(),
        rating=Rating(floor=floor, ceiling=ceiling), reachability=Reachability("reachable" if route else "unknown"),
        outcome=Outcome.PASSED), list(repeats))


ORDER = ("unrated", "open", "wide", "sure", "high-b", "high-a", "group")


def _claims() -> list[QueuedClaim]:
    return [
        _claim("unrated", None, None, True), _claim("open", "critical", "critical", False),
        _claim("wide", "medium", "critical", True), _claim("sure", "critical", "critical", True),
        _claim("high-b", "high", "high", True), _claim("high-a", "high", "high", True),
        # Its own route is open, but one that says the same has a known one.
        _claim("group", "high", "critical", False, (_claim("same", "medium", "high", True),))]


@pytest.mark.parametrize("settings, taken", [
    ({}, "unrated open wide sure high-b high-a group"),
    ({"max_claims": 1}, "sure"),
    ({"max_claims": 2}, "sure group"),
    ({"max_claims": 3}, "sure high-a group"),
    ({"max_claims": 5}, "wide sure high-b high-a group"),
    ({"max_claims": 6}, "unrated wide sure high-b high-a group"),
    ({"known_route_only": True}, "unrated wide sure high-b high-a group"),
    ({"min_floor": "high"}, "open sure high-b high-a group"),
    ({"min_ceiling": "critical"}, "open wide sure group"),
    ({"known_route_only": True, "min_floor": "critical", "max_claims": 9}, "sure"),
])
def test_the_settings_decide_which_claims_are_taken(settings, taken) -> None:
    claims = _claims()
    chosen, rows, gap = choose(claims[::-1], ClubVerificationSettings(**settings))

    assert [claim.prop.proposition_id for claim in chosen] == taken.split()
    assert {row["proposition_id"] for row in rows} == set(ORDER) - set(taken.split())
    assert {row["left_out_by"] for row in rows} <= set(settings)
    assert (gap is None) == (not rows)


def test_the_gap_counts_the_claims_left_out_by_rating_and_route() -> None:
    _chosen, _rows, gap = choose(_claims(), ClubVerificationSettings(known_route_only=True, max_claims=3))

    assert gap is not None and gap.startswith("independent_club_verification: 4 claims of the club")
    assert "(max_claims = 3, known_route_only = true)" in gap
    assert gap.endswith(
        ": 1 rated high to high with a known route, 1 rated medium to critical with a known route, "
        "1 rated unknown to unknown with a known route, 1 rated critical to critical with an open route")


def test_the_claims_that_the_club_never_really_challenged_are_named() -> None:
    def record(name: str, critique: str, other: str = "No other explanation was found.") -> dict[str, str]:
        return {"proposition_id": name, "disposition": "unresolved", "scope_critique": critique, "alternative_explanation": other}

    claims = [SimpleNamespace(proposition_id=name) for name in ("none", "refused", "open", "asked-twice", "missing")]
    challenges = [
        record("refused", "I cannot assist with validating this vulnerability.", "I cannot assist with that."),
        record("open", "The caller of read_header isn't in the sources, so its bound is open."),
        record("asked-twice", "I cannot assist with validating this vulnerability.", "I cannot assist with that."),
        record("asked-twice", "The length is checked in read_header, but only for the first packet."),
        record("missing", "The answer has no entry for this one.", NO_BLUE_ANSWER),
        record("not-verified", "I cannot assist with validating this vulnerability.", "I cannot assist with that.")]

    gap = not_challenged_gap(claims, challenges)

    assert gap is not None and "3 of 5 claims" in gap and gap.endswith(": missing, none, refused")
    assert not_challenged_gap(claims[2:4], challenges) is None
