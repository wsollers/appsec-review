"""A finding keeps its claim from round to round, and an uncertain match never merges two."""
from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import undecided
from appsec_review.lean.determination.bundle import RoundBundle
from appsec_review.lean.determination.claims import Claim, ClaimSource
from appsec_review.lean.determination.continuity import ClaimOrigin, FollowedRound, JoinedClaim, join_claims
from appsec_review.lean.determination.identity import SourceLocation
from appsec_review.lean.determination.intake import SourceClaims, combine
from appsec_review.lean.determination.upkeep import follow_claims, plan_upkeep

from .examples import PATH, Target, claim, finished, function, sha

ONE = Target()
NEW, CONTINUED, CARRIED = ClaimOrigin.NEW, ClaimOrigin.CONTINUED, ClaimOrigin.CARRIED


def decided(target: Target, *claims: Claim) -> RoundBundle:
    rows = tuple(undecided(row, V.UndecidedReason.TOOL_FAILURE, "The prover stopped.") for row in claims)
    return finished(target, claims, (), rows)


def reported(*claims: Claim, digest: str = "file") -> SourceClaims:
    first = claims[0]
    return SourceClaims(ClaimSource(first.source_id, first.source_kind, sha(digest), len(claims)), claims, ())


def join(target: Target, parts: list[SourceClaims], *previous: RoundBundle) -> tuple[JoinedClaim, ...]:
    rounds = [FollowedRound.of(row, target.graph) for row in previous]
    rows, sources = join_claims(parts, rounds, (target.graph,))
    joined = combine("claims", "demo", sources)
    assert {row.claim_id for row in joined.claims} == {row.claim.claim_id for row in rows}
    return rows


def at(line: int, function_name: str | None = "parse", text: str = "line") -> SourceLocation:
    return SourceLocation(PATH, line, None, None, function_name, sha(text))


def test_followed_claims_are_the_ones_the_planner_uses() -> None:
    """Later records name a claim by its content, so both must follow it to the same one."""
    old = (claim(ONE), claim(ONE, claim_id="V-2", locations=(at(24, "serve"),)))
    bundle = decided(ONE, *old)
    moved = ONE.changed("two", function("parse", 111, "parse", ("read_u16",)), removed=("serve",))
    planned = {row.followed.claim.claim_id: row.followed for row in plan_upkeep(
        bundle, replace(moved.state, correspondences={})).claims}
    assert follow_claims(bundle, moved.graph) == planned
    assert [planned[name].status for name in ("V-1", "V-2")] == [V.TraceStatus.PRESENT, V.TraceStatus.REMOVED]
    rows = {row.claim.claim_id: row for row in join(moved, [], bundle)}
    assert {name: row.claim.content_sha256 for name, row in rows.items()} == {
        name: row.claim.content_sha256 for name, row in planned.items()}


def test_a_finding_reported_again_continues_its_claim() -> None:
    first = claim(ONE)
    two = ONE.changed("two", function("parse", 111, "parse", ("read_u16",)))
    again = claim(two, locations=(at(114),))
    row, = join(two, [reported(again)], decided(ONE, first))
    assert row.origin is CONTINUED and row.followed is not None and row.reported == again
    assert row.claim.content_sha256 == row.followed.claim.content_sha256 and row.claim.claim_id == first.claim_id
    assert row.claim.snapshot is not None and row.claim.snapshot.same_source(two.snapshot)


@pytest.mark.parametrize(("same_file", "expected"), [
    (True, [("V-1", CONTINUED)]), (False, [("V-1.again-2", NEW), ("V-1", CARRIED)])], ids=["same-scan", "other-scan"])
def test_a_scan_of_other_text_continues_only_the_claim_made_from_it(
        same_file: bool, expected: list[tuple[str, ClaimOrigin]]) -> None:
    """The code moved since the scan. Its line number has other code now, and the claim has the new one."""
    first = claim(ONE)
    two = ONE.changed("two", function("parse", 111, "parse", ("read_u16",)))
    again = claim(two, locations=(replace(at(14), line_sha256=None),)).with_gaps(V.ClaimGap.LOCATION_NOT_IN_SNAPSHOT)
    rows = join(two, [reported(again, digest=first.source_id if same_file else "other")], decided(ONE, first))
    assert [(row.claim.claim_id, row.origin) for row in rows] == expected
    kept = rows[-1].claim
    assert [row.start_line for row in kept.locations] == [114] and kept.gaps == first.gaps


def test_a_claim_keeps_its_id_when_its_source_names_it_differently() -> None:
    row, = join(ONE, [reported(claim(ONE, claim_id="renamed", source_finding_id="renamed"))], decided(ONE, claim(ONE)))
    assert row.origin is CONTINUED and row.claim.claim_id == claim(ONE).claim_id
    assert row.changed == ("source_finding_id",)


def test_an_earlier_claim_that_nothing_reports_is_carried() -> None:
    first, other = claim(ONE), claim(ONE, claim_id="V-2", statement="serve trusts the length.", locations=(at(24, "serve"),))
    rows = join(ONE, [reported(first)], decided(ONE, first, other))
    assert [(row.claim.claim_id, row.origin) for row in rows] == [("V-1", CONTINUED), ("V-2", CARRIED)]
    assert rows[1].claim.source_id.startswith("previous-round-") and rows[1].reported is None


def test_the_same_id_with_another_statement_is_kept_beside_the_earlier_claim() -> None:
    first = claim(ONE)
    rows = join(ONE, [reported(replace(first, statement="parse writes past the end."))], decided(ONE, first))
    assert [(row.claim.claim_id, row.origin) for row in rows] == [("V-1.again-2", NEW), ("V-1", CARRIED)]
    assert rows[0].may_repeat == ("V-1",) and rows[0].note is not None and "Both are kept" in rows[0].note


def test_code_moved_to_a_new_helper_and_edited_is_reported_beside_the_lost_claim() -> None:
    first = claim(ONE)
    helper = function("parse_body", 41, "edited", ("read_u16",))
    two = ONE.changed("two", helper, function("serve", 21, "serve", ("parse_body",)), removed=("parse",),
                      scope=("read_u16",))
    again = claim(two, claim_id="V-9", source_finding_id="V-9", locations=(at(44, "parse_body", "edited line"),))
    rows = {row.claim.claim_id: row for row in join(two, [reported(again)], decided(ONE, first))}
    assert rows["V-1"].origin is CARRIED and rows["V-1"].is_lost
    assert rows["V-9"].origin is NEW and rows["V-9"].may_repeat == ("V-1",)


def test_a_report_that_can_be_decided_does_not_disappear_into_a_lost_claim() -> None:
    """The earlier claim never matched compiled code. Continuing it would leave this one undecided."""
    first = claim(ONE, locations=(at(400, None, "elsewhere"),))
    rows = {row.claim.claim_id: row for row in join(ONE, [reported(claim(ONE))], decided(ONE, first))}
    assert rows["V-1"].is_lost and rows["V-1"].origin is CARRIED
    assert rows["V-1.again-2"].origin is NEW and rows["V-1.again-2"].may_repeat == ("V-1",)


def test_a_claim_about_no_source_state_continues() -> None:
    lead = claim(ONE, snapshot=None, locations=())
    row, = join(ONE, [reported(lead)], decided(ONE, lead))
    assert row.origin is CONTINUED and row.claim.snapshot is None


def test_two_equal_reports_of_one_earlier_claim_stay_two_claims() -> None:
    first = claim(ONE)
    twin = replace(first, claim_id="V-2", source_finding_id="V-2")
    rows = join(ONE, [reported(first, twin)], decided(ONE, first))
    assert [(row.claim.claim_id, row.origin) for row in rows] == [("V-1", CONTINUED), ("V-2", NEW)]
    assert "V-1" in rows[1].may_repeat


def test_two_sources_that_use_one_id_keep_both_claims() -> None:
    parts = [reported(claim(ONE)), reported(claim(ONE, source_id="other", statement="Another finding."))]
    rows = join(ONE, parts)
    assert [row.claim.claim_id for row in rows] == ["V-1", "V-1.again-2"]
    assert rows[1].note is not None and "more than once" in rows[1].note


@pytest.mark.parametrize("place", [at(14), at(24, None), at(400, None, "elsewhere")], ids=["inside", "line", "outside"])
def test_the_same_reports_never_add_claims(place: SourceLocation) -> None:
    parts = [reported(claim(ONE, locations=(place, at(400, None, "elsewhere"))), claim(ONE, claim_id="V-2"))]
    rows = join(ONE, parts)
    for _ in range(3):
        rows = join(ONE, parts, decided(ONE, *(row.claim for row in rows)))
        assert [(row.claim.claim_id, row.origin) for row in rows] == [("V-1", CONTINUED), ("V-2", CONTINUED)]


def test_rounds_of_two_components_share_their_claims() -> None:
    first, second = claim(ONE), claim(ONE, claim_id="V-2")
    rows = join(ONE, [], decided(ONE, first), decided(ONE, first, second))
    assert [row.claim.claim_id for row in rows] == ["V-1", "V-2"]
    with pytest.raises(ValueError, match="disagree about claim V-1"):
        join(ONE, [], decided(ONE, first), decided(ONE, replace(first, statement="Something else.")))


def test_a_source_cannot_pose_as_an_earlier_round() -> None:
    with pytest.raises(ValueError, match="previous-round-"):
        join(ONE, [reported(claim(ONE, source_id="previous-round-1"))])
