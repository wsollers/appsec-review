"""Claims without a contract are followed through every build that a run compiled."""
from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.inventory import CallGraph
from appsec_review.lean.determination.run_record import UncoveredClaims
from appsec_review.lean.determination.upkeep import UpkeepAction, plan_uncovered, uncovered_cases

from .examples import Target, function
from .runs import make_run, no_contract
from .test_run_record import ALL, FIRST, ONE, SCRIPT, SECOND, TWO, after, two_contracts

GONE = ONE.changed("two", removed=("serve",))
S = V.TraceStatus


def build(target: Target, profile: str) -> CallGraph:
    return CallGraph(replace(target.graph.inventory, build_profile=profile, inventory_id=f"inventory-{profile}"))


def uncovered(*builds: CallGraph) -> UncoveredClaims:
    run = make_run(ONE, ALL, (), tuple(no_contract(row) for row in ALL))
    return replace(run.saved.uncovered, inventories=tuple(row.inventory for row in builds))


@pytest.mark.parametrize(("before", "now", "status", "used", "reason"), [
    ({"debug": ONE, "release": ONE}, {"debug": TWO, "release": TWO}, S.PRESENT, "debug", ""),
    ({"debug": ONE, "release": ONE}, {"debug": GONE, "release": TWO}, S.PRESENT, "release", ""),
    ({"debug": ONE, "release": ONE}, {"debug": GONE, "release": GONE}, S.REMOVED, "debug", ""),
    ({"debug": GONE, "release": ONE}, {"debug": TWO, "release": GONE}, S.UNKNOWN, "release", "but debug has it"),
    ({"debug": GONE, "release": ONE}, {"debug": GONE}, S.UNKNOWN, None, "no function inventory of build profile release"),
    ({"release": ONE}, {}, S.UNKNOWN, None, "the run has no function inventory"),
], ids=["in both", "in one", "in none", "moved to another build", "build not compiled", "nothing compiled"])
def test_a_claim_is_removed_only_when_no_build_has_its_code(
        before: dict[str, Target], now: dict[str, Target], status: V.TraceStatus, used: str | None, reason: str) -> None:
    part = uncovered(*(build(row, name) for name, row in before.items()))
    case = uncovered_cases(part, [build(row, name) for name, row in reversed(now.items())])[SECOND.claim_id]
    assert case.followed.status is status and reason in (case.followed.reason or "")
    assert (case.code.new.inventory.build_profile if case.code else None) == used


def test_a_claim_about_no_compiled_code_stays_as_it_is() -> None:
    case = uncovered_cases(uncovered(build(ONE, "release")), [build(TWO, "release")])[SCRIPT.claim_id]
    assert (case.followed.status, case.followed.claim, case.code) == (S.UNKNOWN, SCRIPT, None)


def test_an_uncovered_claim_is_always_decided_again() -> None:
    """Its earlier proof belonged to a contract that the claim has left, and the changes say what became of its code."""
    first = two_contracts()
    rows = tuple(replace(row, snapshot=TWO.snapshot).with_gaps() for row in ALL)
    second = make_run(TWO, rows, (), tuple(after(no_contract(row), first) for row in rows), first)
    edited = TWO.changed("three", function("parse", 10, "parse edited", ("read_u16",)))
    plan = {row.followed.claim.claim_id: row for row in plan_uncovered(second.saved.uncovered, [edited.graph]).claims}
    assert {name: row.decision.action for name, row in plan.items()} == {
        FIRST.claim_id: UpkeepAction.REDO, SECOND.claim_id: UpkeepAction.REDO, SCRIPT.claim_id: UpkeepAction.UNTRACEABLE}
    statement = plan[FIRST.claim_id].statement
    assert statement is not None and statement.action is UpkeepAction.REDO
    assert "parse" in {row.subject for row in statement.changes}
    assert {row.outcome for row in plan.values()} == {V.Outcome.UNDECIDED}
