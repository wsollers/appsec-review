"""Resolved profile capacity, balanced exploration, and honest package cutoffs."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
import threading

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.job_inference_security_review import teams
from appsec_review.review.budget import JobBudget
from appsec_review.review.lead_families import LeadCollection
from appsec_review.review.ledger import merge_shards, project
from appsec_review.review.models import Lane
from appsec_review.review.packages import PackageSettings, admitted_leads
from appsec_review.review.teams import TeamUnavailable

ROOT = Path(__file__).resolve().parents[1]
JOB = "job_inference_security_review"
PROFILES = ("dev", "copilot-dev", "prod", "copilot-prod")


def settings(profile):
    return load_config(ROOT / "appsec-review.toml", profile=profile).job(JOB).typed_settings


def lane_context(tmp_path, configured):
    return SimpleNamespace(settings=configured, infer=None, run_root=tmp_path, run_id="run", attempt_id="attempt_0001",
                           budget=JobBudget(tmp_path / "budget", configured.budgets),
                           semaphore=teams.team_semaphore_for_run(tmp_path, configured.teams.review_teams),
                           _red_pool=None, _review_pool=None, _judge_pool=None, unanswered={}, _outage_gates={})


def work(lane, index, severity=None):
    menu = [] if severity is None else [{"reported_severity": severity, "admission_reasons": ["exploration_reserve"],
                                        "observation_id": f"lead-{index}"}]
    return teams.PackageWork(f"{lane.value}-{index:04d}", lane, "a" * 64, {"lead_menu": menu},
                             (index, str(index)), "fixture", (), None)


@pytest.mark.parametrize("profile", PROFILES)
@pytest.mark.parametrize(("medium", "low", "expected"), [
    (30, 30, (10, 10)), (2, 30, (2, 18)), (30, 2, (18, 2)), (0, 30, (0, 20)),
    (30, 0, (20, 0)), (2, 3, (2, 3)), (0, 0, (0, 0)),
])
def test_exploration_balances_population_and_reassigns_unused_slots(profile, medium, low, expected):
    leads = [SimpleNamespace(effective_severity=severity, effective_from="reported", kev_listed=False,
                             reported_severity=severity, assessed_value=None, first_check=None,
                             observation_id=f"{severity}-{index:03d}")
             for severity, count in (("medium", medium), ("low", low)) for index in range(count)]
    collection = LeadCollection(tuple(reversed(leads)), (), {}, None)
    configured = PackageSettings.from_review_settings(settings(profile))
    chosen = admitted_leads(collection, configured)
    counts = Counter(lead.effective_severity for lead in chosen)
    assert (counts["medium"], counts["low"]) == (expected if profile != "dev" else (0, 0))
    assert len(chosen) <= configured.exploration_reserve
    assert chosen == admitted_leads(replace(collection, leads=tuple(leads)), configured)
    if counts["medium"] and counts["low"]:
        assert [lead.effective_severity for lead in chosen[:2]] == ["medium", "low"]


@pytest.mark.parametrize(("capacity", "expected"), [(1, ["medium"]), (2, ["medium", "low"]),
                                                   (3, ["medium", "low", "medium"])])
def test_launch_cutoff_preserves_balanced_exploration(tmp_path, monkeypatch, capacity, expected):
    configured = settings("prod")
    configured = replace(configured, budgets=replace(configured.budgets, budget_team_packages=capacity))
    packages = [work(Lane.LEAD, index, "medium" if index < 5 else "low") for index in range(10)]
    severities = {package.package_id: package.document["lead_menu"][0]["reported_severity"] for package in packages}

    def record(ctx, package, *, launch, not_launched_reason):
        if not launch:
            assert "budget_team_packages" in not_launched_reason
        return teams.TeamResult(package.package_id, package.lane, None, launched=launch)

    monkeypatch.setattr(teams, "run_team", record)
    result = teams.run_lane(lane_context(tmp_path, configured), Lane.LEAD, list(reversed(packages)),
                            other_lane_count=0, ledger_path=tmp_path / "lane.jsonl", stream="lead",
                            signal_dir=tmp_path / "signals")
    # The threads can start their packages in another order than the queue's.
    first = [package.package_id for package in teams._ordered_packages(packages)[:capacity]]
    assert [severities[package_id] for package_id in first] == expected
    assert result["launched"] == sorted(first)


@pytest.mark.parametrize("profile", PROFILES)
@pytest.mark.parametrize("lane_order", [(Lane.LEAD, Lane.HUNT), (Lane.HUNT, Lane.LEAD)])
def test_the_claim_window_never_decides_how_many_packages_launch(tmp_path, monkeypatch, profile, lane_order):
    configured = settings(profile)
    configured = replace(configured, rounds=replace(configured.rounds, max_active_claims=5))
    count = 40
    launched = []

    def record(ctx, package, *, launch, not_launched_reason):
        assert launch, not_launched_reason
        launched.append(package.package_id)
        return teams.TeamResult(package.package_id, package.lane, None, launched=launch)

    monkeypatch.setattr(teams, "run_team", record)
    for lane in lane_order:
        result = teams.run_lane(lane_context(tmp_path, configured), lane,
                                [work(lane, index) for index in reversed(range(count))],
                                other_lane_count=count, ledger_path=tmp_path / lane.value / "ledger.jsonl",
                                stream=lane.value, signal_dir=tmp_path / "signals")
        assert result["allocation"] == {"lead": count, "hunt": count}
    assert len(launched) == 2 * count


@pytest.mark.parametrize(("lead_count", "hunt_count", "expected"), [
    (12, 0, (5, 0)), (0, 12, (0, 5)), (1, 12, (1, 4)), (12, 1, (4, 1)), (12, 12, (3, 2)),
])
def test_package_limited_launches_release_scarce_lane_share(tmp_path, monkeypatch, lead_count, hunt_count, expected):
    configured = settings("prod")
    configured = replace(configured, budgets=replace(configured.budgets, budget_team_packages=5))
    launched = []

    def record(ctx, package, *, launch, not_launched_reason):
        if launch:
            launched.append(package.package_id)
        else:
            assert "budget_team_packages" in not_launched_reason
        return teams.TeamResult(package.package_id, package.lane, None, launched=launch)

    monkeypatch.setattr(teams, "run_team", record)
    for lane, count, other_count in ((Lane.LEAD, lead_count, hunt_count), (Lane.HUNT, hunt_count, lead_count)):
        result = teams.run_lane(lane_context(tmp_path, configured), lane,
                                [work(lane, index) for index in range(count)], other_lane_count=other_count,
                                ledger_path=tmp_path / lane.value / "ledger.jsonl", stream=lane.value,
                                signal_dir=tmp_path / "signals")
        assert result["allocation"] == dict(zip(("lead", "hunt"), expected))
    assert len(launched) == 5


def test_a_package_budget_cutoff_is_waiting_work_without_a_reservation(tmp_path, monkeypatch):
    configured = settings("prod")
    configured = replace(configured, budgets=replace(configured.budgets, budget_team_packages=1))
    ctx = lane_context(tmp_path, configured)
    monkeypatch.setattr(teams, "route", lambda *_: {"gaps": []})
    monkeypatch.setattr(teams, "_red_cells", lambda *_: [])
    monkeypatch.setattr(teams, "_run_rounds", lambda *_: None)
    ledger = tmp_path / "lane.jsonl"
    result = teams.run_lane(ctx, Lane.LEAD, [work(Lane.LEAD, 0), work(Lane.LEAD, 1)],
                            other_lane_count=0, ledger_path=ledger, stream="lead", signal_dir=tmp_path / "signals")
    assert result["launched"] == ["lead-0000"]
    assert ctx.budget.team_packages() == {Lane.LEAD: 1, Lane.HUNT: 0}
    assert any(gap.subject_id == "lead-0001" and "budget_team_packages" in gap.reason
               for gap in project(merge_shards([ledger]).events).gaps)
    accounted = result["accounting"]["packages"]
    assert not accounted["complete"] and accounted["total"] == 2
    assert [item["id"] for item in accounted["unfinished"] if item["state"] == "waiting"] == ["lead-0001"]


@pytest.mark.parametrize("profile", PROFILES)
def test_resolved_team_capacity_is_reachable_and_shared_by_both_lane_executors(tmp_path, monkeypatch, profile):
    monkeypatch.delenv("APPSEC_REVIEW_REDUCED_CONCURRENCY", raising=False)
    configured = settings(profile)
    slots = configured.teams.review_teams
    assert slots == {"dev": 3, "copilot-dev": "auto", "prod": 7, "copilot-prod": 7}[profile]
    if slots == "auto":     # no count: the machine and the provider limit the teams
        assert isinstance(teams.team_semaphore_for_run(tmp_path, slots), teams.OpenTeamSemaphore)
        return
    together = 2 * min(slots, 4)        # each lane has its own slots, at most four, while the other one runs
    active = peak = 0
    guard, filled, release = threading.Lock(), threading.Event(), threading.Event()
    monkeypatch.setattr(teams, "route", lambda *_: {"gaps": []})
    monkeypatch.setattr(teams, "_red_cells", lambda *_: [])

    def hold_rounds(*_):
        nonlocal active, peak
        with guard:
            active += 1
            peak = max(peak, active)
            if active == together:
                filled.set()
        try:
            assert release.wait(30), "test did not release the team"
        finally:
            with guard:
                active -= 1

    monkeypatch.setattr(teams, "_run_rounds", hold_rounds)
    contexts = [lane_context(tmp_path, configured) for _ in Lane]
    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(teams.run_lane, ctx, lane, [work(lane, index) for index in range(together)],
                                   other_lane_count=together, ledger_path=tmp_path / lane.value / "ledger.jsonl",
                                   stream=lane.value, signal_dir=tmp_path / "signals")
                   for ctx, lane in zip(contexts, Lane)]
        try:
            assert filled.wait(20), "resolved team capacity was not reachable"
            for lane in Lane:
                with pytest.raises(TeamUnavailable):
                    with teams.team_semaphore_for_run(tmp_path, slots).acquire(lane, wait_seconds=0):
                        pass
            assert peak == together
        finally:
            release.set()
        results = [future.result(timeout=30) for future in futures]
    assert active == 0 and peak == together
    assert sum(len(result["launched"]) for result in results) == 2 * together
