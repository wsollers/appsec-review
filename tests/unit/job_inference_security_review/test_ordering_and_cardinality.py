"""Lead attention ordering and configured worker capacity versus logical review tasks."""
from collections import Counter
from contextvars import ContextVar
from dataclasses import replace
import shutil

import pytest

from appsec_review.jobs.job_inference_security_review import teams
from appsec_review.jobs.job_inference_security_review.job import lead_package_rank
from appsec_review.retrieval import RetrievalCore
from appsec_review.review.budget import JobBudget
from appsec_review.review.identity import sha256_hex
from appsec_review.review.models import CellStatus, IntegrityError, Lane, Role
from appsec_review.review.package_view import PackageView
from appsec_review.review.teams import ReviewTeamSemaphore
from tests.downstream_contract_fixture import fixture as accepted_fixture
from tests.fixtures.inference_review.fake_infer import ScriptedInfer
from tests.unit.job_inference_security_review.test_t173_evidence_and_budgets import (
    evidence_core, review_context,  # noqa: F401
)


@pytest.mark.parametrize("assessed", [False, True], ids=["reported", "triaged-unknown"])
def test_lead_attention_preserves_noncritical_severity_order(assessed):
    severities = ("critical", "high", "medium", "low", "info", "unknown")
    works = []
    for index, severity in enumerate(severities):
        lead = {"reported_severity": "unknown" if assessed else severity}
        if assessed:
            lead["severity_record"] = {"effective": {"value": severity}}
        package_id = f"package-{len(severities) - index}"
        document = {"package_id": package_id, "lead_menu": [lead],
                    "scope": {"partition_key": f"lead/{package_id}"}}
        works.append(teams.PackageWork(package_id, Lane.LEAD, "a" * 64, document,
                                       lead_package_rank(document), "basis", (), None))
    ordered = teams._ordered_packages(list(reversed(works)))
    assert [work.package_id for work in ordered] == [work.package_id for work in works]
    assert len({work.rank[0] for work in ordered}) == len(severities)
    # Attention ordering does not turn unknown scanner/triage data into a finding severity.
    assert ordered[-1].document["lead_menu"][0]["reported_severity"] == "unknown"


def test_equal_lead_severities_keep_identity_tiebreak():
    documents = [{"package_id": identity, "lead_menu": [{"reported_severity": "high"}],
                  "scope": {"partition_key": "lead/one"}}
                 for identity in ("package-b", "package-a")]
    assert [row["package_id"] for row in sorted(documents, key=lead_package_rank)] == [
        "package-a", "package-b"]


def test_every_run_of_one_target_starts_equal_leads_in_the_same_order():
    """A package identity hashes the run ID, so it must not decide which leads a package limit leaves out."""
    sites = ("lead-group/strcpy", "lead/checkout", "lead/eval", "lead/sqli")

    def started(run_id: str) -> list[str]:
        works = []
        for site in sites:
            document = {"kind": "finding_lead", "scope": {"partition_key": site},
                        "package_id": "finding_lead-" + sha256_hex({"run_id": run_id, "site": site}),
                        "lead_menu": [{"reported_severity": "high", "admission_reasons": ["reported_severity"],
                                       "severity_record": {"effective": {"value": "high"}}}]}
            works.append(teams.PackageWork(document["package_id"], Lane.LEAD, "a" * 64, document,
                                           lead_package_rank(document), "basis", (), None))
        by_identity = sorted(works, key=lambda work: work.package_id)
        identity_orders.add(tuple(work.document["scope"]["partition_key"] for work in by_identity))
        return [work.document["scope"]["partition_key"] for work in teams._ordered_packages(by_identity)]

    identity_orders: set[tuple[str, ...]] = set()
    orders = [started(f"2026-01-01-{number:04d}") for number in range(1, 7)]
    assert len(identity_orders) > 1
    assert orders == [list(sites)] * 6


def _lead_work(package_id: str, lead_menu: list[dict]) -> teams.PackageWork:
    document = {"kind": "finding_lead", "package_id": package_id, "lead_menu": lead_menu,
                "scope": {"partition_key": f"lead/{package_id}"}}
    return teams.PackageWork(package_id, Lane.LEAD, "a" * 64, document,
                             lead_package_rank(document), "basis", (), None)


def test_mixed_urgent_and_exploratory_cluster_orders_as_ordinary_urgent():
    mixed_critical = _lead_work("finding_lead-48c9", [
        {"reported_severity": "critical", "admission_reasons": ["reported_severity"],
         "severity_record": {"effective": {"value": "critical"}}},
        {"reported_severity": "medium", "admission_reasons": ["exploration_reserve"],
         "severity_record": {"effective": {"value": "medium"}}},
    ])
    mixed_multi_urgent = _lead_work("finding_lead-7fa8", [
        {"reported_severity": "critical", "admission_reasons": ["reported_severity", "assessed_severity"],
         "severity_record": {"effective": {"value": "critical"}}},
        {"reported_severity": "high", "admission_reasons": ["reported_severity", "assessed_severity"],
         "severity_record": {"effective": {"value": "high"}}},
        {"reported_severity": "medium", "admission_reasons": ["exploration_reserve"],
         "severity_record": {"effective": {"value": "medium"}}},
    ])
    pure_exp_cluster = _lead_work("finding_lead-exp-med", [
        {"reported_severity": "medium", "admission_reasons": ["exploration_reserve"],
         "severity_record": {"effective": {"value": "medium"}}},
        {"reported_severity": "low", "admission_reasons": ["exploration_reserve"],
         "severity_record": {"effective": {"value": "low"}}},
    ])
    pure_exp_low = _lead_work("finding_lead-exp-low", [
        {"reported_severity": "low", "admission_reasons": ["exploration_reserve"],
         "severity_record": {"effective": {"value": "low"}}},
    ])
    ordinary_high = _lead_work("finding_lead-ord-high", [
        {"reported_severity": "high", "admission_reasons": ["reported_severity"],
         "severity_record": {"effective": {"value": "high"}}},
    ])

    assert not teams._exploratory(mixed_critical)
    assert not teams._exploratory(mixed_multi_urgent)
    assert teams._exploratory(pure_exp_cluster)
    assert teams._exploratory(pure_exp_low)

    ordered = teams._ordered_packages([
        ordinary_high, mixed_multi_urgent, pure_exp_low, mixed_critical, pure_exp_cluster,
    ])
    assert [work.package_id for work in ordered] == [
        "finding_lead-exp-med",
        "finding_lead-exp-low",
        "finding_lead-48c9",
        "finding_lead-7fa8",
        "finding_lead-ord-high",
    ]


def test_reclassified_exploratory_severities_order_deterministically():
    def reclassified(package_id: str, reported: str, effective: str) -> teams.PackageWork:
        return _lead_work(package_id, [{
            "reported_severity": reported,
            "admission_reasons": ["exploration_reserve"],
            "severity_record": {"effective": {"value": effective}},
        }])

    exp_crit = reclassified("exp-1-crit", "medium", "critical")
    exp_high = _lead_work("exp-2-high-cluster", [
        {"reported_severity": "low", "admission_reasons": ["exploration_reserve"],
         "severity_record": {"effective": {"value": "low"}}},
        {"reported_severity": "medium", "admission_reasons": ["exploration_reserve"],
         "severity_record": {"effective": {"value": "high"}}},
    ])
    exp_med_a = reclassified("exp-3-med-a", "medium", "medium")
    exp_med_b = reclassified("exp-4-med-b", "low", "medium")
    exp_low_a = reclassified("exp-5-low-a", "low", "low")
    exp_low_b = reclassified("exp-6-low-b", "medium", "low")
    exp_info = reclassified("exp-7-info", "low", "info")
    exp_unknown = reclassified("exp-8-unknown", "low", "unknown")
    ord_crit = _lead_work("ord-0-crit", [{
        "reported_severity": "critical",
        "admission_reasons": ["reported_severity"],
        "severity_record": {"effective": {"value": "critical"}},
    }])

    assert exp_high.rank == (1, "lead/exp-2-high-cluster:exp-2-high-cluster")
    all_exp = [exp_crit, exp_high, exp_med_a, exp_med_b, exp_low_a, exp_low_b, exp_info, exp_unknown]
    assert all(teams._exploratory(work) for work in all_exp)

    ordered = teams._ordered_packages(list(reversed([*all_exp, ord_crit])))
    assert [work.package_id for work in ordered] == [
        "exp-1-crit",
        "exp-2-high-cluster",
        "exp-3-med-a",
        "exp-5-low-a",
        "exp-4-med-b",
        "exp-6-low-b",
        "exp-7-info",
        "exp-8-unknown",
        "ord-0-crit",
    ]


@pytest.mark.parametrize("document", [
    {"kind": "finding_lead", "package_id": "pkg-missing"},
    {"kind": "finding_lead", "package_id": "pkg-empty", "lead_menu": []},
    {"kind": "finding_lead", "package_id": "pkg-bad-menu", "lead_menu": "not-a-list"},
    {"kind": "finding_lead", "package_id": "pkg-bad-entry", "lead_menu": ["not-a-dict"]},
    {"kind": "finding_lead", "package_id": "pkg-empty-reasons",
     "lead_menu": [{"reported_severity": "medium", "admission_reasons": []}]},
    {"kind": "finding_lead", "package_id": "pkg-bad-reasons",
     "lead_menu": [{"reported_severity": "medium", "admission_reasons": [123]}]},
    {"kind": "finding_lead", "package_id": "pkg-bad-exp-sev",
     "lead_menu": [{"reported_severity": "bogus", "admission_reasons": ["exploration_reserve"]}]},
    {"kind": "finding_lead", "package_id": "pkg-bad-ord-sev",
     "lead_menu": [{"reported_severity": "bogus", "admission_reasons": ["reported_severity"]}]},
    {"kind": "finding_lead", "package_id": "pkg-bad-record",
     "lead_menu": [{"reported_severity": "medium", "severity_record": {"effective": "high"},
                    "admission_reasons": ["exploration_reserve"]}]},
])
def test_lead_ordering_fails_closed_on_corrupt_lead_menu(document):
    work = teams.PackageWork(document["package_id"], Lane.LEAD, "a" * 64, document,
                             (2, document["package_id"]), "basis", (), None)
    with pytest.raises(IntegrityError):
        teams._ordered_packages([work])


_SITE = {"scope": {"partition_key": "lead/one"}}


@pytest.mark.parametrize("document", [
    {"package_id": "pkg-missing", **_SITE},
    {"package_id": "pkg-empty", "lead_menu": [], **_SITE},
    {"package_id": "", "lead_menu": [{"reported_severity": "high"}], **_SITE},
    {"package_id": "pkg-bad-sev", "lead_menu": [{"reported_severity": "bogus"}], **_SITE},
    {"package_id": "pkg-bad-rec", "lead_menu": [{"reported_severity": "high", "severity_record": "bad"}], **_SITE},
    {"package_id": "pkg-no-scope", "lead_menu": [{"reported_severity": "high"}]},
    {"package_id": "pkg-no-site", "lead_menu": [{"reported_severity": "high"}], "scope": {}},
])
def test_lead_package_rank_fails_closed_on_corrupt_document(document):
    with pytest.raises(IntegrityError):
        lead_package_rank(document)


@pytest.mark.parametrize("red,blue,verifier,role_workers,judges,pools", [
    (1, 0, 1, 1, 1, (1, 3, 3)),
    (1, 1, 1, 4, 2, (1, 6, 12)),
    (3, 2, 2, 1, 2, (9, 20, 5)),
    (4, 3, 3, 4, 1, (20, 42, 28)),
], ids=["no-blue", "one-blue-slot", "multiple-review-slots", "more-slots-than-lenses"])
def test_team_capacity_does_not_fabricate_logical_tasks(
        review_context, tmp_path, monkeypatch, red, blue, verifier, role_workers, judges, pools):
    ctx = review_context
    repository = tmp_path / "repository"
    shutil.copytree(ctx.repository_root / "pipeline", repository / "pipeline")
    (repository / "docs" / "schemas").mkdir(parents=True)
    shutil.copyfile(ctx.repository_root / "docs" / "schemas" / "retrieval-mcp-tools.json",
                    repository / "docs" / "schemas" / "retrieval-mcp-tools.json")
    ctx.repository_root = repository
    settings = ctx.settings
    ctx.settings = replace(
        settings,
        teams=replace(settings.teams, red_per_team=red, blue_per_team=blue, verifier_per_team=verifier),
        rounds=replace(settings.rounds, max_rounds=1, stable_rounds_required=1),
        roles={**settings.roles,
               Role.INDEPENDENT_VERIFIER: replace(
                   settings.roles[Role.INDEPENDENT_VERIFIER], workers=role_workers),
               Role.ADJUDICATION_JUDGE: replace(
                   settings.roles[Role.ADJUDICATION_JUDGE], enabled=True, when="all",
                   workers=role_workers, judges_per_claim=judges)},
        retry=replace(settings.retry, max_attempts=1),
    )
    (tmp_path / "accepted").mkdir()
    case = accepted_fixture(tmp_path / "accepted")
    ctx.run_root, ctx.run_id = case.root, case.root.name
    ctx.core = RetrievalCore(case.root.parent, case.root.name)
    ctx.receipts_root = case.root / "data" / "cardinality-cells"
    ctx.budget = JobBudget.for_run(case.root, ctx.settings.budgets)
    ctx.semaphore = ReviewTeamSemaphore.for_run(case.root, 1)
    ctx.index_names = tuple(sorted(ctx.core.indexes))
    entity, lead = case.ids["affected"], case.ids["copy"]
    work = teams.PackageWork(case.package["package_id"], Lane.LEAD, "a" * 64, case.package,
                             (1, case.package["package_id"]), "b" * 64, (entity, lead), None)
    ctx._views[work.package_id] = PackageView(
        {"leads": [{"ref": lead}]}, {"K1": entity, "L1": lead}, {}, frozenset(), (lead,),
        frozenset((entity, lead)))
    ctx.covers = {"generalist": ()}
    calls, executors, contexts = [], [], []
    phase_context = ContextVar("cardinality_phase_context", default=None)
    expected_context = object()

    executor_type = teams.ThreadPoolExecutor

    class ObservedExecutor(executor_type):
        def __init__(self, max_workers, thread_name_prefix):
            executors.append((thread_name_prefix, max_workers))
            super().__init__(max_workers=max_workers, thread_name_prefix=thread_name_prefix)

    monkeypatch.setattr(teams, "ThreadPoolExecutor", ObservedExecutor)

    def infer(request, **kwargs):
        calls.append(request)
        contexts.append((request.role, phase_context.get()))
        if request.role == Role.RED_TEAM_ANALYST.value:
            return ScriptedInfer._final({
                "claims": [{"id": "p1", "leads": ["L1"], "affected": ["K1"],
                            "security_predicate": "sql_injection",
                            "statement": "Untrusted input reaches a query.",
                            "support": {"affected_construct": ["K1"]}}],
                "no_claim": [], "blocked": [],
            })
        if request.role == Role.BLUE_TEAM_REFUTER.value:
            return ScriptedInfer._final({"stance": "unresolved", "why": "More evidence is needed."})
        if request.role == Role.INDEPENDENT_VERIFIER.value:
            return ScriptedInfer._final({
                "disposition": "insufficient_evidence", "per_predicate": {}, "why": "More evidence is needed."})
        assert request.role == Role.ADJUDICATION_JUDGE.value
        sides = request.task_input["input"]["sides"]
        side = next(letter for letter, value in sides.items() if value["stance"] == "supports")
        return ScriptedInfer._final({"verdict": side, "per_predicate": {},
                                    "reason": "The cited construct supports this side."})

    ctx.infer = infer
    token = phase_context.set(expected_context)
    try:
        result = teams.run_team(ctx, work, launch=True)
    finally:
        phase_context.reset(token)
    assert contexts and all(value is expected_context for _, value in contexts)
    assert len(result.claims) == 1, (result.triage, result.gaps)
    assert all(cell.status is CellStatus.SUCCEEDED for cell in result.cells)
    assert Counter(request.role for request in calls) == {
        Role.RED_TEAM_ANALYST.value: min(red, 3),
        **({Role.BLUE_TEAM_REFUTER.value: 2} if blue else {}),
        Role.INDEPENDENT_VERIFIER.value: 1,
        Role.ADJUDICATION_JUDGE.value: judges,
    }
    assert {request.task_input["task"] for request in calls
            if request.role == Role.BLUE_TEAM_REFUTER.value} == (
                {"blue_control", "blue_reachability"} if blue else set())
    assert executors[:3] == list(zip(("lead-red", "lead-review", "lead-judge"), pools, strict=True))
    assert all(request.model == ctx.profile(Role(request.role)).model for request in calls)
