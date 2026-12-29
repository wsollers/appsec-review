"""Unit regressions for package-level JobBudget fast-drain and zero-FAULT_CONTEXT denials."""
from __future__ import annotations

from dataclasses import asdict, replace
from pathlib import Path
import shutil
from types import SimpleNamespace
import time
from types import MappingProxyType

import pytest

from appsec_review.config.inference_review import ResultCacheSettings
from appsec_review.inference import ModelResult
from appsec_review.jobs.job_inference_security_review import stages, teams
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.observability.events import PipelineLog
from appsec_review.retrieval import RetrievalCore
from appsec_review.review.budget import JobBudget
from appsec_review.review.ledger import gap_json, project
from appsec_review.review.models import CellStatus, ClaimState, GapClass, Lane, Role
from appsec_review.review.result_cache import InMemoryResultCache
from appsec_review.review.scoring import UNAVAILABLE_CATALOG
from appsec_review.review.teams import ReviewTeamSemaphore
from tests.downstream_contract_fixture import fixture as accepted_fixture
from tests.fixtures.inference_review.fake_infer import ScriptedInfer
from tests.unit.job_inference_security_review.test_t173_evidence_and_budgets import (
    evidence_core, review_context,  # noqa: F401
)

ROOT = Path(__file__).resolve().parents[3]


def _cell_record_json(record) -> dict:
    body = {"schema": "appsec-review/cell-record/1", **asdict(record)}
    body["lane"] = record.lane.value
    body["role"] = record.role.value
    body["status"] = record.status.value
    body["gap_ids"] = list(record.gap_ids)
    if body.get("side_map") is None:
        body.pop("side_map", None)
    return body


def _make_lead_works(base_package: dict, entity: str, lead: str, count: int) -> list[teams.PackageWork]:
    pkg_entities = tuple(sorted({
        *(base_package.get("retrieval", {}).get("entity_ids", ())),
        *(item["entity_id"] for item in base_package.get("evidence", ()) if "entity_id" in item),
        entity,
        lead,
    }))
    works: list[teams.PackageWork] = []
    for idx in range(count):
        pkg_id = f"finding_lead-{idx:064x}"
        doc = {
            **base_package,
            "kind": "finding_lead",
            "lane": "lead",
            "package_id": pkg_id,
            "lead_menu": [dict(item) for item in base_package["lead_menu"]],
        }
        works.append(
            teams.PackageWork(
                package_id=pkg_id,
                lane=Lane.LEAD,
                sha256=f"{idx + 1:064x}",
                document=doc,
                rank=(1, pkg_id),
                basis=f"{idx + 1000:064x}",
                entities=pkg_entities,
                unit_key=None,
            )
        )
    return works


def _make_hunt_works(base_package: dict, entity: str, count: int) -> list[teams.PackageWork]:
    works: list[teams.PackageWork] = []
    for idx in range(count):
        pkg_id = f"hunt-{idx:064x}"
        unit_key = f"unit:component:{idx:04d}"
        doc = {
            **base_package,
            "kind": "hunt",
            "lane": "hunt",
            "package_id": pkg_id,
            "lead_menu": [],
            "scope": {**dict(base_package.get("scope") or {}), "component_id": f"component:{idx + 1}"},
        }
        works.append(
            teams.PackageWork(
                package_id=pkg_id,
                lane=Lane.HUNT,
                sha256=f"{idx + 1:064x}",
                document=doc,
                rank=(idx, pkg_id),
                basis=f"{idx + 2000:064x}",
                entities=(entity,),
                unit_key=unit_key,
            )
        )
    return works


@pytest.fixture(scope="module")
def _accepted_template(tmp_path_factory: pytest.TempPathFactory):
    template_dir = tmp_path_factory.mktemp("fast-drain-accepted")
    built = accepted_fixture(template_dir)
    return SimpleNamespace(
        runs_dir=built.root.parent,
        run_name=built.root.name,
        package=built.package,
        ids=dict(built.ids),
    )


def _setup_case_ctx(
    tmp_path: Path,
    base_ctx,
    template,
    *,
    budgets,
    teams_cfg=None,
    roles=None,
    models=None,
    result_cache=None,
    clock=None,
):
    runs_copy = tmp_path / "runs"
    shutil.copytree(template.runs_dir / template.run_name, runs_copy / template.run_name, symlinks=True)
    case = SimpleNamespace(root=runs_copy / template.run_name, package=template.package, ids=template.ids)
    core = RetrievalCore(runs_copy, template.run_name)
    settings = replace(
        base_ctx.settings,
        budgets=budgets,
        models=models or base_ctx.settings.models,
        teams=teams_cfg or replace(base_ctx.settings.teams, review_teams=2, red_per_team=3, blue_per_team=0, verifier_per_team=1),
        roles=roles or MappingProxyType({
            **base_ctx.settings.roles,
            Role.ADJUDICATION_JUDGE: replace(base_ctx.settings.roles[Role.ADJUDICATION_JUDGE], enabled=False),
        }),
        rounds=replace(base_ctx.settings.rounds, max_rounds=1, stable_rounds_required=1),
        retry=replace(base_ctx.settings.retry, max_attempts=1),
        result_cache=ResultCacheSettings(enabled=result_cache is not None),
    )
    receipts_root = case.root / "data" / "jobs" / "job_inference_security_review" / "cells"
    budget = JobBudget.for_run(
        case.root,
        settings.budgets,
        new_timing_mode="active_v2",
        clock=clock or time.time,
    )
    ctx = teams.ReviewContext(
        run_root=case.root,
        run_id=case.root.name,
        repository_root=ROOT,
        settings=settings,
        core=core,
        infer=lambda *a, **kw: pytest.fail("exhausted budget must not invoke model infer"),
        receipts_root=receipts_root,
        budget=budget,
        semaphore=ReviewTeamSemaphore.for_run(case.root, settings.teams.review_teams),
        vocabulary=base_ctx.vocabulary,
        crosswalk=base_ctx.crosswalk,
        covers=base_ctx.covers or {"generalist": ()},
        role_tools=base_ctx.role_tools,
        schemas=SchemaSet(ROOT / SCHEMA_DIRECTORY),
        accepted_cwe_ids=frozenset({"CWE-120", "CWE-787", "CWE-89"}),
        rule_predicates={},
        source_languages={},
        build_unit_languages={},
        index_names=tuple(sorted(core.indexes)),
        available_sources=(),
        attempt_id="attempt_0001",
        result_cache=result_cache,
    )
    return case, ctx


def _view_labels(ctx: teams.ReviewContext, package_id: str) -> tuple[str, str]:
    view = ctx._views[package_id]
    l_label = next(label for label in sorted(view.labels) if label.startswith("L"))
    k_label = next(
        (label for label, eid in sorted(view.labels.items()) if not label.startswith("L") and not eid.startswith("asr:tool_observation:")),
        next(label for label in sorted(view.labels) if not label.startswith("L")),
    )
    return k_label, l_label


@pytest.mark.parametrize(
    "exhaustion_mode,expected_ceiling",
    [
        ("output_tokens_below_turn_cap", "max_output_tokens"),
        ("zero_remaining_turns", "max_model_turns"),
        ("deadline_expired", "timeout_seconds"),
    ],
)
def test_exhausted_budget_fast_drains_50_packages_without_sqlite_or_fault_context(
    tmp_path: Path,
    review_context,
    _accepted_template,
    monkeypatch: pytest.MonkeyPatch,
    exhaustion_mode: str,
    expected_ceiling: str,
) -> None:
    now = [1_000.0]
    red_profile = review_context.profile(Role.RED_TEAM_ANALYST)
    if exhaustion_mode == "output_tokens_below_turn_cap":
        budgets = replace(
            review_context.settings.budgets,
            budget_team_packages="all",
            max_model_turns=500,
            max_output_tokens=red_profile.max_output_tokens + 1_000,
        )
    elif exhaustion_mode == "zero_remaining_turns":
        budgets = replace(
            review_context.settings.budgets,
            budget_team_packages="all",
            max_model_turns=1,
        )
    else:
        budgets = replace(
            review_context.settings.budgets,
            budget_team_packages="all",
            timeout_seconds=60,
        )

    case, ctx = _setup_case_ctx(
        tmp_path / exhaustion_mode,
        review_context,
        _accepted_template,
        budgets=budgets,
        clock=(lambda: now[0]) if exhaustion_mode == "deadline_expired" else time.time,
    )
    if exhaustion_mode == "output_tokens_below_turn_cap":
        # Leave remaining_output_tokens = 500 < red_profile.max_output_tokens (exact 2026-12-15-0001 bottleneck).
        ctx.budget.charge(
            model_turns=1,
            input_tokens=100,
            output_tokens=red_profile.max_output_tokens + 500,
        )
        assert ctx.budget.usage_exhausted() is None
        assert not ctx.budget.can_afford_turn(
            max_input_tokens=red_profile.max_input_tokens,
            max_output_tokens=red_profile.max_output_tokens,
        )
        assert (
            ctx.budget.exhaustion_reason_for(
                input_tokens=red_profile.max_input_tokens,
                output_tokens=red_profile.max_output_tokens,
            )
            == "max_output_tokens"
        )
    elif exhaustion_mode == "zero_remaining_turns":
        ctx.budget.charge(model_turns=1, input_tokens=10, output_tokens=10)
    else:
        ctx.budget.resume_execution("prior-owner")
        now[0] += 61.0
        ctx.budget.pause_execution("prior-owner", cessation_evidence="prior#sha256=" + "a" * 64)

    works = _make_lead_works(case.package, case.ids["affected"], case.ids["copy"], 50)
    baseline_events = len(list(PipelineLog(ctx.run_root).iterate()))

    red_cells_calls: list[str] = []
    sqlite_calls: list[str] = []
    monkeypatch.setattr(teams, "_red_cells", lambda *a, **kw: red_cells_calls.append("red_cells") or [])
    monkeypatch.setattr(teams, "build_view", lambda *a, **kw: sqlite_calls.append("build_view"))
    monkeypatch.setattr(ctx.core, "find", lambda *a, **kw: sqlite_calls.append("find"))
    monkeypatch.setattr(ctx.core, "read_excerpt", lambda *a, **kw: sqlite_calls.append("read_excerpt"))
    monkeypatch.setattr(ctx.core, "dataset_inventory", lambda *a, **kw: sqlite_calls.append("dataset_inventory"))

    ledger_path = tmp_path / exhaustion_mode / "lead.jsonl"
    signal_dir = tmp_path / exhaustion_mode / "signals"
    hunt_ledger = tmp_path / exhaustion_mode / "empty-hunt.jsonl"
    hunt_doc = teams.run_lane(
        ctx, Lane.HUNT, [], other_lane_count=len(works), ledger_path=hunt_ledger,
        stream="hunt_review.teams", signal_dir=signal_dir,
    )

    t0 = time.perf_counter()
    lead_doc = teams.run_lane(
        ctx, Lane.LEAD, works, other_lane_count=0, ledger_path=ledger_path,
        stream="lead_review.teams", signal_dir=signal_dir,
    )
    elapsed = time.perf_counter() - t0

    assert elapsed < 0.5, f"draining 50 exhausted packages took {elapsed:.3f}s (>= 0.5s)"
    assert red_cells_calls == []
    assert sqlite_calls == []

    new_events = list(PipelineLog(ctx.run_root).iterate())[baseline_events:]
    assert [e for e in new_events if e["event_type"] == "FAULT_CONTEXT"] == []
    assert [e for e in new_events if e["event_type"].startswith("RETRIEVAL_")] == []

    assert len(lead_doc["packages"]) == 50
    assert lead_doc["launched"] == []
    assert lead_doc["counts"]["cells_not_launched"] == 50 * 3
    assert lead_doc["counts"]["cells_run"] == 0

    accounting, projection, _ = stages.audit(
        [lead_doc, hunt_doc], [ledger_path, hunt_ledger], incomplete_gap_ratio=0.25,
    )
    assert accounting.exact is True
    assert accounting.violations == ()
    assert accounting.lane(Lane.LEAD).gapped_packages == 50
    assert accounting.lane(Lane.LEAD).cells_by_status[CellStatus.NOT_LAUNCHED] == 150

    expected_reason = f"cell_budget_exceeded:job budget exhausted ({expected_ceiling})"
    schemas = ctx.schemas
    pkg_gaps = [g for g in projection.gaps if g.subject_id in lead_doc["packages"] and g.gap_class is GapClass.BUDGET_GAP]
    assert len(pkg_gaps) == 50
    for gap in projection.gaps:
        schemas.validate("gap", gap_json(gap))
    assert all(g.reason == expected_reason for g in pkg_gaps)

    for cell_records in projection.cells.values():
        assert len(cell_records) == 1
        rec = cell_records[0]
        assert rec.status is CellStatus.NOT_LAUNCHED
        schemas.validate("cell-record", _cell_record_json(rec))


def test_fast_drain_hunt_lane_with_blue_result_cache_enabled_makes_zero_sqlite_queries(
    tmp_path: Path,
    review_context,
    _accepted_template,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hunter_profile = review_context.profile(Role.HYPOTHESIS_HUNTER)
    budgets = replace(
        review_context.settings.budgets,
        budget_team_packages="all",
        max_output_tokens=hunter_profile.max_output_tokens + 200,
    )
    case, ctx = _setup_case_ctx(
        tmp_path,
        review_context,
        _accepted_template,
        budgets=budgets,
        result_cache=InMemoryResultCache(),
    )
    ctx.budget.charge(model_turns=1, input_tokens=50, output_tokens=300)
    works = _make_hunt_works(case.package, case.ids["affected"], 50)

    sqlite_calls: list[str] = []
    monkeypatch.setattr(teams, "_red_cells", lambda *a, **kw: sqlite_calls.append("red_cells"))
    monkeypatch.setattr(ctx.core, "find", lambda *a, **kw: sqlite_calls.append("find"))
    monkeypatch.setattr(ctx.core, "read_excerpt", lambda *a, **kw: sqlite_calls.append("read_excerpt"))
    monkeypatch.setattr(ctx.core, "dataset_inventory", lambda *a, **kw: sqlite_calls.append("dataset_inventory"))

    signal_dir = tmp_path / "signals"
    lead_ledger = tmp_path / "lead.jsonl"
    hunt_ledger = tmp_path / "hunt.jsonl"
    lead_doc = teams.run_lane(
        ctx, Lane.LEAD, [], other_lane_count=len(works), ledger_path=lead_ledger,
        stream="lead_review.teams", signal_dir=signal_dir,
    )
    t0 = time.perf_counter()
    hunt_doc = teams.run_lane(
        ctx, Lane.HUNT, works, other_lane_count=0, ledger_path=hunt_ledger,
        stream="hunt_review.teams", signal_dir=signal_dir,
    )
    elapsed = time.perf_counter() - t0

    assert elapsed < 0.5, f"draining 50 hunt packages took {elapsed:.3f}s (>= 0.5s)"
    assert sqlite_calls == []
    assert len(hunt_doc["packages"]) == 50
    assert len(hunt_doc["coverage"]) == 150
    assert {(row["status"], row["reason"]) for row in hunt_doc["coverage"]} == {
        ("not_launched", "cell_budget_exceeded:job budget exhausted (max_output_tokens)")}
    assert len(hunt_doc["hunter_assignments"]) == 150
    accounting, projection, _ = stages.audit(
        [lead_doc, hunt_doc], [lead_ledger, hunt_ledger], incomplete_gap_ratio=0.25,
    )
    assert accounting.exact is True
    assert all(
        any(g.gap_class is GapClass.BUDGET_GAP and g.reason == "cell_budget_exceeded:job budget exhausted (max_output_tokens)"
            for g in projection.gaps if g.subject_id == w.package_id)
        for w in works
    )


def test_partial_budget_preserves_package_1_findings_and_fast_drains_packages_2_to_10(
    tmp_path: Path,
    review_context,
    _accepted_template,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    red_profile = review_context.profile(Role.RED_TEAM_ANALYST)
    ver_profile = review_context.profile(Role.INDEPENDENT_VERIFIER)
    # Package 1 runs 1 Red turn (500 out tokens) + 1 Verifier turn (700 out tokens) = 1200 out tokens.
    # Leaving remaining_output_tokens < red_profile.max_output_tokens, so packages 2..10 fast-drain!
    total_cap = red_profile.max_output_tokens + 1_000
    budgets = replace(
        review_context.settings.budgets,
        budget_team_packages="all",
        max_model_turns=100,
        max_output_tokens=total_cap,
    )
    distinct_verifier = replace(ver_profile, provider="anthropic", model="claude-opus-4-6")
    roles = MappingProxyType({
        **review_context.settings.roles,
        Role.INDEPENDENT_VERIFIER: replace(review_context.settings.roles[Role.INDEPENDENT_VERIFIER], model_profile="verifier"),
        Role.ADJUDICATION_JUDGE: replace(review_context.settings.roles[Role.ADJUDICATION_JUDGE], enabled=False),
    })
    models = MappingProxyType({**review_context.settings.models, "verifier": distinct_verifier})
    case, ctx = _setup_case_ctx(
        tmp_path,
        review_context,
        _accepted_template,
        budgets=budgets,
        models=models,
        teams_cfg=replace(review_context.settings.teams, review_teams=1, red_per_team=1, blue_per_team=0, verifier_per_team=1),
        roles=roles,
    )

    entity, lead = case.ids["affected"], case.ids["copy"]
    works = _make_lead_works(case.package, entity, lead, 10)

    def scripted_infer(request, **kwargs):
        k_label, l_label = _view_labels(ctx, works[0].package_id)
        if request.role == Role.RED_TEAM_ANALYST.value:
            return ModelResult(
                {
                    "schema": request.schema,
                    "action": "final",
                    "result": {
                        "claims": [{
                            "id": "p1",
                            "leads": [l_label],
                            "affected": [k_label],
                            "cwe": "CWE-120",
                            "security_predicate": "memory_corruption",
                            "statement": "Unbounded strcpy overflows out[8] stack buffer.",
                            "support": {
                                "affected_construct": [k_label],
                                "attacker_input_control": [k_label],
                                "source_to_sink_reachability": [k_label],
                                "missing_or_ineffective_guard": [k_label],
                            },
                        }],
                        "no_claim": [],
                        "blocked": [],
                    },
                },
                input_tokens=200,
                output_tokens=500,
            )
        assert request.role == Role.INDEPENDENT_VERIFIER.value
        return ModelResult(
            {
                "schema": request.schema,
                "action": "final",
                "result": {
                    "disposition": "confirmed",
                    "per_predicate": {
                        "affected_construct": {"stance": "supports", "cites": [k_label], "why": "parse() holds out[8]."},
                        "attacker_input_control": {"stance": "supports", "cites": [k_label], "why": "input parameter is untrusted."},
                        "source_to_sink_reachability": {"stance": "supports", "cites": [k_label], "why": "strcpy copies input directly."},
                        "missing_or_ineffective_guard": {"stance": "supports", "cites": [k_label], "why": "No bounds check before strcpy."},
                    },
                    "why": "Independent verification confirms buffer overflow.",
                },
            },
            input_tokens=200,
            output_tokens=700,
        )

    ctx.infer = scripted_infer
    real_red_cells = teams._red_cells
    red_cells_packages: list[str] = []

    def spy_red_cells(c, w, r):
        red_cells_packages.append(w.package_id)
        return real_red_cells(c, w, r)

    monkeypatch.setattr(teams, "_red_cells", spy_red_cells)

    signal_dir = tmp_path / "signals"
    lead_ledger = tmp_path / "lead.jsonl"
    hunt_ledger = tmp_path / "hunt.jsonl"
    lead_doc = teams.run_lane(
        ctx, Lane.LEAD, works, other_lane_count=0, ledger_path=lead_ledger,
        stream="lead_review.teams", signal_dir=signal_dir,
    )
    hunt_doc = teams.run_lane(
        ctx, Lane.HUNT, [], other_lane_count=len(works), ledger_path=hunt_ledger,
        stream="hunt_review.teams", signal_dir=signal_dir,
    )

    # Only package 1 ran _red_cells; packages 2..10 fast-drained with 0 _red_cells calls!
    assert red_cells_packages == [works[0].package_id]
    assert lead_doc["launched"] == [works[0].package_id]
    assert [e for e in PipelineLog(ctx.run_root).iterate() if e["event_type"] == "FAULT_CONTEXT"] == []

    # Merge, adjudicate, score, and publish findings ? package 1's claim/finding is preserved!
    pkg_entities = {w.package_id: w.entities for w in works}
    merged_doc = stages.merge_claims([lead_doc, hunt_doc], [lead_ledger, hunt_ledger], pkg_entities, [])
    assert len(merged_doc["claims"]) == 1

    adj_ledger = tmp_path / "adj.jsonl"
    lane_proj = project(stages.merge_verified([lead_ledger, hunt_ledger]).events)
    adj_doc = stages.apply_policy(merged_doc, lane_proj, adj_ledger, "adjudicate.apply_policy")
    assert len(adj_doc["adjudications"]) == 1
    assert adj_doc["adjudications"][0]["state"] in {ClaimState.CONFIRMED.value, ClaimState.SUPPORTED.value}

    score_ledger = tmp_path / "score.jsonl"
    adj_proj = project(stages.merge_verified([lead_ledger, hunt_ledger, adj_ledger]).events)
    score_doc = stages.score_claims(
        adj_doc["adjudications"], adj_proj, {}, tmp_path / "scores", score_ledger,
        "scoring.score_claims", ctx.schemas, cwe_catalog=UNAVAILABLE_CATALOG,
    )
    full_proj = project(stages.merge_verified([lead_ledger, hunt_ledger, adj_ledger, score_ledger]).events)
    findings = stages.finding_packages(
        full_proj, adj_doc["adjudications"], merged_doc, score_doc["scores"],
        manifest_sha256=ctx.core.manifest_sha256, out_dir=tmp_path / "findings", schemas=ctx.schemas,
    )
    assert len(findings) == 1
    assert findings[0]["proposal_packages"] == [works[0].package_id]

    accounting, final_proj, _ = stages.audit(
        [lead_doc, hunt_doc], [lead_ledger, hunt_ledger, adj_ledger, score_ledger], incomplete_gap_ratio=0.25,
    )
    assert accounting.exact is True
    for drained_work in works[1:]:
        matching = [
            g for g in final_proj.gaps
            if g.subject_id == drained_work.package_id and g.gap_class is GapClass.BUDGET_GAP
        ]
        assert len(matching) == 1
        assert matching[0].reason == "cell_budget_exceeded:job budget exhausted (max_output_tokens)"


def test_cached_cells_resolve_from_cache_even_when_job_budget_is_exhausted(
    tmp_path: Path,
    review_context,
    _accepted_template,
) -> None:
    budgets = replace(
        review_context.settings.budgets,
        budget_team_packages="all",
        max_model_turns=4,
    )
    shared_memo = InMemoryResultCache()
    case, ctx = _setup_case_ctx(
        tmp_path,
        review_context,
        _accepted_template,
        budgets=budgets,
        teams_cfg=replace(review_context.settings.teams, review_teams=1, red_per_team=1, blue_per_team=1, verifier_per_team=1),
        result_cache=shared_memo,
    )
    entity, lead = case.ids["affected"], case.ids["copy"]
    work_1 = _make_lead_works(case.package, entity, lead, 1)[0]

    model_calls: list[str] = []

    def populate_infer(request, **kwargs):
        model_calls.append(request.role)
        k_label, l_label = _view_labels(ctx, work_1.package_id)
        if request.role == Role.RED_TEAM_ANALYST.value:
            return ScriptedInfer._final({
                "claims": [{
                    "id": "p1",
                    "leads": [l_label],
                    "affected": [k_label],
                    "cwe": "CWE-120",
                    "security_predicate": "memory_corruption",
                    "statement": "Buffer overflow in parse.",
                    "support": {"affected_construct": [k_label]},
                }],
                "no_claim": [],
                "blocked": [],
            })
        if request.role == Role.BLUE_TEAM_REFUTER.value:
            return ScriptedInfer._final({"stance": "unresolved", "why": "No guard found in scope."})
        return ScriptedInfer._final({"disposition": "insufficient_evidence", "per_predicate": {}, "why": "Needs caller."})

    ctx.infer = populate_infer
    first_team = teams.run_team(ctx, work_1, launch=True)
    assert len(first_team.claims) == 1
    assert len(model_calls) == 4  # 1 red + 2 blue + 1 verifier -> exhausts max_model_turns == 4!
    assert ctx.budget.exhaustion_reason_for(input_tokens=100, output_tokens=100) == "max_model_turns"

    # Fresh ReviewContext on the same receipts_root + cell_cache with 0 remaining turns still resolves cached cells!
    resumed_ctx = replace(
        ctx,
        attempt_id="attempt_0002",
        infer=lambda *a, **kw: pytest.fail("cached cells must not dispatch new model calls"),
        _attempted_package_ids=set(),
        _had_prior_receipts=None,
    )
    resumed_ctx.cell_cache = shared_memo
    second_team = teams.run_team(resumed_ctx, work_1, launch=True)
    assert second_team.claims == first_team.claims
    assert second_team.counts["cells_reused"] == 4
    assert all(rec.status is CellStatus.SUCCEEDED for rec in second_team.cells)

    # Also verify Round-2 Blue Memo (result_cache) hits resolve when budget hits 0 turns right after Red!
    round2_budgets = replace(review_context.settings.budgets, budget_team_packages="all", max_model_turns=5)
    _, memo_ctx = _setup_case_ctx(
        tmp_path / "memo-hit",
        review_context,
        _accepted_template,
        budgets=round2_budgets,
        teams_cfg=replace(review_context.settings.teams, review_teams=1, red_per_team=1, blue_per_team=1, verifier_per_team=1),
        result_cache=InMemoryResultCache(),
    )
    memo_ctx.settings = replace(
        memo_ctx.settings,
        rounds=replace(memo_ctx.settings.rounds, max_rounds=2, stable_rounds_required=2),
    )

    def memo_infer(request, **kwargs):
        k_label, l_label = _view_labels(memo_ctx, work_1.package_id)
        if request.role == Role.RED_TEAM_ANALYST.value:
            return ScriptedInfer._final({
                "claims": [{
                    "id": "p1",
                    "leads": [l_label],
                    "affected": [k_label],
                    "cwe": "CWE-120",
                    "security_predicate": "memory_corruption",
                    "statement": "Buffer overflow in parse.",
                    "support": {"affected_construct": [k_label]},
                }],
                "no_claim": [],
                "blocked": [],
            })
        if request.role == Role.BLUE_TEAM_REFUTER.value:
            return ScriptedInfer._final({"stance": "unresolved", "why": "No guard found in scope."})
        return ScriptedInfer._final({"disposition": "insufficient_evidence", "per_predicate": {}, "why": "Needs caller."})

    memo_ctx.infer = memo_infer
    # Round 0 uses 4 turns (1 red + 2 blue + 1 verifier); Round 1 uses 1 turn for Red (reaching 5 == max_model_turns),
    # then Round 1's 2 Blue cells hit InMemoryResultCache even though 0 turns remain in JobBudget!
    memo_team = teams.run_team(memo_ctx, work_1, launch=True)
    assert memo_ctx.budget.snapshot().model_turns == 5
    assert memo_team.counts["cells_memo_reused"] == 2


def test_mid_cell_turn2_budget_denial_emits_zero_fault_context_and_names_exact_ceiling(
    tmp_path: Path,
    review_context,
    _accepted_template,
) -> None:
    default_profile = replace(review_context.settings.models["default"], max_turns=3, max_queries=3)
    models = MappingProxyType({**review_context.settings.models, "default": default_profile})
    budgets = replace(
        review_context.settings.budgets,
        budget_team_packages="all",
        max_model_turns=10,
        max_output_tokens=default_profile.max_output_tokens + 500,
    )
    case, ctx = _setup_case_ctx(
        tmp_path,
        review_context,
        _accepted_template,
        budgets=budgets,
        models=models,
        teams_cfg=replace(review_context.settings.teams, review_teams=1, red_per_team=1, blue_per_team=0, verifier_per_team=1),
    )
    entity, lead = case.ids["affected"], case.ids["copy"]
    work = _make_lead_works(case.package, entity, lead, 1)[0]

    turns_seen: list[int] = []

    def retrieve_then_exhaust(request, **kwargs):
        turns_seen.append(len(request.transcript) + 1)
        k_label, _ = _view_labels(ctx, work.package_id)
        # Turn 1 consumes 600 output tokens, leaving remaining_output_tokens < max_output_tokens for Turn 2!
        return ModelResult(
            {
                "schema": request.schema,
                "action": "retrieve",
                "requests": [{"tool": "expand", "parameters": {"label": k_label}}],
            },
            input_tokens=100,
            output_tokens=600,
        )

    ctx.infer = retrieve_then_exhaust
    team_res = teams.run_team(ctx, work, launch=True)
    assert turns_seen == [1]
    assert len(team_res.cells) == 1
    assert team_res.cells[0].status is CellStatus.TIMED_OUT
    assert [g.reason for g in team_res.gaps if g.gap_class is GapClass.BUDGET_GAP] == [
        "cell_budget_exceeded:job budget exhausted (max_output_tokens)"
    ]
    assert ctx.budget.snapshot().active_owners == ()
    assert [e for e in PipelineLog(ctx.run_root).iterate() if e["event_type"] == "FAULT_CONTEXT"] == []
