"""Review-team handler: lane allocation, triage, isolation, duplicate proposals, and failure gaps."""
from __future__ import annotations

from dataclasses import asdict, replace
import errno
import json
import os
from pathlib import Path
import shutil
import threading
import time
from types import MappingProxyType, SimpleNamespace

from jsonschema import Draft202012Validator
import pytest
from referencing import Registry, Resource

from appsec_review.config import load_config
from appsec_review.inference import ModelResult, recording
from appsec_review.inference.errors import ProviderError, process_limit_error
from appsec_review.jobs.job_inference_security_review import teams as team_handler
from appsec_review.jobs.job_inference_security_review.job import (
    TARGET_GUIDANCE, _excluded, lead_package_rank, package_works, review_context,
)
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.jobs.job_inference_security_review.teams import (
    lane_allocation, run_lane, run_team, team_semaphore_for_run,
)
from appsec_review.retrieval.core import RetrievalGap
from appsec_review.review import provider_outage
from appsec_review.review.accounting import exact_accounting
from appsec_review.review.adjudication import adjudicate
from appsec_review.review.budget import JobBudget
from appsec_review.review.ledger import merge_shards, project
from appsec_review.review.models import CellStatus, ClaimState, GapClass, Lane, Role
from appsec_review.review.provider_outage import ProviderOutageError
from appsec_review.review.request_store import StoredRequests
from appsec_review.review.scope import SourceFile
from appsec_review.review.verifier_facts import VerifierFacts
from appsec_review.review.verifier_models import DISAGREES, finding_words
from appsec_review.review.verifier_pair import VerifierPanel, verifier_summary
from tests.fixtures.inference_review.acceptance import JOB, ROOT, write_config
from tests.fixtures.inference_review.builder import build_accepted_index_set
from tests.fixtures.inference_review.fake_infer import NARRATIVES, ScriptedInfer
from tests.final_report_support import job_tables
from tests.guarded_step import Calls, run_step


def _full_protocol(settings):
    """The behaviour tests exercise the whole team protocol: three red lenses, two blue refuters, the judge,
    three rounds and twelve turns. The repository's defaults are right-sized by review protocol v3 (one red, no
    blue, judge off, one round, four turns; T-5033); the mechanics under test do not depend on that policy."""
    judge = replace(settings.roles[Role.ADJUDICATION_JUDGE], enabled=True)
    roles = MappingProxyType({**settings.roles, Role.ADJUDICATION_JUDGE: judge})
    models = MappingProxyType({**settings.models, "default": replace(settings.models["default"], max_turns=12)})
    return replace(settings, teams=replace(settings.teams, red_per_team=3, blue_per_team=2),
                   rounds=replace(settings.rounds, max_rounds=3), roles=roles, models=models,
                   lanes=replace(settings.lanes, hunt_max_units=50))

_CLOCK_BASE = (time.time(), time.monotonic())


def _mono_clock() -> float:
    return _CLOCK_BASE[0] + (time.monotonic() - _CLOCK_BASE[1])


SCHEMAS = ROOT / "docs" / "schemas" / "inference-security-review"


class Recording:
    """Wrap an infer double and keep every request it receives."""

    def __init__(self, inner) -> None:
        self.inner, self.requests = inner, []

    def __call__(self, request, *, timeout_seconds: int) -> ModelResult:
        self.requests.append(request)
        return self.inner(request, timeout_seconds=timeout_seconds)

    def by_role(self, role: str) -> list:
        return [item for item in self.requests if item.role == role]


@pytest.fixture(scope="session")
def _prepared_template(tmp_path_factory):
    from appsec_review.guidance.coverage import crosswalk_tags
    from appsec_review.jobs.job_inference_security_review.job import (
        EVIDENCE_RULES, JOB_ID, _artifact, _membership, _taxonomy,
    )
    from appsec_review.retrieval import RetrievalCore
    from appsec_review.review import tool_rules
    from appsec_review.review.claims import normalize_cwe
    from appsec_review.review.identity import sha256_hex
    from appsec_review.review.lead_families import collect_leads
    from appsec_review.review.packages import (
        ASSEMBLY_RULE, PackageSettings, assemble_packages, publish_packages,
    )
    from appsec_review.review.references import load_cwe_reference
    from appsec_review.review.scope import accept_manifest
    from appsec_review.review.slicing.sources import AcceptedSliceSources
    from appsec_review.storage import atomic_json, bounded_file_lock

    basetemp = Path(tmp_path_factory.getbasetemp())
    session_root = basetemp.parent if basetemp.name.startswith("popen-gw") else basetemp
    base = session_root / "team-handler-template"
    ready_path = base / "ready.json"
    # Durability is tested in storage unit/integration suites; unit team handler tests check semantics.
    with pytest.MonkeyPatch.context() as mp:
        mp.delenv("APPSEC_REVIEW_CONFIG_OVERLAY", raising=False)
        mp.setattr(os, "fsync", lambda descriptor: None)
        with bounded_file_lock(session_root / "team-handler-template.lock", 60.0):
            if not ready_path.is_file():
                shutil.rmtree(base, ignore_errors=True)
                base.mkdir(parents=True, exist_ok=True)
                config = write_config(base, base / "runs", overrides={"backoff_seconds": [0], "lead_cluster_lines": 1},
                                      extra=job_tables("job_third_party_data_sync"))
                settings = _full_protocol(load_config(config).job(JOB).typed_settings)
                built = build_accepted_index_set(base, config=config, publish_v1_packages=False)
                scope = accept_manifest(built.run_root)
                evidence_map = scope.evidence_map()
                evidence_map_path = built.run_root / "data" / "jobs" / JOB_ID / "evidence-map.json"
                atomic_json(evidence_map_path, evidence_map)
                scope_out = {
                    "artifact": _artifact(built.run_root, evidence_map_path),
                    "source_languages": {item.identity: item.language for item in scope.source_files if item.language},
                    "build_unit_languages": {item.build_unit_id: list(item.languages) for item in scope.build_units},
                }
                core = RetrievalCore(built.runs_dir, built.run_id, manifest_sha256=scope.manifest_sha256)
                reference = load_cwe_reference(built.run_root)
                assembly = assemble_packages(
                    scope, PackageSettings.from_review_settings(settings),
                    collection=collect_leads(scope, filters=settings.lead_filters),
                    cwe_reference=reference,
                    slice_sources=AcceptedSliceSources(scope, core=core),
                    behavior_core=core,
                )
                manifest_path = publish_packages(
                    assembly, built.run_root / "data" / "jobs" / JOB_ID / "assembly", run_root=built.run_root,
                )
                excluded = _excluded(scope)
                positions = {row["unit_key"]: row["position"] for row in assembly.manifest["units"]}
                leads = [lead for package in assembly.packages for lead in package.document()["lead_menu"]]
                fallback = {normalize_cwe(cwe) for lead in leads for cwe in lead.get("rule_cwe", ())}
                _vocabulary, crosswalk = _taxonomy(ROOT)
                fallback |= {normalize_cwe(tag.split(":", 1)[1]) for tag in crosswalk_tags(crosswalk)
                             if tag.startswith("cwe:")}
                reference = reference.with_fallback(frozenset(item for item in fallback if item))
                cwe_ids = sorted(item for item in reference.accepted_ids if item)
                rule_predicates = {
                    lead["observation_id"]: [item.value for item in tool_rules.lead_predicates(lead)]
                    for lead in sorted(leads, key=lambda item: item["observation_id"])
                }
                units = [
                    {"unit_key": row["unit_key"], "position": row["position"], "hunted": row["hunted"],
                     "source_ids": row["source_ids"], "coverage_scope": row["coverage_scope"]}
                    for row in assembly.manifest["units"]
                ]
                lane_counts = {
                    item.value: sum(1 for package in assembly.packages if package.lane == item.value)
                    for item in Lane
                }
                docs = {}
                for lane in (Lane.LEAD, Lane.HUNT):
                    mine = [package for package in assembly.packages if package.lane == lane.value]
                    entities = {
                        package.package_id: tuple(sorted(set(package.resolved()["retrieval"]["entity_ids"]) - excluded))
                        for package in mine
                    }
                    membership = _membership(scope, {item for values in entities.values() for item in values})
                    records = []
                    for package in mine:
                        document = package.document()
                        rank = (
                            lead_package_rank(document)
                            if lane is Lane.LEAD else (int(positions[package.unit_key]), package.package_id)
                        )
                        sanitized = {
                            key: value for key, value in document.items()
                            if key not in {"package_id", "manifest_sha256", "input_fingerprint", "run_id"}
                        }
                        shards = sorted({label for identity in entities[package.package_id]
                                         for label in membership.get(identity, ())})
                        basis = sha256_hex({"package": sanitized, "shards": shards, "assembly": ASSEMBLY_RULE,
                                            **EVIDENCE_RULES})
                        records.append({
                            "package_id": package.package_id, "kind": package.kind, "lane": lane.value,
                            "sha256": package.sha256, "unit_key": package.unit_key, "rank": list(rank),
                            "basis": basis, "dependency_shards": shards,
                            "entities": list(entities[package.package_id]),
                            "path": (manifest_path.parent / "packages" / f"{package.package_id}.json")
                            .resolve().relative_to(built.run_root.resolve()).as_posix(),
                        })
                    docs[lane.value] = {
                        "schema": "appsec-review/inference-review-lane-packages/1", "lane": lane.value,
                        "package_manifest": _artifact(built.run_root, manifest_path),
                        "package_manifest_content_sha256": assembly.manifest["content_sha256"],
                        "lane_counts": lane_counts,
                        "packages": sorted(records, key=lambda item: (item["rank"], item["package_id"])),
                        "admission": assembly.manifest["admission"],
                        "accepted_cwe_ids": cwe_ids,
                        "cwe_reference": reference.record(),
                        "rule_predicates": rule_predicates,
                        "units": units,
                    }
                ready_path.write_text(
                    json.dumps({
                        "run_id": built.run_id,
                        "runs_dir": str(built.runs_dir),
                        "run_root": str(built.run_root),
                        "ids": dict(built.ids),
                        "upstream_handoffs": dict(built.upstream_handoffs),
                        "manifest_sha256": scope.manifest_sha256,
                        "scope_out": scope_out,
                        "docs": docs,
                    }),
                    encoding="utf-8",
                )
        ready = json.loads(ready_path.read_text(encoding="utf-8"))
        config = base / "appsec-review.toml"
        settings = _full_protocol(load_config(config).job(JOB).typed_settings)
        fixture = SimpleNamespace(
            run_id=ready["run_id"],
            runs_dir=Path(ready["runs_dir"]),
            run_root=Path(ready["run_root"]),
            ids=dict(ready["ids"]),
            upstream_handoffs=dict(ready.get("upstream_handoffs", {})),
        )
        docs = ready["docs"]
        manifest_sha256 = ready["manifest_sha256"]
        # Build one base ReviewContext on a throwaway copy so fixture.run_root has no initialized budget ledger.
        ctx_runs = tmp_path_factory.mktemp("ctx-template") / "runs"
        ctx_root = ctx_runs / fixture.run_id
        shutil.copytree(fixture.run_root, ctx_root)
        base_ctx = review_context(
            run_root=ctx_root, run_id=fixture.run_id, attempt_root=ctx_runs / "template-attempt",
            repository_root=ROOT, settings=settings, infer=ScriptedInfer({"ids": fixture.ids}),
            manifest_sha256=manifest_sha256, packages_doc=docs["lead"], scope_out=ready["scope_out"],
        )
        base_contexts = {"lead": base_ctx, "hunt": base_ctx}
    yield SimpleNamespace(
        fixture=fixture, settings=settings, docs=docs,
        manifest_sha256=manifest_sha256, base_contexts=base_contexts,
        bundles={}, symbols={}, path_symbols={}, views={}, resolves={}, names={}, locations={},
        cache_lock=threading.Lock(),
    )
    base_ctx.core.close()


@pytest.fixture()
def prepared(tmp_path: Path, monkeypatch, _prepared_template):
    from appsec_review.jobs.job_inference_security_review.job import JOB_ID, ReviewTeamSemaphore
    from appsec_review.retrieval import RetrievalCore
    from appsec_review.review.result_cache import cache_from_settings

    monkeypatch.delenv("APPSEC_REVIEW_CONFIG_OVERLAY", raising=False)
    monkeypatch.setattr(os, "fsync", lambda descriptor: None)
    runs_dir = tmp_path / "review" / "runs"
    run_root = runs_dir / _prepared_template.fixture.run_id
    shutil.copytree(_prepared_template.fixture.run_root, run_root)
    config_path = write_config(
        tmp_path / "review",
        runs_dir,
        overrides={"backoff_seconds": [0], "lead_cluster_lines": 1},
        extra=job_tables("job_third_party_data_sync"),
    )
    fixture = SimpleNamespace(
        run_id=_prepared_template.fixture.run_id,
        runs_dir=runs_dir,
        run_root=run_root,
        ids=dict(_prepared_template.fixture.ids),
        upstream_handoffs=dict(_prepared_template.fixture.upstream_handoffs),
        config=config_path,
    )
    settings = _prepared_template.settings

    def documents(lane: str) -> dict:
        return json.loads(json.dumps(_prepared_template.docs[lane]))

    def context(infer, *, lane: str = "lead", attempt: str = "a", **changes):
        changes.setdefault("rounds", replace(settings.rounds, max_rounds=1, stable_rounds_required=1))
        resolved = replace(settings, **changes) if changes else settings
        core = RetrievalCore(fixture.runs_dir, fixture.run_id,
                             manifest_sha256=_prepared_template.manifest_sha256)
        same_packages = resolved.packages == settings.packages
        return replace(
            _prepared_template.base_contexts[lane],
            run_root=fixture.run_root,
            settings=resolved,
            core=core,
            infer=infer,
            attempt_id=Path(tmp_path / "attempts" / attempt).name,
            result_cache=cache_from_settings(resolved.result_cache, fixture.run_id),
            receipts_root=fixture.run_root / "data" / "jobs" / JOB_ID / "cells",
            budget=JobBudget.for_run(fixture.run_root, resolved.budgets, clock=_mono_clock, new_timing_mode="active_v2"),
            semaphore=ReviewTeamSemaphore.for_run(fixture.run_root, resolved.teams.review_teams),
            max_page_size=resolved.packages.max_page_size,
            max_depth=resolved.packages.max_depth,
            _bundles=_prepared_template.bundles,
            _symbols=_prepared_template.symbols,
            _path_symbols=_prepared_template.path_symbols,
            _pinned=set(),
            _views=_prepared_template.views if same_packages else {},
            _released_gaps={},
            _entity_sets={},
            _resolves=_prepared_template.resolves,
            _names=_prepared_template.names,
            _locations=_prepared_template.locations,
            _lock=_prepared_template.cache_lock,
            _abort_event=threading.Event(),
            _attempted_package_ids=set(),
            _populations={},
            _population_lock=threading.Lock(),
            _outage_gates={},
            unanswered=set(),
        )

    def work(lane: str, lead_key: str):
        identity = fixture.ids[lead_key]
        return next(item for item in package_works(fixture.run_root, documents(lane))
                    if identity in [lead["observation_id"] for lead in item.document["lead_menu"]])

    return SimpleNamespace(fixture=fixture, settings=settings, context=context, work=work, documents=documents,
                           tmp=tmp_path, infer=ScriptedInfer({"ids": fixture.ids}))


# ------------------------------------------------------------------------------------------------ allocation


def test_lane_allocation_is_fair_share_work_conserving_and_timing_free() -> None:
    assert lane_allocation(9, 2, 0.9, 10) == {Lane.LEAD: 9, Lane.HUNT: 1}
    assert lane_allocation(9, 2, 0.5, 10) == {Lane.LEAD: 8, Lane.HUNT: 2}      # hunt releases 3 of its 5
    assert lane_allocation(3, 2, 0.5, 10) == {Lane.LEAD: 3, Lane.HUNT: 2}
    assert lane_allocation(0, 5, 0.5, 4) == {Lane.LEAD: 0, Lane.HUNT: 4}
    assert lane_allocation(4, 4, 0.5, 0) == {Lane.LEAD: 0, Lane.HUNT: 0}
    assert lane_allocation(485, 114, 0.5, 200) == {Lane.LEAD: 100, Lane.HUNT: 100}


@pytest.mark.parametrize("lead_count,hunt_count", [(485, 114), (114, 485), (201, 201), (0, 599), (599, 0), (0, 0)])
@pytest.mark.parametrize("share", [0.0, 0.5, 1.0])
def test_all_packages_allocation_has_no_lane_quota(lead_count, hunt_count, share) -> None:
    assert lane_allocation(lead_count, hunt_count, share, "all") == {
        Lane.LEAD: lead_count, Lane.HUNT: hunt_count}


@pytest.mark.parametrize("profile,expected", [
    ("prod", {Lane.LEAD: 485, Lane.HUNT: 114}),
    ("copilot-prod", {Lane.LEAD: 485, Lane.HUNT: 114}),
    ("dev", {Lane.LEAD: 100, Lane.HUNT: 100}),
    ("copilot-dev", {Lane.LEAD: 485, Lane.HUNT: 114}),
    ("copilot-dev-astra-6.2", {Lane.LEAD: 485, Lane.HUNT: 114}),
    ("copilot-dev-gemini", {Lane.LEAD: 485, Lane.HUNT: 114}),
    ("copilot-dev-opus-5.5", {Lane.LEAD: 485, Lane.HUNT: 114}),
])
@pytest.mark.parametrize("lane_order", [(Lane.LEAD, Lane.HUNT), (Lane.HUNT, Lane.LEAD)])
def test_lane_dispatch_and_shared_reservations_follow_profile(tmp_path, monkeypatch, profile, expected,
                                                             lane_order) -> None:
    settings = load_config(ROOT / "appsec-review.toml", profile=profile).job(JOB).typed_settings
    budget = JobBudget(tmp_path / "budget", settings.budgets, clock=_mono_clock)
    ctx = SimpleNamespace(settings=settings, budget=budget, run_root=tmp_path, attempt_id="attempt_0001",
                          semaphore=team_semaphore_for_run(tmp_path, settings.teams.review_teams),
                          _red_pool=None, _review_pool=None, _judge_pool=None, _outage_gates={}, unanswered=set(), infer=None, run_id="run")
    counts = {Lane.LEAD: 485, Lane.HUNT: 114}

    def reserve_team(ctx, work, *, launch, not_launched_reason):
        return team_handler.TeamResult(work.package_id, work.lane, work.unit_key,
                                       launched=launch and ctx.budget.reserve(work.lane))

    monkeypatch.setattr(team_handler, "run_team", reserve_team)
    for lane in lane_order:
        packages = [team_handler.PackageWork(
            package_id=f"{lane.value}-{index:04d}", lane=lane, sha256="a" * 64,
            document={}, rank=(index, str(index)), basis="fixture", entities=(), unit_key=None)
            for index in reversed(range(counts[lane]))]
        result = run_lane(ctx, lane, packages, other_lane_count=counts[Lane.HUNT if lane is Lane.LEAD else Lane.LEAD],
                          ledger_path=tmp_path / lane.value / "ledger.jsonl", stream=f"{lane.value}_review.teams",
                          signal_dir=tmp_path / "signals")
        assert result["allocation"] == {key.value: value for key, value in expected.items()}
        assert len(result["packages"]) == counts[lane]
        assert result["launched"] == [f"{lane.value}-{index:04d}" for index in range(expected[lane])]
        signal = json.loads((tmp_path / "signals" / f"{lane.value}.json").read_text())
        assert signal["queue_empty"] and signal["declared"] == counts[lane]
    assert budget.team_packages() == expected
    package_limit = settings.budgets.budget_team_packages
    assert budget.snapshot().exhausted == ("budget_team_packages"
                                           if package_limit != "all" and sum(expected.values()) == package_limit
                                           else None)


# ------------------------------------------------------------------------------------------------ triage


def test_hunt_triage_orders_by_direct_support_then_claim_id_and_admits_every_claim(prepared) -> None:
    def quick_verifier(request, *, timeout_seconds):
        if request.role == "blue_team_refuter":
            return ScriptedInfer._final({"stance": "unresolved", "why": NARRATIVES["blue-guard"]})
        if request.role == "independent_verifier":
            return ScriptedInfer._final({"disposition": "insufficient_evidence", "per_predicate": {},
                                          "why": NARRATIVES["verifier"]})
        return prepared.infer(request, timeout_seconds=timeout_seconds)

    no_judge = MappingProxyType({**prepared.settings.roles, Role.ADJUDICATION_JUDGE: replace(
        prepared.settings.roles[Role.ADJUDICATION_JUDGE], enabled=False)})
    no_cache = replace(prepared.settings.result_cache, enabled=False)
    no_audit = replace(prepared.settings.decision_audit, enabled=False)
    ctx = prepared.context(
        quick_verifier, lane="hunt", roles=no_judge, result_cache=no_cache,
        decision_audit=no_audit,
    )
    result = run_team(ctx, prepared.work("hunt", "sast_critical"), launch=True)
    decisions = [item for item in result.triage if item["decision"] != "rejected"]
    admitted = [item for item in decisions if item["decision"] == "admitted"]
    # More claims than hunt_max_claims_per_package: the number sizes a batch, it refuses nothing.
    assert decisions == admitted and len(admitted) == 3 > prepared.settings.lanes.hunt_max_claims_per_package
    assert admitted == sorted(admitted, key=lambda item: (-item["support"], item["claim_id"]))
    rejected = [item for item in result.triage if item["decision"] == "rejected"]
    assert rejected == [{"cell_id": rejected[0]["cell_id"], "claim_ref": "h3", "claim_id": None,
                         "decision": "rejected", "reason": "closed_vocabulary"}]
    gaps = {(gap.gap_class, gap.subject_id) for gap in result.gaps}
    assert not any(cls is GapClass.BUDGET_GAP for cls, _ in gaps)
    assert any(cls is GapClass.EVIDENCE_GAP and subject.startswith("hypothesis:") for cls, subject in gaps)
    # A rejected hypothesis gets no review cells and no relations; every claim is proposed.
    assert {claim.claim_id for claim in result.claims} == {item["claim_id"] for item in decisions}
    reviewed = {record.claim_id for record in result.cells if record.claim_id}
    assert reviewed == {item["claim_id"] for item in admitted}
    roles = sorted(record.role.value for record in result.cells)
    assert roles.count("blue_team_refuter") == 6 and roles.count("independent_verifier") == 3
    assert len({(record.persona, record.task) for record in result.cells if record.role is Role.HYPOTHESIS_HUNTER}) == 3


def test_lead_lane_has_no_gate_but_caps_claims_per_package(prepared) -> None:
    ctx = prepared.context(prepared.infer, lanes=replace(prepared.settings.lanes, lead_max_claims_per_package=1))
    result = run_team(ctx, prepared.work("lead", "sast_critical"), launch=True)
    assert [item["decision"] for item in result.triage] == ["admitted"]          # one claim from two lenses
    assert len(result.claims) == 1 and len(result.claims[0].origin_cell_ids) == 2


# ------------------------------------------------------------------------------------------------ isolation


def test_blue_cells_never_see_each_other_and_the_verifier_is_blind(prepared) -> None:
    recording = Recording(prepared.infer)
    result = run_team(prepared.context(recording), prepared.work("lead", "codeql_high"), launch=True)
    blues = recording.by_role("blue_team_refuter")
    assert {item.task_input["task"] for item in blues} == {"blue_control", "blue_reachability"}
    guard = NARRATIVES["blue-guard"]
    for request in blues:
        text = json.dumps(asdict(request), default=str)
        assert "for the scripted review" not in text                  # no red relation rationale
        assert not request.transcript or all(turn["from"] in {"worker", "application"} for turn in request.transcript)
        if request.task_input["task"] == "blue_control":
            assert guard not in text                                  # never the other blue's output
    verifiers = recording.by_role("independent_verifier")
    assert verifiers
    markers = [NARRATIVES["C3"], guard, "for the scripted review", "blue rationale"]
    for request in verifiers:
        text = json.dumps(asdict(request), default=str)
        assert "statement" not in request.task_input["input"]["claim"]
        assert not any(marker in text for marker in markers)

    recording = Recording(prepared.infer)
    # ci_high: its CI rule observation is direct for exactly the predicates its claim family requires, so the
    # blind verifier can re-retrieve independent support (the sast_critical claim cannot, see the next test).
    result = run_team(prepared.context(recording, attempt="b"), prepared.work("lead", "ci_high"), launch=True)
    [record] = [item for values in result.independence.values() for item in values]
    assert record["independent"] is True and record["review_id"].startswith("review-")
    # T-5055: the checked-in verifier profile is a second model of the same provider.
    assert record["provider_distinct"] is False and record["verifier_model_distinct"] is True
    [verifier] = [item for item in result.cells if item.role is Role.INDEPENDENT_VERIFIER]
    supporting = [item for item in result.relations if item.producing_cell_id == verifier.cell_id]
    assert supporting and all(item.retrieval_receipt_sha256 == verifier.receipt_sha256 for item in supporting)


def test_a_distinct_verifier_profile_is_recorded_without_changing_independence(prepared) -> None:
    """Decision 2 via configuration: roles.independent_verifier.model_profile names another model, and pointing it
    back at the analysts' profile records the warning without changing independence (T-5055)."""
    settings = prepared.settings
    assert settings.verifier_distinctness()["distinct"] is True              # the checked-in default
    roles = MappingProxyType({**settings.roles, Role.INDEPENDENT_VERIFIER: replace(
        settings.roles[Role.INDEPENDENT_VERIFIER], model_profile="default")})
    shared = replace(settings, roles=roles)
    assert shared.verifier_distinctness()["distinct"] is False and shared.verifier_distinctness()["warning"]
    recording = Recording(prepared.infer)
    result = run_team(prepared.context(recording, roles=roles), prepared.work("lead", "ci_high"), launch=True)
    [record] = [item for values in result.independence.values() for item in values]
    assert record["independent"] is True and record["verifier_model_distinct"] is False
    assert record["provider_distinct"] is False
    assert {item.model for item in recording.by_role("independent_verifier")} == {settings.models["default"].model}
    assert {item.model for item in recording.by_role("red_team_analyst")} == {settings.models["default"].model}


def test_a_verifier_citing_irrelevant_but_real_evidence_is_not_independent(prepared) -> None:
    """The sast_critical verifier cites a real build action for attacker control, reachability and guards.

    The citations resolve, but ``predicate-admission/2`` makes them indirect for those predicates, so no
    required predicate besides the construct has independent support and the claim reaches supported at best.
    """
    result = run_team(prepared.context(Recording(prepared.infer), attempt="c"),
                      prepared.work("lead", "sast_critical"), launch=True)
    [record] = [item for values in result.independence.values() for item in values]
    assert record["independent"] is False
    cited = [relation for relation in result.relations if relation.entity_kind == "build_action"]
    assert cited and not any(
        relation.admissibility.value == "direct" and relation.predicate.value in {
            "attacker_input_control", "source_to_sink_reachability", "missing_or_ineffective_guard"}
        for relation in cited)


OPUS, NEON = "claude-opus-5.6", "gemini-4-neon"
NOT_SEEN = "The body of the wrapper that starts the job"


def _two_verifiers(prepared, answers, *, streaming: bool, rounds: int | None = None,
                   verifiers=("verifier", "verifier_second"), **request):
    """Run the CI claim's team with two verifiers, or those named; ``answers`` maps a model to what its verifier does."""
    settings = prepared.settings
    models = MappingProxyType({
        **settings.models, "default": replace(settings.models["default"], model=NEON),
        "verifier": replace(settings.models["verifier"], model=OPUS),
        "verifier_second": replace(settings.models["verifier"], model=NEON)})

    def infer(model_request, *, timeout_seconds):
        answer = answers.get(model_request.model) if model_request.role == "independent_verifier" else None
        if answer == "fail" or answer == "fail later" and model_request.task_input["round"]:
            raise ProviderError("scripted verifier outage", retryable=False)
        result = prepared.infer(model_request, timeout_seconds=timeout_seconds)
        final = result.proposal.get("result")
        if answer in {"reject", "undecided"} and final:
            stance = {"reject": "contradicts", "undecided": "unresolved"}[answer]
            final["disposition"] = {"reject": "contradicted", "undecided": "insufficient_evidence"}[answer]
            final["per_predicate"] = {
                name: {"stance": stance, "cites": entry["cites"] if answer == "reject" else [],
                       **({} if answer == "reject" else {"missing": [NOT_SEEN]})}
                for name, entry in final["per_predicate"].items()}
        return result

    recording = Recording(infer)
    ctx = prepared.context(
        recording, models=models,
        verification=replace(settings.verification, independent_verifiers=verifiers),
        rounds=replace(settings.rounds, max_rounds=rounds or (1 if streaming else 2), stable_rounds_required=1), **request)
    result = run_team(ctx, prepared.work("lead", "ci_high"), launch=True)
    [claim] = result.claims
    rows = result.independence[claim.claim_id]
    panel = VerifierPanel.from_rows(ctx.settings.verifier_slots(), rows)
    decision = adjudicate(claim, result.relations, any(row["independent"] for row in rows),
                          claim.affected_entities,
                          verifier_panel=panel, judge_verdicts=result.judge_verdicts, r3_tiebreak_enabled=True,
                          verifier_facts=VerifierFacts.from_rows(ctx.settings.verifier_slots(), rows))
    return recording, result, rows, decision


@pytest.mark.parametrize("streaming", [True, False], ids=["streaming", "batch"])
@pytest.mark.parametrize("answers,state,outcome", [
    ({}, "confirmed", "confirmed"),
    ({OPUS: "reject", NEON: "reject"}, "not_exploitable_in_observed_configuration", "refuted"),
    ({NEON: "reject"}, "insufficient_evidence", "verifiers_disagree"),
    ({OPUS: "undecided"}, "insufficient_evidence", "verifiers_disagree"),
    ({OPUS: "fail"}, "insufficient_evidence", "verifier_missing"),
], ids=["confirm", "reject", "split", "one-undecided", "one-missing"])
def test_two_verifiers_decide_a_claim_together(prepared, streaming, answers, state, outcome) -> None:
    recording, result, rows, decision = _two_verifiers(prepared, answers, streaming=streaming)
    verifiers = [cell for cell in result.cells if cell.role is Role.INDEPENDENT_VERIFIER]
    assert len({cell.cell_id for cell in verifiers}) == len(verifiers) and len(verifiers) >= 2
    assert {row["verifier"]["name"] for row in rows} == {"verifier", "verifier_second"}
    assert (decision.state.value, decision.verifier_panel["outcome"]) == (state, outcome)
    assert decision.verifier_panel["finder_models"] == [f"claude-cli/{NEON}"]
    # The finder's model alone never makes the pair independent of the finder.
    assert decision.verifier_panel["distinct_from_finders"] is (OPUS not in answers)
    if state == "insufficient_evidence":
        assert decision.gaps
    if answers.get(OPUS) == "undecided":
        [said] = [item for item in decision.verifier_panel["verifiers"] if item["result"] == "undecided"]
        assert said["reason"].endswith(f"it said that this was missing: {NOT_SEEN}")


@pytest.mark.parametrize("streaming", [True, False], ids=["streaming", "batch"])
@pytest.mark.parametrize("answer", ["reject", "confirm"])
def test_the_rejection_of_a_single_verifier_leaves_the_claim_open(prepared, streaming, answer) -> None:
    _recording, _result, rows, decision = _two_verifiers(
        prepared, {OPUS: answer}, streaming=streaming, verifiers=("verifier",))
    assert decision.verifier_panel is None and all("verifier" not in row for row in rows)
    assert {row["sole_verifier"]["disposition"] for row in rows} == {"contradicted" if answer == "reject" else "confirmed"}
    if answer == "confirm":
        assert decision.state.value == "confirmed" and decision.verifier_objection is None
        return
    assert decision.state.value == "insufficient_evidence" and decision.verifier_objection["cited"]
    assert DISAGREES in {gap.reason for gap in decision.gaps}


@pytest.mark.parametrize("streaming", [True, False], ids=["streaming", "batch"])
def test_a_confirmation_kept_after_a_failed_later_look_says_so(prepared, streaming) -> None:
    _recording, _result, _rows, decision = _two_verifiers(
        prepared, {OPUS: "fail later", NEON: "undecided"}, streaming=streaming, rounds=2)
    [kept] = [item for item in decision.verifier_panel["verifiers"] if item["result"] == "confirm"]
    assert [look["result"] for look in kept["looks"]] == ["confirm", "missing"]
    assert kept["reason"].startswith("its answer at look 1 stands; look 2 gave none")
    [told] = [item for item in verifier_summary({"verifier_panel": decision.verifier_panel}) if item["result"] == "confirm"]
    assert told["reason"] == kept["reason"] and kept["reason"] in finding_words({"verifiers": [told]})


@pytest.mark.parametrize("streaming", [True, False], ids=["streaming", "batch"])
def test_two_verifiers_get_the_same_request_and_the_judge_learns_of_neither(prepared, streaming) -> None:
    recording, result, rows, _decision = _two_verifiers(prepared, {}, streaming=streaming)
    first = [item for item in recording.by_role("independent_verifier") if not item.transcript]
    assert sorted({item.model for item in first}) == [OPUS, NEON]
    assert len({json.dumps(item.task_input, sort_keys=True, default=str) for item in first}) == len(first) / 2
    for item in recording.by_role("independent_verifier"):
        text = json.dumps(asdict(replace(item, model="")), default=str)
        assert OPUS not in text and NEON not in text and "verifier_second" not in text
    marks = [mark for cell in result.cells if cell.role is Role.INDEPENDENT_VERIFIER
             for mark in (cell.cell_id,)]
    judged = recording.by_role("adjudication_judge")
    assert judged
    for item in judged:
        text = json.dumps(item.task_input, default=str) + json.dumps(item.transcript, default=str)
        assert not any(mark in text for mark in [*marks, OPUS, NEON])
    assert all(row["independent"] for row in rows)


def test_a_repeat_keeps_the_answers_of_both_verifiers(prepared) -> None:
    _recording, _first, rows, _decision = _two_verifiers(prepared, {}, streaming=True)
    recording, _second, again, decision = _two_verifiers(prepared, {}, streaming=True, attempt="b")
    assert not recording.by_role("independent_verifier")
    assert [row["verifier"] for row in again] == [row["verifier"] for row in rows]
    assert decision.verifier_panel["outcome"] == "confirmed"


# ------------------------------------------------------------------------------------------------ duplicates


def test_duplicate_proposal_merges_into_the_lead_claim_and_is_counted(prepared) -> None:
    def quick_review(request, *, timeout_seconds):
        if request.role == "independent_verifier":
            return ScriptedInfer._final({"disposition": "insufficient_evidence", "per_predicate": {},
                                         "why": NARRATIVES["verifier"]})
        return prepared.infer(request, timeout_seconds=timeout_seconds)

    def only_duplicate_claim(request, result):
        if request.role == "hypothesis_hunter" and "claims" in result:
            result["claims"] = [item for item in result["claims"] if item.get("id") == "c1"]

    budgets = replace(prepared.settings.budgets, budget_team_packages=3)
    single_red = replace(prepared.settings.teams, red_per_team=1)
    no_judge = MappingProxyType({**prepared.settings.roles, Role.ADJUDICATION_JUDGE: replace(
        prepared.settings.roles[Role.ADJUDICATION_JUDGE], enabled=False)})
    lead_ctx = prepared.context(quick_review, lane="lead", budgets=budgets, teams=single_red, roles=no_judge)
    hunt_ctx = prepared.context(_rewriting(quick_review, only_duplicate_claim), lane="hunt",
                                budgets=budgets, teams=single_red, roles=no_judge)
    lead_works = [prepared.work("lead", "sast_critical"), prepared.work("lead", "sast_suppressed")]
    hunt_works = package_works(prepared.fixture.run_root, prepared.documents("hunt"))
    shards = prepared.tmp / "shards"
    lead = run_lane(lead_ctx, Lane.LEAD, lead_works,
                    other_lane_count=len(hunt_works), ledger_path=shards / "lead.jsonl", stream="lead_review.teams",
                    signal_dir=prepared.tmp / "lanes")
    hunt = run_lane(hunt_ctx, Lane.HUNT, hunt_works,
                    other_lane_count=len(lead_works), ledger_path=shards / "hunt.jsonl", stream="hunt_review.teams",
                    signal_dir=prepared.tmp / "lanes")
    projection = project(merge_shards([shards / "lead.jsonl", shards / "hunt.jsonl"]).events)
    merged = [view for view in projection.claims.values() if len(view.proposal_lanes) > 1]
    assert len(merged) == 1
    view = merged[0]
    assert view.proposal_lanes == (Lane.LEAD, Lane.HUNT) and view.claim.lane is Lane.LEAD
    assert view.duplicate_proposals == {Lane.LEAD: 0, Lane.HUNT: 1}
    assert view.claim.package_id in lead["packages"] and view.claim.duplicate_of is None
    hunt_cells = set(hunt["expected_cells"])
    assert set(view.claim.origin_cell_ids) & hunt_cells and set(view.claim.origin_cell_ids) - hunt_cells
    attached = {item.producing_cell_id for item in projection.relations[view.claim.claim_id]}
    assert attached & hunt_cells                                       # lane B evidence attached as relations
    expected_cells = {**{key: Lane(value) for key, value in lead["expected_cells"].items()},
                      **{key: Lane(value) for key, value in hunt["expected_cells"].items()}}
    packages = {**{key: Lane(value) for key, value in lead["packages"].items()},
                **{key: Lane(value) for key, value in hunt["packages"].items()}}
    accounting = exact_accounting(projection, expected_cells, packages, incomplete_gap_ratio=0.4)
    # Before adjudication every claim is still proposed; that is the only accounting violation.
    assert {gap.reason for gap in accounting.violations} == {"claim_not_final"}
    assert accounting.duplicate_proposals == 1 and accounting.lane(Lane.HUNT).duplicate_proposals == 1
    assert accounting.claims_by_state[ClaimState.DUPLICATE] == 0
    assert lead["allocation"] == {"lead": 2, "hunt": 1} == hunt["allocation"]
    assert json.loads((prepared.tmp / "lanes" / "hunt.json").read_text())["queue_empty"] is True


# ------------------------------------------------------------------------------------------------ failures


def test_provider_and_schema_failures_are_typed_gaps_with_terminal_records(prepared) -> None:
    single_red = replace(prepared.settings.teams, red_per_team=1)
    result = run_team(prepared.context(prepared.infer, teams=single_red), prepared.work("lead", "dep_high"), launch=True)
    [verifier] = [item for item in result.cells if item.role is Role.INDEPENDENT_VERIFIER]
    assert verifier.status is CellStatus.FAILED and verifier.attempts == prepared.settings.retry.max_attempts
    [claim_id] = result.verifier_gaps
    assert result.verifier_gaps[claim_id][0]["gap_class"] == "worker_gap"
    assert result.independence[claim_id][0]["independent"] is False

    def malformed(request, *, timeout_seconds):
        if request.role == "blue_team_refuter":
            return ModelResult(proposal={"action": "final", "result": {"schema": "wrong"}})
        return prepared.infer(request, timeout_seconds=timeout_seconds)

    result = run_team(prepared.context(malformed, attempt="b", teams=single_red),
                      prepared.work("lead", "sast_high"), launch=True)
    blues = [item for item in result.cells if item.role is Role.BLUE_TEAM_REFUTER]
    assert blues and {item.status for item in blues} == {CellStatus.INVALID}
    assert any(gap.gap_class is GapClass.SCHEMA_ERROR and gap.subject_id == blues[0].cell_id for gap in result.gaps)


def test_a_team_failure_preserves_completed_red_records_and_names_the_gap(prepared, monkeypatch) -> None:
    from appsec_review.jobs.job_inference_security_review import teams

    def broken(*args, **kwargs):
        raise RetrievalGap("no index for this package")

    monkeypatch.setattr(teams, "_normalize", broken)
    result = run_team(prepared.context(prepared.infer), prepared.work("lead", "sast_critical"), launch=True)
    assert [record.status for record in result.cells] == [CellStatus.SUCCEEDED] * 3
    assert len({record.cell_id for record in result.cells}) == 3
    assert not result.claims and not result.relations
    assert any(gap.subject_id == result.package_id and gap.gap_class is GapClass.WORKER_GAP for gap in result.gaps)


@pytest.mark.parametrize("reason", ["served_model_mismatch", "unrequested_prompt_budget"])
def test_rejected_routing_records_failed_cell_and_completes_lane_with_gaps(prepared, reason):
    from appsec_review.inference.errors import CopilotRoutingError

    def rejected(request, *, timeout_seconds):
        raise CopilotRoutingError(reason, served_model="another-model" if reason == "served_model_mismatch" else None)

    infer = Recording(rejected)
    settings = prepared.settings
    ctx = prepared.context(infer, teams=replace(settings.teams, red_per_team=1),
                           rounds=replace(settings.rounds, max_rounds=2))
    work = prepared.work("lead", "sast_high")
    path = prepared.tmp / f"lead-{reason}.jsonl"

    document = run_lane(ctx, Lane.LEAD, [work], other_lane_count=0, ledger_path=path,
                        stream="lead_review.teams", signal_dir=prepared.tmp / f"lanes-{reason}")
    assert path.exists()
    assert len(infer.requests) == 1
    projection = project(merge_shards([path]).events)
    assert [records[0].status.value for records in projection.cells.values()] == ["failed"]
    assert not projection.claims
    assert {gap.reason for gap in projection.gaps} >= {reason}
    assert document["counts"]["cells"] == 1


def test_a_lane_without_any_answer_stops_the_review(prepared) -> None:
    def outage(request, *, timeout_seconds):
        raise ProviderError("provider down", retryable=True)

    with pytest.raises(ProviderOutageError, match="The model provider is down"):
        run_lane(prepared.context(outage, lane="hunt"), Lane.HUNT,
                 package_works(prepared.fixture.run_root, prepared.documents("hunt")),
                 other_lane_count=9, ledger_path=prepared.tmp / "hunt.jsonl", stream="hunt_review.teams",
                 signal_dir=prepared.tmp / "lanes")


def test_an_allowed_provider_outage_leaves_every_cell_of_the_lane_accounted(prepared) -> None:
    def outage(request, *, timeout_seconds):
        if request.role == "provider-health":
            return ModelResult(request.task_input)
        raise ProviderError("provider down", retryable=True)

    ctx = prepared.context(outage, lane="hunt",
                           lanes=replace(prepared.settings.lanes, incomplete_gap_ratio=1.0))
    works = package_works(prepared.fixture.run_root, prepared.documents("hunt"))
    document = run_lane(ctx, Lane.HUNT, works,
                        other_lane_count=9, ledger_path=prepared.tmp / "hunt.jsonl", stream="hunt_review.teams",
                        signal_dir=prepared.tmp / "lanes")
    projection = project(merge_shards([prepared.tmp / "hunt.jsonl"]).events)
    statuses = sorted(records[0].status.value for records in projection.cells.values())
    # Every launched package's three red cells fail on the outage; the packages beyond the lane's allocation are
    # never launched. The fixture's hunt package count follows the assembler, so the expectation is derived.
    launched = document["allocation"]["hunt"]
    reds = ctx.settings.teams.red_per_team
    assert statuses == ["failed"] * (reds * launched) + ["not_launched"] * (reds * (len(works) - launched))
    assert not projection.claims
    assert document["counts"]["cells"] == reds * len(works)


def _lane_step(prepared, monkeypatch, name: str, infer, *, healthy: bool = True):
    """One lane as a step: two packages, the same files at every try, and paid answers kept for the next one.

    ``infer`` sees the health question only without ``healthy``."""
    folder = prepared.tmp / name
    monkeypatch.setenv(recording.MODE_ENVIRONMENT, "reuse")

    def answer(request, *, timeout_seconds):
        if healthy and request.role == "provider-health":
            return ModelResult(request.task_input)
        return infer(request, timeout_seconds=timeout_seconds)

    def step():
        ctx = prepared.context(recording.recorded(answer), attempt=name)
        works = [prepared.work("lead", key) for key in ("sast_high", "sast_critical")]
        with recording.unit_scope(run_root=ctx.run_root, job_id=JOB, repository_root=ROOT, target_root=None,
                                  attempt_id=name, unit_id="lead_review"):
            document = run_lane(ctx, Lane.LEAD, works, other_lane_count=0, ledger_path=folder / "lead.jsonl",
                                stream="lead_review.teams", signal_dir=folder / "lanes")
        (folder / "unanswered.json").write_text(json.dumps(sorted(ctx.unanswered)), encoding="utf-8")
        return {"done_count": len(document["launched"])}
    return folder, step


def _lane_result(folder: Path):
    projection = project(merge_shards([folder / "lead.jsonl"]).events)
    return projection, {records[0].cell_id: records[0].status for records in projection.cells.values()}


SYSTEM_FAULTS = [
    (None, lambda: RuntimeError("can't start new thread")),
    (None, process_limit_error),
    ("_ingest_completed_red_cell", lambda: KeyError("lost_key")),
    ("_ingest_completed_red_cell", lambda: OSError(errno.EMFILE, "Too many open files")),
]


@pytest.mark.parametrize("lasting", [False, True])
@pytest.mark.parametrize(("where", "fault"), SYSTEM_FAULTS, ids=["thread", "process", "code", "files"])
def test_a_system_fault_in_one_package_runs_the_step_again_and_a_lasting_one_stops_the_review(
        prepared, monkeypatch, where, fault, lasting) -> None:
    hit, tries, asked = (Calls(prepared.tmp / name) for name in ("hit", "tries", "asked"))
    healed, lock = prepared.tmp / "healed", threading.Lock()

    def trip(key: str) -> None:
        """Fail for the first key that comes here: once, or until the cause is gone."""
        with lock:                                  # the cells of one package come here at the same time
            if key not in (hit.all() or [key]) or healed.exists():
                return
            first = hit.add(key) == 1
            tries.add(str(os.getpid()))
        if first or lasting:
            raise fault()

    def infer(request, *, timeout_seconds):
        if where is None and request.role == "independent_verifier":
            trip(request.cell_id)
        asked.add(f"{request.cell_id} {len(request.transcript)} {len(request.repair_errors)}")
        return prepared.infer(request, timeout_seconds=timeout_seconds)

    if where is not None:
        original = getattr(team_handler, where)

        def broken(coord, pkg_state, *args, **kwargs):
            trip(pkg_state.work.package_id)
            return original(coord, pkg_state, *args, **kwargs)
        monkeypatch.setattr(team_handler, where, broken)

    folder, step = _lane_step(prepared, monkeypatch, "first", infer)
    status = run_step(prepared.tmp / "job-first", monkeypatch, JOB, step)
    assert len(set(tries.all())) == 2 if lasting else status is not None
    assert (status is None) == lasting and asked.all()
    if lasting:
        healed.touch()
        folder, step = _lane_step(prepared, monkeypatch, "restarted", infer)
        assert run_step(prepared.tmp / "job-restarted", monkeypatch, JOB, step) is not None
    projection, cells = _lane_result(folder)
    assert projection.claims and set(cells.values()) == {CellStatus.SUCCEEDED}
    assert not [gap for gap in projection.gaps if gap.gap_class is GapClass.WORKER_GAP]
    assert len(asked.all()) == len(set(asked.all())), "a paid answer was asked for again"


def test_a_refused_answer_stays_a_named_gap_and_the_review_goes_on(prepared, monkeypatch) -> None:
    def infer(request, *, timeout_seconds):
        if request.role == "independent_verifier":
            raise ProviderError("The model declined", code="content_filter")
        return prepared.infer(request, timeout_seconds=timeout_seconds)

    folder, step = _lane_step(prepared, monkeypatch, "refused", infer)
    assert run_step(prepared.tmp / "job", monkeypatch, JOB, step) is not None
    projection, cells = _lane_result(folder)
    refused = {cell_id for cell_id, status in cells.items() if status is CellStatus.FAILED}
    assert refused and CellStatus.SUCCEEDED in cells.values() and projection.claims
    assert refused <= {gap.subject_id for gap in projection.gaps if gap.gap_class is GapClass.WORKER_GAP}


def _no_answer():
    return ProviderError("scripted outage", code="upstream_error")


def _packages_without_answer(folder: Path) -> list[str]:
    return json.loads((folder / "unanswered.json").read_text(encoding="utf-8"))


def _about(prepared, request, lead: str) -> bool:
    return prepared.fixture.ids[lead] in json.dumps(request.task_input, default=str)


@pytest.mark.parametrize("failed_checks", [0, 2], ids=["back at once", "back within the wait"])
def test_a_short_outage_leaves_no_gap(prepared, monkeypatch, failed_checks) -> None:
    tries, checks = Calls(prepared.tmp / "tries"), Calls(prepared.tmp / "checks")

    def infer(request, *, timeout_seconds):
        if request.role == "provider-health" and checks.add("check") <= failed_checks:
            raise _no_answer()
        if request.role == "independent_verifier" and tries.add(request.cell_id) == 1:
            raise _no_answer()
        return prepared.infer(request, timeout_seconds=timeout_seconds)

    folder, step = _lane_step(prepared, monkeypatch, "short", infer, healthy=False)
    assert run_step(prepared.tmp / "job", monkeypatch, JOB, step) is not None
    projection, cells = _lane_result(folder)
    assert tries.all() and set(cells.values()) == {CellStatus.SUCCEEDED} and projection.claims
    assert len(checks.all()) >= failed_checks
    assert not [gap for gap in projection.gaps if gap.gap_class is GapClass.WORKER_GAP]
    assert _packages_without_answer(folder) == []


def test_an_outage_above_the_allowed_share_stops_and_the_restart_asks_only_what_is_missing(prepared, monkeypatch) -> None:
    monkeypatch.setattr(provider_outage, "STOPPING_PACKAGES", 1)        # the lane has only two packages
    healed, tried, answered = prepared.tmp / "healed", Calls(prepared.tmp / "tried"), Calls(prepared.tmp / "answered")

    def infer(request, *, timeout_seconds):
        if _about(prepared, request, "sast_high") and not healed.exists():
            tried.add(request.cell_id)
            raise _no_answer()
        answered.add(f"{request.cell_id} {len(request.transcript)} {len(request.repair_errors)}")
        return prepared.infer(request, timeout_seconds=timeout_seconds)

    _folder, step = _lane_step(prepared, monkeypatch, "down", infer)
    assert run_step(prepared.tmp / "job-down", monkeypatch, JOB, step) is None
    assert tried.all() and {tried.all().count(cell) for cell in tried.all()} == {2}, "each cell once more"
    kept = answered.all()
    assert kept

    healed.touch()
    folder, step = _lane_step(prepared, monkeypatch, "restarted", infer)
    assert run_step(prepared.tmp / "job-restarted", monkeypatch, JOB, step) is not None
    _projection, cells = _lane_result(folder)
    assert set(cells.values()) == {CellStatus.SUCCEEDED} and _packages_without_answer(folder) == []
    assert len(answered.all()) > len(kept) and len(answered.all()) == len(set(answered.all())), "paid twice"


def test_a_dead_provider_stops_every_attempt_until_it_is_back(prepared, monkeypatch) -> None:
    healed = prepared.tmp / "healed"

    def infer(request, *, timeout_seconds):
        if not healed.exists():
            raise _no_answer()
        return prepared.infer(request, timeout_seconds=timeout_seconds)

    for name in ("attempt_0001", "attempt_0002", "attempt_0003"):
        if name == "attempt_0003":
            healed.touch()
        folder, step = _lane_step(prepared, monkeypatch, name, infer, healthy=False)
        status = run_step(prepared.tmp / f"job-{name}", monkeypatch, JOB, step)
        assert (status is None) == (name != "attempt_0003")
    assert set(_lane_result(folder)[1].values()) == {CellStatus.SUCCEEDED} and _packages_without_answer(folder) == []


def test_a_small_lane_that_a_working_provider_never_answers_is_named_gaps_at_once(prepared, monkeypatch) -> None:
    def infer(_request, *, timeout_seconds):
        raise _no_answer()

    folder, step = _lane_step(prepared, monkeypatch, "attempt_0001", infer)
    assert run_step(prepared.tmp / "job-1", monkeypatch, JOB, step) is not None
    assert _packages_without_answer(folder) == sorted(
        prepared.work("lead", key).package_id for key in ("sast_high", "sast_critical"))


@pytest.mark.parametrize("whole", [False, True], ids=["below the share", "one of two packages"])
def test_a_package_that_never_gets_an_answer_is_a_named_gap(prepared, monkeypatch, whole) -> None:
    hit = prepared.work("lead", "sast_high").package_id

    def infer(request, *, timeout_seconds):
        if (whole or request.role == "independent_verifier") and _about(prepared, request, "sast_high"):
            raise _no_answer()
        return prepared.infer(request, timeout_seconds=timeout_seconds)

    folder, step = _lane_step(prepared, monkeypatch, "partly", infer)
    assert run_step(prepared.tmp / "job", monkeypatch, JOB, step) is not None
    _projection, cells = _lane_result(folder)
    assert set(cells.values()) == {CellStatus.SUCCEEDED, CellStatus.FAILED}
    assert _packages_without_answer(folder) == [hit]


def test_refusals_never_count_as_an_outage(prepared, monkeypatch) -> None:
    def infer(request, *, timeout_seconds):
        raise ProviderError("The model declined", code="content_filter")

    folder, step = _lane_step(prepared, monkeypatch, "refusals", infer)
    assert run_step(prepared.tmp / "job", monkeypatch, JOB, step) is not None
    _projection, cells = _lane_result(folder)
    assert set(cells.values()) == {CellStatus.FAILED} and _packages_without_answer(folder) == []


def test_budgets_end_cells_not_launched_or_timed_out_and_are_never_retried(prepared) -> None:
    result = run_team(prepared.context(prepared.infer), prepared.work("lead", "sast_high"), launch=False,
                      not_launched_reason="allocation exhausted")
    assert {item.status for item in result.cells} == {CellStatus.NOT_LAUNCHED} and len(result.cells) == 3
    assert any(gap.gap_class is GapClass.BUDGET_GAP and gap.subject_id == result.package_id for gap in result.gaps)

    tiny = replace(prepared.settings.budgets, max_model_turns=1)
    # A different limit is a separate unit scenario, not a reset of a run's persisted budget.
    limited = prepared.context(prepared.infer, attempt="turns")
    limited.settings = replace(limited.settings, budgets=tiny)
    limited.budget = JobBudget(prepared.tmp / "turn-limit-scenario", tiny, clock=_mono_clock)
    result = run_team(limited, prepared.work("lead", "sast_high"), launch=True)
    # Cells can reach admission concurrently, but at most one physical model call is reserved.
    launched = [item for item in result.cells if item.status is not CellStatus.NOT_LAUNCHED]
    assert len(launched) <= 3 and all(item.attempts <= 1 for item in result.cells)
    assert {item.status for item in launched} <= {CellStatus.SUCCEEDED, CellStatus.TIMED_OUT}
    assert limited.budget.snapshot().model_turns == 1
    # Exhaustion is sticky for the attempt: every later cell is not launched.
    again = run_team(limited, prepared.work("lead", "ci_high"), launch=True)
    assert {item.status for item in again.cells} == {CellStatus.NOT_LAUNCHED}
    assert any(gap.gap_class is GapClass.BUDGET_GAP for gap in again.gaps)

    models, profile = prepared.settings.models, prepared.settings.models["default"]
    capped = MappingProxyType({**models, "default": replace(profile, max_input_tokens=50)})
    # Direct final answers over max_input_tokens are preserved with an input-token BUDGET_GAP, while
    # retrieve turns over max_input_tokens (lead_red_failure_modes on sast_critical) stop TIMED_OUT without retry.
    result = run_team(prepared.context(prepared.infer, attempt="tokens", models=capped),
                      prepared.work("lead", "sast_high"), launch=True)
    assert {item.status for item in result.cells} == {CellStatus.SUCCEEDED}
    assert all(item.attempts == 1 for item in result.cells)
    assert any("of 50 input tokens" in gap.reason for gap in result.gaps if gap.gap_class is GapClass.BUDGET_GAP)

    retrieve_capped = run_team(prepared.context(prepared.infer, attempt="tokens-retrieve", models=capped),
                               prepared.work("lead", "sast_critical"), launch=True)
    timed_out = [item for item in retrieve_capped.cells if item.status is CellStatus.TIMED_OUT]
    assert timed_out and all(item.attempts == 1 for item in timed_out)
    assert any(gap.reason == "cell_budget_exceeded:cell_token_cap"
               for gap in retrieve_capped.gaps if gap.gap_class is GapClass.BUDGET_GAP)

    def slow(request, *, timeout_seconds):
        time.sleep(1.2)
        return prepared.infer(request, timeout_seconds=timeout_seconds)

    short = MappingProxyType({**models, "default": replace(profile, timeout_seconds=1, max_turns=1)})
    teams = replace(prepared.settings.teams, red_per_team=1)
    retry = replace(prepared.settings.retry, max_attempts=1)
    result = run_team(prepared.context(slow, attempt="clock", models=short, teams=teams, retry=retry),
                      prepared.work("lead", "ci_high"), launch=True)
    assert [item.status for item in result.cells] == [CellStatus.TIMED_OUT]
    assert any(gap.reason == "cell_budget_exceeded:cell_deadline" for gap in result.gaps)


def _with_graph_scope(work):
    document = {**work.document, "retrieval": {**work.document["retrieval"], "graph_scopes": ["scope-" + "a" * 64]}}
    return replace(work, document=document)


@pytest.mark.parametrize("cause", ["team budget used up", "call budget used up", "no new calls", "lane aborted"])
def test_a_package_with_graph_scopes_that_never_starts_is_a_named_gap(prepared, cause) -> None:
    asked = Recording(prepared.infer)
    ctx, launch = prepared.context(asked, attempt="unstarted"), cause != "team budget used up"
    if cause == "call budget used up":
        limits = replace(prepared.settings.budgets, max_model_turns=0)
        ctx.settings = replace(ctx.settings, budgets=limits)
        ctx.budget = JobBudget(prepared.tmp / "no-turns", limits, clock=_mono_clock)
    elif cause == "no new calls":
        ctx.allow_new_calls = False
    elif cause == "lane aborted":
        team_handler._mark_aborted(ctx)
    result = run_team(ctx, _with_graph_scope(prepared.work("lead", "sast_high")), launch=launch,
                      not_launched_reason="allocation exhausted")
    assert result.cells and {item.status for item in result.cells} == {CellStatus.NOT_LAUNCHED}
    assert result.gaps and not asked.requests


def test_packages_beyond_the_budget_never_stop_the_others(prepared) -> None:
    limits = replace(prepared.settings.budgets, budget_team_packages=1)
    ctx = prepared.context(prepared.infer, attempt="one-package")
    ctx.settings = replace(ctx.settings, budgets=limits)
    ctx.budget = JobBudget(prepared.tmp / "one-package", limits, clock=_mono_clock)
    first, *others = sorted(package_works(prepared.fixture.run_root, prepared.documents("lead")),
                            key=lambda item: item.rank)
    works = [first, *map(_with_graph_scope, others)]
    document = run_lane(ctx, Lane.LEAD, works, other_lane_count=0, ledger_path=prepared.tmp / "lead.jsonl",
                        stream="lead_review.teams", signal_dir=prepared.tmp / "lanes")
    cells = [records[0] for records in project(merge_shards([prepared.tmp / "lead.jsonl"]).events).cells.values()]
    started = {item.package_id for item in cells if item.status is not CellStatus.NOT_LAUNCHED}
    assert len(works) > 1 and len(document["launched"]) == 1 and started == set(document["launched"])
    assert {item.package_id for item in cells} == {item.package_id for item in works}


def test_rerunning_a_team_reuses_every_succeeded_cell(prepared) -> None:
    first = run_team(prepared.context(prepared.infer), prepared.work("lead", "sast_critical"), launch=True)
    recording = Recording(prepared.infer)
    again = run_team(prepared.context(recording, attempt="b"), prepared.work("lead", "sast_critical"), launch=True)
    assert not recording.requests
    assert again.counts["cells_reused"] == len(first.cells) == 7          # 3 red, 2 blue, verifier, judge
    assert again.cells == first.cells and again.relations == first.relations
    assert again.independence.keys() == first.independence.keys()
    for claim_id, first_records in first.independence.items():
        again_records = again.independence[claim_id]
        assert len(again_records) == len(first_records)
        for first_item, again_item in zip(first_records, again_records, strict=True):
            assert {k: v for k, v in again_item.items() if k != "audit"} == {
                k: v for k, v in first_item.items() if k != "audit"}
            assert first_item["audit"]["request_markers_absent"] is True
            assert again_item["audit"] == {**first_item["audit"], "request_markers_absent": None}


def test_resuming_exhausted_team_reconstructs_prior_claims_without_new_calls(prepared):
    ctx = prepared.context(prepared.infer)
    limits = replace(prepared.settings.budgets, budget_team_packages=1, max_model_turns=1)
    ctx.budget = JobBudget(prepared.tmp / "resume-budget", limits)
    ctx.settings = replace(ctx.settings, budgets=limits, teams=replace(ctx.settings.teams, red_per_team=1))
    work = prepared.work("lead", "sast_high")
    first = run_team(ctx, work, launch=True)
    assert first.claims and ctx.budget.snapshot().model_turns == 1
    recording = Recording(prepared.infer)
    ctx.infer = recording
    ctx.attempt_id = "resumed-attempt"
    second = run_team(ctx, work, launch=True)
    assert not recording.requests and second.claims == first.claims
    assert ctx.budget.snapshot().model_turns == 1
    assert any(item.status is CellStatus.SUCCEEDED for item in second.cells)


# ------------------------------------------------------------------------------------------------ isolation rules


def _at_finalization(monkeypatch, action) -> None:
    """Call ``action(package state)`` when a package's claims have all ended, before its final checks."""
    original = team_handler._finalize_streaming_package

    def finalize(pkg_state, transitions):
        action(pkg_state)
        return original(pkg_state, transitions)
    monkeypatch.setattr(team_handler, "_finalize_streaming_package", finalize)


def test_a_settled_package_keeps_only_what_the_final_checks_read(prepared, monkeypatch) -> None:
    ctx, work, seen = prepared.context(prepared.infer), prepared.work("lead", "sast_critical"), []

    def look(pkg_state):
        claims = pkg_state.claims_by_id.values()
        checked = [run[2] for cs in claims for run in cs.verifier_runs]
        checked += [run[1].cell for cs in claims for run in cs.judge_runs]
        cells = [*pkg_state.reds, *(cell for cs in claims for _bounce, blues in cs.blue_runs for cell in blues)]
        assert len(checked) == 2 and len(cells) == 5
        for cell in (*cells, *checked):
            assert not cell.spec.task_input and not cell.spec.evidence_set and cell.spec.view is None
            assert cell.cell_id == cell.record.cell_id
        assert all(isinstance(cell.requests, StoredRequests) and all(cell.requests) for cell in checked)
        assert work.package_id not in ctx._views and work.package_id not in ctx._entity_sets
        seen.append(pkg_state)

    _at_finalization(monkeypatch, look)
    result = run_team(ctx, work, launch=True)
    assert len(seen) == 1
    audits = [item["audit"] for items in result.independence.values() for item in items]
    assert audits and all(audit["request_markers_absent"] is True for audit in audits)


@pytest.mark.parametrize("step", ["_ingest_completed_red_cell", "_claim_view_for_bounce", "_provisional_judge_blind"])
def test_a_package_whose_team_fails_gives_its_memory_back(prepared, monkeypatch, step) -> None:
    ctx, work, seen = prepared.context(prepared.infer), prepared.work("lead", "sast_critical"), []

    def broken(*args, **kwargs):
        raise RetrievalGap("no index for this package")

    def look(pkg_state):
        seen.append(pkg_state.failed_early)
        assert work.package_id not in ctx._views and work.package_id not in ctx._entity_sets
        assert pkg_state.reds and not any(cell.spec.task_input for cell in pkg_state.reds)

    monkeypatch.setattr(team_handler, step, broken)
    _at_finalization(monkeypatch, look)
    result = run_team(ctx, work, launch=True)
    assert seen == [True]
    assert any("team failure" in gap.reason for gap in result.gaps)


def test_requests_that_cannot_be_read_again_never_pass_the_final_checks(prepared, monkeypatch) -> None:
    ctx = prepared.context(prepared.infer)
    _at_finalization(monkeypatch, lambda _state: os.ftruncate(ctx._request_store._file.fileno(), 0))
    result = run_team(ctx, prepared.work("lead", "sast_critical"), launch=True)
    audits = [item["audit"] for items in result.independence.values() for item in items]
    assert audits and not any(audit["request_markers_absent"] for audit in audits)
    assert any("judge_request_unverified" in gap.reason for gap in result.gaps)


def test_cells_of_one_package_share_their_entity_list(prepared, monkeypatch) -> None:
    capabilities = []
    original = team_handler._cell
    monkeypatch.setattr(team_handler, "_cell", lambda *args, **kwargs: capabilities.append(
        original(*args, **kwargs)) or capabilities[-1])
    result = run_team(prepared.context(prepared.infer), prepared.work("lead", "sast_critical"), launch=True)
    lists = [cell.capability.entities for cell in capabilities] + [row["entities"] for row in result.capabilities]
    assert len(lists) == 14
    assert len({id(entities) for entities in lists}) == len(set(lists))


def test_a_view_with_nothing_new_keeps_its_identity_set(prepared) -> None:
    view = prepared.context(prepared.infer).package_view(prepared.work("lead", "sast_critical"))
    known = min(view.packaged_refs)
    same, _labels = view.with_extra([known])
    more, labels = view.with_extra([known, "asr:symbol:new"])
    assert same.packaged_refs is view.packaged_refs
    assert more.packaged_refs == view.packaged_refs | {"asr:symbol:new"}
    assert more.labels[labels["asr:symbol:new"]] == "asr:symbol:new"


def test_failed_lookups_of_a_released_view_stay_and_are_named_once(prepared) -> None:
    ctx = prepared.context(prepared.infer)
    view = SimpleNamespace(lookup_gaps=("no layout", "no source"))
    ctx._views = {"package-2": view, "package-1": SimpleNamespace(lookup_gaps=("no caller",))}
    before = ctx.lookup_gaps()
    ctx.release_package("package-2")
    assert ctx.lookup_gaps() == before
    ctx._views["package-2"] = SimpleNamespace(lookup_gaps=("no source", "no macro"))   # built again
    expected = (("package-1", "no caller"), ("package-2", "no layout"), ("package-2", "no source"),
                ("package-2", "no macro"))
    assert ctx.lookup_gaps() == expected
    ctx.release_package("package-2")
    assert ctx.lookup_gaps() == expected


def test_target_guidance_and_evaluator_files_never_enter_a_capability() -> None:
    for path in ("AGENTS.md", "svc/CLAUDE.md", ".github/copilot-instructions.md", ".cursorrules",
                 ".cursor/rules/style.mdc", ".github/instructions/review.md"):
        assert TARGET_GUIDANCE.search(path), path
    for path in ("svc/api/agents.py", "docs/agents.md.txt", "native/src/parse.c"):
        assert not TARGET_GUIDANCE.search(path), path
    scope = SimpleNamespace(source_files=(
        SourceFile("AGENTS.md", "asr:source_file:" + "1" * 64, None),
        SourceFile("appsec-multi-vuln-guide/answers.json", "asr:source_file:" + "2" * 64, None),
        SourceFile("svc/api/handler.py", "asr:source_file:" + "3" * 64, "Python")))
    assert _excluded(scope) == {"asr:source_file:" + "1" * 64, "asr:source_file:" + "2" * 64}


def test_closed_schema_validator_agrees_with_jsonschema() -> None:
    documents = [json.loads(path.read_text()) for path in SCHEMAS.glob("*.schema.json")]
    registry = Registry().with_resources((item["$id"], Resource.from_contents(item)) for item in documents)
    closed = SchemaSet(SCHEMAS)
    claim = "claim-" + "a" * 64
    red = {"schema": "appsec-review/red-discovery-result/1", "package": {"basis_sha256": "b" * 64},
           "role": "hypothesis_hunter", "round_id": "0", "result_status": "completed", "lead_accounting": [],
           "proposals": [], "proof_obligations": [], "taint_paths": [], "chain_seeds": [], "evidence_refs": [],
           "evidence_requests": [], "gaps": []}
    cases = [
        ("red-discovery-result", red),
        ("red-discovery-result", {**red, "extra": 1}),
        ("red-discovery-result", {**red, "round_id": "first"}),
        ("red-discovery-result", {**red, "evidence_refs": [{
            "local_id": "e1", "entity_id": "asr:symbol:" + "c" * 64, "shard_id": None, "shard_sha256": None,
            "relation": "supports", "predicate": "affected_construct",
            "locator": {"kind": "unresolved", "reason": "not read"}}]}),
        ("red-discovery-result", {**red, "evidence_refs": [{
            "local_id": "e1", "entity_id": "asr:symbol:" + "c" * 64, "shard_id": "graph/x", "shard_sha256": None,
            "relation": "supports", "predicate": "reachability",
            "locator": {"kind": "unresolved", "reason": "not read"}}]}),
        ("blue-result", {"schema": "appsec-review/blue-result/1", "claim_id": claim, "citations": {},
                         "proposed_relations": [], "evidence_requests": [], "rationale": "x",
                         "task": "blue_control", "disposition": "unresolved"}),
        ("blue-result", {"schema": "appsec-review/blue-result/1", "claim_id": claim, "citations": {},
                         "proposed_relations": [], "evidence_requests": [], "rationale": "x",
                         "task": "blue_control", "disposition": "supports_everything"}),
        ("verifier-result", {"schema": "appsec-review/verifier-result/1", "claim_id": "claim-x", "citations": {},
                             "proposed_relations": [], "evidence_requests": [], "rationale": "x",
                             "proposed_disposition": "confirmed"}),
    ]
    for name, document in cases:
        reference = Draft202012Validator(json.loads((SCHEMAS / f"{name}.schema.json").read_text()), registry=registry)
        assert (not closed.errors(name, document)) is reference.is_valid(document), (name, document)


# ------------------------------------------------------------------------------------------------ red-discovery-result/1


def _rewriting(inner, rewrite):
    """Pass every turn through; let ``rewrite(request, result)`` edit red final results in place."""

    def infer(request, *, timeout_seconds):
        response = inner(request, timeout_seconds=timeout_seconds)
        proposal = response.proposal
        if request.role in {"red_team_analyst", "hypothesis_hunter"} and proposal.get("action") == "final":
            result = json.loads(json.dumps(proposal["result"]))
            rewrite(request, result)
            return replace(response, proposal={**proposal, "result": result})
        return response

    return infer


def test_a_final_over_the_output_cap_reaches_the_lane_with_its_answer_and_a_budget_gap(prepared) -> None:
    """The per-call output cap no longer discards a parsed final: the cell succeeds and the gap reaches the lane."""
    cap = prepared.settings.models["default"].max_output_tokens

    def heavy(request, *, timeout_seconds):
        response = prepared.infer(request, timeout_seconds=timeout_seconds)
        if request.role in {"red_team_analyst", "hypothesis_hunter"} and response.proposal.get("action") == "final":
            return replace(response, output_tokens=cap + 1)
        return response

    result = run_team(prepared.context(heavy, attempt="over-cap"), prepared.work("lead", "sast_high"), launch=True)
    reds = [item for item in result.cells if item.role is Role.RED_TEAM_ANALYST]
    assert reds and {item.status for item in reds} == {CellStatus.SUCCEEDED}
    reasons = {gap.reason for gap in result.gaps if gap.gap_class is GapClass.BUDGET_GAP}
    assert reasons == {f"model_token_cap: final turn used {cap + 1} of {cap} output tokens"}
    assert not any(gap.reason == "cell_budget_exceeded:cell_token_cap" for gap in result.gaps)


def test_a_lead_the_answer_omits_is_a_blocked_lead_with_a_named_gap(prepared) -> None:
    def drop(request, result):
        result.pop("no_claim", None)
        result.pop("blocked", None)

    result = run_team(prepared.context(_rewriting(prepared.infer, drop)), prepared.work("lead", "sast_high"),
                      launch=True)
    reds = [item for item in result.cells if item.role is Role.RED_TEAM_ANALYST]
    assert reds and {item.status for item in reds} == {CellStatus.SUCCEEDED}
    outcomes = {outcome for _cell, _lead, outcome in result.lead_entries}
    assert "blocked" in outcomes and "proposal" in outcomes                   # an omitted lead is never clean
    assert any(gap.reason.startswith("worker_named_gap:missing:") for gap in result.gaps)


def test_red_citations_that_disagree_with_re_resolution_are_evidence_gaps() -> None:
    from appsec_review.jobs.job_inference_security_review.teams import _citation_mismatch
    from appsec_review.review.red_discovery import Citation

    ctx = SimpleNamespace(shard_sha256=lambda label: "a" * 64,
                          location=lambda identity: {"path": "a.py", "file_sha256": "b" * 64, "start_line": 5, "end_line": 6})
    relation = SimpleNamespace(shard_id="observations/real", entity_id="asr:symbol:" + "1" * 64)

    def citation(**changes):
        base = dict(local_id="e1", entity_id=relation.entity_id, predicate=None, kind=None, shard_id=None,
                    shard_sha256=None, locator={"kind": "unresolved", "reason": "x"}, via="proposal")
        return Citation(**{**base, **changes})

    assert _citation_mismatch(ctx, relation, citation()) is None
    assert _citation_mismatch(ctx, relation, citation(shard_id="observations/other")) == (
        "cited shard is not the accepted shard the entity re-resolves to")
    assert _citation_mismatch(ctx, relation, citation(shard_id="observations/real", shard_sha256="c" * 64)) == (
        "cited shard hash does not match the accepted manifest")
    elsewhere = {"kind": "source_line", "path": "elsewhere.py", "file_sha256": "e" * 64, "start_line": 1, "end_line": 2}
    assert _citation_mismatch(ctx, relation, citation(locator=elsewhere)).startswith("source-line locator")


def test_without_blue_refuters_only_the_verifier_answers_a_claim(prepared) -> None:
    """Review protocol v3 D8: with teams.blue_per_team = 0 no blue cell is built; run 2026-11-16-0003 still ran 38
    blue cells under that setting because the cells were created per claim regardless of the pool size."""
    teams = replace(prepared.settings.teams, red_per_team=1, blue_per_team=0)
    no_judge = MappingProxyType({**prepared.settings.roles, Role.ADJUDICATION_JUDGE: replace(
        prepared.settings.roles[Role.ADJUDICATION_JUDGE], enabled=False)})
    result = run_team(prepared.context(prepared.infer, teams=teams, roles=no_judge),
                      prepared.work("lead", "sast_critical"), launch=True)
    roles = [cell.role for cell in result.cells]
    assert Role.BLUE_TEAM_REFUTER not in roles
    assert Role.RED_TEAM_ANALYST in roles and Role.INDEPENDENT_VERIFIER in roles
    assert result.claims                                        # the claim was proposed and verified without a refuter


def test_lead_accounting_and_named_gaps_reach_the_lane(prepared) -> None:
    def enrich(request, result):
        if request.task_input["task"] != "lead_red_stack" or not result["claims"]:
            return
        result["claims"][0]["missing"] = ["no deployment snapshot in the package"]

    single_red = replace(prepared.settings.teams, red_per_team=1)
    ctx = prepared.context(_rewriting(prepared.infer, enrich), lane="lead", teams=single_red)
    selected_works = [prepared.work("lead", "sast_critical"), prepared.work("lead", "sast_suppressed")]
    shards = prepared.tmp / "seeded"
    lane = run_lane(ctx, Lane.LEAD, selected_works,
                    other_lane_count=2, ledger_path=shards / "ledger.jsonl", stream="lead_review.teams",
                    signal_dir=prepared.tmp / "lanes-seeded")
    outcomes = {lead: summary["outcome"] for leads in lane["lead_accounting"].values() for lead, summary in leads.items()}
    assert outcomes[prepared.fixture.ids["sast_critical"]] == "proposal"
    assert set(outcomes.values()) <= {"proposal", "no_proposal", "blocked", "unaccounted"}
    assert "no_proposal" in outcomes.values()                         # looked, proposed nothing: not clean
    # The compact protocol carries no chain seeds: the artifact stays, empty, and the briefs artifact is empty too.
    artifact = json.loads((shards / "chain-seeds.json").read_text())
    assert artifact["schema"] == "appsec-review/red-chain-seeds/1" and artifact["seeds"] == []
    assert lane["chain_seeds"]["count"] == 0 and lane["poc_basis"]["count"] == 0
    assert json.loads((shards / "poc-basis.json").read_text())["schema"] == "appsec-review/red-poc-basis/1"
    projection = project(merge_shards([shards / "ledger.jsonl"]).events)
    assert any(gap.gap_class is GapClass.EVIDENCE_GAP and
               gap.reason.startswith("worker_named_gap:unresolved:g1: no deployment snapshot in the package")
               for gap in projection.gaps)


def test_poc_basis_briefs_are_stored_beside_the_claims_and_never_as_claim_state(tmp_path) -> None:
    from appsec_review.jobs.job_inference_security_review.teams import TeamResult, _poc_basis_artifact

    team = TeamResult("package-1", Lane.LEAD, None)
    team.poc_basis = [{"claim_id": "claim-" + "b" * 64, "package_id": "package-1", "lane": "lead",
                       "cell_id": "cell-" + "2" * 64, "poc_basis": {"entry": [], "path": []}},
                      {"claim_id": "claim-" + "a" * 64, "package_id": "package-1", "lane": "lead",
                       "cell_id": "cell-" + "1" * 64, "poc_basis": {"entry": [], "path": []}}]
    entry = _poc_basis_artifact(Lane.LEAD, [team], tmp_path / "poc-basis.json")
    document = json.loads((tmp_path / "poc-basis.json").read_text())
    assert entry["count"] == 2 and [item["claim_id"][-1] for item in document["briefs"]] == ["a", "b"]
    assert "not claims, evidence" in document["statement"]


def _memo_ctx(cache, **settings):
    from appsec_review.config.inference_review import ResultCacheSettings
    return SimpleNamespace(result_cache=cache, run_id="2026-10-12-0001",
                           settings=SimpleNamespace(result_cache=ResultCacheSettings(**{"enabled": True, **settings})))


def _memo_cell(role: Role, task: str, claim_id: str | None = "claim-" + "c" * 64):
    return SimpleNamespace(spec=SimpleNamespace(role=role, task=task, claim_id=claim_id))


@pytest.mark.parametrize(("role", "task", "claim_id", "eligible"), [
    (Role.BLUE_TEAM_REFUTER, "blue_control", "claim-" + "c" * 64, True),
    (Role.BLUE_TEAM_REFUTER, "blue_reachability", "claim-" + "c" * 64, True),
    (Role.BLUE_TEAM_REFUTER, "blue_control", None, False),            # no claim, no (function, value) key
    (Role.BLUE_TEAM_REFUTER, "chain_refuter", "claim-" + "c" * 64, False),
    (Role.INDEPENDENT_VERIFIER, "independent_verifier", "claim-" + "c" * 64, False),   # R6
    (Role.ADJUDICATION_JUDGE, "adjudicate_claim", "claim-" + "c" * 64, False),
    (Role.RED_TEAM_ANALYST, "blue_control", "claim-" + "c" * 64, False),
])
def test_only_claim_bound_blue_cells_use_the_result_memo(role, task, claim_id, eligible) -> None:
    from appsec_review.review.result_cache import InMemoryResultCache, Memo
    cache = InMemoryResultCache()
    memo = team_handler._memo(_memo_ctx(cache), _memo_cell(role, task, claim_id))
    assert memo == (Memo(cache, "2026-10-12-0001") if eligible else None)


def test_a_disabled_absent_or_narrowed_memo_is_never_consulted() -> None:
    from appsec_review.review.result_cache import InMemoryResultCache
    blue = _memo_cell(Role.BLUE_TEAM_REFUTER, "blue_reachability")
    assert team_handler._memo(_memo_ctx(InMemoryResultCache(), enabled=False), blue) is None
    assert team_handler._memo(_memo_ctx(None), blue) is None
    assert team_handler._memo(_memo_ctx(InMemoryResultCache(), roles=("blue_control",)), blue) is None


def test_team_counts_separate_memo_reuse_and_store_unavailability() -> None:
    from appsec_review.jobs.job_inference_security_review.teams import TeamResult, _record
    from appsec_review.review.models import CellRecord

    def cell(index: int, *, reused: bool, source: str | None, memo: str | None):
        record = CellRecord(cell_id=f"cell-{index:064d}", package_id="package-1", lane=Lane.LEAD,
                            role=Role.BLUE_TEAM_REFUTER, persona="p", stack_profile="s", task="blue_control",
                            claim_id="claim-" + "c" * 64, status=CellStatus.SUCCEEDED, attempts=1, gap_ids=(),
                            receipt_sha256="a" * 64)
        outcome = SimpleNamespace(record=record, gaps=(), security_events=(), reused=reused,
                                  reuse_source=source, memo_status=memo)
        return SimpleNamespace(record=record, outcome=outcome, assignment=None,
                               spec=SimpleNamespace(role=Role.BLUE_TEAM_REFUTER, package_id="package-1"),
                               capability=SimpleNamespace(body=dict, entities=(), capability_sha256="b" * 64))

    team = TeamResult("package-1", Lane.LEAD, None)
    for index, (reused, source, memo) in enumerate([(False, None, "miss"), (True, "memo", "hit"),
                                                     (True, "receipt", None), (False, None, "unavailable")]):
        _record(team, cell(index, reused=reused, source=source, memo=memo))
    assert {key: team.counts[key] for key in ("cells_run", "cells_reused", "cells_memo_reused",
                                              "memo_cache_unavailable")} == {
        "cells_run": 2, "cells_reused": 1, "cells_memo_reused": 1, "memo_cache_unavailable": 1}
