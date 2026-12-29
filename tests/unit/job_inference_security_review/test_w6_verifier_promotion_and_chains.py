"""Wave-6 Stream 1 focused unit regressions: verifier promotion, telemetry attribution, parallel chains, and bounds."""
from __future__ import annotations

from dataclasses import asdict, replace
import hashlib
from itertools import permutations
import json
import os
from pathlib import Path
import sys
import threading
import time
from types import SimpleNamespace
from typing import Any, Callable, Mapping, Sequence
import uuid

import pytest

from appsec_review.config import load_config
from appsec_review.config.attack_chains import AttackChainSettings
from appsec_review.config.inference_review import (
    DecisionAuditSettings,
    InferenceSecurityReviewSettings,
    JOB_ID as INFERENCE_JOB_ID,
    ModelProfileSettings,
    semantic_settings_sha256,
)
from appsec_review.config.run_selection import PROFILE_TAG, RunConfigurations
from appsec_review.guidance.compose import load_registry
from appsec_review.inference import ModelResult, recording
import appsec_review.inference.execution as execution_mod
from appsec_review.jobs import accepted_review
from appsec_review.jobs.bound_artifacts import artifact_ref
from appsec_review.jobs.job_final_publication_gate import job as gate_job
from appsec_review.jobs.job_inference_security_review import chain_check, chains, stages, teams
from appsec_review.jobs.job_inference_security_review.job import _taxonomy, load_persona_covers
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.job_inference_security_review.teams import (
    PackageWork,
    ReviewContext,
    TeamResult,
    resolve_verifier_profile_for_distinct,
)
from appsec_review.jobs.job_poc_generation.job import Services as PocServices
from appsec_review.jobs.job_poc_generation.settings import PocGenerationSettings
from appsec_review.jobs.job_remediation_planning.inputs import load_review
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind,
    RelationRecord,
    SourceLocation,
    write_manifest,
)
from appsec_review.retrieval.core import RetrievalCore
from appsec_review.review import attack_chains as policy
from appsec_review.review import ship_block
from appsec_review.review.budget import JobBudget
from appsec_review.review.cells import TURN_SCHEMA
from appsec_review.review.finding_links import Finding, FindingLinks, LinkGap
from appsec_review.review.identity import make_id
from appsec_review.review.independence import ActorRecord
from appsec_review.review.ledger import EventKind, LedgerWriter, merge_shards, project
from appsec_review.review.models import (
    GapClass,
    CellRecord,
    CellStatus,
    Claim,
    ClaimState,
    ContinuityDimension,
    Lane,
    IntegrityError,
    Role,
    SecurityPredicate,
)
from appsec_review.review.native_continuity import NativeLinkFacts, UnitLinkFacts
from appsec_review.review.package_view import PackageView
from appsec_review.review.teams import ReviewTeamSemaphore
from appsec_review.storage import atomic_json, canonical_json, file_sha256
from tests.handoff_fixture import write_fixture_handoff
from tests.review.finding_links_support import link_plausible

ROOT = Path(__file__).resolve().parents[3]
SCHEMAS = SchemaSet(ROOT / SCHEMA_DIRECTORY)
RUN_ID = "2026-12-20-0601"
SNAPSHOT = "target-sha256:" + "6" * 64
PRODUCER = "job_native_continuity/native-export/1"


@pytest.fixture(autouse=True)
def _fast_unit_fsync(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "fsync", lambda _fd: None)
    real_uuid4 = uuid.uuid4

    def _deterministic_uuid4() -> uuid.UUID:
        caller_locals = sys._getframe(1).f_locals
        req_hash = caller_locals.get("request_hash")
        if req_hash:
            return uuid.UUID(hashlib.sha256(str(req_hash).encode("utf-8")).hexdigest()[:32])
        return real_uuid4()

    monkeypatch.setattr(execution_mod, "uuid4", _deterministic_uuid4)


class _ConcurrencyTracker:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.active = 0
        self.max_concurrent = 0
        self.calls = 0

    def enter(self) -> None:
        with self._lock:
            self.calls += 1
            self.active += 1
            if self.active > self.max_concurrent:
                self.max_concurrent = self.active

    def exit(self) -> None:
        with self._lock:
            self.active -= 1


def _turn_final(result: Mapping[str, Any]) -> ModelResult:
    return ModelResult(
        proposal={"schema": TURN_SCHEMA, "action": "final", "result": dict(result)},
        input_tokens=96,
        output_tokens=32,
    )


def _all_checks(edges: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "edge_index": edge_idx,
            "dimension": ob["dimension"],
            "stance": "holds" if ob["evidence"] else "unresolved",
            "cites": [],
        }
        for edge_idx, edge in enumerate(edges)
        for ob in edge["obligations"]
    ]


def _build_env(
    root: Path,
    *,
    infer_fn: Callable[..., ModelResult],
    target_root: Path | None = None,
    same_model_verifier_with_fallback: bool = False,
    more_findings: int = 0,
) -> tuple[ReviewContext, dict[str, str], tuple[Claim, ...], Path, Any, list[dict[str, Any]]]:
    run_root = root / "runs" / RUN_ID
    target = target_root if target_root is not None else (root / "target")
    target.mkdir(parents=True, exist_ok=True)
    spec_rows = (
        ("leak_a", "read_header_leak", "src/header.cpp", SecurityPredicate.OUT_OF_BOUNDS_READ, "CWE-125"),
        ("leak_b", "read_token_leak", "src/token.cpp", SecurityPredicate.INFO_DISCLOSURE, "CWE-200"),
        ("int_c", "calc_len_overflow", "src/length.cpp", SecurityPredicate.INTEGER_ERROR, "CWE-190"),
        ("corrupt_d", "write_slot_overflow", "src/slot.cpp", SecurityPredicate.MEMORY_CORRUPTION, "CWE-787"),
        ("uaf_e", "reuse_freed_ctx", "src/ctx.cpp", SecurityPredicate.USE_AFTER_FREE, "CWE-416"),
        *((f"login_{number}", f"skip_login_{number}", f"src/login_{number}.cpp", SecurityPredicate.AUTHN_BYPASS,
           "CWE-287") for number in range(more_findings)),
    )
    for _key, _sym, rel, _pred, _cwe in spec_rows:
        src_file = target / rel
        src_file.parent.mkdir(parents=True, exist_ok=True)
        src_file.write_text("int f(char *p) { return p[0]; }\n", encoding="utf-8")

    analysis_path = run_root / "data" / "indices" / "analysis.sqlite"
    builder = IndexBuilder(
        analysis_path, name="analysis", fingerprint="1" * 64, target_snapshot=SNAPSHOT, shard_id="symbols"
    )
    entities: dict[str, str] = {}
    for key, sym_name, src_path, _pred, _cwe in spec_rows:
        identity = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"name": sym_name})
        entities[key] = identity.value
        loc = SourceLocation(
            SNAPSHOT, src_path, file_sha256(target / src_path), 0, 28, 1, 1, 1, 1, {"symbol": sym_name}, "pinned", 1.0
        )
        builder.add_entity(EntityRecord(identity, sym_name, sym_name, sym_name, {}, loc))
    builder.add_coverage("symbols", "complete")
    source_db_path = run_root / "data" / "indices" / "source.sqlite"
    source_builder = IndexBuilder(
        source_db_path, name="source", fingerprint="3" * 64, target_snapshot=SNAPSHOT, shard_id="spans"
    )
    span_id = LogicalIdentity.derive(EntityKind.SOURCE_SPAN, SNAPSHOT, {"path": "src/header.cpp", "line": 1})
    entities["span_a"] = span_id.value
    span_loc = SourceLocation(
        SNAPSHOT, "src/header.cpp", file_sha256(target / "src/header.cpp"), 0, 28, 1, 1, 1, 1, {}, "pinned", 1.0
    )
    source_builder.add_entity(EntityRecord(span_id, "src/header.cpp:1", "source_span", "return p[0];", {}, span_loc))
    source_builder.add_coverage("spans", "complete")
    indexes = [
        IndexIdentity(
            "analysis",
            "appsec-review/retrieval-index/2",
            builder.build(),
            "1" * 64,
            analysis_path.relative_to(run_root).as_posix(),
            {"job_id": "job_cpp_symbol_index", "rule_id": "clangd-symbols/1"},
            (),
            "symbols",
        ),
        IndexIdentity(
            "source",
            "appsec-review/retrieval-index/2",
            source_builder.build(),
            "3" * 64,
            source_db_path.relative_to(run_root).as_posix(),
            {"job_id": "job_review_data_indexing", "rule_id": "source-spans/1"},
            (),
            "spans",
        ),
    ]

    links_path = run_root / "data" / "indices" / "links.sqlite"
    links_builder = IndexBuilder(links_path, name="links", fingerprint="2" * 64, target_snapshot=SNAPSHOT)
    for key in entities:
        parsed = LogicalIdentity.parse(entities[key])
        links_builder.add_entity(EntityRecord(parsed, parsed.value, "symbol", "", {}))
    fact_payload = {
        "schema": policy.FACT_SCHEMA,
        "dimension": ContinuityDimension.PRIVILEGE.value,
        "observed_scope": SNAPSHOT,
        "values": {"principal_out": "worker", "principal_in": "worker", "provided": ["rw"], "required": ["rw"]},
    }
    SCHEMAS.validate("chain-continuity-fact", fact_payload)
    links_builder.add_relation(
        RelationRecord(RelationKind.SUPPORTS, entities["leak_a"], entities["corrupt_d"], True, 1.0, payload=fact_payload)
    )
    links_builder.add_coverage("continuity", "complete")
    indexes.append(
        IndexIdentity(
            "links",
            "appsec-review/retrieval-index/2",
            links_builder.build(),
            "2" * 64,
            links_path.relative_to(run_root).as_posix(),
            {"job_id": "job_native_continuity", "rule_id": "native-export/1"},
        )
    )

    manifest_path = run_root / "data" / "indices" / "manifest.json"
    write_manifest(manifest_path, run_id=RUN_ID, target_snapshot=SNAPSHOT, target_root=target, indexes=indexes)
    core = RetrievalCore(
        run_root.parent, RUN_ID, manifest_path=manifest_path, manifest_sha256=file_sha256(manifest_path)
    )

    compile_rows = [
        {
            "argv_sha256": f"{idx:064x}",
            "tool_kind": "compiler",
            "tool": "clang++",
            "inputs": [{"workspace_path": rel, "sha256": hashlib.sha256(rel.encode()).hexdigest(), "mapping": "exact-workspace-path"}],
            "outputs": [{"workspace_path": f"build/{key}.o", "sha256": hashlib.sha256(key.encode()).hexdigest(), "mapping": "exact-workspace-path"}],
        }
        for idx, (key, _sym, rel, _pred, _cwe) in enumerate(spec_rows, start=1)
    ]
    link_rows = [
        {
            "command_sha256": "a" * 64,
            "output_path": "build/daemon",
            "receipt": "execution-capture:1",
            "input_paths": [f"build/{key}.o" for key, *_ in spec_rows],
        }
    ]
    native_facts = NativeLinkFacts(
        [
            UnitLinkFacts.from_rows(
                "build-unit-daemon",
                compile_rows,
                link_rows,
                compile_database={"path": "data/build/compile.json", "sha256": "3" * 64},
                link_database={"path": "data/build/link.json", "sha256": "4" * 64},
            )
        ]
    )

    base_settings = load_config(ROOT / "appsec-review.toml").job(INFERENCE_JOB_ID).typed_settings
    models = dict(base_settings.models)
    models["default"] = ModelProfileSettings(
        provider="copilot-sdk", model="gemini-4-neon", reasoning="high",
        max_input_tokens=64000, max_output_tokens=8000, max_queries=8, max_turns=2, timeout_seconds=60,
    )
    if same_model_verifier_with_fallback:
        models["verifier"] = ModelProfileSettings(
            provider="copilot-sdk", model="gemini-4-neon", reasoning="high",
            max_input_tokens=64000, max_output_tokens=8000, max_queries=8, max_turns=2, timeout_seconds=60,
        )
        models["fallback"] = ModelProfileSettings(
            provider="copilot-sdk", model="gemini-4-hydrogen", reasoning="high",
            max_input_tokens=64000, max_output_tokens=8000, max_queries=8, max_turns=2, timeout_seconds=60,
        )
    else:
        models["verifier"] = ModelProfileSettings(
            provider="copilot-sdk", model="gemini-4-hydrogen", reasoning="high",
            max_input_tokens=64000, max_output_tokens=8000, max_queries=8, max_turns=2, timeout_seconds=60,
        )
    settings = replace(
        base_settings,
        models=models,
        rounds=replace(base_settings.rounds, max_attack_chains=6),
        attack_chains=AttackChainSettings(
            max_links=6, max_expansions=100, max_candidates_per_composition=8,
            max_evidence_per_obligation=8, continuity_producers=(PRODUCER,),
            derived_continuity=("same_native_executable",),
        ),
    )

    vocabulary, crosswalk = _taxonomy(ROOT)
    registry = load_registry(ROOT)
    attempt_root = run_root / "jobs" / INFERENCE_JOB_ID / "default" / "attempt_0001"
    receipts_root = attempt_root / "cells"
    ctx = ReviewContext(
        run_root=run_root,
        run_id=RUN_ID,
        repository_root=ROOT,
        settings=settings,
        core=core,
        infer=infer_fn,
        receipts_root=receipts_root,
        budget=JobBudget(attempt_root / "budget", settings.budgets),
        semaphore=ReviewTeamSemaphore.for_run(run_root, 1),
        vocabulary=vocabulary,
        crosswalk=crosswalk,
        covers=load_persona_covers(ROOT, registry),
        role_tools={name: tuple(val.get("tools", ())) for name, val in registry["roles"].items()},
        schemas=SCHEMAS,
        accepted_cwe_ids=frozenset({"CWE-125", "CWE-200", "CWE-190", "CWE-787", "CWE-416"}),
        rule_predicates={},
        source_languages={rel: "C++" for _k, _s, rel, _p, _c in spec_rows},
        build_unit_languages={"build-unit-daemon": ("C++",)},
        index_names=tuple(sorted({item.name for item in indexes})),
        available_sources=(),
        attempt_id="attempt_0001",
        native_continuity=native_facts,
    )

    claims_list: list[Claim] = []
    for key, _sym, _rel, pred, cwe in spec_rows:
        claims_list.append(
            Claim(
                claim_id=make_id("claim", 1, {"name": key}),
                lane=Lane.HUNT,
                package_id=f"pkg-{key}",
                affected_entities=(entities[key],),
                weakness_cwe=cwe,
                security_predicate=pred,
                preconditions=(),
                statement=f"Confirmed finding on {key}.",
            )
        )

    base_shard = attempt_root / "units" / "adjudicated.jsonl"
    writer = LedgerWriter(base_shard, "adjudicate.apply_policy")
    adjudications: list[dict[str, Any]] = []
    for claim_obj in claims_list:
        adj_id = make_id("adjudication", 1, {"claim_id": claim_obj.claim_id})
        writer.propose_claim(claim_obj)
        writer.transition(claim_obj.claim_id, ClaimState.PROPOSED, ClaimState.SUPPORTED, reason="supported", adjudication_id=adj_id)
        writer.transition(claim_obj.claim_id, ClaimState.SUPPORTED, ClaimState.CONFIRMED, reason="confirmed", adjudication_id=adj_id)
        adjudications.append(
            {"claim_id": claim_obj.claim_id, "state": "confirmed", "adjudication_id": adj_id, "counted_relation_ids": [], "predicates": []}
        )
    writer.seal()
    base_proj = project(merge_shards([base_shard]).events)
    return ctx, entities, tuple(claims_list), base_shard, base_proj, adjudications


def test_copilot_prod_neon_hydrogen_profile_verifier_distinct_and_run_configurations() -> None:
    copilot_base_cfg = load_config(ROOT / "appsec-review.toml", profile="copilot-dev", overlay="")
    run_cfgs = RunConfigurations(copilot_base_cfg)
    nh_cfg = run_cfgs.for_tags({PROFILE_TAG: "copilot-prod-neon-hydrogen"})
    direct_nh = load_config(ROOT / "appsec-review.toml", profile="copilot-prod-neon-hydrogen", overlay="")
    assert nh_cfg.resolved_sha256 == direct_nh.resolved_sha256

    isr = nh_cfg.job(INFERENCE_JOB_ID).typed_settings
    assert isinstance(isr, InferenceSecurityReviewSettings)
    ver_prof = isr.profile_for(Role.INDEPENDENT_VERIFIER)
    assert (ver_prof.provider, ver_prof.model, ver_prof.reasoning) == (
        "copilot-sdk",
        "gemini-4-hydrogen",
        "high",
    )
    assert isr.profile_for(Role.RED_TEAM_ANALYST).model == "gemini-4-neon"
    assert isr.profile_for(Role.HYPOTHESIS_HUNTER).model == "gemini-4-neon"
    assert isr.profile_for(Role.ADJUDICATION_JUDGE).model == "gemini-4-neon"
    assert isr.verification.require_distinct_model_for_ship_blocking is True

    distinct_report = isr.verifier_distinctness()
    assert distinct_report["distinct"] is True
    assert distinct_report["warning"] is None

    confirmed_distinct = ship_block.ShipBlockInputs(
        claim_state=ClaimState.CONFIRMED,
        technical_severity="critical",
        severity_score_id="score-1",
        lead_families=("sast",),
        kev_listed=False,
        verifier_model_distinct=True,
    )
    decision_ok = ship_block.decide(
        confirmed_distinct,
        isr.ship_block,
        require_distinct_model=isr.verification.require_distinct_model_for_ship_blocking,
    )
    assert decision_ok.status is ship_block.ShipBlockStatus.SHIP_BLOCKING

    decision_pending = ship_block.decide(
        replace(confirmed_distinct, verifier_model_distinct=False),
        isr.ship_block,
        require_distinct_model=isr.verification.require_distinct_model_for_ship_blocking,
    )
    assert decision_pending.status is ship_block.ShipBlockStatus.PENDING_DISTINCT_VERIFICATION


def test_poc_generation_workers_10_and_decision_audit_input_bounds(tmp_path: Path) -> None:
    cfg = load_config(ROOT / "appsec-review.toml", profile="copilot-prod-neon-hydrogen", overlay="")
    poc_settings = PocGenerationSettings.from_mapping(cfg.job("job_poc_generation").settings)
    assert poc_settings.workers == 10

    isr = cfg.job(INFERENCE_JOB_ID).typed_settings
    assert isinstance(isr, InferenceSecurityReviewSettings)
    assert isr.decision_audit.max_input_bytes == DecisionAuditSettings().max_input_bytes == 1 << 36

    field = "jobs.job_inference_security_review.settings.decision_audit"
    base_audit = asdict(DecisionAuditSettings())
    largest = DecisionAuditSettings.from_mapping(
        {**base_audit, "enabled": True, "max_input_bytes": 1 << 40},
        field,
    )
    assert largest.max_input_bytes == 1 << 40
    with pytest.raises(ValueError, match="max_input_bytes must be an integer"):
        DecisionAuditSettings.from_mapping(
            {**base_audit, "enabled": True, "max_input_bytes": (1 << 40) + 1},
            field,
        )

    smaller_isr = replace(
        isr,
        decision_audit=replace(isr.decision_audit, max_input_bytes=67_108_864),
    )
    assert semantic_settings_sha256(isr) == semantic_settings_sha256(smaller_isr)

    resolve_calls = 0
    barrier = threading.Barrier(10)

    class _FakeExecutor:
        def resolve(self) -> None:
            nonlocal resolve_calls
            time.sleep(0.01)
            resolve_calls += 1

    services = PocServices(
        infer=None,
        executor_factory=lambda _u, _p: _FakeExecutor(),
        builds_factory=None,
        core_factory=None,
        view_factory=None,
        sink_resolver=None,
        repository_root=ROOT,
    )
    fake_unit = SimpleNamespace(unit_root=tmp_path / "poc_unit", job=SimpleNamespace(repository_root=ROOT))
    fake_build = SimpleNamespace(
        image_id="sha256:" + "f" * 64,
        image_tag="appsec/build:test",
        image_user="1000:1000",
        image_derived_from=None,
    )
    cache: dict[str, Any] = {}

    def _worker() -> Any:
        barrier.wait(timeout=5.0)
        return services.executor(fake_unit, poc_settings, fake_build, cache)

    threads = [threading.Thread(target=_worker) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5.0)
    assert resolve_calls == 1
    assert len(cache) == 1


def test_teams_promoted_for_distinct_promotes_same_model_verifier_to_fallback(tmp_path: Path) -> None:
    dispatched_models: list[tuple[str, str]] = []

    def _infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        _ = timeout_seconds
        dispatched_models.append((request.role, request.model))
        if len(dispatched_models) == 1:
            return ModelResult(
                proposal={
                    "schema": TURN_SCHEMA,
                    "action": "retrieve",
                    "requests": [{"tool": "find", "parameters": {"identity": entities["span_a"]}}],
                },
                input_tokens=80,
                output_tokens=24,
            )
        return _turn_final(
            {
                "schema": "appsec-review/verifier-compact/1",
                "disposition": "confirmed",
                "per_predicate": {
                    pred: {"stance": "supports", "cites": ["A1"]}
                    for pred in (
                        "affected_construct",
                        "attacker_input_control",
                        "source_to_sink_reachability",
                        "missing_or_ineffective_guard",
                    )
                },
                "why": "Confirmed directly from resolved entity A1.",
                "evidence_requests": [],
            }
        )

    ctx, entities, claims_tuple, _shard, _proj, _adj = _build_env(
        tmp_path,
        infer_fn=_infer,
        same_model_verifier_with_fallback=True,
    )
    try:
        origin_red = ActorRecord("actor-red-1", "copilot-sdk", "gemini-4-neon", "cell-red-1")
        selected, eff_fb, promoted = resolve_verifier_profile_for_distinct(
            ctx.settings,
            origin_red_actors=(origin_red,),
            lane=Lane.HUNT,
        )
        assert promoted is True
        assert selected.model == "gemini-4-hydrogen"
        assert eff_fb is not None and eff_fb.model == "gemini-4-neon"
        assert ctx.profile(Role.INDEPENDENT_VERIFIER, lane=Lane.HUNT).model == "gemini-4-hydrogen"

        already_distinct_settings = replace(
            ctx.settings,
            models={
                **ctx.settings.models,
                "verifier": replace(ctx.settings.models["verifier"], model="claude-sonnet-5.5"),
            },
        )
        sel_no_promo, fb_no_promo, promoted_no = resolve_verifier_profile_for_distinct(
            already_distinct_settings,
            origin_red_actors=(origin_red,),
            lane=Lane.HUNT,
        )
        assert promoted_no is False
        assert sel_no_promo.model == "claude-sonnet-5.5"
        assert fb_no_promo is not None and fb_no_promo.model == "gemini-4-hydrogen"

        claim = replace(claims_tuple[1], affected_entities=(entities["span_a"],))
        ent = entities["span_a"]
        work = PackageWork(
            package_id=claim.package_id,
            lane=Lane.HUNT,
            sha256="5" * 64,
            document={},
            rank=(1, claim.package_id),
            basis="basis-1",
            entities=(ent,),
            unit_key="unit:header",
        )
        view = PackageView({"excerpts": [{"label": "A1"}]}, {"A1": ent}, {}, frozenset(), (), frozenset({ent}))
        red_cell = teams._cell(
            ctx,
            work,
            {"stack": "generic"},
            role=Role.HYPOTHESIS_HUNTER,
            persona="generalist",
            task="sink_up",
            kind="red",
            task_input={"package": {}},
            view=view,
        )
        red_cell.record = CellRecord(
            cell_id=red_cell.cell_id,
            lane=Lane.HUNT,
            package_id=work.package_id,
            role=Role.HYPOTHESIS_HUNTER,
            persona="generalist",
            stack_profile="generic",
            task="sink_up",
            claim_id=None,
            status=CellStatus.SUCCEEDED,
            attempts=1,
            receipt_sha256="a" * 64,
        )
        verifier_cell = teams._cell(
            ctx,
            work,
            {"stack": "generic"},
            role=Role.INDEPENDENT_VERIFIER,
            persona="generalist",
            task=teams.VERIFIER_TASK,
            kind="verifier",
            claim=claim,
            view=view,
            task_input={"claim": {"claim_id": claim.claim_id, "affected": [{"label": "A1"}]}, "package": {"excerpts": ["A1"]}},
            origin_red_actors=(teams._actor(red_cell),),
        )
        assert verifier_cell.promoted_for_distinct is True
        assert verifier_cell.spec.model == "gemini-4-hydrogen"

        teams._run(
            ctx,
            verifier_cell,
            teams._validator(ctx, Role.INDEPENDENT_VERIFIER, claim_id=claim.claim_id),
            capture=True,
        )
        team_res = TeamResult(work.package_id, work.lane, work.unit_key)
        group = {"claim": claim, "cells": [red_cell], "narratives": ["red-private-narrative-marker-0001"]}
        teams._review(ctx, group, (), verifier_cell, team_res)

        assert dispatched_models == [("independent_verifier", "gemini-4-hydrogen"), ("independent_verifier", "gemini-4-hydrogen")]
        [ind_row] = team_res.independence[claim.claim_id]
        assert ind_row["verifier_model_distinct"] is True
        assert ind_row["independent"] is True
    finally:
        ctx.core.close()


def test_attack_chains_telemetry_attribution_and_parallel_compose_determinism(tmp_path: Path) -> None:
    shared_target = tmp_path / "shared_target"

    def _run_flow(mode_root: Path, *, slots: Any) -> dict[str, Any]:
        composer_tracker = _ConcurrencyTracker()
        holder: dict[str, Any] = {}

        def _scripted_infer(request: Any, *, timeout_seconds: int) -> ModelResult:
            _ = timeout_seconds
            task = request.task_input["task"]
            payload = request.task_input["input"]
            if task == "chain_composer":
                composer_tracker.enter()
                try:
                    pairs = payload["admitted_pairs"]
                    first_from = pairs[0]["from_claim_id"]
                    batch_rank = holder["claim_ids"].index(first_from) if first_from in holder["claim_ids"] else 0
                    time.sleep(0.02 * max(0, 4 - batch_rank))
                    candidates: list[dict[str, Any]] = []
                    own = [(pair["from_claim_id"], pair["to_claim_id"]) for pair in pairs]
                    shown = {component["claim_id"] for component in payload["components"]}
                    of_another_batch = sorted(pair for pair in holder["global_pairs"].difference(own)
                                              if shown.issuperset(pair))
                    for left_id, right_id in [*own, *of_another_batch[:1]]:
                        candidates.append(
                            {
                                "objective": f"Compose {left_id[:12]} -> {right_id[:12]}",
                                "component_claim_ids": [left_id, right_id],
                                "edges": [
                                    {
                                        "output_entity": holder["claim_entity"][left_id],
                                        "input_entity": holder["claim_entity"][right_id],
                                    }
                                ],
                                "prerequisites": ["authenticated session"],
                                "rationale": "Deterministic batch candidate",
                            }
                        )
                    return _turn_final({"candidates": candidates, "gaps": [f"batch_note:{len(pairs)}"]})
                finally:
                    composer_tracker.exit()

            chain_doc = payload["chain"]
            return _turn_final(
                {"chain_id": chain_doc["chain_id"], "checks": _all_checks(chain_doc["edges"]), "gaps": []}
            )

        ctx, _entities, claims_tuple, base_shard, base_proj, adjudications = _build_env(
            mode_root,
            infer_fn=_scripted_infer,
            target_root=shared_target,
            same_model_verifier_with_fallback=True,
        )
        try:
            holder["claim_ids"] = [c.claim_id for c in claims_tuple]
            holder["claim_entity"] = {c.claim_id: c.affected_entities[0] for c in claims_tuple}
            predicates = {c.claim_id: c.security_predicate.value for c in claims_tuple}
            holder["global_pairs"] = {pair for pair in permutations(predicates, 2)
                                      if policy.plausible_predicate_pair(*map(predicates.get, pair))}
            assert len(holder["global_pairs"]) >= 6

            attempt_root = ctx.receipts_root.parent
            out_dir = attempt_root / "out" / "attack_chains"
            unit_dir = attempt_root / "units" / "attack_chains"
            compose_shard = unit_dir / "compose.jsonl"
            refute_shard = unit_dir / "refute.jsonl"
            verify_shard = unit_dir / "verify.jsonl"

            seeds = [
                {
                    "seed": {"steps": [{"proposal_id": "p1"}, {"proposal_id": "p2"}]},
                    "proposal_claims": {
                        "p1": claims_tuple[0].claim_id,
                        "p2": claims_tuple[3].claim_id,
                    },
                }
            ]
            composed = chains.compose(
                ctx,
                base_proj,
                adjudications,
                seeds=seeds,
                out_dir=unit_dir / "proposals",
                ledger_path=compose_shard,
                stream="attack_chains.compose_candidates",
                links=link_plausible,
                slots=slots,
                batch_pairs=2,
            )
            refuted = chains.challenge(
                ctx,
                composed,
                None,
                kind="refuter",
                out_dir=out_dir,
                ledger_path=refute_shard,
                stream="attack_chains.refute_edges",
                slots=slots,
            )
            verified = chains.challenge(
                ctx,
                composed,
                refuted,
                kind="weakest_link_verifier",
                out_dir=out_dir,
                ledger_path=verify_shard,
                stream="attack_chains.verify_weakest_links",
                slots=slots,
            )

            ent0 = claims_tuple[0].affected_entities[0]
            work = PackageWork(
                package_id="pkg-team-check",
                lane=Lane.HUNT,
                sha256="7" * 64,
                document={},
                rank=(1, "pkg-team-check"),
                basis="basis-team",
                entities=(ent0,),
                unit_key="unit:header",
            )
            view = PackageView({}, {"A1": ent0}, {}, frozenset(), (), frozenset({ent0}))
            team_ver_cell = teams._cell(
                ctx,
                work,
                {"stack": "generic"},
                role=Role.INDEPENDENT_VERIFIER,
                persona="generalist",
                task=teams.VERIFIER_TASK,
                kind="verifier",
                claim=claims_tuple[0],
                view=view,
                task_input={"claim": {"claim_id": claims_tuple[0].claim_id}, "package": {}},
            )
            ctx.infer = lambda _req, *, timeout_seconds: _turn_final(
                {
                    "schema": "appsec-review/verifier-compact/1",
                    "disposition": "insufficient_evidence",
                    "per_predicate": {},
                    "why": "Insufficient context in package.",
                    "evidence_requests": [],
                }
            )
            teams._run(
                ctx,
                team_ver_cell,
                teams._validator(ctx, Role.INDEPENDENT_VERIFIER, claim_id=claims_tuple[0].claim_id),
            )

            merged = merge_shards([base_shard, compose_shard, refute_shard, verify_shard])
            final_proj = project(merged.events)
            manifest = chains.verify_publication(
                ctx.run_root, final_proj, verified["attack_chain_manifest"], SCHEMAS, RUN_ID
            )

            log_path = ctx.run_root / "data" / "logs" / "pipeline.jsonl"
            cell_events = [
                json.loads(line)
                for line in log_path.read_text(encoding="utf-8").splitlines()
                if line.strip() and json.loads(line).get("event_type") == "INFERENCE_REVIEW_CELL_COMPLETED"
            ]
            return {
                "composer_calls": composer_tracker.calls,
                "composer_max_concurrent": composer_tracker.max_concurrent,
                "composed": composed,
                "refuted": refuted,
                "verified": verified,
                "manifest": manifest,
                "compose_ledger_bytes": compose_shard.read_bytes(),
                "manifest_bytes": (out_dir / "manifest.json").read_bytes(),
                "projection_sha256": final_proj.sha256(),
                "cell_events": cell_events,
            }
        finally:
            ctx.core.close()

    serial = _run_flow(tmp_path / "serial", slots=None)
    parallel = _run_flow(tmp_path / "parallel", slots=lambda live, waiting: 4)

    assert serial["composer_calls"] >= 3
    assert serial["composer_max_concurrent"] == 1
    assert parallel["composer_calls"] == serial["composer_calls"]
    assert parallel["composer_max_concurrent"] >= 2

    assert parallel["composed"] == serial["composed"]
    assert parallel["compose_ledger_bytes"] == serial["compose_ledger_bytes"]
    assert parallel["manifest"] == serial["manifest"]
    assert parallel["manifest_bytes"] == serial["manifest_bytes"]
    assert parallel["projection_sha256"] == serial["projection_sha256"]
    assert parallel["composed"]["accounting"]["deduplicated"] >= 1

    by_role_pkg = {
        (ev["details"]["role"], ev["details"]["package_id"]): (ev["step_id"], ev["task_id"])
        for ev in parallel["cell_events"]
    }
    composer_attributions = {
        val
        for (role, pkg), val in by_role_pkg.items()
        if role == "attack_chain_analyst" and pkg.startswith("attack-chain-composition:")
    }
    assert composer_attributions == {("attack_chains", "compose_candidates")}

    refuter_attributions = {
        val
        for (role, pkg), val in by_role_pkg.items()
        if role == "blue_team_refuter" and pkg.startswith("chain-")
    }
    assert refuter_attributions == {("attack_chains", "refute_edges")}

    wl_verifier_attributions = {
        val
        for (role, pkg), val in by_role_pkg.items()
        if role == "independent_verifier" and pkg.startswith("chain-")
    }
    assert wl_verifier_attributions == {("attack_chains", "verify_weakest_links")}

    assert by_role_pkg[("independent_verifier", "pkg-team-check")] == ("hunt_review", "teams")


def test_single_batch_compose_runs_inline_without_thread_pool(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _forbid_pool(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("single-batch compose must execute inline without PublicationThreadPoolExecutor")

    monkeypatch.setattr("appsec_review.runtime.work_batches.PublicationThreadPoolExecutor", _forbid_pool)
    ctx, _ents, _claims, _shard, proj, adj = _build_env(
        tmp_path,
        infer_fn=lambda _r, *, timeout_seconds: _turn_final({"candidates": [], "gaps": []}),
    )
    try:
        single_out = chains.compose(
            ctx,
            proj,
            [adj[0], adj[3]],
            out_dir=tmp_path / "proposals",
            ledger_path=tmp_path / "compose.jsonl",
            stream="attack_chains.compose_candidates",
            links=link_plausible,
        )
        assert len(single_out["expected_cells"]) == 1
        assert "no_meaningful_chain_candidates_proposed" in single_out["gaps"]
    finally:
        ctx.core.close()


@pytest.mark.parametrize("max_expansions", [3, "all"])
def test_every_eligible_pair_is_composed_or_counted_as_waiting(tmp_path: Path, max_expansions: int | str) -> None:
    composed_pairs: list[tuple[str, str]] = []

    def _record_pairs(request: Any, *, timeout_seconds: int) -> ModelResult:
        composed_pairs.extend((pair["from_claim_id"], pair["to_claim_id"])
                              for pair in request.task_input["input"]["admitted_pairs"])
        return _turn_final({"candidates": [], "gaps": []})

    ctx, _entities, _claims, _shard, projection, adjudications = _build_env(tmp_path, infer_fn=_record_pairs)
    try:
        bounds = replace(ctx.settings.attack_chains, max_expansions=max_expansions)
        ctx.settings = replace(ctx.settings, attack_chains=bounds)
        composed = chains.compose(ctx, projection, adjudications, out_dir=tmp_path / "proposals",
                                  ledger_path=tmp_path / "compose.jsonl",
                                  stream="attack_chains.compose_candidates",
                                  links=link_plausible, slots=None, batch_pairs=2)
    finally:
        ctx.core.close()

    work, eligible = composed["work_accounting"], composed["exploration"]["eligible"]
    assert eligible > 3 and work["total"] == eligible == work["done"] + work["waiting"]
    assert len(composed_pairs) == len(set(composed_pairs)) == work["done"]
    left_over = 0 if max_expansions == "all" else eligible - 3
    assert (work["waiting"], work["complete"]) == (left_over, not left_over)
    assert [gap for gap in composed["gaps"] if gap.startswith("attack_chain_pairs_unfinished")] == (
        [f"attack_chain_pairs_unfinished: 0 failed and {left_over} waiting of {eligible}: "
         f"beyond max_expansions=3 ({left_over})"] if left_over else [])


def _compose_for_links(tmp_path: Path, claims: Mapping[str, Any], **given: Any) -> tuple[dict[str, Any], list[Any]]:
    """Composes the five findings, by the short names of their claims, and returns the pairs that were requested."""
    asked: list[Any] = []

    def _keep_pairs(request: Any, *, timeout_seconds: int) -> ModelResult:
        asked.extend(request.task_input["input"]["admitted_pairs"])
        return _turn_final({"candidates": [], "gaps": []})

    ctx, entities, found, _shard, projection, adjudications = _build_env(tmp_path, infer_fn=_keep_pairs)
    ids = dict(zip(entities, (claim.claim_id for claim in found), strict=False))
    names = {claim_id: name for name, claim_id in ids.items()}
    states = claims.get("states", {})
    root = ctx.receipts_root.parent
    if "scores" in claims:
        (root / "out" / "scores_and_findings").mkdir(parents=True)
        (root / "out" / "scores_and_findings" / "scores.json").write_text(json.dumps({"scores": [
            {"claim_id": ids[name], "score_id": f"score-{name}", **row} for name, row in claims["scores"].items()]}))
    if "admitted" in claims:
        given["gate_decisions"] = {claim_id: name in claims["admitted"] for name, claim_id in ids.items()
                                   if name not in claims.get("without_record", ())}
    try:
        composed = chains.compose(
            ctx, projection, [{**record, "state": states.get(names[record["claim_id"]], "confirmed")}
                              for record in adjudications],
            seeds=[{"seed": {"steps": [{"proposal_id": name} for name in seed]},
                    "proposal_claims": {name: ids[name] for name in seed}} for seed in claims.get("seeds", ())],
            out_dir=root / "units" / "proposals", ledger_path=root / "units" / "compose.jsonl",
            stream="attack_chains.compose_candidates", slots=None, **given)
    finally:
        ctx.core.close()
    return composed, [{**row, "from_claim_id": names[row["from_claim_id"]], "to_claim_id": names[row["to_claim_id"]]}
                      for row in asked]


def _paired(asked: Sequence[Mapping[str, Any]]) -> set[str]:
    return {name for row in asked for name in (row["from_claim_id"], row["to_claim_id"])}


def test_only_findings_whose_final_severity_reaches_the_setting_are_chained(tmp_path: Path) -> None:
    composed, asked = _compose_for_links(tmp_path, {"scores": {
        "leak_a": {"technical_severity": "medium"}, "int_c": {"technical_severity": "low"},
        "leak_b": {"severity_assessment": {"severity_floor": "low", "severity_ceiling": "high"}},
        "corrupt_d": {"technical_severity": "high"}}}, links=link_plausible)
    assert _paired(asked) == {"leak_b", "corrupt_d", "uaf_e"}       # a range up to high; high; without a rating
    assert composed["links"]["reported"] == 5 and composed["links"]["left_out_below_vetting_severity"] == 2
    assert ("attack_chain_findings_left_out: 2 of 5 supported or confirmed findings are below the vetting severity "
            "(critical, high)") in composed["gaps"]


def test_only_the_findings_the_filtered_stream_admits_are_chained(tmp_path: Path) -> None:
    composed, asked = _compose_for_links(
        tmp_path, {"admitted": ["leak_a", "corrupt_d", "uaf_e"], "seeds": [["leak_b", "corrupt_d"]]}, links=link_plausible)
    assert _paired(asked) == {"leak_a", "corrupt_d", "uaf_e"}
    assert composed["links"]["left_out_not_admitted"] == 2 and composed["accounting"]["seeds_rejected"] == 1
    assert ("attack_chain_findings_left_out: 2 of 5 supported or confirmed findings were set aside before they "
            "were vetted") in composed["gaps"]


def test_a_finding_without_a_gate_record_is_left_out_with_a_gap(tmp_path: Path) -> None:
    composed, asked = _compose_for_links(
        tmp_path, {"admitted": ["leak_a", "corrupt_d", "uaf_e"], "without_record": ["leak_b"]}, links=link_plausible)
    assert _paired(asked) == {"leak_a", "corrupt_d", "uaf_e"}
    assert composed["links"]["left_out_not_admitted"] == 1
    assert len(composed["links"]["left_out_without_gate_record"]) == 1
    assert any(gap.startswith("attack_chain_findings_left_out: 1 of 5 supported or confirmed findings have no record")
               for gap in composed["gaps"])


def test_a_request_says_why_its_findings_are_paired_and_an_unknown_link_is_only_a_gap(tmp_path: Path) -> None:
    def _links(findings: Sequence[Finding]) -> FindingLinks:
        by_predicate = {item.predicate: item.claim_id for item in findings}
        pair = by_predicate["info_disclosure"], by_predicate["memory_corruption"]
        return FindingLinks({pair: (policy.Link("same_object", "both use field Token::text"),)},
                            (LinkGap("call_path", "calls_incomplete", (by_predicate["integer_error"],)),))

    composed, asked = _compose_for_links(tmp_path, {}, links=_links)
    assert asked == [{"from_claim_id": "leak_b", "to_claim_id": "corrupt_d", "same_native_executable": True,
                      "links": [{"kind": "same_object", "evidence": "both use field Token::text"}]}]
    assert composed["links"]["pairs"] == 1 and composed["links"]["unknown"][0]["reason"] == "calls_incomplete"
    assert any("calls_incomplete" in gap for gap in composed["gaps"])


def test_without_a_link_lookup_only_the_pairs_of_chain_seeds_with_a_confirmed_side_are_composed(tmp_path: Path) -> None:
    composed, asked = _compose_for_links(tmp_path, {
        "states": {"leak_a": "supported", "int_c": "supported", "uaf_e": "supported"},
        "seeds": [["leak_a", "corrupt_d"], ["int_c", "uaf_e"]]})
    assert [(row["from_claim_id"], row["to_claim_id"]) for row in asked] == [("leak_a", "corrupt_d")]
    assert "attack_chain_links_not_looked_up: only the pairs that chain seeds name are composed" in composed["gaps"]
    assert "1 of 2 seed hints name no pair of findings that is composed" in composed["gaps"]


def test_the_shipped_configuration_composes_every_pair_past_the_former_limit_of_100(tmp_path: Path) -> None:
    composed_pairs: list[tuple[str, str]] = []

    def _record_pairs(request: Any, *, timeout_seconds: int) -> ModelResult:
        composed_pairs.extend((pair["from_claim_id"], pair["to_claim_id"])
                              for pair in request.task_input["input"]["admitted_pairs"])
        return _turn_final({"candidates": [], "gaps": []})

    shipped = load_config(ROOT / "appsec-review.toml", profile="copilot-dev", overlay="").job(INFERENCE_JOB_ID)
    limits = shipped.typed_settings.attack_chains
    assert limits.max_expansions == AttackChainSettings().max_expansions == "all"
    ctx, _entities, _claims, _shard, projection, adjudications = _build_env(
        tmp_path, infer_fn=_record_pairs, more_findings=12)
    try:
        ctx.settings = replace(ctx.settings, attack_chains=replace(
            ctx.settings.attack_chains, max_expansions=limits.max_expansions))
        composed = chains.compose(ctx, projection, adjudications, out_dir=tmp_path / "proposals",
                                  ledger_path=tmp_path / "compose.jsonl", stream="attack_chains.compose_candidates",
                                  links=link_plausible)
    finally:
        ctx.core.close()

    work = composed["work_accounting"]
    assert len(composed_pairs) == len(set(composed_pairs)) == work["done"] == work["total"] > 100
    assert (work["failed"], work["waiting"], work["complete"]) == (0, 0, True)
    assert composed["exploration"]["eligible"] == work["total"]


def test_a_long_queue_of_pairs_is_worked_through_while_few_batches_exist_at_a_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # scripts/attack-chain-load.py runs the same stage with any number of findings.
    slots, made, held = 2, 0, []
    composed_pairs: list[tuple[str, str]] = []
    first: list[Any] = []
    run_cell, batches_of, record = chains._run_cell, chains._composer_batches, chains._record

    def _made(*args: Any) -> Any:
        nonlocal made
        for batch in batches_of(*args):
            made += 1
            yield batch

    def _answered(ctx: Any, cell: Any, *args: Any, **kwargs: Any) -> None:
        composed_pairs.extend((pair["from_claim_id"], pair["to_claim_id"])
                              for pair in cell.spec.task_input["admitted_pairs"])
        if not first:
            run_cell(ctx, cell, *args, **kwargs)
            first.append(cell)
        cell.record, cell.outcome = replace(first[0].record, cell_id=cell.cell_id), first[0].outcome

    def _recorded(writer: Any, cell: Any) -> None:
        held.append(made - len(held))
        record(writer, cell)

    ctx, _entities, _claims, _shard, projection, adjudications = _build_env(
        tmp_path, infer_fn=lambda _request, *, timeout_seconds: _turn_final({"candidates": [], "gaps": []}),
        more_findings=65)
    monkeypatch.setattr(chains, "_composer_batches", _made)
    monkeypatch.setattr(chains, "_run_cell", _answered)
    monkeypatch.setattr(chains, "_record", _recorded)
    try:
        ctx.settings = replace(ctx.settings, attack_chains=replace(ctx.settings.attack_chains, max_expansions="all"))
        composed = chains.compose(ctx, projection, adjudications, out_dir=tmp_path / "proposals",
                                  ledger_path=tmp_path / "compose.jsonl", stream="attack_chains.compose_candidates",
                                  links=link_plausible,
                                  slots=lambda _live, _waiting: slots, batch_pairs=50)
    finally:
        ctx.core.close()

    work = composed["work_accounting"]
    assert len(composed_pairs) == len(set(composed_pairs)) == work["done"] == work["total"] > 4000
    assert (work["failed"], work["waiting"], work["complete"]) == (0, 0, True)
    assert len(held) == made > 80 and max(held) <= 4 * slots + 1


def test_the_pairs_a_full_reply_leaves_out_are_composed_again_until_none_is_left(tmp_path: Path) -> None:
    asked: list[list[tuple[str, str]]] = []
    entity_of: dict[str, str] = {}

    def _one_candidate_at_a_time(request: Any, *, timeout_seconds: int) -> ModelResult:
        pairs = [(pair["from_claim_id"], pair["to_claim_id"]) for pair in request.task_input["input"]["admitted_pairs"]]
        asked.append(pairs)
        left, right = pairs[0]
        return _turn_final({"candidates": [{
            "component_claim_ids": [left, right], "objective": f"{left} then {right}", "prerequisites": [],
            "rationale": "Example",
            "edges": [{"output_entity": entity_of[left], "input_entity": entity_of[right]}]}], "gaps": []})

    ctx, _entities, claims, _shard, projection, adjudications = _build_env(tmp_path, infer_fn=_one_candidate_at_a_time)
    entity_of.update({claim.claim_id: claim.affected_entities[0] for claim in claims})
    try:
        ctx.settings = replace(ctx.settings, attack_chains=replace(
            ctx.settings.attack_chains, max_expansions="all", max_candidates_per_composition=1))
        units = ctx.receipts_root.parent / "units"
        composed = chains.compose(ctx, projection, adjudications, out_dir=units / "proposals",
                                  ledger_path=units / "compose.jsonl", stream="attack_chains.compose_candidates",
                                  links=link_plausible,
                                  slots=lambda live, waiting: 4, batch_pairs=3)
    finally:
        ctx.core.close()

    eligible = composed["exploration"]["eligible"]
    assert eligible > 3 and len({pairs[0] for pairs in asked}) == len(asked) == eligible
    assert composed["accounting"]["proposed"] == eligible
    assert composed["work_accounting"]["done"] == eligible and composed["work_accounting"]["complete"]


def _many_findings(count: int) -> tuple[dict[str, str], dict[str, tuple[int, int]]]:
    """The predicate and the risk of ``count`` findings, about as mixed as a review's."""
    kinds = [item.value for item in SecurityPredicate]
    digests = {f"claim-{digest.hex()}": digest for digest in
               (hashlib.sha256(str(number).encode()).digest() for number in range(count))}
    return ({cid: kinds[digest[0] % len(kinds)] for cid, digest in digests.items()},
            {cid: (int(digest[1] % 3 > 0), digest[2] % 4) for cid, digest in digests.items()})


def _pairs_of(predicates: Mapping[str, str], risk: Mapping[str, tuple[int, int]],
              hints: Sequence[Sequence[str]] = ()) -> policy.LinkedPairs:
    link = (policy.Link("call_path", "one calls the other"),)
    return policy.LinkedPairs({pair: link for pair in permutations(risk, 2)
                               if policy.plausible_predicate_pair(*map(predicates.get, pair))}, hints, risk)


def _composer_requests(predicates: Mapping[str, str], risk: Mapping[str, tuple[int, int]],
                       hints: Sequence[Sequence[str]] = (), size: int = 25) -> list[tuple[Any, ...]]:
    """What sets one composer request apart from the others: its name, pairs, hints and the states of its findings."""
    pairs = _pairs_of(predicates, risk, hints)
    ends = chains._batch_ends(pairs, len(pairs), size)
    batches = list(chains._composer_batches(pairs, ends, [{"component_claim_ids": list(hint)} for hint in hints],
                                            pairs, 8))
    assert [pair for batch in batches for pair in batch.own] == list(pairs)
    assert [place for batch in batches for place in batch.places] == list(range(len(pairs)))
    lengths = [len(batch.places) for batch in batches]
    assert max(lengths) <= 2 * size and min(lengths[:-1]) >= (size + 1) // 2
    assert 0.8 * size < len(pairs) / len(batches) < 1.2 * size
    assert len({batch.identity for batch in batches}) == len(batches)
    for hint in hints:
        first = tuple(hint[:2])
        assert [first in batch.own for batch in batches if batch.seed_hints
                and list(hint) in [item["component_claim_ids"] for item in batch.seed_hints]] == [True]
    return [(batch.identity, batch.admitted_pairs, tuple(tuple(hint["component_claim_ids"]) for hint in batch.seed_hints),
             tuple(risk[cid] for cid in batch.component_ids)) for batch in batches]


def test_one_changed_finding_leaves_nine_of_ten_composer_requests_as_they_were() -> None:
    predicates, risk = _many_findings(500)
    ordered = sorted(risk)
    head = next(iter(_pairs_of(predicates, risk)))
    before = set(_composer_requests(predicates, risk, [head]))
    changed = next(cid for cid in ordered[len(ordered) // 3:] if cid not in head
                   and any(policy.plausible_predicate_pair(predicates[cid], other) for other in predicates.values()))

    gone = _composer_requests(predicates, {cid: place for cid, place in risk.items() if cid != changed}, [head])
    other_state = _composer_requests(
        predicates, {**risk, changed: (1 - risk[changed][0], risk[changed][1])}, [head])

    assert len(before) > 300
    assert sum(request in before for request in gone) >= 0.9 * len(gone)
    assert sum(request in before for request in other_state) >= 0.9 * len(other_state)


@pytest.mark.parametrize("size", [1, 2, 3])
def test_small_composer_batches_hold_every_pair_once(size: int) -> None:
    pairs = [(str(number), str(number + 1)) for number in range(500)]
    ends = list(chains._batch_ends(pairs, 499, size))
    lengths = [end - start for start, end in zip([0, *ends], ends)]
    assert ends[-1] == sum(lengths) == 499
    assert max(lengths) <= (2 * size if size > 1 else 1) and min(lengths[:-1]) >= (size + 1) // 2


def test_a_new_adjudication_of_the_same_findings_asks_the_composer_the_same(tmp_path: Path) -> None:
    def _requests(attempt: int) -> list[str]:
        asked: list[str] = []

        def _keep_request(request: Any, *, timeout_seconds: int) -> ModelResult:
            asked.append(recording.request_key(request)[0])
            return _turn_final({"candidates": [], "gaps": []})

        ctx, _entities, _claims, _shard, projection, adjudications = _build_env(
            tmp_path / str(attempt), infer_fn=_keep_request, target_root=tmp_path / "target")
        ids = {record["claim_id"]: make_id("adjudication", 1, {"claim_id": record["claim_id"], "attempt": attempt})
               for record in adjudications}
        try:
            ctx.settings = replace(ctx.settings, attack_chains=replace(
                ctx.settings.attack_chains, max_expansions="all"))
            units = ctx.receipts_root.parent / "units"
            composed = chains.compose(
                ctx, projection, [{**record, "adjudication_id": ids[record["claim_id"]]} for record in adjudications],
                out_dir=units / "proposals", ledger_path=units / "compose.jsonl",
                stream="attack_chains.compose_candidates",
                                  links=link_plausible, slots=None, batch_pairs=2)
        finally:
            ctx.core.close()
        assert composed["work_accounting"]["complete"]
        return asked

    first = _requests(1)
    assert len(first) == len(set(first)) > 2 and _requests(2) == first


def test_pairs_of_batches_that_never_start_are_waiting_wherever_the_batches_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, _entities, _claims, _shard, projection, adjudications = _build_env(
        tmp_path, more_findings=6,
        infer_fn=lambda _request, *, timeout_seconds: _turn_final({"candidates": [], "gaps": []}))
    asked: list[int] = []
    run_cell = chains._run_cell

    def _budget_for_three(ctx: Any, cell: Any, *args: Any, **kwargs: Any) -> None:
        if len(asked) == 3:
            cell.record, _gap = teams._not_launched(cell, "job budget exhausted (max_model_turns)", GapClass.CHAIN_GAP)
            return
        asked.append(len(cell.spec.task_input["admitted_pairs"]))
        run_cell(ctx, cell, *args, **kwargs)

    monkeypatch.setattr(chains, "_run_cell", _budget_for_three)
    try:
        ctx.settings = replace(ctx.settings, attack_chains=replace(ctx.settings.attack_chains, max_expansions="all"))
        composed = chains.compose(ctx, projection, adjudications, out_dir=tmp_path / "proposals",
                                  ledger_path=tmp_path / "compose.jsonl", stream="attack_chains.compose_candidates",
                                  links=link_plausible,
                                  slots=None, batch_pairs=4)
    finally:
        ctx.core.close()

    work = composed["work_accounting"]
    assert len(set(asked)) > 1 and work["total"] > 2 * sum(asked)
    assert (work["done"], work["failed"], work["waiting"]) == (sum(asked), 0, work["total"] - sum(asked))


def test_a_used_up_budget_leaves_the_remaining_pairs_waiting_by_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, _entities, _claims, _shard, projection, adjudications = _build_env(
        tmp_path, infer_fn=lambda _request, *, timeout_seconds: _turn_final({"candidates": [], "gaps": []}))
    launched: list[str] = []
    run_cell = chains._run_cell

    def _budget_for_one(ctx: Any, cell: Any, *args: Any, **kwargs: Any) -> None:
        launched.append(cell.cell_id)
        if len(launched) == 1:
            run_cell(ctx, cell, *args, **kwargs)
        else:
            cell.record, _gap = teams._not_launched(cell, "job budget exhausted (max_model_turns)", GapClass.CHAIN_GAP)

    monkeypatch.setattr(chains, "_run_cell", _budget_for_one)
    try:
        ctx.settings = replace(ctx.settings, attack_chains=replace(ctx.settings.attack_chains, max_expansions="all"))
        composed = chains.compose(ctx, projection, adjudications, out_dir=tmp_path / "proposals",
                                  ledger_path=tmp_path / "compose.jsonl", stream="attack_chains.compose_candidates",
                                  links=link_plausible,
                                  slots=None, batch_pairs=1)
    finally:
        ctx.core.close()

    work, exploration = composed["work_accounting"], composed["exploration"]
    assert len(launched) == 2 and exploration["eligible"] > 2          # no cell for every batch that cannot start
    assert (work["done"], work["waiting"]) == (1, exploration["eligible"] - 1) and not work["complete"]
    assert exploration["frontier_truncated"] and exploration["remaining"] == work["waiting"]
    assert any(gap.startswith("attack_chain_pairs_unfinished: 0 failed and") for gap in composed["gaps"])


def _reviewed_chain(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """An accepted review of one attack chain; only its package manifests, which name no chain, are left out."""
    entity_of: dict[str, str] = {}

    def _infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        given = request.task_input["input"]
        if request.task_input["task"] != "chain_composer":
            chain = given["chain"]
            return _turn_final({"chain_id": chain["chain_id"], "checks": _all_checks(chain["edges"]), "gaps": []})
        pair = given["admitted_pairs"][0]
        left, right = pair["from_claim_id"], pair["to_claim_id"]
        return _turn_final({"candidates": [{
            "objective": "one chain", "component_claim_ids": [left, right], "prerequisites": [], "rationale": "test",
            "edges": [{"output_entity": entity_of[left], "input_entity": entity_of[right]}]}], "gaps": []})

    ctx, _entities, claims, base_shard, projection, adjudications = _build_env(tmp_path, infer_fn=_infer)
    entity_of.update({claim.claim_id: claim.affected_entities[0] for claim in claims})
    root, attempt = ctx.run_root, ctx.receipts_root.parent
    units, folder = attempt / "units", attempt / "out" / "claim_ledger"
    folder.mkdir(parents=True)
    try:
        composed = chains.compose(ctx, projection, adjudications, out_dir=attempt / "out" / "proposals",
                                  ledger_path=units / "compose.jsonl", stream="attack_chains.compose_candidates",
                                  links=link_plausible,
                                  slots=None, batch_pairs=100)
        cells, previous = dict(composed["expected_cells"]), None
        for kind in ("refuter", "weakest_link_verifier"):
            previous = chains.challenge(ctx, composed, previous, kind=kind, out_dir=attempt / "out" / "chains",
                                        ledger_path=units / f"{kind}.jsonl", stream=f"attack_chains.{kind}")
            cells.update(previous["expected_cells"])
    finally:
        ctx.core.close()
    reference = previous["attack_chain_manifest"]
    shards = [base_shard, *(units / f"{name}.jsonl" for name in ("compose", "refuter", "weakest_link_verifier"))]
    lane = {"expected_cells": {}, "packages": {claim.package_id: claim.lane.value for claim in claims}}
    accounting, projection, merged = stages.audit([lane], shards, 1.0, additional_cells=cells)
    _manifest, record = chain_check.perform(root, projection, reference, SCHEMAS, RUN_ID,
                                            projection_sha256=projection.sha256(), out_dir=folder)

    def _write(name: str, value: Mapping[str, Any]) -> dict[str, str]:
        atomic_json(folder / name, value)
        return artifact_ref(root, folder / name)

    receipt = _write("ledger-head-receipt.json",
                     {**stages.write_ledger(merged, projection, folder), "attack_chain_check": record})
    coverage = stages.coverage_matrix({}, [])
    handoff = stages.build_handoff(
        run_id=RUN_ID, manifest_sha256="1" * 64, configuration_sha256="2" * 64, projection=projection,
        accounting=accounting, shards=stages.shard_records(root, shards), findings=(), scores=(),
        package_manifest_sha256="3" * 64, lead_package_manifest_sha256="3" * 64,
        coverage={**_write("coverage-matrix.json", coverage), "rows": len(coverage["rows"])}, possible=(),
        schemas=SCHEMAS, ship_block_policy_sha256="4" * 64,
        verification=ctx.settings.verifier_distinctness(), attack_chain_manifest=reference)
    monkeypatch.setattr(accepted_review, "_verify_package_manifests", lambda *_args: [])
    write_fixture_handoff(root, root / "data" / "fixture-handoffs" / "review.json", {
        "job_id": INFERENCE_JOB_ID, "artifacts": [], "source_fingerprint": SNAPSHOT, "upstream_handoff_sha256": {},
        "outputs": {
            "scope.accept_manifest": {"artifact": _write("scope.json", {"manifest_sha256": "1" * 64})},
            "publication.publish_claim_ledger": {"artifact": receipt},
            "scoring.score_claims": {"artifact": _write("scores.json", {"scores": []})},
            "publication.publish_handoff": {
                "schema": accepted_review.REVIEW_SCHEMA, "artifact": _write("review.json", handoff)}}})
    [item] = chains.read_artifact(root, reference)["items"]
    chain = projection.to_json()["attack_chains"][item["chain_id"]]
    checks: list[str] = []
    verify = chains.verify_publication
    monkeypatch.setattr(chains, "verify_publication", lambda *args, **named: checks.append("full") or verify(*args, **named))
    config = load_config(ROOT / "appsec-review.toml", profile="copilot-dev", overlay="")
    return SimpleNamespace(
        root=root, full_checks=checks, shards=shards, reference=reference,
        files={"chain": root / item["artifact"]["path"], "proposal": root / chain["proposal_artifact"]["path"],
               "receipt": next(ctx.receipts_root.glob(f"{next(iter(previous['expected_cells']))}/attempt-*.json"))},
        read=lambda: load_review(root, ROOT, config.job("job_remediation_planning").typed_settings.bounds),
        gate=lambda: gate_job.build_job(repository_root=ROOT).units[0].handler(SimpleNamespace(
            unit_root=tmp_path, job=SimpleNamespace(run_root=root, config=config.job(gate_job.JOB_ID)))))


def test_a_later_job_reads_the_chains_by_the_recorded_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    review = _reviewed_chain(tmp_path, monkeypatch)
    chain = review.files["chain"].relative_to(review.root).as_posix()
    assert chain in {item["path"] for item in review.read()["bindings"]} and not review.full_checks


def test_a_ledger_with_whole_chain_records_still_loads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    review = _reviewed_chain(tmp_path, monkeypatch)
    compact = merge_shards(review.shards)
    chain = json.loads(review.files["chain"].read_bytes())
    whole = {chain["proposal"]["chain_id"]: {"proposal": chain["proposal"]},
             **{item["challenge_id"]: {"challenge": item} for item in chain["challenges"]}}
    old = LedgerWriter(tmp_path / "old.jsonl", "old")
    for event in compact.events:
        replaced = whole[event["subject_id"]] if event["kind"] in ("chain_proposed", "chain_challenged") else {}
        old.append(EventKind(event["kind"]), event["subject_id"], {**event["body"], **replaced})
    old.seal()
    projection = project(merge_shards([old.path]).events)
    [view] = projection.attack_chains.values()
    assert canonical_json(projection.to_json()) == b"".join(projection.chunks())
    assert projection.to_json()["attack_chains"][view.proposal.chain_id]["proposal"] == chain["proposal"]
    assert chains.verify_publication(review.root, projection, review.reference, SCHEMAS, RUN_ID)["items"]
    # What a new ledger leaves out is bound by its hash, so another edge does not pass for the recorded one.
    kept = project(compact.events)
    assert canonical_json(kept.to_json()) == b"".join(kept.chunks())
    [edge], record = view.proposal.edges, kept.attack_chains[view.proposal.chain_id].proposal
    [place] = [index for index, item in enumerate(edge.obligations) if item.dimension is ContinuityDimension.TEMPORAL]
    obligation = edge.obligations[place]
    changed = replace(obligation, evidence=tuple(
        replace(item, reason=f"{item.reason}, but for another cause") for item in obligation.evidence))
    other = replace(view.proposal, edges=(replace(
        edge, obligations=(*edge.obligations[:place], changed, *edge.obligations[place + 1:])),))
    assert obligation.evidence and changed.outcome is obligation.outcome
    assert chains.policy.same_record(record, view.proposal) and not chains.policy.same_record(record, other)


@pytest.mark.parametrize("name", ["chain", "proposal", "receipt"])
def test_a_file_changed_after_the_chain_check_is_refused_and_not_checked_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    review = _reviewed_chain(tmp_path, monkeypatch)
    monkeypatch.setattr(chain_check, "checker_sha256", lambda: "0" * 64)     # not even when the full check is due
    path = review.files[name]
    path.write_bytes(path.read_bytes() + b" ")          # the same document, other bytes
    with pytest.raises(IntegrityError, match=f"missing or changed after its check: .*{path.name}"):
        review.read()
    path.unlink()
    with pytest.raises(IntegrityError, match=f"missing or changed after its check: .*{path.name}"):
        review.read()
    assert not review.full_checks


@pytest.mark.parametrize("name", ["checker_sha256", "_schemas_sha256"])
def test_another_checker_or_schema_repeats_the_full_chain_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    review = _reviewed_chain(tmp_path, monkeypatch)
    monkeypatch.setattr(chain_check, name, lambda *_args: "0" * 64)
    assert review.read()["run_id"] == RUN_ID and review.full_checks == ["full"]


def test_the_publication_gate_checks_every_chain_in_full_despite_the_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _Checked(Exception):
        pass

    review = _reviewed_chain(tmp_path, monkeypatch)

    def _verify(*_args: Any, **_named: Any) -> None:
        raise _Checked

    monkeypatch.setattr(chains, "verify_publication", _verify)
    with pytest.raises(_Checked):
        review.gate()
    assert review.read()["run_id"] == RUN_ID          # the record is valid for every other reader
