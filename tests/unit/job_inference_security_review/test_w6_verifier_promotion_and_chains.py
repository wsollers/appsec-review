"""Wave-6 Stream 1 focused unit regressions: verifier promotion, telemetry attribution, parallel chains, and bounds."""
from __future__ import annotations

from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
import sys
import threading
import time
from types import SimpleNamespace
from typing import Any, Callable, Mapping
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
from appsec_review.inference import ModelResult
import appsec_review.inference.execution as execution_mod
from appsec_review.jobs.job_inference_security_review import chains, teams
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
from appsec_review.review.identity import make_id
from appsec_review.review.independence import ActorRecord
from appsec_review.review.ledger import LedgerWriter, merge_shards, project
from appsec_review.review.models import (
    CellRecord,
    CellStatus,
    Claim,
    ClaimState,
    ContinuityDimension,
    Lane,
    Role,
    SecurityPredicate,
)
from appsec_review.review.native_continuity import NativeLinkFacts, UnitLinkFacts
from appsec_review.review.package_view import PackageView
from appsec_review.review.teams import ReviewTeamSemaphore
from appsec_review.storage import file_sha256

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
            "argv_sha256": f"{idx:x}" * 64,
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


def test_poc_generation_workers_10_and_decision_audit_256_mib_bounds(tmp_path: Path) -> None:
    cfg = load_config(ROOT / "appsec-review.toml", profile="copilot-prod-neon-hydrogen", overlay="")
    poc_settings = PocGenerationSettings.from_mapping(cfg.job("job_poc_generation").settings)
    assert poc_settings.workers == 10

    isr = cfg.job(INFERENCE_JOB_ID).typed_settings
    assert isinstance(isr, InferenceSecurityReviewSettings)
    assert isr.decision_audit.max_input_bytes == 268_435_456
    assert DecisionAuditSettings().max_input_bytes == 268_435_456

    field = "jobs.job_inference_security_review.settings.decision_audit"
    base_audit = asdict(DecisionAuditSettings())
    accepted_512m = DecisionAuditSettings.from_mapping(
        {**base_audit, "enabled": True, "max_input_bytes": 536_870_912},
        field,
    )
    assert accepted_512m.max_input_bytes == 536_870_912
    with pytest.raises(ValueError, match="max_input_bytes must be an integer"):
        DecisionAuditSettings.from_mapping(
            {**base_audit, "enabled": True, "max_input_bytes": 536_870_913},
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

    def _run_flow(mode_root: Path, *, compose_workers: int) -> dict[str, Any]:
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
                    for pair in pairs[:2]:
                        left_id = pair["from_claim_id"]
                        right_id = pair["to_claim_id"]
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
                    c0, c3 = holder["claim_ids"][0], holder["claim_ids"][3]
                    if (c0, c3) in holder["global_pairs"]:
                        candidates.append(
                            {
                                "objective": f"Shared cross-batch {c0[:12]} -> {c3[:12]}",
                                "component_claim_ids": [c0, c3],
                                "edges": [
                                    {
                                        "output_entity": holder["claim_entity"][c0],
                                        "input_entity": holder["claim_entity"][c3],
                                    }
                                ],
                                "prerequisites": ["shared"],
                                "rationale": "Cross-batch duplicate check",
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
            holder["global_pairs"] = set(policy.order_pairs(sorted(predicates), predicates, []))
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
                max_workers=compose_workers,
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
                max_workers=compose_workers,
            )
            verified = chains.challenge(
                ctx,
                composed,
                refuted,
                kind="weakest_link_verifier",
                out_dir=out_dir,
                ledger_path=verify_shard,
                stream="attack_chains.verify_weakest_links",
                max_workers=compose_workers,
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

    serial = _run_flow(tmp_path / "serial", compose_workers=1)
    parallel = _run_flow(tmp_path / "parallel", compose_workers=4)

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

    monkeypatch.setattr(chains, "PublicationThreadPoolExecutor", _forbid_pool)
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
        )
        assert len(single_out["expected_cells"]) == 1
        assert "no_meaningful_chain_candidates_proposed" in single_out["gaps"]
    finally:
        ctx.core.close()
