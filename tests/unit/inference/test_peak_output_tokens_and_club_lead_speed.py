"""Unit regressions for peak_output_tokens cap checks, Gemini retry reasoning step-down, and Club Lead speed."""
from __future__ import annotations

import asyncio
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sys
import tomllib
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from appsec_review.config.independent_club import parse_independent_club_settings
from appsec_review.config.inference_review import BudgetSettings
from appsec_review.inference import ModelResult, ReviewModelRequest, copilot_sdk
from appsec_review.inference._copilot_worker import ConnectionObservation
from appsec_review.inference.errors import ModelTokenCapExceeded, ProviderError
from appsec_review.inference.execution import Execution
from appsec_review.inference.usage import Usage, attach_peak_tokens, peak_reported
from appsec_review.jobs.job_independent_review_club.dissection_scope import assemble_dissection_board
from appsec_review.jobs.job_independent_review_club.job import open_club_retrieval_core
from appsec_review.jobs.job_independent_review_club.manager import ClubManager
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RetrievalCore,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.review.budget import JobBudget
from appsec_review.review.capability import CellCapability
from appsec_review.review.cells import (
    TURN_SCHEMA,
    CellBudgetExceeded,
    CellSpec,
    cell_fingerprint,
    reuse_or_run,
    run_cell,
)
from appsec_review.review.models import CellStatus, GapClass, Lane, Role
from appsec_review.storage import canonical_json, file_sha256

REPO_ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "a" * 64
MANIFEST_SHA = "1" * 64
ENTITY_SPAN = "asr:source_span:" + ("b" * 64)


class _BudgetAccountingAdapter:
    def __init__(self, budget: JobBudget, owner_id: str = "attempt-0001") -> None:
        self.budget = budget
        self.owner_id = owner_id

    def reserve(self, request: Any) -> str:
        rid = self.budget.reserve_call(
            owner_id=self.owner_id,
            input_tokens=request.max_input_tokens,
            output_tokens=request.max_output_tokens,
        )
        if rid is None:
            raise CellBudgetExceeded("job_budget_exhausted")
        return rid

    def settle(self, reservation: str, *, usage: Usage, dispatched: bool) -> None:
        self.budget.settle_call(reservation, usage=usage, dispatched=dispatched)


class _FakeCore:
    manifest_sha256 = MANIFEST_SHA

    def search(self, **_kwargs: Any) -> dict[str, Any]:
        return {
            "schema": "appsec-review/retrieval-response/1",
            "tool": "search",
            "run_id": "2026-12-15-0001",
            "index_manifest": {"schema": "x", "sha256": MANIFEST_SHA, "content_sha256": "2" * 64},
            "indexes": [],
            "results": [],
            "pagination": {"next_cursor": None},
            "coverage_gaps": [],
            "truncated": False,
            "duration_ms": 1,
        }


def _make_cell_spec_and_cap(
    *,
    model: str = "gemini-4-carbon",
    reasoning: str = "high",
    max_input_tokens: int = 160_000,
    max_output_tokens: int = 32_768,
) -> tuple[CellSpec, CellCapability]:
    spec = CellSpec(
        manifest_sha256=MANIFEST_SHA,
        lane=Lane.HUNT,
        package_id="pkg-club-1",
        package_sha256="3" * 64,
        claim_id=None,
        role=Role.CLUB_TEAM_LEAD,
        persona="generalist",
        stack_profile="cpp_native_service",
        strategy="reconcile_readings",
        task="reconcile_readings",
        task_input={"area_id": "area:app"},
        round=0,
        round_delta_sha256=None,
        evidence_set=(ENTITY_SPAN,),
        guidance_bundle_sha256="4" * 64,
        guidance_text="Reconcile readings.",
        provider="copilot-sdk",
        model=model,
        reasoning=reasoning,
        max_input_tokens=max_input_tokens,
        max_output_tokens=max_output_tokens,
        timeout_seconds=60,
        output_schema="appsec-review/club-lead-reconciliation/1",
        validator_version="independent-review-club/1",
    )
    cap = CellCapability.issue(
        run_id="2026-12-15-0001",
        manifest_sha256=MANIFEST_SHA,
        package_id="pkg-club-1",
        package_sha256="3" * 64,
        role=Role.CLUB_TEAM_LEAD,
        round=0,
        tools=("search",),
        indexes=("source",),
        entities=(ENTITY_SPAN,),
        entity_prefixes=(),
        max_queries=4,
        max_turns=2,
        page_size=10,
        max_depth=2,
        max_result_bytes=16384,
    )
    return spec, cap


def test_usage_and_copilot_sdk_populate_peak_output_tokens_across_subcalls(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sub1 = Usage(input_tokens=25_000, output_tokens=20_000, cache_tokens=1_000)
    sub2 = Usage(input_tokens=30_000, output_tokens=27_072, cache_tokens=2_000)
    combined = Usage.combine([sub1, sub2])
    assert (combined.input_tokens, combined.output_tokens, combined.cache_tokens) == (55_000, 47_072, 3_000)
    assert (combined.peak_input_tokens, combined.peak_output_tokens) == (30_000, 27_072)
    assert (combined.effective_input_tokens, combined.effective_output_tokens) == (30_000, 27_072)
    assert combined.actual == {"input_tokens": 55_000, "output_tokens": 47_072, "cache_tokens": 3_000}

    obs = ConnectionObservation()
    assert obs.record_subcall_peaks(
        [
            {"input_tokens": 25_000, "output_tokens": 14_304},
            {"input_tokens": 30_000, "output_tokens": 32_768},
        ],
        fallback_input_tokens=55_000,
        fallback_output_tokens=47_072,
    ) == (30_000, 32_768)
    assert (obs.peak_input_tokens, obs.peak_output_tokens) == (30_000, 32_768)

    obs_single = ConnectionObservation()
    assert obs_single.record_subcall_peaks(
        [{"input_tokens": 12_000, "output_tokens": 4_500}],
        fallback_input_tokens=12_000,
        fallback_output_tokens=4_500,
    ) == (12_000, 4_500)
    assert peak_reported([14_304, 32_768]) == 32_768

    res = attach_peak_tokens(
        ModelResult(proposal={"ok": True}, input_tokens=55_000, output_tokens=47_072),
        peak_input_tokens=30_000,
        peak_output_tokens=32_768,
    )
    assert Usage.from_result(res) == Usage(
        input_tokens=55_000,
        output_tokens=47_072,
        peak_input_tokens=30_000,
        peak_output_tokens=32_768,
    )

    copilot_home = tmp_path / "copilot_home"
    copilot_home.mkdir()
    monkeypatch.setenv("APPSEC_COPILOT_HOME", str(copilot_home))

    pkg = ModuleType("copilot")
    sess_mod = ModuleType("copilot.session")
    ev_mod = ModuleType("copilot.session_events")

    class AssistantMessageData(SimpleNamespace):
        pass

    class AssistantUsageData(SimpleNamespace):
        pass

    class SessionErrorData(SimpleNamespace):
        pass

    class SessionWarningData(SimpleNamespace):
        pass

    sess_mod.ModelCapabilitiesOverride = lambda **kw: kw
    sess_mod.ModelLimitsOverride = lambda **kw: kw
    sess_mod.PermissionDecisionUserNotAvailable = lambda: "deny"
    ev_mod.AssistantMessageData = AssistantMessageData
    ev_mod.AssistantUsageData = AssistantUsageData
    ev_mod.SessionErrorData = SessionErrorData
    ev_mod.SessionWarningData = SessionWarningData

    class FakeSession:
        session_id = "sess-1"

        def __init__(self, on_event):
            self._on_event = on_event

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return False

        async def abort(self):
            return None

        async def send_and_wait(self, _prompt: str, *, timeout: float):
            del timeout
            for inp, outp in ((25_000, 14_304), (30_000, 32_768)):
                self._on_event(
                    SimpleNamespace(
                        agent_id=None,
                        data=AssistantUsageData(
                            model="gemini-4-carbon",
                            input_tokens=inp,
                            output_tokens=outp,
                            cache_read_tokens=0,
                        ),
                    )
                )
            return SimpleNamespace(
                data=AssistantMessageData(
                    content=json.dumps({"schema": TURN_SCHEMA, "action": "final", "result": {"ok": 1}}),
                    message_id="m1",
                    model="gemini-4-carbon",
                    tool_requests=None,
                )
            )

    class FakeClient:
        def __init__(self, **_kwargs):
            self._reader: asyncio.Task[Any] | None = None

        async def start(self):
            self._reader = asyncio.create_task(asyncio.Event().wait())

        async def get_auth_status(self):
            return SimpleNamespace(isAuthenticated=True)

        async def stop(self):
            if self._reader is not None:
                self._reader.cancel()
                await asyncio.gather(self._reader, return_exceptions=True)

        async def ping(self):
            return None

        async def delete_session(self, _sid: str):
            return None

        async def list_models(self):
            return [
                SimpleNamespace(
                    id="gemini-4-carbon",
                    policy=SimpleNamespace(state="enabled"),
                    supported_reasoning_efforts=["low", "medium", "high"],
                    billing=None,
                    capabilities=None,
                )
            ]

        async def create_session(self, **kwargs):
            return FakeSession(kwargs["on_event"])

    pkg.CopilotClient = FakeClient
    for mod in (pkg, sess_mod, ev_mod):
        monkeypatch.setitem(sys.modules, mod.__name__, mod)

    req = ReviewModelRequest(
        schema=TURN_SCHEMA,
        role="club_team_lead",
        persona="generalist",
        stack_profile="cpp_native_service",
        guidance_bundle_sha256="4" * 64,
        guidance_text="Reconcile.",
        task_input={"area_id": "area:app"},
        transcript=(),
        provider="copilot-sdk",
        model="gemini-4-carbon",
        reasoning="high",
        max_input_tokens=160_000,
        max_output_tokens=32_768,
        cell_id="cell-sdk-test",
    )
    sdk_res = copilot_sdk.send(req, timeout_seconds=30)
    sdk_usage = Usage.from_result(sdk_res)
    assert (sdk_usage.input_tokens, sdk_usage.output_tokens) == (55_000, 47_072)
    assert (sdk_usage.peak_input_tokens, sdk_usage.peak_output_tokens) == (30_000, 32_768)


def test_execution_and_run_cell_check_peak_output_tokens_while_charging_summed_budget(tmp_path: Path) -> None:
    limits = BudgetSettings(
        budget_team_packages=50,
        max_model_turns=100,
        max_input_tokens=5_000_000,
        max_output_tokens=1_000_000,
        max_retrieval_queries=500,
        timeout_seconds=3600,
    )
    budget = JobBudget(tmp_path / "budget", limits)
    accounting = _BudgetAccountingAdapter(budget)

    spec, cap = _make_cell_spec_and_cap(max_input_tokens=160_000, max_output_tokens=32_768)
    final_turn = {
        "schema": TURN_SCHEMA,
        "action": "final",
        "result": {"outcome": "no_claim", "citations": [ENTITY_SPAN]},
    }

    within_cap_usage = Usage(
        input_tokens=55_000,
        output_tokens=47_072,
        peak_input_tokens=30_000,
        peak_output_tokens=32_768,
    )
    req = ReviewModelRequest(
        schema=TURN_SCHEMA,
        role=spec.role.value,
        persona=spec.persona,
        stack_profile=spec.stack_profile,
        guidance_bundle_sha256=spec.guidance_bundle_sha256,
        guidance_text=spec.guidance_text,
        task_input={"area_id": "area:app"},
        transcript=(),
        provider=spec.provider,
        model=spec.model,
        reasoning=spec.reasoning,
        max_input_tokens=spec.max_input_tokens,
        max_output_tokens=spec.max_output_tokens,
        cell_id="cell-within-cap",
    )
    engine = Execution(timeout_seconds=120, max_calls=4, accounting=accounting)
    got = engine.call(
        lambda _r, **_: within_cap_usage.to_result(final_turn),
        req,
        timeout_seconds=60,
    )
    assert got.output_tokens == 47_072
    snap1 = budget.snapshot()
    assert (snap1.input_tokens, snap1.output_tokens) == (55_000, 47_072)

    outcome_ok = run_cell(
        spec,
        infer=lambda _r, **_: within_cap_usage.to_result(final_turn),
        core=_FakeCore(),
        capability=cap,
        receipts_root=tmp_path / "cells_ok",
        validate_final=lambda _res: (),
        accounting=accounting,
    )
    assert outcome_ok.record.status is CellStatus.SUCCEEDED
    assert outcome_ok.gaps == ()
    assert outcome_ok.counts["output_tokens"] == 47_072
    assert budget.snapshot().output_tokens == 47_072 * 2

    over_cap_usage = Usage(
        input_tokens=55_000,
        output_tokens=47_072,
        peak_input_tokens=30_000,
        peak_output_tokens=35_000,
    )
    with pytest.raises(ModelTokenCapExceeded) as caught:
        engine.call(
            lambda _r, **_: over_cap_usage.to_result(final_turn),
            req,
            timeout_seconds=60,
        )
    assert caught.value.dimension == "output"
    assert (caught.value.tokens, caught.value.cap) == (35_000, 32_768)
    assert budget.snapshot().output_tokens == 47_072 * 3

    retrieve_turn = {
        "schema": TURN_SCHEMA,
        "action": "retrieve",
        "requests": [{"tool": "search", "parameters": {"query": "x"}}],
    }
    outcome_over = run_cell(
        spec,
        infer=lambda _r, **_: over_cap_usage.to_result(retrieve_turn),
        core=_FakeCore(),
        capability=cap,
        receipts_root=tmp_path / "cells_over",
        validate_final=lambda _res: (),
        accounting=accounting,
    )
    assert outcome_over.record.status is CellStatus.TIMED_OUT
    assert any(
        gap.gap_class is GapClass.BUDGET_GAP and "35000 of 32768 output tokens" in gap.reason
        for gap in outcome_over.gaps
    )
    assert budget.snapshot().output_tokens == 47_072 * 4


@pytest.mark.parametrize(
    "first_failure",
    [
        TimeoutError("Copilot RPC query timed out after 1200s"),
        ProviderError("Copilot session failed", retryable=True, code="session_error"),
        ProviderError(
            "Copilot RPC request failed",
            retryable=True,
            code="network",
            provider_detail={"error_code": "jsonrpc_error", "provider_message": "query timed out"},
        ),
    ],
    ids=["timeout", "session_error", "rpc_query_error"],
)
def test_run_cell_steps_gemini_reasoning_down_to_medium_on_retry_attempt_2(
    tmp_path: Path,
    first_failure: BaseException,
) -> None:
    spec, cap = _make_cell_spec_and_cap(model="gemini-4-carbon", reasoning="high")
    expected_cell_id = cell_fingerprint(spec, cap)
    seen_reasonings: list[str] = []

    def _scripted_infer(request: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        seen_reasonings.append(request.reasoning)
        if len(seen_reasonings) == 1:
            raise first_failure
        return ModelResult(
            proposal={
                "schema": TURN_SCHEMA,
                "action": "final",
                "result": {"outcome": "no_claim", "citations": [ENTITY_SPAN]},
            },
            input_tokens=1_000,
            output_tokens=200,
        )

    outcome = run_cell(
        spec,
        infer=_scripted_infer,
        core=_FakeCore(),
        capability=cap,
        receipts_root=tmp_path / "cells",
        validate_final=lambda _res: (),
        max_attempts=3,
        retry_on_timeout=True,
        retry_on_provider_error=True,
        backoff_seconds=(0,),
        sleep=lambda _s: None,
    )
    assert seen_reasonings == ["high", "medium"]
    assert outcome.record.status is CellStatus.SUCCEEDED
    assert outcome.record.cell_id == expected_cell_id
    assert spec.reasoning == "high"
    assert len(outcome.receipt_paths) == 2

    attempt1_doc = json.loads(outcome.receipt_paths[0].read_text(encoding="utf-8"))
    attempt2_doc = json.loads(outcome.receipt_paths[1].read_text(encoding="utf-8"))
    assert "reasoning" not in attempt1_doc
    assert attempt2_doc["reasoning"] == "medium"
    assert attempt2_doc["turns"][0]["execution"]["requested_reasoning"] == "medium"

    reused = reuse_or_run(
        spec,
        infer=lambda *_a, **_kw: pytest.fail("expected receipt reuse"),
        core=_FakeCore(),
        capability=cap,
        receipts_root=tmp_path / "cells",
        validate_final=lambda _res: (),
    )
    assert reused.reused is True
    assert reused.record.cell_id == expected_cell_id

    astra_spec, astra_cap = _make_cell_spec_and_cap(model="gpt-6.3-astra", reasoning="high")
    astra_seen: list[str] = []

    def _astra_infer(request: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        astra_seen.append(request.reasoning)
        if len(astra_seen) == 1:
            raise TimeoutError("transient timeout")
        return ModelResult(
            proposal={
                "schema": TURN_SCHEMA,
                "action": "final",
                "result": {"outcome": "no_claim", "citations": [ENTITY_SPAN]},
            },
            input_tokens=500,
            output_tokens=100,
        )

    astra_outcome = run_cell(
        astra_spec,
        infer=_astra_infer,
        core=_FakeCore(),
        capability=astra_cap,
        receipts_root=tmp_path / "cells_astra",
        validate_final=lambda _res: (),
        max_attempts=2,
        retry_on_timeout=True,
        backoff_seconds=(0,),
        sleep=lambda _s: None,
    )
    assert astra_outcome.record.status is CellStatus.SUCCEEDED
    assert astra_seen == ["high", "high"]


def _build_club_multi_file_fixture(run_root: Path) -> tuple[RetrievalCore, Any]:
    cfg_dir = run_root / "data" / "configuration"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    resolved_bytes = canonical_json(
        {"jobs": {"job_inference_security_review": {"settings": {"source_dispositions": {}}}}}
    )
    (cfg_dir / "resolved.json").write_bytes(resolved_bytes)
    rsha = hashlib.sha256(resolved_bytes).hexdigest()
    (cfg_dir / "manifest.json").write_bytes(
        canonical_json(
            {
                "schema": "appsec-review/run-configuration/2",
                "resolved": {"path": "resolved.json", "sha256": rsha},
                "resolved_sha256": rsha,
            }
        )
    )

    target_root = run_root.parent / f"target_{run_root.name}"
    (target_root / "app").mkdir(parents=True, exist_ok=True)
    (target_root / "app" / "CMakeLists.txt").write_text("project(app)\n", encoding="utf-8")

    src_entities: list[EntityRecord] = []
    first_loc: SourceLocation | None = None
    for ext in ("h", "hpp", "c", "cpp"):
        rel_path = f"app/parser.{ext}"
        body = f"// {rel_path}\n" + ("int check_bounds(int n) { return n >= 0 && n < 64; }\n" * 185)
        assert len(body) >= 9_800  # the four files fill one area
        (target_root / rel_path).write_text(body, encoding="utf-8")
        raw = body.encode("utf-8")
        fsha = hashlib.sha256(raw).hexdigest()
        loc = SourceLocation(SNAPSHOT, rel_path, fsha, 0, len(raw) - 1, 1, 186, 1, 1, {"tool": "fixture"}, "exact", 1.0)
        if first_loc is None:
            first_loc = loc
        src_entities.append(
            EntityRecord(
                LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": rel_path}),
                rel_path,
                rel_path,
                body,
                {"path": rel_path, "sha256": fsha},
                loc,
            )
        )

    assert first_loc is not None
    sym_ent = EntityRecord(
        LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"sym": "check_bounds"}),
        "check_bounds",
        "check_bounds",
        "int check_bounds(int n)",
        {"kind": "function"},
        first_loc,
    )
    comp_ent = EntityRecord(
        LogicalIdentity.derive(EntityKind.COMPONENT, SNAPSHOT, {"component_id": "app"}),
        "app",
        "app",
        "component app",
        {"component_id": "app", "name": "app", "root": "app", "manifest": "app/CMakeLists.txt", "ecosystem": "cpp"},
        first_loc,
    )

    shards: list[IndexIdentity] = []
    for name, sid, job_name, ents in (
        ("source", "src", "job_source_indexing", src_entities),
        ("graph", "gr", "job_code_graph_index", [sym_ent]),
        ("components", "comp", "job_component_inventory", [comp_ent]),
    ):
        fp = index_fingerprint(
            name=name,
            target_snapshot=SNAPSHOT,
            producer_artifacts=[{"shard": sid}],
            tool_identity={"job": job_name},
            parser_identity="test/1",
            normalizer_identity="test/1",
            mapping_identity="test/1",
        )
        db_path = run_root / "data" / "indices" / name / sid / f"{fp}.sqlite"
        builder = IndexBuilder(db_path, name=name, fingerprint=fp, target_snapshot=SNAPSHOT, shard_id=sid)
        for e in ents:
            builder.add_entity(e)
        builder.add_coverage(f"{name}:{sid}", "complete", None)
        sha = builder.build()
        shards.append(
            IndexIdentity(
                name,
                "appsec-review/retrieval-index/2",
                sha,
                fp,
                db_path.relative_to(run_root).as_posix(),
                {"job": job_name},
                (),
                sid,
            )
        )

    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(
        manifest_path,
        run_id=run_root.name,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=tuple(shards),
    )
    msha = file_sha256(manifest_path)
    scope = assemble_dissection_board(run_root=run_root, manifest_path=manifest_path, manifest_sha256=msha)
    core = open_club_retrieval_core(
        run_root,
        manifest_path=manifest_path,
        manifest_sha256=msha,
        selection=scope.index_selection,
        read_view_sha256=scope.read_view_sha256,
    )
    return core, scope


def test_club_manager_routes_select_area_to_astra_with_default_fallback_and_bounds_reconcile_excerpts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import appsec_review.review.cells as cells_mod

    monkeypatch.setattr(cells_mod.time, "sleep", lambda _s: None)

    base_raw = tomllib.loads((REPO_ROOT / "appsec-review.toml").read_text(encoding="utf-8"))["jobs"][
        "job_independent_review_club"
    ]["settings"]
    hybrid_raw = tomllib.loads((REPO_ROOT / "profiles" / "copilot-prod-hybrid.toml").read_text(encoding="utf-8"))[
        "jobs"
    ]["job_independent_review_club"]["settings"]
    merged_raw = {
        **base_raw,
        **hybrid_raw,
        "coordination": {**base_raw.get("coordination", {}), **hybrid_raw.get("coordination", {})},
        "concurrency": {**base_raw.get("concurrency", {}), **hybrid_raw.get("concurrency", {})},
        "models": {**base_raw.get("models", {}), **hybrid_raw.get("models", {})},
        "roles": {**base_raw.get("roles", {}), **hybrid_raw.get("roles", {})},
        "budgets": {**base_raw.get("budgets", {}), **hybrid_raw.get("budgets", {})},
        "deadlines": {**base_raw.get("deadlines", {}), **hybrid_raw.get("deadlines", {})},
    }
    hybrid_settings = replace(
        parse_independent_club_settings(merged_raw),
        teams=1,
        max_concurrent_inflight_calls=2,
        max_reanalysis_bounces=0,
    )
    assert "astra" in hybrid_settings.models
    assert hybrid_settings.models["default"].model == "gemini-4-neon"
    assert hybrid_settings.models["astra"].model == "gpt-6.3-astra"

    run_hybrid = tmp_path / "runs" / "2026-12-15-0201"
    attempt_hybrid = run_hybrid / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_hybrid.mkdir(parents=True, exist_ok=True)
    core_h, scope_h = _build_club_multi_file_fixture(run_hybrid)
    area_id_h = scope_h.board_items[0].area_id

    observed_hybrid: dict[str, ReviewModelRequest] = {}

    def _infer_for(area_id: str, observed: dict[str, ReviewModelRequest]):
        def _fake_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
            del timeout_seconds
            task_name = str(req.task_input.get("task"))
            observed[f"{req.role}:{task_name}"] = req
            inner = dict(req.task_input.get("input") or {})
            area_ents = inner.get("area_entities") or []
            sym_lbl = next(
                (e["label"] for e in area_ents if e.get("kind") == "symbol"),
                area_ents[0]["label"] if area_ents else "A1",
            )
            if req.role == "club_team_lead" and task_name == "select_and_frame_area":
                payload: dict[str, Any] = {
                    "schema": "appsec-review/club-lead-selection/1",
                    "area_id": area_id,
                    "selection_reason": "Parser slice.",
                    "outside_in_question": "What bounds does parser promise?",
                    "inside_out_question": "What bounds does check_bounds enforce?",
                    "shared_boundaries_noted": [],
                }
            elif req.role == "club_team_lead":
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "no_claim",
                    "reconciliation_summary": f"Contract and {sym_lbl} agree.",
                    "propositions": [],
                    "cross_team_questions": [],
                    "followup_requests": [],
                }
            elif req.role == "club_outside_in_reviewer":
                payload = {
                    "schema": "appsec-review/club-reviewer-observation/1",
                    "direction": "outside_in",
                    "prediction": "Bounds [0, 64).",
                    "observation_summary": f"Checked {sym_lbl}.",
                    "citations": [sym_lbl],
                    "strongest_counterevidence": "None.",
                    "counterevidence_citations": [],
                    "uncertainty_and_limits": "None.",
                    "missing_fact": None,
                    "missing_supplier": None,
                }
            else:
                payload = {
                    "schema": "appsec-review/club-reviewer-observation/1",
                    "direction": "inside_out",
                    "prediction": "Bounds [0, 64).",
                    "observation_summary": f"Checked {sym_lbl}.",
                    "citations": [sym_lbl],
                    "strongest_counterevidence": "None.",
                    "counterevidence_citations": [],
                    "uncertainty_and_limits": "None.",
                    "missing_fact": None,
                    "missing_supplier": None,
                }
            raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
            return ModelResult(proposal=json.loads(raw), input_tokens=80, output_tokens=30, raw_response=raw)

        return _fake_infer

    mgr_h = ClubManager(
        run_root=run_hybrid,
        attempt_root=attempt_hybrid,
        repository_root=REPO_ROOT,
        run_id=run_hybrid.name,
        attempt_id="attempt_0001",
        settings=hybrid_settings,
        scope=scope_h,
        core=core_h,
        infer=_infer_for(area_id_h, observed_hybrid),
    )
    res_h = mgr_h.run()
    assert res_h.board_document["areas_closed"] == 1

    sel_req = observed_hybrid["club_team_lead:select_and_frame_area"]
    rec_req = observed_hybrid["club_team_lead:reconcile_readings"]
    in_req = observed_hybrid["club_inside_out_reviewer:inside_out_reading"]

    assert sel_req.model == "gpt-6.3-astra"
    assert sel_req.task_input["capability"]["max_turns"] == 1
    assert sel_req.task_input["capability"]["max_queries"] == 0

    assert rec_req.model == "gemini-4-neon"
    assert rec_req.task_input["capability"]["max_turns"] == 1
    assert rec_req.task_input["capability"]["max_queries"] == 0
    rec_excerpts = rec_req.task_input["input"]["module_source_excerpts"]
    rec_total_chars = sum(len(item["excerpt"]) for item in rec_excerpts)
    assert 0 < rec_total_chars <= 48_000
    assert all(len(item["excerpt"]) <= 24_000 for item in rec_excerpts)

    in_excerpts = in_req.task_input["input"]["module_source_excerpts"]
    in_total_chars = sum(len(item["excerpt"]) for item in in_excerpts)
    assert in_total_chars > 30_000

    default_only_settings = replace(
        parse_independent_club_settings(base_raw),
        teams=1,
        max_concurrent_inflight_calls=2,
    )
    assert "astra" not in default_only_settings.models
    run_def = tmp_path / "runs" / "2026-12-15-0202"
    attempt_def = run_def / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_def.mkdir(parents=True, exist_ok=True)
    core_d, scope_d = _build_club_multi_file_fixture(run_def)
    observed_def: dict[str, ReviewModelRequest] = {}
    mgr_d = ClubManager(
        run_root=run_def,
        attempt_root=attempt_def,
        repository_root=REPO_ROOT,
        run_id=run_def.name,
        attempt_id="attempt_0001",
        settings=default_only_settings,
        scope=scope_d,
        core=core_d,
        infer=_infer_for(scope_d.board_items[0].area_id, observed_def),
    )
    res_d = mgr_d.run()
    assert res_d.board_document["areas_closed"] == 1
    assert (
        observed_def["club_team_lead:select_and_frame_area"].model
        == default_only_settings.models["default"].model
    )
