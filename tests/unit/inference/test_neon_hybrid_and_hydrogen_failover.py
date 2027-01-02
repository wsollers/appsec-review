"""Unit regressions for ``copilot-prod-hybrid`` Neon routing and 3-tier Gemini -> Hydrogen failover."""
from __future__ import annotations

from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config import InferenceSecurityReviewSettings, load_config
from appsec_review.config.independent_club import IndependentClubSettings
from appsec_review.config.owasp import OwaspSettings, ReviewFlow
from appsec_review.config.remediation import RemediationPlanningSettings
from appsec_review.inference.errors import ModelOutputError, ModelTimeout, ProviderError
from appsec_review.inference.execution import (
    Execution,
    RetryPolicy,
    step_down_gemini_reasoning_on_timeout,
)
from appsec_review.inference.request import ModelRequest, ModelResult, ReviewModelRequest
from appsec_review.jobs.job_poc_generation.settings import PocGenerationSettings
from appsec_review.jobs.job_review_intake.job import configured_models
from appsec_review.review.capability import CellCapability
from appsec_review.review.cells import (
    TURN_SCHEMA,
    CellSpec,
    _Attempt,
    _effective_attempt_model_and_reasoning,
    _effective_attempt_reasoning,
    _load_receipt,
    _memo_reuse,
    cell_fingerprint,
    reuse_or_run,
    run_cell,
)
from appsec_review.review.independence import ActorRecord, model_distinct
from appsec_review.review.models import CellStatus, GapClass, Lane, Role
from appsec_review.review.result_cache import MemoPointer, memo_key
from appsec_review.storage import canonical_json, file_sha256

REPO_ROOT = Path(__file__).resolve().parents[3]
MANIFEST_SHA = "1" * 64
ENTITY_SPAN = "asr:source_span:" + ("b" * 64)


class _FakeCore:
    manifest_sha256 = MANIFEST_SHA

    def search(self, **_kwargs: Any) -> dict[str, Any]:
        return {
            "schema": "appsec-review/retrieval-response/1",
            "tool": "search",
            "run_id": "2026-12-16-0002",
            "index_manifest": {"schema": "x", "sha256": MANIFEST_SHA, "content_sha256": "2" * 64},
            "indexes": [],
            "results": [],
            "pagination": {"next_cursor": None},
            "coverage_gaps": [],
            "truncated": False,
            "duration_ms": 1,
        }


class _InMemoryMemoStore:
    available = True

    def __init__(self) -> None:
        self._items: dict[str, MemoPointer] = {}

    def get(self, key: str) -> MemoPointer | None:
        return self._items.get(key)

    def put_if_absent(self, key: str, pointer: MemoPointer) -> None:
        self._items.setdefault(key, pointer)


def _make_cell_spec_and_cap(
    *,
    provider: str = "copilot-sdk",
    model: str = "gemini-4-neon",
    reasoning: str = "high",
    round_num: int = 0,
    claim_id: str | None = "claim-neon-1",
    max_turns: int = 2,
) -> tuple[CellSpec, CellCapability]:
    spec = CellSpec(
        manifest_sha256=MANIFEST_SHA,
        lane=Lane.LEAD,
        package_id="pkg-neon-1",
        package_sha256="3" * 64,
        claim_id=claim_id,
        role=Role.BLUE_TEAM_REFUTER,
        persona="generalist",
        stack_profile="cpp_native_service",
        strategy="blue_control",
        task="blue_control",
        task_input={"claim_id": claim_id or "none", "round": round_num},
        round=round_num,
        round_delta_sha256=None if round_num == 0 else ("5" * 64),
        evidence_set=(ENTITY_SPAN,),
        guidance_bundle_sha256="4" * 64,
        guidance_text="Assess control.",
        provider=provider,
        model=model,
        reasoning=reasoning,
        max_input_tokens=200_000,
        max_output_tokens=32_768,
        timeout_seconds=360,
        output_schema="appsec-review/blue-control/1",
        validator_version="inference-review/1",
    )
    cap = CellCapability.issue(
        run_id="2026-12-16-0002",
        manifest_sha256=MANIFEST_SHA,
        package_id="pkg-neon-1",
        package_sha256="3" * 64,
        role=Role.BLUE_TEAM_REFUTER,
        round=round_num,
        tools=("search",),
        indexes=("source",),
        entities=(ENTITY_SPAN,),
        entity_prefixes=(),
        max_queries=4,
        max_turns=max_turns,
        page_size=10,
        max_depth=2,
        max_result_bytes=16384,
    )
    return spec, cap


def test_copilot_prod_hybrid_resolves_gemini_neon_and_astra_with_cross_family_distinctness() -> None:
    config = load_config(REPO_ROOT / "appsec-review.toml", profile="copilot-prod-hybrid", overlay="")
    assert config.profile == "copilot-prod-hybrid"

    resolved = json.loads(config.resolved_json)
    models = configured_models(resolved)
    assert {entry["provider"] for entry in models} == {"copilot-sdk"}
    assert {entry["model"] for entry in models} == {
        "gemini-4-neon", "claude-sonnet-5.5", "gpt-6.3-astra", "claude-haiku-5.5"}

    # Explicit Carbon reference profiles remain untouched.
    for carbon_profile in ("copilot-carbon-prod", "copilot-dev-gemini"):
        carbon_cfg = load_config(REPO_ROOT / "appsec-review.toml", profile=carbon_profile, overlay="")
        carbon_models = configured_models(json.loads(carbon_cfg.resolved_json))
        assert {entry["model"] for entry in carbon_models
                 if not entry["setting"].endswith(("models.first_check", "models.third_look", "models.second_opinion"))
                 and entry["job_id"] != "job_lean_statement_check"} == {"gemini-4-carbon"}

    # 1. OWASP: gemini-4-neon (medium, 200k/32768, 360s, retries=2) + gpt-6.3-astra reviewer
    owasp_raw = resolved["jobs"]["job_owasp_control_assessment"]["settings"]
    owasp_typed = config.job("job_owasp_control_assessment").typed_settings
    assert isinstance(owasp_typed, OwaspSettings)
    assert owasp_typed.review_flow is ReviewFlow.DIRECT
    assert owasp_raw["model"] == {
        "enabled": True,
        "provider": "copilot-sdk",
        "model": "gemini-4-neon",
        "reasoning": "medium",
        "max_input_tokens": 200_000,
        "max_output_tokens": 32_768,
        "timeout_seconds": 360,
        "retries": 2,
    }
    assert owasp_raw["models"]["reviewer"]["model"] == "gpt-6.3-astra"

    # 2 & 3. Inference Security Review: default & strong on gemini-4-neon (high, 360s); distinct verifier
    isr = config.job("job_inference_security_review").typed_settings
    assert isinstance(isr, InferenceSecurityReviewSettings)
    for prof_name in ("default", "strong"):
        prof = isr.models[prof_name]
        assert (
            prof.provider,
            prof.model,
            prof.reasoning,
            prof.max_input_tokens,
            prof.max_output_tokens,
            prof.timeout_seconds,
        ) == ("copilot-sdk", "gemini-4-neon", "high", 200_000, 32_768, 360)

    red = isr.profile_for(Role.RED_TEAM_ANALYST)
    hunter = isr.profile_for(Role.HYPOTHESIS_HUNTER)
    verifier = isr.profile_for(Role.INDEPENDENT_VERIFIER)
    assert (verifier.provider, verifier.model) == ("copilot-sdk", "claude-sonnet-5.5")
    assert isr.verifier_distinctness()["distinct"] is True
    assert model_distinct(
        ActorRecord("a-ver", verifier.provider, verifier.model, "c-ver"),
        [
            ActorRecord("a-red", red.provider, red.model, "c-red"),
            ActorRecord("a-hunt", hunter.provider, hunter.model, "c-hunt"),
            ActorRecord("a-failover", "copilot-sdk", "gemini-4-hydrogen", "c-failover"),
        ],
    ) is True

    # 4. PoC generation: gemini-4-neon (high, 200k/32768, 360s)
    poc = PocGenerationSettings.from_mapping(config.job("job_poc_generation").settings)
    assert (
        poc.writer.provider,
        poc.writer.model,
        poc.writer.reasoning,
        poc.writer.max_input_tokens,
        poc.writer.max_output_tokens,
        poc.writer.timeout_seconds,
    ) == ("copilot-sdk", "gemini-4-neon", "high", 200_000, 32_768, 360)

    # 5. Remediation planning writer: gemini-4-neon (medium, 200k/32768, 360s)
    rem = config.job("job_remediation_planning").typed_settings
    assert isinstance(rem, RemediationPlanningSettings)
    assert (
        rem.writer.provider,
        rem.writer.model,
        rem.writer.reasoning,
        rem.writer.max_input_tokens,
        rem.writer.max_output_tokens,
        rem.writer.timeout_seconds,
    ) == ("copilot-sdk", "gemini-4-neon", "medium", 200_000, 32_768, 360)

    # 6. Independent Review Club: default gemini-4-neon (high, 200k/32768, 360s) + distinct club_blue_challenger
    club = config.job("job_independent_review_club").typed_settings
    assert isinstance(club, IndependentClubSettings)
    club_default = club.models["default"]
    assert (
        club_default.provider,
        club_default.model,
        club_default.reasoning,
        club_default.max_input_tokens,
        club_default.max_output_tokens,
        club_default.timeout_seconds,
    ) == ("copilot-sdk", "gemini-4-neon", "high", 200_000, 32_768, 360)

    club_lead = club.model_for_role(Role.CLUB_TEAM_LEAD)
    club_in = club.model_for_role(Role.CLUB_INSIDE_OUT_REVIEWER)
    club_blue = club.model_for_role(Role.CLUB_BLUE_CHALLENGER)
    assert (club_lead.model, club_in.model, club_blue.model) == (
        "gemini-4-neon",
        "gemini-4-neon",
        "gpt-6.3-astra",
    )
    assert model_distinct(
        ActorRecord("a-club-blue", club_blue.provider, club_blue.model, "c-blue"),
        [
            ActorRecord("a-club-lead", club_lead.provider, club_lead.model, "c-lead"),
            ActorRecord("a-club-in", club_in.provider, club_in.model, "c-in"),
            ActorRecord("a-club-h2", "copilot-sdk", "gemini-4-hydrogen", "c-h2"),
        ],
    ) is True


def test_step_down_gemini_reasoning_on_timeout_three_tier_matrix() -> None:
    base_req = ReviewModelRequest(
        schema="appsec-review/worker-turn/1",
        role="r",
        persona="p",
        stack_profile="native",
        guidance_bundle_sha256="a" * 64,
        guidance_text="g",
        task_input={},
        transcript=(),
        provider="copilot-sdk",
        model="gemini-4-neon",
        reasoning="high",
        max_input_tokens=200_000,
        max_output_tokens=32_768,
        cell_id="cell-matrix",
    )
    query_err = ProviderError(
        "Copilot session failed during deliberation",
        retryable=True,
        code="session_error",
        provider_detail={"error_type": "query"},
    )

    for source_model in ("gemini-4-neon", "gemini-4-carbon"):
        for err in (ModelTimeout("timed out"), subprocess.TimeoutExpired("copilot", 360), query_err):
            # High / xhigh / max -> medium on Attempt 2 -> gemini-4-hydrogen (high) on Attempt 3+
            for effort in ("high", "xhigh", "max"):
                req = replace(base_req, model=source_model, reasoning=effort)
                a1 = step_down_gemini_reasoning_on_timeout(req, 1, err)
                a2 = step_down_gemini_reasoning_on_timeout(req, 2, err)
                a3 = step_down_gemini_reasoning_on_timeout(req, 3, err)
                a4 = step_down_gemini_reasoning_on_timeout(req, 4, err)
                assert (a1.model, a1.reasoning) == (source_model, effort)
                assert (a2.model, a2.reasoning) == (source_model, "medium")
                assert (a3.model, a3.reasoning) == ("gemini-4-hydrogen", "high")
                assert (a4.model, a4.reasoning) == ("gemini-4-hydrogen", "high")

            # Medium -> low on Attempt 2 -> gemini-4-hydrogen (high) on Attempt 3+
            med = replace(base_req, model=source_model, reasoning="medium")
            assert (
                step_down_gemini_reasoning_on_timeout(med, 1, err).model,
                step_down_gemini_reasoning_on_timeout(med, 1, err).reasoning,
            ) == (source_model, "medium")
            assert (
                step_down_gemini_reasoning_on_timeout(med, 2, err).model,
                step_down_gemini_reasoning_on_timeout(med, 2, err).reasoning,
            ) == (source_model, "low")
            assert (
                step_down_gemini_reasoning_on_timeout(med, 3, err).model,
                step_down_gemini_reasoning_on_timeout(med, 3, err).reasoning,
            ) == ("gemini-4-hydrogen", "high")

            # Low -> low on Attempt 2 -> gemini-4-hydrogen (high) on Attempt 3+
            low = replace(base_req, model=source_model, reasoning="low")
            assert (
                step_down_gemini_reasoning_on_timeout(low, 2, err).model,
                step_down_gemini_reasoning_on_timeout(low, 2, err).reasoning,
            ) == (source_model, "low")
            assert (
                step_down_gemini_reasoning_on_timeout(low, 3, err).model,
                step_down_gemini_reasoning_on_timeout(low, 3, err).reasoning,
            ) == ("gemini-4-hydrogen", "high")

    # Non-copilot-sdk providers, non-Gemini models, and schema/rate-limit errors never cross-model failover.
    non_copilot = replace(base_req, provider="claude-cli", model="gemini-4-neon", reasoning="high")
    assert step_down_gemini_reasoning_on_timeout(non_copilot, 3, ModelTimeout()).model == "gemini-4-neon"
    assert step_down_gemini_reasoning_on_timeout(non_copilot, 3, ModelTimeout()).reasoning == "medium"

    astra = replace(base_req, model="gpt-6.3-astra", reasoning="high")
    assert (
        step_down_gemini_reasoning_on_timeout(astra, 3, ModelTimeout()).model,
        step_down_gemini_reasoning_on_timeout(astra, 3, ModelTimeout()).reasoning,
    ) == ("gpt-6.3-astra", "high")

    assert (
        step_down_gemini_reasoning_on_timeout(base_req, 3, ModelOutputError("bad json")).model,
        step_down_gemini_reasoning_on_timeout(base_req, 3, ModelOutputError("bad json")).reasoning,
    ) == ("gemini-4-neon", "high")
    assert (
        step_down_gemini_reasoning_on_timeout(
            base_req, 3, ProviderError("rate limit", retryable=True, code="rate_limit")
        ).model
        == "gemini-4-neon"
    )


@pytest.mark.parametrize(
    ("initial_reasoning", "expected_ladder"),
    [
        (
            "high",
            [
                ("gemini-4-neon", "high"),
                ("gemini-4-neon", "medium"),
                ("gemini-4-hydrogen", "high"),
            ],
        ),
        (
            "medium",
            [
                ("gemini-4-neon", "medium"),
                ("gemini-4-neon", "low"),
                ("gemini-4-hydrogen", "high"),
            ],
        ),
    ],
    ids=["neon-high-ladder", "neon-medium-ladder"],
)
def test_execution_call_executes_three_step_ladder_without_double_stepping(
    initial_reasoning: str,
    expected_ladder: list[tuple[str, str]],
) -> None:
    base_req = ModelRequest(
        schema="fixture/1",
        persona="p",
        role="r",
        guidance="g",
        summary={},
        allowed_scanners=(),
        allowed_build_systems=(),
        allowed_components=(),
        allowed_paths=(),
        allowed_build_units=(),
        provider="copilot-sdk",
        model="gemini-4-neon",
        reasoning=initial_reasoning,
        max_input_tokens=200_000,
        max_output_tokens=32_768,
    )
    policy = RetryPolicy(3, on_timeout=True, on_provider_error=True, on_invalid_output=True)

    # 1. Direct caller passing unmutated request on each retry.
    direct_seen: list[tuple[str, str]] = []
    engine = Execution(timeout_seconds=120, max_calls=5)

    def _direct_infer(req: ModelRequest | ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        direct_seen.append((req.model, req.reasoning))
        if len(direct_seen) == 1:
            raise ModelTimeout("attempt 1 timeout")
        if len(direct_seen) == 2:
            raise ProviderError("query error", retryable=True, code="session_error")
        return ModelResult(
            {"schema": "fixture/1"},
            input_tokens=10,
            output_tokens=5,
            served_provider="copilot-sdk",
            served_model=req.model,
        )

    with pytest.raises(ModelTimeout) as err1:
        engine.call(_direct_infer, base_req, timeout_seconds=30)
    assert engine.retry(1, err1.value, policy) is True
    with pytest.raises(ProviderError) as err2:
        engine.call(_direct_infer, base_req, timeout_seconds=30, retry_count=1, retry_reason="timeout")
    assert engine.retry(2, err2.value, policy) is True
    res = engine.call(_direct_infer, base_req, timeout_seconds=30, retry_count=2, retry_reason="provider")
    assert res.served_model == "gemini-4-hydrogen"
    assert direct_seen == expected_ladder
    assert [r.requested_model for r in engine.receipts] == [m for m, _ in expected_ladder]
    assert engine.receipts[2].served_model == "gemini-4-hydrogen"

    # 2. Pre-stepping caller (like OWASP / PoC / Remediation) computing request_sha256 before engine.call:
    #    must NOT double-step high -> medium -> low on Attempt 2, and request_sha256 must match exactly.
    pre_seen: list[tuple[str, str, str]] = []
    pre_engine = Execution(timeout_seconds=120, max_calls=5)
    last_err: BaseException | None = None
    retry_reason: str | None = None
    for idx in range(3):
        stepped = step_down_gemini_reasoning_on_timeout(base_req, idx + 1, last_err)
        caller_sha = hashlib.sha256(canonical_json(asdict(stepped))).hexdigest()
        try:
            pre_engine.call(
                lambda r, **_: (
                    pre_seen.append((r.model, r.reasoning, hashlib.sha256(canonical_json(asdict(r))).hexdigest()))
                    or (
                        (_ for _ in ()).throw(ModelTimeout(f"timeout-{idx}"))
                        if len(pre_seen) < 3
                        else ModelResult({"schema": "fixture/1"}, input_tokens=10, output_tokens=5)
                    )
                ),
                stepped,
                timeout_seconds=30,
                retry_count=idx,
                retry_reason=retry_reason,
            )
        except ModelTimeout as exc:
            assert pre_engine.retry(idx + 1, exc, policy) is True
            last_err = exc
            retry_reason = "timeout"
        assert pre_engine.receipts[-1].request_sha256 == caller_sha
    assert [(m, r) for m, r, _ in pre_seen] == expected_ladder
    assert [sha for _, _, sha in pre_seen] == [r.request_sha256 for r in pre_engine.receipts]


@pytest.mark.parametrize(
    ("initial_reasoning", "expected_ladder", "expected_attempt2_reasoning", "expected_attempt3_reasoning_field"),
    [
        (
            "high",
            [
                ("gemini-4-neon", "high"),
                ("gemini-4-neon", "medium"),
                ("gemini-4-hydrogen", "high"),
            ],
            "medium",
            None,
        ),
        (
            "medium",
            [
                ("gemini-4-neon", "medium"),
                ("gemini-4-neon", "low"),
                ("gemini-4-hydrogen", "high"),
            ],
            "low",
            "high",
        ),
    ],
    ids=["cell-neon-high", "cell-neon-medium"],
)
def test_run_cell_three_step_ladder_preserves_receipt_validation_and_memo_reuse(
    tmp_path: Path,
    initial_reasoning: str,
    expected_ladder: list[tuple[str, str]],
    expected_attempt2_reasoning: str,
    expected_attempt3_reasoning_field: str | None,
) -> None:
    spec, cap = _make_cell_spec_and_cap(model="gemini-4-neon", reasoning=initial_reasoning, round_num=0)
    cell_id = cell_fingerprint(spec, cap)
    receipts_root = tmp_path / "cells"
    seen_calls: list[tuple[str, str]] = []

    # Verify _effective_attempt_reasoning backwards-compatible wrapper alongside tuple helper.
    failed_prior = _Attempt(1, status=CellStatus.TIMED_OUT, gap_class=GapClass.WORKER_GAP, reason="provider_timeout")
    failed_prior.retry_error = TimeoutError("t1")
    assert _effective_attempt_model_and_reasoning(spec, 0, ()) == expected_ladder[0]
    assert _effective_attempt_model_and_reasoning(spec, 1, (failed_prior,)) == expected_ladder[1]
    assert _effective_attempt_reasoning(spec, 1, (failed_prior,)) == expected_ladder[1][1]
    assert _effective_attempt_model_and_reasoning(spec, 2, (failed_prior, failed_prior)) == expected_ladder[2]
    assert _effective_attempt_reasoning(spec, 2, (failed_prior, failed_prior)) == "high"

    def _infer_three_attempts(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        seen_calls.append((req.model, req.reasoning))
        if len(seen_calls) == 1:
            raise TimeoutError("Attempt 1 timed out")
        if len(seen_calls) == 2:
            raise ProviderError("Attempt 2 session query error", retryable=True, code="session_error")
        return ModelResult(
            proposal={
                "schema": TURN_SCHEMA,
                "action": "final",
                "result": {"outcome": "no_claim", "citations": [ENTITY_SPAN]},
            },
            input_tokens=400,
            output_tokens=120,
            served_provider="copilot-sdk",
            served_model=req.model,
        )

    memo_store = _InMemoryMemoStore()
    memo = SimpleNamespace(run_id="2026-12-16-0002", cache=memo_store)

    outcome = reuse_or_run(
        spec,
        infer=_infer_three_attempts,
        core=_FakeCore(),
        capability=cap,
        receipts_root=receipts_root,
        validate_final=lambda _res: (),
        memo=memo,
        max_attempts=3,
        retry_on_timeout=True,
        retry_on_provider_error=True,
        backoff_seconds=(0, 0),
        sleep=lambda _s: None,
    )
    assert seen_calls == expected_ladder
    assert outcome.record.status is CellStatus.SUCCEEDED
    assert outcome.record.attempts == 3
    assert len(outcome.receipt_paths) == 3

    loaded_1 = _load_receipt(outcome.receipt_paths[0], cell_id, 1)
    loaded_2 = _load_receipt(outcome.receipt_paths[1], cell_id, 2)
    loaded_3 = _load_receipt(outcome.receipt_paths[2], cell_id, 3)

    assert loaded_1["model"] == "gemini-4-neon"
    assert "effective_model" not in loaded_1
    assert "reasoning" not in loaded_1

    assert loaded_2["model"] == "gemini-4-neon"
    assert "effective_model" not in loaded_2
    assert loaded_2["reasoning"] == expected_attempt2_reasoning

    assert loaded_3["model"] == "gemini-4-neon"
    assert loaded_3["effective_model"] == "gemini-4-hydrogen"
    assert loaded_3.get("reasoning") == expected_attempt3_reasoning_field
    assert loaded_3["turns"][0]["execution"]["requested_model"] == "gemini-4-hydrogen"
    assert loaded_3["turns"][0]["execution"]["served_model"] == "gemini-4-hydrogen"

    # 1. Own-receipt reuse on the same cell_id succeeds without invoking infer.
    own_reused = reuse_or_run(
        spec,
        infer=lambda *_a, **_kw: pytest.fail("expected own receipt reuse"),
        core=_FakeCore(),
        capability=cap,
        receipts_root=receipts_root,
        validate_final=lambda _res: (),
    )
    assert own_reused.reused is True
    assert own_reused.reuse_source == "receipt"

    # 2. Cross-cell _memo_reuse in Round 1 hits attempt-3.json cleanly because slot model matches spec.model.
    spec_r1, cap_r1 = _make_cell_spec_and_cap(model="gemini-4-neon", reasoning=initial_reasoning, round_num=1)
    cell_id_r1 = cell_fingerprint(spec_r1, cap_r1)
    assert cell_id_r1 != cell_id
    key = memo_key(spec_r1, cap_r1, "2026-12-16-0002")
    pointer = MemoPointer(cell_id, 3, file_sha256(outcome.receipt_paths[2]))

    direct_memo = _memo_reuse(
        spec_r1,
        cell_id_r1,
        cap_r1,
        receipts_root,
        pointer,
        key,
        lambda _res: (),
    )
    assert direct_memo is not None
    assert direct_memo.reused is True
    assert direct_memo.reuse_source == "memo"
    assert direct_memo.memo_status == "hit"
    reused_doc = _load_receipt(direct_memo.receipt_paths[0], cell_id_r1, 1)
    assert reused_doc["reused_from"]["attempt"] == 3
    assert reused_doc["reused_from"]["cell_id"] == cell_id


def test_run_cell_preserves_schema_retries_and_astra_across_three_attempts(tmp_path: Path) -> None:
    # 1. Schema error on Attempt 1 stays on Neon high; Timeout on Attempt 2 steps Attempt 3 to Neon medium (1st delib failure).
    spec, cap = _make_cell_spec_and_cap(model="gemini-4-neon", reasoning="high", claim_id="claim-schema-mix")
    seen_mix: list[tuple[str, str]] = []

    def _infer_mix(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        seen_mix.append((req.model, req.reasoning))
        if len(seen_mix) == 1:
            raise ModelOutputError("unparseable JSON")
        if len(seen_mix) == 2:
            raise TimeoutError("timed out")
        return ModelResult(
            proposal={
                "schema": TURN_SCHEMA,
                "action": "final",
                "result": {"outcome": "no_claim", "citations": [ENTITY_SPAN]},
            },
            input_tokens=100,
            output_tokens=50,
        )

    out_mix = run_cell(
        spec,
        infer=_infer_mix,
        core=_FakeCore(),
        capability=cap,
        receipts_root=tmp_path / "cells_mix",
        validate_final=lambda _res: (),
        max_attempts=3,
        retry_on_timeout=True,
        retry_on_provider_error=True,
        retry_on_invalid_output=True,
        backoff_seconds=(0, 0),
        sleep=lambda _s: None,
    )
    assert out_mix.record.status is CellStatus.SUCCEEDED
    assert seen_mix == [
        ("gemini-4-neon", "high"),
        ("gemini-4-neon", "high"),
        ("gemini-4-neon", "medium"),
    ]

    # 2. gpt-6.3-astra stays on gpt-6.3-astra high across all 3 timeout attempts.
    astra_spec, astra_cap = _make_cell_spec_and_cap(model="gpt-6.3-astra", reasoning="high", claim_id="claim-astra")
    seen_astra: list[tuple[str, str]] = []

    def _infer_astra(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        seen_astra.append((req.model, req.reasoning))
        if len(seen_astra) < 3:
            raise TimeoutError("transient timeout")
        return ModelResult(
            proposal={
                "schema": TURN_SCHEMA,
                "action": "final",
                "result": {"outcome": "no_claim", "citations": [ENTITY_SPAN]},
            },
            input_tokens=100,
            output_tokens=50,
        )

    out_astra = run_cell(
        astra_spec,
        infer=_infer_astra,
        core=_FakeCore(),
        capability=astra_cap,
        receipts_root=tmp_path / "cells_astra",
        validate_final=lambda _res: (),
        max_attempts=3,
        retry_on_timeout=True,
        backoff_seconds=(0, 0),
        sleep=lambda _s: None,
    )
    assert out_astra.record.status is CellStatus.SUCCEEDED
    assert seen_astra == [
        ("gpt-6.3-astra", "high"),
        ("gpt-6.3-astra", "high"),
        ("gpt-6.3-astra", "high"),
    ]
