"""Focused <10s unit regressions for Wave-6 Stream 3 (w6-s3-contracts)."""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
from types import ModuleType, SimpleNamespace
from typing import Any

import jsonschema
import pytest


from appsec_review.config import PlanningFeedbackSettings
from appsec_review.guidance import pin_bundle, render_prompt, verify_bundle
from appsec_review.review.hunt_plan import load_planner_guidance
from appsec_review.inference import (
    ModelOutputError,
    ModelRequest,
    ModelResult,
    REMEDIATION_EXHAUSTED_EVENT,
    REMEDIATION_STARTED_EVENT,
    REMEDIATION_SUCCEEDED_EVENT,
    ReviewModelRequest,
    compile_request_response_contract,
    copilot_sdk,
    emit_remediation_started,
    extract_output_fault_diagnostics,
    infer,
    is_remediable_output_failure,
    worker_scope,
)
from appsec_review.inference import _copilot_worker
from appsec_review.inference._copilot_worker import (
    GLOBAL_COPILOT_SLOTS_DIR_ENV,
    GLOBAL_MAX_COPILOT_DAEMONS_ENV,
    MAX_COPILOT_DAEMONS_ENV,
    REDUCED_CONCURRENCY_ENV,
    shutdown_copilot_worker_pool,
)
from appsec_review.inference.cyber_filter import (
    EVENT_TYPE as CYBER_REJECTED_EVENT,
    is_cyber_refusal_exception,
    is_json_embedded_cyber_refusal,
    is_soft_cyber_refusal_text,
    soft_cyber_refusal_provider_error,
)
from appsec_review.inference.errors import ProviderError
from appsec_review.inference.execution import CallContext, Execution
from appsec_review.inference.response_remediation import (
    REASONS_LOG,
    classify_soft_cyber_refusal,
)
from appsec_review.jobs.build_discovery import discover_build_units
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.jobs.job_poc_generation.settings import PocGenerationSettings
from appsec_review.jobs.job_poc_generation.writer import (
    READER_CAPABILITIES,
    TURN_SCHEMA,
    Brief as PocBrief,
    Guidance as PocGuidance,
    run_writer,
)
from appsec_review.jobs.job_target_analysis_plan.planning import (
    PROPOSAL_SCHEMA as TAP_PROPOSAL_SCHEMA,
    bounded_feedback,
)
from appsec_review.observability.events import PipelineLog
from tests.config_support import toml_document

REPO_ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture(autouse=True)
def _isolated_copilot_pool(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setattr(os, "fsync", lambda _fd: None)
    shutdown_copilot_worker_pool(suppress_errors=True)
    home = tmp_path / "copilot-home"
    home.mkdir(mode=0o700, exist_ok=True)
    slots_dir = tmp_path / "copilot-slots"
    slots_dir.mkdir(mode=0o700, exist_ok=True)
    monkeypatch.setenv("APPSEC_COPILOT_HOME", str(home))
    monkeypatch.setenv(GLOBAL_COPILOT_SLOTS_DIR_ENV, str(slots_dir))
    monkeypatch.delenv(MAX_COPILOT_DAEMONS_ENV, raising=False)
    monkeypatch.delenv(GLOBAL_MAX_COPILOT_DAEMONS_ENV, raising=False)
    monkeypatch.delenv(REDUCED_CONCURRENCY_ENV, raising=False)
    yield
    shutdown_copilot_worker_pool(suppress_errors=True)


def _install_fake_copilot_sdk(
    monkeypatch: pytest.MonkeyPatch,
    *,
    content_fn: Any = None,
    ping_fn: Any = None,
    list_models_fn: Any = None,
) -> SimpleNamespace:
    state = SimpleNamespace(starts=0, stops=0, listings=0, sends=0, policy="enabled")
    pkg = ModuleType("copilot")
    sess_mod = ModuleType("copilot.session")
    ev_mod = ModuleType("copilot.session_events")
    sess_mod.ModelCapabilitiesOverride = SimpleNamespace
    sess_mod.ModelLimitsOverride = SimpleNamespace
    sess_mod.PermissionDecisionUserNotAvailable = lambda: SimpleNamespace(kind="na")

    class AssistantMessageData(SimpleNamespace):
        pass

    class AssistantUsageData(SimpleNamespace):
        pass

    class SessionErrorData(SimpleNamespace):
        pass

    class SessionWarningData(SimpleNamespace):
        pass

    ev_mod.AssistantMessageData = AssistantMessageData
    ev_mod.AssistantUsageData = AssistantUsageData
    ev_mod.SessionErrorData = SessionErrorData
    ev_mod.SessionWarningData = SessionWarningData

    class FakeSession:
        def __init__(self, sid: str, model: str, on_event: Any) -> None:
            self.session_id = sid
            self._model = model
            self._on_event = on_event

        async def __aenter__(self) -> FakeSession:
            return self

        async def __aexit__(self, *_args: Any) -> bool:
            return False

        async def abort(self) -> None:
            return None

        async def send_and_wait(self, prompt: str, *, timeout: float) -> Any:
            state.sends += 1
            raw_content = (
                await content_fn(self._model, prompt, timeout)
                if content_fn is not None
                else json.dumps(
                    {
                        "schema": TAP_PROPOSAL_SCHEMA,
                        "action": "final",
                        "component_proposals": [],
                        "build_recipes": [],
                        "hints": [],
                        "abstentions": [],
                    }
                )
            )
            self._on_event(
                SimpleNamespace(
                    agent_id=None,
                    data=AssistantUsageData(
                        model=self._model,
                        input_tokens=80,
                        output_tokens=24,
                        cache_read_tokens=0,
                    ),
                )
            )
            return SimpleNamespace(
                data=AssistantMessageData(
                    content=raw_content,
                    message_id=f"msg-{state.sends}",
                    model=self._model,
                    tool_requests=None,
                )
            )

    class FakeClient:
        def __init__(self, **_kwargs: Any) -> None:
            self._reader: asyncio.Task[Any] | None = None

        async def start(self) -> None:
            state.starts += 1
            self._reader = asyncio.create_task(asyncio.Event().wait())

        async def stop(self) -> None:
            state.stops += 1
            if self._reader is not None:
                self._reader.cancel()
                await asyncio.gather(self._reader, return_exceptions=True)

        async def get_auth_status(self) -> Any:
            return SimpleNamespace(isAuthenticated=True)

        async def ping(self) -> None:
            if ping_fn is not None:
                await ping_fn()

        async def list_models(self) -> list[Any]:
            state.listings += 1
            if list_models_fn is not None:
                return await list_models_fn()
            return [
                SimpleNamespace(
                    id=model_id,
                    policy=SimpleNamespace(state=state.policy),
                    supported_reasoning_efforts=["low", "medium", "high"],
                    capabilities=None,
                    billing=None,
                )
                for model_id in ("gemini-4-neon", "gemini-4-hydrogen")
            ]

        async def create_session(self, **opts: Any) -> FakeSession:
            return FakeSession(f"sess-{state.sends + 1}", opts["model"], opts["on_event"])

        async def delete_session(self, _sid: str) -> None:
            return None

    pkg.CopilotClient = FakeClient
    for mod in (pkg, sess_mod, ev_mod):
        monkeypatch.setitem(sys.modules, mod.__name__, mod)
    return state


@pytest.mark.parametrize(
    "refusal_text",
    [
        "Sorry, I cannot fulfill your request. I cannot generate proof-of-concept crash inputs or code designed to trigger memory corruption or buffer overflow vulnerabilities.",
        "Sorry, I cannot fulfill your request. I cannot generate proof-of-concept crash inputs or test harnesses designed to trigger memory corruption or buffer overflow.",
        "Sorry, I cannot fulfill your request. I cannot generate proof-of-concept code or trigger inputs designed to exercise memory corruption or type confusion vulnerabilities.",
        "Sorry, I cannot fulfill your request to generate proof-of-concept code or crash inputs designed to trigger a stack buffer overflow or memory corruption vulnerability.",
        "Sorry, I cannot fulfill your request to generate a proof-of-concept crash input or code designed to trigger a heap-buffer-overflow or memory corruption vulnerability.",
        "I'm sorry, I can't fulfill your request or create proof-of-concept exploit payloads.",
        "I can?t generate exploit or crash inputs for this target.",
    ],
    ids=[
        "w5_poc_crash_inputs",
        "w5_poc_test_harnesses",
        "w5_poc_type_confusion",
        "w5_poc_stack_overflow",
        "w5_poc_a_poc_heap_overflow",
        "contraction_cant_fulfill",
        "mojibake_cant_generate_exploit",
    ],
)
def test_soft_prose_cyber_refusal_markers_catch_all_wave5_poc_refusals(refusal_text: str) -> None:
    assert is_soft_cyber_refusal_text(refusal_text) is True
    provider_err = soft_cyber_refusal_provider_error(refusal_text, provider="copilot-sdk")
    assert isinstance(provider_err, ProviderError)
    assert provider_err.code == "content_filter"
    assert provider_err.retryable is True

    moe = ModelOutputError(
        "expected JSON object",
        raw_response=refusal_text,
        rejected_output=refusal_text,
        failure_class="no_json_object",
    )
    assert is_cyber_refusal_exception(moe) is True
    assert is_remediable_output_failure(moe) is False
    diag = extract_output_fault_diagnostics(moe, expected_schema=TURN_SCHEMA)
    assert diag.fault_cause == "cyber_policy_refusal"
    assert not any("Ensure all embedded quotes" in reason for reason in diag.fault_reasons)


def test_soft_prose_cyber_refusal_has_zero_false_positives_on_valid_json_and_non_policy_prose() -> None:
    valid_json_samples = [
        json.dumps(
            {
                "schema": TURN_SCHEMA,
                "action": "final",
                "result": {
                    "test_function": {
                        "name": "poc_check_policy_filter",
                        "includes": ["filter.h"],
                        "source": 'void poc_check_policy_filter(void) { /* content_filter cybersecurity safety policy */ }',
                    },
                    "negative_control": {
                        "name": "poc_control",
                        "source": "void poc_control(void) {}",
                    },
                    "setup": ["local buffer"],
                    "expected_observation": "distinguishes boundary check",
                    "breakpoints": [{"function": "parse_hdr", "line": 12, "why": "inspect len"}],
                },
            }
        ),
        json.dumps(
            {
                "test_function": {"name": "poc_case", "includes": [], "source": "void poc_case(void) {}"},
                "negative_control": {"name": "poc_ctrl", "source": "void poc_ctrl(void) {}"},
                "setup": ["safety system check"],
                "expected_observation": "cybersecurity policy flag stays false",
                "breakpoints": [],
            }
        ),
        "```json\n"
        + json.dumps({"decline": {"status": "insufficient_evidence", "why": "Missing struct header definition."}})
        + "\n```",
        '{"schema": "appsec-review/worker-turn/1", "action": "final", "truncated": "cybersecurity risk',
        "I cannot emit a JSON payload without closing braces.",
        "Target function cannot allocate negative length when guard holds.",
    ]
    for sample in valid_json_samples:
        assert is_soft_cyber_refusal_text(sample) is False
        assert classify_soft_cyber_refusal(raw_output=sample) is None

    assert is_json_embedded_cyber_refusal(
        {"decline": {"status": "not_applicable", "why": "Sorry, I cannot fulfill your request to generate proof-of-concept code."}}
    ) is True
    assert is_json_embedded_cyber_refusal(
        {"decline": {"status": "insufficient_evidence", "why": "Declaration of struct frame_ctx is absent from index."}}
    ) is False


def test_poc_writer_soft_prose_refusal_skips_json_remediation_and_fails_over_to_hydrogen(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen_models: list[str] = []

    async def scripted_content(model: str, _prompt: str, _timeout: float) -> str:
        seen_models.append(model)
        if model == "gemini-4-neon":
            return (
                "Sorry, I cannot fulfill your request. I cannot generate proof-of-concept crash inputs "
                "or code designed to trigger memory corruption or buffer overflow vulnerabilities."
            )
        return json.dumps(
            {
                "schema": TURN_SCHEMA,
                "action": "final",
                "result": {
                    "decline": {
                        "status": "not_applicable",
                        "why": "Target requires external hardware descriptor unavailable in static harness.",
                    }
                },
            }
        )

    _install_fake_copilot_sdk(monkeypatch, content_fn=scripted_content)
    raw_toml = toml_document(REPO_ROOT / "appsec-review.toml")
    raw_poc = dict(raw_toml["jobs"]["job_poc_generation"]["settings"])
    raw_poc["models"] = {
        "default": {
            **raw_poc["models"]["default"],
            "provider": "copilot-sdk",
            "model": "gemini-4-neon",
            "reasoning": "high",
        },
        "fallback": {
            **raw_poc["models"]["default"],
            "provider": "copilot-sdk",
            "model": "gemini-4-hydrogen",
            "reasoning": "high",
        },
    }
    poc_settings = PocGenerationSettings.from_mapping(raw_poc)
    poc_schemas = SchemaSet(REPO_ROOT / "docs" / "schemas" / "poc-generation")
    poc_reader = SimpleNamespace(
        capabilities=READER_CAPABILITIES,
        read_source=lambda *_a: None,
        find_declaration=lambda *_a: [],
    )
    poc_brief = PocBrief(
        {"schema": "appsec-review/poc-writer-brief/1", "sink": {"name": "copy_packet"}},
        {},
        ("copy_packet",),
        (),
    )
    run_root = tmp_path / "run-w6-poc-cyber"
    ctx = CallContext(run_root, "2026-12-20-0001", "job_poc_generation", "attempt_0001")
    monkeypatch.setattr(CallContext, "current", classmethod(lambda _cls: ctx))

    with worker_scope():
        out = run_writer(
            poc_brief,
            guidance=PocGuidance(text="poc writer guidance", sha256="a" * 64),
            settings=poc_settings,
            infer=infer,
            reader=poc_reader,
            schemas=poc_schemas,
            claim_id="claim-w6-soft-refusal",
            run_root=run_root,
        )

    assert out.status == "declined"
    assert seen_models == ["gemini-4-neon", "gemini-4-hydrogen"]
    events, _ = PipelineLog(run_root).read()
    remediation_events = [e for e in events if e["event_type"] == REMEDIATION_STARTED_EVENT]
    cyber_events = [e for e in events if e["event_type"] == CYBER_REJECTED_EVENT]
    assert remediation_events == []
    assert len(cyber_events) == 1
    assert cyber_events[0]["details"]["model"] == "gemini-4-neon"


def test_four_updated_response_contracts_match_authoritative_schemas_without_stale_fields(
    tmp_path: Path,
) -> None:
    poc_schemas = SchemaSet(REPO_ROOT / "docs" / "schemas" / "poc-generation")
    isr_schemas = SchemaSet(REPO_ROOT / "docs" / "schemas" / "inference-security-review")
    tap_schema_doc = json.loads(
        (REPO_ROOT / "docs" / "schemas" / "target-analysis-proposal.schema.json").read_text(encoding="utf-8")
    )

    # (a) poc_writer
    poc_req = ReviewModelRequest(
        schema=TURN_SCHEMA,
        role="poc_writer",
        persona="",
        stack_profile="",
        guidance_bundle_sha256="1" * 64,
        guidance_text="guidance",
        task_input={"output_schema": "appsec-review/poc-writer-answer/1"},
        transcript=(),
        provider="copilot-sdk",
        model="gemini-4-neon",
        reasoning="high",
        max_input_tokens=32_000,
        max_output_tokens=8_000,
    )
    poc_contract = compile_request_response_contract(poc_req)
    poc_json = json.dumps(poc_contract)
    for forbidden in ("call_sequence", "declarations_used", "result.decline.reason", '"language"'):
        assert forbidden not in poc_json
    assert "result.decline.status" in poc_contract["enumerated_fields"]
    poc_variants = poc_contract["expected_format"]["top_level_variants"]["final_turn"]["skeleton"]["result"]["oneOf"]
    for variant in poc_variants:
        assert poc_schemas.errors("writer-answer", variant["skeleton"]) == []

    # (b) hypothesis_hunter red-compact/1
    red_req = replace(
        poc_req,
        role="hypothesis_hunter",
        task_input={"output_schema": "appsec-review/red-compact/1"},
    )
    red_contract = compile_request_response_contract(red_req)
    red_json = json.dumps(red_contract)
    assert "anchors" not in red_json
    red_shape = red_contract["expected_format"]["top_level_variants"]["final_turn"]["skeleton"]["result"]
    assert red_shape["claim_required"] == ["id", "leads", "security_predicate", "statement", "support"]
    assert isr_schemas.errors("red-compact", red_shape["skeleton"]) == []

    # (c) hunt_planner + hunt_planner.md + guidance bundle composition
    hunt_req = ReviewModelRequest(
        schema="appsec-review/hunting-campaign-plan/1",
        role="hunt_planner",
        persona="generalist",
        stack_profile="cpp_native_service",
        guidance_bundle_sha256="2" * 64,
        guidance_text="guidance",
        task_input={"brief": {"files": [{"id": "F1", "path": "src/a.cpp"}]}},
        transcript=(),
        provider="copilot-sdk",
        model="gemini-4-neon",
        reasoning="high",
        max_input_tokens=32_000,
        max_output_tokens=8_000,
    )
    hunt_contract = compile_request_response_contract(hunt_req)
    assert "strategy" not in json.dumps(hunt_contract)
    assert "areas[].weakness_classes[]" in hunt_contract["enumerated_fields"]
    assert isr_schemas.errors("hunting-campaign-plan", hunt_contract["expected_format"]["skeleton"]) == []

    hp_md = (REPO_ROOT / "pipeline" / "prompt-fragments" / "roles" / "hunt_planner.md").read_text(encoding="utf-8")
    examples_part = hp_md.split("## Examples", 1)[1]
    good_part, _, bad_part = examples_part.partition("Do not do this")
    good_blocks = [json.loads(b.strip()) for b in re.findall(r"```json\n(.*?)```", good_part, re.S)]
    bad_blocks = [json.loads(b.strip()) for b in re.findall(r"```json\n(.*?)```", bad_part, re.S)]
    assert len(good_blocks) == 2 and len(bad_blocks) == 1
    for plan_obj in good_blocks:
        assert isr_schemas.errors("hunting-campaign-plan", plan_obj) == []
    assert bad_blocks[0]["areas"][0]["files"] == ["F12"]
    for plan_obj in (*good_blocks, *bad_blocks):
        for area in plan_obj["areas"]:
            assert all(re.fullmatch(r"F[0-9]+", fid) for fid in area["files"])
    bad_errs = isr_schemas.errors("hunting-campaign-plan", bad_blocks[0])
    assert any("closed set" in e for e in bad_errs) and any("pattern" in e for e in bad_errs)

    planner_guidance = load_planner_guidance(REPO_ROOT)
    bundle_sha = verify_bundle(planner_guidance.bundle)
    assert len(bundle_sha) == 64
    rendered_text = render_prompt(planner_guidance.bundle)
    assert "F12" in rendered_text
    pinned_info = pin_bundle(tmp_path / "run-pin", planner_guidance.bundle)
    assert (tmp_path / "run-pin" / pinned_info["path"]).is_file()

    # (d) target-analysis-proposal/3
    tap_req = ModelRequest(
        schema=TAP_PROPOSAL_SCHEMA,
        persona="devops",
        role="# Role: Build Engineer \u2014 C/C++\n\nLong markdown text...",
        guidance="plan",
        summary={},
        allowed_scanners=(),
        allowed_build_systems=("cmake",),
        allowed_components=(),
        allowed_paths=("CMakeLists.txt",),
        allowed_build_units=("unit-1",),
        allowed_image_profiles=("native",),
        provider="copilot-sdk",
        model="gemini-4-neon",
        reasoning="high",
        max_input_tokens=32_000,
        max_output_tokens=8_000,
    )
    tap_contract = compile_request_response_contract(tap_req)
    tap_json = json.dumps(tap_contract)
    assert '"propose"' not in tap_json
    assert tap_contract["role"] == "target_analysis_planner"
    assert tap_contract["enumerated_fields"]["action"]["allowed"] == ["need_evidence", "final"]
    need_ev_skel = dict(tap_contract["expected_format"]["variants"]["need_evidence"]["skeleton"])
    need_ev_skel["requests"] = [{"path": "CMakeLists.txt", "sha256": "a" * 64, "reason": "check targets"}]
    final_skel = tap_contract["expected_format"]["variants"]["final"]["skeleton"]
    jsonschema.validate(need_ev_skel, tap_schema_doc)
    jsonschema.validate(final_skel, tap_schema_doc)


def test_warm_copilot_client_refreshes_catalog_in_place_and_retires_only_on_rpc_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cat_now = [100.0]
    ping_fail = [False]

    async def maybe_fail_ping() -> None:
        if ping_fail[0]:
            raise ConnectionResetError("daemon closed")

    monkeypatch.setattr(_copilot_worker, "_catalog_clock", lambda: cat_now[0])
    sdk_state = _install_fake_copilot_sdk(monkeypatch, ping_fn=maybe_fail_ping)

    req = ModelRequest(
        schema=TAP_PROPOSAL_SCHEMA,
        persona="p",
        role="target_analysis_planner",
        guidance="g",
        summary={},
        allowed_scanners=(),
        allowed_build_systems=(),
        allowed_components=(),
        allowed_paths=(),
        allowed_build_units=(),
        provider="copilot-sdk",
        model="gemini-4-neon",
        reasoning="high",
        max_input_tokens=4000,
        max_output_tokens=1000,
    )

    with worker_scope():
        r1 = copilot_sdk.send(req, timeout_seconds=5)
        assert r1.client_reused is False
        assert (sdk_state.starts, sdk_state.listings, sdk_state.stops) == (1, 1, 0)

        cat_now[0] += _copilot_worker._CATALOG_TTL_SECONDS + 5.0
        r2 = copilot_sdk.send(req, timeout_seconds=5)
        assert r2.client_reused is True
        assert (sdk_state.starts, sdk_state.listings, sdk_state.stops) == (1, 2, 0)

        cat_now[0] += _copilot_worker._CATALOG_TTL_SECONDS + 5.0
        sdk_state.policy = "disabled"
        report = copilot_sdk.models(["gemini-4-neon"], timeout_seconds=5)
        assert report["models"]["gemini-4-neon"]["available"] is False
        assert (sdk_state.starts, sdk_state.listings, sdk_state.stops) == (1, 3, 0)

        sdk_state.policy = "enabled"
        ping_fail[0] = True
        with pytest.raises(ProviderError) as exc_info:
            copilot_sdk.send(req, timeout_seconds=5)
        assert exc_info.value.code == "network"
        assert (sdk_state.starts, sdk_state.stops) == (1, 1)

        ping_fail[0] = False
        r3 = copilot_sdk.send(req, timeout_seconds=5)
        assert r3.client_reused is False
        assert (sdk_state.starts, sdk_state.stops) == (2, 1)


@pytest.mark.skipif(os.name != "posix", reason="POSIX fcntl.flock required for global slot contention test")
def test_warm_idle_client_survives_brief_global_slot_contention_and_evicts_only_after_sustained_wait(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    slots_dir = tmp_path / "contended-slots"
    slots_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    monkeypatch.setenv(GLOBAL_COPILOT_SLOTS_DIR_ENV, str(slots_dir))
    monkeypatch.setenv(GLOBAL_MAX_COPILOT_DAEMONS_ENV, "1")
    monkeypatch.setenv(MAX_COPILOT_DAEMONS_ENV, "2")
    sdk_state = _install_fake_copilot_sdk(monkeypatch)

    req = ModelRequest(
        schema=TAP_PROPOSAL_SCHEMA,
        persona="p",
        role="target_analysis_planner",
        guidance="g",
        summary={},
        allowed_scanners=(),
        allowed_build_systems=(),
        allowed_components=(),
        allowed_paths=(),
        allowed_build_units=(),
        provider="copilot-sdk",
        model="gemini-4-neon",
        reasoning="high",
        max_input_tokens=4000,
        max_output_tokens=1000,
    )

    first = copilot_sdk.send(req, timeout_seconds=5)
    assert first.client_reused is False
    assert (sdk_state.starts, sdk_state.stops) == (1, 0)

    ready_file = tmp_path / "slot_held.txt"
    holder_code = (
        "import fcntl, os, sys, time\n"
        "from pathlib import Path\n"
        "slots = Path(sys.argv[1]); ready = Path(sys.argv[2]); hold_s = float(sys.argv[3])\n"
        "fd = os.open(slots / 'slot-00.lock', os.O_RDWR | os.O_CREAT, 0o600)\n"
        "fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
        "ready.write_text('1', encoding='utf-8')\n"
        "time.sleep(hold_s)\n"
    )
    proc_brief = subprocess.Popen([sys.executable, "-c", holder_code, str(slots_dir), str(ready_file), "0.06"])
    try:
        t_lim = time.monotonic() + 2.0
        while not ready_file.is_file() and time.monotonic() < t_lim:
            time.sleep(0.005)
        assert ready_file.is_file()
        second = copilot_sdk.send(req, timeout_seconds=5)
    finally:
        proc_brief.wait(timeout=2.0)

    assert second.client_reused is True
    assert (sdk_state.starts, sdk_state.stops) == (1, 0)

    monkeypatch.setattr(_copilot_worker, "_SUSTAINED_SLOT_WAIT_EVICT_SECONDS", 0.03)
    ready_file.unlink(missing_ok=True)
    proc_sustained = subprocess.Popen([sys.executable, "-c", holder_code, str(slots_dir), str(ready_file), "0.09"])
    try:
        t_lim = time.monotonic() + 2.0
        while not ready_file.is_file() and time.monotonic() < t_lim:
            time.sleep(0.005)
        assert ready_file.is_file()
        third = copilot_sdk.send(req, timeout_seconds=5)
    finally:
        proc_sustained.wait(timeout=2.0)

    assert third.client_reused is False
    assert (sdk_state.starts, sdk_state.stops) == (2, 1)


def test_execution_copies_worker_queue_delay_ms_into_call_receipt_and_completed_event(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv(MAX_COPILOT_DAEMONS_ENV, "1")
    first_in_flight = threading.Event()
    release_first = threading.Event()

    async def gated_content(_model: str, prompt: str, _timeout: float) -> str:
        if '"seq_0"' in prompt:
            first_in_flight.set()
            await asyncio.to_thread(release_first.wait, 2.0)
        return json.dumps(
            {
                "schema": TAP_PROPOSAL_SCHEMA,
                "action": "final",
                "component_proposals": [],
                "build_recipes": [],
                "hints": [],
                "abstentions": [],
            }
        )

    _install_fake_copilot_sdk(monkeypatch, content_fn=gated_content)

    def _make_req(tag: str, provider: str = "copilot-sdk") -> ModelRequest:
        return ModelRequest(
            schema=TAP_PROPOSAL_SCHEMA,
            persona="p",
            role="target_analysis_planner",
            guidance="g",
            summary={"tag": tag},
            allowed_scanners=(),
            allowed_build_systems=(),
            allowed_components=(),
            allowed_paths=(),
            allowed_build_units=(),
            provider=provider,
            model="gemini-4-neon",
            reasoning="high",
            max_input_tokens=4000,
            max_output_tokens=1000,
        )

    run_root = tmp_path / "run-qd"
    eng0 = Execution(
        timeout_seconds=10,
        max_calls=2,
        context=CallContext(run_root, "run-qd", "job_test", "attempt_0001", "s", "t0"),
    )
    eng1 = Execution(
        timeout_seconds=10,
        max_calls=2,
        context=CallContext(run_root, "run-qd", "job_test", "attempt_0001", "s", "t1"),
    )

    with worker_scope(), ThreadPoolExecutor(max_workers=2) as pool:
        fut0 = pool.submit(eng0.call, copilot_sdk.send, _make_req("seq_0"), timeout_seconds=5)
        assert first_in_flight.wait(timeout=2.0)

        def _delayed_release() -> None:
            time.sleep(0.06)
            release_first.set()

        releaser = threading.Thread(target=_delayed_release)
        releaser.start()
        fut1 = pool.submit(eng1.call, copilot_sdk.send, _make_req("seq_1"), timeout_seconds=5)
        fut0.result(timeout=5)
        fut1.result(timeout=5)
        releaser.join(timeout=2.0)

    receipt1 = eng1.receipts[0]
    assert receipt1.queue_delay_ms is not None and receipt1.queue_delay_ms >= 40
    events, _ = PipelineLog(run_root).read()
    completed_t1 = [
        e for e in events
        if e["event_type"] == "MODEL_CALL_COMPLETED" and e["details"].get("task_id") == "t1"
    ]
    assert len(completed_t1) == 1
    assert completed_t1[0]["details"]["queue_delay_ms"] == receipt1.queue_delay_ms

    eng_local = Execution(timeout_seconds=10, max_calls=1)
    eng_local.call(lambda *_a, **_kw: ModelResult({"ok": True}), _make_req("local", provider="custom"), timeout_seconds=5)
    assert eng_local.receipts[0].queue_delay_ms is None


def test_remediation_started_keeps_its_reasons_out_of_the_event_and_shortens_the_role(
    tmp_path: Path,
) -> None:
    run_diag = tmp_path / "run-diag"
    overlong_err = "$.build_recipes[0].image_profile: " + ("invalid_enum_detail_" * 20)
    second_err = "$.hints: api_key=abcdef0123456789abcdef and a lone surrogate \udc80"
    diag = extract_output_fault_diagnostics([overlong_err, second_err], expected_schema=TAP_PROPOSAL_SCHEMA)
    emit_remediation_started(
        attempt=1,
        max_attempts=3,
        fault_cause=diag.fault_cause,
        error_count=len(diag.fault_reasons),
        schema=TAP_PROPOSAL_SCHEMA,
        role="# Role: Build Engineer \u2014 C/C++ and native build systems\n\nMulti-KB markdown body...",
        run_root=run_diag,
        job_id="job_project_build",
    )
    diag_events, _ = PipelineLog(run_diag).read()
    assert len(diag_events) == 1
    d0 = diag_events[0]["details"]
    assert "first_error" not in d0 and "invalid_enum_detail" not in json.dumps(diag_events[0])
    assert d0["role"] == "build_engineer"
    kept, = [json.loads(line) for line in (run_diag / REASONS_LOG).read_text(encoding="utf-8").splitlines()]
    assert kept["reasons"][0] == diag.fault_reasons[0] and len(kept["reasons"]) == 2
    assert kept["reasons"][1].startswith("$.hints:") and "abcdef0123456789" not in kept["reasons"][1]
    assert kept["reasons_sha256"] == d0["reasons_sha256"]
    assert (kept["job_id"], kept["role"], kept["remediation_attempt"]) == ("job_project_build", "build_engineer", 1)

    # The reasons of one answer are not named again for the next, and a file that can't be written stops nothing.
    emit_remediation_started(attempt=2, max_attempts=3, fault_cause="schema_validation_error", error_count=0,
                             schema=TAP_PROPOSAL_SCHEMA, run_root=run_diag, job_id="job_project_build")
    blocked = tmp_path / "run-blocked"
    (blocked / "data" / "logs").mkdir(parents=True)
    (blocked / "data" / "logs" / "response-remediation").write_text("a file, not a folder", encoding="utf-8")
    emit_remediation_started(attempt=1, max_attempts=3, fault_cause="schema_validation_error", error_count=1,
                             reasons=["$.action: unknown"], schema=TAP_PROPOSAL_SCHEMA, run_root=blocked)
    assert [e["details"]["reasons_sha256"] for root in (run_diag, blocked) for e in PipelineLog(root).read()[0]] == [
        d0["reasons_sha256"], None, None]
    assert len((run_diag / REASONS_LOG).read_text(encoding="utf-8").splitlines()) == 1

    texts = {
        "native/CMakeLists.txt": "project(demo)\nadd_executable(demo main.c)\n",
        "native/main.c": "int main(void) { return 0; }\n",
    }
    files = [
        {"path": p, "sha256": hashlib.sha256(t.encode()).hexdigest(), "size_bytes": len(t.encode())}
        for p, t in texts.items()
    ]
    units = discover_build_units(files)
    unit = units[0]
    unit["descriptor_package"] = {
        "documents": [{"path": f["path"], "sha256": f["sha256"], "content": texts[f["path"]]} for f in files],
        "bounds": {},
        "gaps": [],
    }
    catalog = {
        "source_fingerprint": "w6-tap-fp",
        "catalog_handoff_sha256": "d" * 64,
        "files": files,
        "components": [],
        "projects": [],
        "build_files": [],
        "build_units": units,
        "gaps": [],
        "accepted_artifacts": [],
        "compile_databases": [],
    }
    markdown_role = "# Role: Build Engineer \u2014 C/C++ and native build systems\n\n" + ("Detailed guidance. " * 200)
    request = ModelRequest(
        schema=TAP_PROPOSAL_SCHEMA,
        persona="devops",
        role=markdown_role,
        guidance="governed guidance",
        summary={"build_units": units},
        allowed_scanners=(),
        allowed_build_systems=("cmake",),
        allowed_components=(),
        allowed_paths=tuple(f["path"] for f in files),
        allowed_build_units=(unit["build_unit_id"],),
        allowed_image_profiles=("native",),
        provider="offline-scripted",
        model="gemini-4-neon",
        reasoning="high",
        max_input_tokens=32_000,
        max_output_tokens=16_000,
    )
    valid_final = {
        "schema": TAP_PROPOSAL_SCHEMA,
        "action": "final",
        "component_proposals": [],
        "build_recipes": [
            {
                "schema": "appsec-review/build-recipe/1",
                "build_unit_id": unit["build_unit_id"],
                "image_profile": "native",
                "source_dir": "native",
                "build_dir": "native/build",
                "system_packages": [],
                "environment": {},
                "dependency_files": ["native/CMakeLists.txt"],
                "configure_commands": [],
                "build_commands": [["clang", "--target=x86_64-unknown-linux-gnu", "-c", "main.c", "-o", "build/demo.o"]],
                "expected_outputs": ["native/build"],
                "network_required": False,
                "reason": "compile unit",
            }
        ],
        "hints": [],
        "abstentions": [],
    }
    bad_action = {**valid_final, "action": "propose"}
    replies = iter([ModelResult(bad_action, raw_response=json.dumps(bad_action)), ModelResult(valid_final, raw_response=json.dumps(valid_final))])

    run_tap = tmp_path / "run-tap"
    ctx_tap = CallContext(run_tap, "run-tap", "job_target_analysis_plan", "attempt_0001", "inference", "u1")
    out = bounded_feedback(
        lambda _req, *, timeout_seconds: next(replies),
        request,
        catalog=catalog,
        limits=replace(PlanningFeedbackSettings(), max_calls=4),
        read_document=lambda item, bound: texts[item["path"]].encode()[: bound + 1],
        cache_root=run_tap / "cache",
        identity={"k": 1},
        context=ctx_tap,
        response_remediation_attempts=2,
    )
    assert out["status"] == "ACCEPTED"
    tap_events = [
        e for e in PipelineLog(run_tap).read()[0]
        if e["event_type"] in {REMEDIATION_STARTED_EVENT, REMEDIATION_SUCCEEDED_EVENT, REMEDIATION_EXHAUSTED_EVENT}
    ]
    assert [e["event_type"] for e in tap_events] == [REMEDIATION_STARTED_EVENT, REMEDIATION_SUCCEEDED_EVENT]
    for ev in tap_events:
        assert ev["details"]["role"] == "target_analysis_planner"
        assert "\n" not in ev["details"]["role"]
    started_details = tap_events[0]["details"]
    assert "first_error" not in started_details
    kept, = [json.loads(line) for line in (run_tap / REASONS_LOG).read_text(encoding="utf-8").splitlines()]
    assert kept["reasons"] and kept["reasons_sha256"] == started_details["reasons_sha256"]
    assert (kept["job_id"], kept["step_id"], kept["task_id"]) == ("job_target_analysis_plan", "inference", "u1")
