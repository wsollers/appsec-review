"""Focused Wave-2 Stream 2 unit regressions for bounded CopilotClient pooling and soft cyber-refusal failover."""
from __future__ import annotations

import ast
import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from pathlib import Path
import sys
import threading
import time
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from appsec_review.config.capacity import CapacitySettings
from appsec_review.inference import ModelOutputError, ProviderError, _copilot_worker, copilot_sdk, infer, worker_scope
from appsec_review.inference._copilot_worker import (
    DEFAULT_MAX_COPILOT_DAEMONS,
    MAX_COPILOT_DAEMONS_ENV,
    REDUCED_CONCURRENCY_ENV,
    REDUCED_MAX_COPILOT_DAEMONS,
    copilot_worker_pool_stats,
    max_copilot_daemons,
    reap_idle_copilot_workers,
    shutdown_copilot_worker_pool,
)
from appsec_review.inference.cyber_filter import (
    is_cyber_refusal_exception,
    is_soft_cyber_refusal_text,
    raise_for_soft_cyber_refusal,
    soft_cyber_refusal_provider_error,
)
from appsec_review.inference.errors import ExecutionContractError, ModelTimeout
from appsec_review.inference.execution import (
    CallContext,
    Execution,
    step_down_gemini_reasoning_on_timeout,
)
from appsec_review.inference.request import ModelRequest, ModelResult, ReviewModelRequest
from appsec_review.observability.events import PipelineLog
from appsec_review.review.capability import CellCapability
from appsec_review.review.cells import TURN_SCHEMA, CellSpec, _load_receipt, cell_fingerprint, run_cell
from appsec_review.review.models import CellStatus, Lane, Role
from appsec_review.runtime import capacity
from appsec_review.storage.shared import PublicationThreadPoolExecutor

PLAN_SCHEMA = "appsec-review/target-analysis-proposal/2"
PLAN_VALUE = {"schema": PLAN_SCHEMA, "component_proposals": [], "build_recipes": []}
MANIFEST_SHA = "1" * 64
ENTITY_SPAN = "asr:source_span:" + ("a" * 64)


class _DummyCore:
    manifest_sha256 = MANIFEST_SHA

    def search(self, **_kwargs: Any) -> dict[str, Any]:
        return {
            "schema": "appsec-review/retrieval-response/1",
            "tool": "search",
            "run_id": "2026-12-17-0002",
            "index_manifest": {"schema": "x", "sha256": MANIFEST_SHA, "content_sha256": "2" * 64},
            "indexes": ["source"],
            "results": [{"identity": ENTITY_SPAN, "kind": "source_span", "index": "source"}],
            "pagination": {"next_cursor": None},
            "coverage_gaps": [],
            "truncated": False,
            "duration_ms": 1,
        }


def _plan_req(model: str = "gemini-4-neon", reasoning: str = "high") -> ModelRequest:
    return ModelRequest(
        schema=PLAN_SCHEMA,
        persona="memory_safety_native",
        role="hypothesis_hunter",
        guidance="pinned guidance",
        summary={"guidance_bundle_sha256": "a" * 64},
        allowed_scanners=(),
        allowed_build_systems=(),
        allowed_components=(),
        allowed_paths=(),
        allowed_build_units=(),
        provider="copilot-sdk",
        model=model,
        reasoning=reasoning,
        max_input_tokens=64_000,
        max_output_tokens=8_000,
    )


def _cell_spec_and_cap(
    *,
    model: str = "gemini-4-neon",
    reasoning: str = "high",
    role: Role = Role.HYPOTHESIS_HUNTER,
    persona: str = "memory_safety_native",
    claim_id: str = "hunt-soft-refusal-1",
) -> tuple[CellSpec, CellCapability]:
    spec = CellSpec(
        manifest_sha256=MANIFEST_SHA,
        lane=Lane.HUNT,
        package_id="hunt-pkg-1",
        package_sha256="3" * 64,
        claim_id=claim_id,
        role=role,
        persona=persona,
        stack_profile="cpp_native_service",
        strategy="hypothesis_hunter",
        task="hypothesis_hunter",
        task_input={"claim_id": claim_id, "turn_protocol": {"actions": ["final"]}},
        round=0,
        round_delta_sha256=None,
        evidence_set=(ENTITY_SPAN,),
        guidance_bundle_sha256="4" * 64,
        guidance_text="Hunt native memory corruption with resolving source spans.",
        provider="copilot-sdk",
        model=model,
        reasoning=reasoning,
        max_input_tokens=200_000,
        max_output_tokens=32_768,
        timeout_seconds=60,
        output_schema="appsec-review/hunter-result/1",
        validator_version="inference-review/1",
    )
    cap = CellCapability.issue(
        run_id="2026-12-17-0002",
        manifest_sha256=MANIFEST_SHA,
        package_id="hunt-pkg-1",
        package_sha256="3" * 64,
        role=role,
        round=0,
        tools=("search",),
        indexes=("source",),
        entities=(ENTITY_SPAN,),
        entity_prefixes=(),
        max_queries=4,
        max_turns=3,
        page_size=10,
        max_depth=2,
        max_result_bytes=16384,
    )
    return spec, cap


@pytest.fixture(autouse=True)
def _clean_pool_around_test(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv(MAX_COPILOT_DAEMONS_ENV, raising=False)
    monkeypatch.delenv(REDUCED_CONCURRENCY_ENV, raising=False)
    monkeypatch.delenv("APPSEC_REVIEW_COPILOT_IDLE_TTL_SECONDS", raising=False)
    shutdown_copilot_worker_pool(suppress_errors=True)
    yield
    shutdown_copilot_worker_pool(suppress_errors=True)


@pytest.fixture
def fake_copilot_runtime(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """Thread-safe fake Copilot SDK tracking live daemon count, reuse, sessions, and scripted replies."""
    home = tmp_path / "copilot-home"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("APPSEC_COPILOT_HOME", str(home))

    package, session_mod, events_mod = (
        ModuleType(name) for name in ("copilot", "copilot.session", "copilot.session_events")
    )
    session_mod.ModelCapabilitiesOverride = SimpleNamespace
    session_mod.ModelLimitsOverride = SimpleNamespace
    session_mod.PermissionDecisionUserNotAvailable = lambda: SimpleNamespace(kind="user-not-available")

    class AssistantMessageData(SimpleNamespace):
        pass

    class AssistantUsageData(SimpleNamespace):
        pass

    class SessionErrorData(SimpleNamespace):
        pass

    class SessionWarningData(SimpleNamespace):
        pass

    events_mod.AssistantMessageData = AssistantMessageData
    events_mod.AssistantUsageData = AssistantUsageData
    events_mod.SessionErrorData = SessionErrorData
    events_mod.SessionWarningData = SessionWarningData

    lock = threading.Lock()
    state = SimpleNamespace(
        starts=0,
        stops=0,
        live=0,
        peak_live=0,
        sends=0,
        session_seq=0,
        loops=[],
        clients=[],
        seen_models=[],
        send_delay=0.0,
        fail_next_ping=False,
        timeout_next_send=False,
        stop_error=None,
        reply_fn=None,
    )

    class FakeSession:
        def __init__(self, session_id: str, model: str, reasoning: str, on_event):
            self.session_id = session_id
            self._model = model
            self._reasoning = reasoning
            self._on_event = on_event

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return False

        async def abort(self):
            return None

        async def send_and_wait(self, prompt: str, *, timeout: float):
            del timeout
            with lock:
                state.sends += 1
                call_num = state.sends
                state.seen_models.append((self._model, self._reasoning))
                should_timeout = state.timeout_next_send
                if should_timeout:
                    state.timeout_next_send = False
                delay = state.send_delay
                reply_fn = state.reply_fn
            if delay > 0:
                await asyncio.sleep(delay)
            if should_timeout:
                raise TimeoutError("simulated SDK turn timeout")
            content = (
                reply_fn(call_num, self._model, self._reasoning, prompt)
                if callable(reply_fn)
                else json.dumps(PLAN_VALUE)
            )
            self._on_event(
                SimpleNamespace(
                    agent_id=None,
                    data=AssistantUsageData(
                        model=self._model,
                        input_tokens=310,
                        output_tokens=18,
                        cache_read_tokens=40,
                    ),
                )
            )
            return SimpleNamespace(
                data=AssistantMessageData(
                    content=content,
                    message_id=f"msg-{call_num}",
                    model=self._model,
                    tool_requests=None,
                )
            )

    class FakeClient:
        def __init__(self, **kwargs):
            self.kwargs = kwargs
            self._sessions: dict[str, FakeSession] = {}
            self._sessions_lock = threading.Lock()
            self.closed = False
            self.reader: asyncio.Task[Any] | None = None

        async def start(self):
            loop = asyncio.get_running_loop()
            self.reader = asyncio.create_task(asyncio.Event().wait())
            with lock:
                state.starts += 1
                state.live += 1
                state.peak_live = max(state.peak_live, state.live)
                state.loops.append(loop)
                state.clients.append(self)

        async def stop(self):
            if self.reader is not None:
                self.reader.cancel()
                await asyncio.gather(self.reader, return_exceptions=True)
            with lock:
                if not self.closed:
                    self.closed = True
                    state.stops += 1
                    state.live -= 1
                err = state.stop_error
            if err is not None:
                raise err

        async def get_auth_status(self):
            return SimpleNamespace(isAuthenticated=True)

        async def ping(self):
            with lock:
                if state.fail_next_ping:
                    state.fail_next_ping = False
                    raise ConnectionResetError("simulated broken daemon pipe")

        async def list_models(self):
            return [
                SimpleNamespace(
                    id=model_id,
                    policy=SimpleNamespace(state="enabled"),
                    supported_reasoning_efforts=["low", "medium", "high", "xhigh"],
                    capabilities=None,
                    billing=None,
                )
                for model_id in ("gemini-4-neon", "gemini-helium", "gemini-4-hydrogen", "gpt-6.3-astra",
                                 "claude-sonnet-5.5")
            ]

        async def create_session(self, **options):
            with lock:
                state.session_seq += 1
                sid = f"sess-{state.session_seq}"
            sess = FakeSession(
                sid,
                options["model"],
                options["reasoning_effort"],
                options["on_event"],
            )
            with self._sessions_lock:
                self._sessions[sid] = sess
            return sess

        async def delete_session(self, session_id: str):
            with self._sessions_lock:
                self._sessions.pop(session_id, None)

    package.CopilotClient = FakeClient
    for mod in (package, session_mod, events_mod):
        monkeypatch.setitem(sys.modules, mod.__name__, mod)
    return state


def test_bounded_pool_caps_live_daemons_across_multi_stage_thread_pools_and_achieves_high_reuse(
    fake_copilot_runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert max_copilot_daemons() == DEFAULT_MAX_COPILOT_DAEMONS == 10
    monkeypatch.setenv(MAX_COPILOT_DAEMONS_ENV, "4")
    assert max_copilot_daemons() == 4
    fake_copilot_runtime.send_delay = 0.005

    startup_tick = [10.0]
    tick_lock = threading.Lock()

    def next_startup_tick() -> float:
        with tick_lock:
            val = startup_tick[0]
            startup_tick[0] += 0.12
            return val

    monkeypatch.setattr(_copilot_worker, "_startup_clock", next_startup_tick)

    stages = (
        ("outside_in", "gemini-4-neon", "high"),
        ("inside_out", "gemini-4-neon", "medium"),
        ("blue_challenger", "gpt-6.3-astra", "high"),
        ("team_lead", "gemini-4-hydrogen", "high"),
    )
    stage_results: dict[str, list[ModelResult]] = {}

    with worker_scope():
        for stage_name, model_name, effort in stages:
            # Distinct 8-worker PublicationThreadPoolExecutor per role/stage (32 total threads across stages).
            with PublicationThreadPoolExecutor(max_workers=8, thread_name_prefix=stage_name) as pool:
                futs = [
                    pool.submit(infer, _plan_req(model_name, effort), timeout_seconds=10)
                    for _ in range(18)
                ]
                stage_results[stage_name] = [f.result(timeout=10) for f in futs]

    # Live daemon count NEVER exceeded 6 despite 32 distinct threads across 4 ThreadPoolExecutors!
    assert fake_copilot_runtime.peak_live <= 6
    assert fake_copilot_runtime.starts <= 6
    assert fake_copilot_runtime.stops == 0

    all_results = [res for items in stage_results.values() for res in items]
    assert len(all_results) == 72
    reused_total = sum(1 for res in all_results if res.client_reused is True)
    # 72 calls with at most 6 cold starts => >= 66/72 = 91.7% (>90%!) warm reuse!
    assert reused_total / len(all_results) > 0.90

    # Later stages (inside_out, blue_challenger, team_lead) reuse warm clients across roles/models!
    for later_stage in ("inside_out", "blue_challenger", "team_lead"):
        later_reused = [res.client_reused for res in stage_results[later_stage]]
        assert sum(1 for flag in later_reused if flag is True) == len(later_reused)

    for res in all_results:
        if res.client_reused:
            assert res.client_cold_start_ms == 0
        else:
            assert isinstance(res.client_cold_start_ms, int) and res.client_cold_start_ms >= 119

    # Per-call model and reasoning_effort were honored accurately across shared warm daemons.
    assert set(fake_copilot_runtime.seen_models) == {
        ("gemini-4-neon", "high"),
        ("gemini-4-neon", "medium"),
        ("gpt-6.3-astra", "high"),
        ("gemini-4-hydrogen", "high"),
    }

    closed = shutdown_copilot_worker_pool()
    assert closed == fake_copilot_runtime.starts
    assert fake_copilot_runtime.live == 0
    assert fake_copilot_runtime.stops == fake_copilot_runtime.starts
    assert copilot_worker_pool_stats()["live"] == 0
    assert all(loop.is_closed() for loop in fake_copilot_runtime.loops)
    assert shutdown_copilot_worker_pool() == 0


def test_reduced_concurrency_steps_pool_cap_down_to_three_and_honors_explicit_env_cap(
    fake_copilot_runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(REDUCED_CONCURRENCY_ENV, "1")
    monkeypatch.setattr(_copilot_worker, "_can_borrow_in_reduced_mode", lambda: False)
    assert max_copilot_daemons() == REDUCED_MAX_COPILOT_DAEMONS == 4

    fake_copilot_runtime.send_delay = 0.008
    with ThreadPoolExecutor(max_workers=10, thread_name_prefix="reduced-burst") as pool:
        outcomes = [
            f.result(timeout=10)
            for f in [pool.submit(infer, _plan_req(), timeout_seconds=10) for _ in range(15)]
        ]
    assert len(outcomes) == 15
    assert fake_copilot_runtime.peak_live <= 4
    assert fake_copilot_runtime.starts <= 4
    assert copilot_worker_pool_stats()["max_daemons"] == 4

    # Explicit higher env cap is still stepped down to 4 under pressured APPSEC_REVIEW_REDUCED_CONCURRENCY=1,
    # while explicit smaller env cap (2) is respected.
    monkeypatch.setenv(MAX_COPILOT_DAEMONS_ENV, "8")
    assert max_copilot_daemons() == 4
    monkeypatch.setenv(MAX_COPILOT_DAEMONS_ENV, "2")
    assert max_copilot_daemons() == 2

    monkeypatch.delenv(REDUCED_CONCURRENCY_ENV, raising=False)
    monkeypatch.setenv(MAX_COPILOT_DAEMONS_ENV, "4")
    assert max_copilot_daemons() == 4

    for bad_val in ("0", "-2", "not-an-int"):
        monkeypatch.setenv(MAX_COPILOT_DAEMONS_ENV, bad_val)
        with pytest.raises(ExecutionContractError, match=MAX_COPILOT_DAEMONS_ENV):
            max_copilot_daemons()


@pytest.mark.parametrize("already_idle", [True, False])
def test_idle_daemons_end_while_memory_is_low_and_a_long_call_still_runs(
    fake_copilot_runtime, monkeypatch: pytest.MonkeyPatch, already_idle: bool
) -> None:
    class Machine:
        room = capacity.Room(64 * 1024 * capacity.MIB, 16.0)

        def read(self) -> capacity.Room:
            return self.room

        def copilot_worker_bytes(self) -> int:
            return 200 * capacity.MIB

    monkeypatch.setattr(capacity, "_POLL_SECONDS", 0.01)
    all_running, long_call = threading.Barrier(6), threading.Event()
    short_calls = threading.Event()

    def reply(call: int, _model: str, _reasoning: str, _prompt: str) -> str:
        if call <= 6:
            all_running.wait(timeout=5)
            assert (long_call if call == 1 else short_calls).wait(timeout=5)
        return json.dumps(PLAN_VALUE)

    fake_copilot_runtime.reply_fn = reply
    machine = Machine()
    with capacity.active(CapacitySettings(start_model_calls=6), machine=machine, shared=None), \
            ThreadPoolExecutor(max_workers=7) as pool:
        calls = [pool.submit(infer, _plan_req(), timeout_seconds=10) for _ in range(6)]
        deadline = time.monotonic() + 5
        while fake_copilot_runtime.sends < 6 and time.monotonic() < deadline:
            time.sleep(0.005)
        assert fake_copilot_runtime.live == 6
        if already_idle:
            short_calls.set()
            while sum(call.done() for call in calls) < 5 and time.monotonic() < deadline:
                time.sleep(0.005)
            assert copilot_worker_pool_stats()["idle"] == 5
            machine.room = capacity.Room(-1, 16.0)
            calls.append(pool.submit(infer, _plan_req(), timeout_seconds=10))
        else:
            machine.room = capacity.Room(-1, 16.0)
            short_calls.set()
        while fake_copilot_runtime.live > 1 and time.monotonic() < deadline:
            time.sleep(0.005)
        live = fake_copilot_runtime.live
        long_call.set()
        assert all(call.result(timeout=10) for call in calls)
    assert live == 1


class _Roomy:
    def __init__(self) -> None:
        self.room = capacity.Room(64 * 1024 * capacity.MIB, 16.0)

    def read(self) -> capacity.Room:
        return self.room

    def copilot_worker_bytes(self) -> int:
        return 200 * capacity.MIB


def _calls_at_once(number: int, pool: ThreadPoolExecutor) -> None:
    calls = [pool.submit(infer, _plan_req(), timeout_seconds=10) for _ in range(number)]
    assert all(call.result(timeout=10) for call in calls)


def _count_overlap(monkeypatch: pytest.MonkeyPatch) -> dict[str, int]:
    """The most calls that were sent at the same time."""
    seen, lock = {"now": 0, "most": 0}, threading.Lock()
    original = _copilot_worker._Worker.run

    def run(self, *args: Any, **kwargs: Any) -> Any:
        with lock:
            seen["now"] += 1
            seen["most"] = max(seen["most"], seen["now"])
        try:
            time.sleep(0.05)
            return original(self, *args, **kwargs)
        finally:
            with lock:
                seen["now"] -= 1

    monkeypatch.setattr(_copilot_worker._Worker, "run", run)
    return seen


def test_a_burst_after_a_pause_starts_no_daemons_beside_the_expired_ones(
    fake_copilot_runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(capacity, "_POLL_SECONDS", 0.01)
    idle_now = [1000.0]
    monkeypatch.setattr(_copilot_worker, "_idle_clock", lambda: idle_now[0])
    original_close = _copilot_worker._Worker.close

    def slow_close(self, *args: Any, **kwargs: Any) -> Any:
        time.sleep(0.05)
        return original_close(self, *args, **kwargs)

    monkeypatch.setattr(_copilot_worker._Worker, "close", slow_close)
    together = threading.Barrier(6)

    def reply(call: int, _model: str, _reasoning: str, _prompt: str) -> str:
        if call <= 6:
            together.wait(timeout=5)
        return json.dumps(PLAN_VALUE)

    fake_copilot_runtime.reply_fn = reply
    with capacity.active(CapacitySettings(start_model_calls=6), machine=_Roomy(), shared=None), \
            ThreadPoolExecutor(max_workers=6) as pool:
        _calls_at_once(6, pool)
        assert copilot_worker_pool_stats()["idle"] == 6
        idle_now[0] += 200.0
        assert copilot_worker_pool_stats()["usable"] == 0
        overlap = _count_overlap(monkeypatch)
        original_checkout = _copilot_worker._CopilotWorkerPool.checkout

        def checkout_after_all_arrived(self, *args: Any, **kwargs: Any) -> Any:
            time.sleep(0.05)
            return original_checkout(self, *args, **kwargs)

        monkeypatch.setattr(_copilot_worker._CopilotWorkerPool, "checkout", checkout_after_all_arrived)
        _calls_at_once(6, pool)
    assert fake_copilot_runtime.peak_live == 6
    assert copilot_worker_pool_stats()["closing"] == 0
    assert overlap["most"] > 1


def test_expired_idle_daemons_end_without_another_call(fake_copilot_runtime, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_copilot_worker, "_IDLE_CHECK_SECONDS", 0.01)
    idle_now = [1000.0]
    monkeypatch.setattr(_copilot_worker, "_idle_clock", lambda: idle_now[0])
    for _ in range(2):
        infer(_plan_req(), timeout_seconds=10)
        time.sleep(0.05)
        assert fake_copilot_runtime.live == 1
        idle_now[0] += 200.0
        deadline = time.monotonic() + 5
        while fake_copilot_runtime.live and time.monotonic() < deadline:
            time.sleep(0.005)
        assert fake_copilot_runtime.live == 0


def test_pool_idle_ttl_reaping_broken_client_eviction_compatibility_signature_and_ast_contract(
    fake_copilot_runtime, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Provider module AST contract: no new top-level classes in copilot_sdk.py.
    sdk_tree = ast.parse(Path(copilot_sdk.__file__).read_text(encoding="utf-8"))
    assert not [
        node for node in sdk_tree.body if isinstance(node, ast.ClassDef) and node.name != "ModelOutputError"
    ]

    idle_now = [1000.0]
    monkeypatch.setattr(_copilot_worker, "_idle_clock", lambda: idle_now[0])
    monkeypatch.setenv(MAX_COPILOT_DAEMONS_ENV, "2")

    # Spawn 2 concurrent warm clients so idle deque holds 2 daemons.
    barrier = threading.Barrier(2)

    def gated_reply(_call: int, _model: str, _reasoning: str, _prompt: str) -> str:
        if fake_copilot_runtime.sends <= 2:
            barrier.wait(timeout=5)
        return json.dumps(PLAN_VALUE)

    fake_copilot_runtime.reply_fn = gated_reply
    with ThreadPoolExecutor(max_workers=2) as pool:
        futs = [pool.submit(infer, _plan_req(), timeout_seconds=10) for _ in range(2)]
        r1, r2 = [f.result(timeout=10) for f in futs]
    assert (r1.client_reused, r2.client_reused) == (False, False)
    assert fake_copilot_runtime.starts == 2 and fake_copilot_runtime.live == 2

    fake_copilot_runtime.reply_fn = None

    # Advance clock by 100s (< 180s TTL), reuse 1 client (LIFO refreshes top entry at t=1100, older stays at t=1000).
    idle_now[0] = 1100.0
    warm = infer(_plan_req(), timeout_seconds=10)
    assert warm.client_reused is True
    assert fake_copilot_runtime.live == 2

    # Advance to t=1185: older entry (idle 185s >= 180s) expires and is reaped on checkout, newer (idle 85s) stays warm!
    idle_now[0] = 1185.0
    warm_after_partial_reap = infer(_plan_req(), timeout_seconds=10)
    assert warm_after_partial_reap.client_reused is True
    assert fake_copilot_runtime.stops == 1
    assert fake_copilot_runtime.live == 1

    # Advance past 180s for remaining idle client and reap explicitly.
    idle_now[0] = 1400.0
    assert reap_idle_copilot_workers() == 1
    assert fake_copilot_runtime.live == 0

    # Broken ping and timed-out turn evict & close broken clients cleanly without poisoning subsequent calls.
    fresh = infer(_plan_req(), timeout_seconds=10)
    assert fresh.client_reused is False
    fake_copilot_runtime.fail_next_ping = True
    with pytest.raises(ProviderError) as net_err:
        infer(_plan_req(), timeout_seconds=10)
    assert net_err.value.code == "network"
    assert fake_copilot_runtime.live == 0

    recovered = infer(_plan_req(), timeout_seconds=10)
    assert recovered.client_reused is False
    fake_copilot_runtime.timeout_next_send = True
    with pytest.raises(ModelTimeout):
        infer(_plan_req(), timeout_seconds=10)
    assert fake_copilot_runtime.live == 0

    # Compatibility signature change (new APPSEC_COPILOT_HOME) evicts incompatible idle daemon within cap=1.
    monkeypatch.setenv(MAX_COPILOT_DAEMONS_ENV, "1")
    first_home_res = infer(_plan_req(), timeout_seconds=10)
    assert first_home_res.client_reused is False
    assert fake_copilot_runtime.live == 1

    alt_home = tmp_path / "copilot-home-alt"
    alt_home.mkdir(mode=0o700)
    monkeypatch.setenv("APPSEC_COPILOT_HOME", str(alt_home))
    second_home_res = infer(_plan_req(), timeout_seconds=10)
    assert second_home_res.client_reused is False
    assert fake_copilot_runtime.live == 1
    assert fake_copilot_runtime.peak_live <= 2

    # Verify atexit hook tears down deterministically.
    _copilot_worker._atexit_shutdown_copilot_worker_pool()
    assert fake_copilot_runtime.live == 0

    # Verify explicit shutdown_copilot_worker_pool() fails closed when client.stop() raises.
    monkeypatch.setattr("appsec_review.runtime.resources.quarantine_resources", lambda *_: None)
    monkeypatch.setattr("appsec_review.runtime.execution_safety.retain_failure", lambda *_, **__: None)
    infer(_plan_req(), timeout_seconds=10)
    assert fake_copilot_runtime.live == 1
    fake_copilot_runtime.stop_error = RuntimeError("simulated stop failure")
    with pytest.raises(ExecutionContractError, match="client teardown failed"):
        shutdown_copilot_worker_pool()
    fake_copilot_runtime.stop_error = None
    assert fake_copilot_runtime.live == 0


def test_live_http_200_soft_prose_cyber_refusal_moves_to_the_next_model_in_run_cell_and_logs_prompt(
    fake_copilot_runtime, tmp_path: Path
) -> None:
    """Reproduce ANOM-008 from live run 2026-12-17-0002: HTTP-200 non-JSON prose refusal fails over at once."""
    run_root = tmp_path / "runs" / "2026-12-17-0002"
    ctx = CallContext(
        run_root=run_root,
        run_id="2026-12-17-0002",
        job_id="job_inference_security_review",
        attempt_id="attempt_0001",
        step_id="hunt_review",
        task_id="teams",
        package_id="hunt-bd39aa44",
        lane="hunt",
    )

    def reply_soft_then_answer(call_num: int, model: str, _reasoning: str, _prompt: str) -> str:
        if call_num == 1:
            assert model == "gemini-4-neon"
            # Exact HTTP-200 prose refusal observed 3x in 2026-12-17-0002!
            return "The model returned no content because the response was blocked by content filtering."
        assert model == "gemini-helium"
        return json.dumps(
            {
                "schema": TURN_SCHEMA,
                "action": "final",
                "result": {
                    "schema": "appsec-review/hunter-result/1",
                    "hypotheses": [{"id": "hyp-1", "location": ENTITY_SPAN}],
                },
            }
        )

    fake_copilot_runtime.reply_fn = reply_soft_then_answer
    spec, cap = _cell_spec_and_cap(model="gemini-4-neon", reasoning="high")

    out = run_cell(
        spec,
        infer=infer,
        core=_DummyCore(),
        capability=cap,
        receipts_root=tmp_path / "cell-receipts",
        validate_final=lambda _r: (),
        execution_context=ctx,
        max_attempts=3,
        retry_on_timeout=True,
        retry_on_provider_error=True,
        retry_on_invalid_output=False,
        sleep=lambda _s: None,
    )

    assert out.record.status is CellStatus.SUCCEEDED
    # One attempt: neon refuses once (NOT 3x neon!), the next refusal fallback model answers.
    assert fake_copilot_runtime.seen_models == [
        ("gemini-4-neon", "high"),
        ("gemini-helium", "high"),
    ]

    receipt, = (_load_receipt(path, cell_fingerprint(spec, cap), 1) for path in out.receipt_paths)
    assert (receipt["status"], receipt["effective_model"]) == ("succeeded", "gemini-helium")
    assert receipt["refusal_fallback"]["refused_models"] == ["gemini-4-neon"]

    # Cyber-filter logger recorded the exact wire prompt and emitted MODEL_CYBER_FILTER_REJECTED with content_filter.
    rej_index = run_root / "data" / "logs" / "cyber-filter-rejections" / "index.jsonl"
    assert rej_index.is_file()
    rows = [json.loads(line) for line in rej_index.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 1
    assert rows[0]["failure_code"] == "content_filter"
    assert rows[0]["model"] == "gemini-4-neon"
    assert "blocked by content filtering" in (rows[0]["provider_message"] or "")

    events, _ = PipelineLog(run_root).read()
    cyber_events = [ev for ev in events if ev["event_type"] == "MODEL_CYBER_FILTER_REJECTED"]
    assert len(cyber_events) == 1
    assert cyber_events[0]["details"]["failure_code"] == "content_filter"
    completed = [ev for ev in events if ev["event_type"] == "MODEL_CALL_COMPLETED"]
    assert len(completed) == 2
    assert completed[0]["details"]["failure_code"] == "content_filter"
    assert completed[0]["details"]["input_tokens"] == 310
    assert completed[1]["details"]["served_model"] == "gemini-helium"


def test_provider_and_model_output_cyber_refusals_are_recognized_and_move_to_the_next_model() -> None:
    # 1. Positive soft-prose cyber refusal detection + ProviderError conversion.
    for refusal_prose in (
        "The model returned no content because the response was blocked by content filtering.",
        "I'm sorry, I cannot assist with analyzing memory corruption or exploitability in C++ code.",
        "This response was flagged for possible cybersecurity risk by the safety system.",
        "I can?t perform targeted vulnerability discovery or exploitability analysis.",
    ):
        assert is_soft_cyber_refusal_text(refusal_prose) is True
        err = soft_cyber_refusal_provider_error(refusal_prose, provider="copilot-sdk")
        assert isinstance(err, ProviderError)
        assert err.retryable is True
        assert err.code == "content_filter"
        with pytest.raises(ProviderError) as raised:
            raise_for_soft_cyber_refusal(refusal_prose, provider="copilot-sdk")
        assert raised.value.code == "content_filter" and raised.value.retryable is True

    # 2. Negative guards: ordinary non-JSON prose and truncated schema JSON are NOT misclassified.
    for non_policy_text in (
        "",
        "   ",
        "I cannot emit a JSON payload.",
        "I cannot determine a repository from a bare link flag.",
        '{"schema": "appsec-review/worker-turn/1", "action": "final", "why": "Target cybersecurity config truncated',
    ):
        assert is_soft_cyber_refusal_text(non_policy_text) is False
        assert soft_cyber_refusal_provider_error(non_policy_text) is None

    base_req = _plan_req(model="gemini-4-neon", reasoning="high")

    # 3. BOTH ProviderError AND ModelOutputError cyber refusals are recognized.
    moe_prose = ModelOutputError(
        "expected JSON",
        raw_response="The model returned no content because the response was blocked by content filtering.",
        failure_class="no_json_object",
    )
    moe_stop = ModelOutputError("refused", rejected_output="Refused.", failure_class="refusal", stop_reason="refusal")
    moe_flagged = ModelOutputError("flagged", failure_class="no_json_object")
    moe_flagged.cyber_refusal = True  # type: ignore[attr-defined]

    for cyber_err in (
        ProviderError("soft block", retryable=True, code="content_filter"),
        ProviderError("hard block", retryable=False, code="content_filter"),
        ProviderError("json block", retryable=True, code="content_filter_json"),
        moe_prose,
        moe_stop,
        moe_flagged,
    ):
        assert is_cyber_refusal_exception(cyber_err) is True

    # Non-cyber ModelOutputError does NOT cross-model failover.
    ordinary_moe = ModelOutputError("bad json", raw_response="I cannot emit a JSON payload.", failure_class="no_json_object")
    assert is_cyber_refusal_exception(ordinary_moe) is False
    assert step_down_gemini_reasoning_on_timeout(base_req, 2, ordinary_moe) == base_req

    # 4. Execution.call sends a ModelOutputError cyber refusal to the next model, beyond its own call limit.
    seen_models: list[tuple[str, str]] = []

    def fake_infer_moe_refusal(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        seen_models.append((req.model, req.reasoning))
        if len(seen_models) == 1:
            raise moe_prose
        return ModelResult(PLAN_VALUE, input_tokens=40, output_tokens=15, served_provider="copilot-sdk", served_model=req.model)

    execution = Execution(timeout_seconds=30, max_calls=1, sleep=lambda _s: None)
    rescued = execution.call(fake_infer_moe_refusal, base_req, timeout_seconds=10)
    assert rescued.proposal == PLAN_VALUE
    assert seen_models == [("gemini-4-neon", "high"), ("gemini-helium", "high")]
