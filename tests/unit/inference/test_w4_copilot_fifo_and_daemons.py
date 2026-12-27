"""Focused <10s unit regressions for Wave-4 Stream 3 (w4-copilot-concurrency)."""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
import yaml

from appsec_review.inference import ModelResult, ReviewModelRequest, copilot_sdk, worker_scope
from appsec_review.inference import _copilot_worker
from appsec_review.inference._copilot_worker import (
    ConnectionObservation,
    DEFAULT_GLOBAL_MAX_COPILOT_DAEMONS,
    DEFAULT_MAX_COPILOT_DAEMONS,
    GLOBAL_COPILOT_SLOTS_DIR_ENV,
    GLOBAL_MAX_COPILOT_DAEMONS_ENV,
    MAX_COPILOT_DAEMONS_ENV,
    REDUCED_BORROWED_MAX_COPILOT_DAEMONS,
    REDUCED_CONCURRENCY_ENV,
    REDUCED_MAX_COPILOT_DAEMONS,
    copilot_worker_pool_stats,
    global_max_copilot_daemons,
    last_queue_delay_ms,
    max_copilot_daemons,
    shutdown_copilot_worker_pool,
)
from appsec_review.inference.errors import ModelTimeout, ProviderError
from appsec_review.inference.request import ModelRequest
from appsec_review.inference.usage import Usage
from appsec_review.jobs.job_inference_security_review.teams import (
    StreamingAdjudication,
    resolve_streaming_max_inflight,
)
from appsec_review.review.capability import CellCapability
from appsec_review.review.cells import (
    TURN_SCHEMA,
    CellSpec,
    _effective_turn_model_and_reasoning,
    run_cell,
)
from appsec_review.review.models import CellStatus, GapClass, Lane, Role

REPO_ROOT = Path(__file__).resolve().parents[3]
MANIFEST_SHA = "1" * 64
LEAD_ID = "asr:lead:" + ("a" * 64)
SPAN_1 = "asr:source_span:" + ("b" * 64)
SPAN_2 = "asr:source_span:" + ("c" * 64)
PLAN_SCHEMA = "appsec-review/target-analysis-proposal/2"
PLAN_DOC = {"schema": PLAN_SCHEMA, "component_proposals": [], "build_recipes": []}


@pytest.fixture(autouse=True)
def _clean_worker_pool(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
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
    on_send: Any = None,
    spawn_real_pipes: bool = False,
) -> SimpleNamespace:
    state = SimpleNamespace(starts=0, stops=0, popens=[], pipe_transports=[])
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

    class _FakePipeTransport:
        def __init__(self, fd_num: int) -> None:
            self.fd_num = fd_num
            self.closed = False

        def close(self) -> None:
            self.closed = True

    class _FakeSubprocessTransport:
        def __init__(self) -> None:
            self.pipes = {i: _FakePipeTransport(i) for i in (0, 1, 2)}
            self.closed = False

        def get_pipe_transport(self, fd_num: int) -> _FakePipeTransport | None:
            return self.pipes.get(fd_num)

        def close(self) -> None:
            self.closed = True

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
            if on_send is not None:
                await on_send(prompt, timeout)
            self._on_event(
                SimpleNamespace(
                    agent_id=None,
                    data=AssistantUsageData(
                        model=self._model,
                        input_tokens=100,
                        output_tokens=20,
                        cache_read_tokens=0,
                    ),
                )
            )
            return SimpleNamespace(
                data=AssistantMessageData(
                    content=json.dumps(PLAN_DOC),
                    message_id="msg-1",
                    model=self._model,
                    tool_requests=None,
                )
            )

    class FakeClient:
        def __init__(self, **_kwargs: Any) -> None:
            self._cli_process: subprocess.Popen[bytes] | None = None
            self._process: subprocess.Popen[bytes] | None = None
            self._transport: _FakeSubprocessTransport | None = None
            self._reader: asyncio.Task[Any] | None = None

        async def start(self) -> None:
            state.starts += 1
            self._reader = asyncio.create_task(asyncio.Event().wait())
            tr = _FakeSubprocessTransport()
            self._transport = tr
            state.pipe_transports.append(tr)
            if spawn_real_pipes:
                proc = subprocess.Popen(
                    [sys.executable, "-c", "import sys; sys.stdin.read()"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                self._cli_process = proc
                self._process = proc
                state.popens.append(proc)

        async def stop(self) -> None:
            state.stops += 1
            if self._reader is not None:
                self._reader.cancel()
                await asyncio.gather(self._reader, return_exceptions=True)
            proc = self._cli_process
            if proc is not None:
                if proc.stdin is not None:
                    proc.stdin.close()
                proc.terminate()
                proc.wait(timeout=2.0)
            self._cli_process = None
            self._process = None

        async def get_auth_status(self) -> Any:
            return SimpleNamespace(isAuthenticated=True)

        async def ping(self) -> None:
            return None

        async def list_models(self) -> list[Any]:
            return [
                SimpleNamespace(
                    id="gemini-4-neon",
                    policy=SimpleNamespace(state="enabled"),
                    supported_reasoning_efforts=["low", "medium", "high"],
                    capabilities=None,
                    billing=None,
                )
            ]

        async def create_session(self, **opts: Any) -> FakeSession:
            return FakeSession("s-1", opts["model"], opts["on_event"])

        async def delete_session(self, _sid: str) -> None:
            return None

    pkg.CopilotClient = FakeClient
    for mod in (pkg, sess_mod, ev_mod):
        monkeypatch.setitem(sys.modules, mod.__name__, mod)
    return state


def test_default_max_copilot_daemons_is_10_and_matches_compose_yaml() -> None:
    assert DEFAULT_MAX_COPILOT_DAEMONS == 10
    assert DEFAULT_GLOBAL_MAX_COPILOT_DAEMONS == 10
    assert max_copilot_daemons() == 10
    assert global_max_copilot_daemons() == 10

    compose_path = REPO_ROOT / "deploy" / "dagster" / "compose.yaml"
    compose = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    env = compose["services"]["code-location"]["environment"]
    assert env["APPSEC_REVIEW_MAX_COPILOT_DAEMONS"] == "${APPSEC_REVIEW_MAX_COPILOT_DAEMONS:-auto}"
    assert env["APPSEC_REVIEW_GLOBAL_MAX_COPILOT_DAEMONS"] == "${APPSEC_REVIEW_GLOBAL_MAX_COPILOT_DAEMONS:-auto}"


@pytest.mark.skipif(os.name != "posix", reason="POSIX fcntl.flock required for foreign slot locks")
def test_dynamic_reduced_mode_borrows_up_to_8_and_throttles_to_4_on_foreign_slots_or_memory(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert REDUCED_MAX_COPILOT_DAEMONS == 4
    assert REDUCED_BORROWED_MAX_COPILOT_DAEMONS == 8

    slots_dir = tmp_path / "dynamic-slots"
    slots_dir.mkdir()
    cgroup_dir = tmp_path / "cgroup"
    cgroup_dir.mkdir()
    mem_cur = cgroup_dir / "memory.current"
    mem_max = cgroup_dir / "memory.max"
    total_bytes = 20 * 1024**3
    mem_cur.write_text(f"{int(total_bytes * 0.18)}\n", encoding="utf-8")
    mem_max.write_text(f"{total_bytes}\n", encoding="utf-8")

    monkeypatch.setattr(_copilot_worker, "_CGROUP_MEMORY_DIR", cgroup_dir)
    monkeypatch.setenv(GLOBAL_COPILOT_SLOTS_DIR_ENV, str(slots_dir))
    monkeypatch.setenv(REDUCED_CONCURRENCY_ENV, "1")
    monkeypatch.setenv(MAX_COPILOT_DAEMONS_ENV, "10")

    assert max_copilot_daemons() == 8
    monkeypatch.setenv(MAX_COPILOT_DAEMONS_ENV, "6")
    assert max_copilot_daemons() == 6
    monkeypatch.setenv(MAX_COPILOT_DAEMONS_ENV, "2")
    assert max_copilot_daemons() == 2
    monkeypatch.setenv(MAX_COPILOT_DAEMONS_ENV, "10")

    mem_cur.write_text(f"{int(total_bytes * 0.65)}\n", encoding="utf-8")
    assert max_copilot_daemons() == 4
    mem_cur.write_text(f"{int(total_bytes * 0.82)}\n", encoding="utf-8")
    assert max_copilot_daemons() == 4
    mem_max.write_text("max\n", encoding="utf-8")
    assert max_copilot_daemons() == 8
    mem_max.write_text(f"{total_bytes}\n", encoding="utf-8")
    mem_cur.write_text(f"{int(total_bytes * 0.30)}\n", encoding="utf-8")
    assert max_copilot_daemons() == 8

    ready_file = tmp_path / "foreign_ready.txt"
    holder_script = (
        "import fcntl, os, sys\n"
        "from pathlib import Path\n"
        "slots = Path(sys.argv[1]); count = int(sys.argv[2]); ready = Path(sys.argv[3])\n"
        "fds = []\n"
        "for i in range(count):\n"
        "    fd = os.open(slots / f'slot-{i:02d}.lock', os.O_RDWR | os.O_CREAT, 0o600)\n"
        "    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
        "    fds.append(fd)\n"
        "ready.write_text('ok', encoding='utf-8')\n"
        "sys.stdin.read()\n"
    )
    proc2 = subprocess.Popen(
        [sys.executable, "-c", holder_script, str(slots_dir), "2", str(ready_file)],
        stdin=subprocess.PIPE,
    )
    try:
        deadline = time.monotonic() + 3.0
        while not ready_file.is_file() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert ready_file.is_file()
        assert max_copilot_daemons() == 8
    finally:
        if proc2.stdin is not None:
            proc2.stdin.close()
        proc2.wait(timeout=2.0)

    ready_file.unlink(missing_ok=True)
    proc3 = subprocess.Popen(
        [sys.executable, "-c", holder_script, str(slots_dir), "3", str(ready_file)],
        stdin=subprocess.PIPE,
    )
    try:
        deadline = time.monotonic() + 3.0
        while not ready_file.is_file() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert ready_file.is_file()
        assert max_copilot_daemons() == 4
    finally:
        if proc3.stdin is not None:
            proc3.stdin.close()
        proc3.wait(timeout=2.0)

    assert max_copilot_daemons() == 8


def test_strict_fifo_checkout_post_checkout_deadline_and_eager_pipe_fd_close(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(MAX_COPILOT_DAEMONS_ENV, "1")

    gate_first = threading.Event()
    first_entered = threading.Event()
    execution_order: list[int] = []
    order_lock = threading.Lock()

    async def scripted_send(prompt: str, _timeout: float) -> None:
        marker_idx = -1
        for idx in range(9):
            if f'"caller_{idx}"' in prompt:
                marker_idx = idx
                break
        if marker_idx == 0:
            first_entered.set()
            await asyncio.to_thread(gate_first.wait, 3.0)
        else:
            await asyncio.sleep(0.005)
        with order_lock:
            execution_order.append(marker_idx)

    sdk_state = _install_fake_copilot_sdk(monkeypatch, on_send=scripted_send, spawn_real_pipes=True)

    def make_tagged_req(idx: int) -> ModelRequest:
        return ModelRequest(
            schema=PLAN_SCHEMA,
            persona="p",
            role="r",
            guidance="g",
            summary={"tag": f"caller_{idx}"},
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

    with worker_scope(), ThreadPoolExecutor(max_workers=8) as ex:
        f0 = ex.submit(copilot_sdk.send, make_tagged_req(0), timeout_seconds=5)
        assert first_entered.wait(timeout=2.0)

        waiter_futs = []
        for idx in range(1, 7):
            expected_waiting = idx - 1
            t_wait = time.monotonic() + 1.0
            while copilot_worker_pool_stats()["waiting"] < expected_waiting and time.monotonic() < t_wait:
                time.sleep(0.002)
            waiter_futs.append(ex.submit(copilot_sdk.send, make_tagged_req(idx), timeout_seconds=5))

        t_wait = time.monotonic() + 1.0
        while copilot_worker_pool_stats()["waiting"] < 6 and time.monotonic() < t_wait:
            time.sleep(0.002)
        assert copilot_worker_pool_stats()["waiting"] == 6

        gate_first.set()
        f0.result(timeout=5)
        for fut in waiter_futs:
            fut.result(timeout=5)

    assert execution_order == [0, 1, 2, 3, 4, 5, 6]

    drained = shutdown_copilot_worker_pool()
    assert drained == 1
    assert len(sdk_state.popens) == 1
    proc = sdk_state.popens[0]
    assert proc.stdin is not None and proc.stdin.closed
    assert proc.stdout is not None and proc.stdout.closed
    assert proc.stderr is not None and proc.stderr.closed
    assert len(sdk_state.pipe_transports) == 1
    tr = sdk_state.pipe_transports[0]
    assert tr.closed is True
    assert all(p.closed for p in tr.pipes.values())

    # Post-checkout execution deadline: waiting 200ms in FIFO queue with timeout_seconds=0.15
    # still gets its full 150ms execution budget after checkout, and records queue_delay_ms!
    holder_entered = threading.Event()

    async def timed_op(label: str, sleep_sec: float, obs: ConnectionObservation) -> str:
        await _copilot_worker._connection(obs)
        if label == "holder":
            holder_entered.set()
        await asyncio.sleep(sleep_sec)
        return label

    _install_fake_copilot_sdk(monkeypatch)
    obs_holder = ConnectionObservation()
    obs_waiter = ConnectionObservation()
    obs_slow = ConnectionObservation()
    waiter_delays: list[int | None] = []

    def run_waiter() -> str:
        out = _copilot_worker._run(timed_op("waiter", 0.07, obs_waiter), 0.15)
        waiter_delays.append(last_queue_delay_ms())
        return out

    with worker_scope(), ThreadPoolExecutor(max_workers=2) as ex:
        f_hold = ex.submit(_copilot_worker._run, timed_op("holder", 0.20, obs_holder), 2.0)
        assert holder_entered.wait(timeout=2.0)
        f_wait = ex.submit(run_waiter)
        assert f_hold.result(timeout=3.0) == "holder"
        assert f_wait.result(timeout=3.0) == "waiter"

    assert obs_waiter.client_reused is True
    assert obs_waiter.queue_delay_ms is not None and obs_waiter.queue_delay_ms >= 170
    assert waiter_delays[0] is not None and waiter_delays[0] >= 170
    assert copilot_worker_pool_stats()["last_queue_delay_ms"] >= 170

    with pytest.raises(ModelTimeout):
        _copilot_worker._run(timed_op("slow", 0.25, obs_slow), 0.08)


def test_streaming_adjudication_caps_inflight_threads_to_14_with_elastic_borrowing() -> None:
    assert resolve_streaming_max_inflight(24, max_daemons=10) == 14
    assert resolve_streaming_max_inflight(24, max_daemons=8) == 12
    assert resolve_streaming_max_inflight(24, max_daemons=4) == 12
    assert resolve_streaming_max_inflight(10, max_daemons=10) == 10

    a_barrier = threading.Event()
    a_release = threading.Event()
    lock = threading.Lock()
    active_a = 0
    peak_a = 0

    def on_disc_borrow(_item: int, _h: Any) -> None:
        nonlocal active_a, peak_a
        with lock:
            active_a += 1
            peak_a = max(peak_a, active_a)
            if active_a >= 12:
                a_barrier.set()
        try:
            a_barrier.wait(timeout=1.5)
            a_release.wait(timeout=1.5)
        finally:
            with lock:
                active_a -= 1

    pipe_a = StreamingAdjudication(
        analysis_workers=8,
        judging_workers=16,
        min_reserved=2,
        poll_seconds=0.005,
        max_inflight_workers=14,
        on_discovery=on_disc_borrow,
        on_verify_refute=lambda _x, _h: None,
    )
    assert pipe_a.total_budget == 14

    def _rel_a() -> None:
        assert a_barrier.wait(timeout=1.5)
        time.sleep(0.02)
        a_release.set()

    ta = threading.Thread(target=_rel_a)
    ta.start()
    pipe_a.run(range(20))
    ta.join(timeout=2.0)
    assert peak_a == 12
    assert pipe_a.peak_active_total <= 12

    j_barrier = threading.Event()
    j_release = threading.Event()
    active_j = 0
    peak_j = 0

    def on_disc_seed(item: int, h: Any) -> None:
        for sub in range(10):
            h.submit_verify_refute((item, sub))

    def on_vr(_payload: Any, _h: Any) -> None:
        nonlocal active_j, peak_j
        with lock:
            active_j += 1
            peak_j = max(peak_j, active_j)
            if active_j >= 14:
                j_barrier.set()
        try:
            j_barrier.wait(timeout=1.5)
            j_release.wait(timeout=1.5)
        finally:
            with lock:
                active_j -= 1

    pipe_j = StreamingAdjudication(
        analysis_workers=8,
        judging_workers=16,
        min_reserved=2,
        poll_seconds=0.005,
        max_inflight_workers=14,
        on_discovery=on_disc_seed,
        on_verify_refute=on_vr,
    )

    def _rel_j() -> None:
        assert j_barrier.wait(timeout=1.5)
        time.sleep(0.02)
        j_release.set()

    tj = threading.Thread(target=_rel_j)
    tj.start()
    pipe_j.run(range(2))
    tj.join(timeout=2.0)
    assert peak_j == 14
    assert pipe_j.peak_active_total == 14


class _CountingCellCore:
    manifest_sha256 = MANIFEST_SHA

    def __init__(self) -> None:
        self.calls: list[str] = []

    def _resp(self, tool: str, eid: str) -> dict[str, Any]:
        return {
            "schema": "appsec-review/retrieval-response/1",
            "tool": tool,
            "status": "ok",
            "run_id": "2026-12-19-0001",
            "index_manifest": {"schema": "x", "sha256": MANIFEST_SHA, "content_sha256": "2" * 64},
            "indexes": ["source"],
            "results": [
                {
                    "identity": eid,
                    "kind": "source_span",
                    "index": "source",
                    "shard_id": "default",
                    "location": {"path": "src/a.c", "start_line": 1, "end_line": 5},
                }
            ],
            "pagination": {"next_cursor": None},
            "coverage_gaps": [],
            "truncated": False,
            "duration_ms": 1,
        }

    def search(self, **_kw: Any) -> dict[str, Any]:
        self.calls.append("search")
        return self._resp("search", SPAN_1)

    def read_excerpt(self, **_kw: Any) -> dict[str, Any]:
        self.calls.append("read_excerpt")
        return self._resp("read_excerpt", SPAN_2)


def _cell_spec_and_cap(
    *,
    model: str = "gemini-4-neon",
    reasoning: str = "high",
    max_turns: int = 4,
    max_output_tokens: int = 32_768,
) -> tuple[CellSpec, CellCapability]:
    spec = CellSpec(
        manifest_sha256=MANIFEST_SHA,
        lane=Lane.HUNT,
        package_id="hunt-w4-01",
        package_sha256="3" * 64,
        claim_id=None,
        role=Role.HYPOTHESIS_HUNTER,
        persona="memory_safety_native",
        stack_profile="cpp_native_service",
        strategy="sink_up",
        task="hunt/sink_up",
        task_input={"input": {"package": {}}, "lead": LEAD_ID},
        round=0,
        round_delta_sha256=None,
        evidence_set=(LEAD_ID,),
        guidance_bundle_sha256="4" * 64,
        guidance_text="Hunt.",
        provider="copilot-sdk",
        model=model,
        reasoning=reasoning,
        max_input_tokens=200_000,
        max_output_tokens=max_output_tokens,
        timeout_seconds=120,
        output_schema="appsec-review/red-discovery-result/1",
        validator_version="w4-cells/1",
    )
    cap = CellCapability.issue(
        run_id="2026-12-19-0001",
        manifest_sha256=MANIFEST_SHA,
        package_id="hunt-w4-01",
        package_sha256="3" * 64,
        role=Role.HYPOTHESIS_HUNTER,
        round=0,
        tools=("search", "read_excerpt"),
        indexes=("source",),
        entities=(LEAD_ID, SPAN_1, SPAN_2),
        entity_prefixes=(),
        max_queries=10,
        max_turns=max_turns,
        page_size=10,
        max_depth=2,
        max_result_bytes=16384,
    )
    return spec, cap


def _final_doc(eids: list[str]) -> dict[str, Any]:
    return {
        "schema": "appsec-review/red-discovery-result/1",
        "result_status": "complete",
        "proposals": [],
        "gaps": [],
        "evidence_requests": [],
        "evidence_refs": [{"entity_id": e} for e in eids],
    }


def test_cells_non_cyber_fallback_cross_fails_to_spec_model_while_cyber_stays_pinned(
    tmp_path: Path,
) -> None:
    spec, cap = _cell_spec_and_cap(model="gemini-4-neon", reasoning="high", max_turns=4)
    session_err = ProviderError("session failed", retryable=True, code="session_error")
    cyber_err = ProviderError("blocked under cyber policy", retryable=False, code="content_filter")

    assert _effective_turn_model_and_reasoning(
        spec,
        2,
        [(ModelTimeout("t1"), "gemini-4-neon"), (ModelTimeout("t2"), "gemini-4-neon")],
        base_model="gemini-4-neon",
        base_reasoning="high",
        fallback_model="gemini-4-hydrogen",
    ) == ("gemini-4-hydrogen", "medium", True)

    assert _effective_turn_model_and_reasoning(
        spec,
        1,
        [(session_err, "gemini-4-hydrogen")],
        base_model="gemini-4-hydrogen",
        base_reasoning="low",
        fallback_model="gemini-4-hydrogen",
    ) == ("gemini-4-neon", "medium", False)

    assert _effective_turn_model_and_reasoning(
        spec,
        2,
        [(session_err, "gemini-4-hydrogen"), (ModelTimeout("t2"), "gemini-4-hydrogen")],
        base_model="gemini-4-hydrogen",
        base_reasoning="high",
        fallback_model="gemini-4-hydrogen",
        spec_refused=True,
    ) == ("gemini-4-hydrogen", "low", False)
    assert _effective_turn_model_and_reasoning(
        spec,
        3,
        [
            (cyber_err, "gemini-4-neon"),
            (session_err, "gemini-4-hydrogen"),
            (ModelTimeout("t3"), "gemini-4-hydrogen"),
        ],
        base_model="gemini-4-hydrogen",
        base_reasoning="low",
        fallback_model="gemini-4-hydrogen",
        spec_refused=True,
    ) == ("gemini-4-hydrogen", "low", False)

    core = _CountingCellCore()
    dispatched: list[tuple[int, str, str, str]] = []
    t2_tries = 0
    t3_tries = 0

    def non_cyber_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        nonlocal t2_tries, t3_tries
        turn_num = (len(req.transcript) // 2) + 1
        req_sha = hashlib.sha256(
            json.dumps({"m": req.model, "r": req.reasoning, "t": turn_num}, sort_keys=True).encode()
        ).hexdigest()
        dispatched.append((turn_num, req.model, req.reasoning, req_sha))
        if turn_num == 1:
            return ModelResult(
                {"schema": TURN_SCHEMA, "action": "retrieve", "requests": [{"tool": "search", "parameters": {"query": "x"}}]},
                input_tokens=200,
                output_tokens=20,
            )
        if turn_num == 2:
            t2_tries += 1
            if t2_tries <= 2:
                raise ModelTimeout(f"Turn 2 neon timeout {t2_tries}")
            return ModelResult(
                {"schema": TURN_SCHEMA, "action": "retrieve", "requests": [{"tool": "read_excerpt", "parameters": {"identity": SPAN_1}}]},
                input_tokens=250,
                output_tokens=25,
            )
        if turn_num == 3:
            t3_tries += 1
            if t3_tries <= 2:
                raise ProviderError("Turn 3 hydrogen session_error", retryable=True, code="session_error")
            return ModelResult(
                {"schema": TURN_SCHEMA, "action": "retrieve", "requests": [{"tool": "search", "parameters": {"query": "y"}}]},
                input_tokens=300,
                output_tokens=30,
            )
        return ModelResult(
            {"schema": TURN_SCHEMA, "action": "final", "result": _final_doc([LEAD_ID, SPAN_1, SPAN_2])},
            input_tokens=350,
            output_tokens=40,
        )

    outcome = run_cell(
        spec,
        infer=non_cyber_infer,
        core=core,
        capability=cap,
        receipts_root=tmp_path / "non-cyber-crossfail",
        validate_final=lambda _d: (),
        max_attempts=4,
        retry_on_timeout=True,
        retry_on_provider_error=True,
        fallback_model="gemini-4-hydrogen",
        sleep=lambda _s: None,
    )
    assert outcome.record.status is CellStatus.SUCCEEDED
    assert core.calls == ["search", "read_excerpt", "search"]
    assert [(t, m, r) for t, m, r, _ in dispatched] == [
        (1, "gemini-4-neon", "high"),
        (2, "gemini-4-neon", "high"),
        (2, "gemini-4-neon", "medium"),
        (2, "gemini-4-hydrogen", "medium"),
        (3, "gemini-4-hydrogen", "medium"),
        (3, "gemini-4-hydrogen", "low"),
        (3, "gemini-4-neon", "medium"),
        (4, "gemini-4-hydrogen", "medium"),
    ]


def test_cells_output_token_cap_steps_reasoning_down_in_place_preserving_checkpoints(
    tmp_path: Path,
) -> None:
    core = _CountingCellCore()
    spec, cap = _cell_spec_and_cap(
        model="gemini-4-neon",
        reasoning="high",
        max_turns=3,
        max_output_tokens=32_768,
    )
    seen: list[tuple[int, str, str]] = []
    t2_tries = 0

    over_out = Usage(
        input_tokens=4_000,
        output_tokens=36_000,
        peak_input_tokens=4_000,
        peak_output_tokens=36_000,
    )

    def output_cap_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        nonlocal t2_tries
        turn_num = (len(req.transcript) // 2) + 1
        seen.append((turn_num, req.model, req.reasoning))
        if turn_num == 1:
            return ModelResult(
                {"schema": TURN_SCHEMA, "action": "retrieve", "requests": [{"tool": "search", "parameters": {"query": "buf"}}]},
                input_tokens=300,
                output_tokens=30,
            )
        if turn_num == 2:
            t2_tries += 1
            retrieve_doc = {
                "schema": TURN_SCHEMA,
                "action": "retrieve",
                "requests": [{"tool": "read_excerpt", "parameters": {"identity": SPAN_1}}],
            }
            if t2_tries <= 2:
                return over_out.to_result(retrieve_doc)
            return ModelResult(retrieve_doc, input_tokens=4_000, output_tokens=1_200)
        return ModelResult(
            {"schema": TURN_SCHEMA, "action": "final", "result": _final_doc([LEAD_ID, SPAN_1, SPAN_2])},
            input_tokens=4_500,
            output_tokens=800,
        )

    outcome = run_cell(
        spec,
        infer=output_cap_infer,
        core=core,
        capability=cap,
        receipts_root=tmp_path / "output-cap-stepdown",
        validate_final=lambda _d: (),
        max_attempts=3,
        retry_on_timeout=True,
        retry_on_provider_error=True,
        fallback_model="gemini-4-hydrogen",
        sleep=lambda _s: None,
    )
    assert outcome.record.status is CellStatus.SUCCEEDED
    assert outcome.record.attempts == 1
    assert outcome.gaps == ()
    assert core.calls == ["search", "read_excerpt"]
    assert seen == [
        (1, "gemini-4-neon", "high"),
        (2, "gemini-4-neon", "high"),
        (2, "gemini-4-neon", "medium"),
        (2, "gemini-4-neon", "low"),
        (3, "gemini-4-neon", "high"),
    ]

    over_in = Usage(
        input_tokens=220_000,
        output_tokens=500,
        peak_input_tokens=220_000,
        peak_output_tokens=500,
    )
    spec_in, cap_in = _cell_spec_and_cap(model="gemini-4-neon", reasoning="high", max_turns=2)
    in_calls = 0

    def input_cap_infer(_req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        nonlocal in_calls
        in_calls += 1
        return over_in.to_result(
            {"schema": TURN_SCHEMA, "action": "retrieve", "requests": [{"tool": "search", "parameters": {"query": "z"}}]}
        )

    out_in = run_cell(
        spec_in,
        infer=input_cap_infer,
        core=_CountingCellCore(),
        capability=cap_in,
        receipts_root=tmp_path / "input-cap-stops",
        validate_final=lambda _d: (),
        max_attempts=3,
        retry_on_timeout=True,
        sleep=lambda _s: None,
    )
    assert out_in.record.status is CellStatus.TIMED_OUT
    assert in_calls == 1
    assert any(g.gap_class is GapClass.BUDGET_GAP and "input tokens" in g.reason for g in out_in.gaps)
