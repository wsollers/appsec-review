"""Focused Wave-3 Stream 3 unit regressions (<10s):
1. Cross-process fcntl.flock copilot-runtime daemon slot pool + zero-deadlock idle eviction + session_error client eviction;
2. Per-turn in-place checkpoint retry in review/cells.py (Turn-k timeout step-down, sticky Hydrogen failover, Turn k+1 retry_count reset, ModelOutputError on k>1, and cell-level reset fallback);
3. 20G appsecreview-services.slice (28G root, 14g code-location), compose.yaml, host.py, and deploy/dagster/README.md parity.
"""
from __future__ import annotations

import ast
import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import runpy
import signal
import subprocess
import sys
import threading
import time
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
import yaml

from appsec_review.inference import ModelOutputError, ModelResult, ProviderError, ReviewModelRequest, _copilot_worker, copilot_sdk, infer, worker_scope
from appsec_review.inference._copilot_worker import (
    DEFAULT_GLOBAL_COPILOT_SLOTS_DIR,
    DEFAULT_GLOBAL_MAX_COPILOT_DAEMONS,
    DEFAULT_MAX_COPILOT_DAEMONS,
    GLOBAL_COPILOT_SLOTS_DIR_ENV,
    GLOBAL_MAX_COPILOT_DAEMONS_ENV,
    MAX_CONTENDED_IDLE_COPILOT_DAEMONS,
    MAX_COPILOT_DAEMONS_ENV,
    REDUCED_CONCURRENCY_ENV,
    copilot_worker_pool_stats,
    global_copilot_slots_dir,
    global_max_copilot_daemons,
    max_copilot_daemons,
    shutdown_copilot_worker_pool,
)
from appsec_review.inference.errors import ExecutionContractError, ModelTimeout
from appsec_review.inference.request import ModelRequest
from appsec_review.review import hunter_activity
from appsec_review.review.capability import CellCapability
from appsec_review.review.cells import TURN_SCHEMA, CellSpec, _load_receipt, cell_fingerprint, run_cell
from appsec_review.review.models import CellStatus, Lane, Role
from appsec_review.storage import file_sha256

REPO_ROOT = Path(__file__).resolve().parents[1]
PLAN_SCHEMA = "appsec-review/target-analysis-proposal/2"
PLAN_VALUE = {"schema": PLAN_SCHEMA, "component_proposals": [], "build_recipes": []}
MANIFEST_SHA = "1" * 64
LEAD_ID = "asr:tool_observation:" + ("a" * 64)
SPAN_1 = "asr:source_span:" + ("b" * 64)
SPAN_2 = "asr:source_span:" + ("c" * 64)
SPAN_3 = "asr:source_span:" + ("d" * 64)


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


@pytest.fixture(autouse=True)
def _isolated_worker_pool(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    slots_dir = tmp_path / "copilot-slots"
    monkeypatch.setenv(GLOBAL_COPILOT_SLOTS_DIR_ENV, str(slots_dir))
    monkeypatch.delenv(MAX_COPILOT_DAEMONS_ENV, raising=False)
    monkeypatch.delenv(GLOBAL_MAX_COPILOT_DAEMONS_ENV, raising=False)
    monkeypatch.delenv(REDUCED_CONCURRENCY_ENV, raising=False)
    monkeypatch.delenv("APPSEC_REVIEW_COPILOT_IDLE_TTL_SECONDS", raising=False)
    shutdown_copilot_worker_pool(suppress_errors=True)
    yield
    shutdown_copilot_worker_pool(suppress_errors=True)


@pytest.fixture
def fake_sdk(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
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
        clients=[],
        client_for_send=[],
        scripted_send=None,
    )

    class FakeSession:
        def __init__(self, client_obj: Any, session_id: str, model: str, reasoning: str, on_event: Any):
            self._client = client_obj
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
                state.client_for_send.append(self._client.client_id)
                hook = state.scripted_send
            if callable(hook):
                return await hook(call_num, self, events_mod, prompt)
            self._on_event(
                SimpleNamespace(
                    agent_id=None,
                    data=AssistantUsageData(
                        model=self._model,
                        input_tokens=120,
                        output_tokens=24,
                        cache_read_tokens=0,
                    ),
                )
            )
            return SimpleNamespace(
                data=AssistantMessageData(
                    content=json.dumps(PLAN_VALUE),
                    message_id=f"m-{call_num}",
                    model=self._model,
                    tool_requests=None,
                )
            )

    class FakeClient:
        def __init__(self, **_kwargs):
            self._sessions: dict[str, FakeSession] = {}
            self._sessions_lock = threading.Lock()
            self.closed = False
            self.client_id = 0
            self.reader: asyncio.Task[Any] | None = None

        async def start(self):
            self.reader = asyncio.create_task(asyncio.Event().wait())
            with lock:
                state.starts += 1
                self.client_id = state.starts
                state.live += 1
                state.peak_live = max(state.peak_live, state.live)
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

        async def get_auth_status(self):
            return SimpleNamespace(isAuthenticated=True)

        async def ping(self):
            return None

        async def list_models(self):
            return [
                SimpleNamespace(
                    id=mid,
                    policy=SimpleNamespace(state="enabled"),
                    supported_reasoning_efforts=["low", "medium", "high", "xhigh"],
                    capabilities=None,
                    billing=None,
                )
                for mid in ("gemini-4-neon", "gemini-4-hydrogen", "gpt-6.3-astra", "claude-sonnet-5.5")
            ]

        async def create_session(self, **options):
            with lock:
                state.session_seq += 1
                sid = f"s-{state.session_seq}"
            sess = FakeSession(self, sid, options["model"], options["reasoning_effort"], options["on_event"])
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


@pytest.mark.skipif(os.name != "posix", reason="POSIX fcntl.flock cross-process semantics required")
def test_cross_process_flock_daemon_semaphore_caps_multi_process_leases_and_prevents_idle_starvation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert max_copilot_daemons() == DEFAULT_MAX_COPILOT_DAEMONS == 10
    assert global_max_copilot_daemons() == DEFAULT_GLOBAL_MAX_COPILOT_DAEMONS == 10

    monkeypatch.delenv(GLOBAL_COPILOT_SLOTS_DIR_ENV, raising=False)
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    assert global_copilot_slots_dir() == Path(DEFAULT_GLOBAL_COPILOT_SLOTS_DIR)

    slots_dir = tmp_path / "shared-slots"
    monkeypatch.setenv(GLOBAL_COPILOT_SLOTS_DIR_ENV, str(slots_dir))

    monkeypatch.setenv(GLOBAL_MAX_COPILOT_DAEMONS_ENV, "0")
    assert global_max_copilot_daemons() == 0
    for invalid in ("-1", "abc"):
        monkeypatch.setenv(GLOBAL_MAX_COPILOT_DAEMONS_ENV, invalid)
        with pytest.raises(ExecutionContractError, match=GLOBAL_MAX_COPILOT_DAEMONS_ENV):
            global_max_copilot_daemons()

    # 1. Crash / SIGKILL + FD_CLOEXEC test
    ready_file = tmp_path / "holder_ready.json"
    holder_code = """
import json, os, subprocess, sys, time
from pathlib import Path
from appsec_review.inference._copilot_worker import _acquire_global_slot

l0 = _acquire_global_slot(deadline=time.monotonic() + 5.0)
l1 = _acquire_global_slot(deadline=time.monotonic() + 5.0)
assert l0 is not None and l1 is not None
gc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(2.0)"])
Path(sys.argv[1]).write_text(json.dumps({"pid": os.getpid(), "grandchild": gc.pid}), encoding="utf-8")
time.sleep(30.0)
"""
    holder_env = {
        **os.environ,
        "PYTHONPATH": str(REPO_ROOT / "src"),
        GLOBAL_COPILOT_SLOTS_DIR_ENV: str(slots_dir),
        GLOBAL_MAX_COPILOT_DAEMONS_ENV: "2",
    }
    holder_env.pop("PYTEST_CURRENT_TEST", None)
    holder = subprocess.Popen([sys.executable, "-c", holder_code, str(ready_file)], env=holder_env)
    gc_pid: int | None = None
    try:
        deadline = time.monotonic() + 4.0
        while not ready_file.is_file() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert ready_file.is_file()
        info = json.loads(ready_file.read_text(encoding="utf-8"))
        gc_pid = int(info["grandchild"])

        monkeypatch.setenv(GLOBAL_MAX_COPILOT_DAEMONS_ENV, "2")
        with pytest.raises(ModelTimeout):
            _copilot_worker._acquire_global_slot(deadline=time.monotonic() + 0.03)

        os.kill(holder.pid, signal.SIGKILL)
        holder.wait(timeout=2.0)

        reclaimed = _copilot_worker._acquire_global_slot(deadline=time.monotonic() + 1.0)
        assert reclaimed is not None
        reclaimed.release()
    finally:
        if holder.poll() is None:
            holder.kill()
            holder.wait(timeout=1.0)
        if gc_pid is not None:
            try:
                os.kill(gc_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    # 2. 3 concurrent step subprocesses (4 daemons/proc = 12 without global pool, global cap = 5)
    trace_log = tmp_path / "multiprocess_trace.jsonl"
    worker_script = tmp_path / "step_worker.py"
    worker_script.write_text(
        """from __future__ import annotations
import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import sys
import threading
import time
from types import ModuleType, SimpleNamespace

from appsec_review.inference import infer, worker_scope
from appsec_review.inference._copilot_worker import copilot_worker_pool_stats, shutdown_copilot_worker_pool
from appsec_review.inference.request import ModelRequest

SCHEMA = "appsec-review/target-analysis-proposal/2"
VAL = json.dumps({"schema": SCHEMA, "component_proposals": [], "build_recipes": []})
trace_path = Path(sys.argv[1])
proc_label = sys.argv[2]
delay_before = float(sys.argv[3])
hold_after = float(sys.argv[4])

def _log_event(kind: str, extra: dict | None = None) -> None:
    payload = {"ts": time.monotonic(), "proc": proc_label, "pid": os.getpid(), "kind": kind, **(extra or {})}
    line = (json.dumps(payload) + "\\n").encode("utf-8")
    fd = os.open(trace_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line)
    finally:
        os.close(fd)

pkg, sess_mod, ev_mod = (ModuleType(n) for n in ("copilot", "copilot.session", "copilot.session_events"))
sess_mod.ModelCapabilitiesOverride = SimpleNamespace
sess_mod.ModelLimitsOverride = SimpleNamespace
sess_mod.PermissionDecisionUserNotAvailable = lambda: SimpleNamespace(kind="na")
class AssistantMessageData(SimpleNamespace): pass
class AssistantUsageData(SimpleNamespace): pass
class SessionErrorData(SimpleNamespace): pass
class SessionWarningData(SimpleNamespace): pass
ev_mod.AssistantMessageData = AssistantMessageData
ev_mod.AssistantUsageData = AssistantUsageData
ev_mod.SessionErrorData = SessionErrorData
ev_mod.SessionWarningData = SessionWarningData

class FakeSession:
    def __init__(self, sid, model, on_event):
        self.session_id = sid
        self._model = model
        self._on_event = on_event
    async def __aenter__(self): return self
    async def __aexit__(self, *_): return False
    async def abort(self): return None
    async def send_and_wait(self, prompt, *, timeout):
        _log_event("enter")
        try:
            await asyncio.sleep(0.025)
            self._on_event(SimpleNamespace(agent_id=None, data=AssistantUsageData(model=self._model, input_tokens=10, output_tokens=5, cache_read_tokens=0)))
            return SimpleNamespace(data=AssistantMessageData(content=VAL, message_id="m", model=self._model, tool_requests=None))
        finally:
            _log_event("exit")

class FakeClient:
    def __init__(self, **_kw):
        self._sessions = {}
        self._sessions_lock = threading.Lock()
        self.reader = None
        self.closed = False
    async def start(self):
        self.reader = asyncio.create_task(asyncio.Event().wait())
        _log_event("daemon_start")
    async def stop(self):
        if self.reader is not None:
            self.reader.cancel()
            await asyncio.gather(self.reader, return_exceptions=True)
        if not self.closed:
            self.closed = True
            _log_event("daemon_stop")
    async def get_auth_status(self): return SimpleNamespace(isAuthenticated=True)
    async def ping(self): return None
    async def list_models(self):
        return [SimpleNamespace(id="gemini-4-neon", policy=SimpleNamespace(state="enabled"), supported_reasoning_efforts=["high"], capabilities=None, billing=None)]
    async def create_session(self, **opts):
        sid = f"s-{id(opts)}"
        s = FakeSession(sid, opts["model"], opts["on_event"])
        with self._sessions_lock:
            self._sessions[sid] = s
        return s
    async def delete_session(self, sid):
        with self._sessions_lock:
            self._sessions.pop(sid, None)

pkg.CopilotClient = FakeClient
for m in (pkg, sess_mod, ev_mod):
    sys.modules[m.__name__] = m

req = ModelRequest(
    schema=SCHEMA, persona="p", role="r", guidance="g", summary={},
    allowed_scanners=(), allowed_build_systems=(), allowed_components=(),
    allowed_paths=(), allowed_build_units=(),
    provider="copilot-sdk", model="gemini-4-neon", reasoning="high",
    max_input_tokens=1000, max_output_tokens=200,
)

if delay_before > 0:
    time.sleep(delay_before)

with worker_scope():
    with ThreadPoolExecutor(max_workers=6) as ex:
        futs = [ex.submit(infer, req, timeout_seconds=10) for _ in range(10)]
        for f in futs:
            assert f.result(timeout=10).proposal["schema"] == SCHEMA
    stats_after = copilot_worker_pool_stats()
    _log_event("post_burst_stats", {"stats": stats_after})
    if hold_after > 0:
        time.sleep(hold_after)

shutdown_copilot_worker_pool()
""",
        encoding="utf-8",
    )

    copilot_home = tmp_path / "mp-copilot-home"
    copilot_home.mkdir(mode=0o700)
    mp_slots = tmp_path / "mp-slots"
    mp_env = {
        **os.environ,
        "PYTHONPATH": str(REPO_ROOT / "src"),
        "APPSEC_COPILOT_HOME": str(copilot_home),
        GLOBAL_COPILOT_SLOTS_DIR_ENV: str(mp_slots),
        MAX_COPILOT_DAEMONS_ENV: "4",
        GLOBAL_MAX_COPILOT_DAEMONS_ENV: "5",
    }
    mp_env.pop("PYTEST_CURRENT_TEST", None)

    procs = [
        subprocess.Popen([sys.executable, str(worker_script), str(trace_log), "proc-A", "0.0", "0.45"], env=mp_env),
        subprocess.Popen([sys.executable, str(worker_script), str(trace_log), "proc-B", "0.02", "0.0"], env=mp_env),
        subprocess.Popen([sys.executable, str(worker_script), str(trace_log), "proc-C", "0.04", "0.0"], env=mp_env),
    ]
    for p in procs:
        rc = p.wait(timeout=8.0)
        assert rc == 0

    events = [json.loads(line) for line in trace_log.read_text(encoding="utf-8").splitlines() if line.strip()]
    events.sort(key=lambda row: row["ts"])
    active = 0
    peak_active = 0
    enters = 0
    for ev in events:
        if ev["kind"] == "enter":
            active += 1
            enters += 1
            peak_active = max(peak_active, active)
        elif ev["kind"] == "exit":
            active -= 1
    assert enters == 30
    assert peak_active <= 5, f"expected global flock pool to cap active calls <= 5, observed {peak_active}"

    contended_stats = [ev["stats"] for ev in events if ev["kind"] == "post_burst_stats"]
    assert len(contended_stats) == 3
    assert any(st["idle"] <= MAX_CONTENDED_IDLE_COPILOT_DAEMONS for st in contended_stats)


def test_session_error_taints_and_evicts_wedged_copilot_daemon_before_next_retry(
    fake_sdk: SimpleNamespace,
) -> None:
    sdk_tree = ast.parse(Path(copilot_sdk.__file__).read_text(encoding="utf-8"))
    assert not [
        node for node in sdk_tree.body if isinstance(node, ast.ClassDef) and node.name != "ModelOutputError"
    ]

    async def scripted(call_num: int, sess: Any, events_mod: Any, _prompt: str) -> Any:
        if call_num == 2:
            sess._on_event(
                SimpleNamespace(
                    agent_id=None,
                    data=events_mod.SessionErrorData(
                        error_type="query",
                        message="No response was returned",
                    ),
                )
            )
            raise RuntimeError("Session error: No response was returned")
        if call_num == 4:
            sess._on_event(
                SimpleNamespace(
                    agent_id=None,
                    data=events_mod.SessionErrorData(
                        error_type="query",
                        message="No response was returned",
                    ),
                )
            )
            return None
        sess._on_event(
            SimpleNamespace(
                agent_id=None,
                data=events_mod.AssistantUsageData(
                    model=sess._model,
                    input_tokens=100,
                    output_tokens=20,
                    cache_read_tokens=0,
                ),
            )
        )
        return SimpleNamespace(
            data=events_mod.AssistantMessageData(
                content=json.dumps(PLAN_VALUE),
                message_id=f"m-{call_num}",
                model=sess._model,
                tool_requests=None,
            )
        )

    fake_sdk.scripted_send = scripted

    with worker_scope():
        r1 = copilot_sdk.send(_plan_req(), timeout_seconds=5)
        assert r1.client_reused is False
        assert fake_sdk.client_for_send == [1]
        assert copilot_worker_pool_stats()["idle"] == 1

        with pytest.raises(ProviderError) as err2:
            copilot_sdk.send(_plan_req(), timeout_seconds=5)
        assert err2.value.code == "session_error"
        assert err2.value.retryable is True
        assert err2.value.client_reused is True
        assert copilot_worker_pool_stats()["live"] == 0
        assert fake_sdk.stops == 1

        r3 = copilot_sdk.send(_plan_req(), timeout_seconds=5)
        assert r3.client_reused is False
        assert fake_sdk.client_for_send == [1, 1, 2]
        assert copilot_worker_pool_stats()["idle"] == 1

        with pytest.raises(ProviderError) as err4:
            copilot_sdk.send(_plan_req(), timeout_seconds=5)
        assert err4.value.code == "session_error"
        assert err4.value.retryable is True
        assert copilot_worker_pool_stats()["live"] == 0
        assert fake_sdk.stops == 2

        r5 = copilot_sdk.send(_plan_req(), timeout_seconds=5)
        assert r5.client_reused is False
        assert fake_sdk.client_for_send == [1, 1, 2, 2, 3]


class _CountingCore:
    manifest_sha256 = MANIFEST_SHA

    def __init__(self) -> None:
        self.tool_calls: list[str] = []

    def _envelope(self, tool: str, entity_id: str) -> dict[str, Any]:
        return {
            "schema": "appsec-review/retrieval-response/1",
            "tool": tool,
            "status": "ok",
            "run_id": "2026-12-18-0001",
            "index_manifest": {"schema": "x", "sha256": MANIFEST_SHA, "content_sha256": "2" * 64},
            "indexes": ["source"],
            "results": [
                {
                    "identity": entity_id,
                    "kind": "source_span",
                    "index": "source",
                    "shard_id": "default",
                    "location": {"path": "src/net.c", "start_line": 10, "end_line": 20},
                }
            ],
            "pagination": {"next_cursor": None},
            "coverage_gaps": [],
            "truncated": False,
            "duration_ms": 1,
        }

    def search(self, **_kwargs: Any) -> dict[str, Any]:
        self.tool_calls.append("search")
        return self._envelope("search", SPAN_1)

    def read_excerpt(self, **_kwargs: Any) -> dict[str, Any]:
        self.tool_calls.append("read_excerpt")
        return self._envelope("read_excerpt", SPAN_2)

    def find(self, **_kwargs: Any) -> dict[str, Any]:
        self.tool_calls.append("find")
        return self._envelope("find", SPAN_3)


def _hunter_spec_and_cap(*, max_turns: int = 4, claim_id: str | None = None) -> tuple[CellSpec, CellCapability]:
    spec = CellSpec(
        manifest_sha256=MANIFEST_SHA,
        lane=Lane.HUNT,
        package_id="hunt-mem-01",
        package_sha256="3" * 64,
        claim_id=claim_id,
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
        guidance_text="Hunt native memory corruption.",
        provider="copilot-sdk",
        model="gemini-4-neon",
        reasoning="high",
        max_input_tokens=200_000,
        max_output_tokens=32_768,
        timeout_seconds=120,
        output_schema="appsec-review/red-discovery-result/1",
        validator_version="w3-cells/1",
    )
    cap = CellCapability.issue(
        run_id="2026-12-18-0001",
        manifest_sha256=MANIFEST_SHA,
        package_id="hunt-mem-01",
        package_sha256="3" * 64,
        role=Role.HYPOTHESIS_HUNTER,
        round=0,
        tools=("search", "read_excerpt", "find"),
        indexes=("source",),
        entities=(LEAD_ID, SPAN_1, SPAN_2, SPAN_3),
        entity_prefixes=(),
        max_queries=12,
        max_turns=max_turns,
        page_size=10,
        max_depth=2,
        max_result_bytes=16384,
    )
    return spec, cap


def _hunter_final_payload(entity_ids: list[str]) -> dict[str, Any]:
    return {
        "schema": "appsec-review/red-discovery-result/1",
        "result_status": "complete",
        "proposals": [],
        "gaps": [],
        "evidence_requests": [],
        "evidence_refs": [{"entity_id": eid} for eid in entity_ids],
    }


def test_cells_turn_k_timeout_retries_in_place_from_checkpoint_with_stepdown_sticky_hydrogen_and_turn4_reset(
    tmp_path: Path,
) -> None:
    core = _CountingCore()
    spec, cap = _hunter_spec_and_cap(max_turns=4)
    dispatched: list[tuple[int, str, str, int]] = []
    turn3_tries = 0
    turn4_tries = 0

    def scripted_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        nonlocal turn3_tries, turn4_tries
        turn_num = (len(req.transcript) // 2) + 1
        dispatched.append((turn_num, req.model, req.reasoning, len(dispatched)))
        if turn_num == 1:
            return ModelResult(
                {
                    "schema": TURN_SCHEMA,
                    "action": "retrieve",
                    "requests": [{"tool": "search", "parameters": {"query": "memcpy"}}],
                },
                input_tokens=300,
                output_tokens=30,
                served_provider="copilot-sdk",
                served_model=req.model,
            )
        if turn_num == 2:
            return ModelResult(
                {
                    "schema": TURN_SCHEMA,
                    "action": "retrieve",
                    "requests": [{"tool": "read_excerpt", "parameters": {"identity": SPAN_1}}],
                },
                input_tokens=450,
                output_tokens=35,
                served_provider="copilot-sdk",
                served_model=req.model,
            )
        if turn_num == 3:
            turn3_tries += 1
            assert len(req.transcript) == 4
            assert [m["turn"] for m in req.transcript] == [1, 1, 2, 2]
            if turn3_tries == 1:
                raise ModelTimeout("Turn 3 Neon@high deliberation timeout")
            if turn3_tries == 2:
                raise ProviderError("Turn 3 Neon@medium session error", retryable=True, code="session_error")
            return ModelResult(
                {
                    "schema": TURN_SCHEMA,
                    "action": "retrieve",
                    "requests": [{"tool": "find", "parameters": {"identity": SPAN_3}}],
                },
                input_tokens=600,
                output_tokens=40,
                served_provider="copilot-sdk",
                served_model=req.model,
            )
        assert turn_num == 4
        turn4_tries += 1
        assert len(req.transcript) == 6
        if turn4_tries <= 2:
            raise ModelTimeout(f"Turn 4 Hydrogen try {turn4_tries} timeout")
        return ModelResult(
            {
                "schema": TURN_SCHEMA,
                "action": "final",
                "result": _hunter_final_payload([LEAD_ID, SPAN_1, SPAN_2, SPAN_3]),
            },
            input_tokens=750,
            output_tokens=80,
            served_provider="copilot-sdk",
            served_model=req.model,
        )

    outcome = run_cell(
        spec,
        infer=scripted_infer,
        core=core,
        capability=cap,
        receipts_root=tmp_path / "cells-turn3-timeout",
        validate_final=lambda _doc: (),
        max_attempts=3,
        retry_on_timeout=True,
        retry_on_provider_error=True,
        fallback_model="gemini-4-hydrogen",
        sleep=lambda _s: None,
    )

    assert outcome.record.status is CellStatus.SUCCEEDED
    assert outcome.record.attempts == 1
    assert len(outcome.receipt_paths) == 1
    assert core.tool_calls == ["search", "read_excerpt", "find"]

    assert [(t, m, r) for t, m, r, _ in dispatched] == [
        (1, "gemini-4-neon", "high"),
        (2, "gemini-4-neon", "high"),
        (3, "gemini-4-neon", "high"),
        (3, "gemini-4-neon", "medium"),
        (3, "gemini-4-hydrogen", "medium"),
        (4, "gemini-4-hydrogen", "medium"),
        (4, "gemini-4-hydrogen", "low"),
        (4, "gemini-4-neon", "medium"),
    ]

    cell_id = cell_fingerprint(spec, cap)
    receipt = _load_receipt(outcome.receipt_paths[0], cell_id, 1)
    assert receipt.get("effective_model", spec.model) == "gemini-4-neon"
    assert [t["turn"] for t in receipt["turns"]] == [1, 2, 3, 4]
    assert receipt["turns"][2]["execution"]["retry_count"] == 2
    assert receipt["turns"][2]["execution"]["requested_model"] == "gemini-4-hydrogen"
    assert receipt["turns"][3]["execution"]["retry_count"] == 2
    assert receipt["turns"][3]["execution"]["requested_model"] == "gemini-4-neon"
    assert receipt["turns"][3]["execution"]["requested_reasoning"] == "medium"
    assert set(receipt["seen_identities"]) == {SPAN_1, SPAN_2, SPAN_3}

    events = hunter_activity.attempt_events(
        receipt,
        {"path": outcome.receipt_paths[0].name, "sha256": file_sha256(outcome.receipt_paths[0])},
    )
    assert events[-1]["event"] == "finished" and events[-1]["status"] == "succeeded"


def test_cells_turn_k_content_filter_and_model_output_error_retry_in_place_and_exhaustion_falls_back_to_turn1_reset(
    tmp_path: Path,
) -> None:
    core = _CountingCore()
    spec, cap = _hunter_spec_and_cap(max_turns=4)
    seen: list[tuple[int, str, str]] = []
    t3_count = 0

    def cf_and_moe_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        nonlocal t3_count
        turn_num = (len(req.transcript) // 2) + 1
        seen.append((turn_num, req.model, req.reasoning))
        if turn_num == 1:
            return ModelResult(
                {"schema": TURN_SCHEMA, "action": "retrieve", "requests": [{"tool": "search", "parameters": {"query": "buf"}}]},
                input_tokens=200,
                output_tokens=20,
            )
        if turn_num == 2:
            return ModelResult(
                {"schema": TURN_SCHEMA, "action": "retrieve", "requests": [{"tool": "read_excerpt", "parameters": {"identity": SPAN_1}}]},
                input_tokens=250,
                output_tokens=25,
            )
        if turn_num == 3:
            t3_count += 1
            if t3_count == 1:
                raise ProviderError("blocked under cyber policy", retryable=False, code="content_filter")
            if t3_count == 2:
                raise ModelOutputError("truncated JSON on turn 3", failure_class="truncated_output")
            return ModelResult(
                {"schema": TURN_SCHEMA, "action": "retrieve", "requests": [{"tool": "find", "parameters": {"identity": SPAN_3}}]},
                input_tokens=300,
                output_tokens=30,
            )
        return ModelResult(
            {"schema": TURN_SCHEMA, "action": "final", "result": _hunter_final_payload([SPAN_1, SPAN_2, SPAN_3])},
            input_tokens=350,
            output_tokens=45,
        )

    out_cf = run_cell(
        spec,
        infer=cf_and_moe_infer,
        core=core,
        capability=cap,
        receipts_root=tmp_path / "cells-cf-moe",
        validate_final=lambda _doc: (),
        max_attempts=3,
        retry_on_timeout=True,
        retry_on_provider_error=True,
        retry_on_invalid_output=False,
        fallback_model="gemini-4-hydrogen",
        sleep=lambda _s: None,
    )
    assert out_cf.record.status is CellStatus.SUCCEEDED
    assert out_cf.record.attempts == 1
    assert core.tool_calls == ["search", "read_excerpt", "find"]
    assert seen == [
        (1, "gemini-4-neon", "high"),
        (2, "gemini-4-neon", "high"),
        (3, "gemini-4-neon", "high"),
        (3, "gemini-helium", "high"),
        (3, "gemini-helium", "high"),
        (4, "gemini-helium", "high"),
    ]
    cf_receipt = _load_receipt(out_cf.receipt_paths[0], cell_fingerprint(spec, cap), 1)
    assert cf_receipt["turns"][3]["execution"]["retry_count"] == 0
    assert cf_receipt["turns"][3]["execution"]["retry_reason"] is None

    exhaust_core = _CountingCore()
    spec2, cap2 = _hunter_spec_and_cap(max_turns=3)
    calls_2: list[tuple[int, str, str]] = []

    def exhaust_then_recover_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        turn_num = (len(req.transcript) // 2) + 1
        calls_2.append((turn_num, req.model, req.reasoning))
        if len(calls_2) in (1, 4):
            return ModelResult(
                {"schema": TURN_SCHEMA, "action": "retrieve", "requests": [{"tool": "search", "parameters": {"query": "x"}}]},
                input_tokens=100,
                output_tokens=20,
            )
        if len(calls_2) in (2, 3):
            raise ModelTimeout("Turn 2 timed out on both in-place tries")
        return ModelResult(
            {"schema": TURN_SCHEMA, "action": "final", "result": _hunter_final_payload([SPAN_1])},
            input_tokens=150,
            output_tokens=30,
        )

    out_exhaust = run_cell(
        spec2,
        infer=exhaust_then_recover_infer,
        core=exhaust_core,
        capability=cap2,
        receipts_root=tmp_path / "cells-exhaust-reset",
        validate_final=lambda _doc: (),
        max_attempts=2,
        retry_on_timeout=True,
        fallback_model="gemini-4-hydrogen",
        sleep=lambda _s: None,
    )
    assert out_exhaust.record.status is CellStatus.SUCCEEDED
    assert out_exhaust.record.attempts == 2
    assert len(out_exhaust.receipt_paths) == 2
    assert exhaust_core.tool_calls == ["search", "search"]
    assert calls_2 == [
        (1, "gemini-4-neon", "high"),
        (2, "gemini-4-neon", "high"),
        (2, "gemini-4-neon", "medium"),
        (1, "gemini-4-neon", "medium"),
        (2, "gemini-4-neon", "medium"),
    ]


def test_wsl_slices_compose_and_readme_20g_services_partition_consistency(tmp_path: Path) -> None:
    unit_dir = tmp_path / "systemd-slices"
    script = REPO_ROOT / "scripts" / "configure-wsl-slices.sh"
    res1 = subprocess.run(
        ["bash", str(script), "--env-file", "/dev/null", "--unit-dir", str(unit_dir), "--no-reload"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "updated:" in res1.stdout
    res2 = subprocess.run(
        ["bash", str(script), "--env-file", "/dev/null", "--unit-dir", str(unit_dir), "--no-reload"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "unchanged:" in res2.stdout and "updated:" not in res2.stdout
    subprocess.run(
        ["bash", str(script), "--env-file", "/dev/null", "--unit-dir", str(unit_dir), "--check"],
        capture_output=True,
        text=True,
        check=True,
    )

    root_slice = (unit_dir / "appsecreview.slice").read_text(encoding="utf-8")
    svc_slice = (unit_dir / "appsecreview-services.slice").read_text(encoding="utf-8")
    act_slice = (unit_dir / "appsecreview-actions.slice").read_text(encoding="utf-8")
    eng_slice = (unit_dir / "appsecreview-engine.slice").read_text(encoding="utf-8")

    assert "MemoryMax=28G" in root_slice and "CPUQuota=2400%" in root_slice and "TasksMax=20480" in root_slice
    assert "MemoryMax=20G" in svc_slice and "CPUQuota=1600%" in svc_slice and "TasksMax=16384" in svc_slice
    assert "MemoryMax=10G" in act_slice and "CPUQuota=800%" in act_slice
    assert "MemoryMax=2G" in eng_slice and "CPUQuota=200%" in eng_slice

    (unit_dir / "appsecreview-services.slice").write_text(
        svc_slice.replace("MemoryMax=20G", "MemoryMax=8G"), encoding="utf-8"
    )
    drift = subprocess.run(
        ["bash", str(script), "--env-file", "/dev/null", "--unit-dir", str(unit_dir), "--check"],
        capture_output=True,
        text=True,
    )
    assert drift.returncode == 1 and "out-of-sync" in drift.stderr

    compose_path = REPO_ROOT / "deploy" / "dagster" / "compose.yaml"
    compose = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    code_loc = compose["services"]["code-location"]
    assert code_loc["cgroup_parent"] == "appsecreview-services.slice"
    assert code_loc["mem_limit"] == "${APPSEC_REVIEW_CODE_LOCATION_MEMORY:-14g}"
    assert code_loc["memswap_limit"] == "${APPSEC_REVIEW_CODE_LOCATION_MEMORY:-14g}"
    assert code_loc["environment"]["APPSEC_REVIEW_MAX_COPILOT_DAEMONS"] == "${APPSEC_REVIEW_MAX_COPILOT_DAEMONS:-auto}"
    assert (
        code_loc["environment"]["APPSEC_REVIEW_GLOBAL_MAX_COPILOT_DAEMONS"]
        == "${APPSEC_REVIEW_GLOBAL_MAX_COPILOT_DAEMONS:-auto}"
    )

    host_ns = runpy.run_path(str(REPO_ROOT / "deploy" / "dagster" / "bin" / "host.py"))
    resolve_fn = host_ns["resolve_effective_memory_max_bytes"]
    cg_dir = tmp_path / "cgroup"
    cg_dir.mkdir()
    root_max = cg_dir / "root.memory.max"
    svc_max = cg_dir / "services.memory.max"
    root_max.write_text(str(28 * 1024**3) + "\n", encoding="utf-8")
    svc_max.write_text(str(20 * 1024**3) + "\n", encoding="utf-8")
    eff_20g, warn_20g = resolve_fn(slice_paths=(svc_max, root_max), compose_path=compose_path, environ={})
    assert eff_20g == 14 * 1024**3
    assert warn_20g is None

    svc_max.write_text(str(8 * 1024**3) + "\n", encoding="utf-8")
    eff_8g, warn_8g = resolve_fn(slice_paths=(svc_max, root_max), compose_path=compose_path, environ={})
    assert eff_8g == 8 * 1024**3
    assert warn_8g is not None and "14.00 GiB" in warn_8g

    env_file = tmp_path / "host.env"
    env_file.write_text("APPSEC_REVIEW_CODE_LOCATION_MEMORY=18g\n", encoding="utf-8")
    svc_max.write_text(str(24 * 1024**3) + "\n", encoding="utf-8")
    paths = (svc_max, root_max)
    assert resolve_fn(slice_paths=paths, compose_path=compose_path, environ={}, environment_file=env_file) == (
        18 * 1024**3, None)
    from_shell, _ = resolve_fn(slice_paths=paths, compose_path=compose_path, environment_file=env_file,
                               environ={"APPSEC_REVIEW_CODE_LOCATION_MEMORY": "16g"})
    assert from_shell == 16 * 1024**3

    readme = (REPO_ROOT / "deploy" / "dagster" / "README.md").read_text(encoding="utf-8")
    assert "| `appsecreview.slice` | 24 | 28 GiB | 12288 |" in readme
    assert "| `appsecreview-services.slice` | 16 | 20 GiB | 6400 |" in readme
    assert "code location 12/14 GiB/3072" in readme


def test_wsl_slice_memory_follows_the_per_host_settings_file(tmp_path: Path) -> None:
    script = REPO_ROOT / "scripts" / "configure-wsl-slices.sh"
    unit_dir, env_file = tmp_path / "units", tmp_path / "host.env"

    def run(*extra: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["bash", str(script), "--env-file", str(env_file), "--unit-dir", str(unit_dir), *extra],
                              capture_output=True, text=True)

    env_file.write_text("APPSEC_REVIEW_SLICE_MEMORY=42G\nAPPSEC_REVIEW_SERVICES_SLICE_MEMORY=32g\n", encoding="utf-8")
    assert run("--no-reload").returncode == 0
    limits = {path.name: next(line for line in path.read_text(encoding="utf-8").splitlines()
                              if line.startswith("MemoryMax=")) for path in unit_dir.iterdir()}
    assert limits == {
        "appsecreview.slice": "MemoryMax=42G",
        "appsecreview-services.slice": "MemoryMax=32G",
        "appsecreview-actions.slice": "MemoryMax=10G",
        "appsecreview-engine.slice": "MemoryMax=2G",
    }
    assert run("--check").returncode == 0

    env_file.write_text("APPSEC_REVIEW_SERVICES_SLICE_MEMORY=32G\n", encoding="utf-8")
    assert "exceeds the root slice" in run("--no-reload").stderr
    env_file.write_text("APPSEC_REVIEW_SLICE_MEMORY=lots\n", encoding="utf-8")
    assert run("--no-reload").returncode != 0
    assert "MemoryMax=42G" in (unit_dir / "appsecreview.slice").read_text(encoding="utf-8")
