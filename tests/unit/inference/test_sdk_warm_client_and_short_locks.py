"""Focused unit regressions for warm CopilotClient scopes and microsecond short locks."""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
import threading
import time
from types import ModuleType, SimpleNamespace

import pytest

from appsec_review.config.inference_review import BudgetSettings
from appsec_review.inference import _copilot_worker, copilot_sdk, infer, worker_scope
from appsec_review.inference.errors import ProviderError
from appsec_review.inference.request import ModelRequest
from appsec_review.inference.usage import Usage
from appsec_review.observability import events as events_mod
from appsec_review.observability.events import PipelineLog
from appsec_review.review.budget import BUDGET_DIRECTORY, BUDGET_SCHEMA_V1, JobBudget
from appsec_review.storage.shared import PublicationThreadPoolExecutor

SCHEMA = "appsec-review/target-analysis-proposal/2"
VALUE = {"schema": SCHEMA, "component_proposals": [], "build_recipes": []}


def _request() -> ModelRequest:
    return ModelRequest(
        schema=SCHEMA,
        persona="p",
        role="r",
        guidance="registered guidance",
        summary={},
        allowed_scanners=(),
        allowed_build_systems=(),
        allowed_components=(),
        allowed_paths=(),
        allowed_build_units=(),
        provider="copilot-sdk",
        model="claude-haiku-5.5",
        reasoning="low",
        max_input_tokens=1000,
        max_output_tokens=200,
    )


@pytest.fixture
def thread_safe_sdk(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """Thread-safe fake Copilot SDK recording client starts, stops, loops, and per-turn dirs."""
    home = tmp_path / "copilot-home"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("APPSEC_COPILOT_HOME", str(home))

    package, session_mod, events = (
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

    events.AssistantMessageData = AssistantMessageData
    events.AssistantUsageData = AssistantUsageData
    events.SessionErrorData = SessionErrorData
    events.SessionWarningData = SessionWarningData

    guard = threading.Lock()
    state = SimpleNamespace(
        starts=0,
        stops=0,
        listings=0,
        sends=0,
        session_seq=0,
        loops=[],
        working_dirs=[],
        deleted=[],
        fail_next_ping=False,
    )

    class FakeSession:
        def __init__(self, session_id: str, on_event):
            self.session_id = session_id
            self._on_event = on_event

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return False

        async def abort(self):
            return None

        async def send_and_wait(self, prompt: str, *, timeout: float):
            del prompt, timeout
            with guard:
                state.sends += 1
            self._on_event(
                SimpleNamespace(
                    agent_id=None,
                    data=AssistantUsageData(
                        model="claude-haiku-5.5",
                        input_tokens=12,
                        output_tokens=4,
                        cache_read_tokens=0,
                    ),
                )
            )
            return SimpleNamespace(
                data=AssistantMessageData(
                    content=json.dumps(VALUE),
                    message_id="msg-1",
                    model="claude-haiku-5.5",
                    tool_requests=None,
                )
            )

    class FakeClient:
        def __init__(self, **_kwargs):
            self._sessions: dict[str, FakeSession] = {}
            self._sessions_lock = threading.Lock()

        async def start(self):
            loop = asyncio.get_running_loop()
            with guard:
                state.starts += 1
                state.loops.append(loop)

        async def stop(self):
            with guard:
                state.stops += 1

        async def get_auth_status(self):
            return SimpleNamespace(isAuthenticated=True)

        async def ping(self):
            with guard:
                if state.fail_next_ping:
                    state.fail_next_ping = False
                    raise ConnectionResetError("simulated broken transport pipe")

        async def list_models(self):
            with guard:
                state.listings += 1
            return [
                SimpleNamespace(
                    id="claude-haiku-5.5",
                    policy=SimpleNamespace(state="enabled"),
                    supported_reasoning_efforts=["low"],
                    capabilities=None,
                    billing=None,
                )
            ]

        async def create_session(self, **options):
            working = Path(options["working_directory"])
            with guard:
                state.session_seq += 1
                sid = f"sess-{state.session_seq}"
                state.working_dirs.append(working)
            sess = FakeSession(sid, options["on_event"])
            with self._sessions_lock:
                self._sessions[sid] = sess
            return sess

        async def delete_session(self, session_id: str):
            with self._sessions_lock:
                self._sessions.pop(session_id, None)
            with guard:
                state.deleted.append(session_id)

    package.CopilotClient = FakeClient
    for mod in (package, session_mod, events):
        monkeypatch.setitem(sys.modules, mod.__name__, mod)
    return state


def test_publication_pool_reuses_warm_worker_scope_and_closes_deterministically(
    thread_safe_sdk,
) -> None:
    @worker_scope()
    def nested_scoped_call() -> tuple[int, bool | None, int | None]:
        res = infer(_request(), timeout_seconds=5)
        return threading.get_ident(), res.client_reused, res.client_cold_start_ms

    # Caller's own outer worker_scope on the parent thread must remain untouched across pool shutdown.
    with worker_scope():
        outer_res = copilot_sdk.send(_request(), timeout_seconds=5)
        assert outer_res.client_reused is False

        # Pool of 1 worker thread running 6 sequential tasks (including nested @worker_scope() like run_cell):
        with PublicationThreadPoolExecutor(max_workers=1, thread_name_prefix="warm-test") as pool:
            outcomes = [pool.submit(nested_scoped_call).result(timeout=5) for _ in range(6)]
            assert [reused for _tid, reused, _cold in outcomes] == [
                False,
                True,
                True,
                True,
                True,
                True,
            ]
            assert [cold for _tid, _reused, cold in outcomes[1:]] == [0, 0, 0, 0, 0]
            assert len({tid for tid, _, _ in outcomes}) == 1
            # 1 client for outer scope + 1 client for the pool thread; 0 stopped yet
            assert thread_safe_sdk.starts == 2
            assert thread_safe_sdk.stops == 0

        # Pool shutdown deterministically closed the pool thread's client & loop without touching parent scope:
        assert thread_safe_sdk.stops == 1
        assert pool._worker_scopes == []
        assert thread_safe_sdk.loops[1].is_closed()
        assert not thread_safe_sdk.loops[0].is_closed()

        # Parent thread's warm client is still alive and reusable:
        outer_warm = copilot_sdk.send(_request(), timeout_seconds=5)
        assert outer_warm.client_reused is True

    assert thread_safe_sdk.stops == 2
    assert all(loop.is_closed() for loop in thread_safe_sdk.loops)
    # Every call used its own ephemeral turn working directory and deleted its session:
    assert len(set(thread_safe_sdk.working_dirs)) == 8
    assert not any(path.exists() for path in thread_safe_sdk.working_dirs)
    assert len(thread_safe_sdk.deleted) == 8


def test_publication_pool_stays_lazy_for_non_sdk_tasks_and_recovers_after_broken_pipe(
    thread_safe_sdk,
) -> None:
    with PublicationThreadPoolExecutor(max_workers=2) as non_sdk_pool:
        assert list(non_sdk_pool.map(lambda x: x * 2, range(6))) == [0, 2, 4, 6, 8, 10]
    assert thread_safe_sdk.starts == 0
    assert thread_safe_sdk.stops == 0
    assert thread_safe_sdk.loops == []

    with PublicationThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(infer, _request(), timeout_seconds=5).result(timeout=5)
        assert first.client_reused is False
        thread_safe_sdk.fail_next_ping = True
        with pytest.raises(ProviderError) as exc_info:
            pool.submit(infer, _request(), timeout_seconds=5).result(timeout=5)
        assert exc_info.value.code == "network"
        recovered = pool.submit(infer, _request(), timeout_seconds=5).result(timeout=5)
        assert recovered.client_reused is False
        warm_again = pool.submit(infer, _request(), timeout_seconds=5).result(timeout=5)
        assert warm_again.client_reused is True

    assert thread_safe_sdk.starts == thread_safe_sdk.stops == 2
    assert all(loop.is_closed() for loop in thread_safe_sdk.loops)


def test_job_budget_short_locks_200_concurrent_pairs_under_half_second_and_reconciles(
    tmp_path: Path,
) -> None:
    limits = BudgetSettings(
        budget_team_packages="all",
        max_model_turns=250,
        max_input_tokens=100_000,
        max_output_tokens=50_000,
        max_retrieval_queries=1_000,
        timeout_seconds=3_600,
    )
    budget_dir = tmp_path / "fast-budget"
    budget = JobBudget(budget_dir, limits)

    # Plant stray .tmp-* staging files to verify readers ignore incomplete staging artifacts.
    (budget_dir / ".tmp-abandoned-worker.json").write_text("{broken-json", encoding="utf-8")

    def run_worker(worker_idx: int) -> int:
        completed = 0
        for _ in range(25):
            rid = budget.reserve_call(
                owner_id=f"worker-{worker_idx}",
                input_tokens=100,
                output_tokens=40,
            )
            assert rid is not None
            budget.settle_call(rid, usage=Usage(input_tokens=60, output_tokens=15, cache_tokens=5))
            completed += 1
        return completed

    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=8) as pool:
        counts = list(pool.map(run_worker, range(8)))
    elapsed = time.perf_counter() - started

    assert sum(counts) == 200
    assert elapsed < 0.5, f"200 concurrent reserve+settle pairs took {elapsed:.3f}s (limit < 0.5s)"
    snap = budget.snapshot()
    assert snap.model_turns == 200
    assert snap.input_tokens == 200 * 60
    assert snap.output_tokens == 200 * 15
    assert snap.cache_tokens == 200 * 5
    assert snap.live_reservations == 0

    # Verify cap enforcement & multi-instance reconciliation on the same ledger directory:
    second_instance = JobBudget(budget_dir, limits)
    assert second_instance.snapshot().model_turns == 200

    capped_dir = tmp_path / "capped-multi"
    capped_limits = BudgetSettings(
        budget_team_packages="all",
        max_model_turns=25,
        max_input_tokens=10_000,
        max_output_tokens=5_000,
        max_retrieval_queries=100,
        timeout_seconds=3_600,
    )
    instances = [JobBudget(capped_dir, capped_limits) for _ in range(4)]
    with ThreadPoolExecutor(max_workers=8) as pool:
        admitted = list(
            pool.map(
                lambda i: instances[i % 4].reserve_call(
                    owner_id=f"owner-{i}", input_tokens=100, output_tokens=20
                ),
                range(60),
            )
        )
    granted_ids = [rid for rid in admitted if rid is not None]
    assert len(granted_ids) == 25
    assert instances[0].snapshot().reserved_model_turns == 25

    # Also verify JobBudget.for_run ignores .tmp-* entries inside attempts/:
    run_root = tmp_path / "run-tmp-ignore"
    attempts_dir = run_root / BUDGET_DIRECTORY.parent / "attempts"
    attempts_dir.mkdir(parents=True)
    (attempts_dir / ".tmp-staging-attempt").mkdir()
    (attempts_dir / ".tmp-partial.json").write_text("{partial", encoding="utf-8")
    run_budget = JobBudget.for_run(run_root, capped_limits)
    assert run_budget.snapshot().model_turns == 0
    assert BUDGET_SCHEMA_V1 != json.loads(run_budget.state_path.read_text(encoding="utf-8"))["schema"]


def test_pipeline_log_500_concurrent_writes_use_o1_clean_tail_and_recover_torn_tail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log_root = tmp_path / "run-events"
    log = PipelineLog(log_root)

    full_scans = 0
    orig_append_fd = events_mod._append_position_fd

    def counted_append_fd(fd: int, size: int):
        nonlocal full_scans
        full_scans += 1
        return orig_append_fd(fd, size)

    monkeypatch.setattr(events_mod, "_append_position_fd", counted_append_fd)

    def writer(thread_idx: int) -> None:
        thread_log = PipelineLog(log_root)
        for item_idx in range(125):
            thread_log.write(
                "OPERATION_PROGRESS",
                run_id="2026-12-15-0001",
                job_id=f"job_{thread_idx}",
                attempt_id="attempt_0001",
                details={"worker": thread_idx, "index": item_idx},
            )

    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(writer, idx) for idx in range(4)]
        for fut in futures:
            fut.result(timeout=8)
    elapsed = time.perf_counter() - started

    assert elapsed < 2.0, f"500 concurrent PipelineLog writes took {elapsed:.3f}s"
    assert full_scans == 0, f"clean tail should use O(1) 1-byte pread, got {full_scans} full tail scans"
    records, torn = log.read()
    assert not torn
    assert [r["sequence"] for r in records] == list(range(1, 501))

    # Append a torn partial trailing line (no trailing newline) and verify full recovery triggers:
    with log.path.open("ab") as raw_stream:
        raw_stream.write(b'{"schema":"appsec-review/telemetry-event/1","sequence":501,"torn":')
    _, is_torn = log.read()
    assert is_torn

    recovered_rec = log.write("RECOVERED_AFTER_TORN", run_id="2026-12-15-0001")
    assert full_scans == 1
    assert recovered_rec["sequence"] == 501
    assert recovered_rec["details"]["log_recovery"]["incomplete_tail_bytes"] > 0

    # Next write immediately returns to the O(1) clean-tail fast path:
    follow_up = log.write("CLEAN_FOLLOW_UP", run_id="2026-12-15-0001")
    assert follow_up["sequence"] == 502
    assert full_scans == 1
    records_after, torn_after = log.read()
    assert not torn_after
    assert len(records_after) == 502
