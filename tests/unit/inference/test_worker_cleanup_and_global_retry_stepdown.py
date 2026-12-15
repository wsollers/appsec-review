"""Unit regressions for Copilot worker process-group cleanup, bounded client.stop(), and global Gemini retry step-down."""
from __future__ import annotations

import asyncio
from copy import deepcopy
from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from appsec_review.config.owasp import AssessmentMode, OwaspSettings, ReviewFlow
from appsec_review.config.remediation import RemediationModel
from appsec_review.inference import ModelOutputError, ModelRequest, ModelResult, ReviewModelRequest, _copilot_worker, copilot_sdk
from appsec_review.inference.errors import ModelTimeout, ProviderError
from appsec_review.inference.execution import Execution, RetryPolicy, step_down_gemini_reasoning_on_timeout
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.jobs.job_poc_generation import writer as poc_writer
from appsec_review.jobs.job_poc_generation.brief import Brief
from appsec_review.jobs.job_poc_generation.settings import PocGenerationSettings
from appsec_review.jobs.job_remediation_planning.model import run_model as run_remediation_model
from appsec_review.owasp_workbench import assessment as owasp_assessment, evidence as owasp_evidence
from appsec_review.owasp_workbench.obligations import PROCEDURES
from appsec_review.retrieval.model import EntityKind, LogicalIdentity
from appsec_review.review.scope import Component, SourceFile
from appsec_review.storage import canonical_json
from tests import poc_support, remediation_support
from tests.unit.job_owasp_control_assessment.test_subject_acceptance import SQL, package_for

REPO_ROOT = Path(__file__).resolve().parents[3]
POC_SCHEMAS = SchemaSet(REPO_ROOT / "docs" / "schemas" / "poc-generation")


def _pid_alive(pid: int) -> bool:
    proc_stat = Path(f"/proc/{pid}/stat")
    if proc_stat.is_file():
        try:
            text = proc_stat.read_text(encoding="utf-8")
            state = text.rsplit(")", 1)[1].strip().split()[0]
            if state == "Z":
                return False
        except OSError:
            return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _wait_for_dead(pids: list[int], *, budget_seconds: float = 0.9) -> bool:
    deadline = time.monotonic() + budget_seconds
    while time.monotonic() < deadline:
        if not any(_pid_alive(pid) for pid in pids):
            return True
        time.sleep(0.02)
    return not any(_pid_alive(pid) for pid in pids)


@pytest.mark.skipif(os.name != "posix", reason="POSIX process-group semantics required")
def test_copilot_sdk_process_group_timeout_terminates_child_and_grandchild(tmp_path: Path) -> None:
    pid_file = tmp_path / "spawned_pids.json"
    child_script = (
        "import json, os, subprocess, sys, time\n"
        "from pathlib import Path\n"
        "grandchild = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
        "Path(sys.argv[1]).write_text(json.dumps({'child': os.getpid(), 'pgid': os.getpgrp(), "
        "'grandchild': grandchild.pid}), encoding='utf-8')\n"
        "time.sleep(30)\n"
    )
    started = time.monotonic()
    with pytest.raises(ModelTimeout, match="timed out"):
        copilot_sdk.run_worker_subprocess(
            [sys.executable, "-c", child_script, str(pid_file)],
            timeout_seconds=0.25,
            cwd=tmp_path,
        )
    recorded = json.loads(pid_file.read_text(encoding="utf-8"))
    child_pid = int(recorded["child"])
    grandchild_pid = int(recorded["grandchild"])
    assert int(recorded["pgid"]) == child_pid
    assert int(recorded["pgid"]) != os.getpgrp()
    assert _wait_for_dead([child_pid, grandchild_pid], budget_seconds=0.8)
    assert time.monotonic() - started < 2.0


def test_process_group_kill_handles_missing_permissions_and_windows_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    killed: list[str] = []

    class FakeProc:
        pid = 999999

        def poll(self):
            return None if not killed else 0

        def kill(self) -> None:
            killed.append("kill")

        def wait(self, timeout: float | None = None) -> int:
            return 0

    proc = FakeProc()
    monkeypatch.setattr(_copilot_worker.os, "name", "nt")
    monkeypatch.setattr(copilot_sdk.os, "name", "nt")
    assert _copilot_worker.kill_process_group(proc) is True
    assert killed == ["kill"]

    killed.clear()
    copilot_sdk._terminate_subprocess_group(proc)  # type: ignore[arg-type]
    assert killed == ["kill"]

    if hasattr(os, "killpg"):
        killed.clear()
        monkeypatch.setattr(_copilot_worker.os, "name", "posix")
        monkeypatch.setattr(_copilot_worker.os, "killpg", lambda *_a: (_ for _ in ()).throw(ProcessLookupError()))
        assert _copilot_worker.kill_process_group(proc) is True
        assert killed == ["kill"]


def test_copilot_worker_send_and_wait_passes_timeout_and_stopping_bounds_teardown(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    observed_timeouts: list[float] = []

    class TimedSession:
        async def send_and_wait(self, prompt: str, *, timeout: float = 60.0) -> str:
            observed_timeouts.append(timeout)
            return f"ok:{prompt}"

    class LegacySession:
        async def send_and_wait(self, prompt: str) -> str:
            return f"legacy:{prompt}"

    assert asyncio.run(_copilot_worker._send_and_wait(TimedSession(), "hello", timeout_seconds=1800.0)) == "ok:hello"
    assert observed_timeouts == [1800.0]
    assert asyncio.run(_copilot_worker._send_and_wait(LegacySession(), "hi", timeout_seconds=1800.0)) == "legacy:hi"

    # Verify _stopping bounds client.stop() via wait_for, runs on CancelledError/exceptions,
    # and kills spawned POSIX CLI child + grandchild trees when stop() hangs.
    events: list[str] = []

    class CleanClient:
        async def stop(self) -> None:
            events.append("stopped")

    async def exercise_cancelled() -> None:
        async with _copilot_worker._stopping(CleanClient()):
            raise asyncio.CancelledError()

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(exercise_cancelled())
    assert events == ["stopped"]

    if os.name == "posix":
        pid_file = tmp_path / "cli_tree.json"
        cli_script = (
            "import json, os, subprocess, sys, time\n"
            "from pathlib import Path\n"
            "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
            "Path(sys.argv[1]).write_text(json.dumps({'child': os.getpid(), 'pgid': os.getpgrp(), "
            "'grandchild': gc.pid}), encoding='utf-8')\n"
            "time.sleep(30)\n"
        )
        fake_client_mod = ModuleType("copilot.client")
        fake_client_mod.subprocess = subprocess  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "copilot.client", fake_client_mod)
        _copilot_worker._ensure_sdk_process_group_popen()
        proc = fake_client_mod.subprocess.Popen([sys.executable, "-c", cli_script, str(pid_file)])  # type: ignore[attr-defined]
        deadline = time.monotonic() + 2.0
        while not pid_file.is_file() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert pid_file.is_file()
        pids = json.loads(pid_file.read_text(encoding="utf-8"))
        child_pid, grandchild_pid = int(pids["child"]), int(pids["grandchild"])
        assert int(pids["pgid"]) == child_pid != os.getpgrp()

        monkeypatch.setattr(_copilot_worker, "_STOP_TIMEOUT_SECONDS", 0.1)

        class HungClient:
            _is_external_server = False
            _cli_process = proc
            _process = proc

            async def stop(self) -> None:
                await asyncio.sleep(30.0)

        async def run_hung_client() -> None:
            async with _copilot_worker._stopping(HungClient()):
                raise ModelTimeout("Copilot call timed out")

        t0 = time.monotonic()
        with pytest.raises(ModelTimeout):
            asyncio.run(run_hung_client())
        assert time.monotonic() - t0 < 1.5
        assert _wait_for_dead([child_pid, grandchild_pid], budget_seconds=0.8)


def test_step_down_gemini_reasoning_on_timeout_unit_matrix() -> None:
    model_req = ModelRequest(
        schema="fixture/1", persona="p", role="r", guidance="g", summary={},
        allowed_scanners=(), allowed_build_systems=(), allowed_components=(),
        allowed_paths=(), allowed_build_units=(),
        provider="copilot-sdk", model="gemini-4-carbon", reasoning="high",
        max_input_tokens=10_000, max_output_tokens=2_000,
    )
    review_req = ReviewModelRequest(
        schema="appsec-review/worker-turn/1", role="r", persona="p", stack_profile="native",
        guidance_bundle_sha256="a" * 64, guidance_text="g", task_input={}, transcript=(),
        provider="copilot-sdk", model="gemini-4-carbon", reasoning="high",
        max_input_tokens=10_000, max_output_tokens=2_000, cell_id="cell-1",
    )
    query_err = ProviderError(
        "Copilot session failed with a transient session error",
        retryable=True,
        code="session_error",
        provider_detail={"error_type": "query"},
    )
    for base in (model_req, review_req):
        for effort in ("high", "xhigh", "max"):
            req = replace(base, reasoning=effort)
            assert step_down_gemini_reasoning_on_timeout(req, 1, ModelTimeout()).reasoning == effort
            assert step_down_gemini_reasoning_on_timeout(req, 2, ModelTimeout()).reasoning == "medium"
            assert step_down_gemini_reasoning_on_timeout(
                req, 2, subprocess.TimeoutExpired("copilot", 1200)
            ).reasoning == "medium"
            assert step_down_gemini_reasoning_on_timeout(req, 2, query_err).reasoning == "medium"

        # Non-Gemini models and schema/non-deliberation errors stay at configured reasoning.
        astra = replace(base, model="gpt-6.3-astra", reasoning="high")
        assert step_down_gemini_reasoning_on_timeout(astra, 2, ModelTimeout()).reasoning == "high"
        assert step_down_gemini_reasoning_on_timeout(astra, 2, query_err).reasoning == "high"
        assert step_down_gemini_reasoning_on_timeout(base, 2, ModelOutputError("bad json")).reasoning == "high"
        assert step_down_gemini_reasoning_on_timeout(
            base, 2, ProviderError("rate limited", retryable=True, code="rate_limit")
        ).reasoning == "high"
        assert step_down_gemini_reasoning_on_timeout(
            base, 2, ProviderError("blocked", retryable=False, code="session_error")
        ).reasoning == "high"
        low_gemini = replace(base, reasoning="low")
        assert step_down_gemini_reasoning_on_timeout(low_gemini, 2, ModelTimeout()).reasoning == "low"


def test_execution_call_steps_down_gemini_on_timeout_and_provider_query_error_only() -> None:
    req = ModelRequest(
        schema="fixture/1", persona="p", role="r", guidance="g", summary={},
        allowed_scanners=(), allowed_build_systems=(), allowed_components=(),
        allowed_paths=(), allowed_build_units=(),
        provider="copilot-sdk", model="gemini-4-carbon", reasoning="high",
        max_input_tokens=10_000, max_output_tokens=2_000,
    )
    policy = RetryPolicy(2, on_timeout=True, on_provider_error=True, on_invalid_output=True)

    # 1. Gemini timeout retry steps down to medium
    seen: list[str] = []
    engine = Execution(timeout_seconds=30, max_calls=4)

    def infer_timeout_then_ok(r: ModelRequest | ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        seen.append(r.reasoning)
        if len(seen) == 1:
            raise ModelTimeout("timed out")
        return ModelResult({"schema": "fixture/1"}, input_tokens=5, output_tokens=5)

    with pytest.raises(ModelTimeout) as first_err:
        engine.call(infer_timeout_then_ok, req, timeout_seconds=10)
    assert engine.retry(1, first_err.value, policy) is True
    engine.call(infer_timeout_then_ok, req, timeout_seconds=10, retry_count=1, retry_reason="timeout")
    assert seen == ["high", "medium"]

    # 2. Gemini ProviderError(error_type='query') retry steps down to medium
    seen_q: list[str] = []
    engine_q = Execution(timeout_seconds=30, max_calls=4)
    q_err = ProviderError(
        "Copilot session failed with a transient session error",
        retryable=True,
        code="session_error",
        provider_detail={"error_type": "query"},
    )

    def infer_query_then_ok(r: ModelRequest | ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        seen_q.append(r.reasoning)
        if len(seen_q) == 1:
            raise q_err
        return ModelResult({"schema": "fixture/1"}, input_tokens=5, output_tokens=5)

    with pytest.raises(ProviderError):
        engine_q.call(infer_query_then_ok, req, timeout_seconds=10)
    assert engine_q.retry(1, q_err, policy) is True
    engine_q.call(infer_query_then_ok, req, timeout_seconds=10, retry_count=1, retry_reason="provider")
    assert seen_q == ["high", "medium"]

    # 3. Gemini ModelOutputError schema retry stays at high; gpt-6.3-astra timeout retry stays at high
    seen_schema: list[str] = []
    engine_s = Execution(timeout_seconds=30, max_calls=4)

    def infer_schema_then_ok(r: ModelRequest | ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        seen_schema.append(r.reasoning)
        if len(seen_schema) == 1:
            raise ModelOutputError("malformed")
        return ModelResult({"schema": "fixture/1"}, input_tokens=5, output_tokens=5)

    with pytest.raises(ModelOutputError) as schema_err:
        engine_s.call(infer_schema_then_ok, req, timeout_seconds=10)
    assert engine_s.retry(1, schema_err.value, policy) is True
    engine_s.call(infer_schema_then_ok, req, timeout_seconds=10, retry_count=1, retry_reason="schema")
    assert seen_schema == ["high", "high"]

    seen_astra: list[str] = []
    engine_a = Execution(timeout_seconds=30, max_calls=4)
    astra_req = replace(req, model="gpt-6.3-astra")

    def infer_astra_timeout(r: ModelRequest | ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        seen_astra.append(r.reasoning)
        if len(seen_astra) == 1:
            raise ModelTimeout("timed out")
        return ModelResult({"schema": "fixture/1"}, input_tokens=5, output_tokens=5)

    with pytest.raises(ModelTimeout) as astra_err:
        engine_a.call(infer_astra_timeout, astra_req, timeout_seconds=10)
    assert engine_a.retry(1, astra_err.value, policy) is True
    engine_a.call(infer_astra_timeout, astra_req, timeout_seconds=10, retry_count=1, retry_reason="timeout")
    assert seen_astra == ["high", "high"]


def _make_owasp_boundary(monkeypatch: pytest.MonkeyPatch, run_root: Path):
    snapshot, run_id = "target-sha256:" + ("1" * 64), "unit-owasp-stepdown"
    raw = SQL.encode("utf-8")
    sha = hashlib.sha256(raw).hexdigest()
    identity = LogicalIdentity.derive(EntityKind.SOURCE_FILE, snapshot, {"path": "app.py", "sha": sha}).value
    location = {
        "path": "app.py", "file_sha256": sha, "start_byte": 0, "end_byte": len(raw),
        "start_line": 1, "end_line": len(raw.splitlines()), "producer_location": {},
    }
    file_row = {
        "identity": identity, "kind": "source_file", "index": "source", "shard_id": "default",
        "payload": {"language": "Python"}, "location": location,
    }
    comp_row = {
        "identity": "component", "kind": "component", "index": "components", "shard_id": "default",
        "payload": {"root": ".", "component_id": "api"}, "location": None,
    }
    entities = {identity: file_row, "component": comp_row}
    rows = [file_row, comp_row]
    shards = tuple(
        {"name": name, "shard_id": "default", "sha256": "2" * 64, "producer": {"job": "job_target_catalog"}}
        for name in ("source", "analysis", "components")
    )

    def indexed(req_shards, *, kinds=(), limit=1000):
        allowed = {(item["name"], str(item.get("shard_id", "default"))) for item in req_shards}
        selected = [
            row for row in rows
            if (row["index"], str(row.get("shard_id", "default"))) in allowed and (not kinds or row["kind"] in kinds)
        ]
        selected.sort(key=lambda r: (r["index"], str(r.get("shard_id", "default")), r["identity"]))
        return iter(selected[:limit])

    scope = SimpleNamespace(
        run_id=run_id, run_root=run_root, manifest_sha256="3" * 64, target_snapshot=snapshot,
        components=(Component("api", ".", "component"),), build_units=(), shards=shards,
        source_files=(SourceFile("app.py", identity, "Python"),),
        store=SimpleNamespace(entities=indexed), verify=lambda: None,
        manifest_path=run_root / "manifest.json",
    )
    core = SimpleNamespace(
        run_id=run_id, run_root=run_root, target_root=run_root / "target",
        manifest_sha256=scope.manifest_sha256, manifest={"target_snapshot": snapshot},
    )
    resolver = owasp_evidence.EvidenceResolver(core, scope)
    monkeypatch.setattr(resolver, "_entity", lambda eid: deepcopy(entities[eid]))
    monkeypatch.setattr(owasp_evidence, "read_source_bytes", lambda *_a, **_k: raw)
    ev = resolver.materialize(identity, component_id="api")
    base_pkg = package_for(ev, PROCEDURES[0])
    pkg = {
        **base_pkg, "row_id": "row-1", "package_id": "row-1",
        "evidence_references": [ev], "expansion_identities": [ev["reference"]["source_identity"]],
    }
    return resolver, pkg


def _owasp_final_turn(request: ReviewModelRequest) -> dict[str, Any]:
    return {
        "schema": owasp_assessment.TURN_SCHEMA,
        "action": "final",
        "results": [
            {
                "row_id": row["row_id"],
                "obligations": [
                    {
                        "obligation_id": item["obligation_id"],
                        "subject_id": item["subject_id"],
                        "outcome": "cannot_verify",
                        "rationale": "Bounded static context only.",
                        "supporting": [],
                        "contradictory": [],
                        "assumptions": [],
                        "evidence_requests": ["Provide deployment auth config."],
                        "hypotheses": [],
                        "limitations": [],
                    }
                    for item in row["proof_obligations"]
                    if item.get("supported")
                ],
            }
            for row in request.task_input["packages"]
        ],
    }


def test_owasp_assessment_retry_steps_down_gemini_and_preserves_gpt_and_schema_retries(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    settings = OwaspSettings(True, AssessmentMode.ASSESSMENT, "reviewer", 60, 120, 8, 10, 4, 8,
                             review_flow=ReviewFlow.DIRECT)

    # 1. Gemini query-timeout ProviderError steps down high -> medium and succeeds
    run_a = tmp_path / "run-gemini-query"
    run_a.mkdir()
    resolver_a, pkg_a = _make_owasp_boundary(monkeypatch, run_a)
    calls_a: list[ReviewModelRequest] = []

    def infer_gemini_query(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        calls_a.append(req)
        if len(calls_a) == 1:
            raise ProviderError(
                "Copilot session failed with a transient session error",
                retryable=True,
                code="session_error",
                provider_detail={"error_type": "query"},
            )
        return ModelResult(_owasp_final_turn(req), input_tokens=20, output_tokens=15)

    gemini_profile = {
        "provider": "copilot-sdk", "model": "gemini-4-carbon", "reasoning": "high", "retries": 1,
        "timeout_seconds": 1200, "max_input_tokens": 50_000, "max_output_tokens": 8_000,
    }
    batch = {"batch_id": "b-gemini", "fingerprint": "b-gemini", "assignment": {"persona": "api_web"}}
    res_a = owasp_assessment.investigate(
        repository_root=REPO_ROOT, run_root=run_a, batch=batch, packages=[pkg_a],
        role="control_assessor", profile=gemini_profile, settings=settings, resolver=resolver_a, infer=infer_gemini_query,
    )
    assert res_a["status"] == "succeeded"
    assert [c.reasoning for c in calls_a] == ["high", "medium"]

    # 2. Gemini schema error (ModelOutputError) stays at high
    run_b = tmp_path / "run-gemini-schema"
    run_b.mkdir()
    resolver_b, pkg_b = _make_owasp_boundary(monkeypatch, run_b)
    calls_b: list[ReviewModelRequest] = []

    def infer_gemini_schema(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        calls_b.append(req)
        if len(calls_b) == 1:
            raise ModelOutputError("malformed turn")
        return ModelResult(_owasp_final_turn(req), input_tokens=20, output_tokens=15)

    res_b = owasp_assessment.investigate(
        repository_root=REPO_ROOT, run_root=run_b, batch=batch, packages=[pkg_b],
        role="control_assessor", profile=gemini_profile, settings=settings, resolver=resolver_b, infer=infer_gemini_schema,
    )
    assert res_b["status"] == "succeeded"
    assert [c.reasoning for c in calls_b] == ["high", "high"]

    # 3. gpt-6.3-astra timeout retry stays at high
    run_c = tmp_path / "run-astra-timeout"
    run_c.mkdir()
    resolver_c, pkg_c = _make_owasp_boundary(monkeypatch, run_c)
    calls_c: list[ReviewModelRequest] = []

    def infer_astra_timeout(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        calls_c.append(req)
        if len(calls_c) == 1:
            raise ModelTimeout("timed out")
        return ModelResult(_owasp_final_turn(req), input_tokens=20, output_tokens=15)

    astra_profile = {**gemini_profile, "model": "gpt-6.3-astra"}
    res_c = owasp_assessment.investigate(
        repository_root=REPO_ROOT, run_root=run_c, batch=batch, packages=[pkg_c],
        role="control_assessor", profile=astra_profile, settings=settings, resolver=resolver_c, infer=infer_astra_timeout,
    )
    assert res_c["status"] == "succeeded"
    assert [c.reasoning for c in calls_c] == ["high", "high"]


def test_poc_writer_retry_steps_down_gemini_and_preserves_gpt_and_schema_retries(tmp_path: Path) -> None:
    base_settings = PocGenerationSettings.from_mapping(poc_support.settings_table())
    gemini_settings = replace(
        base_settings,
        max_attempts=2,
        retry_on_timeout=True,
        retry_on_provider_error=True,
        retry_on_invalid_output=True,
        models={
            base_settings.writer_profile: replace(
                base_settings.writer,
                provider="copilot-sdk",
                model="gemini-4-carbon",
                reasoning="high",
            )
        },
    )

    guidance = poc_writer.Guidance("registered poc guidance", "b" * 64)
    brief = Brief(
        {
            "schema": "appsec-review/poc-writer-brief/1",
            "sink": {"name": "spawn_worker"},
            "declarations": [{"name": "spawn_worker", "text": "int spawn_worker(void);", "predeclared": True}],
        },
        expectation_inputs=(), sink_names=(), gaps=(), synthesized_header=None,
    )
    reader = poc_writer.WorkspaceReader(tmp_path, {}, ("src",), lambda _: [])
    decline_reply = {
        "action": "final",
        "result": {
            "decline": {
                "status": "unsafe_to_attempt",
                "why": "Calling the signature requires invoking fork() and socket() directly in poc_*.",
            }
        },
    }

    seen_timeout: list[ReviewModelRequest] = []

    def infer_timeout(req: ReviewModelRequest, **_kw: Any) -> ModelResult:
        seen_timeout.append(req)
        if len(seen_timeout) == 1:
            raise ModelTimeout("timed out")
        return ModelResult(proposal=deepcopy(decline_reply), input_tokens=8, output_tokens=8)

    out_timeout = poc_writer.run_writer(
        brief, guidance=guidance, settings=gemini_settings, infer=infer_timeout,
        reader=reader, schemas=POC_SCHEMAS, claim_id="claim-poc-1",
    )
    assert out_timeout.status == "declined"
    assert [r.reasoning for r in seen_timeout] == ["high", "medium"]
    expected_sha = hashlib.sha256(canonical_json(json.loads(json.dumps(asdict(seen_timeout[1]), default=str)))).hexdigest()
    assert out_timeout.attempts[1].turns[0]["request_sha256"] == expected_sha

    seen_schema: list[ReviewModelRequest] = []

    def infer_schema(req: ReviewModelRequest, **_kw: Any) -> ModelResult:
        seen_schema.append(req)
        if len(seen_schema) == 1:
            raise ModelOutputError("not json")
        return ModelResult(proposal=deepcopy(decline_reply), input_tokens=8, output_tokens=8)

    out_schema = poc_writer.run_writer(
        brief, guidance=guidance, settings=gemini_settings, infer=infer_schema,
        reader=reader, schemas=POC_SCHEMAS, claim_id="claim-poc-2",
    )
    assert out_schema.status == "declined"
    assert [r.reasoning for r in seen_schema] == ["high", "high"]

    astra_settings = replace(
        gemini_settings,
        models={
            gemini_settings.writer_profile: replace(gemini_settings.writer, model="gpt-6.3-astra")
        },
    )
    seen_astra: list[ReviewModelRequest] = []

    def infer_astra(req: ReviewModelRequest, **_kw: Any) -> ModelResult:
        seen_astra.append(req)
        if len(seen_astra) == 1:
            raise ModelTimeout("timed out")
        return ModelResult(proposal=deepcopy(decline_reply), input_tokens=8, output_tokens=8)

    out_astra = poc_writer.run_writer(
        brief, guidance=guidance, settings=astra_settings, infer=infer_astra,
        reader=reader, schemas=POC_SCHEMAS, claim_id="claim-poc-3",
    )
    assert out_astra.status == "declined"
    assert [r.reasoning for r in seen_astra] == ["high", "high"]


def test_remediation_model_retry_steps_down_gemini_and_preserves_gpt_and_schema_behavior() -> None:
    gemini_profile = replace(
        RemediationModel.from_mapping(remediation_support.MODEL),
        provider="copilot-sdk",
        model="gemini-4-carbon",
        reasoning="high",
    )
    seen_gemini: list[ReviewModelRequest] = []

    def infer_gemini(req: ReviewModelRequest, **_kw: Any) -> ModelResult:
        seen_gemini.append(req)
        if len(seen_gemini) == 1:
            raise ProviderError(
                "Copilot session failed with a transient session error",
                retryable=True,
                code="session_error",
                provider_detail={"error_type": "query"},
            )
        return ModelResult({"action": "final", "result": {"safe": True}}, input_tokens=6, output_tokens=4)

    ans, receipt = run_remediation_model(
        infer=infer_gemini,
        profile=gemini_profile,
        role="remediation_writer",
        cell_id="remediation-writer:claim-1",
        guidance_text="rules",
        guidance_sha256="d" * 64,
        task={"kind": "unit"},
        validate=lambda v: v,
    )
    assert ans == {"safe": True} and receipt["status"] == "answered"
    assert [r.reasoning for r in seen_gemini] == ["high", "medium"]

    astra_profile = replace(gemini_profile, model="gpt-6.3-astra")
    seen_astra: list[ReviewModelRequest] = []

    def infer_astra(req: ReviewModelRequest, **_kw: Any) -> ModelResult:
        seen_astra.append(req)
        if len(seen_astra) == 1:
            raise ModelTimeout("timed out")
        return ModelResult({"action": "final", "result": {"safe": True}}, input_tokens=6, output_tokens=4)

    ans_astra, receipt_astra = run_remediation_model(
        infer=infer_astra,
        profile=astra_profile,
        role="remediation_writer",
        cell_id="remediation-writer:claim-2",
        guidance_text="rules",
        guidance_sha256="d" * 64,
        task={"kind": "unit"},
        validate=lambda v: v,
    )
    assert ans_astra == {"safe": True} and receipt_astra["status"] == "answered"
    assert [r.reasoning for r in seen_astra] == ["high", "high"]

    seen_schema: list[ReviewModelRequest] = []

    def infer_schema(req: ReviewModelRequest, **_kw: Any) -> ModelResult:
        seen_schema.append(req)
        raise ModelOutputError("bad output")

    ans_schema, receipt_schema = run_remediation_model(
        infer=infer_schema,
        profile=gemini_profile,
        role="remediation_writer",
        cell_id="remediation-writer:claim-3",
        guidance_text="rules",
        guidance_sha256="d" * 64,
        task={"kind": "unit"},
        validate=lambda v: v,
    )
    assert ans_schema is None and receipt_schema["status"] == "failed"
    assert [r.reasoning for r in seen_schema] == ["high"]
