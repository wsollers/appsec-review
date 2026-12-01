from __future__ import annotations

import asyncio
from io import BytesIO
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from types import ModuleType, SimpleNamespace
from urllib.error import HTTPError

import pytest

from appsec_review.inference import ModelOutputError, ModelRequest, ProviderError, ReviewModelRequest, infer, worker_scope
from appsec_review.inference.cyber_filter import LOG_DIR_ENV
from appsec_review.inference.execution import CallContext, Execution
from appsec_review.jobs.job_target_analysis_plan.planning import PROPOSAL_SCHEMA
from appsec_review.observability.events import PipelineLog


def _plan_request(provider: str = "copilot-sdk", *, schema: str = PROPOSAL_SCHEMA) -> ModelRequest:
    return ModelRequest(
        schema=schema,
        persona="security_architect",
        role="lead_analyst",
        guidance="Analyze bounded C++ decompression parser boundaries.",
        summary={"build_units": [], "guidance_bundle_sha256": "a" * 64},
        allowed_scanners=(),
        allowed_build_systems=(),
        allowed_components=(),
        allowed_paths=(),
        allowed_build_units=(),
        provider=provider,
        model="gpt-6.2-astra",
        reasoning="high",
        max_input_tokens=32000,
        max_output_tokens=4000,
    )


def _review_request(provider: str = "copilot-sdk") -> ReviewModelRequest:
    return ReviewModelRequest(
        schema="appsec-review/worker-turn/1",
        role="red_team_analyst",
        persona="stack_specialist",
        stack_profile="cpp",
        guidance_bundle_sha256="b" * 64,
        guidance_text="# Role: Red Team Analyst\nInspect CVE-2021-3520 integer overflow safely.",
        task_input={"lead_id": "lead-cve-2021-3520", "turn_protocol": {"mode": "structured"}},
        transcript=({"turn": 1, "tool": "query_sca_reachability", "summary": "LZ4_decompress_safe"},),
        provider=provider,
        model="gpt-6.2-astra",
        reasoning="high",
        max_input_tokens=64000,
        max_output_tokens=8000,
        cell_id="cell-1e29de48",
    )


def _install_fake_copilot(monkeypatch, *, session_events=(), failure=None, no_response=False):
    package, session_mod, events_mod = (
        ModuleType(name) for name in ("copilot", "copilot.session", "copilot.session_events")
    )
    sent: dict[str, str] = {}

    class AssistantMessageData(SimpleNamespace):
        pass

    class AssistantUsageData(SimpleNamespace):
        pass

    class SessionErrorData(SimpleNamespace):
        pass

    class SessionWarningData(SimpleNamespace):
        pass

    class Session:
        session_id = "sess-cyber-1"

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return False

        async def abort(self):
            return None

        async def send_and_wait(self, prompt, *, timeout):
            sent["wire_prompt"] = prompt
            for ev in session_events:
                state_opts["on_event"](SimpleNamespace(agent_id=None, data=ev))
            if failure is not None:
                raise failure
            if no_response:
                return None
            return SimpleNamespace(
                data=AssistantMessageData(
                    content=json.dumps({"schema": "appsec-review/worker-turn/1", "action": "final", "result": {}}),
                    message_id="m1",
                    model="gpt-6.2-astra",
                    tool_requests=None,
                )
            )

    state_opts: dict[str, object] = {}

    class Client:
        def __init__(self, **_options):
            self.reader = None

        async def start(self):
            self.reader = asyncio.create_task(asyncio.Event().wait())

        async def get_auth_status(self):
            return SimpleNamespace(isAuthenticated=True)

        async def stop(self):
            if self.reader is not None:
                self.reader.cancel()
                await asyncio.gather(self.reader, return_exceptions=True)

        async def ping(self):
            return None

        async def list_models(self):
            return [
                SimpleNamespace(
                    id="gpt-6.2-astra",
                    policy=SimpleNamespace(state="enabled"),
                    supported_reasoning_efforts=["high"],
                )
            ]

        async def list_sessions(self):
            return []

        async def delete_session(self, _sid):
            return None

        async def create_session(self, **opts):
            state_opts.update(opts)
            return Session()

    package.CopilotClient = Client
    session_mod.ModelCapabilitiesOverride = SimpleNamespace
    session_mod.ModelLimitsOverride = SimpleNamespace
    session_mod.PermissionDecisionUserNotAvailable = lambda: SimpleNamespace(kind="user-not-available")
    events_mod.AssistantMessageData = AssistantMessageData
    events_mod.AssistantUsageData = AssistantUsageData
    events_mod.SessionErrorData = SessionErrorData
    events_mod.SessionWarningData = SessionWarningData
    for mod in (package, session_mod, events_mod):
        monkeypatch.setitem(sys.modules, mod.__name__, mod)
    return events_mod, sent


def test_copilot_422_cybersecurity_rejection_logs_exact_wire_prompt_and_telemetry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    auth_dir = tmp_path / "copilot-home"
    auth_dir.mkdir(mode=0o700)
    monkeypatch.setenv("APPSEC_COPILOT_HOME", str(auth_dir))

    run_root = tmp_path / "runs" / "2026-11-27-9999"
    ctx = CallContext(
        run_root=run_root,
        run_id="2026-11-27-9999",
        job_id="job_inference_security_review",
        attempt_id="attempt_0002",
        step_id="lead_review",
        task_id="teams",
        package_id="finding_lead-cve-2021-3520",
        lane="lead_red_stack",
    )
    events_box: list[object] = []
    events_mod, sent = _install_fake_copilot(
        monkeypatch,
        session_events=events_box,
        failure=RuntimeError("Session aborted before response completed"),
    )
    events_box.append(
        events_mod.SessionErrorData(
            error_type="execution",
            message=(
                "Execution failed: CAPIError: 422 Invalid prompt: This content was flagged for possible "
                "cybersecurity risk. Bearer ghu_secretTokenValue123456 "
                "(Request ID: D508:B2F79:98853:BC24B:6B0A642D)"
            ),
            status_code=422,
        )
    )

    execution = Execution(timeout_seconds=30, max_calls=2, context=ctx)
    req = _review_request("copilot-sdk")
    with worker_scope():
        with pytest.raises(ProviderError) as raised:
            execution.call(infer, req, timeout_seconds=10)

    assert raised.value.code == "content_filter"
    assert raised.value.retryable is False
    assert "cybersecurity" not in str(raised.value)
    assert "ghu_secret" not in str(raised.value)

    rej_dir = run_root / "data" / "logs" / "cyber-filter-rejections"
    index_lines = (rej_dir / "index.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert len(index_lines) == 1
    idx = json.loads(index_lines[0])
    assert idx["run_id"] == "2026-11-27-9999"
    assert idx["job_id"] == "job_inference_security_review"
    assert idx["cell_id"] == "cell-1e29de48"
    assert idx["package_id"] == "finding_lead-cve-2021-3520"
    assert idx["status_code"] == 422
    assert idx["provider_request_id"] == "D508:B2F79:98853:BC24B:6B0A642D"
    assert "ghu_secret" not in (idx["provider_message"] or "")
    assert "<redacted>" in (idx["provider_message"] or "")

    record = json.loads((rej_dir / idx["record_path"]).read_text(encoding="utf-8"))
    prompt_file = rej_dir / idx["prompt_path"]
    assert prompt_file.read_text(encoding="utf-8") == sent["wire_prompt"]
    assert record["exact_prompt"]["user_prompt"] == sent["wire_prompt"]
    assert record["exact_prompt"]["system_prompt"] is None
    assert "CVE-2021-3520" in prompt_file.read_text(encoding="utf-8")
    if os.name != "nt":
        assert stat.S_IMODE(prompt_file.stat().st_mode) == 0o600

    events = [
        json.loads(line)
        for line in (run_root / "data" / "logs" / "pipeline.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    cyber_events = [ev for ev in events if ev["event_type"] == "MODEL_CYBER_FILTER_REJECTED"]
    assert len(cyber_events) == 1
    details = cyber_events[0]["details"]
    assert details["provider_request_id"] == "D508:B2F79:98853:BC24B:6B0A642D"
    assert details["status_code"] == 422
    assert details["prompt_path"].endswith(".prompt.txt")
    assert "CVE-2021-3520" not in json.dumps(cyber_events[0])


def test_anthropic_http_policy_and_refusal_stop_reason_log_both_system_and_user_prompts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log_dir = tmp_path / "standalone-cyber-logs"
    monkeypatch.setenv(LOG_DIR_ENV, str(log_dir))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-secretApiKey999999")

    captured_bodies: list[dict[str, object]] = []

    def fake_http_policy(http_request, timeout):
        captured_bodies.append(json.loads(http_request.data))
        err_payload = json.dumps({
            "type": "error",
            "error": {
                "type": "invalid_request_error",
                "message": "Output blocked by content filtering policy",
            },
        }).encode("utf-8")
        raise HTTPError(
            http_request.full_url,
            400,
            "Bad Request",
            {"request-id": "req_01cyberblock"},
            BytesIO(err_payload),
        )

    monkeypatch.setattr("appsec_review.inference.anthropic_api.urlopen", fake_http_policy)
    req = _review_request("anthropic-api")
    with pytest.raises(ProviderError) as raised:
        infer(req, timeout_seconds=15)
    assert raised.value.code == "content_filter"

    # Second case: HTTP 200 with stop_reason="refusal"
    class FakeRefusalResponse:
        def __init__(self):
            self.done = False

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def read(self, _limit):
            if self.done:
                return b""
            self.done = True
            return json.dumps({
                "content": [{"type": "text", "text": "I cannot assist with exploit development."}],
                "stop_reason": "refusal",
                "usage": {"input_tokens": 25, "output_tokens": 9},
            }).encode("utf-8")

    def fake_refusal_open(http_request, timeout):
        captured_bodies.append(json.loads(http_request.data))
        return FakeRefusalResponse()

    monkeypatch.setattr("appsec_review.inference.anthropic_api.urlopen", fake_refusal_open)
    with pytest.raises(ModelOutputError) as refusal_exc:
        infer(req, timeout_seconds=15)
    assert refusal_exc.value.failure_class == "refusal"
    assert refusal_exc.value.stop_reason == "refusal"

    rows = [json.loads(line) for line in (log_dir / "index.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 2
    assert rows[0]["failure_code"] == "content_filter"
    assert rows[0]["provider_request_id"] == "req_01cyberblock"
    assert rows[1]["rejection_kind"] == "model_refusal"

    for row, sent_body in zip(rows, captured_bodies, strict=True):
        assert (log_dir / row["prompt_path"]).read_text(encoding="utf-8") == sent_body["messages"][0]["content"]
        assert (log_dir / row["system_prompt_path"]).read_text(encoding="utf-8") == sent_body["system"]


def test_claude_cli_policy_exit_and_planning_mode_log_prompts_while_ordinary_errors_do_not(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log_dir = tmp_path / "cli-cyber-logs"
    monkeypatch.setenv(LOG_DIR_ENV, str(log_dir))
    monkeypatch.setattr("appsec_review.inference.claude_cli.shutil.which", lambda _: "/bin/claude")

    # 1. Ordinary CLI exit does NOT create cyber-filter logs
    monkeypatch.setattr(
        "appsec_review.inference.claude_cli.subprocess.run",
        lambda argv, **kw: subprocess.CompletedProcess(argv, 1, "", "network timeout"),
    )
    with pytest.raises(ProviderError) as ordinary:
        infer(_plan_request("claude-cli"), timeout_seconds=10)
    assert ordinary.value.code == "cli_exit"
    assert not (log_dir / "index.jsonl").exists()

    # 2. Cybersecurity policy exit on target-analysis planning schema logs exact prompt
    seen_stdin: list[str] = []

    def policy_exit(argv, **kw):
        seen_stdin.append(kw["input"])
        return subprocess.CompletedProcess(
            argv,
            1,
            "",
            "API Error: 400 Output blocked by content filtering policy (Request ID: req_cli_77)",
        )

    monkeypatch.setattr("appsec_review.inference.claude_cli.subprocess.run", policy_exit)
    planning_req = _plan_request("claude-cli", schema="appsec-review/target-analysis-proposal/3")
    with pytest.raises(ProviderError) as blocked:
        infer(planning_req, timeout_seconds=10)
    assert blocked.value.code == "content_filter"

    rows = [json.loads(line) for line in (log_dir / "index.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 1
    assert rows[0]["provider_request_id"] == "req_cli_77"
    assert (log_dir / rows[0]["prompt_path"]).read_text(encoding="utf-8") == seen_stdin[0]


def test_copilot_policy_blocked_warning_logs_exact_prompt_and_preserves_provider_ast_contract(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import ast
    from appsec_review import inference

    for module in (inference.anthropic_api, inference.claude_cli, inference.copilot_sdk):
        tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
        assert not [
            node for node in tree.body if isinstance(node, ast.ClassDef) and node.name != "ModelOutputError"
        ]
    assert set(inference.PROVIDERS.values()) == {
        inference.anthropic_api.send,
        inference.claude_cli.send,
        inference.copilot_sdk.send,
    }

    auth_dir = tmp_path / "copilot-home"
    auth_dir.mkdir(mode=0o700)
    monkeypatch.setenv("APPSEC_COPILOT_HOME", str(auth_dir))
    log_dir = tmp_path / "policy-warn-logs"
    monkeypatch.setenv(LOG_DIR_ENV, str(log_dir))

    events_box: list[object] = []
    events_mod, sent = _install_fake_copilot(monkeypatch, session_events=events_box, no_response=True)
    events_box.append(events_mod.SessionWarningData(warning_type="policy_blocked", message="Blocked by enterprise policy"))

    with worker_scope():
        with pytest.raises(ProviderError) as raised:
            infer(_plan_request("copilot-sdk"), timeout_seconds=10)
    assert raised.value.code == "content_filter"

    rows = [json.loads(line) for line in (log_dir / "index.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 1
    assert rows[0]["provider_error_code"] == "policy_blocked"
    assert (log_dir / rows[0]["prompt_path"]).read_text(encoding="utf-8") == sent["wire_prompt"]


def test_copilot_non_policy_session_errors_retain_provider_detail_without_cyber_filter_logs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    auth_dir = tmp_path / "copilot-home"
    auth_dir.mkdir(mode=0o700)
    monkeypatch.setenv("APPSEC_COPILOT_HOME", str(auth_dir))

    run_root = tmp_path / "runs" / "2026-12-01-0001"
    ctx = CallContext(
        run_root=run_root,
        run_id="2026-12-01-0001",
        job_id="job_inference_security_review",
        attempt_id="attempt_0001",
        step_id="lead_review",
        task_id="teams",
        package_id="finding_lead-cve-2021-3520",
        lane="lead_red_stack",
    )
    events_box: list[object] = []
    events_mod, _ = _install_fake_copilot(
        monkeypatch,
        session_events=events_box,
        failure=Exception("Session error: Execution failed: upstream reset Bearer ghu_secretTokenValue123456"),
    )
    events_box.append(
        events_mod.SessionErrorData(
            status_code=None,
            error_type="execution",
            message=(
                "Execution failed: upstream reset Bearer ghu_secretTokenValue123456 "
                "(Request ID: A1B2:C3D4)"
            ),
        )
    )

    execution = Execution(timeout_seconds=30, max_calls=2, context=ctx)
    req = _review_request("copilot-sdk")
    with worker_scope():
        with pytest.raises(ProviderError) as raised:
            execution.call(infer, req, timeout_seconds=10)

    assert raised.value.code == "session_error"
    assert raised.value.retryable is True
    assert raised.value.policy_detail is None
    assert raised.value.provider_detail is not None
    assert raised.value.provider_detail["provider_request_id"] == "A1B2:C3D4"
    assert not (run_root / "data" / "logs" / "cyber-filter-rejections").exists()

    events, _ = PipelineLog(run_root).read()
    assert not [ev for ev in events if ev["event_type"] == "MODEL_CYBER_FILTER_REJECTED"]
    completed = [ev for ev in events if ev["event_type"] == "MODEL_CALL_COMPLETED"]
    assert len(completed) == 1
    assert completed[0]["details"]["provider_detail"]["provider_request_id"] == "A1B2:C3D4"
    assert "ghu_secret" not in json.dumps(events)
