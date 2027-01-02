from __future__ import annotations

import asyncio
from dataclasses import fields, replace
import json
from pathlib import Path
import sys
from types import ModuleType, SimpleNamespace

import pytest

from appsec_review.config import load_config
from appsec_review.inference import PROVIDERS, MODEL_CHECKS, _copilot_worker, worker_scope
from appsec_review.inference import copilot_sdk
from appsec_review.inference.claude_cli import ModelOutputError
from appsec_review.inference.request import FixedTextRequest, ModelRequest, ReviewModelRequest
from appsec_review.inference.errors import (
    CopilotRoutingError, ExecutionContractError, ExecutionLimit, FailureCategory, ModelCancelled,
    ModelTimeout, ProviderError, failure_category,
)
from appsec_review.jobs.job_review_intake.job import configured_models


ROOT = Path(__file__).parents[1]
SCHEMA = "appsec-review/target-analysis-proposal/2"
VALUE = {"schema": SCHEMA, "component_proposals": [], "build_recipes": []}


def request() -> ModelRequest:
    return ModelRequest(
        schema=SCHEMA, persona="p", role="r", guidance="registered guidance", summary={},
        allowed_scanners=(), allowed_build_systems=(), allowed_components=(),
        allowed_paths=(), allowed_build_units=(), provider="copilot-sdk",
        model="claude-haiku-5.5", reasoning="low", max_input_tokens=1000, max_output_tokens=200,
    )


@pytest.fixture(autouse=True)
def fake_sdk_modules(monkeypatch):
    """Exercise our real adapter with only the optional SDK boundary replaced."""
    package, session, events = (ModuleType(name) for name in
                                ("copilot", "copilot.session", "copilot.session_events"))
    package.CopilotClient = SimpleNamespace
    session.ModelCapabilitiesOverride = SimpleNamespace
    session.ModelLimitsOverride = SimpleNamespace
    session.PermissionDecisionUserNotAvailable = lambda: SimpleNamespace(kind="user-not-available")

    class AssistantMessageData(SimpleNamespace):
        pass

    class AssistantUsageData(SimpleNamespace):
        pass

    class SessionErrorData(SimpleNamespace):
        pass

    class SessionWarningData(SimpleNamespace):
        pass

    class RawSessionEventData(SimpleNamespace):
        pass

    events.RawSessionEventData = RawSessionEventData
    events.AssistantMessageData = AssistantMessageData
    events.AssistantUsageData = AssistantUsageData
    events.SessionErrorData = SessionErrorData
    events.SessionWarningData = SessionWarningData
    for module in (package, session, events):
        monkeypatch.setitem(sys.modules, module.__name__, module)


@pytest.fixture
def sdk(monkeypatch, tmp_path, fake_sdk_modules):
    import copilot
    from copilot.session_events import AssistantMessageData, AssistantUsageData

    state = SimpleNamespace(options=None, prompt=None, closed=False, aborted=False,
                            response=json.dumps(VALUE), served="claude-haiku-5.5",
                            policy="enabled", reasoning=["low"], delay=0, tools=None,
                            models=["claude-haiku-5.5"], input_tokens=10, output_tokens=20,
                            cache_read_tokens=3, write_usage={}, extra_usage=[], usage=True, failure=None,
                            session_events=(), exit_events=(), event_agent_id=None, final=None,
                            abort_error=None, exit_error=None, exit_delay=0, abort_delay=0,
                            exit_started=False, client_closed=False, raw_prompt=None,
                            starts=0, stops=0, listings=0, session_count=0, sends=0, loops=[],
                            working_dirs=[], deleted=[], stop_error=None, delete_error=None, ping_error=None, billing=None, capabilities=None)

    def emit(events):
        for data in events:
            agent_id = getattr(data, "agent_id", state.event_agent_id)
            state.options["on_event"](SimpleNamespace(agent_id=agent_id, data=data))

    class Session:
        def __init__(self, number):
            self.session_id = f"test-session-{number}"

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            state.exit_started = True
            await asyncio.sleep(state.exit_delay)
            emit(state.exit_events)
            state.closed = True
            if state.exit_error:
                raise state.exit_error

        async def abort(self):
            state.aborted = True
            await asyncio.sleep(state.abort_delay)
            if state.abort_error:
                raise state.abort_error

        async def send_and_wait(self, prompt, *, timeout):
            state.sends += 1
            state.raw_prompt = prompt
            state.prompt = json.loads(prompt)
            emit(state.session_events)
            await asyncio.sleep(state.delay)
            if state.failure:
                raise state.failure
            if getattr(state, "no_response", False):
                return None
            if state.usage:
                for counts in [(state.input_tokens, state.output_tokens, state.cache_read_tokens),
                               *state.extra_usage]:
                    state.options["on_event"](SimpleNamespace(agent_id=None, data=AssistantUsageData(
                        model=state.served, input_tokens=counts[0], output_tokens=counts[1],
                        cache_read_tokens=counts[2], **(counts[3] if len(counts) > 3 else state.write_usage))))
            return SimpleNamespace(data=state.final or AssistantMessageData(
                content=state.response, message_id="message", model=state.served,
                tool_requests=state.tools))

    class Client:
        def __init__(self, **options):
            self.working = options["working_directory"]

        async def start(self):
            state.starts += 1
            state.loops.append(asyncio.get_running_loop())
            self.reader = asyncio.create_task(asyncio.Event().wait())

        async def get_auth_status(self):
            return SimpleNamespace(isAuthenticated=True)

        async def stop(self):
            state.stops += 1
            state.client_closed = True
            self.reader.cancel()
            await asyncio.gather(self.reader, return_exceptions=True)
            if state.stop_error:
                raise state.stop_error

        async def ping(self):
            assert not self.reader.done() and Path(self.working).is_dir()
            if state.ping_error:
                raise state.ping_error

        async def delete_session(self, session_id):
            if state.delete_error:
                raise state.delete_error
            state.deleted.append(session_id)

        async def list_models(self):
            state.listings += 1
            return [SimpleNamespace(id=name, policy=SimpleNamespace(state=state.policy),
                                    supported_reasoning_efforts=state.reasoning,
                                    billing=state.billing,
                                    capabilities=state.capabilities) for name in state.models]

        async def create_session(self, **options):
            state.options = options
            state.session_count += 1
            path = Path(options["working_directory"])
            assert path == Path(options["config_directory"]) and str(path) != self.working
            assert path.is_dir() and path.stat().st_mode & 0o077 == 0
            state.working_dirs.append(path)
            return Session(state.session_count)

    monkeypatch.setattr(copilot, "CopilotClient", Client)
    monkeypatch.setenv("APPSEC_COPILOT_HOME", str(tmp_path))
    monkeypatch.setattr(_copilot_worker.tempfile, "tempdir", str(tmp_path))
    return state


def test_profile_preserves_legacy_dev_bindings_with_prod_like_limits_and_budgets():
    dev = load_config(ROOT / "appsec-review.toml", profile="dev")
    copilot = load_config(ROOT / "appsec-review.toml", profile="copilot-dev")
    before, after = json.loads(dev.resolved_json), json.loads(copilot.resolved_json)
    required = configured_models(after)
    assert len(required) == len(configured_models(before))
    inherited = []
    for item in required:
        settings = after["jobs"][item["job_id"]]
        original = before["jobs"][item["job_id"]]
        for key in item["setting"].split("."):
            settings, original = settings[key], original[key]
        quick_look = item["setting"] in {
            "settings.models.first_check", "settings.models.third_look", "settings.models.second_opinion"}
        expected_in, expected_out = (
            (200000, 64000) if item["job_id"] == "job_independent_review_club"
            else (128000, 32000) if quick_look else (800000, 256000)
        )
        assert settings["max_input_tokens"] == expected_in
        assert settings["max_output_tokens"] == expected_out
        assert settings["timeout_seconds"] >= 600
        if item["provider"] == "claude-cli":
            inherited.append((item["job_id"], item["setting"]))
            assert (settings["provider"], settings["model"]) == (original["provider"], original["model"])
        else:
            model = {("job_inference_security_review", "settings.models.first_check"): "gemini-4-hydrogen",
                     ("job_inference_security_review", "settings.models.third_look"): "gemini-4-hydrogen",
                     ("job_lean_statement_check", "settings.models.default"): "claude-sonnet-5.5"}.get(
                         (item["job_id"], item["setting"]), "claude-haiku-5.5")
            assert (item["provider"], item["model"]) == ("copilot-sdk", model)
    assert sorted(inherited) == [
        ("job_inference_security_review", "settings.models.planner"),
        ("job_inference_security_review", "settings.models.verifier"),
    ]
    assert after["jobs"]["job_owasp_control_assessment"]["settings"]["max_turns"] == 8
    review_settings = after["jobs"]["job_inference_security_review"]["settings"]
    assert review_settings["lanes"]["exploration_enabled"] is True
    assert review_settings["lanes"]["exploration_reserve"] == 20
    assert review_settings["teams"]["review_teams"] == "auto"
    assert review_settings["rounds"]["max_active_claims"] == 1000
    budgets = review_settings["budgets"]
    assert budgets == {
        "max_input_tokens": "all", "max_output_tokens": "all",
        "max_model_turns": "all", "max_retrieval_queries": "all",
        "budget_team_packages": "all", "timeout_seconds": 0, "stage_stall_seconds": 7200,
        "min_requests_per_turn": 1, "max_requests_per_turn": 32,
        "max_window_lines": 240,
    }
    assert copilot.profile_sha256 and copilot.profile_sha256 != dev.profile_sha256
    assert PROVIDERS["copilot-sdk"] is copilot_sdk.send
    assert MODEL_CHECKS["copilot-sdk"] is copilot_sdk.models


def test_transport_is_tool_free_and_records_usage(sdk):
    sdk.capabilities = SimpleNamespace(limits=SimpleNamespace(max_output_tokens=128_000))
    result = copilot_sdk.send(request(), timeout_seconds=5)
    assert result.proposal == VALUE
    assert (result.input_tokens, result.output_tokens, result.cache_tokens) == (10, 20, 3)
    options = sdk.options
    assert options["available_tools"] == options["tools"] == options["custom_agents"] == []
    assert options["excluded_tools"] == ["builtin:*", "mcp:*", "custom:*"]
    assert options["mcp_servers"] == {} and options["skip_custom_instructions"] is True
    for key in ("enable_config_discovery", "enable_on_demand_instruction_discovery", "enable_file_hooks",
                "enable_host_git_operations", "enable_skills", "enable_session_store",
                "enable_session_telemetry", "request_extensions"):
        assert options[key] is False
    assert options["on_permission_request"](None, None).kind == "user-not-available"
    assert options["model_capabilities"].limits.max_output_tokens == 200
    assert sdk.prompt["task"] == "registered guidance"
    assert sdk.closed


def test_fixed_text_is_appended_to_the_system_text_and_only_when_a_request_has_it(sdk):
    copilot_sdk.send(request(), timeout_seconds=5)
    assert "system_message" not in sdk.options
    plain = sdk.raw_prompt
    values = {item.name: getattr(request(), item.name) for item in fields(ModelRequest) if item.init}
    fixed = FixedTextRequest(**values | {"role": "lean_proof_writer"}, fixed_text_name="lean-proof-writer")
    copilot_sdk.send(fixed, timeout_seconds=5)
    assert sdk.options["system_message"] == {"mode": "append", "content": fixed.fixed_text.text}
    assert json.loads(sdk.raw_prompt).keys() == json.loads(plain).keys()
    assert fixed.fixed_text.text[:200] not in sdk.raw_prompt


def _limits(**known):
    return SimpleNamespace(limits=SimpleNamespace(**known))


def _reported(prompt, output):
    from copilot.session_events import AssistantUsageData

    return AssistantUsageData(model="claude-haiku-5.5", input_tokens=1, output_tokens=1,
                              max_prompt_tokens=prompt, max_output_tokens=output)


@pytest.mark.parametrize("model_limits,configured,sent", [
    pytest.param({"max_prompt_tokens": 936_000, "max_output_tokens": 128_000}, (200_000, 32_768), (200_000, 32_768),
                 id="within-the-model"),
    pytest.param({"max_prompt_tokens": 136_000, "max_output_tokens": 64_000}, (200_000, 256_000), (136_000, 64_000),
                 id="capped-at-the-model"),
    pytest.param({"max_context_window_tokens": 200_000, "max_output_tokens": 64_000}, (200_000, 256_000),
                 (136_000, 64_000), id="window-shared-with-the-output"),
    pytest.param({"max_prompt_tokens": 936_000}, (200_000, 32_768), (200_000, None), id="unknown-output-maximum"),
])
def test_configured_limits_are_sent_capped_at_what_the_model_allows(sdk, model_limits, configured, sent):
    sdk.capabilities = _limits(**model_limits)
    copilot_sdk.send(replace(request(), max_input_tokens=configured[0], max_output_tokens=configured[1]),
                     timeout_seconds=5)
    limits = sdk.options["model_capabilities"].limits
    assert (limits.max_prompt_tokens, limits.max_output_tokens) == sent


@pytest.mark.parametrize("reported,expected", [
    pytest.param((1000, 200), {"input": (1000, "applied"), "output": (200, "applied")}, id="applied"),
    pytest.param((900, 100), {"input": (900, "capped"), "output": (100, "capped")}, id="model-allows-less"),
    pytest.param((1000, 32_000), {"input": (1000, "applied"), "output": (32_000, "not_applied")}, id="fixed-higher"),
    pytest.param((1000, None), {"input": (1000, "applied"), "output": (None, "not_applied")}, id="none-sent"),
    pytest.param(None, {"input": (None, "unknown"), "output": (None, "unknown")}, id="nothing-reported"),
])
def test_call_record_says_which_limits_were_in_effect(sdk, tmp_path, reported, expected):
    from appsec_review.inference import infer
    from appsec_review.inference.execution import CallContext, Execution
    from appsec_review.observability.events import PipelineLog

    if reported is not None:
        sdk.usage = False
        sdk.session_events = (_reported(*reported),)
    execution = Execution(timeout_seconds=30, max_calls=1, context=CallContext(
        tmp_path, "run", "job_inference_security_review", "attempt_0001", "step", "task"))
    execution.call(infer, request(), timeout_seconds=30)
    want = {name: {"configured": {"input": 1000, "output": 200}[name], "in_effect": value, "status": status}
            for name, (value, status) in expected.items()}
    path, = (tmp_path / "data/inference-executions").rglob("*.json")
    assert json.loads(path.read_bytes())["model_limits"] == want
    done, = [event for event in PipelineLog(tmp_path).read()[0] if event["event_type"] == "MODEL_CALL_COMPLETED"]
    assert done["details"]["model_limits"] == want


def test_output_limit_the_runtime_cannot_apply_is_dropped_and_recorded(sdk, monkeypatch):
    import copilot
    from copilot.session_events import SessionErrorData

    sdk.capabilities = _limits(max_prompt_tokens=936_000, max_output_tokens=128_000)
    message = "Execution failed: Output token limit 32000 exceeds the advertised maximum of 200 tokens"

    class FixedOutput(copilot.CopilotClient):
        async def create_session(self, **options):
            session = await super().create_session(**options)
            if options["model_capabilities"].limits.max_output_tokens is not None:
                async def refuse(_prompt, *, timeout):
                    options["on_event"](SimpleNamespace(agent_id=None, data=SessionErrorData(message=message)))
                    raise RuntimeError(f"Session error: {message}")
                session.send_and_wait = refuse
            return session

    monkeypatch.setattr(copilot, "CopilotClient", FixedOutput)
    sdk.usage = False
    sdk.session_events = (_reported(1000, 32_000),)
    result = copilot_sdk.send(request(), timeout_seconds=30)
    assert result.proposal == VALUE
    assert (sdk.session_count, sdk.sends, sdk.starts) == (2, 1, 1)
    assert result.model_limits["output"] == {"configured": 200, "in_effect": 32_000, "status": "not_applied"}


def test_prompt_over_the_limit_reports_its_size_and_the_limit(sdk):
    from copilot.session_events import SessionErrorData
    from appsec_review.inference.errors import PromptLimitExceeded

    message = "Execution failed: Request exceeds the model's prompt budget after reserving output (1400 tokens; limit 1000)"
    sdk.capabilities = _limits(max_prompt_tokens=936_000, max_output_tokens=128_000)
    sdk.session_events = (SessionErrorData(message=message),)
    sdk.failure = RuntimeError(f"Session error: {message}")
    with pytest.raises(PromptLimitExceeded) as refused:
        copilot_sdk.send(request(), timeout_seconds=5)
    error = refused.value
    assert (error.code, error.tokens, error.cap, error.dimension) == ("model_token_cap", 1400, 1000, "input")
    assert error.model_limits["input"] == {"configured": 1000, "in_effect": 1000, "status": "applied"}
    assert error.model_limits["output"]["status"] == "unknown"


def test_production_profile_applies_prod_like_copilot_limits_and_strong_roles():
    prod = load_config(ROOT / "appsec-review.toml", profile="prod")
    copilot = load_config(ROOT / "appsec-review.toml", profile="copilot-prod")
    after = json.loads(copilot.resolved_json)
    inherited = []
    for item in configured_models(after):
        model = after["jobs"][item["job_id"]]
        for key in item["setting"].split("."):
            model = model[key]
        # These have their own model in every tier.
        if item["setting"] in {"settings.models.third_look", "settings.models.second_opinion"}:
            assert item["provider"] == "copilot-sdk"
            continue
        if item["setting"] == "settings.models.first_check":  # stays on the cheap model in every tier
            assert (item["provider"], item["model"]) == ("copilot-sdk", "claude-haiku-5.5")
            continue
        assert model["max_input_tokens"] == 800000
        assert model["max_output_tokens"] == 256000
        assert model["timeout_seconds"] >= 600
        if item["provider"] == "claude-cli":
            inherited.append((item["job_id"], item["setting"]))
        else:
            assert item["provider"] == "copilot-sdk"
            assert item["model"] in {"claude-sonnet-5.5", "claude-opus-5.5"}
    assert sorted(inherited) == [
        ("job_inference_security_review", "settings.models.planner"),
        ("job_inference_security_review", "settings.models.verifier"),
    ]
    assert after["jobs"]["job_owasp_control_assessment"]["settings"]["max_turns"] == 8
    review = copilot.job("job_inference_security_review").typed_settings
    assert review.models["default"].model == "claude-sonnet-5.5"
    assert review.models["strong"].model == "claude-opus-5.5"
    assert review.lanes.exploration_enabled is True and review.lanes.exploration_reserve == 20
    assert review.teams.review_teams == 7 and review.rounds.max_active_claims == 1000
    assert after["jobs"]["job_inference_security_review"]["settings"]["budgets"] == {
        "max_input_tokens": 10000000000, "max_output_tokens": 1000000000,
        "max_model_turns": 100000, "max_retrieval_queries": 400000,
        "budget_team_packages": "all", "timeout_seconds": 0, "stage_stall_seconds": 7200,
        "min_requests_per_turn": 1, "max_requests_per_turn": 32,
        "max_window_lines": 240,
    }
    for role in ("independent_verifier", "adjudication_judge"):
        assert review.roles[role].model_profile == "strong"
    assert copilot.profile_sha256 and copilot.profile_sha256 != prod.profile_sha256
    assert copilot.resolved_sha256 != prod.resolved_sha256
    record = after["configuration_profile"]
    assert record["name"] == "copilot-prod"
    assert record["sha256"] == copilot.profile_sha256
    assert record["document"]["jobs"]["job_inference_security_review"]["settings"]["models"]["strong"]["model"] == "claude-opus-5.5"


def test_production_verification_requires_every_model_without_inference(sdk, monkeypatch):
    import appsec_review.jobs.job_review_intake.job as intake_job

    orig_configured = intake_job.configured_models
    monkeypatch.setattr(
        intake_job,
        "configured_models",
        lambda doc: [m for m in orig_configured(doc) if m["provider"] == "copilot-sdk"],
    )
    monkeypatch.setenv("APPSEC_REVIEW_PROFILE", "copilot-prod")
    sdk.models = ["claude-sonnet-5.5", "claude-opus-5.5", "gemini-4-neon", "claude-haiku-5.5"]
    assert copilot_sdk.verify()["models"] == ["claude-haiku-5.5", "claude-opus-5.5", "claude-sonnet-5.5", "gemini-4-neon"]
    assert sdk.options is None
    sdk.models.remove("claude-opus-5.5")
    with pytest.raises(RuntimeError, match="claude-opus-5.5"):
        copilot_sdk.verify()
    assert sdk.options is None


def test_review_turn_uses_shared_prompt_and_repair(sdk):
    req = ReviewModelRequest(schema="appsec-review/worker-turn/1", role="red", persona="p",
                             stack_profile="native", guidance_bundle_sha256="a" * 64,
                             guidance_text="registered", task_input={"id": 1}, transcript=(),
                             provider="copilot-sdk", model="claude-haiku-5.5", reasoning="low",
                             max_input_tokens=1000, max_output_tokens=200, repair_errors=("invalid",))
    sdk.response = json.dumps({"schema": req.schema, "action": "final", "result": {}})
    assert copilot_sdk.send(req, timeout_seconds=5).proposal["action"] == "final"
    assert sdk.prompt["guidance"] == "registered"
    assert sdk.prompt["repair"]["validation_errors"] == ["invalid"]
    assert "catalog_summary" not in sdk.prompt


@pytest.mark.parametrize("policy", ["disabled", "unconfigured"])
def test_unavailable_model_never_falls_back(sdk, policy):
    sdk.policy = policy
    assert not copilot_sdk.models([request().model], timeout_seconds=5)["models"][request().model]["available"]
    with pytest.raises(RuntimeError, match="unavailable"):
        copilot_sdk.send(request(), timeout_seconds=5)
    assert sdk.options is None


def test_exact_model_and_reasoning_are_required(sdk):
    with pytest.raises(RuntimeError, match="unavailable"):
        copilot_sdk.send(replace(request(), model="not-listed"), timeout_seconds=5)
    with pytest.raises(ValueError, match="reasoning"):
        copilot_sdk.send(replace(request(), reasoning="max"), timeout_seconds=5)
    sdk.served = "another-model"
    with pytest.raises(CopilotRoutingError, match="served_model_mismatch"):
        copilot_sdk.send(request(), timeout_seconds=5)


@pytest.mark.parametrize("reason,served,notification,first_error", [
    ("served_model_mismatch", "another-model", "MODEL_SERVED_DOWNGRADED", False),
    ("unrequested_prompt_budget", None, "MODEL_PROMPT_BUDGET_REJECTED", False),
    ("missing_model_identity", None, None, False),
    ("conflicting_model_identity", None, None, False),
    ("served_model_mismatch", "another-model", "MODEL_SERVED_DOWNGRADED", True),
])
def test_rejected_dispatch_receipt_and_cell_gap(sdk, monkeypatch, tmp_path, reason, served, notification, first_error):
    from contextlib import ExitStack
    from uuid import uuid4
    from copilot.session_events import AssistantUsageData, SessionErrorData
    from appsec_review.config.loader import JobConfig
    from appsec_review.inference import infer
    from appsec_review.inference.execution import CallContext
    from appsec_review.observability.events import EventLog, PipelineLog
    from appsec_review.observability.model_metrics import aggregate_model_calls
    from appsec_review.runtime import execution_safety as safety
    from appsec_review.runtime.job import JobContext
    from appsec_review.storage.shared import SharedArtifacts, publication_scope_for_owner
    from tests.review.test_cells import run, spec

    async def no_sleep(_seconds):
        pass

    monkeypatch.setattr(copilot_sdk.asyncio, "sleep", no_sleep)
    sdk.response = "private-invalid-payload"
    req = request()
    sdk.served = None if reason == "missing_model_identity" else "another-model"
    if reason == "conflicting_model_identity":
        sdk.session_events = (AssistantUsageData(model=req.model, input_tokens=1, output_tokens=1),)
    if reason == "unrequested_prompt_budget":
        msg = "Execution failed: Request exceeds the model's prompt budget (208548 tokens; limit 128000)"
        sdk.session_events = (SessionErrorData(message=msg),)
        sdk.failure = RuntimeError(f"Session error: {msg}")
        sdk.capabilities = SimpleNamespace(limits=SimpleNamespace(max_prompt_tokens=800_000))

    context = CallContext(tmp_path, "run", "job_inference_security_review", "attempt_0001", "hunt_review",
                          "teams", package_id="package-1")
    attempt = tmp_path / "jobs" / context.job_id / "default" / context.attempt_id
    job = JobContext(run_id=context.run_id, attempt_id=context.attempt_id, trigger="test",
                     repository_root=ROOT, run_root=tmp_path, attempt_root=attempt, metadata_root=tmp_path,
                     orchestration={}, config=JobConfig(context.job_id, "review", 1, None, {}, {}),
                     events=EventLog(attempt / "events.jsonl"))
    with ExitStack() as stack:
        stack.enter_context(publication_scope_for_owner(SharedArtifacts.for_job(job)))
        if first_error:
            policy = safety.policy(str(uuid4()), {"source_commit": "a" * 40, "target_commit": "b" * 40,
                                                  "configuration": {"profile": "copilot-dev"}})
            guardian = stack.enter_context(safety.AdmissionGuardian(policy, tmp_path, resolved_config_sha256="c" * 64))
            stack.enter_context(safety.safety_scope(policy))
        stack.callback(job.close_gap_streams)
        if first_error:
            with pytest.raises(safety.ReviewStopped, match=reason):
                run(tmp_path, infer, cell_spec=spec(provider=req.provider, model=req.model, reasoning=req.reasoning,
                                                    max_input_tokens=800_000),
                    max_attempts=3, retry_on_invalid_output=True, execution_context=context)
            assert guardian.stopped.is_set()
            with pytest.raises(safety.ReviewStopped):
                safety.check_running()
        else:
            outcome = run(tmp_path, infer, cell_spec=spec(provider=req.provider, model=req.model,
                                                          reasoning=req.reasoning, max_input_tokens=800_000),
                          max_attempts=3, retry_on_invalid_output=True, execution_context=context)
            assert outcome.record.status.value == "failed" and outcome.result is None
            assert [g.reason for g in outcome.gaps] == [reason]
    gap, = [json.loads(line) for line in (attempt / "gaps.jsonl").read_text().splitlines()]
    assert (gap["reason"], gap["unit_id"], gap["retryable"]) == (reason, "hunt_review.teams", False)
    assert gap["code"] == ("producer_failed" if first_error else "producer_reported_gap")
    routing_index = tmp_path / "data" / "logs" / "copilot-routing-rejections" / "index.jsonl"
    assert routing_index.exists()
    routing_row, = [json.loads(line) for line in routing_index.read_text().splitlines()]
    assert (routing_row["routing_reason"], routing_row["model"]) == (reason, req.model)
    cell = json.loads((tmp_path / gap["evidence_refs"][0]["path"]).read_bytes())
    assert cell["status"] == "failed" and cell["result"] is None and cell["counts"]["queries"] == 0
    assert cell["cell_id"] == gap["scope_id"] and cell["attempt"] == 1
    assert {g["reason"] for g in cell["gaps"]} == ({reason, "run_stopped"} if first_error else {reason})
    assert sdk.sends == (6 if reason == "unrequested_prompt_budget" else 1)
    path, = (tmp_path / "data/inference-executions").rglob("*.json")
    receipt = json.loads(path.read_bytes())
    status = "CANCELLED" if first_error else "FAILED"
    assert receipt["status"] == status and receipt["response_sha256"] is None
    assert receipt["category"] == ("cancelled" if first_error else "provider"
                                   if reason == "unrequested_prompt_budget" else "schema")
    assert (receipt["requested_model"], receipt["served_model"]) == (req.model, served)
    assert receipt["provider_detail"]["routing_reason"] == reason
    assert receipt["failure_code"] == (None if first_error else reason)
    assert cell["turns"][0]["execution"]["invocation_id"] == receipt["invocation_id"]
    events, _ = PipelineLog(tmp_path).read()
    notices = [event for event in events if event["event_type"] in {
        "MODEL_SERVED_DOWNGRADED", "MODEL_PROMPT_BUDGET_REJECTED"}]
    assert [row["event_type"] for row in notices] == ([notification] if notification else [])
    if notices:
        details = notices[0]["details"]
        assert details["model_invocation_id"] == receipt["invocation_id"]
        assert details["requested_model"] == req.model and details["served_model"] == served
        if reason == "unrequested_prompt_budget":
            assert details["enforced_prompt_limit"] == 128_000 and details["expected_prompt_limit"] == 800_000
    assert sdk.response not in json.dumps([events, receipt])
    metrics = aggregate_model_calls(events, complete=True)
    row, = metrics["by_model"]
    assert (row["model"], row["served_model"]) == (req.model, served or "unknown")
    assert row["fresh_calls"] == 1 and row["statuses"] == {status: 1}
    assert sum(metrics["cost"]["calls_by_provenance"].values()) == 1
    if served:
        assert row["usage"]["input_tokens"]["known_sum"] == sdk.input_tokens


def test_refusal_precedes_pre_generation_routing_retry(sdk):
    from copilot.session_events import SessionWarningData, SessionErrorData

    msg = "Request exceeds the model's prompt budget (700 tokens; limit 600)"
    sdk.capabilities = SimpleNamespace(limits=SimpleNamespace(max_prompt_tokens=1000))
    sdk.session_events = (SessionWarningData(warning_type="policy_blocked"), SessionErrorData(message=msg))
    sdk.failure = RuntimeError(f"Session error: {msg}")
    with pytest.raises(ProviderError) as rejected:
        copilot_sdk.send(request(), timeout_seconds=30)
    assert rejected.value.code == "content_filter" and not rejected.value.retryable and sdk.sends == 1


@pytest.mark.parametrize("rejected_role", ["remediation_writer", "remediation_reviewer"])
def test_remediation_substitution_is_one_unanswered_candidate(sdk, monkeypatch, tmp_path, rejected_role):
    from appsec_review.inference import infer
    from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound_json
    from appsec_review.jobs.job_remediation_planning import job as planning
    from appsec_review.jobs.job_remediation_validation import inputs as validation_inputs, job as validation
    from appsec_review.observability.events import EventLog, PipelineLog
    from appsec_review.runtime import JobContext
    from appsec_review.runtime.runner import JobRunner
    from appsec_review.storage import atomic_json, file_sha256
    from appsec_review.storage.shared import verify_reference
    from tests import remediation_support as support
    from tests.issue_stream_support import publish_vetted

    root = tmp_path / "run"
    root.mkdir()
    cfg = load_config(ROOT / "appsec-review.toml", profile="copilot-dev", overlay="")
    JobRunner(cfg)._bind_configuration(root)
    monkeypatch.delenv("APPSEC_REVIEW_MODEL_RECORDING", raising=False)

    def store(name, document):
        path = root / name
        atomic_json(path, document)
        return artifact_ref(root, path)

    candidates = [{"claim_id": key, "finding_package_id": "finding-" + key, "sha256": "a" * 64,
                   "state": "confirmed", "adjudication_id": "decision-" + key, "title": "Check the bound",
                   "direct_evidence": ["relation-" + key]} for key in "ABC"]
    relations = {key: [{"relation_id": "relation-" + key, "entity_id": "source"}] for key in "ABC"}
    review = {"run_id": root.name, "packages": candidates, "bindings": [],
              "partition": {"confirmed": [c["finding_package_id"] for c in candidates], "supported": []},
              "inputs": {"review_handoff": store("review.json", candidates),
                         "projection": store("projection.json", {"relations": relations})}}
    for module in (planning, validation):
        monkeypatch.setattr(module, "load_review", lambda *_: review)
    publish_vetted(root, candidates)
    name = "native/src/parse.c"
    workspace = root / "data" / "workspace"
    source = workspace / name
    source.parent.mkdir(parents=True)
    source.write_text("int limit(int n) { return n; }\n")
    digest = file_sha256(source)
    index = SimpleNamespace(find=lambda **_: {"results": [{"location": {"path": name, "file_sha256": digest}}]})
    builds = lambda _: support.builds_for(root, workspace, {name: digest})
    proposal = support.patch(name, digest, old="return n;", new="return n < 0 ? 0 : n;",
                             start=source.read_bytes().index(b"return n;"))
    calls = []

    def dispatch(request, *, timeout_seconds):
        key = request.cell_id.split(":")[-1]
        calls.append((request.role, key))
        sdk.models, sdk.reasoning = [request.model], [request.reasoning]
        sdk.served = "different-model" if (request.role, key) == (rejected_role, "B") else request.model
        result = (support.answer(["relation-" + key], proposal) if request.role == "remediation_writer"
                  else {"decision": "supported", "reason": "The bound is enforced", "residual_concerns": [],
                        "evidence_ids": ["relation-" + key]})
        # A schema-valid reply must still be discarded when its identity is wrong.
        sdk.response = json.dumps({"schema": request.schema, "action": "final", "result": result})
        return infer(request, timeout_seconds=timeout_seconds)

    def execute(job):
        attempt = root / "jobs" / job.job_id / "default" / "attempt_0001"
        context = JobContext(root.name, attempt.name, "test", ROOT, root, attempt, root / "metadata", {},
                             cfg.job(job.job_id), EventLog(attempt / "events.jsonl"), produces=job.produces,
                             consumes=job.consumes, resolved_config_sha256=cfg.resolved_sha256)
        try:
            result = job.execute(context)
        finally:
            context.close_gap_streams()
        assert not result["failed_units"], result["units"]
        published = result["outputs"]["acceptance.publish_handoff"]
        assert published["item_count"] == 3
        return result, read_bound_json(root, published["artifact"])

    plan_result, plans = execute(planning.build_job(infer=dispatch, core_factory=lambda *_: index,
                                                    builds_factory=builds, repository_root=ROOT, max_workers=1))
    handoff = {"job_id": support.PLAN, "outputs": plan_result["outputs"]}
    handoff_ref = store("planning-handoff.json", handoff)
    monkeypatch.setattr(validation_inputs, "accepted_handoff_binding",
                        lambda *_args, **_kwargs: (SimpleNamespace(handoff=handoff), handoff_ref))
    compiler = support.Executor()
    val_result, validations = execute(validation.build_job(infer=dispatch, builds_factory=builds,
                                      executor_factory=lambda *_: compiler, repository_root=ROOT, max_workers=1))
    writer_failed = rejected_role == "remediation_writer"
    assert calls == ([("remediation_writer", k) for k in "ABC"] +
                     [("remediation_reviewer", k) for k in ("AC" if writer_failed else "ABC")])
    assert sdk.sends == len(calls)
    assert len(compiler.calls) == 4  # only A and C, baseline and patched
    assert [row["status"] for row in plans["items"]] == [
        "proposal_generated", "insufficient_evidence" if writer_failed else "proposal_generated", "proposal_generated"]
    assert [row["finding"]["claim_id"] for row in validations["items"]] == list("ABC")
    assert [row["status"] for row in validations["items"]] == [
        "build_checked", "manual_validation_required" if writer_failed else "inconclusive", "build_checked"]
    row = (plans if writer_failed else validations)["items"][1]
    assert row["reason"] == "served_model_mismatch"
    assert (plan_result if writer_failed else val_result)["status"] == "COMPLETED_WITH_GAPS"
    if writer_failed:
        assert row["plan"] is None and validations["items"][1]["validation"] is None
        assert validations["items"][1]["reason"] == "no_patch_proposal:served_model_mismatch"
        path, = (root / "jobs" / support.PLAN).rglob("1/writer-receipt.json")
        model_receipt = json.loads(path.read_bytes())
    else:
        record = read_bound_json(root, row["validation"])
        check = record["checks"]["semantic_review"]
        assert check["status"] == "unavailable" and record["checks"]["build"]["status"] == "not_performed"
        semantic = read_bound_json(root, check["artifact"])
        assert semantic["assessment"] is semantic["basis"] is None
        model_receipt = semantic["receipt"]
    turn, = model_receipt["turns"]
    receipt = json.loads(verify_reference(root, turn["execution_receipt"]).read_bytes())
    assert model_receipt["status"] == "failed" and "result_sha256" not in model_receipt
    assert (receipt["status"], receipt["served_model"], receipt["response_sha256"]) == ("FAILED", "different-model", None)
    events, _ = PipelineLog(root).read()
    assert sum(e["event_type"] == "MODEL_CALL_COMPLETED" for e in events) == len(calls)
    notices = [e for e in events if e["event_type"] == "MODEL_SERVED_DOWNGRADED"]
    notice, = notices
    assert notice["details"]["cell_id"] == model_receipt["cell_id"]
    assert notice["details"]["requested_model"] == receipt["requested_model"]
    assert notice["details"]["model_invocation_id"] == turn["invocation_id"] == receipt["invocation_id"]
    assert row["gap_ids"] == [f"{model_receipt['cell_id']}:served_model_mismatch:{turn['invocation_id']}"]
    gap_file = root / "jobs" / receipt["job_id"] / "default" / receipt["attempt_id"] / "gaps.jsonl"
    gap, = [json.loads(line) for line in gap_file.read_text().splitlines()]
    assert gap["reason"] == row["gap_ids"][0] and gap["retryable"] is False


def test_invalid_output_retains_repair_evidence(sdk):
    sdk.response = "not JSON"
    with pytest.raises(ModelOutputError) as error:
        copilot_sdk.send(request(), timeout_seconds=5)
    assert error.value.raw_response == error.value.rejected_output == "not JSON"
    assert sdk.closed


def test_tools_and_oversized_output_are_rejected(sdk):
    sdk.tools = ["unexpected tool request"]
    with pytest.raises(ModelOutputError, match="tool-free"):
        copilot_sdk.send(request(), timeout_seconds=5)
    sdk.tools = None
    sdk.response = "x" * (2 * 1024 * 1024 + 1)
    with pytest.raises(ModelOutputError, match="response bound") as error:
        copilot_sdk.send(request(), timeout_seconds=5)
    assert len(error.value.raw_response) == 2 * 1024 * 1024
    assert len(error.value.rejected_output) == 131072


@pytest.mark.parametrize("profile,model,second", [
    pytest.param("copilot-dev-astra-6.2", "gpt-6.2-astra", "gemini-4-carbon", id="astra"),
    pytest.param("copilot-dev-gemini", "gemini-4-carbon", "claude-opus-5.5", id="gemini"),
    pytest.param("copilot-dev-opus-5.5", "claude-opus-5.5", "gemini-4-carbon", id="opus"),
])
def test_verification_uses_selected_configuration_without_inference(sdk, monkeypatch, profile, model, second):
    names = sorted([model, second])
    monkeypatch.setenv("APPSEC_REVIEW_PROFILE", "copilot-dev")
    sdk.models = names
    sdk.reasoning = ["low", "medium", "high"]
    assert copilot_sdk.verify(profile)["models"] == names
    assert sdk.options is None
    sdk.policy = "disabled"
    with pytest.raises(RuntimeError, match="unavailable"):
        copilot_sdk.verify(profile)
    assert sdk.options is None


@pytest.mark.parametrize("profile", ["dev", "copilot-dev", "copilot-prod"])
def test_verification_refuses_any_inherited_non_copilot_model_before_catalog_access(sdk, monkeypatch, profile):
    monkeypatch.setenv("APPSEC_REVIEW_PROFILE", profile)
    def unexpected_catalog(*args, **kwargs):
        pytest.fail("mixed-provider profile must be refused before catalog access")
    monkeypatch.setattr(copilot_sdk, "models", unexpected_catalog)
    with pytest.raises(RuntimeError, match="every configured model to use copilot-sdk"):
        copilot_sdk.verify()


@pytest.mark.parametrize("profile,model", [
    ("copilot-carbon-prod", "gemini-4-carbon"),
    ("copilot-prod-astra-6.2", "gpt-6.2-astra"),
    ("copilot-prod-opus-5.5", "claude-opus-5.5"),
])
def test_uniform_production_verification_checks_model_without_inference(sdk, monkeypatch, profile, model):
    monkeypatch.setenv("APPSEC_REVIEW_PROFILE", "copilot-dev")
    # Every production profile gives the leads their first check on the small model, and a second opinion on another one.
    names = sorted([model, "claude-haiku-5.5", "gemini-4-neon"])
    sdk.models = names
    sdk.reasoning = ["low", "medium", "high"]
    assert copilot_sdk.verify(profile) == {
        "provider": "copilot-sdk",
        "method": "catalog",
        "models": names,
    }
    assert sdk.options is None


def test_verification_does_not_require_the_models_of_disabled_jobs(sdk, monkeypatch):
    # The Lean statement check names a model that no other job of this profile uses.
    profile = "copilot-prod-opus-5.5"
    resolved = json.loads(load_config("appsec-review.toml", profile=profile).resolved_json)
    assert resolved["jobs"]["job_lean_statement_check"]["settings"]["enabled"] is False
    model = {item["model"] for item in configured_models(resolved)
             if item["job_id"] == "job_lean_statement_check"} - {"claude-opus-5.5"}
    assert model
    monkeypatch.setattr(copilot_sdk, "models",
                        lambda names, **_: {"models": {name: {"available": name not in model} for name in names}})
    assert not model & set(copilot_sdk.verify(profile)["models"])
    from appsec_review.runtime import selection
    monkeypatch.setattr(selection, "resolved_job_is_enabled", lambda job_id, job: True)
    with pytest.raises(RuntimeError, match=next(iter(model))):
        copilot_sdk.verify(profile)


def test_timeout_aborts_and_disconnects_session(sdk):
    sdk.delay = 10
    with pytest.raises(TimeoutError):
        copilot_sdk.send(request(), timeout_seconds=0.01)
    assert sdk.aborted and sdk.closed


def test_client_uses_only_dedicated_login(monkeypatch, tmp_path):
    import copilot
    home = tmp_path / "worker-home"
    home.mkdir()
    monkeypatch.setenv("APPSEC_COPILOT_HOME", str(home))
    for name in ("GH_TOKEN", "GITHUB_TOKEN", "COPILOT_GITHUB_TOKEN", "ANTHROPIC_API_KEY"):
        monkeypatch.setenv(name, "must-not-reach-worker")
    monkeypatch.setattr(_copilot_worker.tempfile, "tempdir", str(tmp_path))
    seen = {}

    class Client:
        def __init__(self, **kwargs):
            seen.update(kwargs)

        async def start(self):
            pass

        async def stop(self):
            pass

        async def get_auth_status(self):
            return SimpleNamespace(isAuthenticated=True)

    monkeypatch.setattr(copilot, "CopilotClient", Client)

    async def check():
        async with _copilot_worker._client():
            pass

    asyncio.run(check())
    assert seen["mode"] == "empty" and seen["base_directory"] == str(home)
    assert seen["use_logged_in_user"] is True
    assert not any(key in seen["env"] for key in ("GH_TOKEN", "GITHUB_TOKEN", "COPILOT_GITHUB_TOKEN"))
    assert seen["env"]["COPILOT_SKIP_CLI_DOWNLOAD"] == "1"
    assert seen["working_directory"] != str(ROOT)
    assert not Path(seen["working_directory"]).exists()


def test_missing_dedicated_login_is_an_error(monkeypatch, tmp_path):
    monkeypatch.setenv("APPSEC_COPILOT_HOME", str(tmp_path / "missing"))
    with pytest.raises(RuntimeError, match="worker login is missing"):
        copilot_sdk.models(["claude-haiku-5.5"], timeout_seconds=5)


@pytest.mark.parametrize("bad", [None, -1, True, "2", 1.2])
def test_sdk_usage_does_not_sum_invalid_or_missing_counts(sdk, bad):
    sdk.extra_usage = [(bad, 2, 0)]
    result = copilot_sdk.send(request(), timeout_seconds=5)
    assert result.input_tokens is None
    assert result.output_tokens == 22 and result.cache_tokens == 3
    assert result.usage_unavailable_reason == (
        "provider_usage_missing" if bad is None else "invalid_provider_usage")


def test_sdk_absent_usage_is_unknown_not_zero(sdk):
    sdk.usage = False
    result = copilot_sdk.send(request(), timeout_seconds=5)
    assert (result.input_tokens, result.output_tokens, result.cache_tokens) == (None, None, None)


@pytest.mark.parametrize("error", [TypeError("bug"), ValueError("bug"), RuntimeError("bug")])
def test_sdk_programming_failures_do_not_become_provider_errors(sdk, error):
    sdk.failure = error
    with pytest.raises(type(error)) as raised:
        copilot_sdk.send(request(), timeout_seconds=5)
    assert raised.value is error and not isinstance(raised.value, ProviderError)
    assert sdk.closed and sdk.client_closed


def test_sdk_network_failure_is_typed_and_transient(sdk):
    sdk.failure = ConnectionResetError("raw connection data")
    with pytest.raises(ProviderError) as raised:
        copilot_sdk.send(request(), timeout_seconds=5)
    assert raised.value.retryable and raised.value.code == "network"
    assert "raw" not in str(raised.value)


def test_sdk_cancellation_checks_during_call_and_confirms_cleanup(sdk, monkeypatch):
    from appsec_review.runtime import execution_safety as safety
    sdk.delay = 10
    cancelled = ModelCancelled("stop requested")

    def check():
        if sdk.prompt is not None:
            raise cancelled

    monkeypatch.setattr(safety, "check_running", check)
    with pytest.raises(ModelCancelled) as raised:
        copilot_sdk.send(request(), timeout_seconds=5)
    assert raised.value is cancelled
    assert sdk.aborted and sdk.closed and sdk.client_closed


def test_sdk_abort_failure_has_explicit_evidence_and_preserves_cancellation(sdk, monkeypatch):
    from appsec_review.runtime import execution_safety as safety
    from appsec_review.runtime import resources
    sdk.delay = 10
    sdk.abort_error = RuntimeError("private sdk output")
    retained, quarantined = [], []
    monkeypatch.setattr(safety, "retain_failure", lambda action, error, **kw: retained.append((action, error)))
    monkeypatch.setattr(resources, "quarantine_resources", quarantined.append)

    def check():
        if sdk.prompt is not None:
            raise ModelCancelled("stop")

    monkeypatch.setattr(safety, "check_running", check)
    with pytest.raises(ModelCancelled) as raised:
        copilot_sdk.send(request(), timeout_seconds=5)
    assert isinstance(raised.value.__cause__, ExecutionContractError)
    assert quarantined == ["copilot_teardown_unconfirmed"]
    assert retained[0][0] == "copilot.cleanup"
    assert "private" not in str(retained[0][1])
    assert sdk.closed and sdk.client_closed


def test_sdk_timeout_with_failed_abort_is_not_an_ordinary_timeout(sdk, monkeypatch):
    from appsec_review.runtime import resources
    monkeypatch.setattr(resources, "quarantine_resources", lambda _: None)
    sdk.delay = 10
    sdk.abort_error = RuntimeError("broken abort")
    with pytest.raises(ExecutionContractError, match="abort failed"):
        copilot_sdk.send(request(), timeout_seconds=0.001)


def test_sdk_deadline_includes_session_teardown_and_marks_unconfirmed_cleanup(sdk, monkeypatch):
    from appsec_review.runtime import resources
    quarantined = []
    monkeypatch.setattr(resources, "quarantine_resources", quarantined.append)
    sdk.exit_delay = 10
    with pytest.raises(ExecutionContractError, match="session teardown failed"):
        copilot_sdk.send(request(), timeout_seconds=0.01)
    assert sdk.exit_started and sdk.client_closed
    assert quarantined == ["copilot_teardown_unconfirmed"]


def test_sdk_failed_teardown_never_returns_success(sdk, monkeypatch):
    from appsec_review.runtime import resources
    monkeypatch.setattr(resources, "quarantine_resources", lambda _: None)
    sdk.exit_error = TypeError("teardown contract bug")
    with pytest.raises(ExecutionContractError, match="session teardown failed") as raised:
        copilot_sdk.send(request(), timeout_seconds=5)
    assert raised.value.__cause__ is sdk.exit_error
    assert sdk.client_closed


@pytest.mark.parametrize("timeout", [0, -1, True, float("nan"), float("inf"), "10"])
def test_sdk_rejects_invalid_deadline_without_opening_client(sdk, timeout):
    with pytest.raises(ExecutionContractError, match="finite and positive"):
        copilot_sdk.send(request(), timeout_seconds=timeout)
    assert sdk.options is None


def test_sdk_cancelled_admission_never_starts_the_sdk(sdk, monkeypatch):
    from appsec_review.runtime import execution_safety as safety

    def stop():
        raise ModelCancelled("cancelled before admission")

    monkeypatch.setattr(safety, "check_running", stop)
    with pytest.raises(ModelCancelled, match="before admission"):
        copilot_sdk.send(request(), timeout_seconds=5)
    assert sdk.options is None and not sdk.client_closed


def test_sdk_cancellation_during_teardown_keeps_control_flow_and_cleanup_evidence(sdk, monkeypatch):
    from appsec_review.runtime import execution_safety as safety, resources
    sdk.exit_delay = 10
    retained = []
    monkeypatch.setattr(resources, "quarantine_resources", lambda _: None)
    monkeypatch.setattr(safety, "retain_failure", lambda action, error, **kw: retained.append((action, error)))

    def stop_during_exit():
        if sdk.exit_started:
            raise ModelCancelled("cancelled during exit")

    monkeypatch.setattr(safety, "check_running", stop_during_exit)
    with pytest.raises(ModelCancelled, match="during exit") as raised:
        copilot_sdk.send(request(), timeout_seconds=5)
    assert isinstance(raised.value.__cause__, ExecutionContractError)
    assert retained and retained[0][0] == "copilot.cleanup"
    assert sdk.client_closed


def test_sdk_unconfirmed_background_cleanup_never_returns_success(sdk, monkeypatch):
    from appsec_review.runtime import execution_safety as safety, resources
    retained, closed = [], []
    monkeypatch.setattr(resources, "quarantine_resources", lambda _: None)
    monkeypatch.setattr(safety, "retain_failure",
                        lambda action, error, **kw: retained.append((action, error, kw)))
    monkeypatch.setattr(_copilot_worker, "_CLEANUP_SECONDS", 0.001)
    real_loop = asyncio.new_event_loop

    def loop_for_fake_sdk():
        loop = real_loop()
        close = loop.close

        def close_and_dispose_fake():
            # The fake worker intentionally resists the first cancellation. Dispose it at
            # the external boundary after verifying our adapter declared cleanup unconfirmed.
            for pending in asyncio.all_tasks(loop):
                pending.cancel()
                loop.run_until_complete(asyncio.gather(pending, return_exceptions=True))
            close()
            closed.append(loop.is_closed())

        loop.close = close_and_dispose_fake
        return loop

    monkeypatch.setattr(_copilot_worker.asyncio, "new_event_loop", loop_for_fake_sdk)

    async def operation():
        async def background():
            try:
                await asyncio.sleep(10)
            except asyncio.CancelledError:
                await asyncio.sleep(10)

        asyncio.create_task(background())
        await asyncio.sleep(0)
        return "must not return success"

    with pytest.raises(ExecutionContractError, match="cancellation bound"):
        copilot_sdk._run(operation(), timeout_seconds=1)
    assert closed == [True] and retained[0][2]["pending_tasks"] == 1


def test_scoped_turns_share_only_healthy_transport_and_bounded_catalog(sdk, monkeypatch):
    now = [100.]
    monkeypatch.setattr(_copilot_worker, "_catalog_clock", lambda: now[0])
    model = request().model
    with worker_scope():
        assert copilot_sdk.models([model], timeout_seconds=5)["models"][model]["available"]
        assert copilot_sdk.send(request(), timeout_seconds=5).input_tokens == 10
        sdk.input_tokens = 7
        assert copilot_sdk.send(request(), timeout_seconds=5).input_tokens == 7
        assert (sdk.starts, sdk.listings, sdk.stops) == (1, 1, 0)
        assert sdk.deleted == ["test-session-1", "test-session-2"]
        assert len(set(sdk.working_dirs)) == 2 and not any(path.exists() for path in sdk.working_dirs)
        now[0] += _copilot_worker._CATALOG_TTL_SECONDS
        sdk.policy = "disabled"
        assert not copilot_sdk.models([model], timeout_seconds=5)["models"][model]["available"]
        assert (sdk.starts, sdk.listings, sdk.stops) == (1, 2, 0)
    assert sdk.stops == 0  # The process-wide pool keeps the client warm for the next scope.
    _copilot_worker.shutdown_copilot_worker_pool()
    assert sdk.stops == 1 and all(loop.is_closed() for loop in sdk.loops)


def test_failed_reused_transport_is_closed_without_resending(sdk):
    with worker_scope():
        copilot_sdk.send(request(), timeout_seconds=5)
        sdk.ping_error = ConnectionResetError()
        with pytest.raises(ProviderError) as error:
            copilot_sdk.send(request(), timeout_seconds=5)
        assert error.value.code == "network" and (sdk.starts, sdk.stops, sdk.sends) == (1, 1, 1)
        sdk.ping_error = None
        copilot_sdk.send(request(), timeout_seconds=5)
    assert (sdk.starts, sdk.stops, sdk.sends) == (2, 1, 2)
    _copilot_worker.shutdown_copilot_worker_pool()
    assert (sdk.starts, sdk.stops, sdk.sends) == (2, 2, 2)


def test_session_deletion_failure_quarantines_and_blocks_worker_reuse(sdk, monkeypatch):
    from appsec_review.runtime import resources
    quarantined = []
    monkeypatch.setattr(resources, "quarantine_resources", quarantined.append)
    with worker_scope():
        sdk.delete_error = RuntimeError("private error")
        with pytest.raises(ExecutionContractError, match="session deletion teardown failed"):
            copilot_sdk.send(request(), timeout_seconds=5)
        with pytest.raises(ExecutionContractError, match="unconfirmed"):
            copilot_sdk.send(request(), timeout_seconds=5)
    assert quarantined == ["copilot_teardown_unconfirmed"] and sdk.starts == sdk.stops == 1


def test_pool_shutdown_fails_closed_on_stop(sdk, monkeypatch):
    from appsec_review.runtime import resources
    quarantined = []
    monkeypatch.setattr(resources, "quarantine_resources", quarantined.append)
    with worker_scope():
        copilot_sdk.send(request(), timeout_seconds=5)
        sdk.stop_error = RuntimeError("private stop failure")
    assert quarantined == [] and sdk.stops == 0
    with pytest.raises(ExecutionContractError, match="client teardown failed"):
        _copilot_worker.shutdown_copilot_worker_pool()
    assert quarantined == ["copilot_teardown_unconfirmed"] and sdk.loops[0].is_closed()


def test_threads_and_scopes_reuse_one_idle_client_until_the_pool_shuts_down(sdk):
    from concurrent.futures import ThreadPoolExecutor
    from contextvars import copy_context

    model = request().model
    with worker_scope():
        copilot_sdk.models([model], timeout_seconds=5)
        with ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(copy_context().run, copilot_sdk.models, [model], timeout_seconds=5).result()
        copilot_sdk.models([model], timeout_seconds=5)
    with worker_scope():
        copilot_sdk.models([model], timeout_seconds=5)
    assert (sdk.starts, sdk.stops) == (1, 0) and not sdk.loops[0].is_closed()
    _copilot_worker.shutdown_copilot_worker_pool()
    assert (sdk.starts, sdk.stops) == (1, 1) and sdk.loops[0].is_closed()


def test_review_wire_prefix_survives_changed_cell_input_and_turn(sdk):
    from appsec_review.inference.request import review_prompt
    turn = {"actions": ["final"], "tool_catalog": []}
    req = ReviewModelRequest(schema="appsec-review/worker-turn/1", role="red", persona="p",
                             stack_profile="native", guidance_bundle_sha256="a" * 64,
                             guidance_text="registered", task_input={"input": {"id": 1}, "turn_protocol": turn},
                             transcript=(), provider="copilot-sdk", model="claude-haiku-5.5", reasoning="low",
                             max_input_tokens=1000, max_output_tokens=200)
    sdk.response = json.dumps({"schema": req.schema, "action": "final", "result": {}})
    copilot_sdk.send(req, timeout_seconds=5)
    first = sdk.raw_prompt
    assert first.startswith('{"guidance":"registered"')
    prefix = first[:first.index('"input":')]
    assert '"tool_catalog":' in prefix and '"capability_artifact_card":' not in prefix
    req = replace(req, task_input={"turn_protocol": dict(reversed(tuple(turn.items()))), "input": {"id": 2}},
                  transcript=({"turn": 1},), repair_errors=("invalid",))
    copilot_sdk.send(req, timeout_seconds=5)
    assert sdk.raw_prompt.startswith(prefix)
    assert sdk.prompt == json.loads(json.dumps(review_prompt(req, include_guidance=True)))


def test_sdk_own_send_timeout_with_failed_abort_is_a_contract_failure(sdk, monkeypatch):
    from appsec_review.runtime import resources
    quarantined = []
    monkeypatch.setattr(resources, "quarantine_resources", quarantined.append)
    sdk.failure = TimeoutError("private SDK timeout")
    sdk.abort_error = RuntimeError("private SDK abort error")
    with pytest.raises(ExecutionContractError, match="abort failed"):
        copilot_sdk.send(request(), timeout_seconds=5)
    assert sdk.aborted and sdk.closed and sdk.stops == 1 and sdk.sends == 1
    assert quarantined == ["copilot_teardown_unconfirmed"]


@pytest.mark.parametrize(("reports", "expected"), [
    ([{}, {}], None), ([{"cache_write_tokens": 0}, {"cacheWriteTokens": 0}], 0),
    ([{"cache_write_tokens": 5}, {"cache_creation_input_tokens": 9}], 14),
    ([{"cache_write_tokens": 5}, {}], None), ([{"cache_write_tokens": True}, {"cache_write_tokens": 1}], None),
])
def test_sdk_cache_writes_preserve_zero_missing_and_billing(sdk, reports, expected):
    sdk.write_usage, second = reports
    sdk.extra_usage = [(7, 1, 0, second)]
    result = copilot_sdk.send(request(), timeout_seconds=5)
    assert result.cache_write_tokens == expected
    assert (result.input_tokens, result.output_tokens, result.cache_tokens) == (17, 21, 3)


def test_sdk_reports_reuse_and_cold_time_only_for_this_call(sdk, monkeypatch):
    # Use a clock dedicated to the instrumentation, not sleeps or the RPC deadline.
    ticks = iter([10.0, 10.25, 50.0, 50.5])
    monkeypatch.setattr(_copilot_worker, "_startup_clock", lambda: next(ticks))
    with worker_scope():
        cold = copilot_sdk.send(request(), timeout_seconds=5)
        warm = copilot_sdk.send(request(), timeout_seconds=5)
        assert (cold.client_reused, cold.client_cold_start_ms) == (False, 250)
        assert (warm.client_reused, warm.client_cold_start_ms) == (True, 0)
        sdk.ping_error = ConnectionResetError()
        with pytest.raises(ProviderError) as failed:
            copilot_sdk.send(request(), timeout_seconds=5)
        assert (failed.value.client_reused, failed.value.client_cold_start_ms) == (True, 0)
        sdk.ping_error = None
        rotated = copilot_sdk.send(request(), timeout_seconds=5)
        assert (rotated.client_reused, rotated.client_cold_start_ms) == (False, 500)


def test_sdk_ephemeral_session_not_found_on_delete_succeeds_only_when_unpersisted_and_disconnected(
    sdk, monkeypatch, tmp_path
):
    import copilot
    from appsec_review.runtime import resources

    quarantined = []
    monkeypatch.setattr(resources, "quarantine_resources", quarantined.append)

    # Simulate Copilot CLI 1.0.25 writing scratch events/locks under per-turn config_directory
    # and releasing inuse.* locks on session.__aexit__ while client._sessions still tracks the ID.
    orig_client_cls = copilot.CopilotClient
    hold_inuse = [False]
    observed_sessions_maps = []

    class RealisticClient(orig_client_cls):
        def __init__(self, **options):
            super().__init__(**options)
            self._sessions = {}

        async def create_session(self, **options):
            sess = await super().create_session(**options)
            self._sessions[sess.session_id] = sess
            observed_sessions_maps.append(self._sessions)
            turn_state = Path(options["config_directory"]) / "session-state"
            sdir = turn_state / sess.session_id
            sdir.mkdir(parents=True, exist_ok=True)
            (sdir / "events.jsonl").write_text("{}", encoding="utf-8")
            inuse = sdir / "inuse.7461.lock"
            inuse.write_text("", encoding="utf-8")
            locks = turn_state / ".session-operation-locks"
            locks.mkdir(parents=True, exist_ok=True)
            (locks / f"{sess.session_id}.lock").write_text("", encoding="utf-8")
            orig_aexit = sess.__aexit__

            async def aexit_release(*args):
                if not hold_inuse[0]:
                    inuse.unlink(missing_ok=True)
                return await orig_aexit(*args)

            sess.__aexit__ = aexit_release
            return sess

    monkeypatch.setattr(copilot, "CopilotClient", RealisticClient)

    sdk.delete_error = RuntimeError(
        "Failed to delete session test-session-1: Session file not found for test-session-1"
    )
    result = copilot_sdk.send(request(), timeout_seconds=5)
    assert result.proposal == VALUE
    assert quarantined == []
    assert observed_sessions_maps[-1] == {}

    # Unreleased inuse.* lock inside per-turn session-state must fail closed.
    hold_inuse[0] = True
    sdk.delete_error = RuntimeError(
        "Failed to delete session test-session-2: Session file not found for test-session-2"
    )
    with pytest.raises(ExecutionContractError, match="session deletion teardown failed"):
        copilot_sdk.send(request(), timeout_seconds=5)
    assert quarantined == ["copilot_teardown_unconfirmed"]
    hold_inuse[0] = False

    # Persisted auth_home() session-state residue must still fail closed.
    quarantined.clear()
    (tmp_path / "session-state" / "test-session-3").mkdir(parents=True)
    sdk.delete_error = RuntimeError(
        "Failed to delete session test-session-3: Session file not found for test-session-3"
    )
    with pytest.raises(ExecutionContractError, match="session deletion teardown failed"):
        copilot_sdk.send(request(), timeout_seconds=5)
    assert quarantined == ["copilot_teardown_unconfirmed"]

    # Unclean session disconnect must also still fail closed.
    quarantined.clear()
    sdk.exit_error = RuntimeError("disconnect failed")
    sdk.delete_error = RuntimeError(
        "Failed to delete session test-session-4: Session file not found for test-session-4"
    )
    with pytest.raises(ExecutionContractError, match="session deletion teardown failed"):
        copilot_sdk.send(request(), timeout_seconds=5)
    assert "copilot_teardown_unconfirmed" in quarantined
def test_worker_close_cancels_tasks_with_grace_after_aclose_exhausts_deadline(monkeypatch):
    monkeypatch.setattr("appsec_review.runtime.resources.quarantine_resources", lambda *_: None)
    monkeypatch.setattr("appsec_review.runtime.execution_safety.retain_failure", lambda *_, **__: None)
    worker = _copilot_worker._Worker()
    loop = worker.loop = asyncio.new_event_loop()
    events = {"aclose_cancelled": False, "task_unwound": False}

    class SlowResource:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            try:
                await asyncio.sleep(5)
            except asyncio.CancelledError:
                events["aclose_cancelled"] = True
                raise

    async def setup():
        await worker.stack.enter_async_context(SlowResource())

        async def background():
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                await asyncio.sleep(0.02)
                events["task_unwound"] = True
                raise

        return asyncio.create_task(background())

    bg_task = loop.run_until_complete(setup())
    expired_deadline = _copilot_worker.time.monotonic() - 0.01
    with pytest.raises(ExecutionContractError, match="client teardown exceeded its cancellation bound"):
        worker.close(expired_deadline)
    assert worker.poisoned is True
    assert loop.is_closed()
    assert bg_task.cancelled() and events["task_unwound"] is True
    assert events["aclose_cancelled"] is True


def test_worker_close_chains_client_and_task_cancellation_failures(monkeypatch):
    monkeypatch.setattr("appsec_review.runtime.resources.quarantine_resources", lambda *_: None)
    monkeypatch.setattr("appsec_review.runtime.execution_safety.retain_failure", lambda *_, **__: None)
    worker = _copilot_worker._Worker()
    loop = worker.loop = asyncio.new_event_loop()

    class BrokenResource:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            raise RuntimeError("stack close boom")

    async def setup():
        await worker.stack.enter_async_context(BrokenResource())

        async def bad_cleanup():
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                raise ValueError("task cleanup boom")

        return asyncio.create_task(bad_cleanup())

    task = loop.run_until_complete(setup())  # asyncio keeps only a weak reference to it
    with pytest.raises(ExecutionContractError, match="cancellation cleanup failed") as exc_info:
        worker.close(_copilot_worker.time.monotonic() + 2.0)
    err = exc_info.value
    assert worker.poisoned is True
    assert loop.is_closed()
    assert task.done()
    assert isinstance(err.__cause__, ExecutionContractError)
    assert "client teardown failed" in str(err.__cause__)
    assert isinstance(err.__cause__.__cause__, RuntimeError)
    assert any("Prior client teardown failure" in note for note in getattr(err, "__notes__", ()))


def test_sdk_delete_after_use_runs_when_session_setup_fails_after_create(sdk, monkeypatch):
    import copilot
    from appsec_review.runtime import resources

    quarantined = []
    monkeypatch.setattr(resources, "quarantine_resources", quarantined.append)
    orig_client = copilot.CopilotClient

    class FailEnterClient(orig_client):
        async def create_session(self, **options):
            sess = await super().create_session(**options)

            async def broken_enter():
                raise RuntimeError("session enter failed")

            sess.__aenter__ = broken_enter
            return sess

    monkeypatch.setattr(copilot, "CopilotClient", FailEnterClient)

    with pytest.raises(RuntimeError, match="session enter failed"):
        copilot_sdk.send(request(), timeout_seconds=5)
    assert sdk.deleted == ["test-session-1"]
    assert quarantined == []

    sdk.delete_error = RuntimeError(
        "Failed to delete session test-session-2: Session file not found for test-session-2"
    )
    with pytest.raises(RuntimeError, match="session enter failed"):
        copilot_sdk.send(request(), timeout_seconds=5)
    assert quarantined == []


def test_sdk_preserves_turn_and_disconnect_causes_when_delete_raises_not_found(sdk, monkeypatch):
    from appsec_review.runtime import resources

    quarantined = []
    monkeypatch.setattr(resources, "quarantine_resources", quarantined.append)

    sdk.failure = ProviderError("upstream gateway error", code="gateway", retryable=True)
    sdk.delete_error = RuntimeError(
        "Failed to delete session test-session-1: Session file not found for test-session-1"
    )
    with pytest.raises(ProviderError, match="upstream gateway error"):
        copilot_sdk.send(request(), timeout_seconds=5)
    assert quarantined == []

    sdk.failure = None
    sdk.exit_error = RuntimeError("disconnect failed")
    sdk.delete_error = RuntimeError(
        "Failed to delete session test-session-2: Session file not found for test-session-2"
    )
    with pytest.raises(ExecutionContractError, match="Copilot session teardown failed") as exc_info:
        copilot_sdk.send(request(), timeout_seconds=5)
    assert isinstance(exc_info.value.__cause__, RuntimeError)
    assert str(exc_info.value.__cause__) == "disconnect failed"
    assert any("session deletion teardown failed" in note for note in getattr(exc_info.value, "__notes__", ()))
    assert "copilot_teardown_unconfirmed" in quarantined


def test_sdk_session_error_422_content_filter_is_non_retryable_sanitized_provider_error(sdk):
    from copilot.session_events import SessionErrorData
    from appsec_review.inference.execution import Execution, RetryPolicy

    raw_msg = (
        "Execution failed: 422 This content was flagged for possible cybersecurity risk. "
        "If this seems wrong, try rephrasing your request. If you're doing authorized security "
        "work that requires more cyber permissive safeguards, apply for Daybreak access via "
        "https://platform.openai.com/settings/organization/status-and-access before retrying. "
        "(Request ID: D508:B2F79:98853:BC24B:6B0A642D)"
    )
    sdk.session_events = [SessionErrorData(error_type="execution", message=raw_msg, status_code=422)]
    sdk.failure = Exception(f"Session error: {raw_msg}")

    policy = RetryPolicy(3, on_provider_error=True)
    execution = Execution(timeout_seconds=10, max_calls=3)
    with worker_scope():
        with pytest.raises(ProviderError) as raised:
            execution.call(copilot_sdk.send, request(), timeout_seconds=5)
        err = raised.value
        assert err.code == "content_filter" and err.retryable is False
        assert isinstance(err.__cause__, ProviderError) and err.__cause__.code == "content_filter"
        chain, reason = [], err
        while reason is not None:
            chain.append(reason)
            reason = reason.__cause__ or (None if reason.__suppress_context__ else reason.__context__)
        assert not any(word in str(item) for item in chain for word in ("Daybreak", "D508"))
        assert policy.allows(1, err) is False
        # The account lists none of the models that stand in for a refusal, so only the first call was sent.
        refused, *stand_ins = execution.receipts
        assert (refused.category, refused.failure_code) == ("provider", "content_filter")
        assert stand_ins and {row.failure_code for row in stand_ins} == {"model_unavailable"}
        assert sdk.sends == 1 and sdk.starts == sdk.stops == len(execution.receipts)
        # Subsequent turn on the same worker_scope recovers cleanly with a fresh client.
        sdk.session_events = []
        sdk.failure = None
        recovered = copilot_sdk.send(request(), timeout_seconds=5)
        assert recovered.proposal == VALUE
    _copilot_worker.shutdown_copilot_worker_pool()
    assert sdk.sends == 2 and sdk.starts == sdk.stops == len(execution.receipts) + 1


def test_sdk_policy_blocked_warning_without_assistant_message_is_content_filter(sdk):
    from copilot.session_events import SessionWarningData

    sdk.session_events = [SessionWarningData(warning_type="policy_blocked", message="raw policy text")]
    sdk.no_response = True
    with pytest.raises(ProviderError) as raised:
        copilot_sdk.send(request(), timeout_seconds=5)
    assert raised.value.code == "content_filter" and raised.value.retryable is False
    assert "raw policy" not in str(raised.value)


@pytest.mark.parametrize(("signal", "failure"), [
    pytest.param("warning", None, id="warning-then-final"),
    pytest.param("error", None, id="error-then-final"),
    pytest.param("error", RuntimeError("Session is disconnected"), id="disconnect"),
    pytest.param("warning", Exception("Session error: unavailable"), id="session-error"),
    pytest.param("error", EOFError("stream closed"), id="transport-eof"),
    pytest.param("warning", TimeoutError("send timeout"), id="sdk-timeout"),
])
def test_sdk_refusal_survives_later_transient_session_error(sdk, signal, failure):
    from copilot.session_events import SessionErrorData, SessionWarningData

    diagnostic = "token=synthetic-secret"
    refusal = (
        SessionWarningData(warning_type="policy_blocked", message=diagnostic) if signal == "warning"
        else SessionErrorData(status_code=422, error_code="content_filter", message=diagnostic)
    )
    sdk.session_events = [refusal, SessionErrorData(status_code=503, message="later transport detail")]
    sdk.failure = failure
    with pytest.raises(ProviderError) as raised:
        copilot_sdk.send(request(), timeout_seconds=5)

    error = raised.value
    assert error.code == "content_filter" and error.retryable is False
    assert error.policy_detail is not None
    assert error.policy_detail["provider_message"] == "token=<redacted>"
    assert "synthetic-secret" not in str(error) and "transport detail" not in str(error)
    assert sdk.sends == 1 and sdk.closed
    assert sdk.aborted is isinstance(failure, TimeoutError)


def test_sdk_refusal_delivered_during_disconnect_prevents_success(sdk):
    from copilot.session_events import SessionWarningData

    sdk.exit_events = [SessionWarningData(warning_type="policy_blocked")]
    with pytest.raises(ProviderError) as raised:
        copilot_sdk.send(request(), timeout_seconds=5)
    assert raised.value.code == "content_filter" and not raised.value.retryable
    assert sdk.sends == 1 and sdk.closed


def test_sdk_worker_deadline_after_refusal_aborts_without_becoming_retryable(sdk, monkeypatch):
    from copilot.session_events import SessionWarningData

    sdk.session_events = [SessionWarningData(warning_type="policy_blocked")]
    sdk.delay = 10
    monkeypatch.setattr(_copilot_worker, "time", SimpleNamespace(monotonic=lambda: 10.0 if sdk.sends else 0.0))
    with pytest.raises(ProviderError) as raised:
        copilot_sdk.send(request(), timeout_seconds=5)
    assert raised.value.code == "content_filter" and not raised.value.retryable
    assert sdk.aborted and sdk.closed and sdk.sends == 1


@pytest.mark.parametrize("failure", [asyncio.CancelledError(), RuntimeError("adapter bug")],
                         ids=["cancelled", "programming-error"])
def test_sdk_refusal_does_not_mask_cancellation_or_programming_errors(sdk, failure):
    from copilot.session_events import SessionWarningData

    sdk.session_events = [SessionWarningData(warning_type="policy_blocked")]
    sdk.failure = failure
    with pytest.raises(type(failure)) as raised:
        copilot_sdk.send(request(), timeout_seconds=5)
    assert raised.value is failure
    assert sdk.closed and sdk.aborted is isinstance(failure, asyncio.CancelledError)


@pytest.mark.parametrize(("warning_type", "agent_id"), [("policy_blocked", "child"), ("notice", None)])
def test_sdk_other_warnings_do_not_reject_valid_reply(sdk, warning_type, agent_id):
    from copilot.session_events import SessionErrorData, SessionWarningData

    sdk.event_agent_id = agent_id
    sdk.session_events = [
        SessionWarningData(warning_type=warning_type, message="content policy"),
        SessionErrorData(status_code=503, message="temporarily unavailable"),
    ]
    assert copilot_sdk.send(request(), timeout_seconds=5).proposal == VALUE


@pytest.mark.parametrize(("status_code", "error_code", "message", "expected_code", "expected_retryable"), [
    (429, "rate_limit_exceeded", "Execution failed: 429 rate limit sensitive detail", "rate_limit", True),
    (503, "service_unavailable", "Execution failed: 503 service unavailable internal host", "upstream_error", True),
    (None, None, "Execution failed: 422 This content was flagged for possible cybersecurity risk.", "content_filter", False),
    (400, "invalid_request_error", "Execution failed: 400 invalid parameter secret", "session_error", False),
])
def test_sdk_session_errors_classify_retryability_without_leaking_raw_messages(
    sdk, status_code, error_code, message, expected_code, expected_retryable
):
    from copilot.session_events import SessionErrorData

    sdk.session_events = (
        [SessionErrorData(error_type="execution", message=message, status_code=status_code, error_code=error_code)]
        if status_code is not None else []
    )
    sdk.failure = Exception(f"Session error: {message}")
    with pytest.raises(ProviderError) as raised:
        copilot_sdk.send(request(), timeout_seconds=5)
    assert raised.value.code == expected_code
    assert raised.value.retryable is expected_retryable
    for leaked in ("sensitive", "internal host", "cybersecurity", "secret"):
        assert leaked not in str(raised.value)


@pytest.mark.parametrize("kind", ["closed", "aborted", "autopilot_error", "disconnected", "eof", "process_exited"])
def test_sdk_mid_call_transport_disconnects_become_retryable_network_provider_errors(sdk, kind):
    class ProcessExitedError(Exception):
        __module__ = "copilot._jsonrpc"

    failures = {
        "closed": RuntimeError("Session closed before response completed"),
        "aborted": RuntimeError("Session aborted before response completed"),
        "autopilot_error": RuntimeError("Autopilot request failed"),
        "disconnected": RuntimeError("Session is disconnected"),
        "eof": EOFError("Unexpected end of stream while reading JSON-RPC message"),
        "process_exited": ProcessExitedError("CLI exited with raw stderr"),
    }
    sdk.failure = failures[kind]
    with pytest.raises(ProviderError) as raised:
        copilot_sdk.send(request(), timeout_seconds=5)
    # An ended local process is a fault of this machine, not of the provider.
    assert raised.value.code == ("worker_died" if kind == "process_exited" else "network")
    assert raised.value.retryable is True
    assert "raw stderr" not in str(raised.value)


def test_sdk_session_aborted_after_session_error_preserves_422_classification(sdk):
    from copilot.session_events import SessionErrorData

    sdk.session_events = [
        SessionErrorData(
            error_type="execution",
            message="Execution failed: 422 This content was flagged for possible cybersecurity risk.",
            status_code=422,
        )
    ]
    sdk.failure = RuntimeError("Session aborted before response completed")
    with pytest.raises(ProviderError) as raised:
        copilot_sdk.send(request(), timeout_seconds=5)
    assert raised.value.code == "content_filter" and raised.value.retryable is False
    assert "cybersecurity" not in str(raised.value)


def _fake_jsonrpc_error(code: int, message: str, data=None) -> Exception:
    class JsonRpcError(Exception):
        __module__ = "copilot._jsonrpc"

        def __init__(self, rpc_code: int, rpc_message: str, rpc_data=None):
            self.code = rpc_code
            self.message = rpc_message
            self.data = rpc_data
            super().__init__(f"JSON-RPC Error {rpc_code}: {rpc_message}")

    return JsonRpcError(code, message, data)


def test_sdk_catalog_jsonrpc_timeout_becomes_retryable_and_recovers_in_worker_scope(sdk, monkeypatch):
    import copilot

    orig_client = copilot.CopilotClient
    calls = {"list_models": 0}

    class FlakyCatalogClient(orig_client):
        async def list_models(self):
            calls["list_models"] += 1
            if calls["list_models"] == 1:
                raise _fake_jsonrpc_error(
                    -32603,
                    'Request models.list failed with message: GenericFailure, '
                    '{"kind":"network","message":"Model catalog request timed out after 30000ms secret-host"}',
                )
            return await super().list_models()

    monkeypatch.setattr(copilot, "CopilotClient", FlakyCatalogClient)

    with worker_scope():
        with pytest.raises(ProviderError) as raised:
            copilot_sdk.send(request(), timeout_seconds=5)
        assert raised.value.code == "network" and raised.value.retryable is True
        assert "secret-host" not in str(raised.value)
        assert raised.value.client_reused is False

        recovered = copilot_sdk.send(request(), timeout_seconds=5)
        assert recovered.proposal == VALUE
        assert sdk.starts == 2 and calls["list_models"] == 2


@pytest.mark.parametrize(
    ("code", "message", "data", "expected_code", "expected_retryable"),
    [
        (-32603, "GenericFailure: upstream socket closed internal-detail", None, "network", True),
        (-32603, "GenericFailure: Too Many Requests secret-quota", {"status": 429}, "rate_limit", True),
        (
            -32603,
            "Execution failed: 422 This content was flagged for possible cybersecurity risk.",
            {"status": 422},
            "content_filter",
            False,
        ),
        (-32602, "Invalid params: unexpected model field internal-schema", None, "rpc_invalid_request", False),
        (-32603, "Request failed: not authenticated token=ghu_secret123", {"status": 401}, "authentication_missing", False),
    ],
)
def test_sdk_jsonrpc_errors_classify_without_leaking_raw_details(
    sdk, code, message, data, expected_code, expected_retryable
):
    sdk.failure = _fake_jsonrpc_error(code, message, data)
    with pytest.raises(ProviderError) as raised:
        copilot_sdk.send(request(), timeout_seconds=5)
    assert raised.value.code == expected_code
    assert raised.value.retryable is expected_retryable
    for leaked in ("internal-detail", "secret-quota", "cybersecurity", "internal-schema", "ghu_secret123"):
        assert leaked not in str(raised.value)
    if expected_code == "content_filter":
        assert raised.value.policy_detail is not None
        assert raised.value.policy_detail["provider_error_code"] == "jsonrpc_error"


@pytest.mark.parametrize(
    ("failure", "expected_cls", "expected_code", "expected_retryable"),
    [
        (RuntimeError("Session error: Execution failed: 503 service unavailable host-a"), ProviderError, "upstream_error", True),
        (
            RuntimeError("Session error: Execution failed: 422 This content was flagged for possible cybersecurity risk."),
            ProviderError,
            "content_filter",
            False,
        ),
        (RuntimeError("Session closed before structured output completed"), ProviderError, "network", True),
        (RuntimeError("Session aborted before structured output completed"), ProviderError, "network", True),
        (RuntimeError("Run completed without a structured assistant response"), ModelOutputError, None, None),
    ],
)
def test_sdk_structured_output_runtime_errors_are_classified(
    sdk, failure, expected_cls, expected_code, expected_retryable
):
    sdk.failure = failure
    with pytest.raises(expected_cls) as raised:
        copilot_sdk.send(request(), timeout_seconds=5)
    if expected_cls is ProviderError:
        assert raised.value.code == expected_code
        assert raised.value.retryable is expected_retryable
        assert "host-a" not in str(raised.value) and "cybersecurity" not in str(raised.value)


@pytest.mark.parametrize(
    ("startup_message", "expected_cls"),
    [
        ("CLI process exited before announcing port", ProviderError),
        ("Process exited with code 1: stderr secret", ProviderError),
        ("Timeout waiting for CLI server to start", ModelTimeout),
    ],
)
def test_sdk_cli_startup_runtime_errors_become_typed_transport_errors(sdk, monkeypatch, startup_message, expected_cls):
    import copilot

    orig_client = copilot.CopilotClient

    class BrokenStartClient(orig_client):
        async def start(self):
            await super().start()
            raise RuntimeError(startup_message)

    monkeypatch.setattr(copilot, "CopilotClient", BrokenStartClient)
    with pytest.raises(expected_cls) as raised:
        copilot_sdk.send(request(), timeout_seconds=5)
    if expected_cls is ProviderError:
        assert raised.value.code == "worker_died" and raised.value.retryable is True
    assert "secret" not in str(raised.value)



def test_long_context_tier_selected_when_request_exceeds_standard_prompt_limit(sdk):
    sdk.billing = SimpleNamespace(
        token_prices=SimpleNamespace(
            max_prompt_tokens=200_000,
            long_context=SimpleNamespace(max_prompt_tokens=936_000),
        )
    )
    copilot_sdk.send(replace(request(), max_input_tokens=800_000), timeout_seconds=5)
    assert sdk.options["context_tier"] == "long_context"

    copilot_sdk.send(replace(request(), max_input_tokens=128_000), timeout_seconds=5)
    assert "context_tier" not in sdk.options

    # A warm client keeps its model list for a while, so the changed prices need a new client.
    _copilot_worker.shutdown_copilot_worker_pool()
    sdk.billing = SimpleNamespace(token_prices=SimpleNamespace(max_prompt_tokens=272_000, long_context=None))
    copilot_sdk.send(replace(request(), max_input_tokens=800_000), timeout_seconds=5)
    assert "context_tier" not in sdk.options


@pytest.mark.parametrize(
    ("session_error_kwargs", "failure"),
    [
        (
            {"status_code": 400, "error_code": "context_length_exceeded", "message": "Prompt is too long: 280000 > 200000 secret-prompt"},
            RuntimeError("Session error: Prompt is too long: 280000 > 200000 secret-prompt"),
        ),
        (
            {"status_code": 413, "message": "Request exceeds the limit of max_prompt_tokens secret-prompt"},
            RuntimeError("Session closed before structured output completed"),
        ),
    ],
)
def test_sdk_context_length_errors_map_to_model_token_cap_budget_limit(sdk, session_error_kwargs, failure):
    from copilot.session_events import SessionErrorData

    sdk.session_events = (SessionErrorData(**session_error_kwargs),)
    sdk.failure = failure
    with pytest.raises(ExecutionLimit) as raised:
        copilot_sdk.send(request(), timeout_seconds=5)
    assert raised.value.code == "model_token_cap"
    assert failure_category(raised.value) is FailureCategory.BUDGET
    assert "secret-prompt" not in str(raised.value)


def test_sdk_jsonrpc_context_length_error_maps_to_model_token_cap(sdk):
    sdk.failure = _fake_jsonrpc_error(
        -32602,
        "Invalid params: prompt tokens exceed context window secret-prompt",
        {"kind": "context_length_exceeded"},
    )
    with pytest.raises(ExecutionLimit) as raised:
        copilot_sdk.send(request(), timeout_seconds=5)
    assert raised.value.code == "model_token_cap"
    assert failure_category(raised.value) is FailureCategory.BUDGET
    assert "secret-prompt" not in str(raised.value)



def test_invalid_output_preserves_reported_usage_and_failure_class(sdk):
    from appsec_review.inference.execution import Execution

    sdk.input_tokens, sdk.output_tokens, sdk.cache_read_tokens = 14, 29, 5
    sdk.response = "I cannot emit a JSON payload."
    execution = Execution(timeout_seconds=10, max_calls=4)
    with pytest.raises(ModelOutputError) as no_json:
        execution.call(copilot_sdk.send, request(), timeout_seconds=5)
    assert no_json.value.failure_class == "no_json_object"
    assert no_json.value.raw_response_truncated is False
    assert no_json.value.usage == {
        "input_tokens": 14,
        "output_tokens": 29,
        "cache_tokens": 5,
        "cache_write_tokens": None,
    }
    receipt = execution.receipts[-1]
    assert receipt.usage.actual == {"input_tokens": 14, "output_tokens": 29, "cache_tokens": 5}
    assert receipt.usage.unavailable_reason is None

    sdk.response = json.dumps({"schema": "appsec-review/other/1", "x": 1})
    with pytest.raises(ModelOutputError) as mismatch:
        execution.call(copilot_sdk.send, request(), timeout_seconds=5)
    assert mismatch.value.failure_class == "schema_mismatch"
    assert execution.receipts[-1].usage.actual == {"input_tokens": 14, "output_tokens": 29, "cache_tokens": 5}

    sdk.response = "x" * (2 * 1024 * 1024 + 5)
    with pytest.raises(ModelOutputError) as oversized:
        copilot_sdk.send(request(), timeout_seconds=5)
    assert oversized.value.raw_response_truncated is True
    assert oversized.value.usage["output_tokens"] == 29

    sdk.usage = False
    sdk.response = "not JSON"
    with pytest.raises(ModelOutputError) as missing_usage:
        execution.call(copilot_sdk.send, request(), timeout_seconds=5)
    assert missing_usage.value.usage is None
    assert execution.receipts[-1].usage.unavailable_reason == "no_provider_response"


def test_unclassified_session_error_retries_while_400_stays_permanent_and_receipts_keep_provider_detail(
    sdk, tmp_path
):
    from copilot.session_events import SessionErrorData
    from appsec_review.inference.cyber_filter import record_cyber_filter_rejection
    from appsec_review.inference.execution import CallContext, Execution, RetryPolicy
    from appsec_review.observability.events import PipelineLog

    policy = RetryPolicy(2, on_provider_error=True, backoff_seconds=(0,))

    # (a) 400 invalid_request_error stays non-retryable while retaining sanitized provider_detail
    sdk.session_events = [
        SessionErrorData(
            status_code=400,
            error_type="execution",
            error_code="invalid_request_error",
            request_id="req-400-perm",
            message="Execution failed: 400 invalid parameter Bearer ghu_permSecretToken123456",
        )
    ]
    sdk.failure = Exception("Session error: Execution failed: 400 invalid parameter Bearer ghu_permSecretToken123456")
    with pytest.raises(ProviderError) as perm_exc:
        copilot_sdk.send(request(), timeout_seconds=5)
    assert perm_exc.value.code == "session_error"
    assert perm_exc.value.retryable is False
    assert perm_exc.value.policy_detail is None
    assert policy.allows(1, perm_exc.value) is False
    assert "invalid parameter" not in str(perm_exc.value)
    assert "ghu_permSecretToken123456" not in str(perm_exc.value)
    assert perm_exc.value.provider_detail is not None
    assert perm_exc.value.provider_detail["status_code"] == 400
    assert perm_exc.value.provider_detail["provider_error_code"] == "invalid_request_error"
    assert perm_exc.value.provider_detail["provider_request_id"] == "req-400-perm"
    assert "ghu_permSecretToken123456" not in (perm_exc.value.provider_detail["provider_message"] or "")

    # (b) Unclassified SessionErrorData(status_code=None) is retryable, does not trigger cyber_filter,
    #     retries once under RetryPolicy(2, on_provider_error=True), and persists sanitized provider_detail.
    ctx = CallContext(
        run_root=tmp_path,
        run_id="2026-12-01-0001",
        job_id="job_inference_security_review",
        attempt_id="attempt_0001",
        step_id="lead_review",
        task_id="teams",
    )
    execution = Execution(timeout_seconds=10, max_calls=2, context=ctx)

    raw_transient = (
        "Execution failed: upstream stream closed unexpectedly "
        "Bearer ghu_transientSecretToken987654 (Request ID: req-opus-cell-36)"
    )
    sdk.session_events = [
        SessionErrorData(
            status_code=None,
            error_type="execution",
            error_code="stream_interrupted",
            provider_error_type="internal_failure",
            message=raw_transient,
        )
    ]
    sdk.failure = Exception(f"Session error: {raw_transient}")

    with pytest.raises(ProviderError) as transient_exc:
        execution.call(copilot_sdk.send, request(), timeout_seconds=5)

    err = transient_exc.value
    assert err.code == "session_error"
    assert err.retryable is True
    assert err.policy_detail is None
    assert policy.allows(1, err) is True
    assert policy.allows(2, err) is False
    assert "upstream stream closed" not in str(err)
    assert "ghu_transientSecretToken987654" not in str(err)
    assert record_cyber_filter_rejection(request(), err) is None
    assert execution.retry(1, err, policy) is True

    # Retry succeeds
    sdk.session_events = []
    sdk.failure = None
    recovered = execution.call(
        copilot_sdk.send, request(), timeout_seconds=5, retry_count=1, retry_reason="provider"
    )
    assert recovered.proposal == VALUE

    receipt_paths = sorted((tmp_path / "data" / "inference-executions").rglob("*.json"))
    assert len(receipt_paths) == 2
    failed_receipt = json.loads(receipt_paths[0].read_text(encoding="utf-8"))
    succeeded_receipt = json.loads(receipt_paths[1].read_text(encoding="utf-8"))
    assert failed_receipt["status"] == "FAILED"
    assert failed_receipt["failure_code"] == "session_error"
    detail = failed_receipt["provider_detail"]
    assert detail["provider"] == "copilot-sdk"
    assert detail["status_code"] is None
    assert detail["error_type"] == "execution"
    assert detail["provider_error_code"] == "stream_interrupted"
    assert detail["provider_error_type"] == "internal_failure"
    assert detail["provider_request_id"] == "req-opus-cell-36"
    assert "<redacted>" in detail["provider_message"]
    assert "upstream stream closed unexpectedly" in detail["provider_message"]
    assert "ghu_transientSecretToken987654" not in json.dumps(failed_receipt)
    assert succeeded_receipt["status"] == "SUCCEEDED"
    assert succeeded_receipt["provider_detail"] is None

    events, incomplete = PipelineLog(tmp_path).read()
    assert not incomplete
    completed = [row for row in events if row["event_type"] == "MODEL_CALL_COMPLETED"]
    assert len(completed) == 2
    logged_detail = completed[0]["details"]["provider_detail"]
    assert logged_detail["provider"] == "copilot-sdk"
    assert logged_detail["status_code"] is None
    assert logged_detail["error_type"] == "execution"
    assert logged_detail["provider_error_code"] == "stream_interrupted"
    assert logged_detail["provider_error_type"] == "internal_failure"
    assert logged_detail["provider_request_id"] == "req-opus-cell-36"
    assert "<redacted>" in logged_detail["provider_message"]
    assert "upstream stream closed unexpectedly" in logged_detail["provider_message"]
    assert "ghu_transientSecretToken987654" not in json.dumps(events)
    assert completed[1]["details"]["provider_detail"] is None


def test_unrequested_deprecated_model_routing_is_retryable_and_retried_once(sdk, monkeypatch):
    from copilot.session_events import SessionErrorData

    err_msg = 'Execution failed: 400 The requested model "claude-opus-4.8" has been deprecated and is no longer available.'
    err_data = SessionErrorData(status_code=400, message=err_msg, error_code="invalid_request_error")

    # Mismatched routed model -> retryable upstream_error with routed_model detail
    classified = copilot_sdk._classify_session_error(err_data, f"Session error: {err_msg}", requested_model="claude-opus-5.5")
    assert isinstance(classified, ProviderError)
    assert classified.retryable is True and classified.code == "upstream_error"
    assert classified.provider_detail["requested_model"] == "claude-opus-5.5"
    assert classified.provider_detail["routed_model"] == "claude-opus-4.8"

    # Matching requested model -> genuinely permanent session_error
    same_model = copilot_sdk._classify_session_error(err_data, f"Session error: {err_msg}", requested_model="claude-opus-4.8")
    assert isinstance(same_model, ProviderError)
    assert same_model.retryable is False and same_model.code == "session_error"

    # Live send() retries once on a fresh ephemeral session when session 1 misroutes to claude-opus-4.8
    async def no_sleep(_seconds):
        return None

    monkeypatch.setattr(copilot_sdk.asyncio, "sleep", no_sleep)
    sdk.models = ["claude-opus-5.5"]
    sdk.reasoning = ["high"]
    sdk.served = "claude-opus-5.5"
    req = replace(request(), model="claude-opus-5.5", reasoning="high")

    orig_create = None
    import copilot
    orig_cls = copilot.CopilotClient

    class FlakyRouteClient(orig_cls):
        async def create_session(self, **options):
            sess = await super().create_session(**options)
            if sdk.session_count == 1:
                async def fail_first(prompt, *, timeout):
                    sdk.sends += 1
                    options["on_event"](SimpleNamespace(agent_id=None, data=err_data))
                    raise RuntimeError(f"Session error: {err_msg}")
                sess.send_and_wait = fail_first
            return sess

    monkeypatch.setattr(copilot, "CopilotClient", FlakyRouteClient)
    res = copilot_sdk.send(req, timeout_seconds=30)
    assert res.proposal == VALUE
    assert sdk.session_count == 2 and sdk.sends == 2
    assert sdk.deleted == ["test-session-1", "test-session-2"]


def test_unrequested_prompt_budget_downgrade_rotates_client_and_recovers(sdk, monkeypatch):
    import copilot
    from copilot.session_events import SessionErrorData

    async def no_sleep(_seconds):
        return None

    monkeypatch.setattr(copilot_sdk.asyncio, "sleep", no_sleep)
    sdk.models = ["claude-opus-5.5"]
    sdk.reasoning = ["high"]
    sdk.served = "claude-opus-5.5"
    sdk.capabilities = SimpleNamespace(
        limits=SimpleNamespace(max_prompt_tokens=1_000_000, max_context_window_tokens=1_000_000)
    )
    sdk.billing = SimpleNamespace(
        token_prices=SimpleNamespace(
            max_prompt_tokens=200_000,
            long_context=SimpleNamespace(max_prompt_tokens=1_000_000),
        )
    )
    req = replace(request(), model="claude-opus-5.5", reasoning="high",
                  max_input_tokens=800_000, max_output_tokens=256_000)

    model_entry = SimpleNamespace(capabilities=sdk.capabilities, billing=sdk.billing)
    assert copilot_sdk._expected_prompt_limit_floor(model_entry, req) == 744_000

    downgrade_msg = (
        "Execution failed: Request exceeds the model's prompt budget after reserving output "
        "(208548 tokens; limit 128000). Reduce context or compact before continuing."
    )
    downgrade_err = SessionErrorData(status_code=None, message=downgrade_msg, error_type="execution")
    deprecated_msg = 'Execution failed: 400 The requested model "claude-opus-4.8" has been deprecated and is no longer available.'
    deprecated_err = SessionErrorData(status_code=400, message=deprecated_msg, error_code="invalid_request_error")

    classified = copilot_sdk._classify_session_error(
        downgrade_err,
        f"Session error: {downgrade_msg}",
        requested_model="claude-opus-5.5",
        expected_prompt_limit=744_000,
        max_input_tokens=800_000,
    )
    assert isinstance(classified, ProviderError)
    assert classified.retryable is True and classified.code == "upstream_error"
    assert classified.provider_detail["unrequested_budget_limit"] is True
    assert classified.provider_detail["prompt_tokens"] == 208_548
    assert classified.provider_detail["enforced_prompt_limit"] == 128_000
    assert classified.provider_detail["expected_prompt_limit"] == 744_000

    orig_cls = copilot.CopilotClient

    class MisroutedTwiceClient(orig_cls):
        async def create_session(self, **options):
            sess = await super().create_session(**options)
            if sdk.session_count == 1:
                async def fail_budget(prompt, *, timeout):
                    sdk.sends += 1
                    options["on_event"](SimpleNamespace(agent_id=None, data=downgrade_err))
                    raise RuntimeError(f"Session error: {downgrade_msg}")
                sess.send_and_wait = fail_budget
            elif sdk.session_count == 2:
                async def fail_deprecated(prompt, *, timeout):
                    sdk.sends += 1
                    options["on_event"](SimpleNamespace(agent_id=None, data=deprecated_err))
                    raise RuntimeError(f"Session error: {deprecated_msg}")
                sess.send_and_wait = fail_deprecated
            return sess

    monkeypatch.setattr(copilot, "CopilotClient", MisroutedTwiceClient)
    with worker_scope():
        res = copilot_sdk.send(req, timeout_seconds=120)
        assert res.proposal == VALUE
        assert sdk.session_count == 3 and sdk.sends == 3
        assert sdk.starts == 2 and sdk.stops == 1
    _copilot_worker.shutdown_copilot_worker_pool()
    assert sdk.starts == sdk.stops == 2


def test_genuine_prompt_budget_or_compaction_overflow_raises_model_token_cap(sdk):
    from copilot.session_events import SessionErrorData

    sdk.models = ["claude-opus-5.5"]
    sdk.reasoning = ["high"]
    sdk.served = "claude-opus-5.5"
    sdk.capabilities = SimpleNamespace(
        limits=SimpleNamespace(max_prompt_tokens=1_000_000, max_context_window_tokens=1_000_000)
    )
    sdk.billing = SimpleNamespace(
        token_prices=SimpleNamespace(
            max_prompt_tokens=200_000,
            long_context=SimpleNamespace(max_prompt_tokens=1_000_000),
        )
    )
    req = replace(request(), model="claude-opus-5.5", reasoning="high",
                  max_input_tokens=800_000, max_output_tokens=256_000)

    overflow_msg = (
        "Execution failed: Request exceeds the model's prompt budget after reserving output "
        "(780000 tokens; limit 744000). Reduce context or compact before continuing."
    )
    sdk.session_events = (SessionErrorData(status_code=None, message=overflow_msg, error_type="execution"),)
    sdk.failure = RuntimeError(f"Session error: {overflow_msg}")

    with pytest.raises(ExecutionLimit) as exc_info:
        copilot_sdk.send(req, timeout_seconds=30)
    assert exc_info.value.code == "model_token_cap"
    assert failure_category(exc_info.value) is FailureCategory.BUDGET
    assert sdk.sends == 1

    compaction_msg = (
        "Execution failed: Automatic compaction timed out and the request still exceeds the model's "
        "context limit (950000 tokens; limit 936000). Reduce context before continuing."
    )
    sdk.sends = 0
    sdk.session_events = (SessionErrorData(status_code=None, message=compaction_msg, error_type="execution"),)
    sdk.failure = RuntimeError(f"Session error: {compaction_msg}")

    with pytest.raises(ExecutionLimit) as exc_info2:
        copilot_sdk.send(req, timeout_seconds=30)
    assert exc_info2.value.code == "model_token_cap"
    assert sdk.sends == 1


def reply(text, reason="stop", *, tools=None, model="claude-haiku-5.5", raw=True, billed=True, agent_id=None,
          reasoning=None):
    return SimpleNamespace(text=text, reason=reason, tools=tools, model=model, raw=raw, billed=billed,
                           agent_id=agent_id, reasoning=reasoning)


def queue_replies(sdk, *replies):
    """Queue model replies as the Copilot runtime reports them.

    After a reply that reached the output limit the runtime asks the model to continue. It sends no assistant
    message for that reply: its text is only in the raw event. The last reply is what ``send_and_wait`` returns.
    """
    from copilot.session_events import AssistantMessageData, AssistantUsageData, RawSessionEventData

    sdk.usage, sdk.session_events = False, []
    for turn, item in enumerate(replies):
        call = f"call-{turn}"
        cut = item.reason == "length" and not item.tools and item is not replies[-1]
        events = []
        if item.billed:
            events.append(AssistantUsageData(
                model=item.model, api_call_id=call, finish_reason=item.reason, input_tokens=10, output_tokens=20,
                cache_read_tokens=3, reasoning_tokens=item.reasoning))
        if item.raw:
            message = {"role": "assistant", "content": item.text, "refusal": None, "apiCallId": call}
            events.append(RawSessionEventData(raw={"kind": "message", "turn": turn, "message": (
                {**message, "tool_calls": item.tools} if item.tools else message)}))
        if cut:
            events.append(RawSessionEventData(raw={"kind": "message", "turn": turn, "message": {
                "role": "user", "content": "Please continue from where you left off."},
                "source": "thinking-exhausted-continuation"}))
        elif item.billed:
            sdk.final = AssistantMessageData(content=item.text or "", message_id=call, api_call_id=call,
                                             model=item.model, tool_requests=item.tools)
            events.append(sdk.final)
        for event in events:
            event.agent_id = item.agent_id
        sdk.session_events += events


LONG_VALUE = {"schema": SCHEMA, "component_proposals": [{"id": "a", "line": 12}, {"id": "b", "line": 345}],
              "build_recipes": [{"id": "c d"}]}
LONG_TEXT = json.dumps(LONG_VALUE)


def pieces(*ends, text=LONG_TEXT):
    """Split ``text`` right after each of ``ends``."""
    parts = []
    for end in ends:
        head, found, text = text.partition(end)
        assert found
        parts.append(head + found)
    return [*parts, text]


@pytest.mark.parametrize("parts", [
    pieces("}, "),
    pieces("["),
    pieces('"component_proposals":', "}, "),
    [None, *pieces("}, ")],
    [pieces("}, ")[0], None, pieces("}, ")[1]],
    pieces("Here ", text="Here is the answer:\n```json\n" + LONG_TEXT + "\n```"),
    pieces("```\nThat ", text="```json\n" + LONG_TEXT + "\n```\nThat is all."),
], ids=["element", "bracket", "three-parts", "reasoning-first", "reasoning-between", "in-introduction", "in-epilogue"])
def test_sdk_joins_all_parts_of_an_answer_that_reached_the_output_limit(sdk, parts):
    queue_replies(sdk, *(reply(part, "length") for part in parts[:-1]), reply(parts[-1]))
    result = copilot_sdk.send(request(), timeout_seconds=5)
    assert result.proposal == LONG_VALUE
    assert result.raw_response == "".join(part or "" for part in parts)
    assert (result.input_tokens, result.output_tokens, result.cache_tokens) == tuple(
        count * len(parts) for count in (10, 20, 3))


@pytest.mark.parametrize("replies", [
    [reply(pieces('"c')[0], "length"), reply(pieces('"c')[1])],
    [reply(pieces('"line": 3')[0], "length"), reply(pieces('"line": 3')[1])],
    [reply(pieces('"line": 345')[0], "length"), reply(pieces('"line": 345')[1])],
    [reply(pieces("}, ")[0], "length"), reply('{"id": "a", "line": 12}, ' + pieces("}, ")[1])],
    [reply(pieces("}], ")[0], "length"), reply('"component_proposals": [], ' + pieces("}], ")[1])],
    [reply(pieces("}, ")[0], "length"), reply(LONG_TEXT)],
    [reply(pieces("}, ")[0], "length", raw=False), reply(LONG_TEXT)],
    [reply(LONG_TEXT, "length")],
    [reply(pieces("}, ")[0], "length"), reply(pieces("}, ")[1], "length")],
], ids=["in-string", "in-number", "after-number", "repeated-element", "repeated-key", "started-again",
        "part-not-reported", "only-part-cut", "last-part-cut"])
def test_sdk_answer_that_cannot_be_joined_with_certainty_is_cut_off(sdk, replies):
    queue_replies(sdk, *replies)
    with pytest.raises(ModelOutputError, match="answer cut off") as caught:
        copilot_sdk.send(request(), timeout_seconds=5)
    error = caught.value
    assert (error.failure_class, error.stop_reason) == ("truncated_output", "max_tokens")
    assert error.usage["output_tokens"] == 20 * len(replies)
    assert error.raw_response == "".join(item.text for item in replies if item.raw)


@pytest.mark.parametrize("other", [
    reply("Let me look. {", "tool_calls", tools=[{"name": "view"}]),
    reply("Let me look. {", "length", tools=[{"name": "view"}]),
    reply("{ failed attempt", billed=False),
    reply("{ of a sub-agent", "length", agent_id="agent"),
], ids=["before-tool-call", "cut-off-tool-call", "failed-attempt", "sub-agent"])
def test_sdk_text_outside_the_answer_is_not_joined(sdk, other):
    first, last = pieces("}, ")
    queue_replies(sdk, other, reply(first, "length"), reply(last))
    result = copilot_sdk.send(request(), timeout_seconds=5)
    assert (result.proposal, result.raw_response) == (LONG_VALUE, LONG_TEXT)


def test_sdk_checks_cover_every_part_of_a_joined_answer(sdk):
    first, last = pieces("}, ")
    queue_replies(sdk, reply(first, "length", model="other-model"), reply(last))
    with pytest.raises(CopilotRoutingError, match="conflicting_model_identity"):
        copilot_sdk.send(request(), timeout_seconds=5)
    queue_replies(sdk, reply(first, "length"), reply(last, tools=[{"name": "view"}]))
    with pytest.raises(ModelOutputError, match="requested tools"):
        copilot_sdk.send(request(), timeout_seconds=5)
    refusal = "I'm sorry, but I can't assist with that request because it violates the cybersecurity policy."
    queue_replies(sdk, reply(refusal[:-12], "length"), reply(refusal[-12:]))
    with pytest.raises(ProviderError) as caught:
        copilot_sdk.send(request(), timeout_seconds=5)
    assert caught.value.code == "content_filter"


@pytest.mark.parametrize("replies,ended,reasoning,parts", [
    ([reply(LONG_TEXT, reasoning=15)], "stop", 15, 1),
    ([reply(LONG_TEXT, reasoning=0)], "stop", 0, 1),
    ([reply(LONG_TEXT, None)], None, None, 1),
    ([reply(LONG_TEXT, reasoning=-1)], "stop", None, 1),
    ([reply(pieces("}, ")[0], "length", reasoning=5), reply(pieces("}, ")[1], reasoning=1)], "stop", 6, 2),
    ([reply(None, "length", reasoning=20), reply(LONG_TEXT, reasoning=0)], "stop", 20, 2),
    ([reply(pieces("}, ")[0], "length", reasoning=5), reply(pieces("}, ")[1])], "stop", None, 2),
    ([reply("Let me look.", "tool_calls", tools=[{"name": "view"}], reasoning=5), reply(LONG_TEXT, reasoning=1)],
     "stop", 6, 1),
    ([reply(LONG_TEXT, "length", reasoning=5)], "length", 5, 1),
    ([reply(pieces("}, ")[0], "length", raw=False), reply(LONG_TEXT)], "stop", None, 2),
], ids=["one-reply", "no-reasoning", "nothing-reported", "invalid-count", "continued", "only-reasoning-first",
        "reported-for-one-part", "after-tool-call", "cut-off", "part-lost"])
def test_call_record_says_how_the_answer_ended(sdk, tmp_path, replies, ended, reasoning, parts):
    from appsec_review.inference import infer
    from appsec_review.inference.execution import CallContext, Execution
    from appsec_review.observability.events import PipelineLog

    queue_replies(sdk, *replies)
    execution = Execution(timeout_seconds=30, max_calls=1, context=CallContext(
        tmp_path, "run", "job_inference_security_review", "attempt_0001", "step", "task"))
    try:
        execution.call(infer, request(), timeout_seconds=30)
    except ModelOutputError as error:
        assert error.failure_class == "truncated_output"
    want = {"finish_reason": ended, "reasoning_tokens": reasoning, "parts": parts, "calls": [
        {"finish_reason": item.reason, "output_tokens": 20,
         "reasoning_tokens": None if item.reasoning == -1 else item.reasoning} for item in replies]}
    path, = (tmp_path / "data/inference-executions").rglob("*.json")
    assert json.loads(path.read_bytes())["model_answer"] == want
    done, = [event for event in PipelineLog(tmp_path).read()[0] if event["event_type"] == "MODEL_CALL_COMPLETED"]
    assert done["details"]["model_answer"] == want


def test_call_that_fails_before_its_answer_still_says_what_was_reported(sdk):
    queue_replies(sdk, reply("{", "length", reasoning=20))
    sdk.failure = RuntimeError("connection lost")
    with pytest.raises(RuntimeError, match="connection lost") as failed:
        copilot_sdk.send(request(), timeout_seconds=5)
    assert failed.value.model_answer == {"finish_reason": "length", "reasoning_tokens": 20, "parts": None, "calls": [
        {"finish_reason": "length", "output_tokens": 20, "reasoning_tokens": 20}]}
