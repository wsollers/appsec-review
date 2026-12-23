from __future__ import annotations

import json

import pytest

from appsec_review.inference import ModelOutputError, infer
from appsec_review.inference import ModelRequest
from appsec_review.inference.anthropic_api import send
from appsec_review.jobs.job_target_analysis_plan.planning import PROPOSAL_SCHEMA


class Response:
    def __init__(self, value):
        self.value = value
        self.read_complete = False

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, _limit):
        if self.read_complete:
            return b""
        self.read_complete = True
        return json.dumps(self.value).encode()


def test_anthropic_adapter_applies_model_reasoning_and_bounded_json(monkeypatch) -> None:
    captured = {}

    def fake_open(request, timeout):
        captured["request"] = request
        captured["timeout"] = timeout
        value = {"schema": PROPOSAL_SCHEMA, "component_proposals": [], "build_recipes": []}
        return Response({"content": [{"type": "thinking", "thinking": "private"},
                                     {"type": "text", "text": json.dumps(value)}],
                         "usage": {"input_tokens": 12, "output_tokens": 8}})

    monkeypatch.setenv("ANTHROPIC_API_KEY", "fixture-key")
    monkeypatch.setattr("appsec_review.inference.anthropic_api.urlopen", fake_open)
    request = ModelRequest(
        schema=PROPOSAL_SCHEMA, persona="devops", role="build engineer", guidance="bounded",
        summary={"build_units": []},
        allowed_scanners=(), allowed_build_systems=(), allowed_components=(), allowed_paths=(),
        allowed_build_units=(), provider="anthropic-api", model="claude-haiku-4-5-20251001",
        reasoning="medium", max_input_tokens=32000, max_output_tokens=8000,
        allowed_image_profiles=("android",),
    )
    result = infer(request, timeout_seconds=30)
    body = json.loads(captured["request"].data)
    assert body["model"] == request.model
    assert body["system"] == "devops\n\nbuild engineer"
    assert body["thinking"] == {"type": "enabled", "budget_tokens": 2048}
    prompt = json.loads(body["messages"][0]["content"])
    assert prompt["allowlists"]["image_profiles"] == ["android"]
    assert captured["request"].headers["X-api-key"] == "fixture-key"
    assert result.proposal["schema"] == PROPOSAL_SCHEMA
    assert result.input_tokens == 12 and result.output_tokens == 8


def test_anthropic_parse_failure_retains_bounded_raw_response(monkeypatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "fixture-key")
    monkeypatch.setattr("appsec_review.inference.anthropic_api.urlopen", lambda *_args, **_kwargs: Response({
        "content": [{"type": "text", "text": "not json"}], "stop_reason": "end_turn",
    }))
    request = ModelRequest(
        schema=PROPOSAL_SCHEMA, persona="devops", role="build engineer", guidance="bounded",
        summary={"build_units": []}, allowed_scanners=(), allowed_build_systems=(),
        allowed_components=(), allowed_paths=(), allowed_build_units=(), provider="anthropic-api",
        model="claude-haiku-4-5-20251001", reasoning="medium", max_input_tokens=32000,
        max_output_tokens=8000,
    )
    with pytest.raises(ModelOutputError) as raised:
        send(request, timeout_seconds=30)
    assert raised.value.raw_response and "not json" in raised.value.raw_response
    assert raised.value.rejected_output == "not json"


def test_anthropic_reply_stopped_at_the_output_limit_is_rejected_even_if_it_parses(monkeypatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "fixture-key")
    value = {"schema": PROPOSAL_SCHEMA, "component_proposals": [], "build_recipes": []}
    reply = {"content": [{"type": "text", "text": json.dumps(value) + "\n\nOn reflection, corrected:\n"}],
             "usage": {"input_tokens": 12, "output_tokens": 8000}}
    request = ModelRequest(
        schema=PROPOSAL_SCHEMA, persona="devops", role="build engineer", guidance="bounded",
        summary={"build_units": []}, allowed_scanners=(), allowed_build_systems=(),
        allowed_components=(), allowed_paths=(), allowed_build_units=(), provider="anthropic-api",
        model="claude-haiku-4-5-20251001", reasoning="medium", max_input_tokens=32000,
        max_output_tokens=8000,
    )
    monkeypatch.setattr("appsec_review.inference.anthropic_api.urlopen",
                        lambda *_args, **_kwargs: Response({**reply, "stop_reason": "end_turn"}))
    assert send(request, timeout_seconds=30).proposal == value
    monkeypatch.setattr("appsec_review.inference.anthropic_api.urlopen",
                        lambda *_args, **_kwargs: Response({**reply, "stop_reason": "max_tokens"}))
    with pytest.raises(ModelOutputError) as raised:
        send(request, timeout_seconds=30)
    assert raised.value.failure_class == "truncated_output" and raised.value.stop_reason == "max_tokens"
    assert raised.value.usage == {"input_tokens": 12, "output_tokens": 8000, "cache_tokens": None}


def test_anthropic_normalizes_only_unambiguous_missing_plan_schema(monkeypatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "fixture-key")
    value = {"component_proposals": [], "build_recipes": []}
    monkeypatch.setattr("appsec_review.inference.anthropic_api.urlopen", lambda *_args, **_kwargs: Response({
        "content": [{"type": "text", "text": "```json\n" + json.dumps(value) + "\n```"}],
        "stop_reason": "end_turn",
    }))
    request = ModelRequest(
        schema="appsec-review/target-analysis-proposal/2", persona="devops", role="build engineer", guidance="bounded",
        summary={"build_units": []}, allowed_scanners=(), allowed_build_systems=(),
        allowed_components=(), allowed_paths=(), allowed_build_units=(), provider="anthropic-api",
        model="claude-haiku-4-5-20251001", reasoning="medium", max_input_tokens=32000,
        max_output_tokens=8000,
    )
    result = infer(request, timeout_seconds=30)
    assert result.proposal == {"schema": request.schema, **value}
