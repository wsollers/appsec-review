"""The limits must arrive under the names the Copilot runtime reads; it ignores unknown names without an error."""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

pytest.importorskip("copilot", reason="the Copilot SDK is not installed")


@pytest.fixture
def client(monkeypatch, tmp_path):
    import copilot
    import copilot.client as client_mod

    monkeypatch.setattr(client_mod, "_capabilities_to_dict", client_mod._capabilities_to_dict)
    client = copilot.CopilotClient(mode="empty", base_directory=str(tmp_path), working_directory=str(tmp_path))
    client.sent = []

    async def answer(method, params, **_):
        client.sent.append((method, params))
        if method == "models.list":
            return {"models": [{
                "id": "m", "name": "M", "supportedReasoningEfforts": ["high"],
                "capabilities": {"supports": {}, "limits": {"max_prompt_tokens": 936_000, "max_output_tokens": 128_000,
                                                            "max_context_window_tokens": 1_000_000}}}]}
        return {"sessionId": params.get("sessionId", "s"), "success": True}

    client._client = SimpleNamespace(request=answer)
    return client


def test_limits_reach_the_runtime_under_the_names_it_reads(client, tmp_path):
    from copilot.generated.rpc import ModelCapabilitiesOverride as RuntimeOverride
    from copilot.session import ModelCapabilitiesOverride, ModelLimitsOverride
    from appsec_review.inference import _copilot_worker

    for _ in range(2):  # every new connection does this again
        _copilot_worker._ensure_sdk_limit_names()
    asyncio.run(client.create_session(
        model="m", working_directory=str(tmp_path), available_tools=[], on_permission_request=lambda *_: None,
        model_capabilities=ModelCapabilitiesOverride(limits=ModelLimitsOverride(
            max_prompt_tokens=200_000, max_output_tokens=32_768))))
    wire = next(params for method, params in client.sent if method == "session.create")["modelCapabilities"]
    assert wire == {"limits": {"max_prompt_tokens": 200_000, "max_output_tokens": 32_768}}
    limits = RuntimeOverride.from_dict(wire).limits
    assert (limits.max_prompt_tokens, limits.max_output_tokens) == (200_000, 32_768)


def test_catalog_keeps_the_output_maximum_that_the_sdk_leaves_out(client):
    from appsec_review.inference import _copilot_worker

    catalog = asyncio.run(_copilot_worker._load_catalog(client))
    limits = catalog["m"].capabilities.limits
    assert (limits.max_prompt_tokens, limits.max_output_tokens) == (936_000, 128_000)
