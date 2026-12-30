"""An answer that JSON can carry but this program can't use is a rejected answer on every transport, never a crash."""
from __future__ import annotations

import json
import random

import pytest

from appsec_review.inference import ModelOutputError, anthropic_api, claude_cli, copilot_sdk, parse_model_payload
from appsec_review.inference.response_remediation import extract_output_fault_diagnostics
from appsec_review.inference.wire_codec import WireCodec
from appsec_review.review.cell_retrieval import corrected_shape
from appsec_review.review.cells import CellStatus, _is_one_line_list
from tests import test_copilot_inference as copilot, test_inference_transport_failures as transports
from tests.malformed_answers import with_one_odd_value
from tests.review.test_cells import FakeCore, LEAD, ScriptedInfer, final, run
from tests.test_copilot_inference import fake_sdk_modules, sdk  # noqa: F401 - fixtures
from tests.test_inference_transport_failures import cli, http  # noqa: F401 - fixtures

UNUSABLE = {
    "surrogate": '"\ud800"', "escaped surrogate": r'"\ud800"', "surrogate in a key": r'{"\ud800": 1}',
    "long number": "9" * 5_000, "large number": "9" * 30, "infinite number": "1e999", "no number": "NaN",
    "deep": "[" * 200 + "]" * 200, "very deep": "[" * 200_000 + "]" * 200_000, "deep and cut": "[" * 200_000,
}


def _answer(schema: str, value: str) -> str:
    return f'{{"schema": "{schema}", "action": "final", "result": {value}}}'


@pytest.mark.parametrize("value", UNUSABLE.values(), ids=UNUSABLE)
def test_an_unusable_value_is_a_rejected_answer(cli, http, sdk, value) -> None:  # noqa: F811 - fixtures
    text = _answer(transports.SCHEMA, value)
    cli.stdout = json.dumps({"result": text})
    http.value["content"][0]["text"] = text
    sdk.response = _answer(copilot.SCHEMA, value)
    for ask in (lambda: parse_model_payload(text, transports.SCHEMA),
                lambda: claude_cli.send(transports.request("claude-cli"), timeout_seconds=2),
                lambda: anthropic_api.send(transports.request(), timeout_seconds=2),
                lambda: copilot_sdk.send(copilot.request(), timeout_seconds=5)):
        with pytest.raises(ModelOutputError) as raised:
            ask()
        for kept in (raised.value.rejected_output, raised.value.raw_response):
            (kept or "").encode("utf-8")
        extract_output_fault_diagnostics(raised.value)


@pytest.mark.parametrize("raw", ["9" * 5_000, '{"usage": ' + "9" * 5_000 + "}", "[" * 200_000],
                         ids=["number", "number in the envelope", "deep"])
def test_an_unusable_envelope_is_a_rejected_answer(cli, http, raw) -> None:  # noqa: F811 - fixtures
    cli.stdout, http.raw = raw, raw.encode()
    with pytest.raises(ModelOutputError):
        claude_cli.send(transports.request("claude-cli"), timeout_seconds=2)
    with pytest.raises(ModelOutputError):
        anthropic_api.send(transports.request(), timeout_seconds=2)


@pytest.mark.parametrize("odd", [True, 7, {"a": 1}, "one text"], ids=["true", "number", "object", "text"])
def test_the_codec_leaves_an_odd_list_to_the_validator(odd) -> None:
    fields = ("assumptions", "evidence_requests", "hypotheses", "limitations")
    codec = WireCodec("x")
    codec.kind = "owasp"
    row = {"row_id": "r", "obligations": [{"obligation_id": "o", **dict.fromkeys(fields, odd)}]}
    read = codec.reconstitute({"action": "final", "results": [row]})
    [kept] = read["results"][0]["obligations"]
    assert {field: kept[field] for field in fields} == dict.fromkeys(fields, [odd] if isinstance(odd, str) else odd)


OBLIGATION = {"obligation_id": "o", "supporting": ["e", {"evidence_id": "e", "locator": {}}], "assumptions": ["a"]}
PATCH = {"files": [{"path": "a.py", "edits": [{"old": "x", "new": "y", "start": 0, "end": 1}, {"old": "z", "new": "y"}]},
                   {"path": "new.py", "absence_proof": True, "edits": [{"new": "y"}]}]}
CODED = {
    "owasp": [{"action": "retrieve", "requests": ["e", {"source_identity": "e"}]},
              {"action": "elaborate", "criteria": {"r": ["c"]}, "requests": ["e", {"source_identity": "e"}]},
              {"action": "assess", "assessments": {"r": {"o": {"evidence_ids": ["e"]}}}},
              {"action": "final", "results": [{"row_id": "r", "obligations": [OBLIGATION]}]}],
    "lead_triage": [{"items": [{"lead_id": "l"}]}],
    "remediation_reviewer": [{"action": "final", "result": {"evidence_ids": ["e"]}}],
    "remediation_writer": [{"action": "final", "result": {"evidence_ids": ["e"], "patch": PATCH}}],
    "post_build": [{"observations": [{"scope": "s", "evidence_ids": ["e"]}]}],
}


@pytest.mark.parametrize("kind", CODED)
def test_the_codec_survives_every_odd_value(kind) -> None:
    chance = random.Random(kind)
    codec = WireCodec("x")
    codec.kind, codec.rem_writer_sources = kind, {"a.py": {"sha256": "0" * 64, "text": "x = 1; x = 2"}}
    for answer in CODED[kind]:
        for _ in range(500):
            odd = with_one_odd_value(answer, chance)
            codec.reconstitute(odd)


@pytest.mark.parametrize("tool", [["find"], {"name": "find"}, None, 7], ids=["list", "object", "nothing", "number"])
def test_a_tool_that_is_no_name_is_an_unknown_tool(tmp_path, tool) -> None:
    class PagingCore(FakeCore):
        fills_cell_pages = True

    request = {"tool": tool, "parameters": {"kind": "tool_observation"}}
    assert _is_one_line_list(PagingCore(), None, request) is False
    corrected_shape(request, "unknown_tool", ("find",))
    outcome = run(tmp_path, ScriptedInfer({"action": "retrieve", "requests": [request]}, final(LEAD), final(LEAD)),
                  core=PagingCore())
    assert outcome.record.status in (CellStatus.SUCCEEDED, CellStatus.INVALID)
