"""The poc_writer turn: request, in-process retrieval, repair, declines, receipts and pinned guidance.

The model is a scripted ``Infer`` double (the live transport is not exercised here). The assertions are on
what the application sends (no tools, a closed turn protocol, hash-pinned guidance), what it accepts and what
it records.
"""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import subprocess

import pytest

from appsec_review.guidance import GuidanceError
from appsec_review.guidance.skills import load_runtime_skill
from appsec_review.inference import ModelOutputError, ModelResult, ReviewModelRequest
from appsec_review.inference.errors import ProviderError
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.jobs.job_poc_generation import writer
from appsec_review.jobs.job_poc_generation.brief import Brief
from appsec_review.jobs.job_poc_generation.buildctx import Headers, declarations
from appsec_review.jobs.job_poc_generation.settings import PocGenerationSettings
from appsec_review.review.models import IntegrityError
from tests import poc_support
from tests.fixtures.poc_generation import relay

ROOT = Path(__file__).parents[1]
SCHEMAS = SchemaSet(ROOT / "docs" / "schemas" / "poc-generation")
SETTINGS = poc_support.settings()
CLAIM = "claim-" + "7" * 64
BRIEF = Brief({"schema": "appsec-review/poc-writer-brief/1", "sink": {"name": relay.SINK}}, {}, (relay.SINK,), ())


@pytest.fixture(autouse=True)
def inert_workspace_only(monkeypatch):
    monkeypatch.setattr(poc_support, "TARGET", poc_support.FIXTURES / "relay_source")


class Script:
    """A scripted model: each call pops the next proposal (or raises the next exception)."""

    def __init__(self, *turns) -> None:
        self.turns, self.requests = list(turns), []

    def __call__(self, request, *, timeout_seconds):
        self.requests.append((request, timeout_seconds))
        turn = self.turns.pop(0)
        if isinstance(turn, BaseException):
            raise turn
        return ModelResult(proposal=turn, input_tokens=100, output_tokens=20, raw_response=json.dumps(turn))


def retrieve(*requests) -> dict:
    return {"action": "retrieve", "requests": list(requests)}


@pytest.fixture()
def reader(tmp_path):
    workspace, manifest = poc_support.relay_workspace(tmp_path / "w")
    unit = poc_support.relay_unit(workspace, manifest)
    headers = Headers(unit)
    return writer.WorkspaceReader(
        workspace, manifest, headers.search_directories(),
        lambda name: declarations(unit, headers, [name], source_bytes=65536, max_files=10, max_lines=30))


@pytest.fixture()
def guidance(tmp_path):
    return writer.load_guidance(ROOT, tmp_path / "run", "job_poc_generation", SETTINGS.writer)


def run(script, reader, guidance, settings=SETTINGS):
    return writer.run_writer(BRIEF, guidance=guidance, settings=settings, infer=script, reader=reader,
                             schemas=SCHEMAS, claim_id=CLAIM)


def with_models(**changes) -> PocGenerationSettings:
    table = deepcopy(poc_support.settings_table())
    for key, value in changes.items():
        if key.startswith("retry_"):
            table["retry"][key] = value
        elif key == "max_attempts":
            table["retry"]["max_attempts"] = value
        else:
            table["models"]["default"][key] = value
    return PocGenerationSettings.from_mapping(table)


# --------------------------------------------------------------------------------------------- the request


def test_one_final_turn_is_the_answer_and_the_request_grants_no_tools(reader, guidance) -> None:
    script = Script(relay.answer())
    outcome = run(script, reader, guidance)
    assert outcome.status == "answered" and outcome.result["test_function"]["name"] == relay.TEST_NAME
    (request, timeout), = script.requests
    assert isinstance(request, ReviewModelRequest) and timeout == SETTINGS.writer.timeout_seconds
    assert (request.role, request.persona, request.stack_profile) == ("poc_writer", "", "")
    assert request.schema == writer.TURN_SCHEMA and request.guidance_bundle_sha256 == guidance.sha256
    assert (request.provider, request.model) == ("claude-cli", "claude-haiku-5-5")
    assert request.cell_id == f"poc-writer:{CLAIM}" and request.transcript == ()
    protocol = request.task_input["turn_protocol"]
    assert [tool["name"] for tool in protocol["tool_catalog"]] == ["read_source", "find_declaration"]
    assert protocol["actions"] == ["retrieve", "final"] and request.task_input["protocol"] == "poc-writer/1"
    assert request.task_input["input"]["sink"]["name"] == relay.SINK
    assert not hasattr(request, "tools")


def test_the_guidance_is_the_shared_rules_the_role_and_the_runtime_skill_only(guidance, tmp_path) -> None:
    text = guidance.text
    assert "Review-worker governing rules" in text and "# Role: Proof-of-Concept Writer" in text
    assert "# Writing a proof-of-concept function" in text
    for forbidden in ("AGENTS.md", "Repository Agent Guidance", "multi-session-coordination", "docs-sync"):
        assert forbidden not in text
    pinned = tmp_path / "run" / "data" / "guidance" / guidance.sha256
    assert sorted(path.name for path in pinned.iterdir()) == ["bundle.json", "prompt.md"]
    from appsec_review.guidance.compose import verify_bundle
    assert verify_bundle(json.loads((pinned / "bundle.json").read_text())) == guidance.sha256
    again = writer.load_guidance(ROOT, tmp_path / "run", "job_poc_generation", SETTINGS.writer)
    assert again.sha256 == guidance.sha256
    other = writer.load_guidance(ROOT, tmp_path / "run", "job_poc_generation",
                                 with_models(model="claude-opus-9").writer)
    assert other.sha256 != guidance.sha256                                  # the model identity is part of the pin
    (pinned / "prompt.md").write_text("changed", encoding="utf-8")
    with pytest.raises(ValueError, match="immutable shared artifact conflicts"):
        writer.load_guidance(ROOT, tmp_path / "run", "job_poc_generation", SETTINGS.writer)


def test_the_skill_is_loadable_only_by_this_job() -> None:
    assert load_runtime_skill(ROOT, "poc-writer", job_id="job_poc_generation").name == "poc-writer"
    with pytest.raises(GuidanceError, match="not allowed"):
        load_runtime_skill(ROOT, "poc-writer", job_id="job_inference_security_review")


# ------------------------------------------------------------------------------------------ retrieval turns


def test_the_application_answers_source_and_declaration_requests_in_process(reader, guidance) -> None:
    script = Script(
        retrieve({"tool": "find_declaration", "parameters": {"name": "Header"}},
                 {"tool": "read_source", "parameters": {"path": "src/packet.cpp", "start_line": 7, "end_line": 9}}),
        relay.answer())
    outcome = run(script, reader, guidance)
    assert outcome.status == "answered"
    second, _ = script.requests[1]
    worker, application = second.transcript
    assert worker["from"] == "worker" and worker["content"]["action"] == "retrieve"
    declaration, source = application["responses"]
    assert declaration["status"] == "ok" and any("char name[16];" in line for row in declaration["rows"]
                                                  for line in row["text"])
    assert source["lines"] == "7-9" and source["text"][0].startswith("7| int parse_header(")
    assert application["remaining_queries"] == SETTINGS.writer.max_queries - 2
    attempt = outcome.attempts[0]
    assert attempt.queries == 2 and [t["action"] for t in attempt.turns] == ["retrieve", "final"]


@pytest.mark.parametrize("request_", [
    {"tool": "shell", "parameters": {"command": "id"}},
    {"tool": "read_source", "parameters": {"path": "../../etc/passwd", "start_line": 1, "end_line": 5}},
    {"tool": "read_source", "parameters": {"path": "/etc/passwd", "start_line": 1, "end_line": 5}},
    {"tool": "read_source", "parameters": {"path": "src/missing.cpp", "start_line": 1, "end_line": 5}},
    {"tool": "read_source", "parameters": {"path": "src/packet.cpp", "start_line": 1, "end_line": 5000}},
    {"tool": "read_source", "parameters": {"path": "src/packet.cpp"}},
    {"tool": "find_declaration", "parameters": {"name": ""}},
    {"tool": "find_declaration"},
    "not an object",
])
def test_a_denied_request_is_feedback_with_the_corrected_shape_not_a_failure(reader, guidance, request_) -> None:
    script = Script(retrieve(request_), relay.answer())
    outcome = run(script, reader, guidance)
    assert outcome.status == "answered"
    response = script.requests[1][0].transcript[1]["responses"][0]
    assert response["status"] == "denied" and response["code"] and response["corrected"]["tool"] in writer.TOOLS
    assert outcome.attempts[0].denials == 1


def test_the_second_identical_denial_ends_the_attempt(reader, guidance) -> None:
    bad = {"tool": "shell", "parameters": {"command": "id"}}
    script = Script(retrieve(bad), retrieve(bad), relay.answer())
    outcome = run(script, reader, guidance, with_models(max_attempts=1))
    assert outcome.status == "failed" and "repeated_denial" in outcome.reason and len(script.requests) == 2


def test_the_query_and_turn_caps_force_a_final_answer(reader, guidance) -> None:
    ask = retrieve({"tool": "find_declaration", "parameters": {"name": "Header"}})
    script = Script(ask, ask, ask)
    outcome = run(script, reader, guidance, with_models(max_turns=2, max_attempts=1))
    assert outcome.status == "failed" and "cap_reached_without_final" in outcome.reason
    assert script.requests[-1][0].transcript[-1]["final_required"] is True or len(script.requests) == 2
    spent = Script(retrieve(*[{"tool": "find_declaration", "parameters": {"name": "Header"}}] * 3), relay.answer())
    outcome = run(spent, reader, guidance, with_models(max_queries=2))
    responses = spent.requests[1][0].transcript[1]["responses"]
    assert [item["status"] for item in responses] == ["ok", "ok", "denied"] and responses[2]["code"] == "query_cap_exceeded"
    assert outcome.status == "answered"


def test_the_workspace_reader_is_path_scoped_and_hash_checked(tmp_path) -> None:
    workspace, manifest = poc_support.relay_workspace(tmp_path / "w")
    scoped = writer.WorkspaceReader(workspace, manifest, ["include"], lambda name: [])
    assert scoped.read_source("include/relay/relay.hpp", 9, 10)["text"][0] == "9| struct Header {"
    assert scoped.read_source("src/packet.cpp", 1, 3) is None                    # outside the allowed directories
    assert scoped.read_source("include/relay/missing.hpp", 1, 3) is None        # not in the manifest
    (workspace / "include" / "relay" / "relay.hpp").write_text("changed\n", encoding="utf-8")
    with pytest.raises(IntegrityError, match="changed after acceptance"):
        scoped.read_source("include/relay/relay.hpp", 1, 1)


# ------------------------------------------------------------------------------------------------ outcomes


def test_a_schema_invalid_final_is_repaired_once_and_the_errors_are_sent(reader, guidance) -> None:
    broken = deepcopy(relay.answer())
    del broken["result"]["negative_control"]
    script = Script(broken, relay.answer())
    outcome = run(script, reader, guidance)
    assert outcome.status == "answered" and [a.status for a in outcome.attempts] == ["invalid", "answered"]
    repair = script.requests[1][0].repair_errors
    assert repair and any("negative_control" in item for item in repair)
    assert outcome.attempts[0].reason == "final_result_rejected"


def test_the_name_main_is_not_a_schema_error_so_the_writer_cannot_repair_its_way_past_the_validators(reader, guidance) -> None:
    script = Script(relay.answer(test_name="main"))
    outcome = run(script, reader, guidance)
    assert outcome.status == "answered" and outcome.result["test_function"]["name"] == "main"
    assert len(script.requests) == 1


def test_a_decline_is_a_terminal_outcome_with_its_status(reader, guidance) -> None:
    script = Script({"action": "final", "result": {"decline": {"status": "unsafe_to_attempt", "why": "needs a socket"}}})
    outcome = run(script, reader, guidance)
    assert outcome.status == "declined" and outcome.result["decline"]["status"] == "unsafe_to_attempt"
    refused = Script({"action": "final", "result": {"decline": {"status": "policy_denied", "why": "x"}}},
                     {"action": "final", "result": {"decline": {"status": "not_applicable", "why": "x"}}})
    outcome = run(refused, reader, guidance)
    assert outcome.status == "declined" and len(refused.requests) == 2        # the writer may not pick a status


@pytest.mark.parametrize(("failure", "retried", "reason"), [
    (ModelOutputError("no json"), True, "model_output_unparseable"),
    (TimeoutError("slow"), True, "provider_timeout"),
    (subprocess.TimeoutExpired("claude", 5), True, "provider_timeout"),
    (ProviderError("boom", retryable=True), True, "provider_error:ProviderError"),
])
def test_provider_failures_are_named_and_retried_per_policy(reader, guidance, failure, retried, reason) -> None:
    script = Script(failure, failure)
    outcome = run(script, reader, guidance)
    assert outcome.status == "failed" and reason in outcome.reason and len(script.requests) == 2
    once = Script(failure, relay.answer())
    outcome = run(once, reader, guidance, with_models(max_attempts=1))
    assert outcome.status == "failed" and len(once.requests) == 1
    table = deepcopy(poc_support.settings_table())
    for key in ("retry_on_timeout", "retry_on_provider_error", "retry_on_invalid_output"):
        table["retry"][key] = False
    never = Script(failure, relay.answer())
    outcome = run(never, reader, guidance, PocGenerationSettings.from_mapping(table))
    assert outcome.status == "failed" and len(never.requests) == 1
    assert retried


def test_malformed_turns_are_invalid_and_repairable(reader, guidance) -> None:
    for turn in ({"action": "final"}, {"action": "retrieve", "requests": []}, {"action": "think"},
                 {"schema": "other/1", "action": "final", "result": {}}, ["not", "a", "turn"]):
        script = Script(turn, relay.answer())
        outcome = run(script, reader, guidance)
        assert outcome.status == "answered"
        assert outcome.attempts[0].reason == (
            "model_output_unparseable" if isinstance(turn, list) else "malformed_turn"), turn
        assert script.requests[1][0].repair_errors


def test_the_receipt_holds_hashes_and_counts_never_prompts_or_source(reader, guidance) -> None:
    outcome = run(Script(relay.answer()), reader, guidance)
    receipt = outcome.receipt(CLAIM, "a" * 64, guidance.sha256, SETTINGS.writer)
    assert receipt["schema"] == writer.RECEIPT_SCHEMA and receipt["guidance_bundle_sha256"] == guidance.sha256
    assert receipt["model"]["model"] == "claude-haiku-5-5" and receipt["result_sha256"]
    (attempt,) = receipt["attempts"]
    assert attempt["status"] == "answered" and attempt["input_tokens"] == 100 and attempt["output_tokens"] == 20
    text = json.dumps(receipt)
    assert "memset" not in text and "parse_header" not in text and "Proof-of-concept" not in text
    assert all(len(turn["request_sha256"]) == 64 and len(turn["response_sha256"]) == 64 for turn in attempt["turns"])


# ------------------------------------------------------------------------------ pre-build bounds & repair


def with_bounds(**changes) -> PocGenerationSettings:
    table = deepcopy(poc_support.settings_table())
    table["bounds"].update(changes)
    return PocGenerationSettings.from_mapping(table)


def test_task_input_discloses_poc_bounds_on_turn_one(reader, guidance) -> None:
    script = Script(relay.answer())
    outcome = run(script, reader, guidance)
    assert outcome.status == "answered"
    (request, _timeout), = script.requests
    bounds = request.task_input["bounds"]
    assert bounds["max_text_chars"] == SETTINGS.bounds.max_text_chars
    assert bounds["max_list_items"] == SETTINGS.bounds.max_list_items
    assert bounds["max_includes"] == SETTINGS.bounds.max_includes
    assert bounds["max_functions"] == SETTINGS.bounds.max_functions == 4
    assert bounds["max_function_lines"] == SETTINGS.bounds.max_function_lines
    assert bounds["max_file_bytes"] == SETTINGS.bounds.max_file_bytes
    assert bounds["max_harness_bytes"] == SETTINGS.bounds.max_harness_bytes
    assert bounds["max_string_literal_bytes"] == SETTINGS.bounds.max_string_literal_bytes
    assert bounds["max_loop_iterations"] == SETTINGS.bounds.max_loop_iterations
    assert bounds["max_array_elements"] == SETTINGS.bounds.max_array_elements
    assert bounds["prose_fields"] == [
        "setup[*]",
        "expected_observation",
        "notes",
        "breakpoints[*] (function + ' ' + why)",
    ]
    assert f"{SETTINGS.bounds.max_text_chars} characters" in request.task_input["fixture_contract"]
    cap = request.task_input["capability_limits"]
    assert cap["min_requests_per_turn"] == SETTINGS.bounds.min_requests_per_turn
    assert cap["max_requests_per_turn"] == SETTINGS.bounds.max_requests_per_turn
    assert cap["max_window_lines"] == SETTINGS.bounds.max_window_lines
    assert cap["max_declaration_rows"] == SETTINGS.bounds.max_declaration_rows
    assert cap["max_declaration_name_chars"] == SETTINGS.bounds.max_declaration_name_chars
    assert cap["max_harness_bytes"] == SETTINGS.bounds.max_harness_bytes
    assert cap["max_text_chars"] == SETTINGS.bounds.max_text_chars
    assert cap["max_list_items"] == SETTINGS.bounds.max_list_items
    assert cap["max_includes"] == SETTINGS.bounds.max_includes
    assert cap["max_functions"] == SETTINGS.bounds.max_functions
    assert cap["max_function_lines"] == SETTINGS.bounds.max_function_lines
    assert cap["max_file_bytes"] == SETTINGS.bounds.max_file_bytes


@pytest.mark.parametrize(
    ("mutate_field", "expected_label", "expected_len"),
    [
        ("expected_observation", "expected_observation", 642),
        ("notes", "notes", 615),
        ("setup", "setup[1]", 608),
        ("breakpoints", "breakpoints[0]", len(f"{relay.SINK} " + ("w" * 610))),
    ],
)
def test_overlong_prose_on_attempt_one_triggers_attempt_two_repair_with_field_specific_feedback(
    reader, guidance, mutate_field: str, expected_label: str, expected_len: int
) -> None:
    prose_settings = with_bounds(max_text_chars=600)
    overlong = deepcopy(relay.answer())
    if mutate_field == "expected_observation":
        overlong["result"]["expected_observation"] = "x" * expected_len
    elif mutate_field == "notes":
        overlong["result"]["notes"] = "n" * expected_len
    elif mutate_field == "setup":
        overlong["result"]["setup"] = ["short step", "s" * expected_len]
    elif mutate_field == "breakpoints":
        overlong["result"]["breakpoints"] = [{"function": relay.SINK, "line": 9, "why": "w" * 610}]

    # Mirror run 2026-12-01-0001: attempt 1 retrieves once then emits a final answer whose prose > max_text_chars.
    script = Script(
        retrieve({"tool": "find_declaration", "parameters": {"name": "Header"}}),
        overlong,
        relay.answer(),
    )
    outcome = run(script, reader, guidance, prose_settings)
    assert outcome.status == "answered"
    assert [attempt.status for attempt in outcome.attempts] == ["invalid", "answered"]
    assert outcome.attempts[0].reason == "final_result_rejected"
    repair = outcome.attempts[0].repair_errors
    assert any(
        expected_label in item and str(expected_len) in item and "bounds.max_text_chars is 600" in item
        for item in repair
    ), repair
    attempt_two_turn_one, _ = script.requests[2]
    assert attempt_two_turn_one.repair_errors == repair


def test_list_include_line_and_assembled_file_bounds_repair_cleanly_before_validate_policy(
    reader, guidance
) -> None:
    # 1. max_list_items on setup/breakpoints
    list_settings = with_bounds(max_list_items=8)
    too_many_steps = deepcopy(relay.answer())
    too_many_steps["result"]["setup"] = [f"step {idx}" for idx in range(9)]
    script = Script(too_many_steps, relay.answer())
    outcome = run(script, reader, guidance, list_settings)
    assert outcome.status == "answered" and outcome.attempts[0].reason == "final_result_rejected"
    assert any("setup has 9 items; bounds.max_list_items is 8" in item for item in outcome.attempts[0].repair_errors)

    # 2. Malformed/duplicate/excess includes are rejected in writer, while valid project header spellings pass
    bad_includes = relay.answer(includes=("cstring", "cstring", "../escape.hpp", "notes.txt"))
    with_workspace_hdr = relay.answer(includes=("cstring", "include/relay/relay.hpp"))
    script = Script(bad_includes, with_workspace_hdr)
    outcome = writer.run_writer(
        BRIEF, guidance=guidance, settings=None, infer=script, reader=reader, schemas=SCHEMAS, claim_id=CLAIM
    )
    assert outcome.status == "answered" and [a.status for a in outcome.attempts] == ["invalid", "answered"]
    joined = " | ".join(outcome.attempts[0].repair_errors)
    assert "listed twice" in joined and "plain relative header name" in joined and "project header name" in joined

    # 3. max_function_lines and assembled max_file_bytes
    padded_body = "void poc_parse_header_overlong_name() {\n" + ("    int x = 0; (void)x;\n" * 12) + "}"
    line_bound = with_bounds(max_function_lines=10)
    script = Script(relay.answer(test=padded_body), relay.answer())
    outcome = run(script, reader, guidance, line_bound)
    assert outcome.status == "answered" and outcome.attempts[0].reason == "final_result_rejected"
    assert any("bounds.max_function_lines is 10" in item for item in outcome.attempts[0].repair_errors)

    byte_bound = with_bounds(max_file_bytes=520)
    compact_test = "void poc_parse_header_overlong_name() {}"
    compact_ctrl = "void poc_parse_header_name_fits() {}"
    script = Script(relay.answer(), relay.answer(test=compact_test, control=compact_ctrl, includes=("cstring",)))
    outcome = run(script, reader, guidance, byte_bound)
    assert outcome.status == "answered" and outcome.attempts[0].reason == "final_result_rejected"
    assert any("bounds.max_file_bytes is 520" in item for item in outcome.attempts[0].repair_errors)


def test_max_functions_bound_rejects_excess_functions_in_prebuild_and_check_answer(
    reader, guidance, tmp_path
) -> None:
    from appsec_review.jobs.job_poc_generation.source import (
        WriterAnswer,
        check_answer,
        prebuild_answer_errors,
    )

    one_fn = with_bounds(max_functions=1)
    assert one_fn.bounds.max_functions == 1
    assert one_fn.policy_identity()["bounds"]["max_functions"] == 1
    assert with_bounds(max_functions=16, max_text_chars=16384, max_list_items=128).bounds.max_functions == 16
    legacy_table = deepcopy(poc_support.settings_table())
    legacy_table["bounds"].pop("max_functions", None)
    assert PocGenerationSettings.from_mapping(legacy_table).bounds.max_functions == 4
    for invalid_count in (0, 17):
        with pytest.raises(ValueError, match=r"bounds\.max_functions"):
            with_bounds(max_functions=invalid_count)
    errors = prebuild_answer_errors(relay.answer()["result"], one_fn)
    assert any("answer defines 2 functions; bounds.max_functions is 1" in err for err in errors), errors

    workspace, manifest = poc_support.relay_workspace(tmp_path / "w")
    headers = Headers(poc_support.relay_unit(workspace, manifest))
    violations = check_answer(WriterAnswer.from_result(relay.answer()["result"]), one_fn, headers)
    assert any(v.rule == "size" and "bounds.max_functions is 1" in v.message for v in violations), violations

    decline_turn = {"action": "final", "result": {"decline": {"status": "not_applicable", "why": "single-fn cap"}}}
    script = Script(relay.answer(), decline_turn)
    outcome = run(script, reader, guidance, one_fn)
    assert [a.status for a in outcome.attempts] == ["invalid", "declined"]
    assert outcome.attempts[0].reason == "final_result_rejected"
    assert any("bounds.max_functions is 1" in err for err in outcome.attempts[0].repair_errors)


def test_check_answer_and_file_violations_stay_intact_as_validate_policy_defense_in_depth(tmp_path) -> None:
    from appsec_review.jobs.job_poc_generation.source import WriterAnswer, assemble, check_answer, file_violations

    workspace, manifest = poc_support.relay_workspace(tmp_path / "w")
    headers = Headers(poc_support.relay_unit(workspace, manifest))
    overlong = deepcopy(relay.answer()["result"])
    overlong_len = SETTINGS.bounds.max_text_chars + 1
    overlong["expected_observation"] = "z" * overlong_len
    parsed = WriterAnswer.from_result(overlong)
    violations = check_answer(parsed, SETTINGS, headers)
    assert [v.rule for v in violations] == ["size"]
    assert f"expected_observation has {overlong_len} characters" in violations[0].message

    tiny_file_settings = with_bounds(max_file_bytes=400)
    assembled = assemble(WriterAnswer.from_result(relay.answer()["result"]), tiny_file_settings,
                         claim_id=CLAIM, package_id="finding_lead-" + "1" * 64)
    assert [v.rule for v in file_violations(assembled, tiny_file_settings)] == ["size"]


def test_job_write_to_validate_repairs_overlong_prose_instead_of_policy_denying(tmp_path) -> None:
    from dataclasses import replace
    from types import SimpleNamespace
    from unittest.mock import patch

    from appsec_review.jobs.job_poc_generation import job as poc_job
    from appsec_review.jobs.job_poc_generation.buildctx import AcceptedBuilds
    from appsec_review.jobs.job_poc_generation.statuses import COMPILE_VERIFIED, POLICY_DENIED
    from tests.unit.job_poc_generation.test_job_units import (
        _candidate_dict,
        _compiling_config,
        _fast_workspace,
        _job_context,
        _verified_inputs,
        _view_with_resolved_labels,
    )

    workspace, manifest = _fast_workspace(tmp_path / "ws")
    unit = poc_support.relay_unit(workspace, manifest)
    fake_exec = poc_support.FakeExecutor(ast=poc_support.ast_document("good"))
    cfg = _compiling_config()
    schema_doc = json.loads(
        (ROOT / "docs" / "schemas" / "poc-generation" / "writer-answer.schema.json").read_text(encoding="utf-8")
    )
    schema_obs_max = int(schema_doc["$defs"]["functions"]["properties"]["expected_observation"]["maxLength"])
    active_max_text = int(cfg.settings["bounds"]["max_text_chars"])
    if active_max_text + 50 > schema_obs_max:
        active_max_text = schema_obs_max - 100
        patched_settings = deepcopy(dict(cfg.settings))
        patched_settings["bounds"]["max_text_chars"] = active_max_text
        cfg = replace(cfg, settings=patched_settings)
    ctx = _job_context(tmp_path / "job_run", config=cfg, upstream={})
    candidate = _candidate_dict(1)
    pkg = {
        "package_id": candidate["package_id"],
        "neighborhood": {"function": {"name": relay.SINK, "path": "src/packet.cpp", "start_line": 8, "end_line": 20}},
    }
    verified = _verified_inputs(ctx.run_root, [candidate], {1: pkg})
    fake_builds = AcceptedBuilds(
        unit.workspace.parent,
        loader=lambda _r: {"receipts": [], "language_build_handoff_sha256": "b" * 64},
    )
    fake_builds.locate = lambda _p: SimpleNamespace(unit=unit, reason="", code="found")  # type: ignore[method-assign]

    overlong_len = active_max_text + 50
    good_attempt_two = deepcopy(relay.answer())
    good_attempt_two["result"]["claim"] = candidate["claim_id"]
    overlong_attempt_one = deepcopy(good_attempt_two)
    overlong_attempt_one["result"]["expected_observation"] = "e" * overlong_len
    script = Script(
        retrieve({"tool": "find_declaration", "parameters": {"name": "Header"}}),
        overlong_attempt_one,
        good_attempt_two,
    )

    built_job = poc_job.build_job(
        infer=script,
        executor_factory=lambda _u, _p: fake_exec,
        builds_factory=lambda _r: fake_builds,
        core_factory=lambda _r, _m: SimpleNamespace(),
        view_factory=lambda *_a, **_kw: _view_with_resolved_labels(),
        repository_root=ROOT,
    )
    accepted_ptr = SimpleNamespace(path="data/jobs/rev/latest.json", sha256="a" * 64)
    with (
        patch("appsec_review.jobs.job_poc_generation.inputs.verify_inputs", return_value=verified),
        patch("appsec_review.jobs.job_poc_generation.job.accepted_handoff", return_value=accepted_ptr),
    ):
        result = built_job.handler(ctx)

    assert result["status"] != "FAILED", result.get("failed_units")
    pub = result["outputs"]["publish.publish_handoff"]
    assert pub["terminal_status"] == "SUCCEEDED"
    assert pub["counts"]["by_status"][COMPILE_VERIFIED] == 1
    assert pub["counts"]["by_status"][POLICY_DENIED] == 0
    write_doc = poc_job.read_bound_json(ctx.run_root, result["outputs"]["write.poc_writer"]["artifact"])
    receipt_ref = write_doc["entries"][candidate["claim_id"]]["receipt"]
    receipt = poc_job.read_bound_json(ctx.run_root, receipt_ref)
    assert [a["status"] for a in receipt["attempts"]] == ["invalid", "answered"]
    assert receipt["attempts"][0]["reason"] == "final_result_rejected"
    assert any(
        f"expected_observation is {overlong_len} characters; bounds.max_text_chars is {active_max_text}" in err
        for err in receipt["attempts"][0]["repair_errors"]
    )
