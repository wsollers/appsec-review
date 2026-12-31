"""Focused <10s unit regressions for Chunk 2 response remediation across OWASP, PoC writer, and Remediation."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config.owasp import AssessmentMode, OwaspSettings, ReviewFlow
from appsec_review.config.remediation import RemediationBounds, RemediationModel, RemediationValidationSettings
from appsec_review.inference import (
    REMEDIATION_EXHAUSTED_EVENT,
    REMEDIATION_STARTED_EVENT,
    REMEDIATION_SUCCEEDED_EVENT,
    ModelOutputError,
    ModelResult,
    ReviewModelRequest,
)
from appsec_review.inference.request import review_prompt
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.jobs.job_poc_generation import writer as poc_writer
from appsec_review.jobs.job_poc_generation.brief import Brief as PocBrief
from appsec_review.jobs.job_poc_generation.settings import PocGenerationSettings
from appsec_review.jobs.job_remediation_planning.contracts import PlanAnswer, canonicalize_writer_answer_patch
from appsec_review.jobs.job_remediation_planning.model import run_model as run_remediation_model
from appsec_review.jobs.job_remediation_validation.job import semantic_answer
from appsec_review.observability.events import PipelineLog
from appsec_review.owasp_workbench import assessment as owasp_assessment
from appsec_review.owasp_workbench import evidence as owasp_evidence
from appsec_review.owasp_workbench.obligations import PROCEDURES
from appsec_review.retrieval import EntityKind, LogicalIdentity
from appsec_review.review.scope import Component, SourceFile
from appsec_review.runtime import JobContext, UnitContext
from appsec_review.config.loader import JobConfig, StepConfig, TaskConfig
from appsec_review.observability import EventLog
from tests import poc_support, remediation_support
from tests.fixtures.poc_generation import relay
from tests.unit.job_owasp_control_assessment.test_subject_acceptance import SQL, package_for, proposal_for

REPO_ROOT = Path(__file__).resolve().parents[3]
POC_SCHEMAS = SchemaSet(REPO_ROOT / "docs" / "schemas" / "poc-generation")
CLAIM_ID = "claim-" + ("9" * 64)


def _make_mini_poc_workspace(root: Path) -> tuple[Path, dict[str, str]]:
    ws = root / "ws"
    hdr = ws / "include" / "relay" / "relay.hpp"
    src = ws / "src" / "packet.cpp"
    hdr.parent.mkdir(parents=True, exist_ok=True)
    src.parent.mkdir(parents=True, exist_ok=True)
    hdr_bytes = (
        b"#pragma once\n#include <cstddef>\n#include <cstdint>\n"
        b"namespace relay {\nstruct Header { std::uint16_t kind; std::uint16_t length; char name[16]; };\n"
        b"int parse_header(const std::uint8_t *buf, std::size_t n, Header &out);\n}\n"
    )
    src_bytes = (
        b'#include "relay/relay.hpp"\n#include <cstring>\n'
        b"namespace relay {\nint parse_header(const std::uint8_t *buf, std::size_t n, Header &out) {\n"
        b"  if (n < 4) return -1;\n  std::memcpy(&out, buf, 4);\n"
        b"  if (n < 4u + out.length) return -1;\n"
        b"  std::memcpy(out.name, buf + 4, out.length);\n  return 0;\n}\n}\n"
    )
    hdr.write_bytes(hdr_bytes)
    src.write_bytes(src_bytes)
    manifest = {
        "include/relay/relay.hpp": hashlib.sha256(hdr_bytes).hexdigest(),
        "src/packet.cpp": hashlib.sha256(src_bytes).hexdigest(),
    }
    return ws, manifest


def _make_owasp_boundary(monkeypatch: pytest.MonkeyPatch, run_root: Path) -> tuple[Any, dict[str, Any], dict[str, Any]]:
    snapshot, run_id = "target-sha256:" + ("1" * 64), run_root.name
    raw = SQL.encode("utf-8")
    sha = hashlib.sha256(raw).hexdigest()
    identity = LogicalIdentity.derive(EntityKind.SOURCE_FILE, snapshot, {"path": "app.py", "sha": sha}).value
    location = {
        "path": "app.py",
        "file_sha256": sha,
        "start_byte": 0,
        "end_byte": len(raw),
        "start_line": 1,
        "end_line": len(raw.splitlines()),
        "producer_location": {},
    }
    file_row = {
        "identity": identity,
        "kind": "source_file",
        "index": "source",
        "shard_id": "default",
        "payload": {"language": "Python"},
        "location": location,
    }
    comp_row = {
        "identity": "component",
        "kind": "component",
        "index": "components",
        "shard_id": "default",
        "payload": {"root": ".", "component_id": "api"},
        "location": None,
    }
    entities = {identity: file_row, "component": comp_row}
    rows = [file_row, comp_row]
    shards = tuple(
        {"name": name, "shard_id": "default", "sha256": "2" * 64, "producer": {"job": "job_target_catalog"}}
        for name in ("source", "analysis", "components")
    )

    def indexed(req_shards: Any, *, kinds: tuple[str, ...] = (), limit: int = 1000) -> Any:
        allowed = {(item["name"], str(item.get("shard_id", "default"))) for item in req_shards}
        selected = [
            row
            for row in rows
            if (row["index"], str(row.get("shard_id", "default"))) in allowed and (not kinds or row["kind"] in kinds)
        ]
        selected.sort(key=lambda r: (r["index"], str(r.get("shard_id", "default")), r["identity"]))
        return iter(selected[:limit])

    scope = SimpleNamespace(
        run_id=run_id,
        run_root=run_root,
        manifest_sha256="3" * 64,
        target_snapshot=snapshot,
        components=(Component("api", ".", "component"),),
        build_units=(),
        shards=shards,
        source_files=(SourceFile("app.py", identity, "Python"),),
        store=SimpleNamespace(entities=indexed),
        verify=lambda: None,
        manifest_path=run_root / "manifest.json",
    )
    core = SimpleNamespace(
        run_id=run_id,
        run_root=run_root,
        target_root=run_root / "target",
        manifest_sha256=scope.manifest_sha256,
        manifest={"target_snapshot": snapshot},
    )
    resolver = owasp_evidence.EvidenceResolver(core, scope)
    monkeypatch.setattr(resolver, "_entity", lambda eid: deepcopy(entities[eid]))
    monkeypatch.setattr(owasp_evidence, "read_source_bytes", lambda *_a, **_k: raw)
    ev = resolver.materialize(identity, component_id="api")
    base_pkg = package_for(ev, PROCEDURES[0])
    pkg = {
        **base_pkg,
        "row_id": "row-owasp-1",
        "package_id": "row-owasp-1",
        "evidence_references": [ev],
        "expansion_identities": [ev["reference"]["source_identity"]],
    }
    return resolver, pkg, ev


def _owasp_unknown_turn(request: ReviewModelRequest) -> dict[str, Any]:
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
                        "rationale": "Bounded static evidence is insufficient.",
                        "supporting": [],
                        "contradictory": [],
                        "assumptions": [],
                        "evidence_requests": ["Provide deployment configuration."],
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


def _remediation_events(run_root: Path) -> list[dict[str, Any]]:
    records, _ = PipelineLog(run_root).read()
    return [
        rec
        for rec in records
        if rec.get("event_type")
        in {REMEDIATION_STARTED_EVENT, REMEDIATION_SUCCEEDED_EVENT, REMEDIATION_EXHAUSTED_EVENT}
    ]


# ---------------------------------------------------------------------------
# 1. PoC Writer: 2026-12-18-0001 C++ JSONDecodeError + final_result_rejected
# ---------------------------------------------------------------------------


def test_poc_writer_replays_2026_12_18_cpp_json_decode_and_final_rejected_recovering_on_attempt_3(
    tmp_path: Path,
) -> None:
    run_root = tmp_path / "run-poc-2026-12-18"
    run_root.mkdir()
    ws, manifest = _make_mini_poc_workspace(tmp_path)
    read_calls: list[tuple[str, int, int]] = []

    class CountingReader(poc_writer.WorkspaceReader):
        def read_source(self, path: str, start_line: int, end_line: int) -> dict[str, Any] | None:
            read_calls.append((path, start_line, end_line))
            return super().read_source(path, start_line, end_line)

    reader = CountingReader(ws, manifest, ("include", "src"), lambda _: [])
    table = deepcopy(poc_support.settings_table())
    table["bounds"]["max_text_chars"] = 500
    settings = PocGenerationSettings.from_mapping(table)
    guidance = poc_writer.Guidance("pinned poc writer guidance", "a" * 64)
    brief = PocBrief(
        {
            "schema": "appsec-review/poc-writer-brief/1",
            "build_facts": {"language": "cxx"},
            "sink": {"name": relay.SINK},
        },
        {},
        (relay.SINK,),
        (),
    )

    # Real 2026-12-18-0001 failure shape: unescaped quotes and literal newlines inside C++ source in JSON
    broken_cpp_json = (
        '{\n'
        '  "schema": "appsec-review/worker-turn/1",\n'
        '  "action": "final",\n'
        '  "result": {\n'
        '    "functions": [{"name": "poc_trigger", "source": "void poc_trigger() {\n'
        '      const char *hdr = "unterminated_quote";\n'
        '      relay::parse_header(nullptr, 0, out);\n'
        '    }"}]\n'
        '  }\n'
        '}'
    )
    missing_control = deepcopy(relay.answer())
    del missing_control["result"]["negative_control"]

    missing_target_sym = deepcopy(relay.answer())
    missing_target_sym["result"]["expected_observation"] = "x" * 540

    seen_requests: list[ReviewModelRequest] = []

    def scripted_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        seen_requests.append(req)
        idx = len(seen_requests)
        if idx == 1:
            return ModelResult(
                {
                    "schema": poc_writer.TURN_SCHEMA,
                    "action": "retrieve",
                    "requests": [
                        {"tool": "read_source", "parameters": {"path": "src/packet.cpp", "start_line": 1, "end_line": 10}}
                    ],
                },
                input_tokens=80,
                output_tokens=20,
            )
        if idx == 2:
            raise ModelOutputError(
                "expected one JSON object for appsec-review/worker-turn/1",
                raw_response=broken_cpp_json,
                rejected_output=broken_cpp_json,
                failure_class="no_json_object",
            )
        if idx == 3:
            return ModelResult(
                missing_control,
                input_tokens=110,
                output_tokens=45,
                raw_response=json.dumps(missing_control),
            )
        if idx == 4:
            return ModelResult(
                missing_target_sym,
                input_tokens=115,
                output_tokens=50,
                raw_response=json.dumps(missing_target_sym),
            )
        return ModelResult(
            relay.answer(),
            input_tokens=120,
            output_tokens=55,
            raw_response=json.dumps(relay.answer()),
        )

    outcome = poc_writer.run_writer(
        brief,
        guidance=guidance,
        settings=settings,
        infer=scripted_infer,
        reader=reader,
        schemas=POC_SCHEMAS,
        claim_id=CLAIM_ID,
        run_root=run_root,
    )
    assert outcome.status == "answered"
    assert outcome.result is not None
    assert outcome.result["test_function"]["name"] == relay.TEST_NAME
    # 1 retrieve + 1 initial Turn-2 + 3 Turn-2 remediations = 5 calls; Turn-1 read_source ran once!
    assert len(seen_requests) == 5
    assert len(read_calls) == 1

    # Verify Turn-1 retrieval transcript is preserved across every Turn-2 remediation request
    for rem_idx, req in enumerate(seen_requests[2:], start=1):
        assert req.remediation_attempt == rem_idx
        assert len(req.transcript) == 2
        assert req.transcript[0]["from"] == "worker" and req.transcript[0]["content"]["action"] == "retrieve"
        assert req.transcript[1]["from"] == "application"
        assert "parse_header" in "\n".join(req.transcript[1]["responses"][0]["text"])

    # Inspect rendered repair envelope on remediation attempt 1 (after JSONDecodeError)
    prompt_rem1 = review_prompt(seen_requests[2], include_guidance=False)
    repair_1 = prompt_rem1["repair"]
    assert repair_1["state"] == "response_remediation"
    assert repair_1["attempt"] == 1
    assert repair_1["max_attempts"] == 3
    assert repair_1["fault_cause"] == "json_parse_error"
    assert "unterminated_quote" in repair_1["previous_response"]
    assert any("JSONDecodeError:" in item and "line " in item and "column " in item for item in repair_1["validation_errors"])
    contract = repair_1["expected_response_contract"]
    assert contract["final_result_schema"] == "appsec-review/poc-writer-answer/1"
    assert "result.decline.status" in contract["enumerated_fields"]
    assert set(contract["enumerated_fields"]["result.decline.status"]["meanings"]) == {
        "insufficient_evidence",
        "not_applicable",
        "unsafe_to_attempt",
    }
    assert contract["relational_invariants"]

    # Inspect rendered repair envelope on remediation attempt 2 (after final_result_rejected)
    prompt_rem2 = review_prompt(seen_requests[3], include_guidance=False)
    assert prompt_rem2["repair"]["attempt"] == 2
    assert any("negative_control" in err for err in prompt_rem2["repair"]["validation_errors"])
    assert "test_function" in prompt_rem2["repair"]["previous_response"]

    # Inspect rendered repair envelope on remediation attempt 3 (after bounds max_text_chars rejection)
    prompt_rem3 = review_prompt(seen_requests[4], include_guidance=False)
    assert prompt_rem3["repair"]["attempt"] == 3
    assert any("bounds.max_text_chars is 500" in err for err in prompt_rem3["repair"]["validation_errors"])

    # Verify PipelineLog events and receipt token accounting
    rem_events = _remediation_events(run_root)
    assert [e["event_type"] for e in rem_events] == [
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_SUCCEEDED_EVENT,
    ]
    assert [e["details"]["remediation_attempt"] for e in rem_events[:3]] == [1, 2, 3]
    assert rem_events[3]["details"]["remediation_attempt"] == 3

    receipt = outcome.receipt(CLAIM_ID, "b" * 64, guidance.sha256, settings.writer)
    assert [a["status"] for a in receipt["attempts"]] == ["invalid", "invalid", "invalid", "answered"]
    assert [a["input_tokens"] for a in receipt["attempts"]] == [80, 110, 115, 120]


def test_poc_writer_faults_after_3_exhausted_remediations_and_honors_custom_attempts(
    tmp_path: Path,
) -> None:
    ws, manifest = _make_mini_poc_workspace(tmp_path)
    reader = poc_writer.WorkspaceReader(ws, manifest, ("include", "src"), lambda _: [])
    table = deepcopy(poc_support.settings_table())
    table["models"]["default"]["provider"] = "claude-cli"
    table["models"]["default"]["model"] = "claude-haiku-5-5"
    settings = PocGenerationSettings.from_mapping(table)
    guidance = poc_writer.Guidance("pinned poc writer guidance", "a" * 64)
    brief = PocBrief({"schema": "appsec-review/poc-writer-brief/1", "sink": {"name": relay.SINK}}, {}, (relay.SINK,), ())

    exhaust_root = tmp_path / "run-poc-exhaust"
    exhaust_root.mkdir()
    calls: list[ReviewModelRequest] = []

    def always_unparseable_turn2(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        calls.append(req)
        if len(calls) == 1:
            return ModelResult(
                {
                    "schema": poc_writer.TURN_SCHEMA,
                    "action": "retrieve",
                    "requests": [
                        {"tool": "read_source", "parameters": {"path": "src/packet.cpp", "start_line": 1, "end_line": 5}}
                    ],
                },
                input_tokens=40,
                output_tokens=10,
            )
        raise ModelOutputError(
            "invalid json",
            raw_response='{"action": "final", "result": {"broken": "line\nraw"}}',
            rejected_output='{"action": "final", "result": {"broken": "line\nraw"}}',
            failure_class="no_json_object",
        )

    exhausted = poc_writer.run_writer(
        brief,
        guidance=guidance,
        settings=settings,
        infer=always_unparseable_turn2,
        reader=reader,
        schemas=POC_SCHEMAS,
        claim_id=CLAIM_ID,
        run_root=exhaust_root,
    )
    assert exhausted.status == "failed"
    assert "model_output_unparseable" in exhausted.reason
    # 1 retrieve + 1 initial Turn-2 + 3 remediations = 5 calls (no redundant outer restart)
    assert len(calls) == 5
    rem_events = _remediation_events(exhaust_root)
    assert [e["event_type"] for e in rem_events] == [
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_EXHAUSTED_EVENT,
    ]
    assert rem_events[-1]["details"]["remediation_attempts_tried"] == 3

    # Custom response_remediation_attempts = 1 -> 1 initial + 1 remediation = 2 calls
    calls_custom: list[ReviewModelRequest] = []

    def fail_turn1(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        calls_custom.append(req)
        raise ModelOutputError("bad json", raw_response="{bad", rejected_output="{bad", failure_class="no_json_object")

    out_custom = poc_writer.run_writer(
        brief,
        guidance=guidance,
        settings=settings,
        infer=fail_turn1,
        reader=reader,
        schemas=POC_SCHEMAS,
        claim_id=CLAIM_ID,
        response_remediation_attempts=1,
        run_root=tmp_path / "run-poc-custom-1",
    )
    assert out_custom.status == "failed" and len(calls_custom) == 2


# ---------------------------------------------------------------------------
# 2. OWASP Workbench: control_assessor & independent_reviewer (direct & staged)
# ---------------------------------------------------------------------------


def test_owasp_direct_assessor_and_independent_reviewer_3_attempt_remediation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    run_root = tmp_path / "run-owasp-direct"
    run_root.mkdir()
    resolver, pkg, ev = _make_owasp_boundary(monkeypatch, run_root)
    settings = OwaspSettings(
        True,
        AssessmentMode.ASSESSMENT,
        "reviewer",
        60,
        120,
        8,
        10,
        4,
        8,
        review_flow=ReviewFlow.DIRECT,
    )
    # Note: retries=1 in profile, yet response remediation grants up to 3 schema remediation retries!
    profile = {
        "provider": "claude-cli",
        "model": "claude-haiku-5-5",
        "reasoning": "high",
        "retries": 1,
        "timeout_seconds": 30,
        "max_input_tokens": 50_000,
        "max_output_tokens": 8_000,
    }
    batch = {"batch_id": "b-owasp-rem", "fingerprint": "b-owasp-rem", "assignment": {"persona": "api_web"}}
    calls_by_role: dict[str, list[ReviewModelRequest]] = {"control_assessor": [], "independent_reviewer": []}

    def scripted_owasp_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        role_calls = calls_by_role[req.role]
        role_calls.append(req)
        step = len(role_calls)
        rid = pkg["row_id"]
        if step == 1:
            raise ModelOutputError(
                "unterminated JSON",
                raw_response='{"schema": "appsec-review/owasp-assessment-turn/1", "action": "final"',
                rejected_output='{"schema": "appsec-review/owasp-assessment-turn/1", "action": "final"',
                failure_class="truncated_output",
            )
        if step == 2:
            bad_enum = _owasp_unknown_turn(req)
            bad_enum["results"][0]["obligations"][0]["outcome"] = "pass"
            return ModelResult(bad_enum, input_tokens=30, output_tokens=20, raw_response=json.dumps(bad_enum))
        if step == 3:
            missing_obl = {"schema": owasp_assessment.TURN_SCHEMA, "action": "final", "results": [{"row_id": rid, "obligations": []}]}
            return ModelResult(missing_obl, input_tokens=30, output_tokens=15, raw_response=json.dumps(missing_obl))
        valid_row = proposal_for(pkg, ev["reference"], "not_satisfied")
        return ModelResult(
            {"schema": owasp_assessment.TURN_SCHEMA, "action": "final", "results": [{"row_id": rid, **valid_row}]},
            input_tokens=35,
            output_tokens=25,
        )

    batch_result = owasp_assessment.run_batch(
        repository_root=REPO_ROOT,
        run_root=run_root,
        batch=batch,
        packages=[pkg],
        settings=settings,
        worker_profile=profile,
        reviewer_profile={**profile, "model": "claude-sonnet-5-5"},  # a review by the same model is not independent
        resolver=resolver,
        infer=scripted_owasp_infer,
        independent=True,
    )
    assert batch_result["terminal_state"] == "succeeded"
    assert batch_result["results"][0]["status"] == "not_satisfied"
    assert batch_result["results"][0]["verification_status"] == "independently_assessed"

    for role in ("control_assessor", "independent_reviewer"):
        rcalls = calls_by_role[role]
        assert len(rcalls) == 4
        assert [r.remediation_attempt for r in rcalls] == [0, 1, 2, 3]
        p2 = review_prompt(rcalls[2], include_guidance=False)
        assert p2["repair"]["state"] == "response_remediation"
        assert p2["repair"]["attempt"] == 2
        assert '"pass"' in p2["repair"]["previous_response"]
        assert set(p2["repair"]["expected_response_contract"]["enumerated_fields"]["outcome"]["meanings"]) == {
            "satisfied",
            "not_satisfied",
            "not_applicable",
            "cannot_verify",
        }
        p3 = review_prompt(rcalls[3], include_guidance=False)
        assert p3["repair"]["attempt"] == 3
        assert any("omitted material obligations" in err for err in p3["repair"]["validation_errors"])

    rem_events = _remediation_events(run_root)
    succeeded_roles = [e["details"]["role"] for e in rem_events if e["event_type"] == REMEDIATION_SUCCEEDED_EVENT]
    assert succeeded_roles == ["control_assessor", "independent_reviewer"]


def test_owasp_staged_flow_3_attempt_remediation_and_exhaustion(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    run_root = tmp_path / "run-owasp-staged"
    run_root.mkdir()
    resolver, pkg, ev = _make_owasp_boundary(monkeypatch, run_root)
    staged_settings = OwaspSettings(
        True,
        AssessmentMode.ASSESSMENT,
        "reviewer",
        60,
        120,
        8,
        10,
        6,
        8,
        review_flow=ReviewFlow.STAGED,
    )
    profile = {
        "provider": "claude-cli",
        "model": "claude-haiku-5-5",
        "reasoning": "high",
        "retries": 1,
        "timeout_seconds": 30,
        "max_input_tokens": 50_000,
        "max_output_tokens": 8_000,
    }
    batch = {"batch_id": "b-staged-rem", "fingerprint": "b-staged-rem", "assignment": {"persona": "api_web"}}
    rid = pkg["row_id"]
    oid = next(item["obligation_id"] for item in pkg["proof_obligations"] if item["supported"])
    stage_counts: dict[str, int] = {}
    staged_reqs: list[ReviewModelRequest] = []

    def staged_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        staged_reqs.append(req)
        stage = str(req.task_input.get("review_stage"))
        stage_counts[stage] = stage_counts.get(stage, 0) + 1
        attempt_n = stage_counts[stage]
        shape = {"schema": req.schema, "action": stage}
        if stage == "consider":
            if attempt_n == 1:
                return ModelResult({**shape, "questions": {"wrong-row": "Wrong scope?"}})
            return ModelResult({**shape, "questions": {rid: "Does the SQL query bind parameters?"}})
        if stage == "elaborate":
            return ModelResult({**shape, "criteria": {rid: "Direct SQL query source."}, "requests": []})
        if stage == "assess":
            if attempt_n == 1:
                raise ModelOutputError("malformed stage json", raw_response="{bad", rejected_output="{bad")
            if attempt_n == 2:
                return ModelResult(
                    {**shape, "assessments": {rid: {oid: {"outcome": "compliant", "basis": "Bad enum.", "evidence_ids": [ev["evidence_id"]]}}}}
                )
            if attempt_n == 3:
                return ModelResult(
                    {**shape, "assessments": {rid: {oid: {"outcome": "not_satisfied", "basis": "Unseen id.", "evidence_ids": ["unseen-ev"]}}}}
                )
            return ModelResult(
                {**shape, "assessments": {rid: {oid: {"outcome": "not_satisfied", "basis": "String interpolation.", "evidence_ids": [ev["evidence_id"]]}}}}
            )
        assert stage == "conclude"
        row = proposal_for(pkg, ev["reference"], "not_satisfied")
        if attempt_n == 1:
            bad_row = deepcopy(row)
            bad_row["obligations"][0]["contradictory"] = []
            return ModelResult({"schema": owasp_assessment.TURN_SCHEMA, "action": "final", "results": [{"row_id": rid, **bad_row}]})
        return ModelResult({"schema": owasp_assessment.TURN_SCHEMA, "action": "final", "results": [{"row_id": rid, **row}]})

    inv_ok = owasp_assessment.investigate(
        repository_root=REPO_ROOT,
        run_root=run_root,
        batch=batch,
        packages=[pkg],
        role="control_assessor",
        profile=profile,
        settings=staged_settings,
        resolver=resolver,
        infer=staged_infer,
    )
    assert inv_ok["status"] == "succeeded"
    assert stage_counts == {"consider": 2, "elaborate": 1, "assess": 4, "conclude": 2}
    # Verify prior staged products remained intact across the 3 assess remediations
    assess_rem3_req = [r for r in staged_reqs if r.task_input.get("review_stage") == "assess"][-1]
    assert assess_rem3_req.remediation_attempt == 3
    assert [t.get("action") for t in assess_rem3_req.transcript if "action" in t] == [
        "consider",
        "elaborate",
        "gather_evidence",
    ]

    # Exhaustion check: 4 calls (1 initial + 3 remediations) on persistent malformed output
    ex_root = tmp_path / "run-owasp-exhaust"
    ex_root.mkdir()
    ex_resolver, ex_pkg, _ = _make_owasp_boundary(monkeypatch, ex_root)
    ex_calls: list[ReviewModelRequest] = []
    ex_out = owasp_assessment.investigate(
        repository_root=REPO_ROOT,
        run_root=ex_root,
        batch=batch,
        packages=[ex_pkg],
        role="independent_reviewer",
        profile=profile,
        settings=replace(staged_settings, review_flow=ReviewFlow.DIRECT),
        resolver=ex_resolver,
        infer=lambda req, **_kw: (ex_calls.append(req), (_ for _ in ()).throw(ModelOutputError("still broken")))[1],
    )
    assert ex_out["status"] == "invalid_or_provider_error"
    assert len(ex_calls) == 4
    ex_events = _remediation_events(ex_root)
    assert ex_events[-1]["event_type"] == REMEDIATION_EXHAUSTED_EVENT
    assert ex_events[-1]["details"]["remediation_attempts_tried"] == 3


# ---------------------------------------------------------------------------
# 3. Remediation Planning & Validation: run_model 3-attempt remediation
# ---------------------------------------------------------------------------


def _make_remediation_unit(run_root: Path, job_id: str, unit_id: str) -> UnitContext:
    step_id, task_id = unit_id.split(".")
    cfg = JobConfig(
        job_id,
        job_id.removeprefix("job_"),
        1,
        None,
        {},
        {step_id: StepConfig(step_id, 1, {}, {task_id: TaskConfig(task_id, 1, {})})},
    )
    attempt_dir = run_root / "jobs" / job_id / "default" / "attempt_0001"
    attempt_dir.mkdir(parents=True, exist_ok=True)
    job_ctx = JobContext(
        run_id=run_root.name,
        attempt_id="attempt_0001",
        trigger="test",
        repository_root=REPO_ROOT,
        run_root=run_root,
        attempt_root=attempt_dir,
        metadata_root=attempt_dir,
        orchestration={},
        config=cfg,
        events=EventLog(attempt_dir / "events.jsonl"),
        resolved_config_sha256="c" * 64,
    )
    return UnitContext(job_ctx, unit_id, step_id, task_id, attempt_dir, {})


def test_remediation_writer_and_reviewer_run_model_3_attempt_remediation_and_custom_bounds(
    tmp_path: Path,
) -> None:
    bounds = RemediationBounds()
    profile = RemediationModel.from_mapping(remediation_support.MODEL)
    src_text = "void p(char *s) {\n  char b[8];\n  strcpy(b, s);\n}\n"
    src_sha = hashlib.sha256(src_text.encode("utf-8")).hexdigest()
    source_files = {
        "native/src/parse.c": {
            "path": "native/src/parse.c",
            "sha256": src_sha,
            "text": src_text,
        }
    }

    # --- Part A: remediation_writer (Turn 1 retrieve -> Turn 2 3-attempt remediation on JSON/enum/patch mismatch) ---
    writer_root = tmp_path / "run-rem-writer"
    writer_root.mkdir()
    writer_unit = _make_remediation_unit(writer_root, "job_remediation_planning", "assess.propose")
    writer_task = {
        "kind": "remediation_proposal",
        "finding": {"claim_id": "claim-1", "finding_package_id": "finding-1", "sha256": "1" * 64},
        "accepted_evidence": [{"relation_id": "evrel-1", "entity_id": "entity-1"}],
        "source_files": list(source_files.values()),
    }

    def validate_writer(raw_val: Any) -> dict[str, Any]:
        canon = canonicalize_writer_answer_patch(raw_val, source_files, {"E1": "evrel-1"})
        return dict(PlanAnswer.from_mapping(canon, bounds, evidence_ids={"evrel-1"}).document)

    retrieved_windows: list[dict[str, Any]] = []
    writer_reqs: list[ReviewModelRequest] = []

    def scripted_writer_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        writer_reqs.append(req)
        n = len(writer_reqs)
        if n == 1:
            return ModelResult(
                {"schema": "appsec-review/worker-turn/1", "action": "retrieve", "request": {"path": "native/src/parse.c", "start_line": 1, "end_line": 4}},
                input_tokens=50,
                output_tokens=15,
            )
        if n == 2:
            raise ModelOutputError(
                "unparseable writer json",
                raw_response='{"action": "final", "result": {"status": "proposal_generated"',
                rejected_output='{"action": "final", "result": {"status": "proposal_generated"',
                failure_class="truncated_output",
            )
        if n == 3:
            bad_status = remediation_support.answer(["evrel-1"], None, status="fixed")
            return ModelResult({"action": "final", "result": bad_status}, input_tokens=60, output_tokens=30)
        if n == 4:
            # Patch mismatch: `old` substring does not exist in `native/src/parse.c` -> PatchError!
            mismatched_patch = {
                "schema": "appsec-review/remediation-exact-patch/1",
                "files": [
                    {
                        "path": "native/src/parse.c",
                        "edits": [{"old": "nonexistent_call(b, s);", "new": "if (strlen(s) < sizeof b) strcpy(b, s);"}],
                    }
                ],
            }
            return ModelResult(
                {"action": "final", "result": remediation_support.answer(["evrel-1"], mismatched_patch)},
                input_tokens=65,
                output_tokens=35,
            )
        good_patch = {
            "schema": "appsec-review/remediation-exact-patch/1",
            "files": [
                {
                    "path": "native/src/parse.c",
                    "edits": [{"old": "strcpy(b, s);", "new": "if (strlen(s) < sizeof b) strcpy(b, s);"}],
                }
            ],
        }
        return ModelResult(
            {"action": "final", "result": remediation_support.answer(["evrel-1"], good_patch)},
            input_tokens=70,
            output_tokens=40,
        )

    w_ans, w_rec = run_remediation_model(
        infer=scripted_writer_infer,
        profile=profile,
        role="remediation_writer",
        cell_id="remediation-writer:claim-1",
        guidance_text="writer rules",
        guidance_sha256="a" * 64,
        task=writer_task,
        retrieve=lambda r: (retrieved_windows.append(dict(r)), {"path": r["path"], "lines": src_text.splitlines()})[1],
        bounds=bounds,
        unit=writer_unit,
        validate=validate_writer,
    )
    assert w_ans is not None and w_rec["status"] == "answered"
    assert len(writer_reqs) == 5 and len(retrieved_windows) == 1
    assert [r.remediation_attempt for r in writer_reqs[1:]] == [0, 1, 2, 3]
    # Turn-1 retrieval transcript stayed intact across all 3 Turn-2 remediation calls
    for r in writer_reqs[2:]:
        assert len(r.transcript) == 2 and r.transcript[0]["speaker"] == "worker"
    patch_rem_prompt = review_prompt(writer_reqs[4], include_guidance=False)
    assert patch_rem_prompt["repair"]["attempt"] == 3
    assert "nonexistent_call" in patch_rem_prompt["repair"]["previous_response"]
    assert any("byte edits" in err for err in patch_rem_prompt["repair"]["validation_errors"])
    assert "result.status" in patch_rem_prompt["repair"]["expected_response_contract"]["enumerated_fields"]

    # --- Part B: remediation_reviewer (3-attempt remediation on ModelOutputError + "approved" enum + extra key) ---
    val_root = tmp_path / "run-rem-reviewer"
    val_root.mkdir()
    val_unit = _make_remediation_unit(val_root, "job_remediation_validation", "assess.validate")
    val_cfg = RemediationValidationSettings.from_mapping(remediation_support.validation_settings())
    reviewer_profile = replace(profile, max_queries=0, max_turns=2)
    reviewer_task = {
        "kind": "independent_semantic_assessment",
        "accepted_evidence": [{"relation_id": "evrel-1", "entity_id": "entity-1"}],
    }
    reviewer_reqs: list[ReviewModelRequest] = []

    def scripted_reviewer_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        reviewer_reqs.append(req)
        n = len(reviewer_reqs)
        if n == 1:
            raise ModelOutputError(
                "2026-12-18-0001 reviewer ModelOutputError",
                raw_response="Here is my review: the patch looks good.",
                rejected_output="Here is my review: the patch looks good.",
                failure_class="no_json_object",
            )
        if n == 2:
            # Bad decision enum ("approved" instead of "supported"|"contradicted"|"unresolved")
            return ModelResult(
                {
                    "action": "final",
                    "result": {
                        "decision": "approved",
                        "reason": "Bounds guard enforces invariant.",
                        "evidence_ids": ["evrel-1"],
                        "residual_concerns": [],
                    },
                },
                input_tokens=40,
                output_tokens=20,
            )
        if n == 3:
            return ModelResult(
                {
                    "action": "final",
                    "result": {
                        "decision": "supported",
                        "reason": "Bounds guard enforces invariant.",
                        "evidence_ids": ["unseen-evrel"],
                        "residual_concerns": [],
                    },
                },
                input_tokens=42,
                output_tokens=20,
            )
        return ModelResult(
            {
                "action": "final",
                "result": {
                    "decision": "supported",
                    "reason": "Bounds guard enforces corrected_invariant before strcpy.",
                    "evidence_ids": ["evrel-1"],
                    "residual_concerns": [],
                },
            },
            input_tokens=45,
            output_tokens=22,
        )

    r_ans, r_rec = run_remediation_model(
        infer=scripted_reviewer_infer,
        profile=reviewer_profile,
        role="remediation_reviewer",
        cell_id="remediation-reviewer:claim-1",
        guidance_text="reviewer rules",
        guidance_sha256="b" * 64,
        task=reviewer_task,
        bounds=val_cfg.bounds,
        unit=val_unit,
        validate=lambda v: semantic_answer(v, val_cfg, {"evrel-1"}),
    )
    assert r_ans is not None and r_ans["decision"] == "supported" and r_rec["status"] == "answered"
    assert len(reviewer_reqs) == 4
    p_enum = review_prompt(reviewer_reqs[2], include_guidance=False)
    assert p_enum["repair"]["attempt"] == 2
    assert '"approved"' in p_enum["repair"]["previous_response"]
    assert any("supported, contradicted or unresolved" in e for e in p_enum["repair"]["validation_errors"])
    dec_enum = p_enum["repair"]["expected_response_contract"]["enumerated_fields"]["result.decision"]
    assert set(dec_enum["meanings"]) == {"supported", "contradicted", "unresolved"}

    val_events = _remediation_events(val_root)
    assert [e["event_type"] for e in val_events] == [
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_SUCCEEDED_EVENT,
    ]

    # --- Part C: custom response_remediation_attempts=2 exhaustion + byte-bound immediate budget stop ---
    ex_root = tmp_path / "run-rem-exhaust-2"
    ex_root.mkdir()
    ex_unit = _make_remediation_unit(ex_root, "job_remediation_validation", "assess.validate")
    ex_calls: list[ReviewModelRequest] = []
    ex_ans, ex_rec = run_remediation_model(
        infer=lambda req, **_kw: (
            ex_calls.append(req),
            ModelResult({"action": "final", "result": {"decision": "approved", "reason": "r", "evidence_ids": ["evrel-1"], "residual_concerns": []}}),
        )[1],
        profile=reviewer_profile,
        role="remediation_reviewer",
        cell_id="remediation-reviewer:claim-2",
        guidance_text="reviewer rules",
        guidance_sha256="b" * 64,
        task=reviewer_task,
        bounds=val_cfg.bounds,
        unit=ex_unit,
        response_remediation_attempts=2,
        validate=lambda v: semantic_answer(v, val_cfg, {"evrel-1"}),
    )
    assert ex_ans is None and ex_rec["status"] == "failed"
    assert ex_rec["reason"].startswith("invalid_output:")
    assert len(ex_calls) == 3  # 1 initial + 2 remediations
    assert _remediation_events(ex_root)[-1]["details"]["remediation_attempts_tried"] == 2

    byte_calls: list[ReviewModelRequest] = []
    b_ans, b_rec = run_remediation_model(
        infer=lambda req, **_kw: (byte_calls.append(req), (_ for _ in ()).throw(ModelOutputError("model reply exceeded response byte bound")))[1],
        profile=reviewer_profile,
        role="remediation_reviewer",
        cell_id="remediation-reviewer:claim-3",
        guidance_text="reviewer rules",
        guidance_sha256="b" * 64,
        task=reviewer_task,
        bounds=val_cfg.bounds,
        unit=ex_unit,
        response_remediation_attempts=3,
        validate=lambda v: v,
    )
    assert b_ans is None and b_rec["reason"] == "output_budget_exceeded" and len(byte_calls) == 1
