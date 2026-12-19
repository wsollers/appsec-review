"""Focused (<10s) unit regressions for 3-attempt LLM Response Remediation across all 5 specialized job families."""

from __future__ import annotations

import copy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from typing import Any

import pytest

from appsec_review.config import PlanningFeedbackSettings, load_config
from appsec_review.inference import ModelOutputError, ModelRequest, ModelResult
from appsec_review.inference.execution import CallContext
from appsec_review.inference.request import plan_prompt
from appsec_review.inference.response_remediation import (
    REMEDIATION_EXHAUSTED_EVENT,
    REMEDIATION_STARTED_EVENT,
    REMEDIATION_SUCCEEDED_EVENT,
)
from appsec_review.jobs.build_discovery import discover_build_units
from appsec_review.jobs.job_dependency_intelligence.curation import curate_native_components
from appsec_review.jobs.job_dependency_intelligence.discovery import discover_native_dependencies
from appsec_review.jobs.job_dependency_intelligence.inference import (
    PROPOSAL_SCHEMA as DEP_RESOLUTION_SCHEMA,
    ResolutionBudget,
    resolve_with_inference,
)
from appsec_review.jobs.job_dependency_intelligence.integration import native_bounds
from appsec_review.jobs.job_dependency_intelligence.investigation import investigate_native_metadata
from appsec_review.jobs.job_dependency_intelligence.native_inference_contracts import (
    CURATION_SCHEMA,
    METADATA_SCHEMA,
    PLAN_SCHEMA as NATIVE_PLAN_SCHEMA,
    NativeInferenceBounds,
)
from appsec_review.jobs.job_dependency_intelligence.native_inference_runtime import make_proposer
from appsec_review.jobs.job_post_build_security_assessment import build_job as build_post_build_job
from appsec_review.jobs.job_post_build_security_assessment.assessment import INFERENCE_PROPOSAL_SCHEMA
from appsec_review.jobs.job_project_build.job import _infer_repair
from appsec_review.jobs.job_project_build.repair import REPAIR_SCHEMA
from appsec_review.jobs.job_security_tagging.model_pass import PROPOSAL_SCHEMA as TAGGING_PROPOSAL_SCHEMA
from appsec_review.jobs.job_target_analysis_plan.planning import (
    PROPOSAL_SCHEMA as TARGET_PLAN_PROPOSAL_SCHEMA,
    bounded_feedback,
)
from appsec_review.observability.events import EventLog, PipelineLog
from appsec_review.runtime import UnitContext
from appsec_review.storage import atomic_json, canonical_json
from appsec_review.storage.shared import reference
from tests.unit.job_project_build.test_project_build_helpers import _repair_recipe, _repair_unit
from tests.unit.job_security_tagging.test_model_pass import run_pass, valid_proposal as valid_tagging_proposal

ROOT = Path(__file__).resolve().parents[3]


def _remediation_events(run_root: Path) -> list[dict[str, Any]]:
    events, _ = PipelineLog(run_root).read()
    return [
        ev for ev in events
        if ev.get("event_type") in {
            REMEDIATION_STARTED_EVENT,
            REMEDIATION_SUCCEEDED_EVENT,
            REMEDIATION_EXHAUSTED_EVENT,
        }
    ]


def _assert_repair_envelope(
    req: ModelRequest,
    *,
    expected_attempt: int,
    expect_enums: tuple[str, ...] = (),
) -> dict[str, Any]:
    rendered = plan_prompt(req)
    assert "repair" in rendered, "remediation turn must render a `repair` envelope"
    repair = rendered["repair"]
    assert repair["state"] == "response_remediation"
    assert repair["attempt"] == expected_attempt
    assert repair["max_attempts"] >= expected_attempt
    assert repair["previous_response"] is not None and len(repair["previous_response"]) > 0
    assert repair["rejected_response"] == repair["previous_response"]
    assert isinstance(repair["fault_cause"], str) and repair["fault_cause"]
    assert isinstance(repair["validation_errors"], list) and len(repair["validation_errors"]) >= 1
    contract = repair["expected_response_contract"]
    assert contract["response_schema"] == req.schema
    assert isinstance(contract["relational_invariants"], list) and len(contract["relational_invariants"]) >= 1
    for enum_key in expect_enums:
        assert enum_key in contract["enumerated_fields"], (enum_key, list(contract["enumerated_fields"]))
        field_spec = contract["enumerated_fields"][enum_key]
        assert field_spec["allowed"]
        assert field_spec["meanings"]
    return repair


# ---------------------------------------------------------------------------
# 1. job_target_analysis_plan (bounded_feedback + need_evidence + 3x remediation)
# ---------------------------------------------------------------------------


def _planning_fixture() -> tuple[dict[str, Any], ModelRequest, dict[str, Any], dict[str, str]]:
    texts = {
        "native/CMakeLists.txt": "project(control)\nadd_executable(control main.c)\n",
        "native/main.c": "int main(void) { return 0; }\n",
        "native/extra.h": "typedef int extra;\n",
    }
    files = [
        {"path": path, "sha256": hashlib.sha256(text.encode()).hexdigest(), "size_bytes": len(text.encode())}
        for path, text in texts.items()
    ]
    units = discover_build_units(files)
    unit = units[0]
    unit["descriptor_package"] = {
        "documents": [
            {"path": item["path"], "sha256": item["sha256"], "content": texts[item["path"]]}
            for item in files
            if item["path"] != "native/extra.h"
        ],
        "bounds": {},
        "gaps": [],
    }
    catalog = {
        "source_fingerprint": "synthetic-rem-plan-source",
        "catalog_handoff_sha256": "c" * 64,
        "files": files,
        "components": [],
        "projects": [],
        "build_files": [],
        "build_units": units,
        "gaps": [],
        "accepted_artifacts": [],
        "compile_databases": [],
    }
    request = ModelRequest(
        schema=TARGET_PLAN_PROPOSAL_SCHEMA,
        persona="devops-engineer",
        role="build-engineer-native",
        guidance="bounded proposal/3 guidance",
        summary={"build_units": units},
        allowed_scanners=(),
        allowed_build_systems=("cmake",),
        allowed_components=(),
        allowed_paths=tuple(item["path"] for item in files),
        allowed_build_units=(unit["build_unit_id"],),
        allowed_image_profiles=("native",),
        provider="offline-scripted",
        model="synthetic-model/1",
        reasoning="low",
        max_input_tokens=32000,
        max_output_tokens=16000,
    )
    recipe = {
        "schema": "appsec-review/build-recipe/1",
        "build_unit_id": unit["build_unit_id"],
        "image_profile": "native",
        "source_dir": "native",
        "build_dir": "native/build",
        "system_packages": [],
        "environment": {},
        "dependency_files": ["native/CMakeLists.txt"],
        "configure_commands": [],
        "build_commands": [["clang", "--target=x86_64-unknown-linux-gnu", "-c", "main.c", "-o", "build/control.o"]],
        "expected_outputs": ["native/build"],
        "network_required": False,
        "reason": "accepted compiler command",
    }
    final = {
        "schema": TARGET_PLAN_PROPOSAL_SCHEMA,
        "action": "final",
        "component_proposals": [],
        "build_recipes": [recipe],
        "hints": [],
        "abstentions": [],
    }
    return catalog, request, final, texts


def test_target_analysis_plan_recovers_on_remediation_attempt_3_and_exhausts_cleanly(tmp_path: Path) -> None:
    catalog, request, final, texts = _planning_fixture()
    extra_file = next(item for item in catalog["files"] if item["path"] == "native/extra.h")
    need_ev = {
        "schema": TARGET_PLAN_PROPOSAL_SCHEMA,
        "action": "need_evidence",
        "requests": [{"path": extra_file["path"], "sha256": extra_file["sha256"], "reason": "inspect header"}],
    }
    bad_enum = copy.deepcopy(final)
    bad_enum["build_recipes"][0]["image_profile"] = "nonexistent_profile"
    bad_bijection = copy.deepcopy(final)
    bad_bijection["build_recipes"] = []  # omits accepted build unit without abstention

    run_ok = tmp_path / "run_ok"
    ctx_ok = CallContext(run_ok, "run-ok", "job_target_analysis_plan", "attempt_0001", "inference", "resolve")
    script_ok = iter([
        need_ev,
        ModelOutputError(
            f"expected exactly one {TARGET_PLAN_PROPOSAL_SCHEMA} JSON object, found 0",
            raw_response='{"schema": "appsec-review/target-analysis-proposal/3", broken',
            rejected_output='{"schema": "appsec-review/target-analysis-proposal/3", broken',
            failure_class="no_json_object",
        ),
        ModelResult(bad_enum, raw_response=json.dumps(bad_enum)),
        ModelResult(bad_bijection, raw_response=json.dumps(bad_bijection)),
        ModelResult(final, raw_response=json.dumps(final)),
    ])
    calls_ok: list[ModelRequest] = []

    def infer_ok(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        calls_ok.append(req)
        item = next(script_ok)
        if isinstance(item, BaseException):
            raise item
        return item if isinstance(item, ModelResult) else ModelResult(item)

    # Even with limits.max_calls=4, 1 need_evidence round + 1 initial proposal + 3 remediations (5 calls) succeeds!
    res_ok = bounded_feedback(
        infer_ok,
        request,
        catalog=catalog,
        limits=replace(PlanningFeedbackSettings(), max_calls=4),
        read_document=lambda item, bound: texts[item["path"]].encode()[: bound + 1],
        cache_root=run_ok / "cache",
        identity={"case": "ok"},
        context=ctx_ok,
        response_remediation_attempts=3,
    )
    assert res_ok["status"] == "ACCEPTED"
    assert res_ok["calls"] == len(calls_ok) == 5
    assert calls_ok[0].repair_errors == () and calls_ok[0].prior_response is None
    assert calls_ok[1].repair_errors == () and calls_ok[1].prior_response is None  # post-evidence fresh turn

    rep1 = _assert_repair_envelope(
        calls_ok[2], expected_attempt=1, expect_enums=("action", "build_recipes[].image_profile")
    )
    assert rep1["fault_cause"] == "json_parse_error"
    assert "model_output_invalid" in calls_ok[2].repair_errors

    rep2 = _assert_repair_envelope(
        calls_ok[3], expected_attempt=2, expect_enums=("action", "build_recipes[].image_profile")
    )
    assert any("image_profile" in err for err in rep2["validation_errors"])

    rep3 = _assert_repair_envelope(
        calls_ok[4], expected_attempt=3, expect_enums=("action", "build_recipes[].image_profile")
    )
    assert any("omitted accepted build units" in err for err in rep3["validation_errors"])

    evs_ok = _remediation_events(run_ok)
    assert [e["event_type"] for e in evs_ok] == [
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_SUCCEEDED_EVENT,
    ]
    assert evs_ok[-1]["details"]["remediation_attempt"] == 3

    # Exhaustion after all 3 remediation attempts fail (4 total calls)
    run_ex = tmp_path / "run_exhausted"
    ctx_ex = CallContext(run_ex, "run-ex", "job_target_analysis_plan", "attempt_0001", "inference", "resolve")
    calls_ex: list[ModelRequest] = []

    def infer_ex(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        calls_ex.append(req)
        return ModelResult(bad_bijection, raw_response=json.dumps(bad_bijection))

    res_ex = bounded_feedback(
        infer_ex,
        request,
        catalog=catalog,
        limits=replace(PlanningFeedbackSettings(), max_calls=4),
        read_document=lambda item, bound: texts[item["path"]].encode()[: bound + 1],
        cache_root=run_ex / "cache",
        identity={"case": "ex"},
        context=ctx_ex,
        response_remediation_attempts=3,
    )
    assert res_ex["status"] == "BUDGET_EXCEEDED"
    assert res_ex["calls"] == len(calls_ex) == 4
    evs_ex = _remediation_events(run_ex)
    assert [e["event_type"] for e in evs_ex] == [
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_EXHAUSTED_EVENT,
    ]
    assert evs_ex[-1]["details"]["remediation_attempts_tried"] == 3


# ---------------------------------------------------------------------------
# 2. job_project_build (_infer_repair)
# ---------------------------------------------------------------------------


def test_project_build_infer_repair_recovers_on_attempt_3_and_exhausts_after_4_calls(tmp_path: Path) -> None:
    recipe = _repair_recipe(
        "python",
        "pkg",
        ["pkg/pyproject.toml", "pkg/requirements-build.txt"],
        build_system="python",
        commands=[["python", "-m", "build"]],
    )
    action = _repair_unit(recipe, "python")
    model_cfg = {
        "enabled": True,
        "provider": "claude-cli",
        "model": "fixture-model",
        "reasoning": "medium",
        "max_input_tokens": 16000,
        "max_output_tokens": 2000,
        "timeout_seconds": 30,
        "retries": 1,  # TOML/profile retries=1 must still grant 3 response remediation attempts (4 calls)
    }

    def _make_unit(sub: str) -> SimpleNamespace:
        root = tmp_path / sub
        job = SimpleNamespace(
            run_root=root,
            run_id="run-build",
            attempt_id="attempt_0001",
            repository_root=ROOT,
            config=SimpleNamespace(settings={"model": dict(model_cfg)}),
            events=EventLog(root / "events.jsonl"),
        )
        return SimpleNamespace(job=job, unit_root=root / "repair-unit")

    valid_repair = {
        "schema": REPAIR_SCHEMA,
        "outcome": "IMAGE_REPAIR",
        "system_packages": ["libssl-dev"],
        "environment": {"PIP_BREAK_SYSTEM_PACKAGES": "1"},
        "package_manager": None,
        "dependency_restores": [{"manifest": "pkg/requirements-build.txt"}],
        "reason": "install libssl-dev and restore build requirements",
    }
    bad_enum = {**valid_repair, "outcome": "MAGIC_REPAIR"}
    bad_invariant = {
        **valid_repair,
        "dependency_restores": [{"manifest": "pkg/unlisted-requirements.txt"}],
    }

    unit_ok = _make_unit("ok")
    calls_ok: list[ModelRequest] = []
    responses_ok = iter([
        ModelOutputError(
            f"expected exactly one {REPAIR_SCHEMA} JSON object, found 0",
            raw_response='{"schema": "appsec-review/build-image-repair/3", truncated',
            rejected_output='{"schema": "appsec-review/build-image-repair/3", truncated',
            failure_class="no_json_object",
        ),
        ModelResult(bad_enum, raw_response=json.dumps(bad_enum)),
        ModelResult(bad_invariant, raw_response=json.dumps(bad_invariant)),
        ModelResult(valid_repair, raw_response=json.dumps(valid_repair)),
    ])

    def infer_ok(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        calls_ok.append(req)
        nxt = next(responses_ok)
        if isinstance(nxt, BaseException):
            raise nxt
        return nxt

    proposal = _infer_repair(
        unit_ok,
        action=action,
        recipe=recipe,
        dockerfile=b"FROM base-python\n",
        diagnostics={"stderr_tail": "fatal error: openssl/ssl.h: No such file"},
        attempts=[],
        repair_number=1,
        infer=infer_ok,
    )
    assert proposal == valid_repair
    assert len(calls_ok) == 4

    rep1 = _assert_repair_envelope(
        calls_ok[1],
        expected_attempt=1,
        expect_enums=("outcome", "package_manager", "dependency_restores[].manager"),
    )
    assert rep1["fault_cause"] == "json_parse_error"
    _assert_repair_envelope(
        calls_ok[2],
        expected_attempt=2,
        expect_enums=("outcome", "package_manager", "dependency_restores[].manager"),
    )
    rep3 = _assert_repair_envelope(
        calls_ok[3],
        expected_attempt=3,
        expect_enums=("outcome", "package_manager", "dependency_restores[].manager"),
    )
    assert any("unlisted-requirements.txt" in err for err in rep3["validation_errors"])

    evs_ok = _remediation_events(unit_ok.job.run_root)
    assert [e["event_type"] for e in evs_ok] == [
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_SUCCEEDED_EVENT,
    ]

    # Exhaustion after 4 calls
    unit_ex = _make_unit("ex")
    calls_ex: list[ModelRequest] = []

    def infer_ex(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        calls_ex.append(req)
        return ModelResult(bad_invariant, raw_response=json.dumps(bad_invariant))

    with pytest.raises(ModelOutputError, match="unlisted-requirements.txt"):
        _infer_repair(
            unit_ex,
            action=action,
            recipe=recipe,
            dockerfile=b"FROM base-python\n",
            diagnostics={},
            attempts=[],
            repair_number=1,
            infer=infer_ex,
        )
    assert len(calls_ex) == 4
    evs_ex = _remediation_events(unit_ex.job.run_root)
    assert evs_ex[-1]["event_type"] == REMEDIATION_EXHAUSTED_EVENT
    assert evs_ex[-1]["details"]["remediation_attempts_tried"] == 3


# ---------------------------------------------------------------------------
# 3. job_post_build_security_assessment (inference.native_units)
# ---------------------------------------------------------------------------


def _post_build_unit(root: Path, *, retries: int = 1) -> tuple[UnitContext, str]:
    art_sha = "b" * 64
    outputs: dict[str, Any] = {
        "load.accepted_cpp_build": {"cases": {"unit-a": {}}},
        "provenance.native_units": {
            "projects": {"unit-a": {"actions": [{"build_action_id": "act-1", "compile_unit_id": "cu-1"}]}}
        },
        "inspection.native_units": {
            "projects": {
                "unit-a": {
                    "records": [
                        {
                            "artifact_id": "art-1",
                            "path": "build/app",
                            "sha256": art_sha,
                            "format": "ELF",
                            "kind": "executable",
                            "hardening": {"pie": False},
                        }
                    ]
                }
            }
        },
        "deterministic.native_units": {
            "projects": {
                "unit-a": {
                    "checks": [
                        {
                            "check_id": "elf.pie",
                            "scope": "art-1",
                            "status": "FAIL",
                            "applicable": True,
                            "evidence": [art_sha],
                            "reason": "ET_EXEC without PIE",
                        }
                    ]
                }
            }
        },
    }
    for stage in ("provenance.native_units", "inspection.native_units", "deterministic.native_units"):
        value = outputs[stage]["projects"]["unit-a"]
        payload = canonical_json(value)
        p = root / f"accepted-{stage}.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(payload)
        value["artifact"] = {
            "path": p.relative_to(root).as_posix(),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "size_bytes": len(payload),
        }
    base_cfg = load_config(ROOT / "appsec-review.toml").job("job_post_build_security_assessment")
    model_cfg = MappingProxyType({
        **dict(base_cfg.settings["model"]),
        "enabled": True,
        "provider": "claude-cli",
        "model": "fixture",
        "reasoning": "medium",
        "max_input_tokens": 32000,
        "max_output_tokens": 4000,
        "timeout_seconds": 20,
        "retries": retries,
    })
    job = SimpleNamespace(
        run_root=root,
        run_id="run-pb",
        attempt_id="attempt_0001",
        repository_root=ROOT,
        config=replace(base_cfg, settings=MappingProxyType({"model": model_cfg})),
        events=EventLog(root / "events.jsonl"),
    )
    unit = UnitContext(job, "inference.native_units", "inference", "native_units", root / "post-build", outputs)
    return unit, art_sha


def test_post_build_security_assessment_remediates_schema_and_all_rejected_observations(tmp_path: Path) -> None:
    root_ok = tmp_path / "pb_ok"
    unit_ok, art_sha = _post_build_unit(root_ok, retries=1)

    bad_schema = {"schema": INFERENCE_PROPOSAL_SCHEMA, "observations": "not-an-array"}
    all_rejected = {
        "schema": INFERENCE_PROPOSAL_SCHEMA,
        "observations": [
            {"claim": "non-PIE binary", "check_id": "elf.pie", "evidence_ids": ["nonexistent-evidence-id"]}
        ],
    }
    valid_obs = {
        "schema": INFERENCE_PROPOSAL_SCHEMA,
        "observations": [
            {"claim": "non-PIE binary", "check_id": "elf.pie", "scope": "art-1", "evidence_ids": [art_sha]}
        ],
    }

    calls_ok: list[ModelRequest] = []
    seq_ok = iter([
        ModelOutputError(
            "truncated output",
            rejected_output='{"schema": "appsec-review/build-security-inference-proposal/1", "observations": [',
            failure_class="truncated_output",
            stop_reason="max_tokens",
        ),
        ModelResult(bad_schema, raw_response=json.dumps(bad_schema)),
        ModelResult(all_rejected, raw_response=json.dumps(all_rejected)),
        ModelResult(valid_obs, raw_response=json.dumps(valid_obs)),
    ])

    def infer_ok(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        calls_ok.append(req)
        item = next(seq_ok)
        if isinstance(item, BaseException):
            raise item
        return item

    handler_ok = next(
        u.handler for u in build_post_build_job(infer=infer_ok).units if u.unit_id == "inference.native_units"
    )
    out_ok = handler_ok(unit_ok)["projects"]["unit-a"]
    assert out_ok["terminal_status"] == "SUCCEEDED"
    assert out_ok["model_calls"] == len(calls_ok) == 4
    assert out_ok["confirmed_count"] == 1 and out_ok["gaps"] == []

    rep1 = _assert_repair_envelope(calls_ok[1], expected_attempt=1)
    assert rep1["fault_cause"] in {"empty_or_truncated_output", "json_parse_error"}
    _assert_repair_envelope(calls_ok[2], expected_attempt=2)
    rep3 = _assert_repair_envelope(calls_ok[3], expected_attempt=3)
    assert any("observations[0]: observation has unresolved evidence" in err for err in rep3["validation_errors"])

    evs_ok = _remediation_events(root_ok)
    assert [e["event_type"] for e in evs_ok] == [
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_SUCCEEDED_EVENT,
    ]
    assert evs_ok[0]["details"]["fault_cause"] == "empty_or_truncated_output"

    # Exhaustion after 4 calls when all observations remain rejected
    root_ex = tmp_path / "pb_ex"
    unit_ex, _ = _post_build_unit(root_ex, retries=1)
    calls_ex: list[ModelRequest] = []

    def infer_ex(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        calls_ex.append(req)
        return ModelResult(all_rejected, raw_response=json.dumps(all_rejected))

    handler_ex = next(
        u.handler for u in build_post_build_job(infer=infer_ex).units if u.unit_id == "inference.native_units"
    )
    out_ex = handler_ex(unit_ex)["projects"]["unit-a"]
    assert out_ex["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert out_ex["model_calls"] == len(calls_ex) == 4
    assert any("failed after bounded retries (ModelOutputError)" in g for g in out_ex["gaps"])
    assert _remediation_events(root_ex)[-1]["event_type"] == REMEDIATION_EXHAUSTED_EVENT


# ---------------------------------------------------------------------------
# 4. job_dependency_intelligence (resolve_with_inference + NativeProposer curation & metadata)
# ---------------------------------------------------------------------------


def test_dependency_resolution_recovers_on_attempt_3_and_exhausts_cleanly(tmp_path: Path) -> None:
    cand_id = "native-dependency-1234567890abcdef1234567890abcdef"
    ev_id = "native-evidence-" + "a" * 64
    dependency = {
        "dependency_id": "dep-lz4",
        "name": "lz4",
        "repository": None,
        "observations": [{"source": "native", "evidence_id": ev_id, "candidate_id": cand_id}],
        "native_candidate": {
            "candidate_id": cand_id,
            "native_name": "lz4",
            "observations": [{"evidence_id": ev_id, "kind": "header_path", "value": "third_party/lz4/lz4.h"}],
        },
    }
    model_cfg = {
        "enabled": True,
        "provider": "claude-cli",
        "model": "fixture",
        "reasoning": "low",
        "max_input_tokens": 32000,
        "max_output_tokens": 4000,
        "timeout_seconds": 10,
        "retries": 1,
    }

    bad_host = {
        "schema": DEP_RESOLUTION_SCHEMA,
        "candidate_id": cand_id,
        "repository": {"host": "bitbucket.org", "owner": "lz4", "name": "lz4", "url": "https://bitbucket.org/lz4/lz4"},
        "confidence": 0.6,
        "evidence_refs": [ev_id],
        "rationale": "unsupported host",
    }
    bad_citation = {
        "schema": DEP_RESOLUTION_SCHEMA,
        "candidate_id": cand_id,
        "repository": {"host": "github.com", "owner": "lz4", "name": "lz4", "url": "https://github.com/lz4/lz4"},
        "confidence": 0.6,
        "evidence_refs": ["invented-evidence-ref"],
        "rationale": "unlisted evidence ref",
    }
    valid_res = {
        "schema": DEP_RESOLUTION_SCHEMA,
        "candidate_id": cand_id,
        "repository": {"host": "github.com", "owner": "lz4", "name": "lz4", "url": "https://github.com/lz4/lz4"},
        "confidence": 0.6,
        "evidence_refs": [ev_id],
        "rationale": "vendored lz4 header provenance",
    }

    run_ok = tmp_path / "dep_ok"
    calls_ok: list[ModelRequest] = []
    seq_ok = iter([
        ModelOutputError(
            "malformed JSON",
            rejected_output='{"schema": "appsec-review/native-dependency-resolution-proposal/1", bad}',
            failure_class="no_json_object",
        ),
        ModelResult(bad_host, raw_response=json.dumps(bad_host)),
        ModelResult(bad_citation, raw_response=json.dumps(bad_citation)),
        ModelResult(valid_res, raw_response=json.dumps(valid_res)),
    ])

    def infer_ok(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        calls_ok.append(req)
        item = next(seq_ok)
        if isinstance(item, BaseException):
            raise item
        return item

    resolved, gap = resolve_with_inference(
        dependency,
        repository_root=ROOT,
        run_root=run_ok,
        model=model_cfg,
        supported_hosts=("github.com", "gitlab.com"),
        infer=infer_ok,
        max_candidate_bytes=32768,
        budget=ResolutionBudget(4),
    )
    assert gap is None
    assert resolved["repository"]["url"] == "https://github.com/lz4/lz4"
    assert len(calls_ok) == 4

    _assert_repair_envelope(calls_ok[1], expected_attempt=1, expect_enums=("confidence", "repository.host"))
    _assert_repair_envelope(calls_ok[2], expected_attempt=2, expect_enums=("confidence", "repository.host"))
    _assert_repair_envelope(calls_ok[3], expected_attempt=3, expect_enums=("confidence", "repository.host"))
    assert [e["event_type"] for e in _remediation_events(run_ok)] == [
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_SUCCEEDED_EVENT,
    ]

    # Exhaustion after 4 calls
    run_ex = tmp_path / "dep_ex"
    calls_ex: list[ModelRequest] = []
    budget_ex = ResolutionBudget(4)

    def infer_ex(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        calls_ex.append(req)
        return ModelResult(bad_citation, raw_response=json.dumps(bad_citation))

    _, gap_ex = resolve_with_inference(
        dependency,
        repository_root=ROOT,
        run_root=run_ex,
        model=model_cfg,
        supported_hosts=("github.com", "gitlab.com"),
        infer=infer_ex,
        max_candidate_bytes=32768,
        budget=budget_ex,
    )
    assert gap_ex is not None and gap_ex["kind"] == "model_failure"
    assert len(calls_ex) == 4 and budget_ex.failures == 1
    assert _remediation_events(run_ex)[-1]["event_type"] == REMEDIATION_EXHAUSTED_EVENT


def test_native_proposer_curation_and_metadata_remediate_on_attempt_3_and_exhaust_cleanly(tmp_path: Path) -> None:
    snapshot = "d" * 64
    run_root = tmp_path / "native_ok"
    target = tmp_path / "target"
    hdr_rel = "vendor/foo/foo_custom.h"
    hdr_path = target / hdr_rel
    hdr_path.parent.mkdir(parents=True)
    # Use a comment version line + README so discovery leaves identity/release open for curation & investigation
    readme_rel = "vendor/foo/README.txt"
    readme_bytes = b"Package: foo\nVersion: 2.4.6\n"
    hdr_bytes = b"/* foo custom header */\nint foo_init(void);\n"
    hdr_path.write_bytes(hdr_bytes)
    (target / readme_rel).write_bytes(readme_bytes)

    cat_file = run_root / "data" / "catalog.json"
    atomic_json(cat_file, {"source_fingerprint": snapshot})
    files = [
        {
            "domain": "target",
            "root_id": "target",
            "path": rel,
            "size_bytes": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
            "upstream": reference(run_root, cat_file),
            "backing": None,
        }
        for rel, content in ((hdr_rel, hdr_bytes), (readme_rel, readme_bytes))
    ]
    by_path = {hdr_rel: hdr_bytes, readme_rel: readme_bytes}
    job_cfg = load_config(ROOT / "appsec-review.toml").job("job_dependency_intelligence")
    raw_discovery = discover_native_dependencies(
        source_fingerprint=snapshot,
        files=files,
        invocations=[],
        artifacts=[],
        read_file=lambda rec, _lim: by_path[rec["path"]],
        bounds=native_bounds(job_cfg.settings),
    )
    raw_discovery["source_fingerprint"] = snapshot
    cand_id = raw_discovery["candidates"][0]["candidate_id"]

    model_cfg = {
        "enabled": True,
        "provider": "claude-cli",
        "model": "fixture",
        "reasoning": "medium",
        "max_input_tokens": 32768,
        "max_output_tokens": 8192,
        "timeout_seconds": 15,
        "retries": 1,
    }
    bounds = NativeInferenceBounds()
    events_log = EventLog(run_root / "native.events.jsonl")

    # Stage 1: Curation — fail 3 times (malformed JSON, bad kind enum, foreign supporting_path), succeed on 4th
    curate_calls: list[ModelRequest] = []

    def curate_infer(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        curate_calls.append(req)
        payload = req.summary["payload"]
        cids = [row["candidate_id"] for row in payload["candidates"]]
        n = len(curate_calls)
        if n == 1:
            raise ModelOutputError(
                "malformed curation JSON",
                rejected_output='{"schema": "appsec-review/native-component-curation/1", bad',
                failure_class="no_json_object",
            )
        if n == 2:
            bad_kind = {
                "schema": CURATION_SCHEMA,
                "input_records": payload["input_records"],
                "libraries": [{
                    "name": "foo",
                    "kind": "invalid-kind-token",
                    "candidate_ids": cids,
                    "supporting_paths": [hdr_rel],
                    "basis": "Header directory.",
                }],
                "sdk_groups": [],
                "rejected_candidate_ids": [],
                "uncertain_candidate_ids": [],
            }
            return ModelResult(bad_kind, raw_response=json.dumps(bad_kind))
        if n == 3:
            bad_path = {
                "schema": CURATION_SCHEMA,
                "input_records": payload["input_records"],
                "libraries": [{
                    "name": "foo",
                    "kind": "library",
                    "candidate_ids": cids,
                    "supporting_paths": ["outside/unlisted.h"],
                    "basis": "Header directory.",
                }],
                "sdk_groups": [],
                "rejected_candidate_ids": [],
                "uncertain_candidate_ids": [],
            }
            return ModelResult(bad_path, raw_response=json.dumps(bad_path))
        good_curate = {
            "schema": CURATION_SCHEMA,
            "input_records": payload["input_records"],
            "libraries": [{
                "name": "foo",
                "kind": "library",
                "candidate_ids": cids,
                "supporting_paths": [hdr_rel],
                "basis": "Vendored foo header directory.",
            }],
            "sdk_groups": [],
            "rejected_candidate_ids": [],
            "uncertain_candidate_ids": [],
        }
        return ModelResult(good_curate, raw_response=json.dumps(good_curate))

    curate_proposer = make_proposer(
        repository_root=ROOT,
        run_root=run_root,
        model=model_cfg,
        infer=curate_infer,
        bounds=bounds,
        events=events_log,
        unit_id="resolution.curate_components",
    )
    curated = curate_native_components(
        raw_discovery, files, propose=curate_proposer, bounds=bounds, max_workers=1
    )
    assert len(curate_calls) == 4
    assert curated["components"][0]["name"] == "foo"
    _assert_repair_envelope(curate_calls[1], expected_attempt=1, expect_enums=("libraries[].kind",))
    rep_cur2 = _assert_repair_envelope(curate_calls[2], expected_attempt=2, expect_enums=("libraries[].kind",))
    assert any("invalid library kind" in e for e in rep_cur2["validation_errors"])
    rep_cur3 = _assert_repair_envelope(curate_calls[3], expected_attempt=3, expect_enums=("libraries[].kind",))
    assert any("outside/unlisted.h" in e for e in rep_cur3["validation_errors"])
    # Intermediate remediable failures must NOT emit NATIVE_INFERENCE_FAILED!
    logged_lines = [json.loads(line) for line in events_log.path.read_text().splitlines()]
    assert not [row for row in logged_lines if row["event"] == "NATIVE_INFERENCE_FAILED"]

    # Stage 2: Metadata investigation — plan succeeds, metadata fails 3 times and succeeds on 4th
    inv_calls: list[ModelRequest] = []
    meta_attempt = 0

    def inv_infer(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        nonlocal meta_attempt
        inv_calls.append(req)
        stage = req.summary["stage"]
        payload = req.summary["payload"]
        if stage == "plan":
            return ModelResult({
                "schema": NATIVE_PLAN_SCHEMA,
                "candidate_id": payload["candidate_id"],
                "files": [readme_rel],
                "version_patterns": ["Version: 2.4.6"],
            })
        meta_attempt += 1
        if meta_attempt == 1:
            raise ModelOutputError(
                "malformed metadata JSON",
                rejected_output='{"schema": "appsec-review/native-metadata-proposal/1", bad',
                failure_class="no_json_object",
            )
        if meta_attempt == 2:
            bad_field = {
                "schema": METADATA_SCHEMA,
                "candidate_id": payload["candidate_id"],
                "claims": [{
                    "field": "unknown_field_enum",
                    "value": "2.4.6",
                    "citations": [{"path": readme_rel, "start_line": 2, "end_line": 2, "quote": "Version: 2.4.6"}],
                }],
            }
            return ModelResult(bad_field, raw_response=json.dumps(bad_field))
        if meta_attempt == 3:
            bad_quote = {
                "schema": METADATA_SCHEMA,
                "candidate_id": payload["candidate_id"],
                "claims": [{
                    "field": "version",
                    "value": "2.4.6",
                    "citations": [{"path": readme_rel, "start_line": 2, "end_line": 2, "quote": "non-verbatim quote"}],
                }],
            }
            return ModelResult(bad_quote, raw_response=json.dumps(bad_quote))
        good_meta = {
            "schema": METADATA_SCHEMA,
            "candidate_id": payload["candidate_id"],
            "claims": [{
                "field": "version",
                "value": "2.4.6",
                "citations": [{"path": readme_rel, "start_line": 2, "end_line": 2, "quote": "Version: 2.4.6"}],
            }],
        }
        return ModelResult(good_meta, raw_response=json.dumps(good_meta))

    inv_proposer = make_proposer(
        repository_root=ROOT,
        run_root=run_root,
        model=model_cfg,
        infer=inv_infer,
        bounds=bounds,
        events=events_log,
        unit_id="resolution.investigate_components",
    )
    investigated = investigate_native_metadata(
        curated["discovery"],
        files,
        read_file=lambda rec, _lim: by_path[rec["path"]],
        propose=inv_proposer,
        bounds=bounds,
        max_workers=1,
    )
    assert meta_attempt == 4
    meta_reqs = [r for r in inv_calls if r.schema == METADATA_SCHEMA]
    assert len(meta_reqs) == 4
    _assert_repair_envelope(meta_reqs[1], expected_attempt=1)
    rep_m2 = _assert_repair_envelope(meta_reqs[2], expected_attempt=2)
    assert any("unknown_field_enum" in e for e in rep_m2["validation_errors"])
    rep_m3 = _assert_repair_envelope(meta_reqs[3], expected_attempt=3)
    assert any("citations[0]" in e for e in rep_m3["validation_errors"])
    cand_after = investigated["discovery"]["candidates"][0]
    assert cand_after["release"]["value"] == "2.4.6"
    assert cand_after["release"]["status"] in {"inferred", "corroborated"}
    assert len(cand_after["release"]["evidence_ids"]) == 1

    # Curation exhaustion after 4 calls emits 1 terminal NATIVE_INFERENCE_FAILED and preserves candidate
    run_ex = tmp_path / "native_ex"
    ex_events = EventLog(run_ex / "ex.events.jsonl")
    ex_calls: list[ModelRequest] = []

    def always_bad_curate(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        ex_calls.append(req)
        bad = {
            "schema": CURATION_SCHEMA,
            "input_records": 999,
            "libraries": [],
            "sdk_groups": [],
            "rejected_candidate_ids": [],
            "uncertain_candidate_ids": [],
        }
        return ModelResult(bad, raw_response=json.dumps(bad))

    ex_proposer = make_proposer(
        repository_root=ROOT,
        run_root=run_ex,
        model=model_cfg,
        infer=always_bad_curate,
        bounds=bounds,
        events=ex_events,
        unit_id="resolution.curate_components",
    )
    ex_res = curate_native_components(
        raw_discovery, files, propose=ex_proposer, bounds=bounds, max_workers=1
    )
    assert len(ex_calls) == 4
    assert any(d["candidate_id"] == cand_id for d in ex_res["decisions"])
    ex_lines = [json.loads(line) for line in ex_events.path.read_text().splitlines()]
    assert len([row for row in ex_lines if row["event"] == "NATIVE_INFERENCE_FAILED"]) == 1
    assert _remediation_events(run_ex)[-1]["event_type"] == REMEDIATION_EXHAUSTED_EVENT


# ---------------------------------------------------------------------------
# 5. job_security_tagging (collation.model_pass)
# ---------------------------------------------------------------------------


def test_security_tagging_model_pass_recovers_on_attempt_3_and_exhausts_after_4_calls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ok_dir = tmp_path / "tag_ok"
    calls_ok: list[ModelRequest] = []

    def infer_ok(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        calls_ok.append(req)
        n = len(calls_ok)
        if n == 1:
            raise ModelOutputError(
                "malformed tagging JSON",
                rejected_output='{"schema": "appsec-review/unit-purpose-proposal/1", broken',
                failure_class="no_json_object",
            )
        good = valid_tagging_proposal(req)
        if n == 2:
            bad_vocab = {**good, "role": ["role:telepathy"]}
            return ModelResult(bad_vocab, raw_response=json.dumps(bad_vocab))
        if n == 3:
            bad_cite = copy.deepcopy(good)
            bad_cite["claims"][0]["citations"] = [{"path": "app/login.py", "line": 9999}]
            return ModelResult(bad_cite, raw_response=json.dumps(bad_cite))
        return ModelResult(good, raw_response=json.dumps(good), served_model="fixture", served_provider="offline")

    unit_ok, _, res_ok = run_pass(ok_dir, monkeypatch, infer_ok)
    assert res_ok["terminal_status"] == "SUCCEEDED"
    assert res_ok["gaps"] == []
    assert res_ok["component_status"] == {"component:app": "accepted"}
    assert len(calls_ok) == 4

    _assert_repair_envelope(
        calls_ok[1], expected_attempt=1, expect_enums=("role[]", "asset[]", "unknown[]")
    )
    rep2 = _assert_repair_envelope(
        calls_ok[2], expected_attempt=2, expect_enums=("role[]", "asset[]", "unknown[]")
    )
    assert any("role:telepathy" in e for e in rep2["validation_errors"])
    rep3 = _assert_repair_envelope(
        calls_ok[3], expected_attempt=3, expect_enums=("role[]", "asset[]", "unknown[]")
    )
    assert any("9999" in e for e in rep3["validation_errors"])

    evs_ok = _remediation_events(unit_ok.job.run_root)
    assert [e["event_type"] for e in evs_ok] == [
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_SUCCEEDED_EVENT,
    ]

    # Exhaustion after 4 calls records collation:model_pass_rejected gap
    ex_dir = tmp_path / "tag_ex"
    calls_ex: list[ModelRequest] = []

    def infer_ex(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        calls_ex.append(req)
        bad = {**valid_tagging_proposal(req), "role": ["role:telepathy"]}
        return ModelResult(bad, raw_response=json.dumps(bad))

    unit_ex, _, res_ex = run_pass(ex_dir, monkeypatch, infer_ex)
    assert len(calls_ex) == 4
    assert res_ex["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert len(res_ex["gaps"]) == 1
    assert res_ex["gaps"][0].startswith("collation:model_pass_rejected:component:app:")
    evs_ex = _remediation_events(unit_ex.job.run_root)
    assert evs_ex[-1]["event_type"] == REMEDIATION_EXHAUSTED_EVENT
    assert evs_ex[-1]["details"]["remediation_attempts_tried"] == 3
