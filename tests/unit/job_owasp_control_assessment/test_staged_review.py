"""Staged control work products through the real request, resolver and corroboration boundaries."""
from dataclasses import replace
import json

import pytest

from appsec_review.config import load_config
from appsec_review.config.owasp import ReviewFlow, parse_resolved_settings, parse_settings
from appsec_review.inference import ModelResult
from appsec_review.owasp_workbench import assessment
from appsec_review.owasp_workbench.stages import Stage
from appsec_review.runtime.configuration import ConfigurationSnapshot
from appsec_review.storage.atomic import canonical_json_sha256
from tests.unit.job_owasp_control_assessment.test_audit_assessment import (
    BATCH, PROFILE, ROOT, SQL, assessment_package, proposal_for,
)


def test_staged_roles_use_separate_work_products_and_direct_receipts(accepted, settings, tmp_path):
    boundary = accepted({"app.py": SQL})
    record = boundary.resolver.materialize(boundary.files[0].identity, component_id="api")
    package = assessment_package(record)
    rid = package["row_id"]
    oid, = [item["obligation_id"] for item in package["proof_obligations"] if item["supported"]]
    reference = record["reference"]
    calls = []

    def infer(request, **_):
        stage = request.task_input.get("review_stage")
        role = request.role
        outcome = "satisfied" if role == "control_assessor" else "cannot_verify"
        calls.append((role, stage))
        if role == "independent_reviewer":
            assert "assessor-only question" not in json.dumps([request.task_input, request.transcript])
        shape = {"schema": request.schema, "action": stage}
        if stage:
            assert bool(request.capability_artifact_card["operations"]) == (stage == "elaborate")
        if stage == "consider":
            assert not request.transcript
            return ModelResult({**shape, "questions": {rid: "assessor-only question" if outcome == "satisfied"
                                                       else "Is the named control present?"}})
        if stage == "elaborate":
            assert request.transcript[-1]["scope"] == {rid: [oid]}
            return ModelResult({**shape, "criteria": {rid: "Complete subject-bound source."}, "requests": [
                {"source_identity": source, "locator": None} for source in (reference["source_identity"], "outside")]})
        if stage == "assess":
            gather, responses = request.transcript[-2:]
            assert gather["action"] == "gather_evidence"
            assert gather["reads"][0]["evidence_id"] == record["evidence_id"]
            assert "gap" in gather["reads"][1] and "denied" in responses["evidence"][1]
            return ModelResult({**shape, "assessments": {rid: {oid: {
                "outcome": outcome, "basis": "Named subject source." if outcome == "satisfied" else "Policy unknown.",
                "evidence_ids": [record["evidence_id"]]}}}})
        if stage == "conclude":
            assert request.transcript[-1]["assessments"][rid][oid]["outcome"] == outcome
            assert request.task_input["contract"]["actions"] == ["final"]
        row = proposal_for(package, reference, outcome)
        return ModelResult({"schema": assessment.TURN_SCHEMA, "action": "final", "results": [{"row_id": rid, **row}]})

    args = dict(repository_root=ROOT, run_root=tmp_path, batch=BATCH, packages=[package],
                resolver=boundary.resolver, infer=infer, worker_profile=PROFILE, reviewer_profile=PROFILE)
    staged = replace(settings, review_flow=ReviewFlow.STAGED)
    result = assessment.run_batch(settings=staged, **args)
    assert calls == [(role, stage) for role in ("control_assessor", "independent_reviewer")
                     for stage in ("consider", "elaborate", "assess", "conclude")]
    assert result["results"][0]["status"] == "cannot_verify" and result["results"][0]["verification_status"] == "dissent"
    for role in ("worker", "independent_review"):
        part, = result[role]["parts"]
        receipt = json.loads((tmp_path / part["stage_receipt"]).read_bytes())
        assert [p["action"] for p in receipt["stage_products"]] == [s.value for s in Stage]
        assert receipt["stage_products"][-1]["proposal_sha256"] == assessment.digest(receipt["proposal"])
    again = assessment.run_batch(settings=staged, **args)
    assert not again["metrics"]["model_calls"] and again["metrics"]["reused_model_results"] == 2
    with pytest.raises(ValueError, match="mix assessor and reviewer flows"):
        assessment.run_batch(settings=settings, worker_result=result["worker"], **args)
    direct = assessment.run_batch(settings=settings, **args)
    assert calls[8:] == [("control_assessor", None), ("independent_reviewer", None)]
    assert direct["worker"]["receipt"] != result["worker"]["receipt"]


@pytest.mark.parametrize("fault", ["early-final", "foreign-row", "over-budget", "unseen-evidence", "promote-unknown"])
def test_invalid_transition_stops_without_conclusion(accepted, settings, tmp_path, fault):
    boundary = accepted({"app.py": SQL})
    record = boundary.resolver.materialize(boundary.files[0].identity, component_id="api")
    package = assessment_package(record)
    oid, = [item["obligation_id"] for item in package["proof_obligations"] if item["supported"]]
    rid = package["row_id"]
    calls = []

    def infer(request, **_):
        stage = request.task_input["review_stage"]
        calls.append(stage)
        shape = {"schema": request.schema, "action": stage}
        if stage == "consider" and fault != "early-final":
            return ModelResult({**shape, "questions": {"other" if fault == "foreign-row" else rid: "Named scope?"}})
        if stage == "elaborate":
            reads = [{"source_identity": record["reference"]["source_identity"], "locator": None}] * 2
            return ModelResult({**shape, "criteria": {rid: "Complete scoped evidence."},
                                "requests": reads if fault == "over-budget" else []})
        if stage == "assess":
            return ModelResult({**shape, "assessments": {rid: {oid: {"outcome": "cannot_verify", "basis": "Gap.",
                               "evidence_ids": ["unknown"] if fault == "unseen-evidence" else []}}}})
        return ModelResult({"schema": assessment.TURN_SCHEMA, "action": "final", "results": [
            {"row_id": rid, **proposal_for(package, record["reference"], "satisfied")}]})

    result = assessment.run_batch(
        repository_root=ROOT, run_root=tmp_path, batch=BATCH, packages=[package],
        settings=replace(settings, review_flow=ReviewFlow.STAGED, max_queries=1),
        worker_profile={**PROFILE, "retries": 0}, reviewer_profile=PROFILE, resolver=boundary.resolver, infer=infer)
    assert calls[-1] == {"early-final": "consider", "foreign-row": "consider", "over-budget": "elaborate",
                         "unseen-evidence": "assess", "promote-unknown": "conclude"}[fault]
    assert not result["worker"]["proposal"] and not result["worker"]["receipts"]
    assert not result["worker"]["retrieval_requests"] and result["results"][0]["status"] == "cannot_verify"
    assert result["worker"]["attempts"][-1]["error_class"] == "ModelOutputError"
    assert result["independent_review"]["status"] == "not_dispatched"


def test_flow_selection_is_pinned_and_requires_an_admissible_turn_budget(tmp_path):
    source = ROOT / "appsec-review.toml"
    base = tmp_path / source.name
    base.write_bytes(source.read_bytes())
    profiles = tmp_path / "profiles"
    profiles.mkdir()
    (profiles / "wsollers1-dev.toml").write_text('[jobs.job_owasp_control_assessment.settings]\nreview_flow = "direct"\n')
    job = "job_owasp_control_assessment"
    default = load_config(base, profile="dev")
    direct = load_config(base, profile="wsollers1-dev")
    for config, flow in [(default, ReviewFlow.STAGED), (direct, ReviewFlow.DIRECT)]:
        assert config.job(job).typed_settings.review_flow is flow
        assert json.loads(config.resolved_json)["jobs"][job]["settings"]["review_flow"] == flow.value
    assert direct.resolved_sha256 != default.resolved_sha256
    with pytest.raises(ValueError, match="max_turns"):
        parse_settings({**default.job(job).settings, "max_turns": 3})
    with pytest.raises(ValueError, match="ReviewFlow"):
        parse_settings({**default.job(job).settings, "review_flow": "automatic"})


def test_frozen_run_without_flow_keeps_direct_protocol_and_original_identity(tmp_path):
    job = "job_owasp_control_assessment"
    base = tmp_path / "appsec-review.toml"
    base.write_text((ROOT / base.name).read_text().replace('review_flow = "staged"\n', ""))
    current = load_config(base, profile="dev", overlay="")
    document = json.loads(current.resolved_json)
    assert document["jobs"][job]["settings"].pop("review_flow") == "staged"
    (tmp_path / "host-pins.toml").write_bytes(current.host_pins.content)
    snapshot = ConfigurationSnapshot(tmp_path, {
        "sources": current.layers, "resolved_sha256": canonical_json_sha256(document),
        "selection": {"profile": "dev", "compiler_target": document["compiler_target"]},
    }, document)
    frozen = load_config(_snapshot=snapshot)
    assert frozen.resolved_sha256 == snapshot.sha256 and "review_flow" not in frozen.job(job).settings
    assert frozen.job(job).typed_settings.review_flow is ReviewFlow.DIRECT
    assert parse_resolved_settings(frozen.job(job).settings).review_flow is ReviewFlow.DIRECT
