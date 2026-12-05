"""Synthetic publish -> accepted index -> Python and operator JSON-RPC. No target or model."""
from dataclasses import replace

import pytest

from appsec_review.jobs.job_threat_model_generation.observations import publish_threat_model_observations
from appsec_review.mcp.operator import OperatorMcpAdapter
from appsec_review.mcp.stdio import dispatch
from appsec_review.retrieval import RetrievalCore
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.threat_model.contract import ControlAssessment, ControlAssessmentState, ExpectedControl
from appsec_review.threat_model.documents import Documents, plain
from tests.handoff_fixture import write_fixture_handoff
from tests.unit.job_threat_model_generation.test_handlers import ATTEMPT_ID, PUBLISH, RUN_ID, SNAPSHOT, SyntheticAttempt


THREAT = "threat:" + "1" * 16
FLOW = "flow:" + "2" * 16
OTHER = "flow:" + "3" * 16
EV = "ev:" + "4" * 16


def rpc(adapter, **params):
    return dispatch(adapter, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                              "params": {"name": "query_dfd_controls", "arguments": params}})


def test_accepted_control_rows_page_by_exact_flow_or_threat_without_promoting_boundary_context(tmp_path):
    attempt = SyntheticAttempt(tmp_path)
    ref = ExpectedControl("synthetic-release", "5" * 64, "V1.2.3", "FM-TEST")
    missing = ControlAssessment(ref, ControlAssessmentState.CANNOT_VERIFY, None, (), "Need deployment settings.",
                                "Deployment owner")
    partial = ControlAssessment(replace(ref, requirement_id="V1.2.4", failure_mode="FM-WEAK-PASSWORD"),
                                ControlAssessmentState.PARTIALLY_SUPPORTED, "Local check exists.", (EV,),
                                "Need the receiver's policy.", "Application owner")
    unmapped = {**plain(missing), "expected": None, "unmapped_reason": "No exact reference mapping."}
    hint = {"control_id": "V1.2.3", "kind": "declared", "state": "context_only", "locator": "not-published",
            "evidence": [{"ref": EV, "locator": "not-published", "publication": {"job": "not-published"}}]}
    docs = Documents({"flows": [{"id": FLOW, "attributes": {"boundary_controls": [hint]}}]},
                     {"threats": [{"id": THREAT, "stride": "tampering", "flow_ids": [FLOW], "title": "Scope check",
                                   "question": "Which checks are established?", "control_assessments": [partial, missing],
                                   "mitigation": {"state": "not_examined", "evidence": []}},
                                  {"id": "threat:" + "6" * 16, "title": "Unmapped question", "flow_ids": [],
                                   "question": "What is still unknown?", "control_assessments": [unmapped],
                                   "mitigation": {"state": "not_examined", "evidence": []}}]},
                     {"references": [{"ref": EV}]}, {})
    _, shard_ref, manifest, count = publish_threat_model_observations(
        attempt.unit_context(PUBLISH), docs, [{"detail": "synthetic partial coverage"}])
    assert count == 2  # Assessments and hints are not additional scanner leads.
    run = attempt.run_root
    operator = OperatorMcpAdapter(run.parent, RUN_ID)
    assert rpc(operator, subject=FLOW)["result"]["structuredContent"]["code"] == "accepted_manifest_unavailable"
    handoff = run / "data/jobs/fixture/attempts" / ATTEMPT_ID / "handoff.json"
    write_fixture_handoff(run, handoff, {"job_id": "fixture", "source_fingerprint": SNAPSHOT,
                                         "artifacts": [manifest, shard_ref], "outputs": {}})
    atomic_json(run / "data/indices/accepted.json", {
        "schema": "appsec-review/accepted-index-set/1", "run_id": RUN_ID,
        "handoff_path": handoff.relative_to(run).as_posix(), "handoff_sha256": file_sha256(handoff),
        "manifest_path": manifest["path"], "manifest_sha256": manifest["sha256"]})
    core = RetrievalCore(run.parent, RUN_ID)
    direct = core.query_dfd_controls(subject=THREAT)
    first = rpc(operator, subject=FLOW, limit=1)["result"]["structuredContent"]
    cursor = first["pagination"]["next_cursor"]
    assert cursor and first["index_manifest"]["sha256"] == manifest["sha256"]
    assert "synthetic partial coverage" in first["coverage_gaps"]
    assert rpc(operator, subject=OTHER, limit=1, cursor=cursor)["result"]["isError"]
    last = rpc(operator, subject=FLOW, limit=1, cursor=cursor)["result"]["structuredContent"]
    assert last["pagination"]["next_cursor"] is None
    rows = first["results"] + last["results"]
    assert rows == direct["results"] and len(rows) == 2
    assert sorted((r["payload"] for r in rows), key=lambda r: r["expected"]["requirement_id"]) == [
        {"schema": "appsec-review/dfd-control-lookup/1", "view": "assessment", "authority": "routing_context",
         "threat_id": THREAT, "flow_ids": [FLOW], **plain(a), "unmapped_reason": None} for a in (missing, partial)]
    unmapped_row, = core.query_dfd_controls(subject="threat:" + "6" * 16)["results"]
    assert {k: unmapped_row["payload"][k] for k in unmapped} == unmapped
    context, = rpc(operator, subject=FLOW, view="boundary_context")["result"]["structuredContent"]["results"]
    assert context["payload"] == {"schema": "appsec-review/dfd-control-lookup/1", "view": "boundary_context",
                                  "authority": "routing_context", "flow_id": FLOW, "state": "context_only",
                                  "control_id": "V1.2.3", "kind": "declared", "context_evidence_refs": [EV]}
    absent = core.query_dfd_controls(subject=OTHER)
    assert not absent["results"] and absent["coverage_gaps"]
    denied = RetrievalCore(run.parent, RUN_ID, shard_filter=lambda _: False).query_dfd_controls(subject=THREAT)
    assert not denied["results"] and denied["coverage_gaps"] == ["accepted DFD control lookup projection is unavailable"]


@pytest.mark.parametrize("params", [{}, {"subject": "../target"}, {"subject": THREAT, "view": "boundary_context"},
                                    {"subject": FLOW, "limit": 101}, {"subject": FLOW, "path": "a.c"}])
def test_operator_rejects_missing_or_invalid_scope_before_opening_run(tmp_path, params):
    assert rpc(OperatorMcpAdapter(tmp_path, RUN_ID), **params)["error"]["code"] == -32602
