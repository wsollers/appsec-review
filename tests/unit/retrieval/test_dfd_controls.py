"""Synthetic publish -> accepted index -> Python and operator JSON-RPC. No target or model."""
from dataclasses import replace
import json

import pytest

from appsec_review.jobs.job_threat_model_generation.observations import publish_threat_model_observations
from appsec_review.mcp.operator import OperatorMcpAdapter
from appsec_review.mcp.stdio import dispatch
from appsec_review.retrieval import IndexIdentity, RetrievalCore, write_manifest
from appsec_review.retrieval import dfd_guidance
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


def _accept(run, shard_ref, manifest):
    handoff = run / "data/jobs/fixture/attempts" / ATTEMPT_ID / "handoff.json"
    write_fixture_handoff(run, handoff, {"job_id": "fixture", "source_fingerprint": SNAPSHOT,
                                         "artifacts": [manifest, shard_ref], "outputs": {}})
    atomic_json(run / "data/indices/accepted.json", {
        "schema": "appsec-review/accepted-index-set/1", "run_id": RUN_ID,
        "handoff_path": handoff.relative_to(run).as_posix(), "handoff_sha256": file_sha256(handoff),
        "manifest_path": manifest["path"], "manifest_sha256": manifest["sha256"]})


def test_accepted_control_rows_page_by_exact_flow_or_threat_without_promoting_boundary_context(tmp_path):
    attempt = SyntheticAttempt(tmp_path)
    ref = ExpectedControl("synthetic-release", "5" * 64, "V1.2.3", "FM-TEST")
    missing = ControlAssessment(ref, ControlAssessmentState.CANNOT_VERIFY, None, (), "Need deployment settings.",
                                "Deployment owner")
    partial = ControlAssessment(replace(ref, requirement_id="V1.2.4", failure_mode="FM-TEST-ALTERNATE"),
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
    index, shard_ref, manifest, count = publish_threat_model_observations(
        attempt.unit_context(PUBLISH), docs, [{"detail": "synthetic partial coverage"}])
    assert count == 2  # Assessments and hints are not additional scanner leads.
    run = attempt.run_root
    operator = OperatorMcpAdapter(run.parent, RUN_ID)
    assert rpc(operator, subject=FLOW)["result"]["structuredContent"]["code"] == "accepted_manifest_unavailable"
    _accept(run, shard_ref, manifest)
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
        {"schema": "appsec-review/dfd-control-lookup/2", "view": "assessment", "authority": "routing_context",
         "threat_id": THREAT, "flow_ids": [FLOW], **plain(a), "unmapped_reason": None} for a in (missing, partial)]
    unmapped_row, = core.query_dfd_controls(subject="threat:" + "6" * 16)["results"]
    assert {k: unmapped_row["payload"][k] for k in unmapped} == unmapped
    context, = rpc(operator, subject=FLOW, view="boundary_context")["result"]["structuredContent"]["results"]
    assert context["payload"] == {"schema": "appsec-review/dfd-control-lookup/2", "view": "boundary_context",
                                  "authority": "routing_context", "flow_id": FLOW, "state": "context_only",
                                  "control_id": "V1.2.3", "kind": "declared", "context_evidence_refs": [EV]}
    absent = core.query_dfd_controls(subject=OTHER)
    assert not absent["results"] and absent["coverage_gaps"]
    denied = RetrievalCore(run.parent, RUN_ID, shard_filter=lambda _: False).query_dfd_controls(subject=THREAT)
    assert not denied["results"] and denied["coverage_gaps"] == ["accepted DFD control lookup projection is unavailable"]
    legacy = run / "data/indices/manifests/legacy.json"
    write_manifest(legacy, run_id=RUN_ID, target_snapshot=SNAPSHOT, target_root=tmp_path,
                   indexes=[IndexIdentity(**{**index, "producer": {**index["producer"],
                                             "dfd_controls_schema": "appsec-review/dfd-control-lookup/1"}})])
    withheld = RetrievalCore(run.parent, RUN_ID, manifest_path=legacy, manifest_sha256=file_sha256(legacy))
    old_rows = withheld.find(kind="tool_observation", indexes=["observations"])
    assert not old_rows["results"] and any("legacy DFD observation shard withheld" in gap for gap in old_rows["coverage_gaps"])


@pytest.mark.parametrize("params", [{}, {"subject": "../target"}, {"subject": THREAT, "view": "boundary_context"},
                                    {"subject": FLOW, "limit": 101}, {"subject": FLOW, "path": "a.c"}])
def test_operator_rejects_missing_or_invalid_scope_before_opening_run(tmp_path, params):
    assert rpc(OperatorMcpAdapter(tmp_path, RUN_ID), **params)["error"]["code"] == -32602


def test_only_exact_pinned_public_guidance_survives_redaction_over_both_routes(tmp_path, monkeypatch):
    directory = tmp_path / "installed"
    directory.mkdir()
    source = json.loads((dfd_guidance._DIRECTORY / "threat-templates.json").read_text())
    roles = {"receive-operation-permission": "Protocol maintainer (token=public-role-01)",
             "rpc-method-authorization": "RPC service maintainer (token=public-role-02)",
             "auth-verify-credential-spoofing": "Credential maintainer (token=public-role-03)"}
    templates = [t for t in source["templates"] if t["template_id"] in roles]
    assert len(templates) == len(roles)
    template_path, crosswalk_path = directory / "threat-templates.json", directory / "threat-crosswalk.json"
    atomic_json(template_path, {"schema": source["schema"], "templates": templates, "element_templates": []})
    ref = ExpectedControl("synthetic-release", "5" * 64, "V8.2.1", "FM-AUTHZ-ABSENT")
    refs = {k: ref for k in roles}
    refs["auth-verify-credential-spoofing"] = replace(ref, requirement_id="V9.1.2", failure_mode="FM-AKIA0000000000000001")
    crosswalk = {"schema": "appsec-review/threat-crosswalk/1",
                 "control_release": {"release": ref.release, "sha256": ref.release_sha256},
                 "templates": {k: {"control_selection": {"supplier_role": v, "requirements": {
                     refs[k].requirement_id: [refs[k].failure_mode]}}} for k, v in roles.items()}}
    atomic_json(crosswalk_path, crosswalk)
    pins = {"threat_templates_sha256": file_sha256(template_path), "crosswalk_sha256": file_sha256(crosswalk_path)}
    monkeypatch.setattr(dfd_guidance, "_DIRECTORY", directory)
    threats = []
    for i, t in enumerate(templates):
        tid = t["template_id"]
        missing = f"For {FLOW}: {' '.join(t['obligations'])}"
        assessment = ControlAssessment(refs[tid], ControlAssessmentState.CANNOT_VERIFY, None, (), missing, roles[tid])
        threats.append({"id": f"threat:{i:016x}", "template_id": tid, "title": "Scope check",
                        "question": t["question"], "flow_ids": [FLOW], "control_assessments": [plain(assessment)]})
    # A real pin and matching template identity do not authorize a producer-supplied role, proof or request.
    private = "Authorization: Bearer fixture-not-public"
    forged = ControlAssessment(refs[threats[0]["template_id"]], ControlAssessmentState.PARTIALLY_SUPPORTED,
                               private, (EV,), private, private)
    threats.append({**threats[0], "id": THREAT, "control_assessments": [
        plain(forged), plain(replace(forged, expected=replace(forged.expected, failure_mode="FM-AKIA0000000000000002")))]})
    attempt = SyntheticAttempt(tmp_path)
    _, shard, manifest, _ = publish_threat_model_observations(attempt.unit_context(PUBLISH), Documents(
        {"flows": []}, {"origin": {"reference_data": pins}, "threats": threats}, {"references": [{"ref": EV}]}, {}), [])
    run = attempt.run_root
    _accept(run, shard, manifest)
    core, operator = RetrievalCore(run.parent, RUN_ID), OperatorMcpAdapter(run.parent, RUN_ID)
    for threat in threats[:-1]:
        row, = rpc(operator, subject=threat["id"])["result"]["structuredContent"]["results"]
        assert core.query_dfd_controls(subject=threat["id"])["results"] == [row]
        assert row["payload"]["missing_fact"] == threat["control_assessments"][0]["missing_fact"]
        assert row["payload"]["supplier_role"] == roles[threat["template_id"]]
        assert row["payload"]["expected"] == plain(refs[threat["template_id"]])
    assert not core.find(kind="document_record", indexes=["observations"])["results"]
    assert not core.search(query=FLOW, indexes=["observations"], kinds=["document_record"])["results"]
    assert not core.find(name=ref.failure_mode, indexes=["observations"])["results"]
    generic = core.query_observations(shard="threat-model-stride")["results"]
    assert len(generic) == len(threats)
    assert ref.failure_mode not in json.dumps(generic) and "partially_supported" not in json.dumps(generic)
    unsafe = core.query_dfd_controls(subject=THREAT)
    assert private not in json.dumps(unsafe) and unsafe["coverage_gaps"]
    assert {r["payload"]["expected"]["failure_mode"] for r in unsafe["results"]} == {
        forged.expected.failure_mode, "<redacted>"}
    assert all(r["payload"][k] == "<redacted>" for r in unsafe["results"]
               for k in ("established", "missing_fact", "supplier_role"))

    # Installing different operator wording for the SAME ASVS release must not rewrite the old run.
    rotated = tmp_path / "replacement"
    rotated.mkdir()
    (rotated / template_path.name).write_bytes(template_path.read_bytes())
    crosswalk["templates"]["rpc-method-authorization"]["control_selection"]["supplier_role"] = "Replacement owner"
    atomic_json(rotated / crosswalk_path.name, crosswalk)
    monkeypatch.setattr(dfd_guidance, "_DIRECTORY", rotated)
    altered = core.query_dfd_controls(subject=FLOW)
    assert "Replacement owner" not in json.dumps(altered)
    assert all(r["payload"]["supplier_role"] == "<redacted>" for r in altered["results"])
    assert any("consult this attempt's threat-model.json" in gap for gap in altered["coverage_gaps"])
