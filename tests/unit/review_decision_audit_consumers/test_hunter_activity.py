import json
from pathlib import Path

import pytest

from appsec_review.guidance.compose import compose_selected_bundle, pin_bundle, render_prompt
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.review import hunter_activity
from appsec_review.review.capability import share_entity_sets
from appsec_review.review.cells import run_cell
from appsec_review.review.decision_audit.query import Query, execute
from appsec_review.review.identity import sha256_hex
from appsec_review.review.labels import LabelTable
from appsec_review.review.models import IntegrityError
from tests.review.test_cells import FakeCore, ScriptedInfer, capability, spec
from .helpers import Fixture


def test_one_hunter_resolves_pinned_task_and_only_its_retry_chain(tmp_path):
    job, role, task = "job_inference_security_review", "hypothesis_hunter", "sink_up"
    root = tmp_path / "run-1"
    core = FakeCore()
    core.manifest_sha256 = sha256_hex({"run_id": root.name, "target_snapshot": "target-1", "indexes": []})
    bundle = compose_selected_bundle(Path(__file__).resolve().parents[3], job=job, role=role, sections=[
        {"name": "role", "id": role, "text": "private generic role section"},
        {"name": "task", "id": task, "text": "Review the assigned component."}])
    pin_bundle(root, bundle)
    package = {"package_id": "package-1", "scope": {"component_id": "component:0001"}}
    cap = capability(run_id=root.name, manifest_sha256=core.manifest_sha256, package_sha256=sha256_hex(package))
    cell = spec(manifest_sha256=cap.manifest_sha256, package_sha256=cap.package_sha256, task=task,
                guidance_bundle_sha256=bundle["sha256"], guidance_text=render_prompt(bundle))
    answer = {"schema": "appsec-review/red-discovery-result/1", "result_status": "partial",
              "package": {"basis_sha256": cell.package_sha256}, "round_id": "0", "role": role,
              "gaps": [{"local_id": "g1", "kind": "missing", "scope": "package", "reason": "private reason"}],
              **{key: [] for key in ("proposals", "lead_accounting", "proof_obligations", "taint_paths",
                                     "chain_seeds", "evidence_requests", "evidence_refs")}}
    schemas = SchemaSet(Path(__file__).resolve().parents[3] / SCHEMA_DIRECTORY)
    outcome = run_cell(cell, infer=ScriptedInfer(TimeoutError(), {"action": "final", "result": answer}),
                       core=core, capability=cap, receipts_root=root / "data" / "jobs" / job / "cells",
                       validate_final=lambda doc: schemas.errors("red-discovery-result", doc), max_attempts=2)
    identity = outcome.record.cell_id
    fixture = Fixture(tmp_path, hunter_record=outcome.record)
    assignment = assigned = hunter_activity.assignment(cell, cap, package, {}, bundle, configured=False)
    ref = fixture.write(fixture.attempt + "/steps/packages/package.json", package)
    fixture.outputs["packages.assemble_hunt_packages"] = {"artifact": fixture.write(
        fixture.attempt + "/steps/packages/hunt.json", {"packages": [{**ref, "package_id": cell.package_id}]})}
    lane_path = fixture.attempt + "/steps/hunt_review/lane.json"
    query = Query("hunter_activity", cell_id=identity)
    fixture.outputs["hunt_review.teams"] = {"artifact": fixture.write(lane_path, {"capabilities": []})}
    fixture.accept()
    legacy = execute(fixture.load(hunter_cell=identity), query)
    assert legacy["available"] is False and legacy["unavailable_reason"] == "legacy_unrecorded" and legacy["total"] is None
    fixture.outputs["hunt_review.teams"] = {"artifact": fixture.write(lane_path, {
        "capabilities": [{**cap.to_json(), "cell_id": identity}],
        "hunter_assignments": {identity: {**assigned, "reused": False}}})}
    fixture.accept()
    audit = fixture.load(hunter_cell=identity)
    first = execute(audit, query, limit=1)
    assigned, = first["records"]
    assert assigned["task_instruction"] == "Review the assigned component."
    assert assigned["package"]["sha256"] == cap.package_sha256 and assigned["selection_origin"] == "unknown"
    events = execute(audit, query)["records"]
    assert [(e["attempt"], e["stop_reason"]) for e in events if e["event"] == "finished"] == [
        (1, "provider_timeout"), (2, "validated_final")]
    assert events[-1]["disposition"] == "missing_evidence" and events[-1]["reported_gaps"] == {"missing": 1}
    assert "private" not in json.dumps(events)
    assert execute(audit, query, cursor=first["next_cursor"], limit=1)["records"] == events[1:2]
    capabilities, entity_sets = share_entity_sets([{**cap.to_json(), "cell_id": identity}])
    lane = {"capabilities": capabilities, "hunter_assignments": {identity: {**assignment, "reused": False}}}
    fixture.outputs["hunt_review.teams"] = {"artifact": fixture.write(lane_path, {**lane, "entity_sets": entity_sets})}
    fixture.accept()
    shared = execute(fixture.load(hunter_cell=identity), query)["records"]
    assert [{**row, "source": None} for row in shared] == [{**row, "source": None} for row in events]
    fixture.outputs["hunt_review.teams"] = {"artifact": fixture.write(lane_path, {
        **lane, "entity_sets": {digest: ["asr:component:" + "0" * 64] for digest in entity_sets}})}
    fixture.accept()
    with pytest.raises(IntegrityError, match="failed its hash check"):
        fixture.load(hunter_cell=identity)
    fixture.outputs["hunt_review.teams"] = {"artifact": fixture.write(lane_path, {**lane, "entity_sets": entity_sets})}
    fixture.accept()
    outcome.receipt_paths[0].write_bytes(b"{}")
    with pytest.raises(IntegrityError, match="hash changed"):
        fixture.load(hunter_cell=identity)


def test_the_group_of_context_entries_that_a_hunter_expands_is_recorded():
    labels = LabelTable({})
    grant = capability(tools=("find", "expand"))
    for asked, omitted in (({"label": "U12"}, 0), ({"files": "U12", "offset": 40}, 0), ({"label": "S99"}, 1)):
        recorded = hunter_activity.safe_parameters({"tool": "expand", "parameters": asked}, grant, labels, set())
        assert recorded["omitted"] == omitted and (omitted or recorded["parameters"] == asked)
