"""Two succeeded receipts of one cell in one folder: every reader follows the recorded attempt.

A step that is repeated after a memory fault asks a question again when the answer of the first try has
no request check. Its cell folder then holds ``attempt-1.json`` and ``attempt-2.json``, both succeeded.
"""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.job_inference_security_review import audit, chains
from appsec_review.jobs.job_openvex_export import inputs
from appsec_review.reporting.benchmark_evidence import Attempt, Evidence, blue_counts, sha256
from appsec_review.review import attack_chains as policy
from appsec_review.review.cells import RECEIPT_SCHEMA
from appsec_review.review.decision_audit import contracts as c
from appsec_review.review.decision_audit.projection import project
from appsec_review.review.decision_audit.reader import REVIEW_JOB, _authority_sources, _BoundReader, _cell_receipt
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.ledger import Projection
from appsec_review.review.models import CellRecord, CellStatus, IntegrityError, Lane
from appsec_review.storage import atomic_json, canonical_json, file_sha256
from tests.openvex_input_support import AcceptedInputDisk
from tests.unit.review_decision_audit_consumers import helpers as consumed
from tests.unit.review_decision_audit_producer import helpers as produced


def test_the_audit_publisher_reads_the_receipt_and_the_check_of_the_recorded_attempt(tmp_path, monkeypatch):
    f = produced.fixture(tmp_path, verifier_attempt=2)
    folder = f"{produced.CELLS}/{produced.VERIFIER}"
    second = f.inputs.receipts[produced.VERIFIER].value
    earlier = {"proposed_relations": [], "note": "the answer of the killed try"}
    produced.document(f.root, f"{folder}/attempt-1.json", {
        **second, "attempt": 1, "attempt_id": f"{produced.VERIFIER}/attempt-1",
        "result": earlier, "result_sha256": sha256_hex(earlier)})
    produced.document(f.root, f"{folder}/independence-attempt-1.json", {
        **f.inputs.request_checks[produced.VERIFIER].value, "attempt": 1, "contains_forbidden_marker": True})
    seen = []
    monkeypatch.setattr(audit, "project", lambda given, **options: seen.append(given) or project(given, **options))

    f.publish()

    assert seen[0].receipts[produced.VERIFIER].source.path == f"{folder}/attempt-2.json"
    assert seen[0].receipts[produced.VERIFIER].value["result"] == {"proposed_relations": []}
    assert seen[0].request_checks[produced.VERIFIER].source.path == f"{folder}/independence-attempt-2.json"
    assert seen[0].request_checks[produced.VERIFIER].value["contains_forbidden_marker"] is False


def test_the_audit_reader_admits_only_the_recorded_attempt(tmp_path):
    fixture = consumed.Fixture(tmp_path)                       # writes the succeeded attempt-1.json
    folder = f"data/jobs/{REVIEW_JOB}/cells/cell-1"
    cell = fixture.projection["cells"]["cell-1"][0]
    first = {"path": f"{folder}/attempt-1.json", "sha256": cell["receipt_sha256"]}
    second = fixture.write(f"{folder}/attempt-2.json", {
        "schema": RECEIPT_SCHEMA, "cell_id": "cell-1", "attempt": 2, "status": "succeeded"}, pin=False)
    cell.update(attempts=2, receipt_sha256=second["sha256"])
    checks = {n: fixture.write(f"{folder}/independence-attempt-{n}.json", {"cell_id": "cell-1", "attempt": n}, pin=False)
              for n in (1, 2)}

    def lane(name, check):
        return fixture.write(f"{fixture.attempt}/steps/lead_review/{name}.json", {
            "independence": {"claim-1": [{"verifier_cell_id": "cell-1", "audit": {"request_check": check}}]}})

    wrong = lane("wrong", checks[1])
    fixture.outputs["lead_review.teams"] = {"artifact": lane("lane", checks[2])}
    fixture.accept()
    reader = _BoundReader(fixture.root, accepted_handoff(fixture.root, REVIEW_JOB).handoff, fixture.settings)
    _authority_sources(reader, fixture.outputs, fixture.scope, fixture.projection)

    def source(ref):
        return c.SourceRef(fixture.root.name, ref["path"], ref["sha256"], consumed.link("cell-1"), (c.EvidenceUse.READ,))

    assert reader.receipts_by_cell["cell-1"] == {(second["path"], second["sha256"])}
    assert _cell_receipt(reader, source(second), "cell-1", fixture.projection)["attempt"] == 2
    assert reader.document(checks[2])["attempt"] == 2
    assert not {first["path"], checks[1]["path"]} & set(reader.pins)
    with pytest.raises(IntegrityError, match="not the accepted subject cell's receipt"):
        _cell_receipt(reader, source(first), "cell-1", fixture.projection)
    reader.independence.clear()
    with pytest.raises(IntegrityError, match="another cell"):
        _authority_sources(reader, {"lead_review.teams": {"artifact": wrong}}, fixture.scope, fixture.projection)


def test_the_chain_check_reads_the_recorded_attempt(tmp_path):
    cell_id = "cell-" + "a" * 64
    task, role, schema = chains.TASKS["composer"]
    actor = SimpleNamespace(conversation_id=cell_id, actor_id=make_id("actor", 1, {"cell_id": cell_id}),
                            provider="provider", model="model")
    folder = tmp_path / "data/jobs" / chains.JOB_ID / "cells" / cell_id
    for number in (1, 2):
        result = {"answer": number}
        atomic_json(folder / f"attempt-{number}.json", {
            "schema": RECEIPT_SCHEMA, "cell_id": cell_id, "provider": "provider", "model": "model",
            "status": "succeeded", "attempt": number, "validator_version": policy.POLICY,
            "turns": [{"request_sha256": "b" * 64}], "result": result, "result_sha256": sha256_hex(result)})
    record = CellRecord(cell_id, Lane.LEAD, "package-1", role, "general", "native", task, None,
                        CellStatus.SUCCEEDED, 2, (), file_sha256(folder / "attempt-2.json"))
    projection = Projection("c" * 64, {}, {}, (), {cell_id: (record,)})
    validated = []
    schemas = SimpleNamespace(validate=lambda name, value: validated.append((name, value)))

    receipt = chains._verify_actor_receipt(tmp_path, projection, actor, "composer", "succeeded", None, schemas)

    assert receipt["attempt"] == 2 and validated == [(schema, {"answer": 2})]
    first = folder / "attempt-1.json"
    with pytest.raises(IntegrityError, match="not its terminal cell's receipt"):
        chains._verify_actor_receipt(
            tmp_path, projection, actor, "composer", "succeeded",
            policy.Artifact(first.relative_to(tmp_path).as_posix(), file_sha256(first)), schemas)


def test_the_openvex_export_reads_the_recorded_attempt(tmp_path, monkeypatch):
    disk = AcceptedInputDisk(tmp_path, monkeypatch)
    cell_id = "cell-composer"
    folder = f"{disk.review_handoff['resolving_paths']['attempt']}/cells/{cell_id}"
    first, second = (disk.put(f"{folder}/attempt-{number}.json", {"synthetic": f"composer {number}"})
                     for number in (1, 2))
    artifact = disk.put("data/review/chains/chain.json", {"synthetic": "chain"})
    proposal = disk.put("data/review/chains/proposal.json", {"synthetic": "proposal"})
    challenge = disk.put("data/review/chains/challenge-receipt.json", {"synthetic": "challenge"})
    disk.chain_manifest["items"] = [{"artifact": artifact}]
    disk.review["attack_chain_manifest"] = disk.put(disk.chain_manifest_ref["path"], disk.chain_manifest)
    disk.projection["attack_chains"] = {"synthetic": {
        "proposal": {"composer": {"conversation_id": cell_id}, "edges": []},
        "proposal_artifact": proposal,
        "challenges": [{"actor": {"conversation_id": "cell-challenge"}, "receipt": challenge}],
        "decision": {"artifact": artifact}}}
    disk.projection["cells"] = {
        cell_id: [{"task": "chain_composer", "attempts": 2, "receipt_sha256": second["sha256"]}]}
    projection_ref = disk.put(disk.projection_ref["path"], disk.projection)
    receipt = json.loads((disk.root / disk.receipt_ref["path"]).read_bytes())
    receipt["projection_file_sha256"] = projection_ref["sha256"]
    outputs = disk.review_handoff["outputs"]
    outputs["publication.publish_claim_ledger"]["artifact"] = disk.put(disk.receipt_ref["path"], receipt)
    outputs["publication.publish_handoff"]["artifact"] = disk.put(disk.review_ref["path"], disk.review)
    reader = inputs.BoundedInputReader(disk.root, disk.settings)

    inputs._preflight_review(reader, disk.review_handoff)

    read = {ref.path for ref in reader.inventory}
    assert second["path"] in read and first["path"] not in read


def test_the_benchmark_counts_the_recorded_blue_answer_once(tmp_path):
    run = tmp_path / "run"
    base = run / "data/jobs/job_inference_security_review"
    attempt = base / "attempts/attempt_0001"
    first, second = ({"cell_id": "cell-blue", "status": "succeeded", "attempt": number,
                      "result": {"disposition": disposition}}
                     for number, disposition in ((1, "contradicts"), (2, "no_contradiction_found")))
    event = {"kind": "cell_terminal", "body": {"cell": {
        "cell_id": "cell-blue", "role": "blue_team_refuter", "status": "succeeded", "claim_id": "claim-1",
        "attempts": 2, "receipt_sha256": sha256(canonical_json(second))}}}
    refs = []
    for name, data in {
            "cells/cell-blue/attempt-1.json": canonical_json(first),
            "cells/cell-blue/attempt-2.json": canonical_json(second),
            "steps/hunt_review/tasks/teams/ledger.jsonl": canonical_json(event),
            "steps/lead_review/tasks/teams/ledger.jsonl": b"",
            "steps/adjudicate/tasks/apply_policy/adjudications.json": canonical_json({"adjudications": [
                {"claim_id": "claim-1", "state": "confirmed", "counted_relation_ids": [], "predicates": []}]}),
    }.items():
        path = attempt / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        refs.append({"path": path.relative_to(run).as_posix(), "sha256": sha256(data)})
    handoff = canonical_json({"run_id": run.name, "status": "ACCEPTED", "job_id": base.name, "target_snapshot": "b" * 64,
                              "attempt_id": attempt.name, "artifacts": refs})
    (attempt / "handoff.json").write_bytes(handoff)
    (base / "latest.json").write_bytes(canonical_json({
        "handoff_path": (attempt / "handoff.json").relative_to(run).as_posix(),
        "attempt_id": attempt.name, "handoff_sha256": sha256(handoff)}))

    counts = blue_counts([{"class": "false_positive", "claims": [{"claim_id": "claim-1"}]}],
                         Attempt(Evidence(run), base.name))

    assert counts["false_challenged"] == [0, 1]
