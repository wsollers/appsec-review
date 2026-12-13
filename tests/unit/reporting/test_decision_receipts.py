"""Inert accepted publications; no workers, target, retrieval, or review execution."""
import hashlib
import json
from pathlib import Path

import pytest

from appsec_review.reporting.decision_receipts import receipt_summary
from appsec_review.reporting.smoke_score import REVIEW_JOB, RunData, SmokeScoreError
from appsec_review.review.evidence_obligations import (
    LANE_OBLIGATIONS_SCHEMA, OBLIGATION_POLICY_VERSION, CoverageReceiptRef,
    EvidenceObligation, ObligationReasonCode, ObligationResolution, ObligationState,
    RequiredEvidenceClass, compute_obligation_id, obligation_json,
)
from appsec_review.review.ledger import EvidenceRequestOutcome, LedgerWriter, canonical_key
from appsec_review.review.models import Claim, Lane, Predicate, SecurityPredicate
from appsec_review.review.warrants import (
    WARRANT_RULE_VERSION, WARRANT_SCHEMA, SubjectBinding, compute_warrant_id,
)
from appsec_review.runtime.artifacts import INSTANCE_STATUS_SCHEMA
from appsec_review.storage.atomic import canonical_json

_CLAIM = "claim-" + "a" * 64
_ENTITY = "asr:source_file:" + "b" * 64
_OBLIGATION = "evob-" + "c" * 64
_PRIVATE = "private question or worker text"


def _write(path: Path, document) -> str:
    payload = document if isinstance(document, bytes) else canonical_json(document)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    path.chmod(0o444)
    return hashlib.sha256(payload).hexdigest()


def _attempt(root: Path) -> Path:
    instance = root / "jobs" / REVIEW_JOB / "default"
    attempt = instance / "attempt_0002"
    _write(attempt / "status.json", {
        "schema": INSTANCE_STATUS_SCHEMA, "run_id": root.name, "job_id": REVIEW_JOB,
        "instance": "default", "attempt_id": attempt.name, "terminal_status": "SUCCEEDED",
    })
    (instance / "current").symlink_to(attempt.name)
    return attempt


def _ledger(root: Path, *, bound=True, broken_chain=False) -> Path:
    attempt = _attempt(root)
    path = attempt / "teams" / "lead_review" / "ledger.jsonl"
    writer = LedgerWriter(path, "lead_review.teams")
    writer.propose_claim(Claim(_CLAIM, Lane.LEAD, "package", (_ENTITY,), None,
                               SecurityPredicate.OTHER, (), _PRIVATE))
    for digit in ("2", "1"):
        request = "evreq-" + digit * 64
        identity = _OBLIGATION if bound else None
        writer.open_request(request, _CLAIM, Predicate.AFFECTED_CONSTRUCT, "other",
                            question=_PRIVATE, obligation_id=identity)
        repeated = digit == "1"
        writer.close_request(request, _CLAIM,
                             EvidenceRequestOutcome.SUPERSEDED if repeated else EvidenceRequestOutcome.UNSATISFIED,
                             reason=_PRIVATE, obligation_id=identity,
                             reason_code="superseded_by_obligation" if repeated else "evidence_unavailable",
                             superseded_by=identity if repeated else None)
    events = writer.events
    if broken_chain:
        events[1]["prev_event_sha256"] = "0" * 64
    out = attempt / "out"
    payload = b"".join(map(canonical_json, sorted(events, key=canonical_key)))
    digest = _write(out / "claim_ledger" / "claim-ledger.jsonl", payload)
    _write(out / "claim_ledger" / "ledger-head-receipt.json", {
        "schema": "appsec-review/claim-ledger-head/1", "events": len(events), "ledger_sha256": digest,
    })
    for lane in ("lead", "hunt"):
        rows = events if lane == "lead" else ()
        shard = attempt / "teams" / f"{lane}_review" / "ledger.jsonl"
        _write(out / "review_cells" / f"{lane}-lane.json", {
            "schema": "appsec-review/inference-review-lane/1", "lane": lane,
            "counts": {"evidence_requests_fulfilled": 88, "gaps": 0},
            "ledger_shard": {"stream": f"{lane}_review.teams", "events": len(rows),
                             "path": shard.relative_to(root).as_posix(),
                             "sha256": hashlib.sha256(b"".join(map(canonical_json, rows))).hexdigest()},
        })
    return attempt


def test_accepted_stream_reconstitutes_one_question_not_two_successes(tmp_path):
    attempt = _ledger(tmp_path)
    _write(attempt.parent / "attempt_0001" / "out" / "review_cells" / "lead-lane.json", b"not usable")
    run = RunData(tmp_path)
    report = receipt_summary(run)
    assert report["available"] and report["partial"]
    assert any("lead: transport references unavailable" in gap for gap in report["gaps"])
    assert report["lanes"]["lead"] == {
        "original_requests": 2, "obligations": 1, "coalesced_repeats": 1,
        "outcomes": {"unsatisfied": 1}, "reasons": {"evidence_unavailable": 1}, "warrant_outcomes": None,
        "transport": None,
    }
    assert report["lanes"]["hunt"]["original_requests"] == 0
    assert _PRIVATE not in json.dumps(report)
    assert all("attempt_0002" in path and "/teams/" not in path for path in run.evidence)


def test_no_publication_unsealed_lane_and_legacy_request_are_not_zero(tmp_path):
    absent = receipt_summary(RunData(tmp_path))
    assert not absent["available"] and absent["gaps"] and not absent["lanes"]
    attempt = _ledger(tmp_path, bound=False)
    hunt = attempt / "out" / "review_cells" / "hunt-lane.json"
    hunt.chmod(0o644)
    hunt.write_bytes(b"do not read")
    run = RunData(tmp_path)
    report = receipt_summary(run)
    assert report["available"] and report["partial"] and "hunt" not in report["lanes"]
    assert run.rel(hunt) not in run.evidence
    lead = report["lanes"]["lead"]
    assert lead["original_requests"] == 2
    assert lead["obligations"] is lead["coalesced_repeats"] is lead["outcomes"] is None
    assert any("canonical" in gap for gap in run.gaps)


def test_ledger_over_bound_is_not_opened_or_counted_as_empty(tmp_path, monkeypatch):
    attempt = _ledger(tmp_path)
    monkeypatch.setattr("appsec_review.reporting.decision_receipts.MAX_LEDGER_BYTES", 1)
    run = RunData(tmp_path)
    report = receipt_summary(run)
    assert not report["available"] and report["gaps"]
    assert run.rel(attempt / "out" / "claim_ledger" / "claim-ledger.jsonl") not in run.evidence
    assert any("read bound" in gap for gap in run.gaps)


@pytest.mark.parametrize("corruption", ["chain", "ledger", "attempt"])
def test_inconsistent_publication_fails_closed(tmp_path, corruption):
    attempt = _ledger(tmp_path, broken_chain=corruption == "chain")
    if corruption == "ledger":
        ledger = attempt / "out" / "claim_ledger" / "claim-ledger.jsonl"
        ledger.chmod(0o644)
        _write(ledger, ledger.read_bytes().replace(b"\n", b" \n"))
    elif corruption == "attempt":
        status = attempt / "status.json"
        status.chmod(0o644)
        _write(status, {**json.loads(status.read_bytes()), "attempt_id": "attempt_0001"})
    with pytest.raises(SmokeScoreError):
        receipt_summary(RunData(tmp_path))


def _obligation(digit, *refs):
    binding = SubjectBinding((_ENTITY,))
    question = f"{_PRIVATE} {digit}"
    identity = dict(claim_id=_CLAIM, predicate=Predicate.AFFECTED_CONSTRUCT, subject_binding=binding,
                    anchors=(_ENTITY,), scope_ceiling="package", requested_kind="other",
                    canonical_question=question)
    obligation = EvidenceObligation(
        **identity, obligation_id=compute_obligation_id(**identity), origin_request_ids=("evreq-" + digit * 64,),
        question=question, requested_specialist=None, origin_cell_ids=(), round_opened=0,
        required_evidence_class=RequiredEvidenceClass.SCOPED_DIRECT_EVIDENCE, admissible_producer_ids=(),
        completeness_required=True, state=ObligationState.UNSATISFIED,
        resolution=ObligationResolution((), (), (), 1, OBLIGATION_POLICY_VERSION,
                                        ObligationReasonCode.NO_DECISIVE_EVIDENCE),
        coverage_receipt_refs=refs,
    )
    return obligation_json(obligation)


def _ref(root, attempt, lane, name, schema, items, **extra):
    path = attempt / "teams" / f"{lane}_review" / name
    digest = _write(path, dict(schema=schema, lane=lane, count=len(items), items=items, **extra))
    return {"schema": schema, "count": len(items), "path": path.relative_to(root).as_posix(), "sha256": digest}


def _publish_obligations(root, attempt, lane, items, **extra):
    ref = _ref(root, attempt, lane, "evidence-obligations.json", LANE_OBLIGATIONS_SCHEMA,
               items, policy_version=OBLIGATION_POLICY_VERSION)
    _write(attempt / "out" / "review_cells" / f"{lane}-lane.json", {
        "schema": "appsec-review/inference-review-lane/1", "lane": lane, "evidence_obligations": ref, **extra,
    })


def test_sealed_documents_keep_delivery_separate_from_warrant_and_semantic_outcome(tmp_path):
    attempt = _attempt(tmp_path)
    delivered = CoverageReceiptRef(_PRIVATE, "a" * 64, delivery_state="delivered")
    denied = CoverageReceiptRef("another", "b" * 64, delivery_state="denied")
    obligation = _obligation("1", delivered, denied, delivered)
    body = {
        "claim_id": _CLAIM, "relation_id": "evrel-" + "e" * 64, "predicate": "affected_construct",
        "requested_relation": "qualifies", "effective_relation": "qualifies",
        "subject_binding": obligation["subject_binding"], "basis": "structured_presence",
        "evidence_refs": [{"entity_id": _ENTITY, "entity_kind": "source_file", "shard_id": "fixture",
                           "content_sha256": "a" * 64, "locator": _PRIVATE, "retrieval_receipt_sha256": None}],
        "rule": WARRANT_RULE_VERSION, "result": "qualified", "reason_code": "qualifying_observation",
        "coverage": "incomplete_facts",
    }
    warrant = {"schema": WARRANT_SCHEMA, "warrant_id": compute_warrant_id(body), **body}
    ref = _ref(tmp_path, attempt, "lead", "warrants.json", "appsec-review/lane-predicate-warrants/1",
               [warrant], rule=WARRANT_RULE_VERSION)
    _publish_obligations(tmp_path, attempt, "lead", [obligation, _obligation("2")], warrants=ref)
    report = receipt_summary(RunData(tmp_path))
    assert report["partial"] and _PRIVATE not in json.dumps(report)
    lead = report["lanes"]["lead"]
    assert lead["outcomes"] == {"unsatisfied": 2}
    assert lead["transport"] == {
        "states": {"delivered": 1, "denied": 1}, "obligations_with_refs": 1, "obligations_without_refs": 1,
    }
    assert lead["warrant_outcomes"] == {"qualified": 1}
    path = attempt / "teams" / "lead_review" / "warrants.json"
    path.chmod(0o644)
    _write(path, {})
    with pytest.raises(SmokeScoreError):
        receipt_summary(RunData(tmp_path))


def test_empty_sealed_reference_set_differs_from_unsealed_document(tmp_path):
    attempt = _ledger(tmp_path)
    lane = attempt / "out" / "review_cells" / "hunt-lane.json"
    original = json.loads(lane.read_bytes())
    lane.chmod(0o644)
    _publish_obligations(tmp_path, attempt, "hunt", [], ledger_shard=original["ledger_shard"])
    report = receipt_summary(RunData(tmp_path))
    assert report["lanes"]["hunt"]["transport"] == {
        "states": {}, "obligations_with_refs": 0, "obligations_without_refs": 0,
    }
    path = attempt / "teams" / "hunt_review" / "evidence-obligations.json"
    path.chmod(0o644)
    path.write_bytes(b"do not read")
    run = RunData(tmp_path)
    report = receipt_summary(run)
    assert report["lanes"]["hunt"]["transport"] is None and run.rel(path) not in run.evidence
    assert any("hunt: transport references unavailable" in gap for gap in report["gaps"])
    path.chmod(0o444)
    with pytest.raises(SmokeScoreError, match="SHA-256 mismatch"):
        receipt_summary(RunData(tmp_path))


@pytest.mark.parametrize("conflict", ["state", "semantic", "canonical", "obligation", "lane"])
def test_receipt_cannot_change_facts_or_binding(tmp_path, conflict):
    attempt = _attempt(tmp_path)
    ref = CoverageReceiptRef("receipt", "a" * 64, delivery_state="delivered")
    items = [_obligation("1", ref)]
    if conflict == "state":
        items = [_obligation("1", ref, CoverageReceiptRef("receipt", "a" * 64, delivery_state="empty"))]
    elif conflict == "semantic":
        items[0]["coverage_receipt_refs"][0]["semantic_resolution"] = "satisfied"
    elif conflict == "canonical":
        items[0]["coverage_receipt_refs"][0]["canonical_request_id"] = _obligation("2")["obligation_id"]
    elif conflict == "obligation":
        items.append(_obligation("2", ref))
    else:
        _publish_obligations(tmp_path, attempt, "hunt", [_obligation("2", ref)])
    _publish_obligations(tmp_path, attempt, "lead", items)
    with pytest.raises(SmokeScoreError):
        receipt_summary(RunData(tmp_path))
