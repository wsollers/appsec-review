"""Offline counts of recorded review requests and transport references, never inferred success."""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from appsec_review.jobs.artifacts import CLAIM_LEDGER, REVIEW_CELLS
from appsec_review.reporting.smoke_score import (
    MAX_JSON_BYTES, MAX_LEDGER_BYTES, REVIEW_JOB, RunData, SmokeScoreError,
)
from appsec_review.review.evidence_obligations import (
    LANE_OBLIGATIONS_SCHEMA, OBLIGATION_POLICY_VERSION, CoverageReceiptRef, ObligationReasonCode,
    obligation_from_json,
)
from appsec_review.review.ledger import (
    EvidenceRequestOutcome, EvidenceRequestView, Projection, project, verify_events,
)
from appsec_review.review.models import IntegrityError, Lane
from appsec_review.review.warrants import WARRANT_RULE_VERSION, warrant_from_json
from appsec_review.runtime.artifacts import (
    COMPLETED_TERMINAL_STATUSES, INSTANCE_STATUS_SCHEMA, MAX_STATUS_JSON_BYTES, resolve_current_attempt,
)
from appsec_review.storage.atomic import canonical_json
from appsec_review.storage.shared import safe_path

_LANE_SCHEMA = "appsec-review/inference-review-lane/1"
_WARRANTS_SCHEMA = "appsec-review/lane-predicate-warrants/1"
_STREAMS = {f"{lane.value}_review.teams": lane.value for lane in Lane}
_DEFAULT = f"jobs/{REVIEW_JOB}/default"
_ReceiptIndex = dict[tuple[str, str], tuple[str, str, CoverageReceiptRef]]


def _require(condition: bool) -> None:
    if not condition:
        raise SmokeScoreError("decision receipts: inconsistent accepted review binding")


def _current(run: RunData) -> str | None:
    # A synthetic whole-job handoff inventories every artifact. Only the default
    # instance and fixed publication names are needed here.
    current = safe_path(run.run_dir, f"{_DEFAULT}/current")
    attempt = resolve_current_attempt(run.run_dir, REVIEW_JOB)
    if attempt is None:
        return None
    prefix = f"{_DEFAULT}/{attempt.name}"
    path = safe_path(run.run_dir, f"{prefix}/status.json")
    _require(path.parent.resolve() == attempt and current.readlink() == Path(attempt.name))
    if not path.is_file():
        return None
    _require(path.stat().st_size <= MAX_STATUS_JSON_BYTES)
    status = run.read_json(path, "decision receipts: review status")
    _require(isinstance(status, dict) and status.get("schema") == INSTANCE_STATUS_SCHEMA
             and status.get("run_id") == run.run_id and status.get("job_id") == REVIEW_JOB
             and status.get("instance") == "default" and status.get("attempt_id") == attempt.name)
    terminal = status["terminal_status"]
    return prefix if terminal in COMPLETED_TERMINAL_STATUSES and terminal != "NOT_APPLICABLE" else None


def _sealed(run: RunData, relative: str) -> Path | None:
    path = safe_path(run.run_dir, relative)
    if not path.is_file() or path.stat().st_mode & 0o222:
        return None
    return path


def _streams(run: RunData, prefix: str) -> dict[str, list[dict[str, Any]]] | None:
    root = f"{prefix}/out/{CLAIM_LEDGER.name}"
    receipt = _sealed(run, f"{root}/ledger-head-receipt.json")
    ledger = _sealed(run, f"{root}/claim-ledger.jsonl")
    if receipt is None or ledger is None:
        return None
    head = run.read_json(receipt, "decision receipts: ledger head")
    if head is None:
        return None
    _require(isinstance(head, dict) and head.get("schema") == "appsec-review/claim-ledger-head/1")
    if ledger.stat().st_size > MAX_LEDGER_BYTES:
        run.gap("decision receipts: merged ledger exceeds the read bound")
        return None
    digest = hashlib.sha256()
    streams: dict[str, list[dict[str, Any]]] = {name: [] for name in _STREAMS}
    count = 0
    with ledger.open("rb") as source:
        for line in source:
            digest.update(line)
            row = json.loads(line)
            _require(isinstance(row, dict) and isinstance(row.get("stream"), str))
            if row["stream"] in streams:
                streams[row["stream"]].append(row)
            count += 1
    _require(digest.hexdigest() == head["ledger_sha256"]
             and type(head["events"]) is int and head["events"] == count)
    run.seen(ledger)
    return streams


def _lane_projection(document: Mapping[str, Any], prefix: str, stream: str,
                     events: list[dict[str, Any]]) -> Projection:
    # The merged ledger is in claim order. Recreate the accepted stream's
    # sequence and verify its original seal without opening working shards.
    events.sort(key=lambda row: row["sequence"])
    verify_events(events)
    digest = hashlib.sha256()
    for event in events:
        digest.update(canonical_json(event))
    shard = document["ledger_shard"]
    _require(shard["path"] == f"{prefix}/teams/{_STREAMS[stream]}_review/ledger.jsonl"
             and shard["stream"] == stream and type(shard["events"]) is int
             and shard["events"] == len(events) and shard["sha256"] == digest.hexdigest())
    projection = project(events)
    _require(all(view.claim.lane.value == _STREAMS[stream] for view in projection.claims.values()))
    return projection


def _counts(requests: int, states: Counter[str], reasons: Counter[str]) -> dict[str, Any]:
    distinct = states.total()
    return {
        "original_requests": requests,
        "obligations": distinct,
        "coalesced_repeats": requests - distinct,
        "outcomes": dict(sorted(states.items())),
        "reasons": dict(sorted(reasons.items())),
    }


def _ledger_counts(projection: Projection, lane: str, gaps: list[str]) -> dict[str, Any]:
    requests = projection.evidence_requests
    groups: dict[str, list[EvidenceRequestView]] = defaultdict(list)
    primaries = {}
    relations = {(claim_id, rel.relation_id) for claim_id, rows in projection.relations.items() for rel in rows}
    for request in requests.values():
        _require(request.opened == 1 and len(request.outcomes) == 1)
        if request.obligation_id is None:
            continue
        _require(re.fullmatch(r"evob-[0-9a-f]{64}", request.obligation_id) is not None)
        groups[request.obligation_id].append(request)
        if request.outcomes[0] != EvidenceRequestOutcome.SUPERSEDED:
            _require(request.obligation_id not in primaries and request.superseded_by is None)
            primaries[request.obligation_id] = request
    states: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    for identity, members in groups.items():
        # A distinct obligation can itself be superseded; that isn't another repeat.
        record = primaries.get(identity, members[0])
        outcome = record.outcomes[0]
        target = record.superseded_by or identity
        _require(target in primaries and primaries[target].claim_id == record.claim_id)
        for member in members:
            _require(member.claim_id == record.claim_id)
            if member.outcomes[0] == EvidenceRequestOutcome.SUPERSEDED:
                _require(member.superseded_by == target)
        if outcome == EvidenceRequestOutcome.SATISFIED:
            _require(bool(record.warrant_ids and record.relation_ids)
                     and all((record.claim_id, rel) in relations for rel in record.relation_ids))
        states[outcome.value] += 1
        if record.reason_code is not None:
            reason = ObligationReasonCode(record.reason_code)
            _require((reason == ObligationReasonCode.SATISFIED_BY_WARRANTED_EVIDENCE)
                     == (outcome == EvidenceRequestOutcome.SATISFIED))
            reasons[reason.value] += 1
    result = _counts(len(requests), states, reasons)
    if sum(map(len, groups.values())) != len(requests):
        gaps.append(f"{lane}: requests without canonical obligation bindings")
        result.update(obligations=None, coalesced_repeats=None, outcomes=None, reasons=None)
    elif reasons.total() != states.total():
        gaps.append(f"{lane}: obligation reasons incomplete")
        result["reasons"] = None
    return result


def _items(run: RunData, prefix: str, lane: str, ref: Any, schema: str) -> list[Any] | None:
    if ref is None:
        return None
    filename = "evidence-obligations.json" if schema == LANE_OBLIGATIONS_SCHEMA else "warrants.json"
    _require(isinstance(ref, dict) and ref["schema"] == schema
             and ref["path"] == f"{prefix}/teams/{lane}_review/{filename}"
             and re.fullmatch(r"[0-9a-f]{64}", ref["sha256"]) is not None
             and type(ref["count"]) is int and ref["count"] >= 0)
    path = _sealed(run, ref["path"])
    if path is None:
        return None
    if path.stat().st_size > MAX_JSON_BYTES:
        run.gap(f"decision receipts: {lane} {filename} exceeds the read bound")
        return None
    doc = run._pinned_document(ref, f"{lane} decision receipts")
    items = doc["items"]
    _require(doc["schema"] == schema and doc["lane"] == lane and isinstance(items, list)
             and type(doc["count"]) is int and ref["count"] == doc["count"] == len(items))
    if schema == LANE_OBLIGATIONS_SCHEMA:
        _require(doc["policy_version"] == OBLIGATION_POLICY_VERSION)
    else:
        _require(doc["rule"] == WARRANT_RULE_VERSION)
    return items


def _document_counts(items: list[Any], projection: Projection | None, lane: str,
                     receipts: _ReceiptIndex) -> tuple[dict[str, Any], dict[str, Any]]:
    obligations = set()
    requests: set[str] = set()
    states: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    delivery: Counter[str] = Counter()
    with_refs = 0
    for raw in items:
        record = obligation_from_json(raw)
        _require(record.obligation_id not in obligations and requests.isdisjoint(record.origin_request_ids))
        if projection is not None:
            for request_id in record.origin_request_ids:
                request = projection.evidence_requests[request_id]
                _require(request.obligation_id == record.obligation_id and request.claim_id == record.claim_id)
        obligations.add(record.obligation_id)
        requests.update(record.origin_request_ids)
        states[record.state.value] += 1
        reasons[record.resolution.reason_code.value] += 1
        if record.coverage_receipt_refs:
            with_refs += 1
        for ref in record.coverage_receipt_refs:
            # Match the producer's receipt identity, including for legacy refs without a request ID.
            identity = (ref.receipt_id, ref.artifact_sha256)
            binding = (lane, record.obligation_id, ref)
            if identity in receipts:
                _require(receipts[identity] == binding)
                continue
            _require(ref.semantic_resolution in {
                "pending_tri_c_reconciliation", "legacy_resolution_unknown", record.state.value,
            })
            receipts[identity] = binding
            delivery[ref.delivery_state] += 1
    return _counts(len(requests), states, reasons), {
        "states": dict(sorted(delivery.items())),
        "obligations_with_refs": with_refs,
        "obligations_without_refs": len(obligations) - with_refs,
    }


def _warrants(items: list[Any], projection: Projection | None) -> dict[str, int]:
    outcomes: Counter[str] = Counter()
    seen = set()
    relations = ({rel.relation_id: claim_id for claim_id, rows in projection.relations.items() for rel in rows}
                 if projection is not None else None)
    for raw in items:
        warrant = warrant_from_json(raw)
        _require(warrant.relation_id not in seen)
        if relations is not None:
            _require(relations.get(warrant.relation_id) == warrant.claim_id)
        seen.add(warrant.relation_id)
        outcomes[warrant.result.value] += 1
    return dict(sorted(outcomes.items()))


def _summary(run: RunData) -> dict[str, Any]:
    lanes = {}
    receipts: _ReceiptIndex = {}
    gaps: list[str] = []
    prefix = _current(run)
    streams = _streams(run, prefix) if prefix is not None else None
    for stream, lane in _STREAMS.items():
        path = _sealed(run, f"{prefix}/out/{REVIEW_CELLS.name}/{lane}-lane.json") if prefix else None
        document = run.read_json(path, f"{lane} decision receipts") if path else None
        if prefix is None or document is None:
            gaps.append(f"{lane}: no sealed review lane")
            continue
        _require(isinstance(document, dict) and document["schema"] == _LANE_SCHEMA and document["lane"] == lane)
        projection = _lane_projection(document, prefix, stream, streams[stream]) if streams is not None else None
        items = _items(run, prefix, lane, document.get("evidence_obligations"), LANE_OBLIGATIONS_SCHEMA)
        if items is not None:
            counts, transport = _document_counts(items, projection, lane, receipts)
            if projection is not None:
                _require(counts == _ledger_counts(projection, lane, gaps))
            else:
                gaps.append(f"{lane}: merged ledger unavailable; sealed obligation records only")
        elif projection is not None:
            counts = _ledger_counts(projection, lane, gaps)
            transport = None
            gaps.append(f"{lane}: transport references unavailable without a sealed obligation document")
        else:
            gaps.append(f"{lane}: no sealed request ledger or obligations")
            continue
        counts["transport"] = transport
        if document.get("counts", {}).get("gaps") or document.get("counts", {}).get("cells_not_launched"):
            gaps.append(f"{lane}: review coverage incomplete")
        warrants = _items(run, prefix, lane, document.get("warrants"), _WARRANTS_SCHEMA)
        if warrants is None and document.get("warrants") is not None:
            gaps.append(f"{lane}: sealed warrant records unavailable")
        counts["warrant_outcomes"] = _warrants(warrants, projection) if warrants is not None else None
        lanes[lane] = counts
    for gap in gaps:
        run.gap(f"decision receipts: {gap}")
    return {"available": bool(lanes), "partial": bool(lanes and gaps), "lanes": lanes, "gaps": gaps}


def receipt_summary(run: RunData) -> dict[str, Any]:
    """Summarize only sealed, accepted lane publications. Never expose worker-authored text."""
    try:
        return _summary(run)
    except SmokeScoreError:
        raise
    except (IntegrityError, OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        raise SmokeScoreError("decision receipts: invalid accepted review records") from None
