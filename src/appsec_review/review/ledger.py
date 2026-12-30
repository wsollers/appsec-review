"""Append-only, hash-chained claim ledger, canonical shard merge, and pure projection (design R8).

Each unit appends events to one in-memory stream and seals it once as an immutable JSONL shard.
Every event carries ``sequence``, ``prev_event_sha256`` and ``event_id``. Merging verifies every
chain and sorts events by (claim id, kind order, subject id, round, content hash). The ledger head
is the SHA-256 of the canonical content list, so it does not depend on shard enumeration or on the
order in which a unit appended its events.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from enum import StrEnum
import hashlib
import io
import json
from pathlib import Path
import struct
import tempfile
from typing import Any, Collection, Iterable, Iterator, Mapping, Sequence

from appsec_review.machine_faults import raise_machine_fault
from appsec_review.review.claims import merge_preconditions
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.models import (
    Admissibility, CellRecord, CellStatus, Claim, ClaimState, EvidenceRelation, Gap, GapClass,
    IntegrityError, JudgePredicateVerdict, JudgeVerdict, JudgeVerdictValue, Lane, Predicate, RelationKind, Role,
    SecurityPredicate,
)
from appsec_review.storage.atomic import atomic_chunks, canonical_json
from appsec_review.storage.rows import (
    DiskRows, FileSet, RowStream, document_chunks, encoded_member, row_check,
)
from appsec_review.storage.verify import ArtifactIntegrityError
from appsec_review.review import attack_chains as chains
from appsec_review.review.team_contracts import OriginSubmission

EVENT_SCHEMA = "appsec-review/ledger-event/1"
CLAIM_SCHEMA = "appsec-review/claim/1"
RELATION_SCHEMA = "appsec-review/evidence-relation/1"
GAP_SCHEMA = "appsec-review/gap/1"
CELL_SCHEMA = "appsec-review/cell-record/1"
MAX_REASON = 2000


class EventKind(StrEnum):
    """Closed event kinds; declaration order is the canonical merge order within a claim."""

    CLAIM_PROPOSED = "claim_proposed"
    RELATION_ADDED = "relation_added"
    EVIDENCE_REQUEST_OPENED = "evidence_request_opened"
    EVIDENCE_REQUEST_CLOSED = "evidence_request_closed"
    DUPLICATE_MARKED = "duplicate_marked"
    STATE_TRANSITION = "state_transition"
    GAP_RECORDED = "gap_recorded"
    CELL_TERMINAL = "cell_terminal"
    JUDGE_VERDICT = "judge_verdict"
    CHAIN_PROPOSED = "chain_proposed"
    CHAIN_CHALLENGED = "chain_challenged"
    CHAIN_DECIDED = "chain_decided"


class EvidenceRequestOutcome(StrEnum):
    SATISFIED = "satisfied"
    UNSATISFIED = "unsatisfied"
    SUPERSEDED = "superseded"
    WITHDRAWN = "withdrawn"


KIND_ORDER = {kind: index for index, kind in enumerate(EventKind)}
_S = ClaimState
LEGAL_TRANSITIONS: Mapping[ClaimState, frozenset[ClaimState]] = {
    _S.PROPOSED: frozenset({_S.DUPLICATE, _S.OUT_OF_SCOPE, _S.COVERAGE_GAP, _S.CONTRADICTED,
                            _S.INSUFFICIENT_EVIDENCE, _S.SUPPORTED}),
    _S.SUPPORTED: frozenset({_S.CONFIRMED, _S.CONTRADICTED, _S.NOT_REACHABLE,
                             _S.NOT_EXPLOITABLE_IN_OBSERVED_CONFIGURATION, _S.INSUFFICIENT_EVIDENCE}),
    _S.CONFIRMED: frozenset({_S.SUPPORTED, _S.CONTRADICTED, _S.NOT_REACHABLE,
                             _S.NOT_EXPLOITABLE_IN_OBSERVED_CONFIGURATION}),
}


def check_transition(from_state: ClaimState, to_state: ClaimState) -> None:
    if to_state not in LEGAL_TRANSITIONS.get(from_state, frozenset()):
        raise IntegrityError(f"illegal claim transition {from_state} -> {to_state}")


# Record <-> JSON. Enum members serialize as their values; tuples as arrays.

def claim_json(claim: Claim) -> dict[str, Any]:
    return {"schema": CLAIM_SCHEMA, "claim_id": claim.claim_id, "lane": claim.lane.value,
            "package_id": claim.package_id, "affected_entities": list(claim.affected_entities),
            "weakness_cwe": claim.weakness_cwe, "security_predicate": SecurityPredicate(claim.security_predicate).value,
            "preconditions": list(claim.preconditions), "statement": claim.statement,
            "state": claim.state.value, "duplicate_of": claim.duplicate_of,
            "origin_cell_ids": list(claim.origin_cell_ids)}


def claim_from_json(value: Mapping[str, Any]) -> Claim:
    return Claim(claim_id=value["claim_id"], lane=Lane(value["lane"]), package_id=value["package_id"],
                 affected_entities=tuple(value["affected_entities"]), weakness_cwe=value["weakness_cwe"],
                 security_predicate=SecurityPredicate(value["security_predicate"]), preconditions=tuple(value["preconditions"]),
                 statement=value["statement"], state=ClaimState(value["state"]),
                 duplicate_of=value["duplicate_of"], origin_cell_ids=tuple(value["origin_cell_ids"]))


def relation_json(relation: EvidenceRelation) -> dict[str, Any]:
    document = {"schema": RELATION_SCHEMA, "relation_id": relation.relation_id, "claim_id": relation.claim_id,
                "predicate": relation.predicate.value, "kind": relation.kind.value,
                "entity_id": relation.entity_id, "entity_kind": relation.entity_kind,
                "admissibility": relation.admissibility.value, "shard_id": relation.shard_id,
                "content_sha256": relation.content_sha256, "locator": relation.locator,
                "complete": relation.complete, "producing_cell_id": relation.producing_cell_id,
                "retrieval_receipt_sha256": relation.retrieval_receipt_sha256, "reason": relation.reason}
    if relation.provenance is not None:          # present only on relations derived from a judge's citations
        document["provenance"] = relation.provenance
    return document


def relation_from_json(value: Mapping[str, Any]) -> EvidenceRelation:
    return EvidenceRelation(
        relation_id=value["relation_id"], claim_id=value["claim_id"], predicate=Predicate(value["predicate"]),
        kind=RelationKind(value["kind"]), entity_id=value["entity_id"], entity_kind=value["entity_kind"],
        admissibility=Admissibility(value["admissibility"]), shard_id=value["shard_id"],
        content_sha256=value["content_sha256"], locator=value["locator"], complete=value["complete"],
        producing_cell_id=value["producing_cell_id"], retrieval_receipt_sha256=value["retrieval_receipt_sha256"],
        reason=value.get("reason"),
        provenance=value.get("provenance"))


def gap_json(gap: Gap) -> dict[str, Any]:
    return {"schema": GAP_SCHEMA, "gap_id": gap.gap_id, "gap_class": gap.gap_class.value,
            "subject_id": gap.subject_id, "reason": gap.reason,
            "predicate": gap.predicate.value if gap.predicate else None, "round": gap.round}


def gap_from_json(value: Mapping[str, Any]) -> Gap:
    predicate = value["predicate"]
    return Gap(gap_id=value["gap_id"], gap_class=GapClass(value["gap_class"]), subject_id=value["subject_id"],
               reason=value["reason"], predicate=Predicate(predicate) if predicate else None,
               round=value["round"])


def cell_json(cell: CellRecord) -> dict[str, Any]:
    document = {"schema": CELL_SCHEMA, "cell_id": cell.cell_id, "lane": cell.lane.value,
                "package_id": cell.package_id, "role": cell.role.value, "persona": cell.persona,
                "stack_profile": cell.stack_profile, "task": cell.task, "claim_id": cell.claim_id,
                "status": cell.status.value, "attempts": cell.attempts, "gap_ids": list(cell.gap_ids),
                "receipt_sha256": cell.receipt_sha256}
    if cell.side_map is not None:                # judge cells only
        document["side_map"] = dict(cell.side_map)
    return document


def cell_from_json(value: Mapping[str, Any]) -> CellRecord:
    side_map = value.get("side_map")
    return CellRecord(cell_id=value["cell_id"], lane=Lane(value["lane"]), package_id=value["package_id"],
                      role=Role(value["role"]), persona=value["persona"], stack_profile=value["stack_profile"],
                      task=value["task"], claim_id=value["claim_id"], status=CellStatus(value["status"]),
                      attempts=value["attempts"], gap_ids=tuple(value["gap_ids"]),
                      receipt_sha256=value["receipt_sha256"],
                      side_map=tuple(sorted(side_map.items())) if side_map is not None else None)


def judge_verdict_json(verdict: JudgeVerdict) -> dict[str, Any]:
    return {"verdict_id": verdict.verdict_id, "claim_id": verdict.claim_id, "verdict": verdict.verdict.value,
            "per_predicate": [{"predicate": item.predicate.value, "verdict": item.verdict.value,
                               "cites": list(item.cites)} for item in verdict.per_predicate],
            "citations": sorted({ref for item in verdict.per_predicate for ref in item.cites}),
            "reason": verdict.reason, "cell_id": verdict.cell_id,
            "judge_model_distinct": verdict.judge_model_distinct}


def judge_verdict_from_json(value: Mapping[str, Any]) -> JudgeVerdict:
    return JudgeVerdict(
        verdict_id=value["verdict_id"], claim_id=value["claim_id"], verdict=JudgeVerdictValue(value["verdict"]),
        per_predicate=tuple(JudgePredicateVerdict(Predicate(item["predicate"]), JudgeVerdictValue(item["verdict"]),
                                                  tuple(item["cites"])) for item in value["per_predicate"]),
        reason=value["reason"], cell_id=value["cell_id"], judge_model_distinct=bool(value["judge_model_distinct"]))


# Events.

def event_sha256(event: Mapping[str, Any]) -> str:
    return sha256_hex(dict(event))


def _event_id(stream: str, sequence: int, prev: str | None, kind: str, subject_id: str,
              body: Mapping[str, Any]) -> str:
    return make_id("event", 1, {"stream": stream, "sequence": sequence, "prev_event_sha256": prev,
                                "kind": kind, "subject_id": subject_id, "body": dict(body)})


def _plain(value: Any) -> Any:
    return json.loads(canonical_json(value))


def _bounded(reason: str) -> str:
    if not isinstance(reason, str) or len(reason) > MAX_REASON:
        raise ValueError("reason must be a string of at most 2000 characters")
    return reason


@dataclass(frozen=True, slots=True)
class ShardReceipt:
    path: str
    stream: str
    event_count: int
    head_event_sha256: str | None
    content_sha256: str


#: A shard under construction stays in memory up to this size, then goes on in an unnamed file next to it.
_SPOOL_BYTES = 8 * 1024 * 1024


class LedgerWriter:
    """Builds one unit's hash-chained event stream and seals it once as an immutable JSONL shard."""

    def __init__(self, path: Path, stream: str) -> None:
        if not stream or len(stream) > 200:
            raise ValueError("stream must be 1..200 characters")
        self.path, self.stream = Path(path), stream
        self._lines = tempfile.SpooledTemporaryFile(max_size=_SPOOL_BYTES, dir=self.path.parent)
        self._size = self._count = 0
        self._head: str | None = None
        self._content = _ListDigest()
        self._sealed: ShardReceipt | None = None

    @property
    def events(self) -> tuple[dict[str, Any], ...]:
        if self._sealed is not None:
            lines = self.path.read_bytes()
        else:
            self._lines.seek(0)
            lines = self._lines.read()
        return tuple(json.loads(line) for line in lines.splitlines())

    def append(self, kind: EventKind | str, subject_id: str, body: Mapping[str, Any]) -> dict[str, Any]:
        if self._sealed is not None:
            raise IntegrityError("ledger shard is sealed")
        kind = EventKind(kind)
        if not subject_id:
            raise ValueError("subject_id is required")
        body = _plain(dict(body))
        sequence, prev = self._count, self._head
        event = {"schema": EVENT_SCHEMA, "stream": self.stream, "sequence": sequence,
                 "prev_event_sha256": prev, "kind": kind.value, "subject_id": subject_id, "body": body,
                 "event_id": _event_id(self.stream, sequence, prev, kind.value, subject_id, body)}
        line = canonical_json(event)
        if self._size + len(line) > _SPOOL_BYTES:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lines.seek(self._size)
        self._lines.write(line)
        self._content.add(line)
        self._head = hashlib.sha256(line).hexdigest()
        self._size, self._count = self._size + len(line), sequence + 1
        return event

    def propose_claim(self, claim: Claim, *, round: int = 0) -> dict[str, Any]:
        if claim.state is not ClaimState.PROPOSED or claim.duplicate_of is not None:
            raise IntegrityError("a claim enters the ledger only as proposed")
        return self.append(EventKind.CLAIM_PROPOSED, claim.claim_id, {"claim": claim_json(claim), "round": round})

    def add_relation(self, relation: EvidenceRelation, *, round: int = 0) -> dict[str, Any]:
        return self.append(EventKind.RELATION_ADDED, relation.relation_id,
                           {"relation": relation_json(relation), "round": round})

    def transition(self, claim_id: str, from_state: ClaimState, to_state: ClaimState, *, reason: str,
                   round: int = 0, adjudication_id: str | None = None) -> dict[str, Any]:
        if to_state is ClaimState.DUPLICATE:
            raise IntegrityError("duplicate state is entered only through mark_duplicate")
        check_transition(from_state, to_state)
        return self.append(EventKind.STATE_TRANSITION, claim_id, {
            "from_state": from_state.value, "to_state": to_state.value, "reason": _bounded(reason),
            "round": round, "adjudication_id": adjudication_id})

    def mark_duplicate(self, claim_id: str, duplicate_of: str, *, reason: str, round: int = 0) -> dict[str, Any]:
        if claim_id == duplicate_of:
            raise IntegrityError("a claim cannot duplicate itself")
        return self.append(EventKind.DUPLICATE_MARKED, claim_id,
                           {"duplicate_of": duplicate_of, "reason": _bounded(reason), "round": round})

    def open_request(self, request_id: str, claim_id: str, predicate: Predicate, requested_kind: str, *,
                     round: int = 0, origin_cell_id: str | None = None, anchors: Iterable[str] = (),
                     question: str | None = None, specialist: str | None = None,
                     obligation_id: str | None = None) -> dict[str, Any]:
        details: dict[str, Any] = {}
        if question is not None:
            details["question"] = _bounded(question)
        if specialist is not None:
            details["specialist"] = specialist
        if obligation_id is not None:
            details["obligation_id"] = obligation_id
        anchors = sorted(set(anchors))
        if anchors:
            details["anchors"] = anchors
        return self.append(EventKind.EVIDENCE_REQUEST_OPENED, request_id, {
            "claim_id": claim_id, "predicate": Predicate(predicate).value, "requested_kind": requested_kind,
            "round": round, "origin_cell_id": origin_cell_id, **details})

    def close_request(self, request_id: str, claim_id: str, outcome: EvidenceRequestOutcome, *, reason: str,
                      round: int = 0, obligation_id: str | None = None, reason_code: str | None = None,
                      relation_ids: Iterable[str] = (), warrant_ids: Iterable[str] = (),
                      superseded_by: str | None = None) -> dict[str, Any]:
        details: dict[str, Any] = {}
        if obligation_id is not None:
            details["obligation_id"] = obligation_id
        if reason_code is not None:
            details["reason_code"] = reason_code
        sorted_relations = sorted(set(relation_ids))
        if sorted_relations:
            details["relation_ids"] = sorted_relations
        sorted_warrants = sorted(set(warrant_ids))
        if sorted_warrants:
            details["warrant_ids"] = sorted_warrants
        if superseded_by is not None:
            details["superseded_by"] = superseded_by
        return self.append(EventKind.EVIDENCE_REQUEST_CLOSED, request_id, {
            "claim_id": claim_id, "outcome": EvidenceRequestOutcome(outcome).value,
            "reason": _bounded(reason), "round": round, **details})

    def record_gap(self, gap: Gap) -> dict[str, Any]:
        return self.append(EventKind.GAP_RECORDED, gap.gap_id, {"gap": gap_json(gap)})

    def cell_terminal(self, cell: CellRecord) -> dict[str, Any]:
        return self.append(EventKind.CELL_TERMINAL, cell.cell_id, {"cell": cell_json(cell)})

    def judge_verdict(self, verdict: JudgeVerdict, *, round: int = 0) -> dict[str, Any]:
        """Record a judge's verdict. It is a proposal and a routing signal; no claim state follows from it."""
        return self.append(EventKind.JUDGE_VERDICT, verdict.verdict_id,
                           {"verdict": judge_verdict_json(verdict), "round": round})

    def propose_chain(self, proposal: chains.Proposal, artifact: chains.Artifact) -> dict[str, Any]:
        return self.append(EventKind.CHAIN_PROPOSED, proposal.chain_id,
                           {"proposal": chains.document(chains.summarized(proposal)),
                            "artifact": chains.document(artifact)})

    def challenge_chain(self, challenge: chains.Challenge) -> dict[str, Any]:
        return self.append(EventKind.CHAIN_CHALLENGED, challenge.challenge_id,
                           {"challenge": chains.document(chains.summarized(challenge))})

    def decide_chain(self, decision: chains.Decision) -> dict[str, Any]:
        return self.append(EventKind.CHAIN_DECIDED, decision.chain_id, {"decision": chains.document(decision)})

    def seal(self) -> ShardReceipt:
        """Write the shard once. Re-sealing identical bytes is idempotent; differing bytes are not."""
        if self._sealed is not None:
            return self._sealed
        self._lines.seek(0)
        if self.path.exists():
            with self.path.open("rb") as present:
                if any(line != present.readline() for line in self._lines) or present.read(1):
                    raise IntegrityError(f"ledger shard already exists with different content: {self.path}")
        else:
            atomic_chunks(self.path, self._lines)
        self._sealed = ShardReceipt(str(self.path), self.stream, self._count, self._head, self._content.hexdigest())
        self._lines.close()
        return self._sealed


class _EventCheck:
    """Verifies one stream's events as they are read: shape, sequence, hash chain and identities."""

    def __init__(self) -> None:
        self.stream: str | None = None
        self.head: str | None = None
        self._index = 0

    def add(self, event: Mapping[str, Any], line: bytes | None = None) -> None:
        index, prev = self._index, self.head
        if not isinstance(event, Mapping) or set(event) != {
                "schema", "stream", "sequence", "prev_event_sha256", "event_id", "kind", "subject_id", "body"}:
            raise IntegrityError(f"ledger event {index} has an invalid shape")
        if event["schema"] != EVENT_SCHEMA:
            raise IntegrityError(f"ledger event {index} has an unknown schema")
        self.stream = event["stream"] if self.stream is None else self.stream
        if event["stream"] != self.stream:
            raise IntegrityError(f"ledger event {index} changes stream")
        if event["sequence"] != index:
            raise IntegrityError(f"ledger event {index} is out of sequence")
        if event["prev_event_sha256"] != prev:
            raise IntegrityError(f"ledger event {index} breaks the hash chain")
        try:
            kind = EventKind(event["kind"])
        except ValueError as exc:
            raise IntegrityError(f"ledger event {index} has an unknown kind") from exc
        if not isinstance(event["body"], dict) or not isinstance(event["subject_id"], str):
            raise IntegrityError(f"ledger event {index} has an invalid body or subject")
        if kind in _CHAIN_KINDS:
            _validate_chain_body(kind, event["subject_id"], event["body"])
        if event["event_id"] != _event_id(self.stream, index, prev, event["kind"], event["subject_id"],
                                          event["body"]):
            raise IntegrityError(f"ledger event {index} identity does not match its content")
        self.head = event_sha256(event) if line is None else hashlib.sha256(line).hexdigest()
        self._index = index + 1

    def finish(self, expected_head: str | None = None) -> None:
        if expected_head is not None and self.head != expected_head:
            raise IntegrityError("ledger shard head does not match the expected head")


def verify_events(events: Iterable[Mapping[str, Any]], *, expected_head: str | None = None) -> None:
    check = _EventCheck()
    for event in events:
        check.add(event)
    check.finish(expected_head)


def _verified(path: Path, *, expected_head: str | None = None) -> Iterator[tuple[dict[str, Any], bytes]]:
    """A shard's events and their lines, each verified before it is handed out."""
    check = _EventCheck()
    with Path(path).open("rb") as lines:
        for index, line in enumerate(lines):
            if not line.endswith(b"\n"):
                raise IntegrityError(f"ledger shard is truncated: {path}")
            try:
                event = json.loads(line)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise IntegrityError(f"ledger event {index} is not JSON: {path}") from exc
            if not isinstance(event, dict) or canonical_json(event) != line:
                raise IntegrityError(f"ledger event {index} is not canonical: {path}")
            check.add(event, line)
            yield event, line
    check.finish(expected_head)


def verify_chain(path: Path, *, expected_head: str | None = None) -> tuple[dict[str, Any], ...]:
    """Re-read a shard from bytes and verify canonical encoding, sequence, chain, and identities."""
    return tuple(event for event, _line in _verified(path, expected_head=expected_head))


# Canonical merge.

_CHAIN_RECORDS = {EventKind.CHAIN_PROPOSED: "proposals", EventKind.CHAIN_CHALLENGED: "challenges",
                  EventKind.CHAIN_DECIDED: "decisions"}
_CHAIN_KINDS = frozenset(_CHAIN_RECORDS)


def _validate_chain_body(kind: EventKind, subject: str, body: Mapping[str, Any]) -> None:
    try:
        if kind is EventKind.CHAIN_PROPOSED:
            if set(body) != {"proposal", "artifact"}:
                raise ValueError("chain proposal body is not closed")
            record = chains.proposal_from_json(body["proposal"])
            chains.Artifact(**body["artifact"])
            identity = record.chain_id
        elif kind is EventKind.CHAIN_CHALLENGED:
            if set(body) != {"challenge"}:
                raise ValueError("chain challenge body is not closed")
            record = chains.challenge_from_json(body["challenge"])
            identity = record.challenge_id
        else:
            if set(body) != {"decision"}:
                raise ValueError("chain decision body is not closed")
            record = chains.decision_from_json(body["decision"])
            identity = record.chain_id
        if identity != subject:
            raise ValueError("chain event subject does not match record identity")
    except (KeyError, TypeError, ValueError) as exc:
        raise IntegrityError(f"chain event body is malformed: {exc}") from exc


def event_content(event: Mapping[str, Any]) -> dict[str, Any]:
    """The order-independent part of an event: chain metadata is excluded."""
    return {"stream": event["stream"], "kind": event["kind"], "subject_id": event["subject_id"],
            "body": event["body"]}


def _claim_key(event: Mapping[str, Any]) -> str:
    kind, body = EventKind(event["kind"]), event["body"]
    if kind in _CHAIN_KINDS:
        return body["challenge"]["chain_id"] if kind is EventKind.CHAIN_CHALLENGED else event["subject_id"]
    if kind in (EventKind.CLAIM_PROPOSED, EventKind.STATE_TRANSITION, EventKind.DUPLICATE_MARKED):
        return event["subject_id"]
    if kind is EventKind.RELATION_ADDED:
        return body["relation"]["claim_id"]
    if kind in (EventKind.EVIDENCE_REQUEST_OPENED, EventKind.EVIDENCE_REQUEST_CLOSED):
        return body["claim_id"]
    if kind is EventKind.GAP_RECORDED:
        subject = body["gap"]["subject_id"]
        return subject if subject.startswith("claim-") else ""
    if kind is EventKind.JUDGE_VERDICT:
        return body["verdict"]["claim_id"]
    return body["cell"]["claim_id"] or ""


def _round(event: Mapping[str, Any]) -> int:
    body = event["body"]
    if event["kind"] == EventKind.GAP_RECORDED:
        return body["gap"]["round"]
    return body.get("round", 0)


def canonical_key(event: Mapping[str, Any]) -> tuple[str, int, str, int, str]:
    return (_claim_key(event), KIND_ORDER[EventKind(event["kind"])], event["subject_id"], _round(event),
            sha256_hex(event_content(event)))


class _ListDigest:
    """:func:`sha256_hex` of a list, taken item by item: a ledger with many attack chains has gigabytes."""

    def __init__(self) -> None:
        self._digest, self._between = hashlib.sha256(b"["), b""

    def add(self, line: bytes) -> None:
        """Add one item's canonical JSON."""
        self._digest.update(self._between + line.rstrip(b"\n"))
        self._between = b","

    def hexdigest(self) -> str:
        whole = self._digest.copy()
        whole.update(b"]\n")
        return whole.hexdigest()


def _lines_sha256(lines: Iterable[bytes]) -> str:
    digest = _ListDigest()
    for line in lines:
        digest.add(line)
    return digest.hexdigest()


def ledger_head(events: Iterable[Mapping[str, Any]]) -> str:
    return _lines_sha256(canonical_json(event_content(event)) for event in sorted(events, key=canonical_key))


def _content_line(line: bytes) -> bytes:
    """``canonical_json(event_content(event))`` from the event's own line, without encoding its body again."""
    body = line.rindex(b',"event_id":"')      # inside a string the quotes would be escaped
    rest = json.loads(b"{" + line[body + 1:])
    return line[:body] + b"," + canonical_json({name: rest[name] for name in ("kind", "stream", "subject_id")})[1:]


class LedgerEvents(DiskRows):
    """Verified events in canonical order. They stay in their shards, and each is read when it is used."""

    head: str

    def raw(self, index: int) -> bytes:
        try:
            return super().raw(index)
        except (OSError, ArtifactIntegrityError) as exc:
            raise_machine_fault(exc)
            raise IntegrityError(f"a ledger shard changed while it was in use: {exc}") from exc


@dataclass(frozen=True, slots=True)
class MergedLedger:
    events: LedgerEvents                 # full events in canonical order
    streams: tuple[str, ...]

    @property
    def head(self) -> str:
        return self.events.head

    def identity(self) -> tuple[str, str]:
        """What two merges of the same shards have in common, whatever order they were read in."""
        return self.head, _lines_sha256(self.events.raws())


def _packed_key(event: Mapping[str, Any], line: bytes) -> bytes:
    """:func:`canonical_key` as one string of bytes with the same order; a tuple takes several times the memory."""
    subject = _claim_key(event), event["subject_id"]
    if any("\0" in part for part in subject):
        raise ValueError("an identity has a zero byte")
    return b"".join((
        subject[0].encode(), b"\0", bytes((KIND_ORDER[EventKind(event["kind"])],)), subject[1].encode(), b"\0",
        _round(event).to_bytes(8, "big"), hashlib.sha256(_content_line(line)).digest()))


_PLACE = struct.Struct(">QQQQ")


def merge_shards(paths: Iterable[Path]) -> MergedLedger:
    """Verify every shard and merge in canonical order, independent of shard enumeration order.

    The order is total up to events with equal content, which only one stream can hold and which stay in its
    order, so no other enumeration of the same shards can give another ledger.
    """
    paths = [Path(path) for path in paths]
    keys: list[bytes] = []
    streams: set[str] = set()
    for number, path in enumerate(paths):
        offset, stream = 0, None
        for event, line in _verified(path):
            stream = event["stream"]
            try:
                keys.append(_packed_key(event, line) + _PLACE.pack(number, offset, len(line), row_check(line)))
            except (AttributeError, KeyError, OverflowError, TypeError, ValueError) as exc:
                raise IntegrityError("ledger event body is malformed") from exc
            offset += len(line)
        if stream is None:
            continue
        if stream in streams:
            raise IntegrityError(f"ledger stream appears in more than one shard: {stream}")
        streams.add(stream)
    return MergedLedger(_in_order(paths, keys), tuple(sorted(streams)))


def _in_order(paths: Sequence[Path], keys: list[bytes]) -> LedgerEvents:
    keys.sort()
    events = LedgerEvents(FileSet(paths), (_PLACE.unpack_from(key, len(key) - _PLACE.size) for key in keys))
    keys.clear()
    events.head = _lines_sha256(map(_content_line, events.raws()))
    return events


def published_events(path: Path, ledger: bytes) -> LedgerEvents:
    """The events of a published ledger, given with its bytes: every stream in it is verified.

    Like the events of :func:`merge_shards` they stay in the file, and each is read when it is used.
    """
    keys: list[bytes] = []
    streams: dict[str, list[tuple[int, int, int]]] = defaultdict(list)
    offset = 0
    for index, line in enumerate(io.BytesIO(ledger)):
        event = json.loads(line)
        if canonical_json(event) != line:
            raise IntegrityError(f"ledger event {index} is not canonical: {path}")
        try:
            streams[event["stream"]].append((event["sequence"], offset, len(line)))
            keys.append(_packed_key(event, line) + _PLACE.pack(0, offset, len(line), row_check(line)))
        except (AttributeError, KeyError, OverflowError, TypeError, ValueError) as exc:
            raise IntegrityError("ledger event body is malformed") from exc
        offset += len(line)
    for places in streams.values():
        check = _EventCheck()
        for _sequence, start, length in sorted(places):
            line = ledger[start:start + length]
            check.add(json.loads(line), line)
    return _in_order([path], keys)


# Projection.

@dataclass(frozen=True, slots=True)
class StateChange:
    from_state: ClaimState
    to_state: ClaimState
    round: int
    reason: str
    event_content_sha256: str        # order-independent; event ids depend on stream position
    adjudication_id: str | None = None


@dataclass(frozen=True, slots=True)
class ClaimView:
    claim: Claim                         # current state and duplicate_of
    history: tuple[StateChange, ...]
    proposal_sha256s: tuple[str, ...]
    # Lane of every proposal of this claim id, sorted; more than one entry means duplicate proposals
    # that merged into this claim (lead lane wins, then lowest package_id).
    proposal_lanes: tuple[Lane, ...] = ()
    origin_lanes: tuple[Lane, ...] = ()
    proposal_packages: tuple[str, ...] = ()
    origin_submissions: tuple[OriginSubmission, ...] = ()
    statement_disagreement: bool = False

    @property
    def duplicate_proposals(self) -> dict[Lane, int]:
        """Proposals beyond the canonical one, counted by the lane that made them."""
        counts = {lane: 0 for lane in Lane}
        remaining = list(self.proposal_lanes)
        if self.claim.lane in remaining:
            remaining.remove(self.claim.lane)
        for lane in remaining:
            counts[lane] += 1
        return counts


@dataclass(frozen=True, slots=True)
class EvidenceRequestView:
    request_id: str
    claim_id: str
    predicate: Predicate | None
    requested_kind: str | None
    opened: int                          # number of open events
    outcomes: tuple[EvidenceRequestOutcome, ...]
    anchors: tuple[str, ...] = ()
    question: str | None = None
    specialist: str | None = None
    obligation_id: str | None = None
    reason_code: str | None = None
    relation_ids: tuple[str, ...] = ()
    warrant_ids: tuple[str, ...] = ()
    superseded_by: str | None = None


@dataclass(frozen=True, slots=True)
class _Items:
    """A list of the projection document whose items are made one at a time."""
    items: Iterable[Any]


@dataclass(frozen=True, slots=True)
class _Members:
    """The same for an object, in the order of its keys."""
    items: Iterable[tuple[str, Any]]


@dataclass(frozen=True, slots=True)
class Projection:
    head: str
    claims: Mapping[str, ClaimView]
    relations: Mapping[str, tuple[EvidenceRelation, ...]]
    gaps: tuple[Gap, ...]
    cells: Mapping[str, tuple[CellRecord, ...]]
    evidence_requests: Mapping[str, EvidenceRequestView] = field(default_factory=dict)
    # claim id -> its judge verdicts, ordered by verdict id (review-judge-and-poc.md section 3.4).
    judge_verdicts: Mapping[str, tuple[JudgeVerdict, ...]] = field(default_factory=dict)
    attack_chains: Mapping[str, "ChainView"] = field(default_factory=dict)

    def to_json(self, names: Collection[str] | None = None) -> dict[str, Any]:
        """The whole document, or only the members in ``names``."""
        return {name: dict(value.items) if isinstance(value, _Members) else list(value.items)
                if isinstance(value, _Items) else value for name, value in self._parts().items()
                if names is None or name in names}

    def chunks(self) -> Iterator[bytes]:
        """``canonical_json(self.to_json())`` in pieces, so that the whole document is never in memory."""
        return document_chunks({
            name: RowStream((encoded_member(*item) for item in value.items), mapping=True)
            if isinstance(value, _Members) else RowStream(canonical_json(item)[:-1] for item in value.items)
            if isinstance(value, _Items) else value for name, value in self._parts().items()})

    def _parts(self) -> dict[str, Any]:
        parts = {
            "schema": "appsec-review/claim-projection/1", "ledger_head_sha256": self.head,
            "claims": _Items({
                **claim_json(view.claim),
                "state_history": [
                    {"from_state": change.from_state.value, "to_state": change.to_state.value, "round": change.round,
                     "reason": change.reason, "event_content_sha256": change.event_content_sha256,
                     "adjudication_id": change.adjudication_id}
                    for change in view.history],
                "origin_lanes": [lane.value for lane in (view.origin_lanes or (view.claim.lane,))],
                "proposal_packages": list(view.proposal_packages or (view.claim.package_id,)),
                "origin_submissions": [sub.to_json() for sub in view.origin_submissions],
                "statement_disagreement": view.statement_disagreement,
            } for _, view in sorted(self.claims.items())),
            "relations": _Members((claim_id, [relation_json(item) for item in items])
                                  for claim_id, items in sorted(self.relations.items())),
            "gaps": _Items(gap_json(gap) for gap in self.gaps),
            "cells": _Members((cell_id, [cell_json(item) for item in items])
                              for cell_id, items in sorted(self.cells.items())),
            "evidence_requests": _Items({
                "request_id": view.request_id, "claim_id": view.claim_id,
                "predicate": view.predicate.value if view.predicate else None,
                "requested_kind": view.requested_kind, "opened": view.opened,
                "outcomes": [outcome.value for outcome in view.outcomes],
                **({"anchors": list(view.anchors)} if view.anchors else {}),
                **({"question": view.question} if view.question is not None else {}),
                **({"specialist": view.specialist} if view.specialist is not None else {}),
                **({"obligation_id": view.obligation_id} if view.obligation_id is not None else {}),
                **({"reason_code": view.reason_code} if view.reason_code is not None else {}),
                **({"relation_ids": list(view.relation_ids)} if view.relation_ids else {}),
                **({"warrant_ids": list(view.warrant_ids)} if view.warrant_ids else {}),
                **({"superseded_by": view.superseded_by} if view.superseded_by is not None else {})}
                for _, view in sorted(self.evidence_requests.items())),
        }
        if self.judge_verdicts:               # a review without a judge projects exactly as before
            parts["judge_verdicts"] = _Members((claim_id, [judge_verdict_json(item) for item in items])
                                               for claim_id, items in sorted(self.judge_verdicts.items()))
        if self.attack_chains:
            parts["attack_chains"] = _Members((chain_id, self.attack_chains[chain_id].to_json())
                                              for chain_id in sorted(self.attack_chains))
        return parts

    def sha256(self) -> str:
        digest = hashlib.sha256()
        for chunk in self.chunks():
            digest.update(chunk)
        return digest.hexdigest()


_IDENTITY_FIELDS = ("affected_entities", "weakness_cwe", "security_predicate")
_LANE_ORDER = {lane: index for index, lane in enumerate(Lane)}


@dataclass(frozen=True, slots=True)
class ChainView:
    proposal: chains.Proposal
    proposal_artifact: chains.Artifact
    challenges: tuple[chains.Challenge, ...]
    decision: chains.Decision | None

    def to_json(self) -> dict[str, Any]:
        if chains.is_summarized(self.proposal):
            # Everything else is in the ledger and, with the evidence, in the two artifacts.
            return {"status": self.decision.status.value if self.decision else None,
                    "component_claim_ids": [item.claim_id for item in self.proposal.components],
                    "proposal_artifact": chains.document(self.proposal_artifact),
                    "artifact": chains.document(self.decision.artifact) if self.decision else None,
                    "cells": [actor.conversation_id for actor in (
                        self.proposal.composer, *(item.actor for item in self.challenges))]}
        return {"proposal": chains.document(self.proposal), "proposal_artifact": chains.document(self.proposal_artifact),
                "challenges": [chains.document(item) for item in self.challenges],
                "decision": chains.document(self.decision) if self.decision else None}


class ChainViews(Mapping[str, ChainView]):
    """The chains of a ledger by id. A view is built from its events when it is asked for."""

    def __init__(self, events: Sequence[Mapping[str, Any]], places: Mapping[str, range]) -> None:
        self._events, self._places = events, places

    def __getitem__(self, chain_id: str) -> ChainView:
        return _chain_view(chain_id, map(self._events.__getitem__, self._places[chain_id]))

    def __contains__(self, chain_id: object) -> bool:
        return chain_id in self._places

    def __iter__(self) -> Iterator[str]:
        return iter(self._places)

    def __len__(self) -> int:
        return len(self._places)


def _chain_view(chain_id: str, events: Iterable[Mapping[str, Any]]) -> ChainView:
    """One chain from all its events; the canonical order keeps them next to each other."""
    records: dict[tuple[EventKind, str], Any] = {}
    for event in events:
        kind, body, subject = EventKind(event["kind"]), event["body"], event["subject_id"]
        _validate_chain_body(kind, subject, body)
        if kind is EventKind.CHAIN_PROPOSED:
            item: Any = (chains.proposal_from_json(body["proposal"]), chains.Artifact(**body["artifact"]))
        elif kind is EventKind.CHAIN_CHALLENGED:
            item = chains.challenge_from_json(body["challenge"])
        else:
            item = chains.decision_from_json(body["decision"])
        if records.setdefault((kind, subject), item) != item:
            raise IntegrityError(f"conflicting chain {_CHAIN_RECORDS[kind]}: {subject}")
    if (EventKind.CHAIN_PROPOSED, chain_id) not in records:
        raise IntegrityError("chain challenge or decision names an unknown proposal")
    proposal, artifact = records[EventKind.CHAIN_PROPOSED, chain_id]
    checked = tuple(sorted((item for (kind, _subject), item in records.items()
                            if kind is EventKind.CHAIN_CHALLENGED), key=lambda item: item.challenge_id))
    decision = records.get((EventKind.CHAIN_DECIDED, chain_id))
    status, limitations = chains.decide(proposal, checked)
    if decision and (decision.status is not status or decision.limitations != limitations
                     or decision.challenge_ids != tuple(item.challenge_id for item in checked)):
        raise IntegrityError("chain decision does not follow deterministic continuity/challenge policy")
    return ChainView(proposal, artifact, checked, decision)


def _chain_projection(events: Sequence[Mapping[str, Any]], places: Mapping[str, range],
                      claims: Mapping[str, ClaimView]) -> ChainViews:
    """Check every chain against the claims it joins."""
    views = ChainViews(events, places)
    for view in views.values():
        for component in view.proposal.components:
            claim = claims.get(component.claim_id)
            if (claim is None or claim.claim.state is not component.state
                    or not claim.history or claim.history[-1].adjudication_id != component.adjudication_id):
                raise IntegrityError("chain component is not bound to the accepted final adjudication")
    return views


def _build_origin_submissions(proposals: Sequence[tuple[Claim, str]]) -> tuple[OriginSubmission, ...]:
    ordered = sorted(
        proposals,
        key=lambda pair: (_LANE_ORDER[pair[0].lane], pair[0].package_id, pair[1], pair[0].statement),
    )
    submissions: list[OriginSubmission] = []
    seen: set[tuple[str, str, tuple[str, ...], str, tuple[str, ...], str]] = set()
    for claim, digest in ordered:
        if not (claim.package_id and claim.origin_cell_ids and claim.statement and digest):
            continue
        key = (claim.lane.value, claim.package_id, claim.origin_cell_ids, claim.statement, claim.preconditions, digest)
        if key in seen:
            continue
        seen.add(key)
        submissions.append(
            OriginSubmission(
                lane=claim.lane.value,
                package_id=claim.package_id,
                origin_cell_ids=claim.origin_cell_ids,
                statement=claim.statement,
                preconditions=claim.preconditions,
                proposal_event_sha256=digest,
            )
        )
    return tuple(submissions)


def _merge_proposals(proposals: list[tuple[Claim, str]]) -> tuple[Claim, tuple[str, ...]]:
    first = proposals[0][0]
    for claim, _ in proposals[1:]:
        if any(getattr(claim, name) != getattr(first, name) for name in _IDENTITY_FIELDS):
            raise IntegrityError(f"claim identity collision with unequal content: {first.claim_id}")
    canonical = min(
        (claim for claim, _ in proposals),
        key=lambda claim: (_LANE_ORDER[claim.lane], claim.package_id, claim.statement, claim.preconditions),
    )
    cells = tuple(sorted({cell for claim, _ in proposals for cell in claim.origin_cell_ids}))
    merged_preconditions = merge_preconditions(*(claim for claim, _ in proposals))
    return (
        replace(canonical, origin_cell_ids=cells, preconditions=merged_preconditions),
        tuple(sorted(digest for _, digest in proposals)),
    )


def _walk(claim_id: str, transitions: list[tuple[int, ClaimState, ClaimState, str | None, dict[str, Any]]]
          ) -> tuple[ClaimState, str | None, tuple[StateChange, ...]]:
    """Apply transitions round by round, following from_state; order-independent and strict."""
    state, duplicate_of, history = ClaimState.PROPOSED, None, []
    by_round: dict[int, list] = defaultdict(list)
    for item in transitions:
        by_round[item[0]].append(item)
    for round_ in sorted(by_round):
        pending = by_round[round_]
        while pending:
            matches = [item for item in pending if item[1] is state]
            if not matches:
                raise IntegrityError(f"claim {claim_id} has a transition that does not follow state {state}")
            if len({(item[2], item[3]) for item in matches}) > 1:
                raise IntegrityError(f"claim {claim_id} has ambiguous transitions from {state}")
            item = min(matches, key=lambda candidate: sha256_hex(event_content(candidate[4])))
            pending.remove(item)
            check_transition(state, item[2])
            state, event = item[2], item[4]
            if state is ClaimState.DUPLICATE:
                duplicate_of = item[3]
            elif duplicate_of is not None:
                raise IntegrityError(f"duplicate claim {claim_id} cannot transition further")
            history.append(StateChange(item[1], item[2], round_, event["body"]["reason"],
                                       sha256_hex(event_content(event)), event["body"].get("adjudication_id")))
    return state, duplicate_of, tuple(history)


def project(events: Iterable[Mapping[str, Any]]) -> Projection:
    """Pure deterministic projection of ledger events; the input order does not matter."""
    try:
        ordered = events if isinstance(events, LedgerEvents) else sorted(events, key=canonical_key)
        chain_places: dict[str, range] = {}
        proposals: dict[str, list[tuple[Claim, str]]] = defaultdict(list)
        transitions: dict[str, list] = defaultdict(list)
        relations: dict[str, EvidenceRelation] = {}
        gaps: dict[str, Gap] = {}
        cells: dict[str, list[CellRecord]] = defaultdict(list)
        opened: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
        closed: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
        verdicts: dict[str, JudgeVerdict] = {}
        for place, event in enumerate(ordered):
            kind, subject, body = EventKind(event["kind"]), event["subject_id"], event["body"]
            if kind in _CHAIN_KINDS:
                chain_id = _claim_key(event)
                first = chain_places.get(chain_id, range(place, place))
                chain_places[chain_id] = range(first.start, place + 1)
            elif kind is EventKind.CLAIM_PROPOSED:
                claim = claim_from_json(body["claim"])
                if claim.claim_id != subject or claim.state is not ClaimState.PROPOSED or claim.duplicate_of:
                    raise IntegrityError(f"claim proposal {subject} is not a proposed claim")
                proposals[subject].append((claim, sha256_hex(event_content(event))))
            elif kind is EventKind.STATE_TRANSITION:
                to_state = ClaimState(body["to_state"])
                if to_state is ClaimState.DUPLICATE:
                    raise IntegrityError("duplicate state is entered only through duplicate_marked")
                transitions[subject].append((body["round"], ClaimState(body["from_state"]), to_state, None, event))
            elif kind is EventKind.DUPLICATE_MARKED:
                if body["duplicate_of"] == subject:
                    raise IntegrityError(f"claim {subject} duplicates itself")
                transitions[subject].append((body["round"], ClaimState.PROPOSED, ClaimState.DUPLICATE,
                                             body["duplicate_of"], event))
            elif kind is EventKind.RELATION_ADDED:
                relation = relation_from_json(body["relation"])
                if relation.relation_id != subject or relations.get(subject, relation) != relation:
                    raise IntegrityError(f"evidence relation identity collision: {subject}")
                relations[subject] = relation
            elif kind is EventKind.GAP_RECORDED:
                gap = gap_from_json(body["gap"])
                if gap.gap_id != subject or gaps.get(subject, gap) != gap:
                    raise IntegrityError(f"gap identity collision: {subject}")
                gaps[subject] = gap
            elif kind is EventKind.CELL_TERMINAL:
                cell = cell_from_json(body["cell"])
                if cell.cell_id != subject:
                    raise IntegrityError(f"cell record does not match its subject: {subject}")
                cells[subject].append(cell)
            elif kind is EventKind.EVIDENCE_REQUEST_OPENED:
                opened[subject].append(body)
            elif kind is EventKind.JUDGE_VERDICT:
                verdict = judge_verdict_from_json(body["verdict"])
                if verdict.verdict_id != subject or verdicts.get(subject, verdict) != verdict:
                    raise IntegrityError(f"judge verdict identity collision: {subject}")
                verdicts[subject] = verdict
            else:
                EvidenceRequestOutcome(body["outcome"])
                closed[subject].append(body)
    except (KeyError, TypeError, ValueError) as exc:
        raise IntegrityError(f"ledger event body is malformed: {exc}") from exc

    claims: dict[str, ClaimView] = {}
    for claim_id, items in proposals.items():
        claim, event_ids = _merge_proposals(items)
        state, duplicate_of, history = _walk(claim_id, transitions.pop(claim_id, []))
        proposal_lanes = tuple(sorted((item.lane for item, _ in items), key=_LANE_ORDER.__getitem__))
        present_lanes = {item.lane for item, _ in items}
        origin_lanes = tuple(lane for lane in Lane if lane in present_lanes)
        proposal_packages = tuple(sorted({item.package_id for item, _ in items}))
        origin_submissions = _build_origin_submissions(items)
        statements = {sub.statement for sub in origin_submissions} or {item.statement for item, _ in items}
        claims[claim_id] = ClaimView(
            replace(claim, state=state, duplicate_of=duplicate_of),
            history,
            event_ids,
            proposal_lanes,
            origin_lanes=origin_lanes,
            proposal_packages=proposal_packages,
            origin_submissions=origin_submissions,
            statement_disagreement=len(statements) > 1,
        )
    if transitions:
        raise IntegrityError(f"state transition for unknown claim: {sorted(transitions)[0]}")
    by_claim: dict[str, list[EvidenceRelation]] = defaultdict(list)
    for relation in relations.values():
        if relation.claim_id not in claims:
            raise IntegrityError(f"evidence relation for unknown claim: {relation.relation_id}")
        by_claim[relation.claim_id].append(relation)
    judged: dict[str, list[JudgeVerdict]] = defaultdict(list)
    for verdict in verdicts.values():
        if verdict.claim_id not in claims:
            raise IntegrityError(f"judge verdict for unknown claim: {verdict.verdict_id}")
        judged[verdict.claim_id].append(verdict)
    requests: dict[str, EvidenceRequestView] = {}
    for request_id in sorted(set(opened) | set(closed)):
        first = (opened.get(request_id) or closed[request_id])[0]
        if any(body["claim_id"] != first["claim_id"] for body in opened[request_id] + closed[request_id]):
            raise IntegrityError(f"evidence request changes claim: {request_id}")
        if first["claim_id"] not in claims:
            raise IntegrityError(f"evidence request for unknown claim: {request_id}")
        source = opened[request_id][0] if opened.get(request_id) else None
        if source and any(any(body.get(key) != source.get(key) for key in (
                "predicate", "requested_kind", "anchors", "question", "specialist", "obligation_id"))
                          for body in opened[request_id]):
            raise IntegrityError(f"evidence request changes its question or scope: {request_id}")
        obligation_ids = {
            body["obligation_id"]
            for body in opened.get(request_id, []) + closed.get(request_id, [])
            if body.get("obligation_id") is not None
        }
        if len(obligation_ids) > 1:
            raise IntegrityError(f"evidence request changes obligation_id: {request_id}")
        close_source = closed[request_id][0] if closed.get(request_id) else None
        requests[request_id] = EvidenceRequestView(
            request_id, first["claim_id"], Predicate(source["predicate"]) if source else None,
            source["requested_kind"] if source else None, len(opened.get(request_id, ())),
            tuple(sorted(EvidenceRequestOutcome(body["outcome"]) for body in closed.get(request_id, ()))),
            tuple(source.get("anchors", ())) if source else (), source.get("question") if source else None,
            source.get("specialist") if source else None,
            obligation_id=next(iter(obligation_ids)) if obligation_ids else None,
            reason_code=close_source.get("reason_code") if close_source else None,
            relation_ids=tuple(sorted({rel for body in closed.get(request_id, ())
                                       for rel in body.get("relation_ids", ())})),
            warrant_ids=tuple(sorted({wid for body in closed.get(request_id, ())
                                      for wid in body.get("warrant_ids", ())})),
            superseded_by=close_source.get("superseded_by") if close_source else None)
    return Projection(
        head=ordered.head if isinstance(ordered, LedgerEvents) else ledger_head(ordered),
        claims=dict(sorted(claims.items())),
        relations={claim_id: tuple(sorted(items, key=lambda item: item.relation_id))
                   for claim_id, items in sorted(by_claim.items())},
        gaps=tuple(sorted(gaps.values(), key=lambda gap: gap.gap_id)),
        cells={cell_id: tuple(sorted(items, key=lambda item: sha256_hex(cell_json(item))))
               for cell_id, items in sorted(cells.items())},
        evidence_requests=requests,
        judge_verdicts={claim_id: tuple(sorted(items, key=lambda item: item.verdict_id))
                        for claim_id, items in sorted(judged.items())},
        attack_chains=_chain_projection(ordered, chain_places, claims),
    )


def state_counts(projection: Projection) -> Counter[ClaimState]:
    return Counter(view.claim.state for view in projection.claims.values())
