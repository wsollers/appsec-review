"""Cooperating stage pools, lock-free Maildir ticket handoff, and bounded re-analysis contracts.

Provides two core primitives shared by ``job_inference_security_review`` and
``job_independent_review_club``:

1. :class:`AtomicMaildirSpool`: lock-free atomic file handoff on a shared filesystem. Producers
   serialize and ``fsync`` a private staging file (``staging/.tmp-<uuid>.json``), then atomically
   publish via ``os.replace`` (POSIX ``rename(2)``) into ``<stage>_inbox/<prio>-<seq>-<uuid>.json``.
   Consumers claim tickets via atomic ``os.replace`` into ``<stage>_claimed/`` (catching
   ``FileNotFoundError`` on contention) with zero file locks, zero partial reads, and zero lock
   hold across JSON encoding, hashing, or disk I/O.
2. :class:`CooperatingStagePipeline`: concurrent ``AnalysisPool`` <-> ``JudgingRefutingPool``
   cooperating worker pools with priority feedback routing (in-flight ``ReanalysisTicket`` bounces
   and ``JudgeSettlementTicket`` items take priority ``0`` ahead of cold ``DiscoveryTicket`` items
   at priority ``1``) and exact active-work-unit reference counting so pools never deadlock and
   never shut down prematurely while a bounce is in flight. The pools have a fixed number of
   workers, or follow free capacity (``slots``) and ask for more cold work while there is room
   (``more_discovery``).
"""
from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
import heapq
import itertools
import json
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, Literal
from uuid import uuid4

from appsec_review.review.adjudication import Adjudication, DecidingRow, PredicateOutcome
from appsec_review.review.identity import sha256_hex
from appsec_review.review.models import (
    Claim,
    ClaimState,
    EvidenceRelation,
    Predicate,
    Role,
)
from appsec_review.review.verifier_facts import VerifierFacts
from appsec_review.review.verifier_models import machine_check_missing
from appsec_review.review.verifier_pair import PanelOutcome, VerifierResult
from appsec_review.runtime.capacity import CapacityExecutor
from appsec_review.storage.atomic import timed_fsync
from appsec_review.storage.shared import PublicationThreadPoolExecutor

MAILDIR_TICKET_SCHEMA = "appsec-review/streaming-stage-ticket/1"
MAX_TICKET_PRIORITY = 99        # two digits in the ticket file name
REANALYSIS_TICKET_SCHEMA = "appsec-review/reanalysis-ticket/1"

_STAGE_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_OPAQUE_ID_RE = re.compile(
    r"\b(?:cell-[0-9a-f]{16,64}|actor-[0-9a-f]{16,64}|ptc_[0-9a-f]{24}|tm_[0-9a-f]{16}|"
    r"asg_[0-9a-f]{24}|att_[0-9a-f]{24}|msg_[0-9a-f]{24})\b",
    re.IGNORECASE,
)
_TOOL_OBS_TOKEN_RE = re.compile(r"asr:tool_observation:[0-9a-f]{16,64}", re.IGNORECASE)
_ROLE_TOKENS: tuple[str, ...] = tuple(
    sorted({role.value for role in Role}, key=lambda s: (-len(s), s))
)
_SUPERVISE_SECONDS = 0.5
Pool = Literal["analysis", "judging", "gate"]
Kind = Literal["discovery", "reanalysis", "gate", "verify_refute", "judge_settle"]
_JSON_OPTS: dict[str, Any] = {"sort_keys": True, "separators": (",", ":"), "ensure_ascii": False}


def _canonical_bytes(payload: Mapping[str, Any]) -> bytes:
    return (json.dumps(payload, **_JSON_OPTS) + "\n").encode("utf-8")


@dataclass(frozen=True, slots=True)
class SpoolTicketRef:
    """Reference to an atomically published Maildir stage ticket."""

    stage: str
    ticket_name: str
    inbox_path: Path
    sha256: str


@dataclass(frozen=True, slots=True)
class ClaimedSpoolTicket:
    """A stage ticket atomically claimed by one worker via ``os.replace``."""

    stage: str
    ticket_name: str
    claimed_path: Path
    done_path: Path
    payload: Mapping[str, Any]


class AtomicMaildirSpool:
    """Lock-free Maildir ticket spool using worker-private writes + atomic ``os.replace``.

    Layout under ``root``::

        staging/.tmp-<uuid>.json
        <stage>_inbox/<prio:02d>-<seq:08d>-<uuid>.json
        <stage>_claimed/<prio:02d>-<seq:08d>-<uuid>.json.<worker_id>
        <stage>_done/<prio:02d>-<seq:08d>-<uuid>.json

    Zero locks are acquired during ``publish``, ``claim_next``, ``complete``, or ``read_done``.
    """

    def __init__(
        self,
        root: Path,
        stages: Iterable[str] = ("analysis", "judging", "settled"),
        *,
        fsync: bool = True,
    ) -> None:
        self.root = Path(root)
        self.fsync = bool(fsync)
        self._seq = itertools.count(1)
        self.staging_dir = self.root / "staging"
        self.staging_dir.mkdir(parents=True, exist_ok=True)
        self._stage_dirs: dict[str, tuple[Path, Path, Path]] = {}
        for stage in stages:
            self._ensure_stage(stage)

    def _ensure_stage(self, stage: str) -> tuple[Path, Path, Path]:
        existing = self._stage_dirs.get(stage)
        if existing is not None:
            return existing
        if not isinstance(stage, str) or not _STAGE_NAME_RE.fullmatch(stage):
            raise ValueError(f"invalid spool stage name: {stage!r}")
        inbox = self.root / f"{stage}_inbox"
        claimed = self.root / f"{stage}_claimed"
        done = self.root / f"{stage}_done"
        inbox.mkdir(parents=True, exist_ok=True)
        claimed.mkdir(parents=True, exist_ok=True)
        done.mkdir(parents=True, exist_ok=True)
        dirs = (inbox, claimed, done)
        self._stage_dirs[stage] = dirs
        return dirs

    def _write_private_temp(self, data: bytes) -> Path:
        tmp_path = self.staging_dir / f".tmp-{uuid4().hex}.json"
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                if self.fsync:
                    timed_fsync(stream.fileno())
        except BaseException:
            try:
                os.unlink(tmp_path)
            except FileNotFoundError:
                pass
            raise
        return tmp_path

    def publish(
        self,
        stage: str,
        payload: Mapping[str, Any],
        *,
        priority: int = 1,
        ticket_key: str | None = None,
    ) -> SpoolTicketRef:
        """Write a private temp ticket and atomically ``os.replace`` into ``<stage>_inbox/``."""
        if type(priority) is not int or not 0 <= priority <= MAX_TICKET_PRIORITY:
            raise ValueError(f"ticket priority must be an integer in [0, {MAX_TICKET_PRIORITY}]")
        inbox_dir, _, _ = self._ensure_stage(stage)
        seq = next(self._seq)
        uid = uuid4().hex
        envelope = {
            "schema": MAILDIR_TICKET_SCHEMA,
            "stage": stage,
            "priority": priority,
            "seq": seq,
            "ticket_uid": uid,
            **({"ticket_key": str(ticket_key)} if ticket_key is not None else {}),
            "payload": dict(payload),
        }
        encoded = _canonical_bytes(envelope)
        digest = sha256_hex(envelope)
        tmp_path = self._write_private_temp(encoded)
        ticket_name = f"{priority:02d}-{seq:08d}-{uid}.json"
        final_path = inbox_dir / ticket_name
        os.replace(tmp_path, final_path)
        return SpoolTicketRef(
            stage=stage,
            ticket_name=ticket_name,
            inbox_path=final_path,
            sha256=digest,
        )

    def claim_by_ref(
        self,
        ref: SpoolTicketRef,
        *,
        worker_id: str | None = None,
    ) -> ClaimedSpoolTicket | None:
        """Atomically claim one exact ``SpoolTicketRef`` without scanning when known in-process."""
        inbox_dir, claimed_dir, done_dir = self._ensure_stage(ref.stage)
        wid = worker_id or uuid4().hex[:12]
        src = inbox_dir / ref.ticket_name
        dst = claimed_dir / f"{ref.ticket_name}.{wid}"
        try:
            os.replace(src, dst)
        except FileNotFoundError:
            return None
        doc = json.loads(dst.read_text(encoding="utf-8"))
        return ClaimedSpoolTicket(
            stage=ref.stage,
            ticket_name=ref.ticket_name,
            claimed_path=dst,
            done_path=done_dir / ref.ticket_name,
            payload=doc["payload"],
        )

    def claim_next(
        self,
        stage: str,
        *,
        worker_id: str | None = None,
    ) -> ClaimedSpoolTicket | None:
        """Scan ``<stage>_inbox/`` in ``(priority, seq)`` order and atomically claim one ticket."""
        inbox_dir, claimed_dir, done_dir = self._ensure_stage(stage)
        wid = worker_id or uuid4().hex[:12]
        try:
            names = sorted(
                entry.name
                for entry in os.scandir(inbox_dir)
                if entry.name.endswith(".json") and not entry.name.startswith(".")
            )
        except FileNotFoundError:
            return None
        for name in names:
            src = inbox_dir / name
            dst = claimed_dir / f"{name}.{wid}"
            try:
                os.replace(src, dst)
            except FileNotFoundError:
                continue
            doc = json.loads(dst.read_text(encoding="utf-8"))
            return ClaimedSpoolTicket(
                stage=stage,
                ticket_name=name,
                claimed_path=dst,
                done_path=done_dir / name,
                payload=doc["payload"],
            )
        return None

    def complete(
        self,
        claimed: ClaimedSpoolTicket,
        *,
        result_payload: Mapping[str, Any] | None = None,
    ) -> Path:
        """Atomically finalize a claimed ticket into ``<stage>_done/``."""
        self._ensure_stage(claimed.stage)
        if result_payload is None:
            os.replace(claimed.claimed_path, claimed.done_path)
            return claimed.done_path
        envelope = {
            "schema": MAILDIR_TICKET_SCHEMA,
            "stage": claimed.stage,
            "ticket_name": claimed.ticket_name,
            "payload": dict(result_payload),
        }
        tmp_path = self._write_private_temp(_canonical_bytes(envelope))
        os.replace(tmp_path, claimed.done_path)
        try:
            os.unlink(claimed.claimed_path)
        except FileNotFoundError:
            pass
        return claimed.done_path

    def read_done(self, stage: str) -> list[dict[str, Any]]:
        """Read all completed payloads in ``<stage>_done/`` sorted canonically by ticket filename."""
        _, _, done_dir = self._ensure_stage(stage)
        try:
            names = sorted(
                entry.name
                for entry in os.scandir(done_dir)
                if entry.name.endswith(".json") and not entry.name.startswith(".")
            )
        except FileNotFoundError:
            return []
        results: list[dict[str, Any]] = []
        for name in names:
            doc = json.loads((done_dir / name).read_text(encoding="utf-8"))
            results.append(dict(doc.get("payload", doc)))
        return results


# ------------------------------------------------------------------------------------------------
# Re-analysis contracts, digest computation, and sanitization


class ReanalysisTriggerReason(StrEnum):
    """Structured reasons why Judging/Refuting/Verifying bounces a claim back to Analysis."""

    MISSING_REQUIRED_PREDICATE = "missing_required_predicate"
    OPEN_EVIDENCE_OBLIGATION = "open_evidence_obligation"
    BLUE_SCOPE_CRITIQUE = "blue_scope_critique"


@dataclass(frozen=True, slots=True)
class ReanalysisTicket:
    """Bounded, sanitized re-analysis request pushed back to the cooperating Analysis Pool."""

    ticket_id: str
    package_id: str
    claim_id: str
    bounce_index: int
    trigger_reasons: tuple[ReanalysisTriggerReason, ...]
    missing_predicates: tuple[Predicate, ...]
    target_entities: tuple[str, ...]
    prior_evidence_digest: str
    sanitized_questions: tuple[str, ...] = ()
    pending_requests: tuple[Mapping[str, Any], ...] = ()
    fulfilled_evidence: tuple[Mapping[str, Any], ...] = ()

    @classmethod
    def build(
        cls,
        *,
        package_id: str,
        claim_id: str,
        bounce_index: int,
        trigger_reasons: Iterable[ReanalysisTriggerReason],
        missing_predicates: Iterable[Predicate],
        target_entities: Iterable[str],
        prior_evidence_digest: str,
        sanitized_questions: Iterable[str] = (),
        pending_requests: Sequence[Mapping[str, Any]] = (),
        fulfilled_evidence: Sequence[Mapping[str, Any]] = (),
        scanner_blind: bool = False,
    ) -> "ReanalysisTicket":
        if type(bounce_index) is not int or bounce_index < 1:
            raise ValueError("bounce_index must be >= 1")
        ordered_reasons = tuple(sorted({ReanalysisTriggerReason(r) for r in trigger_reasons}, key=lambda r: r.value))
        ordered_preds = tuple(sorted({Predicate(p) for p in missing_predicates}, key=lambda p: p.value))
        clean_entities = tuple(
            sorted({
                str(e)
                for e in target_entities
                if str(e) and (not scanner_blind or not str(e).startswith("asr:tool_observation:"))
            })
        )
        clean_questions = tuple(str(q) for q in sanitized_questions if str(q).strip())
        body = {
            "package_id": package_id,
            "claim_id": claim_id,
            "bounce_index": bounce_index,
            "trigger_reasons": [r.value for r in ordered_reasons],
            "missing_predicates": [p.value for p in ordered_preds],
            "target_entities": list(clean_entities),
            "prior_evidence_digest": prior_evidence_digest,
            "sanitized_questions": list(clean_questions),
        }
        return cls(
            ticket_id=f"reanalysis-{sha256_hex({'kind': 'reanalysis', 'version': 1, 'body': body})}",
            package_id=package_id,
            claim_id=claim_id,
            bounce_index=bounce_index,
            trigger_reasons=ordered_reasons,
            missing_predicates=ordered_preds,
            target_entities=clean_entities,
            prior_evidence_digest=prior_evidence_digest,
            sanitized_questions=clean_questions,
            pending_requests=tuple(dict(item) for item in pending_requests),
            fulfilled_evidence=tuple(dict(item) for item in fulfilled_evidence),
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "schema": REANALYSIS_TICKET_SCHEMA,
            "ticket_id": self.ticket_id,
            "package_id": self.package_id,
            "claim_id": self.claim_id,
            "bounce_index": self.bounce_index,
            "trigger_reasons": [r.value for r in self.trigger_reasons],
            "missing_predicates": [p.value for p in self.missing_predicates],
            "target_entities": list(self.target_entities),
            "prior_evidence_digest": self.prior_evidence_digest,
            "sanitized_questions": list(self.sanitized_questions),
            "pending_requests": [dict(item) for item in self.pending_requests],
            "fulfilled_evidence": [dict(item) for item in self.fulfilled_evidence],
        }

    @classmethod
    def from_json(cls, raw: Mapping[str, Any]) -> "ReanalysisTicket":
        if raw.get("schema") != REANALYSIS_TICKET_SCHEMA:
            raise ValueError(f"unexpected reanalysis ticket schema: {raw.get('schema')!r}")
        return cls(
            ticket_id=str(raw["ticket_id"]),
            package_id=str(raw["package_id"]),
            claim_id=str(raw["claim_id"]),
            bounce_index=int(raw["bounce_index"]),
            trigger_reasons=tuple(ReanalysisTriggerReason(str(r)) for r in raw.get("trigger_reasons", ())),
            missing_predicates=tuple(Predicate(str(p)) for p in raw.get("missing_predicates", ())),
            target_entities=tuple(str(e) for e in raw.get("target_entities", ())),
            prior_evidence_digest=str(raw["prior_evidence_digest"]),
            sanitized_questions=tuple(str(q) for q in raw.get("sanitized_questions", ())),
            pending_requests=tuple(dict(item) for item in raw.get("pending_requests", ())),
            fulfilled_evidence=tuple(dict(item) for item in raw.get("fulfilled_evidence", ())),
        )


@dataclass(frozen=True, slots=True)
class ReanalysisDecision:
    """Deterministic outcome of :func:`evaluate_reanalysis_eligibility`."""

    eligible: bool
    stop_reason: str | None
    trigger_reasons: tuple[ReanalysisTriggerReason, ...]
    missing_predicates: tuple[Predicate, ...]
    evidence_digest: str


def compute_claim_evidence_digest(
    claim: Claim,
    relations: Iterable[EvidenceRelation],
) -> str:
    """Compute a round-free, actor-free canonical digest of ``claim`` and its semantic relations."""
    semantic_relations = sorted({
        (
            rel.entity_id,
            rel.predicate.value,
            rel.kind.value,
            rel.admissibility.value,
            bool(rel.complete),
        )
        for rel in relations
        if rel.claim_id == claim.claim_id and getattr(rel, "provenance", None) is None
    })
    return sha256_hex({
        "claim_id": claim.claim_id,
        "weakness_cwe": claim.weakness_cwe,
        "security_predicate": str(claim.security_predicate),
        "preconditions": list(claim.preconditions),
        "affected_entities": list(claim.affected_entities),
        "relations": [list(item) for item in semantic_relations],
    })


def compute_proposition_digest(
    *,
    claim_id: str,
    neutral_predicate: str,
    affected_entities: Sequence[str],
    citations: Sequence[str],
    lead_position: str = "",
) -> str:
    """Compute a canonical digest of an Independent Review Club candidate proposition."""
    return sha256_hex({
        "claim_id": str(claim_id),
        "neutral_predicate": " ".join(str(neutral_predicate).split()),
        "affected_entities": sorted(set(map(str, affected_entities))),
        "citations": sorted(set(map(str, citations))),
        "lead_position": str(lead_position),
    })


def sanitize_reanalysis_questions(
    questions: Iterable[str],
    *,
    scanner_blind: bool = False,
    extra_markers: Iterable[str] = (),
    max_questions: int = 4,
    max_chars: int = 400,
) -> tuple[str, ...]:
    """Scrub role names, actor/cell IDs, and (when blind) SAST tokens from re-analysis questions."""
    extra = tuple(sorted({str(m) for m in extra_markers if str(m).strip()}, key=lambda s: (-len(s), s)))
    cleaned_list: list[str] = []
    for raw in questions:
        if not isinstance(raw, str):
            continue
        text = " ".join(raw.split()).strip()
        if not text:
            continue
        text = _OPAQUE_ID_RE.sub("[redacted]", text)
        if scanner_blind:
            text = _TOOL_OBS_TOKEN_RE.sub("[redacted]", text)
        for role_tok in _ROLE_TOKENS:
            text = re.sub(re.escape(role_tok), "reviewer", text, flags=re.IGNORECASE)
        for marker in extra:
            text = text.replace(marker, "[redacted]")
        text = " ".join(text.split()).strip()[:max_chars]
        if text and text not in cleaned_list:
            cleaned_list.append(text)
            if len(cleaned_list) >= max_questions:
                break
    return tuple(cleaned_list)


def evaluate_reanalysis_eligibility(
    claim: Claim,
    adjudication: Adjudication,
    relations: Iterable[EvidenceRelation],
    *,
    bounce_index: int,
    max_reanalysis_bounces: int,
    prior_digests: Collection[str] = (),
    open_requests: Sequence[Mapping[str, Any]] = (),
    blue_dispositions: Sequence[str | None] = (),
    budget_allows: bool = True,
) -> ReanalysisDecision:
    """Pure deterministic check deciding whether ``claim`` bounces back to Analysis."""
    digest = compute_claim_evidence_digest(claim, relations)
    unresolved_required = tuple(
        ps.predicate
        for ps in adjudication.predicates
        if ps.required and ps.outcome in {PredicateOutcome.UNRESOLVED, PredicateOutcome.CONFLICTED}
    )
    contradicted_required = tuple(
        ps.predicate
        for ps in adjudication.predicates
        if ps.required and ps.outcome is PredicateOutcome.CONTRADICTED
    )

    if bounce_index >= max_reanalysis_bounces:
        return ReanalysisDecision(False, "max_bounces_reached", (), unresolved_required, digest)
    if not budget_allows:
        return ReanalysisDecision(False, "budget_exhausted", (), unresolved_required, digest)
    if adjudication.state is ClaimState.CONFIRMED:
        return ReanalysisDecision(False, "already_confirmed", (), (), digest)
    if adjudication.deciding_row in {
        DecidingRow.DUPLICATE,
        DecidingRow.OUT_OF_SCOPE,
        DecidingRow.DIRECT_CONTRADICTION,
    } or bool(contradicted_required):
        return ReanalysisDecision(False, "terminal_adjudication_row", (), unresolved_required, digest)
    if digest in prior_digests:
        return ReanalysisDecision(False, "unchanged_evidence_digest", (), unresolved_required, digest)

    triggers: list[ReanalysisTriggerReason] = []
    if open_requests:
        triggers.append(ReanalysisTriggerReason.OPEN_EVIDENCE_OBLIGATION)
    if any(disp in {"qualifies", "narrows", "unresolved"} for disp in blue_dispositions) or (
        adjudication.deciding_row is DecidingRow.UNRESOLVED_CONTRADICTION
    ):
        triggers.append(ReanalysisTriggerReason.BLUE_SCOPE_CRITIQUE)
    # Another round of questions cannot supply a missing machine check of a point every verifier confirmed.
    open_points = [item for item in unresolved_required if item is not Predicate.MISSING_OR_INEFFECTIVE_GUARD
                   or not machine_check_missing(adjudication.verifier_panel)]
    if (adjudication.deciding_row is DecidingRow.SUPPORTED or adjudication.supported_but_for_the_objection) and open_points:
        triggers.append(ReanalysisTriggerReason.MISSING_REQUIRED_PREDICATE)
    elif (
        adjudication.deciding_row is DecidingRow.INSUFFICIENT_EVIDENCE
        and 1 <= len(unresolved_required) <= 2
    ):
        triggers.append(ReanalysisTriggerReason.MISSING_REQUIRED_PREDICATE)

    if not triggers:
        return ReanalysisDecision(False, "no_actionable_reanalysis_trigger", (), unresolved_required, digest)

    ordered_triggers = tuple(sorted(set(triggers), key=lambda item: item.value))
    return ReanalysisDecision(True, None, ordered_triggers, unresolved_required, digest)


def checks_owed(adjudication: Adjudication, facts: VerifierFacts | None, *, handed: bool) -> bool:
    """Whether the verifiers get one more look because a request had no room for a check that decides the claim.

    No reanalysis setting limits this look, since a claim must not stay open only for our own want of room. A claim has it
    once (``handed``). It is of no use when a verifier rejects the claim.
    """
    if handed or facts is None or not facts.unread:
        return False
    if adjudication.verifier_objection is not None or adjudication.deciding_row not in {
            DecidingRow.SUPPORTED, DecidingRow.INSUFFICIENT_EVIDENCE}:
        return False
    panel = adjudication.verifier_panel
    return panel is None or (
        panel["outcome"] not in {PanelOutcome.DIFFERENT_FAULTS, PanelOutcome.ONLY_FINDERS}
        and all(row["result"] in {VerifierResult.CONFIRM, VerifierResult.UNDECIDED} for row in panel["verifiers"]))


# ------------------------------------------------------------------------------------------------
# Cooperating concurrent stage pipeline


@dataclass(frozen=True, slots=True)
class StageTransitionEvent:
    """Monotonic audit/telemetry event recorded as items flow across cooperating stages."""

    seq: int
    timestamp_ns: int
    stage: str
    subject_id: str
    package_id: str = ""
    bounce_index: int = 0
    detail: str = ""


@dataclass(frozen=True, slots=True)
class _StageWorkEnvelope:
    pool: Pool
    kind: Kind
    priority: int
    seq: int
    payload: Any
    bounce_index: int = 0
    spool_ref: SpoolTicketRef | None = None


class PipelineHandle:
    """Non-blocking handle passed to stage callbacks to emit downstream or feedback work."""

    def __init__(self, pipeline: "CooperatingStagePipeline") -> None:
        self._pipeline = pipeline

    @property
    def aborted(self) -> bool:
        return self._pipeline.aborted

    def record_transition(
        self,
        stage: str,
        subject_id: str,
        *,
        package_id: str = "",
        bounce_index: int = 0,
        detail: str = "",
    ) -> None:
        self._pipeline.record_transition(
            stage,
            subject_id,
            package_id=package_id,
            bounce_index=bounce_index,
            detail=detail,
        )

    def submit_discovery(self, payload: Any, *, spool_payload: Mapping[str, Any] | None = None) -> None:
        self._pipeline._enqueue(
            pool="analysis",
            kind="discovery",
            priority=1,
            payload=payload,
            bounce_index=0,
            spool_payload=spool_payload,
        )

    def submit_reanalysis(
        self,
        payload: Any,
        *,
        bounce_index: int = 1,
        spool_payload: Mapping[str, Any] | None = None,
    ) -> None:
        self._pipeline._enqueue(
            pool="analysis",
            kind="reanalysis",
            priority=0,
            payload=payload,
            bounce_index=bounce_index,
            spool_payload=spool_payload,
        )

    @property
    def has_gate(self) -> bool:
        return self._pipeline.has_gate

    def submit_gate(self, payload: Any) -> None:
        """Checks that mostly wait for each other: their threads take no place from the analysis pool."""
        if not self.has_gate:
            raise RuntimeError("submit_gate needs slots and on_gate")
        self._pipeline._enqueue(pool="gate", kind="gate", priority=0, payload=payload, bounce_index=0)

    def submit_verify_refute(
        self,
        payload: Any,
        *,
        bounce_index: int = 0,
        batch: int = 0,
        spool_payload: Mapping[str, Any] | None = None,
    ) -> None:
        """``batch`` 0 goes first; later batches of a package follow the first batch of every package."""
        self._pipeline._enqueue(
            pool="judging",
            kind="verify_refute",
            priority=min(MAX_TICKET_PRIORITY, 1 + batch),
            payload=payload,
            bounce_index=bounce_index,
            spool_payload=spool_payload,
        )

    def submit_judge_settle(
        self,
        payload: Any,
        *,
        bounce_index: int = 0,
        spool_payload: Mapping[str, Any] | None = None,
    ) -> None:
        self._pipeline._enqueue(
            pool="judging",
            kind="judge_settle",
            priority=0,
            payload=payload,
            bounce_index=bounce_index,
            spool_payload=spool_payload,
        )


class CooperatingStagePipeline:
    """Two cooperating thread pools (``AnalysisPool`` <-> ``JudgingRefutingPool``) with priority queues.

    Locks are held strictly for microsecond O(1) heap push/pop and integer reference counting;
    optional ``AtomicMaildirSpool`` file handoffs, model inference, SQLite queries, and hashing
    execute completely outside every lock.

    With ``slots`` the pools have no fixed size: before each unit starts, ``slots(live, waiting)``
    says how many may run. While no cold work is queued and a thread is allowed,
    ``more_discovery()`` is asked for another item; ``None`` means nothing to add right now, and
    ends the run once no unit is left. ``on_gate`` then runs in a third pool of the same kind.
    ``room_for_next()`` can hold that item back while other units are pending. It is asked again at
    least every ``_SUPERVISE_SECONDS`` and never holds back queued or running units.
    """

    def __init__(
        self,
        *,
        analysis_workers: int | None = None,
        judging_workers: int | None = None,
        slots: Callable[[int, int], int] | None = None,
        more_discovery: Callable[[], Any | None] | None = None,
        room_for_next: Callable[[], bool] | None = None,
        on_discovery: Callable[[Any, PipelineHandle], None],
        on_verify_refute: Callable[[Any, PipelineHandle], None],
        on_reanalysis: Callable[[Any, PipelineHandle], None] | None = None,
        on_judge_settle: Callable[[Any, PipelineHandle], None] | None = None,
        on_gate: Callable[[Any, PipelineHandle], None] | None = None,
        spool: AtomicMaildirSpool | None = None,
        name_prefix: str = "coop",
    ) -> None:
        if slots is None:
            if type(analysis_workers) is not int or analysis_workers < 1:
                raise ValueError("analysis_workers must be >= 1")
            if type(judging_workers) is not int or judging_workers < 1:
                raise ValueError("judging_workers must be >= 1")
            if more_discovery is not None:
                raise ValueError("more_discovery needs slots")
        elif analysis_workers is not None or judging_workers is not None:
            raise ValueError("slots replaces analysis_workers and judging_workers")
        if room_for_next is not None and more_discovery is None:
            raise ValueError("room_for_next needs more_discovery")
        self.analysis_workers = analysis_workers
        self.judging_workers = judging_workers
        self._slots = slots
        self._more_discovery = more_discovery
        self._room_for_next = room_for_next or (lambda: True)
        self._executors: dict[str, CapacityExecutor] = {}
        self._running_analysis = 0
        self._on_discovery = on_discovery
        self._on_reanalysis = on_reanalysis
        self._on_verify_refute = on_verify_refute
        self._on_judge_settle = on_judge_settle
        self._on_gate = on_gate
        self.spool = spool
        self.name_prefix = name_prefix

        self._cond = threading.Condition(threading.Lock())
        self._analysis_heap: list[tuple[int, int, _StageWorkEnvelope]] = []
        self._judging_heap: list[tuple[int, int, _StageWorkEnvelope]] = []
        self._gate_heap: list[tuple[int, int, _StageWorkEnvelope]] = []
        self._seq = itertools.count(1)
        self._pending_units = 0
        self._closed = False
        self._error: BaseException | None = None

        self._transition_seq = itertools.count(1)
        self._transitions_lock = threading.Lock()
        self._transitions: list[StageTransitionEvent] = []

    @property
    def aborted(self) -> bool:
        return self._error is not None

    @property
    def has_gate(self) -> bool:
        return self._slots is not None and self._on_gate is not None

    def _heap(self, pool: Pool) -> list[tuple[int, int, _StageWorkEnvelope]]:
        return {"analysis": self._analysis_heap, "judging": self._judging_heap, "gate": self._gate_heap}[pool]

    def record_transition(
        self,
        stage: str,
        subject_id: str,
        *,
        package_id: str = "",
        bounce_index: int = 0,
        detail: str = "",
    ) -> None:
        ts_ns = time.monotonic_ns()
        seq = next(self._transition_seq)
        ev = StageTransitionEvent(
            seq=seq,
            timestamp_ns=ts_ns,
            stage=stage,
            subject_id=subject_id,
            package_id=package_id,
            bounce_index=bounce_index,
            detail=detail,
        )
        with self._transitions_lock:
            self._transitions.append(ev)

    def transitions(self) -> tuple[StageTransitionEvent, ...]:
        with self._transitions_lock:
            snapshot = list(self._transitions)
        snapshot.sort(key=lambda item: item.seq)
        return tuple(snapshot)

    def _enqueue(
        self,
        *,
        pool: Pool,
        kind: Kind,
        priority: int,
        payload: Any,
        bounce_index: int,
        spool_payload: Mapping[str, Any] | None = None,
    ) -> None:
        # Perform any Maildir atomic file write + os.replace OUTSIDE the condition lock.
        spool_ref: SpoolTicketRef | None = None
        if self.spool is not None and spool_payload is not None:
            spool_ref = self.spool.publish(pool, spool_payload, priority=priority)

        seq = next(self._seq)
        env = _StageWorkEnvelope(
            pool=pool,
            kind=kind,
            priority=priority,
            seq=seq,
            payload=payload,
            bounce_index=bounce_index,
            spool_ref=spool_ref,
        )
        with self._cond:
            if self._error is not None:
                return
            self._pending_units += 1
            heapq.heappush(self._heap(pool), (priority, seq, env))
            self._cond.notify_all()
        executor = self._executors.get(pool)
        if executor is not None:
            try:
                # Not bound to this unit: the task takes the most urgent one when it starts.
                executor.submit(self._run_most_urgent, pool).add_done_callback(self._task_ended)
            except RuntimeError as error:
                self._fail(error)

    def _pop_next(self, pool: Pool) -> _StageWorkEnvelope | None:
        with self._cond:
            target_heap = self._heap(pool)
            while not target_heap and not self._closed and self._error is None:
                if self._pending_units == 0:
                    self._closed = True
                    self._cond.notify_all()
                    return None
                self._cond.wait()
            if self._error is not None or (self._closed and not target_heap):
                return None
            if not target_heap:
                return None
            _, _, env = heapq.heappop(target_heap)
            return env

    def judging_waiting(self) -> int:
        """How many judging units are queued and not started."""
        with self._cond:
            return len(self._judging_heap)

    def _finish_unit(self, exc: BaseException | None = None) -> None:
        with self._cond:
            if exc is not None and self._error is None:
                self._error = exc
                self._closed = True
            self._pending_units = max(0, self._pending_units - 1)
            if self._pending_units == 0:
                self._closed = True
            self._cond.notify_all()

    def _worker_loop(self, pool: Pool, worker_idx: int) -> None:
        handle = PipelineHandle(self)
        wid = f"{pool}-{worker_idx}-{uuid4().hex[:8]}"
        while True:
            env = self._pop_next(pool)
            if env is None:
                return
            self._run_unit(env, handle, wid)

    def _run_unit(self, env: _StageWorkEnvelope, handle: PipelineHandle, wid: str) -> None:
        claimed: ClaimedSpoolTicket | None = None
        exc_caught: BaseException | None = None
        try:
            if self.spool is not None and env.spool_ref is not None:
                claimed = self.spool.claim_by_ref(env.spool_ref, worker_id=wid)
            if env.kind == "discovery":
                self._on_discovery(env.payload, handle)
            elif env.kind == "reanalysis":
                if self._on_reanalysis is None:
                    raise RuntimeError("reanalysis ticket dispatched without on_reanalysis handler")
                self._on_reanalysis(env.payload, handle)
            elif env.kind == "gate":
                self._on_gate(env.payload, handle)
            elif env.kind == "verify_refute":
                self._on_verify_refute(env.payload, handle)
            elif env.kind == "judge_settle":
                if self._on_judge_settle is None:
                    raise RuntimeError("judge_settle ticket dispatched without on_judge_settle handler")
                self._on_judge_settle(env.payload, handle)
            if self.spool is not None and claimed is not None:
                self.spool.complete(claimed)
        except BaseException as exc:
            exc_caught = exc
        finally:
            self._finish_unit(exc_caught)

    # Pools that follow free capacity

    def _fail(self, error: BaseException) -> None:
        with self._cond:
            if self._error is None:
                self._error = error
            self._cond.notify_all()

    def _task_ended(self, future: Any) -> None:
        # A task that never ran, for example without memory for its thread, leaves its unit queued.
        if future.cancelled():
            self._fail(RuntimeError("a queued unit was cancelled"))
        elif (error := future.exception()) is not None:
            self._fail(error)

    def _run_most_urgent(self, pool: Pool) -> None:
        with self._cond:
            heap = self._heap(pool)
            if self._error is not None or not heap:
                return
            _, _, env = heapq.heappop(heap)
            if pool == "analysis":
                self._running_analysis += 1
            self._cond.notify_all()
        try:
            self._run_unit(env, PipelineHandle(self), f"{pool}-{uuid4().hex[:12]}")
        finally:
            if pool == "analysis":
                with self._cond:
                    self._running_analysis -= 1
                    self._cond.notify_all()

    def _add_discovery(self, item: Any, spool_serializer: Callable[[Any], Mapping[str, Any]] | None) -> None:
        spool_doc = spool_serializer(item) if (self.spool is not None and spool_serializer is not None) else None
        self._enqueue(
            pool="analysis",
            kind="discovery",
            priority=1,
            payload=item,
            bounce_index=0,
            spool_payload=spool_doc,
        )

    def _supervise(self, spool_serializer: Callable[[Any], Mapping[str, Any]] | None) -> None:
        """Until every unit is done: add cold work while a thread is allowed and none is queued."""
        assert self._slots is not None
        while True:
            with self._cond:
                if self._error is not None:
                    return
                pending = self._pending_units
                live = self._running_analysis
                queued = len(self._analysis_heap)
            if self._more_discovery is not None and not queued:
                if not pending or (self._slots(live, 1) > live and self._room_for_next()):
                    item = self._more_discovery()
                    if item is not None:
                        self._add_discovery(item, spool_serializer)
                        continue
            if not pending:
                return
            with self._cond:
                if self._error is None and self._pending_units:
                    self._cond.wait(timeout=_SUPERVISE_SECONDS)

    def _run_elastic(
        self,
        seeded: Sequence[Any],
        spool_serializer: Callable[[Any], Mapping[str, Any]] | None,
    ) -> None:
        with (
            CapacityExecutor(self._slots, thread_name_prefix=f"{self.name_prefix}-analysis") as analysis,
            CapacityExecutor(self._slots, thread_name_prefix=f"{self.name_prefix}-judging") as judging,
            CapacityExecutor(self._slots, thread_name_prefix=f"{self.name_prefix}-gate") as gate,
        ):
            self._executors = {"analysis": analysis, "judging": judging, "gate": gate}
            try:
                for item in seeded:
                    self._add_discovery(item, spool_serializer)
                self._supervise(spool_serializer)
            except BaseException as error:
                self._fail(error)
                raise

    def run(
        self,
        initial_discovery_items: Iterable[Any],
        *,
        spool_serializer: Callable[[Any], Mapping[str, Any]] | None = None,
    ) -> tuple[StageTransitionEvent, ...]:
        """Seed ``initial_discovery_items``, run both cooperating pools to quiescence, and return transitions."""
        seeded = list(initial_discovery_items)
        if not seeded and self._more_discovery is None:
            return ()

        if self._slots is not None:
            self._run_elastic(seeded, spool_serializer)
            if self._error is not None:
                raise self._error
            return self.transitions()

        for item in seeded:
            self._add_discovery(item, spool_serializer)

        with (
            PublicationThreadPoolExecutor(
                max_workers=self.analysis_workers,
                thread_name_prefix=f"{self.name_prefix}-analysis",
            ) as a_pool,
            PublicationThreadPoolExecutor(
                max_workers=self.judging_workers,
                thread_name_prefix=f"{self.name_prefix}-judging",
            ) as j_pool,
        ):
            a_futs = [a_pool.submit(self._worker_loop, "analysis", idx) for idx in range(self.analysis_workers)]
            j_futs = [j_pool.submit(self._worker_loop, "judging", idx) for idx in range(self.judging_workers)]
            for fut in (*a_futs, *j_futs):
                fut.result()

        if self._error is not None:
            raise self._error
        return self.transitions()


__all__ = [
    "AtomicMaildirSpool",
    "ClaimedSpoolTicket",
    "CooperatingStagePipeline",
    "MAILDIR_TICKET_SCHEMA",
    "PipelineHandle",
    "REANALYSIS_TICKET_SCHEMA",
    "ReanalysisDecision",
    "ReanalysisTicket",
    "ReanalysisTriggerReason",
    "SpoolTicketRef",
    "StageTransitionEvent",
    "compute_claim_evidence_digest",
    "compute_proposition_digest",
    "evaluate_reanalysis_eligibility",
    "sanitize_reanalysis_questions",
]
