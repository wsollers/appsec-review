"""Owner-authored inputs for fixed-question review; no target-supplied work is admitted."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ClubQuestion:
    question_id: str
    operation_id: str
    predicate: str
    binding: str
    partition_key: str
    deciding_fact: str
    countercase: str
    supplier: str
    evidence_ids: tuple[str, ...]
    approved: bool
    claim_id: str | None = None
    preconditions: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ClubNomination:
    nomination_id: str
    origin: str
    producer: str
    basis_ids: tuple[str, ...]
    status: str
    reason: str
    question_id: str | None


@dataclass(frozen=True, slots=True)
class ClubRegister:
    target_snapshot: str
    approval_id: str
    approved_by: str
    max_questions: int
    questions: tuple[ClubQuestion, ...]
    nominations: tuple[ClubNomination, ...]
