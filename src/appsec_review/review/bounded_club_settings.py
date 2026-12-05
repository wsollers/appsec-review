"""Validate an inline owner register without looking up packages, evidence or files.

``binding`` is ``source_only`` or an exact build unit ID, not an attestation. The
later package comparison must match it and ``partition_key`` without normalization.
"""
from __future__ import annotations

from collections.abc import Mapping
import re
from typing import Any
import unicodedata

from .bounded_club import ClubNomination, ClubQuestion, ClubRegister
from .labels import LOGICAL_ID


MAX_QUESTIONS = 128
MAX_NOMINATIONS = 512
MAX_ANCHORS = 32
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]*")
_PARTITION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:#-]*(?:/[A-Za-z0-9][A-Za-z0-9_.:#-]*)*")
_CLAIM = re.compile(r"claim-[0-9a-f]{64}")


def _table(value: object, field: str, required: set[str], optional: frozenset[str] = frozenset()) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{field} must be a table")
    allowed = required | optional
    if len(value) > len(allowed) or any(key not in allowed for key in value):
        raise ValueError(f"{field} has unknown settings")
    if missing := required.difference(value):
        raise ValueError(f"{field} is missing settings: {', '.join(sorted(missing))}")
    return value


def _array(value: object, field: str, low: int, high: int) -> list[Any]:
    if not isinstance(value, list) or not low <= len(value) <= high:
        raise ValueError(f"{field} must be an array of {low} to {high} items")
    return value


def _id(value: object, field: str, pattern: re.Pattern[str] = _ID, limit: int = 128) -> str:
    if not isinstance(value, str) or len(value) > limit or not pattern.fullmatch(value):
        raise ValueError(f"{field} is not a valid identifier")
    return value


def _text(value: object, field: str, limit: int = 1024) -> str:
    if (not isinstance(value, str) or len(value) > limit or not value.strip()
            or not value.isprintable()):
        raise ValueError(f"{field} must be nonempty printable text of at most {limit} characters")
    return value


def _anchors(value: object, field: str, minimum: int) -> tuple[str, ...]:
    items = _array(value, field, minimum, MAX_ANCHORS)
    ids = tuple(_id(item, field, LOGICAL_ID) for item in items)
    if len(set(ids)) != len(ids):
        raise ValueError(f"{field} must contain distinct logical identities")
    return ids


def _question(value: object, field: str) -> ClubQuestion:
    row = _table(value, field, {"question_id", "operation_id", "predicate", "binding", "partition_key",
                                "deciding_fact", "countercase", "supplier", "evidence_ids", "approved"},
                 frozenset({"claim_id", "preconditions"}))
    if type(row["approved"]) is not bool:
        raise ValueError(f"{field}.approved must be a Boolean")
    claim = {"claim_id": _id(row["claim_id"], f"{field}.claim_id", _CLAIM)} if "claim_id" in row else {}
    conditions = tuple(_text(item, f"{field}.preconditions", 256) for item in
                       _array(row.get("preconditions", []), f"{field}.preconditions", 0, 16))
    if len({_normalized(item) for item in conditions}) != len(conditions):
        raise ValueError(f"{field}.preconditions contains duplicate conditions")
    return ClubQuestion(
        question_id=_id(row["question_id"], f"{field}.question_id"),
        operation_id=_id(row["operation_id"], f"{field}.operation_id", LOGICAL_ID),
        predicate=_text(row["predicate"], f"{field}.predicate"),
        binding=_id(row["binding"], f"{field}.binding", _PARTITION, 512),
        partition_key=_id(row["partition_key"], f"{field}.partition_key", _PARTITION, 512),
        deciding_fact=_text(row["deciding_fact"], f"{field}.deciding_fact"),
        countercase=_text(row["countercase"], f"{field}.countercase"),
        supplier=_text(row["supplier"], f"{field}.supplier", 128),
        evidence_ids=_anchors(row["evidence_ids"], f"{field}.evidence_ids", 1),
        approved=row["approved"], preconditions=conditions, **claim,
    )


def _nomination(value: object, field: str, known: set[str]) -> ClubNomination:
    row = _table(value, field, {"nomination_id", "origin", "producer", "basis_ids", "status", "reason"},
                 frozenset({"question_id"}))
    origin, status = row["origin"], row["status"]
    if not isinstance(origin, str) or origin not in ("scanner", "derived", "owner"):
        raise ValueError(f"{field}.origin must be scanner, derived or owner")
    if not isinstance(status, str) or status not in ("linked", "excluded", "unmapped"):
        raise ValueError(f"{field}.status must be linked, excluded or unmapped")
    basis = _anchors(row["basis_ids"], f"{field}.basis_ids", {"scanner": 1, "derived": 2, "owner": 0}[origin])
    if origin == "scanner" and not any(item.startswith("asr:tool_observation:") for item in basis):
        raise ValueError(f"{field}.basis_ids must name a scanner observation")
    question_id = None
    if status == "linked":
        question_id = _id(row.get("question_id"), f"{field}.question_id")
        if question_id not in known:
            raise ValueError(f"{field}.question_id does not name a registered question")
    elif "question_id" in row:
        raise ValueError(f"{field}.question_id is only allowed on linked nominations")
    return ClubNomination(
        nomination_id=_id(row["nomination_id"], f"{field}.nomination_id"),
        origin=origin, producer=_text(row["producer"], f"{field}.producer", 128), basis_ids=basis,
        status=status, reason=_text(row["reason"], f"{field}.reason"), question_id=question_id,
    )


def _normalized(text: str) -> str:
    return " ".join(unicodedata.normalize("NFC", text).casefold().split())


def parse_club_register(value: object, field: str = "bounded_club") -> ClubRegister:
    """Freeze all nominations and the explicitly ordered questions, before applying any dispatch cap."""
    row = _table(value, field, {"target_snapshot", "approval_id", "approved_by", "max_questions",
                                "questions", "nominations"})
    limit = row["max_questions"]
    if type(limit) is not int or not 0 <= limit <= MAX_QUESTIONS:
        raise ValueError(f"{field}.max_questions must be an integer between 0 and {MAX_QUESTIONS}")
    questions = tuple(_question(item, f"{field}.questions[{index}]") for index, item in
                      enumerate(_array(row["questions"], f"{field}.questions", 0, MAX_QUESTIONS)))
    known = {q.question_id for q in questions}
    if len(known) != len(questions):
        raise ValueError(f"{field}.questions contains duplicate question IDs")
    # A different grant, supplier, claim link or approval cannot authorize a second copy of the same question.
    keys = {(q.operation_id, _normalized(q.predicate), q.binding, tuple(sorted(map(_normalized, q.preconditions))))
            for q in questions}
    if len(keys) != len(questions):
        raise ValueError(f"{field}.questions contains duplicate operation, predicate and binding with the same preconditions")
    nominations = tuple(_nomination(item, f"{field}.nominations[{index}]", known) for index, item in
                        enumerate(_array(row["nominations"], f"{field}.nominations", 0, MAX_NOMINATIONS)))
    if len({n.nomination_id for n in nominations}) != len(nominations):
        raise ValueError(f"{field}.nominations contains duplicate nomination IDs")
    if known - {n.question_id for n in nominations}:
        raise ValueError(f"{field}.questions contains a question without a linked nomination")
    return ClubRegister(
        target_snapshot=_id(row["target_snapshot"], f"{field}.target_snapshot"),
        approval_id=_id(row["approval_id"], f"{field}.approval_id"),
        approved_by=_text(row["approved_by"], f"{field}.approved_by", 128),
        max_questions=limit, questions=questions, nominations=nominations,
    )
