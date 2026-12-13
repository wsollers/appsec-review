"""Account for independent human judgments without changing the mechanical smoke score."""

from __future__ import annotations

from collections.abc import Mapping, Sequence, Set
import re
from typing import Any

from . import smoke_score

_LABEL_FIELDS = frozenset({"id", "outcome", "claim_id", "reference"})
_REFERENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@#+=-]{0,255}")
_OUTCOMES = (
    "grounded_positive",
    "grounded_negative",
    "justified_abstention",
    "unsupported_positive",
    "unsupported_negative",
    "unresolved",
    "not_assessed",
    "missing_final",
)


def _identifier(value: object, name: str) -> str:
    if not isinstance(value, str) or not value.isprintable() or not value or value != value.strip():
        raise ValueError(f"invalid {name}")
    return value


def _check_ids(ids: Set[str], name: str) -> None:
    if not isinstance(ids, Set):
        raise ValueError(f"{name} must be a set")
    for value in ids:
        _identifier(value, name)


def _index(rows: object, name: str, field: str = "id") -> dict[str, Mapping[str, Any]]:
    if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes, bytearray)):
        raise ValueError(f"{name} rows must be a sequence of mappings")
    indexed = {}
    for row in rows:
        if not isinstance(row, Mapping):
            raise ValueError(f"invalid {name} row")
        identity = _identifier(row.get(field), f"{name} {field}")
        if identity in indexed:
            raise ValueError(f"duplicate {name} {field}: {identity}")
        indexed[identity] = row
    return indexed


def _check_label(
    label: Mapping[str, Any],
    klass: str,
    claim_ids: Set[str],
    published_claim_ids: Set[str] | None,
) -> None:
    item_id = label["id"]
    if label.keys() != _LABEL_FIELDS:
        raise ValueError(f"{item_id}: expected exactly id, outcome, claim_id and reference")
    if not isinstance(label["reference"], str) or not _REFERENCE.fullmatch(label["reference"]):
        raise ValueError(f"{item_id}: invalid audit reference")
    outcome = label["outcome"]
    if outcome not in _OUTCOMES:
        raise ValueError(f"{item_id}: unknown decision outcome")
    if (outcome == "grounded_positive" and klass not in smoke_score.POSITIVE_CLASSES) or (
        outcome == "grounded_negative" and klass not in smoke_score.NEGATIVE_CLASSES
    ):
        raise ValueError(f"{item_id}: {outcome} is incompatible with {klass}")

    claim_id = label["claim_id"]
    if claim_id is not None and _identifier(claim_id, "claim_id") not in claim_ids:
        raise ValueError(f"{item_id}: claim_id is absent from the projection")
    published = published_claim_ids is not None and claim_id in published_claim_ids
    if outcome in ("grounded_positive", "unsupported_positive"):
        if not published:
            raise ValueError(f"{item_id}: {outcome} requires a published claim_id")
    elif published:
        raise ValueError(f"{item_id}: {outcome} cannot link a published finding")


def grade_decisions(
    items: Sequence[Mapping[str, Any]],
    labels: Sequence[Mapping[str, Any]],
    *,
    claim_ids: Set[str],
    published_claim_ids: Set[str] | None,
) -> dict[str, Any]:
    """Join one optional label per keyed item; site matches are diagnostics, never judgments."""
    _check_ids(claim_ids, "claim_ids")
    if published_claim_ids is not None:
        _check_ids(published_claim_ids, "published_claim_ids")
        if not published_claim_ids <= claim_ids:
            raise ValueError("published_claim_ids contains a claim absent from the projection")

    keyed = _index(items, "item")
    judgments = _index(labels, "label")
    if not judgments.keys() <= keyed.keys():
        raise ValueError("label id is absent from the keyed items")

    counts = dict.fromkeys((*_OUTCOMES, "unlabelled"), 0)
    by_class = {klass: counts.copy() for klass in smoke_score.PLANTED_CLASSES}
    graded = []
    for item_id, item in sorted(keyed.items()):
        klass = item.get("class")
        if klass not in smoke_score.PLANTED_CLASSES:
            raise ValueError(f"{item_id}: unknown item class")
        site = _index(item.get("claims"), f"{item_id} site", "claim_id").keys()
        if not site <= claim_ids:
            raise ValueError(f"{item_id}: site claim_id is absent from the projection")

        label = judgments.get(item_id)
        if label is None:
            outcome, claim_id, reference = "unlabelled", None, None
        else:
            _check_label(label, klass, claim_ids, published_claim_ids)
            outcome, claim_id, reference = label["outcome"], label["claim_id"], label["reference"]
        counts[outcome] += 1
        by_class[klass][outcome] += 1
        graded.append(
            {
                "id": item_id,
                "class": klass,
                "outcome": outcome,
                "claim_id": claim_id,
                "reference": reference,
                "claim_overlaps": claim_id in site if claim_id is not None else None,
                "unlinked_site_claim_ids": sorted(site - {claim_id}),
                "published_site_claim_ids": (
                    sorted(site & published_claim_ids) if published_claim_ids is not None else None
                ),
            }
        )
    return {"items": graded, "counts": counts, "by_class": by_class}
