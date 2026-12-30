"""Blind verifier independence check (design R6).

Provider distinctness is recorded through :func:`provider_distinct` but is not required unless the
caller's policy passes ``require_distinct_provider=True``. Verifier model-profile distinctness from
the red cells (decision 2) is recorded through :func:`model_distinct`; it never affects
independence or confirmation and is consumed only by ``ship-block-policy/1``.
"""
from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from appsec_review.review.evidence import satisfies
from appsec_review.review.models import EvidenceRelation, Gap, GapClass, Predicate, RelationKind, make_gap

VERIFIER_REQUEST_CHECK_SCHEMA = "appsec-review/verifier-request-check/1"
VERIFIER_REQUEST_CHECK_NAME = "independence-attempt"
VERIFIER_STRUCTURE_CAPTURE_SCHEMA = "appsec-review/verifier-structure-capture/1"
UNVERIFIED_VERIFIER_REQUEST_SENTINEL = b"\x00unverified-verifier-request"
_STRUCTURAL_BLINDNESS_KEYS = (
    "actor_distinct",
    "conversation_fresh",
    "prior_response_absent",
    "shared_actor_cache_absent",
)
_UNSET = object()


def is_valid_sha256_hex(value: object) -> bool:
    """Return ``True`` iff ``value`` is a 64-character lowercase hexadecimal SHA-256 digest."""
    return isinstance(value, str) and len(value) == 64 and all(ch in "0123456789abcdef" for ch in value)


def _unwrap_check_value(item: object) -> object:
    if isinstance(item, Mapping) and "value" in item:
        return item["value"]
    return getattr(item, "value", item)


BLINDNESS_FAILURE_REASONS: frozenset[str] = frozenset({
    "verifier_actor_not_distinct",
    "verifier_conversation_has_prior_response",
    "verifier_conversation_not_fresh",
    "verifier_shares_cache_entry",
    "verifier_request_check_unavailable",
    "verifier_request_contains_forbidden_marker",
    "verifier_provider_not_distinct",
})
"""Gaps of a verifier whose request or conversation was not proven its own."""


def _is_valid_source_ref(ref: object) -> bool:
    val = _unwrap_check_value(ref)
    if val is None:
        return False
    if isinstance(val, Mapping):
        path = val.get("path")
        sha = val.get("sha256")
        return isinstance(path, str) and bool(path.strip()) and is_valid_sha256_hex(sha)
    path = getattr(val, "path", None)
    sha = getattr(val, "sha256", None)
    return isinstance(path, str) and bool(path.strip()) and is_valid_sha256_hex(sha)


def is_valid_verifier_request_check(
    check: object,
    *,
    cell_id: str | None = None,
    attempt: int | None = None,
    markers_sha256: str | None = None,
) -> bool:
    """Validate a persisted ``appsec-review/verifier-request-check/1`` blindness receipt fail-closed."""
    if not isinstance(check, Mapping):
        return False
    expected_keys = {
        "schema",
        "cell_id",
        "attempt",
        "markers_sha256",
        "request_sha256s",
        "contains_forbidden_marker",
    }
    if set(check) != expected_keys:
        return False
    if check["schema"] != VERIFIER_REQUEST_CHECK_SCHEMA:
        return False
    cid = check["cell_id"]
    if not isinstance(cid, str) or not cid.strip() or (cell_id is not None and cid != cell_id):
        return False
    att = check["attempt"]
    if type(att) is not int or att < 1 or (attempt is not None and att != attempt):
        return False
    m_sha = check["markers_sha256"]
    if not is_valid_sha256_hex(m_sha) or (markers_sha256 is not None and m_sha != markers_sha256):
        return False
    if check["contains_forbidden_marker"] is not False:
        return False
    req_shas = check["request_sha256s"]
    if not isinstance(req_shas, list) or not req_shas or not all(is_valid_sha256_hex(x) for x in req_shas):
        return False
    return True


def blindness_receipt_passed(receipt: object) -> bool:
    """Return ``True`` iff ``receipt`` is a complete, passing verifier-blindness receipt or audit record.

    Missing, ``None``, empty, malformed, or unverified (``passed is not True`` / missing ``request_check`` /
    ``contains_forbidden_marker is not False``) records always fail closed (``False``).
    """
    if receipt is None:
        return False
    if not isinstance(receipt, Mapping):
        if not hasattr(receipt, "passed"):
            return False
        if _unwrap_check_value(getattr(receipt, "passed")) is not True:
            return False
        if not _is_valid_source_ref(getattr(receipt, "request_check", None)):
            return False
        return all(_unwrap_check_value(getattr(receipt, k, None)) is True for k in _STRUCTURAL_BLINDNESS_KEYS)
    if not receipt:
        return False
    schema = receipt.get("schema")
    if schema == VERIFIER_REQUEST_CHECK_SCHEMA:
        return is_valid_verifier_request_check(receipt)
    if schema == VERIFIER_STRUCTURE_CAPTURE_SCHEMA:
        expected = {"schema", *_STRUCTURAL_BLINDNESS_KEYS, "request_check", "request_markers_absent"}
        if set(receipt) != expected:
            return False
        if any(receipt.get(k) is not True for k in _STRUCTURAL_BLINDNESS_KEYS):
            return False
        if not _is_valid_source_ref(receipt.get("request_check")):
            return False
        rma = receipt.get("request_markers_absent")
        if rma is not None and rma is not True:
            return False
        return True
    if "passed" in receipt:
        if _unwrap_check_value(receipt["passed"]) is not True:
            return False
        if "request_check" not in receipt or not _is_valid_source_ref(receipt["request_check"]):
            return False
        for key in _STRUCTURAL_BLINDNESS_KEYS:
            if key in receipt and _unwrap_check_value(receipt[key]) is not True:
                return False
        return True
    return False


@dataclass(frozen=True, slots=True)
class ActorRecord:
    """The identity facts of one worker cell needed to judge independence."""

    actor_id: str
    provider: str
    model: str
    conversation_id: str
    prior_response_sha256: str | None = None
    cache_key: str | None = None


def provider_distinct(verifier: ActorRecord, others: Iterable[ActorRecord]) -> bool:
    """``independence.provider_distinct``: the verifier's provider differs from every other actor's."""
    return all(verifier.provider != other.provider for other in others)


def model_distinct(verifier: ActorRecord, reds: Iterable[ActorRecord]) -> bool:
    """``independence.verifier_model_distinct`` (decision 2): the verifier's model profile (provider
    and model) differs from every red cell's on the claim.

    It is recorded for every claim and never gates confirmation; ``ship-block-policy/1`` requires it
    for ``ship_blocking`` when ``verification.require_distinct_model_for_ship_blocking`` is on.
    """
    return all((verifier.provider, verifier.model) != (red.provider, red.model) for red in reds)


def verify_independence(verifier_actor: ActorRecord, other_actors: Iterable[ActorRecord] = (),
                        verifier_request_bytes: bytes | None = None,
                        forbidden_markers: Iterable[str | bytes] = (),
                        verifier_relations: Iterable[EvidenceRelation] = (),
                        required_predicates: Collection[Predicate] = (),
                        verifier_receipts: Collection[str] = (), *,
                        claim_id: str, require_distinct_provider: bool = False,
                        round: int = 0,
                        replayed_request_check: Mapping[str, Any] | None = None,
                        blindness_audit: object = _UNSET) -> tuple[bool, list[Gap]]:
    """Return whether the verifier result is independent, with one ``independence_gap`` per failure.

    ``forbidden_markers`` are red/blue narrative, disposition, and identity strings that must not
    occur in the stored verifier request bytes; every other actor's id is always forbidden too.
    ``None``, empty ``b""`` bytes without a validated ``replayed_request_check``, sentinel bytes,
    and any non-passing ``blindness_audit`` fail closed with ``verifier_request_check_unavailable``.
    """
    others = list(other_actors)
    reasons: list[tuple[str, Predicate | None]] = []
    if any(other.actor_id == verifier_actor.actor_id for other in others):
        reasons.append(("verifier_actor_not_distinct", None))
    if verifier_actor.prior_response_sha256 is not None:
        reasons.append(("verifier_conversation_has_prior_response", None))
    if not verifier_actor.conversation_id or any(
            other.conversation_id == verifier_actor.conversation_id for other in others):
        reasons.append(("verifier_conversation_not_fresh", None))
    if verifier_actor.cache_key is not None and any(
            other.cache_key == verifier_actor.cache_key for other in others):
        reasons.append(("verifier_shares_cache_entry", None))
    markers: set[bytes] = set()
    for marker in [*forbidden_markers, *(other.actor_id for other in others)]:
        encoded = marker.encode("utf-8") if isinstance(marker, str) else bytes(marker)
        if not encoded:
            raise ValueError("forbidden markers must be non-empty")
        markers.add(encoded)
    audit_failed = blindness_audit is not _UNSET and not blindness_receipt_passed(blindness_audit)
    replay_valid = replayed_request_check is not None and is_valid_verifier_request_check(replayed_request_check)
    if audit_failed:
        reasons.append(("verifier_request_check_unavailable", None))
    elif verifier_request_bytes is None:
        if not replay_valid:
            reasons.append(("verifier_request_check_unavailable", None))
    elif not isinstance(verifier_request_bytes, (bytes, bytearray)):
        reasons.append(("verifier_request_check_unavailable", None))
    else:
        raw_bytes = bytes(verifier_request_bytes)
        if not raw_bytes:
            if not replay_valid:
                reasons.append(("verifier_request_check_unavailable", None))
        elif UNVERIFIED_VERIFIER_REQUEST_SENTINEL in raw_bytes:
            reasons.append(("verifier_request_check_unavailable", None))
        elif replayed_request_check is not None and not replay_valid:
            reasons.append(("verifier_request_check_unavailable", None))
        elif any(marker in raw_bytes for marker in markers):
            reasons.append(("verifier_request_contains_forbidden_marker", None))
    receipts = {item for item in verifier_receipts if isinstance(item, str) and item}
    supported: set[Predicate] = set()
    for relation in verifier_relations:
        if (relation.claim_id == claim_id and relation.kind is RelationKind.SUPPORTS and satisfies(relation)
                and relation.retrieval_receipt_sha256 is not None
                and relation.retrieval_receipt_sha256 in receipts):
            supported.add(relation.predicate)
    for predicate in sorted({Predicate(item) for item in required_predicates} - supported,
                            key=lambda item: item.value):
        reasons.append(("verifier_lacks_independent_support", predicate))
    if require_distinct_provider and not provider_distinct(verifier_actor, others):
        reasons.append(("verifier_provider_not_distinct", None))
    unique_reasons = list(dict.fromkeys(reasons))
    gaps = sorted((make_gap(GapClass.INDEPENDENCE_GAP, claim_id, reason, predicate=predicate, round=round)
                   for reason, predicate in unique_reasons), key=lambda item: item.gap_id)
    return not gaps, gaps


evaluate_independence = verify_independence
