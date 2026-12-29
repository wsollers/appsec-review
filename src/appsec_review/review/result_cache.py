"""Run-scoped review-cell result memo and on-disk receipt reuse across retries.

Two complementary mechanisms avoid redundant model dispatches:

1. **All-role own-receipt reuse across subprocess retries** (:func:`receipt_matches_cell`,
   :func:`find_reusable_receipt`): when a worker or ``oom_guard`` subprocess retries against an
   existing ``receipts_root``, any role (``red_team_analyst``, ``hypothesis_hunter``,
   ``blue_team_refuter``, ``independent_verifier``, ``adjudication_judge``, ``club_*``,
   ``attack_chain_analyst``) reuses an already-written, integrity-verified ``SUCCEEDED``
   ``attempt-<n>.json`` receipt in ``<receipts_root>/<cell_id>/`` whose ``cell_id`` (input ``spec``
   and semantic ``capability`` digest), ``capability_sha256``, ``guidance_bundle_sha256``,
   ``executor_version``, ``validator_version``, ``provider``, ``model``, citations, and
   ``validate_final`` checks all pass. A verifier or judge answer also needs its blindness check
   beside it (``request_check``); without one the cell asks again.

2. **Cross-cell blue result memo** (:func:`memo_key`, :class:`GarnetResultCache`): within one run, a
   claim-bound blue cell (``blue_control`` / ``blue_reachability``) that asks the model the exact
   round-free question an earlier cell of this run already answered reuses that answer through its
   own ``reused_from`` receipt after revalidating against the current cell's evidence set. Red cells,
   the blind independent verifier (R6: no shared cross-cell cache entry), and the adjudication judge
   never share cross-cell memo entries.

The external store is a Garnet (Redis protocol) key-value service; it owns storage and expiry (``SET
key value EX ttl NX``). Every store, socket, timeout or import failure is fail-open: the lookup is a
miss, the write is skipped, the failure is counted and logged once without credentials, and the
review proceeds as with no external cache.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import json
import logging
import os
from pathlib import Path
import re
import threading
from typing import TYPE_CHECKING, Any, Protocol

from appsec_review.review.identity import sha256_hex

if TYPE_CHECKING:
    from appsec_review.config.inference_review import ResultCacheSettings
    from appsec_review.review.capability import CellCapability
    from appsec_review.review.cells import CellSpec

MEMO_KEY_DOMAIN = "appsec-review/review-memo-key/1"
MEMO_POINTER_SCHEMA = "appsec-review/review-memo-pointer/1"
KEY_PREFIX = "appsec-review:review-memo:"
PASSWORD_ENVIRONMENT = "APPSEC_RESULT_CACHE_PASSWORD"
# Top-level task-input fields that carry the round; stripped so a later round's identical question hits.
ROUND_BEARING_INPUT_FIELDS = frozenset({"round", "round_delta", "round_delta_sha256"})
_CELL_ID = re.compile(r"cell-[0-9a-f]{64}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
_LOG = logging.getLogger(__name__)


def receipt_matches_cell(
    receipt: Mapping[str, Any],
    spec: "CellSpec",
    capability: "CellCapability",
    *,
    cell_id: str | None = None,
    executor_version: str | None = None,
) -> bool:
    """Return True when an integrity-loaded ``SUCCEEDED`` receipt matches ``spec`` and ``capability``.

    Applies to all review cell roles across subprocess retries. ``cell_id`` already pins the semantic
    ``spec`` and ``capability`` inputs; this check additionally enforces receipt-recorded
    ``executor_version``, ``validator_version``, ``guidance_bundle_sha256``, ``provider``, ``model``,
    and ``capability_sha256`` (exact equality when ``spec.reuse_basis is None``, and valid SHA-256
    digest presence when ``spec.reuse_basis`` selectively carries across a manifest update).
    """
    from appsec_review.review.cells import EXECUTOR_VERSION, cell_fingerprint
    from appsec_review.review.models import CellStatus

    expected_cell_id = cell_id if cell_id is not None else cell_fingerprint(spec, capability)
    expected_executor = executor_version if executor_version is not None else EXECUTOR_VERSION
    if receipt.get("status") != CellStatus.SUCCEEDED.value:
        return False
    if receipt.get("cell_id") != expected_cell_id:
        return False
    if (receipt.get("executor_version"), receipt.get("validator_version")) != (
        expected_executor,
        spec.validator_version,
    ):
        return False
    if receipt.get("guidance_bundle_sha256") != spec.guidance_bundle_sha256:
        return False
    if (receipt.get("provider"), receipt.get("model")) != (spec.provider, spec.model):
        return False
    cap_sha = receipt.get("capability_sha256")
    if not isinstance(cap_sha, str) or not _SHA256.fullmatch(cap_sha):
        return False
    if spec.reuse_basis is None and cap_sha != capability.capability_sha256:
        return False
    return True


def find_reusable_receipt(
    cell_root: Path,
    spec: "CellSpec",
    capability: "CellCapability",
    *,
    cell_id: str,
    citable_package: set[str] | frozenset[str],
    validate_final: Callable[[Mapping[str, Any]], Sequence[str]],
    request_check: str | None = None,
) -> tuple[int, Path, Mapping[str, Any]] | None:
    """Locate the latest integrity-verified, revalidated ``SUCCEEDED`` receipt in ``cell_root``.

    Safe for all roles across subprocess retries (``red_team_analyst``, ``hypothesis_hunter``,
    ``blue_team_refuter``, ``independent_verifier``, ``adjudication_judge``, ``club_*``,
    ``attack_chain_analyst``). Orphaned ``.reservation-*`` directories and non-succeeded attempt
    receipts are skipped; tampered or corrupted receipts raise :class:`IntegrityError`.

    ``request_check`` is the name stem of the blindness check a verifier or judge answer needs beside it
    (``<stem>-<attempt>.json``). That check is written from the request bytes after the answer, so a worker
    that ended in between leaves an answer nobody can show to be blind. Such an answer is skipped and the
    cell asks again. Only a missing check does that: one that is damaged or names something else is left to
    the reader, which refuses it.
    """
    from appsec_review.review.cells import _attempt_numbers, _citation_errors, _load_receipt
    from appsec_review.review.models import CellStatus

    for number in sorted(_attempt_numbers(cell_root), reverse=True):
        path = cell_root / f"attempt-{number}.json"
        receipt = _load_receipt(path, cell_id, number)
        if receipt["status"] != CellStatus.SUCCEEDED.value:
            continue
        if not receipt_matches_cell(receipt, spec, capability, cell_id=cell_id):
            break
        result = receipt["result"]
        citable = set(receipt["seen_identities"]) | set(citable_package)
        if _citation_errors(result, citable) or list(validate_final(result)):
            break
        if request_check is not None and not (cell_root / f"{request_check}-{number}.json").exists():
            continue
        return number, path, receipt
    return None


def memo_key(spec: "CellSpec", capability: "CellCapability", run_id: str) -> str:
    """The round-free SHA-256 identity of a blue cell's model request within one run.

    Every ``CellSpec`` field that shapes the request is an input. Excluded, with reasons:

    * ``round``, ``round_delta_sha256`` and ``capability.capability_sha256``: round-bearing; excluding
      them is the point of the memo (the capability's round-free ``semantic_body`` is included).
    * ``guidance_text``: its exact bytes are pinned by ``guidance_bundle_sha256``.
    * ``view`` and ``expand``: the view is already part of ``task_input``; the expansion is fixed by
      ``output_schema`` and ``validator_version``.
    """
    from appsec_review.review.cells import EXECUTOR_VERSION, _plain
    from appsec_review.review.models import Lane, Role

    if not isinstance(run_id, str) or not _RUN_ID.fullmatch(run_id):
        raise ValueError("memo key needs a run id")
    if not spec.claim_id:
        raise ValueError("memo key needs a claim id: only claim-bound cells are memoized")
    task_input = _plain(spec.task_input)
    if isinstance(task_input, dict):
        task_input = {key: value for key, value in task_input.items() if key not in ROUND_BEARING_INPUT_FIELDS}
    body = {
        "domain": MEMO_KEY_DOMAIN,
        "run_id": run_id,
        "claim_id": spec.claim_id,
        "run_input_manifest": spec.manifest_sha256,
        "package": {"id": spec.package_id, "sha256": spec.package_sha256},
        "reuse_basis": spec.reuse_basis,
        "lane": Lane(spec.lane).value,
        "role": Role(spec.role).value,
        "persona": spec.persona,
        "stack_profile": spec.stack_profile,
        "strategy": spec.strategy,
        "task": spec.task_identity(task_input, capability),
        "readable_evidence_set": sorted(set(spec.evidence_set)),
        "guidance_bundle": spec.guidance_bundle_sha256,
        "model": {"provider": spec.provider, "model": spec.model, "reasoning": spec.reasoning},
        "budgets": {"max_input_tokens": spec.max_input_tokens, "max_output_tokens": spec.max_output_tokens,
                    "timeout_seconds": spec.timeout_seconds},
        "output_schema": spec.output_schema,
        "validator_version": {"executor": EXECUTOR_VERSION, "result": spec.validator_version},
        "capability": capability.semantic_body(),
    }
    return sha256_hex(body)


@dataclass(frozen=True, slots=True)
class MemoPointer:
    """Where a memoized result lives: one succeeded receipt of this run, pinned by its file hash."""

    cell_id: str
    attempt: int
    receipt_sha256: str

    def __post_init__(self) -> None:
        if (not isinstance(self.cell_id, str) or not _CELL_ID.fullmatch(self.cell_id)
                or type(self.attempt) is not int or not 1 <= self.attempt <= 999_999
                or not isinstance(self.receipt_sha256, str) or not _SHA256.fullmatch(self.receipt_sha256)):
            raise ValueError("invalid memo pointer")

    def encode(self) -> bytes:
        return json.dumps({"schema": MEMO_POINTER_SCHEMA, "cell_id": self.cell_id, "attempt": self.attempt,
                           "receipt_sha256": self.receipt_sha256},
                          sort_keys=True, separators=(",", ":")).encode("ascii")

    @classmethod
    def decode(cls, raw: object) -> "MemoPointer | None":
        """The pointer, or ``None`` for anything malformed (a miss, never an error)."""
        try:
            text = raw.decode("ascii") if isinstance(raw, (bytes, bytearray)) else raw
            if not isinstance(text, str) or len(text) > 1024:
                return None
            document = json.loads(text)
            if not isinstance(document, dict) or set(document) != {"schema", "cell_id", "attempt",
                                                                   "receipt_sha256"}:
                return None
            if document["schema"] != MEMO_POINTER_SCHEMA:
                return None
            return cls(document["cell_id"], document["attempt"], document["receipt_sha256"])
        except (UnicodeDecodeError, ValueError, TypeError):
            return None


class ResultCache(Protocol):
    """The key-value boundary. Implementations never raise into the review."""

    @property
    def available(self) -> bool: ...

    @property
    def unavailable(self) -> int: ...

    def get(self, key: str) -> MemoPointer | None: ...

    def put_if_absent(self, key: str, pointer: MemoPointer) -> bool: ...


@dataclass(frozen=True, slots=True)
class Memo:
    """What the cell executor needs to consult the memo for one run."""

    cache: ResultCache
    run_id: str


class InMemoryResultCache:
    """A process-local stand-in for the external store, for tests. It never expires entries."""

    def __init__(self, *, available: bool = True) -> None:
        self.entries: dict[str, bytes] = {}
        self.gets = 0
        self.puts = 0
        self._available = available
        self._unavailable = 0
        self._lock = threading.Lock()

    @property
    def available(self) -> bool:
        return self._available

    @property
    def unavailable(self) -> int:
        return self._unavailable

    def get(self, key: str) -> MemoPointer | None:
        with self._lock:
            self.gets += 1
            if not self._available:
                self._unavailable += 1
                return None
            raw = self.entries.get(key)
        return MemoPointer.decode(raw) if raw is not None else None

    def put_if_absent(self, key: str, pointer: MemoPointer) -> bool:
        with self._lock:
            self.puts += 1
            if not self._available:
                self._unavailable += 1
                return False
            if key in self.entries:
                return False
            self.entries[key] = pointer.encode()
            return True


class GarnetResultCache:
    """Garnet (Redis protocol) client. The first failure opens a sticky breaker for this instance.

    After it opens, every operation is a no-op miss, so one unreachable store costs at most one
    connect timeout per job attempt. The breaker never closes within an attempt; a resumed attempt
    builds a new client. A pointer written just before the breaker opens is still usable by later
    attempts; one that never got written is only a lost saving.
    """

    def __init__(self, *, endpoint: str, run_id: str, ttl_seconds: int, timeout_seconds: float,
                 password: str | None = None) -> None:
        if not isinstance(run_id, str) or not _RUN_ID.fullmatch(run_id):
            raise ValueError("result cache needs a run id")
        self.endpoint = endpoint
        self.prefix = f"{KEY_PREFIX}{run_id}:"
        self.ttl_seconds = int(ttl_seconds)
        self._client: Any = None
        self._available = True
        self._unavailable = 0
        self._warned = False
        self._lock = threading.Lock()
        try:
            import redis
            from redis.backoff import NoBackoff
            from redis.retry import Retry
            # No client-side retries: a slow or absent store must cost at most one bounded timeout.
            self._client = redis.Redis.from_url(endpoint, password=password, socket_connect_timeout=timeout_seconds,
                                                socket_timeout=timeout_seconds, retry=Retry(NoBackoff(), 0))
        except Exception as exc:  # missing library or unusable endpoint: no cache, never a failure
            self._fail("client", exc)

    @property
    def available(self) -> bool:
        return self._available

    @property
    def unavailable(self) -> int:
        return self._unavailable

    def get(self, key: str) -> MemoPointer | None:
        if not self._available:
            self._count()
            return None
        try:
            raw = self._client.get(self.prefix + key)
        except Exception as exc:
            self._fail("get", exc)
            return None
        return MemoPointer.decode(raw) if raw is not None else None

    def put_if_absent(self, key: str, pointer: MemoPointer) -> bool:
        if not self._available:
            self._count()
            return False
        try:
            return bool(self._client.set(self.prefix + key, pointer.encode(), ex=self.ttl_seconds, nx=True))
        except Exception as exc:
            self._fail("put", exc)
            return False

    def _count(self) -> None:
        with self._lock:
            self._unavailable += 1

    def _fail(self, operation: str, exc: BaseException) -> None:
        with self._lock:
            self._available = False
            self._unavailable += 1
            warn, self._warned = not self._warned, True
        if warn:
            # The endpoint carries no credentials (validated); the password is never formatted.
            _LOG.warning("review result cache unavailable; continuing without it", extra={"event": {
                "event_type": "REVIEW_RESULT_CACHE_UNAVAILABLE", "endpoint": self.endpoint,
                "operation": operation, "error_type": type(exc).__name__}})


def cache_from_settings(settings: "ResultCacheSettings", run_id: str,
                        environ: Mapping[str, str] | None = None) -> GarnetResultCache | None:
    """The run's Garnet client, or ``None`` when the memo is disabled. No connection is made here."""
    if not settings.enabled:
        return None
    password = (os.environ if environ is None else environ).get(PASSWORD_ENVIRONMENT) or None
    return GarnetResultCache(endpoint=settings.endpoint, run_id=run_id, ttl_seconds=settings.ttl_seconds,
                             timeout_seconds=settings.connect_timeout_seconds, password=password)


__all__ = [
    "GarnetResultCache",
    "InMemoryResultCache",
    "KEY_PREFIX",
    "MEMO_KEY_DOMAIN",
    "Memo",
    "MemoPointer",
    "PASSWORD_ENVIRONMENT",
    "ResultCache",
    "cache_from_settings",
    "find_reusable_receipt",
    "memo_key",
    "receipt_matches_cell",
]
